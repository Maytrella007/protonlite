import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from protonlite import api


def test_encrypted_storage_and_refresh(tmp_path):
    target = tmp_path / ("session." + "A" * 40 + ".gpg")
    session = api.Session(uid="test", access_token="private-token", salted_key_pass="private-pass")
    store = {}

    def fake_gpg(args, input, **kwargs):
        if "--encrypt" in args:
            assert args[args.index("--recipient") + 1] == "A" * 40
            store[b"ciphertext"] = input
            return SimpleNamespace(stdout=b"ciphertext")
        status = b"[GNUPG:] DECRYPTION_KEY " + b"B" * 40 + b" " + b"A" * 40 + b" u\n"
        return SimpleNamespace(stdout=store[input], stderr=status)

    with patch("subprocess.run", side_effect=fake_gpg):
        api.write_session(session, target)
        assert target.read_bytes() == b"ciphertext"
        assert api.read_session(target) == session
        session.access_token = "new"
        api.write_session(session, target)
        assert api.read_session(target).access_token == "new"
    with (
        patch("subprocess.run", side_effect=subprocess.TimeoutExpired("gpg", 1)),
        pytest.raises(subprocess.TimeoutExpired),
    ):
        api.write_session(session, target)
    assert target.read_bytes() == b"ciphertext"
    assert list(tmp_path.iterdir()) == [target]


def test_gpg_roundtrip(tmp_path):
    import os
    import shutil

    if not shutil.which("gpg"):
        pytest.skip("No GnuPG")
    from tempfile import TemporaryDirectory

    # gpg-agent sockets have a short path limit on macOS.
    with TemporaryDirectory(dir="/tmp" if os.name == "posix" else None) as home, patch.dict(
        os.environ, GNUPGHOME=home
    ):
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Offline fixture <fixture@example.invalid>",
                "rsa2048",
                "encrypt",
                "1d",
            ],
            check=True,
            capture_output=True,
        )
        listing = subprocess.check_output(["gpg", "--with-colons", "--list-keys"], text=True)
        fingerprint = next(
            row.split(":")[9] for row in listing.splitlines() if row.startswith("fpr:")
        )
        path = tmp_path / f"session.{fingerprint}.gpg"
        fixture = api.Session(uid="test", access_token="private-fixture")
        api.write_session(fixture, path)
        assert b"private-fixture" not in path.read_bytes()
        assert api.read_session(path) == fixture
        renamed = tmp_path / ("session." + "0" * 40 + ".gpg")
        path.rename(renamed)
        with pytest.raises(api.SessionExpired, match="recipient"):
            api.read_session(renamed)


def test_unsafe_session_files(tmp_path):
    import os

    target = tmp_path / "session.json"
    api.write_session(api.Session(uid="test"), target)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(api.SessionExpired):
        api.read_session(link)
    if os.name == "posix":
        target.chmod(0o644)
        with pytest.raises(api.SessionExpired):
            api.read_session(target)
    with pytest.raises(ValueError):
        api.write_session(api.Session(), tmp_path / "bad.gpg")
    assert not (tmp_path / "bad.gpg").exists()


def test_storage_failure_revokes_new_login_and_keeps_previous_session(make_server, tmp_path):
    from protonlite import ProtonMail

    server = make_server()
    path = tmp_path / ("session." + "A" * 40 + ".gpg")
    path.write_bytes(b"previous")
    with patch("protonlite.api._gpg", side_effect=OSError("unavailable")), pytest.raises(OSError):
        ProtonMail.login(
            "me@proton.me", b"pw", session_path=path, totp_code=server.totp_code,
            verification_prompt=lambda challenge: challenge.token,
        )
    assert server.log[-1] == ("DELETE", "/auth/v4")
    assert path.read_bytes() == b"previous"


def test_decryption_requires_the_named_recipient(tmp_path):
    path = tmp_path / ("session." + "A" * 40 + ".gpg")
    path.write_bytes(b"ciphertext")
    path.chmod(0o600)
    other = b"B" * 40
    result = SimpleNamespace(
        stdout=api.Session(uid="test").to_json().encode(),
        stderr=b"[GNUPG:] DECRYPTION_KEY " + other + b" " + other + b" u\n",
    )
    with patch("subprocess.run", return_value=result), pytest.raises(api.SessionExpired):
        api.read_session(path)
