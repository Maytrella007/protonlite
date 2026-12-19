"""The macOS Keychain storage layer, offline: a stubbed runner, no real Keychain."""

from __future__ import annotations

import base64
import json
import sys

import pytest

from protonlite import keychain as kc
from protonlite.api import Session
from protonlite.client import ProtonMail
from protonlite.errors import SessionExpired


def _is_printable_ascii(value: str) -> bool:
    """True when every byte of *value* is printable ASCII (0x20-0x7e)."""
    return all(0x20 <= byte <= 0x7E for byte in value.encode("utf-8"))


class FakeKeychain:
    """An in-memory Keychain that mirrors the two behaviours a verbatim stub hides.

    First, the secret for ``add-generic-password`` can arrive on stdin (the
    ``-i`` interactive mode) instead of argv. Second, ``find-generic-password
    -w`` answers with hex whenever the stored value is not pure printable ASCII
    -- measured against the real CLI, an indented JSON session (newlines) comes
    back hex-encoded while compact JSON comes back raw. Returning values
    verbatim, as a simpler stub does, is what let the hex round-trip bug through
    review; this fake reproduces it so the suite catches it.
    """

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], stdin: "str | None" = None) -> tuple[int, str]:
        if args and args[0] == "-i":
            # security -i reads whole commands from stdin; take the first line.
            line = (stdin or "").strip()
            effective = line.split() if line else []
        else:
            effective = args
        self.calls.append(effective)
        return self._dispatch(effective)

    def _dispatch(self, args: list[str]) -> tuple[int, str]:
        if not args:
            return 0, ""
        cmd = args[0]
        service = args[args.index("-s") + 1]
        account = args[args.index("-a") + 1]
        if cmd == "add-generic-password":
            self.store[(service, account)] = args[args.index("-w") + 1]
            return 0, ""
        if cmd == "find-generic-password":
            value = self.store.get((service, account))
            if value is None:
                return 44, ""
            # The real security prints hex for any non-printable-ASCII value.
            return 0, value if _is_printable_ascii(value) else value.encode("utf-8").hex()
        if cmd == "delete-generic-password":
            existed = self.store.pop((service, account), None) is not None
            return (0, "") if existed else (44, "")
        raise AssertionError(f"unscripted security call: {args}")


def _session(**overrides) -> Session:
    fields = dict(
        uid="uid-1",
        access_token="access-1",
        refresh_token="refresh-1",
        username="me@proton.me",
        salted_key_pass="pass-1",
    )
    fields.update(overrides)
    return Session(**fields)


# -- the storage layer itself ─────────────────────────────────────────────

def test_save_then_read_roundtrips_the_session():
    fake = FakeKeychain()
    kc.save(_session(), runner=fake)
    assert (kc.SERVICE, kc.ACCOUNT) in fake.store

    back = kc.read(runner=fake)
    assert back is not None
    assert back.uid == "uid-1"
    assert back.access_token == "access-1"
    assert back.refresh_token == "refresh-1"
    assert back.username == "me@proton.me"
    assert back.salted_key_pass == "pass-1"


def test_read_returns_none_when_the_entry_is_absent():
    assert kc.read(runner=FakeKeychain()) is None


def test_keychain_storage_refuses_on_a_host_without_one(monkeypatch):
    # The platform stays authoritative for real callers: with no injected runner
    # a non-macOS host asks for an error, and an empty (accidental) runner is
    # not a bypass -- only an explicitly supplied runner selects the Keychain.
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(kc.KeychainError):
        ProtonMail.from_session(storage="keychain", keychain_runner=None)


def test_an_injected_runner_selects_the_keychain_path_on_any_host(
    monkeypatch, make_server, tmp_path
):
    # Without any monkeypatching of keychain_available: the explicitly injected
    # runner is the deliberate bypass, so the Keychain path runs on a
    # non-macOS host exactly as a real caller's tests would exercise it.
    monkeypatch.setattr(sys, "platform", "linux")
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)
    assert client.session_storage == "keychain"
    assert (kc.SERVICE, kc.ACCOUNT) in fake.store


def test_save_refuses_an_empty_session():
    with pytest.raises(kc.KeychainError):
        kc.save(Session(), runner=FakeKeychain())


def test_delete_reports_whether_an_entry_was_there():
    fake = FakeKeychain()
    kc.save(_session(), runner=fake)
    assert kc.delete(runner=fake) is True
    assert kc.delete(runner=fake) is False
    assert kc.read(runner=fake) is None


def test_delete_raises_on_a_failure_that_is_not_absence():
    # 44 is the `security` CLI's "item not found"; every other nonzero code is
    # a real failure (permissions, a locked or unavailable keychain) and must
    # not read as "the entry was not there".
    def always(code):
        def runner(args, stdin=None):
            return code, ""

        return runner

    for code in (1, 52):
        with pytest.raises(kc.KeychainError):
            kc.delete(runner=always(code))
    assert kc.delete(runner=always(44)) is False


def test_logout_raises_when_the_keychain_refuses_the_deletion(make_server, tmp_path):
    # A deletion failure must not be swallowed into a "cleared locally" claim:
    # logout surfaces the error and the entry is left in place.
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)

    def refusing(args, stdin=None):
        if args and args[0] == "delete-generic-password":
            return 52, ""
        return fake(args, stdin)

    # The client's runner is the injected one; swap in the refusing wrapper
    # so the deletion answer comes from it, as a real injection would.
    client.keychain_runner = refusing

    with pytest.raises(kc.KeychainError):
        client.logout()
    assert (kc.SERVICE, kc.ACCOUNT) in fake.store


def test_save_raises_when_the_keychain_refuses():
    def refused(args, stdin=None):
        return 1, ""

    with pytest.raises(kc.KeychainError):
        kc.save(_session(), runner=refused)


def test_the_session_never_carries_the_account_password():
    fake = FakeKeychain()
    session = _session()
    kc.save(session, runner=fake)
    raw = base64.b64decode(fake.store[(kc.SERVICE, kc.ACCOUNT)]).decode("utf-8")
    assert "password" not in raw.lower()
    assert "salted_key_pass" in raw


def test_the_stored_value_is_printable_base64():
    # The value must be printable, or the real `security` would hand it back
    # hex-encoded and the round trip would fail (the bug that reached review).
    fake = FakeKeychain()
    session = _session()
    kc.save(session, runner=fake)
    stored = fake.store[(kc.SERVICE, kc.ACCOUNT)]
    assert _is_printable_ascii(stored)
    assert base64.b64decode(stored).decode("utf-8") == session.to_json()


def test_the_secret_never_appears_in_argv():
    seen: list[tuple[list[str], "str | None"]] = []

    def capture(args, stdin=None):
        seen.append((list(args), stdin))
        return 0, ""

    session = _session()
    kc.save(session, runner=capture)

    assert seen, "save made no security call"
    argv, stdin = seen[0]
    argv_text = " ".join(argv)
    payload = base64.b64encode(session.to_json().encode("utf-8")).decode("ascii")
    # Neither the raw session nor its base64 form rides on the command line...
    assert session.to_json() not in argv_text
    assert payload not in argv_text
    # ...it is piped to `security -i` over stdin instead.
    assert payload in (stdin or "")


def test_the_fake_hex_encodes_non_printable_values_like_security():
    # The fake reproduces the real `security` behaviour a verbatim stub hides:
    # a stored value with non-printable bytes reads back as hex.
    fake = FakeKeychain()
    indented = '{\n  "uid": "u1"\n}'
    fake.store[(kc.SERVICE, kc.ACCOUNT)] = indented
    _, out = fake(["find-generic-password", "-s", kc.SERVICE, "-a", kc.ACCOUNT, "-w"])
    assert out == indented.encode("utf-8").hex()
    fake.store[(kc.SERVICE, kc.ACCOUNT)] = "plain-text"
    _, plain = fake(["find-generic-password", "-s", kc.SERVICE, "-a", kc.ACCOUNT, "-w"])
    assert plain == "plain-text"


# -- login / from_session / logout through the Python API ─────────────────

def _sign_in(make_server, tmp_path, fake_keychain, **kwargs):
    server = make_server()
    return ProtonMail.login(
        "me@proton.me",
        b"pw",
        session_path=str(tmp_path / "session.json"),
        storage="keychain",
        keychain_runner=fake_keychain,
        totp_code=server.totp_code,
        verification_prompt=lambda challenge: challenge.token,
        **kwargs,
    )


def test_login_saves_to_the_keychain_and_leaves_no_file(make_server, tmp_path):
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)

    assert client.session_storage == "keychain"
    assert not (tmp_path / "session.json").exists()
    assert (kc.SERVICE, kc.ACCOUNT) in fake.store
    assert client.api.session.authenticated


def test_from_session_reads_the_keychain_when_it_is_the_chosen_medium(make_server, tmp_path):
    fake = FakeKeychain()
    _sign_in(make_server, tmp_path, fake)

    again = ProtonMail.from_session(
        session_path=str(tmp_path / "session.json"),
        storage="keychain",
        keychain_runner=fake,
    )
    assert again.session_storage == "keychain"
    assert again.api.session.authenticated
    assert again.api.session.username == "me@proton.me"


def test_from_session_does_not_fall_back_when_keychain_is_empty(
    make_server, tmp_path
):
    fake = FakeKeychain()
    _sign_in(make_server, tmp_path, fake)
    # Wipe the Keychain entry, but leave a DIFFERENT session in the file.
    fake.store.clear()
    (tmp_path / "session.json").write_text(json.dumps({
        "version": 1, "uid": "uid-file", "access_token": "access-file",
        "refresh_token": "refresh-file", "username": "file@proton.me",
        "salted_key_pass": "pass-file",
    }))

    # Asking for the Keychain must not silently pick up the file's session.
    with pytest.raises(SessionExpired):
        ProtonMail.from_session(
            session_path=str(tmp_path / "session.json"),
            storage="keychain",
            keychain_runner=fake,
        )


def test_from_session_with_no_entry_and_no_file_raises(make_server, tmp_path):
    fake = FakeKeychain()
    with pytest.raises(SessionExpired):
        ProtonMail.from_session(
            session_path=str(tmp_path / "session.json"),
            storage="keychain",
            keychain_runner=fake,
        )


def test_the_default_library_storage_is_the_file(make_server, tmp_path):
    fake = FakeKeychain()
    server = make_server()
    client = ProtonMail.login(
        "me@proton.me", b"pw",
        session_path=str(tmp_path / "session.json"),
        keychain_runner=fake,
        totp_code=server.totp_code,
        verification_prompt=lambda challenge: challenge.token,
    )
    assert client.session_storage == "file"
    assert (tmp_path / "session.json").exists()
    # The Keychain runner was wired in but never touched: the default is the file.
    assert fake.calls == []


def test_logout_revokes_and_deletes_the_keychain_entry(make_server, tmp_path):
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)

    client.logout()

    assert fake.store == {}
    assert any(call[0] == "delete-generic-password" for call in fake.calls)


def test_logout_clears_the_keychain_even_if_the_revoke_fails(make_server, tmp_path):
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)

    def expired():
        raise SessionExpired("the session is already expired at Proton")

    # The server-side revoke fails, as it does on an already-expired session.
    client.api.logout = expired

    with pytest.raises(SessionExpired):
        client.logout()

    # The local cleanup ran anyway, so the entry is gone.
    assert fake.store == {}
    assert any(call[0] == "delete-generic-password" for call in fake.calls)


def test_logout_clears_the_file_session(make_server, tmp_path):
    server = make_server()
    path = tmp_path / "session.json"
    ProtonMail.login(
        "me@proton.me", b"pw", session_path=str(path),
        totp_code=server.totp_code,
        verification_prompt=lambda challenge: challenge.token,
    )
    assert path.exists()

    # A later command reopens the file session and logs out.
    client = ProtonMail.from_session(session_path=str(path), storage="file")
    client.logout()

    # The file is cleared: no uid, tokens or key passphrase survive.
    data = json.loads(path.read_text())
    assert data["uid"] == ""
    assert data["access_token"] == ""
    assert data["refresh_token"] == ""
    assert data["salted_key_pass"] == ""
