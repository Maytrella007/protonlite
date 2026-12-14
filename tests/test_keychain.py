"""The macOS Keychain storage layer, offline: a stubbed runner, no real Keychain."""

from __future__ import annotations

import json

import pytest

from protonlite import keychain as kc
from protonlite.api import Session
from protonlite.client import ProtonMail
from protonlite.errors import SessionExpired


class FakeKeychain:
    """An in-memory Keychain behind the `security` CLI's argument shape."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> tuple[int, str]:
        self.calls.append(args)
        cmd = args[0]
        service = args[args.index("-s") + 1]
        account = args[args.index("-a") + 1]
        if cmd == "add-generic-password":
            self.store[(service, account)] = args[args.index("-w") + 1]
            return 0, ""
        if cmd == "find-generic-password":
            value = self.store.get((service, account))
            return (0, value) if value is not None else (44, "")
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


def test_save_refuses_an_empty_session():
    with pytest.raises(kc.KeychainError):
        kc.save(Session(), runner=FakeKeychain())


def test_delete_reports_whether_an_entry_was_there():
    fake = FakeKeychain()
    kc.save(_session(), runner=fake)
    assert kc.delete(runner=fake) is True
    assert kc.delete(runner=fake) is False
    assert kc.read(runner=fake) is None


def test_save_raises_when_the_keychain_refuses():
    def refused(args):
        return 1, ""

    with pytest.raises(kc.KeychainError):
        kc.save(_session(), runner=refused)


def test_the_session_never_carries_the_account_password():
    fake = FakeKeychain()
    kc.save(_session(), runner=fake)
    raw = fake.store[(kc.SERVICE, kc.ACCOUNT)]
    assert "password" not in raw.lower()
    assert "salted_key_pass" in raw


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


def test_from_session_reads_the_keychain_first(make_server, tmp_path):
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


def test_from_session_falls_back_to_the_file_when_the_keychain_is_empty(
    make_server, tmp_path, monkeypatch
):
    fake = FakeKeychain()
    _sign_in(make_server, tmp_path, fake)
    # Wipe the Keychain entry; the plain file has the session too.
    fake.store.clear()
    (tmp_path / "session.json").write_text(json.dumps({
        "version": 1, "uid": "uid-1", "access_token": "access-1",
        "refresh_token": "refresh-1", "username": "me@proton.me",
        "salted_key_pass": "pass-1",
    }))

    again = ProtonMail.from_session(
        session_path=str(tmp_path / "session.json"),
        storage="keychain",
        keychain_runner=fake,
    )
    assert again.session_storage == "file"
    assert again.api.session.uid == "uid-1"

    # With the Keychain entry restored, it wins over the file.
    fake.store[(kc.SERVICE, kc.ACCOUNT)] = json.dumps({
        "version": 1, "uid": "uid-kc", "access_token": "access-kc",
        "refresh_token": "refresh-kc", "username": "kc@proton.me",
        "salted_key_pass": "pass-kc",
    })
    again = ProtonMail.from_session(
        session_path=str(tmp_path / "session.json"),
        storage="keychain",
        keychain_runner=fake,
    )
    assert again.session_storage == "keychain"
    assert again.api.session.uid == "uid-kc"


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
        totp_code=server.totp_code,
        verification_prompt=lambda challenge: challenge.token,
    )
    assert client.session_storage == "file"
    assert (tmp_path / "session.json").exists()
    assert fake.calls == []


def test_logout_revokes_and_deletes_the_keychain_entry(make_server, tmp_path):
    fake = FakeKeychain()
    client = _sign_in(make_server, tmp_path, fake)

    client.logout()

    assert fake.store == {}
    assert any(call[0] == "delete-generic-password" for call in fake.calls)
