"""Accounts that keep the login password and the mailbox password apart.

Proton calls it two-password mode and reports it as PasswordMode 2. Reproduced
against a live account on 2026-12-06: the login used to report success and save a
session whose keys never opened, and the first real call then failed with
"Passphrase was incorrect" from inside the crypto, naming no cause.
"""

from __future__ import annotations

import json

import pytest

from protonlite.client import ProtonMail
from protonlite.errors import HumanVerificationRequired, MailboxPasswordRequired

MAILBOX = b"the-other-one"


def two_password(server):
    """Put the scripted server in two-password mode, keys protected accordingly."""
    server.password_mode = 2
    server.key_password = MAILBOX
    return server


def signed_in(server, path, **kw):
    """Sign in the way the scripted server demands: a verification token, then a code."""
    kw.setdefault("totp_prompt", lambda: server.totp_code)
    try:
        return ProtonMail.login("me@proton.me", b"pw", session_path=path, **kw)
    except HumanVerificationRequired as challenge:
        return ProtonMail.login("me@proton.me", b"pw", session_path=path,
                                verification_token=challenge.token, **kw)


def test_the_mailbox_password_is_asked_for_and_opens_the_keys(make_server, tmp_path):
    server = two_password(make_server())
    path = tmp_path / "session.json"
    asked = []

    def ask():
        asked.append(True)
        return MAILBOX.decode()

    client = signed_in(server, path, mailbox_prompt=ask)

    assert asked == [True]
    assert path.exists()
    assert client.api.session.salted_key_pass


def test_a_one_password_account_is_never_asked_for_a_second_one(make_server, tmp_path):
    server = make_server()
    asked = []
    signed_in(server, tmp_path / "session.json",
              mailbox_prompt=lambda: asked.append(True) or "")

    assert asked == []


def test_the_mailbox_password_can_be_given_without_a_prompt(make_server, tmp_path):
    server = two_password(make_server())
    client = signed_in(server, tmp_path / "session.json", mailbox_password=MAILBOX)

    assert client.api.session.salted_key_pass


def test_no_mailbox_password_refuses_by_name_instead_of_pretending(make_server, tmp_path):
    server = two_password(make_server())
    path = tmp_path / "session.json"

    with pytest.raises(MailboxPasswordRequired):
        signed_in(server, path)

    assert not path.exists()


def test_a_wrong_mailbox_password_refuses_and_saves_nothing(make_server, tmp_path):
    server = two_password(make_server())
    path = tmp_path / "session.json"

    with pytest.raises(MailboxPasswordRequired):
        signed_in(server, path, mailbox_password=b"not-the-one")

    assert not path.exists()


def test_a_wrong_mailbox_password_leaves_a_working_session_alone(make_server, tmp_path):
    """The session that worked is the one a failed login is most likely to destroy."""
    server = two_password(make_server())
    path = tmp_path / "session.json"
    signed_in(server, path, mailbox_password=MAILBOX)
    kept = path.read_bytes()

    with pytest.raises(MailboxPasswordRequired):
        signed_in(server, path, mailbox_password=b"not-the-one")

    assert path.read_bytes() == kept


def test_neither_password_is_written_into_the_session(make_server, tmp_path):
    server = two_password(make_server())
    path = tmp_path / "session.json"
    signed_in(server, path, mailbox_password=MAILBOX)

    saved = json.loads(path.read_text())
    flat = json.dumps(saved)
    assert MAILBOX.decode() not in flat
    assert "pw" not in [v for v in saved.values() if isinstance(v, str)]


def test_the_second_factor_still_comes_before_the_mailbox_password(make_server, tmp_path):
    """The code is answered on the session the login opened, so it goes first."""
    order = []
    server = two_password(make_server())
    signed_in(
        server, tmp_path / "session.json",
        totp_prompt=lambda: order.append("code") or server.totp_code,
        mailbox_prompt=lambda: order.append("mailbox") or MAILBOX.decode(),
    )

    assert order == ["code", "mailbox"]


def test_a_refused_mailbox_password_does_not_leave_a_session_open_at_proton(
    make_server, tmp_path
):
    """The sign-in already authenticated, so the half-open session is thrown away.

    Leaving it would list a device on the account that can decrypt nothing, which is
    why the second-factor paths abandon theirs.
    """
    server = two_password(make_server())

    with pytest.raises(MailboxPasswordRequired):
        signed_in(server, tmp_path / "session.json", mailbox_password=b"not-the-one")

    assert server.log[-1] == ("DELETE", "/auth/v4")


def test_no_mailbox_password_also_closes_the_session_it_opened(make_server, tmp_path):
    server = two_password(make_server())

    with pytest.raises(MailboxPasswordRequired):
        signed_in(server, tmp_path / "session.json")

    assert server.log[-1] == ("DELETE", "/auth/v4")


def test_a_session_saved_by_a_two_password_login_reopens_and_decrypts(
    make_server, tmp_path
):
    """What a caller does on the next run: open the saved session, not sign in again.

    The passphrase is what the session carries, so reopening must reach the keys
    without either password being available any more.
    """
    server = two_password(make_server())
    path = tmp_path / "session.json"
    first = signed_in(server, path, mailbox_password=MAILBOX)
    wanted = first.api.session.salted_key_pass

    again = ProtonMail.from_session(session_path=path)

    assert again.api.session.salted_key_pass == wanted
    from protonlite import crypto

    with crypto.unlocked(again._user_keys()[0]):
        pass
