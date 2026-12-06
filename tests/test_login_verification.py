"""Proton's verification page, answered on the handshake that asked for it.

Two open reports (protonlite#1, protonlite#2) describe the same sequence in
different words: the check is completed, the login is started again carrying the
token, and Proton turns it down. Live measurement on 2026-12-06 showed Proton
accepting a token on a later handshake, so that restart is not what refused them
and these tests do not claim it was. What they hold is the shape the login should
have anyway: one handshake, a bounded number of checks, the method Proton named,
and a deadline that is read.
"""

from __future__ import annotations

import time

import pytest

from protonlite.client import ProtonMail
from protonlite.errors import VerificationExpired, VerificationRejected

AUTH = ("POST", "/auth/v4")
INFO = ("POST", "/auth/v4/info")


def _wait(challenge):
    """Stand in for the person who opens the page and comes back."""
    return challenge.token


def _sign_in(server, tmp_path, **kwargs):
    kwargs.setdefault("totp_code", server.totp_code)
    kwargs.setdefault("verification_prompt", _wait)
    return ProtonMail.login(
        "me@proton.me", b"pw", session_path=str(tmp_path / "session.json"), **kwargs
    )


def _auth_posts(server):
    return [entry for entry in server.log if entry[:2] == AUTH]


def test_a_token_bound_to_its_handshake_is_accepted(make_server, tmp_path):
    server = make_server(bind_tokens=True)
    client = _sign_in(server, tmp_path)
    assert client.api.session.authenticated
    assert server.accepted == ["tok-1"]


def test_the_check_costs_one_handshake_not_two(make_server, tmp_path):
    server = make_server(bind_tokens=True)
    _sign_in(server, tmp_path)
    # Starting the login again is what both reports describe. Proton accepts that
    # too, so this is about the round trip, not about being refused.
    assert server.srp_sessions == 1
    assert [entry for entry in server.log if entry[:2] == INFO] == [INFO]


def test_the_session_is_written_once_the_check_passes(make_server, tmp_path):
    server = make_server(bind_tokens=True)
    _sign_in(server, tmp_path)
    assert (tmp_path / "session.json").exists()


@pytest.mark.parametrize("offered", ["captcha", "email", "sms"])
def test_the_method_proton_offered_is_what_travels_back(make_server, tmp_path, offered):
    server = make_server(bind_tokens=True, methods=(offered,))
    _sign_in(server, tmp_path)
    assert server.token_types == [offered]


def test_a_method_the_caller_names_still_wins(make_server, tmp_path):
    server = make_server(bind_tokens=True, methods=("email",))
    _sign_in(server, tmp_path, verification_method="captcha")
    assert server.token_types == ["captcha"]


def test_captcha_is_preferred_when_several_are_offered(make_server, tmp_path):
    server = make_server(bind_tokens=True, methods=("email", "captcha"))
    _sign_in(server, tmp_path)
    assert server.token_types == ["captcha"]


def test_a_rejected_check_is_not_retried_for_ever(make_server, tmp_path):
    server = make_server(reject_always=True)
    with pytest.raises(VerificationRejected):
        _sign_in(server, tmp_path)
    posts = _auth_posts(server)
    assert len(posts) <= 4, f"asked Proton {len(posts)} times"


def test_the_number_of_rounds_is_the_callers_to_set(make_server, tmp_path):
    server = make_server(reject_always=True)
    with pytest.raises(VerificationRejected):
        _sign_in(server, tmp_path, verification_rounds=1)
    assert len(_auth_posts(server)) == 2


def test_nothing_is_written_when_the_check_is_refused(make_server, tmp_path):
    server = make_server(reject_always=True)
    with pytest.raises(VerificationRejected):
        _sign_in(server, tmp_path)
    assert not (tmp_path / "session.json").exists()


def _slow(challenge):
    """The person was slower than Proton's window.

    A login token measured on 2026-12-06 carried 1799 seconds, so this is not the
    common case; the round inside Proton's own widget expires far sooner, around
    ninety seconds, and a caller that reads neither clock reports the wrong thing.
    """
    challenge.expires_at = int(time.time()) - 1
    return challenge.token


def test_a_check_completed_too_late_says_so(make_server, tmp_path):
    server = make_server(bind_tokens=True, expires_in=1)
    with pytest.raises(VerificationExpired) as raised:
        _sign_in(server, tmp_path, verification_prompt=_slow)
    assert "expired" in str(raised.value)


def test_an_expired_check_is_never_presented(make_server, tmp_path):
    server = make_server(bind_tokens=True, expires_in=1)
    with pytest.raises(VerificationExpired):
        _sign_in(server, tmp_path, verification_prompt=_slow)
    # A token Proton has already let go of is worth naming as expired rather than
    # sending and reading back whatever Proton says about it.
    assert server.accepted == []


def test_a_deadline_still_in_hand_signs_in(make_server, tmp_path):
    server = make_server(bind_tokens=True, expires_in=600)
    _sign_in(server, tmp_path)
    assert server.accepted == ["tok-1"]
