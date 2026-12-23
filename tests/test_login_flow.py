"""Login with a verification challenge and a second factor, against a scripted server."""

from __future__ import annotations

import pytest

from protonlite.api import ProtonAPI
from protonlite.client import ProtonMail
from protonlite.errors import (
    APIError,
    HumanVerificationRequired,
    TwoFactorRequired,
)
from protonlite import errors

INFO = ("POST", "/auth/v4/info")
TWO_FA = ("POST", "/auth/v4/2fa")
DELETE = ("DELETE", "/auth/v4")


def _auth(token):
    return ("POST", "/auth/v4", token)


def _challenged_api(server):
    """An API whose first attempt met the CAPTCHA and now carries the solved token."""
    api = ProtonAPI(on_session_change=lambda s: server.log.append(("persist",)))
    with pytest.raises(HumanVerificationRequired) as caught:
        api.login("me@proton.me", b"pw")
    api.set_verification_token(caught.value.token)
    server.log.clear()
    return api, caught.value.token


def test_prompt_settles_the_second_factor_on_the_session_that_authenticated(make_server):
    server = make_server()
    api, token = _challenged_api(server)

    def prompt():
        server.log.append(("prompt",))
        return "123456"

    api.login("me@proton.me", b"pw", totp_prompt=prompt)

    assert server.log == [INFO, _auth(token), ("prompt",), TWO_FA, ("persist",)]
    assert server.accepted == [token]
    assert api.session.authenticated


def test_an_empty_answer_abandons_the_session(make_server):
    server = make_server()
    api, token = _challenged_api(server)

    def prompt():
        server.log.append(("prompt",))
        return ""

    with pytest.raises(TwoFactorRequired):
        api.login("me@proton.me", b"pw", totp_prompt=prompt)

    assert server.log == [INFO, _auth(token), ("prompt",), DELETE]
    assert not api.session.authenticated


def test_without_a_prompt_or_code_the_session_is_abandoned(make_server):
    server = make_server()
    api, token = _challenged_api(server)

    with pytest.raises(TwoFactorRequired):
        api.login("me@proton.me", b"pw")

    assert server.log == [INFO, _auth(token), DELETE]
    assert not api.session.authenticated


def test_a_code_passed_up_front_does_not_call_the_prompt(make_server):
    server = make_server()
    api, token = _challenged_api(server)

    def prompt():
        raise AssertionError("the prompt must not be called")

    api.login("me@proton.me", b"pw", totp_code="123456", totp_prompt=prompt)

    assert server.log == [INFO, _auth(token), TWO_FA, ("persist",)]


def test_a_wrong_code_from_the_prompt_abandons_the_session(make_server):
    server = make_server()
    api, token = _challenged_api(server)

    with pytest.raises(TwoFactorRequired):
        api.login("me@proton.me", b"pw", totp_prompt=lambda: "000000")

    assert server.log == [INFO, _auth(token), TWO_FA, DELETE]


def test_a_spent_token_is_a_named_error_that_is_still_an_api_error(make_server):
    server = make_server(spent=("old",))
    api = ProtonAPI()
    api.set_verification_token("old")

    with pytest.raises(errors.VerificationRejected) as caught:
        api.login("me@proton.me", b"pw")

    assert isinstance(caught.value, APIError)
    assert caught.value.code == 12087


def test_nothing_is_saved_until_the_second_factor_is_settled(make_server, tmp_path):
    server = make_server()
    path = tmp_path / "session.json"
    with pytest.raises(HumanVerificationRequired) as caught:
        ProtonMail.login("me@proton.me", b"pw", session_path=path)
    token = caught.value.token
    seen = []

    def prompt():
        seen.append(path.exists())
        return "123456"

    client = ProtonMail.login(
        "me@proton.me", b"pw", session_path=path,
        verification_token=token, totp_prompt=prompt,
    )

    assert seen == [False]
    assert path.exists()
    assert client.api.session.salted_key_pass
    assert server.accepted == [token]


def test_an_abandoned_login_leaves_no_session_file(make_server, tmp_path):
    server = make_server()
    path = tmp_path / "session.json"
    with pytest.raises(HumanVerificationRequired) as caught:
        ProtonMail.login("me@proton.me", b"pw", session_path=path)

    with pytest.raises(TwoFactorRequired):
        ProtonMail.login(
            "me@proton.me", b"pw", session_path=path,
            verification_token=caught.value.token, totp_prompt=lambda: "",
        )

    assert not path.exists()
    assert server.log[-1] == DELETE


def test_preloaded_verification_is_consumed_even_when_rejected(make_server):
    server = make_server(spent=("expired",))
    api = ProtonAPI()
    api.set_verification_token("expired")
    assert "x-pm-human-verification-token" not in api._http.headers
    with pytest.raises(errors.VerificationRejected):
        api.login("me@proton.me", b"pw")
    with pytest.raises(HumanVerificationRequired):
        api.login("me@proton.me", b"pw")
    assert server.log == [INFO, _auth("expired"), INFO, _auth(None)]


def test_aborted_login_setup_discards_preloaded_verification(make_server, monkeypatch):
    server = make_server()
    api = ProtonAPI()
    api.set_verification_token("previous-attempt")
    with monkeypatch.context() as scoped:
        def unavailable(*args, **kwargs):
            raise TimeoutError

        scoped.setattr(api, "post", unavailable)
        with pytest.raises(TimeoutError):
            api.login("first@example.org", b"pw")

    with pytest.raises(HumanVerificationRequired):
        api.login("me@proton.me", b"pw")
    assert server.log == [INFO, _auth(None)]
