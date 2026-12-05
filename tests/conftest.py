"""A scripted Proton server for the sign-in tests, stubbed at the HTTP boundary."""

from __future__ import annotations

import base64
from unittest import mock

import pytest
import requests

from protonlite import srp

TOTP_CODE = "123456"


class _Response:
    def __init__(self, status: int, body: dict) -> None:
        self.status_code = status
        self._body = body
        self.headers: dict[str, str] = {}
        self.text = str(body)
        self.content = b""

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    def json(self) -> dict:
        return self._body


class FakeProton:
    """Models the pieces of Proton's login that matter here.

    A verification token is accepted once; after that, and for any token the
    server never issued, it answers code 12087. ``/auth/v4`` without an
    accepted token answers 9001 with a fresh token.
    """

    def __init__(self, *, spent: tuple[str, ...] = ()) -> None:
        self.log: list[tuple] = []
        self.issued = 0
        self.valid: set[str] = set()
        self.spent: set[str] = set(spent)
        self.accepted: list[str] = []
        self.totp_code = TOTP_CODE

    def _issue(self) -> str:
        self.issued += 1
        token = f"tok-{self.issued}"
        self.valid.add(token)
        return token

    def web_url(self, token: str) -> str:
        return f"https://verify.example/{token}"

    def handle(self, session, method: str, url: str, kwargs: dict) -> _Response:
        path = url.split("/api", 1)[1]
        sent = {**session.headers, **(kwargs.get("headers") or {})}
        token = sent.get("x-pm-human-verification-token")
        body = kwargs.get("json") or {}
        if (method, path) == ("POST", "/auth/v4"):
            self.log.append((method, path, token))
        else:
            self.log.append((method, path))

        if (method, path) == ("POST", "/auth/v4/info"):
            return _Response(200, {
                "Code": 1000, "Version": 4, "Modulus": "m", "SRPSession": "s",
                "Salt": base64.b64encode(b"s" * 10).decode(),
                "ServerEphemeral": base64.b64encode(b"e").decode(),
            })
        if (method, path) == ("POST", "/auth/v4"):
            if token is None:
                fresh = self._issue()
                return _Response(422, {"Code": 9001, "Error": "verify", "Details": {
                    "HumanVerificationToken": fresh,
                    "HumanVerificationMethods": ["captcha"],
                    "WebUrl": self.web_url(fresh),
                }})
            if token not in self.valid:
                return _Response(422, {"Code": 12087, "Error": "CAPTCHA validation failed"})
            self.valid.discard(token)
            self.spent.add(token)
            self.accepted.append(token)
            return _Response(200, {
                "Code": 1000, "UID": "uid", "AccessToken": "access",
                "RefreshToken": "refresh", "2FA": {"Enabled": 1},
                "ServerProof": base64.b64encode(b"sp").decode(),
            })
        if (method, path) == ("POST", "/auth/v4/2fa"):
            if sent.get("Authorization") != "Bearer access":
                return _Response(401, {"Code": 401, "Error": "no session"})
            if body.get("TwoFactorCode") != self.totp_code:
                return _Response(422, {"Code": 12081, "Error": "bad code"})
            return _Response(200, {"Code": 1000})
        if (method, path) == ("DELETE", "/auth/v4"):
            return _Response(200, {"Code": 1000})
        if path == "/core/v4/keys/salts":
            salt = base64.b64encode(b"k" * 16).decode()
            return _Response(200, {"Code": 1000, "KeySalts": [{"ID": "k1", "KeySalt": salt}]})
        if path == "/core/v4/users":
            return _Response(200, {"Code": 1000, "User": {"Keys": [{"ID": "k1", "Primary": 1}]}})
        if path == "/core/v4/addresses":
            return _Response(200, {"Code": 1000, "Addresses": [{"ID": "a1", "Email": "me@proton.me"}]})
        raise AssertionError(f"unscripted request {method} {path}")


@pytest.fixture
def make_server():
    """Install a FakeProton behind ``requests.Session.request`` and return it."""
    patches: list = []

    def install(**kwargs) -> FakeProton:
        server = FakeProton(**kwargs)

        def request(session, method, url, **kw):
            return server.handle(session, method, url, kw)

        proofs = srp.Proofs(b"e", b"p", b"sp")
        for patch in (
            mock.patch.object(requests.Session, "request", request),
            mock.patch.object(srp, "generate_proofs", lambda **_: proofs),
        ):
            patch.start()
            patches.append(patch)
        return server

    yield install
    for patch in patches:
        patch.stop()
