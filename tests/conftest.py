"""A scripted Proton server for the sign-in tests, stubbed at the HTTP boundary."""

from __future__ import annotations

import base64
from unittest import mock

import pytest
import requests

import pgpy
from pgpy.constants import (
    CompressionAlgorithm,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    SymmetricKeyAlgorithm,
)

from protonlite import srp

TOTP_CODE = "123456"
KEY_SALT = b"k" * 16
LOGIN_PASSWORD = b"pw"

_PLAIN_KEY: str | None = None


def user_key(passphrase: str) -> str:
    """One armored key, protected with the passphrase a login would derive.

    Proton always answers /core/v4/users with a PrivateKey, so the fake does too:
    without one, nothing can check that the keys actually open, which is the thing
    two-password mode gets wrong. Generating the key is slow, so it is made once
    and re-protected per call.
    """
    global _PLAIN_KEY
    if _PLAIN_KEY is None:
        key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
        key.add_uid(
            pgpy.PGPUID.new("Test", email="me@proton.me"),
            usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
            hashes=[HashAlgorithm.SHA256],
            ciphers=[SymmetricKeyAlgorithm.AES256],
            compression=[CompressionAlgorithm.Uncompressed],
        )
        _PLAIN_KEY = str(key)
    copy, _ = pgpy.PGPKey.from_blob(_PLAIN_KEY)
    copy.protect(passphrase, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
    return str(copy)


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
        #: What Proton reports on the auth payload: 2 keeps the mailbox password apart.
        self.password_mode = 1
        #: The password the account's keys are really protected with.
        self.key_password = LOGIN_PASSWORD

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
                "PasswordMode": self.password_mode,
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
            salt = base64.b64encode(KEY_SALT).decode()
            return _Response(200, {"Code": 1000, "KeySalts": [{"ID": "k1", "KeySalt": salt}]})
        if path == "/core/v4/users":
            passphrase = srp.key_passphrase(self.key_password, KEY_SALT).decode("latin-1")
            return _Response(200, {"Code": 1000, "User": {"Keys": [
                {"ID": "k1", "Primary": 1, "Active": 1, "PrivateKey": user_key(passphrase)},
            ]}})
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
