"""Errors worth telling apart, because each one needs a different fix."""

from __future__ import annotations


class ProtonError(Exception):
    """Base class for everything this package raises."""


class ContactCreateError(ProtonError):
    """A single create did not return a confirmed Proton contact ID."""

    def __init__(self, code=None):
        self.code = code if type(code) is int and 0 <= code <= 999999 else None
        super().__init__("Unconfirmed contact creation. Inspect inventory before retrying.")


class AuthError(ProtonError):
    """The credentials were rejected."""


class HumanVerificationRequired(ProtonError):
    """Proton wants verification before it will let this login through.

    Expect it when logging in from a datacenter address. Proton hands over a
    verification token and the address of a page where **a person** completes
    the check; sending that same token back with the login is what gets
    through. Nothing here attempts the check itself -- there is deliberately no
    solver in this package, which is also what keeps a computer-vision stack
    out of a mail client's dependencies.
    """

    def __init__(
        self,
        message: str,
        *,
        token: str = "",
        methods: list[str] | None = None,
        web_url: str = "",
        expires_at: int | None = None,
    ) -> None:
        super().__init__(message)
        self.token = token
        self.methods = methods or []
        self.web_url = web_url
        self.expires_at = expires_at


class TwoFactorRequired(ProtonError):
    """The account has 2FA enabled and a code is needed."""


class SessionExpired(ProtonError):
    """The stored tokens are no longer valid; log in again."""


class APIError(ProtonError):
    """The API answered with an error payload."""

    def __init__(self, status: int, code: int | None, message: str, *, retry_after=None) -> None:
        self.retry_after = retry_after
        super().__init__(f"HTTP {status} (code {code}): {message}")
        self.status = status
        self.code = code
        self.message = message


class VerificationRejected(APIError):
    """Proton did not accept the verification token sent with a login.

    A token is good for one login; one that was already used, or never
    completed, is answered with this.
    """


class VerificationExpired(ProtonError):
    """Proton's verification window closed before the check came back.

    The challenge carries the moment it stops being good, and one measured here
    lasted 64 seconds. Presenting a token past it earns an answer about the
    password or the CAPTCHA that points nowhere near the cause, so the deadline
    is read before the token is sent.
    """


class MailboxPasswordRequired(ProtonError):
    """The account keeps its login password and its mailbox password apart.

    Proton calls that two-password mode and reports it as PasswordMode 2 on the
    auth payload. The login password opens the session; only the mailbox one
    derives the passphrase that unlocks the keys, so without it nothing can be
    decrypted and no session is worth saving.
    """


class ContactBatchError(ProtonError):
    """The number of complete successful requests is a lower bound, not a write count."""

    def __init__(self, cause, acknowledged, total):
        super().__init__("Contact group incomplete. Verify inventory before resuming.")
        self.retry_after = getattr(cause, "retry_after", None)
        self.failure = type(cause).__name__
        self.status = getattr(cause, "status", None)
        self.code = getattr(cause, "code", None)
        self.acknowledged = acknowledged
        self.total = total
        self.unconfirmed = []
