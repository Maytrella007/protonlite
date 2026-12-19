"""macOS Keychain storage for the Proton session.

The Keychain holds the same fields the plain-file session holds -- uid, tokens,
username and the salted key passphrase -- never the account password. It is the
storage medium only; the session model lives in :mod:`protonlite.api`.

``security`` is driven through an injectable runner so tests run offline and
never touch the real keychain. ``default_runner`` calls the real CLI.
"""

from __future__ import annotations

import base64
import subprocess
import sys
from typing import Any, Callable

from .api import Session
from .errors import ProtonError

SERVICE = "protonlite"
ACCOUNT = "default"

#: The ``security`` CLI's exit code when the item asked for is not in the
#: keychain -- the only nonzero code that means "there was nothing to delete".
_NOT_FOUND = 44

#: Runs the ``security`` CLI and returns ``(returncode, stdout)``. *args* are
#: the arguments that follow ``security``; *stdin* is optional text fed to the
#: process, used by ``-i`` so a secret value is never placed in the command line
#: (argv). Injectable for tests.
Runner = Callable[[list[str], "str | None"], "tuple[int, str]"]


def default_runner(args: list[str], stdin: "str | None" = None) -> tuple[int, str]:
    proc = subprocess.run(
        ["security", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout


def keychain_available() -> bool:
    return sys.platform == "darwin"


class KeychainError(ProtonError):
    """The Keychain could not be read, written or deleted."""


def save(session: Session, *, runner: Runner | None = None) -> None:
    """Write the session to the Keychain, replacing any previous entry.

    The payload is base64-encoded first. ``security find-generic-password -w``
    answers with hex for any stored value that is not pure printable ASCII, and
    the session JSON is indented (it carries newlines), so a raw value would
    come back hex-encoded and fail to parse; base64 is printable, so it reads
    back verbatim. The command is fed over ``security -i``'s stdin rather than
    argv, so the tokens and the key passphrase are not visible to other local
    users via ``ps`` while the entry is written -- which matters because saving
    happens on every token refresh, not just at login.
    """
    if not session.authenticated:
        raise KeychainError("refusing to save an empty session")
    runner = runner or default_runner
    payload = base64.b64encode(session.to_json().encode("utf-8")).decode("ascii")
    command = f"add-generic-password -U -s {SERVICE} -a {ACCOUNT} -w {payload}\n"
    code, _ = runner(["-i"], command)
    if code != 0:
        raise KeychainError(
            f"the macOS Keychain refused the session (security exited {code})"
        )


def read(*, runner: Runner | None = None) -> Session | None:
    """Read the session back, or return None when the entry is absent."""
    runner = runner or default_runner
    try:
        code, out = runner(
            ["find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"], None
        )
    except Exception as exc:
        raise KeychainError(f"the macOS Keychain is unavailable ({exc})") from exc
    if code != 0:
        return None
    out = out.strip()
    if not out:
        return None
    try:
        raw = base64.b64decode(out, validate=True).decode("utf-8")
    except Exception as exc:
        raise KeychainError(
            "the Keychain entry is not a valid stored session; log in again"
        ) from exc
    return Session.from_json(raw)


def delete(*, runner: Runner | None = None) -> bool:
    """Delete the session entry. Returns True when the entry was there.

    An absent entry (exit code 44) returns False. Every other nonzero code --
    a permissions failure, a locked keychain, an unavailable login keychain --
    is a failure, not an absence, and raises, so a caller never reads a failed
    clear as a successful one.
    """
    runner = runner or default_runner
    try:
        code, _ = runner(["delete-generic-password", "-s", SERVICE, "-a", ACCOUNT], None)
    except Exception as exc:
        raise KeychainError(f"the macOS Keychain is unavailable ({exc})") from exc
    if code == 0:
        return True
    if code == _NOT_FOUND:
        return False
    raise KeychainError(
        f"the macOS Keychain refused the deletion (security exited {code})"
    )
