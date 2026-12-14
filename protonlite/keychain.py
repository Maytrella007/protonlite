"""macOS Keychain storage for the Proton session.

The Keychain holds the same fields the plain-file session holds -- uid, tokens,
username and the salted key passphrase -- never the account password. It is the
storage medium only; the session model lives in :mod:`protonlite.api`.

``security`` is driven through an injectable runner so tests run offline and
never touch the real keychain. ``default_runner`` calls the real CLI.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any, Callable

from .api import Session
from .errors import ProtonError

SERVICE = "protonlite"
ACCOUNT = "default"

#: Returns (returncode, stdout). Injectable for tests.
Runner = Callable[[list[str]], "tuple[int, str]"]


def default_runner(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        ["security", *args],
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
    """Write the session to the Keychain, replacing any previous entry."""
    if not session.authenticated:
        raise KeychainError("refusing to save an empty session")
    runner = runner or default_runner
    code, _ = runner([
        "add-generic-password", "-U",
        "-s", SERVICE, "-a", ACCOUNT,
        "-w", session.to_json(),
    ])
    if code != 0:
        raise KeychainError(
            f"the macOS Keychain refused the session (security exited {code})"
        )


def read(*, runner: Runner | None = None) -> Session | None:
    """Read the session back, or return None when the entry is absent."""
    runner = runner or default_runner
    try:
        code, out = runner(["find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"])
    except Exception as exc:
        raise KeychainError(f"the macOS Keychain is unavailable ({exc})") from exc
    if code != 0:
        return None
    out = out.strip()
    if not out:
        return None
    return Session.from_json(out)


def delete(*, runner: Runner | None = None) -> bool:
    """Delete the session entry. Returns True when the entry was there."""
    runner = runner or default_runner
    try:
        code, _ = runner(["delete-generic-password", "-s", SERVICE, "-a", ACCOUNT])
    except Exception as exc:
        raise KeychainError(f"the macOS Keychain is unavailable ({exc})") from exc
    return code == 0
