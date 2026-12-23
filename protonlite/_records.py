"""Checks for identifiers and per-item API results."""

import re

from .errors import ProtonError


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_=-]{1,512}", value):
        raise ProtonError("Invalid provider identifier.")
    return value


def batch_success(payload, count):
    if (
        not isinstance(payload, dict)
        or payload.get("Error")
        or payload.get("Code") not in (None, 1000, 1001)
    ):
        raise ProtonError("Unconfirmed batch result.")
    replies = payload.get("Responses")
    if "Responses" not in payload and payload.get("Code") == 1000:
        return
    if (
        not isinstance(replies, list)
        or not replies
        or len(replies) != count
        or any(
            not isinstance(r, dict)
            or r.get("Error")
            or r.get("Code") not in (None, 1000)
            or not isinstance(r.get("Response"), dict)
            or r["Response"].get("Error")
            or r["Response"].get("Code") != 1000
            for r in replies
        )
    ):
        raise ProtonError("Incomplete change. Inspect provider state before retrying.")
