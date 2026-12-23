"""Edit only named top-level properties, leaving unknown data and nested components intact."""

from __future__ import annotations

import hashlib
import json
import re

from .errors import ProtonError


def _head(line: str) -> tuple[str, str]:
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == ":" and not quoted:
            head = line[:i]
            return head, head.split(";", 1)[0].split(".")[-1].upper()
    raise ProtonError("Malformed property. Refusing to rebuild the card.")


class Card:
    def __init__(self, data: str, component: str):
        if "\x00" in data or "\r" in data.replace("\r\n", ""):
            raise ProtonError("Invalid card text.")
        self.lines = re.sub(r"\n[ \t]", "", data.replace("\r\n", "\n")).split("\n")
        self.keys: dict[int, str] = {}
        stack: list[str] = []
        found = False
        for i, line in enumerate(self.lines):
            if not line:
                continue
            head, key = _head(line)
            value = line[len(head) + 1 :].upper()
            if key == "BEGIN":
                stack.append(value)
                if value == component:
                    if found:
                        raise ProtonError(
                            "Multiple components require an explicit selection."
                        )
                    found = True
            elif key == "END":
                if not stack or stack.pop() != value:
                    raise ProtonError("Mismatched card component.")
                if value == component:
                    self.end = i
            elif stack and stack[-1] == component:
                self.keys[i] = key
        if not found or stack:
            raise ProtonError("Incomplete card.")
        self.extra: list[str] = []

    def values(self, key: str) -> list[str]:
        return [
            self.lines[i][len(_head(self.lines[i])[0]) + 1 :]
            for i, k in self.keys.items()
            if k == key
        ]

    def set(self, key: str, values: list[str], *, reset_params: bool = False) -> None:
        if any("\r" in v or "\n" in v or "\0" in v for v in values):
            raise ProtonError("Invalid property value.")
        indices = [i for i, k in self.keys.items() if k == key]
        for pos, i in enumerate(indices):
            if pos >= len(values):
                self.lines[i] = ""
                continue
            head = key if reset_params else _head(self.lines[i])[0]
            self.lines[i] = f"{head}:{values[pos]}"
        self.extra.extend(f"{key}:{v}" for v in values[len(indices) :])

    def render(self) -> str:
        from .calendar import _fold

        lines = self.lines[: self.end] + self.extra + self.lines[self.end :]
        return "\r\n".join(_fold(line) for line in lines if line) + "\r\n"


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_=-]{1,512}", value):
        raise ProtonError("Invalid provider identifier.")
    return value


def _snapshot(raw: dict) -> str:
    """Detect a changed record before writing. This is a local comparison, not an HTTP ETag."""
    return hashlib.sha256(
        json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _check_snapshot(raw, ident, expected):
    if raw.get("ID", ident) != ident or (
        expected and (not raw.get("ID") or _snapshot(raw) != expected)
    ):
        raise ProtonError("Record changed. Review it again.")
