"""The CLI's session-medium selection: the plain file by default, Keychain opt-in.

The Keychain used to be the macOS default, which broke the documented
login-then-read flow (the CLI wrote only the Keychain while the library and the
MCP server read only the file). These pin the medium selection so the default
stays the file everywhere and the Keychain is reached only by asking for it.
"""

from __future__ import annotations

import argparse

from protonlite import cli


def _args(**overrides) -> argparse.Namespace:
    base = dict(session=None, file=False, keychain=False)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_file_is_the_default_even_where_the_keychain_exists(monkeypatch):
    # Simulate macOS so the old "Keychain is the macOS default" cannot pass.
    monkeypatch.setattr("protonlite.keychain.keychain_available", lambda: True)
    assert cli._storage(_args()) == "file"


def test_keychain_is_opt_in(monkeypatch):
    monkeypatch.setattr("protonlite.keychain.keychain_available", lambda: True)
    assert cli._storage(_args(keychain=True)) == "keychain"


def test_session_and_file_force_the_file(monkeypatch):
    monkeypatch.setattr("protonlite.keychain.keychain_available", lambda: True)
    assert cli._storage(_args(session="x.json")) == "file"
    assert cli._storage(_args(file=True)) == "file"
    # An explicit file wins even if --keychain was also passed.
    assert cli._storage(_args(file=True, keychain=True)) == "file"


def test_every_session_command_offers_the_storage_flags():
    parser = cli.build_parser()
    required = {
        "login": [],
        "logout": [],
        "list": [],
        "unread": [],
        "read": ["msgid"],
        "send": ["--to", "a@b.c", "--subject", "s"],
    }
    for command, extra in required.items():
        parsed = parser.parse_args([command, *extra, "--keychain"])
        assert parsed.keychain is True, command
        assert parsed.file is False, command
        assert parsed.command == command