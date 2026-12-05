"""The ``login`` command, played end to end against the scripted server."""

from __future__ import annotations

import argparse
import sys

import pytest

from protonlite import cli

INFO = ("POST", "/auth/v4/info")
TWO_FA = ("POST", "/auth/v4/2fa")
KEYS = [("GET", "/core/v4/keys/salts"), ("GET", "/core/v4/users"), ("GET", "/core/v4/addresses")]


class _Stdin:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _run(monkeypatch, tmp_path, answers, *, tty=True, token=""):
    asked = []

    def fake_input(prompt=""):
        asked.append(prompt)
        return answers.pop(0)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    monkeypatch.setattr(sys, "stdin", _Stdin(tty))
    args = argparse.Namespace(
        user="me@proton.me", session=str(tmp_path / "session.json"),
        verification_token=token, totp_code="",
    )
    return cli._cmd_login(args), asked


def test_verification_then_totp_signs_in_with_the_token_spent_once(
    make_server, monkeypatch, tmp_path, capsys
):
    server = make_server()

    status, asked = _run(monkeypatch, tmp_path, ["", "123456"])

    assert status == 0
    assert server.log == [
        INFO, ("POST", "/auth/v4", None),
        INFO, ("POST", "/auth/v4", "tok-1"), TWO_FA,
        *KEYS,
    ]
    assert server.accepted == ["tok-1"]
    assert "logged in as me@proton.me" in capsys.readouterr().out
    assert len(asked) == 2


def test_a_spent_token_given_by_hand_leads_to_a_fresh_link(
    make_server, monkeypatch, tmp_path, capsys
):
    server = make_server(spent=("old",))

    status, _ = _run(monkeypatch, tmp_path, ["", "123456"], token="old")

    out = capsys.readouterr().out
    assert status == 0
    assert server.log == [
        INFO, ("POST", "/auth/v4", "old"),
        INFO, ("POST", "/auth/v4", None),
        INFO, ("POST", "/auth/v4", "tok-1"), TWO_FA,
        *KEYS,
    ]
    assert "did not accept that verification" in out
    assert server.web_url("tok-1") in out
    assert server.accepted == ["tok-1"]


def test_a_spent_token_without_a_terminal_exits_cleanly(
    make_server, monkeypatch, tmp_path, capsys
):
    server = make_server(spent=("old",))

    status, asked = _run(monkeypatch, tmp_path, [], tty=False, token="old")

    assert status == 1
    assert server.log == [INFO, ("POST", "/auth/v4", "old")]
    assert "did not accept that verification" in capsys.readouterr().out
    assert asked == []


def test_a_wrong_code_ends_the_login_and_drops_the_session(
    make_server, monkeypatch, tmp_path
):
    server = make_server()

    status, _ = _run(monkeypatch, tmp_path, ["", "000000"])

    assert status == 1
    assert server.log[-2:] == [TWO_FA, ("DELETE", "/auth/v4")]
