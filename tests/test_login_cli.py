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
    # One handshake, not two: the check is settled on the session that asked for
    # it. Starting the login again presented the token on a handshake it was not
    # issued for, which is what protonlite#1 and #2 report being refused.
    assert server.log == [
        INFO, ("POST", "/auth/v4", None), ("POST", "/auth/v4", "tok-1"), TWO_FA,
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
    # The token given by hand is refused, then one fresh check settles it on the
    # handshake that asked. Two handshakes in all, where it used to take three.
    assert server.log == [
        INFO, ("POST", "/auth/v4", "old"),
        INFO, ("POST", "/auth/v4", None), ("POST", "/auth/v4", "tok-1"), TWO_FA,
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


def test_the_login_does_not_ask_for_ever_when_proton_keeps_refusing(
    make_server, monkeypatch, tmp_path, capsys
):
    """A check Proton will not take ends with an explanation, not another round.

    The old loop cleared the token and started again, so a reader whose token was
    refused was sent back to the page without end. protonlite#2 reports the
    failure happening "repeatedly with fresh verification challenges".
    """
    server = make_server(reject_always=True)
    rounds = {"n": 0}

    def fake_input(prompt=""):
        if prompt.startswith("Press Enter"):
            rounds["n"] += 1
            assert rounds["n"] <= 4, "the login never stopped asking"
        return ""

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    monkeypatch.setattr(sys, "stdin", _Stdin(True))
    args = argparse.Namespace(
        user="me@proton.me", session=str(tmp_path / "session.json"),
        verification_token="", totp_code="",
    )
    assert cli._cmd_login(args) == 1
    out = capsys.readouterr().out
    assert "did not accept" in out
    assert not (tmp_path / "session.json").exists()


def test_the_verification_deadline_is_shown_to_the_reader(
    make_server, monkeypatch, tmp_path, capsys
):
    """Proton sends the moment the check stops counting, so say it.

    Without it a reader opens the page, takes their time, and is told the password
    is wrong. One challenge measured here expired after 64 seconds.
    """
    server = make_server(bind_tokens=True, expires_in=90)
    monkeypatch.setattr("builtins.input", lambda prompt="": "" if prompt.startswith(
        "Press Enter") else server.totp_code)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    monkeypatch.setattr(sys, "stdin", _Stdin(True))
    args = argparse.Namespace(
        user="me@proton.me", session=str(tmp_path / "session.json"),
        verification_token="", totp_code="",
    )
    assert cli._cmd_login(args) == 0
    out = capsys.readouterr().out
    assert "expires in about" in out.lower()
