<!-- mcp-name: io.github.Maytrella007/protonlite -->

# protonlite

A small, dependency-light **Python** client and API for **Proton Mail** (ProtonMail) --
Mail, Calendar, Contacts and Drive, with no Proton Mail Bridge and no paid plan. A companion
**MCP server** ([protonlite-mcp](https://github.com/Maytrella007/protonlite-mcp)) puts the
same account in the hands of an agent (Claude Code, Claude Desktop, Cursor).

Proton has no IMAP or SMTP. The official way in is Proton Mail Bridge, which needs a paid
plan. `protonlite` talks to Proton's web API directly, so it works on a free account, and the
end-to-end crypto is ported from **Proton's own MIT-licensed Go libraries**
([go-srp](https://github.com/ProtonMail/go-srp),
[go-proton-api](https://github.com/ProtonMail/go-proton-api)). It stays MIT-licensed and
dependency-light: just OpenPGP (`PGPy13`, a maintained fork of PGPy), `bcrypt`, `requests` and `python-dateutil`. No CAPTCHA solver, no
computer-vision stack -- a person completes Proton's verification page the same way Proton's
own apps do.

> **Unofficial.** This project is not affiliated with, endorsed by, or supported by Proton AG.
> "Proton", "Proton Mail", "Proton Calendar" and "Proton Drive" are trademarks of Proton AG.
> It talks to a private, undocumented API that can change at any time, and using it may be
> subject to Proton's terms of service. Use it at your own risk, on accounts you own.

## What it does

- **Mail** -- read the inbox and any folder, decrypt messages (HTML flattened to text),
  search, send (plain or HTML, attachments, replies in-thread, scheduled), save drafts,
  mark read/unread, trash/delete, labels and folders, empty trash, storage usage.
- **Calendar** -- read the agenda, create / edit / cancel events, send invitations, RSVP.
- **Contacts** -- read, create, edit and delete contacts (signed/encrypted vCards).
- **Drive** -- list, download, upload (encrypted), move, rename, trash, and create public
  share links.

All of it is end-to-end: keys are unlocked locally with the account password and messages,
events, contacts and files are decrypted on your machine.

## Install

```bash
pip install protonlite
```

Requires Python 3.10+.

## Quickstart

```python
import os
import datetime as dt

from protonlite import ProtonMail

# --- Signing in -------------------------------------------------------------
# The recommended way is the CLI `protonlite login`, which reads the password
# with getpass so it never lives in a script. For automation, read it from the
# environment rather than hard-coding it. Proton usually asks a human to
# complete a verification page; pass verification_prompt= a callable that is
# handed the challenge and returns once a person has finished it, which keeps
# the sign-in on one handshake (see "Signing in" below). Sign in each account
# once; every login saves its own session file.
ProtonMail.login(
    "you@proton.me",
    password=os.environ["PROTON_PASSWORD"].encode(),
    session_path="you@proton.me.json",
)

# --- More than one account --------------------------------------------------
# Reopen each saved session independently -- no password needed. The two
# clients are fully independent mailboxes.
client  = ProtonMail.from_session(session_path="you@proton.me.json")    # personal
client1 = ProtonMail.from_session(session_path="work@proton.me.json")   # work
# (after a CLI `protonlite login`, ProtonMail.for_account("work") finds it by name)
print(client.addresses()[0]["Email"], "/", client1.addresses()[0]["Email"])

# --- Mail -------------------------------------------------------------------
for msg in client.list_messages(unread_only=True):
    print(msg.time, msg.sender.address, msg.subject)
full = client.read_message(msg.id)
print(full.text)                                  # HTML flattened to prose
client.send(to=["friend@example.com"], subject="Hi", body="Hello")
client1.send(to=["teammate@work.com"], subject="Hi from work", body="Hello")

# --- Calendar ---------------------------------------------------------------
cal_id = client.list_calendars()[0]["ID"]
begins = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
event = client.create_event(cal_id, summary="Demo",
                            start=begins, end=begins + dt.timedelta(hours=1))
for ev in client.list_events(cal_id, start=int(begins.timestamp()) - 3600,
                             end=int(begins.timestamp()) + 86400):
    print(dt.datetime.fromtimestamp(ev.start, dt.timezone.utc), ev.title)
client.delete_event(cal_id, event["id"])

# --- Contacts ---------------------------------------------------------------
cid = client.create_contact(name="Ada Lovelace", emails=["ada@example.com"])
for row in client.list_contact_emails():
    print(row["name"], row["email"])
client.delete_contacts([cid])

# --- Drive ------------------------------------------------------------------
drive = client.drive()
with open("report.pdf", "rb") as fh:
    drive.upload("", "report.pdf", fh.read(), "application/pdf")
for entry in drive.list_folder(""):
    print(entry["name"], entry["type"])
link = drive.share_link("report.pdf")
print(link["url"])                                # https://drive.proton.me/urls/...#password
```

### Command line

A small CLI covers the mail basics:

```bash
protonlite login --user you@proton.me
protonlite unread
protonlite read <message-id>
protonlite send --to friend@example.com --subject "Hi" --body "Hello"
```

## Signing in

Proton logins from a server almost always trigger a human-verification page (hCaptcha). The
login flow surfaces that URL so a person can complete it in a browser; `protonlite` never
solves it and never asks for a password over any channel but your own code.

The check is answered on the handshake that asked for it. `verification_prompt=` takes a
callable that is handed the `HumanVerificationRequired`, shows its `web_url`, and returns
once the person is done; the token then goes back where it was issued. `verification_token=`
is the other way in, for a caller returning in a separate run; Proton was measured accepting
a token on a later handshake, so that path works too, it just costs a second handshake. The
challenge carries `expires_at`, worth showing to whoever is completing the page: a check
finished after it raises `VerificationExpired` rather than sending a token Proton has let go
of. Note the two clocks, which are far apart: that token measured 1799 seconds, while a round
inside Proton's own widget expired after about ninety. The account
password is used only to derive keys locally -- it is never stored; the saved session holds
OAuth-style tokens and the derived key passphrase, nothing more. Two-factor (TOTP) is
supported.

## Where the session is stored

By default the session is a plain file -- `$PROTONLITE_SESSION`, else
`~/.config/protonlite/session.json` -- written 0600. On macOS you can opt in to
the macOS Keychain (service `protonlite`) instead, which keeps the session out
of a file altogether: pass `--keychain` to `login`, `logout`, `list`, `read` or
`send`, or `storage="keychain"` from Python. The Keychain entry holds the same
fields the file holds -- uid, tokens, username and the salted key passphrase --
and never the account password. It is stored base64-encoded and written through
`security -i` on stdin, so the session and its tokens never appear in the
command line while it is saved (which happens on every token refresh, not just
at login).

Each command reads the one medium you choose and does not silently fall back to
the other, so a stale entry in one can never stand in for the other and send a
command as the wrong account. `protonlite logout` revokes the session at Proton
and clears the chosen medium -- deleting the Keychain entry, or overwriting the
file with an empty session -- even if the server-side revoke fails. The plain
file is the default everywhere, so the documented login-then-read flow behaves
the same on macOS and Linux; `ProtonMail.login(..., storage="keychain")` /
`ProtonMail.from_session(..., storage="keychain")` choose the Keychain from
Python when you want it.

Proton's **two-password mode**, where signing in and decrypting use different passwords, is
supported as well. `ProtonMail.login` reads the mode Proton reports and asks for the mailbox
password only when the account is in it: pass `mailbox_password=b"..."`, or `mailbox_prompt=`
a callable that returns it, which the CLI wires to a hidden prompt. That password derives the
key passphrase and is not stored either. A login that cannot unlock the keys raises
`MailboxPasswordRequired`, writes no session file, leaves an earlier working one untouched,
and closes the half-open session at Proton rather than leaving it listed as a signed-in
device.

## MCP server

The **MCP server** built on this library lives in its own package and repo,
[protonlite-mcp](https://github.com/Maytrella007/protonlite-mcp), so it installs and
releases on its own. Sign in once with this CLI, then run it:

```bash
pip install protonlite-mcp                     # brings this library along
protonlite login --user you@proton.me          # one-time; saves a session file
PROTONLITE_SESSION=~/you@proton.me.json protonlite-mcp
```

It exposes 18 tools over Mail, Calendar, Contacts and Drive, never takes a password (it
reuses the saved session), returns other people's content wrapped as untrusted data, and
gates sending behind a recipient allowlist plus an optional confirmation rule that only a
person can set. Its README covers the client wiring and that send policy.

`pip install "protonlite[mcp]"` is an alias of that package, and once it is installed
`protonlite mcp` and `protonlite policy ...` keep working as aliases of `protonlite-mcp`
and `protonlite-mcp policy ...`.

For a send gate an agent can never reach -- a fail-closed human-approval hook on every
send -- use [hermes-proton](#related) below.

## Status and limits

The write paths (Drive upload, calendar event creation, share links) were reverse-engineered
from Proton's Go and web clients and verified against live accounts, but the API is
undocumented and may change. Calendar key generation shells out to `gpg` (Proton requires an
Ed25519 key that `PGPy` cannot generate). Bug reports and PRs welcome.

## Related

- [protonlite-mcp](https://github.com/Maytrella007/protonlite-mcp) -- the MCP server built on
  this library, for Claude Code, Claude Desktop, Cursor and any other MCP client.
- [hermes-proton](https://github.com/Maytrella007/hermes-proton) -- a Proton plugin for the
  [Hermes Agent](https://github.com/NousResearch/hermes-agent), with a recipient allowlist and
  a fail-closed human-approval gate on every send.

## License

MIT. See [LICENSE](LICENSE).
