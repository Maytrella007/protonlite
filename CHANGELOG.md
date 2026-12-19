# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **macOS Keychain session storage, opt-in.** `protonlite login --keychain` --
  and `--keychain` on `logout`, `list`, `read` and `send`, or `storage="keychain"`
  from Python -- keeps the session in the macOS Keychain (service `protonlite`)
  instead of a file. The entry holds the same fields the file holds: uid, tokens,
  username and the salted key passphrase, never the account password. The plain
  file remains the default on every platform, so the login-then-read flow behaves
  the same on macOS and Linux.
- The Keychain payload is base64-encoded and written through `security -i` on
  stdin, so it survives the round trip and never appears in the command line
  while it is saved -- which happens on every token refresh, not just at login.
- Each command reads the single medium it was given and does not fall back to the
  other, so a stale entry in one medium cannot stand in for the other and send a
  command as the wrong account. `protonlite logout` clears the chosen medium even
  when the server-side revoke fails, deleting the Keychain entry or overwriting
  the file with an empty session.

## [0.4.0] - 2026-12-06

### Fixed
- **Proton's verification page is answered on the handshake that asked for it.** The login
  used to raise, let the caller complete the page, and then start the whole sign-in again
  carrying the token, which costs a second SRP handshake for nothing. `login` now takes
  `verification_prompt=`, the same arrangement already used for the authenticator code, and
  settles the check in place: one `/auth/v4/info` where there were two, measured against the
  live service on 2026-12-06.
- **A refused check no longer asks for ever.** Whatever Proton would not accept, the CLI
  cleared the token and went round again, so the reader was sent back to the verification
  page without end; against a server scripted to refuse, one run made nine `/auth/v4`
  attempts and was still going. The library answers at most `verification_rounds` checks,
  two by default, and the CLI retries a token given by hand once before it stops with a
  reason.
- **The token carries the method Proton asked for.** Proton names what it will take, which
  can be a CAPTCHA, an email or an SMS. Every token was labelled `captcha` regardless. Only
  `captcha` has been seen from Proton here, so what it does with a mislabelled token is not
  known; sending back what it named costs nothing and removes the question.
- **A check completed too late says so.** Proton sends the moment the challenge stops
  counting and nothing read it. Two clocks run here and they are far apart: the login token
  measured 1799 seconds, while a round inside Proton's own widget expired after about ninety.
  Finishing after the token's deadline now raises `VerificationExpired` instead of sending a
  token Proton has let go of, and the CLI prints the deadline before it waits.

### Added
- `VerificationExpired`.
- `verification_prompt` and `verification_rounds` on `ProtonMail.login` and `ProtonAPI.login`.
- `verification_method` now defaults to following what Proton offered; passing it still wins.

## [0.3.0] - 2026-12-06

### Added
- **Two-password mode.** `ProtonMail.login` reads the `PasswordMode` Proton reports and, for
  an account whose mailbox password differs from its login password, takes that password
  through the new `mailbox_password` argument or a `mailbox_prompt` callable; the CLI asks
  for it in a hidden prompt. Previously the mode was ignored: the login reported success and
  saved a session whose keys never opened, and the first call that decrypted anything failed
  with `Passphrase was incorrect` from inside the crypto.
- `MailboxPasswordRequired`, raised when such an account offers no mailbox password or one
  that does not unlock its keys.

### Changed
- A login now unlocks the account's primary key before the session reaches the disk, so a
  login that cannot open the keys writes no session file and leaves an earlier working one
  untouched. It also closes the half-open session at Proton instead of leaving it listed as
  a signed-in device.
- `list_events` cuts a window wider than 93 days into slices and merges the answers. Proton
  caps a query that names a `Type` at 93 days and answers HTTP 400 code 2000 beyond it, so
  asking for more than a quarter used to raise.

## [0.2.0] - 2026-12-04

### Changed
- **The MCP server moved to its own package and repo**,
  [protonlite-mcp](https://github.com/Maytrella007/protonlite-mcp), so the server and the
  library install, version and release separately. This package is the library and its CLI
  again; it no longer ships `protonlite_mcp`.
- `pip install "protonlite[mcp]"` still works: the `mcp` extra is now an alias that pulls
  `protonlite-mcp`. The `protonlite mcp` and `protonlite policy ...` commands also still
  work once that package is installed, as aliases of `protonlite-mcp` and `protonlite-mcp
  policy ...`; without it they say which package to install instead of failing on an import.

### Fixed
- The send policy's deprecated `datetime.utcfromtimestamp` calls, which Python 3.12 warns
  about, were replaced with timezone-aware equivalents (in the code that moved).

## [0.1.3] - 2026-10-22

### Added
- Proton Drive write tools on the MCP server: `drive_upload`, `drive_mkdir`,
  `drive_move`, `drive_rename`, `drive_trash`, `drive_share_link` and
  `drive_unshare_link`. The server now exposes 18 tools (was 8). The library
  already supported these operations; this wires them through to MCP clients.
- `drive_share_link` returns a public link whose URL is the whole secret (the
  password rides in the fragment), so its tool description tells an agent to use
  it only for files the person means to share.
- `send_message` now takes `attachments`, a list of local file paths to attach,
  so an agent can download a file with `drive_download` and send it on.
- Send-policy tools the agent can read and change: `email_policy_status`,
  `email_allow` (set a recipient allowlist, open it, or block all sends) and
  `set_send_confirmation` (a soft two-step rule where `confirm=true` sends). The
  server now exposes 18 tools.
- A `protonlite policy` CLI for the **hard** controls a person sets out of band,
  which the agent cannot loosen: `policy show`, `policy ceiling <addrs>` (a
  recipient ceiling the allowlist tool cannot exceed) and `policy require-confirm
  on|off`. When hard confirmation is on (via the CLI or the env vars
  `PROTON_ALLOWED_RECIPIENTS` / `PROTON_REQUIRE_SEND_CONFIRMATION`), `send_message`
  is refused outright for the agent -- the `confirm` argument cannot lift it -- and
  a person sends from the terminal with `protonlite send`.
- `drive_move`/`drive_rename` report the plaintext name (not the opaque link id),
  and `drive_list` labels its size as the encrypted on-disk size, so a size check
  after a round trip does not look like corruption.

## [0.1.2] - 2026-10-22

### Added
- `protonlite mcp` subcommand that runs the MCP server over stdio. It starts the
  same server as the `protonlite-mcp` entry point, so
  `uvx --from "protonlite[mcp]" protonlite mcp` runs it without a local install.
- Listing on the official MCP registry. The README carries an `mcp-name` marker,
  which the registry reads to verify ownership of the PyPI package.

## [0.1.1] - 2026-10-22

### Changed
- SEO metadata. Broadened the PyPI keywords (`protonmail`, `proton-mail`,
  `python`, `mcp`, and more) and reworded the README opening so Proton Mail,
  Python and the MCP server are discoverable on PyPI and GitHub.

## [0.1.0] - 2026-10-22

### Added
- Initial release. A pure-Python Proton Mail, Calendar, Contacts and Drive client
  and CLI that works on a free plan with no Proton Mail Bridge, with the
  end-to-end crypto ported from Proton's MIT-licensed Go libraries.
- Optional MCP server (`pip install "protonlite[mcp]"`) exposing `list_messages`,
  `read_message`, `search_messages`, `send_message`, `calendar`, `contacts`,
  `drive_list` and `drive_download`.

[Unreleased]: https://github.com/Maytrella007/protonlite/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Maytrella007/protonlite/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Maytrella007/protonlite/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Maytrella007/protonlite/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/Maytrella007/protonlite/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Maytrella007/protonlite/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Maytrella007/protonlite/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Maytrella007/protonlite/releases/tag/v0.1.0
