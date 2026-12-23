# Support opt-in GnuPG session files and atomic private writes

Use a private path such as `session.FINGERPRINT.gpg` for the client's
`session_path`. Replace FINGERPRINT with the full 40- or 64-digit hexadecimal
fingerprint of your encryption key. For the command line, pass `--session PATH`
before the subcommand. The key must be usable by the local GnuPG installation.
The client checks the recipient against GnuPG's `DECRYPTION_KEY` status
before loading a session. Use GnuPG with support for this status and keep the
fingerprint in the filename when moving an encrypted session.
Unattended use requires an available agent. Keep backups and key material private.

Encryption is opt-in. The suffix selects the format. Renaming an existing JSON
file does not encrypt it. GnuPG errors stop the operation without falling back
to a plaintext write.
