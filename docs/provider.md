# Expose a scoped Python provider for a single Proton account

The provider runs in-process with one trusted application policy per account.
Serialize requests per instance and keep credentials, user IDs, session paths
and grants separate from user-controlled arguments.

```python
from protonlite_provider.provider import ProtonProvider

policy = {
    "user_id": approved_user_id,
    "folders": ["INBOX"],
    "blocked_senders": [],
    "services": [],
    "grants": [],
}
account = ProtonProvider.from_session(session_path, policy)
summaries = account.dispatch("mail", {"folder": "INBOX", "limit": 5})
```

Use `from_session` with a private POSIX file to check the account and apply
transport restrictions. The direct constructor accepts an already trusted client.
Only pass operation names and arguments through the dispatcher. The host is
responsible for authorization, redaction, isolation and confirmation of writes.
A caller with direct Python access to the client can bypass the dispatcher.

See `protonlite_provider/scope.py` for grants and `management.py` for the
operations they enable. Calendar access requires a selected calendar ID.
Drive access requires an explicit root such as `Team` or `/`. Child paths are
relative. Recovery and version copies use `ProtonLite Recovery` and
`ProtonLite Versions`. The provider does not migrate folders from other clients.

Mail metadata reads work with the base SDK. For full functionality install the
companion client changes for attachments, reviewed cleanup, contact records,
groups, batch imports, calendar edits, scheduling and Drive. The provider checks
grant dependencies at session setup and checks the batch API before submission.
Use the transport changes to avoid replaying writes after an ambiguous response.

The optional `protect` migration needs GnuPG session support. It removes the
original JSON file after verifying the encrypted copy. Back up important data
before opting into a migration. Read changes again after uncertain writes.
Resource handles and cleanup confirmations belong to one live provider instance.
