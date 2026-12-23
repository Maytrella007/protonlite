# Add an optional SimpleLogin client for aliases and forwarding

Install the optional `protonlite[simplelogin]` extra. Supply a SimpleLogin
API key independently of the Proton account session. Keep the key in the
trusted application.

```python
from protonlite.simplelogin import API

aliases = API(simplelogin_api_key)
page = aliases.list_aliases(page=0)
mailboxes = aliases.list_forwarding_mailboxes()
```

Confirm the exact alias and destinations before changing forwarding. A mailbox
must be verified. `set_alias_mailboxes` replaces the entire set. Alias deletion
requires both an ID and matching address. Creating a reverse alias sends no mail.
The operation registry describes permissions for hosts. The calling application
must enforce them.

Creating a custom alias selects forwarding destinations and requires the
forwarding grant. If a destination change cannot be confirmed, inspect the
current alias or default mailbox before retrying. The write may have succeeded.

See the [SimpleLogin API documentation](https://github.com/simple-login/app/blob/master/docs/api.md)
for the alias and mailbox response formats.
