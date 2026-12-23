"""SimpleLogin client. Install the simplelogin extra for HTTP transport."""

import json
import re

LIMIT = 1024 * 1024
STATS = ("nb_alias", "nb_forward", "nb_block", "nb_reply")
ALIAS = ("id", "email", "name", "enabled", "note", "mailboxes", *STATS[1:])
MAILBOX = ("id", "email", "verified", "default", "nb_alias")
CONTACT = ("id", "contact", "reverse_alias", "reverse_alias_address", "block_forward")
TOOLS = {}


def operation(permission="read"):
    def register(fn):
        TOOLS[fn.__name__] = permission
        return fn

    return register


def fields(row, keys):
    if not isinstance(row, dict):
        raise ValueError("Invalid SimpleLogin response.")
    result = {key: row[key] for key in keys if key in row}
    if "mailboxes" in result:
        result["mailboxes"] = [fields(box, MAILBOX) for box in result["mailboxes"]]
    return result


def number(value, minimum=1):
    if type(value) is not int or not minimum <= value < 2**63:
        raise ValueError()
    return value


def address(value):
    if not re.fullmatch(r'[^\s@<>,;:"]{1,64}@[^\s@<>,;:"]{1,253}', value):
        raise ValueError()
    return value


def _record(row, keys, *, expected_id=None):
    result = fields(row, keys)
    ident = number(result.get("id"))
    if expected_id is not None and ident != expected_id:
        raise ValueError("Unexpected SimpleLogin record.")
    return result


def _check_destinations(alias, expected):
    actual = [number(box.get("id")) for box in alias.get("mailboxes", [])]
    if sorted(actual) != sorted(expected):
        raise ValueError("Forwarding destinations unconfirmed. Inspect the alias before retrying.")
    return alias


class API:
    def __init__(self, key):
        if not isinstance(key, str) or not key.strip() or "\r" in key or "\n" in key:
            raise ValueError("Expected a SimpleLogin API key.")
        self.key = key

    def request(self, method, path, body=None, **params):
        import httpx

        with httpx.Client(trust_env=False, follow_redirects=False, timeout=12) as client:
            with client.stream(
                method,
                "https://app.simplelogin.io/api/" + path,
                headers={"Authentication": self.key},
                params=params,
                json=body,
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise RuntimeError(f"SimpleLogin returned HTTP {response.status_code}")
                buf = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    buf.extend(chunk)
                    if len(buf) > LIMIT:
                        raise ValueError()
                if self.key.encode() in buf:
                    raise ValueError()
                return json.loads(buf) if buf else {}

    @operation()
    def simplelogin_stats(self) -> dict[str, object]:
        """Get alias, forwarded, blocked and reply counts."""
        data = self.request("GET", "stats")
        return {key: number(data[key], 0) for key in STATS}

    @operation()
    def list_aliases(self, query: str = "", page: int = 0) -> dict[str, object]:
        """List or search SimpleLogin aliases and counts, 20 per page starting at zero."""
        rows = self.request(
            "POST" if query else "GET",
            "v2/aliases",
            {"query": query} if query else None,
            page_id=number(page, 0),
        )
        return {"aliases": [fields(row, ALIAS) for row in rows["aliases"]]}

    @operation()
    def alias_options(self) -> dict[str, object]:
        """Get custom alias suffixes and their signed_suffix values for create_custom_alias."""
        data = self.request("GET", "v5/alias/options")
        return {
            "can_create": data["can_create"],
            "suffixes": [
                fields(row, ("suffix", "signed_suffix", "is_custom", "is_premium"))
                for row in data["suffixes"]
            ],
        }

    @operation()
    def list_forwarding_mailboxes(self) -> dict[str, object]:
        """List SimpleLogin forwarding destinations and verification status."""
        rows = self.request("GET", "v2/mailboxes")["mailboxes"]
        return {"mailboxes": [fields(row, MAILBOX) for row in rows]}

    @operation()
    def list_reverse_aliases(self, alias_id: int, page: int = 0) -> dict[str, object]:
        """List contacts and reverse addresses for an alias. Pages start at zero."""
        data = self.request("GET", f"aliases/{number(alias_id)}/contacts", page_id=number(page, 0))
        return {"contacts": [fields(row, CONTACT) for row in data["contacts"]]}

    @operation("write")
    def create_random_alias(self, note: str = "") -> dict[str, object]:
        """Create a random alias using SimpleLogin's default mailbox and settings."""
        return _record(self.request("POST", "alias/random/new", {"note": note}), ALIAS)

    def verified(self, mailbox_ids):
        if not isinstance(mailbox_ids, list) or not mailbox_ids:
            raise ValueError()
        mailbox_ids = [number(i) for i in mailbox_ids]
        if len(set(mailbox_ids)) != len(mailbox_ids):
            raise ValueError()
        valid = {
            number(row.get("id"))
            for row in self.list_forwarding_mailboxes()["mailboxes"]
            if row.get("verified") is True
        }
        if not set(mailbox_ids).issubset(valid):
            raise ValueError()
        return mailbox_ids

    @operation("forwarding")
    def create_custom_alias(
        self, prefix: str, signed_suffix: str, mailbox_ids: list[int], note: str = ""
    ) -> dict[str, object]:
        """Create an alias using a signed suffix and verified forwarding destinations."""
        if not prefix.strip() or not signed_suffix:
            raise ValueError()
        data = dict(
            alias_prefix=prefix,
            signed_suffix=signed_suffix,
            mailbox_ids=self.verified(mailbox_ids),
            note=note,
        )
        result = _record(self.request("POST", "v3/alias/custom/new", data), ALIAS)
        return _check_destinations(result, data["mailbox_ids"])

    @operation("write")
    def set_alias_enabled(self, alias_id: int, enabled: bool) -> dict[str, object]:
        """Enable or disable an alias. Check current state before toggling once."""
        path = f"aliases/{number(alias_id)}"
        current = _record(self.request("GET", path), ALIAS, expected_id=alias_id)["enabled"]
        if type(enabled) is not bool or type(current) is not bool:
            raise ValueError()
        if current != enabled and self.request("POST", path + "/toggle")["enabled"] is not enabled:
            raise ValueError()
        return {"id": alias_id, "enabled": enabled}

    @operation("write")
    def create_reverse_alias(self, alias_id: int, contact: str) -> dict[str, object]:
        """Get or create a reverse address for one bare contact email. Sends no mail."""
        return _record(
            self.request(
                "POST",
                f"aliases/{number(alias_id)}/contacts",
                {"contact": address(contact)},
            ),
            (*CONTACT, "existed"),
        )

    @operation("forwarding")
    def add_forwarding_mailbox(self, email: str) -> dict[str, object]:
        """Add a forwarding mailbox. SimpleLogin sends a verification email."""
        return _record(self.request("POST", "mailboxes", {"email": address(email)}), MAILBOX)

    @operation("forwarding")
    def set_alias_mailboxes(self, alias_id: int, mailbox_ids: list[int]) -> dict[str, object]:
        """Replace all forwarding destinations of one alias with verified mailbox IDs."""
        path = f"aliases/{number(alias_id)}"
        expected = self.verified(mailbox_ids)
        self.request("PATCH", path, {"mailbox_ids": expected})
        result = _record(self.request("GET", path), ALIAS, expected_id=alias_id)
        return _check_destinations(result, expected)

    @operation("forwarding")
    def set_default_forwarding_mailbox(self, mailbox_id: int) -> dict[str, object]:
        """Make a verified mailbox the default destination for future aliases."""
        self.verified([mailbox_id])
        self.request("PUT", f"mailboxes/{number(mailbox_id)}", {"default": True})
        rows = self.list_forwarding_mailboxes()["mailboxes"]
        defaults = [number(row.get("id")) for row in rows if row.get("default") is True]
        if defaults != [mailbox_id]:
            raise ValueError("Default forwarding mailbox unconfirmed.")
        return {"id": mailbox_id, "default": True}

    @operation("delete")
    def delete_alias(self, alias_id: int, confirm_email: str) -> dict[str, object]:
        """Delete one alias after explicit approval of its exact address and ID."""
        path = f"aliases/{number(alias_id)}"
        current = _record(self.request("GET", path), ALIAS, expected_id=alias_id)
        if current.get("email") != address(confirm_email):
            raise ValueError()
        if self.request("DELETE", path).get("deleted") is not True:
            raise ValueError()
        return {"id": alias_id, "deleted": True}
