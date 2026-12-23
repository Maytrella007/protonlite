"""Split vCards for Proton writes and combine their signed and private parts for export."""

from . import crypto
from .contacts import _escape, _CARD_ENCRYPTED, _CARD_ENCRYPTED_SIGNED
from .cardedit import Card, identifier
from .errors import ContactCreateError, ProtonError


def split_vcard(content, *, creating=True):
    card = Card(content, "VCARD")
    if len(card.values("UID")) != 1:
        raise ProtonError("Expected one contact UID.")
    uid = card.values("UID")[0]
    if not uid or not card.values("FN") or card.values("VERSION") not in (["4.0"], ["3.0"]):
        raise ProtonError("Expected vCard with UID, version and name.")
    if len([l for l in card.lines if l]) != len(card.keys) + 2:
        raise ProtonError("Nested contact data is unsupported.")

    def part(lines):
        return "BEGIN:VCARD\r\n" + "\r\n".join(lines) + "\r\nEND:VCARD\r\n"

    public, private = [], []
    creating_v4 = creating and card.values("VERSION") == ["4.0"]
    if creating_v4:
        public.append("VERSION:4.0")
        private.append("VERSION:4.0")
        if not card.values("PRODID"):
            public.append("PRODID:-//protonlite//EN")
    for i, k in card.keys.items():
        line = card.lines[i]
        if k in ("UID", "VERSION"):
            if creating_v4:
                continue
            public.append(line)
            private.append(line)
        elif k in ("PRODID", "FN", "EMAIL"):
            public.append(line)
        else:
            private.append(line)
    if creating_v4:
        public.append("UID:" + uid)
        private.append("UID:" + uid)
    return uid, part(public), part(private) if len(private) > 2 else None


def created_contact_ids(result, count):
    """A successful HTTP response can contain individual contact rejections."""
    if not isinstance(result, dict):
        raise ContactCreateError()
    if result.get("Code") not in (None, 1000, 1001) or result.get("Error"):
        raise ContactCreateError(result.get("Code"))
    rows = result.get("Responses")
    if not isinstance(rows, list) or len(rows) != count:
        raise ContactCreateError()
    ids = [_created_contact_id(row) for row in rows]
    if len(set(ids)) != count:
        raise ContactCreateError()
    return ids


def _created_contact_id(row):
    if not isinstance(row, dict):
        raise ContactCreateError()
    if row.get("Code") not in (None, 1000) or row.get("Error"):
        raise ContactCreateError(row.get("Code"))
    response = row.get("Response")
    if not isinstance(response, dict):
        raise ContactCreateError(row.get("Code"))
    if response.get("Code") not in (None, 1000) or response.get("Error"):
        raise ContactCreateError(response.get("Code"))
    contact = response.get("Contact")
    if not isinstance(contact, dict):
        raise ContactCreateError()
    try:
        return identifier(contact.get("ID"))
    except ProtonError:
        raise ContactCreateError() from None


def merged_vcard(raw, user_keys, *, opener=None):
    """Read signed and legacy cards without imposing the writer's layout."""
    import hashlib

    parts = []
    uids = set()
    for row in raw["Cards"]:
        kind = row["Type"]
        data = row["Data"]
        if kind in (_CARD_ENCRYPTED, _CARD_ENCRYPTED_SIGNED):
            kwargs = {"opener": opener} if opener else {}
            data = crypto.decrypt_text(data, user_keys(), textual=True, **kwargs)
        elif kind not in (0, 2):
            raise ProtonError("Unknown contact card type.")
        card = Card(data, "VCARD")
        if sum(bool(line) for line in card.lines) != len(card.keys) + 2:
            raise ProtonError("Nested contact data is unsupported.")
        uids.update(filter(None, card.values("UID")))
        parts.append(card)
    if not parts or len(uids) > 1:
        raise ProtonError("Missing cards or conflicting contact UIDs.")
    # Auto-saved contacts can lack a UID. Keep it stable without exposing the API ID.
    uid = next(iter(uids), None) or "proton-" + hashlib.sha256(raw["ID"].encode()).hexdigest()
    result = Card("BEGIN:VCARD\r\nEND:VCARD", "VCARD")
    version = next((v for c in parts for v in c.values("VERSION")), "4.0")
    result.extra = ["VERSION:" + version, "UID:" + uid]
    for card in parts:
        result.extra.extend(
            card.lines[i] for i, key in card.keys.items() if key not in ("VERSION", "UID")
        )
    if not any(c.values("FN") for c in parts) and raw.get("Name"):
        result.extra.append("FN:" + _escape(raw["Name"].replace("\r", "")))
    return result.render()
