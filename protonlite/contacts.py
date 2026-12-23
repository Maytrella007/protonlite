"""Reading Proton Contacts: decrypt the vCards, pull out the useful fields.

A contact is one or more vCard "cards", the same Type/Data/Signature shape as a
calendar event. The cards are encrypted and/or signed to the account's *user*
key (not an address key), so crypto.decrypt_text with the user keyring opens
them. Names, emails and notes are written by whoever the contact was saved from
(often auto-saved from an incoming mail), so a caller treats them as untrusted.
"""

from __future__ import annotations

import os
import uuid
import warnings
from dataclasses import dataclass, field

from . import crypto, send as _send
from .cardedit import Card, _head
from .errors import ProtonError

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import pgpy
    from pgpy.constants import CompressionAlgorithm

# Proton's contact card types match the calendar enum.
_CARD_ENCRYPTED = 1
_CARD_ENCRYPTED_SIGNED = 3


@dataclass
class Contact:
    id: str = ""
    name: str = ""
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    org: str = ""
    title: str = ""
    note: str = ""


def _unfold(vcard: str) -> list[str]:
    """Undo vCard line folding (a continuation line starts with a space/tab)."""
    lines: list[str] = []
    for raw in vcard.replace("\r\n", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    return lines


def _unescape(value: str) -> str:
    out: list[str] = []
    i = 0
    specials = {"n": "\n", "N": "\n", ",": ",", ";": ";", "\\": "\\"}
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            out.append(specials.get(value[i + 1], value[i + 1]))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_vcard(vcard: str) -> dict:
    """Pull FN, EMAIL(s), TEL(s), ORG, TITLE, NOTE out of a vCard body."""
    found: dict = {"emails": [], "phones": []}
    for line in _unfold(vcard):
        if ":" not in line or line.startswith("BEGIN") or line.startswith("END"):
            continue
        try:
            head, key = _head(line)
        except ProtonError:
            continue  # best-effort reads tolerate a malformed parameter
        value = _unescape(line[len(head) + 1:].strip())
        if not value:
            continue
        if key == "FN":
            found["name"] = value
        elif key == "EMAIL":
            if value not in found["emails"]:
                found["emails"].append(value)
        elif key == "TEL":
            if value not in found["phones"]:
                found["phones"].append(value)
        elif key == "ORG":
            found["org"] = value.replace(";", " ").strip()
        elif key == "TITLE":
            found["title"] = value
        elif key == "NOTE":
            found["note"] = value
    return found


def _escape(value: str) -> str:
    return (
        value.replace("\\", "\\\\").replace("\n", "\\n").replace(",", "\\,").replace(";", "\\;")
    )


def build_contact_cards(
    *,
    name: str,
    emails: list[str] | None = None,
    phones: list[str] | None = None,
    org: str = "",
    title: str = "",
    note: str = "",
    uid: str = "",
) -> tuple[str, str | None]:
    """Split a contact into (signed vCard, private vCard or None).

    Proton only allows a few fields (FN, EMAIL, ...) in the cleartext/signed card
    and rejects the rest ("Field not allowed in ... signed vCard"), so TEL, ORG,
    TITLE and NOTE go in a second vCard that is encrypted. Both carry the same UID.
    """
    uid = uid or "protonlite-" + str(uuid.uuid4())
    signed = ["BEGIN:VCARD", "VERSION:4.0", "PRODID:-//protonlite//EN"]
    if name:
        signed.append(f"FN:{_escape(name)}")
    for i, email in enumerate(emails or [], start=1):
        signed.append(f"item{i}.EMAIL;PREF={i}:{email.strip()}")
    signed += [f"UID:{uid}", "END:VCARD"]
    signed_vcard = "\r\n".join(signed) + "\r\n"

    private: list[str] = []
    for phone in phones or []:
        private.append(f"TEL:{phone.strip()}")
    if org:
        private.append(f"ORG:{_escape(org)}")
    if title:
        private.append(f"TITLE:{_escape(title)}")
    if note:
        private.append(f"NOTE:{_escape(note)}")
    private_vcard = None
    if private:
        private_vcard = "\r\n".join(["BEGIN:VCARD", "VERSION:4.0", *private, f"UID:{uid}", "END:VCARD"]) + "\r\n"
    return signed_vcard, private_vcard


def _detached_sig(text: str, bundle) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with crypto.unlocked(bundle) as key:
            return str(key.sign(text))


def _encrypt_to_user(text: str, bundle) -> str:
    """Armored PGP message encrypting *text* to the account's user key."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        message = pgpy.PGPMessage.new(text, format="u", compression=CompressionAlgorithm.Uncompressed)
        return str(_send._encrypt_with(bundle.armored, message, os.urandom(32)))


def make_cards(signed_vcard: str, private_vcard: str | None, user_bundle) -> list[dict]:
    """The API cards for a contact: a SIGNED card, plus an ENCRYPTED+SIGNED one."""
    cards = [{"Type": 2, "Data": signed_vcard, "Signature": _detached_sig(signed_vcard, user_bundle)}]
    if private_vcard:
        cards.append(
            {
                "Type": 3,
                "Data": _encrypt_to_user(private_vcard, user_bundle),
                "Signature": _detached_sig(private_vcard, user_bundle),
            }
        )
    return cards


def read_contact(raw: dict, user_bundles, *, strict=False) -> Contact:
    """Decrypt a contact's cards and merge the vCard fields into one Contact."""
    user_bundles = list(user_bundles)
    contact = Contact(id=raw.get("ID", ""), name=raw.get("Name", ""))
    for card in raw.get("Cards", []):
        data = card.get("Data", "")
        if card.get("Type") in (_CARD_ENCRYPTED, _CARD_ENCRYPTED_SIGNED):
            try:
                data = crypto.decrypt_text(data, user_bundles, textual=True)
            except ProtonError:
                if strict:
                    raise
                continue
        fields = parse_vcard(data)
        if fields.get("name"):
            contact.name = fields["name"]
        for email in fields["emails"]:
            if email not in contact.emails:
                contact.emails.append(email)
        for phone in fields["phones"]:
            if phone not in contact.phones:
                contact.phones.append(phone)
        for attr in ("org", "title", "note"):
            if fields.get(attr):
                setattr(contact, attr, fields[attr])
    return contact


def _set_entries(card, key, values):
    """Keep group names and parameters attached to retained emails and phones."""
    from collections import defaultdict, deque

    indices = [i for i, prop in card.keys.items() if prop == key]
    lines = [card.lines[i] for i in indices]
    # Match unchanged entries before assigning spare slots to new values.
    # Otherwise deleting the first email gives the second email its label.
    slots = defaultdict(deque)
    for pos, value in enumerate(card.values(key)):
        slots[_unescape(value)].append(pos)
    matches = [slots[v].popleft() if slots[v] else None for v in values]
    used = set(matches)
    spare = (line for pos, line in enumerate(lines) if pos not in used)
    for pos, match in enumerate(matches):
        if match is not None:
            line = lines[match]
        else:
            head, _ = _head(next(spare, key + ":"))
            line = f"{head}:{_escape(values[pos])}"
            if any(ch in line for ch in ("\r", "\n", "\0")):
                raise ProtonError("Invalid property value.")
        if pos < len(indices):
            card.lines[indices[pos]] = line
        else:
            card.extra.append(line)
    for index in indices[len(values) :]:
        card.lines[index] = ""


def edit_cards(
    raw, bundles, *, name=None, emails=None, phones=None, org=None, title=None, note=None
):
    """Patch existing signed and private cards. Never put a private field in the public card."""
    cards = {}
    for row in raw["Cards"]:
        kind = row["Type"]
        if kind not in (2, 3) or kind in cards:
            raise ProtonError("Unsupported or ambiguous card layout.")
        data = row["Data"]
        if kind == 3:
            data = crypto.decrypt_text(data, bundles, textual=True)
        cards[kind] = Card(data, "VCARD")
    if 2 not in cards or len(cards[2].values("UID")) != 1:
        raise ProtonError("Missing signed contact UID.")
    uid = cards[2].values("UID")[0]
    if not uid or (3 in cards and cards[3].values("UID") != [uid]):
        raise ProtonError("Conflicting contact UIDs.")
    if 3 not in cards and any((phones, org, title, note)):
        version = (cards[2].values("VERSION") or ["4.0"])[0]
        cards[3] = Card(f"BEGIN:VCARD\r\nVERSION:{version}\r\nUID:{uid}\r\nEND:VCARD", "VCARD")
    for key, values, kind in [
        ("FN", name, 2),
        ("EMAIL", emails, 2),
        ("TEL", phones, 3),
        ("ORG", org, 3),
        ("TITLE", title, 3),
        ("NOTE", note, 3),
    ]:
        if values is None:
            continue
        if any(c.values(key) for k, c in cards.items() if k != kind):
            raise ProtonError("Unexpected property placement. Refusing a lossy edit.")
        if kind in cards:
            if key in ("EMAIL", "TEL"):
                if not isinstance(values, (list, tuple)) or any(
                    not isinstance(v, str) for v in values
                ):
                    raise ProtonError("Expected a list of contact values.")
                _set_entries(cards[kind], key, [v for v in values if v])
            elif len(cards[kind].values(key)) > 1:
                raise ProtonError("Ambiguous property. Edit the full vCard instead.")
            else:
                cards[kind].set(key, [_escape(values)] if values else [])
    return cards[2].render(), cards[3].render() if 3 in cards else None
