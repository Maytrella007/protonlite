"""Resolve an RSVP against the participant record in an existing invitation."""

import base64
import re
from . import crypto
from .cardedit import Card, _head
from .errors import ProtonError


def invitation(raw, bundle, attendee):
    """Match the exact attendee in the stored card to its server-side record."""
    if raw.get("IsOrganizer") != 0 or raw.get("RecurrenceID") is not None:
        raise ProtonError("Expected a series master invitation.")
    organizers, matches = [], []
    other_tokens = set()
    uid = raw.get("UID")
    if not uid:
        raise ProtonError("Missing invitation UID.")
    for item in [*raw["SharedEvents"], *raw.get("AttendeesEvents", [])]:
        data = item["Data"]
        if item["Type"] in (1, 3):
            data = crypto.decrypt_attachment(
                base64.b64decode(raw["SharedKeyPacket"]),
                base64.b64decode(data),
                [bundle],
            ).decode("utf-8")
        elif item["Type"] not in (0, 2):
            raise ProtonError("Unknown invitation format.")
        card = Card(data, "VEVENT")
        if (
            card.values("UID") != [uid]
            or card.values("RECURRENCE-ID")
            or any(v.upper() == "CANCELLED" for v in card.values("STATUS"))
        ):
            raise ProtonError("Inactive or ambiguous invitation.")
        organizers.extend(card.values("ORGANIZER"))
        for index, key in card.keys.items():
            if key != "ATTENDEE":
                continue
            line = card.lines[index]
            head, _ = _head(line)
            params = re.split(r';(?=(?:[^"]*"[^"]*")*[^"]*$)', head)
            tokens = [
                p.split("=", 1)[1].strip('"') for p in params if p.upper().startswith("X-PM-TOKEN=")
            ]
            if line[len(head) + 1 :].casefold() != "mailto:" + attendee.casefold():
                other_tokens.update(tokens)
                continue
            if len(tokens) != 1 or not tokens[0]:
                raise ProtonError("Missing or ambiguous attendee token.")
            matches.append(tokens[0])
    if (
        len(organizers) != 1
        or not re.fullmatch(r"mailto:[^\s@]+@[^\s@]+", organizers[0], re.I)
        or len(matches) != 1
    ):
        raise ProtonError("Expected one organizer and one exact attendee.")
    if matches[0] in other_tokens:
        raise ProtonError("Multiple attendees share this token.")
    info = raw.get("AttendeesInfo") or {}
    if info.get("MoreAttendees"):
        raise ProtonError("Incomplete attendee list.")
    rows = [
        r for r in info.get("Attendees", raw.get("Attendees", [])) if r.get("Token") == matches[0]
    ]
    if len(rows) != 1:
        raise ProtonError("Expected one matching attendee record.")
    return rows[0]
