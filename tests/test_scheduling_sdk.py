from copy import deepcopy
from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, calendar
from protonlite.cardedit import _snapshot


@pytest.mark.parametrize(
    ("response", "status"), [("accepted", 3), ("declined", 2), ("tentative", 1)]
)
def test_rsvp_checks_and_readback(response, status):
    client = ProtonMail(Mock())
    client.addresses = Mock(return_value=[{"Email": "me@example.org", "Status": 1}])
    client._calendar_keyring = Mock(return_value=object())
    raw = {
        "ID": "e",
        "IsOrganizer": 0,
        "UID": "uid",
        "SharedKeyPacket": "AAAA",
        "SharedEvents": [
            {
                "Type": 2,
                "Data": calendar.vevent(
                    "uid",
                    [("ORGANIZER", "mailto:org@example.org"), ("RRULE", "FREQ=WEEKLY")],
                ),
            }
        ],
        "AttendeesEvents": [{"Type": 3, "Data": "AAAA"}],
        "AttendeesInfo": {
            "Attendees": [{"ID": "person", "Token": "token", "Status": 0}],
            "MoreAttendees": 0,
        },
    }
    card = calendar.vevent("uid", [calendar.attendee_property("me@example.org", "token")])
    client._raw_event = Mock(return_value=raw)
    with patch("protonlite.crypto.decrypt_attachment", return_value=card.encode()):
        for key, value in [
            ("RecurrenceID", 2),
            ("IsOrganizer", 1),
            ("UID", "different"),
        ]:
            changed = dict(raw, **{key: value})
            client._raw_event.return_value = changed
            with pytest.raises(ProtonError):
                client.rsvp_event("cal", "e", "me@example.org", response, _snapshot(changed))
        client._raw_event.return_value = raw
        with pytest.raises(ProtonError):
            client.rsvp_event("cal", "e", "me@example.org", response, "stale")
        client.api.put.assert_not_called()
        updated = deepcopy(raw)
        updated["AttendeesInfo"]["Attendees"][0]["Status"] = status
        client._raw_event.side_effect = [raw, updated]
        assert (
            client.rsvp_event("cal", "e", "me@example.org", response, _snapshot(raw))
            == response.upper()
        )
        assert client.api.put.call_args.args == ("/calendar/v1/cal/events/e/attendees/person",)
        assert client.api.put.call_args.kwargs["json_body"]["Status"] == status
        client._raw_event.side_effect = [raw, raw]
        with pytest.raises(ProtonError):
            client.rsvp_event("cal", "e", "me@example.org", response, _snapshot(raw))


def test_busy_requires_access():
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "BusySchedule": {
            "IsDataAccessible": True,
            "BusyTimeSlots": [{"Start": 1, "End": 3}],
            "More": False,
        }
    }
    assert client.busy_slots("me@example.org", 2, 4) == [(2, 3)]
    assert client.api.get.call_count == 4
    client.api.get.return_value["BusySchedule"]["IsDataAccessible"] = False
    with pytest.raises(ProtonError):
        client.busy_slots("me@example.org", 2, 4)


def test_busy_slots_require_every_page():
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "BusySchedule": {"IsDataAccessible": True, "BusyTimeSlots": [], "More": True}
    }
    with pytest.raises(ProtonError, match="Incomplete"):
        client.busy_slots("user@example.org", 1, 100)
    assert client.api.get.call_count == 50


def test_rsvp_requires_a_token_unique_across_addresses():
    client = ProtonMail(Mock())
    client.addresses = Mock(return_value=[{"Email": "me@example.org", "Status": 1}])
    client._calendar_keyring = Mock()
    card = calendar.vevent(
        "uid",
        [
            ("ORGANIZER", "mailto:org@example.org"),
            calendar.attendee_property("me@example.org", "same"),
            calendar.attendee_property("other@example.org", "same"),
        ],
    )
    raw = {
        "ID": "e",
        "IsOrganizer": 0,
        "UID": "uid",
        "SharedEvents": [{"Type": 2, "Data": card}],
        "Attendees": [{"ID": "person", "Token": "same", "Status": 0}],
    }
    client._raw_event = Mock(return_value=raw)
    with pytest.raises(ProtonError, match="token"):
        client.rsvp_event("cal", "e", "me@example.org", "accepted", _snapshot(raw))
    client.api.put.assert_not_called()


@pytest.mark.parametrize("more", [None, "", 2])
def test_invalid_pagination_cannot_imply_free(more):
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "BusySchedule": {"IsDataAccessible": True, "BusyTimeSlots": [], "More": more}
    }
    with pytest.raises(ProtonError, match="unknown"):
        client.busy_slots("user@example.org", 1, 100)
