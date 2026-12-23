from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, calendar


def test_calendar_summary_preserves_series():
    clear = calendar.vevent(
        "series",
        [
            ("SEQUENCE", "3"),
            ("DTSTART;VALUE=DATE", "20260101"),
            ("DTEND;VALUE=DATE", "20260102"),
            ("RRULE", "FREQ=WEEKLY"),
            ('ATTENDEE;CN="a:b"', "mailto:other@example.invalid"),
            ("ORGANIZER", "mailto:original@example.invalid"),
        ],
    )
    private = calendar.vevent("series", [("SUMMARY", "Old"), ("X-CUSTOM", "keep")])
    private = private.replace(
        "END:VEVENT", "BEGIN:VALARM\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\nEND:VEVENT"
    )
    raw = {
        "SharedKeyPacket": "AAAA",
        "FullDay": True,
        "Color": "#ffffff",
        "SharedEvents": [{"Type": 2, "Data": clear}, {"Type": 3, "Data": "AAAA"}],
    }
    client = ProtonMail(Mock())
    client.api.put.return_value = {"Responses": [{"Response": {"Code": 1000}}]}
    member = {"ID": "member", "AddressID": "mine"}
    with (
        patch.object(client, "_raw_event", return_value=raw),
        patch.object(
            client, "_calendar_keyring", return_value=SimpleNamespace(armored="fixture")
        ),
        patch.object(
            client,
            "list_calendars",
            return_value=[{"ID": "cal", "Members": [{"ID": "other"}, member]}],
        ),
        patch.object(client, "addresses", return_value=[{"ID": "mine"}]),
        patch.object(client, "_keys_for_address", return_value=[object()]),
        patch.object(
            calendar.crypto, "decrypt_attachment", return_value=private.encode()
        ),
        patch.object(calendar, "recover_session_key", return_value=object()),
        patch.object(calendar, "detached_signature", return_value="fixture"),
        patch.object(
            calendar, "encrypt_card", return_value=("fixture", "fixture")
        ) as pack,
    ):
        with pytest.raises(ProtonError, match="series times"):
            client.update_event(
                "cal", "id", start=calendar.ical_to_datetime("DTSTART:20261201T120000Z")
            )
        client.api.put.assert_not_called()
        result = client.update_event("cal", "id", summary="Changed")
        assert result["description"] == ""
    body = client.api.put.call_args.kwargs["json_body"]
    assert body["MemberID"] == "member"
    event = body["Events"][0]["Event"]
    assert event["Color"] == raw["Color"]
    edited = event["SharedEventContent"][0]["Data"]
    for line in clear.splitlines():
        assert line in edited
    assert pack.call_args.args[0].strip() == private.replace(
        "SUMMARY:Old", "SUMMARY:Changed"
    )


def test_stale_records_do_not_write():
    client = ProtonMail(Mock())
    with (
        patch.object(client, "_raw_event", return_value={"ID": "e"}),
        patch.object(client, "_calendar_keyring", return_value=None),
        patch.object(client, "list_calendars", return_value=[{"ID": "cal"}]),
    ):
        with pytest.raises(ProtonError):
            client.update_event(
                "cal", "e", summary="changed", expected_snapshot="stale"
            )
        with pytest.raises(ProtonError):
            client.delete_event("cal", "e", expected_snapshot="stale")
    client.api.put.assert_not_called()
    client.api.post.assert_not_called()


def test_raw_calendar_edits_round_trip():
    client = ProtonMail(Mock())
    raw = {
        "ID": "e",
        "SharedKeyPacket": "AAAA",
        "SharedEvents": [
            {
                "Type": 2,
                "Data": calendar.vevent(
                    "id",
                    [
                        ("DTSTART", "20261010T110000Z"),
                        ("DTEND", "20261010T120000Z"),
                        ("RRULE", "FREQ=WEEKLY"),
                    ],
                ),
            },
            {"Type": 3, "Data": "AAAA"},
        ],
    }
    client._calendar_keyring = Mock()
    client._raw_event = Mock(return_value=raw)
    with (
        patch(
            "protonlite.crypto.decrypt_attachment",
            return_value=calendar.vevent("id", [("SUMMARY", "Original")]).encode(),
        ),
        patch.object(client, "update_event") as update,
    ):
        data, tag = client.read_ical("cal", "e")
        assert "RRULE:FREQ=WEEKLY" in data
        client.save_ical("cal", data.replace("Original", "Edited"), "e", tag)
        update.assert_called_once_with(
            "cal", "e", expected_snapshot=tag, summary="Edited"
        )
        with pytest.raises(ProtonError):
            client.save_ical("cal", data.replace("WEEKLY", "DAILY"), "e", tag)


@pytest.mark.parametrize(
    "day,weekday", [(23, "MO"), (25, "WE"), (27, "FR"), (29, "SU")]
)
@pytest.mark.parametrize("typed", [True, False])
def test_sydney_weekly_series(day, weekday, typed):
    import datetime as dt
    from zoneinfo import ZoneInfo

    client = ProtonMail(Mock())
    member = {"ID": "member", "AddressID": "a", "Email": "test@example.org"}
    client.list_calendars = Mock(return_value=[{"ID": "cal", "Members": [member]}])
    client.addresses = Mock(return_value=[{"ID": "a"}])
    client._keys_for_address = Mock(return_value=[Mock()])
    client._calendar_keyring = Mock()
    client.api.put.return_value = {
        "Responses": [{"Response": {"Event": {"ID": "new"}}}]
    }
    zone = "Australia/Sydney"
    rule = "FREQ=WEEKLY;BYDAY=" + weekday
    first, last = f"202611{day}T180000", f"202611{day}T190000"
    start, end = (
        calendar.ical_to_datetime(f"DTSTART;TZID={zone}:{value}", strict=True)
        for value in (first, last)
    )
    with (
        patch.object(calendar, "detached_signature"),
        patch.object(calendar, "encrypt_card", return_value=("data", "sig")) as encrypt,
        patch.object(calendar, "wrap_session_key"),
    ):
        if typed:
            client.create_event(
                "cal", summary="Weekly meeting", start=start, end=end, rrule=rule
            )
        else:
            client.save_ical(
                "cal",
                f"""BEGIN:VCALENDAR
BEGIN:VTIMEZONE
TZID:{zone}
BEGIN:STANDARD
RRULE:FREQ=YEARLY
END:STANDARD
END:VTIMEZONE
BEGIN:VEVENT
UID:test
SUMMARY:Weekly meeting
DTSTART;TZID={zone}:{first}
DTEND;TZID={zone}:{last}
RRULE:{rule}
END:VEVENT
END:VCALENDAR""",
            )
        assert "Weekly meeting" in encrypt.call_args.args[0]
    event = client.api.put.call_args.kwargs["json_body"]["Events"][0]["Event"]
    clear = event["SharedEventContent"][0]["Data"]
    assert "Weekly meeting" not in clear and "VTIMEZONE" not in clear
    assert (
        f"DTSTART;TZID={zone}:{first}" in clear and f"DTEND;TZID={zone}:{last}" in clear
    )
    assert "RRULE:" + rule in clear and clear.count("RRULE") == 1
    ev = calendar.CalendarEvent(
        "e", int(start.timestamp()), int(end.timestamp()), zone, rrule=rule
    )
    times = calendar.occurrences(ev, ev.start, ev.start + 363 * 86400)
    assert len(times) == 52
    assert {dt.datetime.fromtimestamp(a, ZoneInfo(zone)).hour for a, b in times} == {18}
    assert {
        dt.datetime.fromtimestamp(a, ZoneInfo("Asia/Dubai")).hour for a, b in times
    } == {11, 12}
    assert all(b - a == 3600 for a, b in times)


def test_reject_unsafe_rule_and_invalid_time():
    with pytest.raises(ValueError):
        calendar.ical_to_datetime(
            "DTSTART;TZID=Australia/Sydney:20261004T023000", strict=True
        )
    for rule in ("FREQ=WEEKLY\nATTENDEE:x", "FREQ=DAILY;INTERVAL=0", "FREQ=SECONDLY"):
        with pytest.raises(ProtonError):
            calendar.validate_rule(rule, None)


def test_shared_calendar_delete_uses_own_member_and_checks_response():
    client = ProtonMail(Mock())
    members = [
        {"ID": "first", "AddressID": "other"},
        {"ID": "second", "AddressID": "mine"},
    ]
    client.list_calendars = Mock(return_value=[{"ID": "cal", "Members": members}])
    client.addresses = Mock(return_value=[{"ID": "mine"}])
    client.api.put.return_value = {
        "Code": 1001,
        "Responses": [{"Response": {"Code": 2001}}],
    }
    assert not client.delete_event("cal", "id")
    assert client.api.put.call_args.kwargs["json_body"]["MemberID"] == "second"


@pytest.mark.parametrize(
    "extra",
    [
        "UID:duplicate",
        "DURATION:PT1H",
        "RRULE:FREQ=WEEKLY;COUNT=ONE",
        "RRULE:FREQ=YEARLY;UNKNOWN=1",
        "ATTENDEE:mailto:guest@example.org",
        "RECURRENCE-ID:20261101T120000Z",
        "BEGIN:VALARM\nACTION:DISPLAY\nEND:VALARM",
    ],
)
def test_invalid_or_unsupported_import_does_not_write(extra):
    client = ProtonMail(Mock())
    data = f"BEGIN:VEVENT\nUID:test\nDTSTART:20261101T120000Z\nDTEND:20261101T130000Z\n{extra}\nEND:VEVENT"
    with pytest.raises(ProtonError):
        client.save_ical("cal", data)
    client.api.put.assert_not_called()


def test_mismatched_private_event_card_is_not_written():
    client = ProtonMail(Mock())
    client._calendar_keyring = Mock()
    client._raw_event = Mock(
        return_value={
            "SharedKeyPacket": "AAAA",
            "SharedEvents": [
                {"Type": 2, "Data": calendar.vevent("one", [])},
                {"Type": 3, "Data": "AAAA"},
            ],
        }
    )
    with (
        patch.object(
            calendar.crypto,
            "decrypt_attachment",
            return_value=calendar.vevent("two", []).encode(),
        ),
        pytest.raises(ProtonError, match="Conflicting"),
    ):
        client.update_event("cal", "id", summary="New")
    client.api.put.assert_not_called()


@pytest.mark.parametrize(
    "before,after",
    [
        ("SUMMARY;LANGUAGE=en:Test", "SUMMARY;LANGUAGE=fr:Test"),
        ("SUMMARY;LANGUAGE=en:Test", "SUMMARY:Different"),
        ("DESCRIPTION:Test", "DESCRIPTION;LANGUAGE=en:Different"),
        ("LOCATION:Test", 'LOCATION;ALTREP="https://example.org/":Test'),
        ("", "SUMMARY;LANGUAGE=fr:Test"),
    ],
)
def test_ical_refuses_parameter_changes_before_writing(before, after):
    client = ProtonMail(Mock())
    event = "BEGIN:VEVENT\nUID:test\nDTSTART:20270101T120000Z\nDTEND:20270101T130000Z\n{}\nEND:VEVENT"
    client.read_ical = Mock(return_value=(event.format(before), "snapshot"))
    client.update_event = Mock()
    with pytest.raises(ProtonError, match="parameters"):
        client.save_ical("cal", event.format(after), "e", "snapshot")
    client.update_event.assert_not_called()


def test_ical_supports_value_change_with_unchanged_parameters():
    client = ProtonMail(Mock())
    event = (
        "BEGIN:VEVENT\nUID:test\nDTSTART:20270101T120000Z\nDTEND:20270101T130000Z\n"
        "SUMMARY;LANGUAGE=en:Before\nEND:VEVENT"
    )
    client.read_ical = Mock(return_value=(event, "snapshot"))
    client.update_event = Mock()
    client.save_ical("cal", event.replace("Before", "After"), "e", "snapshot")
    client.update_event.assert_called_once_with(
        "cal", "e", expected_snapshot="snapshot", summary="After"
    )


@pytest.mark.parametrize(
    "end", ["DTEND:20270102T120000Z", "DTEND;VALUE=DATE;TZID=UTC:20270102"]
)
def test_ical_does_not_mix_all_day_dates_and_times(end):
    client = ProtonMail(Mock())
    client._create_event = Mock(return_value={"id": "new"})
    data = f"BEGIN:VEVENT\nUID:s\nDTSTART;VALUE=DATE:20270101\n{end}\nEND:VEVENT"
    with pytest.raises(ProtonError):
        client.save_ical("cal", data)
    client._create_event.assert_not_called()


def test_time_comparison_uses_instants_during_dst_fold():
    from datetime import datetime
    from zoneinfo import ZoneInfo

    local = ZoneInfo("America/New_York")
    earlier = datetime(2026, 11, 1, 1, 50, tzinfo=local, fold=0)
    later = datetime(2026, 11, 1, 1, 10, tzinfo=local, fold=1)
    calendar.validate_time_range(earlier, later)
    with pytest.raises(ProtonError):
        calendar.validate_time_range(later, earlier)
