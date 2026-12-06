"""ProtonMail.list_events against a fake calendar API that behaves like Proton's.

The fake answers per Type and Page like the real events endpoint, and without a
Type it returns the oldest 100 events whatever the window (the unwindowed export
listing). Events use clear cards, so no keys are needed.
"""

from __future__ import annotations

import datetime as dt
import unittest
from zoneinfo import ZoneInfo

from protonlite.client import ProtonMail, _window_slices
from protonlite.errors import APIError

UTC = dt.timezone.utc
CAL = "CAL1"


def ts(y, mo, d, h=0, mi=0, tz=UTC):
    return int(dt.datetime(y, mo, d, h, mi, tzinfo=tz).timestamp())


def raw_event(
    eid,
    start,
    end=None,
    *,
    title="Event",
    rrule=None,
    tz="UTC",
    full_day=0,
    uid=None,
    recurrence_id=None,
    exdates=(),
    card_rrule=None,
):
    ical = "BEGIN:VEVENT\r\nSUMMARY:%s\r\n" % title
    if card_rrule:
        ical += "RRULE:%s\r\n" % card_rrule
    ical += "END:VEVENT\r\n"
    return {
        "ID": eid,
        "StartTime": start,
        "EndTime": end if end is not None else start + 3600,
        "StartTimezone": tz,
        "EndTimezone": tz,
        "FullDay": full_day,
        "RRule": rrule,
        "UID": uid or ("uid-" + eid),
        "RecurrenceID": recurrence_id,
        "Exdates": list(exdates),
        "SharedEvents": [{"Type": 2, "Data": ical}],
        "Attendees": [],
    }


class FakeAPI:
    """Holds raw events and answers GET /calendar/v1/{id}/events like Proton."""

    def __init__(self, events, page_size=100):
        self.events = events
        self.page_size = page_size
        self.calls = []

    def get(self, path, params=None, **_kw):
        assert path == f"/calendar/v1/{CAL}/events", path
        params = dict(params or {})
        self.calls.append(params)
        if "Type" in params and params["End"] - params["Start"] > 93 * 86400:
            # What the live API answers, measured on 2026-12-06: a query naming a
            # Type may not span more than 93 days.
            raise APIError(400, 2000, "Time window is too big")
        if "Type" not in params:
            oldest = sorted(self.events, key=lambda e: e["StartTime"])[:100]
            return {"Events": oldest, "More": 0}
        lo, hi, kind = params["Start"], params["End"], params["Type"]
        want_full = kind in (2, 3)
        before = kind in (1, 3)
        hits = []
        for e in self.events:
            if bool(e["FullDay"]) != want_full:
                continue
            s, en = e["StartTime"], e["EndTime"]
            if before:
                ok = s < lo and (e["RRule"] or en >= lo)
            else:
                ok = lo <= s <= hi
            if ok:
                hits.append(e)
        hits.sort(key=lambda e: e["StartTime"])
        page = params.get("Page", 0)
        size = min(params.get("PageSize", 100), self.page_size)
        chunk = hits[page * size : (page + 1) * size]
        return {"Events": chunk, "More": int((page + 1) * size < len(hits))}


def client_for(events, **kw):
    api = FakeAPI(events, **kw)
    pm = ProtonMail(api)
    pm._calendar_bundles[CAL] = object()  # the keyring is not needed for clear cards
    return pm, api


def window(pm, start, end, **kw):
    return pm.list_events(CAL, start=start, end=end, **kw)


class RequestShape(unittest.TestCase):
    def test_every_request_carries_type_and_all_four_are_asked(self):
        pm, api = client_for([])
        window(pm, ts(2026, 6, 1), ts(2026, 6, 30))
        self.assertTrue(api.calls)
        for p in api.calls:
            self.assertIn("Type", p)
        self.assertEqual({p["Type"] for p in api.calls}, {0, 1, 2, 3})
        for p in api.calls:
            self.assertEqual(p["Start"], ts(2026, 6, 1))
            self.assertEqual(p["End"], ts(2026, 6, 30))


class WideWindow(unittest.TestCase):
    """A window wider than the server's cap, which used to raise instead of answer."""

    def test_a_window_that_fits_is_asked_for_whole(self):
        self.assertEqual(_window_slices(0, 93 * 86400), [(0, 93 * 86400)])

    def test_a_wider_window_is_cut_into_pieces_that_cover_it_with_no_gap(self):
        start, end = ts(2015, 1, 1), ts(2015, 12, 31)
        pieces = _window_slices(start, end)
        self.assertGreater(len(pieces), 1)
        for lo, hi in pieces:
            self.assertLessEqual(hi - lo, 93 * 86400)
        self.assertEqual(pieces[0][0], start)
        self.assertEqual(pieces[-1][1], end)
        for (_, hi), (lo, _) in zip(pieces, pieces[1:]):
            self.assertEqual(hi, lo)

    def test_a_year_is_listed_instead_of_raising(self):
        evs = [
            raw_event(f"y{i:03d}", ts(2015, 1, 1) + i * 86400 + 10 * 3600, title="filler")
            for i in range(128)
        ]
        pm, api = client_for(evs)
        got = window(pm, ts(2015, 1, 1), ts(2015, 12, 31), limit=500)
        self.assertEqual(len(got), 128)
        for p in api.calls:
            self.assertLessEqual(p["End"] - p["Start"], 93 * 86400)

    def test_an_event_a_slice_boundary_falls_on_is_listed_once(self):
        edge = ts(2015, 1, 1) + 93 * 86400
        pm, _ = client_for([raw_event("edge", edge, title="on the seam")])
        got = window(pm, ts(2015, 1, 1), ts(2015, 12, 31), limit=500)
        self.assertEqual([e.id for e in got], ["edge"])


class Windowing(unittest.TestCase):
    def test_old_history_does_not_hide_the_window(self):
        old = [
            raw_event(f"old{i}", ts(2020, 1, 1) + i * 86400, title="old")
            for i in range(150)
        ]
        new = [
            raw_event("n1", ts(2026, 6, 10, 9), title="in one"),
            raw_event("n2", ts(2026, 6, 11, 9), title="in two"),
        ]
        pm, _ = client_for(old + new)
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30))
        self.assertEqual([(e.id, e.start) for e in got],
                         [("n1", ts(2026, 6, 10, 9)), ("n2", ts(2026, 6, 11, 9))])

    def test_more_is_followed_to_the_next_page(self):
        evs = [raw_event(f"e{i:02d}", ts(2026, 6, 1, 0, 0) + i * 3600) for i in range(7)]
        pm, api = client_for(evs, page_size=3)
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30))
        self.assertEqual([e.id for e in got], [f"e{i:02d}" for i in range(7)])
        pages = sorted(p["Page"] for p in api.calls if p["Type"] == 0)
        self.assertEqual(pages, [0, 1, 2])

    def test_an_event_returned_under_two_types_appears_once(self):
        # Starts before the window and ends inside it: types 0 and 1 may both carry it.
        e = raw_event("x", ts(2026, 5, 31, 23), ts(2026, 6, 1, 2))
        pm, _ = client_for([e])
        api = pm.api
        orig = api.get

        def both(path, params=None, **kw):
            out = orig(path, params=params, **kw)
            if params["Type"] in (0, 1):
                out = {"Events": [e], "More": 0}
            return out

        api.get = both
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30))
        self.assertEqual([x.id for x in got], ["x"])

    def test_a_misbehaving_server_cannot_loop_forever(self):
        pm, api = client_for([])
        api.get = lambda path, params=None, **kw: {"Events": [], "More": 1}
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30))
        self.assertEqual(got, [])

    def test_non_recurring_event_outside_the_window_is_dropped(self):
        e = raw_event("far", ts(2026, 8, 1))
        pm, api = client_for([e])
        api.get = lambda path, params=None, **kw: {"Events": [e], "More": 0}
        self.assertEqual(window(pm, ts(2026, 6, 1), ts(2026, 6, 30)), [])

    def test_limit_cuts_after_sorting(self):
        evs = [raw_event(f"e{i}", ts(2026, 6, 1 + i, 9)) for i in range(5)]
        pm, _ = client_for(evs)
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30), limit=2)
        self.assertEqual([e.id for e in got], ["e0", "e1"])


class Recurrence(unittest.TestCase):
    WEEKLY = dict(rrule="FREQ=WEEKLY;BYDAY=MO", title="Standup")

    def series(self, **kw):
        # Monday 2026-03-02 09:00 UTC, one hour, weekly on Mondays.
        args = dict(self.WEEKLY)
        args.update(kw)
        return raw_event("S", ts(2026, 3, 2, 9), ts(2026, 3, 2, 10), **args)

    def test_a_weekly_series_from_months_ago_appears_inside_the_window(self):
        pm, _ = client_for([self.series()])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 14, 23, 59))
        self.assertEqual([(e.start, e.end) for e in got],
                         [(ts(2026, 6, 1, 9), ts(2026, 6, 1, 10)),
                          (ts(2026, 6, 8, 9), ts(2026, 6, 8, 10))])
        self.assertTrue(all(e.id == "S" and e.rrule == "FREQ=WEEKLY;BYDAY=MO" for e in got))
        self.assertTrue(all(e.title == "Standup" for e in got))

    def test_the_series_start_is_not_listed_when_it_is_outside_the_window(self):
        pm, _ = client_for([self.series()])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 14, 23, 59))
        self.assertNotIn(ts(2026, 3, 2, 9), [e.start for e in got])

    def test_card_rrule_is_the_fallback_when_the_top_level_has_none(self):
        s = raw_event("S", ts(2026, 6, 1, 9), ts(2026, 6, 1, 10),
                      card_rrule="FREQ=WEEKLY;BYDAY=MO")
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 14, 23, 59))
        self.assertEqual([e.start for e in got], [ts(2026, 6, 1, 9), ts(2026, 6, 8, 9)])
        self.assertEqual(got[0].rrule, "FREQ=WEEKLY;BYDAY=MO")

    def test_an_exdate_occurrence_is_absent(self):
        s = self.series(exdates=[ts(2026, 6, 8, 9)])
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 14, 23, 59))
        self.assertEqual([e.start for e in got], [ts(2026, 6, 1, 9)])

    def test_a_moved_occurrence_is_replaced_by_its_sibling(self):
        s = self.series()
        moved = raw_event(
            "M", ts(2026, 6, 9, 14), ts(2026, 6, 9, 15), title="Standup (moved)",
            uid="uid-S", recurrence_id=ts(2026, 6, 8, 9),
        )
        pm, _ = client_for([s, moved])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 14, 23, 59))
        self.assertEqual([(e.id, e.start) for e in got],
                         [("S", ts(2026, 6, 1, 9)), ("M", ts(2026, 6, 9, 14))])
        self.assertEqual(got[1].title, "Standup (moved)")

    def test_a_sibling_with_another_uid_does_not_hide_the_occurrence(self):
        s = self.series()
        other = raw_event("O", ts(2026, 6, 9, 14), uid="uid-other",
                          recurrence_id=ts(2026, 6, 8, 9))
        pm, _ = client_for([s, other])
        got = window(pm, ts(2026, 6, 8), ts(2026, 6, 8, 23, 59))
        self.assertEqual([e.id for e in got], ["S"])

    def test_dst_keeps_the_local_hour_across_the_october_2026_change(self):
        sto = ZoneInfo("Europe/Stockholm")
        s = raw_event(
            "D", ts(2026, 9, 7, 9, tz=sto), ts(2026, 9, 7, 10, tz=sto),
            rrule="FREQ=WEEKLY;BYDAY=MO", tz="Europe/Stockholm", title="Sync",
        )
        pm, _ = client_for([s])
        # DST ends Sunday 2026-10-25, so 10-19 is CEST and 10-26 is CET.
        got = window(pm, ts(2026, 10, 19), ts(2026, 10, 26, 23, 59))
        self.assertEqual([e.start for e in got],
                         [ts(2026, 10, 19, 9, tz=sto), ts(2026, 10, 26, 9, tz=sto)])
        self.assertEqual([e.end for e in got],
                         [ts(2026, 10, 19, 10, tz=sto), ts(2026, 10, 26, 10, tz=sto)])
        self.assertEqual(got[1].start - got[0].start, 604800 + 3600)
        for e in got:
            self.assertEqual(dt.datetime.fromtimestamp(e.start, sto).hour, 9)

    def test_an_all_day_yearly_birthday_with_a_date_only_until(self):
        b = raw_event(
            "B", ts(1990, 5, 10), ts(1990, 5, 11), title="Birthday", full_day=1,
            rrule="FREQ=YEARLY;UNTIL=20300510",
        )
        pm, _ = client_for([b])
        got = window(pm, ts(2026, 5, 1), ts(2026, 5, 31, 23, 59))
        self.assertEqual([(e.start, e.end, e.full_day) for e in got],
                         [(ts(2026, 5, 10), ts(2026, 5, 11), True)])
        last = window(pm, ts(2030, 5, 1), ts(2030, 5, 31, 23, 59))
        self.assertEqual([e.start for e in last], [ts(2030, 5, 10)])
        after = window(pm, ts(2031, 5, 1), ts(2031, 5, 31, 23, 59))
        self.assertEqual(after, [])

    def test_a_part_day_series_with_a_utc_until_ends_there(self):
        s = raw_event("U", ts(2026, 3, 2, 9), ts(2026, 3, 2, 10),
                      rrule="FREQ=WEEKLY;BYDAY=MO;UNTIL=20260615T090000Z")
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30, 23, 59))
        self.assertEqual([e.start for e in got],
                         [ts(2026, 6, 1, 9), ts(2026, 6, 8, 9), ts(2026, 6, 15, 9)])

    def test_a_utc_until_with_a_zoned_event(self):
        ny = ZoneInfo("America/New_York")
        s = raw_event("Z", ts(2026, 3, 2, 9, tz=ny), ts(2026, 3, 2, 10, tz=ny),
                      rrule="FREQ=WEEKLY;BYDAY=MO;UNTIL=20260615T130000Z",
                      tz="America/New_York")
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30, 23, 59))
        # 13:00Z is 09:00 EDT on 2026-06-15, so that Monday is the last one.
        self.assertEqual([e.start for e in got],
                         [ts(2026, 6, 1, 9, tz=ny), ts(2026, 6, 8, 9, tz=ny),
                          ts(2026, 6, 15, 9, tz=ny)])

    def test_a_series_with_count_ends_after_that_many(self):
        s = raw_event("C", ts(2026, 6, 1, 9), ts(2026, 6, 1, 10),
                      rrule="FREQ=DAILY;COUNT=3")
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30, 23, 59))
        self.assertEqual([e.start for e in got],
                         [ts(2026, 6, 1, 9), ts(2026, 6, 2, 9), ts(2026, 6, 3, 9)])

    def test_an_unparseable_rule_does_not_raise_and_keeps_the_event(self):
        s = raw_event("P", ts(2026, 6, 3, 9), rrule="FREQ=SOMETIMES;BYWHENEVER=7")
        pm, _ = client_for([s])
        got = window(pm, ts(2026, 6, 1), ts(2026, 6, 30, 23, 59))
        self.assertEqual([(e.id, e.start) for e in got], [("P", ts(2026, 6, 3, 9))])


if __name__ == "__main__":
    unittest.main()
