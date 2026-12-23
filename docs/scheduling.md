# Respond to stored invitations and read complete busy schedules

Call `event, snapshot = client.review_event(calendar_id, event_id)` on the
stored invitation. Verify the calendar, organizer and exact attendee address.
After approval, use `client.rsvp_event(calendar_id, event_id, attendee, response, snapshot)`.
Responses are `ACCEPTED`, `TENTATIVE` and `DECLINED`. Changing participation
may notify the organizer. A read-back failure leaves the outcome uncertain.

`client.busy_slots(address, start, end)` returns sorted Unix timestamp pairs.
Use a positive window of at most 31 days. Inaccessible or incomplete results
mean availability is unknown.
