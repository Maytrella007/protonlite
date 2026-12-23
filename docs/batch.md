# Batch vCard imports and exports with partial failure reporting

Call `client.create_vcards(cards)` for 1–100 vCards with distinct UIDs and
a combined UTF-8 size of at most 2 MiB. IDs are returned in input order.
`client.export_vcards(rows)` accepts up to 50 raw contact records. Its output
contains decrypted personal data.

Serialize calls on each client. The importer signs locally and then submits
chunks of at most ten cards with up to ten requests in flight. An import uses
a separate 45-second read timeout.

`protonlite.errors.ContactBatchError` reports `acknowledged` and `total` in
requests. `unconfirmed` lists one-based request positions, so position 2 covers
input offsets 10 through 19. Individual writes in an unconfirmed request may
have succeeded. Reconcile the inventory before resuming, respect `retry_after`
when provided, and avoid replaying confirmed requests.
