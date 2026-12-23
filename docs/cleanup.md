# Review Trash and Spam before permanent deletion

Use `client.cleanup_rows("3")` for Trash or `client.cleanup_rows("4")` for Spam.
Keep the source label and the exact message IDs the user approved. Call
`client.delete_reviewed(label_id, approved_ids)` with a list or tuple of one
to 100 distinct IDs. The request includes the source label and only those IDs.

Check the folder again between batches and after any uncertain result. An
interrupted request can have deleted some messages. The client cannot confirm
that a user approved the list or prevent concurrent changes to the folder.

The existing `empty_folder("trash")` and `empty_folder("spam")` methods still
permanently empty the entire folder, including messages that arrived after review.
