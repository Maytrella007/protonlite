# Replace whole-folder deletion with reviewed Trash and Spam batches

Use `client.cleanup_rows("3")` for Trash or `client.cleanup_rows("4")` for Spam.
Present the eligible messages for review and retain the exact IDs and label.
Only after approval, call `client.delete_reviewed(label_id, approved_ids)` with
one to 100 distinct IDs. This permanently deletes messages.

`empty_folder` now raises `ProtonError`. For larger sets, check the folder again
between batches. After an uncertain result, inspect the folder and review changes
before retrying. The client cannot prove that the caller obtained approval.
