# Save draft attachments and bound attachment downloads

Pass a list of attachments to `save_draft` using the same shape as `send`.

```python
draft = client.save_draft(
    to=["reviewer@example.org"], subject="Notes", body="For review",
    attachments=[{"name": "notes.txt", "mime": "text/plain", "data": b"Notes"}],
)
```

A failed upload can leave a partial draft. Inspect the draft before resubmitting.
For reads, `client.get_attachment(message_id, index=1, required_label="0", size_limit=1048576)`
requires Inbox membership and caps the returned attachment at one MiB. The limit
applies to the streamed ciphertext with an overhead allowance and to the plaintext
after decryption. It does not cap peak memory inside the decryption library.
