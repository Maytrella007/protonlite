# Check reviewed Drive revisions and restrict block transfers

Use `link_id` and `revision_id` from `drive.list_folder(path)` when reviewing files.
Pass `expected_revision` to `download` and both `expected_link` and
`expected_revision` to `rename`, `move` or `trash`. For a folder use its link ID
and the literal revision marker `DIRECTORY`. A move also accepts `new_name`.

`delete_child` is permanent and requires both checks. Deleting a folder includes
all its children at execution time. Folder identity does not snapshot its contents.
Use `trash` for recoverable removal. All checks happen locally before the request,
so a concurrent change is still possible.

Block transfers require HTTPS on the standard port under the configured Proton
domain suffixes. Neither redirects nor environment proxy settings are used for
these transfers. Unexpected origins fail before a storage token is sent.
