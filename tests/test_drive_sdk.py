from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, drive


def test_reviewed_directory_deletion_only_one_child():
    client = ProtonMail(Mock())
    drive = client.drive()
    drive._resolve_parent_child = Mock(
        return_value=("s", {"LinkID": "p"}, None, {"LinkID": "f", "Type": 1})
    )
    with pytest.raises(ProtonError):
        drive.delete_child("root/dir", expected_link="stale", expected_revision="DIRECTORY")
    client.api.post.assert_not_called()
    client.api.post.return_value = {"Code": 1000}
    drive.delete_child("root/dir", expected_link="f", expected_revision="DIRECTORY")
    client.api.post.assert_called_once_with(
        "/drive/shares/s/folders/p/delete_multiple",
        json_body={"LinkIDs": ["f"]},
        accept_multiple=True,
    )


def test_reviewed_revision_and_no_bulk_delete():
    client = ProtonMail(Mock())
    reader = client.drive()
    link = {
        "Type": 2,
        "FileProperties": {"ContentKeyPacket": "AAAA", "ActiveRevision": {"ID": "v2"}},
    }
    with (
        patch.object(reader, "_resolve", return_value=("s", link, None)),
        pytest.raises(ProtonError),
    ):
        reader.download("file", expected_revision="v1")
    drive = client.drive()
    with patch.object(
        drive, "_resolve_parent_child", return_value=("s", {}, None, {"Type": 2, "LinkID": "new"})
    ):
        with pytest.raises(ProtonError):
            drive.rename("file", "other", expected_link="old", expected_revision="rev")
        with pytest.raises(ProtonError):
            drive.trash("file", expected_link="old", expected_revision="rev")
    client.api.put.assert_not_called()
    client.api.post.assert_not_called()


@pytest.mark.parametrize(
    "url",
    [
        "http://a.proton.me",
        "https://proton.me.example.org",
        "https://user@a.proton.me",
        "https://a.proton.me:8443",
        "https://a.proton.me:bad",
        "https://wrong.test\\@a.proton.me",
    ],
)
def test_reject_foreign_storage(url):
    with pytest.raises(ProtonError):
        drive._block_url(url)


def test_block_transfer_checks_sequence_and_decrypted_size():
    reader = ProtonMail(Mock()).drive()
    link = {
        "LinkID": "f",
        "Type": 2,
        "FileProperties": {"ContentKeyPacket": "AAAA", "ActiveRevision": {"ID": "r"}},
    }
    reader._resolve = Mock(return_value=("s", link, None))
    block = {"Index": 2, "BareURL": "https://storage.proton.me/block", "Token": "fixture"}
    reader.api.get.return_value = {"Blocks": [block]}
    with patch("protonlite.drive.requests.Session") as http:
        with pytest.raises(ProtonError, match="sequence"):
            reader.download("file")
        http.assert_not_called()
        block["Index"] = 1
        get = http.return_value.__enter__.return_value.get
        resp = get.return_value.__enter__.return_value
        resp.status_code = 200
        resp.iter_content.return_value = [b"example"]
        with (
            patch("protonlite.drive.crypto.decrypt_attachment", return_value=b"data"),
            pytest.raises(ProtonError, match="limit"),
        ):
            reader.download("file", size_limit=3, expected_revision="r")
        assert get.call_args.kwargs["allow_redirects"] is False
