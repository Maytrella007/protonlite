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


@pytest.mark.parametrize("action", ["rename", "move", "trash"])
def test_reviewed_mutations_reject_failed_component(action):
    client = ProtonMail(Mock())
    reader = client.drive()
    folder = {"LinkID": "p", "Type": 1, "NodeKey": "parent"}
    child = {
        "LinkID": "f",
        "Type": 2,
        "NodePassphrase": "wrapped",
        "FileProperties": {"ActiveRevision": {"ID": "r"}},
    }
    reader._resolve_parent_child = Mock(return_value=("s", folder, None, child))
    reader._resolve = Mock(return_value=("s", folder, None))
    reader._address = Mock(return_value=(None, "a@example.org"))
    reader._hash_key = Mock(return_value=b"key")
    reader._encrypt_to = Mock(return_value="name")
    reader._rewrap_passphrase = Mock(return_value="wrapped")
    response = {"Code": 1001, "Responses": [{"Response": {"Code": 2001}}]}
    client.api.put.return_value = client.api.post.return_value = response
    args = ["file"] if action == "trash" else ["file", "destination"]
    with pytest.raises(ProtonError):
        getattr(reader, action)(*args, expected_link="f", expected_revision="r")
    assert client.api.put.call_count + client.api.post.call_count == 1


@pytest.mark.parametrize(
    "page", [{}, {"ID": "other", "Blocks": []}, {"Blocks": [None]}, {"Blocks": [{"Index": False}]}]
)
def test_incomplete_or_mismatched_revision_is_not_an_empty_file(page):
    reader = ProtonMail(Mock()).drive()
    link = {
        "LinkID": "f",
        "Type": 2,
        "FileProperties": {"ContentKeyPacket": "AAAA", "ActiveRevision": {"ID": "r"}},
    }
    reader._resolve = Mock(return_value=("s", link, None))
    reader.api.get.return_value = {"Revision": page}
    with patch("protonlite.drive.requests.Session") as http, pytest.raises(ProtonError):
        reader.download("file", expected_revision="r")
    http.assert_not_called()


def test_revision_download_advances_across_pages():
    reader = ProtonMail(Mock()).drive()
    link = {
        "LinkID": "f",
        "Type": 2,
        "FileProperties": {"ContentKeyPacket": "AAAA", "ActiveRevision": {"ID": "r"}},
    }
    reader._resolve = Mock(return_value=("s", link, None))
    block = {"BareURL": "https://storage.proton.me/block", "Token": "fixture"}
    reader.api.get.side_effect = [
        {"Revision": {"ID": "r", "Blocks": [dict(block, Index=2), dict(block, Index=1)]}},
        {"Revision": {"ID": "r", "Blocks": [dict(block, Index=3)]}},
    ]
    with (
        patch.object(drive, "_BLOCK_PAGE", 2),
        patch("protonlite.drive.requests.Session") as transport,
        patch("protonlite.drive.crypto.decrypt_attachment", side_effect=[b"a", b"b", b"c"]),
    ):
        response = (
            transport.return_value.__enter__.return_value.get.return_value.__enter__.return_value
        )
        response.status_code = 200
        response.iter_content.return_value = [b"example"]
        assert reader.download("file", expected_revision="r")[2] == b"abc"
    assert [call.kwargs["params"]["FromBlockIndex"] for call in reader.api.get.call_args_list] == [
        1,
        3,
    ]
