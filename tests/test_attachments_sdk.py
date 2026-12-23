from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, api


def test_attachment_checks_current_folder_and_size():
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "Message": {"ID": "m", "LabelIDs": ["0"], "Attachments": [{"ID": "a", "Size": 11}]}
    }
    with pytest.raises(ProtonError):
        client.get_attachment("m", index=1, required_label="3")
    with pytest.raises(ProtonError):
        client.get_attachment("m", index=1, required_label="0", size_limit=10)
    client.api.get_bytes.assert_not_called()


def test_draft_upload_is_attached_to_the_unsent_message():
    client = ProtonMail(Mock())
    client.sending_address = Mock(
        return_value={"Email": "test@example.org", "ID": "a", "Keys": [{"PrivateKey": "fixture"}]}
    )
    client._keys_for_address = Mock(return_value=[object()])
    client.api.post.return_value = {"Message": {"ID": "draft"}}
    client.api.post_multipart.return_value = {"Attachment": {"ID": "item"}}
    with patch("protonlite.send.build"), patch("protonlite.send.build_attachment") as build:
        summary = client.save_draft(
            to=["to@example.org"],
            subject="Test",
            body="",
            attachments=[{"name": "example.txt", "data": b"body"}],
        )
    assert summary.id == "draft"
    assert summary.num_attachments == 1
    assert client.api.post.call_count == 1
    assert build.call_args.args[0] == b"body"
    data = client.api.post_multipart.call_args.kwargs["data"]
    assert data["MessageID"] == "draft" and data["Filename"] == "example.txt"


@pytest.mark.parametrize("status,limit", [(200, 2), (302, 4)])
def test_redirect_or_oversize_stream_fails(status, limit):
    client = api.ProtonAPI()
    with patch.object(client._http, "request") as req, pytest.raises(ProtonError):
        response = req.return_value.__enter__.return_value
        response.status_code = status
        response.iter_content.return_value = [b"a", b"bc"]
        client.get_bytes("/fixture", limit=limit)
    assert req.call_args.kwargs["allow_redirects"] is False
    req.return_value.__exit__.assert_called_once()


def test_scoped_download_checks_message_identity():
    client = ProtonMail(Mock())
    client.api.get.return_value = {"Message": {
        "ID": "other", "LabelIDs": ["0"], "Attachments": [{"ID": "a", "KeyPackets": "AAAA"}]
    }}
    with pytest.raises(ProtonError, match="message"):
        client.get_attachment("m", index=1, required_label="0")
    client.api.get_bytes.assert_not_called()


def test_plaintext_size_checked_even_if_metadata_is_small():
    client = ProtonMail(Mock())
    client.api.get.return_value = {"Message": {
        "ID": "m", "LabelIDs": ["0"],
        "Attachments": [{"ID": "a", "Size": 1, "KeyPackets": "AAAA"}]
    }}
    client.api.get_bytes.return_value = b"encrypted"
    with patch.object(client, "_decryption_keys", return_value=[]), patch(
        "protonlite.crypto.decrypt_attachment", return_value=b"four"
    ), pytest.raises(ProtonError, match="limit"):
        client.get_attachment("m", index=1, required_label="0", size_limit=3)


def test_stream_closed_before_refresh_and_limit_preserved():
    from unittest.mock import MagicMock

    client = api.ProtonAPI(session=api.Session(uid="u", access_token="a", refresh_token="r"))
    first, second = MagicMock(), MagicMock()
    first.__enter__.return_value.status_code = 401
    second.__enter__.return_value.status_code = 200
    second.__enter__.return_value.iter_content.return_value = [b"oversize"]
    client._http.request = Mock(side_effect=[first, second])

    def refresh():
        first.__exit__.assert_called_once()

    with patch.object(client, "refresh", side_effect=refresh), pytest.raises(ProtonError, match="limit"):
        client.get_bytes("/fixture", limit=2)
    second.__exit__.assert_called_once()
