from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, api


def test_attachment_checks_current_folder_and_size():
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "Message": {"LabelIDs": ["0"], "Attachments": [{"ID": "a", "Size": 11}]}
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
