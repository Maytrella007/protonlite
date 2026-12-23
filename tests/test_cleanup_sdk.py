from unittest.mock import Mock

import pytest

from protonlite import ProtonMail, ProtonError


def test_scoped_removal():
    client = ProtonMail(Mock())
    row = {"ID": "a", "LabelIDs": ["3"]}
    client.api.get.return_value = {"Total": 1, "Messages": [row]}
    assert client.cleanup_rows("3")[0].id == "a"
    for label in ("0", "4"):
        with pytest.raises(ProtonError):
            client.cleanup_rows(label)
    client.api.get.return_value = {"Total": 2, "Messages": [row]}
    with pytest.raises(ProtonError):
        client.cleanup_rows("3")
    for label, ids in [("0", ["a"]), ("3", []), ("4", ["a", "a"])]:
        with pytest.raises(ProtonError):
            client.delete_reviewed(label, ids)
    client.api.put.assert_not_called()
    client.api.put.return_value = {
        "Code": 1001,
        "Responses": [{"Response": {"Code": 1000}}],
    }
    client.delete_reviewed("3", ["a"])
    client.api.put.assert_called_once_with(
        "/mail/v4/messages/delete",
        json_body={"IDs": ["a"], "CurrentLabelID": "3"},
        accept_multiple=True,
    )
    with pytest.raises(ProtonError):
        client.delete_reviewed("4", ["a", "b"])


def test_no_unconditional_folder_delete():
    client = ProtonMail(Mock())
    with pytest.raises(ProtonError):
        client.empty_folder("trash")
    client.api.delete.assert_not_called()


@pytest.mark.parametrize(
    "result",
    [
        {"Code": 2001},
        {"Code": 1001, "Responses": [None]},
        {"Code": 1001, "Responses": [{"Response": {"Code": 2001}}]},
    ],
)
def test_partial_results_are_not_reported_as_success(result):
    client = ProtonMail(Mock())
    client.api.put.return_value = result
    with pytest.raises(ProtonError):
        client.delete_reviewed("4", ["a"])
    client.api.put.assert_called_once()
