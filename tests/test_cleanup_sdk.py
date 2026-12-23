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
        _retry=False,
    )
    with pytest.raises(ProtonError):
        client.delete_reviewed("4", ["a", "b"])


@pytest.mark.parametrize(
    "folder, expected", [("trash", "3"), ("spam", "4"), ("3", "3"), ("4", "4")]
)
def test_existing_empty_folder_api(folder, expected):
    client = ProtonMail(Mock())
    client.empty_folder(folder)
    client.api.delete.assert_called_once_with(
        "/mail/v4/messages/empty", params={"LabelID": expected}
    )


def test_empty_folder_still_rejects_inbox():
    client = ProtonMail(Mock())
    with pytest.raises(ProtonError):
        client.empty_folder("inbox")
    client.api.delete.assert_not_called()


@pytest.mark.parametrize(
    "ids", ["abc", {"abc": 1}, [None], [[]], ["invalid/id"], list(map(str, range(101)))]
)
def test_reject_ambiguous_cleanup_input(ids):
    client = ProtonMail(Mock())
    with pytest.raises(ProtonError):
        client.delete_reviewed("3", ids)
    client.api.put.assert_not_called()


@pytest.mark.parametrize(
    "second",
    [
        {"Total": 102, "Messages": [{"ID": "new", "LabelIDs": ["3"]}]},
        {"Total": 101, "Messages": [{"ID": "new", "LabelIDs": "13"}]},
        {"Total": 101, "Messages": [{"ID": "0", "LabelIDs": ["3"]}]},
        {"Total": 101, "Messages": []},
        {"Total": 101, "Messages": None},
    ],
)
def test_inconsistent_later_page_never_returns_partial_inventory(second):
    client = ProtonMail(Mock())
    rows = [{"ID": str(i), "LabelIDs": ["3"]} for i in range(100)]
    client.api.get.side_effect = [{"Total": 101, "Messages": rows}, second]
    with pytest.raises(ProtonError):
        client.cleanup_rows("3")
    assert client.api.get.call_args.kwargs["params"]["Page"] == 1
    client.api.put.assert_not_called()


@pytest.mark.parametrize(
    "result",
    [
        {"Code": 2001},
        {"Code": 1000, "Responses": None},
        {"Code": 1000, "Error": "rejected"},
        {"Code": 1001, "Responses": [{"Response": {"Code": 1000, "Error": "rejected"}}]},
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


def test_review_inventory_keeps_every_page_in_order():
    client = ProtonMail(Mock())
    rows = [{"ID": str(i), "LabelIDs": ["4"]} for i in range(101)]
    client.api.get.side_effect = [
        {"Total": 101, "Messages": rows[:100]},
        {"Total": 101, "Messages": rows[100:]},
    ]
    assert [r.id for r in client.cleanup_rows("4")] == [str(i) for i in range(101)]
    assert [call.kwargs["params"]["Page"] for call in client.api.get.call_args_list] == [0, 1]
    client.api.put.assert_not_called()
