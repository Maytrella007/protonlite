from unittest.mock import Mock

import pytest

from protonlite import ProtonMail, ProtonError


def test_group_reconciles_reviewed_members():
    client = ProtonMail(Mock())
    old = {
        "g": {
            "id": "g",
            "name": "Team",
            "members": {"m": "old@test.org"},
            "snapshot": "tag",
        }
    }
    new = {"g": dict(old["g"], members={"n": "new@test.org"})}
    client.contact_groups = Mock(side_effect=[(old, {"n": "new@test.org"}), (new, {})])
    client.api.put.return_value = {"Code": 1000}
    assert client.save_contact_group("g", "Team", ["new@test.org"], "tag") == new["g"]
    assert [c.args[0].split("/")[-1] for c in client.api.put.call_args_list] == [
        "label",
        "unlabel",
    ]


def test_group_reads_email_ids_and_refuses_stale_changes():
    client = ProtonMail(Mock())
    labels = {"Labels": [{"ID": "g", "Name": "Team"}]}
    first = {"ID": "a", "Email": "one@example.org", "LabelIDs": ["g"]}
    page = {"Total": 1, "ContactEmails": [first]}
    client.api.get.side_effect = [labels, page, labels, page]
    groups, index = client.contact_groups()
    assert groups["g"]["members"] == index == {"a": "one@example.org"}
    with pytest.raises(ProtonError, match="changed"):
        client.save_contact_group("g", "Team", [], "stale")
    client.api.put.assert_not_called()


def test_ambiguous_member_does_not_create_group():
    client = ProtonMail(Mock())
    client.contact_groups = Mock(return_value=({}, {"a": "x@example.org", "b": "X@example.org"}))
    with pytest.raises(ProtonError):
        client.save_contact_group("", "Team", ["x@example.org"], "")
    client.api.post.assert_not_called()
