"""Exercise the standalone provider without MCP or a real account."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from protonlite_provider import provider


def test_scoped_mail_and_rejected_writes():
    client = Mock()
    client.list_messages.return_value = [
        SimpleNamespace(
            id="raw",
            labels=["0"],
            unread=True,
            time=12,
            sender=SimpleNamespace(address="a@example.org"),
            subject="News",
        )
    ]
    policy = {"folders": ["INBOX"], "blocked_senders": [], "services": []}
    account = provider.ProtonProvider(client, policy)
    result = account.dispatch("mail", {"folder": "INBOX", "limit": 1, "unread": True})
    assert result["messages"][0]["Subject"] == "News"
    assert "raw" not in str(result)
    with pytest.raises(PermissionError):
        account.dispatch("empty_trash", {})
    with pytest.raises(PermissionError):
        account.dispatch("rsvp_event", {})
    with pytest.raises(ValueError):
        account.dispatch("probe", {"service": "calendar"})
    client.delete_reviewed.assert_not_called()
    client.rsvp_event.assert_not_called()


def test_identity_and_aliases():
    client = Mock()
    client.api.get.return_value = {"User": {"ID": "approved"}}
    client.addresses.return_value = [
        {"Email": "a@example.org", "Status": 1, "Send": 1, "Keys": [{}]},
        {"Email": "b@example.org", "Status": 0, "Send": 1, "Keys": [{}]},
    ]
    assert provider.identity(client) == {
        "user_id": "approved",
        "senders": ["a@example.org"],
        "calendars": [],
    }
    with pytest.raises(PermissionError):
        provider.check_account(client, {"user_id": "different"})


def test_protect_refuses_plaintext_destination(tmp_path):
    old = tmp_path / "old.json"
    old.write_text("dummy")
    with pytest.raises(PermissionError):
        provider.protect(old, tmp_path / "copy.json")
    assert old.read_text() == "dummy"


def test_from_session_binds_account_and_copies_scope(monkeypatch):
    client = Mock()
    client.api.get.return_value = {"User": {"ID": "one"}}
    load = Mock(return_value=client)
    monkeypatch.setattr(provider, "open_client", load)
    scope = {"user_id": "one", "folders": ["INBOX"], "services": [], "grants": []}
    account = provider.ProtonProvider.from_session("session", scope)
    load.assert_called_once_with("session", [])
    scope["grants"].append("send")
    assert account.policy["grants"] == []
    scope["user_id"] = "other"
    with pytest.raises(PermissionError):
        provider.ProtonProvider.from_session("session", scope)


def test_explicit_drive_root():
    client = Mock()
    policy = {"drive_root": "/", "services": ["drive"]}
    account = provider.ProtonProvider(client, policy)
    account.drive_entries()
    client.drive().list_folder.assert_called_once_with("")
    with pytest.raises(PermissionError):
        account.drive_folder("nested")
    policy["grants"] = ["tree", "file_edit", "download"]
    assert account.drive_folder("nested") == "nested"
    for path in ("", "/", "/file", "../file", "a//b", "a/../b"):
        with pytest.raises(ValueError):
            account.split_path(path)
    row = dict(name="file", type="file", link_id="link", revision_id="rev")
    client.drive().list_folder.return_value = [row]
    tag = account.file_handle(row, "")["file_id"]
    account.operations.transfer("file", "new", tag)
    client.drive().rename.assert_called_once_with(
        "file", "new", expected_link="link", expected_revision="rev"
    )
    policy["drive_root"] = "Team"
    assert account.drive_folder("nested") == "Team/nested"
    for bad in ("", "//", "/Team", ".."):
        policy["drive_root"] = bad
        with pytest.raises(ValueError):
            account.drive_folder("")


def test_missing_features_fail_before_opening_a_session():
    with pytest.raises(RuntimeError, match="groups"):
        provider.check_features(object, ["groups"])
    with pytest.raises(ValueError):
        provider.check_features(object, ["unknown"])


def test_cleanup_preview_is_one_use_and_detects_changed_ids():
    client = Mock()
    account = provider.ProtonProvider(
        client, {"folders": ["Trash"], "blocked_senders": [], "grants": ["empty_trash"]}
    )
    row = SimpleNamespace(id="one", labels=["3"], sender=SimpleNamespace(address="a@example.org"))
    client.cleanup_rows.return_value = [row]
    review = account.dispatch("empty_trash", {})
    assert review["eligible"] == 1
    row.id = "two"
    for _ in range(2):
        with pytest.raises(PermissionError):
            account.dispatch("empty_trash", {"confirmation": review["preview"]})
        row.id = "one"
    client.delete_reviewed.assert_not_called()


def test_transport_scope_and_current_label():
    transport = Mock()
    original = transport.request
    original.return_value.status_code = 200
    provider.restrict_transport(transport, ["empty_trash"])
    url = "https://mail.proton.me/api/mail/v4/messages/delete"
    for label in ("0", "4"):
        with pytest.raises(PermissionError):
            transport.request("PUT", url, json={"CurrentLabelID": label, "IDs": ["id"]})
    original.assert_not_called()
    transport.request("PUT", url, json={"CurrentLabelID": "3", "IDs": ["id"]})
    assert original.call_args.kwargs["allow_redirects"] is False


def test_contact_handles_include_phone_only_records_and_remain_scoped():
    client = Mock()
    client.list_contact_ids.return_value = ["internal-id"]
    account = provider.ProtonProvider(
        client, {"services": ["contacts"], "grants": ["contact_details"]}
    )
    result = account.dispatch("list_contact_ids", {})
    token = result["items"][0]["contact_id"]
    assert "internal-id" not in str(result)
    assert account.resolve("contacts", token) == "internal-id"
    with pytest.raises(PermissionError):
        account.resolve("INBOX", token)


def test_protect_requires_encryption_support_before_any_write(tmp_path, monkeypatch):
    from protonlite import api

    monkeypatch.delattr(api, "_gpg", raising=False)
    source = tmp_path / "dummy.json"
    source.write_text("dummy")
    target = tmp_path / "dummy.gpg"
    with pytest.raises(RuntimeError, match="encrypted session"):
        provider.protect(source, target)
    assert source.read_text() == "dummy" and not target.exists()


@pytest.mark.parametrize("values", [{"limit": 0}, {"limit": 51}, {"offset": -1}])
def test_invalid_contact_pages_never_read_the_index(values):
    client = Mock()
    account = provider.ProtonProvider(
        client, {"services": ["contacts"], "grants": ["contact_details"]}
    )
    with pytest.raises(ValueError):
        account.dispatch("list_contact_ids", values)
    client.list_contact_ids.assert_not_called()
