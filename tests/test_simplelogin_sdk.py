from unittest.mock import Mock, patch
import pytest
from protonlite import simplelogin


@pytest.mark.parametrize(
    "row",
    [
        {"id": 1, "email": "different@example.org"},
        {"id": 2, "email": "owner@example.org"},
        {"email": "owner@example.org"},
    ],
)
def test_alias_identity_required_for_deletion(row):
    api = simplelogin.API("dummy")
    api.request = Mock(return_value=row)
    with pytest.raises(ValueError):
        api.delete_alias(1, "owner@example.org")
    api.request.assert_called_once_with("GET", "aliases/1")


def test_enable_does_not_toggle_a_matching_alias():
    api = simplelogin.API("dummy")
    api.request = Mock(return_value={"id": 2, "enabled": True})
    assert api.set_alias_enabled(2, True) == {"id": 2, "enabled": True}
    api.request.assert_called_once_with("GET", "aliases/2")


@pytest.mark.parametrize("ids", [[], [2], [1, 1], [True]])
def test_only_verified_destinations_are_accepted(ids):
    api = simplelogin.API("dummy")
    api.request = Mock(
        return_value={"mailboxes": [{"id": 1, "verified": True}, {"id": 2, "verified": False}]}
    )
    with pytest.raises(ValueError):
        api.set_alias_mailboxes(1, ids)
    assert all(c.args[0] == "GET" for c in api.request.call_args_list)


def test_filtered_response_and_single_reverse_contact():
    api = simplelogin.API("dummy")
    api.request = Mock(
        return_value={"id": 3, "reverse_alias": "reverse@example.org", "private": "omitted"}
    )
    assert api.create_reverse_alias(4, "example@example.org") == {
        "id": 3,
        "reverse_alias": "reverse@example.org",
    }
    api.request.assert_called_once_with(
        "POST", "aliases/4/contacts", {"contact": "example@example.org"}
    )


@pytest.mark.parametrize(
    "status,content", [(302, b""), (200, b"dummy"), (200, b"x" * (1024 * 1024 + 1))]
)
def test_transport_rejects_redirects_and_unsafe_results(status, content):
    import sys
    from unittest.mock import MagicMock

    httpx = MagicMock()
    client = httpx.Client.return_value.__enter__.return_value
    response = client.stream.return_value.__enter__.return_value
    response.status_code = status
    response.iter_bytes.return_value = [content]
    with patch.dict(sys.modules, {"httpx": httpx}), pytest.raises((ValueError, RuntimeError)):
        simplelogin.API("dummy").request("GET", "stats")
    assert httpx.Client.call_args.kwargs["follow_redirects"] is False
    assert httpx.Client.call_args.kwargs["trust_env"] is False


def test_httpx_transport_with_mock_endpoint(monkeypatch):
    httpx = pytest.importorskip("httpx")

    def respond(request):
        assert request.url.host == "app.simplelogin.io"
        assert request.headers["Authentication"] == "fixture"
        return httpx.Response(
            200, json={"nb_alias": 4, "nb_forward": 0, "nb_block": 0, "nb_reply": 0}
        )

    client = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **kwargs: client(transport=httpx.MockTransport(respond), **kwargs)
    )
    assert simplelogin.API("fixture").simplelogin_stats()["nb_alias"] == 4


def test_alias_forwarding_verifies_readback_and_filters_nested_data():
    api = simplelogin.API("dummy")
    listing = {"mailboxes": [{"id": 1, "verified": True}, {"id": 2, "verified": True}]}
    saved = {"id": 7, "mailboxes": [{"id": 2, "secret": "private"}, {"id": 1}]}
    api.request = Mock(side_effect=[listing, {}, saved])
    assert api.set_alias_mailboxes(7, [1, 2]) == {"id": 7, "mailboxes": [{"id": 2}, {"id": 1}]}
    assert api.request.call_args_list[1].args == ("PATCH", "aliases/7", {"mailbox_ids": [1, 2]})


@pytest.mark.parametrize(
    "readback", [{"id": 7, "mailboxes": [{"id": 2}]}, {"id": 8, "mailboxes": [{"id": 1}]}]
)
def test_changed_forwarding_result_is_not_success(readback):
    api = simplelogin.API("dummy")
    listing = {"mailboxes": [{"id": 1, "verified": True}]}
    api.request = Mock(side_effect=[listing, {}, readback])
    with pytest.raises(ValueError):
        api.set_alias_mailboxes(7, [1])
    assert [c.args[0] for c in api.request.call_args_list] == ["GET", "PATCH", "GET"]


def test_default_mailbox_readback_required():
    api = simplelogin.API("dummy")
    listing = {"mailboxes": [{"id": 1, "verified": True, "default": False}]}
    api.request = Mock(side_effect=[listing, {}, listing])
    with pytest.raises(ValueError, match="unconfirmed"):
        api.set_default_forwarding_mailbox(1)
    assert [c.args[0] for c in api.request.call_args_list] == ["GET", "PUT", "GET"]


def test_creation_requires_confirmation_and_custom_forwarding_grant():
    assert simplelogin.TOOLS["create_custom_alias"] == "forwarding"
    api = simplelogin.API("dummy")
    api.request = Mock(return_value={})
    with pytest.raises(ValueError):
        api.create_random_alias()
    api.request.assert_called_once()
