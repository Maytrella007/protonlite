from unittest.mock import Mock, patch
import pytest
from protonlite import simplelogin


def test_alias_identity_required_for_deletion():
    api = simplelogin.API("dummy")
    api.request = Mock(return_value={"email": "different@example.org"})
    with pytest.raises(ValueError):
        api.delete_alias(1, "owner@example.org")
    api.request.assert_called_once_with("GET", "aliases/1")


def test_enable_does_not_toggle_a_matching_alias():
    api = simplelogin.API("dummy")
    api.request = Mock(return_value={"enabled": True})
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
    api.request = Mock(return_value={"reverse_alias": "reverse@example.org", "private": "omitted"})
    assert api.create_reverse_alias(4, "example@example.org") == {
        "reverse_alias": "reverse@example.org"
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
