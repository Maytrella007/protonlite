from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonError, api


def test_no_replay_of_writes():
    client = api.ProtonAPI(session=api.Session(uid="test", access_token="a", refresh_token="r"))
    with patch.object(client._http, "request") as request:
        request.return_value.status_code = 429
        request.return_value.headers = {"Retry-After": "0"}
        with pytest.raises(ProtonError):
            client.post("/fixture", json_body={})
        request.assert_called_once()


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/contacts/v4/contacts/export"),
        ("GET", "/contacts/v4/contacts"),
        ("POST", "/contacts/v4/contacts"),
        ("POST", "/mail/v4/messages"),
    ],
)
def test_throttle_delay_reaches_importer_without_replaying(method, path):
    from protonlite.api import ProtonAPI, retry_after_seconds
    from protonlite.errors import APIError

    api = ProtonAPI()
    api._http.request = Mock(return_value=Mock(status_code=429, headers={"Retry-After": "7"}))
    with patch("protonlite.api.time.sleep") as sleep, pytest.raises(APIError) as caught:
        api.request(
            method, path, json_body={"Overwrite": 0, "Contacts": [{}]}, accept_multiple=True
        )
    api._http.request.assert_called_once()
    sleep.assert_not_called()
    assert caught.value.status == 429 and caught.value.retry_after == 7
    assert retry_after_seconds(None) == 5
    assert retry_after_seconds("-1") is None
    assert retry_after_seconds("3600") == 3600
    with patch("protonlite.api.time.time", return_value=5):
        assert retry_after_seconds("Thu, 01 Jan 1970 00:00:12 GMT") == 7


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "multipart"])
@pytest.mark.parametrize("code", [401, 429, 307])
def test_never_repeat_a_mutation(method, code):
    client = api.ProtonAPI(session=api.Session(uid="u", access_token="a", refresh_token="r"))
    response = Mock(status_code=code, text="", headers={"Retry-After": "0"})
    response.json.return_value = {}
    with (
        patch.object(client._http, "request", return_value=response) as req,
        patch.object(client, "refresh") as refresh,
        pytest.raises(ProtonError),
    ):
        if method == "multipart":
            client.post_multipart("/fixture", {}, {})
        else:
            client.request(method, "/fixture")
    refresh.assert_not_called()
    req.assert_called_once()
    assert req.call_args.kwargs["allow_redirects"] is False


@pytest.mark.parametrize("value,delay", [("garbage", None), ("35", 35), ("1.2", None)])
def test_invalid_or_long_retry_after(value, delay):
    client = api.ProtonAPI()
    client._http.request = Mock(return_value=Mock(status_code=429, headers={"Retry-After": value}))
    with pytest.raises(api.APIError) as exc:
        client.get("/fixture")
    assert exc.value.retry_after == delay
    client._http.request.assert_called_once()


def test_get_retries_once():
    client = api.ProtonAPI()
    client._http.request = Mock(return_value=Mock(status_code=429, headers={"Retry-After": "2"}))
    with patch("protonlite.api.time.sleep") as sleep, pytest.raises(api.APIError):
        client.get("/fixture")
    sleep.assert_called_once_with(2)
    assert client._http.request.call_count == 2


def test_single_contact_read_still_retries():
    client = api.ProtonAPI()
    limited = Mock(status_code=429, headers={"Retry-After": "1"})
    success = Mock(status_code=200)
    success.json.return_value = {"Code": 1000}
    client._http.request = Mock(side_effect=[limited, success])
    with patch("protonlite.api.time.sleep") as sleep:
        assert client.get("/contacts/v4/contacts/id") == {"Code": 1000}
    sleep.assert_called_once_with(1)
    assert client._http.request.call_count == 2


@pytest.mark.parametrize("method", ["POST", "multipart"])
def test_malformed_error_payload_still_raises_api_error(method):
    client = api.ProtonAPI()
    response = Mock(status_code=502)
    response.json.return_value = ["unexpected"]
    client._http.request = Mock(return_value=response)
    with pytest.raises(api.APIError) as caught:
        if method == "multipart":
            client.post_multipart("/fixture", {}, {})
        else:
            client.post("/fixture", json_body={})
    assert caught.value.status == 502
    client._http.request.assert_called_once()
