from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, contacts


def test_batch_create_sign_and_export_once_per_key():
    from protonlite import crypto
    from test_send import _make_key

    client = ProtonMail(Mock())
    key = _make_key("fixture@example.invalid")
    client._user_keys = Mock(return_value=[crypto.KeyBundle("k", str(key), b"")])
    vcards = [f"BEGIN:VCARD\nVERSION:4.0\nUID:{i}\nFN:Person\nTEL:{i}\nEND:VCARD" for i in range(5)]
    ids = [f"id{i}" for i in range(5)]
    client.api.post.return_value = {
        "Code": 1001,
        "Responses": [{"Response": {"Code": 1000, "Contact": {"ID": ident}}} for ident in ids],
    }
    with patch.object(crypto, "unlocked", wraps=crypto.unlocked) as unlock:
        assert client.create_vcards(vcards) == ids
        assert unlock.call_count == 1
        client.api.post.assert_called_once()
        body = client.api.post.call_args.kwargs["json_body"]
        assert body["Overwrite"] == 0 and len(body["Contacts"]) == 5
        for item in body["Contacts"]:
            public, private = item["Cards"]
            assert "TEL:" not in public["Data"] and "TEL:" not in private["Data"]
            assert public["Signature"] and private["Signature"]
        saved = client.export_vcards(body["Contacts"])
        assert unlock.call_count == 2
        assert all(
            f"TEL:{i}\r\n" in data and f"UID:{i}\r\n" in data for i, data in enumerate(saved)
        )


def test_batch_reject_invalid_input_and_partial_success():
    client = ProtonMail(Mock())
    card = "BEGIN:VCARD\nVERSION:4.0\nUID:x\nFN:X\nEND:VCARD"
    for items in ([], [card] * 101, [card, card], ["a" * 2097153], [card, "invalid"]):
        with pytest.raises((ValueError, ProtonError)):
            client.create_vcards(items)
    client.api.post.assert_not_called()
    ok = {"Response": {"Code": 1000, "Contact": {"ID": "one"}}}
    for results in ([ok], [ok, ok], [ok, {"Response": {"Code": 2001}}]):
        client.api.post.reset_mock()
        client.api.post.return_value = {"Code": 1001, "Responses": results}
        with pytest.raises(ProtonError):
            client._post_contacts([[], []], contact_import=True)
        client.api.post.assert_called_once()


def test_parallel_contact_import_groups_are_bounded_and_joined():
    import threading
    from contextlib import nullcontext

    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    barrier = threading.Barrier(10, timeout=5)
    vcards = [f"BEGIN:VCARD\nVERSION:4.0\nUID:{i}\nFN:Person\nEND:VCARD" for i in range(100)]

    def post(path, json_body, **options):
        assert path == "/contacts/v4/contacts"
        assert json_body["Import"] == 1 and json_body["Overwrite"] == 0
        assert len(json_body["Contacts"]) == 10
        assert options == {"contact_import": True, "accept_multiple": True}
        barrier.wait()
        return {
            "Responses": [
                {"Response": {"Code": 1000, "Contact": {"ID": row["Cards"]}}}
                for row in json_body["Contacts"]
            ]
        }

    client.api.post.side_effect = post
    with (
        patch.object(contacts.crypto, "unlocked", return_value=nullcontext(object())),
        patch.object(
            contacts,
            "make_cards",
            side_effect=lambda public, *a, **kw: public.split("UID:")[1].splitlines()[0],
        ),
    ):
        assert client.create_vcards(vcards) == [str(i) for i in range(100)]
    assert client.api.post.call_count == 10


def test_contact_import_timeout_stays_scoped():
    from protonlite.api import ProtonAPI
    from requests.exceptions import ReadTimeout

    api = ProtonAPI(timeout=10)
    api._http.request = Mock(side_effect=[ReadTimeout(), ReadTimeout()])
    with patch("protonlite.api.time.sleep"), pytest.raises(ReadTimeout):
        api.post(
            "/contacts/v4/contacts",
            json_body={"Overwrite": 0, "Contacts": [{}]},
            accept_multiple=True,
            contact_import=True,
        )
    with pytest.raises(ReadTimeout):
        api.get("/contacts/v4/contacts")
    assert [c.kwargs["timeout"] for c in api._http.request.call_args_list] == [(10, 45), 10]


def test_one_timed_out_post_preserves_other_acknowledgements():
    from contextlib import nullcontext
    from protonlite.errors import ContactBatchError
    from requests.exceptions import ReadTimeout
    from threading import Barrier

    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    barrier = Barrier(10, timeout=5)
    vcards = [f"BEGIN:VCARD\nVERSION:4.0\nUID:{i}\nFN:Person\nEND:VCARD" for i in range(100)]

    def post(chunk, **kwargs):
        barrier.wait()
        if chunk[0] == "0":
            raise ReadTimeout("private endpoint")
        return chunk

    client._post_contacts = Mock(side_effect=post)
    with (
        patch.object(contacts.crypto, "unlocked", return_value=nullcontext(object())),
        patch.object(
            contacts,
            "make_cards",
            side_effect=lambda public, *a, **kw: public.split("UID:")[1].splitlines()[0],
        ),
        pytest.raises(ContactBatchError) as caught,
    ):
        client.create_vcards(vcards)
    assert client._post_contacts.call_count == 10
    assert (caught.value.acknowledged, caught.value.total) == (9, 10)
    assert caught.value.unconfirmed == [1]
    assert caught.value.failure == "ReadTimeout" and "private" not in str(caught.value)


@pytest.mark.parametrize("permanent", [True, False])
def test_group_picks_longest_throttle_but_never_masks_permanent_failure(permanent):
    from contextlib import nullcontext
    from protonlite.errors import ContactBatchError, APIError
    from requests.exceptions import ReadTimeout

    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    vcards = [f"BEGIN:VCARD\nVERSION:4.0\nUID:{i}\nFN:Person\nEND:VCARD" for i in range(30)]
    client._post_contacts = Mock(
        side_effect=[
            APIError(429, None, "", retry_after=4),
            APIError(429, None, "", retry_after=42),
            APIError(403, None, "") if permanent else ReadTimeout(),
        ]
    )
    with (
        patch.object(contacts.crypto, "unlocked", return_value=nullcontext(object())),
        patch.object(contacts, "make_cards", return_value=[]),
        pytest.raises(ContactBatchError) as caught,
    ):
        client.create_vcards(vcards)
    assert caught.value.status == (403 if permanent else 429)
    assert caught.value.retry_after == (None if permanent else 42)


@pytest.mark.parametrize("code", [401, 429, 307])
def test_no_automatic_import_replay(code):
    from protonlite.api import ProtonAPI, Session

    client = ProtonAPI(session=Session(uid="test", access_token="a", refresh_token="r"))
    response = Mock(status_code=code, headers={"Retry-After": "12"})
    response.json.return_value = {}
    client._http.request = Mock(return_value=response)
    with pytest.raises(ProtonError) as err:
        client.post(
            "/contacts/v4/contacts",
            json_body={"Overwrite": 0, "Import": 1, "Contacts": [{}]},
            accept_multiple=True,
            contact_import=True,
        )
    client._http.request.assert_called_once()
    assert client._http.request.call_args.kwargs["allow_redirects"] is False
    if code == 429:
        assert err.value.retry_after == 12


def test_duplicate_ids_across_requests_preserve_partial_batch_diagnostics():
    from contextlib import nullcontext
    from protonlite.errors import ContactBatchError

    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    vcards = [f"BEGIN:VCARD\nVERSION:4.0\nUID:{i}\nFN:X\nEND:VCARD" for i in range(21)]

    def reply(chunk, **kwargs):
        if chunk[0] == "20":
            return ["3"]
        return chunk

    client._post_contacts = Mock(side_effect=reply)
    with (
        patch.object(contacts.crypto, "unlocked", return_value=nullcontext(object())),
        patch.object(
            contacts,
            "make_cards",
            side_effect=lambda public, *a, **kw: public.split("UID:")[1].splitlines()[0],
        ),
        pytest.raises(ContactBatchError) as error,
    ):
        client.create_vcards(vcards)
    assert error.value.unconfirmed == [1, 3]
    assert error.value.acknowledged == 1
    assert client._post_contacts.call_count == 3
