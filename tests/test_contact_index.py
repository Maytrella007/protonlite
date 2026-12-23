"""The email index and the contact inventory answer different questions."""

from unittest.mock import Mock, call

import pytest

from protonlite import ProtonError, ProtonMail


def test_one_id_per_contact_even_without_email():
    api = Mock()
    api.get.side_effect = [
        {"Total": 2, "ContactEmails": [
            {"ContactID": "a", "Email": "a@example.org"},
            {"ContactID": "a", "Email": "b@example.org"},
        ]},
        {"Total": 2, "Contacts": [{"ID": "a"}, {"ID": "phone-only"}]},
    ]
    client = ProtonMail(api)
    assert [row["contact_id"] for row in client.list_contact_emails()] == ["a", "a"]
    assert client.list_contact_ids() == ["a", "phone-only"]
    assert api.get.call_args_list == [
        call("/contacts/v4/contacts/emails", params={"PageSize": 1000, "Page": 0}),
        call("/contacts/v4/contacts", params={"PageSize": 500, "Page": 0}),
    ]


@pytest.mark.parametrize("count", [0, 1, 500, 501, 1000, 1001])
def test_contact_pages(count):
    ids = [str(i) for i in range(count)]
    api = Mock()

    def get(path, *, params):
        assert path == "/contacts/v4/contacts"
        start = params["Page"] * params["PageSize"]
        page = ids[start:start + params["PageSize"]]
        return {"Total": count, "Contacts": [{"ID": i} for i in page]}

    api.get.side_effect = get
    assert ProtonMail(api).list_contact_ids() == ids
    assert api.get.call_count == max(1, (count + 499) // 500)


@pytest.mark.parametrize("last", [
    {"Total": 501, "Contacts": []},
    {"Total": 501, "Contacts": [{"ID": "0"}]},
    {"Total": 501, "Contacts": [{}]},
    {"Total": 501, "Contacts": [{"ID": ""}]},
    {"Total": 502, "Contacts": [{"ID": "500"}, {"ID": "501"}]},
    {"Total": 500, "Contacts": []},
])
def test_inconsistent_inventory_never_returns_a_partial_list(last):
    api = Mock()
    api.get.side_effect = [
        {"Total": 501, "Contacts": [{"ID": str(i)} for i in range(500)]},
        last,
    ]
    with pytest.raises(ProtonError):
        ProtonMail(api).list_contact_ids()


@pytest.mark.parametrize("bad", [{}, {"Total": False, "Contacts": []}, {"Total": 0}])
def test_invalid_page_is_not_an_empty_address_book(bad):
    api = Mock()
    api.get.return_value = bad
    with pytest.raises(ProtonError):
        ProtonMail(api).list_contact_ids()
