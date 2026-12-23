from unittest.mock import Mock, patch

import pytest

from protonlite import ProtonMail, ProtonError, contacts
from protonlite.client import _snapshot


def test_preserve_contact():
    original = (
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:stable-id\r\nFN:Alex\r\n"
        "item1.EMAIL;TYPE=work:test@example.invalid\r\nitem1.X-ABLabel:Office\r\n"
        "BDAY:20000101\r\nADR:;;1 Main St;Town;;;\r\nEND:VCARD\r\n"
    )
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "Contact": {"Cards": [{"Type": 2, "Data": original}]}
    }
    with (
        patch.object(client, "_user_keys", return_value=[object()]),
        patch.object(contacts, "make_cards", return_value=[]) as pack,
    ):
        client.update_contact("person", note="Fixture")
    public, private = pack.call_args.args[:2]
    assert public == original
    assert "UID:stable-id" in private and "NOTE:Fixture" in private
    assert "NOTE" not in public
    client.api.put.assert_called_once()


def test_unreadable_contact_is_not_overwritten():
    client = ProtonMail(Mock())
    client.api.get.return_value = {
        "Contact": {"Cards": [{"Type": 3, "Data": "private"}]}
    }
    with (
        patch.object(client, "_user_keys", return_value=[object()]),
        patch.object(
            contacts.crypto, "decrypt_text", side_effect=ProtonError("unavailable")
        ),
        pytest.raises(ProtonError),
    ):
        client.update_contact("person", name="Alex")
    client.api.put.assert_not_called()


def test_stale_records_do_not_write():
    client = ProtonMail(Mock())
    client.api.get.return_value = {"Contact": {"ID": "c", "Cards": []}}
    with patch.object(client, "_user_keys", return_value=[]):
        _, snapshot = client.review_contact("c")
        client.api.get.return_value["Contact"]["Name"] = "changed"
        with pytest.raises(ProtonError):
            client.update_contact("c", name="update", expected_snapshot=snapshot)
        with pytest.raises(ProtonError):
            client.remove_contact("c", expected_snapshot=snapshot)
    client.api.put.assert_not_called()
    client.api.post.assert_not_called()


def test_card_merge_preserves_labels_and_private_fields():
    client = ProtonMail(Mock())

    def contact(key):
        return {
            "ID": key,
            "Cards": [
                {
                    "Type": 2,
                    "Data": f"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{key}\r\nitem1.EMAIL;TYPE=work:{key}@example.org\r\nitem1.X-ABLabel:Work\r\nEND:VCARD\r\n",
                }
            ],
        }

    a, b = contact("a"), contact("b")
    client.api.get.side_effect = [{"Contact": b}, {"Contact": a}]
    with (
        patch.object(client, "_user_keys", return_value=[object()]),
        patch.object(contacts, "make_cards", return_value=[]) as make,
    ):
        assert client.merge_contacts("a", "b", _snapshot(a), _snapshot(b))
        card = make.call_args.args[0]
        assert (
            "UID:a" in card
            and "item2.EMAIL;TYPE=work:b@example.org" in card
            and "item2.X-ABLabel:Work" in card
        )
        assert client.api.put.call_count == 1 and client.api.put.call_args.args == (
            "/contacts/v4/contacts/a",
        )


def test_raw_contact_edits_round_trip():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    original = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c\r\nFN:Test\r\nEMAIL:a@example.org\r\nEND:VCARD\r\n"
    client.api.get.return_value = {
        "Contact": {"ID": "c", "Cards": [{"Type": 2, "Data": original}]}
    }
    data, tag = client.read_vcard("c")
    with patch.object(contacts, "make_cards", return_value=[]) as make:
        client.save_vcard(
            data.replace("END:VCARD", "ADR:;;1 Example St;;;;\r\nEND:VCARD"), "c", tag
        )
        assert "ADR:" not in make.call_args.args[0]
        assert "ADR:" in make.call_args.args[1]
        with pytest.raises(ProtonError):
            client.save_vcard(data.replace("UID:c", "UID:wrong"), "c", tag)


def test_legacy_cards_read_without_permitting_rewrite():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    public = "BEGIN:VCARD\nVERSION:4.0\nEMAIL:x@example.org\nEND:VCARD"
    private = "BEGIN:VCARD\nVERSION:4.0\nTEL:123\nEND:VCARD"
    rows = [{"Type": 0, "Data": public}, {"Type": 1, "Data": "cipher"}]
    client.api.get.return_value = {
        "Contact": {"ID": "secret", "Name": "Test", "Cards": rows}
    }
    with patch.object(contacts.crypto, "decrypt_text", return_value=private):
        data, tag = client.read_vcard("secret")
        assert (data, tag) == client.read_vcard("secret")
        assert "secret" not in data and data.count("UID:") == 1
        assert "TEL:123" in data and "EMAIL:x@example.org" in data
        with pytest.raises(ProtonError):
            client.save_vcard(data, "secret", tag)
        client.api.put.assert_not_called()
    with patch.object(contacts.crypto, "decrypt_text", side_effect=ProtonError()):
        with pytest.raises(ProtonError):
            client.read_vcard("secret")


@pytest.mark.parametrize("email", ["", "item1.EMAIL;PREF=1:test@example.org\r\n"])
def test_create_imported_card_matches_native_format(email):
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    client.api.post.return_value = {
        "Code": 1001,
        "Responses": [{"Response": {"Code": 1000, "Contact": {"ID": "new"}}}],
    }
    card = (
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:stable\r\nFN:Test\r\n"
        + email
        + "TEL:123\r\nEND:VCARD\r\n"
    )
    with patch.object(
        contacts, "make_cards", return_value=["signed", "encrypted"]
    ) as pack:
        assert client.save_vcard(card) == "new"
        assert pack.call_args.args[:2] == contacts.build_contact_cards(
            name="Test",
            emails=["test@example.org"] if email else [],
            phones=["123"],
            uid="stable",
        )
    client.api.post.assert_called_once_with(
        "/contacts/v4/contacts",
        json_body={
            "Contacts": [{"Cards": ["signed", "encrypted"]}],
            "Overwrite": 0,
            "Labels": 0,
        },
        accept_multiple=True,
    )


@pytest.mark.parametrize(
    "payload,code",
    [
        (
            {
                "Code": 1001,
                "Responses": [
                    {
                        "Response": {
                            "Code": 2001,
                            "Error": "private",
                            "Contact": {"ID": "bad"},
                        }
                    }
                ],
            },
            2001,
        ),
        ({"Code": 1001, "Responses": []}, None),
        ({"Responses": [{"Response": {"Code": 1000, "Contact": {}}}]}, None),
        ({"Responses": [{"Response": {"Code": "private"}}]}, None),
        ({"Responses": [{"Response": {"Contact": {"ID": "bad/id"}}}]}, None),
        ({"Responses": [{}, {}]}, None),
    ],
)
def test_contact_rejection_does_not_leak_or_repeat(payload, code):
    from protonlite.errors import ContactCreateError

    client = ProtonMail(Mock())
    client.api.post.return_value = payload
    with pytest.raises(ContactCreateError) as caught:
        client._post_contact([])
    assert caught.value.code == code
    assert "private" not in str(caught.value)
    client.api.post.assert_called_once()


@pytest.mark.parametrize("uid", ["", "UID:first\nUID:second\n"])
def test_import_requires_exactly_one_uid(uid):
    client = ProtonMail(Mock())
    with pytest.raises(ProtonError):
        client.save_vcard(f"BEGIN:VCARD\nVERSION:4.0\n{uid}FN:Test\nEND:VCARD")
    client.api.post.assert_not_called()


def test_private_email_cannot_migrate_to_clear_card():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    header = "BEGIN:VCARD\nVERSION:4.0\nUID:c\n"
    public = header + "FN:Test\nEND:VCARD"
    private = header + "EMAIL:test@example.org\nEND:VCARD"
    client.api.get.return_value = {
        "Contact": {
            "ID": "c",
            "Cards": [{"Type": 2, "Data": public}, {"Type": 3, "Data": "encrypted"}],
        }
    }
    with patch.object(contacts.crypto, "decrypt_text", return_value=private):
        data, tag = client.read_vcard("c")
        with pytest.raises(ProtonError, match="private properties"):
            client.save_vcard(data, "c", tag)
    client.api.put.assert_not_called()


def test_merge_only_appends_missing_private_fields_and_keeps_source():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])

    def record(key):
        return {
            "ID": key,
            "Cards": [
                {
                    "Type": 2,
                    "Data": f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\nFN:Test\nEND:VCARD",
                },
                {"Type": 3, "Data": key},
            ],
        }

    def decrypt(key, *args, **kwargs):
        phone = "TEL;TYPE=cell:0400 123 456\n" if key == "b" else ""
        return f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\nNOTE:{key}\n{phone}URL:https://example.org\nEND:VCARD"

    a, b = record("a"), record("b")
    client.api.get.side_effect = [{"Contact": b}, {"Contact": a}]
    with (
        patch.object(contacts.crypto, "decrypt_text", side_effect=decrypt),
        patch.object(contacts, "make_cards", return_value=[]) as make,
    ):
        assert client.merge_contacts("a", "b", _snapshot(a), _snapshot(b))
    public, private = make.call_args.args[:2]
    assert "TEL" not in public and "TEL;TYPE=cell:0400 123 456" in private
    assert (
        "NOTE:a" in private and "NOTE:b" not in private and private.count("URL:") == 1
    )
    client.api.put.assert_called_once_with(
        "/contacts/v4/contacts/a", json_body={"Cards": []}
    )
    client.api.delete.assert_not_called()


def test_email_merge_keeps_its_private_label_and_avoids_group_collisions():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])

    def record(key):
        email = "item1.EMAIL:x@example.org\n" if key == "b" else ""
        return {
            "ID": key,
            "Cards": [
                {
                    "Type": 2,
                    "Data": f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\nFN:Test\n{email}END:VCARD",
                },
                {"Type": 3, "Data": key},
            ],
        }

    def decrypt(key, *args, **kwargs):
        field = "item1.X-ABLabel:Work" if key == "b" else "item1.TEL:123"
        return f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\n{field}\nEND:VCARD"

    a, b = record("a"), record("b")
    client.api.get.side_effect = [{"Contact": b}, {"Contact": a}]
    with (
        patch.object(contacts.crypto, "decrypt_text", side_effect=decrypt),
        patch.object(contacts, "make_cards", return_value=[]) as make,
    ):
        assert client.merge_contacts("a", "b", _snapshot(a), _snapshot(b))
    public, private = make.call_args.args[:2]
    assert "item2.EMAIL:x@example.org" in public and "Work" not in public
    assert "item2.X-ABLabel:Work" in private and "item1.TEL:123" in private


def test_removing_first_email_preserves_remaining_email_parameters():
    public = (
        "BEGIN:VCARD\nVERSION:4.0\nUID:u\nFN:Person\n"
        "item1.EMAIL;TYPE=home:old@example.org\n"
        'item2.EMAIL;TYPE=work;X-LABEL="hours:9":keep@example.org\nEND:VCARD'
    )
    raw = {"Cards": [{"Type": 2, "Data": public}]}
    signed, _ = contacts.edit_cards(raw, [], emails=["keep@example.org"])
    assert 'item2.EMAIL;TYPE=work;X-LABEL="hours:9":keep@example.org' in signed
    assert "old@example.org" not in signed
    assert contacts.parse_vcard(public)["emails"] == ["old@example.org", "keep@example.org"]


def test_ambiguous_scalar_update_does_not_drop_other_names():
    public = "BEGIN:VCARD\nVERSION:4.0\nUID:u\nFN:Alex\nFN;LANGUAGE=fr:Alexis\nEND:VCARD"
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])
    client.api.get.return_value = {"Contact": {"ID": "u", "Cards": [{"Type": 2, "Data": public}]}}
    with pytest.raises(ProtonError, match="Ambiguous"):
        client.update_contact("u", name="Alexander")
    client.api.put.assert_not_called()


def test_incomplete_delete_is_not_confirmed():
    client = ProtonMail(Mock())
    original = {"ID": "u", "Cards": []}
    client.api.get.return_value = {"Contact": original}
    client.api.put.return_value = {"Code": 1001, "Responses": []}
    assert not client.remove_contact("u", expected_snapshot=_snapshot(original))


def test_urls_with_case_sensitive_paths_are_distinct_on_merge():
    client = ProtonMail(Mock())
    client._user_keys = Mock(return_value=[object()])

    def record(key):
        return {
            "ID": key,
            "Cards": [
                {"Type": 2, "Data": f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\nFN:Person\nEND:VCARD"},
                {
                    "Type": 3,
                    "Data": f"BEGIN:VCARD\nVERSION:4.0\nUID:{key}\nURL:https://example.org/{key}\nEND:VCARD",
                },
            ],
        }

    a, b = record("foo"), record("Foo")
    client.api.get.side_effect = [{"Contact": b}, {"Contact": a}]
    with (
        patch.object(contacts.crypto, "decrypt_text", side_effect=lambda data, *a, **kw: data),
        patch.object(contacts, "make_cards", return_value=[]) as make,
    ):
        assert client.merge_contacts("foo", "Foo", _snapshot(a), _snapshot(b))
    assert make.call_args.args[1].count("URL:https://example.org/") == 2


def test_prepend_email_keeps_group_on_original_address():
    raw = {
        "Cards": [
            {
                "Type": 2,
                "Data": "BEGIN:VCARD\nVERSION:4.0\nUID:c\nitem1.EMAIL:old@example.org\nEND:VCARD",
            }
        ]
    }
    public, _ = contacts.edit_cards(raw, [], emails=["new@example.org", "old@example.org"])
    assert "\r\nEMAIL:new@example.org\r\nitem1.EMAIL:old@example.org\r\n" in public
