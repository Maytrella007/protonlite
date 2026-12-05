"""Tests for decrypting a key-packet plus data-packet message back to bytes.

No network: a throwaway key encrypts each literal format a sender can choose,
and the bytes that come back have to be the bytes that went in.
"""

from __future__ import annotations

import base64
import os
import unittest
import warnings

from protonlite import calendar as cal, crypto, send
from protonlite.crypto import KeyBundle

TITLES = ("17 år", "Jul \U0001f384", "plain ascii", "Ã¥ is not å")


class DecryptAttachmentText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore")
        from pgpy import PGPKey, PGPUID
        from pgpy.constants import (
            CompressionAlgorithm,
            HashAlgorithm,
            KeyFlags,
            PubKeyAlgorithm,
            SymmetricKeyAlgorithm,
        )

        key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
        key.add_uid(
            PGPUID.new("Cal", email="cal@proton.me"),
            usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
            hashes=[HashAlgorithm.SHA256],
            ciphers=[SymmetricKeyAlgorithm.AES256],
            compression=[CompressionAlgorithm.Uncompressed],
        )
        cls.public = str(key.pubkey)
        cls.bundle = KeyBundle(id="cal", armored=str(key), passphrase=b"")
        cls.session = os.urandom(32)
        cls.key_packet = base64.b64decode(cal.wrap_session_key(cls.session, cls.public))

    def data_packet(self, payload, fmt: str) -> bytes:
        import pgpy
        from pgpy.constants import CompressionAlgorithm

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            message = pgpy.PGPMessage.new(
                payload, format=fmt, compression=CompressionAlgorithm.Uncompressed
            )
            encrypted = send._encrypt_with(self.public, message, self.session)
        return send._take(bytes(encrypted), (send.TAG_SEIPD, send.TAG_SED))

    def opened(self, payload, fmt: str) -> bytes:
        return crypto.decrypt_attachment(
            self.key_packet, self.data_packet(payload, fmt), [self.bundle]
        )

    def test_a_utf8_literal_comes_back_as_its_utf8_bytes(self):
        # Format "u" is what Proton's own clients and encrypt_card write.
        for title in TITLES:
            with self.subTest(title=title):
                self.assertEqual(self.opened(title, "u"), title.encode("utf-8"))

    def test_a_text_literal_comes_back_as_its_utf8_bytes(self):
        for title in TITLES:
            with self.subTest(title=title):
                self.assertEqual(self.opened(title, "t"), title.encode("utf-8"))

    def test_a_binary_literal_comes_back_untouched(self):
        raw = bytes(range(256))
        self.assertEqual(self.opened(raw, "b"), raw)

    def test_an_event_card_keeps_its_emoji_and_accents(self):
        for title in TITLES:
            with self.subTest(title=title):
                ical = cal.vevent("UID-1", [("SUMMARY", title)])
                data, _sig = cal.encrypt_card(ical, self.session, self.public)
                raw = {
                    "ID": "EV1",
                    "StartTime": 1790083800,
                    "EndTime": 1790087400,
                    "SharedKeyPacket": base64.b64encode(self.key_packet).decode(),
                    "SharedEvents": [{"Type": 3, "Data": data}],
                }
                self.assertEqual(cal.decrypt_event(raw, self.bundle).title, title)


if __name__ == "__main__":
    unittest.main()
