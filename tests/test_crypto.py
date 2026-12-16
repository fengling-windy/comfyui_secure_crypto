import os
import unittest

from crypto_core import (
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
    generate_key,
    parse_key,
)


class TestCryptoCore(unittest.TestCase):
    def setUp(self):
        self.key_str = generate_key()
        self.key = parse_key(self.key_str)
        os.environ["COMFY_CRYPTO_KEY"] = self.key_str

    def test_key_parsing(self):
        self.assertEqual(len(self.key), 32)
        self.assertEqual(len(parse_key(self.key.hex())), 32)
        self.assertEqual(len(parse_key("custom-passphrase")), 32)

    def test_prompt_roundtrip_and_tamper(self):
        prompt = "masterpiece, secret prompt 测试 123"
        token = encrypt_text(prompt, self.key)
        self.assertTrue(token.startswith("enc_v1:"))
        self.assertNotIn(prompt, token)
        self.assertEqual(decrypt_text(token, self.key), prompt)

        wrong_key = parse_key(generate_key())
        with self.assertRaises(Exception):
            decrypt_text(token, wrong_key)

    def test_binary_roundtrip_and_tamper(self):
        raw = b"\x89PNG\r\n\x1a\n" + os.urandom(2048)
        enc = encrypt_bytes(raw, self.key, aad=b"image")
        self.assertNotIn(raw, enc)
        self.assertEqual(decrypt_bytes(enc, self.key, aad=b"image"), raw)

        tampered = bytearray(enc)
        tampered[-1] ^= 0xFF
        with self.assertRaises(Exception):
            decrypt_bytes(bytes(tampered), self.key, aad=b"image")


if __name__ == "__main__":
    unittest.main()
