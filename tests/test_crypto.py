import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from comfyui_secure_crypto import EncryptedSaveVideoObject, _RAM_OUTPUTS
from comfyui_secure_crypto.client import _infer_media_aad
from comfyui_secure_crypto.crypto_core import (
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
    generate_key,
    parse_key,
)


class _MockVideo:
    def __init__(self, payload: bytes):
        self.payload = payload

    def save_to(self, buf, format="mp4", metadata=None):
        buf.write(self.payload)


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

    def test_video_object_memory_only_and_aad_isolation(self):
        fake_mp4 = b"\x00\x00\x00\x18ftypmp42" + os.urandom(4096)
        node = EncryptedSaveVideoObject()
        res = node.save_encrypted_video_object(
            _MockVideo(fake_mp4),
            filename_prefix="clip",
            format="mp4",
            storage_mode="memory_only",
        )
        files = res["ui"]["encrypted_files"]
        self.assertEqual(len(files), 1)
        info = files[0]
        self.assertEqual(info["media_type"], "video")
        self.assertEqual(info["storage_mode"], "memory_only")

        entry = _RAM_OUTPUTS.pop(info["id"])
        self.assertIsNone(entry["disk_path"])
        self.assertNotIn(fake_mp4, entry["data"])

        # Decrypting with video AAD succeeds; image AAD must fail
        self.assertEqual(decrypt_bytes(entry["data"], self.key, aad=b"video"), fake_mp4)
        with self.assertRaises(Exception):
            decrypt_bytes(entry["data"], self.key, aad=b"image")

    def test_cli_media_aad_inference(self):
        self.assertEqual(_infer_media_aad("out.mp4.enc", "auto"), b"video")
        self.assertEqual(_infer_media_aad("out.webm.enc", "auto"), b"video")
        self.assertEqual(_infer_media_aad("out.gif.enc", "auto"), b"video")
        self.assertEqual(_infer_media_aad("out.png.enc", "auto"), b"image")
        self.assertEqual(_infer_media_aad("raw.bin", "video"), b"video")


if __name__ == "__main__":
    unittest.main()
