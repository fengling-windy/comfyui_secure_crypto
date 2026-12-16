"""AES-256-GCM authenticated encryption primitives shared by ComfyUI nodes and local client."""

import base64
import hashlib
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOB_MAGIC = b"CSCR1\x00"  # 6 bytes
NONCE_SIZE = 12          # 96-bit GCM nonce
TEXT_PREFIX = "enc_v1:"


def generate_key() -> str:
    """Generate a URL-safe base64-encoded 256-bit random key."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def parse_key(raw: str) -> bytes:
    """Parse a 32-byte key from base64/hex string, or derive 32 bytes via SHA-256."""
    s = raw.strip()
    if not s:
        raise ValueError("Encryption key is empty.")
    # Try hex (64 chars = 32 bytes)
    if len(s) == 64:
        try:
            b = bytes.fromhex(s)
            if len(b) == 32:
                return b
        except ValueError:
            pass
    # Try urlsafe / standard base64 (32 bytes)
    try:
        padded = s + "=" * (-len(s) % 4)
        b = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(b) == 32:
            return b
    except Exception:
        pass
    # Fallback: derive 32-byte key from passphrase
    return hashlib.sha256(s.encode("utf-8")).digest()


def load_key_from_env(env_var: str = "COMFY_CRYPTO_KEY") -> bytes:
    """Load the encryption key from an environment variable so it never enters workflow JSON."""
    val = os.environ.get(env_var, "").strip()
    if not val:
        raise RuntimeError(
            f"Environment variable '{env_var}' is not set. "
            f"Start ComfyUI with {env_var}=<your-key>."
        )
    return parse_key(val)


def encrypt_bytes(data: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """Encrypt arbitrary bytes with AES-256-GCM."""
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(key).encrypt(nonce, data, aad or None)
    return BLOB_MAGIC + nonce + ct


def decrypt_bytes(blob: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """Decrypt bytes encrypted by encrypt_bytes()."""
    if not blob.startswith(BLOB_MAGIC):
        raise ValueError("Invalid ciphertext header (not a CSCR1 encrypted blob).")
    offset = len(BLOB_MAGIC)
    nonce = blob[offset : offset + NONCE_SIZE]
    ct = blob[offset + NONCE_SIZE :]
    if len(nonce) != NONCE_SIZE or len(ct) < 16:
        raise ValueError("Truncated ciphertext blob.")
    return AESGCM(key).decrypt(nonce, ct, aad or None)


def encrypt_text(plaintext: str, key: bytes, aad: bytes = b"prompt") -> str:
    """Encrypt UTF-8 text (e.g., prompt) into a compact enc_v1:<base64> token."""
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad or None)
    b64 = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return TEXT_PREFIX + b64


def decrypt_text(token: str, key: bytes, aad: bytes = b"prompt") -> str:
    """Decrypt an enc_v1:<base64> token back into UTF-8 text."""
    s = token.strip()
    if not s.startswith(TEXT_PREFIX):
        raise ValueError(f"Expected encrypted text starting with '{TEXT_PREFIX}'.")
    raw = base64.urlsafe_b64decode(s[len(TEXT_PREFIX) :].encode("ascii"))
    if len(raw) < NONCE_SIZE + 16:
        raise ValueError("Truncated encrypted text token.")
    nonce, ct = raw[:NONCE_SIZE], raw[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ct, aad or None).decode("utf-8")
