"""Local Python client for end-to-end encrypted ComfyUI generation (zero plaintext on remote disk)."""

import argparse
import json
import os
import pathlib
import secrets
import sys
import time
import urllib.request

from .crypto_core import (
    decrypt_bytes,
    encrypt_bytes,
    encrypt_text,
    generate_key,
    load_key_from_env,
    parse_key,
)


class SecureComfyClient:
    def __init__(
        self,
        server: str,
        key: str | bytes | None = None,
        key_env: str = "COMFY_CRYPTO_KEY",
        auth_token: str | None = None,
        auth_env: str = "COMFY_AUTH_TOKEN",
    ):
        self.server = server.rstrip("/")
        if key is None:
            self.key = load_key_from_env(key_env)
        elif isinstance(key, bytes):
            self.key = key
        else:
            self.key = parse_key(key)
        self.headers = {"User-Agent": "Mozilla/5.0"}
        tok = auth_token if auth_token is not None else os.environ.get(auth_env, "").strip()
        if tok:
            self.headers["X-Comfy-Auth"] = tok

    def health(self) -> dict:
        req = urllib.request.Request(f"{self.server}/secure_crypto/health", headers=self.headers)
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode())

    def encrypt_prompt(self, prompt: str) -> str:
        return encrypt_text(prompt, self.key, aad=b"prompt")

    def upload_encrypted_image(self, image_path: str | pathlib.Path, ttl: int = 1800) -> str:
        """Encrypt a local reference image in memory and upload ciphertext to remote RAM."""
        raw = pathlib.Path(image_path).read_bytes()
        enc = encrypt_bytes(raw, self.key, aad=b"ref_image")
        req = urllib.request.Request(
            f"{self.server}/secure_crypto/upload?ttl={ttl}",
            data=enc,
            headers={**self.headers, "Content-Type": "application/octet-stream"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode())["image_id"]

    def delete_remote_input(self, image_id: str) -> None:
        req = urllib.request.Request(
            f"{self.server}/secure_crypto/input/{image_id}",
            headers=self.headers,
            method="DELETE",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()

    def clear_history(self, prompt_id: str) -> None:
        req = urllib.request.Request(
            f"{self.server}/history",
            data=json.dumps({"delete": [prompt_id]}).encode(),
            headers={**self.headers, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                r.read()
        except Exception:
            pass

    def submit_and_download(
        self,
        workflow: dict,
        out_path: str | pathlib.Path,
        *,
        keep_encrypted_local: bool = False,
        clear_remote_history: bool = True,
        poll_interval: float = 2.0,
    ) -> list[pathlib.Path]:
        """Submit encrypted workflow, fetch ciphertext from remote RAM, decrypt locally."""
        req = urllib.request.Request(
            f"{self.server}/prompt",
            data=json.dumps({"prompt": workflow}).encode(),
            headers={**self.headers, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            pid = json.loads(r.read().decode())["prompt_id"]

        t0 = time.time()
        saved_paths: list[pathlib.Path] = []
        base_out = pathlib.Path(out_path)
        base_out.parent.mkdir(parents=True, exist_ok=True)

        while True:
            time.sleep(poll_interval)
            h_req = urllib.request.Request(f"{self.server}/history/{pid}", headers=self.headers)
            with urllib.request.urlopen(h_req, timeout=30) as rh:
                h = json.loads(rh.read().decode())
            if pid not in h:
                continue

            st = h[pid].get("status", {})
            if st.get("status_str") == "error":
                raise RuntimeError(json.dumps(st, ensure_ascii=False)[:800])

            el = time.time() - t0
            for node_out in h[pid].get("outputs", {}).values():
                files = node_out.get("encrypted_files", [])
                for idx, item in enumerate(files):
                    fid = item["id"]
                    pop_req = urllib.request.Request(
                        f"{self.server}/secure_crypto/pop/{fid}", headers=self.headers
                    )
                    with urllib.request.urlopen(pop_req, timeout=90) as rv:
                        enc_bytes = rv.read()

                    target = (
                        base_out
                        if len(files) == 1
                        else base_out.with_stem(f"{base_out.stem}_{idx}")
                    )
                    if keep_encrypted_local:
                        enc_target = target.with_suffix(target.suffix + ".enc")
                        enc_target.write_bytes(enc_bytes)
                        saved_paths.append(enc_target)
                        print(f"[OK-ENC] {enc_target.name} ({len(enc_bytes)/1024:.1f}KB, {el:.1f}s)", flush=True)
                    else:
                        aad = item.get("media_type", "image").encode("ascii")
                        plain_bytes = decrypt_bytes(enc_bytes, self.key, aad=aad)
                        target.write_bytes(plain_bytes)
                        saved_paths.append(target)
                        print(f"[OK-DEC] {target.name} ({len(plain_bytes)/1024:.1f}KB, {el:.1f}s)", flush=True)

            if clear_remote_history:
                self.clear_history(pid)
            return saved_paths


def _infer_media_aad(path: str, media_type: str) -> bytes:
    if media_type != "auto":
        return media_type.encode("ascii")
    lower = path.lower()
    for ext in (".mp4.enc", ".webm.enc", ".gif.enc", ".mov.enc", ".mkv.enc"):
        if lower.endswith(ext):
            return b"video"
    return b"image"


def _cli() -> int:
    parser = argparse.ArgumentParser(description="ComfyUI Secure Crypto CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("genkey", help="Generate a new 256-bit AES encryption key")
    sub.add_parser("gentoken", help="Generate a random API access token (for COMFY_AUTH_TOKEN)")
    sub.add_parser("genenv", help="Generate both COMFY_CRYPTO_KEY and COMFY_AUTH_TOKEN as shell exports")

    p_dec = sub.add_parser("decrypt", help="Decrypt a local .enc image or video file")
    p_dec.add_argument("src", help="Encrypted .enc file path")
    p_dec.add_argument("dst", help="Output plaintext image/video path")
    p_dec.add_argument(
        "--type",
        choices=["auto", "image", "video"],
        default="auto",
        help="Media AAD type (default: auto-detected from filename)",
    )
    p_dec.add_argument("--key-env", default="COMFY_CRYPTO_KEY", help="Env var holding key")

    args = parser.parse_args()
    if args.cmd == "genkey":
        print(generate_key())
        return 0
    if args.cmd == "gentoken":
        print(secrets.token_urlsafe(32))
        return 0
    if args.cmd == "genenv":
        print(f'export COMFY_CRYPTO_KEY="{generate_key()}"')
        print(f'export COMFY_AUTH_TOKEN="{secrets.token_urlsafe(32)}"')
        return 0
    if args.cmd == "decrypt":
        key = load_key_from_env(args.key_env)
        aad = _infer_media_aad(args.src, args.type)
        plain = decrypt_bytes(pathlib.Path(args.src).read_bytes(), key, aad=aad)
        pathlib.Path(args.dst).write_bytes(plain)
        print(f"Decrypted ({aad.decode()}) -> {args.dst} ({len(plain)} bytes)")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(_cli())
