#!/usr/bin/env python3
"""Hardened zero-disk-plaintext launcher for ComfyUI on Google Colab.

Security guarantees:
1. Reads COMFY_CRYPTO_KEY (and optional COMFY_AUTH_TOKEN) from RAM tmpfs (/dev/shm) and
   immediately unlinks the file, OR inherits them from environment / Colab Secrets.
2. Places ComfyUI input/output/temp directories and logs on /dev/shm (volatile RAM tmpfs)
   so no accidental scratch files ever touch Colab's persistent disk.
3. Starts ComfyUI with --disable-metadata --preview-method none --listen 127.0.0.1.
4. Verifies /secure_crypto/health before optionally exposing via Cloudflare Tunnel.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request


def read_and_unlink_secret(shm_path: str, env_var: str, required: bool = False) -> str:
    """Read a secret from a RAM-only file and immediately delete it, or fall back to env."""
    val = ""
    if shm_path and os.path.exists(shm_path):
        with open(shm_path, "r", encoding="utf-8") as f:
            val = f.read().strip()
        try:
            os.remove(shm_path)
        except OSError:
            pass
    if not val:
        val = os.environ.get(env_var, "").strip()
    if required and not val:
        raise RuntimeError(
            f"Missing required secret '{env_var}'. "
            f"Provide it via env var {env_var} or write it to {shm_path} before launching."
        )
    return val


def ensure_cloudflared(bin_path: str = "/usr/local/bin/cloudflared") -> str:
    if os.path.exists(bin_path):
        return bin_path
    url = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
    subprocess.run(["wget", "-qO", bin_path, url], check=True)
    os.chmod(bin_path, 0o755)
    return bin_path


def wait_for_health(port: int, auth_token: str, timeout_sec: int = 180) -> dict:
    url = f"http://127.0.0.1:{port}/secure_crypto/health"
    headers = {"X-Comfy-Auth": auth_token} if auth_token else {}
    deadline = time.time() + timeout_sec
    last_err = None
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=3) as r:
                if r.status == 200:
                    return json.loads(r.read().decode("utf-8"))
        except Exception as exc:
            last_err = exc
            time.sleep(2)
    raise RuntimeError(f"ComfyUI secure_crypto health check failed after {timeout_sec}s: {last_err}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardened Colab launcher for ComfyUI Secure Crypto")
    parser.add_argument("--comfy-dir", default="/content/ComfyUI", help="Path to ComfyUI directory")
    parser.add_argument("--port", type=int, default=8188, help="Local listen port")
    parser.add_argument("--shm-root", default="/dev/shm/comfy_secure", help="RAM tmpfs root for ephemeral dirs")
    parser.add_argument(
        "--drive-encrypted-out",
        default="",
        help="Optional Google Drive path for encrypted_disk (.enc ciphertext only) outputs",
    )
    parser.add_argument("--ttl", type=int, default=600, help="RAM ciphertext TTL in seconds")
    parser.add_argument("--no-tunnel", action="store_true", help="Skip cloudflared (use when using SSH port forwarding)")
    parser.add_argument("--key-file", default="/dev/shm/.comfy_crypto_key", help="RAM file for COMFY_CRYPTO_KEY")
    parser.add_argument("--auth-file", default="/dev/shm/.comfy_auth_token", help="RAM file for COMFY_AUTH_TOKEN")
    args = parser.parse_args()

    crypto_key = read_and_unlink_secret(args.key_file, "COMFY_CRYPTO_KEY", required=True)
    auth_token = read_and_unlink_secret(args.auth_file, "COMFY_AUTH_TOKEN", required=False)

    in_dir = os.path.join(args.shm_root, "input")
    temp_dir = os.path.join(args.shm_root, "temp")
    out_dir = args.drive_encrypted_out or os.path.join(args.shm_root, "output")
    for d in (args.shm_root, in_dir, temp_dir, out_dir):
        os.makedirs(d, exist_ok=True)

    # Stop stale instances cleanly
    subprocess.run("pkill -f 'ComfyUI/main.py' || pkill -f 'main.py --listen' || true", shell=True)
    if not args.no_tunnel:
        subprocess.run("pkill -f cloudflared || true", shell=True)

    env = os.environ.copy()
    env["COMFY_CRYPTO_KEY"] = crypto_key
    env["COMFY_CRYPTO_TTL"] = str(args.ttl)
    if auth_token:
        env["COMFY_AUTH_TOKEN"] = auth_token
    else:
        env.pop("COMFY_AUTH_TOKEN", None)

    comfy_log = os.path.join(args.shm_root, "comfy.log")
    cmd = [
        sys.executable,
        "main.py",
        "--listen",
        "127.0.0.1",
        "--port",
        str(args.port),
        "--disable-metadata",
        "--preview-method",
        "none",
        "--input-directory",
        in_dir,
        "--output-directory",
        out_dir,
        "--temp-directory",
        temp_dir,
    ]
    subprocess.Popen(
        cmd,
        cwd=args.comfy_dir,
        env=env,
        stdout=open(comfy_log, "w"),
        stderr=subprocess.STDOUT,
    )

    health = wait_for_health(args.port, auth_token)
    if not health.get("key_configured"):
        raise RuntimeError("Health check reported key_configured=False!")
    print(
        f"COMFY_SECURE_READY port={args.port} "
        f"key_configured={health.get('key_configured')} "
        f"auth_enabled={health.get('auth_enabled')} "
        f"out_dir={out_dir}",
        flush=True,
    )

    if args.no_tunnel:
        print("TUNNEL_SKIPPED (use SSH port forwarding: ssh -N -L 8188:127.0.0.1:8188 <host>)", flush=True)
        return 0

    cf_bin = ensure_cloudflared()
    cf_log = os.path.join(args.shm_root, "cf.log")
    subprocess.Popen(
        [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{args.port}"],
        stdout=open(cf_log, "w"),
        stderr=subprocess.STDOUT,
    )
    tunnel = ""
    for _ in range(30):
        time.sleep(2)
        if os.path.exists(cf_log):
            txt = open(cf_log, "r", encoding="utf-8", errors="replace").read()
            m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", txt)
            if m:
                tunnel = m.group(0)
                break
    if not tunnel:
        raise RuntimeError(f"Failed to obtain cloudflared tunnel URL. Check {cf_log}.")
    print(f"TUNNEL_URL={tunnel}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
