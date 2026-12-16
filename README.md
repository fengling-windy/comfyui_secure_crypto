# ComfyUI Secure Crypto (`comfyui_secure_crypto`)

End-to-end **AES-256-GCM** encryption custom nodes and Python client for [ComfyUI](https://github.com/comfyanonymous/ComfyUI).

Designed for cloud / remote ComfyUI deployments (e.g. Google Colab, RunPod, remote GPU servers behind Cloudflare Tunnel):
- **Zero plaintext images on remote disk**: generated images are encoded in RAM with zero metadata, encrypted with AES-256-GCM, and served from an ephemeral in-memory buffer (`memory_only` mode) or written only as `.enc` ciphertext (`encrypted_disk` mode).
- **Encrypted prompts**: prompts are encrypted locally before hitting `/prompt`, so neither `/prompt`, `/history`, logs, nor PNG metadata ever contain plaintext prompts.
- **Encrypted reference images (Img2Img / ControlNet)**: reference images are encrypted locally, uploaded to remote RAM via `/secure_crypto/upload`, and decrypted strictly in memory by `EncryptedLoadImage`.
- **Key isolation**: the 256-bit key is injected via environment variable (`COMFY_CRYPTO_KEY`) and never appears in workflow JSON.

---

## Nodes Included

| Node | Purpose |
| --- | --- |
| `EncryptedCLIPTextEncode` | Decrypts `enc_v1:...` prompt in RAM and encodes with CLIP. |
| `EncryptedTextDecrypt` | Decrypts `enc_v1:...` text in RAM for downstream string nodes. |
| `EncryptedSaveImage` | Encodes `IMAGE` tensors in RAM (no metadata), encrypts with AES-256-GCM, stores in RAM (`memory_only`) or `.enc` file (`encrypted_disk`). Never writes plaintext PNG/WebP. |
| `EncryptedLoadImage` | Decrypts an uploaded encrypted reference image from RAM into `(IMAGE, MASK)`. |

### HTTP Endpoints (registered on ComfyUI server)
- `GET /secure_crypto/health` — Check plugin status & whether `COMFY_CRYPTO_KEY` is set (never exposes the key).
- `GET /secure_crypto/pop/{file_id}` — One-time download of encrypted output bytes (immediately deleted from RAM).
- `POST /secure_crypto/upload` — Upload encrypted reference image bytes into RAM (TTL-bounded).
- `DELETE /secure_crypto/input/{image_id}` — Explicitly wipe an uploaded encrypted reference image from RAM.

---

## Installation

### 1. Remote ComfyUI Server
Clone into ComfyUI's `custom_nodes` directory and install `cryptography`:

```bash
cd /path/to/ComfyUI/custom_nodes
git clone https://github.com/fengling-windy/comfyui_secure_crypto.git
pip install -r comfyui_secure_crypto/requirements.txt
```

### 2. Generate a 256-bit Key
```bash
python3 -m comfyui_secure_crypto.client genkey
```

### 3. Launch ComfyUI with the Key in Environment
```bash
COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>" \
  python3 main.py --listen 127.0.0.1 --port 8188 --disable-metadata
```

---

## Local Client Usage

Set the same key locally (`export COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>"`):

```python
from comfyui_secure_crypto.client import SecureComfyClient

cli = SecureComfyClient("https://your-comfy-server.example.com")

# 1. Encrypt prompt locally
wf["4"] = {
    "class_type": "EncryptedCLIPTextEncode",
    "inputs": {
        "encrypted_text": cli.encrypt_prompt("your sensitive prompt"),
        "clip": ["2", 0],
    },
}

# 2. Save encrypted in remote RAM (no plaintext on remote disk)
wf["9"] = {
    "class_type": "EncryptedSaveImage",
    "inputs": {
        "images": ["8", 0],
        "filename_prefix": "out",
        "format": "png",
        "storage_mode": "memory_only",
    },
}

# 3. Optional: encrypted reference image for img2img
# ref_id = cli.upload_encrypted_image("ref.png")
# wf["10"] = {"class_type": "EncryptedLoadImage", "inputs": {"image_id": ref_id}}

# 4. Submit, fetch ciphertext from remote RAM, decrypt locally, and clear remote history
cli.submit_and_download(wf, "outputs/result.png", clear_remote_history=True)
```

### Keep Encrypted Locally & Decrypt Later
Pass `keep_encrypted_local=True` to `submit_and_download(...)` to save `.png.enc` locally, then decrypt with:

```bash
COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>" \
  python3 -m comfyui_secure_crypto.client decrypt outputs/result.png.enc outputs/result.png
```

---

## Security Notes
- Do **not** connect `SaveImage` or `PreviewImage` in encrypted workflows (they write plaintext images to `output/` or `temp/`).
- Start ComfyUI with `--disable-metadata` as defense-in-depth.
- Always run remote traffic over HTTPS (e.g. Cloudflare Tunnel or TLS reverse proxy).
- Never commit `COMFY_CRYPTO_KEY` to git or embed it inside workflow JSON files.

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```

## License
MIT
