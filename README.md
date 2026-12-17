# ComfyUI Secure Crypto (`comfyui_secure_crypto`)

End-to-end **AES-256-GCM** encryption custom nodes and Python client for [ComfyUI](https://github.com/comfyanonymous/ComfyUI).

Designed for cloud / remote ComfyUI deployments (e.g. Google Colab, RunPod, remote GPU servers behind Cloudflare Tunnel):
- **Zero plaintext images & videos on remote disk**: generated images and videos (MP4/WebM/GIF) are encoded strictly in RAM with zero metadata (via `io.BytesIO` or `ffmpeg` stdin/stdout pipes), encrypted with AES-256-GCM, and served from an ephemeral in-memory buffer (`memory_only` mode) or written only as `.enc` ciphertext (`encrypted_disk` mode).
- **Encrypted prompts**: prompts are encrypted locally before hitting `/prompt`, so neither `/prompt`, `/history`, logs, nor PNG metadata ever contain plaintext prompts.
- **Encrypted reference images (Img2Img / ControlNet)**: reference images are encrypted locally, uploaded to remote RAM via `/secure_crypto/upload`, and decrypted strictly in memory by `EncryptedLoadImage`.
- **Key isolation & API access protection**: the 256-bit key (`COMFY_CRYPTO_KEY`) and optional HTTP access token (`COMFY_AUTH_TOKEN`) are injected via environment variables or RAM tmpfs (`/dev/shm`), never embedded in workflow JSON. Setting `COMFY_AUTH_TOKEN` protects the entire ComfyUI API (essential when exposing via public `trycloudflare.com` tunnels).
- **Turnkey Google Colab hardening**: includes [colab/start_colab_secure.py](./colab/start_colab_secure.py) and a complete step-by-step manual in [COLAB_GUIDE.md](./COLAB_GUIDE.md) (Colab Secrets, `/dev/shm` RAM-only dirs, SSH tunnel vs Cloudflare Tunnel, and encrypted-only Google Drive vaults).

---

## Nodes Included

| Node | Purpose |
| --- | --- |
| `EncryptedCLIPTextEncode` | Decrypts `enc_v1:...` prompt in RAM and encodes with CLIP. |
| `EncryptedTextDecrypt` | Decrypts `enc_v1:...` text in RAM for downstream string nodes. |
| `EncryptedSaveImage` | Encodes `IMAGE` tensors in RAM (no metadata), encrypts with AES-256-GCM, stores in RAM (`memory_only`) or `.enc` file (`encrypted_disk`). Never writes plaintext PNG/WebP. |
| `EncryptedSaveVideo` | Encodes an `IMAGE` frame batch `(N,H,W,C)` into MP4/WebM/GIF strictly in RAM (`ffmpeg` pipe / PIL `BytesIO`, no metadata), encrypts with AES-256-GCM, never writes plaintext video to disk. |
| `EncryptedSaveVideoObject` | Encrypts ComfyUI's native `VIDEO` object (e.g. from `CreateVideo` / Wan / LTX) directly in RAM (`io.BytesIO`), never writes plaintext video to disk. |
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

### 2. Generate a 256-bit Key & Optional API Auth Token
```bash
# Generate both COMFY_CRYPTO_KEY and COMFY_AUTH_TOKEN at once:
python3 -m comfyui_secure_crypto.client genenv

# Or individually:
python3 -m comfyui_secure_crypto.client genkey
python3 -m comfyui_secure_crypto.client gentoken
```

### 3. Launch ComfyUI with Hardened Settings
```bash
COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>" \
COMFY_AUTH_TOKEN="<YOUR_API_TOKEN>" \
  python3 main.py --listen 127.0.0.1 --port 8188 --disable-metadata --preview-method none
```

> On **Google Colab**, use the bundled zero-disk launcher `python3 custom_nodes/comfyui_secure_crypto/colab/start_colab_secure.py` — see the complete walkthrough in **[COLAB_GUIDE.md](./COLAB_GUIDE.md)**.
> Use both `--disable-metadata` and `--preview-method none` so ComfyUI never writes workflow metadata or streams decoded live latent previews over WebSocket.

---

## Local Client Usage

Set the same key (and `COMFY_AUTH_TOKEN` if enabled on server) locally, or see the full runnable script in [examples/run_encrypted_example.py](./examples/run_encrypted_example.py):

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

# 2b. Or save encrypted video from IMAGE frames (MP4/WebM/GIF, zero plaintext on remote disk)
# wf["9"] = {
#     "class_type": "EncryptedSaveVideo",
#     "inputs": {
#         "images": ["8", 0],
#         "fps": 24.0,
#         "filename_prefix": "out_vid",
#         "format": "mp4",
#         "crf": 18,
#         "storage_mode": "memory_only",
#     },
# }
# cli.submit_and_download(wf, "outputs/result.mp4", clear_remote_history=True)

# 2c. Or encrypt a ComfyUI native VIDEO object (e.g. from CreateVideo)
# wf["9"] = {
#     "class_type": "EncryptedSaveVideoObject",
#     "inputs": {"video": ["8", 0], "filename_prefix": "out_vid", "format": "mp4", "storage_mode": "memory_only"},
# }

# 3. Optional: encrypted reference image for img2img
# ref_id = cli.upload_encrypted_image("ref.png")
# wf["10"] = {"class_type": "EncryptedLoadImage", "inputs": {"image_id": ref_id}}

# 4. Submit, fetch ciphertext from remote RAM, decrypt locally, and clear remote history
cli.submit_and_download(wf, "outputs/result.png", clear_remote_history=True)
```

### Keep Encrypted Locally & Decrypt Later
Pass `keep_encrypted_local=True` to `submit_and_download(...)` to save `.png.enc` / `.mp4.enc` locally, then decrypt with (media type is auto-detected from extension, or pass `--type video`):

```bash
COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>" \
  python3 -m comfyui_secure_crypto.client decrypt outputs/result.png.enc outputs/result.png

COMFY_CRYPTO_KEY="<YOUR_BASE64_KEY>" \
  python3 -m comfyui_secure_crypto.client decrypt outputs/result.mp4.enc outputs/result.mp4
```

---

## Documentation & Security Notes
* **[COLAB_GUIDE.md](./COLAB_GUIDE.md)** — Google Colab 全流程加密部署与操作指南（Notebook Secrets / SSH `/dev/shm` 无盘注入 / Drive 密文库 / 排查手册）
* **[SECURITY_GUIDE.md](./SECURITY_GUIDE.md)** — 安全注意事项、零明文检查清单与安全边界（Threat Model）
* **[colab/start_colab_secure.py](./colab/start_colab_secure.py)** — Colab 加固启动脚本（`/dev/shm` 内存盘挂载 + 密钥读后即删 + 健康自检）
* **[examples/run_encrypted_example.py](./examples/run_encrypted_example.py)** — 文生图 / 图生图 / 视频本地加密调用完整模板

Key precautions:
- **Never** connect `SaveImage`, `PreviewImage`, `SaveVideo`, `VHS_VideoCombine`, `LoadImage`, or plaintext `CLIPTextEncode` in encrypted workflows (they write plaintext media to `output/`/`temp/`/`input/` or expose prompts in `/history`).
- Always start ComfyUI with `--disable-metadata --preview-method none` to block metadata writes and live KSampler WebSocket previews.
- Set `COMFY_AUTH_TOKEN` whenever exposing ComfyUI over a public tunnel (e.g. `trycloudflare.com`), or use SSH port forwarding (`ssh -N -L 8188:127.0.0.1:8188`).
- Always run remote traffic over HTTPS and keep `clear_remote_history=True` enabled.
- Never commit `COMFY_CRYPTO_KEY` or `COMFY_AUTH_TOKEN` to git or embed them inside workflow JSON / `.ipynb` files; rotate keys per remote session.
- For `EncryptedSaveVideo` (`mp4`/`webm`), ensure `ffmpeg` or `pip install imageio-ffmpeg` is available on the remote ComfyUI server, and pop large encrypted videos promptly to free RAM.
- **Threat model boundary**: this protects against remote disk scanning, leftover files, metadata/history/log leaks, unauthorized tunnel access, and transport interception, but cannot defend against a compromised host performing live GPU/RAM memory dumps during inference.

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```

## License
MIT
