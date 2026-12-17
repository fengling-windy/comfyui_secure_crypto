"""ComfyUI Secure Crypto Custom Nodes.

Guarantees:
1. Plaintext prompts never appear in /prompt, /history, logs, or PNG metadata.
2. Plaintext output images NEVER touch disk (encoded in RAM -> AES-256-GCM encrypted -> served from RAM or saved as .enc only).
3. Reference/input images can be uploaded encrypted and decrypted strictly in RAM.
"""

import hashlib
import hmac
import io
import os
import shutil
import subprocess
import threading
import time
import uuid

from .crypto_core import decrypt_bytes, decrypt_text, encrypt_bytes, load_key_from_env

# In-memory encrypted stores (ciphertext only, with TTL eviction)
_STORE_LOCK = threading.Lock()
_RAM_OUTPUTS: dict[str, dict] = {}
_RAM_INPUTS: dict[str, dict] = {}
_DEFAULT_TTL_SEC = int(os.environ.get("COMFY_CRYPTO_TTL", "600"))


def _cleanup_expired_locked(store: dict[str, dict]) -> None:
    now = time.time()
    expired = [k for k, v in store.items() if v["expires_at"] <= now]
    for k in expired:
        store.pop(k, None)


def _find_ffmpeg() -> str:
    exe = shutil.which("ffmpeg")
    if exe:
        return exe
    try:
        import imageio_ffmpeg

        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        pass
    raise RuntimeError(
        "ffmpeg not found. Install ffmpeg or `pip install imageio-ffmpeg` on the ComfyUI server."
    )


def _store_encrypted_output(
    enc_bytes: bytes,
    *,
    filename_prefix: str,
    idx: int,
    ext: str,
    media_type: str,
    storage_mode: str,
    ttl_seconds: int,
    extra: dict | None = None,
) -> dict:
    sha256_enc = hashlib.sha256(enc_bytes).hexdigest()
    file_id = uuid.uuid4().hex
    safe_prefix = os.path.basename(filename_prefix) or f"enc_{media_type}"
    enc_filename = f"{safe_prefix}_{idx:03d}_{file_id[:8]}.{ext}.enc"

    if storage_mode == "encrypted_disk":
        import folder_paths

        out_dir = folder_paths.get_output_directory()
        os.makedirs(out_dir, exist_ok=True)
        disk_path = os.path.join(out_dir, enc_filename)
        with open(disk_path, "wb") as f:
            f.write(enc_bytes)
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_OUTPUTS)
            _RAM_OUTPUTS[file_id] = {
                "data": None,
                "disk_path": disk_path,
                "filename": enc_filename,
                "expires_at": time.time() + ttl_seconds,
            }
    else:
        # memory_only: ZERO disk writes (not even ciphertext!)
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_OUTPUTS)
            _RAM_OUTPUTS[file_id] = {
                "data": enc_bytes,
                "disk_path": None,
                "filename": enc_filename,
                "expires_at": time.time() + ttl_seconds,
            }

    info = {
        "id": file_id,
        "filename": enc_filename,
        "format": ext,
        "media_type": media_type,
        "storage_mode": storage_mode,
        "size_bytes": len(enc_bytes),
        "sha256": sha256_enc,
    }
    if extra:
        info.update(extra)
    return info


class EncryptedCLIPTextEncode:
    """Decrypts an AES-256-GCM encrypted prompt in RAM and encodes it with CLIP."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "encrypted_text": ("STRING", {"multiline": True, "default": ""}),
                "clip": ("CLIP",),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
            },
        }

    RETURN_TYPES = ("CONDITIONING",)
    FUNCTION = "encode"
    CATEGORY = "security/crypto"

    def encode(self, encrypted_text: str, clip, key_env: str = "COMFY_CRYPTO_KEY"):
        key = load_key_from_env(key_env)
        plaintext = decrypt_text(encrypted_text, key, aad=b"prompt")
        try:
            tokens = clip.tokenize(plaintext)
            if hasattr(clip, "encode_from_tokens_scheduled"):
                cond = clip.encode_from_tokens_scheduled(tokens)
            else:
                c, pooled = clip.encode_from_tokens(tokens, return_pooled=True)
                cond = [[c, {"pooled_output": pooled}]]
        finally:
            plaintext = ""
        return (cond,)


class EncryptedTextDecrypt:
    """Decrypts an AES-256-GCM encrypted string strictly in RAM for downstream nodes."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "encrypted_text": ("STRING", {"multiline": True, "default": ""}),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
            },
        }

    RETURN_TYPES = ("STRING",)
    FUNCTION = "decrypt"
    CATEGORY = "security/crypto"

    def decrypt(self, encrypted_text: str, key_env: str = "COMFY_CRYPTO_KEY"):
        key = load_key_from_env(key_env)
        return (decrypt_text(encrypted_text, key, aad=b"prompt"),)


class EncryptedSaveImage:
    """Encodes IMAGE tensors in RAM (no metadata), encrypts with AES-256-GCM, and never writes plaintext to disk."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "images": ("IMAGE",),
                "filename_prefix": ("STRING", {"default": "enc_out"}),
                "format": (["png", "webp"], {"default": "png"}),
                "storage_mode": (["memory_only", "encrypted_disk"], {"default": "memory_only"}),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
                "ttl_seconds": ("INT", {"default": 600, "min": 30, "max": 86400}),
            },
        }

    RETURN_TYPES = ()
    FUNCTION = "save_encrypted"
    OUTPUT_NODE = True
    CATEGORY = "security/crypto"

    def save_encrypted(
        self,
        images,
        filename_prefix: str = "enc_out",
        format: str = "png",
        storage_mode: str = "memory_only",
        key_env: str = "COMFY_CRYPTO_KEY",
        ttl_seconds: int = 600,
    ):
        import numpy as np
        from PIL import Image

        key = load_key_from_env(key_env)
        results = []

        for idx, image in enumerate(images):
            arr = (255.0 * image.cpu().numpy()).clip(0, 255).astype(np.uint8)
            img = Image.fromarray(arr)

            # Encode strictly in memory with ZERO metadata (no prompt / workflow JSON)
            buf = io.BytesIO()
            if format == "webp":
                img.save(buf, format="WEBP", quality=95, method=4)
                ext = "webp"
            else:
                img.save(buf, format="PNG", compress_level=4)
                ext = "png"
            raw_bytes = buf.getvalue()
            buf.close()

            enc_bytes = encrypt_bytes(raw_bytes, key, aad=b"image")
            results.append(
                _store_encrypted_output(
                    enc_bytes,
                    filename_prefix=filename_prefix,
                    idx=idx,
                    ext=ext,
                    media_type="image",
                    storage_mode=storage_mode,
                    ttl_seconds=ttl_seconds,
                )
            )

        # Intentionally do NOT return "images" key so ComfyUI never tries to preview/cache plaintext.
        return {"ui": {"encrypted_files": results}}


class EncryptedSaveVideo:
    """Encodes an IMAGE frame batch into MP4/WebM/GIF strictly in RAM (ffmpeg pipe or PIL BytesIO),
    strips all metadata, encrypts with AES-256-GCM, and never writes plaintext video to disk."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "images": ("IMAGE",),
                "fps": ("FLOAT", {"default": 24.0, "min": 1.0, "max": 120.0, "step": 0.5}),
                "filename_prefix": ("STRING", {"default": "enc_vid"}),
                "format": (["mp4", "webm", "gif"], {"default": "mp4"}),
                "crf": ("INT", {"default": 18, "min": 0, "max": 51}),
                "storage_mode": (["memory_only", "encrypted_disk"], {"default": "memory_only"}),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
                "ttl_seconds": ("INT", {"default": 600, "min": 30, "max": 86400}),
            },
        }

    RETURN_TYPES = ()
    FUNCTION = "save_encrypted_video"
    OUTPUT_NODE = True
    CATEGORY = "security/crypto"

    def save_encrypted_video(
        self,
        images,
        fps: float = 24.0,
        filename_prefix: str = "enc_vid",
        format: str = "mp4",
        crf: int = 18,
        storage_mode: str = "memory_only",
        key_env: str = "COMFY_CRYPTO_KEY",
        ttl_seconds: int = 600,
    ):
        import numpy as np

        key = load_key_from_env(key_env)
        frames_np = (255.0 * images.cpu().numpy()).clip(0, 255).astype(np.uint8)
        if frames_np.ndim != 4 or frames_np.shape[0] == 0:
            raise ValueError(f"Expected non-empty 4D IMAGE batch (N,H,W,C), got shape {frames_np.shape}")

        # Ensure 3-channel RGB24
        if frames_np.shape[3] == 4:
            frames_np = frames_np[:, :, :, :3]
        elif frames_np.shape[3] == 1:
            frames_np = np.repeat(frames_np, 3, axis=3)

        num_frames, height, width, _ = frames_np.shape

        if format == "gif":
            from PIL import Image

            pil_frames = [Image.fromarray(f) for f in frames_np]
            buf = io.BytesIO()
            duration_ms = max(10, int(round(1000.0 / max(fps, 1.0))))
            pil_frames[0].save(
                buf,
                format="GIF",
                save_all=True,
                append_images=pil_frames[1:],
                duration=duration_ms,
                loop=0,
                optimize=False,
            )
            raw_video = buf.getvalue()
            buf.close()
        else:
            ffmpeg = _find_ffmpeg()
            base_cmd = [
                ffmpeg,
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgb24",
                "-s",
                f"{width}x{height}",
                "-r",
                f"{fps:g}",
                "-i",
                "pipe:0",
                "-map_metadata",
                "-1",
                "-vf",
                "pad=ceil(iw/2)*2:ceil(ih/2)*2",
            ]
            if format == "webm":
                cmd = base_cmd + [
                    "-c:v",
                    "libvpx-vp9",
                    "-crf",
                    str(crf),
                    "-b:v",
                    "0",
                    "-pix_fmt",
                    "yuv420p",
                    "-f",
                    "webm",
                    "pipe:1",
                ]
            else:
                # Fragmented MP4 streams cleanly to stdout (pipe:1) with ZERO temp files on disk
                cmd = base_cmd + [
                    "-c:v",
                    "libx264",
                    "-preset",
                    "medium",
                    "-crf",
                    str(crf),
                    "-pix_fmt",
                    "yuv420p",
                    "-movflags",
                    "frag_keyframe+empty_moov+default_base_moof",
                    "-f",
                    "mp4",
                    "pipe:1",
                ]

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            raw_video, err = proc.communicate(input=frames_np.tobytes())
            if proc.returncode != 0 or not raw_video:
                raise RuntimeError(
                    f"ffmpeg in-memory encoding failed (rc={proc.returncode}): "
                    f"{err.decode('utf-8', errors='replace')[:500]}"
                )

        enc_bytes = encrypt_bytes(raw_video, key, aad=b"video")
        entry = _store_encrypted_output(
            enc_bytes,
            filename_prefix=filename_prefix,
            idx=0,
            ext=format,
            media_type="video",
            storage_mode=storage_mode,
            ttl_seconds=ttl_seconds,
            extra={"frames": int(num_frames), "fps": float(fps)},
        )
        return {"ui": {"encrypted_files": [entry]}}


class EncryptedSaveVideoObject:
    """Encrypts ComfyUI's native VIDEO object directly in RAM (io.BytesIO) without touching disk."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "video": ("VIDEO",),
                "filename_prefix": ("STRING", {"default": "enc_vid"}),
                "format": (["mp4", "webm", "auto"], {"default": "mp4"}),
                "storage_mode": (["memory_only", "encrypted_disk"], {"default": "memory_only"}),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
                "ttl_seconds": ("INT", {"default": 600, "min": 30, "max": 86400}),
            },
        }

    RETURN_TYPES = ()
    FUNCTION = "save_encrypted_video_object"
    OUTPUT_NODE = True
    CATEGORY = "security/crypto"

    def save_encrypted_video_object(
        self,
        video,
        filename_prefix: str = "enc_vid",
        format: str = "mp4",
        storage_mode: str = "memory_only",
        key_env: str = "COMFY_CRYPTO_KEY",
        ttl_seconds: int = 600,
    ):
        key = load_key_from_env(key_env)
        buf = io.BytesIO()

        # ComfyUI native VideoInput exposes save_to(BytesIO, format=..., metadata=None)
        if hasattr(video, "save_to"):
            try:
                video.save_to(buf, format=format, metadata=None)
            except TypeError:
                video.save_to(buf)
            raw_video = buf.getvalue()
        elif hasattr(video, "get_stream_source"):
            src = video.get_stream_source()
            if isinstance(src, io.BytesIO):
                raw_video = src.getvalue()
            elif hasattr(src, "read"):
                raw_video = src.read()
            else:
                raise TypeError(f"Unsupported video stream source: {type(src)}")
        else:
            raise TypeError(f"Unsupported VIDEO object type: {type(video)}")
        buf.close()

        if not raw_video:
            raise RuntimeError("Serialized VIDEO buffer is empty.")

        ext = "mp4" if format == "auto" else format
        enc_bytes = encrypt_bytes(raw_video, key, aad=b"video")
        entry = _store_encrypted_output(
            enc_bytes,
            filename_prefix=filename_prefix,
            idx=0,
            ext=ext,
            media_type="video",
            storage_mode=storage_mode,
            ttl_seconds=ttl_seconds,
        )
        return {"ui": {"encrypted_files": [entry]}}


class EncryptedLoadImage:
    """Loads an encrypted reference image from RAM (uploaded via /secure_crypto/upload) and decrypts in RAM."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "image_id": ("STRING", {"default": ""}),
            },
            "optional": {
                "key_env": ("STRING", {"default": "COMFY_CRYPTO_KEY"}),
                "pop_after_load": ("BOOLEAN", {"default": False}),
            },
        }

    RETURN_TYPES = ("IMAGE", "MASK")
    FUNCTION = "load_encrypted"
    CATEGORY = "security/crypto"

    def load_encrypted(
        self,
        image_id: str,
        key_env: str = "COMFY_CRYPTO_KEY",
        pop_after_load: bool = False,
    ):
        import numpy as np
        import torch
        from PIL import Image, ImageOps

        key = load_key_from_env(key_env)
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_INPUTS)
            entry = _RAM_INPUTS.pop(image_id, None) if pop_after_load else _RAM_INPUTS.get(image_id)
        if entry is None:
            raise FileNotFoundError(
                f"Encrypted input image_id '{image_id}' not found or expired in RAM."
            )

        raw_bytes = decrypt_bytes(entry["data"], key, aad=b"ref_image")
        img = Image.open(io.BytesIO(raw_bytes))
        img = ImageOps.exif_transpose(img)

        rgb = img.convert("RGB")
        rgb_np = np.array(rgb).astype(np.float32) / 255.0
        image_tensor = torch.from_numpy(rgb_np)[None,]

        if "A" in img.getbands():
            alpha = np.array(img.getchannel("A")).astype(np.float32) / 255.0
            mask_tensor = 1.0 - torch.from_numpy(alpha)
        else:
            mask_tensor = torch.zeros((rgb_np.shape[0], rgb_np.shape[1]), dtype=torch.float32)

        return (image_tensor, mask_tensor.unsqueeze(0))


def _extract_auth_token(headers) -> str:
    """Extract bearer or X-Comfy-Auth token from HTTP headers (case-insensitive)."""
    if not headers:
        return ""
    for k, v in headers.items():
        kl = k.lower()
        if kl == "x-comfy-auth":
            return str(v).strip()
        if kl == "authorization":
            sv = str(v).strip()
            if sv.lower().startswith("bearer "):
                return sv[7:].strip()
    return ""


def _is_request_authorized(headers, expected_token: str | None = None) -> bool:
    """Check request headers against COMFY_AUTH_TOKEN using constant-time comparison."""
    token = (
        expected_token
        if expected_token is not None
        else os.environ.get("COMFY_AUTH_TOKEN", "").strip()
    )
    if not token:
        return True
    provided = _extract_auth_token(headers)
    if not provided:
        return False
    return hmac.compare_digest(provided, token)


def _register_routes() -> None:
    try:
        from aiohttp import web
        from server import PromptServer
    except Exception:
        return

    if PromptServer.instance is None:
        return

    # Optional API access-token middleware (locks down public trycloudflare.com tunnels)
    @web.middleware
    async def _auth_middleware(request, handler):
        if not _is_request_authorized(request.headers):
            return web.json_response(
                {"error": "unauthorized", "detail": "Missing or invalid X-Comfy-Auth token"},
                status=401,
            )
        return await handler(request)

    app = getattr(PromptServer.instance, "app", None)
    if app is not None and _auth_middleware not in app.middlewares:
        app.middlewares.insert(0, _auth_middleware)

    routes = PromptServer.instance.routes

    @routes.get("/secure_crypto/health")
    async def secure_crypto_health(request):
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_OUTPUTS)
            _cleanup_expired_locked(_RAM_INPUTS)
            out_cnt = len(_RAM_OUTPUTS)
            in_cnt = len(_RAM_INPUTS)
        return web.json_response(
            {
                "ok": True,
                "key_configured": bool(os.environ.get("COMFY_CRYPTO_KEY", "").strip()),
                "auth_enabled": bool(os.environ.get("COMFY_AUTH_TOKEN", "").strip()),
                "ram_outputs": out_cnt,
                "ram_inputs": in_cnt,
            }
        )

    @routes.get("/secure_crypto/pop/{file_id}")
    async def secure_crypto_pop(request):
        file_id = request.match_info["file_id"]
        delete_disk = request.query.get("delete", "1") != "0"
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_OUTPUTS)
            entry = _RAM_OUTPUTS.pop(file_id, None)
        if entry is None:
            return web.json_response({"error": "not_found_or_expired"}, status=404)

        if entry["data"] is not None:
            payload = entry["data"]
        elif entry["disk_path"] and os.path.exists(entry["disk_path"]):
            with open(entry["disk_path"], "rb") as f:
                payload = f.read()
            if delete_disk:
                try:
                    os.remove(entry["disk_path"])
                except OSError:
                    pass
        else:
            return web.json_response({"error": "missing_payload"}, status=404)

        return web.Response(
            body=payload,
            content_type="application/octet-stream",
            headers={"X-Encrypted-Filename": entry["filename"]},
        )

    @routes.post("/secure_crypto/upload")
    async def secure_crypto_upload(request):
        body = await request.read()
        if not body:
            return web.json_response({"error": "empty_body"}, status=400)
        ttl = int(request.query.get("ttl", str(_DEFAULT_TTL_SEC)))
        image_id = uuid.uuid4().hex
        with _STORE_LOCK:
            _cleanup_expired_locked(_RAM_INPUTS)
            _RAM_INPUTS[image_id] = {
                "data": body,
                "expires_at": time.time() + max(30, min(ttl, 86400)),
            }
        return web.json_response({"image_id": image_id, "size_bytes": len(body)})

    @routes.delete("/secure_crypto/input/{image_id}")
    async def secure_crypto_delete_input(request):
        image_id = request.match_info["image_id"]
        with _STORE_LOCK:
            existed = _RAM_INPUTS.pop(image_id, None) is not None
        return web.json_response({"deleted": existed})


_register_routes()

NODE_CLASS_MAPPINGS = {
    "EncryptedCLIPTextEncode": EncryptedCLIPTextEncode,
    "EncryptedTextDecrypt": EncryptedTextDecrypt,
    "EncryptedSaveImage": EncryptedSaveImage,
    "EncryptedSaveVideo": EncryptedSaveVideo,
    "EncryptedSaveVideoObject": EncryptedSaveVideoObject,
    "EncryptedLoadImage": EncryptedLoadImage,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "EncryptedCLIPTextEncode": "Encrypted CLIP Text Encode (AES-256-GCM)",
    "EncryptedTextDecrypt": "Encrypted Text Decrypt (RAM Only)",
    "EncryptedSaveImage": "Encrypted Save Image (No Plaintext Disk)",
    "EncryptedSaveVideo": "Encrypted Save Video from Frames (No Plaintext Disk)",
    "EncryptedSaveVideoObject": "Encrypted Save Video Object (No Plaintext Disk)",
    "EncryptedLoadImage": "Encrypted Load Image (RAM Only)",
}
