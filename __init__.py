"""ComfyUI Secure Crypto Custom Nodes.

Guarantees:
1. Plaintext prompts never appear in /prompt, /history, logs, or PNG metadata.
2. Plaintext output images NEVER touch disk (encoded in RAM -> AES-256-GCM encrypted -> served from RAM or saved as .enc only).
3. Reference/input images can be uploaded encrypted and decrypted strictly in RAM.
"""

import hashlib
import io
import os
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
            sha256_enc = hashlib.sha256(enc_bytes).hexdigest()
            file_id = uuid.uuid4().hex
            safe_prefix = os.path.basename(filename_prefix) or "enc_out"
            enc_filename = f"{safe_prefix}_{idx:03d}_{file_id[:8]}.{ext}.enc"

            disk_path = None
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

            results.append(
                {
                    "id": file_id,
                    "filename": enc_filename,
                    "format": ext,
                    "storage_mode": storage_mode,
                    "size_bytes": len(enc_bytes),
                    "sha256": sha256_enc,
                }
            )

        # Intentionally do NOT return "images" key so ComfyUI never tries to preview/cache plaintext.
        return {"ui": {"encrypted_files": results}}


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


def _register_routes() -> None:
    try:
        from aiohttp import web
        from server import PromptServer
    except Exception:
        return

    if PromptServer.instance is None:
        return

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
    "EncryptedLoadImage": EncryptedLoadImage,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "EncryptedCLIPTextEncode": "Encrypted CLIP Text Encode (AES-256-GCM)",
    "EncryptedTextDecrypt": "Encrypted Text Decrypt (RAM Only)",
    "EncryptedSaveImage": "Encrypted Save Image (No Plaintext Disk)",
    "EncryptedLoadImage": "Encrypted Load Image (RAM Only)",
}
