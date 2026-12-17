"""End-to-end encrypted ComfyUI client examples (Text-to-Image, Img2Img, and Video).

Before running:
    export COMFY_SERVER="https://your-tunnel.trycloudflare.com"   # or http://127.0.0.1:8188 via SSH tunnel
    export COMFY_CRYPTO_KEY="<your-256-bit-base64-key>"
    export COMFY_AUTH_TOKEN="<your-api-auth-token>"              # optional, if enabled on server
"""

import os
import pathlib

from comfyui_secure_crypto.client import SecureComfyClient


def example_text_to_image(cli: SecureComfyClient, out_dir: pathlib.Path) -> None:
    prompt = "masterpiece, best quality, 1girl, pastel anime portrait, soft lighting"
    wf = {
        "1": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "your_model.safetensors"}},
        # Encrypted prompt: remote server never sees plaintext in /prompt or /history
        "2": {
            "class_type": "EncryptedCLIPTextEncode",
            "inputs": {"encrypted_text": cli.encrypt_prompt(prompt), "clip": ["1", 1]},
        },
        "3": {
            "class_type": "EncryptedCLIPTextEncode",
            "inputs": {"encrypted_text": cli.encrypt_prompt("lowres, bad anatomy"), "clip": ["1", 1]},
        },
        "4": {"class_type": "EmptyLatentImage", "inputs": {"width": 1024, "height": 1024, "batch_size": 1}},
        "5": {
            "class_type": "KSampler",
            "inputs": {
                "seed": 42,
                "steps": 20,
                "cfg": 6.5,
                "sampler_name": "euler",
                "scheduler": "normal",
                "denoise": 1.0,
                "model": ["1", 0],
                "positive": ["2", 0],
                "negative": ["3", 0],
                "latent_image": ["4", 0],
            },
        },
        "6": {"class_type": "VAEDecode", "inputs": {"samples": ["5", 0], "vae": ["1", 2]}},
        # Pure RAM encryption: zero plaintext image written on remote disk
        "7": {
            "class_type": "EncryptedSaveImage",
            "inputs": {
                "images": ["6", 0],
                "filename_prefix": "enc_img",
                "format": "png",
                "storage_mode": "memory_only",
            },
        },
    }
    cli.submit_and_download(wf, out_dir / "t2i_result.png", clear_remote_history=True)


def example_img2img_encrypted_ref(
    cli: SecureComfyClient, ref_image_path: pathlib.Path, out_dir: pathlib.Path
) -> None:
    # Encrypt reference image locally and upload strictly into remote RAM
    ref_id = cli.upload_encrypted_image(ref_image_path, ttl=1800)
    try:
        wf = {
            "1": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "your_model.safetensors"}},
            "2": {"class_type": "EncryptedLoadImage", "inputs": {"image_id": ref_id, "pop_after_load": False}},
            "3": {"class_type": "VAEEncode", "inputs": {"pixels": ["2", 0], "vae": ["1", 2]}},
            "4": {
                "class_type": "EncryptedCLIPTextEncode",
                "inputs": {"encrypted_text": cli.encrypt_prompt("cinematic lighting, high detail"), "clip": ["1", 1]},
            },
            "5": {
                "class_type": "EncryptedCLIPTextEncode",
                "inputs": {"encrypted_text": cli.encrypt_prompt("blurry, artifacts"), "clip": ["1", 1]},
            },
            "6": {
                "class_type": "KSampler",
                "inputs": {
                    "seed": 100,
                    "steps": 20,
                    "cfg": 6.5,
                    "sampler_name": "euler",
                    "scheduler": "normal",
                    "denoise": 0.55,
                    "model": ["1", 0],
                    "positive": ["4", 0],
                    "negative": ["5", 0],
                    "latent_image": ["3", 0],
                },
            },
            "7": {"class_type": "VAEDecode", "inputs": {"samples": ["6", 0], "vae": ["1", 2]}},
            "8": {
                "class_type": "EncryptedSaveImage",
                "inputs": {
                    "images": ["7", 0],
                    "filename_prefix": "enc_i2i",
                    "format": "png",
                    "storage_mode": "memory_only",
                },
            },
        }
        cli.submit_and_download(wf, out_dir / "i2i_result.png", clear_remote_history=True)
    finally:
        # Explicitly wipe encrypted reference image from remote RAM when done
        cli.delete_remote_input(ref_id)


def example_save_video_node_snippet(vae_decode_node_id: str = "8") -> dict:
    """Drop-in replacement for SaveVideo / VHS_VideoCombine (encodes MP4 in RAM via ffmpeg pipe)."""
    return {
        "class_type": "EncryptedSaveVideo",
        "inputs": {
            "images": [vae_decode_node_id, 0],
            "fps": 24.0,
            "filename_prefix": "enc_vid",
            "format": "mp4",          # "mp4" | "webm" | "gif"
            "crf": 18,
            "storage_mode": "memory_only",
        },
    }


if __name__ == "__main__":
    server = os.environ["COMFY_SERVER"]
    client = SecureComfyClient(server)
    print("Server health:", client.health())
    # Uncomment the workflow you want to test:
    # example_text_to_image(client, pathlib.Path("./outputs"))
