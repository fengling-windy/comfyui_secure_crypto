# 安全注意事项与最佳实践（Security Guide & Checklist）

本指南总结了在远程/云端 ComfyUI（如 Colab、RunPod、云 GPU + Cloudflare Tunnel）中使用 `comfyui_secure_crypto` 时的关键防泄漏注意事项、推荐启动参数与安全边界。

---

## 1. 零明文落盘检查清单（必看）

在加密工作流中，**严禁**串联任何会写入明文文件或缓存预览的原生/第三方节点：

| 风险节点 | 泄漏路径 | 安全替代节点 |
| --- | --- | --- |
| `SaveImage` | 将明文 PNG 及工作流元数据写入 `output/` | `EncryptedSaveImage` |
| `PreviewImage` | 将明文预览图写入 `temp/` 并推给前端 | **直接删除**（不要接任何预览节点） |
| `SaveVideo` / `VHS_VideoCombine` | 将明文 MP4/WebM/GIF 写入 `output/` 或 `temp/` | `EncryptedSaveVideo` / `EncryptedSaveVideoObject` |
| `LoadImage` | 需先将明文参考图上传到 `input/` 目录 | `EncryptedLoadImage` + `POST /secure_crypto/upload` |
| `CLIPTextEncode` | 明文提示词进入 `/prompt`、`/history` 与日志 | `EncryptedCLIPTextEncode` |

---

## 2. 远程 ComfyUI 推荐启动参数

启动远程 ComfyUI 时，务必同时开启以下防护（在 Google Colab 上可直接运行 `colab/start_colab_secure.py`，详见 [COLAB_GUIDE.md](./COLAB_GUIDE.md)）：

```bash
COMFY_CRYPTO_KEY="<你的256位Base64密钥>" \
COMFY_AUTH_TOKEN="<你的API访问令牌>" \
  python3 main.py \
    --listen 127.0.0.1 \
    --port 8188 \
    --disable-metadata \
    --preview-method none \
    --input-directory /dev/shm/comfy_in \
    --output-directory /dev/shm/comfy_out \
    --temp-directory /dev/shm/comfy_temp
```

* **`COMFY_CRYPTO_KEY` 通过环境变量或 `/dev/shm` 注入**：不要把密钥写进工作流 JSON、`.ipynb`、启动脚本文件或 Git 仓库。
* **`COMFY_AUTH_TOKEN` 保护公网隧道**：配置后，插件会在 ComfyUI 注册全局 `aiohttp` 鉴权中间件，要求所有 HTTP 请求携带 `X-Comfy-Auth: <token>` 或 `Authorization: Bearer <token>`，未授权访问直接返回 `401 Unauthorized`（防止 `trycloudflare.com` 链接被扫到后遭盗刷 GPU 或探测 `/history`）。
* **`--input/output/temp-directory` 挂载到 `/dev/shm`**：即使有第三方节点尝试写临时文件，也只会留在易失内存盘中，绝不写入云端持久化磁盘。
* **`--disable-metadata`**：纵深防御，全局禁止 ComfyUI 向输出媒体写入 prompt/workflow 元数据。
* **`--preview-method none`**：**非常重要！** 关闭采样过程中的实时 Latent 预览，防止 KSampler 在推理期间通过 WebSocket 向外推送解码后的中间预览帧。
* **`--listen 127.0.0.1`**：仅监听本机回环地址，对外仅通过 SSH 端口转发或受 `COMFY_AUTH_TOKEN` 保护的 HTTPS 隧道暴露。

---

## 3. 密钥与接口安全注意事项

1. **高熵密钥**：始终使用 `python3 -m comfyui_secure_crypto.client genkey` 生成 256-bit 随机密钥；建议按云端实例/会话定期轮换。
2. **一次性拉取（Pop）与 TTL 自动过期**：
   * `memory_only` 模式下，密文仅存于远程内存，客户端调用 `GET /secure_crypto/pop/{file_id}` 拉取后会**立即从内存删除**。
   * 若客户端异常中断未拉取，密文会在 `ttl_seconds`（默认 600 秒，可通过环境变量 `COMFY_CRYPTO_TTL` 调整）后自动过期清理。
3. **清理远程任务历史**：
   * 调用 `cli.submit_and_download(..., clear_remote_history=True)`（默认已开启），拉取完成后自动调用 `POST /history` 删除远程任务记录。
4. **AAD 域隔离**：
   * 提示词（`aad=b"prompt"`）、输出图（`aad=b"image"`）、输出视频（`aad=b"video"`）、参考图（`aad=b"ref_image"`）使用独立的 AES-GCM 关联数据，互不可混解，且任何字节篡改都会触发解密失败。
5. **本地也可以加密保存**：
   * 若本地磁盘同样需要保密，调用 `submit_and_download(..., keep_encrypted_local=True)` 直接落盘 `.enc` 密文，需要查看时再用 CLI 解密。

---

## 4. 视频加密专项注意事项

1. **远程环境 `ffmpeg` 依赖**：
   * `EncryptedSaveVideo` 的 `mp4` / `webm` 模式通过 `ffmpeg` 标准输入/输出管道（`pipe:0` → `pipe:1`）在内存中直接编码，**不产生任何临时文件**。
   * 节点会自动查找系统 `ffmpeg`，若未安装则回退查找 Python 包 `imageio-ffmpeg`（可通过 `pip install imageio-ffmpeg` 一键补齐）。
   * 若远程完全没有 `ffmpeg`，可临时使用 `format="gif"`（纯 PIL 内存编码）。
2. **Fragmented MP4 兼容性**：
   * 为确保 `ffmpeg` 能够无盘输出到 `pipe:1`，MP4 模式采用 `-movflags frag_keyframe+empty_moov+default_base_moof`。主流播放器（VLC、Chrome/Edge、Windows 媒体播放器、ffplay）均原生支持。
3. **内存占用控制**：
   * `memory_only` 模式下，长视频/高分辨率帧张量与编码后的密文会短暂占用远程内存。建议生成完立即拉取（`pop` 后即释放内存），避免在远程堆积大量未拉取的大视频。
4. **音频说明**：
   * 当前 `EncryptedSaveVideo` 仅编码 `IMAGE` 视频帧；若工作流输出带音轨的 ComfyUI 原生 `VIDEO` 对象，请使用 `EncryptedSaveVideoObject`。

---

## 5. 安全边界（Threat Model）

### 本项目能有效防护的场景
* 云端平台/第三方对 `output/`、`temp/`、`input/` 磁盘目录的自动扫描或残留文件泄露。
* 工作流 JSON、`/prompt`、`/history`、服务器日志、PNG/MP4 元数据中的提示词与图像泄露。
* 传输链路（代理、隧道节点、日志抓包）中的明文嗅探与密文篡改。

### 本项目无法防护的场景
* **宿主机 Root / Hypervisor 级内存转储**：推理计算本身必须在远程 GPU/CPU 内存中解密提示词、参考图与 Tensor 才能执行。若远程机器本身被完全入侵且攻击者实时 dump GPU/RAM 内存，任何应用层加密都无法防御。
