# Google Colab 全流程加密部署与操作指南

本指南详细说明如何在 **Google Colab**（T4 / L4 / A100 等 GPU 运行时）中实现 **密钥 → 参考图 → 提示词 → 推理 → 图片/视频输出 → 传输 → 清理** 的端到端全流程加密，彻底避免明文落入 Colab 磁盘、Notebook 输出、Google Drive、Cloudflare 隧道或服务器日志。

---

## 全流程数据流架构

```text
[本地电脑 / WSL]                                [Google Colab GPU 运行时]
1. 生成一次性会话密钥 & 鉴权令牌
   COMFY_CRYPTO_KEY + COMFY_AUTH_TOKEN
         │ (通过 Colab Secrets 或 /dev/shm 内存注入，不写磁盘)
         ▼
2. 启动加固版 ComfyUI ──────────────────────────▶ --disable-metadata --preview-method none
                                                  --input/output/temp 全部挂载到 /dev/shm (内存盘)
                                                  COMFY_AUTH_TOKEN 保护所有 HTTP API（防公开链接盗刷）
3. 参考图本地 AES-256-GCM 加密 ──(/upload)─────▶ 仅存 Colab RAM ──▶ EncryptedLoadImage 内存解密
4. 提示词本地 AES-256-GCM 加密 ──(/prompt)─────▶ 仅存密文 ────────▶ EncryptedCLIPTextEncode 内存解密
5. KSampler 推理 + VAEDecode ──────────────────▶ 全程在显存/内存完成，无实时预览、无临时明文文件
6. 图片/视频内存编码 + AES-256-GCM 加密 ───────▶ 仅存 Colab RAM (memory_only) 或 Drive .enc 密文
7. GET /secure_crypto/pop/{id} ◀───────────────  拉取即刻从 Colab RAM 销毁
8. POST /history (delete) ─────────────────────▶ 清除 Colab 侧任务历史记录
   └─ 本地解密保存明文，或继续保留 .enc 本地密文
```

---

## 第一步：在本地生成一次性会话密钥与 API 令牌

在你的本地终端运行（建议每次新建 Colab 实例都重新生成一套）：

```bash
python3 -m comfyui_secure_crypto.client genenv
```

会输出两条环境变量（切勿粘贴进 Git 仓库或 `.ipynb` 代码单元中）：

```bash
export COMFY_CRYPTO_KEY="<随机256位Base64加密密钥>"
export COMFY_AUTH_TOKEN="<随机API访问令牌>"
```

在本地当前终端执行这两条 `export` 命令即可让本地客户端自动生效。

---

## 第二步：在 Colab 上安装插件与依赖

在 Colab 中安装 `comfyui_secure_crypto` 以及加密/无盘视频编码依赖：

```bash
cd /content/ComfyUI/custom_nodes
git clone --depth 1 https://github.com/fengling-windy/comfyui_secure_crypto.git
pip install -q -r comfyui_secure_crypto/requirements.txt imageio-ffmpeg
```

> 说明：`imageio-ffmpeg` 确保即使精简镜像没有系统 `ffmpeg`，`EncryptedSaveVideo` 也能通过内存管道无盘编码 MP4 / WebM。

---

## 第三步：在 Colab 中安全启动 ComfyUI（3 种模式任选其一）

### 模式 A：Colab 网页 Notebook（使用 Colab Secrets 🔑，最推荐交互用户）

1. 点击 Colab 左侧栏的 **钥匙图标（Secrets）**，新增两个密钥并打开「Notebook 访问权限」开关：
   * `COMFY_CRYPTO_KEY`：填入第一步生成的加密密钥
   * `COMFY_AUTH_TOKEN`：填入第一步生成的 API 令牌
2. 在单元格中运行以下代码启动（不会在 Notebook 源码或 Output 中暴露任何密钥）：

```python
import os, subprocess
from google.colab import userdata

os.environ["COMFY_CRYPTO_KEY"] = userdata.get("COMFY_CRYPTO_KEY")
os.environ["COMFY_AUTH_TOKEN"] = userdata.get("COMFY_AUTH_TOKEN")

subprocess.run(
    ["python3", "/content/ComfyUI/custom_nodes/comfyui_secure_crypto/colab/start_colab_secure.py"],
    check=True,
)
```

启动成功后终端只会打印安全状态和隧道地址：
```text
COMFY_SECURE_READY port=8188 key_configured=True auth_enabled=True out_dir=/dev/shm/comfy_secure/output
TUNNEL_URL=https://xxxx-xxxx.trycloudflare.com
```

---

### 模式 B：本地 SSH / `colab` CLI 远程无头控制（零 Notebook 残留，最安全）

如果你像自动化脚本一样从本地 WSL 通过 SSH 控制 Colab，可以通过 **管道直接把密钥写入 Colab 内存盘 `/dev/shm`**，启动脚本读取后会**立刻删除文件**，全程不落盘、不进 shell history：

```bash
# 1. 将密钥写入 Colab 内存盘 /dev/shm（权限 600）
ssh <colab_host> 'umask 077 && cat > /dev/shm/.comfy_crypto_key' <<< "$COMFY_CRYPTO_KEY"
ssh <colab_host> 'umask 077 && cat > /dev/shm/.comfy_auth_token' <<< "$COMFY_AUTH_TOKEN"

# 2. 启动加固版 ComfyUI（脚本会自动读取并立即删除上述两个 /dev/shm 文件）
# 方式 2a：使用 Cloudflare Tunnel（已受 COMFY_AUTH_TOKEN 保护）
ssh <colab_host> 'python3 /content/ComfyUI/custom_nodes/comfyui_secure_crypto/colab/start_colab_secure.py'

# 方式 2b：更极致安全——不开启公网 Tunnel，直接用 SSH 端口转发
ssh <colab_host> 'python3 /content/ComfyUI/custom_nodes/comfyui_secure_crypto/colab/start_colab_secure.py --no-tunnel'
# 然后在本地另开终端建立转发，本地客户端连接 http://127.0.0.1:8188 即可：
ssh -N -L 8188:127.0.0.1:8188 <colab_host>
```

---

### 模式 C：无人值守大批量跑图 + Google Drive 仅存 `.enc` 密文

如果担心跑图时间长、本地断网导致内存中的密文超时过期，可以挂载 Google Drive，但**严禁写入明文**：

1. 启动时指定 `--drive-encrypted-out`：
   ```bash
   python3 /content/ComfyUI/custom_nodes/comfyui_secure_crypto/colab/start_colab_secure.py \
     --drive-encrypted-out /content/drive/MyDrive/comfy_enc_vault
   ```
2. 工作流中将 `EncryptedSaveImage` / `EncryptedSaveVideo` 的 `storage_mode` 改为 `"encrypted_disk"`。
3. 此时落入 Google Drive 的**全部是 AES-256-GCM 加密的 `.png.enc` / `.mp4.enc` 密文**（无缩略图、无元数据、无法被云盘识别内容）。
4. 同步到本地后用命令行批量解密：
   ```bash
   python3 -m comfyui_secure_crypto.client decrypt clip_000_abcd1234.mp4.enc clip.mp4
   ```

---

## 第四步：验证安全防护是否真正生效（自检步骤）

启动后建议花 10 秒做一次安全验证：

```bash
# 1. 不带鉴权头访问，应返回 401 Unauthorized（证明陌生人拿到 trycloudflare 链接也无法调用）
curl -i "https://xxxx.trycloudflare.com/secure_crypto/health"

# 2. 带上 X-Comfy-Auth 访问，应返回 {"ok": true, "key_configured": true, "auth_enabled": true, ...}
curl -H "X-Comfy-Auth: $COMFY_AUTH_TOKEN" "https://xxxx.trycloudflare.com/secure_crypto/health"
```

---

## 第五步：本地脚本发起全流程加密生图 / 生视频

确保本地终端已导出 `COMFY_CRYPTO_KEY` 和 `COMFY_AUTH_TOKEN`：

```python
import pathlib
from comfyui_secure_crypto.client import SecureComfyClient

SERVER = "https://xxxx.trycloudflare.com"  # 若用 SSH 端口转发则为 "http://127.0.0.1:8188"
cli = SecureComfyClient(SERVER)            # 自动读取 COMFY_CRYPTO_KEY 与 COMFY_AUTH_TOKEN

# 1) 可选：图生图/参考图加密上传到 Colab RAM
# ref_id = cli.upload_encrypted_image("ref.png", ttl=1800)
# wf["10"] = {"class_type": "EncryptedLoadImage", "inputs": {"image_id": ref_id, "pop_after_load": False}}

# 2) 加密提示词（远程 /prompt 与 /history 只看到 enc_v1:... 密文）
wf["4"] = {
    "class_type": "EncryptedCLIPTextEncode",
    "inputs": {"encrypted_text": cli.encrypt_prompt("你的敏感提示词"), "clip": ["2", 0]},
}

# 3a) 输出加密图片（纯内存，零落盘）
wf["9"] = {
    "class_type": "EncryptedSaveImage",
    "inputs": {"images": ["8", 0], "filename_prefix": "out", "format": "png", "storage_mode": "memory_only"},
}
cli.submit_and_download(wf, pathlib.Path("./outputs/result.png"), clear_remote_history=True)

# 3b) 或输出加密视频（MP4/WebM/GIF，ffmpeg 内存管道直出，零落盘）
# wf["9"] = {
#     "class_type": "EncryptedSaveVideo",
#     "inputs": {"images": ["8", 0], "fps": 24.0, "filename_prefix": "vid", "format": "mp4", "crf": 18, "storage_mode": "memory_only"},
# }
# cli.submit_and_download(wf, pathlib.Path("./outputs/result.mp4"), clear_remote_history=True)

# 4) 若上传了参考图，整批结束后立即从 Colab RAM 擦除
# cli.delete_remote_input(ref_id)
```

完整可运行模板见 [examples/run_encrypted_example.py](./examples/run_encrypted_example.py)。

---

## 常见问题排查

| 现象 | 原因 | 解决方法 |
| --- | --- | --- |
| 请求返回 `401 Unauthorized` | 远程设置了 `COMFY_AUTH_TOKEN`，本地未导出或不一致 | 检查本地 `echo ${#COMFY_AUTH_TOKEN}` 并确保与 Colab 一致 |
| 报错 `Environment variable 'COMFY_CRYPTO_KEY' is not set` | ComfyUI 启动时未继承环境变量 | 使用 `start_colab_secure.py` 启动，并检查 `/secure_crypto/health` 中 `key_configured` 为 `true` |
| 拉取时 `404 not_found_or_expired` | 已被 `pop` 拉取过，或超过 `ttl_seconds`（默认 600 秒） | 增大启动参数 `--ttl 1800` 或节点 `ttl_seconds`；或改用 `encrypted_disk` 模式 |
| 视频节点报错 `ffmpeg not found` | Colab 镜像缺少系统 `ffmpeg` | 在 Colab 执行 `pip install -q imageio-ffmpeg` 或 `apt-get install -y ffmpeg` |
| 长视频生成后内存占用升高 | `memory_only` 模式在拉取前暂存密文于 RAM | 生成完立刻拉取（`pop` 即释放），单次任务不要积压多个未拉取的大视频 |
| 本地解密提示 `InvalidTag` | 密钥错误、文件被截断，或图片/视频 AAD 类型不匹配 | 核对 `COMFY_CRYPTO_KEY`，命令行解密非标准后缀文件时显式加 `--type video` 或 `--type image` |
