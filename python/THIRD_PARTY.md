# 第三方代码来源

本项目部分模块基于其他开源项目改编或移植。以下声明按各自许可证要求保留，
属于这些代码的版权归属。

## Python 工具模块

| 文件 | 来源 | 许可证 |
|---|---|---|
| `utils/pkce.py` | `basketikun/chatgpt2api` | MIT（声明见 `THIRD_PARTY_LICENSE.txt`） |
| `utils/sentinel.py` | `basketikun/chatgpt2api` | MIT（同上） |
| `utils/web_pow.py` | 由 `chatgpt2api-native/utils/pow.py` 移植，改为纯标准库 | — |
| `utils/turnstile.py` | 由 `chatgpt2api-native/utils/turnstile.py` 移植，纯 Python 标准库 | — |

移植时只使用 Python 标准库（`base64`、`hashlib.sha3_512`、`uuid`），
不引入任何第三方运行时依赖。

## 图像生成模块

`image_worker.py` 的 ChatGPT Web `picture_v2` 流程参考了 `chatgpt2api-native`
的 `services/openai_backend_api.py` 与 `services/protocol/conversation.py`，
并按本项目需要重写：图片尺寸解析与 PNG alpha 蒙版合成均为纯标准库实现
（不依赖 Pillow、pybase64、FastAPI）。

## 运行时依赖

`curl_cffi` 从 PyPI 安装到本地 Python 虚拟环境，未修改其源码。

## 关于令牌兼容性

登录得到的是 **Platform OAuth** 令牌（`platform.openai.com`），不保证能直接
访问 Codex 后端或 ChatGPT Web 接口。因此本项目在账号入池前会先向真实模型
接口验证；对 `401` 会尝试重新登录，对 `429` / `5xx` 会切换到下一个账号。
