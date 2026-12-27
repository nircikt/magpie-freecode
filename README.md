# magpie-freecode

把 [freecode.sh](https://freecode.sh) 的免费模型以 **DPoP 直连推理**方式接入 [magpie](https://usemagpie.ai)。

这是一个从零编写的独立实现：OAuth 2.0 设备码登录 + RFC 9449 DPoP（ES256）自证 + 稳定设备指纹 + Anthropic Messages 上游直连，不依赖 freecode 桌面端的中继，也不走浏览器 workspace 的 16,000 字符文本桥。

## 安装

```bash
magpie plugin add github:nircikt/magpie-freecode
magpie plugin login freecode
magpie provider test freecode
magpie quota freecode
```

登录时插件会给出激活链接与设备码，在浏览器打开 `https://freecode.sh/activate` 确认即可；凭据、DPoP 私钥和刷新令牌由 magpie 凭据库保管，插件不写独立凭据文件。

## 能力

| 项 | 说明 |
|---|---|
| 上游路线 | `POST https://api.freecode.sh/api/workspace/inference/v1/messages`（Anthropic Messages） |
| 协议声明 | `api.npm = "@ai-sdk/anthropic"`，宿主负责 OpenAI ↔ Anthropic 转译与 SSE 解析 |
| 鉴权 | 设备码 OAuth + DPoP ES256 证明（`htm/htu/iat/jti/ath`，`htu` 去 query）；access 1 小时，refresh 一次性轮换并自动写回 |
| 设备身份 | 每账号独立盐派生的稳定六段机器指纹与安装号；登录后自动调用 `get-session` 完成设备登记 |
| 模型目录 | `GET /api/workspace/funded-models?launches=1`，10 分钟成功缓存 / 30 秒失败缓存 / 单飞去重 / 静态兜底 |
| 额度卡片 | `GET /api/workspace/usage?view=today`，`usedRatio` 原样换算为已用百分比，附加推广额度窗口 |
| 版本自愈 | 遇 `409 client_update_required` / `403 desktop_client_required` 自动从官方 release channel 拉新版本号并重试一次 |
| 并发 | `maxConcurrency: 4`（与上游单账号 4 路在途一致） |
| 能力边界 | 输入上下文 1,048,576 / 输出 32,768 / 原生工具调用 / thinking / 图片输入 |

## 错误语义

- `401` + `X-Magpie-Sign-In: expired`：仅终局鉴权失败（凭据失效、设备被撤销）才标账号掉登录。
- `403` + `kept`：设备校验、地区限制、内容策略、客户端版本问题，不误伤账号。
- `429` + `Retry-After` + `kept`：每日额度耗尽、单设备限流、并发占满、工作区忙，按上游重置时间退避。
- `502` + `kept`：上游连接失败或超时（POST 生成请求绝不自动重放）。

## 开发

```bash
npm test          # 单元与行为测试
npm run check     # manifest / 编码 / 契约自检
```

## 与社区同类插件的差异（2026-12 对照）

- 强在：magpie 宿主契约（`type:"success"` 位置、refresh 合并语义、`X-Magpie-Sign-In` 分层、多账号/多凭据分桶、inflight 去重）、传输可靠性（POST 不重放、403/409 body 只读一次、JSON body 超时、流式空闲看门狗、499 取消）、每账号随机设备种子（硬件/VPN 变化不漂移指纹）、客户端版本自愈（409 `client_update_required` 自动拉 release channel）、三条登录路（设备码 / PKCE 本机回调 / 凭据 JSON 导入）、`cache_control` 断点自动注入与 usage 别名归一、每账号每模型 429 冷却、动态目录权威化（地区受限不补齐）、并发槽位与近 30 天额度窗口、选项覆盖（`clientVersion`/`engineVersion`/`cacheControl`）、发布工程（143 单测 + 495 自检 + CI + 七项发布门）。
- 仍未覆盖：OpenCode 2.x 适配层与 sidecar 式多宿主分发、moonqianqiu 式赞助卡片展示闸门（合规路线，见下方风险提示）、本机桌面 relay 登录、浏览器 PKCE 之外的桌面端 session 解密复用。
- 本插件直连推理端点，绕开官网赞助卡片展示；上游条款可能据此判违规，账号风险自负，请仅单账号自用、不要轮换账号放大额度。

## 登录方式

1. 设备码登录（默认）：终端/面板打印设备码与 `https://freecode.sh/activate?user_code=…` 链接。
2. 浏览器 PKCE 回调：起 `127.0.0.1` 随机端口 loopback，`S256` 挑战，浏览器确认后自动取码换票。
3. 粘贴凭据 JSON：`{ "access"|"refreshToken"|"refresh", "dpopJwk": {…}, "machineSeed"?: "…" }`，用于迁移或无浏览器环境。

## 邀请码

- 默认邀请码：`grNXPa4o9O7w`（`REFERRAL_CODE`，`src/constants.mjs` 单点配置，置空即关闭）。
- 设备码授权链接（`/activate?user_code=…`）和浏览器 PKCE 授权链接都自动追加 `ref=`，登录提示里也会给出邀请链接；**新用户注册**经此链接计入邀请，已有账号不受影响。

## 故障排查

- `403 device_verification_required`：`x-freecode-machine-identity` 必须是桌面端同款 `base64url({v,f,q,c})`，其中 `c` 是**具名组件对象**（`os_machine` / `hardware_uuid` / `hardware_serial` / `hostname` / `system_shape` / `mac[]`），`q` 必须为 `strong`。0.1.4 已修正：早前的数组形态会被 `get-session` 放过、但 inference 一律 403。
- 图标：官网 `https://freecode.sh/brand/chromatic/mark.svg`；`package.json` 是唯一真源，`constants.mjs` 的 `ICON` 从清单派生。


## 许可

MIT。非官方社区插件，与 freecode.sh 及 magpie 官方无隶属关系；请自行评估账号与服务条款风险。
