# magpie-freecode

把 [freecode.sh](https://freecode.sh) 的免费模型以 **DPoP 鉴权**方式接入 [magpie](https://usemagpie.ai)。

这是一个从零编写的独立实现：OAuth 2.0 设备码登录 + RFC 9449 DPoP（ES256）自证 + 稳定设备指纹 + Anthropic Messages 推理；也支持自动读取 FreeCode Desktop 登录态，并在桌面端运行时经其本机回环中继发起推理，以匹配桌面端完整的硬件与设备证明链路。全程不走浏览器 workspace 的 16,000 字符文本桥。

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
| 上游路线 | `POST https://api.freecode.sh/api/workspace/inference/v1/messages`（Anthropic Messages）；桌面端自动登录且本机中继在线时走 `http://127.0.0.1:<port>/v1/messages`，由桌面端代签并转发至同一上游 |
| 协议声明 | `api.npm = "@ai-sdk/anthropic"`，宿主负责 OpenAI ↔ Anthropic 转译与 SSE 解析 |
| 鉴权 | 设备码 OAuth + DPoP ES256 证明（`htm/htu/iat/jti/ath`，`htu` 去 query）；access 1 小时，refresh 一次性轮换并自动写回 |
| 设备身份 | 每账号独立盐派生的稳定六段机器指纹与安装号；登录后自动调用 `get-session` 完成设备登记 |
| 模型目录 | `GET /api/workspace/funded-models?launches=1`，10 分钟成功缓存 / 30 秒失败缓存 / 单飞去重 / 静态兜底 |
| 额度卡片 | `GET /api/workspace/usage?view=today`，`usedRatio` 原样换算为已用百分比，附加推广额度窗口 |
| 版本自愈 | 遇 `409 client_update_required` / `403 desktop_client_required` 自动从官方 release channel 拉新版本号并重试；仍被拒时执行桌面端同款 TPM 2.0 设备证明（`poll → challenge → verify → result`）后重试 |
| 并发 | `maxConcurrency: 4`（与上游单账号 4 路在途一致） |
| 能力边界 | 输入上下文 1,048,576 / 输出 32,768 / 原生工具调用 / thinking / 图片输入 |

## OpenCode 2.x 适配层

`src/opencode2.mjs` 集中定义「上游看到的客户端」，其余模块只消费它，不各写一套规则：

- **客户端身份**：`user-agent: opencode/latest/<engine>/cli`、`x-freecode-version`、`x-freecode-surface: desktop`、设备指纹与安装号；版本号来自 release channel，升级只改这里。
- **宿主头策略**：`splitHeaders()` 把 `user-agent`、`x-freecode-*`、`x-stainless-*`、`x-api-key`、`authorization` 等归适配层独占，宿主/调用方覆盖不了（这正是 `403 desktop_client_required` 的成因）；`anthropic-version`、`x-magpie-session` 等协议头照常透传。
- **请求体整形**：`max_tokens` 钳到 32768、`thinking.budget_tokens` 不得超上限、去掉 `mcp_servers` / `service_tier` 这类宿主私有字段；合规请求逐字节原样转发。
- **可诊断**：`compatReport()` 输出当前适配层规则与观测到的 `x-freecode-*` / `cf-*` 响应头名，`scripts/check.mjs` 每次发布前断言这几条契约。

## 抗抖动与可观测

| 项 | 说明 |
|---|---|
| 版本自愈缓存 | `syncVersion` 并发单飞；成功缓存 6h、失败 30s，同 fetch 域内不重复拉 release channel |
| 设备证明缓存 | `ensureDeviceAttestation` 并发单飞；成功缓存 30 分钟，失败 60 秒，`poll` 无 `checkId`（上游冷却）退避 10 分钟，不触发轮询风暴 |
| 设备登记缓存 | `registerDevice` 并发单飞；成功缓存 10 分钟，多账号各自独立 |
| 令牌续期单飞 | 同一 refresh token 并发续期合并成一次，避免一次性 refresh token 被重复消耗 |
| 并发闸门 | 按账号限 4 路在途（`maxConcurrency` 可覆盖），超限本地直接 `429 provider_concurrency_limit` + `Retry-After`，不撞上游 |
| 流内错误旁听 | SSE 里 `rate_limit_error` / 预算类 error 事件就地记冷却（字节原样透传，不改写） |
| 诊断日志 | `MAGPIE_FREECODE_DEBUG=1` 时每个推理请求一行 JSON 到 stderr：`model/status/code/retried/ms/dropped/observedHeaders`，不落 prompt 与凭据；默认完全静默 |
| 目录兜底标记 | 上游目录拉不到时静态模型带 `unverified: true`，与在线目录区分 |
| 额度预警 | 每日共享额度 ≥90% 时 `usage()` 结果附带 `warning` 文案 |

## 错误语义

- `401` + `X-Magpie-Sign-In: expired`：仅终局鉴权失败（凭据失效、设备被撤销）才标账号掉登录。
- `403` + `kept`：设备校验、地区限制、内容策略、客户端版本问题，不误伤账号。
- `429` + `Retry-After` + `kept`：每日额度耗尽、单设备限流、并发占满、工作区忙，按上游重置时间退避。
- `429 provider_concurrency_limit` + `Retry-After: 1`：本地并发闸门拦截（单账号在途已满），请求未出网。
- `502` + `kept`：上游连接失败或超时（POST 生成请求绝不自动重放）。

## 开发

```bash
npm test          # 单元与行为测试
npm run check     # manifest / 编码 / 契约自检
```


## 登录方式

1. **自动读取 FreeCode Desktop 登录态（首选，仅 Windows）**：直接读取本机 `~/.freecode/native/desktop/session.json`（Chromium OSCrypt `v10`，由当前 Windows 用户的 DPAPI 解出密钥后 AES-256-GCM 解密），取 `refreshToken` / `dpopPrivateJwk` 续期成 magpie 可托管的 OAuth 凭据，并沿用桌面端真实 `installationId` 与机器身份。解密全程在当前用户进程内完成，凭据不落独立文件；若桌面端未登录或与桌面端不同 Windows 用户，会给出明确提示并可改用下列方式。
2. 设备码登录：终端/面板打印设备码与 `https://freecode.sh/activate?user_code=…` 链接。
3. 浏览器 PKCE 回调：起 `127.0.0.1` 随机端口 loopback，`S256` 挑战，浏览器确认后自动取码换票。
4. 粘贴凭据 JSON：`{ "access"|"refreshToken"|"refresh", "dpopJwk": {…}, "machineSeed"?: "…" }`，用于迁移或无浏览器环境。


## 故障排查

- 看不到原因时先开诊断：`MAGPIE_FREECODE_DEBUG=1`（Windows：`$env:MAGPIE_FREECODE_DEBUG=1`）后重试，stderr 的 `[magpie-freecode] inference` 行给出状态码、业务码、是否自愈重试、耗时与丢弃的宿主头数量。
- 出现 `403 desktop_client_required`：插件会先同步版本与桌面身份头，再自动执行 TPM 2.0 设备证明并重试；若诊断行显示 `attestation code=no_check`，说明上游暂时不给证明挑战（约 10 分钟冷却），凭据本身有效，等冷却结束后重试即可，插件不会因此标记账号掉登录。

- `403 device_verification_required`：`x-freecode-machine-identity` 必须是桌面端同款 `base64url({v,f,q,c})`，其中 `c` 是**具名组件对象**（`os_machine` / `hardware_uuid` / `hardware_serial` / `hostname` / `system_shape` / `mac[]`），`q` 必须为 `strong`。0.1.4 已修正：早前的数组形态会被 `get-session` 放过、但 inference 一律 403。
- 图标：官网 `https://freecode.sh/brand/chromatic/mark.svg`；`package.json` 是唯一真源，`constants.mjs` 的 `ICON` 从清单派生。


## 许可

MIT。非官方社区插件，与 freecode.sh 及 magpie 官方无隶属关系；请自行评估账号与服务条款风险。
