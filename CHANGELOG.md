# Changelog

## 0.2.11

- 修复插件「已退出登录」：设备码创建、令牌轮询、PKCE 换票与 refresh 等全部 OAuth 请求统一带 FreeCode 桌面客户端身份头（`user-agent: FreeCode/<版本>` + `x-freecode-version/platform/architecture/device-label/timezone/installation/machine-identity`），让上游把会话识别为桌面客户端，避免续期后掉登录。
- 登录成功时把 `installation`、`machineIdentity`、`desktopTimezone` 固化写入凭据，后续续期复用同一身份；旧凭据缺字段时按账号盐派生稳定身份；导入凭据 JSON 时保留这些字段的合法值。
- 修复浏览器 PKCE 登录拿到授权码后未清除 5 分钟超时定时器、导致登录回调完成后进程被挂住的问题。

## 0.2.7

- 修复 429 限流：从上游纯文本提示 `Try again in N seconds` 解析 `retry-after`，对账号级 `http_429` 应用整账号冷却（按上游要求等待，避免切模型继续撞限流），并将并发上限从 4 调到 2 以匹配 FreeCode 的 2 个并发槽位。

## 0.2.6

- 账号绑定测试改为确定性覆盖 `engine-owner.json` 路径（临时目录），并保留 DPoP 公钥回退路径用例。

## 0.2.5

- 修复装机后宿主持久化账号会丢弃插件自定义 `desktop` 标记、导致中继模式静默失效的问题：改为读取桌面端 `engine-owner.json` 的 `subject` 与账号 `uid` 比对（并保留 DPoP 公钥回退），在桌面端轮换 DPoP 密钥后仍能准确绑定本机中继。

## 0.2.4

- 修复「自动读取 FreeCode Desktop 登录态」后上游仍返回 `403 desktop_client_required`：检测到桌面端本机回环中继（读取 `~/.freecode/native/desktop/config/opencode/opencode.json` 的 `relayOrigin`/`relayKey`，仅允许 `127.0.0.1`/`::1`）且在线时，自动经该中继发起推理，由桌面端补齐 DPoP、硬件身份与设备证明；使用上游要求的 `ses_` 会话 ID，并支持桌面端重启后的中继密钥轮换。中继不可用时仍回退到插件直连 DPoP 路线。
- 插件侧移除中继模式下的直连自愈重试，避免重复触发上游风控；新增 5 个单元测试与静态自检项。

## 0.2.3

- 新增「自动读取 FreeCode Desktop 登录态」OAuth 登录方式（Windows）：读取桌面端 OSCrypt `v10` 加密会话（当前用户 DPAPI + AES-256-GCM），解析 `fcv3:` 容器里的 `refreshToken` / `dpopPrivateJwk`，续期后按标准 OAuth 形状交给宿主托管与自动续期；同时带出桌面端真实 `installationId` 与机器指纹（`src/desktop-credential.mjs`、`src/machine-identity.mjs`）。
- `deviceHeaders` 支持桌面凭据携带的真实 `installation`、`machineIdentity`、`deviceLabel` 与时区，其他登录方式仍沿用账号 seed 派生身份，避免既有账号指纹漂移。

## 0.2.2

- 修复插件反复「退出登录」：续期锁改用宿主账号锁键，避免多个 magpie 进程同时续期抢锁、重复消费一次性 refresh token 导致上游拒绝并标记掉号。
- 补齐官方桌面端 TPM 2.0 设备证明（`src/attestation.mjs` + `src/device-tpm.mjs`）：上游以 `403 desktop_client_required` 要求硬件证明时自动走 `poll → challenge → verify → result` 并重试推理；成功缓存 30 分钟，失败 60 秒，上游无 `checkId` 时退避 10 分钟，凭据保持有效不误判掉号。

## 0.1.6

- 修复宿主/客户端透传的 `user-agent`、`x-stainless-*`、`x-api-key` 覆盖桌面设备身份导致上游 `403 desktop_client_required`（表现为界面「403 · 失败 · 4分钟后恢复」）。身份头现在最后写入，协议头（`anthropic-version` 等）照常透传；会话 id 仍取自宿主 session。

## 0.1.5

- 登录默认带邀请码：设备码授权链接（`/activate?user_code=…`）与浏览器 PKCE 授权链接都会自动附加 `ref=`，新用户经插件注册计入邀请 `grNXPa4o9O7w`。
- `REFERRAL_CODE` 单点配置（`src/constants.mjs`），置空即关闭；登录提示里也会给出邀请链接。

## 0.1.4

- **修复 403 `device_verification_required`**：`x-freecode-machine-identity` 的 `c` 组件改成桌面端同款具名对象（`os_machine` / `hardware_uuid` / `hardware_serial` / `hostname` / `system_shape` / `mac[]`），快照字段与指纹公式对齐 `freecode:machine-fingerprint:v1`；实测 get-session 登记后推理返回 200。
- 身份快照完全由账号 seed 派生（机器名/MAC/序列号不再读真实硬件），换网卡、开 VPN、换硬件都不漂移指纹。
- 图标换成官网品牌 `freecode.sh/brand/chromatic/mark.svg`。

## 0.1.3

- 三条登录路：设备码、**浏览器 PKCE 本机回调**（loopback + `code_challenge_method=S256`）、**粘贴凭据 JSON 导入**（`access/refreshToken` + `dpopJwk`，可选 `machineSeed`）。
- 推理请求自动补 `cache_control` 断点（system / 最后一条消息 / 最后一个工具），`cacheControl:false` 可关。
- 每账号每模型 429/配额冷却记忆：冷却期内直接返回 429 + `retry-after`，不重复打上游；换模型不受影响。
- 动态目录以上游 funded-models 为权威列表，地区受限模型不再被静态补齐加回来；目录支持 `availabilityNotice` 记录。
- 额度卡片：Ember 限时不限窗口、近 30 天消息条数。
- JSON 响应 usage 别名归一（`cacheRead`/`cacheWrite`/`prompt_tokens_details.cached_tokens` → Anthropic 字段）。
- 插件选项：`clientVersion`、`engineVersion`、`cacheControl`（默认值在 `package.json` 的 `magpie.options`）。

## 0.1.2

- 每账号随机设备种子（`machineSeed`）写入凭据，指纹不再随网卡/VPN/硬件变化漂移；旧凭据自动回落本机标识。
- 推理遇 403 `device_verification_required` 自动重新 `get-session` 登记后重试一次（与 409 版本自愈互不冲突）。
- 额度卡片新增「并发槽位」（`account-slots/status`）与「近 30 天用量」（`usage.activity`）附带窗口。
- README 增加与社区同类插件的差异清单与条款风险提示。

## 0.1.1

- `authorize` 等待设备码最多 3 秒，登录提示里直接给出真实设备码与带码链接，避免用户面对空的激活页。
- 登录成功后按 JWT `sub` 落 `uid`/`accountId`，设备指纹盐与账号身份稳定，不再随 access 轮换漂移。

## 0.1.0

- 全新独立实现：DPoP ES256 设备码 OAuth 直连 `api.freecode.sh/api/workspace/inference/v1/messages`。
- 每账号独立设备指纹盐与安装号，登录后自动完成设备登记；支持 refresh 轮换、单飞锁与重放去重。
- 动态 funded-models 目录（缓存 + 单飞 + 静态兜底）与 usage 额度卡片。
- 409 / 403 客户端版本自愈、统一错误映射与 `X-Magpie-Sign-In` 分层。
