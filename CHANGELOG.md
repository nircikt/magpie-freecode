# Changelog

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
