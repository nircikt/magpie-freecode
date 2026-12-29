// OpenCode 2.x 适配层 —— 上游看到的「客户端身份」、宿主头策略、请求形状都收在这一处。
//
// freecode 免费推理只对官方 OpenCode/桌面客户端开放，上游按这套东西判客户端类型：
//   1) User-Agent 必须是 opencode/latest/<engine>/cli；
//   2) 版本 / 引擎 / 设备身份 / 会话头只能由客户端给，宿主与调用方不得覆盖；
//   3) Anthropic Messages 请求体要像 2.x CLI 发出的：max_tokens ≤ 32768，不带宿主私有字段；
//   4) thinking.budget_tokens 不能超过 max_tokens，否则上游直接判非法请求。
//
// 换宿主、跟进 2.x 协议差异都只改这一个文件，relay / client / identity 不重复实现规则。

import { DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION } from "./constants.mjs"

export const ADAPTER_ID = "opencode-2"
export const ADAPTER_VERSION = "1"
export const MAX_OUTPUT_TOKENS = 32_768
export const USER_AGENT_PATTERN = "opencode/latest/<engine>/cli"

// 观测到的上游响应头（只记名字，不记值）：上游新增 x-freecode-* / cf-* gating 时能早发现。
let observed = new Set()

export function observeResponseHeaders(headers) {
  if (!headers) return
  let names = []
  try {
    if (typeof headers.keys === "function") names = [...headers.keys()]
    else if (Array.isArray(headers)) names = headers.map((pair) => pair?.[0])
    else names = Object.keys(headers)
  } catch { return }
  for (const name of names) {
    const key = String(name || "").toLowerCase()
    if (key.startsWith("x-freecode-") || key.startsWith("cf-")) observed.add(key)
  }
}

export function observedResponseHeaders() {
  return [...observed].sort()
}

export function _resetObservedResponseHeaders() {
  observed = new Set()
}

// 归适配层所有：出现即丢弃，绝不透传（上游据此识别非桌面客户端）。
const RESERVED_HEADERS = [
  "user-agent",
  "x-freecode-",
  "x-stainless-",
  "x-api-key",
  "authorization",
  "proxy-authorization",
  "host",
  "connection",
  "content-length",
  "accept-encoding",
]

// 宿主 / 其他 provider 专用的请求体字段：2.x CLI 不会带，带上去上游可能 400。
const HOST_ONLY_FIELDS = [
  "mcp_servers",
  "container",
  "service_tier",
  "stream_options",
  "previous_response_id",
  "context_management",
]

export function isReservedHeader(name) {
  const key = String(name ?? "").toLowerCase()
  return RESERVED_HEADERS.some((rule) => (rule.endsWith("-") ? key.startsWith(rule) : key === rule))
}

export function splitHeaders(headers) {
  const passthrough = {}
  const dropped = []
  for (const [rawName, value] of Object.entries(headers || {})) {
    if (value === undefined || value === null) continue
    const name = String(rawName).toLowerCase()
    if (isReservedHeader(name)) {
      dropped.push(name)
      continue
    }
    passthrough[name] = String(value)
  }
  return { passthrough, dropped }
}

export function clientVersions(versionState) {
  const clientVersion = String(versionState?.clientVersion || DEFAULT_CLIENT_VERSION)
  const engineVersion = String(versionState?.engineVersion || DEFAULT_ENGINE_VERSION)
  return { clientVersion, engineVersion, userAgent: `opencode/latest/${engineVersion}/cli` }
}

// 上游会核对的整套桌面身份头；conversationHeaders 由 identity.mjs 提供（含会话创建时间）。
export function identityHeaders(opts = {}) {
  const { clientVersion, userAgent } = clientVersions(opts.versionState)
  return {
    "user-agent": userAgent,
    "x-freecode-version": clientVersion,
    "x-freecode-platform": opts.platform ?? "",
    "x-freecode-architecture": opts.arch ?? "",
    "x-freecode-device-label": opts.deviceLabel ?? "freecode-magpie",
    "x-freecode-timezone": opts.timezone ?? "Asia/Shanghai",
    "x-freecode-installation": opts.installation ?? "",
    "x-freecode-surface": "desktop",
    "x-freecode-desktop-funded-catalog": "1",
    "x-freecode-machine-identity": opts.machineIdentity ?? "",
    ...(opts.conversationHeaders ?? {}),
  }
}

// 请求体整形：只做 2.x CLI 会做（或必须做）的收敛，其余字段原样保留。
export function shapeRequestBody(body, { maxOutputTokens = MAX_OUTPUT_TOKENS } = {}) {
  const notes = []
  if (body === undefined || body === null) return { body, changed: false, notes }
  let parsed
  try {
    parsed = typeof body === "string" ? JSON.parse(body)
      : body instanceof Uint8Array ? JSON.parse(Buffer.from(body).toString("utf8"))
      : body
  } catch {
    return { body, changed: false, notes }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { body, changed: false, notes }

  let changed = false
  const limit = Math.max(1, Number(maxOutputTokens) || MAX_OUTPUT_TOKENS)
  if (Number(parsed.max_tokens) > limit) {
    parsed.max_tokens = limit
    changed = true
    notes.push(`max_tokens 钳到 ${limit}`)
  }
  const thinking = parsed.thinking
  if (thinking && typeof thinking === "object" && Number(thinking.budget_tokens) > Number(parsed.max_tokens ?? limit)) {
    thinking.budget_tokens = Number(parsed.max_tokens ?? limit)
    changed = true
    notes.push("thinking.budget_tokens 收到 max_tokens 以内")
  }
  for (const key of HOST_ONLY_FIELDS) {
    if (key in parsed) {
      delete parsed[key]
      changed = true
      notes.push(`去掉宿主字段 ${key}`)
    }
  }
  if (!changed) return { body, changed: false, notes }
  return { body: JSON.stringify(parsed), changed: true, notes }
}

export function compatReport() {
  return {
    adapter: `${ADAPTER_ID}/${ADAPTER_VERSION}`,
    userAgent: USER_AGENT_PATTERN,
    maxOutputTokens: MAX_OUTPUT_TOKENS,
    reservedHeaders: [...RESERVED_HEADERS],
    hostOnlyFields: [...HOST_ONLY_FIELDS],
    observedResponseHeaders: observedResponseHeaders(),
  }
}
