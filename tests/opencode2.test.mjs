// OpenCode 2.x 适配层：客户端身份头、宿主头策略、请求体整形 —— 纯函数，零网络。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import {
  ADAPTER_ID, ADAPTER_VERSION, MAX_OUTPUT_TOKENS, USER_AGENT_PATTERN,
  clientVersions, compatReport, identityHeaders, isReservedHeader, shapeRequestBody, splitHeaders,
} from "../src/opencode2.mjs"
import { DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION } from "../src/constants.mjs"

test("适配层身份与上限常量的形状", () => {
  assert.equal(ADAPTER_ID, "opencode-2")
  assert.equal(ADAPTER_VERSION, "1")
  assert.equal(MAX_OUTPUT_TOKENS, 32768)
  assert.equal(USER_AGENT_PATTERN, "opencode/latest/<engine>/cli")
  const report = compatReport()
  assert.equal(report.adapter, "opencode-2/1")
  assert.ok(report.reservedHeaders.includes("user-agent"))
  assert.ok(report.hostOnlyFields.includes("mcp_servers"))
})

test("isReservedHeader 只拦适配层自己的头，协议头放行", () => {
  for (const name of ["user-agent", "User-Agent", "x-freecode-version", "x-freecode-machine-identity",
    "x-stainless-runtime", "x-api-key", "authorization", "Host", "content-length", "accept-encoding"]) {
    assert.equal(isReservedHeader(name), true, name + " 必须由适配层独占")
  }
  for (const name of ["content-type", "anthropic-version", "anthropic-beta", "accept", "x-magpie-session"]) {
    assert.equal(isReservedHeader(name), false, name + " 应当透传")
  }
})

test("splitHeaders 丢掉客户端指纹头、保留协议头并给出 dropped 清单", () => {
  const { passthrough, dropped } = splitHeaders({
    "User-Agent": "Anthropic/JS 0.70.0",
    "x-stainless-runtime": "node",
    "x-api-key": "magpie-local",
    authorization: "Bearer local",
    "content-type": "application/json",
    "anthropic-version": "2023-06-01",
    "x-magpie-session": "sess-1",
    empty: null,
  })
  assert.deepEqual(Object.keys(passthrough).sort(), ["anthropic-version", "content-type", "x-magpie-session"])
  assert.equal(passthrough["x-magpie-session"], "sess-1")
  assert.deepEqual(dropped.sort(), ["authorization", "user-agent", "x-api-key", "x-stainless-runtime"])
})

test("clientVersions 用版本状态，缺省回落到内置 rc 版本", () => {
  const fallback = clientVersions()
  assert.equal(fallback.clientVersion, DEFAULT_CLIENT_VERSION)
  assert.equal(fallback.userAgent, "opencode/latest/" + DEFAULT_ENGINE_VERSION + "/cli")
  const tuned = clientVersions({ clientVersion: "0.2.0", engineVersion: "2.6.0" })
  assert.equal(tuned.userAgent, "opencode/latest/2.6.0/cli")
  assert.equal(tuned.clientVersion, "0.2.0")
})

test("identityHeaders 给出完整桌面身份头并合并会话头", () => {
  const headers = identityHeaders({
    versionState: { clientVersion: "0.1.0-rc.9", engineVersion: "2.5.1" },
    platform: "win32",
    arch: "x64",
    installation: "h1_inst",
    machineIdentity: "eyJ2IjoxfQ",
    conversationHeaders: { "x-freecode-conversation": "conv-1", "x-freecode-conversation-created-at": "2026-01-01T00:00:00Z" },
  })
  assert.equal(headers["user-agent"], "opencode/latest/2.5.1/cli")
  assert.equal(headers["x-freecode-version"], "0.1.0-rc.9")
  assert.equal(headers["x-freecode-surface"], "desktop")
  assert.equal(headers["x-freecode-desktop-funded-catalog"], "1")
  assert.equal(headers["x-freecode-installation"], "h1_inst")
  assert.equal(headers["x-freecode-machine-identity"], "eyJ2IjoxfQ")
  assert.equal(headers["x-freecode-conversation"], "conv-1")
  assert.equal(headers["x-freecode-platform"], "win32")
})

test("shapeRequestBody 钳 max_tokens、收敛 thinking 预算、去掉宿主私有字段", () => {
  const raw = JSON.stringify({
    model: "free",
    max_tokens: 64_000,
    thinking: { type: "enabled", budget_tokens: 50_000 },
    mcp_servers: [{ name: "x" }],
    service_tier: "auto",
    previous_response_id: "resp_1",
    messages: [{ role: "user", content: "hi" }],
  })
  const { body, changed, notes } = shapeRequestBody(raw)
  assert.equal(changed, true)
  const parsed = JSON.parse(body)
  assert.equal(parsed.max_tokens, 32768)
  assert.equal(parsed.thinking.budget_tokens, 32768, "budget 不超过 max_tokens")
  assert.equal("mcp_servers" in parsed, false)
  assert.equal("service_tier" in parsed, false)
  assert.equal("previous_response_id" in parsed, false)
  assert.deepEqual(parsed.messages, [{ role: "user", content: "hi" }], "业务字段原样保留")
  assert.ok(notes.some((n) => n.includes("max_tokens")))
})

test("shapeRequestBody 合规请求逐字节不动，坏 JSON / 数组原样返回", () => {
  const small = JSON.stringify({ model: "free", max_tokens: 1024, messages: [] })
  assert.equal(shapeRequestBody(small).body, small)
  assert.equal(shapeRequestBody(small).changed, false)
  const bad = "{not json"
  assert.equal(shapeRequestBody(bad).body, bad)
  const arr = JSON.stringify([{ max_tokens: 64_000 }])
  assert.equal(shapeRequestBody(arr).body, arr)
  assert.equal(shapeRequestBody(undefined).body, undefined)
})

test("shapeRequestBody 接受对象/Uint8Array body，自定义上限生效", () => {
  const object = shapeRequestBody({ max_tokens: 999 }, { maxOutputTokens: 128 })
  assert.equal(object.changed, true)
  assert.equal(JSON.parse(object.body).max_tokens, 128)
  const bytes = shapeRequestBody(new TextEncoder().encode(JSON.stringify({ max_tokens: 65_536 })))
  assert.equal(JSON.parse(bytes.body).max_tokens, 32768)
})
