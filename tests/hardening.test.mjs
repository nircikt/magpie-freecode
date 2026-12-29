// 抗抖动 / 锁竞态 / 可观测 / 目录兜底 / 额度预警 / 并发闸门 —— 全部注入桩，零真实网络。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import { INFERENCE_URL, RELEASE_CHANNEL_URL, SESSION_PATH, USAGE_PATH } from "../src/constants.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import { createRelay } from "../src/relay.mjs"
import { activeCooldown, noteCooldown, _resetCooldowns, _persistNowForTest } from "../src/cooldown.mjs"
import { debugEnabled, debugLog } from "../src/debug.mjs"
import { createConcurrencyGate } from "../src/limits.mjs"
import { signedFetch } from "../src/client.mjs"
import { syncVersion, registerDevice, _resetSelfHealCaches } from "../src/oauth.mjs"
import {
  observeResponseHeaders, observedResponseHeaders, _resetObservedResponseHeaders, compatReport,
} from "../src/opencode2.mjs"
import { createCatalog } from "../src/catalog.mjs"
import { createUsageReader, quotaWarning, windowsOf } from "../src/usage.mjs"

const jwk = await generateDpopJwk()
const jsonRes = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
const sseRes = (text, headers = {}) =>
  new Response(text, { status: 200, headers: { "content-type": "text/event-stream", ...headers } })
const state = () => ({ clientVersion: "0.1.0-rc.1", engineVersion: "2.5.1", lastSyncAt: 0 })

// ---------- 诊断日志 ----------

test("debugLog 默认静默；开启后输出单行 JSON，且永不抛错", () => {
  const lines = []
  const sink = (line) => lines.push(line)
  assert.equal(debugEnabled({}), false)
  assert.equal(debugEnabled({ MAGPIE_FREECODE_DEBUG: "0" }), false)
  assert.equal(debugLog("inference", { model: "free" }, { env: {}, sink }), false)
  assert.equal(lines.length, 0)
  for (const flag of ["1", "true", "on"]) assert.equal(debugEnabled({ MAGPIE_FREECODE_DEBUG: flag }), true)
  assert.equal(debugLog("inference", { model: "free", status: 200 }, { env: { MAGPIE_FREECODE_DEBUG: "1" }, sink }), true)
  assert.equal(lines.length, 1)
  assert.match(lines[0], /^\[magpie-freecode\] /)
  const parsed = JSON.parse(lines[0].slice("[magpie-freecode] ".length))
  assert.equal(parsed.event, "inference")
  assert.equal(parsed.model, "free")
  assert.equal(parsed.status, 200)
  assert.ok(parsed.ts)
  assert.equal(debugLog("x", {}, { env: { MAGPIE_FREECODE_DEBUG: "1" }, sink: () => { throw new Error("boom") } }), true)
})

// ---------- 并发闸门 ----------

test("并发闸门：单账号满额拒绝、释放幂等、多账号独立计额、全局上限兜底", () => {
  const gate = createConcurrencyGate({ perAccount: 2, maxAccounts: 2 })
  assert.equal(gate.limit, 2)
  assert.equal(gate.globalCap, 4)
  const a1 = gate.tryAcquire("acc-a")
  const a2 = gate.tryAcquire("acc-a")
  assert.ok(a1 && a2)
  assert.equal(gate.tryAcquire("acc-a"), null, "同账号第 3 路必须拒绝")
  const b1 = gate.tryAcquire("acc-b")
  assert.ok(b1, "另一个账号不占 acc-a 的额度")
  assert.deepEqual(gate.stats(), { total: 3, limit: 2, globalCap: 4, accounts: 2 })
  a1()
  a1()
  assert.equal(gate.stats().total, 2, "重复 release 不会多减")
  const c1 = gate.tryAcquire("acc-c")
  const intoCap = gate.tryAcquire("acc-b")
  assert.ok(c1 && intoCap, "globalCap 4 内仍可进")
  assert.equal(gate.tryAcquire("acc-d"), null, "达到 globalCap 后新账号也拒绝")
  a2(); b1(); c1(); intoCap()
  assert.equal(gate.stats().total, 0, "全部释放后归零")
})

test("中继并发闸门：同账号占满后立即 429 provider_concurrency_limit，响应结束后放行", async () => {
  let fetchCalls = 0
  let startedResolve
  const started = new Promise((r) => { startedResolve = r })
  let releaseFetch
  const blocker = new Promise((r) => { releaseFetch = r })
  const relay = createRelay({
    fetchImpl: async () => {
      fetchCalls += 1
      if (fetchCalls === 1) { startedResolve(); return blocker }
      return jsonRes({ id: "msg-2" })
    },
    getAuth: async () => ({ key: "tok-conc", dpopJwk: jwk, uid: "u-conc" }),
    versionState: state(),
    options: { concurrency: true, maxConcurrency: 1 },
  })
  const first = relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })
  await started
  const second = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })
  assert.equal(second.status, 429)
  assert.equal(second.headers.get("retry-after"), "1")
  assert.equal(second.headers.get("x-magpie-sign-in"), "kept")
  assert.equal((await second.json()).error.code, "provider_concurrency_limit")
  assert.equal(fetchCalls, 1, "被闸门拒绝的请求不得再打上游")
  releaseFetch(jsonRes({ id: "msg-1" }))
  const firstRes = await first
  assert.equal(firstRes.status, 200)
  await firstRes.text()
  const third = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })
  assert.equal(third.status, 200)
  await third.text()
  assert.equal(fetchCalls, 2, "槽位释放后可继续")
})

test("SSE 流结束后并发槽位释放", async () => {
  let calls = 0
  const relay = createRelay({
    fetchImpl: async () => {
      calls += 1
      return sseRes("event: message_start\ndata: {}\n\n")
    },
    getAuth: async () => ({ key: "tok-sse-rel", dpopJwk: jwk, uid: "u-sse-rel" }),
    versionState: state(),
    options: { concurrency: true, maxConcurrency: 1 },
  })
  const r1 = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(r1.status, 200)
  await r1.text()
  const r2 = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(r2.status, 200, "流结束释放槽位后第二路应放行")
  await r2.text()
  assert.equal(calls, 2)
})

// ---------- 流内错误旁听 ----------

test("SSE 流内 rate_limit_error 记入模型冷却，且字节原样透传", async () => {
  _resetCooldowns()
  const sse =
    "event: message_start\n" +
    "data: {\"type\":\"message_start\"}\n\n" +
    "event: error\n" +
    "data: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"code\":\"model_rate_limited\",\"retryAfterSeconds\":12}}\n\n"
  const relay = createRelay({
    fetchImpl: async () => sseRes(sse),
    getAuth: async () => ({ key: "tok-sse", dpopJwk: jwk, uid: "u-sse" }),
    versionState: state(),
    options: { cooldown: true },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })
  const out = await res.text()
  assert.equal(out, sse, "旁听不得改写流字节")
  const wait = activeCooldown("u-sse", "free")
  assert.ok(wait > 0 && wait <= 12_000, `冷却应取 retryAfterSeconds（实际 ${wait}ms）`)
  _resetCooldowns()
})

test("普通 SSE（无 error 事件）不误记冷却", async () => {
  _resetCooldowns()
  const relay = createRelay({
    fetchImpl: async () => sseRes("event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"),
    getAuth: async () => ({ key: "tok-sse-ok", dpopJwk: jwk, uid: "u-sse-ok" }),
    versionState: state(),
    options: { cooldown: true },
  })
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })).text()
  assert.equal(activeCooldown("u-sse-ok", "free"), 0)
})

test("账号级冷却落盘，跨模块实例（等价跨进程）仍可读取", async () => {
  _resetCooldowns()
  noteCooldown("u-persist", "free", 8000)
  await _persistNowForTest()
  // 用带 query 的动态导入拿一个全新模块实例，模拟新进程：内存态为空，只能读磁盘。
  const fresh = await import(new URL("../src/cooldown.mjs", import.meta.url).href + "?persist=1")
  const wait = fresh.activeCooldown("u-persist", "free")
  assert.ok(wait > 0 && wait <= 8000, `跨实例应读到磁盘冷却（实际 ${wait}ms）`)
  fresh._resetCooldowns()
  _resetCooldowns()
})

// ---------- 自愈请求的单飞与缓存 ----------

test("syncVersion：并发合并成一次请求，成功缓存 6h、失败缓存 30s", async () => {
  _resetSelfHealCaches()
  const manifest = Buffer.from(JSON.stringify({ version: "0.3.0", engineVersion: "2.6.0" }), "utf8").toString("base64")
  let calls = 0
  const fetchImpl = async (url) => {
    calls += 1
    assert.equal(String(url), RELEASE_CHANNEL_URL)
    return jsonRes({ manifest })
  }
  const t0 = 1_800_000_000_000
  const [a, b] = await Promise.all([syncVersion(fetchImpl, { now: t0 }), syncVersion(fetchImpl, { now: t0 })])
  assert.equal(calls, 1, "并发版本同步必须合并")
  assert.deepEqual(a, { clientVersion: "0.3.0", engineVersion: "2.6.0" })
  assert.equal(a, b)
  assert.deepEqual(await syncVersion(fetchImpl, { now: t0 + 1000 }), a)
  assert.equal(calls, 1, "6h TTL 内不再打上游")
  await syncVersion(fetchImpl, { now: t0 + 6 * 60 * 60_000 + 1 })
  assert.equal(calls, 2, "TTL 过后才重新同步")

  let failCalls = 0
  const failing = async () => { failCalls += 1; throw new Error("net down") }
  assert.equal(await syncVersion(failing, { now: t0 }), null)
  assert.equal(await syncVersion(failing, { now: t0 + 1000 }), null)
  assert.equal(failCalls, 1, "失败 30s 内挡住重试风暴")
  assert.equal(await syncVersion(failing, { now: t0 + 30_001 }), null)
  assert.equal(failCalls, 2)
})

test("registerDevice：并发合并、成功缓存 10 分钟、换账号不串缓存", async () => {
  _resetSelfHealCaches()
  let calls = 0
  const fetchImpl = async (url) => {
    calls += 1
    assert.equal(String(url), SESSION_PATH)
    return jsonRes({ ok: true })
  }
  const t0 = 1_800_000_000_000
  const auth = { access: "at-1", dpopJwk: jwk, uid: "u-dev-1", machineSeed: "seed-seed-seed-seed-1" }
  const versionState = { clientVersion: "c", engineVersion: "2.5.1" }
  const [a, b] = await Promise.all([
    registerDevice(fetchImpl, { auth, versionState }, { now: t0 }),
    registerDevice(fetchImpl, { auth, versionState }, { now: t0 }),
  ])
  assert.equal(calls, 1, "并发登记必须合并")
  assert.deepEqual(a, { ok: true })
  assert.equal(a, b)
  await registerDevice(fetchImpl, { auth, versionState }, { now: t0 + 60_000 })
  assert.equal(calls, 1, "成功登记缓存 10 分钟")
  await registerDevice(fetchImpl, { auth: { ...auth, uid: "u-dev-2" }, versionState }, { now: t0 + 60_000 })
  assert.equal(calls, 2, "换账号必须重新登记")
  await registerDevice(fetchImpl, { auth, versionState }, { now: t0 + 10 * 60_000 + 1 })
  assert.equal(calls, 3, "缓存过期后重新登记")
})

// ---------- 响应头观测 ----------

test("observeResponseHeaders 只采样 x-freecode-*/cf-* 的名字并进入 compatReport", () => {
  _resetObservedResponseHeaders()
  observeResponseHeaders(new Headers({ "X-Freecode-New-Gate": "1", "cf-ray": "abc", "content-type": "application/json" }))
  assert.deepEqual(observedResponseHeaders(), ["cf-ray", "x-freecode-new-gate"])
  assert.deepEqual(compatReport().observedResponseHeaders, ["cf-ray", "x-freecode-new-gate"])
  _resetObservedResponseHeaders()
  assert.deepEqual(observedResponseHeaders(), [])
  observeResponseHeaders(null)
  observeResponseHeaders({})
  assert.deepEqual(observedResponseHeaders(), [])
})

test("中继自动采样上游响应头", async () => {
  _resetObservedResponseHeaders()
  const relay = createRelay({
    fetchImpl: async () => jsonRes({ id: "ok" }, 200, { "x-freecode-schema-version": "3" }),
    getAuth: async () => ({ key: "tok-hdr-s", dpopJwk: jwk, uid: "u-hdr-s" }),
    versionState: state(),
  })
  await (await relay(INFERENCE_URL, { method: "POST", body: "{}" })).text()
  assert.ok(observedResponseHeaders().includes("x-freecode-schema-version"))
  _resetObservedResponseHeaders()
})

// ---------- 宿主头策略回报 ----------

test("signedFetch 把丢弃的宿主头名单回报给中继，协议头照常透传", async () => {
  const droppedShown = []
  let forwarded = null
  const fetchImpl = async (_url, init) => { forwarded = init.headers; return jsonRes({ ok: true }) }
  await signedFetch(fetchImpl, {
    auth: { key: "tok-hdr", dpopJwk: jwk, uid: "u-hdr" },
    url: INFERENCE_URL,
    method: "POST",
    headers: { "user-agent": "Anthropic/JS", "x-api-key": "k", "anthropic-version": "2023-06-01" },
    versionState: { clientVersion: "c", engineVersion: "2.5.1" },
    onHeaders: (info) => droppedShown.push(...info.dropped),
  })
  assert.ok(droppedShown.includes("user-agent") && droppedShown.includes("x-api-key"))
  assert.equal(forwarded["anthropic-version"], "2023-06-01")
})

// ---------- 目录兜底标记 ----------

test("目录回落静态模型时标 unverified，在线目录不标", async () => {
  const failing = createCatalog({
    fetchImpl: async () => { throw new Error("catalog down") },
    versionState: state(),
  })
  const fallback = await failing.read(async () => ({ key: "tok-f", uid: "u-f", dpopJwk: jwk }))
  assert.equal(fallback.free.unverified, true)
  assert.ok(Object.values(fallback).every((m) => m.unverified === true))

  const live = createCatalog({
    fetchImpl: async () => jsonRes({ models: [{ id: "free" }] }),
    versionState: state(),
  })
  const models = await live.read(async () => ({ key: "tok-l", uid: "u-l", dpopJwk: jwk }))
  assert.equal("unverified" in models.free, false)
})

// ---------- 额度预警 ----------

test("每日额度 ≥90% 时带 warning，<90% 不带", async () => {
  assert.equal(quotaWarning(windowsOf({ usage: { today: { usedRatio: 0.89 } } })), "")
  assert.equal(quotaWarning([]), "")
  const w = quotaWarning(windowsOf({ usage: { today: { usedRatio: 0.93, resetsAt: "2026-01-01T00:00:00Z" } } }))
  assert.match(w, /93%/)
  assert.match(w, /接近上限/)

  const reader = createUsageReader({
    fetchImpl: async (url) => {
      if (String(url).includes("account-slots")) return jsonRes({})
      assert.ok(String(url).startsWith(USAGE_PATH))
      return jsonRes({ usage: { today: { usedRatio: 0.93 } } })
    },
    versionState: state(),
  })
  const value = await reader.read(async () => ({ key: "tok-warn", uid: "u-warn", dpopJwk: jwk }))
  assert.match(value.warning, /93%/)

  const low = createUsageReader({
    fetchImpl: async (url) => String(url).includes("account-slots") ? jsonRes({}) : jsonRes({ usage: { today: { usedRatio: 0.5 } } }),
    versionState: state(),
  })
  const lowValue = await low.read(async () => ({ key: "tok-low", uid: "u-low", dpopJwk: jwk }))
  assert.equal("warning" in lowValue, false)
})
