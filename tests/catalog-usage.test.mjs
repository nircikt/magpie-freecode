// 动态模型目录 + 额度窗口 —— 注入 fetch mock，校验缓存/单飞/兜底与百分比口径。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import {
  INFERENCE_BASE, MODELS_PATH, MODEL_DEFS, USAGE_PATH, modelsForProvider,
} from "../src/constants.mjs"
import { createCatalog, parseModelIds } from "../src/catalog.mjs"
import { createUsageReader, pctOf, windowsOf } from "../src/usage.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"

const jwk = await generateDpopJwk()
const authOf = (token = "tok-catalog") => ({ key: token, dpopJwk: jwk, uid: "u-1" })
const jsonRes = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
const versionState = () => ({ clientVersion: "0.1.0-rc.1", engineVersion: "2.5.1", lastSyncAt: 0 })
const STATIC_IDS = MODEL_DEFS.map((d) => d.id)

// ---------- 目录解析 ----------

test("parseModelIds 兼容数组/包装对象/纯字符串/去重去空白", () => {
  assert.deepEqual(parseModelIds([{ id: "a" }, "b"]), ["a", "b"])
  assert.deepEqual(parseModelIds({ models: [{ id: "a" }, { model: "b" }, { name: "c" }] }), ["a", "b", "c"])
  assert.deepEqual(parseModelIds({ data: ["a"] }), ["a"])
  assert.deepEqual(parseModelIds({ funded_models: ["a"] }), ["a"])
  assert.deepEqual(parseModelIds({ fundedModels: ["a"] }), ["a"])
  assert.deepEqual(parseModelIds(["a", "a", " a ", "", null, 42]), ["a"], "去重 + 去空白 + 丢弃非字符串")
  assert.deepEqual(parseModelIds(null), [])
  assert.deepEqual(parseModelIds({ models: "nope" }), [])
})

// ---------- 动态目录 ----------

test("目录成功：上游 id 转动态模型条目，缺的静态 id 补齐兜底", async () => {
  const calls = []
  const catalog = createCatalog({
    fetchImpl: async (url) => {
      calls.push(String(url))
      return jsonRes({ models: [{ id: "free" }, { id: "brand-new" }] })
    },
    versionState: versionState(),
  })
  const models = await catalog.read(async () => authOf())

  assert.equal(calls.length, 1)
  assert.ok(calls[0].startsWith(MODELS_PATH))
  assert.ok(calls[0].includes("launches=1"), "目录请求要带 launches=1")
  assert.deepEqual(Object.keys(models).sort(), [...STATIC_IDS, "brand-new"].sort())

  assert.equal(models.free.name, "DeepSeek 4.1 Flash 12-14", "已知 id 用本地定义（名字/上下文/推理能力）")
  assert.equal(models.free.limit.context, 1_048_576)
  assert.equal(models.free.api.url, INFERENCE_BASE)
  assert.ok(!models.free.api.url.endsWith("/messages"), "api.url 是基址，不能带 /messages")

  assert.equal(models["brand-new"].id, "brand-new")
  assert.equal(models["brand-new"].name, "brand-new")
  assert.equal(models["brand-new"].limit.context, 200_000)
  assert.equal(models["brand-new"].limit.output, 32768)
  assert.equal(models["brand-new"].toolcall, true)
  assert.equal(models["brand-new"].capabilities.toolcall, true)
  assert.equal(models["brand-new"].status, "active")
})

test("目录缓存：TTL 内重复 read 直接命中，不打上游", async () => {
  let calls = 0
  const catalog = createCatalog({
    fetchImpl: async () => { calls += 1; return jsonRes({ models: [{ id: "free" }] }) },
    versionState: versionState(),
  })
  const getAuth = async () => authOf()
  const first = await catalog.read(getAuth)
  const second = await catalog.read(getAuth)
  assert.equal(calls, 1)
  assert.equal(second, first, "命中缓存返回同一个对象（不再重建）")
})

test("目录单飞：并发三次只打一次上游", async () => {
  let calls = 0
  let release
  const gate = new Promise((r) => { release = r })
  const catalog = createCatalog({
    fetchImpl: async () => { calls += 1; await gate; return jsonRes({ models: [{ id: "free" }] }) },
    versionState: versionState(),
  })
  const getAuth = async () => authOf()
  const pending = [catalog.read(getAuth), catalog.read(getAuth), catalog.read(getAuth)]
  release()
  const results = await Promise.all(pending)
  assert.equal(calls, 1, "并发必须合并成一次请求")
  assert.equal(results[0], results[1])
  assert.equal(results[1], results[2])
})

test("目录失败：退回静态模型并进入失败缓存（30s 内不再打上游）", async () => {
  let calls = 0
  const catalog = createCatalog({
    fetchImpl: async () => { calls += 1; throw new Error("network down") },
    versionState: versionState(),
  })
  const getAuth = async () => authOf()
  const fallback = await catalog.read(getAuth)
  assert.deepEqual(Object.keys(fallback).sort(), [...STATIC_IDS].sort())
  assert.equal(fallback.free.api.npm, "@ai-sdk/anthropic")
  const again = await catalog.read(getAuth)
  assert.equal(calls, 1, "失败也要缓存，避免每个模型请求都重试")
  assert.equal(again, fallback)
})

test("目录非 2xx 亦退回静态模型", async () => {
  const catalog = createCatalog({
    fetchImpl: async () => jsonRes({ error: "nope" }, 503),
    versionState: versionState(),
  })
  const models = await catalog.read(async () => authOf())
  assert.deepEqual(Object.keys(models).sort(), [...STATIC_IDS].sort())
})

test("目录无 token：直接静态模型，零上游调用", async () => {
  let calls = 0
  const catalog = createCatalog({
    fetchImpl: async () => { calls += 1; return jsonRes({ models: [] }) },
    versionState: versionState(),
  })
  const models = await catalog.read(async () => ({ type: "api", key: "" }))
  assert.equal(calls, 0)
  assert.deepEqual(models, modelsForProvider())
})

test("目录不同账号各自独立缓存", async () => {
  const seen = []
  const catalog = createCatalog({
    fetchImpl: async (url, init) => {
      seen.push(init.headers.authorization)
      return jsonRes({ models: [{ id: "free" }] })
    },
    versionState: versionState(),
  })
  await catalog.read(async () => authOf("tok-a"))
  await catalog.read(async () => authOf("tok-b"))
  await catalog.read(async () => authOf("tok-a"))
  assert.deepEqual(seen, ["DPoP tok-a", "DPoP tok-b"], "换账号必须重新拉目录，不能串号")
})

// ---------- 额度口径 ----------

test("pctOf：比例 → 百分比整数，越界钳制，无法解析回 undefined", () => {
  assert.equal(pctOf(0.5), 50)
  assert.equal(pctOf(0), 0)
  assert.equal(pctOf(1), 100)
  assert.equal(pctOf(0.333), 33)
  assert.equal(pctOf(1.5), 100, "超过 100% 钳到 100")
  assert.equal(pctOf(-0.2), 0, "负数钳到 0")
  assert.equal(pctOf("0.5"), 50, "字符串数字也认")
  assert.equal(pctOf(undefined), undefined)
  assert.equal(pctOf("abc"), undefined)
})

test("windowsOf：usedRatio → 已用百分比，未报不填 0", () => {
  const windows = windowsOf({ usage: { today: { usedRatio: 0.5, resetsAt: "2026-01-01T00:00:00Z" } } })
  assert.equal(windows.length, 1)
  assert.equal(windows[0].name, "每日共享额度")
  assert.equal(windows[0].used, 50)
  assert.equal(windows[0].span, 86400)
  assert.equal(windows[0].resetsAt, "2026-01-01T00:00:00Z")

  assert.deepEqual(windowsOf({}), [], "上游没报额度就一个窗口都不给（不是 0%）")
  assert.deepEqual(windowsOf({ usage: {} }), [])
  assert.deepEqual(windowsOf({ usage: { today: {} } }), [], "缺 usedRatio 不得凭空填 0")
  const zero = windowsOf({ usage: { today: { usedRatio: 0 } } })
  assert.equal(zero[0].used, 0, "上游明确报 0 才写 0")
})

test("windowsOf：promotion / astraPromotion 都是 aside 附带窗口", () => {
  const windows = windowsOf({
    usage: { today: { usedRatio: 0.25 } },
    promotion: { model: "Muse Ember", usedRatio: 0.75, resetsAt: "2026-02-01T00:00:00Z" },
    astraPromotion: { resetsAt: "2026-03-01T00:00:00Z" },
  })
  assert.equal(windows.length, 3)
  const promo = windows[1]
  assert.equal(promo.name, "Muse Ember 推广额度")
  assert.equal(promo.used, 75)
  assert.equal(promo.aside, true, "推广额度是 aside，不能当主额度条")
  assert.equal(promo.resetsAt, "2026-02-01T00:00:00Z")
  const astra = windows[2]
  assert.equal(astra.name, "Astra 一次性额度")
  assert.equal(astra.display, "一次性")
  assert.equal(astra.aside, true)
  assert.equal("used" in astra, false, "一次性额度没有百分比")
})

test("windowsOf：推广额度缺 usedRatio 时只给文案不给 0", () => {
  const windows = windowsOf({ promotion: { model: "Gemini Helium" } })
  assert.equal(windows.length, 1)
  assert.equal(windows[0].display, "推广额度")
  assert.equal("used" in windows[0], false)
  assert.equal(windowsOf({ promotion: {} })[0].name, "模型推广额度")
})

// ---------- 额度读取器 ----------

test("usage.read：成功返回窗口与邮箱，并缓存", async () => {
  let calls = 0
  const reader = createUsageReader({
    fetchImpl: async (url) => {
      if (String(url).includes("account-slots")) return jsonRes({})
      calls += 1
      assert.ok(String(url).startsWith(USAGE_PATH))
      assert.ok(String(url).includes("view=today"))
      return jsonRes({ usage: { today: { usedRatio: 0.42 } }, profile: { email: "user@example.com" } })
    },
    versionState: versionState(),
  })
  const getAuth = async () => authOf("tok-usage")
  const value = await reader.read(getAuth)
  assert.equal(value.windows.length, 1)
  assert.equal(value.windows[0].used, 42)
  assert.equal(value.user, "user@example.com")
  const again = await reader.read(getAuth)
  assert.equal(calls, 1, "TTL 内命中缓存")
  assert.equal(again, value)
})

test("usage.read：401/403 视为读取受限，sign-in 保持 kept", async () => {
  for (const status of [401, 403]) {
    const reader = createUsageReader({
      fetchImpl: async () => jsonRes({ error: "nope" }, status),
      versionState: versionState(),
    })
    const value = await reader.read(async () => authOf(`tok-${status}`))
    assert.equal(value.signIn, "kept", "额度读取失败不得把账号标过期")
    assert.deepEqual(value.windows, [])
    assert.match(value.error, new RegExp(`${status}`))
  }
})

test("usage.read：网络异常 → 带 error 的 kept 结果，不抛给宿主", async () => {
  const reader = createUsageReader({
    fetchImpl: async () => { throw new Error("socket closed") },
    versionState: versionState(),
  })
  const value = await reader.read(async () => authOf("tok-err"))
  assert.equal(value.signIn, "kept")
  assert.deepEqual(value.windows, [])
  assert.match(value.error, /socket closed/)
})

test("usage.read：无 token 直接空窗口，零上游调用", async () => {
  let calls = 0
  const reader = createUsageReader({
    fetchImpl: async () => { calls += 1; return jsonRes({}) },
    versionState: versionState(),
  })
  const value = await reader.read(async () => null)
  assert.deepEqual(value, { signIn: "kept", windows: [] })
  assert.equal(calls, 0)
})

test("usage.read：并发合并成一次请求", async () => {
  let calls = 0
  let release
  const gate = new Promise((r) => { release = r })
  const reader = createUsageReader({
    fetchImpl: async (url) => {
      if (String(url).includes("account-slots")) return jsonRes({})
      calls += 1
      await gate
      return jsonRes({ usage: { today: { usedRatio: 0.1 } } })
    },
    versionState: versionState(),
  })
  const getAuth = async () => authOf("tok-single")
  const pending = [reader.read(getAuth), reader.read(getAuth)]
  release()
  const [a, b] = await Promise.all(pending)
  assert.equal(calls, 1)
  assert.equal(a, b)
})

test("windowsOf：并发槽位与近 30 天用量作为附带窗口，缺失时不伪造", () => {
  const base = { usage: { today: { usedRatio: 0.5 } } }
  assert.equal(windowsOf(base).length, 1)
  const withSlots = windowsOf(base, { slots: { limit: 4, active: 2 } })
  assert.equal(withSlots.length, 2)
  assert.equal(withSlots[1].name, "并发槽位")
  assert.equal(withSlots[1].display, "2/4")
  assert.equal(withSlots[1].aside, true)
  const withActivity = windowsOf({
    usage: { today: { usedRatio: 0.5 }, activity: { windowDays: 30, days: [{ day: "d1", active: true, tokens: 100 }, { day: "d2", active: false, tokens: 5 }] } },
  })
  assert.equal(withActivity.length, 2)
  assert.match(withActivity[1].display, /105 tokens · 1 天活跃/)
})
