// 上游错误分类 / 错误体读取 / magpie 错误信封 —— 真源码。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import { classify, jsonError, readErrorBody, toMagpieError } from "../src/errors.mjs"

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })

// ---------- readErrorBody ----------

test("readErrorBody 解析 JSON 错误体", async () => {
  const body = await readErrorBody(json({ code: "model_rate_limited", message: "slow down" }, 429))
  assert.deepEqual(body, { code: "model_rate_limited", message: "slow down" })
})

test("readErrorBody 非 JSON 退化为 {message}，且截断到 512 字", async () => {
  const body = await readErrorBody(new Response("upstream exploded", { status: 502 }))
  assert.deepEqual(body, { message: "upstream exploded" })
  const longText = await readErrorBody(new Response("x".repeat(2000), { status: 500 }))
  assert.equal(longText.message.length, 512)
})

test("readErrorBody 无 body / 无响应 → 空对象", async () => {
  assert.deepEqual(await readErrorBody(new Response(null, { status: 401 })), {})
  assert.deepEqual(await readErrorBody({}), {})
  assert.deepEqual(await readErrorBody(null), {})
  assert.deepEqual(await readErrorBody(undefined), {})
})

test("readErrorBody 限量：累计超过 64KiB 立即停读，不把整段大错误体拉进内存", async () => {
  // 分块喂入（单块 > 64KiB 时无法按字节切，只能按块截）；这里用 8KiB 小块，验证「停读」而非「读完再截」
  const CHUNK = 8_000
  const state = { delivered: 0 }
  const endless = new ReadableStream({
    pull(ctrl) {
      state.delivered += 1
      ctrl.enqueue(new Uint8Array(CHUNK).fill(0x61))
    },
  })
  const body = await readErrorBody(new Response(endless, { status: 500 }))
  assert.ok(state.delivered <= 10, `读满 64KiB 就停，实际读了 ${state.delivered} 块`)
  assert.equal(typeof body.message, "string")
  assert.equal(body.message.length, 512, "非 JSON 错误体只留 512 字")
  assert.ok(!body.message.includes("}"), "尾部内容根本没读到")
})

test("readErrorBody 读流出错时静默降级为空对象（不抛、不挂死）", async () => {
  const broken = new ReadableStream({ pull(ctrl) { ctrl.error(new Error("socket hang up")) } })
  assert.deepEqual(await readErrorBody(new Response(broken, { status: 500 })), {})
})

// ---------- classify ----------

test("classify 401 / 鉴权码 → auth + signIn=expired（终局）", () => {
  for (const [status, body] of [
    [401, {}],
    [200, { code: "invalid_grant" }],
    [400, { error: "token_expired" }],
    [403, { error: { code: "authentication_required" } }],
    [200, { code: "device_revoked" }],
  ]) {
    const info = classify(status, body)
    assert.equal(info.kind, "auth", `${status} ${JSON.stringify(body)} 应判 auth`)
    assert.equal(info.signIn, "expired", "鉴权终局必须让宿主弹重新登录")
  }
})

test("classify 设备校验 / 桌面客户端 / 地区封锁 → 非 auth（kept）", () => {
  const device = classify(403, { code: "device_verification_required" })
  assert.equal(device.kind, "device")
  assert.equal(device.signIn, "kept", "设备风控不是掉登录，不能把账号标过期")

  const desktop = classify(403, { code: "desktop_client_required" })
  assert.equal(desktop.kind, "upgrade")

  const clientUpdate = classify(409, { code: "client_update_required" })
  assert.equal(clientUpdate.kind, "upgrade")

  for (const code of ["region_blocked", "vpn_blocked", "model_gateway_region_unavailable"]) {
    const info = classify(403, { code })
    assert.equal(info.kind, "region", `${code} 应判 region`)
    assert.equal(info.signIn, "kept")
  }
})

test("classify 每日预算耗尽 → budget（含裸 daily_budget_exhausted）", () => {
  for (const body of [
    { code: "daily_budget_exhausted" },
    { code: "model_user_daily_budget_exhausted" },
    { code: "model_token_budget_exhausted" },
    { message: "quota_exceeded" },
    { error: { code: "model_promo_credit_exhausted" } },
  ]) {
    const info = classify(429, body)
    assert.equal(info.kind, "budget", `${JSON.stringify(body)} 应判 budget`)
    assert.equal(info.signIn, "kept")
  }
})

test("classify 429 / 限流码 / All runs are busy → rate_limit", () => {
  assert.equal(classify(429, {}).kind, "rate_limit", "裸 429 不看 body 也是限流")
  assert.equal(classify(429, { code: "model_rate_limited" }).kind, "rate_limit")
  assert.equal(classify(403, { code: "model_device_rate_limited" }).kind, "rate_limit")
  const busy = classify(200, { message: "All runs are busy" })
  assert.equal(busy.kind, "rate_limit", "并发满文案必须当限流（可重试），不能当致命")
  assert.equal(busy.signIn, "kept")
})

test("classify 5xx / 上游瞬时码 → transient，400/413 → content", () => {
  for (const status of [500, 502, 503, 504, 599]) {
    const info = classify(status, {})
    assert.equal(info.kind, "transient", `${status} 应判 transient`)
    assert.equal(info.signIn, "kept")
  }
  assert.equal(classify(200, { code: "model_gateway_timeout" }).kind, "transient")
  assert.equal(classify(200, { code: "funded_catalog_unavailable" }).kind, "transient")
  assert.equal(classify(400, {}).kind, "content")
  assert.equal(classify(413, {}).kind, "content")
  assert.equal(classify(200, { code: "prompt_too_long" }).kind, "content")
  assert.equal(classify(200, { code: "model_image_too_large" }).kind, "content")
})

test("classify 未知组合落到 fatal 且不误标掉登录", () => {
  const info = classify(418, { code: "weird_thing" })
  assert.equal(info.kind, "fatal")
  assert.equal(info.signIn, "kept")
  assert.equal(classify(404, {}).kind, "fatal")
})

test("classify 回填 code/message 与 body 重试建议", () => {
  const info = classify(429, { code: "model_rate_limited", message: "try later", retryAfterSeconds: 12 })
  assert.equal(info.code, "model_rate_limited")
  assert.equal(info.message, "try later")
  assert.equal(info.retryAfterMs, 12_000)
  const fallback = classify(503, {})
  assert.equal(fallback.code, "http_503", "无业务码时用 http_<status>")
  assert.equal(fallback.message, "freecode upstream error")
  assert.equal(classify(500, { message: "m".repeat(1000) }).message.length, 400, "文案截断 400")
})

// ---------- toMagpieError ----------

test("toMagpieError 状态映射：auth→401 / 风控升级内容地区→403 / 预算限流→429 / 瞬时→502", () => {
  const cases = [
    [[401, { code: "invalid_grant" }], 401, "expired"],
    [[403, { code: "device_verification_required" }], 403, "kept"],
    [[403, { code: "desktop_client_required" }], 403, "kept"],
    [[409, { code: "client_update_required" }], 403, "kept"],
    [[403, { code: "region_blocked" }], 403, "kept"],
    [[400, { code: "prompt_too_long" }], 403, "kept"],
    [[429, { code: "daily_budget_exhausted" }], 429, "kept"],
    [[429, {}], 429, "kept"],
    [[503, { code: "model_gateway_unavailable" }], 502, "kept"],
    [[500, {}], 502, "kept"],
  ]
  for (const [[status, body], wantStatus, wantSignIn] of cases) {
    const mapped = toMagpieError(status, body, json(body, status))
    assert.equal(mapped.status, wantStatus, `${status} ${JSON.stringify(body)} → 应映射 ${wantStatus}`)
    assert.equal(mapped.headers["x-magpie-sign-in"], wantSignIn)
    assert.equal(mapped.code, body.code ?? `http_${status}`)
    assert.equal(typeof mapped.message, "string")
    assert.ok(mapped.kind)
  }
})

test("toMagpieError 把 Retry-After 头换算成秒并保留下限 1", () => {
  const withHeader = toMagpieError(429, { code: "model_rate_limited" }, json({}, 429, { "retry-after": "5" }))
  assert.equal(withHeader.headers["retry-after"], "5")
  const fractional = toMagpieError(429, {}, json({}, 429, { "retry-after": "0.2" }))
  assert.equal(fractional.headers["retry-after"], "1", "亚秒级也要给 1 秒，不能给 0")
  const fromDate = toMagpieError(429, {}, json({}, 429, { "retry-after": new Date(Date.now() + 9_000).toUTCString() }))
  assert.ok(Number(fromDate.headers["retry-after"]) >= 1 && Number(fromDate.headers["retry-after"]) <= 10)
})

test("toMagpieError 无重试信息时不写 retry-after", () => {
  const plain = toMagpieError(429, { code: "model_rate_limited" }, json({}, 429))
  assert.equal("retry-after" in plain.headers, false)
  const invalid = toMagpieError(429, {}, json({}, 429, { "retry-after": "not-a-date" }))
  assert.equal("retry-after" in invalid.headers, false)
  const noRes = toMagpieError(500, {})
  assert.equal("retry-after" in noRes.headers, false)
})

test("toMagpieError 优先采信响应头而不是 body 建议", () => {
  const mapped = toMagpieError(429, { retryAfterSeconds: 60 }, json({}, 429, { "retry-after": "3" }))
  assert.equal(mapped.headers["retry-after"], "3")
})

test("toMagpieError 从纯文本限流提示中解析 Try again in N seconds", () => {
  const body = { message: "You are sending requests faster than Free Code allows. Try again in 29 seconds." }
  const mapped = toMagpieError(429, body, json({}, 429))
  assert.equal(mapped.status, 429)
  assert.equal(mapped.headers["retry-after"], "29")
  const minutes = toMagpieError(429, { message: "Too many requests. Try again in 2 minutes." }, json({}, 429))
  assert.equal(minutes.headers["retry-after"], "120")
})

test("toMagpieError inference 选项：鉴权类不写 x-magpie-sign-in（留给宿主自愈续期一次）", () => {
  const auth = toMagpieError(401, { code: "invalid_grant" }, json({}, 401), { inference: true })
  assert.equal(auth.status, 401)
  assert.equal("x-magpie-sign-in" in auth.headers, false, "标了 expired 宿主就不再尝试 refresh")
  assert.equal(auth.code, "invalid_grant")
  for (const [status, body] of [
    [429, { code: "model_rate_limited" }],
    [403, { code: "device_verification_required" }],
    [503, { code: "model_gateway_unavailable" }],
  ]) {
    const mapped = toMagpieError(status, body, json({}, status), { inference: true })
    assert.equal(mapped.headers["x-magpie-sign-in"], "kept", `${status} 仍要显式 kept`)
  }
  // 非 inference 路径（catalog/usage/oauth）保持老行为：鉴权失败就是要重新登录
  assert.equal(toMagpieError(401, { code: "invalid_grant" }).headers["x-magpie-sign-in"], "expired")
})

// ---------- jsonError ----------

test("jsonError 产标准 magpie 错误信封（含自定义头）", async () => {
  const res = jsonError({ status: 401, code: "sign_in_required", message: "请先登录", headers: { "x-magpie-sign-in": "expired" } })
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("content-type"), "application/json")
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired")
  const body = await res.json()
  assert.equal(body.error.message, "请先登录")
  assert.equal(body.error.code, "sign_in_required")
  assert.equal(body.error.type, "freecode_error")
})
