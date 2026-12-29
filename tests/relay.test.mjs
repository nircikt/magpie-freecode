// 推理中继：DPoP 签名、SSE 透传、错误映射、版本自愈、取消语义 —— 全部注入 fetch mock。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"

import { INFERENCE_URL, RELEASE_CHANNEL_URL, MAX_CONCURRENCY } from "../src/constants.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import { createRelay } from "../src/relay.mjs"
import { _resetCooldowns } from "../src/cooldown.mjs"

const enc = new TextEncoder()
const jwk = await generateDpopJwk()
const athOf = (token) => createHash("sha256").update(token).digest("base64url")
const decodeProof = (proof) => {
  const [h, p] = String(proof).split(".")
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString("utf8")),
    payload: JSON.parse(Buffer.from(p, "base64url").toString("utf8")),
  }
}
const jsonRes = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
const sseRes = (text = "event: message_start\ndata: {}\n\n", headers = {}) =>
  new Response(text, { status: 200, headers: { "content-type": "text/event-stream", ...headers } })
const manifestOf = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64")

const mkState = () => ({ clientVersion: "0.1.0-rc.1", engineVersion: "2.5.1", lastSyncAt: 0 })
const mkRelay = ({ fetchImpl, getAuth = async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }), versionState = mkState() }) =>
  createRelay({ fetchImpl, getAuth, versionState })

test("客户端的 UA / SDK 指纹头不覆盖桌面设备身份，协议头照常透传", async () => {
  let seen = null
  const relay = mkRelay({ fetchImpl: async (_u, init) => { seen = init.headers; return jsonRes({ ok: true }) } })
  await relay(INFERENCE_URL, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "user-agent": "Anthropic/JS 0.70.0",
      "x-stainless-runtime": "node",
      "x-api-key": "magpie-local",
      "anthropic-version": "2023-06-01",
      "x-magpie-session": "conv-9",
    },
    body: JSON.stringify({ model: "free", messages: [] }),
  })
  assert.equal(seen["user-agent"], "opencode/latest/2.5.1/cli", "客户端 UA 不能覆盖桌面 UA")
  assert.equal(seen["x-stainless-runtime"], undefined, "SDK 指纹头不外泄")
  assert.equal(seen["x-api-key"], undefined, "网关本地 key 不透传上游")
  assert.equal(seen["anthropic-version"], "2023-06-01", "协议头照常透传")
  assert.equal(seen["x-freecode-conversation"], "conv-9", "会话 id 取自宿主 session")
  assert.ok(seen["x-freecode-device-label"], "桌面身份头仍在")
})

// ---------- 请求签名 ----------

test("signedFetch 头：宿主占位 authorization 被替换为 DPoP，且带 ath 与设备头", async () => {
  const calls = []
  const relay = mkRelay({
    fetchImpl: async (url, init) => { calls.push({ url: String(url), init }); return sseRes() },
  })
  const res = await relay(`${INFERENCE_URL}?beta=1`, {
    method: "POST",
    body: JSON.stringify({ model: "free", max_tokens: 16, messages: [] }),
    headers: { authorization: "Bearer host-placeholder", "x-magpie-session": "sess-1", "x-extra": "1" },
  })
  await res.text()

  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, INFERENCE_URL, "推理端点固定，query 不得进上游 URL")
  const init = calls[0].init
  assert.equal(init.method, "POST")
  assert.equal(init.headers.authorization, "DPoP tok-1", "必须是 DPoP scheme + 账号 token")
  assert.equal(String(init.headers.authorization).includes("host-placeholder"), false, "宿主占位凭据不得透传")
  assert.equal(init.headers["x-extra"], "1", "宿主业务头要透传")
  assert.equal(init.headers["x-magpie-session"], "sess-1")
  assert.equal(init.headers["x-freecode-conversation"], "sess-1", "宿主会话 id 要映射成上游会话头")
  assert.equal(init.headers["user-agent"], "opencode/latest/2.5.1/cli")
  assert.equal(init.headers["x-freecode-surface"], "desktop")

  const { header, payload } = decodeProof(init.headers.dpop)
  assert.equal(header.typ, "dpop+jwt")
  assert.equal(header.alg, "ES256")
  assert.equal(header.jwk.x, jwk.x)
  assert.equal(payload.htm, "POST")
  assert.equal(payload.htu, INFERENCE_URL, "htu 不带 query")
  assert.equal(payload.ath, athOf("tok-1"), "ath 必须绑定当前 access token")
})

test("上游 URL 归一：/messages、/v1、任意带 query 的地址都打到固定推理端点", async () => {
  const seen = []
  const relay = mkRelay({ fetchImpl: async (url) => { seen.push(String(url)); return sseRes() } })
  for (const target of [
    "https://api.freecode.sh/api/workspace/inference/v1/messages",
    "https://api.freecode.sh/api/workspace/inference/v1/messages?beta=1",
    "https://api.freecode.sh/api/workspace/inference/v1",
    "https://api.freecode.sh/api/workspace/inference/v1/messages/",
  ]) {
    const res = await relay(target, { method: "POST", body: "{}" })
    await res.text()
  }
  assert.deepEqual(seen, [INFERENCE_URL, INFERENCE_URL, INFERENCE_URL, INFERENCE_URL])
})

// ---------- SSE 透传 ----------

test("SSE 200 透传：不缓冲上游 body，删掉 content-length/content-encoding", async () => {
  const state = { pulls: 0 }
  const total = 20
  const chunks = Array.from({ length: total }, (_, i) => `event: chunk_${i}\ndata: {"i":${i}}\n\n`)
  const source = new ReadableStream({
    pull(ctrl) {
      if (state.pulls < total) {
        state.pulls += 1
        ctrl.enqueue(enc.encode(chunks[state.pulls - 1]))
      } else {
        ctrl.close()
      }
    },
  })
  const relay = mkRelay({
    fetchImpl: async () => new Response(source, {
      status: 200,
      headers: { "content-type": "text/event-stream", "content-length": "999", "content-encoding": "gzip" },
    }),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 200)
  assert.ok(state.pulls <= 2, `relay 返回时不得把流读完（实际预读 ${state.pulls}/${total} 块）`)
  assert.equal(res.headers.get("content-length"), null, "重包必须删 content-length（长度已变）")
  assert.equal(res.headers.get("content-encoding"), null, "重包必须删 content-encoding（body 已解压）")
  assert.equal(res.headers.get("transfer-encoding"), null)
  assert.equal(res.headers.get("content-type"), "text/event-stream")
  const text = await res.text()
  assert.equal(text, chunks.join(""), "SSE 内容必须原样到达")
  assert.equal(state.pulls, total, "下游读多少上游才给多少")
})

test("SSE 多块流逐块转发", async () => {
  const chunks = ["event: a\n\n", "event: b\n\n", "data: [DONE]\n\n"]
  const source = new ReadableStream({
    start(ctrl) { for (const c of chunks) ctrl.enqueue(enc.encode(c)); ctrl.close() },
  })
  const relay = mkRelay({
    fetchImpl: async () => new Response(source, { status: 200, headers: { "content-type": "text/event-stream" } }),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(await res.text(), chunks.join(""))
})

// ---------- 错误映射 ----------

test("上游 429 保留业务码与 Retry-After，sign-in 为 kept", async () => {
  const relay = mkRelay({ fetchImpl: async () => jsonRes({ code: "model_rate_limited", message: "slow down" }, 429, { "retry-after": "5" }) })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 429)
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept")
  assert.equal(res.headers.get("retry-after"), "5")
  const body = await res.json()
  assert.equal(body.error.code, "model_rate_limited")
  assert.equal(body.error.type, "freecode_error")
  assert.equal(body.error.message, "slow down")
})

test("上游 429 纯文本提示 → 解析 29 秒并对整账号生效，避免切换模型继续撞限流", async () => {
  _resetCooldowns()
  let calls = 0
  const relay = createRelay({
    fetchImpl: async () => {
      calls += 1
      return new Response("You are sending requests faster than Free Code allows. Try again in 29 seconds.", {
        status: 429, headers: { "content-type": "text/plain" },
      })
    },
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState: mkState(),
    options: { cooldown: true },
  })
  const first = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free" }) })
  assert.equal(first.status, 429)
  assert.equal(first.headers.get("retry-after"), "29")
  assert.equal((await first.json()).error.message, "You are sending requests faster than Free Code allows. Try again in 29 seconds.")
  const second = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "gemini-neon" }) })
  assert.equal(second.status, 429)
  assert.equal(second.headers.get("retry-after"), "29")
  assert.equal(calls, 1, "账号级冷却生效，不继续打上游")
  _resetCooldowns()
})

test("上游 403 风控/地区 → 403 kept，业务码与文案原样带出", async () => {
  for (const code of ["device_verification_required", "model_gateway_region_unavailable", "vpn_blocked"]) {
    const relay = mkRelay({ fetchImpl: async () => jsonRes({ code, message: `blocked: ${code}` }, 403) })
    const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
    assert.equal(res.status, 403, `${code} 应映射 403`)
    assert.equal(res.headers.get("x-magpie-sign-in"), "kept", `${code} 不是掉登录`)
    const body = await res.json()
    assert.equal(body.error.type, "freecode_error")
    assert.equal(body.error.code, code, "403 体只允许读一次，业务码必须复用首次读取结果")
    assert.equal(body.error.message, `blocked: ${code}`)
  }
})

test("上游 401：返回 401 但不写 x-magpie-sign-in（留给宿主自愈续期一次）", async () => {
  const relay = mkRelay({ fetchImpl: async () => jsonRes({ code: "token_expired", message: "expired" }, 401) })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), null, "推理路径上直接标 expired 会跳过 refresh 自愈")
  const body = await res.json()
  assert.equal(body.error.code, "token_expired")
})

test("上游 5xx → 502 kept（瞬时故障，保留凭据）", async () => {
  const relay = mkRelay({ fetchImpl: async () => jsonRes({ code: "model_gateway_unavailable" }, 503) })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 502)
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept")
  const body = await res.json()
  assert.equal(body.error.code, "model_gateway_unavailable")
})

test("200 + JSON 错误信封不外泄成「成功空流」，按预算/限流重映射", async () => {
  const relay = mkRelay({ fetchImpl: async () => jsonRes({ type: "error", message: "daily budget exhausted" }) })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 429, "预算耗尽的 200 信封必须被重映射，不能当 200 交给宿主")
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept")
  const body = await res.json()
  assert.equal(body.error.message, "daily budget exhausted")
})

test("200 + Anthropic 错误信封：overloaded/api_error → 502，rate_limit_error → 429", async () => {
  const overloaded = await mkRelay({
    fetchImpl: async () => jsonRes({ error: { type: "overloaded_error", message: "Overloaded" } }),
  })(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(overloaded.status, 502)
  assert.equal((await overloaded.json()).error.code, "overloaded_error")
  assert.equal(overloaded.headers.get("x-magpie-sign-in"), "kept")

  const apiError = await mkRelay({
    fetchImpl: async () => jsonRes({ error: { type: "api_error", message: "internal" } }),
  })(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(apiError.status, 502)

  const rate = await mkRelay({
    fetchImpl: async () => jsonRes({ error: { type: "rate_limit_error", message: "slow" } }),
  })(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(rate.status, 429)
  assert.equal(rate.headers.get("x-magpie-sign-in"), "kept")
})

test("200 普通 JSON 透传正文并删压缩头", async () => {
  const text = JSON.stringify({ id: "msg_1", type: "message", content: [] })
  const relay = mkRelay({
    fetchImpl: async () => new Response(text, {
      status: 200,
      headers: { "content-type": "application/json", "content-encoding": "gzip", "content-length": "123" },
    }),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 200)
  assert.equal(res.headers.get("content-encoding"), null)
  assert.equal(res.headers.get("content-length"), null)
  assert.equal(await res.text(), text)
})

// ---------- 版本自愈 ----------

test("409 client_update_required：自动拉版本后重试一次，第二次带新 UA", async () => {
  const uas = []
  const urls = []
  let inference = 0
  const versionState = mkState()
  const relay = createRelay({
    fetchImpl: async (url, init = {}) => {
      urls.push(String(url))
      if (String(url) === RELEASE_CHANNEL_URL) {
        return jsonRes({ manifest: manifestOf({ version: "0.2.0-rc.9", engineVersion: "9.9.9" }) })
      }
      inference += 1
      uas.push(init.headers?.["user-agent"])
      if (inference === 1) return jsonRes({ code: "client_update_required" }, 409)
      return sseRes()
    },
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState,
  })

  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  await res.text()
  assert.equal(res.status, 200, "拿到新版本后重试应成功")
  assert.equal(inference, 2, "只重试一次")
  assert.equal(versionState.engineVersion, "9.9.9", "版本状态必须被更新")
  assert.equal(versionState.clientVersion, "0.2.0-rc.9")
  assert.ok(versionState.lastSyncAt > 0)
  assert.deepEqual(uas, ["opencode/latest/2.5.1/cli", "opencode/latest/9.9.9/cli"], "重试必须换新版本号")
  assert.equal(urls.filter((u) => u === RELEASE_CHANNEL_URL).length, 1)
})

test("409 拉不到版本 → 不重试，映射 403 kept", async () => {
  let inference = 0
  const relay = mkRelay({
    fetchImpl: async (url) => {
      if (String(url) === RELEASE_CHANNEL_URL) return jsonRes({}, 500)
      inference += 1
      return jsonRes({ code: "client_update_required" }, 409)
    },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 403)
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept")
  assert.equal(inference, 1, "自愈失败不得二次打推理端点（免双计费）")
})

test("403 desktop_client_required 同样触发一次版本自愈", async () => {
  let inference = 0
  const relay = mkRelay({
    fetchImpl: async (url) => {
      if (String(url) === RELEASE_CHANNEL_URL) {
        return jsonRes({ manifest: manifestOf({ version: "0.3.0", engineVersion: "3.0.0" }) })
      }
      inference += 1
      if (inference === 1) return jsonRes({ code: "desktop_client_required" }, 403)
      return sseRes()
    },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  await res.text()
  assert.equal(res.status, 200)
  assert.equal(inference, 2)
})

test("直连模式 desktop_client_required 且中继不可用时，提示补成可操作诊断", async () => {
  const relay = mkRelay({
    fetchImpl: async () => jsonRes({ code: "desktop_client_required", message: "Open the latest Freecode Desktop app and sign in to continue." }, 403),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 403)
  const body = await res.json()
  assert.equal(body.error.code, "desktop_client_required")
  assert.match(body.error.message, /未检测到本机 FreeCode Desktop 中继/, "直连模式应给出启动桌面端的可操作提示")
  assert.match(body.error.message, /启动 FreeCode Desktop/, "提示需告诉用户下一步做什么")
})

test("连续两次 409 只重试一次后放弃（防重试风暴）", async () => {
  let inference = 0
  const relay = mkRelay({
    fetchImpl: async (url) => {
      if (String(url) === RELEASE_CHANNEL_URL) {
        return jsonRes({ manifest: manifestOf({ version: "0.9.9", engineVersion: "9.9.9" }) })
      }
      inference += 1
      return jsonRes({ code: "client_update_required" }, 409)
    },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 403)
  assert.equal(inference, 2, "上限两次请求")
})

// ---------- 未登录 / 取消 / 网络失败 ----------

test("未登录（无 token）→ 401 sign_in_required + expired，零上游调用", async () => {
  let calls = 0
  const relay = mkRelay({
    fetchImpl: async () => { calls += 1; return sseRes() },
    getAuth: async () => ({ type: "api", key: "" }),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired")
  const body = await res.json()
  assert.equal(body.error.code, "sign_in_required")
  assert.equal(calls, 0, "未登录绝不能打上游")
})

test("有 token 但缺 DPoP 密钥 → 401 expired（签名不可降级）", async () => {
  let calls = 0
  const relay = mkRelay({
    fetchImpl: async () => { calls += 1; return sseRes() },
    getAuth: async () => ({ key: "tok-1" }),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired")
  assert.equal((await res.json()).error.code, "sign_in_required")
  assert.equal(calls, 0)
})

test("请求已取消 → 499 且零上游调用", async () => {
  let calls = 0
  const relay = mkRelay({ fetchImpl: async () => { calls += 1; return sseRes() } })
  const ctrl = new AbortController()
  ctrl.abort()
  const res = await relay(new Request(INFERENCE_URL, { method: "POST", body: "{}" }), { signal: ctrl.signal })
  assert.equal(res.status, 499)
  assert.equal(res.statusText, "Client Closed Request")
  assert.equal(calls, 0)
})

test("上游中途取消 → 499（不当作 502 上游故障）", async () => {
  const ctrl = new AbortController()
  const relay = mkRelay({
    fetchImpl: async () => {
      ctrl.abort()
      throw new DOMException("aborted", "AbortError")
    },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}", signal: ctrl.signal })
  assert.equal(res.status, 499)
})

test("POST 连接失败不自动重试（重发 = 双倍计费），归一 502", async () => {
  let calls = 0
  const relay = mkRelay({ fetchImpl: async () => { calls += 1; throw new Error("ECONNRESET") } })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 502)
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept", "网络抖动不得把账号标过期")
  const body = await res.json()
  assert.equal(body.error.code, "upstream_error")
  assert.match(body.error.message, /ECONNRESET/)
  assert.equal(calls, 1, "POST 绝不重试")
})

test("token 过期异常 → 401 sign_in_required expired", async () => {
  const relay = mkRelay({
    fetchImpl: async () => {
      const err = new Error("请先登录 FreeCode")
      err.signIn = "expired"
      throw err
    },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired")
  assert.equal((await res.json()).error.code, "sign_in_required")
})

// ---------- 请求体规范化 ----------

test("max_tokens 钳到 32768，其他字段原样保留", async () => {
  const bodies = []
  const relay = mkRelay({
    fetchImpl: async (url, init) => { bodies.push(JSON.parse(init.body)); return sseRes() },
  })
  const big = { model: "free", max_tokens: 64_000, stream: true, messages: [{ role: "user", content: "hi" }] }
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify(big) })).text()
  assert.equal(bodies[0].max_tokens, 32768, "上游硬上限 32768，超了必钳")
  assert.equal(bodies[0].model, "free")
  assert.equal(bodies[0].stream, true)
  assert.deepEqual(bodies[0].messages, big.messages)

  const small = { model: "free", max_tokens: 1024 }
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify(small) })).text()
  assert.equal(bodies[1].max_tokens, 1024, "小于上限不动")

  const absent = { model: "free" }
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify(absent) })).text()
  assert.deepEqual(bodies[2], { model: "free" })
})

test("max_tokens 恰好等于上限、非法 JSON body 都不改写", async () => {
  const bodies = []
  const relay = mkRelay({
    fetchImpl: async (url, init) => { bodies.push(init.body); return sseRes() },
  })
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ max_tokens: 32768 }) })).text()
  assert.equal(JSON.parse(bodies[0]).max_tokens, 32768)
  await (await relay(INFERENCE_URL, { method: "POST", body: "not-json" })).text()
  assert.equal(bodies[1], "not-json", "解析不了就原样发，不要吞掉请求体")
})

test("MAX_CONCURRENCY 从 relay 再导出（与常量一致）", () => {
  assert.equal(MAX_CONCURRENCY, 2)
})

// ---------- cache_control 与模型冷却 ----------

test("cacheControl 开启：system / 最后一条消息 / 最后一个工具补 ephemeral 断点", async () => {
  let seen
  const relay = createRelay({
    fetchImpl: async (_url, init) => { seen = JSON.parse(init.body); return sseRes() },
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState: mkState(),
    options: { cacheControl: true },
  })
  const body = {
    model: "free", max_tokens: 64,
    system: "sys rules",
    messages: [{ role: "user", content: "hi" }, { role: "assistant", content: [{ type: "text", text: "ok" }] }, { role: "user", content: "again" }],
    tools: [{ name: "t1", input_schema: {} }],
  }
  const res = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify(body) })
  await res.text()
  assert.deepEqual(seen.system[0].cache_control, { type: "ephemeral" })
  assert.equal(seen.system[0].text, "sys rules")
  assert.deepEqual(seen.messages[2].content[0].cache_control, { type: "ephemeral" })
  assert.deepEqual(seen.tools[0].cache_control, { type: "ephemeral" })
})

test("cacheControl 关闭时请求体原样，不多加字段", async () => {
  let seen
  const relay = createRelay({
    fetchImpl: async (_url, init) => { seen = JSON.parse(init.body); return sseRes() },
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState: mkState(),
  })
  const body = { model: "free", max_tokens: 64, system: "sys", messages: [{ role: "user", content: "hi" }] }
  await (await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify(body) })).text()
  assert.equal(seen.system, "sys")
  assert.equal(typeof seen.messages[0].content, "string")
})

test("模型冷却：429 后同账号同模型直接短路，换模型不受影响", async () => {
  _resetCooldowns()
  let calls = 0
  const relay = createRelay({
    fetchImpl: async () => {
      calls += 1
      return jsonRes({ code: "model_device_rate_limited", message: "slow down" }, 429, { "retry-after": "7" })
    },
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState: mkState(),
    options: { cooldown: true },
  })
  const send = (model) => relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model, max_tokens: 8, messages: [] }) })
  let r = await send("m1")
  assert.equal(r.status, 429)
  await r.text()
  assert.equal(calls, 1)
  r = await send("m1")
  assert.equal(r.status, 429)
  assert.equal(JSON.parse(await r.text()).error.code, "model_cooldown")
  assert.equal(calls, 1, "冷却期内不得再打上游")
  r = await send("m2")
  await r.text()
  assert.equal(calls, 2)
  _resetCooldowns()
})

test("JSON 响应 usage 别名归一（cacheRead → cache_read_input_tokens）", async () => {
  const relay = createRelay({
    fetchImpl: async () => jsonRes({ id: "m", type: "message", usage: { input_tokens: 10, output_tokens: 5, cacheRead: 99, prompt_tokens_details: { cached_tokens: 99 } } }),
    getAuth: async () => ({ key: "tok-1", dpopJwk: jwk, uid: "u-1" }),
    versionState: mkState(),
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ model: "free", max_tokens: 8, messages: [{ role: "user", content: "x" }] }) })
  const body = await res.json()
  assert.equal(body.usage.cache_read_input_tokens, 99)
})
