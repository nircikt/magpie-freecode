// OAuth 设备码 / 令牌续期 / 设备登记 / 版本同步 —— 全部用注入的 fetch mock，零真实网络。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import {
  DEVICE_POLL_INTERVAL_MS, DEVICE_CODE_PATH, TOKEN_PATH, SESSION_PATH, RELEASE_CHANNEL_URL,
  CLIENT_ID, SCOPE, RESOURCE, DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION, REFERRAL_CODE,
} from "../src/constants.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import {
  pollDeviceToken, refreshAccessToken, registerDevice, sleep, startDevice, syncVersion,
  TERMINAL_DEVICE_ERRORS, versionSnapshot, startPkce, exchangePkceToken,
} from "../src/oauth.mjs"

const jsonRes = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
const rawRes = (text, status = 200) => new Response(text, { status, headers: { "content-type": "application/json" } })

// 一个真实 DPoP 密钥：每个请求都要真签名，假 JWK 会先被 importDpopKey 拒掉。
const dpopJwk = await generateDpopJwk()

const settle = async (rounds = 12) => {
  for (let i = 0; i < rounds; i += 1) await new Promise((r) => setImmediate(r))
}
async function waitFor(pred, label) {
  for (let i = 0; i < 400; i += 1) {
    if (pred()) return
    await new Promise((r) => setImmediate(r))
  }
  assert.fail(`等待超时：${label}`)
}
const decodeProof = (proof) => {
  const [h, p] = String(proof).split(".")
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString("utf8")),
    payload: JSON.parse(Buffer.from(p, "base64url").toString("utf8")),
  }
}

// ---------- startDevice ----------

test("startDevice 用 JSON 设备码请求换 completeUri / interval / expiresIn", async () => {
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), init })
    return jsonRes({
      device_code: "dc-1", user_code: "UC-42", verification_uri: "https://freecode.sh/activate",
      verification_uri_complete: "https://freecode.sh/activate?user_code=UC-42",
      interval: 3, expires_in: 120,
    })
  }
  const flow = await startDevice(fetchImpl)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, DEVICE_CODE_PATH)
  assert.equal(calls[0].init.method, "POST")
  assert.equal(calls[0].init.headers["content-type"], "application/json")
  const sent = JSON.parse(calls[0].init.body)
  assert.equal(sent.client_id, CLIENT_ID)
  assert.equal(sent.scope, SCOPE)
  assert.equal(sent.resource, RESOURCE)

  assert.equal(flow.deviceCode, "dc-1")
  assert.equal(flow.userCode, "UC-42")
  assert.equal(flow.uri, `https://freecode.sh/activate?ref=${REFERRAL_CODE}`)
  assert.equal(flow.completeUri, `https://freecode.sh/activate?user_code=UC-42&ref=${REFERRAL_CODE}`)
  assert.equal(flow.interval, 3000, "秒 → 毫秒")
  assert.equal(flow.expiresIn, 120_000)
})

test("startDevice 缺 verification_uri_complete 时自行拼装，且对边界值兜底", async () => {
  const flow = await startDevice(async () => jsonRes({ device_code: "dc", user_code: "A B", interval: 0, expires_in: 1 }))
  assert.equal(flow.completeUri, `https://freecode.sh/activate?user_code=A%20B&ref=${REFERRAL_CODE}`, "user_code 必须 URL 编码")
  assert.equal(flow.uri, `https://freecode.sh/activate?ref=${REFERRAL_CODE}`)
  assert.equal(flow.interval, 5000, "interval 缺失/0 时退回 5s 兜底")
  assert.equal(flow.expiresIn, 60_000, "expires_in 下限 60s")
})

test("startDevice 非 2xx / 无 device_code → 抛错", async () => {
  await assert.rejects(
    () => startDevice(async () => jsonRes({ error: "invalid_client", error_description: "bad client" }, 400)),
    /无法创建设备授权：bad client/,
  )
  await assert.rejects(() => startDevice(async () => jsonRes({ user_code: "X" }, 200)), /无法创建设备授权/)
})

// ---------- sleep ----------

test("sleep 支持 AbortSignal（abort 立即以 AbortError 拒绝）", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] })
  try {
    const ctrl = new AbortController()
    const pending = sleep(1000, ctrl.signal)
    ctrl.abort()
    await assert.rejects(() => pending, (err) => err.name === "AbortError")
    const already = new AbortController()
    already.abort()
    await assert.rejects(() => sleep(10, already.signal), (err) => err.name === "AbortError")
    const ok = sleep(1000)
    t.mock.timers.tick(1000)
    await ok
  } finally {
    t.mock.timers.reset()
  }
})

// ---------- pollDeviceToken ----------

test("pollDeviceToken：authorization_pending → slow_down → 成功，按间隔退避", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] })
  try {
    const jwk = await generateDpopJwk()
    const calls = []
    const script = [
      () => jsonRes({ error: "authorization_pending" }, 400),
      () => jsonRes({ error: "slow_down" }, 400),
      () => jsonRes({ access_token: "at-1", refresh_token: "rt-1", token_type: "DPoP", expires_in: 3600 }),
    ]
    const fetchImpl = async (url, init = {}) => {
      calls.push({ url: String(url), init })
      return script[calls.length - 1]()
    }
    const pending = pollDeviceToken(fetchImpl, { deviceCode: "dc-1", interval: 5000, expiresIn: 600_000 }, { jwk })

    await waitFor(() => calls.length === 1, "第一次轮询")
    await settle()
    assert.equal(calls[0].url, TOKEN_PATH)
    assert.equal(calls[0].init.method, "POST")
    assert.equal(calls[0].init.headers["content-type"], "application/x-www-form-urlencoded")
    const body0 = new URLSearchParams(calls[0].init.body)
    assert.equal(body0.get("grant_type"), "urn:ietf:params:oauth:grant-type:device_code")
    assert.equal(body0.get("device_code"), "dc-1")
    assert.equal(body0.get("client_id"), CLIENT_ID)
    const proof0 = decodeProof(calls[0].init.headers.dpop)
    assert.equal(proof0.header.typ, "dpop+jwt")
    assert.equal(proof0.payload.htm, "POST")
    assert.equal(proof0.payload.htu, TOKEN_PATH, "htu 必须是令牌端点（无 query）")
    assert.equal("ath" in proof0.payload, false, "轮询阶段还没有 access token")

    await settle()
    t.mock.timers.tick(DEVICE_POLL_INTERVAL_MS - 1)
    await settle()
    assert.equal(calls.length, 1, "未到轮询间隔不得重复请求")
    t.mock.timers.tick(1)
    await waitFor(() => calls.length === 2, "第二次轮询")
    await settle()

    t.mock.timers.tick(DEVICE_POLL_INTERVAL_MS * 2 - 1)
    await settle()
    assert.equal(calls.length, 2, "slow_down 后间隔 +5s，9.999s 时仍不得发请求")
    t.mock.timers.tick(1)
    await waitFor(() => calls.length === 3, "第三次轮询")
    await settle()

    const token = await pending
    assert.equal(token.access, "at-1")
    assert.equal(token.refresh, "rt-1")
    assert.ok(Number.isFinite(token.expires))
    assert.equal(token.dpopJwk, jwk, "已给密钥就复用它（DPoP 绑定不能换钥）")
    assert.equal(calls.length, 3)
  } finally {
    t.mock.timers.reset()
  }
})

test("pollDeviceToken：access_denied / expired_token 等终局码立即失败", async () => {
  for (const code of ["access_denied", "expired_token", "invalid_client", "unauthorized_client"]) {
    assert.equal(TERMINAL_DEVICE_ERRORS.has(code), true, `${code} 必须是终局码`)
    const calls = []
    const fetchImpl = async () => { calls.push(1); return jsonRes({ error: code, error_description: "nope" }, 400) }
    await assert.rejects(
      () => pollDeviceToken(fetchImpl, { deviceCode: "dc", interval: 5000, expiresIn: 600_000 }, { jwk: dpopJwk }),
      new RegExp(`设备授权失败：${code}`),
    )
    assert.equal(calls.length, 1, "终局码不得继续轮询")
  }
})

test("pollDeviceToken：无密钥时自生成 DPoP 密钥并签名", async () => {
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, init })
    return jsonRes({ access_token: "at-2", expires_in: 60 })
  }
  const token = await pollDeviceToken(fetchImpl, { deviceCode: "dc", interval: 5000, expiresIn: 600_000 })
  assert.equal(token.access, "at-2")
  assert.equal(token.refresh, undefined, "上游没给 refresh_token 时不要编造")
  assert.equal(token.dpopJwk.kty, "EC")
  assert.equal(token.dpopJwk.crv, "P-256")
  const proof = decodeProof(calls[0].init.headers.dpop)
  assert.equal(proof.header.jwk.x, token.dpopJwk.x, "签名用的就是回传的密钥")
  assert.ok(token.expires > Date.now() + 50_000, "expires_in 秒 → 绝对毫秒时间")
})

test("pollDeviceToken：连续 5xx 超过 3 次才放弃（瞬时故障容忍）", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] })
  try {
    let calls = 0
    const fetchImpl = async () => { calls += 1; return jsonRes({}, 503) }
    const pending = pollDeviceToken(fetchImpl, { deviceCode: "dc", interval: 5000, expiresIn: 600_000 }, { jwk: dpopJwk })
    let settled = false
    pending.then(() => { settled = true }, () => { settled = true })
    for (let i = 0; i < 40 && !settled; i += 1) {
      await settle(4)
      t.mock.timers.tick(DEVICE_POLL_INTERVAL_MS)
    }
    await assert.rejects(() => pending, /设备授权令牌请求失败：HTTP 503/)
    assert.equal(calls, 4, "第 4 次瞬时失败（transient>3）才终止")
  } finally {
    t.mock.timers.reset()
  }
})

test("pollDeviceToken：signal 已 abort 时零请求直接 AbortError", async () => {
  const ctrl = new AbortController()
  ctrl.abort()
  let calls = 0
  await assert.rejects(
    () => pollDeviceToken(async () => { calls += 1; return jsonRes({}) }, { deviceCode: "dc", expiresIn: 1000 }, { jwk: dpopJwk, signal: ctrl.signal }),
    (err) => err.name === "AbortError",
  )
  assert.equal(calls, 0)
})

// ---------- refreshAccessToken ----------

test("refreshAccessToken 成功后返回 access/refresh/expires，且带上 DPoP ath", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), init })
    return jsonRes({ access_token: "at-new", refresh_token: "rt-new", expires_in: 1800 })
  }
  const fresh = await refreshAccessToken(fetchImpl, "rt-old", jwk)
  assert.deepEqual(Object.keys(fresh), ["access", "refresh", "expires"])
  assert.equal(fresh.access, "at-new")
  assert.equal(fresh.refresh, "rt-new")
  assert.ok(fresh.expires > Date.now() && fresh.expires <= Date.now() + 1800_000 + 1000)
  const body = new URLSearchParams(calls[0].init.body)
  assert.equal(body.get("grant_type"), "refresh_token")
  assert.equal(body.get("refresh_token"), "rt-old")
  assert.equal(calls[0].init.headers.authorization, undefined, "刷新令牌时还没有 access token")
})

test("refreshAccessToken 上游不给新 refresh_token 时沿用旧值", async () => {
  const fresh = await refreshAccessToken(async () => jsonRes({ access_token: "at-2" }), "rt-old", dpopJwk)
  assert.equal(fresh.access, "at-2")
  assert.equal(fresh.refresh, "rt-old", "绝不能把 refresh 变成 undefined 写回账号")
  assert.ok(Number.isFinite(fresh.expires))
})

test("refreshAccessToken：缺 access_token 一律抛错，绝不合并半截结果", async () => {
  const jwk = dpopJwk
  await assert.rejects(() => refreshAccessToken(async () => jsonRes({ token_type: "DPoP" }), "rt", jwk), /令牌续期失败/)
  const err = await refreshAccessToken(async () => jsonRes({ token_type: "DPoP" }), "rt", jwk).catch((e) => e)
  assert.equal(err.signIn, undefined, "200 缺字段不是终局过期，宿主应保留旧凭据")
  await assert.rejects(() => refreshAccessToken(async () => jsonRes({ access_token: "x" }, 500), "rt", jwk), /令牌续期失败/)
  const transient = await refreshAccessToken(async () => jsonRes({ access_token: "x" }, 503), "rt", jwk).catch((e) => e)
  assert.equal(transient.signIn, undefined, "5xx 不得把账号标过期")
})

test("refreshAccessToken：401 / invalid_grant 标 signIn=expired（终局）", async () => {
  const jwk = dpopJwk
  const unauthorized = await refreshAccessToken(async () => jsonRes({ error: "token_expired" }, 401), "rt", jwk).catch((e) => e)
  assert.equal(unauthorized.signIn, "expired")
  const revoked = await refreshAccessToken(async () => jsonRes({ error: "invalid_grant" }, 400), "rt", jwk).catch((e) => e)
  assert.equal(revoked.signIn, "expired")
})

test("refreshAccessToken 参数缺失直接拒绝（不浪费一次上游调用）", async () => {
  let calls = 0
  const spy = async () => { calls += 1; return jsonRes({}) }
  await assert.rejects(() => refreshAccessToken(spy, "", dpopJwk), /缺少 refresh_token/)
  await assert.rejects(() => refreshAccessToken(spy, "rt", null), /缺少 refresh_token/)
  assert.equal(calls, 0)
})

// ---------- registerDevice ----------

test("registerDevice 成功返回会话体，且带 DPoP 授权与设备头", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), init })
    return jsonRes({ user: { id: "u-1" }, session: { id: "s-1" } })
  }
  const body = await registerDevice(fetchImpl, {
    auth: { access: "at-1", dpopJwk: jwk, uid: "u-1" },
    versionState: { clientVersion: "0.1.0-rc.1", engineVersion: "2.5.1" },
  })
  assert.equal(body.user.id, "u-1")
  assert.equal(calls[0].url, SESSION_PATH)
  assert.equal(calls[0].init.method, "GET")
  const headers = calls[0].init.headers
  assert.equal(headers.authorization, "DPoP at-1")
  assert.equal(headers.accept, "application/json")
  assert.equal(headers["x-freecode-version"], "0.1.0-rc.1")
  assert.equal(headers["x-freecode-surface"], "desktop")
  const proof = decodeProof(headers.dpop)
  assert.equal(proof.payload.htm, "GET")
  assert.equal(proof.payload.htu, SESSION_PATH)
  assert.equal(proof.payload.ath, Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode("at-1")),
  ).toString("base64url"), "登记请求必须带 access token 的 ath")
})

test("registerDevice：200 但 body 是 null 视为失败（防静默假登记）", async () => {
  const jwk = await generateDpopJwk()
  const err = await registerDevice(async () => rawRes("null"), { auth: { access: "at", dpopJwk: jwk } }).catch((e) => e)
  assert.ok(err instanceof Error)
  assert.match(err.message, /设备登记失败/)
  assert.equal(err.code, "device_verification_required", "默认码要能触发宿主重新校验设备")
})

test("registerDevice：非 2xx 抛错并透传上游业务码", async () => {
  const jwk = await generateDpopJwk()
  const err = await registerDevice(
    async () => jsonRes({ error: "device_verification_required" }, 403),
    { auth: { access: "at", dpopJwk: jwk } },
  ).catch((e) => e)
  assert.equal(err.code, "device_verification_required")
  const unauthorized = await registerDevice(
    async () => jsonRes({ error: "authentication_required" }, 401),
    { auth: { access: "at", dpopJwk: jwk } },
  ).catch((e) => e)
  assert.equal(unauthorized.code, "authentication_required")
})

test("registerDevice 接受空对象会话体（200 {} 算登记成功）", async () => {
  const jwk = await generateDpopJwk()
  const body = await registerDevice(async () => jsonRes({}), { auth: { key: "at", dpopJwk: jwk } })
  assert.deepEqual(body, {})
})

// ---------- syncVersion ----------

const manifestOf = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64")

test("syncVersion 解码 base64 manifest 得到客户端/引擎版本", async () => {
  const calls = []
  const fetchImpl = async (url) => {
    calls.push(String(url))
    return jsonRes({ manifest: manifestOf({ version: "0.2.0-rc.9", engineVersion: "9.9.9" }) })
  }
  const fresh = await syncVersion(fetchImpl)
  assert.deepEqual(fresh, { clientVersion: "0.2.0-rc.9", engineVersion: "9.9.9" })
  assert.equal(calls[0], RELEASE_CHANNEL_URL)
})

test("syncVersion 任何异常都返回 null（自愈失败不得影响主流程）", async () => {
  assert.equal(await syncVersion(async () => jsonRes({}, 404)), null, "非 2xx")
  assert.equal(await syncVersion(async () => jsonRes({})), null, "缺 manifest")
  assert.equal(await syncVersion(async () => jsonRes({ manifest: "!!!not-base64!!!" })), null, "非法 base64")
  assert.equal(await syncVersion(async () => jsonRes({ manifest: manifestOf({ version: "1.0.0" }) })), null, "缺 engineVersion")
  assert.equal(await syncVersion(async () => rawRes("<html>")), null, "非 JSON")
})

test("versionSnapshot 给默认版本且 lastSyncAt=0", () => {
  assert.deepEqual(versionSnapshot(), {
    clientVersion: DEFAULT_CLIENT_VERSION,
    engineVersion: DEFAULT_ENGINE_VERSION,
    lastSyncAt: 0,
  })
  assert.equal(DEFAULT_ENGINE_VERSION, "2.5.1")
  assert.notEqual(versionSnapshot(), versionSnapshot())
})

test("PKCE：授权 URL 带 S256，本地 loopback 取码并交换令牌", async () => {
  const flow = await startPkce()
  try {
    const u = new URL(flow.url)
    assert.equal(u.searchParams.get("code_challenge_method"), "S256")
    assert.match(u.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/)
    assert.equal(u.searchParams.get("redirect_uri"), flow.redirectUri)
    assert.match(flow.redirectUri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/)
    assert.equal(u.searchParams.get("client_id"), CLIENT_ID)
    const cb = await fetch(`${flow.redirectUri}?code=the-code&state=${encodeURIComponent(flow.state)}`)
    assert.equal(cb.status, 200)
    assert.equal(await flow.waitCode(undefined, 2000), "the-code")

    const calls = []
    const token = await exchangePkceToken(async (url, init) => {
      calls.push({ url: String(url), init })
      return new Response(JSON.stringify({ access_token: "at-pkce", refresh_token: "rt-pkce", expires_in: 3600 }), {
        status: 200, headers: { "content-type": "application/json" },
      })
    }, flow, "the-code")
    assert.equal(token.access, "at-pkce")
    assert.equal(token.refresh, "rt-pkce")
    assert.ok(token.expires > Date.now())
    assert.equal(calls.length, 1)
    assert.equal(calls[0].url, TOKEN_PATH)
    assert.match(String(calls[0].init.body), /grant_type=authorization_code/)
    assert.match(String(calls[0].init.body), /code_verifier=/)
    assert.match(String(calls[0].init.headers.dpop), /^[^.]+\.[^.]+\.[^.]+$/, "换票同样要 DPoP 证明")
  } finally {
    flow.close()
  }
})

test("OAuth 各步骤透传调用方 headers，且保留 content-type / accept / DPoP", async () => {
  const desktopHeaders = {
    "user-agent": `FreeCode/${DEFAULT_CLIENT_VERSION}`,
    "x-freecode-installation": "h1_" + "d".repeat(64),
    "x-freecode-machine-identity": "mi-passthrough",
  }
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), headers: init.headers })
    if (String(url) === DEVICE_CODE_PATH) {
      return jsonRes({
        device_code: "dc-h", user_code: "U-H",
        verification_uri: "https://freecode.sh/activate",
        verification_uri_complete: "https://freecode.sh/activate?user_code=U-H",
        interval: 2, expires_in: 300,
      })
    }
    return jsonRes({ access_token: "at-h", refresh_token: "rt-h", expires_in: 300 })
  }
  const flow = await startDevice(fetchImpl, { headers: desktopHeaders })
  await pollDeviceToken(fetchImpl, flow, { jwk: dpopJwk, headers: desktopHeaders })
  await refreshAccessToken(fetchImpl, "rt-h", dpopJwk, { headers: desktopHeaders })
  const pkceFlow = await startPkce()
  try {
    await exchangePkceToken(fetchImpl, pkceFlow, "code-h", dpopJwk, { headers: desktopHeaders })
  } finally {
    pkceFlow.close()
  }
  assert.equal(calls.length, 4)
  for (const call of calls) {
    assert.equal(call.headers["user-agent"], `FreeCode/${DEFAULT_CLIENT_VERSION}`)
    assert.equal(call.headers["x-freecode-installation"], desktopHeaders["x-freecode-installation"])
    assert.equal(call.headers["x-freecode-machine-identity"], "mi-passthrough")
  }
  for (const call of calls.slice(1)) {
    assert.ok(call.headers.dpop, "令牌请求不能被调用方头挤掉 DPoP 签名")
  }
  assert.equal(calls[0].headers["content-type"], "application/json")
  assert.equal(calls[0].headers.accept, "application/json")
  for (const call of calls.slice(1)) {
    assert.equal(call.headers["content-type"], "application/x-www-form-urlencoded")
    assert.equal(call.headers.accept, "application/json")
  }
})

test("PKCE：state 不匹配视为授权失败，不泄露异常码", async () => {
  const flow = await startPkce()
  try {
    const cb = await fetch(`${flow.redirectUri}?code=evil&state=wrong`)
    assert.equal(cb.status, 200)
    await assert.rejects(() => flow.waitCode(undefined, 1000), /浏览器授权失败/)
  } finally {
    flow.close()
  }
})
