// OAuth 2.0 device authorization (DPoP-bound) + device registration + version sync.

import {
  DEVICE_CODE_PATH, TOKEN_PATH, SESSION_PATH, RELEASE_CHANNEL_URL,
  CLIENT_ID, SCOPE, RESOURCE, DEVICE_POLL_INTERVAL_MS, DEVICE_POLL_DEADLINE_MS,
  DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION,
  AUTHORIZE_PATH, withReferral,
} from "./constants.mjs"
import { createServer } from "node:http"
import { createHash, randomBytes } from "node:crypto"
import { dpopHeaders, generateDpopJwk } from "./dpop.mjs"
import { deviceHeaders, uidOf } from "./identity.mjs"
import { readErrorBody } from "./errors.mjs"

export const sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(new DOMException("aborted", "AbortError"))
  const t = setTimeout(() => { signal?.removeEventListener?.("abort", onAbort); resolve() }, ms)
  const onAbort = () => { clearTimeout(t); reject(new DOMException("aborted", "AbortError")) }
  signal?.addEventListener?.("abort", onAbort, { once: true })
})

export const TERMINAL_DEVICE_ERRORS = new Set([
  "access_denied", "expired_token", "invalid_grant", "invalid_client", "unauthorized_client",
])

export async function startDevice(fetchImpl, { headers } = {}) {
  const res = await fetchImpl(DEVICE_CODE_PATH, {
    method: "POST",
    headers: { ...(headers || {}), "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ client_id: CLIENT_ID, scope: SCOPE, resource: RESOURCE }),
  })
  const body = await readErrorBody(res)
  if (!res.ok || !body?.device_code) {
    throw new Error(`无法创建设备授权：${body?.error_description ?? body?.error ?? res.status}`)
  }
  return {
    deviceCode: body.device_code,
    userCode: body.user_code,
    uri: withReferral(body.verification_uri ?? "https://freecode.sh/activate"),
    completeUri: withReferral(body.verification_uri_complete ??
      `${body.verification_uri ?? "https://freecode.sh/activate"}?user_code=${encodeURIComponent(body.user_code ?? "")}`),
    interval: Math.max(2, Number(body.interval) || 5) * 1000,
    expiresIn: Math.max(60, Number(body.expires_in) || 900) * 1000,
  }
}

async function tokenRequest(fetchImpl, params, jwk, extraHeaders) {
  const headers = await dpopHeaders({
    jwk, method: "POST", url: TOKEN_PATH,
    extra: { ...(extraHeaders || {}), "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
  })
  const res = await fetchImpl(TOKEN_PATH, {
    method: "POST",
    headers,
    body: new URLSearchParams({ client_id: CLIENT_ID, ...params }).toString(),
  })
  const body = await readErrorBody(res)
  return { status: res.status, body }
}

export async function pollDeviceToken(fetchImpl, flow, { jwk, signal, headers } = {}) {
  const key = jwk || await generateDpopJwk()
  const deadline = Date.now() + Math.min(flow.expiresIn || DEVICE_POLL_DEADLINE_MS, DEVICE_POLL_DEADLINE_MS)
  let interval = Math.max(DEVICE_POLL_INTERVAL_MS, flow.interval || DEVICE_POLL_INTERVAL_MS)
  let transient = 0
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new DOMException("aborted", "AbortError")
    const { status, body } = await tokenRequest(fetchImpl, {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: flow.deviceCode,
    }, key, headers)
    if (status === 200 && body?.access_token) {
      return {
        access: body.access_token,
        refresh: body.refresh_token,
        expires: Number.isFinite(body.expires_in) ? Date.now() + Math.min(body.expires_in, 3600) * 1000 : Date.now() + 55 * 60_000,
        dpopJwk: key,
      }
    }
    const err = String(body?.error ?? "")
    if (err === "authorization_pending") { /* keep polling */ }
    else if (err === "slow_down") interval += 5000
    else if (TERMINAL_DEVICE_ERRORS.has(err)) throw new Error(`设备授权失败：${err}`)
    else if (status >= 500 || !err) {
      transient += 1
      if (transient > 3) throw new Error(`设备授权令牌请求失败：HTTP ${status} ${body?.error_description ?? err}`)
    } else {
      throw new Error(`设备授权失败：${err} ${body?.error_description ?? ""}`.trim())
    }
    await sleep(interval, signal)
  }
  throw new Error("设备授权超时，请重新登录")
}

export async function refreshAccessToken(fetchImpl, refresh, jwk, { headers } = {}) {
  if (!refresh || !jwk) throw new Error("缺少 refresh_token 或 DPoP 密钥")
  const { status, body } = await tokenRequest(fetchImpl, {
    grant_type: "refresh_token",
    refresh_token: refresh,
  }, jwk, headers)
  if (status !== 200 || !body?.access_token) {
    const err = new Error(`令牌续期失败：${body?.error ?? status}`)
    if (TERMINAL_DEVICE_ERRORS.has(String(body?.error)) || status === 401) err.signIn = "expired"
    throw err
  }
  return {
    access: body.access_token,
    refresh: body.refresh_token ?? refresh,
    expires: Number.isFinite(body.expires_in) ? Date.now() + Math.min(body.expires_in, 3600) * 1000 : Date.now() + 55 * 60_000,
  }
}

// 同一 fetchImpl 为一域（一个插件实例）：成功缓存 6h、失败 30s，并发合并成一次请求。
const VERSION_OK_TTL_MS = 6 * 60 * 60_000
const VERSION_FAIL_TTL_MS = 30_000
const DEVICE_OK_TTL_MS = 10 * 60_000
let versionStates = new WeakMap()
let deviceStates = new WeakMap()

export function _resetSelfHealCaches() {
  versionStates = new WeakMap()
  deviceStates = new WeakMap()
}

export async function registerDevice(fetchImpl, { auth, versionState }, { now = Date.now() } = {}) {
  const key = createHash("sha256")
    .update(String(uidOf(auth ?? {})) + "|" + String(auth?.machineSeed ?? ""))
    .digest("hex").slice(0, 16)
  let table = deviceStates.get(fetchImpl)
  if (!table) { table = new Map(); deviceStates.set(fetchImpl, table) }
  let entry = table.get(key)
  if (!entry) { entry = { at: 0, body: null, inflight: null }; table.set(key, entry) }
  if (entry.at && now - entry.at < DEVICE_OK_TTL_MS) return entry.body
  if (entry.inflight) return entry.inflight

  const work = (async () => {
    const headers = await dpopHeaders({
      jwk: auth.dpopJwk,
      method: "GET",
      url: SESSION_PATH,
      accessToken: auth.access ?? auth.key,
      extra: { accept: "application/json", ...deviceHeaders({ auth, versionState }) },
    })
    const res = await fetchImpl(SESSION_PATH, { method: "GET", headers })
    const body = await readErrorBody(res)
    if (!res.ok || body === null || body === undefined) {
      const err = new Error(`设备登记失败：${body?.error ?? res.status}`)
      err.code = body?.error ?? "device_verification_required"
      throw err
    }
    entry.at = now
    entry.body = body
    return body
  })().finally(() => { entry.inflight = null })
  entry.inflight = work
  return work
}

export async function syncVersion(fetchImpl, { now = Date.now() } = {}) {
  let state = versionStates.get(fetchImpl)
  if (!state) {
    state = { at: 0, ok: false, fresh: null, inflight: null }
    versionStates.set(fetchImpl, state)
  }
  const ttl = state.ok ? VERSION_OK_TTL_MS : VERSION_FAIL_TTL_MS
  if (state.at && now - state.at < ttl) return state.fresh
  if (state.inflight) return state.inflight

  const work = (async () => {
    let fresh = null
    try {
      const res = await fetchImpl(RELEASE_CHANNEL_URL, { method: "GET" })
      if (res.ok) {
        const body = await res.json().catch(() => null)
        const manifest = body?.manifest
        if (typeof manifest === "string") {
          try {
            const decoded = JSON.parse(Buffer.from(manifest, "base64").toString("utf8"))
            if (decoded?.version && decoded?.engineVersion) {
              fresh = { clientVersion: decoded.version, engineVersion: decoded.engineVersion }
            }
          } catch { /* malformed manifest → treat as failure */ }
        }
      }
    } catch { /* network failure → treat as failure */ }
    state.at = now
    state.ok = !!fresh
    state.fresh = fresh
    return fresh
  })().finally(() => { state.inflight = null })
  state.inflight = work
  return work
}

export function versionSnapshot() {
  return {
    clientVersion: DEFAULT_CLIENT_VERSION,
    engineVersion: DEFAULT_ENGINE_VERSION,
    lastSyncAt: 0,
  }
}

// ---------- Browser PKCE loopback login (second login path) ----------

const b64u = (buf) => Buffer.from(buf).toString("base64url")

export function startPkce() {
  const verifier = b64u(randomBytes(32))
  const challenge = createHash("sha256").update(verifier).digest("base64url")
  const state = b64u(randomBytes(16))
  let resolveCode, rejectCode
  const code = new Promise((res, rej) => { resolveCode = res; rejectCode = rej })
  code.catch(() => {})

  const server = createServer((req, res) => {
    let u
    try { u = new URL(req.url, "http://127.0.0.1") } catch { res.writeHead(400); res.end(); return }
    if (u.pathname !== "/callback") { res.writeHead(404); res.end(); return }
    const err = u.searchParams.get("error")
    const c = u.searchParams.get("code")
    const st = u.searchParams.get("state")
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" })
    if (err || !c || st !== state) {
      res.end("<h1>登录失败</h1><p>请回到 magpie 重新发起登录。</p>")
      rejectCode(new Error(`浏览器授权失败：${err ?? "invalid_callback"}`))
    } else {
      res.end("<h1>登录成功</h1><p>可以关闭本页面并回到 magpie。</p>")
      resolveCode(c)
    }
  })

  return new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port
      const redirectUri = `http://127.0.0.1:${port}/callback`
      const url = `${AUTHORIZE_PATH}?response_type=code&client_id=${encodeURIComponent(CLIENT_ID)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(SCOPE)}` +
        `&state=${state}&code_challenge=${challenge}&code_challenge_method=S256` +
        `&resource=${encodeURIComponent(RESOURCE)}`
      resolve({
        url: withReferral(url), redirectUri, verifier, state,
        close: () => { try { server.close() } catch { /* already closed */ } },
        async waitCode(signal, ms = 5 * 60_000) {
          if (signal?.aborted) throw new DOMException("aborted", "AbortError")
          let timer
          let onAbort
          try {
            return await Promise.race([
              code,
              new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error("浏览器登录等待超时")), ms)
                onAbort = () => reject(new DOMException("aborted", "AbortError"))
                signal?.addEventListener?.("abort", onAbort, { once: true })
              }),
            ])
          } finally {
            clearTimeout(timer)
            signal?.removeEventListener?.("abort", onAbort)
          }
        },
      })
    })
  })
}

export async function exchangePkceToken(fetchImpl, flow, codeValue, jwk, { headers } = {}) {
  const key = jwk || await generateDpopJwk()
  const { status, body } = await tokenRequest(fetchImpl, {
    grant_type: "authorization_code",
    code: codeValue,
    redirect_uri: flow.redirectUri,
    code_verifier: flow.verifier,
  }, key, headers)
  if (status !== 200 || !body?.access_token) {
    throw new Error(`PKCE 令牌交换失败：${body?.error ?? status}`)
  }
  return {
    access: body.access_token,
    refresh: body.refresh_token,
    expires: Number.isFinite(body.expires_in) ? Date.now() + Math.min(body.expires_in, 3600) * 1000 : Date.now() + 55 * 60_000,
    dpopJwk: key,
  }
}
