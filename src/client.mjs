// Shared authenticated fetch: strips host placeholder auth, signs with DPoP, adds desktop headers.

import { dpopHeaders } from "./dpop.mjs"
import { deviceHeaders } from "./identity.mjs"

export function tokenOf(auth) {
  return auth?.key || auth?.access || ""
}

export function authRecordOf(auth) {
  return {
    access: tokenOf(auth),
    refresh: auth?.refresh ?? "",
    dpopJwk: typeof auth?.dpopJwk === "string" ? auth.dpopJwk : (auth?.dpopJwk ?? null),
    installation: auth?.installation ?? "",
    uid: auth?.uid ?? auth?.accountId ?? "",
  }
}

export async function signedFetch(fetchImpl, { auth, url, method = "GET", body, headers = {}, versionState, signal }) {
  const token = tokenOf(auth)
  if (!token || !auth?.dpopJwk) {
    const err = new Error("请先登录 FreeCode")
    err.signIn = "expired"
    throw err
  }
  const incoming = {}
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined || v === null) continue
    incoming[k.toLowerCase()] = String(v)
  }
  const convKey = incoming["x-magpie-session"] ?? incoming["x-session-id"] ??
    incoming["prompt_cache_key"] ?? incoming["x-freecode-conversation"] ?? ""
  // 客户端的 UA/SDK 头不能覆盖桌面设备身份：上游按 UA 判定客户端类型，被覆盖会 403 desktop_client_required。
  const passthrough = {}
  for (const [k, v] of Object.entries(incoming)) {
    if (/^(user-agent|x-freecode-|x-stainless-|x-api-key|authorization|host|content-length|accept-encoding)/.test(k)) continue
    passthrough[k] = v
  }
  const authHeaders = await dpopHeaders({
    jwk: auth.dpopJwk,
    method,
    url,
    accessToken: token,
    extra: {
      ...passthrough,
      ...deviceHeaders({ auth, conversation: convKey, versionState }),
    },
  })
  const init = { method: String(method).toUpperCase(), headers: authHeaders }
  if (body !== undefined) init.body = body
  if (signal) init.signal = signal
  return fetchImpl(url, init)
}
