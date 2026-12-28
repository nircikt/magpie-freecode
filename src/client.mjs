// Shared authenticated fetch: strips host placeholder auth, signs with DPoP, adds desktop headers.

import { dpopHeaders } from "./dpop.mjs"
import { deviceHeaders } from "./identity.mjs"
import { splitHeaders } from "./opencode2.mjs"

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

export async function signedFetch(fetchImpl, { auth, url, method = "GET", body, headers = {}, versionState, signal, onHeaders }) {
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
  // 归适配层所有的头（UA / SDK 指纹 / 本地 key）一律丢弃，身份头最后写入，宿主覆盖不了。
  const { passthrough, dropped } = splitHeaders(incoming)
  try { onHeaders?.({ dropped }) } catch { /* observer must never break fetch */ }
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
