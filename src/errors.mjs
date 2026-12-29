// Unified upstream error classification for freecode.sh inference / catalog / usage / oauth.

const MAX_ERR_BYTES = 64 * 1024
const MAX_ERR_MS = 3000

function readWithin(reader, ms) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("error body timeout")), ms)
  })
  return Promise.race([reader.read(), timeout]).finally(() => clearTimeout(timer))
}

export async function readErrorBody(res) {
  if (!res || !res.body) return {}
  const deadline = Date.now() + MAX_ERR_MS
  const reader = res.body.getReader()
  try {
    const chunks = []
    let total = 0
    while (Date.now() < deadline) {
      const { done, value } = await readWithin(reader, Math.max(1, deadline - Date.now()))
      if (done) break
      chunks.push(value)
      total += value.length
      if (total >= MAX_ERR_BYTES) break
    }
    const text = Buffer.concat(chunks).toString("utf8")
    try { return JSON.parse(text) } catch { return { message: text.slice(0, 512) } }
  } catch {
    return {}
  } finally {
    reader.cancel().catch(() => {})
  }
}

const AUTH = new Set([
  "authentication_required", "unauthenticated", "invalid_grant", "token_expired",
  "device_revoked", "session_not_fresh", "auth_session_unavailable",
])
const DEVICE = new Set(["device_verification_required"])
const UPGRADE = new Set(["client_update_required", "app_update_required", "desktop_client_required"])
const BUDGET = new Set([
  "model_user_daily_budget_exhausted", "model_token_budget_exhausted",
  "model_gateway_budget_exhausted", "model_spend_budget_exhausted",
  "model_promo_credit_exhausted", "model_openai_credit_exhausted",
  "model_guest_trial_exhausted", "model_guest_network_daily_budget_exhausted",
  "quota_exceeded", "monetization_turn_limit",
])
const RATE = new Set([
  "model_device_rate_limited", "model_rate_limited", "model_risk_throttled",
  "rate_limited", "too_many_requests", "model_concurrency_exhausted",
  "model_account_concurrency_limited", "model_gateway_rate_limited",
  "workspace_turn_busy",
])
const CONTENT = new Set([
  "model_gateway_content_refused", "prompt_too_long", "prompt_invalid_request",
  "model_image_too_large", "model_gateway_attachment_rejected", "model_gateway_context_rejected",
  "model_gateway_continuation_unsupported",
])
const REGION = new Set([
  "vpn_blocked", "region_blocked", "model_gateway_region_unavailable",
  "ember_region_unavailable",
])
const TRANSIENT = new Set([
  "model_gateway_unavailable", "model_gateway_timeout", "model_gateway_authentication_failed",
  "model_gateway_not_configured", "model_request_unavailable", "model_capacity_unavailable",
  "model_admission_unavailable", "funded_catalog_unavailable", "engine_cancelled",
  "internal_error", "alpha_request_failed", "unexpected_response", "workspace_account_changed",
])

function codesOf(body) {
  const raw = [
    body?.code, body?.error, body?.error?.code, body?.providerCode,
    body?.error_code, body?.message, body?.error?.message,
  ]
  return raw.filter((x) => typeof x === "string" || typeof x === "number").map((x) => String(x))
}

function retryAfterMsOf(res, body, code) {
  const header = res?.headers?.get?.("retry-after")
  if (header) {
    const sec = Number(header)
    if (Number.isFinite(sec) && sec >= 0) return Math.round(sec * 1000)
    const at = Date.parse(header)
    if (Number.isFinite(at)) return Math.max(0, at - Date.now())
  }
  const reset = body?.resetsAt ?? body?.reset_at ?? body?.retryAfterSeconds ?? body?.retry_after
  if (typeof reset === "number") {
    return Math.max(0, reset < 1e12 ? reset * 1000 : reset - Date.now())
  }
  if (typeof reset === "string" && code !== "All runs are busy") {
    const at = Date.parse(reset)
    if (Number.isFinite(at)) return Math.max(0, at - Date.now())
  }
  for (const text of codesOf(body)) {
    const m = /try again in (\d+(?:\.\d+)?)\s*(ms|milliseconds?|seconds?|secs?|s|minutes?|mins?|m)\b/i.exec(text)
    if (m) {
      const n = Number(m[1])
      const unit = m[2].toLowerCase()
      const mult = unit.startsWith("ms") || unit.startsWith("milli") ? 1
        : unit.startsWith("m") ? 60_000 : 1000
      return Math.round(n * mult)
    }
  }
  return 0
}

export function classify(status, body = {}) {
  const codes = codesOf(body)
  const text = codes.join(" ").toLowerCase()
  const has = (set) => codes.some((c) => set.has(c.toLowerCase()))

  let kind = "fatal"
  if (status === 401 || has(AUTH) || /authentication_required|invalid_grant|token_expired/.test(text)) kind = "auth"
  else if (has(DEVICE) || text.includes("device_verification_required")) kind = "device"
  else if (has(UPGRADE) || status === 409) kind = "upgrade"
  else if (has(BUDGET) || /\bdaily[_ ]budget|quota_exceeded|credit_exhausted/.test(text)) kind = "budget"
  else if (has(RATE) || status === 429 || text.includes("all runs are busy")) kind = "rate_limit"
  else if (has(REGION)) kind = "region"
  else if (has(CONTENT) || status === 400 || status === 413) kind = "content"
  else if (status >= 500 || has(TRANSIENT)) kind = "transient"

  const code = body?.code ?? body?.error?.code ?? body?.providerCode ?? body?.error ?? `http_${status}`
  const message = String(body?.message ?? body?.error?.message ?? body?.error_description ?? body?.error ?? "freecode upstream error").slice(0, 400)
  return {
    kind,
    code: String(code),
    message,
    retryAfterMs: retryAfterMsOf(null, body, String(code)),
    signIn: kind === "auth" ? "expired" : "kept",
  }
}

export function toMagpieError(status, body, res, opts = {}) {
  const info = classify(status, body)
  const retryMs = retryAfterMsOf(res, body, info.code) || info.retryAfterMs
  // Inference 401 omits X-Magpie-Sign-In so the host's staleAccess self-heal can refresh once.
  const headers = opts.inference && info.kind === "auth" ? {} : { "x-magpie-sign-in": info.signIn }
  if (retryMs > 0) headers["retry-after"] = String(Math.max(1, Math.ceil(retryMs / 1000)))
  let out = status
  if (info.kind === "auth") out = 401
  else if (["device", "upgrade", "content", "region"].includes(info.kind)) out = 403
  else if (["budget", "rate_limit"].includes(info.kind)) out = 429
  else if (info.kind === "transient") out = 502
  return { status: out, code: info.code, message: info.message, headers, kind: info.kind }
}

export function jsonError({ status, code, message, headers = {} }) {
  return new Response(JSON.stringify({ error: { message, type: "freecode_error", code } }), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}
