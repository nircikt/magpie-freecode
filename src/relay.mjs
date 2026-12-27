// Anthropic Messages inference relay with DPoP signing, version self-heal and error mapping.

import { INFERENCE_URL, MAX_CONCURRENCY } from "./constants.mjs"
import { signedFetch, tokenOf } from "./client.mjs"
import { toMagpieError, readErrorBody, jsonError } from "./errors.mjs"
import { registerDevice, syncVersion } from "./oauth.mjs"
import { activeCooldown, noteCooldown, cooldownForError } from "./cooldown.mjs"

const TTFB_MS = 60_000
const IDLE_MS = 120_000
const BODY_MS = 15_000
const MAX_OUTPUT = 32768

function targetUrlOf(input) {
  const raw = typeof input === "string" ? input : (input instanceof URL ? input.href : input?.url)
  if (!raw) return INFERENCE_URL
  const p = String(raw).split("?")[0]
  if (p.endsWith("/messages") || p.endsWith("/v1") || p === INFERENCE_URL) return INFERENCE_URL
  try {
    const u = new URL(raw)
    if (u.pathname.endsWith("/messages")) return INFERENCE_URL
  } catch { /* relative path */ }
  return INFERENCE_URL
}

function applyCacheControl(obj) {
  if (!obj || typeof obj !== "object") return
  if (typeof obj.system === "string" && obj.system) {
    obj.system = [{ type: "text", text: obj.system, cache_control: { type: "ephemeral" } }]
  } else if (Array.isArray(obj.system) && obj.system.length) {
    const block = obj.system[obj.system.length - 1]
    if (block && typeof block === "object" && !block.cache_control) block.cache_control = { type: "ephemeral" }
  }
  const msgs = obj.messages
  if (Array.isArray(msgs) && msgs.length) {
    const last = msgs[msgs.length - 1]
    if (last && typeof last.content === "string") {
      last.content = [{ type: "text", text: last.content, cache_control: { type: "ephemeral" } }]
    } else if (last && Array.isArray(last.content)) {
      for (let i = last.content.length - 1; i >= 0; i--) {
        const block = last.content[i]
        if (block && typeof block === "object" && ["text", "image", "tool_result"].includes(block.type)) {
          if (!block.cache_control) block.cache_control = { type: "ephemeral" }
          break
        }
      }
    }
  }
  const tools = obj.tools
  if (Array.isArray(tools) && tools.length) {
    const tool = tools[tools.length - 1]
    if (tool && typeof tool === "object" && !tool.cache_control) tool.cache_control = { type: "ephemeral" }
  }
}

function normalizeUsage(u) {
  if (!u || typeof u !== "object") return u
  const pick = (...keys) => { for (const k of keys) if (u[k] !== undefined && u[k] !== null) return u[k] }
  const cacheRead = pick("cache_read_input_tokens", "cacheRead", "cache_read") ??
    u?.prompt_tokens_details?.cached_tokens
  const cacheWrite = pick("cache_creation_input_tokens", "cacheWrite", "cache_write")
  const input = pick("input_tokens", "input", "prompt_tokens")
  const output = pick("output_tokens", "output", "completion_tokens")
  const out = { ...u }
  if (cacheRead !== undefined && out.cache_read_input_tokens === undefined) out.cache_read_input_tokens = cacheRead
  if (cacheWrite !== undefined && out.cache_creation_input_tokens === undefined) out.cache_creation_input_tokens = cacheWrite
  if (input !== undefined && out.input_tokens === undefined) out.input_tokens = input
  if (output !== undefined && out.output_tokens === undefined) out.output_tokens = output
  return out
}

function normalizeBody(body, cacheControl) {
  if (body == null) return body
  if (typeof body !== "string" && !(body instanceof Uint8Array) && typeof body !== "object") return body
  try {
    const text = typeof body === "string" ? body :
      body instanceof Uint8Array ? Buffer.from(body).toString("utf8") : null
    const obj = text !== null ? JSON.parse(text) : body
    let mutated = false
    if (obj && typeof obj === "object" && Number(obj.max_tokens) > MAX_OUTPUT) {
      obj.max_tokens = MAX_OUTPUT
      mutated = true
    }
    if (obj && typeof obj === "object" && cacheControl === true) {
      applyCacheControl(obj)
      mutated = true
    }
    if (!mutated) return text !== null ? body : JSON.stringify(obj)
    return JSON.stringify(obj)
  } catch { return body }
}

function passthroughHeaders(res) {
  const h = new Headers(res.headers)
  h.delete("content-length")
  h.delete("content-encoding")
  h.delete("transfer-encoding")
  return h
}

function withIdleWatchdog(res, controller) {
  if (!res.body) return res
  let timer
  const arm = () => {
    clearTimeout(timer)
    timer = setTimeout(() => controller.abort(new Error("freecode stream idle timeout")), IDLE_MS)
    timer.unref?.()
  }
  const reader = res.body.getReader()
  const stream = new ReadableStream({
    start() { arm() },
    async pull(ctrl) {
      try {
        const { done, value } = await reader.read()
        if (done) { clearTimeout(timer); ctrl.close(); return }
        arm()
        ctrl.enqueue(value)
      } catch (err) {
        clearTimeout(timer)
        ctrl.error(err)
      }
    },
    cancel(reason) {
      clearTimeout(timer)
      reader.cancel(reason).catch(() => {})
    },
  })
  return new Response(stream, { status: res.status, statusText: res.statusText, headers: passthroughHeaders(res) })
}

export function createRelay({ fetchImpl, getAuth, versionState, options = {} }) {
  const cacheControl = options.cacheControl === true
  const cooldownsOn = options.cooldown === true
  return async function relayFetch(input, init = {}) {
    const req = input instanceof Request && init && (init.body !== undefined || init.signal || init.headers)
      ? new Request(input, init)
      : (input instanceof Request ? input : new Request(input, init))
    if (req.signal?.aborted) {
      return new Response(null, { status: 499, statusText: "Client Closed Request" })
    }
    const url = targetUrlOf(req)
    const headers = {}
    for (const [k, v] of req.headers.entries()) {
      if (k.toLowerCase() !== "authorization") headers[k] = v
    }
    const controller = new AbortController()
    const merged = req.signal ? AbortSignal.any([req.signal, controller.signal]) : controller.signal
    const ttfb = setTimeout(() => controller.abort(new Error("freecode ttfb timeout")), TTFB_MS)
    ttfb.unref?.()

    try {
      const auth = await getAuth()
      if (!tokenOf(auth)) {
        return jsonError({
          status: 401, code: "sign_in_required",
          message: "请先登录 FreeCode",
          headers: { "x-magpie-sign-in": "expired" },
        })
      }
      let body = await req.text()
      if (!body) body = undefined
      else body = normalizeBody(body, cacheControl)

      let model = ""
      try { model = String(JSON.parse(body)?.model ?? "") } catch { /* body may not be JSON */ }
      if (cooldownsOn) {
        const wait = activeCooldown(auth?.uid ?? auth?.accountId, model)
        if (wait > 0) {
          return jsonError({
            status: 429, code: "model_cooldown",
            message: `FreeCode 模型 ${model || "当前模型"} 冷却中，请 ${Math.ceil(wait / 1000)} 秒后再试`,
            headers: { "x-magpie-sign-in": "kept", "retry-after": String(Math.max(1, Math.ceil(wait / 1000))) },
          })
        }
      }

      let attempt = 0
      let res
      let pre = null
      while (attempt < 2) {
        res = await signedFetch(fetchImpl, {
          auth, url, method: "POST", body, headers, versionState, signal: merged,
        })
        if (res.status === 409 || res.status === 403) pre = await readErrorBody(res)
        const raw = pre ? String(pre.code ?? pre.error ?? "") : ""
        const upgrade = (res.status === 409 && raw.includes("client_update_required")) ||
          (res.status === 403 && raw.includes("desktop_client_required"))
        if (upgrade && attempt === 0) {
          const fresh = await syncVersion(fetchImpl).catch(() => null)
          if (fresh) {
            versionState.clientVersion = fresh.clientVersion
            versionState.engineVersion = fresh.engineVersion
            versionState.lastSyncAt = Date.now()
            attempt += 1
            continue
          }
        }
        if (attempt === 0 && res.status === 403 && raw.includes("device_verification_required")) {
          try { await registerDevice(fetchImpl, { auth, versionState }) } catch { /* keep mapping below */ }
          attempt += 1
          pre = null
          continue
        }
        break
      }
      clearTimeout(ttfb)
      if (!res.ok) {
        const bodyErr = pre ?? await readErrorBody(res)
        const mapped = toMagpieError(res.status, bodyErr, res, { inference: true })
        if (cooldownsOn) {
          const retrySec = Number(mapped.headers?.["retry-after"]) || 0
          const policy = cooldownForError(mapped.code, retrySec * 1000)
          if (policy) noteCooldown(auth?.uid ?? auth?.accountId, policy.modelScoped ? model : "*", policy.ms)
        }
        return jsonError(mapped)
      }
      const ct = String(res.headers.get("content-type") ?? "")
      if (ct.includes("text/event-stream")) return withIdleWatchdog(res, controller)
      if (ct.includes("application/json")) {
        const bodyTimer = setTimeout(() => controller.abort(new Error("freecode body timeout")), BODY_MS)
        bodyTimer.unref?.()
        let text
        try { text = await res.text() } finally { clearTimeout(bodyTimer) }
        try {
          const parsed = JSON.parse(text)
          const errType = parsed?.error?.type ?? parsed?.type
          const isEnvelope = errType === "error" || parsed?.code || parsed?.success === false ||
            ["overloaded_error", "api_error", "rate_limit_error"].includes(errType)
          if (isEnvelope) {
            const mapped = errType === "overloaded_error" || errType === "api_error"
              ? { status: 502, code: errType, message: String(parsed?.error?.message ?? parsed?.message ?? errType), headers: { "x-magpie-sign-in": "kept" } }
              : toMagpieError(errType === "rate_limit_error" ? 429 : 400, parsed.error ?? parsed, res, { inference: true })
            return jsonError(mapped)
          }
        } catch { /* pass through raw body */ }
        let outText = text
        try {
          const parsed = JSON.parse(text)
          if (parsed?.usage) {
            parsed.usage = normalizeUsage(parsed.usage)
            outText = JSON.stringify(parsed)
          }
        } catch { /* pass through raw body */ }
        return new Response(outText, { status: res.status, headers: passthroughHeaders(res) })
      }
      return withIdleWatchdog(res, controller)
    } catch (err) {
      clearTimeout(ttfb)
      if (req.signal?.aborted || err?.name === "AbortError" && req.signal?.aborted) {
        return new Response(null, { status: 499, statusText: "Client Closed Request" })
      }
      if (err?.signIn === "expired") {
        return jsonError({ status: 401, code: "sign_in_required", message: String(err.message), headers: { "x-magpie-sign-in": "expired" } })
      }
      return jsonError({
        status: 502, code: "upstream_error",
        message: `FreeCode 上游请求失败：${String(err?.message ?? err).slice(0, 240)}`,
        headers: { "x-magpie-sign-in": "kept" },
      })
    }
  }
}

export { MAX_CONCURRENCY }
