// Anthropic Messages inference relay with DPoP signing, version self-heal and error mapping.

import { INFERENCE_URL, MAX_CONCURRENCY } from "./constants.mjs"
import { signedFetch, tokenOf } from "./client.mjs"
import { toMagpieError, readErrorBody, jsonError } from "./errors.mjs"
import { registerDevice, syncVersion } from "./oauth.mjs"
import { ensureDeviceAttestation } from "./attestation.mjs"
import { activeCooldown, noteCooldown, cooldownForError } from "./cooldown.mjs"
import { shapeRequestBody, observeResponseHeaders, observedResponseHeaders } from "./opencode2.mjs"
import { createConcurrencyGate } from "./limits.mjs"
import { debugLog } from "./debug.mjs"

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
  const shaped = shapeRequestBody(body, { maxOutputTokens: MAX_OUTPUT })
  if (!shaped.changed && cacheControl !== true) {
    if (body == null || typeof body === "string" || body instanceof Uint8Array) return shaped.body
    return typeof body === "object" ? JSON.stringify(body) : shaped.body
  }
  try {
    const text = typeof shaped.body === "string" ? shaped.body
      : shaped.body instanceof Uint8Array ? Buffer.from(shaped.body).toString("utf8")
      : JSON.stringify(shaped.body)
    const obj = JSON.parse(text)
    if (cacheControl === true) applyCacheControl(obj)
    return JSON.stringify(obj)
  } catch { return shaped.body ?? body }
}

function passthroughHeaders(res) {
  const h = new Headers(res.headers)
  h.delete("content-length")
  h.delete("content-encoding")
  h.delete("transfer-encoding")
  return h
}

// 旁听 SSE：遇到流内 error 事件（如 rate_limit_error）就地记冷却，字节原样透传不改写。
function createSseErrorInspector(onErrorEvent) {
  const decoder = new TextDecoder()
  let buf = ""
  let stopped = false
  const inspect = (block) => {
    let event = ""
    let data = ""
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("event:")) event = line.slice(6).trim()
      else if (line.startsWith("data:")) data += line.slice(5).trimStart()
    }
    if (!data || data === "[DONE]") return
    const looks = event === "error" ||
      /"(type|error)"\s*:\s*"(error|overloaded_error|api_error|rate_limit_error)"/.test(data)
    if (!looks) return
    let payload
    try { payload = JSON.parse(data) } catch { return }
    if (!payload || typeof payload !== "object") return
    const innerType = String(payload?.error?.type ?? "")
    if (event !== "error" && payload.type !== "error" &&
      !["overloaded_error", "api_error", "rate_limit_error"].includes(innerType)) return
    try { onErrorEvent(payload) } catch { /* observer must never break stream */ }
    stopped = true
  }
  return {
    feed(chunk) {
      if (stopped) return
      try { buf += decoder.decode(chunk, { stream: true }) } catch { return }
      let idx
      while ((idx = buf.indexOf("\n\n")) !== -1) {
        const block = buf.slice(0, idx)
        buf = buf.slice(idx + 2)
        inspect(block)
        if (stopped) return
      }
      if (buf.length > 131072) buf = buf.slice(-16384)
    },
  }
}

function withIdleWatchdog(res, controller, hooks = {}) {
  const finish = typeof hooks.release === "function" ? hooks.release : () => {}
  let released = false
  const releaseOnce = () => { if (released) return; released = true; finish() }
  if (!res.body) { releaseOnce(); return res }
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
        if (done) { clearTimeout(timer); ctrl.close(); releaseOnce(); return }
        arm()
        try { hooks.onChunk?.(value) } catch { /* observer is best-effort */ }
        ctrl.enqueue(value)
      } catch (err) {
        clearTimeout(timer)
        releaseOnce()
        ctrl.error(err)
      }
    },
    cancel(reason) {
      clearTimeout(timer)
      releaseOnce()
      reader.cancel(reason).catch(() => {})
    },
  })
  return new Response(stream, { status: res.status, statusText: res.statusText, headers: passthroughHeaders(res) })
}

export function createRelay({ fetchImpl, getAuth, versionState, options = {}, attest = ensureDeviceAttestation, send = null }) {
  const cacheControl = options.cacheControl === true
  const cooldownsOn = options.cooldown === true
  const gateLimit = Math.max(1, Math.floor(Number(options.maxConcurrency) || MAX_CONCURRENCY))
  const gate = options.concurrency === true ? createConcurrencyGate({ perAccount: gateLimit }) : null
  const sendToUpstream = send || ((payload) => signedFetch(fetchImpl, payload))

  return async function relayFetch(input, init = {}) {
    const started = Date.now()
    const note = (fields) => debugLog("inference", { ms: Date.now() - started, ...fields })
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
    let droppedHeaders = []
    const onUpstreamHeaders = (info) => { if (Array.isArray(info?.dropped)) droppedHeaders = info.dropped }
    const controller = new AbortController()
    const merged = req.signal ? AbortSignal.any([req.signal, controller.signal]) : controller.signal
    const ttfb = setTimeout(() => controller.abort(new Error("freecode ttfb timeout")), TTFB_MS)
    ttfb.unref?.()
    let model = ""
    let release = null
    const finishRelease = () => { const r = release; release = null; if (r) r() }

    try {
      const auth = await getAuth()
      if (!tokenOf(auth)) {
        note({ model: "", status: 401, code: "sign_in_required" })
        return jsonError({
          status: 401, code: "sign_in_required",
          message: "请先登录 FreeCode",
          headers: { "x-magpie-sign-in": "expired" },
        })
      }
      let body = await req.text()
      if (!body) body = undefined
      else body = normalizeBody(body, cacheControl)

      try { model = String(JSON.parse(body)?.model ?? "") } catch { /* body may not be JSON */ }
      const uid = auth?.uid ?? auth?.accountId
      if (cooldownsOn) {
        const wait = activeCooldown(uid, model)
        if (wait > 0) {
          note({ model, status: 429, code: "model_cooldown", waitMs: wait })
          return jsonError({
            status: 429, code: "model_cooldown",
            message: `FreeCode 模型 ${model || "当前模型"} 冷却中，请 ${Math.ceil(wait / 1000)} 秒后再试`,
            headers: { "x-magpie-sign-in": "kept", "retry-after": String(Math.max(1, Math.ceil(wait / 1000))) },
          })
        }
      }
      if (gate) {
        release = gate.tryAcquire(uid)
        if (!release) {
          note({ model, status: 429, code: "provider_concurrency_limit", active: gate.stats().total, limit: gate.limit })
          return jsonError({
            status: 429, code: "provider_concurrency_limit",
            message: `FreeCode 当前账号并发已满（${gate.limit} 路），请稍后再试`,
            headers: { "x-magpie-sign-in": "kept", "retry-after": "1" },
          })
        }
      }

      const inspectSse = createSseErrorInspector((payload) => {
        if (!cooldownsOn) return
        const err = payload?.error && typeof payload.error === "object" ? payload.error : payload
        const type = String(err?.type ?? payload?.type ?? "")
        const code = String(err?.code ?? (type === "rate_limit_error" ? "model_rate_limited" : type) ?? "")
        const retryRaw = err?.retryAfterSeconds ?? err?.retry_after ?? err?.retryAfterMs
        let retryMs = 0
        if (typeof retryRaw === "number") retryMs = retryRaw > 1e11 ? Math.max(0, retryRaw - Date.now()) : retryRaw * 1000
        else if (typeof retryRaw === "string") {
          const asNum = Number(retryRaw)
          retryMs = retryRaw.trim() !== "" && Number.isFinite(asNum) ? asNum * 1000 : Math.max(0, Date.parse(retryRaw) - Date.now())
        }
        const policy = cooldownForError(code, Number.isFinite(retryMs) ? retryMs : 0)
        if (policy) {
          noteCooldown(uid, policy.modelScoped ? model : "*", policy.ms)
          note({ model, code: code || "stream_error", cooldownMs: policy.ms, stream: true })
        }
      })

      let attempt = 0
      let res
      let pre = null
      let versionSynced = false
      let attested = false
      let deviceRegistered = false
      while (attempt < 3) {
        res = await sendToUpstream({
          auth, url, method: "POST", body, headers, versionState, signal: merged, onHeaders: onUpstreamHeaders,
        })
        observeResponseHeaders(res.headers)
        if (!send && (res.status === 409 || res.status === 403)) pre = await readErrorBody(res)
        const raw = pre ? [
          pre.code,
          typeof pre.error === "object" ? pre.error?.code : pre.error,
          pre.providerCode,
        ].filter(Boolean).join(" ") : ""
        if (!send && (res.status === 409 || res.status === 403) && !versionSynced &&
          /client_update_required|app_update_required|desktop_client_required/.test(raw)) {
          const fresh = await syncVersion(fetchImpl).catch(() => null)
          if (fresh) {
            versionState.clientVersion = fresh.clientVersion
            versionState.engineVersion = fresh.engineVersion
            versionState.lastSyncAt = Date.now()
            versionSynced = true
            attempt += 1
            pre = null
            continue
          }
        }
        if (!send && res.status === 403 && raw.includes("desktop_client_required") && !attested) {
          attested = true
          const ok = await attest(fetchImpl, { auth, versionState })
          if (ok) {
            attempt += 1
            pre = null
            continue
          }
        }
        if (!send && res.status === 403 && raw.includes("device_verification_required") && !deviceRegistered) {
          deviceRegistered = true
          await registerDevice(fetchImpl, { auth, versionState }).catch(() => {})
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
          if (policy) noteCooldown(uid, policy.modelScoped ? model : "*", policy.ms)
        }
        finishRelease()
        // 直连模式（未走本机 FreeCode Desktop 中继）撞 desktop_client_required 时，
        // attestation 也救不回来，多半是桌面端没启动。把提示补成可操作的诊断。
        if (mapped.code === "desktop_client_required" && !send) {
          mapped.message = `${mapped.message}（未检测到本机 FreeCode Desktop 中继，请启动 FreeCode Desktop 并登录后重试，插件会经其本地中继转发以绕过该门控）`
        }
        note({
          model, status: mapped.status, code: mapped.code, retried: attempt,
          dropped: droppedHeaders.length,
          body: String(mapped.message ?? "").slice(0, 120),
        })
        return jsonError(mapped)
      }
      const ct = String(res.headers.get("content-type") ?? "")
      if (ct.includes("text/event-stream")) {
        note({
          model, status: res.status, code: "ok", stream: true, retried: attempt,
          dropped: droppedHeaders.length, observedHeaders: observedResponseHeaders(),
        })
        return withIdleWatchdog(res, controller, {
          release: finishRelease,
          onChunk: (chunk) => inspectSse.feed(chunk),
        })
      }
      if (ct.includes("application/json")) {
        try {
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
              note({ model, status: mapped.status, code: mapped.code, retried: attempt, envelope: true })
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
          note({ model, status: res.status, code: "ok", retried: attempt, dropped: droppedHeaders.length })
          return new Response(outText, { status: res.status, headers: passthroughHeaders(res) })
        } finally {
          finishRelease()
        }
      }
      note({ model, status: res.status, code: "ok", stream: true, retried: attempt })
      return withIdleWatchdog(res, controller, { release: finishRelease })
    } catch (err) {
      clearTimeout(ttfb)
      finishRelease()
      if (req.signal?.aborted || err?.name === "AbortError" && req.signal?.aborted) {
        note({ model, status: 499, code: "client_closed" })
        return new Response(null, { status: 499, statusText: "Client Closed Request" })
      }
      if (err?.signIn === "expired") {
        note({ model, status: 401, code: "sign_in_required" })
        return jsonError({ status: 401, code: "sign_in_required", message: String(err.message), headers: { "x-magpie-sign-in": "expired" } })
      }
      note({ model, status: 502, code: "upstream_error", body: String(err?.message ?? err).slice(0, 120) })
      return jsonError({
        status: 502, code: "upstream_error",
        message: `FreeCode 上游请求失败：${String(err?.message ?? err).slice(0, 240)}`,
        headers: { "x-magpie-sign-in": "kept" },
      })
    }
  }
}

export { MAX_CONCURRENCY }
