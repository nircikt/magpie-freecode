// TPM 2.0 device attestation for freecode.sh desktop-funded inference.
// Mirrors the official desktop app's /v1/alpha/device-attestation/{poll,challenge,verify,result}
// exchange; the TPM worker (device-tpm.mjs) is vendored from the official MIT-licensed desktop app.

import { Worker } from "node:worker_threads"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { API_ORIGIN } from "./constants.mjs"
import { dpopHeaders } from "./dpop.mjs"
import { tokenOf } from "./client.mjs"
import { deviceHeaders, saltFor, uidOf } from "./identity.mjs"
import { debugLog } from "./debug.mjs"

const BASE = `${API_ORIGIN}/v1/alpha/device-attestation`
const WORKER = join(dirname(fileURLToPath(import.meta.url)), "device-tpm.mjs")
const PROOF_TIMEOUT_MS = 45_000
const EXCHANGE_TIMEOUT_MS = 15_000
const SUCCESS_TTL_MS = 30 * 60_000
const FAIL_TTL_MS = 60_000
const NO_CHECK_TTL_MS = 10 * 60_000
const RATE_LIMIT_TTL_MS = 30_000
const SUCCESS = new Set(["rsa", "ecc", "installation_verified"])
const REPORTABLE = new Set(["unavailable", "permission_denied", "no_device", "timeout", "failed", "invalid_proof", "changed_key", "invalid_evidence", "invalid_ak", "unsupported_ek", "untrusted_ek"])

let states = new WeakMap()

export function _resetAttestationCaches() {
  states = new WeakMap()
}

async function exchange(fetchImpl, { auth, versionState }, route, body, signal) {
  const accessToken = tokenOf(auth)
  if (!accessToken || !auth?.dpopJwk) return null
  const url = `${BASE}/${route}`
  const timer = AbortSignal.timeout(EXCHANGE_TIMEOUT_MS)
  const merged = signal ? AbortSignal.any([signal, timer]) : timer
  const headers = await dpopHeaders({
    jwk: auth.dpopJwk,
    method: "POST",
    url,
    accessToken,
    extra: {
      ...deviceHeaders({ auth, versionState }),
      "x-freecode-analytics-subject": uidOf(auth),
      accept: "application/json",
      "content-type": "application/json",
    },
  })
  const res = await fetchImpl(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body ?? {}),
    signal: merged,
  })
  const text = await res.text()
  let parsed = null
  try { parsed = JSON.parse(text) } catch { /* keep null */ }
  if (!res.ok) {
    const err = new Error(`device attestation ${route} failed: HTTP ${res.status}`)
    err.code = parsed?.error ?? `http_${res.status}`
    err.status = res.status
    throw err
  }
  return parsed ?? {}
}

function runTpmWorker(onRoute, signal) {
  return new Promise((resolve, reject) => {
    let worker
    try { worker = new Worker(WORKER) } catch (err) { reject(err); return }
    worker.unref?.()
    const cleanup = () => signal?.removeEventListener?.("abort", abort)
    const abort = () => {
      try { worker.terminate().catch(() => {}) } catch { /* already dead */ }
      cleanup()
      resolve("failed")
    }
    if (signal?.aborted) { abort(); return }
    signal?.addEventListener?.("abort", abort, { once: true })
    worker.on("message", (msg) => {
      if (typeof msg === "string") {
        cleanup()
        resolve(msg)
        return
      }
      if (msg?.route !== "challenge" && msg?.route !== "verify") {
        cleanup()
        resolve("failed")
        return
      }
      Promise.resolve()
        .then(() => onRoute(msg.route, msg.body))
        .then((reply) => worker.postMessage({ reply }))
        .catch(() => worker.postMessage({ failed: true }))
    })
    worker.once("error", (err) => { cleanup(); reject(err) })
    worker.once("exit", () => { cleanup(); resolve("failed") })
  })
}

export async function ensureDeviceAttestation(fetchImpl, { auth, versionState }, { force = false, signal } = {}) {
  if (!tokenOf(auth) || !auth?.dpopJwk) return false
  const key = `${saltFor(auth)}|${uidOf(auth)}`
  let table = states.get(fetchImpl)
  if (!table) { table = new Map(); states.set(fetchImpl, table) }
  let entry = table.get(key)
  if (!entry) { entry = { at: 0, ok: false, noCheck: false, rateLimited: false, inflight: null }; table.set(key, entry) }
  const now = Date.now()
  const ttl = entry.rateLimited ? RATE_LIMIT_TTL_MS : entry.noCheck ? NO_CHECK_TTL_MS : entry.ok ? SUCCESS_TTL_MS : FAIL_TTL_MS
  if (!force && entry.at && now - entry.at < ttl) return entry.ok
  if (entry.inflight) return entry.inflight

  const work = (async () => {
    const started = Date.now()
    let checkId = ""
    let outcome = "failed"
    try {
      const poll = await exchange(fetchImpl, { auth, versionState }, "poll", {}, signal)
      checkId = String(poll?.checkId ?? "")
      if (!checkId) {
        debugLog("attestation", { code: "no_check", ms: Date.now() - started })
        entry.at = Date.now()
        entry.ok = false
        entry.noCheck = true
        entry.rateLimited = false
        return false
      }
      const timer = new AbortController()
      const merged = signal ? AbortSignal.any([signal, timer.signal]) : timer.signal
      const deadline = setTimeout(() => timer.abort(new Error("device attestation timeout")), PROOF_TIMEOUT_MS)
      deadline.unref?.()
      try {
        const onRoute = (route, body) => exchange(
          fetchImpl,
          { auth, versionState },
          route,
          route === "challenge" ? { ...body, checkId } : body,
          merged,
        )
        outcome = await Promise.race([
          runTpmWorker(onRoute, merged),
          new Promise((_, reject) => merged.addEventListener?.("abort", () => reject(new Error("device attestation timeout")), { once: true })),
        ])
      } finally {
        clearTimeout(deadline)
      }
      if (typeof outcome !== "string" || !REPORTABLE.has(outcome) && !SUCCESS.has(outcome)) outcome = "failed"
      debugLog("attestation", { outcome, checkId: checkId.slice(0, 8), ms: Date.now() - started })
      if (!SUCCESS.has(outcome)) {
        await exchange(fetchImpl, { auth, versionState }, "result", {
          checkId,
          outcome: ["permission_denied", "no_device", "unavailable"].includes(outcome) ? "unavailable" : outcome === "timeout" ? "timeout" : "failure",
        }, signal).catch(() => {})
      }
      entry.at = Date.now()
      entry.ok = SUCCESS.has(outcome)
      entry.noCheck = false
      entry.rateLimited = false
      return entry.ok
    } catch (err) {
      debugLog("attestation", { code: err?.code ?? "error", message: String(err?.message ?? err).slice(0, 120), ms: Date.now() - started })
      if (checkId) {
        await exchange(fetchImpl, { auth, versionState }, "result", { checkId, outcome: "failure" }, signal).catch(() => {})
      }
      entry.at = Date.now()
      entry.ok = false
      entry.noCheck = false
      entry.rateLimited = err?.status === 429
      return false
    }
  })().finally(() => { entry.inflight = null })
  entry.inflight = work
  return work
}
