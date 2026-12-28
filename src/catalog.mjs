// Dynamic funded-models catalog with per-account cache, inflight dedupe and static fallback.

import { createHash } from "node:crypto"
import {
  MODELS_PATH, MODEL_DEFS, CATALOG_TTL_MS, CATALOG_FAIL_TTL_MS,
  modelsForProvider, modelEntry,
} from "./constants.mjs"
import { signedFetch, tokenOf } from "./client.mjs"
import { debugLog } from "./debug.mjs"

const keyOf = (token) => createHash("sha256").update(String(token)).digest("hex").slice(0, 16)

// 静态兜底模型未必在当前账号/地区真的可用，标 unverified 让宿主与用户都能分辨。
export function markUnverified(models) {
  return Object.fromEntries(Object.entries(models).map(([id, m]) => [id, { ...m, unverified: true }]))
}

export function parseModelIds(body) {
  const raw = Array.isArray(body) ? body :
    body?.models ?? body?.data ?? body?.funded_models ?? body?.fundedModels ?? []
  if (!Array.isArray(raw)) return []
  const ids = []
  for (const item of raw) {
    const id = typeof item === "string" ? item : item?.id ?? item?.model ?? item?.name
    if (typeof id === "string" && id.trim() && !ids.includes(id.trim())) ids.push(id.trim())
  }
  return ids
}

export function createCatalog({ fetchImpl, versionState }) {
  const cache = new Map()
  const inflight = new Map()

  return {
    async read(getAuth, ctx = {}) {
      const auth = await getAuth()
      const token = tokenOf(auth)
      if (!token) return modelsForProvider()
      const key = keyOf(token)
      const now = Date.now()
      const hit = cache.get(key)
      if (!ctx?.refresh && hit && now - hit.at < (hit.ok ? CATALOG_TTL_MS : CATALOG_FAIL_TTL_MS)) return hit.models
      if (inflight.has(key)) return inflight.get(key)

      const work = (async () => {
        const ctrl = new AbortController()
        const merged = ctx?.signal ? AbortSignal.any([ctx.signal, ctrl.signal]) : ctrl.signal
        const timer = setTimeout(() => ctrl.abort(new Error("catalog timeout")), 10_000)
        timer.unref?.()
        try {
          const res = await signedFetch(fetchImpl, {
            auth, url: `${MODELS_PATH}?launches=1`, method: "GET", versionState, signal: merged,
          })
          if (!res.ok) throw new Error(`catalog http ${res.status}`)
          const body = await res.json()
          const ids = parseModelIds(body)
          const notice = typeof body?.availabilityNotice === "string"
            ? body.availabilityNotice
            : body?.availabilityNotice?.code ?? ""
          const entries = ids.map((id) => {
            const def = MODEL_DEFS.find((d) => d.id === id)
            return def ? modelEntry(def, true) : modelEntry({
              id, name: id, context: 200_000, output: 32768, reasoning: true, attachment: false,
            }, true)
          })
          const models = Object.fromEntries(entries.map((m) => [m.id, m]))
          // A non-empty live list is authoritative: region-gated models must not be re-added.
          const result = Object.keys(models).length ? models : markUnverified(modelsForProvider())
          cache.set(key, { at: Date.now(), ok: true, models: result, notice })
          return result
        } catch (err) {
          const fallback = markUnverified(modelsForProvider())
          debugLog("catalog.fallback", { reason: String(err?.message ?? err).slice(0, 120) })
          cache.set(key, { at: Date.now(), ok: false, models: fallback })
          return fallback
        } finally {
          clearTimeout(timer)
          inflight.delete(key)
        }
      })()
      inflight.set(key, work)
      return work
    },
  }
}
