// Usage windows from freecode /api/workspace/usage (percentage consumed, never 0 when unknown).

import { createHash } from "node:crypto"
import {
  USAGE_PATH, SLOTS_PATH, USAGE_TTL_MS, USAGE_FAIL_TTL_MS, USAGE_TIMEOUT_MS,
} from "./constants.mjs"
import { signedFetch, tokenOf } from "./client.mjs"

const keyOf = (token) => createHash("sha256").update(String(token)).digest("hex").slice(0, 16)

export function pctOf(ratio) {
  if (ratio === null || ratio === undefined || ratio === "") return undefined
  const n = Number(ratio)
  if (!Number.isFinite(n)) return undefined
  return Math.max(0, Math.min(100, Math.round(n * 100)))
}

// 每日共享额度接近上限时给一句人话预警，让用户先看到再撞 429。
export function quotaWarning(windows) {
  const day = (windows || []).find((w) => w?.name === "每日共享额度" && Number.isFinite(w.used))
  if (!day || day.used < 90) return ""
  return `每日共享额度已用 ${day.used}%，接近上限${day.resetsAt ? `（${day.resetsAt} 重置）` : ""}`
}

export function windowsOf(body, extra = {}) {
  const u = body?.usage ?? body
  const today = u?.today ?? {}
  const windows = []
  const used = pctOf(today.usedRatio)
  if (used !== undefined) {
    windows.push({
      name: "每日共享额度",
      used,
      ...(today.resetsAt ? { resetsAt: today.resetsAt } : {}),
      span: 86400,
    })
  }
  const promo = body?.promotion ?? u?.promotion
  if (promo) {
    const promoUsed = pctOf(promo.usedRatio)
    const freeUntil = promo.freeForNewChatsUntil ?? promo.freeForNewChats ??
      body?.emberFreeForNewChatsUntil ?? u?.emberFreeForNewChatsUntil
    windows.push({
      name: promo.model ? `${promo.model} 推广额度` : "模型推广额度",
      ...(freeUntil && promoUsed === undefined
        ? { display: "限时不限" }
        : (promoUsed !== undefined ? { used: promoUsed } : { display: "推广额度" })),
      ...(promo.resetsAt ? { resetsAt: promo.resetsAt } : {}),
      ...(freeUntil ? { resetsAt: freeUntil } : {}),
      aside: true,
    })
  }
  const emberUntil = body?.emberFreeForNewChatsUntil ?? u?.emberFreeForNewChatsUntil
  if (emberUntil && !promo) {
    windows.push({
      name: "Muse Ember 限时不限",
      display: "新会话不限",
      resetsAt: emberUntil,
      aside: true,
    })
  }
  const astra = body?.astraPromotion ?? u?.astraPromotion
  if (astra) {
    windows.push({
      name: "Astra 一次性额度",
      display: "一次性",
      ...(astra.resetsAt ? { resetsAt: astra.resetsAt } : {}),
      aside: true,
    })
  }
  const slots = extra.slots
  if (slots && Number.isFinite(Number(slots.limit))) {
    windows.push({
      name: "并发槽位",
      display: `${Number(slots.active) || 0}/${Number(slots.limit)}${slots.online !== undefined ? ` · 在线 ${slots.online}` : ""}`,
      aside: true,
    })
  }
  const days = Array.isArray(u?.activity?.days) ? u.activity.days : []
  if (days.length) {
    const tokens = days.reduce((sum, d) => sum + (Number(d?.tokens) || 0), 0)
    const activeDays = days.filter((d) => d?.active).length
    const messages = days.reduce((sum, d) => sum + (Number(d?.messages) || 0), 0)
    windows.push({
      name: `近 ${Number(u.activity.windowDays) || days.length} 天用量`,
      display: `${tokens} tokens · ${activeDays} 天活跃${messages ? ` · ${messages} 条消息` : ""}`,
      aside: true,
    })
  }
  return windows
}

export function createUsageReader({ fetchImpl, versionState }) {
  const cache = new Map()
  const inflight = new Map()

  return {
    async read(getAuth, opts = {}) {
      const auth = await getAuth()
      const token = tokenOf(auth)
      if (!token) return { signIn: "kept", windows: [] }
      const key = keyOf(token)
      const now = Date.now()
      const hit = cache.get(key)
      if (hit && now - hit.at < (hit.ok ? USAGE_TTL_MS : USAGE_FAIL_TTL_MS)) return hit.value
      if (inflight.has(key)) return inflight.get(key)

      const work = (async () => {
        const ctrl = new AbortController()
        const merged = opts?.signal ? AbortSignal.any([opts.signal, ctrl.signal]) : ctrl.signal
        const timer = setTimeout(() => ctrl.abort(new Error("usage timeout")), USAGE_TIMEOUT_MS)
        timer.unref?.()
        let value
        try {
          const res = await signedFetch(fetchImpl, {
            auth, url: `${USAGE_PATH}?view=today`, method: "GET", versionState, signal: merged,
          })
          if (res.status === 401 || res.status === 403) {
            value = { signIn: "kept", windows: [], error: `FreeCode 额度读取受限 (${res.status})` }
            cache.set(key, { at: Date.now(), ok: false, value })
            return value
          }
          if (!res.ok) throw new Error(`usage http ${res.status}`)
          const body = await res.json()
          let slots
          try {
            const slotRes = await signedFetch(fetchImpl, {
              auth, url: SLOTS_PATH, method: "GET", versionState, signal: merged,
            })
            if (slotRes.ok) slots = await slotRes.json()
          } catch { /* slots are optional */ }
          const windows = windowsOf(body, { slots })
          const warning = quotaWarning(windows)
          value = {
            windows,
            ...(warning ? { warning } : {}),
            ...(body?.profile?.email ? { user: body.profile.email } : {}),
          }
          cache.set(key, { at: Date.now(), ok: true, value })
          return value
        } catch (err) {
          value = { signIn: "kept", windows: [], error: String(err?.message ?? err) }
          cache.set(key, { at: Date.now(), ok: false, value })
          return value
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
