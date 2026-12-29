// Per-account / per-model cooldown memory (short-lived, bounded) so repeated calls
// during a known rate-limit window fail fast instead of hammering upstream.

const MAX = 512
const map = new Map()

export function cooldownKey(uid, model) {
  return `${uid || "anon"}|${model || "*"}`
}

export function activeCooldown(uid, model, now = Date.now()) {
  const specific = map.get(cooldownKey(uid, model))
  const wildcard = map.get(cooldownKey(uid, "*"))
  let until = 0
  if (specific && specific > now) until = Math.max(until, specific)
  if (wildcard && wildcard > now) until = Math.max(until, wildcard)
  return until > now ? until - now : 0
}

export function noteCooldown(uid, model, ms, now = Date.now()) {
  if (!Number.isFinite(ms) || ms <= 0) return
  const key = cooldownKey(uid, model)
  map.set(key, now + ms)
  if (map.size > MAX) {
    for (const [k, until] of map) if (until <= now) map.delete(k)
    while (map.size > MAX) map.delete(map.keys().next().value)
  }
}

export function cooldownForError(code, retryMs) {
  const c = String(code ?? "")
  if (/promo_credit_exhausted|openai_credit_exhausted|astra/.test(c)) return { ms: retryMs > 0 ? retryMs : 3_600_000, modelScoped: true }
  if (/daily_budget_exhausted/.test(c)) return { ms: retryMs > 0 ? retryMs : 3_600_000, modelScoped: false }
  if (/concurrency_exhausted|account_concurrency_limited|All runs are busy/i.test(c)) return { ms: 3_000, modelScoped: true }
  if (/rate_limited|risk_throttled|too_many_requests/.test(c)) return { ms: retryMs > 0 ? retryMs : 5_000, modelScoped: true }
  if (/^http_429$/.test(c)) return { ms: retryMs > 0 ? retryMs : 5_000, modelScoped: false }
  return null
}

export function _resetCooldowns() {
  map.clear()
}
