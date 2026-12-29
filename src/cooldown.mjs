// Per-account / per-model cooldown memory (short-lived, bounded) so repeated calls
// during a known rate-limit window fail fast instead of hammering upstream.
//
// 冷却状态落盘到 ~/.config/magpie/plugins/freecode-cooldown.json：跨进程、跨插件
// 重启仍生效（每次 provider test / 宿主重载都是新进程，内存态会丢）。磁盘不可写时
// 优雅降级为纯内存。写入防抖，避免高频请求反复落盘。

import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync, unlinkSync } from "node:fs"
import { join } from "node:path"
import { homedir } from "node:os"

const MAX = 512
const map = new Map()
const PERSIST_PATH = join(homedir(), ".config", "magpie", "plugins", "freecode-cooldown.json")
const PERSIST_DEBOUNCE_MS = 400
const LOADED = { ok: false }
let persistTimer = null

function persistNow() {
  try {
    const dir = join(homedir(), ".config", "magpie", "plugins")
    mkdirSync(dir, { recursive: true })
    // 读-合并-写：与磁盘现有值取较大者，避免并发进程用较旧/较短的冷却覆盖更长的。
    const merged = {}
    try {
      const raw = JSON.parse(readFileSync(PERSIST_PATH, "utf8"))
      const disk = raw?.items && typeof raw.items === "object" ? raw.items : {}
      for (const [k, until] of Object.entries(disk)) {
        const t = Number(until)
        if (Number.isFinite(t)) merged[k] = t
      }
    } catch { /* 磁盘暂无或不可读，仅用内存态 */ }
    for (const [k, until] of map) {
      if (!Number.isFinite(until)) continue
      if (!(k in merged) || until > merged[k]) merged[k] = until
    }
    const tmp = `${PERSIST_PATH}.tmp`
    writeFileSync(tmp, JSON.stringify({ ts: Date.now(), items: merged }), "utf8")
    renameSync(tmp, PERSIST_PATH)
    return true
  } catch {
    return false
  }
}

function schedulePersist() {
  if (persistTimer) return
  persistTimer = setTimeout(() => {
    persistTimer = null
    persistNow()
  }, PERSIST_DEBOUNCE_MS)
  persistTimer.unref?.()
}

function loadFromDisk(now = Date.now()) {
  if (LOADED.ok) return
  LOADED.ok = true
  try {
    if (!existsSync(PERSIST_PATH)) return
    const raw = JSON.parse(readFileSync(PERSIST_PATH, "utf8"))
    const items = raw?.items && typeof raw.items === "object" ? raw.items : {}
    let touched = false
    for (const [k, until] of Object.entries(items)) {
      const t = Number(until)
      if (Number.isFinite(t) && t > now) {
        map.set(k, t)
        touched = true
      }
    }
    if (touched && map.size > MAX) {
      for (const [k, until] of map) if (until <= now) map.delete(k)
    }
  } catch { /* 磁盘不可读：仅用内存态 */ }
}

export function cooldownKey(uid, model) {
  return `${uid || "anon"}|${model || "*"}`
}

export function activeCooldown(uid, model, now = Date.now()) {
  loadFromDisk(now)
  const specific = map.get(cooldownKey(uid, model))
  const wildcard = map.get(cooldownKey(uid, "*"))
  let until = 0
  if (specific && specific > now) until = Math.max(until, specific)
  if (wildcard && wildcard > now) until = Math.max(until, wildcard)
  return until > now ? until - now : 0
}

export function noteCooldown(uid, model, ms, now = Date.now()) {
  if (!Number.isFinite(ms) || ms <= 0) return
  loadFromDisk(now)
  const key = cooldownKey(uid, model)
  map.set(key, now + ms)
  if (map.size > MAX) {
    for (const [k, until] of map) if (until <= now) map.delete(k)
    while (map.size > MAX) map.delete(map.keys().next().value)
  }
  schedulePersist()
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
  if (persistTimer) {
    clearTimeout(persistTimer)
    persistTimer = null
  }
  map.clear()
  LOADED.ok = false
  // 清掉落盘文件，保证测试隔离（否则下个进程会读到上一轮的冷却）。
  try {
    unlinkSync(PERSIST_PATH)
  } catch { /* 文件不存在或不可删，忽略 */ }
}

// 测试用：直接写/读落盘文件，绕过防抖。
export function _persistNowForTest() {
  persistNow()
  return PERSIST_PATH
}
