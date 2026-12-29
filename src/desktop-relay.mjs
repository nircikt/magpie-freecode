// Route inference through the running FreeCode Desktop local relay.
// The relay adds the desktop surface headers, DPoP proof, hardware identity and
// device attestation state itself, so requests are indistinguishable from the
// official desktop client's own calls.

import { createHash, randomBytes } from "node:crypto"
import { readFileSync, statSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { desktopPaths, loadDesktopCredential } from "./desktop-credential.mjs"
import { uidOf } from "./identity.mjs"

const bindingCache = new Map()

// Match the persisted magpie account to the desktop relay's account. The host persists
// only standard OAuth fields, so custom markers like auth.desktop are lost; engine-owner.json
// is the desktop's own binding of the local relay to signed-in account uid.
export async function desktopRelayMatchesAuth(auth) {
  if (!auth || typeof auth !== "object") return false
  if (auth.desktop === true) return true
  const root = process.env?.FREECODE_HOME || join(homedir(), ".freecode", "native", "desktop")
  try {
    const owner = JSON.parse(readFileSync(join(root, "engine-owner.json"), "utf8"))
    const uid = uidOf(auth)
    if (owner?.subject && uid && owner.subject === uid) return true
  } catch { /* fall through to DPoP key binding */ }
  const mine = auth.dpopJwk ?? auth.dpop
  if (!mine?.x || !mine?.y) return false
  try {
    const paths = desktopPaths()
    const st = statSync(paths.session)
    const sig = `${st.mtimeMs}:${st.size}`
    let cached = bindingCache.get(paths.session)
    if (cached?.sig !== sig) {
      const cred = await loadDesktopCredential({ paths })
      cached = { sig, jwk: cred.dpopJwk }
      bindingCache.set(paths.session, cached)
    }
    return cached.jwk?.x === mine.x && cached.jwk?.y === mine.y
  } catch { return false }
}

const DROP_HEADERS = new Set([
  "authorization", "x-api-key", "dpop", "host", "connection", "content-length",
  "accept-encoding", "origin", "proxy-authorization", "transfer-encoding",
])

export function desktopRelayConfig({ env = process.env, home = homedir(), readFile = readFileSync } = {}) {
  const root = env?.FREECODE_HOME || join(home, ".freecode", "native", "desktop")
  const configPath = join(root, "config", "opencode", "opencode.json")
  let cfg
  try { cfg = JSON.parse(readFile(configPath, "utf8")) } catch { return null }
  const plugin = Array.isArray(cfg?.plugins)
    ? cfg.plugins.find((p) => p?.options?.relayOrigin && p?.options?.relayKey)
    : null
  const origin = plugin?.options?.relayOrigin ?? cfg?.providers?.freecode?.settings?.baseURL?.replace(/\/v1\/?$/, "")
  const key = plugin?.options?.relayKey ?? cfg?.providers?.freecode?.settings?.apiKey
  if (typeof origin !== "string" || typeof key !== "string" || !key) return null
  let url
  try { url = new URL(origin) } catch { return null }
  if (url.protocol !== "http:" || !["127.0.0.1", "::1", "[::1]"].includes(url.hostname)) return null
  return { origin: url.origin, key, configPath }
}

export function desktopRelayConversation(seed = "") {
  const hex = seed
    ? createHash("sha256").update(seed).digest("hex").slice(0, 24)
    : randomBytes(12).toString("hex")
  return "ses_" + hex
}

export async function desktopRelayAlive(config, fetchImpl = fetch, timeoutMs = 1500) {
  if (!config) return false
  try {
    const res = await fetchImpl(`${config.origin}/model-fallback`, {
      headers: { authorization: `Bearer ${config.key}` },
      signal: AbortSignal.timeout(timeoutMs),
    })
    return res.status === 200
  } catch { return false }
}

export function createDesktopRelaySender(config, fetchImpl = fetch) {
  const conversations = new Map()
  return async function sendToDesktopRelay({ headers = {}, body, signal }) {
    const out = {}
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase()
      if (DROP_HEADERS.has(lower) || lower.startsWith("x-freecode-")) continue
      out[k] = v
    }
    const seed = headers["x-magpie-session"] ?? headers["x-session-id"] ?? headers["prompt_cache_key"]
    const convKey = typeof seed === "string" && seed.trim() ? seed.trim().slice(0, 128) : "__default__"
    let conv = conversations.get(convKey)
    if (!conv) {
      conv = desktopRelayConversation(convKey)
      if (conversations.size > 4096) conversations.delete(conversations.keys().next().value)
      conversations.set(convKey, conv)
    }
    out["authorization"] = `Bearer ${config.key}`
    out["content-type"] = "application/json"
    out["x-freecode-conversation"] = conv
    out["user-agent"] = "opencode/latest/2.5.1/desktop"
    return fetchImpl(`${config.origin}/v1/messages`, { method: "POST", headers: out, body, signal })
  }
}
