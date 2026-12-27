// Stable machine identity and freecode desktop-compatible request headers.
// Each account uses its own salt so upstream device-level rate limits stay isolated.

import { execFileSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { createHash, createHmac } from "node:crypto"
import { homedir, platform, arch, cpus, networkInterfaces, totalmem } from "node:os"
import {
  DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION,
} from "./constants.mjs"

const b64u = (buf) => Buffer.from(buf).toString("base64url")
const sha256 = (s) => createHash("sha256").update(s).digest()
const sha256b64u = (s) => b64u(sha256(s))
const sha256hex = (s) => sha256(s).toString("hex")

export function stableJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map((v) => stableJson(v ?? null)).join(",")}]`
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(",")}}`
}

function readText(path) {
  try { return readFileSync(path, "utf8").trim() } catch { return "" }
}

function windowsMachineGuid() {
  try {
    const out = execFileSync("reg.exe", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"],
      { encoding: "utf8", timeout: 2500, windowsHide: true })
    const m = /MachineGuid\s+REG_SZ\s+([0-9a-f-]{36})/i.exec(out)
    return m ? m[1].toLowerCase() : ""
  } catch { return "" }
}

function macosMachineGuid() {
  try {
    const out = execFileSync("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"],
      { encoding: "utf8", timeout: 2500 })
    const m = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(out)
    return m ? m[1] : ""
  } catch { return "" }
}

let cachedMachineId
export function machineId() {
  if (cachedMachineId !== undefined) return cachedMachineId
  const os = platform()
  let id = ""
  if (os === "win32") id = windowsMachineGuid()
  else if (os === "darwin") id = macosMachineGuid()
  else {
    id = readText("/etc/machine-id") || readText("/var/lib/dbus/machine-id") ||
      readText("/sys/class/dmi/id/product_uuid")
  }
  cachedMachineId = id
  return id
}

export function hmacUuid(seed, salt) {
  const d = createHmac("sha256", String(salt || "freecode")).update(String(seed)).digest()
  const h = d.toString("hex")
  const raw = h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20, 32)
  // RFC 4122 version 4 + variant 10xx
  return `${raw.slice(0, 14)}4${raw.slice(15, 19)}8${raw.slice(20)}`
}

export function uidOf(auth) {
  if (auth?.uid) return String(auth.uid)
  if (auth?.accountId) return String(auth.accountId)
  const token = String(auth?.access || auth?.key || "")
  const parts = token.split(".")
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"))
      if (payload?.sub) return String(payload.sub)
    } catch { /* not a JWT */ }
  }
  if (auth?.refresh) return `r-${sha256hex(String(auth.refresh)).slice(0, 24)}`
  return token ? `a-${sha256hex(token).slice(0, 24)}` : "anonymous"
}

export function saltFor(auth) {
  return uidOf(auth).slice(0, 128)
}

function macs() {
  const out = []
  for (const list of Object.values(networkInterfaces() || {})) {
    for (const ni of list || []) {
      if (!ni.internal && ni.mac && ni.mac !== "00:00:00:00:00:00") out.push(ni.mac.toLowerCase())
    }
  }
  return out.length ? out : ["00:00:00:00:00:00"]
}

export function snapshotOf(salt, seed = machineId() || `${platform()}:${homedir()}`) {
  const os = platform()
  const host = seed
  const cpu = cpus()[0]?.model || "unknown-cpu"
  return {
    cpu: {
      model: hmacUuid(cpu, `${salt}:cpu`),
      cores: cpus().length || 4,
      arch: arch(),
      platform: os,
    },
    machineId: hmacUuid(host || `${os}:${homedir()}`, `${salt}:machine`),
    network: { macAddresses: macs().map((m) => hmacUuid(m, `${salt}:mac`)) },
    os: {
      hostname: `freecode-${sha256hex(`${salt}:host`).slice(0, 12)}`,
      release: "",
      platform: os,
    },
    runtime: { locale: "en-US", timezone: "Asia/Shanghai", nodeVersion: process.version },
    system: {
      uuid: hmacUuid(host || `${os}:${homedir()}`, `${salt}:uuid`),
      manufacturer: "Standard",
      model: "Workstation",
      memory: totalmem(),
    },
  }
}

// A per-account random seed keeps the fingerprint stable across hardware/VPN changes;
// without one we fall back to the host machine id (old records).
export function seedOf(auth) {
  if (typeof auth?.machineSeed === "string" && auth.machineSeed.length >= 16) return auth.machineSeed
  return machineId() || `${platform()}:${homedir()}`
}

export function identityOf(salt, seed) {
  const snapshot = snapshotOf(salt, seed)
  const fp = sha256b64u(`freecode:machine-fingerprint:v1\0${stableJson(snapshot)}`)
  const comps = [
    sha256b64u(stableJson(snapshot.cpu)),
    sha256b64u(stableJson(snapshot.machineId)),
    sha256b64u(stableJson(snapshot.network)),
    sha256b64u(stableJson(snapshot.os)),
    sha256b64u(stableJson(snapshot.runtime)),
    sha256b64u(stableJson(snapshot.system)),
  ]
  const strong = !!machineId() || (typeof seed === "string" && seed.length >= 16 && String(seed) !== String(machineId() || `${platform()}:${homedir()}`))
  const payload = { v: 1, f: fp, q: strong ? "strong" : "weak", c: comps }
  return { token: b64u(Buffer.from(stableJson(payload))), quality: payload.q, fingerprint: fp }
}

export function installationOf(salt) {
  return `h1_${sha256hex(`freecode:installation:v1\0${salt}`)}`
}

export function conversationKeyOf(headers = {}) {
  const raw = headers?.["x-magpie-session"] ?? headers?.["x-session-id"] ??
    headers?.["prompt_cache_key"] ?? headers?.["x-freecode-conversation"]
  return typeof raw === "string" && raw.trim() ? raw.trim().slice(0, 128) : ""
}

const conversationTimes = new Map()
export function conversationHeaders(key, now = Date.now()) {
  const id = key || `fc-${b64u(crypto.getRandomValues(new Uint8Array(12)))}`
  if (!conversationTimes.has(id)) {
    if (conversationTimes.size > 4096) conversationTimes.delete(conversationTimes.keys().next().value)
    conversationTimes.set(id, new Date(now).toISOString())
  }
  return {
    "x-freecode-conversation": id,
    "x-freecode-conversation-created-at": conversationTimes.get(id),
  }
}

export function deviceHeaders({ auth, conversation = "", versionState } = {}) {
  const salt = saltFor(auth)
  const id = identityOf(salt, seedOf(auth))
  const clientVersion = versionState?.clientVersion || DEFAULT_CLIENT_VERSION
  const engineVersion = versionState?.engineVersion || DEFAULT_ENGINE_VERSION
  return {
    "user-agent": `opencode/latest/${engineVersion}/cli`,
    "x-freecode-version": clientVersion,
    "x-freecode-platform": platform(),
    "x-freecode-architecture": arch(),
    "x-freecode-device-label": "freecode-magpie",
    "x-freecode-timezone": "Asia/Shanghai",
    "x-freecode-installation": installationOf(salt),
    "x-freecode-surface": "desktop",
    "x-freecode-desktop-funded-catalog": "1",
    "x-freecode-machine-identity": id.token,
    ...conversationHeaders(conversation),
  }
}
