// Stable machine identity and freecode desktop-compatible request headers.
//
// Wire shape mirrors the desktop runtime:
//   x-freecode-machine-identity: base64url(JSON({ v, f, q, c }))
//   f = sha256b64url("freecode:machine-fingerprint:v1" + SEP + stableJson(snapshot))
//   c = { os_machine, hardware_uuid, hardware_serial, hostname, system_shape, mac[] }
//       each = sha256b64url("freecode:component:v1" + SEP + namespace + SEP + value)
// Snapshot values derive from the account seed, so the fingerprint cannot drift
// when NICs / VPNs / CPUs change.

import { createHmac, createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { homedir, platform, arch, cpus, totalmem } from "node:os"
import { identityHeaders } from "./opencode2.mjs"
import { DEFAULT_CLIENT_VERSION } from "./constants.mjs"

const SEP = String.fromCharCode(0)
const b64u = (buf) => Buffer.from(buf).toString("base64url")
const sha256 = (s) => createHash("sha256").update(s).digest()
const sha256b64u = (s) => b64u(sha256(s))
const hexOf = (s) => sha256(s).toString("hex")

export function stableJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return "[" + value.map((v) => stableJson(v ?? null)).join(",") + "]"
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort()
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableJson(value[k])).join(",") + "}"
}

let cachedMachineId
export function machineId() {
  if (cachedMachineId !== undefined) return cachedMachineId
  const os = platform()
  let id = ""
  try {
    if (os === "win32") {
      const out = execFileSync("reg.exe", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"], { encoding: "utf8", timeout: 2500, windowsHide: true })
      const m = /MachineGuid\s+REG_SZ\s+([0-9a-f-]{36})/i.exec(out)
      id = m ? m[1].toLowerCase() : ""
    } else if (os === "darwin") {
      const out = execFileSync("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { encoding: "utf8", timeout: 2500 })
      const m = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(out)
      id = m ? m[1] : ""
    } else {
      for (const f of ["/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"]) {
        try { id = readFileSync(f, "utf8").trim(); if (id) break } catch { /* next */ }
      }
    }
  } catch { id = "" }
  cachedMachineId = id
  return cachedMachineId
}

export function hmacUuid(seed, salt) {
  const d = createHmac("sha256", String(salt || "freecode")).update(String(seed)).digest()
  const h = d.toString("hex")
  const raw = h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20, 32)
  return raw.slice(0, 14) + "4" + raw.slice(15, 19) + "8" + raw.slice(20)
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
  if (auth?.refresh) return "r-" + hexOf(String(auth.refresh)).slice(0, 24)
  return token ? "a-" + hexOf(token).slice(0, 24) : "anonymous"
}

export function saltFor(auth) {
  return uidOf(auth).slice(0, 128)
}

export function seedOf(auth) {
  if (typeof auth?.machineSeed === "string" && auth.machineSeed.length >= 16) return auth.machineSeed
  return machineId() || platform() + ":" + homedir()
}

function fakeMac(seed, salt, index) {
  const d = createHmac("sha256", salt + ":mac:" + index).update(String(seed)).digest()
  const bytes = [...d.subarray(0, 6)]
  bytes[0] = (bytes[0] | 0x02) & 0xfe
  return bytes.map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":")
}

export function snapshotOf(salt, seed) {
  const os = platform()
  const host = String(seed ?? seedOf(null))
  const cpuModel = cpus()[0]?.model?.trim() || "unknown-cpu"
  const memoryGiB = Math.max(4, Math.round((totalmem() / (1024 ** 3)) / 8) * 8)
  return {
    machineId: hmacUuid(host, salt + ":machine").toUpperCase(),
    system: {
      manufacturer: "Standard",
      model: "Workstation",
      serial: hexOf("freecode:serial:v1" + SEP + salt + SEP + host).replace(/-/g, "").slice(0, 16).toUpperCase(),
      uuid: hmacUuid(host, salt + ":uuid").toUpperCase(),
    },
    cpu: { manufacturer: "GenuineIntel", brand: cpuModel, cores: 8, physicalCores: 4 },
    os: {
      platform: os,
      distro: os === "win32" ? "Windows" : os,
      arch: arch(),
      hostname: "freecode-" + hexOf(salt + ":host").slice(0, 12),
    },
    runtime: {
      nodeVersion: process.version,
      platform: os,
      arch: arch(),
      shell: "",
      cpuCount: 8,
      memoryBucketGiB: memoryGiB,
    },
    network: {
      macAddresses: [fakeMac(host, salt, 0), fakeMac(host, salt, 1)],
      interfaceCount: 2,
    },
  }
}

function componentHash(namespace, value) {
  return sha256b64u("freecode:component:v1" + SEP + namespace + SEP + value)
}

export function identityOf(salt, seed) {
  const snapshot = snapshotOf(salt, seed)
  const fingerprint = sha256b64u("freecode:machine-fingerprint:v1" + SEP + stableJson(snapshot))
  const components = {
    os_machine: componentHash("os_machine", snapshot.machineId),
    hardware_uuid: componentHash("hardware_uuid", snapshot.system.uuid),
    hardware_serial: componentHash("hardware_serial", snapshot.system.serial),
    hostname: componentHash("hostname", snapshot.os.hostname),
    system_shape: componentHash("system_shape", stableJson({
      manufacturer: snapshot.system.manufacturer,
      model: snapshot.system.model,
      cpu: snapshot.cpu,
      platform: snapshot.os.platform,
      distro: snapshot.os.distro,
      arch: snapshot.os.arch,
      memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
    })),
    mac: snapshot.network.macAddresses.map((v) => componentHash("mac", v)),
  }
  const quality = snapshot.machineId || snapshot.system.uuid ? "strong" : "weak"
  const payload = { v: 1, f: fingerprint, q: quality, c: components }
  return { token: b64u(Buffer.from(stableJson(payload))), quality, fingerprint }
}

export function installationOf(salt) {
  return "h1_" + hexOf("freecode:installation:v1" + SEP + salt)
}

export function conversationKeyOf(headers) {
  const h = headers || {}
  const raw = h["x-magpie-session"] ?? h["x-session-id"] ?? h["prompt_cache_key"] ?? h["x-freecode-conversation"]
  return typeof raw === "string" && raw.trim() ? raw.trim().slice(0, 128) : ""
}

const conversationTimes = new Map()
export function conversationHeaders(key, now = Date.now()) {
  const id = key || "fc-" + b64u(crypto.getRandomValues(new Uint8Array(12)))
  if (!conversationTimes.has(id)) {
    if (conversationTimes.size > 4096) conversationTimes.delete(conversationTimes.keys().next().value)
    conversationTimes.set(id, new Date(now).toISOString())
  }
  return {
    "x-freecode-conversation": id,
    "x-freecode-conversation-created-at": conversationTimes.get(id),
  }
}

export function deviceHeaders(opts) {
  const o = opts || {}
  const auth = o.auth
  const salt = saltFor(auth)
  const id = identityOf(salt, seedOf(auth))
  const install = typeof auth?.installation === "string" && /^h1_[a-f0-9]{64}$/.test(auth.installation)
    ? auth.installation
    : installationOf(salt)
  const machineIdentity = typeof auth?.machineIdentity === "string" && auth.machineIdentity.length >= 64
    ? auth.machineIdentity
    : id.token
  return identityHeaders({
    versionState: o.versionState,
    platform: platform(),
    arch: arch(),
    timezone: auth?.desktopTimezone ?? "Asia/Shanghai",
    deviceLabel: auth?.desktop ? `Free Code on ${platform() === "win32" ? "Windows" : platform()}` : "freecode-magpie",
    installation: install,
    machineIdentity,
    conversationHeaders: conversationHeaders(o.conversation || ""),
  })
}

// OAuth（设备码 / PKCE）请求专用的桌面身份头：与桌面端 gle + installation + machine-identity 完全一致，
// UA 用 FreeCode/<版本>（而非推理用的 opencode/...），让上游在签发令牌时把会话标记为桌面客户端。
export function desktopIdentityHeaders(opts = {}) {
  const clientVersion = String(opts.versionState?.clientVersion || DEFAULT_CLIENT_VERSION)
  const os = platform()
  const deviceLabel = os === "win32" ? "Free Code on Windows"
    : os === "darwin" ? "Free Code on macOS"
      : os === "linux" ? "Free Code on Linux"
        : "Free Code"
  return {
    "user-agent": `FreeCode/${clientVersion}`,
    "x-freecode-version": clientVersion,
    "x-freecode-platform": os,
    "x-freecode-architecture": arch(),
    "x-freecode-device-label": deviceLabel,
    "x-freecode-timezone": opts.timezone || "Asia/Shanghai",
    "x-freecode-installation": opts.installation || "",
    "x-freecode-machine-identity": opts.machineIdentity || "",
  }
}
