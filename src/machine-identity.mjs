// Real host machine identity in the exact shape emitted by FreeCode Desktop:
//   x-freecode-machine-identity = base64url(JSON({ v: 1, f, q, c }))
//   f = sha256b64url("freecode:machine-fingerprint:v1\0" + stableJson(snapshot))
//   c.<namespace> = sha256b64url("freecode:machine-component:v1:<namespace>\0" + value)
// Used for credentials imported from the desktop app so upstream sees the same device.

import { execFile } from "node:child_process"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { promisify } from "node:util"
import { arch, cpus, hostname, networkInterfaces, platform, release, totalmem, type } from "node:os"
import { basename, win32 } from "node:path"

const execFileAsync = promisify(execFile)
const VERSION = 1
const MAX_MACS = 8
const WEAK_RETRY_MS = 30_000
const DUMMY_UUIDS = new Set(["03000200040005000006000700080009", "00020003000400050006000700080009", "123456781234567890abcddeefaabbcc"])
const PLACEHOLDER_RE = /^(unknown|none|null|default string|to be filled by o\.e\.m\.?|not specified|not applicable|n\/a|system serial number|system product name|0+)$/i
const UUID_RE = /^(?:\{[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\}|[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12})$/i
const MACHINE_GUID_RE = /^[ \t]*MachineGuid[ \t]+REG_(?:SZ|EXPAND_SZ)[ \t]+(\{[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\}|[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12})[ \t]*$/i
const MAC_RE = /^[\da-f]{2}(?::[\da-f]{2}){5}$/i

const b64u = (buf) => Buffer.from(buf).toString("base64url")
const sha256b64u = (text) => b64u(createHash("sha256").update(text).digest())
const num = (v) => { const n = Number(v); return Number.isSafeInteger(n) && n >= 0 ? n : 0 }
const str = (v) => typeof v === "string" ? v.trim().replace(/\s+/g, " ") : ""
const clean = (v) => { const s = str(v); return !s || PLACEHOLDER_RE.test(s) ? "" : s }
const cleanUuid = (v) => {
  const s = clean(v)
  if (!UUID_RE.test(s)) return ""
  const hex = s.replace(/-/g, "").toLowerCase()
  if (/^([\da-f])\1{15}$/.test(hex) || DUMMY_UUIDS.has(hex)) return ""
  return s
}
const stableJson = (v) => Array.isArray(v) ? `[${v.map(stableJson).join(",")}]`
  : v !== null && typeof v === "object"
    ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stableJson(v[k])}`).join(",")}}`
    : JSON.stringify(v)
const compact = (obj) => Object.fromEntries(Object.entries(obj).filter(([, v]) =>
  Array.isArray(v) ? v.length > 0 : !!v))
const componentHash = (ns, value) => value ? sha256b64u(`freecode:machine-component:v1:${ns}\0${value}`) : ""

function execOpts(timeout = 15_000) {
  return { encoding: "utf8", timeout, maxBuffer: 1024 * 1024, windowsHide: true }
}

function envPath(env, ...parts) {
  const root = [env?.SystemRoot, env?.WINDIR].find((v) => typeof v === "string" && /^[A-Za-z]:[\\/]/.test(v)) || "C:\\Windows"
  return win32.join(root, ...parts)
}

function parseRegGuid(stdout) {
  const guid = []
  for (const line of String(stdout ?? "").split(/\r?\n/)) {
    const m = MACHINE_GUID_RE.exec(line)
    if (!m) continue
    const v = cleanUuid(m[1])
    if (!v) return ""
    guid.push(v)
  }
  return guid.length === 1 ? guid[0] : ""
}

async function windowsSnapshot(env, execImpl) {
  const reg = envPath(env, "System32", "reg.exe")
  const ps = envPath(env, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
  const guid = execImpl(reg, ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"], execOpts(4000))
    .then(({ stdout }) => parseRegGuid(stdout))
    .catch(() => "")
  const wmiScript = [
    "$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue",
    "$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue",
    "$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue",
    "$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1",
    "[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress",
  ].join(";")
  const wmi = execImpl(ps, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", wmiScript], execOpts(10_000))
    .then(({ stdout }) => JSON.parse(String(stdout ?? "")))
    .catch(() => ({}))
  const [machineGuid, info] = await Promise.all([guid, wmi])
  return {
    machineId: machineGuid,
    system: {
      manufacturer: clean(info?.Manufacturer),
      model: clean(info?.Model),
      serial: clean(info?.Serial),
      uuid: cleanUuid(info?.Uuid),
    },
    cpu: {
      manufacturer: clean(info?.CpuManufacturer),
      brand: clean(info?.CpuBrand),
      cores: num(info?.Cores),
      physicalCores: num(info?.PhysicalCores),
    },
    os: { distro: `Windows ${release()}` },
  }
}

async function darwinSnapshot(execImpl) {
  const pair = (cmd, args) => execImpl(cmd, args, execOpts()).then(({ stdout }) => String(stdout ?? "")).catch(() => "")
  const get = (text, key) => {
    const m = text.match(new RegExp(`"${key}"\\s*=\\s*(?:<"([^"]+)">|"([^"]+)")`))
    return m?.[1] || m?.[2] || ""
  }
  try {
    const [ioreg, sysctl] = await Promise.all([
      pair("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"]),
      pair("/usr/sbin/sysctl", ["-n", "machdep.cpu.brand_string", "hw.physicalcpu", "hw.logicalcpu"]),
    ])
    const uuid = cleanUuid(get(ioreg, "IOPlatformUUID"))
    if (uuid) {
      const [brand = "", physical = "", logical = ""] = sysctl.trim().split("\n")
      return {
        machineId: uuid,
        system: {
          manufacturer: clean(get(ioreg, "manufacturer")) || "Apple Inc.",
          model: clean(get(ioreg, "model")),
          serial: clean(get(ioreg, "IOPlatformSerialNumber")),
          uuid,
        },
        cpu: { manufacturer: "", brand: clean(brand), cores: num(logical) || num(physical), physicalCores: num(physical) || num(logical) },
        os: { distro: `macOS ${release()}` },
      }
    }
    const profiler = JSON.parse(await pair("/usr/sbin/system_profiler", ["SPHardwareDataType", "-json"]))?.SPHardwareDataType?.[0] || {}
    const id = cleanUuid(profiler.platform_UUID)
    return {
      machineId: id,
      system: { manufacturer: "Apple Inc.", model: clean(profiler.machine_model || profiler.machine_name), serial: clean(profiler.serial_number), uuid: id },
      cpu: { manufacturer: "Apple Inc.", brand: clean(profiler.chip_type || profiler.processor_name), cores: num(profiler.total_number_cores), physicalCores: num(profiler.total_number_cores) },
      os: { distro: `macOS ${release()}` },
    }
  } catch { return { machineId: "", system: {}, cpu: {}, os: { distro: `macOS ${release()}` } } }
}

async function linuxSnapshot() {
  const read = (f) => { try { return readFileSync(f, "utf8").trim() } catch { return "" } }
  const osRelease = read("/etc/os-release")
  const pretty = osRelease.split("\n").find((l) => l.startsWith("PRETTY_NAME="))?.slice("PRETTY_NAME=".length).replace(/^['"]|['"]$/g, "") || ""
  const machineId = clean(read("/etc/machine-id") || read("/var/lib/dbus/machine-id"))
  const uuid = cleanUuid(read("/sys/class/dmi/id/product_uuid"))
  return {
    machineId,
    system: {
      manufacturer: clean(read("/sys/class/dmi/id/sys_vendor")),
      model: clean(read("/sys/class/dmi/id/product_name")),
      serial: clean(read("/sys/class/dmi/id/product_serial")),
      uuid,
    },
    cpu: {},
    os: { distro: clean(pretty) },
  }
}

export async function desktopSnapshot({ osPlatform = platform(), env = process.env, execImpl = execFileAsync, interfaces = networkInterfaces } = {}) {
  const cpu = cpus()
  let base
  if (osPlatform === "win32") base = await windowsSnapshot(env, execImpl)
  else if (osPlatform === "darwin") base = await darwinSnapshot(execImpl)
  else base = await linuxSnapshot()
  const ifaces = interfaces() || {}
  const macs = [...new Set(Object.values(ifaces).flat()
    .filter((i) => i && !i.internal && typeof i.mac === "string" && !/^00(?::00){5}$/.test(i.mac) && MAC_RE.test(i.mac))
    .map((i) => i.mac.toLowerCase()))].sort()
  const cpuInfo = base.cpu || {}
  return compact({
    ...base,
    cpu: {
      manufacturer: cpuInfo.manufacturer || (/apple/i.test(cpu[0]?.model || "") ? "Apple Inc." : /intel/i.test(cpu[0]?.model || "") ? "Intel" : /amd/i.test(cpu[0]?.model || "") ? "AMD" : ""),
      brand: cpuInfo.brand || clean(cpu[0]?.model),
      cores: cpuInfo.cores || cpu.length,
      physicalCores: cpuInfo.physicalCores || cpu.length,
    },
    os: {
      platform: osPlatform,
      distro: base.os?.distro || `${type()} ${release()}`,
      arch: arch(),
      hostname: hostname(),
    },
    runtime: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      shell: basename(process.env.SHELL || process.env.ComSpec || ""),
      cpuCount: cpu.length,
      memoryBucketGiB: Math.max(1, 2 ** Math.round(Math.log2(Math.max(1, totalmem() / 2 ** 30)))),
    },
    network: { macAddresses: macs.slice(0, MAX_MACS), interfaceCount: Object.keys(ifaces).length },
  })
}

export function identityFromSnapshot(snapshot) {
  const s = compact(snapshot)
  const quality = s.machineId || s.system?.uuid ? "strong" : s.network?.macAddresses?.length ? "medium" : "weak"
  const components = compact({
    os_machine: componentHash("os_machine", s.machineId),
    hardware_uuid: componentHash("hardware_uuid", s.system?.uuid),
    hardware_serial: componentHash("hardware_serial", s.system?.serial),
    hostname: componentHash("hostname", s.os?.hostname),
    system_shape: componentHash("system_shape", stableJson(compact({
      manufacturer: s.system?.manufacturer,
      model: s.system?.model,
      cpu: s.cpu,
      platform: s.os?.platform,
      distro: s.os?.distro,
      arch: s.os?.arch,
      memoryBucketGiB: s.runtime?.memoryBucketGiB,
    }))),
    mac: (s.network?.macAddresses || []).slice(0, MAX_MACS).map((m) => componentHash("mac", m)),
  })
  const identity = {
    v: VERSION,
    f: sha256b64u(`freecode:machine-fingerprint:v${VERSION}\0${stableJson(s)}`),
    q: quality,
    c: components,
  }
  return {
    ...identity,
    quality,
    token: b64u(Buffer.from(JSON.stringify(identity), "utf8")),
  }
}

let cached = null
let inflight = null
let weakAt = 0

export async function desktopMachineIdentity(opts = {}) {
  if (cached && cached.quality === "strong") return cached.token
  if (weakAt && Date.now() < weakAt) return cached?.token || ""
  if (inflight) return inflight
  inflight = (async () => {
    try {
      const id = identityFromSnapshot(await desktopSnapshot(opts))
      cached = id
      weakAt = id.quality === "strong" ? 0 : Date.now() + WEAK_RETRY_MS
      return id.token
    } finally { inflight = null }
  })()
  return inflight
}

export function _resetDesktopMachineIdentity() {
  cached = null
  inflight = null
  weakAt = 0
}
