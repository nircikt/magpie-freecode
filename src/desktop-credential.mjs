// Reads the FreeCode Desktop rotating refresh credential from the local OS credential store.
// Windows only: Chromium OSCrypt "v10" (DPAPI-protected AES-256-GCM key + AES-GCM blob).
// The decrypted secret stays in memory; nothing is written to disk or logs.

import { execFile } from "node:child_process"
import { createDecipheriv } from "node:crypto"
import { readFileSync } from "node:fs"
import { promisify } from "node:util"
import { homedir, platform } from "node:os"
import { join } from "node:path"

const execFileAsync = promisify(execFile)

// Only unwraps the 32-byte OSCrypt key with current-user DPAPI; no secret in command-line arguments.
const DPAPI_SCRIPT = [
  "Add-Type -AssemblyName System.Security",
  "$ErrorActionPreference = 'Stop'",
  "$ls = Get-Content -LiteralPath $env:FC_DESKTOP_LOCAL_STATE -Raw | ConvertFrom-Json",
  "$ek = [Convert]::FromBase64String($ls.os_crypt.encrypted_key)",
  "$key = [Security.Cryptography.ProtectedData]::Unprotect($ek[5..($ek.Length-1)], $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)",
  "[Console]::Out.Write([Convert]::ToBase64String($key))",
].join("; ")

const SESSION_PREFIX = "fcv3:"
const INSTALLATION_RE = /^h1_[a-f0-9]{64}$/

export function desktopPaths({ env = process.env, home = homedir() } = {}) {
  const appData = env.APPDATA || join(home, "AppData", "Roaming")
  return {
    session: join(env.USERPROFILE || home, ".freecode", "native", "desktop", "session.json"),
    localState: join(appData, "freecode-desktop", "Local State"),
    installation: join(appData, "freecode", "installation.json"),
  }
}

export function isValidDpopJwk(jwk) {
  return !!jwk && typeof jwk === "object" && jwk.kty === "EC" && jwk.crv === "P-256" &&
    typeof jwk.x === "string" && typeof jwk.y === "string" && typeof jwk.d === "string" &&
    /^[A-Za-z0-9_-]{40,90}$/.test(jwk.x) && /^[A-Za-z0-9_-]{40,90}$/.test(jwk.y) &&
    /^[A-Za-z0-9_-]{40,90}$/.test(jwk.d)
}

export function parseDesktopSession(text) {
  const plain = typeof text === "string" ? text.trim() : ""
  if (!plain.startsWith(SESSION_PREFIX)) {
    throw new Error("FreeCode Desktop 会话格式已变更（缺少 fcv3: 前缀），请用其他方式登录")
  }
  let body
  try { body = JSON.parse(plain.slice(SESSION_PREFIX.length)) } catch {
    throw new Error("FreeCode Desktop 会话内容无法解析")
  }
  const refresh = typeof body?.refreshToken === "string" ? body.refreshToken.trim() : ""
  const dpopJwk = body?.dpopPrivateJwk ?? body?.dpopJwk
  if (!refresh || !isValidDpopJwk(dpopJwk)) {
    throw new Error("FreeCode Desktop 会话缺少 refreshToken 或 DPoP 私钥")
  }
  return { refresh, dpopJwk }
}

export function parseInstallation(text) {
  let body
  try { body = JSON.parse(String(text ?? "")) } catch { return "" }
  const id = typeof body?.installationId === "string" ? body.installationId.trim() : ""
  return INSTALLATION_RE.test(id) ? id : ""
}

async function unprotectOsCryptKey(localStatePath, execFileImpl) {
  const { stdout } = await execFileImpl("powershell.exe", [
    "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(DPAPI_SCRIPT, "utf16le").toString("base64"),
  ], {
    env: { ...process.env, FC_DESKTOP_LOCAL_STATE: localStatePath },
    windowsHide: true,
    timeout: 10_000,
    maxBuffer: 4096,
  })
  const key = Buffer.from(String(stdout ?? "").trim(), "base64")
  if (key.length !== 32) throw new Error("DPAPI 解出的 OSCrypt 密钥长度异常")
  return key
}

export function decryptV10(blob, key) {
  const prefix = blob.subarray(0, 3).toString("ascii")
  if (prefix !== "v10") throw new Error(`不支持的 Chromium OSCrypt 版本：${prefix}`)
  if (blob.length < 3 + 12 + 16) throw new Error("加密会话数据过短")
  const nonce = blob.subarray(3, 15)
  const tag = blob.subarray(blob.length - 16)
  const ciphertext = blob.subarray(15, blob.length - 16)
  const decipher = createDecipheriv("aes-256-gcm", key, nonce)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8")
}

// Instant local gate for authorize(): never touches network or spawns a process.
export function desktopSessionAvailable({ readFileImpl = readFileSync, paths } = {}) {
  const p = paths ?? desktopPaths()
  try {
    const session = JSON.parse(readFileImpl(p.session, "utf8"))
    return session?.version === 3 && session?.protection === "electron-safe-storage" &&
      typeof session?.protectedSessionToken === "string" && session.protectedSessionToken.length > 0
  } catch { return false }
}

export async function loadDesktopCredential({
  env = process.env,
  home = homedir(),
  osPlatform = platform(),
  paths,
  readFileImpl = readFileSync,
  execFileImpl = execFileAsync,
} = {}) {
  if (osPlatform !== "win32") {
    throw new Error("自动读取 FreeCode Desktop 登录态仅支持 Windows；其他平台请用浏览器登录")
  }
  const p = paths ?? desktopPaths({ env, home })

  let session
  try { session = JSON.parse(readFileImpl(p.session, "utf8")) } catch {
    throw new Error("未找到 FreeCode Desktop 登录态，请先打开桌面端并完成登录")
  }
  if (session?.version !== 3 || session?.protection !== "electron-safe-storage") {
    throw new Error("FreeCode Desktop 会话格式已变更，请用浏览器方式登录")
  }
  let protectedToken
  try { protectedToken = Buffer.from(session.protectedSessionToken, "base64") } catch {
    throw new Error("FreeCode Desktop 会话数据损坏")
  }
  let plain
  try {
    const key = await unprotectOsCryptKey(p.localState, execFileImpl)
    plain = decryptV10(protectedToken, key)
  } catch (err) {
    throw new Error(`无法解密 FreeCode Desktop 登录态（需与桌面端同一 Windows 用户）：${String(err?.message ?? err).slice(0, 160)}`)
  }
  const parsed = parseDesktopSession(plain)
  let installation = ""
  try { installation = parseInstallation(readFileImpl(p.installation, "utf8")) } catch { /* optional */ }
  return { ...parsed, installation, source: "desktop" }
}
