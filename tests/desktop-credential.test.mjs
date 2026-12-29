import test from "node:test"
import assert from "node:assert/strict"
import { createCipheriv, randomBytes } from "node:crypto"
import {
  decryptV10, desktopPaths, desktopSessionAvailable, isValidDpopJwk,
  loadDesktopCredential, parseDesktopSession, parseInstallation,
} from "../src/desktop-credential.mjs"
import { desktopMachineIdentity, identityFromSnapshot, _resetDesktopMachineIdentity } from "../src/machine-identity.mjs"
import { deviceHeaders, installationOf, identityOf, uidOf } from "../src/identity.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import { FreecodePlugin } from "../index.mjs"
import { TOKEN_PATH, SESSION_PATH, RELEASE_CHANNEL_URL, CLIENT_ID } from "../src/constants.mjs"

const jwk = await generateDpopJwk()
const INSTALL = "h1_" + "a".repeat(64)
const authKey = randomBytes(32)

function v10Blob(plain, key = authKey) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", key, nonce)
  const body = Buffer.concat([cipher.update(Buffer.from(plain, "utf8")), cipher.final()])
  return Buffer.concat([Buffer.from("v10"), nonce, body, cipher.getAuthTag()]).toString("base64")
}

test("parseDesktopSession 认 fcv3 容器的 dpopPrivateJwk 与 dpopJwk 两种字段名", () => {
  const plain = "fcv3:" + JSON.stringify({ refreshToken: "rt-abc", dpopPrivateJwk: jwk })
  assert.deepEqual(parseDesktopSession(plain), { refresh: "rt-abc", dpopJwk: jwk })
  assert.deepEqual(
    parseDesktopSession("fcv3:" + JSON.stringify({ refreshToken: "rt-def", dpopJwk: jwk })),
    { refresh: "rt-def", dpopJwk: jwk },
  )
  assert.throws(() => parseDesktopSession("{}"), /fcv3/)
  assert.throws(() => parseDesktopSession("fcv3:" + JSON.stringify({ refreshToken: "rt", dpopJwk: { kty: "RSA" } })), /DPoP/)
  assert.equal(isValidDpopJwk(jwk), true)
  assert.equal(isValidDpopJwk({ ...jwk, d: "" }), false)
})

test("decryptV10 用 DPAPI 解出的 OSCrypt 密钥解密 AES-256-GCM 会话", () => {
  const plain = "fcv3:" + JSON.stringify({ refreshToken: "rt-xyz", dpopPrivateJwk: jwk })
  assert.equal(decryptV10(Buffer.from(v10Blob(plain), "base64"), authKey), plain)
  assert.throws(() => decryptV10(Buffer.from("v11" + "0".repeat(40)), authKey), /OSCrypt 版本/)
})

test("desktopPaths 指向桌面端会话、Local State 与 installation.json", () => {
  const p = desktopPaths({ env: { USERPROFILE: "C:\\Users\\demo", APPDATA: "C:\\Users\\demo\\AppData\\Roaming" }, home: "C:\\Users\\demo" })
  assert.match(p.session, /\.freecode[\\/]native[\\/]desktop[\\/]session\.json$/)
  assert.match(p.localState, /freecode-desktop[\\/]Local State$/)
  assert.match(p.installation, /freecode[\\/]installation\.json$/)
  assert.equal(parseInstallation(JSON.stringify({ installationId: INSTALL })), INSTALL)
  assert.equal(parseInstallation("{bad"), "")
})

test("desktopSessionAvailable 只读本地元数据，缺文件或格式不符返回 false", () => {
  const good = JSON.stringify({ version: 3, protection: "electron-safe-storage", protectedSessionToken: "AAAA" })
  assert.equal(desktopSessionAvailable({ paths: { session: "s" }, readFileImpl: () => good }), true)
  assert.equal(desktopSessionAvailable({ paths: { session: "s" }, readFileImpl: () => "{}" }), false)
  assert.equal(desktopSessionAvailable({ paths: { session: "s" }, readFileImpl: () => { throw new Error("ENOENT") } }), false)
})

test("loadDesktopCredential 完整走通 DPAPI + v10 解密 + fcv3 解析 + 安装号读取", async () => {
  const plain = "fcv3:" + JSON.stringify({ refreshToken: "rt-rotating", dpopPrivateJwk: jwk })
  const files = {
    "C:\\session.json": JSON.stringify({ version: 3, protection: "electron-safe-storage", protectedSessionToken: v10Blob(plain) }),
    "C:\\local-state": JSON.stringify({ os_crypt: { encrypted_key: "DPAPI" + "Q".repeat(32) } }),
    "C:\\installation.json": JSON.stringify({ installationId: INSTALL }),
  }
  let cmdArgs = null
  const cred = await loadDesktopCredential({
    osPlatform: "win32",
    paths: { session: "C:\\session.json", localState: "C:\\local-state", installation: "C:\\installation.json" },
    readFileImpl: (p) => files[p],
    execFileImpl: async (cmd, args) => {
      cmdArgs = { cmd, args }
      return { stdout: authKey.toString("base64") }
    },
  })
  assert.equal(cred.refresh, "rt-rotating")
  assert.equal(JSON.stringify(cred.dpopJwk), JSON.stringify(jwk))
  assert.equal(cred.installation, INSTALL)
  assert.equal(cred.source, "desktop")
  assert.equal(cmdArgs.cmd, "powershell.exe")
  assert.ok(!cmdArgs.args.join(" ").includes(authKey.toString("base64")), "密钥不出现在命令行参数")
})

test("loadDesktopCredential 非 Windows 平台给出清晰提示", async () => {
  await assert.rejects(() => loadDesktopCredential({ osPlatform: "darwin" }), /仅支持 Windows/)
})

test("identityFromSnapshot 产出与桌面端一致的 v/f/q/c base64url 身份令牌", () => {
  const snap = {
    machineId: "8521f3fc-ffd4-4e89-839c-523e2bd45512",
    system: { manufacturer: "Maxsun", model: "MS-Terminator B760M D5", serial: "", uuid: "6FF1F300-E5B6-11EE-B7ED-DBE5B3692100" },
    cpu: { manufacturer: "GenuineIntel", brand: "i5-12600KF", cores: 16, physicalCores: 10 },
    os: { platform: "win32", distro: "Windows 10.0.22631", arch: "x64", hostname: "host-1" },
    runtime: { nodeVersion: "v24.0.0", platform: "win32", arch: "x64", shell: "powershell.exe", cpuCount: 16, memoryBucketGiB: 16 },
    network: { macAddresses: ["aa:bb:cc:dd:ee:ff"], interfaceCount: 2 },
  }
  const id = identityFromSnapshot(snap)
  assert.equal(id.quality, "strong")
  assert.match(id.f, /^[A-Za-z0-9_-]{43}$/)
  const decoded = JSON.parse(Buffer.from(id.token, "base64url").toString("utf8"))
  assert.deepEqual(Object.keys(decoded), ["v", "f", "q", "c"])
  assert.equal(decoded.v, 1)
  assert.equal(decoded.f, id.f)
  assert.equal(decoded.q, "strong")
  assert.ok(decoded.c.system_shape && decoded.c.os_machine)
  _resetDesktopMachineIdentity()
})

test("deviceHeaders 桌面凭据优先用真实 installationId 与 machineIdentity，其余账号沿用派生身份", async () => {
  const id = identityFromSnapshot({ machineId: "8521f3fc-ffd4-4e89-839c-523e2bd45512", os: { platform: "win32" } })
  const desktopAuth = { access: "tok", desktop: true, installation: INSTALL, machineIdentity: id.token, desktopTimezone: "Asia/Singapore" }
  const h = deviceHeaders({ auth: desktopAuth })
  assert.equal(h["x-freecode-installation"], INSTALL)
  assert.equal(h["x-freecode-machine-identity"], id.token)
  assert.equal(h["x-freecode-device-label"], "Free Code on Windows")
  assert.equal(h["x-freecode-timezone"], "Asia/Singapore")

  const normal = { access: "tok-normal" }
  const h2 = deviceHeaders({ auth: normal })
  assert.equal(h2["x-freecode-installation"], installationOf(uidOf(normal)))
  assert.equal(h2["x-freecode-machine-identity"], identityOf(uidOf(normal)).token)
})

test("桌面自动读取登录方式：缺会话秒回 failed，回调返回可续期 oauth 形状记录", async () => {
  const fetchStub = async (url, init) => {
    if (String(url) === TOKEN_PATH) {
      assert.ok(String(init.headers.dpop).length > 50, "token 请求带 DPoP 证明")
      return new Response(JSON.stringify({ access_token: "at-fresh", refresh_token: "rt-rotated", expires_in: 3600 }),
        { status: 200, headers: { "content-type": "application/json" } })
    }
    if (String(url) === RELEASE_CHANNEL_URL) return new Response(JSON.stringify({}), { status: 404 })
    if (String(url) === SESSION_PATH) return new Response(JSON.stringify({ id: "u-1" }), { status: 200, headers: { "content-type": "application/json" } })
    throw new Error(`unexpected ${url}`)
  }

  const hooks = await FreecodePlugin({}, { fetch: fetchStub, desktop: { available: () => false } })
  const missing = await hooks.auth.methods[0].authorize({}, {})
  assert.equal(missing.type, "failed")
  assert.match(missing.error, /未检测到/)

  const okHooks = await FreecodePlugin({}, {
    fetch: fetchStub,
    desktop: {
      available: () => true,
      load: async () => ({ refresh: "rt-rotating", dpopJwk: jwk, installation: INSTALL, source: "desktop" }),
      machineIdentity: async () => "id-token-placeholder-long-enough-to-pass",
    },
  })
  const flow = await okHooks.auth.methods[0].authorize({}, {})
  assert.equal(flow.type, undefined)
  assert.equal(flow.method, "auto")
  assert.equal(typeof flow.callback, "function")
  const rec = await flow.callback("", {})
  assert.equal(rec.type, "success")
  assert.equal(Object.keys(rec).at(-1), "type", "type 最后写")
  assert.equal(rec.access, "at-fresh")
  assert.equal(rec.refresh, "rt-rotated")
  assert.equal(rec.dpopJwk.kty, "EC")
  assert.equal(rec.desktop, true)
  assert.equal(rec.installation, INSTALL)
  assert.equal(rec.machineIdentity, "id-token-placeholder-long-enough-to-pass")
  assert.equal(typeof rec.expires, "number")
  assert.equal(typeof rec.uid, "string")
  assert.equal(rec.accountId, rec.uid)

  const failed = await FreecodePlugin({}, {
    fetch: fetchStub,
    desktop: { available: () => true, load: async () => { throw new Error("无法解密") }, machineIdentity: async () => "" },
  })
  const bad = await (await failed.auth.methods[0].authorize({}, {})).callback("", {})
  assert.equal(bad.type, "failed")
  assert.match(bad.error, /无法解密/)
  assert.equal("access" in bad, false)
})
