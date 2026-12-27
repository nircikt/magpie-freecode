// 稳定身份 / 设备头 / 账号指纹 — 真源码，纯本地计算。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"
import { arch, platform } from "node:os"

import {
  conversationHeaders, conversationKeyOf, deviceHeaders, hmacUuid, identityOf,
  installationOf, machineId, saltFor, snapshotOf, stableJson, uidOf,
} from "../src/identity.mjs"
import { DEFAULT_CLIENT_VERSION, DEFAULT_ENGINE_VERSION } from "../src/constants.mjs"

const b64u = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url")
const jwtOf = (claims) => `${b64u({ alg: "ES256", typ: "JWT" })}.${b64u(claims)}.${b64u("sig")}`

// ---------- stableJson ----------

test("stableJson 键序稳定：同内容不同插入序 → 同一字符串", () => {
  const a = { b: 1, a: 2, c: { z: 1, y: [3, { q: 1, p: 2 }] } }
  const b = { c: { y: [3, { p: 2, q: 1 }], z: 1 }, a: 2, b: 1 }
  assert.equal(stableJson(a), stableJson(b))
  assert.equal(stableJson(a), '{"a":2,"b":1,"c":{"y":[3,{"p":2,"q":1}],"z":1}}')
})

test("stableJson 保序数组、保留原始标量语义", () => {
  assert.equal(stableJson([3, 1, 2]), "[3,1,2]", "数组顺序是语义，不能排序")
  assert.equal(stableJson("x"), '"x"')
  assert.equal(stableJson(1), "1")
  assert.equal(stableJson(true), "true")
  assert.equal(stableJson(null), "null")
  assert.equal(stableJson([]), "[]")
  assert.equal(stableJson({}), "{}")
  // 快照里不会出现 undefined；此处只固定「键排序 + JSON 字面量」这两条真实语义。
})

// ---------- uidOf ----------

test("uidOf 优先取显式 uid / accountId", () => {
  assert.equal(uidOf({ uid: "u-explicit", accountId: "acc-x", access: jwtOf({ sub: "sub-1" }) }), "u-explicit")
  assert.equal(uidOf({ accountId: "acc-x", access: jwtOf({ sub: "sub-1" }) }), "acc-x")
  assert.equal(uidOf({ uid: 42 }), "42", "数字 uid 归一为字符串")
})

test("uidOf 从 access JWT 的 sub 解析", () => {
  const token = jwtOf({ sub: "user-77", iat: 1 })
  assert.equal(uidOf({ access: token }), "user-77")
  assert.equal(uidOf({ key: token }), "user-77", "老账号 key 形态同样要能解析")
})

test("uidOf 对非 JWT / 缺 sub 的凭据退化为稳定哈希，绝不返回 undefined", () => {
  const opaque = uidOf({ access: "opaque-token" })
  assert.match(opaque, /^a-[0-9a-f]{24}$/)
  assert.equal(opaque, uidOf({ access: "opaque-token" }), "同 token 必须同 uid")
  assert.notEqual(opaque, uidOf({ access: "opaque-token-2" }))
  const noSub = jwtOf({ iat: 1 })
  assert.match(uidOf({ access: noSub }), /^a-[0-9a-f]{24}$/, "三段式但无 sub 不能崩")
  assert.match(uidOf({ access: `${b64u("{}")}.${b64u("not-json")}.${b64u("s")}` }), /^a-[0-9a-f]{24}$/)
  assert.match(uidOf({ refresh: "rt-1" }), /^r-[0-9a-f]{24}$/, "只有 refresh 时用 refresh 派生")
  assert.equal(uidOf({}), "anonymous")
  assert.equal(uidOf(null), "anonymous")
  assert.equal(uidOf(undefined), "anonymous")
})

test("saltFor 稳定且带账号隔离（同 uid 同 salt，不同 uid 不同 salt）", () => {
  const auth = { access: jwtOf({ sub: "user-a" }) }
  assert.equal(saltFor(auth), saltFor({ access: jwtOf({ sub: "user-a" }) }))
  assert.notEqual(saltFor(auth), saltFor({ access: jwtOf({ sub: "user-b" }) }))
  assert.equal(saltFor(auth), uidOf(auth))
  assert.ok(saltFor({ access: "x".repeat(400) }).length <= 128, "salt 截断到 128 字符")
})

// ---------- identityOf ----------

test("identityOf 两次调用完全一致，seed 派生的身份恒为 strong", () => {
  const salt = saltFor({ access: jwtOf({ sub: "user-a" }) })
  const first = identityOf(salt)
  const second = identityOf(salt)
  assert.equal(first.token, second.token, "指纹 token 必须确定性")
  assert.equal(first.fingerprint, second.fingerprint)
  assert.equal(first.quality, "strong", "machineId + uuid 由 seed 派生，非空即 strong")
  assert.equal(first.quality, second.quality)
  assert.equal(first.token, second.token)
})

test("identityOf token 是可解码 payload：v/f/q/c 与桌面同款命名组件", () => {
  const salt = saltFor({ access: "tok-identity" })
  const id = identityOf(salt)
  const payload = JSON.parse(Buffer.from(id.token, "base64url").toString("utf8"))
  assert.equal(payload.v, 1)
  assert.equal(payload.f, id.fingerprint)
  assert.equal(payload.q, id.quality)
  assert.equal(Array.isArray(payload.c), false, "桌面契约里 c 是具名对象，不是数组")
  assert.deepEqual(Object.keys(payload.c).sort(),
    ["hardware_serial", "hardware_uuid", "hostname", "mac", "os_machine", "system_shape"])
  for (const [key, part] of Object.entries(payload.c)) {
    if (key === "mac") {
      assert.ok(Array.isArray(part) && part.length >= 1)
      for (const one of part) assert.match(one, /^[A-Za-z0-9_-]{43}$/)
    } else {
      assert.match(part, /^[A-Za-z0-9_-]{43}$/, `${key} 是 sha256 的 base64url（32 字节）`)
    }
  }
  assert.match(id.fingerprint, /^[A-Za-z0-9_-]{43}$/)
})

test("不同账号身份 token 不同（设备级限流互不串号）", () => {
  const a = identityOf(saltFor({ access: jwtOf({ sub: "user-a" }) }))
  const b = identityOf(saltFor({ access: jwtOf({ sub: "user-b" }) }))
  assert.notEqual(a.token, b.token)
  assert.notEqual(a.fingerprint, b.fingerprint)
  const pa = JSON.parse(Buffer.from(a.token, "base64url").toString("utf8"))
  assert.notEqual(pa.c.os_machine, JSON.parse(Buffer.from(b.token, "base64url").toString("utf8")).c.os_machine)
})

test("snapshotOf 结构与 hmacUuid 形状", () => {
  const snap = snapshotOf("salt-snap")
  for (const key of ["cpu", "machineId", "network", "os", "runtime", "system"]) {
    assert.equal(key in snap, true, `快照必须有 ${key}`)
  }
  assert.equal(typeof snap.cpu.cores, "number")
  assert.equal(typeof snap.cpu.brand, "string")
  assert.equal(snap.os.platform, platform())
  assert.equal(snap.os.arch, arch())
  assert.equal(typeof snap.runtime.memoryBucketGiB, "number")
  assert.equal(Array.isArray(snap.network.macAddresses), true)
  assert.equal(snap.network.macAddresses.length, 2)
  for (const mac of snap.network.macAddresses) assert.match(mac, /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/)
  assert.match(snap.os.hostname, /^freecode-[0-9a-f]{12}$/)
  assert.match(snap.system.serial, /^[0-9A-F]{16}$/)
  assert.match(snap.system.uuid, /^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-8[0-9A-F]{3}-[0-9A-F]{12}$/)
  assert.deepEqual(snapshotOf("salt-snap"), snap, "同 salt 快照必须稳定")
  assert.notDeepEqual(snapshotOf("salt-other").machineId, snap.machineId, "换 salt 必须换哈希")
})

test("hmacUuid 产出 RFC4122 v4 形状的稳定 UUID", () => {
  const a = hmacUuid("seed", "salt")
  assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/)
  assert.equal(a, hmacUuid("seed", "salt"))
  assert.notEqual(a, hmacUuid("seed", "salt-2"))
  assert.notEqual(a, hmacUuid("seed-2", "salt"))
})

// ---------- installationOf ----------

test("installationOf 形如 h1_<64 hex> 且稳定", () => {
  const salt = saltFor({ access: "tok-install" })
  const install = installationOf(salt)
  assert.match(install, /^h1_[0-9a-f]{64}$/)
  assert.equal(install, installationOf(salt))
  assert.notEqual(install, installationOf("other-salt"))
})

// ---------- deviceHeaders ----------

const EXPECTED_FREECODE_HEADERS = [
  "x-freecode-architecture",
  "x-freecode-conversation",
  "x-freecode-conversation-created-at",
  "x-freecode-desktop-funded-catalog",
  "x-freecode-device-label",
  "x-freecode-installation",
  "x-freecode-machine-identity",
  "x-freecode-platform",
  "x-freecode-surface",
  "x-freecode-timezone",
  "x-freecode-version",
]

test("deviceHeaders 必带头清单齐备，且不含未声明的 x-freecode-* 头", () => {
  const auth = { access: "tok-headers" }
  const headers = deviceHeaders({ auth })
  const freecodeKeys = Object.keys(headers).filter((k) => k.startsWith("x-freecode-")).sort()
  assert.deepEqual(freecodeKeys, EXPECTED_FREECODE_HEADERS)
  assert.equal(headers["x-freecode-version"], DEFAULT_CLIENT_VERSION)
  assert.equal(headers["x-freecode-platform"], platform())
  assert.equal(headers["x-freecode-architecture"], arch())
  assert.equal(headers["x-freecode-device-label"], "freecode-magpie")
  assert.equal(headers["x-freecode-timezone"], "Asia/Shanghai")
  assert.equal(headers["x-freecode-surface"], "desktop")
  assert.equal(headers["x-freecode-desktop-funded-catalog"], "1")
})

test("deviceHeaders 的 UA 固定为 opencode/latest/<engine>/cli（上游识别桌面客户端）", () => {
  const headers = deviceHeaders({ auth: { access: "tok" } })
  assert.equal(headers["user-agent"], `opencode/latest/${DEFAULT_ENGINE_VERSION}/cli`)
  assert.equal(headers["user-agent"], "opencode/latest/2.5.1/cli")
  const tuned = deviceHeaders({ auth: { access: "tok" }, versionState: { engineVersion: "9.9.9", clientVersion: "1.2.3-rc.1" } })
  assert.equal(tuned["user-agent"], "opencode/latest/9.9.9/cli")
  assert.equal(tuned["x-freecode-version"], "1.2.3-rc.1", "版本同步后客户端版本头跟着换")
})

test("deviceHeaders 明确不含 x-freecode-inference-progress（上游据此判定非桌面客户端）", () => {
  const headers = deviceHeaders({ auth: { access: "tok" } })
  for (const key of Object.keys(headers)) {
    assert.equal(/inference-progress/i.test(key), false, `多余头 ${key} 会触发 desktop_client_required`)
  }
  assert.equal("x-freecode-inference-progress" in headers, false)
})

test("deviceHeaders 身份头与身份函数同源，并按账号隔离", () => {
  const authA = { access: "tok-a" }
  const authB = { access: "tok-b" }
  const a = deviceHeaders({ auth: authA })
  const b = deviceHeaders({ auth: authB })
  const saltA = saltFor(authA)
  assert.equal(a["x-freecode-installation"], installationOf(saltA))
  assert.equal(a["x-freecode-machine-identity"], identityOf(saltA).token)
  assert.notEqual(a["x-freecode-installation"], b["x-freecode-installation"])
  assert.notEqual(a["x-freecode-machine-identity"], b["x-freecode-machine-identity"])
  assert.equal(
    Object.keys(a).sort().join(","),
    Object.keys(b).sort().join(","),
    "两个账号的头清单必须一致，只允许取值不同",
  )
})

test("conversation 相关头：传入 key 原样回填并记住创建时间", () => {
  const one = deviceHeaders({ auth: { access: "tok" }, conversation: "conv-abc" })
  assert.equal(one["x-freecode-conversation"], "conv-abc")
  const created = one["x-freecode-conversation-created-at"]
  assert.match(created, /^\d{4}-\d{2}-\d{2}T[0-9:.]+Z$/)
  const two = deviceHeaders({ auth: { access: "tok" }, conversation: "conv-abc" })
  assert.equal(two["x-freecode-conversation-created-at"], created, "同一会话必须复用创建时间")
})

test("未给 conversation 时生成 fc- 前缀的随机会话 id", () => {
  const headers = deviceHeaders({ auth: { access: "tok" } })
  assert.match(headers["x-freecode-conversation"], /^fc-[A-Za-z0-9_-]{16}$/)
  const again = deviceHeaders({ auth: { access: "tok" } })
  assert.notEqual(headers["x-freecode-conversation"], again["x-freecode-conversation"], "每次新会话是新 id")
  const explicit = conversationHeaders("fixed")
  assert.equal(explicit["x-freecode-conversation"], "fixed")
})

test("conversationKeyOf 按宿主头优先级取会话键并清洗", () => {
  assert.equal(conversationKeyOf({ "x-magpie-session": "s1", "x-session-id": "s2" }), "s1")
  assert.equal(conversationKeyOf({ "x-session-id": "s2" }), "s2")
  assert.equal(conversationKeyOf({ prompt_cache_key: "p1" }), "p1")
  assert.equal(conversationKeyOf({ "x-freecode-conversation": "c1" }), "c1")
  assert.equal(conversationKeyOf({}), "")
  assert.equal(conversationKeyOf({ "x-session-id": "   " }), "", "纯空白视为没有会话")
  assert.equal(conversationKeyOf({ "x-session-id": "k".repeat(300) }).length, 128, "超长会话键截断")
  assert.equal(conversationKeyOf({ "x-session-id": 42 }), "", "非字符串不采信")
})

test("随机设备种子：同种子稳定、不同种子隔离、无种子仍回落本机标识", () => {
  const seedA = "a".repeat(64)
  const seedB = "b".repeat(64)
  assert.equal(identityOf("u1", seedA).token, identityOf("u1", seedA).token)
  assert.notEqual(identityOf("u1", seedA).token, identityOf("u1", seedB).token)
  assert.notEqual(identityOf("u1", seedA).token, identityOf("u2", seedA).token)
  assert.equal(identityOf("u1").token, identityOf("u1").token, "旧记录无 machineSeed 时沿用本机派生")
})
