import test from "node:test"
import assert from "node:assert/strict"
import { join } from "node:path"
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import {
  desktopRelayConfig, desktopRelayConversation, desktopRelayAlive, desktopRelayMatchesAuth, createDesktopRelaySender,
} from "../src/desktop-relay.mjs"
import { createRelay } from "../src/relay.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"

const FAKE_KEY = "relay-key-fake-0001"

function makeReader(cfg) {
  return (p) => {
    if (p === join("/fake", "config", "opencode", "opencode.json")) return JSON.stringify(cfg)
    throw new Error("missing " + p)
  }
}

test("desktopRelayConfig 读取 plugins.options 与 providers.settings，拒绝外网地址", () => {
  const cfg = {
    plugins: [{ options: { relayOrigin: "http://127.0.0.1:51949", relayKey: FAKE_KEY } }],
    providers: { freecode: { settings: { baseURL: "http://127.0.0.1:51949/v1", apiKey: FAKE_KEY } } },
  }
  const r = desktopRelayConfig({ env: { FREECODE_HOME: "/fake" }, home: "/unused", readFile: makeReader(cfg) })
  assert.equal(r.origin, "http://127.0.0.1:51949")
  assert.equal(r.key, FAKE_KEY)
  const fallback = desktopRelayConfig({
    env: { FREECODE_HOME: "/fake" }, home: "/unused",
    readFile: makeReader({ providers: { freecode: { settings: { baseURL: "http://127.0.0.1:8000/v1/", apiKey: FAKE_KEY } } } }),
  })
  assert.equal(fallback.origin, "http://127.0.0.1:8000")
  assert.equal(desktopRelayConfig({ env: { FREECODE_HOME: "/fake" }, home: "/unused", readFile: makeReader({}) }), null)
  assert.equal(desktopRelayConfig({
    env: { FREECODE_HOME: "/fake" }, home: "/unused",
    readFile: makeReader({ plugins: [{ options: { relayOrigin: "http://evil.example:80", relayKey: FAKE_KEY } }] }),
  }), null)
})

test("desktopRelayConversation 生成上游要求的 ses_ 会话 ID", () => {
  for (const seed of ["conv-seedabc", "a".repeat(300)]) {
    const id = desktopRelayConversation(seed)
    assert.match(id, /^ses_[a-z0-9]{24}$/)
    assert.equal(id, desktopRelayConversation(seed))
  }
  assert.match(desktopRelayConversation(""), /^ses_[a-z0-9]{24}$/)
  assert.notEqual(desktopRelayConversation("a"), desktopRelayConversation("b"))
})

test("desktopRelayAlive 只接受 200，异常视为离线", async () => {
  const cfg = { origin: "http://127.0.0.1:51949", key: FAKE_KEY }
  assert.equal(await desktopRelayAlive(cfg, async () => new Response(null, { status: 200 })), true)
  assert.equal(await desktopRelayAlive(cfg, async () => new Response(null, { status: 401 })), false)
  assert.equal(await desktopRelayAlive(cfg, async () => { throw new Error("refused") }), false)
  assert.equal(await desktopRelayAlive(null, async () => new Response(null, { status: 200 })), false)
})

test("desktopRelayMatchesAuth 按桌面 engine-owner 账号 UID 或 DPoP 公钥绑定，缺公钥直接拒绝", async () => {
  assert.equal(await desktopRelayMatchesAuth(null), false)
  assert.equal(await desktopRelayMatchesAuth({ key: "tok" }), false)
  assert.equal(await desktopRelayMatchesAuth({ desktop: true }), true)
  const jwk = generateDpopJwk()
  assert.equal(await desktopRelayMatchesAuth({ dpopJwk: jwk }), false)
  const tempHome = mkdtempSync(join(tmpdir(), "fc-relay-bind-"))
  const prev = process.env.FREECODE_HOME
  try {
    process.env.FREECODE_HOME = tempHome
    mkdirSync(join(tempHome, "config", "opencode"), { recursive: true })
    writeFileSync(join(tempHome, "engine-owner.json"), JSON.stringify({ subject: "acct-42" }))
    assert.equal(await desktopRelayMatchesAuth({ uid: "acct-42" }), true)
    assert.equal(await desktopRelayMatchesAuth({ uid: "acct-other" }), false)
  } finally {
    if (prev === undefined) delete process.env.FREECODE_HOME
    else process.env.FREECODE_HOME = prev
    rmSync(tempHome, { recursive: true, force: true })
  }
})

test("createDesktopRelaySender 清除 DPoP/上游头并改用本地中继身份头", async () => {
  let seen
  const sender = createDesktopRelaySender({ origin: "http://127.0.0.1:51949", key: FAKE_KEY }, async (url, init) => {
    seen = { url, init }
    return new Response("ok", { status: 200 })
  })
  const relay = createRelay({
    fetchImpl: async () => { throw new Error("should not be called") },
    getAuth: async () => ({ key: "tok", dpopJwk: generateDpopJwk(), uid: "u" }),
    versionState: { clientVersion: "0.1.0", engineVersion: "2.5.1" },
    send: sender,
  })
  const res = await relay("https://api.freecode.sh/api/workspace/inference/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-magpie-session": "chat-42",
      "x-freecode-surface": "desktop",
      "x-freecode-conversation": "fc-old",
      "origin": "https://magpie.local",
      "authorization": "stale-bearer-token",
    },
    body: JSON.stringify({ model: "free", max_tokens: 16, messages: [{ role: "user", content: "ping" }] }),
  })
  assert.equal(res.status, 200)
  assert.equal(seen.url, "http://127.0.0.1:51949/v1/messages")
  assert.equal(seen.init.method, "POST")
  assert.equal(seen.init.headers.authorization, "Bearer " + FAKE_KEY)
  assert.match(seen.init.headers["x-freecode-conversation"], /^ses_[a-z0-9]{24}$/)
  assert.equal(seen.init.headers["user-agent"], "opencode/latest/2.5.1/desktop")
  assert.equal(seen.init.headers.origin, undefined)
  assert.equal(seen.init.headers["x-freecode-surface"], undefined)
  assert.equal(seen.init.headers.dpop, undefined)
  assert.equal(JSON.parse(seen.init.body).model, "free")
})

test("自定义 send 模式不对 403 触发直连上游自愈重试", async () => {
  let calls = 0
  const relay = createRelay({
    fetchImpl: async () => { calls++; throw new Error("upstream should not be called") },
    getAuth: async () => ({ key: "tok", dpopJwk: generateDpopJwk(), uid: "u" }),
    versionState: { clientVersion: "0.1.0", engineVersion: "2.5.1" },
    send: async () => {
      calls++
      return new Response(JSON.stringify({ error: { code: "desktop_client_required", message: "blocked" } }), { status: 403 })
    },
  })
  const res = await relay("https://api.freecode.sh/api/workspace/inference/v1/messages", {
    method: "POST", body: JSON.stringify({ model: "free", max_tokens: 16 }),
  })
  assert.equal(res.status, 403)
  assert.equal(calls, 1)
})
