// 设备硬件证明：403 desktop_client_required 触发一次证明后重试，以及 poll 无 checkId 的幂等处理。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"

import { INFERENCE_URL } from "../src/constants.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import { createRelay } from "../src/relay.mjs"
import { ensureDeviceAttestation, _resetAttestationCaches } from "../src/attestation.mjs"

const jwk = await generateDpopJwk()
const jsonRes = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } })
const state = () => ({ clientVersion: "0.1.0-rc.2045", engineVersion: "2.5.1", lastSyncAt: 0 })

test("403 desktop_client_required：完成设备证明后重试推理成功", async () => {
  let inferenceCalls = 0
  let attestCalls = 0
  const fetchImpl = async (url) => {
    if (String(url) !== INFERENCE_URL) return jsonRes({ clientVersion: "0.1.0-rc.2045", version: "0.1.0-rc.2045" })
    if (String(url).includes("/v1/alpha/device-attestation/")) {
      attestCalls += 1
      return jsonRes({ checkId: null })
    }
    inferenceCalls += 1
    if (inferenceCalls === 1) {
      return jsonRes({ error: { code: "desktop_client_required", message: "Open the latest Freecode Desktop app" } }, 403)
    }
    return jsonRes({ id: "msg-ok" })
  }
  const relay = createRelay({
    fetchImpl,
    getAuth: async () => ({ key: "tok-att", dpopJwk: jwk, uid: "u-att" }),
    versionState: state(),
    attest: async () => { attestCalls += 1; return true },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 200)
  assert.equal((await res.json()).id, "msg-ok")
  assert.equal(inferenceCalls, 2)
  assert.equal(attestCalls, 1)
})

test("403 desktop_client_required：证明失败时原样映射 403 且只尝试一次", async () => {
  let inferenceCalls = 0
  let attestCalls = 0
  const fetchImpl = async (url) => {
    if (String(url) !== INFERENCE_URL) return jsonRes({ clientVersion: "0.1.0-rc.2045", version: "0.1.0-rc.2045" })
    inferenceCalls += 1
    return jsonRes({ error: { code: "desktop_client_required", message: "Open the latest Freecode Desktop app" } }, 403)
  }
  const relay = createRelay({
    fetchImpl,
    getAuth: async () => ({ key: "tok-att-fail", dpopJwk: jwk, uid: "u-att-fail" }),
    versionState: state(),
    attest: async () => { attestCalls += 1; return false },
  })
  const res = await relay(INFERENCE_URL, { method: "POST", body: "{}" })
  assert.equal(res.status, 403)
  assert.equal(res.headers.get("x-magpie-sign-in"), "kept")
  assert.equal((await res.json()).error.code, "desktop_client_required")
  assert.equal(inferenceCalls, 1)
  assert.equal(attestCalls, 1)
})

test("ensureDeviceAttestation：poll 无 checkId 时返回 false 并缓存失败，避免轮询风暴", async () => {
  let calls = 0
  const fake = async (url, init) => {
    calls += 1
    assert.match(String(url), /\/v1\/alpha\/device-attestation\/poll$/)
    assert.equal(init.headers["x-freecode-analytics-subject"], "u-poll")
    assert.ok(init.headers.dpop)
    return jsonRes({ checkId: null })
  }
  const auth = { key: "tok-poll", dpopJwk: jwk, uid: "u-poll" }
  _resetAttestationCaches()
  assert.equal(await ensureDeviceAttestation(fake, { auth, versionState: state() }), false)
  assert.equal(await ensureDeviceAttestation(fake, { auth, versionState: state() }), false)
  assert.equal(calls, 1)
  assert.equal(await ensureDeviceAttestation(fake, { auth, versionState: state() }, { force: true }), false)
  assert.equal(calls, 2)
})

test("ensureDeviceAttestation：poll 429 时限流退避，避免重复打上游", async () => {
  let calls = 0
  const fake = async () => {
    calls += 1
    return jsonRes({ error: "rate_limited" }, 429)
  }
  const auth = { key: "tok-rate", dpopJwk: jwk, uid: "u-rate" }
  _resetAttestationCaches()
  assert.equal(await ensureDeviceAttestation(fake, { auth, versionState: state() }), false)
  assert.equal(await ensureDeviceAttestation(fake, { auth, versionState: state() }), false)
  assert.equal(calls, 1)
})
