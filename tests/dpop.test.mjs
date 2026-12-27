// DPoP (RFC 9449) proof generation — real source, hermetic (no network).
// Proxy env is cleared so an inherited corporate/local proxy can never leak in.

for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"

import {
  createDpopProof, dpopHeaders, generateDpopJwk, htuOf, importDpopKey, parseJwk, publicJwkOf,
} from "../src/dpop.mjs"

const enc = new TextEncoder()
const decodeSeg = (seg) => JSON.parse(Buffer.from(seg, "base64url").toString("utf8"))
const athOf = (token) => createHash("sha256").update(token).digest("base64url")

function splitProof(proof) {
  const [h, p, s] = String(proof).split(".")
  assert.equal([h, p, s].filter(Boolean).length, 3, "proof 必须是三段 JWS compact 序列化")
  return { header: decodeSeg(h), payload: decodeSeg(p), signature: s, signingInput: `${h}.${p}` }
}

async function verifyProof(proof, headerJwk) {
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: headerJwk.kty, crv: headerJwk.crv, x: headerJwk.x, y: headerJwk.y, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  )
  const { signature, signingInput } = splitProof(proof)
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    Buffer.from(signature, "base64url"),
    enc.encode(signingInput),
  )
}

const apiUrl = "https://api.freecode.sh/api/workspace/inference/v1/messages?beta=1#frag"

test("generateDpopJwk 产出可导出的 P-256 私钥 JWK", async () => {
  const jwk = await generateDpopJwk()
  assert.equal(jwk.kty, "EC")
  assert.equal(jwk.crv, "P-256")
  assert.equal(typeof jwk.x, "string")
  assert.equal(typeof jwk.y, "string")
  assert.equal(typeof jwk.d, "string", "私钥必须带 d")
  assert.ok(jwk.x.length >= 40 && jwk.d.length >= 40)
  // 导出的 JWK 必须能被 WebCrypto 复用（证明 x/y/d 自洽）
  const key = await importDpopKey(jwk)
  assert.equal(key.type, "private")
})

test("importDpopKey 拒绝非 EC / 缺 d 的 JWK", async () => {
  await assert.rejects(() => importDpopKey(null), /invalid DPoP private JWK/)
  await assert.rejects(() => importDpopKey({ kty: "RSA", crv: "P-256", d: "x" }), /invalid DPoP private JWK/)
  await assert.rejects(() => importDpopKey({ kty: "EC", crv: "P-384", d: "x" }), /invalid DPoP private JWK/)
  const pubOnly = publicJwkOf(await generateDpopJwk())
  await assert.rejects(() => importDpopKey(pubOnly), /invalid DPoP private JWK/, "只有公钥不能签名")
})

test("parseJwk 接受对象/字符串，脏输入返回 null", () => {
  assert.equal(parseJwk(null), null)
  assert.equal(parseJwk(undefined), null)
  assert.equal(parseJwk("not json"), null)
  assert.equal(parseJwk(42), null)
  const obj = { kty: "EC", crv: "P-256", x: "a", y: "b" }
  assert.deepEqual(parseJwk(obj), obj)
  assert.deepEqual(parseJwk(JSON.stringify(obj)), obj, "序列化后的 JWK 也要能解析")
})

test("publicJwkOf 剥掉全部私钥材料并锁定 kty/crv", async () => {
  const priv = await generateDpopJwk()
  const pub = publicJwkOf({ ...priv, key_ops: ["sign"], ext: true })
  assert.deepEqual(Object.keys(pub).sort(), ["crv", "kty", "x", "y"])
  assert.equal(pub.kty, "EC")
  assert.equal(pub.crv, "P-256")
  assert.equal(pub.x, priv.x)
  assert.equal(pub.y, priv.y)
})

test("htuOf 去掉 query 与 fragment（RFC 9449 §4.2）", () => {
  assert.equal(htuOf(apiUrl), "https://api.freecode.sh/api/workspace/inference/v1/messages")
  assert.equal(htuOf("https://auth.freecode.sh/api/auth/oauth2/token?x=1"), "https://auth.freecode.sh/api/auth/oauth2/token")
  assert.equal(htuOf({ url: apiUrl }), "https://api.freecode.sh/api/workspace/inference/v1/messages")
})

test("createDpopProof 头：typ=dpop+jwt / alg=ES256 / 内嵌公钥 JWK", async () => {
  const jwk = await generateDpopJwk()
  const proof = await createDpopProof({ key: jwk, method: "POST", url: apiUrl, accessToken: "acc-1" })
  const { header } = splitProof(proof)
  assert.equal(header.typ, "dpop+jwt")
  assert.equal(header.alg, "ES256")
  assert.equal(header.jwk.kty, "EC")
  assert.equal(header.jwk.crv, "P-256")
  assert.equal(header.jwk.x, jwk.x, "头里的公钥必须与签名密钥同源")
  assert.equal(header.jwk.y, jwk.y)
  assert.equal("d" in header.jwk, false, "公钥 JWK 绝不能带私钥 d")
  assert.equal(header.jwk.kty, "EC")
})

test("createDpopProof 声明：htm/htu/iat/jti 与 ath=sha256(access) base64url", async () => {
  const jwk = await generateDpopJwk()
  const before = Math.floor(Date.now() / 1000)
  const proof = await createDpopProof({ key: jwk, method: "post", url: apiUrl, accessToken: "acc-1" })
  const after = Math.floor(Date.now() / 1000)
  const { payload } = splitProof(proof)
  assert.equal(payload.htm, "POST", "htm 必须大写方法名")
  assert.equal(payload.htu, "https://api.freecode.sh/api/workspace/inference/v1/messages", "htu 不带 query/fragment")
  assert.ok(payload.iat >= before && payload.iat <= after, `iat 必须是当前秒级时间戳（${payload.iat}）`)
  assert.equal(typeof payload.jti, "string")
  assert.equal(payload.jti.length, 22, "jti = 16 字节 base64url")
  assert.match(payload.jti, /^[A-Za-z0-9_-]+$/)
  assert.equal(payload.ath, athOf("acc-1"), "ath 必须等于 sha256(accessToken) 的 base64url")
  assert.notEqual(payload.ath, "acc-1", "绝不能把明文 token 塞进证明")
})

test("createDpopProof 无 access token 时不带 ath；带 nonce 时回填", async () => {
  const jwk = await generateDpopJwk()
  const noToken = splitProof(await createDpopProof({ key: jwk, method: "GET", url: apiUrl })).payload
  assert.equal("ath" in noToken, false, "设备码换 token 阶段没有 access token，不能凭空造 ath")
  assert.equal("nonce" in noToken, false)
  assert.equal(noToken.htm, "GET")
  const withNonce = splitProof(await createDpopProof({ key: jwk, method: "GET", url: apiUrl, nonce: "n-9" })).payload
  assert.equal(withNonce.nonce, "n-9")
})

test("ES256 签名可用头内公钥 verify；篡改载荷必失败", async () => {
  const jwk = await generateDpopJwk()
  const proof = await createDpopProof({ key: jwk, method: "POST", url: apiUrl, accessToken: "acc-1" })
  const { header } = splitProof(proof)
  assert.equal(await verifyProof(proof, header.jwk), true)

  const [h, p, s] = proof.split(".")
  const tamperedPayload = Buffer.from(
    JSON.stringify({ ...splitProof(proof).payload, htu: "https://evil.example/messages" }),
  ).toString("base64url")
  assert.equal(await verifyProof(`${h}.${tamperedPayload}.${s}`, header.jwk), false, "改载荷必须验签失败")
  assert.equal(await verifyProof(proof, publicJwkOf(await generateDpopJwk())), false, "换公钥必须验签失败")
})

test("jti 每次唯一（防重放）", async () => {
  const jwk = await generateDpopJwk()
  const a = splitProof(await createDpopProof({ key: jwk, method: "POST", url: apiUrl })).payload
  const b = splitProof(await createDpopProof({ key: jwk, method: "POST", url: apiUrl })).payload
  assert.notEqual(a.jti, b.jti)
  assert.equal(a.htu, b.htu)
})

// 注意：createDpopProof 的 CryptoKey 分支判据是 key?.type === "crypto"，而 WebCrypto CryptoKey
// 的 .type 是 "private"/"public"，该分支恒不成立——传 CryptoKey 会落到 importDpopKey 并抛
// invalid DPoP private JWK。插件内所有调用点都传 JWK，故此处只固化「JWK 入参」这条真实契约。
test("createDpopProof 以 JWK 为唯一入参形态（生产路径）", async () => {
  const jwk = await generateDpopJwk()
  const fromObject = await createDpopProof({ key: jwk, method: "POST", url: apiUrl })
  const fromString = await createDpopProof({ key: JSON.stringify(jwk), method: "POST", url: apiUrl })
  for (const proof of [fromObject, fromString]) {
    const { header, payload } = splitProof(proof)
    assert.equal(payload.htm, "POST")
    assert.equal(header.jwk.x, jwk.x)
    assert.equal(await verifyProof(proof, header.jwk), true)
  }
})

test("dpopHeaders 组出 DPoP 授权 + 透传 extra", async () => {
  const jwk = await generateDpopJwk()
  const headers = await dpopHeaders({
    jwk, method: "POST", url: apiUrl, accessToken: "acc-9",
    extra: { accept: "application/json", "content-type": "application/json" },
  })
  assert.equal(headers.authorization, "DPoP acc-9", "scheme 必须是 DPoP，不是 Bearer")
  assert.equal(headers.accept, "application/json")
  assert.equal(headers["content-type"], "application/json")
  assert.equal(typeof headers.dpop, "string")
  const { header, payload } = splitProof(headers.dpop)
  assert.equal(header.typ, "dpop+jwt")
  assert.equal(payload.ath, athOf("acc-9"))
  assert.equal(payload.htu, "https://api.freecode.sh/api/workspace/inference/v1/messages")
})

test("dpopHeaders 无 token 时不留 authorization 头", async () => {
  const jwk = await generateDpopJwk()
  const headers = await dpopHeaders({ jwk, method: "GET", url: apiUrl })
  assert.equal("authorization" in headers, false)
  assert.equal(typeof headers.dpop, "string")
})
