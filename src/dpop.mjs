// DPoP (RFC 9449) ES256 proof generation — freecode upstream requires DPoP-bound tokens.
// All crypto uses WebCrypto so the plugin runs identically under Bun and Node 22+.

const enc = new TextEncoder()
const b64u = (bytes) => Buffer.from(bytes).toString("base64url")
const sha256b64u = (text) => crypto.subtle.digest("SHA-256", enc.encode(text)).then(b64u)
const jti = () => b64u(crypto.getRandomValues(new Uint8Array(16)))

export function parseJwk(jwk) {
  if (!jwk) return null
  if (typeof jwk === "string") {
    try { return JSON.parse(jwk) } catch { return null }
  }
  return typeof jwk === "object" ? jwk : null
}

export function publicJwkOf(jwk) {
  const { d, p, q, dp, dq, qi, key_ops, ext, ...pub } = jwk
  return { ...pub, kty: "EC", crv: "P-256" }
}

export async function generateDpopJwk() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"],
  )
  return await crypto.subtle.exportKey("jwk", pair.privateKey)
}

export async function importDpopKey(jwk) {
  const parsed = parseJwk(jwk)
  if (!parsed || parsed.kty !== "EC" || parsed.crv !== "P-256" || !parsed.d) {
    throw new Error("invalid DPoP private JWK")
  }
  return crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: parsed.x, y: parsed.y, d: parsed.d, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  )
}

// RFC 9449 §4.2: htu = URI without query and fragment.
export function htuOf(url) {
  const raw = typeof url === "string" ? url : (url?.href ?? url?.url)
  const u = new URL(raw)
  return `${u.origin}${u.pathname}`
}

function isCryptoKey(value) {
  return !!value && typeof value === "object" &&
    typeof value.algorithm === "object" && typeof value.type === "string" &&
    (value.type === "private" || value.type === "public" || value.type === "secret") &&
    typeof value.usages !== "undefined"
}

async function resolveKey(input) {
  if (isCryptoKey(input)) {
    if (!input.extractable) throw new Error("DPoP CryptoKey must be extractable; pass the private JWK instead")
    const jwk = await crypto.subtle.exportKey("jwk", input)
    return { cryptoKey: input, pub: publicJwkOf(jwk) }
  }
  const parsed = parseJwk(input)
  return { cryptoKey: await importDpopKey(parsed), pub: publicJwkOf(parsed) }
}

export async function createDpopProof({ key, method = "GET", url, accessToken, nonce }) {
  const { cryptoKey, pub } = await resolveKey(key)
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: pub }
  const payload = {
    htm: String(method).toUpperCase(),
    htu: htuOf(url),
    iat: Math.floor(Date.now() / 1000),
    jti: jti(),
  }
  if (accessToken) payload.ath = await sha256b64u(accessToken)
  if (nonce) payload.nonce = String(nonce)
  const signingInput = `${b64u(enc.encode(JSON.stringify(header)))}.${b64u(enc.encode(JSON.stringify(payload)))}`
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, enc.encode(signingInput)))
  return `${signingInput}.${b64u(sig)}`
}

export async function dpopHeaders({ jwk, method, url, accessToken, nonce, extra = {} }) {
  const proof = await createDpopProof({ key: jwk, method, url, accessToken, nonce })
  const headers = { ...extra, dpop: proof }
  if (accessToken) headers.authorization = `DPoP ${accessToken}`
  return headers
}
