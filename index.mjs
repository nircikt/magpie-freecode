// magpie-freecode — clean-room magpie provider for freecode.sh DPoP inference route.

import { createRequire } from "node:module"
import { randomBytes } from "node:crypto"
import {
  PROVIDER, PROVIDER_NAME, ICON, NPM, INFERENCE_BASE, INFERENCE_URL,
  ACCESS_TTL_MS, REFRESH_LEAD_MS, MAX_CONCURRENCY, REFERRAL_URL, withReferral,
  modelsForConfig, modelsForProvider,
} from "./src/constants.mjs"
import { tokenOf } from "./src/client.mjs"
import { generateDpopJwk, parseJwk } from "./src/dpop.mjs"
import { identityOf, installationOf, saltFor, seedOf, uidOf, machineId, desktopIdentityHeaders } from "./src/identity.mjs"
import {
  startDevice, pollDeviceToken, refreshAccessToken, registerDevice,
  syncVersion, versionSnapshot, sleep, startPkce, exchangePkceToken,
} from "./src/oauth.mjs"
import { createRelay } from "./src/relay.mjs"
import { createCatalog, markUnverified } from "./src/catalog.mjs"
import { createUsageReader } from "./src/usage.mjs"
import { jsonError } from "./src/errors.mjs"
import { desktopSessionAvailable, loadDesktopCredential } from "./src/desktop-credential.mjs"
import { desktopMachineIdentity } from "./src/machine-identity.mjs"
import { desktopRelayAlive, desktopRelayConfig, desktopRelayMatchesAuth, createDesktopRelaySender } from "./src/desktop-relay.mjs"
import { _resetCooldowns, activeCooldown, noteCooldown } from "./src/cooldown.mjs"

const VERSION = createRequire(import.meta.url)("./package.json").version

function notSignedIn() {
  return jsonError({
    status: 401, code: "sign_in_required", message: "请先登录 FreeCode",
    headers: { "x-magpie-sign-in": "expired" },
  })
}

function withLock(client, fn) {
  if (client?.auth?.lock) {
    let ran = false
    return client.auth.lock({ path: { id: PROVIDER } }, async (stored) => {
      ran = true
      return fn(stored)
    }).then((value) => ran ? value : fn(undefined))
  }
  return fn(undefined)
}

function importedRecord(value) {
  let j = value
  if (typeof value === "string") {
    try { j = JSON.parse(value) } catch { throw new Error("凭据不是合法 JSON") }
  }
  if (!j || typeof j !== "object") throw new Error("凭据 JSON 为空")
  const access = j.access ?? j.accessToken ?? j.access_token ?? j.key
  const refresh = j.refresh ?? j.refreshToken ?? j.refresh_token
  const dpopJwk = j.dpopJwk ?? j.dpop ?? j.dpopKey
  if (!dpopJwk) throw new Error("凭据缺少 dpopJwk（DPoP 私钥）")
  if (!access && !refresh) throw new Error("凭据缺少 access 或 refreshToken")
  const tokenRecord = { access, refresh: refresh ?? "", expires: Number(j.expires) || Date.now() + ACCESS_TTL_MS, dpopJwk }
  const id = j.uid ?? j.accountId ?? uidOf(tokenRecord)
  const record = {
    access, refresh: refresh ?? "", expires: tokenRecord.expires, dpopJwk,
    uid: id, accountId: id,
    machineSeed: typeof j.machineSeed === "string" && j.machineSeed.length >= 16 ? j.machineSeed : randomBytes(32).toString("hex"),
  }
  if (typeof j.installation === "string" && /^h1_[a-f0-9]{64}$/.test(j.installation)) record.installation = j.installation
  if (typeof j.machineIdentity === "string" && j.machineIdentity.length >= 64) record.machineIdentity = j.machineIdentity
  if (typeof j.desktopTimezone === "string" && j.desktopTimezone.trim()) record.desktopTimezone = j.desktopTimezone.trim()
  return record
}

// Imported credentials are stored by the host as {type:"api", key:"<json>"}.
function parsedAuth(auth) {
  if (!auth || auth.access || auth.refresh) return auth
  if (typeof auth.key === "string" && auth.key.trim().startsWith("{")) {
    try { return importedRecord(auth.key) } catch { return auth }
  }
  return auth
}

export const FreecodePlugin = async (input, options) => {
  const opts = { ...(options ?? {}), ...(input?.options ?? {}) }
  const fetchImpl = typeof opts.fetch === "function" ? opts.fetch : globalThis.fetch
  const versionState = versionSnapshot()
  if (typeof opts.clientVersion === "string" && opts.clientVersion.trim()) versionState.clientVersion = opts.clientVersion.trim()
  if (typeof opts.engineVersion === "string" && opts.engineVersion.trim()) versionState.engineVersion = opts.engineVersion.trim()
  const cacheControl = opts.cacheControl !== false
  const maxConcurrency = Number.isFinite(Number(opts.maxConcurrency)) && Number(opts.maxConcurrency) > 0
    ? Math.floor(Number(opts.maxConcurrency))
    : MAX_CONCURRENCY
  const desktopImpl = opts.desktop ?? {
    available: desktopSessionAvailable,
    load: loadDesktopCredential,
    machineIdentity: desktopMachineIdentity,
  }
  machineId() // prewarm once at load, never block the request hot path (2500ms reg.exe)
  let versionSyncAt = 0
  const ensureVersion = async () => {
    if (Date.now() - versionSyncAt < 30 * 60_000) return
    versionSyncAt = Date.now()
    const fresh = await syncVersion(fetchImpl).catch(() => null)
    if (fresh) {
      versionState.clientVersion = fresh.clientVersion
      versionState.engineVersion = fresh.engineVersion
      versionState.lastSyncAt = Date.now()
    }
  }

  const catalog = createCatalog({ fetchImpl, versionState })
  const usage = createUsageReader({ fetchImpl, versionState })
  const replay = new Map()
  const refreshing = new Map()
  const resolvedTimezone = () => {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone } catch { return "" }
  }
  const validInstallation = (value) => typeof value === "string" && /^h1_[a-f0-9]{64}$/.test(value)
  const resolveMachineIdentity = async (salt, seed) => {
    const fromDesktop = await desktopImpl.machineIdentity().catch(() => "")
    return typeof fromDesktop === "string" && fromDesktop ? fromDesktop : identityOf(salt, seed).token
  }
  const makeRecord = (token, identity = {}) => {
    const record = {
      access: token.access,
      refresh: token.refresh,
      expires: token.expires,
      dpopJwk: token.dpopJwk,
      uid: uidOf(token),
      accountId: uidOf(token),
      machineSeed: randomBytes(32).toString("hex"),
    }
    if (identity.installation) record.installation = identity.installation
    if (identity.machineIdentity) record.machineIdentity = identity.machineIdentity
    if (identity.timezone) record.desktopTimezone = identity.timezone
    return record
  }
  // 复用已存凭据里的安装 ID / 机器指纹，旧记录缺失时按账号盐派生。
  const identityHeadersFor = async (auth) => {
    const salt = saltFor(auth)
    const installation = validInstallation(auth?.installation) ? auth.installation : installationOf(salt)
    const machineIdentity = typeof auth?.machineIdentity === "string" && auth.machineIdentity.length >= 64
      ? auth.machineIdentity
      : await resolveMachineIdentity(salt, seedOf(auth))
    const timezone = auth?.desktopTimezone || resolvedTimezone()
    return {
      headers: desktopIdentityHeaders({ versionState, installation, machineIdentity, timezone }),
      installation, machineIdentity, timezone,
    }
  }
  // 设备码 / PKCE 登录时尚无令牌，用一次性安装盐生成身份并写入记录，后续 refresh 复用同一身份。
  const freshLoginIdentity = async () => {
    const salt = randomBytes(16).toString("hex")
    const installation = installationOf(salt)
    const machineIdentity = await resolveMachineIdentity(salt, seedOf(null))
    const timezone = resolvedTimezone()
    return {
      headers: desktopIdentityHeaders({ versionState, installation, machineIdentity, timezone }),
      installation, machineIdentity, timezone,
    }
  }

  return {
    config: async (cfg) => {
      if (cfg == null || typeof cfg !== "object") return
      cfg.provider ??= {}
      const p = (cfg.provider[PROVIDER] ??= {})
      p.name ??= PROVIDER_NAME
      p.npm ??= NPM
      p.api ??= INFERENCE_BASE
      p.models = { ...modelsForConfig(), ...(p.models ?? {}) }
    },

    auth: {
      provider: PROVIDER,
      icon: ICON,
      maxConcurrency,
      refreshLead: REFRESH_LEAD_MS,

      methods: [
        {
          type: "oauth",
          label: "自动读取 FreeCode Desktop 登录态",
          async authorize() {
            if (!desktopImpl.available()) {
              return {
                type: "failed",
                error: "未检测到 FreeCode Desktop 登录态，请先在桌面端登录，或改用浏览器登录",
              }
            }
            return {
              method: "auto",
              instructions: "检测到 FreeCode Desktop 登录态，正在自动读取并续期…",
              callback: async (_code, cbOpts = {}) => {
                try {
                  const cred = await desktopImpl.load()
                  const jwk = parseJwk(cred.dpopJwk)
                  const salt = saltFor(cred)
                  const installation = validInstallation(cred.installation) ? cred.installation : installationOf(salt)
                  const machineIdentity = await resolveMachineIdentity(salt, seedOf(cred))
                  const timezone = resolvedTimezone()
                  const headers = desktopIdentityHeaders({ versionState, installation, machineIdentity, timezone })
                  const fresh = await refreshAccessToken(fetchImpl, cred.refresh, jwk, { headers })
                  const synced = await syncVersion(fetchImpl).catch(() => null)
                  if (synced) {
                    versionState.clientVersion = synced.clientVersion
                    versionState.engineVersion = synced.engineVersion
                    versionState.lastSyncAt = Date.now()
                  }
                  const record = makeRecord({ ...fresh, dpopJwk: jwk }, { installation, machineIdentity, timezone })
                  record.desktop = true
                  await registerDevice(fetchImpl, { auth: record, versionState }).catch(() => null)
                  return { ...record, type: "success" }
                } catch (err) {
                  return { type: "failed", error: String(err?.message ?? err).slice(0, 500) }
                }
              },
            }
          },
        },
        {
          type: "oauth",
          label: "使用浏览器设备码登录 FreeCode",
          async authorize(_inputs, { signal } = {}) {
            ensureVersion()
            const ident = await freshLoginIdentity()
            const flow = startDevice(fetchImpl, { headers: ident.headers })
            flow.catch(() => {})
            const quick = await Promise.race([
              flow.then((f) => f).catch(() => null),
              sleep(3000, signal).then(() => null),
            ])
            return {
              url: quick?.completeUri ?? withReferral("https://freecode.sh/activate"),
              method: "auto",
              instructions: quick?.userCode
                ? `在浏览器打开授权页并确认设备码 ${quick.userCode}（链接：${quick.completeUri}）。新用户注册走邀请链接：${REFERRAL_URL}`
                : `设备码生成中，请重试登录；或打开 ${REFERRAL_URL} 登录/注册`,
              callback: async (_code, cbOpts = {}) => {
                try {
                  const flowInfo = await flow
                  const token = await pollDeviceToken(fetchImpl, flowInfo, {
                    signal: cbOpts?.signal ?? signal,
                    headers: ident.headers,
                  })
                  const record = makeRecord(token, ident)
                  await registerDevice(fetchImpl, { auth: record, versionState })
                  return { ...record, type: "success" }
                } catch (err) {
                  return { type: "failed", error: String(err?.message ?? err).slice(0, 500) }
                }
              },
            }
          },
        },
        {
          type: "oauth",
          label: "浏览器登录 FreeCode（PKCE 本机回调）",
          async authorize(_inputs, { signal } = {}) {
            ensureVersion()
            const flow = await startPkce()
            const ident = await freshLoginIdentity()
            return {
              url: flow.url,
              method: "auto",
              instructions: "已在浏览器打开 FreeCode 授权页；确认授权后本机回调会自动完成登录。",
              callback: async (_code, cbOpts = {}) => {
                try {
                  const code = await flow.waitCode(cbOpts?.signal ?? signal)
                  const token = await exchangePkceToken(fetchImpl, flow, code, null, { headers: ident.headers })
                  const record = makeRecord(token, ident)
                  await registerDevice(fetchImpl, { auth: record, versionState })
                  return { ...record, type: "success" }
                } catch (err) {
                  return { type: "failed", error: String(err?.message ?? err).slice(0, 500) }
                } finally {
                  flow.close()
                }
              },
            }
          },
        },
        {
          type: "api",
          label: "导入已有 FreeCode 凭据（JSON）",
          prompts: [
            {
              key: "payload",
              type: "text",
              message: "粘贴 FreeCode 凭据 JSON（access/refreshToken + dpopJwk，可选 machineSeed）",
            },
          ],
          async authorize(inputs) {
            try {
              const record = importedRecord(inputs?.payload ?? inputs?.key ?? inputs)
              return { type: "success", key: JSON.stringify(record) }
            } catch (err) {
              return { type: "failed", error: String(err?.message ?? err).slice(0, 300) }
            }
          },
        },
      ],

      async loader(getAuth) {
        if (typeof getAuth !== "function") {
          return { baseURL: INFERENCE_BASE, headers: { "user-agent": `opencode/latest/${versionState.engineVersion}/cli` }, fetch: notSignedIn }
        }
        const auth = parsedAuth(await getAuth())
        const base = {
          baseURL: INFERENCE_BASE,
          headers: { "user-agent": `opencode/latest/${versionState.engineVersion}/cli` },
        }
        if (!tokenOf(auth) || !parseJwk(auth?.dpopJwk)) return { ...base, fetch: notSignedIn }
        let send = null
        const relayConfig = desktopRelayConfig()
        if (relayConfig && await desktopRelayMatchesAuth(auth) && await desktopRelayAlive(relayConfig, fetchImpl)) {
          const relaySend = createDesktopRelaySender(relayConfig, fetchImpl)
          send = async (payload) => {
            const res = await relaySend(payload)
            if (res.status !== 401) return res
            const rotated = desktopRelayConfig()
            if (!rotated || rotated.key === relayConfig.key || !await desktopRelayAlive(rotated, fetchImpl)) return res
            return createDesktopRelaySender(rotated, fetchImpl)(payload)
          }
        }
        const relay = createRelay({
          fetchImpl, getAuth: async () => parsedAuth(await getAuth()), versionState, send,
          options: { cacheControl, cooldown: true, concurrency: true, maxConcurrency },
        })
        return { ...base, fetch: relay }
      },

      async refresh(auth, provider) {
        auth = parsedAuth(auth)
        if (!auth?.refresh) return
        const jwk = parseJwk(auth.dpopJwk)
        if (!jwk) return
        // 宿主 keyFor(PROVIDER) 会映射到当前账号的真实 account key，与宿主自身
        // renewLocked 共用同一把跨进程续期锁；写 provider#uid 会另开一把锁导致抢锁与重复消费。
        return withLock(input?.client, async (stored) => {
          if (stored?.refresh && auth.refresh && stored.refresh !== auth.refresh) return stored
          const token = auth.refresh
          const cached = replay.get(token)
          if (cached && Date.now() - cached.at < 60_000) return cached.value
          const inflight = refreshing.get(token)
          if (inflight) return inflight
          const work = (async () => {
            try {
              const ident = await identityHeadersFor(auth)
              const fresh = await refreshAccessToken(fetchImpl, token, jwk, { headers: ident.headers })
              const result = { ...fresh }
              replay.set(token, { at: Date.now(), value: result })
              if (replay.size > 128) replay.delete(replay.keys().next().value)
              // The refresh token is already consumed upstream; never discard the fresh access.
              await registerDevice(fetchImpl, { auth: { ...auth, ...result }, versionState }).catch(() => null)
              return result
            } catch (err) {
              if (err?.signIn === "expired") throw Object.assign(new Error("FreeCode 登录已过期，请重新登录"), { signIn: "expired" })
              return
            }
          })().finally(() => { refreshing.delete(token) })
          refreshing.set(token, work)
          return work
        })
      },

      async usage(getAuth, _provider, opts = {}) {
        if (typeof getAuth !== "function") return { signIn: "kept", windows: [] }
        return usage.read(async () => parsedAuth(await getAuth()), opts)
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, ctx = {}) {
        const auth = parsedAuth(ctx?.auth)
        if (auth && tokenOf(auth)) {
          return catalog.read(async () => auth, ctx)
        }
        return markUnverified(modelsForProvider())
      },
    },

    _internal: {
      PROVIDER, PROVIDER_NAME, VERSION, NPM, INFERENCE_URL,
      modelsForConfig, modelsForProvider, tokenOf, notSignedIn,
      generateDpopJwk, identityOf, installationOf, saltFor, uidOf, desktopIdentityHeaders,
      startDevice, pollDeviceToken, refreshAccessToken, registerDevice, syncVersion,
      versionSnapshot,
      startPkce, exchangePkceToken, importedRecord, parsedAuth,
      activeCooldown, noteCooldown, _resetCooldowns,
    },
  }
}
