// magpie-freecode — clean-room magpie provider for freecode.sh DPoP inference route.

import { createRequire } from "node:module"
import { randomBytes } from "node:crypto"
import {
  PROVIDER, PROVIDER_NAME, ICON, NPM, INFERENCE_BASE, INFERENCE_URL,
  ACCESS_TTL_MS, REFRESH_LEAD_MS, MAX_CONCURRENCY,
  modelsForConfig, modelsForProvider,
} from "./src/constants.mjs"
import { tokenOf } from "./src/client.mjs"
import { generateDpopJwk, parseJwk } from "./src/dpop.mjs"
import { identityOf, installationOf, saltFor, uidOf, machineId } from "./src/identity.mjs"
import {
  startDevice, pollDeviceToken, refreshAccessToken, registerDevice,
  syncVersion, versionSnapshot, sleep,
} from "./src/oauth.mjs"
import { createRelay } from "./src/relay.mjs"
import { createCatalog } from "./src/catalog.mjs"
import { createUsageReader } from "./src/usage.mjs"
import { jsonError } from "./src/errors.mjs"

const VERSION = createRequire(import.meta.url)("./package.json").version

function notSignedIn() {
  return jsonError({
    status: 401, code: "sign_in_required", message: "请先登录 FreeCode",
    headers: { "x-magpie-sign-in": "expired" },
  })
}

function withLock(client, lockArg, fn) {
  if (client?.auth?.lock) return client.auth.lock(lockArg, fn)
  return fn(undefined)
}

export const FreecodePlugin = async (input, options) => {
  const fetchImpl = typeof options?.fetch === "function" ? options.fetch : globalThis.fetch
  const versionState = versionSnapshot()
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
      maxConcurrency: MAX_CONCURRENCY,
      refreshLead: REFRESH_LEAD_MS,

      methods: [
        {
          type: "oauth",
          label: "使用浏览器设备码登录 FreeCode",
          async authorize(_inputs, { signal } = {}) {
            ensureVersion()
            const flow = startDevice(fetchImpl)
            flow.catch(() => {})
            const quick = await Promise.race([
              flow.then((f) => f).catch(() => null),
              sleep(3000, signal).then(() => null),
            ])
            return {
              url: quick?.completeUri ?? "https://freecode.sh/activate",
              method: "auto",
              instructions: quick?.userCode
                ? `在浏览器打开授权页并确认设备码 ${quick.userCode}（链接：${quick.completeUri}）`
                : "设备码生成中，请重试登录；或在浏览器打开 freecode.sh/activate",
              callback: async (_code, cbOpts = {}) => {
                try {
                  const flowInfo = await flow
                  const token = await pollDeviceToken(fetchImpl, flowInfo, {
                    signal: cbOpts?.signal ?? signal,
                  })
                  const record = {
                    access: token.access,
                    refresh: token.refresh,
                    expires: token.expires,
                    dpopJwk: token.dpopJwk,
                    uid: uidOf(token),
                    accountId: uidOf(token),
                    machineSeed: randomBytes(32).toString("hex"),
                  }
                  await registerDevice(fetchImpl, { auth: record, versionState })
                  return { ...record, type: "success" }
                } catch (err) {
                  return { type: "failed", error: String(err?.message ?? err).slice(0, 500) }
                }
              },
            }
          },
        },
      ],

      async loader(getAuth) {
        if (typeof getAuth !== "function") {
          return { baseURL: INFERENCE_BASE, headers: { "user-agent": `opencode/latest/${versionState.engineVersion}/cli` }, fetch: notSignedIn }
        }
        const auth = await getAuth()
        const base = {
          baseURL: INFERENCE_BASE,
          headers: { "user-agent": `opencode/latest/${versionState.engineVersion}/cli` },
        }
        if (!tokenOf(auth) || !parseJwk(auth?.dpopJwk)) return { ...base, fetch: notSignedIn }
        const relay = createRelay({ fetchImpl, getAuth, versionState })
        return { ...base, fetch: relay }
      },

      async refresh(auth, provider) {
        if (!auth?.refresh) return
        const jwk = parseJwk(auth.dpopJwk)
        if (!jwk) return
        const accountPath = `${PROVIDER}#${auth.uid ?? auth.accountId ?? "default"}`
        return withLock(input?.client, { path: { id: accountPath } }, async (stored) => {
          if (stored?.refresh && auth.refresh && stored.refresh !== auth.refresh) return stored
          const token = auth.refresh
          const cached = replay.get(token)
          if (cached && Date.now() - cached.at < 60_000) return cached.value
          try {
            const fresh = await refreshAccessToken(fetchImpl, token, jwk)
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
        })
      },

      async usage(getAuth, _provider, opts = {}) {
        if (typeof getAuth !== "function") return { signIn: "kept", windows: [] }
        return usage.read(getAuth, opts)
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, ctx = {}) {
        const auth = ctx?.auth
        if (auth && tokenOf(auth)) {
          return catalog.read(async () => auth, ctx)
        }
        return modelsForProvider()
      },
    },

    _internal: {
      PROVIDER, PROVIDER_NAME, VERSION, NPM, INFERENCE_URL,
      modelsForConfig, modelsForProvider, tokenOf, notSignedIn,
      generateDpopJwk, identityOf, installationOf, saltFor, uidOf,
      startDevice, pollDeviceToken, refreshAccessToken, registerDevice, syncVersion,
      versionSnapshot,
    },
  }
}
