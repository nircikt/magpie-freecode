// 契约测试：直接调用导出的 FreecodePlugin，钉死宿主可见的形状（不是扫源码）。
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"]) delete process.env[k]

import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

import * as entry from "../index.mjs"
import {
  INFERENCE_BASE, INFERENCE_URL, MODALITIES, MODELS_PATH, MODEL_DEFS, NPM, PROVIDER,
  PROVIDER_NAME, SESSION_PATH, TOKEN_PATH, DEVICE_CODE_PATH, RELEASE_CHANNEL_URL,
  REFRESH_LEAD_MS, MAX_CONCURRENCY, ICON, API_ORIGIN, REFERRAL_CODE, DEFAULT_CLIENT_VERSION,
} from "../src/constants.mjs"
import { generateDpopJwk } from "../src/dpop.mjs"
import { uidOf } from "../src/identity.mjs"

const { FreecodePlugin } = entry
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"))
const jsonRes = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
const versionState = () => ({ clientVersion: "0.1.0-rc.1", engineVersion: "2.5.1", lastSyncAt: 0 })
const MODALITY_SET = ["text", "image", "audio", "video", "pdf"]

// ---------- 模块面 ----------

test("入口只导出一个插件工厂", () => {
  const exported = Object.keys(entry)
  assert.deepEqual(exported, ["FreecodePlugin"], "多导出一个符号就可能让宿主误当工厂")
  assert.equal(typeof entry.FreecodePlugin, "function")
})

test("工厂返回 config / auth / provider 三件套", async () => {
  const hooks = await FreecodePlugin({}, {})
  assert.equal(typeof hooks.config, "function")
  assert.equal(typeof hooks.auth, "object")
  assert.equal(typeof hooks.auth.loader, "function")
  assert.equal(typeof hooks.auth.refresh, "function")
  assert.equal(typeof hooks.auth.usage, "function")
  assert.equal(typeof hooks.provider.models, "function")
  assert.equal(hooks.provider.id, PROVIDER)
  assert.equal(hooks.provider.id, "freecode")
  assert.equal(hooks.provider.id, Object.keys(pkg.magpie.providers)[0], "provider.id 与 manifest 一致")
})

test("auth 元信息：provider / refreshLead / maxConcurrency / icon / 登录方式", async () => {
  const hooks = await FreecodePlugin({}, {})
  assert.equal(hooks.auth.provider, PROVIDER)
  assert.equal(hooks.auth.provider, pkg.magpie.providers[PROVIDER].id)
  assert.equal(hooks.auth.refreshLead, REFRESH_LEAD_MS)
  assert.equal(hooks.auth.refreshLead, 1_200_000, "20 分钟提前续期")
  assert.equal(hooks.auth.maxConcurrency, MAX_CONCURRENCY)
  assert.equal(hooks.auth.maxConcurrency, 2)
  assert.equal(hooks.auth.maxConcurrency, pkg.magpie.maxConcurrency)
  assert.equal(hooks.auth.icon, ICON)
  assert.equal(hooks.auth.icon, pkg.magpie.icon, "包图标与常量 ICON 必须同一份")
  assert.ok(hooks.auth.icon.startsWith("data:image/svg+xml;base64,"))
  assert.equal(hooks.auth.methods.length, 4, "桌面端自动读取 / 设备码 / PKCE 回调 / 凭据导入 四条登录路")
  assert.deepEqual(hooks.auth.methods.map((m) => m.type), ["oauth", "oauth", "oauth", "api"])
  for (const method of hooks.auth.methods) {
    assert.equal(typeof method.authorize, "function")
    assert.equal(typeof method.label, "string")
    assert.ok(method.label.length > 0)
  }
  assert.ok(Array.isArray(hooks.auth.methods[3].prompts), "凭据导入走 prompts 表单")
})

// ---------- config 静态模型 ----------

test("config 写入 provider 头与静态模型表", async () => {
  const hooks = await FreecodePlugin({}, {})
  const cfg = {}
  await hooks.config(cfg)
  const p = cfg.provider[PROVIDER]
  assert.equal(p.name, PROVIDER_NAME)
  assert.equal(p.npm, NPM)
  assert.equal(p.npm, "@ai-sdk/anthropic")
  assert.equal(p.api, INFERENCE_BASE)
  assert.ok(p.api.endsWith("/inference/v1"))
  assert.deepEqual(Object.keys(p.models), MODEL_DEFS.map((d) => d.id))
})

test("config 每条静态模型都满足宿主契约形状", async () => {
  const hooks = await FreecodePlugin({}, {})
  const cfg = {}
  await hooks.config(cfg)
  const models = cfg.provider[PROVIDER].models
  assert.deepEqual(MODALITIES, MODALITY_SET, "模态五类表不得随意增删")

  for (const [key, m] of Object.entries(models)) {
    assert.equal(m.id, key, `${key}: id 必须与表键一致`)
    assert.equal(typeof m.name, "string")
    assert.ok(m.name.length > 0, `${key}: name 不能空`)
    assert.equal(typeof m.limit.context, "number")
    assert.equal(typeof m.limit.output, "number")
    assert.equal(m.limit.output, 32768, `${key}: 输出上限必须与上游硬上限一致`)
    assert.equal(m.free, true, `${key}: free 是布尔声明`)
    assert.deepEqual(m.cost, { input: 0, output: 0 }, `${key}: free 模型 cost 是全零对象`)
    assert.equal(typeof m.reasoning, "boolean")
    assert.equal(typeof m.attachment, "boolean")
    assert.equal(m.tool_call, true, `${key}: 静态条目顶层用 tool_call（带下划线）`)
    assert.equal("toolcall" in m, false, `${key}: 静态条目不得同时出现 toolcall`)
    assert.equal(m.provider.npm, "@ai-sdk/anthropic")
    assert.equal(m.provider.api, INFERENCE_BASE)
    assert.equal("apiId" in m, false, `${key}: 旧字段 apiId 已废弃`)
    assert.equal("api" in m, false, `${key}: 静态条目上游信息走 provider.*`)
    assert.equal("status" in m, false, `${key}: 静态条目不带运行态 status`)
    assert.equal("rate" in m, false, `${key}: free 模型不给计价率`)

    // 模态：input 是五类子集，output 恒为纯文本
    assert.ok(Array.isArray(m.modalities.input))
    assert.ok(m.modalities.input.includes("text"), `${key}: 至少支持文本输入`)
    for (const k of m.modalities.input) assert.ok(MODALITY_SET.includes(k), `${key}: 未知模态 ${k}`)
    assert.deepEqual(m.modalities.output, ["text"], `${key}: 输出只声明文本`)

    // capabilities：五类布尔必须齐全（只写 text 会被 models.dev 误判成非多模态）
    assert.deepEqual(Object.keys(m.capabilities.input).sort(), [...MODALITY_SET].sort())
    assert.deepEqual(Object.keys(m.capabilities.output).sort(), [...MODALITY_SET].sort())
    for (const k of MODALITY_SET) {
      assert.equal(typeof m.capabilities.input[k], "boolean", `${key}: capabilities.input.${k} 必须是布尔`)
      assert.equal(typeof m.capabilities.output[k], "boolean", `${key}: capabilities.output.${k} 必须是布尔`)
    }
    assert.equal(m.capabilities.output.text, true)
    assert.equal(m.capabilities.output.image, false)
    assert.equal(m.capabilities.reasoning, m.reasoning, `${key}: capabilities.reasoning 与顶层同步`)
    assert.equal(m.capabilities.attachment, m.attachment, `${key}: capabilities.attachment 与顶层同步`)
    assert.equal(m.capabilities.toolcall, undefined, `${key}: 静态条目把工具能力放在顶层 tool_call`)
  }
})

test("config 可重复调用且不覆盖宿主已有覆盖值", async () => {
  const hooks = await FreecodePlugin({}, {})
  const cfg = {}
  await hooks.config(cfg)
  const first = cfg.provider[PROVIDER].models
  await hooks.config(cfg)
  assert.deepEqual(Object.keys(cfg.provider[PROVIDER].models), Object.keys(first), "重复调用不得丢模型")

  const custom = { provider: { freecode: { name: "自定义名", models: { free: { id: "free", name: "覆盖" } } } } }
  await hooks.config(custom)
  assert.equal(custom.provider.freecode.name, "自定义名", "宿主覆盖优先")
  assert.equal(custom.provider.freecode.models.free.name, "覆盖")
  assert.ok(Object.keys(custom.provider.freecode.models).length > 1, "其余模型仍要补全")

  const untouched = ""
  assert.equal(await hooks.config(null), undefined, "null cfg 直接返回，不得抛错")
  assert.equal(await hooks.config(untouched), undefined, "非对象 cfg 直接返回")
})

// ---------- provider.models 动态模型 ----------

test("provider.models 未登录时退回动态形状的静态表", async () => {
  const hooks = await FreecodePlugin({}, {})
  const models = await hooks.provider.models({}, { auth: { type: "api", key: "" } })
  assert.deepEqual(Object.keys(models), MODEL_DEFS.map((d) => d.id))
  for (const [key, m] of Object.entries(models)) {
    assert.equal(m.id, key)
    assert.equal(m.providerID, PROVIDER)
    assert.equal(m.status, "active")
    assert.equal(m.toolcall, true, `${key}: 动态条目顶层用 toolcall（无下划线）`)
    assert.equal("tool_call" in m, false, `${key}: 动态条目不得出现 tool_call`)
    assert.equal(m.capabilities.toolcall, true, `${key}: capabilities 内恒为 toolcall`)
    assert.equal(m.api.npm, "@ai-sdk/anthropic")
    assert.equal(m.api.url, INFERENCE_BASE)
    assert.ok(!m.api.url.endsWith("/messages"), `${key}: api.url 是基址，带 /messages 会双拼路径`)
    assert.equal(m.api.id, MODEL_DEFS.find((d) => d.id === key).id)
    assert.equal(m.limit.output, 32768)
    assert.deepEqual(m.cost, { input: 0, output: 0 })
    assert.ok(m.modalities.input.includes("text"))
    assert.deepEqual(Object.keys(m.capabilities.input).sort(), [...MODALITY_SET].sort())
  }
  // 无 auth 上下文时同样可用
  const noCtx = await hooks.provider.models({})
  assert.deepEqual(Object.keys(noCtx), MODEL_DEFS.map((d) => d.id))
})

test("provider.models 登录后走动态目录（注入 fetch，零真实网络）", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const hooks = await FreecodePlugin({}, {
    fetch: async (url) => {
      calls.push(String(url))
      return jsonRes({ models: [{ id: "free" }, { id: "only-upstream" }] })
    },
  })
  const auth = { key: "tok-1", dpopJwk: jwk, uid: "u-1" }
  const models = await hooks.provider.models({}, { auth })
  assert.equal(calls.length, 1)
  assert.ok(calls[0].startsWith(MODELS_PATH))
  assert.equal(models["only-upstream"].api.url, INFERENCE_BASE)
  assert.equal(models["only-upstream"].toolcall, true)
})

// ---------- loader ----------

const expectSignInRequired = async (res) => {
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired", "显式告诉宿主需要重新登录")
  const body = await res.json()
  assert.equal(body.error.code, "sign_in_required")
  assert.equal(body.error.type, "freecode_error")
}

test("loader 未登录返回显式 401（不是把占位 key 转给上游）", async () => {
  const hooks = await FreecodePlugin({}, {})
  const loader = await hooks.auth.loader(async () => null)
  assert.equal(loader.baseURL, INFERENCE_BASE)
  assert.equal(loader.baseURL, `${API_ORIGIN}/api/workspace/inference/v1`)
  assert.equal(loader.headers["user-agent"], "opencode/latest/2.5.1/cli")
  await expectSignInRequired(await loader.fetch(INFERENCE_URL, { method: "POST", body: "{}" }))
})

test("loader 没有 getAuth 时同样 401，而不是抛异常", async () => {
  const hooks = await FreecodePlugin({}, {})
  const loader = await hooks.auth.loader()
  assert.equal(typeof loader.fetch, "function")
  await expectSignInRequired(await loader.fetch(INFERENCE_URL, {}))
})

test("loader 有 token 但无 DPoP 密钥 → 仍然 401", async () => {
  const hooks = await FreecodePlugin({}, {})
  const loader = await hooks.auth.loader(async () => ({ type: "api", key: "tok-without-jwk" }))
  await expectSignInRequired(await loader.fetch(INFERENCE_URL, {}))
})

test("loader 已登录时返回真中继 fetch", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const hooks = await FreecodePlugin({}, {
    fetch: async (url, init) => {
      calls.push({ url: String(url), init })
      return new Response("event: message_start\ndata: {}\n\n", { status: 200, headers: { "content-type": "text/event-stream" } })
    },
  })
  const auth = { key: "tok-1", dpopJwk: jwk, uid: "u-1" }
  const loader = await hooks.auth.loader(async () => auth)
  const res = await loader.fetch(INFERENCE_URL, { method: "POST", body: JSON.stringify({ max_tokens: 64 }) })
  assert.equal(res.status, 200)
  await res.text()
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, INFERENCE_URL)
  assert.equal(calls[0].init.headers.authorization, "DPoP tok-1")
})

// ---------- refresh ----------

test("refresh 无 refresh_token / 无 DPoP 密钥时直接放弃（不写坏账号）", async () => {
  const hooks = await FreecodePlugin({}, {})
  assert.equal(await hooks.auth.refresh(null), undefined)
  assert.equal(await hooks.auth.refresh({}), undefined)
  assert.equal(await hooks.auth.refresh({ refresh: "rt", dpopJwk: null }), undefined)
  assert.equal(await hooks.auth.refresh({ refresh: "rt", dpopJwk: { kty: "RSA" } }), undefined)
})

test("refresh 成功：只返回 access/refresh/expires，返回值不带 type", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const hooks = await FreecodePlugin({ client: {} }, {
    fetch: async (url, init = {}) => {
      calls.push(String(url))
      if (String(url) === TOKEN_PATH) return jsonRes({ access_token: "at-new", refresh_token: "rt-new", expires_in: 1800 })
      if (String(url) === SESSION_PATH) return jsonRes({ user: { id: "u-1" } })
      throw new Error(`unexpected ${url}`)
    },
  })
  const result = await hooks.auth.refresh({ key: "at-old", refresh: "rt-old", dpopJwk: jwk, uid: "u-1" }, {})
  assert.deepEqual(Object.keys(result), ["access", "refresh", "expires"], "只允许这三个字段")
  assert.equal("type" in result, false, "续期结果带 type 会被宿主当成登录项写库")
  assert.equal(result.access, "at-new")
  assert.equal(result.refresh, "rt-new")
  assert.equal(typeof result.expires, "number")
  assert.ok(result.expires > Date.now())
  assert.deepEqual(calls, [TOKEN_PATH, SESSION_PATH], "轮换后必须重新登记设备")
})

test("refresh 60s replay 闸：同一 refresh token 的宿主重试不再二次消费", async () => {
  const jwk = await generateDpopJwk()
  let tokenCalls = 0
  const hooks = await FreecodePlugin({ client: {} }, {
    fetch: async (url) => {
      if (String(url) === TOKEN_PATH) {
        tokenCalls += 1
        return jsonRes({ access_token: "at-new", refresh_token: "rt-new", expires_in: 1800 })
      }
      if (String(url) === SESSION_PATH) return jsonRes({})
      throw new Error(`unexpected ${url}`)
    },
  })
  const auth = { key: "at-old", refresh: "rt-replay", dpopJwk: jwk, uid: "u-1" }
  const first = await hooks.auth.refresh(auth, {})
  const second = await hooks.auth.refresh(auth, {})
  assert.equal(tokenCalls, 1, "一次性 refresh token 不得被二次消费")
  assert.deepEqual(second, first)
})

test("refresh 上游不再给 access_token → 返回 undefined，保留旧凭据", async () => {
  const jwk = await generateDpopJwk()
  const hooks = await FreecodePlugin({}, { fetch: async () => jsonRes({ token_type: "DPoP" }) })
  const result = await hooks.auth.refresh({ key: "at-old", refresh: "rt-bad", dpopJwk: jwk, uid: "u-1" }, {})
  assert.equal(result, undefined)
})

test("refresh 终局（401 / invalid_grant）→ 抛 signIn=expired，让宿主重新登录", async () => {
  const jwk = await generateDpopJwk()
  for (const [status, body] of [[401, { error: "token_expired" }], [400, { error: "invalid_grant" }]]) {
    const hooks = await FreecodePlugin({}, { fetch: async () => jsonRes(body, status) })
    const err = await hooks.auth.refresh(
      { key: "at-old", refresh: `rt-terminal-${status}`, dpopJwk: jwk, uid: "u-1" }, {},
    ).catch((e) => e)
    assert.equal(err.signIn, "expired")
    assert.match(err.message, /登录已过期/)
  }
})

test("refresh 走宿主账号锁：传 provider id 由宿主映射到当前账号，锁内 token 已变则不动", async () => {
  const jwk = await generateDpopJwk()
  const locked = []
  const stored = { access: "at-other", refresh: "rt-other" }
  const hooks = await FreecodePlugin(
    { client: { auth: { lock: async (spec, fn) => { locked.push(spec); return fn(stored) } } } },
    { fetch: async () => { throw new Error("不该打上游") } },
  )
  const result = await hooks.auth.refresh({ key: "at-old", refresh: "rt-mine", dpopJwk: jwk, uid: "u-42" }, {})
  assert.equal(result, stored, "账号记录里的 refresh 已变 → 直接返回存储值，不再续期")
  assert.equal(locked.length, 1, "续期必须串行化（一次性 refresh token 不能被并发消费）")
  assert.equal(locked[0]?.path?.id, PROVIDER, "锁键必须是 provider id，宿主 keyFor 会映射到当前账号 key；写 provider#uid 会另开一把锁")
})

test("宿主 auth.lock 是旧版 no-op stub（不执行 fn）时 refresh 仍能续期", async () => {
  const jwk = await generateDpopJwk()
  const hooks = await FreecodePlugin(
    { client: { auth: { lock: async () => undefined } } },
    {
      fetch: async (url) => {
        if (String(url) === TOKEN_PATH) return jsonRes({ access_token: "at-2", refresh_token: "rt-2", expires_in: 600 })
        return jsonRes({})
      },
    },
  )
  const result = await hooks.auth.refresh({ key: "at-old", refresh: "rt-stub", dpopJwk: jwk, uid: "u-1" }, {})
  assert.equal(result.access, "at-2")
  assert.equal(result.refresh, "rt-2")
})

test("refresh 在锁内拿到同一 refresh token 时才真正续期", async () => {
  const jwk = await generateDpopJwk()
  const hooks = await FreecodePlugin(
    { client: { auth: { lock: async (_spec, fn) => fn({ access: "at-old", refresh: "rt-same" }) } } },
    {
      fetch: async (url) => {
        if (String(url) === TOKEN_PATH) return jsonRes({ access_token: "at-2", refresh_token: "rt-2", expires_in: 600 })
        return jsonRes({})
      },
    },
  )
  const result = await hooks.auth.refresh({ key: "at-old", refresh: "rt-same", dpopJwk: jwk, uid: "u-1" }, {})
  assert.equal(result.access, "at-2")
  assert.equal(result.refresh, "rt-2")
})

test("refresh 请求带 FreeCode 桌面身份头，并复用凭据里的 installation / machineIdentity / desktopTimezone", async () => {
  const jwk = await generateDpopJwk()
  const installation = "h1_" + "b".repeat(64)
  const machineIdentity = "m".repeat(80)
  const calls = []
  const hooks = await FreecodePlugin({}, {
    fetch: async (url, init = {}) => {
      calls.push({ url: String(url), headers: init.headers })
      if (String(url) === TOKEN_PATH) return jsonRes({ access_token: "at-r", refresh_token: "rt-r2", expires_in: 600 })
      return jsonRes({})
    },
  })
  const result = await hooks.auth.refresh(
    { refresh: "rt-r1", dpopJwk: jwk, uid: "u-r", installation, machineIdentity, desktopTimezone: "Asia/Tokyo" }, {},
  )
  assert.equal(result.access, "at-r")
  const tokenReq = calls.find((c) => c.url === TOKEN_PATH)
  assert.ok(tokenReq, "续期必须打到 TOKEN_PATH")
  assert.equal(tokenReq.headers["user-agent"], `FreeCode/${DEFAULT_CLIENT_VERSION}`)
  assert.equal(tokenReq.headers["x-freecode-installation"], installation)
  assert.equal(tokenReq.headers["x-freecode-machine-identity"], machineIdentity)
  assert.equal(tokenReq.headers["x-freecode-timezone"], "Asia/Tokyo")
})

test("refresh 旧凭据缺 installation / machineIdentity 时仍续期并派生桌面身份头", async () => {
  const jwk = await generateDpopJwk()
  const calls = []
  const hooks = await FreecodePlugin({}, {
    fetch: async (url, init = {}) => {
      calls.push({ url: String(url), headers: init.headers })
      if (String(url) === TOKEN_PATH) return jsonRes({ access_token: "at-old2", refresh_token: "rt-old2", expires_in: 600 })
      return jsonRes({})
    },
  })
  const result = await hooks.auth.refresh({ refresh: "rt-old1", dpopJwk: jwk, uid: "u-old" }, {})
  assert.equal(result.access, "at-old2")
  const tokenReq = calls.find((c) => c.url === TOKEN_PATH)
  assert.equal(tokenReq.headers["user-agent"], `FreeCode/${DEFAULT_CLIENT_VERSION}`)
  assert.match(tokenReq.headers["x-freecode-installation"], /^h1_[a-f0-9]{64}$/)
  assert.ok(tokenReq.headers["x-freecode-machine-identity"].length >= 64)
})

test("importedRecord 保留合法桌面身份字段，非法值丢弃", async () => {
  const jwk = { kty: "EC", crv: "P-256", x: "x", y: "y", d: "d" }
  const installation = "h1_" + "c".repeat(64)
  const machineIdentity = "n".repeat(80)
  const hooks = await FreecodePlugin({}, {})
  const record = hooks._internal.importedRecord({
    access: "at-import", refresh_token: "rt-import", dpopJwk: jwk,
    installation, machineIdentity, desktopTimezone: "Asia/Singapore",
    installation_bogus: "h1_short", machineIdentity_bogus: "short",
  })
  assert.equal(record.installation, installation)
  assert.equal(record.machineIdentity, machineIdentity)
  assert.equal(record.desktopTimezone, "Asia/Singapore")
  assert.equal("installation_bogus" in record, false)
  assert.equal("machineIdentity_bogus" in record, false)
})

// ---------- 登录成功项（BUG#3） ----------

test("BUG#3 登录成功项：type 必须最后写，且带全 access/refresh/expires/dpopJwk/uid/accountId", async () => {
  const access = "acc-token-login"
  const calls = []
  const hooks = await FreecodePlugin({ client: {} }, {
    fetch: async (url, init = {}) => {
      calls.push({ url: String(url), init })
      switch (String(url)) {
        case DEVICE_CODE_PATH:
          return jsonRes({
            device_code: "dc-1", user_code: "UC-42",
            verification_uri: "https://freecode.sh/activate",
            verification_uri_complete: "https://freecode.sh/activate?user_code=UC-42",
            interval: 5, expires_in: 600,
          })
        case TOKEN_PATH:
          return jsonRes({ access_token: access, refresh_token: "rt-login", token_type: "DPoP", expires_in: 3600 })
        case SESSION_PATH:
          return jsonRes({ user: { id: "u-login" } })
        case RELEASE_CHANNEL_URL:
          return jsonRes({}, 404)
        default:
          throw new Error(`unexpected ${url}`)
      }
    },
  })

  const method = hooks.auth.methods[1]
  const started = await method.authorize({}, {})
  assert.equal(started.method, "auto")
  assert.equal(started.url, `https://freecode.sh/activate?user_code=UC-42&ref=${REFERRAL_CODE}`, "有 completeUri 就用它，并带邀请码")
  assert.match(started.instructions, /UC-42/)
  assert.equal(typeof started.callback, "function")

  const record = await started.callback("", {})
  assert.equal(record.type, "success")
  assert.equal(Object.keys(record).at(-1), "type", "type 最后写，防止被宿主的 recordOf 覆盖")
  assert.deepEqual(Object.keys(record).sort(),
    ["access", "accountId", "desktopTimezone", "dpopJwk", "expires", "installation", "machineIdentity", "machineSeed", "refresh", "type", "uid"])
  assert.match(record.machineSeed, /^[0-9a-f]{64}$/, "每账号独立随机设备种子，避免硬件/VPN 变化导致指纹漂移")
  assert.match(record.installation, /^h1_[a-f0-9]{64}$/, "登录即固化安装 ID，后续续期复用同一身份")
  assert.ok(record.machineIdentity.length >= 64, "登录即固化机器指纹，避免续期时指纹漂移")
  assert.ok(typeof record.desktopTimezone === "string" && record.desktopTimezone, "记录桌面时区")
  assert.equal(record.access, access)
  assert.equal(record.refresh, "rt-login")
  assert.equal(typeof record.expires, "number")
  assert.equal(record.dpopJwk.kty, "EC")
  assert.equal(typeof record.dpopJwk.d, "string", "DPoP 私钥必须随凭据一起存")
  const expectedUid = uidOf({ access, refresh: "rt-login" })
  assert.equal(record.uid, expectedUid)
  assert.equal(record.accountId, expectedUid, "accountId 与 uid 同源")

  // 设备码与令牌请求必须带 FreeCode 桌面身份头，否则上游不把会话识别为桌面客户端
  const device = calls.find((c) => c.url === DEVICE_CODE_PATH)
  assert.ok(device, "登录必须先请求设备码")
  assert.equal(device.init.headers["user-agent"], `FreeCode/${DEFAULT_CLIENT_VERSION}`, "设备码请求用 FreeCode UA")
  assert.equal(device.init.headers["x-freecode-installation"], record.installation, "设备码请求带安装 ID")
  const tokenReq = calls.find((c) => c.url === TOKEN_PATH && String(c.init.body).includes("device_code"))
  assert.ok(tokenReq, "轮询令牌请求已发出")
  assert.equal(tokenReq.init.headers["user-agent"], device.init.headers["user-agent"], "续期/换码请求复用同一桌面 UA")
  assert.equal(tokenReq.init.headers["x-freecode-machine-identity"], record.machineIdentity, "换码请求带机器指纹")
  assert.equal(tokenReq.init.headers["x-freecode-installation"], record.installation, "换码请求带安装 ID")
  assert.ok(tokenReq.init.headers.dpop, "令牌请求仍带 DPoP 签名")

  // 设备登记必须带上刚拿到的 token
  const session = calls.find((c) => c.url === SESSION_PATH)
  assert.ok(session, "登录成功必须登记设备")
  assert.equal(session.init.headers.authorization, `DPoP ${access}`)
})

test("PKCE 登录项：换票带桌面身份头，并写入 installation/machineIdentity/desktopTimezone", async () => {
  const calls = []
  const hooks = await FreecodePlugin({ client: {} }, {
    fetch: async (url, init = {}) => {
      calls.push({ url: String(url), init })
      switch (String(url)) {
        case TOKEN_PATH:
          return jsonRes({ access_token: "at-pkce-2", refresh_token: "rt-pkce-2", expires_in: 3600 })
        case SESSION_PATH:
          return jsonRes({ user: { id: "u-pkce" } })
        case RELEASE_CHANNEL_URL:
          return jsonRes({}, 404)
        default:
          throw new Error(`unexpected ${url}`)
      }
    },
  })
  const started = await hooks.auth.methods[2].authorize({}, {})
  const u = new URL(started.url)
  const cb = await fetch(`${u.searchParams.get("redirect_uri")}?code=pkce-code-1&state=${encodeURIComponent(u.searchParams.get("state"))}`)
  assert.equal(cb.status, 200)
  await cb.text()
  const record = await started.callback("", {})
  assert.equal(record.type, "success")
  assert.match(record.installation, /^h1_[a-f0-9]{64}$/)
  assert.ok(record.machineIdentity.length >= 64)
  const tokenReq = calls.find((c) => c.url === TOKEN_PATH)
  assert.ok(tokenReq, "PKCE 换票必须打到 TOKEN_PATH")
  assert.equal(tokenReq.init.headers["user-agent"], `FreeCode/${DEFAULT_CLIENT_VERSION}`)
  assert.equal(tokenReq.init.headers["x-freecode-installation"], record.installation)
  assert.equal(tokenReq.init.headers["x-freecode-machine-identity"], record.machineIdentity)
  assert.ok(tokenReq.init.headers.dpop)
})

test("登录失败项：callback 捕获异常返回 type=failed 而不抛出", async () => {
  const hooks = await FreecodePlugin({}, {
    fetch: async (url) => {
      if (String(url) === DEVICE_CODE_PATH) {
        return jsonRes({ device_code: "dc-2", user_code: "UC-9", verification_uri: "https://freecode.sh/activate", interval: 5, expires_in: 600 })
      }
      if (String(url) === RELEASE_CHANNEL_URL) return jsonRes({}, 404)
      return jsonRes({ error: "access_denied" }, 400)
    },
  })
  const started = await hooks.auth.methods[1].authorize({}, {})
  const record = await started.callback("", {})
  assert.equal(record.type, "failed")
  assert.match(record.error, /access_denied/)
  assert.equal("access" in record, false, "失败项不得带半截凭据")
})

// ---------- usage / _internal ----------

test("auth.usage 无 getAuth 时返回 kept 空窗口", async () => {
  const hooks = await FreecodePlugin({}, {})
  assert.deepEqual(await hooks.auth.usage(), { signIn: "kept", windows: [] })
})

test("_internal 暴露调试面（版本与常量与源码一致）", async () => {
  const hooks = await FreecodePlugin({}, {})
  assert.equal(hooks._internal.VERSION, pkg.version)
  assert.equal(hooks._internal.PROVIDER, PROVIDER)
  assert.equal(hooks._internal.NPM, NPM)
  assert.equal(hooks._internal.INFERENCE_URL, INFERENCE_URL)
  assert.equal(typeof hooks._internal.modelsForConfig, "function")
  assert.equal(typeof hooks._internal.modelsForProvider, "function")
  assert.equal(typeof hooks._internal.notSignedIn, "function")
  const res = hooks._internal.notSignedIn()
  assert.equal(res.status, 401)
  await expectSignInRequired(res)
  assert.deepEqual(Object.keys(hooks._internal.modelsForProvider()), MODEL_DEFS.map((d) => d.id))
  assert.equal(versionState().engineVersion, "2.5.1")
})
