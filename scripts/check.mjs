#!/usr/bin/env node
// 发布前自检门 —— node scripts/check.mjs （退出码 0 = 全过）
//
// 只扫形状抓不到真问题，所以这里分三层：
//   1) 静态事实：manifest / 图标真源 / files 白名单 / 编码纪律 / 本机路径与真 token 泄漏
//   2) 入口契约：动态 import 真调用工厂，断言宿主会读的字段形状
//   3) 运行时行为：注入 fetch 桩，验未登录 401、SSE 透传、错误映射、max_tokens 钳制
// 全部本地可跑，不触网：任何真实网络请求都是本脚本的缺陷。

import { readFileSync, readdirSync, statSync } from "node:fs"
import { join, dirname, relative } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

const root = join(dirname(fileURLToPath(import.meta.url)), "..")
const rel = (p) => relative(root, p).split("\\").join("/")

const passes = []
const problems = []
const notes = []
const check = (cond, label) => {
  if (cond) passes.push(label)
  else problems.push(label)
  return !!cond
}
const warn = (label) => notes.push(label)

const read = (p) => readFileSync(join(root, p), "utf8")
const pkg = JSON.parse(read("package.json"))

// ---------- 1. manifest ----------
check(pkg.type === "module", "package.json type=module")
check(/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(pkg.version ?? ""), `version 是 semver（${pkg.version}）`)
check(pkg.main === "./index.mjs", "main 指向 index.mjs")
check(pkg.exports === pkg.main, "exports 与 main 同一入口")
check(/^[a-z0-9][a-z0-9@/._-]*$/.test(pkg.name ?? ""), `package name 是 ASCII slug（${pkg.name}）`)
check(pkg.license === "MIT", "license 已声明")
check(typeof pkg.description === "string" && pkg.description.length > 10, "description 非空")
check(!!pkg.engines?.node, "engines.node 已声明")
check(/node_modules/.test(pkg.files?.join(",") ?? "") === false, "files 不打包 node_modules")
check(!!pkg.magpie && typeof pkg.magpie === "object", "magpie 段存在")
check(typeof pkg.magpie?.name === "string" && pkg.magpie.name.length > 0, `magpie.name 存在（${pkg.magpie?.name}）`)
check(typeof pkg.magpie?.summary?.zh === "string" && typeof pkg.magpie?.summary?.en === "string", "magpie.summary 双语齐备")
check(Array.isArray(pkg.keywords) && pkg.keywords.includes("magpie"), "keywords 含 magpie")
check(Number.isFinite(pkg.magpie?.maxConcurrency) && pkg.magpie.maxConcurrency > 0, "magpie.maxConcurrency 是正数")
check(!pkg.scripts?.postinstall && !pkg.scripts?.preinstall && !pkg.scripts?.prepare, "无安装期钩子脚本（供应链门）")
check(pkg.scripts?.test === "node --test tests/*.test.mjs", "scripts.test 指向本仓测试")
check(pkg.scripts?.check === "node scripts/check.mjs", "scripts.check 指向本脚本")

const providerIds = Object.keys(pkg.magpie?.providers ?? {})
check(providerIds.length === 1, `magpie.providers 只声明一个 provider（${providerIds.join(",") || "空"}）`)

// ---------- 2. 图标真源 ----------
const icon = pkg.magpie?.icon ?? ""
let svg = ""
try {
  svg = Buffer.from(icon.split(",")[1] ?? "", "base64").toString("utf8")
} catch { /* 留空即失败 */ }
check(icon.startsWith("data:image/svg+xml;base64,"), "magpie.icon 是 svg data URL")
check(svg.startsWith("<svg") && svg.trimEnd().endsWith("</svg>"), "图标 base64 可解码且首尾闭合")
check(svg.includes('aria-label="Freecode'), "图标是官网品牌 mark")

// ---------- 3. 入口契约（动态 import + 真调用） ----------
let hooks = null
try {
  const entryUrl = pathToFileURL(join(root, "index.mjs")).href
  const mod = await import(entryUrl)
  const exported = Object.keys(mod)
  check(exported.length === 1, `入口只导出一个符号（发现 ${exported.length}: ${exported.join(",")}）`)
  check(exported[0] === "FreecodePlugin" && typeof mod.FreecodePlugin === "function", "导出的是 FreecodePlugin 工厂")
  hooks = await mod.FreecodePlugin({ client: {} }, {})

  const { PROVIDER, PROVIDER_NAME, NPM, INFERENCE_BASE, INFERENCE_URL, ICON, MODALITIES, MAX_CONCURRENCY } =
    await import(pathToFileURL(join(root, "src/constants.mjs")).href)

  // 3.1 图标：清单是唯一真源，constants 从清单派生
  check(icon === ICON, "package.json magpie.icon 与 ICON 同源（constants 从清单派生）")

  // 3.2 三件套
  check(typeof hooks?.config === "function", "hooks.config 是函数")
  check(typeof hooks?.auth?.loader === "function", "hooks.auth.loader 是函数")
  check(typeof hooks?.auth?.refresh === "function", "hooks.auth.refresh 是函数")
  check(typeof hooks?.provider?.models === "function", "hooks.provider.models 是函数")
  check(hooks?.auth?.provider === providerIds[0], "auth.provider 与 manifest 的 provider id 一致")
  check(hooks?.provider?.id === providerIds[0], "provider.id 与 manifest 的 provider id 一致")
  check(hooks?.auth?.provider === PROVIDER, `auth.provider == ${PROVIDER}`)
  check(hooks?.auth?.icon === ICON, "auth.icon 用同一份图标")
  check(hooks?.auth?.maxConcurrency === MAX_CONCURRENCY, "auth.maxConcurrency 与常量一致")
  check(Number.isFinite(hooks?.auth?.refreshLead) && hooks.auth.refreshLead > 0, "auth.refreshLead 是正数毫秒（提前续期）")
  check(Array.isArray(hooks?.auth?.methods) && hooks.auth.methods.length >= 1, "auth.methods 非空")
  check(hooks?.auth?.methods?.[0]?.type === "oauth", "首选登录方式是 oauth")
  check(typeof hooks?.auth?.methods?.[0]?.authorize === "function", "oauth 方式提供 authorize")

  // 3.3 config 静态模型
  const cfg = {}
  await hooks.config(cfg)
  const p = cfg.provider?.[PROVIDER]
  check(!!p, "config 写入 cfg.provider[freecode]")
  check(p?.name === PROVIDER_NAME, "config provider.name 与常量一致")
  check(p?.npm === NPM, `config provider.npm == ${NPM}`)
  check(p?.api === INFERENCE_BASE, "config provider.api 是推理基址（不带 /messages）")
  const models = p?.models ?? {}
  check(Object.keys(models).length > 0, "未登录也有静态模型（否则卡片 0 models）")
  check(MODALITIES.length === 5 && MODALITIES.join(",") === "text,image,audio,video,pdf", "模态五类表未漂移")
  for (const [id, m] of Object.entries(models)) {
    check(m.id === id, `${id}: id 与表键一致`)
    check(typeof m.name === "string" && m.name.length > 0, `${id}: name 非空`)
    check(Number.isFinite(m.limit?.context) && Number.isFinite(m.limit?.output), `${id}: limit.context/output 是数字`)
    check(m.free === true && m.cost?.input === 0 && m.cost?.output === 0, `${id}: free 模型 cost 是全零对象`)
    check(typeof m.tool_call === "boolean" && !("toolcall" in m), `${id}: 静态条目用 tool_call（无 toolcall）`)
    check(m.provider?.npm === NPM && m.provider?.api === INFERENCE_BASE, `${id}: 静态条目 provider.{npm,api} 齐备`)
    check(!("apiId" in m), `${id}: 无过时字段 apiId`)
    check(Array.isArray(m.modalities?.input) && m.modalities.input.includes("text"), `${id}: modalities.input 含 text`)
    check(Array.isArray(m.modalities?.output) && m.modalities.output.join(",") === "text", `${id}: modalities.output 只有 text`)
    const capsOk = ["text", "image", "audio", "video", "pdf"]
      .every((k) => typeof m.capabilities?.input?.[k] === "boolean" && typeof m.capabilities?.output?.[k] === "boolean")
    check(capsOk, `${id}: capabilities.input/output 五类布尔齐全（防多模态误判）`)
    check(m.capabilities?.output?.text === true, `${id}: capabilities.output.text 为 true`)
  }

  // 3.4 provider.models 动态模型（未登录回退）
  const dynamic = await hooks.provider.models(p, { auth: { type: "api", key: "" } })
  check(Object.keys(dynamic ?? {}).length > 0, "provider.models 未登录回退非空")
  for (const [id, m] of Object.entries(dynamic ?? {})) {
    check(m.id === id, `动态 ${id}: id 与表键一致`)
    check(m.status === "active", `动态 ${id}: status=active`)
    check(typeof m.toolcall === "boolean" && m.capabilities?.toolcall === true, `动态 ${id}: 工具能力走 toolcall`)
    check(m.api?.npm === NPM, `动态 ${id}: api.npm == ${NPM}`)
    check(m.api?.url === INFERENCE_BASE && !String(m.api.url).endsWith("/messages"), `动态 ${id}: api.url 是基址`)
    check(m.api?.id === id, `动态 ${id}: api.id 是上游 id`)
  }

  // 3.5 loader 未登录
  const unauthed = await hooks.auth.loader(async () => null)
  check(unauthed?.baseURL === INFERENCE_BASE, "loader.baseURL 是推理基址")
  check(typeof unauthed?.fetch === "function", "loader.fetch 是函数")
  check(/^opencode\/latest\/[^/]+\/cli$/.test(unauthed?.headers?.["user-agent"] ?? ""),
    `loader UA 形如 opencode/latest/<engine>/cli（${unauthed?.headers?.["user-agent"]}）`)
  const unauthRes = await unauthed.fetch(INFERENCE_URL, {})
  const unauthBody = await unauthRes.json().catch(() => ({}))
  check(unauthRes.status === 401, "未登录 loader 返回显式 401（不是把占位 key 甩给上游）")
  check(unauthRes.headers.get("x-magpie-sign-in") === "expired", "未登录响应带 x-magpie-sign-in: expired")
  check(unauthBody?.error?.code === "sign_in_required", "未登录响应业务码 sign_in_required")
  check(unauthBody?.error?.type === "freecode_error", "未登录响应信封 type=freecode_error")

  // 3.6 运行时行为（注入桩，零网络）
  const { generateDpopJwk } = await import(pathToFileURL(join(root, "src/dpop.mjs")).href)
  const { createRelay } = await import(pathToFileURL(join(root, "src/relay.mjs")).href)
  const jwk = await generateDpopJwk()
  const jsonStub = (obj, status = 200, headers = {}) =>
    new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } })
  const mkRelay = (fetchImpl, getAuth = async () => ({ key: "tok", dpopJwk: jwk, uid: "u" })) =>
    createRelay({ fetchImpl, getAuth, versionState: { clientVersion: "c", engineVersion: "2.5.1", lastSyncAt: 0 } })

  // SSE 200 必须原样透传且删掉压缩/长度头
  const sseText = "event: message_start\ndata: {\"type\":\"message_start\"}\n\ndata: [DONE]\n\n"
  const sseRelay = mkRelay(async () => new Response(sseText, {
    status: 200,
    headers: { "content-type": "text/event-stream", "content-length": "999", "content-encoding": "gzip" },
  }))
  const sseRes = await sseRelay(INFERENCE_URL, { method: "POST", body: "{}" })
  const sseOut = await sseRes.text()
  check(sseRes.status === 200 && sseOut === sseText, "SSE 200 原样透传")
  check(sseRes.headers.get("content-length") === null && sseRes.headers.get("content-encoding") === null,
    "透传响应已删除 content-length/content-encoding")

  // POST 连接失败不重试
  let postCalls = 0
  const failRelay = mkRelay(async () => { postCalls += 1; throw new Error("ECONNRESET") })
  const failRes = await failRelay(INFERENCE_URL, { method: "POST", body: "{}" })
  check(failRes.status === 502 && postCalls === 1, `POST 连接失败不重试、归一 502（实际 ${failRes.status}/${postCalls} 次）`)
  check(failRes.headers.get("x-magpie-sign-in") === "kept", "网络抖动不把账号标过期")

  // 429 映射
  const rateRelay = mkRelay(async () => jsonStub({ code: "model_rate_limited" }, 429, { "retry-after": "5" }))
  const rateRes = await rateRelay(INFERENCE_URL, { method: "POST", body: "{}" })
  check(rateRes.status === 429 && rateRes.headers.get("retry-after") === "5", "429 映射 429 并保留 Retry-After")
  check(rateRes.headers.get("x-magpie-sign-in") === "kept", "429 不把账号标过期")

  // 未登录中继 401
  const noAuthRelay = mkRelay(async () => jsonStub({}), async () => ({ type: "api", key: "" }))
  const noAuthRes = await noAuthRelay(INFERENCE_URL, { method: "POST", body: "{}" })
  check(noAuthRes.status === 401 && noAuthRes.headers.get("x-magpie-sign-in") === "expired",
    "中继未登录 401 + expired")

  // max_tokens 钳制
  let forwarded = null
  const clampRelay = mkRelay(async (_url, init) => {
    forwarded = JSON.parse(init.body)
    return new Response(sseText, { status: 200, headers: { "content-type": "text/event-stream" } })
  })
  await (await clampRelay(INFERENCE_URL, { method: "POST", body: JSON.stringify({ max_tokens: 100_000 }) })).text()
  check(forwarded?.max_tokens === 32768, `max_tokens 钳到 32768（实际 ${forwarded?.max_tokens}）`)

  // 3.7 OpenCode 2.x 适配层：客户端身份 / 宿主头策略 / 请求体整形
  const oc = await import(pathToFileURL(join(root, "src/opencode2.mjs")).href)
  check(oc.ADAPTER_ID === "opencode-2" && oc.ADAPTER_VERSION === "1", "适配层标识 opencode-2/1")
  check(oc.MAX_OUTPUT_TOKENS === 32768, "适配层输出上限 32768")
  const uaHeaders = oc.identityHeaders({ versionState: { engineVersion: "2.5.1", clientVersion: "c" } })
  check(uaHeaders["user-agent"] === "opencode/latest/2.5.1/cli", "适配层 UA 固定为 opencode/latest/<engine>/cli")
  check(uaHeaders["x-freecode-surface"] === "desktop", "适配层声明 desktop 面")
  const split = oc.splitHeaders({ "user-agent": "Anthropic/JS", "x-stainless-runtime": "node",
    "x-api-key": "k", "anthropic-version": "2023-06-01", "x-magpie-session": "s" })
  check(split.passthrough["user-agent"] === undefined && split.passthrough["x-api-key"] === undefined,
    "宿主 UA / 本地 key 不透传")
  check(split.passthrough["anthropic-version"] === "2023-06-01" && split.passthrough["x-magpie-session"] === "s",
    "协议头与会话头照常透传")
  const shaped = oc.shapeRequestBody(JSON.stringify({ max_tokens: 99_999, thinking: { budget_tokens: 99_999 },
    mcp_servers: [], service_tier: "auto", messages: [] }))
  const shapedObj = JSON.parse(shaped.body)
  check(shaped.changed && shapedObj.max_tokens === 32768 && shapedObj.thinking.budget_tokens === 32768,
    "适配层收敛 max_tokens / thinking 预算")
  check(!("mcp_servers" in shapedObj) && !("service_tier" in shapedObj), "适配层去掉宿主私有字段")
  check(read("src/identity.mjs").includes("from \"./opencode2.mjs\""), "identity 身份头由适配层统一产出")
  check(read("src/client.mjs").includes("splitHeaders"), "client 头部策略由适配层统一裁定")

  // 3.8 硬化：自愈单飞 / 并发闸门 / 诊断 / 响应头观测 / 兜底标记 / 额度预警
  const oauthMod = await import(pathToFileURL(join(root, "src/oauth.mjs")).href)
  oauthMod._resetSelfHealCaches()
  const t0 = 1_800_000_000_000
  let verCalls = 0
  const verFetch = async () => {
    verCalls += 1
    return jsonStub({ manifest: Buffer.from(JSON.stringify({ version: "0.2.1", engineVersion: "2.6.0" })).toString("base64") })
  }
  const [v1, v2] = await Promise.all([
    oauthMod.syncVersion(verFetch, { now: t0 }),
    oauthMod.syncVersion(verFetch, { now: t0 }),
  ])
  check(verCalls === 1 && v1?.engineVersion === "2.6.0" && v2?.engineVersion === "2.6.0",
    `syncVersion 并发单飞（实际调用 ${verCalls} 次）`)
  await oauthMod.syncVersion(verFetch, { now: t0 + 1000 })
  check(verCalls === 1, "syncVersion 成功结果 6h 内走缓存")

  oauthMod._resetSelfHealCaches()
  let devCalls = 0
  const devFetch = async () => { devCalls += 1; return jsonStub({}) }
  const devAuth = { access: "tok-dev", dpopJwk: jwk, uid: "u-dev", machineSeed: "seed-seed-seed-seed-1" }
  const dv = { clientVersion: "c", engineVersion: "2.5.1" }
  await Promise.all([
    oauthMod.registerDevice(devFetch, { auth: devAuth, versionState: dv }, { now: t0 }),
    oauthMod.registerDevice(devFetch, { auth: devAuth, versionState: dv }, { now: t0 }),
  ])
  check(devCalls === 1, "registerDevice 并发单飞")
  await oauthMod.registerDevice(devFetch, { auth: devAuth, versionState: dv }, { now: t0 + 1000 })
  check(devCalls === 1, "registerDevice 成功缓存 10 分钟")

  const { debugEnabled, debugLog } = await import(pathToFileURL(join(root, "src/debug.mjs")).href)
  const dbgLines = []
  const dbgOff = debugLog("x", {}, { env: {}, sink: (line) => dbgLines.push(line) })
  const dbgOn = debugLog("x", { status: 200 }, { env: { MAGPIE_FREECODE_DEBUG: "1" }, sink: (line) => dbgLines.push(line) })
  check(!dbgOff && dbgOn && dbgLines.length === 1 && dbgLines[0].includes("[magpie-freecode]"),
    "诊断日志默认静默、开关后单行输出")
  check(debugEnabled({}) === false && debugEnabled({ MAGPIE_FREECODE_DEBUG: "1" }) === true, "诊断开关解析")

  const { createConcurrencyGate } = await import(pathToFileURL(join(root, "src/limits.mjs")).href)
  const gate = createConcurrencyGate({ perAccount: 1, maxAccounts: 2 })
  const slotA = gate.tryAcquire("a")
  const blocked = gate.tryAcquire("a")
  const slotB = gate.tryAcquire("b")
  check(!!slotA && blocked === null && !!slotB, "并发闸门单账号满额拒绝、多账号独立")
  slotA(); slotB(); slotA()
  check(gate.stats().total === 0, "并发闸门 release 幂等")

  oc._resetObservedResponseHeaders()
  oc.observeResponseHeaders({ "x-freecode-probe": "1", "content-type": "application/json", "cf-mitigated": "x" })
  check(oc.compatReport().observedResponseHeaders.includes("x-freecode-probe"), "响应头观测进入 compatReport")

  const { quotaWarning, windowsOf } = await import(pathToFileURL(join(root, "src/usage.mjs")).href)
  check(quotaWarning(windowsOf({ usage: { today: { usedRatio: 0.95 } } })).includes("95%"), "额度 ≥90% 产出 warning")
  check(quotaWarning(windowsOf({ usage: { today: { usedRatio: 0.5 } } })) === "", "额度 <90% 不产出 warning")

  const { markUnverified } = await import(pathToFileURL(join(root, "src/catalog.mjs")).href)
  check(markUnverified({ m: { id: "m" } }).m.unverified === true, "静态兜底模型标 unverified")
  check(read("src/relay.mjs").includes("createSseErrorInspector") && read("src/relay.mjs").includes("provider_concurrency_limit"),
    "中继接入 SSE 旁听与并发闸门")
} catch (error) {
  problems.push(`入口契约/运行时自检抛错：${error?.stack ?? error}`)
}

// ---------- 4. files 白名单 ----------
const files = pkg.files ?? []
const required = ["index.mjs", "src", "scripts/check.mjs", "tests", "README.md", "CHANGELOG.md", "LICENSE"]
for (const entry of required) check(files.includes(entry), `files 白名单含 ${entry}`)
for (const entry of files) {
  check(entry !== "." && !entry.startsWith(".."), `files 条目是相对路径（${entry}）`)
  check(entry !== ".github" && !entry.startsWith(".github/"), `files 不含发布流水线（${entry}）`)
  check(!/verify-release/.test(entry), `发布工具不入包（${entry}）`)
}
const walk = (dir, out = []) => {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".git") continue
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walk(full, out)
    else out.push(full)
  }
  return out
}
const allFiles = walk(root)
const relFiles = new Set(allFiles.map(rel))
for (const entry of files) {
  if (entry === "src") {
    check([...relFiles].some((f) => f.startsWith("src/")), "files 声明 src 且目录存在")
    continue
  }
  if (entry === "tests") {
    check([...relFiles].some((f) => f.startsWith("tests/")), "files 声明 tests 且目录存在")
    continue
  }
  check(relFiles.has(entry), `files 条目在磁盘上存在（${entry}）`)
}
check(allFiles.filter((f) => rel(f).startsWith("tests/") && f.endsWith(".test.mjs")).length >= 1, "tests/ 下确有测试文件")
check(relFiles.has("scripts/check.mjs"), "自检脚本自身在包里（装完也能跑）")

// ---------- 5. 本机绝对路径与真 token 泄漏 ----------
const ABS_PATTERNS = [
  [/[A-Z]:\\DSH\b/i, "本机路径 D:\\DSH…"],
  [/[A-Z]:\\Users\\/i, "本机路径 C:\\Users\\…"],
  [/\/(?:home|Users)\/[a-z0-9._-]+\/(?:DSH|Harness|workspace|Projects)/i, "POSIX 本机主目录路径"],
  [/workspace[\\/]default-workspace/i, "本机工作区路径"],
]
const TOKEN_PATTERNS = [
  [/sk-[A-Za-z0-9]{20,}/, "疑似真 API key（sk-）"],
  [/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/, "疑似真 JWT"],
  [/gh[pousr]_[A-Za-z0-9]{30,}/, "疑似 GitHub token"],
  [/AKIA[0-9A-Z]{16}/, "疑似 AWS access key"],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, "疑似 Slack token"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "私钥块"],
]
const TEXT_EXT = [".mjs", ".js", ".cjs", ".json", ".md", ".yml", ".yaml", ".html", ".txt"]
const textFiles = allFiles.filter((f) => TEXT_EXT.some((e) => f.endsWith(e)))
check(textFiles.length >= 10, `扫描到 ${textFiles.length} 个文本文件`)
let scannedBytes = 0
for (const file of textFiles) {
  const name = rel(file)
  const text = readFileSync(file, "utf8")
  scannedBytes += Buffer.byteLength(text)
  for (const [re, label] of ABS_PATTERNS) check(!re.test(text), `${name}: 无${label}`)
  for (const [re, label] of TOKEN_PATTERNS) check(!re.test(text), `${name}: 无${label}`)
  check(!text.includes("\uFFFD"), `${name}: 无 U+FFFD（编辑损坏）`)
  const ctrl = text.match(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/)
  check(!ctrl, `${name}: 无控制字符${ctrl ? `（U+${ctrl[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}）` : ""}`)
  check(!text.startsWith("\uFEFF"), `${name}: 无 BOM`)
}
check(scannedBytes > 0, `扫描总字节 ${scannedBytes}`)

// ---------- 6. 死代码提醒（不阻断） ----------
const reachable = new Set(["index.mjs"])
const pending = ["index.mjs"]
while (pending.length) {
  const file = pending.pop()
  let src = ""
  try { src = read(file) } catch { continue }
  for (const m of src.matchAll(/from\s+"(\.\.?\/[^"]+\.mjs)"/g)) {
    const target = rel(join(dirname(join(root, file)), m[1]))
    if (!reachable.has(target)) { reachable.add(target); pending.push(target) }
  }
  if (file.startsWith("src/")) {
    for (const m of src.matchAll(/"([A-Za-z0-9._-]+\.mjs)"/g)) {
      const target = rel(join(dirname(join(root, file)), m[1]))
      if (allFiles.some((f) => rel(f) === target) && !reachable.has(target)) { reachable.add(target); pending.push(target) }
    }
  }
}
for (const file of allFiles.map(rel).filter((f) => f.startsWith("src/") && f.endsWith(".mjs"))) {
  if (!reachable.has(file)) warn(`${file} 未被入口引用（死代码？模板残留？）`)
}

// ---------- 报告 ----------
console.log(`自检项：${passes.length + problems.length}，通过 ${passes.length}，失败 ${problems.length}`)
if (notes.length) {
  console.log("\nWARN:")
  for (const n of notes) console.log("  !", n)
}
if (problems.length) {
  console.log("\nFAIL:")
  for (const p of problems) console.log("  ✗", p)
  process.exit(1)
}
console.log("\n全部通过（PASS）。")
if (notes.length) console.log(`${notes.length} 条提醒见上（不阻断发布）。`)
