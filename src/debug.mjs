// 开关式诊断日志：MAGPIE_FREECODE_DEBUG=1 时向 stderr 打一行 JSON，默认完全静默。
// 只记录模型、状态、错误码、重试与耗时，不落 prompt / 凭据 / 响应正文。

const ENV_FLAG = "MAGPIE_FREECODE_DEBUG"

export function debugEnabled(env = process.env) {
  const v = String(env?.[ENV_FLAG] ?? "").trim().toLowerCase()
  return v === "1" || v === "true" || v === "on"
}

export function debugLog(event, fields = {}, { env = process.env, sink = console.error } = {}) {
  if (!debugEnabled(env)) return false
  const line = { ts: new Date().toISOString(), event, ...fields }
  try { sink(`[magpie-freecode] ${JSON.stringify(line)}`) } catch { /* logging must never throw */ }
  return true
}
