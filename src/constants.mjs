// freecode.sh upstream constants — DPoP inference route (Anthropic Messages wire shape).

export const PROVIDER = "freecode"
export const PROVIDER_NAME = "Freecode"
export const NPM = "@ai-sdk/anthropic"

export const AUTH_ORIGIN = "https://auth.freecode.sh"
export const API_ORIGIN = "https://api.freecode.sh"
export const AUTH_BASE = `${AUTH_ORIGIN}/api/auth`
export const WORKSPACE_BASE = `${API_ORIGIN}/api/workspace`
export const INFERENCE_BASE = `${WORKSPACE_BASE}/inference/v1`
export const INFERENCE_URL = `${INFERENCE_BASE}/messages`

export const CLIENT_ID = "freecode-cli"
export const SCOPE = "openid profile email offline_access freecode:inference"
export const RESOURCE = API_ORIGIN
export const DEVICE_CODE_PATH = `${AUTH_BASE}/device/code`
export const AUTHORIZE_PATH = `${AUTH_BASE}/oauth2/authorize`
export const TOKEN_PATH = `${AUTH_BASE}/oauth2/token`
export const SESSION_PATH = `${API_ORIGIN}/api/auth/get-session`
export const MODELS_PATH = `${WORKSPACE_BASE}/funded-models`
export const USAGE_PATH = `${WORKSPACE_BASE}/usage`
export const SLOTS_PATH = `${WORKSPACE_BASE}/account-slots/status`
export const RELEASE_CHANNEL_URL = "https://releases.freecode.sh/native/desktop/channels/rc.json"

export const DEFAULT_CLIENT_VERSION = "0.1.0-rc.2041"
export const DEFAULT_ENGINE_VERSION = "2.5.1"
export const ACCESS_TTL_MS = 60 * 60_000
export const REFRESH_LEAD_MS = 20 * 60_000
export const DEVICE_POLL_INTERVAL_MS = 5000
export const DEVICE_POLL_DEADLINE_MS = 15 * 60_000
export const CATALOG_TTL_MS = 10 * 60_000
export const CATALOG_FAIL_TTL_MS = 30_000
export const USAGE_TTL_MS = 60_000
export const USAGE_FAIL_TTL_MS = 5_000
export const USAGE_TIMEOUT_MS = 10_000
export const MAX_CONCURRENCY = 4

export const MODALITIES = ["text", "image", "audio", "video", "pdf"]
export const TEXT_ONLY = { text: true, image: false, audio: false, video: false, pdf: false }
export const IMAGE_OK = { text: true, image: true, audio: false, video: false, pdf: false }

export const MODEL_DEFS = [
  { id: "free", name: "DeepSeek 4.1 Flash 12-14", context: 1_048_576, output: 32768, reasoning: true, attachment: true },
  { id: "muse-ember", name: "Muse Ember 1.1", context: 1_048_576, output: 32768, reasoning: true, attachment: true },
  { id: "gemini-neon", name: "Gemini Helium", context: 1_048_576, output: 32768, reasoning: true, attachment: true },
  { id: "gpt-astra", name: "GPT-6.3 Astra", context: 200_000, output: 32768, reasoning: true, attachment: false },
  { id: "ergo", name: "Ergo", context: 200_000, output: 32768, reasoning: false, attachment: false },
]

export const ICON = "data:image/svg+xml;base64," + Buffer.from(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="28" fill="#0f172a"/><path d="M34 90V38h14l16 28 16-28h14v52H78V60L64 84 50 60v30z" fill="#38bdf8"/></svg>`,
).toString("base64")

export function modelEntry(def, dynamic = false) {
  const caps = def.attachment ? IMAGE_OK : TEXT_ONLY
  const base = {
    id: def.id,
    name: def.name ?? def.id,
    limit: { context: def.context, output: def.output },
    reasoning: !!def.reasoning,
    attachment: !!def.attachment,
    free: true,
    cost: { input: 0, output: 0 },
    modalities: { input: MODALITIES.filter((k) => caps[k]), output: ["text"] },
    capabilities: {
      reasoning: !!def.reasoning,
      attachment: !!def.attachment,
      input: { ...caps },
      output: { ...TEXT_ONLY },
    },
  }
  if (dynamic) {
    return {
      ...base,
      providerID: PROVIDER,
      api: { id: def.id, url: INFERENCE_BASE, npm: NPM },
      status: "active",
      toolcall: true,
      capabilities: { ...base.capabilities, toolcall: true },
    }
  }
  return {
    ...base,
    tool_call: true,
    provider: { npm: NPM, api: INFERENCE_BASE },
  }
}

export function modelsForConfig(ids = null) {
  const defs = ids ? MODEL_DEFS.filter((d) => ids.includes(d.id)) : MODEL_DEFS
  return Object.fromEntries(defs.map((d) => [d.id, modelEntry(d, false)]))
}

export function modelsForProvider(ids = null) {
  const defs = ids ? MODEL_DEFS.filter((d) => ids.includes(d.id)) : MODEL_DEFS
  return Object.fromEntries(defs.map((d) => [d.id, modelEntry(d, true)]))
}
