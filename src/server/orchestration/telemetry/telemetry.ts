/**
 * Strictly opt-in, server-side-only, anonymous product telemetry (PostHog `/capture/`).
 *
 * Privacy invariant (see `AGENTS.md` → "Telemetry privacy invariant"):
 *  - Default OFF. Nothing is sent unless ALL hold: no kill-switch (`KOVO_TELEMETRY=0|false`,
 *    `DO_NOT_TRACK=1`, `NODE_ENV=test`), a build-time `KOVO_POSTHOG_KEY` is present (official images
 *    only — never committed to git), and the operator explicitly consented (`telemetry_consent=enabled`).
 *  - Only the allowlisted events/properties in `EVENT_SCHEMAS` leave the process. Unknown keys are
 *    dropped; every string value is re-checked for URLs, paths, emails, IPs, and secret-shaped tokens.
 *  - `distinct_id` is a random UUID (never derived from host/user/project data), resettable, and the
 *    payload pins `$ip: null` + `$geoip_disable: true`.
 *  - Zero third-party SDKs; one bounded POST through the canonical `egressFetch` gateway (public HTTPS
 *    only, no redirects, 3s abort); failures are swallowed so telemetry can never break or slow a user flow.
 */
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { egressFetch } from '../../boundary/egress/gateway.ts'
import { countTerminalRuns, deleteStoreSetting, readStoreSetting, writeStoreSetting } from '../../storage/repos/telemetry-settings.ts'
import type { StoreSettingsClient } from '../../storage/repos/telemetry-settings.ts'

export type TelemetryConsent = 'unset' | 'enabled' | 'disabled'
export type TelemetryEnv = Readonly<Record<string, string | undefined>>
export interface TelemetryOptions {
  env?: TelemetryEnv
  /** Injected transport (tests). Supplying one also lifts the `NODE_ENV=test` kill-switch. */
  fetchImpl?: typeof fetch
  /** Abort bound for one capture request (clamped to at most `TELEMETRY_TIMEOUT_MS`). */
  timeoutMs?: number
}
export type TelemetryStore = StoreSettingsClient
/** Every emitted property is a JSON scalar (enforced by the guards below). */
export type TelemetryPropertyValue = string | number | boolean | null

export const TELEMETRY_TIMEOUT_MS = 3000
const TELEMETRY_MAX_RESPONSE_BYTES = 16 * 1024
export const DEFAULT_POSTHOG_HOST = 'https://us.i.posthog.com'
const SETTING = {
  consent: 'telemetry_consent',
  installId: 'telemetry_install_id',
  promptDismissed: 'telemetry_post_run_prompt_dismissed',
  milestones: 'telemetry_milestones_sent',
} as const

export const ONBOARDING_MILESTONES = ['github_connected', 'repos_connected', 'model_configured', 'first_run_started'] as const
export type OnboardingMilestone = typeof ONBOARDING_MILESTONES[number]
export const MODEL_PROVIDER_CLASSES = ['openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'custom'] as const
export type ModelProviderClass = typeof MODEL_PROVIDER_CLASSES[number]
const PUBLIC_MODEL_PROVIDERS: ReadonlySet<string> = new Set(['openrouter', 'anthropic', 'openai', 'gemini'])

// --- value guards -----------------------------------------------------------------------------
const URL_RE = /[a-z][a-z0-9+.-]*:\/\//i
const PATH_RE = /^(?:\/|\.{1,2}\/|~|\\|[a-z]:[\\/])|\/(?:home|users|etc|var|tmp|root|opt|srv|data|app)\//i
const EMAIL_RE = /[^\s@]+@[^\s@]+/
const IP_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,7}\b/i
const SECRET_RE = /\b(?:sk-|sk_|pk_|phc_|phx_|ghp_|gho_|ghs_|github_pat_|xox[abposr]-|AKIA|AIza|Bearer\s|eyJ[\w-]{6,}\.)|[A-Za-z0-9_+=]{32,}/
/** True when a string value could carry a URL, file path, email, IP, or credential. */
export function looksSensitive(value: string): boolean {
  return URL_RE.test(value) || PATH_RE.test(value) || EMAIL_RE.test(value) || IP_RE.test(value) || SECRET_RE.test(value)
}
const MODEL_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,79}$/
const VERSION_RE = /^(?:dev|v?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9a-z.]{1,32})?|sha-[0-9a-f]{7,12})$/i

type Guard = (value: unknown) => unknown
const oneOf = (allowed: readonly string[]): Guard => v => (typeof v === 'string' && allowed.includes(v) ? v : undefined)
const count = (min: number): Guard => v => (Number.isSafeInteger(v) && (v as number) >= min ? Math.min(v as number, 1e9) : undefined)

const EVENT_SCHEMAS: Readonly<Record<string, Readonly<Record<string, Guard>>>> = {
  kovo_telemetry_opted_in: {
    os_platform: oneOf(['linux', 'darwin', 'win32', 'other']),
    deployment_mode: oneOf(['docker', 'local']),
  },
  kovo_onboarding_milestone: {
    milestone: oneOf(ONBOARDING_MILESTONES),
    repos_count_bucket: oneOf(['0', '1', '2-5', '6-20', '20+']),
    model_provider_class: oneOf(MODEL_PROVIDER_CLASSES),
    model_id: v => (typeof v === 'string' ? v : undefined), // normalized below (cross-field)
  },
  kovo_run_completed: {
    outcome: oneOf(['completed', 'failed', 'cancelled', 'budget_stopped']),
    run_mode: oneOf(['whitebox', 'blackbox']),
    duration_sec_bucket: oneOf(['<1m', '1-5m', '5-15m', '15-30m', '30m+']),
    total_runs_count: count(1),
    findings_critical: count(0),
    findings_high: count(0),
    findings_medium: count(0),
    findings_low: count(0),
    findings_confirmed_total: count(0),
  },
}
export type TelemetryEventName = 'kovo_telemetry_opted_in' | 'kovo_onboarding_milestone' | 'kovo_run_completed'

/** Allowlist-only property sanitizer: unknown events → null; unknown keys / unsafe values dropped. */
export function sanitizeTelemetryProperties(event: string, props: Record<string, unknown>): Record<string, unknown> | null {
  const schema = Object.hasOwn(EVENT_SCHEMAS, event) ? EVENT_SCHEMAS[event]! : null
  if (!schema) return null
  const out: Record<string, unknown> = {}
  for (const [key, guard] of Object.entries(schema)) {
    const value = guard(Object.hasOwn(props, key) ? props[key] : undefined)
    if (value !== undefined) out[key] = value
  }
  if ('model_id' in out || 'model_provider_class' in out) out.model_id = normalizeModelId(out.model_provider_class, out.model_id)
  if (event === 'kovo_onboarding_milestone' && !out.milestone) return null
  for (const [key, value] of Object.entries(out)) {
    if (typeof value === 'string' && key !== 'model_id' && looksSensitive(value)) delete out[key]
  }
  return out
}

function normalizeModelId(providerClass: unknown, modelId: unknown): string {
  if (typeof providerClass !== 'string' || !PUBLIC_MODEL_PROVIDERS.has(providerClass)) return 'custom'
  if (typeof modelId !== 'string') return 'custom'
  const id = modelId.trim().toLowerCase()
  if (!MODEL_ID_RE.test(id) || id.includes('//') || looksSensitive(id)) return 'custom'
  return id
}

// --- derived-property helpers (only ever return allowlisted buckets / classes) ----------------
export function bucketRepoCount(n: number): string {
  return n <= 0 ? '0' : n === 1 ? '1' : n <= 5 ? '2-5' : n <= 20 ? '6-20' : '20+'
}
export function bucketDurationSec(sec: number): string {
  return sec < 60 ? '<1m' : sec < 300 ? '1-5m' : sec < 900 ? '5-15m' : sec < 1800 ? '15-30m' : '30m+'
}
/** Map an LLM endpoint to a coarse provider class. The endpoint itself never leaves this function. */
export function classifyModelProvider(endpoint: string): ModelProviderClass {
  let host = ''
  let port = ''
  try { ({ hostname: host, port } = new URL(endpoint)) } catch { return 'custom' }
  host = host.toLowerCase()
  const is = (domain: string) => host === domain || host.endsWith(`.${domain}`)
  if (is('openrouter.ai')) return 'openrouter'
  if (host === 'api.anthropic.com') return 'anthropic'
  if (host === 'api.openai.com') return 'openai'
  if (host === 'generativelanguage.googleapis.com') return 'gemini'
  if (port === '11434' || host === 'ollama' || host.startsWith('ollama.')) return 'ollama'
  return 'custom'
}

// --- gating -----------------------------------------------------------------------------------
export function telemetryEnvDisabled(env: TelemetryEnv = process.env): boolean {
  const flag = (env.KOVO_TELEMETRY ?? '').trim().toLowerCase()
  return flag === '0' || flag === 'false' || (env.DO_NOT_TRACK ?? '').trim() === '1'
}
function posthogKey(env: TelemetryEnv): string { return (env.KOVO_POSTHOG_KEY ?? '').trim() }
function posthogHost(env: TelemetryEnv): string {
  const raw = (env.KOVO_POSTHOG_HOST ?? '').trim()
  try { if (raw && new URL(raw).protocol === 'https:') return raw.replace(/\/+$/, '') } catch { /* fall through */ }
  return DEFAULT_POSTHOG_HOST
}
export function readTelemetryConsent(store: TelemetryStore): TelemetryConsent {
  const value = readStoreSetting(store, SETTING.consent)
  return value === 'enabled' || value === 'disabled' ? value : 'unset'
}

/** The single authoritative gate: kill-switches → build-time key → explicit persisted consent. */
export function isTelemetryActive(store: TelemetryStore, opts: TelemetryOptions = {}): boolean {
  const env = opts.env ?? process.env
  if (telemetryEnvDisabled(env)) return false
  if (env.NODE_ENV === 'test' && !opts.fetchImpl) return false
  if (!posthogKey(env)) return false
  return readTelemetryConsent(store) === 'enabled'
}

// --- install id -------------------------------------------------------------------------------
export function readTelemetryInstallId(store: TelemetryStore): string | null {
  return readStoreSetting(store, SETTING.installId)
}
function ensureInstallId(store: TelemetryStore): string {
  const existing = readTelemetryInstallId(store)
  if (existing) return existing
  const id = randomUUID()
  writeStoreSetting(store, SETTING.installId, id)
  return id
}
/** Rotate the anonymous ID (a fresh UUID when enabled; otherwise cleared until next opt-in). */
export function resetTelemetryInstallId(store: TelemetryStore): string | null {
  deleteStoreSetting(store, SETTING.installId)
  deleteStoreSetting(store, SETTING.milestones)
  return readTelemetryConsent(store) === 'enabled' ? ensureInstallId(store) : null
}

// --- capture ----------------------------------------------------------------------------------
function kovoVersion(env: TelemetryEnv): string {
  const raw = (env.KOVO_VERSION ?? '').trim()
  return VERSION_RE.test(raw) ? raw : 'dev'
}
function deploymentMode(env: TelemetryEnv): 'docker' | 'local' {
  return env.KOVO_DATA_DIR === '/data' || existsSync('/.dockerenv') ? 'docker' : 'local'
}
function osPlatform(): string {
  return ['linux', 'darwin', 'win32'].includes(process.platform) ? process.platform : 'other'
}

/** Exact JSON body POSTed to `${host}/capture/` (also used verbatim for the UI preview). */
export function buildCapturePayload(event: TelemetryEventName, props: Record<string, unknown>, distinctId: string, env: TelemetryEnv = process.env) {
  const sanitized = sanitizeTelemetryProperties(event, props)
  if (!sanitized) return null
  return {
    api_key: posthogKey(env),
    event,
    distinct_id: distinctId,
    properties: {
      ...sanitized,
      kovo_version: kovoVersion(env),
      $ip: null,
      $geoip_disable: true,
      $process_person_profile: false,
    },
  }
}

/** Send one allowlisted event. Never throws; resolves `true` only on a 2xx from PostHog. */
export async function captureTelemetryEvent(
  store: TelemetryStore, event: TelemetryEventName, props: Record<string, unknown>, opts: TelemetryOptions = {},
): Promise<boolean> {
  const env = opts.env ?? process.env
  try {
    if (!isTelemetryActive(store, opts)) return false
    const payload = buildCapturePayload(event, props, ensureInstallId(store), env)
    if (!payload) return false
    const timeoutMs = Math.min(TELEMETRY_TIMEOUT_MS, Math.max(1, opts.timeoutMs ?? TELEMETRY_TIMEOUT_MS))
    const url = `${posthogHost(env)}/capture/`
    const init: RequestInit = {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    }
    // Default transport is the canonical EgressGateway (DNS-pinned, SSRF-checked, public HTTPS only).
    const res = opts.fetchImpl
      ? await opts.fetchImpl(url, init)
      : await egressFetch(url, init, {
          allowLocalLab: false, allowHttp: false, followRedirects: false,
          timeoutMs, maxResponseBytes: TELEMETRY_MAX_RESPONSE_BYTES, rejectUnauthorized: true,
        })
    return res.ok
  } catch (err) {
    // Deliberate swallow: telemetry must never surface errors into user flows (debug-only trace).
    if (env.KOVO_TELEMETRY_DEBUG === '1') console.debug('[kovo telemetry] capture failed:', err instanceof Error ? err.name : 'error')
    return false
  }
}

/** Fire-and-forget variant for product hooks. */
export function trackTelemetryEvent(store: TelemetryStore, event: TelemetryEventName, props: Record<string, unknown>, opts: TelemetryOptions = {}): void {
  void captureTelemetryEvent(store, event, props, opts)
}

/** Emit an onboarding milestone at most once per install ID (only recorded once actually active). */
export function trackOnboardingMilestone(
  store: TelemetryStore, milestone: OnboardingMilestone, props: Record<string, unknown> = {}, opts: TelemetryOptions = {},
): Promise<boolean> {
  try {
    if (!isTelemetryActive(store, opts)) return Promise.resolve(false)
    const sent = new Set((readStoreSetting(store, SETTING.milestones) ?? '').split(',').filter(Boolean))
    if (sent.has(milestone)) return Promise.resolve(false)
    sent.add(milestone)
    writeStoreSetting(store, SETTING.milestones, [...sent].join(','))
    return captureTelemetryEvent(store, 'kovo_onboarding_milestone', { ...props, milestone }, opts)
  } catch {
    return Promise.resolve(false)
  }
}

// --- consent + UI state -----------------------------------------------------------------------
export async function setTelemetryConsent(
  store: TelemetryStore, consent: 'enabled' | 'disabled', opts: TelemetryOptions & { dismissPostRunPrompt?: boolean } = {},
): Promise<void> {
  const previous = readTelemetryConsent(store)
  writeStoreSetting(store, SETTING.consent, consent)
  if (opts.dismissPostRunPrompt || consent === 'disabled') writeStoreSetting(store, SETTING.promptDismissed, '1')
  if (consent === 'disabled') {
    deleteStoreSetting(store, SETTING.installId)
    deleteStoreSetting(store, SETTING.milestones)
    return
  }
  if (previous !== 'enabled') {
    const env = opts.env ?? process.env
    await captureTelemetryEvent(store, 'kovo_telemetry_opted_in', { os_platform: osPlatform(), deployment_mode: deploymentMode(env) }, opts)
  }
}

function completedRunsCount(store: TelemetryStore): number {
  try { return countTerminalRuns(store) } catch { return 0 }
}

export function getTelemetryState(store: TelemetryStore, opts: TelemetryOptions = {}) {
  const env = opts.env ?? process.env
  const consent = readTelemetryConsent(store)
  const installId = consent === 'enabled' ? readTelemetryInstallId(store) : null
  const previewId = installId ?? '00000000-0000-4000-8000-000000000000'
  const samples: Array<[TelemetryEventName, Record<string, unknown>]> = [
    ['kovo_telemetry_opted_in', { os_platform: osPlatform(), deployment_mode: deploymentMode(env) }],
    ['kovo_onboarding_milestone', { milestone: 'model_configured', model_provider_class: 'openrouter', model_id: 'anthropic/claude-sonnet-5-5' }],
    ['kovo_run_completed', {
      outcome: 'completed', run_mode: 'blackbox', duration_sec_bucket: '5-15m', total_runs_count: 1,
      findings_critical: 0, findings_high: 1, findings_medium: 2, findings_low: 0, findings_confirmed_total: 3,
    }],
  ]
  return {
    configured: Boolean(posthogKey(env)) || env.KOVO_TELEMETRY_PREVIEW === '1',
    envDisabled: telemetryEnvDisabled(env),
    consent,
    postRunPromptDismissed: readStoreSetting(store, SETTING.promptDismissed) === '1',
    completedRunsCount: completedRunsCount(store),
    installIdPreview: installId ? `${installId.slice(0, 8)}…` : null,
    previewEvents: samples.flatMap(([event, props]) => {
      const payload = buildCapturePayload(event, props, previewId, env)
      return payload ? [{ event: payload.event, properties: payload.properties as Record<string, TelemetryPropertyValue> }] : []
    }),
  }
}
export type TelemetryState = ReturnType<typeof getTelemetryState>
