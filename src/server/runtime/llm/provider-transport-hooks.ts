/**
 * Provider transport hooks — a small, provider-agnostic extension seam for endpoint-specific
 * transport quirks (extra session-affinity headers, proactive rate-limit cooldowns read from
 * response headers) without hardcoding any vendor into the model runtime.
 *
 * The product registers no hooks by default; integrators register them at process startup.
 * Hooks never see or set credentials: reserved auth/transport headers returned by a hook are
 * dropped, and a throwing hook is skipped with a one-time warning instead of failing the call.
 */

export interface ProviderBeforeRequestContext {
  /** Profile base endpoint, e.g. `https://api.example.com/v1`. */
  readonly endpoint: string
  readonly model: string
  /** Caller-resolved session id, when one exists. */
  readonly sessionId?: string
  readonly runId?: string
  /** Call scenario label (e.g. `chain-planner`). */
  readonly scenario?: string
}

export interface ProviderBeforeRequestResult {
  headers?: Record<string, string>
  /** Session id to use when the caller has none (prompt-cache / affinity routing). */
  sessionId?: string
}

export interface ProviderResponseCooldownContext {
  readonly endpoint: string
  readonly status: number
  readonly headers: Headers
}

export interface ProviderResponseCooldown {
  cooldownMs: number
  reason: string
}

export interface ProviderTransportHook {
  id: string
  /** Return `{ headers, sessionId }`, or a plain header record, or nothing. */
  beforeRequest?: (ctx: ProviderBeforeRequestContext) => ProviderBeforeRequestResult | Record<string, string> | void
  inspectResponseCooldown?: (ctx: ProviderResponseCooldownContext) => ProviderResponseCooldown | null
}

/** Headers a hook may never set: credentials and framing stay owned by the runtime. */
const RESERVED_HEADERS = new Set([
  'authorization', 'x-api-key', 'api-key', 'proxy-authorization', 'cookie',
  'host', 'content-length', 'content-type', 'transfer-encoding', 'connection',
])

const hooks = new Map<string, ProviderTransportHook>()
const warnedHookIds = new Set<string>()

export function registerProviderTransportHook(hook: ProviderTransportHook): () => void {
  const id = hook.id?.trim()
  if (!id) throw new Error('Provider transport hooks require a non-empty id.')
  hooks.set(id, hook)
  return () => unregisterProviderTransportHook(id)
}

export function unregisterProviderTransportHook(id: string): boolean {
  return hooks.delete(id)
}

function warnHookFailure(id: string, phase: string, error: unknown): void {
  if (warnedHookIds.has(id)) return
  warnedHookIds.add(id)
  const message = error instanceof Error ? error.message : String(error)
  console.warn(`[provider-transport-hooks] hook "${id}" threw in ${phase}; skipping it: ${message}`)
}

function normalizeBeforeRequest(raw: unknown): ProviderBeforeRequestResult {
  if (!raw || typeof raw !== 'object') return {}
  const record = raw as Record<string, unknown>
  const structured = 'headers' in record || 'sessionId' in record
  const headerSource = structured ? record.headers : record
  const headers: Record<string, string> = {}
  if (headerSource && typeof headerSource === 'object') {
    for (const [name, value] of Object.entries(headerSource as Record<string, unknown>)) {
      const key = name.trim().toLowerCase()
      if (!key || RESERVED_HEADERS.has(key) || typeof value !== 'string' || !value.trim()) continue
      headers[key] = value
    }
  }
  const sessionId = structured && typeof record.sessionId === 'string' && record.sessionId.trim()
    ? record.sessionId.trim()
    : undefined
  return { headers, ...(sessionId ? { sessionId } : {}) }
}

/**
 * Runs every `beforeRequest` hook in registration order and returns the merged headers plus the
 * effective session id: the caller's own id when present, else the first hook-provided one
 * (later hooks see it in `ctx.sessionId`). Earlier hooks win header-name conflicts.
 */
export function runProviderBeforeRequestHooks(ctx: ProviderBeforeRequestContext): { headers: Record<string, string>; sessionId?: string } {
  const headers: Record<string, string> = {}
  let sessionId = ctx.sessionId?.trim() || undefined
  for (const hook of hooks.values()) {
    if (!hook.beforeRequest) continue
    let result: ProviderBeforeRequestResult
    try {
      result = normalizeBeforeRequest(hook.beforeRequest({ ...ctx, sessionId }))
    } catch (error) {
      warnHookFailure(hook.id, 'beforeRequest', error)
      continue
    }
    for (const [name, value] of Object.entries(result.headers ?? {})) {
      if (!(name in headers)) headers[name] = value
    }
    sessionId ??= result.sessionId
  }
  return sessionId ? { headers, sessionId } : { headers }
}

/** Longest cooldown any hook requests for this response, or `null`. */
export function runProviderResponseCooldownHooks(ctx: ProviderResponseCooldownContext): ProviderResponseCooldown | null {
  let longest: ProviderResponseCooldown | null = null
  for (const hook of hooks.values()) {
    if (!hook.inspectResponseCooldown) continue
    let result: ProviderResponseCooldown | null
    try {
      result = hook.inspectResponseCooldown(ctx)
    } catch (error) {
      warnHookFailure(hook.id, 'inspectResponseCooldown', error)
      continue
    }
    if (!result || !Number.isFinite(result.cooldownMs) || result.cooldownMs < 0) continue
    if (!longest || result.cooldownMs > longest.cooldownMs) {
      longest = { cooldownMs: result.cooldownMs, reason: result.reason || `Provider transport hook "${hook.id}" requested a cooldown.` }
    }
  }
  return longest
}
