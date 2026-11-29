/**
 * Layer-3 verification support primitives shared by the replay verifier (layer `verify`, D6=B I/O half;
 * demoted out of the R3-05 kernel by W4-A3 — its pure verdict primitives live in `src/server/kernel/support/`).
 *
 * Responsibilities:
 *   1. Re-export of the pure kernel noise-tolerant structural comparison
 *      (`kernel/support/structural-diff.ts`) and boolean-pair parity guard (`kernel/support/boolean-pair.ts`)
 *      for the verify-layer callers.
 *   2. Two-stage async OOB correlation: a durable `pending_oob` subscription plus a short
 *      immediate check, then `awaitAny()` up to the caller's run budget and `promoteLate()` so
 *      background-worker callbacks are promoted into verified candidates.
 *
 * This module is stateless and imports only the public relay/broker seam.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import type { Grant, WireCredentialProvenance } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { isDerivedCapabilityHandle, type InjectCapabilityTarget } from '../../boundary/custody/derived.ts'
import type { HostCredentialPlacement } from '../../host-fact-log.ts'
import { stripBooleanPredicateSuffix } from '../../proof-kernel/boolean-differential.ts'
export { stripBooleanPredicateSuffix }
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import {
  DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN,
  HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  HARD_MAX_ASYNC_POLL_CALLS_PER_RUN,
  RunAsyncPollBudgetLedger,
  type AsyncPollBudgetUsage,
} from '../../run-safety-budgets.ts'
import { compileSafeClaimRegex, MAX_CLAIM_REGEX_HAYSTACK } from '../../safe-regex.ts'
import type { Store } from '../../store.ts'

// ---------------------------------------------------------------------------
// Structural (noise-tolerant) comparison + worker-visible digests: pure R3-05 kernel primitives
// (`src/server/kernel/support/structural-diff.ts`), re-exported for the verify-layer callers.
// ---------------------------------------------------------------------------

import { structuralDiff } from '../../kernel/support/structural-diff.ts'
export {
  MAX_STRUCTURAL_NORMALIZE_BYTES,
  computeWorkerVisibleBodyDigest,
  evaluateWorkerStructuralDiff,
  intersectStructuralDeltas,
  normalizeStructuralTokens,
  structuralDiff,
  structuralDiffNormalized,
} from '../../kernel/support/structural-diff.ts'
export type { StructuralDiff, WorkerStructuralDiffResult } from '../../kernel/support/structural-diff.ts'

/** Similarity over noise-normalized tokens (1 = structurally identical). */
export function structuralSimilarity(a: string, b: string): number {
  return structuralDiff(a, b).similarity
}

// ---------------------------------------------------------------------------
// R3-H-2: Safe async.awaitResult predicate & run-scoped call/attempt budget
// ---------------------------------------------------------------------------

export {
  DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN,
  HARD_MAX_ASYNC_POLL_CALLS_PER_RUN,
  DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
}

const runAsyncPollBudgets = new RunAsyncPollBudgetLedger({
  defaultMaxCallsPerRun: DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN,
  hardMaxCallsPerRun: HARD_MAX_ASYNC_POLL_CALLS_PER_RUN,
  defaultMaxAttemptsPerRun: DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  hardMaxAttemptsPerRun: HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
})

export function consumeRunAsyncPollCallBudget(runId: string, maxPerRun?: number, maxTrackedRuns?: number): number {
  return runAsyncPollBudgets.consumeCall(runId, maxPerRun, maxTrackedRuns)
}

export function consumeRunAsyncPollAttemptBudget(runId: string, maxPerRun?: number, maxTrackedRuns?: number): number {
  return runAsyncPollBudgets.consumeAttempt(runId, maxPerRun, maxTrackedRuns)
}

export function getRunAsyncPollBudgetUsage(runId: string): AsyncPollBudgetUsage {
  return runAsyncPollBudgets.getUsage(runId)
}

export function resetRunAsyncPollBudgets(runId?: string): void {
  runAsyncPollBudgets.delete(runId)
}

registerRunDisposer('verify-support:async-poll-budgets', runId => {
  resetRunAsyncPollBudgets(runId)
})

export interface CompiledAsyncPredicate {
  readonly empty: boolean
  readonly expectedStatuses?: readonly unknown[]
  readonly bodyContains?: string
  readonly bodyRegex?: RegExp
  readonly jsonPath?: string
  readonly hasJsonEquals: boolean
  readonly jsonEqualsSerialized?: string
  readonly jsonInSerialized?: readonly string[]
  readonly jsonRegex?: RegExp
  readonly headerNameLower?: string
  readonly headerEquals?: string
  readonly headerRegex?: RegExp
}

function compileSafeAsyncRegex(pattern: string, label: string): RegExp {
  const compiled = compileSafeClaimRegex(pattern, { maxLength: 256 })
  if (!compiled.ok) {
    throw new Error(`async.awaitResult ${label} regex rejected: ${compiled.reason}`)
  }
  return compiled.regex
}

/** R3-H-2: Compile & validate worker-supplied async.awaitResult predicate via safe-regex before polling. */
export function compileAsyncMatchPredicate(predicate: Record<string, unknown> | null): CompiledAsyncPredicate {
  if (!predicate || Object.keys(predicate).length === 0) {
    return { empty: true, hasJsonEquals: false }
  }
  const expectedStatuses = predicate.status !== undefined
    ? (Array.isArray(predicate.status) ? predicate.status : [predicate.status])
    : undefined
  const bodyContains = typeof predicate.bodyContains === 'string' ? predicate.bodyContains : undefined
  const bodyRegex = typeof predicate.bodyMatches === 'string'
    ? compileSafeAsyncRegex(predicate.bodyMatches, 'bodyMatches')
    : undefined
  const jsonPath = typeof predicate.jsonPath === 'string' && predicate.jsonPath.trim()
    ? predicate.jsonPath.trim()
    : undefined
  const hasJsonEquals = jsonPath !== undefined && predicate.equals !== undefined
  const jsonEqualsSerialized = hasJsonEquals ? JSON.stringify(predicate.equals) : undefined
  const jsonInSerialized = jsonPath !== undefined && Array.isArray(predicate.in)
    ? predicate.in.map(v => JSON.stringify(v))
    : undefined
  const jsonRegex = jsonPath !== undefined && typeof predicate.matches === 'string'
    ? compileSafeAsyncRegex(predicate.matches, 'jsonPath matches')
    : undefined
  const rawHeader = predicate.header && typeof predicate.header === 'object' && !Array.isArray(predicate.header)
    ? (predicate.header as Record<string, unknown>)
    : null
  const headerNameLower = rawHeader && typeof rawHeader.name === 'string' ? rawHeader.name.toLowerCase() : undefined
  const headerEquals = headerNameLower && typeof rawHeader?.equals === 'string' ? rawHeader.equals : undefined
  const headerRegex = headerNameLower && typeof rawHeader?.matches === 'string'
    ? compileSafeAsyncRegex(rawHeader.matches, 'header matches')
    : undefined
  return {
    empty: false,
    ...(expectedStatuses ? { expectedStatuses } : {}),
    ...(bodyContains !== undefined ? { bodyContains } : {}),
    ...(bodyRegex ? { bodyRegex } : {}),
    ...(jsonPath ? { jsonPath } : {}),
    hasJsonEquals,
    ...(jsonEqualsSerialized !== undefined ? { jsonEqualsSerialized } : {}),
    ...(jsonInSerialized ? { jsonInSerialized } : {}),
    ...(jsonRegex ? { jsonRegex } : {}),
    ...(headerNameLower ? { headerNameLower } : {}),
    ...(headerEquals !== undefined ? { headerEquals } : {}),
    ...(headerRegex ? { headerRegex } : {}),
  }
}

/** R3-H-2: Evaluate a compiled predicate strictly over worker-visible scrubbed response data. */
export function evaluateAsyncMatchPredicate(
  compiled: CompiledAsyncPredicate,
  pollOutcome: { status: number; body: string; headers: Record<string, string> },
  evalJsonPath: (root: unknown, path: string) => { found: boolean; value?: unknown },
): boolean {
  if (compiled.empty) {
    return pollOutcome.status >= 200 && pollOutcome.status < 300 && pollOutcome.body.trim().length > 0
  }
  if (compiled.expectedStatuses && !compiled.expectedStatuses.includes(pollOutcome.status)) return false
  if (compiled.bodyContains !== undefined && !pollOutcome.body.includes(compiled.bodyContains)) return false
  if (compiled.bodyRegex && !compiled.bodyRegex.test(pollOutcome.body.slice(0, MAX_CLAIM_REGEX_HAYSTACK))) return false
  if (compiled.jsonPath) {
    let parsed: unknown
    try { parsed = JSON.parse(pollOutcome.body) } catch { return false }
    const evalRes = evalJsonPath(parsed, compiled.jsonPath)
    if (!evalRes.found) return false
    const serialized = JSON.stringify(evalRes.value)
    if (compiled.hasJsonEquals && serialized !== compiled.jsonEqualsSerialized) return false
    if (compiled.jsonInSerialized && !compiled.jsonInSerialized.includes(serialized)) return false
    if (compiled.jsonRegex && !compiled.jsonRegex.test(String(evalRes.value ?? '').slice(0, MAX_CLAIM_REGEX_HAYSTACK))) return false
  }
  if (compiled.headerNameLower) {
    const val = Object.entries(pollOutcome.headers).find(([k]) => k.toLowerCase() === compiled.headerNameLower)?.[1]
    if (val === undefined) return false
    if (compiled.headerEquals !== undefined && val !== compiled.headerEquals) return false
    if (compiled.headerRegex && !compiled.headerRegex.test(val.slice(0, MAX_CLAIM_REGEX_HAYSTACK))) return false
  }
  return true
}

// ---------------------------------------------------------------------------
// R3-H-5: Explicit host-derived wire auth placement stamp
// ---------------------------------------------------------------------------

/**
 * Authoritative host-derived wire credential placement stamped directly from host injection
 * and broker wire provenance (R3-H-5), extending `HostCredentialPlacement` for Stream 4b.
 */
export interface HostAuthPlacement extends HostCredentialPlacement {
  readonly wireAuthHeaders?: readonly string[]
  readonly vaultCookieNames?: readonly string[]
  readonly authSources?: readonly string[]
  readonly capabilityAuthInjected?: boolean
  readonly basePersonaDropped?: boolean
}

const NON_AUTH_WIRE_HEADERS = new Set(['cookie', 'x-csrf-token', 'x-xsrf-token'])
const AUTH_COOKIE_PICK_RE = /(?:^|[._-])(?:sid|sess|session|sessionid|auth|token|jwt|access|identity|connect\.sid|jsessionid|phpsessid|asp\.net_sessionid)(?:$|[._-])/i
const COSMETIC_COOKIE_PICK_RE = /^(?:theme|locale|lang|tz|timezone|prefs?|ab_?test|ga|_ga|_gid|csrftoken|csrf[_-]?token|xsrf[_-]?token|_csrf)$/i

function pickHostVaultCookieName(names: readonly string[]): string | null {
  if (names.length === 0) return null
  return names.find(n => AUTH_COOKIE_PICK_RE.test(n))
    ?? names.find(n => !COSMETIC_COOKIE_PICK_RE.test(n))
    ?? names[0]
    ?? null
}

/**
 * Build an explicit, authoritative `HostAuthPlacement` directly from host injection state and
 * broker-observed `WireCredentialProvenance` (never fooled by worker-named capability cookies).
 */
export function buildHostAuthPlacement(input: {
  wireProvenance?: WireCredentialProvenance
  injectedAuthHeaders?: Readonly<Record<string, string>>
  capabilityTargets?: readonly ('cookie' | 'bearer' | 'header' | 'query' | 'body')[]
  basePersonaAuthKind?: 'cookie' | 'bearer' | 'header' | 'none' | null
  basePersonaDropped?: boolean
  requestHeaders?: Readonly<Record<string, string>> | null
}): HostAuthPlacement {
  const wp = input.wireProvenance
  const capTargets = [...new Set(input.capabilityTargets ?? [])]
  const capAuthInjected = Boolean(
    (input.injectedAuthHeaders && Object.keys(input.injectedAuthHeaders).length > 0)
    || capTargets.some(t => t === 'bearer' || t === 'cookie' || t === 'header'),
  )
  const wireAuthSet = new Set<string>()
  for (const h of [...(wp?.headerNames ?? []), ...(wp?.vaultHeaderNames ?? []), ...(wp?.callerAuthHeaderNames ?? [])]) {
    const lower = h.toLowerCase()
    if (!NON_AUTH_WIRE_HEADERS.has(lower)) wireAuthSet.add(lower)
  }
  for (const k of Object.keys(input.injectedAuthHeaders ?? {})) {
    const lower = k.toLowerCase()
    if (!NON_AUTH_WIRE_HEADERS.has(lower)) wireAuthSet.add(lower)
  }
  for (const [k, v] of Object.entries(input.requestHeaders ?? {})) {
    const lower = k.toLowerCase()
    if (v && (lower === 'authorization' || lower === 'x-api-key' || lower === 'x-auth-token' || lower === 'proxy-authorization')) {
      wireAuthSet.add(lower)
    }
  }
  const wireAuthHeaders = [...wireAuthSet].sort()

  // Only host persona-vault cookies (never worker-named capability cookies) populate vaultCookieNames.
  const vaultCookieNames = capAuthInjected
    ? []
    : [...new Set(wp?.vaultCookieNames ?? [])].sort()
  const jarCookieNames = [...new Set(wp?.jarCookieNames ?? [])].sort()
  const hostBoundCookies = [...new Set([...vaultCookieNames, ...jarCookieNames])].sort()

  const injectedAuthVal = Object.entries(input.injectedAuthHeaders ?? {}).find(([k]) => /^authorization$/i.test(k))?.[1]
  const reqAuthVal = Object.entries(input.requestHeaders ?? {}).find(([k]) => /^authorization$/i.test(k))?.[1]
  const activeBaseKind = input.basePersonaDropped ? null : (input.basePersonaAuthKind ?? null)

  const hasBearer = activeBaseKind === 'bearer'
    || capTargets.includes('bearer')
    || Boolean(injectedAuthVal && /^bearer\s+/i.test(injectedAuthVal))
    || Boolean(reqAuthVal && /^bearer\s+/i.test(reqAuthVal))
  const hasHeaderAuth = activeBaseKind === 'header'
    || capTargets.includes('header')
    || wireAuthHeaders.some(h => h !== 'authorization' || !hasBearer)
  const hasCookie = (wp?.cookieNames.length ?? 0) > 0
    || (wp?.vaultCookieNames.length ?? 0) > 0
    || jarCookieNames.length > 0
    || capTargets.includes('cookie')
    || Object.keys(input.injectedAuthHeaders ?? {}).some(k => /^cookie$/i.test(k))
    || Boolean(!wp && Object.entries(input.requestHeaders ?? {}).some(([k, v]) => /^cookie$/i.test(k) && v.length > 0))

  const mixed = (hasBearer || hasHeaderAuth) && hasCookie
  const personaAuthKind: HostAuthPlacement['personaAuthKind'] = hasBearer
    ? 'bearer'
    : hasHeaderAuth
      ? 'header'
      : hasCookie
        ? 'cookie'
        : 'none'
  const authenticatingCookieName = hasCookie && !mixed
    ? pickHostVaultCookieName(hostBoundCookies)
    : null

  return Object.freeze({
    personaAuthKind,
    mixed,
    ...(capTargets.length > 0 ? { capabilityTargets: Object.freeze(capTargets) } : {}),
    ...(hostBoundCookies.length > 0 ? { jarCookieNames: Object.freeze(hostBoundCookies) } : {}),
    vaultCookieNames: Object.freeze(vaultCookieNames),
    ...(wireAuthHeaders.length > 0 ? { headerNames: Object.freeze(wireAuthHeaders), wireAuthHeaders: Object.freeze(wireAuthHeaders) } : {}),
    authenticatingCookieName,
    ...(wp?.sources?.length ? { authSources: Object.freeze([...wp.sources]) } : {}),
    ...(capAuthInjected ? { capabilityAuthInjected: true } : {}),
    ...(input.basePersonaDropped ? { basePersonaDropped: true } : {}),
  })
}

export interface ParsedCapabilityArg {
  handle: string
  target?: InjectCapabilityTarget
  headerName?: string
  cookieName?: string
  queryParam?: string
}

const INJECT_CAPABILITY_TARGETS = new Set<InjectCapabilityTarget>(['bearer', 'header', 'cookie', 'url'])
const CAPABILITY_OBJECT_HANDLE_KEYS = ['handle', 'derivedHandle', 'cap_id', 'capabilityHandle', 'capability', 'sealedHandle', 'capId', 'capabilityId'] as const

export function parseCapabilityArg(args: Record<string, unknown>): ParsedCapabilityArg | null {
  const raw = args.capability
  if (raw === undefined || raw === null) return null
  let targetRaw = args.capabilityTarget ?? args.capability_target
  let headerNameRaw = args.capabilityHeaderName ?? args.capability_header_name
  let cookieNameRaw = args.capabilityCookieName ?? args.capability_cookie_name
  let queryParamRaw = args.capabilityQueryParam ?? args.capability_query_param
  let handle = ''
  if (typeof raw === 'string') {
    handle = raw.trim()
  } else {
    const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null
    const aliasVals = obj ? CAPABILITY_OBJECT_HANDLE_KEYS.map(k => obj[k]).filter(v => v !== undefined && v !== null) : []
    const trimmedHandles = aliasVals.every((v): v is string => typeof v === 'string' && v.trim().length > 0) ? [...new Set(aliasVals.map(v => v.trim()))] : []
    if (!obj || aliasVals.length === 0 || trimmedHandles.length !== 1) throw new Error('capability must be a handle string or { handle, target?, headerName?, cookieName?, queryParam? }.')
    handle = trimmedHandles[0]!
    targetRaw = obj.target ?? targetRaw
    headerNameRaw = obj.headerName ?? obj.header_name ?? headerNameRaw
    cookieNameRaw = obj.cookieName ?? obj.cookie_name ?? cookieNameRaw
    queryParamRaw = obj.queryParam ?? obj.query_param ?? queryParamRaw
  }
  if (!isDerivedCapabilityHandle(handle)) throw new Error(`Invalid derived capability handle "${handle}".`)
  let target: InjectCapabilityTarget | undefined
  if (targetRaw !== undefined) {
    if (typeof targetRaw !== 'string' || !INJECT_CAPABILITY_TARGETS.has(targetRaw as InjectCapabilityTarget)) throw new Error(`Unsupported capability target "${String(targetRaw)}".`)
    target = targetRaw as InjectCapabilityTarget
  }
  return {
    handle,
    ...(target ? { target } : {}),
    ...(typeof headerNameRaw === 'string' && headerNameRaw.trim() ? { headerName: headerNameRaw.trim() } : {}),
    ...(typeof cookieNameRaw === 'string' && cookieNameRaw.trim() ? { cookieName: cookieNameRaw.trim() } : {}),
    ...(typeof queryParamRaw === 'string' && queryParamRaw.trim() ? { queryParam: queryParamRaw.trim() } : {}),
  }
}

export function resolvePersonaAuthKind(persona: ResolvedPersona | undefined): 'cookie' | 'bearer' | 'header' | 'none' | null {
  if (!persona) return null
  if (persona.authKind === 'bearer' || persona.session?.headerType === 'bearer') return 'bearer'
  if (persona.authKind === 'cookie' || persona.session?.headerType === 'cookie') return 'cookie'
  if (persona.authKind === 'header' || persona.session?.headerType === 'header') return 'header'
  return null
}

// ---------------------------------------------------------------------------
// R4-C-1 / R3-C-4: Host-minted boolean pairs & canonical predicate parity
// ---------------------------------------------------------------------------

export { mintHostBooleanPair, verifyBooleanArmBaseParity } from '../../kernel/support/boolean-pair.ts'
export type { BooleanPairMintOracle, BooleanPairStyle, HostMintedBooleanPair } from '../../kernel/support/boolean-pair.ts'


// ---------------------------------------------------------------------------
// Async OOB correlation
// ---------------------------------------------------------------------------

export interface CanaryWaitOutcome {
  triggered: boolean
  stage: 'immediate' | 'late' | 'none'
  detail: Record<string, unknown> | null
  subscriptionId: string | null
  promoted: boolean
}

export interface ReplayCanaryWaitOptions {
  immediateMs?: number
  /** Total polling budget; bounded by the caller's run deadline signal. */
  budgetMs?: number
  pollMs?: number
  now?: () => number
  signal?: AbortSignal
}

export const defaultReplayCanaryImmediateMs = 3_000

/**
 * Registers a durable `pending_oob` subscription, performs an immediate in-memory check, then
 * polls via `awaitAny` up to the run budget and `promoteLate()`s any callback that landed outside
 * the immediate window. The subscription stays pending (and promotes later at run level) when no
 * callback arrived in the budget.
 */
export async function awaitReplayCanary(
  broker: CanaryBroker,
  input: { runId: string; assignmentId: string; token: string; canaryId?: string },
  options: ReplayCanaryWaitOptions = {},
): Promise<CanaryWaitOutcome> {
  const now = options.now ?? (() => Date.now())
  const immediateMs = Math.max(0, options.immediateMs ?? defaultReplayCanaryImmediateMs)
  const budgetMs = Math.max(0, options.budgetMs ?? immediateMs)
  let subscriptionId: string | null = null
  let subscriptionCreatedAt: number | null = null
  try {
    const subscription = broker.subscribe({
      runId: input.runId,
      assignmentId: input.assignmentId,
      // The canary id binds the subscription to the minted token; fall back to the token itself
      // when the caller only has an opaque handle.
      canaryId: input.canaryId ?? input.token,
      token: input.token,
      // Empty artifact: real callbacks rarely carry Kovo's artifact header, and a truthy
      // artifact would reject them at ingest. Token↔canary binding is the causal link.
      artifact: '',
      immediateMs,
    })
    subscriptionId = subscription.id
    subscriptionCreatedAt = subscription.createdAt
  } catch {
    // Relays that cannot persist subscriptions must not break a synchronous OOB proof.
    subscriptionId = null
  }
  // Anchor the immediate window at subscription creation, not at this call: a repeated check
  // for an existing pending subscription must still classify a late callback as late.
  const immediateDeadline = (subscriptionCreatedAt ?? now()) + immediateMs
  const readCheck = () => broker.checkCanary(input.token, { runId: input.runId })
  let check = readCheck()
  if (check.hit) {
    broker.promoteLate({ runId: input.runId, now: now() })
    const at = typeof check.detail?.timestamp === 'number'
      ? check.detail.timestamp
      : typeof check.detail?.receivedAt === 'number' ? check.detail.receivedAt : null
    const stage = at !== null && at > immediateDeadline ? 'late' : 'immediate'
    return { triggered: true, stage, detail: check.detail ?? null, subscriptionId, promoted: false }
  }
  let callbackReceivedAt: number | null = null
  try {
    const awaited = await broker.awaitAny({ token: input.token, runId: input.runId }, {
      timeoutMs: budgetMs,
      pollMs: options.pollMs ?? 150,
      ...(options.signal ? { signal: options.signal } : {}),
    })
    callbackReceivedAt = awaited.callback?.receivedAt ?? null
  } catch {
    // Polling failures fall through to the recorded in-memory hit check below.
  }
  const promotions = broker.promoteLate({ runId: input.runId, now: now() })
  const promotion = promotions.find(item => item.subscription.token === input.token)
  if (promotion?.subscription.id) subscriptionId = promotion.subscription.id
  check = readCheck()
  if (check.hit || promotion) {
    const receivedAt = callbackReceivedAt ?? promotion?.callback.receivedAt ?? null
    const stage = receivedAt !== null && receivedAt > immediateDeadline ? 'late' : 'immediate'
    return { triggered: true, stage, detail: check.detail ?? null, subscriptionId, promoted: Boolean(promotion) }
  }
  return { triggered: false, stage: 'none', detail: check.detail ?? null, subscriptionId, promoted: false }
}

// ---------------------------------------------------------------------------
// Canary session (brokered relay or standalone loopback)
// ---------------------------------------------------------------------------

export interface EphemeralCanarySession {
  mint(purpose: string): { token: string; url: string; dnsHost: string }
  check(token: string): { triggered: boolean; detail: Record<string, unknown> | null }
  /** Two-stage wait: short immediate window, then a durable subscription with late promotion. */
  waitForCallback(token: string, signal: AbortSignal, options?: { immediateMs?: number; budgetMs?: number }): Promise<CanaryWaitOutcome>
  close(): Promise<void>
}

export async function openCanarySession(
  canaryBroker: CanaryBroker | undefined,
  storage: Store | undefined,
  runId: string | undefined,
  assignmentId: string,
  origin?: string,
): Promise<EphemeralCanarySession> {
  if (canaryBroker) {
    const info = await canaryBroker.startListener()
    const effectiveRunId = runId ?? 'replay-verifier'
    const baseUrl = info.effectiveBaseUrl ?? ''
    const canaryIds = new Map<string, string>()
    return {
      mint(purpose: string) {
        const minted = canaryBroker.mintCanary(
          effectiveRunId,
          purpose,
          origin,
          storage ? { storage, assignmentId } : undefined,
        )
        canaryIds.set(minted.token, minted.id)
        return {
          token: minted.token,
          url: minted.httpUrl || `${baseUrl}/c/${minted.token}`,
          dnsHost: minted.dnsHost,
        }
      },
      check(token: string) {
        const res = canaryBroker.checkCanary(token, storage ? { storage, runId: effectiveRunId } : undefined)
        return { triggered: res.hit, detail: res.detail }
      },
      waitForCallback(token, signal, options = {}) {
        return awaitReplayCanary(canaryBroker, {
          runId: effectiveRunId,
          assignmentId,
          token,
          ...(canaryIds.has(token) ? { canaryId: canaryIds.get(token)! } : {}),
        }, {
          ...(options.immediateMs !== undefined ? { immediateMs: options.immediateMs } : {}),
          ...(options.budgetMs !== undefined ? { budgetMs: options.budgetMs } : {}),
          signal,
        })
      },
      async close() { /* Managed by host CanaryBroker lifecycle */ },
    }
  }

  // Standalone ephemeral loopback canary listener (used in unit tests without a CanaryBroker).
  const callbacks = new Map<string, Record<string, unknown>>()
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const match = /^\/c\/(kovo-canary-[a-f0-9]{24})$/.exec(url.pathname)
    if (match) {
      callbacks.set(match[1], {
        method: req.method ?? 'GET',
        path: url.pathname,
        receivedAt: new Date().toISOString(),
      })
    }
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end('kovo-canary-ok')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    server.close()
    throw new Error('Could not bind ephemeral replay canary listener.')
  }
  const baseUrl = `http://127.0.0.1:${addr.port}`
  return {
    mint() {
      const token = `kovo-canary-${randomBytes(12).toString('hex')}`
      return { token, url: `${baseUrl}/c/${token}`, dnsHost: `${token}.canary.kovo.invalid` }
    },
    check(token: string) {
      const detail = callbacks.get(token) ?? null
      return { triggered: Boolean(detail), detail }
    },
    async waitForCallback(token, signal) {
      // Unchanged no-relay behaviour: ten 150 ms polls (1.5 s total).
      let detail = callbacks.get(token) ?? null
      for (let attempt = 0; attempt < 10 && !detail; attempt += 1) {
        await sleepAbortable(150, signal)
        detail = callbacks.get(token) ?? null
      }
      return {
        triggered: Boolean(detail),
        stage: detail ? 'immediate' : 'none',
        detail,
        subscriptionId: null,
        promoted: false,
      }
    },
    async close() {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

async function sleepAbortable(ms: number, signal: AbortSignal) {
  if (signal.aborted) throw signal.reason
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

// ---------------------------------------------------------------------------
// P0 #2: `signed_url_mint` host-verified runtime oracle — pure R3-05 kernel
// (`src/server/kernel/support/signed-url-mint.ts`); only its types are re-exported here.
// ---------------------------------------------------------------------------

export type {
  ParsedSignedCloudUrl,
  SignedCloudStorageProvider,
  SignedUrlMintAssessment,
  SignedUrlMintExchange,
  SignedUrlMintVariant,
} from '../../kernel/support/signed-url-parse.ts'

// ---------------------------------------------------------------------------
// R4-H-4 / R4-C-2: Worker-visible digest & challenge sanitization primitives
// ---------------------------------------------------------------------------


const MAX_WORKER_PREVIEW_BODY_LEN = 512 * 1024

/**
 * R4-H-4 / R4-C-2: Defense-in-depth sanitizer applied inside `scrubRecord`:
 *  1. Strips `expectedOutput`, `operandA`, `operandB`, `operator`, and `expressionSyntax`
 *     from any worker-facing host-minted expression challenge object so workers never
 *     receive challenge answers or operands.
 *  2. Recomputes `bodySha256`/`bodyBytes` from an already-scrubbed sibling `body` field
 *     whenever `body` is below the 512 KiB truncation cap, preventing raw digests from
 *     slipping through any RPC summary.
 *  3. Replaces any raw `observedValueDigests` hex entries with host-keyed HMAC digests.
 */
export function sanitizeWorkerFacingObject<T>(value: T, hmacKey: string): T {
  const walk = (node: unknown, depth: number): unknown => {
    if (depth > 16 || node === null || node === undefined || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(item => walk(item, depth + 1))
    const rec = node as Record<string, unknown>
    const isExprChallenge = typeof rec.challengeId === 'string'
      && rec.challengeId.startsWith('expr_')
      && ('expectedOutput' in rec || 'operandA' in rec || 'operandB' in rec || 'expressionSyntax' in rec)
    if (isExprChallenge) {
      return {
        challengeId: rec.challengeId,
        ...(typeof rec.family === 'string' ? { family: rec.family } : {}),
        ...(typeof rec.mintedAtMs === 'number' ? { mintedAtMs: rec.mintedAtMs } : {}),
      }
    }
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(rec)) {
      if (k === 'observedValueDigests' && Array.isArray(v)) {
        out[k] = v.map(item => (typeof item === 'string'
          ? createHmac('sha256', hmacKey).update(item, 'utf8').digest('hex')
          : walk(item, depth + 1)))
        continue
      }
      out[k] = walk(v, depth + 1)
    }
    if (
      typeof out.body === 'string'
      && out.body.length < MAX_WORKER_PREVIEW_BODY_LEN
      && ('bodySha256' in out || 'bodyBytes' in out)
    ) {
      if ('bodySha256' in out) out.bodySha256 = createHash('sha256').update(out.body, 'utf8').digest('hex')
      if ('bodyBytes' in out) out.bodyBytes = Buffer.byteLength(out.body, 'utf8')
    }
    return out
  }
  return walk(value, 0) as T
}

// ---------------------------------------------------------------------------
// Synthetic authMutation passthrough validation (paired with @fix-synth-auth-probe)
// ---------------------------------------------------------------------------

const SYNTHETIC_AUTH_MUTATION_KINDS = new Set(['synthetic_invalid_bearer', 'synthetic_invalid_api_key'])
const PERSONA_AUTH_MUTATION_KINDS = new Set([
  'alg_none',
  'strip_signature',
  'expired_replay',
  'rs256_to_hs256_jwks',
  'kid_inject',
  'jku_x5u_canary',
  'claim_swap',
])
const SAFE_API_KEY_HEADER_RE = /^[A-Za-z0-9_-]{1,64}$/

/**
 * Validate and normalize RPC `authMutation` arguments.
 * Allows `synthetic_invalid_bearer` and `synthetic_invalid_api_key` without a persona handle,
 * while keeping persona-mutating kinds strictly fail-closed when `persona` is absent.
 */
export function parseVerifyAuthMutation(
  raw: unknown,
  persona: string | undefined,
): Record<string, unknown> | undefined {
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('authMutation must be an object with a valid `kind`.')
  }
  const rec = raw as Record<string, unknown>
  const kind = typeof rec.kind === 'string' ? rec.kind.trim() : ''
  if (SYNTHETIC_AUTH_MUTATION_KINDS.has(kind)) {
    if (kind === 'synthetic_invalid_api_key' && rec.headerName !== undefined) {
      if (typeof rec.headerName !== 'string' || !SAFE_API_KEY_HEADER_RE.test(rec.headerName.trim())) {
        throw new Error('authMutation.headerName must be a valid HTTP header token.')
      }
      return { kind, headerName: rec.headerName.trim() }
    }
    return { kind }
  }
  if (!PERSONA_AUTH_MUTATION_KINDS.has(kind)) {
    throw new Error(`Unsupported authMutation kind "${kind || '<empty>'}".`)
  }
  if (!persona) {
    throw new Error('authMutation requires an approved persona handle.')
  }
  return { ...rec, kind }
}

// ---------------------------------------------------------------------------
// P1 #6: ScopedBrowser -> VerifyBrowserDriver adapter & run/grant registry
// ---------------------------------------------------------------------------

export interface ScopedBrowserLike {
  visitPage(
    req: {
      origin: string
      pathAndQuery: string
      persona?: string
      runId?: string
      assignmentId?: string
      selector?: string
      timeoutMs?: number
      readOnlyMode?: boolean
    },
    grant: Grant,
    signal: AbortSignal,
  ): Promise<{
    finalUrl: string
    title: string
    status: number | null
    domSnippet: string
    canaryCheck?: { token: string | null; triggered: boolean; attested?: boolean }
    attestedSinks?: string[]
    attestation?: { verified: boolean; attestedSinks: string[] }
  }>
}

export interface VerifyBrowserDriverLike {
  open(
    request: {
      url: string
      origin: string
      personaHandle: string | null
      headers: Record<string, string>
      waitForSelector?: string
      timeoutMs: number
    },
    signal: AbortSignal,
  ): Promise<{
    status: number
    url: string
    html: string
    title?: string
    executedSentinels?: string[]
  }>
}

const grantBrowserRegistry = new WeakMap<Grant, ScopedBrowserLike>()
const runBrowserRegistry = new Map<string, ScopedBrowserLike>()
const MAX_REGISTERED_RUN_BROWSERS = 512

/** Bind a run's `ScopedBrowser` to an issued `Grant` (auto-GC'd with the Grant). */
export function bindScopedBrowserToGrant(grant: Grant, browser: ScopedBrowserLike): void {
  if ((grant.tier ?? 0) < 1) return
  grantBrowserRegistry.set(grant, browser)
}

/** Register a run's `ScopedBrowser` by runId (bounded LRU cap) for Tier >= 1 `kovo_verify` runs. */
export function registerScopedBrowserForRun(runId: string, browser: ScopedBrowserLike): void {
  const key = runId.trim()
  if (!key) return
  if (runBrowserRegistry.has(key)) runBrowserRegistry.delete(key)
  runBrowserRegistry.set(key, browser)
  if (runBrowserRegistry.size > MAX_REGISTERED_RUN_BROWSERS) {
    const oldest = runBrowserRegistry.keys().next().value
    if (oldest !== undefined) runBrowserRegistry.delete(oldest)
  }
}

export function unregisterScopedBrowserForRun(runId: string): void {
  runBrowserRegistry.delete(runId.trim())
}

/** Wrap a `ScopedBrowser` instance as a `VerifyBrowserDriver` for `VerifyRpcServer` (`ctx.browser()`). */
function createScopedBrowserVerifyDriver(
  browser: ScopedBrowserLike,
  ctx: { grant: Grant; runId: string; assignmentId: string },
): VerifyBrowserDriverLike {
  return {
    async open(request, signal) {
      const parsed = new URL(request.url)
      const pathAndQuery = `${parsed.pathname}${parsed.search}${parsed.hash}`
      const visit = await browser.visitPage(
        {
          origin: request.origin,
          pathAndQuery,
          ...(request.personaHandle ? { persona: request.personaHandle } : {}),
          runId: ctx.runId,
          assignmentId: ctx.assignmentId,
          ...(request.waitForSelector ? { selector: request.waitForSelector } : {}),
          timeoutMs: request.timeoutMs,
          readOnlyMode: true,
        },
        ctx.grant,
        signal,
      )
      const sentinels = new Set<string>()
      for (const sink of visit.attestedSinks ?? []) if (sink) sentinels.add(sink)
      if (visit.attestation?.verified) {
        for (const sink of visit.attestation.attestedSinks ?? []) if (sink) sentinels.add(sink)
      }
      if (visit.canaryCheck?.attested && visit.canaryCheck.token) {
        sentinels.add(visit.canaryCheck.token)
      }
      return {
        status: visit.status ?? 200,
        url: visit.finalUrl || request.url,
        html: visit.domSnippet ?? '',
        ...(visit.title ? { title: visit.title } : {}),
        executedSentinels: [...sentinels],
      }
    },
  }
}

/**
 * Resolve the effective `VerifyBrowserDriver` for a `VerifyRpcServer` session:
 *   1. Explicit `options.browser` always wins (tests & custom drivers).
 *   2. For Tier >= 1 runs, falls back to the `ScopedBrowser` bound to `grant` or `runId`.
 *   3. Tier 0 runs fail closed (`undefined`).
 */
export function resolveScopedBrowserDriverForVerify(options: {
  explicitDriver?: VerifyBrowserDriverLike
  grant: Grant
  runId: string
  assignmentId: string
}): VerifyBrowserDriverLike | undefined {
  if (options.explicitDriver) return options.explicitDriver
  if ((options.grant.tier ?? 0) < 1) return undefined
  const scoped = grantBrowserRegistry.get(options.grant) ?? runBrowserRegistry.get(options.runId.trim())
  if (!scoped) return undefined
  return createScopedBrowserVerifyDriver(scoped, {
    grant: options.grant,
    runId: options.runId,
    assignmentId: options.assignmentId,
  })
}
