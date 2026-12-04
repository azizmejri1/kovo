/**
 * V9 broker-policy caller layer — the v9 mirror of the broker's DETERMINISTIC admission rules for header ownership
 * and persona `originAllowlist`. The broker stays the single security authority (it is never bypassed or relaxed);
 * this module only (1) pre-empts requests the broker is guaranteed to deny so they never burn a `broker.denied`
 * event, (2) classifies every policy rejection (local or broker) into a specific, actionable recovery instruction,
 * (3) runs a per-(branch, host, reason) repeat-denial loop breaker, and (4) scales the Wave 1 + Wave 2 global turn
 * ceiling with both wall-clock budget and multi-origin scope while not charging pure policy-rejection turns.
 */
import { createHash } from 'node:crypto'
import { FORBIDDEN_CALLER_HEADERS, SYNTHETIC_INVALID_BEARER_SENTINEL } from '../boundary/transport/request-admission.ts'

export { SYNTHETIC_INVALID_BEARER_SENTINEL }
const SYNTHETIC_INVALID_PROBE_AUTH_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i
/** C11-A: actionable anon-only recovery for a denied caller `Authorization` (the broker whitelist itself is unchanged). */
export const SYNTHETIC_SENTINEL_HINT = `Exception (principalId="anon" only): for a header-presence-only auth-guard differential send exactly "Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}" (the single allowed low-entropy synthetic sentinel); any other Authorization value is denied.`

/** C13-A: exact anon retry for a denied caller `Authorization` (leads the hint so the worker actually sends the sentinel variant). */
export const SYNTHETIC_SENTINEL_RETRY_HINT = `RETRY NOW: resend this exact request with principalId="anon" and header Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} (the sentinel variant of the header-presence auth-guard differential; the no-header anon control is a separate request and never blocks it).`
/** C13-A: structured anon retry payload carried on every anon `header_auth_direct` denial. */
export const SYNTHETIC_SENTINEL_RETRY = { principalId: 'anon', headers: { Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}` } } as const

/** True ONLY for the exact fixed low-entropy synthetic sentinel `Bearer kovo-invalid-probe` (never real/high-entropy tokens). */
export function isSyntheticInvalidProbeAuthorization(value: string): boolean {
  return SYNTHETIC_INVALID_PROBE_AUTH_RE.test(value)
}

/**
 * C13-A: credential-key suffix for a caller-set `Authorization` header (case-insensitive name). The negative-knowledge cache
 * and the proxy grid key outcomes by credential, so the anon control (no header) and the anon sentinel / self-minted variant
 * must never share a key: a cached no-header `401` would otherwise suppress the variant before it reaches the wire.
 * `''` when no caller Authorization is present; the fixed sentinel gets a readable tag, any other value a short digest.
 */
export function callerAuthorizationCredentialTag(headers: Readonly<Record<string, string>> | undefined): string {
  const value = Object.entries(headers ?? {}).find(([name]) => name.trim().toLowerCase() === 'authorization')?.[1]
  if (typeof value !== 'string' || value.trim().length === 0) return ''
  const trimmed = value.trim()
  return isSyntheticInvalidProbeAuthorization(trimmed) ? '+authz:synthetic-sentinel' : `+authz:${createHash('sha256').update(trimmed).digest('hex').slice(0, 12)}`
}

export type V9BrokerPolicyReason = 'origin_not_in_persona_allowlist' | 'header_cookie_direct' | 'header_auth_direct' | 'forbidden_header'

/** Model-visible structured error code per policy reason. */
export const V9_POLICY_ERROR_CODES: Readonly<Record<V9BrokerPolicyReason, string>> = {
  origin_not_in_persona_allowlist: 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST',
  header_cookie_direct: 'HEADER_COOKIE_DIRECT',
  header_auth_direct: 'HEADER_AUTH_DIRECT',
  forbidden_header: 'FORBIDDEN_HEADER',
}

/** Tool error codes that represent a pure local/broker POLICY rejection (zero target bytes on the wire). */
const POLICY_ONLY_ERROR_CODES: ReadonlySet<string> = new Set([
  ...Object.values(V9_POLICY_ERROR_CODES), 'PRINCIPAL_SCOPE_DENIED', 'ORIGIN_NOT_ALLOWED',
])

/** Identical policy denials on one (branch, host, reason) before the tool result carries an explicit STOP directive. */
export const V9_POLICY_DENIAL_STOP_THRESHOLD = 3
const MAX_TRACKED_DENIAL_KEYS = 2048
const MAX_RENDERED_ALLOWLIST = 6

/** Structured policy rejection raised BEFORE the broker (never on the wire, never in the broker audit log). */
export class V9BrokerPolicyRejection extends Error {
  readonly reason: V9BrokerPolicyReason
  readonly origin: string
  readonly header?: string
  readonly principalId?: string
  readonly originAllowlist?: readonly string[]
  constructor(input: { reason: V9BrokerPolicyReason; origin: string; header?: string; principalId?: string; originAllowlist?: readonly string[] }) {
    super(`local broker-policy rejection (${input.reason}) for ${input.origin}`)
    this.name = 'V9BrokerPolicyRejection'
    this.reason = input.reason; this.origin = input.origin
    if (input.header !== undefined) this.header = input.header
    if (input.principalId !== undefined) this.principalId = input.principalId
    if (input.originAllowlist !== undefined) this.originAllowlist = [...input.originAllowlist]
  }
}

/** Lower-cased URL origin (`scheme://host[:port]`) or `null` when unparseable / non-http(s). */
export function normalizeOriginEntry(raw: string): string | null {
  try {
    const u = new URL(raw.trim())
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin.toLowerCase() : null
  } catch { return null }
}

/** Normalized, de-duplicated allowlist (unparseable entries dropped — they can never match a broker origin). */
export function normalizeOriginAllowlist(list: readonly string[] | undefined): string[] | undefined {
  if (!Array.isArray(list)) return undefined
  return [...new Set(list.map(normalizeOriginEntry).filter((o): o is string => o !== null))]
}

/** `true` when the allowlist is unknown (`undefined`) or contains `origin`; an empty known allowlist admits nothing. */
export function personaAllowsOrigin(allowlist: readonly string[] | undefined, origin: string): boolean {
  if (allowlist === undefined) return true
  const target = normalizeOriginEntry(origin)
  return target !== null && allowlist.some(entry => normalizeOriginEntry(entry) === target)
}

const reasonForHeader = (lower: string): V9BrokerPolicyReason =>
  lower === 'cookie' ? 'header_cookie_direct' : (lower === 'authorization' || lower === 'proxy-authorization') ? 'header_auth_direct' : 'forbidden_header'

/**
 * First caller header the broker is GUARANTEED to deny. On a persona arm, caller-set `Authorization` is always denied
 * (the broker owns persona credentials). On `anon`, `Authorization` is deferred to the broker unless `includeAuthorization`
 * is set, in which case ONLY the exact fixed low-entropy sentinel `Bearer kovo-invalid-probe` is admitted.
 */
export function findDeterministicHeaderViolation(
  headers: Readonly<Record<string, string>> | undefined,
  opts: { includeAuthorization?: boolean; personaHandle?: string } = {},
): { reason: V9BrokerPolicyReason; header: string } | null {
  const onPersonaArm = typeof opts.personaHandle === 'string' && !isAnonId(opts.personaHandle)
  for (const [name, value] of Object.entries(headers ?? {})) {
    const lower = name.trim().toLowerCase()
    if (!FORBIDDEN_CALLER_HEADERS.test(lower)) continue
    if (lower === 'authorization') {
      if (onPersonaArm) return { reason: 'header_auth_direct', header: name }
      if (opts.includeAuthorization !== true) continue
      if (isSyntheticInvalidProbeAuthorization(value)) continue
    }
    return { reason: reasonForHeader(lower), header: name }
  }
  return null
}

/** Classify a broker denial message (`BrokerDenied`) into a policy reason; `null` for every other denial. */
export function classifyBrokerDenialMessage(message: string): { reason: V9BrokerPolicyReason; header?: string } | null {
  const msg = typeof message === 'string' ? message : ''
  if (/ is not in persona "[^"]*" originAllowlist/i.test(msg)) return { reason: 'origin_not_in_persona_allowlist' }
  const header = /Header "([^"]+)" cannot be set directly/i.exec(msg)?.[1]
  return header !== undefined ? { reason: reasonForHeader(header.toLowerCase()), header } : null
}

const renderList = (list: readonly string[]): string =>
  `[${list.slice(0, MAX_RENDERED_ALLOWLIST).join(', ')}${list.length > MAX_RENDERED_ALLOWLIST ? `, +${list.length - MAX_RENDERED_ALLOWLIST} more` : ''}]`

export interface V9PolicyRecoveryInput {
  readonly reason: V9BrokerPolicyReason; readonly origin: string; readonly header?: string; readonly principalId?: string
  readonly originAllowlist?: readonly string[]; readonly validPrincipalIds?: readonly string[]
}

/** Specific message + recovery hint per policy reason (never a generic BROKER_DENIED). */
export function renderPolicyRecovery(input: V9PolicyRecoveryInput): { errorCode: string; message: string; hint: string } {
  const errorCode = V9_POLICY_ERROR_CODES[input.reason]
  const who = input.principalId ?? 'this persona'
  const others = (input.validPrincipalIds ?? []).filter(id => id !== input.principalId)
  const alternatives = others.length > 0 ? `principalId="${others.slice(0, 4).join('" or "')}"` : 'principalId="anon"'
  switch (input.reason) {
    case 'origin_not_in_persona_allowlist': {
      const scope = input.originAllowlist && input.originAllowlist.length > 0 ? `only valid on ${renderList(input.originAllowlist)}` : 'not valid on any approved origin'
      return { errorCode, message: `Persona ${who} is ${scope}, not ${input.origin}.`,
        hint: `Retry with ${alternatives} (a persona valid for ${input.origin}). Do NOT retry ${who} on this origin.` }
    }
    case 'header_cookie_direct':
      return { errorCode, message: `Header "${input.header ?? 'Cookie'}" cannot be set by the caller: the broker owns session cookies (a cookie capability cannot be replayed as a raw Cookie header).`,
        hint: `NEVER pass Cookie in headers and do not pass a cookie-transport capabilityId. Authenticate via principalId (a persona valid for ${input.origin}) or principalId="anon".` }
    case 'header_auth_direct': {
      const base = `NEVER pass Authorization/Proxy-Authorization in headers. Authenticate via principalId (persona session injected by the broker); replay only in-run minted bearer tokens via capabilityId="capN".`
      return isSentinelEligible(input)
        ? { errorCode, message: `Header "${input.header ?? 'Authorization'}" value cannot be set by the caller: the broker owns persona credentials (only the synthetic anon sentinel is admitted).`,
          hint: `${SYNTHETIC_SENTINEL_RETRY_HINT} Except that exact anon sentinel: ${base} ${SYNTHETIC_SENTINEL_HINT}` }
        : { errorCode, message: `Header "${input.header ?? 'Authorization'}" cannot be set by the caller: the broker owns persona credentials.`, hint: base }
    }
    case 'forbidden_header':
      return { errorCode, message: `Header "${input.header ?? 'unknown'}" is broker-owned and cannot be set by the caller.`,
        hint: `Remove "${input.header ?? 'that header'}" from headers and retry; the broker sets transport headers itself.` }
  }
}

const hostOf = (origin: string): string => { try { return new URL(origin).host.toLowerCase() } catch { return origin.trim().toLowerCase() || 'unknown-host' } }

/** Per-run-context repeat-denial counters keyed `(branch, host, reason)`; bounded so a buggy model cannot grow memory. */
const DENIAL_COUNTERS = new WeakMap<object, Map<string, number>>()

/** C13-A: an `Authorization` denial on the anon arm (or with no principal) still has exactly one admissible retry: the sentinel. */
const isSentinelEligible = (input: Pick<V9PolicyRecoveryInput, 'reason' | 'principalId'>): boolean =>
  input.reason === 'header_auth_direct' && (input.principalId === undefined || isAnonId(input.principalId))

/** Count one policy denial and return the STOP directive once it repeats `V9_POLICY_DENIAL_STOP_THRESHOLD` times. */
export function notePolicyDenial(scope: object, branchId: string, origin: string, reason: V9BrokerPolicyReason,
  opts: { readonly sentinelRetryOpen?: boolean } = {}): { count: number; stop?: string } {
  let counters = DENIAL_COUNTERS.get(scope)
  if (!counters) DENIAL_COUNTERS.set(scope, counters = new Map())
  const host = hostOf(origin), key = `${branchId}|${host}|${reason}`
  const count = (counters.get(key) ?? 0) + 1
  if (counters.has(key) || counters.size < MAX_TRACKED_DENIAL_KEYS) counters.set(key, count)
  return count >= V9_POLICY_DENIAL_STOP_THRESHOLD
    ? { count, stop: `STOP: repeated broker policy denial (${reason}) on ${host} x${count} — ${opts.sentinelRetryOpen === true
      ? 'stop sending real/other Authorization values; send ONLY the anon sentinel variant below (it is admitted), then move on.'
      : 'move to another probe/host immediately.'}` }
    : { count }
}

const isAnonId = (id: string): boolean => { const l = id.trim().toLowerCase(); return l === '' || l === 'anon' || l === 'anonymous' }

/** Structural slice of the Option 7 tool context the policy layer reads/updates (no coordinator import cycle). */
export interface V9PolicyScope {
  readonly counts: { policyDenials: number }
  readonly notes: string[]
  readonly grid: { getPrincipal(id: string): { readonly originAllowlist?: readonly string[] } | undefined }
  allowedPrincipalIds(): readonly string[]
}

/** Request coordinates of the tool call that produced a denial (the broker's denial message itself carries none). */
export interface V9PolicyTarget { readonly branchId?: string; readonly origin?: string; readonly principalId?: string }

/** Origin + principal of the failing tool call, so classified broker denials still get host-scoped hints and loop breaking. */
export function policyTargetOf(branchId: string, action: unknown): V9PolicyTarget {
  const a = (typeof action === 'object' && action !== null ? action : {}) as { origin?: unknown; url?: unknown; principalId?: unknown }
  const raw = typeof a.origin === 'string' ? a.origin : (typeof a.url === 'string' ? a.url : undefined)
  return { branchId, ...(raw !== undefined ? { origin: raw } : {}), ...(typeof a.principalId === 'string' ? { principalId: a.principalId.trim() } : {}) }
}

const originAllowlistOf = (scope: V9PolicyScope, principalId: string): readonly string[] | undefined =>
  isAnonId(principalId) ? undefined : scope.grid.getPrincipal(principalId)?.originAllowlist

/** Pre-broker persona scope check: throws `V9BrokerPolicyRejection` when a persona is sent outside its known `originAllowlist`. */
export function assertPersonaOriginScope(scope: V9PolicyScope, principalId: string, origin: string): void {
  const allowlist = originAllowlistOf(scope, principalId)
  if (!personaAllowsOrigin(allowlist, origin)) throw new V9BrokerPolicyRejection({ reason: 'origin_not_in_persona_allowlist', origin, principalId, originAllowlist: allowlist ?? [] })
}

/** Approved principalIds whose persona is valid on `origin` (anon always is); `anonymous` collapses into `anon`. */
export function validPrincipalIdsFor(scope: V9PolicyScope, origin: string): string[] {
  const ids = scope.allowedPrincipalIds().filter(id => personaAllowsOrigin(originAllowlistOf(scope, id), origin))
  return ids.filter(id => id !== 'anonymous' || !ids.includes('anon'))
}

/** Resolve a thrown error into a policy denial (local `V9BrokerPolicyRejection` or classified `BrokerDenied`), else `null`. */
export function policyDenialOf(scope: V9PolicyScope, err: unknown, target: V9PolicyTarget = {}): Omit<V9PolicyRecoveryInput, 'validPrincipalIds'> | null {
  if (err instanceof V9BrokerPolicyRejection) {
    return { reason: err.reason, origin: err.origin, ...(err.header !== undefined ? { header: err.header } : {}),
      ...((err.principalId ?? target.principalId) !== undefined ? { principalId: err.principalId ?? target.principalId } : {}),
      ...(err.originAllowlist !== undefined ? { originAllowlist: err.originAllowlist } : {}) }
  }
  if (!(err instanceof Error) || err.name !== 'BrokerDenied') return null
  const classified = classifyBrokerDenialMessage(err.message)
  if (!classified) return null
  const origin = normalizeOriginEntry(target.origin ?? '') ?? target.origin ?? 'unknown-origin'
  const allowlist = classified.reason === 'origin_not_in_persona_allowlist' && target.principalId ? originAllowlistOf(scope, target.principalId) : undefined
  return { reason: classified.reason, origin, ...(classified.header !== undefined ? { header: classified.header } : {}),
    ...(target.principalId !== undefined ? { principalId: target.principalId } : {}), ...(allowlist !== undefined ? { originAllowlist: allowlist } : {}) }
}

/** Count + render one policy denial: specific recovery hint, and a STOP directive once it repeats on the same (branch, host, reason). */
export function renderPolicyDenial(scope: V9PolicyScope, denial: Omit<V9PolicyRecoveryInput, 'validPrincipalIds'>, branchId: string | undefined): {
  errorCode: string; message: string; hint: string; extra: Record<string, unknown>
} {
  scope.counts.policyDenials += 1
  const rec = renderPolicyRecovery({ ...denial, validPrincipalIds: validPrincipalIdsFor(scope, denial.origin) })
  const sentinelRetryOpen = isSentinelEligible(denial)
  const loop = notePolicyDenial(scope, branchId ?? 'root', denial.origin, denial.reason, { sentinelRetryOpen })
  scope.notes.push(`policy denial ${denial.reason} at ${denial.origin}${denial.principalId ? ` as '${denial.principalId}'` : ''} (x${loop.count})`)
  return {
    errorCode: rec.errorCode, message: rec.message, hint: loop.stop !== undefined ? `${loop.stop} ${rec.hint}` : rec.hint,
    extra: { denied: denial.reason, origin: denial.origin, ...(denial.principalId !== undefined ? { principalId: denial.principalId } : {}),
      ...(denial.header !== undefined ? { header: denial.header } : {}), ...(denial.originAllowlist !== undefined ? { originAllowlist: [...denial.originAllowlist] } : {}),
      repeatCount: loop.count, ...(loop.stop !== undefined ? { stop: loop.stop } : {}),
      ...(sentinelRetryOpen ? { retryWith: { principalId: SYNTHETIC_SENTINEL_RETRY.principalId, headers: { ...SYNTHETIC_SENTINEL_RETRY.headers } } } : {}) },
  }
}

/** True when a tool summary is a pure policy rejection that sent nothing to the target. */
export function isPolicyOnlySummary(summary: string): boolean {
  if (!summary.startsWith('{') || !summary.includes('"errorCode"')) return false
  try {
    const parsed = JSON.parse(summary) as { errorCode?: unknown; wireSent?: unknown }
    return typeof parsed.errorCode === 'string' && POLICY_ONLY_ERROR_CODES.has(parsed.errorCode) && parsed.wireSent !== true
  } catch { return false }
}

/** Global Wave 1 + Wave 2 turn scaling: per run-minute, per approved origin, a floor, and a finite DoS ceiling. */
export const V9_TOTAL_TURNS_PER_MINUTE = 14
export const V9_TOTAL_TURNS_PER_ORIGIN = 12
export const V9_MIN_TOTAL_TURNS = 220
/** Finite DoS ceiling; 900 so 40-60m deep single-origin audits keep Wave-2 headroom past Wave-1's ~220-turn spend. */
export const V9_MAX_TOTAL_TURNS = 900
/** Finite credit for turns whose every tool call was a pure policy rejection (never charged against the turn cap up to this). */
export const V9_MAX_POLICY_ONLY_TURN_CREDIT = 64

/** `min(900, max(220, floor(minutes * 14) + origins * 12))`; `0` once the window is exhausted. Never below the legacy minutes-only scaling. */
export function computeV9TotalTurnCap(minutes: number, originCount: number): number {
  if (!Number.isFinite(minutes) || minutes <= 0) return 0
  const origins = Number.isFinite(originCount) ? Math.max(0, Math.floor(originCount)) : 0
  return Math.min(V9_MAX_TOTAL_TURNS, Math.max(V9_MIN_TOTAL_TURNS, Math.floor(minutes * V9_TOTAL_TURNS_PER_MINUTE) + origins * V9_TOTAL_TURNS_PER_ORIGIN))
}

/** Finite DoS ceiling for v10 budget-governed Lead Market runs (prevents unbounded turn loops even on large USD ceilings). */
export const V10_LEAD_MARKET_MAX_TURNS = 2400

/**
 * Budget-governed turn ceiling for v10 Lead Market runs: preserves `computeV9TotalTurnCap` verbatim when
 * `leadMarketEnabled` is false, and widens proportionally to `budgetUsd` (bounded by `V10_LEAD_MARKET_MAX_TURNS`)
 * when the Lead Market + SpendController governs run termination.
 */
export function computeBudgetGovernedTurnCap(input: {
  readonly minutes: number
  readonly originCount: number
  readonly budgetUsd?: number
  readonly leadMarketEnabled?: boolean
}): number {
  const base = computeV9TotalTurnCap(input.minutes, input.originCount)
  if (base === 0 || input.leadMarketEnabled !== true) return base
  const budget = typeof input.budgetUsd === 'number' && Number.isFinite(input.budgetUsd) && input.budgetUsd > 0 ? input.budgetUsd : 0
  if (budget <= 0) return base
  const budgetScaled = Math.max(base, Math.floor(base + budget * 45))
  return Math.min(V10_LEAD_MARKET_MAX_TURNS, budgetScaled)
}
