/**
 * R2-04: Canonical shared retest-health assessor for all three retest engines
 * (floor recipe engine, declarative replay verifier, and agent-script proof engine).
 *
 * Truthfulness invariant:
 *   - `'claim_not_reproduced'` is the ONLY non-reproduction failure reason eligible to map
 *     to `'fixed'` (`'dismissed'`), and ONLY when baseline, probe-arm, and session health
 *     checks all pass.
 *   - `'receipt_unbuildable'`, `'composite_stage_rejected'`, `'session_drifted'`,
 *     `'probe_unhealthy'`, and `'baseline_unhealthy'` MUST ALWAYS map to `'inconclusive'`
 *     — NEVER `'dismissed'` or `'fixed'`.
 */
import type { FloorRecipeExecution, FloorRecipeStep } from './verify/floor/floor-recipes.ts'
import { decodeProtocolResponse, semanticHttpStatus, type ProtocolRequestInput, type ProtocolTransport } from './protocol/operation-ir.ts'
import type { ScriptProofExchange } from './proof-receipt.ts'
import {
  isCompositeRejectedOracleCode,
  isPositiveRemediationOracleCode,
  isTypedOracleRemediationCode,
  isUnbuildableReceiptOracleCode,
  type OracleFailureCode,
} from './retry-governor.ts'

export type RetestFailureReason =
  | 'claim_not_reproduced'
  | 'receipt_unbuildable'
  | 'composite_stage_rejected'
  | 'session_drifted'
  | 'probe_unhealthy'
  | 'baseline_unhealthy'

export type RetestHealthCode =
  | 'healthy'
  | 'recipe_error'
  | 'step_budget'
  | 'control_require_failed'
  | 'harness_require_failed'
  | 'control_status_unhealthy'
  | 'probe_status_unhealthy'
  | 'no_healthy_probe'
  | 'missing_control_arm'
  | 'access_probe_not_denied'
  | 'oracle_disagreement'
  | 'receipt_unbuildable'
  | 'composite_stage_rejected'
  | 'session_drifted'
  | 'probe_unhealthy'
  | 'baseline_unhealthy'

export interface RetestHealthAssessment {
  healthy: boolean
  code: RetestHealthCode
  failureReason: RetestFailureReason
  reason: string | null
}

export interface RetestArmObservation {
  role: string
  status: number | null
  authenticated: boolean
  /** True when the arm is a denied control (e.g. `denied_control`) expecting 403/404 (or unauth 401). */
  expectDenied?: boolean
  /** True when a generic control arm may legitimately be either a 2xx entitled baseline or a 403/404 denied peer control. */
  allowDenied?: boolean
  /** True when a redirect (3xx) status is an expected/permitted probe response. */
  allowRedirect?: boolean
  /** Optional explicit expected status declared on a declarative step. */
  expectedStatus?: number | null
  /** Optional HTTP method (used to distinguish read vs mutating probes on access classes). */
  method?: string
  /** C8-S2: typed semantic outcome ({@link classifyRetestArmOutcome}); falls back to {@link retestOutcomeFromStatus}. */
  outcome?: RetestArmOutcome
  /** Normalized 3xx `Location` target (anon-control auth-redirect calibration). */
  redirectTarget?: string | null
}

export interface RetestBaselineInput {
  setupArms?: readonly RetestArmObservation[]
  controlArms: readonly RetestArmObservation[]
  requireControlArm?: boolean
  missingControlReason?: string
  controlPassed?: boolean
  deniedRequirePassed?: boolean
  accessBoundary?: boolean
  entitledControlPresent?: boolean
  entitledControlStatus?: number | null
  /** Semantic outcome of the entitled control (a `200` GraphQL/tRPC denial is NOT served). */
  entitledControlOutcome?: RetestArmOutcome
}

export interface RetestProbeArmsInput {
  arms: readonly RetestArmObservation[]
  requireProbeArm?: boolean
  missingProbeReason?: string
  allowRedirect?: boolean
  requireDefinitiveDenial?: boolean
  /** True for auth-boundary / CWE-287 retests where HTTP 404 indicates route drift rather than auth enforcement. */
  disallowNotFoundDenial?: boolean
  deterministicProofPassed?: boolean
  proofFailureReason?: string | null
}

export interface RetestSessionInput {
  confirmed?: boolean
  failureReason?: RetestFailureReason | null
  failureDetail?: string | null
  receiptUnbuildable?: boolean
  compositeRejectedStage?: string | null
  sessionDrifted?: boolean
  harnessFailed?: boolean
  harnessCode?: RetestHealthCode
}

export function isFixedEligibleFailureReason(reason: string | null | undefined): reason is 'claim_not_reproduced' {
  return reason === 'claim_not_reproduced'
}

/* ───────────────────── C8-S2: semantic protocol outcome of one retest arm ───────────────────── */

/**
 * Typed semantic outcome of one retest exchange. Raw HTTP status is only the fallback vocabulary: a `2xx`
 * GraphQL / tRPC / JSON-RPC / Next-action envelope denial decodes as `unauthenticated` / `forbidden`, a 3xx to a
 * login/auth target (codec-recognized, or calibrated against an anonymous control's redirect) as `auth_redirect`,
 * and a partial / unclassified protocol error envelope as `envelope_error` (never served, never a denial).
 */
const RETEST_ARM_OUTCOMES = [
  'served', 'redirect', 'auth_redirect', 'unauthenticated', 'forbidden', 'not_found', 'invalid', 'conflict',
  'client_error', 'envelope_error', 'throttled', 'server_error', 'transport_error',
] as const
export type RetestArmOutcome = (typeof RETEST_ARM_OUTCOMES)[number]

/** Outcomes that are a definitive refusal of the request (auth-class ones are session drift on an authenticated arm). */
const DENIAL_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['unauthenticated', 'auth_redirect', 'forbidden', 'not_found'])
const UNAUTH_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['unauthenticated', 'auth_redirect'])

export function isDeniedRetestOutcome(outcome: RetestArmOutcome): boolean { return DENIAL_OUTCOMES.has(outcome) }
export function isUnauthenticatedRetestOutcome(outcome: RetestArmOutcome): boolean { return UNAUTH_OUTCOMES.has(outcome) }
/** Outcomes a deleted / already-consumed target produces exactly like a fix (unlike a typed 401/403/auth-redirect refusal). */
const TARGET_GONE_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['not_found', 'conflict', 'invalid'])
export function isTargetGoneRetestOutcome(outcome: RetestArmOutcome): boolean { return TARGET_GONE_OUTCOMES.has(outcome) }

/** Status-only fallback (no response body / request context available). */
export function retestOutcomeFromStatus(status: number | null): RetestArmOutcome {
  if (status === null || status < 100) return 'transport_error'
  if (status === 429 || status === 408) return 'throttled'
  if (status >= 500) return 'server_error'
  if (status >= 200 && status < 300) return 'served'
  if (status >= 300 && status < 400) return 'redirect'
  if (status === 401) return 'unauthenticated'
  if (status === 403) return 'forbidden'
  if (status === 404 || status === 410) return 'not_found'
  if (status === 400 || status === 422) return 'invalid'
  if (status === 409) return 'conflict'
  return 'client_error'
}

/** Canonical status-code encoding of patched outcomes (persisted predicate vocabulary). */
const OUTCOME_STATUS_CODES: Readonly<Partial<Record<RetestArmOutcome, readonly number[]>>> = {
  unauthenticated: [401], forbidden: [403], not_found: [404], invalid: [400, 422], conflict: [409],
}
export function encodeRetestOutcomesAsStatuses(outcomes: readonly RetestArmOutcome[]): number[] {
  return [...new Set(outcomes.flatMap(o => OUTCOME_STATUS_CODES[o] ?? []))].sort((a, b) => a - b)
}
/** Decode a persisted status vocabulary into the outcome set it denotes (`401` also admits a login `auth_redirect`). */
export function decodeRetestStatusesAsOutcomes(statuses: readonly number[]): ReadonlySet<RetestArmOutcome> {
  const out = new Set<RetestArmOutcome>()
  for (const st of statuses) {
    const o = retestOutcomeFromStatus(st)
    if (o === 'served' || o === 'redirect') continue
    out.add(o)
    if (o === 'unauthenticated') out.add('auth_redirect')
  }
  return out
}

export interface RetestExchangeInput {
  status: number | null
  method?: string | null
  pathAndQuery?: string | null
  requestBody?: unknown
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
  body?: string | null
  json?: unknown
}

export interface RetestArmClassification {
  outcome: RetestArmOutcome
  redirectTarget: string | null
  transport: ProtocolTransport | null
  denialReason?: string
}

function headerValue(headers: Readonly<Record<string, string>> | null | undefined, name: string): string {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name && typeof v === 'string') return v
  return ''
}

/** Origin-insensitive `Location` target (`host` kept only for cross-origin IdPs; query/fragment stripped). */
export function normalizeRedirectTarget(location: string | null | undefined): string | null {
  const loc = (location ?? '').trim()
  if (!loc) return null
  try {
    const u = new URL(loc, 'http://kovo.invalid')
    return `${u.host === 'kovo.invalid' ? '' : u.host.toLowerCase()}${u.pathname.replace(/\/+$/, '') || '/'}`
  } catch { return null }
}

/** Same path, and the same host whenever both targets name one (a relative `Location` is origin-relative). */
export function redirectTargetsEquivalent(a: string, b: string): boolean {
  const split = (t: string): [string, string] => { const i = t.indexOf('/'); return i < 0 ? [t, '/'] : [t.slice(0, i), t.slice(i)] }
  const [hostA, pathA] = split(a), [hostB, pathB] = split(b)
  return pathA === pathB && (!hostA || !hostB || hostA === hostB)
}

/**
 * Classify one retest exchange through the protocol operation IR (`decodeProtocolResponse`). Non-`2xx` statuses
 * keep their status meaning; a REST `2xx` stays `served` (REST error envelopes are not a typed contract); a
 * multiplexed-protocol `2xx` maps its typed envelope outcome, failing closed to `envelope_error` on partial data.
 */
export function classifyRetestArmOutcome(ex: RetestExchangeInput): RetestArmClassification {
  const base = retestOutcomeFromStatus(ex.status)
  const status = ex.status ?? 0
  const responseHeaders = { ...(ex.responseHeaders ?? {}) }
  if (base === 'redirect') {
    const location = headerValue(responseHeaders, 'location')
    // A bare REST view lets the codec own auth-redirect target recognition (login / sso / oauth ... segments).
    const decoded = location ? decodeProtocolResponse({ path: '/' }, { status, headers: { location } }) : null
    return { outcome: decoded?.outcome === 'denied' ? 'auth_redirect' : 'redirect', redirectTarget: normalizeRedirectTarget(location), transport: 'rest' }
  }
  if (base !== 'served' || !ex.pathAndQuery) return { outcome: base, redirectTarget: null, transport: null }
  const request: ProtocolRequestInput = {
    method: ex.method ?? 'GET', path: ex.pathAndQuery, ...(ex.requestHeaders ? { headers: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined && ex.requestBody !== null ? { body: ex.requestBody } : {}),
  }
  const decoded = decodeProtocolResponse(request, {
    status, headers: responseHeaders, ...(typeof ex.body === 'string' ? { body: ex.body } : {}), ...(ex.json !== undefined && ex.json !== null ? { json: ex.json } : {}),
  })
  const reason = decoded.denialReason ? { denialReason: decoded.denialReason } : {}
  if (decoded.transport === 'rest' || decoded.outcome === 'ok') return { outcome: 'served', redirectTarget: null, transport: decoded.transport }
  if (decoded.hasSubstantiveData) return { outcome: 'envelope_error', redirectTarget: null, transport: decoded.transport, ...reason }
  const outcome: RetestArmOutcome = decoded.outcome === 'denied' ? (semanticHttpStatus(status, decoded) === 401 ? 'unauthenticated' : 'forbidden')
    : decoded.outcome === 'not_found' ? 'not_found' : decoded.outcome === 'invalid' ? 'invalid' : 'envelope_error'
  return { outcome, redirectTarget: null, transport: decoded.transport, ...reason }
}

/** Attach the semantic outcome of `ex` to a retest arm observation. */
export function observeRetestArm(arm: Omit<RetestArmObservation, 'status' | 'outcome' | 'redirectTarget'>, ex: RetestExchangeInput): RetestArmObservation {
  const c = classifyRetestArmOutcome(ex)
  return { ...arm, status: ex.status, outcome: c.outcome, ...(c.redirectTarget ? { redirectTarget: c.redirectTarget } : {}) }
}

/** Semantic outcome of a host-recorded floor recipe step (request + exchange). */
export function floorStepOutcome(step: Pick<FloorRecipeStep, 'request' | 'exchange'>): RetestArmOutcome {
  const { request: req, exchange: ex } = step
  return classifyRetestArmOutcome({
    status: ex.status, method: req.method, pathAndQuery: req.pathAndQuery, requestBody: req.jsonBody ?? req.textBody, requestHeaders: req.headers ?? null,
    responseHeaders: ex.responseHeaders ?? null, body: ex.body ?? null, json: ex.json,
  }).outcome
}

export function retestArmOutcome(arm: Pick<RetestArmObservation, 'status' | 'outcome'>): RetestArmOutcome {
  return arm.outcome ?? retestOutcomeFromStatus(arm.status)
}

/**
 * Calibrated anon-control redirect equivalence: a 3xx whose target equals the redirect an UNAUTHENTICATED control
 * arm received in the same retest is the app's auth redirect, even when the target path is not login-shaped.
 */
export function calibrateAnonRedirects(controls: readonly RetestArmObservation[], arms: readonly RetestArmObservation[]): RetestArmObservation[] {
  const sources = controls.filter(c => !c.authenticated && c.redirectTarget && (retestArmOutcome(c) === 'redirect' || retestArmOutcome(c) === 'auth_redirect'))
  if (!sources.length) return [...arms]
  const self = new Set(sources)
  const matches = (target: string): boolean => sources.some(c => redirectTargetsEquivalent(c.redirectTarget!, target))
  // A source arm never calibrates itself (that would make any anon redirect self-justifying as a denial).
  return arms.map(a => !self.has(a) && retestArmOutcome(a) === 'redirect' && a.redirectTarget && matches(a.redirectTarget) ? { ...a, outcome: 'auth_redirect' as const } : a)
}

function describeArm(arm: RetestArmObservation): string {
  const outcome = retestArmOutcome(arm)
  return outcome === retestOutcomeFromStatus(arm.status) ? `HTTP ${arm.status ?? 'none'}` : `HTTP ${arm.status ?? 'none'} (${outcome})`
}

function isUnhealthyOutcome(outcome: RetestArmOutcome): boolean {
  return outcome === 'transport_error' || outcome === 'server_error' || outcome === 'throttled'
}

/** An authenticated arm refused as unauthenticated (401, protocol UNAUTHENTICATED, login redirect) means session drift. */
function isDriftedArm(arm: RetestArmObservation): boolean {
  return arm.authenticated && isUnauthenticatedRetestOutcome(retestArmOutcome(arm))
}

function isDeniedArm(arm: RetestArmObservation, allowNotFound = true): boolean {
  const o = retestArmOutcome(arm)
  if (o === 'not_found') return allowNotFound
  return o === 'forbidden' || (!arm.authenticated && isUnauthenticatedRetestOutcome(o))
}

function isControlStatusAllowed(arm: RetestArmObservation, deniedRequirePassed: boolean): boolean {
  const { role, status } = arm
  const o = retestArmOutcome(arm)
  if (isUnhealthyOutcome(o) || isDriftedArm(arm)) return false
  if (typeof arm.expectedStatus === 'number' && status !== arm.expectedStatus) return false
  // An unauthenticated denial-baseline control that redirects IS the app's anonymous-refusal shape (and becomes the
  // calibration target for probe redirects via `calibrateAnonRedirects`).
  const anonRefusal = !arm.authenticated && o === 'redirect' && Boolean(arm.redirectTarget)
  if (arm.expectDenied || /denied/i.test(role)) return isDeniedArm(arm) || anonRefusal || (deniedRequirePassed && o === 'served')
  if (arm.allowDenied) return o === 'served' || isDeniedArm(arm) || anonRefusal
  if (role === 'same_origin_control') return o === 'served' || o === 'redirect' || o === 'auth_redirect'
  if (role === 'post_mutation_read') return o === 'served' || o === 'not_found'
  if (role === 'serial_control_1') return o === 'served' || o === 'invalid' || o === 'conflict'
  if (role === 'benign_control') return o === 'served' || o === 'invalid' || o === 'not_found'
  return o === 'served'
}

/**
 * Canonical positive-health retest assessor shared across floor recipes, declarative replays,
 * and persisted agent-script retests.
 */
export function assessRetestHealth(
  baseline: RetestBaselineInput,
  probeArms: RetestProbeArmsInput,
  session: RetestSessionInput,
): RetestHealthAssessment {
  if (session.confirmed) {
    return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
  }

  // 1. Typed session / receipt / composite disqualifiers — ALWAYS inconclusive, NEVER fixed.
  if (session.receiptUnbuildable || session.failureReason === 'receipt_unbuildable') {
    return {
      healthy: false,
      code: 'receipt_unbuildable',
      failureReason: 'receipt_unbuildable',
      reason: session.failureDetail || 'ProofReceipt could not be built on retest; cannot mark finding fixed.',
    }
  }
  if (session.compositeRejectedStage || session.failureReason === 'composite_stage_rejected') {
    return {
      healthy: false,
      code: 'composite_stage_rejected',
      failureReason: 'composite_stage_rejected',
      reason: session.failureDetail || `CompositeProofReceipt rejected at stage '${session.compositeRejectedStage ?? 'unknown'}'; cannot mark finding fixed.`,
    }
  }
  if (session.sessionDrifted || session.failureReason === 'session_drifted') {
    return {
      healthy: false,
      code: 'session_drifted',
      failureReason: 'session_drifted',
      reason: session.failureDetail || 'Retest session or credentials drifted; cannot mark finding fixed.',
    }
  }
  if (session.harnessFailed) {
    return {
      healthy: false,
      code: session.harnessCode ?? 'recipe_error',
      failureReason: 'baseline_unhealthy',
      reason: session.failureDetail || 'Retest harness or runtime failed; cannot mark finding fixed.',
    }
  }
  if (session.failureReason === 'baseline_unhealthy') {
    return {
      healthy: false,
      code: 'baseline_unhealthy',
      failureReason: 'baseline_unhealthy',
      reason: session.failureDetail || 'Retest baseline was unhealthy; cannot mark finding fixed.',
    }
  }
  if (session.failureReason === 'probe_unhealthy') {
    return {
      healthy: false,
      code: 'probe_unhealthy',
      failureReason: 'probe_unhealthy',
      reason: session.failureDetail || 'Retest probe arm was unhealthy; cannot mark finding fixed.',
    }
  }

  // C8-S2: every arm below is judged on its semantic protocol outcome; probe/setup 3xx targets are calibrated
  // against the anonymous control's redirect (skipped for redirect-class retests, where the 3xx IS the claim).
  const calibrate = (arms: readonly RetestArmObservation[]): RetestArmObservation[] =>
    probeArms.allowRedirect ? [...arms] : calibrateAnonRedirects(baseline.controlArms, arms)
  const unhealthy = (code: RetestHealthCode, failureReason: RetestFailureReason, reason: string): RetestHealthAssessment =>
    ({ healthy: false, code, failureReason, reason })

  // 2. Setup arms health check.
  for (const step of calibrate(baseline.setupArms ?? [])) {
    if (isUnhealthyOutcome(retestArmOutcome(step))) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', `Setup arm "${step.role}" returned unhealthy ${describeArm(step)}.`)
    }
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Setup arm "${step.role}" returned ${describeArm(step)}; test credential drifted or expired.`)
    }
  }

  // 3. Baseline / control arms presence and health check.
  if ((baseline.requireControlArm ?? true) && baseline.controlArms.length === 0) {
    return unhealthy('missing_control_arm', 'baseline_unhealthy', baseline.missingControlReason ?? 'Retest executed no control arm to prove baseline health.')
  }

  const deniedRequirePassed = baseline.deniedRequirePassed ?? true
  for (const step of calibrate(baseline.controlArms)) {
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Authenticated control arm "${step.role}" returned ${describeArm(step)}; session drifted or expired.`)
    }
    if (!isControlStatusAllowed(step, deniedRequirePassed)) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', `Control arm "${step.role}" returned unhealthy ${describeArm(step)}; baseline health was not established.`)
    }
  }

  // 4. Probe arms presence and health check.
  if ((probeArms.requireProbeArm ?? true) && probeArms.arms.length === 0) {
    return unhealthy('no_healthy_probe', 'probe_unhealthy', probeArms.missingProbeReason ?? 'Retest executed no probe arm during retest.')
  }

  const probes = calibrate(probeArms.arms)
  for (const step of probes) {
    const outcome = retestArmOutcome(step)
    if (outcome === 'transport_error') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" recorded no HTTP status (network/transport failure).`)
    }
    if (outcome === 'server_error') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" returned ${describeArm(step)}; a server error is not evidence of remediation.`)
    }
    if (outcome === 'throttled') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" was throttled/timed out with ${describeArm(step)}; inconclusive, not evidence of remediation.`)
    }
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Authenticated probe arm "${step.role}" returned ${describeArm(step)}; session expired rather than authorization enforced.`)
    }
    // An unauthenticated probe redirected to the auth target is a healed boundary, not an unhealthy redirect.
    if (outcome === 'redirect' && !(probeArms.allowRedirect || step.allowRedirect)) {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" returned unexpected ${describeArm(step)} redirect; not a definitive fix.`)
    }
  }

  if (baseline.controlPassed === false) {
    return unhealthy('control_require_failed', 'baseline_unhealthy', session.failureDetail || 'Control baseline check failed during retest.')
  }

  if (probeArms.deterministicProofPassed === false) {
    return unhealthy('probe_unhealthy', 'probe_unhealthy', probeArms.proofFailureReason || 'Deterministic proof-of-execution check could not confirm remediation on retest.')
  }

  // 5. Access / disclosure boundary checks. R3-05 #4 (fail closed): a target-gone-shaped probe (404/409/400) on an
  // access-boundary or definitive-denial retest is indistinguishable from a deleted / consumed target unless a SERVED
  // entitled control proves the target is still live; a typed 401/403/auth-redirect refusal needs no liveness witness.
  if (baseline.accessBoundary || probeArms.requireDefinitiveDenial) {
    const entitledOutcome = baseline.entitledControlOutcome
      ?? (typeof baseline.entitledControlStatus === 'number' ? retestOutcomeFromStatus(baseline.entitledControlStatus) : undefined)
    const entitledServed = baseline.entitledControlPresent === true && entitledOutcome === 'served'
    if (baseline.entitledControlPresent === false || (entitledOutcome !== undefined && entitledOutcome !== 'served')) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', 'Entitled control arm was not served (HTTP 2xx with a successful protocol envelope).')
    }
    const gone = probes.find(step => isTargetGoneRetestOutcome(retestArmOutcome(step)))
    if (gone && !entitledServed) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy',
        `Probe arm "${gone.role}" returned ${describeArm(gone)} with no served entitled control; the target may be gone or consumed, not fixed.`)
    }
  }
  if (probeArms.requireDefinitiveDenial) {
    const allow404 = !probeArms.disallowNotFoundDenial
    for (const step of probes) {
      if (!isDeniedArm(step, allow404)) {
        return unhealthy('access_probe_not_denied', 'probe_unhealthy', `Probe arm "${step.role}" returned ${describeArm(step)} instead of a definitive denial; cannot mark fixed.`)
      }
    }
  }

  return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
}

/**
 * R2-H-15 / H-19 / R2-04: Floor-recipe adapter over canonical `assessRetestHealth`.
 *
 * A non-confirming retest may transition to `fixed` ONLY when:
 *   1. No `recipe_error`, `step_budget`, control-side `require`, harness-side `require`,
 *      missing/unbuildable receipt, or rejected composite stage failed;
 *   2. Every HTTP recipe executed at least one healthy control arm matching its expected baseline
 *      status class (no-control recipes like `race_burst` and `oob_callback` NEVER report `fixed`);
 *   3. Every probe arm executed cleanly with a definitive status (never null/0, 5xx, 429, 408,
 *      unexpected 3xx, or authenticated 401);
 *   4. Access/disclosure recipes observe the entitled baseline served AND the probe definitively
 *      denied (a 2xx probe is NEVER `fixed`);
 *   5. No `oracle_disagreement` occurred (all recipe preconditions passed yet the receipt gate
 *      rejected for a non-remediation reason).
 */
function extractTypedOracleFailureCode(execution: FloorRecipeExecution): {
  rule: string
  reason: string
  failureCode: OracleFailureCode | null
  compositeFailedStage: string | null
} {
  const ver = execution.result.verification
  const failureCode: OracleFailureCode | null = ver.failureCode ?? null
  const compositeFailedStage = typeof ver.evidence?.failedStage === 'string' && ver.evidence.failedStage.trim().length > 0
    ? ver.evidence.failedStage
    : isCompositeRejectedOracleCode(failureCode)
      ? 'composite_receipt'
      : null
  return { rule: ver.rule, reason: ver.reason, failureCode, compositeFailedStage }
}

/** LENS-C-02: `oob_callback` (or any retest missing its `delivered_callback` role) can never establish `fixed`. */
export function isUnconfirmedOobRetest(recipeId: string, missingRoles: readonly string[]): boolean {
  return recipeId === 'oob_callback' || missingRoles.includes('delivered_callback')
}

export function classifyRetestHealth(execution: FloorRecipeExecution): RetestHealthAssessment {
  if (execution.result.confirmed) {
    return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
  }
  const failure = execution.failure
  const recipeId = execution.result.recipeId as string
  const missingRoles = failure?.missingRoles ?? []
  const reqFailures = failure?.requireFailures ?? []
  const oracleMeta = extractTypedOracleFailureCode(execution)

  // LENS-C-02: an unconfirmed out-of-band retest only shows that no callback was observed — never that the
  // sink was remediated (the retest may have no live OOB channel at all). It is ALWAYS inconclusive.
  if (isUnconfirmedOobRetest(recipeId, missingRoles)) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'harness_require_failed',
      failureDetail: failure?.message
        ? `Out-of-band retest delivered no callback (${failure.message}); absence of a callback cannot prove a fix.`
        : 'Out-of-band retest delivered no callback; absence of a callback cannot prove a fix.',
    })
  }

  if (failure?.code === 'recipe_error') {
    const isUnbuildable = !execution.receipt
      || (recipeId !== 'browser_sink' && (execution.receipt.exchangeIds?.length ?? 0) === 0 && execution.result.steps.length > 0)
      || missingRoles.includes('verified_proof_receipt')
      || isUnbuildableReceiptOracleCode(oracleMeta.failureCode)
    if (isUnbuildable) {
      return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
        receiptUnbuildable: true,
        failureDetail: failure.message,
      })
    }
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'recipe_error',
      failureDetail: failure.message,
    })
  }
  if (failure?.code === 'step_budget_exceeded' || missingRoles.includes('step_budget')) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'step_budget',
      failureDetail: failure?.message ?? 'Recipe exceeded the step budget during retest.',
    })
  }
  const controlReqFail = reqFailures.find(item => item.side === 'control')
  if (controlReqFail) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'control_require_failed',
      failureDetail: controlReqFail.message,
    })
  }
  const harnessReqFail = reqFailures.find(item => item.side === 'harness')
  if (harnessReqFail) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'harness_require_failed',
      failureDetail: harnessReqFail.message,
    })
  }
  if (missingRoles.includes('browser_trace') || missingRoles.includes('browser_control')) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      harnessFailed: true,
      harnessCode: 'harness_require_failed',
      failureDetail: failure?.message ?? 'The retest produced no host-recorded browser trace.',
    })
  }

  if (!execution.receipt || (recipeId !== 'browser_sink' && (execution.receipt.exchangeIds?.length ?? 0) === 0 && execution.result.steps.length > 0)) {
    return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
      receiptUnbuildable: true,
      failureDetail: failure?.message ?? `Recipe "${recipeId}" produced no buildable ProofReceipt on retest.`,
    })
  }

  if (recipeId === 'browser_sink') {
    const traces = execution.result.transcript.browserTraces ?? []
    if (traces.length === 0) {
      return assessRetestHealth({ controlArms: [] }, { arms: [] }, {
        harnessFailed: true,
        harnessCode: 'harness_require_failed',
        failureDetail: 'The browser_sink retest recorded no host browser trace.',
      })
    }
    if (failure?.code === 'receipt_rejected') {
      return {
        healthy: false,
        code: 'oracle_disagreement',
        failureReason: 'probe_unhealthy',
        reason: `Oracle disagreement on browser_sink retest: ${failure.message}`,
      }
    }
    return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
  }

  const steps = execution.result.steps
  const entryById = new Map((execution.result.transcript.entries ?? []).map(entry => [entry.exchangeId, entry]))
  const isAuthenticatedStep = (exchangeId: string): boolean => Boolean(entryById.get(exchangeId)?.step.actor.handle)

  const toArm = (step: FloorRecipeExecution['result']['steps'][number]): RetestArmObservation => {
    const recorded = entryById.get(step.exchangeId)?.step
    return observeRetestArm({ role: step.role, authenticated: isAuthenticatedStep(step.exchangeId), method: step.method }, {
      status: step.status, method: step.method, pathAndQuery: step.pathAndQuery, requestBody: recorded?.requestJson ?? recorded?.requestBody,
      requestHeaders: recorded?.requestHeaders ?? null, responseHeaders: recorded?.responseHeaders ?? null, body: recorded?.body ?? null, json: recorded?.json,
    })
  }

  const setupArms = steps.filter(step => step.arm === 'setup').map(toArm)
  const controlArms = steps.filter(step => step.arm === 'control').map(toArm)
  const probeArmsList = steps.filter(step => step.arm === 'probe').map(toArm)
  const deniedRequirePassed = !reqFailures.some(item => item.role === 'denied_control')
  const isAccessOrDisclosure = recipeId === 'access_boundary' || recipeId === 'disclosure'
  const entitled = controlArms.find(step => step.role === 'entitled_read')

  const baseHealth = assessRetestHealth(
    {
      setupArms,
      controlArms,
      requireControlArm: true,
      missingControlReason: `Recipe "${recipeId}" executed no control arm to prove baseline health on retest.`,
      deniedRequirePassed,
      accessBoundary: isAccessOrDisclosure,
      ...(isAccessOrDisclosure ? {
        entitledControlPresent: Boolean(entitled),
        entitledControlStatus: entitled?.status ?? null,
        ...(entitled ? { entitledControlOutcome: retestArmOutcome(entitled) } : {}),
      } : {}),
    },
    {
      arms: probeArmsList,
      requireProbeArm: true,
      missingProbeReason: `Recipe "${recipeId}" executed no probe arm during retest.`,
      allowRedirect: recipeId === 'redirect',
      requireDefinitiveDenial: isAccessOrDisclosure,
    },
    {
      confirmed: false,
      failureReason: 'claim_not_reproduced',
    },
  )
  if (!baseHealth.healthy) return baseHealth

  // Oracle-disagreement guard (R3-14): switch strictly on typed oracle `failureCode` (zero
  // regexes over English `verification.reason` prose). Unknown or missing codes fail closed.
  if (failure?.code === 'receipt_rejected') {
    if (oracleMeta.compositeFailedStage) {
      return assessRetestHealth({ controlArms }, { arms: probeArmsList }, {
        compositeRejectedStage: oracleMeta.compositeFailedStage,
        failureDetail: `Composite stage rejected on ${recipeId} retest: ${oracleMeta.reason}`,
      })
    }
    if (isUnbuildableReceiptOracleCode(oracleMeta.failureCode)) {
      return assessRetestHealth({ controlArms }, { arms: probeArmsList }, {
        receiptUnbuildable: true,
        failureDetail: oracleMeta.reason,
      })
    }
    if (isTypedOracleRemediationCode(recipeId, oracleMeta.rule, oracleMeta.failureCode)) {
      return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
    }
    return { healthy: false, code: 'oracle_disagreement', failureReason: 'probe_unhealthy', reason: `Oracle disagreement on ${recipeId} retest: ${oracleMeta.reason}` }
  }

  return baseHealth
}

/**
 * Entitled-control view for adapters whose control arms are untyped (any served control arm is the entitled one).
 * Without one the entitlement stays unknown: a typed refusal can still be `fixed`, a target-gone-shaped probe cannot.
 */
function entitledControlOf(
  controlArms: readonly RetestArmObservation[],
): Pick<RetestBaselineInput, 'entitledControlPresent' | 'entitledControlOutcome'> {
  const served = controlArms.some(arm => retestArmOutcome(arm) === 'served')
  return served ? { entitledControlPresent: true, entitledControlOutcome: 'served' } : {}
}

const ACCESS_READ_CLASS_RE = /\b(?:bola|idor|bfla|authz|authorization|access|disclosure|cross[_-]?tenant[_-]?read)\b/i
const AUTH_BOUNDARY_CLASS_RE = /\b(?:auth[_-]?bypass|cwe-287|cwe-306)\b/i

function isReadOnlyMethod(method: string | undefined): boolean {
  const m = (method ?? 'GET').toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/**
 * Declarative replay adapter over canonical `assessRetestHealth`.
 */
export function assessDeclarativeRetestHealth(
  specLike: unknown,
  replay: {
    verdict: string
    outcome: { confirmed: boolean; controlPassed: boolean; reason?: string }
    evidencePayload: Record<string, unknown>
  },
  opts?: {
    deterministicProofPassed?: boolean
    proofFailureReason?: string | null
    receiptBuildable?: boolean
    compositeRejectedStage?: string | null
  },
): RetestHealthAssessment {
  if (replay.verdict === 'confirmed' || replay.verdict === 'static_verified') {
    return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
  }

  const specRec = specLike && typeof specLike === 'object' && !Array.isArray(specLike)
    ? specLike as Record<string, unknown>
    : {}
  const specKind = typeof specRec.kind === 'string' ? specRec.kind : ''
  const specSteps = Array.isArray(specRec.steps)
    ? specRec.steps.filter((s): s is Record<string, unknown> => Boolean(s) && typeof s === 'object')
    : []
  const stepsOut = (replay.evidencePayload.steps && typeof replay.evidencePayload.steps === 'object' && !Array.isArray(replay.evidencePayload.steps))
    ? replay.evidencePayload.steps as Record<string, Record<string, unknown>>
    : {}

  const compVer = replay.evidencePayload.compositeVerification as { confirmed?: boolean; failedStage?: string; reason?: string } | undefined
  const compositeRejectedStage = opts?.compositeRejectedStage
    ?? (compVer && compVer.confirmed === false ? (compVer.failedStage || 'unknown') : null)

  const setupArms: RetestArmObservation[] = []
  const controlArms: RetestArmObservation[] = []
  const probeArmsList: RetestArmObservation[] = []

  const specStepById = new Map<string, Record<string, unknown>>()
  for (const s of specSteps) {
    if (typeof s.id === 'string') specStepById.set(s.id, s)
  }

  for (const [id, rawEntry] of Object.entries(stepsOut)) {
    if (!rawEntry || typeof rawEntry !== 'object') continue
    const specStep = specStepById.get(id)
    const reqObj = (specStep?.request && typeof specStep.request === 'object') ? specStep.request as Record<string, unknown> : undefined
    const role = typeof rawEntry.role === 'string'
      ? rawEntry.role
      : typeof specStep?.role === 'string'
        ? specStep.role
        : 'probe'
    const status = typeof rawEntry.status === 'number' ? rawEntry.status : null
    const authenticated = Boolean(
      (typeof rawEntry.personaHandle === 'string' && rawEntry.personaHandle.trim())
      || (typeof reqObj?.persona === 'string' && reqObj.persona.trim()),
    )
    const method = typeof reqObj?.method === 'string' ? reqObj.method : undefined
    const expectedStatus = typeof specStep?.expectedStatus === 'number' ? specStep.expectedStatus : null
    const respHeaders = rawEntry.headers && typeof rawEntry.headers === 'object' && !Array.isArray(rawEntry.headers) ? rawEntry.headers as Record<string, string> : null
    const arm = observeRetestArm({
      role: id || role,
      authenticated,
      allowDenied: role === 'control',
      ...(expectedStatus !== null ? { expectedStatus } : {}),
      ...(method ? { method } : {}),
    }, {
      status, method: method ?? (typeof rawEntry.method === 'string' ? rawEntry.method : null),
      pathAndQuery: typeof rawEntry.pathAndQuery === 'string' ? rawEntry.pathAndQuery : null,
      requestBody: reqObj?.jsonBody ?? reqObj?.textBody, responseHeaders: respHeaders,
      body: typeof rawEntry.body === 'string' ? rawEntry.body : null, json: rawEntry.json,
    })
    if (role === 'setup') setupArms.push(arm)
    else if (role === 'control') controlArms.push(arm)
    else if (role === 'probe') probeArmsList.push(arm)
  }

  const boundaryGate = replay.evidencePayload.boundaryGate as { required?: boolean; boundaryClass?: string } | undefined
  const labelText = [specRec.category, specRec.cwe, specRec.title].filter(x => typeof x === 'string').join(' ')
  const isAuthBoundary = (boundaryGate?.required === true && boundaryGate.boundaryClass === 'auth')
    || AUTH_BOUNDARY_CLASS_RE.test(labelText)
  const isAccessRead = ACCESS_READ_CLASS_RE.test(labelText)
    && probeArmsList.length > 0
    && probeArmsList.every(arm => isReadOnlyMethod(arm.method))

  return assessRetestHealth(
    {
      setupArms,
      controlArms,
      requireControlArm: specKind === 'http_chain' || controlArms.length > 0 || probeArmsList.length > 0,
      missingControlReason: 'Declarative retest executed no control arm to prove baseline health.',
      controlPassed: replay.outcome.controlPassed,
      accessBoundary: isAccessRead,
      ...entitledControlOf(controlArms),
    },
    {
      arms: probeArmsList,
      requireProbeArm: specKind === 'http_chain' || probeArmsList.length > 0,
      missingProbeReason: 'Declarative retest executed no probe arm.',
      allowRedirect: /redirect/i.test(labelText),
      requireDefinitiveDenial: isAccessRead || (isAuthBoundary && probeArmsList.length > 0),
      disallowNotFoundDenial: isAuthBoundary,
      ...(opts?.deterministicProofPassed !== undefined ? { deterministicProofPassed: opts.deterministicProofPassed } : {}),
      ...(opts?.proofFailureReason !== undefined ? { proofFailureReason: opts.proofFailureReason } : {}),
    },
    {
      confirmed: false,
      failureReason: opts?.receiptBuildable === false
        ? 'receipt_unbuildable'
        : compositeRejectedStage
          ? 'composite_stage_rejected'
          : 'claim_not_reproduced',
      failureDetail: compVer?.reason ?? opts?.proofFailureReason ?? replay.outcome.reason ?? null,
      receiptUnbuildable: opts?.receiptBuildable === false,
      compositeRejectedStage,
    },
  )
}

/**
 * Build canonical `(baseline, probeArms, session)` inputs for `assessRetestHealth` from an
 * agent-script retest run.
 */
export function buildAgentScriptRetestInputs(input: {
  confirmed: boolean
  verdictReason: string
  verdictDetail?: string | null
  attempts: readonly { exitCode: number; signaturesValid: boolean; nonceMismatch: boolean; oraclePassed: boolean }[]
  exchanges: readonly ScriptProofExchange[]
  compositeRejectedStage?: string | null
  vulnClass?: string | null
}): { baseline: RetestBaselineInput; probeArms: RetestProbeArmsInput; session: RetestSessionInput } {
  const setupArms: RetestArmObservation[] = []
  const controlArms: RetestArmObservation[] = []
  const probeArmsList: RetestArmObservation[] = []

  for (const ex of input.exchanges) {
    const role = ex.sessionRole ?? null
    const arm = observeRetestArm({
      role: role ?? ex.exchangeId,
      authenticated: Boolean(ex.personaHandle && ex.personaHandle.trim()),
      allowDenied: role === 'control',
      method: ex.method,
    }, {
      status: ex.status ?? null, method: ex.method, pathAndQuery: ex.pathAndQuery, requestBody: ex.requestBody ?? null,
      requestHeaders: ex.requestHeaders ?? null, responseHeaders: ex.responseHeaders ?? null, body: ex.body ?? null,
    })
    if (role === 'setup') setupArms.push(arm)
    else if (role === 'control') controlArms.push(arm)
    else if (role === 'probe') probeArmsList.push(arm)
  }

  const sessionIntegrityBroken = input.attempts.length === 0
    || input.attempts.some(att => att.nonceMismatch || !att.signaturesValid)
  const executionBroken = input.attempts.some(att => att.exitCode !== 0)

  const receiptUnbuildable = input.verdictReason === 'receipt_unbuildable'
    || input.verdictReason === 'claims_missing'
  const compositeRejectedStage = input.verdictReason === 'composite_stage_rejected'
    ? (input.compositeRejectedStage ?? 'unknown')
    : input.compositeRejectedStage ?? null
  const sessionDrifted = input.verdictReason === 'session_drifted'
    || input.verdictReason === 'nonce_mismatch'
    || input.verdictReason === 'nonce_reuse'
    || sessionIntegrityBroken
  const typedProbeUnhealthy = input.verdictReason === 'probe_unhealthy'
  const typedBaselineUnhealthy = input.verdictReason === 'baseline_unhealthy'

  const nonRemediationReason = !receiptUnbuildable
    && !compositeRejectedStage
    && !sessionDrifted
    && !typedProbeUnhealthy
    && !typedBaselineUnhealthy
    && input.verdictReason !== 'claim_not_reproduced'

  const isAuthBoundary = Boolean(input.vulnClass && AUTH_BOUNDARY_CLASS_RE.test(input.vulnClass))
  const isAccessRead = Boolean(input.vulnClass && ACCESS_READ_CLASS_RE.test(input.vulnClass))
    && probeArmsList.length > 0
    && probeArmsList.every(arm => isReadOnlyMethod(arm.method))

  return {
    baseline: {
      setupArms,
      controlArms,
      requireControlArm: true,
      missingControlReason: 'Agent-script retest executed no control arm to prove baseline health.',
      accessBoundary: isAccessRead,
      ...entitledControlOf(controlArms),
    },
    probeArms: {
      arms: probeArmsList,
      requireProbeArm: true,
      missingProbeReason: 'Agent-script retest executed no probe arm.',
      allowRedirect: Boolean(input.vulnClass && /redirect/i.test(input.vulnClass)),
      requireDefinitiveDenial: isAccessRead || (isAuthBoundary && probeArmsList.length > 0),
      disallowNotFoundDenial: isAuthBoundary,
    },
    session: {
      confirmed: input.confirmed,
      failureReason: receiptUnbuildable
        ? 'receipt_unbuildable'
        : compositeRejectedStage
          ? 'composite_stage_rejected'
          : sessionDrifted
            ? 'session_drifted'
            : typedProbeUnhealthy
              ? 'probe_unhealthy'
              : (typedBaselineUnhealthy || nonRemediationReason)
                ? 'baseline_unhealthy'
                : 'claim_not_reproduced',
      failureDetail: input.verdictDetail ?? null,
      receiptUnbuildable,
      compositeRejectedStage,
      sessionDrifted,
      harnessFailed: executionBroken || nonRemediationReason,
      harnessCode: 'recipe_error',
    },
  }
}

/**
 * R3-14 fail-closed classifier for non-confirming `agent-script-proof` oracle failures.
 *
 * Emits `'claim_not_reproduced'` ONLY when composite/session/receipt checks pass, the host
 * receipt oracle emitted a positive remediation `OracleFailureCode`, AND canonical
 * `assessRetestHealth(...)` confirms healthy control + definitive probe execution.
 * Any missing, unknown, structural, or unhealthy failure fails closed to a typed inconclusive
 * reason (`'receipt_unbuildable'`, `'session_drifted'`, `'composite_stage_rejected'`,
 * `'baseline_unhealthy'`, or `'probe_unhealthy'`) — NEVER fail-open `'claim_not_reproduced'`.
 */
export function classifyAgentScriptOracleFailure(input: {
  hasCompositeFailure: boolean
  drifted: boolean
  hasCaptureWithClaims: boolean
  receiptBuilt: boolean
  verdictReason?: string | null
  oracleFailureCode?: OracleFailureCode | null
  rejectedByReceipt?: boolean
  verdictDetail?: string | null
  attempts: readonly { exitCode: number; signaturesValid: boolean; nonceMismatch: boolean; oraclePassed: boolean }[]
  exchanges: readonly ScriptProofExchange[]
  vulnClass?: string | null
}): RetestFailureReason {
  if (input.hasCompositeFailure || isCompositeRejectedOracleCode(input.oracleFailureCode)) {
    return 'composite_stage_rejected'
  }
  if (input.drifted) return 'session_drifted'
  if (
    !input.hasCaptureWithClaims
    || !input.receiptBuilt
    || input.verdictReason === 'claims_missing'
    || input.verdictReason === 'receipt_unbuildable'
    || isUnbuildableReceiptOracleCode(input.oracleFailureCode)
  ) {
    return 'receipt_unbuildable'
  }
  const hasPositiveRemediation = isPositiveRemediationOracleCode(input.oracleFailureCode)
  const candidateInputs = buildAgentScriptRetestInputs({
    confirmed: false,
    verdictReason: hasPositiveRemediation
      ? 'claim_not_reproduced'
      : (input.verdictReason === 'probe_unhealthy' || input.verdictReason === 'baseline_unhealthy')
        ? input.verdictReason
        : 'claim_not_reproduced',
    verdictDetail: input.verdictDetail ?? null,
    attempts: input.attempts,
    exchanges: input.exchanges,
    vulnClass: input.vulnClass ?? null,
  })
  const assessment = assessRetestHealth(
    candidateInputs.baseline,
    candidateInputs.probeArms,
    candidateInputs.session,
  )
  if (!assessment.healthy) return assessment.failureReason
  if (!hasPositiveRemediation) {
    return input.rejectedByReceipt ? 'receipt_unbuildable' : 'probe_unhealthy'
  }
  return 'claim_not_reproduced'
}
