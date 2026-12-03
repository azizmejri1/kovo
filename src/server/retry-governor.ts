/**
 * R3-14: Typed oracle non-confirmation / remediation failure codes (confirmation kernel).
 *
 * Typed oracle non-confirmation codes (`OracleFailureCode`) let `retest-health.ts` switch on
 * typed codes instead of regexes over English `verification.reason` strings, failing closed to
 * inconclusive on unknown/unclassified codes. Pure: pure kernel predicate imports only,
 * no module-level mutable state, no clock reads.
 *
 * W1-C (D5=B): the non-kernel LLM provider failure handoff, transport retry/backoff, and run
 * `RetryGovernor` half now lives in `src/server/runtime/llm/retry-backoff.ts`. This kernel file
 * must never import from `src/server/runtime/**`.
 */
import { isHttp2xx, isHttpAuthDenied } from './kernel/fact-graph/predicates.ts'

/**
 * Typed non-confirmation / remediation failure codes emitted by proof oracles and consumed
 * by `retest-health.ts` (replacing regexes over English `verification.reason` prose).
 */
export type OracleFailureCode =
  | 'remediation_boolean_no_delta'
  | 'remediation_timing_no_separation'
  | 'remediation_mutation_idempotent'
  | 'remediation_balance_conserved'
  | 'remediation_access_denied'
  | 'composite_stage_rejected'
  | 'receipt_unbuildable'
  | 'oracle_disagreement'

const REMEDIATION_CODE_BY_RECIPE: Readonly<Record<string, ReadonlySet<OracleFailureCode>>> = {
  boolean_or_timing: new Set<OracleFailureCode>([
    'remediation_boolean_no_delta',
    'remediation_timing_no_separation',
  ]),
  persisted_mutation: new Set<OracleFailureCode>(['remediation_mutation_idempotent']),
  conserved_balance: new Set<OracleFailureCode>(['remediation_balance_conserved']),
  access_boundary: new Set<OracleFailureCode>(['remediation_access_denied']),
  disclosure: new Set<OracleFailureCode>(['remediation_access_denied']),
}

const POSITIVE_REMEDIATION_ORACLE_CODES: ReadonlySet<OracleFailureCode> = new Set<OracleFailureCode>([
  'remediation_boolean_no_delta',
  'remediation_timing_no_separation',
  'remediation_mutation_idempotent',
  'remediation_balance_conserved',
  'remediation_access_denied',
])

/**
 * True ONLY when `code` is a host-emitted positive remediation observation code.
 * Unknown, missing, or structural rejection codes ALWAYS return `false` (fail closed).
 */
export function isPositiveRemediationOracleCode(
  code: OracleFailureCode | string | null | undefined,
): code is OracleFailureCode {
  return typeof code === 'string' && POSITIVE_REMEDIATION_ORACLE_CODES.has(code as OracleFailureCode)
}

/**
 * True ONLY when `code` is a known typed remediation code valid for `(recipeId, rule)`.
 * Unknown, missing, or mismatched codes ALWAYS return `false` (fail closed to inconclusive).
 */
export function isTypedOracleRemediationCode(
  recipeId: string,
  rule: string,
  code: string | null | undefined,
): boolean {
  if (!code) return false
  if (recipeId === 'boolean_or_timing') {
    if (rule === 'boolean') return code === 'remediation_boolean_no_delta'
    if (rule === 'timing') return code === 'remediation_timing_no_separation'
    return false
  }
  const allowed = REMEDIATION_CODE_BY_RECIPE[recipeId]
  return Boolean(allowed && allowed.has(code as OracleFailureCode))
}

/**
 * Derive host-owned `OracleFailureCode` from structured `assessBooleanDifferential` evidence.
 * Returns `'remediation_boolean_no_delta'` ONLY when baseline/control/probe stability and
 * true===baseline equivalence all passed, the result was NOT echoed-only reflection, and
 * `changedPaths` is empty. Echoed-only / unstable / incomplete evidence fails closed to
 * `'oracle_disagreement'`.
 */
export function deriveBooleanRemediationCode(
  evidence: Record<string, unknown> | undefined,
): OracleFailureCode {
  if (!evidence) return 'oracle_disagreement'
  if (evidence.echoedOnly === true) return 'oracle_disagreement'
  if (Array.isArray(evidence.echoPaths) && evidence.echoPaths.length > 0) return 'oracle_disagreement'
  const stableTriangle = evidence.baselineStable === true
    && evidence.controlStable === true
    && evidence.probeStable === true
    && evidence.trueMatchesBaseline === true
  if (!stableTriangle) return 'oracle_disagreement'
  const noDelta = Array.isArray(evidence.changedPaths) && evidence.changedPaths.length === 0
  return noDelta ? 'remediation_boolean_no_delta' : 'oracle_disagreement'
}

const MUTATING_HTTP_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function isJobStubBody(json: unknown): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const rec = json as Record<string, unknown>
  const hasJobKey = typeof rec.jobId === 'string' || typeof rec.job_id === 'string' || typeof rec.taskId === 'string' || typeof rec.task_id === 'string'
  const statusStr = typeof rec.status === 'string' ? rec.status.toLowerCase() : ''
  return hasJobKey || statusStr === 'queued' || statusStr === 'pending' || statusStr === 'accepted'
}

function normalizedStepRoute(step: { route?: string | null; pathAndQuery?: string | null }): string {
  const raw = (step.route ?? step.pathAndQuery ?? '').trim()
  return raw.split(/[?#]/, 1)[0] ?? ''
}

/**
 * Derive host-owned `OracleFailureCode` from structured impact verification steps when
 * `assessImpactEvidence` did not confirm. Fails closed to `'oracle_disagreement'` unless:
 *   - Access/disclosure: a healthy 2xx control arm exists on the same route (authenticated
 *     when probes are authenticated) AND every probe was strictly denied with 403 (or 401
 *     for unauthenticated probes). HTTP 404, 5xx, 202, and anonymous-only controls NEVER
 *     emit a positive remediation code.
 *   - Persisted mutation (`mass_assignment`/`business_logic`/`csrf`): no stub/decoy/echoed/
 *     anon-control rejection flag in `evidence`, AND either all probes were strictly denied
 *     alongside a healthy 2xx control OR an acknowledged non-202, non-stub 2xx mutation is
 *     chronologically bracketed by same-route 2xx readbacks with identical JSON state.
 */
export function deriveImpactRemediationCode(
  impactClass: string,
  steps: ReadonlyArray<{
    arm: string
    method: string
    status: number | null
    route?: string | null
    pathAndQuery?: string | null
    actor: { handle?: string | null; tenant?: string | null }
    json?: unknown
  }>,
  evidence?: Record<string, unknown>,
): OracleFailureCode {
  if (
    evidence
    && (evidence.stub === true
      || evidence.decoy === true
      || evidence.echoed === true
      || evidence.echoedOnly === true
      || evidence.anonControlOnly === true)
  ) {
    return 'oracle_disagreement'
  }
  const controls = steps.filter(s => s.arm === 'control')
  const probes = steps.filter(s => s.arm === 'probe')
  if (controls.length === 0 || probes.length === 0) return 'oracle_disagreement'
  const isStrictDenial = (s: { status: number | null; actor: { handle?: string | null } }): boolean =>
    isHttpAuthDenied(s.status) && (s.status === 403 || !s.actor.handle)
  const anyAuthProbe = probes.some(p => Boolean(p.actor.handle && p.actor.handle.trim()))
  const healthyControls = controls.filter(c => isHttp2xx(c.status) && (!anyAuthProbe || Boolean(c.actor.handle && c.actor.handle.trim())))
  const sharesControlRoute = (targetRoute: string): boolean =>
    !targetRoute || healthyControls.some(c => {
      const cr = normalizedStepRoute(c)
      return !cr || cr === targetRoute
    })

  if (impactClass === 'authorization' || impactClass === 'bfla' || impactClass === 'disclosure') {
    if (healthyControls.length === 0) return 'oracle_disagreement'
    const allStrictlyDenied = probes.every(p => isStrictDenial(p) && sharesControlRoute(normalizedStepRoute(p)))
    return allStrictlyDenied ? 'remediation_access_denied' : 'oracle_disagreement'
  }
  if (impactClass === 'mass_assignment' || impactClass === 'business_logic' || impactClass === 'csrf') {
    if (healthyControls.length > 0 && probes.every(p => isStrictDenial(p) && sharesControlRoute(normalizedStepRoute(p)))) {
      return 'remediation_mutation_idempotent'
    }
    const isBlockedProbe = (p: { status: number | null; json?: unknown }): boolean =>
      p.status === null || p.status === 202 || p.status === 404 || p.status >= 500 || p.status === 429 || p.status === 408 || isJobStubBody(p.json)
    if (probes.some(isBlockedProbe)) return 'oracle_disagreement'
    const mutProbeIdx = steps.findIndex(s =>
      s.arm === 'probe'
      && MUTATING_HTTP_METHODS.has(s.method.toUpperCase())
      && isHttp2xx(s.status)
      && s.status !== 202
      && !isJobStubBody(s.json),
    )
    if (mutProbeIdx < 0) return 'oracle_disagreement'
    const readBefore = [...steps.slice(0, mutProbeIdx)]
      .reverse()
      .find(s => (s.method.toUpperCase() === 'GET' || s.method.toUpperCase() === 'HEAD') && isHttp2xx(s.status) && s.json !== undefined)
    const readAfter = steps.slice(mutProbeIdx + 1)
      .find(s => (s.method.toUpperCase() === 'GET' || s.method.toUpperCase() === 'HEAD') && isHttp2xx(s.status) && s.json !== undefined)
    if (!readBefore || !readAfter) return 'oracle_disagreement'
    const beforeRoute = normalizedStepRoute(readBefore)
    const afterRoute = normalizedStepRoute(readAfter)
    if (beforeRoute && afterRoute && beforeRoute !== afterRoute) return 'oracle_disagreement'
    if (JSON.stringify(readBefore.json) === JSON.stringify(readAfter.json)) {
      return 'remediation_mutation_idempotent'
    }
  }
  return 'oracle_disagreement'
}

export function isCompositeRejectedOracleCode(code: string | null | undefined): boolean {
  return code === 'composite_stage_rejected'
}

export function isUnbuildableReceiptOracleCode(code: string | null | undefined): boolean {
  return code === 'receipt_unbuildable'
}
