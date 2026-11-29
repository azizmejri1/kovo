/**
 * Confirmation-kernel verdict helpers for the deterministic floor engine (W4-A1, D1=A / D6=B).
 *
 * Pure, synchronous halves extracted from the live floor engine
 * (`src/server/verify/floor/floor-recipe-engine.ts`): host-recorded step projection onto the shared
 * evidence model, the function-level authorization impact gate, CWE-first receipt classification,
 * the ProofReceipt gate, and the Tier-1 typed-runner verdict builders. The live runners own the I/O
 * (broker exchanges, canary sessions, static AST re-verification) and only relay these verdicts.
 *
 * Invariants: no I/O, no clocks/randomness, no module-level mutable state, no async. Value imports
 * come only from confirmation-kernel modules; everything else is `import type`.
 */
import type { DeclarativeReplaySpec, ReplayAssertionOutcome, ReplayStep } from '../../../replay-spec.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { assessImpactEvidence, classifyBoundaryClaim, classifyImpactDescriptor, normalizeRole } from '../../oracle-invariants.ts'
import type { ActorIdentity, AmbientAuth, ImpactStep } from '../../oracle-invariants.ts'
import { isPureJobOrHandleStubChain } from '../../proof-receipt.ts'
import type { ProofReceipt, ProofReceiptMode, ReceiptTranscript, ReceiptVerification } from '../../proof-receipt.ts'
import { defaultTerminalOracleRegistry } from '../../terminal-oracle-registry.ts'

// ---------------------------------------------------------------------------
// Host-recorded step projection + function-level authorization impact gate
// ---------------------------------------------------------------------------

/** Function-level authorization CWEs (exact, case-insensitive id match; shared-table form per R2-15). */
const BFLA_CWE_IDS: ReadonlySet<string> = new Set(['CWE-269', 'CWE-285', 'CWE-862', 'CWE-863'])
const BFLA_TEXT_RE = /\b(?:bfla|broken function[- ]level|function[- ]level|privilege escalation|vertical access)\b/i

export interface BflaImpactAssessment {
  required: boolean
  satisfied: boolean
  reason: string
  evidence?: Record<string, unknown>
}

function normalizedReplayPath(value: string | undefined): string {
  if (!value) return ''
  return value.split('?')[0].split('#')[0].replace(/\/{2,}/g, '/').replace(/\/+$/, '').toLowerCase() || '/'
}

/** Parse the body the host actually sent, including form/XML carriers, for shared impact oracles. */
function recordedRequestJson(entry: Record<string, unknown> | undefined, request: ReplayStep['request']): unknown {
  const raw = typeof entry?.requestBody === 'string' ? entry.requestBody : request.textBody
  if (raw === undefined) return request.jsonBody
  const contentType = String(entry?.requestHeaders && typeof entry.requestHeaders === 'object'
    ? Object.entries(entry.requestHeaders as Record<string, unknown>).find(([name]) => name.toLowerCase() === 'content-type')?.[1] ?? ''
    : Object.entries(request.headers ?? {}).find(([name]) => name.toLowerCase() === 'content-type')?.[1] ?? '')
  if (/application\/x-www-form-urlencoded/i.test(contentType)) {
    return Object.fromEntries(new URLSearchParams(raw).entries())
  }
  if (/json/i.test(contentType) || /^(?:\{|\[)/.test(raw.trim())) {
    try { return JSON.parse(raw) } catch { return raw }
  }
  return raw
}

/**
 * Map recorded replay steps onto the shared evidence model. Role/tenant/auth metadata is enriched
 * into each step summary at record time (see `personaActorFields`), so the same validators can run
 * on a spec whose persona handles are opaque.
 */
export function impactStepsFromStepsOut(
  spec: DeclarativeReplaySpec,
  stepsOut: Record<string, unknown>,
): ImpactStep[] {
  if (spec.kind !== 'http_chain' && spec.kind !== 'auth_protocol_proof') return []
  return spec.steps.map(step => {
    const entry = stepsOut[step.id] as Record<string, unknown> | undefined
    const handle = (typeof entry?.personaHandle === 'string' ? entry.personaHandle : null) ?? step.request.persona ?? null
    const declaredRole = typeof entry?.actorRole === 'string' ? normalizeRole(entry.actorRole) : null
    let entryJson = entry?.json ?? null
    if (entryJson === null && typeof entry?.body === 'string') {
      // Unit-level callers may provide only the recorded body; parse it so the shared validators
      // see the same shape the wire recorder produces.
      try { entryJson = JSON.parse(entry.body) } catch { entryJson = null }
    }
    return {
      id: step.id,
      arm: step.role,
      method: step.request.method.toUpperCase(),
      route: normalizedReplayPath(typeof entry?.pathAndQuery === 'string' ? entry.pathAndQuery : step.request.pathAndQuery),
      pathAndQuery: typeof entry?.pathAndQuery === 'string' ? entry.pathAndQuery : step.request.pathAndQuery,
      status: typeof entry?.status === 'number' ? entry.status : null,
      actor: {
        handle,
        role: declaredRole ?? normalizeRole(step.request.persona),
        tenant: typeof entry?.actorTenant === 'string' ? entry.actorTenant : null,
        auth: (typeof entry?.ambientAuth === 'string' ? entry.ambientAuth : 'unknown') as AmbientAuth,
        sameSite: typeof entry?.sessionSameSite === 'string' ? entry.sessionSameSite : null,
      } satisfies ActorIdentity,
      json: entryJson,
      body: typeof entry?.body === 'string' ? entry.body : '',
      ...(Array.isArray(entry?.secretMatches)
        ? { secretMatches: (entry.secretMatches as Array<Record<string, unknown>>).map(match => String(match.sha256Prefix ?? '')).filter(Boolean) }
        : {}),
      requestJson: recordedRequestJson(entry, step.request),
      requestHeaders: (entry?.requestHeaders as Record<string, string> | undefined) ?? step.request.headers ?? null,
      responseHeaders: (entry?.headers as Record<string, string> | undefined) ?? null,
    }
  })
}

/**
 * Vertical (function-level) BFLA needs *impact*, not just a 2xx from a lower-privileged actor.
 * A read-only route that every authenticated role may legitimately read must never confirm as
 * privilege escalation: the replay must show a role/tenant differential *and* a real side effect
 * (or an owner-scoped disclosure for reads). Object-level BOLA (CWE-639) is handled by the shared
 * impact gate, not here.
 */
export function assessBflaImpact(
  spec: DeclarativeReplaySpec,
  stepsOut: Record<string, unknown>,
): BflaImpactAssessment {
  if (spec.kind !== 'http_chain') {
    return { required: false, satisfied: true, reason: 'Not an HTTP chain replay spec.' }
  }
  const descriptor = `${spec.cwe} ${spec.category} ${spec.title} ${spec.impact} ${spec.severityRationale}`
  const vertical = BFLA_CWE_IDS.has(String(spec.cwe).toUpperCase()) || BFLA_TEXT_RE.test(descriptor)
  if (!vertical) {
    return { required: false, satisfied: true, reason: 'Not a function-level BFLA proof.' }
  }
  if (spec.steps.length < 2) {
    return { required: true, satisfied: false, reason: 'Function-level BFLA proof requires at least control and probe steps.' }
  }
  const assessment = assessImpactEvidence({
    impactClass: 'bfla',
    steps: impactStepsFromStepsOut(spec, stepsOut),
    requiredRole: spec.requiredRole ?? null,
    resourceTenant: spec.resourceTenant ?? null,
    expectControlDenied: spec.expectControlDenied,
    oracleEvents: spec.expectedImpactEvents,
    targetOrigin: spec.origin,
  })
  return {
    required: true,
    satisfied: assessment.satisfied,
    reason: assessment.reason,
    ...(assessment.evidence ? { evidence: assessment.evidence } : {}),
  }
}

// ---------------------------------------------------------------------------
// CWE-first receipt classification
// ---------------------------------------------------------------------------

/**
 * Map a replay spec onto a receipt class. Only classes whose evidence the receipt model can
 * re-derive in-process are returned; everything else stays on the legacy verdict (no invented
 * receipt rule keeps a confirmation alive).
 */

export const CWE_NUMBER_RE = /\bCWE-(\d{1,5})\b/i

export const CWE_TO_RECEIPT_CLASS: Record<number, string> = {
  918: 'ssrf',
  611: 'xxe',
  601: 'open_redirect',
  345: 'webhook_forgery',
  287: 'auth_bypass', 288: 'auth_bypass', 290: 'auth_bypass', 306: 'auth_bypass', 307: 'auth_bypass', 347: 'auth_bypass', 384: 'auth_bypass', 613: 'auth_bypass', 798: 'auth_bypass',
  352: 'csrf',
  915: 'mass_assignment',
  79: 'xss_stored', 80: 'xss_stored', 83: 'xss_stored',
  89: 'injection', 564: 'injection', 943: 'injection',
  269: 'bfla', 285: 'bfla', 862: 'bfla', 863: 'bfla',
  284: 'bola', 362: 'bola', 566: 'bola', 639: 'bola', 1021: 'bola', 1220: 'bola',
  840: 'business_logic', 841: 'business_logic', 472: 'business_logic', 1284: 'business_logic',
  200: 'info_disclosure', 359: 'info_disclosure', 522: 'info_disclosure', 532: 'info_disclosure',
}

const DEDICATED_RECEIPT_CLASSES: ReadonlySet<string> = new Set(['ssrf', 'xxe', 'open_redirect', 'webhook_forgery'])

const EXPLICIT_KEYWORD_CLASS_MATCHERS: ReadonlyArray<{ receiptClass: string; pattern: RegExp }> = [
  { receiptClass: 'ssrf', pattern: /\bssrf\b|server[- ]side request/i },
  { receiptClass: 'xxe', pattern: /\bxxe\b|external entit/i },
  { receiptClass: 'open_redirect', pattern: /\bopen[-_ ]?redirect\b|unvalidated[- ]redirect/i },
  { receiptClass: 'webhook_forgery', pattern: /webhook[^.]{0,80}(?:signature|forger|tamper)|(?:signature|forger)[^.]{0,80}webhook/i },
  { receiptClass: 'csrf', pattern: /\bcsrf\b|cross[- ]site\s+request\s+forgery/i },
  { receiptClass: 'xss_stored', pattern: /\b(?:xss|cross[- ]site\s+scripting)\b/i },
  { receiptClass: 'injection', pattern: /\b(?:sqli|sql[-_ ]?injection|nosql[-_ ]?injection)\b/i },
  { receiptClass: 'mass_assignment', pattern: /\bmass[- ]?assign|over[- ]?post/i },
  { receiptClass: 'auth_bypass', pattern: /\b(?:auth(?:entication)?[- ]bypass|jwt[- ]forgery|oauth[- ]bypass|mfa[- ]bypass)\b/i },
]

function explicitKeywordReceiptClasses(labelText: string): string[] {
  const matched: string[] = []
  for (const { receiptClass, pattern } of EXPLICIT_KEYWORD_CLASS_MATCHERS) {
    if (pattern.test(labelText)) matched.push(receiptClass)
  }
  return matched
}

/**
 * R2-H-14 / H-18: Map a replay spec onto a receipt class strictly CWE-first.
 *
 * When `spec.cwe` names a CWE identifier:
 *   - Unmodelled CWEs (e.g. CWE-22) fail closed (`null`) regardless of keywords in title/impact;
 *   - Conflicting explicit class keywords in model-authored labels fail closed (`null`).
 * Only when no CWE identifier is present does classification fall back to label keywords (still
 * failing closed if two distinct explicit keyword classes conflict).
 */
export function receiptVulnClassFor(spec: DeclarativeReplaySpec): string | null {
  const labelText = `${spec.category ?? ''} ${spec.title ?? ''} ${spec.impact ?? ''}`
  const keywordClasses = explicitKeywordReceiptClasses(labelText)
  const cweMatches = [...(spec.cwe ?? '').matchAll(/\bCWE-(\d{1,5})\b/gi)]
  if (cweMatches.length > 0) {
    const mapped = new Set<string>()
    for (const match of cweMatches) {
      const cweNum = Number(match[1])
      if (!Object.prototype.hasOwnProperty.call(CWE_TO_RECEIPT_CLASS, cweNum)) return null
      mapped.add(CWE_TO_RECEIPT_CLASS[cweNum]!)
    }
    if (mapped.size !== 1) return null
    const cweClass = [...mapped][0]!
    if (!DEDICATED_RECEIPT_CLASSES.has(cweClass) && spec.kind !== 'http_chain' && spec.kind !== 'auth_protocol_proof') return null
    // Fail closed whenever model-authored label keywords name a different receipt class than the CWE.
    if (keywordClasses.some(cls => cls !== cweClass)) return null
    return cweClass
  }

  // No CWE present: fall back to label keywords, failing closed on multi-class ambiguity.
  if (keywordClasses.length > 1) return null
  if (keywordClasses.length === 1 && DEDICATED_RECEIPT_CLASSES.has(keywordClasses[0]!)) return keywordClasses[0]!
  if (spec.kind !== 'http_chain' && spec.kind !== 'auth_protocol_proof') return null
  const claim = { cwe: spec.cwe, category: spec.category, title: spec.title, impact: spec.impact }
  if (classifyBoundaryClaim(claim) === 'auth') return 'auth_bypass'
  return vulnClassForImpactClass(classifyImpactDescriptor(claim))
}

export function vulnClassForImpactClass(impactClass: string | null | undefined): string | null {
  switch (impactClass) {
    case 'authorization':
    case 'bola':
      return 'bola'
    case 'bfla': return 'bfla'
    case 'mass_assignment': return 'mass_assignment'
    case 'csrf': return 'csrf'
    case 'business_logic': return 'business_logic'
    case 'markup': return 'xss_stored'
    case 'disclosure': return 'info_disclosure'
    case 'injection': return 'injection'
    default: return null
  }
}

// ---------------------------------------------------------------------------
// ProofReceipt gate
// ---------------------------------------------------------------------------

/** Receipt check attached to a gated verdict (structurally `ReplayReceiptCheck`). */
export interface ReceiptGateCheck {
  receipt: ProofReceipt
  verification: ReceiptVerification
  mode: Exclude<ProofReceiptMode, 'off'>
}

export interface ReceiptGateResult<V extends string> {
  verdict: V | 'inconclusive'
  outcome: ReplayAssertionOutcome
  check?: ReceiptGateCheck
}

/** Host-built receipt + fact log over the recorded replay (produced by the live verifier's builder). */
export interface BuiltReplayReceipt {
  receipt: ProofReceipt
  transcript: ReceiptTranscript
  factLog: HostFactLog
  trustedOracleEvents: string[]
}

/**
 * Apply the receipt to a verdict. Shadow mode only annotates; strict mode can only downgrade a
 * confirmation (never promote one), so precision is monotonic.
 */
export function applyReceiptGate<V extends string>(input: {
  mode: ProofReceiptMode
  verdict: V
  outcome: ReplayAssertionOutcome
  receipt: ProofReceipt
  verification: ReceiptVerification
}): ReceiptGateResult<V> {
  if (input.mode === 'off') return { verdict: input.verdict, outcome: input.outcome }
  const check: ReceiptGateCheck = { receipt: input.receipt, verification: input.verification, mode: input.mode }
  if (input.mode === 'strict' && input.verdict === 'confirmed' && (!input.verification.confirmed || !input.outcome.confirmed)) {
    const reason = input.verification.confirmed
      ? 'ProofReceipt rejected inconsistent verdict with outcome.confirmed=false.'
      : `ProofReceipt rejected the confirmation: ${input.verification.reason}`
    return {
      verdict: 'inconclusive',
      outcome: { ...input.outcome, confirmed: false, reason: reason.slice(0, 1200) },
      check,
    }
  }
  return { verdict: input.verdict, outcome: input.outcome, check }
}

/**
 * Explicit, bounded allowlist of host-persisted deterministic floor spec kinds that do not yet
 * construct a dedicated ProofReceipt. Untrusted/inline specs and all other kinds (including
 * `http_chain`, `sql_*`, `browser_chain`, `race_burst`, `rce_proof`, `agent_script`) ALWAYS fail
 * closed in strict mode when no ProofReceipt can be built.
 */
export const RECEIPT_EXEMPT_HOST_SPEC_KINDS: ReadonlySet<DeclarativeReplaySpec['kind']> = new Set([
  'cache_differential',
  'auth_protocol_proof',
])

export function isReceiptExemptHostSpec(
  spec: Pick<DeclarativeReplaySpec, 'kind'>,
  envelopeTrust?: 'host_persisted' | 'untrusted',
): boolean {
  return envelopeTrust === 'host_persisted' && RECEIPT_EXEMPT_HOST_SPEC_KINDS.has(spec.kind)
}

export interface ReceiptCheckInput {
  mode: ProofReceiptMode
  verdict: string
  outcome: ReplayAssertionOutcome
  spec: DeclarativeReplaySpec
  evidencePayload: Record<string, unknown>
  envelopeTrust?: 'host_persisted' | 'untrusted'
}

/**
 * Receipt gate over a completed replay. `buildReceipt` is the live verifier's host-custody receipt
 * builder (`buildReplayReceipt`), called synchronously with the same input; it is only invoked for
 * a confirmed verdict that survived the job/handle stub guard.
 */
export function receiptCheckForResult<I extends ReceiptCheckInput>(
  input: I,
  buildReceipt: (input: I) => BuiltReplayReceipt | null,
): ReceiptGateResult<I['verdict']> {
  if (input.mode === 'off' || input.verdict !== 'confirmed') return { verdict: input.verdict, outcome: input.outcome }
  // Floor-path intermediate job/handle stub guard: even before receipt construction (or on exempt
  // host-persisted kinds), a pure job/handle/ack stub chain with no substantive post-probe readback
  // never confirms in strict mode.
  if (input.mode === 'strict' && (input.spec.kind === 'http_chain' || input.spec.kind === 'auth_protocol_proof')) {
    const stepsOut = (input.evidencePayload.steps ?? {}) as Record<string, unknown>
    const floorSteps = impactStepsFromStepsOut(input.spec, stepsOut)
    const specClass = receiptVulnClassFor(input.spec)
    const isStubGuardedClass = specClass === null ||
      (specClass !== 'ssrf' && specClass !== 'xxe' && specClass !== 'injection' &&
        specClass !== 'open_redirect' && specClass !== 'webhook_forgery' &&
        !specClass.startsWith('xss') && !specClass.startsWith('dom_'))
    if (isStubGuardedClass && isPureJobOrHandleStubChain(floorSteps)) {
      return { verdict: 'inconclusive', outcome: { ...input.outcome, confirmed: false, reason: 'terminal_impact_unproven: floor probe returned only an intermediate job/handle/ack stub without substantive post-probe terminal impact.' } }
    }
  }
  const built = buildReceipt(input)
  // Fail closed in strict mode whenever a confirmed replay cannot construct a host-verified ProofReceipt,
  // preserving only the explicit host-persisted allowlist (`RECEIPT_EXEMPT_HOST_SPEC_KINDS`).
  if (!built) {
    if (input.mode === 'strict' && !isReceiptExemptHostSpec(input.spec, input.envelopeTrust)) {
      return { verdict: 'inconclusive', outcome: { ...input.outcome, confirmed: false, reason: 'ProofReceipt could not be built from host-recorded replay exchanges (fail-closed strict mode).' } }
    }
    return { verdict: input.verdict, outcome: input.outcome }
  }
  const strictHostDerivation = input.envelopeTrust !== 'host_persisted'
  if (!built.transcript) {
    return input.mode === 'strict'
      ? { verdict: 'inconclusive', outcome: { ...input.outcome, confirmed: false, reason: 'ProofReceipt missing host transcript (fail-closed strict mode).' } }
      : { verdict: input.verdict, outcome: input.outcome }
  }
  const oracleRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript(built.transcript),
    { kind: 'single_hop', receipt: built.receipt },
    // H-6 / R2-H-9: Enforce strictHostDerivation on untrusted/inline specs and NEVER pass
    // spec-derived trustedOracleEvents under strict host derivation.
    { strictHostDerivation, ...(!strictHostDerivation && built.trustedOracleEvents.length ? { trustedOracleEvents: built.trustedOracleEvents } : {}) },
  )
  const verification: ReceiptVerification = oracleRes.singleHop ?? {
    confirmed: oracleRes.confirmed,
    vulnClass: built.receipt.vulnClass,
    rule: 'none',
    reason: oracleRes.reason,
    observed: built.receipt.claimedDelta,
    expected: 'host-custody verified floor receipt',
  }
  return applyReceiptGate({ mode: input.mode, verdict: input.verdict, outcome: input.outcome, receipt: built.receipt, verification })
}

// ---------------------------------------------------------------------------
// Typed-runner verdict builders (static AST / RCE / cache differential / auth protocol)
// ---------------------------------------------------------------------------

export interface TypedRunnerDecision {
  verdict: 'confirmed' | 'dismissed' | 'inconclusive'
  outcome: ReplayAssertionOutcome
}

/**
 * Tier-1 typed-runner verdict: confirms only when the deterministic proof (Tier-1 primitive plus the
 * runner's control-vs-variant checks) passed AND the benign control behaved; otherwise `dismissed`
 * (healthy control) or `inconclusive` (unhealthy control).
 */
export function typedRunnerDecision(input: {
  proofPassed: boolean
  controlPassed: boolean
  expected: string
  confirmedObserved: string
  rejectedObserved: string
  rejectedReason: string
  primitive?: { satisfied: boolean; reason?: string } | null
  oobVerification?: ReceiptVerification | null
  boundaryGate?: { required?: boolean; satisfied?: boolean; reason?: string } | null
  forcedInconclusiveReason?: string | null
}): TypedRunnerDecision {
  if (input.forcedInconclusiveReason) {
    return { verdict: 'inconclusive', outcome: { confirmed: false, controlPassed: false, observed: input.rejectedObserved, expected: input.expected, reason: input.forcedInconclusiveReason } }
  }
  const effectiveProof = input.proofPassed
    && (input.primitive ? input.primitive.satisfied === true : true)
    && (input.oobVerification ? input.oobVerification.confirmed === true : true)
    && !(input.boundaryGate?.required === true && input.boundaryGate.satisfied !== true)
  if (effectiveProof && input.controlPassed) {
    return { verdict: 'confirmed', outcome: { confirmed: true, controlPassed: true, observed: input.confirmedObserved, expected: input.expected } }
  }
  const reason = input.rejectedReason || input.oobVerification?.reason || input.boundaryGate?.reason || input.primitive?.reason || 'Typed runner proof did not pass.'
  return {
    verdict: input.controlPassed ? 'dismissed' : 'inconclusive',
    outcome: { confirmed: false, controlPassed: input.controlPassed, observed: input.rejectedObserved, expected: input.expected, reason },
  }
}

export interface StaticAstDecision {
  verdict: 'static_verified' | 'dismissed'
  verificationTier?: 'static_verified'
  outcome: ReplayAssertionOutcome
}

/** `static_ast_proof` verdict: strict tier separation (only `static_verified` or `dismissed`, never runtime-confirmed). */
export function staticAstProofDecision(input: {
  verified: boolean
  matchCount: number
  repo: string
  file: string
  startLine: number
  endLine: number
  ruleOrPattern: string
  failureReason?: string | null
}): StaticAstDecision {
  const expected = `Pattern ${input.ruleOrPattern} verified in cited source range.`
  const validRange = Number.isInteger(input.matchCount) && input.matchCount > 0 &&
    Number.isInteger(input.startLine) && input.startLine >= 1 &&
    Number.isInteger(input.endLine) && input.endLine >= input.startLine &&
    input.repo.trim().length > 0 && input.file.trim().length > 0 && input.ruleOrPattern.trim().length > 0
  if (input.verified && validRange) {
    return {
      verdict: 'static_verified',
      verificationTier: 'static_verified',
      outcome: { confirmed: true, controlPassed: true, observed: `Static AST matched ${input.matchCount} line(s) in ${input.repo}/${input.file}:${input.startLine}-${input.endLine}.`, expected },
    }
  }
  const detail = !input.verified ? (input.failureReason ?? 'pattern not found in the cited range.') : 'invalid AST match count or source location bounds.'
  const reason = `Static AST re-verification failed: ${detail}`
  return { verdict: 'dismissed', outcome: { confirmed: false, controlPassed: true, observed: reason.slice(0, 1200), expected, reason: reason.slice(0, 1200) } }
}

/** Fail-closed floor-recipe verdict projection: confirms only when settlement, receipt, failure, and Tier-1 primitive all agree. */
export function floorRecipeVerdictDecision(input: {
  confirmed: boolean
  verification: ReceiptVerification
  failure?: { code: string; message: string } | undefined
  primitive?: { satisfied: boolean; reason?: string } | undefined
}): TypedRunnerDecision & { verificationTier?: 'runtime_confirmed'; confirmed: boolean } {
  const confirmed = input.confirmed === true && input.verification?.confirmed === true && input.failure === undefined && (input.primitive === undefined || input.primitive.satisfied === true)
  const isRecipeError = !confirmed && input.failure?.code === 'recipe_error'
  const reason = isRecipeError ? (input.failure?.message ?? input.verification.reason)
    : !confirmed && input.failure?.code === 'precondition_unsatisfied' ? input.failure.message
      : !confirmed && input.primitive && !input.primitive.satisfied ? (input.primitive.reason ?? input.verification.reason) : input.verification.reason
  return {
    confirmed,
    verdict: confirmed ? 'confirmed' : isRecipeError ? 'inconclusive' : 'dismissed',
    ...(confirmed ? { verificationTier: 'runtime_confirmed' as const } : {}),
    outcome: { confirmed, controlPassed: confirmed, observed: input.verification.observed.slice(0, 1200), expected: input.verification.expected.slice(0, 1200), reason: reason.slice(0, 1200) },
  }
}
