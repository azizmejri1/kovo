/**
 * Confirmation-kernel verdict helpers for floor recipes and recorded `http_chain` replays (W4-A1,
 * D1=A / D6=B).
 *
 * Pure, synchronous halves extracted from the live floor runners:
 *  - floor-recipe settlement (`settleFloorRecipeVerdict`): the receipt gate (`verifyReceipt`) plus
 *    the recipe's own `ctx.require` preconditions decide confirmation; a rejected receipt is mapped
 *    back to the evidence role a repair must add (`inferMissingRoles`);
 *  - the `http_chain` proof-strength gate (`assessHttpChainProofStrength`), which can only turn a
 *    would-be confirmation into `inconclusive`, never the reverse.
 * The live recipe runner (`src/server/verify/floor/floor-recipes.ts`) owns the exchanges, restores
 * and transcript recording and only relays these verdicts.
 *
 * Invariants: no I/O, no clocks/randomness, no module-level mutable state, no async. Value imports
 * come only from confirmation-kernel modules; everything else is `import type`.
 */
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk, outcomeIsRedirect } from '../support/typed-outcome.ts'
import { actorFromPersona, assessStatusOnlyDivergence } from '../../oracle-invariants.ts'
import { verifyReceipt } from '../../proof-receipt.ts'
import type { ProofReceipt, ReceiptTranscript, ReceiptVerification } from '../../proof-receipt.ts'

// ---------------------------------------------------------------------------
// Floor-recipe settlement
// ---------------------------------------------------------------------------

export type FloorRequireSide = 'control' | 'probe' | 'harness'

export interface FloorRecipeRequireFailure {
  role: string
  side: FloorRequireSide
  message: string
}

export type FloorRecipeFailureCode =
  | 'receipt_rejected'
  | 'precondition_unsatisfied'
  | 'step_budget_exceeded'
  | 'recipe_error'

export interface FloorRecipeFailure {
  code: FloorRecipeFailureCode
  message: string
  /** Evidence roles the proof lacked, named so a repair can add exactly those. */
  missingRoles: string[]
  /** Side-tagged failed `ctx.require` preconditions (R2-H-15 / H-19 retest health). */
  requireFailures?: FloorRecipeRequireFailure[]
}

/** One failed `ctx.require` precondition recorded by the live recipe context. */
export interface FloorRecipeMissingEvidence {
  roles: readonly string[]
  side: FloorRequireSide
  message: string
}

export interface FloorRecipeSettlement {
  verification: ReceiptVerification
  failure: FloorRecipeFailure | undefined
  confirmed: boolean
}

function uniqueRoles(values: readonly string[]): string[] {
  return [...new Set(values.filter(value => value.length > 0))]
}

/**
 * Settle one recipe run. The receipt is re-derived by `verifyReceipt` from the host transcript; a
 * recipe abort, any unsatisfied precondition, or a rejected receipt is a named failure, and nothing
 * is confirmed unless the receipt gate and the recipe preconditions agree.
 */
export function settleFloorRecipeVerdict(input: {
  recipeId: string
  receipt: ProofReceipt
  transcript: ReceiptTranscript
  runId: string
  missing: readonly FloorRecipeMissingEvidence[]
  abort?: { code: FloorRecipeFailureCode; message: string; missingRoles: readonly string[] }
}): FloorRecipeSettlement {
  const abortFailure: FloorRecipeFailure | undefined = input.abort
    ? { code: input.abort.code, message: input.abort.message, missingRoles: uniqueRoles(input.abort.missingRoles) }
    : undefined
  const verification = verifyReceipt(input.receipt, input.transcript, { runId: input.runId })
  const missing = uniqueRoles([
    ...input.missing.flatMap(item => item.roles),
    ...(verification.confirmed ? [] : inferMissingRoles(input.recipeId, input.receipt, input.transcript, verification)),
  ])
  const requireFailures: FloorRecipeRequireFailure[] = input.missing.map(item => ({
    role: item.roles[0] ?? 'unknown',
    side: item.side,
    message: item.message,
  }))
  const failure: FloorRecipeFailure | undefined = abortFailure
    ?? (input.missing.length > 0
      ? {
          code: 'precondition_unsatisfied',
          message: input.missing.map(item => item.message).join('; '),
          missingRoles: missing,
          requireFailures,
        }
      : verification.confirmed
        ? undefined
        : {
            code: 'receipt_rejected',
            message: verification.reason,
            missingRoles: missing,
          })
  return { verification, failure, confirmed: failure === undefined }
}

/**
 * Name the evidence role a rejected receipt lacked. The receipt gate already says *why*; this maps
 * that reason back to the step role a repair must add, so the migration has one vocabulary.
 */
const MISSING_ROLE_RULES: Readonly<Record<string, ReadonlyArray<readonly [RegExp, readonly string[]]>>> = {
  boolean: [
    [/benign 2xx baseline|benign_baseline|complete benign/, ['benign_baseline']],
    [/paired control\/probe rounds|equal number/, ['paired_rounds']],
    [/name the injected parameter/, ['injected_parameter']],
    [/request shape/, ['request_shape']],
    [/server error|5xx/, ['non_error_arm']],
    [/only difference was the injected predicate|rotating nonce|no structural response change/, ['structural_delta']],
    [/unstable|moving baseline/, ['stable_differential']],
  ],
  oob: [
    [/not delivered|durable OOB event/, ['delivered_callback']],
    [/carried the delivered canary/, ['injection_exchange']],
    [/before the canary was injected/, ['callback_causality']],
    [/different target origin/, ['callback_target']],
  ],
  conserved_balance: [
    [/baseline numeric readback/, ['baseline_read']],
    [/post-burst numeric readback/, ['post_read']],
    [/concurrent mutation|no 2xx acknowledged|Only \d+ concurrent/, ['burst_mutation']],
    [/post-serial numeric readback/, ['serial_post_read']],
    [/serial control/i, ['serial_control']],
    [/shared numeric conserved field/, ['conserved_field']],
  ],
  impact: [
    [/pre-mutation readback/, ['baseline_read']],
    [/separate post-mutation GET/, ['post_mutation_read']],
    [/identical to the baseline|state echo|not impact|idempotent|removed|no persisted impact/, ['persisted_delta']],
    [/not a protected field/, ['protected_field']],
    [/request body/, ['mutation_request_body']],
    [/owner-scoped|disclosure/, ['disclosed_field']],
    [/not served|no probe step/, ['probe_request']],
    [/role|tenant|differential/, ['role_or_tenant_differential']],
  ],
}

function matchMissingRole(rules: ReadonlyArray<readonly [RegExp, readonly string[]]>, reason: string): string[] | null {
  const hit = rules.find(([re]) => re.test(reason))
  return hit ? [...hit[1]] : null
}

function inferMissingRoles(
  recipeId: string,
  receipt: ProofReceipt,
  transcript: ReceiptTranscript,
  verification: ReceiptVerification,
): string[] {
  const reason = verification.reason
  const cited = (transcript.entries ?? []).filter(entry => receipt.exchangeIds.includes(entry.exchangeId))

  if (verification.rule === 'boolean' || verification.rule === 'status_differential') {
    return matchMissingRole(MISSING_ROLE_RULES.boolean!, reason)
      ?? [verification.rule === 'status_differential' ? 'contradiction' : 'boolean_arm']
  }
  if (verification.rule === 'timing') {
    if (/control and a probe/.test(reason)) return ['timing_control', 'timing_probe']
    if (/wall-clock duration/.test(reason)) {
      const roles: string[] = []
      if (cited.some(entry => entry.step.arm === 'control' && (entry.durationMs ?? 0) <= 0)) roles.push('control_duration')
      if (cited.some(entry => entry.step.arm === 'probe' && (entry.durationMs ?? 0) <= 0)) roles.push('probe_duration')
      return roles.length > 0 ? roles : ['timing_duration']
    }
    return [/not distinguishable|stable separation/.test(reason) ? 'probe_delay' : 'timing_arm']
  }
  if (verification.rule === 'oob') {
    return matchMissingRole(MISSING_ROLE_RULES.oob!, reason) ?? ['oob_callback']
  }
  if (verification.rule === 'conserved_balance') {
    return matchMissingRole(MISSING_ROLE_RULES.conserved_balance!, reason) ?? ['conservation_violation']
  }
  return matchMissingRole(MISSING_ROLE_RULES.impact!, reason)
    ?? [recipeId === 'disclosure' ? 'disclosed_field' : 'impact_evidence']
}

// ---------------------------------------------------------------------------
// v5.1 Slice 4 — proof-strength + endpoint-binding guards for LLM-authored
// http_chain specs. These guards are strictly additive: they can only turn a
// would-be confirmation into `inconclusive`, never the other way around.
// ---------------------------------------------------------------------------

type HttpChainSpec = Extract<DeclarativeReplaySpec, { kind: 'http_chain' }>

const READ_ONLY_REPLAY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const MUTATING_REPLAY_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** Vertical/horizontal authorization claims, identified by CWE or category only (never free text). */
const AUTHZ_CWE_RE = /^CWE-(?:269|284|285|566|639|862|863|1220)$/i
const AUTHZ_CATEGORY_RE = /(?:^|[-_\s])(?:broken[-_\s]?access[-_\s]?control|access[-_\s]?control|idor|bola|bfla|authori[sz]ation|privilege[-_\s]?escalation|tenant[-_\s]?isolation)(?:$|[-_\s])/i

function isAuthorizationClaim(spec: HttpChainSpec): boolean {
  return AUTHZ_CWE_RE.test(spec.cwe) || AUTHZ_CATEGORY_RE.test(spec.category)
}

export type HttpChainAssertionEvidence = 'status_only' | 'unbound_content' | 'content_bound'

/**
 * Classify what the jq assertion actually proves. `status_only` inspects nothing but status codes;
 * `unbound_content` reads a body/header without binding it to an identifier, extracted variable or
 * field comparison (a dynamic page differs on every request); `content_bound` compares structured
 * fields, extracted identifiers, canary/canary-fingerprint evidence or secret fingerprints.
 */
/** Strip jq double-quoted strings and `#` line comments so prose/literals cannot spoof structural tokens. */
function stripJqCommentsAndStrings(program: string): string {
  return program.replace(/"(?:[^"\\]|\\.)*"|#[^\n]*/g, ' ')
}

const TOP_LEVEL_PROOF_RE = /(?:^|[^A-Za-z0-9_$\]])\.(?:proofMatches|extractedVars|secretMatches|canary|cacheProof|uploadProof|cryptographicProofPassed)\b/
const TOP_LEVEL_CANARY_OR_PROOF_RE = /(?:^|[^A-Za-z0-9_$\]])\.(?:canary|proof)\b(?!\s*(?:==\s*(?:null|false)\b|\|\s*not\b))/

export function classifyHttpChainAssertion(program: string): HttpChainAssertionEvidence {
  const fields = new Set<string>()
  for (const match of program.matchAll(/\.steps\.[A-Za-z0-9_-]+\.([A-Za-z0-9_]+)/g)) {
    fields.add(match[1].toLowerCase())
  }
  const contentFields = [...fields].filter(field =>
    field !== 'status' && field !== 'statuses' && field !== 'id' && field !== 'role' && field !== 'batchcount')
  const stripped = stripJqCommentsAndStrings(program)
  const topLevelProof = TOP_LEVEL_PROOF_RE.test(stripped)
  if (contentFields.length === 0) return topLevelProof ? 'content_bound' : 'status_only'
  if (fields.has('json') || fields.has('secretmatches')) return 'content_bound'
  const identifierBound = topLevelProof ||
    /\$[A-Za-z_][A-Za-z0-9_]*/.test(stripped) ||
    /\.(?:body|bodyPreview)\s*\|\s*(?:index|contains|startswith|endswith|test|match|capture|split|ltrimstr|rtrimstr)\s*\(/.test(program) ||
    /\b(?:index|contains|startswith|endswith)\s*\(\s*(?:"[^"]*"|\$[A-Za-z_])/.test(program)
  if (identifierBound) return 'content_bound'
  // A body/header byte-length differential is structural (a masked value cannot be longer than the
  // value it masks); any other unbound body/header read is only a "different body" observation.
  if (fields.has('bodybytes')) return 'content_bound'
  return 'unbound_content'
}

interface JsonFieldRef {
  stepId: string
  path: string[]
}

/** Extract `.steps.<id>.json.<field>` / `.json["field"]` references (bounded, no array indexes). */
function referencedJsonPaths(program: string): JsonFieldRef[] {
  const out: JsonFieldRef[] = []
  const seen = new Set<string>()
  const refPattern = /\.steps\.([A-Za-z0-9_-]+)\.json((?:\.[A-Za-z_][A-Za-z0-9_]*|\[(?:"[^"]{1,64}"|\d{1,3})\])+)/g
  for (const match of program.matchAll(refPattern)) {
    const segments = [...match[2].matchAll(/\[(?:"([^"]{1,64})"|\d{1,3})\]|\.([A-Za-z_][A-Za-z0-9_]*)/g)]
    if (segments.some(seg => seg[1] === undefined && seg[2] === undefined)) continue
    if (/\[\d{1,3}\]/.test(match[2])) continue
    const path = segments.map(seg => seg[1] ?? seg[2]).filter((seg): seg is string => Boolean(seg))
    if (path.length === 0) continue
    const key = `${match[1]}|${path.join('.')}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ stepId: match[1], path })
    if (out.length >= 24) break
  }
  return out
}

function readJsonField(json: unknown, path: readonly string[]): string | null {
  let cur: unknown = json
  for (const segment of path) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return null
    cur = (cur as Record<string, unknown>)[segment]
  }
  if (cur === undefined || cur === null) return null
  return typeof cur === 'string' ? cur : JSON.stringify(cur)
}

/** Non-secret quoted literals used by the assertion, for identifier-bound marker disclosure checks. */
function jqStringLiterals(program: string): string[] {
  const out = new Set<string>()
  for (const match of program.matchAll(/"((?:[^"\\]|\\.){8,120})"/g)) {
    const value = match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\')
    if (!value || /[\r\n\0]/.test(value)) continue
    if (/^(?:application\/json|content-type|content-security-policy)$/i.test(value)) continue
    out.add(value)
    if (out.size >= 8) break
  }
  return [...out]
}

interface HttpChainStepSnapshot {
  index: number
  id: string
  role: string
  method: string
  route: string
  pathAndQuery: string
  actor: string
  status: number | null
  body: string
  bodyBytes: number
  mediaType: string
  json: unknown
  requestJson?: unknown
  requestBody?: string
  requestHeaders?: Record<string, string> | null
  secretMatches: number
}

export function isSuccessStatus(status: number | null): boolean {
  return outcomeIsOk(foldStatus(status))
}

export type HttpChainDifferential =
  | 'denied_then_allowed'
  | 'cross_actor_access'
  | 'field_bound'
  | 'state_delta'
  | 'identifier_proof'
  | null

export interface HttpChainProofStrength {
  claim: 'authorization' | 'other'
  assertionEvidence: HttpChainAssertionEvidence
  differential: HttpChainDifferential
  satisfied: boolean
  reason: string
}

function detectHttpChainDifferential(
  spec: HttpChainSpec,
  snapshots: readonly HttpChainStepSnapshot[],
): HttpChainDifferential {
  const controls = snapshots.filter(step => step.role === 'control')
  const probes = snapshots.filter(step => step.role === 'probe')
  const dataBearing = (step: HttpChainStepSnapshot) => isSuccessStatus(step.status) && step.bodyBytes >= 8
  const sameRoute = (a: HttpChainStepSnapshot, b: HttpChainStepSnapshot) =>
    a.method === b.method && a.route === b.route && a.route !== ''
  const denied = (step: HttpChainStepSnapshot) => isHttpAuthDenied(step.status)
  // A control that is bounced (any TypedOutcome redirect: login/SSO sink, canonical, other) did not receive the resource either.
  const bounced = (step: HttpChainStepSnapshot) => outcomeIsRedirect(foldStatus(step.status))

  // 1. The same endpoint is denied to the control caller and served to the probe caller.
  if (probes.some(probe => dataBearing(probe) && controls.some(control => sameRoute(control, probe) && (denied(control) || bounced(control))))) {
    return 'denied_then_allowed'
  }

  // 2. A different actor reaches the exact endpoint the control actor reached.
  if (probes.some(probe => dataBearing(probe) && controls.some(control =>
    sameRoute(control, probe) && control.actor !== probe.actor && (isSuccessStatus(control.status) || denied(control))))) {
    return 'cross_actor_access'
  }

  // 3. A declared response field carries a different value for the probe than for the control.
  const assertionsJq = spec.assertionsJq ?? ''
  for (const ref of referencedJsonPaths(assertionsJq)) {
    const probe = probes.find(step => step.id === ref.stepId && isSuccessStatus(step.status))
    if (!probe) continue
    const probeValue = readJsonField(probe.json, ref.path)
    if (probeValue === null) continue
    if (controls.some(control => control.status !== null && readJsonField(control.json, ref.path) !== probeValue)) {
      return 'field_bound'
    }
  }

  // 4. A privileged mutation succeeds and a later read on the same route observes the mutated state (or 4xx removal).
  const mutatingProbe = probes.find(step => MUTATING_REPLAY_METHODS.has(step.method) && isSuccessStatus(step.status))
  if (mutatingProbe) {
    const reads = snapshots.filter(step => READ_ONLY_REPLAY_METHODS.has(step.method) && step.index !== mutatingProbe.index)
    const before = [...reads].reverse().find(step => step.index < mutatingProbe.index && isSuccessStatus(step.status) && step.bodyBytes > 0)
    const after = before ? reads.find(step => step.index > mutatingProbe.index && step.route === before.route && step.route !== '') : undefined
    if (before && after) {
      if (outcomeIsClientRejection(foldStatus(after.status)) || (isSuccessStatus(after.status) && after.bodyBytes > 0 && after.body !== before.body)) {
        return 'state_delta'
      }
    }
  }

  // 5. Identifier-bound proof: pre-redaction secret fingerprints or an asserted non-echoed marker
  //    observed only in a 2xx probe response (requires at least one recorded control exchange).
  if (probes.some(step => isSuccessStatus(step.status) && step.secretMatches > 0)) return 'identifier_proof'
  const recordedControls = controls.filter(step => step.status !== null)
  if (recordedControls.length > 0) {
    const controlBodies = recordedControls.map(step => step.body)
    for (const literal of jqStringLiterals(assertionsJq)) {
      if (probes.some(step => isSuccessStatus(step.status) && step.body !== '' && step.body.includes(literal) && !`${step.pathAndQuery}\n${step.requestBody ?? ''}`.includes(literal)) &&
          !controlBodies.some(body => body.includes(literal))) {
        return 'identifier_proof'
      }
    }
  }

  return null
}

/**
 * Proof-strength gate for authorization `http_chain` specs. A status-only claim (or a bare
 * "the body differs" claim) is never a control-vs-probe differential, and a content assertion must
 * be backed by an observable differential in the recorded exchanges (denied-then-allowed,
 * cross-actor access, field-bound value change, state delta, or identifier-bound proof).
 */
export function assessHttpChainProofStrength(
  spec: HttpChainSpec,
  snapshots: readonly HttpChainStepSnapshot[],
): HttpChainProofStrength {
  const assertionEvidence = classifyHttpChainAssertion(spec.assertionsJq ?? '')
  // Universal status-only ban: a bare 2xx -> 4xx/5xx divergence can never confirm ANY class. The
  // injection/authz/redirect oracles still run afterwards; this is a floor, not a substitute.
  if (assertionEvidence === 'status_only') {
    const statusOnly = assessStatusOnlyDivergence(
      snapshots.map(snapshot => ({
        id: snapshot.id,
        arm: snapshot.role === 'probe'
          ? 'probe' as const
          : snapshot.role === 'control'
            ? 'control' as const
            : snapshot.role === 'cleanup'
              ? 'cleanup' as const
              : 'setup' as const,
        method: snapshot.method,
        route: snapshot.route,
        pathAndQuery: snapshot.pathAndQuery,
        status: snapshot.status,
        actor: actorFromPersona(snapshot.actor, []),
        json: snapshot.json,
        body: snapshot.body,
        ...(snapshot.requestJson !== undefined ? { requestJson: snapshot.requestJson } : {}),
        ...(snapshot.requestBody !== undefined ? { requestBody: snapshot.requestBody } : {}),
        ...(snapshot.requestHeaders ? { requestHeaders: snapshot.requestHeaders } : {}),
      })),
    )
    if (statusOnly.statusOnly) {
      return {
        claim: isAuthorizationClaim(spec) ? 'authorization' : 'other',
        assertionEvidence,
        differential: null,
        satisfied: false,
        reason: statusOnly.reason,
      }
    }
  }
  if (!isAuthorizationClaim(spec)) {
    return { claim: 'other', assertionEvidence, differential: null, satisfied: true, reason: 'Not an authorization claim.' }
  }
  if (assertionEvidence === 'status_only') {
    return {
      claim: 'authorization',
      assertionEvidence,
      differential: null,
      satisfied: false,
      reason: 'Authorization claim is status-only: a 2xx status (or status equality) is not an access-control differential. Assert a cross-actor resource read, a field/identifier bound to the victim object, or a state delta.',
    }
  }
  // Top-level verifier-minted canary/cryptographic proof (never nested `.json.proof`, comments, strings, or empty runs).
  if (snapshots.some(step => step.role === 'probe' && step.status !== null) &&
      TOP_LEVEL_CANARY_OR_PROOF_RE.test(stripJqCommentsAndStrings(spec.assertionsJq ?? ''))) {
    return {
      claim: 'authorization',
      assertionEvidence,
      differential: 'identifier_proof',
      satisfied: true,
      reason: 'Authorization claim is bound to verifier-minted canary/cryptographic proof.',
    }
  }
  const differential = detectHttpChainDifferential(spec, snapshots)
  if (assertionEvidence === 'unbound_content' && differential !== 'state_delta' && differential !== 'field_bound') {
    return {
      claim: 'authorization',
      assertionEvidence,
      differential,
      satisfied: false,
      reason: 'Authorization claim rests on a different-body observation without identifier binding; assert a field-bound value, extracted victim identifier, secret fingerprint, or state delta.',
    }
  }
  if (differential === null) {
    return {
      claim: 'authorization',
      assertionEvidence,
      differential,
      satisfied: false,
      reason: 'Authorization claim has no genuine control-vs-probe differential in the recorded exchanges (no denied-then-allowed route, cross-actor access, field-bound change, or state delta).',
    }
  }
  return {
    claim: 'authorization',
    assertionEvidence,
    differential,
    satisfied: true,
    reason: `Authorization differential proven: ${differential}.`,
  }
}
