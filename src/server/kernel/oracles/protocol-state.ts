/**
 * Pure R3-05 kernel oracle family `protocol-state` (sync, zero-I/O, fail-closed):
 *  - `evaluateJwtOauthBypass`: valid baseline + denied invalid control + accepted forged probe.
 *  - `evaluateCsrfBypass`: cross-origin token-less cookie write + controls,
 *    bound to a host-minted canary in the victim readback.
 *  - `evaluateSerialTwinRace`: parallel batch vs. sequential fresh-state twin.
 *  - `evaluateAuthorityTwinMassAssign`: before / benign / twin / restricted write / after readback,
 *    then (mass_assignment) the host-attested restricted-field premise gate.
 *  - `evaluateStepUpFactorBypass`: factor-active readback / wrong-factor + unauth denials / factor-less
 *    accepted probe / persisted removal or deletion readback, no intervening mutation.
 * No clock, randomness or regexes; statuses fold via `TypedOutcome`.
 */
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import * as H from './protocol-state-helpers.ts'
import { assessMassPremise, MASS_PREMISE_REJECTS, type MassPremiseFields } from './protocol-state-mass-premise.ts'

export type * from './protocol-state-helpers.ts'

/** Host-minted canaries / pollution markers need enough entropy to be unforgeable. */
const MIN_CANARY_CHARS = 12
/** A race needs at least two concurrent requests. */
const MIN_RACE_ARMS = 2

// ===== 1. JWT / OAuth credential-verification bypass (3-arm) =====

export type JwtTamperKind = 'alg_none' | 'unverified_signature' | 'cross_issuer' | 'tampered_claim'
const isTamperKind = (k: unknown): boolean =>
  k === 'alg_none' || k === 'unverified_signature' || k === 'cross_issuer' || k === 'tampered_claim'

export interface JwtOauthBypassInput {
  readonly tamperKind: JwtTamperKind
  /** Genuine credential (must succeed with substantive data). */
  readonly validBaseline: H.Arm
  /** Garbage/expired credential (must be auth-denied). */
  readonly invalidControl: H.Arm
  /** Forged credential (must be accepted with baseline parity). */
  readonly tamperedProbe: H.Arm
}

const JWT_REJECTS = {
  unknown_tamper_kind: ['declared_tamper_kind', 'Unknown or missing tamper kind.'],
  target_mismatch: ['same_target_all_arms', 'Arms hit different targets.'],
  credential_custody: ['distinct_presented_credentials', 'Arms must present distinct credentials.'],
  baseline_anonymous: ['authenticated_baseline', 'Baseline has no bound principal.'],
  open_endpoint: ['invalid_control_auth_denied', 'Invalid credential accepted: route is open.'],
  invalid_control_not_auth_denied: ['invalid_control_auth_denied', 'Control not auth-denied.'],
  baseline_not_substantive: ['substantive_baseline', 'Baseline response not substantive.'],
  tampered_rejected: ['tampered_probe_accepted', 'Forged credential was rejected.'],
  tampered_not_substantive: ['substantive_probe', 'Probe response not substantive.'],
  tampered_shape_mismatch: ['probe_baseline_parity', 'Probe lacks the baseline response shape.'],
} as const

export function evaluateJwtOauthBypass(input: JwtOauthBypassInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('jwt_oauth_bypass', JWT_REJECTS)
  if (!input || !isTamperKind(input.tamperKind)) return fail('unknown_tamper_kind')
  const arms = H.assessArmCustody({
    validBaseline: input.validBaseline,
    invalidControl: input.invalidControl,
    tamperedProbe: input.tamperedProbe,
  })
  if (H.isReject(arms)) return fail(arms)
  const [base, ctrl, probe] = [input.validBaseline!, input.invalidControl!, input.tamperedProbe!]
  const t = arms.tamperedProbe
  if (!H.sameTarget(arms.validBaseline, t) || !H.sameTarget(arms.invalidControl, t)) {
    return fail('target_mismatch')
  }
  const fps = [H.fingerprint(base), H.fingerprint(ctrl), H.fingerprint(probe)]
  if (fps.some(f => !f) || new Set(fps).size !== fps.length) return fail('credential_custody')
  if (!H.principal(base)) return fail('baseline_anonymous')
  const ev = { baseline: base.exchangeId, control: ctrl.exchangeId, probe: probe.exchangeId }
  if (H.isAccepted(ctrl)) return fail('open_endpoint', ev)
  if (!H.isAuthDenied(ctrl.status)) return fail('invalid_control_not_auth_denied', ev)
  if (!H.isAccepted(base) || !H.isSubstantiveObject(base.responseJson)) {
    return fail('baseline_not_substantive', ev)
  }
  if (H.isAuthDenied(probe.status) || !H.isAccepted(probe)) return fail('tampered_rejected', ev)
  if (!H.isSubstantiveObject(probe.responseJson)) return fail('tampered_not_substantive', ev)
  const baseKeys = H.leafKeyPaths(base.responseJson)
  const probeKeys = H.leafKeyPaths(probe.responseJson)
  const missingKeyPaths = [...baseKeys].filter(k => !probeKeys.has(k))
  if (baseKeys.size === 0 || missingKeyPaths.length > 0) {
    return fail('tampered_shape_mismatch', { ...ev, missingKeyPaths })
  }
  return H.confirmVerdict(
    'jwt_oauth_bypass',
    `Forged credential (${input.tamperKind}) accepted with baseline parity; invalid credential denied.`,
    { ...ev, tamperKind: input.tamperKind, parityKeyPaths: baseKeys.size },
  )
}

// ===== 2. CSRF bypass with victim-state readback custody =====

export interface CsrfBypassInput {
  /** Host-minted canary written by the cross-origin probe and expected in the after-readback. */
  readonly canary: string
  readonly validCsrfControl: H.Arm
  readonly unauthControl: H.Arm
  readonly crossOriginProbe: H.Arm
  readonly beforeReadback: H.Arm
  readonly afterReadback: H.Arm
}

const CSRF_REJECTS = {
  weak_canary: ['host_minted_canary', 'Missing or low-entropy canary.'],
  probe_not_mutating: ['mutating_probe', 'CSRF probe must use a state-changing method.'],
  target_mismatch: ['same_target_controls', 'Controls hit a different target.'],
  readback_mismatch: ['same_resource_get_readbacks', 'Readbacks are not a same-origin GET twin.'],
  session_custody: ['victim_session_on_probe_and_readbacks', 'Victim session binding broken.'],
  unauth_control_has_session: [
    'anonymous_unauth_control',
    'Unauth control presented a credential.',
  ],
  probe_token_not_bypassed: ['missing_or_mismatched_token', 'Probe carried a valid token.'],
  control_token_not_valid: ['valid_token_control', 'Valid control lacks a valid token.'],
  probe_not_cross_origin: ['cross_origin_request_origin', 'Probe is not cross-origin.'],
  control_not_same_origin: ['same_origin_valid_control', 'Valid control is not same-origin.'],
  ordering: ['before_probe_after_sequence', 'Readbacks do not bracket the probe.'],
  control_inside_window: ['controls_outside_readback_window', 'A control ran between readbacks.'],
  unauth_route: ['unauth_control_denied', 'Route accepts unauthenticated writes: not CSRF.'],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  valid_control_failed: ['valid_control_accepted', 'Valid-token control failed.'],
  probe_rejected: ['cross_origin_probe_accepted', 'Cross-origin probe rejected.'],
  probe_missing_canary: ['canary_in_probe_body', 'Probe did not write the canary.'],
  control_carries_canary: ['canary_only_in_probe', 'A control wrote the canary.'],
  readback_failed: ['substantive_readbacks', 'Victim readbacks not substantive.'],
  canary_preexisting: ['canary_absent_before', 'Canary already present before the probe.'],
  state_not_persisted: ['canary_persisted_in_after_readback', 'Mutation not observed in state.'],
  credential_not_ambient: ['cookie_credential_on_probe', 'Header credential is not CSRF-reachable.'],
} as const

export function evaluateCsrfBypass(input: CsrfBypassInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('csrf_bypass', CSRF_REJECTS)
  const canary = H.cleanStr(input?.canary)
  if (canary.length < MIN_CANARY_CHARS) return fail('weak_canary')
  const arms = H.assessArmCustody({
    validCsrfControl: input.validCsrfControl,
    unauthControl: input.unauthControl,
    crossOriginProbe: input.crossOriginProbe,
    beforeReadback: input.beforeReadback,
    afterReadback: input.afterReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [valid, unauth] = [input.validCsrfControl!, input.unauthControl!]
  const [probe, before, after] = [
    input.crossOriginProbe!,
    input.beforeReadback!,
    input.afterReadback!,
  ]
  const t = arms.crossOriginProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  if (!H.sameTarget(arms.validCsrfControl, t) || !H.sameTarget(arms.unauthControl, t)) {
    return fail('target_mismatch')
  }
  const rb = arms.beforeReadback
  if (!H.isGet(rb) || !H.sameTarget(rb, arms.afterReadback) || rb.origin !== t.origin) {
    return fail('readback_mismatch')
  }
  const victim = H.principal(probe)
  const readers = [H.principal(before), H.principal(after)]
  if (!victim || !H.principal(valid) || readers.some(r => r !== victim))
    return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (probe.csrfToken !== 'missing' && probe.csrfToken !== 'mismatched') {
    return fail('probe_token_not_bypassed')
  }
  if (valid.csrfToken !== 'valid') return fail('control_token_not_valid')
  const probeOrigin = H.normalizeProtocolOrigin(probe.requestOrigin)
  if (!probeOrigin || probeOrigin === t.origin) return fail('probe_not_cross_origin')
  if (valid.requestOrigin != null && H.normalizeProtocolOrigin(valid.requestOrigin) !== t.origin) {
    return fail('control_not_same_origin')
  }
  if (before.seq >= probe.seq || probe.seq >= after.seq) return fail('ordering')
  if ([valid, unauth].some(c => c.seq > before.seq && c.seq < after.seq)) {
    return fail('control_inside_window')
  }
  const ev = { probe: probe.exchangeId, before: before.exchangeId, after: after.exchangeId }
  if (H.isAccepted(unauth)) return fail('unauth_route', ev)
  if (!H.isAuthDenied(unauth.status)) return fail('unauth_control_not_denied', ev)
  if (!H.isAccepted(valid)) return fail('valid_control_failed', ev)
  if (!H.isAccepted(probe)) return fail('probe_rejected', ev)
  const probeCanaryPaths = H.leafPathsEqual(probe.requestJson, canary)
  if (probeCanaryPaths.length === 0) return fail('probe_missing_canary', ev)
  if ([valid, unauth].some(c => H.canonicalJson(c.requestJson).includes(canary))) {
    return fail('control_carries_canary', ev)
  }
  if (!H.isAccepted(before) || !H.isAccepted(after) || !H.isSubstantiveObject(after.responseJson)) {
    return fail('readback_failed', ev)
  }
  const beforeJson = H.canonicalJson(before.responseJson)
  if (beforeJson.includes(canary)) return fail('canary_preexisting', ev)
  const afterCanaryPaths = H.leafPathsEqual(after.responseJson, canary)
  if (afterCanaryPaths.length === 0 || beforeJson === H.canonicalJson(after.responseJson)) {
    return fail('state_not_persisted', ev)
  }
  if (probe.credentialCarrier !== 'cookie') return fail('credential_not_ambient', ev)
  return H.confirmVerdict(
    'csrf_bypass',
    'Cross-origin token-less mutation persisted the canary into victim state; controls prove auth + token path.',
    { ...ev, probeCanaryPaths, afterCanaryPaths, tokenState: probe.csrfToken },
  )
}

// ===== 3. Serial-twin race (conservation / uniqueness invariant) =====

export interface SerialTwinRaceInput {
  /** Maximum number of successful operations the invariant permits per fresh state (e.g. one redemption). */
  readonly allowedLimit: number
  readonly parallelBatch: H.RaceBatch | null | undefined
  readonly serialControlTwin: H.RaceBatch | null | undefined
}

const RACE_REJECTS = {
  invalid_limit: ['declared_invariant_limit', 'Invariant limit must be a positive integer.'],
  missing_batch: ['parallel_and_serial_batches', 'A race batch is missing or malformed.'],
  missing_arm: ['well_formed_batch_exchanges', 'A batch exchange is malformed.'],
  missing_timing: ['host_measured_timing', 'A batch exchange lacks host timing.'],
  batch_too_small: ['parallel_batch_exceeds_limit', 'Batch is too small to exceed the limit.'],
  twin_size_mismatch: ['identical_serial_twin', 'Serial twin size differs.'],
  target_mismatch: ['same_mutating_target', 'Batches span targets or are non-mutating.'],
  arm_reuse: ['distinct_exchanges_and_batches', 'Exchange id, seq, or batch id reused.'],
  serial_not_fresh_state: ['fresh_state_per_twin', 'Twins share one state instance.'],
  twin_request_mismatch: ['identical_serial_twin', 'Twin requests differ.'],
  parallel_not_overlapping: ['barrier_overlap', 'Parallel requests never overlapped.'],
  serial_overlapping: ['strictly_sequential_twin', 'Serial twin requests overlapped.'],
  twins_interleaved: ['disjoint_twin_windows', 'Twin batches interleave in time.'],
  serial_never_succeeded: ['serial_twin_functional', 'Serial twin never succeeded.'],
  serial_refusal_not_semantic: ['semantic_serial_refusals', 'Serial twin was throttled/errored.'],
  serial_also_exceeds_limit: [
    'serial_twin_enforces_invariant',
    'Serial twin also exceeds the limit.',
  ],
  parallel_within_limit: ['parallel_exceeds_limit', 'Parallel batch held the limit.'],
  missing_state_readback: ['conserved_state_readbacks', 'Conserved-state readbacks missing.'],
  twin_baseline_mismatch: ['equal_fresh_state', 'Twins started from unequal state.'],
  serial_state_unchanged: ['serial_state_effect', 'Serial twin moved no state.'],
  parallel_delta_not_exceeding: ['parallel_state_delta_exceeds_serial', 'No extra state effect.'],
} as const
type RaceCode = keyof typeof RACE_REJECTS

export function evaluateSerialTwinRace(input: SerialTwinRaceInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('serial_twin_race', RACE_REJECTS)
  const limit = input?.allowedLimit
  if (!Number.isSafeInteger(limit) || limit < 1) return fail('invalid_limit')
  const pt = H.batchTarget(input.parallelBatch)
  if (typeof pt === 'string') return fail(pt)
  const st = H.batchTarget(input.serialControlTwin)
  if (typeof st === 'string') return fail(st)
  const [par, ser] = [input.parallelBatch!, input.serialControlTwin!]
  const [pxs, sxs] = [par.exchanges, ser.exchanges]
  if (pxs.length < MIN_RACE_ARMS || pxs.length <= limit) return fail('batch_too_small')
  if (sxs.length !== pxs.length) return fail('twin_size_mismatch')
  if (!H.sameTarget(pt, st) || !H.isMutating(pt)) return fail('target_mismatch')
  if (!H.armsDistinct([...pxs, ...sxs]) || H.cleanStr(par.batchId) === H.cleanStr(ser.batchId)) {
    return fail('arm_reuse')
  }
  if (H.cleanStr(par.freshStateId) === H.cleanStr(ser.freshStateId))
    return fail('serial_not_fresh_state')
  if (H.twinSignature(pxs) !== H.twinSignature(sxs)) return fail('twin_request_mismatch')
  const timing = H.timingViolation(pxs, sxs)
  if (timing) return fail(timing)
  const parallelSuccesses = pxs.filter(H.isAccepted).length
  const serialSuccesses = sxs.filter(H.isAccepted).length
  const ev = { parallel: par.batchId, serial: ser.batchId, parallelSuccesses, serialSuccesses }
  if (serialSuccesses === 0) return fail('serial_never_succeeded', ev)
  if (!sxs.every(H.isSemanticRefusal)) return fail('serial_refusal_not_semantic', ev)
  if (serialSuccesses > limit) return fail('serial_also_exceeds_limit', ev)
  if (parallelSuccesses <= limit) return fail('parallel_within_limit', ev)
  if (![par.stateBefore, par.stateAfter, ser.stateBefore, ser.stateAfter].every(H.finite)) {
    return fail('missing_state_readback', ev)
  }
  if (par.stateBefore !== ser.stateBefore) return fail('twin_baseline_mismatch', ev)
  const parallelDelta = Math.abs((par.stateAfter as number) - (par.stateBefore as number))
  const serialDelta = Math.abs((ser.stateAfter as number) - (ser.stateBefore as number))
  const stateEv = { ...ev, parallelDelta, serialDelta }
  if (serialDelta === 0) return fail('serial_state_unchanged', stateEv)
  if (parallelDelta <= serialDelta) return fail('parallel_delta_not_exceeding', stateEv)
  return H.confirmVerdict(
    'serial_twin_race',
    'Concurrent batch violated an invariant that the identical serial twin on fresh state enforced.',
    { ...stateEv, allowedLimit: limit, batchSize: pxs.length },
  )
}

// ===== Protocol-decoded readback views (shared by mass-assign and step-up custody) =====

/** Readback arm with the optional wire headers / raw body the pure host codec needs (tRPC, GraphQL, Flight). */
export interface ProtocolReadArm extends H.ProtocolExchange {
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
}
type ReadArm = ProtocolReadArm | null | undefined

/** Same-operation identity + decoded data payload (`undefined` when the read did not decode to data). */
interface ReadView {
  readonly key: string
  readonly payload: unknown
}

/**
 * Read operation view. REST keeps the GET target identity (query dropped) and reads the JSON body or Flight
 * data row. tRPC / GraphQL must decode as a non-batch `query` with codec `dataPayload`;
 * every other shape is not a readback.
 */
const decodeArm = (ex: ProtocolReadArm) => decodeProtocolRequest({
  origin: ex.origin,
  method: ex.method,
  path: ex.pathAndQuery,
  headers: ex.requestHeaders ?? {},
  body: ex.requestJson,
})
function readView(ex: ProtocolReadArm, t: H.Target): ReadView | null {
  const d = decodeArm(ex)
  if (!d.isReadOperation || d.isBatch) return null
  if (d.transport === 'rest') {
    if (!H.isGet(t)) return null
    const flight = ex.responseJson === undefined
      ? extractNextActionFlightData(ex.responseHeaders, ex.responseBody, t.origin) : undefined
    return { key: `rest\u0001${t.origin}\u0001${t.path}`, payload: ex.responseJson ?? flight }
  }
  if (d.transport !== 'graphql' && d.transport !== 'trpc') return null
  const res = decodeProtocolResponse(d, {
    status: ex.status ?? 0,
    headers: ex.responseHeaders ?? {},
    ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
  })
  const key = `${d.transport}\u0001${t.origin}\u0001${d.operationKey}\u0001${H.canonicalJson(d.args)}`
  return { key, payload: res.outcome === 'ok' ? res.dataPayload : undefined }
}

/** Views for a same-operation, same-origin readback group (`null` if any arm is not that read). */
function readGroup(
  arms: readonly ProtocolReadArm[],
  targets: readonly H.Target[],
  origin: string,
): ReadView[] | null {
  const views = arms.map((a, i) => (targets[i]!.origin === origin ? readView(a, targets[i]!) : null))
  if (views.some(v => !v || v.key !== views[0]!.key)) return null
  return views as ReadView[]
}

// ===== 4. Authority-twin mass assignment / prototype pollution =====

export interface AuthorityTwinMassAssignInput extends MassPremiseFields {
  readonly vulnClass: 'mass_assignment' | 'prototype_pollution'
  /** Restricted field path in the probe write body (PP: has a prototype segment). */
  readonly restrictedWritePath: H.JsonPath
  /** Own-property path of the restricted value in the readbacks. */
  readonly restrictedReadPath: H.JsonPath
  readonly attackerValue: H.Scalar
  readonly benignFieldPath: H.JsonPath
  readonly benignValue: H.Scalar
  /** Benign field read path (defaults to `benignFieldPath`). */
  readonly benignReadPath?: H.JsonPath
  readonly beforeReadback: ReadArm
  readonly benignControlWrite: H.Arm
  /** Readback between the benign and restricted writes (server-default guard). */
  readonly cleanTwinReadback: ReadArm
  readonly probeWrite: H.Arm
  readonly afterReadback: ReadArm
}

const MASS_REJECTS = {
  unknown_class: ['declared_vuln_class', 'Unknown vuln class.'],
  malformed_paths: ['own_property_field_paths', 'Field paths or values malformed.'],
  benign_not_distinct: ['distinct_benign_field', 'Benign field/value overlaps the restricted one.'],
  class_path_mismatch: ['class_consistent_write_path', 'Write path does not match the vuln class.'],
  weak_canary: ['host_minted_pollution_canary', 'Pollution marker is low-entropy.'],
  target_mismatch: ['same_mutating_write_target', 'Writes are not a same-target twin pair.'],
  readback_mismatch: ['same_resource_read_readbacks', 'Readbacks are not a same-origin read-operation triple.'],
  write_session_custody: ['same_principal_writes', 'Writes not by one authenticated actor.'],
  readback_session_custody: ['same_principal_readbacks', 'Readbacks use mixed sessions.'],
  ordering: ['before_benign_twin_probe_after', 'Arms are not in custody-chain order.'],
  probe_missing_restricted_field: [
    'restricted_field_in_probe',
    'Probe lacks the restricted value.',
  ],
  benign_missing_field: ['benign_field_in_control', 'Benign control lacks the benign field.'],
  benign_carries_restricted: [
    'benign_only_control_write',
    'Benign control sets the restricted field.',
  ],
  benign_control_failed: ['benign_control_accepted', 'Benign write failed.'],
  probe_rejected: ['probe_write_accepted', 'Restricted write rejected.'],
  readback_failed: ['substantive_readbacks', 'Readbacks not substantive.'],
  value_preexisting: ['restricted_value_absent_before', 'Restricted value already present.'],
  benign_not_persisted: ['benign_write_observed', 'Benign write not reflected in readback.'],
  server_defaulted: ['restricted_value_absent_in_clean_twin', 'Benign write alone set the value.'],
  restricted_not_persisted: ['restricted_value_in_after_readback', 'Server ignored the field.'],
  ...MASS_PREMISE_REJECTS,
} as const
type MassCode = keyof typeof MASS_REJECTS

interface MassPaths {
  readonly wp: H.JsonPath
  readonly rp: H.JsonPath
  readonly bp: H.JsonPath
  readonly brp: H.JsonPath
}

const pathKey = (p: H.JsonPath): string => p.join('\u0001')
const hasProto = (p: H.JsonPath): boolean => p.some(H.isPrototypeSegment)
const readEquals = (root: unknown, p: H.JsonPath, v: H.Scalar): boolean => {
  const r = H.readPath(root, p)
  return r.found && r.value === v
}

function massPaths(input: AuthorityTwinMassAssignInput): MassCode | MassPaths {
  const cls = input?.vulnClass
  if (cls !== 'mass_assignment' && cls !== 'prototype_pollution') return 'unknown_class'
  const { restrictedWritePath, restrictedReadPath, benignFieldPath, attackerValue: v } = input
  const [wp, rp, bp] = [restrictedWritePath, restrictedReadPath, benignFieldPath].map(H.cleanPath)
  const brp = H.cleanPath(input.benignReadPath ?? benignFieldPath)
  if (!wp || !rp || !bp || !brp || !H.isScalar(v) || !H.isScalar(input.benignValue))
    return 'malformed_paths'
  if (hasProto(rp) || hasProto(bp) || hasProto(brp)) return 'malformed_paths'
  const bk = pathKey(bp)
  if (v === input.benignValue || bk === pathKey(wp) || bk === pathKey(rp) || pathKey(brp) === pathKey(rp))
    return 'benign_not_distinct'
  const pp = cls === 'prototype_pollution'
  if (pp !== hasProto(wp)) return 'class_path_mismatch'
  if (pp && (typeof v !== 'string' || v.trim().length < MIN_CANARY_CHARS)) return 'weak_canary'
  return { wp, rp, bp, brp }
}

/** PP markers are unique canaries (any leaf hit); mass assignment reads the declared path. */
const holdsValue = (input: AuthorityTwinMassAssignInput, json: unknown, rp: H.JsonPath): boolean =>
  input.vulnClass === 'prototype_pollution'
    ? H.leafPathsEqual(json, input.attackerValue).length > 0
    : readEquals(json, rp, input.attackerValue)

export function evaluateAuthorityTwinMassAssign(
  input: AuthorityTwinMassAssignInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail('authority_twin_mass_assign', MASS_REJECTS)
  const paths = massPaths(input)
  if (typeof paths === 'string') return fail(paths)
  const { wp, rp, bp, brp } = paths
  const arms = H.assessArmCustody({
    beforeReadback: input.beforeReadback,
    benignControlWrite: input.benignControlWrite,
    cleanTwinReadback: input.cleanTwinReadback,
    probeWrite: input.probeWrite,
    afterReadback: input.afterReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [before, benign] = [input.beforeReadback!, input.benignControlWrite!]
  const [twin, probe, after] = [input.cleanTwinReadback!, input.probeWrite!, input.afterReadback!]
  const value = input.attackerValue
  if (!H.isMutating(arms.probeWrite) || !H.sameTarget(arms.benignControlWrite, arms.probeWrite)) {
    return fail('target_mismatch')
  }
  const views = readGroup(
    [before, twin, after],
    [arms.beforeReadback, arms.cleanTwinReadback, arms.afterReadback],
    arms.probeWrite.origin,
  )
  if (!views) return fail('readback_mismatch')
  const [beforeData, twinData, afterData] = views.map(v => v.payload)
  const writer = H.principal(probe)
  if (!writer || H.principal(benign) !== writer) return fail('write_session_custody')
  const reader = H.principal(before)
  if ([twin, after].some(r => H.principal(r) !== reader)) return fail('readback_session_custody')
  const order = [before, benign, twin, probe, after].map(x => x.seq)
  if (order.some((s, i) => i > 0 && s <= order[i - 1]!)) return fail('ordering')
  const ev = { probe: probe.exchangeId, after: after.exchangeId, cls: input.vulnClass }
  if (!readEquals(probe.requestJson, wp, value)) return fail('probe_missing_restricted_field', ev)
  const benignBody = benign.requestJson
  if (!readEquals(benignBody, bp, input.benignValue)) return fail('benign_missing_field', ev)
  const leaks = H.readPath(benignBody, wp).found || H.leafPathsEqual(benignBody, value).length > 0
  if (leaks) return fail('benign_carries_restricted', ev)
  if (!H.isAccepted(benign)) return fail('benign_control_failed', ev)
  if (!H.isAccepted(probe)) return fail('probe_rejected', ev)
  const readOk = (r: H.ProtocolExchange, data: unknown) => H.isAccepted(r) && H.isSubstantiveObject(data)
  if (!readOk(before, beforeData) || !readOk(twin, twinData) || !readOk(after, afterData)) {
    return fail('readback_failed', ev)
  }
  if (holdsValue(input, beforeData, rp)) return fail('value_preexisting', ev)
  if (!readEquals(twinData, brp, input.benignValue)) return fail('benign_not_persisted', ev)
  if (holdsValue(input, twinData, rp)) return fail('server_defaulted', ev)
  if (!readEquals(afterData, rp, value)) return fail('restricted_not_persisted', ev)
  const ma = input.vulnClass === 'mass_assignment'
  const gate = ma ? assessMassPremise(input, { wp, rp, value, arms: [before, benign, twin, probe, after] }) : null
  if (gate) return fail(gate, ev)
  const pk = ma ? { premiseKind: input.restrictedFieldPremise!.kind, writerPrivilege: input.writerAuthority!.privilege } : null
  const why = pk ? `; premise=${pk.premiseKind}; writer=${pk.writerPrivilege}` : ''
  return H.confirmVerdict(
    'authority_twin_mass_assign',
    `Restricted field persisted only after the restricted write; benign twin proves normal writes, no default${why}.`,
    { ...ev, ...pk, restrictedReadPath: rp.join('.'), benignFieldPath: bp.join('.'), benignReadPath: brp.join('.') },
  )
}

// ===== 5. Step-up / re-auth factor bypass (5-arm) =====

/** Host-recorded step-up factor presented on a factor-checked call (never parsed from the body here). */
export type StepUpFactorState = 'valid' | 'invalid' | 'omitted'
export interface StepUpArm extends ProtocolReadArm {
  readonly stepUpFactor?: StepUpFactorState | null
}
type StepArm = StepUpArm | null | undefined

export interface StepUpFactorBypassInput {
  /** `factor_removal`: readback leaf flips `true -> false`; `resource_deletion`: account/resource disappears. */
  readonly effect: 'factor_removal' | 'resource_deletion'
  /** Own-property path of the factor-active flag (removal) or the resource object (deletion) in the readback. */
  readonly statePath: H.JsonPath
  readonly beforeStateReadback: StepArm
  readonly wrongFactorControl: StepArm
  readonly unauthControl: StepArm
  readonly factorlessProbe: StepArm
  readonly afterStateReadback: StepArm
  /** Host-complete transcript: an accepted-or-unknown mutation in the readback window vetoes. */
  readonly transcript: readonly StepArm[]
}

const STEP_REJECTS = {
  unknown_effect: ['declared_step_up_effect', 'Unknown step-up effect.'],
  malformed_paths: ['own_property_state_path', 'State path malformed.'],
  probe_not_mutating: ['mutating_probe', 'Step-up probe must use a state-changing method.'],
  target_mismatch: ['same_target_controls', 'Controls hit a different factor-checked target.'],
  readback_mismatch: ['same_resource_read_readbacks', 'Readbacks are not a same-origin read-operation twin.'],
  session_custody: ['one_principal_on_probe_control_readbacks', 'Principal binding broken.'],
  unauth_control_has_session: ['anonymous_unauth_control', 'Unauth control presented a credential.'],
  factor_tags: ['invalid_factor_control_and_factorless_probe', 'Factor presentation tags are wrong.'],
  ordering: ['controls_before_probe_after_sequence', 'Arms are not in custody-chain order.'],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  intervening_mutation: ['zero_intervening_mutations', 'Another mutation ran inside the readback window.'],
  before_not_active: ['factor_active_before', 'Factor/resource not proven active before the probe.'],
  unauth_route: ['unauth_control_denied', 'Route accepts unauthenticated calls: not a step-up bypass.'],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  wrong_factor_accepted: ['wrong_factor_denied', 'Invalid factor accepted: no step-up enforced.'],
  wrong_factor_not_denied: ['wrong_factor_denied', 'Wrong-factor control not an explicit denial.'],
  probe_rejected: ['factorless_probe_accepted', 'Factor-less probe rejected.'],
  state_not_persisted: ['persisted_factor_removal_or_deletion', 'After readback shows no durable effect.'],
} as const

const DENIAL_KINDS: ReadonlySet<string> = new Set(['unauthenticated', 'forbidden', 'refused'])
/** Enforcement signal: 401/403/4xx refusal or 2xx structured failure (never 404, 5xx, throttle). */
const isExplicitDenial = (ex: H.ProtocolExchange): boolean => {
  const kind = foldStatus(ex.status).kind
  return !H.isAccepted(ex) && (DENIAL_KINDS.has(kind) || kind === 'ok')
}

/** Durable effect: factor flag `true -> false`, or the resource gone (404/410, same-credential 401, or `null`). */
function stepUpPersisted(
  input: StepUpFactorBypassInput,
  sp: H.JsonPath,
  arms: readonly [StepUpArm, StepUpArm, StepUpArm],
  data: readonly [unknown, unknown],
): 'before_not_active' | 'state_not_persisted' | null {
  const [before, probe, after] = arms
  const b = H.readPath(data[0], sp), a = H.readPath(data[1], sp)
  if (!H.isAccepted(before)) return 'before_not_active'
  if (input.effect === 'factor_removal') {
    if (!b.found || b.value !== true) return 'before_not_active'
    return H.isAccepted(after) && a.found && a.value === false ? null : 'state_not_persisted'
  }
  if (!b.found || b.value === null || b.value === undefined || b.value === '') return 'before_not_active'
  const kind = foldStatus(after.status).kind
  const fp = H.fingerprint(after)
  const sessionGone = kind === 'unauthenticated' && fp !== '' && [before, probe].every(x => H.fingerprint(x) === fp)
  const nulled = H.isAccepted(after) && a.found && a.value === null
  return kind === 'not_found' || sessionGone || nulled ? null : 'state_not_persisted'
}

export function evaluateStepUpFactorBypass(input: StepUpFactorBypassInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('step_up_bypass', STEP_REJECTS)
  if (input?.effect !== 'factor_removal' && input?.effect !== 'resource_deletion') return fail('unknown_effect')
  const sp = H.cleanPath(input.statePath)
  if (!sp || sp.some(H.isPrototypeSegment)) return fail('malformed_paths')
  const arms = H.assessArmCustody({
    beforeStateReadback: input.beforeStateReadback,
    wrongFactorControl: input.wrongFactorControl,
    unauthControl: input.unauthControl,
    factorlessProbe: input.factorlessProbe,
    afterStateReadback: input.afterStateReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [before, wrong, unauth] = [
    input.beforeStateReadback!,
    input.wrongFactorControl!,
    input.unauthControl!,
  ]
  const [probe, after] = [input.factorlessProbe!, input.afterStateReadback!]
  const t = arms.factorlessProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  // R3-05: controls bind the probe's decoded operation (a shared `/graphql` route is not one operation).
  const op = (x: StepUpArm) => (decodeArm(x).isBatch ? '' : decodeArm(x).operationKey)
  if (!H.sameTarget(arms.wrongFactorControl, t) || !H.sameTarget(arms.unauthControl, t)
    || !op(probe) || op(wrong) !== op(probe) || op(unauth) !== op(probe)) {
    return fail('target_mismatch')
  }
  const rbTargets = [arms.beforeStateReadback, arms.afterStateReadback]
  const views = readGroup([before, after], rbTargets, t.origin)
  if (!views) return fail('readback_mismatch')
  const actor = H.principal(probe)
  if (!actor || [before, wrong, after].some(x => H.principal(x) !== actor)) return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (wrong.stepUpFactor !== 'invalid' || probe.stepUpFactor !== 'omitted') return fail('factor_tags')
  if ([wrong, unauth].some(c => c.seq >= before.seq) || before.seq >= probe.seq || probe.seq >= after.seq) {
    return fail('ordering')
  }
  if (!Array.isArray(input.transcript)) return fail('missing_transcript')
  const armIds = new Set([before, wrong, unauth, probe, after].map(x => H.cleanStr(x.exchangeId)))
  for (const ex of input.transcript) {
    const xt = H.targetOf(ex)
    if (!ex || !xt) return fail('missing_transcript')
    if (armIds.has(H.cleanStr(ex.exchangeId)) || ex.seq <= before.seq || ex.seq >= after.seq) continue
    if (H.isMutating(xt)) return fail('intervening_mutation', { intervening: ex.exchangeId })
  }
  const ev = { probe: probe.exchangeId, before: before.exchangeId, after: after.exchangeId, effect: input.effect }
  if (H.isAccepted(unauth)) return fail('unauth_route', ev)
  if (!H.isAuthDenied(unauth.status)) return fail('unauth_control_not_denied', ev)
  if (H.isAccepted(wrong)) return fail('wrong_factor_accepted', ev)
  if (!isExplicitDenial(wrong)) return fail('wrong_factor_not_denied', ev)
  if (!H.isAccepted(probe)) return fail('probe_rejected', ev)
  const state = stepUpPersisted(input, sp, [before, probe, after], [views[0]!.payload, views[1]!.payload])
  if (state) return fail(state, ev)
  return H.confirmVerdict(
    'step_up_bypass',
    'Factor-less call persisted a step-up-protected effect; wrong-factor and unauth controls prove enforcement.',
    { ...ev, statePath: sp.join('.') },
  )
}

// ===== Single dispatch entry point (kernel root for terminal-oracle wiring) =====

export type ProtocolStateOracleRequest =
  | { readonly oracle: 'jwt_oauth_bypass'; readonly input: JwtOauthBypassInput }
  | { readonly oracle: 'csrf_bypass'; readonly input: CsrfBypassInput }
  | { readonly oracle: 'serial_twin_race'; readonly input: SerialTwinRaceInput }
  | { readonly oracle: 'authority_twin_mass_assign'; readonly input: AuthorityTwinMassAssignInput }
  | { readonly oracle: 'step_up_bypass'; readonly input: StepUpFactorBypassInput }

const UNKNOWN_ORACLE = {
  unknown_oracle: ['declared_protocol_state_oracle', 'Unknown sub-oracle.'],
} as const

export function evaluateProtocolStateOracle(
  req: ProtocolStateOracleRequest,
): H.ProtocolStateVerdict {
  switch (req?.oracle) {
    case 'jwt_oauth_bypass':
      return evaluateJwtOauthBypass(req.input)
    case 'csrf_bypass':
      return evaluateCsrfBypass(req.input)
    case 'serial_twin_race':
      return evaluateSerialTwinRace(req.input)
    case 'authority_twin_mass_assign':
      return evaluateAuthorityTwinMassAssign(req.input)
    case 'step_up_bypass':
      return evaluateStepUpFactorBypass(req.input)
    default:
      return H.makeFail('protocol_state', UNKNOWN_ORACLE)('unknown_oracle')
  }
}
