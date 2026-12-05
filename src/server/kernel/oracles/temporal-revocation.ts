/**
 * Pure R3-05 universal impact oracle: temporal credential revocation (`same_surface_reuse`, Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. Proves a revoked credential still reads victim-private data on the
 * SAME surface, over Plane-1 host-witnessed exchanges with leaves read through `extractWireLeaves`:
 *   - monotonic host order `seq(baselineAuthRead) < seq(revocationEvent) < seq(postRevokeReplay)`;
 *   - `baselineAuthRead` (2xx) carries victim-private leaves that the anonymous control on that surface lacks;
 *   - `revocationEvent` is a host-witnessed, state-changing (non-read) 2xx/3xx action on another surface that targets
 *     exactly the credential binding later replayed (self-service `logout` / `token_revoke` must come from that binding);
 *   - `postRevokeReplay` re-sends the exact pre-revocation credential binding (fingerprint + credential headers) on the
 *     same surface and STILL returns at least one identical (path, value) victim-private leaf absent from the control;
 *   - `role_downgrade` also needs a post-revocation fresh credential of the SAME principal (now downgraded) on the same surface that
 *     no longer sees that leaf (otherwise the lower role may legitimately read it).
 */
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  exchangeSurface, isAnonymousExchange, exchangeSucceeded, isReadMethod, normalizeWireOrigin, privateWireLeaves, requestHeaderValues,
  responseWireLeaves, wireOriginsRelated, witnessedExchangesError, type WireLeaf, type WitnessedWireExchange,
} from '../wire-leaves.ts'

export type RevocationKind = 'logout' | 'password_reset' | 'token_revoke' | 'role_downgrade'
export interface TemporalRevocationInput {
  readonly mode: 'same_surface_reuse'
  readonly revocationKind: RevocationKind
  /** Host-recorded fingerprint of the credential binding the revocation targets. */
  readonly revokedCredentialFingerprint: string
  readonly baselineAuthRead: WitnessedWireExchange
  readonly revocationEvent: WitnessedWireExchange
  readonly postRevokeReplay: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  /** Required for `role_downgrade`: a fresh credential of the downgraded role reading the same surface after revocation. */
  readonly downgradedRoleControl?: WitnessedWireExchange | null
}
export type TemporalRevocationVerdict = UniversalImpactVerdict & { readonly oracleId: 'temporal_revocation' }

const KINDS: ReadonlySet<string> = new Set(['logout', 'password_reset', 'token_revoke', 'role_downgrade'])
const SELF_REVOCATION_KINDS: ReadonlySet<string> = new Set(['logout', 'token_revoke'])

const verdict = (confirmed: boolean, rejectedBy: string | null, reason: string, evidence: Record<string, unknown> = {}): TemporalRevocationVerdict =>
  Object.freeze({ confirmed, oracleId: 'temporal_revocation' as const, subRule: 'same_surface_reuse', rejectedBy, reason, evidence: Object.freeze(evidence) })
const reject = (rejectedBy: string, reason: string): TemporalRevocationVerdict => verdict(false, rejectedBy, `Revocation reuse not proven: ${reason}`)

const fp = (ex: WitnessedWireExchange): string => (typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : '')
const credentialHeaders = (ex: WitnessedWireExchange): string =>
  JSON.stringify([requestHeaderValues(ex, 'authorization').sort(), requestHeaderValues(ex, 'cookie').sort()])
const leafKey = (l: WireLeaf): string => `${l.path}\u0000${l.value.trim()}`
const acknowledgedStatus = (ex: WitnessedWireExchange): boolean => ex.status !== null && ex.status >= 200 && ex.status <= 399

/** `same_surface_reuse` verdict for a revoked credential replayed on its original surface. */
export function evaluateTemporalRevocation(input: TemporalRevocationInput): TemporalRevocationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (input.mode !== 'same_surface_reuse') return reject('unknown_temporal_revocation_mode', 'unknown mode')
  if (!KINDS.has(input.revocationKind)) return reject('unknown_revocation_kind', 'unsupported revocation kind')
  const downgrade = input.revocationKind === 'role_downgrade'
  const exErr = witnessedExchangesError([
    [input.baselineAuthRead, 'baseline_auth_read'], [input.revocationEvent, 'revocation_event'],
    [input.postRevokeReplay, 'post_revoke_replay'], [input.anonControl, 'anon_control'],
    ...(downgrade ? [[input.downgradedRoleControl, 'downgraded_role_control'] as const] : []),
  ])
  if (exErr) return reject(exErr, 'every role needs its own host-witnessed exchange')
  const base = input.baselineAuthRead, rev = input.revocationEvent, replay = input.postRevokeReplay, anon = input.anonControl
  if (!(base.seq < rev.seq && rev.seq < replay.seq)) return reject('non_monotonic_revocation_sequence', 'host order must be baseline < revocation < replay')
  const revoked = typeof input.revokedCredentialFingerprint === 'string' ? input.revokedCredentialFingerprint.trim() : ''
  if (!revoked || fp(base) !== revoked || isAnonymousExchange(base)) {
    return reject('baseline_not_bound_to_revoked_credential', 'the baseline read must use the revoked credential binding')
  }
  if (!exchangeSucceeded(base)) return reject('baseline_auth_read_not_2xx', 'the pre-revocation read did not succeed')
  if (!isAnonymousExchange(anon) || exchangeSurface(anon) !== exchangeSurface(base)) {
    return reject('anon_control_invalid', 'the control must be an anonymous read of the same surface')
  }
  if (!acknowledgedStatus(rev)) return reject('revocation_event_not_confirmed', 'the revocation action was not acknowledged with 2xx/3xx')
  if (isReadMethod(rev.method)) return reject('revocation_event_not_mutating', 'a read-only request cannot revoke a credential')
  if (exchangeSurface(rev) === exchangeSurface(base)) return reject('revocation_event_is_read_surface', 'the revocation hit the read surface itself')
  if (!wireOriginsRelated(normalizeWireOrigin(rev.origin)!, normalizeWireOrigin(base.origin)!)) {
    return reject('revocation_event_unrelated_origin', 'the revocation targeted an origin unrelated to the replayed surface')
  }
  if (SELF_REVOCATION_KINDS.has(input.revocationKind) && fp(rev) !== revoked) {
    return reject('revocation_event_not_bound_to_credential', 'self-service revocation must be issued with the revoked credential')
  }
  if (exchangeSurface(replay) !== exchangeSurface(base) || replay.principal !== base.principal || fp(replay) !== revoked
    || credentialHeaders(replay) !== credentialHeaders(base)) {
    return reject('replay_credential_binding_mismatch', 'the replay must re-send the exact pre-revocation credential on the same surface')
  }
  if (!exchangeSucceeded(replay)) return reject('replay_denied_revocation_enforced', 'the replayed credential was refused (revocation enforced)')
  const before = privateWireLeaves(base, anon)
  if (before.reason) return reject(`baseline_${before.reason}`, 'the baseline read has no victim-private leaf beyond the anonymous control')
  const after = privateWireLeaves(replay, anon)
  if (after.reason) return reject(`replay_${after.reason}`, 'the replay returned no victim-private leaf beyond the anonymous control')
  const baselineKeys = new Set(before.leaves.map(leafKey))
  let retained = after.leaves.filter(l => baselineKeys.has(leafKey(l)))
  if (retained.length === 0) return reject('replay_lacks_baseline_private_leaf', 'no baseline victim-private leaf survived revocation')
  if (downgrade) {
    const ctl = input.downgradedRoleControl!
    const ctlLeaves = responseWireLeaves(ctl)
    // Same principal, fresh binding: another persona never seeing the victim's own leaves proves nothing (self-data surfaces).
    if (exchangeSurface(ctl) !== exchangeSurface(base) || ctl.seq <= rev.seq || ctl.principal !== base.principal || !fp(ctl)
      || fp(ctl) === revoked || ctlLeaves.truncated) {
      return reject('downgraded_role_control_invalid', 'role_downgrade needs a fresh post-revocation credential read of the same surface')
    }
    const seen = new Set(ctlLeaves.leaves.map(leafKey)), raw = typeof ctl.responseBody === 'string' ? ctl.responseBody : ''
    retained = retained.filter(l => !seen.has(leafKey(l)) && !raw.includes(l.value.trim()))
    if (retained.length === 0) return reject('downgraded_role_still_entitled', 'the downgraded role legitimately reads the same leaf')
  }
  return verdict(true, null, 'Revoked credential still returned victim-private data on the same surface after a host-witnessed revocation.', {
    revocationKind: input.revocationKind, retainedLeafPaths: retained.map(l => l.path),
    baselineId: base.hostWitness.signedExchangeId, revocationId: rev.hostWitness.signedExchangeId, replayId: replay.hostWitness.signedExchangeId,
    anonControlId: anon.hostWitness.signedExchangeId, seq: [base.seq, rev.seq, replay.seq],
  })
}
