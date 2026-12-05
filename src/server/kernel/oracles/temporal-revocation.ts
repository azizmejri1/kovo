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
 *     no longer sees that leaf (otherwise the lower role may legitimately read it);
 *   - the anonymous control is decisive (2xx / 401 / 403 / same-site 3xx), never a null / 404 / 429 / 5xx;
 *   - BH6-C23: `password_reset` / `role_downgrade` events are bound to `base.principal` (issued by that principal, or attested by
 *     a host revocation witness naming it); a caller-labelled `logout` / `token_revoke` additionally needs either that witness
 *     (naming the revoked fingerprint) or a host-witnessed revocation EFFECT: the same binding read 2xx on another surface before
 *     the event and is refused 401 / 403 there after it. An unrelated 2xx POST can never pose as the revocation.
 */
import { createHash } from 'node:crypto'
import type { UniversalImpactVerdict } from './universal-impact.ts'
import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import {
  anonControlInconclusive, exchangeSurface, isAnonymousExchange, exchangeSucceeded, isReadMethod, normalizeWireOrigin, privateWireLeaves,
  requestHeaderValues, responseWireLeaves, wireOriginsRelated, witnessedExchangesError, type WireLeaf, type WitnessedWireExchange,
} from '../wire-leaves.ts'
import { createHostVerifiedExchangeWitness, isHostVerifiedExchangeWitness, type HostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'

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
  /** Host attestation of the revocation (see {@link createHostRevocationWitness}). */
  readonly revocationWitness?: HostRevocationWitness | null
  /** Host-witnessed revocation effect on another authenticated surface (accepted for `logout` / `token_revoke`). */
  readonly revocationEffect?: RevocationEffectControl | null
}
export interface RevocationClaims {
  /** `signedExchangeId` of the attested `revocationEvent`. */
  readonly revocationEventId: string
  readonly revokedCredentialFingerprint: string
  readonly principal: string
}
/** Claims sealed into the brand's `contentDigest`: editing any claim after branding never validates. */
export interface HostRevocationWitness extends RevocationClaims { readonly hostWitness: HostVerifiedExchangeWitness }
export interface RevocationEffectControl {
  /** Same credential binding, 2xx on an authenticated surface other than the replayed one, before the revocation. */
  readonly before: WitnessedWireExchange
  /** Same binding on that surface after the revocation, refused 401 / 403. */
  readonly after: WitnessedWireExchange
}
export type TemporalRevocationVerdict = UniversalImpactVerdict & { readonly oracleId: 'temporal_revocation' }

const KINDS: ReadonlySet<string> = new Set(['logout', 'password_reset', 'token_revoke', 'role_downgrade'])
const SELF_REVOCATION_KINDS: ReadonlySet<string> = new Set(['logout', 'token_revoke'])
const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const claimsOf = (x: RevocationClaims): RevocationClaims =>
  ({ revocationEventId: str(x.revocationEventId), revokedCredentialFingerprint: str(x.revokedCredentialFingerprint), principal: str(x.principal) })
const claimDigest = (c: RevocationClaims): string =>
  createHash('sha256').update(JSON.stringify(['kovo.revocation.v1', c.revocationEventId, c.revokedCredentialFingerprint, c.principal])).digest('hex')

/** Host-side constructor of a branded revocation witness (claims bound into the host witness `contentDigest`). */
export function createHostRevocationWitness(signedExchangeId: string, claims: RevocationClaims,
  verifiedBy: 'broker_transcript' | 'proof_receipt' = 'broker_transcript'): HostRevocationWitness {
  const c = claimsOf(claims)
  if (!c.revocationEventId || !c.revokedCredentialFingerprint || !c.principal) throw new TypeError('Incomplete revocation claims.')
  return Object.freeze({ ...c, hostWitness: createHostVerifiedExchangeWitness(signedExchangeId, verifiedBy, claimDigest(c)) })
}

/** Claims of a valid, unreused host revocation witness for `rev` (each field read once), else `null`. */
function revocationClaims(raw: unknown, rev: WitnessedWireExchange, usedIds: ReadonlySet<string>): RevocationClaims | null {
  if (raw === null || typeof raw !== 'object') return null
  const w = raw as HostRevocationWitness, hw = w.hostWitness, c = claimsOf(w)
  if (!isHostVerifiedExchangeWitness(hw) || usedIds.has(hw.signedExchangeId) || hw.contentDigest !== claimDigest(c)) return null
  return c.revocationEventId === rev.hostWitness.signedExchangeId && c.revokedCredentialFingerprint && c.principal ? c : null
}

const verdict = (confirmed: boolean, rejectedBy: string | null, reason: string, evidence: Record<string, unknown> = {}): TemporalRevocationVerdict =>
  Object.freeze({ confirmed, oracleId: 'temporal_revocation' as const, subRule: 'same_surface_reuse', rejectedBy, reason, evidence: Object.freeze(evidence) })
const reject = (rejectedBy: string, reason: string): TemporalRevocationVerdict => verdict(false, rejectedBy, `Revocation reuse not proven: ${reason}`)

const fp = (ex: WitnessedWireExchange): string => (typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : '')
const credentialHeaders = (ex: WitnessedWireExchange): string =>
  JSON.stringify([requestHeaderValues(ex, 'authorization').sort(), requestHeaderValues(ex, 'cookie').sort()])
const leafKey = (l: WireLeaf): string => `${l.path}\u0000${l.value.trim()}`
const acknowledgedStatus = (ex: WitnessedWireExchange): boolean => ex.status !== null && ex.status >= 200 && ex.status <= 399

/** Same binding read 2xx on another surface before `rev` and is refused 401 / 403 there after it. */
function revocationEffectWitnessed(e: RevocationEffectControl, base: WitnessedWireExchange, rev: WitnessedWireExchange, revoked: string): boolean {
  const bound = (x: WitnessedWireExchange): boolean =>
    x.principal === base.principal && fp(x) === revoked && credentialHeaders(x) === credentialHeaders(base) && isReadMethod(x.method)
  return e.before.seq < rev.seq && rev.seq < e.after.seq && bound(e.before) && bound(e.after) && exchangeSurface(e.before) === exchangeSurface(e.after)
    && exchangeSurface(e.before) !== exchangeSurface(base) && exchangeSucceeded(e.before) && isHttpAuthDenied(e.after.status)
}

/** `same_surface_reuse` verdict for a revoked credential replayed on its original surface. */
export function evaluateTemporalRevocation(input: TemporalRevocationInput): TemporalRevocationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (input.mode !== 'same_surface_reuse') return reject('unknown_temporal_revocation_mode', 'unknown mode')
  if (!KINDS.has(input.revocationKind)) return reject('unknown_revocation_kind', 'unsupported revocation kind')
  const downgrade = input.revocationKind === 'role_downgrade'
  const effectRaw = input.revocationEffect, witnessRaw = input.revocationWitness
  const effect = effectRaw && typeof effectRaw === 'object' ? { before: effectRaw.before, after: effectRaw.after } : null
  const exErr = witnessedExchangesError([
    [input.baselineAuthRead, 'baseline_auth_read'], [input.revocationEvent, 'revocation_event'],
    [input.postRevokeReplay, 'post_revoke_replay'], [input.anonControl, 'anon_control'],
    ...(downgrade ? [[input.downgradedRoleControl, 'downgraded_role_control'] as const] : []),
    ...(effect ? [[effect.before, 'revocation_effect_before'] as const, [effect.after, 'revocation_effect_after'] as const] : []),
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
  if (anonControlInconclusive(anon)) return reject('anon_control_inconclusive', 'a null / 404 / 429 / 5xx anonymous control proves nothing')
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
  const usedIds = new Set([base, rev, replay, anon, ...(downgrade ? [input.downgradedRoleControl!] : []), ...(effect ? [effect.before, effect.after] : [])]
    .map(x => x.hostWitness.signedExchangeId))
  const claims = revocationClaims(witnessRaw, rev, usedIds)
  const attested = claims !== null && claims.principal === base.principal.trim() && claims.revokedCredentialFingerprint === revoked
  if (!SELF_REVOCATION_KINDS.has(input.revocationKind)) {
    if (rev.principal.trim() !== base.principal.trim() && !attested) {
      return reject('revocation_event_not_bound_to_principal', 'the revocation must be issued by, or host-attested for, the replayed principal')
    }
  } else if (!attested && !(effect && revocationEffectWitnessed(effect, base, rev, revoked))) {
    return reject('revocation_effect_unwitnessed', 'a caller-labelled logout / token revocation needs a host revocation witness or a witnessed effect')
  }
  return verdict(true, null, 'Revoked credential still returned victim-private data on the same surface after a host-witnessed revocation.', {
    revocationKind: input.revocationKind, retainedLeafPaths: retained.map(l => l.path),
    baselineId: base.hostWitness.signedExchangeId, revocationId: rev.hostWitness.signedExchangeId, replayId: replay.hostWitness.signedExchangeId,
    anonControlId: anon.hostWitness.signedExchangeId, seq: [base.seq, rev.seq, replay.seq],
  })
}
