/**
 * Invariant 3 — Revoked / Stale / Lower-Role Credential Provenance (V9-C1 formal confirmation microkernel).
 *
 * A stale-privilege / revoked-credential / privilege-tier claim confirms only when the credential that succeeded is the
 * one whose revocation or lower tier the denied control proves, and that control used a legitimate credential:
 *
 *   - Control legitimacy (`classifyControlCredentialLegitimacy`): mutated / synthetic, unauthenticated, or URL-
 *     signature-only controls never prove the unmodified credential was refused.
 *   - Credential issuance / lineage (`isDagMintedCredential`, `collectMintedCapabilities`): a terminal credential
 *     minted inside the verified upstream DAG is distinguished from a pre-seeded persona login credential or a
 *     silently regenerated session.
 *   - Unauthenticated provenance (`isCredentiallessEntry`): no host-attributed actor, wire credential, capability,
 *     attestation, or credential header.
 *   - `evaluateCredentialProvenanceInvariant`: pre- vs. post-revocation wire-credential continuity, control legitimacy,
 *     and own-scope privilege-tier provenance, delegated to the shared primitives of
 *     `kernel/support/stale-privilege-guard.ts` (single implementation; no duplicated provenance predicates).
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { controlDefect, evaluateStalePrivilegeUseGuard, type ControlCredentialDefect, type StalePrivilegeEntry, type StalePrivilegeGuardParams } from '../support/stale-privilege-guard.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const CREDENTIAL_HEADER_RE = /^(?:(?:proxy-)?authorization|cookie|(?:x-)?(?:api|auth|access|session|bearer|jwt|token|secret)[-_]?(?:key|token|id|secret)?)$/i
const normAct = (a: string | null | undefined): string | null => (!a || ANON_ACTOR_RE.test(a.trim())) ? null : a.trim().toLowerCase()
const actorOf = (e: HostTranscriptEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))

/** Public/unauthenticated request: no host-attributed actor, role/tenant/auth, wire credential, capability, attestation, or credential header. */
export const isCredentiallessEntry = (e: HostTranscriptEntry): boolean => !normAct(actorOf(e)) && !normAct(e.step.actor.handle) && !e.step.actor.role && !e.step.actor.tenant && (!e.step.actor.auth || e.step.actor.auth === 'unknown') && !e.actorRoleLabel && !e.actorTenant && !e.actorPrivilege && !e.sessionId && !e.consumedCapabilityId && !e.wireCredentialProvenance?.personaHandle && !e.wireCredentialProvenance?.authenticated && !e.wireCredentialProvenance?.session && !(e.consumedCapabilities?.length) && !(e.cryptoAttestations?.length) && !Object.keys(e.step.requestHeaders ?? {}).some(h => CREDENTIAL_HEADER_RE.test(h))

/** Capabilities minted by the given (upstream, executed) exchanges: emitted capabilities plus host-attested derived capabilities. */
export function collectMintedCapabilities(entries: readonly HostTranscriptEntry[]): Set<string> {
  return new Set(entries.flatMap(e => [...(e.emittedCapabilities ?? []), ...(e.cryptoAttestations ?? []).flatMap(a => a.derivedCapabilityId ? [a.derivedCapabilityId] : [])]))
}

/**
 * DAG-minted credential provenance: the terminal authenticates with a capability minted inside the verified upstream DAG
 * (directly, or via a host attestation derived from an upstream-minted capability), never with a persona login
 * capability borrowing another persona's control.
 */
export function isDagMintedCredential(termEx: HostTranscriptEntry | undefined, termRawActor: string | null, upstreamMintedCaps: ReadonlySet<string>, isPersonaLoginCap: (cap: string) => boolean): boolean {
  return Boolean(termEx && termRawActor?.startsWith('cap:') && !isPersonaLoginCap(termRawActor) && (upstreamMintedCaps.has(termRawActor) || (termEx.cryptoAttestations ?? []).some(x => x.derivedCapabilityId === termRawActor && upstreamMintedCaps.has(x.derivedFromCapabilityId))))
}

export type ControlCredentialLegitimacy = 'absent' | 'legitimate' | ControlCredentialDefect
/** Legitimacy of a denied control's credential relative to the terminal it is paired with. */
export function classifyControlCredentialLegitimacy<T extends StalePrivilegeEntry>(control: T | undefined, terminal: T | undefined, sameCred: (a: T, b: T) => boolean): ControlCredentialLegitimacy {
  if (!control || !terminal) return 'absent'
  return controlDefect(control, terminal, sameCred) ?? 'legitimate'
}

export interface CredentialProvenanceVerdict {
  readonly invariant: 'credential_provenance'
  /** Control legitimacy, revocation credential continuity, and own-scope privilege-tier provenance all hold (or out of scope). */
  readonly holds: boolean
  readonly reason: string | null
  /** Legitimacy of the bound terminal control's credential (explanatory evidence). */
  readonly controlLegitimacy: ControlCredentialLegitimacy
}

/** Invariant 3: revoked / stale / lower-role credential provenance verdict for a composite terminal exchange. */
export function evaluateCredentialProvenanceInvariant<T extends StalePrivilegeEntry>(p: StalePrivilegeGuardParams<T>): CredentialProvenanceVerdict {
  const reason = evaluateStalePrivilegeUseGuard(p)
  return { invariant: 'credential_provenance', holds: reason === null, reason, controlLegitimacy: classifyControlCredentialLegitimacy(p.terminalCtrl, p.termEx, p.sameCred) }
}
