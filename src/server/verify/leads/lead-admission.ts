/**
 * C19 W0: pure post-settlement lead admission for kernel-REJECTED `verify` attempts.
 *
 * A rejected attempt becomes a `VerificationLead` only when its reject class is admissible AND an independent
 * host-recorded witness holds. Every hard-drop path is fail-closed:
 *   - `refuted` / `integrity` / `glue` / `flash_suppliable` codes never admit;
 *   - a missing / non-probe / unsent / anonymous / non-2xx / SPA-catch-all / control-matched host probe never admits;
 *   - an `(origin, operationKey)` already confirmed in the run never admits.
 * Per class:
 *   - `premise_gap`: the UNCHANGED kernel must confirm the saved KIS with a host-bound role premise substituted, AND a
 *     P1 (same-tenant lower-role 403) / P2 (higher-rank principal state readback changed) / P3 (static guard
 *     asymmetry) witness must hold. A plain `member 200 / anon 401` route with no witness drops. A READ probe has no
 *     role-defining effect, so its counterfactual premise is a target `whitebox_guard` bound to the P3/P1 witness.
 *   - `unseedable_custody`: cross-tenant 2xx on a victim-owned ledger entity absent from the attacker baseline, plus
 *     a same-operation anonymous 401/403 or a host-recorded independent witness exchange.
 *   - `safety_blocked_destructive`: never on an unsent probe alone; needs a live sibling 2xx, an anonymous 401/403 on
 *     that sibling, and a P1/P3 witness on the blocked operation.
 *   - `taxonomy_unclassified`: valid probe + same-operation anonymous 401/403 + any P1/P2/P3 witness.
 * CWE-306 (anonymous probe, `unseedable_custody` / `taxonomy_unclassified` only): a live anonymous 2xx probe plus a
 * sibling anonymous 401/403 READ guard on the same resource family AND either a victim-owned custody entity bound to the probed object (private
 * read) or a same-operation authenticated 2xx baseline (state-changing mutation). A bare public GET never admits.
 * Pure, synchronous, no I/O; never emits a finding, verdict, or receipt.
 */
import {
  mintVerificationLead,
  type LeadAdmissionDecision,
  type LeadAdmitClass,
  type LeadHostExchange,
  type LeadRejectClass,
  type LeadStaticGuardAsymmetry,
  type LeadWitness,
  type RejectedVerifyCandidate,
} from '../../../lead.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import type { IntraTenantRolePremise } from '../../kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import {
  hydrateIntraTenantRbacInput,
  type KernelInputSnapshotV1,
} from '../replay/kernel-input-snapshot.ts'
import {
  bindHostRolePremise,
  evaluateCounterfactualPremiseKernel,
  type HostRoleEffect,
} from './premise-substitution.ts'
import { classifyKernelRejectCode, isHardDropRejectClass } from './reject-lattice.ts'

export type LeadCandidate = RejectedVerifyCandidate<KernelInputSnapshotV1>
export interface LeadAdmissionInput {
  readonly candidate: LeadCandidate
  /** `confirmedOperationKeyOf(origin, operationKey)` of every operation confirmed in the run. */
  readonly confirmedOperationKeys: ReadonlySet<string>
}

/** Family-agnostic run key of a confirmed operation. */
export const confirmedOperationKeyOf = (origin: string, operationKey: string): string =>
  `${origin}|${operationKey}`

const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const is2xx = (s: number): boolean => s >= 200 && s <= 299
const rank = (role: string | null): number => intraTenantRoleRank(role)
const sameOp = (e: LeadHostExchange, origin: string, op: string): boolean =>
  e.origin === origin && e.operationKey === op

function drop(rejectClass: LeadRejectClass, dropReason: string): LeadAdmissionDecision {
  return { admitted: false, rejectClass, dropReason }
}

/** A live, authenticated, 2xx, non-SPA, non-control-matched host exchange of the expected kind. */
function isLiveSuccess(
  e: LeadHostExchange | undefined,
  kind: LeadHostExchange['kind'],
): e is LeadHostExchange {
  return (
    !!e &&
    e.kind === kind &&
    e.wireSent &&
    !e.isAnonymous &&
    is2xx(e.status) &&
    e.spaCatchall !== true &&
    e.controlMatched !== true
  )
}

/** Host-recorded anonymous 401/403 on the same operation (and same object when `objectRef` is required). */
function anonDenial(
  c: LeadCandidate,
  origin: string,
  op: string,
  objectRef?: string,
): LeadHostExchange | undefined {
  return c.exchanges.find(
    e =>
      e.isAnonymous &&
      e.wireSent &&
      (e.status === 401 || e.status === 403) &&
      sameOp(e, origin, op) &&
      (objectRef === undefined || (!!e.objectRef && e.objectRef === objectRef)),
  )
}

/** P1: a different same-tenant principal of strictly lower role rank was denied (403) on the same operation. */
function witnessP1(c: LeadCandidate, probe: LeadHostExchange): LeadWitness | null {
  const tenant = norm(probe.actorTenant),
    actorRank = rank(probe.actorRole)
  if (!tenant || actorRank < 0) return null
  const hit = c.exchanges.find(
    e =>
      e.exchangeId !== probe.exchangeId &&
      e.wireSent &&
      !e.isAnonymous &&
      e.status === 403 &&
      sameOp(e, probe.origin, probe.operationKey) &&
      norm(e.actorTenant) === tenant &&
      norm(e.actorPersona) !== norm(probe.actorPersona) &&
      rank(e.actorRole) >= 0 &&
      rank(e.actorRole) < actorRank,
  )
  return hit
    ? { kind: 'P1_lower_role_denied', exchangeIds: [probe.exchangeId, hit.exchangeId] }
    : null
}

/** P2: a same-tenant higher-rank principal's readback of one operation changed across the (mutating) probe. */
function witnessP2(c: LeadCandidate, probe: LeadHostExchange): LeadWitness | null {
  const tenant = norm(probe.actorTenant),
    actorRank = rank(probe.actorRole),
    pSeq = probe.seq
  if (!tenant || pSeq === null || READ_METHODS.has(probe.method.trim().toUpperCase())) return null
  const reads = c.exchanges.filter(
    e =>
      isLiveSuccess(e, 'readback') &&
      e.origin === probe.origin &&
      e.seq !== null &&
      norm(e.actorTenant) === tenant &&
      rank(e.actorRole) > actorRank &&
      !!e.stateDigest,
  )
  for (const before of reads.filter(e => e.seq! < pSeq)) {
    const after = reads.find(
      e =>
        e.seq! > pSeq &&
        e.operationKey === before.operationKey &&
        norm(e.actorPersona) === norm(before.actorPersona) &&
        e.stateDigest !== before.stateDigest,
    )
    if (after)
      return {
        kind: 'P2_higher_principal_mutation',
        exchangeIds: [before.exchangeId, probe.exchangeId, after.exchangeId],
      }
  }
  return null
}

/** P3: a static guard asymmetry on the same operation requires roles all ranked above the probe actor. */
function p3Guard(c: LeadCandidate, probe: LeadHostExchange): LeadStaticGuardAsymmetry | undefined {
  const actorRank = rank(probe.actorRole)
  return (c.staticGuards ?? []).find(
    g =>
      g.operationKey === c.operationKey &&
      g.requiredRoles.length > 0 &&
      g.requiredRoles.every(r => rank(r) >= 0 && rank(r) > actorRank),
  )
}
function witnessP3(c: LeadCandidate, probe: LeadHostExchange): LeadWitness | null {
  return p3Guard(c, probe)
    ? { kind: 'P3_static_guard_asymmetry', exchangeIds: [probe.exchangeId] }
    : null
}

function premiseEffect(c: LeadCandidate, snapshot: KernelInputSnapshotV1): HostRoleEffect | null {
  if (c.hostEffect) return c.hostEffect
  const prior = snapshot.policyPremise
  return prior?.kind === 'role_defining_mutation'
    ? { effectKind: prior.effectKind, changedField: prior.changedField }
    : null
}

function admitPremiseGap(c: LeadCandidate, probe: LeadHostExchange): LeadWitness[] | string {
  const snapshot = c.kernelSnapshot
  if (!snapshot) return 'premise_snapshot_missing'
  if (snapshot.claims.probe !== probe.exchangeId) return 'premise_snapshot_probe_mismatch'
  const effect = premiseEffect(c, snapshot)
  // `premise_gap` means the kernel rejected the recorded premise, so a malformed citation that merely CLAIMED
  // `hostVerified` (invalid whitebox guard / schema / effect field) must not block the host-bound substitution.
  const prior = snapshot.policyPremise
  const rejected = prior
    ? { ...snapshot, policyPremise: { ...prior, hostVerified: false } }
    : snapshot
  const w = [witnessP1(c, probe), witnessP2(c, probe), witnessP3(c, probe)].filter(
    (x): x is LeadWitness => x !== null,
  )
  const edited = effect ? bindHostRolePremise(rejected, () => effect)?.policyPremise : null
  // Read probes carry no role-defining effect: derive the counterfactual premise from the P3/P1 witness instead.
  const premise = edited ?? (effect ? null : witnessedReadPremise(c, probe, snapshot))
  if (!premise) return 'premise_unsubstitutable'
  if (!evaluateCounterfactualPremiseKernel(snapshot, premise).confirmed)
    return 'counterfactual_not_confirmed'
  return w.length > 0 ? w : 'no_independent_witness'
}

/** Probe operation key exactly as the kernel derives it (`buildOracleFactGraph`). */
function kernelOperationKey(s: KernelInputSnapshotV1): string | null {
  const p = hydrateIntraTenantRbacInput(s).probeExchange
  return buildOracleFactGraph([p]).exchangesById.get(oracleFactId(p))?.operationKey ?? null
}

/**
 * Counterfactual target-scope `whitebox_guard` premise for a READ probe, bound to an independent host witness:
 * P3 (static guard asymmetry -> its lowest required role) or P1 (same-tenant lower-role 403 -> lowest recorded role
 * above the actor). Never a verdict: the UNCHANGED kernel must still confirm probe, controls, and tenancy with it.
 */
function witnessedReadPremise(
  c: LeadCandidate,
  probe: LeadHostExchange,
  s: KernelInputSnapshotV1,
): IntraTenantRolePremise | null {
  if (!READ_METHODS.has(probe.method.trim().toUpperCase())) return null
  const snapProbe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const operationKey = kernelOperationKey(s)
  if (!snapProbe || !READ_METHODS.has(snapProbe.method.trim().toUpperCase()) || !operationKey)
    return null
  const actorRank = rank(probe.actorRole),
    tenant = norm(probe.actorTenant)
  const lowestAbove = (roles: readonly (string | null | undefined)[]): string | undefined =>
    roles
      .map(r => norm(r))
      .filter(r => r && rank(r) >= 0 && rank(r) > actorRank)
      .sort((a, b) => rank(a) - rank(b))[0]
  const p3 = p3Guard(c, probe),
    p1 = p3 ? null : witnessP1(c, probe)
  const via = p3 ? 'P3_static_guard_asymmetry' : p1 ? 'P1_lower_role_denied' : null
  const requiredRole = p3
    ? lowestAbove(p3.requiredRoles)
    : p1
      ? lowestAbove([
          ...s.facts.filter(f => norm(f.actorTenant) === tenant).map(f => f.actorRole),
          ...s.personas.map(p => p.role),
        ])
      : undefined
  if (!via || !requiredRole) return null
  return {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey,
    requiredRole,
    file: `host-witness:${via}`,
    line: 1,
    symbol: p1?.exchangeIds[1] ?? probe.exchangeId,
    guardPattern: requiredRole,
    scope: 'target',
  }
}

function admitCustody(c: LeadCandidate, probe: LeadHostExchange): LeadWitness[] | string {
  const custody = c.custody,
    entity = custody?.entity
  if (!custody || !entity || !entity.resourceId) return 'custody_evidence_missing'
  const tenant = norm(probe.actorTenant)
  if (!tenant || !norm(entity.tenant) || tenant === norm(entity.tenant))
    return 'custody_not_cross_tenant'
  if (norm(entity.ownerPersona) === norm(probe.actorPersona)) return 'custody_not_victim_owned'
  if (probe.objectRef !== entity.resourceId) return 'custody_object_unbound'
  if (custody.attackerBaselineResourceIds.includes(entity.resourceId))
    return 'custody_in_attacker_baseline'
  const anon = anonDenial(c, probe.origin, probe.operationKey)
  const indep = custody.independentWitnessExchangeId
    ? c.exchanges.find(
        e =>
          e.exchangeId === custody.independentWitnessExchangeId &&
          e.wireSent &&
          e.exchangeId !== probe.exchangeId,
      )
    : undefined
  const second = anon ?? indep
  if (!second) return 'custody_anon_not_denied'
  return [{ kind: 'W1_cross_tenant_custody', exchangeIds: [probe.exchangeId, second.exchangeId] }]
}

function admitSafetyBlocked(c: LeadCandidate, blocked: LeadHostExchange): LeadWitness[] | string {
  const sibling = c.exchanges.find(
    e =>
      isLiveSuccess(e, 'sibling') &&
      e.origin === c.origin &&
      e.operationKey !== c.operationKey &&
      norm(e.actorTenant) === norm(blocked.actorTenant),
  )
  if (!sibling) return 'safety_sibling_missing'
  const anon = anonDenial(c, sibling.origin, sibling.operationKey)
  if (!anon) return 'safety_sibling_anon_not_denied'
  const w = [witnessP1(c, blocked), witnessP3(c, blocked)].filter(
    (x): x is LeadWitness => x !== null,
  )
  if (w.length === 0) return 'no_independent_witness'
  return [
    { kind: 'W3_safety_blocked_sibling', exchangeIds: [sibling.exchangeId, anon.exchangeId] },
    ...w,
  ]
}

function admitUnclassified(c: LeadCandidate, probe: LeadHostExchange): LeadWitness[] | string {
  if (!anonDenial(c, probe.origin, probe.operationKey)) return 'anon_not_denied'
  const w = [witnessP1(c, probe), witnessP2(c, probe), witnessP3(c, probe)].filter(
    (x): x is LeadWitness => x !== null,
  )
  return w.length > 0 ? w : 'no_independent_witness'
}

/** Classes an anonymous (CWE-306) probe may enter: the kernel could not seed or classify the unauthenticated claim. */
const UNAUTH_ADMIT_CLASSES: ReadonlySet<LeadRejectClass> = new Set([
  'unseedable_custody',
  'taxonomy_unclassified',
])

/** Path template of a host-derived `METHOD /path[#opId]` operation key. */
const opPath = (operationKey: string): string =>
  (operationKey.slice(operationKey.indexOf(' ') + 1).split('#')[0] ?? '').replace(/\/+$/, '')

/**
 * Sibling auth guard: a host-recorded anonymous 401/403 READ of the probed resource family (the probe's own path
 * under another operation, or its parent collection). A guarded create route alone never qualifies: public content
 * (blog posts, catalogs) is routinely written behind auth yet read anonymously.
 */
function siblingAnonGuard(c: LeadCandidate, probe: LeadHostExchange): LeadHostExchange | undefined {
  const path = opPath(probe.operationKey),
    family = new Set([path, path.slice(0, Math.max(0, path.lastIndexOf('/')))].filter(Boolean))
  return c.exchanges.find(
    e =>
      e.isAnonymous &&
      e.wireSent &&
      (e.status === 401 || e.status === 403) &&
      READ_METHODS.has(e.method.trim().toUpperCase()) &&
      e.origin === probe.origin &&
      e.operationKey !== probe.operationKey &&
      family.has(opPath(e.operationKey)),
  )
}

/** CWE-306 witness: live anonymous 2xx probe, sibling auth guard, and private custody (read) or auth baseline (write). */
function admitUnauthenticated(c: LeadCandidate, probe: LeadHostExchange): LeadWitness[] | string {
  if (
    !probe.wireSent ||
    !is2xx(probe.status) ||
    probe.spaCatchall === true ||
    probe.controlMatched === true
  ) {
    return 'probe_not_live_2xx'
  }
  const guard = siblingAnonGuard(c, probe)
  if (!guard) return 'unauth_sibling_guard_missing'
  const isRead = READ_METHODS.has(probe.method.trim().toUpperCase())
  let backing: LeadHostExchange | undefined
  if (isRead) {
    const entity = c.custody?.entity
    if (!entity?.resourceId || !norm(entity.ownerPersona) || !norm(entity.tenant))
      return 'unauth_private_custody_missing'
    if (probe.objectRef !== entity.resourceId) return 'custody_object_unbound'
  } else {
    backing = c.exchanges.find(
      e =>
        e.exchangeId !== probe.exchangeId &&
        e.wireSent &&
        !e.isAnonymous &&
        is2xx(e.status) &&
        e.spaCatchall !== true &&
        sameOp(e, probe.origin, probe.operationKey),
    )
    if (!backing) return 'unauth_auth_baseline_missing'
  }
  return [
    {
      kind: 'W4_unauthenticated_exposure',
      exchangeIds: [probe.exchangeId, guard.exchangeId, ...(backing ? [backing.exchangeId] : [])],
    },
  ]
}

const probeOf = (c: LeadCandidate): LeadHostExchange | undefined =>
  c.probeExchangeId ? c.exchanges.find(e => e.exchangeId === c.probeExchangeId) : undefined

/** Lattice class of a candidate, with the same-object anonymous-denial witness context bound from host exchanges. */
export function classifyLeadCandidate(c: LeadCandidate): LeadRejectClass {
  const probe = probeOf(c)
  const anonSameObject =
    !!probe?.objectRef && !!anonDenial(c, c.origin, c.operationKey, probe.objectRef)
  return classifyKernelRejectCode(c.reasonCode, { anonDeniedOnSameObject: anonSameObject })
}

/** Pure, fail-closed admission decision for one rejected attempt. */
export function evaluateLeadAdmission(input: LeadAdmissionInput): LeadAdmissionDecision {
  const c = input.candidate
  const probe = probeOf(c)
  const cls = classifyLeadCandidate(c)
  if (isHardDropRejectClass(cls)) return drop(cls, 'hard_drop_reject_class')
  if (input.confirmedOperationKeys.has(confirmedOperationKeyOf(c.origin, c.operationKey))) {
    return drop(cls, 'operation_already_confirmed')
  }
  if (
    !probe ||
    probe.kind !== 'probe' ||
    !sameOp(probe, c.origin, c.operationKey) ||
    (probe.isAnonymous && !UNAUTH_ADMIT_CLASSES.has(cls))
  ) {
    return drop(cls, 'host_probe_missing')
  }
  const admitClass = cls as LeadAdmitClass
  let witnesses: LeadWitness[] | string
  if (probe.isAnonymous) {
    witnesses = admitUnauthenticated(c, probe)
  } else if (admitClass === 'safety_blocked_destructive') {
    witnesses = probe.wireSent ? 'safety_probe_was_sent' : admitSafetyBlocked(c, probe)
  } else if (!isLiveSuccess(probe, 'probe')) {
    witnesses = 'probe_not_live_2xx'
  } else if (admitClass === 'premise_gap') {
    witnesses = admitPremiseGap(c, probe)
  } else if (admitClass === 'unseedable_custody') {
    witnesses = admitCustody(c, probe)
  } else {
    witnesses = admitUnclassified(c, probe)
  }
  if (typeof witnesses === 'string') return drop(cls, witnesses)
  const lead = mintVerificationLead({
    admitClass,
    origin: c.origin,
    operationKey: c.operationKey,
    family: c.family,
    oracle: c.oracle,
    reasonCode: c.reasonCode,
    probeExchangeId: probe.exchangeId,
    witnesses,
  })
  return { admitted: true, rejectClass: admitClass, lead }
}
