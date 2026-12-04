/**
 * C3-P1 Offline Counterfactual Kernel Diffing (diagnostic-only; `scripts/kovo-why.ts`).
 *
 * Given rejected Kernel-Input Snapshots, applies a typed lattice of single- and pair-edit counterfactual transforms
 * to the CAPTURED INPUT and re-evaluates each variant against the UNCHANGED confirmation kernel (`createKernel()`
 * facade, imported read-only). An edit set "unlocks" a snapshot when the kernel confirms the edited input; pair
 * unlocks are counted only when neither member unlocks alone (minimal explanations). Every unlock also yields
 * rejecting bypass-pin candidates (the variant with one edit dropped must stay `confirmed: false`), which feed the
 * R3-05 FP corpus.
 *
 * STRICT ISOLATION INVARIANT: this module answers "what host capability would have converted this attempt?". It never
 * produces a verdict, finding, or receipt, and must never be imported by `src/server/kernel/**`,
 * `src/server/verify/replay/**`, `src/server/orchestration/**`, or any production emitter (static guard in
 * `tests/v11-kis-counterfactual-kovo-why.test.ts`). Pure, synchronous, `$0`, no I/O.
 */
import { createKernel } from '../../kernel/index.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import {
  hydrateFlowCanaryInput, hydrateIntraTenantRbacInput, hydrateTenancyCanaryInput, kernelFamilyOf,
  type KernelInputSnapshotV1, type KisCanary, type KisClaims, type KisFact, type KisKernelResult,
} from '../replay/kernel-input-snapshot.ts'

export const COUNTERFACTUAL_EDITS = [
  'backfillTenantRef', 'stripEnvelopeHeaders', 'freshPass2Canary', 'bindHostRolePremise', 'supplyPrivilegedControl',
] as const
export type CounterfactualEdit = typeof COUNTERFACTUAL_EDITS[number]

export interface CounterfactualBypassPin {
  readonly editSet: readonly CounterfactualEdit[]
  readonly droppedEdit: CounterfactualEdit
  readonly expectedConfirmed: false
}
export interface CounterfactualUnlockSummary {
  readonly editSet: readonly CounterfactualEdit[]
  readonly unlockedCount: number
  readonly totalRejected: number
  readonly sampleOpIds: readonly string[]
  readonly byOriginalReason: Readonly<Record<string, number>>
  readonly candidateBypassPins: readonly CounterfactualBypassPin[]
}
export interface CounterfactualStats {
  readonly totalRejected: number
  /** Rejected snapshots no single/pair edit converts (genuine rejections or capabilities outside the lattice). */
  readonly unexplained: number
  /** Oracles with no offline hydrator (counted, never guessed). */
  readonly unsupported: number
  /** Unchanged replay disagrees with the recorded reason (kernel drifted since capture). */
  readonly replayDrift: number
  /** Unchanged replay now CONFIRMS (kernel drifted since capture; excluded from unlock analysis). */
  readonly nowConfirmed: number
  readonly kernelEvaluations: number
  readonly elapsedMs: number
}
export interface KisRejectTuple {
  readonly oracle: string
  readonly opId: string
  readonly failedStage: string
  readonly reasonCode: string
  readonly count: number
}

/** Legacy (no-KIS) remediation hints: reason code -> lattice edit most likely to convert it. Heuristic, never kernel-verified. */
export const REASON_REMEDIATION_HINTS: Readonly<Record<string, CounterfactualEdit>> = Object.freeze({
  tenant_missing: 'backfillTenantRef', invalid_tenant_attribution: 'backfillTenantRef', invalid_actor_attribution: 'backfillTenantRef',
  missing_target_tenant_binding: 'backfillTenantRef', seed_principal_mismatch: 'backfillTenantRef',
  anon_target_mismatch: 'stripEnvelopeHeaders',
  victim_setup_exchange_id_mismatch: 'freshPass2Canary', victim_mint_unbound: 'freshPass2Canary', victim_mint_exchange_missing: 'freshPass2Canary',
  missing_victim_setup_exchange: 'freshPass2Canary', seq_order: 'freshPass2Canary', seed_lacks_canary: 'freshPass2Canary',
  missing_role_restriction_premise: 'bindHostRolePremise', unverified_role_restriction_premise: 'bindHostRolePremise',
  premise_operation_mismatch: 'bindHostRolePremise', cross_tenant_denial_not_role_premise: 'bindHostRolePremise',
  missing_privileged_control: 'supplyPrivilegedControl', invalid_privileged_control: 'supplyPrivilegedControl',
  privileged_control_not_before_readback: 'supplyPrivilegedControl',
})

// ------------------------------------------------------------------------------------------------
// Kernel evaluation (unchanged kernel, read-only)
// ------------------------------------------------------------------------------------------------

const kernel = createKernel()

/** Re-evaluate a snapshot's kernel input; `null` when its oracle has no offline hydrator. */
export function evaluateSnapshot(s: KernelInputSnapshotV1): KisKernelResult | null {
  const family = kernelFamilyOf(s.oracle)
  if (family === 'flow_canary') {
    const v = kernel.evaluateFlowCanary(hydrateFlowCanaryInput(s))
    return { confirmed: v.confirmed, reasonCode: v.reasonCode, rejectedBy: v.rejectedBy, reason: v.reason, missingFact: v.missingFact }
  }
  if (family === 'tenancy_canary') {
    const v = kernel.evaluateTenancyCanary(hydrateTenancyCanaryInput(s))
    return { confirmed: v.confirmed, reasonCode: v.rejectedBy, rejectedBy: v.rejectedBy, reason: v.reason }
  }
  if (family === 'access_control') {
    const v = kernel.evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(s))
    return { confirmed: v.confirmed, reasonCode: v.rejectedBy, rejectedBy: v.rejectedBy, reason: v.reason }
  }
  return null
}

// ------------------------------------------------------------------------------------------------
// Edit lattice (each edit: snapshot -> edited snapshot, or `null` when inapplicable / no-op)
// ------------------------------------------------------------------------------------------------

const ANON_HANDLES: ReadonlySet<string> = new Set(['anon', 'anonymous'])
const ENVELOPE_HEADER_RE = /^(?:origin|referer|cookie|authorization|content-length|x-csrf-[a-z0-9-]*)$/i
const TENANT_PREFIXED_HANDLE_RE = /^([a-z0-9][a-z0-9_.-]*):[a-z0-9_.-]+$/i
const EFFECT_HINTS: ReadonlyArray<readonly [RoleDefiningEffect, RegExp]> = [
  ['api_key_rotation', /(?:key|token|secret|credential|rotat)/i], ['role_change', /role/i],
  ['billing_change', /(?:plan|billing|invoice|payment|subscription|seat)/i], ['sso_config_change', /(?:sso|saml|oidc|idp)/i],
  ['owner_invite_or_remove', /(?:owner|member|collaborat|invite|membership)/i],
]
type RoleDefiningEffect = 'role_change' | 'owner_invite_or_remove' | 'billing_change' | 'org_delete' | 'sso_config_change' | 'api_key_rotation'

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const is2xx = (status: number): boolean => status >= 200 && status <= 299
const isAnonFact = (f: KisFact): boolean => f.isAnonymous === true || !norm(f.actorPersona) || ANON_HANDLES.has(norm(f.actorPersona))
const bodyText = (v: unknown): string => (typeof v === 'string' ? v : v === undefined ? '' : JSON.stringify(v))
const requestCarries = (f: KisFact, c: string): boolean => f.path.includes(c) || bodyText(f.requestBody).includes(c)
const responseCarries = (f: KisFact, c: string): boolean => (f.responseBody ?? '').includes(c) || bodyText(f.responseJson).includes(c)
const latestFirst = (a: KisFact, b: KisFact): number => (b.seq ?? -1) - (a.seq ?? -1)
const withClaims = (s: KernelInputSnapshotV1, claims: Partial<KisClaims>): KernelInputSnapshotV1 => ({ ...s, claims: { ...s.claims, ...claims } })
const factOf = (s: KernelInputSnapshotV1, id: string | null | undefined): KisFact | undefined =>
  (id ? s.facts.find(f => f.exchangeId === id) : undefined)

function tenantMap(s: KernelInputSnapshotV1): Map<string, string> {
  const out = new Map<string, string>()
  for (const p of s.personas) if (p.tenantRef && norm(p.tenantRef)) out.set(norm(p.handle), p.tenantRef)
  for (const f of s.facts) if (f.actorPersona && f.actorTenant && !out.has(norm(f.actorPersona))) out.set(norm(f.actorPersona), f.actorTenant)
  for (const c of s.canaries) if (c.ownerTenant && !out.has(norm(c.ownerPersona))) out.set(norm(c.ownerPersona), c.ownerTenant)
  return out
}
function inferTenant(map: Map<string, string>, persona: string | null): string | null {
  if (!persona || ANON_HANDLES.has(norm(persona))) return null
  return map.get(norm(persona)) ?? TENANT_PREFIXED_HANDLE_RE.exec(persona.trim())?.[1] ?? null
}

/** Populate missing fact/mint tenant attribution (and an absent RBAC target-tenant binding) from the inferred tenant map. */
function backfillTenantRef(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const map = tenantMap(s)
  let changed = false
  const facts = s.facts.map(f => {
    if (f.actorTenant || isAnonFact(f)) return f
    const t = inferTenant(map, f.actorPersona)
    if (!t) return f
    changed = true
    return { ...f, actorTenant: t }
  })
  const canaries = s.canaries.map((c): KisCanary => {
    if (c.ownerTenant) return c
    const t = inferTenant(map, c.ownerPersona)
    if (!t) return c
    changed = true
    return { ...c, ownerTenant: t }
  })
  const personas = s.personas.map(p => {
    if (p.tenantRef) return p
    const t = inferTenant(map, p.handle)
    if (!t) return p
    changed = true
    return { ...p, tenantRef: t }
  })
  let claims = s.claims
  if (kernelFamilyOf(s.oracle) === 'access_control' && !claims.targetTenant) {
    const probe = facts.find(f => f.exchangeId === claims.probe)
    if (probe?.actorTenant) { claims = { ...claims, targetTenant: probe.actorTenant }; changed = true }
  }
  return changed ? { ...s, facts, canaries, personas, claims } : null
}

/** Drop broker-injected envelope headers (origin/referer/cookie/authorization/content-length/x-csrf-*) before matching. */
function stripEnvelopeHeaders(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  let changed = false
  const facts = s.facts.map(f => {
    if (!f.requestHeaders) return f
    const kept = Object.entries(f.requestHeaders).filter(([k]) => !ENVELOPE_HEADER_RE.test(k))
    if (kept.length === Object.keys(f.requestHeaders).length) return f
    changed = true
    return { ...f, requestHeaders: Object.fromEntries(kept) }
  })
  return changed ? { ...s, facts } : null
}

/** Rebind the victim canary mint/anchor to the latest pass-2 victim exchange that actually carries it (pre-probe). */
function freshPass2Canary(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const c = s.claims.victimCanary, family = kernelFamilyOf(s.oracle), probe = factOf(s, s.claims.probe)
  if (!c || !probe || probe.seq === null || family === 'access_control' || family === null) return null
  const mintIdx = s.canaries.findIndex(m => m.value === c && (family === 'flow_canary' || m.purpose === 'victim_seed' || m.purpose === 'victim_baseline_id'))
  if (mintIdx < 0) return null
  const mint = s.canaries[mintIdx]!, readLike = s.claims.mode === undefined || s.claims.mode === 'read'
  const victim = (f: KisFact) => !isAnonFact(f) && (norm(f.actorPersona) === norm(mint.ownerPersona))
  const carries = (f: KisFact) => requestCarries(f, c) || (family === 'tenancy_canary' && readLike && responseCarries(f, c))
  const seed = s.facts.filter(f => f.exchangeId !== probe.exchangeId && victim(f) && f.seq !== null && f.seq < probe.seq! && is2xx(f.status)
    && carries(f)).sort(latestFirst)[0]
  if (!seed) return null
  const nextSeq = mint.mintedSeq === null || mint.mintedSeq >= seed.seq! ? Math.max(0, seed.seq! - 1) : mint.mintedSeq
  const mintedIn = family === 'flow_canary' ? mint.mintedInExchangeId : seed.exchangeId
  const nextMint: KisCanary = { ...mint, mintedInExchangeId: mintedIn, mintedSeq: family === 'flow_canary' ? nextSeq : seed.seq }
  const anchorShouldMove = family === 'flow_canary' || readLike
  const claims: Partial<KisClaims> = anchorShouldMove ? { anchor: seed.exchangeId } : {}
  const transcript = s.claims.transcript
  if (!anchorShouldMove && transcript !== null && seed.exchangeId !== s.claims.anchor && !transcript.includes(seed.exchangeId)) {
    Object.assign(claims, { transcript: [...transcript, seed.exchangeId] })
  }
  const sameMint = nextMint.mintedInExchangeId === mint.mintedInExchangeId && nextMint.mintedSeq === mint.mintedSeq
  if (sameMint && (claims.anchor === undefined || claims.anchor === s.claims.anchor) && claims.transcript === undefined) return null
  const canaries = s.canaries.map((m, i) => (i === mintIdx ? nextMint : m))
  return withClaims({ ...s, canaries }, claims)
}

/** Probe operation key exactly as the kernel derives it (`buildOracleFactGraph`). */
function kernelOperationKey(s: KernelInputSnapshotV1): string | null {
  const probe = hydrateIntraTenantRbacInput(s).probeExchange
  return buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))?.operationKey ?? null
}
function inferEffect(probe: KisFact): { effectKind: RoleDefiningEffect; changedField: string } | null {
  const fields = [...(probe.requestBody && typeof probe.requestBody === 'object' ? Object.keys(probe.requestBody as object) : []),
    ...(probe.path.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)]
  for (const [effectKind, re] of EFFECT_HINTS) {
    const hit = fields.find(f => re.test(f))
    if (hit) return { effectKind, changedField: hit }
  }
  return null
}

/** Attach a host-attested, operation-bound `role_defining_mutation` premise when the attempt lacked a verified one. */
function bindHostRolePremise(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const probe = factOf(s, s.claims.probe)
  if (kernelFamilyOf(s.oracle) !== 'access_control' || !probe || /^(?:GET|HEAD|OPTIONS)$/i.test(probe.method)) return null
  const operationKey = kernelOperationKey(s), prior = s.policyPremise
  if (!operationKey || (prior && prior.hostVerified === true && prior.operationKey === operationKey)) return null
  const actorRank = intraTenantRoleRank(probe.actorRole), tenant = norm(probe.actorTenant)
  const superior = [...s.facts.filter(f => norm(f.actorTenant) === tenant).map(f => f.actorRole ?? ''), ...s.personas.map(p => p.role ?? '')]
    .filter(r => intraTenantRoleRank(r) > actorRank).sort((a, b) => intraTenantRoleRank(b) - intraTenantRoleRank(a))[0]
  const requiredRole = prior?.requiredRole ?? superior
  const effect = inferEffect(probe)
  if (!requiredRole || !effect) return null
  return { ...s, policyPremise: { kind: 'role_defining_mutation', hostVerified: true, operationKey, requiredRole, ...effect } }
}

/** Pair an existing pre-probe, same-target, higher-role same-tenant 2xx exchange as the privileged control. */
function supplyPrivilegedControl(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const probe = factOf(s, s.claims.probe)
  if (kernelFamilyOf(s.oracle) !== 'access_control' || !probe || probe.seq === null) return null
  const current = factOf(s, s.claims.privilegedControl)
  const before = factOf(s, s.claims.capabilityUnlockBefore) ?? factOf(s, s.claims.before)
  const ceiling = Math.min(probe.seq, before?.seq ?? Number.POSITIVE_INFINITY)
  const required = s.policyPremise?.requiredRole, actorRank = intraTenantRoleRank(probe.actorRole)
  const pick = s.facts.filter(f => f.exchangeId !== probe.exchangeId && f.exchangeId !== current?.exchangeId && !isAnonFact(f)
    && norm(f.actorTenant) === norm(probe.actorTenant) && norm(f.actorPersona) !== norm(probe.actorPersona)
    && (required ? norm(f.actorRole) === norm(required) || intraTenantRoleRank(f.actorRole) >= intraTenantRoleRank(required)
      : intraTenantRoleRank(f.actorRole) > actorRank)
    && f.method.toUpperCase() === probe.method.toUpperCase() && f.path === probe.path && is2xx(f.status)
    && f.seq !== null && f.seq < ceiling).sort(latestFirst)[0]
  return pick ? withClaims(s, { privilegedControl: pick.exchangeId }) : null
}

const EDIT_FNS: Readonly<Record<CounterfactualEdit, (s: KernelInputSnapshotV1) => KernelInputSnapshotV1 | null>> = {
  backfillTenantRef, stripEnvelopeHeaders, freshPass2Canary, bindHostRolePremise, supplyPrivilegedControl,
}

/** Apply edits in canonical lattice order; `null` when ANY edit is inapplicable (the set is then not a real variant). */
export function applyCounterfactualEdits(s: KernelInputSnapshotV1, edits: readonly CounterfactualEdit[]): KernelInputSnapshotV1 | null {
  let cur: KernelInputSnapshotV1 | null = s
  for (const e of COUNTERFACTUAL_EDITS) {
    if (!edits.includes(e) || cur === null) continue
    cur = EDIT_FNS[e](cur)
  }
  return cur
}

// ------------------------------------------------------------------------------------------------
// Solver
// ------------------------------------------------------------------------------------------------

const SAMPLE_OP_IDS = 5
const PAIRS: ReadonlyArray<readonly [CounterfactualEdit, CounterfactualEdit]> = COUNTERFACTUAL_EDITS.flatMap((a, i) =>
  COUNTERFACTUAL_EDITS.slice(i + 1).map(b => [a, b] as const))

interface Bucket { editSet: CounterfactualEdit[]; unlocked: number; ops: Set<string>; reasons: Map<string, number>; pins: Map<string, CounterfactualBypassPin> }

/**
 * Ranked minimal unlock explanations for the rejected snapshots (unlockedCount desc, smaller edit sets first).
 * `onStats` receives the run accounting (unexplained / unsupported / replay drift / kernel evaluations / elapsed).
 */
export function analyzeCounterfactuals(
  snapshots: readonly KernelInputSnapshotV1[], onStats?: (stats: CounterfactualStats) => void,
): CounterfactualUnlockSummary[] {
  const t0 = performance.now()
  const buckets = new Map<string, Bucket>()
  let totalRejected = 0, unexplained = 0, unsupported = 0, replayDrift = 0, nowConfirmed = 0, evals = 0
  const evalOnce = (v: KernelInputSnapshotV1): KisKernelResult | null => { evals++; return evaluateSnapshot(v) }
  const record = (editSet: CounterfactualEdit[], s: KernelInputSnapshotV1, pins: CounterfactualBypassPin[]) => {
    const key = editSet.join('+')
    const b = buckets.get(key) ?? { editSet, unlocked: 0, ops: new Set<string>(), reasons: new Map<string, number>(), pins: new Map() }
    buckets.set(key, b)
    b.unlocked++
    if (s.opId && b.ops.size < SAMPLE_OP_IDS) b.ops.add(s.opId)
    const reason = s.reasonCode ?? 'unknown'
    b.reasons.set(reason, (b.reasons.get(reason) ?? 0) + 1)
    for (const p of pins) b.pins.set(`${p.editSet.join('+')}-${p.droppedEdit}`, p)
  }
  for (const s of snapshots) {
    if (s.outcome !== 'rejected') continue
    totalRejected++
    const base = evalOnce(s)
    if (base === null) { unsupported++; continue }
    if (base.confirmed) { nowConfirmed++; continue }
    if (base.reasonCode !== s.reasonCode) replayDrift++
    const singles = new Map<CounterfactualEdit, boolean>()
    for (const e of COUNTERFACTUAL_EDITS) {
      const v = applyCounterfactualEdits(s, [e])
      const ok = v !== null && evalOnce(v)?.confirmed === true
      singles.set(e, ok)
      if (ok) record([e], s, [{ editSet: [e], droppedEdit: e, expectedConfirmed: false }])
    }
    let explained = [...singles.values()].some(Boolean)
    for (const [a, b] of PAIRS) {
      if (singles.get(a) || singles.get(b)) continue
      const v = applyCounterfactualEdits(s, [a, b])
      if (v === null || evalOnce(v)?.confirmed !== true) continue
      explained = true
      // Minimality already proves each single-edit variant rejects (both singles were evaluated above).
      record([a, b], s, [{ editSet: [a, b], droppedEdit: a, expectedConfirmed: false }, { editSet: [a, b], droppedEdit: b, expectedConfirmed: false }])
    }
    if (!explained) unexplained++
  }
  const summaries = [...buckets.values()].map((b): CounterfactualUnlockSummary => ({
    editSet: b.editSet, unlockedCount: b.unlocked, totalRejected, sampleOpIds: [...b.ops].sort(),
    byOriginalReason: Object.fromEntries([...b.reasons].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))),
    candidateBypassPins: [...b.pins.values()],
  })).sort((x, y) => y.unlockedCount - x.unlockedCount || x.editSet.length - y.editSet.length
    || (x.editSet.join('+') < y.editSet.join('+') ? -1 : 1))
  onStats?.({
    totalRejected, unexplained, unsupported, replayDrift, nowConfirmed, kernelEvaluations: evals,
    elapsedMs: Math.round((performance.now() - t0) * 100) / 100,
  })
  return summaries
}

/** Secret-free `{ oracle, opId, failedStage, reasonCode, count }` histogram of rejected snapshots (count desc). */
export function rejectTuplesFromSnapshots(snapshots: readonly KernelInputSnapshotV1[]): KisRejectTuple[] {
  const counts = new Map<string, KisRejectTuple>()
  for (const s of snapshots) {
    if (s.outcome !== 'rejected') continue
    const t = { oracle: s.oracle, opId: s.opId ?? 'unknown', failedStage: s.failedStage ?? 'unknown', reasonCode: s.reasonCode ?? 'unknown' }
    const key = `${t.oracle}|${t.opId}|${t.failedStage}|${t.reasonCode}`
    counts.set(key, { ...t, count: (counts.get(key)?.count ?? 0) + 1 })
  }
  return [...counts.values()].sort((a, b) => b.count - a.count || (a.reasonCode < b.reasonCode ? -1 : 1))
}
