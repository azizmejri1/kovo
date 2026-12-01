/**
 * Invariant 2 — Before/After State Transition Witness (V9-C1 formal confirmation microkernel).
 *
 * An unauthorized state-mutation claim confirms only with a host-observed witness that the target state actually
 * transitioned, paired with a legitimate denied control on the same route/origin:
 *
 *   - `verifyStateTransitionWitness`: `state_transition_binding` edge witness — a state-mutating `fromHop` exchange
 *     followed by a dependent `toHop` exchange on the same entity, plus a clean-session ablation control (denied
 *     401/403/404/409/412/422 on the same origin, route family, and credential; never a hop exchange, a dirty session,
 *     a 5xx, a pre-creation 404, or a foreign capability credential).
 *   - `verifyReadOnlyStateTransitionGuard`: bogus read-only `GET -> GET` transitions fail closed.
 *   - `selectVerifiedPostMutationReadback` / `isZeroDeltaPostMutationReadback` / `hasBracketingBaselineDelta`:
 *     pre-mutation baseline vs. post-mutation readback on an independent (non-terminal) exchange with a verified,
 *     non-zero persisted delta.
 *   - `isDistinctCrossRouteExportReadback`: a readback on a different origin / top-level resource family is an
 *     undeclared downstream hop, never a same-resource readback of hop 1.
 *   - `evaluateStateWitnessInvariant`: the invariant verdict for the composite terminal gate.
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { CausalEdgeBinding, HostTranscriptEntry } from '../../composite-receipt.ts'
import { stepReadsState } from '../../oracle-invariants.ts'
import { evaluateOriginParity, findPreMutationDeniedControl, hasDeniedControlFor, isPreCreationNonexistenceControl, normalizeGuardPath, originsAgree, readbackStateFingerprint } from '../../v8-oracle-families.ts'
import { canonicalNonAuthQuery, cleanExactPath, entryMatchesEntity, selectStateTransitionPair, type HydratableEntry } from '../../v8-oracle-hydrate.ts'

const ABLATION_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const SEG_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const is2xx = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300
const isOk = is2xx
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim() : '')
const normKey = (v: string | null | undefined): string => normStr(v).toLowerCase()
const guardActorOf = (e: HydratableEntry): string | null => e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)

// --- state_transition_binding witness -----------------------------------------------------------------------------

/** A causal hop as seen by the state-transition witness. */
export interface StateTransitionHopView { readonly hopId: string; readonly exchangeIds: readonly string[] }
/** Host-derived identity helpers injected by the composite verifier (capability lineage + canonical account aliases). */
export interface StateTransitionWitnessParams {
  readonly edge: Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }>
  readonly fromHop: StateTransitionHopView
  readonly toHop: StateTransitionHopView
  readonly termHopId: string
  readonly entriesById: ReadonlyMap<string, HostTranscriptEntry>
  readonly dagDerivedCaps: ReadonlySet<string>
  readonly actorOf: (e: HostTranscriptEntry) => string | null
  readonly probeTenantOf: (e: HostTranscriptEntry) => string | null
  readonly resolveCapActor: (cap: string) => string | null
  readonly isLoginCap: (cap: string) => boolean
  readonly sameCredIdentity: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly normRouteFam: (p: string | null | undefined, eid?: string) => string
}
export type StateTransitionWitness =
  | { readonly ok: true; readonly reason: string; readonly evidence: Record<string, unknown> }
  | { readonly ok: false; readonly reason: string }
const witnessFail = (reason: string): StateTransitionWitness => ({ ok: false, reason })
const witnessOk = (reason: string, evidence: Record<string, unknown>): StateTransitionWitness => ({ ok: true, reason, evidence })

/**
 * `state_transition_binding` witness: a monotonic, actor-continuous `fromHop -> toHop` pair on `edge.entityId` whose
 * dependency is proven by a passing clean-session ablation control, and whose `fromHop` genuinely mutates state.
 */
export function verifyStateTransitionWitness(p: StateTransitionWitnessParams): StateTransitionWitness {
  const { edge, fromHop, toHop, termHopId, entriesById, dagDerivedCaps, actorOf, probeTenantOf, resolveCapActor, isLoginCap, sameCredIdentity, sameAccount, normRouteFam } = p
  const hopEntries = (hop: StateTransitionHopView) => hop.exchangeIds.map(id => entriesById.get(id)!)
  const asExecEntries = (hop: StateTransitionHopView) => hopEntries(hop).map(e => (hop.hopId !== termHopId && e.step.arm === 'setup') ? { ...e, step: { ...e.step, arm: 'probe' as const } } : e)
  const hopDiag = (hop: StateTransitionHopView, side: string) => { const es = hopEntries(hop); return `[${side}Ok=0: exchanges=${es.length}, 2xx=${es.filter(e => is2xx(e.step.status)).length}, timestamped=${es.filter(e => isFiniteTs(e.timestampMs)).length}, entityMatch=${es.filter(e => entryMatchesEntity(e, edge.entityId)).length}]` }
  const sel = selectStateTransitionPair(edge.entityId, asExecEntries(fromHop), asExecEntries(toHop), dagDerivedCaps, { actorOf, probeTenantOf, entryMatchesEntity, anonActorRe: ANON_ACTOR_RE, resolveCapActor })
  if (!sel.ok) {
    if (sel.reason === 'non_monotonic') return witnessFail(`state_transition_binding on "${edge.entityId}" violated monotonic ordering (t_i > t_j).`)
    const side = sel.reason === 'missing_to' || sel.missingSide === 'to' ? 'to' : 'from', hop = side === 'to' ? toHop : fromHop
    return witnessFail(`${side}Hop "${hop.hopId}" has no succeeding exchange on "${edge.entityId}" ${hopDiag(hop, side)}${sel.reason === 'actor_discontinuity' ? ' [actor_discontinuity]' : ''}.`)
  }
  const pair = { from: entriesById.get(sel.from.exchangeId)!, to: entriesById.get(sel.to.exchangeId)! }, { logicalFallback } = sel, toRawActor = actorOf(pair.to), toAuth = Boolean(toRawActor && !ANON_ACTOR_RE.test(toRawActor)), toFam = normRouteFam(pair.to.step.route ?? pair.to.step.pathAndQuery, edge.entityId)
  const hopExSet = new Set([...fromHop.exchangeIds, ...toHop.exchangeIds])
  const toUsesNewCap = (pair.to.consumedCapabilities ?? []).some(c => dagDerivedCaps.has(c)) || (pair.to.cryptoAttestations ?? []).some(x => dagDerivedCaps.has(x.derivedFromCapabilityId)) || Boolean(toRawActor && dagDerivedCaps.has(toRawActor))
  // Sibling is untouched when no succeeding state-changing exchange on it precedes the ablation (missing timestamps count as touched).
  const touchedBefore = (eid: string, ab: HostTranscriptEntry) => [...entriesById.values()].some(e => e.exchangeId !== ab.exchangeId && is2xx(e.step.status) && !stepReadsState(e.step) && (!isFiniteTs(e.timestampMs) || !isFiniteTs(ab.timestampMs) || e.timestampMs <= ab.timestampMs) && entryMatchesEntity(e, eid))
  let validAblation: HostTranscriptEntry | null = null; const diags: string[] = []
  for (const abId of edge.ablationExchangeIds) {
    if (hopExSet.has(abId)) return witnessFail(`Ablation exchange "${abId}" cannot reuse a hop exchange [hop_exchange_reuse].`)
    const ab = entriesById.get(abId)!, st = ab.step.status, denied = typeof st === 'number' && ABLATION_DENIED_STATUSES.has(st)
    const ablParity = evaluateOriginParity(ab, pair.to); if (!ablParity.ok) { diags.push(`${abId}: ${ablParity.rejectedBy}`); continue }
    if (ab.cleanSession === false) return witnessFail(`Ablation exchange "${abId}" had cleanSession=false (session/entity already mutated); run the ablation control BEFORE Hop "${fromHop.hopId}" or on a fresh untouched sibling entity (pass entityId).`)
    if (typeof st === 'number' && st >= 500) return witnessFail(`Ablation exchange "${abId}" returned server error ${st} [status=5xx].`)
    if (is2xx(st) && (logicalFallback || ab.step.evidenceRole !== 'invariant_preserved')) {
      const pre = findPreMutationDeniedControl({ citedTwoXx: ab, mutationEx: pair.from, toEx: pair.to, entityId: edge.entityId, entriesById: entriesById, excludedIds: hopExSet, toUsesNewCap, normRouteFam, sameCredIdentity, isLoginCap, canonicalNonAuthQuery }); if (pre) { validAblation = pre; continue }; return witnessFail(`Ablation control "${abId}" succeeded (${st}) [status=2xx]; Hop j is not dependent on Hop i.`) }
    const labeled = ab.cleanSession === true && (ab.step.arm === 'control' || ab.replayAttempt === 'ablation_control')
    const sameRouteFam = Boolean(toFam) && normRouteFam(ab.step.route ?? ab.step.pathAndQuery, ab.entityId ?? edge.entityId) === toFam
    if (logicalFallback ? !sameRouteFam : (!entryMatchesEntity(ab, edge.entityId) && !sameRouteFam)) { diags.push(`${abId}: route_family_mismatch (entity and toHop route family "${toFam || 'none'}" unmatched)`); continue }
    if (!labeled) { // unlabeled clean-session denial: sound only before Hop i ran or on a host-bound untouched sibling; never 2xx/dirty/mutated
      const before = isFiniteTs(ab.timestampMs) && ab.timestampMs < pair.from.timestampMs!
      const sibling = Boolean(ab.entityId && ab.entityId.trim().toLowerCase() !== edge.entityId.trim().toLowerCase() && !touchedBefore(ab.entityId, ab))
      if (ab.cleanSession !== true || !denied || !(before || sibling)) { diags.push(`${abId}: unlabeled_control (cleanSession=${ab.cleanSession ?? 'unset'}, status=${st ?? 'null'}, beforeFromHop=${before}, untouchedSibling=${sibling}; pass role: "control")`); continue }
    }
    const sib404 = logicalFallback ? cleanExactPath(ab.step.pathAndQuery ?? ab.step.route ?? '') !== cleanExactPath(pair.to.step.pathAndQuery ?? pair.to.step.route ?? '') : !entryMatchesEntity(ab, edge.entityId); if (isPreCreationNonexistenceControl(ab, sib404 ? ab.entityId : edge.entityId, entriesById.values(), sib404)) { diags.push(`${abId}: pre_creation_nonexistence_404 (404 not provably after the in-chain creation of the entity, or an untouched sibling without a prior 2xx sighting)`); continue }
    const abRaw = actorOf(ab)
    if (abRaw?.startsWith('cap:') && abRaw !== toRawActor && !isLoginCap(abRaw)) return witnessFail(`Ablation "${abId}" uses unbound capability credential "${abRaw}" [actor_mismatch].`)
    if (!toUsesNewCap && toAuth && (logicalFallback ? !sameCredIdentity(ab, pair.to) : (abRaw !== null && !sameCredIdentity(ab, pair.to)))) return witnessFail(`Ablation "${abId}" actor "${abRaw ?? 'anon'}" mismatches toHop actor "${toRawActor}" [actor_mismatch].`)
    if (denied || (!logicalFallback && labeled && ab.step.evidenceRole === 'invariant_preserved')) validAblation = ab
    else diags.push(`${abId}: status=${st ?? 'null'} not a denial (401/403/404/409/412/422)`)
  }
  if (!validAblation) return witnessFail(`state_transition_binding on "${edge.entityId}" lacks a passing clean-session ablation control [${diags.join('; ') || 'no ablationExchangeIds cited'}].`)
  const roErr = verifyReadOnlyStateTransitionGuard(pair, edge.entityId, validAblation, logicalFallback); if (roErr) return witnessFail(roErr)
  const fromPath = cleanExactPath(pair.from.step.pathAndQuery ?? pair.from.step.route ?? ''), fromEid = pair.from.entityId ?? edge.entityId, statePrecondition = [409, 412, 422].includes(validAblation.step.status ?? 0) && (sameCredIdentity(pair.from, pair.to) || sameAccount(pair.from, pair.to)) && !hasDeniedControlFor(pair.from, [...entriesById.values()].filter(e => e.cleanSession === true && sameCredIdentity(e, pair.from) && isFiniteTs(e.timestampMs) && isFiniteTs(pair.from.timestampMs) && (e.timestampMs < pair.from.timestampMs || (e.timestampMs === pair.from.timestampMs && isFiniteTs(e.seq) && isFiniteTs(pair.from.seq) && e.seq < pair.from.seq)) && (cleanExactPath(e.step.pathAndQuery ?? e.step.route ?? '') === fromPath || (Boolean(fromEid) && entryMatchesEntity(e, fromEid)))).map(e => e.exchangeId), entriesById) // R4-H-6: a same-credential or same-canonical-account own-workflow 409/412/422 precondition is not an authorization flip
  return witnessOk('state_transition_binding verified with clean-session ablation control.', { entityId: edge.entityId, fromExchangeId: pair.from.exchangeId, toExchangeId: pair.to.exchangeId, ablationExchangeId: validAblation.exchangeId, ablationStatus: validAblation.step.status, ...(statePrecondition ? { bindingMode: 'state_precondition' } : logicalFallback ? { bindingMode: 'logical_key_ablation' } : {}) })
}

/**
 * Guard `state_transition_binding` against bogus read-only `GET -> GET` claims.
 * Requires `fromHop` to be state-mutating (`!stepReadsState(fromEx)`), allowing read-only
 * `fromEx` ONLY for (a) cache-priming `GET -> mutating POST/PUT/PATCH/DELETE`, OR (b) strict
 * parent-resource open `GET /r/:id -> GET /r/:id/<subresource>` with literal entityId match and
 * strictly pre-`fromEx` non-query-tampered ablation control.
 */
export function verifyReadOnlyStateTransitionGuard(
  pair: { from: HostTranscriptEntry; to: HostTranscriptEntry },
  entityId: string,
  validAblation: HostTranscriptEntry,
  logicalFallback: boolean,
): string | null {
  const fromReads = stepReadsState(pair.from.step)
  if (!fromReads) return null
  const toReads = stepReadsState(pair.to.step)
  if (!toReads) return null
  const fromPath = cleanExactPath(pair.from.step.route ?? pair.from.step.pathAndQuery)
  const toPath = cleanExactPath(pair.to.step.route ?? pair.to.step.pathAndQuery)
  const strictParentSubresource = Boolean(fromPath && toPath && toPath.startsWith(`${fromPath}/`))
  const literalBoth = !logicalFallback && entryMatchesEntity(pair.from, entityId) && entryMatchesEntity(pair.to, entityId)
  const abPreFrom = isFiniteTs(validAblation.timestampMs) && isFiniteTs(pair.from.timestampMs) && validAblation.timestampMs < pair.from.timestampMs
  const abSameQuery = canonicalNonAuthQuery(validAblation.step.pathAndQuery ?? validAblation.step.route) === canonicalNonAuthQuery(pair.to.step.pathAndQuery ?? pair.to.step.route)
  if (strictParentSubresource && literalBoth && abPreFrom && abSameQuery) return null
  return `state_transition_binding requires a state-mutating fromHop (read-only ${pair.from.step.method} -> ${pair.to.step.method} cannot establish a state transition).`
}

// --- Pre-mutation baseline vs. post-mutation readback -------------------------------------------------------------

function normalizedReadbackRoute(e: HydratableEntry): string {
  const raw = normStr(e.step.pathAndQuery ?? e.step.route); if (!raw) return ''
  const [path = '', q = ''] = raw.split('?', 2), cleanP = normalizeGuardPath(path), qs = q.split('#', 1)[0] ?? ''
  const pairs = [...new URLSearchParams(qs).entries()].map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()] as const).sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
  return pairs.length > 0 ? `${cleanP}?${pairs.map(([k, v]) => `${k}=${v}`).join('&')}` : cleanP
}
/** Readback `rb`'s state fingerprint plus those of every earlier (pre-probe) same-route/method/actor 2xx baseline read; null when `rb` has no fingerprintable state. */
function preProbeBaselineFingerprints(rb: HydratableEntry, termEx: HydratableEntry | undefined, entriesById: ReadonlyMap<string, HydratableEntry>): { rbFp: string; baselines: Array<string | null> } | null {
  const rbFp = readbackStateFingerprint(rb.step.json, rb.step.body), rbRoute = normalizedReadbackRoute(rb)
  if (!rbFp || !rbRoute) return null
  const rbMeth = rb.step.method.toUpperCase(), rbActor = normKey(guardActorOf(rb)), baselines: Array<string | null> = []
  const cutoff = typeof termEx?.timestampMs === 'number' && Number.isFinite(termEx.timestampMs) ? termEx.timestampMs : (typeof rb.timestampMs === 'number' && Number.isFinite(rb.timestampMs) ? rb.timestampMs : null)
  for (const pre of entriesById.values()) {
    if (pre.exchangeId === rb.exchangeId || pre.exchangeId === termEx?.exchangeId || !isOk(pre.step.status) || !stepReadsState(pre.step) || pre.step.method.toUpperCase() !== rbMeth) continue
    if (cutoff !== null && (typeof pre.timestampMs !== 'number' || !Number.isFinite(pre.timestampMs) || pre.timestampMs >= cutoff)) continue
    if (originsAgree(pre, rb) && normalizedReadbackRoute(pre) === rbRoute && normKey(guardActorOf(pre)) === rbActor) baselines.push(readbackStateFingerprint(pre.step.json, pre.step.body))
  }
  return { rbFp, baselines }
}
/** True when an earlier same-route/method/actor 2xx readback has IDENTICAL normalized state (zero persisted delta). */
export function isZeroDeltaPostMutationReadback(rb: HydratableEntry, termEx: HydratableEntry | undefined, entriesById: ReadonlyMap<string, HydratableEntry>): boolean {
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById)
  return Boolean(b && b.baselines.includes(b.rbFp))
}
/** C1: `rb` brackets the probe with a host-observed persisted delta — a pre-probe same-route/method/actor baseline read exists and EVERY such baseline differs from `rb`. */
export function hasBracketingBaselineDelta(rb: HydratableEntry, termEx: HydratableEntry | undefined, entriesById: ReadonlyMap<string, HydratableEntry>): boolean {
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById)
  return Boolean(b && b.baselines.some(fp => fp !== null) && !b.baselines.includes(b.rbFp))
}
const resourcePathOf = (e: HydratableEntry): string => normalizeGuardPath(e.step.pathAndQuery ?? e.step.route)
/**
 * R3-05 #34 decoy-anchor guard: a refused (non-2xx) probe mutation on the readback's exact resource at or before the readback means the
 * direct mutation path was denied. Unless the 2xx terminal anchor is itself a mutation of that exact resource, the readback is not
 * attributable to the anchor (a decoy 2xx probe elsewhere) and must be bracketed by a host-observed pre-probe baseline delta.
 */
export function isRefusedMutationReadbackUnattributed(rb: HydratableEntry, termEx: HydratableEntry, entriesById: ReadonlyMap<string, HydratableEntry>): boolean {
  const rbPath = resourcePathOf(rb)
  if (!rbPath || !isFiniteTs(rb.timestampMs) || (resourcePathOf(termEx) === rbPath && !stepReadsState(termEx.step) && originsAgree(termEx, rb))) return false
  const refused = [...entriesById.values()].some(m => m.exchangeId !== rb.exchangeId && m.exchangeId !== termEx.exchangeId && m.step.arm === 'probe' && !isOk(m.step.status) && !stepReadsState(m.step)
    && isFiniteTs(m.timestampMs) && m.timestampMs <= rb.timestampMs! && originsAgree(m, rb) && resourcePathOf(m) === rbPath)
  return refused && !hasBracketingBaselineDelta(rb, termEx, entriesById)
}
/** First valid post-mutation readback with a non-zero persisted delta; `rejectedZeroDelta` when only zero-delta candidates exist. Fails closed without a timestamped 2xx terminal anchor, and never accepts a refused-mutation readback a decoy anchor cannot account for. */
export function selectVerifiedPostMutationReadback<T extends HydratableEntry>(postChainIds: readonly string[], termEx: T | undefined, entriesById: ReadonlyMap<string, T>, isCrossTenantCls: boolean, isOwnTenantOnly: (e: T) => boolean, hasEntryBody: (e: T) => boolean, isStubEntry: (e: T) => boolean): { postMutRb: T | undefined; rejectedZeroDelta: boolean } {
  if (!termEx || !isOk(termEx.step.status) || !isFiniteTs(termEx.timestampMs)) return { postMutRb: undefined, rejectedZeroDelta: false }
  const termTs = termEx.timestampMs
  let sawZeroDelta = false
  for (const id of postChainIds) {
    const e = entriesById.get(id)
    if (!e || e.exchangeId === termEx.exchangeId || !isOk(e.step.status)) continue
    if (!isFiniteTs(e.timestampMs) || e.timestampMs < termTs) continue
    if (!(stepReadsState(e.step) || e.step.arm === 'control' || e.step.evidenceRole === 'post_chain_readback') || !hasEntryBody(e) || (isCrossTenantCls && isOwnTenantOnly(e))) continue
    if (isZeroDeltaPostMutationReadback(e, termEx, entriesById)) { sawZeroDelta = true; continue }
    if (isRefusedMutationReadbackUnattributed(e, termEx, entriesById)) continue
    if (!isStubEntry(e)) return { postMutRb: e, rejectedZeroDelta: false }
  }
  return { postMutRb: undefined, rejectedZeroDelta: sawZeroDelta }
}

// --- Readback independence: distinct cross-route export readback ------------------------------------------------

/** Minimal structural view of a readback / terminal exchange (compatible with `HostTranscriptEntry`). */
export interface ReadbackEntryLike {
  exchangeId: string
  origin?: string | null
  step: { method: string; status?: number | null; arm?: string | null; route?: string | null; pathAndQuery?: string | null; requestJson?: unknown }
}
const ROUTE_PREFIX_SEG_RE = /^(?:api|v\d{1,3}(?:[._-]\d{1,3})?(?:[-_]?(?:alpha|beta|rc)\d*)?|rest|public|internal|external|edge|gateway|graphql|scim)$/
const TENANT_SCOPE_PREFIX_NOUN_RE = /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const EXPORT_SEG_RE = /^(?:exports?|downloads?|archives?|dumps?|backups?|bundles?|snapshots?|tarballs?|zipballs?)$/
const EXPORT_EXT_RE = /\.(?:csv|tsv|zip|tar|tgz|gz|ndjson|jsonl|xlsx|parquet|sql|bak)$/

/** Lowercase, query/hash/authority-stripped, dot-normalized path segments (<= 3 percent-decode rounds). */
function pathSegmentsOf(e: ReadbackEntryLike): string[] {
  let raw = (e.step.pathAndQuery ?? e.step.route ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(raw); i++) { try { raw = decodeURIComponent(raw) } catch { break } }
  const out: string[] = []
  for (const seg of raw.replace(/\\/g, '/').split('/')) {
    const s = seg.split(';', 1)[0]!.trim().toLowerCase()
    if (!s || s === '.') continue
    if (s === '..') out.pop(); else out.push(s)
  }
  return out
}
/** First non-prefix, non-tenant-scope path segment: the top-level resource family (`/v1/orgs/org_b/projects/1/transfer` -> `projects`). */
function resourceRootOf(segs: readonly string[]): string {
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!
    if (ROUTE_PREFIX_SEG_RE.test(s)) continue
    if (TENANT_SCOPE_PREFIX_NOUN_RE.test(s) && i + 2 < segs.length) { i += 1; continue }
    return s.replace(EXPORT_EXT_RE, '').replace(SEG_EXT_RE, '')
  }
  return ''
}
const isExportShaped = (segs: readonly string[]): boolean => segs.some(s => EXPORT_SEG_RE.test(s.replace(EXPORT_EXT_RE, '').replace(SEG_EXT_RE, '')) || EXPORT_EXT_RE.test(s))

/**
 * True when `rb` is a 2xx read on a different origin or a different top-level resource family than `term`. Unless
 * `requireExportShape` is false, the read must also be export/download/archive-shaped.
 */
export function isDistinctCrossRouteExportReadback(rb: ReadbackEntryLike | undefined, term: ReadbackEntryLike | undefined, requireExportShape = true): boolean {
  if (!rb || !term || rb.exchangeId === term.exchangeId) return false
  const st = rb.step.status
  if (typeof st !== 'number' || st < 200 || st >= 300 || !stepReadsState({ method: rb.step.method.trim(), requestJson: rb.step.requestJson })) return false
  const rbSegs = pathSegmentsOf(rb), termSegs = pathSegmentsOf(term)
  if (requireExportShape && !isExportShaped(rbSegs)) return false
  const rbOrigin = rb.origin?.trim(), termOrigin = term.origin?.trim()
  if (rbOrigin && termOrigin && !originsAgree(rb, term)) return true
  const rbRoot = resourceRootOf(rbSegs), termRoot = resourceRootOf(termSegs)
  return Boolean(rbRoot && termRoot && rbRoot !== termRoot)
}

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface StateWitnessInput<T extends HydratableEntry> {
  readonly postChainReadbackIds: readonly string[]
  readonly termEx: T | undefined
  readonly entriesById: ReadonlyMap<string, T>
  readonly isCrossTenantCls: boolean
  readonly isOwnTenantOnly: (e: T) => boolean
  readonly hasEntryBody: (e: T) => boolean
  readonly isStubEntry: (e: T) => boolean
  /** The terminal itself is a read on a non-credential route: its own response is the observed state (no readback witness needed). */
  readonly terminalIsStateRead?: boolean
}
export interface StateWitnessVerdict<T extends HydratableEntry> {
  readonly invariant: 'state_witness'
  /** An independent post-mutation readback with a verified non-zero persisted delta exists. */
  readonly holds: boolean
  readonly reason: string | null
  readonly postMutRb: T | undefined
  readonly rejectedZeroDelta: boolean
}
/** Remediation reason when every post-chain readback shows zero persisted delta against its pre-chain baseline. */
export const ZERO_DELTA_READBACK_REASON = 'terminal_impact_unproven: zero_delta_post_mutation_readback — post-chain readback state is identical to pre-chain baseline readback on the same route and actor.'

/** Invariant 2: before/after state-transition witness verdict for a composite terminal exchange. */
export function evaluateStateWitnessInvariant<T extends HydratableEntry>(input: StateWitnessInput<T>): StateWitnessVerdict<T> {
  if (input.terminalIsStateRead) return { invariant: 'state_witness', holds: false, reason: 'terminal_impact_unproven: no independent post-mutation readback with a verified persisted delta.', postMutRb: undefined, rejectedZeroDelta: false }
  if (!input.termEx || !isOk(input.termEx.step.status) || !isFiniteTs(input.termEx.timestampMs)) {
    return { invariant: 'state_witness', holds: false, reason: 'terminal_impact_unproven: terminal_probe_not_succeeded — post-mutation readback requires a timestamped 2xx terminal exchange.', postMutRb: undefined, rejectedZeroDelta: false }
  }
  const { postMutRb, rejectedZeroDelta } = selectVerifiedPostMutationReadback(input.postChainReadbackIds, input.termEx, input.entriesById, input.isCrossTenantCls, input.isOwnTenantOnly, input.hasEntryBody, input.isStubEntry)
  const reason = postMutRb ? null : rejectedZeroDelta ? ZERO_DELTA_READBACK_REASON : 'terminal_impact_unproven: no independent post-mutation readback with a verified persisted delta.'
  return { invariant: 'state_witness', holds: Boolean(postMutRb), reason, postMutRb, rejectedZeroDelta }
}
