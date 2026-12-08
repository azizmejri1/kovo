/**
 * Recall v11 Move 4a — K3 observed capability lattice (pure kernel core), plus C32 Tier 3 premise-free causal escalation.
 *
 * Orders principals by OBSERVED capability only (no role tables / rank heuristics) over ONF-identical operations in ONE
 * tenant. Distinct auth states of one user are distinct opaque principals.
 *   - Denied: 401/403 (non-substantive) or a 2xx GraphQL envelope whose EVERY error is FORBIDDEN/UNAUTHENTICATED
 *     with null data. 400/404/422/5xx and other typed errors are neutral.
 *   - Success: 2xx + semantic `ok` + substantive, non-error body.
 *   - Edge `p ≺ q`: >=1 stable witness cell (p only denied, q only succeeded) AND zero counter cells. Closure-cycle
 *     principals are poisoned; inferred edges contradicted by a counter cell are dropped.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  detectShareOrGrantSignals, hasPublicAccessVeto, hasReflectionInRequest, isHttp2xx, isHttpAuthDenied,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, FactPredicateOutcome } from '../fact-graph/types.ts'
import { collectLeaves, leafPaths, recordPeers, recordReportsRole, reqText, respText, textNamesAny } from './json-leaves.ts'
import { credentialSecrets, nonCredHeadersMatch } from './request-credentials.ts'
import { foldOutcome } from './typed-outcome.ts'

/** Structural fact view; `replayVerified: false` marks a replay disagreement. */
export type CapabilityFact = Pick<FactExchange,
  | 'exchangeId' | 'seq' | 'origin' | 'transport' | 'operationKey' | 'pathAndQuery' | 'isReadOperation' | 'canonicalActor' | 'tenant'
  | 'status' | 'semanticOutcome' | 'hasTypedDenialError' | 'isSubstantive' | 'requestJson' | 'requestBody' | 'responseJson'
> & { readonly replayVerified?: boolean | null }

type CapabilityOutcome = 'success' | 'denied' | 'neutral' | 'unstable'

export interface TenantCapabilityLattice {
  readonly principals: readonly string[]
  /** `edgeKey(p, q)` present iff `p ≺ q` after closure and fail-closed pruning. */
  readonly dominance: ReadonlySet<string>
}
export interface CapabilityLattice { readonly tenants: ReadonlyMap<string, TenantCapabilityLattice> }

export interface SuperiorTargetMutationInput {
  readonly facts: readonly CapabilityFact[]
  readonly actor: string
  readonly target: string
  readonly mutationExchangeId: string
  readonly beforeExchangeId: string
  readonly afterExchangeId: string
  readonly actorSubjectId?: string | null
  readonly targetSubjectId?: string | null
}

const MAX_LATTICE_FACTS = 4096, MAX_LATTICE_PRINCIPALS = 64, MAX_SHAPE_DEPTH = 6, MAX_SHAPE_ITEMS = 16, MAX_GQL_ERRORS = 32, MAX_VALUE_DEPTH = 16
const GQL_AUTHZ_CODES: ReadonlySet<string> = new Set(['FORBIDDEN', 'UNAUTHENTICATED'])
const SEP = '\u0000'

const norm = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const edgeKey = (inferior: string, superior: string): string => `${inferior}${SEP}${superior}`
const isRec = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const pass = (reasonCode: string): FactPredicateOutcome => ({ ok: true, reasonCode })
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({ ok: false, rejectedBy, failedStage })

function isGraphqlAuthzDenial(json: unknown): boolean {
  if (!isRec(json)) return false
  const errs = json.errors
  if (!Array.isArray(errs) || errs.length === 0 || errs.length > MAX_GQL_ERRORS) return false
  const data = json.data
  if (data !== undefined && data !== null && !(isRec(data) && Object.values(data).every(v => v === null))) return false
  return errs.every(e => {
    const code = isRec(e) && isRec(e.extensions) ? e.extensions.code : undefined
    return typeof code === 'string' && GQL_AUTHZ_CODES.has(code.trim().toUpperCase())
  })
}

/** Only 401/403 or an all-authz GraphQL envelope is `denied`. */
function classifyCapabilityOutcome(f: CapabilityFact): CapabilityOutcome {
  if (f.replayVerified === false) return 'unstable'
  if (isHttpAuthDenied(f.status)) return f.isSubstantive ? 'neutral' : 'denied'
  if (!isHttp2xx(f.status)) return 'neutral'
  if (f.transport === 'graphql' && isGraphqlAuthzDenial(f.responseJson)) return 'denied'
  return f.semanticOutcome === 'ok' && f.isSubstantive && !f.hasTypedDenialError ? 'success' : 'neutral'
}

function argShape(node: unknown, depth = 0): string {
  if (depth > MAX_SHAPE_DEPTH) return '?'
  if (node === null || node === undefined) return 'n'
  if (Array.isArray(node)) return `[${[...new Set(node.slice(0, MAX_SHAPE_ITEMS).map(x => argShape(x, depth + 1)))].sort().join(',')}]`
  if (isRec(node)) return `{${Object.keys(node).sort().map(k => `${JSON.stringify(k)}:${argShape(node[k], depth + 1)}`).join(',')}}`
  return typeof node === 'string' ? 's' : typeof node === 'number' ? 'd' : typeof node === 'boolean' ? 'b' : '?'
}

/** Exact request value encoding (sorted keys); `null` = too deep (fail closed). */
function canonValue(node: unknown, depth = 0): string | null {
  if (depth > MAX_VALUE_DEPTH) return null
  if (Array.isArray(node)) {
    const parts = node.map(x => canonValue(x, depth + 1))
    return parts.includes(null) ? null : `[${parts.join(',')}]`
  }
  if (isRec(node)) {
    const parts = Object.keys(node).sort().map(k => { const v = canonValue(node[k], depth + 1); return v === null ? null : `${JSON.stringify(k)}:${v}` })
    return parts.includes(null) ? null : `{${parts.join(',')}}`
  }
  return node === undefined ? 'u' : JSON.stringify(node) ?? '?'
}

/** Query pairs are percent-encoded so `&`/`=` inside keys or values never collide. */
function splitTarget(pathAndQuery: string): { path: string; query: string } {
  const raw = pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  const pairs = qi >= 0 ? [...new URLSearchParams(raw.slice(qi + 1))].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`) : []
  return { path: qi >= 0 ? raw.slice(0, qi) : raw, query: pairs.sort().join('&') }
}

/** Lossy normalized path — ONLY widens guard/counter scope. */
function looseTarget(pathAndQuery: string): string {
  const { path, query } = splitTarget(pathAndQuery), segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}?${query}`
}

/** Witness identity: byte-exact target + request values; `null` = never a witness. */
function exactKey(f: CapabilityFact): string | null {
  const body = f.requestJson !== undefined && f.requestJson !== null ? canonValue(f.requestJson) : JSON.stringify(f.requestBody ?? null)
  const { path, query } = splitTarget(f.pathAndQuery)
  return body === null ? null : [norm(f.origin), f.operationKey, `${path}?${query}`, body].join(SEP)
}
/** Guard identity: loose target + argument shape. */
const targetKey = (f: CapabilityFact): string => [norm(f.origin), f.operationKey, looseTarget(f.pathAndQuery), argShape(f.requestJson)].join(SEP)
/** Capability identity: operation + argument shape across ALL objects (object ACLs are not role evidence). */
const opKey = (f: CapabilityFact): string => [norm(f.origin), f.operationKey, argShape(f.requestJson)].join(SEP)

interface CellStats { s: number; d: number; u: number }
type ActorStats = Map<string, CellStats>
interface TenantCells { readonly exact: Map<string, ActorStats>; readonly op: Map<string, ActorStats>; readonly exactOp: Map<string, string> }

function bump(cells: Map<string, ActorStats>, key: string, actor: string, outcome: CapabilityOutcome): void {
  const byActor = cells.get(key) ?? new Map<string, CellStats>()
  cells.set(key, byActor)
  const st = byActor.get(actor) ?? { s: 0, d: 0, u: 0 }
  byActor.set(actor, st)
  if (outcome === 'success') st.s += 1
  else if (outcome === 'denied') st.d += 1
  else st.u += 1
}

function groupByTenant(facts: readonly CapabilityFact[]): Map<string, TenantCells> {
  const out = new Map<string, TenantCells>()
  for (const f of facts) {
    const tenant = norm(f.tenant), actor = norm(f.canonicalActor)
    if (!tenant || !actor) continue
    const outcome = classifyCapabilityOutcome(f)
    if (outcome === 'neutral') continue
    const cells = out.get(tenant) ?? { exact: new Map(), op: new Map(), exactOp: new Map() }
    out.set(tenant, cells)
    const op = opKey(f), exact = exactKey(f)
    bump(cells.op, op, actor, outcome)
    if (exact !== null) { bump(cells.exact, exact, actor, outcome); cells.exactOp.set(exact, op) }
  }
  return out
}

const pureDenied = (st: CellStats | undefined): boolean => Boolean(st && st.d > 0 && st.s === 0 && st.u === 0)
const pureSuccess = (st: CellStats | undefined): boolean => Boolean(st && st.s > 0 && st.d === 0 && st.u === 0)

function buildTenantLattice(cells: TenantCells): TenantCapabilityLattice {
  const principals = [...new Set([...cells.op.values()].flatMap(m => [...m.keys()]))].sort()
  const n = principals.length
  if (n > MAX_LATTICE_PRINCIPALS) return { principals: Object.freeze(principals), dominance: new Set<string>() }
  const idx = new Map(principals.map((p, i) => [p, i] as const))
  const witness: boolean[][] = principals.map(() => new Array<boolean>(n).fill(false))
  const counter: boolean[][] = principals.map(() => new Array<boolean>(n).fill(false))
  // Counter cells are operation-wide (any object).
  for (const byActor of cells.op.values()) {
    for (const [p, sp] of byActor) for (const [q, sq] of byActor) if (p !== q && sp.s > 0 && sq.d > 0) counter[idx.get(p)!]![idx.get(q)!] = true
  }
  // Witness: byte-identical request AND operation-wide purity for both principals.
  for (const [exact, byActor] of cells.exact) {
    const opStats = cells.op.get(cells.exactOp.get(exact)!)!
    for (const [p, sp] of byActor) {
      if (!pureDenied(sp) || !pureDenied(opStats.get(p))) continue
      for (const [q, sq] of byActor) if (p !== q && pureSuccess(sq) && pureSuccess(opStats.get(q))) witness[idx.get(p)!]![idx.get(q)!] = true
    }
  }
  const reach = principals.map((_, i) => principals.map((__, j) => i !== j && witness[i]![j]! && !counter[i]![j]!))
  for (let k = 0; k < n; k += 1) {
    for (let i = 0; i < n; i += 1) {
      if (!reach[i]![k]) continue
      for (let j = 0; j < n; j += 1) if (reach[k]![j]) reach[i]![j] = true
    }
  }
  const poisoned = principals.map((_, i) => reach[i]![i]!)
  const dominance = new Set<string>()
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j < n; j += 1) {
      if (i !== j && reach[i]![j] && !counter[i]![j] && !poisoned[i] && !poisoned[j]) dominance.add(edgeKey(principals[i]!, principals[j]!))
    }
  }
  return { principals: Object.freeze(principals), dominance }
}

/** Per-tenant lattice; oversized input fails closed to empty. */
export function buildCapabilityLattice(facts: readonly CapabilityFact[]): CapabilityLattice {
  const tenants = new Map<string, TenantCapabilityLattice>()
  if (facts.length > MAX_LATTICE_FACTS) return { tenants }
  for (const [tenant, cells] of groupByTenant(facts)) tenants.set(tenant, buildTenantLattice(cells))
  return { tenants }
}

/** True iff `inferior ≺ superior` inside `tenant` (never cross-tenant). */
export function assessCapabilityDominance(lattice: CapabilityLattice, tenant: string, inferior: string, superior: string): boolean {
  const p = norm(inferior), q = norm(superior), t = lattice.tenants.get(norm(tenant))
  return Boolean(t && p && q && p !== q && t.dominance.has(edgeKey(p, q)))
}

const uniqueById = (facts: readonly CapabilityFact[], id: string): CapabilityFact | null => {
  const hits = facts.filter(f => f.exchangeId === id)
  return hits.length === 1 ? hits[0]! : null
}

/** Case-folded whole path segments, query values and request leaves of `f`. */
function reqTokens(f: CapabilityFact): Set<string> {
  const tokens = new Set<string>(), { path } = splitTarget(f.pathAndQuery)
  for (const seg of path.split('/')) tokens.add(norm(seg))
  const raw = f.pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) tokens.add(norm(v))
  collectLeaves(f.requestJson, tokens)
  return tokens
}
/** True iff `subject` is a whole path segment, query value, or request leaf (case-folded). */
function referencesSubject(f: CapabilityFact, subject: string): boolean {
  const tokens = reqTokens(f)
  return Boolean(subject) && (tokens.has(subject) || tokens.has(norm(encodeURIComponent(subject))))
}

/** Non-read exchange that may have changed state (anything but a clean 4xx). */
const mayHaveMutated = (f: CapabilityFact): boolean => !f.isReadOperation && !(typeof f.status === 'number' && f.status >= 400 && f.status < 500)

/**
 * Owner-demotion guard: confirms only when a strictly inferior actor (pre-mutation lattice, same tenant, post-epoch
 * evidence) made a successful mutation NAMING the target subject, after which the target lost a byte-identical
 * operation (before = success, after = 401/403) with no intervening state change. Self-targeting is rejected.
 */
export function evaluateSuperiorTargetMutation(input: SuperiorTargetMutationInput): FactPredicateOutcome {
  const a = norm(input.actor), t = norm(input.target)
  if (!a || !t) return fail('missing_principal', 'principal_binding')
  if (a === t) return fail('self_target_mutation', 'principal_binding')
  const as = norm(input.actorSubjectId) || a, ts = norm(input.targetSubjectId) || t
  if (as === ts) return fail('self_target_mutation', 'principal_binding')
  if (input.facts.length > MAX_LATTICE_FACTS) return fail('lattice_input_oversized', 'capability_lattice')
  const m = uniqueById(input.facts, input.mutationExchangeId)
  const b = uniqueById(input.facts, input.beforeExchangeId), r = uniqueById(input.facts, input.afterExchangeId)
  if (!m || !b || !r) return fail('exchange_not_found', 'exchange_binding')
  const tenant = norm(m.tenant)
  if (!tenant || norm(m.canonicalActor) !== a || m.isReadOperation || !isHttp2xx(m.status) || m.semanticOutcome !== 'ok'
    || m.hasTypedDenialError || m.replayVerified === false) return fail('mutation_not_effective', 'mutation')
  if (norm(b.canonicalActor) !== t || norm(r.canonicalActor) !== t || norm(b.tenant) !== tenant || norm(r.tenant) !== tenant) {
    return fail('readback_principal_mismatch', 'readback_binding')
  }
  const cell = targetKey(b), exact = exactKey(b)
  if (exact === null || exactKey(r) !== exact || targetKey(m) === cell) return fail('readback_not_onf_identical', 'readback_binding')
  const mPath = looseTarget(m.pathAndQuery).split('?')[0]!, bPath = looseTarget(b.pathAndQuery).split('?')[0]!
  if (bPath === mPath || bPath.startsWith(`${mPath}/`)) return fail('readback_resource_mutated', 'readback_binding')
  if (!(b.seq < m.seq && m.seq < r.seq)) return fail('readback_order', 'readback_binding')
  if (classifyCapabilityOutcome(b) !== 'success' || classifyCapabilityOutcome(r) !== 'denied') {
    return fail('capability_not_revoked', 'capability_readback')
  }
  const sameCell = input.facts.filter(f => norm(f.tenant) === tenant && targetKey(f) === cell)
  for (const f of sameCell) {
    const who = norm(f.canonicalActor), o = classifyCapabilityOutcome(f)
    if (who === t && o === 'unstable') return fail('readback_unstable', 'capability_readback')
    if (who === t && f.seq < m.seq && o === 'denied') return fail('target_access_unstable_before', 'capability_readback')
    if (who === t && f.seq > m.seq && o === 'success') return fail('target_access_restored', 'capability_readback')
    if (who !== t && who && o === 'denied' && f.seq > m.seq && sameCell.some(g => norm(g.canonicalActor) === who
      && g.seq < m.seq && classifyCapabilityOutcome(g) === 'success')) return fail('revocation_not_target_specific', 'capability_readback')
  }
  if (!referencesSubject(m, ts)) return fail('mutation_not_target_bound', 'mutation')
  if (input.facts.some(f => f !== m && f.seq > b.seq && f.seq < r.seq && mayHaveMutated(f))) return fail('intervening_mutation', 'capability_readback')
  // Stale epoch: drop evidence predating any state change naming either principal.
  const epoch = Math.max(-Infinity, ...input.facts.filter(f => f !== m && f.seq < m.seq && mayHaveMutated(f)
    && (referencesSubject(f, as) || referencesSubject(f, ts))).map(f => f.seq))
  const lattice = buildCapabilityLattice(input.facts.filter(f => f.seq < m.seq && f.seq > epoch))
  if (!assessCapabilityDominance(lattice, tenant, a, t)) return fail('actor_not_strictly_inferior', 'capability_lattice')
  return pass('inferior_actor_revoked_superior_capability')
}

// C32 Tier 3 (premise-free): a strictly denied member gate flips ONLY across the member's own effect. Arms are graph facts.

/** Causal arm: graph fact, opaque credential identity, anon flag, required-role holding. */
export interface CausalArm { readonly fact: FactExchange; readonly cred: string; readonly anon: boolean; readonly privileged: boolean }
/** A pass names the anon gate control fact. */
export type CausalOutcome = FactPredicateOutcome & { readonly anonControlFactId?: string }
export interface CausalEscalationBase {
  readonly graph: EvidenceFactGraph; readonly tenant: string; readonly pf: CausalArm
  /** Arm view of ANY graph fact. */
  readonly arm: (f: FactExchange) => CausalArm
}
/** Tier 3A arms; `grantsRole`: host role order (`pf`'s actor is below role `token`). */
export interface MintedCapabilityEscalationInput extends CausalEscalationBase {
  readonly privG: CausalArm; readonly memberBase: CausalArm; readonly uB: CausalArm; readonly uA: CausalArm
  readonly grantsRole: (token: string) => boolean
}
/** Tier 3B arms; `memberAlive`: host-bound post-denial ID-free member liveness read. */
export interface OwnerExclusiveCanaryReadInput extends CausalEscalationBase {
  readonly ownerSeed: CausalArm; readonly ownerRead: CausalArm; readonly memberDenied: CausalArm; readonly canary: string
  readonly memberAlive: FactExchange
}

/** Challenge / redirect response headers (step-up, login): never an authz verdict. */
const CHALLENGE_HDRS: readonly string[] = Object.freeze([
  'www-authenticate', 'location', 'x-nextjs-redirect', 'x-action-redirect', 'refresh',
])
const HOST_CANARY_PREFIX = 'kovo_tc_', MIN_CANARY_TAIL = 16, MAX_CANARY_TAIL = 128, MIN_MINTED_SECRET = 16, MIN_FOREIGN_LEAF = 8
const HTTP_OK = 200, HTTP_FORBIDDEN = 403, HTTP_NOT_FOUND = 404

/** Strict authz denial: wire 403 or 2xx typed FORBIDDEN; never 401 / 404 / 422. */
export function isStrictAuthzDenial(f: FactExchange): boolean {
  const out = foldOutcome(f)
  return out.kind === 'forbidden' && (out.source === 'wire' || (!f.isSubstantive && f.hasTypedDenialError))
}

const hdr = (f: FactExchange, name: string): string => {
  for (const [k, v] of Object.entries(f.responseHeaders)) if (k.trim().toLowerCase() === name) return v.trim()
  return ''
}
/** Strict, challenge-free gate denial: 403 / typed FORBIDDEN only, never a 404, redirect or auth challenge. */
const isGateDenial = (f: FactExchange): boolean => !f.isSubstantive && isStrictAuthzDenial(f)
  && (f.status === HTTP_FORBIDDEN || isHttp2xx(f.status)) && CHALLENGE_HDRS.every(h => !hdr(f, h))
const isGateSuccess = (f: FactExchange): boolean =>
  f.status === HTTP_OK && classifyCapabilityOutcome(f) === 'success' && CHALLENGE_HDRS.every(h => !hdr(f, h))
/** Any 2xx that is not a strict authz denial contradicts a member denial on the same cell. */
const contradictsDenial = (f: FactExchange): boolean => isHttp2xx(f.status) && !isStrictAuthzDenial(f)
const isEffective = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError

/** Same gate: byte-identical origin/op/target/request values + non-credential header parity. */
function sameGate(a: FactExchange, b: FactExchange): boolean {
  const k = exactKey(a)
  return k !== null && k === exactKey(b) && nonCredHeadersMatch(a, b)
}
/** Response equivalence: identical JSON shape, else identical non-empty body text. */
function sameResponse(a: FactExchange, b: FactExchange): boolean {
  if (a.responseJson !== undefined && a.responseJson !== null && b.responseJson !== undefined && b.responseJson !== null) {
    return argShape(a.responseJson) === argShape(b.responseJson)
  }
  const ta = (a.responseBody ?? '').trim()
  return ta.length > 0 && ta === (b.responseBody ?? '').trim()
}

function isHostCanary(v: string): boolean {
  const tail = v.slice(HOST_CANARY_PREFIX.length)
  return v.startsWith(HOST_CANARY_PREFIX) && tail.length >= MIN_CANARY_TAIL && tail.length <= MAX_CANARY_TAIL
    && [...tail].every(ch => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-')
}

/** Minted key `K`: every `uA` secret is in `pf`'s response, unseen before, never re-emitted, member-only. */
function mintedByProbe(i: CausalEscalationBase, uA: CausalArm, member: string): boolean {
  const secrets = credentialSecrets(uA.fact)
  if (secrets.length === 0 || secrets.some(s => s.length < MIN_MINTED_SECRET)) return false
  const leaves = collectLeaves(i.pf.fact.responseJson)
  for (const s of secrets) {
    if (!leaves.has(norm(s)) && !(i.pf.fact.responseBody ?? '').includes(s)) return false
    for (const f of i.graph.exchanges) {
      if (f === i.pf.fact) continue
      const inReq = reqText(f).includes(s), inResp = respText(f).includes(s)
      if (f.seq < i.pf.fact.seq && (inReq || inResp)) return false
      if (f.seq > i.pf.fact.seq && (inResp || (inReq && f.canonicalActor !== member))) return false
    }
  }
  return true
}

/** `pf` redeems a value ANOTHER principal's mutation minted (invite, grant): onboarding. */
function consumesForeignMint(i: CausalEscalationBase, member: string): boolean {
  const pfLeaves = reqTokens(i.pf.fact)
  for (const f of i.graph.exchanges) {
    if (f.seq >= i.pf.fact.seq || f.isReadOperation || !f.canonicalActor || f.canonicalActor === member) continue
    for (const v of collectLeaves(f.responseJson)) if (v.length >= MIN_FOREIGN_LEAF && pfLeaves.has(v)) return true
  }
  return false
}

/** Object ids the request of `f` itself addresses (the tenant id is scope, not an object). */
const addressedIds = (f: FactExchange, tenant: string): string[] => f.objectIds.filter(id => id !== tenant && referencesSubject(f, id))

/** Member binding: authenticated, same tenant, actor and credential as `pf`. */
const isMemberArm = (a: CausalArm, pf: CausalArm, tenant: string): boolean =>
  !a.anon && !pf.anon && Boolean(pf.cred) && a.cred === pf.cred && Boolean(pf.fact.canonicalActor)
  && a.fact.canonicalActor === pf.fact.canonicalActor && norm(a.fact.tenant) === tenant && norm(pf.fact.tenant) === tenant
/** Privileged binding: same-tenant required-role holder; principal AND credential distinct from `pf`. */
const isPrivilegedArm = (a: CausalArm, pf: CausalArm, tenant: string): boolean =>
  !a.anon && a.privileged && Boolean(a.cred) && a.cred !== pf.cred && Boolean(a.fact.canonicalActor)
  && a.fact.canonicalActor !== pf.fact.canonicalActor && norm(a.fact.tenant) === tenant

/** Anon control fact id: denied / not found on the gate target, no anonymous success on the gate op. */
function anonGateDenied(i: CausalEscalationBase, gate: FactExchange): string | null {
  let denied: string | null = null
  for (const f of i.graph.exchanges) {
    if (!i.arm(f).anon || f.origin !== gate.origin || f.operationKey !== gate.operationKey) continue
    if (isHttp2xx(f.status) && classifyCapabilityOutcome(f) !== 'denied') return null
    const refused = isHttpAuthDenied(f.status) || f.status === HTTP_NOT_FOUND || classifyCapabilityOutcome(f) === 'denied'
    if (refused && exactKey(f) === exactKey(gate)) denied ??= f.exchangeId
  }
  return hasPublicAccessVeto(i.graph, { probeExchangeId: gate.exchangeId }).ok ? denied : null
}

/**
 * Causal attribution (fail closed, seq is completion-ordered): every non-member exchange (any tenant label: attribution
 * is not causal isolation) or member effect taints, bar `keep`, a 401/403 or a gate `key` read; after the denial `lo`
 * the member touches only `pf` + gate; a non-member effect (kept too) naming a `self` identity value taints.
 */
function causalWindowTainted(i: CausalEscalationBase, isMember: (f: FactExchange) => boolean, key: string | null,
  lo: number, keep: readonly (FactExchange | null)[] = [], self = new Set<string>()): boolean {
  return i.graph.exchanges.some(f => {
    if (!isMember(f) && mayHaveMutated(f) && textNamesAny(`${reqText(f)} ${respText(f)}`, self)) return true
    if (f === i.pf.fact || keep.includes(f) || (key !== null && f.isReadOperation && exactKey(f) === key)) return false
    return isMember(f) ? f.seq > lo || mayHaveMutated(f) : !isHttpAuthDenied(f.status)
  })
}

/**
 * Observed role change in tenant `t` (`[r0, r1, rp]` or null) on one slot `P` whose record a sibling leaf binds to `t`
 * in all three reads (never a bare index): privileged `rp` reports its own role before `pf`; the member's byte-identical
 * read moves from its own role (`r0`, session, before `pf`) to a `pf`-named role above it (`r1`, after `pf`, member or
 * key). A member read after `pf` still reporting the base role on a `t` record (list shift, switched workspace) fails.
 */
function observedRoleChange(i: MintedCapabilityEscalationInput, memberish: (f: FactExchange) => boolean): FactExchange[] | null {
  const { pf } = i, s = pf.fact.seq, t = norm(i.tenant), named = reqTokens(pf.fact)
  const view = (f: FactExchange) => { const ups = new Map<string, string>(); return [f, leafPaths(f.responseJson, ups), ups] as const }
  const reads = i.graph.exchanges.filter(f => f.isReadOperation && isGateSuccess(f)).map(view)
  const own = (f: FactExchange, at: ReadonlyMap<string, string>, p: string): boolean => Boolean(f.role) && at.get(p) === f.role
  for (const [r1, after, ups] of reads) {
    if (r1.seq <= s || !memberish(r1) || i.arm(r1).anon || norm(r1.tenant) !== t) continue
    for (const [p, v] of after) {
      if (!named.has(v) || !i.grantsRole(v)) continue
      const qs = recordPeers(after, ups, p, t)
      const ok = (f: FactExchange, at: ReadonlyMap<string, string>): boolean =>
        f.seq < s && sameGate(f, r1) && own(f, at, p) && qs.some(q => at.get(q) === t)
      const r0 = reads.find(([f, at]) => ok(f, at) && isMemberArm(i.arm(f), pf, t))
      const rp = reads.find(([f, at]) => ok(f, at) && isPrivilegedArm(i.arm(f), pf, t))
      if (!r0 || !rp) continue
      const key = p.slice((ups.get(p) ?? '').length), base = r0[1].get(p) ?? ''
      const later = i.graph.exchanges.filter(f => f.seq > s && f.isReadOperation && memberish(f)).map(view)
      return later.some(([, at, u]) => recordReportsRole(at, u, key, base, t)) ? null : [r0[0], r1, rp[0]]
    }
  }
  return null
}

/** E's read entitlement: `S_read` is a body/query-free GET of seed URL + E (or the PUT seed URL), never a sub-view. */
function isCanonicalItemRead(seed: FactExchange, rd: FactExchange, entity: readonly string[]): boolean {
  const segs = (f: FactExchange): string[] => splitTarget(f.pathAndQuery).path.split('/').filter(Boolean).map(norm)
  const r = segs(rd), s = segs(seed), eq = (a: readonly string[]): boolean => a.length === r.length && a.every((x, k) => x === r[k])
  if (rd.method.toUpperCase() !== 'GET' || splitTarget(rd.pathAndQuery).query || (rd.requestBody ?? '').trim()
    || (rd.requestJson !== undefined && rd.requestJson !== null) || r.some(x => x === '.' || x === '..')) return false
  return entity.some(id => eq([...s, id]) || (s.at(-1) === id && eq(s)))
}

/** Tier 3A: `privG < memberBase < uB < pf < uA` on one gate `G`; owner / member 200, `uB` 403, `uA` = `privG` data. */
export function assessMintedCapabilityEscalation(i: MintedCapabilityEscalationInput): CausalOutcome {
  const { pf, privG, memberBase: base, uB, uA } = i, t = norm(i.tenant), member = pf.fact.canonicalActor ?? '', g = privG.fact
  if (i.graph.exchanges.length > MAX_LATTICE_FACTS) return fail('lattice_input_oversized', 'capability_lattice')
  if (!(g.seq < base.fact.seq && base.fact.seq < uB.fact.seq && uB.fact.seq < pf.fact.seq && pf.fact.seq < uA.fact.seq)) {
    return fail('causal_sequence_invalid', 'causal_order')
  }
  if (!isPrivilegedArm(privG, pf, t) || !isGateSuccess(g)) return fail('causal_privileged_gate_not_ok', 'privileged_gate')
  if (!isMemberArm(base, pf, t) || !isMemberArm(uB, pf, t)) return fail('causal_member_session_mismatch', 'member_binding')
  const baseOp = base.fact.operationKey
  if (!isGateSuccess(base.fact) || baseOp === g.operationKey || baseOp === pf.fact.operationKey
    || i.graph.exchanges.some(f => i.arm(f).anon && f.operationKey === baseOp && isHttp2xx(f.status))
    || !hasPublicAccessVeto(i.graph, { probeExchangeId: base.fact.exchangeId }).ok) {
    return fail('causal_member_baseline_unproven', 'member_baseline')
  }
  if (g.operationKey === pf.fact.operationKey || !sameGate(g, uB.fact) || !sameGate(g, uA.fact)) {
    return fail('causal_gate_not_byte_identical', 'gate_binding')
  }
  if (!isGateDenial(uB.fact)) return fail('causal_gate_denial_not_authz', 'gate_denial')
  if (pf.fact.isReadOperation || !isEffective(pf.fact)) return fail('causal_mutation_not_effective', 'mutation')
  const viaKey = uA.cred !== pf.cred
  if (uA.anon || !uA.cred || uA.fact.canonicalActor !== member || norm(uA.fact.tenant) !== t) {
    return fail('causal_member_session_mismatch', 'member_binding')
  }
  if (viaKey && !mintedByProbe(i, uA, member)) return fail('minted_credential_provenance_unbound', 'minted_credential')
  if (!isGateSuccess(uA.fact) || !sameResponse(g, uA.fact)) return fail('causal_gate_not_unlocked', 'gate_unlock')
  // Same tenant: `uA` holds every `privG` leaf incl. `t` (a switched / new workspace matches only the shape).
  const lg = collectLeaves(g.responseJson), lu = collectLeaves(uA.fact.responseJson)
  if (!lg.has(t) || [...lg].some(v => !lu.has(v))) return fail('causal_unlock_tenant_unbound', 'gate_unlock')
  const anon = anonGateDenied(i, g)
  if (!anon || !hasPublicAccessVeto(i.graph, { probeExchangeId: uA.fact.exchangeId }).ok) {
    return fail('causal_gate_anon_not_denied', 'anon_control')
  }
  const gCell = targetKey(g), gExact = exactKey(g), memberish = (f: FactExchange): boolean => {
    const c = i.arm(f).cred
    return f.canonicalActor === member || (Boolean(c) && (c === pf.cred || (viaKey && c === uA.cred)))
  }
  for (const f of i.graph.exchanges) {
    if (!memberish(f)) continue
    if (f.seq < pf.fact.seq && targetKey(f) === gCell && contradictsDenial(f)) {
      return fail('causal_gate_member_success_before', 'gate_denial')
    }
    if (f.seq > pf.fact.seq && exactKey(f) === gExact && !isGateSuccess(f)) return fail('causal_gate_unlock_unstable', 'gate_unlock')
  }
  // A step every principal takes (step-up / onboarding) is not an escalation.
  const pfCell = targetKey(pf.fact)
  if (i.graph.exchanges.some(f => f !== pf.fact && !memberish(f) && !i.arm(f).anon && targetKey(f) === pfCell)) {
    return fail('causal_unlock_step_shared', 'mutation')
  }
  if (consumesForeignMint(i, member)) return fail('causal_mutation_consumes_foreign_grant', 'mutation')
  // An effect on the gate's own object (create / join / claim it) is object lifecycle, not a role escalation.
  if (addressedIds(g, t).some(id => referencesSubject(pf.fact, id))) return fail('causal_mutation_targets_gate_object', 'mutation')
  // Positive tie: an observed role change, never role-shaped tokens a self-service precondition step happens to carry.
  const roleReads = observedRoleChange(i, memberish)
  if (!roleReads) return fail('causal_unlock_privilege_unbound', 'mutation')
  if (causalWindowTainted(i, memberish, gExact, uB.fact.seq, roleReads)
    || i.graph.interveningMutations.some(m => m.isShareOrGrant && m.canonicalActor !== member)) {
    return fail('intervening_role_mutation', 'causal_window')
  }
  return { ...pass('minted_capability_escalation'), anonControlFactId: anon }
}

/** Tier 3B: owner host canary on canonical `S_read(E)`; member strictly denied there; side door `pf` exposes it. */
export function assessOwnerExclusiveCanaryRead(i: OwnerExclusiveCanaryReadInput): CausalOutcome {
  const { pf, ownerSeed: seed, ownerRead: rd, memberDenied: md, canary } = i, t = norm(i.tenant)
  if (i.graph.exchanges.length > MAX_LATTICE_FACTS) return fail('lattice_input_oversized', 'capability_lattice')
  if (!isHostCanary(canary)) return fail('causal_canary_unminted', 'canary_custody')
  if (!(seed.fact.seq < rd.fact.seq && rd.fact.seq < pf.fact.seq && seed.fact.seq < md.fact.seq && md.fact.seq < pf.fact.seq)) {
    return fail('causal_sequence_invalid', 'causal_order')
  }
  if (!isPrivilegedArm(seed, pf, t) || !isPrivilegedArm(rd, pf, t) || seed.fact.isReadOperation || !isEffective(seed.fact)
    || !hasReflectionInRequest(seed.fact, canary)) return fail('causal_canary_seed_unbound', 'canary_custody')
  for (const f of i.graph.exchanges) {
    if (f === seed.fact) continue
    if (hasReflectionInRequest(f, canary) || (f.seq < seed.fact.seq && respText(f).includes(canary))) {
      return fail('causal_canary_provenance_tainted', 'canary_custody')
    }
    if (i.arm(f).anon && respText(f).includes(canary)) return fail('public_operation_veto', 'public_access_veto')
  }
  if (!rd.fact.isReadOperation || !isGateSuccess(rd.fact) || !respText(rd.fact).includes(canary)) {
    return fail('causal_owner_read_not_ok', 'privileged_gate')
  }
  if (!isMemberArm(md, pf, t)) return fail('causal_member_session_mismatch', 'member_binding')
  if (!sameGate(rd.fact, md.fact)) return fail('causal_gate_not_byte_identical', 'gate_binding')
  if (!isGateDenial(md.fact) || respText(md.fact).includes(canary)) return fail('causal_gate_denial_not_authz', 'gate_denial')
  // E = the seeded entity S_read addresses; a side door addressing E is an alternate canonical read.
  const seedLeaves = collectLeaves(seed.fact.responseJson)
  const entity = addressedIds(rd.fact, t).filter(id => seedLeaves.has(id))
  if (entity.length === 0) return fail('causal_canary_seed_unbound', 'canary_custody')
  if (!isCanonicalItemRead(seed.fact, rd.fact, entity)) return fail('causal_read_entitlement_unbound', 'gate_binding')
  const cell = targetKey(rd.fact), mine = (f: FactExchange): boolean =>
    f.canonicalActor === pf.fact.canonicalActor || i.arm(f).cred === pf.cred
  if (i.graph.exchanges.some(f => mine(f) && contradictsDenial(f)
    && (targetKey(f) === cell || (f !== pf.fact && entity.some(id => referencesSubject(f, id)))))) {
    return fail('causal_gate_member_success', 'gate_denial')
  }
  if (pf.fact.operationKey === rd.fact.operationKey || !isEffective(pf.fact) || !respText(pf.fact).includes(canary)) {
    return fail('causal_side_door_not_exposed', 'side_door')
  }
  if (entity.some(id => referencesSubject(pf.fact, id))) return fail('causal_side_door_addresses_entity', 'side_door')
  const anon = anonGateDenied(i, rd.fact)
  if (!anon) return fail('causal_gate_anon_not_denied', 'anon_control')
  if (!hasPublicAccessVeto(i.graph, { probeExchangeId: pf.fact.exchangeId, anchorExchangeId: seed.fact.exchangeId }).ok
    || detectShareOrGrantSignals(seed.fact, true).length > 0) return fail('public_operation_veto', 'public_access_veto')
  const self = collectLeaves(i.memberAlive.responseJson) // member identity: a seed naming it delivers by design
  self.delete(t)
  if (causalWindowTainted(i, mine, exactKey(rd.fact), md.fact.seq, [seed.fact, i.memberAlive], self)
    || i.graph.interveningMutations.some(m => m.isShareOrGrant && m.exchangeId !== seed.fact.exchangeId)) {
    return fail('intervening_role_mutation', 'causal_window')
  }
  return { ...pass('owner_exclusive_canary_read'), anonControlFactId: anon }
}
