/**
 * Recall v11 Move 4a — K3 Observed Capability Lattice (pure confirmation-kernel core).
 *
 * Orders principals by OBSERVED capability only — zero role-name tables, zero rank heuristics. Two principals
 * are compared solely on ONF-identical operations inside ONE tenant: same origin, canonical operation key,
 * concrete canonical target (path + sorted query) and canonical request-argument shape. Distinct auth states
 * of one user (e.g. pre/post step-up) are just distinct opaque principals ordered by the same evidence.
 *
 *   - Denial is strictly authorization: HTTP 401/403 (non-substantive) or a 2xx GraphQL envelope whose EVERY
 *     error carries `FORBIDDEN`/`UNAUTHENTICATED` with null data. 400/404/422/5xx and other typed errors are
 *     neutral (never a denial, never a success).
 *   - Success is 2xx + semantic `ok` + substantive, non-error body.
 *   - Edge `p ≺ q` needs >=1 stable witness cell (p only denied, q only succeeded, no replay disagreement) AND
 *     zero counter cells (p succeeded while q was denied, in any stability). Transitive closure follows; any
 *     principal on a closure cycle is poisoned and any inferred edge contradicted by a counter cell is dropped.
 *
 * Strictly pure and synchronous: no I/O, no clocks, no randomness, no module-level mutable state.
 */
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { FactExchange, FactPredicateOutcome } from '../fact-graph/types.ts'

/** Minimal structural fact view (any `FactExchange` qualifies). `replayVerified: false` marks a replay disagreement. */
export type CapabilityFact = Pick<FactExchange,
  | 'exchangeId' | 'seq' | 'origin' | 'transport' | 'operationKey' | 'pathAndQuery' | 'isReadOperation' | 'canonicalActor' | 'tenant'
  | 'status' | 'semanticOutcome' | 'hasTypedDenialError' | 'isSubstantive' | 'requestJson' | 'requestBody' | 'responseJson'
> & { readonly replayVerified?: boolean | null }

type CapabilityOutcome = 'success' | 'denied' | 'neutral' | 'unstable'

export interface TenantCapabilityLattice {
  readonly principals: readonly string[]
  /** `edgeKey(p, q)` present iff `p ≺ q` (q strictly dominates p) after closure and fail-closed pruning. */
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

/** Strict outcome: only 401/403 or an all-authz GraphQL error envelope is `denied`; validation/not-found/5xx stay `neutral`. */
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

/** Exact, order-canonical request VALUE encoding (sorted object keys, ordered arrays); `null` = too deep to key (fail closed). */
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

/** Split a request target; query pairs are percent-encoded before joining so `&`/`=` inside keys or values never collide. */
function splitTarget(pathAndQuery: string): { path: string; query: string } {
  const raw = pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  const pairs = qi >= 0 ? [...new URLSearchParams(raw.slice(qi + 1))].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`) : []
  return { path: qi >= 0 ? raw.slice(0, qi) : raw, query: pairs.sort().join('&') }
}

/** Lossy-by-design normalized path (case, duplicate/trailing slashes, dot-segments) — used ONLY to widen guard/counter scope. */
function looseTarget(pathAndQuery: string): string {
  const { path, query } = splitTarget(pathAndQuery), segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}?${query}`
}

/** Witness identity: byte-exact path + encoded query + exact request values. `null` when unkeyable (never a witness). */
function exactKey(f: CapabilityFact): string | null {
  const body = f.requestJson !== undefined && f.requestJson !== null ? canonValue(f.requestJson) : JSON.stringify(f.requestBody ?? null)
  const { path, query } = splitTarget(f.pathAndQuery)
  return body === null ? null : [norm(f.origin), f.operationKey, `${path}?${query}`, body].join(SEP)
}
/** Guard identity: same concrete (loosely normalized) target + argument shape. */
const targetKey = (f: CapabilityFact): string => [norm(f.origin), f.operationKey, looseTarget(f.pathAndQuery), argShape(f.requestJson)].join(SEP)
/** Capability identity: operation template + argument shape, across ALL concrete objects (object ACLs are not role evidence). */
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
  // Counter cells are operation-wide: p succeeding on ANY object of an operation where q was denied on ANY object.
  for (const byActor of cells.op.values()) {
    for (const [p, sp] of byActor) for (const [q, sq] of byActor) if (p !== q && sp.s > 0 && sq.d > 0) counter[idx.get(p)!]![idx.get(q)!] = true
  }
  // Witness: byte-identical request (p only denied, q only succeeded) AND operation-wide purity for both principals.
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

/** Build the per-tenant observed capability lattice. Oversized inputs fail closed to an empty lattice. */
export function buildCapabilityLattice(facts: readonly CapabilityFact[]): CapabilityLattice {
  const tenants = new Map<string, TenantCapabilityLattice>()
  if (facts.length > MAX_LATTICE_FACTS) return { tenants }
  for (const [tenant, cells] of groupByTenant(facts)) tenants.set(tenant, buildTenantLattice(cells))
  return { tenants }
}

/** True iff `superior` strictly dominates `inferior` (`inferior ≺ superior`) inside `tenant`. Never cross-tenant. */
export function assessCapabilityDominance(lattice: CapabilityLattice, tenant: string, inferior: string, superior: string): boolean {
  const p = norm(inferior), q = norm(superior), t = lattice.tenants.get(norm(tenant))
  return Boolean(t && p && q && p !== q && t.dominance.has(edgeKey(p, q)))
}

const uniqueById = (facts: readonly CapabilityFact[], id: string): CapabilityFact | null => {
  const hits = facts.filter(f => f.exchangeId === id)
  return hits.length === 1 ? hits[0]! : null
}

function collectLeaves(node: unknown, out: Set<string>, depth = 0): void {
  if (depth > MAX_VALUE_DEPTH) return
  if (Array.isArray(node)) for (const x of node) collectLeaves(x, out, depth + 1)
  else if (isRec(node)) for (const v of Object.values(node)) collectLeaves(v, out, depth + 1)
  else if (typeof node === 'string' || typeof node === 'number') out.add(norm(String(node)))
}

/** True iff the exchange names `subject` as a whole path segment, query value, or request leaf value (exact, case-folded). */
function referencesSubject(f: CapabilityFact, subject: string): boolean {
  if (!subject) return false
  const tokens = new Set<string>(), { path } = splitTarget(f.pathAndQuery)
  for (const seg of path.split('/')) tokens.add(norm(seg))
  const raw = f.pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) tokens.add(norm(v))
  collectLeaves(f.requestJson, tokens)
  return tokens.has(subject) || tokens.has(norm(encodeURIComponent(subject)))
}

/** A non-read exchange that may have changed server state (anything but a clean 4xx rejection counts). */
const mayHaveMutated = (f: CapabilityFact): boolean => !f.isReadOperation && !(typeof f.status === 'number' && f.status >= 400 && f.status < 500)

/**
 * Owner-demotion / superior-subject guard. Confirms only when a strictly inferior actor (`actor ≺ target` on the
 * PRE-mutation lattice, same tenant, evidence newer than any prior privilege change to either principal) performed a
 * successful mutation that NAMES the target subject, after which the target lost an operation it had executed (byte-identical
 * request: before = success, after = 401/403) with no other state change in between. Self-targeting is always rejected.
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
  // Stale-epoch guard: lattice evidence older than any earlier state change naming either principal is discarded.
  const epoch = Math.max(-Infinity, ...input.facts.filter(f => f !== m && f.seq < m.seq && mayHaveMutated(f)
    && (referencesSubject(f, as) || referencesSubject(f, ts))).map(f => f.seq))
  const lattice = buildCapabilityLattice(input.facts.filter(f => f.seq < m.seq && f.seq > epoch))
  if (!assessCapabilityDominance(lattice, tenant, a, t)) return fail('actor_not_strictly_inferior', 'capability_lattice')
  return pass('inferior_actor_revoked_superior_capability')
}
