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
  | 'status' | 'semanticOutcome' | 'hasTypedDenialError' | 'isSubstantive' | 'requestJson' | 'responseJson'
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

const MAX_LATTICE_FACTS = 4096, MAX_LATTICE_PRINCIPALS = 64, MAX_SHAPE_DEPTH = 6, MAX_SHAPE_ITEMS = 16, MAX_GQL_ERRORS = 32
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

function canonicalTarget(pathAndQuery: string): string {
  const raw = pathAndQuery.split('#')[0] ?? '', qi = raw.indexOf('?')
  const path = ((qi >= 0 ? raw.slice(0, qi) : raw).replace(/\/+$/, '')) || '/'
  const pairs = qi >= 0 ? [...new URLSearchParams(raw.slice(qi + 1))].map(([k, v]) => `${k}=${v}`).sort() : []
  return `${path}?${pairs.join('&')}`
}

/** ONF cell identity: origin + operation key + concrete canonical target + argument shape (tenant is keyed separately). */
function cellKey(f: CapabilityFact): string {
  return [norm(f.origin), f.operationKey, canonicalTarget(f.pathAndQuery), argShape(f.requestJson)].join(SEP)
}

interface CellStats { s: number; d: number; u: number }
type TenantCells = Map<string, Map<string, CellStats>>

function groupByTenant(facts: readonly CapabilityFact[]): Map<string, TenantCells> {
  const out = new Map<string, TenantCells>()
  for (const f of facts) {
    const tenant = norm(f.tenant), actor = norm(f.canonicalActor)
    if (!tenant || !actor) continue
    const outcome = classifyCapabilityOutcome(f)
    if (outcome === 'neutral') continue
    const cells = out.get(tenant) ?? new Map<string, Map<string, CellStats>>()
    out.set(tenant, cells)
    const key = cellKey(f), byActor = cells.get(key) ?? new Map<string, CellStats>()
    cells.set(key, byActor)
    const st = byActor.get(actor) ?? { s: 0, d: 0, u: 0 }
    byActor.set(actor, st)
    if (outcome === 'success') st.s += 1
    else if (outcome === 'denied') st.d += 1
    else st.u += 1
  }
  return out
}

function buildTenantLattice(cells: TenantCells): TenantCapabilityLattice {
  const principals = [...new Set([...cells.values()].flatMap(m => [...m.keys()]))].sort()
  const n = principals.length
  if (n > MAX_LATTICE_PRINCIPALS) return { principals: Object.freeze(principals), dominance: new Set<string>() }
  const idx = new Map(principals.map((p, i) => [p, i] as const))
  const witness: boolean[][] = principals.map(() => new Array<boolean>(n).fill(false))
  const counter: boolean[][] = principals.map(() => new Array<boolean>(n).fill(false))
  for (const byActor of cells.values()) {
    for (const [p, sp] of byActor) {
      for (const [q, sq] of byActor) {
        if (p === q) continue
        const i = idx.get(p)!, j = idx.get(q)!
        if (sp.s > 0 && sq.d > 0) counter[i]![j] = true
        if (sp.d > 0 && sp.s === 0 && sp.u === 0 && sq.s > 0 && sq.d === 0 && sq.u === 0) witness[i]![j] = true
      }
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

/**
 * Owner-demotion / superior-subject guard. Confirms only when a strictly inferior actor (`actor ≺ target` on the
 * PRE-mutation lattice, same tenant) performed a successful mutation after which the target lost an operation it
 * had executed (same ONF cell: before = success, after = 401/403). Self-targeting is always rejected.
 */
export function evaluateSuperiorTargetMutation(input: SuperiorTargetMutationInput): FactPredicateOutcome {
  const a = norm(input.actor), t = norm(input.target)
  if (!a || !t) return fail('missing_principal', 'principal_binding')
  if (a === t) return fail('self_target_mutation', 'principal_binding')
  const as = norm(input.actorSubjectId), ts = norm(input.targetSubjectId)
  if (as && ts && as === ts) return fail('self_target_mutation', 'principal_binding')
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
  const cell = cellKey(b)
  if (cellKey(r) !== cell || cellKey(m) === cell) return fail('readback_not_onf_identical', 'readback_binding')
  if (!(b.seq < m.seq && m.seq < r.seq)) return fail('readback_order', 'readback_binding')
  if (classifyCapabilityOutcome(b) !== 'success' || classifyCapabilityOutcome(r) !== 'denied') {
    return fail('capability_not_revoked', 'capability_readback')
  }
  const sameCell = input.facts.filter(f => norm(f.tenant) === tenant && cellKey(f) === cell)
  for (const f of sameCell) {
    const who = norm(f.canonicalActor), o = classifyCapabilityOutcome(f)
    if (who === t && o === 'unstable') return fail('readback_unstable', 'capability_readback')
    if (who === t && f.seq < m.seq && o === 'denied') return fail('target_access_unstable_before', 'capability_readback')
    if (who === t && f.seq > m.seq && o === 'success') return fail('target_access_restored', 'capability_readback')
    if (who !== t && who && o === 'denied' && f.seq > m.seq && sameCell.some(g => norm(g.canonicalActor) === who
      && g.seq < m.seq && classifyCapabilityOutcome(g) === 'success')) return fail('revocation_not_target_specific', 'capability_readback')
  }
  const lattice = buildCapabilityLattice(input.facts.filter(f => f.seq < m.seq))
  if (!assessCapabilityDominance(lattice, tenant, a, t)) return fail('actor_not_strictly_inferior', 'capability_lattice')
  return pass('inferior_actor_revoked_superior_capability')
}
