/**
 * Polyglot Mode 2 / Mode 3 baseline pool (pure, zero transport): which recorded victim / attacker reads the witness
 * planner may replay as a collection baseline anchor, in parity with the verifier's `isCleanEmptyQueryGet` harvest.
 *
 *   - REST / Next.js App Router RSC Flight collection GETs: bodyless reads whose query args carry no baseline-shaped id
 *     or terminal value (`?page=1&limit=20`; an RSC `?_rsc=<cache key>`); the replayer drops the query
 *     (`canonicalBaseline`), so the replayed anchor is the empty-query collection read the verifier harvests. An RSC
 *     read of a dynamic detail route (`/<collection>/[id]`) is never a collection anchor.
 *   - tRPC / GraphQL / RPC reads are replayed as recorded, so they are admitted exactly when the verifier's shared
 *     `isCleanEmptyQueryGet` admits the recorded envelope (empty input, numeric / boolean scalars, or values equal to
 *     the reading persona's attested own tenant scope — `ownScopeValues`; never an argument-name wordlist).
 *
 * Also the Mode 3 Flight positional-argument FK adapter: a top-level Server Action argument (`[<envId>, { name }]`)
 * holding an opaque id that the page route also carries is an FK of the route's preceding collection segment.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { isHostMarkerToken } from '../inline/choreograph-primitives.ts'
import {
  baselineIdKeyKind,
  isCleanEmptyQueryGet,
  isValidBaselineId,
} from '../inline/live-tenancy-baseline-helpers.ts'
import type { ModePlanContext } from './trace-witness-modes.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase()
const tenantOf = (ps: ReadonlyMap<string, ResolvedPersona>, p: string) => norm(ps.get(p)?.tenantRef)
const isOk = (f: Readonly<HostExchangeFact>) =>
  f.status !== null && f.status >= 200 && f.status < 300
const headerOf = (f: Readonly<HostExchangeFact>, name: string): string =>
  Object.entries(f.requestHeaders)
    .find(([k]) => norm(k) === name)?.[1]
    ?.trim() ?? ''
// @syntactic-regex: wire-grammar — Next.js App Router RSC cache-busting query key.
const RSC_CACHE_KEY_RE = /^_rsc$/

// @syntactic-regex: English plural grammar (`-ies` -> `-y`, sibilant `-es`, plain `-s`; never `-ss` / Latin `-us`).
const PLURAL_RULES: readonly (readonly [RegExp, string])[] = [
  [/([^aeiou])ies$/i, '$1y'],
  [/(ss|x|z|ch|sh)es$/i, '$1'],
  [/([^su])s$/i, '$1'],
]
/** Syntactic singular of a collection path segment (`surveys` -> `survey`, `addresses` -> `address`). */
export function singularizeSegment(seg: string): string {
  for (const [re, to] of PLURAL_RULES) if (re.test(seg)) return seg.replace(re, to)
  return seg
}

/** True when a route template ends with a dynamic parameter segment (`:id`, `{id}`, `[id]`). */
export function endsWithDynamicSegment(pathTemplate: string): boolean {
  const last = (pathTemplate.split(/[?#]/)[0] ?? '').split('/').filter(Boolean).at(-1) ?? ''
  return last.startsWith(':') || last.startsWith('{') || last.startsWith('[')
}

// @syntactic-regex: wire-grammar — API version path segment (`v1`, `v2`, `v1.0`), never a resource identifier.
const PATH_VERSION_SEG_RE = /^v\d+(?:\.\d+)?$/i

/**
 * Target-entity / FK slot value (the ONE predicate the planner, Mode 2 list vetting, and factory seeding share): a
 * digit-bearing path segment, or a query / body baseline-shaped id or id-keyed scalar (`id`, `surveyId`; integer PKs).
 * Low-cardinality format / enum / pagination args (`media=json`, `type:"DOCUMENT"`, `perPage=20`) never qualify.
 */
export function isEntityRefSlotValue(slot: Pick<SlotNode, 'location' | 'path' | 'value'>): boolean {
  if (typeof slot.value !== 'string' && typeof slot.value !== 'number') return false
  const v = String(slot.value)
  if (!v || v.trim() !== v || v.length > 128 || !/^[A-Za-z0-9_.:~-]+$/.test(v)) return false
  // A host-written marker (`kovo_rb_*` / `kovo_tc_*`) is free text the agent seeded, never an entity ref.
  if (isHostMarkerToken(v)) return false
  // Path segments need a digit: procedure / route words (`doc.byId`, `conversations`) and API versions (`v1`) are never entity refs.
  if (slot.location === 'path') return /\d/.test(v) && !PATH_VERSION_SEG_RE.test(v)
  return isValidBaselineId(v) || baselineIdKeyKind(slotPropertyKey(slot.path)) !== null
}

/** A mutable scalar query / body argument (never a protocol-control, Flight sentinel or Flight control part). */
export const isArgLeaf = (l: SlotNode) =>
  l.mutable &&
  l.kind === 'scalar' &&
  (l.location === 'query' || l.location === 'body') &&
  l.meta?.protocolControl !== true &&
  l.meta?.flightSentinel !== true &&
  l.meta?.flightControlPart !== true &&
  l.value !== null &&
  l.value !== undefined

const isCleanEmptyGet = (f: Readonly<HostExchangeFact>, ownScope?: ReadonlySet<string>) =>
  isCleanEmptyQueryGet(
    {
      method: f.method,
      path: f.pathAndQuery,
      requestHeaders: f.requestHeaders,
      ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}),
    },
    ownScope,
  )

/**
 * Attested caller-own scope values of a persona: its vault tenant ref, the tenant header values attested for that
 * tenant, and persona-ledger container ids the tenant owns. A read argument equal to one of these scopes the listing
 * to the caller's OWN tenant (structural value equality; never guessed from the argument name).
 */
export function ownScopeValues(ctx: ModePlanContext, persona: string): ReadonlySet<string> {
  const t = tenantOf(ctx.personas, persona)
  const out = new Set<string>()
  if (!t) return out
  const ref = ctx.personas.get(persona)?.tenantRef?.trim()
  if (ref) out.add(ref)
  for (const v of ctx.tenantHeadersByTenant.get(t)?.values() ?? []) if (v.trim()) out.add(v.trim())
  for (const e of ctx.tenantEntities ?? [])
    if (norm(e.tenant) === t && e.resourceId.trim()) out.add(e.resourceId.trim())
  return out
}

/** A Next.js App Router RSC Flight navigation read (`RSC: 1`). */
export const isRscFlightRead = (s: TraceStep): boolean => headerOf(s.fact, 'rsc') === '1'

/**
 * Clean victim/attacker baseline for the witness planner: a 2xx read that is either a clean empty-query read (under
 * the reader's attested `ownScope`) or whose query / tRPC / GraphQL arguments carry NO baseline-shaped id and NO target
 * entity / FK value of the terminal (`terminalCarried`), so the listing is not scoped to the record under test.
 * `exempt` leaves (canonicalized-away RSC cache args) are never vetted.
 */
export function isUnscopedListRead(
  s: TraceStep,
  terminalCarried: ReadonlySet<string>,
  exempt: (leaf: SlotNode) => boolean = () => false,
  ownScope?: ReadonlySet<string>,
): boolean {
  if (!isOk(s.fact) || !s.tpl.decoded.isReadOperation) return false
  if (isCleanEmptyGet(s.fact, ownScope)) return true
  if (Object.keys(s.fact.requestHeaders).some(k => norm(k) === 'range')) return false
  return s.tpl.tree.leaves.every(l => {
    if (!isArgLeaf(l) || exempt(l)) return true
    const v = String(l.value)
    return !isValidBaselineId(v.trim()) && !terminalCarried.has(v) && !terminalCarried.has(v.trim())
  })
}

/**
 * Mode 2 / Mode 3 baseline anchor across protocols (see module doc). REST: an unscoped bodyless read whose vetted
 * query args (and an RSC collection read's cache key) are canonicalized away at replay. Non-REST: the verifier's
 * shared clean-read predicate over the recorded envelope under the reader's attested `ownScope`. An RSC read of a
 * dynamic detail route never qualifies.
 */
export function isReplayableCollectionOrScopedRead(
  s: TraceStep,
  terminalCarried: ReadonlySet<string>,
  ownScope?: ReadonlySet<string>,
): boolean {
  const rsc = isRscFlightRead(s)
  if (rsc && endsWithDynamicSegment(s.tpl.decoded.key.pathTemplate)) return false
  const rest = s.tpl.decoded.transport === 'rest'
  const canonicalized = (l: SlotNode): boolean =>
    rest && rsc && l.location === 'query' && RSC_CACHE_KEY_RE.test(l.path.split('.').at(-1) ?? '')
  if (!isUnscopedListRead(s, terminalCarried, canonicalized, ownScope)) return false
  if (isCleanEmptyGet(s.fact, ownScope)) return true
  return rest && !(s.fact.rawRequestBody ?? '').trim()
}

/** True when a planned anchor is a polyglot (non-REST envelope or RSC Flight) collection read. */
export const isPolyglotBaselineAnchor = (s: TraceStep): boolean =>
  s.tpl.decoded.transport !== 'rest' || isRscFlightRead(s)

/** Target entity / FK values the terminal carries in its patchable query/body/path slots, plus attested tenant headers. */
export function terminalCarried(ctx: ModePlanContext): Set<string> {
  const out = new Set<string>()
  for (const l of ctx.terminal.tpl.tree.leaves) {
    if (l.mutable && l.kind === 'scalar' && isEntityRefSlotValue(l)) out.add(String(l.value))
  }
  for (const [k, v] of Object.entries(ctx.terminal.fact.requestHeaders))
    if (ctx.allowedTenantHeaders.has(norm(k)) && v.trim()) out.add(v.trim())
  return out
}

/**
 * Baseline pool of a mode plan: cited steps plus uncited persona-attributed facts, and the cross-tenant victim
 * candidates (latest first) that replay as a collection baseline anchor.
 */
export function collectBaselinePool(ctx: ModePlanContext) {
  const carried = terminalCarried(ctx)
  const cited = new Set(ctx.steps.map(s => s.fact.exchangeId))
  const pool = [...ctx.steps]
  for (const f of ctx.sourceLog.orderedExchanges()) {
    if (cited.has(f.exchangeId)) continue
    // Uncited `anon` reads sending only a persona-minted credential act as that persona (fail-closed attribution).
    const actor = ctx.attributeActor?.(f) ?? f.actor
    if (actor && ctx.personas.has(actor))
      pool.push({
        fact: actor === f.actor ? f : { ...f, actor },
        persona: actor,
        tpl: ctx.templateOf(f),
      })
  }
  const attT = tenantOf(ctx.personas, ctx.terminal.persona)
  const seen = new Set<string>()
  const candidates = [...pool].reverse().filter(s => {
    const id = s.fact.exchangeId
    const vt = tenantOf(ctx.personas, s.persona)
    if (seen.has(id) || s.fact.seq >= ctx.terminal.fact.seq || s.persona === ctx.terminal.persona)
      return false
    if (ctx.hops.includes(s) || !vt || vt === attT) return false
    return (
      isReplayableCollectionOrScopedRead(s, carried, ownScopeValues(ctx, s.persona)) &&
      Boolean(seen.add(id))
    )
  })
  return { pool, candidates, carried }
}

/**
 * Flight positional-argument FK relation field (Mode 3 adapter): a top-level Next.js Server Action argument
 * (`body.<n>`, an opaque baseline-shaped id) that the page route also carries is an FK of the route's preceding
 * collection segment (`/environments/<envId>/surveys` + `[<envId>, {...}]` -> `environmentId`). `null` otherwise.
 */
export function flightPositionalFkField(
  leaf: SlotNode,
  tpl: CompiledRequestTemplate,
): string | null {
  if (tpl.decoded.transport !== 'next-action' || !leaf.mutable || leaf.location !== 'body')
    return null
  if (typeof leaf.value !== 'string' || !isValidBaselineId(leaf.value.trim())) return null
  if (!/^body\.\d+$/.test(leaf.path)) return null
  const segs = tpl.tree.leaves.filter(l => l.location === 'path')
  const at = segs.find(l => String(l.value) === leaf.value)?.meta?.pathSegmentIndex
  if (typeof at !== 'number') return null
  const prev = segs.find(l => l.meta?.pathSegmentIndex === at - 1)?.value
  const stem =
    typeof prev === 'string' && /^[A-Za-z][A-Za-z_-]*$/.test(prev) ? singularizeSegment(prev) : ''
  return stem ? `${stem}Id` : null
}
