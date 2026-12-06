/**
 * C17 Flash Swarm shared blackboard (Move 4, seam C17-E10 / C17-E12).
 *
 * One run-scoped, in-memory board that every swarm worker (World & Auth Scout, Hunter-Verifiers,
 * Sibling-Sweep workers) and the background `$0`-LLM matrix sweep read and write concurrently:
 *
 *   - host-attested app tenant IDs (never model claims: callers pass IDs the host attested on the wire);
 *   - discovered entity-creation wire recipes (so one worker's setup knowledge is reusable by all);
 *   - route / module work claims with lease expiry (no duplicate effort; per-origin coverage accounting);
 *   - kernel-confirmed findings + failed-attempt antipattern summaries (negative knowledge);
 *   - passive structured observations ingested from the request broker, the matrix sweep, and live REPL scripts.
 *
 * Lock-free by construction: every mutation is a synchronous check-and-set on the single JS event loop
 * (no `await` inside a critical section), so two workers racing for one claim resolve deterministically.
 * Every collection is bounded; drops are counted in `snapshot().truncated` and announced once per kind
 * through a `truncated` event (never silent). Listener failures are isolated and reported once.
 */
import { MAX_SINK_CALL_DEPTH } from '../run-safety-budgets.ts'
import { allocatePromptBudget, promptLineChars } from './prompt-budget.ts'
import type { PromptBudgetAllocatedEvent, PromptLane } from './prompt-budget.ts'

export interface SwarmWireRecipe {
  readonly entity: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  /** Field of the creation response that carries the minted entity ID (structured, never a raw body). */
  readonly producedIdField?: string
  readonly discoveredBy: string
}

export interface SwarmWorkClaim {
  readonly key: string
  readonly origin: string
  readonly module: string
  readonly workerId: string
  readonly claimedAtMs: number
  readonly leaseMs: number
}

/** Confirmation is decided by the kernel; the board only records and fans out kernel verdicts. */
export interface SwarmConfirmedFinding {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly oracle: string
  readonly summary: string
  readonly workerId: string
}

export interface SwarmAntipattern {
  readonly key: string
  readonly summary: string
  readonly count: number
}

export interface SwarmObservation {
  readonly source: 'request_broker' | 'matrix_sweep' | 'worker' | 'repl'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly status?: number
  readonly note?: string
}

export type SwarmTruncationKind =
  | 'recipes'
  | 'findings'
  | 'antipatterns'
  | 'observations'
  | 'tenants'

export type SwarmBlackboardEvent =
  | { readonly kind: 'tenant_attested'; readonly tenantId: string }
  | { readonly kind: 'recipe_recorded'; readonly recipe: SwarmWireRecipe }
  | { readonly kind: 'work_claimed'; readonly claim: SwarmWorkClaim }
  | { readonly kind: 'work_released'; readonly claim: SwarmWorkClaim; readonly outcome: string }
  | { readonly kind: 'finding_confirmed'; readonly finding: SwarmConfirmedFinding }
  | { readonly kind: 'antipattern_recorded'; readonly antipattern: SwarmAntipattern }
  | { readonly kind: 'observation_ingested'; readonly observation: SwarmObservation }
  | { readonly kind: 'truncated'; readonly collection: SwarmTruncationKind; readonly limit: number }
  | { readonly kind: 'prompt_budget_allocated'; readonly allocation: PromptBudgetAllocatedEvent }

export const DEFAULT_SWARM_BLACKBOARD_LIMITS = Object.freeze({
  maxTenants: 256,
  maxRecipes: 512,
  maxFindings: 1_000,
  maxAntipatterns: 512,
  maxObservations: 4_000,
})
export type SwarmBlackboardLimits = {
  readonly [K in keyof typeof DEFAULT_SWARM_BLACKBOARD_LIMITS]: number
}
export const DEFAULT_SWARM_CLAIM_LEASE_MS = 10 * 60_000
const MAX_SUMMARY_CHARS = 240 // kovo-cap: render:blackboard-summary-excerpt

export interface SwarmBlackboardOptions {
  readonly limits?: Partial<SwarmBlackboardLimits>
  readonly now?: () => number
  /** Called at most once with a concise note when a listener throws (later failures are dropped). */
  readonly onListenerError?: (note: string) => void
}

export interface SwarmBlackboardSnapshot {
  readonly tenantIds: readonly string[]
  readonly recipes: number
  readonly activeClaims: number
  readonly confirmedFindings: number
  readonly antipatterns: number
  readonly observations: number
  readonly originsVisited: readonly string[]
  readonly truncated: Readonly<Partial<Record<SwarmTruncationKind, number>>>
}

/** Logical family of a multiplexed protocol operation (`gql:mutation:x` -> `mutations`, `next-action:id` -> `actions`). */
const GQL_OP_FAMILY: Readonly<Record<string, string>> = {
  mutation: 'mutations',
  query: 'queries',
  subscription: 'subscriptions',
}
const TRPC_SEGMENT = 'trpc'

interface RouteShape {
  readonly module: string
  /** Operation family of a multiplexed protocol op (`mutations`, `queries`, `actions`, `trpc`, …), else `undefined`. */
  readonly family?: string
}

const isParamSegment = (seg: string): boolean =>
  seg.startsWith('{') || seg.startsWith(':') || seg.startsWith('[') || /^\d+$/.test(seg)

/** Static path prefix module; a tRPC mount keeps its router (`/api/trpc/doc.get` -> `api/trpc/doc`). */
function pathModuleOf(path: string): string {
  const segs = path.split('/').filter(Boolean)
  const out: string[] = []
  for (let i = 0; i < segs.length; i += 1) {
    const seg = segs[i]!
    if (isParamSegment(seg)) break
    out.push(seg.toLowerCase())
    if (seg.toLowerCase() === TRPC_SEGMENT) {
      const router = segs[i + 1]?.split('.')[0]?.split(',')[0]
      if (router && !isParamSegment(router)) out.push(router.toLowerCase())
      break
    }
    if (!isPrefixSegment(seg.toLowerCase()) || out.length >= 3) break
  }
  return out.length > 0 ? out.join('/') : '/'
}

/**
 * Structural route shape. Multiplexed protocol suffixes (`#gql:…`, `#next-action:…`, `#trpc:…`) and static
 * `<scheme>:<op>` forms (`trpc:doc.get`, `action:save`, `graphql:Mutation.f`) collapse into one compact family
 * module per mount (`graphql/mutations`, `metadata/queries`, `dashboard/actions`, `trpc/doc`) instead of one
 * single-op fragment per operation. A leading `METHOD ` (policy route hints) and an absolute URL origin are dropped.
 */
function routeShapeOf(pathTemplate: string): RouteShape {
  let t = pathTemplate.trim()
  const sp = t.indexOf(' ')
  if (sp > 0 && !t.startsWith('/')) t = t.slice(sp + 1).trim()
  const scheme = t.indexOf('://')
  if (scheme > 0) {
    const slash = t.indexOf('/', scheme + 3)
    t = slash >= 0 ? t.slice(slash) : '/'
  }
  const hash = t.indexOf('#')
  let path = (hash >= 0 ? t.slice(0, hash) : t).split('?')[0] ?? ''
  let op = hash >= 0 ? t.slice(hash + 1) : ''
  if (!path.startsWith('/') && path.indexOf(':') > 0) {
    op = path
    path = '/'
  }
  const base = pathModuleOf(path)
  const colon = op.indexOf(':')
  if (colon <= 0)
    return base.split('/').includes(TRPC_SEGMENT)
      ? { module: base, family: TRPC_SEGMENT }
      : { module: base }
  const protocol = op.slice(0, colon).toLowerCase()
  const rest = op.slice(colon + 1)
  const join = (...parts: string[]): string => [...(base === '/' ? [] : [base]), ...parts].join('/')
  if (protocol === TRPC_SEGMENT) {
    const router = (rest.split('.')[0] ?? '').toLowerCase()
    const mount = base.split('/').includes(TRPC_SEGMENT) ? [] : [TRPC_SEGMENT]
    const parts = [...mount, ...(router && !base.endsWith(`/${router}`) ? [router] : [])]
    return { module: parts.length > 0 ? join(...parts) : base, family: TRPC_SEGMENT }
  }
  let family = protocol
  if (protocol === 'gql' || protocol === 'graphql') {
    family = GQL_OP_FAMILY[(rest.split(/[:.]/)[0] ?? '').toLowerCase()] ?? 'operations'
  } else if (protocol === 'next-action' || protocol === 'action') {
    family = 'actions'
  }
  return { module: join(family), family }
}

/** Work-claim module: static path prefix (`/api/v1/orders/{id}` -> `api/v1/orders`), protocol ops grouped by family. */
export function routeModuleOf(pathTemplate: string): string {
  return routeShapeOf(pathTemplate).module
}

const isVersionLike = (seg: string): boolean => /^v\d+$/.test(seg)
const isPrefixSegment = (seg: string): boolean => seg === 'api' || isVersionLike(seg)

/** Bounded, string-only error excerpt for structured tool errors and telemetry. */
export function swarmErrorText(err: unknown, maxChars = 200): string {
  const text: string = err instanceof Error ? err.message : String(err)
  return text.slice(0, maxChars)
}

export const swarmClaimKey = (origin: string, module: string): string => `${origin}::${module}`
const clip = (value: string): string =>
  value.length > MAX_SUMMARY_CHARS ? `${value.slice(0, MAX_SUMMARY_CHARS)}…` : value

export interface SwarmWorkUnit {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
  /** Host-authored brief of a `hyp/*` / `proto/*` unit (route-module units use the generic hunt brief). */
  readonly brief?: string
}

/**
 * Structural priority tier of a work unit (lower runs first):
 *   0 `policy_lead`        — a white-box role-guard lead / guard asymmetry / host role premise binds into the module;
 *   1 `protocol_mutation`  — Server Actions, tRPC mutations, GraphQL mutations;
 *   2 `mutation`           — mutating REST routes;
 *   3 `read`               — GET-only / static surface.
 */
export type SwarmUnitTier = 0 | 1 | 2 | 3
export const SWARM_UNIT_TIER = Object.freeze({
  policy_lead: 0,
  protocol_mutation: 1,
  mutation: 2,
  read: 3,
} as const satisfies Record<string, SwarmUnitTier>)

/** Host-known priority signal for a module (derived from the AppKnowledgeIndex; never a model claim). */
export interface SwarmModuleSignal {
  /** Absent = applies to the module on every origin that has it. */
  readonly origin?: string
  /** Route template, `METHOD /path` route hint, or protocol op template (`/graphql#gql:mutation:x`). */
  readonly pathTemplate: string
  readonly tier: SwarmUnitTier
  /** Compact host-known label (hunter focus kickoff); never a raw body. */
  readonly label: string
}

/** Prefix of the Tier-0 white-box sink-hypothesis units (one per sink family x route cluster). */
export const SWARM_HYPOTHESIS_UNIT_PREFIX = 'hyp/'
/** Prefix of the Tier-1 protocol cluster units (one per origin x transport). */
export const SWARM_PROTOCOL_UNIT_PREFIX = 'proto/'

/** Structural view of a compiled sink hypothesis (`CompiledSinkHypothesis`; kernel lead, never a finding). */
export interface SwarmSinkHypothesisRef {
  readonly id: string
  readonly family: string
  readonly kind: string
  readonly operationKey: string
  readonly entrypointKind: string
  readonly hops: number
  readonly unboundParams: readonly string[]
}

export type SwarmProtocolTransport = 'graphql' | 'trpc' | 'next-action' | 'rest'

/** Host-known protocol cluster (counts only) a Tier-1 unit hunts. */
export interface SwarmProtocolCluster {
  readonly origin: string
  readonly transport: SwarmProtocolTransport
  readonly operations: number
  readonly mutations: number
}

/** Entrypoint kind of a sink hypothesis -> the protocol transport that reaches it live. */
const ENTRYPOINT_TRANSPORT: Readonly<Record<string, SwarmProtocolTransport>> = {
  http: 'rest',
  polyglot_controller: 'rest',
  server_action: 'next-action',
  trpc: 'trpc',
  graphql: 'graphql',
}
export const sinkHypothesisTransport = (h: Pick<SwarmSinkHypothesisRef, 'entrypointKind'>) =>
  ENTRYPOINT_TRANSPORT[h.entrypointKind] ?? 'rest'

/**
 * Structural risk score of a sink hypothesis (higher first): caller-controlled names reaching the sink unchecked weigh
 * double, and a sink nearer its entrypoint (fewer call hops) ranks above a deep one. No vocabulary, no family table.
 */
export function sinkHypothesisRisk(
  h: Pick<SwarmSinkHypothesisRef, 'hops' | 'unboundParams'>,
): number {
  return h.unboundParams.length * 2 + Math.max(0, MAX_SINK_CALL_DEPTH - h.hops)
}

/** Risk-ranked copy (stable tie-break by id, so the order is byte-stable for the shared KV prefix). */
export function rankSinkHypotheses<T extends SwarmSinkHypothesisRef>(hs: readonly T[]): T[] {
  return [...hs].sort(
    (a, b) =>
      sinkHypothesisRisk(b) - sinkHypothesisRisk(a) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  )
}

/** `hyp/<family>/<route cluster>` unit module of a hypothesis. */
export function hypothesisUnitModuleOf(
  h: Pick<SwarmSinkHypothesisRef, 'family' | 'operationKey'>,
): string {
  const cluster = routeModuleOf(h.operationKey)
  return `${SWARM_HYPOTHESIS_UNIT_PREFIX}${h.family}/${cluster === '/' ? 'root' : cluster}`
}

export const isHypothesisUnitModule = (module: string): boolean =>
  module.startsWith(SWARM_HYPOTHESIS_UNIT_PREFIX)
export const isProtocolUnitModule = (module: string): boolean =>
  module.startsWith(SWARM_PROTOCOL_UNIT_PREFIX)
/** Transport of a `proto/<transport>` unit module (undefined for any other module). */
export const protocolUnitTransport = (module: string): SwarmProtocolTransport | undefined =>
  isProtocolUnitModule(module)
    ? (module.slice(SWARM_PROTOCOL_UNIT_PREFIX.length) as SwarmProtocolTransport)
    : undefined

/** Tier-0 units: hypotheses grouped by sink family x route cluster, ranked by their riskiest member. */
function planHypothesisUnits(
  origin: string,
  hypotheses: readonly SwarmSinkHypothesisRef[],
): SwarmWorkUnit[] {
  const groups = new Map<
    string,
    { risk: number; ids: number; kinds: Set<string>; family: string }
  >()
  for (const h of hypotheses) {
    const module = hypothesisUnitModuleOf(h)
    const g = groups.get(module) ?? { risk: 0, ids: 0, kinds: new Set<string>(), family: h.family }
    g.risk = Math.max(g.risk, sinkHypothesisRisk(h))
    g.ids += 1
    g.kinds.add(h.kind)
    groups.set(module, g)
  }
  return [...groups.entries()]
    .sort(
      ([am, a], [bm, b]) => b.risk - a.risk || b.ids - a.ids || (am < bm ? -1 : am > bm ? 1 : 0),
    )
    .map(([module, g]) => ({
      origin,
      module,
      claimKey: swarmClaimKey(origin, module),
      brief:
        `Tier-0 sink hypotheses (${g.family}): ${g.ids} route-bound hypothesis(es) of kind ` +
        `${[...g.kinds].sort().join(', ')} compiled from the mounted source. Read each entrypoint and sink, then ` +
        'prove or refute every one live with a verify_finding verdict.',
    }))
}

/** Tier-1 units: one per (origin, transport) cluster with at least one operation, mutation-dense clusters first. */
function planProtocolUnits(
  origins: readonly string[],
  clusters: readonly SwarmProtocolCluster[],
): SwarmWorkUnit[] {
  const inScope = new Set(origins)
  return clusters
    .filter(c => c.operations > 0 && inScope.has(c.origin))
    .sort((a, b) => b.mutations - a.mutations || b.operations - a.operations)
    .map(c => {
      const module = `${SWARM_PROTOCOL_UNIT_PREFIX}${c.transport}`
      return {
        origin: c.origin,
        module,
        claimKey: swarmClaimKey(c.origin, module),
        brief:
          `Tier-1 protocol cluster ${c.transport} on ${c.origin}: ${c.operations} operation(s), ${c.mutations} ` +
          'mutating. Enumerate them with ctx.actions() in run_sandbox_script and exercise each mutation across personas.',
      }
    })
}

const NOT_FOUND_STATUS = 404

/**
 * A module is dead on an origin when its observed traffic carries at least one status and every observed status is
 * 404 (unmounted / marketing-only surface). Unobserved modules are never dead.
 */
export function swarmModuleIsDead(
  observations: ReadonlyArray<Pick<SwarmObservation, 'origin' | 'pathTemplate' | 'status'>>,
  origin: string,
  module: string,
): boolean {
  let seen = false
  for (const o of observations) {
    if (o.origin !== origin || o.status === undefined) continue
    if (routeModuleOf(o.pathTemplate) !== module) continue
    if (o.status !== NOT_FOUND_STATUS) return false
    seen = true
  }
  return seen
}

export interface SwarmPlanOptions {
  /** Pre-planned Tier-0 units (the pre-swarm `$0` Autorize dossiers' `autorize/*` units), ahead of every module. */
  readonly leadUnits?: readonly SwarmWorkUnit[]
  /** White-box route-bound sink hypotheses (`SessionStaticSurface.sinkHypotheses`): Tier-0 `hyp/*` units. */
  readonly hypotheses?: readonly SwarmSinkHypothesisRef[]
  /** Host-known protocol clusters (Server Actions, tRPC, GraphQL, mutating REST): Tier-1 `proto/*` units. */
  readonly protocols?: readonly SwarmProtocolCluster[]
  /** Observed exchanges (status-bearing); all-404 modules rank below every live module. */
  readonly observations?: ReadonlyArray<
    Pick<SwarmObservation, 'origin' | 'pathTemplate' | 'status'>
  >
}

export interface SwarmPlanRoute {
  readonly origin: string
  readonly pathTemplate: string
  readonly method?: string
  readonly isMutation?: boolean
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'MUTATION'])

function routeTier(r: SwarmPlanRoute, family: string | undefined): SwarmUnitTier {
  const mutating = r.isMutation === true || MUTATING_METHODS.has((r.method ?? '').toUpperCase())
  if (family === 'mutations' || family === 'actions' || (family === TRPC_SEGMENT && mutating))
    return SWARM_UNIT_TIER.protocol_mutation
  return mutating ? SWARM_UNIT_TIER.mutation : SWARM_UNIT_TIER.read
}

interface PlannedModule {
  readonly module: string
  readonly order: number
  tier: SwarmUnitTier
  /** Routes + signals at a tier better than `read` (tie-break: denser high-signal modules first). */
  weight: number
}

/** Module a signal binds to on one origin: exact module, else its nearest planned ancestor (`graphql` for `graphql/mutations`). */
function signalTarget(
  mods: ReadonlyMap<string, PlannedModule>,
  module: string,
): PlannedModule | undefined {
  const exact = mods.get(module)
  if (exact) return exact
  const segs = module.split('/')
  for (let n = segs.length - 1; n > 0; n -= 1) {
    const hit = mods.get(segs.slice(0, n).join('/'))
    if (hit) return hit
  }
  return undefined
}

/**
 * One unit per (origin, module), priority-ranked: the first round takes every origin's best module (so the first
 * wave still reaches every in-scope origin, interleaved by tier then origin order); the rest follow by tier, then
 * per-origin rank, then origin order — so policy-lead / protocol-mutation modules run before plain GET surface.
 * Route-less origins get `/`. Signals only re-rank modules that exist; they never mint work for unknown modules.
 * Observed all-404 modules rank after every live module. After the first origin-coverage wave come the Tier-0 `hyp/*`
 * sink-hypothesis units (white-box runs) and the Tier-1 `proto/*` protocol cluster units, then the remaining modules;
 * pre-planned `plan.leadUnits` (Tier-0 `autorize/*` anomaly units) precede everything.
 */
export function planSwarmWorkUnits(
  origins: readonly string[],
  routes: ReadonlyArray<SwarmPlanRoute>,
  signals: ReadonlyArray<SwarmModuleSignal> = [],
  plan: SwarmPlanOptions = {},
): SwarmWorkUnit[] {
  const observations = plan.observations ?? []
  /** Dead (all-404) modules rank after every live tier. */
  const rankOf = (origin: string, m: { module: string; tier: SwarmUnitTier }): number =>
    swarmModuleIsDead(observations, origin, m.module) ? SWARM_UNIT_TIER.read + 1 : m.tier
  const perOrigin = new Map<string, Map<string, PlannedModule>>(origins.map(o => [o, new Map()]))
  for (const r of routes) {
    const mods = perOrigin.get(r.origin)
    if (!mods) continue
    const shape = routeShapeOf(r.pathTemplate)
    const tier = routeTier(r, shape.family)
    const m = mods.get(shape.module)
    if (!m) {
      mods.set(shape.module, {
        module: shape.module,
        order: mods.size,
        tier,
        weight: tier < SWARM_UNIT_TIER.read ? 1 : 0,
      })
      continue
    }
    m.tier = Math.min(m.tier, tier) as SwarmUnitTier
    if (tier < SWARM_UNIT_TIER.read) m.weight += 1
  }
  for (const s of signals) {
    const module = routeModuleOf(s.pathTemplate)
    for (const [origin, mods] of perOrigin) {
      if (s.origin !== undefined && s.origin !== origin) continue
      const m = signalTarget(mods, module)
      if (!m) continue
      m.tier = Math.min(m.tier, s.tier) as SwarmUnitTier
      m.weight += 1
    }
  }
  const ranked = [...perOrigin.entries()].map(([origin, mods]) => {
    const list = [...mods.values()]
      .map(m => ({ ...m, rank: rankOf(origin, m) }))
      .sort((a, b) => a.rank - b.rank || b.weight - a.weight || a.order - b.order)
    return {
      origin,
      list:
        list.length > 0
          ? list
          : [{ module: '/', order: 0, rank: SWARM_UNIT_TIER.read as number, weight: 0 }],
    }
  })
  const cells = ranked.flatMap(({ origin, list }, originIdx) =>
    list.map((m, round) => ({ origin, module: m.module, rank: m.rank, round, originIdx })),
  )
  // First-wave origin coverage only for live modules; an origin whose best module is dead waits with the rest.
  const isFirst = (c: (typeof cells)[number]): boolean =>
    c.round === 0 && c.rank <= SWARM_UNIT_TIER.read
  const firstRound = cells
    .filter(isFirst)
    .sort((a, b) => a.rank - b.rank || a.originIdx - b.originIdx)
  const rest = cells
    .filter(c => !isFirst(c))
    .sort((a, b) => a.rank - b.rank || a.round - b.round || a.originIdx - b.originIdx)
  const hypothesisOrigin = origins[0]
  const hypothesisUnits =
    hypothesisOrigin !== undefined
      ? planHypothesisUnits(hypothesisOrigin, plan.hypotheses ?? [])
      : []
  const routeUnit = (c: { origin: string; module: string }): SwarmWorkUnit => ({
    origin: c.origin,
    module: c.module,
    claimKey: swarmClaimKey(c.origin, c.module),
  })
  return [
    ...(plan.leadUnits ?? []),
    ...firstRound.map(routeUnit),
    ...hypothesisUnits,
    ...planProtocolUnits(origins, plan.protocols ?? []),
    ...rest.map(routeUnit),
  ]
}

export class SwarmBlackboard {
  private readonly limits: SwarmBlackboardLimits
  private readonly now: () => number
  private readonly tenants = new Set<string>()
  private readonly recipes = new Map<string, SwarmWireRecipe>()
  private readonly claims = new Map<string, SwarmWorkClaim>()
  private readonly findings = new Map<string, SwarmConfirmedFinding>()
  private readonly antipatterns = new Map<string, SwarmAntipattern>()
  private readonly observations: SwarmObservation[] = []
  private readonly visited = new Set<string>()
  private readonly truncated: Partial<Record<SwarmTruncationKind, number>> = {}
  private readonly listeners = new Set<(event: SwarmBlackboardEvent) => void>()
  private readonly findingListeners = new Set<(finding: SwarmConfirmedFinding) => void>()
  private listenerFailed = false

  private readonly options: SwarmBlackboardOptions

  constructor(options: SwarmBlackboardOptions = {}) {
    this.options = options
    this.limits = { ...DEFAULT_SWARM_BLACKBOARD_LIMITS, ...options.limits }
    this.now = options.now ?? Date.now
  }

  /** Subscribe to every board event; returns an unsubscribe function. */
  onEvent(cb: (event: SwarmBlackboardEvent) => void): () => void {
    this.listeners.add(cb)
    return () => this.listeners.delete(cb)
  }

  /** C17-E12: fires synchronously once per newly recorded kernel-confirmed finding. */
  onConfirmedFinding(cb: (finding: SwarmConfirmedFinding) => void): () => void {
    this.findingListeners.add(cb)
    return () => this.findingListeners.delete(cb)
  }

  attestTenant(tenantId: string): boolean {
    const id = tenantId.trim()
    if (!id || this.tenants.has(id) || !this.admit('tenants', this.tenants.size, 'maxTenants')) {
      return false
    }
    this.tenants.add(id)
    this.emit({ kind: 'tenant_attested', tenantId: id })
    return true
  }

  tenantIds(): readonly string[] {
    return [...this.tenants]
  }

  /** Record an entity-creation recipe (first writer wins per entity + operation). */
  recordRecipe(recipe: SwarmWireRecipe): boolean {
    const key = `${recipe.entity}|${recipe.origin}|${recipe.method.toUpperCase()}|${recipe.pathTemplate}`
    if (this.recipes.has(key) || !this.admit('recipes', this.recipes.size, 'maxRecipes')) {
      return false
    }
    const stored = { ...recipe, method: recipe.method.toUpperCase() }
    this.recipes.set(key, stored)
    this.emit({ kind: 'recipe_recorded', recipe: stored })
    return true
  }

  recipesFor(entity?: string): readonly SwarmWireRecipe[] {
    const all = [...this.recipes.values()]
    return entity ? all.filter(r => r.entity === entity) : all
  }

  /**
   * Atomic claim of one origin/module work unit. Returns the claim, or `null` while another worker holds
   * an unexpired lease. Re-claiming by the holder refreshes the lease. Claiming marks the origin visited.
   */
  tryClaim(input: {
    origin: string
    module: string
    workerId: string
    leaseMs?: number
  }): SwarmWorkClaim | null {
    const key = swarmClaimKey(input.origin, input.module)
    const nowMs = this.now()
    const held = this.claims.get(key)
    if (held && held.workerId !== input.workerId && nowMs - held.claimedAtMs < held.leaseMs) {
      return null
    }
    const claim: SwarmWorkClaim = {
      key,
      origin: input.origin,
      module: input.module,
      workerId: input.workerId,
      claimedAtMs: nowMs,
      leaseMs: input.leaseMs ?? DEFAULT_SWARM_CLAIM_LEASE_MS,
    }
    this.claims.set(key, claim)
    this.visited.add(input.origin)
    this.emit({ kind: 'work_claimed', claim })
    return claim
  }

  /** Release a claim held by `workerId` (no-op for a foreign or missing claim). */
  releaseClaim(key: string, workerId: string, outcome: string): boolean {
    const held = this.claims.get(key)
    if (!held || held.workerId !== workerId) return false
    this.claims.delete(key)
    this.emit({ kind: 'work_released', claim: held, outcome: clip(outcome) })
    return true
  }

  activeClaims(): readonly SwarmWorkClaim[] {
    const nowMs = this.now()
    return [...this.claims.values()].filter(c => nowMs - c.claimedAtMs < c.leaseMs)
  }

  markOriginVisited(origin: string): void {
    this.visited.add(origin)
  }

  originsVisited(): readonly string[] {
    return [...this.visited]
  }

  /** Record a kernel-confirmed finding (dedupe by `findingId`) and fan it out to finding listeners. */
  recordConfirmedFinding(finding: SwarmConfirmedFinding): boolean {
    if (this.findings.has(finding.findingId)) return false
    if (!this.admit('findings', this.findings.size, 'maxFindings')) return false
    const stored = { ...finding, summary: clip(finding.summary) }
    this.findings.set(finding.findingId, stored)
    this.visited.add(finding.origin)
    this.emit({ kind: 'finding_confirmed', finding: stored })
    for (const cb of this.findingListeners) this.safely(() => cb(stored))
    return true
  }

  confirmedFindings(): readonly SwarmConfirmedFinding[] {
    return [...this.findings.values()]
  }

  /** Count a failed-attempt pattern so other workers skip it (summary is clipped, structured only). */
  recordAntipattern(key: string, summary: string): SwarmAntipattern | null {
    const prev = this.antipatterns.get(key)
    if (!prev && !this.admit('antipatterns', this.antipatterns.size, 'maxAntipatterns')) return null
    const next = { key, summary: clip(summary), count: (prev?.count ?? 0) + 1 }
    this.antipatterns.set(key, next)
    this.emit({ kind: 'antipattern_recorded', antipattern: next })
    return next
  }

  antipatternList(): readonly SwarmAntipattern[] {
    return [...this.antipatterns.values()].sort((a, b) => b.count - a.count)
  }

  /** Passive broker / matrix-sweep / REPL observation (bounded ring: the oldest entry is evicted). */
  ingestObservation(observation: SwarmObservation): void {
    if (this.observations.length >= this.limits.maxObservations) {
      this.observations.shift()
      this.noteTruncation('observations', this.limits.maxObservations)
    }
    const stored = observation.note ? { ...observation, note: clip(observation.note) } : observation
    this.observations.push(stored)
    this.visited.add(observation.origin)
    this.emit({ kind: 'observation_ingested', observation: stored })
  }

  /** Observations ingested from one source (e.g. `repl`: live `run_sandbox_script` exchanges shared with peers). */
  observationCount(source?: SwarmObservation['source']): number {
    return source
      ? this.observations.filter(o => o.source === source).length
      : this.observations.length
  }

  observationsFor(origin?: string): readonly SwarmObservation[] {
    return origin ? this.observations.filter(o => o.origin === origin) : [...this.observations]
  }

  snapshot(): SwarmBlackboardSnapshot {
    return {
      tenantIds: this.tenantIds(),
      recipes: this.recipes.size,
      activeClaims: this.activeClaims().length,
      confirmedFindings: this.findings.size,
      antipatterns: this.antipatterns.size,
      observations: this.observations.length,
      originsVisited: this.originsVisited(),
      truncated: { ...this.truncated },
    }
  }

  /**
   * Compact model-visible digest (structured fields only, never raw bodies), fitted to `maxChars` by the priority-ranked
   * `allocatePromptBudget`: the P0 count line is never trimmed, confirmed findings outrank recipes / claims, and
   * antipatterns go last; every trimmed or omitted lane is counted in the text and in a `prompt_budget_allocated` event.
   */
  renderDigest(maxChars = 2_400): string {
    const claims = this.activeClaims()
    const op = (o: { method: string; origin: string; pathTemplate: string }): string =>
      `${o.method} ${o.origin}${o.pathTemplate}`
    const lanes: PromptLane[] = [
      {
        id: 'system',
        items: [
          `tenants attested: ${this.tenants.size}; recipes: ${this.recipes.size}; ` +
            `confirmed: ${this.findings.size}; active claims: ${claims.length}`,
        ],
      },
      {
        id: 'confirmed',
        priority: 1,
        items: this.confirmedFindings().map(f => `confirmed ${f.oracle} ${op(f)}`),
      },
      {
        id: 'recipes',
        priority: 2,
        items: this.recipesFor().map(r => `recipe ${r.entity}: ${op(r)}`),
      },
      { id: 'claims', priority: 2, items: claims.map(c => `claimed ${c.key} by ${c.workerId}`) },
      {
        id: 'antipatterns',
        priority: 3,
        items: this.antipatternList().map(a => `avoid (${a.count}x) ${a.key}: ${a.summary}`),
      },
    ]
    const onAllocated = (allocation: PromptBudgetAllocatedEvent): void =>
      this.emit({ kind: 'prompt_budget_allocated', allocation })
    const opts = { surface: 'blackboard_digest', cost: promptLineChars, onAllocated }
    return allocatePromptBudget(maxChars, lanes, opts).text
  }

  private admit(
    kind: SwarmTruncationKind,
    size: number,
    limit: keyof SwarmBlackboardLimits,
  ): boolean {
    if (size < this.limits[limit]) return true
    this.noteTruncation(kind, this.limits[limit])
    return false
  }

  private noteTruncation(kind: SwarmTruncationKind, limit: number): void {
    const first = this.truncated[kind] === undefined
    this.truncated[kind] = (this.truncated[kind] ?? 0) + 1
    if (first) this.emit({ kind: 'truncated', collection: kind, limit })
  }

  private emit(event: SwarmBlackboardEvent): void {
    for (const cb of this.listeners) this.safely(() => cb(event))
  }

  private safely(fn: () => void): void {
    try {
      fn()
    } catch (err) {
      if (this.listenerFailed) return
      this.listenerFailed = true
      const note = swarmErrorText(err, 160)
      try {
        this.options.onListenerError?.(`swarm blackboard listener error: ${note}`)
      } catch {
        /* diagnostics must never throw into a worker loop */
      }
    }
  }
}
