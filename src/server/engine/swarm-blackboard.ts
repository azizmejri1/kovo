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
import { structuralPriorityTier } from '../discovery/audit/sink-hypothesis-slices.ts'
import type { RouteMatchTier } from '../discovery/audit/sink-template-compile.ts'
import { MAX_SINK_CALL_DEPTH, SWARM_MAX_BLUEPRINT_UNITS } from '../run-safety-budgets.ts'
import { allocatePromptBudget, promptLineChars } from './prompt-budget.ts'
import type { PromptBudgetAllocatedEvent, PromptLane } from './prompt-budget.ts'
import { routeModuleOf, routeShapeOf, TRPC_SEGMENT } from './swarm-route-shape.ts'
import { orderHypothesisUnitsByFamilyDiversity } from './swarm-hypothesis-unit-order.ts'
import { hypothesisImpactTracks } from './swarm-impact-rank.ts'
import { BlueprintGateLedger } from './swarm-blueprint-gate.ts'
import type { BlueprintRecipeCarrier } from './blueprint-recipe-executor.ts'
import { coalesceMicroUnits } from './swarm-unit-coalesce.ts'
import {
  applySignals,
  blueprintWorkUnit,
  chunkOversizedFamilies,
  clipSummary,
  hypothesisUnitRecipe,
  mintStaticOpModules,
  interleaveImpactFirst,
  noteModule,
  plannedModuleBrief,
  planProtocolUnits,
  routeTierTrack,
  SWARM_PROTOCOL_UNIT_PREFIX,
  SWARM_UNIT_TIER,
  swarmClaimKey,
  swarmModuleIsDead,
  withTrack,
  type PlannedModules,
  type SwarmModuleSignal,
  type SwarmUnitTier,
  type SwarmUnitTrack,
} from './swarm-unit-planning.ts'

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
  | 'blueprints'
  | 'auditedFiles'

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
  | {
      readonly kind: 'blueprint_enqueued'
      readonly unit: SwarmWorkUnit
      readonly blueprint: SwarmExploitBlueprint
    }

export const DEFAULT_SWARM_BLACKBOARD_LIMITS = Object.freeze({
  maxTenants: 256,
  maxRecipes: 512,
  maxFindings: 1_000,
  maxAntipatterns: 512,
  maxObservations: 4_000,
  maxBlueprints: SWARM_MAX_BLUEPRINT_UNITS,
  maxAuditedFiles: 20_000,
})
export type SwarmBlackboardLimits = {
  readonly [K in keyof typeof DEFAULT_SWARM_BLACKBOARD_LIMITS]: number
}
/** Abandoned-worker recovery lease: live workers renew it every turn (`touchLease`), so only a stalled holder lapses. */
export const DEFAULT_SWARM_CLAIM_LEASE_MS = 5 * 60_000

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
  /** Exploit Blueprint units streamed by the white-box Code Auditor (deduped). */
  readonly blueprints: number
  readonly originsVisited: readonly string[]
  readonly truncated: Readonly<Partial<Record<SwarmTruncationKind, number>>>
}

export {
  routeModuleOf,
  SWARM_PROTOCOL_UNIT_PREFIX,
  SWARM_UNIT_TIER,
  swarmClaimKey,
  swarmModuleIsDead,
}
export type { SwarmModuleSignal, SwarmUnitTier, SwarmUnitTrack }

/** Bounded, string-only error excerpt for structured tool errors and telemetry. */
export function swarmErrorText(err: unknown, maxChars = 200): string {
  const text: string = err instanceof Error ? err.message : String(err)
  return text.slice(0, maxChars)
}

/** `bp/*` units carry the typed CAM `recipe` + Turn-0 `turn0Diagnostic` (`BlueprintRecipeCarrier`). */
export interface SwarmWorkUnit extends BlueprintRecipeCarrier {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
  /** Host-authored brief of a `hyp/*` / `proto/*` unit (route-module units use the generic hunt brief). */
  readonly brief?: string
  /** Route module of a `bp/*` unit's endpoint (binds the compiled sink dossier to the blueprint hunter). */
  readonly routeModule?: string
  /** Max `structuralPriorityTier` (0..17) of the hypotheses a `hyp/*` unit binds (fair `bp/*` admission). */
  readonly structuralPriorityTier?: number
  /** Impact-first fair-share scheduling track (`interleaveImpactFirst`); untracked units ride `rest`. */
  readonly track?: SwarmUnitTrack
  /** Claim keys of the single-endpoint micro-units a coalesced unit also covers (`coalesceMicroUnits`). */
  readonly coalescedClaimKeys?: readonly string[]
  /** Scheduling pass: `2` = a Pass-2 retry (`mintPass2FrontierUnits`); omitted = Pass 1 (runs first on every lane). */
  readonly pass?: 1 | 2
}

/** Prefix of the streaming Code Auditor's Exploit Blueprint units (claimed ahead of every planned unit). */
export const SWARM_BLUEPRINT_UNIT_PREFIX = 'bp/'

/**
 * Read-only Code Auditor lead (source-derived, never a finding): one sink the auditor traced to a live entrypoint. A
 * hunter claims it as a work unit and proves or refutes it live through `verify_finding` (the kernel decides).
 */
export interface SwarmExploitBlueprint extends Pick<BlueprintRecipeCarrier, 'recipe'> {
  readonly vulnClass: string
  readonly origin: string
  readonly method: string
  readonly endpoint: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly authGap?: string
  readonly requestShape?: string
  readonly oracleId?: string
  readonly rationale?: string
  /** Guard file / evidence kind the auditor cites (re-opens a live-refuted root cause at Gate A). */
  readonly guardFile?: string
  readonly evidenceKind?: string
  readonly emittedBy: string
}

/** Outcome of `enqueueBlueprintUnit`: never a silent drop (a ceiling refusal carries the registered limit). */
export type SwarmBlueprintEnqueueResult =
  | { readonly enqueued: true; readonly unit: SwarmWorkUnit }
  | { readonly enqueued: false; readonly reason: 'duplicate' }
  | { readonly enqueued: false; readonly reason: 'ceiling'; readonly limit: number }

/** Blueprint-unit listener: the queued unit plus the blueprint it came from (signal-density ranking input). */
export type SwarmBlueprintListener = (unit: SwarmWorkUnit, blueprint: SwarmExploitBlueprint) => void

/** Canonical dedupe key `(method, endpoint, vulnClass, sinkFile)` of a blueprint. */
export const blueprintCanonicalKey = (
  b: Pick<SwarmExploitBlueprint, 'method' | 'endpoint' | 'vulnClass' | 'sinkFile'>,
): string => `${b.method.toUpperCase()} ${b.endpoint}|${b.vulnClass}|${b.sinkFile}`

/** Prefix of the Tier-0 white-box sink-hypothesis units (one per sink family x route cluster). */
export const SWARM_HYPOTHESIS_UNIT_PREFIX = 'hyp/'

/** Structural view of a compiled sink hypothesis (`CompiledSinkHypothesis`; kernel lead, never a finding). */
export interface SwarmSinkHypothesisRef {
  readonly id: string
  readonly family: string
  readonly kind: string
  readonly operationKey: string
  readonly entrypointKind: string
  readonly hops: number
  readonly unboundParams: readonly string[]
  readonly requestShapeHint?: string
  readonly routeMatchTier?: RouteMatchTier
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
 * Structural risk score of a sink hypothesis (higher first): the shared 18-band `structuralPriorityTier` (route
 * evidence tier x concrete `k=v` dispatch guard x multi-action alternates; the same primitive ranks code slices), then
 * the base score (unchecked caller-controlled names weigh double, fewer call hops rank higher) squashed into `[0, 1)`
 * so no unbound count can cross a band. No vocabulary.
 */
export function sinkHypothesisRisk(
  h: Pick<
    SwarmSinkHypothesisRef,
    'hops' | 'unboundParams' | 'operationKey' | 'requestShapeHint' | 'routeMatchTier'
  >,
): number {
  const base = h.unboundParams.length * 2 + Math.max(0, MAX_SINK_CALL_DEPTH - h.hops)
  return structuralPriorityTier(h) + Math.floor((base / (base + 1)) * 1000) / 1000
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

/**
 * Tier-0 units: hypotheses grouped by sink family x route cluster, round-robin across families (rarest family first,
 * then riskiest member) so a bulk family can never starve a rare one (`orderHypothesisUnitsByFamilyDiversity`).
 */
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
  return orderHypothesisUnitsByFamilyDiversity(
    [...groups].map(([module, g]) => ({ module, ...g })),
  ).map(({ module, ...g }) => ({
    origin,
    module,
    claimKey: swarmClaimKey(origin, module),
    structuralPriorityTier: Math.floor(g.risk),
    brief:
      `Tier-0 sink hypotheses (${g.family}): ${g.ids} route-bound hypothesis(es) of kind ` +
      `${[...g.kinds].sort().join(', ')} compiled from the mounted source. Read each entrypoint and sink, then ` +
      'prove or refute every one live with a verify_finding verdict.' +
      hypothesisUnitRecipe(g.family, g.kinds),
  }))
}

/** A source-derived (white-box) signal: planned only alongside white-box sink planning (`SwarmPlanOptions.hypotheses`). */
export interface SwarmWhiteBoxSignal extends SwarmModuleSignal {
  readonly whiteBox: true
}
export const isWhiteBoxSignal = (s: SwarmModuleSignal): boolean =>
  (s as Partial<SwarmWhiteBoxSignal>).whiteBox === true

export interface SwarmPlanOptions {
  /** Pre-planned Tier-0 units (the pre-swarm `$0` Autorize dossiers' `autorize/*` units), ahead of every module. */
  readonly leadUnits?: readonly SwarmWorkUnit[]
  /**
   * White-box route-bound sink hypotheses (`SessionStaticSurface.sinkHypotheses`): Tier-0 `hyp/*` units. Present = white-box
   * planning is on; absent (a `--seed-surface-only` ablation) also drops every {@link isWhiteBoxSignal} signal.
   */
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

/**
 * One unit per (origin, module), priority-ranked: the first round takes every origin's best module (so the first
 * wave still reaches every in-scope origin, interleaved by tier then origin order); the rest follow by tier, then
 * per-origin rank, then origin order — so policy-lead / protocol-mutation modules run before plain GET surface.
 * Route-less origins get `/`. Signals re-rank existing modules; only `staticOp` signals with no live module mint
 * work (`mintStaticOpModules`). Protocol families past `SWARM_MAX_OPS_PER_PROTOCOL_UNIT` ops split into bounded
 * op-domain chunks. Observed all-404 modules rank after every live module. Tracks merge impact-first
 * (`interleaveImpactFirst`): Tier-0 `hyp/*` units (`high_impact_sink` / `blueprint`) hold >= 75% of every prefix; the
 * first origin-coverage wave heads the CRUD share (`autorize`, `policy-lead` / `proto` / `rest`, `proto/*` clusters).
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
  const perOrigin = new Map<string, PlannedModules>(origins.map(o => [o, new Map()]))
  for (const r of routes) {
    const mods = perOrigin.get(r.origin)
    if (!mods) continue
    const shape = routeShapeOf(r.pathTemplate)
    noteModule(mods, shape, routeTier(r, shape.family), false)
  }
  const active = plan.hypotheses !== undefined ? signals : signals.filter(s => !isWhiteBoxSignal(s))
  mintStaticOpModules(perOrigin, origins[0], active)
  const chunked = new Map([...perOrigin].map(([o, mods]) => [o, chunkOversizedFamilies(o, mods)]))
  applySignals(perOrigin, chunked, active)
  const ranked = [...perOrigin.entries()].map(([origin, mods]) => {
    const list = [...mods.values()]
      .map(m => ({
        module: m.module,
        order: m.order,
        weight: m.weight,
        rank: rankOf(origin, m),
        brief: plannedModuleBrief(origin, m),
      }))
      .sort((a, b) => a.rank - b.rank || b.weight - a.weight || a.order - b.order)
    const fallback = {
      module: '/',
      order: 0,
      rank: SWARM_UNIT_TIER.read as number,
      weight: 0,
      brief: undefined,
    }
    return { origin, list: list.length > 0 ? list : [fallback] }
  })
  const cells = ranked.flatMap(({ origin, list }, originIdx) =>
    list.map((m, round) => ({
      origin,
      module: m.module,
      brief: m.brief,
      rank: m.rank,
      round,
      originIdx,
    })),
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
  const routeUnit = (c: { origin: string; module: string; brief?: string }): SwarmWorkUnit => ({
    origin: c.origin,
    module: c.module,
    claimKey: swarmClaimKey(c.origin, c.module),
    ...(c.brief !== undefined ? { brief: c.brief } : {}),
  })
  const routeTracks: Partial<Record<SwarmUnitTrack, SwarmWorkUnit[]>> = {}
  const tracked = (c: (typeof cells)[number]) => ({
    ...routeUnit(c),
    track: routeTierTrack(c.rank),
  })
  for (const c of rest) (routeTracks[routeTierTrack(c.rank)] ??= []).push(tracked(c))
  for (const [t, us] of Object.entries(routeTracks) as Array<[SwarmUnitTrack, SwarmWorkUnit[]]>)
    routeTracks[t] = coalesceMicroUnits(us, routes, t, observations)
  return interleaveImpactFirst(
    {
      ...routeTracks,
      autorize: withTrack(plan.leadUnits ?? [], 'autorize'),
      ...hypothesisImpactTracks(hypothesisUnits),
      proto: [
        ...withTrack(planProtocolUnits(origins, plan.protocols ?? []), 'proto'),
        ...(routeTracks.proto ?? []),
      ],
    },
    firstRound.map(tracked),
  )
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
  private readonly blueprints = new Set<string>()
  readonly blueprintGate = new BlueprintGateLedger() // C30 Gate-A root-cause saturation + refutation memory
  /** Shared deduplicated audited-file ledger of the sharded Code Auditors (file -> first auditing worker). */
  private readonly auditedFiles = new Map<string, string>()
  private readonly blueprintListeners = new Set<SwarmBlueprintListener>()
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

  /** Fires synchronously once per newly enqueued Exploit Blueprint unit (the coordinator queues it ahead of planned work). */
  onBlueprintUnit(cb: SwarmBlueprintListener): () => void {
    this.blueprintListeners.add(cb)
    return () => this.blueprintListeners.delete(cb)
  }

  /**
   * Stream one Code Auditor blueprint onto the board as a prioritized `bp/*` work unit. Deduped by the canonical
   * `(method, endpoint, vulnClass, sinkFile)` key; bounded by `SWARM_MAX_BLUEPRINT_UNITS` (each refusal counted under
   * `truncated.blueprints`). Every outcome is explicit: the new unit, or why it was not enqueued.
   */
  enqueueBlueprintUnit(blueprint: SwarmExploitBlueprint): SwarmBlueprintEnqueueResult {
    const key = blueprintCanonicalKey(blueprint)
    if (this.blueprints.has(key)) return { enqueued: false, reason: 'duplicate' }
    if (!this.admit('blueprints', this.blueprints.size, 'maxBlueprints'))
      return { enqueued: false, reason: 'ceiling', limit: this.limits.maxBlueprints }
    this.blueprints.add(key)
    const module = `${SWARM_BLUEPRINT_UNIT_PREFIX}${this.blueprints.size}/${blueprint.vulnClass}`
    const unit = blueprintWorkUnit(blueprint, module)
    this.emit({ kind: 'blueprint_enqueued', unit, blueprint })
    for (const cb of this.blueprintListeners) this.safely(() => cb(unit, blueprint))
    return { enqueued: true, unit }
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

  /** Heartbeat: extend `workerId`'s live claim to `expiresAtMs` (false for a foreign, missing or lapsed claim). */
  touchLease(key: string, expiresAtMs: number, workerId: string): boolean {
    const held = this.claims.get(key)
    if (!held || held.workerId !== workerId || this.now() - held.claimedAtMs >= held.leaseMs)
      return false
    this.claims.set(key, {
      ...held,
      leaseMs: Math.max(held.leaseMs, expiresAtMs - held.claimedAtMs),
    })
    return true
  }

  /** Board-clock lease deadline `ttlMs` from now (heartbeat renewals use the board clock). */
  leaseExpiryFromNow(ttlMs: number = DEFAULT_SWARM_CLAIM_LEASE_MS): number {
    return this.now() + ttlMs
  }

  /** Claims whose lease lapsed without a heartbeat (abandoned-worker recovery candidates). */
  expiredClaims(): readonly SwarmWorkClaim[] {
    const nowMs = this.now()
    return [...this.claims.values()].filter(c => nowMs - c.claimedAtMs >= c.leaseMs)
  }

  /** First auditor of `file` wins; returns the earlier auditing worker when a different one already audited it. */
  claimAuditedFile(file: string, workerId: string): string | null {
    const prior = this.auditedFiles.get(file)
    if (prior !== undefined) return prior === workerId ? null : prior
    if (this.admit('auditedFiles', this.auditedFiles.size, 'maxAuditedFiles'))
      this.auditedFiles.set(file, workerId)
    return null
  }

  /** Release a claim held by `workerId` (no-op for a foreign or missing claim). */
  releaseClaim(key: string, workerId: string, outcome: string): boolean {
    const held = this.claims.get(key)
    if (!held || held.workerId !== workerId) return false
    this.claims.delete(key)
    this.emit({ kind: 'work_released', claim: held, outcome: clipSummary(outcome) })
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
    const stored = { ...finding, summary: clipSummary(finding.summary) }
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
    const next = { key, summary: clipSummary(summary), count: (prev?.count ?? 0) + 1 }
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
    const stored = observation.note
      ? { ...observation, note: clipSummary(observation.note) }
      : observation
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
      blueprints: this.blueprints.size,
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
