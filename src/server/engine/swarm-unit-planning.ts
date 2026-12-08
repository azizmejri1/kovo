/**
 * Swarm work-unit planning primitives (split from `swarm-blackboard.ts`, which re-exports the tier table and signal
 * type): structural unit tiers, per-origin planned modules, static-op minting, bounded protocol-family chunking, and
 * signal re-ranking. `planSwarmWorkUnits` (blackboard) composes them. Also the `bp/*` Exploit Blueprint unit (typed
 * recipe brief `recipeUnitBrief`; `blueprintBrief` only for a recipe-less lead) and the compute_expr /
 * query_differential Mode D proof recipes `bp/*` / `hyp/*` hunters carry.
 */
import { SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS } from '../core/budgets/run-safety-budgets-swarm.ts'
import {
  AUTH_TAKEOVER_PROVE_RECIPE,
  isAuthTakeoverClass,
} from '../verify/compiler/auth-takeover-hints.ts'
import { isMissingAuthClass } from '../verify/compiler/missing-auth-hints.ts'
import { sinkClassOfKind } from '../discovery/audit/sink-high-impact-families.ts'
import {
  fileBoundaryAliasHint,
  normalizeComputeExprAlias,
  normalizeQueryDiffAlias,
} from '../verify/compiler/non-authz-script-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import {
  BOOLEAN_DIFF_SCRIPT_EXAMPLE,
  INJECTION_SCRIPT_EXAMPLE,
} from '../verify/inline/differential-arg-shaping.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../verify/script/plain-reproducer-shim.ts'
import { isRecoverableTurn0Failure, recipeUnitBrief } from './blueprint-recipe-executor.ts'
import type {
  SwarmExploitBlueprint,
  SwarmObservation,
  SwarmProtocolCluster,
  SwarmWireRecipe,
  SwarmWorkClaim,
  SwarmWorkUnit,
} from './swarm-blackboard.ts'
import {
  resolveSwarmCrudUnitTurnCap,
  type SwarmCrudUnitTurnCap,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import {
  impactAdmissionEvent,
  isHighImpactTrack,
  mergeImpactFirst,
  SwarmImpactAdmissionCounter,
  type ImpactTrack,
  type SwarmImpactAdmissionEvent,
} from './swarm-impact-rank.ts'
import type { WorkClassLease } from './swarm-turn-leases.ts'
import {
  chunkProtocolFamily,
  isRouteTemplate,
  protocolChunkBrief,
  routeModuleOf,
  routeShapeOf,
  staticModuleBrief,
} from './swarm-route-shape.ts'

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
  /** Source-declared op (white-box): mints a unit when no live module binds it (`mintStaticOpModules`). */
  readonly staticOp?: boolean
}

export interface PlannedModule {
  readonly module: string
  readonly order: number
  tier: SwarmUnitTier
  /** Routes + signals at a tier better than `read` (tie-break: denser high-signal modules first). */
  weight: number
  /** Protocol op names -> best tier (family modules; chunked past `SWARM_MAX_OPS_PER_PROTOCOL_UNIT`). */
  readonly ops: Map<string, SwarmUnitTier>
  /** Source-known ops that minted this module (no live wire frame bound it); 0 for a live module. */
  minted: number
  brief?: string
}
export type PlannedModules = Map<string, PlannedModule>

export function noteModule(
  mods: PlannedModules,
  shape: ReturnType<typeof routeShapeOf>,
  tier: SwarmUnitTier,
  minted: boolean,
): void {
  let m = mods.get(shape.module)
  if (!m) {
    m = { module: shape.module, order: mods.size, tier, weight: 0, ops: new Map(), minted: 0 }
    mods.set(shape.module, m)
  }
  m.tier = Math.min(m.tier, tier) as SwarmUnitTier
  if (minted) m.minted += 1
  else if (tier < SWARM_UNIT_TIER.read) m.weight += 1
  if (shape.op !== undefined)
    m.ops.set(shape.op, Math.min(m.ops.get(shape.op) ?? tier, tier) as SwarmUnitTier)
}

/** Module a signal binds to on one origin: exact module, else its nearest planned ancestor (`graphql` for `graphql/mutations`). */
function signalTarget<T>(mods: ReadonlyMap<string, T>, module: string): T | undefined {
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
 * Static-op work minting: a `staticOp` signal (white-box tRPC procedure, GraphQL op, paired Server Action, route-shaped
 * role premise) whose module no live route binds mints a unit on its own in-scope origin, else on `origins[0]`, so a
 * zero-wire-frame harvest still hands every source-declared router / module to a hunter.
 */
export function mintStaticOpModules(
  perOrigin: ReadonlyMap<string, PlannedModules>,
  mintOrigin: string | undefined,
  signals: ReadonlyArray<SwarmModuleSignal>,
): void {
  const live = new Map(
    [...perOrigin].map(([o, mods]) => [o, new Map([...mods.keys()].map(k => [k, k]))]),
  )
  for (const s of signals) {
    const origin = s.origin ?? mintOrigin
    const mods = origin !== undefined ? perOrigin.get(origin) : undefined
    if (!s.staticOp || !mods || !isRouteTemplate(s.pathTemplate)) continue
    const shape = routeShapeOf(s.pathTemplate)
    if (signalTarget(live.get(origin!)!, shape.module) === undefined)
      noteModule(mods, shape, s.tier, true)
  }
}

/** Splits every protocol family module past `SWARM_MAX_OPS_PER_PROTOCOL_UNIT` ops into op-domain chunk modules. */
export function chunkOversizedFamilies(
  origin: string,
  mods: PlannedModules,
): Map<string, Map<string, string>> {
  const chunkOf = new Map<string, Map<string, string>>()
  for (const m of [...mods.values()]) {
    const chunks = chunkProtocolFamily(m.module, [...m.ops.keys()])
    if (chunks.length < 2) continue
    mods.delete(m.module)
    const route = new Map<string, string>()
    chunks.forEach((c, k) => {
      const tiers = c.ops.map(op => m.ops.get(op)!)
      mods.set(c.module, {
        module: c.module,
        order: m.order + k / chunks.length,
        tier: Math.min(...tiers) as SwarmUnitTier,
        weight: tiers.filter(t => t < SWARM_UNIT_TIER.read).length,
        ops: new Map(c.ops.map(op => [op, m.ops.get(op)!])),
        minted: m.minted > 0 ? c.ops.length : 0,
        brief: protocolChunkBrief(origin, c, k, chunks.length),
      })
      for (const op of c.ops) route.set(op, c.module)
    })
    chunkOf.set(m.module, route)
  }
  return chunkOf
}

/** Signal re-rank: chunked families bind by op; everything else by exact module or nearest planned ancestor. */
export function applySignals(
  perOrigin: ReadonlyMap<string, PlannedModules>,
  chunked: ReadonlyMap<string, ReadonlyMap<string, ReadonlyMap<string, string>>>,
  signals: ReadonlyArray<SwarmModuleSignal>,
): void {
  for (const s of signals) {
    const shape = routeShapeOf(s.pathTemplate)
    for (const [origin, mods] of perOrigin) {
      if (s.origin !== undefined && s.origin !== origin) continue
      const byOp = chunked.get(origin)?.get(shape.module)
      const m = byOp ? mods.get(byOp.get(shape.op ?? '') ?? '') : signalTarget(mods, shape.module)
      if (!m) continue
      m.tier = Math.min(m.tier, s.tier) as SwarmUnitTier
      if (s.tier < SWARM_UNIT_TIER.read) m.weight += 1
    }
  }
}

/** Host-authored brief of a planned module: chunk brief, else the static-mint brief, else none (generic hunt brief). */
export const plannedModuleBrief = (origin: string, m: PlannedModule): string | undefined =>
  m.brief ??
  (m.minted > 0 ? staticModuleBrief(origin, m.module, m.minted, [...m.ops.keys()]) : undefined)

/** A `compute_expr` oracle id (`ssti` / `code_eval` / `cmdi`). */
export type ComputeExprOracle = NonNullable<ReturnType<typeof normalizeComputeExprAlias>>
const COMPUTE_EXPR_FAMILY = 'compute_expr'

/**
 * The `compute_expr` oracle a blueprint label names (vulnClass, else the first token of `oracleId`), resolved only
 * through the runtime oracle table + the compute-expression alias table; the bare family id defaults to `ssti`.
 */
export function computeExprOracleOf(
  vulnClass?: string,
  oracleId?: string,
): ComputeExprOracle | null {
  for (const raw of [vulnClass, oracleId?.split(' ')[0]]) {
    const t = raw?.trim().toLowerCase() ?? ''
    if (
      Object.hasOwn(NON_AUTHZ_ORACLE_FAMILY, t) &&
      NON_AUTHZ_ORACLE_FAMILY[t] === COMPUTE_EXPR_FAMILY
    )
      return t as ComputeExprOracle
    const alias = normalizeComputeExprAlias(t)
    if (alias) return alias
    if (t === COMPUTE_EXPR_FAMILY) return 'ssti'
  }
  return null
}

/**
 * Mode D compute_expr proof recipe: only `ctx.prove.injection` inside ONE `verify_finding({ oracle, script })` mints the
 * host-custody arithmetic challenges (a sandbox scriptRunId cannot settle compute_expr).
 */
export const computeExprProveRecipe = (oracle: ComputeExprOracle = 'ssti'): string =>
  `Mode D recipe (compute_expr): verify_finding({ oracle: "${oracle}", script }) whose script calls ` +
  `${INJECTION_SCRIPT_EXAMPLE} with vulnClass: '${oracle}' (control = benign literal, probe = expression in the same ` +
  'slot; the host mints the arithmetic challenges). Never settle it with a run_sandbox_script scriptRunId. ' +
  'Before probing, read the entrypoint and sink file header/prolog and enclosing macro/directive wrappers with ' +
  'read_source to match the declared template or evaluator dialect rather than guessing a single generic syntax. ' +
  'Send every k=v dispatch-guard param from `request shape:` on BOTH the control and probe arms. ' +
  'On probe_unhealthy (host-computed output absent), re-check the declared syntax/macro nesting via read_source ' +
  'to align the probe dialect around {{expr}}, and retry each listed `alternate routes:` route for raw unescaped output. ' +
  'Pass query params in structured query: { ... } objects (or top-level shared query) so special characters are encoded; ' +
  'you may omit control to auto-derive the benign control arm from probe.'

/** Host-minted boolean-pair oracles (`query_differential` family) a Mode D `ctx.prove.booleanDiff` script settles. */
export type QueryDiffOracle = 'sqli_boolean' | 'nosqli'
const QUERY_DIFF_FAMILY = 'query_differential'

/**
 * `query_differential` oracle of a blueprint's vulnClass / oracle id: `nosqli` keeps its oracle; `sqli_boolean` and
 * `sqli_error` (an error-only probe can never confirm) both settle through the host-stamped `sqli_boolean` pair.
 */
export function queryDiffOracleOf(vulnClass: string, oracleId?: string): QueryDiffOracle | null {
  for (const raw of [vulnClass, oracleId?.split(' ')[0]]) {
    const t = raw?.trim().toLowerCase() ?? ''
    const alias = normalizeQueryDiffAlias(t)
    if (alias) return alias
    if (
      !Object.hasOwn(NON_AUTHZ_ORACLE_FAMILY, t) ||
      NON_AUTHZ_ORACLE_FAMILY[t] !== QUERY_DIFF_FAMILY
    )
      continue
    return t === 'nosqli' ? 'nosqli' : 'sqli_boolean'
  }
  return null
}

/**
 * Mode D query_differential proof recipe: only `ctx.prove.booleanDiff` inside ONE `verify_finding({ oracle, script })`
 * mints and stamps the host boolean pair, so cited exchangeIds, a sandbox scriptRunId or a reproducer cannot settle it
 * (and any of them beside `script` wins handle precedence and drops the script).
 */
export const queryDiffProveRecipe = (oracle: QueryDiffOracle = 'sqli_boolean'): string =>
  `Mode D recipe (query_differential): verify_finding({ oracle: "${oracle}", script }) ONLY - omit exchangeIds, ` +
  'scriptRunId and reproducer (any of them beside script drops the script; they carry no host boolean-pair stamp). ' +
  "Prefer the 1-template form: await ctx.prove.booleanDiff({ method, path: '/<route>', persona: '<non-owner>', " +
  "booleanBase: '<valid>', json: { items: [{ '<f>': '{{bool}}' }] } }) (exactly one {{bool}} leaf; nested JSON " +
  `stays in place), or the 3-arm form ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}. {{boolTrue}}/{{boolFalse}} already carry ` +
  'base + delimiter + predicate + comment, so never wrap placeholders in extra combinators or comments. ' +
  'Never settle it with a run_sandbox_script scriptRunId.'

/**
 * Mode D outbound-fetch (SSRF) proof recipe: only `ctx.prove.oob` inside ONE `verify_finding({ oracle: "ssrf", script })`
 * mints the HMAC canary with its inert control twin and the K4 boundary tier (readback / IMDS). A blind sandbox
 * `ctx.oob.mint()` callback has neither and fails closed as `oob_external_blind_webhook_only`.
 */
export const ssrfProveRecipe = (): string =>
  'Mode D recipe (outbound fetch / ssrf): verify_finding({ oracle: "ssrf", script }) ONLY - omit scriptRunId and ' +
  'exchangeIds, and never ctx.oob.mint() (a blind sandbox callback has no inert control twin or readback and fails ' +
  "oob_external_blind_webhook_only). await ctx.prove.oob({ vulnClass: 'ssrf', inject: { target: '/<route>', method, " +
  "body: { url: '{{readbackJsonUrl}}' }, persona: '<non-owner>', readback: { target: '/<route>/{{probe.id}}' } } }) " +
  "so the fetched canary body is read back (2-step readback), or set url to '{{imdsUrl}}' for an internal-boundary " +
  'hit. Never settle it with a run_sandbox_script scriptRunId.'

/** Mode D path-traversal / archive-slip proof recipe: only `ctx.prove.fileBoundary` stamps the lab FS sentinel. */
export const fileBoundaryProveRecipe = (): string =>
  'Mode D recipe (file_boundary / path_traversal): verify_finding({ script }) ONLY - omit scriptRunId and exchangeIds. ' +
  "await ctx.prove.fileBoundary({ mode: 'out_of_root_read', persona: '<non-owner>', baseline, control, variant: " +
  "{ path } }) with enough '../' segments before {{sentinelPath}} (or the absolute {{sentinelPath}}); writes / archive " +
  "extraction use mode 'out_of_root_write' | 'archive_slip' with {{sentinelDir}}/{{fileNonce}}. Never settle it " +
  'with a run_sandbox_script scriptRunId.'

/**
 * Structural boundary-oracle recipe of one class label (oracle id, vulnClass, sink family, hypothesis kind or sink
 * class): the `ssrf` oracle or an `outbound_*` family / kind / sink class -> `ssrfProveRecipe`; a file-boundary alias
 * or the `path_archive` sink class -> `fileBoundaryProveRecipe`; else null.
 */
export function boundaryProveRecipeOf(label: string | null | undefined): string | null {
  const t = label?.trim().toLowerCase().split(' ')[0] ?? ''
  if (!t) return null
  const sinkClass = sinkClassOfKind(t)
  if (t === 'ssrf' || t.startsWith('outbound_') || sinkClass === 'outbound_fetch')
    return ssrfProveRecipe()
  if (fileBoundaryAliasHint(t) !== null || t === 'path_archive' || sinkClass === 'path_archive')
    return fileBoundaryProveRecipe()
  return null
}

const MAX_SUMMARY_CHARS = 240 // kovo-cap: render:blackboard-summary-excerpt
/** Bounded blackboard / brief excerpt (explicit `…` suffix when clipped). */
export const clipSummary = (value: string): string =>
  value.length > MAX_SUMMARY_CHARS ? `${value.slice(0, MAX_SUMMARY_CHARS)}…` : value
const clipRequestShape = (value: string): string =>
  value.length > SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS
    ? `${value.slice(0, SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS)}…[truncated]`
    : value

/** `bp/*` Exploit Blueprint work unit on the high-impact `blueprint` track; a typed recipe rides the unit verbatim. */
export const blueprintWorkUnit = (b: SwarmExploitBlueprint, module: string): SwarmWorkUnit => ({
  origin: b.origin,
  module,
  claimKey: swarmClaimKey(b.origin, module),
  ...(b.recipe
    ? { recipe: b.recipe, brief: recipeUnitBrief(b.origin, b.recipe) }
    : { brief: blueprintBrief(b) }),
  routeModule: routeModuleOf(b.endpoint),
  track: 'blueprint',
})

/** Legacy hunter brief of a recipe-less `bp/*` lead (proof path chosen by the blueprint's oracle class). */
export function blueprintBrief(b: SwarmExploitBlueprint): string {
  const sink = b.sinkLine !== undefined ? `${b.sinkFile}:${b.sinkLine}` : b.sinkFile
  const ceOracle = computeExprOracleOf(b.vulnClass, b.oracleId)
  const qdOracle = ceOracle ? null : queryDiffOracleOf(b.vulnClass, b.oracleId)
  const takeover =
    isAuthTakeoverClass(b.vulnClass) ||
    isAuthTakeoverClass(b.oracleId?.split(' ')[0]) ||
    b.oracleId?.includes('prove.authTakeover') === true
  const boundary = boundaryProveRecipeOf(b.vulnClass) ?? boundaryProveRecipeOf(b.oracleId)
  return [
    `Exploit Blueprint (white-box Code Auditor, ${b.vulnClass}): ${b.method} ${b.endpoint} on ${b.origin} reaches ` +
      `sink ${sink}.`,
    b.authGap ? `Auth gap: ${clipSummary(b.authGap)}` : '',
    b.requestShape ? `Request shape: ${clipRequestShape(b.requestShape)}` : '',
    b.oracleId ? `Suggested oracle: ${b.oracleId}` : '',
    b.rationale ? `Rationale: ${clipSummary(b.rationale)}` : '',
    isMissingAuthClass(b.vulnClass) || isMissingAuthClass(b.oracleId?.split(' ')[0])
      ? `Confirm the handler with read_source, then submit ONE Mode D verify_finding({ script }); ${MISSING_AUTH_PROVE_RECIPE} ` +
        'On reject follow its nextHint. complete() only after a verify_finding verdict.'
      : takeover
        ? `Confirm the transition handler with read_source, then submit ONE Mode D verify_finding({ script }); ` +
          `${AUTH_TAKEOVER_PROVE_RECIPE} On reject follow its nextHint. complete() only after a verify_finding verdict.`
        : ceOracle
          ? `Confirm the sink with read_source, then submit ONE Mode D verify_finding({ oracle: "${ceOracle}", script }); ` +
            `${computeExprProveRecipe(ceOracle)} On reject follow its nextHint. complete() only after a verify_finding verdict.`
          : qdOracle
            ? `Confirm the sink with read_source, then submit ONE Mode D verify_finding({ oracle: "${qdOracle}", script }); ` +
              `${queryDiffProveRecipe(qdOracle)} On reject follow its nextHint. complete() only after a verify_finding verdict.`
            : boundary
              ? `Confirm the sink with read_source, then submit ONE Mode D verify_finding({ script }); ${boundary} ` +
                'On reject follow its nextHint. complete() only after a verify_finding verdict.'
              : 'Confirm the sink with read_source, prove it live with a control vs. variant run_sandbox_script, and submit the ' +
                'scriptRunId to verify_finding; on reject follow its nextHint. complete() only after a verify_finding verdict.',
  ]
    .filter(Boolean)
    .join('\n')
}

/**
 * Mode D recipe suffix of a Tier-0 `hyp/*` unit brief, chosen by its sink family / hypothesis kinds: CWE-306, an
 * auth-state transition (`ctx.prove.authTakeover`), compute_expr, query_differential, or an outbound-fetch / file-boundary
 * sink (`ctx.prove.oob` / `ctx.prove.fileBoundary`; '' for the rest).
 */
export function hypothesisUnitRecipe(family: string, kinds: ReadonlySet<string>): string {
  if (family === 'authentication' || kinds.has('missing_authentication'))
    return (
      ' CWE-306: confirm the missing identity check with read_source, then submit ONE Mode D verify_finding({ script }) ' +
      `following the dossier request shape and guarded sibling; ${MISSING_AUTH_PROVE_RECIPE}`
    )
  if ([...kinds].some(k => isAuthTakeoverClass(k)))
    return ` Auth-state transition: confirm the transition handler with read_source, then ${AUTH_TAKEOVER_PROVE_RECIPE}`
  if (family === 'expression_eval') return ` ${computeExprProveRecipe('ssti')}`
  if (family === 'query_injection') return ` ${queryDiffProveRecipe('sqli_boolean')}`
  const boundary = [family, ...kinds].map(boundaryProveRecipeOf).find(Boolean)
  return boundary ? ` ${boundary}` : ''
}

/** Run-unique claim key of one origin/module work unit (re-exported by `swarm-blackboard.ts`). */
export const swarmClaimKey = (origin: string, module: string): string => `${origin}::${module}`

/** Prefix of the Tier-1 protocol cluster units (one per origin x transport). */
export const SWARM_PROTOCOL_UNIT_PREFIX = 'proto/'

/** Tier-1 units: one per (origin, transport) cluster with at least one operation, mutation-dense clusters first. */
export function planProtocolUnits(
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

/**
 * Weighted fair-share scheduling track of a planned unit. High-impact: `high_impact_sink` (crawled-space live-bound
 * white-box `hyp/*` sink hypotheses) and `blueprint` (other `hyp/*` sink hypotheses). CRUD sweeps: `autorize` (pre-swarm
 * Tier-0 dossiers), `policy-lead` (role-guard lead modules), `proto` (protocol clusters + protocol-mutation modules)
 * and `rest` (plain REST / read surface).
 */
export type SwarmUnitTrack = ImpactTrack

/**
 * Fair-share weights `high_impact_sink : blueprint : autorize : policy-lead : proto : rest` = 5:4:4:3:2:2: the two
 * high-impact tracks hold 9/20 = `SWARM_HIGH_IMPACT_MIN_SHARE` of the slots, the CRUD sweep tracks 11/20 (declaration
 * order breaks ties). `interleaveImpactFirst` additionally enforces that share on every prefix.
 */
export const SWARM_TRACK_WEIGHTS: Readonly<Record<SwarmUnitTrack, number>> = Object.freeze({
  high_impact_sink: 5,
  blueprint: 4,
  autorize: 4,
  'policy-lead': 3,
  proto: 2,
  rest: 2,
})

/** Track of a planned route-module unit from its structural tier. */
export const routeTierTrack = (tier: number): SwarmUnitTrack =>
  tier === SWARM_UNIT_TIER.policy_lead
    ? 'policy-lead'
    : tier === SWARM_UNIT_TIER.protocol_mutation
      ? 'proto'
      : 'rest'

export const withTrack = (
  units: readonly SwarmWorkUnit[],
  track: SwarmUnitTrack,
): SwarmWorkUnit[] => units.map(u => ({ ...u, track }))

/**
 * Smooth weighted round-robin across tracks (deterministic; order kept within each track). A bulk track (e.g. 86
 * `autorize/*` dossier units) takes at most its weight share of every 10 admissions while any other track has work, and
 * empty tracks yield their share to the rest, so no non-empty track is starved.
 */
export function interleaveFairShare<T>(tracks: Partial<Record<SwarmUnitTrack, readonly T[]>>): T[] {
  const order = Object.keys(SWARM_TRACK_WEIGHTS) as SwarmUnitTrack[]
  const queues = order.map(t => ({
    w: SWARM_TRACK_WEIGHTS[t],
    items: [...(tracks[t] ?? [])],
    credit: 0,
  }))
  const out: T[] = []
  for (;;) {
    const live = queues.filter(q => q.items.length > 0)
    if (live.length === 0) return out
    let best = live[0]!
    for (const q of live) {
      q.credit += q.w
      if (q.credit > best.credit) best = q
    }
    best.credit -= live.reduce((n, q) => n + q.w, 0)
    out.push(best.items.shift()!)
  }
}

/**
 * Impact-first merge of tracked units: high-impact tracks (`high_impact_sink`, `blueprint`) and CRUD tracks each
 * fair-share interleave, then `mergeImpactFirst` keeps >= `SWARM_HIGH_IMPACT_MIN_SHARE` of every prefix high-impact.
 * `leadCrud` (first-wave origin coverage) heads the CRUD stream, so it never preempts a Tier-0 `hyp/*` unit.
 */
export function interleaveImpactFirst<T>(
  tracks: Partial<Record<SwarmUnitTrack, readonly T[]>>,
  leadCrud: readonly T[] = [],
): T[] {
  const high: Partial<Record<SwarmUnitTrack, readonly T[]>> = {}
  const crud: Partial<Record<SwarmUnitTrack, readonly T[]>> = {}
  for (const [t, items] of Object.entries(tracks) as Array<[SwarmUnitTrack, readonly T[]]>)
    (isHighImpactTrack(t) ? high : crud)[t] = items
  return mergeImpactFirst(interleaveFairShare(high), [...leadCrud, ...interleaveFairShare(crud)])
}

/** Re-interleave a live unit queue (in place, impact-first) after `added` units join it; untracked units ride `rest`. */
export function requeueFairShare(queue: SwarmWorkUnit[], added: readonly SwarmWorkUnit[]): void {
  const tracks: Partial<Record<SwarmUnitTrack, SwarmWorkUnit[]>> = {}
  for (const u of [...queue, ...added])
    (tracks[u.track ?? 'rest'] ??= []).push({ ...u, track: u.track ?? 'rest' })
  queue.splice(0, queue.length, ...interleaveImpactFirst(tracks))
}

/** A worked differential lead retryable on Pass 2 once new seed knowledge for its resource lands on the board. */
export interface Pass2RetryCandidate {
  readonly unit: SwarmWorkUnit
  readonly seedMark: number
}

export interface Pass2FrontierInput {
  readonly origins: readonly string[]
  readonly observations: ReadonlyArray<
    Pick<SwarmObservation, 'origin' | 'method' | 'pathTemplate' | 'status'>
  >
  /** Claim keys of every unit planned / minted so far (never re-minted). */
  readonly knownClaimKeys: ReadonlySet<string>
  readonly retryable: readonly Pass2RetryCandidate[]
  /** Current resource-scoped seed mark of a lead (`recipes on its resource + attested tenants`). */
  readonly seedMarkOf: (unit: SwarmWorkUnit) => number
  readonly isQuarantined: (origin: string) => boolean
}

export interface Pass2FrontierResult {
  readonly units: readonly SwarmWorkUnit[]
  readonly observedModules: number
  readonly retried: readonly Pass2RetryCandidate[]
}

/**
 * `$0`-LLM Pass-2 frontier refresh: newly observed live (non-404, status-bearing) operation modules no unit covers mint
 * targeted `rest` / `proto` units, and worked-but-unconfirmed differential leads whose resource-scoped seed mark the
 * board has since outgrown (a new entity recipe on its resource / a new attested tenant premise) re-mint once on their
 * original track as `pass: 2` units (never admitted while a Pass-1 unit is queued). Pure; the caller dedupes.
 */
export function mintPass2FrontierUnits(input: Pass2FrontierInput): Pass2FrontierResult {
  const inScope = new Set(input.origins)
  const fresh = new Map<
    string,
    { origin: string; module: string; ops: Set<string>; mutating: boolean }
  >()
  for (const o of input.observations) {
    if (o.status === undefined || o.status === NOT_FOUND_STATUS || !inScope.has(o.origin)) continue
    const module = routeModuleOf(o.pathTemplate)
    const key = swarmClaimKey(o.origin, module)
    if (input.knownClaimKeys.has(key) || input.isQuarantined(o.origin)) continue
    const g = fresh.get(key) ?? {
      origin: o.origin,
      module,
      ops: new Set<string>(),
      mutating: false,
    }
    g.ops.add(`${o.method.toUpperCase()} ${o.pathTemplate}`)
    g.mutating ||= MUTATING_HTTP.has(o.method.toUpperCase())
    fresh.set(key, g)
  }
  const observed: SwarmWorkUnit[] = [...fresh].map(([claimKey, g]) => ({
    origin: g.origin,
    module: g.module,
    claimKey,
    track: g.mutating ? 'proto' : 'rest',
    brief:
      `Pass-2 frontier: ${g.ops.size} live operation(s) on ${g.module} (${g.origin}) were observed after planning and ` +
      'no work unit covers them. Hunt and verify each one; settle every lead with a verify_finding verdict.',
  }))
  const retried = input.retryable.filter(
    r => r.seedMark < input.seedMarkOf(r.unit) && !input.isQuarantined(r.unit.origin),
  )
  const retries = retried.map(r => ({
    ...r.unit,
    pass: 2 as const,
    brief:
      `Pass-2 retry: the board gained ${input.seedMarkOf(r.unit) - r.seedMark} entity recipe(s) / attested tenant(s) ` +
      'for this resource since this ' +
      `unit's first unconfirmed attempt; reuse them to seed the missing evidence.\n${r.unit.brief ?? ''}`.trim(),
  }))
  return { units: [...retries, ...observed], observedModules: observed.length, retried }
}

const MUTATING_HTTP: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Pre-swarm -> swarm unit stream, keyed by a run-shared host object (the run's host breaker): the pre-swarm Autorize
 * stage publishes unconfirmed Tier-0 units as they settle; the run's `SwarmCoordinator` subscribes (buffered units flush
 * on subscribe). Absent subscriber = clean fallback: units buffer and the frozen dossier handoff plans them as before.
 */
type PreSwarmUnitSink = (units: readonly SwarmWorkUnit[]) => void
const preSwarmUnitStreams = new WeakMap<
  object,
  { readonly buffered: SwarmWorkUnit[]; sink: PreSwarmUnitSink | null }
>()

export function publishPreSwarmUnits(
  runKey: object,
  units: readonly SwarmWorkUnit[],
): 'streamed' | 'buffered' {
  const stream = preSwarmUnitStreams.get(runKey) ?? { buffered: [], sink: null }
  preSwarmUnitStreams.set(runKey, stream)
  if (stream.sink) {
    stream.sink(units)
    return 'streamed'
  }
  stream.buffered.push(...units)
  return 'buffered'
}

export function subscribePreSwarmUnits(runKey: object, sink: PreSwarmUnitSink): () => void {
  const stream = preSwarmUnitStreams.get(runKey) ?? { buffered: [], sink: null }
  preSwarmUnitStreams.set(runKey, stream)
  stream.sink = sink
  if (stream.buffered.length > 0) sink(stream.buffered.splice(0))
  return () => {
    if (stream.sink === sink) stream.sink = null
  }
}

/** Pass-2 frontier refresh cadence (the coordinator also refreshes whenever its unit queue drops below the pool cap). */
export const SWARM_PASS2_REFRESH_MS = 90_000

/** Structural board surface the frontier ledger reads (`SwarmBlackboard`). */
export interface SwarmFrontierBoard {
  touchLease(key: string, expiresAtMs: number, workerId: string): boolean
  leaseExpiryFromNow(ttlMs?: number): number
  expiredClaims(): readonly SwarmWorkClaim[]
  observationsFor(): readonly SwarmObservation[]
  recipesFor(): readonly Pick<SwarmWireRecipe, 'origin' | 'pathTemplate'>[]
  tenantIds(): readonly string[]
}

/**
 * Coordinator-owned swarm frontier bookkeeping: every planned / streamed / minted claim key (dedupe), live claim
 * holders (turn heartbeats renew their lease; a holder silent past the lease is recovered once by re-queueing its
 * unit), and worked-but-unconfirmed differential leads awaiting a resource-scoped Pass-2 retry.
 */
export class SwarmFrontierLedger {
  private readonly known = new Set<string>()
  private readonly holders = new Map<string, SwarmWorkUnit>()
  private readonly recovered = new Set<string>()
  private readonly retryable: Pass2RetryCandidate[] = []
  private readonly retried = new Set<string>()
  private readonly impact = new SwarmImpactAdmissionCounter()
  renewals = 0
  minted = 0
  private readonly board: SwarmFrontierBoard
  /** Workload-scaled CRUD sweep unit turn cap (run turn budget x discovered ops), resolved once per run. */
  readonly crudTurnCap: SwarmCrudUnitTurnCap

  /** `runMaxTurns`: the swarm's global turn budget; `discoveredOps`: knowledge-index operations (both size the cap). */
  constructor(board: SwarmFrontierBoard, runMaxTurns?: number, discoveredOps?: number) {
    this.board = board
    this.crudTurnCap = resolveSwarmCrudUnitTurnCap({
      ...(runMaxTurns !== undefined ? { runMaxTurns } : {}),
      ...(discoveredOps !== undefined ? { discoveredOps } : {}),
    })
  }

  /** Mark units (and every module a coalesced unit covers) known; returns the ones not seen before. */
  admit(units: readonly SwarmWorkUnit[]): SwarmWorkUnit[] {
    const fresh = units.filter(u => !this.known.has(u.claimKey))
    for (const u of fresh)
      for (const k of [u.claimKey, ...(u.coalescedClaimKeys ?? [])]) this.known.add(k)
    return fresh
  }

  get holderCount(): number {
    return this.holders.size
  }

  /** A planned unit was claimed (launched under `lease`); returns its `swarm.scheduler.*` event, if any. */
  noteClaimed(
    workerId: string,
    unit: SwarmWorkUnit,
    lease: WorkClassLease,
  ): SwarmImpactAdmissionEvent | null {
    this.holders.set(workerId, unit)
    return impactAdmissionEvent(unit, this.impact.admit(unit), lease, this.crudTurnCap)
  }

  /**
   * A claim holder finished; an unconfirmed Plane-1 differential lead (`autorize` / `policy-lead`) or a `bp/*` unit whose
   * Turn-0 receipt failed only on a recoverable ceremony error (never `refuted`) becomes a Pass-2 retry candidate.
   */
  noteFinished(workerId: string, confirmed: boolean, refuted = false): void {
    const unit = this.holders.get(workerId)
    this.holders.delete(workerId)
    const bp =
      unit?.module.startsWith('bp/') === true &&
      !refuted &&
      isRecoverableTurn0Failure(unit.turn0Diagnostic)
    const lead = unit?.track === 'autorize' || unit?.track === 'policy-lead' || bp
    if (unit && lead && !confirmed && !this.retried.has(unit.claimKey))
      this.retryable.push({ unit, seedMark: this.seedMarkOf(unit) })
  }

  /** Turn heartbeat: renew the worker's claim lease; true when a live claim was renewed. */
  heartbeat(workerId: string): boolean {
    const unit = this.holders.get(workerId)
    if (!unit || !this.board.touchLease(unit.claimKey, this.board.leaseExpiryFromNow(), workerId))
      return false
    this.renewals += 1
    return true
  }

  /** Holders whose lease lapsed without a heartbeat (each recovered once; the stalled worker keeps its slot). */
  recoverExpired(): { readonly claim: SwarmWorkClaim; readonly unit: SwarmWorkUnit }[] {
    const out: { readonly claim: SwarmWorkClaim; readonly unit: SwarmWorkUnit }[] = []
    for (const claim of this.board.expiredClaims()) {
      const unit = this.holders.get(claim.workerId)
      if (!unit || unit.claimKey !== claim.key || this.recovered.has(claim.key)) continue
      this.recovered.add(claim.key)
      out.push({ claim, unit })
    }
    return out
  }

  /** `$0` Pass-2 refresh over the board; minted units are marked known (retried leads never retry twice). */
  refresh(
    origins: readonly string[],
    isQuarantined: (origin: string) => boolean,
  ): Pass2FrontierResult {
    const res = mintPass2FrontierUnits({
      origins,
      observations: this.board.observationsFor(),
      knownClaimKeys: this.known,
      retryable: this.retryable,
      seedMarkOf: u => this.seedMarkOf(u),
      isQuarantined,
    })
    for (const r of res.retried) {
      this.retried.add(r.unit.claimKey)
      this.retryable.splice(this.retryable.indexOf(r), 1)
    }
    for (const u of res.units) this.known.add(u.claimKey)
    this.minted += res.units.length
    return res
  }

  /** Recipes on the lead's resource (its route module for `policy-lead` units, its origin otherwise) + tenants. */
  private seedMarkOf(unit: SwarmWorkUnit): number {
    const resource = unit.track === 'policy-lead' ? unit.module : undefined
    const recipes = this.board
      .recipesFor()
      .filter(
        r =>
          r.origin === unit.origin &&
          (resource === undefined || routeModuleOf(r.pathTemplate) === resource),
      )
    return recipes.length + this.board.tenantIds().length
  }
}
