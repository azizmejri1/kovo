/**
 * Swarm work-unit planning primitives (split from `swarm-blackboard.ts`, which re-exports the tier table and signal
 * type): structural unit tiers, per-origin planned modules, static-op minting, bounded protocol-family chunking, and
 * signal re-ranking. `planSwarmWorkUnits` (blackboard) composes them. Also the `bp/*` Exploit Blueprint unit brief
 * (`blueprintBrief`) and the compute_expr / query_differential Mode D proof recipes the blueprint and
 * `hyp/expression_eval/*` / `hyp/query_injection/*` hunters carry.
 */
import { SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS } from '../core/budgets/run-safety-budgets-swarm.ts'
import { isMissingAuthClass } from '../verify/compiler/missing-auth-hints.ts'
import { normalizeComputeExprAlias } from '../verify/compiler/non-authz-script-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import {
  BOOLEAN_DIFF_SCRIPT_EXAMPLE,
  INJECTION_SCRIPT_EXAMPLE,
} from '../verify/inline/differential-arg-shaping.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../verify/script/plain-reproducer-shim.ts'
import type { SwarmExploitBlueprint } from './swarm-blackboard.ts'
import {
  chunkProtocolFamily,
  isRouteTemplate,
  protocolChunkBrief,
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

const MAX_SUMMARY_CHARS = 240 // kovo-cap: render:blackboard-summary-excerpt
/** Bounded blackboard / brief excerpt (explicit `…` suffix when clipped). */
export const clipSummary = (value: string): string =>
  value.length > MAX_SUMMARY_CHARS ? `${value.slice(0, MAX_SUMMARY_CHARS)}…` : value
const clipRequestShape = (value: string): string =>
  value.length > SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS
    ? `${value.slice(0, SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS)}…[truncated]`
    : value

/** Host-authored hunter brief of a `bp/*` Exploit Blueprint unit (proof path chosen by the blueprint's oracle class). */
export function blueprintBrief(b: SwarmExploitBlueprint): string {
  const sink = b.sinkLine !== undefined ? `${b.sinkFile}:${b.sinkLine}` : b.sinkFile
  const ceOracle = computeExprOracleOf(b.vulnClass, b.oracleId)
  const qdOracle = ceOracle ? null : queryDiffOracleOf(b.vulnClass, b.oracleId)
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
      : ceOracle
        ? `Confirm the sink with read_source, then submit ONE Mode D verify_finding({ oracle: "${ceOracle}", script }); ` +
          `${computeExprProveRecipe(ceOracle)} On reject follow its nextHint. complete() only after a verify_finding verdict.`
        : qdOracle
          ? `Confirm the sink with read_source, then submit ONE Mode D verify_finding({ oracle: "${qdOracle}", script }); ` +
            `${queryDiffProveRecipe(qdOracle)} On reject follow its nextHint. complete() only after a verify_finding verdict.`
          : 'Confirm the sink with read_source, prove it live with a control vs. variant run_sandbox_script, and submit the ' +
            'scriptRunId to verify_finding; on reject follow its nextHint. complete() only after a verify_finding verdict.',
  ]
    .filter(Boolean)
    .join('\n')
}
