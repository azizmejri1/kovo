/**
 * Per-unit sink dossiers + the REPL exploration catalog (split from `app-knowledge-index.ts`).
 *
 *   - `buildUnitSinkDossier`: the full, risk-ranked sink dossier a swarm hunter's kickoff carries for its work unit
 *     (`hyp/*` group + co-located sibling families, `proto/*` transport, or route module), bounded only by the
 *     context-window ceiling.
 *   - `buildExploreProtocolSurface`: the `ExploreRpcServer` `ctx.actions()` / `ctx.nextAction` / `ctx.trpc` catalog over
 *     the run session's already-built inputs (I/O-free: no repo re-walk), with `trpcSuperjson` detected from captured
 *     wire (working templates / captured frames) so `ctx.trpc` frames tRPC v11 + SuperJSON targets on the first call.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import { APP_KNOWLEDGE_BRIEFING_MAX_CHARS } from '../run-safety-budgets.ts'
import {
  AUTH_TAKEOVER_PROVE_RECIPE,
  isAuthTakeoverClass,
} from '../verify/compiler/auth-takeover-hints.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../verify/script/plain-reproducer-shim.ts'
import {
  detectTrpcSuperjson,
  type ExploreProtocolFrame,
  type ExploreProtocolSurface,
} from '../verify/rpc/explore-rpc-protocol.ts'
import { wireExemplarProtocolFrames } from './app-knowledge-briefing.ts'
import {
  buildProtocolSurface,
  type AppKnowledgeIndex,
  type AppKnowledgeStaticSurface,
} from './app-knowledge-index.ts'
import { hypothesisRouteKeys } from './sink-hypothesis-route-keys.ts'
import { getServerActionShapes, type ServerActionParamShape } from './next-action-hydrate.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import {
  hypothesisUnitModuleOf,
  isHypothesisUnitModule,
  protocolUnitTransport,
  routeModuleOf,
  sinkHypothesisRisk,
  sinkHypothesisTransport,
  SWARM_BLUEPRINT_UNIT_PREFIX,
} from './swarm-blackboard.ts'
import {
  boundaryProveRecipeOf,
  computeExprProveRecipe,
  queryDiffProveRecipe,
} from './swarm-unit-planning.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

export interface UnitSinkDossier {
  readonly text: string
  /** Hypotheses bound to the unit (primary + co-located sibling-family). */
  readonly total: number
  /** Hypotheses rendered in full (the rest are counted in `truncated`, never silently dropped). */
  readonly listed: number
  readonly truncated: number
  /** Co-located sibling-family hypotheses rendered in full (subset of `listed`). */
  readonly coLocatedListed: number
  /** Co-located sibling-family hypotheses omitted by `maxChars` (subset of `truncated`). */
  readonly coLocatedTruncated: number
  /** Distinct sibling families rendered in the co-located section (sorted). */
  readonly coLocatedFamilies: readonly string[]
}

const moduleBinds = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

interface UnitHypotheses {
  readonly primary: readonly CompiledSinkHypothesis[]
  /** `hyp/*` only: other-family hypotheses on the same route key (primary route or a compiled alternate route). */
  readonly coLocated: readonly CompiledSinkHypothesis[]
}

/**
 * Hypotheses a work unit owns: its `hyp/*` group (+ co-located sibling families on the same route), its `proto/*`
 * transport, or the route module they bind to (a `bp/*` blueprint unit binds through its endpoint's `routeModule`;
 * none without one). Surface (risk) order is preserved.
 */
function selectUnitHypotheses(
  index: Pick<AppKnowledgeIndex, 'surface'>,
  focusModule: string,
  routeModule?: string,
): UnitHypotheses {
  const all = index.surface.sinkHypotheses
  const blueprint = focusModule.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)
  if (blueprint && routeModule === undefined) return { primary: [], coLocated: [] }
  const module = blueprint ? routeModule! : focusModule
  if (isHypothesisUnitModule(module)) {
    const primary = all.filter(h => hypothesisUnitModuleOf(h) === module)
    const families = new Set(primary.map(h => h.family))
    const routes = new Set(primary.flatMap(hypothesisRouteKeys))
    const coLocated = all.filter(
      h => !families.has(h.family) && hypothesisRouteKeys(h).some(r => routes.has(r)),
    )
    return { primary, coLocated }
  }
  const transport = protocolUnitTransport(module)
  const primary = transport
    ? all.filter(h => sinkHypothesisTransport(h) === transport)
    : all.filter(h => moduleBinds(routeModuleOf(h.operationKey), module))
  return { primary, coLocated: [] }
}

/** Single-source Mode D prove recipe of a sink family (null: the system-prompt oracle rules apply). */
function familyModeDProveRecipe(family: string): string | null {
  if (family === 'expression_eval') return computeExprProveRecipe('ssti')
  if (family === 'query_injection') return queryDiffProveRecipe('sqli_boolean')
  if (family === 'authentication') return `CWE-306: ${MISSING_AUTH_PROVE_RECIPE}`
  return null
}

/**
 * Outbound-fetch (`ctx.prove.oob` + readback / IMDS) or file-boundary (`ctx.prove.fileBoundary`) recipe of one
 * hypothesis, keyed by its family, kind, or suggested oracle (a `high_impact` family carries both shapes by kind).
 */
const boundaryRecipeOf = (h: CompiledSinkHypothesis): string | null =>
  boundaryProveRecipeOf(h.family) ??
  boundaryProveRecipeOf(h.kind) ??
  boundaryProveRecipeOf(h.suggestedOracle)

function renderHypothesisBlock(
  h: CompiledSinkHypothesis,
  origin: string | undefined,
  opts: { readonly coLocated: boolean; readonly recipe: string | null },
): string {
  return [
    `### ${h.kind} (${h.family}) risk=${sinkHypothesisRisk(h)} id=${h.id}` +
      (opts.coLocated ? ' [co-located sibling family]' : ''),
    `operation: ${h.operationKey} [${h.entrypointKind}] entry ${h.entrypointFile}:${h.entrypointLine}`,
    `sink: ${h.file}:${h.line} hops=${h.hops}` +
      (h.unboundParams.length > 0 ? ` unbound=${h.unboundParams.join(',')}` : ''),
    `suggested oracle: ${h.suggestedOracle}`,
    // CWE-306 request framing: the compiled `<origin:0>` placeholder renders as the unit's live origin.
    ...(h.requestShapeHint
      ? [`request shape: ${h.requestShapeHint.split('<origin:0>').join(origin ?? '<origin:0>')}`]
      : []),
    ...(h.guardedSibling ? [`guarded sibling (401/403 guard): ${h.guardedSibling}`] : []),
    ...(h.family === 'expression_eval'
      ? [
          `template syntax check: inspect the top/header of ${h.entrypointFile}` +
            (h.file !== h.entrypointFile ? ` and ${h.file}` : '') +
            ' with read_source (declared syntax/prolog and enclosing macro/directive wrappers) ' +
            "so the probe wraps {{expr}} in the file's actual template engine dialect.",
        ]
      : []),
    h.summary,
    ...(h.codeSlice ? ['```', h.codeSlice, '```'] : []),
    ...(opts.recipe ? [`prove recipe: ${opts.recipe}`] : []),
  ].join('\n')
}

const CO_LOCATED_SECTION_HEADER =
  '## Co-located sibling-family sink hypotheses on the same route (verify each family independently with its ' +
  'Mode D recipe):'

/**
 * Full sink dossier for one work unit: every bound hypothesis (risk-ranked) with its entrypoint, sink `file:line`, call
 * hops, unbound caller-controlled names, suggested oracle and source slice; a `hyp/*` unit also gets the co-located
 * sibling-family hypotheses on its route (after every primary block, each family with its Mode D prove recipe), and a
 * multi-family dossier carries each Mode D family's recipe once. Bounded only by the context-window ceiling
 * (`APP_KNOWLEDGE_BRIEFING_MAX_CHARS`); the remainder is counted and stays in `repo_search kinds [sink_hypothesis]`.
 */
export function buildUnitSinkDossier(
  index: Pick<AppKnowledgeIndex, 'surface'>,
  focus: { readonly module: string; readonly origin?: string; readonly routeModule?: string },
  maxChars: number = APP_KNOWLEDGE_BRIEFING_MAX_CHARS,
): UnitSinkDossier {
  const { primary, coLocated } = selectUnitHypotheses(index, focus.module, focus.routeModule)
  const total = primary.length + coLocated.length
  if (total === 0)
    return {
      text: '',
      total: 0,
      listed: 0,
      truncated: 0,
      coLocatedListed: 0,
      coLocatedTruncated: 0,
      coLocatedFamilies: [],
    }
  const head = `Sink dossier for ${focus.module} (${primary.length} route-bound hypothesis(es); prove or refute each live):`
  const blocks: string[] = []
  let used = head.length
  const multiFamily = new Set(primary.map(h => h.family)).size >= 2
  const recipeFamilies = new Set<string>()
  // A family's recipe is rendered once, on its first rendered block (only where the unit's own rule may not teach it);
  // an auth-state transition / outbound-fetch / file-boundary sink always carries its recipe (no unit rule teaches it).
  const recipeKey = (h: CompiledSinkHypothesis): string =>
    isAuthTakeoverClass(h.kind) ? h.kind : (boundaryRecipeOf(h) ?? h.family)
  const recipeFor = (h: CompiledSinkHypothesis, enabled: boolean): string | null => {
    if (recipeFamilies.has(recipeKey(h))) return null
    if (isAuthTakeoverClass(h.kind)) return AUTH_TAKEOVER_PROVE_RECIPE
    const boundary = boundaryRecipeOf(h)
    if (boundary) return boundary
    return enabled ? familyModeDProveRecipe(h.family) : null
  }
  for (const h of primary) {
    const recipe = recipeFor(h, multiFamily)
    const block = renderHypothesisBlock(h, focus.origin, { coLocated: false, recipe })
    if (used + block.length + 1 > maxChars) break
    used += block.length + 1
    blocks.push(block)
    if (recipe) recipeFamilies.add(recipeKey(h))
  }
  const families = new Set<string>()
  let coLocatedListed = 0
  if (blocks.length === primary.length) {
    for (const h of coLocated) {
      const recipe = recipeFor(h, true)
      const block = renderHypothesisBlock(h, focus.origin, { coLocated: true, recipe })
      const section = coLocatedListed === 0 ? CO_LOCATED_SECTION_HEADER.length + 1 : 0
      if (used + section + block.length + 1 > maxChars) break
      if (section > 0) blocks.push(CO_LOCATED_SECTION_HEADER)
      used += section + block.length + 1
      blocks.push(block)
      coLocatedListed += 1
      families.add(h.family)
      if (recipe) recipeFamilies.add(recipeKey(h))
    }
  }
  const primaryListed = Math.min(blocks.length, primary.length)
  const listed = primaryListed + coLocatedListed
  const truncated = total - listed
  const tail = truncated > 0 ? [`…+${truncated} more (repo_search kinds [sink_hypothesis])`] : []
  return {
    text: [head, ...blocks, ...tail].join('\n'),
    total,
    listed,
    truncated,
    coLocatedListed,
    coLocatedTruncated: coLocated.length - coLocatedListed,
    coLocatedFamilies: [...families].sort(),
  }
}

// ---- REPL exploration catalog (`ExploreRpcServer` `ctx.actions()` / `ctx.nextAction` / `ctx.trpc`) ----------------

const TRPC_IR_MARK = '#trpc:'

/** Secret-free `ctx.actions()` param shape (names only; no file paths, no values): `[{ surveyId }]` -> object fields. */
function exploreParamShape(shape: ServerActionParamShape): Record<string, unknown> {
  const positional = (shape.positionalParams ?? []).map(p => ({
    name: p.name,
    ...(p.isObject ? { objectFields: [...(p.objectFields ?? [])] } : {}),
  }))
  return {
    paramKind: shape.paramKind,
    paramNames: [...shape.paramNames],
    ...(positional.length > 0 ? { positionalParams: positional } : {}),
    isMutating: shape.isMutating,
  }
}

/**
 * The `ExploreRpcServer` protocol catalog for the REPL: live Server Actions (static exports paired by name), tRPC
 * procedures from live routes + the session route IR, GraphQL operations on their resolved mounts, and the resolved
 * tRPC mount. I/O-free (no repo re-walk): it reads only the session's already-built inputs. `trpcSuperjson` is set only
 * when captured tRPC wire (`wireTemplates` / `capturedFrames`) carries a framing signal; otherwise the explore server
 * detects it from the frames it records.
 */
export function buildExploreProtocolSurface(input: {
  readonly routes: readonly GridRoute[]
  readonly serverActions?: readonly RuntimeServerAction[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly staticSurface?: AppKnowledgeStaticSurface | null
  readonly wireTemplates?: readonly WireExemplar[]
  readonly capturedFrames?: readonly ExploreProtocolFrame[]
}): ExploreProtocolSurface {
  const surface = buildProtocolSurface({
    routes: input.routes,
    repoDir: null,
    ...(input.serverActions ? { serverActions: input.serverActions } : {}),
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
  })
  const mount = resolveTrpcMountPrefix(input.routes).primary
  const trpc = new Map<string, { procedure: string; kind: 'query' | 'mutation'; path: string }>()
  for (const t of surface.trpcProcedures)
    trpc.set(`${t.kind}|${t.procedure}`, { procedure: t.procedure, kind: t.kind, path: t.path })
  for (const r of input.staticSurface?.routeIr ?? []) {
    const mark = r.pathTemplate.indexOf(TRPC_IR_MARK)
    if (r.protocol !== 'trpc' || mark < 0) continue
    const procedure = r.pathTemplate.slice(mark + TRPC_IR_MARK.length).split(/[?#]/)[0] ?? ''
    const kind = r.method.toUpperCase() === 'MUTATION' ? 'mutation' : 'query'
    const key = `${kind}|${procedure}`
    if (procedure && !trpc.has(key))
      trpc.set(key, { procedure, kind, path: `${mount}/${procedure}` })
  }
  const superjson = detectTrpcSuperjson([
    ...wireExemplarProtocolFrames(input.wireTemplates ?? []),
    ...(input.capturedFrames ?? []),
  ])
  const shapeByName = new Map<string, ServerActionParamShape>()
  for (const sh of getServerActionShapes(input.routes)) {
    const key = sh.actionName.toLowerCase()
    if (!shapeByName.has(key)) shapeByName.set(key, sh)
  }
  return {
    serverActions: surface.serverActions
      .filter(a => !a.sourceOnly)
      .map(a => {
        const shape = a.exportName ? shapeByName.get(a.exportName.toLowerCase()) : undefined
        return {
          actionId: a.actionId,
          origin: a.origin,
          ...(a.exportName ? { exportName: a.exportName } : {}),
          ...(a.page ? { page: a.page } : {}),
          ...(shape ? { paramShape: exploreParamShape(shape) } : {}),
        }
      }),
    trpcProcedures: [...trpc.values()],
    graphqlOperations: surface.graphqlOperations.map(op => ({
      type: op.type,
      field: op.field,
      mount: op.mount,
    })),
    trpcMount: mount,
    ...(superjson !== undefined ? { trpcSuperjson: superjson } : {}),
  }
}
