/**
 * C30 CAM blueprint emission: the `emit_blueprint` schema and its single admission path for every Code Auditor mission
 * worker. Since C34 the tool's arguments ARE one `kovo.cam.recipe/v1` draft (`CAM_RECIPE_JSON_SCHEMA`). One candidate
 * walks, in order:
 *   1. `canonicalizeRecipeDraft` (fail-closed: a refused draft emits `swarm.code_auditor.recipe_rejected_pre_gate`)
 *      + entrypoint binding (a `next_action` recipe's `wireTarget.operation` must be a paired live Next-Action id, or a
 *      source-only `'use server'` export on the `endpoint` page paired on demand by `pairNextActionOnDemand`);
 *   2. Gate A (`admitBlueprintGateA`: read anchor, dead module, root-cause saturation, refuted-pattern damper);
 *   3. Gate B (`runFlashSkeptic`, bound to the recipe's guard gap + clean-twin invariant) on high-value (Tier A / D
 *      mission) or borderline (cites a guard chain) candidates;
 *   4. enqueue on the `SwarmBlackboard` as a `bp/*` unit carrying the full typed recipe; a live hunter proves or
 *      refutes it with `verify_finding`.
 * Blueprints are leads, never findings: the kernel still settles every verdict.
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  AUTH_TAKEOVER_ORACLE,
  AUTH_TAKEOVER_PROOF_PATH,
  AUTH_TAKEOVER_WIRE_RULES,
} from '../verify/compiler/auth-takeover-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { pseudoModuleEndpointHint } from './blueprint-endpoint-guard.ts'
import type { CodeAuditorMissionTier } from './code-auditor-missions.ts'
import { BLUEPRINT_PROOF_PATHS, posixRepoPath, proofRef } from './code-auditor-missions.ts'
import {
  CAM_RECIPE_JSON_SCHEMA,
  canonicalizeRecipeDraft,
  type CamVerificationRecipeV1,
} from './code-auditor-recipe.ts'
import {
  runFlashSkeptic,
  type SkepticLlmPort,
  type SkepticLocation,
} from './code-auditor-skeptic.ts'
import {
  pairNextActionOnDemand,
  type OnDemandFetchText,
  type PairChunkCache,
} from './next-action-on-demand.ts'
import {
  routeModuleOf,
  type SwarmBlackboard,
  type SwarmExploitBlueprint,
} from './swarm-blackboard.ts'
import { admitBlueprintGateA, type BlueprintGateLedger } from './swarm-blueprint-gate.ts'
import {
  LIVE_ACTION_PREMISE_REBOUND_EVENT,
  rebindLiveServerAction,
} from './tools/verify-finding-premises.ts'
import { swarmModuleIsDead } from './swarm-unit-planning.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'

// Re-exported from the import-graph leaf (`code-auditor-recipe.ts` reads them through this module).
export { BLUEPRINT_PROOF_PATHS, proofRef }

/**
 * Bind an auditor-facing oracle id to the runtime oracle table: it must route to the host `compute_expr` custody family
 * (fail fast at load, so guidance can never name an oracle the verifier does not settle).
 */
function computeExprOracle(id: string): string {
  if (NON_AUTHZ_ORACLE_FAMILY[id] !== 'compute_expr')
    throw new Error(`code auditor guidance names ${id}, which is not a compute_expr oracle`)
  return id
}
export const TEMPLATE_EVAL_ORACLE = computeExprOracle('ssti')
export const EXPRESSION_EVAL_ORACLE = computeExprOracle('code_eval')

/**
 * Track 3 auth-state-machine lane of the auditor rules: an account-takeover / session-fixation / invite / reset
 * transition becomes an `auth_state_machine` blueprint proven by `ctx.prove.authTakeover` (high_impact coverage).
 */
export const AUTH_STATE_MACHINE_LANE =
  'Track 3 (auth state machine / account takeover): when an invite accept, password reset, email change, session ' +
  'or token exchange, role promotion or impersonation handler trusts a caller-supplied flag, id or token to move the ' +
  `caller into a privileged state, emit_blueprint with vulnClass and defect.oracle ${AUTH_TAKEOVER_ORACLE}, the ` +
  'exact method and transition route, requestTemplate carrying the flawed parameter, a readbackStep the caller is ' +
  'denied before the transition, guardAnchor.sinkFile + sinkLine at the state write, and proveMethod ' +
  `${AUTH_TAKEOVER_PROOF_PATH} (${AUTH_TAKEOVER_WIRE_RULES})\n`

export const EMIT_BLUEPRINT_TOOL = {
  name: 'emit_blueprint' as const,
  description:
    'Code Auditor only: stream one Exploit Blueprint as a kovo.cam.recipe/v1 verification recipe (a source-traced ' +
    'sink reachable from a live entrypoint) onto the shared SwarmBlackboard. A live hunter claims it immediately and ' +
    'proves or refutes it with verify_finding; keep auditing and emit the next one. Highest-risk first. Deduped by ' +
    '(method, endpoint, vulnClass, sinkFile); guardAnchor.sinkFile must be a file you read. wireTarget: transport + ' +
    'real HTTP verb + origin-relative endpoint; operation names the GraphQL field, the tRPC procedure, or for a ' +
    'next_action Server Action the paired Next-Action id (a source-only export name on its page endpoint is paired by ' +
    'the host). defect.proveMethod names the ctx.prove.* method that verifies it. guardAnchor.traceChain / guardChain ' +
    'cite "file:line" hops you read (entry -> sink; the checks you judged ineffective); handlerSymbol names the ' +
    'vulnerable handler / helper the sink sits in. cleanTwinFalsifier names the dominating predicate that would clear ' +
    'the lead. Template / expression evaluation (user input reaching a template renderer, macro or expression ' +
    `evaluator): vulnClass and defect.oracle ${TEMPLATE_EVAL_ORACLE} (${EXPRESSION_EVAL_ORACLE} for expression ` +
    `languages), proveMethod ${proofRef('injection')} (host compute_expr bounded arithmetic canary evaluation), ` +
    'requestTemplate carrying the exact parameter where it travels.',
  // Lazy: the recipe schema is bound at first use rather than at module evaluation.
  get parameters(): typeof CAM_RECIPE_JSON_SCHEMA {
    return CAM_RECIPE_JSON_SCHEMA
  },
} satisfies Tool

/** Run-scoped admission ports shared by every mission worker (`code-auditor-cam.ts` builds them once per run). */
export interface BlueprintAdmission {
  readonly repoDir: string
  /** The board's run-scoped ledger (`SwarmBlackboard.blueprintGate`): one Gate-A memory per run. */
  readonly ledger: BlueprintGateLedger
  /** Repo-relative files read by any mission worker this run (Gate A read anchor). */
  readonly readFiles: ReadonlySet<string>
  /** `read_source`-reported line counts of those files (Gate A `sinkLine` upper bound). */
  readonly fileLineCounts: ReadonlyMap<string, number>
  readonly skeptic?: SkepticLlmPort
  readonly fetchText?: OnDemandFetchText
  /** The run's on-demand pairing chunk cache (created with the admission, cleared when the CAM run ends). */
  readonly chunkCache?: PairChunkCache
  /** Admitted blueprint `METHOD endpoint` -> its Tier-D seed (helper symbol / sink) for live-confirmation minting. */
  readonly admitted: Map<string, AdmittedBlueprint>
}

export interface AdmittedBlueprint {
  readonly vulnClass: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly helperSymbol?: string
}

/** The emitting mission worker (tier picks Gate B; `emitted` counts accepted blueprints). */
export interface EmitMissionScope {
  readonly workerId: string
  readonly tier: CodeAuditorMissionTier
  emitted: number
}

export interface BlueprintEmitHost {
  readonly blackboard: SwarmBlackboard
  readonly knowledge: AppKnowledgeIndex
  readonly origins: readonly string[]
  onEvent(kind: string, detail: Readonly<Record<string, unknown>>): void
}

export const CODE_AUDITOR_BLUEPRINTS_EMITTED = 'swarm.code_auditor.blueprints_emitted'
/** Tiers whose blueprints always face the skeptic (trust-boundary files and variant sweeps). */
const HIGH_VALUE_TIERS: ReadonlySet<CodeAuditorMissionTier> = new Set(['A', 'D'])

export const text = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
export const ok = (data: Record<string, unknown>): string => JSON.stringify({ ok: true, ...data })
export const fail = (error: string, detail: string): string =>
  JSON.stringify({ ok: false, error, detail })

/** `file:line` citations of a chain argument (malformed hops dropped). */
function locationsOf(raw: unknown): SkepticLocation[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap(hop => {
    const m = typeof hop === 'string' ? /^(.+):(\d+)$/.exec(hop.trim()) : null
    return m ? [{ file: posixRepoPath(m[1]!), line: Number(m[2]) }] : []
  })
}

/**
 * C32: write a paired Server Action back onto the run's live policy surface, so its static role premises bind the live
 * `POST <page>#next-action:<id>` key a hunter replays (idempotent: an already-bound export re-binds nothing).
 */
function rebindPaired(
  host: BlueprintEmitHost,
  admission: BlueprintAdmission,
  pair: { readonly actionId?: string; readonly exportName?: string; readonly page?: string },
): { readonly actionId?: string } {
  const { actionId, exportName, page } = pair
  if (actionId && exportName && page) {
    const rebound = rebindLiveServerAction(admission.repoDir, {
      actionId,
      exportName,
      pageRoute: page,
    })
    if (rebound > 0) host.onEvent(LIVE_ACTION_PREMISE_REBOUND_EVENT, { rebound })
  }
  return actionId ? { actionId } : {}
}

/** A live Next-Action id is a hex build hash (structural shape; an export name never matches it). */
const NEXT_ACTION_ID_RE = /^[0-9a-f]{40,}$/i

/**
 * Bind a `next_action` recipe's entrypoint: `wireTarget.operation` is either a paired live Next-Action id (exact case
 * restored from the surface) or a source-only export on the `endpoint` page, paired on demand (one page GET + chunk
 * lookup). An unknown id fails closed; an unpairable export stays a source-only lead (the recipe names the export).
 */
async function resolveActionId(
  host: BlueprintEmitHost,
  admission: BlueprintAdmission,
  recipe: CamVerificationRecipeV1,
  origin: string,
): Promise<{ readonly actionId?: string } | { readonly error: string }> {
  const op = recipe.wireTarget.operation
  if (recipe.wireTarget.transport !== 'next_action' || !op) return {}
  const actions = host.knowledge.surface.serverActions
  const paired = actions.find(a => a.actionId && a.actionId.toLowerCase() === op.toLowerCase())
  if (paired) return rebindPaired(host, admission, paired)
  if (NEXT_ACTION_ID_RE.test(op))
    return {
      error: fail(
        'UNKNOWN_ACTION_ID',
        'wireTarget.operation must be a paired Next-Action id, or the source-only export name on its page endpoint',
      ),
    }
  const exportName = op
  const page = recipe.wireTarget.endpoint
  const known = actions.find(a => a.actionId && a.exportName === exportName && a.page === page)
  if (known) return rebindPaired(host, admission, known)
  if (!admission.fetchText) return {}
  const res = await pairNextActionOnDemand(
    { origin, page, exportName },
    {
      fetchText: admission.fetchText,
      ...(admission.chunkCache ? { chunkCache: admission.chunkCache } : {}),
    },
  )
  host.onEvent('swarm.code_auditor.next_action_paired', {
    paired: res.paired,
    fetches: res.fetches,
    ...(res.paired
      ? {}
      : {
          reason: res.reason,
          failedFetches: res.failedFetches,
          unsearchedChunks: res.unsearchedChunks,
        }),
    ...(res.cacheRefused ? { cacheRefused: res.cacheRefused } : {}),
    ...(res.truncatedBytes ? { truncatedBytes: true } : {}),
  })
  return res.paired
    ? rebindPaired(host, admission, { actionId: res.actionId, exportName, page })
    : {}
}

/** The run's tRPC mount: the shared prefix of a discovered procedure path (`<mount>/<procedure>`). */
function trpcMountOf(knowledge: AppKnowledgeIndex): string | undefined {
  for (const p of knowledge.surface.trpcProcedures)
    if (p.path.endsWith(`/${p.procedure}`)) return p.path.slice(0, -p.procedure.length - 1)
  return undefined
}

export const RECIPE_REJECTED_PRE_GATE = 'swarm.code_auditor.recipe_rejected_pre_gate'

/** Canonicalize, pair, gate (A, then B when high-value / borderline) and enqueue one `emit_blueprint` recipe. */
export async function serveEmitBlueprint(
  host: BlueprintEmitHost,
  admission: BlueprintAdmission,
  scope: EmitMissionScope,
  action: SwarmWorkerAction,
): Promise<string> {
  const { workerId } = scope
  const { tool: _tool, callId: _callId, ...draft } = action
  const trpcMount = trpcMountOf(host.knowledge)
  const canon = canonicalizeRecipeDraft(draft, {
    repoDir: admission.repoDir,
    graphqlMountByOp: host.knowledge.graphqlMountByOp,
    graphqlMounts: host.knowledge.surface.graphqlMounts,
    ...(trpcMount ? { trpcMount } : {}),
  })
  if (!canon.ok) {
    host.onEvent(RECIPE_REJECTED_PRE_GATE, { workerId, code: canon.code, field: canon.field })
    return fail(
      'RECIPE_REJECTED',
      `${canon.code} at ${canon.field}: emit_blueprint takes one kovo.cam.recipe/v1 recipe`,
    )
  }
  let recipe = canon.recipe
  const vulnClass = recipe.defect.vulnClass.toLowerCase().replace(/[^a-z0-9]+/g, '_')
  const { method } = recipe.wireTarget
  // The blueprint key never carries a query; the recipe keeps its full wire endpoint.
  const endpoint = recipe.wireTarget.endpoint.split('?')[0]!
  const pseudo = pseudoModuleEndpointHint(endpoint, host.knowledge)
  if (pseudo) {
    host.onEvent('swarm.code_auditor.pseudo_endpoint_refused', { workerId, vulnClass, method })
    return fail('PSEUDO_MODULE_ENDPOINT', pseudo)
  }
  const origin = recipe.wireTarget.origin?.toLowerCase() ?? host.origins[0]
  if (!origin || !host.origins.includes(origin))
    return fail('OUT_OF_SCOPE', `origin must be one of: ${host.origins.join(', ') || '(none)'}`)
  const bound = await resolveActionId(host, admission, recipe, origin)
  if ('error' in bound) return bound.error
  recipe = {
    ...recipe,
    wireTarget: {
      ...recipe.wireTarget,
      origin,
      ...(bound.actionId ? { operation: bound.actionId } : {}),
    },
  }
  const anchor = recipe.guardAnchor
  const { sinkLine } = anchor
  const guardFile = anchor.siblingGuardFile
  const evidenceKind = anchor.guardGapKind
  const gateA = admitBlueprintGateA(
    {
      vulnClass,
      origin,
      method,
      endpoint,
      sinkFile: anchor.sinkFile,
      sinkLine,
      ...(guardFile ? { guardFile } : {}),
      evidenceKind,
      emittedBy: workerId,
    },
    {
      repoDir: admission.repoDir,
      readFiles: admission.readFiles,
      fileLineCounts: admission.fileLineCounts,
      isDeadEndpoint: (o, e) =>
        swarmModuleIsDead(host.blackboard.observationsFor(o), o, routeModuleOf(e)),
      ledger: admission.ledger,
    },
  )
  host.onEvent('swarm.blueprint_gate.evaluated', {
    workerId,
    admitted: gateA.admitted,
    ...(gateA.admitted ? {} : { reason: gateA.reason }),
  })
  if (!gateA.admitted) return fail(gateA.reason, gateA.detail)
  const { rootCauseKey } = gateA
  const traceChain = locationsOf(anchor.traceChain)
  const guardChain = locationsOf(anchor.guardChain)
  const { dominatingPredicateKind } = recipe.cleanTwinFalsifier
  if (admission.skeptic && (HIGH_VALUE_TIERS.has(scope.tier) || guardChain.length > 0)) {
    const verdict = await runFlashSkeptic(
      {
        vulnClass,
        sinkFile: gateA.blueprint.sinkFile,
        sinkLine,
        traceChain,
        guardChain,
        guardGapKind: anchor.guardGapKind,
        dominatingPredicateKind,
        rationale: `clean twin: ${recipe.cleanTwinFalsifier.expectedCleanBehavior}`,
      },
      { repoDir: admission.repoDir, llm: admission.skeptic },
    )
    host.onEvent('swarm.code_auditor.blueprint_skeptic', {
      workerId,
      tier: scope.tier,
      decision: verdict.decision,
      failSafe: verdict.failSafe === true,
      ...(verdict.invariantMatched !== undefined
        ? { invariantMatched: verdict.invariantMatched }
        : {}),
      ...(verdict.citedPredicateKind ? { citedPredicateKind: verdict.citedPredicateKind } : {}),
      dominatingPredicateKind,
      sliceBytes: verdict.sliceBytes,
      omittedLocations: verdict.omittedLocations,
      costUsd: verdict.costUsd,
    })
    if (verdict.decision === 'refute') {
      admission.ledger.noteResolved(rootCauseKey)
      const at = verdict.counterLine
        ? ` (${verdict.counterLine.file}:${verdict.counterLine.line})`
        : ''
      return fail(
        'SKEPTIC_REFUTED',
        `${verdict.reason || 'a dominating check clears this path'}${at}`,
      )
    }
  }
  // The full typed recipe rides the blueprint (the board forwards the object verbatim to hunters / listeners).
  const blueprint: SwarmExploitBlueprint & { readonly recipe: CamVerificationRecipeV1 } = {
    vulnClass,
    origin,
    method,
    endpoint,
    sinkFile: gateA.blueprint.sinkFile,
    sinkLine,
    authGap: anchor.guardGapKind,
    oracleId: recipe.defect.oracle,
    ...(guardFile ? { guardFile } : {}),
    evidenceKind,
    emittedBy: workerId,
    recipe,
  }
  const outcome = host.blackboard.enqueueBlueprintUnit(blueprint)
  if (!outcome.enqueued) {
    admission.ledger.noteResolved(rootCauseKey)
    if (outcome.reason === 'duplicate') return ok({ enqueued: false, reason: 'duplicate' })
    host.onEvent('swarm.code_auditor.blueprint_ceiling', { workerId, limit: outcome.limit })
    return fail(
      'BLUEPRINT_CEILING',
      `the run's Exploit Blueprint ceiling (${outcome.limit}) is reached; stop emitting and call complete()`,
    )
  }
  // The hunter's verdict on this unit (swarm coordinator -> `ledger.noteOutcome`) settles the root-cause slot.
  admission.ledger.bindUnit(outcome.unit.claimKey, rootCauseKey, {
    sinkFile: gateA.blueprint.sinkFile,
    vulnClass,
    ...(guardFile ? { guardFile } : {}),
    evidenceKind,
  })
  admission.admitted.set(`${method} ${endpoint}`, {
    vulnClass,
    sinkFile: gateA.blueprint.sinkFile,
    sinkLine,
    helperSymbol: anchor.handlerSymbol,
  })
  scope.emitted += 1
  host.onEvent(CODE_AUDITOR_BLUEPRINTS_EMITTED, {
    workerId,
    emitted: scope.emitted,
    vulnClass,
    module: outcome.unit.module,
    tier: scope.tier,
    transport: recipe.wireTarget.transport,
    verifyMode: recipe.defect.verifyMode,
  })
  return ok({ enqueued: true, unit: outcome.unit.module, emitted: scope.emitted })
}
