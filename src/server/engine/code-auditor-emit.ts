/**
 * C30 CAM blueprint emission: the `emit_blueprint` schema and its single admission path for every Code Auditor mission
 * worker. One candidate walks, in order:
 *   1. field validation + entrypoint binding (`actionId` must be a paired live Next-Action id; a source-only
 *      `'use server'` export named by `exportName` + `page` is paired on demand by `pairNextActionOnDemand`);
 *   2. Gate A (`admitBlueprintGateA`: read anchor, dead module, root-cause saturation, refuted-pattern damper);
 *   3. Gate B (`runFlashSkeptic`) on high-value (Tier A / D mission) or borderline (cites a guard chain) candidates;
 *   4. enqueue on the `SwarmBlackboard` as a `bp/*` unit a live hunter proves or refutes with `verify_finding`.
 * Blueprints are leads, never findings: the kernel still settles every verdict.
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, num, obj, opt, str as strSchema } from '@earendil-works/pi-schema'
import {
  AUTH_TAKEOVER_ORACLE,
  AUTH_TAKEOVER_PROOF_PATH,
  AUTH_TAKEOVER_WIRE_RULES,
} from '../verify/compiler/auth-takeover-hints.ts'
import { isMissingAuthClass } from '../verify/compiler/missing-auth-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import {
  NON_AUTHZ_PROVE_SDK_METHODS,
  UNIVERSAL_PROVE_SDK_METHODS,
} from '../verify/script/plain-reproducer-shim.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { pseudoModuleEndpointHint } from './blueprint-endpoint-guard.ts'
import type { CodeAuditorMissionTier } from './code-auditor-missions.ts'
import { posixRepoPath } from './code-auditor-missions.ts'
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
import { routeModuleOf, type SwarmBlackboard } from './swarm-blackboard.ts'
import { admitBlueprintGateA, type BlueprintGateLedger } from './swarm-blueprint-gate.ts'
import {
  LIVE_ACTION_PREMISE_REBOUND_EVENT,
  rebindLiveServerAction,
} from './tools/verify-finding-premises.ts'
import { swarmModuleIsDead } from './swarm-unit-planning.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'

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

/** Staged `ctx.prove.*` SDK methods a blueprint may name as its verification path (AuthZ universal + non-AuthZ). */
export const BLUEPRINT_PROOF_PATHS: readonly string[] = Object.freeze([
  ...UNIVERSAL_PROVE_SDK_METHODS,
  ...NON_AUTHZ_PROVE_SDK_METHODS,
])
export const proofRef = (method: string): string => `ctx.prove.${method}`

/**
 * Track 3 auth-state-machine lane of the auditor rules: an account-takeover / session-fixation / invite / reset
 * transition becomes an `auth_state_machine` blueprint proven by `ctx.prove.authTakeover` (high_impact coverage).
 */
export const AUTH_STATE_MACHINE_LANE =
  'Track 3 (auth state machine / account takeover): when an invite accept, password reset, email change, session ' +
  'or token exchange, role promotion or impersonation handler trusts a caller-supplied flag, id or token to move the ' +
  `caller into a privileged state, emit_blueprint with vulnClass and oracleId ${AUTH_TAKEOVER_ORACLE}, the exact ` +
  'method and transition route, requestShape naming the flawed parameter and a read the caller is denied before the ' +
  `transition, sinkFile + sinkLine at the state write, and proofPath ${AUTH_TAKEOVER_PROOF_PATH} (${AUTH_TAKEOVER_WIRE_RULES})\n`

export const EMIT_BLUEPRINT_TOOL = {
  name: 'emit_blueprint' as const,
  description:
    'Code Auditor only: stream one Exploit Blueprint (a source-traced sink reachable from a live entrypoint) onto the ' +
    'shared SwarmBlackboard. A live hunter claims it immediately and proves or refutes it with verify_finding; keep ' +
    'auditing and emit the next one. Highest-risk first. Deduped by (method, endpoint, vulnClass, sinkFile); sinkFile ' +
    'must be a file you read. actionId must be a paired Next-Action id; for a source-only Server Action pass ' +
    'exportName + page instead (the host pairs its live id). operation names a tRPC procedure or GraphQL field; ' +
    'proofPath names the ctx.prove.* method that verifies it. traceChain / guardChain cite "file:line" hops you read ' +
    '(entry -> sink; the checks you judged ineffective); helperSymbol names the vulnerable helper the sink sits in. ' +
    'Template / expression evaluation (user input reaching a template renderer, macro or expression evaluator): ' +
    `vulnClass and oracleId ${TEMPLATE_EVAL_ORACLE} (${EXPRESSION_EVAL_ORACLE} for expression languages), proofPath ` +
    'ctx.prove.injection (host compute_expr bounded arithmetic canary evaluation), requestShape naming the exact ' +
    'parameter and where it travels.',
  parameters: obj({
    vulnClass: strSchema(),
    method: strSchema(),
    endpoint: strSchema(),
    sinkFile: strSchema(),
    sinkLine: opt(num()),
    origin: opt(strSchema()),
    authGap: opt(strSchema()),
    actionId: opt(strSchema()),
    exportName: opt(strSchema()),
    page: opt(strSchema()),
    operation: opt(strSchema()),
    requestShape: opt(strSchema()),
    proofPath: opt(strSchema()),
    oracleId: opt(strSchema()),
    traceChain: opt(arr(strSchema())),
    guardChain: opt(arr(strSchema())),
    helperSymbol: opt(strSchema()),
    guardFile: opt(strSchema()),
    evidenceKind: opt(strSchema()),
    rationale: opt(strSchema()),
  }),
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

/** Default suggestion for a paired Server Action AuthZ blueprint with no proofPath (host 2x witness replay). */
const SERVER_ACTION_WITNESS_SUGGESTION =
  'tenancy_canary / intra_tenant_rbac_bfla witness replay via run_sandbox_script ctx.nextAction + ' +
  'verify_finding({ scriptRunId })'

/**
 * Fold an endpoint's raw `?k=v` query (never silently dropped) into the blueprint request shape as `query <raw>`,
 * unless the shape already carries it. The endpoint itself stays normalized without the query.
 */
export function foldEndpointQuery(
  rawEndpoint: string | undefined,
  requestShape: string | undefined,
): { readonly endpoint: string | undefined; readonly requestShape: string | undefined } {
  const q = rawEndpoint?.indexOf('?') ?? -1
  const endpoint = q >= 0 ? rawEndpoint!.slice(0, q) : rawEndpoint
  const rawQuery = q >= 0 ? rawEndpoint!.slice(q + 1).trim() : ''
  if (!rawQuery || requestShape?.includes(rawQuery)) return { endpoint, requestShape }
  return { endpoint, requestShape: [requestShape, `query ${rawQuery}`].filter(Boolean).join('; ') }
}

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

/**
 * Bind the entrypoint: `actionId` must be a paired live Next-Action id (exact case restored from the surface); a
 * source-only export (`exportName` + `page`) is paired on demand (one page GET + chunk lookup). Unpairable exports
 * stay source-only leads (the hunter's brief names the export).
 */
async function resolveActionId(
  host: BlueprintEmitHost,
  admission: BlueprintAdmission,
  action: SwarmWorkerAction,
  origin: string,
): Promise<{ readonly actionId?: string } | { readonly error: string }> {
  const rawId = text(action.actionId)?.toLowerCase()
  const actions = host.knowledge.surface.serverActions
  if (rawId) {
    const paired = actions.find(a => a.actionId && a.actionId.toLowerCase() === rawId)
    if (paired) return rebindPaired(host, admission, paired)
    return {
      error: fail(
        'UNKNOWN_ACTION_ID',
        'actionId must be a paired Next-Action id; for a source-only export pass exportName + page instead',
      ),
    }
  }
  const exportName = text(action.exportName)
  const page = text(action.page)
  if (!exportName || !page || !admission.fetchText) return {}
  const known = actions.find(a => a.actionId && a.exportName === exportName && a.page === page)
  if (known) return rebindPaired(host, admission, known)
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

/** Request shape + oracle text of a blueprint (`proofPath` must be a staged `ctx.prove.*` method). */
function shapeOf(
  action: SwarmWorkerAction,
  vulnClass: string,
  actionId: string | undefined,
): { readonly requestShape?: string; readonly oracleId?: string } | { readonly error: string } {
  const rawProof = text(action.proofPath)?.replace(/^(ctx\.)?prove\./, '')
  if (rawProof !== undefined && !BLUEPRINT_PROOF_PATHS.includes(rawProof))
    return {
      error: fail(
        'INVALID_ARGS',
        `proofPath must be one of: ${BLUEPRINT_PROOF_PATHS.map(proofRef).join(', ')}`,
      ),
    }
  const operation = text(action.operation)
  const exportName = !actionId ? text(action.exportName) : undefined
  const requestShape = [
    actionId ? `header Next-Action: ${actionId}` : '',
    exportName ? `source-only Server Action export ${exportName}` : '',
    operation ? `operation ${operation}` : '',
    text(action.requestShape) ?? '',
  ]
    .filter(Boolean)
    .join('; ')
  const oracle = text(action.oracleId)
  const proof = rawProof !== undefined ? proofRef(rawProof) : undefined
  // A paired Server Action AuthZ blueprint without a proof path defaults to the host witness replay (never forced
  // onto ctx.prove.mutation); CWE-306 keeps its own Mode D recipe in the brief.
  const witness =
    actionId && !oracle && !proof && !isMissingAuthClass(vulnClass)
      ? SERVER_ACTION_WITNESS_SUGGESTION
      : undefined
  const oracleId = oracle && proof ? `${oracle} via ${proof}` : (oracle ?? proof ?? witness)
  return { ...(requestShape ? { requestShape } : {}), ...(oracleId ? { oracleId } : {}) }
}

/** Validate, pair, gate (A, then B when high-value / borderline) and enqueue one `emit_blueprint` call. */
export async function serveEmitBlueprint(
  host: BlueprintEmitHost,
  admission: BlueprintAdmission,
  scope: EmitMissionScope,
  action: SwarmWorkerAction,
): Promise<string> {
  const { workerId } = scope
  const vulnClass = text(action.vulnClass)
    ?.toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
  const method = text(action.method)?.toUpperCase()
  const rawEndpoint = text(action.endpoint)
  const endpoint = foldEndpointQuery(rawEndpoint, undefined).endpoint
  const sinkFile = text(action.sinkFile)
  if (!vulnClass || !method || !/^[A-Z]+$/.test(method) || !endpoint?.startsWith('/') || !sinkFile)
    return fail(
      'INVALID_ARGS',
      'emit_blueprint needs vulnClass, an HTTP method, an endpoint path starting with /, and sinkFile',
    )
  const pseudo = pseudoModuleEndpointHint(endpoint, host.knowledge)
  if (pseudo) {
    host.onEvent('swarm.code_auditor.pseudo_endpoint_refused', { workerId, vulnClass, method })
    return fail('PSEUDO_MODULE_ENDPOINT', pseudo)
  }
  const origin = text(action.origin)?.toLowerCase() ?? host.origins[0]
  if (!origin || !host.origins.includes(origin))
    return fail('OUT_OF_SCOPE', `origin must be one of: ${host.origins.join(', ') || '(none)'}`)
  const bound = await resolveActionId(host, admission, action, origin)
  if ('error' in bound) return bound.error
  const shaped = shapeOf(action, vulnClass, bound.actionId)
  if ('error' in shaped) return shaped.error
  const line = action.sinkLine
  const sinkLine = typeof line === 'number' && Number.isInteger(line) && line > 0 ? line : undefined
  const guardFile = text(action.guardFile)
  const evidenceKind = text(action.evidenceKind)
  const gateA = admitBlueprintGateA(
    {
      vulnClass,
      origin,
      method,
      endpoint,
      sinkFile,
      ...(sinkLine !== undefined ? { sinkLine } : {}),
      ...(guardFile ? { guardFile } : {}),
      ...(evidenceKind ? { evidenceKind } : {}),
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
  const traceChain = locationsOf(action.traceChain)
  const guardChain = locationsOf(action.guardChain)
  if (admission.skeptic && (HIGH_VALUE_TIERS.has(scope.tier) || guardChain.length > 0)) {
    const verdict = await runFlashSkeptic(
      {
        vulnClass,
        sinkFile: gateA.blueprint.sinkFile,
        ...(sinkLine !== undefined ? { sinkLine } : {}),
        traceChain,
        guardChain,
        ...(text(action.rationale) ? { rationale: text(action.rationale) } : {}),
      },
      { repoDir: admission.repoDir, llm: admission.skeptic },
    )
    host.onEvent('swarm.code_auditor.blueprint_skeptic', {
      workerId,
      tier: scope.tier,
      decision: verdict.decision,
      failSafe: verdict.failSafe === true,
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
  const authGap = text(action.authGap)
  const rationale = text(action.rationale)
  const shape = foldEndpointQuery(rawEndpoint, shaped.requestShape).requestShape
  const outcome = host.blackboard.enqueueBlueprintUnit({
    vulnClass,
    origin,
    method,
    endpoint,
    sinkFile: gateA.blueprint.sinkFile,
    ...(sinkLine !== undefined ? { sinkLine } : {}),
    ...(authGap ? { authGap } : {}),
    ...(shape ? { requestShape: shape } : {}),
    ...(shaped.oracleId ? { oracleId: shaped.oracleId } : {}),
    ...(rationale ? { rationale } : {}),
    emittedBy: workerId,
  })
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
    ...(evidenceKind ? { evidenceKind } : {}),
  })
  const helperSymbol = text(action.helperSymbol)
  admission.admitted.set(`${method} ${endpoint}`, {
    vulnClass,
    sinkFile: gateA.blueprint.sinkFile,
    ...(sinkLine !== undefined ? { sinkLine } : {}),
    ...(helperSymbol ? { helperSymbol } : {}),
  })
  scope.emitted += 1
  host.onEvent(CODE_AUDITOR_BLUEPRINTS_EMITTED, {
    workerId,
    emitted: scope.emitted,
    vulnClass,
    module: outcome.unit.module,
    tier: scope.tier,
  })
  return ok({ enqueued: true, unit: outcome.unit.module, emitted: scope.emitted })
}
