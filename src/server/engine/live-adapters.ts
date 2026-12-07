/**
 * C17 Live Host Adapters — connects the Flash Swarm engine to Kovo's real production services:
 * `providerPool`, `RequestBroker` (`live-egress.ts`), pooled `--network none` `SandboxReplPool`
 * (`ExploreRpcServer` + `run_sandbox_script`), unified `verify_finding` (AuthZ + all 10 Wave 3 Non-AuthZ
 * oracles), and native `Store` persistence + `FindingSink` + terminal run closure.
 */
import { join } from 'node:path'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { isLocalLabAllowed } from '../core/config/index.ts'
import { isSeamCounter } from '../core/ports/run-graph.ts'
import { resolveSandboxReplPoolSize, SANDBOX_REPL_POOL_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import { parseBoundedBudgetEnv } from '../core/budgets/run-safety-budgets-bounds.ts'
import { resolveSurfaceScaledConcurrency, SWARM_SURFACE_SCALED_CONCURRENCY } from '../core/budgets/run-safety-budgets-swarm.ts'
import { resolvePoolMinContextWindow, resolveProviderRuntimePolicy } from '../provider-runtime-policy.ts'
import { resolveAppAsset } from '../runtime/app-paths.ts'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
} from '../runtime/sandbox/worker-backend.ts'
import type { Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { createHostFactLog } from '../verify/compiler/trace-to-kernel.ts'
import { isNonAuthzOracle, NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import { hostOobCollectorFromBroker } from '../verify/compiler/oob-custody-trace-assembly.ts'
import {
  mintTenancyCanaryIntoLedger,
  seedHostMintLedgerFromGrant,
} from '../verify/inline/live-tenancy-verifier.ts'
import { ExploreRpcServer } from '../verify/rpc/explore-rpc.ts'
import { capturedStoreFromVault } from '../verify/rpc/explore-rpc-captured.ts'
import { liveKisSink } from '../verify/replay/live-kis-sink.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../verify/rpc/verify-rpc.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import type { AppKnowledgeStaticSurface } from './app-knowledge-index.ts'
import { buildExploreProtocolSurface } from './app-knowledge-unit-dossier.ts'
import { autorizeAnomalyTags, capturedTrpcProtocolFrames } from './autorize-handoff.ts'
import type { HostExchangeCustodyMeta } from './exchange-custody-helpers.ts'
import type { V9Option7ExecutionSeam } from './index.ts'
import {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  effectiveV9DurationMs,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  splitV9PrincipalScope,
  type LiveRunConfig,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type Phase0RuntimeApiDep,
  type Phase0RuntimeCatalogs,
  type Phase0RuntimeOpenApiOp,
  type RunExchangeRecorder,
  type RunFindingSinkSlot,
  type V9LiveMetrics,
  type V9TerminationReason,
} from './live-bootstrap.ts'
import {
  assertRunLimit,
  checkRunLimit,
  createV9BrokerRaceTransport,
  createV9BrokerTransport,
  createV9BrokerWebSocketTransport,
  executeV9BrokerWebSocket,
  toBrokerRequest,
  type V9CsrfMode,
  type V9EgressCtx,
  type V9EngineHttpRequest,
  type V9WebSocketCapableBroker,
  type V9WebSocketRequest,
  type V9WebSocketTransport,
} from './live-egress.ts'
import { createVerifyFindingTransport } from './verify-finding-transport.ts'
import {
  createV9RoundTracker,
  v9Wave2RoundOf,
} from './live-seam-helpers.ts'
import { createV9TurnDriver } from './live-turn-driver.ts'
import { bindCodeAuditorReasoningPool } from './swarm-impact-rank.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import {
  attachSessionContextBudget,
  attachSessionStaticSurface,
  type NonProbeArm,
  type Option7FactRecord,
  type Option7RunResult,
  type Option7TurnDriver,
} from './option7-coordinator.ts'
import type { Option7PreSwarmHandoff } from './option7-types.ts'
import { createScriptProofEndpointTracker, type ConfirmedEndpointHint } from './option7-tool-executors.ts'
import { createV9LiveOracleHandlers } from './oracle-tool-handlers.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import { buildV9LiveRepoBashSeam, resolveV9RepoDir } from './repo-bash.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  type SandboxReplPool,
} from './sandbox-repl.ts'
import {
  executeVerifyFinding,
  type LiveVerifyFindingDeps,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from './tools/verify-finding.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from './entity-factory.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import type { WorldSetupTransport } from './engine-types.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { resolveSwarmContextBudget } from './swarm-worker.ts'
import { createSessionLeadTap, factLogExchangeResolver, settleVerifyFindingRejection } from './verify-reject-leads.ts'
import { createWeakPermPivot } from './rbac-weak-perm-pivot.ts'
import {
  resolveVerifyCustodyLeaseKeys, tenantCustodyKeysForActors, verifyCustodyTerminalOf, withTenantCustodyLease,
  type TenantCustodyActor, type TenantCustodyLease, type VerifyCustodyLeasePlan, type VerifyCustodyOracleClass,
  type VerifyCustodyTerminal,
} from '../verify/inline/tenant-custody-lease.ts'
import type { PolicyOperationIndex } from '../verify/inline/role-premise-coverage.ts'

export {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  createV9BrokerTransport,
  effectiveV9DurationMs,
  executeV9BrokerWebSocket,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  resolveV9RepoDir,
  splitV9PrincipalScope,
  toBrokerRequest,
}
export type {
  LiveRunConfig,
  LiveRunGraph,
  LiveRunSession,
  LiveRunSessionClose,
  Phase0RuntimeApiDep,
  Phase0RuntimeCatalogs,
  Phase0RuntimeOpenApiOp,
  RunExchangeRecorder,
  RunFindingSinkSlot,
  V9CsrfMode,
  V9EgressCtx,
  V9EngineHttpRequest,
  V9LiveMetrics,
  V9TerminationReason,
  V9WebSocketCapableBroker,
  V9WebSocketRequest,
  V9WebSocketTransport,
}
export {
  buildV9Grant,
  V9_STATE_CHANGE_DENIAL_CODE,
  type V9CoverageEntry,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from './live-seam-helpers.ts'

const SDK_DIR = resolveAppAsset('worker/kovo_verify', import.meta.url)

function makeLocalVerifyBackend(base: WorkerBackend | undefined, allowLocalLab: boolean): WorkerBackend | null {
  if (!allowLocalLab || !isLocalLabAllowed()) return base ?? null
  const emptyAst = (r: { engine: 'opengrep' | 'ast-grep'; repo: string; file: string; startLine: number; endLine: number }) => ({
    verified: false,
    engine: r.engine,
    repo: r.repo,
    file: r.file,
    startLine: r.startLine,
    endLine: r.endLine,
    matchedLines: [] as number[],
    codeExcerpt: '',
    matchCount: 0,
    durationMs: 1,
  })
  return {
    run: (job, sig, opts) => (base ? base.run(job, sig, opts) : Promise.resolve({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} })),
    async openSession(assignmentId, signal, opts) {
      const inner = base ? await base.openSession(assignmentId, signal, opts) : null
      if (inner?.verifyScript) return inner
      const mountDir = opts?.rpcMountDir?.trim()
      return {
        stage: inner ? inner.stage.bind(inner) : async n => `/evidence/${n}`,
        exec: inner ? inner.exec.bind(inner) : async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: inner ? inner.analyze.bind(inner) : async () => ({ ok: true }),
        sast: inner
          ? inner.sast.bind(inner)
          : async r => ({
              repo: r.repo,
              enginesRun: [],
              engineStatus: {},
              findings: [],
              totalFindings: 0,
              truncated: false,
              durationMs: 1,
            }),
        runScript: inner
          ? inner.runScript.bind(inner)
          : async r => ({
              runtime: r.runtime,
              exitCode: 0,
              stdout: '',
              stderr: '',
              durationMs: 1,
              timedOut: false,
            }),
        verifyStaticAst: inner ? inner.verifyStaticAst.bind(inner) : async r => emptyAst(r),
        close: inner ? inner.close.bind(inner) : async () => undefined,
        ...(mountDir ? {
          verifyScript: async (req: VerifyScriptRequest, opSignal: AbortSignal): Promise<VerifyScriptResult> => {
            const exec = await runCandidateLocally(
              { name: `${assignmentId}-v9.ts`, runtime: 'ts', code: req.code, ...(req.title ? { title: req.title } : {}) },
              {
                socketPath: join(mountDir, VERIFY_RPC_SOCKET_NAME),
                tokenPath: join(mountDir, VERIFY_RPC_TOKEN_NAME),
                contextPath: join(mountDir, VERIFY_RPC_CONTEXT_NAME),
                nonce: req.nonce,
                sdkDir: SDK_DIR,
                timeoutMs: req.timeoutMs ?? 60_000,
                signal: opSignal,
              },
            )
            return { runtime: 'ts', exitCode: exec.exitCode, result: exec.result, stdout: exec.stdout, stderr: exec.stderr, durationMs: exec.durationMs, timedOut: exec.timedOut === true }
          },
        } : {}),
      }
    },
    verifyStaticAst: (id, req, sig) => (base ? base.verifyStaticAst(id, req, sig) : Promise.resolve(emptyAst(req))),
  }
}

export const V9_MODEL_REQUIRED_CODE = 'V9_MODEL_REQUIRED'

export function assertV9ModelConfigured(
  storage: Pick<Store, 'event'>,
  run: Pick<Run, 'id'>,
  profiles: readonly ResolvedModelProfile[],
): void {
  if (resolveProfilePoolForRole('tactical', profiles).length > 0) return
  const message = `${V9_MODEL_REQUIRED_CODE}: Kovo Swarm needs an enabled model profile (tactical role); configure an AI model provider in Settings, or run with --no-llm.`
  try {
    storage.event(run.id, 'v9.option7.unconfigured', message, {
      code: V9_MODEL_REQUIRED_CODE,
      role: 'tactical',
      enabledProfiles: profiles.filter(p => p.enabled).length,
    })
  } catch {
    /* ignore */
  }
  throw new Error(message)
}

/** Session the live seam reads: the shared `RunSession` plus its static surface (incl. live Server Action pairing). */
type LiveSeamSession = LiveRunSession & {
  readonly staticSurface?: AppKnowledgeStaticSurface & Pick<LiveVerifyFindingDeps, 'restrictedFieldPremises'> & {
    readonly policyOperationIndex?: PolicyOperationIndex
    /** Live action ids paired with their static `'use server'` export (`SessionStaticSurface.serverActions.live`). */
    readonly serverActions: { readonly live?: readonly { readonly action: RuntimeServerAction }[] }
  }
}
/** Finished pre-swarm `$0` stage handoff plus the resolved swarm asset pool width. */
interface LiveSeamHandoff {
  readonly preSwarm?: Option7PreSwarmHandoff
  readonly executed?: readonly RecordedRequestExchange[]
  /** Resolved Crown-Jewel asset pool width (`resolveV9AssetConcurrency`); the REPL pool is sized to match it. */
  readonly assetConcurrency?: number
}

/** Live Server Action id -> export name over the runtime actions and the static surface's live pairings. */
function liveSeamActionExports(session: LiveSeamSession): Map<string, string> {
  const paired = (session.staticSurface?.serverActions.live ?? []).map(l => l.action)
  return liveActionExportNames([...session.runtimeServerActions, ...paired])
}

/** REPL pool width of a live seam: the resolved asset pool width, else the session's surface-scaled swarm slots. */
function liveSeamReplCapacity(session: LiveSeamSession, assetConcurrency: number | undefined): number {
  const asset = assetConcurrency ?? resolveSurfaceScaledConcurrency({
    endpoints: session.routes.length, sdlOperations: session.sdlOperations.length,
    serverActions: session.runtimeServerActions.length, origins: session.approvedOrigins.length,
  }).slots
  return resolveLiveSandboxReplCapacity(session.run.workerConcurrency, asset)
}

/**
 * Build the live C17 Swarm execution seam over the shared `RunSession` (and its ONE `SessionStaticSurface`). `handoff`
 * is the session's finished pre-swarm `$0` stage: its frozen result and the exchanges it sent (they close coverage with
 * the swarm's own).
 */
export function buildV9LiveSeam(session: LiveSeamSession, handoff: LiveSeamHandoff = {}): V9Option7ExecutionSeam {
  const { graph: host, run, assignment, metrics, deadlineMs, maxDurationMs, grant, secrets, principals, scopePolicy } = session
  const { personaLedger, wireCatalog, findingSink, approvedOrigins, routes, hostRolePremises, policyLeads } = session
  const { sdlOperations, runtimeServerActions, repoDir: v9RepoDir } = session
  assertV9ModelConfigured(host.storage, run, host.profiles)
  const { pool, reasoningGov } = bindCodeAuditorReasoningPool(host.profiles, run, maxDurationMs, metrics, resolveProfilePoolForRole)
  const rounds = createV9RoundTracker(host.storage, run.id)
  rounds.observe(0)
  const recordedExchanges: RecordedRequestExchange[] = [...(handoff.executed ?? [])]
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  const nonProbeArms = new Map<string, NonProbeArm>()
  const hostMintLedger = seedHostMintLedgerFromGrant(grant.personas)
  const factLog = createHostFactLog()
  const scriptRunExchanges = new Map<string, readonly string[]>()
  const credentialProvenance = host.credentialProvenance
  const breaker = host.originBudgetBreaker
  const principalTiers = new Map<string, GridPrincipal['privilegeTier']>(principals.map(p => [p.id.trim().toLowerCase(), p.privilegeTier]))
  const egress: V9EgressCtx = {
    host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta,
    nonProbeArms, principalTiers, deadlineMs, breaker, factLog, personaLedger, wireCatalog, hostMintLedger, credentialProvenance,
  }
  const v9Transport = createV9BrokerTransport(egress)
  const v9RaceTransport = createV9BrokerRaceTransport(egress)
  const v9WebSocketTransport = createV9BrokerWebSocketTransport(egress)
  // C25 W1-A: ONE run entity factory behind verify_finding victim auto-seeding, field-scope pre-seeding and REPL
  // `ctx.setupVictim`; default setup sends ride the broker as `arm: 'setup'`, canaries land in the run mint ledger.
  const actionExports = liveSeamActionExports(session)
  const entityFactory = createLiveEntityFactory({
    runId: run.id,
    personaLedger,
    actionExports, // Server Action entity kinds (`createSurveyAction` -> `survey`) for live-learned action recipes
    wireCatalog,
    vault: host.capturedWireVault,
    // Static create recipes the session factory learned from source (Phase-0 may never have captured a create).
    fallbackRecipes: session.entityFactory,
    allowedOrigins: [...approvedOrigins],
    transport: async req => {
      const res = await v9Transport({ ...req, arm: 'setup' })
      return {
        status: res.status,
        exchangeId: res.exchangeId,
        headers: res.headers ?? {},
        bodyText: res.bodyText ?? '',
      }
    },
    mintCanary: (persona, purpose) =>
      mintTenancyCanaryIntoLedger(
        {
          purpose: purpose === 'attacker_mutation' ? purpose : 'victim_seed',
          principalId: persona,
        },
        grant.personas,
        hostMintLedger,
      )?.token ?? '',
  })
  const observedTenantHeaders = (): string[] => [
    ...new Set(personaLedger.listTenantHeaders().map(h => h.headerName)),
  ]
  const baseTurnDriver = reasoningGov.wrap((k, m, d) => onEvent(k, m, d), createV9TurnDriver({
    storage: host.storage, signal: host.signal, run, pool, secrets, metrics, deadlineMs, maxDurationMs,
    turnTimeouts: host.config.turnTimeouts, ...reasoningGov.driverDeps,
    checkRunLimit: () => checkRunLimit(host, run.id, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(host, run.id, metrics, deadlineMs),
  }))
  const v9TurnDriver: Option7TurnDriver = req => { rounds.observe(v9Wave2RoundOf(req.messages)); return baseTurnDriver(req) }
  const onEvent = (kind: string, message: string, detail: Record<string, unknown>): void => {
    if (isSeamCounter(kind)) host.trace.count(kind)
    try { host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail }) } catch { /* ignore */ }
  }
  const exportCount = actionExports.size
  if (exportCount > 0) onEvent('verify.entity_factory.action_export_bound', 'Live factory bound Server Action exports.', { exportCount })
  // C22: ONE pool-minimum runtime policy sizes every worker's ContextCompactor, prefix and tool-result budgets.
  const poolMinContextWindow = resolvePoolMinContextWindow(pool)
  const runtimePolicy = resolveProviderRuntimePolicy(pool[0], { role: 'tactical', purpose: 'worker', poolMinContextWindow })
  const contextBudget = resolveSwarmContextBudget(runtimePolicy.contextBudget)
  attachSessionContextBudget(factLog, contextBudget)
  onEvent('llm.runtime_profile.resolved', `LLM runtime profile resolved (${runtimePolicy.model}, window ${contextBudget.effectiveContextWindow})`, {
    model: runtimePolicy.model, cacheStrategy: runtimePolicy.cacheStrategy, poolSize: pool.length, ...contextBudget,
  })
  const project = host.storage.project(run.projectId)
  const allowLocal = project.environment === 'local-lab'
  const verifyBackend = makeLocalVerifyBackend(host.backend ?? undefined, allowLocal)
  const leadTap = createSessionLeadTap(session, recordedExchanges, onEvent) // C19 W1 silent rejection tap
  // C24: ONE live captured-wire store over the run's Plane-1 vault (anomaly-tagged by the frozen Autorize dossiers) behind
  // REPL `ctx.captured()` / `ctx.replay()` AND verify-script `ctx.prove.*({ captureId })`.
  const capturedWireStore = capturedStoreFromVault(host.capturedWireVault, () => autorizeAnomalyTags(session.autorizeDossiers))
  const baseOracleHandlers = createV9LiveOracleHandlers({
    host, run, assignment, grant, secrets, metrics, approvedOrigins: [...approvedOrigins], repoRoot: v9RepoDir,
    findingSink, verifyBackend, hostMintLedger, hostRolePremises: [...hostRolePremises], credentialProvenance, leadTap,
    toolResultBytes: contextBudget.toolResultBytes, capturedWireStore,
  })
  const v9OracleHandlers = baseOracleHandlers.mintCanary
    ? {
        ...baseOracleHandlers,
        mintCanary: async (args: Parameters<NonNullable<typeof baseOracleHandlers.mintCanary>>[0]) =>
          mintTenancyCanaryIntoLedger(args as Parameters<typeof mintTenancyCanaryIntoLedger>[0], grant.personas, hostMintLedger) ??
          baseOracleHandlers.mintCanary!(args),
      }
    : baseOracleHandlers

  // C21 W1-B: the engine reads the session's static surface (route IR, sink hypotheses, source-only actions).
  if (session.staticSurface) attachSessionStaticSurface(factLog, session.staticSurface)
  const replBackend = host.backend ?? (allowLocal && isLocalLabAllowed() ? createLocalLoopbackReplBackend(SDK_DIR) : null)
  // REPL `ctx.actions()` / `ctx.nextAction` / `ctx.trpc` catalog over the session inputs (built once, on first lease).
  let exploreSurface: ReturnType<typeof buildExploreProtocolSurface> | undefined
  const exploreCatalog = () => (exploreSurface ??= buildExploreProtocolSurface({
    routes, serverActions: runtimeServerActions, sdlOperations, policyLeads, staticSurface: session.staticSurface ?? null,
    wireTemplates: wireCatalog.topTemplates(wireCatalog.size, approvedOrigins), // SuperJSON from Plane-2 templates, then
    capturedFrames: capturedTrpcProtocolFrames(host.capturedWireVault), // the Plane-1 captured tRPC frames
  }))
  const ownerPersonas = scopePolicy.armOnlyPrincipalIds ?? []
  const victimOwner = resolveMatrixSweepActors(principals).victimOwner
  const homeTenant = victimOwner?.tenant && victimOwner.tenant !== 'unresolved' ? victimOwner.tenant : null
  const sandboxReplPool: SandboxReplPool | null = replBackend
    ? createSandboxReplPool({
        backend: replBackend,
        createServer: slot => {
          const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
          return new ExploreRpcServer({
            broker: host.broker, grant, runId: run.id, assignmentId: `${assignment.id}-repl-${slot}`,
            targetOrigins: [...approvedOrigins], canary: host.canaryBroker, capabilityVault: custody.vault,
            factLog, homeTenant, ownerPersonas, ...(v9RepoDir ? { reposDir: v9RepoDir } : {}),
            surface: exploreCatalog(), personaLedger, // `ctx.actions()` / `ctx.ids()` over host-known state
            capturedWireStore, // `ctx.captured()` / `ctx.replay()` over the run's Plane-1 vault
            hostMintLedger, // exploration canary mints share the run's authoritative ledger (as `submit_verify_script` does)
            entityFactory: entityFactory.port, // `ctx.setupVictim` (factory victim seed / list baseline)
            onSeamEvent: ev => onEvent(ev.name, `ExploreRpcServer recorded ${ev.count} exchange(s) via ${ev.op}`, { ...ev }),
          })
        },
        assignmentId: assignment.id,
        runId: run.id,
        ...(v9RepoDir ? { reposDir: v9RepoDir } : {}),
        // One warm slot per concurrent hunter (slots open lazily): sized to the resolved asset pool width, so a 16-32
        // hunter swarm is never serialized behind the run's base worker count (operator env override still wins).
        capacity: liveSeamReplCapacity(session, handoff.assetConcurrency),
        onSeamEvent: ev => onEvent(ev.name, `Sandbox REPL script completed (ok=${ev.ok}, exchanges=${ev.exchangeCount})`, { ...ev }),
      })
    : null

  // C20 + C25: sorted (origin, tenant) custody over EVERY tenant the witness replay may act as — the cited actors plus
  // the back-resolved / factory-minted victim tenants admitted on the cited origins (Mode D: every approved origin).
  // C26 W0: 3-tier custody (none / entity_op / origin_tenant_global) replaces the all-persona origin-wide serializer.
  const custodyGate = createVerifyCustodyGate(host.tenantCustodyLease, host.signal, onEvent, (args, cited) =>
    resolveVerifyCustodyLeaseKeys({
      oracleClass: verifyCustodyOracleClass(args.oracle),
      terminal: verifyFindingCustodyTerminal(args, cited, id => factLog.getExchange(id)),
      tenantKeys: participatingTenantCustodyKeys([
        ...(args.reproducer ?? []).map(step => ({ origin: step.origin, principalId: step.principalId })),
        ...factLog.orderedExchanges(cited).map(ex => ({ origin: ex.origin, principalId: ex.actor })),
      ], grant.personas ?? new Map(), args.script?.trim() ? [...approvedOrigins] : []),
    }))
  const reportGovernor = createLlmGovernorRunReporter(onEvent)
  // P0 #3: a script proof's persisted terminal endpoint (keyed by findingId) re-attached to the verify_finding verdict,
  // so attribution never falls back to whichever exchange happened to be recorded last.
  const scriptProofEndpoints = createScriptProofEndpointTracker()
  const verifyFindingTransport = createVerifyFindingTransport(v9Transport)
  const lookupFactExchange = factLogExchangeResolver(factLog) // REPL-cited ids live only in the fact log
  // W7-P1: a repeat RBAC attempt on a weak-perm-only operation is refused pre-kernel with a pivot hint (first attempt always runs).
  const weakPermPivot = createWeakPermPivot({
    resolveExchange: id => recordedExchanges.find(ex => ex.exchangeId === id) ?? lookupFactExchange(id),
    policyIndex: () => session.staticSurface?.policyOperationIndex,
    onEvicted: memoSize => onEvent('v9.rbac.weak_perm_pivot_evicted', 'Weak-perm pivot memo evicted its oldest entry.', { memoSize }),
  })
  const verifyFinding = async (args: VerifyFindingArgs): Promise<VerifyFindingOutcome & ConfirmedEndpointHint> => {
    const citedIds = args.exchangeIds ?? (args.scriptRunId ? scriptRunExchanges.get(args.scriptRunId.trim()) : undefined) ?? []
    const gated = weakPermPivot.preGate(args, citedIds)
    if (gated) {
      onEvent('v9.option7.verify_result', 'verify_finding rejected', {
        verified: false, outcome: 'rejected', mode: gated.mode, failedStage: gated.failureCode, rejectedBy: gated.rejectedBy,
        reason: gated.failureCode, oracleId: args.oracle ?? null,
      })
      return gated
    }
    let out = scriptProofEndpoints.attach(await custodyGate(args, citedIds, () => executeVerifyFinding(args, {
      factLog, personas: grant.personas ?? new Map(), runId: run.id, repoRoot: v9RepoDir,
      entityFactory: entityFactory.port, personaLedger, observedTenantHeaders: observedTenantHeaders(),
      allowedOrigins: [...approvedOrigins],
      // Plane-1 Phase-0 / pre-swarm working reads: witness readback templates when the session log offers none.
      // Next-Action frames stay in: the witness admits read-shaped Flight actions (codec marks every action a mutation).
      capturedReadTemplates: () => host.capturedWireVault.listReplayable()
        .filter(f => (!f.isMutation || f.transport === 'next-action') && f.status >= 200 && f.status < 300),
      resolveScriptRun: id => scriptRunExchanges.get(id),
      ...(v9OracleHandlers.submitVerifyScript
        ? {
            runScriptProof: async req => {
              const res = await v9OracleHandlers.submitVerifyScript!({
                script: req.script, vulnClass: req.vulnClass,
                ...(req.title ? { title: req.title } : {}),
                ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
              })
              return {
                ...(scriptProofEndpoints.note(res) ?? {}),
                confirmed: res.confirmed, reason: res.reason,
                ...(res.vulnClass ? { vulnClass: res.vulnClass } : {}),
                ...(res.findingId ? { findingId: res.findingId } : {}),
                ...(res.failedStage ? { failedStage: res.failedStage } : {}),
                ...(res.rejectedBy ? { rejectedBy: res.rejectedBy } : {}),
                ...(res.stderrPreview ? { stderrPreview: res.stderrPreview } : {}),
                ...(res.usageHint ? { usageHint: res.usageHint } : {}),
                ...(res.witnessFallback ? { witnessFallback: res.witnessFallback } : {}),
                ...(res.adjudicatorPath ? { adjudicatorPath: res.adjudicatorPath } : {}),
              }
            },
          }
        : {}),
      transport: verifyFindingTransport, // never follows redirects: a 307 -> login IS the anon control's denial
      sink: findingSink, secrets, hostRolePremises: [...hostRolePremises],
      restrictedFieldPremises: session.staticSurface?.restrictedFieldPremises ?? [], // mass_assignment premise gate
      ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
      // Mode A/B ssrf / xxe / blind_oob: the run's canary broker is the host OOB collector (receipts + run binding).
      oobCollector: hostOobCollectorFromBroker(host.canaryBroker, run.id, () => factLog.orderedExchanges()),
      ...(victimOwner?.id ? { privilegedPersona: victimOwner.id } : {}),
      emit: ev => onEvent(ev.type, ev.type, { ...ev }), kisSink: () => liveKisSink(host.storage, run.id),
    } satisfies LiveVerifyFindingDeps)))
    const settled = settleVerifyFindingRejection(session.coverage, leadTap, args, out, citedIds, recordedExchanges,
      session.staticSurface?.policyOperationIndex, lookupFactExchange) // C19 coverage + tap
    onEvent('v9.option7.verify_result', `verify_finding ${out.verified ? 'confirmed' : 'rejected'}`, {
      verified: out.verified, outcome: out.verified ? 'confirmed' : 'rejected', mode: out.mode,
      ...(out.verified
        ? { oracleId: out.oracleId, vulnClass: out.vulnClass, findingId: out.findingId, roundsConfirmed: out.roundsConfirmed }
        : {
            failedStage: out.failureCode, rejectedBy: out.rejectedBy, offendingKey: out.offendingKey,
            reason: settled?.reason ?? out.failureCode, oracleId: settled?.oracleId ?? args.oracle ?? null,
            operationKey: settled?.operationKey ?? null, ...(settled ? { family: settled.family, rejectClass: settled.rejectClass } : {}),
            ...(settled?.premiseCoverage ? { premiseCoverage: settled.premiseCoverage } : {}),
            ...(settled?.premiseBasis ? { premiseBasis: settled.premiseBasis } : {}),
          }),
    })
    const pivotHint = out.verified ? null : weakPermPivot.observe(args, citedIds, settled, out.probeExchangeId)
    if (pivotHint && !out.verified) out = { ...out, nextHint: pivotHint } // W7-P1: replace the generic premise hint
    return out
  }

  const onFact = (fact: Option7FactRecord): void => {
    try { host.storage.addFact(run, assignment, { kind: fact.kind, origin: fact.origin.startsWith('http://') || fact.origin.startsWith('https://') ? fact.origin : session.primaryOrigin, summary: fact.summary.slice(0, 320), ...(fact.data ? { data: fact.data } : {}), secrets }) } catch { /* ignore */ }
  }
  const finalizeRun = (result: Option7RunResult | null, failedError?: string): void => {
    const turns = result?.turnsExecuted ?? 0, reason = metrics.terminationReason
    const hasProgress = metrics.probesSent > 0 || metrics.tokens > 0 || turns > 0
    const markComplete = !failedError || reason === 'budget_exhausted' || reason === 'timed_out' || hasProgress
    const { confirmedPersisted: confirmed, probesSent: probes } = metrics
    reportGovernor()
    const outcome = !failedError
      ? `Kovo Swarm completed (${confirmed} confirmed finding(s), ${probes} probe(s), ${reason}).`
      : markComplete ? `Kovo Swarm finished with partial progress (${confirmed} confirmed, ${probes} probe(s)): ${failedError.slice(0, 180)}` : failedError
    session.close({
      workerStatus: markComplete ? 'complete' : 'failed', workerOutcome: outcome, turnsUsed: turns,
      partialReport: Boolean(failedError) || reason !== 'completed',
      runStatus: !markComplete ? 'failed' : reason === 'budget_exhausted' ? 'budget_paused' : 'complete',
      threatModel: result
        ? {
            assets: result.assets,
            confirmedOrigins: new Set(result.confirmedFindings.map(f => f.terminal.origin.toLowerCase())),
          }
        : null,
      sweep: {
        exchanges: recordedExchanges,
        completed: !failedError && reason === 'completed',
        terminationReason: failedError ? 'failed' : reason,
      },
    })
  }

  return {
    storage: host.storage, v9TurnDriver, v9Transport, v9RaceTransport,
    ...(v9WebSocketTransport ? { v9WebSocketTransport } : {}),
    v9OracleHandlers, v9RepoDir, routes, allowedOrigins: [...approvedOrigins],
    personaLedger, wireCatalog, credentialProvenance, frontierStore: host.frontierStore,
    capturedWireVault: host.capturedWireVault, ...(handoff.preSwarm ? { preSwarm: handoff.preSwarm } : {}),
    swarmRuntime: {
      factLog,
      sandboxReplPool,
      ...(sandboxReplPool ? { closeSandboxRepl: () => sandboxReplPool.close() } : {}),
      verifyFinding,
      scriptRunExchanges,
      hostBreaker: breaker,
      personas: grant.personas ?? new Map(),
    },
    ...(session.obligations.length > 0 ? { dataAccessObligations: session.obligations } : {}),
    ...(policyLeads.length > 0 ? { policyLeads } : {}),
    hostRolePremises: [...hostRolePremises],
    ...(sdlOperations.length > 0 ? { sdlOperations } : {}),
    ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
    principals, principalScopePolicy: scopePolicy, signal: host.signal,
    ...buildV9LiveRepoBashSeam({
      backend: host.backend ?? undefined, repoDir: v9RepoDir, runId: run.id, signal: host.signal, scope: host.scope.native,
      onError: message => onEvent('v9.repo_bash.error', message, {}), toolResultBytes: contextBudget.toolResultBytes,
    }),
    deadlineMs, ...(session.edgeProtectedOrigins.length > 0 ? { edgeProtectedOrigins: [...session.edgeProtectedOrigins] } : {}),
    shouldStop: () => checkRunLimit(host, run.id, metrics, deadlineMs), onFact, onEvent,
    getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - metrics.startedAt }),
    transcript: { directory: host.storage.directory, sessionId: assignment.sessionId, secrets },
    onTurn: record => { try { host.storage.updateWorker(assignment.id, { turnsUsed: record.turnsExecuted }) } catch { /* ignore */ } },
    onComplete: result => finalizeRun(result),
    onError: err => finalizeRun(null, err instanceof Error ? err.message : String(err)),
  }
}

/**
 * Sorted, de-duplicated `(origin, tenant)` custody keys for one witness verdict: the cited actors plus every other
 * approved persona admitted on a participating origin (a back-resolved or factory-minted victim may act as any of them).
 * `extraOrigins` adds origins with no cited actor (Mode D scripts).
 */
export function participatingTenantCustodyKeys(
  actors: readonly TenantCustodyActor[],
  personas: ReadonlyMap<
    string,
    {
      readonly handle?: string
      readonly tenantRef?: string | null
      readonly originAllowlist?: readonly string[]
    }
  >,
  extraOrigins: readonly string[] = [],
): string[] {
  const lower = (o: string): string => o.trim().toLowerCase()
  const origins = new Set(
    [...actors.map(a => lower(a.origin)), ...extraOrigins.map(lower)].filter(Boolean),
  )
  const victims = [...personas.entries()].flatMap(([handle, p]) => {
    const allow = (p.originAllowlist ?? []).map(lower)
    return [...origins]
      .filter(o => allow.length === 0 || allow.includes(o))
      .map(origin => ({ origin, principalId: handle }))
  })
  return tenantCustodyKeysForActors(
    [...actors, ...victims],
    personas as Parameters<typeof tenantCustodyKeysForActors>[1],
  )
}

/** C26 W0: run one `verify_finding` under its tiered custody plan (Tier 0 lock-free), emitting the grant telemetry. */
function createVerifyCustodyGate(
  lease: TenantCustodyLease,
  signal: AbortSignal,
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
  plan: (args: VerifyFindingArgs, cited: readonly string[]) => VerifyCustodyLeasePlan,
): <T>(args: VerifyFindingArgs, cited: readonly string[], fn: () => Promise<T>) => Promise<T> {
  const grants = { none: 0, entity_op: 0, origin_tenant_global: 0 }
  let inFlight = 0
  return async (args, cited, fn) => {
    const custody = plan(args, cited)
    const body = async () => {
      grants[custody.tier]++
      inFlight++
      onEvent('custody.entity_scoped_parallel_grants', `verify_finding custody ${custody.tier}`, {
        tier: custody.tier, exclusiveKeys: custody.exclusiveKeys.length, sharedKeys: custody.sharedKeys.length,
        concurrentVerifies: inFlight, grants: { ...grants }, oracleId: args.oracle ?? null,
      })
      try { return await fn() } finally { inFlight-- }
    }
    return custody.tier === 'none' ? body()
      : withTenantCustodyLease(lease, custody.exclusiveKeys, body, signal, { shared: custody.sharedKeys })
  }
}

/** C26 W0: AIMD LLM governor deltas since seam build, reported as structured run events at run end. */
function createLlmGovernorRunReporter(
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
): () => void {
  const base = llmConcurrencyGovernorTotals()
  return () => {
    const gov = llmConcurrencyGovernorTotals()
    onEvent('llm.governor_permits_granted', 'LLM AIMD governor permits granted during the run.', {
      permitsGranted: gov.permitsGranted - base.permitsGranted, reclaimed: gov.reclaimed - base.reclaimed,
    })
    onEvent('llm.governor_adjusted', 'LLM AIMD governor limit adjustments during the run.', {
      decreases: gov.decreases - base.decreases, increases: gov.increases - base.increases,
      limits: Object.fromEntries(Object.entries(gov.profiles).map(([id, p]) => [id, p.limit])),
    })
  }
}

/**
 * C26 W0 structural custody class of a `verify_finding` oracle: non-AuthZ differential / sink families and the
 * isolated-session `step_up_bypass` claim are `stateless` (host-minted per-call canaries); `flow_canary` judges a
 * tenant-wide anon window (any victim write taints it) so it stays global; protocol-state, AuthZ (incl. auto-selected)
 * and the remaining host-claim oracles are scoped to one operation on one entity.
 */
export function verifyCustodyOracleClass(oracle: string | undefined): VerifyCustodyOracleClass {
  const id = oracle?.trim() ?? ''
  const family = isNonAuthzOracle(id) ? NON_AUTHZ_ORACLE_FAMILY[id] : undefined
  if (family) return family === 'protocol_state' ? 'entity_scoped' : 'stateless'
  if (id === 'step_up_bypass') return 'stateless'
  return id === 'flow_canary' ? 'tenant_window' : 'entity_scoped'
}

/** The verify's terminal attacker request: `attackerSteps` tail > `terminalExchangeId` > last cited fact > last reproducer step. */
export function verifyFindingCustodyTerminal(
  args: Pick<VerifyFindingArgs, 'attackerSteps' | 'terminalExchangeId' | 'reproducer'>,
  cited: readonly string[],
  getExchange: (id: string) => Readonly<HostExchangeFact> | undefined,
): VerifyCustodyTerminal | null {
  if (cited.length > 0) {
    const pick = (args.attackerSteps?.at(-1) ?? args.terminalExchangeId)?.trim()
    const fact = (pick && cited.includes(pick) ? getExchange(pick) : undefined) ?? getExchange(cited.at(-1)!)
    if (!fact) return null
    return verifyCustodyTerminalOf({
      origin: fact.origin, method: fact.method, path: fact.pathAndQuery, headers: fact.requestHeaders,
      ...(fact.rawRequestBody !== null ? { body: fact.rawRequestBody } : {}),
    })
  }
  const step = args.reproducer?.at(-1)
  return step
    ? verifyCustodyTerminalOf({
        origin: step.origin, method: step.method, path: step.path,
        ...(step.headers ? { headers: step.headers } : {}), ...(step.body !== undefined ? { body: step.body } : {}),
      })
    : null
}

/**
 * Live sandbox REPL pool width: `KOVO_SANDBOX_REPL_CONCURRENCY` when the operator pins it, else one warm slot per
 * concurrent hunter of the wider of the run's worker count and the resolved asset pool, capped at the single-origin
 * surface-scaled swarm ceiling (`SWARM_SURFACE_SCALED_CONCURRENCY.singleOriginMax`) and the REPL hard max.
 */
export function resolveLiveSandboxReplCapacity(
  workerConcurrency: number, assetConcurrency: number, env?: Readonly<Record<string, string | undefined>>,
): number {
  const base = resolveSandboxReplPoolSize(workerConcurrency, env)
  if (parseBoundedBudgetEnv(SANDBOX_REPL_POOL_BOUNDS.envKey, env) !== undefined) return base
  const asset = Number.isFinite(assetConcurrency) ? Math.floor(assetConcurrency) : 0
  const ceiling = Math.min(SWARM_SURFACE_SCALED_CONCURRENCY.singleOriginMax, SANDBOX_REPL_POOL_BOUNDS.hardMax)
  return Math.max(base, Math.min(ceiling, Math.max(workerConcurrency, asset)))
}

/** Lower-case Server Action id -> export name over live actions (first export wins), for the factory's action kinds. */
export function liveActionExportNames(
  actions: readonly Pick<RuntimeServerAction, 'actionId' | 'exportName'>[],
): Map<string, string> {
  const out = new Map<string, string>()
  for (const a of actions) {
    const id = a.actionId?.trim().toLowerCase(), name = a.exportName?.trim()
    if (id && name && !out.has(id)) out.set(id, name)
  }
  return out
}

/**
 * Run entity factory port used by the live seam (verify_finding auto-seeding + REPL `ctx.setupVictim`): mints, list
 * baselines, and live create-recipe learning from host-recorded facts (REPL / witness traffic the vault never saw).
 */
export type LiveEntityFactoryPort = Pick<RunEntityFactory, 'mintAndBind' | 'harvestBaselinePair' | 'learnFromExchanges'>

/** Live run entity factory + its recipe-refreshing port (Plane-1 vault and wire catalog re-learned before each mint). */
export function createLiveEntityFactory(input: {
  readonly runId: string
  readonly personaLedger: PersonaObjectLedger
  readonly wireCatalog: WireTemplateCatalog | null
  readonly vault: Pick<CapturedWireVaultPort, 'listTemplates'> | null
  /** Recipe source consulted only when neither the wire catalog nor the vault taught this factory the kind. */
  readonly fallbackRecipes?: Pick<RunEntityFactory, 'recipeFor'> | null
  readonly allowedOrigins: readonly string[]
  readonly transport: WorldSetupTransport
  readonly mintCanary: (persona: string, purpose: string) => string
  /** Static Server Action surface (lower-case action id -> export name): Next-Action create recipes get entity kinds. */
  readonly actionExports?: ReadonlyMap<string, string>
}): { readonly factory: RunEntityFactory; readonly port: LiveEntityFactoryPort } {
  const factory = getRunCanaryRegistry(input.runId).createFactory({
    ledger: input.personaLedger,
    transport: input.transport,
    allowedOrigins: input.allowedOrigins,
    catalog: input.wireCatalog,
    mintCanary: input.mintCanary,
    ...(input.actionExports && input.actionExports.size > 0 ? { actionExports: input.actionExports } : {}),
  })
  const port: LiveEntityFactoryPort = {
    mintAndBind: (persona, kind, ...rest) => {
      factory.learnFromCatalog()
      factory.learnFromVault(input.vault)
      // The fallback recipe still runs through THIS factory: origin allowlist, canary binding and transport unchanged.
      const fallback = typeof kind === 'string' && !factory.recipeFor(kind) ? input.fallbackRecipes?.recipeFor(kind) : undefined
      return factory.mintAndBind(persona, fallback ?? kind, ...rest)
    },
    harvestBaselinePair: (...a) => factory.harvestBaselinePair(...a),
    learnFromExchanges: exchanges => factory.learnFromExchanges(exchanges),
  }
  return { factory, port }
}
