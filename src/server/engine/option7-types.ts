/**
 * Shared public contract types for the C17 Swarm Coordinator (`option7-coordinator.ts`)
 * and its tool execution layer (`option7-tools.ts`, `option7-tool-executors.ts`).
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { NamedSecret } from '../redact.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { AutorizeAnomalyDossier } from './autorize-dossier.ts'
import type { ContextMessage } from './context-fork.ts'
import type {
  AssetFrontierStoreOptions,
  CodeAuditHypothesis,
  CompiledReplayDraft,
  CrownJewelAsset,
  ExecutableLeadInput,
  SecurityInvariant,
  SecurityInvariantKind,
} from './engine-types.ts'
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import type { NegativeKnowledgeCache } from './negative-knowledge.ts'
import type { Option7OracleHandlers } from './oracle-tool-handlers.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import type { GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { RepoBashExecutor } from './repo-bash.ts'
import type { SandboxReplPool } from './sandbox-repl.ts'
import type { SwarmQuarantineView, SwarmRunResult } from './swarm-coordinator.ts'
import type { InvestigatorAction, Option7ToolMixCounts } from './tools/index.ts'
import type { VerifyFindingArgs, VerifyFindingOutcome } from './tools/verify-finding.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import type { IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'

export type { InvestigatorAction, Option7ToolMixCounts }

export type NonProbeArm = 'setup' | 'control'
export type ArmScopedPrincipalPolicy = PrincipalScopePolicy & {
  readonly armOnlyPrincipalIds?: readonly string[]
}

export interface EngineHttpRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId?: string
  readonly capabilityId?: string
  readonly arm?: NonProbeArm
}

export interface EngineHttpResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly stateMutated?: boolean
  readonly crossTenantData?: boolean
  readonly durationMs?: number
}

export type Option7HttpTransport = (req: EngineHttpRequest) => Promise<EngineHttpResponse>

export interface EngineRaceBurstRequest extends EngineHttpRequest {
  readonly count: number
  readonly timeoutMs?: number
}

export type Option7RaceTransport = (
  req: EngineRaceBurstRequest,
) => Promise<readonly EngineHttpResponse[]>

export type RawResponseCapture = {
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
  readonly secrets?: readonly NamedSecret[]
}

const RAW_CAPTURES = new WeakMap<EngineHttpResponse, RawResponseCapture>()

export function attachRawCapture(
  res: EngineHttpResponse,
  raw: RawResponseCapture | null,
): EngineHttpResponse {
  if (raw) RAW_CAPTURES.set(res, raw)
  return res
}

export function getRawCapture(res: EngineHttpResponse): RawResponseCapture | undefined {
  return RAW_CAPTURES.get(res)
}

export interface Option7FactRecord {
  readonly kind: 'auth' | 'endpoint' | 'note' | 'policy_gap'
  readonly origin: string
  readonly summary: string
  readonly data?: Record<string, unknown>
}

export interface Option7TurnRequest {
  readonly asset: CrownJewelAsset
  readonly branchId: string
  readonly turn: number
  readonly messages: readonly ContextMessage[]
  readonly toolNames: readonly string[]
  readonly role?: 'tactical' | 'reasoning'
  readonly signal?: AbortSignal
  readonly settlesResults?: boolean
  /** Code Auditor shard size: scales the shard's reasoning-pool turn cap (`ReasoningPoolGovernor`). */
  readonly shardOps?: number
}

export type Option7TurnDriver = (
  request: Option7TurnRequest,
) => Promise<readonly InvestigatorAction[]>

export interface Option7VerifyRequest {
  readonly draft: CompiledReplayDraft
  readonly asset: CrownJewelAsset
  readonly invariant: SecurityInvariant
  readonly replay: Option7HttpTransport
}

export interface Option7VerifyVerdict {
  readonly verified: boolean
  readonly reason: string
  readonly evidence?: Readonly<Record<string, string | number | boolean>>
}

export type Option7Verifier = (request: Option7VerifyRequest) => Promise<Option7VerifyVerdict>

/** Pre-swarm `$0` stage summary (projected from the unified Plane-1 Autorize stage). */
export interface MatrixSweepResult {
  readonly sweepId: string
  readonly slotsPlanned: number
  readonly slotsExecuted: number
  readonly anomaliesFound: number
  readonly leadsProduced: readonly ExecutableLeadInput[]
  readonly anomalies?: readonly {
    readonly origin: string
    readonly method: string
    readonly slot: { readonly request: { readonly pathTemplate: string } }
  }[]
  readonly confirmedCount?: number
  readonly seededObjectsCount?: number
  readonly enrichedRoutesCount?: number
  readonly elapsedMs: number
  readonly aborted: boolean
  readonly slotsTotal?: number
  readonly slotsProbed?: number
  readonly slotsUnreached?: number
  readonly stopReason?: string
}

/**
 * One kernel-confirmed Plane-1 outcome (host-adjudicated through `adjudicateTranscriptWithChoreography` and persisted):
 * the secret-free attribution the engine ingests (`ingestPreSwarmConfirmed`).
 */
export interface PreSwarmConfirmedOutcome {
  readonly oracleId: string
  readonly vulnClass: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly title: string
  readonly reason: string
  readonly operationKey: string | null
  readonly exchangeIds: readonly string[]
}

export interface MatrixSweepConfirmResult {
  readonly confirmed: readonly PreSwarmConfirmedOutcome[]
  readonly findingIds: readonly string[]
  readonly remainingLeads: readonly ExecutableLeadInput[]
  readonly attempted: number
  readonly rejected: number
  readonly rejectedReasons: readonly string[]
  readonly elapsedMs: number
}

export interface MatrixSweepTelemetry {
  readonly note: string
  readonly fact: {
    readonly kind: 'note'
    readonly origin: string
    readonly summary: string
    readonly data: Record<string, unknown>
  }
}

/**
 * C25: the shared `$0` Plane-1 Autorize stage `RunSession` ran BEFORE the swarm:
 * its summary, its kernel-confirmed outcomes (already persisted; `findingId` from the run `FindingSink`), and
 * the frozen Autorize dossiers (unconfirmed ones become Tier-0 `autorize/*` units and `autorize_anomalies` rows).
 */
export interface Option7PreSwarmHandoff {
  readonly matrixSweep: MatrixSweepResult | null
  readonly confirmed: readonly {
    readonly outcome: PreSwarmConfirmedOutcome
    readonly findingId: string | null
  }[]
  readonly autorizeDossiers: readonly AutorizeAnomalyDossier[]
}

/** One kernel-confirmed (already persisted) pre-swarm outcome. */
export interface PreSwarmConfirmed {
  readonly outcome: PreSwarmConfirmedOutcome
  readonly findingId: string | null
}

export type PreSwarmOutcome =
  | { readonly ok: true; readonly handoff: Option7PreSwarmHandoff }
  | { readonly ok: false; readonly error: unknown }

export interface PreSwarmSettlement {
  readonly handoff: Option7PreSwarmHandoff | null
  /** Streamed units the drained swarm could no longer admit (published after it went idle). */
  readonly unadmittedUnits: number
}

/**
 * C32 W1: the typed live handle of the agentic pre-swarm stage that streams CONCURRENTLY with the T=0 swarm
 * (`startAsyncPreSwarmStream`), handed to the engine as `Option7EngineDeps.preSwarm` (no side channel). Unconfirmed
 * dossiers ride the run's swarm unit stream; kernel-confirmed outcomes reach the engine live through
 * `subscribeConfirmed` (buffered until it subscribes); `settle` holds the drained run open until the stage settles,
 * counts late units, emits `swarm.pre_swarm_async_settled` and rethrows a crashed stage. `settled` never rejects.
 */
export interface PreSwarmHandle {
  readonly kind: 'stream'
  settled(): Promise<PreSwarmOutcome>
  subscribeConfirmed(sink: (confirmed: PreSwarmConfirmed) => void): () => void
  settle(
    onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
  ): Promise<PreSwarmSettlement>
}

/** Narrow `Option7EngineDeps.preSwarm` to the live concurrent-stage handle (vs a frozen handoff). */
export const isPreSwarmHandle = (
  p: Option7PreSwarmHandoff | PreSwarmHandle | null | undefined,
): p is PreSwarmHandle => p != null && 'kind' in p && p.kind === 'stream'

export interface Option7EngineDeps {
  readonly runId: string
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly transport: Option7HttpTransport
  readonly verifier?: Option7Verifier | null
  readonly allowedOrigins?: readonly string[]
  /** The ONE model seam (live: `createV9TurnDriver` over the real `/v1/responses` SSE provider path). */
  readonly turnDriver: Option7TurnDriver
  readonly repoDir?: string | null
  readonly repoBash?: RepoBashExecutor | null
  readonly precomputedAuthXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly negativeCache?: NegativeKnowledgeCache | null
  readonly principalScopePolicy?: PrincipalScopePolicy | readonly string[]
  readonly assetConcurrency?: number
  readonly maxTurnsPerBranch?: number
  readonly frontierStore?: AssetFrontierStoreOptions
  readonly raceTimeoutMs?: number
  readonly raceTransport?: Option7RaceTransport | null
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly now?: () => number
  readonly onFact?: (fact: Option7FactRecord) => void
  readonly onTurn?: (record: Option7TurnRecord) => void
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly deadlineMs?: number
  readonly runStartedAtMs?: number
  readonly budgetUsd?: number
  readonly spentUsd?: () => number
  readonly maxTotalTurns?: number
  readonly edgeProtectedOrigins?: readonly string[]
  readonly oracleHandlers?: Option7OracleHandlers | null
  readonly dataAccessObligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  /** The session's full host role premises (Turn-1 briefing parity with the `--no-llm` floor). */
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly personaLedger?: PersonaObjectLedger | null
  /** The run's Plane-1 captured wire: Turn-1 `trpcSuperjson`, REPL templates, `http_send` / reproducer forks. */
  readonly capturedWireVault?: Pick<CapturedWireVaultPort, 'listTemplates' | 'getById'> | null
  /**
   * The pre-swarm `$0` stage: a frozen result, or the live concurrent-stage handle (agentic `RunSession`); absent = no
   * shared stage ran (unit harnesses).
   */
  readonly preSwarm?: Option7PreSwarmHandoff | PreSwarmHandle | null
  readonly credentialProvenance?: CredentialProvenanceStore | null
  /** C17 live seams: shared broker HostFactLog, pooled SandboxReplPool, unified `verify_finding`, host breaker, personas. */
  readonly factLog?: HostFactLog | null
  readonly sandboxReplPool?: SandboxReplPool | null
  readonly verifyFinding?: ((args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>) | null
  readonly scriptRunExchanges?: Map<string, readonly string[]>
  readonly hostBreaker?: SwarmQuarantineView | null
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
}

export interface Option7Wave2Stats {
  readonly rounds: number
  readonly slices: number
  readonly turns: number
  readonly turnCap: number | null
  readonly skippedReason?: string
}

export interface Option7ConfirmedFinding {
  readonly findingId: string
  readonly assetId: string
  readonly invariantKind: SecurityInvariantKind
  readonly principalId: string
  readonly draftId: string
  readonly summary: string
  readonly terminal: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly impactTier: string
  }
  readonly verifierReason: string
}

export interface Option7RunResult {
  readonly runId: string
  readonly assets: readonly CrownJewelAsset[]
  readonly forksCreated: number
  readonly prefixCachePreservedCount: number
  readonly negativeCacheHits: number
  readonly raceBurstsExecuted: number
  readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]
  readonly policyDenials: number
  readonly toolCounts: Option7ToolMixCounts
  readonly authXRaySummary: {
    readonly filesScanned: number
    readonly totalRoutes: number
    readonly asymmetryCount: number
    readonly highSeverityAsymmetryCount: number
    readonly crossServiceEdgeCount: number
    readonly guardConsistencyRatio: number
    readonly briefChars: number
    readonly error?: string
  } | null
  readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly turnsExecuted: number
  readonly notes: readonly string[]
  readonly matrixSweep?: MatrixSweepResult
  readonly swarm: SwarmRunResult
  readonly wave2?: Option7Wave2Stats
}
