/**
 * WB-4 white-box pipeline: the single authoritative pre-Wave-1 white-box pass for pure v9.
 *
 *   WB-1 `buildWorkspaceAuditMatrix`  monorepo / multi-repo app split + full-codebase static
 *                                     route x auth x sink matrix + deterministic sibling-guard anomalies;
 *   WB-2 `scanAndCorrelateAppSca`     per web/API/worker app lockfile SCA x app-config correlation;
 *   WB-2b `collectDataAccessObligations` polyglot ORM data-access obligation graph (TS / Python / Ruby / Go / Java)
 *   WB-3 `runShardedAppAudit` repo-root-jailed, obligation-enriched sharded per-app auditor (multi-app workspaces,
 *        plus shared workspace packages carrying auth / router / ORM symbols as `closure_library` shards) or the chunked
 *                                     planner (single-app / multi-repo without monorepos) + deterministic
 *                                     promotion of high-confidence sibling-diff and confirmed SCA x config leads.
 *
 * v11 `llmAudit: 'hunters'` (Lead Market ON, the default): WB-3 is skipped — the multi-lens hunters are the single LLM
 * white-box path and stream leads beside live verification — so this pass is $0-LLM and never a waterfall barrier ahead of
 * `matrix_sweep`; Trivy-backed WB-2 runs in the background (`deferredScaResults`) after a catalog-only T=0 pass.
 *
 * The resulting `CodeGuidedHypothesis[]` feed the coordinator's `codeAuditHypotheses` (Wave-1 / Wave-2 host
 * briefs via `prompt-views.ts`; `relatedFiles` resolve through `source-tools.ts`). Telemetry is counts only
 * (`v9.option7.wb_static_matrix`) — never raw source, probe strings, or payloads.
 */
import { extractPolicyModel, type GuardLevelLead, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { collectDataAccessObligations, type DataAccessObligation, type DataAccessObligationReport } from '../discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { runBoundedParallel } from '../run-safety-budgets.ts'
import { buildWorkspaceAuditMatrix, correlateRepoOrigins, detectRepoLayout, isEnvTemplateSource, matchAppToOrigins, sharedNameTokens, type RepoLayout, type WorkspaceAuditMatrix } from './multirepo-layout.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { parsePersonaIdentity, type PersonaObjectEntry } from './persona-object-ledger.ts'
import {
  applyBasePath, applyBasePathToRouteToken, buildServerActionVerificationHint, enrichHypothesesWithServerActions,
  matchRuntimeServerAction, normalizeBasePath, resolveServerActionPagePath, type RuntimeServerAction,
} from './probing-helpers.ts'
import { scanAndCorrelateAppSca, type ScaCorrelatedLead, type ScaCorrelationResult } from './sca-config-correlator.ts'
import { defaultTrivyRunner, serializeTrivyRunner, type TrivyRunner, type TrivyRunOutcome, type TrivyRunReport, type TrivyStatus } from './sca-lockfile-scanner.ts'
import { diffOrmQueryScoping, type SiblingGuardAnomaly, type SuggestedAuthState } from './sibling-guard-diff.ts'
import type { StaticRouteEntry } from './static-route-types.ts'
import {
  discoverAppAuditUnits, hasWorkspaceMonorepoApps, parseRouteToken, promoteDeterministicHypotheses, runShardedAppAudit,
  type AppAuditUnit, type ObligationLeadSummary, type ShardedAppAuditResult, type CodeGuidedAuthState, type CodeGuidedHypothesis, type GuardAnomalySummary, type ScaLeadSummary, type StaticRouteSummary, type VerificationHint,
  guardLevelRecallDossiers,
} from './whitebox-app-auditor.ts'
import { policyLeadsEnabled } from './whitebox-deterministic-promotion.ts'
import { dossierEvidenceTier } from './whitebox-hypothesis-selection.ts'
import { planWhiteBoxHypothesesDetailed, type WhiteBoxPlanInput, type WhiteBoxPlanStats } from './whitebox-planner.ts'
import type { WireExemplar } from './wire-template-catalog.ts'
import { DEFAULT_MAX_WORKFLOW_PLANS, synthesizeWorkflowPlans, type RoleRestrictionPremise, type WorkflowPlan } from './workflow-synthesizer.ts'
import { workspaceDependencyClosure, type WorkspaceAppUnit } from './workspace-apps.ts'

export const WB_STATIC_MATRIX_EVENT = 'v9.option7.wb_static_matrix'

/**
 * Workspace-wide route forwarding DoS ceiling (structured `forwardTruncated` telemetry when hit). C7 lossless producers: no
 * per-app route cap and no guard-anomaly cap; when the ceiling binds, apps share it by water-filling (`fairShareQuotas`).
 */
const MAX_ROUTES_TOTAL = 4_000
const MAX_SCA_LEADS_PER_APP = 12, MAX_SCA_APPS = 48, SCA_CONCURRENCY = 4
const DEFAULT_TRIVY_TIMEOUT_MS = 45_000, DEFAULT_SCA_PHASE_CAP_MS = 120_000
/** Deterministic leads appended in chunked (non-sharded) mode, where the sharded auditor's own promotion does not run. */
const MAX_DETERMINISTIC_APPENDED = 12

export interface WhiteBoxStaticMatrixStats {
  /** `hunters_stream`: $0-LLM pass; the v11 multi-lens hunters own LLM white-box reasoning, streaming beside live verification. */
  readonly mode: 'sharded_app' | 'chunked' | 'hunters_stream'
  readonly appsTotal: number; readonly webApps: number; readonly desktopOrCliApps: number; readonly libraryApps: number
  /** Multi-repo coverage: repo roots detected in the workspace / repos with >= 1 statically indexed auditable route. */
  readonly reposDetected: number; readonly reposIndexed: number
  readonly staticRoutes: number; readonly staticRoutesForwarded: number; readonly siblingAnomalies: number
  readonly scaApps: number; readonly scaSkippedApps: number; readonly scaErrors: number
  readonly scaConfirmedLeads: number; readonly scaPlausibleLeads: number
  /** Worst per-app Trivy outcome (an errored app is never masked by a sibling app's `ok`). */
  readonly trivyStatus: TrivyStatus
  /** Scanned apps whose Trivy run(s) errored or timed out (their CVE leads fall back to the catalog only). */
  readonly trivyErrors: number
  /** Scanned-app count per worst Trivy status (counts only). */
  readonly trivyAppStatus: Readonly<Partial<Record<TrivyStatus, number>>>
  readonly truncatedApps: number; readonly workspaceTruncated: boolean; readonly forwardTruncated: boolean
  readonly deterministicAppended: number; readonly elapsedMs: number; readonly error?: string
  /** v10 obligation graph: obligations found / forwarded, scan truncation, shared-package shards, logical ops, unmapped routers. */
  readonly dataAccessObligations?: number; readonly obligationsTruncated?: boolean; readonly closureLibraries?: number
  readonly logicalOperations?: number; readonly unmappedRouterApps?: number
  /** v10 P3 chunked mode only (present only when `KOVO_V10_POLICY_LEADS` is on): sibling RBAC divergence leads found / model truncation. */
  readonly policyLeads?: number; readonly policyModelTruncated?: boolean
  /** v10 P3, both modes (present only when `KOVO_V10_POLICY_LEADS` is on): role-premise dossiers in the output / synthesized workflow plans. */
  readonly policyDossiers?: number; readonly workflowPlans?: number
}

export interface WhiteBoxPipelineInput {
  readonly repoDir: string
  readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly liveRoutes?: WhiteBoxPlanInput['liveRoutes']
  /** Phase-0 extracted Next.js Server Action references (`40/42-hex actionId` + `exportName` + `pagePath`/`pageRoute`). */
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly authXRay?: WhiteBoxPlanInput['authXRay']
  readonly budgetUsd?: number
  readonly turnDriver: WhiteBoxPlanInput['turnDriver']
  /**
   * `inline` (default): the blocking sharded / chunked LLM planner. `hunters`: the v11 multi-lens hunters own LLM white-box
   * reasoning concurrently with live verification, so this pass makes ZERO LLM calls (static matrix + obligations + policy
   * model + deterministic promotion, every promoted dossier kept) and never blocks on Trivy: the T=0 SCA is catalog-only
   * and the Trivy-backed pass resolves later as `deferredScaResults`.
   */
  readonly llmAudit?: 'inline' | 'hunters'
  /** Optional sandboxed read-only `repo_bash` exposed to sharded per-app auditor follow-up turns. */
  readonly repoBash?: WhiteBoxPlanInput['repoBash']
  readonly signal?: AbortSignal
  /** Include `desktop_or_cli` / `library` units in SCA + shards (default: web/API/worker units only). */
  readonly includeNonWebApps?: boolean
  readonly trivy?: 'auto' | 'off'; readonly trivyRunner?: TrivyRunner; readonly trivyTimeoutMs?: number
  readonly scaPhaseCapMs?: number
  readonly env?: NodeJS.ProcessEnv
  readonly onPlanStats?: (stats: WhiteBoxPlanStats) => void
  readonly onMatrixStats?: (stats: WhiteBoxStaticMatrixStats) => void
}

export interface WhiteBoxPipelineResult {
  readonly hypotheses: readonly CodeGuidedHypothesis[]
  readonly planStats: WhiteBoxPlanStats
  readonly matrixStats: WhiteBoxStaticMatrixStats
  /** Raw per-app SCA x config correlation results (Trivy + lockfile + config evidence) for host-side corroborated verification. */
  readonly scaResults?: readonly ScaCorrelationResult[]
  /**
   * v10 P3 (present only when `KOVO_V10_POLICY_LEADS` is on): evidence-backed multi-actor workflow plans for
   * `LeadMarket.ingestWorkflowPlans` (it supersedes the raw dossier lead on the same operation instead of duplicating it).
   */
  readonly workflowPlans?: readonly WorkflowPlan[]
  /** WB-2b data-access obligations (present only when non-empty) for `executeLeadMarketSweep({ obligations })` seeding. */
  readonly obligations?: readonly DataAccessObligation[]
  /** `llmAudit: 'hunters'` only: the background Trivy-backed SCA results (never rejects; `[]` on failure / abort). */
  readonly deferredScaResults?: Promise<readonly ScaCorrelationResult[]>
}

const WEB_SURFACES: ReadonlySet<WorkspaceAppUnit['surfaceKind']> = new Set(['web_api', 'web_fullstack', 'worker_service'])
const isWebUnit = (u: WorkspaceAppUnit): boolean => WEB_SURFACES.has(u.surfaceKind)
/** Shared package carrying auth / router / tRPC / resolver / ORM symbols: audited as a `closure_library` shard, never inert. */
const isSecurityLibrary = (u: WorkspaceAppUnit): boolean => u.surfaceKind === 'library' && (u.securitySymbols?.length ?? 0) > 0
/** Composition root for the polyglot ORM obligation adapters (the obligation core never value-imports an adapter). */
const ORM_OBLIGATION_ADAPTERS = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
const isLogicalOp = (path: string): boolean => path.startsWith('trpc:') || path.startsWith('graphql:')
/** Static route evidence that maps a logical router marker kind (an unmapped kind keeps the shard tracing past turn 1). */
const ROUTER_MAPPED_BY: Readonly<Record<string, (r: StaticRouteEntry) => boolean>> = {
  trpc: r => r.path.startsWith('trpc:'), graphql: r => r.kind === 'graphql_endpoint', server_action: r => r.kind === 'nextjs_server_action',
  django: r => r.file.endsWith('.py'), rails: r => r.file.endsWith('.rb'), spring: r => r.file.endsWith('.java') || r.file.endsWith('.kt'),
}
const underRel = (file: string, root: string): boolean => !root || file === root || file.startsWith(`${root}/`)
/** Longest-prefix owner of a repo-relative file among the audited units. */
const ownerOf = (file: string, units: readonly { appId: string; relRoot: string }[]): string | undefined =>
  units.filter(u => underRel(file, u.relRoot)).sort((a, b) => b.relRoot.length - a.relRoot.length)[0]?.appId

function toObligationLead(o: DataAccessObligation, appId: string | undefined): ObligationLeadSummary {
  return {
    id: o.id, ...(appId ? { appId } : {}), kind: o.kind, language: o.language, model: o.model, file: o.file, line: o.line, enclosingSymbol: o.enclosingSymbol,
    missingPredicates: o.missingPredicates, secondaryFkFields: o.secondaryFkFields, severity: o.severityHint, summary: o.summary,
    ...(o.siblingEvidence ? { siblingScoped: `${o.siblingEvidence.withScope}/${o.siblingEvidence.total} sibling queries on ${o.model} scope by tenant` } : {}),
  }
}

/** Plan stats for the sharded auditor (same field mapping as the planner's sharded branch, which direct planner callers keep). */
function shardedPlanStats(sharded: ShardedAppAuditResult): WhiteBoxPlanStats {
  return {
    filesPacked: sharded.filesPacked, sourceChars: sharded.sourceChars, hypothesesCount: sharded.hypothesesCount, elapsedMs: sharded.elapsedMs, auditMode: 'sharded_app',
    chunksTotal: sharded.appShardsTotal, chunksSucceeded: sharded.appShardsSucceeded, parseFailures: sharded.parseFailures,
    chunkResults: sharded.shardResults.map(s => ({
      chunkIndex: s.shardIndex, files: s.relRoot ? s.files.map(f => `${s.relRoot}/${f}`) : s.files, sourceChars: s.sourceChars, promptChars: s.promptChars,
      status: s.status === 'empty' ? 'ok' : s.status, ...(s.source ? { source: s.source } : {}), hypothesesCount: s.hypothesesCount, elapsedMs: s.elapsedMs,
      ...(s.error ? { error: s.error } : {}), ...(s.repairAttempted ? { repairAttempted: s.repairAttempted } : {}),
    })),
    appShardsTotal: sharded.appShardsTotal, appShardsSucceeded: sharded.appShardsSucceeded,
    followUpTurnsTotal: sharded.followUpTurnsTotal, followUpFilesReadTotal: sharded.followUpFilesReadTotal,
    deterministicPromotedCount: sharded.deterministicPromotedCount, budgetTelemetry: sharded.budgetTelemetry,
    shardResults: sharded.shardResults, walkTruncated: sharded.walkTruncated, hypothesisCap: sharded.hypothesisCap, candidateHypotheses: sharded.candidateHypotheses,
    hypothesesPerRepo: sharded.hypothesesPerApp, reposWithHypotheses: sharded.appsWithHypotheses,
    ...(sharded.reposDetected !== undefined ? { reposDetected: sharded.reposDetected, reposPacked: sharded.reposPacked, repoOriginBindings: sharded.repoOriginBindings } : {}),
    ...(sharded.error ? { error: sharded.error } : {}),
  }
}

const ANOMALY_AUTH: Readonly<Record<SuggestedAuthState, CodeGuidedAuthState>> = {
  anonymous: 'anon', authenticated_low_priv: 'user', forged_header_only: 'anon', anonymous_unsigned: 'anon', anonymous_spoofed_forwarded_for: 'anon',
}
const SCA_AUTH: Readonly<Record<ScaCorrelatedLead['requiredAuthState'], CodeGuidedAuthState>> = { anon: 'anon', self_register: 'self_register', authenticated: 'user' }
/** Worst-first: a failed app outranks a sibling's `ok` so the aggregate never hides lost CVE leads. */
const TRIVY_RANK: Readonly<Record<TrivyStatus, number>> = { error: 6, timeout: 5, ok: 4, unavailable: 3, disabled: 2, not_run: 0 }
const isTrivyFailure = (s: TrivyStatus): boolean => s === 'error' || s === 'timeout'
const worstTrivyStatus = (fallback: TrivyStatus, runs: readonly TrivyRunReport[]): TrivyStatus =>
  runs.reduce<TrivyStatus>((acc, r) => (TRIVY_RANK[r.status] > TRIVY_RANK[acc] ? r.status : acc), runs.length > 0 ? runs[0]!.status : fallback)

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err)).slice(0, 220)
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]

function toAppUnit(app: WorkspaceAuditMatrix['apps'][number]): AppAuditUnit {
  const u = app.unit, segs = u.appId.split('/'), last = segs.pop() || u.appId
  // `<repo>/(root)` names its repo, not the literal root marker, for origin token matching.
  const name = last === '(root)' ? (segs.pop() || u.repoName) : last
  // CA-W1: example env files often name UPSTREAM services; they stay weak `envOrigins` hints that never outrank a repo binding.
  const isHttp = (o: string): boolean => o.startsWith('http://') || o.startsWith('https://')
  const declared = u.originHints.filter(h => !isEnvTemplateSource(h.source)), fromEnv = u.originHints.filter(h => isEnvTemplateSource(h.source))
  const origins = uniq(declared.filter(h => h.kind === 'origin' && isHttp(h.value)).map(h => h.value))
  const envOrigins = uniq(fromEnv.filter(h => h.kind === 'origin' && isHttp(h.value)).map(h => h.value)).filter(o => !origins.includes(o))
  const hostHints = uniq(declared.filter(h => h.kind === 'hostname').map(h => h.value))
  const basePaths = uniq(u.originHints.filter(h => h.kind === 'base_path').map(h => h.value))
  return {
    appId: u.appId, relRoot: app.relRoot, name, ...(u.frameworks[0] ? { framework: u.frameworks[0] } : {}), ...(origins.length > 0 ? { origins } : {}),
    ...(hostHints.length > 0 ? { hostHints } : {}), ...(basePaths.length > 0 ? { basePaths } : {}), ...(envOrigins.length > 0 ? { envOrigins } : {}),
  }
}

/** Riskiest routes first (no auth / header-only auth, privileged sinks) so the per-app cap keeps the useful ones. */
/** Water-filling quotas: every non-empty app gets an equal share of `total`; unused share flows to larger apps. */
function fairShareQuotas(sizes: readonly number[], total: number): number[] {
  const quotas = sizes.map(() => 0)
  let left = Math.max(0, Math.floor(total))
  for (let open = sizes.filter(n => n > 0).length; left > 0 && open > 0;) {
    const share = Math.max(1, Math.floor(left / open))
    open = 0
    for (let i = 0; i < sizes.length && left > 0; i += 1) {
      const take = Math.min(share, sizes[i]! - quotas[i]!, left)
      quotas[i] = quotas[i]! + take; left -= take
      if (quotas[i]! < sizes[i]!) open += 1
    }
  }
  return quotas
}

function routeRisk(r: StaticRouteEntry): number {
  const auth = r.authStrength === 'none' ? 4 : r.authStrength === 'header_presence_only' ? 3 : r.authStrength === 'opaque' ? 1 : 0
  return auth * 10 + Math.min(9, r.sinks.length) + (r.kind === 'nextjs_server_action' ? 5 : 0) - (r.declaredPublic ? 6 : 0)
}

function toRouteSummary(
  r: StaticRouteEntry, framework?: string, basePath?: string,
  runtimeActions?: readonly RuntimeServerAction[], preferredOrigins?: readonly string[],
): StaticRouteSummary {
  const bp = normalizeBasePath(basePath)
  const path = bp && !isLogicalOp(r.path) ? applyBasePath(bp, r.path) : r.path
  const exportName = r.kind === 'nextjs_server_action' && r.path.startsWith('action:') ? r.path.slice('action:'.length) : undefined
  const matched = exportName ? matchRuntimeServerAction(exportName, runtimeActions, preferredOrigins) : undefined
  const pagePath = matched ? applyBasePath(bp, resolveServerActionPagePath(matched)) : undefined
  return {
    appId: r.appId, method: r.method, path, file: r.file, line: r.line, ...(framework ? { framework } : {}),
    guards: uniq(r.guards.map(g => g.name)).slice(0, 8), ...(r.kind === 'nextjs_server_action' ? { isServerAction: true } : {}),
    ...(matched ? { actionId: matched.actionId.trim().toLowerCase(), ...(pagePath ? { pagePath } : {}) } : {}),
    ...(r.authStrength === 'header_presence_only' ? { authStrength: 'header_presence_only' } : {}),
    ...(r.authStrength === 'none' && !r.declaredPublic ? { authState: 'anon' as const } : {}),
    ...(r.relatedFiles.length > 0 ? { relatedFiles: r.relatedFiles.slice(0, 8) } : {}),
  }
}

function toAnomalySummary(
  a: SiblingGuardAnomaly, basePath?: string,
  runtimeActions?: readonly RuntimeServerAction[], preferredOrigins?: readonly string[],
): GuardAnomalySummary {
  const missing = a.missingGuards.join(', ') || 'sibling guard'
  const cohort = a.cohort ? ` (present on ${a.cohort.withGuard}/${a.cohort.total} siblings)` : ''
  const bp = normalizeBasePath(basePath)
  // Server actions are reached through the framework's action header, not a REST path (WB-1 path = `action:<name>`).
  const exportName = a.kind === 'nextjs_server_action' && a.path.startsWith('action:') ? a.path.slice('action:'.length) : undefined
  const matched = exportName ? matchRuntimeServerAction(exportName, runtimeActions, preferredOrigins) : undefined
  const resolvedPath = matched ? applyBasePath(bp, resolveServerActionPagePath(matched)) : (bp ? applyBasePath(bp, a.path) : a.path)
  const baseActionHint = exportName ? {
    requiredHeaders: ['Next-Action'] as readonly string[], actionId: exportName,
    controlVsVariant: `Compare the guarded sibling action(s) against server action ${exportName} (missing ${missing}) under the same low-privilege or anonymous context.`,
    inspectSignal: 'Check whether the action executes (2xx + persisted side effect) where guarded siblings are denied.',
  } : undefined
  const verificationHint = exportName ? buildServerActionVerificationHint(exportName, matched, baseActionHint) : undefined
  const peerRoutes = a.siblingExamples.map(e => `${e.method} ${bp ? applyBasePath(bp, e.path) : e.path}`).slice(0, 5)
  return {
    ...(verificationHint ? { verificationHint } : {}),
    ...(a.suggestedAuthState === 'forged_header_only' ? { authStrength: 'header_presence_only' } : {}),
    id: a.id, appId: a.appId, kind: a.type, severity: a.severity, method: a.method, path: resolvedPath, file: a.file, line: a.line,
    missingGuards: a.missingGuards, peerRoutes,
    ...(a.relatedFiles.length > 0 ? { relatedFiles: a.relatedFiles.slice(0, 8) } : {}),
    authState: ANOMALY_AUTH[a.suggestedAuthState] ?? 'anon',
    summary: `${a.type}: ${a.method} ${resolvedPath}${matched && exportName ? ` (action:${exportName} Next-Action:${matched.actionId.toLowerCase()})` : ''} lacks ${missing}${cohort}`.slice(0, 200),
  }
}

function toScaLeadSummary(appId: string, lead: ScaCorrelatedLead, res: ScaCorrelationResult, fallbackBasePath?: string): ScaLeadSummary | null {
  if (lead.matchStrength === 'dependency_only') return null
  const bp = normalizeBasePath(res.basePath || fallbackBasePath)
  const evidenceFiles = lead.configEvidence.map(e => e.file)
  // Anchor on the config that enables the surface (the lockfile pin stays in relatedFiles).
  const anchor = lead.configEvidence.find(e => !res.scan.lockfiles.includes(e.file)) ?? lead.configEvidence[0]
  const file = anchor?.file ?? res.scan.appManifests[0] ?? res.scan.lockfiles[0] ?? res.appRelPath
  const routes = lead.candidateRoutes.map(r => `${r.method === 'ANY' ? 'GET' : r.method} ${bp ? applyBasePath(bp, r.path) : r.path}`)
  const selfReg = lead.requiredAuthState === 'self_register'
    ? lead.candidateRoutes.find(r => r.purpose.includes('self-registration')) : undefined
  return {
    id: `${appId}:${lead.id}`, appId, ...(bp ? { basePath: bp } : {}), packageName: lead.packageName, version: lead.installedVersion,
    advisoryId: lead.cveIds[0] ?? lead.advisoryId, severity: lead.severity === 'unknown' ? 'low' : lead.severity,
    matchKind: lead.matchStrength === 'confirmed_config_match' ? 'confirmed_config_match' : 'config_heuristic',
    file, ...(anchor && anchor.line > 0 ? { line: anchor.line } : {}),
    relatedFiles: uniq([...res.scan.lockfiles, ...evidenceFiles]).filter(f => f !== file).slice(0, 8),
    ...(routes.length > 0 ? { routes } : {}), authState: SCA_AUTH[lead.requiredAuthState],
    summary: `${lead.advisoryTitle} — ${lead.packageName}@${lead.installedVersion} (${lead.matchStrength})`.slice(0, 200),
    verificationHint: { controlVsVariant: lead.verificationHint.slice(0, 400), ...(selfReg ? { selfRegisterEndpoint: `${selfReg.method} ${bp ? applyBasePath(bp, selfReg.path) : selfReg.path}` } : {}) },
  }
}

/**
 * One `trivy` invocation per (cwd, argv) per pipeline run: monorepo apps sharing a root lockfile scan it once.
 * A hard failure (`failed`) is evicted so the next app sharing that dir retries once instead of inheriting it.
 */
function memoizeTrivy(base: TrivyRunner): TrivyRunner {
  const cache = new Map<string, Promise<TrivyRunOutcome>>()
  return (args, opts) => {
    const key = `${opts.cwd}\u0000${args.join('\u0000')}`
    let p = cache.get(key)
    if (!p) {
      p = base(args, opts); cache.set(key, p)
      const mine = p
      void mine.then(o => { if (!o.ok && o.reason === 'failed' && cache.get(key) === mine) cache.delete(key) }, () => { if (cache.get(key) === mine) cache.delete(key) })
    }
    return p
  }
}

interface ScaPhaseResult {
  readonly leads: ScaLeadSummary[]; readonly basePathsByApp: ReadonlyMap<string, string>
  readonly confirmed: number; readonly plausible: number; readonly errors: number; readonly scanned: number; readonly skipped: number
  readonly trivy: TrivyStatus; readonly trivyErrors: number; readonly trivyAppStatus: Partial<Record<TrivyStatus, number>>; readonly firstError?: string
  readonly results: readonly ScaCorrelationResult[]
}

async function runScaPhase(repoDir: string, apps: WorkspaceAuditMatrix['apps'], input: WhiteBoxPipelineInput): Promise<ScaPhaseResult> {
  const selected = apps.slice(0, MAX_SCA_APPS)
  const deadline = Date.now() + Math.max(1_000, input.scaPhaseCapMs ?? DEFAULT_SCA_PHASE_CAP_MS)
  // Single-flight (shared Trivy DB lock) + per-(dir, argv) memo; SCA_CONCURRENCY still parallelizes lockfile parsing/correlation.
  const trivyRunner = memoizeTrivy(serializeTrivyRunner(input.trivyRunner ?? defaultTrivyRunner))
  let skipped = apps.length - selected.length
  const settled = await runBoundedParallel(selected, SCA_CONCURRENCY, async app => {
    if (Date.now() > deadline || input.signal?.aborted) { skipped += 1; return null }
    const detectedBp = normalizeBasePath(app.unit.originHints.find(h => h.kind === 'base_path')?.value)
    return scanAndCorrelateAppSca(app.unit.absRoot, {
      repoRoot: repoDir, trivyRunner, trivyTimeoutMs: input.trivyTimeoutMs ?? DEFAULT_TRIVY_TIMEOUT_MS,
      ...(detectedBp ? { basePath: detectedBp } : {}),
      ...(input.trivy ? { trivy: input.trivy } : {}), ...(input.env ? { env: input.env } : {}),
    })
  }, input.signal ? { signal: input.signal } : {})
  const leads: ScaLeadSummary[] = []
  const basePathsByApp = new Map<string, string>()
  let confirmed = 0, plausible = 0, errors = 0, scanned = 0, trivyErrors = 0, trivy: TrivyStatus = 'not_run', firstError: string | undefined
  const trivyAppStatus: Partial<Record<TrivyStatus, number>> = {}, results: ScaCorrelationResult[] = []
  settled.forEach((s, i) => {
    if (!s.ok) { errors += 1; firstError ??= `${selected[i]!.unit.appId}: ${errText(s.error)}`; return }
    if (!s.value) return
    scanned += 1; results.push(s.value)
    const appId = selected[i]!.unit.appId
    const fallbackBp = normalizeBasePath(selected[i]!.unit.originHints.find(h => h.kind === 'base_path')?.value)
    const effectiveBp = normalizeBasePath(s.value.basePath || fallbackBp)
    if (effectiveBp) basePathsByApp.set(appId, effectiveBp)
    const appTrivy = worstTrivyStatus(s.value.scan.trivy.status, s.value.scan.trivy.runs)
    trivyAppStatus[appTrivy] = (trivyAppStatus[appTrivy] ?? 0) + 1
    if (isTrivyFailure(appTrivy)) {
      trivyErrors += 1
      const failedRun = s.value.scan.trivy.runs.find(r => isTrivyFailure(r.status))
      firstError ??= `${appId}: trivy ${appTrivy}${failedRun?.detail ? ` (${failedRun.detail.slice(0, 120)})` : ''}`
    }
    if (TRIVY_RANK[appTrivy] > TRIVY_RANK[trivy]) trivy = appTrivy
    const mapped = s.value.leads.map(l => toScaLeadSummary(appId, l, s.value!, fallbackBp)).filter((l): l is ScaLeadSummary => l !== null)
    confirmed += mapped.filter(l => l.matchKind === 'confirmed_config_match').length
    plausible += mapped.filter(l => l.matchKind !== 'confirmed_config_match').length
    leads.push(...mapped.slice(0, MAX_SCA_LEADS_PER_APP))
  })
  return { leads, basePathsByApp, confirmed, plausible, errors, scanned, skipped, trivy, trivyErrors, trivyAppStatus, results, ...(firstError ? { firstError } : {}) }
}

/** Code files (WB-1 matrix walk) above which a lone root web/API unit is a real service, not a toy single-dir repo. */
const MIN_SINGLE_UNIT_SHARD_FILES = 20

/**
 * Sharded per-app auditing (multi-turn, with jailed `grep_source` / `read_source` / `read_app_files` follow-ups) engages
 * for any workspace monorepo split (`apps/*`/`services/*`, including a monorepo nested inside a multi-repo
 * `<owner>/<repo>` org), any single-root workspace whose WB-1 matrix finds >= 1 web/API/worker unit that is either a
 * workspace member (`packages/*`, `apps/*`, ... — framework-agnostic) or a root app with > {@link MIN_SINGLE_UNIT_SHARD_FILES}
 * scanned code files, or `KOVO_WB_SHARDED_AUDITOR=1`. Only tiny single-dir repos (and flat multi-repo parents, which keep
 * the fair-share chunked planner + deterministic leads) stay on the 1-turn chunked planner; shard citations are
 * re-rooted by `resolveShardFilePath` so cross-repo paths never double-prefix.
 */
export function shouldShard(repoDir: string, layout: RepoLayout, matrix: WorkspaceAuditMatrix | null, env: NodeJS.ProcessEnv): boolean {
  const flag = env.KOVO_WB_SHARDED_AUDITOR?.trim()
  if (flag === '0') return false
  if (flag === '1') return true
  if (hasWorkspaceMonorepoApps(repoDir, layout)) return true
  if (layout.kind === 'repo_parent' || !matrix) return false
  // `matrices[i]` is built in lockstep with `apps[i]` by `buildWorkspaceAuditMatrix`.
  const web = matrix.apps.map((a, i) => ({ a, files: matrix.matrices[i]?.telemetry.filesScanned ?? 0 })).filter(x => isWebUnit(x.a.unit))
  return web.length >= 2 || web.some(x => x.a.unit.relRoot !== '' || x.files > MIN_SINGLE_UNIT_SHARD_FILES)
}

const hypActionId = (h: CodeGuidedHypothesis): string | undefined => {
  const fromHint = h.verificationHint?.actionId?.trim().toLowerCase()
  if (fromHint) return fromHint
  return /#next-action:([^\s#?]+)/i.exec(h.rolePremise?.operationHint ?? h.routeOrAction ?? '')?.[1]?.toLowerCase()
}
const canonicalKeyPath = (rawPath: string): string =>
  normalizePathTemplate(rawPath).replace(/\/(?::[A-Za-z0-9_]+|\{[^/}]+\})/g, '/:id')
const hypKey = (h: CodeGuidedHypothesis): string => {
  const pathPart = h.pathTemplate ? canonicalKeyPath(h.pathTemplate) : (h.file ?? h.id)
  const actionId = h.pathTemplate ? hypActionId(h) : undefined
  return `${(h.origin ?? '').toLowerCase()} ${(h.method ?? '').toUpperCase()} ${actionId ? `${pathPart}#next-action:${actionId}` : pathPart}`
}

/** Merge a host-verified sibling RBAC `rolePremise` dossier onto a colliding chunked-mode hypothesis without dropping provenance. */
function mergeRolePremiseDossier(existing: CodeGuidedHypothesis, rbac: CodeGuidedHypothesis): CodeGuidedHypothesis {
  const related = uniq([...(existing.relatedFiles ?? []), ...(rbac.relatedFiles ?? []), ...(existing.file && rbac.file && existing.file !== rbac.file ? [rbac.file] : [])]).slice(0, 8)
  const mergedHint: VerificationHint | undefined = existing.verificationHint || rbac.verificationHint
    ? { ...existing.verificationHint, ...rbac.verificationHint }
    : undefined
  const sameFile = !existing.file || existing.file === rbac.file
  return {
    ...existing,
    ...(rbac.appId && !existing.appId ? { appId: rbac.appId } : {}),
    ...(rbac.basePath && !existing.basePath ? { basePath: rbac.basePath } : {}),
    ...(rbac.origin && !existing.origin ? { origin: rbac.origin } : {}),
    ...(rbac.file && !existing.file ? { file: rbac.file } : {}),
    ...(sameFile && rbac.line !== undefined && existing.line === undefined ? { line: rbac.line } : {}),
    ...(rbac.authCheck && !existing.authCheck ? { authCheck: rbac.authCheck } : {}),
    ...(rbac.authState && !existing.authState ? { authState: rbac.authState } : {}),
    ...(rbac.anomalyKind && !existing.anomalyKind ? { anomalyKind: rbac.anomalyKind } : {}),
    ...(rbac.leadSignal && !existing.leadSignal ? { leadSignal: rbac.leadSignal } : {}),
    evidenceSource: dossierEvidenceTier(existing) >= dossierEvidenceTier(rbac) ? existing.evidenceSource : rbac.evidenceSource,
    priority: Math.max(existing.priority ?? 0, rbac.priority ?? 0),
    rolePremise: rbac.rolePremise!,
    ...(related.length > 0 ? { relatedFiles: related } : {}),
    ...(mergedHint ? { verificationHint: mergedHint } : {}),
    detail: (rbac.detail?.length ?? 0) > (existing.detail?.length ?? 0) ? rbac.detail : existing.detail,
  }
}

const lowerOrigins = (xs: readonly string[]): string[] => uniq(xs.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))

/**
 * C10-A: every hypothesis (LLM, `sibling_diff`, `sca_config`) leaves the pipeline with an explicit in-scope `origin` before
 * asset triage / prompt views see it. Trusted as-is: an origin named by the hypothesis route token, or any in-scope origin of a
 * hypothesis whose app unit has a discriminating binding (cross-origin hops stay intact). Otherwise (missing, out of scope,
 * or the undiscriminated `origins[0]` fallback of an app bound to every origin) the origin is
 * re-derived from the unit's binding, then the shared {@link matchAppToOrigins} name-token matcher, then a single-origin
 * scope. Nothing is guessed when no signal discriminates: the hypothesis keeps its prior in-scope origin (unless it is the
 * undiscriminated unit's positional `origins[0]` stamp, which is dropped) or stays unbound.
 */
export function bindHypothesisOrigins(
  hypotheses: readonly CodeGuidedHypothesis[], units: readonly AppAuditUnit[], allowedOrigins: readonly string[],
  liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>,
): CodeGuidedHypothesis[] {
  const allowed = lowerOrigins(allowedOrigins)
  if (allowed.length === 0) return [...hypotheses]
  const unitName = (u: AppAuditUnit): string => u.name ?? (u.appId.split('/').pop() || u.appId)
  const sharedTokens = sharedNameTokens(units.map(unitName))
  const nameMemo = new Map<string, string | undefined>()
  const byName = (u: AppAuditUnit): string | undefined => {
    if (!nameMemo.has(u.appId)) {
      const m = matchAppToOrigins({
        name: unitName(u), allowedOrigins: allowed, sharedTokens, ...(u.hostHints ? { hostHints: u.hostHints } : {}),
        ...(u.basePaths ? { basePaths: u.basePaths } : {}), ...(liveRoutes ? { liveRoutes } : {}),
      })
      nameMemo.set(u.appId, m && m.origins.length === 1 && allowed.includes(m.origins[0]!) ? m.origins[0] : undefined)
    }
    return nameMemo.get(u.appId)
  }
  const unitFor = (h: CodeGuidedHypothesis): AppAuditUnit | undefined => {
    const id = h.appId?.trim().toLowerCase()
    const direct = id ? units.find(u => u.appId.toLowerCase() === id) : undefined
    if (direct || !h.file) return direct
    return [...units].filter(u => u.relRoot && (h.file === u.relRoot || h.file!.startsWith(`${u.relRoot}/`))).sort((a, b) => b.relRoot.length - a.relRoot.length)[0]
  }
  return hypotheses.map(h => {
    const current = h.origin?.trim().toLowerCase()
    const named = h.routeOrAction ? parseRouteToken(h.routeOrAction).origin : undefined
    const unit = unitFor(h)
    const unitOrigins = lowerOrigins(unit?.origins ?? []).filter(o => allowed.includes(o))
    const discriminating = unitOrigins.length > 0 && unitOrigins.length < allowed.length
    if (current && allowed.includes(current) && (current === named || allowed.length === 1 || discriminating)) return h
    // CA-W1: an undiscriminated unit's `origins[0]` (bound to every origin) is a positional fallback stamp, never evidence.
    const fallbackStamp = !discriminating && unitOrigins.length > 1 && current === unitOrigins[0]
    const bound = (named && allowed.includes(named) ? named : undefined)
      ?? (discriminating ? unitOrigins[0] : undefined)
      ?? (unit ? byName(unit) : undefined)
      ?? (current && allowed.includes(current) && !fallbackStamp ? current : undefined)
      ?? (allowed.length === 1 ? allowed[0] : undefined)
    if (!bound && fallbackStamp) { const { origin: _dropped, ...rest } = h; return rest }
    return bound && bound !== h.origin ? { ...h, origin: bound } : h
  })
}

/** White-box plans must cite white-box evidence: an explicit role premise or a secondary-FK obligation (no route-only lifecycle guesses). */
const WB_WORKFLOW_ARCHETYPES: ReadonlySet<WorkflowPlan['archetype']> = new Set(['intra_tenant_role_escalation', 'cross_tenant_secondary_fk'])
const entityStem = (raw: string): string => raw.trim().replace(/(?:_id|Id)$/, '').toLowerCase().replace(/[^a-z0-9]/g, '').replace(/ies$/, 'y').replace(/s$/, '')

/** Static (never observed) exemplar: no status, no entity ids, a redacted body skeleton naming only the FK slots. */
function staticExemplar(origin: string, method: string, path: string, jsonShape?: Record<string, unknown>, nextAction?: string): WireExemplar {
  const pathTemplate = normalizePathTemplate(path)
  return {
    origin, method: method.trim().toUpperCase(), path: pathTemplate, pathTemplate, responseStatus: 0, extractedEntityIds: [], personaLabel: 'browser',
    protocolHeaders: { ...(jsonShape ? { contentType: 'application/json' } : {}), ...(nextAction ? { nextAction } : {}) },
    redactedBodySkeleton: jsonShape ? { kind: pathTemplate.includes('/trpc/') ? 'trpc' : 'json', jsonShape } : (nextAction ? { kind: 'next_action' } : null),
  }
}

/** A live tRPC procedure (`.../trpc/<router>.<proc>[,...]`) naming the obligation's model and enclosing symbol, unbatched. */
function liveTrpcOperation(o: ObligationLeadSummary, liveRoutes: WhiteBoxPipelineInput['liveRoutes']): { origin: string; path: string } | undefined {
  const sym = o.enclosingSymbol.trim().toLowerCase(), model = entityStem(o.model)
  for (const r of liveRoutes ?? []) {
    const at = r.pathTemplate.lastIndexOf('/trpc/')
    if (at < 0) continue
    for (const proc of (r.pathTemplate.slice(at + 6).split('?')[0] ?? '').split(',')) {
      const dot = proc.lastIndexOf('.')
      if (dot > 0 && proc.slice(dot + 1).toLowerCase() === sym && entityStem(proc.slice(0, dot).split('.').pop() ?? '') === model) {
        return { origin: r.origin, path: `${r.pathTemplate.slice(0, at)}/trpc/${proc}` }
      }
    }
  }
  return undefined
}

/**
 * v10 P3: synthesize multi-actor workflow plans from the final white-box output (identical in chunked and sharded modes,
 * so the sharded auditor's cross-shard-deduped policy dossiers feed it without a second policy-model walk):
 *   - role-premise dossiers (`intra_tenant_rbac_bfla`) -> intra-tenant owner-vs-member plans on the bound operation;
 *   - `unverified_secondary_fk_binding` obligations bound to an operation (static route matrix, else a live tRPC
 *     procedure) -> cross-tenant secondary-FK plans with symbolic, to-be-minted victim objects per persona.
 */
function synthesizeWhiteBoxWorkflows(input: {
  readonly hypotheses: readonly CodeGuidedHypothesis[]; readonly obligations: readonly ObligationLeadSummary[]
  readonly staticRoutes: readonly StaticRouteSummary[]; readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly liveRoutes?: WhiteBoxPipelineInput['liveRoutes']; readonly originsOf: ReadonlyMap<string, readonly string[]>
}): WorkflowPlan[] {
  const soleOrigin = input.allowedOrigins.length === 1 ? input.allowedOrigins[0] : undefined
  const catalog: WireExemplar[] = [], premises: RoleRestrictionPremise[] = [], ledger: PersonaObjectEntry[] = []
  const personas = uniq(input.allowedPersonas.map(p => p.trim()).filter(Boolean))
  for (const h of input.hypotheses) {
    const origin = h.origin ?? soleOrigin
    if (!h.rolePremise || !h.method || !h.pathTemplate?.startsWith('/') || !origin) continue
    const nextAction = /#next-action:([^\s#?]+)/i.exec(h.rolePremise.operationHint)?.[1]?.toLowerCase()
      ?? (h.verificationHint?.actionId?.trim().toLowerCase() || undefined)
    const normPath = normalizePathTemplate(h.pathTemplate)
    catalog.push(staticExemplar(origin, h.method, normPath, undefined, nextAction))
    premises.push({
      method: h.method, pathTemplate: normPath,
      ...(nextAction ? { operationKey: `${h.method.trim().toUpperCase()} ${normPath}#next-action:${nextAction}` } : {}),
      allowedRoles: h.rolePremise.requiredRoles, entityKind: h.rolePremise.resource,
      sourceRef: `${h.rolePremise.file}:${h.rolePremise.line}`,
    })
  }
  for (const o of input.obligations) {
    if (o.kind !== 'unverified_secondary_fk_binding' || o.secondaryFkFields.length === 0) continue
    const bound = input.hypotheses.find(h => h.anomalyKind === o.kind && h.file === o.file && h.line === o.line && h.method && h.pathTemplate?.startsWith('/'))
    const live = bound ? undefined : liveTrpcOperation(o, input.liveRoutes)
    const origin = bound?.origin ?? live?.origin ?? soleOrigin, path = bound?.pathTemplate ?? live?.path
    if (!origin || !path) continue
    // Relation-name FKs (`project`) bind through a nested connect; `*_id` / `*Id` scalars bind directly.
    catalog.push(staticExemplar(origin, bound?.method ?? 'POST', path, Object.fromEntries(o.secondaryFkFields.map(f => [f, /(?:_id|Id)$/.test(f) ? '' : { connect: { id: '' } }]))))
    for (const f of o.secondaryFkFields) {
      for (const p of personas) {
        const { tenant, role } = parsePersonaIdentity(p)
        if (role === 'anon' || tenant === 'public' || tenant === 'unresolved') continue
        ledger.push({ resourceId: `wb-pending:${entityStem(f)}@${p}`, entityKind: entityStem(f), ownerPersona: p, tenant, role, fieldName: f, mintSource: 'live_create', origin })
      }
    }
  }
  if (premises.length === 0 && ledger.length === 0) return []
  // Read-back candidates only (GET), so a plan's verify step targets a real static route where one exists.
  for (const r of input.staticRoutes) {
    const origin = r.appId ? input.originsOf.get(r.appId)?.[0] : soleOrigin
    if (r.method.toUpperCase() === 'GET' && r.path.startsWith('/') && origin) catalog.push(staticExemplar(origin, 'GET', r.path))
  }
  return synthesizeWorkflowPlans({ catalog, ledger, principals: personas.map(id => ({ id })), roleRestrictionPremises: premises, maxPlans: Number.MAX_SAFE_INTEGER /* clamped to the synthesizer ceiling */ })
    .filter(p => WB_WORKFLOW_ARCHETYPES.has(p.archetype)).slice(0, DEFAULT_MAX_WORKFLOW_PLANS)
}

/**
 * Run WB-1 -> WB-2 -> WB-3 end to end. Never throws on static-analysis faults: a failed matrix / SCA phase
 * degrades to the plain planner and is surfaced through `matrixStats.error` (no silent fallback).
 */
export async function runWhiteBoxPipeline(input: WhiteBoxPipelineInput): Promise<WhiteBoxPipelineResult> {
  const startedAt = Date.now(), env = input.env ?? process.env, hunters = input.llmAudit === 'hunters'
  let matrix: WorkspaceAuditMatrix | null = null, error: string | undefined
  const layout = detectRepoLayout(input.repoDir)
  try { matrix = buildWorkspaceAuditMatrix(input.repoDir, { layout }) } catch (err) { error = `static_matrix: ${errText(err)}` }
  const apps = matrix?.apps ?? []
  const webAuditable = apps.filter(a => input.includeNonWebApps || isWebUnit(a.unit))
  // v10: shared packages with auth / router / ORM symbols are part of their consumers' surface (never dropped as inert).
  const closureLibs = apps.filter(a => !webAuditable.includes(a) && isSecurityLibrary(a.unit))
  const auditable = [...webAuditable, ...closureLibs]
  let obligationReport: DataAccessObligationReport | undefined
  if (!input.signal?.aborted) {
    try {
      obligationReport = collectDataAccessObligations(input.repoDir, { adapters: ORM_OBLIGATION_ADAPTERS, scopingDiff: diffOrmQueryScoping, env, ...(input.signal ? { signal: input.signal } : {}) })
      const adapterErr = obligationReport.adapterErrors[0]
      if (adapterErr) error = [error, `obligations: ${obligationReport.adapterErrors.length} adapter error(s), first ${String(adapterErr).slice(0, 160)}`].filter(Boolean).join('; ')
    } catch (err) { error = [error, `obligations: ${errText(err)}`].filter(Boolean).join('; ') }
  }
  const frameworkOf = new Map(apps.map(a => [a.unit.appId, a.unit.frameworks[0]] as const))
  const auditableIds = new Set(auditable.map(a => a.unit.appId))

  let sca: ScaPhaseResult = { leads: [], basePathsByApp: new Map(), confirmed: 0, plausible: 0, errors: 0, scanned: 0, skipped: 0, trivy: 'not_run', trivyErrors: 0, trivyAppStatus: {}, results: [] }
  if (auditable.length > 0 && !input.signal?.aborted) {
    try { sca = await runScaPhase(input.repoDir, webAuditable, hunters ? { ...input, trivy: 'off' } : input) } catch (err) { error = [error, `sca: ${errText(err)}`].filter(Boolean).join('; ') }
  }
  if (sca.firstError) error = [error, `sca: ${sca.firstError}`].filter(Boolean).join('; ')
  const trivyOn = input.trivy !== 'off' && env.KOVO_SCA_TRIVY !== '0' && env.KOVO_SCA_TRIVY !== 'off'
  const deferredScaResults = hunters && trivyOn && webAuditable.length > 0 && !input.signal?.aborted
    ? runScaPhase(input.repoDir, webAuditable, input).then(r => r.results, () => [] as readonly ScaCorrelationResult[])
    : undefined

  const sharded = !hunters && shouldShard(input.repoDir, layout, matrix, env), withInputs = sharded && auditable.length > 0
  // Raw WB-1 units (config-declared origins only): the auditor binds the rest via repo -> origin correlation.
  const relRootOf = new Map(apps.map(a => [a.unit.appId, a.relRoot] as const))
  const closureOf = new Map(auditable.map(a => {
    const peers = apps.filter(p => p.repoKey === a.repoKey).map(p => p.unit)
    return [a.unit.appId, workspaceDependencyClosure(peers, a.unit).map(id => relRootOf.get(id)).filter((r): r is string => r !== undefined)] as const
  }))
  const unitRoutes = (a: WorkspaceAuditMatrix['apps'][number]): StaticRouteEntry[] => (matrix?.routes ?? []).filter(r => r.appId === a.unit.appId)
  const markerOwners = auditable.map(a => ({ appId: a.unit.appId, relRoot: a.relRoot }))
  const unmappedOf = (a: WorkspaceAuditMatrix['apps'][number]): string[] => {
    const kinds = uniq((obligationReport?.routerMarkers ?? []).filter(m => ownerOf(m.file, markerOwners) === a.unit.appId).map(m => m.kind)), routes = unitRoutes(a)
    return kinds.filter(k => !routes.some(r => ROUTER_MAPPED_BY[k]?.(r) ?? true)).sort()
  }
  const baseUnits = auditable.map(a => {
    const unit = toAppUnit(a), scaBp = sca.basePathsByApp.get(a.unit.appId), closureRoots = closureOf.get(a.unit.appId) ?? [], unmappedRouters = unmappedOf(a)
    const mergedBps = uniq([...(unit.basePaths ?? []), ...(scaBp ? [scaBp] : [])].map(normalizeBasePath).filter(Boolean))
    return {
      ...unit, ...(mergedBps.length > 0 ? { basePaths: mergedBps } : {}), ...(closureRoots.length > 0 ? { closureRoots } : {}),
      ...(closureLibs.includes(a) ? { unitKind: 'closure_library' as const } : {}), ...(unmappedRouters.length > 0 ? { unmappedRouters } : {}),
    }
  })
  // A `closure_library` shard inherits its consumers' declared origins (it is reachable only through them).
  const rawUnits: AppAuditUnit[] = baseUnits.map(u => {
    if (u.unitKind !== 'closure_library' || u.origins) return u
    const inherited = uniq(baseUnits.filter(c => c.unitKind !== 'closure_library' && (c.closureRoots ?? []).includes(u.relRoot)).flatMap(c => c.origins ?? []))
    return inherited.length > 0 ? { ...u, origins: inherited } : u
  })
  const basePathOf = new Map(rawUnits.filter(u => u.basePaths && u.basePaths.length > 0).map(u => [u.appId, u.basePaths![0]!] as const))
  const originsOf = new Map(rawUnits.map(u => [u.appId, u.origins ?? input.allowedOrigins] as const))

  // Static routes: EVERY app route, riskiest-first per app; only the workspace DoS ceiling binds, shared fairly across apps.
  const allRoutes = (matrix?.routes ?? []).filter(r => auditableIds.has(r.appId))
  const byApp = new Map<string, StaticRouteEntry[]>()
  for (const r of allRoutes) { const list = byApp.get(r.appId); if (list) list.push(r); else byApp.set(r.appId, [r]) }
  const rankedByApp = [...byApp.values()].map(rs => [...rs].sort((a, b) => routeRisk(b) - routeRisk(a)))
  const quotas = fairShareQuotas(rankedByApp.map(rs => rs.length), MAX_ROUTES_TOTAL)
  const staticRoutes = rankedByApp.flatMap((rs, i) => rs.slice(0, quotas[i]))
    .map(r => toRouteSummary(r, frameworkOf.get(r.appId), basePathOf.get(r.appId), input.runtimeServerActions, originsOf.get(r.appId)))
  // GraphQL SDL / code-first schema operations become logical `graphql:<Op>.<field>` routes for their owning unit.
  const sdlRoutes: StaticRouteSummary[] = (obligationReport?.sdlOperations ?? []).flatMap(op => {
    const appId = ownerOf(op.file, markerOwners)
    return appId ? [{ appId, method: 'POST', path: `graphql:${op.type}.${op.field}`, file: op.file, line: op.line, framework: 'graphql' }] : []
  }).filter(r => !staticRoutes.some(s => s.appId === r.appId && s.path === r.path)).slice(0, Math.max(0, MAX_ROUTES_TOTAL - staticRoutes.length))
  staticRoutes.push(...sdlRoutes)
  const obligationLeads = (obligationReport?.obligations ?? []).map(o => toObligationLead(o, ownerOf(o.file, markerOwners)))
  const anomalies = (matrix?.anomalies ?? []).filter(a => auditableIds.has(a.appId))
  const guardAnomalies = anomalies
    .map(a => toAnomalySummary(a, basePathOf.get(a.appId), input.runtimeServerActions, originsOf.get(a.appId)))
  let planStats: WhiteBoxPlanStats = { filesPacked: 0, sourceChars: 0, hypothesesCount: 0, elapsedMs: 0 }
  // With WB inputs: the repo-root-jailed, obligation-enriched sharded auditor directly. Chunked mode keeps the planner.
  const planned: { readonly hypotheses: readonly CodeGuidedHypothesis[]; readonly auditMode?: WhiteBoxPlanStats['auditMode'] } = hunters
    ? { hypotheses: [], auditMode: 'hunters_stream' }
    : withInputs ? await runShardedAppAudit({
      repoDir: input.repoDir, authXRay: input.authXRay, allowedOrigins: input.allowedOrigins, allowedPersonas: input.allowedPersonas, turnDriver: input.turnDriver,
      ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}), ...(input.signal ? { signal: input.signal } : {}), ...(input.budgetUsd !== undefined ? { budgetUsd: input.budgetUsd } : {}),
      ...(input.repoBash ? { repoBash: input.repoBash } : {}), ...(input.runtimeServerActions?.length ? { runtimeServerActions: input.runtimeServerActions } : {}), env,
      appUnits: rawUnits, staticRoutes, guardAnomalies, scaLeads: sca.leads, obligations: obligationLeads,
    }).then(sharded => { planStats = shardedPlanStats(sharded); return { hypotheses: sharded.hypotheses, auditMode: 'sharded_app' as const } })
    : await planWhiteBoxHypothesesDetailed({
    repoDir: input.repoDir, allowedOrigins: input.allowedOrigins, allowedPersonas: input.allowedPersonas, turnDriver: input.turnDriver,
    ...(input.authXRay !== undefined ? { authXRay: input.authXRay } : {}), ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}),
    ...(input.budgetUsd !== undefined ? { budgetUsd: input.budgetUsd } : {}), ...(input.signal ? { signal: input.signal } : {}),
    ...(input.repoBash ? { repoBash: input.repoBash } : {}), env, ...(input.runtimeServerActions?.length ? { runtimeServerActions: input.runtimeServerActions } : {}),
    // Chunked mode keeps the planner's request shape byte-identical (no WB inputs => no prompt/turn drift).
    shardedAudit: sharded, onStats: s => { planStats = s },
  })

  let hypotheses: CodeGuidedHypothesis[] = [...planned.hypotheses], deterministicAppended = 0
  // CA-W1: the WB-1 matrix already holds every repo's static routes; feed them so route overlap scores without a second walk.
  const repoKeyOf = new Map(apps.map(a => [a.unit.appId, a.repoKey] as const)), repoRoutePaths = new Map<string, string[]>()
  for (const r of matrix?.routes ?? []) {
    const key = repoKeyOf.get(r.appId)
    if (!key || !r.path.startsWith('/')) continue
    const list = repoRoutePaths.get(key); if (list) list.push(r.path); else repoRoutePaths.set(key, [r.path])
  }
  const bindings = correlateRepoOrigins({ rootDir: input.repoDir, layout, allowedOrigins: input.allowedOrigins, repoRoutePaths, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) })
  const units = discoverAppAuditUnits({ repoDir: input.repoDir, allowedOrigins: input.allowedOrigins, appUnits: rawUnits, layout, bindings, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) })
  // v10 P3 (default OFF behind KOVO_V10_POLICY_LEADS): the sharded auditor runs the policy extractor itself; chunked mode runs it here.
  let policyLeads: readonly MissingRoleGuardLead[] = [], guardLevelLeads: readonly GuardLevelLead[] = [], policyModelTruncated: boolean | undefined
  const policyOn = !withInputs && policyLeadsEnabled(env)
  if (policyOn && !input.signal?.aborted) {
    try {
      const model = extractPolicyModel({ repoRoot: input.repoDir, env, ...(input.runtimeServerActions?.length ? { runtimeServerActions: input.runtimeServerActions } : {}) })
      policyLeads = model.missingGuardLeads; guardLevelLeads = model.guardLevelLeads; policyModelTruncated = model.truncated
    } catch (err) { error = [error, `policy_model: ${errText(err)}`].filter(Boolean).join('; ') }
  }
  if (!withInputs && (guardAnomalies.length > 0 || sca.leads.length > 0 || obligationLeads.length > 0 || policyLeads.length > 0)) {
    // With WB inputs the sharded auditor promotes these itself; otherwise the planner never sees them, so promote here (same primitive).
    const existingByKey = new Map<string, number>()
    hypotheses.forEach((h, idx) => { const k = hypKey(h); if (!existingByKey.has(k)) existingByKey.set(k, idx) })
    const seen = new Set(existingByKey.keys())
    const dedupe = (h: CodeGuidedHypothesis): boolean => { const k = hypKey(h); if (seen.has(k)) return false; seen.add(k); return true }
    // Highest-priority leads (critical SCA, high-severity sibling diffs) survive the append cap first.
    // Hunters mode binds obligations to static routes like the sharded auditor's own promotion (sharded parity).
    const all = promoteDeterministicHypotheses({ units, guardAnomalies, scaLeads: sca.leads, obligations: obligationLeads, allowedOrigins: input.allowedOrigins, policyLeads, ...(hunters ? { staticRoutes } : {}) })
    // Role-premise (sibling RBAC) dossiers are bounded by the policy `maxLeads` budget and, like the sharded auditor's
    // protected deterministic set, never displaced by the generic append cap (sharded / chunked parity).
    // When an LLM hypothesis already targets the same route, merge `rolePremise` + deterministic policy provenance onto it
    // instead of dropping the host-verified premise.
    const rbac: CodeGuidedHypothesis[] = []
    let rbacMerged = 0
    for (const h of all.filter(x => x.rolePremise !== undefined)) {
      const k = hypKey(h), hitIdx = existingByKey.get(k)
      if (hitIdx !== undefined) {
        if (!hypotheses[hitIdx]!.rolePremise) rbacMerged += 1
        hypotheses[hitIdx] = mergeRolePremiseDossier(hypotheses[hitIdx]!, h)
      } else if (!seen.has(k)) {
        seen.add(k); rbac.push(h)
      }
    }
    const promoted = all.filter(h => h.rolePremise === undefined)
      .map((h, i) => ({ h, i })).sort((a, b) => (b.h.priority ?? 0) - (a.h.priority ?? 0) || a.i - b.i).map(x => x.h)
      .filter(dedupe)
      // The append cap only stops promoted leads drowning planner hypotheses; with no planner every promoted dossier stays.
      .slice(0, hunters ? undefined : MAX_DETERMINISTIC_APPENDED)
    deterministicAppended = promoted.length + rbac.length + rbacMerged
    hypotheses = [...promoted, ...rbac, ...hypotheses]
  }
  // v11 recall leads from the same single policy pass (sharded / chunked parity): appended after traced dossiers, no premise.
  if (guardLevelLeads.length > 0) {
    const seenKeys = new Set(hypotheses.map(hypKey))
    hypotheses = [...hypotheses, ...guardLevelRecallDossiers(guardLevelLeads, input.allowedOrigins).filter(h => { const k = hypKey(h); if (seenKeys.has(k)) return false; seenKeys.add(k); return true })]
  }
  if (basePathOf.size > 0) {
    hypotheses = hypotheses.map(h => {
      const bp = normalizeBasePath(h.basePath ?? (h.appId ? basePathOf.get(h.appId) : undefined) ?? (rawUnits.length === 1 ? rawUnits[0]!.basePaths?.[0] : undefined))
      if (!bp) return h
      const pathTemplate = h.pathTemplate ? applyBasePath(bp, h.pathTemplate) : h.pathTemplate
      const routeOrAction = h.routeOrAction ? applyBasePathToRouteToken(bp, h.routeOrAction) : h.routeOrAction
      return { ...h, basePath: bp, ...(pathTemplate ? { pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}) }
    })
  }
  hypotheses = enrichHypothesesWithServerActions(bindHypothesisOrigins(hypotheses, units, input.allowedOrigins, input.liveRoutes), input.runtimeServerActions)
  // v10 P3 (default OFF behind KOVO_V10_POLICY_LEADS): evidence-backed workflow plans from the final output (both modes).
  const p3On = policyLeadsEnabled(env)
  let workflowPlans: WorkflowPlan[] = []
  if (p3On && !input.signal?.aborted) {
    try {
      workflowPlans = synthesizeWhiteBoxWorkflows({
        hypotheses, obligations: obligationLeads, staticRoutes, allowedOrigins: input.allowedOrigins, allowedPersonas: input.allowedPersonas, originsOf,
        ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}),
      })
    } catch (err) { error = [error, `workflow_synthesis: ${errText(err)}`].filter(Boolean).join('; ') }
  }

  const countKind = (k: WorkspaceAppUnit['surfaceKind']): number => apps.filter(a => a.unit.surfaceKind === k).length
  const matrixStats: WhiteBoxStaticMatrixStats = {
    mode: planned.auditMode === 'sharded_app' || planned.auditMode === 'hunters_stream' ? planned.auditMode : 'chunked',
    appsTotal: apps.length, webApps: apps.filter(a => isWebUnit(a.unit)).length,
    reposDetected: layout.repos.length, reposIndexed: new Set(allRoutes.map(r => repoKeyOf.get(r.appId)).filter(Boolean)).size,
    desktopOrCliApps: countKind('desktop_or_cli'), libraryApps: countKind('library'),
    staticRoutes: allRoutes.length, staticRoutesForwarded: staticRoutes.length, siblingAnomalies: anomalies.length,
    scaApps: sca.scanned, scaSkippedApps: sca.skipped, scaErrors: sca.errors,
    scaConfirmedLeads: sca.confirmed, scaPlausibleLeads: sca.plausible, trivyStatus: sca.trivy, trivyErrors: sca.trivyErrors, trivyAppStatus: sca.trivyAppStatus,
    truncatedApps: matrix?.truncatedApps.length ?? 0, workspaceTruncated: matrix?.workspaceTruncated ?? false,
    forwardTruncated: staticRoutes.length < allRoutes.length || guardAnomalies.length < anomalies.length,
    deterministicAppended, elapsedMs: Date.now() - startedAt, ...(error ? { error: error.slice(0, 400) } : {}),
    ...(obligationReport ? {
      dataAccessObligations: obligationReport.obligations.length, obligationsTruncated: obligationReport.truncated || obligationReport.obligationsDropped > 0,
      logicalOperations: allRoutes.filter(r => isLogicalOp(r.path)).length + sdlRoutes.length,
    } : {}),
    closureLibraries: closureLibs.length, unmappedRouterApps: rawUnits.filter(u => (u.unmappedRouters?.length ?? 0) > 0).length,
    ...(policyOn ? { policyLeads: policyLeads.length, ...(policyModelTruncated !== undefined ? { policyModelTruncated } : {}) } : {}),
    ...(p3On ? { policyDossiers: hypotheses.filter(h => h.rolePremise !== undefined).length, workflowPlans: workflowPlans.length } : {}),
  }
  if (hunters) planStats = { ...planStats, hypothesesCount: hypotheses.length, elapsedMs: Date.now() - startedAt, auditMode: 'hunters_stream', deterministicPromotedCount: hypotheses.length }
  try { input.onPlanStats?.(planStats) } catch { /* observer only */ }
  try { input.onMatrixStats?.(matrixStats) } catch { /* observer only */ }
  const obligations = obligationReport?.obligations ?? []
  return {
    hypotheses, planStats, matrixStats, ...(sca.results.length > 0 ? { scaResults: sca.results } : {}), ...(p3On ? { workflowPlans } : {}),
    ...(obligations.length > 0 ? { obligations } : {}), ...(deferredScaResults ? { deferredScaResults } : {}),
  }
}

/** Human-readable one-liner for the `v9.option7.wb_static_matrix` run event (counts only). */
export function describeWhiteBoxStaticMatrix(s: WhiteBoxStaticMatrixStats): string {
  return [
    `White-box static matrix (${s.mode}): ${s.appsTotal} app unit(s) (${s.webApps} web/API/worker, ${s.desktopOrCliApps} desktop/CLI, ${s.libraryApps} library)`,
    s.reposDetected > 0 ? ` across ${s.reposIndexed}/${s.reposDetected} indexed repo(s), ` : ', ',
    `${s.staticRoutes} static route(s), ${s.siblingAnomalies} sibling-guard anomaly(ies), `,
    `SCA x config ${s.scaConfirmedLeads} confirmed / ${s.scaPlausibleLeads} plausible lead(s) (trivy ${s.trivyStatus}${s.trivyErrors > 0 ? `, ${s.trivyErrors} app(s) failed` : ''}) in ${s.elapsedMs}ms`,
    s.deterministicAppended > 0 ? `; ${s.deterministicAppended} deterministic lead(s) promoted` : '',
    s.dataAccessObligations !== undefined ? `; ${s.dataAccessObligations} data-access obligation(s)${s.obligationsTruncated ? ' (truncated)' : ''}, ${s.logicalOperations ?? 0} logical op(s)` : '',
    s.policyDossiers !== undefined ? `; ${s.policyDossiers} role-premise dossier(s), ${s.workflowPlans ?? 0} workflow plan(s)` : '',
    s.closureLibraries ? `; ${s.closureLibraries} shared package shard(s)` : '', s.unmappedRouterApps ? `; ${s.unmappedRouterApps} app(s) with unmapped routers` : '',
    s.truncatedApps > 0 || s.workspaceTruncated || s.forwardTruncated ? '; truncated' : '',
    s.error ? `; degraded: ${s.error.slice(0, 160)}` : '', '.',
  ].join('')
}
