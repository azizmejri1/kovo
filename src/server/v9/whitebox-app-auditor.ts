/**
 * V9-WB3 Sharded Per-App White-Box LLM Auditor & Code-Guided Verification Dossiers.
 * Bounded-parallel per-App-Unit white-box shards with optional WB-1/WB-2 typed inputs, generous
 * per-app budgets (24 files / 48K chars) + USD-scaled org ceilings & truncation telemetry,
 * up to 4 (hard 6) jailed `grep_source` / `read_app_files` / `read_source` follow-up turns (single-turn compatible), and deterministic
 * promotion of high-confidence `sibling_diff` and `confirmed_config_match` SCA leads.
 * Strictly defensive QA framing; zero raw `fetch()`, zero `RegExp`, zero prose regexes.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, join } from 'node:path'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import { renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import type { ContextMessage } from './context-fork.ts'
import { backfillScaLeadMetadata, correlateRepoOrigins, detectRepoLayout, discriminatingOrigin, matchAppToOrigins, sharedNameTokens, type RepoLayout, type RepoOriginBinding } from './multirepo-layout.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { obligationRouteFields } from './obligation-route-binding.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { AUDITOR_FOLLOWUP_TOOL_NAMES, buildFollowUpRule, buildRepoBashAuditorRule, extractFollowUpRequests, followUpTurnGuidance, fulfillFollowUps, fulfillRepoBashFollowUps, mustTraceBeforeFinalize, READ_APP_FILES_TOOL_NAME, sparseRouteHint, type PendingTraceWork } from './whitebox-auditor-followups.ts'
import { REPO_BASH_TOOL_NAME, type RepoBashExecutor } from './repo-bash.ts'
import { buildChunkRepairMessages, extractHypothesesFromActions, PLANNER_TOOL_NAME, salvageHypothesisItems, type WhiteBoxPlanExtractSource } from './whitebox-plan-json.ts'
import { normWorkspaceRel, rerootRelatedFiles, resolveShardFilePath, type ShardPathContext } from './whitebox-shard-paths.ts'
import { collectAppUnitSourceFiles, type CandidateFile, type LeadFilePriority } from './whitebox-source-walk.ts'
import { parseBoundedBudgetEnv, runBoundedParallel } from '../run-safety-budgets.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'
import { applyBasePath, applyBasePathToRouteToken, normalizeBasePath } from './probing-helpers.ts'
import { deduplicateAndSelectDossiers, driveTurnWithRetry, resolveShardedHypothesisCap, XFF_RATE_LIMIT_ANOMALY_KIND, xffRateLimitVerificationHint } from './whitebox-hypothesis-selection.ts'

export { READ_APP_FILES_TOOL_NAME }
export type HypothesisEvidenceSource = 'static_matrix' | 'sibling_diff' | 'sca_config' | 'llm_audit' | 'data_access_obligation'
export type CodeGuidedAuthState = 'anon' | 'self_register' | 'user' | 'cross_tenant' | 'admin'
export type AppShardAuditStatus = 'ok' | 'recovered_truncated' | 'parse_error' | 'driver_error' | 'aborted' | 'empty'
/** Defensive QA verification guidance attached to a code-guided dossier (zero exploit payloads). */
export interface VerificationHint {
  readonly requiredHeaders?: readonly string[]; readonly actionId?: string; readonly selfRegisterEndpoint?: string
  readonly controlVsVariant?: string; readonly inspectSignal?: string
}
/** Backwards-compatible extension of `CodeAuditHypothesis` carrying rich code-guided dossier fields. */
export interface CodeGuidedHypothesis extends CodeAuditHypothesis {
  readonly appId?: string; readonly basePath?: string; readonly anomalyKind?: string; readonly authStrength?: string
  readonly relatedFiles?: readonly string[]; readonly evidenceSource: HypothesisEvidenceSource
  readonly authState?: CodeGuidedAuthState; readonly verificationHint?: VerificationHint; /** sca_config only (exact `verify_corroborated` args). */ readonly packageName?: string; readonly advisoryId?: string
}
/** One independently deployable or auditable application/package unit within a workspace. */
export interface AppAuditUnit {
  readonly appId: string; readonly relRoot: string; readonly name?: string; readonly framework?: string
  readonly origins?: readonly string[]; readonly entryFiles?: readonly string[]
  /** Hostnames / `basePath`s declared by the app's own deploy config (WB-1 origin hints), used for origin binding. */
  readonly hostHints?: readonly string[]; readonly basePaths?: readonly string[]; /** Example-env (`.env.template`) origins: weak, never outrank a repo binding. */ readonly envOrigins?: readonly string[]
  /** v10: shared workspace packages this app imports (readable from its shard); `closure_library` units are such packages audited as their own shard. */
  readonly closureRoots?: readonly string[]; readonly unitKind?: 'app' | 'closure_library'
  /** Logical router kinds (tRPC / GraphQL / server actions / Django / Rails / Spring) the static matrix did not map. */
  readonly unmappedRouters?: readonly string[]
}
/** v10 unsatisfied data-access obligation forwarded to the auditor (see `discovery/audit/data-access-obligations.ts`). */
export interface ObligationLeadSummary {
  readonly id: string; readonly appId?: string; readonly kind: string; readonly language: string; readonly model: string
  readonly file: string; readonly line: number; readonly enclosingSymbol: string; readonly missingPredicates: readonly string[]
  readonly secondaryFkFields: readonly string[]; readonly severity: 'high' | 'medium' | 'low'; readonly summary: string; readonly siblingScoped?: string
}
/** Optional static route matrix entry (e.g. from Stream WB-1 `static-route-matrix`). */
export interface StaticRouteSummary {
  readonly appId?: string; readonly method: string; readonly path: string; readonly file: string; readonly line?: number
  readonly handler?: string; readonly framework?: string; readonly guards?: readonly string[]; readonly authStrength?: string
  readonly isServerAction?: boolean; readonly actionId?: string; readonly pagePath?: string; readonly authState?: CodeGuidedAuthState; readonly relatedFiles?: readonly string[]
}
/** Optional sibling-guard anomaly entry (e.g. from Stream WB-1 `sibling-guard-diff`). */
export interface GuardAnomalySummary {
  readonly id?: string; readonly appId?: string; readonly kind: string; readonly severity: 'high' | 'medium' | 'low'
  readonly confidence?: 'high' | 'medium' | 'low'; readonly method: string; readonly path: string; readonly file: string; readonly line?: number
  readonly missingGuards: readonly string[]; readonly peerRoutes?: readonly string[]; readonly relatedFiles?: readonly string[]
  readonly authState?: CodeGuidedAuthState; readonly authStrength?: string; readonly summary?: string; readonly verificationHint?: VerificationHint
}
/** Optional SCA x configuration lead (e.g. from Stream WB-2 `sca-config-correlator`). */
export interface ScaLeadSummary {
  readonly id?: string; readonly appId?: string; readonly basePath?: string; readonly packageName: string; readonly version?: string; readonly advisoryId?: string
  readonly severity: 'critical' | 'high' | 'medium' | 'low'; readonly matchKind: 'confirmed_config_match' | 'dependency_present' | 'config_heuristic'
  readonly file: string; readonly line?: number; readonly relatedFiles?: readonly string[]; readonly routes?: readonly string[]
  readonly authState?: CodeGuidedAuthState; readonly summary: string; readonly verificationHint?: VerificationHint
}
export interface ShardedAuditBudgetTelemetry {
  readonly maxFilesPerApp: number; readonly maxCharsPerApp: number; readonly orgMaxFiles: number; readonly orgMaxChars: number
  readonly maxAppShards: number; readonly orgBudgetTruncated: boolean; readonly appBudgetsTruncated: number
  readonly droppedAppIds: readonly string[]; readonly filesPackedPerApp: Readonly<Record<string, number>>; readonly charsPackedPerApp: Readonly<Record<string, number>>
}
export interface AppShardAuditResult {
  readonly shardIndex: number; readonly appId: string; readonly relRoot: string; readonly origins: readonly string[]
  readonly files: readonly string[]; readonly filesPacked: number; readonly sourceChars: number; readonly promptChars: number
  readonly status: AppShardAuditStatus; readonly source?: WhiteBoxPlanExtractSource; readonly hypothesesCount: number; readonly deterministicPromotedCount: number
  readonly followUpTurns: number; readonly followUpFilesRead: readonly string[]; readonly followUpDeniedPaths: readonly string[]; readonly followUpGreps?: number; readonly followUpRepoBash?: number
  readonly walkTruncated: boolean; readonly packTruncated: boolean; readonly elapsedMs: number; readonly repairAttempted?: boolean; readonly error?: string
  /** Bounded re-issues of a thrown (stalled / transient) model turn. */
  readonly driverRetries?: number
  readonly droppedItems?: number // C11-A: malformed items dropped by per-item salvage (count only; valid siblings are kept)
}
export interface ShardedAppAuditInput {
  readonly repoDir: string; readonly authXRay?: AuthXRayReport | null; readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>; readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
  readonly turnDriver: Option7TurnDriver; readonly signal?: AbortSignal; /** Sandboxed read-only `repo_bash` over `/repos` (follow-up turns only). */ readonly repoBash?: RepoBashExecutor
  readonly appUnits?: readonly AppAuditUnit[]; readonly staticRoutes?: readonly StaticRouteSummary[]
  readonly guardAnomalies?: readonly GuardAnomalySummary[]; readonly scaLeads?: readonly ScaLeadSummary[]; readonly obligations?: readonly ObligationLeadSummary[]
  readonly maxParallelShards?: number; readonly maxFollowUpTurns?: number; readonly maxFilesPerApp?: number; readonly maxCharsPerApp?: number
  readonly maxAppShards?: number; readonly maxHypotheses?: number; readonly budgetUsd?: number; readonly env?: Readonly<Record<string, string | undefined>>
}
export interface ShardedAppAuditResult {
  readonly hypotheses: readonly CodeGuidedHypothesis[]; readonly filesPacked: number; readonly sourceChars: number; readonly hypothesesCount: number
  readonly elapsedMs: number; readonly appShardsTotal: number; readonly appShardsSucceeded: number; readonly parseFailures: number
  readonly followUpTurnsTotal: number; readonly followUpFilesReadTotal: number; readonly deterministicPromotedCount: number; readonly walkTruncated: boolean
  readonly budgetTelemetry: ShardedAuditBudgetTelemetry; readonly shardResults: readonly AppShardAuditResult[]
  readonly reposDetected?: number; readonly reposPacked?: number; readonly repoOriginBindings?: number
  readonly hypothesisCap: number; readonly candidateHypotheses: number; readonly hypothesesPerApp: Readonly<Record<string, number>>; readonly appsWithHypotheses: number; readonly error?: string
  readonly droppedItems?: number // C11-A: malformed items dropped across all shards (count only)
  /** v10: obligation dossiers promoted / dropped by the (obligation-scaled) hypothesis cap (truncation telemetry). */
  readonly obligationsPromoted?: number; readonly obligationsDropped?: number
}
export interface ResolvedShardedBudgets {
  readonly maxFilesPerApp: number; readonly maxCharsPerApp: number; readonly orgMaxFiles: number; readonly orgMaxChars: number
  readonly maxAppShards: number; readonly maxFollowUpTurns: number; readonly concurrency: number
}
interface PackedAppSource { readonly relPaths: readonly string[]; readonly packedSource: string; readonly sourceChars: number; readonly unreadFiles: readonly string[]; readonly walkTruncated: boolean; readonly packTruncated: boolean }

const DEFAULT_MAX_FILES_PER_APP = 24, HARD_MAX_FILES_PER_APP = 64
const DEFAULT_MAX_CHARS_PER_APP = 48_000, HARD_MAX_CHARS_PER_APP = 120_000, DEFAULT_PER_FILE_CHARS = 12_000
const DEFAULT_MAX_APP_SHARDS = 24, HARD_MAX_APP_SHARDS = 48, HARD_ORG_MAX_FILES = 480, HARD_ORG_MAX_CHARS = 960_000
const DEFAULT_SHARD_CONCURRENCY = 4, SHARD_CONCURRENCY_CEILING = 8
/** Bounded follow-up source turns per app shard (enough to grep entrypoints, then read guards + sinks). */
const DEFAULT_MAX_FOLLOWUP_TURNS = 4, HARD_MAX_FOLLOWUP_TURNS = 6
/** Sibling-diff anomaly kinds always promoted deterministically (even at medium severity / no LLM corroboration). */
const ALWAYS_PROMOTE_ANOMALY_KINDS: ReadonlySet<string> = new Set([
  'missing_auth_vs_siblings', 'missing_gateway_vs_siblings', 'unbounded_upload', 'public_cms_self_registration', 'missing_webhook_signature', XFF_RATE_LIMIT_ANOMALY_KIND,
])
const MAX_UNREAD_INDEX_FILES = 40, MAX_LINE_CHARS = 240, MAX_STATIC_CONTEXT_CHARS = 6_000

const APP_CONTAINER_DIRS: readonly string[] = ['apps', 'services']
const APP_MANIFEST_FILES: readonly string[] = ['package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'Cargo.toml', 'Gemfile', 'composer.json', 'deno.json']
const VALID_EVIDENCE_SOURCES: ReadonlySet<HypothesisEvidenceSource> = new Set(['static_matrix', 'sibling_diff', 'sca_config', 'llm_audit', 'data_access_obligation'])
const OBLIGATION_PRIORITY: Readonly<Record<ObligationLeadSummary['severity'], number>> = { high: 94, medium: 88, low: 80 }
const VALID_AUTH_STATES: ReadonlySet<CodeGuidedAuthState> = new Set(['anon', 'self_register', 'user', 'cross_tenant', 'admin'])
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const INVARIANT_TO_SINK: Readonly<Record<string, string>> = {
  trust_boundary_forgery: 'webhook', credential_revocation: 'auth_config', documents_storage: 'upload_storage', compute_deploy: 'outbound_fetch', rate_limit_bypass: 'rate_limit_xff',
}

const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
const normRel = normWorkspaceRel
const clampInt = (raw: number | undefined, lo: number, hi: number, fallback: number): number => typeof raw === 'number' && Number.isFinite(raw) ? Math.max(lo, Math.min(hi, Math.floor(raw))) : fallback
const isLikelyBinary = (buf: Buffer): boolean => { for (let i = 0, limit = Math.min(buf.length, 4096); i < limit; i += 1) if (buf[i] === 0) return true; return false }

/** Shared parser for `METHOD /path` or `METHOD https://origin/path` tokens (used by auditor & planner). */
export function parseRouteToken(rawRoute: string): { method?: string; pathTemplate?: string; origin?: string } {
  let method: string | undefined, pathTemplate: string | undefined, origin: string | undefined
  for (const part of rawRoute.trim().split(' ').map(s => s.trim()).filter(Boolean)) {
    const upper = part.toUpperCase()
    if (!method && HTTP_METHODS.has(upper)) { method = upper; continue }
    if (part.startsWith('/')) { pathTemplate = normalizePathTemplate(part); break }
    if (part.startsWith('http://') || part.startsWith('https://')) {
      try { const u = new URL(part); origin = u.origin.toLowerCase(); pathTemplate = normalizePathTemplate(u.pathname); break } catch { /* ignore */ }
    }
  }
  return { ...(method ? { method } : {}), ...(pathTemplate ? { pathTemplate } : {}), ...(origin ? { origin } : {}) }
}

/** Shared parser for `path/to/file.ts:42` source citations (used by auditor & planner). */
export function parseSourceFileRef(raw: string): { file?: string; line?: number } {
  const cleaned = normRel(raw)
  if (!cleaned) return {}
  const colon = cleaned.lastIndexOf(':')
  if (colon > 0) {
    const maybeLine = Number(cleaned.slice(colon + 1))
    if (Number.isInteger(maybeLine) && maybeLine > 0) return { file: cleaned.slice(0, colon), line: maybeLine }
  }
  return { file: cleaned }
}

/** Shared snake_case asset-key normalizer (used by auditor & planner). */
export function normalizeAssetKey(raw?: string): string | undefined {
  if (!raw) return undefined
  let out = '', prev = false
  for (const ch of raw.trim().toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) { out += ch; prev = false }
    else if (!prev && out.length > 0) { out += '_'; prev = true }
  }
  while (out.endsWith('_')) out = out.slice(0, -1)
  return out.length > 0 ? out : undefined
}

function listWorkspaceSubApps(absBase: string, relBase: string): Array<{ relRoot: string; name: string }> {
  const out: Array<{ relRoot: string; name: string }> = []
  for (const container of APP_CONTAINER_DIRS) {
    const containerAbs = join(absBase, container)
    let names: string[]
    try { if (!statSync(containerAbs).isDirectory()) continue; names = readdirSync(containerAbs).sort() } catch { continue }
    for (const child of names) {
      if (child.startsWith('.') || child === 'node_modules') continue
      const childAbs = join(containerAbs, child)
      try { const lst = lstatSync(childAbs); if (lst.isSymbolicLink() || !lst.isDirectory()) continue } catch { continue }
      if (!APP_MANIFEST_FILES.some(m => existsSync(join(childAbs, m)))) continue
      out.push({ relRoot: relBase ? `${relBase}/${container}/${child}` : `${container}/${child}`, name: child })
    }
  }
  return out
}

/**
 * True when `repoDir` is a workspace monorepo containing >= 2 `apps/*` or `services/*` packages, or a multi-repo
 * `<owner>/<repo>` parent where at least one repo splits into such a monorepo (per-app shards beat repo chunks there).
 */
export function hasWorkspaceMonorepoApps(repoDir: string, layout?: RepoLayout): boolean {
  let root: string
  try { root = realpathSync(repoDir); if (!statSync(root).isDirectory()) return false } catch { return false }
  if (listWorkspaceSubApps(root, '').length >= 2) return true
  const resolved = layout ?? detectRepoLayout(root)
  return resolved.kind === 'repo_parent' && resolved.repos.some(repo => listWorkspaceSubApps(join(root, repo.relRoot), repo.relRoot).length >= 2)
}

const normalizeOrigins = (origins: readonly string[]): string[] => [...new Set(origins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]

type LiveRouteRef = { readonly origin: string; readonly pathTemplate: string }
type UnitOriginSeed = { appId: string; relRoot: string; name?: string; origins?: readonly string[]; hostHints?: readonly string[]; basePaths?: readonly string[]; envOrigins?: readonly string[] }
const unitTokenName = (u: { appId: string; name?: string }): string => u.name ?? (u.appId.split('/').pop() || u.appId)

function resolveUnitOrigins(
  unit: UnitOriginSeed,
  allowedOrigins: readonly string[],
  bindingsByRepo: ReadonlyMap<string, RepoOriginBinding>,
  serviceOriginMap?: Readonly<Record<string, readonly string[]>>,
  ctx: { readonly sharedTokens?: ReadonlySet<string>; readonly liveRoutes?: readonly LiveRouteRef[] } = {},
): string[] {
  const filterAllowed = (list: readonly string[]) => normalizeOrigins(list).filter(o => allowedOrigins.length === 0 || allowedOrigins.includes(o))
  const hintHosts = new Set((unit.hostHints ?? []).map(h => h.trim().toLowerCase()))
  const explicit = filterAllowed([...(unit.origins ?? []), ...allowedOrigins.filter(o => { try { return hintHosts.has(new URL(o).hostname.toLowerCase()) } catch { return false } })])
  if (explicit.length > 0) return explicit
  const directSvc = filterAllowed(serviceOriginMap?.[`service:${unit.appId.toLowerCase()}`] ?? [])
  if (directSvc.length > 0) return directSvc
  const repoMatch = [...bindingsByRepo.values()].find(b => unit.relRoot === b.relRoot || unit.relRoot.startsWith(`${b.relRoot}/`) || unit.appId === b.repoKey)
  const repoOrigins = repoMatch ? filterAllowed(repoMatch.origins) : []
  // A whole-repo unit keeps its repo binding; a monorepo member prefers its own app-level evidence (name tokens vs
  // subdomains, front-door apex, basePath / path segment) over the repo-wide binding, which it would otherwise inherit.
  if (repoOrigins.length > 0 && unit.relRoot === repoMatch!.relRoot) return repoOrigins
  const appMatch = matchAppToOrigins({
    name: unitTokenName(unit), allowedOrigins, ...(ctx.sharedTokens ? { sharedTokens: ctx.sharedTokens } : {}),
    ...(unit.basePaths ? { basePaths: unit.basePaths } : {}), ...(ctx.liveRoutes ? { liveRoutes: ctx.liveRoutes } : {}),
  })
  const appOrigins = appMatch ? filterAllowed(appMatch.origins) : []
  if (appOrigins.length > 0) return appOrigins
  if (repoOrigins.length > 0) return repoOrigins
  const envOrigins = filterAllowed(unit.envOrigins ?? []); if (envOrigins.length > 0) return envOrigins // CA-W1: weakest explicit hint
  const tok = (unit.name ?? unit.appId).toLowerCase()
  const hostMatched = allowedOrigins.filter(o => { try { return tok.length >= 3 && new URL(o).hostname.toLowerCase().includes(tok) } catch { return false } })
  return hostMatched.length > 0 ? hostMatched : [...allowedOrigins]
}

/** Discover or normalize `AppAuditUnit` shards for explicit WB-1 inputs, monorepo `apps/*`, or multi-repo layouts. */
export function discoverAppAuditUnits(input: {
  readonly repoDir: string; readonly allowedOrigins: readonly string[]; readonly appUnits?: readonly AppAuditUnit[]
  readonly layout?: RepoLayout; readonly bindings?: readonly RepoOriginBinding[]; readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  readonly liveRoutes?: readonly LiveRouteRef[]
}): AppAuditUnit[] {
  const normOrigins = normalizeOrigins(input.allowedOrigins)
  const bindingsByRepo = new Map((input.bindings ?? []).map(b => [b.repoKey, b] as const))
  // Org/product prefix tokens shared across the peer units never decide which host serves an app.
  const bindAll = (units: ReadonlyArray<UnitOriginSeed & { framework?: string; entryFiles?: readonly string[] }>): AppAuditUnit[] => {
    const sharedTokens = sharedNameTokens(units.map(unitTokenName))
    return units.map(u => ({
      appId: u.appId, relRoot: u.relRoot, ...(u.name ? { name: u.name } : {}), ...(u.framework ? { framework: u.framework } : {}),
      origins: resolveUnitOrigins(u, normOrigins, bindingsByRepo, input.serviceOriginMap, { sharedTokens, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) }),
      ...(u.entryFiles && u.entryFiles.length > 0 ? { entryFiles: u.entryFiles.map(normRel).filter(Boolean) } : {}),
      ...(u.hostHints && u.hostHints.length > 0 ? { hostHints: u.hostHints } : {}), ...(u.basePaths && u.basePaths.length > 0 ? { basePaths: u.basePaths } : {}),
    }))
  }
  if (input.appUnits && input.appUnits.length > 0) {
    const seen = new Set<string>(), out: AppAuditUnit[] = []
    for (const raw of input.appUnits) {
      const appId = nonEmptyStr(raw.appId) ?? (normRel(raw.relRoot) || 'root'), relRoot = normRel(raw.relRoot)
      const dedupKey = `${appId.toLowerCase()}|${relRoot}`
      if (!seen.has(dedupKey)) { seen.add(dedupKey); out.push({ ...raw, appId, relRoot }) }
    }
    if (out.length > 0) return bindAll(out)
  }
  let root: string
  try { root = realpathSync(input.repoDir); if (!statSync(root).isDirectory()) return [] } catch { return [] }
  const layout = input.layout ?? detectRepoLayout(root)
  if (layout.kind === 'repo_parent') {
    return bindAll(layout.repos.flatMap(repo => {
      const subApps = listWorkspaceSubApps(join(root, repo.relRoot), repo.relRoot)
      return subApps.length >= 2
        ? subApps.map(sub => ({ appId: `${repo.key}/${sub.name}`, relRoot: sub.relRoot, name: sub.name }))
        : [{ appId: repo.key, relRoot: repo.relRoot, name: repo.name }]
    }))
  }
  const subApps = listWorkspaceSubApps(root, '')
  if (subApps.length >= 2) return bindAll(subApps.map(sub => ({ appId: sub.name, relRoot: sub.relRoot, name: sub.name })))
  const rootId = basename(root) || 'root'
  return [{ appId: rootId, relRoot: '', name: rootId, origins: normOrigins }]
}

/** Resolve per-app and org-wide sharded audit budgets (explicit > `KOVO_WB_*` env > budget-scaled default). */
export function resolveShardedAuditBudgets(input: {
  readonly appCount: number; readonly budgetUsd?: number; readonly maxFilesPerApp?: number; readonly maxCharsPerApp?: number
  readonly maxAppShards?: number; readonly maxFollowUpTurns?: number; readonly maxParallelShards?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}): ResolvedShardedBudgets {
  const env = input.env ?? process.env, n = Math.max(1, Math.floor(input.appCount))
  const usd = typeof input.budgetUsd === 'number' && Number.isFinite(input.budgetUsd) && input.budgetUsd > 0 ? input.budgetUsd : undefined
  const maxFilesPerApp = clampInt(input.maxFilesPerApp ?? parseBoundedBudgetEnv('KOVO_WB_PER_APP_FILES', env), 1, HARD_MAX_FILES_PER_APP, DEFAULT_MAX_FILES_PER_APP)
  const maxCharsPerApp = clampInt(input.maxCharsPerApp ?? parseBoundedBudgetEnv('KOVO_WB_PER_APP_CHARS', env), 4_000, HARD_MAX_CHARS_PER_APP, DEFAULT_MAX_CHARS_PER_APP)
  const defaultShards = usd !== undefined ? Math.min(DEFAULT_MAX_APP_SHARDS, Math.max(4, Math.floor(usd * 4))) : DEFAULT_MAX_APP_SHARDS
  const maxAppShards = clampInt(input.maxAppShards ?? parseBoundedBudgetEnv('KOVO_WB_MAX_APP_SHARDS', env), 1, HARD_MAX_APP_SHARDS, defaultShards)
  const scaledOrgFiles = Math.min(HARD_ORG_MAX_FILES, Math.max(96, Math.min(n, maxAppShards) * maxFilesPerApp))
  const orgMaxFiles = clampInt(parseBoundedBudgetEnv('KOVO_WB_ORG_MAX_FILES', env), 1, HARD_ORG_MAX_FILES, Math.min(scaledOrgFiles, usd !== undefined ? Math.max(48, Math.floor(usd * 48)) : HARD_ORG_MAX_FILES))
  const scaledOrgChars = Math.min(HARD_ORG_MAX_CHARS, Math.max(160_000, Math.min(n, maxAppShards) * maxCharsPerApp))
  const orgMaxChars = clampInt(parseBoundedBudgetEnv('KOVO_WB_ORG_MAX_CHARS', env), 4_000, HARD_ORG_MAX_CHARS, Math.min(scaledOrgChars, usd !== undefined ? Math.max(96_000, Math.floor(usd * 96_000)) : HARD_ORG_MAX_CHARS))
  const rawFollow = input.maxFollowUpTurns !== undefined
    ? input.maxFollowUpTurns
    : (env.KOVO_WB_AUDITOR_FOLLOWUP_TURNS?.trim() === '0' ? 0 : parseBoundedBudgetEnv('KOVO_WB_AUDITOR_FOLLOWUP_TURNS', env))
  return {
    maxFilesPerApp, maxCharsPerApp, orgMaxFiles, orgMaxChars, maxAppShards,
    maxFollowUpTurns: clampInt(rawFollow, 0, HARD_MAX_FOLLOWUP_TURNS, DEFAULT_MAX_FOLLOWUP_TURNS),
    concurrency: clampInt(input.maxParallelShards ?? parseBoundedBudgetEnv('KOVO_WB_PLAN_CONCURRENCY', env), 1, SHARD_CONCURRENCY_CEILING, DEFAULT_SHARD_CONCURRENCY),
  }
}

function belongsToApp(itemAppId: string | undefined, itemFile: string, unit: AppAuditUnit, otherRoots: readonly string[]): boolean {
  if (itemAppId && itemAppId.trim().toLowerCase() === unit.appId.toLowerCase()) return true
  const clean = normRel(itemFile)
  if (!clean) return false
  if (!unit.relRoot) return !otherRoots.some(r => r.length > 0 && (clean === r || clean.startsWith(`${r}/`)))
  return clean === unit.relRoot || clean.startsWith(`${unit.relRoot}/`)
}

function buildAppLeadPriority(
  unit: AppAuditUnit, routes: readonly StaticRouteSummary[], anomalies: readonly GuardAnomalySummary[], scaLeads: readonly ScaLeadSummary[], obligations: readonly ObligationLeadSummary[] = [],
): Map<string, LeadFilePriority> {
  const scores = new Map<string, number>(), lines = new Map<string, Set<number>>()
  const add = (rawFile: string, weight: number, line?: number): void => {
    const file = normRel(rawFile)
    if (!file) return
    scores.set(file, Math.min(400, (scores.get(file) ?? 0) + weight))
    if (typeof line === 'number' && Number.isFinite(line) && line > 0) {
      let set = lines.get(file); if (!set) { set = new Set(); lines.set(file, set) }; set.add(Math.floor(line))
    }
  }
  for (const entry of unit.entryFiles ?? []) add(entry, 100)
  for (const a of anomalies) { add(a.file, a.severity === 'high' ? 260 : a.severity === 'medium' ? 180 : 100, a.line); for (const rel of a.relatedFiles ?? []) add(rel, 90) }
  for (const s of scaLeads) { add(s.file, s.matchKind === 'confirmed_config_match' ? 260 : s.matchKind === 'config_heuristic' ? 140 : 80, s.line); for (const rel of s.relatedFiles ?? []) add(rel, 90) }
  for (const o of obligations) add(o.file, o.severity === 'high' ? 220 : o.severity === 'medium' ? 150 : 90, o.line)
  for (const r of routes) {
    const isWrite = r.method.toUpperCase() !== 'GET' && r.method.toUpperCase() !== 'HEAD' && r.method.toUpperCase() !== 'OPTIONS'
    add(r.file, r.isServerAction ? 130 : (isWrite && (r.guards?.length ?? 0) === 0 ? 120 : isWrite ? 80 : 50), r.line)
    for (const rel of r.relatedFiles ?? []) add(rel, 60)
  }
  const out = new Map<string, LeadFilePriority>()
  for (const [file, score] of scores) out.set(file, { score, lines: [...(lines.get(file) ?? [])].sort((a, b) => a - b) })
  return out
}

function selectFocusWindowIndices(rawLines: readonly string[], focusLines: readonly number[], budget: number): number[] {
  let fullLen = 0
  for (let i = 0; i < rawLines.length; i += 1) fullLen += Math.min((rawLines[i] ?? '').length, MAX_LINE_CHARS) + 8
  if (fullLen <= budget || focusLines.length === 0) return Array.from({ length: rawLines.length }, (_, i) => i)
  const chosen = new Set<number>()
  for (let i = 0; i < Math.min(rawLines.length, 32); i += 1) chosen.add(i)
  for (const ln of focusLines) for (let i = Math.max(0, ln - 40), end = Math.min(rawLines.length - 1, ln + 45); i <= end; i += 1) chosen.add(i)
  return [...chosen].sort((a, b) => a - b)
}

function packAppCandidateFiles(candidates: readonly CandidateFile[], maxFiles: number, maxChars: number, walkTruncated: boolean): PackedAppSource {
  const loaded: Array<{ file: CandidateFile; rawLines: string[]; header: string; estChars: number }> = []
  let packTruncated = false
  for (const file of candidates) {
    if (loaded.length >= maxFiles) { packTruncated = true; break }
    let buf: Buffer
    try { buf = readFileSync(file.fullPath) } catch { continue }
    if (isLikelyBinary(buf)) continue
    const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
    const header = `=== FILE: ${file.relPath} (${rawLines.length} lines) ===\n`
    loaded.push({ file, rawLines, header, estChars: Math.max(240, header.length + rawLines.reduce((acc, l) => acc + Math.min(l.length, MAX_LINE_CHARS) + 8, 0)) })
  }
  if (loaded.length === 0) return { relPaths: [], packedSource: '', sourceChars: 0, unreadFiles: [], walkTruncated, packTruncated }
  const perFileCap = Math.min(DEFAULT_PER_FILE_CHARS, Math.max(2_400, Math.floor(maxChars / Math.max(1, Math.min(loaded.length, 6)))))
  const blocks: string[] = [], relPaths: string[] = []
  let used = 0
  for (let idx = 0; idx < loaded.length; idx += 1) {
    const item = loaded[idx]!, remainingBudget = maxChars - used - item.header.length - 16
    if (remainingBudget < 320) { packTruncated = true; break }
    const fairBudget = Math.max(1_200, Math.floor((maxChars - used) / Math.max(1, loaded.length - idx)) - item.header.length - 16)
    const budget = Math.min(perFileCap, remainingBudget, Math.max(fairBudget, item.estChars <= remainingBudget ? item.estChars : fairBudget))
    const rendered: string[] = []
    let bodyLen = 0, prev = -1
    for (const lnIdx of selectFocusWindowIndices(item.rawLines, item.file.focusLines, budget)) {
      if (prev >= 0 && lnIdx > prev + 1) { if (bodyLen + 4 > budget) { packTruncated = true; break } rendered.push('...'); bodyLen += 4 }
      const raw = item.rawLines[lnIdx] ?? ''
      const lineText = `${lnIdx + 1}: ${raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw}`
      if (rendered.length > 0 && bodyLen + lineText.length + 1 > budget) { packTruncated = true; break }
      rendered.push(lineText); bodyLen += lineText.length + 1; prev = lnIdx
    }
    if (rendered.length === 0) continue
    const block = `${item.header}${rendered.join('\n')}`
    blocks.push(block); relPaths.push(item.file.relPath); used += block.length + 2
  }
  const packedSet = new Set(relPaths), packedSource = blocks.join('\n\n')
  return { relPaths, packedSource, sourceChars: packedSource.length, unreadFiles: candidates.filter(c => !packedSet.has(c.relPath)).slice(0, MAX_UNREAD_INDEX_FILES).map(c => c.relPath), walkTruncated, packTruncated }
}

function parseVerificationHint(raw: unknown): VerificationHint | undefined {
  if (typeof raw === 'string' && raw.trim().length > 0) return { controlVsVariant: raw.trim().slice(0, 320) }
  if (!isPlainRecord(raw)) return undefined
  const requiredHeaders = Array.isArray(raw.requiredHeaders) ? raw.requiredHeaders.map(nonEmptyStr).filter((v): v is string => Boolean(v)).slice(0, 8) : undefined
  const actionId = nonEmptyStr(raw.actionId)?.slice(0, 120), selfRegisterEndpoint = nonEmptyStr(raw.selfRegisterEndpoint)?.slice(0, 160)
  const controlVsVariant = (nonEmptyStr(raw.controlVsVariant) ?? nonEmptyStr(raw.recipe) ?? nonEmptyStr(raw.differential))?.slice(0, 320)
  const inspectSignal = nonEmptyStr(raw.inspectSignal)?.slice(0, 200)
  if (!requiredHeaders?.length && !actionId && !selfRegisterEndpoint && !controlVsVariant && !inspectSignal) return undefined
  return {
    ...(requiredHeaders && requiredHeaders.length > 0 ? { requiredHeaders } : {}),
    ...(actionId ? { actionId } : {}), ...(selfRegisterEndpoint ? { selfRegisterEndpoint } : {}),
    ...(controlVsVariant ? { controlVsVariant } : {}), ...(inspectSignal ? { inspectSignal } : {}),
  }
}

/** Parse and sanitize rich `CodeGuidedHypothesis` extension fields (shared by auditor & planner). */
export function parseCodeGuidedFields(
  item: Record<string, unknown>, sourceFiles: readonly string[], primaryFile: string | undefined, defaultAppId?: string,
): Pick<CodeGuidedHypothesis, 'appId' | 'relatedFiles' | 'evidenceSource' | 'authState' | 'verificationHint' | 'packageName' | 'advisoryId'> {
  const appId = nonEmptyStr(item.appId) ?? defaultAppId
  const rawEvidence = nonEmptyStr(item.evidenceSource)?.toLowerCase()
  const evidenceSource: HypothesisEvidenceSource = rawEvidence && VALID_EVIDENCE_SOURCES.has(rawEvidence as HypothesisEvidenceSource) ? rawEvidence as HypothesisEvidenceSource : 'llm_audit'
  const rawAuth = nonEmptyStr(item.authState)?.toLowerCase()
  const authState = rawAuth && VALID_AUTH_STATES.has(rawAuth as CodeGuidedAuthState) ? rawAuth as CodeGuidedAuthState : undefined
  const extraFiles = Array.isArray(item.relatedFiles) ? item.relatedFiles.map(nonEmptyStr).filter((v): v is string => Boolean(v)).map(normRel) : []
  const related = [...new Set([...extraFiles, ...sourceFiles.slice(1).map(s => normRel(s.split(':')[0] ?? ''))])].filter(f => f.length > 0 && f !== primaryFile).slice(0, 8)
  const verificationHint = parseVerificationHint(item.verificationHint), packageName = nonEmptyStr(item.packageName)?.slice(0, 214), advisoryId = nonEmptyStr(item.advisoryId)?.slice(0, 80)
  return { ...(appId ? { appId } : {}), ...(related.length > 0 ? { relatedFiles: related } : {}), evidenceSource, ...(authState ? { authState } : {}), ...(verificationHint ? { verificationHint } : {}), ...(packageName ? { packageName } : {}), ...(advisoryId ? { advisoryId } : {}) }
}

function inferAnomalyAuthState(anomaly: GuardAnomalySummary): CodeGuidedAuthState {
  if (anomaly.authState) return anomaly.authState
  const text = `${anomaly.kind} ${anomaly.missingGuards.join(' ')}`.toLowerCase()
  if (text.includes('admin') || text.includes('role') || text.includes('privilege')) return 'admin'
  if (text.includes('tenant') || text.includes('owner') || text.includes('org') || text.includes('workspace')) return 'cross_tenant'
  return text.includes('auth') || text.includes('session') || text.includes('login') || text.includes('jwt') ? 'anon' : 'user'
}

/** Deterministically promote `sibling_diff` / `confirmed_config_match` SCA leads, plus v10 obligations (route-bound when the static matrix knows the handler). */
export function promoteDeterministicHypotheses(input: {
  readonly units: readonly AppAuditUnit[]; readonly guardAnomalies?: readonly GuardAnomalySummary[]
  readonly scaLeads?: readonly ScaLeadSummary[]; readonly obligations?: readonly ObligationLeadSummary[]; readonly allowedOrigins: readonly string[]
  readonly staticRoutes?: readonly StaticRouteSummary[]
}): CodeGuidedHypothesis[] {
  const normOrigins = normalizeOrigins(input.allowedOrigins), unitRoots = input.units.map(u => u.relRoot)
  const unitFor = (appId: string | undefined, file: string) => input.units.find(u => belongsToApp(appId, file, u, unitRoots))
  const out: CodeGuidedHypothesis[] = []
  for (const a of input.guardAnomalies ?? []) {
    if (a.severity !== 'high' && a.confidence !== 'high' && !ALWAYS_PROMOTE_ANOMALY_KINDS.has(a.kind)) continue
    const unit = unitFor(a.appId, a.file), origin = discriminatingOrigin(unit?.origins, normOrigins), bp = normalizeBasePath(unit?.basePaths?.[0])
    const method = a.method.trim().toUpperCase() || 'POST', pathTemplate = bp ? applyBasePath(bp, normalizePathTemplate(a.path)) : normalizePathTemplate(a.path)
    const authState = inferAnomalyAuthState(a), missing = a.missingGuards.join(', ') || 'sibling_guard', peers = a.peerRoutes?.slice(0, 3).map(r => (bp ? applyBasePathToRouteToken(bp, r) : r)).join(', ')
    const isHeaderOnly = a.kind === 'missing_gateway_vs_siblings' || a.authStrength === 'header_presence_only'
    const verificationHint: VerificationHint = a.verificationHint ?? (a.kind === XFF_RATE_LIMIT_ANOMALY_KIND ? xffRateLimitVerificationHint(method, pathTemplate) : {
      controlVsVariant: isHeaderOnly
        ? `Run anon differential on ${method} ${pathTemplate}: control with no Authorization header (401/403) vs variant with header Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} (200).`
        : `Compare denied baseline on sibling guarded route${peers ? ` (${peers})` : ''} against ${method} ${pathTemplate} missing guard(s) [${missing}] using ${authState} context.`,
      inspectSignal: 'Check HTTP 2xx vs 401/403 status and protected response body or persisted state change.',
    })
    const summary = (a.summary?.trim() || `${a.kind}: ${method} ${pathTemplate} omits sibling guard(s) ${missing}`).slice(0, 200)
    const detail = [summary, unit ? `[app ${unit.appId}${origin ? ` -> ${origin}` : ''}${bp ? ` basePath=${bp}` : ''}]` : '', `missingGuards=${missing}`, peers ? `peers=${peers}` : '', verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600)
    out.push({
      id: `wb_det_diff_${out.length + 1}`, ...(unit ? { appId: unit.appId } : a.appId ? { appId: a.appId } : {}), ...(bp ? { basePath: bp } : {}), ...(origin ? { origin } : {}),
      method, pathTemplate, routeOrAction: `${method} ${pathTemplate}`, file: normRel(a.file), anomalyKind: a.kind, ...(a.authStrength ? { authStrength: a.authStrength } : {}),
      ...(typeof a.line === 'number' && a.line > 0 ? { line: Math.floor(a.line) } : {}), ...(a.relatedFiles?.length ? { relatedFiles: a.relatedFiles.map(normRel).filter(Boolean).slice(0, 8) } : {}),
      authCheck: `missing:${missing}`, assetKey: 'identity_access', category: 'identity_access', priority: a.severity === 'high' ? 96 : 90, evidenceSource: 'sibling_diff', ...(a.severity === 'high' ? { leadSignal: 'high_sibling_diff' as const } : {}), authState, verificationHint, summary, detail,
    })
  }
  for (const s of input.scaLeads ?? []) {
    if (s.matchKind !== 'confirmed_config_match') continue
    const unit = unitFor(s.appId, s.file), bp = normalizeBasePath(s.basePath ?? unit?.basePaths?.[0]), route0 = s.routes?.find(r => !/\{[^}]*\}/.test(r)) ?? s.routes?.[0], parsedRoute = route0 ? parseRouteToken(route0) : {}
    const pathTemplate = parsedRoute.pathTemplate ? (bp ? applyBasePath(bp, parsedRoute.pathTemplate) : parsedRoute.pathTemplate) : undefined, origin = parsedRoute.origin ?? discriminatingOrigin(unit?.origins, normOrigins)
    const routeOrAction = pathTemplate ? `${parsedRoute.method ?? 'GET'} ${pathTemplate}` : (route0 ? (bp ? applyBasePathToRouteToken(bp, route0) : route0) : undefined)
    const baseHint: VerificationHint = s.verificationHint ?? {
      controlVsVariant: `Verify configured ${s.packageName}${s.version ? `@${s.version}` : ''} behavior at ${normRel(s.file)} with a benign control request vs protocol/header variant.`,
      inspectSignal: 'Inspect status divergence, security headers, or unexpected access under the matched configuration.',
    }
    const verificationHint: VerificationHint = bp && baseHint.selfRegisterEndpoint ? { ...baseHint, selfRegisterEndpoint: applyBasePathToRouteToken(bp, baseHint.selfRegisterEndpoint) } : baseHint
    const summary = (s.summary.trim() || `${s.packageName}${s.advisoryId ? ` (${s.advisoryId})` : ''} confirmed config match`).slice(0, 200)
    const detail = [summary, unit ? `[app ${unit.appId}${origin ? ` -> ${origin}` : ''}${bp ? ` basePath=${bp}` : ''}]` : '', `package=${s.packageName}${s.version ? `@${s.version}` : ''}`, s.advisoryId ? `advisory=${s.advisoryId}` : '', verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600)
    out.push({
      id: `wb_det_sca_${out.length + 1}`, ...(unit ? { appId: unit.appId } : s.appId ? { appId: s.appId } : {}), ...(bp ? { basePath: bp } : {}), ...(origin ? { origin } : {}),
      ...(parsedRoute.method ? { method: parsedRoute.method } : {}), ...(pathTemplate ? { pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}),
      file: normRel(s.file), ...(typeof s.line === 'number' && s.line > 0 ? { line: Math.floor(s.line) } : {}), ...(s.relatedFiles?.length ? { relatedFiles: s.relatedFiles.map(normRel).filter(Boolean).slice(0, 8) } : {}),
      assetKey: 'identity_access', category: 'identity_access', priority: s.severity === 'critical' ? 98 : s.severity === 'high' ? 94 : 88, evidenceSource: 'sca_config', leadSignal: 'confirmed_config_match', ...(s.authState ? { authState: s.authState } : {}), verificationHint, summary, detail, packageName: s.packageName, ...(s.advisoryId ? { advisoryId: s.advisoryId } : {}),
    })
  }
  for (const o of input.obligations ?? []) {
    const unit = unitFor(o.appId, o.file), origin = discriminatingOrigin(unit?.origins, normOrigins), missing = o.missingPredicates.join(', ') || o.secondaryFkFields.join(', ') || 'tenant scope'
    const { entry, bindingNote, bindingKind, actionId, ...bound } = obligationRouteFields(unit && !o.appId ? { ...o, appId: unit.appId } : o, unit ? (input.staticRoutes ?? []).filter(r => belongsToApp(r.appId, r.file, unit, unitRoots)) : input.staticRoutes ?? [])
    const fkVariant = `tenant A's own ${o.model} (control) vs tenant B's ${o.model} id${o.secondaryFkFields.length ? ` / ${o.secondaryFkFields.join(', ')}` : ''} under tenant A's session (variant).`
    const verificationHint: VerificationHint = {
      controlVsVariant: entry ? `Entrypoint pre-bound from the static route matrix (${bindingKind}): ${entry} reaches ${o.enclosingSymbol} (${normRel(o.file)}:${o.line}). Run a cross-tenant differential on it: ${fkVariant}`
        : `Map ${o.enclosingSymbol} (${normRel(o.file)}:${o.line}) to its live entrypoint, then run a cross-tenant differential: ${fkVariant}`,
      inspectSignal: `Variant returns or mutates tenant B's ${o.model} (2xx + foreign tenant data / persisted cross-tenant binding) where a ${missing} check should deny.`, ...(actionId ? { actionId } : {}),
    }
    out.push({
      id: `wb_det_dao_${out.length + 1}`, ...(unit ? { appId: unit.appId } : o.appId ? { appId: o.appId } : {}), ...(origin ? { origin } : {}), ...bound,
      file: normRel(o.file), line: o.line, sinkKind: 'db_query_or_orm', ownershipCheck: `missing:${missing}`, assetKey: 'tenant_isolation', category: 'tenant_isolation',
      priority: OBLIGATION_PRIORITY[o.severity], evidenceSource: 'data_access_obligation', anomalyKind: o.kind, authState: 'cross_tenant', verificationHint,
      summary: `${o.kind}: ${o.summary}`.slice(0, 200), detail: [o.summary, `[${o.language} ${o.model} in ${o.enclosingSymbol}]`, bindingNote ?? '', o.siblingScoped ?? '', verificationHint.controlVsVariant ?? ''].filter(Boolean).join(' — ').slice(0, 600),
    })
  }
  return out
}

function buildStaticContextBlock(
  unit: AppAuditUnit, routes: readonly StaticRouteSummary[], anomalies: readonly GuardAnomalySummary[], scaLeads: readonly ScaLeadSummary[], authXRay?: AuthXRayReport | null,
  obligations: readonly ObligationLeadSummary[] = [],
): string {
  const sections: string[] = []
  if (obligations.length > 0) sections.push(`## Unsatisfied Data-Access Obligations (trace each to its entrypoint before finalizing; ${obligations.length} total)\n` + obligations.slice(0, 20).map(o => `- [${o.severity}/${o.kind}] ${o.model} @ ${o.file}:${o.line} in ${o.enclosingSymbol} — ${o.missingPredicates.length ? `missing ${o.missingPredicates.join('/')}` : ''}${o.secondaryFkFields.length ? ` bindable ${o.secondaryFkFields.join('/')}` : ''}${o.siblingScoped ? `; ${o.siblingScoped}` : ''}`).join('\n'))
  if (anomalies.length > 0) sections.push('## Sibling Guard Anomalies (High Priority)\n' + anomalies.slice(0, 16).map(a => `- [${a.severity}${a.confidence ? `/${a.confidence}` : ''}] ${a.method} ${a.path} @ ${a.file}${a.line ? `:${a.line}` : ''} — kind=${a.kind}; missingGuards=${a.missingGuards.join(',') || 'none'}${a.peerRoutes?.length ? `; peers=${a.peerRoutes.slice(0, 3).join(', ')}` : ''}`).join('\n'))
  if (scaLeads.length > 0) sections.push('## SCA x Config Correlated Leads (High Priority)\n' + scaLeads.slice(0, 12).map(s => `- [${s.severity}/${s.matchKind}] ${s.packageName}${s.version ? `@${s.version}` : ''}${s.advisoryId ? ` (${s.advisoryId})` : ''} @ ${s.file}${s.line ? `:${s.line}` : ''} — ${s.summary.slice(0, 180)}`).join('\n'))
  if (routes.length > 0) sections.push('## Static Route Matrix\n' + routes.slice(0, 30).map(r => `- ${r.method} ${r.path} @ ${r.file}${r.line ? `:${r.line}` : ''} [guards=${r.guards?.join(',') || 'none'}${r.isServerAction ? '; server_action' : ''}${r.actionId ? `; Next-Action=${r.actionId}` : ''}${r.pagePath ? `; page=${r.pagePath}` : ''}${r.authStrength ? `; strength=${r.authStrength}` : ''}${r.authState ? `; authState=${r.authState}` : ''}]`).join('\n'))
  if (authXRay) { const brief = renderAuthXRayBrief(authXRay).slice(0, 1_800); if (brief.length > 0) sections.push(`## Auth X-Ray Static Summary (${unit.appId})\n${brief}`) }
  return sections.join('\n\n').slice(0, MAX_STATIC_CONTEXT_CHARS + (obligations.length > 0 ? 3_000 : 0))
}

function buildShardPrompts(input: {
  readonly unit: AppAuditUnit; readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly packed: PackedAppSource; readonly staticContext: string; readonly maxFollowUpTurns: number; readonly staticRouteCount: number; readonly hasRepoBash?: boolean
  readonly pending?: PendingTraceWork
}): { systemPrompt: string; userPrompt: string } {
  const followUpRule = buildFollowUpRule(input.maxFollowUpTurns, input.pending), routeHint = sparseRouteHint(input.staticRouteCount, input.maxFollowUpTurns, input.unit.unmappedRouters)
  const systemPrompt = [
    '# White-Box Per-App Verification Auditor (Defensive Security QA)',
    'You are an authorized defensive security QA auditor reviewing one application unit for an authorized target.',
    'Identify up to 8 concrete, code-backed verification dossiers covering: missing/asymmetric auth or tenant checks, privilege boundaries, Next.js server actions, CMS collection access, webhook/signing boundaries, upload/storage flows, OAuth/session handling, rate-limit client-IP keying (trust proxy / X-Forwarded-For), and SCA x config interactions.',
    'STRICT RULES:',
    '- Strictly defensive QA framing: describe control-vs-variant verification checks and required protocol headers, NEVER raw exploit payloads.',
    '- Use ONLY the Allowed Live Origins and Allowed Personas listed below. Cite exact METHOD /path routes and exact file:line locations visible in the source.',
    followUpRule, ...(input.hasRepoBash && input.maxFollowUpTurns > 0 ? [buildRepoBashAuditorRule(input.unit.relRoot)] : []),
    `- Finalize by calling "${PLANNER_TOOL_NAME}" with { "hypotheses": [...] } including: title, assetKey, priority (1..100), routes, steps, invariant, sourceFiles, relatedFiles, evidenceSource ("static_matrix"|"sibling_diff"|"sca_config"|"llm_audit"), authState ("anon"|"self_register"|"user"|"cross_tenant"|"admin"), verificationHint ({ requiredHeaders, actionId, selfRegisterEndpoint, controlVsVariant, inspectSignal }), and for every "sca_config" item the exact packageName and advisoryId of the SCA lead it verifies.`,
  ].join('\n')
  const unreadSection = input.packed.unreadFiles.length > 0 ? `## Unread App Files Available via ${READ_APP_FILES_TOOL_NAME}\n${input.packed.unreadFiles.map(f => `- ${f}`).join('\n')}` : ''
  const userPrompt = [
    `## App Audit Unit: ${input.unit.appId}${input.unit.relRoot ? ` (root: ${input.unit.relRoot})` : ''}${input.unit.framework ? ` [framework: ${input.unit.framework}]` : ''}${input.unit.basePaths?.length ? ` [basePath: ${input.unit.basePaths.join(', ')}]` : ''}`,
    `Bound Live Origins: ${(input.unit.origins && input.unit.origins.length > 0 ? input.unit.origins : input.allowedOrigins).join(', ') || '(none)'}${input.unit.basePaths?.length ? ` (keep basePath ${input.unit.basePaths[0]} on all HTTP routes; never strip or double-prefix)` : ''}`,
    `Allowed Personas: ${input.allowedPersonas.join(', ') || '(none)'}`,
    ...(input.unit.closureRoots?.length ? [`Workspace dependency closure (shared packages readable via read_source / grep_source): ${input.unit.closureRoots.join(', ')}`] : []),
    ...(input.staticContext ? [input.staticContext] : []), ...(routeHint ? [routeHint] : []),
    ...(unreadSection ? [unreadSection] : []),
    `## Packed Application Source (${input.packed.relPaths.length} file(s), ${input.packed.sourceChars} chars)\n${input.packed.packedSource}`,
    input.maxFollowUpTurns > 0
      ? `Trace entrypoint -> middleware/guard -> sink chains for ${input.unit.appId}: call "grep_source" / "${READ_APP_FILES_TOOL_NAME}" / "read_source" for unmapped entrypoints and unread helpers, or call "${PLANNER_TOOL_NAME}" now.`
      : `Trace handler -> middleware -> sink chains for ${input.unit.appId} and call "${PLANNER_TOOL_NAME}" now.`,
  ].join('\n\n')
  return { systemPrompt, userPrompt }
}

function normalizeShardItems(rawItems: readonly unknown[], unit: AppAuditUnit, allowedOrigins: readonly string[], pathCtx?: ShardPathContext): { hypotheses: CodeGuidedHypothesis[]; dropped: number } {
  const salvaged = salvageHypothesisItems(rawItems); let dropped = salvaged.dropped // C11-A: one malformed item never discards its siblings
  const normOrigins = normalizeOrigins(allowedOrigins), unitOrigin = discriminatingOrigin(unit.origins, normOrigins), bp = normalizeBasePath(unit.basePaths?.[0])
  const resolveFile = (f: string): string | undefined => resolveShardFilePath(f, unit.relRoot, pathCtx)
  const out: CodeGuidedHypothesis[] = []
  for (const item of salvaged.items) {
    try {
      const title = nonEmptyStr(item.title) ?? nonEmptyStr(item.summary)
      if (!title) { dropped += 1; continue }
      const rawRoutes = Array.isArray(item.routes) ? item.routes.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
      const routes = bp ? rawRoutes.map(r => applyBasePathToRouteToken(bp, r)) : rawRoutes
      const steps = Array.isArray(item.steps) ? item.steps.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
      const sourceFiles = Array.isArray(item.sourceFiles) ? item.sourceFiles.map(nonEmptyStr).filter((v): v is string => Boolean(v)) : []
      const parsedRoute = routes.length > 0 ? parseRouteToken(routes[0]!) : {}
      const pathTemplate = parsedRoute.pathTemplate ? (bp ? applyBasePath(bp, parsedRoute.pathTemplate) : parsedRoute.pathTemplate) : undefined
      const parsedFile = sourceFiles.length > 0 ? parseSourceFileRef(sourceFiles[0]!) : parseSourceFileRef(nonEmptyStr(item.file) ?? '')
      const fullFile = parsedFile.file ? resolveFile(parsedFile.file) : undefined
      const stepsLower = steps.join(' ').toLowerCase()
      const origin = parsedRoute.origin && normOrigins.includes(parsedRoute.origin) ? parsedRoute.origin : (normOrigins.find(o => stepsLower.includes(o)) ?? unitOrigin)
      const priority = Math.max(1, Math.min(100, typeof item.priority === 'number' && Number.isFinite(item.priority) ? Math.floor(item.priority) : 88))
      const invariant = nonEmptyStr(item.invariant), assetKey = normalizeAssetKey(nonEmptyStr(item.assetKey) ?? nonEmptyStr(item.category))
      const sinkKind = (invariant ? INVARIANT_TO_SINK[invariant.toLowerCase()] : undefined) ?? (assetKey ? INVARIANT_TO_SINK[assetKey.toLowerCase()] : undefined)
      const routeOrAction = pathTemplate ? `${parsedRoute.method ?? 'GET'} ${pathTemplate}` : routes[0]
      const detail = [title, origin ? `[app ${unit.appId} -> ${origin}${bp ? ` basePath=${bp}` : ''}]` : `[app ${unit.appId}]`, invariant ? `[${invariant}]` : '', routes.length > 1 ? `Routes: ${routes.join(' -> ')}` : '', steps.join(' ')].filter(Boolean).join(' — ').slice(0, 600)
      out.push({
        id: 'wb_app_tmp', ...(origin ? { origin } : {}), ...(bp ? { basePath: bp } : {}), ...(parsedRoute.method ? { method: parsedRoute.method } : {}),
        ...(pathTemplate ? { pathTemplate } : {}), ...(routeOrAction ? { routeOrAction } : {}),
        ...(fullFile ? { file: fullFile } : {}), ...(parsedFile.line !== undefined ? { line: parsedFile.line } : {}),
        ...(sinkKind ? { sinkKind } : {}), ...(assetKey ? { assetKey, category: assetKey } : {}),
        priority, summary: title.slice(0, 200), detail, ...rerootRelatedFiles(parseCodeGuidedFields(item, sourceFiles, fullFile, unit.appId), fullFile, resolveFile),
      })
    } catch { dropped += 1 }
  }
  return { hypotheses: out, dropped }
}

async function runOneAppShard(params: {
  readonly shardIndex: number; readonly unit: AppAuditUnit; readonly repoRoot: string; readonly packed: PackedAppSource
  readonly staticContext: string; readonly allowedOrigins: readonly string[]; readonly allowedPersonas: readonly string[]
  readonly turnDriver: Option7TurnDriver; readonly plannerAsset: CrownJewelAsset
  readonly maxFollowUpTurns: number; readonly deterministicCount: number; readonly staticRouteCount: number; readonly signal?: AbortSignal
  readonly knownRoots?: readonly string[]; readonly scaLeads?: readonly ScaLeadSummary[]; readonly repoBash?: RepoBashExecutor
  readonly workspaceUnitRoots?: readonly string[]; readonly pending?: PendingTraceWork
}): Promise<{ hypotheses: CodeGuidedHypothesis[]; result: AppShardAuditResult }> {
  const startedAt = Date.now(), origins = params.unit.origins && params.unit.origins.length > 0 ? params.unit.origins : params.allowedOrigins
  const { systemPrompt, userPrompt } = buildShardPrompts({
    unit: params.unit, allowedOrigins: params.allowedOrigins, allowedPersonas: params.allowedPersonas,
    packed: params.packed, staticContext: params.staticContext, maxFollowUpTurns: params.maxFollowUpTurns, staticRouteCount: params.staticRouteCount, hasRepoBash: Boolean(params.repoBash),
    ...(params.pending ? { pending: params.pending } : {}),
  })
  const makeResult = (patch: Partial<AppShardAuditResult> & { status: AppShardAuditStatus }): AppShardAuditResult => ({
    shardIndex: params.shardIndex, appId: params.unit.appId, relRoot: params.unit.relRoot, origins,
    files: params.packed.relPaths, filesPacked: params.packed.relPaths.length, sourceChars: params.packed.sourceChars,
    promptChars: userPrompt.length, hypothesesCount: 0, deterministicPromotedCount: params.deterministicCount,
    followUpTurns: 0, followUpFilesRead: [], followUpDeniedPaths: [], walkTruncated: params.packed.walkTruncated,
    packTruncated: params.packed.packTruncated, elapsedMs: Date.now() - startedAt, ...patch,
  })
  if (params.signal?.aborted) return { hypotheses: [], result: makeResult({ status: 'aborted', error: 'aborted' }) }
  if (params.packed.relPaths.length === 0) return { hypotheses: [], result: makeResult({ status: 'empty' }) }
  const appAbsRoot = params.unit.relRoot ? join(params.repoRoot, params.unit.relRoot) : params.repoRoot
  const messages: ContextMessage[] = [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }]
  const followUpFilesRead: string[] = [], followUpDeniedPaths: string[] = []
  let followUpTurns = 0, followUpGreps = 0, followUpBash = 0, repairAttempted = false, driverRetries = 0
  const followUpToolNames = params.repoBash ? [PLANNER_TOOL_NAME, ...AUDITOR_FOLLOWUP_TOOL_NAMES, REPO_BASH_TOOL_NAME] : [PLANNER_TOOL_NAME, ...AUDITOR_FOLLOWUP_TOOL_NAMES]
  const onRetry = (): void => { driverRetries += 1 }
  // v10: unsatisfied obligations / unmapped routers withhold the planner tool on turn 1 (trace first).
  const mustTrace = mustTraceBeforeFinalize(params.maxFollowUpTurns, params.pending)
  // Stable branch id across follow-up turns: the provider session / prompt-cache key never changes mid-shard.
  const branchId = `wb_audit_${params.unit.appId}`
  let earlyFallback: ReturnType<typeof extractHypothesesFromActions> | undefined
  try {
    let extracted: ReturnType<typeof extractHypothesesFromActions> = { items: [], source: 'empty', parseFailure: 'no turn executed' }
    for (let step = 0; step <= params.maxFollowUpTurns; step += 1) {
      if (params.signal?.aborted) return { hypotheses: [], result: makeResult({ status: 'aborted', followUpTurns, followUpFilesRead, followUpDeniedPaths, error: 'aborted' }) }
      const allowFollowUp = step < params.maxFollowUpTurns
      const toolNames = !allowFollowUp ? [PLANNER_TOOL_NAME] : step === 0 && mustTrace ? followUpToolNames.filter(t => t !== PLANNER_TOOL_NAME) : followUpToolNames
      const actions = await driveTurnWithRetry(params.turnDriver, { asset: params.plannerAsset, branchId, turn: params.shardIndex + step, messages, toolNames }, params.signal, onRetry)
      if (params.signal?.aborted) return { hypotheses: [], result: makeResult({ status: 'aborted', followUpTurns, followUpFilesRead, followUpDeniedPaths, error: 'aborted' }) }
      const maybeHypotheses = extractHypothesesFromActions(actions), reqs = extractFollowUpRequests(actions), bashes = params.repoBash ? reqs.bashes ?? [] : []
      const submitted = maybeHypotheses.source === 'tool_call' || maybeHypotheses.source === 'json_text' || maybeHypotheses.source === 'recovered_truncated_json'
      if (submitted && step === 0 && mustTrace && allowFollowUp && reqs.reads.length === 0 && reqs.greps.length === 0 && bashes.length === 0) {
        // Premature turn-1 dossier: keep it as a fallback, then require tracing (no orphaned tool call: it arrived as text).
        earlyFallback = maybeHypotheses
        messages.push({ role: 'user', content: `Untraced work remains (${params.pending!.obligations} data-access obligation(s)${params.pending!.unmappedRouters.length ? `, unmapped ${params.pending!.unmappedRouters.join('/')} routers` : ''}): trace entrypoint -> guard -> data-access site with grep_source / read_source first, then call "${PLANNER_TOOL_NAME}".` })
        continue
      }
      if (submitted) { extracted = maybeHypotheses; break }
      if (allowFollowUp) {
        if (reqs.reads.length > 0 || reqs.greps.length > 0 || bashes.length > 0) {
          followUpTurns += 1
          const fulfilled = fulfillFollowUps(appAbsRoot, params.unit.relRoot, reqs, `wb${params.shardIndex}_f${followUpTurns}`, { workspaceUnitRoots: params.workspaceUnitRoots ?? [], closureRoots: params.unit.closureRoots ?? [] })
          const bashed = params.repoBash && bashes.length > 0 ? await fulfillRepoBashFollowUps(params.repoBash, params.unit.relRoot, bashes, `wb${params.shardIndex}_f${followUpTurns}`) : { messages: [], calls: 0 }
          followUpFilesRead.push(...fulfilled.filesRead); followUpDeniedPaths.push(...fulfilled.deniedPaths); followUpGreps += fulfilled.grepQueries; followUpBash += bashed.calls
          if (params.signal?.aborted) return { hypotheses: [], result: makeResult({ status: 'aborted', followUpTurns, followUpFilesRead, followUpDeniedPaths, error: 'aborted' }) }
          messages.push(...fulfilled.messages, ...bashed.messages, { role: 'user', content: followUpTurnGuidance(followUpTurns, params.maxFollowUpTurns, params.maxFollowUpTurns - step - 1, fulfilled) })
          continue
        }
      }
      extracted = maybeHypotheses
      if ((extracted.source === 'parse_error' || extracted.source === 'empty') && earlyFallback) { extracted = earlyFallback; break }
      if (extracted.source === 'parse_error' || extracted.source === 'empty') {
        repairAttempted = true
        const repaired = extractHypothesesFromActions(await params.turnDriver({
          asset: params.plannerAsset, branchId: `${branchId}_repair`, turn: params.shardIndex + step,
          messages: buildChunkRepairMessages(systemPrompt, userPrompt, extracted.rawText), toolNames: [PLANNER_TOOL_NAME],
        }))
        if (params.signal?.aborted) return { hypotheses: [], result: makeResult({ status: 'aborted', followUpTurns, followUpFilesRead, followUpDeniedPaths, repairAttempted, error: 'aborted' }) }
        if (repaired.source !== 'parse_error' && repaired.source !== 'empty') extracted = repaired
        else extracted = { ...extracted, parseFailure: `${extracted.parseFailure ?? 'parse_error'}; repair turn failed: ${repaired.parseFailure ?? 'no hypotheses'}` }
      }
      break
    }
    const normalized = normalizeShardItems(extracted.items, params.unit, params.allowedOrigins, { repoRoot: params.repoRoot, knownRoots: params.knownRoots ?? [] }), dropped = normalized.dropped, hypotheses = backfillScaLeadMetadata(normalized.hypotheses, params.scaLeads ?? [])
    const status: AppShardAuditStatus = extracted.source === 'recovered_truncated_json' ? 'recovered_truncated'
      : (extracted.source === 'parse_error' || extracted.source === 'empty') ? 'parse_error' : 'ok'
    return { hypotheses, result: makeResult({ status, source: extracted.source, hypothesesCount: hypotheses.length, ...(dropped > 0 ? { droppedItems: dropped } : {}), followUpTurns, followUpFilesRead, followUpDeniedPaths, ...(followUpGreps > 0 ? { followUpGreps } : {}), ...(followUpBash > 0 ? { followUpRepoBash: followUpBash } : {}), ...(repairAttempted ? { repairAttempted } : {}), ...(driverRetries > 0 ? { driverRetries } : {}), ...(extracted.parseFailure ? { error: extracted.parseFailure } : {}) }) }
  } catch (err) {
    return { hypotheses: [], result: makeResult({ status: 'driver_error', followUpTurns, followUpFilesRead, followUpDeniedPaths, ...(repairAttempted ? { repairAttempted } : {}), ...(driverRetries > 0 ? { driverRetries } : {}), error: (err instanceof Error ? err.message : String(err)).slice(0, 220) }) }
  }
}

/** Run bounded-parallel per-App-Unit white-box auditing with jailed follow-up reads & deterministic lead promotion. */
export async function runShardedAppAudit(input: ShardedAppAuditInput): Promise<ShardedAppAuditResult> {
  const startedAt = Date.now(), normOrigins = normalizeOrigins(input.allowedOrigins)
  let repoRoot: string
  try { repoRoot = realpathSync(input.repoDir) } catch { repoRoot = input.repoDir }
  const layout = detectRepoLayout(repoRoot), multiRepo = layout.kind === 'repo_parent'
  const repoRoutePaths = new Map<string, string[]>()
  if (multiRepo) {
    for (const r of input.authXRay?.routes ?? []) {
      const repo = layout.repos.find(rp => r.file === rp.relRoot || r.file.startsWith(`${rp.relRoot}/`))
      if (repo) repoRoutePaths.set(repo.key, [...(repoRoutePaths.get(repo.key) ?? []), r.path])
    }
  }
  const bindings = multiRepo ? correlateRepoOrigins({ rootDir: repoRoot, layout, allowedOrigins: normOrigins, repoRoutePaths, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) }) : []
  const allUnits = discoverAppAuditUnits({ repoDir: repoRoot, allowedOrigins: normOrigins, appUnits: input.appUnits, layout, bindings, serviceOriginMap: input.serviceOriginMap, ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}) })
  const budgets = resolveShardedAuditBudgets({
    appCount: allUnits.length, budgetUsd: input.budgetUsd, maxFilesPerApp: input.maxFilesPerApp, maxCharsPerApp: input.maxCharsPerApp,
    maxAppShards: input.maxAppShards, maxFollowUpTurns: input.maxFollowUpTurns, maxParallelShards: input.maxParallelShards, env: input.env,
  })
  const allRoots = allUnits.map(u => u.relRoot)
  const unitSignalScore = (u: AppAuditUnit): number => {
    const anom = (input.guardAnomalies ?? []).filter(a => belongsToApp(a.appId, a.file, u, allRoots))
    const sca = (input.scaLeads ?? []).filter(s => belongsToApp(s.appId, s.file, u, allRoots))
    const routes = (input.staticRoutes ?? []).filter(r => belongsToApp(r.appId, r.file, u, allRoots))
    return anom.reduce((acc, a) => acc + (a.severity === 'high' ? 40 : 15), 0)
      + sca.reduce((acc, s) => acc + (s.matchKind === 'confirmed_config_match' ? 45 : 10), 0)
      + Math.min(30, routes.length * 3) + ((u.origins?.length ?? 0) > 0 && (u.origins?.length ?? 0) < Math.max(2, normOrigins.length) ? 20 : 0)
  }
  const rankedUnits = [...allUnits].sort((a, b) => unitSignalScore(b) - unitSignalScore(a) || (a.appId < b.appId ? -1 : a.appId > b.appId ? 1 : 0))
  const selectedUnits = rankedUnits.slice(0, budgets.maxAppShards), droppedAppIds = rankedUnits.slice(budgets.maxAppShards).map(u => u.appId)
  const deterministicHypotheses = promoteDeterministicHypotheses({ units: allUnits, guardAnomalies: input.guardAnomalies, scaLeads: input.scaLeads, obligations: input.obligations, staticRoutes: input.staticRoutes, allowedOrigins: normOrigins })
  // v10 repo-root jail: other units / repos are readable only through a shard's workspace dependency closure.
  const workspaceUnitRoots = [...new Set([
    ...allUnits.map(u => u.relRoot), ...listWorkspaceSubApps(repoRoot, '').map(x => x.relRoot),
    ...layout.repos.flatMap(r => [r.relRoot, ...listWorkspaceSubApps(join(repoRoot, r.relRoot), r.relRoot).map(x => x.relRoot)]),
  ])].filter(r => r.length > 0)
  const detCountByApp = new Map<string, number>()
  for (const h of deterministicHypotheses) if (h.appId) detCountByApp.set(h.appId, (detCountByApp.get(h.appId) ?? 0) + 1)

  let orgBudgetTruncated = droppedAppIds.length > 0, appBudgetsTruncated = 0, walkTruncated = false, orgFilesUsed = 0, orgCharsUsed = 0
  const filesPackedPerApp: Record<string, number> = {}, charsPackedPerApp: Record<string, number> = {}
  if (Math.floor(budgets.orgMaxFiles / Math.max(1, selectedUnits.length)) < budgets.maxFilesPerApp
    || Math.floor(budgets.orgMaxChars / Math.max(1, selectedUnits.length)) < budgets.maxCharsPerApp) orgBudgetTruncated = true

  const preparedShards = selectedUnits.map((unit, idx) => {
    const routes = (input.staticRoutes ?? []).filter(r => belongsToApp(r.appId, r.file, unit, allRoots))
    const anomalies = (input.guardAnomalies ?? []).filter(a => belongsToApp(a.appId, a.file, unit, allRoots))
    const scaLeads = (input.scaLeads ?? []).filter(s => belongsToApp(s.appId, s.file, unit, allRoots))
    const obligations = (input.obligations ?? []).filter(o => belongsToApp(o.appId, o.file, unit, allRoots))
    const walk = collectAppUnitSourceFiles(repoRoot, unit.relRoot, {
      authXRay: input.authXRay, priority: buildAppLeadPriority(unit, routes, anomalies, scaLeads, obligations),
      skipAppRoots: allRoots.filter(r => r !== unit.relRoot), maxFiles: Math.max(budgets.maxFilesPerApp * 4, 96),
    })
    const remainingApps = Math.max(1, selectedUnits.length - idx)
    const remainingFiles = Math.max(0, budgets.orgMaxFiles - orgFilesUsed), remainingChars = Math.max(0, budgets.orgMaxChars - orgCharsUsed)
    const appMaxFiles = Math.min(budgets.maxFilesPerApp, remainingFiles, Math.max(1, Math.floor(remainingFiles / remainingApps)))
    const appMaxChars = Math.min(budgets.maxCharsPerApp, remainingChars, Math.max(1_000, Math.floor(remainingChars / remainingApps)))
    const packed = remainingFiles > 0 && remainingChars >= 500
      ? packAppCandidateFiles(walk.files, appMaxFiles, appMaxChars, walk.truncated)
      : { relPaths: [], packedSource: '', sourceChars: 0, unreadFiles: [], walkTruncated: walk.truncated, packTruncated: walk.files.length > 0 }
    orgFilesUsed += packed.relPaths.length; orgCharsUsed += packed.sourceChars
    filesPackedPerApp[unit.appId] = packed.relPaths.length; charsPackedPerApp[unit.appId] = packed.sourceChars
    walkTruncated ||= packed.walkTruncated; if (packed.packTruncated) appBudgetsTruncated += 1
    if (walk.files.length > packed.relPaths.length && (orgFilesUsed >= budgets.orgMaxFiles || orgCharsUsed >= budgets.orgMaxChars)) orgBudgetTruncated = true
    const pending: PendingTraceWork = { obligations: obligations.length, unmappedRouters: unit.unmappedRouters ?? [] }
    return { shardIndex: idx + 1, unit, packed, scaLeads, pending, staticRouteCount: routes.length, staticContext: buildStaticContextBlock(unit, routes, anomalies, scaLeads, input.authXRay, obligations), deterministicCount: detCountByApp.get(unit.appId) ?? 0 }
  })

  const plannerAsset: CrownJewelAsset = {
    assetId: 'asset_whitebox_planner', category: 'whitebox_planner', title: 'White-box sharded per-app verification auditor',
    origins: [...normOrigins], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [],
    asymmetryCount: (input.authXRay?.summary.asymmetryCount ?? 0) + (input.guardAnomalies?.length ?? 0), score: 0,
  }
  const settled = await runBoundedParallel(preparedShards, budgets.concurrency, shard => runOneAppShard({
    ...shard, repoRoot, allowedOrigins: normOrigins, allowedPersonas: input.allowedPersonas, turnDriver: input.turnDriver,
    plannerAsset, maxFollowUpTurns: budgets.maxFollowUpTurns, signal: input.signal, ...(input.repoBash ? { repoBash: input.repoBash } : {}), workspaceUnitRoots,
    knownRoots: [...new Set([...allRoots, ...layout.repos.map(r => r.relRoot)])].filter(r => r.length > 0),
  }), input.signal ? { signal: input.signal } : {})
  const outcomes = settled.map((s, idx) => s.ok ? s.value : {
    hypotheses: [] as CodeGuidedHypothesis[],
    result: {
      shardIndex: preparedShards[idx]!.shardIndex, appId: preparedShards[idx]!.unit.appId, relRoot: preparedShards[idx]!.unit.relRoot,
      origins: preparedShards[idx]!.unit.origins ?? normOrigins, files: preparedShards[idx]!.packed.relPaths,
      filesPacked: preparedShards[idx]!.packed.relPaths.length, sourceChars: preparedShards[idx]!.packed.sourceChars, promptChars: 0,
      status: input.signal?.aborted ? 'aborted' as const : 'driver_error' as const, hypothesesCount: 0,
      deterministicPromotedCount: preparedShards[idx]!.deterministicCount, followUpTurns: 0, followUpFilesRead: [], followUpDeniedPaths: [],
      walkTruncated: preparedShards[idx]!.packed.walkTruncated, packTruncated: preparedShards[idx]!.packed.packTruncated, elapsedMs: 0,
      error: input.signal?.aborted ? 'aborted' : (s.error instanceof Error ? s.error.message : String(s.error)).slice(0, 220),
    } satisfies AppShardAuditResult,
  })
  const shardResults = outcomes.map(o => o.result)
  const appShardsSucceeded = shardResults.filter(r => r.status === 'ok' || r.status === 'recovered_truncated').length
  const parseFailures = shardResults.filter(r => r.status === 'parse_error').length
  const failed = shardResults.filter(r => r.status === 'parse_error' || r.status === 'driver_error' || r.status === 'aborted')
  const error = failed.length > 0 ? `${failed.length}/${shardResults.length} app shard(s) failed: ${failed.map(r => `${r.appId} (${r.status}${r.error ? `: ${r.error}` : ''})`).join('; ')}`.slice(0, 400) : undefined
  const obligationDossiers = deterministicHypotheses.filter(h => h.evidenceSource === 'data_access_obligation').length
  const hypothesisCap = resolveShardedHypothesisCap({ appCount: allUnits.length, budgetUsd: input.budgetUsd, explicit: input.maxHypotheses, env: input.env, obligationCount: obligationDossiers })
  const merged = deduplicateAndSelectDossiers([...deterministicHypotheses, ...outcomes.flatMap(o => o.hypotheses)], hypothesisCap, allUnits.length > 1, deterministicHypotheses.length)
  const obligationsPromoted = merged.hypotheses.filter(h => h.evidenceSource === 'data_access_obligation').length
  const budgetTelemetry: ShardedAuditBudgetTelemetry = {
    maxFilesPerApp: budgets.maxFilesPerApp, maxCharsPerApp: budgets.maxCharsPerApp, orgMaxFiles: budgets.orgMaxFiles,
    orgMaxChars: budgets.orgMaxChars, maxAppShards: budgets.maxAppShards, orgBudgetTruncated, appBudgetsTruncated,
    droppedAppIds, filesPackedPerApp, charsPackedPerApp,
  }
  return {
    hypotheses: merged.hypotheses, filesPacked: orgFilesUsed, sourceChars: orgCharsUsed, hypothesesCount: merged.hypotheses.length,
    elapsedMs: Date.now() - startedAt, appShardsTotal: shardResults.length, appShardsSucceeded, parseFailures,
    followUpTurnsTotal: shardResults.reduce((acc, r) => acc + r.followUpTurns, 0),
    followUpFilesReadTotal: shardResults.reduce((acc, r) => acc + r.followUpFilesRead.length, 0),
    deterministicPromotedCount: deterministicHypotheses.length, walkTruncated, budgetTelemetry, shardResults,
    ...(multiRepo ? { reposDetected: layout.repos.length, reposPacked: Object.values(filesPackedPerApp).filter(n => n > 0).length, repoOriginBindings: bindings.length } : {}),
    hypothesisCap, candidateHypotheses: merged.candidateCount, hypothesesPerApp: merged.perApp, appsWithHypotheses: Object.keys(merged.perApp).length,
    ...(error ? { error } : {}),
    ...(shardResults.some(r => (r.droppedItems ?? 0) > 0) ? { droppedItems: shardResults.reduce((acc, r) => acc + (r.droppedItems ?? 0), 0) } : {}),
    ...(obligationDossiers > 0 ? { obligationsPromoted, obligationsDropped: Math.max(0, obligationDossiers - obligationsPromoted) } : {}),
  }
}
