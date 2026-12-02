/**
 * Multi-repo white-box workspace layout (`<owner>/<repo>/...` parent dirs produced when a project links
 * several GitHub repos). Shared by `whitebox-planner.ts`, `whitebox-source-walk.ts` and `auth-xray.ts` so
 * every white-box consumer agrees on: (1) which directories are independent repo roots, (2) a distinct
 * per-repo service key (never collapsing every repo under its `<owner>`), (3) fair-share per-repo walk /
 * pack budgets so no alphabetically-early repo starves the rest, and (4) generic repo -> live origin
 * correlation (subdomain token overlap, in-scope hostnames referenced by the repo's own config/README,
 * overlapping discovered route paths). Zero hardcoded app or domain names; no network; no code execution.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { basename, join } from 'node:path'
import {
  bindUnmappedServicesByName, canonicalRoutePath, FRONT_DOOR_TOKENS, hostShape, matchAppToOrigins, sharedNameTokens, splitTokens, tokenPairScore,
  type AppOriginMatch, type AppOriginMatchInput, type HostShape, type NamedServiceOriginMapping,
} from '../core/url/app-origin-match.ts'
import { buildStaticRouteMatrix, type StaticRouteEntry, type StaticRouteMatrix } from './static-route-matrix.ts'
import type { SiblingGuardAnomaly } from './sibling-guard-diff.ts'
import { detectWorkspaceApps, type WorkspaceAppUnit } from './workspace-apps.ts'

export type { StaticRouteEntry, StaticRouteMatrix, StaticRouteKind, StaticSinkTag, StaticGuardRef, StaticAuthCall, StaticSinkHit, StaticConfigSignal } from './static-route-matrix.ts'
export type { SiblingGuardAnomaly, SiblingGuardAnomalyType, SuggestedAuthState } from './sibling-guard-diff.ts'
export type { WorkspaceAppUnit, WorkspaceDetection, WorkspaceFramework, WorkspaceSurfaceKind } from './workspace-apps.ts'
// The name-token app -> origin matcher lives in `core` (shared with Phase-0 discovery); re-exported for v9 callers.
export { bindUnmappedServicesByName, matchAppToOrigins, sharedNameTokens }
export type { AppOriginMatch, AppOriginMatchInput, NamedServiceOriginMapping }

export interface RepoRoot {
  /** Posix path of the repo root relative to the workspace root (`owner/repo` or `repo`). */
  readonly relRoot: string
  readonly owner?: string
  readonly name: string
  /** Distinct lowercase service key: `<repo>`, or `<owner>/<repo>` when two owners share a repo name. */
  readonly key: string
}

export interface RepoLayout {
  /** `repo_parent` when the workspace root is a parent of independent repo roots rather than a repo itself. */
  readonly kind: 'single' | 'repo_parent'
  readonly repos: readonly RepoRoot[]
}

export interface RepoOriginBinding {
  readonly repoKey: string; readonly relRoot: string
  readonly origins: readonly string[]; readonly score: number; readonly signals: readonly string[]
}

export interface RepoOriginCorrelationInput {
  readonly rootDir: string; readonly layout: RepoLayout; readonly allowedOrigins: readonly string[]
  /** Statically extracted route paths per repo key (e.g. from the auth X-ray IR). */
  readonly repoRoutePaths?: ReadonlyMap<string, readonly string[]>
  /** Live discovered routes (origin + path template) when available. */
  readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
}

export interface FairShareWalkBudget { readonly perRepo: number; readonly scanPerRepo: number; readonly total: number }

// Multi-repo ceilings (bounded for OOM / wall-clock; scaled by repo count, never below a per-repo floor).
const MULTI_REPO_MAX_TOTAL_WALK_FILES = 1_600, MULTI_REPO_MAX_PER_REPO_WALK_FILES = 250, MULTI_REPO_MIN_PER_REPO_WALK_FILES = 8
const MULTI_REPO_SCAN_FACTOR = 4, MULTI_REPO_MAX_SCAN_PER_REPO = 1_000
const MULTI_REPO_MAX_PACKED_FILES = 64, MULTI_REPO_PACKED_FILES_PER_REPO = 4, MULTI_REPO_SOURCE_CHARS_PER_EXTRA_REPO = 6_000
const MAX_LAYOUT_REPOS = 256, MAX_CONFIG_FILE_BYTES = 64 * 1024, MIN_BINDING_SCORE = 3, MAX_CONFIG_SCORE_PER_ORIGIN = 20
/**
 * CA-W1 two-pass repo -> origin binding: pass 1 locks strong bindings (>= {@link STRONG_BINDING_SCORE}, e.g. exact subdomain
 * token + stem or route hits); pass 2 binds the remaining repos at >= {@link WEAK_BINDING_SCORE} (a prefix-stem subdomain token
 * or one route hit) only to a UNIQUE best origin, skipping origins uniquely claimed in pass 1 while an unclaimed candidate
 * still scores >= WEAK_BINDING_SCORE (sharing a claimed origin needs the legacy {@link MIN_BINDING_SCORE}). A weak
 * multi-origin tie never binds, and an all-origin tie never binds at any score.
 */
const STRONG_BINDING_SCORE = 4, WEAK_BINDING_SCORE = 2
/** Example env files name upstream services as often as the app's own host: a weak (never deciding) config signal. */
const ENV_TEMPLATE_CONFIG_WEIGHT = 2
// Workspace audit matrix ceilings: whole-workspace file budget (OOM / wall-clock), and the lighter budget used when
// origin correlation falls back to static route paths for repos the caller supplied none for.
const MAX_WORKSPACE_AUDIT_FILES = 24_000, CORRELATION_MATRIX_FILES_PER_APP = 300, CORRELATION_MATRIX_TOTAL_FILES = 3_000

const REPO_MARKERS: readonly string[] = [
  '.git', 'package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'setup.py', 'Pipfile', 'Cargo.toml', 'Gemfile',
  'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'deno.json', 'deno.jsonc', 'mix.exs',
]
const LAYOUT_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', 'dist', 'build', 'out', 'target', 'vendor', 'coverage', '__pycache__', 'venv',
])
const LAYOUT_SOURCE_EXT: readonly string[] = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs', '.php', '.cs']
/** Repo-local config files that commonly declare the deployed hostname (searched only for in-scope hostnames). */
const CONFIG_FILES: readonly string[] = [
  'package.json', 'vercel.json', 'netlify.toml', 'wrangler.toml', 'wrangler.json', 'wrangler.jsonc', 'fly.toml', 'render.yaml',
  'railway.json', 'railway.toml', 'app.json', 'app.yaml', 'CNAME', 'next.config.js', 'next.config.mjs', 'next.config.ts',
  'next.config.cjs', 'nuxt.config.ts', 'vite.config.ts', 'vite.config.js', 'astro.config.mjs', 'svelte.config.js',
  'docker-compose.yml', 'docker-compose.yaml', 'serverless.yml', 'site.config.ts', 'src/config.ts',
]
/** Example env files (placeholder values only; never real `.env`). */
export const ENV_TEMPLATE_FILES: readonly string[] = ['.env.example', '.env.sample', '.env.template', '.env.defaults']
/** True when a WB-1 origin hint was parsed from an example env file (`.env.template`, `apps/x/.env.example`, ...). */
export function isEnvTemplateSource(source: string): boolean {
  const base = source.trim().toLowerCase().split('/').pop() ?? ''
  return ENV_TEMPLATE_FILES.includes(base)
}

/**
 * CA-W1: the origin a unit's lead may be stamped with — the first bound origin only when the binding discriminates (fewer
 * origins than the scope) or the scope is a single origin. An undiscriminated unit (bound to every origin) yields `undefined`
 * instead of an alphabetical `origins[0]` guess.
 */
export function discriminatingOrigin(unitOrigins: readonly string[] | undefined, allowedOrigins: readonly string[]): string | undefined {
  if (allowedOrigins.length === 1) return allowedOrigins[0]
  const own = (unitOrigins ?? []).filter(o => allowedOrigins.includes(o))
  return own.length > 0 && own.length < allowedOrigins.length ? own[0] : undefined
}
const README_FILES: readonly string[] = ['README.md', 'readme.md', 'Readme.md', 'README']

/** Path tokens that raise white-box priority (server / API / auth surfaces). */
const PATH_SIGNAL_TOKENS: readonly string[] = [
  'route', 'handler', 'controller', 'auth', 'middleware', 'server', 'api', 'webhook', 'worker', 'idp', 'edge', 'gateway',
  'service', 'policy', 'billing', 'vault', 'cdn',
]
/** Path tokens marking boilerplate (types, styles, mocks, generated code). */
const LOW_SIGNAL_PATH_TOKENS: readonly string[] = [
  'types', 'styles', 'style', 'css', 'theme', 'constants', 'mock', 'mocks', 'seed', 'seeds', 'fixture', 'generated', 'schema',
]
/** Directory names walked last under fair-share caps (static assets, docs, templates, UI-only trees). */
const LOW_SIGNAL_DIR_NAMES: ReadonlySet<string> = new Set([
  'public', 'static', 'assets', 'images', 'img', 'fonts', 'icons', 'docs', 'doc', 'examples', 'example', 'templates', 'template',
  'stories', 'storybook', '.storybook', 'locales', 'i18n', 'translations', 'migrations', 'scripts', 'e2e', 'cypress',
  'playwright', 'benchmarks', 'demo', 'demos', 'samples', 'content', 'blog', 'styles', 'css', 'components',
])

const lowerCmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** +10 per server/API/auth path token present. */
export function pathSignalBonus(lowerRelPath: string): number {
  return PATH_SIGNAL_TOKENS.reduce((acc, tok) => acc + (lowerRelPath.includes(tok) ? 10 : 0), 0)
}

export function hasLowSignalPathToken(lowerRelPath: string): boolean {
  return LOW_SIGNAL_PATH_TOKENS.some(tok => lowerRelPath.includes(tok))
}

export function isLowSignalDirName(name: string): boolean {
  return LOW_SIGNAL_DIR_NAMES.has(name.toLowerCase())
}

/** Static path priority used to rank files inside one repo under a fair-share cap. */
export function pathPriorityScore(relPath: string): number {
  const lower = relPath.toLowerCase()
  const lowDirPenalty = lower.split('/').slice(0, -1).some(isLowSignalDirName) ? -15 : 0
  return pathSignalBonus(lower) + (hasLowSignalPathToken(lower) ? -20 : 0) + lowDirPenalty
}

function hasRepoMarker(dir: string): boolean {
  return REPO_MARKERS.some(m => existsSync(join(dir, m)))
}

function listChildDirs(dir: string): { dirs: string[]; hasSourceFile: boolean } {
  const dirs: string[] = []
  let hasSourceFile = false
  let names: string[]
  try { names = readdirSync(dir).sort() } catch { return { dirs, hasSourceFile } }
  for (const name of names) {
    if (name.startsWith('.') || LAYOUT_SKIP_DIRS.has(name.toLowerCase())) continue
    const st = lstatSync(join(dir, name), { throwIfNoEntry: false })
    if (!st || st.isSymbolicLink()) continue
    if (st.isDirectory()) dirs.push(name)
    else if (st.isFile() && LAYOUT_SOURCE_EXT.some(ext => name.toLowerCase().endsWith(ext))) hasSourceFile = true
  }
  return { dirs, hasSourceFile }
}

/**
 * Detect whether `rootDir` is a parent of independent repo roots (`<owner>/<repo>` or top-level `<repo>`
 * directories carrying a repo marker) rather than a single repo / monorepo root. A root that itself carries
 * a repo marker or loose source files is always `single`.
 */
export function detectRepoLayout(rootDir: string): RepoLayout {
  const single: RepoLayout = { kind: 'single', repos: [] }
  let root: string
  try { root = realpathSync(rootDir) } catch { return single }
  if (hasRepoMarker(root)) return single
  const top = listChildDirs(root)
  if (top.hasSourceFile) return single
  const found: Array<{ relRoot: string; owner?: string; name: string }> = []
  for (const dirName of top.dirs) {
    if (found.length >= MAX_LAYOUT_REPOS) break
    const full = join(root, dirName)
    if (hasRepoMarker(full)) { found.push({ relRoot: dirName, name: dirName }); continue }
    const children = listChildDirs(full)
    if (children.hasSourceFile) continue
    if (!children.dirs.some(c => hasRepoMarker(join(full, c)))) continue
    for (const c of children.dirs) {
      if (found.length >= MAX_LAYOUT_REPOS) break
      found.push({ relRoot: `${dirName}/${c}`, owner: dirName, name: c })
    }
  }
  if (found.length === 0) return single
  const nameCounts = new Map<string, number>()
  for (const r of found) nameCounts.set(r.name.toLowerCase(), (nameCounts.get(r.name.toLowerCase()) ?? 0) + 1)
  const repos = found.map(r => ({
    ...r, key: (nameCounts.get(r.name.toLowerCase())! > 1 && r.owner ? `${r.owner}/${r.name}` : r.name).toLowerCase(),
  }))
  return { kind: 'repo_parent', repos }
}

/** Repo root containing a workspace-relative posix path (longest-prefix match), if any. */
export function repoForRelPath(layout: RepoLayout | undefined, relPath: string): RepoRoot | undefined {
  if (!layout || layout.kind !== 'repo_parent') return undefined
  let norm = relPath.trim().split('\\').join('/')
  while (norm.startsWith('./')) norm = norm.slice(2)
  let best: RepoRoot | undefined
  for (const r of layout.repos) {
    if ((norm === r.relRoot || norm.startsWith(`${r.relRoot}/`)) && (!best || r.relRoot.length > best.relRoot.length)) best = r
  }
  return best
}

/** Fair-share walk budget: per-repo cap scales down with repo count inside a bounded workspace total. */
export function multiRepoWalkBudget(repoCount: number, totalOverride?: number): FairShareWalkBudget {
  const n = Math.max(1, Math.floor(repoCount))
  const total = typeof totalOverride === 'number' && Number.isFinite(totalOverride) && totalOverride > 0
    ? Math.floor(totalOverride) : MULTI_REPO_MAX_TOTAL_WALK_FILES
  const floorPer = totalOverride !== undefined ? 1 : MULTI_REPO_MIN_PER_REPO_WALK_FILES
  const perRepo = Math.max(floorPer, Math.min(MULTI_REPO_MAX_PER_REPO_WALK_FILES, Math.floor(total / n)))
  return { perRepo, scanPerRepo: Math.min(MULTI_REPO_MAX_SCAN_PER_REPO, Math.max(perRepo, perRepo * MULTI_REPO_SCAN_FACTOR)), total }
}

/** Fair-share packing budget (file count + source chars) scaled with the number of repos holding candidates. */
export function multiRepoPackBudget(repoCount: number, baseFiles: number, baseChars: number, charsCap: number): { maxFiles: number; maxChars: number } {
  const n = Math.max(1, Math.floor(repoCount))
  if (n <= 1) return { maxFiles: baseFiles, maxChars: baseChars }
  return {
    maxFiles: Math.min(MULTI_REPO_MAX_PACKED_FILES, Math.max(baseFiles, n * MULTI_REPO_PACKED_FILES_PER_REPO)),
    maxChars: Math.min(charsCap, baseChars + (n - 1) * MULTI_REPO_SOURCE_CHARS_PER_EXTRA_REPO),
  }
}

/** Basename stems of conventional entry/bootstrap files (preferred as a repo's round-1 floor file on score ties). */
const ENTRY_FILE_STEMS: ReadonlySet<string> = new Set(['index', 'main', 'server', 'app', 'worker', 'handler', 'handlers', 'routes', 'router', 'api', 'mod', 'lib', 'cli'])
const FLOOR_SOURCE_EXT: readonly string[] = ['.ts', '.tsx', '.js', '.mjs', '.cjs', '.py', '.go']

/** Round-1 floor rank bonus for a repo's best file: conventional entry files and primary-language sources beat leaf helpers. */
export function entryFileFloorBonus(relPath: string): number {
  const lower = relPath.toLowerCase(), base = lower.slice(lower.lastIndexOf('/') + 1), dot = base.lastIndexOf('.')
  const stem = dot > 0 ? base.slice(0, dot) : base, ext = dot > 0 ? base.slice(dot) : ''
  return (ENTRY_FILE_STEMS.has(stem) ? 5 : 0) + (FLOOR_SOURCE_EXT.includes(ext) ? 2 : 0) - Math.min(4, lower.split('/').length - 1)
}

/**
 * Round-robin interleave of per-repo groups. Round 1 is a per-repo FLOOR: every group's single best item
 * (by `scoreOf`, ties broken by `floorTieBreak`, e.g. {@link entryFileFloorBonus}) is dealt first regardless of
 * sign, so a code-only repo with zero route-scored files is never starved by route-heavy siblings under a global
 * cap. The remaining items follow tiered: every repo's positive-signal items before any repo's zero/negative
 * tail. Groups are ordered by `groupPriority` (e.g. live-origin binding strength), then best item score, then key.
 */
export function interleaveFairShare<T>(
  items: readonly T[], groupOf: (item: T) => string, scoreOf: (item: T) => number,
  groupPriority?: ReadonlyMap<string, number>, floorTieBreak?: (item: T) => number,
): T[] {
  const groups = new Map<string, T[]>()
  for (const it of items) { const k = groupOf(it); const arr = groups.get(k); if (arr) arr.push(it); else groups.set(k, [it]) }
  if (groups.size <= 1) return [...items]
  const ordered = [...groups.entries()]
    .map(([key, arr]) => ({ key, arr, top: arr.reduce((m, it) => Math.max(m, scoreOf(it)), -Infinity), prio: groupPriority?.get(key) ?? 0 }))
    .sort((a, b) => b.prio - a.prio || b.top - a.top || lowerCmp(a.key, b.key))
  const out: T[] = [], floorIdx = ordered.map(g => {
    let bestIdx = 0
    for (let i = 1; i < g.arr.length; i += 1) {
      const it = g.arr[i]!, best = g.arr[bestIdx]!, d = scoreOf(it) - scoreOf(best)
      if (d > 0 || (d === 0 && floorTieBreak !== undefined && floorTieBreak(it) > floorTieBreak(best))) bestIdx = i
    }
    out.push(g.arr[bestIdx]!)
    return bestIdx
  })
  for (const tier of [(s: number) => s > 0, (s: number) => s <= 0]) {
    const queues = ordered.map((g, gi) => g.arr.filter((it, i) => i !== floorIdx[gi] && tier(scoreOf(it))))
    for (let round = 0; queues.some(q => round < q.length); round += 1) for (const q of queues) if (round < q.length) out.push(q[round]!)
  }
  return out
}

/** Case-insensitive hostname occurrence with label boundaries (so `x.example.test` never matches `ax.example.test`). */
function mentionsHost(lowerText: string, host: string): boolean {
  const isLabelCh = (ch: string | undefined): boolean => ch !== undefined && ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '-')
  for (let idx = lowerText.indexOf(host); idx >= 0; idx = lowerText.indexOf(host, idx + 1)) {
    const before = lowerText[idx - 1], after = lowerText[idx + host.length]
    if (isLabelCh(before) || before === '.') continue
    if (isLabelCh(after) || (after === '.' && isLabelCh(lowerText[idx + host.length + 1]))) continue
    return true
  }
  return false
}

function readSmallText(path: string): string | undefined {
  try {
    const st = lstatSync(path, { throwIfNoEntry: false })
    if (!st || !st.isFile() || st.size === 0 || st.size > MAX_CONFIG_FILE_BYTES) return undefined
    return readFileSync(path, 'utf8').toLowerCase()
  } catch { return undefined }
}

function repoTokens(repo: RepoRoot, shared: ReadonlySet<string>): { core: string[]; full: string[] } {
  const full = splitTokens(repo.name), owner = new Set(splitTokens(repo.owner ?? ''))
  const core = full.filter(t => !owner.has(t) && !shared.has(t))
  const ownerFree = full.filter(t => !owner.has(t))
  return { core: core.length > 0 ? core : ownerFree.length > 0 ? ownerFree : full, full }
}


export interface WorkspaceAuditApp {
  /** Service key of the owning repo (`RepoRoot.key`, or the lowercase root dir name for a single repo). */
  readonly repoKey: string
  /** Workspace-relative posix app root (`''` when the workspace root is itself a single-app repo). */
  readonly relRoot: string
  readonly unit: WorkspaceAppUnit
}

export interface WorkspaceAuditMatrix {
  readonly apps: readonly WorkspaceAuditApp[]
  readonly matrices: readonly StaticRouteMatrix[]
  readonly routes: readonly StaticRouteEntry[]
  readonly anomalies: readonly SiblingGuardAnomaly[]
  /** App ids whose per-app walk hit its safety ceiling. */
  readonly truncatedApps: readonly string[]
  /** Apps skipped or shortened because the whole-workspace ceiling was reached. */
  readonly workspaceTruncated: boolean
}

export interface WorkspaceAuditOptions {
  readonly layout?: RepoLayout
  /** Restrict to these repo keys (default: every repo). */
  readonly repoKeys?: ReadonlySet<string>
  readonly maxFilesPerApp?: number
  readonly maxBytesPerApp?: number
  readonly maxTotalFiles?: number
  /** Skip pure `library` workspace units (default false: every unit is indexed). */
  readonly skipLibraries?: boolean
}

const joinRel = (a: string, b: string): string => (a ? (b ? `${a}/${b}` : a) : b)

/**
 * Split every repo in the workspace into monorepo app units and build each unit's full static
 * route x middleware x auth x sink matrix plus its sibling-guard anomalies. Works for both `single`
 * (the workspace root is one repo, possibly a monorepo) and `repo_parent` layouts.
 */
export function buildWorkspaceAuditMatrix(rootDir: string, opts: WorkspaceAuditOptions = {}): WorkspaceAuditMatrix {
  let root: string
  try { root = realpathSync(rootDir) } catch { return { apps: [], matrices: [], routes: [], anomalies: [], truncatedApps: [], workspaceTruncated: false } }
  const layout = opts.layout ?? detectRepoLayout(root)
  const repos: Array<{ key: string; relRoot: string; name: string }> = layout.kind === 'repo_parent'
    ? layout.repos.map(r => ({ key: r.key, relRoot: r.relRoot, name: r.name }))
    : [{ key: basename(root).toLowerCase(), relRoot: '', name: basename(root) }]
  const apps: WorkspaceAuditApp[] = [], matrices: StaticRouteMatrix[] = [], truncatedApps: string[] = []
  let remaining = Math.max(1, Math.floor(opts.maxTotalFiles ?? MAX_WORKSPACE_AUDIT_FILES)), workspaceTruncated = false
  for (const repo of repos) {
    if (opts.repoKeys && !opts.repoKeys.has(repo.key)) continue
    const detection = detectWorkspaceApps(join(root, repo.relRoot), repo.name)
    workspaceTruncated ||= detection.truncated
    const unitRoots = detection.apps.map(a => a.absRoot)
    for (const unit of detection.apps) {
      if (opts.skipLibraries && unit.surfaceKind === 'library') continue
      if (remaining <= 0) { workspaceTruncated = true; break }
      const relRoot = joinRel(repo.relRoot, unit.relRoot)
      const nested = unitRoots.filter(r => r !== unit.absRoot && r.startsWith(`${unit.absRoot}/`))
      const m = buildStaticRouteMatrix(unit, {
        pathPrefix: relRoot, skipAbsDirs: nested, maxFiles: Math.min(remaining, opts.maxFilesPerApp ?? Number.POSITIVE_INFINITY),
        ...(opts.maxBytesPerApp !== undefined ? { maxBytes: opts.maxBytesPerApp } : {}),
      })
      remaining -= m.telemetry.filesScanned
      if (m.telemetry.truncated) truncatedApps.push(unit.appId)
      apps.push({ repoKey: repo.key, relRoot, unit })
      matrices.push(m)
    }
  }
  return {
    apps, matrices, routes: matrices.flatMap(m => m.routes), anomalies: matrices.flatMap(m => m.anomalies), truncatedApps, workspaceTruncated,
  }
}

/** Static route paths per repo key from the workspace audit matrix (fallback when the caller supplied none). */
function staticRoutePathsByRepo(root: string, layout: RepoLayout, repoKeys: ReadonlySet<string>): Map<string, string[]> {
  const out = new Map<string, string[]>()
  if (repoKeys.size === 0) return out
  const audit = buildWorkspaceAuditMatrix(root, {
    layout, repoKeys, skipLibraries: true, maxFilesPerApp: CORRELATION_MATRIX_FILES_PER_APP, maxTotalFiles: CORRELATION_MATRIX_TOTAL_FILES,
  })
  audit.matrices.forEach((m, i) => {
    const key = audit.apps[i]!.repoKey
    const paths = m.routes.filter(r => r.path.startsWith('/')).map(r => r.path)
    if (paths.length > 0) out.set(key, [...(out.get(key) ?? []), ...paths])
  })
  return out
}

/** Hostnames declared by a repo's nested monorepo app configs (`apps/<x>/wrangler.toml`, `vercel.json`, ...). */
function nestedAppConfigHosts(repoDir: string, repoName: string): Array<{ host: string; source: string }> {
  const out: Array<{ host: string; source: string }> = []
  for (const app of detectWorkspaceApps(repoDir, repoName).apps) {
    if (!app.relRoot) continue
    for (const h of app.originHints) {
      if (h.kind !== 'origin' && h.kind !== 'hostname') continue
      let host = h.value
      if (h.kind === 'origin') { try { host = new URL(h.value).hostname } catch { continue } }
      out.push({ host: host.toLowerCase(), source: `${app.relRoot}/${h.source}` })
    }
  }
  return out
}

/**
 * Correlate each repo in a `repo_parent` layout with its best-matching live origin(s) from generic
 * signals only. Returns bindings for repos whose best origin clears the minimum evidence score.
 */
export function correlateRepoOrigins(input: RepoOriginCorrelationInput): RepoOriginBinding[] {
  if (input.layout.kind !== 'repo_parent' || input.layout.repos.length === 0) return []
  const shapes = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]
    .map(hostShape).filter((s): s is HostShape => s !== null)
  if (shapes.length === 0) return []
  let root: string
  try { root = realpathSync(input.rootDir) } catch { return [] }
  const livePathsByOrigin = new Map<string, Set<string>>()
  for (const r of input.liveRoutes ?? []) {
    const o = r.origin.trim().toLowerCase(), p = canonicalRoutePath(r.pathTemplate)
    if (p === '/') continue
    const set = livePathsByOrigin.get(o) ?? new Set<string>(); set.add(p); livePathsByOrigin.set(o, set)
  }
  // Lazily build static route paths (full AST matrix, bounded) for repos the caller gave no route paths for.
  let staticCache: Map<string, string[]> | undefined
  const staticPaths = (): Map<string, string[]> => {
    if (staticCache) return staticCache
    const missing = livePathsByOrigin.size === 0 ? [] : input.layout.repos.filter(r => (input.repoRoutePaths?.get(r.key) ?? []).length === 0).map(r => r.key)
    staticCache = staticRoutePathsByRepo(root, input.layout, new Set(missing))
    return staticCache
  }
  const scored: RankedRepoScores[] = []
  const shared = sharedNameTokens(input.layout.repos.map(r => r.name))
  for (const repo of input.layout.repos) {
    const scores = new Map<string, { score: number; signals: string[]; config: number }>(shapes.map(s => [s.origin, { score: 0, signals: [], config: 0 }]))
    const { core, full } = repoTokens(repo, shared)
    for (const shape of shapes) {
      if (!shape.matchable) continue
      const entry = scores.get(shape.origin)!
      if (shape.subTokens.length === 0) {
        if (shape.domainLabel && full.length > 0 && full.every(t => t === shape.domainLabel)) { entry.score += 3; entry.signals.push(`apex:${shape.domainLabel}`) }
        else if (core.some(t => FRONT_DOOR_TOKENS.has(t))) { entry.score += MIN_BINDING_SCORE; entry.signals.push('apex:front-door') }
        continue
      }
      let tokScore = 0
      for (const st of shape.subTokens) tokScore += Math.max(0, ...core.map(rt => tokenPairScore(rt, st)))
      if (tokScore > 0) { entry.score += tokScore; entry.signals.push(`subdomain:${shape.subTokens.join('-')}`) }
    }
    const repoDir = join(root, repo.relRoot)
    for (const [files, weight, label] of [[CONFIG_FILES, 10, 'config'], [README_FILES, 5, 'readme'], [ENV_TEMPLATE_FILES, ENV_TEMPLATE_CONFIG_WEIGHT, 'env-template']] as const) {
      for (const f of files) {
        const text = readSmallText(join(repoDir, f))
        if (!text) continue
        const hits = shapes.filter(s => s.matchable && mentionsHost(text, s.host))
        for (const s of hits) {
          const entry = scores.get(s.origin)!, add = Math.min(weight / hits.length, MAX_CONFIG_SCORE_PER_ORIGIN - entry.config)
          if (add <= 0) continue
          entry.config += add; entry.score += add; entry.signals.push(`${label}:${f}`)
        }
      }
    }
    const appHosts = nestedAppConfigHosts(repoDir, repo.name)
    for (const s of shapes) {
      if (!s.matchable) continue
      const hit = appHosts.find(a => a.host === s.host)
      if (!hit) continue
      const entry = scores.get(s.origin)!, add = Math.min(10, MAX_CONFIG_SCORE_PER_ORIGIN - entry.config)
      if (add <= 0) continue
      entry.config += add; entry.score += add; entry.signals.push(`app-config:${hit.source}`)
    }
    const suppliedPaths = input.repoRoutePaths?.get(repo.key) ?? []
    const repoPaths = new Set((suppliedPaths.length > 0 ? suppliedPaths : staticPaths().get(repo.key) ?? []).map(canonicalRoutePath).filter(p => p !== '/'))
    if (repoPaths.size > 0) {
      for (const [origin, live] of livePathsByOrigin) {
        const entry = scores.get(origin)
        if (!entry) continue
        let overlap = 0
        for (const p of repoPaths) if (live.has(p)) overlap += 1
        if (overlap > 0) { entry.score += Math.min(8, overlap * 2); entry.signals.push(`routes:${overlap}`) }
      }
    }
    scored.push({ repo, ranked: [...scores.entries()].sort((a, b) => b[1].score - a[1].score || lowerCmp(a[0], b[0])) })
  }
  return bindTwoPass(scored, shapes.length)
}

type RankedRepoScores = { readonly repo: RepoRoot; readonly ranked: ReadonlyArray<readonly [string, { readonly score: number; readonly signals: readonly string[] }]> }

function toBinding(repo: RepoRoot, winners: RankedRepoScores['ranked']): RepoOriginBinding {
  return {
    repoKey: repo.key, relRoot: repo.relRoot, origins: winners.map(([o]) => o), score: Math.round((winners[0]?.[1].score ?? 0) * 10) / 10,
    signals: [...new Set(winners.flatMap(([, v]) => v.signals))].slice(0, 6),
  }
}

/** CA-W1 two-pass bipartite preference (see {@link STRONG_BINDING_SCORE}); output keeps the layout's repo order. */
function bindTwoPass(scored: readonly RankedRepoScores[], originCount: number): RepoOriginBinding[] {
  const byRepo = new Map<string, RepoOriginBinding>()
  const claims = new Map<string, number>()
  for (const { repo, ranked } of scored) {
    const best = ranked[0]?.[1].score ?? 0
    if (best < STRONG_BINDING_SCORE) continue
    const binding = toBinding(repo, ranked.filter(([, v]) => v.score === best))
    byRepo.set(repo.key, binding)
    if (binding.origins.length === 1) claims.set(binding.origins[0]!, (claims.get(binding.origins[0]!) ?? 0) + 1)
  }
  const uniquelyClaimed = new Set([...claims].filter(([, n]) => n === 1).map(([o]) => o))
  for (const { repo, ranked } of scored) {
    if (byRepo.has(repo.key)) continue
    const open = ranked.filter(([o]) => !uniquelyClaimed.has(o)), useOpen = (open[0]?.[1].score ?? 0) >= WEAK_BINDING_SCORE
    // Sharing an already-claimed origin needs the legacy floor; a weak stem match only ever binds an unclaimed origin.
    const pool = useOpen ? open : ranked, best = pool[0]?.[1].score ?? 0
    if (best < (useOpen ? WEAK_BINDING_SCORE : MIN_BINDING_SCORE)) continue
    const winners = pool.filter(([, v]) => v.score === best)
    // Below the legacy floor only a unique winner binds; an all-origin tie never discriminates at any score.
    if ((best < MIN_BINDING_SCORE && winners.length > 1) || (originCount > 1 && winners.length >= originCount)) continue
    byRepo.set(repo.key, toBinding(repo, winners))
  }
  return scored.map(s => byRepo.get(s.repo.key)).filter((b): b is RepoOriginBinding => b !== undefined)
}

type ScaLeadRef = { readonly packageName: string; readonly advisoryId?: string; readonly file: string; readonly relatedFiles?: readonly string[] }
type ScaBackfillable = { readonly evidenceSource?: string; readonly packageName?: string; readonly advisoryId?: string; readonly file?: string; readonly summary: string; readonly detail?: string }

/**
 * CA-W1: backfill `packageName` / `advisoryId` on LLM `sca_config` hypotheses from the app unit's own SCA leads so
 * `verify_corroborated` always gets exact args. Narrowing: declared package, else package / advisory id named in the
 * hypothesis text, else the cited file, else the unit's sole lead. A field is filled only when the narrowed set agrees on it.
 */
export function backfillScaLeadMetadata<H extends ScaBackfillable>(hyps: readonly H[], leads: readonly ScaLeadRef[]): H[] {
  if (leads.length === 0) return [...hyps]
  return hyps.map(h => {
    if (h.evidenceSource !== 'sca_config' || (h.packageName && h.advisoryId)) return h
    const text = `${h.summary} ${h.detail ?? ''}`.toLowerCase(), declared = h.packageName?.trim().toLowerCase()
    const narrow = (pred: (l: ScaLeadRef) => boolean, pool: readonly ScaLeadRef[]): readonly ScaLeadRef[] => { const hit = pool.filter(pred); return hit.length > 0 ? hit : pool }
    let pool: readonly ScaLeadRef[] = declared ? leads.filter(l => l.packageName.toLowerCase() === declared) : leads.filter(l => text.includes(l.packageName.toLowerCase()))
    if (pool.length === 0 && !declared && h.file) pool = leads.filter(l => l.file === h.file || (l.relatedFiles ?? []).includes(h.file!))
    if (pool.length === 0 && !declared && leads.length === 1) pool = leads
    if (pool.length === 0) return h
    pool = narrow(l => !!l.advisoryId && text.includes(l.advisoryId.toLowerCase()), pool)
    const pkgs = new Set(pool.map(l => l.packageName)), advs = new Set(pool.map(l => l.advisoryId ?? ''))
    const packageName = h.packageName ?? (pkgs.size === 1 ? [...pkgs][0] : undefined)
    const advisoryId = h.advisoryId ?? (advs.size === 1 && [...advs][0] ? [...advs][0] : undefined)
    return { ...h, ...(packageName ? { packageName } : {}), ...(advisoryId ? { advisoryId } : {}) }
  })
}
