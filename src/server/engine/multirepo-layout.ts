/**
 * Multi-repo white-box workspace layout (`<owner>/<repo>/...` parent dirs produced when a project links
 * several GitHub repos). Shared by the session static route projection (`static-route-projection.ts`) and
 * `auth-xray.ts` so every white-box consumer agrees on: (1) which directories are independent repo roots, (2) a
 * distinct per-repo service key (never collapsing every repo under its `<owner>`), (3) fair-share per-repo walk /
 * pack budgets so no alphabetically-early repo starves the rest, and (4) the workspace audit matrix (per-app static
 * route x auth x sink matrices). Deployed-app scoping lives in `discovery/workspace-scope.ts`. Zero hardcoded app or
 * domain names; no network; no code execution.
 */
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs'
import { basename, join } from 'node:path'
import {
  bindUnmappedServicesByName, matchAppToOrigins, sharedNameTokens,
  type AppOriginMatch, type AppOriginMatchInput, type NamedServiceOriginMapping,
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

export interface FairShareWalkBudget { readonly perRepo: number; readonly scanPerRepo: number; readonly total: number }

// Multi-repo ceilings (bounded for OOM / wall-clock; scaled by repo count, never below a per-repo floor).
const MULTI_REPO_MAX_TOTAL_WALK_FILES = 1_600, MULTI_REPO_MAX_PER_REPO_WALK_FILES = 250, MULTI_REPO_MIN_PER_REPO_WALK_FILES = 8
const MULTI_REPO_SCAN_FACTOR = 4, MULTI_REPO_MAX_SCAN_PER_REPO = 1_000
const MAX_LAYOUT_REPOS = 256
// Workspace audit matrix ceiling: whole-workspace file budget (OOM / wall-clock).
const MAX_WORKSPACE_AUDIT_FILES = 24_000

const REPO_MARKERS: readonly string[] = [
  '.git', 'package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'setup.py', 'Pipfile', 'Cargo.toml', 'Gemfile',
  'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'deno.json', 'deno.jsonc', 'mix.exs',
]
const LAYOUT_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', 'dist', 'build', 'out', 'target', 'vendor', 'coverage', '__pycache__', 'venv',
])
const LAYOUT_SOURCE_EXT: readonly string[] = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs', '.php', '.cs']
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
