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
import { normalizePathTemplate } from './negative-knowledge.ts'
import { buildStaticRouteMatrix, type StaticRouteEntry, type StaticRouteMatrix } from './static-route-matrix.ts'
import type { SiblingGuardAnomaly } from './sibling-guard-diff.ts'
import { detectWorkspaceApps, type WorkspaceAppUnit } from './workspace-apps.ts'

export type { StaticRouteEntry, StaticRouteMatrix, StaticRouteKind, StaticSinkTag, StaticGuardRef, StaticAuthCall, StaticSinkHit, StaticConfigSignal } from './static-route-matrix.ts'
export type { SiblingGuardAnomaly, SiblingGuardAnomalyType, SuggestedAuthState } from './sibling-guard-diff.ts'
export type { WorkspaceAppUnit, WorkspaceDetection, WorkspaceFramework, WorkspaceSurfaceKind } from './workspace-apps.ts'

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
  'docker-compose.yml', 'docker-compose.yaml', 'serverless.yml', '.env.example', '.env.sample', 'site.config.ts', 'src/config.ts',
]
const README_FILES: readonly string[] = ['README.md', 'readme.md', 'Readme.md', 'README']
const IGNORED_HOST_TOKENS: ReadonlySet<string> = new Set(['www', 'com', 'net', 'org', 'io'])
/** Generic name tokens of a public front-door app (served at the apex / `www` host rather than a named subdomain). */
const FRONT_DOOR_TOKENS: ReadonlySet<string> = new Set(['landing', 'marketing', 'web', 'www', 'site', 'website', 'homepage', 'home', 'frontend'])
/** Minimum per-app origin evidence (an exact / stem subdomain token, a front-door apex match, or a config / basePath hit). */
const MIN_APP_BINDING_SCORE = 2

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

function splitTokens(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of raw.toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) cur += ch
    else if (cur) { out.push(cur); cur = '' }
  }
  if (cur) out.push(cur)
  return out
}

function isSubsequence(short: string, long: string): boolean {
  let j = 0
  for (let i = 0; i < long.length && j < short.length; i += 1) if (long[i] === short[j]) j += 1
  return j === short.length
}

/** Score one repo token against one host token: exact (3), prefix stem (2), same-initial abbreviation (1). */
function tokenPairScore(a: string, b: string): number {
  if (a === b) return a.length >= 3 ? 3 : /\d/.test(a) ? 1 : 0
  const [short, long] = a.length <= b.length ? [a, b] : [b, a]
  if (short.length >= 4 && long.startsWith(short)) return 2
  if (short.length >= 3 && short[0] === long[0] && long.length <= short.length * 3 && isSubsequence(short, long)) return 1
  return 0
}

interface HostShape { readonly origin: string; readonly host: string; readonly subTokens: readonly string[]; readonly domainLabel?: string; readonly matchable: boolean }

function hostShape(origin: string): HostShape | null {
  let host: string
  try { host = new URL(origin).hostname.toLowerCase() } catch { return null }
  const isIp = host.split('.').every(p => p.length > 0 && [...p].every(ch => ch >= '0' && ch <= '9')) || host.includes(':')
  const labels = host.split('.').filter(Boolean)
  if (isIp || labels.length < 2) return { origin, host, subTokens: [], matchable: false }
  const subTokens = labels.slice(0, -2).flatMap(splitTokens).filter(t => !IGNORED_HOST_TOKENS.has(t))
  return { origin, host, subTokens, domainLabel: labels[labels.length - 2], matchable: true }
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

/** Route path with every param segment (`:id`, `{id}`, `<id>`, `[id]`, `*`) collapsed so static and live templates compare equal. */
function canonicalRoutePath(raw: string): string {
  return normalizePathTemplate(raw).split('/').map(seg => {
    const s = seg.trim()
    const isParam = s.startsWith(':') || s === '*' || (s.length > 2 && ((s[0] === '{' && s.endsWith('}')) || (s[0] === '<' && s.endsWith('>')) || (s[0] === '[' && s.endsWith(']'))))
    return isParam ? ':p' : s.toLowerCase()
  }).join('/')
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

/**
 * Name tokens shared by >= 2 and >= half of >= 3 peer names — org / product prefixes such as `<org>-api`, `<org>-web`
 * that say nothing about which host serves an app. Callers fall back to the full token list when stripping empties it.
 */
export function sharedNameTokens(names: readonly string[]): Set<string> {
  const distinct = [...new Set(names.map(n => n.toLowerCase()))]
  if (distinct.length < 3) return new Set()
  const counts = new Map<string, number>()
  for (const n of distinct) for (const t of new Set(splitTokens(n))) counts.set(t, (counts.get(t) ?? 0) + 1)
  return new Set([...counts].filter(([, c]) => c >= 2 && c * 2 >= distinct.length).map(([t]) => t))
}

export interface AppOriginMatchInput {
  /** App / repo name (`llm-engine`, `apps/hub` -> `hub`). */
  readonly name: string
  readonly allowedOrigins: readonly string[]
  /** Tokens to ignore (see {@link sharedNameTokens}). */
  readonly sharedTokens?: ReadonlySet<string>
  /** Hostnames declared by the app's own deploy config (`wrangler.toml` routes, `vercel.json` aliases, ...). */
  readonly hostHints?: readonly string[]
  /** `basePath` values from `next.config.*` / deploy config (`/hub`). */
  readonly basePaths?: readonly string[]
  readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
}

export interface AppOriginMatch { readonly origins: readonly string[]; readonly score: number; readonly signals: readonly string[] }

/**
 * Best in-scope origin(s) for one app from generic signals only: config-declared hostnames (10), a `basePath` served
 * by an origin's live routes (6), subdomain token overlap (exact 3 / stem 2 / abbreviation 1 per host token), a
 * front-door name (`landing`, `web`, ...) on the apex / `www` host (2), and an app token as an origin's first live path
 * segment (2). Returns `null` below {@link MIN_APP_BINDING_SCORE} or when every origin ties (no discrimination).
 */
export function matchAppToOrigins(input: AppOriginMatchInput): AppOriginMatch | null {
  const shapes = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]
    .map(hostShape).filter((sh): sh is HostShape => sh !== null && sh.matchable)
  if (shapes.length === 0) return null
  const full = splitTokens(input.name), stripped = full.filter(t => !(input.sharedTokens?.has(t) ?? false))
  const core = stripped.length > 0 ? stripped : full
  const hostHints = new Set((input.hostHints ?? []).map(h => h.trim().toLowerCase()).filter(Boolean))
  const basePaths = (input.basePaths ?? []).map(b => canonicalRoutePath(b)).filter(b => b.length > 1 && b.startsWith('/'))
  const livePaths = new Map<string, string[]>()
  for (const r of input.liveRoutes ?? []) {
    const o = r.origin.trim().toLowerCase()
    livePaths.set(o, [...(livePaths.get(o) ?? []), canonicalRoutePath(r.pathTemplate)])
  }
  const scored = shapes.map(shape => {
    let score = 0
    const signals: string[] = []
    if (hostHints.has(shape.host)) { score += 10; signals.push(`config-host:${shape.host}`) }
    const paths = livePaths.get(shape.origin) ?? []
    const bp = basePaths.find(b => paths.some(p => p === b || p.startsWith(`${b}/`)))
    if (bp) { score += 6; signals.push(`base-path:${bp}`) }
    if (shape.subTokens.length > 0) {
      let tok = 0
      for (const st of shape.subTokens) tok += Math.max(0, ...core.map(t => tokenPairScore(t, st)))
      if (tok > 0) { score += tok; signals.push(`subdomain:${shape.subTokens.join('-')}`) }
    } else if (core.some(t => FRONT_DOOR_TOKENS.has(t)) || (shape.domainLabel !== undefined && core.every(t => t === shape.domainLabel))) {
      score += 2; signals.push('apex:front-door')
    }
    const seg = core.find(t => t.length >= 3 && paths.some(p => p === `/${t}` || p.startsWith(`/${t}/`)))
    if (seg) { score += 2; signals.push(`path-segment:/${seg}`) }
    return { origin: shape.origin, score, signals }
  }).sort((a, b) => b.score - a.score || lowerCmp(a.origin, b.origin))
  const best = scored[0]!.score
  if (best < MIN_APP_BINDING_SCORE) return null
  const winners = scored.filter(x => x.score === best)
  if (winners.length > 1 && winners.length >= shapes.length) return null
  return { origins: winners.map(w => w.origin), score: best, signals: [...new Set(winners.flatMap(w => w.signals))].slice(0, 6) }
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
  const bindings: RepoOriginBinding[] = []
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
    for (const [files, weight, label] of [[CONFIG_FILES, 10, 'config'], [README_FILES, 5, 'readme']] as const) {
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
    const ranked = [...scores.entries()].sort((a, b) => b[1].score - a[1].score || lowerCmp(a[0], b[0]))
    const best = ranked[0]?.[1].score ?? 0
    if (best < MIN_BINDING_SCORE) continue
    const winners = ranked.filter(([, v]) => v.score === best)
    bindings.push({
      repoKey: repo.key, relRoot: repo.relRoot, origins: winners.map(([o]) => o), score: Math.round(best * 10) / 10,
      signals: [...new Set(winners.flatMap(([, v]) => v.signals))].slice(0, 6),
    })
  }
  return bindings
}
