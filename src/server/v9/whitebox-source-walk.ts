/**
 * `realpathSync(repoDir)`-jailed source collection for the V9-C1 white-box planner. Single-repo roots keep
 * the original bounded BFS (`MAX_WALK_FILES`); multi-repo `<owner>/<repo>` parents (`multirepo-layout.ts`)
 * and multi-app workspaces (`SourceWalkHints.appRoots`, e.g. Turborepo `apps/*` units) are walked per root
 * under a fair-share cap (low-signal asset/docs/template dirs deferred, best-scoring files kept) so no
 * alphabetically-early repo/app can starve the rest, plus a bounded residual walk for loose directories.
 * Smart priority: static-matrix / sibling-guard / SCA lead files (`SourceWalkHints.priority`), Next.js
 * `"use server"` actions, upload/webhook/billing/OAuth/CMS-collection/migration paths, agent skill `.md`
 * files and security-rule configs rank above boilerplate.
 */
import { closeSync, lstatSync, openSync, readdirSync, readSync, realpathSync, statSync } from 'node:fs'
import { basename, extname, join, relative, sep } from 'node:path'
import type { AuthXRayReport } from './auth-xray.ts'
import { hasLowSignalPathToken, isLowSignalDirName, multiRepoWalkBudget, pathSignalBonus, type RepoLayout } from './multirepo-layout.ts'

export interface CandidateFile { readonly relPath: string; readonly fullPath: string; readonly score: number; readonly focusLines: readonly number[] }
export interface SourceWalkResult { readonly files: CandidateFile[]; readonly truncated: boolean; readonly reposWalked: number }
/** Extra priority for one workspace-relative file (static route matrix, sibling-guard anomaly, SCA x config lead). */
export interface LeadFilePriority { readonly score: number; readonly lines: readonly number[] }
export interface SourceWalkHints {
  /** Workspace-relative App Unit roots; >= 2 roots switch to per-app fair-share walking. */
  readonly appRoots?: readonly string[]
  /** Workspace-relative file -> lead priority (merged with the auth X-ray priority index). */
  readonly priority?: ReadonlyMap<string, LeadFilePriority>
}

export interface AppUnitWalkOptions {
  readonly authXRay?: AuthXRayReport | null
  readonly priority?: ReadonlyMap<string, LeadFilePriority>
  /** Nested workspace-relative App Unit roots to skip while walking a parent root. */
  readonly skipAppRoots?: readonly string[]
  /** Max candidate files returned for this App Unit (default 120, bounded [1, 400]). */
  readonly maxFiles?: number
  /** Max files scanned before truncation (default max(maxFiles * 4, 400), bounded [maxFiles, 1600]). */
  readonly scanCap?: number
}

export interface AppUnitWalkResult {
  readonly files: CandidateFile[]
  readonly truncated: boolean
  readonly totalFound: number
}

const MAX_FILE_BYTES = 160 * 1024, MAX_WALK_FILES = 400
const EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.cache', 'vendor', '__pycache__',
  'tests', 'test', '__tests__', 'spec', 'specs', 'fixtures', 'docs', '.venv', 'venv', 'target', 'out',
])
const SOURCE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs', '.php', '.cs', '.sql', '.graphql', '.gql', '.prisma',
])
const SKIP_BASENAMES: ReadonlySet<string> = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'poetry.lock', 'cargo.lock', 'gemfile.lock', 'go.sum', 'composer.lock',
])
const SKIP_SUFFIXES: readonly string[] = [
  '.test.ts', '.test.tsx', '.test.js', '.test.jsx', '.spec.ts', '.spec.tsx', '.spec.js', '.spec.jsx', '_test.go', '_test.py', '_spec.rb',
  '.d.ts', '.min.js', '.map', '.styles.ts', '.styles.tsx', '.css.ts', '.types.ts',
]

/** High-signal white-box path tokens beyond `pathSignalBonus` (scored on the path relative to the walk root, never the repo name). */
const WB_PATH_TOKENS: Readonly<Record<string, number>> = {
  upload: 12, oauth: 14, callback: 10, payment: 10, checkout: 10, stripe: 10, invite: 10, tenant: 8, session: 8, token: 8,
  admin: 10, actions: 12, collections: 12, migrations: 16, trpc: 10, graphql: 10, resolver: 10, signed: 8, storage: 6, rules: 6,
}
const SKILL_DIR_SEGMENTS: ReadonlySet<string> = new Set(['skills', 'prompts', 'agents', '.claude', '.cursor', 'tools'])
const SKILL_BASENAMES: ReadonlySet<string> = new Set(['skill.md', 'agents.md', 'claude.md'])
const SECURITY_CONFIG_BASENAMES: ReadonlySet<string> = new Set([
  'firestore.rules', 'storage.rules', 'database.rules.json', 'vercel.json', 'netlify.toml', 'wrangler.toml', 'serverless.yml', 'serverless.yaml',
])
const SERVER_ACTION_SNIFF_EXT: ReadonlySet<string> = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs'])
const SERVER_ACTION_SNIFF_BYTES = 512

const isInsideRoot = (root: string, candidate: string): boolean => candidate === root || candidate.startsWith(`${root}${sep}`)
const toPosixRel = (root: string, full: string): string => { const r = relative(root, full); return sep === '/' ? r : r.split(sep).join('/') }
const normRel = (raw: string): string => { let s = raw.trim().split('\\').join('/'); while (s.startsWith('./')) s = s.slice(2); return s }
const byScore = (a: CandidateFile, b: CandidateFile): number =>
  b.score - a.score || a.relPath.length - b.relPath.length || (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0)

/** Agent skill / prompt markdown (tool-using agents): `skills/*.md`, `.claude/**.md`, `SKILL.md`, `AGENTS.md`, ... */
function isAgentSkillFile(lower: string): boolean {
  if (extname(lower) !== '.md') return false
  return SKILL_BASENAMES.has(basename(lower)) || lower.split('/').slice(0, -1).some(seg => SKILL_DIR_SEGMENTS.has(seg))
}

function isSecurityConfigFile(lower: string): boolean {
  return SECURITY_CONFIG_BASENAMES.has(basename(lower)) || extname(lower) === '.rules'
}

function isApplicationSourceFile(relPath: string): boolean {
  const lower = relPath.toLowerCase()
  if (isAgentSkillFile(lower) || isSecurityConfigFile(lower)) return true
  return !SKIP_BASENAMES.has(basename(lower)) && !SKIP_SUFFIXES.some(sfx => lower.endsWith(sfx)) && SOURCE_EXTENSIONS.has(extname(lower))
}

/** True when a JS/TS module opens with a Next.js / React `"use server"` directive (bounded 512-byte head read). */
export function hasServerActionDirective(fullPath: string): boolean {
  if (!SERVER_ACTION_SNIFF_EXT.has(extname(fullPath).toLowerCase())) return false
  let fd: number | undefined
  try {
    fd = openSync(fullPath, 'r')
    const buf = Buffer.alloc(SERVER_ACTION_SNIFF_BYTES)
    const head = buf.subarray(0, readSync(fd, buf, 0, SERVER_ACTION_SNIFF_BYTES, 0)).toString('utf8')
    for (const raw of head.split('\n')) {
      const line = raw.trim()
      if (line.length === 0 || line.startsWith('//')) continue
      return line.startsWith("'use server'") || line.startsWith('"use server"')
    }
    return false
  } catch { return false } finally { if (fd !== undefined) try { closeSync(fd) } catch { /* ignore */ } }
}

/** White-box priority bonus on the path relative to the walk root (agent skills, security configs, high-signal tokens). */
function whiteBoxPathBonus(lowerRelToWalkRoot: string): number {
  if (isAgentSkillFile(lowerRelToWalkRoot)) return 18
  if (isSecurityConfigFile(lowerRelToWalkRoot)) return 14
  let bonus = 0
  for (const [tok, w] of Object.entries(WB_PATH_TOKENS)) if (lowerRelToWalkRoot.includes(tok)) bonus += w
  return Math.min(40, bonus)
}

function buildXRayPriorityIndex(authXRay?: AuthXRayReport | null, leads?: ReadonlyMap<string, LeadFilePriority>): { scores: Map<string, number>; lines: Map<string, Set<number>> } {
  const scores = new Map<string, number>(), lines = new Map<string, Set<number>>()
  const bump = (rawFile: string, weight: number, line?: number): void => {
    const file = normRel(rawFile)
    if (!file) return
    scores.set(file, (scores.get(file) ?? 0) + weight)
    if (typeof line === 'number' && Number.isFinite(line) && line > 0) {
      let set = lines.get(file); if (!set) { set = new Set(); lines.set(file, set) }
      set.add(Math.floor(line))
    }
  }
  for (const [file, lead] of leads ?? []) {
    bump(file, Math.max(0, Math.min(400, lead.score)))
    for (const ln of lead.lines.slice(0, 12)) bump(file, 0, ln)
  }
  if (!authXRay) return { scores, lines }
  for (const a of authXRay.asymmetries) bump(a.file, a.severity === 'high' ? 140 : 100, a.line)
  for (const edge of authXRay.secretEdges) {
    const w = edge.crossService ? 90 : 40
    for (const f of edge.files) bump(f, w)
    for (const ep of [...edge.producers, ...edge.consumers]) bump(ep.file, w, ep.line)
  }
  const routeHits = new Map<string, number>()
  for (const r of authXRay.routes) {
    const file = normRel(r.file), count = routeHits.get(file) ?? 0
    if (count < 6) { routeHits.set(file, count + 1); bump(file, r.methodFamily === 'write' ? 35 : 20, r.line) }
    else if (r.line > 0) bump(file, 0, r.line)
  }
  return { scores, lines }
}

interface WalkCtx {
  readonly root: string; readonly scores: Map<string, number>; readonly lines: Map<string, Set<number>>
  readonly visitedDirs: Set<string>; readonly skipDirs: ReadonlySet<string>
}

const isDeferrableLowSignalDir = (name: string): boolean => isLowSignalDirName(name) && name.toLowerCase() !== 'migrations'

/** Bounded BFS from `start`; scans up to `scanCap` files and keeps the best `cap` (scan order kept when not over cap). */
function walkJailed(ctx: WalkCtx, start: string, cap: number, scanCap: number, deferLowSignal: boolean): { files: CandidateFile[]; truncated: boolean; totalFound: number } {
  const queue: string[] = [start], deferred: string[] = [], found: CandidateFile[] = []
  ctx.visitedDirs.add(start)
  while ((queue.length > 0 || deferred.length > 0) && found.length < scanCap) {
    const dir = queue.length > 0 ? queue.shift()! : deferred.shift()!
    let entries: string[]
    try { entries = readdirSync(dir).sort() } catch { continue }
    for (const name of entries) {
      if (found.length >= scanCap) break
      if (EXCLUDED_DIRS.has(name.toLowerCase())) continue
      const candidate = join(dir, name)
      let real: string, st: ReturnType<typeof statSync>
      try { lstatSync(candidate); real = realpathSync(candidate); if (!isInsideRoot(ctx.root, real)) continue; st = statSync(real) } catch { continue }
      if (st.isDirectory()) {
        if (!ctx.visitedDirs.has(real) && !ctx.skipDirs.has(real)) { ctx.visitedDirs.add(real); (deferLowSignal && isDeferrableLowSignalDir(name) ? deferred : queue).push(real) }
        continue
      }
      if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) continue
      const relPath = toPosixRel(ctx.root, real)
      if (!isApplicationSourceFile(relPath)) continue
      const lower = relPath.toLowerCase(), xrayScore = ctx.scores.get(relPath) ?? 0
      const boilerplatePenalty = xrayScore === 0 && hasLowSignalPathToken(lower) ? -20 : 0
      const lowDirPenalty = deferLowSignal && xrayScore === 0 && lower.split('/').slice(0, -1).some(isDeferrableLowSignalDir) ? -15 : 0
      const wbBonus = whiteBoxPathBonus(toPosixRel(start, real).toLowerCase()) + (hasServerActionDirective(real) ? 30 : 0)
      found.push({
        relPath, fullPath: real, score: xrayScore + pathSignalBonus(lower) + wbBonus + boilerplatePenalty + lowDirPenalty,
        focusLines: [...(ctx.lines.get(relPath) ?? [])].sort((a, b) => a - b),
      })
    }
  }
  const truncated = found.length >= scanCap
  return { files: found.length <= cap ? found : [...found].sort(byScore).slice(0, cap), truncated: truncated || found.length > cap, totalFound: found.length }
}

/**
 * Collect candidate source files from a jailed workspace. `layout` (from `detectRepoLayout`) switches
 * multi-repo parents to per-repo fair-share walking with a workspace-scaled, bounded total budget;
 * `hints.appRoots` (>= 2 App Unit roots) walks each app root under the same fair share (nested app roots are
 * skipped by their parent's walk), and `hints.priority` merges lead-file priority into the score index.
 */
export function collectJailedSourceFiles(repoDir: string, authXRay?: AuthXRayReport | null, layout?: RepoLayout, hints?: SourceWalkHints): SourceWalkResult {
  let root: string
  try { root = realpathSync(repoDir); if (!statSync(root).isDirectory()) return { files: [], truncated: false, reposWalked: 0 } } catch { return { files: [], truncated: false, reposWalked: 0 } }
  const { scores, lines } = buildXRayPriorityIndex(authXRay, hints?.priority)
  const visitedDirs = new Set<string>()
  const relRoots = hints?.appRoots && hints.appRoots.filter(r => normRel(r).length > 0).length >= 2
    ? hints.appRoots.map(normRel).filter(r => r.length > 0)
    : layout?.kind === 'repo_parent' ? layout.repos.map(r => r.relRoot) : []
  if (relRoots.length === 0) {
    const walk = walkJailed({ root, scores, lines, visitedDirs, skipDirs: new Set() }, root, MAX_WALK_FILES, MAX_WALK_FILES, false)
    return { files: walk.files.sort(byScore), truncated: walk.truncated, reposWalked: 0 }
  }
  const budget = multiRepoWalkBudget(relRoots.length)
  const rootReals: string[] = []
  for (const rel of relRoots) {
    try { const real = realpathSync(join(root, rel)); if (isInsideRoot(root, real) && real !== root && !rootReals.includes(real)) rootReals.push(real) } catch { /* unreadable root: skipped */ }
  }
  const ctx: WalkCtx = { root, scores, lines, visitedDirs, skipDirs: new Set(rootReals) }
  const all: CandidateFile[] = []
  let truncated = false, reposWalked = 0
  for (const real of rootReals) {
    const remaining = budget.total - all.length
    if (remaining <= 0) { truncated = true; break }
    const cap = Math.min(budget.perRepo, remaining)
    const walk = walkJailed(ctx, real, cap, Math.max(cap, budget.scanPerRepo), true)
    all.push(...walk.files); truncated ||= walk.truncated; reposWalked += 1
  }
  const residualCap = Math.min(budget.perRepo, budget.total - all.length)
  if (residualCap > 0) {
    const walk = walkJailed(ctx, root, residualCap, Math.max(residualCap, budget.scanPerRepo), true)
    all.push(...walk.files); truncated ||= walk.truncated
  }
  return { files: all.sort(byScore), truncated, reposWalked }
}

/**
 * Walk a single App Unit directory jailed inside `repoDir`, returning workspace-relative `CandidateFile`s
 * ranked by lead priority (static route matrix, sibling-guard anomalies, SCA x config leads, auth X-ray,
 * `"use server"` directives, high-signal handlers/migrations/skills). Nested child App Unit roots listed in
 * `opts.skipAppRoots` are skipped so parent roots never duplicate child app files.
 */
export function collectAppUnitSourceFiles(repoDir: string, appRelRoot: string, opts: AppUnitWalkOptions = {}): AppUnitWalkResult {
  let root: string
  try { root = realpathSync(repoDir); if (!statSync(root).isDirectory()) return { files: [], truncated: false, totalFound: 0 } } catch { return { files: [], truncated: false, totalFound: 0 } }
  const cleanRel = normRel(appRelRoot)
  let start: string
  try {
    start = cleanRel ? realpathSync(join(root, cleanRel)) : root
    if (!isInsideRoot(root, start) || !statSync(start).isDirectory()) return { files: [], truncated: false, totalFound: 0 }
  } catch { return { files: [], truncated: false, totalFound: 0 } }
  const skipDirs = new Set<string>()
  for (const rawSkip of opts.skipAppRoots ?? []) {
    const relSkip = normRel(rawSkip)
    if (!relSkip || relSkip === cleanRel) continue
    try {
      const realSkip = realpathSync(join(root, relSkip))
      if (isInsideRoot(root, realSkip) && realSkip !== start) skipDirs.add(realSkip)
    } catch { /* ignore unreadable skip root */ }
  }
  const cap = typeof opts.maxFiles === 'number' && Number.isFinite(opts.maxFiles) ? Math.max(1, Math.min(MAX_WALK_FILES, Math.floor(opts.maxFiles))) : 120
  const scanCap = typeof opts.scanCap === 'number' && Number.isFinite(opts.scanCap)
    ? Math.max(cap, Math.min(1_600, Math.floor(opts.scanCap))) : Math.min(1_600, Math.max(cap * 4, MAX_WALK_FILES))
  const { scores, lines } = buildXRayPriorityIndex(opts.authXRay, opts.priority)
  const walk = walkJailed({ root, scores, lines, visitedDirs: new Set(), skipDirs }, start, cap, scanCap, true)
  return { files: walk.files.sort(byScore), truncated: walk.truncated, totalFound: walk.totalFound }
}
