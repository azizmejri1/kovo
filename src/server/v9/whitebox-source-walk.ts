/**
 * `realpathSync(repoDir)`-jailed source collection for the V9-C1 white-box planner. Single-repo roots keep
 * the original bounded BFS (`MAX_WALK_FILES`); multi-repo `<owner>/<repo>` parents (`multirepo-layout.ts`)
 * are walked per repo under a fair-share cap (low-signal asset/docs/template dirs deferred, best-scoring
 * files kept) so no alphabetically-early repo can starve the rest, plus a bounded residual walk for loose
 * directories outside any repo root.
 */
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { basename, extname, join, relative, sep } from 'node:path'
import type { AuthXRayReport } from './auth-xray.ts'
import { hasLowSignalPathToken, isLowSignalDirName, multiRepoWalkBudget, pathSignalBonus, type RepoLayout } from './multirepo-layout.ts'

export interface CandidateFile { readonly relPath: string; readonly fullPath: string; readonly score: number; readonly focusLines: readonly number[] }
export interface SourceWalkResult { readonly files: CandidateFile[]; readonly truncated: boolean; readonly reposWalked: number }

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

const isInsideRoot = (root: string, candidate: string): boolean => candidate === root || candidate.startsWith(`${root}${sep}`)
const toPosixRel = (root: string, full: string): string => { const r = relative(root, full); return sep === '/' ? r : r.split(sep).join('/') }
const normRel = (raw: string): string => { let s = raw.trim().split('\\').join('/'); while (s.startsWith('./')) s = s.slice(2); return s }
const byScore = (a: CandidateFile, b: CandidateFile): number =>
  b.score - a.score || a.relPath.length - b.relPath.length || (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0)

function isApplicationSourceFile(relPath: string): boolean {
  const lower = relPath.toLowerCase()
  return !SKIP_BASENAMES.has(basename(lower)) && !SKIP_SUFFIXES.some(sfx => lower.endsWith(sfx)) && SOURCE_EXTENSIONS.has(extname(lower))
}

function buildXRayPriorityIndex(authXRay?: AuthXRayReport | null): { scores: Map<string, number>; lines: Map<string, Set<number>> } {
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

/** Bounded BFS from `start`; scans up to `scanCap` files and keeps the best `cap` (scan order kept when not over cap). */
function walkJailed(ctx: WalkCtx, start: string, cap: number, scanCap: number, deferLowSignal: boolean): { files: CandidateFile[]; truncated: boolean } {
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
        if (!ctx.visitedDirs.has(real) && !ctx.skipDirs.has(real)) { ctx.visitedDirs.add(real); (deferLowSignal && isLowSignalDirName(name) ? deferred : queue).push(real) }
        continue
      }
      if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) continue
      const relPath = toPosixRel(ctx.root, real)
      if (!isApplicationSourceFile(relPath)) continue
      const lower = relPath.toLowerCase(), xrayScore = ctx.scores.get(relPath) ?? 0
      const boilerplatePenalty = xrayScore === 0 && hasLowSignalPathToken(lower) ? -20 : 0
      const lowDirPenalty = deferLowSignal && xrayScore === 0 && lower.split('/').slice(0, -1).some(isLowSignalDirName) ? -15 : 0
      found.push({
        relPath, fullPath: real, score: xrayScore + pathSignalBonus(lower) + boilerplatePenalty + lowDirPenalty,
        focusLines: [...(ctx.lines.get(relPath) ?? [])].sort((a, b) => a - b),
      })
    }
  }
  const truncated = found.length >= scanCap
  return { files: found.length <= cap ? found : [...found].sort(byScore).slice(0, cap), truncated: truncated || found.length > cap }
}

/**
 * Collect candidate source files from a jailed workspace. `layout` (from `detectRepoLayout`) switches
 * multi-repo parents to per-repo fair-share walking with a workspace-scaled, bounded total budget.
 */
export function collectJailedSourceFiles(repoDir: string, authXRay?: AuthXRayReport | null, layout?: RepoLayout): SourceWalkResult {
  let root: string
  try { root = realpathSync(repoDir); if (!statSync(root).isDirectory()) return { files: [], truncated: false, reposWalked: 0 } } catch { return { files: [], truncated: false, reposWalked: 0 } }
  const { scores, lines } = buildXRayPriorityIndex(authXRay)
  const visitedDirs = new Set<string>()
  if (!layout || layout.kind !== 'repo_parent' || layout.repos.length === 0) {
    const walk = walkJailed({ root, scores, lines, visitedDirs, skipDirs: new Set() }, root, MAX_WALK_FILES, MAX_WALK_FILES, false)
    return { files: walk.files.sort(byScore), truncated: walk.truncated, reposWalked: 0 }
  }
  const budget = multiRepoWalkBudget(layout.repos.length)
  const repoReals: string[] = []
  for (const repo of layout.repos) {
    try { const real = realpathSync(join(root, repo.relRoot)); if (isInsideRoot(root, real) && real !== root) repoReals.push(real) } catch { /* unreadable repo root: skipped */ }
  }
  const ctx: WalkCtx = { root, scores, lines, visitedDirs, skipDirs: new Set(repoReals) }
  const all: CandidateFile[] = []
  let truncated = false, reposWalked = 0
  for (const real of repoReals) {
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
