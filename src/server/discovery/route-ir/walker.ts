/**
 * Bounded, gitignore-aware source walker for the `RouteGuardIR` pass (Council 9, Wave 2A).
 *
 * One deterministic DFS (sorted entries, symlinks never followed) that honours nested `.gitignore` files
 * (anchored / unanchored globs, `**`, `!` negation, dir-only `/` suffix), always prunes vendored / build
 * output directories, and stops at physical ceilings (files, bytes, depth). Every ceiling hit is reported as
 * structured truncation telemetry; nothing is dropped silently. In-memory inputs (a `StaticWorkspaceSnapshot`
 * source map) go through the same eligibility + budget filter via `selectRouteIRFiles`.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type { RouteIRBudget, RouteIRSourceFile, RouteIRTruncation } from './types.ts'

// kovo-cap: physical:ROUTE_IR_WALK_OOM_GUARD
const MAX_ROUTE_IR_FILES = 100_000
const MAX_ROUTE_IR_FILE_BYTES = 512 * 1024
const MAX_ROUTE_IR_TOTAL_BYTES = 192 * 1024 * 1024
const MAX_ROUTE_IR_WALK_DEPTH = 24
// kovo-cap: physical:ROUTE_IR_WALK_OOM_GUARD
const MAX_ROUTE_IR_RECORDS = 50_000

export const DEFAULT_ROUTE_IR_BUDGET: RouteIRBudget = Object.freeze({
  maxFiles: MAX_ROUTE_IR_FILES,
  maxFileBytes: MAX_ROUTE_IR_FILE_BYTES,
  maxTotalBytes: MAX_ROUTE_IR_TOTAL_BYTES,
  maxDepth: MAX_ROUTE_IR_WALK_DEPTH,
  maxRecords: MAX_ROUTE_IR_RECORDS,
})

const SOURCE_EXTS: readonly string[] = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb', '.php', '.rs']
const CONFIG_NAMES: ReadonlySet<string> = new Set(['tsconfig.json', 'jsconfig.json'])
const PRUNED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', '.next', '.turbo', '.nuxt', '.svelte-kit', '.vercel', 'dist', 'build', 'out', 'coverage', '.cache', 'vendor', '__pycache__', '.venv', 'venv', 'site-packages'])
/** Doc-site build output / fixture / mock trees: pruned on the disk walk before they can consume the file budget. */
const NOISE_DIRS: ReadonlySet<string> = new Set(['__fixtures__', '__mocks__', '__snapshots__', '.docusaurus', 'storybook-static', '.storybook'])

/**
 * Workspace-scope predicate: with `roots === null` every path is in scope. Otherwise a path is in scope when it lies
 * under an allowed root, or (directories, and files directly inside them) is an ancestor of one, so the walk can reach
 * the deployed app and still read workspace-level config (root `tsconfig.json`) without entering sibling app trees.
 */
export function isPathInRelRoots(path: string, roots: readonly string[] | null | undefined, isDir: boolean): boolean {
  if (!roots) return true
  const ancestorOfRoot = (dir: string): boolean => roots.some(r => dir === '' || r.startsWith(`${dir}/`))
  if (roots.some(r => r === '' || path === r || path.startsWith(`${r}/`))) return true
  if (isDir) return ancestorOfRoot(path)
  const slash = path.lastIndexOf('/')
  return ancestorOfRoot(slash < 0 ? '' : path.slice(0, slash))
}

export interface RouteIRWalkResult {
  readonly files: RouteIRSourceFile[]
  /** `tsconfig.json` / `jsconfig.json` files (path-alias inputs; never parsed as source). */
  readonly configs: RouteIRSourceFile[]
  readonly truncated: RouteIRTruncation[]
}

/** True for a parseable JS/TS or polyglot (py/go/java/rb/php/rs) source path (declarations, minified bundles excluded). */
function isRouteIRSourcePath(path: string): boolean {
  if (path.endsWith('.d.ts') || path.endsWith('.d.mts') || path.endsWith('.d.cts') || path.includes('.min.')) return false
  const segments = path.split('/')
  if (segments.some(seg => PRUNED_DIRS.has(seg))) return false
  return SOURCE_EXTS.some(ext => path.endsWith(ext))
}

const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1)

type GlobToken =
  | { readonly t: 'lit'; readonly c: string }
  | { readonly t: 'any' | 'star' | 'globstar' | 'globstarDir' }
  | { readonly t: 'class'; readonly chars: string; readonly negated: boolean }
interface IgnoreRule { readonly tokens: readonly GlobToken[]; readonly negate: boolean; readonly dirOnly: boolean }
interface IgnoreScope { readonly base: string; readonly rules: readonly IgnoreRule[] }

/** Gitignore lines / paths longer than this never match (bounds the matcher's memo table). */
const MAX_GLOB_PATTERN_BYTES = 512
const MAX_GLOB_PATH_BYTES = 4096

function tokenizeGlob(glob: string): GlobToken[] {
  const out: GlobToken[] = []
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]!
    if (ch === '*' && glob[i + 1] === '*') {
      const dir = glob[i + 2] === '/'
      out.push({ t: dir ? 'globstarDir' : 'globstar' })
      i += dir ? 2 : 1
    } else if (ch === '*') out.push({ t: 'star' })
    else if (ch === '?') out.push({ t: 'any' })
    else if (ch === '[' && glob.indexOf(']', i + 2) > 0) {
      const end = glob.indexOf(']', i + 2)
      const body = glob.slice(i + 1, end)
      const negated = body.startsWith('!') || body.startsWith('^')
      let chars = ''
      const raw = negated ? body.slice(1) : body
      for (let k = 0; k < raw.length; k++) {
        if (raw[k + 1] === '-' && k + 2 < raw.length) {
          for (let c = raw.charCodeAt(k); c <= raw.charCodeAt(k + 2) && chars.length < MAX_GLOB_PATTERN_BYTES; c++) chars += String.fromCharCode(c)
          k += 2
        } else chars += raw[k]
      }
      out.push({ t: 'class', chars, negated })
      i = end
    } else if (ch === '\\' && i + 1 < glob.length) out.push({ t: 'lit', c: glob[++i]! })
    else out.push({ t: 'lit', c: ch })
  }
  return out
}

/** Linear-state glob match (memoized `(token, char)` table; no RegExp, so a hostile `.gitignore` cannot backtrack). */
function globMatch(tokens: readonly GlobToken[], path: string): boolean {
  if (path.length > MAX_GLOB_PATH_BYTES) return false
  const width = path.length + 1
  const memo = new Int8Array((tokens.length + 1) * width)
  const match = (ti: number, si: number): boolean => {
    const slot = ti * width + si
    if (memo[slot] !== 0) return memo[slot] === 1
    let ok = false
    if (ti === tokens.length) ok = si === path.length
    else {
      const tok = tokens[ti]!
      const ch = path[si]
      if (tok.t === 'globstarDir') {
        ok = match(ti + 1, si)
        for (let k = si; !ok && k < path.length; k++) if (path[k] === '/') ok = match(ti + 1, k + 1)
      } else if (tok.t === 'globstar') ok = match(ti + 1, si) || (si < path.length && match(ti, si + 1))
      else if (tok.t === 'star') ok = match(ti + 1, si) || (ch !== undefined && ch !== '/' && match(ti, si + 1))
      else if (ch === undefined || (ch === '/' && tok.t !== 'lit')) ok = false
      else if (tok.t === 'any') ok = match(ti + 1, si + 1)
      else if (tok.t === 'class') ok = tok.chars.includes(ch) !== tok.negated && match(ti + 1, si + 1)
      else ok = tok.t === 'lit' && tok.c === ch && match(ti + 1, si + 1)
    }
    memo[slot] = ok ? 1 : -1
    return ok
  }
  return match(0, 0)
}

/** Parse one `.gitignore` body into ordered rules (last match wins, as in git). */
function parseGitignore(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = []
  for (const raw of text.split('\n')) {
    let line = raw.trimEnd()
    if (!line || line.startsWith('#') || line.length > MAX_GLOB_PATTERN_BYTES) continue
    const negate = line.startsWith('!')
    if (negate) line = line.slice(1)
    const dirOnly = line.endsWith('/')
    if (dirOnly) line = line.slice(0, -1)
    const anchored = line.includes('/')
    if (line.startsWith('/')) line = line.slice(1)
    if (!line) continue
    rules.push({ tokens: tokenizeGlob(anchored ? line : `**/${line}`), negate, dirOnly })
  }
  return rules
}

function isIgnored(scopes: readonly IgnoreScope[], rel: string, isDir: boolean): boolean {
  let ignored = false
  for (const scope of scopes) {
    const sub = scope.base ? rel.slice(scope.base.length + 1) : rel
    for (const rule of scope.rules) {
      if (rule.dirOnly && !isDir) continue
      if (globMatch(rule.tokens, sub)) ignored = !rule.negate
    }
  }
  return ignored
}

class WalkBudget {
  readonly files: RouteIRSourceFile[] = []
  readonly configs: RouteIRSourceFile[] = []
  readonly dropped = { maxFiles: 0, maxFileBytes: 0, maxTotalBytes: 0, maxDepth: 0 }
  totalBytes = 0
  readonly budget: RouteIRBudget
  constructor(budget: RouteIRBudget) { this.budget = budget }

  /** Admit one eligible source file of `size` bytes; returns false (and counts the drop) when over budget. */
  admit(size: number): boolean {
    if (size > this.budget.maxFileBytes) { this.dropped.maxFileBytes++; return false }
    if (this.files.length >= this.budget.maxFiles) { this.dropped.maxFiles++; return false }
    if (this.totalBytes + size > this.budget.maxTotalBytes) { this.dropped.maxTotalBytes++; return false }
    this.totalBytes += size
    return true
  }

  truncations(): RouteIRTruncation[] {
    return (Object.keys(this.dropped) as Array<keyof WalkBudget['dropped']>)
      .filter(key => this.dropped[key] > 0)
      .map(key => ({ budget: key, limit: this.budget[key], dropped: this.dropped[key] }))
  }
}

/**
 * Walk `root` (gitignore-aware, symlinks never followed) and read eligible sources within `budget`. `allowedRelRoots`
 * (root-relative, see {@link isPathInRelRoots}) prunes non-deployed workspace app trees before they count against `maxFiles`.
 */
export function walkRouteIRFiles(
  root: string,
  budget: RouteIRBudget = DEFAULT_ROUTE_IR_BUDGET,
  signal?: AbortSignal,
  allowedRelRoots?: readonly string[] | null,
): RouteIRWalkResult {
  const acc = new WalkBudget(budget)
  const visit = (relDir: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    if (signal?.aborted) throw signal.reason ?? new DOMException('route-ir walk aborted', 'AbortError')
    const abs = relDir ? join(root, relDir) : root
    let entries
    try { entries = readdirSync(abs, { withFileTypes: true }) } catch { return }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    let local = scopes
    const ignoreFile = entries.find(e => e.isFile() && e.name === '.gitignore')
    if (ignoreFile) {
      try { local = [...scopes, { base: relDir, rules: parseGitignore(readFileSync(join(abs, '.gitignore'), 'utf8')) }] } catch { local = scopes }
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        if (PRUNED_DIRS.has(entry.name) || NOISE_DIRS.has(entry.name) || !isPathInRelRoots(rel, allowedRelRoots, true)) continue
        if (isIgnored(local, rel, true)) continue
        if (depth + 1 > budget.maxDepth) { acc.dropped.maxDepth++; continue }
        visit(rel, depth + 1, local)
        continue
      }
      if (!entry.isFile() || !isPathInRelRoots(rel, allowedRelRoots, false) || isIgnored(local, rel, false)) continue
      const isConfig = CONFIG_NAMES.has(entry.name)
      if (!isConfig && !isRouteIRSourcePath(rel)) continue
      let size: number
      try { size = statSync(join(abs, entry.name)).size } catch { continue }
      if (isConfig) {
        if (size <= budget.maxFileBytes) acc.configs.push({ path: rel, content: readFileSync(join(abs, entry.name), 'utf8') })
        continue
      }
      if (!acc.admit(size)) continue
      try { acc.files.push({ path: rel, content: readFileSync(join(abs, entry.name), 'utf8') }) } catch { continue }
    }
  }
  visit('', 0, [])
  return { files: acc.files, configs: acc.configs, truncated: acc.truncations() }
}

/** Apply the walker's eligibility + budget rules to in-memory sources (deterministic path order). */
export function selectRouteIRFiles(
  input: Iterable<RouteIRSourceFile> | ReadonlyMap<string, string>,
  budget: RouteIRBudget = DEFAULT_ROUTE_IR_BUDGET,
): RouteIRWalkResult {
  const all: RouteIRSourceFile[] = input instanceof Map
    ? [...(input as ReadonlyMap<string, string>).entries()].map(([path, content]) => ({ path, content }))
    : [...(input as Iterable<RouteIRSourceFile>)]
  all.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const acc = new WalkBudget(budget)
  for (const file of all) {
    const path = file.path.replace(/\\/g, '/').replace(/^\.\//, '')
    if (CONFIG_NAMES.has(baseName(path))) { acc.configs.push({ path, content: file.content }); continue }
    if (!isRouteIRSourcePath(path)) continue
    if (path.split('/').length - 1 > budget.maxDepth) { acc.dropped.maxDepth++; continue }
    if (acc.admit(file.content.length)) acc.files.push({ path, content: file.content })
  }
  return { files: acc.files, configs: acc.configs, truncated: acc.truncations() }
}

/** Repo-relative POSIX form of a route-IR `sourceFile` (`./a/b.ts`, `<repoDir>/a/b.ts`, `a\\b.ts` -> `a/b.ts`). */
export function repoRelSourcePath(repoDir: string, path: string): string {
  const root = repoDir.replace(/\\/g, '/').replace(/\/+$/, '')
  const p = path.replace(/\\/g, '/')
  const rel = root && p.startsWith(`${root}/`) ? p.slice(root.length + 1) : p
  return rel
    .split('/')
    .filter(seg => seg && seg !== '.')
    .join('/')
}

const PACKAGE_MANIFESTS: readonly string[] = [
  'package.json',
  'pyproject.toml',
  'go.mod',
  'pom.xml',
  'Cargo.toml',
  'composer.json',
]

/** Nearest ancestor directory (repo-relative) of `rel` holding a package manifest; `''` when only the repo root does. */
function packageRootOf(repoDir: string, rel: string, memo: Map<string, string>): string {
  const segs = rel.split('/').slice(0, -1)
  const seen: string[] = []
  let found = ''
  for (let n = segs.length; n > 0; n--) {
    const dir = segs.slice(0, n).join('/')
    const hit = memo.get(dir)
    if (hit !== undefined) {
      found = hit
      break
    }
    seen.push(dir)
    if (
      PACKAGE_MANIFESTS.some(m => {
        try {
          return statSync(join(repoDir, dir, m)).isFile()
        } catch {
          return false
        }
      })
    ) {
      found = dir
      break
    }
  }
  for (const dir of seen)
    memo.set(dir, found.length > 0 && (dir === found || dir.startsWith(`${found}/`)) ? found : '')
  return found
}

/** Repo-walk budget the anchored entry pass may still spend (physical OOM ceilings, never a route-count cap). */
export interface AnchoredEntryBudget {
  readonly maxFiles: number
  readonly maxTotalBytes: number
  readonly maxFileBytes: number
}

/**
 * Anchored route-IR entry index: a bounded repo walk (alphabetical DFS) can exhaust its file / byte budget on sibling
 * monorepo packages before it reaches the server package every route-IR record points at, so each discovered entry
 * was dropped as `unresolvedEntrypoints`. Walk the package roots of the missing entry files first (their callees live
 * beside them), then read any still-missing entry file directly; only the physical per-file / total ceilings apply.
 */
export function anchorRouteIrEntryFiles<F extends { readonly rel: string }>(
  repoDir: string,
  index: { readonly files: readonly F[]; readonly bytesRead: number },
  entryFiles: readonly string[],
  budget: AnchoredEntryBudget,
  walk: (
    absDir: string,
    left: AnchoredEntryBudget,
  ) => { readonly files: readonly F[]; readonly bytesRead: number },
  fileOf: (rel: string, text: string) => F | null,
): { readonly files: F[]; readonly anchoredFiles: number } {
  const out = new Map(index.files.map(f => [f.rel, f] as const))
  const isMissing = (rel: string): boolean =>
    !out.has(rel) && rel.length > 0 && !rel.split('/').includes('..')
  const missing = [...new Set(entryFiles)].filter(isMissing)
  if (missing.length === 0) return { files: [...out.values()], anchoredFiles: 0 }
  let bytes = index.bytesRead,
    added = 0
  const memo = new Map<string, string>(),
    weight = new Map<string, number>()
  for (const rel of missing) {
    const root = packageRootOf(repoDir, rel, memo)
    if (root) weight.set(root, (weight.get(root) ?? 0) + 1)
  }
  const roots = [...weight.keys()].sort(
    (a, b) => weight.get(b)! - weight.get(a)! || (a < b ? -1 : 1),
  )
  for (const root of roots) {
    if (!missing.some(isMissing)) break
    const left = {
      ...budget,
      maxFiles: budget.maxFiles - out.size,
      maxTotalBytes: budget.maxTotalBytes - bytes,
    }
    if (left.maxFiles <= 0 || left.maxTotalBytes <= 0) break
    const sub = walk(join(repoDir, root), left)
    bytes += sub.bytesRead
    for (const f of sub.files) {
      const rel = `${root}/${f.rel}`
      if (!out.has(rel)) {
        out.set(rel, { ...f, rel })
        added++
      }
    }
  }
  let realRoot: string
  try {
    realRoot = realpathSync(repoDir)
  } catch {
    return { files: [...out.values()], anchoredFiles: added }
  }
  for (const rel of missing.filter(isMissing)) {
    let size: number
    try {
      const st = lstatSync(join(repoDir, rel))
      if (!st.isFile() || !realpathSync(join(repoDir, rel)).startsWith(`${realRoot}/`)) continue
      size = st.size
    } catch {
      continue
    }
    if (size > budget.maxFileBytes || bytes + size > budget.maxTotalBytes) continue
    let text: string
    try {
      text = readFileSync(join(repoDir, rel), 'utf8')
    } catch {
      continue
    }
    const file = text.includes('\u0000') ? null : fileOf(rel, text)
    if (!file) continue
    bytes += text.length
    out.set(rel, file)
    added++
  }
  return { files: [...out.values()], anchoredFiles: added }
}
