/**
 * Prioritized, bounded workspace file selection shared by the repo walkers (StaticWorkspaceSnapshot and
 * the Phase 0 graph-input fallback).
 *
 * A lexicographic DFS that stops at a global file cap starves sibling packages of a large monorepo: a
 * 13k-file `packages/<web-client>` tree exhausted a 10k cap before `packages/<server>` was ever listed, so
 * the Program Graph saw zero backend routes (`astRoutes: 0`, `code_slices_attached: 0`). Selection is
 * therefore two-phase and deterministic:
 *   1. enumerate (readdir + lstat only, no content reads) up to a bounded enumeration ceiling;
 *   2. select up to `maxFiles` by tier — route/surface-bearing files, then ordinary sources, then
 *      tests/stories/docs/locales — round-robin across workspace packages (the nearest ancestor directory
 *      that holds a package manifest), lexicographic inside each package.
 * Nothing is excluded by tiering; tiers only order what a bounded budget keeps.
 */
import { lstatSync, readdirSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'

export interface WorkspaceFileEntry {
  readonly rel: string
  readonly full: string
  readonly name: string
  readonly size: number
  /** Workspace package root (nearest ancestor holding a package manifest; `''` = workspace root). */
  readonly lane: string
}

export interface EnumerateWorkspaceFilesOptions {
  /** Ceiling on eligible files enumerated (stat-only). Hitting it sets `enumerationCapped`. */
  readonly maxEntries: number
  /** Return false to skip (never descend into) a directory. `depth` is the child directory depth (root children = 1). */
  readonly includeDir?: (name: string, depth: number, rel: string) => boolean
  /** Return false to skip a regular file entirely (not counted as observed). */
  readonly includeFile?: (name: string, rel: string, size: number) => boolean
  /** Invoked once per listed directory; may throw to abort the walk. */
  readonly checkAbort?: () => void
}

export interface EnumeratedWorkspaceFiles {
  readonly entries: WorkspaceFileEntry[]
  readonly enumerationCapped: boolean
}

export interface SelectedWorkspaceFiles {
  /** Selected entries in read-priority order (tier, then fair-share across packages). */
  readonly selected: WorkspaceFileEntry[]
  /** Eligible files observed by enumeration (>= `selected.length`). */
  readonly observed: number
  readonly deferred: number
}

/** Enumeration ceiling scaled to the file budget, bounded so a hostile tree cannot stat forever. */
export const WORKSPACE_ENUMERATION_MULTIPLIER = 8
export const WORKSPACE_ENUMERATION_MIN = 50_000
export const WORKSPACE_ENUMERATION_MAX = 200_000

export function workspaceEnumerationCeiling(maxFiles: number): number {
  const scaled = Math.max(maxFiles * WORKSPACE_ENUMERATION_MULTIPLIER, WORKSPACE_ENUMERATION_MIN)
  return Math.max(maxFiles, Math.min(scaled, WORKSPACE_ENUMERATION_MAX))
}

const PACKAGE_MANIFEST_NAMES: ReadonlySet<string> = new Set([
  'package.json', 'pyproject.toml', 'setup.py', 'go.mod', 'pom.xml', 'build.gradle', 'build.gradle.kts',
  'pipfile', 'gemfile', 'cargo.toml', 'composer.json', 'mix.exs',
])

function isUnderRoot(rootReal: string, candidate: string): boolean {
  try {
    const rel = relative(rootReal, realpathSync(candidate))
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
  } catch {
    return false
  }
}

/**
 * Lexicographic DFS over `rootReal` collecting eligible regular files (never following symlinks, never
 * escaping the root). Reads no file content.
 */
export function enumerateWorkspaceFiles(rootReal: string, options: EnumerateWorkspaceFilesOptions): EnumeratedWorkspaceFiles {
  const maxEntries = Math.max(1, Math.floor(options.maxEntries))
  const entries: WorkspaceFileEntry[] = []
  const stack: Array<{ dir: string; depth: number; lane: string }> = [{ dir: rootReal, depth: 0, lane: '' }]
  let dirsListed = 0
  while (stack.length > 0) {
    options.checkAbort?.()
    const current = stack.pop()!
    let names: string[]
    try {
      names = readdirSync(current.dir).sort()
    } catch {
      continue
    }
    dirsListed += 1
    const dirRel = current.depth === 0 ? '' : relative(rootReal, current.dir).split(sep).join('/')
    const lane = names.some(name => PACKAGE_MANIFEST_NAMES.has(name.toLowerCase())) ? dirRel : current.lane
    const subdirs: Array<{ dir: string; depth: number; lane: string }> = []
    for (const name of names) {
      const full = join(current.dir, name)
      const rel = dirRel ? `${dirRel}/${name}` : name
      let st
      try {
        st = lstatSync(full)
      } catch {
        continue
      }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        const depth = current.depth + 1
        if (options.includeDir && !options.includeDir(name, depth, rel)) continue
        if (!isUnderRoot(rootReal, full)) continue
        subdirs.push({ dir: full, depth, lane })
        continue
      }
      if (!st.isFile()) continue
      if (options.includeFile && !options.includeFile(name, rel, st.size)) continue
      if (entries.length >= maxEntries) return { entries, enumerationCapped: true }
      entries.push({ rel, full, name, size: st.size, lane })
    }
    // Push in reverse so stack pops visit subdirectories lexicographically.
    for (let i = subdirs.length - 1; i >= 0; i -= 1) stack.push(subdirs[i]!)
    if (dirsListed >= maxEntries) return { entries, enumerationCapped: stack.length > 0 }
  }
  return { entries, enumerationCapped: false }
}

/** Path segments whose subtree is test/story/doc/locale noise for route & dataflow discovery. */
const NOISE_DIR_RE = /(?:^|\/)(?:__tests?__|__mocks__|__fixtures__|__snapshots__|__stories__|__generated__|tests?|e2e|cypress|playwright|fixtures?|mocks?|stories|\.?storybook|docs?|locales?|i18n|translations|examples?|benchmarks?)\//i
/** Basename shapes of tests, stories, generated declarations/bundles, and prose. */
const NOISE_FILE_RE = /(?:\.(?:test|spec|stories|story|e2e|snap|d|min)\.[cm]?[jt]sx?$|_test\.(?:go|py)$|^test_[^/]*\.py$|_spec\.rb$|\.(?:snap|map|md|mdx|rst|txt|po|pot|lock|svg|csv)$)/i
/** Route/surface-bearing basenames: `*.controller.ts`, `*.resolver.ts`, `routes.py`, `urls.py`, `app.module.ts`, `main.go`. */
const SURFACE_STEM_RE = /(?:^|[._-])(?:controllers?|resolvers?|routers?|routes?|urls|views|handlers?|endpoints?|gateway|guards?|middlewares?|module|main|app|server|schema)$/i
/** JVM / .NET style class-per-file surface names (`UserController.java`, `OrderResource.kt`). */
const SURFACE_CLASS_RE = /[a-z0-9](?:Controller|Resource|Resolver|Router|Handler|Endpoint|Routes)$/
/** Directories that conventionally hold route handlers. */
const SURFACE_DIR_RE = /(?:^|\/)(?:routes|routers|controllers|resolvers|handlers|endpoints|api)\//i
const INFRA_NAME_RE = /^(?:dockerfile(?:\..*)?|(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml|[^/]*ingress[^/]*\.ya?ml|\.env\.example)$/i

/** 0 = route/surface/infra, 1 = ordinary source/config, 2 = test/story/doc/locale noise. */
export function workspaceFileTier(rel: string, name: string = rel.slice(rel.lastIndexOf('/') + 1)): 0 | 1 | 2 {
  if (NOISE_DIR_RE.test(rel)) return 2
  const lower = name.toLowerCase()
  if (PACKAGE_MANIFEST_NAMES.has(lower) || INFRA_NAME_RE.test(name) || /^requirements(?:[-.][^/]*)?\.txt$/.test(lower)) return 0
  if (NOISE_FILE_RE.test(name)) return 2
  const extDot = name.lastIndexOf('.')
  const stem = extDot > 0 ? name.slice(0, extDot) : ''
  if (stem && (SURFACE_STEM_RE.test(stem) || SURFACE_CLASS_RE.test(stem))) return 0
  if (SURFACE_DIR_RE.test(rel)) return 0
  return 1
}

/**
 * Pick up to `maxFiles` entries: tier order first, then a fair-share round-robin across workspace
 * packages so one oversized package cannot starve its siblings. Deterministic for a given input order.
 */
export function selectWorkspaceFiles(entries: readonly WorkspaceFileEntry[], maxFiles: number): SelectedWorkspaceFiles {
  const budget = Math.max(0, Math.floor(maxFiles))
  const tiers: Array<Map<string, WorkspaceFileEntry[]>> = [new Map(), new Map(), new Map()]
  for (const entry of entries) {
    const lanes = tiers[workspaceFileTier(entry.rel, entry.name)]!
    const bucket = lanes.get(entry.lane)
    if (bucket) bucket.push(entry)
    else lanes.set(entry.lane, [entry])
  }
  const selected: WorkspaceFileEntry[] = []
  for (const lanes of tiers) {
    const queues = [...lanes.values()]
    const cursor = new Array<number>(queues.length).fill(0)
    let live = queues.length
    while (live > 0 && selected.length < budget) {
      live = 0
      for (let i = 0; i < queues.length && selected.length < budget; i += 1) {
        const queue = queues[i]!
        if (cursor[i]! >= queue.length) continue
        const next = cursor[i]!
        selected.push(queue[next]!)
        cursor[i] = next + 1
        if (next + 1 < queue.length) live += 1
      }
    }
    if (selected.length >= budget) break
  }
  return { selected, observed: entries.length, deferred: entries.length - selected.length }
}
