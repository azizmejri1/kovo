#!/usr/bin/env node
/**
 * Fail-closed reverse-import-graph test selector (Test-Suite v2 Move 3b, `worker-gate.sh --scope=graph`).
 *
 * Given the changed files of a diff, selects the fast suites that can observe the change:
 *
 *   selected = ALWAYS-ON kernel spine (+ cassette replay)
 *            ∪ every fast test whose transitive forward dependency closure contains a changed file
 *            ∪ every fast test whose closure contains an OPAQUE file (a dependency we cannot resolve
 *              statically, e.g. `import(variable)`, or a read of the generated `build/` bundle).
 *
 * Dependency edges (all files reachable from the fast-test roots, any repo root, lazily scanned):
 *   - static `import … from` / `export … from` / side-effect `import 'x'` / `import x = require('x')`
 *   - dynamic `import('x')`, `require('x')`, `require.resolve('x')`, `import.meta.resolve('x')`
 *   - `new URL('x', import.meta.url)` and template imports `` import(`../src/dir/${x}.ts`) `` (→ dir prefix)
 *   - repo path literals: `'src/server/x.ts'`, `join(ROOT, 'src', 'server', 'x.ts')` (file or directory
 *     prefix), so subprocess spawns and source-text readers are edges too.
 *
 * Over-approximation is always safe (string/comment matches only add tests). The scanner is a regex pass
 * (~40ms for the repo) instead of a TypeScript parse (~450ms); `tests/test-impact-graph.test.ts` proves it
 * is a superset of `ts.preProcessFile` edges on the real repo. A relative specifier that fails to resolve
 * is re-checked with a comment/string-aware lexer; if it is real code, the run fails closed to FULL.
 *
 * FAIL-CLOSED → `mode: 'full'` when: forced (`KOVO_GATE_FULL=1` / `forceFull`), any changed file is a
 * confirmation-kernel file (`scripts/kernel-manifest.json`), under `src/server/storage/**`,
 * `src/server/boundary/**`, `scripts/**`, `.github/**`, is `src/server/execution.ts`, `package*.json`,
 * `tsconfig*.json`, `tests/QUARANTINE.json`, `tests/parity/**`, a deleted code file, a non-code file under
 * `src/`/`worker/`/`tests/`, or any path outside the scoped allowlist; on any scan/resolution error; or when
 * the impacted (non-always-on) closure exceeds `maxClosureRatio` (default 40%) of fast tests.
 *
 * CLI:
 *   node scripts/lib/test-impact.ts --changed src/a.ts,src/b.ts [--root <dir>] [--full] [--max-ratio 0.4]
 *   node scripts/lib/test-impact.ts --base <sha>        # changed = base...HEAD + staged/unstaged/untracked
 *   printf 'src/a.ts\n' | node scripts/lib/test-impact.ts --changed-stdin
 * Prints one JSON `ImpactResult`; always exits 0 for a computed result (2 on usage errors).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { posix, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export interface ImpactOptions {
  /** Force FULL (also honoured: `env.KOVO_GATE_FULL === '1'`). */
  readonly forceFull?: boolean
  /** Impacted non-always-on closure share of fast tests above which we fall back to FULL (default 0.4). */
  readonly maxClosureRatio?: number
  /** Environment consulted for `KOVO_GATE_FULL` (default `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface ImpactResult {
  readonly mode: 'scoped' | 'full'
  readonly reason: string
  /** Sorted union of always-on, closure, and opaque tests (empty in FULL mode). */
  readonly selectedTests: string[]
  readonly alwaysOnTests: string[]
  /** Fast tests whose dependency closure contains a changed file (or a directory prefix covering one). */
  readonly closureTests: string[]
  /** Fast tests with an unresolvable (opaque) dependency; always selected in scoped mode. */
  readonly opaqueTests: string[]
  /** Files that made `opaqueTests` opaque, with how many fast tests each reaches (diagnostics). */
  readonly opaqueSources: Array<{ file: string; tests: number }>
  readonly changedFiles: string[]
  readonly fastTestCount: number
  readonly scannedFiles: number
  readonly elapsedMs: number
}

export const DEFAULT_MAX_CLOSURE_RATIO = 0.4

const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/
const FAST_TEST_RE = /^tests\/(?:(?:sim|kernel-prop|chaos)\/)?[^/]+\.test\.ts$/
const ALWAYS_ON_RE = /^tests\/(?:path-parity|kernel-[^/]+|sys-contract-canary|finding-ledger|sim\/v9-cassette-replay)\.test\.ts$/
const RUN_FAST_TESTS = 'scripts/run-fast-tests.sh'
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/** Tier rows (`"tier|tests/x.test.ts|reason"`) in run-fast-tests.sh EXCLUDE_SPECS / UI_TIER_PINNED. */
const TIER_ROW_RE = /^\s*"[a-z][a-z0-9-]*\|(tests\/[^|"]+\.test\.ts)\|/gm

/** Changed paths that always force FULL (checked before the allowlist so the reason is specific). */
const FULL_TRIGGERS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^src\/server\/storage\//, 'storage layer (src/server/storage/**)'],
  [/^src\/server\/boundary\//, 'boundary layer (src/server/boundary/**)'],
  [/^src\/server\/execution\.ts$/, 'execution hub (src/server/execution.ts)'],
  [/^scripts\//, 'gate/tooling script (scripts/**)'],
  [/^package[^/]*\.json$/, 'package manifest'],
  [/^tsconfig[^/]*\.json$/, 'TypeScript config'],
  [/^tests\/QUARANTINE\.json$/, 'quarantine ledger'],
  [/^tests\/parity\//, 'parity corpus (tests/parity/**)'],
  [/^\.github\//, 'CI config (.github/**)'],
]
/** Non-code files whose readers are found via path literals (docs pinned by suites). */
const NON_CODE_SCOPED_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/
/** Generated-bundle reads (UI build) make a test-side file opaque: the bundle depends on all of src/. */
const GENERATED_BUNDLE_RE = /build\/(?:server|client)\b|npm run build|['"]run['"]\s*,\s*['"]build['"]/
const IGNORED_TOP_DIRS = new Set(['node_modules', '.git', 'build', 'dist', '.kovo'])
const RESOLVE_SUFFIXES = ['', '.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js']

export interface DynamicImportResolution {
  /** `bare`: loads npm packages by name only; `callers`: loads a repo path its callers pass as a literal
   *  (already an edge at each call site); `scope`: every code file under `dirs` is a dependency. */
  readonly kind: 'bare' | 'callers' | 'scope'
  readonly dirs?: readonly string[]
  readonly reason: string
}

/**
 * Reviewed non-literal `import(expr)` sites. Anything not listed stays OPAQUE (fail-closed): a non-test
 * opaque file makes every test that reaches it (by import OR path edge) always-run. Stale entries (file
 * gone or no longer dynamic) and `callers` loaders invoked with a non-literal are caught by
 * `tests/test-impact-graph.test.ts`; a missing `scope` dir fails the graph closed at runtime.
 */
export const DYNAMIC_IMPORT_RESOLUTIONS: Readonly<Record<string, DynamicImportResolution>> = {
  'src/server/boundary/browser/launch.ts': { kind: 'bare', reason: 'loadPlaywrightChromium imports playwright-core / @playwright/test by name' },
  'scripts/qa-ui-crawler.ts': { kind: 'bare', reason: 'loadPlaywright imports @playwright/test / playwright-core / playwright by name' },
  'scripts/qa-dogfood.ts': { kind: 'bare', reason: 'imports @playwright/test / playwright-core / playwright by name' },
  'tests/v4-tier-helpers.ts': { kind: 'callers', reason: 'loadV4Module(relPathFromRepoRoot): every caller passes a repo-path literal' },
  'scripts/run-static-checks.ts': { kind: 'scope', dirs: ['scripts'], reason: 'imports the scripts/check-*.ts named by the static-check spec' },
  'scripts/serve.ts': { kind: 'scope', dirs: ['src'], reason: 'imports the generated build/server bundle, compiled from src/ (vite ssr)' },
  'scripts/benchmark-multihop.ts': { kind: 'scope', dirs: ['benchmarks/multihop-saas'], reason: 'loadMultihopRuntime imports benchmarks/multihop-saas/run.ts' },
  // Directory keys (trailing `/`) cover every file below them: self-contained benchmark trees whose apps,
  // sites, solvers, module registries, and materialized copies only load modules inside the same tree.
  'benchmarks/realistic-bench/': { kind: 'scope', dirs: ['benchmarks/realistic-bench'], reason: 'self-contained benchmark tree (apps/sites/solvers/materialized copies)' },
  'benchmarks/multihop-saas/': { kind: 'scope', dirs: ['benchmarks/multihop-saas'], reason: 'self-contained benchmark tree (apps and solvers)' },
}

/** Exact-file entry, else the longest directory-prefix (`dir/`) entry covering `file`. */
export function dynamicImportResolution(file: string): DynamicImportResolution | undefined {
  if (DYNAMIC_IMPORT_RESOLUTIONS[file]) return DYNAMIC_IMPORT_RESOLUTIONS[file]
  let best: string | undefined
  for (const key of Object.keys(DYNAMIC_IMPORT_RESOLUTIONS)) {
    if (key.endsWith('/') && file.startsWith(key) && (!best || key.length > best.length)) best = key
  }
  return best ? DYNAMIC_IMPORT_RESOLUTIONS[best] : undefined
}

/** `import|export <clause> from 'x'` (group 1 = clause) and side-effect `import 'x'` (no clause), one pass. */
const STATIC_RE = /\b(?:import|export)\s*(?:([^;'"`]*?)\bfrom\s*)?(['"])([^'"\n]+)\2/g
const STATEMENT_KEYWORD_RE = /\n\s*(?:import|export)\b/g
const CALL_RE = /(?<![\w$.])(?:import|require|require\.resolve|import\.meta\.resolve)\s*\(\s*/g
const URL_RE = /\bnew\s+URL\(\s*(['"`])([^'"`\n$]+)\1\s*,\s*import\.meta\.url/g
const LITERAL_RE = /(['"`])([\w.@/[\]+-]{1,240})\1/g

type DepKind = 'import' | 'path'

interface FileScan {
  readonly deps: Array<{ spec: string; kind: DepKind; index: number }>
  /** Template-import static heads (`../src/dir`) → directory-prefix dependency. */
  readonly dirPrefixes: Array<{ prefix: string; index: number }>
  /** Non-literal `import(expr)` / `require(expr)`: opaque unless `expr` embeds a resolvable repo path literal. */
  readonly unknownCalls: Array<{ literals: string[]; index: number }>
  /** File-level opacity (generated-bundle reads on the test side). */
  readonly opaque: boolean
}

class GraphError extends Error {}

function toPosixRel(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Comment/string/template/regex-aware lexer mask: `mask[i] === 1` iff char `i` is executable code
 * (template `${…}` bodies count as code). Used only to re-check suspicious regex hits, so speed is secondary.
 */
export function codeMask(src: string, upTo = src.length): Uint8Array {
  const mask = new Uint8Array(src.length)
  const KW = /(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|new|delete|void|throw|instanceof|yield|await)$/
  const braceStack: number[] = []
  let i = 0
  let lastSig = ''
  let lastSigEnd = 0
  const n = src.length
  const regexAllowed = (): boolean => {
    if (lastSig === '') return true
    if (/[\w$)\]}'"`]/.test(lastSig)) {
      return /[\w$]/.test(lastSig) && KW.test(src.slice(Math.max(0, lastSigEnd - 12), lastSigEnd))
    }
    return true
  }
  const skipString = (q: string): void => {
    i++
    while (i < n && src[i] !== q && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1
    i++
  }
  // Returns true when the template ended, false when it entered a `${` expression.
  const skipTemplate = (): boolean => {
    while (i < n) {
      const c = src[i]
      if (c === '\\') { i += 2; continue }
      if (c === '`') { i++; return true }
      if (c === '$' && src[i + 1] === '{') { i += 2; braceStack.push(0); return false }
      i++
    }
    return true
  }
  while (i < n && i <= upTo) {
    const c = src[i]
    if (c === '/' && src[i + 1] === '/') {
      const e = src.indexOf('\n', i)
      i = e < 0 ? n : e
      continue
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2)
      i = e < 0 ? n : e + 2
      continue
    }
    if (c === '"' || c === "'") { skipString(c); lastSig = c; lastSigEnd = i; continue }
    if (c === '`') { i++; skipTemplate(); lastSig = '`'; lastSigEnd = i; continue }
    if (c === '/' && regexAllowed()) {
      i++
      let inClass = false
      while (i < n && src[i] !== '\n') {
        const r = src[i]
        if (r === '\\') { i += 2; continue }
        if (r === '[') inClass = true
        else if (r === ']') inClass = false
        else if (r === '/' && !inClass) break
        i++
      }
      i++
      while (i < n && ((src.charCodeAt(i) | 32) >= 97 && (src.charCodeAt(i) | 32) <= 122)) i++
      lastSig = ')'
      lastSigEnd = i
      continue
    }
    if (braceStack.length > 0) {
      if (c === '{') braceStack[braceStack.length - 1]++
      else if (c === '}') {
        if (braceStack[braceStack.length - 1] === 0) {
          braceStack.pop()
          i++
          if (!skipTemplate()) continue
          lastSig = '`'
          lastSigEnd = i
          continue
        }
        braceStack[braceStack.length - 1]--
      }
    }
    mask[i] = 1
    if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') { lastSig = c; lastSigEnd = i + 1 }
    i++
  }
  return mask
}

/** End index (exclusive) of the balanced call argument starting at `start` (just after `(`), capped. */
function callArgEnd(src: string, start: number): number {
  let depth = 0
  const cap = Math.min(src.length, start + 400)
  for (let i = start; i < cap; i++) {
    const c = src[i]
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) return i
      depth--
    }
  }
  return cap
}

/**
 * Cheap comment check (no allocation): the literal's line (looked back <=160 chars) opens with `//`, `/*`,
 * or a JSDoc `*`, or has a `//` after whitespace/punctuation with no quote between it and the literal.
 */
function inCommentLine(src: string, index: number): boolean {
  const floor = Math.max(0, index - 160)
  let start = index
  while (start > floor && src.charCodeAt(start - 1) !== 10) start--
  let i = start
  while (i < index && (src.charCodeAt(i) === 32 || src.charCodeAt(i) === 9)) i++
  const c0 = src.charCodeAt(i)
  const c1 = src.charCodeAt(i + 1)
  if (c0 === 47 && (c1 === 47 || c1 === 42)) return true // `//` or `/*`
  if (c0 === 42 && c1 !== 47) return true // JSDoc ` * …`
  for (let j = index - 1; j > start; j--) {
    const c = src.charCodeAt(j)
    if (c === 39 || c === 34 || c === 96) return false // a quote between: the `//` (if any) is inside a string
    if (c === 47 && src.charCodeAt(j - 1) === 47) {
      const before = j - 2 < start ? 32 : src.charCodeAt(j - 2)
      if (before === 32 || before === 9 || before === 59 || before === 44 || before === 40 || before === 41 || before === 123 || before === 125) return true
    }
  }
  return false
}

/** True when only whitespace and exactly one comma separate `a` and `b` (a literal run continues). */
function commaOnlyBetween(src: string, a: number, b: number): boolean {
  if (b - a > 24) return false
  let commas = 0
  for (let i = a; i < b; i++) {
    const c = src.charCodeAt(i)
    if (c === 44) commas++
    else if (c !== 32 && c !== 10 && c !== 13 && c !== 9) return false
  }
  return commas === 1
}

const hasExtension = (lit: string): boolean => {
  const dot = lit.lastIndexOf('.')
  return dot >= 0 && dot < lit.length - 1
}

/** `join(REPO_ROOT, ` / `resolve(process.cwd(), `: a bare-word literal right after it names a repo top-level entry. */
const REPO_ROOT_JOIN_RE = /\b(?:join|resolve)\(\s*(?:REPO_ROOT|ROOT|ROOT_DIR|REPO_DIR|REPO_ROOT_DIR|KOVO_REPO_ROOT|PROJECT_ROOT|repoRoot|process\.cwd\(\))\s*,\s*$/

/**
 * Path-shaped string literals plus comma-joined literal runs (`'src', 'server'` → `src/server`). A lone
 * single-segment word (`'docs'`, `'src'`) is a path only when `bareWords` is set and it is joined onto a
 * repo-root identifier (`join(REPO_ROOT, 'src')`), never a fixture dir (`join(tmp, 'src')`) or a word list.
 */
function literalRuns(src: string, bareWords = false, skip?: ReadonlySet<number>): Array<{ spec: string; index: number }> {
  const out: Array<{ spec: string; index: number }> = []
  let run: string[] = []
  let runEnd = -1
  let runIndex = 0
  const flush = (): void => {
    const before = out.length
    for (const lit of run) if (lit.includes('/') || hasExtension(lit)) out.push({ spec: lit, index: runIndex })
    if (run.length > 1 && run.length <= 12) out.push({ spec: run.join('/'), index: runIndex })
    else if (run.length === 1 && bareWords && !run[0].includes('/') && REPO_ROOT_JOIN_RE.test(src.slice(Math.max(0, runIndex - 48), runIndex))) {
      out.push({ spec: run[0], index: runIndex })
    }
    if (out.length > before && inCommentLine(src, runIndex)) out.length = before // runs inside comments are not edges
    run = []
  }
  for (const m of src.matchAll(LITERAL_RE)) {
    if (skip?.has(m.index)) continue
    if (!(runEnd >= 0 && commaOnlyBetween(src, runEnd, m.index))) {
      flush()
      runIndex = m.index
    }
    run.push(m[2])
    runEnd = m.index + m[0].length
  }
  flush()
  return out
}

/**
 * `import type X` / `export type { X }` / `import { type A, type B }` (every binding type-only) are erased
 * at runtime: they cannot change suite behaviour, and `tsc` (always run by graph-scoped gates) covers types.
 */
export function isTypeOnlyClause(clause: string): boolean {
  const c = clause.trim()
  if (/^type\s+(?!from\b)[\w${*]/.test(c)) return true
  const braces = /^\{([^{}]*)\}$/.exec(c)
  if (!braces) return false
  const specs = braces[1].split(',').map(x => x.trim()).filter(Boolean)
  return specs.length > 0 && specs.every(x => /^type\s+[\w$]/.test(x))
}

export function scanSource(src: string, isTestSide: boolean, pathHint: RegExp = /['"`]/): FileScan {
  const deps: FileScan['deps'] = []
  const dirPrefixes: FileScan['dirPrefixes'] = []
  const unknownCalls: FileScan['unknownCalls'] = []
  const typeOnlySpecs = new Set<number>() // opening-quote offsets of erased specifiers (not path literals either)
  for (const m of src.matchAll(STATIC_RE)) {
    if (m[1] === undefined && /^export/.test(m[0])) continue
    // No-semicolon style: `export type { A }\nimport { b } from 'x'` matches as ONE clause; the specifier
    // belongs to the LAST statement keyword inside it, so classify only that statement's clause.
    let clause = m[1]
    if (clause !== undefined && clause.includes('\n')) {
      let last = -1
      for (const k of clause.matchAll(STATEMENT_KEYWORD_RE)) last = k.index + k[0].length
      if (last >= 0) clause = clause.slice(last)
    }
    if (clause !== undefined && isTypeOnlyClause(clause)) {
      typeOnlySpecs.add(m.index + m[0].length - m[3].length - 2)
      continue
    }
    deps.push({ spec: m[3], kind: 'import', index: m.index })
  }
  if (src.includes('import.meta.url')) for (const m of src.matchAll(URL_RE)) deps.push({ spec: m[2], kind: 'path', index: m.index })
  for (const m of src.matchAll(CALL_RE)) {
    const at = m.index + m[0].length
    const q = src[at]
    if (q === ')') continue
    if (q === "'" || q === '"' || q === '`') {
      const close = src.indexOf(q, at + 1)
      const lit = close < 0 ? '' : src.slice(at + 1, close)
      if (close > 0 && !lit.includes('\n') && !(q === '`' && lit.includes('${'))) {
        deps.push({ spec: lit, kind: 'import', index: m.index })
        continue
      }
      if (q === '`' && close > 0 && lit.includes('${')) {
        const head = lit.slice(0, lit.indexOf('${'))
        if (/^[a-z]+:/i.test(head)) continue // data:/node: URL templates carry no repo file dependency
        if (head.includes('?')) {
          deps.push({ spec: head.slice(0, head.indexOf('?')), kind: 'import', index: m.index }) // cache-busting query
          continue
        }
        const slash = head.lastIndexOf('/')
        if (slash >= 0) {
          dirPrefixes.push({ prefix: head.slice(0, slash) || '.', index: m.index })
          continue
        }
      }
      unknownCalls.push({ literals: [], index: m.index })
      continue
    }
    const arg = src.slice(at, callArgEnd(src, at))
    if (/^\s*\w+\s*\??\s*:/.test(arg)) continue // a method *named* import/require: `require(cond: boolean, …)`
    unknownCalls.push({ literals: literalRuns(arg, true).map(r => r.spec), index: m.index })
  }
  // Repo path literals (subprocess spawns, source-text readers, asset paths), incl. segment runs.
  // Prefilter: skip the literal pass when no literal starts like a repo path (`'./`, `'src/`, `'docs'` …).
  if (pathHint.test(src)) for (const r of literalRuns(src, isTestSide, typeOnlySpecs)) deps.push({ spec: r.spec, kind: 'path', index: r.index })
  return { deps, dirPrefixes, unknownCalls, opaque: isTestSide && src.includes('build') && GENERATED_BUNDLE_RE.test(src) }
}

export interface ImportGraph {
  /** file → (target → edge kind); `import` wins when a target is both imported and path-referenced. */
  readonly forward: Map<string, Map<string, DepKind>>
  readonly dirRefs: Map<string, Set<string>>
  readonly opaque: Set<string>
  /** Files with a non-literal dynamic import (resolved via DYNAMIC_IMPORT_RESOLUTIONS or opaque). */
  readonly dynamicFiles: Set<string>
}

function listCodeFiles(root: string, dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`
    if (e.isDirectory() && e.name !== 'node_modules') listCodeFiles(root, rel, out)
    else if (e.isFile() && CODE_EXT_RE.test(e.name)) out.push(rel)
  }
  return out
}

/**
 * Lazily scans every file reachable from `roots`. DIR_REF note: a path literal naming a directory
 * (`join(ROOT, 'src', 'server')`) makes the referrer depend on every file below it only when the referrer
 * is test-side (`tests/**`: suites that walk/read a tree). Runtime path helpers (`app-paths.ts`) and
 * `scripts/check-*` ratchets name directories without a content dependency a suite could observe (the
 * ratchets run as gate static checks on every run regardless of scope). Template-import heads
 * (`` import(`../src/x/${n}.ts`) ``) are code dependencies and count for every file.
 */
export function buildImportGraph(root: string, roots: readonly string[]): ImportGraph {
  const forward = new Map<string, Map<string, DepKind>>()
  const dirRefs = new Map<string, Set<string>>()
  const opaque = new Set<string>()
  const dynamicFiles = new Set<string>()
  const statCache = new Map<string, 'file' | 'dir' | null>()
  const topEntries = new Set(readdirSync(root).filter(e => !IGNORED_TOP_DIRS.has(e)))
  const escapeRe = (x: string): string => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pathHint = new RegExp(`['"\`](?:\\.\\.?/|(?:${[...topEntries].map(escapeRe).join('|')})['"\`/])`)
  const kindOf = (rel: string): 'file' | 'dir' | null => {
    let k = statCache.get(rel)
    if (k !== undefined) return k
    k = null
    try {
      const st = statSync(resolve(root, rel))
      k = st.isFile() ? 'file' : st.isDirectory() ? 'dir' : null
    } catch {}
    statCache.set(rel, k)
    return k
  }
  const inRepo = (rel: string): boolean =>
    rel !== '' && rel !== '.' && !rel.startsWith('../') && rel !== '..' && !rel.startsWith('/') &&
    !IGNORED_TOP_DIRS.has(rel.split('/')[0]) && !rel.includes('/node_modules/')
  const importCache = new Map<string, string | null | undefined>()
  const resolveImport = (from: string, spec: string): string | null | undefined => {
    const key = `${posix.dirname(from)}\u0000${spec}`
    if (importCache.has(key)) return importCache.get(key)
    const hit = resolveImportUncached(from, spec)
    importCache.set(key, hit)
    return hit
  }
  const resolveImportUncached = (from: string, spec: string): string | null | undefined => {
    const clean = spec.replace(/[?#].*$/, '')
    let base: string
    if (clean.startsWith('./') || clean.startsWith('../') || clean === '.' || clean === '..') {
      base = posix.normalize(posix.join(posix.dirname(from), clean))
    } else if (clean.startsWith('/')) {
      base = posix.normalize(clean.slice(1))
    } else {
      return undefined // bare package / node builtin / virtual module: external
    }
    if (base.startsWith('../')) return undefined
    const stems = [base]
    const jsExt = /\.(m|c)?js$/.exec(base)
    if (jsExt) stems.unshift(base.slice(0, -jsExt[0].length) + `.${jsExt[1] ?? ''}ts`, base.slice(0, -jsExt[0].length) + '.tsx')
    for (const stem of stems) {
      for (const suf of RESOLVE_SUFFIXES) {
        if (kindOf(stem + suf) === 'file') return stem + suf
      }
    }
    // `/x.js` that is not a repo file is a browser URL (served asset) or an absolute host path: external.
    return clean.startsWith('/') ? undefined : null
  }
  // Path literal: root-relative when its first segment is a top-level repo entry; `./`/`../` also file-relative.
  type PathHit = { rel: string; kind: 'file' | 'dir' }
  const NO_HITS: PathHit[] = []
  const rootLiteralCache = new Map<string, PathHit | null>()
  const hitFor = (rel: string): PathHit | null => {
    const kind = inRepo(rel) ? kindOf(rel) : null
    return kind ? { rel, kind } : null
  }
  const resolvePathLiteral = (from: string, raw: string): PathHit[] => {
    const relative = raw.startsWith('./') || raw.startsWith('../')
    const spec = relative ? raw.replace(/^\.\//, '').replace(/\/+$/, '') : raw.endsWith('/') ? raw.replace(/\/+$/, '') : raw
    const slash = spec.indexOf('/')
    let rootHit: PathHit | null = null
    if (topEntries.has(slash < 0 ? spec : spec.slice(0, slash))) {
      rootHit = rootLiteralCache.get(spec) ?? null
      if (!rootLiteralCache.has(spec)) rootLiteralCache.set(spec, (rootHit = hitFor(posix.normalize(spec))))
    }
    const relHit = relative ? hitFor(posix.normalize(posix.join(posix.dirname(from), raw))) : null
    if (!rootHit && !relHit) return NO_HITS
    return [rootHit, relHit].filter((h): h is PathHit => h !== null)
  }
  const addDir = (dir: string, from: string): void => {
    let set = dirRefs.get(dir)
    if (!set) dirRefs.set(dir, (set = new Set()))
    set.add(from)
  }
  const scopeFiles = new Map<string, string[]>()
  const queue = [...roots]
  const seen = new Set<string>(roots)
  while (queue.length > 0) {
    const file = queue.pop() as string
    let src: string
    try {
      // latin1: no UTF-8 decode/validation; every pattern here is ASCII, so offsets stay self-consistent.
      src = readFileSync(resolve(root, file), 'latin1')
    } catch (err) {
      throw new GraphError(`cannot read ${file}: ${err instanceof Error ? err.message : String(err)}`)
    }
    const testSide = file.startsWith('tests/')
    const scan = scanSource(src, testSide, pathHint)
    if (scan.opaque) opaque.add(file)
    const out = new Map<string, DepKind>()
    const addEdge = (to: string, kind: DepKind): void => {
      if (out.get(to) !== 'import') out.set(to, kind)
    }
    let mask: Uint8Array | null = null
    let maskUpTo = -1
    const isCode = (index: number): boolean => {
      if (index > maskUpTo) {
        maskUpTo = Math.min(src.length, Math.max(index + 8192, maskUpTo * 2)) // geometric: total lexing <= 2x
        mask = codeMask(src, maskUpTo)
      }
      return (mask as Uint8Array)[index] === 1
    }
    let dynamicOpaque = false
    for (const dep of scan.deps) {
      if (dep.kind === 'import') {
        const target = resolveImport(file, dep.spec)
        if (target === undefined) continue
        if (target === null) {
          const asDir = posix.normalize(posix.join(posix.dirname(file), dep.spec.replace(/[?#].*$/, '')))
          if (inRepo(asDir) && kindOf(asDir) === 'dir') { addDir(asDir, file); continue }
          if (isCode(dep.index)) throw new GraphError(`unresolved import '${dep.spec}' in ${file}`)
          continue
        }
        if (inRepo(target)) addEdge(target, 'import')
        continue
      }
      for (const p of resolvePathLiteral(file, dep.spec)) {
        if (p.kind === 'file') addEdge(p.rel, 'path')
        else if (testSide) addDir(p.rel, file) // see DIR_REF note on buildImportGraph
      }
    }
    for (const { prefix, index } of scan.dirPrefixes) {
      const dir = posix.normalize(posix.join(posix.dirname(file), prefix))
      if (inRepo(dir) && kindOf(dir) === 'dir') addDir(dir, file)
      else if (isCode(index)) dynamicOpaque = true // template import rooted at repo root
    }
    for (const call of scan.unknownCalls) {
      if (call.literals.some(l => resolvePathLiteral(file, l).length > 0)) continue
      if (isCode(call.index)) dynamicOpaque = true
    }
    if (dynamicOpaque) {
      dynamicFiles.add(file)
      const resolution = dynamicImportResolution(file)
      if (!resolution) opaque.add(file)
      else if (resolution.kind === 'scope') {
        for (const dir of resolution.dirs ?? []) {
          if (kindOf(dir) !== 'dir') throw new GraphError(`DYNAMIC_IMPORT_RESOLUTIONS scope '${dir}' for ${file} is missing`)
          let files = scopeFiles.get(dir)
          if (!files) scopeFiles.set(dir, (files = listCodeFiles(root, dir)))
          for (const f of files) addEdge(f, 'import')
        }
      }
    }
    out.delete(file)
    forward.set(file, out)
    for (const t of out.keys()) {
      if (!seen.has(t) && CODE_EXT_RE.test(t)) {
        seen.add(t)
        queue.push(t)
      }
    }
  }
  return { forward, dirRefs, opaque, dynamicFiles }
}

function listFastTests(root: string): { universe: string[]; excluded: Set<string> } {
  const excluded = new Set<string>()
  const runner = resolve(root, RUN_FAST_TESTS)
  if (existsSync(runner)) {
    for (const m of readFileSync(runner, 'utf8').matchAll(TIER_ROW_RE)) excluded.add(m[1])
  }
  const universe: string[] = []
  for (const sub of ['', 'sim/', 'kernel-prop/', 'chaos/']) {
    let names: string[]
    try {
      names = readdirSync(resolve(root, 'tests', sub))
    } catch {
      continue
    }
    for (const name of names) {
      const rel = `tests/${sub}${name}`
      if (FAST_TEST_RE.test(rel) && !excluded.has(rel)) universe.push(rel)
    }
  }
  return { universe: universe.sort(), excluded }
}

function classifyChanged(root: string, f: string, kernel: ReadonlySet<string>): string | null {
  if (kernel.has(f)) return `touches confirmation-kernel file: ${f}`
  for (const [re, label] of FULL_TRIGGERS) if (re.test(f)) return `touches ${label}: ${f}`
  const top = f.split('/')[0]
  const isCode = CODE_EXT_RE.test(f)
  if ((top === 'src' || top === 'worker' || top === 'tests') && f.includes('/')) {
    if (!isCode) return `non-code file under ${top}/ is not graph-traceable: ${f}`
    if (f.includes('/node_modules/')) return `touches vendored dependency: ${f}`
    if (!existsSync(resolve(root, f))) return `deleted/missing code file requires full inventory: ${f}`
    return null
  }
  if (!isCode && NON_CODE_SCOPED_RE.test(f)) return null
  return `path outside graph-scoping allowlist: ${f}`
}

/**
 * Compute the fast tests impacted by `changedFiles` (repo-relative POSIX paths). Never throws:
 * every internal error is reported as a FULL result (fail-closed).
 */
export function computeImpactedTests(repoRoot: string, changedFiles: readonly string[], opts: ImpactOptions = {}): ImpactResult {
  const t0 = performance.now()
  const root = resolve(repoRoot)
  const changed = [...new Set(changedFiles.map(toPosixRel).filter(Boolean))].sort()
  let fastTestCount = 0
  let scannedFiles = 0
  const full = (reason: string): ImpactResult => ({
    mode: 'full',
    reason,
    selectedTests: [],
    alwaysOnTests: [],
    closureTests: [],
    opaqueTests: [],
    opaqueSources: [],
    changedFiles: changed,
    fastTestCount,
    scannedFiles,
    elapsedMs: Math.round(performance.now() - t0),
  })
  const env = opts.env ?? process.env
  if (opts.forceFull || env.KOVO_GATE_FULL === '1') return full('forced full gate (KOVO_GATE_FULL=1 or --full)')
  if (changed.length === 0) return full('empty changed-file list')
  try {
    const kernel = new Set<string>()
    const manifestPath = resolve(root, KERNEL_MANIFEST)
    if (existsSync(manifestPath)) {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
      if (!Array.isArray(manifest.files)) return full(`malformed ${KERNEL_MANIFEST}`)
      for (const f of manifest.files) if (typeof f === 'string') kernel.add(f.trim())
    }
    for (const f of changed) {
      const why = classifyChanged(root, f, kernel)
      if (why) return full(why)
    }
    const { universe } = listFastTests(root)
    fastTestCount = universe.length
    if (universe.length === 0) return full('no fast tests discovered')
    const graph = buildImportGraph(root, universe)
    scannedFiles = graph.forward.size

    const reverse = new Map<string, string[]>()
    const reverseImport = new Map<string, string[]>()
    for (const [from, tos] of graph.forward) {
      for (const [to, kind] of tos) {
        for (const map of kind === 'import' ? [reverse, reverseImport] : [reverse]) {
          let list = map.get(to)
          if (!list) map.set(to, (list = []))
          list.push(from)
        }
      }
    }
    // Change impact follows every edge (a spawned/path-referenced file's imports run too). Opacity of a
    // test-side file follows import edges only (reading another test's text never executes it); opacity of
    // any other file follows every edge (fail-closed).
    const reach = (seeds: Iterable<string>, edges = reverse): Set<string> => {
      const hit = new Set<string>(seeds)
      const stack = [...hit]
      while (stack.length > 0) {
        for (const r of edges.get(stack.pop() as string) ?? []) {
          if (!hit.has(r)) {
            hit.add(r)
            stack.push(r)
          }
        }
      }
      return hit
    }
    const seeds = new Set<string>(changed)
    for (const [dir, referrers] of graph.dirRefs) {
      if (changed.some(f => f.startsWith(`${dir}/`))) for (const r of referrers) seeds.add(r)
    }
    const universeSet = new Set(universe)
    const alwaysOnTests = universe.filter(t => ALWAYS_ON_RE.test(t))
    const alwaysOnSet = new Set(alwaysOnTests)
    const closureTests = [...reach(seeds)].filter(f => universeSet.has(f)).sort()
    const opaqueReach = (file: string): Set<string> => reach([file], file.startsWith('tests/') ? reverseImport : reverse)
    const opaqueHit = new Set<string>()
    for (const file of graph.opaque) for (const f of opaqueReach(file)) opaqueHit.add(f)
    const opaqueTests = [...opaqueHit].filter(f => universeSet.has(f)).sort()
    const impacted = new Set([...closureTests, ...opaqueTests].filter(t => !alwaysOnSet.has(t)))
    const maxRatio = opts.maxClosureRatio ?? DEFAULT_MAX_CLOSURE_RATIO
    const ratio = impacted.size / universe.length
    if (ratio > maxRatio) {
      return full(
        `impacted closure ${impacted.size}/${universe.length} (${(ratio * 100).toFixed(1)}%) exceeds ` +
          `${(maxRatio * 100).toFixed(0)}% of fast tests`,
      )
    }
    const selectedTests = [...new Set([...alwaysOnTests, ...impacted])].sort()
    return {
      mode: 'scoped',
      reason:
        `graph-scoped: ${selectedTests.length}/${universe.length} fast tests ` +
        `(${alwaysOnTests.length} always-on, ${closureTests.length} closure, ${opaqueTests.length} opaque) ` +
        `for ${changed.length} changed file(s)`,
      selectedTests,
      alwaysOnTests,
      closureTests,
      opaqueTests,
      opaqueSources: [...graph.opaque]
        .map(file => ({ file, tests: [...opaqueReach(file)].filter(f => universeSet.has(f)).length }))
        .sort((a, b) => b.tests - a.tests || a.file.localeCompare(b.file)),
      changedFiles: changed,
      fastTestCount,
      scannedFiles,
      elapsedMs: Math.round(performance.now() - t0),
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return full(`graph builder error (fail-closed): ${msg}`)
  }
}

/** Changed files of `base...HEAD` plus staged, unstaged, and untracked working-tree changes. */
export function changedFilesSince(repoRoot: string, base: string): string[] {
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  const out = new Set<string>()
  const add = (raw: string): void => {
    for (const line of raw.split(/\r?\n/)) {
      const f = toPosixRel(line.trim())
      if (f) out.add(f)
    }
  }
  add(git('diff', '--name-only', `${base}...HEAD`))
  add(git('diff', '--cached', '--name-only'))
  add(git('diff', '--name-only'))
  add(git('ls-files', '--others', '--exclude-standard'))
  return [...out].sort()
}

function main(argv: readonly string[]): number {
  let root = process.cwd()
  let changed: string[] | null = null
  let base: string | null = null
  let forceFull = false
  let maxClosureRatio: number | undefined
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--root') root = val()
    else if (a === '--changed') changed = [...(changed ?? []), ...val().split(',')]
    else if (a === '--changed-stdin') changed = [...(changed ?? []), ...readFileSync(0, 'utf8').split(/\r?\n/)]
    else if (a === '--base') base = val()
    else if (a === '--full') forceFull = true
    else if (a === '--max-ratio') maxClosureRatio = Number(val())
    else {
      process.stderr.write(`test-impact: unknown option ${a}\n`)
      return 2
    }
  }
  if (changed === null && base === null) {
    process.stderr.write('test-impact: pass --changed <files>, --changed-stdin, or --base <sha>\n')
    return 2
  }
  let files = changed ?? []
  if (base !== null) {
    try {
      files = [...files, ...changedFilesSince(root, base)]
    } catch {
      process.stdout.write(`${JSON.stringify({ ...computeImpactedTests(root, [], { forceFull: true }), reason: `cannot diff against base '${base}'` })}\n`)
      return 0
    }
  }
  process.stdout.write(`${JSON.stringify(computeImpactedTests(root, files, { forceFull, maxClosureRatio }))}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2))
}
