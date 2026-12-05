/**
 * V9-B3 White-Box Jailed Source Tools — read-only, strictly `repoDir`-jailed `read_source`
 * and `grep_source` tools exposed ONLY when `repoDir` is configured (white-box mode).
 *
 * Security invariants:
 * - Resolves canonical `realpathSync(repoDir)` and rejects any `..` traversal, absolute path,
 *   control character, or symlink whose realpath escapes `repoDir`.
 * - Enforces a strict 256KB per-file cap and a whole-file read window (C17: 800 lines / 48 KB per call, cursor-paged
 *   beyond via `nextStartLine`; a `startLine`-only read auto-extends to the end of the enclosing brace block). grep_source and directory listings are cursor-paged
 *   (`{ offset?, pageSize? }` -> `{ matches, nextCursor, hasMore, totalMatches }`): the page size only bounds one tool
 *   result (context guard), never the reachable result set — every hit stays reachable by paging. grep_source scans files in
 *   prioritized order (route / resolver / guard surfaces first, fair-shared across monorepo packages) so a large frontend
 *   package can never starve the backend (`discovery/workspace-file-budget.ts`); symlinks are never followed by the walk.
 * - App-unit awareness: a directory `path` returns a bounded sibling-file listing, and every file
 *   read reports its nearest App Unit root (closest ancestor carrying a package/repo marker).
 * - grep_source is a literal substring search by default; opt-in `regex: true` runs a bounded Pike-VM (Thompson NFA,
 *   linear time in line length x program size, step-budgeted) — never the backtracking `RegExp` engine.
 * - ZERO regex literals, ZERO dynamic `RegExp`, ZERO network calls, ZERO mutations.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { enumerateWorkspaceFiles, selectWorkspaceFiles, workspaceEnumerationCeiling } from '../discovery/workspace-file-budget.ts'

export interface AuthXRayCodeSlice {
  readonly file: string
  readonly startLine: number
  readonly endLine: number
  readonly reason: string
  readonly code: string
}

export interface ReadSourceArgs {
  readonly path?: unknown
  readonly startLine?: unknown
  readonly endLine?: unknown
  /** Opt-in read window (1..800 lines); defaults to 800 (whole file). Content is always capped at 48 KB. */
  readonly maxLines?: unknown
  /** Directory listings only: cursor page (`offset` / `cursor` from a previous `nextCursor`, `pageSize`). */
  readonly offset?: unknown
  readonly cursor?: unknown
  readonly pageSize?: unknown
}

export type JailedReadResult =
  | {
    readonly ok: true; readonly relPath: string; readonly startLine: number; readonly endLine: number
    readonly totalLines: number; readonly truncated: boolean; readonly content: string
  }
  | { readonly ok: false; readonly errorCode: string; readonly message: string; readonly hint: string }

export interface GrepSourceArgs {
  readonly query?: unknown
  /** Opt-in linear-time regex mode (case-insensitive Pike VM; no backreferences / lookaround). */
  readonly regex?: unknown
  readonly pathPrefix?: unknown
  /** Legacy alias of `pageSize`. */
  readonly maxMatches?: unknown
  /** 0-based index of the first match to return (or pass the previous result's `nextCursor` as `cursor`). */
  readonly offset?: unknown
  readonly cursor?: unknown
  /** Matches per page (default 25, max 60); paging reaches every match. */
  readonly pageSize?: unknown
}

/** One cursor page over a complete, deterministically ordered result set. */
export interface SourcePage {
  readonly offset: number
  readonly pageSize: number
  readonly nextCursor: string | null
  readonly hasMore: boolean
}

const MAX_SOURCE_FILE_BYTES = 256 * 1024
// kovo-cap: render:whole-file read window per call (C17: 120 -> 800); the rest stays reachable via nextStartLine
const MAX_READ_LINES = 800
/**
 * Serialized (JSON-escaped UTF-8) content bytes per read: ~48 KB once the result envelope is added, so a maximal read
 * always fits `CODE_MEMO_MAX_SUMMARY_BYTES` (48 KiB) and is never memo-rejected as oversize.
 */
const MAX_READ_CONTENT_BYTES = 46 * 1024
/** Directory-walk OOM guard (directories visited per listing); hitting it is reported as `walkTruncated`. */
const MAX_DIR_WALK_DIRS = 2000
const APP_ROOT_MARKERS: readonly string[] = [
  'package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'Cargo.toml', 'Gemfile', 'composer.json', 'pom.xml', 'build.gradle', 'deno.json',
]
const MAX_LINE_CHARS = 400
/** Default grep / directory page size (one tool result's context share — never a reachability cap). */
// kovo-cap: render:cursor page window; the tail stays reachable via nextCursor
const DEFAULT_SOURCE_PAGE_SIZE = 25
// kovo-cap: render:cursor page window; the tail stays reachable via nextCursor
const DEFAULT_DIR_PAGE_SIZE = 120
/**
 * Largest page one call may request: ~60 grep snippets stay under the smallest downstream tool-result clip (16 KB hunter
 * byte guard), so a page is never mid-JSON truncated; further results are reached via `nextCursor`.
 */
// kovo-cap: render:max cursor page per call; further results via nextCursor
const MAX_SOURCE_PAGE_SIZE = 60
/** Total matches retained per grep scan (OOM guard far above any page; `totalMatches` keeps counting past it). */
const MAX_GREP_RETAINED_MATCHES = 20_000
/** Files scanned per grep_source call; selection is prioritized + fair-shared across workspace packages (`selectWorkspaceFiles`). */
const MAX_GREP_FILES = 6000
const MAX_GREP_SNIPPET_CHARS = 180
const MAX_QUERY_CHARS = 200
const EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.cache', 'vendor', '__pycache__',
])

function sourceError(tool: 'read_source' | 'grep_source', errorCode: string, message: string, hint: string): string {
  return JSON.stringify({ ok: false, tool, errorCode, message: message.slice(0, 260), hint })
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

function isInsideRoot(canonicalRoot: string, candidate: string): boolean {
  return candidate === canonicalRoot || candidate.startsWith(`${canonicalRoot}${sep}`)
}

function isLikelyBinary(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096)
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true
  }
  return false
}

function toPosixRelative(canonicalRoot: string, fullPath: string): string {
  const rel = relative(canonicalRoot, fullPath)
  return sep === '/' ? rel : rel.split(sep).join('/')
}

type JailResult =
  | { readonly ok: true; readonly canonicalRoot: string; readonly fullPath: string; readonly relPath: string }
  | { readonly ok: false; readonly errorCode: string; readonly message: string; readonly hint: string }

function resolveJailedPath(repoDir: string, rawPath: string, allowEmptyRoot: boolean): JailResult {
  let canonicalRoot: string
  try {
    canonicalRoot = realpathSync(repoDir)
    if (!statSync(canonicalRoot).isDirectory()) {
      return { ok: false, errorCode: 'REPO_UNAVAILABLE', message: 'Configured repoDir is not a directory.', hint: 'Proceed using live HTTP probes.' }
    }
  } catch {
    return { ok: false, errorCode: 'REPO_UNAVAILABLE', message: 'Configured repoDir does not exist or is unreadable.', hint: 'Proceed using live HTTP probes.' }
  }

  const trimmed = rawPath.trim()
  if (hasControlChar(trimmed)) {
    return { ok: false, errorCode: 'INVALID_PATH', message: 'Path contains control characters.', hint: 'Pass a clean repo-relative path like src/index.ts.' }
  }
  let normalized = trimmed.split('\\').join('/')
  while (normalized.startsWith('./')) normalized = normalized.slice(2)
  if (normalized.length === 0 || normalized === '.') {
    if (allowEmptyRoot) return { ok: true, canonicalRoot, fullPath: canonicalRoot, relPath: '' }
    return { ok: false, errorCode: 'INVALID_PATH', message: 'Path must be a non-empty repo-relative file path.', hint: 'Use grep_source to locate files, then pass a relative path to read_source.' }
  }
  if (normalized.startsWith('/') || (normalized.length >= 2 && normalized[1] === ':')) {
    return { ok: false, errorCode: 'PATH_OUTSIDE_REPO', message: `Absolute paths are not allowed: '${normalized.slice(0, 80)}'.`, hint: 'Pass a relative path inside the repository (no leading slash).' }
  }
  const segments = normalized.split('/')
  if (segments.some(seg => seg === '..')) {
    return { ok: false, errorCode: 'PATH_TRAVERSAL', message: `Path traversal ('..') is forbidden: '${normalized.slice(0, 80)}'.`, hint: 'Pass a relative path strictly inside the repository.' }
  }

  const lexical = resolve(canonicalRoot, normalized)
  if (!isInsideRoot(canonicalRoot, lexical)) {
    return { ok: false, errorCode: 'PATH_OUTSIDE_REPO', message: 'Resolved path escapes the repository root.', hint: 'Pass a relative path strictly inside the repository.' }
  }
  try {
    lstatSync(lexical)
  } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Path not found in repository: '${normalized.slice(0, 120)}'.`, hint: 'Use grep_source to discover valid file paths in the repository.' }
  }
  let real: string
  try {
    real = realpathSync(lexical)
  } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Target path could not be resolved: '${normalized.slice(0, 120)}'.`, hint: 'Verify the path exists and is not a broken symlink.' }
  }
  if (!isInsideRoot(canonicalRoot, real)) {
    return { ok: false, errorCode: 'SYMLINK_ESCAPE', message: `Symlink escapes repository root: '${normalized.slice(0, 120)}'.`, hint: 'Only files whose real path resides inside the repository may be read.' }
  }
  return { ok: true, canonicalRoot, fullPath: real, relPath: toPosixRelative(canonicalRoot, real) }
}

function clampInt(raw: unknown, lo: number, hi: number): number | undefined {
  return typeof raw === 'number' && Number.isFinite(raw) ? Math.max(lo, Math.min(hi, Math.floor(raw))) : undefined
}

/** Last line (1-based) of the brace-balanced block opening at/after `startLine`, bounded by `maxEnd`; undefined when none closes. */
function enclosingBlockEnd(rawLines: readonly string[], startLine: number, maxEnd: number): number | undefined {
  let depth = 0, opened = false
  for (let ln = startLine; ln <= maxEnd; ln += 1) {
    for (const ch of rawLines[ln - 1] ?? '') {
      if (ch === '{') { depth += 1; opened = true } else if (ch === '}') depth -= 1
    }
    if (opened && depth <= 0) return ln
  }
  return undefined
}

/** Nearest ancestor directory (posix, repo-relative; '' = repo root) of `relPath` carrying a package/repo marker. */
function nearestAppRoot(canonicalRoot: string, relPath: string): string {
  const segs = relPath.split('/').slice(0, -1)
  for (let n = segs.length; n > 0; n -= 1) {
    const dir = segs.slice(0, n).join('/')
    for (const marker of APP_ROOT_MARKERS) {
      try { if (statSync(join(canonicalRoot, dir, marker)).isFile()) return dir } catch { /* absent */ }
    }
  }
  return ''
}

/**
 * Typed jailed read used by `read_source` and the white-box app auditor's follow-up reads. `rootDir` is the jail:
 * pass an App Unit root to confine reads to that app. Window = `maxLines` (default and max 800); a read without
 * `endLine` auto-extends to the end of the enclosing brace block; content is capped at 48 KB (serialized).
 */
export function readJailedSourceWindow(
  rootDir: string, rawPath: string, opts: { readonly startLine?: unknown; readonly endLine?: unknown; readonly maxLines?: unknown } = {},
): JailedReadResult {
  const jailed = resolveJailedPath(rootDir, rawPath, false)
  if (!jailed.ok) return jailed
  let st: ReturnType<typeof statSync>
  try { st = statSync(jailed.fullPath) } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Unable to stat '${jailed.relPath}'.`, hint: 'Verify the file path with grep_source.' }
  }
  if (!st.isFile()) {
    return { ok: false, errorCode: 'NOT_A_FILE', message: `'${jailed.relPath}' is a directory, not a file.`, hint: 'Pass the directory path to read_source to list its source files.' }
  }
  if (st.size > MAX_SOURCE_FILE_BYTES) {
    return { ok: false, errorCode: 'FILE_TOO_LARGE', message: `'${jailed.relPath}' is ${st.size} bytes (limit ${MAX_SOURCE_FILE_BYTES}).`, hint: 'Inspect a smaller source file or narrow search with grep_source.' }
  }
  let buf: Buffer
  try { buf = readFileSync(jailed.fullPath) } catch (err) {
    return { ok: false, errorCode: 'READ_ERROR', message: (err instanceof Error ? err.message : String(err)).slice(0, 260), hint: 'Retry on another readable source file.' }
  }
  if (isLikelyBinary(buf)) return { ok: false, errorCode: 'BINARY_FILE', message: `'${jailed.relPath}' appears to be a binary file.`, hint: 'Read UTF-8 source files only.' }

  const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  const totalLines = rawLines.length
  const startLine = Math.max(1, Math.min(Math.max(1, totalLines), clampInt(opts.startLine, 1, Number.MAX_SAFE_INTEGER) ?? 1))
  const explicitWindow = clampInt(opts.maxLines, 1, MAX_READ_LINES)
  const window = explicitWindow ?? MAX_READ_LINES
  const requestedEnd = clampInt(opts.endLine, 1, Number.MAX_SAFE_INTEGER)
  let endLine: number
  if (requestedEnd !== undefined) endLine = Math.min(totalLines, Math.max(startLine, requestedEnd), startLine + window - 1)
  else {
    // startLine-only reads finish the enclosing handler block (bounded) instead of cutting mid-function.
    const blockEnd = startLine > 1 || explicitWindow !== undefined
      ? enclosingBlockEnd(rawLines, startLine, Math.min(totalLines, startLine + MAX_READ_LINES - 1)) : undefined
    endLine = Math.min(totalLines, Math.max(startLine + window - 1, blockEnd ?? 0))
  }
  const numbered: string[] = []
  let chars = 0, lastLine = startLine - 1
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const raw = rawLines[ln - 1] ?? ''
    const text = `${ln}: ${raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw}`
    const bytes = Buffer.byteLength(JSON.stringify(text), 'utf8') // escaped size: what the JSON tool result really carries
    if (numbered.length > 0 && chars + bytes > MAX_READ_CONTENT_BYTES) break
    numbered.push(text); chars += bytes; lastLine = ln
  }
  return { ok: true, relPath: jailed.relPath, startLine, endLine: lastLine, totalLines, truncated: lastLine < totalLines, content: numbered.join('\n') }
}

/**
 * Resolve one cursor page: `cursor` (a previous `nextCursor`, `"<kind>:<offset>"` or a bare number) wins over `offset`;
 * `pageSize` (legacy alias `maxMatches`) clamps to 1..max(MAX_SOURCE_PAGE_SIZE, defaultPageSize).
 */
export function resolveSourcePage(kind: string, args: { readonly offset?: unknown; readonly cursor?: unknown; readonly pageSize?: unknown; readonly maxMatches?: unknown }, defaultPageSize: number): { offset: number; pageSize: number } {
  let offset = clampInt(args.offset, 0, Number.MAX_SAFE_INTEGER) ?? 0
  const rawCursor = typeof args.cursor === 'number' ? String(args.cursor) : typeof args.cursor === 'string' ? args.cursor.trim() : ''
  if (rawCursor) {
    const body = rawCursor.startsWith(`${kind}:`) ? rawCursor.slice(kind.length + 1) : rawCursor
    const n = Number(body)
    if (Number.isFinite(n) && n >= 0) offset = Math.floor(n)
  }
  const maxPage = Math.max(MAX_SOURCE_PAGE_SIZE, defaultPageSize)
  const pageSize = clampInt(args.pageSize, 1, maxPage) ?? clampInt(args.maxMatches, 1, maxPage) ?? defaultPageSize
  return { offset, pageSize }
}

/** Page metadata over a result set of `total` items. */
export function sourcePageOf(kind: string, offset: number, pageSize: number, total: number): SourcePage {
  const end = offset + pageSize
  const hasMore = end < total
  return { offset, pageSize, nextCursor: hasMore ? `${kind}:${end}` : null, hasMore }
}

/** Sorted, jailed source-file listing under one directory (App Unit sibling discovery for `read_source`); paged by the caller. */
function listJailedDirectory(canonicalRoot: string, fullDir: string): { entries: string[]; walkTruncated: boolean } {
  const entries: string[] = [], queue: string[] = [fullDir], visited = new Set<string>()
  let walkTruncated = false
  while (queue.length > 0) {
    const dir = queue.shift()!
    if (visited.has(dir)) continue
    if (visited.size >= MAX_DIR_WALK_DIRS) { walkTruncated = true; break }
    visited.add(dir)
    let names: string[]
    try { names = readdirSync(dir).sort() } catch { continue }
    for (const name of names) {
      if (EXCLUDED_DIRS.has(name) || name.startsWith('.')) continue
      const child = join(dir, name)
      let real: string, st: ReturnType<typeof statSync>
      try { real = realpathSync(child); if (!isInsideRoot(canonicalRoot, real)) continue; st = statSync(real) } catch { continue }
      if (st.isDirectory()) { queue.push(real); continue }
      if (!st.isFile() || st.size > MAX_SOURCE_FILE_BYTES) continue
      entries.push(toPosixRelative(canonicalRoot, real))
    }
  }
  return { entries, walkTruncated }
}

/** Read one `repoDir`-jailed file window (<= 256KB file; see {@link readJailedSourceWindow}) or list a jailed directory (cursor-paged). */
export function executeReadSource(repoDir: string, args: ReadSourceArgs): string {
  if (typeof args.path !== 'string' || args.path.trim().length === 0) {
    return sourceError('read_source', 'INVALID_TOOL_ARGS', 'read_source requires a non-empty relative path string.', 'Pass path (e.g. "services/idp/index.ts") and optional startLine/endLine/maxLines.')
  }
  const jailed = resolveJailedPath(repoDir, args.path, false)
  if (!jailed.ok) return sourceError('read_source', jailed.errorCode, jailed.message, jailed.hint)
  let isDir = false
  try { isDir = statSync(jailed.fullPath).isDirectory() } catch { /* stat errors surface from the file read below */ }
  if (isDir) {
    const listing = listJailedDirectory(jailed.canonicalRoot, jailed.fullPath)
    const { offset, pageSize } = resolveSourcePage('dir', args, DEFAULT_DIR_PAGE_SIZE)
    const page = sourcePageOf('dir', offset, pageSize, listing.entries.length)
    const entries = listing.entries.slice(offset, offset + pageSize)
    return JSON.stringify({
      ok: true, tool: 'read_source', kind: 'directory', path: jailed.relPath, appRoot: nearestAppRoot(jailed.canonicalRoot, `${jailed.relPath}/_`),
      entryCount: entries.length, totalEntries: listing.entries.length, offset, pageSize, hasMore: page.hasMore, nextCursor: page.nextCursor,
      truncated: page.hasMore || listing.walkTruncated, ...(listing.walkTruncated ? { walkTruncated: true } : {}), entries,
      ...(page.hasMore ? { hint: `More entries: call read_source again with the same path and cursor "${page.nextCursor}".` } : {}),
    })
  }
  const read = readJailedSourceWindow(repoDir, args.path, args)
  if (!read.ok) return sourceError('read_source', read.errorCode, read.message, read.hint)
  return JSON.stringify({
    ok: true, tool: 'read_source', path: read.relPath, startLine: read.startLine, endLine: read.endLine, totalLines: read.totalLines,
    truncated: read.truncated, appRoot: nearestAppRoot(jailed.canonicalRoot, read.relPath), content: read.content,
    ...(read.truncated ? { nextStartLine: read.endLine + 1, hint: `More lines: call read_source with the same path and startLine ${read.endLine + 1}.` } : {}),
  })
}

/**
 * Linear-time regex for `grep_source({ regex: true })`: a parsed pattern compiles to a Pike VM (Thompson NFA) program and
 * every line is simulated with a de-duplicated thread list, so cost is O(line length x program size) — immune to ReDoS
 * by construction. Case-insensitive (ASCII); supports literals, `.`, `[...]` classes with ranges / negation, `\d\w\s`
 * (and negations), `^ $`, groups `(...)` / `(?:...)`, `|`, and `* + ? {m} {m,} {m,n}` (lazy `?` accepted). Backreferences
 * and lookaround are rejected (they need backtracking).
 */
type CharPred = (c: number) => boolean
type RxNode =
  | { readonly k: 'char'; readonly p: CharPred } | { readonly k: 'bol' } | { readonly k: 'eol' }
  | { readonly k: 'cat'; readonly xs: readonly RxNode[] } | { readonly k: 'alt'; readonly xs: readonly RxNode[] }
  | { readonly k: 'rep'; readonly x: RxNode; readonly min: number; readonly max: number }
type RxInst =
  | { op: 'char'; p: CharPred } | { op: 'split'; x: number; y: number } | { op: 'jmp'; x: number } | { op: 'bol' | 'eol' | 'match' }
// kovo-cap: physical:REGEX_VM_PROGRAM_GUARD — compiled instructions after `{m,n}` expansion (per-character work bound)
const MAX_REGEX_PROGRAM_INSTRUCTIONS = 2048
// kovo-cap: physical:REGEX_VM_STEP_GUARD — VM thread steps per grep_source call (CPU bound; reported as regexBudgetExhausted)
const MAX_REGEX_VM_STEPS = 50_000_000

const upper = (c: number): number => (c >= 97 && c <= 122 ? c - 32 : c)
const isDigit: CharPred = c => c >= 48 && c <= 57
const isWord: CharPred = c => isDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
const isSpace: CharPred = c => c === 32 || (c >= 9 && c <= 13)
const ci = (p: CharPred): CharPred => c => p(c) || p(upper(c))

class RxParser {
  i = 0
  readonly src: string
  constructor(src: string) { this.src = src }
  fail(msg: string): never { throw new Error(`${msg} at offset ${this.i}`) }
  peek(): string { return this.src[this.i] ?? '' }
  alt(): RxNode {
    const xs = [this.cat()]
    while (this.peek() === '|') { this.i += 1; xs.push(this.cat()) }
    return xs.length === 1 ? xs[0]! : { k: 'alt', xs }
  }
  cat(): RxNode {
    const xs: RxNode[] = []
    while (this.i < this.src.length && this.peek() !== '|' && this.peek() !== ')') xs.push(this.repeat(this.atom()))
    return { k: 'cat', xs }
  }
  repeat(x: RxNode): RxNode {
    for (;;) {
      const ch = this.peek()
      let min: number, max: number
      if (ch === '*') [min, max] = [0, Infinity]
      else if (ch === '+') [min, max] = [1, Infinity]
      else if (ch === '?') [min, max] = [0, 1]
      else if (ch === '{' && isDigit(this.src.charCodeAt(this.i + 1))) [min, max] = this.braces()
      else return x
      if (ch !== '{') this.i += 1
      if (this.peek() === '?') this.i += 1 // lazy: same boolean match result
      if (max < min) this.fail('invalid repetition range')
      x = { k: 'rep', x, min, max }
    }
  }
  braces(): [number, number] {
    const close = this.src.indexOf('}', this.i)
    if (close < 0) this.fail('unterminated {m,n}')
    const [a = '', b] = this.src.slice(this.i + 1, close).split(',')
    this.i = close + 1
    const min = Number(a), max = b === undefined ? min : b === '' ? Infinity : Number(b)
    if (!Number.isInteger(min) || !(Number.isInteger(max) || max === Infinity)) this.fail('invalid {m,n}')
    // A zero-width group repeated {m} emits nothing, so the instruction cap alone cannot bound the compile-time loop.
    const bound = Math.max(min, max === Infinity ? 0 : max)
    if (bound > MAX_REGEX_PROGRAM_INSTRUCTIONS) this.fail(`{m,n} bound above ${MAX_REGEX_PROGRAM_INSTRUCTIONS}`)
    return [min, max]
  }
  atom(): RxNode {
    const ch = this.src[this.i++] ?? ''
    if (ch === '(') {
      if (this.peek() === '?') {
        if (this.src[this.i + 1] !== ':') this.fail('lookaround / named groups are not supported')
        this.i += 2
      }
      const inner = this.alt()
      if (this.src[this.i++] !== ')') this.fail('unbalanced (')
      return inner
    }
    if (ch === '^' || ch === '$') return { k: ch === '^' ? 'bol' : 'eol' }
    if (ch === '.') return { k: 'char', p: () => true }
    if (ch === '[') return { k: 'char', p: this.charClass() }
    if (ch === '\\') return { k: 'char', p: this.escape() }
    if (ch === '*' || ch === '+' || ch === '?' || ch === ')') this.fail(`unexpected '${ch}'`)
    const code = ch.charCodeAt(0)
    return { k: 'char', p: ci(c => c === code) }
  }
  escape(): CharPred {
    const ch = this.src[this.i++] ?? ''
    if (!ch) this.fail('trailing backslash')
    if (isDigit(ch.charCodeAt(0))) this.fail('backreferences are not supported')
    const classes: Record<string, CharPred> = {
      d: isDigit, w: isWord, s: isSpace, D: c => !isDigit(c), W: c => !isWord(c), S: c => !isSpace(c),
    }
    const named: Record<string, number> = { n: 10, r: 13, t: 9 }
    if (classes[ch]) return classes[ch]!
    const code = named[ch] ?? ch.charCodeAt(0)
    return ci(c => c === code)
  }
  charClass(): CharPred {
    const negate = this.peek() === '^' && ++this.i > 0
    const parts: CharPred[] = []
    let first = true
    while (this.i < this.src.length && (this.peek() !== ']' || first)) {
      first = false
      const ch = this.src[this.i++] ?? ''
      if (ch === '\\') { parts.push(this.escape()); continue }
      const lo = ch.charCodeAt(0)
      if (this.peek() === '-' && this.src[this.i + 1] !== undefined && this.src[this.i + 1] !== ']') {
        const hi = this.src.charCodeAt(this.i + 1)
        this.i += 2
        if (hi < lo) this.fail('invalid class range')
        parts.push(c => c >= lo && c <= hi)
      } else parts.push(c => c === lo)
    }
    if (this.peek() !== ']') this.fail('unterminated [')
    this.i += 1
    const any = ci(c => parts.some(p => p(c)))
    return negate ? c => !any(c) : any
  }
}

function emitRx(n: RxNode, prog: RxInst[]): void {
  if (prog.length > MAX_REGEX_PROGRAM_INSTRUCTIONS) throw new Error(`pattern expands past ${MAX_REGEX_PROGRAM_INSTRUCTIONS} instructions`)
  if (n.k === 'char' || n.k === 'bol' || n.k === 'eol') { prog.push(n.k === 'char' ? { op: 'char', p: n.p } : { op: n.k }); return }
  if (n.k === 'cat') { for (const x of n.xs) emitRx(x, prog); return }
  if (n.k === 'alt') {
    const jumps: Array<{ op: 'jmp'; x: number }> = []
    n.xs.forEach((x, i) => {
      const split = i < n.xs.length - 1 ? { op: 'split' as const, x: prog.length + 1, y: 0 } : null
      if (split) prog.push(split)
      emitRx(x, prog)
      if (split) { const j = { op: 'jmp' as const, x: 0 }; prog.push(j); jumps.push(j); split.y = prog.length }
    })
    for (const j of jumps) j.x = prog.length
    return
  }
  for (let r = 0; r < n.min; r += 1) emitRx(n.x, prog)
  if (n.max === Infinity) {
    const at = prog.length, split = { op: 'split' as const, x: at + 1, y: 0 }
    prog.push(split); emitRx(n.x, prog); prog.push({ op: 'jmp', x: at })
    split.y = prog.length
    return
  }
  const splits: Array<{ op: 'split'; x: number; y: number }> = []
  for (let r = n.min; r < n.max; r += 1) {
    const split = { op: 'split' as const, x: prog.length + 1, y: 0 }
    prog.push(split); splits.push(split)
    emitRx(n.x, prog)
  }
  for (const s of splits) s.y = prog.length
}

/** Compile a pattern into a case-insensitive line matcher sharing one step budget; throws on unsupported syntax. */
function compileLinearRegex(pattern: string, budget: { steps: number }): (line: string) => boolean {
  const parser = new RxParser(pattern), ast = parser.alt()
  if (parser.i < pattern.length) parser.fail('unbalanced )')
  const prog: RxInst[] = []
  emitRx(ast, prog)
  prog.push({ op: 'match' })
  let gen = 0, mark = new Int32Array(prog.length).fill(-1)
  return (raw: string): boolean => {
    const line = raw.toLowerCase()
    let clist: number[] = [], nlist: number[] = []
    const add = (list: number[], pc0: number, pos: number): boolean => {
      const stack = [pc0]
      while (stack.length > 0) {
        const pc = stack.pop()!
        if (mark[pc] === gen) continue
        mark[pc] = gen
        budget.steps += 1
        const inst = prog[pc]!
        if (inst.op === 'match') return true
        if (inst.op === 'jmp') stack.push(inst.x)
        else if (inst.op === 'split') stack.push(inst.y, inst.x)
        else if (inst.op === 'bol') { if (pos === 0) stack.push(pc + 1) }
        else if (inst.op === 'eol') { if (pos === line.length) stack.push(pc + 1) }
        else list.push(pc)
      }
      return false
    }
    gen += 1
    if (add(clist, 0, 0)) return true
    for (let pos = 0; pos < line.length; pos += 1) {
      if (budget.steps > MAX_REGEX_VM_STEPS) return false
      gen += 1
      const c = line.charCodeAt(pos)
      for (const pc of clist) if ((prog[pc] as { op: 'char'; p: CharPred }).p(c) && add(nlist, pc + 1, pos + 1)) return true
      if (add(nlist, 0, pos + 1)) return true // unanchored: a fresh thread starts at every position
      ;[clist, nlist] = [nlist, []]
    }
    return false
  }
}

/**
 * Case-insensitive search across `repoDir`-jailed source files, cursor-paged: literal substring by default, or the
 * linear-time Pike VM above with `regex: true`. The full prioritized file set is scanned once per call, `totalMatches`
 * counts every hit, and `{ offset, pageSize }` selects the returned window so every match stays reachable via `nextCursor`.
 */
export function executeGrepSource(repoDir: string, args: GrepSourceArgs): string {
  const query = typeof args.query === 'string' ? args.query.trim() : ''
  if (query.length === 0 || query.length > MAX_QUERY_CHARS) {
    return sourceError('grep_source', 'INVALID_TOOL_ARGS', `grep_source requires a non-empty query (1..${MAX_QUERY_CHARS} chars).`, 'Pass a case-insensitive substring (route path, header name, function name) or a pattern with regex: true.')
  }
  const rawPrefix = typeof args.pathPrefix === 'string' ? args.pathPrefix : ''
  const jailed = resolveJailedPath(repoDir, rawPrefix, true)
  if (!jailed.ok) return sourceError('grep_source', jailed.errorCode, jailed.message, jailed.hint)

  const { offset, pageSize } = resolveSourcePage('grep', args, DEFAULT_SOURCE_PAGE_SIZE)
  const needle = query.toLowerCase(), regexMode = args.regex === true, budget = { steps: 0 }
  let matchLine = (line: string): boolean => line.toLowerCase().includes(needle)
  if (regexMode) {
    try { matchLine = compileLinearRegex(query, budget) } catch (err) {
      return sourceError('grep_source', 'INVALID_REGEX', `Unsupported regex: ${err instanceof Error ? err.message : String(err)}.`, 'Use literals, ., [classes], \\d\\w\\s, ^ $, (groups), |, * + ? {m,n} — no backreferences or lookaround; or drop regex for a literal search.')
    }
  }
  const matches: string[] = []
  let filesScanned = 0, filesDeferred = 0, totalMatches = 0

  const scanFile = (realFile: string): void => {
    if (filesScanned >= MAX_GREP_FILES || budget.steps > MAX_REGEX_VM_STEPS) return
    let st: ReturnType<typeof statSync>
    try { st = statSync(realFile) } catch { return }
    if (!st.isFile() || st.size > MAX_SOURCE_FILE_BYTES) return
    let buf: Buffer
    try { buf = readFileSync(realFile) } catch { return }
    if (isLikelyBinary(buf)) return
    filesScanned += 1
    const rel = toPosixRelative(jailed.canonicalRoot, realFile)
    const lines = buf.toString('utf8').split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!
      if (!matchLine(line)) continue
      totalMatches += 1
      if (matches.length < MAX_GREP_RETAINED_MATCHES) matches.push(`${rel}:${i + 1}: ${line.trim().slice(0, MAX_GREP_SNIPPET_CHARS)}`)
    }
  }

  try {
    const startStat = statSync(jailed.fullPath)
    if (startStat.isFile()) scanFile(jailed.fullPath)
    else if (startStat.isDirectory()) {
      const walk = enumerateWorkspaceFiles(jailed.fullPath, {
        maxEntries: workspaceEnumerationCeiling(MAX_GREP_FILES),
        includeDir: name => !EXCLUDED_DIRS.has(name) && !name.startsWith('.'),
        includeFile: (_name, _rel, size) => size <= MAX_SOURCE_FILE_BYTES,
      })
      const picked = selectWorkspaceFiles(walk.entries, MAX_GREP_FILES)
      if (walk.enumerationCapped || picked.deferred > 0) filesDeferred = picked.deferred + (walk.enumerationCapped ? 1 : 0)
      for (const entry of picked.selected) if (isInsideRoot(jailed.canonicalRoot, entry.full)) scanFile(entry.full)
    }
  } catch {
    return sourceError('grep_source', 'READ_ERROR', `Unable to traverse '${jailed.relPath || '.'}'.`, 'Verify pathPrefix points to an existing directory or file inside the repository.')
  }

  const reachable = matches.length
  const page = sourcePageOf('grep', offset, pageSize, reachable)
  const shown = matches.slice(offset, offset + pageSize)
  return JSON.stringify({
    ok: true, tool: 'grep_source', query, ...(regexMode ? { regex: true } : {}), pathPrefix: jailed.relPath,
    matchCount: shown.length, totalMatches, offset, pageSize, hasMore: page.hasMore, nextCursor: page.nextCursor,
    truncated: page.hasMore || filesDeferred > 0 || totalMatches > reachable || budget.steps > MAX_REGEX_VM_STEPS, filesScanned,
    ...(budget.steps > MAX_REGEX_VM_STEPS ? { regexBudgetExhausted: true } : {}),
    ...(filesDeferred > 0 ? { filesDeferred } : {}), ...(totalMatches > reachable ? { unretainedMatches: totalMatches - reachable } : {}), matches: shown,
    ...(page.hasMore ? { hint: `More matches: call grep_source again with the same query/pathPrefix and cursor "${page.nextCursor}" (or narrow pathPrefix).` } : {}),
  })
}

interface SliceCandidate {
  readonly file: string
  readonly line: number
  readonly priority: number
  readonly reason: string
}

const SLICE_LINE_CHARS = 180

function readJailedSliceWindow(
  repoDir: string,
  file: string,
  anchorLine: number,
  linesPerSlice: number,
  reason: string,
): AuthXRayCodeSlice | null {
  const jailed = resolveJailedPath(repoDir, file, false)
  if (!jailed.ok) return null
  let st: ReturnType<typeof statSync>
  try { st = statSync(jailed.fullPath) } catch { return null }
  if (!st.isFile() || st.size > MAX_SOURCE_FILE_BYTES) return null
  let buf: Buffer
  try { buf = readFileSync(jailed.fullPath) } catch { return null }
  if (isLikelyBinary(buf)) return null
  const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  if (rawLines.length === 0) return null
  const startLine = Math.max(1, Math.min(rawLines.length, Math.floor(anchorLine) - 4))
  const endLine = Math.min(rawLines.length, startLine + linesPerSlice - 1)
  const numbered: string[] = []
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const raw = rawLines[ln - 1] ?? ''
    const clipped = raw.length > SLICE_LINE_CHARS ? `${raw.slice(0, SLICE_LINE_CHARS)}...` : raw
    numbered.push(`${ln}: ${clipped}`)
  }
  return { file: jailed.relPath, startLine, endLine, reason, code: numbered.join('\n') }
}

/**
 * Pure, generic, strictly `repoDir`-jailed helper that extracts concise code slices around the
 * top flagged Auth X-Ray asymmetries, write/unguarded route handlers, and cross-service secret
 * edges belonging to one Crown-Jewel Asset so white-box runs see exact handler logic on Turn 1.
 */
export function extractAuthXRayCodeSlices(
  repoDir: string,
  asset: Pick<CrownJewelAsset, 'assetId' | 'category' | 'routes' | 'crossServiceSecretFlows'> & { readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[] },
  authXRayReport: AuthXRayReport | null | undefined,
  maxSlices = 3,
  linesPerSlice = 40,
): AuthXRayCodeSlice[] {
  const trimmedRepo = typeof repoDir === 'string' ? repoDir.trim() : ''
  const hasDossiers = (asset.codeAuditHypotheses?.length ?? 0) > 0
  if (trimmedRepo.length === 0 || (!authXRayReport && !hasDossiers)) return []
  const clampedMax = Math.min(6, Math.max(1, Number.isFinite(maxSlices) ? Math.floor(maxSlices) : 3))
  const clampedLines = Math.min(MAX_READ_LINES, Math.max(10, Number.isFinite(linesPerSlice) ? Math.floor(linesPerSlice) : 40))

  const assetPaths = new Set<string>()
  const assetServices = new Set<string>()
  for (const r of asset.routes) {
    assetPaths.add(normalizePathTemplate(r.pathTemplate))
    if (r.origin.startsWith('service:')) assetServices.add(r.origin.slice('service:'.length).toLowerCase())
  }
  const assetFlowIds = new Set(asset.crossServiceSecretFlows.map(f => f.identifier.toLowerCase()))

  const candidates: SliceCandidate[] = []
  if (authXRayReport) {
    for (const a of authXRayReport.asymmetries) {
      if (!assetPaths.has(normalizePathTemplate(a.path))) continue
      candidates.push({
        file: a.file, line: a.line, priority: a.severity === 'high' ? 100 : 80,
        reason: `${a.kind} [${a.severity}] ${a.method} ${a.path} (expected ${a.expectedGuard})`,
      })
    }
    for (const r of authXRayReport.routes) {
      if (!assetPaths.has(normalizePathTemplate(r.path))) continue
      const priority = r.methodFamily === 'write' ? (r.guards.length === 0 ? 70 : 60) : (r.guards.length === 0 ? 55 : 40)
      const guardText = r.guards.length > 0 ? r.guards.map(g => g.name).slice(0, 3).join(',') : 'none'
      candidates.push({
        file: r.file, line: r.line, priority,
        reason: `handler ${r.method} ${r.path} (${r.service}, guards=${guardText})`,
      })
    }
    for (const edge of authXRayReport.secretEdges) {
      if (!edge.crossService) continue
      const flowMatch = assetFlowIds.has(edge.identifier.toLowerCase())
      const svcMatch = edge.services.some(s => assetServices.has(s.toLowerCase()))
      if (!flowMatch && !svcMatch) continue
      const ep = edge.consumers[0] ?? edge.producers[0]
      if (!ep) continue
      candidates.push({
        file: ep.file, line: ep.line, priority: flowMatch ? 65 : 50,
        reason: `cross-service ${edge.kind} '${edge.displayName}' (${edge.services.slice(0, 3).join(' -> ')})`,
      })
    }
  }

  // Code-guided verification dossiers (white-box app auditor): deterministic static/sibling/SCA leads outrank
  // medium X-ray asymmetries; LLM-audited dossiers rank with unguarded write handlers; related middleware/sink files fill spare slots.
  for (const h of asset.codeAuditHypotheses ?? []) {
    const ext = h as { readonly evidenceSource?: unknown; readonly relatedFiles?: unknown }
    const evidence = typeof ext.evidenceSource === 'string' ? ext.evidenceSource : undefined
    const route = h.routeOrAction ?? (h.pathTemplate ? `${h.method ?? 'GET'} ${h.pathTemplate}` : '')
    if (typeof h.file === 'string' && h.file.trim().length > 0 && (evidence !== undefined || !authXRayReport)) {
      const anchor = typeof h.line === 'number' && h.line > 0 ? h.line : 1
      candidates.push({
        file: h.file, line: anchor, priority: evidence && evidence !== 'llm_audit' ? 105 : 72,
        reason: `code-guided dossier [${evidence ?? 'code_audit'}]${route ? ` ${route}` : ''}`.slice(0, 160),
      })
    }
    if (Array.isArray(ext.relatedFiles)) {
      for (const rel of ext.relatedFiles.slice(0, 2)) {
        if (typeof rel !== 'string' || rel.trim().length === 0) continue
        candidates.push({
          file: rel.trim(), line: 1, priority: 68,
          reason: `related middleware/sink for ${route || h.file || h.id}`.slice(0, 160),
        })
      }
    }
  }

  candidates.sort((a, b) => b.priority - a.priority || a.file.localeCompare(b.file) || a.line - b.line)
  const overlapRadius = Math.max(10, Math.floor(clampedLines / 2))
  const chosen: Array<{ file: string; line: number }> = []
  const slices: AuthXRayCodeSlice[] = []
  for (const c of candidates) {
    if (slices.length >= clampedMax) break
    if (chosen.some(prev => prev.file === c.file && Math.abs(prev.line - c.line) < overlapRadius)) continue
    const slice = readJailedSliceWindow(trimmedRepo, c.file, c.line, clampedLines, c.reason)
    if (!slice) continue
    chosen.push({ file: c.file, line: c.line })
    slices.push(slice)
  }
  return slices
}
