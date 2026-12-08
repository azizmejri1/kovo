/**
 * V9-B3 White-Box Jailed Source Tools — read-only, strictly `repoDir`-jailed `read_source`
 * and `grep_source` tools exposed ONLY when `repoDir` is configured (white-box mode).
 *
 * Security invariants:
 * - Resolves canonical `realpathSync(repoDir)` and rejects any `..` traversal, absolute path, control character,
 *   symlinked path component, or secret-bearing file (read targets are minted by the shared `core/fs/scoped-path.ts` jail).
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
import { mintScopedRepoPath } from '../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from './engine-types.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { compileLinearRegex, MAX_REGEX_VM_STEPS } from './source-regex.ts'
import {
  isComputePoolRegistered, runComputeTask, UntrustedComputeAbortedError, type ComputeTaskRoute,
} from '../core/ports/runtime-discovery.ts'
import {
  isLikelyBinarySource as isLikelyBinary, scanGrepSourceTree, SOURCE_EXCLUDED_DIRS as EXCLUDED_DIRS,
  type GrepSourceScanRefusal, type GrepSourceScanRequest, type GrepSourceScanResult,
} from '../discovery/providers/phase0/untrusted-task-worker-entry.ts'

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
/**
 * Hard physical ceiling on one tool result's serialized bytes, equal to the durable transcript's per-string OOM guard
 * (`MAX_TRANSCRIPT_STRING_CHARS`) so a budgeted result is never re-mangled when the transcript persists it.
 */
const TOOL_RESULT_HARD_CEILING_BYTES = 64_000
/** Smallest honoured `toolResultBytes`: one result envelope plus a usable page always fits. */
const TOOL_RESULT_FLOOR_BYTES = 1024
/** grep_source default result budget: ~60 snippets fit the smallest downstream tool-result clip (16 KB hunter guard). */
const GREP_RESULT_DEFAULT_BYTES = 16 * 1024
/** Directory-listing default result budget (120 paths per page). */
const DIR_RESULT_DEFAULT_BYTES = 24 * 1024
/** Bytes reserved for the read_source envelope (path, line numbers, appRoot, hint) around the content window. */
const READ_ENVELOPE_RESERVE_BYTES = 2 * 1024

/** Per-call tool-result byte budget (C22-W1 threads `contextBudget.toolResultBytes`); omitted -> the tool's own default. */
export interface ToolResultBudget {
  readonly toolResultBytes?: number
}

/** Clamp a caller-supplied tool-result byte budget into `[1 KiB, 64,000]`; non-finite / non-positive -> `fallbackBytes`. */
export function resolveToolResultBytes(raw: number | undefined, fallbackBytes: number): number {
  const v = typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallbackBytes
  return Math.max(TOOL_RESULT_FLOOR_BYTES, Math.min(TOOL_RESULT_HARD_CEILING_BYTES, v))
}

/** Structured byte-cap metadata: present only when trailing page items were held back (never a silent drop). */
export interface ToolResultByteTruncation {
  readonly truncated: true
  readonly totalBytes: number
  readonly shownBytes: number
}

const jsonBytes = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8')

/**
 * Fit one paged tool result into `maxBytes`: trailing page items are held back (at least one item is kept) until
 * `build(shown, meta)` serializes within budget. `meta` is set exactly when items were held back, so the caller emits
 * `truncated / totalBytes / shownBytes` and advances its cursor by `shown.length` — held-back items stay reachable.
 */
export function fitPagedToolResult<T, R>(
  items: readonly T[], maxBytes: number, build: (shown: readonly T[], meta?: ToolResultByteTruncation) => R,
): { readonly result: R; readonly shown: readonly T[] } {
  const full = build(items)
  const totalBytes = jsonBytes(full)
  if (totalBytes <= maxBytes || items.length <= 1) return { result: full, shown: items }
  // `shownBytes: totalBytes` is a same-or-wider placeholder, so the measured rebuild below never grows past budget.
  const placeholder: ToolResultByteTruncation = { truncated: true, totalBytes, shownBytes: totalBytes }
  let n = items.length - 1
  while (n > 1 && jsonBytes(build(items.slice(0, n), placeholder)) > maxBytes) n -= 1
  const shown = items.slice(0, n)
  const shownBytes = jsonBytes(build(shown, placeholder))
  return { result: build(shown, { truncated: true, totalBytes, shownBytes }), shown }
}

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

  try {
    lstatSync(resolve(canonicalRoot, normalized))
  } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Path not found in repository: '${normalized.slice(0, 120)}'.`, hint: 'Use grep_source to discover valid file paths in the repository.' }
  }
  // The shared filesystem jail (core/fs/scoped-path.ts) mints the read target: every component is lstat-checked
  // (ANY symlink fails closed), containment is re-checked on the canonical path, and secret files are refused.
  const relPosix = segments.filter(seg => seg !== '' && seg !== '.').join('/')
  const scoped = mintScopedRepoPath(canonicalRoot, relPosix, { isSecretPath: isSecretWorkspacePath, allowSecretDirList: true })
  if (scoped === null) {
    if (isSecretWorkspacePath(relPosix)) {
      const message = `'${normalized.slice(0, 120)}' is a secret-bearing path.`
      return { ok: false, errorCode: 'SECRET_PATH', message, hint: 'Read source files only.' }
    }
    const message = `Symlinked path refused: '${normalized.slice(0, 120)}'.`
    return { ok: false, errorCode: 'SYMLINK_ESCAPE', message, hint: 'Only non-symlinked paths inside the repository may be read.' }
  }
  return { ok: true, canonicalRoot, fullPath: scoped, relPath: relPosix }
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

export type JailedSourceLines =
  | { readonly ok: true; readonly relPath: string; readonly lines: readonly string[] }
  | { readonly ok: false; readonly errorCode: string; readonly message: string; readonly hint: string }

/** Whole `rootDir`-jailed UTF-8 source file (<= 256 KB, never binary) as CRLF-normalized lines. */
export function loadJailedSourceLines(rootDir: string, rawPath: string): JailedSourceLines {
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
  return { ok: true, relPath: jailed.relPath, lines: buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l)) }
}

/**
 * Typed jailed read used by `read_source` and the white-box app auditor's follow-up reads. `rootDir` is the jail:
 * pass an App Unit root to confine reads to that app. Window = `maxLines` (default and max 800); a read without
 * `endLine` auto-extends to the end of the enclosing brace block; content is capped at 48 KB (serialized).
 */
export function readJailedSourceWindow(
  rootDir: string, rawPath: string,
  opts: { readonly startLine?: unknown; readonly endLine?: unknown; readonly maxLines?: unknown; readonly maxContentBytes?: number } = {},
): JailedReadResult {
  const loaded = loadJailedSourceLines(rootDir, rawPath)
  if (!loaded.ok) return loaded
  const jailed = loaded, rawLines = loaded.lines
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
  const contentBudget = Math.min(MAX_READ_CONTENT_BYTES, Math.max(TOOL_RESULT_FLOOR_BYTES, opts.maxContentBytes ?? MAX_READ_CONTENT_BYTES))
  const numbered: string[] = []
  let chars = 0, lastLine = startLine - 1
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const raw = rawLines[ln - 1] ?? ''
    const text = `${ln}: ${raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw}`
    const bytes = Buffer.byteLength(JSON.stringify(text), 'utf8') // escaped size: what the JSON tool result really carries
    if (numbered.length > 0 && chars + bytes > contentBudget) break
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
export function executeReadSource(repoDir: string, args: ReadSourceArgs, budget: ToolResultBudget = {}): string {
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
    const total = listing.entries.length
    const appRoot = nearestAppRoot(jailed.canonicalRoot, `${jailed.relPath}/_`)
    const maxBytes = resolveToolResultBytes(budget.toolResultBytes, DIR_RESULT_DEFAULT_BYTES)
    const { result } = fitPagedToolResult(listing.entries.slice(offset, offset + pageSize), maxBytes, (entries, meta) => {
      const page = sourcePageOf('dir', offset, entries.length, total)
      return {
        ok: true, tool: 'read_source', kind: 'directory', path: jailed.relPath, appRoot,
        entryCount: entries.length, totalEntries: total, total, offset, pageSize, hasMore: page.hasMore, nextCursor: page.nextCursor,
        nextOffset: page.hasMore ? offset + entries.length : null,
        ...(listing.walkTruncated ? { walkTruncated: true } : {}), ...meta, truncated: page.hasMore || listing.walkTruncated, entries,
        ...(page.hasMore ? { hint: `More entries: call read_source again with the same path and cursor "${page.nextCursor}".` } : {}),
      }
    })
    return JSON.stringify(result)
  }
  const maxContentBytes = resolveToolResultBytes(budget.toolResultBytes, MAX_READ_CONTENT_BYTES + READ_ENVELOPE_RESERVE_BYTES)
    - READ_ENVELOPE_RESERVE_BYTES
  const read = readJailedSourceWindow(repoDir, args.path, { ...args, maxContentBytes })
  if (!read.ok) return sourceError('read_source', read.errorCode, read.message, read.hint)
  return JSON.stringify({
    ok: true, tool: 'read_source', path: read.relPath, startLine: read.startLine, endLine: read.endLine, totalLines: read.totalLines,
    truncated: read.truncated, appRoot: nearestAppRoot(jailed.canonicalRoot, read.relPath), content: read.content,
    ...(read.truncated ? { nextStartLine: read.endLine + 1, hint: `More lines: call read_source with the same path and startLine ${read.endLine + 1}.` } : {}),
  })
}

type GrepPlan = {
  readonly query: string; readonly regexMode: boolean; readonly relPath: string
  readonly scan: GrepSourceScanRequest
}

/** Validate + jail one grep_source call (cheap, host-side); a string is the serialized tool error. */
function planGrepSource(repoDir: string, args: GrepSourceArgs): GrepPlan | string {
  const query = typeof args.query === 'string' ? args.query.trim() : ''
  if (query.length === 0 || query.length > MAX_QUERY_CHARS) {
    return sourceError('grep_source', 'INVALID_TOOL_ARGS', `grep_source requires a non-empty query (1..${MAX_QUERY_CHARS} chars).`, 'Pass a case-insensitive substring (route path, header name, function name) or a pattern with regex: true.')
  }
  const rawPrefix = typeof args.pathPrefix === 'string' ? args.pathPrefix : ''
  const jailed = resolveJailedPath(repoDir, rawPrefix, true)
  if (!jailed.ok) return sourceError('grep_source', jailed.errorCode, jailed.message, jailed.hint)
  const { offset, pageSize } = resolveSourcePage('grep', args, DEFAULT_SOURCE_PAGE_SIZE)
  return {
    query, regexMode: args.regex === true, relPath: jailed.relPath,
    scan: {
      canonicalRoot: jailed.canonicalRoot, start: jailed.fullPath, query, offset, pageSize, maxFiles: MAX_GREP_FILES,
      maxFileBytes: MAX_SOURCE_FILE_BYTES, maxRetained: MAX_GREP_RETAINED_MATCHES, maxSnippetChars: MAX_GREP_SNIPPET_CHARS,
    },
  }
}

const grepTraversalError = (plan: GrepPlan): string =>
  sourceError('grep_source', 'READ_ERROR', `Unable to traverse '${plan.relPath || '.'}'.`,
    'Verify pathPrefix points to an existing directory or file inside the repository.')

/** In-process scan (literal or step-budgeted Pike VM); a string is the serialized tool error. */
function scanGrepSourceInProcess(plan: GrepPlan): { scan: GrepSourceScanResult; regexExhausted: boolean } | string {
  const budget = { steps: 0 }
  let matchLine: ((line: string) => boolean) | undefined
  if (plan.regexMode) {
    try { matchLine = compileLinearRegex(plan.query, budget) } catch (err) {
      return sourceError('grep_source', 'INVALID_REGEX', `Unsupported regex: ${err instanceof Error ? err.message : String(err)}.`, 'Use literals, ., [classes], \\d\\w\\s, ^ $ \\b, (groups), |, * + ? {m,n} — no backreferences or lookaround; or drop regex for a literal search.')
    }
  }
  try {
    const scan = scanGrepSourceTree(plan.scan, matchLine, () => budget.steps > MAX_REGEX_VM_STEPS)
    if (scan.refused) return grepOutsideRepoError()
    return { scan, regexExhausted: budget.steps > MAX_REGEX_VM_STEPS }
  } catch {
    return grepTraversalError(plan)
  }
}

const grepOutsideRepoError = (): string =>
  sourceError('grep_source', 'PATH_OUTSIDE_REPO', 'Resolved path escapes the repository root.',
    'Pass a relative path strictly inside the repository.')

function renderGrepSource(plan: GrepPlan, scan: GrepSourceScanResult, regexExhausted: boolean, resultBudget: ToolResultBudget): string {
  const { query, regexMode } = plan, { offset, pageSize } = plan.scan
  const { reachable, totalMatches, filesScanned, filesDeferred, deadlineExceeded } = scan
  const maxBytes = resolveToolResultBytes(resultBudget.toolResultBytes, GREP_RESULT_DEFAULT_BYTES)
  // A byte-capped page advances the cursor by the matches actually shown, so held-back matches stay reachable.
  const { result } = fitPagedToolResult(scan.page, maxBytes, (shown, meta) => {
    const page = sourcePageOf('grep', offset, shown.length, reachable)
    return {
      ok: true, tool: 'grep_source', query, ...(regexMode ? { regex: true } : {}), pathPrefix: plan.relPath,
      matchCount: shown.length, totalMatches, total: reachable, offset, pageSize, hasMore: page.hasMore, nextCursor: page.nextCursor,
      nextOffset: page.hasMore ? offset + shown.length : null, ...meta,
      truncated: page.hasMore || filesDeferred > 0 || totalMatches > reachable || regexExhausted, filesScanned,
      ...(regexExhausted ? { regexBudgetExhausted: true } : {}), ...(deadlineExceeded ? { deadlineExceeded: true } : {}),
      ...(filesDeferred > 0 ? { filesDeferred } : {}), ...(totalMatches > reachable ? { unretainedMatches: totalMatches - reachable } : {}), matches: shown,
      ...(page.hasMore
        ? { hint: `More matches: call grep_source again with the same query/pathPrefix and cursor "${page.nextCursor}" (or narrow pathPrefix).` }
        : {}),
    }
  })
  return JSON.stringify(result)
}

/**
 * Case-insensitive search across `repoDir`-jailed source files, cursor-paged: literal substring by default, or the
 * linear-time Pike VM above with `regex: true`. The full prioritized file set is scanned once per call, `totalMatches`
 * counts every hit, and `{ offset, pageSize }` selects the returned window so every match stays reachable via `nextCursor`.
 */
export function executeGrepSource(repoDir: string, args: GrepSourceArgs, resultBudget: ToolResultBudget = {}): string {
  const plan = planGrepSource(repoDir, args)
  if (typeof plan === 'string') return plan
  const scanned = scanGrepSourceInProcess(plan)
  return typeof scanned === 'string' ? scanned : renderGrepSource(plan, scanned.scan, scanned.regexExhausted, resultBudget)
}

/** Discovery worker entry serving the `grep_source` scan on the `host-compute` lane (larger heap, 10s hard deadline). */
const GREP_SOURCE_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'host-compute', workerEntry: 'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts',
})
/** Hard pool deadline for one off-loop grep scan; the worker stops itself at the soft deadline and reports the rest as deferred. */
const GREP_SOURCE_TASK_TIMEOUT_MS = 10_000
const GREP_SOURCE_SOFT_DEADLINE_MS = 8_000

export interface GrepSourceAsyncOptions extends ToolResultBudget {
  readonly signal?: AbortSignal
}

/**
 * `grep_source` with the literal scan (the default mode) off the Node event loop on the `host-compute` worker lane, so
 * concurrent auditors scanning thousands of files never stall the host. Regex queries compile to the step-budgeted VM
 * and stay in process (the discovery worker layer cannot load the engine VM). A missing compute pool (composition-root
 * misconfiguration), a pool timeout or saturation is a structured tool error, never a silent synchronous re-scan on
 * the event loop.
 */
export async function executeGrepSourceAsync(repoDir: string, args: GrepSourceArgs, opts: GrepSourceAsyncOptions = {}): Promise<string> {
  const plan = planGrepSource(repoDir, args)
  if (typeof plan === 'string') return plan
  if (plan.regexMode) return executeGrepSource(repoDir, args, opts)
  if (!isComputePoolRegistered()) {
    return sourceError('grep_source', 'COMPUTE_POOL_UNAVAILABLE', 'No off-loop compute pool is registered for literal grep_source scans.',
      'Use grep_source with regex: true, or read_source on a known file.')
  }
  let scan: GrepSourceScanResult | GrepSourceScanRefusal
  try {
    scan = await runComputeTask<GrepSourceScanResult | GrepSourceScanRefusal>('grep_source',
      { ...plan.scan, softDeadlineMs: GREP_SOURCE_SOFT_DEADLINE_MS },
      { timeoutMs: GREP_SOURCE_TASK_TIMEOUT_MS, ...(opts.signal ? { signal: opts.signal } : {}) }, GREP_SOURCE_ROUTE)
  } catch (err) {
    return grepWorkerError(plan, err, opts.signal)
  }
  return scan.refused ? grepOutsideRepoError() : renderGrepSource(plan, scan, false, opts)
}

function grepWorkerError(plan: GrepPlan, err: unknown, signal: AbortSignal | undefined): string {
  const name = err instanceof Error ? err.name : ''
  if (signal?.aborted || err instanceof UntrustedComputeAbortedError) {
    return sourceError('grep_source', 'ABORTED', 'grep_source was aborted before the scan finished.', 'Retry once the run is active again.')
  }
  if (name === 'UntrustedComputeTimeoutError') {
    return sourceError('grep_source', 'GREP_DEADLINE_EXCEEDED', `grep_source exceeded its ${GREP_SOURCE_TASK_TIMEOUT_MS}ms scan deadline.`,
      'Narrow pathPrefix to the backend package or use a more specific query.')
  }
  if (name === 'UntrustedComputeQueueFullError') {
    return sourceError('grep_source', 'GREP_BUSY', 'The off-loop grep lane is saturated by concurrent scans.',
      'Retry shortly, or narrow pathPrefix so the scan finishes faster.')
  }
  return grepTraversalError(plan)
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
