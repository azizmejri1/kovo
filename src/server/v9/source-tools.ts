/**
 * V9-B3 White-Box Jailed Source Tools — read-only, strictly `repoDir`-jailed `read_source`
 * and `grep_source` tools exposed ONLY when `repoDir` is configured (white-box mode).
 *
 * Security invariants:
 * - Resolves canonical `realpathSync(repoDir)` and rejects any `..` traversal, absolute path,
 *   control character, or symlink whose realpath escapes `repoDir`.
 * - Enforces a strict 256KB per-file cap, 120-line read window, and 25-hit literal substring
 *   grep cap.
 * - ZERO regexes, ZERO dynamic `RegExp`, ZERO network calls, ZERO mutations.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import type { CrownJewelAsset } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'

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
}

export interface GrepSourceArgs {
  readonly query?: unknown
  readonly pathPrefix?: unknown
  readonly maxMatches?: unknown
}

const MAX_SOURCE_FILE_BYTES = 256 * 1024
const MAX_READ_LINES = 120
const MAX_LINE_CHARS = 400
const MAX_GREP_MATCHES = 25
const MAX_GREP_FILES = 600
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

/** Read up to 120 numbered lines from one `repoDir`-jailed file (<= 256KB). */
export function executeReadSource(repoDir: string, args: ReadSourceArgs): string {
  if (typeof args.path !== 'string' || args.path.trim().length === 0) {
    return sourceError('read_source', 'INVALID_TOOL_ARGS', 'read_source requires a non-empty relative path string.', 'Pass path (e.g. "services/idp/index.ts") and optional startLine/endLine.')
  }
  const jailed = resolveJailedPath(repoDir, args.path, false)
  if (!jailed.ok) return sourceError('read_source', jailed.errorCode, jailed.message, jailed.hint)

  let st: ReturnType<typeof statSync>
  try {
    st = statSync(jailed.fullPath)
  } catch {
    return sourceError('read_source', 'PATH_NOT_FOUND', `Unable to stat '${jailed.relPath}'.`, 'Verify the file path with grep_source.')
  }
  if (!st.isFile()) {
    return sourceError('read_source', 'NOT_A_FILE', `'${jailed.relPath}' is a directory, not a file.`, 'Use grep_source with pathPrefix to find files inside that directory.')
  }
  if (st.size > MAX_SOURCE_FILE_BYTES) {
    return sourceError('read_source', 'FILE_TOO_LARGE', `'${jailed.relPath}' is ${st.size} bytes (limit ${MAX_SOURCE_FILE_BYTES}).`, 'Inspect a smaller source file or narrow search with grep_source.')
  }

  let buf: Buffer
  try {
    buf = readFileSync(jailed.fullPath)
  } catch (err) {
    return sourceError('read_source', 'READ_ERROR', err instanceof Error ? err.message : String(err), 'Retry on another readable source file.')
  }
  if (isLikelyBinary(buf)) {
    return sourceError('read_source', 'BINARY_FILE', `'${jailed.relPath}' appears to be a binary file.`, 'Read UTF-8 source files only.')
  }

  const rawLines = buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  const totalLines = rawLines.length
  const parsedStart = typeof args.startLine === 'number' && Number.isFinite(args.startLine) ? Math.floor(args.startLine) : 1
  const startLine = Math.max(1, Math.min(Math.max(1, totalLines), parsedStart))
  const parsedEnd = typeof args.endLine === 'number' && Number.isFinite(args.endLine) ? Math.floor(args.endLine) : startLine + MAX_READ_LINES - 1
  const endLine = Math.min(totalLines, Math.max(startLine, parsedEnd), startLine + MAX_READ_LINES - 1)
  const numbered: string[] = []
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const raw = rawLines[ln - 1] ?? ''
    const clipped = raw.length > MAX_LINE_CHARS ? `${raw.slice(0, MAX_LINE_CHARS)}...` : raw
    numbered.push(`${ln}: ${clipped}`)
  }
  return JSON.stringify({
    ok: true, tool: 'read_source', path: jailed.relPath, startLine, endLine, totalLines,
    truncated: endLine < totalLines, content: numbered.join('\n'),
  })
}

/** Literal case-insensitive substring search (ZERO regexes) across `repoDir`-jailed source files. */
export function executeGrepSource(repoDir: string, args: GrepSourceArgs): string {
  const query = typeof args.query === 'string' ? args.query.trim() : ''
  if (query.length === 0 || query.length > MAX_QUERY_CHARS) {
    return sourceError('grep_source', 'INVALID_TOOL_ARGS', `grep_source requires a non-empty literal query (1..${MAX_QUERY_CHARS} chars).`, 'Pass a literal case-insensitive substring such as route path, header name, or function name.')
  }
  const rawPrefix = typeof args.pathPrefix === 'string' ? args.pathPrefix : ''
  const jailed = resolveJailedPath(repoDir, rawPrefix, true)
  if (!jailed.ok) return sourceError('grep_source', jailed.errorCode, jailed.message, jailed.hint)

  const reqMax = typeof args.maxMatches === 'number' && Number.isFinite(args.maxMatches) ? Math.floor(args.maxMatches) : MAX_GREP_MATCHES
  const maxMatches = Math.min(MAX_GREP_MATCHES, Math.max(1, reqMax))
  const needle = query.toLowerCase()
  const matches: string[] = []
  const visitedDirs = new Set<string>()
  let filesScanned = 0
  let truncated = false

  const scanFile = (realFile: string): void => {
    if (matches.length >= maxMatches || filesScanned >= MAX_GREP_FILES) { truncated = true; return }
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
      if (!line.toLowerCase().includes(needle)) continue
      if (matches.length >= maxMatches) { truncated = true; return }
      const snippet = line.trim().slice(0, MAX_GREP_SNIPPET_CHARS)
      matches.push(`${rel}:${i + 1}: ${snippet}`)
    }
  }

  const walkDir = (dirPath: string): void => {
    if (matches.length >= maxMatches || filesScanned >= MAX_GREP_FILES) { truncated = true; return }
    if (visitedDirs.has(dirPath)) return
    visitedDirs.add(dirPath)
    let entries: string[]
    try { entries = readdirSync(dirPath).sort() } catch { return }
    for (const entry of entries) {
      if (matches.length >= maxMatches || filesScanned >= MAX_GREP_FILES) { truncated = true; return }
      const child = join(dirPath, entry)
      let lst: ReturnType<typeof lstatSync>
      try { lst = lstatSync(child) } catch { continue }
      let realChild: string
      try { realChild = lst.isSymbolicLink() ? realpathSync(child) : child } catch { continue }
      if (!isInsideRoot(jailed.canonicalRoot, realChild)) continue
      let st: ReturnType<typeof statSync>
      try { st = lst.isSymbolicLink() ? statSync(realChild) : lst } catch { continue }
      if (st.isDirectory()) {
        if (!EXCLUDED_DIRS.has(entry) && !entry.startsWith('.')) walkDir(realChild)
      } else if (st.isFile()) {
        scanFile(realChild)
      }
    }
  }

  try {
    const startStat = statSync(jailed.fullPath)
    if (startStat.isFile()) scanFile(jailed.fullPath)
    else if (startStat.isDirectory()) walkDir(jailed.fullPath)
  } catch {
    return sourceError('grep_source', 'READ_ERROR', `Unable to traverse '${jailed.relPath || '.'}'.`, 'Verify pathPrefix points to an existing directory or file inside the repository.')
  }

  return JSON.stringify({
    ok: true, tool: 'grep_source', query, pathPrefix: jailed.relPath,
    matchCount: matches.length, truncated, filesScanned, matches,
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
  asset: Pick<CrownJewelAsset, 'assetId' | 'category' | 'routes' | 'crossServiceSecretFlows'>,
  authXRayReport: AuthXRayReport | null | undefined,
  maxSlices = 3,
  linesPerSlice = 40,
): AuthXRayCodeSlice[] {
  const trimmedRepo = typeof repoDir === 'string' ? repoDir.trim() : ''
  if (trimmedRepo.length === 0 || !authXRayReport) return []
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
