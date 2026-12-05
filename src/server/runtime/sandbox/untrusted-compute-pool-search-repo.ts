/**
 * Bounded off-host repository scanner backing the `search_repo` untrusted-compute task (`R4-H-15`).
 * Re-exported verbatim by `untrusted-compute-pool.ts`.
 */
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
} from 'node:fs'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import { compileSafeClaimRegex, MAX_CLAIM_REGEX_HAYSTACK } from '../../safe-regex.ts'
import { clampInt } from './untrusted-compute-pool-contract.ts'

export type SearchRepoTruncationReason =
  | 'max_matches'
  | 'max_files'
  | 'max_bytes'
  | 'deadline_exceeded'

export interface SearchRepoWorkerRequest {
  /** Canonical jailed target file or directory path resolved by the host. */
  realTarget: string
  /** Canonical POSIX path relative to repos root ('' when searching the root). */
  relPosix: string
  query: string
  regex: boolean
  caseSensitive: boolean
  maxMatches: number
  maxFiles?: number
  maxFileBytes?: number
  maxBytes?: number
  maxLineChars?: number
  deadlineMs?: number
}

export interface SearchRepoWorkerResult {
  query: string
  mode: 'literal' | 'regex'
  pathPrefix: string
  filesScanned: number
  matchCount: number
  truncated: boolean
  truncationReason?: SearchRepoTruncationReason
  timedOut?: boolean
  deadlineMs: number
  maxBytes: number
  bytesScanned: number
  elapsedMs: number
  matches: Array<{ path: string; line: number; text: string }>
}

const WORKER_REPO_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.docker',
  '.azure',
  '.gcloud',
  '.terraform',
])
const WORKER_REPO_SENSITIVE_FILES = new Set([
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  '.netrc',
  '.npmrc',
  '.pypirc',
  '.pgpass',
  '.my.cnf',
  '.git-credentials',
])
const WORKER_REPO_SENSITIVE_EXT_RE = /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i
const WORKER_REPO_SAFE_ENV_TEMPLATE_RE = /^\.env\.(?:example|sample|template|dist|defaults?)$/i
const WORKER_REPO_SOURCE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|rb|php|cs|c|cpp|h|hpp|swift|scala)$/i

// kovo-cap: physical:SEARCH_REPO_SCAN_OOM_GUARD — default files scanned per search_repo walk.
const DEFAULT_WORKER_SEARCH_FILES = 4_000
const DEFAULT_WORKER_SEARCH_FILE_BYTES = 512 * 1024
// kovo-cap: physical:SEARCH_REPO_SCAN_OOM_GUARD — default per-match line excerpt width.
const DEFAULT_WORKER_SEARCH_LINE_CHARS = 240

function isSensitiveWorkerRepoSegment(
  segment: string,
  isDir: boolean,
  parentSegments: readonly string[],
): boolean {
  const lower = segment.toLowerCase()
  if (WORKER_REPO_SKIP_DIRS.has(lower)) return true
  if (isDir) return false
  if (WORKER_REPO_SENSITIVE_FILES.has(lower)) return true
  if (WORKER_REPO_SENSITIVE_EXT_RE.test(lower)) return true
  if (
    lower === '.env' ||
    (lower.startsWith('.env.') && !WORKER_REPO_SAFE_ENV_TEMPLATE_RE.test(lower))
  )
    return true
  if (
    parentSegments.some(p => p.toLowerCase() === 'credentials') &&
    !WORKER_REPO_SOURCE_EXT_RE.test(lower)
  )
    return true
  return false
}

/**
 * Open `absPath` with `O_NOFOLLOW` and validate the opened descriptor via `fstat` (no `lstat` →
 * `readFile` TOCTOU window): symlinks (ELOOP), non-regular files, empty and oversize files are
 * rejected fail-closed with `null`. `budgetExceeded` is invoked with the size before any read.
 */
export function readRegularFileNoFollow(
  absPath: string,
  maxFileBytes: number,
  budgetExceeded: (size: number) => boolean = () => false,
): Buffer | null {
  let fd: number | undefined
  try {
    fd = openSync(absPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    if (!st.isFile() || st.size === 0 || st.size > maxFileBytes) return null
    if (budgetExceeded(st.size)) return null
    const buf = Buffer.alloc(st.size)
    let read = 0
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, read)
      if (n <= 0) break
      read += n
    }
    return buf.subarray(0, read)
  } catch {
    return null
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function isWorkerBinaryBuffer(buf: Buffer): boolean {
  const probeLen = Math.min(buf.length, 8_192)
  for (let i = 0; i < probeLen; i += 1) {
    if (buf[i] === 0) return true
  }
  return false
}

/**
 * Single authoritative bounded repository scanner shared by the off-host `search_repo` worker
 * (`R4-H-15`) and sync test-compat entrypoints. Enforces `searchRepoMaxBytes`, `searchRepoDeadlineMs`,
 * skip-list hygiene, binary filtering, and `compileSafeClaimRegex`.
 */
export function executeSearchRepoScan(request: SearchRepoWorkerRequest): SearchRepoWorkerResult {
  const startedAt = performance.now()
  const query = typeof request.query === 'string' ? request.query : ''
  if (!query || query.length > 256) {
    throw new Error('search_repo query must be a non-empty string up to 256 characters.')
  }
  const budgets = resolveRunSafetyBudgets({
    overrides: {
      ...(request.deadlineMs !== undefined ? { searchRepoDeadlineMs: request.deadlineMs } : {}),
      ...(request.maxBytes !== undefined ? { searchRepoMaxBytes: request.maxBytes } : {}),
    },
  })
  const deadlineMs = budgets.searchRepoDeadlineMs
  const maxBytes = budgets.searchRepoMaxBytes
  const maxMatches = clampInt(request.maxMatches, 50, 1, 200)
  const maxFiles = clampInt(request.maxFiles, DEFAULT_WORKER_SEARCH_FILES, 1, 16_000)
  const maxFileBytes = clampInt(
    request.maxFileBytes,
    DEFAULT_WORKER_SEARCH_FILE_BYTES,
    1024,
    4 * 1024 * 1024,
  )
  const maxLineChars = clampInt(request.maxLineChars, DEFAULT_WORKER_SEARCH_LINE_CHARS, 32, 1024)
  const useRegex = request.regex === true
  const caseSensitive = request.caseSensitive === true

  let regexMatcher: RegExp | null = null
  const literalNeedle = caseSensitive ? query : query.toLowerCase()
  if (useRegex) {
    // Compile without `i`/`u` flags so V8's linear-time fallback engine engages (R3-H-11).
    const compiled = compileSafeClaimRegex(query, { flags: '', maxLength: 256 })
    if (!compiled.ok) {
      throw new Error(
        `Unsafe or invalid search_repo regex rejected: ${compiled.reason} Use literal search (regex: false) or a simpler linear pattern.`,
      )
    }
    regexMatcher = compiled.regex
  }

  const startStat = lstatSync(request.realTarget)
  const matches: Array<{ path: string; line: number; text: string }> = []
  let filesScanned = 0
  let totalBytesScanned = 0
  let truncated = false
  let truncationReason: SearchRepoTruncationReason | undefined
  let timedOut = false

  const checkDeadline = (): boolean => {
    if (performance.now() - startedAt >= deadlineMs) {
      truncated = true
      timedOut = true
      truncationReason = 'deadline_exceeded'
      return true
    }
    return false
  }

  const scanFile = (absPath: string, relPosix: string): void => {
    if (truncated) return
    if (checkDeadline()) return
    if (matches.length >= maxMatches) {
      truncated = true
      truncationReason = 'max_matches'
      return
    }
    if (filesScanned >= maxFiles) {
      truncated = true
      truncationReason = 'max_files'
      return
    }
    if (totalBytesScanned >= maxBytes) {
      truncated = true
      truncationReason = 'max_bytes'
      return
    }
    const buf = readRegularFileNoFollow(absPath, maxFileBytes, size => {
      if (totalBytesScanned > 0 && totalBytesScanned + size > maxBytes) {
        truncated = true
        truncationReason = 'max_bytes'
        return true
      }
      return false
    })
    if (!buf) return
    if (isWorkerBinaryBuffer(buf)) return
    filesScanned += 1
    totalBytesScanned += buf.length
    const lines = buf.toString('utf8').split(/\r?\n/)
    const checkMask = regexMatcher ? 3 : 31
    for (let i = 0; i < lines.length; i += 1) {
      if ((i & checkMask) === 0 && checkDeadline()) return
      const line = lines[i]!
      let matched = false
      if (regexMatcher) {
        const haystack =
          line.length > MAX_CLAIM_REGEX_HAYSTACK ? line.slice(0, MAX_CLAIM_REGEX_HAYSTACK) : line
        matched = regexMatcher.test(haystack)
      } else {
        matched = (caseSensitive ? line : line.toLowerCase()).includes(literalNeedle)
      }
      if (!matched) continue
      if (matches.length >= maxMatches) {
        truncated = true
        truncationReason = 'max_matches'
        return
      }
      matches.push({
        path: `/repos/${relPosix}`,
        line: i + 1,
        text: line.trimEnd().slice(0, maxLineChars),
      })
    }
  }

  if (startStat.isFile()) {
    scanFile(request.realTarget, request.relPosix)
  } else if (startStat.isDirectory()) {
    const stack: Array<{ absDir: string; relPrefix: string; parents: string[] }> = [
      {
        absDir: request.realTarget,
        relPrefix: request.relPosix,
        parents: request.relPosix ? request.relPosix.split('/') : [],
      },
    ]
    while (stack.length > 0 && !truncated) {
      if (checkDeadline()) break
      const cur = stack.pop()!
      let entries
      try {
        entries = readdirSync(cur.absDir, { withFileTypes: true }).sort((a, b) =>
          a.name.localeCompare(b.name),
        )
      } catch {
        continue
      }
      const subdirs: Array<{ absDir: string; relPrefix: string; parents: string[] }> = []
      for (const entry of entries) {
        if (truncated) break
        if (entry.isSymbolicLink()) continue
        const isDir = entry.isDirectory()
        const isFile = entry.isFile()
        if (!isDir && !isFile) continue
        if (isSensitiveWorkerRepoSegment(entry.name, isDir, cur.parents)) continue
        const childAbs = join(cur.absDir, entry.name)
        const childRel = cur.relPrefix ? `${cur.relPrefix}/${entry.name}` : entry.name
        if (isDir) {
          subdirs.push({
            absDir: childAbs,
            relPrefix: childRel,
            parents: [...cur.parents, entry.name],
          })
        } else {
          scanFile(childAbs, childRel)
          if (truncated) break
          if (matches.length >= maxMatches) {
            truncated = true
            truncationReason = 'max_matches'
            break
          }
          if (filesScanned >= maxFiles) {
            truncated = true
            truncationReason = 'max_files'
            break
          }
          if (totalBytesScanned >= maxBytes) {
            truncated = true
            truncationReason = 'max_bytes'
            break
          }
        }
      }
      for (let i = subdirs.length - 1; i >= 0; i -= 1) {
        stack.push(subdirs[i]!)
      }
    }
  }

  return {
    query,
    mode: useRegex ? 'regex' : 'literal',
    pathPrefix: request.relPosix ? `/repos/${request.relPosix}` : '/repos',
    filesScanned,
    matchCount: matches.length,
    truncated,
    ...(truncationReason ? { truncationReason } : {}),
    ...(timedOut ? { timedOut: true } : {}),
    deadlineMs,
    maxBytes,
    bytesScanned: totalBytesScanned,
    elapsedMs: Math.max(0, Math.round(performance.now() - startedAt)),
    matches,
  }
}
