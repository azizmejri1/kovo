/** Hardened git process + metadata/symlink sanitization, clone args, history mining, API size preflight (split from `github-repo-sync.ts`). */
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { mineSecurityRelevantCommitDiffs } from '../discovery/graph/program-graph.ts'
import { type NamedSecret, redact } from '../redact.ts'
import {
  DEFAULT_CLONE_DEPTH,
  type GitTreeBlobEntry,
  type RepoCommitDiffMining,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
} from './github-repo-sync-types.ts'

export const defaultCloneTimeoutMs = 120_000
export const defaultMaxCommitDiffs = 20

export function buildHardenedGitCloneArgs(input: {
  repoUrl: string
  stagingDir: string
  depth?: number
  allowLocalFileProtocol?: boolean
  noCheckout?: boolean
}): string[] {
  const depth = Math.max(1, Math.min(Math.floor(input.depth ?? DEFAULT_CLONE_DEPTH), 100))
  const fileProtocolPolicy = input.allowLocalFileProtocol ? 'user' : 'never'
  const args = [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    `protocol.file.allow=${fileProtocolPolicy}`,
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
    '-c',
    'fetch.recurseSubmodules=false',
    'clone',
    '--depth',
    String(depth),
    '--single-branch',
    '--no-tags',
    '--no-recurse-submodules',
  ]
  if (input.noCheckout !== false) {
    args.push('--no-checkout')
  }
  args.push('--', input.repoUrl, input.stagingDir)
  return args
}

export function runGit(
  args: string[],
  env: NodeJS.ProcessEnv,
  secrets: readonly NamedSecret[],
  signal?: AbortSignal,
  timeoutMs = defaultCloneTimeoutMs,
): Promise<{ stdout: string; stderr: string }> {
  signal?.throwIfAborted()
  const deadline = signal
    ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs)
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('git', args, {
      env,
      signal: deadline,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const outChunks: Buffer[] = []
    const errChunks: Buffer[] = []
    let outLen = 0
    let errLen = 0
    const cap = 256 * 1024
    child.stdout.on('data', (chunk: Buffer) => {
      if (outLen < cap) {
        outChunks.push(chunk.subarray(0, cap - outLen))
        outLen += chunk.length
      }
    })
    child.stderr.on('data', (chunk: Buffer) => {
      if (errLen < cap) {
        errChunks.push(chunk.subarray(0, cap - errLen))
        errLen += chunk.length
      }
    })
    child.once('error', err => {
      if (deadline.aborted) {
        rejectPromise(new Error(`git ${args[0] ?? ''} aborted or timed out.`))
      } else {
        rejectPromise(new Error(redact(err.message, secrets)))
      }
    })
    child.once('close', code => {
      const stdout = redact(Buffer.concat(outChunks).toString('utf8'), secrets)
      const stderr = redact(Buffer.concat(errChunks).toString('utf8'), secrets)
      if (code === 0) {
        resolvePromise({ stdout, stderr })
      } else {
        const detail = (stderr || stdout).trim().slice(0, 300)
        rejectPromise(new Error(`git ${args[0] ?? ''} failed (exit ${code}): ${detail}`))
      }
    })
  })
}

export function chmodTreeReadable(dirPath: string): void {
  try {
    chmodSync(dirPath, 0o755)
    for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
      const fullPath = join(dirPath, entry.name)
      const st = lstatSync(fullPath)
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) chmodTreeReadable(fullPath)
      else if (st.isFile()) chmodSync(fullPath, 0o644)
    }
  } catch {
    /* best-effort */
  }
}

function stripGitSymlinks(dirPath: string): void {
  let entries
  try {
    entries = readdirSync(dirPath, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const fullPath = join(dirPath, entry.name)
    try {
      if (lstatSync(fullPath).isSymbolicLink()) {
        rmSync(fullPath, { force: true })
      } else if (entry.isDirectory()) {
        stripGitSymlinks(fullPath)
      }
    } catch {
      /* best-effort */
    }
  }
}

const NEUTRALIZED_GIT_ATTRIBUTES_CONTENT =
  '* -text -crlf -ident -working-tree-encoding -filter -eol\n'
const MAX_GITATTRIBUTES_BLOB_BYTES = 256 * 1024

/**
 * Write `.git/info/attributes` neutralizing every built-in and custom checkout transform
 * (`text`, `crlf`, `ident`, `working-tree-encoding`, `filter`, `eol`) so repo `.gitattributes`
 * cannot amplify checked-out bytes on disk (R4-H-18).
 */
export function writeNeutralizedGitAttributes(gitDir: string): void {
  const infoDir = join(gitDir, 'info')
  try {
    if (existsSync(infoDir)) {
      const st = lstatSync(infoDir)
      if (st.isSymbolicLink() || !st.isDirectory()) {
        rmSync(infoDir, { recursive: true, force: true })
      }
    }
  } catch {
    /* best-effort */
  }
  mkdirSync(infoDir, { recursive: true, mode: 0o755 })
  const attrsPath = join(infoDir, 'attributes')
  try {
    if (existsSync(attrsPath) && lstatSync(attrsPath).isSymbolicLink()) {
      rmSync(attrsPath, { force: true })
    }
  } catch {
    /* best-effort */
  }
  writeFileSync(attrsPath, NEUTRALIZED_GIT_ATTRIBUTES_CONTENT, { mode: 0o644 })
  chmodSync(attrsPath, 0o644)
}

/** Strip credentials/headers/filters from `.git/config`, neutralize hooks & `.git/info/attributes` before mounting. */
export function sanitizeGitMetadata(gitDir: string): void {
  stripGitSymlinks(gitDir)
  const configPath = join(gitDir, 'config')
  try {
    if (existsSync(configPath)) {
      const raw = readFileSync(configPath, 'utf8')
      const sections: string[] = []
      let skippingUnsafeSection = false
      for (const line of raw.split('\n')) {
        const section = /^\s*\[([^\]]+)\]\s*$/.exec(line)
        if (section) {
          skippingUnsafeSection = /^(?:credential|filter)(?:\s|$)/i.test(section[1]!)
          if (!skippingUnsafeSection) sections.push(line)
          continue
        }
        if (skippingUnsafeSection) continue
        if (
          /extraheader/i.test(line) ||
          /^\s*(?:username|password|token|attributesfile|autocrlf|eol|safecrlf)\s*=/i.test(line)
        ) {
          continue
        }
        sections.push(line.replace(/(https?:\/\/)[^/@\s]+@/gi, '$1'))
      }
      writeFileSync(configPath, sections.join('\n'), { mode: 0o644 })
      chmodSync(configPath, 0o644)
    }
  } catch {
    /* best-effort: mount remains read-only */
  }
  try {
    writeNeutralizedGitAttributes(gitDir)
  } catch {
    /* best-effort; re-enforced fail-closed before checkout */
  }
  const hooksDir = join(gitDir, 'hooks')
  try {
    if (existsSync(hooksDir)) {
      for (const entry of readdirSync(hooksDir, { withFileTypes: true })) {
        if (entry.isFile()) chmodSync(join(hooksDir, entry.name), 0o644)
      }
    }
  } catch {
    /* best-effort */
  }
}

/** PATH_MAX bound (larger mode-120000 placeholders are escaping); `ls-files` budget sized for the file cap (fail closed). */
const SYMLINK_PLACEHOLDER_MAX_BYTES = 4096
const SYMLINK_INDEX_SCAN_MAX_BUFFER_BYTES = 128 * 1024 * 1024
const SYMLINK_INDEX_SCAN_TIMEOUT_MS = 60_000
const ESCAPING_SYMLINK_WARNING_MAX_PATHS = 5

/**
 * Delete every git mode-120000 placeholder (plain text under `core.symlinks=false`) whose target escapes the root
 * or cannot be proven in-root (oversized, non-regular, unreadable). Fails closed when a `.git` index is unreadable.
 */
function stripEscapingGitSymlinkPlaceholders(
  resolvedRoot: string,
  onEscaping: (relPath: string, removed: boolean) => void,
): void {
  try {
    if (lstatSync(join(resolvedRoot, '.git')).isSymbolicLink()) return
  } catch {
    return
  }
  let lsOut: string
  try {
    lsOut = execFileSync(
      'git',
      [
        '-C',
        resolvedRoot,
        '-c',
        'safe.directory=*',
        '-c',
        'core.fsmonitor=false',
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'core.symlinks=false',
        '-c',
        'protocol.file.allow=never',
        '-c',
        'protocol.ext.allow=never',
        'ls-files',
        '-s',
        '-z',
      ],
      {
        encoding: 'utf8',
        timeout: SYMLINK_INDEX_SCAN_TIMEOUT_MS,
        maxBuffer: SYMLINK_INDEX_SCAN_MAX_BUFFER_BYTES,
        stdio: ['ignore', 'pipe', 'ignore'],
      },
    )
  } catch (err) {
    // Fail closed: without the index we cannot prove no escaping mode-120000 placeholder survives.
    throw new Error(
      `Unable to inspect git index for symlink entries: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  for (const rec of lsOut.split('\0')) {
    const tabIdx = rec.startsWith('120000 ') ? rec.indexOf('\t') : -1
    const relPath = tabIdx < 0 ? '' : rec.slice(tabIdx + 1)
    if (!relPath) continue
    const entryFullPath = resolve(resolvedRoot, relPath)
    // Index path itself escapes the root; never touch anything outside rootDir.
    if (!entryFullPath.startsWith(resolvedRoot + sep)) {
      onEscaping(relPath, false)
      continue
    }
    let st
    try {
      st = lstatSync(entryFullPath)
    } catch {
      continue
    } // Not materialized on disk: nothing to read or index.
    let escapes = true // Oversized, non-regular, or unreadable placeholders cannot be proven in-root.
    if (st.isFile() && st.size <= SYMLINK_PLACEHOLDER_MAX_BYTES) {
      try {
        const logicalTarget = resolve(
          dirname(entryFullPath),
          readFileSync(entryFullPath, 'utf8').trim(),
        )
        escapes = !(logicalTarget === resolvedRoot || logicalTarget.startsWith(resolvedRoot + sep))
      } catch {
        /* unreadable: stays escaping */
      }
    }
    if (!escapes) continue
    rmSync(entryFullPath, { recursive: true, force: true })
    onEscaping(relPath, true)
  }
}

export function isSymlinkEscapingRoot(fullPath: string, resolvedRoot: string): boolean {
  try {
    const rawTarget = readlinkSync(fullPath)
    const logicalTarget = resolve(dirname(fullPath), rawTarget)
    if (!(logicalTarget === resolvedRoot || logicalTarget.startsWith(resolvedRoot + sep)))
      return true
  } catch {
    return true
  }
  try {
    const realTarget = realpathSync(fullPath)
    return !(realTarget === resolvedRoot || realTarget.startsWith(resolvedRoot + sep))
  } catch {
    // Dangling symlink: logicalTarget already checked above; reject dangling relative escapes
    // and treat any unreadable/broken target conservatively as escaping if outside root.
    return false
  }
}

/**
 * Inspect an entire cloned repository tree (including `.git` and dependency dirs):
 * - Unconditionally strips all OS symlinks so read-only mounts and patch tooling never traverse links.
 * - Deletes escaping/unprovable git mode-120000 placeholders (see `stripEscapingGitSymlinkPlaceholders`).
 * - When `rejectEscaping` is true (default), throws if any OS or git-tracked symlink targets outside `rootDir`
 *   (after stripping). When false, callers receive `escapingSymlinks` and must surface a warning.
 */
export function verifyAndStripRepoSymlinks(
  rootDir: string,
  options: { rejectEscaping?: boolean } = {},
): { removedSymlinks: string[]; escapingSymlinks: string[] } {
  const resolvedRoot = realpathSync(rootDir)
  const removedSymlinks: string[] = []
  const escapingSet = new Set<string>() // Insertion-ordered, de-duplicated escaping paths.

  const visit = (currentDir: string, depth: number) => {
    if (depth > 64) {
      throw new RepoDepthLimitExceededError(rootDir, depth, 64, currentDir)
    }
    let entries
    try {
      entries = readdirSync(currentDir, { withFileTypes: true })
    } catch {
      return
    }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name)
      let st
      try {
        st = lstatSync(fullPath)
      } catch {
        continue
      }
      if (st.isSymbolicLink()) {
        const relPath = relative(resolvedRoot, fullPath).split(sep).join('/')
        const escaped = isSymlinkEscapingRoot(fullPath, resolvedRoot)
        rmSync(fullPath, { force: true })
        removedSymlinks.push(relPath)
        if (escaped) escapingSet.add(relPath)
        continue
      }
      if (st.isDirectory()) {
        visit(fullPath, depth + 1)
      }
    }
  }

  visit(resolvedRoot, 0)

  stripEscapingGitSymlinkPlaceholders(resolvedRoot, (relPath, removed) => {
    if (removed) removedSymlinks.push(relPath)
    escapingSet.add(relPath)
  })
  const escapingSymlinks = [...escapingSet]

  if (options.rejectEscaping !== false && escapingSymlinks.length > 0) {
    throw new Error(
      // kovo-cap: render:error message names the first 5 escaping symlinks
      `Rejected repository containing symlink escaping checkout root: ${escapingSymlinks.slice(0, 5).join(', ')}`,
    )
  }

  return { removedSymlinks, escapingSymlinks }
}

/** Lenient strip of staging symlinks: escaping links become an actionable sync warning, not an onboarding blocker. */
export function stripStagingRepoSymlinks(stagingDir: string, warnings: string[]): void {
  const { removedSymlinks, escapingSymlinks } = verifyAndStripRepoSymlinks(stagingDir, {
    rejectEscaping: false,
  })
  const escapingSet = new Set(escapingSymlinks)
  for (const link of removedSymlinks)
    if (!escapingSet.has(link)) warnings.push(`Removed symlink: ${link}`)
  if (escapingSymlinks.length === 0) return
  const more = escapingSymlinks.length - ESCAPING_SYMLINK_WARNING_MAX_PATHS
  const list =
    escapingSymlinks.slice(0, ESCAPING_SYMLINK_WARNING_MAX_PATHS).join(', ') +
    (more > 0 ? ` (+${more} more)` : '')
  warnings.push(
    `Stripped ${escapingSymlinks.length} symlink(s) escaping checkout root: ${list}. ` +
      'These paths were deleted from the checkout and are not scanned; commit the target content in-repo if it should be analyzed.',
  )
}

/**
 * Mine a bounded, credential-free git history for security-relevant commit diffs.
 * Pure server-side operation; never emits raw diffs or repository contents.
 */
export function readRepoCommitDiffs(
  repoDir: string,
  options: { maxCommits?: number; diffBase?: string; maxDiffBytes?: number } = {},
): RepoCommitDiffMining {
  const gitDir = join(repoDir, '.git')
  if (!existsSync(gitDir))
    return {
      available: false,
      reason: 'No .git directory in mounted repository.',
      commitsScanned: 0,
      commitDiffs: [],
    }
  const maxCommits = Math.max(1, Math.min(options.maxCommits ?? defaultMaxCommitDiffs, 200))
  const maxDiffBytes = Math.max(16_384, Math.min(options.maxDiffBytes ?? 262_144, 1024 * 1024))
  const baseArgs = [
    '-C',
    repoDir,
    '-c',
    'safe.directory=*',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
  ]
  try {
    execFileSync('git', [...baseArgs, 'rev-parse', '--git-dir'], {
      encoding: 'utf8',
      timeout: 5_000,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  } catch {
    return {
      available: false,
      reason: 'Invalid git repository.',
      commitsScanned: 0,
      commitDiffs: [],
    }
  }
  const safeBase =
    options.diffBase && /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/.test(options.diffBase)
      ? options.diffBase
      : undefined
  const range = safeBase ? `${safeBase}..HEAD` : undefined
  let logOut = ''
  try {
    const args = [
      ...baseArgs,
      'log',
      '-n',
      String(maxCommits),
      '--no-merges',
      '--pretty=format:===COMMIT===%H%x09%aI%x09%s',
      '--name-only',
    ]
    if (range) args.push(range)
    logOut = execFileSync('git', args, {
      encoding: 'utf8',
      timeout: 10_000,
      maxBuffer: 2 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  } catch {
    return { available: false, reason: 'git log failed.', commitsScanned: 0, commitDiffs: [] }
  }
  const commits: Array<{ sha: string; subject: string; committedAt?: string; diff: string }> = []
  for (const block of logOut.split('===COMMIT===').slice(1)) {
    const lines = block.trim().split('\n')
    const [sha, committedAt, ...subjectParts] = (lines[0] ?? '').split('\t')
    if (!sha) continue
    commits.push({
      sha,
      subject: subjectParts.join('\t'),
      ...(committedAt ? { committedAt } : {}),
      diff: '',
    })
  }
  for (const commit of commits) {
    try {
      commit.diff = execFileSync(
        'git',
        [
          ...baseArgs,
          'show',
          '--no-ext-diff',
          '--unified=3',
          '--no-color',
          '--format=',
          commit.sha,
        ],
        {
          encoding: 'utf8',
          timeout: 8_000,
          maxBuffer: maxDiffBytes + 1024,
          stdio: ['ignore', 'pipe', 'ignore'],
        },
      ).slice(0, maxDiffBytes)
    } catch {
      commit.diff = ''
    }
  }
  return {
    available: true,
    commitsScanned: commits.length,
    commitDiffs: mineSecurityRelevantCommitDiffs(commits, { maxSignals: 100, maxLinesPerFile: 12 }),
  }
}

export async function checkGithubPreflightRepoSize(input: {
  fullName: string
  pat: string
  apiBase: string
  fetchFn: typeof fetch
  maxRepoDiskBytes: number
  signal?: AbortSignal
}): Promise<void> {
  const reqSignal = input.signal
    ? AbortSignal.any([input.signal, AbortSignal.timeout(10_000)])
    : AbortSignal.timeout(10_000)
  let res: Response
  try {
    res = await input.fetchFn(`${input.apiBase}/repos/${input.fullName}`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${input.pat}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'Kovo/2 read-only repo connector',
      },
      signal: reqSignal,
    })
  } catch (err) {
    if (input.signal?.aborted) throw err
    return
  }
  if (!res.ok) return
  let meta: { size?: unknown }
  try {
    meta = (await res.json()) as { size?: unknown }
  } catch {
    return
  }
  if (typeof meta.size === 'number' && Number.isFinite(meta.size) && meta.size > 0) {
    const estimatedBytes = Math.round(meta.size * 1024)
    if (estimatedBytes > input.maxRepoDiskBytes) {
      throw new RepoDiskQuotaExceededError(
        'repo',
        input.fullName,
        estimatedBytes,
        input.maxRepoDiskBytes,
      )
    }
  }
}

export function buildHardenedGitCheckoutPrefix(stagingDir: string): string[] {
  return [
    '-C',
    stagingDir,
    '-c',
    'safe.directory=*',
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'core.attributesFile=/dev/null',
    '-c',
    'core.autocrlf=false',
    '-c',
    'core.eol=lf',
    '-c',
    'core.safecrlf=false',
    '-c',
    'filter.lfs.smudge=',
    '-c',
    'filter.lfs.process=',
    '-c',
    'filter.lfs.required=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
  ]
}

function findAmplifyingGitAttributeToken(content: string): string | null {
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    let idx = 0
    if (line.startsWith('"')) {
      idx = 1
      while (idx < line.length) {
        if (line[idx] === '\\' && idx + 1 < line.length) {
          idx += 2
          continue
        }
        if (line[idx] === '"') {
          idx += 1
          break
        }
        idx += 1
      }
    } else {
      while (idx < line.length) {
        if (line[idx] === '\\' && idx + 1 < line.length) {
          idx += 2
          continue
        }
        if (/\s/.test(line[idx]!)) break
        idx += 1
      }
    }
    const attrPart = line.slice(idx).trim()
    if (!attrPart) continue
    for (const token of attrPart.split(/\s+/)) {
      if (!token || token.startsWith('-') || token.startsWith('!')) continue
      if (/^(?:ident|working-tree-encoding(?:=.*)?)$/i.test(token)) {
        return token
      }
    }
  }
  return null
}

export async function inspectGitAttributesBeforeCheckout(input: {
  stagingDir: string
  fullName: string
  gitEnv: NodeJS.ProcessEnv
  secrets: readonly NamedSecret[]
  gitattributesBlobs: readonly GitTreeBlobEntry[]
  signal?: AbortSignal
  timeoutMs: number
}): Promise<void> {
  if (input.gitattributesBlobs.length === 0) return
  const prefix = buildHardenedGitCheckoutPrefix(input.stagingDir)
  for (const entry of input.gitattributesBlobs) {
    input.signal?.throwIfAborted()
    if (entry.size > MAX_GITATTRIBUTES_BLOB_BYTES) {
      const err = new Error(
        `Rejected repository "${input.fullName}": .gitattributes file "${entry.relPath}" exceeds ${MAX_GITATTRIBUTES_BLOB_BYTES} bytes.`,
      ) as Error & { code: string; status: number }
      err.code = 'REPO_UNSAFE_GITATTRIBUTES'
      err.status = 400
      throw err
    }
    const res = await runGit(
      [...prefix, 'cat-file', 'blob', entry.oid],
      input.gitEnv,
      input.secrets,
      input.signal,
      Math.min(input.timeoutMs, 15_000),
    )
    const unsafeToken = findAmplifyingGitAttributeToken(res.stdout)
    if (unsafeToken) {
      const err = new Error(
        `Rejected repository "${input.fullName}": "${entry.relPath}" requests amplifying checkout attribute "${unsafeToken}".`,
      ) as Error & { code: string; status: number }
      err.code = 'REPO_UNSAFE_GITATTRIBUTES'
      err.status = 400
      throw err
    }
  }
}
