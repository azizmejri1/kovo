/** Pre-checkout tree inspection and bounded working-tree materialization (split from `github-repo-sync.ts`). */
import { spawn } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  writeSync,
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { type NamedSecret, redact } from '../redact.ts'
import {
  type GitTreeBlobEntry,
  type PreCheckoutTreeSummary,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
  RepoFileLimitExceededError,
} from './github-repo-sync-types.ts'
import {
  buildHardenedGitCheckoutPrefix,
  runGit,
  writeNeutralizedGitAttributes,
} from './github-repo-sync-git.ts'

interface MaterializeGitTreeInput {
  stagingDir: string
  fullName: string
  gitEnv: NodeJS.ProcessEnv
  secrets: readonly NamedSecret[]
  blobs: readonly GitTreeBlobEntry[]
  maxRepoDiskBytes: number
  maxProjectDiskBytes: number
  existingProjectBytes: number
  baseGitBytes: number
  signal?: AbortSignal
  timeoutMs: number
}

/** Mutable decoder state for one `git cat-file --batch` materialization stream. */
interface CatFileStreamState {
  entryIndex: number
  phase: 'header' | 'body' | 'trailing_lf'
  headerBuf: Buffer
  remaining: number
  currentFd: number | null
  currentDestPath: string | null
  currentFileMode: number
  totalBytesWritten: number
  abortError: Error | null
}

interface CatFileStreamHooks {
  input: MaterializeGitTreeInput
  resolvedStaging: string
  failEarly: (err: Error) => void
  checkBudget: (nextBytesWritten: number) => boolean
  closeCurrentFd: () => void
}

const maxCatFileHeaderBytes = 4096

/** Repo/project disk-quota error for a projected write total, or `null` while within both quotas. */
function catFileQuotaError(
  input: MaterializeGitTreeInput,
  nextBytesWritten: number,
): RepoDiskQuotaExceededError | null {
  const projectedRepoBytes = input.baseGitBytes + nextBytesWritten
  if (projectedRepoBytes > input.maxRepoDiskBytes) {
    return new RepoDiskQuotaExceededError(
      'repo',
      input.fullName,
      projectedRepoBytes,
      input.maxRepoDiskBytes,
    )
  }
  const projectedProjectBytes = input.existingProjectBytes + projectedRepoBytes
  if (projectedProjectBytes > input.maxProjectDiskBytes) {
    return new RepoDiskQuotaExceededError(
      'project',
      input.fullName,
      projectedProjectBytes,
      input.maxProjectDiskBytes,
    )
  }
  return null
}

function ensureSafeParentDirs(resolvedStaging: string, fullName: string, destPath: string): void {
  const relDir = relative(resolvedStaging, dirname(destPath))
  if (!relDir || relDir === '.') return
  const parts = relDir.split(sep).filter(Boolean)
  let cur = resolvedStaging
  for (const part of parts) {
    cur = join(cur, part)
    if (existsSync(cur)) {
      const st = lstatSync(cur)
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(
          `Unsafe non-directory or symlink component while checking out "${fullName}".`,
        )
      }
    } else {
      mkdirSync(cur, { mode: 0o755 })
      chmodSync(cur, 0o755)
    }
  }
}

/** Decode one stdout chunk of `git cat-file --batch`, streaming blob bodies to disk under quota. */
function consumeCatFileChunk(
  st: CatFileStreamState,
  hooks: CatFileStreamHooks,
  chunk: Buffer,
): void {
  const { input, resolvedStaging, failEarly, checkBudget, closeCurrentFd } = hooks
  if (st.abortError) return
  let offset = 0
  while (offset < chunk.length && !st.abortError) {
    if (st.phase === 'header') {
      const nlIdx = chunk.indexOf(0x0a, offset)
      if (nlIdx < 0) {
        const slice = chunk.subarray(offset)
        if (st.headerBuf.length + slice.length > maxCatFileHeaderBytes) {
          failEarly(
            new Error(`Malformed git cat-file header while checking out "${input.fullName}".`),
          )
          return
        }
        st.headerBuf =
          st.headerBuf.length > 0 ? Buffer.concat([st.headerBuf, slice]) : Buffer.from(slice)
        offset = chunk.length
        break
      }
      const lineBuf =
        st.headerBuf.length > 0
          ? Buffer.concat([st.headerBuf, chunk.subarray(offset, nlIdx)])
          : chunk.subarray(offset, nlIdx)
      st.headerBuf = Buffer.alloc(0)
      offset = nlIdx + 1

      if (st.entryIndex >= input.blobs.length) {
        failEarly(
          new Error(`Unexpected extra git cat-file object while checking out "${input.fullName}".`),
        )
        return
      }
      const expected = input.blobs[st.entryIndex]!
      const headerLine = lineBuf.toString('utf8').trim()
      const parts = headerLine.split(' ')
      if (parts.length !== 3 || parts[1] !== 'blob' || parts[0] !== expected.oid) {
        failEarly(
          new Error(
            `Unexpected git cat-file header "${headerLine.slice(0, 120)}" for "${input.fullName}".`,
          ),
        )
        return
      }
      const actualSize = Number(parts[2])
      if (!Number.isFinite(actualSize) || actualSize < 0) {
        failEarly(new Error(`Invalid git blob byte count "${parts[2]}" for "${input.fullName}".`))
        return
      }
      if (!checkBudget(st.totalBytesWritten + actualSize)) return

      const destPath = resolve(resolvedStaging, expected.relPath)
      if (!destPath.startsWith(resolvedStaging + sep)) {
        failEarly(
          new Error(
            `Checkout path escapes staging directory in "${input.fullName}": ${expected.relPath}`,
          ),
        )
        return
      }
      try {
        ensureSafeParentDirs(resolvedStaging, input.fullName, destPath)
        st.currentFileMode = expected.mode === '100755' ? 0o755 : 0o644
        st.currentDestPath = destPath
        const openFlags =
          fsConstants.O_WRONLY |
          fsConstants.O_CREAT |
          fsConstants.O_TRUNC |
          (fsConstants.O_NOFOLLOW ?? 0)
        st.currentFd = openSync(destPath, openFlags, st.currentFileMode)
      } catch (err) {
        failEarly(err instanceof Error ? err : new Error(String(err)))
        return
      }

      if (actualSize === 0) {
        closeCurrentFd()
        try {
          chmodSync(destPath, st.currentFileMode)
        } catch {
          /* best-effort */
        }
        st.currentDestPath = null
        st.remaining = 0
        st.phase = 'trailing_lf'
      } else {
        st.remaining = actualSize
        st.phase = 'body'
      }
      continue
    }

    if (st.phase === 'body') {
      const take = Math.min(st.remaining, chunk.length - offset)
      if (!checkBudget(st.totalBytesWritten + take)) return
      try {
        let written = 0
        while (written < take) {
          const n = writeSync(st.currentFd!, chunk, offset + written, take - written)
          if (n <= 0) throw new Error(`Short write while checking out "${input.fullName}".`)
          written += n
        }
      } catch (err) {
        failEarly(err instanceof Error ? err : new Error(String(err)))
        return
      }
      st.totalBytesWritten += take
      st.remaining -= take
      offset += take
      if (st.remaining === 0) {
        closeCurrentFd()
        if (st.currentDestPath) {
          try {
            chmodSync(st.currentDestPath, st.currentFileMode)
          } catch {
            /* best-effort */
          }
          st.currentDestPath = null
        }
        st.phase = 'trailing_lf'
      }
      continue
    }

    // st.phase === 'trailing_lf'
    if (chunk[offset] !== 0x0a) {
      failEarly(new Error(`Malformed git cat-file framing while checking out "${input.fullName}".`))
      return
    }
    offset += 1
    st.entryIndex += 1
    st.phase = 'header'
  }
}

/**
 * Materialize a `--no-checkout` staging repository via ONE attribute-neutralized, streaming
 * byte-accounted primitive (R4-H-18):
 *   1. Re-writes `.git/info/attributes` neutralizing `* -text -crlf -ident -working-tree-encoding -filter -eol`.
 *   2. Populates `.git/index` via `git read-tree HEAD` (with `-c core.attributesFile=/dev/null -c core.autocrlf=false -c core.eol=lf`)
 *      so downstream symlink/index inspection works identically without running checkout filters.
 *   3. Streams raw object bytes via `git cat-file --batch` directly to disk with hard per-chunk
 *      byte accounting against `maxRepoDiskBytes` and `maxProjectDiskBytes`, aborting immediately
 *      before disk writes can ever exceed quota.
 */
export async function materializeGitTreeBounded(
  input: MaterializeGitTreeInput,
): Promise<{ bytesWritten: number; filesWritten: number }> {
  input.signal?.throwIfAborted()
  const gitDirPath = join(input.stagingDir, '.git')
  writeNeutralizedGitAttributes(gitDirPath)

  const prefix = buildHardenedGitCheckoutPrefix(input.stagingDir)
  // Populate `.git/index` from HEAD without touching the working tree so `git ls-files -s` works cleanly.
  await runGit(
    [...prefix, 'read-tree', 'HEAD'],
    input.gitEnv,
    input.secrets,
    input.signal,
    input.timeoutMs,
  )

  if (input.blobs.length === 0) {
    return { bytesWritten: 0, filesWritten: 0 }
  }

  const resolvedStaging = realpathSync(input.stagingDir)
  const deadline = input.signal
    ? AbortSignal.any([input.signal, AbortSignal.timeout(input.timeoutMs)])
    : AbortSignal.timeout(input.timeoutMs)

  return await new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('git', [...prefix, 'cat-file', '--batch'], {
      env: input.gitEnv,
      signal: deadline,
      stdio: ['pipe', 'pipe', 'pipe'],
    })

    const st: CatFileStreamState = {
      entryIndex: 0,
      phase: 'header',
      headerBuf: Buffer.alloc(0),
      remaining: 0,
      currentFd: null,
      currentDestPath: null,
      currentFileMode: 0o644,
      totalBytesWritten: 0,
      abortError: null,
    }
    const errChunks: Buffer[] = []
    let errLen = 0
    const errCap = 64 * 1024

    const closeCurrentFd = () => {
      if (st.currentFd !== null) {
        const fd = st.currentFd
        st.currentFd = null
        try {
          closeSync(fd)
        } catch {
          /* ignore */
        }
      }
    }

    const failEarly = (err: Error) => {
      if (st.abortError) return
      st.abortError = err
      closeCurrentFd()
      try {
        child.stdin.destroy()
      } catch {
        /* ignore */
      }
      try {
        child.stdout.destroy()
      } catch {
        /* ignore */
      }
      try {
        child.kill('SIGKILL')
      } catch {
        /* ignore */
      }
    }

    const checkBudget = (nextBytesWritten: number): boolean => {
      const quotaError = catFileQuotaError(input, nextBytesWritten)
      if (quotaError) {
        failEarly(quotaError)
        return false
      }
      return true
    }
    const hooks: CatFileStreamHooks = {
      input,
      resolvedStaging,
      failEarly,
      checkBudget,
      closeCurrentFd,
    }

    // Feed blob OIDs to `git cat-file --batch` stdin with stream backpressure.
    let feedIndex = 0
    const pumpStdin = () => {
      while (!st.abortError && feedIndex < input.blobs.length) {
        const line = `${input.blobs[feedIndex]!.oid}\n`
        feedIndex += 1
        if (!child.stdin.write(line)) {
          child.stdin.once('drain', pumpStdin)
          return
        }
      }
      if (!st.abortError) {
        child.stdin.end()
      }
    }
    child.stdin.on('error', () => {
      /* child exit/abort handler owns error reporting */
    })
    pumpStdin()

    child.stdout.on('data', (chunk: Buffer) => consumeCatFileChunk(st, hooks, chunk))

    child.stderr.on('data', (chunk: Buffer) => {
      if (errLen < errCap) {
        errChunks.push(chunk.subarray(0, errCap - errLen))
        errLen += chunk.length
      }
    })

    child.once('error', err => {
      closeCurrentFd()
      if (st.abortError) {
        rejectPromise(st.abortError)
        return
      }
      if (deadline.aborted) {
        rejectPromise(
          new Error(`git cat-file checkout aborted or timed out for "${input.fullName}".`),
        )
      } else {
        rejectPromise(new Error(redact(err.message, input.secrets)))
      }
    })

    child.once('close', code => {
      closeCurrentFd()
      if (st.abortError) {
        rejectPromise(st.abortError)
        return
      }
      if (code !== 0) {
        const stderr = redact(Buffer.concat(errChunks).toString('utf8'), input.secrets)
          .trim()
          .slice(0, 300)
        rejectPromise(
          new Error(
            `git cat-file checkout failed for "${input.fullName}" (exit ${code}): ${stderr}`,
          ),
        )
        return
      }
      if (
        st.entryIndex !== input.blobs.length ||
        st.phase !== 'header' ||
        st.headerBuf.length > 0
      ) {
        rejectPromise(
          new Error(
            `Truncated git cat-file checkout stream for "${input.fullName}" (${st.entryIndex}/${input.blobs.length} files).`,
          ),
        )
        return
      }
      resolvePromise({ bytesWritten: st.totalBytesWritten, filesWritten: st.entryIndex })
    })
  })
}

/**
 * Stream `git ls-tree -r -t -l -z HEAD` on a `--no-checkout` staging repository and abort
 * immediately if uncompressed blob bytes, file/inode count, or directory depth exceed limits.
 * No working-tree files exist on disk until this check completes cleanly.
 */
export function inspectGitTreeBeforeCheckout(input: {
  stagingDir: string
  fullName: string
  gitEnv: NodeJS.ProcessEnv
  secrets: readonly NamedSecret[]
  maxRepoDiskBytes: number
  maxProjectDiskBytes: number
  existingProjectBytes: number
  baseGitBytes: number
  maxRepoFiles: number
  maxRepoDepth: number
  signal?: AbortSignal
  timeoutMs: number
}): Promise<PreCheckoutTreeSummary> {
  input.signal?.throwIfAborted()
  const deadline = input.signal
    ? AbortSignal.any([input.signal, AbortSignal.timeout(input.timeoutMs)])
    : AbortSignal.timeout(input.timeoutMs)
  const maxInodes = Math.max(input.maxRepoFiles, input.maxRepoFiles * 2)
  const maxSingleRecordBytes = 256 * 1024

  return new Promise((resolvePromise, rejectPromise) => {
    const args = [
      '-C',
      input.stagingDir,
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
      'protocol.file.allow=never',
      '-c',
      'protocol.ext.allow=never',
      'ls-tree',
      '-r',
      '-t',
      '-l',
      '-z',
      'HEAD',
    ]
    const child = spawn('git', args, {
      env: input.gitEnv,
      signal: deadline,
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    let blobBytes = 0
    let fileCount = 0
    let inodeCount = 0
    let maxDepth = 0
    const blobs: GitTreeBlobEntry[] = []
    const gitattributesBlobs: GitTreeBlobEntry[] = []
    let remainder: Buffer = Buffer.alloc(0)
    let abortError: Error | null = null
    const errChunks: Buffer[] = []
    let errLen = 0
    const errCap = 64 * 1024

    const failEarly = (err: Error) => {
      if (abortError) return
      abortError = err
      try {
        child.stdout.destroy()
      } catch {
        /* ignore */
      }
      try {
        child.kill('SIGKILL')
      } catch {
        /* ignore */
      }
    }

    const processRecord = (recBuf: Buffer) => {
      if (abortError || recBuf.length === 0) return
      const rec = recBuf.toString('utf8')
      const tabIdx = rec.indexOf('\t')
      if (tabIdx < 0) {
        failEarly(new Error(`Malformed git ls-tree record while inspecting "${input.fullName}".`))
        return
      }
      const header = rec.slice(0, tabIdx).trim()
      const relPath = rec.slice(tabIdx + 1)
      const parts = header.split(/\s+/)
      if (parts.length < 4) {
        failEarly(new Error(`Malformed git ls-tree header while inspecting "${input.fullName}".`))
        return
      }
      const mode = parts[0]!
      const type = parts[1]!
      const oid = parts[2]!
      const sizeToken = parts[3]!
      const segments = relPath.split('/').filter(Boolean)
      if (
        segments.length === 0 ||
        relPath.startsWith('/') ||
        segments.some(seg => seg === '.' || seg === '..' || seg.toLowerCase() === '.git')
      ) {
        failEarly(new Error(`Unsafe git tree path "${relPath}" in "${input.fullName}".`))
        return
      }
      const dirDepth = type === 'tree' ? segments.length : Math.max(0, segments.length - 1)
      if (dirDepth > maxDepth) maxDepth = dirDepth
      if (dirDepth > input.maxRepoDepth) {
        failEarly(
          new RepoDepthLimitExceededError(input.fullName, dirDepth, input.maxRepoDepth, relPath),
        )
        return
      }

      inodeCount += 1
      if (inodeCount > maxInodes) {
        failEarly(new RepoFileLimitExceededError('repo', input.fullName, inodeCount, maxInodes))
        return
      }

      if (type === 'tree') return

      fileCount += 1
      if (fileCount > input.maxRepoFiles) {
        failEarly(
          new RepoFileLimitExceededError('repo', input.fullName, fileCount, input.maxRepoFiles),
        )
        return
      }

      if (type === 'blob') {
        const size = Number(sizeToken)
        if (!Number.isFinite(size) || size < 0) {
          failEarly(
            new Error(`Invalid blob size "${sizeToken}" in git ls-tree for "${input.fullName}".`),
          )
          return
        }
        blobBytes += size
        const projectedRepoBytes = input.baseGitBytes + blobBytes
        if (projectedRepoBytes > input.maxRepoDiskBytes) {
          failEarly(
            new RepoDiskQuotaExceededError(
              'repo',
              input.fullName,
              projectedRepoBytes,
              input.maxRepoDiskBytes,
            ),
          )
          return
        }
        const projectedProjectBytes = input.existingProjectBytes + projectedRepoBytes
        if (projectedProjectBytes > input.maxProjectDiskBytes) {
          failEarly(
            new RepoDiskQuotaExceededError(
              'project',
              input.fullName,
              projectedProjectBytes,
              input.maxProjectDiskBytes,
            ),
          )
          return
        }
        const blobEntry: GitTreeBlobEntry = { mode, oid, size, relPath }
        blobs.push(blobEntry)
        if (segments[segments.length - 1]?.toLowerCase() === '.gitattributes') {
          gitattributesBlobs.push(blobEntry)
        }
      }
    }

    child.stdout.on('data', (chunk: Buffer) => {
      if (abortError) return
      const combined = remainder.length > 0 ? Buffer.concat([remainder, chunk]) : chunk
      let start = 0
      while (start < combined.length && !abortError) {
        const nulIdx = combined.indexOf(0, start)
        if (nulIdx < 0) break
        processRecord(combined.subarray(start, nulIdx))
        start = nulIdx + 1
      }
      if (abortError) {
        remainder = Buffer.alloc(0)
        return
      }
      const leftover = combined.subarray(start)
      if (leftover.length > maxSingleRecordBytes) {
        failEarly(new Error(`Oversized git ls-tree entry while inspecting "${input.fullName}".`))
        remainder = Buffer.alloc(0)
        return
      }
      remainder = Buffer.from(leftover)
    })

    child.stderr.on('data', (chunk: Buffer) => {
      if (errLen < errCap) {
        errChunks.push(chunk.subarray(0, errCap - errLen))
        errLen += chunk.length
      }
    })

    child.once('error', err => {
      if (abortError) {
        rejectPromise(abortError)
        return
      }
      if (deadline.aborted) {
        rejectPromise(new Error(`git ls-tree aborted or timed out for "${input.fullName}".`))
      } else {
        rejectPromise(new Error(redact(err.message, input.secrets)))
      }
    })

    child.once('close', code => {
      if (!abortError && remainder.length > 0) {
        processRecord(remainder)
      }
      if (abortError) {
        rejectPromise(abortError)
        return
      }
      if (code === 0) {
        resolvePromise({ blobBytes, fileCount, inodeCount, maxDepth, blobs, gitattributesBlobs })
        return
      }
      const stderr = redact(Buffer.concat(errChunks).toString('utf8'), input.secrets)
        .trim()
        .slice(0, 300)
      rejectPromise(
        new Error(`git ls-tree failed for "${input.fullName}" (exit ${code}): ${stderr}`),
      )
    })
  })
}
