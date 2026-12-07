import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  copyFileSync,
  existsSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statfsSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { parseUnifiedDiff } from '../../unified-diff.ts'

const EXCLUDED_DIR_NAMES = new Set(['.git', '.aws', '.ssh', '.gnupg', '.kube'])

const EXCLUDED_FILE_PATTERNS = [
  /^\.env(?:\..+)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
  /^\.(?:npmrc|netrc|pypirc|dockercfg)$/i,
  /^(?:secrets|credentials)\.(?:json|ya?ml|toml|env|txt)$/i,
]

// ===========================================================================
// Repository sanitization & confinement-checked unified diff patching
// ===========================================================================

function shouldSkipCopy(name: string, isDir: boolean): boolean {
  if (isDir) return EXCLUDED_DIR_NAMES.has(name)
  return EXCLUDED_FILE_PATTERNS.some(pattern => pattern.test(name))
}

/** Linux `statfs(2)` f_type of a RAM-backed tmpfs mount (`TMPFS_MAGIC`, linux/magic.h). */
const TMPFS_FS_TYPE = 0x01021994

/**
 * Disk-backed Kovo scratch root (`~/.cache/kovo/tmp`, owner-only). Lab repo staging, Gate-6 patch
 * work/backup trees and crash-recovery records live here instead of the RAM-backed `/tmp` tmpfs, so a
 * multi-GB monorepo never competes with the lab containers for host memory.
 */
export function resolveKovoTmpDir(home: string = homedir()): string {
  const dir = join(home, '.cache', 'kovo', 'tmp')
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'mkdir failed'
    throw new Error(
      `Kovo scratch directory ${dir} is not writable (${code}); point HOME at a writable disk.`,
    )
  }
  return dir
}

/** I/O accounting for one staged tree: `reflinked` files share extents with the source (btrfs/xfs CoW). */
interface RepoStageStats {
  files: number
  bytes: number
  reflinked: number
  copied: number
  /** errno of the first refused reflink; the rest of the tree uses a plain copy. */
  reflinkFallbackCode?: string
}

function newRepoStageStats(): RepoStageStats {
  return { files: 0, bytes: 0, reflinked: 0, copied: 0 }
}

/** CoW reflink copy (`COPYFILE_FICLONE_FORCE`) with a transparent counted fallback to a plain copy. */
function copyFileCow(srcPath: string, dstPath: string, size: number, stats: RepoStageStats): void {
  stats.files += 1
  stats.bytes += size
  if (stats.reflinkFallbackCode === undefined) {
    try {
      copyFileSync(srcPath, dstPath, fsConstants.COPYFILE_FICLONE_FORCE)
      stats.reflinked += 1
      return
    } catch (err) {
      stats.reflinkFallbackCode = (err as NodeJS.ErrnoException).code ?? 'reflink_failed'
    }
  }
  copyFileSync(srcPath, dstPath, fsConstants.COPYFILE_FICLONE)
  stats.copied += 1
}

/** Bytes of `dir`'s tree held in RAM: the staged size when `dir` sits on tmpfs, else 0. */
function tmpfsResidentBytes(dir: string, stagedBytes: number): number {
  return statfsSync(dir).type === TMPFS_FS_TYPE ? stagedBytes : 0
}

/** Symlink-free CoW copy of a tree; `sanitize` also drops VCS/credential directories and secret files. */
export function copyTreeCow(
  srcDir: string,
  destDir: string,
  opts: { sanitize: boolean },
  stats: RepoStageStats = newRepoStageStats(),
): RepoStageStats {
  mkdirSync(destDir, { recursive: true, mode: 0o755 })
  // Ensure world-readable directory traversal so --cap-drop ALL (no CAP_DAC_OVERRIDE) containers can read /app.
  chmodSync(destDir, 0o755)
  for (const entry of readdirSync(srcDir)) {
    const srcPath = join(srcDir, entry)
    const dstPath = join(destDir, entry)
    const st = lstatSync(srcPath)
    if (st.isDirectory()) {
      if (opts.sanitize && shouldSkipCopy(entry, true)) continue
      copyTreeCow(srcPath, dstPath, opts, stats)
    } else if (st.isFile()) {
      if (opts.sanitize && shouldSkipCopy(entry, false)) continue
      copyFileCow(srcPath, dstPath, st.size, stats)
      chmodSync(dstPath, st.mode & 0o111 ? 0o755 : 0o644)
    }
  }
  return stats
}

/** Sanitized, symlink-free CoW copy of a target repository (symlinks are never staged). */
function copySanitizedRepo(srcDir: string, destDir: string): RepoStageStats {
  return copyTreeCow(srcDir, destDir, { sanitize: true })
}

/** Telemetry detail for `lab.sandbox_staged` / Gate-6 staging: proves the copy stayed off tmpfs. */
export function repoStageDetail(dir: string, stats: RepoStageStats): Record<string, unknown> {
  return {
    files: stats.files,
    bytes: stats.bytes,
    reflinked: stats.reflinked,
    copied: stats.copied,
    ...(stats.reflinkFallbackCode ? { reflinkFallbackCode: stats.reflinkFallbackCode } : {}),
    tmpfsBytes: tmpfsResidentBytes(dir, stats.bytes),
  }
}

/** Stage a sanitized CoW copy of `repoReal` under the disk-backed scratch root. */
export function stageSanitizedRepo(
  repoReal: string,
  prefix: string,
  scratchRoot: string = resolveKovoTmpDir(),
): { dir: string; detail: Record<string, unknown> } {
  const dir = mkdtempSync(join(scratchRoot, prefix))
  return { dir, detail: repoStageDetail(dir, copySanitizedRepo(repoReal, dir)) }
}

/** lstat that treats a missing entry as absent but surfaces every other failure as unsafe. */
function lstatOrNull(fullPath: string, relPath: string): Stats | null {
  try {
    return lstatSync(fullPath)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT') return null
    throw new Error(`Unsafe file path rejected: "${relPath}" (${code ?? 'lstat failed'})`)
  }
}

export function safeResolveUnderRoot(rootDir: string, relPath: string): string {
  const clean = relPath.replace(/^[ab]\//, '').replace(/\\/g, '/')
  if (
    !clean ||
    clean.includes('\0') ||
    clean.startsWith('/') ||
    clean.split('/').some(seg => seg === '..')
  ) {
    throw new Error(`Unsafe file path rejected: "${relPath}"`)
  }
  const rootReal = realpathSync(rootDir)
  const full = resolve(rootReal, clean)
  const rel = relative(rootReal, full)
  if (rel.startsWith('..') || rel === '' || isAbsolute(rel)) {
    throw new Error(`Path escapes repository root: "${relPath}"`)
  }

  // Walk every component with lstat (not existsSync) and reject any symlink unconditionally.
  let deepestExisting = rootReal
  let cursor = rootReal
  for (const segment of rel.split(sep)) {
    cursor = join(cursor, segment)
    const st = lstatOrNull(cursor, relPath)
    if (!st) break
    if (st.isSymbolicLink()) {
      throw new Error(`Symlinked path rejected inside repository: "${relPath}"`)
    }
    deepestExisting = cursor
  }

  let existingReal: string
  try {
    existingReal = realpathSync(deepestExisting)
  } catch {
    throw new Error(`Path escapes repository root: "${relPath}"`)
  }
  const existingRel = relative(rootReal, existingReal)
  if (existingRel.startsWith('..') || isAbsolute(existingRel)) {
    throw new Error(`Path escapes repository root: "${relPath}"`)
  }
  return full
}

function ensureSafeParentChain(rootDir: string, fullPath: string, relPath: string): void {
  const rootReal = realpathSync(rootDir)
  const rel = relative(rootReal, fullPath)
  const segments = rel.split(sep).slice(0, -1)
  let cursor = rootReal
  for (const segment of segments) {
    cursor = join(cursor, segment)
    let st = lstatOrNull(cursor, relPath)
    if (!st) {
      try {
        mkdirSync(cursor, { mode: 0o755 })
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
      }
      st = lstatOrNull(cursor, relPath)
      if (!st) throw new Error(`Failed to create patch directory for: "${relPath}"`)
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Symlinked path rejected inside repository: "${relPath}"`)
    }
    if (!st.isDirectory()) {
      throw new Error(`Patch parent path is not a directory: "${relPath}"`)
    }
  }

  const parentReal = realpathSync(dirname(fullPath))
  const parentRel = relative(rootReal, parentReal)
  if (parentRel.startsWith('..') || isAbsolute(parentRel)) {
    throw new Error(`Path escapes repository root: "${relPath}"`)
  }
}

function readFileNoFollow(fullPath: string): string {
  const fd = openSync(fullPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW)
  try {
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

function writeFileNoFollow(fullPath: string, content: string, createOnly: boolean): void {
  if (createOnly) {
    let fd: number | undefined
    try {
      fd = openSync(
        fullPath,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
        0o644,
      )
      writeSync(fd, content, null, 'utf8')
      fchmodSync(fd, 0o644)
    } finally {
      if (fd !== undefined) closeSync(fd)
    }
    return
  }

  const parent = dirname(fullPath)
  const tmpPath = join(parent, `.kovo-patch-${randomUUID()}.tmp`)
  let fd: number | undefined
  try {
    fd = openSync(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
      0o644,
    )
    writeSync(fd, content, null, 'utf8')
    fchmodSync(fd, 0o644)
    closeSync(fd)
    fd = undefined

    const leaf = lstatOrNull(fullPath, fullPath)
    if (leaf?.isSymbolicLink()) {
      throw new Error(`Symlinked path rejected inside repository: "${fullPath}"`)
    }
    if (leaf && !leaf.isFile()) {
      throw new Error(`Patch target is not a regular file: "${fullPath}"`)
    }
    renameSync(tmpPath, fullPath)
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* ignore */
      }
    }
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export function applyUnifiedDiffToDirectory(
  rootDir: string,
  diffText: string,
): { filesModified: string[] } {
  const patches = parseUnifiedDiff(diffText)
  if (!patches.length) {
    throw new Error('Unified diff contains no valid file hunks.')
  }

  const backups = new Map<string, string | null>()
  const filesModified: string[] = []

  try {
    for (const patch of patches) {
      const isDelete = patch.newPath === '/dev/null'
      const isCreate = patch.oldPath === '/dev/null'
      const relTarget = isDelete ? patch.oldPath : patch.newPath
      const fullPath = safeResolveUnderRoot(rootDir, relTarget)
      const normalizedRel = relTarget.replace(/^[ab]\//, '')

      const leaf = lstatOrNull(fullPath, relTarget)
      const existed = leaf !== null
      if (existed && !leaf.isFile()) {
        throw new Error(`Patch target is not a regular file: ${normalizedRel}`)
      }
      if (!backups.has(fullPath)) {
        backups.set(fullPath, existed ? readFileNoFollow(fullPath) : null)
      }

      if (!existed && !isCreate) {
        throw new Error(`Target file does not exist for patch: ${normalizedRel}`)
      }
      if (isCreate && existed) {
        throw new Error(`Create-file patch target already exists: ${normalizedRel}`)
      }

      const originalContent = existed ? readFileNoFollow(fullPath) : ''
      const hadTrailingNewline = originalContent.endsWith('\n')
      const lines =
        originalContent === ''
          ? []
          : hadTrailingNewline
            ? originalContent.slice(0, -1).split('\n')
            : originalContent.split('\n')

      let lineOffset = 0
      for (const hunk of patch.hunks) {
        const expectedOld = hunk.lines
          .filter(l => l.startsWith(' ') || l.startsWith('-'))
          .map(l => l.slice(1))
        const replacement = hunk.lines
          .filter(l => l.startsWith(' ') || l.startsWith('+'))
          .map(l => l.slice(1))

        const nominalIdx = Math.max(0, hunk.oldStart - 1 + lineOffset)
        const matchesAt = (idx: number) => {
          if (idx < 0 || idx + expectedOld.length > lines.length) return false
          for (let k = 0; k < expectedOld.length; k++) {
            if (lines[idx + k] !== expectedOld[k]) return false
          }
          return true
        }

        let matchIdx = -1
        if (expectedOld.length === 0) {
          matchIdx = Math.min(nominalIdx, lines.length)
        } else if (matchesAt(nominalIdx)) {
          matchIdx = nominalIdx
        } else {
          for (let delta = 1; delta <= 15; delta++) {
            if (matchesAt(nominalIdx + delta)) {
              matchIdx = nominalIdx + delta
              break
            }
            if (matchesAt(nominalIdx - delta)) {
              matchIdx = nominalIdx - delta
              break
            }
          }
        }

        if (matchIdx === -1) {
          throw new Error(
            `Patch hunk failed to apply cleanly to ${normalizedRel} near line ${hunk.oldStart}.`,
          )
        }

        lines.splice(matchIdx, expectedOld.length, ...replacement)
        lineOffset += replacement.length - expectedOld.length
      }

      if (isDelete) {
        const current = lstatOrNull(fullPath, relTarget)
        if (current) {
          if (current.isSymbolicLink()) {
            throw new Error(`Symlinked path rejected inside repository: "${relTarget}"`)
          }
          unlinkSync(fullPath)
        }
      } else {
        ensureSafeParentChain(rootDir, fullPath, relTarget)
        const latestLeaf = lstatOrNull(fullPath, relTarget)
        if (latestLeaf?.isSymbolicLink()) {
          throw new Error(`Symlinked path rejected inside repository: "${relTarget}"`)
        }
        if (isCreate && latestLeaf) {
          throw new Error(`Create-file patch target already exists: ${normalizedRel}`)
        }
        if (!isCreate && !latestLeaf) {
          throw new Error(`Target file does not exist for patch: ${normalizedRel}`)
        }
        const out = lines.length > 0 ? lines.join('\n') + '\n' : ''
        writeFileNoFollow(fullPath, out, isCreate)
      }
      filesModified.push(normalizedRel)
    }

    return { filesModified }
  } catch (err) {
    for (const [filePath, prev] of backups.entries()) {
      try {
        const relRestore = relative(realpathSync(rootDir), filePath)
        if (prev === null) {
          const current = lstatOrNull(filePath, relRestore)
          if (current && !current.isSymbolicLink()) unlinkSync(filePath)
        } else {
          ensureSafeParentChain(rootDir, filePath, relRestore)
          writeFileNoFollow(filePath, prev, false)
        }
      } catch {
        // Best-effort rollback
      }
    }
    throw err
  }
}
