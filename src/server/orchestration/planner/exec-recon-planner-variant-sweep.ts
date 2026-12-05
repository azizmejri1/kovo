import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import {
  basename,
  extname,
  isAbsolute,
  join,
  relative,
  resolve as resolvePath,
  sep,
} from 'node:path'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'

/** Variant-sweep `/repos` file containment + sibling walker (split from `exec-recon-planner.ts`). */

export const VARIANT_SWEEP_MAX_FILE_BYTES = 256 * 1024

function isPathStrictlyInside(canonicalRoot: string, candidatePath: string): boolean {
  const rel = relative(canonicalRoot, candidatePath)
  if (!rel || rel === '.' || rel === '..') return false
  if (rel.startsWith(`..${sep}`) || rel.startsWith('../') || isAbsolute(rel)) return false
  return true
}

/**
 * Resolve a model-controlled or discovered file path strictly inside `allowedRootDir`.
 * Enforces:
 *  (a) canonical `realpathSync` strictly contained inside the canonical root (rejects `..` escapes,
 *      null bytes, and symlinks pointing outside the root),
 *  (b) `isSensitiveRepoRelativePath` refusal (rejects `.env`, `.env.*.js`, `.ssh/*`, `.git/*`, keys),
 *  (c) `stat.isFile()` (rejects directories, FIFOs, sockets, devices),
 *  (d) bounded file size (`<= maxBytes`, default 256 KiB).
 */
export function resolveSafeVariantSweepFile(
  allowedRootDir: string,
  candidatePath: string,
  maxBytes = VARIANT_SWEEP_MAX_FILE_BYTES,
): { realPath: string; size: number } | null {
  if (
    !allowedRootDir ||
    !candidatePath ||
    allowedRootDir.includes('\0') ||
    candidatePath.includes('\0')
  ) {
    return null
  }
  let canonicalRoot: string
  try {
    canonicalRoot = realpathSync(allowedRootDir)
  } catch {
    return null
  }
  let rootStat
  try {
    rootStat = statSync(canonicalRoot)
  } catch {
    return null
  }
  if (!rootStat.isDirectory()) return null

  const resolvedCandidate = isAbsolute(candidatePath)
    ? resolvePath(candidatePath)
    : resolvePath(canonicalRoot, candidatePath)
  if (!isPathStrictlyInside(canonicalRoot, resolvedCandidate)) return null

  const candidateRelPosix = relative(canonicalRoot, resolvedCandidate).split(sep).join('/')
  if (isSensitiveRepoRelativePath(candidateRelPosix)) return null

  let canonicalTarget: string
  try {
    canonicalTarget = realpathSync(resolvedCandidate)
  } catch {
    return null
  }
  if (!isPathStrictlyInside(canonicalRoot, canonicalTarget)) return null

  const canonicalRelPosix = relative(canonicalRoot, canonicalTarget).split(sep).join('/')
  if (isSensitiveRepoRelativePath(canonicalRelPosix)) return null

  let targetStat
  try {
    targetStat = statSync(canonicalTarget)
  } catch {
    return null
  }
  if (!targetStat.isFile() || targetStat.size > maxBytes) return null
  return { realPath: canonicalTarget, size: targetStat.size }
}

const VARIANT_SWEEP_SCAN_EXT = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.java',
  '.rb',
])
const VARIANT_SWEEP_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build'])

/**
 * Deterministic variant-sweep sibling walker over mounted `/repos` (`H-39` sibling).
 * Enforces `isSensitiveRepoEntry` on every directory and file and `resolveSafeVariantSweepFile`
 * before reading so worker-excluded files (`.env.*.js`, `.ssh/*`, `.git/config`, keys) can never
 * be echoed into chain-step hypotheses.
 */
export function collectVariantSweepSiblingHits(
  reposDir: string,
  mountedRepos: readonly string[],
  searchTokens: readonly string[],
  excludeLocations: readonly {
    repo?: string
    file: string
    startLine: number
    endLine: number
  }[] = [],
  maxHits = 20,
): Array<{ repo: string; file: string; line: number; preview: string }> {
  const siblingHits: Array<{ repo: string; file: string; line: number; preview: string }> = []
  if (searchTokens.length === 0) return siblingHits

  let canonicalReposRoot: string | null = null
  try {
    canonicalReposRoot = realpathSync(reposDir)
  } catch {
    canonicalReposRoot = null
  }
  if (!canonicalReposRoot) return siblingHits

  const seenHit = new Set<string>()
  const overlapsOriginal = (repo: string, file: string, line: number) =>
    excludeLocations.some(
      l => l.repo === repo && l.file === file && line >= l.startLine - 1 && line <= l.endLine + 1,
    )

  for (const mountedRepo of mountedRepos) {
    if (siblingHits.length >= maxHits) break
    const repoRel = mountedRepo.replace(/^\/repos\//, '').replace(/\/+$/, '')
    if (!repoRel || repoRel.includes('\0') || isAbsolute(repoRel)) continue
    const repoRootCandidate = resolvePath(canonicalReposRoot, repoRel)
    const repoRelCheck = relative(canonicalReposRoot, repoRootCandidate)
    if (
      !repoRelCheck ||
      repoRelCheck === '..' ||
      repoRelCheck.startsWith(`..${sep}`) ||
      isAbsolute(repoRelCheck)
    )
      continue
    let canonicalRepoRoot: string
    try {
      canonicalRepoRoot = realpathSync(repoRootCandidate)
    } catch {
      continue
    }
    const canonicalRepoRel = relative(canonicalReposRoot, canonicalRepoRoot)
    if (
      !canonicalRepoRel ||
      canonicalRepoRel === '..' ||
      canonicalRepoRel.startsWith(`..${sep}`) ||
      isAbsolute(canonicalRepoRel)
    )
      continue

    const stack = [canonicalRepoRoot]
    while (stack.length > 0 && siblingHits.length < maxHits) {
      const dir = stack.pop()!
      let entries: string[]
      try {
        entries = readdirSync(dir)
      } catch {
        continue
      }
      for (const entry of entries) {
        if (VARIANT_SWEEP_SKIP_DIRS.has(entry)) continue
        const full = join(dir, entry)
        let lst
        try {
          lst = lstatSync(full)
        } catch {
          continue
        }
        if (lst.isSymbolicLink()) continue
        const relEntryPosix = relative(canonicalRepoRoot, full).split(sep).join('/')
        if (lst.isDirectory()) {
          if (isSensitiveRepoEntry(relEntryPosix, entry, true)) continue
          stack.push(full)
          continue
        }
        if (isSensitiveRepoEntry(relEntryPosix, entry, false)) continue
        if (!VARIANT_SWEEP_SCAN_EXT.has(extname(entry).toLowerCase())) continue
        const safeSibling = resolveSafeVariantSweepFile(
          canonicalRepoRoot,
          full,
          VARIANT_SWEEP_MAX_FILE_BYTES,
        )
        if (!safeSibling) continue
        const relFile = relative(canonicalRepoRoot, safeSibling.realPath).split(sep).join('/')
        if (isSensitiveRepoEntry(relFile, basename(safeSibling.realPath), false)) continue
        let content: string
        try {
          content = readFileSync(safeSibling.realPath, 'utf8')
        } catch {
          continue
        }
        const lines = content.split('\n')
        for (let i = 0; i < lines.length && siblingHits.length < maxHits; i += 1) {
          const line = lines[i]!
          const lineNo = i + 1
          if (
            !searchTokens.some(tok => line.includes(tok)) ||
            overlapsOriginal(repoRel, relFile, lineNo)
          )
            continue
          const key = `${repoRel}:${relFile}:${lineNo}`
          if (seenHit.has(key)) continue
          seenHit.add(key)
          siblingHits.push({
            repo: repoRel,
            file: relFile,
            line: lineNo,
            preview: line.trim().slice(0, 180),
          })
        }
      }
    }
  }
  return siblingHits
}

/**
 * Resolve a model-controlled `{ repo, file }` code location strictly within `reposDir` and
 * (when provided) one of the explicitly mounted repositories.
 */
export function resolveSafeVariantSweepLocation(
  reposDir: string,
  repo: string,
  file: string,
  mountedRepos?: readonly string[],
  maxBytes = VARIANT_SWEEP_MAX_FILE_BYTES,
): { realPath: string; size: number } | null {
  if (!reposDir || !repo || !file) return null
  if (reposDir.includes('\0') || repo.includes('\0') || file.includes('\0')) return null
  if (isAbsolute(file)) return null

  const repoRel = repo.replace(/^\/repos\//, '').replace(/\/+$/, '')
  if (!repoRel || isAbsolute(repoRel)) return null

  if (mountedRepos && mountedRepos.length > 0) {
    const allowedRepos = new Set(
      mountedRepos.map(m => m.replace(/^\/repos\//, '').replace(/\/+$/, '')).filter(Boolean),
    )
    if (!allowedRepos.has(repoRel)) return null
  }

  let canonicalReposRoot: string
  try {
    canonicalReposRoot = realpathSync(reposDir)
  } catch {
    return null
  }

  const candidateRepoRoot = resolvePath(canonicalReposRoot, repoRel)
  if (!isPathStrictlyInside(canonicalReposRoot, candidateRepoRoot)) return null

  let canonicalRepoRoot: string
  try {
    canonicalRepoRoot = realpathSync(candidateRepoRoot)
  } catch {
    return null
  }
  if (!isPathStrictlyInside(canonicalReposRoot, canonicalRepoRoot)) return null

  return resolveSafeVariantSweepFile(canonicalRepoRoot, file, maxBytes)
}
