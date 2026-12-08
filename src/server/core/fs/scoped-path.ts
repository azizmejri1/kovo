/**
 * Single authoritative filesystem jail: the ONLY module that mints `ScopedRepoPath`, `ScopedScratchPath`, and
 * `ScopedArtifactPath` (brands in `src/shared/brands.ts`, owner registry `scripts/brand-registry.json`).
 *
 * A relative path is minted only when it provably stays inside the verified jail root:
 *   - the root is `realpathSync`-canonicalized and must be a directory;
 *   - the relative path is non-absolute, NUL-free, and has no `..` segment (either separator);
 *   - every existing component below the root is `lstatSync`-checked: ANY symlink fails closed (no in-root
 *     symlink can later be retargeted outside the jail), and a non-directory cannot have children;
 *   - the canonical result is re-checked for containment against the real root.
 * Repo reads must target an existing node and additionally pass the caller-supplied secret-path policy (the
 * workspace secret classifier lives above `core`, so callers pass `isSecretWorkspacePath`); only directory
 * metadata listing may opt out via `allowSecretDirList`. Every rejection returns `null` (fail closed).
 */
import { lstatSync, realpathSync } from 'node:fs'
import type { Stats } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'

import type {
  ScopedArtifactPath,
  ScopedRepoPath,
  ScopedScratchPath,
} from '../../../shared/brands.ts'

/** Secret-path policy for repo reads. `isSecretPath` receives the root-relative POSIX path. */
export interface ScopedRepoReadPolicy {
  readonly isSecretPath: (relPosix: string) => boolean
  /** Permit a secret-classified DIRECTORY (metadata listing only); secret files are never minted. */
  readonly allowSecretDirList?: boolean
}

interface JailedPath {
  readonly absolute: string
  readonly relPosix: string
  /** `null` when the final node does not exist yet (scratch / artifact write targets). */
  readonly stat: Stats | null
}

function containedIn(rootReal: string, candidate: string): boolean {
  const rel = relative(rootReal, candidate)
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`))
}

function relSegments(rel: string): readonly string[] | null {
  if (typeof rel !== 'string' || rel.includes('\0') || isAbsolute(rel) || /^[A-Za-z]:/.test(rel))
    return null
  const segments = rel.split(/[\\/]+/).filter(seg => seg !== '' && seg !== '.')
  return segments.includes('..') ? null : segments
}

function realRootDir(root: string): string | null {
  if (typeof root !== 'string' || root.length === 0 || root.includes('\0') || !isAbsolute(root))
    return null
  const rootStat = lstatSync(root, { throwIfNoEntry: false })
  if (rootStat === undefined) return null
  const rootReal = realpathSync(root)
  const realStat = lstatSync(rootReal, { throwIfNoEntry: false })
  return realStat?.isDirectory() ? rootReal : null
}

/** Resolves `rel` under `root` with the jail invariants above; `null` on any escape or malformed input. */
function jail(root: string, rel: string): JailedPath | null {
  const rootReal = realRootDir(root)
  const segments = relSegments(rel)
  if (rootReal === null || segments === null) return null
  let current = rootReal
  let stat: Stats | null = lstatSync(rootReal)
  for (const segment of segments) {
    if (stat !== null && !stat.isDirectory()) return null
    current = join(current, segment)
    if (stat === null) continue
    stat = lstatSync(current, { throwIfNoEntry: false }) ?? null
    if (stat?.isSymbolicLink()) return null
  }
  if (!containedIn(rootReal, current)) return null
  if (stat !== null && !containedIn(rootReal, realpathSync(current))) return null
  return { absolute: current, relPosix: segments.join('/'), stat }
}

/** Mints an existing repo node for reading; secret paths are rejected unless listing a directory is allowed. */
export function mintScopedRepoPath(
  root: string,
  rel: string,
  policy: ScopedRepoReadPolicy,
): ScopedRepoPath | null {
  const jailed = jail(root, rel)
  if (jailed === null || jailed.stat === null) return null
  if (jailed.relPosix !== '' && policy.isSecretPath(jailed.relPosix)) {
    if (policy.allowSecretDirList !== true || !jailed.stat.isDirectory()) return null
  }
  return jailed.absolute as ScopedRepoPath
}

/** Mints a scratch path (existing or to-be-created) inside the run scratch root. */
export function mintScopedScratchPath(root: string, rel: string): ScopedScratchPath | null {
  const jailed = jail(root, rel)
  return jailed === null ? null : (jailed.absolute as ScopedScratchPath)
}

/** Mints an artifact path (existing or to-be-created) inside the artifact store root. */
export function mintScopedArtifactPath(root: string, rel: string): ScopedArtifactPath | null {
  const jailed = jail(root, rel)
  return jailed === null ? null : (jailed.absolute as ScopedArtifactPath)
}
