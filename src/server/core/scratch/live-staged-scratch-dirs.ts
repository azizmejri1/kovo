/**
 * Process-wide registry of live staged scratch directories (worker `/repos` snapshots, PTC/IPC host
 * dirs), keyed by their resolved real path. Hosted in `core` so the sandbox worker backend (writer:
 * registers on stage, unregisters on release/dispose) and the storage orphan sweeper (reader: never
 * unlinks a registered dir, whatever its file mtimes) share ONE authoritative set without an upward
 * `storage -> runtime` edge. Entries live exactly as long as the staged directory is in use, so a
 * stale `kovo-repos-*` left by a crashed process is never registered and is still swept after grace.
 *
 * Every key is minted through the canonical filesystem jail (`mintScopedScratchPath`) anchored at the
 * filesystem root, so a registered dir is an absolute, `..`-free path with NO symlink component. A
 * non-canonical registration fails closed (throws) instead of protecting a path the sweeper's
 * real-path matcher could never pair with the staged dir.
 */
import { isAbsolute, parse } from 'node:path'

import type { ScopedScratchPath } from '../../../shared/brands.ts'
import { mintScopedScratchPath } from '../fs/scoped-path.ts'

function scopedLiveScratchDir(dir: string): ScopedScratchPath | null {
  if (typeof dir !== 'string' || !isAbsolute(dir)) return null
  const fsRoot = parse(dir).root
  return mintScopedScratchPath(fsRoot, dir.slice(fsRoot.length))
}

class LiveStagedScratchDirSet extends Set<string> {
  add(dir: string): this {
    const scoped = scopedLiveScratchDir(dir)
    if (scoped === null) {
      throw new Error(
        'Refusing to register a staged scratch dir that is not an absolute, traversal-free, symlink-free path.',
      )
    }
    return super.add(scoped)
  }

  has(dir: string): boolean {
    return super.has(dir) || super.has(scopedLiveScratchDir(dir) ?? dir)
  }

  delete(dir: string): boolean {
    const removedRaw = super.delete(dir)
    const scoped = scopedLiveScratchDir(dir)
    return (scoped !== null && super.delete(scoped)) || removedRaw
  }
}

const liveStagedScratchDirs: Set<string> = new LiveStagedScratchDirSet()

/** The single live staged-scratch-dir set (worker backend mutates it; GC treats it as read-only). */
export function liveStagedScratchDirRegistry(): Set<string> {
  return liveStagedScratchDirs
}
