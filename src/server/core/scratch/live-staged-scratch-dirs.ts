/**
 * Process-wide registry of live staged scratch directories (worker `/repos` snapshots, PTC/IPC host
 * dirs), keyed by their resolved real path. Hosted in `core` so the sandbox worker backend (writer:
 * registers on stage, unregisters on release/dispose) and the storage orphan sweeper (reader: never
 * unlinks a registered dir, whatever its file mtimes) share ONE authoritative set without an upward
 * `storage -> runtime` edge. Entries live exactly as long as the staged directory is in use, so a
 * stale `kovo-repos-*` left by a crashed process is never registered and is still swept after grace.
 */
const liveStagedScratchDirs = new Set<string>()

/** The single live staged-scratch-dir set (worker backend mutates it; GC treats it as read-only). */
export function liveStagedScratchDirRegistry(): Set<string> {
  return liveStagedScratchDirs
}
