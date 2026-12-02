/**
 * Bounded, symlink-safe UTF-8 file read for static repo scans (Phase-0 page seeding, WB-1 workspace detection).
 * `lstat` first so a symlink, directory, empty file, or oversized file is never read; any I/O error returns `undefined`.
 */
import { lstatSync, readFileSync } from 'node:fs'

export function readBoundedText(path: string, maxBytes: number): string | undefined {
  try {
    const st = lstatSync(path, { throwIfNoEntry: false })
    if (!st || !st.isFile() || st.size === 0 || st.size > maxBytes) return undefined
    return readFileSync(path, 'utf8')
  } catch { return undefined }
}
