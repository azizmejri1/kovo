/**
 * Agentic trace on-disk storage helpers: content-addressed gzip blobs and directory usage.
 * Split out of `agent-trace.ts`.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  statSync,
  writeFileSync,
  type Dirent,
} from 'node:fs'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { sha256Hex } from './agent-trace-values.ts'

export function ensureBlob(dir: string, text: string): string {
  const sha = sha256Hex(text)
  const blobDir = join(dir, 'blobs')
  const blobPath = join(blobDir, sha)
  if (!existsSync(blobPath)) {
    mkdirSync(blobDir, { recursive: true, mode: 0o700 })
    try {
      chmodSync(blobDir, 0o700)
    } catch {
      // best effort
    }
    const compressed = gzipSync(Buffer.from(text, 'utf8'), { level: 6 })
    try {
      writeFileSync(blobPath, compressed, { mode: 0o600, flag: 'wx' })
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    }
  }
  return sha
}

export function dirUsage(dir: string): { files: number; bytes: number } {
  let files = 0
  let bytes = 0
  let entries: Dirent[] = []
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return { files, bytes }
  }
  for (const entry of entries) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) {
      const nested = dirUsage(path)
      files += nested.files
      bytes += nested.bytes
    } else if (entry.isFile()) {
      try {
        files += 1
        bytes += statSync(path).size
      } catch {
        // best effort
      }
    }
  }
  return { files, bytes }
}
