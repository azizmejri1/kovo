/**
 * Read-only repository snapshot access behind `ExploreRpcServer` `ctx.repos.read` / `ctx.repos.list`.
 * Every caller path is minted by the single filesystem jail (`core/fs/scoped-path.ts` `ScopedRepoPath`): `..`,
 * absolute escapes and ANY symlink component fail closed, and secret-bearing files (`.env`, keys, credential
 * files) are refused whether or not the mounted directory was staged. File content leaves through the caller's
 * worker-plane redaction.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'

import type { ScopedRepoPath } from '../../../shared/brands.ts'
import { mintScopedRepoPath } from '../../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../../core/fs/secret-workspace-path.ts'

// kovo-cap: physical:REPO_FILE_READ_OOM_GUARD
const MAX_REPO_READ_BYTES = 256 * 1024
// kovo-cap: physical:REPO_DIR_LIST_OOM_GUARD
const MAX_REPO_LIST_ENTRIES = 500

/** Mint a caller path inside the repo snapshot; `listing` admits secret-classified DIRECTORIES only. */
function resolveRepoPath(
  dir: string | undefined,
  raw: unknown,
  listing: boolean,
): { abs: ScopedRepoPath; rel: string } {
  if (!dir)
    throw new Error('ctx.repos is unavailable: no repository snapshot is mounted for this run.')
  const input = typeof raw === 'string' ? raw.trim() : ''
  if (input.length > 4096 || input.includes('\0')) throw new Error('ctx.repos path is invalid.')
  const stripped = input.startsWith('/repos/')
    ? input.slice('/repos/'.length)
    : input === '/repos'
      ? ''
      : input
  const rel = stripped.replace(/^\/+/, '')
  if (rel.split(/[\\/]+/).includes('..'))
    throw new Error('ctx.repos path escapes the repository snapshot.')
  const relPosix = rel
    .split(/[\\/]+/)
    .filter(seg => seg !== '' && seg !== '.')
    .join('/')
  const abs = mintScopedRepoPath(resolve(dir), relPosix, {
    isSecretPath: isSecretWorkspacePath,
    allowSecretDirList: listing,
  })
  if (abs !== null) return { abs, rel: relPosix }
  if (relPosix !== '' && isSecretWorkspacePath(relPosix))
    throw new Error('ctx.repos path is a secret-bearing file and is never readable.')
  throw new Error(`ctx.repos path not found or symlinked: ${relPosix || '.'}`)
}

/** `ctx.repos.read(path)`: bounded file read; `redact` is the caller's worker-plane scrub. */
export function readRepoFile(
  dir: string | undefined,
  args: Record<string, unknown>,
  redact: (text: string) => string,
): unknown {
  const { abs, rel } = resolveRepoPath(dir, args.path, false)
  const st = statSync(abs)
  if (!st.isFile()) throw new Error('ctx.repos.read requires a file path.')
  const truncated = st.size > MAX_REPO_READ_BYTES
  const buf = readFileSync(abs).subarray(0, MAX_REPO_READ_BYTES)
  return { path: rel, bytes: st.size, truncated, content: redact(buf.toString('utf8')) }
}

/** `ctx.repos.list(path)`: bounded directory listing (names + kinds only). */
export function listRepoDir(dir: string | undefined, args: Record<string, unknown>): unknown {
  const { abs, rel } = resolveRepoPath(dir, args.path ?? '', true)
  if (!statSync(abs).isDirectory()) throw new Error('ctx.repos.list requires a directory path.')
  const all = readdirSync(abs, { withFileTypes: true })
  const entries = all.slice(0, MAX_REPO_LIST_ENTRIES).map(d => ({
    name: d.name,
    kind: d.isDirectory() ? 'dir' : d.isFile() ? 'file' : 'other',
  }))
  return { path: rel, entries, truncated: all.length > entries.length }
}
