/**
 * Read-only repository snapshot access behind `ExploreRpcServer` `ctx.repos.read` / `ctx.repos.list`.
 * Every caller path resolves strictly inside the snapshot root (symlink escapes and `..` fail closed); file content
 * leaves through the caller's worker-plane redaction.
 */
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { relative, resolve, sep } from 'node:path'

// kovo-cap: physical:REPO_FILE_READ_OOM_GUARD
const MAX_REPO_READ_BYTES = 256 * 1024
// kovo-cap: physical:REPO_DIR_LIST_OOM_GUARD
const MAX_REPO_LIST_ENTRIES = 500

function repoRoot(dir: string | undefined): string {
  if (!dir)
    throw new Error('ctx.repos is unavailable: no repository snapshot is mounted for this run.')
  return realpathSync(dir)
}

/** Resolve a caller path strictly inside the repo snapshot (symlink escapes and `..` fail closed). */
function resolveRepoPath(
  dir: string | undefined,
  raw: unknown,
): { root: string; abs: string; rel: string } {
  const root = repoRoot(dir)
  const input = typeof raw === 'string' ? raw.trim() : ''
  if (input.length > 4096 || input.includes('\0')) throw new Error('ctx.repos path is invalid.')
  const stripped = input.startsWith('/repos/')
    ? input.slice('/repos/'.length)
    : input === '/repos'
      ? ''
      : input
  const inside = (p: string): boolean => p === root || p.startsWith(root + sep)
  const lexical = resolve(root, stripped.startsWith('/') ? stripped.slice(1) : stripped)
  if (!inside(lexical)) throw new Error('ctx.repos path escapes the repository snapshot.')
  let abs: string
  try {
    abs = realpathSync(lexical)
  } catch {
    throw new Error(`ctx.repos path not found: ${relative(root, lexical) || '.'}`)
  }
  if (!inside(abs)) throw new Error('ctx.repos path escapes the repository snapshot.')
  return { root, abs, rel: relative(root, abs) }
}

/** `ctx.repos.read(path)`: bounded file read; `redact` is the caller's worker-plane scrub. */
export function readRepoFile(
  dir: string | undefined,
  args: Record<string, unknown>,
  redact: (text: string) => string,
): unknown {
  const { abs, rel } = resolveRepoPath(dir, args.path)
  const st = statSync(abs)
  if (!st.isFile()) throw new Error('ctx.repos.read requires a file path.')
  const truncated = st.size > MAX_REPO_READ_BYTES
  const buf = readFileSync(abs).subarray(0, MAX_REPO_READ_BYTES)
  return { path: rel, bytes: st.size, truncated, content: redact(buf.toString('utf8')) }
}

/** `ctx.repos.list(path)`: bounded directory listing (names + kinds only). */
export function listRepoDir(dir: string | undefined, args: Record<string, unknown>): unknown {
  const { abs, rel } = resolveRepoPath(dir, args.path ?? '')
  if (!statSync(abs).isDirectory()) throw new Error('ctx.repos.list requires a directory path.')
  const all = readdirSync(abs, { withFileTypes: true })
  const entries = all.slice(0, MAX_REPO_LIST_ENTRIES).map(d => ({
    name: d.name,
    kind: d.isDirectory() ? 'dir' : d.isFile() ? 'file' : 'other',
  }))
  return { path: rel, entries, truncated: all.length > entries.length }
}
