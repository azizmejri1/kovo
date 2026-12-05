/**
 * Kovo scratch-dir resolver: keep dispatcher / remote-exec / merge-batch / worker-gate / test temp
 * dirs OFF the RAM-backed `/tmp` tmpfs (capped at ~1M inodes; parallel worktree + test runs exhaust
 * it with ENOSPC) and on the home filesystem (`~/.cache/kovo/tmp`, dynamic Btrfs inodes).
 *
 * - `resolveKovoTmpDir(env)`: `$KOVO_TMPDIR` (trimmed) or `~/.cache/kovo/tmp`; `TMPDIR` is ignored on
 *   purpose (it is usually `/tmp`). The directory is created (`mkdir -p`) before it is returned.
 * - `ensureKovoTmpEnv(env)`: shallow copy of `env` with `TMPDIR` + `KOVO_TMPDIR` pointed at that dir,
 *   so child `node` / `tsx` (`/tmp/tsx-*`) / `git` / test subprocesses never touch `/tmp`.
 * - `KOVO_TMPDIR_SHELL_PRELUDE`: the same default as a POSIX-sh line for `bash -c` / SSH commands
 *   (evaluated on the executing node, so remote hosts resolve their own `$HOME`).
 */
import { mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** Path segments of the default scratch dir under `$HOME`. */
export const KOVO_TMPDIR_HOME_SEGMENTS = Object.freeze(['.cache', 'kovo', 'tmp'])

/** POSIX-sh prelude exporting `KOVO_TMPDIR` + `TMPDIR` (default `$HOME/.cache/kovo/tmp`) on the executing host. */
export const KOVO_TMPDIR_SHELL_PRELUDE =
  'KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"; mkdir -p "$KOVO_TMPDIR" && TMPDIR="$KOVO_TMPDIR"; export KOVO_TMPDIR TMPDIR'

/**
 * @param {Record<string, string | undefined>} [env]
 * @param {{ home?: string, mkdir?: (dir: string) => void }} [deps]
 * @returns {string}
 */
export function resolveKovoTmpDir(env = process.env, deps = {}) {
  const explicit = typeof env?.KOVO_TMPDIR === 'string' ? env.KOVO_TMPDIR.trim() : ''
  const dir = explicit || join(deps.home ?? homedir(), ...KOVO_TMPDIR_HOME_SEGMENTS)
  ;(deps.mkdir ?? ((d) => mkdirSync(d, { recursive: true })))(dir)
  return dir
}

/**
 * @param {Record<string, string | undefined>} [env]
 * @param {{ home?: string, mkdir?: (dir: string) => void }} [deps]
 * @returns {Record<string, string | undefined>}
 */
export function ensureKovoTmpEnv(env = process.env, deps = {}) {
  const dir = resolveKovoTmpDir(env, deps)
  return { ...env, TMPDIR: dir, KOVO_TMPDIR: dir }
}
