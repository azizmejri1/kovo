/**
 * pool-remote-repo-dir: the remote checkout a `--host` job runs in (pool-scheduler remote-gate / remote-exec).
 *
 * Precedence: explicit `--remote-repo` > the matching non-local pool node's `repoDir` (by `name` or `host`,
 * same per-node field `sync-remote-main.mjs` honours) > `$KOVO_REMOTE_REPO_DIR` > the caller's default.
 * The pool registry is only consulted when no explicit dir is given; a malformed registry fails loudly
 * (PoolConfigError from `loadPool`) rather than silently shipping to the default checkout.
 *
 * Zero dependencies.
 */

/**
 * @param {{ host: string, remoteRepoDir?: string | null, env: Record<string, string | undefined>,
 *   loadPool: (o: { env: Record<string, string | undefined> }) => Array<{ name: string, host?: string,
 *   local?: boolean, repoDir?: string }>, defaultDir: string }} args
 * @returns {string}
 */
export function resolveRemoteRepoDir({ host, remoteRepoDir, env, loadPool, defaultDir }) {
  if (remoteRepoDir) return remoteRepoDir
  const node = loadPool({ env }).find(n => !n.local && (n.name === host || n.host === host))
  return node?.repoDir ?? env.KOVO_REMOTE_REPO_DIR ?? defaultDir
}
