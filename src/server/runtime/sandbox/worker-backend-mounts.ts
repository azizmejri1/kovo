/**
 * Worker container bind-mount argument builders, split from the `worker-backend.ts` host-policy facade: the
 * read-only `/repos` mount and the per-session verification RPC mount at `/kovo-rpc` (the facade owns its UID `10001`
 * readability hardening, `ensureRpcMountReadable`), and their DooD scratch translation. Callers pass the resolved host env explicitly; the facade
 * remains the single `process.env` root.
 */
import { existsSync, realpathSync, statSync } from 'node:fs'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
} from '../../core/ports/runtime-and-boundary.ts'
import { resolveDoodMountArg } from './worker-backend-docker.ts'

/**
 * Validate a host `reposDir` (no NUL/comma/newline, existing directory) and return its realpath, or `null` when it is
 * unset or absent. Shared by the `/repos` mount builder and the facade's staged `prepareReposMount`.
 */
export function resolveExistingReposDir(reposDir: string | undefined): string | null {
  if (!reposDir) return null
  if (/[\0,\r\n]/.test(reposDir)) {
    throw new Error('Invalid repository mount path.')
  }
  if (!existsSync(reposDir)) return null
  const st = statSync(reposDir)
  if (!st.isDirectory()) {
    throw new Error('Repository mount path must be an existing directory.')
  }
  const resolved = realpathSync(reposDir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved repository mount path.')
  }
  return resolved
}

export function resolveReposMountArgs(
  reposDir: string | undefined,
  env: NodeJS.ProcessEnv,
): string[] {
  const resolved = resolveExistingReposDir(reposDir)
  return resolved
    ? ['--mount', resolveDoodMountArg(resolved, '/repos', { readonly: true, env })]
    : []
}

/**
 * Mount the per-session verification RPC directory read-only at `/kovo-rpc`. The socket is
 * the only egress a `--network none` verification script needs; the rest of the container stays
 * read-only and the script never receives a persona credential (Layer 1 injects it). `resolved` is
 * the realpath the facade's `ensureRpcMountReadable` returned after hardening the mount for UID `10001`.
 */
export function resolveRpcMountArgs(resolved: string, env: NodeJS.ProcessEnv): string[] {
  return [
    '--mount',
    resolveDoodMountArg(resolved, VERIFY_RPC_CONTAINER_DIR, { readonly: true, env }),
    '--env',
    `${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_SOCKET_NAME}`,
    '--env',
    `${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_TOKEN_NAME}`,
    '--env',
    `${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_CONTEXT_NAME}`,
  ]
}
