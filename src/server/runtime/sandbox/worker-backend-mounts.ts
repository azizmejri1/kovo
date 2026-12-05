/**
 * Worker container bind-mount argument builders, split from the `worker-backend.ts` host-policy facade: the
 * read-only `/repos` mount, the per-session verification RPC mount at `/kovo-rpc` (with UID `10001` readability
 * hardening), and their DooD scratch translation. Callers pass the resolved host env explicitly; the facade
 * remains the single `process.env` root.
 */
import { chmodSync, chownSync, existsSync, lstatSync, realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
} from '../../core/ports/runtime-and-boundary.ts'
import { isContainerUid10001, resolveDoodMountArg } from './worker-backend-docker.ts'

export function resolveReposMountArgs(
  reposDir: string | undefined,
  env: NodeJS.ProcessEnv,
): string[] {
  if (!reposDir) return []
  if (/[\0,\r\n]/.test(reposDir)) {
    throw new Error('Invalid repository mount path.')
  }
  if (!existsSync(reposDir)) return []
  const st = statSync(reposDir)
  if (!st.isDirectory()) {
    throw new Error('Repository mount path must be an existing directory.')
  }
  const resolved = realpathSync(reposDir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved repository mount path.')
  }
  return ['--mount', resolveDoodMountArg(resolved, '/repos', { readonly: true, env })]
}

/**
 * Ensure a host verification RPC mount directory and its expected IPC artifacts (`token`,
 * `context.json`, `verify.sock`) are traversable/accessible by non-root container UID `10001`
 * even when created under a restrictive host `umask 0077`.
 */
export function ensureRpcMountReadable(rpcDir: string): string {
  if (/[\0,\r\n]/.test(rpcDir)) throw new Error('Invalid verification RPC mount path.')
  if (!existsSync(rpcDir)) throw new Error('Verification RPC mount path does not exist.')
  const st = statSync(rpcDir)
  if (!st.isDirectory()) throw new Error('Verification RPC mount path must be a directory.')
  const resolved = realpathSync(rpcDir)
  if (/[\0,\r\n]/.test(resolved)) throw new Error('Invalid resolved verification RPC mount path.')

  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const ownerOnly = isContainerUid10001() || hostUid === 0
  const dirMode = ownerOnly ? 0o700 : 0o750
  const fileMode = ownerOnly ? 0o600 : 0o640
  const sockMode = ownerOnly ? 0o600 : 0o660
  chmodSync(resolved, dirMode)
  if (hostUid === 0) {
    try {
      chownSync(resolved, 10001, 10001)
    } catch {
      /* non-fatal */
    }
  }
  for (const name of [VERIFY_RPC_TOKEN_NAME, VERIFY_RPC_CONTEXT_NAME]) {
    const filePath = join(resolved, name)
    if (!existsSync(filePath)) continue
    const fileStat = lstatSync(filePath)
    if (fileStat.isFile()) {
      chmodSync(filePath, fileMode)
      if (hostUid === 0) {
        try {
          chownSync(filePath, 10001, 10001)
        } catch {
          /* non-fatal */
        }
      }
    }
  }
  const socketPath = join(resolved, VERIFY_RPC_SOCKET_NAME)
  if (existsSync(socketPath)) {
    const sockStat = lstatSync(socketPath)
    if (sockStat.isSocket() || sockStat.isFile()) {
      chmodSync(socketPath, sockMode)
      if (hostUid === 0) {
        try {
          chownSync(socketPath, 10001, 10001)
        } catch {
          /* non-fatal */
        }
      }
    }
  }
  return resolved
}

/**
 * Mount the per-session verification RPC directory read-only at `/kovo-rpc`. The socket is
 * the only egress a `--network none` verification script needs; the rest of the container stays
 * read-only and the script never receives a persona credential (Layer 1 injects it).
 */
export function resolveRpcMountArgs(rpcDir: string | undefined, env: NodeJS.ProcessEnv): string[] {
  if (!rpcDir) return []
  const resolved = ensureRpcMountReadable(rpcDir)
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
