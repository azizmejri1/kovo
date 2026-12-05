/**
 * Runtime/boundary-facing wire contracts hosted in `core` so the sandbox runtime
 * (`runtime/sandbox/run-container-pool.ts`, `runtime/sandbox/worker-backend.ts`) mounts the
 * `kovo_verify` RPC root without a value import of the confirmation kernel (`verify-claims.ts`)
 * or the verify layer (`verify/rpc/verify-rpc.ts`) — Council 15 Phase 2B.
 *
 * These are the container-side file names / env vars the worker SDK reads to reach the host
 * verify RPC socket. The kernel still declares the same literals for its own RPC server;
 * `tests/dag-boundary-and-runtime.test.ts` pins both sides byte-for-byte so they cannot drift
 * until a kernel-lane change re-exports these bindings from here (kernel may import `core`).
 */

/** Container mount point of the per-session verify RPC directory. */
export const VERIFY_RPC_CONTAINER_DIR = '/kovo-rpc'
/** Unix socket file name inside the verify RPC directory. */
export const VERIFY_RPC_SOCKET_NAME = 'verify.sock'
/** Bearer token file name inside the verify RPC directory. */
export const VERIFY_RPC_TOKEN_NAME = 'token'
/** Verification context file name inside the verify RPC directory. */
export const VERIFY_RPC_CONTEXT_NAME = 'context.json'
/** Env var naming the container-side verify RPC socket path. */
export const VERIFY_RPC_SOCKET_ENV = 'KOVO_RPC_SOCKET'
/** Env var naming the container-side verify RPC token file. */
export const VERIFY_RPC_TOKEN_ENV = 'KOVO_RPC_TOKEN_FILE'
/** Env var naming the container-side verify RPC context file. */
export const VERIFY_RPC_CONTEXT_ENV = 'KOVO_RPC_CONTEXT_FILE'
