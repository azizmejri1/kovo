/**
 * Fail-closed preflight of `ctx.prove.fileBoundary`: resolves the run's host-planted FS sentinel or the refusal to
 * return before ANY request is sent. A read-only sentinel (planted into a pre-started container, no host-visible write
 * dir) can only back `out_of_root_read`; write modes would otherwise snapshot an empty dir and never confirm.
 */
import type { HostFsSentinelView } from './verify-rpc-types.ts'

/** Preflight refusal: telemetry counter suffix, rejection code, and secret-free reason. */
export interface FileBoundarySentinelGap {
  readonly counter: string
  readonly code: string
  readonly reason: string
}

const SENTINEL_UNAVAILABLE: FileBoundarySentinelGap = {
  counter: 'sentinel_unavailable',
  code: 'file_boundary_sentinel_unavailable',
  reason:
    'No host-planted out-of-root FS sentinel exists for this run (local lab targets only); no request was sent.',
}

const WRITE_SENTINEL_UNAVAILABLE: FileBoundarySentinelGap = {
  counter: 'write_sentinel_unavailable',
  code: 'file_boundary_write_sentinel_unavailable',
  reason:
    'This run has a read-only FS sentinel (no host-visible write dir); only out_of_root_read can be proven. ' +
    'No request was sent.',
}

/** The sentinel view to prove `mode` against, or the preflight refusal when none can back it. */
export function fileBoundarySentinelGate(
  view: HostFsSentinelView | undefined,
  mode: string,
  canReserveSeq: boolean,
): HostFsSentinelView | FileBoundarySentinelGap {
  if (!view || !canReserveSeq) return SENTINEL_UNAVAILABLE
  if (mode !== 'out_of_root_read' && view.readOnly === true) return WRITE_SENTINEL_UNAVAILABLE
  return view
}
