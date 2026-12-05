/**
 * Late-bound port to the facade-pinned Phase-0 helpers. `phase0-recon.ts` keeps the ratchet-tracked
 * item-count windows, word-list patterns, count bounds and env reads (path-keyed ledgers count them
 * there) and binds them here once at load, so the extracted `phase0/*` modules reach them without a
 * runtime import cycle back to the facade. Stage functions use the same object via `run.host`.
 */
import type { Phase0Host } from '../phase0-recon.ts'

let boundHost: Phase0Host | undefined

/** Called once by `phase0-recon.ts` at module load. */
export function bindPhase0Host(host: Phase0Host): void {
  boundHost = host
}

/** The bound facade host; fails fast when a `phase0/*` module is used without loading the facade. */
export function phase0Host(): Phase0Host {
  if (!boundHost) {
    throw new Error('phase0 host is not bound: import discovery/providers/phase0-recon.ts first')
  }
  return boundHost
}
