/**
 * Provider-agnostic model pool failover ranking helpers shared by the Settings model list
 * (`src/routes/settings.tsx`) and the models RPC (`src/server/app/rpc/models.ts`).
 * Priorities follow the server's sort direction — higher is tried first.
 */

/** Failover role for a 1-based rank: 1 → Primary, 2 → Fallback 1, … */
export function failoverRoleLabel(rank: number): string {
  return rank <= 1 ? 'Primary' : `Fallback ${rank - 1}`
}

/** Priority step between adjacent failover ranks when the pool is reordered. */
export const FAILOVER_PRIORITY_STEP = 10

/**
 * Explicit priorities for a ranked list (index 0 = Primary), in steps of 10 and
 * descending because the server tries the highest priority first: 3 profiles →
 * [30, 20, 10].
 */
export function failoverPriorities(count: number): number[] {
  return Array.from({ length: count }, (_, index) => (count - index) * FAILOVER_PRIORITY_STEP)
}
