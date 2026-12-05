/**
 * Bounded-cap primitives shared by every run-scale resolver (split from `run-safety-budgets.ts`).
 *
 * The budget tables themselves (defaults, hard ceilings, env keys) stay in `run-safety-budgets.ts`; these helpers only
 * parse, clamp, and select against them. Env overrides default to the live process env via `defaultRuntimeEnv()`.
 */
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

const POSITIVE_INT_RE = /^\d+$/

/**
 * DoS ceiling on one `EgressGateway` loopback-proxied flow (a `CONNECT` tunnel or a plain-HTTP exchange): 10 minutes.
 * Enforced on top of the per-socket idle timeout so a chatty long-lived tunnel can never pin sockets, file
 * descriptors, and kill-switch registrations past it. Hitting it records a structured `tunnel_lifetime_exceeded`
 * egress denial (`onDenied`) before both legs are destroyed — never a silent close.
 */
export const DEFAULT_MAX_TUNNEL_LIFETIME_MS = 10 * 60_000

export function clampBoundedInt(value: number, hardMax: number): number {
  const safeMax = Math.max(1, Math.floor(hardMax))
  return Math.max(1, Math.min(safeMax, Math.floor(value)))
}

/** Parse a positive integer env override (`KOVO_MAX_*`), ignoring empty, malformed, zero, or non-finite values. */
export function parseBoundedBudgetEnv(
  envKey: string,
  env: Readonly<Record<string, string | undefined>> = defaultRuntimeEnv().env,
): number | undefined {
  const raw = env[envKey]?.trim()
  if (!raw || !POSITIVE_INT_RE.test(raw)) return undefined
  const parsed = Number(raw)
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : undefined
}

/**
 * Resolve a single finite budget cap with precedence:
 *   explicit override > positive integer env var > fallback default
 * always strictly clamped to `[1, hardMax]`.
 */
export function resolveBoundedBudgetCap(
  explicit: number | undefined,
  envKey: string,
  fallback: number,
  hardMax: number,
  env: Readonly<Record<string, string | undefined>> = defaultRuntimeEnv().env,
): number {
  if (explicit !== undefined && Number.isFinite(explicit)) {
    return clampBoundedInt(explicit, hardMax)
  }
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  if (fromEnv !== undefined) {
    return clampBoundedInt(fromEnv, hardMax)
  }
  return clampBoundedInt(fallback, hardMax)
}

export const finiteNonNegative = (value: number | undefined): number =>
  value !== undefined && Number.isFinite(value) && value > 0 ? value : 0

/** Workload as a finite integer `>= 1` (`NaN`, `±Infinity`, `0`, negatives => `1`). */
export function finiteWorkload(value: number | undefined): number {
  return Math.max(1, Math.floor(finiteNonNegative(value)))
}

/**
 * Cap-bounded fair-share selection over priority-sorted items: first deal one item per distinct
 * key (each key's best-ranked item, in global rank order) so no represented key is starved while
 * `keyCount <= cap`; with `maxKeyShare`, then fill by rank while no key exceeds
 * `ceil(shareBase * maxKeyShare)` picks (counting `preCounts`, e.g. slots already reserved upstream);
 * finally fill the remaining slots strictly by rank (a capped key only absorbs true leftovers).
 * Keeps the input rank order. Items whose key is `undefined` are never share-capped.
 */
export function selectWithPerKeyFloor<T>(
  sorted: readonly T[],
  cap: number,
  keyOf: (item: T) => string | undefined,
  opts: {
    readonly maxKeyShare?: number
    readonly shareBase?: number
    readonly preCounts?: ReadonlyMap<string, number>
  } = {},
): T[] {
  const limit = Math.max(0, Math.floor(cap))
  if (sorted.length <= limit) return [...sorted]
  const picked = new Set<number>(),
    seenKeys = new Set<string>(),
    counts = new Map(opts.preCounts ?? [])
  const take = (i: number, key: string | undefined): void => {
    picked.add(i)
    if (key !== undefined) counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  for (let i = 0; i < sorted.length && picked.size < limit; i += 1) {
    const key = keyOf(sorted[i]!)
    if (key === undefined || seenKeys.has(key)) continue
    seenKeys.add(key)
    take(i, key)
  }
  const share = opts.maxKeyShare ?? 1
  const keyCap =
    share > 0 && share < 1
      ? Math.max(1, Math.ceil(Math.max(limit, opts.shareBase ?? 0) * share))
      : Number.POSITIVE_INFINITY
  for (
    let i = 0;
    i < sorted.length && picked.size < limit && keyCap !== Number.POSITIVE_INFINITY;
    i += 1
  ) {
    const key = picked.has(i) ? undefined : keyOf(sorted[i]!)
    if (!picked.has(i) && (key === undefined || (counts.get(key) ?? 0) < keyCap)) take(i, key)
  }
  for (let i = 0; i < sorted.length && picked.size < limit; i += 1) picked.add(i)
  return sorted.filter((_, i) => picked.has(i))
}
