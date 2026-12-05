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
