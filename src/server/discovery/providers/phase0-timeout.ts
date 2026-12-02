/**
 * Per-request Phase-0 probe timeout: explicit `requestTimeoutMs` param, else `KOVO_PHASE0_REQUEST_TIMEOUT_MS`, else 8s.
 * Clamped to [250ms, 30s]. Dead-host detection costs `PHASE0_DEAD_HOST_THRESHOLD` sequential timeouts on a tarpit, so
 * hermetic loopback gates lower it instead of paying 3 x 8s per hanging host.
 */
export function resolvePhase0RequestTimeoutMs(explicit: number | undefined, envValue = process.env.KOVO_PHASE0_REQUEST_TIMEOUT_MS): number {
  const parsedEnv = Number.parseInt((envValue ?? '').trim(), 10)
  const raw = typeof explicit === 'number' && Number.isFinite(explicit) && explicit > 0 ? explicit
    : Number.isFinite(parsedEnv) && parsedEnv > 0 ? parsedEnv : 8_000
  return Math.max(250, Math.min(Math.floor(raw), 30_000))
}
