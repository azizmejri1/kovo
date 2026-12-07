/**
 * Observed-exchange plane of `ExploreRpcServer`: the host-recorded request view + scan-window telemetry behind
 * `ctx.world()` / `ctx.actions()`.
 */

/** Host-recorded request plane needed to describe the observed world (fact log or own transcript). */
export interface ObservedRequest {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  readonly responseBody: string | null
}

/** Newest-last decode window plus explicit truncation facts (a `MAX_OBSERVED_SCAN` hit is never silent). */
export interface ObservedScan {
  readonly items: readonly ObservedRequest[]
  readonly totalObserved: number
  readonly truncated: boolean
}

/** Structured scan-cap telemetry echoed by `ctx.world()` / `ctx.actions()`. */
export const observedScanTelemetry = (scan: ObservedScan) => ({
  totalObservedExchanges: scan.totalObserved,
  scannedObservedExchanges: scan.items.length,
  truncatedObservedExchanges: scan.truncated ? scan.totalObserved - scan.items.length : 0,
})
