/**
 * Observed-exchange plane of `ExploreRpcServer`: the host-recorded request view + scan-window telemetry behind
 * `ctx.world()` / `ctx.actions()`, and the live REPL capture projection.
 *
 * Live REPL capture: every successful (2xx) sandbox REPL exchange is projected into a
 * Plane-1 `CapturedWireInput` (kernel-scrubbed path / headers / bodies, host exchange id kept) and handed to the run's
 * injected `onLiveCapture` sink, so REPL discoveries enter the `CapturedWireVault` + `PersonaObjectLedger` exactly like
 * engine egress. The vault itself drops credential headers and secret-keyed fields.
 */
import type { CapturedWireInput } from '../../core/ports/run-graph.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'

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

export type ExploreLiveCaptureSink = (input: CapturedWireInput) => void

/** Plane-1 capture input of one REPL exchange; `null` for non-2xx / response-less records. */
export function liveCaptureInputOf(
  rec: VerifyTranscriptRecord,
  bodies: { readonly request?: string; readonly response: string | null },
  scrub: (text: string) => string,
): CapturedWireInput | null {
  const req = rec.request,
    res = rec.response
  if (!req || !res || res.status < 200 || res.status >= 300) return null
  return {
    origin: req.origin,
    method: req.method,
    path: scrub(req.pathAndQuery),
    requestHeaders: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, scrub(v)])),
    ...(bodies.request !== undefined ? { requestBody: scrub(bodies.request) } : {}),
    responseStatus: res.status,
    responseHeaders: res.headers,
    ...(bodies.response !== null ? { responseBody: scrub(bodies.response) } : {}),
    personaLabel: req.personaHandle ?? 'anon',
    hostExchangeId: rec.exchangeId,
  }
}
