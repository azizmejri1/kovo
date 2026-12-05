/**
 * Canary broker <-> durable OOB relay wiring. The relay module (`storage/oob-relay.ts`) is reached
 * only through `core/ports/storage-boundary-ports.ts`: it registers its exports and their types when
 * it loads, so the boundary layer never imports `storage/**`. The `Oob*` aliases below are
 * re-derived from the registered relay's public signatures.
 */
import { readFileSync } from 'node:fs'
import { oobRelayModulePort } from '../../core/ports/storage-boundary-ports.ts'
import type {
  RegisteredOobRelay as OobRelay,
  RegisteredOobRelayOptions,
} from '../../core/ports/storage-boundary-ports.ts'

export type { OobRelay }
export type OobRelayProfile = ReturnType<OobRelay['relayProfile']>
export type OobPublicRelayConfig = NonNullable<RegisteredOobRelayOptions['profile']>
export type OobDnsProvider = NonNullable<OobRelayProfile['dns']['provider']>
export type OobQuotaTelemetry = ReturnType<OobRelay['quotaTelemetry']>
export type OobRelayStatus = ReturnType<OobRelay['status']>
export type OobSubscriptionInput = Parameters<OobRelay['subscribe']>[0]
export type OobSubscription = ReturnType<OobRelay['subscribe']>
export type OobPromotion = ReturnType<OobRelay['promoteLate']>[number]
export type OobAwaitOptions = NonNullable<Parameters<OobRelay['awaitAny']>[1]>
export type OobCallback = NonNullable<Awaited<ReturnType<OobRelay['awaitAny']>>['callback']>
export type OobCorrelateOptions = NonNullable<Parameters<OobRelay['correlate']>[1]>
export type OobCorrelationResult = Awaited<ReturnType<OobRelay['correlate']>>
export type OobCallbackInput = Parameters<OobRelay['recordCallback']>[0]
export type OobRecordResult = ReturnType<OobRelay['recordCallback']>
export type OobUnsubscribeRunResult = ReturnType<OobRelay['unsubscribeRun']>

/** Relay-related `CanaryBroker` constructor options. */
export interface CanaryRelayOptions {
  oobRelay?: OobRelay
  publicProfile?: OobPublicRelayConfig
  oobDirectory?: string
  oobWindowMs?: number
  oobImmediateMs?: number
  now?: () => number
  maxCallbacksPerToken?: number
  maxCallbacksPerRun?: number
  maxProtectedCallbacks?: number
  maxCallbacksPerIpWindow?: number
  ipRateLimitWindowMs?: number
  maxTrackedSourceIps?: number
  maxAssignments?: number
}

/** Options for the broker's default `OobRelay` (restart-safe when `directory` is set). */
export function canaryOobRelayOptions(
  options: CanaryRelayOptions,
  directory: string | undefined,
): RegisteredOobRelayOptions {
  return {
    ...(directory ? { directory } : {}),
    ...(options.publicProfile ? { profile: options.publicProfile } : {}),
    ...(options.now ? { now: options.now } : {}),
    ...(options.oobWindowMs !== undefined ? { windowMs: options.oobWindowMs } : {}),
    ...(options.oobImmediateMs !== undefined ? { immediateMs: options.oobImmediateMs } : {}),
    ...(options.maxCallbacksPerToken !== undefined
      ? { maxCallbacksPerToken: options.maxCallbacksPerToken }
      : {}),
    ...(options.maxCallbacksPerRun !== undefined
      ? { maxCallbacksPerRun: options.maxCallbacksPerRun }
      : {}),
    ...(options.maxProtectedCallbacks !== undefined
      ? { maxProtectedCallbacks: options.maxProtectedCallbacks }
      : {}),
    ...(options.maxCallbacksPerIpWindow !== undefined
      ? { maxCallbacksPerIpWindow: options.maxCallbacksPerIpWindow }
      : {}),
    ...(options.ipRateLimitWindowMs !== undefined
      ? { ipRateLimitWindowMs: options.ipRateLimitWindowMs }
      : {}),
    ...(options.maxTrackedSourceIps !== undefined
      ? { maxTrackedSourceIps: options.maxTrackedSourceIps }
      : {}),
    ...(options.maxAssignments !== undefined ? { maxAssignments: options.maxAssignments } : {}),
    logger: rejection => {
      // Structured, token-free rejection log line; full detail stays in the relay store.
      try {
        console.warn(
          JSON.stringify({
            event: rejection.event,
            reason: rejection.reason,
            callbackId: rejection.callbackId,
            at: rejection.at,
          }),
        )
      } catch {
        /* logging is best-effort */
      }
    },
  }
}

/** Public HTTPS certificate source: operator ACME hooks, else cert/key files; fails closed otherwise. */
export async function loadCanaryTlsMaterial(
  profile: OobRelayProfile,
): Promise<{ cert: string; key: string }> {
  if (profile.https.acme) return await profile.https.acme.loadCertificate()
  if (profile.https.certPath && profile.https.keyPath) {
    return {
      cert: readFileSync(profile.https.certPath, 'utf8'),
      key: readFileSync(profile.https.keyPath, 'utf8'),
    }
  }
  throw new (oobRelayModulePort().OobProfileError)(
    'Public HTTPS profile has no certificate source; configure ACME hooks or cert/key files.',
    profile.problems,
  )
}
