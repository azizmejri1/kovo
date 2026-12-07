/**
 * Host role-premise lookup for one probe operation (layer `verify`): the ONE matcher every premise lookup site shares
 * (v11 claim adjudicator, auto-choreography opaque-role claims, `verify_finding` premise resolution).
 *
 * Binding is protocol-aware through `premiseMatchesProbe` / `operationKeyMatchesProbe` (`role-premise-coverage.ts`): REST
 * path templates, GraphQL / JSON-RPC / WS operation ids, Next.js action ids, and tRPC procedures with `GET` / `POST`
 * method parity (the procedure path identifies the RPC). An exact operation-key match always wins; a structural match is
 * re-keyed onto the probe's canonical operation key (and its route template / annotated op), because the confirmation
 * kernel binds a premise by exact key and re-validates every other premise field itself.
 */
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { premiseMatchesProbe } from './role-premise-coverage.ts'

export interface HostRolePremiseMatchOptions {
  /** Only premises the host verified (`hostVerified: true`) may bind. */
  readonly verifiedOnly?: boolean
}

/** Re-key a structurally matched premise onto the probe operation (no-op on an exact key match). */
export function rekeyPremiseToProbe(
  p: IntraTenantRolePremise,
  probeReq: DecodedRequest,
): IntraTenantRolePremise {
  if (p.operationKey === probeReq.operationKey) return p
  const rebind =
    p.kind === 'whitebox_guard' && p.routeTemplate !== undefined
      ? { routeTemplate: probeReq.key.pathTemplate }
      : p.kind === 'schema_role_annotation'
        ? { operationRef: probeReq.operationKey } // the matched op is the annotated op
        : {}
  return { ...p, operationKey: probeReq.operationKey, ...rebind }
}

/**
 * The host role premise binding `probe` (a decoded probe request, or a bare canonical operation key when no wire request
 * is available: exact key equality only), re-keyed onto the probe; `null` when none binds.
 */
export function matchHostRolePremise(
  premises: readonly IntraTenantRolePremise[] | null | undefined,
  probe: DecodedRequest | string,
  opts: HostRolePremiseMatchOptions = {},
): IntraTenantRolePremise | null {
  const candidates = (premises ?? []).filter(p => !opts.verifiedOnly || p.hostVerified === true)
  const key = typeof probe === 'string' ? probe : probe.operationKey
  const exact = candidates.find(p => p.operationKey === key)
  if (exact || typeof probe === 'string') return exact ?? null
  const hit = candidates.find(p => premiseMatchesProbe(p, probe))
  return hit ? rekeyPremiseToProbe(hit, probe) : null
}
