/**
 * Classify a thrown broker / egress error as a host admission denial (scope, path syntax, policy, approval) versus a
 * genuine network failure (socket, DNS, TLS, timeout). Verification replays surface the former as `admission_denied`
 * with its closed-enum reason code, never as `transport_error` ("target unreachable").
 */
import { EgressDeniedError, type EgressDenyCode } from '../egress/gateway-types.ts'
import { BrokerApprovalRequired, BrokerDenied } from './broker-types.ts'

/** Egress gateway denials that are host policy decisions (the rest are size / redirect / proxy / DNS outcomes). */
const POLICY_EGRESS_CODES: ReadonlySet<EgressDenyCode> = new Set<EgressDenyCode>([
  'invalid_url',
  'scheme_blocked',
  'userinfo_blocked',
  'host_denied',
  'scope_denied',
  'metadata_blocked',
  'private_ip_blocked',
  'loopback_blocked',
  'redirect_blocked',
  'kill_switch_active',
])

const REASON_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/

/** Secret-free admission reason code for `err`, or `null` when it is not an admission denial. */
export function admissionDenialCode(err: unknown): string | null {
  if (err instanceof BrokerApprovalRequired) return 'approval_required'
  if (err instanceof EgressDeniedError) return POLICY_EGRESS_CODES.has(err.code) ? err.code : null
  if (!(err instanceof BrokerDenied)) return null
  const code = err.reasonCode?.trim() ?? ''
  return REASON_CODE_RE.test(code) ? code : 'broker_denied'
}
