/**
 * Kernel host ports (C31 K2): the narrow boundary shapes `host-fact-log.ts` consumes, so the confirmation kernel
 * never type-imports `boundary/egress/sanitizer.ts` or `boundary/transport/broker.ts`. Each is a structural subset
 * of its boundary implementation; `tests/c31-k2-kernel-verdict-and-factlog.test.ts` pins the type parity.
 */

export type KernelEgressChannel =
  | 'llm_context'
  | 'llm_tool_args'
  | 'worker_rpc'
  | 'browser_result'
  | 'storage_log'
  | 'export'

/** The two redaction primitives the Plane-2 worker view needs from the host egress sanitizer. */
export interface EgressSanitizerPort {
  redactText(text: string, channel: KernelEgressChannel): string
  sanitizeHttpHeaders(
    headers: Record<string, string>,
    channel: KernelEgressChannel,
  ): Record<string, string>
}

/** H-14: broker-observed wire credential provenance (header/cookie names and auth sources, never values). */
export interface WireCredentialProvenance {
  authenticated: boolean
  source:
    | 'none'
    | 'persona_vault'
    | 'session_jar'
    | 'caller_self_minted'
    | 'ephemeral_observed'
    | 'persona_and_jar'
  sources: Array<
    'persona_vault' | 'session_jar' | 'caller_self_minted' | 'ephemeral_observed' | 'csrf_bind'
  >
  personaHandle: string | null
  session: string | null
  headerNames: string[]
  cookieNames: string[]
  vaultCookieNames: string[]
  jarCookieNames: string[]
  vaultHeaderNames: string[]
  callerAuthHeaderNames: string[]
  authMutated: boolean
}

export interface KernelBrokerRequestPort {
  origin: string
  method: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: string
  persona?: string
  session?: string
}

export interface KernelBrokerExchangePort {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  body: string
  durationMs: number
  wireCredentialProvenance?: WireCredentialProvenance
  secretMatches?: ReadonlyArray<{ readonly sha256Prefix: string }>
}
