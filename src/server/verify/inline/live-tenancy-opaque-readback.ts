/**
 * Victim readback anchor predicate for opaque multiplexed action transports (pure, zero transport).
 *
 * A Next.js Server Action id is opaque on the wire, so its codec reports `isReadOperation: false` for every action and
 * the live tenancy verifier cannot tell a victim list / lookup action from a navigation or unrelated mutation by the
 * operation alone. ONE structural predicate decides when such an exchange may anchor the victim's readback: it
 * returned 2xx, its request never carried the victim canary (so it is not the create that authored it), and its
 * response data echoes that canary. A non-echoing action on the same page is never an anchor: the kernel would only
 * ever reject it as `victim_anchor_unverified`, so the echoing create stays the anchor instead.
 */
import type { TenancyCanaryExchange } from '../../kernel/index.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'

type Ex = TenancyCanaryExchange

/** Transports whose every action decodes as a non-read (opaque action id, no semantic read verb on the wire). */
const OPAQUE_ACTION_TRANSPORTS: ReadonlySet<string> = new Set<ProtocolTransport>(['next-action'])

export const isOpaqueActionTransport = (transport: string): boolean =>
  OPAQUE_ACTION_TRANSPORTS.has(transport)

export interface OpaqueReadbackDeps {
  /** Victim canary present in the exchange's RESPONSE data. */
  readonly echoes: (ex: Ex, canary: string) => boolean
  /** Victim canary carried anywhere in the exchange's REQUEST (path, query, headers, body). */
  readonly requestHas: (ex: Ex, canary: string) => boolean
}

/** True when an opaque-action exchange is a victim readback anchor: 2xx, canary-free request, canary-echoing data. */
export function isOpaqueReadbackAnchor(ex: Ex, canary: string, deps: OpaqueReadbackDeps): boolean {
  if (!canary || ex.status < 200 || ex.status >= 300) return false
  return !deps.requestHas(ex, canary) && deps.echoes(ex, canary)
}

/**
 * Victim readback candidate for the live anchor search: a semantic read echoing the canary in its response, or an
 * opaque-action exchange that passes `isOpaqueReadbackAnchor`. Every other non-read is never a readback candidate.
 */
export function isTenancyReadbackCandidate(
  ex: Ex,
  canary: string,
  op: { readonly transport: string; readonly isReadOperation: boolean },
  deps: OpaqueReadbackDeps,
): boolean {
  if (op.isReadOperation) return deps.echoes(ex, canary)
  return isOpaqueActionTransport(op.transport) && isOpaqueReadbackAnchor(ex, canary, deps)
}
