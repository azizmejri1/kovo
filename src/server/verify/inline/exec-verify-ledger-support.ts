/**
 * CapabilityLedger mapping primitives for `syncVerifyArtifactsToLedger` (split from `exec-verify.ts`):
 * derived-secret / transcript-op kind mapping, opaque capability handle normalization, and monotonic
 * causal-edge timestamps.
 */
import { createHash } from 'node:crypto'
import {
  DERIVED_CAPABILITY_HANDLE_RE,
  formatDerivedCapabilityHandle,
  type CapabilityKind,
  type CapabilityLedger,
  type CapabilitySurface,
  type CausalEdgeBindingKind,
} from '../../capability-ledger.ts'
import type { DerivedCapabilityMeta, DerivedSecretKind } from '../../boundary/custody/derived.ts'
import type { VerifyTranscriptRecord } from '../rpc/verify-rpc.ts'

export interface SyncVerifyArtifactsResult {
  sealedCapabilities: Array<{
    handle: string
    kind: string
    sha256Prefix: string
    derivedFromCapabilityId?: string
  }>
  verifiedHops: Array<{
    hopReceiptId: string
    edgeId: string
    binding: CausalEdgeBindingKind
    postconditionCapId: string | null
    terminalImpact: string | null
  }>
  newCapabilityCount: number
  newEdgeCount: number
}

export function mapDerivedSecretKindToCapabilityKind(kind: DerivedSecretKind): CapabilityKind {
  switch (kind) {
    case 'cookie':
    case 'oidc_assertion':
      return 'identity_session'
    case 'signing_salt':
    case 'hmac_key':
      return 'signing_material'
    case 'signed_url':
      return 'signed_artifact_or_url'
    case 'bearer_token':
    case 'api_token':
    case 'jwt':
    case 'header_secret':
      return 'scoped_token'
    default:
      return 'state_handle'
  }
}

export function mapTranscriptOpToSurface(op: VerifyTranscriptRecord['op']): CapabilitySurface {
  if (op === 'browser') return 'browser'
  if (op === 'async_poll') return 'async_job'
  return 'http'
}

export function normalizeLedgerCapHandle(
  meta: Pick<DerivedCapabilityMeta, 'handle' | 'hopReceiptId' | 'slot'>,
): string {
  if (DERIVED_CAPABILITY_HANDLE_RE.test(meta.handle)) return meta.handle
  const safeHop =
    meta.hopReceiptId
      .replace(/[^A-Za-z0-9._-]/g, '_')
      .replace(/^[^A-Za-z0-9]+/, 'h')
      .slice(0, 40) || createHash('sha256').update(meta.hopReceiptId).digest('hex').slice(0, 16)
  const safeSlot =
    meta.slot
      .replace(/[^A-Za-z0-9._-]/g, '_')
      .replace(/^[^A-Za-z0-9]+/, 's')
      .slice(0, 40) || 'slot'
  return formatDerivedCapabilityHandle(safeHop, safeSlot)
}

export function nextMonotonicEdgeTimestamps(
  ledger: CapabilityLedger,
  preconditionCapIds: readonly string[],
  rawSourceMs: number,
  rawTargetMs: number,
): { sourceTimestampMs: number; targetTimestampMs: number } {
  let minUpstreamMs = 0
  for (const preId of preconditionCapIds) {
    for (const edge of ledger.getIncomingEdges(preId)) {
      if (edge.targetTimestampMs > minUpstreamMs) minUpstreamMs = edge.targetTimestampMs
    }
  }
  const sourceTimestampMs = Math.max(0, Math.floor(Math.max(rawSourceMs, minUpstreamMs)))
  const targetTimestampMs = Math.max(sourceTimestampMs, Math.floor(rawTargetMs))
  return { sourceTimestampMs, targetTimestampMs }
}
