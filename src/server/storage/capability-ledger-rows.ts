/**
 * CapabilityLedger argument validators, SQLite row decoders, and the provenance-proof memo shape.
 */
import { fail, SHA256_HEX_RE } from './capability-ledger-types.ts'
import type {
  AttackerProvenanceViolation,
  CapabilityKind,
  CapabilityNode,
  CapabilityProvenance,
  CapabilitySurface,
  CapabilityTemporalState,
  CausalActorContext,
  CausalEdge,
  CausalEdgeBindingKind,
  NegativeEdge,
  NegativeEdgeReason,
  PromotionStatus,
} from './capability-ledger-types.ts'

export const reqStr = (value: string, field: string): string =>
  typeof value === 'string' && value.trim()
    ? value.trim()
    : fail('INVALID_ARGUMENT', `${field} must be a non-empty string.`)
export const reqSha256 = (digest: string, field: string): string =>
  typeof digest === 'string' && SHA256_HEX_RE.test(digest.trim())
    ? digest.trim().toLowerCase()
    : fail('INVALID_DIGEST', `${field} must be a 64-character hex SHA-256 digest.`)
export const reqEnum = <T extends string>(
  value: string,
  allowed: ReadonlySet<string>,
  field: string,
): T =>
  allowed.has(value) ? (value as T) : fail('INVALID_ARGUMENT', `Invalid ${field}: '${value}'.`)
export const reqTimestamp = (value: number, field: string): number =>
  Number.isInteger(value) && value >= 0
    ? value
    : fail('INVALID_ARGUMENT', `${field} must be a non-negative integer.`)

export const dedupeStrings = (values: readonly string[] | undefined, field: string): string[] =>
  values ? [...new Set(values.map(v => reqStr(v, field)))] : []

export type DbRow = Record<string, unknown>

export const rowToNode = (r: DbRow): CapabilityNode => ({
  capId: r.cap_id as string,
  runId: r.run_id as string,
  kind: r.kind as CapabilityKind,
  promotionStatus: r.promotion_status as PromotionStatus,
  terminalImpactOracleVerified: r.terminal_impact_oracle_verified === 1,
  provenance: r.provenance as CapabilityProvenance,
  tenantScope: r.tenant_scope as string,
  actorPersona: r.actor_persona as string,
  serviceOrigin: r.service_origin as string,
  surface: r.surface as CapabilitySurface,
  temporalState: r.temporal_state as CapabilityTemporalState,
  validityTtlMs: (r.validity_ttl_ms as number | null) ?? null,
  parentHopReceiptIds: JSON.parse(r.parent_hop_receipt_ids_json as string) as string[],
  artifactDigest: r.artifact_digest as string,
  artifactSummary: r.artifact_summary as string,
  metadata: JSON.parse(r.metadata_json as string) as Record<string, unknown>,
  createdAtMs: r.created_at_ms as number,
  updatedAtMs: r.updated_at_ms as number,
})

export const rowToEdge = (r: DbRow): CausalEdge => ({
  edgeId: r.edge_id as string,
  runId: r.run_id as string,
  preconditionCapIds: JSON.parse(r.precondition_cap_ids_json as string) as string[],
  actorContext: JSON.parse(r.actor_context_json as string) as CausalActorContext,
  hopReceiptId: r.hop_receipt_id as string,
  edgeBindingKind: r.edge_binding_kind as CausalEdgeBindingKind,
  postconditionCapId: (r.postcondition_cap_id as string | null) ?? null,
  terminalImpact: (r.terminal_impact as string | null) ?? null,
  sourceTimestampMs: r.source_timestamp_ms as number,
  targetTimestampMs: r.target_timestamp_ms as number,
  bindingDigest: (r.binding_digest as string | null) ?? null,
  metadata: JSON.parse(r.metadata_json as string) as Record<string, unknown>,
  createdAtMs: r.created_at_ms as number,
})

export const rowToNegativeEdge = (r: DbRow): NegativeEdge => ({
  runId: r.run_id as string,
  preconditionKey: r.precondition_key as string,
  preconditionCapIds: JSON.parse(r.precondition_cap_ids_json as string) as string[],
  targetSurfaceKey: r.target_surface_key as string,
  hypothesisClass: r.hypothesis_class as string,
  falsifiedByExchangeIds: JSON.parse(r.falsified_by_exchange_ids_json as string) as string[],
  reason: r.reason as NegativeEdgeReason,
  attemptCount: r.attempt_count as number,
  pruned: r.pruned === 1,
  notes: r.notes as string,
  createdAtMs: r.created_at_ms as number,
  updatedAtMs: r.updated_at_ms as number,
})

export interface ProofMemo {
  valid: boolean
  hopDepth: number
  rootCapIds: Set<string>
  attackerRootPersonas: Set<string>
  derivedPersonas: Set<string>
  pathCapIds: string[]
  pathEdgeIds: string[]
  violations: AttackerProvenanceViolation[]
}

export const failedProof = (
  violations: AttackerProvenanceViolation[],
  capId?: string,
): ProofMemo => ({
  valid: false,
  hopDepth: 0,
  rootCapIds: new Set(capId ? [capId] : []),
  attackerRootPersonas: new Set(),
  derivedPersonas: new Set(),
  pathCapIds: capId ? [capId] : [],
  pathEdgeIds: [],
  violations,
})
