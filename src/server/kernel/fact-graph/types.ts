/**
 * Micro-Kernel v2 Cut C3a — Immutable `EvidenceFactGraph` Data Model & Predicate Types.
 *
 * Strictly pure leaf module: type-only imports from `protocol/operation-ir.ts`, zero runtime I/O,
 * zero wall-clock or random calls, zero module-level mutable state, lines <= 160 chars.
 */
import type { ArgSlot, ProtocolTransport, SemanticOutcome } from '../../protocol/operation-ir.ts'

export type FactExchangeArm = 'setup' | 'probe' | 'control' | 'readback' | 'other'

/** Pure runtime guard for valid `FactExchangeArm` values (fail-closed to `'other'` in builder). */
export function isFactExchangeArm(value: unknown): value is FactExchangeArm {
  return value === 'setup' || value === 'probe' || value === 'control' || value === 'readback' || value === 'other'
}

export type FactPredicateOutcome =
  | { readonly ok: true; readonly reasonCode?: string }
  | { readonly ok: false; readonly rejectedBy: string; readonly failedStage: string }

/** Runtime-frozen `ReadonlyMap` view (no mutators) & structured predicate verdict type. */
export type FrozenReadonlyMap<K, V> = ReadonlyMap<K, V>
export type FactPredicateVerdict = FactPredicateOutcome

export interface RawFactExchangeInput {
  readonly exchangeId: string
  readonly seq: number
  readonly timestampMs?: number | null
  readonly origin?: string | null
  readonly method: string
  readonly pathAndQuery?: string | null
  readonly route?: string | null
  readonly arm?: FactExchangeArm | null
  readonly actorPersona?: string | null
  readonly tenant?: string | null
  readonly role?: string | null
  readonly cleanSession?: boolean | null
  readonly status?: number | null
  readonly entityId?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly emittedCapabilities?: readonly string[] | null
  readonly consumedCapabilities?: readonly string[] | null
  readonly isJobStub?: boolean; readonly isMasked?: boolean
}

export interface MintedCanaryInput {
  readonly value: string; readonly tenant?: string | null; readonly persona?: string | null
  readonly mintExchangeId?: string | null; readonly mintSeq?: number | null; readonly objectId?: string | null
}

export interface BuildEvidenceFactGraphInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries?: readonly MintedCanaryInput[]
}

export interface FactExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly timestampMs: number | null
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly transport: ProtocolTransport
  readonly opId: string
  readonly operationKey: string
  readonly isReadOperation: boolean
  readonly arm: FactExchangeArm
  readonly actorPersona: string | null
  readonly canonicalActor: string | null
  readonly tenant: string | null
  readonly role: string | null
  readonly isAnonymous: boolean
  readonly cleanSession: boolean
  readonly semanticOutcome: SemanticOutcome
  readonly status: number | null
  readonly hasTypedDenialError: boolean
  readonly isSubstantive: boolean
  readonly isJobStub: boolean
  readonly isMasked: boolean
  readonly entityId: string | null
  readonly objectIds: readonly string[]
  readonly requestHeaders: Readonly<Record<string, string>>; readonly requestBody: string | null; readonly requestJson: unknown
  readonly args: Readonly<Record<string, unknown>>; readonly argSlots: readonly ArgSlot[]; readonly decodeSucceeded: boolean
  readonly responseHeaders: Readonly<Record<string, string>>; readonly responseBody: string | null; readonly responseJson: unknown
  readonly emittedCapabilities: readonly string[]; readonly consumedCapabilities: readonly string[]; readonly hasAuthHeaders: boolean
}

export interface MintedCanaryFact {
  readonly value: string; readonly tenant: string | null; readonly persona: string | null
  readonly mintExchangeId: string | null; readonly mintSeq: number | null; readonly objectId: string | null
}

export interface ControlFact {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly operationKey: string
  readonly actorPersona: string | null
  readonly canonicalActor: string | null
  readonly tenant: string | null
  readonly isAnonymous: boolean
  readonly cleanSession: boolean
  readonly status: number | null
  readonly semanticOutcome: SemanticOutcome
  readonly objectIds: readonly string[]
}

export interface ReadbackFact {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly operationKey: string
  readonly actorPersona: string | null
  readonly canonicalActor: string | null
  readonly tenant: string | null
  readonly objectIds: readonly string[]
  readonly isSubstantive: boolean
  readonly isNotFound: boolean
}

export interface PublicVetoFact {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly transport: ProtocolTransport
  readonly operationKey: string
  readonly objectIds: readonly string[]
  readonly isSubstantive: boolean
}

export interface InterveningMutationFact {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly operationKey: string
  readonly actorPersona: string | null
  readonly canonicalActor: string | null
  readonly tenant: string | null
  readonly isShareOrGrant: boolean
  readonly grantSignals: readonly string[]
  readonly targetObjectIds: readonly string[]
}

export interface FactGraphIntegrity {
  readonly ok: boolean
  readonly duplicateExchangeIds: readonly string[]
  readonly nonMonotonicSeqIds: readonly string[]
  readonly missingSeqIds: readonly string[]
}

export interface EvidenceFactGraph {
  readonly exchanges: readonly FactExchange[]
  readonly exchangesById: FrozenReadonlyMap<string, FactExchange>
  readonly mintedCanaries: readonly MintedCanaryFact[]
  readonly objectIds: FrozenReadonlyMap<string, readonly string[]>
  readonly controls: readonly ControlFact[]
  readonly readbacks: readonly ReadbackFact[]
  readonly publicVetoes: readonly PublicVetoFact[]
  readonly interveningMutations: readonly InterveningMutationFact[]
  readonly reflectedCanaries: FrozenReadonlyMap<string, readonly string[]>
  readonly integrity: FactGraphIntegrity
}

export interface PublicAccessVetoQuery {
  readonly probeExchangeId: string
  readonly anchorExchangeId?: string | null
  readonly targetObjectId?: string | null
  readonly afterAnchorOnly?: boolean
}

export interface InterveningStateGrantQuery {
  readonly mode: 'read' | 'write' | 'delete'
  readonly windowStartSeq?: number
  readonly windowEndSeq: number
  readonly targetObjectId?: string | null
  readonly targetTenant?: string | null
  readonly excludeExchangeIds?: readonly string[]
  readonly objectMutationStartSeq?: number
}

export interface ControlBeforeProbeQuery {
  readonly controlExchangeId: string
  readonly probeExchangeId: string
  readonly anchorSeq?: number | null
  readonly targetObjectId?: string | null
  readonly distinctFromPersona?: string | null
  readonly anchorPersona?: string | null
  readonly requireNamedPersona?: boolean
  readonly allowSightedNotFound?: boolean
  readonly expectPrivilegedControl?: boolean
}

export interface TargetBoundReadbackQuery {
  readonly mode: 'write' | 'delete'
  readonly probeExchangeId: string
  readonly readbackExchangeId: string
  readonly targetObjectId: string
  readonly expectedPersona: string
  readonly expectedMarker?: string | null
  readonly requireMintedMarker?: boolean
  readonly anchorExchangeId?: string | null
  readonly anchorSeq?: number | null
  readonly allowedMarkerExchangeIds?: readonly string[]
}

export type FactGraphPredicateQuery =
  | { readonly kind: 'public_access_veto'; readonly query: PublicAccessVetoQuery }
  | { readonly kind: 'intervening_state_grant'; readonly query: InterveningStateGrantQuery }
  | { readonly kind: 'control_before_probe'; readonly query: ControlBeforeProbeQuery }
  | { readonly kind: 'target_bound_readback'; readonly query: TargetBoundReadbackQuery }
