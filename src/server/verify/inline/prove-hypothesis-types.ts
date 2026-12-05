/**
 * Council 11 (Wave 1A) — frozen shared types for the declarative Proof Compiler (`prove_hypothesis`).
 *
 * Pure, immutable, dependency-free type contracts shared by the run-scoped `RunEntityFactory`
 * (`src/server/engine/entity-factory.ts`), the proof planner, and the confirmation seam. Every handle carries exchange ids
 * and host-minted canaries only — never raw bodies, credentials, or probe strings.
 *
 * Scoping invariant: a `BoundEntityHandle` minted for a proof plan carries `scope: 'proof_plan'` + its `planId`; Stage 0.5
 * world-builder seeds carry `scope: 'world_seed'` and are visible to a plan ONLY when the plan explicitly references them,
 * so a seed can never shadow a plan's own `victim_baseline_id` read.
 */
import type { ProveHypothesisClass } from '../../protocol/hypothesis-registry.ts'

/** Hypothesis families the compiler can prove: owned by the core `HypothesisClassRegistry` (single authoritative list). */
export type { ProveHypothesisClass } from '../../protocol/hypothesis-registry.ts'

/** Role a minted entity plays inside a proof plan. */
export type EntityPurpose = 'victim_seed' | 'attacker_mutation' | 'control' | 'parent_fk'

/** Who owns the binding: a single proof plan, or the Stage 0.5 world builder. */
export type EntityHandleScope = 'proof_plan' | 'world_seed'

/** Where an entity recipe came from; `flash_mint_spec` is cached only after live 2xx/3xx echo attestation. */
export type EntityRecipeSource = 'wire_exemplar' | 'observed_create' | 'flash_mint_spec' | 'explicit'

/**
 * One literal operation (concrete path, never a probe string). `{ origin, method, path }` is the backward-compatible core;
 * the optional wire envelope carries non-REST framing (GraphQL / tRPC / JSON-RPC bodies, protocol headers) so the host can
 * replay the exact operation instead of a body-less `POST /graphql`.
 */
export interface ProofOperationRef {
  readonly origin: string
  readonly method: string
  readonly path: string
  /** Protocol headers (never credentials: persona auth is attached by the host). */
  readonly headers?: Readonly<Record<string, string>>
  /** Structured request body template (`{id}` / `{{canary}}` placeholders are host-substituted). */
  readonly body?: unknown
  /** Wire-envelope query input; `parseProveHypothesisArgs` folds it into `path` (percent-encoded) before planning. */
  readonly query?: Readonly<Record<string, string>>
  /** JSON pointer of the class-specific body slot (RBAC unique key, anti-abuse varying leaf, field-scope field). */
  readonly slotPath?: string
  /** Canonical `OperationKey` the caller observed (catalog / ledger join key; informational, never trusted for routing). */
  readonly operationKey?: string
}

/** Declarative create recipe: a structural body template plus host-attested canary / parent-FK slots (JSON pointers). */
export interface EntityRecipe {
  readonly entityKind: string
  readonly origin: string
  readonly method: string
  /** Concrete create path as observed (parent ids are rebound per persona by value equality). */
  readonly path: string
  readonly contentType?: string
  /** Structural JSON body template (observed exemplar, string leaves are candidate canary slots). */
  readonly bodyTemplate?: unknown
  /** JSON pointer of the host-attested canary slot (absent => discover by reflection). */
  readonly canarySlot?: string
  /** Readback path with a literal `{id}` placeholder (absent => `Location` / create echo only). */
  readonly readbackPath?: string
  readonly source: EntityRecipeSource
}

/** A live entity bound to a host-minted canary. `anchorExchangeId === createExchangeId` ALWAYS. */
export interface BoundEntityHandle {
  readonly entityId: string
  readonly entityKind: string
  readonly canary: string
  readonly createExchangeId: string
  readonly anchorExchangeId: string
  /** Separate readback exchange (3xx `Location` follow-up or explicit readback); never the anchor. */
  readonly readbackExchangeId?: string
  /** True iff the create response itself was JSON and echoed the canary verbatim. */
  readonly createHasEchoJson: boolean
  readonly tenant: string
  readonly persona: string
  readonly purpose: EntityPurpose
  readonly scope: EntityHandleScope
  readonly planId: string
}

/** Isolated victim/attacker list baseline pair (victim-visible id absent from the attacker's list). */
export interface BaselineHandle {
  readonly victimListExchangeId: string
  readonly attackerListExchangeId: string
  readonly victimBaselineId: string
  readonly entityKind: string
}

/** Read-only per-plan view: the plan's own handles + baselines + explicitly referenced world seeds. */
export interface ScopedProofLedger {
  readonly planId: string
  readonly handles: readonly BoundEntityHandle[]
  readonly baselines: readonly BaselineHandle[]
  readonly referencedWorldSeeds: readonly BoundEntityHandle[]
}

export type ProofStepKind = 'mint' | 'baseline' | 'control' | 'variant' | 'readback'

export interface ProofStep {
  readonly stepId: string
  readonly kind: ProofStepKind
  readonly persona: string
  readonly operation?: ProofOperationRef
  /** Step ids / handle canaries this step depends on. */
  readonly refs: readonly string[]
  readonly exchangeId?: string
}

export interface ProveHypothesisSpec {
  readonly hypothesisId: string
  readonly hypothesisClass: ProveHypothesisClass
  readonly attackerPersona: string
  readonly victimPersona: string
  readonly entityKind: string
  readonly target: ProofOperationRef
  readonly recipe?: EntityRecipe
  readonly listOperation?: ProofOperationRef
  readonly secondaryFkField?: string
  /** World-seed canaries the plan may legitimately reference (others stay invisible). */
  readonly worldSeedRefs?: readonly string[]
}

export interface ProofPlan {
  readonly planId: string
  readonly spec: ProveHypothesisSpec
  readonly steps: readonly ProofStep[]
}

export type ProveHypothesisStatus = 'confirmed' | 'refuted' | 'inconclusive' | 'precondition_unsynthesizable'

export interface ProveHypothesisResult {
  readonly planId: string
  readonly hypothesisClass: ProveHypothesisClass
  readonly status: ProveHypothesisStatus
  /** Structured, secret-free reason code (never raw bodies). */
  readonly reasonCode: string
  readonly steps: readonly ProofStep[]
  readonly ledger: ScopedProofLedger
}
