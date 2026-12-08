/**
 * C31-W0 immutable witness replay plan: a 5-arm discriminated union keyed by `witnessMode`. Each arm carries its
 * mode-specific payload as a NON-nullable field and declares every other arm's payload `?: never`, so impossible
 * mode x payload combinations (a factory seed on a Mode 3 plan, a baseline read without its anchor, ...) are
 * unrepresentable. The replay mode is resolved once, before the frozen arm is constructed (`composeTracePlan`).
 */
import { assertNever } from '../../run-status.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import type { VerifyTelemetryCounterEvent } from './trace-to-kernel.ts'
import type { CapturedReadTemplate } from './trace-witness-readback-family.ts'
import type { AuxCredPlan } from './trace-witness-cred-mints.ts'
import type { FactorySeedPlan, WitnessEntityFactoryPort } from './trace-witness-factory-seed.ts'
import type {
  AuthzWitnessMode,
  BaselineReadPlan,
  HopCredentialBinding,
  SecondaryFkWriteModePlan,
  TenantEntityRef,
} from './trace-witness-modes.ts'

export type WitnessArm =
  | 'victim_setup'
  | 'victim_baseline_read'
  | 'attacker_baseline_read'
  | 'attacker_own_fk_control'
  | 'privileged_control'
  | 'readback_before'
  | 'attacker_probe'
  | 'readback_after'
  | 'anon_control'
export type WitnessReplayFailureCode =
  | 'trace_not_found'
  | 'terminal_not_cited'
  | 'terminal_actor_unapproved'
  | 'no_victim_setup'
  | 'victim_setup_failed'
  | 'victim_seed_slot_missing'
  | 'frame_compile_failed'
  | 'readback_unavailable'
  | 'transport_error'
  | 'admission_denied'
  | 'attacker_step_invalid'
  | 'capability_unbound'
  | 'entity_slot_ambiguous'
  | 'attacker_steps_limit_exceeded'
  | 'trace_exchange_limit_exceeded'
  | 'response_leaf_limit_exceeded'
  | 'tenant_isolation_poisoned_by_prior_invite'
  | 'secondary_fk_unplannable'
  | 'privileged_control_rejected'

export interface WitnessReplaysExecutedEvent {
  readonly type: 'swarm.verify_finding.witness_replays_executed'
  readonly rounds: number
  readonly exchangesExecuted: number
  readonly mode: TraceReplayMode
  readonly witnessMode: AuthzWitnessMode
  readonly transport: string
  readonly arms: readonly WitnessArm[]
  readonly victimSeedSlots: number
  readonly reboundEntityIds: number
  readonly attackerHops: number
  readonly capabilities: number
}

export interface WitnessReplayRound {
  readonly round: number
  readonly factLog: HostFactLog
  readonly mintLedger: readonly HostCanaryMintRecord[]
  readonly victimCanary: string
  readonly mutationCanary: string | null
  readonly arms: Readonly<Partial<Record<WitnessArm, string>>>
  readonly hops: readonly string[]
  readonly capabilities: readonly string[]
  readonly reboundEntityIds: number
}

export interface WitnessReplaySuccess {
  readonly ok: true
  readonly mode: TraceReplayMode
  readonly witnessMode: AuthzWitnessMode
  readonly operationKey: string
  readonly transport: string
  readonly terminal: {
    readonly origin: string
    readonly method: string
    readonly pathAndQuery: string
  }
  readonly attackerPersona: string
  readonly victimPersona: string
  readonly privilegedPersona: string | null
  readonly rounds: readonly WitnessReplayRound[]
}
export interface WitnessReplayFailure {
  readonly ok: false
  readonly failureCode: WitnessReplayFailureCode
  readonly detail: string
  readonly offendingKey: string | null
}
export type WitnessReplayResult = WitnessReplaySuccess | WitnessReplayFailure

export interface ReplayTraceInput {
  readonly sourceLog: HostFactLog
  /** Extra session logs scanned only for prior cross-tenant invites (Mode D fallback: the run's `deps.factLog`). */
  readonly taintLogs?: readonly HostFactLog[]
  readonly exchangeIds: readonly string[]
  readonly terminalExchangeId?: string
  readonly attackerSteps?: readonly string[]
  readonly seals?: readonly { readonly exchangeId: string; readonly jsonPath: string }[]
  readonly allowHeaderNames?: readonly string[]
  readonly observedTenantHeaders?: readonly string[]
  readonly personaLedger?: {
    listTenantHeaders(): readonly { headerName: string; value: string; tenant: string }[]
    list?(): readonly TenantEntityRef[]
  } | null
  /** Run entity factory: auto-seeds a fresh victim entity per round when no victim write is recorded. */
  readonly entityFactory?: WitnessEntityFactoryPort | null
  readonly entitySlot?: string
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly transport: LiveChoreographTransport
  readonly privilegedPersona?: string
  readonly oracle?: string
  readonly rounds?: number
  readonly emit?: (event: WitnessReplaysExecutedEvent) => void
  /** Secret-free planner counters (`verify.witness_replay.response_leaf_truncated.<stage>`). */
  readonly emitTelemetryCounter?: (event: VerifyTelemetryCounterEvent) => void
  /** Plane-1 captured working reads: readback templates when no cited / logged read qualifies (replayed live). */
  readonly capturedReadTemplates?: () => readonly CapturedReadTemplate[]
}

/** Tenancy-kernel replay mode: a delete-shaped terminal settles on the kernel's `delete` branch (no mutation canary). */
export type TraceReplayMode = 'read' | 'write' | 'delete'

export interface TraceStep {
  readonly fact: Readonly<HostExchangeFact>
  readonly persona: string
  readonly tpl: CompiledRequestTemplate
}

/** Discriminant of `TracePlan` (registered with `scripts/check-exhaustive.ts`). */
export type TracePlanWitnessMode =
  | 'victim_seed'
  | 'factory_seed'
  | 'baseline_read'
  | 'secondary_fk_write'
  | 'rbac_setup_free'

/** Fields shared by every plan arm (mode-independent). */
export interface TracePlanCore extends AuxCredPlan {
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  readonly prelude: readonly TraceStep[]
  readonly readback: TraceStep | null
  readonly victimPersona: string
  readonly privilegedPersona: string | null
  readonly anonKeepsMutation: boolean
  readonly hopCredentialBindings: readonly HopCredentialBinding[]
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
}

/** Pre-composition plan body: the core minus the auxiliary credential mints planned from it. */
export type TracePlanDraft = Omit<TracePlanCore, keyof AuxCredPlan>

interface NoArmPayload {
  readonly anchor?: never
  readonly factorySeed?: never
  readonly baselineRead?: never
  readonly secondaryFk?: never
}

/** Mode 1: a recorded victim write seeds the canary; `anchor` is the setup step whose replay is the kernel anchor. */
export interface VictimSeedTracePlan extends TracePlanCore, Omit<NoArmPayload, 'anchor'> {
  readonly witnessMode: 'victim_seed'
  readonly mode: TraceReplayMode
  readonly anchor: TraceStep
}

/** No recorded victim setup binds the terminal: the run entity factory mints a fresh victim entity per round. */
export interface FactorySeedTracePlan extends TracePlanCore, Omit<NoArmPayload, 'factorySeed'> {
  readonly witnessMode: 'factory_seed'
  readonly mode: TraceReplayMode
  readonly factorySeed: FactorySeedPlan
}

/** Mode 2: a read terminal anchored on a recorded victim baseline listing (always replayed in `read` mode). */
export interface BaselineReadTracePlan extends TracePlanCore, Omit<NoArmPayload, 'baselineRead'> {
  readonly witnessMode: 'baseline_read'
  readonly mode: 'read'
  readonly baselineRead: BaselineReadPlan
}

/** Mode 3: a write terminal whose secondary FK slot binds a victim baseline (mutation canary rides the FK write). */
export interface SecondaryFkTracePlan extends TracePlanCore, Omit<NoArmPayload, 'secondaryFk'> {
  readonly witnessMode: 'secondary_fk_write'
  readonly mode: 'write'
  readonly secondaryFk: SecondaryFkWriteModePlan
}

/** Same-tenant privileged RBAC terminal that needs no recorded victim setup. */
export interface RbacSetupFreeTracePlan extends TracePlanCore, NoArmPayload {
  readonly witnessMode: 'rbac_setup_free'
  readonly mode: TraceReplayMode
}

export type TracePlan =
  | VictimSeedTracePlan
  | FactorySeedTracePlan
  | BaselineReadTracePlan
  | SecondaryFkTracePlan
  | RbacSetupFreeTracePlan

/** Baseline-anchored arms (Mode 2 / Mode 3): the victim canary is a fresh baseline id, not a seeded write. */
export type BaselineAnchoredTracePlan = BaselineReadTracePlan | SecondaryFkTracePlan

/** Arm discriminant + its non-nullable payload, chosen by the planner before the mode is resolved. */
export type TracePlanArm =
  | { readonly witnessMode: 'victim_seed'; readonly anchor: TraceStep }
  | { readonly witnessMode: 'factory_seed'; readonly factorySeed: FactorySeedPlan }
  | { readonly witnessMode: 'baseline_read'; readonly baselineRead: BaselineReadPlan }
  | { readonly witnessMode: 'secondary_fk_write'; readonly secondaryFk: SecondaryFkWriteModePlan }
  | { readonly witnessMode: 'rbac_setup_free' }

/** The victim / attacker baseline anchor of a Mode 2 / Mode 3 arm (`null` for seeded and setup-free arms). */
export function baselineAnchorOf(
  arm: TracePlanArm,
): BaselineReadPlan | SecondaryFkWriteModePlan | null {
  switch (arm.witnessMode) {
    case 'baseline_read':
      return arm.baselineRead
    case 'secondary_fk_write':
      return arm.secondaryFk
    case 'victim_seed':
    case 'factory_seed':
    case 'rbac_setup_free':
      return null
    default:
      return assertNever(arm, 'Unhandled trace plan witness mode')
  }
}
