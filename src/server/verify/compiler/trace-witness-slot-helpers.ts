/**
 * Structural witness slot policies (pure, zero transport) shared by the planner and the replayer:
 *   - the `secondary_fk_unplannable` gate: an explicit `tenancy_secondary_fk` fails closed ONLY on a write Mode 3 could
 *     carry (FK-shaped body slot + distinct canary slot) that is not a direct victim-object mutation; every other
 *     unplannable write settles on the untouched `tenancy_canary` kernel via its victim seed / entity factory;
 *   - the mutation-canary slot ranking (never an id / FK ref, prefer free prose over URLs, enums and array elements).
 */
import type { CompiledRequestTemplate, VariantBinding } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { isHostMarkerToken } from '../inline/choreograph-primitives.ts'
import {
  onceScanTruncatedSink,
  type ScanTruncatedSink,
} from '../inline/live-tenancy-secondary-fk-plan.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { isPolyglotBaselineAnchor } from './trace-witness-baseline-pool.ts'
import { isEntityRefSlotValue, secondaryFkWriteSlots } from './trace-witness-modes.ts'
import type { ReplayTraceInput, TracePlan, TraceStep } from './trace-witness-plan.ts'
import {
  isClosedSetLeaf,
  isIdentifierLiteral,
  seedRejection,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'
import { idStem, isArrayElementSlot, slotPropertyKey } from './trace-witness-slot-key.ts'

/**
 * FK-shaped body slot for the `secondary_fk_unplannable` gate, by structure alone (zero word lists): a syntactic id-word
 * key (`tagIds` / `team_id` / `folderUuid`; prose keys such as `title` have no `idStem`) holding an opaque entity-ref value.
 */
const isFkShapedBodySlot = (leaf: SlotNode): boolean =>
  leaf.mutable &&
  leaf.location === 'body' &&
  idStem(slotPropertyKey(leaf.path)) !== '' &&
  isEntityRefSlotValue(leaf)

/** A write Mode 3 could carry: an FK-shaped body slot (`tagIds.0`, `projectId`) AND a distinct mutation-canary slot. */
function canCarrySecondaryFkWrite(terminal: TraceStep): boolean {
  const { fkLeaves, hasCanarySlot } = secondaryFkWriteSlots(terminal.tpl)
  return hasCanarySlot && fkLeaves.some(isFkShapedBodySlot)
}

/** True when the terminal body names one of the attacker's own scope entities (a host container for a victim FK). */
function hasAttackerOwnedBodyRef(terminal: TraceStep, attackerOwned: ReadonlySet<string>): boolean {
  return terminal.tpl.tree.leaves.some(
    l =>
      l.mutable &&
      l.location === 'body' &&
      isEntityRefSlotValue(l) &&
      attackerOwned.has(String(l.value).trim()),
  )
}

/**
 * Direct victim-entity mutation with no cross-bound host (structural): the write names no attacker-owned entity ref in
 * its path / query / body, and addresses its target by an entity ref ending a REST route (`PATCH /<things>/<id>`) or by
 * a body self-id slot (`id` / `uuid`). The factory-seeded Mode 1 victim can stand in for that target.
 */
function isDirectVictimEntityMutation(
  terminal: TraceStep,
  attackerOwned: ReadonlySet<string>,
): boolean {
  const leaves = terminal.tpl.tree.leaves.filter(
    l => l.mutable && l.kind === 'scalar' && l.location !== 'header',
  )
  if (leaves.some(l => isEntityRefSlotValue(l) && attackerOwned.has(String(l.value).trim())))
    return false
  const path = leaves.filter(l => l.location === 'path')
  const last = path.reduce<SlotNode | null>(
    (a, l) =>
      Number(l.meta?.pathSegmentIndex ?? -1) > Number(a?.meta?.pathSegmentIndex ?? -1) ? l : a,
    null,
  )
  if (terminal.tpl.decoded.transport === 'rest' && last && isEntityRefSlotValue(last)) return true
  return leaves.some(
    l =>
      l.location === 'body' &&
      isEntityRefSlotValue(l) &&
      baselineIdKeyKind(slotPropertyKey(l.path)) === 'self',
  )
}

/** `verify.witness_replay.polyglot_baseline_planned`: a Mode 3 plan anchored on a non-REST / RSC Flight collection read. */
function notePolyglotBaselinePlan(
  input: Pick<ReplayTraceInput, 'emitTelemetryCounter'>,
  planned: unknown,
): void {
  const anchor = (planned as { readonly victimBaseline?: TraceStep } | null)?.victimBaseline
  if (!anchor || !isPolyglotBaselineAnchor(anchor)) return
  input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: 'verify.witness_replay.polyglot_baseline_planned',
    oracleId: 'tenancy_secondary_fk',
  })
}

/**
 * `secondary_fk_unplannable` gate for an explicit `tenancy_secondary_fk` Mode 3 did NOT plan. Fails closed iff the write
 * could carry Mode 3 and either names an attacker-owned host ref in its body, or has no bound victim seed and is not a
 * direct victim-entity mutation (`isDirectVictimEntityMutation`: the factory-seeded Mode 1 victim then stands in). Id-only
 * writes (`[{ tagId }]`) and direct victim mutations fall back to the victim-seed / factory `tenancy_canary` kernel
 * instead, counted as `verify.witness_replay.secondary_fk_fallback_to_tenancy_canary`.
 */
export function failsUnplannedSecondaryFk(
  input: Pick<ReplayTraceInput, 'oracle' | 'emitTelemetryCounter'>,
  args: {
    readonly planned: unknown
    readonly terminal: TraceStep
    readonly hasVictimSeedSetup: boolean
    readonly attackerOwned: () => ReadonlySet<string>
  },
): boolean {
  if (args.planned) {
    notePolyglotBaselinePlan(input, args.planned)
    return false
  }
  if (input.oracle !== 'tenancy_secondary_fk') return false
  const { terminal } = args
  const carries = !terminal.tpl.decoded.isReadOperation && canCarrySecondaryFkWrite(terminal)
  if (carries) {
    const owned = args.attackerOwned()
    if (hasAttackerOwnedBodyRef(terminal, owned)) return true
    if (!args.hasVictimSeedSetup && !isDirectVictimEntityMutation(terminal, owned)) return true
  }
  input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: 'verify.witness_replay.secondary_fk_fallback_to_tenancy_canary',
    oracleId: 'tenancy_canary',
  })
  return false
}

/**
 * Witness-replay sink for a clipped secondary-FK child-listing walk: one `verify.secondary_fk.body_scan_truncated`
 * counter per plan / replay round, emitted through the replay input's telemetry seam (never a silent depth clip).
 */
export function witnessSecondaryFkScanSink(
  input: Pick<ReplayTraceInput, 'oracle' | 'emitTelemetryCounter'>,
): ScanTruncatedSink | undefined {
  const emit = input.emitTelemetryCounter
  if (!emit) return undefined
  const oracleId = input.oracle ?? 'witness_replay'
  return onceScanTruncatedSink(counter =>
    emit({ type: 'swarm.verify_finding.telemetry_counter', counter, oracleId }),
  )
}

/**
 * Mutation-canary slot of the terminal write (structural, zero word lists). Never an id-bound / id-ref slot (attacker
 * scope ids, victim FK array elements); free text the host may overwrite outranks structured literals (URL, email,
 * timestamp); within a tier: stored seed key > free prose / slug > short lower-case token > direct property (not an
 * array element) > whitespace, then the longest value.
 */
export function selectMutationCanaryBinding(
  plan: Pick<TracePlan, 'terminal' | 'seedSlots'>,
  ids: readonly VariantBinding[],
  canary: string | null,
): VariantBinding[] {
  if (canary === null) return []
  const seedKeys = new Set([...plan.seedSlots.values()].flat().map(slotPropertyKey))
  const score = (l: SlotNode): number => {
    const v = String(l.value).trim()
    const shape = !isClosedSetLeaf(l) ? 6 : !isIdentifierLiteral(v) ? 3 : 0
    return (
      (seedKeys.has(slotPropertyKey(l.path)) ? 10 : 0) +
      shape +
      (isArrayElementSlot(l.path) ? 0 : 2) +
      (/\s/.test(v) ? 1 : 0)
    )
  }
  const best = stringBodyLeaves(plan.terminal.tpl)
    .filter(l => !ids.some(b => b.slotPath === l.path))
    .map(l => ({ l, rej: seedRejection(l) }))
    .filter(c => c.rej !== 'id_ref')
    .map(c => ({ l: c.l, tier: c.rej === null ? 1 : 0, r: score(c.l) }))
    .sort(
      (a, b) => b.tier - a.tier || b.r - a.r || String(b.l.value).length - String(a.l.value).length,
    )[0]
  return best ? [{ slotPath: best.l.path, value: canary }] : []
}

/** Recorded value of the terminal slot the replay overwrites with the mutation canary (`null` when none qualifies). */
export function mutationSlotValueOf(terminal: TraceStep): string | null {
  const [binding] = selectMutationCanaryBinding({ terminal, seedSlots: new Map() }, [], '')
  const leaf = binding ? terminal.tpl.tree.leaves.find(l => l.path === binding.slotPath) : undefined
  return leaf?.value != null && String(leaf.value) !== '' ? String(leaf.value) : null
}

// @syntactic-regex: wire-grammar — benign swap scalar shape the RBAC kernel's marker-swap control accepts.
const BENIGN_SWAP_SCALAR_RE = /^[\w .:@-]{1,256}$/

/**
 * True when every mutation-canary slot's recorded value is a non-empty benign scalar (never a host marker), so the anon
 * control can reuse the privileged control's schema-valid value instead of a synthetic placeholder.
 */
export function canReuseControlScalarForAnon(
  tpl: CompiledRequestTemplate,
  mutation: readonly VariantBinding[],
): boolean {
  return mutation.every(b => {
    const v = tpl.tree.leaves.find(l => l.path === b.slotPath)?.value
    return typeof v === 'string' && !isHostMarkerToken(v) && BENIGN_SWAP_SCALAR_RE.test(v)
  })
}
