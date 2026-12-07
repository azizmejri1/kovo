/**
 * RBAC privileged-control marker helpers for witness replay (pure, zero transport).
 *
 *   - Non-lookup-key salting filter: the privileged control is salted (`k<nonce8>`) so a non-idempotent mutation
 *     replays, but a slot the request uses to ADDRESS its target (an `id` / `<entity>Id` key, a bound target id, or a
 *     value the request's own path / query carries) is a lookup key: salting it makes the control address a different
 *     (or no) object, so the kernel's same-target / readback checks fail. Lookup keys are never salted.
 *   - Mode 4 `markerSwapControl` arm compilation: the control and probe arms share the target id bindings; the probe
 *     carries the round marker on its salted slots and the control the benign `k<nonce8>` scalar at the same slots, so
 *     the kernel's `markerSwapControl` (non-REST bodies equal modulo the probe's marker leaves) holds. A probe arm with
 *     no marker swap keeps the round's original probe frame.
 */
import type { CompileVariantResult, VariantBinding } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import { compileWith } from './trace-witness-round-io.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

const scalarOf = (v: unknown): string | null =>
  typeof v === 'string' || typeof v === 'number' ? String(v) : null

/** Values the request addresses its target by: bound target ids plus its own path / query scalar values. */
export function lookupValuesOf(
  step: Pick<TraceStep, 'tpl'>,
  idBindings: readonly VariantBinding[],
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const b of idBindings) {
    const v = scalarOf(b.value)
    if (v) out.add(v)
  }
  for (const l of step.tpl.tree.leaves) {
    const v = l.location === 'path' || l.location === 'query' ? scalarOf(l.value) : null
    if (v) out.add(v)
  }
  return out
}

/** A leaf the request uses to address its target (never salted on the privileged control). */
export function isLookupKeySlot(
  leaf: Pick<SlotNode, 'location' | 'path' | 'value'>,
  lookup: ReadonlySet<string>,
): boolean {
  if (leaf.location === 'path' || leaf.location === 'query' || leaf.location === 'header')
    return true
  if (baselineIdKeyKind(slotPropertyKey(leaf.path)) !== null) return true
  const v = scalarOf(leaf.value)
  return v !== null && lookup.has(v)
}

/** Body slot paths of `step` that are lookup keys (merged into the salt planner's exclusions). */
export function lookupKeySlotPaths(
  step: Pick<TraceStep, 'tpl'>,
  idBindings: readonly VariantBinding[],
): Set<string> {
  const lookup = lookupValuesOf(step, idBindings)
  return new Set(
    step.tpl.tree.leaves
      .filter(l => l.location === 'body' && isLookupKeySlot(l, lookup))
      .map(l => l.path),
  )
}

/** Salt bindings with every lookup-key slot dropped (an unbound slot path is kept: nothing to address). */
export function nonLookupSaltBindings(
  step: Pick<TraceStep, 'tpl'>,
  idBindings: readonly VariantBinding[],
  bindings: readonly VariantBinding[],
): VariantBinding[] {
  const lookupPaths = lookupKeySlotPaths(step, idBindings)
  return bindings.filter(b => !b.slotPath || !lookupPaths.has(b.slotPath))
}

export interface MarkerSwapArmsInput {
  readonly step: Pick<TraceStep, 'tpl'>
  /** Target id bindings shared verbatim by both arms (same concrete target). */
  readonly idBindings: readonly VariantBinding[]
  /** Control-only bindings applied before the swap salt (e.g. the upfront canary-leaf salt). */
  readonly controlBase: readonly VariantBinding[]
  /** Probe-only bindings applied before the swap salt (the round's mutation canary bindings). */
  readonly probeBase: readonly VariantBinding[]
  /** Paired swap salt: `k<nonce8>` per slot on the control, the marker-carrying value on the probe. */
  readonly controlSalt: readonly VariantBinding[]
  readonly probeSalt: readonly VariantBinding[]
  /** The round's original probe frame, kept when no probe-side swap salt exists. */
  readonly fallbackProbe: CompileVariantResult
}

export interface MarkerSwapArms {
  readonly control: CompileVariantResult
  readonly probe: CompileVariantResult
}

/**
 * Compile the Mode 4 `markerSwapControl` arm pair: both arms bind the same target ids; lookup-key salt slots are
 * dropped from BOTH arms (a probe never swaps a slot its control kept), so the arms differ only at marker leaves.
 */
export function compileMarkerSwapArms(input: MarkerSwapArmsInput): MarkerSwapArms {
  const lookupPaths = lookupKeySlotPaths(input.step, input.idBindings)
  const keep = (b: VariantBinding) => !b.slotPath || !lookupPaths.has(b.slotPath)
  const controlSalt = input.controlSalt.filter(keep)
  const ctrlPaths = new Set(controlSalt.flatMap(b => (b.slotPath ? [b.slotPath] : [])))
  const probeSalt = input.probeSalt.filter(
    b => keep(b) && (!b.slotPath || ctrlPaths.has(b.slotPath)),
  )
  const control = compileWith(input.step.tpl, [
    ...input.idBindings,
    ...input.controlBase,
    ...controlSalt,
  ])
  const probe =
    probeSalt.length > 0
      ? compileWith(input.step.tpl, [...input.idBindings, ...input.probeBase, ...probeSalt])
      : input.fallbackProbe
  return { control, probe }
}
