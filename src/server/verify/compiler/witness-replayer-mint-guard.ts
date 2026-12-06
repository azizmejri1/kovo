/**
 * Baseline-id guard for the witness replayer's scoped-ledger `victim_baseline_id` mint.
 *
 * The live verifier drops every explicit `victim_baseline_id` mint whose id fails host baseline-id validity, and with
 * a round-scoped ledger nothing else can be selected, so an invalid id (an empty / short / numeric positional
 * rebinding) reaches the kernel as an empty victim canary. A fresh rebinding therefore replaces the recorded
 * (planner-validated) baseline id only when it is itself a valid baseline id.
 */
import { isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import { fail, type WitnessReplayFailure } from './trace-witness-plan.ts'

export interface BaselineMintChoice {
  /** Id the round pins as the probe target and mints into its scoped ledger. */
  readonly id: string
  /** False only when no candidate passes baseline-id validity (the legacy raw choice is kept for the probe). */
  readonly valid: boolean
}

/**
 * Order: the recorded id when the fresh victim listing still carries it; else the first fresh rebinding
 * (`learnIds` positional map, then the recorded leaf path) that is a valid baseline id; else the recorded id when
 * valid. With no valid candidate the legacy raw choice (present recorded id, else first non-empty rebinding, else
 * the recorded id) is returned with `valid: false`.
 */
export function chooseBaselineMintId(args: {
  readonly recordedId: string
  readonly freshBody: string | null | undefined
  readonly rebound: readonly (string | undefined)[]
}): BaselineMintChoice {
  const rec = args.recordedId
  const present = rec !== '' && (args.freshBody ?? '').includes(rec)
  const ordered = [present ? rec : undefined, ...args.rebound, rec]
  const valid = ordered.find(isValidBaselineId)
  if (valid !== undefined) return { id: valid, valid: true }
  return { id: present ? rec : (args.rebound.find(id => Boolean(id)) ?? rec), valid: false }
}

/**
 * Fail-closed scoped-ledger pin: the baseline prelude mints only a `valid` choice. With no valid candidate the round
 * fails as `victim_setup_failed` and carries no id, so the invalid raw choice is never pinned or minted (never an
 * empty / low-entropy `victim_baseline_id` that would replace a bindable mint).
 */
export function resolveBaselineMintId(
  args: Parameters<typeof chooseBaselineMintId>[0] & { readonly operationKey: string },
): { readonly ok: true; readonly id: string } | WitnessReplayFailure {
  const choice = chooseBaselineMintId(args)
  if (choice.valid) return { ok: true, id: choice.id }
  const msg =
    'fresh victim baseline listing yields no valid baseline id: refusing to mint an invalid victim canary'
  return fail('victim_setup_failed', msg, args.operationKey)
}

/**
 * Only a write prelude step rebinds `ctx.idMap` via `learnIds`: a read-only step (parent-ownership listing) replays
 * pre-existing rows whose live array-index shifts would positionally remap a recorded id to an unrelated fresh row.
 */
export function preludeStepLearnsIds(tpl: {
  readonly decoded: { readonly isReadOperation: boolean }
}): boolean {
  return !tpl.decoded.isReadOperation
}
