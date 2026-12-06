/**
 * Baseline-id guard for the witness replayer's scoped-ledger `victim_baseline_id` mint.
 *
 * The live verifier drops every explicit `victim_baseline_id` mint whose id fails host baseline-id validity, and with
 * a round-scoped ledger nothing else can be selected, so an invalid id (an empty / short / numeric positional
 * rebinding) reaches the kernel as an empty victim canary. A fresh rebinding therefore replaces the recorded
 * (planner-validated) baseline id only when it is itself a valid baseline id.
 */
import { isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'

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
