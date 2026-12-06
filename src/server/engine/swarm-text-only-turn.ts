/**
 * Text-only (zero tool call) turn handling for swarm hunter workers.
 *
 * The live turn driver maps a text-only assistant turn to a synthetic `complete` branded via `markTextOnlySettle`. Cheap models (e.g. Flash) emit mid-investigation narration turns ("Let me verify the cross-tenant readback
 * next...") that would otherwise end a hunter's work unit as an implicit `complete()`. A synthetic settle is an idle
 * turn, never a completion: it keeps its durable row, is answered with a nudge back onto the tools, and only the
 * existing idle stall (`OPTION7_BRANCH_STALL_TURNS`) or an explicit model-issued `complete()` ends the worker.
 */
import { isTextOnlySettle, toTurnEntry, type Option7TurnEntry } from './live-transcript-writer.ts'

interface TurnAction {
  readonly tool: string
  readonly callId?: string
  readonly [arg: string]: unknown
}

/** Host nudge answering a hunter's text-only turn (also returned as the durable `TEXT_ONLY_TURN` tool result). */
export const SWARM_IDLE_TURN_NUDGE =
  'Your last turn called no tool. Continue your work unit with a tool call (http_send, run_sandbox_script, ' +
  'verify_finding, claim_work, ...); call complete() only once the unit is exhausted and every observed anomaly ' +
  'has a verify_finding verdict.'

/**
 * A lone driver-branded synthetic settle. Detection is by brand, never by shape: model-issued and scripted-driver
 * `complete()` calls (with or without a call id) always complete.
 */
export function isSyntheticSettle(actions: readonly TurnAction[]): boolean {
  return actions.length === 1 && actions[0]!.tool === 'complete' && isTextOnlySettle(actions[0]!)
}

export interface SplitTurn<A extends TurnAction> {
  readonly textOnly: boolean
  /** Actions to execute (empty for a text-only turn). */
  readonly actions: readonly A[]
  /** Pre-filled durable entries (one `TEXT_ONLY_TURN` row for a text-only turn). */
  readonly entries: Option7TurnEntry[]
}

/** Split a served turn: a synthetic settle becomes zero executable actions plus one durable nudge row. */
export function splitTextOnlyTurn<A extends TurnAction>(
  actions: readonly A[],
  nextCallId: () => string,
): SplitTurn<A> {
  if (!isSyntheticSettle(actions)) return { textOnly: false, actions, entries: [] }
  const { tool, callId: _callId, ...args } = actions[0]!
  const result = JSON.stringify({
    ok: false,
    error: 'TEXT_ONLY_TURN',
    detail: SWARM_IDLE_TURN_NUDGE,
  })
  return { textOnly: true, actions: [], entries: [toTurnEntry(nextCallId(), tool, args, result)] }
}
