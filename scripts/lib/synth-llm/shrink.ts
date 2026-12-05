/**
 * Two-stage hierarchical `ddmin` shrinker over the Synth-LLM choice tape.
 *
 *   Stage 1: disable faults (`fault.*`) and collapse non-causal turn structure (`turn.*`) to the canonical choice.
 *   Stage 2: shrink the remaining optional argument / value choices.
 *
 * A candidate is tested by replaying with ONLY the kept choices forced and every other site canonical (`0`); it
 * passes when the replay reproduces the exact target violation signature. Emits a `<= 2 KB` secret-free repro.
 */
import { choiceKey, forcedFromTrace } from './choice-tape.ts'
import type { ChoiceTraceEntry, SynthMinimalRepro, SynthPolicyId } from './types.ts'

export const MAX_REPRO_BYTES = 2048

/** Serialized UTF-8 size of a repro (the unit `MAX_REPRO_BYTES` is enforced in). */
export function reproBytes(repro: SynthMinimalRepro): number {
  return Buffer.byteLength(JSON.stringify(repro), 'utf8')
}

/** Thrown (fail closed) instead of emitting a repro over `MAX_REPRO_BYTES`; carries only sizes, never choices. */
export class SynthReproTooLargeError extends Error {
  readonly bytes: number
  readonly choices: number
  constructor(bytes: number, choices: number) {
    super(
      `minimal repro is ${bytes} bytes (${choices} kept choices), above MAX_REPRO_BYTES=${MAX_REPRO_BYTES}`,
    )
    this.name = 'SynthReproTooLargeError'
    this.bytes = bytes
    this.choices = choices
  }
}

export interface ShrinkInput {
  readonly seed: string
  readonly policy: SynthPolicyId
  /** Exact violation signature the minimal repro must reproduce. */
  readonly signature: string
  /** Non-canonical decisions recorded by the failing run. */
  readonly trace: readonly ChoiceTraceEntry[]
  /** Replay with `forced` choices (all others canonical); resolves the observed violation signature. */
  reproduce(forced: Map<string, number>): Promise<string>
  readonly maxAttempts?: number
}

export interface ShrinkResult {
  readonly repro: SynthMinimalRepro
  readonly kept: readonly ChoiceTraceEntry[]
  readonly attempts: number
}

function split<T>(items: readonly T[], n: number): T[][] {
  const size = Math.ceil(items.length / n)
  const out: T[][] = []
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size))
  return out
}

/** Classic Zeller `ddmin`: a 1-minimal subset of `items` for which `test` still passes. */
export async function ddmin<T>(
  items: readonly T[],
  test: (subset: readonly T[]) => Promise<boolean>,
): Promise<T[]> {
  let current = [...items]
  if (current.length === 0 || (await test([]))) return []
  let n = 2
  while (current.length >= 2) {
    const chunks = split(current, n)
    let reduced = false
    for (const chunk of chunks) {
      if (await test(chunk)) {
        current = chunk
        n = 2
        reduced = true
        break
      }
    }
    if (!reduced) {
      for (let i = 0; i < chunks.length && chunks.length > 2; i += 1) {
        const complement = chunks.filter((_, j) => j !== i).flat()
        if (await test(complement)) {
          current = complement
          n = Math.max(n - 1, 2)
          reduced = true
          break
        }
      }
    }
    if (!reduced) {
      if (n >= current.length) break
      n = Math.min(current.length, n * 2)
    }
  }
  return current
}

const isStructural = (e: ChoiceTraceEntry): boolean =>
  e.site.startsWith('fault.') || e.site.startsWith('turn.')

/** Shrink a failing trace to a minimal forced-choice repro (stage 1 structural, stage 2 values). */
export async function shrinkSynthFailure(input: ShrinkInput): Promise<ShrinkResult> {
  const maxAttempts = input.maxAttempts ?? 400
  const cache = new Map<string, boolean>()
  let attempts = 0
  const test = async (entries: readonly ChoiceTraceEntry[]): Promise<boolean> => {
    const key = entries.map(choiceKey).sort().join('\n')
    const hit = cache.get(key)
    if (hit !== undefined) return hit
    if (attempts >= maxAttempts) return false
    attempts += 1
    const ok = (await input.reproduce(forcedFromTrace(entries))) === input.signature
    cache.set(key, ok)
    return ok
  }
  const nonCanonical = input.trace.filter(e => e.choice !== 0)
  const structural = nonCanonical.filter(isStructural)
  const values = nonCanonical.filter(e => !isStructural(e))
  const keptStructural = await ddmin(structural, subset => test([...subset, ...values]))
  const keptValues = await ddmin(values, subset => test([...keptStructural, ...subset]))
  const kept = [...keptStructural, ...keptValues]
  return { repro: buildMinimalRepro(input, kept, attempts), kept, attempts }
}

export function buildMinimalRepro(
  input: Pick<ShrinkInput, 'seed' | 'policy' | 'signature'>,
  kept: readonly ChoiceTraceEntry[],
  attempts: number,
): SynthMinimalRepro {
  const turns = new Set(kept.map(e => `${e.sessionKey}\u0000${e.turn}`)).size
  const repro: SynthMinimalRepro = {
    format: 'kovo-synth-repro-v1',
    seed: input.seed,
    policy: input.policy,
    signature: input.signature,
    turns,
    choices: kept.map(e => ({
      s: e.sessionKey,
      t: e.turn,
      a: e.attempt,
      site: e.site,
      v: e.choice,
    })),
    attempts,
  }
  const bytes = reproBytes(repro)
  if (bytes > MAX_REPRO_BYTES) throw new SynthReproTooLargeError(bytes, kept.length)
  return repro
}

/** Forced-override map that replays a minimal repro. */
export function forcedFromRepro(repro: SynthMinimalRepro): Map<string, number> {
  return new Map(
    repro.choices.map(c => [
      choiceKey({ sessionKey: c.s, turn: c.t, attempt: c.a, site: c.site }),
      c.v,
    ]),
  )
}
