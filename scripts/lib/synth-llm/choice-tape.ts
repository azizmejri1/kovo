/**
 * Concurrency-proof deterministic choice tape for Synth-LLM.
 *
 * Every draw is keyed strictly by `SHA-256(masterSeed || sessionKey || turn || attempt || site)` and expanded with a
 * SplitMix64 PRNG, so concurrent sessions / branches can never permute each other's draws: a session's choices
 * depend only on its own coordinates. Choice index `0` is always the canonical minimal / no-fault option, which is
 * what the `ddmin` shrinker collapses toward. Forced overrides replay or shrink a recorded trace; in
 * `canonicalDefault` mode every un-forced site yields `0`.
 */
import { createHash } from 'node:crypto'
import type { ChoiceTraceEntry } from './types.ts'

const MASK64 = (1n << 64n) - 1n

/** SplitMix64 (Steele/Lea/Flood): tiny, fast, well-distributed 64-bit generator. */
export function splitMix64(state: bigint): { value: bigint; next: bigint } {
  const next = (state + 0x9e3779b97f4a7c15n) & MASK64
  let z = next
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64
  return { value: z ^ (z >> 31n), next }
}

export interface ChoiceCoordinates {
  readonly sessionKey: string
  readonly turn: number
  readonly attempt: number
  readonly site: string
}

export function choiceKey(c: ChoiceCoordinates): string {
  return `${c.sessionKey}\u0000${c.turn}\u0000${c.attempt}\u0000${c.site}`
}

function seedFor(masterSeed: string, c: ChoiceCoordinates): bigint {
  const digest = createHash('sha256')
    .update(masterSeed)
    .update('\u0000')
    .update(choiceKey(c))
    .digest()
  return digest.readBigUInt64BE(0)
}

export interface ChoiceTapeOptions {
  readonly forced?: ReadonlyMap<string, number>
  /** When true, every un-forced site yields the canonical choice `0` (shrinking / minimal replay). */
  readonly canonicalDefault?: boolean
}

/** Turn-scoped view of the tape (bound to one session / turn / attempt). */
export interface TurnTape {
  /** Uniform choice in `[0, n)`; `0` must be the canonical option at every call site. */
  pick(site: string, n: number): number
  /** Weighted choice; `weights[0]` is the canonical option. */
  weighted(site: string, weights: readonly number[]): number
  /** Raw unit float in `[0, 1)` for value synthesis (still recorded + replayable as a 1e6-bucket choice). */
  unit(site: string): number
}

export class ChoiceTape {
  readonly masterSeed: string
  readonly #forced: ReadonlyMap<string, number>
  readonly #canonicalDefault: boolean
  readonly #log = new Map<string, ChoiceTraceEntry>()

  constructor(masterSeed: string, options: ChoiceTapeOptions = {}) {
    this.masterSeed = masterSeed
    this.#forced = options.forced ?? new Map()
    this.#canonicalDefault = options.canonicalDefault === true
  }

  /** Draw a choice index in `[0, n)` at the given coordinates and record it. */
  draw(c: ChoiceCoordinates, n: number, weights?: readonly number[]): number {
    const span = Math.max(1, Math.floor(n))
    const key = choiceKey(c)
    const forcedValue = this.#forced.get(key)
    let choice: number
    if (forcedValue !== undefined) choice = Math.min(span - 1, Math.max(0, forcedValue))
    else if (this.#canonicalDefault) choice = 0
    else choice = mapDraw(splitMix64(seedFor(this.masterSeed, c)).value, span, weights)
    this.#log.set(key, { ...c, choice, forced: forcedValue !== undefined })
    return choice
  }

  forTurn(sessionKey: string, turn: number, attempt: number): TurnTape {
    const at = (site: string) => ({ sessionKey, turn, attempt, site })
    return {
      pick: (site, n) => this.draw(at(site), n),
      weighted: (site, weights) => this.draw(at(site), weights.length, weights),
      unit: site => this.draw(at(site), 1_000_000) / 1_000_000,
    }
  }

  /** Recorded decisions sorted by coordinates (order-independent of request interleaving). */
  trace(): ChoiceTraceEntry[] {
    return [...this.#log.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([, e]) => e)
  }

  /** Non-canonical decisions only (the shrinker's search space). */
  nonCanonical(): ChoiceTraceEntry[] {
    return this.trace().filter(e => e.choice !== 0)
  }

  /** Order-independent SHA-256 digest of every recorded decision. */
  digest(): string {
    const h = createHash('sha256')
    for (const e of this.trace()) h.update(`${choiceKey(e)}=${e.choice}\n`)
    return h.digest('hex')
  }
}

function mapDraw(raw: bigint, span: number, weights?: readonly number[]): number {
  if (!weights || weights.length === 0) return Number(raw % BigInt(span))
  const total = weights.reduce((sum, w) => sum + Math.max(0, w), 0)
  if (total <= 0) return 0
  const unit = Number(raw >> 11n) / 2 ** 53
  let acc = 0
  for (let i = 0; i < weights.length; i += 1) {
    acc += Math.max(0, weights[i]!) / total
    if (unit < acc) return i
  }
  return weights.length - 1
}

/** Build a forced-override map from trace entries (used by replay and the shrinker). */
export function forcedFromTrace(entries: readonly ChoiceTraceEntry[]): Map<string, number> {
  return new Map(entries.map(e => [choiceKey(e), e.choice]))
}
