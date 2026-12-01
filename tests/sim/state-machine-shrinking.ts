/**
 * Zero-dependency seeded PRNG + delta-debugging counterexample shrinker for the Zero-LLM Flight
 * Simulator stateful model-based fuzzers (Pillar 2).
 *
 * - `createPrng` (Mulberry32 stream) with `next` / `nextInt` / `nextBool` / `pick` / `shuffle` / `fork`.
 * - `splitMix32` / `deriveSeed` decorrelate per-scenario seeds from one base seed.
 * - `generateCommandSequence` builds a seeded randomized operation sequence from a typed generator.
 * - `shrinkCommandSequence` minimizes a failing sequence: failing-prefix trim, classic ddmin chunk
 *   removal, then a single-step deletion fixed point, so every remaining step is necessary
 *   (1-minimal) to reproduce the SAME invariant class, under a bounded replay budget.
 * - `formatCounterexampleTrace` renders the seed, original vs. shrunk length, the violated invariant,
 *   and the exact minimized step-by-step reproduction.
 *
 * Pure TypeScript (erasable syntax only): deterministic, no I/O, no network, no LLM.
 */

/** Deterministic pseudo-random stream (all draws derive from `seed`). */
export interface Prng {
  readonly seed: number
  /** Uniform float in `[0, 1)`. */
  next(): number
  /** Uniform integer in `[min, max]` (inclusive). */
  nextInt(min: number, max: number): number
  /** `true` with the given probability (default `0.5`). */
  nextBool(probability?: number): boolean
  /** Uniformly chosen element of a non-empty list. */
  pick<T>(items: readonly T[]): T
  /** Fisher-Yates shuffled copy (input is never mutated). */
  shuffle<T>(items: readonly T[]): T[]
  /** Independent child stream (stable for a given parent seed + label). */
  fork(label?: number): Prng
}

/** SplitMix32 finalizer: well-distributed 32-bit hash of a 32-bit input. */
export function splitMix32(value: number): number {
  let z = (value + 0x9e3779b9) | 0
  z = Math.imul(z ^ (z >>> 16), 0x85ebca6b)
  z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35)
  return (z ^ (z >>> 16)) >>> 0
}

/** Decorrelated per-scenario seed derived from a base seed and a scenario index. */
export function deriveSeed(baseSeed: number, index: number): number {
  return splitMix32((splitMix32(baseSeed >>> 0) ^ Math.imul((index + 1) >>> 0, 0x27d4eb2f)) >>> 0)
}

/** Mulberry32-backed {@link Prng}. */
export function createPrng(seed: number): Prng {
  const origin = seed >>> 0
  let state = origin
  const next = (): number => {
    state = (state + 0x6d2b79f5) | 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  const nextInt = (min: number, max: number): number => {
    const lo = Math.ceil(Math.min(min, max)), hi = Math.floor(Math.max(min, max))
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || hi < lo) throw new RangeError(`nextInt: empty range [${min}, ${max}]`)
    return lo + Math.floor(next() * (hi - lo + 1))
  }
  let forks = 0
  return {
    seed: origin,
    next,
    nextInt,
    nextBool: (probability = 0.5) => next() < probability,
    pick: <T>(items: readonly T[]): T => {
      if (items.length === 0) throw new RangeError('pick: empty list')
      return items[nextInt(0, items.length - 1)]!
    },
    shuffle: <T>(items: readonly T[]): T[] => {
      const out = [...items]
      for (let i = out.length - 1; i > 0; i -= 1) {
        const j = nextInt(0, i)
        const tmp = out[i]!
        out[i] = out[j]!
        out[j] = tmp
      }
      return out
    },
    fork: (label?: number) => {
      forks += 1
      return createPrng(deriveSeed(origin, label ?? 0x10000 + forks))
    },
  }
}

/** Typed command shape consumed by the generator / shrinker (discriminated by `kind`). */
export interface Command {
  readonly kind: string
}

export interface CommandSequenceSpec<TCmd> {
  minLength: number
  maxLength: number
  /** Draws command `index` given the already-generated prefix (lets generators model state). */
  generate: (rng: Prng, index: number, prefix: readonly TCmd[]) => TCmd
}

/** Seeded randomized operation sequence of length `[minLength, maxLength]`. */
export function generateCommandSequence<TCmd>(rng: Prng, spec: CommandSequenceSpec<TCmd>): TCmd[] {
  const length = rng.nextInt(spec.minLength, spec.maxLength)
  const out: TCmd[] = []
  for (let i = 0; i < length; i += 1) out.push(spec.generate(rng, i, out))
  return out
}

export type SequenceOutcome<TTrace = readonly string[]> =
  | { ok: true; trace?: TTrace }
  | { ok: false; violation: string; failingStepIndex?: number; trace?: TTrace }

export type SequenceFailure<TTrace = readonly string[]> = Extract<SequenceOutcome<TTrace>, { ok: false }>

export interface ShrinkOptions {
  /** Hard replay budget (default 400) so shrinking stays fast even for slow runners. */
  maxRuns?: number
  /**
   * Decides whether a candidate failure reproduces the ORIGINAL failure (default: same
   * `[invariant-id]` prefix when both messages carry one, otherwise any failure).
   */
  sameFailure?: (original: string, candidate: string) => boolean
}

export interface ShrinkResult<TCmd, TTrace = readonly string[]> {
  original: readonly TCmd[]
  minimized: TCmd[]
  /** Indices of `minimized` steps in the original sequence. */
  keptIndices: number[]
  violation: string
  originalViolation: string
  failingStepIndex?: number
  trace?: TTrace
  runs: number
  budgetExhausted: boolean
  /** Removing any single remaining step makes the failure disappear (verified unless budget ran out). */
  oneMinimal: boolean
}

const INVARIANT_ID_RE = /^\s*(\[[^\]\r\n]{1,80}\])/

/** `[invariant-id]` prefix of a violation message (or `null`). */
export function violationSignature(violation: string): string | null {
  return INVARIANT_ID_RE.exec(violation)?.[1] ?? null
}

function defaultSameFailure(original: string, candidate: string): boolean {
  const a = violationSignature(original), b = violationSignature(candidate)
  return a === null || b === null || a === b
}

/**
 * Delta-debugging shrinker. Requires `commands` to FAIL under `runSequence`; returns the smallest
 * reproducing subsequence found (failing-prefix trim -> ddmin chunk removal -> single-step deletion
 * fixed point), preserving relative command order.
 */
export function shrinkCommandSequence<TCmd, TTrace = readonly string[]>(
  commands: readonly TCmd[],
  runSequence: (candidate: readonly TCmd[]) => SequenceOutcome<TTrace>,
  options: ShrinkOptions = {},
): ShrinkResult<TCmd, TTrace> {
  const maxRuns = Math.max(1, Math.floor(options.maxRuns ?? 400))
  const sameFailure = options.sameFailure ?? defaultSameFailure
  const memo = new Map<string, SequenceOutcome<TTrace>>()
  let runs = 0
  let budgetExhausted = false

  const evaluate = (indices: readonly number[]): SequenceOutcome<TTrace> | null => {
    const key = indices.join(',')
    const cached = memo.get(key)
    if (cached) return cached
    if (runs >= maxRuns) { budgetExhausted = true; return null }
    runs += 1
    const outcome = runSequence(indices.map(i => commands[i]!))
    memo.set(key, outcome)
    return outcome
  }

  const initial = evaluate(commands.map((_, i) => i))
  if (!initial || initial.ok) {
    throw new Error('shrinkCommandSequence requires a sequence that fails under runSequence')
  }
  const originalViolation = initial.violation
  let best: number[] = commands.map((_, i) => i)
  let bestFailure: SequenceFailure<TTrace> = initial

  const reproduces = (outcome: SequenceOutcome<TTrace> | null): outcome is SequenceFailure<TTrace> =>
    Boolean(outcome && !outcome.ok && sameFailure(originalViolation, outcome.violation))

  /** Adopt a reproducing candidate, then trim it to its own failing prefix when that also reproduces. */
  const adopt = (indices: number[], failure: SequenceFailure<TTrace>) => {
    best = indices
    bestFailure = failure
    const at = failure.failingStepIndex
    if (typeof at === 'number' && Number.isInteger(at) && at >= 0 && at < best.length - 1) {
      const prefix = best.slice(0, at + 1)
      const trimmed = evaluate(prefix)
      if (reproduces(trimmed)) { best = prefix; bestFailure = trimmed }
    }
  }

  // 1. Failing-prefix trim.
  adopt(best, initial)

  // 2. Classic ddmin (subsets, then complements) over chunk granularity `n`.
  let n = 2
  while (best.length >= 2 && !budgetExhausted) {
    const chunkSize = Math.ceil(best.length / n)
    const chunks: number[][] = []
    for (let start = 0; start < best.length; start += chunkSize) chunks.push(best.slice(start, start + chunkSize))
    let reduced = false
    for (const chunk of chunks) {
      if (chunk.length === best.length) continue
      const outcome = evaluate(chunk)
      if (reproduces(outcome)) { adopt(chunk, outcome); n = 2; reduced = true; break }
    }
    if (!reduced && chunks.length > 2) {
      for (let i = 0; i < chunks.length; i += 1) {
        const complement = chunks.filter((_, j) => j !== i).flat()
        const outcome = evaluate(complement)
        if (reproduces(outcome)) { adopt(complement, outcome); n = Math.max(n - 1, 2); reduced = true; break }
      }
    }
    if (reduced) continue
    if (n >= best.length) break
    n = Math.min(best.length, n * 2)
  }

  // 3. Single-step deletion fixed point (every remaining step must be necessary).
  let changed = true
  while (changed && !budgetExhausted) {
    changed = false
    for (let i = best.length - 1; i >= 0 && best.length > 1; i -= 1) {
      const candidate = best.filter((_, j) => j !== i)
      const outcome = evaluate(candidate)
      if (budgetExhausted) break
      if (reproduces(outcome)) { adopt(candidate, outcome); changed = true; break }
    }
  }

  let oneMinimal = !budgetExhausted
  if (oneMinimal && best.length > 1) {
    for (let i = 0; i < best.length; i += 1) {
      const outcome = evaluate(best.filter((_, j) => j !== i))
      if (outcome === null || reproduces(outcome)) { oneMinimal = false; break }
    }
  }

  return {
    original: commands,
    minimized: best.map(i => commands[i]!),
    keptIndices: [...best],
    violation: bestFailure.violation,
    originalViolation,
    ...(typeof bestFailure.failingStepIndex === 'number' ? { failingStepIndex: bestFailure.failingStepIndex } : {}),
    ...(bestFailure.trace !== undefined ? { trace: bestFailure.trace } : {}),
    runs,
    budgetExhausted,
    oneMinimal,
  }
}

export interface CounterexampleFormatOptions<TCmd, TTrace> {
  seed: number
  title?: string
  /** One-line rendering of a command (default: compact JSON). */
  describe?: (cmd: TCmd) => string
  /** Trace rendering (default: string arrays are rendered one line per entry). */
  formatTrace?: (trace: TTrace) => readonly string[]
}

function defaultTraceLines(trace: unknown): string[] {
  if (Array.isArray(trace)) return trace.map(line => String(line))
  if (trace === undefined || trace === null) return []
  return [JSON.stringify(trace)]
}

/** Human-readable minimized counterexample (seed, lengths, violation, step-by-step repro, trace). */
export function formatCounterexampleTrace<TCmd, TTrace = readonly string[]>(
  result: ShrinkResult<TCmd, TTrace>,
  options: CounterexampleFormatOptions<TCmd, TTrace>,
): string {
  const describe = options.describe ?? ((cmd: TCmd) => JSON.stringify(cmd))
  const seedHex = `0x${(options.seed >>> 0).toString(16).padStart(8, '0')}`
  const failingAt = result.failingStepIndex
  const lines = [
    `${options.title ?? 'State-machine counterexample'} (seed=${seedHex} / ${options.seed >>> 0})`,
    `Invariant violated: ${result.violation}`,
    ...(result.violation !== result.originalViolation ? [`Originally observed: ${result.originalViolation}`] : []),
    `Shrunk ${result.original.length} -> ${result.minimized.length} step(s) in ${result.runs} replay(s)${result.oneMinimal ? ' (1-minimal: every step is necessary)' : result.budgetExhausted ? ' (replay budget exhausted)' : ''}`,
    'Minimal reproduction:',
    ...result.minimized.map((cmd, i) => {
      const marker = failingAt === i ? '   <-- violation detected after this step' : ''
      return `  ${String(i + 1).padStart(2, ' ')}. [orig #${result.keptIndices[i]! + 1}] ${describe(cmd)}${marker}`
    }),
  ]
  const traceLines = result.trace === undefined
    ? []
    : options.formatTrace ? [...options.formatTrace(result.trace)] : defaultTraceLines(result.trace)
  if (traceLines.length) lines.push('Replay trace:', ...traceLines.map(l => `  | ${l}`))
  return lines.join('\n')
}
