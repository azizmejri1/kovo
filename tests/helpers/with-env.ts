/**
 * Test-only env / clock helpers built on native `Disposable` so cleanup is structural:
 *
 *   using _env = withEnv({ KOVO_FOO: '1', KOVO_BAR: undefined })
 *   using clock = withFakeClock(1_000)
 *
 * `createTestRuntimeEnv` builds a deterministic `RuntimeEnv` for code that accepts one injected,
 * which is preferred over mutating process globals at all.
 */
import type { RuntimeEnv } from '../../src/server/core/fx/index.ts'

type EnvOverrides = Readonly<Record<string, string | undefined>>

function applyEnv(overrides: EnvOverrides): () => void {
  const prior = new Map<string, string | undefined>()
  for (const [key, value] of Object.entries(overrides)) {
    prior.set(key, Object.hasOwn(process.env, key) ? process.env[key] : undefined)
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  return () => {
    for (const [key, value] of prior) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}

/**
 * Override `process.env` keys (`undefined` deletes). Restores the exact prior state — including
 * deleting keys that did not exist — on dispose, or after `fn` returns/throws/settles.
 */
export function withEnv(overrides: EnvOverrides): Disposable
export function withEnv<T>(overrides: EnvOverrides, fn: () => T): T
export function withEnv<T>(overrides: EnvOverrides, fn?: () => T): Disposable | T {
  const restore = applyEnv(overrides)
  if (!fn) {
    let restored = false
    return { [Symbol.dispose]() { if (!restored) { restored = true; restore() } } }
  }
  let result: T
  try {
    result = fn()
  } catch (error) {
    restore()
    throw error
  }
  if (result instanceof Promise) return result.finally(restore) as T
  restore()
  return result
}

export interface FakeClock extends Disposable {
  now(): number
  advance(ms: number): void
}

/** Replace `Date.now` with a manually advanced clock; the original is restored on dispose. */
export function withFakeClock(startMs: number): FakeClock {
  const original = Date.now
  let current = startMs
  Date.now = () => current
  let restored = false
  return {
    now: () => current,
    advance(ms: number) { current += ms },
    [Symbol.dispose]() {
      if (restored) return
      restored = true
      Date.now = original
    },
  }
}

export interface TestRuntimeEnv extends RuntimeEnv {
  advanceMs(delta: number): void
  setNow(ms: number): void
}

/** Deterministic injectable `RuntimeEnv`: frozen env copy, manual clock, seeded/fixed randomness. */
export function createTestRuntimeEnv(overrides: {
  readonly env?: Record<string, string | undefined>
  readonly nowMs?: number
  /** Auto-advance applied after every `now()` read (simulates elapsing time between reads). */
  readonly advanceBy?: number
  readonly random?: () => number
} = {}): TestRuntimeEnv {
  const env = Object.freeze({ ...(overrides.env ?? {}) })
  const step = overrides.advanceBy ?? 0
  const random = overrides.random ?? (() => 0.5)
  let current = overrides.nowMs ?? 0
  return {
    env,
    now() {
      const value = current
      current += step
      return value
    },
    random: () => random(),
    advanceMs(delta: number) { current += delta },
    setNow(ms: number) { current = ms },
  }
}
