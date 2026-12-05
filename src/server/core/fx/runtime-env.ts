/**
 * Effect-Lite `RuntimeEnv` — injectable env / clock / randomness so callers stop reaching for
 * ambient `process.env`, `Date.now`, and `Math.random`. Production code takes an optional
 * `RuntimeEnv` and falls back to `defaultRuntimeEnv()`; tests inject a deterministic one
 * (`createTestRuntimeEnv` in `tests/helpers/with-env.ts`).
 */

export interface RuntimeEnv {
  readonly env: Readonly<Record<string, string | undefined>>
  now(): number
  random(): number
}

/** Live process runtime: reads `process.env`, `Date.now`, and `Math.random` at call time. */
export function defaultRuntimeEnv(): RuntimeEnv {
  return {
    get env() { return process.env },
    now: () => Date.now(),
    random: () => Math.random(),
  }
}

