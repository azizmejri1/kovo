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

/** Explicit opt-out values for certified default-ON feature flags (case/whitespace-insensitive). */
export const DEFAULT_ON_FLAG_OPT_OUT_VALUES: ReadonlySet<string> = new Set(['0', 'false', 'off', 'no'])

/**
 * Shared parser for every certified default-ON flag (v10 lead market / matrix sweep / policy leads / browser discovery,
 * v11 control choreography / world builder): unset/empty/any other value => ON; only an explicit `0|false|off|no`
 * opts out (A/B arms + rollback).
 */
export function isDefaultOnFlagEnabled(raw: string | undefined): boolean {
  return !DEFAULT_ON_FLAG_OPT_OUT_VALUES.has((raw ?? '').trim().toLowerCase())
}
