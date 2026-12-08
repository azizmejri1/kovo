/**
 * Process-wide, per-persona refresh single-flight.
 *
 * Each `authenticatePersona()` call builds its own refresh closure, so a closure-local in-flight
 * guard cannot stop a run's background refresher, a 401 reauth on another run, and a `control`
 * isolation mint (`mintIsolatedPersonaSession`) from replaying the same rotating, single-use
 * refresh token (or the same stored browser `storageState`) concurrently. State is keyed by the
 * persona's credential file (`secretPath`, falling back to persona id):
 *   - `flight`: the in-flight refresh, cleared in `finally`;
 *   - `refreshToken`: the newest rotated refresh token, so every closure replays only that one;
 *   - `runs`: owning runs. A key is dropped once it has no flight and no owning run, and run
 *     disposal (`registerRunDisposer`) releases ownership so rotated tokens never outlive their runs.
 */
import { registerRunDisposer } from '../../run-disposers.ts'

interface PersonaRefreshFlight {
  promise: Promise<unknown>
  /** True when the flight persists its rotated credential material (bundle/session files). */
  persist: boolean
}

interface PersonaRefreshState {
  flight?: PersonaRefreshFlight | undefined
  refreshToken?: string
  runs: Set<string>
}

const refreshStateByCredential = new Map<string, PersonaRefreshState>()

registerRunDisposer('persona-auth:refresh-flights', runId => {
  for (const [key, state] of refreshStateByCredential) {
    state.runs.delete(runId)
    if (!state.flight && state.runs.size === 0) refreshStateByCredential.delete(key)
  }
})

function stateFor(key: string, runId?: string): PersonaRefreshState {
  let state = refreshStateByCredential.get(key)
  if (!state) {
    state = { runs: new Set() }
    refreshStateByCredential.set(key, state)
  }
  if (runId) state.runs.add(runId)
  return state
}

function releaseIfIdle(key: string, state: PersonaRefreshState): void {
  if (!state.flight && state.runs.size === 0 && refreshStateByCredential.get(key) === state) {
    refreshStateByCredential.delete(key)
  }
}

/** Stable single-flight key for one persona credential and adapter family. */
export function personaRefreshFlightKey(adapter: string, persona: { id: string; secretPath?: string }): string {
  return `${adapter}:${persona.secretPath || `persona:${persona.id}`}`
}

/**
 * Run `task` as the single in-flight refresh for `key`, or join the existing one.
 *
 * A persisting caller never joins a non-persisting flight (its rotated material would be lost);
 * it waits for that flight to settle and then runs its own, so the two never overlap.
 */
export function runPersonaRefreshFlight<T>(
  key: string,
  task: () => Promise<T>,
  options: { persist?: boolean; runId?: string | undefined } = {},
): Promise<T> {
  const persist = options.persist !== false
  const state = stateFor(key, options.runId)
  const existing = state.flight
  if (existing && (existing.persist || !persist)) return existing.promise as Promise<T>
  if (existing) {
    return existing.promise.then(() => undefined, () => undefined).then(() => runPersonaRefreshFlight(key, task, options))
  }
  const flight: PersonaRefreshFlight = { promise: Promise.resolve(), persist }
  // Register before starting: a synchronously-throwing task still hits `finally` and unregisters.
  state.flight = flight
  const promise = (async () => {
    try {
      return await task()
    } finally {
      if (state.flight === flight) state.flight = undefined
      releaseIfIdle(key, state)
    }
  })()
  flight.promise = promise
  return promise
}

/** Latest rotated refresh token recorded for `key`, else `fallback` (the closure's login-time token). */
export function latestPersonaRefreshToken(key: string, fallback: string | null): string | null {
  return refreshStateByCredential.get(key)?.refreshToken ?? fallback
}

/**
 * Record the newest refresh token for `key` (login or rotation) so every closure replays only it.
 * Run-less recordings are not retained once idle (the caller's closure keeps its own copy).
 */
export function recordPersonaRefreshToken(key: string, token: string | null | undefined, runId?: string): void {
  if (!token) return
  const state = stateFor(key, runId)
  state.refreshToken = token
  releaseIfIdle(key, state)
}
