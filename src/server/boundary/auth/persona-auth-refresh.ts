/**
 * Persona session refresh: the per-worker session clone pool with coordinated single-flight refresh, plus the
 * run-scoped and ephemeral (post-completion retest) refresher bootstraps that seed it.
 *
 * v6 replaces the v5 60 s per-persona global lockout with generation-based coordination:
 * - concurrent 401s from sibling clones join one upstream refresh (`inFlight`);
 * - a clone that saw an older generation is told "already fresh" and retries immediately;
 * - a clone logout/rotation is local to that clone and never cascades 401s to siblings;
 * - `rotate()` bumps the shared generation after an out-of-band rotation (logout probe,
 *   token swap) so sibling workers retry with the fresh credential instead of re-authenticating.
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  EphemeralPersonaSessionHandle,
  EphemeralSessionBootstrapOptions,
  PersonaAuthStore,
  PersonaSessionClone,
  PersonaSessionPoolOptions,
  PersonaSessionRefreshOptions,
  PersonaSessionRefreshOutcome,
  PersonaSessionRegistration,
  RunRefresherControllerEntry,
} from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  frameForSessionOrigin,
  isSessionExpired,
  personaSecrets,
  resolveRunPersonas,
} from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
} from '../custody/vault.ts'
import { isPersonaRefreshCancellation } from './refresh-abort.ts'
import {
  mergeBundleCookies,
  parseSetCookieLine,
  promoteFlatSessionBundle,
} from './persona-cookie-jar.ts'
import { redact } from '../../redact.ts'
import {
  resolveStartupConcurrency,
  runBoundedParallel,
  settledValuesOrThrow,
} from '../../run-safety-budgets.ts'
import { sanitizeErrorText } from './persona-auth-tokens.ts'

/** Manager state + primitives the run refreshers drive (late-bound to `PersonaAuthManager`). */
export interface PersonaRunRefresherHost {
  readonly killSwitch: GlobalKillSwitch
  readonly sessionPool: PersonaSessionPool
  readonly runControllers: Map<string, RunRefresherControllerEntry>
  readonly runTimers: Map<string, NodeJS.Timeout[]>
  authenticatePersona(
    storage: PersonaAuthStore,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
  ): Promise<AuthenticateResult>
  registerSession(handle: string, registration: PersonaSessionRegistration, runId?: string): void
  stopRunRefreshers(runId: string): void
}

interface ResolvedSessionPoolPolicy {
  minRefreshIntervalMs: number
  failureBackoffBaseMs: number
  failureBackoffMaxMs: number
  circuitBreakerThreshold: number
  circuitBreakerOpenMs: number
  now: () => number
  strictRunScope: boolean
}

const DEFAULT_SESSION_POOL_POLICY: ResolvedSessionPoolPolicy = {
  minRefreshIntervalMs: 5_000,
  failureBackoffBaseMs: 2_000,
  failureBackoffMaxMs: 60_000,
  circuitBreakerThreshold: 3,
  circuitBreakerOpenMs: 60_000,
  now: () => Date.now(),
  strictRunScope: false,
}

export function normalizePoolRunId(runId?: string | null): string | undefined {
  if (typeof runId !== 'string') return undefined
  const trimmed = runId.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

/** Canonical PersonaSessionPool key: `${runId}:${handle}` when run-scoped, else bare `handle`. */
export function personaPoolKey(handle: string, runId?: string | null): string {
  const normalized = normalizePoolRunId(runId)
  return normalized ? `${normalized}:${handle}` : handle
}

interface PersonaSessionPoolEntry {
  key: string
  runId?: string
  tenantId?: string | null
  handle: string
  session: MintedPersonaSession
  allowlist: string[]
  generation: number
  refresh?: (signal?: AbortSignal) => Promise<MintedPersonaSession | null>
  onRefreshError?: (error: unknown) => void
  inFlight?: Promise<PersonaSessionRefreshOutcome>
  refreshCount: number
  lastRefreshedAt: number
  consecutiveFailures: number
  nextRetryAt: number
  circuitOpenUntil: number
  policy: ResolvedSessionPoolPolicy
  clones: Set<PersonaSessionCloneImpl>
}

export class PersonaSessionCloneImpl implements PersonaSessionClone {
  readonly id: string
  readonly handle: string
  readonly runId?: string
  private loggedOut = false
  private localCookies: PersonaCookieRecord[] = []
  /** Pool generation the jarred `localCookies` were observed under (cleared once a refresh advances it). */
  private localCookiesGeneration: number
  private seenGeneration: number
  private lastServedGeneration: number
  private readonly entry: PersonaSessionPoolEntry

  constructor(handle: string, entry: PersonaSessionPoolEntry, id?: string) {
    this.id = id ?? `clone-${handle}-${Math.random().toString(36).slice(2, 10)}`
    this.handle = handle
    this.runId = entry.runId
    this.entry = entry
    this.seenGeneration = entry.generation
    this.lastServedGeneration = entry.generation
    this.localCookiesGeneration = entry.generation
    entry.clones.add(this)
  }

  get generation(): number {
    return this.seenGeneration
  }

  get servedGeneration(): number {
    return this.lastServedGeneration
  }

  get poolGeneration(): number {
    return this.entry.generation
  }

  syncServedGeneration(): number {
    this.lastServedGeneration = this.entry.generation
    return this.lastServedGeneration
  }

  isLoggedOut(): boolean {
    return this.loggedOut
  }

  /** Stale pre-refresh Set-Cookie overlays must never overwrite freshly refreshed bundle cookies. */
  private dropStaleLocalCookies(): void {
    if (this.localCookiesGeneration === this.entry.generation) return
    this.localCookies = []
    this.localCookiesGeneration = this.entry.generation
  }

  private view(): MintedPersonaSession {
    this.lastServedGeneration = this.entry.generation
    this.dropStaleLocalCookies()
    if (!this.localCookies.length) return this.entry.session
    const base = this.entry.session
    const baseBundle = promoteFlatSessionBundle(base, this.entry.allowlist, base.headerName)
    return { ...base, bundle: mergeBundleCookies(baseBundle, this.localCookies) }
  }

  headersFor(origin: string): Record<string, string> | null {
    if (this.loggedOut) return null
    const frame = frameForSessionOrigin(
      this.view(),
      this.entry.allowlist,
      origin,
      this.entry.session.headerName,
    )
    if (!frame || !Object.keys(frame.headers).length) return null
    return frame.headers
  }

  storageFor(origin: string): PersonaStorageSnapshot | null {
    if (this.loggedOut) return null
    return (
      frameForSessionOrigin(
        this.view(),
        this.entry.allowlist,
        origin,
        this.entry.session.headerName,
      )?.storage ?? null
    )
  }

  cookiesFor(origin: string): PersonaCookieRecord[] {
    if (this.loggedOut) return []
    return (
      frameForSessionOrigin(
        this.view(),
        this.entry.allowlist,
        origin,
        this.entry.session.headerName,
      )?.cookies ?? []
    )
  }

  applySetCookie(origin: string, setCookieLines: readonly string[]): void {
    if (this.loggedOut) return
    let parsedOrigin: URL
    try {
      parsedOrigin = new URL(origin)
    } catch {
      return
    }
    const next: PersonaCookieRecord[] = []
    for (const line of setCookieLines) {
      const cookie = parseSetCookieLine(line, parsedOrigin)
      if (cookie) next.push(cookie)
    }
    if (!next.length) return
    this.dropStaleLocalCookies()
    this.localCookies = [
      ...this.localCookies.filter(
        existing =>
          !next.some(
            cookie =>
              cookie.name === existing.name &&
              cookie.domain === existing.domain &&
              cookie.path === existing.path,
          ),
      ),
      ...next,
    ]
  }

  async reportUnauthorized(
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    if (this.loggedOut) return 'logged-out'
    const observed = observedGeneration ?? this.seenGeneration
    const outcome = await this.entryPoolRefresh(observed, options)
    if (outcome === 'refreshed' || outcome === 'already-fresh') {
      this.seenGeneration = this.entry.generation
      this.lastServedGeneration = this.entry.generation
    }
    return outcome
  }

  private entryPoolRefresh(
    observed: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    // The pool owns the single-flight promise; this indirection keeps the clone bound to its entry.
    return PersonaSessionPool.refreshEntry(this.entry, observed, options)
  }

  logout(): void {
    this.loggedOut = true
    this.localCookies = []
    this.entry.clones.delete(this)
  }

  dispose(): void {
    this.entry.clones.delete(this)
  }
}

export class PersonaSessionPool {
  private readonly entries = new Map<string, PersonaSessionPoolEntry>()
  private readonly policy: ResolvedSessionPoolPolicy

  constructor(options: PersonaSessionPoolOptions = {}) {
    this.policy = {
      minRefreshIntervalMs: Math.max(
        0,
        options.minRefreshIntervalMs ?? DEFAULT_SESSION_POOL_POLICY.minRefreshIntervalMs,
      ),
      failureBackoffBaseMs: Math.max(
        0,
        options.failureBackoffBaseMs ?? DEFAULT_SESSION_POOL_POLICY.failureBackoffBaseMs,
      ),
      failureBackoffMaxMs: Math.max(
        0,
        options.failureBackoffMaxMs ?? DEFAULT_SESSION_POOL_POLICY.failureBackoffMaxMs,
      ),
      circuitBreakerThreshold: Math.max(
        1,
        options.circuitBreakerThreshold ?? DEFAULT_SESSION_POOL_POLICY.circuitBreakerThreshold,
      ),
      circuitBreakerOpenMs: Math.max(
        0,
        options.circuitBreakerOpenMs ?? DEFAULT_SESSION_POOL_POLICY.circuitBreakerOpenMs,
      ),
      now: options.now ?? DEFAULT_SESSION_POOL_POLICY.now,
      strictRunScope: options.strictRunScope ?? DEFAULT_SESSION_POOL_POLICY.strictRunScope,
    }
  }

  private resolveEntry(handle: string, runId?: string): PersonaSessionPoolEntry | undefined {
    const normalized = normalizePoolRunId(runId)
    if (normalized) {
      return this.entries.get(personaPoolKey(handle, normalized))
    }
    const exact = this.entries.get(handle)
    if (exact) return exact
    if (this.policy.strictRunScope) return undefined
    // Backwards-compatible fallback ONLY when unambiguous (exactly one run holds this handle);
    // fail closed if multiple concurrent runs share the handle to prevent cross-run bleed.
    let matched: PersonaSessionPoolEntry | undefined
    let count = 0
    for (const entry of this.entries.values()) {
      if (entry.handle === handle) {
        matched = entry
        count += 1
        if (count > 1) return undefined
      }
    }
    return count === 1 ? matched : undefined
  }

  register(handle: string, registration: PersonaSessionRegistration, runId?: string): void {
    const effectiveRunId = normalizePoolRunId(runId ?? registration.runId)
    const key = personaPoolKey(handle, effectiveRunId)
    const existing = this.entries.get(key)
    if (existing) {
      existing.session = registration.session
      existing.allowlist = [...registration.allowlist]
      if (registration.refresh) existing.refresh = registration.refresh
      if (registration.tenantId !== undefined) existing.tenantId = registration.tenantId
      if (registration.onRefreshError !== undefined)
        existing.onRefreshError = registration.onRefreshError
      existing.generation += 1
      existing.consecutiveFailures = 0
      existing.nextRetryAt = 0
      existing.circuitOpenUntil = 0
      return
    }
    this.entries.set(key, {
      key,
      ...(effectiveRunId ? { runId: effectiveRunId } : {}),
      ...(registration.tenantId !== undefined ? { tenantId: registration.tenantId } : {}),
      handle,
      session: registration.session,
      allowlist: [...registration.allowlist],
      generation: 1,
      ...(registration.refresh ? { refresh: registration.refresh } : {}),
      ...(registration.onRefreshError ? { onRefreshError: registration.onRefreshError } : {}),
      refreshCount: 0,
      lastRefreshedAt: 0,
      consecutiveFailures: 0,
      nextRetryAt: 0,
      circuitOpenUntil: 0,
      policy: this.policy,
      clones: new Set(),
    })
  }

  unregister(handle: string, runId?: string): void {
    const key = personaPoolKey(handle, runId)
    const entry = this.entries.get(key)
    if (!entry) return
    for (const clone of entry.clones) clone.dispose()
    this.entries.delete(key)
  }

  /** Remove all session entries belonging to one run without touching concurrent runs. */
  unregisterRun(runId: string): void {
    const normalized = normalizePoolRunId(runId)
    if (!normalized) return
    for (const [key, entry] of [...this.entries.entries()]) {
      if (entry.runId === normalized) {
        for (const clone of entry.clones) clone.dispose()
        this.entries.delete(key)
      }
    }
  }

  has(handle: string, runId?: string): boolean {
    return this.resolveEntry(handle, runId) !== undefined
  }

  generation(handle: string, runId?: string): number {
    return this.resolveEntry(handle, runId)?.generation ?? 0
  }

  session(handle: string, runId?: string): MintedPersonaSession | null {
    return this.resolveEntry(handle, runId)?.session ?? null
  }

  tenantId(handle: string, runId?: string): string | null {
    return this.resolveEntry(handle, runId)?.tenantId ?? null
  }

  refreshCount(handle: string, runId?: string): number {
    return this.resolveEntry(handle, runId)?.refreshCount ?? 0
  }

  isExpired(handle: string, runId?: string, skewMs = 5_000): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return true
    return isSessionExpired(entry.session, this.policy.now(), skewMs)
  }

  clone(handle: string, id?: string, runId?: string): PersonaSessionClone | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    return new PersonaSessionCloneImpl(entry.handle, entry, id)
  }

  /** Log out one tracked clone; siblings and the shared credential are untouched. */
  logoutClone(handle: string, cloneId: string, runId?: string): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return false
    for (const clone of entry.clones) {
      if (clone.id === cloneId) {
        clone.logout()
        return true
      }
    }
    return false
  }

  /** Replace the shared credential without an upstream call (logout probe / token swap). */
  rotate(handle: string, session: MintedPersonaSession, runId?: string): number | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    entry.session = session
    entry.generation += 1
    entry.consecutiveFailures = 0
    entry.nextRetryAt = 0
    entry.circuitOpenUntil = 0
    return entry.generation
  }

  async refresh(
    handle: string,
    observedGeneration?: number,
    runId?: string,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return 'unknown'
    return PersonaSessionPool.refreshEntry(entry, observedGeneration, options)
  }

  private static recordRefreshFailure(entry: PersonaSessionPoolEntry): void {
    const policy = entry.policy
    const now = policy.now()
    entry.consecutiveFailures += 1
    const exp = Math.min(10, Math.max(0, entry.consecutiveFailures - 1))
    const backoffMs = Math.min(policy.failureBackoffMaxMs, policy.failureBackoffBaseMs * 2 ** exp)
    entry.nextRetryAt = now + backoffMs
    if (entry.consecutiveFailures >= policy.circuitBreakerThreshold) {
      entry.circuitOpenUntil = now + policy.circuitBreakerOpenMs
    }
  }

  static async refreshEntry(
    entry: PersonaSessionPoolEntry,
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const force = options?.force === true
    const signal = options?.signal
    if (signal?.aborted) return 'failed'
    if (!force && observedGeneration !== undefined && entry.generation > observedGeneration) {
      return 'already-fresh'
    }
    if (entry.inFlight) return entry.inFlight
    if (!entry.refresh) return 'unknown'

    const policy = entry.policy
    const now = policy.now()
    if (entry.circuitOpenUntil > now) {
      return 'circuit-open'
    }
    if (entry.nextRetryAt > now) {
      return 'paced'
    }
    if (
      !force &&
      entry.lastRefreshedAt > 0 &&
      policy.minRefreshIntervalMs > 0 &&
      now - entry.lastRefreshedAt < policy.minRefreshIntervalMs
    ) {
      // A refresh already completed moments ago:
      // - callers omitting observedGeneration (legacy broker retries) retry with the fresh credential
      // - callers that already observed the latest generation are paced without thrashing the IdP.
      return observedGeneration === undefined ? 'already-fresh' : 'paced'
    }

    const run = (async (): Promise<PersonaSessionRefreshOutcome> => {
      try {
        const next = await entry.refresh!(signal)
        if (!next) {
          PersonaSessionPool.recordRefreshFailure(entry)
          return 'failed'
        }
        entry.session = next
        entry.generation += 1
        entry.refreshCount += 1
        entry.lastRefreshedAt = policy.now()
        entry.consecutiveFailures = 0
        entry.nextRetryAt = 0
        entry.circuitOpenUntil = 0
        return 'refreshed'
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (isPersonaRefreshCancellation(err, signal)) return 'failed' // cancellation: no backoff, no warning
        PersonaSessionPool.recordRefreshFailure(entry)
        try {
          entry.onRefreshError?.(err)
        } catch {
          /* ignore listener errors */
        }
        return 'failed'
      } finally {
        entry.inFlight = undefined
      }
    })()
    entry.inFlight = run
    return run
  }
}

export async function startPersonaRunRefreshers(
  host: PersonaRunRefresherHost,
  storage: PersonaAuthStore,
  runId: string,
  projectId: string,
  approvedPersonaIds: readonly string[],
  signal?: AbortSignal,
): Promise<AuthenticateResult[]> {
  host.stopRunRefreshers(runId)
  if (!approvedPersonaIds.length) return []

  const project = storage.project(projectId)
  const tenantId = project.tenantId ?? null
  host.killSwitch.assertAllowed(tenantId)
  if (signal?.aborted) {
    throw signal.reason instanceof Error
      ? signal.reason
      : new PersonaAuthError('AUTH_FAILED', 'Run authentication aborted.')
  }

  const resolved = resolveRunPersonas(storage, projectId, approvedPersonaIds)
  const loginPersonas = [...resolved.values()].filter(p => p.authKind === 'login')
  if (!loginPersonas.length) return []

  const runController = new AbortController()
  const releaseKillSwitch = host.killSwitch.registerAbortController(runController, tenantId)
  let releaseOuterSignal: (() => void) | undefined
  if (signal) {
    if (signal.aborted) {
      releaseKillSwitch()
      runController.abort(signal.reason)
      throw signal.reason instanceof Error
        ? signal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Run authentication aborted.')
    }
    const onOuterAbort = () => {
      runController.abort(signal.reason)
      host.stopRunRefreshers(runId)
    }
    signal.addEventListener('abort', onOuterAbort, { once: true })
    releaseOuterSignal = () => signal.removeEventListener('abort', onOuterAbort)
  }
  const onRunAbort = () => {
    host.stopRunRefreshers(runId)
  }
  runController.signal.addEventListener('abort', onRunAbort, { once: true })
  host.runControllers.set(runId, {
    controller: runController,
    releaseKillSwitch,
    releaseOuterSignal: () => {
      releaseOuterSignal?.()
      runController.signal.removeEventListener('abort', onRunAbort)
    },
    personas: new Map(loginPersonas.map(p => [p.handle, { storage, projectId, personaId: p.id }])),
  })

  const results: AuthenticateResult[] = [],
    timers: NodeJS.Timeout[] = []

  try {
    // Personas log in concurrently (bounded; SPEEDUP-DYAD d); the first failure in persona order still fails the run.
    results.push(
      ...settledValuesOrThrow(
        await runBoundedParallel(
          loginPersonas,
          resolveStartupConcurrency('authConcurrency'),
          async persona => {
            host.killSwitch.assertAllowed(tenantId)
            if (runController.signal.aborted) {
              throw runController.signal.reason instanceof Error
                ? runController.signal.reason
                : new PersonaAuthError('AUTH_FAILED', 'Run authentication aborted.')
            }
            const result = await host.authenticatePersona(
              storage,
              projectId,
              persona.id,
              runController.signal,
              runId,
            )
            const reauthRefresh = result.refresh
            // Post-refresh reloads surface unexpected errors so PersonaSessionPool reports them through
            // `onRefreshError` (persona.refresh_failed) instead of a silent `null` failure.
            const reloadSession = (surfaceErrors = false): MintedPersonaSession | null => {
              try {
                return (
                  resolveRunPersonas(storage, projectId, [persona.id]).get(persona.handle)
                    ?.session ?? null
                )
              } catch (err) {
                if (surfaceErrors && !isPersonaRefreshCancellation(err, runController.signal))
                  throw err
                return null
              }
            }
            const runRefresh = async (
              refreshSignal?: AbortSignal,
            ): Promise<MintedPersonaSession | null> => {
              host.killSwitch.assertAllowed(tenantId)
              const effectiveSignal =
                refreshSignal && refreshSignal !== runController.signal
                  ? AbortSignal.any([runController.signal, refreshSignal])
                  : runController.signal
              if (effectiveSignal.aborted) return null
              if (reauthRefresh) await reauthRefresh(effectiveSignal)
              else
                await host.authenticatePersona(
                  storage,
                  projectId,
                  persona.id,
                  effectiveSignal,
                  runId,
                )
              return reloadSession(true)
            }
            const onRefreshError = (err: unknown) => {
              if (
                err instanceof KillSwitchTrippedError ||
                isPersonaRefreshCancellation(err, runController.signal)
              )
                return
              const safeMsg = sanitizeErrorText(err instanceof Error ? err.message : String(err), [
                persona.secret,
              ])
              try {
                storage.event(
                  runId,
                  'persona.refresh_failed',
                  `Session refresh warning for persona ${persona.handle}: ${safeMsg}`,
                  { personaId: persona.id, handle: persona.handle, adapter: result.adapterUsed },
                )
              } catch {
                // Storage may have closed during shutdown.
              }
            }
            const seeded = reloadSession() ?? result.session ?? null
            if (seeded) {
              // H-23: PersonaSessionPool is the SOLE single-flight refresh owner (shared by both
              // periodic timers and on-demand 401/403/login-redirect reauths), keyed by `${runId}:${handle}`.
              host.registerSession(
                persona.handle,
                {
                  session: seeded,
                  allowlist: persona.originAllowlist,
                  refresh: runRefresh,
                  runId,
                  tenantId,
                  onRefreshError,
                },
                runId,
              )
            }
            storage.event(
              runId,
              'persona.authenticated',
              `Authenticated persona ${persona.handle} via ${result.adapterUsed}${result.refreshIntervalSec ? ` (auto-refresh ${result.refreshIntervalSec}s)` : ''}.`,
              {
                personaId: persona.id,
                handle: persona.handle,
                adapter: result.adapterUsed,
                headerType: result.headerType,
                refreshIntervalSec: result.refreshIntervalSec ?? null,
              },
            )

            if (result.refresh && result.refreshIntervalSec && result.refreshIntervalSec > 0) {
              const intervalMs = result.refreshIntervalSec * 1000
              const timer = setInterval(() => {
                if (runController.signal.aborted || host.killSwitch.isActive(tenantId)) {
                  host.stopRunRefreshers(runId)
                  return
                }
                // Route periodic refresh through PersonaSessionPool single-flight so a concurrent
                // 401 reauth and timer tick NEVER replay the same rotating refresh token.
                void host.sessionPool
                  .refresh(persona.handle, undefined, runId, {
                    force: true,
                    signal: runController.signal,
                  })
                  .catch(err => {
                    if (err instanceof KillSwitchTrippedError) {
                      host.stopRunRefreshers(runId)
                      return
                    }
                    onRefreshError(err)
                  })
              }, intervalMs)
              timer.unref?.()
              timers.push(timer)
            }
            return result
          },
        ),
      ),
    )
  } catch (err) {
    for (const t of timers) clearInterval(t)
    host.stopRunRefreshers(runId)
    throw err
  }

  if (timers.length > 0) {
    if (runController.signal.aborted || host.killSwitch.isActive(tenantId)) {
      for (const t of timers) clearInterval(t)
      host.stopRunRefreshers(runId)
    } else {
      host.runTimers.set(runId, timers)
    }
  }
  return results
}

/**
 * H-23: Bootstrap ephemeral, short-lived persona sessions for post-completion retests
 * (Verify Fix / Patch Gate 6) without mutating or leaking background timers on finished runs.
 *
 * When any required login persona cannot be freshly authenticated, returns
 * `{ ready: false, inconclusive: true, unavailable, reason }` cleanly so callers report
 * `inconclusive` instead of running against an expired `.session` and falsely declaring `fixed`.
 */
export async function bootstrapEphemeralPersonaSessions(
  host: PersonaRunRefresherHost,
  storage: PersonaAuthStore,
  opts: EphemeralSessionBootstrapOptions,
): Promise<EphemeralPersonaSessionHandle> {
  const scopeId = normalizePoolRunId(opts.scopeId)
  if (!scopeId) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Ephemeral session bootstrap requires a non-empty scopeId.',
    )
  }
  const project = storage.project(opts.projectId)
  const tenantId = project.tenantId ?? null
  host.killSwitch.assertAllowed(tenantId)
  if (opts.signal?.aborted) {
    throw opts.signal.reason instanceof Error
      ? opts.signal.reason
      : new PersonaAuthError('AUTH_FAILED', 'Ephemeral session bootstrap aborted.')
  }

  const resolved = resolveRunPersonas(storage, opts.projectId, opts.approvedPersonaIds)
  const requiredSet = opts.requiredHandles?.length ? new Set(opts.requiredHandles) : null
  const loginPersonas = [...resolved.values()].filter(
    p => p.authKind === 'login' && (!requiredSet || requiredSet.has(p.handle)),
  )
  if (!loginPersonas.length) {
    return {
      scopeId,
      ready: true,
      authenticatedHandles: [],
      unavailable: [],
      inconclusive: false,
      dispose: () => {
        host.stopRunRefreshers(scopeId)
      },
    }
  }

  const controller = new AbortController()
  const releaseKillSwitch = host.killSwitch.registerAbortController(controller, tenantId)
  let releaseOuterSignal: (() => void) | undefined
  if (opts.signal) {
    const onAbort = () => controller.abort(opts.signal?.reason)
    opts.signal.addEventListener('abort', onAbort, { once: true })
    releaseOuterSignal = () => opts.signal?.removeEventListener('abort', onAbort)
  }

  let disposed = false
  const dispose = () => {
    if (disposed) return
    disposed = true
    releaseOuterSignal?.()
    releaseKillSwitch()
    if (!controller.signal.aborted) {
      controller.abort(new Error('Ephemeral retest session disposed.'))
    }
    host.runControllers.delete(scopeId)
    host.sessionPool.unregisterRun(scopeId)
  }
  const ephemeralPersonas = new Map(
    loginPersonas.map(p => [p.handle, { storage, projectId: opts.projectId, personaId: p.id }]),
  )
  host.runControllers.set(scopeId, {
    controller,
    releaseKillSwitch,
    releaseOuterSignal,
    personas: ephemeralPersonas,
  })

  const authenticatedHandles: string[] = []
  const unavailable: EphemeralPersonaSessionHandle['unavailable'] = []
  const secrets = personaSecrets(resolved)

  for (const persona of loginPersonas) {
    host.killSwitch.assertAllowed(tenantId)
    if (controller.signal.aborted) {
      dispose()
      throw controller.signal.reason instanceof Error
        ? controller.signal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Ephemeral session bootstrap aborted.')
    }
    try {
      const authRes = await host.authenticatePersona(
        storage,
        opts.projectId,
        persona.id,
        controller.signal,
        scopeId,
      )
      const reloadSession = (surfaceErrors = false): MintedPersonaSession | null => {
        try {
          return (
            resolveRunPersonas(storage, opts.projectId, [persona.id]).get(persona.handle)
              ?.session ?? null
          )
        } catch (err) {
          if (surfaceErrors && !isPersonaRefreshCancellation(err, controller.signal)) throw err
          return null
        }
      }
      const seeded = reloadSession() ?? authRes.session ?? null
      if (!seeded) {
        unavailable.push({
          personaId: persona.id,
          handle: persona.handle,
          reason: `Authentication completed for "${persona.handle}" without a usable session.`,
          code: 'AUTH_FAILED',
        })
        continue
      }
      const reauthRefresh = authRes.refresh
      const runRefresh = async (
        refreshSignal?: AbortSignal,
      ): Promise<MintedPersonaSession | null> => {
        host.killSwitch.assertAllowed(tenantId)
        const effectiveSignal =
          refreshSignal && refreshSignal !== controller.signal
            ? AbortSignal.any([controller.signal, refreshSignal])
            : controller.signal
        if (effectiveSignal.aborted) return null
        if (reauthRefresh) await reauthRefresh(effectiveSignal)
        else
          await host.authenticatePersona(
            storage,
            opts.projectId,
            persona.id,
            effectiveSignal,
            scopeId,
          )
        return reloadSession(true)
      }
      host.registerSession(
        persona.handle,
        {
          session: seeded,
          allowlist: persona.originAllowlist,
          refresh: runRefresh,
          runId: scopeId,
          tenantId,
        },
        scopeId,
      )
      authenticatedHandles.push(persona.handle)
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) {
        dispose()
        throw err
      }
      const rawMsg = err instanceof Error ? err.message : String(err)
      const safeReason = redact(rawMsg, secrets).slice(0, 320)
      unavailable.push({
        personaId: persona.id,
        handle: persona.handle,
        reason: safeReason,
        ...(err instanceof PersonaAuthError ? { code: err.code } : {}),
      })
    }
  }

  if (unavailable.length > 0) {
    const summary = unavailable.map(u => `${u.handle}: ${u.reason}`).join('; ')
    return {
      scopeId,
      ready: false,
      authenticatedHandles,
      unavailable,
      inconclusive: true,
      reason: `Inconclusive: unable to refresh ephemeral retest session (${summary})`,
      dispose,
    }
  }

  return {
    scopeId,
    ready: true,
    authenticatedHandles,
    unavailable: [],
    inconclusive: false,
    dispose,
  }
}
