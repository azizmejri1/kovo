/**
 * Persona session refresh: the run-scoped and ephemeral (post-completion retest) refresher bootstraps that
 * seed the `PersonaSessionPool` (see `persona-auth-pool.ts` for its single-flight refresh coordination).
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  EphemeralPersonaSessionHandle,
  EphemeralSessionBootstrapOptions,
  PersonaAuthStore,
  PersonaSessionRegistration,
  RunRefresherControllerEntry,
} from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { personaSecrets, resolveRunPersonas } from '../custody/vault.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { isPersonaRefreshCancellation } from './refresh-abort.ts'
import { redact } from '../../redact.ts'
import {
  resolveStartupConcurrency,
  runBoundedParallel,
  settledValuesOrThrow,
} from '../../run-safety-budgets.ts'
import { sanitizeErrorText } from './persona-auth-tokens.ts'
import { normalizePoolRunId } from './persona-auth-pool.ts'
import type { PersonaSessionPool } from './persona-auth-pool.ts'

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
