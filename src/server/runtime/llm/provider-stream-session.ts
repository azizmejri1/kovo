// ---------------------------------------------------------------------------
// Session affinity headers & profile cooldown handoff
// ---------------------------------------------------------------------------

/**
 * Sets `x-session-id` for prompt-cache routing when a session id exists, plus any transport-hook
 * headers (`runProviderBeforeRequestHooks` already drops credential headers). Never overwrites.
 */
export function applySessionAffinityHeaders(
  headers: Headers,
  affinity: { readonly sessionId?: string; readonly headers?: Readonly<Record<string, string>> },
): void {
  const effective = affinity.sessionId?.trim() ?? ''
  if (effective && !headers.has('x-session-id')) headers.set('x-session-id', effective)
  for (const [name, value] of Object.entries(affinity.headers ?? {})) {
    if (!headers.has(name)) headers.set(name, value)
  }
}

const profileCooldownHandoffTtlMs = 30_000
const profileCooldownHandoffMaxEntries = 128

export interface ProfileCooldownHandoff {
  readonly retryAfterMs: number | null
  readonly cooldownUntilMs: number | null
  readonly burstExhausted?: boolean
  readonly recordedAt: number
}

// Bounded profile-keyed (never run-keyed) handoff cache carrying retryAfterMs / burst cooldown
// metadata from `provider.ts` into `model-settings.ts` across legacy 3-arg `onProfileFailure` hooks.
const latestProfileCooldownHandoffs = new Map<string, ProfileCooldownHandoff>()

export function noteProfileCooldownHandoff(
  profileId: string,
  handoff: ProfileCooldownHandoff,
): void {
  if (!profileId) return
  latestProfileCooldownHandoffs.delete(profileId)
  while (latestProfileCooldownHandoffs.size >= profileCooldownHandoffMaxEntries) {
    const oldest = latestProfileCooldownHandoffs.keys().next().value
    if (oldest === undefined) break
    latestProfileCooldownHandoffs.delete(oldest)
  }
  latestProfileCooldownHandoffs.set(profileId, handoff)
}

export function consumeProfileCooldownHandoff(
  profileId: string,
  nowMs = Date.now(),
): ProfileCooldownHandoff | null {
  const entry = latestProfileCooldownHandoffs.get(profileId)
  if (!entry) return null
  latestProfileCooldownHandoffs.delete(profileId)
  if (nowMs - entry.recordedAt > profileCooldownHandoffTtlMs) return null
  return entry
}
