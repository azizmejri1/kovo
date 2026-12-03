/**
 * Pure gating + formatting helpers for the opt-in telemetry consent UI (banner + Settings card).
 * Zero React/JSX so plain `node --test` imports it directly (tests/telemetry-ui-model.test.ts).
 *
 * Privacy invariant (AGENTS.md → "Telemetry privacy invariant"): the UI only ever *asks*. It never
 * sends anything itself — every capture happens server-side behind `isTelemetryActive()`.
 */
import { isTerminalRunStatus } from '../../shared/run-status.ts'

export type TelemetryConsentChoice = 'enabled' | 'disabled'
export type TelemetryConsentValue = 'unset' | TelemetryConsentChoice

/**
 * Client-safe structural mirror of `TelemetryState` (src/server/orchestration/telemetry/telemetry.ts),
 * kept structural so the shell never imports server modules.
 */
export interface TelemetryConsentState {
  configured: boolean
  envDisabled: boolean
  consent: TelemetryConsentValue
  postRunPromptDismissed: boolean
  installIdPreview: string | null
  previewEvents: ReadonlyArray<{ event: string; properties: Readonly<Record<string, unknown>> }>
}

export type TelemetryBannerVariant = 'onboarding' | 'post-run'

/** Undecided on a build that can actually send (official key present, no env kill-switch). */
function askable(state: TelemetryConsentState | null | undefined): state is TelemetryConsentState {
  return Boolean(state && state.configured === true && !state.envDisabled && state.consent === 'unset')
}

/** Onboarding/Home banner: only on configured builds, no env kill-switch, consent still `unset`. */
export function shouldShowOnboardingTelemetryBanner(state: TelemetryConsentState | null | undefined): boolean {
  return askable(state)
}

/**
 * Post-run strip: same gate as onboarding, plus the post-run prompt was never dismissed and the run
 * has finished (canonical `isTerminalRunStatus`: complete/completed/failed/stopped + legacy aliases).
 */
export function shouldShowPostRunTelemetryBanner(
  state: TelemetryConsentState | null | undefined,
  runStatus: string | null | undefined,
): boolean {
  return askable(state) && !state.postRunPromptDismissed && isTerminalRunStatus(runStatus)
}

export function shouldShowTelemetryBanner(
  variant: TelemetryBannerVariant,
  state: TelemetryConsentState | null | undefined,
  runStatus?: string | null,
): boolean {
  return variant === 'post-run'
    ? shouldShowPostRunTelemetryBanner(state, runStatus)
    : shouldShowOnboardingTelemetryBanner(state)
}

/** Payload for `setTelemetryConsentAction`. Any explicit choice from a banner retires the post-run prompt too. */
export function telemetryConsentRequest(consent: TelemetryConsentChoice): { consent: TelemetryConsentChoice; dismissPostRunPrompt: true } {
  return { consent, dismissPostRunPrompt: true }
}

export const TELEMETRY_BANNER_COPY: Readonly<Record<TelemetryBannerVariant, { title: string; body: string }>> = Object.freeze({
  onboarding: {
    title: 'Help improve Kovo?',
    body: 'Share anonymous, opt-in milestone & run counts. Zero source code, URLs, repo names, or findings are ever sent.',
  },
  'post-run': {
    title: 'Scan finished — share anonymous usage counts?',
    body: 'Opt-in only: run outcome & severity totals, never code, targets, or finding details.',
  },
})

export const TELEMETRY_ENABLED_CONFIRMATION = 'Anonymous usage telemetry enabled — change anytime in Settings'

export type TelemetryStatusTone = 'ok' | 'neutral' | 'warn'

export interface TelemetryStatusSummary {
  key: 'env-disabled' | 'inactive' | 'enabled' | 'off-default' | 'off'
  label: string
  tone: TelemetryStatusTone
  /** Why the toggle is unavailable; `null` when the user can change consent. */
  lockedReason: string | null
}

/** Settings status badge. Env kill-switches win over everything, then the build key, then consent. */
export function telemetryStatusSummary(state: TelemetryConsentState): TelemetryStatusSummary {
  if (state.envDisabled) {
    return {
      key: 'env-disabled',
      label: 'Disabled by environment',
      tone: 'warn',
      lockedReason: 'Turned off by KOVO_TELEMETRY=0 or DO_NOT_TRACK=1 on the Kovo host. Nothing is sent.',
    }
  }
  if (!state.configured) {
    return {
      key: 'inactive',
      label: 'Inactive (no telemetry key configured)',
      tone: 'neutral',
      lockedReason: 'This build has no telemetry key (forks, local and dev builds). Nothing can be sent.',
    }
  }
  if (state.consent === 'enabled') return { key: 'enabled', label: 'Enabled', tone: 'ok', lockedReason: null }
  if (state.consent === 'disabled') return { key: 'off', label: 'Off', tone: 'neutral', lockedReason: null }
  return { key: 'off-default', label: 'Off (default)', tone: 'neutral', lockedReason: null }
}

export function canChangeTelemetryConsent(state: TelemetryConsentState): boolean {
  return state.configured === true && !state.envDisabled
}

/** Exact JSON preview of the sample payloads the server would send (already sanitized server-side). */
export function formatTelemetryPreview(events: TelemetryConsentState['previewEvents'] | null | undefined): string {
  return JSON.stringify(events ?? [], null, 2)
}
