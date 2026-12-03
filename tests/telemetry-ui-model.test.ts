/**
 * Opt-in telemetry consent UI gating (src/components/shell/telemetry-consent-model.ts): the banner only
 * ever asks on configured builds, never under env kill-switches, never after a choice, and the post-run
 * strip only appears on terminal runs that were not dismissed. Pure — no React, no server.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  canChangeTelemetryConsent,
  formatTelemetryPreview,
  shouldShowOnboardingTelemetryBanner,
  shouldShowPostRunTelemetryBanner,
  shouldShowTelemetryBanner,
  TELEMETRY_BANNER_COPY,
  telemetryConsentRequest,
  telemetryStatusSummary,
  type TelemetryConsentState,
} from '../src/components/shell/telemetry-consent-model.ts'
import type { TelemetryState } from '../src/server/orchestration/telemetry/telemetry.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

function state(over: Partial<TelemetryConsentState> = {}): TelemetryConsentState {
  return {
    configured: true,
    envDisabled: false,
    consent: 'unset',
    postRunPromptDismissed: false,
    installIdPreview: null,
    previewEvents: [{ event: 'kovo_run_completed', properties: { outcome: 'completed', $ip: null } }],
    ...over,
  }
}

// Compile-time drift guard: the server state must stay assignable to the client mirror.
const _serverStateFitsClientMirror = (s: TelemetryState): TelemetryConsentState => s
void _serverStateFitsClientMirror

test('onboarding banner shows only on configured, undecided builds without env kill-switches', () => {
  assert.equal(shouldShowOnboardingTelemetryBanner(state()), true)
  assert.equal(shouldShowOnboardingTelemetryBanner(state({ configured: false })), false, 'forks/dev builds stay inert')
  assert.equal(shouldShowOnboardingTelemetryBanner(state({ envDisabled: true })), false, 'KOVO_TELEMETRY=0 / DO_NOT_TRACK=1')
  assert.equal(shouldShowOnboardingTelemetryBanner(state({ consent: 'enabled' })), false)
  assert.equal(shouldShowOnboardingTelemetryBanner(state({ consent: 'disabled' })), false)
  assert.equal(shouldShowOnboardingTelemetryBanner(null), false, 'unloaded/failed state never asks')
  assert.equal(shouldShowOnboardingTelemetryBanner(undefined), false)
  // Onboarding ignores the post-run dismissal flag (it is a separate prompt).
  assert.equal(shouldShowOnboardingTelemetryBanner(state({ postRunPromptDismissed: true })), true)
})

test('post-run strip requires a terminal run and an undismissed prompt', () => {
  for (const status of ['complete', 'completed', 'failed', 'stopped']) {
    assert.equal(shouldShowPostRunTelemetryBanner(state(), status), true, status)
  }
  for (const status of ['running', 'queued', 'waiting', 'paused', 'budget_paused', '', null, undefined, 'bogus']) {
    assert.equal(shouldShowPostRunTelemetryBanner(state(), status), false, String(status))
  }
  assert.equal(shouldShowPostRunTelemetryBanner(state({ postRunPromptDismissed: true }), 'complete'), false)
  assert.equal(shouldShowPostRunTelemetryBanner(state({ configured: false }), 'complete'), false)
  assert.equal(shouldShowPostRunTelemetryBanner(state({ envDisabled: true }), 'complete'), false)
  assert.equal(shouldShowPostRunTelemetryBanner(state({ consent: 'enabled' }), 'complete'), false)
  assert.equal(shouldShowPostRunTelemetryBanner(state({ consent: 'disabled' }), 'complete'), false)
  assert.equal(shouldShowPostRunTelemetryBanner(null, 'complete'), false)
})

test('variant dispatcher routes to the matching gate', () => {
  assert.equal(shouldShowTelemetryBanner('onboarding', state(), 'running'), true)
  assert.equal(shouldShowTelemetryBanner('post-run', state(), 'running'), false)
  assert.equal(shouldShowTelemetryBanner('post-run', state(), 'complete'), true)
})

test('every banner choice retires the post-run prompt', () => {
  assert.deepEqual(telemetryConsentRequest('enabled'), { consent: 'enabled', dismissPostRunPrompt: true })
  assert.deepEqual(telemetryConsentRequest('disabled'), { consent: 'disabled', dismissPostRunPrompt: true })
})

test('settings status: env kill-switch > missing key > consent', () => {
  assert.equal(telemetryStatusSummary(state({ envDisabled: true, configured: false, consent: 'enabled' })).label, 'Disabled by environment')
  assert.equal(telemetryStatusSummary(state({ configured: false, consent: 'enabled' })).label, 'Inactive (no telemetry key configured)')
  assert.equal(telemetryStatusSummary(state({ consent: 'enabled' })).label, 'Enabled')
  assert.equal(telemetryStatusSummary(state({ consent: 'unset' })).label, 'Off (default)')
  assert.equal(telemetryStatusSummary(state({ consent: 'disabled' })).label, 'Off')
  assert.ok(telemetryStatusSummary(state({ envDisabled: true })).lockedReason)
  assert.ok(telemetryStatusSummary(state({ configured: false })).lockedReason)
  assert.equal(telemetryStatusSummary(state()).lockedReason, null)
  assert.equal(canChangeTelemetryConsent(state()), true)
  assert.equal(canChangeTelemetryConsent(state({ envDisabled: true })), false)
  assert.equal(canChangeTelemetryConsent(state({ configured: false })), false)
})

test('preview renders the exact server-provided events as JSON', () => {
  const s = state()
  assert.deepEqual(JSON.parse(formatTelemetryPreview(s.previewEvents)), s.previewEvents)
  assert.equal(formatTelemetryPreview(null), '[]')
})

test('banner copy promises nothing sensitive is sent and stays free of null interpolation', () => {
  for (const { title, body } of Object.values(TELEMETRY_BANNER_COPY)) {
    assert.ok(title.length > 0 && body.length > 0)
    assert.doesNotMatch(`${title} ${body}`, /\b(null|undefined)\b/)
  }
  assert.match(TELEMETRY_BANNER_COPY.onboarding.body, /source code/)
  assert.match(TELEMETRY_BANNER_COPY['post-run'].body, /never code, targets, or finding details/)
})

test('consent UI never sends anything itself and is never a modal', () => {
  const files = [
    'src/components/shell/TelemetryConsentBanner.tsx',
    'src/components/shell/telemetry-consent-model.ts',
    'src/components/settings/TelemetrySettingsCard.tsx',
  ]
  for (const rel of files) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.doesNotMatch(src, /\bfetch\(|posthog\.com|navigator\.sendBeacon|XMLHttpRequest/i, `${rel}: no client-side send path`)
    assert.doesNotMatch(src, /from ['"][^'"]*\/server\//, `${rel}: never imports server modules`)
  }
  const banner = readFileSync(join(REPO_ROOT, 'src/components/shell/TelemetryConsentBanner.tsx'), 'utf8')
  assert.doesNotMatch(banner, /<Dialog|role="dialog"|aria-modal|fixed inset-0/, 'banner must stay non-blocking')
})
