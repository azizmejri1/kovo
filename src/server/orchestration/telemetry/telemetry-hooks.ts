/**
 * Fire-and-forget product hooks that translate host state into the allowlisted telemetry events in
 * `telemetry.ts`. Every hook is a no-op unless `isTelemetryActive` (opt-in + key + no kill-switch),
 * reads only aggregate columns (status / phase / timestamps / severity counts), and never throws.
 * No titles, CWEs, endpoints, origins, repo names, or model endpoints are read into an event.
 */
import { listProjectMountedRepos } from '../../remediation/github-repo-sync.ts'
import { readRunTelemetrySnapshot, readStoreSetting, writeStoreSetting } from '../../storage/repos/telemetry-settings.ts'
import {
  bucketDurationSec,
  bucketRepoCount,
  bucketRunCount,
  classifyModelProvider,
  isTelemetryActive,
  trackOnboardingMilestone,
  trackTelemetryEvent,
} from './telemetry.ts'
import type { TelemetryOptions, TelemetryStore } from './telemetry.ts'

export interface TelemetryHookStore extends TelemetryStore {
  readonly directory: string
}

/** Persisted (restart-safe) ledger of the most recent reported run IDs: each run is reported once. */
const REPORTED_RUNS_KEY = 'telemetry_reported_runs'
const REPORTED_RUNS_CAP = 64

function claimRunReport(store: TelemetryStore, runId: string): boolean {
  let reported: string[] = []
  try { reported = JSON.parse(readStoreSetting(store, REPORTED_RUNS_KEY) ?? '[]') as string[] } catch { reported = [] }
  if (!Array.isArray(reported)) reported = []
  if (reported.includes(runId)) return false
  writeStoreSetting(store, REPORTED_RUNS_KEY, JSON.stringify([...reported, runId].slice(-REPORTED_RUNS_CAP)))
  return true
}

/** `kovo_run_completed` for a run that just reached a terminal state (reported at most once). */
export function recordRunCompletedTelemetry(store: TelemetryHookStore, runId: string, opts: TelemetryOptions = {}): void {
  try {
    if (!isTelemetryActive(store, opts)) return
    const run = readRunTelemetrySnapshot(store, runId)
    if (!run || !(['complete', 'failed', 'stopped'].includes(run.status) || run.phase === 'complete')) return
    if (!claimRunReport(store, runId)) return
    const outcome = run.status === 'failed' ? 'failed' : run.status === 'stopped' ? 'cancelled' : run.budgetStopped ? 'budget_stopped' : 'completed'
    let mounted = 0
    try { mounted = listProjectMountedRepos(store.directory, run.projectId).length } catch { mounted = 0 }
    trackTelemetryEvent(store, 'kovo_run_completed', {
      outcome,
      run_mode: mounted > 0 ? 'whitebox' : 'blackbox',
      duration_sec_bucket: bucketDurationSec(Math.max(0, (Date.now() - run.createdAt) / 1000)),
      total_runs_count: bucketRunCount(run.totalRuns),
      findings_critical: run.severityCounts.critical ?? 0,
      findings_high: run.severityCounts.high ?? 0,
      findings_medium: run.severityCounts.medium ?? 0,
      findings_low: run.severityCounts.low ?? 0,
      findings_confirmed_total: run.confirmedTotal,
    }, opts)
  } catch {
    // Telemetry must never disturb run disposal.
  }
}

export function recordGithubConnectedTelemetry(store: TelemetryStore, opts: TelemetryOptions = {}): void {
  void trackOnboardingMilestone(store, 'github_connected', {}, opts)
}

export function recordReposConnectedTelemetry(store: TelemetryStore, reposCount: number, opts: TelemetryOptions = {}): void {
  void trackOnboardingMilestone(store, 'repos_connected', { repos_count_bucket: bucketRepoCount(reposCount) }, opts)
}

/** `model_configured`: only the provider class + (public-provider-only) model ID; never the endpoint. */
export function recordModelConfiguredTelemetry(
  store: TelemetryStore, profile: { endpoint: string; model: string }, opts: TelemetryOptions = {},
): void {
  void trackOnboardingMilestone(store, 'model_configured', {
    model_provider_class: classifyModelProvider(profile.endpoint),
    model_id: profile.model,
  }, opts)
}

export function recordRunStartedTelemetry(store: TelemetryStore, opts: TelemetryOptions = {}): void {
  void trackOnboardingMilestone(store, 'first_run_started', {}, opts)
}
