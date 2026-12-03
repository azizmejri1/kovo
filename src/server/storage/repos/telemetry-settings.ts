/**
 * Store-owned SQLite access for opt-in telemetry (`src/server/orchestration/telemetry/`).
 *
 * Settings reuse the existing `store_settings` key/value table (schema v5+), so no migration is needed.
 * The run snapshot reads ONLY aggregate columns (status, phase, timestamps, severity counts) — never
 * finding titles, CWEs, origins, endpoints, or project/repo names.
 */
import type { DatabaseSync } from 'node:sqlite'

export interface StoreSettingsClient {
  readonly client: DatabaseSync
}

export function readStoreSetting({ client }: StoreSettingsClient, key: string): string | null {
  const row = client.prepare('SELECT value FROM store_settings WHERE key = ?').get(key) as { value?: unknown } | undefined
  return typeof row?.value === 'string' ? row.value : null
}

export function writeStoreSetting({ client }: StoreSettingsClient, key: string, value: string): void {
  client.prepare(`INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`).run(key, value, Date.now())
}

export function deleteStoreSetting({ client }: StoreSettingsClient, key: string): void {
  client.prepare('DELETE FROM store_settings WHERE key = ?').run(key)
}

export function countTerminalRuns({ client }: StoreSettingsClient): number {
  const row = client.prepare(
    "SELECT count(*) AS c FROM runs WHERE status IN ('complete', 'failed', 'stopped') OR phase = 'complete'",
  ).get() as { c?: number } | undefined
  return Number(row?.c ?? 0)
}

export interface RunTelemetrySnapshot {
  status: string
  phase: string
  createdAt: number
  projectId: string
  budgetStopped: boolean
  totalRuns: number
  severityCounts: Readonly<Record<string, number>>
  confirmedTotal: number
}

/** Aggregate-only snapshot of one run for `kovo_run_completed`; `null` when the run does not exist. */
export function readRunTelemetrySnapshot({ client }: StoreSettingsClient, runId: string): RunTelemetrySnapshot | null {
  const run = client.prepare('SELECT status, phase, created_at, project_id FROM runs WHERE id = ?').get(runId) as
    { status: string; phase: string; created_at: number; project_id: string } | undefined
  if (!run) return null
  const budget = client.prepare(
    "SELECT count(*) AS c FROM events WHERE run_id = ? AND kind IN ('run.wall_clock_exhausted', 'run.budget_exhausted')",
  ).get(runId) as { c?: number } | undefined
  const total = client.prepare('SELECT count(*) AS c FROM runs').get() as { c?: number } | undefined
  const severities = client.prepare(
    `SELECT severity, count(*) AS c FROM findings WHERE run_id = ? AND status IN ('confirmed', 'static_verified')
      AND superseded_by_finding_id IS NULL AND triage_status != 'false_positive' GROUP BY severity`,
  ).all(runId) as Array<{ severity: string; c: number }>
  const confirmed = client.prepare(
    "SELECT count(*) AS c FROM findings WHERE run_id = ? AND status = 'confirmed' AND superseded_by_finding_id IS NULL",
  ).get(runId) as { c?: number } | undefined
  return {
    status: run.status,
    phase: run.phase,
    createdAt: Number(run.created_at),
    projectId: run.project_id,
    budgetStopped: Number(budget?.c ?? 0) > 0,
    totalRuns: Number(total?.c ?? 0),
    severityCounts: Object.fromEntries(severities.map(row => [row.severity, Number(row.c)])),
    confirmedTotal: Number(confirmed?.c ?? 0),
  }
}
