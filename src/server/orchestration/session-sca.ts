/**
 * C21 W1-A session SCA x config correlation: the catalog-only (Trivy off, `$0`, no subprocess) dependency advisory x
 * app-configuration pass over the deployed web / API / worker units of the session's held static route projection.
 *
 * It runs once per session for BOTH turn sources, off the critical path (a promise that never rejects), is aborted when
 * the session releases its static surface, and reports counts-only `session.sca.correlated` telemetry (no package,
 * advisory, path, or source text). The per-app `ScaCorrelationResult`s stay on the surface for host-side consumers.
 */
import { isPathInRelRoots } from '../discovery/route-ir/walker.ts'
import type { WorkspaceAuditMatrix } from '../engine/multirepo-layout.ts'
import {
  scanAndCorrelateAppSca,
  type ScaCorrelationResult,
} from '../engine/sca-config-correlator.ts'
import {
  runBoundedParallel,
  SESSION_SCA_APPS_MAX,
  SESSION_SCA_CONCURRENCY,
} from '../run-safety-budgets.ts'

const SCA_SURFACES: ReadonlySet<string> = new Set(['web_api', 'web_fullstack', 'worker_service'])

export interface SessionScaInput {
  readonly repoDir: string
  readonly audit: WorkspaceAuditMatrix | undefined
  readonly allowedRelRoots: readonly string[] | null
  readonly signal: AbortSignal
  readonly emit: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** Start the session SCA pass; resolves `[]` on abort / failure (each failed app is counted, never thrown). */
export async function correlateSessionSca(
  input: SessionScaInput,
): Promise<readonly ScaCorrelationResult[]> {
  const apps = (input.audit?.apps ?? []).filter(
    a =>
      SCA_SURFACES.has(a.unit.surfaceKind) &&
      isPathInRelRoots(a.relRoot, input.allowedRelRoots, true),
  )
  const selected = apps.slice(0, SESSION_SCA_APPS_MAX)
  if (selected.length === 0) return []
  // Yield first: lockfile parsing is synchronous, so the session opens (and turn sources start) before any app scan.
  await new Promise<void>(resolve => setImmediate(resolve))
  if (input.signal.aborted) return []
  const settled = await runBoundedParallel(
    selected,
    SESSION_SCA_CONCURRENCY,
    app => scanAndCorrelateAppSca(app.unit.absRoot, { repoRoot: input.repoDir, trivy: 'off' }),
    { signal: input.signal },
  )
  if (input.signal.aborted) return []
  const results = settled.flatMap(s => (s.ok ? [s.value] : []))
  const sum = (key: keyof ScaCorrelationResult['counts']): number =>
    results.reduce((n, r) => n + r.counts[key], 0)
  input.emit(
    'session.sca.correlated',
    `SCA x config correlated over ${results.length} app unit(s)`,
    {
      appsScanned: results.length,
      appsFailed: settled.length - results.length,
      appsSkipped: apps.length - selected.length,
      confirmedLeads: sum('confirmed'),
      plausibleLeads: sum('plausible'),
      dependencyOnlyLeads: sum('dependencyOnly'),
      truncatedApps: results.filter(r => r.truncated).length,
    },
  )
  return results
}
