/**
 * Per-run finding rollups (`confirmedCount` / `findingCount`) layered onto the project summary and
 * detail projections. Shared by the `Store` facade and its tenant-scoped view (`forTenant`).
 * C19 `leadsCount` (live unverified `verification_leads`) rides alongside and never inflates either count.
 */
import type { FindingsRepository } from './repos/findings.ts'
import type { ProjectsRepository } from './store-projects.ts'

export function workspaceSummaryWithRollups(
  projectsRepo: ProjectsRepository,
  findingsRepo: FindingsRepository,
  ...args: Parameters<ProjectsRepository['workspaceSummary']>
) {
  const summary = projectsRepo.workspaceSummary(...args)
  const runIds = [
    ...summary.projects.map(p => p.latestRun?.id).filter((id): id is string => Boolean(id)),
    ...summary.recentRuns.map(r => r.id),
  ]
  if (!runIds.length) return summary
  const rollups = findingsRepo.rollupFindingCountsByRunIds(runIds)
  return {
    ...summary,
    projects: summary.projects.map(project => {
      if (!project.latestRun) return project
      const rollup = rollups.get(project.latestRun.id)
      if (!rollup) return project
      return {
        ...project,
        latestRun: {
          ...project.latestRun,
          confirmedCount: rollup.confirmedCount,
          findingCount: rollup.findingCount,
          leadsCount: rollup.leadsCount,
        },
      }
    }),
    recentRuns: summary.recentRuns.map(run => {
      const rollup = rollups.get(run.id)
      if (!rollup) return run
      return {
        ...run,
        confirmedCount: rollup.confirmedCount,
        findings: rollup.findingCount,
        leadsCount: rollup.leadsCount,
      }
    }),
  }
}

export function projectDetailWithRollups(
  projectsRepo: ProjectsRepository,
  findingsRepo: FindingsRepository,
  ...args: Parameters<ProjectsRepository['projectDetail']>
) {
  const detail = projectsRepo.projectDetail(...args)
  if (!detail.runs.length) return detail
  const rollups = findingsRepo.rollupFindingCountsByRunIds(detail.runs.map(r => r.id))
  return {
    ...detail,
    runs: detail.runs.map(run => {
      const rollup = rollups.get(run.id)
      if (!rollup) return run
      return {
        ...run,
        confirmedCount: rollup.confirmedCount,
        findingCount: rollup.findingCount,
        leadsCount: rollup.leadsCount,
      }
    }),
  }
}
