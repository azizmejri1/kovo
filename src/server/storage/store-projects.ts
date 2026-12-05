/**
 * Domain repository for projects, project assets, API specs, personas summary rollups,
 * `workspaceSummary`, project tenant scoping, and cascade-aware `deleteProject` + disk cleanup.
 *
 * Strictly depends only on `store-session.ts` (never imports `store.ts`, `store-runs.ts`, or
 * `store-findings.ts`). Backward-compatible facade over the `store-projects-*.ts` class chain
 * (core -> settings -> assets -> inventory -> `ProjectsRepository`).
 */
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { and, eq } from 'drizzle-orm'
import { operatorConfirmedFindingPredicateSql } from '../core/dedup/finding-codec.ts'
import { deletePersonaCredentialFiles } from '../core/ports/storage-upward.ts'
import * as tables from './schema.ts'
import {
  TenantIsolationError,
  isSafePathSegment,
  resolvePageLimit,
  type WorkspaceProjectLatestRun,
  type WorkspaceRecentRunSummary,
  type WorkspaceSummary,
} from './store-session.ts'
import { ProjectsRepositoryInventory } from './store-projects-inventory.ts'

export {
  OPERATOR_CLASSIFIED_SOURCE_PREFIX,
  isDiscoveryClassifiedAsset,
  type AssetClassificationInput,
  type AssetReclassificationResult,
} from './store-projects-classification.ts'

export class ProjectsRepository extends ProjectsRepositoryInventory {
  /** Typed workspace dashboard summary (projects with run/host/latest-run rollups + recent runs). */
  workspaceSummary(recentLimit = 15): WorkspaceSummary {
    const workspaceList = this.listWorkspace()
    const workspaceId = workspaceList.workspace.id
    const safeRecentLimit = resolvePageLimit(recentLimit, 15)
    const tenantId = this.session.tenantId

    const runCountRows = tenantId
      ? (this.session.client.prepare(`
          select r.project_id as projectId, count(*) as runCount
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
            and COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
          group by r.project_id
        `).all(workspaceId, tenantId) as { projectId: string; runCount: number }[])
      : (this.session.client.prepare(`
          select project_id as projectId, count(*) as runCount
          from runs
          where workspace_id = ?
          group by project_id
        `).all(workspaceId) as { projectId: string; runCount: number }[])
    const runCounts = new Map(runCountRows.map(r => [r.projectId, Number(r.runCount)]))

    const hostCountRows = tenantId
      ? (this.session.client.prepare(`
          select a.project_id as projectId, count(*) as hostCount
          from project_assets a
          join projects p on p.id = a.project_id
          where p.workspace_id = ? and p.tenant_id = ?
          group by a.project_id
        `).all(workspaceId, tenantId) as { projectId: string; hostCount: number }[])
      : (this.session.client.prepare(`
          select a.project_id as projectId, count(*) as hostCount
          from project_assets a
          join projects p on p.id = a.project_id
          where p.workspace_id = ?
          group by a.project_id
        `).all(workspaceId) as { projectId: string; hostCount: number }[])
    const hostCounts = new Map(hostCountRows.map(r => [r.projectId, Number(r.hostCount)]))

    const opConfirmedSql = operatorConfirmedFindingPredicateSql('f')
    const latestRunRows = tenantId
      ? (this.session.client.prepare(`
          select r.id as id, r.project_id as projectId, r.goal as goal, r.status as status, r.phase as phase,
            r.created_at as startedAt,
            (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findingCount
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
            and COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
            and r.id = (
              select r2.id from runs r2
              where r2.project_id = r.project_id and r2.workspace_id = r.workspace_id
                and COALESCE(NULLIF(r2.tenant_id, 'default'), p.tenant_id, 'default') = ?
              order by r2.created_at desc, r2.rowid desc
              limit 1
            )
        `).all(workspaceId, tenantId, tenantId) as unknown as (WorkspaceProjectLatestRun & { projectId: string })[])
      : (this.session.client.prepare(`
          select r.id as id, r.project_id as projectId, r.goal as goal, r.status as status, r.phase as phase,
            r.created_at as startedAt,
            (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findingCount
          from runs r
          where r.workspace_id = ?
            and r.id = (
              select r2.id from runs r2
              where r2.project_id = r.project_id and r2.workspace_id = r.workspace_id
              order by r2.created_at desc, r2.rowid desc
              limit 1
            )
        `).all(workspaceId) as unknown as (WorkspaceProjectLatestRun & { projectId: string })[])
    const latestRuns = new Map<string, WorkspaceProjectLatestRun>(latestRunRows.map(r => [r.projectId, {
      id: r.id,
      goal: r.goal,
      status: r.status,
      phase: r.phase,
      startedAt: Number(r.startedAt),
      confirmedCount: Number(r.confirmedCount),
      findingCount: Number(r.findingCount),
    }]))

    const recentRunRows = tenantId
      ? (this.session.client.prepare(`
          select r.id as id, r.project_id as projectId, p.name as projectName, r.goal as goal,
            r.status as status, r.phase as phase, r.created_at as startedAt,
            (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findings
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
            and COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
          order by r.created_at desc, r.rowid desc
          limit ?
        `).all(workspaceId, tenantId, safeRecentLimit) as unknown as WorkspaceRecentRunSummary[])
      : (this.session.client.prepare(`
          select r.id as id, r.project_id as projectId, p.name as projectName, r.goal as goal,
            r.status as status, r.phase as phase, r.created_at as startedAt,
            (select count(*) from findings f where f.run_id = r.id and ${opConfirmedSql}) as confirmedCount,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findings
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
          order by r.created_at desc, r.rowid desc
          limit ?
        `).all(workspaceId, safeRecentLimit) as unknown as WorkspaceRecentRunSummary[])

    return {
      workspace: workspaceList.workspace,
      projects: workspaceList.projects.map(project => ({
        ...project,
        runCount: runCounts.get(project.id) ?? 0,
        hostCount: hostCounts.get(project.id) ?? project.seeds.length,
        latestRun: latestRuns.get(project.id) ?? null,
      })),
      recentRuns: recentRunRows.map(r => ({
        ...r,
        startedAt: Number(r.startedAt),
        confirmedCount: Number(r.confirmedCount),
        findings: Number(r.findings),
      })),
    }
  }

  /**
   * Delete a project, cascading all runs (and their child rows), specs, personas, assets,
   * on-disk run artifacts/sessions, local 0600 persona credentials, and synced repo cache dir.
   */
  deleteProject(projectId: string): { deleted: boolean; projectId: string; deletedRuns: number } {
    this.session.flushNow()
    const committed = this.session.transaction(() => {
      const existing = this.session.db.select({
        id: tables.projects.id,
        name: tables.projects.name,
        tenantId: tables.projects.tenantId,
      })
        .from(tables.projects)
        .where(and(eq(tables.projects.id, projectId), eq(tables.projects.workspaceId, this.session.workspace.id)))
        .get()
      if (!existing) return null
      const projectTenant = existing.tenantId || 'default'
      if (this.session.tenantId && projectTenant !== this.session.tenantId) {
        throw new TenantIsolationError(this.session.tenantId, projectTenant, projectId)
      }
      const runRows = this.session.db.select({ id: tables.runs.id })
        .from(tables.runs)
        .where(and(eq(tables.runs.projectId, projectId), eq(tables.runs.workspaceId, this.session.workspace.id)))
        .all()
      const personaRows = this.session.db.select({ credentialId: tables.personas.credentialId })
        .from(tables.personas)
        .where(and(eq(tables.personas.projectId, projectId), eq(tables.personas.workspaceId, this.session.workspace.id)))
        .all()

      let runCleanups: Array<{ runId: string; sessionIds: string[]; flatArtifactIds: string[]; tenantBlobFiles: string[] }>
      if (this.session.hasCascadeSchema()) {
        const pending = runRows.map(row => ({
          runId: row.id,
          runTenant: this.session.effectiveRunTenant(row.id) ?? projectTenant,
          ...this.session.collectRunCleanupFiles(row.id),
        }))
        this.session.client.prepare(`DELETE FROM projects WHERE id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
        runCleanups = pending.map(item => ({
          runId: item.runId,
          sessionIds: item.sessionIds,
          flatArtifactIds: this.session.filterUnreferencedFlatArtifacts(item.artifactIds),
          tenantBlobFiles: this.session.filterUnreferencedTenantBlobs(item.runTenant, item.artifactIds),
        }))
      } else {
        runCleanups = []
        for (const row of runRows) {
          const files = this.session.deleteRunRowsInTx(row.id, false)
          runCleanups.push({ runId: row.id, ...files })
        }
        this.session.client.prepare(`DELETE FROM retest_runs WHERE project_id = ?`).run(projectId)
        this.session.client.prepare(`DELETE FROM personas WHERE project_id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
        this.session.client.prepare(`DELETE FROM project_specs WHERE project_id = ?`).run(projectId)
        this.session.client.prepare(`DELETE FROM project_assets WHERE project_id = ?`).run(projectId)
        this.session.client.prepare(`DELETE FROM projects WHERE id = ? AND workspace_id = ?`).run(projectId, this.session.workspace.id)
      }
      this.session.event(null, 'project.deleted', `Deleted project ${existing.name}.`, {
        projectId,
        projectName: existing.name,
        deletedRuns: runRows.length,
      })
      return {
        runCleanups,
        credentialIds: personaRows.map(p => p.credentialId),
        deletedRuns: runRows.length,
      }
    }, { behavior: 'immediate' })
    if (!committed) return { deleted: false, projectId, deletedRuns: 0 }

    for (const cleanup of committed.runCleanups) {
      this.session.cleanupRunFilesOnDisk(cleanup.runId, cleanup.sessionIds, cleanup.flatArtifactIds, cleanup.tenantBlobFiles)
    }
    deletePersonaCredentialFiles(this.session.directory, committed.credentialIds)
    if (isSafePathSegment(projectId)) {
      try {
        rmSync(join(this.session.directory, 'repos', projectId), { recursive: true, force: true })
      } catch {
        // Best-effort repo cache cleanup.
      }
    }
    return { deleted: true, projectId, deletedRuns: committed.deletedRuns }
  }
}
