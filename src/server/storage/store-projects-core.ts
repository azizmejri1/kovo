/**
 * Root of the `ProjectsRepository` class chain: shared `DbSession` handle, project lookup,
 * workspace listing/rename, project API specs (with redaction), `projectDetail`, and tenant scoping.
 *
 * Strictly depends only on `store-session.ts` within storage.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, inArray } from 'drizzle-orm'
import type { z } from 'zod'
import { shortText } from '../../domain.ts'
import type { importProjectSpec } from '../../domain.ts'
import { operatorConfirmedFindingPredicateSql } from '../core/dedup/finding-codec.ts'
import { redact } from '../redact.ts'
import { deriveRunActivity } from '../run-status.ts'
import * as tables from './schema.ts'
import {
  TenantIsolationError,
  normalizeTenantId,
  toSpecSummary,
  type DbSession,
  type Project,
  type ProjectSpec,
  type ProjectSpecSummary,
} from './store-session.ts'

const YAML_SPEC_PATH_KEY_LINE_RE = /^(\s*["']?\/[A-Za-z0-9_/{}:.#-]+["']?\s*:)([\s\S]*)$/

function redactJsonSpecValues(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') return redact(value)
  if (depth >= 64 || value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(item => redactJsonSpecValues(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    out[key] = redactJsonSpecValues(entry, depth + 1)
  }
  return out
}

function redactNonJsonSpecContent(content: string): string {
  const lines = content.split('\n')
  const out: string[] = []
  let plainChunk: string[] = []
  const flushPlain = () => {
    if (!plainChunk.length) return
    out.push(redact(plainChunk.join('\n')))
    plainChunk = []
  }
  for (const line of lines) {
    const match = YAML_SPEC_PATH_KEY_LINE_RE.exec(line)
    if (!match) {
      plainChunk.push(line)
      continue
    }
    flushPlain()
    const rest = match[2] ?? ''
    out.push(rest.trim() ? `${match[1]!}${redact(rest)}` : line)
  }
  flushPlain()
  return out.join('\n')
}

function redactProjectSpecContent(content: string): string {
  const trimmed = content.trimStart()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown
    let validJson = false
    try {
      parsed = JSON.parse(content)
      validJson = true
    } catch {
      validJson = false
    }
    if (validJson) {
      const sanitized = redactJsonSpecValues(parsed)
      return content.includes('\n') ? JSON.stringify(sanitized, null, 2) : JSON.stringify(sanitized)
    }
  }
  return redactNonJsonSpecContent(content)
}

export abstract class ProjectsRepositoryCore {
  protected readonly session: DbSession

  constructor(session: DbSession) {
    this.session = session
  }

  project(projectId: string): Project {
    return this.session.requireProject(projectId)
  }

  listWorkspace() {
    const where = this.session.tenantId
      ? and(
          eq(tables.projects.workspaceId, this.session.workspace.id),
          eq(tables.projects.tenantId, this.session.tenantId),
        )
      : eq(tables.projects.workspaceId, this.session.workspace.id)
    return {
      workspace: { id: this.session.workspace.id, name: this.session.workspace.name },
      projects: this.session.db
        .select()
        .from(tables.projects)
        .where(where)
        .orderBy(desc(tables.projects.createdAt))
        .all(),
    }
  }

  updateWorkspaceName(input: { requestId: string; workspaceId?: string; name: string }) {
    return this.session.operate(input, () => {
      if (input.workspaceId && input.workspaceId !== this.session.workspace.id) {
        throw new Error('Workspace not found.')
      }
      const cleanName = redact(shortText.parse(input.name))
      this.session.db
        .update(tables.workspaces)
        .set({ name: cleanName })
        .where(eq(tables.workspaces.id, this.session.workspace.id))
        .run()
      this.session.workspace.name = cleanName
      this.session.event(null, 'workspace.renamed', `Renamed workspace to ${cleanName}.`, {
        workspaceId: this.session.workspace.id,
        name: cleanName,
      })
      return { id: this.session.workspace.id, name: cleanName }
    })
  }

  listProjectSpecs(projectId: string): ProjectSpecSummary[] {
    this.project(projectId)
    return this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(eq(tables.projectSpecs.projectId, projectId))
      .orderBy(desc(tables.projectSpecs.createdAt))
      .all()
      .map(toSpecSummary)
  }

  listProjectSpecsFull(projectId: string): ProjectSpec[] {
    this.project(projectId)
    return this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(eq(tables.projectSpecs.projectId, projectId))
      .orderBy(desc(tables.projectSpecs.createdAt))
      .all()
  }

  getProjectSpec(projectId: string, specId: string): ProjectSpec {
    this.project(projectId)
    const spec = this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(and(eq(tables.projectSpecs.projectId, projectId), eq(tables.projectSpecs.id, specId)))
      .get()
    if (!spec) throw new Error('Project spec not found.')
    return spec
  }

  importProjectSpec(input: z.output<typeof importProjectSpec>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const spec = this.upsertProjectSpecRaw(project.id, {
        name: input.name,
        kind: input.kind,
        origin: input.origin ?? null,
        content: input.content,
      })
      return { id: spec.id, name: spec.name, kind: spec.kind }
    })
  }

  upsertProjectSpecRaw(
    projectId: string,
    input: {
      name: string
      kind: ProjectSpec['kind']
      origin?: string | null
      content: string
    },
  ): ProjectSpec {
    this.project(projectId)
    const cleanName = redact(input.name)
    const cleanContent = redactProjectSpecContent(input.content)
    const existing = this.session.db
      .select()
      .from(tables.projectSpecs)
      .where(
        and(eq(tables.projectSpecs.projectId, projectId), eq(tables.projectSpecs.name, cleanName)),
      )
      .get()
    if (existing) {
      const updated = this.session.db
        .update(tables.projectSpecs)
        .set({
          kind: input.kind,
          origin: input.origin ?? null,
          content: cleanContent,
          createdAt: Date.now(),
        })
        .where(eq(tables.projectSpecs.id, existing.id))
        .returning()
        .get()!
      this.session.event(null, 'spec.updated', `Updated project spec ${cleanName}.`, {
        projectId,
        specId: updated.id,
        kind: updated.kind,
      })
      return updated
    }
    const created = this.session.db
      .insert(tables.projectSpecs)
      .values({
        id: randomUUID(),
        projectId,
        name: cleanName,
        kind: input.kind,
        origin: input.origin ?? null,
        content: cleanContent,
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(null, 'spec.imported', `Imported project spec ${cleanName}.`, {
      projectId,
      specId: created.id,
      kind: created.kind,
    })
    return created
  }

  /** Delete repo-derived specs (`<namePrefix>*`) for a project, keeping `keepNames`. Returns the removed count. */
  purgeProjectSpecsByPrefix(
    projectId: string,
    namePrefix: string,
    keepNames?: ReadonlySet<string>,
  ): number {
    const ids = this.listProjectSpecs(projectId)
      .filter(spec => spec.name.startsWith(namePrefix) && !keepNames?.has(spec.name))
      .map(spec => spec.id)
    if (!ids.length) return 0
    this.session.db
      .delete(tables.projectSpecs)
      .where(
        and(eq(tables.projectSpecs.projectId, projectId), inArray(tables.projectSpecs.id, ids)),
      )
      .run()
    return ids.length
  }

  deleteProjectSpec(input: { requestId: string; projectId: string; specId: string }) {
    return this.session.operate(input, () => {
      this.project(input.projectId)
      const existing = this.getProjectSpec(input.projectId, input.specId)
      this.session.db
        .delete(tables.projectSpecs)
        .where(eq(tables.projectSpecs.id, existing.id))
        .run()
      this.session.event(null, 'spec.deleted', `Removed project spec ${existing.name}.`, {
        projectId: input.projectId,
        specId: existing.id,
      })
      return { id: existing.id }
    })
  }

  projectDetail(projectId: string) {
    const project = this.project(projectId)
    const runRows = this.session.db
      .select({
        id: tables.runs.id,
        goal: tables.runs.goal,
        status: tables.runs.status,
        phase: tables.runs.phase,
        capabilityTier: tables.runs.capabilityTier,
        approvalPolicy: tables.runs.approvalPolicy,
        allowWebSearch: tables.runs.allowWebSearch,
        spentUsd: tables.runs.spentUsd,
        spentRequests: tables.runs.spentRequests,
        turnsUsed: tables.runs.turnsUsed,
        createdAt: tables.runs.createdAt,
      })
      .from(tables.runs)
      .where(eq(tables.runs.projectId, projectId))
      .orderBy(desc(tables.runs.createdAt))
      .all()
    const opConfirmedSql = operatorConfirmedFindingPredicateSql('f')
    const findingCountRows = this.session.client
      .prepare(`
      SELECT r.id AS runId,
        (SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.superseded_by_finding_id IS NULL) AS findingCount,
        (SELECT count(*) FROM findings f WHERE f.run_id = r.id AND ${opConfirmedSql}) AS confirmedCount,
        (SELECT count(*) FROM assignments a WHERE a.run_id = r.id AND a.status = 'running') AS runningAssignments,
        (SELECT count(*) FROM assignments a WHERE a.run_id = r.id AND a.status = 'waiting_approval') AS parkedApprovals,
        (SELECT count(*) FROM approval_requests ar WHERE ar.run_id = r.id AND ar.status = 'pending') AS pendingApprovals,
        (SELECT count(*) FROM lab_containers lc WHERE lc.run_id = r.id AND lc.status = 'running') AS activeLabContainers
      FROM runs r
      WHERE r.project_id = ? AND r.workspace_id = ?
    `)
      .all(projectId, this.session.workspace.id) as {
      runId: string
      findingCount: number
      confirmedCount: number
      runningAssignments: number
      parkedApprovals: number
      pendingApprovals: number
      activeLabContainers: number
    }[]
    const findingCounts = new Map(
      findingCountRows.map(r => [
        r.runId,
        {
          findingCount: Number(r.findingCount),
          confirmedCount: Number(r.confirmedCount),
          runningAssignments: Number(r.runningAssignments),
          parkedApprovals: Number(r.parkedApprovals),
          pendingApprovals: Number(r.pendingApprovals),
          activeLabContainers: Number(r.activeLabContainers),
        },
      ]),
    )
    return {
      project,
      assets: this.session.db
        .select()
        .from(tables.projectAssets)
        .where(eq(tables.projectAssets.projectId, projectId))
        .all(),
      personas: this.session.listProjectPersonas(projectId),
      specs: this.listProjectSpecs(projectId),
      runs: runRows.map(r => {
        const counts = findingCounts.get(r.id)
        const activity = deriveRunActivity({
          status: r.status,
          runningAssignments: counts?.runningAssignments ?? 0,
          parkedApprovalAssignments: counts?.parkedApprovals ?? 0,
          pendingApprovals: counts?.pendingApprovals ?? 0,
          runningLabContainers: counts?.activeLabContainers ?? 0,
        })
        return {
          ...r,
          allowWebSearch: r.allowWebSearch ?? true,
          findingCount: counts?.findingCount ?? 0,
          confirmedCount: counts?.confirmedCount ?? 0,
          activity,
          isActive: activity.hasLiveWork,
        }
      }),
    }
  }

  /** Assign a project (and its existing runs) to a tenant namespace atomically. */
  setProjectTenant(projectId: string, tenantId: string): void {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, projectId)
    }
    this.session.transaction(
      () => {
        this.project(projectId)
        this.session.client
          .prepare('UPDATE projects SET tenant_id = ? WHERE id = ? AND workspace_id = ?')
          .run(normalized, projectId, this.session.workspace.id)
        this.session.client
          .prepare('UPDATE runs SET tenant_id = ? WHERE project_id = ? AND workspace_id = ?')
          .run(normalized, projectId, this.session.workspace.id)
      },
      { behavior: 'immediate' },
    )
  }

  getProjectTenant(projectId: string): string {
    const row = this.session.client
      .prepare('SELECT tenant_id FROM projects WHERE id = ? AND workspace_id = ?')
      .get(projectId, this.session.workspace.id) as { tenant_id: string } | undefined
    if (!row) throw new Error(`Unknown project ${projectId}`)
    const owner = row.tenant_id || 'default'
    if (this.session.tenantId && owner !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, owner, projectId)
    }
    return owner
  }

  /** List projects strictly belonging to `tenantId` (zero cross-tenant visibility). */
  listProjectsForTenant(tenantId: string): Project[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'projects')
    }
    const rows = this.session.client
      .prepare(
        'SELECT id FROM projects WHERE workspace_id = ? AND tenant_id = ? ORDER BY created_at DESC',
      )
      .all(this.session.workspace.id, normalized) as Array<{ id: string }>
    return rows.map(r => this.project(r.id))
  }
}
