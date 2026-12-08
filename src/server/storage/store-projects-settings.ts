/**
 * `ProjectsRepository` layer: project create/update, lab configuration, and sandbox write allowlist.
 */
import { randomUUID } from 'node:crypto'
import { eq } from 'drizzle-orm'
import type { z } from 'zod'
import {
  assetOriginForEnvironment,
  isLocalLabEnvEnabled,
  maxProjectSeeds,
  shortText,
} from '../../domain.ts'
import type { ApprovedEndpointPattern, LabConfig, newProject } from '../../domain.ts'
import { redact } from '../redact.ts'
import * as tables from './schema.ts'
import { ProjectsRepositoryCore } from './store-projects-core.ts'

export abstract class ProjectsRepositorySettings extends ProjectsRepositoryCore {
  createProject(input: z.output<typeof newProject>) {
    return this.session.operate(input, () => {
      const environment = input.environment ?? 'public'
      const originValidator = assetOriginForEnvironment(environment)
      const validatedSeeds = [...new Set(input.seeds.map(seed => originValidator.parse(seed)))]
      const labConfig =
        environment === 'local-lab' && input.labConfig
          ? (input.labConfig.enabled || input.labConfig.iastEnabled) && !isLocalLabEnvEnabled()
            ? (() => {
                throw new Error('Enabling local-lab execution requires KOVO_ALLOW_LOCAL_LAB=1.')
              })()
            : input.labConfig
          : input.labConfig?.enabled || input.labConfig?.iastEnabled
            ? (() => {
                throw new Error(
                  'Local-lab execution and IAST telemetry are forbidden on public projects.',
                )
              })()
            : null
      const project = this.session.db
        .insert(tables.projects)
        .values({
          id: randomUUID(),
          workspaceId: this.session.workspace.id,
          tenantId: this.session.tenantId ?? 'default',
          name: redact(input.name),
          environment,
          seeds: validatedSeeds,
          defaultScope: validatedSeeds,
          labConfig,
          sandboxWriteAllowlist: (input.sandboxWriteAllowlist ?? []).map(
            ({ source, scopeRevision, createdAt, ...pattern }): ApprovedEndpointPattern => ({
              ...pattern,
              ...(source !== undefined ? { source } : {}),
              ...(scopeRevision !== undefined ? { scopeRevision } : {}),
              ...(createdAt !== undefined ? { createdAt } : {}),
            }),
          ),
          createdAt: Date.now(),
        })
        .returning()
        .get()
      const includeSubdomains = environment === 'public' && Boolean(input.includeSubdomains)
      this.session.db
        .insert(tables.projectAssets)
        .values(
          project.seeds.map(origin => ({
            id: randomUUID(),
            projectId: project.id,
            origin,
            source: 'Project seed',
            thirdParty: false,
            includeSubdomains,
          })),
        )
        .run()
      this.session.event(null, 'project.created', 'Project created.', {
        projectId: project.id,
        environment: project.environment,
      })
      return { id: project.id }
    })
  }

  updateProject(input: {
    requestId: string
    projectId: string
    name?: string
    environment?: 'public' | 'local-lab'
    seeds?: string[]
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const nextName = input.name !== undefined ? redact(shortText.parse(input.name)) : project.name
      const nextEnvironment = input.environment ?? project.environment
      const rawSeeds = input.seeds ?? project.seeds
      if (rawSeeds.length === 0 || rawSeeds.length > maxProjectSeeds) {
        throw new Error(`Project must have between 1 and ${maxProjectSeeds} seed origins.`)
      }
      const originValidator = assetOriginForEnvironment(nextEnvironment)
      const nextSeeds = [...new Set(rawSeeds.map(seed => originValidator.parse(seed)))]
      const prevSeeds = new Set(project.seeds)
      const nextSeedSet = new Set(nextSeeds)
      const removedSeeds = new Set(project.seeds.filter(seed => !nextSeedSet.has(seed)))
      const addedSeeds = nextSeeds.filter(seed => !prevSeeds.has(seed))

      const nextDefaultScope = [
        ...project.defaultScope.filter(origin => !removedSeeds.has(origin)),
        ...addedSeeds.filter(origin => !project.defaultScope.includes(origin)),
      ]
      const nextLabConfig = nextEnvironment === 'local-lab' ? project.labConfig : null

      this.session.db
        .update(tables.projects)
        .set({
          name: nextName,
          environment: nextEnvironment,
          seeds: nextSeeds,
          defaultScope: nextDefaultScope,
          labConfig: nextLabConfig,
        })
        .where(eq(tables.projects.id, project.id))
        .run()

      if (addedSeeds.length > 0) {
        this.session.db
          .insert(tables.projectAssets)
          .values(
            addedSeeds.map(origin => ({
              id: randomUUID(),
              projectId: project.id,
              origin,
              source: 'Project seed',
              thirdParty: false,
              includeSubdomains: false,
            })),
          )
          .onConflictDoNothing()
          .run()
      }

      this.session.event(null, 'project.updated', `Updated project ${nextName}.`, {
        projectId: project.id,
        name: nextName,
        environment: nextEnvironment,
        seedsCount: nextSeeds.length,
      })
      return {
        id: project.id,
        name: nextName,
        environment: nextEnvironment,
        seeds: nextSeeds,
        defaultScope: nextDefaultScope,
      }
    })
  }

  updateProjectLabConfig(input: {
    requestId: string
    projectId: string
    labConfig: LabConfig | null
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      if (input.labConfig?.enabled || input.labConfig?.iastEnabled) {
        if (project.environment !== 'local-lab') {
          throw new Error(
            'Local-lab app execution and IAST telemetry are forbidden on public projects.',
          )
        }
        if (!isLocalLabEnvEnabled()) {
          throw new Error(
            'Local-lab app execution and IAST telemetry require KOVO_ALLOW_LOCAL_LAB=1 on the server.',
          )
        }
      }
      const nextConfig = project.environment === 'local-lab' ? input.labConfig : null
      this.session.db
        .update(tables.projects)
        .set({ labConfig: nextConfig })
        .where(eq(tables.projects.id, project.id))
        .run()
      this.session.event(null, 'project.lab_config_updated', 'Project lab configuration updated.', {
        projectId: project.id,
        enabled: Boolean(nextConfig?.enabled),
      })
      return { id: project.id, labConfig: nextConfig }
    })
  }

  updateProjectSandboxWriteAllowlist(input: {
    requestId: string
    projectId: string
    sandboxWriteAllowlist: ApprovedEndpointPattern[]
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const originValidator = assetOriginForEnvironment(project.environment)
      const validated: ApprovedEndpointPattern[] = []
      for (const entry of input.sandboxWriteAllowlist) {
        const origin = originValidator.parse(entry.origin)
        const method = entry.method.trim().toUpperCase()
        const pathPattern = entry.pathPattern.trim()
        if (!pathPattern.startsWith('/')) {
          throw new Error('Allowlist path pattern must start with "/".')
        }
        validated.push({
          origin,
          method,
          pathPattern,
          ...(entry.scopeRevision !== undefined ? { scopeRevision: entry.scopeRevision } : {}),
          createdAt: entry.createdAt ?? Date.now(),
        })
      }
      this.session.db
        .update(tables.projects)
        .set({ sandboxWriteAllowlist: validated })
        .where(eq(tables.projects.id, project.id))
        .run()
      this.session.event(
        null,
        'project.sandbox_allowlist_updated',
        'Project sandbox write allowlist updated.',
        {
          projectId: project.id,
          count: validated.length,
        },
      )
      return { id: project.id, sandboxWriteAllowlist: validated }
    })
  }
}
