/**
 * `ProjectsRepository` layer: single project-asset (inventory host) add/scope/edit/clear/delete and
 * the `saveCandidate` upsert used by discovery and DNS import.
 */
import { randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import { assetOriginForEnvironment, shortText } from '../../domain.ts'
import type { Candidate, projectAsset } from '../../domain.ts'
import { redact } from '../redact.ts'
import * as tables from './schema.ts'
import {
  isDiscoveryClassifiedAsset,
  operatorClassifiedSource,
} from './store-projects-classification.ts'
import { ProjectsRepositorySettings } from './store-projects-settings.ts'

export abstract class ProjectsRepositoryAssets extends ProjectsRepositorySettings {
  addProjectAsset(input: z.output<typeof projectAsset>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const origin = assetOriginForEnvironment(project.environment).parse(input.origin)
      const includeSubdomains =
        project.environment === 'public' && !input.thirdParty && Boolean(input.includeSubdomains)
      const { prepared, ...candidateInput } = input
      const candidate = this.saveCandidate(project.id, {
        ...candidateInput,
        origin,
        includeSubdomains,
        prepared: prepared ?? null,
      })
      // `addProjectAsset` is the operator's explicit Inventory → Add host action (discovery and
      // DNS import go through `saveCandidate` directly), so a first-party host the operator typed
      // in is approved into the project default scope — matching project seeds (createProject /
      // updateProject). Third-party hosts stay under Needs approval until explicitly toggled.
      const approved = !candidate.thirdParty
      if (approved && !project.defaultScope.includes(candidate.origin)) {
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: [...project.defaultScope, candidate.origin] })
          .where(eq(tables.projects.id, project.id))
          .run()
        this.session.event(
          null,
          'inventory.asset_scope_updated',
          `Approved manually added host ${candidate.origin}.`,
          {
            projectId: project.id,
            assetId: candidate.id,
            origin: candidate.origin,
            thirdParty: candidate.thirdParty,
            includeSubdomains: Boolean(candidate.includeSubdomains),
            approvedInDefaultScope: true,
          },
        )
      }
      return { id: candidate.id, approvedInDefaultScope: approved }
    })
  }

  updateProjectAssetScope(input: {
    requestId: string
    projectId: string
    assetId: string
    includeSubdomains?: boolean
    approveInDefaultScope?: boolean
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.session.db
        .select()
        .from(tables.projectAssets)
        .where(
          and(
            eq(tables.projectAssets.projectId, project.id),
            eq(tables.projectAssets.id, input.assetId),
          ),
        )
        .get()
      if (!asset) throw new Error('Project asset not found.')

      let nextIncludeSubdomains = Boolean(asset.includeSubdomains)
      if (input.includeSubdomains !== undefined) {
        nextIncludeSubdomains =
          project.environment === 'public' && !asset.thirdParty && Boolean(input.includeSubdomains)
        this.session.db
          .update(tables.projectAssets)
          .set({ includeSubdomains: nextIncludeSubdomains })
          .where(eq(tables.projectAssets.id, asset.id))
          .run()
      }

      let nextDefaultScope = [...project.defaultScope]
      if (input.approveInDefaultScope !== undefined) {
        if (input.approveInDefaultScope) {
          if (!nextDefaultScope.includes(asset.origin)) nextDefaultScope.push(asset.origin)
        } else {
          nextDefaultScope = nextDefaultScope.filter(origin => origin !== asset.origin)
        }
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: nextDefaultScope })
          .where(eq(tables.projects.id, project.id))
          .run()
      }

      this.session.event(
        null,
        'inventory.asset_scope_updated',
        `Updated scope settings for ${asset.origin}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
          thirdParty: asset.thirdParty,
          includeSubdomains: nextIncludeSubdomains,
          approvedInDefaultScope: nextDefaultScope.includes(asset.origin),
        },
      )
      return {
        id: asset.id,
        includeSubdomains: nextIncludeSubdomains,
        approvedInDefaultScope: nextDefaultScope.includes(asset.origin),
      }
    })
  }

  updateProjectAsset(input: {
    requestId: string
    projectId: string
    assetId: string
    origin?: string
    source?: string
    thirdParty?: boolean
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.session.db
        .select()
        .from(tables.projectAssets)
        .where(
          and(
            eq(tables.projectAssets.projectId, project.id),
            eq(tables.projectAssets.id, input.assetId),
          ),
        )
        .get()
      if (!asset) throw new Error('Project asset not found.')

      const nextOrigin =
        input.origin !== undefined && input.origin.trim() !== asset.origin
          ? assetOriginForEnvironment(project.environment).parse(input.origin)
          : asset.origin
      if (nextOrigin !== asset.origin) {
        const collision = this.session.db
          .select({ id: tables.projectAssets.id })
          .from(tables.projectAssets)
          .where(
            and(
              eq(tables.projectAssets.projectId, project.id),
              eq(tables.projectAssets.origin, nextOrigin),
            ),
          )
          .get()
        if (collision && collision.id !== asset.id) {
          throw new Error('A host with that origin already exists in this project.')
        }
      }

      const editedSource =
        input.source !== undefined ? redact(shortText.parse(input.source)) : asset.source
      // An explicit operator classification pins the row: discovery reconciliation
      // (`reconcileAssetClassification`) must never flip it back.
      const nextSource =
        input.thirdParty !== undefined &&
        isDiscoveryClassifiedAsset({ source: editedSource, dnsSource: asset.dnsSource })
          ? operatorClassifiedSource(editedSource)
          : editedSource
      const nextThirdParty =
        input.thirdParty !== undefined ? Boolean(input.thirdParty) : asset.thirdParty
      const nextIncludeSubdomains =
        project.environment === 'public' && !nextThirdParty && Boolean(asset.includeSubdomains)
      const nextAccessPolicy =
        asset.accessPolicy && nextOrigin !== asset.origin
          ? { ...asset.accessPolicy, origin: nextOrigin }
          : asset.accessPolicy

      this.session.db
        .update(tables.projectAssets)
        .set({
          origin: nextOrigin,
          source: nextSource,
          thirdParty: nextThirdParty,
          includeSubdomains: nextIncludeSubdomains,
          ...(nextAccessPolicy !== undefined ? { accessPolicy: nextAccessPolicy } : {}),
        })
        .where(eq(tables.projectAssets.id, asset.id))
        .run()

      if (nextOrigin !== asset.origin) {
        const nextDefaultScope = [
          ...new Set(project.defaultScope.map(o => (o === asset.origin ? nextOrigin : o))),
        ]
        const nextSeeds = [
          ...new Set(project.seeds.map(o => (o === asset.origin ? nextOrigin : o))),
        ]
        if (
          nextDefaultScope.length !== project.defaultScope.length ||
          nextSeeds.length !== project.seeds.length ||
          nextDefaultScope.some((o, i) => o !== project.defaultScope[i]) ||
          nextSeeds.some((o, i) => o !== project.seeds[i])
        ) {
          this.session.db
            .update(tables.projects)
            .set({ defaultScope: nextDefaultScope, seeds: nextSeeds })
            .where(eq(tables.projects.id, project.id))
            .run()
        }
      }

      this.session.event(null, 'inventory.asset_updated', `Updated host ${nextOrigin}.`, {
        projectId: project.id,
        assetId: asset.id,
        origin: nextOrigin,
        source: nextSource,
        thirdParty: nextThirdParty,
        includeSubdomains: nextIncludeSubdomains,
      })
      return {
        id: asset.id,
        origin: nextOrigin,
        source: nextSource,
        thirdParty: nextThirdParty,
        includeSubdomains: nextIncludeSubdomains,
      }
    })
  }

  clearProjectAssetAccessPolicy(input: { requestId: string; projectId: string; assetId: string }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.session.db
        .select()
        .from(tables.projectAssets)
        .where(
          and(
            eq(tables.projectAssets.projectId, project.id),
            eq(tables.projectAssets.id, input.assetId),
          ),
        )
        .get()
      if (!asset) throw new Error('Project asset not found.')

      this.session.db
        .update(tables.projectAssets)
        .set({ accessPolicy: null })
        .where(eq(tables.projectAssets.id, asset.id))
        .run()
      this.session.event(
        null,
        'inventory.access_policy_cleared',
        `Cleared access policy for ${asset.origin}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
        },
      )
      return { id: asset.id, origin: asset.origin, cleared: asset.accessPolicy !== null }
    })
  }

  deleteProjectAsset(input: { requestId: string; projectId: string; assetId: string }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.session.db
        .select()
        .from(tables.projectAssets)
        .where(
          and(
            eq(tables.projectAssets.projectId, project.id),
            eq(tables.projectAssets.id, input.assetId),
          ),
        )
        .get()
      if (!asset) throw new Error('Project asset not found.')

      this.session.db
        .delete(tables.projectAssets)
        .where(eq(tables.projectAssets.id, asset.id))
        .run()
      const nextDefaultScope = project.defaultScope.filter(origin => origin !== asset.origin)
      const nextSeeds = project.seeds.filter(origin => origin !== asset.origin)
      if (
        nextDefaultScope.length !== project.defaultScope.length ||
        nextSeeds.length !== project.seeds.length
      ) {
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: nextDefaultScope, seeds: nextSeeds })
          .where(eq(tables.projects.id, project.id))
          .run()
      }
      this.session.event(
        null,
        'inventory.asset_deleted',
        `Removed host ${asset.origin} from project inventory.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
        },
      )
      return { id: asset.id, origin: asset.origin }
    })
  }

  saveCandidate(projectId: string, input: Omit<Candidate, 'id'>, replace = true) {
    const candidate = {
      id: randomUUID(),
      projectId,
      origin: input.origin,
      source: redact(input.source),
      thirdParty: input.thirdParty,
      includeSubdomains: !input.thirdParty && Boolean(input.includeSubdomains),
      prepared: input.prepared ?? null,
      dnsSource: input.dnsSource ?? null,
    }
    const insert = this.session.db.insert(tables.projectAssets).values(candidate)
    if (replace)
      return insert
        .onConflictDoUpdate({
          target: [tables.projectAssets.projectId, tables.projectAssets.origin],
          set: {
            source: candidate.source,
            thirdParty: candidate.thirdParty,
            ...(input.includeSubdomains === undefined
              ? {}
              : { includeSubdomains: candidate.includeSubdomains }),
            ...(input.prepared === undefined ? {} : { prepared: input.prepared }),
            ...(input.dnsSource === undefined ? {} : { dnsSource: input.dnsSource }),
          },
        })
        .returning()
        .get()
    insert.onConflictDoNothing().run()
    return this.session.db
      .select()
      .from(tables.projectAssets)
      .where(
        and(
          eq(tables.projectAssets.projectId, projectId),
          eq(tables.projectAssets.origin, input.origin),
        ),
      )
      .get()!
  }
}
