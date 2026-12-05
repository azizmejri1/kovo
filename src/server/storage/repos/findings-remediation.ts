/**
 * Findings repository, layer 3 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * remediation and follow-up records — patch proposals + review, operator triage, retest runs, SAST
 * runs, surface probes, second-order canaries, lab telemetry, benchmark runs, and the BOLA follow-up
 * inventories (endpoint params, API dependencies, resource samples).
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq } from 'drizzle-orm'
import type {
  BenchmarkFunnel, CallerCompatibility, CodeLocation, DynamicRetestVerdict, FailureTaxonomyBucket, ParamLocation,
  PatchProposalStatus, SecondOrderCanaryStatus,
} from '../../../domain.ts'
import {
  FindingCodec, operatorSeverityOverrides, operatorTriageStatuses, type OperatorSeverityOverride,
  type OperatorTriage, type OperatorTriageStatus, type RawFindingRow, type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import { collectionPathFor, isOpaqueResourceId, type ResourceSampleRow } from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import type {
  ApiDependencyRow, BenchmarkRunRow, EndpointParamRow, LabTelemetryRow, PatchProposal, RetestRun, Run, SastRun,
  SecondOrderCanaryRow, SurfaceProbe,
} from '../store-session.ts'
import { FindingsMutationsRepository } from './findings-mutations.ts'

export interface TriageFindingInput {
  status?: OperatorTriageStatus
  severityOverride?: OperatorSeverityOverride | null
  notes?: string
}

export const patchProposalReviewStatuses = ['approved', 'rejected', 'pending'] as const

export type PatchProposalReviewStatus = typeof patchProposalReviewStatuses[number]

export interface PatchProposalReviewInput {
  status: PatchProposalReviewStatus
  reviewNotes?: string
}

const operatorTriageStatusSet = new Set<string>(operatorTriageStatuses)

const operatorSeverityOverrideSet = new Set<string>(operatorSeverityOverrides)

const patchProposalReviewStatusSet = new Set<string>(patchProposalReviewStatuses)

export abstract class FindingsRemediationRepository extends FindingsMutationsRepository {
  recordRetestRun(
    run: Run,
    findingId: string,
    replaySpecId: string,
    verdict: 'reproduced' | 'fixed' | 'inconclusive',
    summary: string,
    evidenceIds: string[],
    exchangeIds: string[],
  ): RetestRun {
    const row = this.session.db.insert(tables.retestRuns).values({
      id: randomUUID(),
      projectId: run.projectId,
      runId: run.id,
      findingId,
      replaySpecId,
      scopeRevision: run.scopeRevision,
      verdict,
      summary: redact(summary),
      evidenceIds: [...new Set(evidenceIds)],
      exchangeIds: [...new Set(exchangeIds)],
      createdAt: Date.now(),
    }).returning().get()
    this.session.event(run.id, 'retest.complete', `Verify Fix retest verdict: ${verdict}.`, { retestId: row.id, findingId, replaySpecId, verdict })
    return row
  }

  // --- v3 SAST Runs, Surface Probes, Patch Proposals, Open Proof Gaps ---

  recordSastRun(input: {
    runId: string
    assignmentId: string
    repo: string
    engine: string
    rawArtifactId?: string | null
    findingCount: number
    durationMs: number
  }): SastRun {
    const row = this.session.db.insert(tables.sastRuns).values({
      id: randomUUID(),
      runId: input.runId,
      assignmentId: input.assignmentId,
      repo: redact(input.repo.slice(0, 200)),
      engine: input.engine.slice(0, 64),
      rawArtifactId: input.rawArtifactId ?? null,
      findingCount: Math.max(0, Math.round(input.findingCount)),
      durationMs: Math.max(0, Math.round(input.durationMs)),
      createdAt: Date.now(),
    }).returning().get()
    this.session.event(input.runId, 'sast.run', `SAST (${row.engine}) on ${row.repo}: ${row.findingCount} findings (${row.durationMs}ms).`, {
      sastRunId: row.id,
      assignmentId: row.assignmentId,
      repo: row.repo,
      engine: row.engine,
      findingCount: row.findingCount,
      rawArtifactId: row.rawArtifactId,
    })
    return row
  }

  listSastRuns(runId: string): SastRun[] {
    return this.session.db.select().from(tables.sastRuns).where(eq(tables.sastRuns.runId, runId))
      .orderBy(desc(tables.sastRuns.createdAt)).all()
  }

  recordSurfaceProbe(input: {
    runId: string
    assignmentId: string
    scopeRevision: number
    origin: string
    probeKind: string
    requestsSent: number
    anomaliesFound: number
    baselineSignature?: string | null
  }): SurfaceProbe {
    const row = this.session.db.insert(tables.surfaceProbes).values({
      id: randomUUID(),
      runId: input.runId,
      assignmentId: input.assignmentId,
      scopeRevision: input.scopeRevision,
      origin: input.origin,
      probeKind: input.probeKind.slice(0, 64),
      requestsSent: Math.max(0, Math.round(input.requestsSent)),
      anomaliesFound: Math.max(0, Math.round(input.anomaliesFound)),
      baselineSignature: input.baselineSignature ? redact(input.baselineSignature.slice(0, 500)) : null,
      createdAt: Date.now(),
    }).returning().get()
    this.session.event(input.runId, 'surface.probe', `Surface probe (${row.probeKind}) on ${row.origin}: ${row.requestsSent} reqs, ${row.anomaliesFound} anomalies.`, {
      surfaceProbeId: row.id,
      assignmentId: row.assignmentId,
      origin: row.origin,
      probeKind: row.probeKind,
      requestsSent: row.requestsSent,
      anomaliesFound: row.anomaliesFound,
    })
    return row
  }

  listSurfaceProbes(runId: string): SurfaceProbe[] {
    return this.session.db.select().from(tables.surfaceProbes).where(eq(tables.surfaceProbes.runId, runId))
      .orderBy(desc(tables.surfaceProbes.createdAt)).all()
  }

  savePatchProposal(input: {
    id?: string
    runId: string
    findingId: string
    repo: string
    status: PatchProposalStatus
    callerCompatibility: CallerCompatibility
    diff: string
    codeLocations: CodeLocation[]
    reviewNotes: string
    dynamicRetestVerdict?: DynamicRetestVerdict
    labRevision?: string | null
    compositeVerdict?: string | null
    patchBrokeHopId?: string | null
    secrets?: readonly NamedSecret[]
  }): PatchProposal {
    this.assertTenantRun(input.runId)
    const secrets = input.secrets ?? []
    const cleanDiff = redact(input.diff, secrets)
    const cleanNotes = redact(input.reviewNotes, secrets)
    const cleanLocations = input.codeLocations.map(loc => ({
      ...loc,
      ...(loc.snippet ? { snippet: redact(loc.snippet, secrets) } : {}),
      ...(loc.label ? { label: redact(loc.label, secrets) } : {}),
    }))

    return this.session.transaction(() => {
      const now = Date.now()
      const existing = input.id
        ? this.session.db.select().from(tables.patchProposals).where(and(
            eq(tables.patchProposals.runId, input.runId), eq(tables.patchProposals.id, input.id),
          )).get()
        : undefined

      const saved = existing
        ? this.session.db.update(tables.patchProposals).set({
            status: input.status,
            callerCompatibility: input.callerCompatibility,
            diff: cleanDiff,
            codeLocations: cleanLocations,
            reviewNotes: cleanNotes,
            dynamicRetestVerdict: input.dynamicRetestVerdict ?? existing.dynamicRetestVerdict,
            updatedAt: now,
          }).where(eq(tables.patchProposals.id, existing.id)).returning().get()!
        : this.session.db.insert(tables.patchProposals).values({
            id: input.id ?? randomUUID(),
            runId: input.runId,
            findingId: input.findingId,
            repo: redact(input.repo.slice(0, 200)),
            status: input.status,
            callerCompatibility: input.callerCompatibility,
            diff: cleanDiff,
            codeLocations: cleanLocations,
            reviewNotes: cleanNotes,
            dynamicRetestVerdict: input.dynamicRetestVerdict ?? 'skipped',
            createdAt: now,
            updatedAt: now,
          }).returning().get()

      this.session.event(input.runId, 'patch.saved', `Patch proposal [${saved.status}] for finding ${saved.findingId} (${saved.callerCompatibility}).`, {
        patchId: saved.id,
        findingId: saved.findingId,
        repo: saved.repo,
        status: saved.status,
        callerCompatibility: saved.callerCompatibility,
        dynamicRetestVerdict: saved.dynamicRetestVerdict,
        ...(input.labRevision ? { labRevision: redact(input.labRevision, secrets) } : {}),
        ...(input.compositeVerdict ? { compositeVerdict: input.compositeVerdict } : {}),
        ...(input.patchBrokeHopId !== undefined ? { patchBrokeHopId: input.patchBrokeHopId ? redact(input.patchBrokeHopId, secrets) : null } : {}),
      })
      return saved
    }, { behavior: 'immediate' })
  }

  listPatchProposals(runId: string, findingId?: string): PatchProposal[] {
    this.assertTenantRun(runId)
    const where = findingId
      ? and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.findingId, findingId))
      : eq(tables.patchProposals.runId, runId)
    return this.session.db.select().from(tables.patchProposals).where(where)
      .orderBy(desc(tables.patchProposals.updatedAt)).all()
  }

  getPatchProposal(runId: string, patchId: string): PatchProposal {
    this.assertTenantRun(runId)
    const row = this.session.db.select().from(tables.patchProposals).where(and(
      eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.id, patchId),
    )).get()
    if (!row) throw new Error('Patch proposal not found.')
    return row
  }

  /**
   * Persist operator approval/rejection and review notes on a patch proposal.
   * Maps `'pending'` to the domain `'draft'` status so report/UI status labels stay consistent.
   */
  updatePatchProposalReview(
    proposalId: string,
    input: PatchProposalReviewInput,
    options: { runId?: string } = {},
  ): PatchProposal {
    if (!patchProposalReviewStatusSet.has(input.status)) {
      throw new Error(`Invalid patch proposal review status "${String(input.status)}".`)
    }
    return this.session.transaction(() => {
      if (options.runId) this.session.requireRun(options.runId)
      const where = options.runId
        ? and(eq(tables.patchProposals.runId, options.runId), eq(tables.patchProposals.id, proposalId))
        : eq(tables.patchProposals.id, proposalId)
      const existing = this.session.db.select().from(tables.patchProposals).where(where).get()
      if (!existing) throw new Error('Patch proposal not found.')
      this.session.requireRun(existing.runId)

      const nextStatus: PatchProposalStatus = input.status === 'pending' ? 'draft' : input.status
      const nextNotes = input.reviewNotes !== undefined
        ? redact(input.reviewNotes.trim().slice(0, 4000))
        : existing.reviewNotes
      const now = Date.now()

      const updated = this.session.db.update(tables.patchProposals).set({
        status: nextStatus,
        reviewNotes: nextNotes,
        updatedAt: now,
      }).where(eq(tables.patchProposals.id, existing.id)).returning().get()!

      this.session.event(existing.runId, 'patch.reviewed', `Patch proposal [${updated.status}] reviewed by operator for finding ${updated.findingId}.`, {
        patchId: updated.id,
        findingId: updated.findingId,
        status: updated.status,
        hasReviewNotes: updated.reviewNotes.length > 0,
      })
      return updated
    }, { behavior: 'immediate' })
  }

  /**
   * Persist operator triage metadata alongside machine-verified finding state without mutating
   * H-4 / H-18 machine verdict, severity, category, or confirmation receipts.
   */
  triageFinding(
    findingId: string,
    input: TriageFindingInput,
    options: { runId?: string } = {},
  ): TriagedFinding {
    if (input.status !== undefined && !operatorTriageStatusSet.has(input.status)) {
      throw new Error(`Invalid operator triage status "${String(input.status)}".`)
    }
    if (
      input.severityOverride !== undefined
      && input.severityOverride !== null
      && !operatorSeverityOverrideSet.has(input.severityOverride)
    ) {
      throw new Error(`Invalid severity override "${String(input.severityOverride)}".`)
    }

    return this.session.transaction(() => {
      if (options.runId) this.session.requireRun(options.runId)

      const existingRaw = options.runId
        ? (this.session.client.prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?').get(options.runId, findingId) as RawFindingRow | undefined)
        : (this.session.client.prepare('SELECT * FROM findings WHERE id = ?').get(findingId) as RawFindingRow | undefined)
      if (!existingRaw) throw new Error('Finding not found.')
      this.session.requireRun(existingRaw.run_id)

      const existingFinding = FindingCodec.fromRow(existingRaw)
      const prevTriage = existingFinding.operatorTriage ?? null
      const nextTriage: OperatorTriage = {
        status: input.status ?? prevTriage?.status ?? 'open',
        severityOverride: input.severityOverride !== undefined
          ? input.severityOverride
          : (prevTriage?.severityOverride ?? null),
        notes: input.notes !== undefined
          ? redact(input.notes.trim().slice(0, 4000))
          : (prevTriage?.notes ?? ''),
        updatedAt: Date.now(),
      }

      const nextFinding: TriagedFinding = {
        ...existingFinding,
        operatorTriage: nextTriage,
      }
      const encoded = FindingCodec.toUpdateColumns({
        finding: nextFinding,
        verificationClass: existingRaw.verification_class,
      })

      this.session.client.prepare(`
        UPDATE findings
        SET status = ?, severity = ?, cwe = ?, origin = ?, triage_status = ?, finding = ?
        WHERE id = ?
      `).run(
        encoded.status,
        encoded.severity,
        encoded.cwe,
        encoded.origin,
        encoded.triage_status,
        encoded.finding,
        existingRaw.id,
      )

      this.session.event(existingRaw.run_id, 'finding.triaged', `Operator triaged "${existingFinding.title}" (${nextTriage.status}).`, {
        findingId: existingRaw.id,
        triageStatus: nextTriage.status,
        severityOverride: nextTriage.severityOverride,
        hasNotes: nextTriage.notes.length > 0,
      })

      return encoded.canonical
    }, { behavior: 'immediate' })
  }

  upsertEndpointParam(input: {
    runId: string
    endpointId: string
    name: string
    location: ParamLocation
    inferredType?: string | null
    isCsrf?: boolean
    isObjectId?: boolean
    source: string
  }): EndpointParamRow {
    const now = Date.now()
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.endpointParams).where(and(
        eq(tables.endpointParams.endpointId, input.endpointId),
        eq(tables.endpointParams.name, input.name),
        eq(tables.endpointParams.location, input.location),
      )).get()
      if (existing) {
        return this.session.db.update(tables.endpointParams).set({
          inferredType: input.inferredType ?? existing.inferredType,
          isCsrf: existing.isCsrf || Boolean(input.isCsrf),
          isObjectId: existing.isObjectId || Boolean(input.isObjectId),
          source: input.source,
        }).where(eq(tables.endpointParams.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.endpointParams).values({
        id: randomUUID(),
        runId: input.runId,
        endpointId: input.endpointId,
        name: input.name,
        location: input.location,
        inferredType: input.inferredType ?? null,
        isCsrf: Boolean(input.isCsrf),
        isObjectId: Boolean(input.isObjectId),
        source: input.source,
        createdAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  listEndpointParams(runId: string, endpointId?: string): EndpointParamRow[] {
    const where = endpointId
      ? and(eq(tables.endpointParams.runId, runId), eq(tables.endpointParams.endpointId, endpointId))
      : eq(tables.endpointParams.runId, runId)
    return this.session.db.select().from(tables.endpointParams).where(where)
      .orderBy(asc(tables.endpointParams.createdAt)).all()
  }

  recordApiDependency(input: {
    runId: string
    producerEndpointId: string
    consumerEndpointId: string
    resourceKey: string
    sampleResourceIdHash?: string | null
    personaHandle?: string | null
    observedTransitions?: readonly string[]
    testedBola?: boolean
  }): ApiDependencyRow {
    const safeHash = input.sampleResourceIdHash ? redact(input.sampleResourceIdHash).slice(0, 64) : null
    const now = Date.now()
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.apiDependencies).where(and(
        eq(tables.apiDependencies.runId, input.runId),
        eq(tables.apiDependencies.producerEndpointId, input.producerEndpointId),
        eq(tables.apiDependencies.consumerEndpointId, input.consumerEndpointId),
        eq(tables.apiDependencies.resourceKey, input.resourceKey),
      )).get()
      if (existing) {
        const mergedTransitions = [...new Set([...existing.observedTransitions, ...(input.observedTransitions ?? [])])]
        return this.session.db.update(tables.apiDependencies).set({
          sampleResourceIdHash: safeHash ?? existing.sampleResourceIdHash,
          personaHandle: input.personaHandle ?? existing.personaHandle,
          observedTransitions: mergedTransitions,
          testedBola: existing.testedBola || Boolean(input.testedBola),
        }).where(eq(tables.apiDependencies.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.apiDependencies).values({
        id: randomUUID(),
        runId: input.runId,
        producerEndpointId: input.producerEndpointId,
        consumerEndpointId: input.consumerEndpointId,
        resourceKey: input.resourceKey,
        sampleResourceIdHash: safeHash,
        personaHandle: input.personaHandle ?? null,
        observedTransitions: [...new Set(input.observedTransitions ?? [])],
        testedBola: Boolean(input.testedBola),
        createdAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  listApiDependencies(runId: string): ApiDependencyRow[] {
    return this.session.db.select().from(tables.apiDependencies).where(eq(tables.apiDependencies.runId, runId))
      .orderBy(asc(tables.apiDependencies.createdAt)).all()
  }

  markApiDependencyTestedBola(id: string): ApiDependencyRow {
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.apiDependencies).where(eq(tables.apiDependencies.id, id)).get()
      if (!existing) throw new Error('API dependency not found.')
      this.session.requireRun(existing.runId)
      return this.session.db.update(tables.apiDependencies).set({ testedBola: true })
        .where(eq(tables.apiDependencies.id, id)).returning().get()!
    }, { behavior: 'immediate' })
  }

  recordResourceSample(input: {
    runId: string
    ownerPersona: string
    resourceKey: string
    resourceId: string
    origin: string
    endpoint: string
    method: string
    mediaType?: string | null
    authenticated?: boolean
    /**
     * Collection the identifier belongs to. Defaults to the endpoint's collection so
     * `/invoices` and `/orders` keep separate ids for the same `id` field name.
     */
    collectionPath?: string
  }): ResourceSampleRow | null {
    const rawId = input.resourceId.trim()
    if (!rawId || rawId.length > 128) return null
    const redacted = redact(rawId)
    // Never persist credentials or token-like values as BOLA replay samples.
    const sample = redacted === rawId && isOpaqueResourceId(rawId, { keyed: true }) ? rawId : '[redacted]'
    const resourceKey = input.resourceKey.trim().slice(0, 128) || 'id'
    const origin = input.origin.trim()
    const endpoint = redact(input.endpoint).slice(0, 2048)
    const method = input.method.trim().toUpperCase() || 'GET'
    const collectionRaw = (input.collectionPath ?? collectionPathFor(endpoint)).split('?')[0]!.split('#')[0]!.trim()
    const collectionPath = collectionRaw
      ? (collectionRaw.startsWith('/') ? collectionRaw : `/${collectionRaw}`).slice(0, 512)
      : ''
    const now = Date.now()
    return this.session.transaction(() => {
      const existing = this.session.client.prepare(
        `SELECT id, resource_id AS resourceId, collection_path AS collectionPath, endpoint, method,
           media_type AS mediaType, authenticated, created_at AS createdAt FROM resource_samples
         WHERE run_id = ? AND owner_persona = ? AND origin = ? AND collection_path = ? AND resource_key = ? LIMIT 1`,
      ).get(input.runId, input.ownerPersona, origin, collectionPath, resourceKey) as {
        id: string
        resourceId: string
        collectionPath: string
        endpoint: string
        method: string
        mediaType: string | null
        authenticated: number
        createdAt: number
      } | undefined
      if (existing) {
        if (sample === '[redacted]' && existing.resourceId !== '[redacted]') {
          return {
            id: existing.id,
            runId: input.runId,
            ownerPersona: input.ownerPersona,
            resourceKey,
            collectionPath,
            resourceId: existing.resourceId,
            origin,
            endpoint: existing.endpoint,
            method: existing.method,
            mediaType: existing.mediaType,
            authenticated: Boolean(existing.authenticated),
            createdAt: existing.createdAt,
            updatedAt: existing.createdAt,
          }
        }
        this.session.client.prepare(
          `UPDATE resource_samples SET resource_id = ?, endpoint = ?, method = ?, media_type = ?,
             authenticated = ?, updated_at = ? WHERE id = ?`,
        ).run(sample, endpoint, method, input.mediaType ?? null, input.authenticated ? 1 : 0, now, existing.id)
        return {
          id: existing.id,
          runId: input.runId,
          ownerPersona: input.ownerPersona,
          resourceKey,
          collectionPath,
          resourceId: sample,
          origin,
          endpoint,
          method,
          mediaType: input.mediaType ?? null,
          authenticated: Boolean(input.authenticated),
          createdAt: existing.createdAt,
          updatedAt: now,
        }
      }
      const id = randomUUID()
      this.session.client.prepare(
        `INSERT INTO resource_samples (
           id, run_id, owner_persona, resource_key, collection_path, resource_id, origin, endpoint, method,
           media_type, authenticated, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(id, input.runId, input.ownerPersona, resourceKey, collectionPath, sample, origin, endpoint, method,
        input.mediaType ?? null, input.authenticated ? 1 : 0, now, now)
      return {
        id,
        runId: input.runId,
        ownerPersona: input.ownerPersona,
        resourceKey,
        collectionPath,
        resourceId: sample,
        origin,
        endpoint,
        method,
        mediaType: input.mediaType ?? null,
        authenticated: Boolean(input.authenticated),
        createdAt: now,
        updatedAt: now,
      }
    }, { behavior: 'immediate' })
  }

  listResourceSamples(runId: string): ResourceSampleRow[] {
    const rows = this.session.client.prepare(
      `SELECT id, run_id AS runId, owner_persona AS ownerPersona, resource_key AS resourceKey,
         collection_path AS collectionPath, resource_id AS resourceId, origin, endpoint, method,
         media_type AS mediaType, authenticated, created_at AS createdAt, updated_at AS updatedAt
       FROM resource_samples WHERE run_id = ?
       ORDER BY collection_path ASC, resource_key ASC, created_at ASC`,
    ).all(runId) as Array<Omit<ResourceSampleRow, 'authenticated'> & { authenticated: number }>
    return rows.map(row => ({ ...row, authenticated: Boolean(row.authenticated) }))
  }

  insertSecondOrderCanary(input: {
    runId: string
    assignmentId: string
    marker: string
    injectedOrigin: string
    injectedEndpoint: string
    injectedParam: string
    injectedPersona?: string | null
  }): SecondOrderCanaryRow {
    this.assertTenantRun(input.runId)
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.secondOrderCanaries).where(
        eq(tables.secondOrderCanaries.marker, input.marker),
      ).get()
      if (existing) {
        if (existing.runId === input.runId) return existing
        throw new Error('Second-order canary marker collision across runs.')
      }
      return this.session.db.insert(tables.secondOrderCanaries).values({
        id: randomUUID(),
        runId: input.runId,
        assignmentId: input.assignmentId,
        marker: input.marker,
        injectedOrigin: input.injectedOrigin,
        injectedEndpoint: redact(input.injectedEndpoint),
        injectedParam: redact(input.injectedParam),
        injectedPersona: input.injectedPersona ?? null,
        surfacedOrigin: null,
        surfacedEndpoint: null,
        surfacedPersona: null,
        surfacedExchangeId: null,
        status: 'planted',
        createdAt: Date.now(),
        surfacedAt: null,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  markSecondOrderCanarySurfaced(
    id: string,
    details: {
      surfacedOrigin: string
      surfacedEndpoint: string
      surfacedPersona?: string | null
      surfacedExchangeId?: string | null
      status?: 'surfaced' | 'verified'
    },
  ): SecondOrderCanaryRow {
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.secondOrderCanaries)
        .where(eq(tables.secondOrderCanaries.id, id)).get()
      if (!existing) throw new Error('Second-order canary not found.')
      this.session.requireRun(existing.runId)
      const updated = this.session.db.update(tables.secondOrderCanaries).set({
        surfacedOrigin: details.surfacedOrigin,
        surfacedEndpoint: redact(details.surfacedEndpoint),
        surfacedPersona: details.surfacedPersona ?? null,
        surfacedExchangeId: details.surfacedExchangeId ?? null,
        status: details.status ?? 'surfaced',
        surfacedAt: Date.now(),
      }).where(eq(tables.secondOrderCanaries.id, id)).returning().get()!
      this.session.event(updated.runId, 'second_order_canary.surfaced',
        `Second-order canary surfaced on ${updated.surfacedOrigin}${updated.surfacedEndpoint ?? ''}.`, {
          canaryId: updated.id,
          marker: updated.marker,
          injectedOrigin: updated.injectedOrigin,
          injectedEndpoint: updated.injectedEndpoint,
          surfacedOrigin: updated.surfacedOrigin,
          surfacedEndpoint: updated.surfacedEndpoint,
          surfacedPersona: updated.surfacedPersona,
          status: updated.status,
        })
      return updated
    }, { behavior: 'immediate' })
  }

  listSecondOrderCanaries(runId: string, status?: SecondOrderCanaryStatus): SecondOrderCanaryRow[] {
    this.assertTenantRun(runId)
    const where = status
      ? and(eq(tables.secondOrderCanaries.runId, runId), eq(tables.secondOrderCanaries.status, status))
      : eq(tables.secondOrderCanaries.runId, runId)
    return this.session.db.select().from(tables.secondOrderCanaries).where(where)
      .orderBy(desc(tables.secondOrderCanaries.createdAt)).all()
  }

  insertLabTelemetry(input: {
    runId: string
    exchangeId: string
    traceId: string
    routesHit: readonly string[]
    newLinesCovered: number
    sinkEventsCount: number
    hasUnhandledException: boolean
    artifactId: string
  }): LabTelemetryRow {
    const cleanRoutes = [...new Set(input.routesHit.map(r => redact(r)))]
    const newLinesCovered = Number.isFinite(input.newLinesCovered) ? Math.max(0, Math.round(input.newLinesCovered)) : 0
    const sinkEventsCount = Number.isFinite(input.sinkEventsCount) ? Math.max(0, Math.round(input.sinkEventsCount)) : 0
    return this.session.db.insert(tables.labTelemetry).values({
      id: randomUUID(),
      runId: input.runId,
      exchangeId: input.exchangeId,
      traceId: input.traceId,
      routesHit: cleanRoutes,
      newLinesCovered,
      sinkEventsCount,
      hasUnhandledException: Boolean(input.hasUnhandledException),
      artifactId: input.artifactId,
      createdAt: Date.now(),
    }).onConflictDoUpdate({
      target: [tables.labTelemetry.runId, tables.labTelemetry.traceId],
      set: {
        exchangeId: input.exchangeId,
        routesHit: cleanRoutes,
        newLinesCovered,
        sinkEventsCount,
        hasUnhandledException: Boolean(input.hasUnhandledException),
        artifactId: input.artifactId,
      },
    }).returning().get()
  }

  listLabTelemetry(runId: string): LabTelemetryRow[] {
    return this.session.db.select().from(tables.labTelemetry).where(eq(tables.labTelemetry.runId, runId))
      .orderBy(desc(tables.labTelemetry.createdAt)).all()
  }

  insertBenchmarkRun(input: {
    id?: string; suite: string; gitSha: string; modelRoutingConfig?: Record<string, unknown>; targetsTotal: number; confirmedCount: number
    falsePositiveCount: number; funnelCounts: BenchmarkFunnel; failureTaxonomy: Record<FailureTaxonomyBucket, number>; totalCostUsd?: number
    durationMs?: number
  }): BenchmarkRunRow {
    const cleanRouting = input.modelRoutingConfig ? redactJsonValue(input.modelRoutingConfig) : {}
    const nonNegInt = (v: number | undefined) => (typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.round(v)) : 0)
    const nonNegNum = (v: number | undefined) => (typeof v === 'number' && Number.isFinite(v) ? Math.max(0, v) : 0)
    return this.session.db.insert(tables.benchmarkRuns).values({
      id: input.id ?? randomUUID(), suite: input.suite, gitSha: input.gitSha, modelRoutingConfig: cleanRouting,
      targetsTotal: nonNegInt(input.targetsTotal), confirmedCount: nonNegInt(input.confirmedCount), falsePositiveCount: nonNegInt(input.falsePositiveCount),
      funnelCounts: input.funnelCounts, failureTaxonomy: input.failureTaxonomy, totalCostUsd: nonNegNum(input.totalCostUsd), durationMs: nonNegInt(input.durationMs), createdAt: Date.now(),
    }).returning().get()
  }

  listBenchmarkRuns(suite?: string, limit = 50): BenchmarkRunRow[] {
    const capped = typeof limit === 'number' && Number.isFinite(limit) ? Math.min(Math.max(1, Math.round(limit)), 500) : 50
    const query = suite ? this.session.db.select().from(tables.benchmarkRuns).where(eq(tables.benchmarkRuns.suite, suite)) : this.session.db.select().from(tables.benchmarkRuns)
    return query.orderBy(desc(tables.benchmarkRuns.createdAt)).limit(capped).all()
  }

  getLatestBenchmarkRun(suite: string): BenchmarkRunRow | null {
    return this.session.db.select().from(tables.benchmarkRuns).where(eq(tables.benchmarkRuns.suite, suite)).orderBy(desc(tables.benchmarkRuns.createdAt)).limit(1).get() ?? null
  }
}
