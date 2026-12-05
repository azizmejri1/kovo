/**
 * Findings repository, layer 5 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * remediation and follow-up records — retest runs, SAST runs, surface probes, patch proposals +
 * review, and operator triage.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq } from 'drizzle-orm'
import type {
  CallerCompatibility,
  CodeLocation,
  DynamicRetestVerdict,
  PatchProposalStatus,
} from '../../../domain.ts'
import {
  FindingCodec,
  operatorSeverityOverrides,
  operatorTriageStatuses,
  type OperatorSeverityOverride,
  type OperatorTriage,
  type OperatorTriageStatus,
  type RawFindingRow,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import type { PatchProposal, RetestRun, Run, SastRun, SurfaceProbe } from '../store-session.ts'
import { FindingsUpsertRepository } from './findings-upsert.ts'

export interface TriageFindingInput {
  status?: OperatorTriageStatus
  severityOverride?: OperatorSeverityOverride | null
  notes?: string
}

export const patchProposalReviewStatuses = ['approved', 'rejected', 'pending'] as const

export type PatchProposalReviewStatus = (typeof patchProposalReviewStatuses)[number]

export interface PatchProposalReviewInput {
  status: PatchProposalReviewStatus
  reviewNotes?: string
}

const operatorTriageStatusSet = new Set<string>(operatorTriageStatuses)

const operatorSeverityOverrideSet = new Set<string>(operatorSeverityOverrides)

const patchProposalReviewStatusSet = new Set<string>(patchProposalReviewStatuses)

export abstract class FindingsRemediationRepository extends FindingsUpsertRepository {
  recordRetestRun(
    run: Run,
    findingId: string,
    replaySpecId: string,
    verdict: 'reproduced' | 'fixed' | 'inconclusive',
    summary: string,
    evidenceIds: string[],
    exchangeIds: string[],
  ): RetestRun {
    const row = this.session.db
      .insert(tables.retestRuns)
      .values({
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
      })
      .returning()
      .get()
    this.session.event(run.id, 'retest.complete', `Verify Fix retest verdict: ${verdict}.`, {
      retestId: row.id,
      findingId,
      replaySpecId,
      verdict,
    })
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
    const row = this.session.db
      .insert(tables.sastRuns)
      .values({
        id: randomUUID(),
        runId: input.runId,
        assignmentId: input.assignmentId,
        repo: redact(input.repo.slice(0, 200)),
        engine: input.engine.slice(0, 64),
        rawArtifactId: input.rawArtifactId ?? null,
        findingCount: Math.max(0, Math.round(input.findingCount)),
        durationMs: Math.max(0, Math.round(input.durationMs)),
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(
      input.runId,
      'sast.run',
      `SAST (${row.engine}) on ${row.repo}: ${row.findingCount} findings (${row.durationMs}ms).`,
      {
        sastRunId: row.id,
        assignmentId: row.assignmentId,
        repo: row.repo,
        engine: row.engine,
        findingCount: row.findingCount,
        rawArtifactId: row.rawArtifactId,
      },
    )
    return row
  }

  listSastRuns(runId: string): SastRun[] {
    return this.session.db
      .select()
      .from(tables.sastRuns)
      .where(eq(tables.sastRuns.runId, runId))
      .orderBy(desc(tables.sastRuns.createdAt))
      .all()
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
    const row = this.session.db
      .insert(tables.surfaceProbes)
      .values({
        id: randomUUID(),
        runId: input.runId,
        assignmentId: input.assignmentId,
        scopeRevision: input.scopeRevision,
        origin: input.origin,
        probeKind: input.probeKind.slice(0, 64),
        requestsSent: Math.max(0, Math.round(input.requestsSent)),
        anomaliesFound: Math.max(0, Math.round(input.anomaliesFound)),
        baselineSignature: input.baselineSignature
          ? redact(input.baselineSignature.slice(0, 500))
          : null,
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(
      input.runId,
      'surface.probe',
      `Surface probe (${row.probeKind}) on ${row.origin}: ${row.requestsSent} reqs, ${row.anomaliesFound} anomalies.`,
      {
        surfaceProbeId: row.id,
        assignmentId: row.assignmentId,
        origin: row.origin,
        probeKind: row.probeKind,
        requestsSent: row.requestsSent,
        anomaliesFound: row.anomaliesFound,
      },
    )
    return row
  }

  listSurfaceProbes(runId: string): SurfaceProbe[] {
    return this.session.db
      .select()
      .from(tables.surfaceProbes)
      .where(eq(tables.surfaceProbes.runId, runId))
      .orderBy(desc(tables.surfaceProbes.createdAt))
      .all()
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

    return this.session.transaction(
      () => {
        const now = Date.now()
        const existing = input.id
          ? this.session.db
              .select()
              .from(tables.patchProposals)
              .where(
                and(
                  eq(tables.patchProposals.runId, input.runId),
                  eq(tables.patchProposals.id, input.id),
                ),
              )
              .get()
          : undefined

        const saved = existing
          ? this.session.db
              .update(tables.patchProposals)
              .set({
                status: input.status,
                callerCompatibility: input.callerCompatibility,
                diff: cleanDiff,
                codeLocations: cleanLocations,
                reviewNotes: cleanNotes,
                dynamicRetestVerdict: input.dynamicRetestVerdict ?? existing.dynamicRetestVerdict,
                updatedAt: now,
              })
              .where(eq(tables.patchProposals.id, existing.id))
              .returning()
              .get()!
          : this.session.db
              .insert(tables.patchProposals)
              .values({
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
              })
              .returning()
              .get()

        this.session.event(
          input.runId,
          'patch.saved',
          `Patch proposal [${saved.status}] for finding ${saved.findingId} (${saved.callerCompatibility}).`,
          {
            patchId: saved.id,
            findingId: saved.findingId,
            repo: saved.repo,
            status: saved.status,
            callerCompatibility: saved.callerCompatibility,
            dynamicRetestVerdict: saved.dynamicRetestVerdict,
            ...(input.labRevision ? { labRevision: redact(input.labRevision, secrets) } : {}),
            ...(input.compositeVerdict ? { compositeVerdict: input.compositeVerdict } : {}),
            ...(input.patchBrokeHopId !== undefined
              ? {
                  patchBrokeHopId: input.patchBrokeHopId
                    ? redact(input.patchBrokeHopId, secrets)
                    : null,
                }
              : {}),
          },
        )
        return saved
      },
      { behavior: 'immediate' },
    )
  }

  listPatchProposals(runId: string, findingId?: string): PatchProposal[] {
    this.assertTenantRun(runId)
    const where = findingId
      ? and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.findingId, findingId))
      : eq(tables.patchProposals.runId, runId)
    return this.session.db
      .select()
      .from(tables.patchProposals)
      .where(where)
      .orderBy(desc(tables.patchProposals.updatedAt))
      .all()
  }

  getPatchProposal(runId: string, patchId: string): PatchProposal {
    this.assertTenantRun(runId)
    const row = this.session.db
      .select()
      .from(tables.patchProposals)
      .where(and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.id, patchId)))
      .get()
    if (!row) throw new Error('Patch proposal not found.')
    return row
  }

  /**
   * Persist operator approval/rejection and review notes on a patch proposal.
   * Maps `'pending'` to the domain `'draft'` status (a Gate-6 `'withheld'` patch stays `'withheld'`).
   */
  updatePatchProposalReview(
    proposalId: string,
    input: PatchProposalReviewInput,
    options: { runId?: string } = {},
  ): PatchProposal {
    if (!patchProposalReviewStatusSet.has(input.status)) {
      throw new Error(`Invalid patch proposal review status "${String(input.status)}".`)
    }
    return this.session.transaction(
      () => {
        if (options.runId) this.session.requireRun(options.runId)
        const where = options.runId
          ? and(
              eq(tables.patchProposals.runId, options.runId),
              eq(tables.patchProposals.id, proposalId),
            )
          : eq(tables.patchProposals.id, proposalId)
        const existing = this.session.db.select().from(tables.patchProposals).where(where).get()
        if (!existing) throw new Error('Patch proposal not found.')
        this.session.requireRun(existing.runId)

        // BH1-11: a notes-only save (`pending`) never promotes a Gate-6 `withheld` patch to `draft`.
        const nextStatus: PatchProposalStatus =
          input.status !== 'pending'
            ? input.status
            : existing.status === 'withheld'
              ? 'withheld'
              : 'draft'
        const nextNotes =
          input.reviewNotes !== undefined
            ? redact(input.reviewNotes.trim().slice(0, 4000))
            : existing.reviewNotes
        const now = Date.now()

        const updated = this.session.db
          .update(tables.patchProposals)
          .set({
            status: nextStatus,
            reviewNotes: nextNotes,
            updatedAt: now,
          })
          .where(eq(tables.patchProposals.id, existing.id))
          .returning()
          .get()!

        this.session.event(
          existing.runId,
          'patch.reviewed',
          `Patch proposal [${updated.status}] reviewed by operator for finding ${updated.findingId}.`,
          {
            patchId: updated.id,
            findingId: updated.findingId,
            status: updated.status,
            hasReviewNotes: updated.reviewNotes.length > 0,
          },
        )
        return updated
      },
      { behavior: 'immediate' },
    )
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
      input.severityOverride !== undefined &&
      input.severityOverride !== null &&
      !operatorSeverityOverrideSet.has(input.severityOverride)
    ) {
      throw new Error(`Invalid severity override "${String(input.severityOverride)}".`)
    }

    return this.session.transaction(
      () => {
        if (options.runId) this.session.requireRun(options.runId)

        const existingRaw = options.runId
          ? (this.session.client
              .prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?')
              .get(options.runId, findingId) as RawFindingRow | undefined)
          : (this.session.client.prepare('SELECT * FROM findings WHERE id = ?').get(findingId) as
              | RawFindingRow
              | undefined)
        if (!existingRaw) throw new Error('Finding not found.')
        this.session.requireRun(existingRaw.run_id)

        const existingFinding = FindingCodec.fromRow(existingRaw)
        const prevTriage = existingFinding.operatorTriage ?? null
        const nextTriage: OperatorTriage = {
          status: input.status ?? prevTriage?.status ?? 'open',
          severityOverride: normalizeFindingSeverityOverride(
            input.severityOverride !== undefined
              ? input.severityOverride
              : prevTriage?.severityOverride,
          ),
          notes:
            input.notes !== undefined
              ? redact(input.notes.trim().slice(0, 4000))
              : (prevTriage?.notes ?? ''),
          updatedAt: Date.now(),
        }

        // BH1-01: merge ONLY `operatorTriage` into the raw stored JSON. Re-encoding the decoded
        // finding would re-derive (and could rewrite) the machine verdict `status`/severity/class.
        const rawJson =
          typeof existingRaw.finding === 'string'
            ? safeJsonParse<Record<string, unknown>>(existingRaw.finding, {})
            : { ...existingRaw.finding }
        const mergedJson = JSON.stringify({ ...rawJson, operatorTriage: nextTriage })
        this.session.client
          .prepare('UPDATE findings SET triage_status = ?, finding = ? WHERE id = ?')
          .run(nextTriage.status, mergedJson, existingRaw.id)
        const updatedRaw = this.session.client
          .prepare('SELECT * FROM findings WHERE id = ?')
          .get(existingRaw.id) as unknown as RawFindingRow
        const triaged = FindingCodec.fromRow(updatedRaw)

        this.session.event(
          existingRaw.run_id,
          'finding.triaged',
          `Operator triaged "${existingFinding.title}" (${nextTriage.status}).`,
          {
            findingId: existingRaw.id,
            triageStatus: nextTriage.status,
            severityOverride: nextTriage.severityOverride,
            hasNotes: nextTriage.notes.length > 0,
          },
        )

        return triaged
      },
      { behavior: 'immediate' },
    )
  }
}
