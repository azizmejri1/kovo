/**
 * Composite patch-retest proof persistence and health: Gate-6 proof lookup/persistence, retest metadata,
 * oracle-input exchange-id remapping, and the canonical retest-health check over replayed transcripts.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type { Finding } from '../../domain.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../composite-receipt.ts'
import type { NamedSecret } from '../redact.ts'
import type { RetestArmObservation } from '../retest-health.ts'
import { toPortablePatchRetestProof } from './patch-workflow-git.ts'
import {
  compositeProofReceiptSchema,
  patchWorkflowHost,
  type BrokerCompositeReplayContext,
  type CompositePatchRetestProof,
  type DynamicRetestVerdict,
  type PatchLabRetestContext,
  type PatchStatus,
} from './patch-workflow-types.ts'

export function resolvePersistedCompositeProofForGate6(
  lr: PatchLabRetestContext,
  finding: Pick<Finding, 'id' | 'replaySpecId'>,
): {
  receipt: CompositeProofReceipt
  replaySpecId?: string
  hopActors?: Record<string, string | null>
} | null {
  if (lr.compositeReceipt) {
    const parsed = compositeProofReceiptSchema.safeParse(lr.compositeReceipt)
    if (parsed.success) {
      return {
        receipt: parsed.data,
        replaySpecId: lr.replaySpecId ?? finding.replaySpecId ?? undefined,
        ...(lr.hopActors ? { hopActors: { ...lr.hopActors } } : {}),
      }
    }
  }
  if (!lr.storage) return null
  const tryRow = (specRow: { id: string; proofReceipt: unknown } | null | undefined) => {
    const rawProof = specRow?.proofReceipt
    if (!rawProof || typeof rawProof !== 'object') return null
    const obj = rawProof as Record<string, unknown>
    const candidate =
      obj.compositeReceipt ??
      (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
    if (!candidate) return null
    const parsed = compositeProofReceiptSchema.safeParse(candidate)
    if (!parsed.success) return null
    const storedHopActors =
      obj.hopActors && typeof obj.hopActors === 'object'
        ? (obj.hopActors as Record<string, string | null>)
        : undefined
    return {
      receipt: parsed.data,
      replaySpecId: specRow.id,
      ...(lr.hopActors
        ? { hopActors: { ...lr.hopActors } }
        : storedHopActors
          ? { hopActors: storedHopActors }
          : {}),
    }
  }
  const claimedSpecId = lr.replaySpecId ?? finding.replaySpecId ?? undefined
  if (claimedSpecId) {
    try {
      const hit = tryRow(lr.storage.getReplaySpec(lr.runId, claimedSpecId))
      if (hit) return hit
    } catch {
      /* fall through to finding lookup */
    }
  }
  try {
    for (const row of lr.storage.listReplaySpecsForFinding(lr.runId, finding.id)) {
      const hit = tryRow(row)
      if (hit) return hit
    }
  } catch {
    /* no persisted composite proof */
  }
  return null
}

export function remapOracleInputIds(
  value: unknown,
  remapEx: (id: string) => string,
  depth = 0,
): unknown {
  if (depth > 6 || value == null) return value
  if (typeof value === 'string') return remapEx(value)
  if (Array.isArray(value)) return value.map(item => remapOracleInputIds(item, remapEx, depth + 1))
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = remapOracleInputIds(v, remapEx, depth + 1)
    }
    return out
  }
  return value
}

export function persistProposalGate6CompositeArtifact(
  lr: PatchLabRetestContext,
  input: {
    patchId: string
    findingId: string
    replaySpecId?: string
    labRevision: string
    status: PatchStatus
    dynamicRetestVerdict: DynamicRetestVerdict
    proof: CompositePatchRetestProof
    secrets?: readonly NamedSecret[]
  },
): void {
  // R4-H-10: Persist Gate-6 candidate-patch composite metadata ONLY as a proposal-scoped
  // `patch` artifact tagged with `patchId` and `labRevision` — NEVER into finding-level
  // `retest_runs` or `replay_specs.proof_receipt`.
  if (!lr.storage) return
  try {
    const run = lr.storage.run(lr.runId)
    const assignment =
      (lr.assignmentId
        ? lr.storage.workerList(run.id).find(w => w.id === lr.assignmentId)
        : undefined) ?? lr.storage.workerList(run.id).at(-1)
    if (!assignment) return
    const portable = toPortablePatchRetestProof(input.proof)
    lr.storage.addArtifact(
      run,
      assignment,
      'patch',
      `Patch proposal Gate-6 composite retest · ${input.patchId.slice(0, 8)} (${input.proof.verdict})`,
      JSON.stringify(
        {
          kind: 'patch_proposal_gate6_retest',
          patchId: input.patchId,
          labRevision: input.labRevision,
          findingId: input.findingId,
          ...(input.replaySpecId ? { replaySpecId: input.replaySpecId } : {}),
          proposalStatus: input.status,
          dynamicRetestVerdict: input.dynamicRetestVerdict,
          ...portable,
        },
        null,
        2,
      ),
      `patch-gate6-composite:${input.patchId}`,
      input.secrets,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store.
  }
}

export function persistCompositeRetestMetadata(
  ctx: BrokerCompositeReplayContext | undefined,
  proof: CompositePatchRetestProof,
  secrets?: readonly NamedSecret[],
): void {
  // R4-H-10: Candidate-patch trials (carrying `patchId`) and default broker calls MUST NEVER
  // write finding-level `retest_runs` or overwrite `replay_specs.proof_receipt`.
  // Only an explicit authoritative finding-level Verify Fix call (`persistRetest === true` with NO `patchId`)
  // records a finding-level `retest_runs` row + its linked structured artifact.
  if (
    !ctx ||
    ctx.persistRetest !== true ||
    proof.patchId ||
    !ctx.storage ||
    !ctx.runId ||
    !ctx.findingId ||
    !ctx.replaySpecId
  )
    return
  try {
    const storage = ctx.storage
    const run = storage.run(ctx.runId)
    const portable = toPortablePatchRetestProof(proof)
    const evidenceIds: string[] = []

    const assignment =
      (ctx.assignmentId
        ? storage.workerList(run.id).find(w => w.id === ctx.assignmentId)
        : undefined) ?? storage.workerList(run.id).at(-1)
    if (assignment) {
      const artifact = storage.addArtifact(
        run,
        assignment,
        'replay',
        `Composite Verify Fix retest · ${proof.chainId} (${proof.verdict})`,
        JSON.stringify(
          {
            kind: 'composite_patch_retest',
            findingId: ctx.findingId,
            replaySpecId: ctx.replaySpecId,
            ...portable,
          },
          null,
          2,
        ),
        `composite-retest:${proof.retestId}`,
        secrets,
      )
      evidenceIds.push(artifact.id)
    }

    storage.recordRetestRun(
      run,
      ctx.findingId,
      ctx.replaySpecId,
      portable.verdict,
      proof.summary,
      evidenceIds,
      proof.exchangeIds,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store without a persisted run/spec row.
  }
}

export const UNBUILDABLE_TERMINAL_REASON_RE =
  /\b(?:absent from host transcript|missing|missing_denied_control\w*|missing_pivot_control\w*|missing_v8_oracle_input|clean_denied_control\w*|no terminal exchange|browser trace|oob event|unbuildable|cannot be rebuilt|requires .* evidence)\b/i

export function checkCompositeRetestHealth(entries: readonly HostTranscriptEntry[]): {
  healthy: boolean
  reason: string | null
} {
  const controlArms: RetestArmObservation[] = []
  const probeArms: RetestArmObservation[] = []
  for (const e of entries) {
    const authenticated = Boolean(e.actorPersona && e.actorPersona.trim())
    const arm: RetestArmObservation = {
      role: e.step.evidenceRole ?? e.step.arm,
      status: typeof e.step.status === 'number' ? e.step.status : null,
      authenticated,
      allowDenied: e.step.arm === 'control' || e.replayAttempt === 'ablation_control',
      method: e.step.method,
    }
    if (e.step.arm === 'control' || e.replayAttempt === 'ablation_control') controlArms.push(arm)
    else if (e.step.arm === 'probe') probeArms.push(arm)
  }
  const health = patchWorkflowHost().assessRetestHealth(
    { controlArms, requireControlArm: false },
    {
      arms: probeArms,
      requireProbeArm: false,
      allowRedirect: true,
      requireDefinitiveDenial: false,
    },
    { confirmed: false, failureReason: 'claim_not_reproduced' },
  )
  return { healthy: health.healthy, reason: health.reason }
}
