/**
 * Author -> reviewer -> Gate-6 dynamic retest orchestration (split from `patch-workflow.ts`): the
 * per-run-locked lab trial (composite multi-hop chain or single replay spec), its mandatory unpatched
 * control, the authorized baseline-caller regression probe, and the fail-closed workspace / container
 * rollback. Baseline synthesis and the per-run lock stay facade-owned behind `PatchWorkflowHostPort`.
 */
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { Finding } from '../../domain.ts'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import {
  copyTreeCow,
  repoStageDetail,
  resolveKovoTmpDir,
} from '../runtime/lab/lab-runner-repo-sandbox.ts'
import { redact } from '../redact.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../unified-diff.ts'
import { retestReplaySpec } from '../verify/replay/replay-verifier.ts'
import { retestCompositeChainPatch } from './patch-workflow-composite.ts'
import {
  buildIdentityDiffForDir,
  computeCompositeRetestProofDigest,
  hasValidCompositeProofDigest,
  restoreWorkspaceSnapshot,
  workspaceMatchesBackupForPaths,
} from './patch-workflow-git.ts'
import {
  persistProposalGate6CompositeArtifact,
  resolvePersistedCompositeProofForGate6,
} from './patch-workflow-persist.ts'
import { runPatchAuthor, runPatchReviewer } from './patch-workflow-review.ts'
import {
  patchWorkflowHost,
  type BrokerCompositeReplayContext,
  type CompositePatchRetestProof,
  type CompositePatchRetestVerdict,
  type DynamicRetestVerdict,
  type PatchAuthorOutput,
  type PatchGateResult,
  type PatchLabRetestContext,
  type PatchProposalResult,
  type PatchStatus,
  type PatchWorkflowParams,
  type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

/** Mutable Gate-6 verdict state shared by the trial stages; folded into the proposal at the end. */
interface Gate6State {
  finalStatus: PatchStatus
  dynamicRetestVerdict: DynamicRetestVerdict
  dynamicRetestSummary?: string
  patchBrokeHopId?: string | null
  compositeVerdict?: CompositePatchRetestVerdict | null
  compositeRetestProof?: CompositePatchRetestProof
  labRevision?: string
  gates: PatchGateResult[]
}

/** Host-side scratch / backup workspace for one Gate-6 trial, and what the rollback must restore. */
interface Gate6Workspace {
  sanitizedRepoDir: string | undefined
  scratchDir: string | null
  backupDir: string | null
  rebuildSucceeded: boolean
  touchedPaths: string[]
}

/** Inputs shared by every Gate-6 trial stage. */
interface Gate6Trial {
  params: PatchWorkflowParams
  lr: PatchLabRetestContext
  authorOutput: PatchAuthorOutput
  proposalId: string
  st: Gate6State
  ws: Gate6Workspace
}

/** Derive Gate-6 `envelopeTrust` cleanly (H-5): explicit override > DB verification when replaySpecId claimed > host_persisted. */
export function deriveGate6EnvelopeTrust(
  lr: Pick<PatchLabRetestContext, 'envelopeTrust' | 'storage' | 'runId' | 'replaySpecId'>,
  finding?: Pick<Finding, 'replaySpecId'>,
): 'host_persisted' | 'untrusted' {
  if (lr.envelopeTrust !== undefined) return lr.envelopeTrust
  const claimedSpecId = lr.replaySpecId ?? finding?.replaySpecId ?? undefined
  if (lr.storage && claimedSpecId) {
    try {
      return lr.storage.getReplaySpec(lr.runId, claimedSpecId) ? 'host_persisted' : 'untrusted'
    } catch {
      return 'untrusted'
    }
  }
  return 'host_persisted'
}

export async function generateAndReviewPatch(
  params: PatchWorkflowParams,
): Promise<PatchProposalResult> {
  const now = Date.now(),
    proposalId = randomUUID()
  const authorOutput = await runPatchAuthor(params)
  const review = await runPatchReviewer({
    finding: params.finding,
    repo: params.repo,
    reposDir: params.reposDir,
    authorOutput,
    precomputedApplicability: authorOutput.applicability,
    backend: params.backend,
    reviewerLlmCall: params.reviewerLlmCall,
    modelProfiles: params.modelProfiles,
    signal: params.signal,
    secrets: params.secrets,
    onUsage: params.onUsage,
    runId: params.runId,
  })

  const st: Gate6State = {
    finalStatus: review.status,
    dynamicRetestVerdict: 'skipped',
    gates: [...review.gates],
  }

  if (params.labRetest && st.finalStatus === 'approved') {
    const lr = params.labRetest
    await patchWorkflowHost().withGate6RunLock(lr.runId, () =>
      runGate6LabTrial(params, lr, authorOutput, proposalId, st),
    )
  } else if (params.labRetest && st.finalStatus !== 'approved') {
    st.gates[5] = {
      gate: 6,
      name: 'dynamic_retest',
      passed: false,
      detail: `Dynamic retest skipped because static review status was "${st.finalStatus}".`,
    }
  }

  const {
    finalStatus,
    dynamicRetestVerdict,
    dynamicRetestSummary,
    patchBrokeHopId,
    compositeVerdict,
    compositeRetestProof,
    labRevision,
    gates,
  } = st
  return {
    id: proposalId,
    runId: params.runId,
    findingId: params.finding.id,
    repo: params.repo,
    status: finalStatus,
    callerCompatibility: review.callerCompatibility,
    fixBefore: redact(authorOutput.fixBefore, params.secrets),
    fixAfter: redact(authorOutput.fixAfter, params.secrets),
    diff: redact(authorOutput.diff, params.secrets),
    codeLocations: authorOutput.codeLocations,
    coverageInventory: authorOutput.coverageInventory,
    gates,
    reviewNotes: redact(
      [
        review.reviewNotes,
        ...(dynamicRetestSummary
          ? [`Dynamic retest (${dynamicRetestVerdict}): ${dynamicRetestSummary}`]
          : []),
      ].join('\n'),
      params.secrets,
    ),
    dynamicRetestVerdict,
    dynamicRetestSummary: dynamicRetestSummary
      ? redact(dynamicRetestSummary, params.secrets)
      : undefined,
    ...(patchBrokeHopId !== undefined ? { patchBrokeHopId } : {}),
    ...(compositeVerdict !== undefined ? { compositeVerdict } : {}),
    ...(compositeRetestProof ? { compositeRetestProof } : {}),
    ...(labRevision ? { labRevision } : {}),
    createdAt: now,
    updatedAt: Date.now(),
  }
}

/** Record the Gate-6 summary and its `dynamic_retest` gate row. */
function recordGate6(st: Gate6State, passed: boolean, summary: string): void {
  st.dynamicRetestSummary = summary
  st.gates[5] = { gate: 6, name: 'dynamic_retest', passed, detail: summary }
}

/** One Gate-6 lab trial under the per-run lock: dispatch, fail-closed error capture, and rollback. */
async function runGate6LabTrial(
  params: PatchWorkflowParams,
  lr: PatchLabRetestContext,
  authorOutput: PatchAuthorOutput,
  proposalId: string,
  st: Gate6State,
): Promise<void> {
  const sanitizedRepoDir =
    lr.sanitizedRepoDir ??
    lr.labRunner?.supervisor?.getActiveRun?.(lr.runId)?.handle?.sanitizedRepoDir
  const ws: Gate6Workspace = {
    sanitizedRepoDir,
    scratchDir: null,
    backupDir: null,
    rebuildSucceeded: false,
    touchedPaths: [],
  }
  const trial: Gate6Trial = { params, lr, authorOutput, proposalId, st, ws }

  try {
    try {
      ws.touchedPaths = parseUnifiedDiff(authorOutput.diff).map(fp => fp.normalizedPath)
    } catch {
      ws.touchedPaths = authorOutput.applicability?.filesModified ?? []
    }

    const resolvedComposite = resolvePersistedCompositeProofForGate6(lr, params.finding)
    const gate6Trust = deriveGate6EnvelopeTrust(lr, params.finding)

    if (resolvedComposite) await runCompositeGate6Trial(trial, resolvedComposite, gate6Trust)
    else await runReplayGate6Trial(trial, gate6Trust)
  } catch (err) {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    recordGate6(
      st,
      false,
      `Dynamic fix retest failed: ${err instanceof Error ? err.message : String(err)}`,
    )
  } finally {
    await rollbackGate6Trial(trial)
  }
}

/**
 * Stage host-side scratch + backup CoW copies of the sanitized repo on the disk-backed Kovo scratch root
 * (never `/tmp` tmpfs), then rebuild the lab with the patch.
 */
async function applyPatchToLab(trial: Gate6Trial): Promise<void> {
  const { params, lr, authorOutput, ws } = trial
  if (ws.sanitizedRepoDir && existsSync(ws.sanitizedRepoDir)) {
    const scratchRoot = resolveKovoTmpDir()
    ws.scratchDir = mkdtempSync(join(scratchRoot, 'kovo-patch-gate6-work-'))
    const work = copyTreeCow(ws.sanitizedRepoDir, ws.scratchDir, { sanitize: false })
    applyUnifiedDiffToDirectory(ws.scratchDir, authorOutput.diff)
    ws.backupDir = mkdtempSync(join(scratchRoot, 'kovo-patch-gate6-backup-'))
    const backup = copyTreeCow(ws.sanitizedRepoDir, ws.backupDir, { sanitize: false })
    lr.storage?.event(
      lr.runId,
      'lab.patch_trial_staged',
      'Gate-6 work + backup trees staged on CoW scratch',
      {
        work: repoStageDetail(ws.scratchDir, work),
        backup: repoStageDetail(ws.backupDir, backup),
      },
    )
  }

  await lr.labRunner.rebuildWithPatch(lr.runId, authorOutput.diff, params.signal)
  ws.rebuildSucceeded = true
}

/** Resolve the safe baseline caller and prove legitimate traffic still succeeds on the patched lab. */
async function probeGate6Baseline(trial: Gate6Trial): Promise<{
  resolvedBaseline: SynthesizedBaselineCaller | null
  baselineStatus: number | null
  baselineOk: boolean
}> {
  const { params, lr } = trial
  const resolvedBaseline = patchWorkflowHost().synthesizeGate6BaselineCaller({
    explicitBaselineCaller: lr.baselineCaller,
    explicitExpectStatus: lr.baselineExpectStatus,
    replaySpec: lr.replaySpec,
    finding: params.finding,
    storage: lr.storage,
    runId: lr.runId,
    grant: lr.grant,
  })
  let baselineStatus: number | null = null,
    baselineOk = false
  if (resolvedBaseline) {
    try {
      const baseline = await lr.broker.executeHttp(
        resolvedBaseline.caller,
        lr.grant,
        params.signal ?? AbortSignal.timeout(30_000),
      )
      baselineStatus = baseline.status
      baselineOk = resolvedBaseline.expectStatus.includes(baseline.status)
    } catch {
      baselineOk = false
    }
  }
  return { resolvedBaseline, baselineStatus, baselineOk }
}

type ResolvedGate6Composite = NonNullable<ReturnType<typeof resolvePersistedCompositeProofForGate6>>

/** Composite multi-hop Gate 6: H-5 trust gate, mandatory unpatched control, then the patched retest. */
async function runCompositeGate6Trial(
  trial: Gate6Trial,
  resolvedComposite: ResolvedGate6Composite,
  gate6Trust: 'host_persisted' | 'untrusted',
): Promise<void> {
  const { params, lr, authorOutput, proposalId, st } = trial
  const labRevision =
    lr.labRevision ??
    `lab:${lr.runId}:${patchWorkflowHost().sha256Hex(authorOutput.diff).slice(0, 12)}`
  st.labRevision = labRevision
  if (gate6Trust === 'untrusted') {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.compositeVerdict = 'inconclusive'
    st.patchBrokeHopId = null
    recordGate6(
      st,
      false,
      'Dynamic composite fix retest withheld (H-5): untrusted replay envelope cannot be verified as fixed.',
    )
    return
  }
  const sharedBrokerCtx: BrokerCompositeReplayContext = {
    broker: lr.broker,
    grant: lr.grant,
    storage: lr.storage,
    runId: lr.runId,
    assignmentId: lr.assignmentId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    replaySpec: lr.replaySpec,
    hopActors: resolvedComposite.hopActors,
    browser: lr.browser,
    canaryBroker: lr.canaryBroker,
    factLog: lr.factLog,
    labRevision,
    // R4-H-10: Gate-6 candidate-patch trials MUST NEVER write finding-level retest_runs
    // or overwrite replay_specs.proof_receipt.
    persistRetest: false,
  }

  // R4-H-9: Mandatory unpatched reproduction control BEFORE applying the candidate patch.
  // Accept "blocked" as "fixed" ONLY after the same runner proves it reproduces the chain
  // on the pre-patch baseline lab (or an authoritative verified pre-patch proof is supplied).
  let prePatchProof: CompositePatchRetestProof | null = null
  if (
    lr.prePatchReproductionProof &&
    lr.prePatchReproductionProof.verdict === 'still_vulnerable' &&
    lr.prePatchReproductionProof.chainId === resolvedComposite.receipt.chainId &&
    hasValidCompositeProofDigest(lr.prePatchReproductionProof)
  ) {
    prePatchProof = lr.prePatchReproductionProof
  } else {
    prePatchProof = await retestCompositeChainPatch({
      receipt: resolvedComposite.receipt,
      ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
      brokerContext: sharedBrokerCtx,
      ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
      prePatchControlRun: true,
      targetRevision: `pre-patch:${labRevision}`,
      secrets: params.secrets,
      signal: params.signal ?? AbortSignal.timeout(60_000),
    })
  }

  if (prePatchProof.verdict !== 'still_vulnerable') {
    recordUnreproducedControl(trial, resolvedComposite, prePatchProof, labRevision)
    return
  }

  await applyPatchToLab(trial)

  const proof = await retestCompositeChainPatch({
    receipt: resolvedComposite.receipt,
    ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
    brokerContext: sharedBrokerCtx,
    ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
    prePatchProof,
    requireUnpatchedControl: true,
    patchId: proposalId,
    targetRevision: labRevision,
    secrets: params.secrets,
    signal: params.signal ?? AbortSignal.timeout(60_000),
  })
  st.compositeRetestProof = proof
  st.compositeVerdict = proof.verdict
  st.patchBrokeHopId = proof.verdict === 'fixed' ? proof.patchBrokeHopId : null

  await classifyPatchedCompositeProof(trial, proof)

  persistProposalGate6CompositeArtifact(lr, {
    patchId: proposalId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    labRevision,
    status: st.finalStatus,
    dynamicRetestVerdict: st.dynamicRetestVerdict,
    proof,
    secrets: params.secrets,
  })
}

/** The unpatched control did not reproduce the chain: withhold with an inconclusive, digest-sealed proof. */
function recordUnreproducedControl(
  trial: Gate6Trial,
  resolvedComposite: ResolvedGate6Composite,
  prePatchProof: CompositePatchRetestProof,
  labRevision: string,
): void {
  const { params, lr, proposalId, st } = trial
  const mappedVerdict: CompositePatchRetestVerdict =
    prePatchProof.verdict === 'precondition_changed' ? 'precondition_changed' : 'inconclusive'
  const controlSummary =
    mappedVerdict === 'precondition_changed'
      ? `Dynamic composite fix retest inconclusive (precondition_changed on unpatched control): ${prePatchProof.summary}`
      : `Dynamic composite fix retest inconclusive: pre-patch reproduction control failed to reproduce the chain on the unpatched lab (${prePatchProof.summary})`
  const baseProof: Omit<CompositePatchRetestProof, 'proofSha256'> = {
    schemaVersion: 1,
    retestId: randomUUID(),
    chainId: resolvedComposite.receipt.chainId,
    terminalVulnClass: resolvedComposite.receipt.terminalVulnClass,
    terminalHopId: resolvedComposite.receipt.terminalImpact.terminalHopId,
    verdict: mappedVerdict,
    patchClosed: false,
    patchBrokeHopId: null,
    brokeCausalEdge: null,
    brokeReason: null,
    benignPrefixHops: [],
    topoOrder: [...prePatchProof.topoOrder],
    hopResults: [...prePatchProof.hopResults],
    exchangeIds: [...prePatchProof.exchangeIds],
    summary: redact(controlSummary, params.secrets),
    ...(prePatchProof.compositeVerification
      ? { compositeVerification: prePatchProof.compositeVerification }
      : {}),
    targetRevision: labRevision,
    patchId: proposalId,
    testedAt: new Date().toISOString(),
  }
  st.compositeRetestProof = {
    ...baseProof,
    proofSha256: computeCompositeRetestProofDigest(baseProof),
  }
  st.dynamicRetestVerdict = 'skipped'
  st.finalStatus = 'withheld'
  st.compositeVerdict = mappedVerdict
  st.patchBrokeHopId = null
  recordGate6(st, false, controlSummary)
  persistProposalGate6CompositeArtifact(lr, {
    patchId: proposalId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    labRevision,
    status: st.finalStatus,
    dynamicRetestVerdict: st.dynamicRetestVerdict,
    proof: st.compositeRetestProof,
    secrets: params.secrets,
  })
}

/** Map the patched composite retest verdict (plus the baseline-caller probe on `fixed`) onto Gate 6. */
async function classifyPatchedCompositeProof(
  trial: Gate6Trial,
  proof: CompositePatchRetestProof,
): Promise<void> {
  const { st } = trial
  if (proof.verdict === 'fixed') {
    const { resolvedBaseline, baselineStatus, baselineOk } = await probeGate6Baseline(trial)
    if (resolvedBaseline && baselineOk) {
      st.dynamicRetestVerdict = 'fixed'
      const tag = resolvedBaseline.source === 'explicit' ? '' : ` [${resolvedBaseline.source}]`
      recordGate6(
        st,
        true,
        `Zero-LLM dynamic composite fix retest confirmed reproduced → fixed at "${proof.patchBrokeHopId ?? 'unknown'}": ${proof.summary}; authorized baseline caller${tag} (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) still HTTP ${baselineStatus}`,
      )
    } else if (resolvedBaseline && !baselineOk) {
      st.dynamicRetestVerdict = 'skipped'
      st.finalStatus = 'rejected'
      st.patchBrokeHopId = null
      recordGate6(
        st,
        false,
        `Composite chain retest reports fixed at "${proof.patchBrokeHopId ?? 'unknown'}", but the authorized baseline caller (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) regressed (HTTP ${baselineStatus ?? 'error'}); patch breaks legitimate traffic.`,
      )
    } else {
      // R4-H-9: Never pass Gate 6 with no baseline caller just because a benign prefix hop exists.
      st.dynamicRetestVerdict = 'skipped'
      st.finalStatus = 'withheld'
      st.patchBrokeHopId = null
      recordGate6(
        st,
        false,
        'Composite chain retest reports fixed, but Gate 6 is unverified: no safe read-only/idempotent baseline caller could be resolved to prove legitimate traffic still works.',
      )
    }
  } else if (proof.verdict === 'still_vulnerable') {
    st.dynamicRetestVerdict = 'reproduced'
    st.finalStatus = 'rejected'
    st.patchBrokeHopId = null
    recordGate6(
      st,
      false,
      `Multi-hop composite chain still reproduced after patch rebuild: ${proof.summary}`,
    )
  } else if (proof.verdict === 'precondition_changed') {
    // Fail-closed invariant: precondition/environment drift MUST NEVER be marked 'fixed'.
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.patchBrokeHopId = null
    recordGate6(
      st,
      false,
      `Dynamic composite fix retest inconclusive (precondition_changed): ${proof.summary}`,
    )
  } else {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.patchBrokeHopId = null
    recordGate6(st, false, `Dynamic composite fix retest inconclusive: ${proof.summary}`)
  }
}

/** Single replay-spec Gate 6: patched exploit replay plus the authorized baseline-caller probe. */
async function runReplayGate6Trial(
  trial: Gate6Trial,
  gate6Trust: 'host_persisted' | 'untrusted',
): Promise<void> {
  const { params, lr, st } = trial
  await applyPatchToLab(trial)

  const retest = await retestReplaySpec({
    spec: lr.replaySpec,
    broker: lr.broker,
    browser: lr.browser,
    canaryBroker: lr.canaryBroker,
    backend: lr.backend,
    grant: lr.grant,
    signal: params.signal ?? AbortSignal.timeout(60_000),
    storage: lr.storage,
    runId: lr.runId,
    assignmentId: lr.assignmentId,
    envelopeTrust: gate6Trust,
  })

  const { resolvedBaseline, baselineStatus, baselineOk } = await probeGate6Baseline(trial)

  if (retest.verdict === 'fixed' && resolvedBaseline && baselineOk) {
    st.dynamicRetestVerdict = 'fixed'
    const tag = resolvedBaseline.source === 'explicit' ? '' : ` [${resolvedBaseline.source}]`
    recordGate6(
      st,
      true,
      `Zero-LLM dynamic fix retest confirmed reproduced → fixed: ${retest.replay.outcome.observed}; authorized baseline caller${tag} (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) still HTTP ${baselineStatus}`,
    )
  } else if (retest.verdict === 'fixed' && !resolvedBaseline) {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    recordGate6(
      st,
      false,
      'Exploit replay reports fixed, but Gate 6 is unverified: no safe read-only/idempotent baseline caller could be resolved to prove legitimate traffic still succeeds.',
    )
  } else if (retest.verdict === 'fixed' && resolvedBaseline && !baselineOk) {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'rejected'
    recordGate6(
      st,
      false,
      `Exploit replay reports fixed, but the authorized baseline caller (${resolvedBaseline.caller.method} ${resolvedBaseline.caller.pathAndQuery}) regressed (HTTP ${baselineStatus ?? 'error'}); patch breaks legitimate traffic.`,
    )
  } else if (retest.verdict === 'reproduced') {
    st.dynamicRetestVerdict = 'reproduced'
    st.finalStatus = 'rejected'
    recordGate6(
      st,
      false,
      `Vulnerability still reproduced after patch rebuild: ${retest.replay.outcome.observed}`,
    )
  } else {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    recordGate6(st, false, `Dynamic fix retest inconclusive: ${retest.replay.outcome.observed}`)
  }
}

/**
 * Revert the lab container (inverse diff, then snapshot restore + identity rebuild on drift) or the host
 * workspace, withhold on any rollback desync, and always remove the scratch / backup copies.
 */
async function rollbackGate6Trial(trial: Gate6Trial): Promise<void> {
  const { lr, authorOutput, st, ws } = trial
  const { sanitizedRepoDir, backupDir, scratchDir, touchedPaths } = ws
  let rollbackError: string | null = null
  if (ws.rebuildSucceeded) {
    let reverseOk = false,
      lastErr: unknown = null
    try {
      await lr.labRunner.rebuildWithPatch(
        lr.runId,
        invertUnifiedDiff(authorOutput.diff),
        AbortSignal.timeout(30_000),
      )
      reverseOk = true
    } catch (err) {
      lastErr = err
    }

    const diskClean =
      !sanitizedRepoDir ||
      !backupDir ||
      workspaceMatchesBackupForPaths(sanitizedRepoDir, backupDir, touchedPaths)
    if ((!reverseOk || !diskClean) && sanitizedRepoDir && backupDir) {
      try {
        restoreWorkspaceSnapshot(sanitizedRepoDir, backupDir)
        const idDiff = buildIdentityDiffForDir(sanitizedRepoDir, touchedPaths)
        if (!idDiff)
          throw new Error(
            'Could not construct identity diff to rebuild clean container after snapshot restore.',
          )
        await lr.labRunner.rebuildWithPatch(lr.runId, idDiff, AbortSignal.timeout(30_000))
        reverseOk = true
        lastErr = null
      } catch (recoveryErr) {
        reverseOk = false
        lastErr = recoveryErr
      }
    }
    if (!reverseOk) {
      rollbackError = `Gate-6 rollback desync: failed to revert live container to pre-trial state (${lastErr instanceof Error ? lastErr.message : String(lastErr)})`
    }
  } else if (sanitizedRepoDir && backupDir) {
    try {
      restoreWorkspaceSnapshot(sanitizedRepoDir, backupDir)
    } catch (err) {
      rollbackError = `Gate-6 workspace snapshot restore failed (${err instanceof Error ? err.message : String(err)})`
    }
  }

  if (rollbackError) {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    recordGate6(
      st,
      false,
      st.dynamicRetestSummary ? `${st.dynamicRetestSummary}; ${rollbackError}` : rollbackError,
    )
  }
  if (scratchDir) {
    try {
      rmSync(scratchDir, { recursive: true, force: true })
    } catch {
      /* ignore */
    }
  }
  if (backupDir) {
    try {
      rmSync(backupDir, { recursive: true, force: true })
    } catch {
      /* ignore */
    }
  }
}
