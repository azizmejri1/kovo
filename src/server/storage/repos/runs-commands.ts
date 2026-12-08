/**
 * Operator `RunCommand` handlers for the `RunsRepository` facade (`./runs.ts`). `command` keeps the
 * exhaustive action switch and delegates the multi-statement cases here; handlers reach the
 * repository only through `RunsFacadeHost`.
 */
import { and, eq } from 'drizzle-orm'
import {
  normalizeBoardHandle,
  parseBoardMentions,
  workerHistory,
  type RunCommand,
} from '../../../domain.ts'
import { isProvenanceOriginAllowed } from '../../core/scope/policy.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { InvariantError, type Run } from '../store-session.ts'
import type { RunsFacadeHost } from './runs-host.ts'

type CommandOf<A extends RunCommand['action']> = Extract<RunCommand, { action: A }>

/** `candidate`: Add an operator-supplied candidate host to the run inventory, sourced from the discovery worker. */
export function addCandidateCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'candidate'>,
): void {
  if (run.phase === 'complete') throw new Error('Add the host to the project for the next run.')
  if (run.candidates.some(candidate => candidate.origin === input.candidate.origin)) {
    throw new Error('This host is already in the inventory.')
  }
  const asset = host.projects.saveCandidate(
    run.projectId,
    { ...input.candidate, includeSubdomains: input.candidate.includeSubdomains ?? false },
    false,
  )
  const discovery = host
    .workerList(run.id)
    .find(worker => worker.phase === 'discovery' && worker.assetId === null)
  const source = discovery && host.recordInventory(run, discovery, 'Candidate source', [asset])
  const candidate = source ? { ...asset, sourceEvidenceId: source.id } : asset
  host.updateRun(run.id, { candidates: [...run.candidates, candidate] })
  host.session.event(run.id, 'asset.candidate', 'Added a candidate host awaiting scope review.', {
    id: asset.id,
    origin: asset.origin,
    actorId: host.session.workspace.actorId,
    sourceEvidenceId: source?.id,
  })
}

/** `message`: Operator message to the coordinator thread, mirrored onto the board. */
export function operatorMessageCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'message'>,
  canUseModel: boolean,
): void {
  // Mirror operator text onto the board (defaulting plain text to @coordinator) while
  // keeping the legacy coordinator thread fully functional for v2–v4 compatibility.
  try {
    const allowed = host.boardHandleAllowList(run.id)
    const parsed = parseBoardMentions(input.message).filter(
      handle => allowed.has(handle) || handle === 'all',
    )
    const targets = parsed.length ? parsed : ['coordinator']
    host.postBoardMessage(run, {
      authorHandle: 'operator',
      authorRole: 'operator',
      kind: targets.length === 1 && targets[0] === 'coordinator' ? 'note' : 'handoff',
      body: input.message,
      mentions: targets,
      sourceOrigins: [...host.approvedOriginsFor(run)],
    })
  } catch {
    // Board mirroring is advisory; legacy operator messaging must never regress.
  }
  const questionId = host.session.message(run.id, run.coordinatorId, 'operator', input.message)
  host.session.event(run.id, 'coordinator.message', 'Coordinator message received.')
  if (run.status !== 'running') {
    const workers = host.workerList(run.id)
    const history = workerHistory(run, workers)
    const count = workers.filter(
      worker => worker.status === 'complete' && !history.has(worker.id),
    ).length
    const complete =
      count === 1 ? '1 assignment is complete.' : `${count} assignments are complete.`
    host.session.message(
      run.id,
      run.coordinatorId,
      'kovo',
      `The run is ${run.status}. ${complete} See Workflow for the next available action.`,
      questionId,
    )
  } else if (!canUseModel) {
    host.session.message(
      run.id,
      run.coordinatorId,
      'kovo',
      'This run needs a configured model profile. Open Settings to add a model profile.',
      questionId,
    )
  }
}

/** `board_post`: Operator board post restricted to roster handles (or @all). */
export function boardPostCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'board_post'>,
): void {
  const allowed = host.boardHandleAllowList(run.id)
  const parsed = [
    ...new Set(
      (input.mentions ?? parseBoardMentions(input.body))
        .map(handle => normalizeBoardHandle(handle))
        .filter((handle): handle is string => Boolean(handle)),
    ),
  ]
  const mentions = parsed.filter(handle => allowed.has(handle) || handle === 'all')
  const rejected = parsed.filter(handle => !allowed.has(handle) && handle !== 'all')
  if (rejected.length) throw new Error(`Cannot mention unknown board handle @${rejected[0]}.`)
  host.postBoardMessage(run, {
    authorHandle: 'operator',
    authorRole: 'operator',
    kind: input.kind ?? (mentions.some(handle => handle !== 'coordinator') ? 'handoff' : 'note'),
    body: input.body,
    mentions,
    replyToSeq: input.replyToSeq ?? null,
    sourceOrigins: [...host.approvedOriginsFor(run)],
  })
}

/** `inject_hint`: Queue a redacted operator steering hint as a high-priority chain step. */
export function injectHintCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'inject_hint'>,
): void {
  if (run.phase === 'complete') throw new Error('Cannot inject a hint into a completed run.')
  const cleanHint = redact(input.hint)
  const targetAsset = input.targetAssetId
    ? run.candidates.find(c => c.id === input.targetAssetId && run.approved.includes(c.id))
    : run.candidates.find(c => run.approved.includes(c.id))
  host.session.message(run.id, run.coordinatorId, 'operator', `Steering hint: ${cleanHint}`)
  if (targetAsset) {
    host.addChainStep(run, {
      title: `Operator hint · ${new URL(targetAsset.origin).hostname}`,
      hypothesis: cleanHint,
      category: 'misconfig-exposure',
      priority: 95,
      targetAssetIds: [targetAsset.id],
      sourceOrigins: [targetAsset.origin],
    })
  }
  host.session.event(run.id, 'hint.injected', 'Operator steering hint queued for the planner.', {
    hint: cleanHint,
    targetAssetId: targetAsset?.id ?? null,
  })
}

/** `cancel_step`: Cancel a chain step and its assigned worker. */
export function cancelStepCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'cancel_step'>,
): void {
  const step = host.session.db
    .select()
    .from(tables.chainSteps)
    .where(and(eq(tables.chainSteps.runId, run.id), eq(tables.chainSteps.id, input.stepId)))
    .get()
  if (!step) throw new Error('Chain step not found.')
  host.updateChainStep(step.id, { status: 'canceled', assignedWorkerId: null })
  if (step.assignedWorkerId) {
    host.updateWorker(step.assignedWorkerId, {
      status: 'canceled',
      outcome: 'Canceled by operator.',
      lease: null,
      leaseExpiresAt: null,
    })
  }
  host.session.event(run.id, 'chain_step.canceled', `Canceled step #${step.seq}: ${step.title}`, {
    stepId: step.id,
  })
}

/** `raise_budget`: Revise run budgets / rate limits and optionally resume a budget-paused run. */
export function raiseBudgetCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'raise_budget'>,
): void {
  if (['complete', 'stopped', 'failed'].includes(run.status)) {
    throw new Error('Cannot revise budget after a run has ended.')
  }
  const patch: Partial<Run> = {}
  if (input.budgetUsd !== undefined) {
    if (input.budgetUsd <= run.spentUsd)
      throw new Error('New USD budget must exceed current spend.')
    patch.budgetUsd = input.budgetUsd
  }
  if (input.budgetRequests !== undefined) {
    if (input.budgetRequests !== 0 && input.budgetRequests <= run.spentRequests) {
      throw new Error('New request cap must be 0 (unlimited) or exceed current requests used.')
    }
    patch.budgetRequests = input.budgetRequests
  }
  if (input.maxRpsPerOrigin !== undefined) {
    patch.maxRpsPerOrigin = input.maxRpsPerOrigin
  }
  if (Object.keys(patch).length > 0) {
    host.updateRun(run.id, patch)
  }
  const updated = host.run(run.id)
  const stillExceeded =
    updated.spentUsd >= updated.budgetUsd ||
    (updated.budgetRequests > 0 && updated.spentRequests >= updated.budgetRequests)
  const resumed = Boolean(
    input.resume && !stillExceeded && (run.status === 'budget_paused' || run.status === 'paused'),
  )
  if (resumed) {
    host.setStatus(updated, 'running')
  }
  host.session.event(run.id, 'budget.raised', 'Run budget updated.', { ...patch, resumed })
}

/** `retest_finding`: Queue a one-click Verify Fix retest of a finding with a Declarative Replay Spec. */
export function retestFindingCommand(
  host: RunsFacadeHost,
  run: Run,
  input: CommandOf<'retest_finding'>,
): void {
  const row = host.session.db
    .select()
    .from(tables.findings)
    .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, input.findingId)))
    .get()
  if (!row) throw new Error('Finding not found.')
  // L2: Verify Fix retests confirmed findings only — never a lead, advisory, or vetoed/pending row with a stray spec.
  if (row.status !== 'confirmed') {
    throw new InvariantError(
      'invariant.retest_confirmed_only',
      `Only confirmed findings support one-click Verify Fix retest (finding is "${row.status}").`,
    )
  }
  if (!row.replaySpecId)
    throw new Error(
      'Only findings with a Declarative Replay Spec support one-click Verify Fix retest.',
    )
  const specRow = host.findings.getReplaySpec(run.id, row.replaySpecId)
  const approvedOrigins = new Set(
    run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin),
  )
  const retestPolicy = host.scopePolicy(run)
  if (
    specRow.sourceOrigins.some(
      o => !approvedOrigins.has(o) && !isProvenanceOriginAllowed(retestPolicy, o),
    )
  ) {
    throw new Error(
      'Cannot retest because one or more origins in this replay spec are no longer in approved scope.',
    )
  }
  const asset = run.candidates.find(c => c.id === row.assetId)
  // kovo-cap: render:worker title preview
  const worker = host.makeWorker(
    run,
    'retest',
    asset,
    `Verify Fix · ${row.finding.title.slice(0, 80)}`,
    `Re-run declarative replay spec ${specRow.id} to verify whether "${row.finding.title}" is fixed.`,
    {
      stepId: row.id,
      sourceOrigins: specRow.sourceOrigins,
    },
  )
  host.session.event(
    run.id,
    'retest.queued',
    `Queued Verify Fix retest for "${row.finding.title}".`,
    {
      findingId: row.id,
      replaySpecId: specRow.id,
      assignmentId: worker.id,
    },
  )
}
