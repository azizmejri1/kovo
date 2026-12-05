import { and, asc, eq } from 'drizzle-orm'
import { workerHistory } from '../../../domain.ts'
import { agentTurn, coordinatorPrompt } from '../../runtime/agent/agent-session.ts'
import { llmRunHooks } from '../exec-exchange.ts'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { messages } from '../../storage/schema.ts'
import type { Run } from '../../store.ts'
import type { CoordinatorTask, ExecReconPlannerHost } from './exec-recon-planner-state.ts'

/** Coordinator chat turn for `ExecReconPlanner.startCoordinator` (answers the oldest unanswered operator question). */
export function startReconCoordinatorChat(
  host: ExecReconPlannerHost,
  run: Run,
  profiles: readonly ResolvedModelProfile[],
) {
  if (host.coordinator.has(run.id)) return
  const thread = host.storage.db
    .select()
    .from(messages)
    .where(and(eq(messages.runId, run.id), eq(messages.threadId, run.coordinatorId)))
    .orderBy(asc(messages.createdAt))
    .all()
  const answered = new Set(thread.map(item => item.replyTo))
  const next = thread.find(
    item =>
      item.role === 'operator' &&
      !answered.has(item.id) &&
      item.id !== run.reviewPlan?.goalMessageId &&
      !item.content.startsWith('Steering hint:') &&
      host.shouldCoordinatorAnswer(item.content),
  )
  if (!next) return
  host.resetBoardHops(run)

  const controller = new AbortController()
  const task: CoordinatorTask = {
    controller,
    goalRevision: run.goalRevision,
    scopeRevision: run.scopeRevision,
  }
  host.coordinator.set(run.id, task)

  const detail = host.storage.runDetail(run.id)
  const history = workerHistory(run, detail.assignments)
  const currentWorkers = detail.assignments.filter(worker => !history.has(worker.id))
  const prompt = coordinatorPrompt({
    phase: run.phase,
    status: run.status,
    approved: run.approved.length,
    queued: currentWorkers.filter(w => w.status === 'queued').length,
    complete: currentWorkers.filter(w => w.status === 'complete').length,
    question: next.content,
    capabilityTier: run.capabilityTier,
    facts: detail.facts.filter(f => !f.tainted).length,
    confirmedFindings: detail.findings.filter(f => f.status === 'confirmed').length,
    pendingFindings: detail.findings.filter(f => f.status === 'pending').length,
    pendingApprovals: detail.approvals.filter(a => a.status === 'pending').length,
    spentUsd: run.spentUsd,
    budgetUsd: run.budgetUsd,
    spentRequests: run.spentRequests,
    budgetRequests: run.budgetRequests === 0 ? 'unlimited' : run.budgetRequests,
    turnsUsed: run.turnsUsed,
  })

  const runTurn = async (signal: AbortSignal) => {
    try {
      const answer = await agentTurn({
        directory: host.storage.directory,
        sessionId: run.coordinatorId,
        requestId: `${next.id}:${run.goalRevision}:${run.scopeRevision}`,
        profiles: resolveProfilePoolForRole('fast', profiles),
        scenario: 'coordinator',
        roleAffinity: 'fast',
        thinkingLevel: 'off',
        prompt,
        signal,
        ...llmRunHooks(host.storage, run.id),
      })
      if (!host.currentCoordinator(run.id, task)) return
      host.storage.transaction(() => {
        host.storage.message(run.id, run.coordinatorId, 'coordinator', answer, next.id)
        host.storage.event(run.id, 'coordinator.reply', 'The coordinator replied.')
      })
    } catch {
      if (!host.currentCoordinator(run.id, task)) return
      host.storage.transaction(() => {
        host.storage.message(
          run.id,
          run.coordinatorId,
          'kovo',
          'The coordinator could not reach the model. Review the workflow for current progress.',
          next.id,
        )
        host.storage.event(
          run.id,
          'coordinator.unavailable',
          'The coordinator could not complete its reply.',
        )
      })
    } finally {
      host.coordinator.delete(run.id)
    }
  }

  if (host.spawnRunTask) {
    host.spawnRunTask(run.id, 'coordinator', runTurn, { controller })
  } else {
    void runTurn(controller.signal)
  }
}
