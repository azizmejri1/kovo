/**
 * RPC handlers for unverified leads (`src/actions-triage.ts`): dismiss a lead, or ask the
 * coordinator to re-verify one. A lead is an observation the confirmation kernel did NOT confirm;
 * these handlers never touch machine verdicts, severities, or confirmation receipts.
 *
 * - `dismissLead` records an operator `false_positive` triage on the backing finding, and only when
 *   that finding is still unverified (`needs_review` / `pending` / `inconclusive`): confirmed or
 *   static-advisory findings are triaged from the finding inspector, never through the leads path.
 * - `reverifyLead` enqueues a host-composed `inject_hint` run command (the command the Queue's
 *   follow-ups send) and wakes execution; the hint is composed here from structured lead fields, so
 *   the client contributes nothing free-form beyond the operator note.
 */
import { randomUUID } from 'node:crypto'
import type { FindingStatus } from '../../../domain.ts'
import type { ActionContext } from '../action-context.ts'

/** Finding statuses that make a row an unverified lead (mirrors the browser lead projection). */
const LEAD_FINDING_STATUSES = [
  'needs_review',
  'pending',
  'inconclusive',
] as const satisfies readonly FindingStatus[]

/** The `inject_hint` command's goal-text length limit (`goalText` in `src/domain.ts`). */
const HINT_TEXT_LIMIT = 2000 // kovo-cap: render:inject_hint goalText schema limit

interface DismissLeadInput {
  runId: string
  findingId: string
  notes?: string
}

interface ReverifyLeadInput {
  requestId?: string
  runId: string
  title: string
  origin?: string
  targetAssetId?: string
  missingFact?: string
  rejectCode?: string
  note?: string
}

function originHost(origin: string | undefined): string | null {
  if (!origin) return null
  try {
    return new URL(origin).host || null
  } catch {
    return null
  }
}

/** Coordinator hint for a re-verification request: lead identity, recorded gap facts, operator note. */
function leadReverifyHint(input: ReverifyLeadInput): string {
  const where = originHost(input.origin)
  const parts = [
    `Re-verify unverified lead "${input.title.trim()}"${where ? ` on ${where}` : ''} through the confirmation kernel.`,
    input.missingFact?.trim() ? `Missing fact: ${input.missingFact.trim()}.` : null,
    input.rejectCode?.trim() ? `Previous reject code: ${input.rejectCode.trim()}.` : null,
    input.note?.trim() ? `Operator note: ${input.note.trim()}` : null,
  ]
  return parts.filter(Boolean).join(' ').slice(0, HINT_TEXT_LIMIT)
}

function dismissLead({ store, findings }: ActionContext, data: DismissLeadInput) {
  const isOpenLead = store()
    .queryFindings(data.runId, { status: LEAD_FINDING_STATUSES, includeSuperseded: true })
    .some(f => f.id === data.findingId)
  if (!isOpenLead) {
    throw new Error(
      'Only unverified leads can be dismissed here; triage confirmed findings from the finding inspector.',
    )
  }
  return findings().triageFinding(
    data.findingId,
    { status: 'false_positive', ...(data.notes !== undefined ? { notes: data.notes } : {}) },
    { runId: data.runId },
  )
}

function reverifyLead({ runs, execution }: ActionContext, data: ReverifyLeadInput) {
  const result = runs().command({
    requestId: data.requestId ?? randomUUID(),
    runId: data.runId,
    action: 'inject_hint',
    hint: leadReverifyHint(data),
    ...(data.targetAssetId ? { targetAssetId: data.targetAssetId } : {}),
  })
  execution().wake()
  return result
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)`. */
export const leadsRpc = Object.freeze({
  dismissLead,
  reverifyLead,
})
