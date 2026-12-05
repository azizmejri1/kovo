/**
 * RPC handlers for unverified leads (`src/actions-triage.ts`): list a run's kernel-rejected
 * verification leads, dismiss a lead, or ask the coordinator to re-verify one. A lead is an
 * observation the confirmation kernel did NOT confirm; these handlers never touch machine verdicts,
 * severities, or confirmation receipts.
 *
 * - `listVerificationLeads` reads the finding-free C19 `verification_leads` store (live leads only:
 *   superseded rows stay hidden unless asked for).
 * - With a `leadId`, dismiss / re-verify move the stored lead's operator disposition
 *   (`dismissed` / `reverify_requested`); without one they act on the legacy finding-backed lead.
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
import {
  buildStoredLeadRecord,
  selectStoredLeads,
  type UnverifiedLeadRecord,
} from '../export/leads-export.ts'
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
  /** Legacy finding-backed lead. */
  findingId?: string
  /** C19 stored verification lead (`verification_leads.id`). */
  leadId?: string
  notes?: string
}

interface ReverifyLeadInput {
  requestId?: string
  runId: string
  leadId?: string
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

interface ListVerificationLeadsInput {
  runId: string
  includeSuperseded?: boolean
}

function listVerificationLeads(
  { store }: ActionContext,
  data: ListVerificationLeadsInput,
): { runId: string; leads: UnverifiedLeadRecord[] } {
  const db = store()
  db.run(data.runId) // fails fast on an unknown run
  const rows = db.listVerificationLeadsForRun(data.runId, {
    includeSuperseded: data.includeSuperseded === true,
  })
  // The same secret-free record `leads.json` exports (one projection for every lead surface).
  const live = data.includeSuperseded === true ? rows : selectStoredLeads(rows)
  return { runId: data.runId, leads: live.map(buildStoredLeadRecord) }
}

/** Secret-free disposition receipt for a stored lead. */
function leadDisposition(lead: { id: string; operatorDisposition: string }) {
  return { leadId: lead.id, disposition: lead.operatorDisposition }
}

function dismissLead({ store, findings }: ActionContext, data: DismissLeadInput) {
  if (data.leadId) {
    return leadDisposition(
      store().setVerificationLeadDisposition(data.runId, data.leadId, 'dismissed', data.notes),
    )
  }
  if (!data.findingId) throw new Error('A lead id or finding id is required.')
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

function reverifyLead({ runs, execution, store }: ActionContext, data: ReverifyLeadInput) {
  if (data.leadId) {
    store().setVerificationLeadDisposition(data.runId, data.leadId, 'reverify_requested', data.note)
  }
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
  listVerificationLeads,
  dismissLead,
  reverifyLead,
})
