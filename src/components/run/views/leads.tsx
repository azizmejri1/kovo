// Unverified Leads tab (Findings → Leads): every lead as a `LeadDisclosureCard`, kept apart from
// confirmed findings so no lead is ever counted, ranked or styled as one. Open leads first;
// operator-dismissed leads follow in a quiet section. Actions are real server functions only
// (`src/server/app/rpc/leads.ts`): Dismiss records an operator false-positive triage on the
// backing row (server-rejected for confirmed findings); Re-verify asks the coordinator to
// re-attempt confirmation (host-composed `inject_hint`) while the run can still plan. Kernel-rejected
// C19 verification leads (finding-free `verification_leads` store) are listed alongside and are
// dismissed / re-verified by their stored lead id.
import { useEffect, useMemo, useState } from 'react'
import {
  dismissLeadAction,
  listVerificationLeadsAction,
  reverifyLeadAction,
} from '../../../actions-triage.ts'
import type { RunLead } from '../../../report-summary.ts'
import { useRun, useRunModel, useVerdict } from '../data.tsx'
import { EmptyState } from '../display.tsx'
import { fmtN, host, operatorErrorCopy, plural } from '../format.ts'
import { StatusGlyph } from '../glyphs.tsx'
import { useLinks, useNav } from '../nav.tsx'
import { useToast } from '../toast.tsx'
import { runBtn } from '../tw.ts'
import { LeadDisclosureCard } from './lead-disclosure-card.tsx'
import type { LeadReverifyState, LeadTraceView } from './lead-disclosure-card.tsx'

function leadMatches(l: RunLead, q: string): boolean {
  if (!q) return true
  const hay = [l.title, l.origin, l.rejectCode, l.missingFact, l.witnessKind, l.gap]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every(t => hay.includes(t))
}

type StoredLeadWire = Awaited<ReturnType<typeof listVerificationLeadsAction>>['leads'][number]

/** Project one stored verification lead into the tab's lead card shape (no severity). */
function storedRunLead(l: StoredLeadWire, fallbackOrigin: string): RunLead {
  return {
    id: `lead:${l.leadId ?? l.title}`,
    findingId: null,
    title: l.title,
    origin: l.origin ?? fallbackOrigin,
    rejectCode: l.rejectCode,
    missingFact: l.missingFact,
    witnessKind: l.witnessKind,
    gap: null,
    trace: l.exchangeIds.map(exchangeId => ({ exchangeId })),
    state: l.status === 'dismissed' ? 'dismissed' : 'open',
    createdAt: null,
  }
}

/** Stored (kernel-rejected) leads of the run, refetched whenever the run model refreshes. */
function useStoredLeads(runId: string, origin: string, refreshKey: unknown) {
  const [stored, setStored] = useState<{ leads: RunLead[]; ids: Map<string, string> }>({
    leads: [],
    ids: new Map(),
  })
  useEffect(() => {
    let off = false
    listVerificationLeadsAction({ data: { runId } })
      .then(res => {
        if (off) return
        const ids = new Map<string, string>()
        const leads = res.leads.map(l => {
          const lead = storedRunLead(l, origin)
          if (l.leadId) ids.set(lead.id, l.leadId)
          return lead
        })
        setStored({ leads, ids })
      })
      .catch(() => {
        // A stale / failed read leaves the finding-backed leads intact; the next refresh retries.
        if (!off) setStored({ leads: [], ids: new Map() })
      })
    return () => {
      off = true
    }
  }, [runId, origin, refreshKey])
  return stored
}

export function LeadsView({
  filter = '',
  onClearFilter,
}: {
  filter?: string
  onClearFilter?: () => void
}) {
  const model = useRunModel()
  const verdict = useVerdict()
  const { refresh, pending } = useRun()
  const links = useLinks()
  const nav = useNav()
  const toast = useToast()
  const [busyId, setBusyId] = useState<string | null>(null)
  const run = model.run
  const stored = useStoredLeads(run.id, run.candidates[0]?.origin ?? '', verdict.leads)
  const allLeads = useMemo(() => [...verdict.leads, ...stored.leads], [verdict.leads, stored.leads])

  const leads = useMemo(
    () => allLeads.filter(l => leadMatches(l, filter)),
    [allLeads, filter],
  )
  const open = leads.filter(l => l.state === 'open')
  const dismissed = leads.filter(l => l.state === 'dismissed')

  const live =
    run.phase !== 'complete' &&
    !['complete', 'stopped', 'failed'].includes(run.status) &&
    run.status !== 'waiting'
  const reverify: LeadReverifyState = live
    ? { enabled: true, reason: null }
    : {
        enabled: false,
        reason:
          run.status === 'waiting'
            ? 'Start the run to re-verify leads.'
            : 'The run has ended; start a new run to re-verify.',
      }

  const traceOf = (l: RunLead): LeadTraceView[] =>
    l.trace.map(t => {
      const x = model.exchangeById.get(t.exchangeId)
      return {
        exchangeId: t.exchangeId,
        method: x?.method ?? null,
        path: x?.pathAndQuery ?? null,
        status: x?.status ?? null,
      }
    })

  const dismiss = async (l: RunLead, note: string) => {
    const leadId = stored.ids.get(l.id)
    if (!l.findingId && !leadId) return
    setBusyId(l.id)
    try {
      await dismissLeadAction({
        data: {
          runId: run.id,
          ...(leadId ? { leadId } : { findingId: l.findingId! }),
          ...(note ? { notes: note } : {}),
        },
      })
      await refresh()
      toast.show('Lead dismissed', { icon: 'check', sub: l.title })
    } catch (e) {
      toast.show(e instanceof Error ? e.message : 'Kovo could not dismiss this lead.', {
        tone: 'error',
      })
    } finally {
      setBusyId(null)
    }
  }

  const reverifyLead = async (l: RunLead, note: string) => {
    setBusyId(l.id)
    try {
      const asset = run.candidates.find(c => c.origin === l.origin && run.approved.includes(c.id))
      await reverifyLeadAction({
        data: {
          runId: run.id,
          ...(stored.ids.has(l.id) ? { leadId: stored.ids.get(l.id)! } : {}),
          title: l.title,
          ...(l.origin ? { origin: l.origin } : {}),
          ...(asset ? { targetAssetId: asset.id } : {}),
          ...(l.missingFact ? { missingFact: l.missingFact } : {}),
          ...(l.rejectCode ? { rejectCode: l.rejectCode } : {}),
          ...(note ? { note } : {}),
        },
      })
      await refresh()
      toast.show('Re-verification requested', { icon: 'replay', sub: l.title })
    } catch (e) {
      toast.show(operatorErrorCopy(e) || 'Kovo could not request re-verification.', {
        tone: 'error',
      })
    } finally {
      setBusyId(null)
    }
  }

  if (!allLeads.length) {
    return (
      <EmptyState icon="findings" title="No unverified leads">
        Every observation in this run was either confirmed by automated replay or ruled out.
      </EmptyState>
    )
  }
  if (!leads.length) {
    return (
      <EmptyState
        icon="search"
        title="No leads match"
        action={
          onClearFilter ? (
            <button type="button" className={runBtn()} onClick={onClearFilter}>
              Clear filter
            </button>
          ) : undefined
        }
      >
        Try a different filter.
      </EmptyState>
    )
  }

  const card = (l: RunLead) => (
    <LeadDisclosureCard
      key={l.id}
      lead={l}
      trace={traceOf(l)}
      reverify={reverify}
      canDismiss={Boolean(l.findingId || stored.ids.has(l.id)) && l.state === 'open'}
      busy={busyId === l.id || pending > 0}
      onOpenTrace={id => links.exchange(id)}
      onOpenFinding={id => nav.select({ kind: 'finding', id })}
      onDismiss={note => void dismiss(l, note)}
      onReverify={note => void reverifyLead(l, note)}
    />
  )

  return (
    <div
      data-slot="leads-view"
      className="mx-auto flex w-full min-w-0 max-w-[880px] flex-col gap-3 px-[18px] py-3.5"
    >
      <p data-slot="leads-summary" className="m-0 text-[12.5px] leading-[19px] text-fg-muted">
        {plural(open.length, 'open lead')}
        {dismissed.length > 0 ? ` · ${dismissed.length} dismissed` : ''}
        {' — '}observed but not confirmed by automated replay. Leads are never counted as findings
        and carry no severity.
      </p>
      {open.map(card)}
      {dismissed.length > 0 && (
        <h3 className="m-0 mt-1 text-[11.5px] font-medium text-fg-subtle">Dismissed leads</h3>
      )}
      {dismissed.map(card)}
    </div>
  )
}

/** Report's "Unverified leads" section: titles + host only (no severity), never inside the findings table. */
export function ReportLeadsSection(props: {
  leads: readonly { id: string; title: string; origin: string }[]
  headingClassName: string
  bodyClassName: string
}) {
  if (!props.leads.length) return null
  return (
    <section data-slot="report-leads" aria-label="Unverified leads">
      <h2 className={props.headingClassName}>
        Unverified leads{' '}
        <span className="font-normal tabular-nums text-fg-subtle">{fmtN(props.leads.length)}</span>
      </h2>
      <p className={props.bodyClassName}>
        Observed but not confirmed by automated replay. Leads carry no severity and are not counted
        as findings.
      </p>
      <ul className="m-0 mt-1.5 list-none p-0">
        {props.leads.map(f => (
          <li
            key={f.id}
            data-lead-fid={f.id}
            className="flex min-w-0 items-center gap-2 border-b border-line py-1.5 text-[12.5px]"
          >
            <StatusGlyph status="needs_review" />
            <span className="min-w-0 flex-1 truncate text-fg" title={f.title}>
              {f.title || 'Untitled lead'}
            </span>
            {f.origin && (
              <span className="max-w-[40%] flex-none truncate font-mono text-[12px] text-fg-subtle">
                {host(f.origin)}
              </span>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
