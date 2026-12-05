// Lead disclosure card: one unverified lead, rendered so it can never be mistaken for a finding.
// (1) an amber "Unverified Lead — Not Confirmed" banner, (2) the observed host wire trace as
// clickable rows, (3) the exact reject code, missing fact and witness kind (or "Not recorded"),
// (4) dismiss / re-verify actions with an optional operator note. Deliberately absent: severity
// glyphs, "Confirmed" badges, Verify Fix and patch actions — a lead has no confirmed impact.
import { useState } from 'react'
import type { RunLead } from '../../../report-summary.ts'
import { HostLabel } from '../display.tsx'
import { host } from '../format.ts'
import { Icon } from '../icons.tsx'
import { cn, runBtn } from '../tw.ts'

/** One trace row resolved against the loaded exchange window (fields null when not loaded). */
export interface LeadTraceView {
  exchangeId: string
  method: string | null
  path: string | null
  status: number | null
}

export interface LeadReverifyState {
  enabled: boolean
  /** Why re-verify is unavailable (shown as the button title and helper copy). */
  reason: string | null
}

export interface LeadDisclosureCardProps {
  lead: RunLead
  trace: readonly LeadTraceView[]
  reverify: LeadReverifyState
  /** False when the lead has no backing row the server can dismiss. */
  canDismiss: boolean
  busy: boolean
  onOpenTrace: (exchangeId: string) => void
  onOpenFinding?: (findingId: string) => void
  onDismiss: (note: string) => void
  onReverify: (note: string) => void
}

const NOT_RECORDED = 'Not recorded'
const REVERIFY_TITLE = 'Ask the coordinator to re-verify this lead'
const DISMISS_TITLE = 'Dismiss this lead as a false positive'
const NO_DISMISS_TITLE = 'This lead has no backing row to dismiss yet'
const CARD_BTN = 'h-auto min-h-[26px] whitespace-normal py-1 text-left shadow-none'

function FactRow(p: { label: string; value: string | null; slot: string; prose?: boolean }) {
  const { label, value, slot } = p
  return (
    <div className="flex min-w-0 items-baseline gap-2">
      <dt className="w-[104px] flex-none text-[11.5px] text-fg-subtle">{label}</dt>
      <dd
        data-slot={slot}
        data-recorded={value ? 'true' : 'false'}
        className={cn(
          'm-0 min-w-0 flex-1 break-words text-[12px] leading-[18px]',
          !p.prose && 'font-mono',
          value ? (p.prose ? 'text-fg-muted' : 'text-fg') : 'text-fg-subtle',
        )}
      >
        {value ?? NOT_RECORDED}
      </dd>
    </div>
  )
}

function TraceRow({ row, onOpen }: { row: LeadTraceView; onOpen: (id: string) => void }) {
  const label =
    [row.method, row.path].filter(Boolean).join(' ') || 'Exchange …' + row.exchangeId.slice(-8)
  return (
    <button
      type="button"
      data-slot="lead-trace-row"
      data-exchange-id={row.exchangeId}
      title={'Open exchange ' + row.exchangeId}
      className={cn(
        runBtn({ variant: 'ghost', size: 'none' }),
        CARD_BTN,
        'flex w-full min-w-0 items-center justify-start gap-2 rounded-[6px] px-2 text-[12px] font-normal',
      )}
      onClick={() => onOpen(row.exchangeId)}
    >
      <Icon name="exchanges" className="flex-none text-fg-subtle" />
      <span className="min-w-0 flex-1 break-all font-mono text-fg-muted">{label}</span>
      {row.status != null && (
        <span className="num flex-none font-mono text-fg-subtle">{row.status}</span>
      )}
    </button>
  )
}

export function LeadDisclosureCard(props: LeadDisclosureCardProps) {
  const { lead, trace, reverify, canDismiss, busy } = props
  // Local, keyed by the parent per lead id: SSE refreshes re-render the card without clobbering input.
  const [note, setNote] = useState('')
  const dismissed = lead.state === 'dismissed'
  const noteId = 'lead-note-' + lead.id
  return (
    <article
      data-slot="lead-disclosure-card"
      data-lead-id={lead.id}
      data-lead-state={lead.state}
      aria-label={'Unverified lead: ' + lead.title}
      className={cn(
        'min-w-0 rounded-[10px] bg-raise p-3 shadow-[0_0_0_1px_var(--line-2),var(--shadow-sm)]',
        dismissed && 'opacity-70',
      )}
    >
      <div
        data-slot="lead-disclosure-banner"
        role="note"
        className="mb-2.5 flex min-w-0 items-start gap-2 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]"
      >
        <Icon name="alert" className="mt-0.5 flex-none text-warn" />
        <span className="min-w-0">
          <b className="font-medium text-fg">Unverified Lead — Not Confirmed</b>
          {' — '}Kovo observed this behavior but automated replay did not confirm it. It is not a
          finding, carries no severity, and is excluded from every confirmed count.
        </span>
      </div>

      <h3 className="m-0 mb-1 break-words text-[14px] font-semibold leading-5 text-fg">
        {lead.title}
      </h3>
      <div className="mb-2.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-fg-subtle">
        {lead.origin && (
          <span className="min-w-0 font-mono">
            <HostLabel host={host(lead.origin)} quiet max={40} />
          </span>
        )}
        {dismissed && <span data-slot="lead-dismissed">Dismissed</span>}
        {lead.findingId && props.onOpenFinding && (
          <button
            type="button"
            className={cn(runBtn({ variant: 'link', size: 'none' }), 'whitespace-normal')}
            onClick={() => props.onOpenFinding?.(lead.findingId!)}
          >
            Open evidence
            <Icon name="arrowR" />
          </button>
        )}
      </div>

      <dl className="m-0 mb-2.5 flex flex-col gap-1">
        <FactRow label="Reject code" value={lead.rejectCode} slot="lead-reject-code" />
        <FactRow label="Missing fact" value={lead.missingFact} slot="lead-missing-fact" />
        <FactRow label="Witness kind" value={lead.witnessKind} slot="lead-witness-kind" />
        {lead.gap && <FactRow label="Proof gap" value={lead.gap} slot="lead-gap" prose />}
      </dl>

      <section aria-label="Observed host wire trace" className="mb-2.5">
        <h4 className="m-0 mb-1 text-[11.5px] font-medium text-fg-subtle">Observed wire trace</h4>
        {trace.length ? (
          <div className="flex flex-col gap-0.5">
            {trace.map(row => (
              <TraceRow key={row.exchangeId} row={row} onOpen={props.onOpenTrace} />
            ))}
          </div>
        ) : (
          <p data-slot="lead-trace-empty" className="m-0 text-[12px] text-fg-subtle">
            No host exchanges were recorded for this lead.
          </p>
        )}
      </section>

      {!dismissed && (
        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={noteId} className="text-[11.5px] text-fg-subtle">
            Operator note (optional)
          </label>
          <input
            id={noteId}
            data-slot="lead-note"
            type="text"
            value={note}
            maxLength={4000}
            placeholder="Why dismiss, or what to try on re-verify"
            onChange={e => setNote(e.target.value)}
            className="h-[28px] w-full min-w-0 rounded-control border border-line bg-panel px-2 text-[12.5px] text-fg outline-none focus:border-line-strong"
          />
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            <button
              type="button"
              data-slot="lead-reverify"
              className={cn(runBtn(), CARD_BTN)}
              disabled={busy || !reverify.enabled}
              title={reverify.enabled ? REVERIFY_TITLE : (reverify.reason ?? undefined)}
              onClick={() => props.onReverify(note.trim())}
            >
              <Icon name="replay" />
              Re-verify
            </button>
            <button
              type="button"
              data-slot="lead-dismiss"
              className={cn(runBtn({ variant: 'ghost' }), CARD_BTN)}
              disabled={busy || !canDismiss}
              title={canDismiss ? DISMISS_TITLE : NO_DISMISS_TITLE}
              onClick={() => {
                props.onDismiss(note.trim())
                setNote('')
              }}
            >
              <Icon name="x" />
              Dismiss
            </button>
            {!reverify.enabled && reverify.reason && (
              <span className="min-w-0 text-[11.5px] text-fg-subtle">{reverify.reason}</span>
            )}
          </div>
        </div>
      )}
    </article>
  )
}
