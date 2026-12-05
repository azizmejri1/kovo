// Run header. Row 1: breadcrumb + run title + actions (resume/pause, "…" menu, panel toggle).
// Row 2: the fixed-slot KPI strip ([U7]) — Status · Phase n/N · Spend · Requests · Elapsed ·
// Round — each slot a compact label over a tabular `<Num>` value with a reserved width, so a live
// tick never slices or shifts a digit. Denominators, then low-priority slots, drop whole when the
// strip is narrow; tokens, turns, mode, hosts and leases live in the "More telemetry" popover.
import { Link, useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { FormEvent, ReactNode, RefObject } from 'react'
import { downloadReportMarkdown, exportSarifAction, removeRun } from '../../actions.ts'
import {
  approvalPolicies,
  isHostNonDestructiveLease,
  MAX_APPROVAL_LEASE_USES,
  maxBudgetRequests,
  maxRpsPerOriginCeiling,
} from '../../domain.ts'
import type { ApprovalPolicy } from '../../domain.ts'
import { canOfferResumeButton, isRunDeleteBlocked, isRunEditable } from '../../shared/run-status.ts'
import type { RunActivity } from '../../shared/run-status.ts'
import { approvalPolicyMeta, capabilityTierMeta, RUN_PHASES, runLifecycleMeta, runLifecycleOf, runModeMeta, runModeOf, runPhaseOf } from '../run-state.ts'
import { CONFIGURE_MODEL_LABEL, MODEL_REQUIRED_TITLE, useQuickAddModel } from '../settings/ModelRequiredGate.tsx'
import { Dialog, DialogContent, DialogTitle } from '../ui/dialog.tsx'
import { useRun, useRunModel } from './data.tsx'
import type { Command } from './data.tsx'
import { HostLabel, Tag } from './display.tsx'
import { fmtAgo, fmtDur, fmtFullDateTime, fmtN, fmtTime, fmtUsd, host, plural, runLabel, short } from './format.ts'
import { StatusGlyph, TierBars } from './glyphs.tsx'
import { Icon } from './icons.tsx'
import type { IconName } from './icons.tsx'
import { useShortcuts } from './keyboard.tsx'
import { normFStatus, runStatusLabel } from './meta.ts'
import type { RiskTier } from './meta.ts'
import { Meter } from './motion.tsx'
import { useNav } from './nav.tsx'
import { Num } from './num.tsx'
import { useOverlays } from './overlays.tsx'
import { useToast } from './toast.tsx'
import { cn, runBtn, runDdItem, RW } from './tw.ts'

export const PUBLIC_MAX_RPS_CAP = 20

/** Live RPS slider ceiling: polite cap (20) on public targets, 100 on local-lab. */
export function effectiveRpsCap(environment: string): number {
  return environment === 'local-lab' ? maxRpsPerOriginCeiling : PUBLIC_MAX_RPS_CAP
}

/** Build a `raise_budget` command omitting unchanged budget fields so RPS-only edits succeed near cap. */
export function buildBudgetCommand(
  run: { status: string; budgetUsd: number; spentUsd: number; budgetRequests: number; spentRequests: number; maxRpsPerOrigin: number },
  draft: { usd: number; unlimited: boolean; cap: number; rps: number },
  rpsMax: number,
): Extract<Command, { action: 'raise_budget' }> | null {
  const usdChanged = draft.usd !== run.budgetUsd
  const nextBudgetRequests = draft.unlimited ? 0 : Math.min(maxBudgetRequests, Math.round(draft.cap))
  const reqChanged = nextBudgetRequests !== run.budgetRequests
  const clampedRps = Math.min(rpsMax, Math.max(1, Math.round(draft.rps)))
  const rpsChanged = clampedRps !== run.maxRpsPerOrigin
  const isBudgetPaused = run.status === 'budget_paused'
  if (!usdChanged && !reqChanged && !rpsChanged && !isBudgetPaused) return null
  const cmd: Extract<Command, { action: 'raise_budget' }> = {
    action: 'raise_budget',
    resume: isBudgetPaused,
  }
  if (usdChanged || (isBudgetPaused && run.spentUsd >= run.budgetUsd)) {
    cmd.budgetUsd = draft.usd
  }
  if (reqChanged || (isBudgetPaused && run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests)) {
    cmd.budgetRequests = draft.unlimited ? 0 : Math.max(run.spentRequests + 1, nextBudgetRequests)
  }
  if (rpsChanged) {
    cmd.maxRpsPerOrigin = clampedRps
  }
  return cmd
}

type Popover = 'menu' | 'budget' | 'policy' | 'leases' | 'scope' | 'goal' | 'telemetry' | null

/** Window event the run hero / banners dispatch to open the header's budget popover. */
export const OPEN_BUDGET_EVENT = 'kovo:open-budget'
export function openBudgetPopover() {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(OPEN_BUDGET_EVENT))
}

/**
 * Labelled phase track on the canonical `RUN_PHASES` (one model for the header, consent stepper
 * and workflow): `compact` is the header slot ("2/5 Threat model"), `stepper` the consent track.
 */
export function PhaseTrack({ phase, variant = 'compact', className }: { phase: string; variant?: 'compact' | 'stepper'; className?: string }) {
  const info = runPhaseOf(phase)
  const state = (i: number) => (info.done || i + 1 < info.index ? 'done' : i + 1 === info.index ? 'current' : 'todo')
  if (variant === 'stepper') {
    return <ol className={cn('m-0 grid list-none grid-cols-5 border-t border-line p-0', className)} aria-label={info.ariaLabel} data-testid="consent-stepper" data-phase-index={info.index}>
      {RUN_PHASES.map((p, i) => {
        const st = state(i)
        return <li
          key={p.key}
          aria-current={st === 'current' ? 'step' : undefined}
          className={cn(
            'relative pr-3 pt-2.5 text-[12px] leading-[17px] text-fg-subtle before:absolute before:-top-px before:left-0 before:right-3 before:h-0.5 before:content-[""]',
            st === 'current' ? 'before:bg-accent' : st === 'done' ? 'before:bg-fg-subtle' : 'before:bg-line-2',
          )}
        >
          <b className={cn('mb-0.5 block font-medium', st === 'current' ? 'text-fg' : 'text-fg-muted')}><span className="num text-fg-subtle">{i + 1}</span> {p.label}</b>
          {p.summary}
        </li>
      })}
    </ol>
  }
  return <span className={cn('inline-flex items-center gap-1.5', className)} role="img" aria-label={info.ariaLabel} data-phase-index={info.index}>
    <span className="inline-flex gap-0.5" aria-hidden="true">
      {RUN_PHASES.map((p, i) => <i key={p.key} className={cn('h-1 w-2 rounded-[2px]', state(i) === 'done' ? 'bg-fg-subtle' : state(i) === 'current' ? 'bg-accent' : 'bg-line-2')} />)}
    </span>
    <span className="tabular-nums text-fg-subtle" aria-hidden="true">{info.index}/{info.total}</span>
    <span className="text-fg" aria-hidden="true">{info.label}</span>
  </span>
}

/**
 * Fit the run line without ever slicing a number: hide denominators
 * (`data-rl-sub`) first, then items/parts by priority (`data-p`, lowest
 * first), and finally drop trailing items whole while the line still overflows.
 */
export function fitRunline(rl: HTMLElement): void {
  const overflows = () => rl.scrollWidth > rl.clientWidth + 1
  const all = [...rl.querySelectorAll<HTMLElement>('[data-rl-sub], [data-p], [data-rl]')]
  all.forEach(i => { i.style.display = '' })
  const subs = [...rl.querySelectorAll<HTMLElement>('[data-rl-sub]')]
  for (const it of subs) { if (!overflows()) break; it.style.display = 'none' }
  const ranked = [...rl.querySelectorAll<HTMLElement>('[data-p]')].sort((a, b) => Number(a.dataset.p) - Number(b.dataset.p))
  for (const it of ranked) { if (!overflows()) break; it.style.display = 'none' }
  const shown = () => [...rl.querySelectorAll<HTMLElement>('[data-rl]')].filter(x => x.style.display !== 'none')
  for (let vis = shown(); overflows() && vis.length > 1; vis = shown()) vis[vis.length - 1]!.style.display = 'none'
  const vis = shown()
  rl.querySelectorAll<HTMLElement>('[data-rl]').forEach(x => {
    if (x === vis[vis.length - 1]) x.dataset.lastv = 'true'
    else delete x.dataset.lastv
  })
}

/** Re-fit the run line on resize and whenever its content changes. */
function useFitRunline(ref: RefObject<HTMLDivElement | null>, deps: unknown[]) {
  useLayoutEffect(() => {
    const rl = ref.current
    if (!rl) return
    const fit = () => fitRunline(rl)
    fit()
    const ro = new ResizeObserver(fit)
    ro.observe(rl)
    return () => ro.disconnect()
  }, deps)
}

function download(content: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function deriveActiveLeaseGrants(detail: ReturnType<typeof useRun>['detail'], now = Date.now()) {
  const r = detail.run
  const activeLeases = (detail.approvalLeases ?? []).filter(
    lease =>
      lease.status === 'active' &&
      lease.scopeRevision === r.scopeRevision &&
      lease.expiresAt !== null &&
      lease.expiresAt > now &&
      (lease.maxUses === null || lease.uses < lease.maxUses),
  )
  return { activeLeases, totalGrants: activeLeases.length }
}

const rlItemClass =
  'mr-3 inline-flex flex-none flex-col items-start justify-center gap-px whitespace-nowrap border-r border-line py-0.5 pr-3 last:border-r-0 data-[lastv=true]:border-r-0'
const rlBtnClass =
  'group/rlb mr-3 inline-flex h-auto min-h-[22px] flex-none cursor-pointer flex-col items-start justify-center gap-px whitespace-nowrap rounded-none border-0 border-r border-line bg-transparent py-0.5 pl-0 pr-3 text-left font-sans text-[12.5px] font-normal text-inherit shadow-none last:border-r-0 data-[lastv=true]:border-r-0 hover:bg-transparent'
/** KPI slot caption above its value. */
const rlLabel = 'text-[10.5px] font-medium leading-[13px] text-fg-subtle'
/** KPI slot value row (one line, tabular). */
const rlValue = 'inline-flex h-4 items-center gap-1 leading-4 text-fg-muted'

export function RunHeader() {
  const { detail, send, pending, refresh } = useRun()
  // Resume restarts scanning, so it is gated on an enabled model profile (quick-add opens in place).
  const quickAddModel = useQuickAddModel(() => refresh())
  const model = useRunModel()
  const nav = useNav()
  const toast = useToast()
  const openScope = useOverlays().editScope
  const navigate = useNavigate()
  const router = useRouter()
  const r = detail.run
  const runTitle = runLabel(r.goal, r.label)
  const [pop, setPop] = useState<Popover>(null)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [editingLabel, setEditingLabel] = useState(false)
  const [labelDraft, setLabelDraft] = useState(r.label ?? '')
  const wrap = useRef<HTMLDivElement>(null)
  const rl = useRef<HTMLDivElement>(null)
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!editingLabel) setLabelDraft(r.label ?? '')
  }, [r.id, r.label, editingLabel])
  useEffect(() => {
    if (r.status !== 'running') return
    setNow(Date.now())
    const id = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [r.status])
  const dur = r.status === 'running' ? Math.max(0, now - r.createdAt) : Math.max(0, model.end - r.createdAt)
  const bPct = r.budgetUsd ? r.spentUsd / r.budgetUsd : 0
  const rPct = r.budgetRequests ? r.spentRequests / r.budgetRequests : 0
  const scopeN = model.scopeOrigins.length
  const { totalGrants } = deriveActiveLeaseGrants(detail)
  const editable = isRunEditable(detail.activity ?? r.status)
  const hasRunningLab = Boolean(detail.labTarget)
    || Boolean(detail.activity?.blockingReasons.some(reason => reason.code === 'running_lab_container'))
  const durLabel = fmtDur(dur)
  useFitRunline(rl, [r.status, r.phase, r.roundNo, r.spentUsd, r.budgetUsd, r.spentRequests, r.budgetRequests, durLabel.length])
  const lifecycle = runLifecycleOf(detail.activity?.lifecycle ?? r.status)
  const phaseInfo = runPhaseOf(r.phase)

  useEffect(() => {
    if (!pop) return
    const down = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node) && !(e.target as HTMLElement).closest?.('[data-rl-btn]')) setPop(null) }
    document.addEventListener('mousedown', down)
    return () => document.removeEventListener('mousedown', down)
  }, [pop])
  useShortcuts([{ key: 'Escape', allowInInput: true, run: () => setPop(null) }], { priority: 50, enabled: pop != null })
  useEffect(() => {
    const open = () => setPop('budget')
    window.addEventListener(OPEN_BUDGET_EVENT, open)
    return () => window.removeEventListener(OPEN_BUDGET_EVENT, open)
  }, [])

  const copyRunId = () => {
    const done = () => toast.show('Copied run ID', { icon: 'check', sub: short(r.id) })
    const fail = () => toast.show('Could not copy run ID', { tone: 'error' })
    if (!navigator.clipboard) { fail(); return }
    void navigator.clipboard.writeText(r.id).then(done, fail)
  }
  const run = (cmd: Parameters<typeof send>[0], done?: string) => send(cmd).then(() => { if (done) toast.show(done) }, () => {})

  // The overview hero owns the state's single filled CTA; the header copy stays a demoted default button.
  let action: ReactNode = null
  if (canOfferResumeButton(r)) {
    const resume = <button type="button" className={runBtn({ variant: 'default' })} disabled={pending > 0 || !detail.hasModel} aria-disabled={pending > 0 || !detail.hasModel ? true : undefined} title={detail.hasModel ? undefined : `${MODEL_REQUIRED_TITLE}.`} data-hero-demoted={nav.view === 'overview' || undefined} onClick={() => run({ action: 'resume' }, 'Resuming the run')}><Icon name="play" />Resume</button>
    action = detail.hasModel ? resume : <>
      <button type="button" className={runBtn({ variant: 'primary' })} data-testid="configure-model" disabled={quickAddModel.opening} onClick={quickAddModel.openSheet}><Icon name="plus" />{CONFIGURE_MODEL_LABEL}</button>
      {resume}
    </>
  } else if (r.status === 'budget_paused') {
    action = <button type="button" className={runBtn({ variant: 'default' })} data-hero-demoted={nav.view === 'overview' || undefined} onClick={() => setPop(pop === 'budget' ? null : 'budget')}><Icon name="budget" />Raise budget</button>
  } else if (r.status === 'running') {
    action = <button type="button" className={runBtn()} disabled={pending > 0} onClick={() => run({ action: 'pause' }, 'Pausing the run')}><Icon name="pause" />Pause</button>
  } else if (r.status === 'waiting' && nav.view !== 'overview') {
    action = <button type="button" className={runBtn({ variant: 'primary' })} onClick={() => nav.setView('overview')}>Review scope</button>
  } else if (model.report && nav.view !== 'report') {
    action = <button type="button" className={runBtn()} onClick={() => nav.setView('report')}><Icon name="report" />Report</button>
  }

  const item = (icon: IconName, label: ReactNode, onClick: () => void, opts: { disabled?: boolean; danger?: boolean; right?: ReactNode } = {}) =>
    <button type="button" role="menuitem" className={runDdItem({ danger: opts.danger })} disabled={opts.disabled} onClick={() => { if (!opts.disabled) onClick() }}>
      <Icon name={icon} className={opts.danger ? 'text-danger' : 'text-fg-subtle'} />
      <span>{label}</span>
      {opts.right != null && <span className="ml-auto text-[11.5px] text-fg-subtle">{opts.right}</span>}
    </button>

  return <header className="flex-none border-b border-line px-[18px]">
    <div className="flex h-11 min-w-0 items-center gap-2">
      <Link to="/projects/$projectId" params={{ projectId: detail.project.id }} className="min-w-0 max-w-[clamp(96px,22%,260px)] shrink truncate whitespace-nowrap text-fg-subtle hover:text-fg" title={detail.project.name ? `Open project · ${detail.project.name}` : 'Open project'} data-testid="run-crumb-project">
        {detail.project.name}
      </Link>
      <span className="flex-none text-fg-faint">/</span>
      <button
        type="button"
        className="group/cc num -mx-1 flex-none max-[1360px]:hidden -my-0.5 inline-flex h-auto cursor-pointer items-center gap-[5px] whitespace-nowrap rounded-[5px] border-0 bg-transparent px-1.5 py-0.5 font-sans text-[13px] font-normal text-fg-muted shadow-none transition-[background-color,color] duration-[var(--d1)] hover:bg-hover hover:text-fg"
        title={`Copy run ID (${short(r.id)}) · Started ${fmtFullDateTime(r.createdAt)}`}
        aria-label={`Copy run ID ${short(r.id)}`}
        suppressHydrationWarning
        onClick={copyRunId}
      >
        <span suppressHydrationWarning>{fmtAgo(r.createdAt)}</span>
        <Icon name="copy" size={11} className="text-fg-subtle opacity-65 transition-[opacity,color] duration-[var(--d1)] group-hover/cc:text-fg-muted group-hover/cc:opacity-100" />
      </button>
      {editingLabel ? (
        <form
          className="flex min-w-[140px] flex-1 items-center gap-1.5"
          onSubmit={e => {
            e.preventDefault()
            const trimmed = labelDraft.trim()
            const nextLabel = trimmed ? trimmed : null
            void send({ action: 'rename_run', label: nextLabel }).then(
              () => {
                setEditingLabel(false)
                toast.show(nextLabel ? 'Run renamed' : 'Run label cleared', { icon: 'check' })
              },
              (err: unknown) => toast.show(err instanceof Error ? err.message : 'Could not rename the run.', { tone: 'error' }),
            )
          }}
        >
          <input
            className={cn(RW.fieldInput, 'h-7 min-w-[160px] max-w-[420px] flex-1')}
            value={labelDraft}
            maxLength={160}
            placeholder={runLabel(r.goal)}
            aria-label="Run label"
            autoFocus
            onChange={e => setLabelDraft(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Escape') {
                e.preventDefault()
                setEditingLabel(false)
                setLabelDraft(r.label ?? '')
              }
            }}
          />
          <button type="submit" className={runBtn({ variant: 'primary', size: 'xs' })} disabled={pending > 0}>Save</button>
          <button
            type="button"
            className={runBtn({ variant: 'ghost', size: 'xs' })}
            disabled={pending > 0}
            onClick={() => {
              setEditingLabel(false)
              setLabelDraft(r.label ?? '')
            }}
          >
            Cancel
          </button>
        </form>
      ) : (
        <div className="flex min-w-[140px] flex-1 items-center gap-1" data-testid="run-title">
          <span
            className="min-w-0 cursor-default truncate font-medium text-fg"
            title={runTitle !== r.goal ? `${runTitle} — Goal: ${r.goal}` : r.goal}
            onDoubleClick={() => {
              setLabelDraft(r.label ?? '')
              setEditingLabel(true)
            }}
          >
            {runTitle}
          </span>
          <button
            type="button"
            className="inline-flex size-5 flex-none cursor-pointer items-center justify-center rounded-[4px] border-0 bg-transparent p-0 text-fg-subtle opacity-60 transition-[background-color,color,opacity] duration-[var(--d1)] hover:bg-hover hover:text-fg hover:opacity-100"
            title="Rename run"
            aria-label="Rename run"
            onClick={() => {
              setLabelDraft(r.label ?? '')
              setEditingLabel(true)
            }}
          >
            <Icon name="edit" size={11} />
          </button>
        </div>
      )}
      <span className="relative flex flex-none items-center gap-1.5" ref={wrap} data-testid="run-header-actions">
        {action}
        <button
          type="button"
          className={cn(runBtn({ variant: 'ghost' }), 'px-1.5')}
          title="More actions"
          aria-label="More actions"
          aria-haspopup="menu"
          aria-expanded={pop === 'menu'}
          onClick={() => setPop(pop === 'menu' ? null : 'menu')}
        >
          <Icon name="dots" />
        </button>
        <button
          type="button"
          className={cn(runBtn({ variant: nav.paneCollapsed ? 'ghost' : 'ghostOn' }), 'px-1.5')}
          title={nav.paneCollapsed ? 'Show panel (])' : 'Hide panel (])'}
          aria-label={nav.paneCollapsed ? 'Show panel' : 'Hide panel'}
          aria-pressed={!nav.paneCollapsed}
          onClick={() => nav.togglePane()}
        >
          <Icon name="panelR" />
        </button>
        {pop === 'menu' && <div className="absolute right-0 top-8 z-30 min-w-[232px] origin-top-right rounded-card bg-raise p-1.5 shadow-popover" role="menu">
          {item('budget', 'Budget and rate limit…', () => setPop('budget'), { right: fmtUsd(r.budgetUsd) })}
          {r.capabilityTier === 3 && item('shield', 'Approval policy…', () => setPop('policy'), { right: approvalPolicyMeta[r.approvalPolicy ?? 'auto_review'].short })}
          {(totalGrants > 0 || r.capabilityTier === 3) && item('lock', 'Approval leases…', () => setPop('leases'), { right: totalGrants > 0 ? String(totalGrants) : 'None' })}
          {item('globe', 'Scope hosts…', () => setPop('scope'), { right: plural(scopeN, 'host') })}
          {item('copy', 'Copy run ID', () => { setPop(null); copyRunId() }, { right: short(r.id) })}
          {item('edit', 'Rename run', () => { setPop(null); setLabelDraft(r.label ?? ''); setEditingLabel(true) })}
          {item('edit', 'Revise goal…', () => setPop('goal'), { disabled: !editable })}
          <div className={RW.menuSep} />
          {item('chat', 'Open the board', () => { setPop(null); nav.openChat(null) }, { right: 'C' })}
          {model.report && item('download', 'Download report (Markdown)', () => {
            setPop(null)
            const ver = `report v${model.report!.version}${model.report!.partial ? ' (partial)' : ''}`
            downloadReportMarkdown({ data: { runId: r.id, reportId: model.report!.id } }).then(res => {
              download(res.content, res.filename, 'text/markdown; charset=utf-8')
              toast.show(`Exported Markdown · ${ver}`, { icon: 'download', sub: res.filename })
            }, () => toast.show('Could not export the report', { tone: 'error' }))
          })}
          {model.report && item('download', 'Export SARIF 2.1.0', () => {
            setPop(null)
            const ver = `report v${model.report!.version}${model.report!.partial ? ' (partial)' : ''}`
            exportSarifAction({ data: { runId: r.id, reportId: model.report!.id } }).then(res => {
              download(res.content, res.filename, 'application/sarif+json; charset=utf-8')
              toast.show(`Exported SARIF · ${ver}`, { icon: 'download', sub: res.filename })
            }, () => toast.show('Could not export SARIF', { tone: 'error' }))
          })}
          <div className={RW.menuSep} />
          {editable && r.status !== 'waiting' && item('stop', 'Stop run', () => {
            setPop(null)
            void send({ action: 'stop' }).then(
              () => toast.show('Stopping the run', { sub: 'A partial report is saved', icon: 'stop' }),
              (e: unknown) => toast.show(e instanceof Error ? e.message : 'Could not stop the run.', { tone: 'error' }),
            )
          }, { danger: true })}
          {item('trash', 'Delete run…', () => {
            setPop(null)
            setDeleteOpen(true)
          }, { danger: true })}
        </div>}
        {pop === 'budget' && <BudgetPopover onClose={() => setPop(null)} />}
        {pop === 'policy' && <PolicyPopover onClose={() => setPop(null)} />}
        {pop === 'leases' && <LeasesPopover onClose={() => setPop(null)} />}
        {pop === 'scope' && <ScopePopover onClose={() => setPop(null)} onEdit={() => { setPop(null); openScope() }} />}
        {pop === 'goal' && <GoalPopover onClose={() => setPop(null)} />}
        {pop === 'telemetry' && <TelemetryPopover totalGrants={totalGrants} onOpen={setPop} />}
      </span>
    </div>
    {quickAddModel.sheet}
    <DeleteRunDialog
      open={deleteOpen}
      activity={detail.activity}
      hasRunningLab={hasRunningLab}
      onClose={() => setDeleteOpen(false)}
      onDeleted={async () => {
        setDeleteOpen(false)
        toast.show('Run deleted', { icon: 'check' })
        await router.invalidate()
        await navigate({ to: '/projects/$projectId', params: { projectId: detail.project.id }, replace: true })
      }}
    />
    <div className="-mt-1 flex h-[38px] min-w-0 items-center gap-2">
      <div
        className="num flex min-w-0 flex-1 items-center overflow-hidden whitespace-nowrap text-[12.5px] text-fg-muted"
        ref={rl}
        data-testid="run-line"
        aria-label="Run telemetry"
        role="group"
      >
        <span className={rlItemClass} data-rl="" data-kpi="status">
          <span className={rlLabel}>Status</span>
          <span className={rlValue}><StatusGlyph status={runLifecycleMeta[lifecycle].glyph} /><b className="font-medium text-fg">{runLifecycleMeta[lifecycle].label}</b></span>
        </span>
        <button
          type="button"
          className={rlBtnClass}
          data-rl=""
          data-p="4"
          data-kpi="phase"
          title={`${phaseInfo.ariaLabel} · Open the workflow`}
          onClick={() => nav.setView('workflow')}
        >
          <span className={rlLabel}>Phase</span>
          <span className={rlValue}><PhaseTrack phase={r.phase} /></span>
        </button>
        <button
          type="button"
          className={rlBtnClass}
          data-rl=""
          data-rl-btn=""
          data-p="8"
          data-kpi="spend"
          title={`Budget ${fmtUsd(r.spentUsd)} of ${fmtUsd(r.budgetUsd)} · ${fmtN(r.spentTokens)} tokens`}
          onClick={() => setPop(pop === 'budget' ? null : 'budget')}
        >
          <span className={rlLabel}>Spend</span>
          <span className={rlValue}>
            <span className="inline-flex" data-p="5"><Meter id="hdr.budget" value={bPct} /></span>
            <b className="font-medium text-fg"><Num value={r.spentUsd} kind="usd" /></b>
            <span className="text-fg-subtle group-hover/rlb:text-fg-muted" data-rl-sub="">/ <Num value={r.budgetUsd} kind="usd" /> (<Num value={bPct} kind="pct" />)</span>
          </span>
        </button>
        <span
          className={rlItemClass}
          data-rl=""
          data-p="7"
          data-kpi="requests"
          title={r.budgetRequests ? `${fmtN(r.spentRequests)} of ${fmtN(r.budgetRequests)} HTTP requests sent through the safety proxy` : 'HTTP requests sent through the safety proxy (uncapped)'}
        >
          <span className={rlLabel}>Requests</span>
          <span className={rlValue}>
            {r.budgetRequests > 0 && <span className="inline-flex" data-p="5"><Meter id="hdr.req" value={rPct} /></span>}
            <b className="font-medium text-fg"><Num value={r.spentRequests} kind="count" /></b>
            {r.budgetRequests > 0
              ? <span className="text-fg-subtle" data-rl-sub="">/ <Num value={r.budgetRequests} kind="count" /> (<Num value={rPct} kind="pct" />)</span>
              : <span className="text-fg-subtle" data-rl-sub="">· uncapped</span>}
          </span>
        </span>
        <span className={rlItemClass} data-rl="" data-p={r.status === 'running' ? '6' : '3'} data-rl-elapsed="" data-kpi="elapsed" title={`Started ${fmtFullDateTime(r.createdAt)}`}>
          <span className={rlLabel}>Elapsed</span>
          <span className={rlValue}><span className="tabular-nums text-fg" suppressHydrationWarning>{r.status === 'running' || dur > 60_000 ? fmtDur(dur) : 'Created ' + fmtTime(r.createdAt)}</span></span>
        </span>
        <span className={rlItemClass} data-rl="" data-p="2" data-kpi="round">
          <span className={rlLabel}>Round</span>
          <span className={rlValue}><Num value={r.roundNo} kind="count" className="text-fg" /></span>
        </span>
      </div>
      <button
        type="button"
        className={cn(runBtn({ variant: pop === 'telemetry' ? 'ghostOn' : 'ghost', size: 'sm' }), 'flex-none')}
        data-rl-btn=""
        aria-haspopup="dialog"
        aria-expanded={pop === 'telemetry'}
        title="Tokens, turns, mode, hosts and leases"
        onClick={() => setPop(pop === 'telemetry' ? null : 'telemetry')}
      >
        <Icon name="sliders" />More telemetry
      </button>
    </div>
  </header>
}

function PopShell({ title, sub, children, footer, wide = false }: { title: ReactNode; sub?: ReactNode; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  return <div className={cn('absolute right-0 top-8 z-[31] max-w-[calc(100vw-24px)] origin-top-right overflow-hidden rounded-card bg-raise shadow-popover', wide ? 'w-[388px]' : 'w-[340px]')} role="dialog" aria-label={typeof title === 'string' ? title : undefined}>
    <div className="flex items-center gap-2 border-b border-line px-3.5 pb-[9px] pt-[11px] font-medium text-fg">
      {title}
      {sub != null && <span className="ml-auto text-[12px] font-normal tabular-nums text-fg-subtle">{sub}</span>}
    </div>
    <div className="flex max-h-[60vh] flex-col gap-2.5 overflow-auto px-3.5 pb-3 pt-2.5 [&_p]:m-0 [&_p]:text-[12px] [&_p]:leading-[18px] [&_p]:text-fg-subtle">{children}</div>
    {footer && <div className="flex items-center justify-end gap-1.5 border-t border-line bg-sunk px-3 py-[9px]">{footer}</div>}
  </div>
}

/** Secondary run telemetry that does not earn a fixed KPI slot. */
function TelemetryPopover({ totalGrants, onOpen }: { totalGrants: number; onOpen: (p: Popover) => void }) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  const mode = runModeMeta[runModeOf(r)]
  const row = (label: string, value: ReactNode, title?: string) => <>
    <dt className="text-fg-subtle">{label}</dt>
    <dd className="m-0 min-w-0 truncate text-right text-fg" title={title}>{value}</dd>
  </>
  const link = (label: string, to: Popover) => <button type="button" className={runBtn({ variant: 'link', size: 'none' })} onClick={() => onOpen(to)}>{label}</button>
  return <PopShell title="More telemetry" sub={mode.label}>
    <dl className="m-0 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-1.5 text-[12px]" data-testid="more-telemetry">
      {row('Tokens', <Num value={r.spentTokens} kind="tokens" />)}
      {row('Turns', <Num value={r.turnsUsed} kind="turns" />)}
      {row('Mode', mode.label, `${capabilityTierMeta[r.capabilityTier].name} · ${approvalPolicyMeta[r.approvalPolicy ?? 'auto_review'].label}`)}
      {row('Scope', link(plural(model.scopeOrigins.length, 'host'), 'scope'))}
      {row('Rate limit', <Num value={r.maxRpsPerOrigin} kind="count" unit="req/s per origin" />)}
      {row('Approval leases', totalGrants > 0 ? link(`${fmtN(totalGrants)} active`, 'leases') : <span className="text-fg-subtle">None</span>)}
      {row('Started', <span suppressHydrationWarning>{fmtFullDateTime(r.createdAt)}</span>)}
    </dl>
  </PopShell>
}

function BudgetPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending } = useRun()
  const r = detail.run
  const editable = isRunEditable(detail.activity ?? r.status)
  const isLocalLab = detail.project.environment === 'local-lab'
  const rpsMax = effectiveRpsCap(detail.project.environment)
  const [usd, setUsd] = useState(r.status === 'budget_paused' ? Math.min(500, Math.max(r.budgetUsd + 10, Math.ceil(r.spentUsd + 10))) : r.budgetUsd)
  const [rps, setRps] = useState(() => Math.min(r.maxRpsPerOrigin, rpsMax))
  const [unlimited, setUnlimited] = useState(r.budgetRequests === 0)
  const [cap, setCap] = useState(r.budgetRequests > 0 ? r.budgetRequests : Math.max(r.spentRequests + 1000, 2500))
  const [err, setErr] = useState('')
  const usdChanged = usd !== r.budgetUsd
  const nextBudgetRequests = unlimited ? 0 : Math.min(maxBudgetRequests, Math.round(cap))
  const reqChanged = nextBudgetRequests !== r.budgetRequests
  const minUsd = r.status === 'budget_paused' || usdChanged
    ? Math.max(0.1, Number((r.spentUsd + 0.01).toFixed(2)))
    : Math.max(0.1, Math.min(r.budgetUsd, Number((r.spentUsd + 0.01).toFixed(2))))
  const minReqCap = r.status === 'budget_paused' || reqChanged
    ? r.spentRequests + 1
    : Math.min(r.budgetRequests || 1, r.spentRequests + 1)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const cmd = buildBudgetCommand(r, { usd, unlimited, cap, rps }, rpsMax)
    if (!cmd) {
      onClose()
      return
    }
    setErr('')
    send(cmd)
      .then(onClose, (x: unknown) => setErr(x instanceof Error ? x.message : 'Could not update the budget'))
  }
  return <form onSubmit={submit}>
    <PopShell
      title="Budget and rate limit"
      sub={editable ? 'Applies live' : runStatusLabel(r.status)}
      footer={<>
        {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
        <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>Cancel</button>
        {editable && <button type="submit" className={runBtn({ variant: 'primary' })} disabled={pending > 0}>{r.status === 'budget_paused' ? 'Update and resume' : 'Update'}</button>}
      </>}
    >
      <p>Spent {fmtUsd(r.spentUsd)} · {fmtN(r.spentRequests)} requests · {fmtN(r.turnsUsed)} turns. Changes apply without restarting workers.</p>
      <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
        <span className="flex items-center gap-1.5">Spend cap (USD)</span>
        <input className={cn(RW.fieldInput, 'num')} type="number" min={minUsd} max={500} step="any" disabled={!editable} value={usd} onChange={e => setUsd(Number(e.target.value))} />
      </label>
      <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
        <span className="flex items-center gap-1.5">Rate limit<span className="num ml-auto text-fg-subtle">{rps} req/s per origin</span></span>
        <input className="w-full accent-[var(--accent)]" type="range" min={1} max={rpsMax} step={1} disabled={!editable} value={rps} onChange={e => setRps(Number(e.target.value))} />
        {!isLocalLab && <span className="text-[11px] text-fg-subtle">Public targets are capped at {PUBLIC_MAX_RPS_CAP} req/s per origin.</span>}
      </label>
      <label className="flex cursor-pointer select-none items-center gap-2 text-[12.5px] text-fg-muted">
        <input className="m-0 size-[13px] accent-[var(--accent)]" type="checkbox" checked={unlimited} disabled={!editable} onChange={e => setUnlimited(e.target.checked)} />
        No request cap
      </label>
      {!unlimited && <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
        <span className="flex items-center gap-1.5">Request cap</span>
        <input className={cn(RW.fieldInput, 'num')} type="number" min={minReqCap} max={maxBudgetRequests} step={1} disabled={!editable} value={cap} onChange={e => setCap(Number(e.target.value))} />
      </label>}
    </PopShell>
  </form>
}

function LeasesList({ onError }: { onError: (msg: string) => void }) {
  const { detail, send, pending, now } = useRun()
  const toast = useToast()
  const r = detail.run
  const editable = isRunEditable(detail.activity ?? r.status)
  const { activeLeases } = deriveActiveLeaseGrants(detail, now)

  if (!activeLeases.length) {
    return <p>No active approval leases in this scope revision.</p>
  }

  const rowCls = 'flex items-center gap-2 rounded-[7px] border border-line bg-sunk px-2.5 py-2'
  const badgeCls = 'rounded bg-panel px-1 py-0.5 text-[10.5px] font-semibold'
  const prefixTag = <span className="rounded bg-panel px-1 py-0.5 font-sans text-[10px] font-medium text-fg-subtle">Prefix</span>

  return <div className="flex flex-col gap-1.5" data-testid="approval-leases-list">
    {activeLeases.map(lease => {
      const hostLease = isHostNonDestructiveLease(lease)
      const prefixLease = !hostLease && lease.leaseScope === 'prefix'
      const useLabel = lease.maxUses != null ? `${lease.uses}/${lease.maxUses} uses` : plural(lease.uses, 'use')
      const personaLabel = lease.crossPersona
        ? 'Cross-persona'
        : lease.personaHandle ? `@${lease.personaHandle}` : null
      const atMaxUses = lease.uses >= MAX_APPROVAL_LEASE_USES
      const meta = [
        hostLease ? 'Host (POST/PUT/PATCH · no DELETE/high-risk)' : prefixLease ? 'Prefix lease' : null,
        lease.expiresAt ? `Expires ${fmtTime(lease.expiresAt)}` : 'No expiry',
        useLabel,
        personaLabel,
      ].filter(Boolean).join(' · ')
      const leaseLabel = hostLease ? `host lease for ${host(lease.origin)}` : `${lease.method} ${lease.routePattern}`
      return (
        <div key={lease.id} className={rowCls} data-lease-scope={lease.leaseScope ?? (hostLease ? 'host_nondestructive' : prefixLease ? 'prefix' : 'route')}>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 font-mono text-[11.5px] text-fg">
              {hostLease
                ? <span className="rounded bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold text-accent">HOST</span>
                : <span className={badgeCls}>{lease.method}</span>}
              {prefixLease && prefixTag}
              <span className="truncate" title={hostLease ? `${lease.origin} — non-destructive POST/PUT/PATCH only` : `${lease.origin}${lease.routePattern}`}>
                {hostLease ? host(lease.origin) : `${host(lease.origin)}${lease.routePattern}`}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] leading-[15px] text-fg-subtle">{meta}</div>
          </div>
          <div className="flex flex-none items-center gap-1">
            {editable && (
              <button
                type="button"
                className={runBtn({ variant: 'ghost', size: 'xs' })}
                disabled={pending > 0 || atMaxUses}
                title={atMaxUses ? `Reached cap (${MAX_APPROVAL_LEASE_USES} uses)` : 'Extend lease by +30m and add uses'}
                aria-label={`Extend ${leaseLabel}`}
                onClick={() => {
                  onError('')
                  void send({ action: 'extend_approval_lease', leaseId: lease.id }).then(
                    () => toast.show('Approval lease extended (+30m)'),
                    (x: unknown) => onError(x instanceof Error ? x.message : 'Could not extend the lease'),
                  )
                }}
              >
                Extend
              </button>
            )}
            <button
              type="button"
              className={runBtn({ variant: 'ghost', size: 'xs' })}
              disabled={pending > 0}
              aria-label={`Revoke ${leaseLabel}`}
              onClick={() => {
                onError('')
                void send({ action: 'revoke_approval_lease', leaseId: lease.id }).then(
                  () => toast.show('Approval lease revoked'),
                  (x: unknown) => onError(x instanceof Error ? x.message : 'Could not revoke the lease'),
                )
              }}
            >
              Revoke
            </button>
          </div>
        </div>
      )
    })}
  </div>
}

function LeasesPopover({ onClose }: { onClose: () => void }) {
  const { detail, now } = useRun()
  const r = detail.run
  const { totalGrants } = deriveActiveLeaseGrants(detail, now)
  const [err, setErr] = useState('')

  return <PopShell
    title="Approval leases"
    sub={totalGrants > 0 ? `${totalGrants} active` : 'None'}
    wide
    footer={<>
      {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
      <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>Close</button>
    </>}
  >
    <p>Bounded route, prefix, and host-level write leases granted in scope revision {r.scopeRevision}. Extend adds +30m and additional uses; revoking requires approval again.</p>
    <LeasesList onError={setErr} />
  </PopShell>
}

function PolicyPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending, now } = useRun()
  const r = detail.run
  const current: ApprovalPolicy = r.approvalPolicy ?? 'auto_review'
  const editable = isRunEditable(detail.activity ?? r.status)
  const { totalGrants } = deriveActiveLeaseGrants(detail, now)
  const [err, setErr] = useState('')
  return <PopShell title="Approval policy" sub={editable ? 'Switches live' : runStatusLabel(r.status)} wide={totalGrants > 0} footer={err ? <span className="mr-auto text-[12px] text-danger">{err}</span> : undefined}>
    {approvalPolicies.map(p => {
      const m = approvalPolicyMeta[p]
      const on = p === current
      return <button
        key={p}
        type="button"
        className={cn(
          'flex h-auto w-full cursor-pointer flex-col gap-0.5 whitespace-normal rounded-[7px] border-0 px-2.5 py-2 text-left font-sans transition-[background-color,box-shadow] duration-[var(--d1)] disabled:cursor-default disabled:opacity-50',
          on
            ? 'bg-accent-soft shadow-[inset_0_0_0_1.5px_var(--accent-line)] hover:bg-accent-soft'
            : 'bg-transparent shadow-[inset_0_0_0_1px_var(--line)] hover:bg-hover',
        )}
        disabled={!editable || pending > 0 || on}
        onClick={() => send({ action: 'set_approval_policy', approvalPolicy: p }).then(onClose, (x: unknown) => setErr(x instanceof Error ? x.message : 'Could not switch the policy'))}
      >
        <b className="flex w-full items-center gap-1.5 text-[12.5px] font-medium text-fg">
          {m.optionLabel}
          {on && <Tag tone="accent" className="ml-auto">Active</Tag>}
        </b>
        <small className="text-[11.5px] font-normal leading-4 text-fg-subtle">{m.summary}</small>
      </button>
    })}
    {totalGrants > 0 && <div className="mt-1 border-t border-line pt-2.5">
      <div className="mb-1.5 flex items-center justify-between text-[11.5px] font-medium text-fg-muted">
        <span>Active leases</span>
        <span className="num text-fg-subtle">{totalGrants}</span>
      </div>
      <LeasesList onError={setErr} />
    </div>}
  </PopShell>
}

function ScopePopover({ onClose, onEdit }: { onClose: () => void; onEdit: () => void }) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  return <PopShell
    title="Scope"
    sub={`${plural(model.scopeOrigins.length, 'host')} · revision ${r.scopeRevision}`}
    footer={<>
      <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>Close</button>
      {r.phase !== 'consent' && <button type="button" className={runBtn()} onClick={onEdit}><Icon name="edit" />{r.status === 'waiting' ? 'Review scope' : 'Edit scope'}</button>}
    </>}
  >
    <p>{capabilityTierMeta[r.capabilityTier].name}. {capabilityTierMeta[r.capabilityTier].summary}</p>
    <div className="-mx-1.5 flex flex-col font-mono">
      {model.scopeOrigins.map(o => {
        const t = model.risk.get(o)
        return <div key={o} className="flex h-[26px] items-center gap-2 rounded-[5px] px-1.5 text-[12px] text-fg-muted hover:bg-hover" title={o}>
          <HostLabel host={host(o)} max={36} quiet className="min-w-0" />
          {t && <TierBars tier={t.riskTier as RiskTier} className="ml-auto" />}
        </div>
      })}
    </div>
  </PopShell>
}

function GoalPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending } = useRun()
  const [goal, setGoal] = useState(detail.run.goal)
  const [err, setErr] = useState('')
  return <form onSubmit={e => {
    e.preventDefault()
    send({ action: 'revise', goal }).then(onClose, (x: unknown) => setErr(x instanceof Error ? x.message : 'Could not revise the goal'))
  }}>
    <PopShell
      title="Revise goal"
      sub={`Revision ${detail.run.goalRevision}`}
      footer={<>
        {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
        <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>Cancel</button>
        <button type="submit" className={runBtn({ variant: 'primary' })} disabled={pending > 0 || !goal.trim() || goal === detail.run.goal}>Save goal</button>
      </>}
    >
      <p>The coordinator replans from the revised goal; earlier workers stay in the history.</p>
      <textarea className={RW.fieldTextarea} rows={6} maxLength={8000} value={goal} onChange={e => setGoal(e.target.value)} autoFocus aria-label="Goal" />
    </PopShell>
  </form>
}

function DeleteRunDialog({ open, activity: activityIn, hasRunningLab, onClose, onDeleted }: {
  open: boolean
  /** Stays mounted for exit motion, so tolerate a detail payload without derived activity. */
  activity: RunActivity | null | undefined
  hasRunningLab: boolean
  onClose: () => void
  onDeleted: () => Promise<void>
}) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  const activity: RunActivity = activityIn ?? { lifecycle: r.status, hasLiveWork: false, hasParkedApprovals: false, blockingReasons: [] }
  const [deleting, setDeleting] = useState(false)
  const [err, setErr] = useState('')
  const totalFindings = model.findings.length
  const confirmedFindings = model.findings.filter(f => normFStatus(f.status) === 'confirmed').length
  const stopNeeded = activity.hasLiveWork || activity.hasParkedApprovals
  const isBlocked = isRunDeleteBlocked(activity) || hasRunningLab
  const dialogTitle = stopNeeded ? 'Stop & delete run' : hasRunningLab ? 'Stop lab & delete run' : 'Delete run'
  const activeWarning = activity.hasLiveWork && hasRunningLab
    ? 'Active workers and a local lab container are running. Confirming will stop both before deleting.'
    : activity.hasLiveWork
      ? 'Active workers are running. Confirming will stop them before deleting.'
      : activity.hasParkedApprovals
        ? 'This paused run has parked approval requests awaiting decision. Confirming will cancel them before deleting.'
        : 'A local lab container is still running. Confirming will stop and clean it up before deleting.'
  const confirmBusyLabel = stopNeeded ? 'Stopping & deleting…' : hasRunningLab ? 'Stopping lab & deleting…' : 'Deleting…'

  useEffect(() => {
    if (!open) return
    setDeleting(false)
    setErr('')
  }, [open])
  useShortcuts([{ key: 'Escape', allowInInput: true, run: () => { if (!deleting) onClose() } }], { priority: 100, exclusive: true, enabled: open })

  async function handleConfirm() {
    if (deleting) return
    setDeleting(true)
    setErr('')
    try {
      await removeRun({ data: { runId: r.id, stopActive: isBlocked } })
      await onDeleted()
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Could not delete the run.')
      setDeleting(false)
    }
  }

  return <Dialog open={open} closeOnEscape={!deleting} onOpenChange={open => { if (!open && !deleting) onClose() }}>
    <DialogContent className="max-w-[460px] overflow-hidden rounded-2xl border-line-2 p-0" role="alertdialog">
      <div className={RW.sheetH}>
        <Icon name="trash" className="text-danger" />
        <DialogTitle className="text-[13.5px] font-medium text-fg">{dialogTitle}</DialogTitle>
        <button
          type="button"
          className={cn(runBtn({ variant: 'ghost' }), 'ml-auto px-1.5')}
          disabled={deleting}
          onClick={onClose}
          aria-label="Close"
        >
          <Icon name="close" />
        </button>
      </div>
      <div className="flex flex-col gap-3 px-4 py-3.5">
        <p className="m-0 text-[12.5px] leading-[18px] text-fg-muted">
          Permanently delete this run and all of its findings, HTTP traffic, reports, and artifacts. This cannot be undone.
        </p>
        <div className="flex flex-col gap-1.5 rounded-lg border border-line bg-sunk px-3 py-2.5">
          <div className="line-clamp-2 text-[13px] font-medium text-fg" title={r.goal}>{runLabel(r.goal, r.label)}</div>
          <div className="num flex flex-wrap items-center gap-1.5 text-[12px] text-fg-subtle">
            <StatusGlyph status={r.status} />
            <span>{runStatusLabel(r.status)}</span>
            <span className="text-fg-faint">·</span>
            <span>{plural(totalFindings, 'finding')}{confirmedFindings > 0 ? ` (${confirmedFindings} confirmed)` : ''}</span>
            <span className="text-fg-faint">·</span>
            <span>{fmtN(r.spentRequests)} req · {fmtUsd(r.spentUsd)}</span>
          </div>
        </div>
        {isBlocked && <div className="flex items-start gap-2 rounded-lg bg-warn-soft px-[11px] py-[9px] text-[12px] leading-[17px] text-fg shadow-[inset_0_0_0_1px_var(--warn-line)]" role="status">
          <Icon name="alert" className="mt-0.5 flex-none text-warn" />
          <span>{activeWarning}</span>
        </div>}
        {err && <p className="m-0 text-[12px] text-danger" role="alert">{err}</p>}
      </div>
      <div className={cn(RW.sheetF, 'justify-end')}>
        <button type="button" className={runBtn({ variant: 'ghost' })} disabled={deleting} onClick={onClose}>Cancel</button>
        <button type="button" className={runBtn({ variant: 'dangerSolid' })} disabled={deleting} onClick={() => void handleConfirm()}>
          <Icon name="trash" />
          {deleting ? confirmBusyLabel : dialogTitle}
        </button>
      </div>
    </DialogContent>
  </Dialog>
}
