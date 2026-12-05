// Oracle-aware proof cards for the Finding inspector (owned by stream 5B, findings UX).
//
// JSX only: every pure parser / formatter / fix-prompt helper lives in `finding-proof-model.ts`
// (re-exported below) so plain `node --test` suites can import it without a JSX loader.
//
// Display-only: nothing here decides a verdict. Kernel oracles record their proof in very
// different shapes — a signed-URL policy inspection, a three-phase rate-limit bucket probe, a
// multi-hop access-control replay — and forcing all of them through one "Control | Variant" grid
// produced empty `— · — · —` cells and baseline-vs-baseline diffs. This module:
//
//   1. classifies a finding's proof family from the structured receipt (`verification.rule`) and,
//      for legacy rows, from the category / reason copy the corroborator persisted;
//   2. parses the oracle evidence from `verification.observed` (object, JSON string, double-encoded
//      JSON string, or the 600-char truncated JSON the corroborator stores) and the reason text;
//   3. renders a compact, plain-English card per family plus an inline "Reproduce (cURL)" block;
//   4. rewrites machine boilerplate on historical rows (impact === title, generic remediation,
//      `CompositeProofReceipt confirmed (…)` reasons) into readable copy.
import { useState } from 'react'
import type { ReactNode } from 'react'

import { formatExchangeAsCurl } from '../../curl-parser.ts'
import { useRun, useRunModel } from '../data.tsx'
import { Tag } from '../display.tsx'
import { fmtN } from '../format.ts'
import { CopyMorphIcon, useCopyFlash } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import type { Exchange } from '../model.ts'
import { useToast } from '../toast.tsx'
import { cn, httpCodeClass, runBtn, RW } from '../tw.ts'
import { redactedCurlFor } from './queue-read.tsx'
import { arrow, endpointLabel, fmtTtl, fmtUtc, humanActor, statusText, uploadSchemeLabel } from './finding-proof-model.ts'
import type { RateLimitProof, ReproTarget, UploadPolicyProof } from './finding-proof-model.ts'

export * from './finding-proof-model.ts'

// ---------------------------------------------------------------- honest clipboard + receipt-target cURL

/** Error toast copy shared by every proof copy control (never a silent no-op, never a false "Copied!"). */
export const CLIPBOARD_ERROR = 'Could not copy to clipboard'
export const CLIPBOARD_ERROR_SUB = 'Clipboard access is unavailable here (it needs HTTPS or localhost and permission).'

/** Clipboard write that fails loudly: a missing Clipboard API (plain-HTTP, non-localhost origins) throws instead of no-op'ing. */
export async function writeClipboard(text: string): Promise<void> {
  const clip = typeof navigator === 'undefined' ? undefined : navigator.clipboard
  if (!clip || typeof clip.writeText !== 'function') throw new Error('Clipboard API unavailable')
  await clip.writeText(text)
}

/** Label for a cURL built from the proof receipt's target instead of a recorded, cited exchange. */
export const RECEIPT_TARGET_NOTE = 'receipt target, not replayed'

/**
 * cURL built from `receipt.target` when the finding cites no recorded exchange, prefixed with a shell comment so
 * the provenance survives a paste. `null` when the receipt names no method + origin (never a guessed `GET /`).
 */
export function receiptTargetCurl(target: ReproTarget | null | undefined): string | null {
  if (!target?.origin || !target.method) return null
  const cmd = formatExchangeAsCurl({ method: target.method, origin: target.origin, pathAndQuery: target.path ?? '/' })
  return `# Kovo ${RECEIPT_TARGET_NOTE}: built from the proof receipt, not a recorded request\n${cmd}`
}

// ---------------------------------------------------------------- shared card chrome

function CardShell({ slot, icon, title, badge, children }: { slot: string; icon: 'lock' | 'shield' | 'chain' | 'replay'; title: string; badge?: ReactNode; children: ReactNode }) {
  return <section data-slot={slot} aria-label={title} className="mb-3 min-w-0 overflow-hidden rounded-[8px] border border-line bg-sunk/40">
    <header className="flex min-w-0 flex-wrap items-center gap-1.5 border-b border-line bg-sunk/70 px-2.5 py-1.5">
      <Icon name={icon} className="flex-none text-fg-muted" />
      <span className="min-w-0 text-[12px] font-medium text-fg">{title}</span>
      {badge && <span className="ml-auto flex min-w-0 flex-wrap items-center gap-1">{badge}</span>}
    </header>
    {children}
  </section>
}

const KV_ROW = 'grid min-w-0 grid-cols-[112px_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[7px] text-[12px] leading-[18px] last:border-b-0'

function KvRow({ label, children, slot }: { label: string; children: ReactNode; slot?: string }) {
  return <div className={KV_ROW} data-slot={slot} role="row">
    <span className="min-w-0 text-fg-subtle" role="rowheader">{label}</span>
    <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-fg [overflow-wrap:anywhere]" role="cell">{children}</span>
  </div>
}

const Mono = ({ children, title }: { children: ReactNode; title?: string }) =>
  <code className="min-w-0 rounded-[4px] bg-sunk px-1.5 py-px font-mono text-[11.5px] text-fg shadow-[inset_0_0_0_1px_var(--line)] [overflow-wrap:anywhere]" title={title}>{children}</code>

const RiskPill = ({ children, tone = 'danger' }: { children: ReactNode; tone?: 'danger' | 'warn' | 'ok' }) =>
  <span className={cn('inline-flex h-5 min-w-0 items-center gap-1 rounded-[10px] px-[7px] text-[11.5px] font-medium',
    tone === 'danger' ? 'bg-danger-soft text-danger' : tone === 'warn' ? 'bg-warn-soft text-warn shadow-[inset_0_0_0_1px_var(--warn-line)]' : 'bg-ok-soft text-ok')}>{children}</span>

// ---------------------------------------------------------------- A. Upload Policy Proof card

export function UploadPolicyCard({ proof, mintedAtMs }: { proof: UploadPolicyProof; mintedAtMs?: number | null }) {
  const endpoint = endpointLabel(proof.method, null, proof.endpointPath)
  const storage = [proof.storageHost, proof.bucket].filter(Boolean).join('/')
  const scheme = uploadSchemeLabel(proof.scheme)
  const ttl = proof.expiresAtMs != null && mintedAtMs != null && proof.expiresAtMs > mintedAtMs ? fmtTtl(proof.expiresAtMs - mintedAtMs) : ''
  const caller = proof.unauthenticated
    ? <RiskPill><Icon name="alert" size={12} />Unauthenticated{proof.persona ? ` (${proof.persona})` : ''}</RiskPill>
    : proof.persona ? <span>{humanActor(proof.persona) ?? proof.persona}</span> : <span className="text-fg-subtle">Not recorded</span>
  return <CardShell slot="upload-policy-card" icon="lock" title="Upload policy proof" badge={<RiskPill tone="warn">No size limit</RiskPill>}>
    <div role="table" aria-label="Upload policy proof" className="min-w-0">
      <KvRow label="Endpoint" slot="upload-endpoint">
        {endpoint ? <Mono>{endpoint}</Mono> : <span className="text-fg-subtle">Not recorded</span>}
        {proof.endpointHost && <span className="text-fg-muted">on <span className="font-mono text-[11.5px]">{proof.endpointHost}</span></span>}
      </KvRow>
      <KvRow label="Caller" slot="upload-caller">{caller}</KvRow>
      <KvRow label="Storage target" slot="upload-storage">
        {scheme && <Tag>{scheme}</Tag>}
        {storage ? <Mono>{storage}</Mono> : !scheme && <span className="text-fg-subtle">Not recorded</span>}
      </KvRow>
      <KvRow label="Missing controls" slot="upload-missing">
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex min-w-0 items-start gap-1.5">
            <Icon name="x" size={12} className="mt-[3px] flex-none text-danger" />
            <span className="min-w-0">No max file-size bound <span className="whitespace-nowrap font-mono text-[11.5px] text-fg-muted">(content-length-range)</span></span>
          </span>
          {proof.policiesChecked != null && <span className="text-fg-muted">Policies checked: <span className="tabular-nums">{fmtN(proof.policiesChecked)}</span></span>}
        </span>
      </KvRow>
      {proof.expiresAtMs != null && fmtUtc(proof.expiresAtMs) && <KvRow label="Expiration" slot="upload-expiry">
        {ttl && <span className="font-medium">{ttl}</span>}
        <span className={cn('tabular-nums', ttl ? 'text-fg-muted' : 'text-fg')}>{ttl ? `· until ${fmtUtc(proof.expiresAtMs)}` : `Until ${fmtUtc(proof.expiresAtMs)}`}</span>
      </KvRow>}
      {proof.handlerFile && <KvRow label="Handler" slot="upload-handler">
        <Mono title={proof.handlerSymbol ? `${proof.handlerFile} · ${proof.handlerSymbol}` : proof.handlerFile}>{proof.handlerFile}</Mono>
        {proof.handlerSymbol && <span className="font-mono text-[11.5px] text-fg-muted">{proof.handlerSymbol}</span>}
      </KvRow>}
    </div>
  </CardShell>
}

// ---------------------------------------------------------------- B. XFF Rate-Limit Bucket card

export function RateLimitBucketCard({ proof }: { proof: RateLimitProof }) {
  const endpoint = endpointLabel(proof.method, null, proof.endpointPath)
  const freshBucket = proof.spoofed.length > 0 && proof.control != null && proof.spoofed[0]! > proof.control
  const rows: { key: string; phase: ReactNode; quota: string; note: ReactNode }[] = []
  if (proof.baseline.length) rows.push({
    key: 'baseline',
    phase: <><b className="font-medium text-fg">Baseline</b> <span className="text-fg-muted">(real IP{proof.baselineIp ? ` ${proof.baselineIp}` : ''})</span></>,
    quota: arrow(proof.baseline),
    note: <span className="text-fg-muted">Decrementing normally{proof.step ? ` (−${fmtN(proof.step)} per request)` : ''}</span>,
  })
  if (proof.spoofed.length) rows.push({
    key: 'spoofed',
    phase: <><b className="font-medium text-fg">Spoofed</b> <Mono>X-Forwarded-For: {proof.spoofedIp ?? '(other IP)'}</Mono></>,
    quota: arrow(proof.spoofed),
    note: freshBucket ? <RiskPill>New bucket allocated</RiskPill> : <span className="text-fg-muted">Separate quota</span>,
  })
  if (proof.control != null) rows.push({
    key: 'control',
    phase: <><b className="font-medium text-fg">Follow-up control</b> <span className="text-fg-muted">(real IP)</span></>,
    quota: fmtN(proof.control),
    note: <span className="text-fg-muted">Original bucket unaffected</span>,
  })
  return <CardShell slot="ratelimit-card" icon="shield" title="Rate-limit bucket proof" badge={endpoint ? <Mono>{endpoint}</Mono> : undefined}>
    {rows.length > 0
      ? <div role="table" aria-label="Rate-limit bucket phases" className="min-w-0">
        <div role="row" className="grid min-w-0 grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[5px] text-[11.5px] font-medium text-fg-subtle">
          <span role="columnheader">Phase</span><span role="columnheader">Remaining quota</span>
        </div>
        {rows.map(r => <div key={r.key} role="row" data-phase={r.key} className={cn('grid min-w-0 grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[7px] text-[12px] leading-[18px] last:border-b-0', r.key === 'spoofed' && freshBucket && 'bg-danger-soft')}>
          <span role="cell" className="flex min-w-0 flex-wrap items-center gap-1 [overflow-wrap:anywhere]">{r.phase}</span>
          <span role="cell" className="flex min-w-0 flex-col items-start gap-0.5">
            <span data-slot="quota" className="font-mono text-[12px] font-medium tabular-nums text-fg">{r.quota}</span>
            <span className="text-[11.5px]">{r.note}</span>
          </span>
        </div>)}
      </div>
      : <p className="m-0! px-2.5 py-2 text-[12px]! text-fg-subtle!">The bucket counters were not recorded for this finding.</p>}
    {(proof.endpointHost || proof.limitPolicy) && <div className="border-t border-line px-2.5 py-1.5 text-[11.5px] text-fg-muted">
      {[proof.endpointHost ? `Host ${proof.endpointHost}` : '', proof.limitPolicy ? `Limit policy ${proof.limitPolicy}` : ''].filter(Boolean).join(' · ')}
    </div>}
  </CardShell>
}

// ---------------------------------------------------------------- C. Access-control attack sequence card

/** Plain-English header for multi-hop / 1-hop access-control proofs; the hop rail is passed as `children`. */
export function AccessSequenceCard({ steps, confirmed, claimedImpact, children }: { steps: number; confirmed: boolean | null; claimedImpact: string | null; children: ReactNode }) {
  return <CardShell slot="access-sequence-card" icon="chain" title="Attack sequence"
    badge={confirmed === true ? <RiskPill tone="ok"><Icon name="check" size={12} />Reproduced on clean replay</RiskPill>
      : confirmed === false ? <RiskPill tone="warn">Replay did not confirm</RiskPill> : undefined}>
    <div className="min-w-0 px-2.5 py-2.5">
      <p className="m-0! mb-2! text-[12px]! leading-[18px]! text-fg-muted!">
        {steps > 1 ? `Kovo replayed these ${steps} requests in order from a fresh session.` : 'Kovo replayed this request from a fresh session.'}
      </p>
      {children}
      {claimedImpact && <div className="mt-2.5 border-t border-line pt-2 text-[12px] leading-[18px] text-fg-muted [overflow-wrap:anywhere]">
        <b className="font-medium text-fg">Result:</b> {claimedImpact}
      </div>}
    </div>
  </CardShell>
}

// ---------------------------------------------------------------- Reproduce (cURL)

/**
 * Collapsible inline "Reproduce (cURL)" block: redacted command from the primary cited proof exchange, or the
 * receipt target (labeled "receipt target, not replayed") when nothing was cited; 1-click copy.
 */
export function ReproduceBlock({ exchangeId, fallback }: { exchangeId?: string; fallback?: ReproTarget | null }) {
  const { detail } = useRun()
  const model = useRunModel()
  const toast = useToast()
  const [open, setOpen] = useState(false)
  const [cmd, setCmd] = useState<string | null>(null)
  const [fromReceipt, setFromReceipt] = useState(!exchangeId)
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'none'>('idle')
  const [copied, flash] = useCopyFlash()
  const summary: Exchange | undefined = exchangeId ? model.exchangeById.get(exchangeId) : undefined
  const receiptCmd = receiptTargetCurl(fallback)
  if (!exchangeId && !receiptCmd) return null

  const build = async (): Promise<string | null> => {
    if (exchangeId) {
      try {
        const out = await redactedCurlFor(detail.run.id, exchangeId, summary)
        if (out) { setFromReceipt(false); return out }
      } catch { /* fall back to the (labeled) receipt target below */ }
    }
    setFromReceipt(true)
    return receiptCmd
  }
  const ensure = async () => {
    if (state === 'ready' || state === 'loading') return cmd
    setState('loading')
    const out = await build()
    setCmd(out)
    setState(out ? 'ready' : 'none')
    return out
  }
  const toggle = () => { setOpen(o => !o); if (!open) void ensure() }
  const copy = async () => {
    const out = cmd ?? await ensure()
    if (!out) { toast.show('Request details were not recorded for this finding.', { tone: 'error' }); return }
    try {
      await writeClipboard(out)
      flash()
    } catch {
      toast.show(CLIPBOARD_ERROR, { tone: 'error', sub: CLIPBOARD_ERROR_SUB })
    }
  }
  const label = summary ? `${summary.method} ${summary.pathAndQuery.split('?')[0]}` : fallback?.method ? `${fallback.method} ${(fallback.path ?? '/').split('?')[0]}` : ''
  return <div data-slot="repro-block" className="mb-3 min-w-0 rounded-[8px] border border-line">
    <div className="flex min-w-0 items-center gap-1.5 pr-1.5">
      <button type="button" data-testid="repro-toggle" aria-expanded={open} onClick={toggle}
        className="flex h-auto min-h-8 min-w-0 flex-1 cursor-pointer items-center gap-1.5 whitespace-normal rounded-[8px] border-0 bg-transparent px-2.5 py-1.5 text-left text-[12px] font-medium text-fg-muted shadow-none hover:bg-transparent hover:text-fg">
        <Icon name="chev" className={cn('flex-none text-fg-subtle transition-transform duration-[var(--d2)] ease-kovo', !open && '-rotate-90')} />
        <span className="flex-none">Reproduce (cURL)</span>
        {label && <span className="min-w-0 truncate font-mono text-[11.5px] font-normal text-fg-subtle" title={label}>{label}</span>}
        {fromReceipt && <span data-slot="repro-receipt-note" className="flex-none text-[11px] font-normal text-warn">{RECEIPT_TARGET_NOTE}</span>}
      </button>
      <button type="button" data-testid="repro-copy" className={cn(runBtn({ variant: 'ghost', size: 'sm' }), 'flex-none')} onClick={() => void copy()} title="Copy the redacted cURL command">
        <CopyMorphIcon copied={copied} />
        <span className="grid"><span aria-hidden="true" className="invisible col-start-1 row-start-1">Copied</span><span className="col-start-1 row-start-1">{copied ? 'Copied' : 'Copy'}</span></span>
      </button>
    </div>
    {open && <div className="min-w-0 border-t border-line px-2.5 pb-2.5 pt-2">
      {state === 'ready' && cmd
        ? <pre data-slot="repro-curl" className={cn(RW.pre, 'mb-1.5 max-h-[200px] text-[11.5px]')}>{cmd}</pre>
        : <p className="m-0! text-[12px]! text-fg-subtle!">{state === 'none' ? 'Request details were not recorded for this finding.' : 'Building the command…'}</p>}
      <p className="m-0! text-[11.5px]! leading-[16px]! text-fg-subtle!">
        {fromReceipt ? 'Built from the proof receipt target — Kovo did not record this exact request. ' : ''}Credentials and session cookies are redacted — supply your own test account before running it.
      </p>
    </div>}
  </div>
}

// ---------------------------------------------------------------- step status styling

export const statusClass = (s: number) => cn('font-mono text-[11.5px] font-medium', s >= 200 && s < 300 ? 'text-ok' : httpCodeClass(s))
