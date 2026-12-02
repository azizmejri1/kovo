// Shared run-view formatting helpers that must stay consistent across the
// workflow list, graph, inspector and queue reader:
//  - `fmtTurns`: worker turn budget copy that never hides an over-budget worker.
//  - `useHydrated` / `LocalTime` / `localTimeText`: hydration-safe local-time
//    rendering. The server renders in its own time zone while the browser
//    renders in the operator's; printing local wall-clock text directly makes
//    React throw #418 (text mismatch) on every non-UTC browser. Until the
//    component has hydrated we render the timestamp in UTC (identical on both
//    sides), then swap to the browser's local time after mount.
//  - `authIssueCopy` / `authIssuesCopy`: human copy for persona auth failures (raw errors stay
//    behind a disclosure); the plural form covers several still-unrecovered personas at once.
import { createElement, useSyncExternalStore } from 'react'
import type { ReactElement } from 'react'

export interface TurnBudget {
  /** Short human label, e.g. `12 / 150 turns` or `384 turns · +234 over 150`. */
  text: string
  /** True when the worker used more turns than its budget. */
  over: boolean
  /** Turns above the budget (0 when within budget). */
  overBy: number
  /** Bar fill in [0, 100]. Over-budget workers render a full bar in the warning tone. */
  pct: number
  /** Tone for the bar / text: `warn` whenever the budget was exceeded, even on completed workers. */
  tone: 'normal' | 'warn'
}

const n = (v: number) => Math.max(0, Math.round(Number.isFinite(v) ? v : 0)).toLocaleString('en-US')

/** Format a worker turn budget; an over-budget worker reads `384 turns · +234 over 150` with a warning tone. */
export function fmtTurns(used: number | null | undefined, max: number | null | undefined): TurnBudget {
  const u = Math.max(0, Math.round(Number(used) || 0))
  const m = Math.max(0, Math.round(Number(max) || 0))
  if (m <= 0) return { text: `${n(u)} ${u === 1 ? 'turn' : 'turns'}`, over: false, overBy: 0, pct: 0, tone: 'normal' }
  if (u > m) {
    const overBy = u - m
    return { text: `${n(u)} turns · +${n(overBy)} over ${n(m)}`, over: true, overBy, pct: 100, tone: 'warn' }
  }
  return { text: `${n(u)} / ${n(m)} turns`, over: false, overBy: 0, pct: Math.round((u / m) * 100), tone: 'normal' }
}

const noopSubscribe = () => () => {}

/**
 * `false` during SSR and the hydration render, `true` afterwards (and immediately
 * on client-only mounts, so client navigations never flash UTC text).
 */
export function useHydrated(): boolean {
  return useSyncExternalStore(noopSubscribe, () => true, () => false)
}

/** Re-express a timestamp so local-time getters read UTC wall-clock values (same output on server & client). */
function asUtcWallClock(ms: number): number {
  return ms + new Date(ms).getTimezoneOffset() * 60_000
}

/** Format `ms` with a local-time formatter, in UTC until hydrated so SSR and the first client render agree. */
export function localTimeText(ms: number, format: (ms: number) => string, hydrated: boolean): string {
  if (!Number.isFinite(ms)) return '—'
  return hydrated ? format(ms) : format(asUtcWallClock(ms))
}

/** Stable local-day key (`YYYY-MM-DD`) for grouping; UTC until hydrated. */
export function localDayKey(ms: number, hydrated: boolean): string {
  const d = new Date(hydrated ? ms : asUtcWallClock(ms))
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`
}

/** Hydration-safe local time: `<LocalTime ms={t} format={fmtTime} />`. */
export function LocalTime({ ms, format, className, title, prefix, suffix }: {
  ms: number
  format: (ms: number) => string
  className?: string
  title?: string
  prefix?: string
  suffix?: string
}): ReactElement {
  const hydrated = useHydrated()
  const text = localTimeText(ms, format, hydrated)
  return createElement('time', {
    className,
    title,
    dateTime: Number.isFinite(ms) ? new Date(ms).toISOString() : undefined,
    suppressHydrationWarning: true,
    'data-local-time': hydrated ? 'local' : 'utc',
  }, `${prefix ?? ''}${text}${suffix ?? ''}`)
}

/**
 * Concise operator copy for a persona auth failure. The raw event message can be an internal
 * browser/network error (`page.goto: net::ERR_… Call log: …`); it is never the headline, only
 * the optional technical detail behind a disclosure.
 */
export function authIssueCopy(ev: { kind: string; message: string; detail?: Record<string, unknown> | null }): { summary: string; detail: string | null } {
  const raw = (v: unknown) => (typeof v === 'string' ? v.trim() : '')
  const handle = raw(ev.detail?.handle) || raw(ev.detail?.personaName) || raw(ev.detail?.label)
  const who = handle ? `Test account ${handle.startsWith('@') ? handle : '@' + handle}` : 'A test account'
  const summary = ev.kind === 'persona.refresh_failed'
    ? `${who} couldn’t refresh its session.`
    : `${who} couldn’t sign in.`
  const detail = raw(ev.message).replace(/\s+/g, ' ').slice(0, 2000)
  return { summary, detail: detail && detail !== summary ? detail : null }
}

/**
 * Banner copy for every still-unrecovered persona auth failure (newest first). One issue reads exactly
 * like `authIssueCopy`; several join their summaries and prefix each technical detail with the persona.
 */
export function authIssuesCopy(evs: readonly { kind: string; message: string; detail?: Record<string, unknown> | null }[]): { summary: string; detail: string | null } | null {
  if (evs.length === 0) return null
  if (evs.length === 1) return authIssueCopy(evs[0])
  const parts = evs.map(authIssueCopy)
  const details = parts
    .map(p => (p.detail ? `${p.summary} ${p.detail}` : ''))
    .filter(Boolean)
  return { summary: parts.map(p => p.summary).join(' '), detail: details.length ? details.join('\n') : null }
}
