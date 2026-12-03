import { useEffect, useId, useRef, useState } from 'react'
import { getTelemetryStateAction, setTelemetryConsentAction } from '../../actions-telemetry.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import {
  formatTelemetryPreview,
  shouldShowTelemetryBanner,
  TELEMETRY_BANNER_COPY,
  TELEMETRY_ENABLED_CONFIRMATION,
  telemetryConsentRequest,
  type TelemetryBannerVariant,
  type TelemetryConsentChoice,
  type TelemetryConsentState,
} from './telemetry-consent-model.ts'

const CONFIRMATION_MS = 4000

/** Compact monospace JSON of the exact sample payloads (already sanitized server-side). */
export function TelemetryPreviewBlock({ events, id, className }: {
  events: TelemetryConsentState['previewEvents']
  id?: string
  className?: string
}) {
  return (
    <pre
      id={id}
      data-testid="telemetry-preview-json"
      className={cn(
        'm-0 max-h-56 w-full min-w-0 overflow-auto rounded-[6px] bg-sunk px-2.5 py-2 font-mono text-[11.5px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--line)]',
        className,
      )}
    >
      {formatTelemetryPreview(events)}
    </pre>
  )
}

const ACTION_BTN = 'h-auto min-h-[26px] whitespace-normal py-0.5 shadow-none'

/**
 * Strictly non-blocking opt-in telemetry prompt (never a modal or overlay). Loads consent state on the
 * client after mount, so it never delays SSR or the route loader, and renders nothing on forks/dev
 * builds (`configured: false`), under env kill-switches, or once the user has chosen.
 */
export function TelemetryConsentBanner({ variant, runStatus, initialState, className }: {
  variant: TelemetryBannerVariant
  /** Live run lifecycle status; the post-run strip only appears once the run is terminal. */
  runStatus?: string | null
  initialState?: TelemetryConsentState | null
  className?: string
}) {
  const [state, setState] = useState<TelemetryConsentState | null>(initialState ?? null)
  const [previewOpen, setPreviewOpen] = useState(false)
  const [pending, setPending] = useState(false)
  const [failed, setFailed] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const timerRef = useRef<number | null>(null)
  const previewId = useId()

  useEffect(() => {
    if (initialState !== undefined) return
    let cancelled = false
    getTelemetryStateAction()
      .then(next => { if (!cancelled) setState(next) })
      // Telemetry must never break a user flow: an unreadable state simply means "don't ask".
      .catch(() => { if (!cancelled) setState(null) })
    return () => { cancelled = true }
  }, [initialState])

  useEffect(() => () => {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current)
  }, [])

  if (confirmed) {
    return (
      <div
        role="status"
        data-testid="telemetry-consent-confirmation"
        data-variant={variant}
        className={cn(
          'flex min-w-0 items-center gap-2 text-[12px] leading-[17px] text-ok-text',
          variant === 'post-run'
            ? 'min-h-10 flex-none border-b border-line bg-ok-soft py-2 pl-[18px] pr-3'
            : 'rounded-card border border-ok/35 bg-ok-soft px-3.5 py-2.5',
          className,
        )}
      >
        <Icon name="check" className="flex-none" />
        <span className="min-w-0 flex-1">{TELEMETRY_ENABLED_CONFIRMATION}</span>
      </div>
    )
  }

  if (!shouldShowTelemetryBanner(variant, state, runStatus)) return null
  const current = state!

  async function choose(consent: TelemetryConsentChoice) {
    if (pending) return
    setPending(true)
    setFailed(false)
    try {
      const next = await setTelemetryConsentAction({ data: telemetryConsentRequest(consent) })
      setState(next)
      setPreviewOpen(false)
      if (consent === 'enabled') {
        setConfirmed(true)
        timerRef.current = window.setTimeout(() => {
          setConfirmed(false)
          timerRef.current = null
        }, CONFIRMATION_MS)
      }
    } catch {
      setFailed(true)
    } finally {
      setPending(false)
    }
  }

  const copy = TELEMETRY_BANNER_COPY[variant]
  const postRun = variant === 'post-run'

  const actions = (
    <span className="flex flex-none flex-wrap items-center gap-1.5" data-slot="telemetry-consent-actions">
      <Button
        type="button"
        variant="ghost"
        className={ACTION_BTN}
        aria-expanded={previewOpen}
        aria-controls={previewId}
        data-testid="telemetry-consent-preview-toggle"
        onClick={() => setPreviewOpen(open => !open)}
      >
        What’s sent?
      </Button>
      <Button
        type="button"
        variant="ghost"
        className={ACTION_BTN}
        disabled={pending}
        data-testid="telemetry-consent-decline"
        onClick={() => void choose('disabled')}
      >
        No thanks
      </Button>
      <Button
        type="button"
        variant="default"
        className={ACTION_BTN}
        disabled={pending}
        data-testid="telemetry-consent-enable"
        onClick={() => void choose('enabled')}
      >
        Enable
      </Button>
    </span>
  )

  return (
    <section
      aria-label="Anonymous usage telemetry"
      data-testid="telemetry-consent-banner"
      data-variant={variant}
      className={cn(
        'flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2 text-[12.5px] text-fg-muted',
        postRun
          ? 'min-h-10 flex-none border-b border-line bg-sunk py-2 pl-[18px] pr-3'
          : 'rounded-card border border-line-2 bg-panel px-3.5 py-2.5',
        className,
      )}
    >
      <Icon name="shield" className="flex-none text-fg-subtle" />
      <span className="min-w-0 flex-1 basis-[min(100%,320px)] leading-[18px]" data-slot="telemetry-consent-copy">
        <b className="font-medium text-fg">{copy.title}</b> {copy.body}
      </span>
      {actions}
      {failed && (
        <p role="alert" className="m-0 basis-full text-[12px] text-danger">
          Couldn’t save your choice — try again or change it later in Settings.
        </p>
      )}
      {previewOpen && (
        <div className="min-w-0 basis-full">
          <p className="m-0 mb-1.5 text-[11.5px] text-fg-subtle">
            Exact sample events, sent only after you enable. No IP address, code, targets, or findings.
          </p>
          <TelemetryPreviewBlock id={previewId} events={current.previewEvents} />
        </div>
      )}
    </section>
  )
}
