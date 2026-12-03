import { useState } from 'react'
import { resetTelemetryIdAction, setTelemetryConsentAction } from '../../actions-telemetry.ts'
import { cn } from '../../lib/cn.ts'
import { TelemetryPreviewBlock } from '../shell/TelemetryConsentBanner.tsx'
import {
  canChangeTelemetryConsent,
  telemetryStatusSummary,
  type TelemetryConsentState,
} from '../shell/telemetry-consent-model.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'

// Shadow comes from the cva variant (outline keeps its hairline; ghost/default are already shadow-none).
const ROW_BTN = 'h-auto min-h-[26px] whitespace-normal py-0.5'

const DOT_CLASS = { ok: 'bg-ok', warn: 'bg-warn', neutral: 'bg-fg-faint' } as const

/** Settings → Privacy & Telemetry. Consent changes apply from the action result (no page reload). */
export function TelemetrySettingsBand({ initialState }: { initialState: TelemetryConsentState | null }) {
  const [state, setState] = useState<TelemetryConsentState | null>(initialState)
  const [pending, setPending] = useState<'toggle' | 'reset' | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  async function run(kind: 'toggle' | 'reset', action: () => Promise<TelemetryConsentState>, success: string) {
    if (pending) return
    setPending(kind)
    setError('')
    setNotice('')
    try {
      setState(await action())
      setNotice(success)
    } catch {
      setError('Kovo could not update telemetry settings. Try again.')
    } finally {
      setPending(null)
    }
  }

  const status = state ? telemetryStatusSummary(state) : null
  const changeable = state ? canChangeTelemetryConsent(state) : false
  const enabled = state?.consent === 'enabled' && changeable

  return (
    <section className="flex flex-col gap-3.5 border-t border-line pt-6" aria-labelledby="telemetry-settings-heading" data-testid="telemetry-settings">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">Privacy</p>
          <h2 id="telemetry-settings-heading" className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg">
            Privacy &amp; Telemetry
          </h2>
        </div>
      </div>

      <Card className="overflow-hidden border-line">
        <div className="flex flex-col gap-2.5 px-4 py-3.5 sm:flex-row sm:items-start sm:gap-4">
          <div className="grid min-w-0 flex-1 gap-1.5">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="text-[12.5px] font-medium text-fg">Anonymous usage telemetry</span>
              {status ? (
                <Badge variant={status.tone} data-testid="telemetry-status-badge" className={cn('font-medium', status.tone === 'neutral' && 'bg-sunk')}>
                  <i className={cn('inline-block size-1.5 flex-none rounded-full', DOT_CLASS[status.tone])} aria-hidden="true" />
                  {status.label}
                </Badge>
              ) : (
                <Badge variant="neutral" className="bg-sunk">Unavailable</Badge>
              )}
            </div>
            <p className="m-0 max-w-[640px] text-[12.5px] leading-[18px] text-fg-muted">
              Opt-in only. When enabled, Kovo sends onboarding milestones and run counts (outcome, duration bucket, severity totals).
              It never sends source code, repo names, target URLs, findings, credentials, or your IP address.
            </p>
            {status?.lockedReason && (
              <p className="m-0 text-[12px] leading-[17px] text-fg-subtle" data-testid="telemetry-locked-reason">{status.lockedReason}</p>
            )}
            {!state && (
              <p className="m-0 text-[12px] leading-[17px] text-fg-subtle">Telemetry status could not be loaded. Nothing is sent.</p>
            )}
          </div>
          <Button
            type="button"
            variant={enabled ? 'outline' : 'default'}
            className={cn(ROW_BTN, 'flex-none self-start')}
            disabled={!changeable || pending !== null}
            aria-pressed={enabled}
            data-testid="telemetry-settings-toggle"
            onClick={() => void run(
              'toggle',
              () => setTelemetryConsentAction({ data: { consent: enabled ? 'disabled' : 'enabled', dismissPostRunPrompt: true } }),
              enabled ? 'Telemetry disabled. Your anonymous ID was deleted.' : 'Anonymous usage telemetry enabled.',
            )}
          >
            {pending === 'toggle' ? 'Saving…' : enabled ? 'Disable telemetry' : 'Enable telemetry'}
          </Button>
        </div>

        {enabled && (
          <div className="flex min-h-[47px] min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-line px-4 py-2.5">
            <span className="text-[12px] text-fg-muted">Anonymous install ID</span>
            {state?.installIdPreview ? (
              <code className="min-w-0 truncate font-mono text-[12px] tabular-nums text-fg" data-testid="telemetry-install-id">
                {state.installIdPreview}
              </code>
            ) : (
              <span className="min-w-0 text-[12px] text-fg-subtle" data-testid="telemetry-install-id-pending">Created with the first event</span>
            )}
            <span className="min-w-2 flex-1" />
            {state?.installIdPreview && <Button
              type="button"
              variant="ghost"
              className={ROW_BTN}
              disabled={pending !== null}
              data-testid="telemetry-reset-id"
              onClick={() => void run('reset', () => resetTelemetryIdAction(), 'Anonymous ID reset.')}
            >
              {pending === 'reset' ? 'Resetting…' : 'Reset anonymous ID'}
            </Button>}
          </div>
        )}

        {state && (
          <div className="border-t border-line px-2 py-1.5">
            <Disclosure>
              <DisclosureTrigger className="text-fg-muted" data-testid="telemetry-preview-trigger">Preview exact events</DisclosureTrigger>
              <DisclosureContent className="px-2 pb-1.5">
                <TelemetryPreviewBlock events={state.previewEvents} />
              </DisclosureContent>
            </Disclosure>
          </div>
        )}

        {error && (
          <div role="alert" className="min-w-0 border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]">
            {error}
          </div>
        )}
        {notice && !error && (
          <div role="status" className="min-w-0 border-t border-line bg-ok-soft px-4 py-[9px] text-[12px] text-ok-text [overflow-wrap:anywhere]">
            {notice}
          </div>
        )}
      </Card>
    </section>
  )
}
