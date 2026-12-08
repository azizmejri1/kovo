/** Settings → Code Auditor backend: the draft model, option primitives and per-mode field panels of the card. */
import { useState, type ReactNode } from 'react'
import { testCliBridgeHealthAction } from '../../actions-code-auditor.ts'
import {
  CODE_AUDITOR_CLI_PROVIDER_LABELS,
  CODE_AUDITOR_CLI_PROVIDERS,
  type CodeAuditorBridgeHealth,
  type CodeAuditorCliProvider,
  type CodeAuditorEscalationSetting,
} from '../../shared/code-auditor-settings.ts'
import type { PublicModelProfile } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'
import type { AuditorDraft, EditAuditorDraft } from './code-auditor-draft.ts'

const ESCALATIONS: ReadonlyArray<{
  value: CodeAuditorEscalationSetting
  title: string
  body: string
}> = [
  { value: 'selective', title: 'Selective', body: 'Tier A/D missions + Gate-B skeptic' },
  { value: 'all', title: 'All missions', body: 'Every mission + skeptic' },
]

const HEALTH_COPY: Record<Exclude<CodeAuditorBridgeHealth['reason'], 'ok'>, string> = {
  invalid_address: 'Use unix:///path/to/bridge.sock or http://127.0.0.1:<port>.',
  token_missing: 'KOVO_CLI_BRIDGE_TOKEN is not set on the Kovo server.',
  bridge_unreachable: 'The bridge did not answer at this address.',
  provider_unavailable: 'The bridge is up, but this CLI is not installed on the host.',
}

const FIELD_CLASS = 'flex min-w-0 flex-col gap-1 text-[12px] font-medium text-fg-muted'
const OPTION_BASE = [
  'flex h-auto w-full min-w-0 cursor-pointer flex-col items-start gap-1',
  'whitespace-normal rounded-[9px] border text-left font-normal shadow-none transition-colors',
].join(' ')
/** Row buttons: multi-line safe; the cva variant owns the shadow (outline keeps its hairline). */
export const AUDITOR_ROW_BTN = 'h-auto min-h-[26px] whitespace-normal py-0.5'

export function OptionButton({
  checked,
  onSelect,
  testId,
  className,
  children,
}: {
  checked: boolean
  onSelect: () => void
  testId: string
  className?: string
  children: ReactNode
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      data-testid={testId}
      className={cn(
        OPTION_BASE,
        checked
          ? 'border-accent-line bg-accent-soft text-fg hover:bg-accent-soft'
          : 'border-line-2 bg-panel text-fg hover:border-line-strong hover:bg-hover',
        className,
      )}
      onClick={onSelect}
    >
      {children}
    </button>
  )
}

function EscalationPicker({ draft, edit }: { draft: AuditorDraft; edit: EditAuditorDraft }) {
  return (
    <div className={FIELD_CLASS}>
      <span>Escalation</span>
      <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Escalation">
        {ESCALATIONS.map(option => (
          <OptionButton
            key={option.value}
            checked={draft.escalation === option.value}
            onSelect={() => edit({ escalation: option.value })}
            testId={`code-auditor-escalation-${option.value}`}
            className="px-2.5 py-[7px]"
          >
            <span className="text-[12.5px] font-medium text-fg">{option.title}</span>
            <span className="text-[11.5px] leading-[15px] text-fg-subtle">{option.body}</span>
          </OptionButton>
        ))}
      </div>
    </div>
  )
}

export function ProfileFields({
  draft,
  edit,
  enabledProfiles,
  profileMissing,
}: {
  draft: AuditorDraft
  edit: EditAuditorDraft
  enabledProfiles: readonly PublicModelProfile[]
  profileMissing: boolean
}) {
  return (
    <div
      className="grid gap-3 border-t border-line px-4 py-3.5 sm:grid-cols-2"
      data-testid="code-auditor-profile-fields"
    >
      <label className={FIELD_CLASS}>
        <span>Auditor model profile</span>
        <NativeSelect
          className="w-full bg-panel font-normal text-fg"
          value={draft.profileId}
          data-testid="code-auditor-profile-select"
          onChange={event => edit({ profileId: event.target.value })}
        >
          <option value="">Choose an enabled profile…</option>
          {enabledProfiles.map(profile => (
            <option
              key={profile.id}
              value={profile.id}
            >{`${profile.name} · ${profile.model}`}</option>
          ))}
        </NativeSelect>
        {profileMissing && (
          <span className="text-[11.5px] font-normal text-warn-text">
            The saved profile is disabled or was removed.
          </span>
        )}
        {enabledProfiles.length === 0 && (
          <span className="text-[11.5px] font-normal text-fg-subtle">
            Enable a model profile above first.
          </span>
        )}
      </label>
      <EscalationPicker draft={draft} edit={edit} />
    </div>
  )
}

function BridgeHealthLine({
  health,
  provider,
}: {
  health: CodeAuditorBridgeHealth
  provider: CodeAuditorCliProvider
}) {
  const ok = health.status === 'ok'
  return (
    <div
      className="flex min-w-0 flex-wrap items-center gap-2"
      role="status"
      data-testid="code-auditor-bridge-health"
      data-status={health.status}
    >
      <Badge variant={ok ? 'ok' : 'warn'} className="font-medium">
        <i
          className={cn('inline-block size-1.5 flex-none rounded-full', ok ? 'bg-ok' : 'bg-warn')}
          aria-hidden="true"
        />
        {ok ? 'ok' : 'unavailable'}
      </Badge>
      <span className="min-w-0 text-[12px] leading-[17px] text-fg-muted [overflow-wrap:anywhere]">
        {health.reason === 'ok'
          ? `${CODE_AUDITOR_CLI_PROVIDER_LABELS[provider]} is ready on the bridge host.`
          : HEALTH_COPY[health.reason]}
      </span>
    </div>
  )
}

interface TestedBridge {
  readonly bridgeAddr: string
  readonly provider: CodeAuditorCliProvider
  readonly health: CodeAuditorBridgeHealth
}

export function BridgeFields({
  draft,
  edit,
  tokenConfigured,
}: {
  draft: AuditorDraft
  edit: EditAuditorDraft
  tokenConfigured: boolean
}) {
  const [tested, setTested] = useState<TestedBridge | null>(null)
  const [testing, setTesting] = useState(false)
  const [testError, setTestError] = useState('')
  const bridgeAddr = draft.bridgeAddr.trim()
  // A result only describes the exact address + provider it probed; any edit hides it until the next test.
  const health =
    tested && tested.bridgeAddr === bridgeAddr && tested.provider === draft.provider
      ? tested.health
      : null

  async function testConnection() {
    const probe = { bridgeAddr, provider: draft.provider }
    setTesting(true)
    setTestError('')
    try {
      setTested({ ...probe, health: await testCliBridgeHealthAction({ data: probe }) })
    } catch (failure) {
      setTested(null)
      setTestError(failure instanceof Error ? failure.message : 'Kovo could not test the bridge.')
    } finally {
      setTesting(false)
    }
  }

  return (
    <div
      className="grid gap-3 border-t border-line px-4 py-3.5"
      data-testid="code-auditor-bridge-fields"
    >
      <div className={FIELD_CLASS}>
        <span>CLI provider</span>
        <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="CLI provider">
          {CODE_AUDITOR_CLI_PROVIDERS.map(provider => (
            <OptionButton
              key={provider}
              checked={draft.provider === provider}
              onSelect={() => edit({ provider })}
              testId={`code-auditor-provider-${provider}`}
              className="items-center px-2.5 py-[7px]"
            >
              <span className="text-[12.5px] font-medium text-fg">
                {CODE_AUDITOR_CLI_PROVIDER_LABELS[provider]}
              </span>
            </OptionButton>
          ))}
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={FIELD_CLASS}>
          <span>Bridge address</span>
          <Input
            value={draft.bridgeAddr}
            placeholder="unix:///run/kovo-cli-bridge/bridge.sock"
            autoComplete="off"
            spellCheck={false}
            data-testid="code-auditor-bridge-addr"
            onChange={event => edit({ bridgeAddr: event.target.value })}
          />
        </label>
        <label className={FIELD_CLASS}>
          <span>Model override (optional)</span>
          <Input
            value={draft.model}
            placeholder="CLI default"
            autoComplete="off"
            spellCheck={false}
            data-testid="code-auditor-bridge-model"
            onChange={event => edit({ model: event.target.value })}
          />
        </label>
      </div>
      <EscalationPicker draft={draft} edit={edit} />
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2">
        <Button
          type="button"
          variant="outline"
          className={AUDITOR_ROW_BTN}
          disabled={testing || bridgeAddr === ''}
          data-testid="code-auditor-bridge-test"
          onClick={() => void testConnection()}
        >
          {testing ? 'Testing…' : 'Test connection'}
        </Button>
        {health && <BridgeHealthLine health={health} provider={draft.provider} />}
        {testError && (
          <span role="alert" className="min-w-0 text-[12px] text-danger [overflow-wrap:anywhere]">
            {testError}
          </span>
        )}
      </div>
      {!tokenConfigured && (
        <p
          className="m-0 text-[12px] leading-[17px] text-fg-subtle"
          data-testid="code-auditor-token-hint"
        >
          Set KOVO_CLI_BRIDGE_TOKEN on the Kovo server to the bridge&apos;s token (see
          docker-compose.yml). The token is never shown here.
        </p>
      )}
    </div>
  )
}
