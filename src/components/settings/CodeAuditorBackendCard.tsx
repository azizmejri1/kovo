import { useState, type FocusEvent } from 'react'
import {
  getCodeAuditorBackendAction,
  saveCodeAuditorBackendAction,
} from '../../actions-code-auditor.ts'
import {
  CODE_AUDITOR_CLI_PROVIDER_LABELS,
  type CodeAuditorBackendKind,
  type CodeAuditorBackendSettings,
  type CodeAuditorBackendState,
} from '../../shared/code-auditor-settings.ts'
import type { PublicModelProfile } from '../../domain.ts'
import { useAction } from '../common.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import {
  sameAuditorDraft,
  toAuditorDraft,
  toAuditorSettings,
  type AuditorDraft,
} from './code-auditor-draft.ts'
import {
  AUDITOR_ROW_BTN,
  BridgeFields,
  OptionButton,
  ProfileFields,
} from './CodeAuditorBackendFields.tsx'
import { useServerDraft } from './useServerDraft.ts'

/** Settings loader result: the saved backend, or the server's (secret-free) reason it could not be read. */
export type CodeAuditorBackendLoad =
  | { readonly state: CodeAuditorBackendState; readonly loadError: '' }
  | { readonly state: null; readonly loadError: string }

export function loadCodeAuditorBackend(): Promise<CodeAuditorBackendLoad> {
  return getCodeAuditorBackendAction().then(
    state => ({ state, loadError: '' as const }),
    (failure: unknown) => ({
      state: null,
      loadError:
        failure instanceof Error ? failure.message : 'Code Auditor settings could not be loaded.',
    }),
  )
}

const MODES: ReadonlyArray<{
  kind: CodeAuditorBackendKind
  title: string
  badge?: string
  body: string
}> = [
  {
    kind: 'default',
    title: 'Same as primary model',
    badge: 'Recommended',
    body: 'One model pool for everything. Zero extra setup.',
  },
  {
    kind: 'profile',
    title: 'Separate API model profile',
    body: 'Audit source on another configured profile; hunters stay on the primary pool.',
  },
  {
    kind: 'cli_bridge',
    title: 'Local host CLI bridge',
    badge: 'Opt-in',
    body: 'Run missions read-only through Claude Code, Codex CLI or Gemini CLI on this host.',
  },
]

function savedLabel(settings: CodeAuditorBackendSettings): string {
  if (settings.kind === 'profile') return 'Separate profile'
  if (settings.kind === 'cli_bridge')
    return `CLI bridge · ${CODE_AUDITOR_CLI_PROVIDER_LABELS[settings.provider]}`
  return 'Same as primary'
}

/** Settings → Code Auditor backend: which model reasons over source for Code Auditor missions (Dual-Role auditor). */
export function CodeAuditorBackendCard({
  load,
  profiles,
}: {
  load: CodeAuditorBackendLoad
  profiles: readonly PublicModelProfile[]
}) {
  const saved = load.state?.settings ?? { kind: 'default' as const }
  const [focused, setFocused] = useState(false)
  const [draft, setDraft, meta] = useServerDraft(toAuditorDraft(saved), {
    equals: sameAuditorDraft,
    hold: focused,
  })
  const [notice, setNotice] = useState('')
  const save = useAction()

  const enabledProfiles = profiles.filter(profile => profile.enabled)
  const profileMissing =
    draft.kind === 'profile' &&
    draft.profileId !== '' &&
    !enabledProfiles.some(p => p.id === draft.profileId)
  const canSave =
    meta.dirty &&
    !save.pending &&
    (draft.kind === 'default' ||
      (draft.kind === 'profile' && draft.profileId !== '' && !profileMissing) ||
      (draft.kind === 'cli_bridge' && draft.bridgeAddr.trim() !== ''))

  function edit(patch: Partial<AuditorDraft>) {
    setNotice('')
    setDraft(prev => ({ ...prev, ...patch }))
  }

  function trackBlur(event: FocusEvent<HTMLDivElement>) {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setFocused(false)
  }

  const statusText = meta.dirty
    ? meta.serverChanged
      ? 'Changed elsewhere · your edits are kept'
      : 'Unsaved changes'
    : 'Saved'

  return (
    <section
      className="flex flex-col gap-3.5 border-t border-line pt-6"
      aria-labelledby="code-auditor-heading"
      data-testid="code-auditor-backend"
    >
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">Dual-role auditing</p>
          <h2
            id="code-auditor-heading"
            className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg"
          >
            Code Auditor backend
          </h2>
        </div>
        {load.state && (
          <Badge
            variant="neutral"
            className="bg-sunk font-medium"
            data-testid="code-auditor-saved-mode"
          >
            {savedLabel(saved)}
          </Badge>
        )}
      </div>

      <Card className="overflow-hidden border-line">
        <div onFocus={() => setFocused(true)} onBlur={trackBlur}>
          <div className="grid gap-3 px-4 py-3.5">
            <p className="m-0 max-w-[680px] text-[12.5px] leading-[18px] text-fg-muted">
              Choose which model reads source code for Code Auditor missions. Every lead still
              passes the same admission gates and live confirmation, and any backend failure falls
              back to the primary model.
            </p>
            <div
              className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
              role="radiogroup"
              aria-label="Code Auditor backend"
            >
              {MODES.map(mode => (
                <OptionButton
                  key={mode.kind}
                  checked={draft.kind === mode.kind}
                  onSelect={() => edit({ kind: mode.kind })}
                  testId={`code-auditor-mode-${mode.kind}`}
                  className="gap-1.5 px-[13px] py-3"
                >
                  <span className="flex w-full min-w-0 flex-wrap items-center justify-between gap-1.5">
                    <span className="text-[12.5px] font-medium text-fg">{mode.title}</span>
                    {mode.badge && (
                      <Badge
                        variant={mode.kind === 'default' ? 'accent' : 'neutral'}
                        className="font-medium"
                      >
                        {mode.badge}
                      </Badge>
                    )}
                  </span>
                  <span className="text-[12px] leading-[17px] text-fg-muted">{mode.body}</span>
                </OptionButton>
              ))}
            </div>
          </div>

          {draft.kind === 'profile' && (
            <ProfileFields
              draft={draft}
              edit={edit}
              enabledProfiles={enabledProfiles}
              profileMissing={profileMissing}
            />
          )}
          {draft.kind === 'cli_bridge' && (
            <BridgeFields
              draft={draft}
              edit={edit}
              tokenConfigured={load.state?.bridgeTokenConfigured !== false}
            />
          )}
        </div>

        <div className="flex min-h-[47px] min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-line px-4 py-2.5">
          <span
            className="min-w-0 text-[12px] text-fg-subtle"
            data-testid="code-auditor-save-status"
          >
            {statusText}
          </span>
          <span className="min-w-2 flex-1" />
          {meta.dirty && (
            <Button
              type="button"
              variant="ghost"
              className={AUDITOR_ROW_BTN}
              disabled={save.pending}
              onClick={meta.reset}
            >
              Discard
            </Button>
          )}
          <Button
            type="button"
            variant="default"
            className={AUDITOR_ROW_BTN}
            disabled={!canSave}
            data-testid="code-auditor-save"
            onClick={() => {
              setNotice('')
              const settings = toAuditorSettings(draft)
              void save.submit(
                () => saveCodeAuditorBackendAction({ data: settings }),
                () => setNotice(`Code Auditor backend saved: ${savedLabel(settings)}.`),
              )
            }}
          >
            {save.pending ? 'Saving…' : 'Save backend'}
          </Button>
        </div>

        {(save.error || load.loadError) && (
          <div
            role="alert"
            className="min-w-0 border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]"
          >
            {save.error || load.loadError}
          </div>
        )}
        {notice && !save.error && (
          <div
            role="status"
            className="min-w-0 border-t border-line bg-ok-soft px-4 py-[9px] text-[12px] text-ok-text [overflow-wrap:anywhere]"
          >
            {notice}
          </div>
        )}
      </Card>
    </section>
  )
}
