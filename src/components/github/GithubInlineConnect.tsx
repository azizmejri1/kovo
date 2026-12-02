import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { saveGithubToken } from '../../actions.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { Input } from '../ui/input.tsx'
import { canSubmitGithubToken, inlineConnectMode } from './github-inline-connect.ts'
import { useGithubDeviceFlow, type GithubDeviceFlowAuthorized } from './useGithubDeviceFlow.ts'

type SavedGithubToken = Awaited<ReturnType<typeof saveGithubToken>>

/** What the host form receives once GitHub is connected without leaving the page. */
export type GithubInlineConnected =
  | { via: 'device'; status: GithubDeviceFlowAuthorized['accountStatus'] }
  | { via: 'pat'; status: SavedGithubToken['status']; repos: SavedGithubToken['repos'] }

interface Props {
  deviceFlowConfigured: boolean | undefined
  disabled?: boolean
  onConnected: (result: GithubInlineConnected) => void
  /** Small escape hatch rendered in the secondary row (e.g. a "Manage in Settings" link). */
  settingsLink?: ReactNode
  rootRef?: React.Ref<HTMLDivElement>
}

/** Crisp 16px monochrome GitHub mark. */
export function GithubMarkIcon() {
  return (
    <svg
      className="block flex-none text-fg-muted"
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
    >
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M8 1C4.13 1 1 4.13 1 8c0 3.09 2.01 5.71 4.79 6.64.35.06.48-.15.48-.34 0-.17-.01-.72-.01-1.31-1.76.32-2.21-.43-2.35-.83-.08-.2-.42-.83-.72-.99-.24-.13-.59-.46-.01-.47.55-.01.94.51 1.07.72.63 1.05 1.63.76 2.03.58.06-.45.25-.76.45-.93-1.56-.18-3.19-.78-3.19-3.47 0-.76.27-1.39.72-1.88-.07-.18-.32-.89.07-1.85 0 0 .59-.19 1.93.72a6.7 6.7 0 0 1 3.51 0c1.34-.91 1.93-.72 1.93-.72.39.96.14 1.67.07 1.85.45.49.72 1.11.72 1.88 0 2.7-1.64 3.29-3.2 3.47.25.22.47.64.47 1.3 0 .94-.01 1.69-.01 1.93 0 .19.13.41.48.34A7.002 7.002 0 0 0 15 8c0-3.87-3.13-7-7-7Z"
      />
    </svg>
  )
}

/**
 * Inline "Connect GitHub" card for the New project form: Device Flow (primary) or a
 * read-only token (secondary), reusing the exact RPCs Settings uses. The token field
 * is unnamed and Enter is intercepted, so it never leaks into or submits the project form.
 */
export function GithubInlineConnect({ deviceFlowConfigured, disabled = false, onConnected, settingsLink, rootRef }: Props) {
  const mode = inlineConnectMode(deviceFlowConfigured)
  const [patOpen, setPatOpen] = useState(mode === 'pat')
  const [patInput, setPatInput] = useState('')
  const [savingPat, setSavingPat] = useState(false)
  const [patError, setPatError] = useState('')
  const patRef = useRef<HTMLInputElement | null>(null)
  const focusPatRef = useRef(false)
  const patPanelId = useId()
  const errorId = useId()

  const device = useGithubDeviceFlow({
    configured: mode === 'device',
    disabled: disabled || savingPat,
    onStart: () => setPatError(''),
    onAuthorized: result => onConnected({ via: 'device', status: result.accountStatus }),
  })
  const { flow, starting } = device
  const busy = disabled || savingPat || starting

  useEffect(() => {
    if (!patOpen || !focusPatRef.current) return
    focusPatRef.current = false
    patRef.current?.focus()
  }, [patOpen])

  function openPat() {
    focusPatRef.current = true
    if (patOpen) patRef.current?.focus()
    else setPatOpen(true)
  }

  function handlePrimary() {
    if (busy) return
    if (mode === 'pat') openPat()
    else void device.start()
  }

  async function connectToken() {
    const token = patInput.trim()
    if (!canSubmitGithubToken(token) || savingPat || disabled) return
    setSavingPat(true)
    setPatError('')
    device.clearError()
    try {
      const res = await saveGithubToken({ data: { token } })
      if (flow) void device.cancel()
      setPatInput('')
      onConnected({ via: 'pat', status: res.status, repos: res.repos })
    } catch (err) {
      setPatError(err instanceof Error ? err.message : 'Could not connect this GitHub token.')
      patRef.current?.focus()
    } finally {
      setSavingPat(false)
    }
  }

  const error = patError || device.error

  return (
    <div
      ref={rootRef}
      data-slot="create-project-github"
      data-state={flow ? 'device-flow' : patOpen ? 'token' : 'idle'}
      className="min-w-0 overflow-hidden rounded-card border border-line-2 bg-panel"
    >
      <div className="flex min-h-9 min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5 bg-sunk py-[5px] pl-3 pr-[5px] dark:bg-raise">
        <GithubMarkIcon />
        <strong className="flex-none text-[12.5px] font-semibold leading-[18px] text-fg">Connect GitHub</strong>
        <Badge className="h-[18px] shrink-0 bg-panel text-[11px] font-medium tracking-[0.01em] text-fg-muted">
          Recommended
        </Badge>
        <span
          className="min-w-0 flex-[1_1_120px] truncate text-[12px] font-normal leading-[17px] text-fg-muted"
          title="Add source code to find deeper vulnerabilities. Connect here without leaving this form."
        >
          Add source code to find deeper vulnerabilities.
        </span>
        {!flow && (
          <Button
            type="button"
            variant="outline"
            data-slot="github-inline-connect-cta"
            className="flex-none max-[520px]:w-full max-[520px]:justify-center"
            disabled={busy}
            onClick={handlePrimary}
          >
            <span>{starting ? 'Starting…' : 'Connect GitHub'}</span>
            <Icon name="arrowR" size={13} />
          </Button>
        )}
      </div>

      {flow && (
        <div
          role="region"
          aria-label="GitHub device authorization"
          data-slot="github-inline-device"
          className="flex flex-col gap-2 border-t border-line px-3 py-2.5 transition-opacity duration-150 ease-kovo starting:opacity-0"
        >
          <span className="text-[12px] leading-[17px] text-fg-muted">
            Enter this one-time code on GitHub to grant read-only access. This form stays as you left it.
          </span>
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <code
              data-slot="github-device-code"
              aria-label="One-time GitHub code"
              className="select-all rounded-md border border-line-2 bg-sunk px-2.5 py-[3px] font-mono text-[18px] font-semibold leading-6 tracking-[0.14em] text-fg"
            >
              {flow.userCode}
            </code>
            <a
              href={flow.verificationUri}
              target="_blank"
              rel="noopener noreferrer"
              className={cn(buttonVariants({ variant: 'default' }), 'no-underline max-[520px]:w-full max-[520px]:justify-center')}
              onClick={() => void device.copyCode()}
            >
              Copy code &amp; open GitHub ↗
            </a>
            <Button type="button" variant="ghost" onClick={() => void device.cancel()}>
              Cancel
            </Button>
          </div>
          <span role="status" aria-live="polite" className="inline-flex items-center gap-1.5 text-[11.5px] leading-4 text-fg-subtle">
            <span aria-hidden="true" className="size-1.5 flex-none rounded-full bg-accent motion-safe:animate-pulse" />
            {device.codeCopied ? 'Code copied. Waiting for GitHub authorization…' : 'Waiting for GitHub authorization…'}
          </span>
        </div>
      )}

      <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-line px-3 py-1">
        <button
          type="button"
          aria-expanded={patOpen}
          aria-controls={patPanelId}
          data-slot="github-inline-pat-toggle"
          className="-mx-1 inline-flex h-auto min-h-6 items-center gap-1 whitespace-normal rounded-sm bg-transparent px-1 text-left text-[12px] font-medium text-fg-muted shadow-none hover:bg-transparent hover:text-fg"
          onClick={() => setPatOpen(open => !open)}
        >
          or use a Personal Access Token
          <Icon
            name="chevD"
            size={12}
            className={cn('text-fg-subtle transition-[rotate] duration-150 ease-kovo motion-reduce:transition-none', patOpen && 'rotate-180')}
          />
        </button>
        {settingsLink}
      </div>

      {patOpen && (
        <div
          id={patPanelId}
          data-slot="github-inline-pat"
          className="flex flex-col gap-1.5 border-t border-line px-3 py-2.5 transition-opacity duration-150 ease-kovo starting:opacity-0"
        >
          <div className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
            <span className="min-w-0 text-[12px] leading-[17px] text-fg-muted">
              Scope it to <strong className="font-medium text-fg">Contents: Read-only</strong>. Stored privately on this machine.
            </span>
            <a
              className="flex-none text-[12px] text-fg-muted underline-offset-2 hover:text-fg"
              href="https://github.com/settings/personal-access-tokens/new"
              target="_blank"
              rel="noopener noreferrer"
            >
              Create token ↗
            </a>
          </div>
          <div className="flex min-w-0 items-center gap-2 max-[520px]:flex-wrap">
            <Input
              ref={patRef}
              type="password"
              className="min-w-0 flex-1 font-mono text-[12px]! max-[520px]:basis-full"
              value={patInput}
              onChange={e => {
                setPatInput(e.target.value)
                if (patError) setPatError('')
              }}
              onKeyDown={e => {
                // Enter would otherwise submit the surrounding New project form.
                if (e.key !== 'Enter') return
                e.preventDefault()
                void connectToken()
              }}
              placeholder="github_pat_…"
              autoComplete="off"
              spellCheck={false}
              disabled={savingPat || disabled}
              aria-label="GitHub personal access token"
              aria-invalid={patError ? true : undefined}
              aria-describedby={patError ? errorId : undefined}
            />
            <Button
              type="button"
              variant="outline"
              className="flex-none max-[520px]:w-full max-[520px]:justify-center"
              disabled={savingPat || disabled || !canSubmitGithubToken(patInput)}
              onClick={() => void connectToken()}
            >
              {savingPat ? 'Connecting…' : 'Connect token'}
            </Button>
          </div>
        </div>
      )}

      {error && (
        <p id={errorId} role="alert" className="m-0 border-t border-line px-3 py-2 text-[12px] leading-[17px] text-danger [overflow-wrap:anywhere]">
          {error}
        </p>
      )}
    </div>
  )
}
