import { useEffect, useId, useRef, useState } from 'react'
import type { KeyboardEvent } from 'react'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog.tsx'

/**
 * Client-safe mirror of `KovoUpdateStatus` (src/server/app/update-check.ts). Kept structural so the
 * shell never imports server modules.
 */
export interface ShellUpdateStatus {
  currentVersion: string | null
  latestVersion: string | null
  updateAvailable: boolean
  releaseUrl: string | null
  releaseSummary: string | null
  publishedAt: string | null
}

export const DISMISSED_UPDATE_KEY = 'kovo:dismissedUpdateVersion'

/**
 * Host-side upgrade commands. Kovo never updates itself from inside the container and never
 * suggests piping a remote script into a shell.
 */
export const UPGRADE_COMMANDS = [
  {
    id: 'cli',
    label: 'CLI',
    recommended: true,
    command: 'npx @kovo-sh/cli@latest upgrade',
    help: 'Run on the machine hosting Kovo. Refreshes the stack files, pulls the pinned images, and keeps your .env and data volumes.',
  },
  {
    id: 'compose',
    label: 'Docker Compose',
    recommended: false,
    command: 'docker compose up -d --pull always',
    help: 'Run in the directory that holds your docker-compose.yml. Your data volumes are kept.',
  },
] as const

type CommandId = (typeof UPGRADE_COMMANDS)[number]['id']

const ACTIVE_RUN_STATUSES = new Set(['running', 'queued'])

/** True when any run in the workspace snapshot is still executing (or queued to). */
export function hasActiveScan(runs: ReadonlyArray<{ status: string } | null | undefined>): boolean {
  return runs.some(run => Boolean(run && ACTIVE_RUN_STATUSES.has(run.status)))
}

const withV = (version: string) => `v${version.replace(/^v/, '')}`

function readDismissed(): string | null {
  try {
    return window.localStorage.getItem(DISMISSED_UPDATE_KEY)
  } catch {
    return null
  }
}

async function copyText(text: string, fallbackEl: HTMLElement | null): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // fall through to the selection fallback
  }
  if (!fallbackEl) return false
  try {
    const range = document.createRange()
    range.selectNodeContents(fallbackEl)
    const sel = window.getSelection()
    sel?.removeAllRanges()
    sel?.addRange(range)
    return document.execCommand('copy')
  } catch {
    return false
  }
}

function UpdateDot({ className }: { className?: string }) {
  return (
    <span className={cn('relative inline-flex size-2 flex-none', className)} aria-hidden="true">
      <span className="absolute inset-0 rounded-full bg-accent opacity-25" />
      <span className="absolute inset-[2px] rounded-full bg-accent" />
    </span>
  )
}

/**
 * Quiet "Update · vX.Y.Z" pill for the sidebar footer. Renders nothing unless a newer release is
 * available and the operator has not dismissed this exact version.
 */
export function UpdateAvailablePill({ status, activeScan }: { status: ShellUpdateStatus | null | undefined; activeScan: boolean }) {
  // `undefined` until mounted: localStorage is client-only, so the pill never flashes during SSR/hydration.
  const [dismissed, setDismissed] = useState<string | null | undefined>(undefined)
  const [open, setOpen] = useState(false)

  useEffect(() => {
    setDismissed(readDismissed())
  }, [])

  const latest = status?.updateAvailable ? status.latestVersion : null
  if (!latest || dismissed === undefined || dismissed === latest) return null

  const dismiss = () => {
    try {
      window.localStorage.setItem(DISMISSED_UPDATE_KEY, latest)
    } catch {
      // storage unavailable (private mode) — still hide for this page view
    }
    setDismissed(latest)
    setOpen(false)
  }

  return (
    <>
      <button
        type="button"
        data-testid="update-available-pill"
        className={cn(
          'group/upd mb-1 flex h-auto min-h-7 w-full cursor-pointer items-center gap-2 whitespace-normal rounded-control border border-accent-line bg-accent-soft px-2 py-1 text-left text-[12px] font-medium leading-4 text-accent-text shadow-none',
          'transition-[background-color,border-color] duration-[var(--d1)] hover:border-accent/45 active:scale-100',
        )}
        onClick={() => setOpen(true)}
        aria-haspopup="dialog"
        aria-expanded={open}
        title={`Kovo ${withV(latest)} is available`}
      >
        <UpdateDot />
        <span className="min-w-0 flex-1 truncate">Update available</span>
        <span className="flex-none font-mono text-[11px] font-normal tabular-nums">{withV(latest)}</span>
      </button>
      <UpdateKovoDialog
        open={open}
        status={{ ...status!, latestVersion: latest }}
        activeScan={activeScan}
        onClose={() => setOpen(false)}
        onDismiss={dismiss}
      />
    </>
  )
}

export function UpdateKovoDialog({
  open,
  status,
  activeScan,
  onClose,
  onDismiss,
}: {
  open: boolean
  status: ShellUpdateStatus & { latestVersion: string }
  activeScan: boolean
  onClose: () => void
  onDismiss: () => void
}) {
  const [tab, setTab] = useState<CommandId>('cli')
  const [copied, setCopied] = useState<CommandId | null>(null)
  const [copyFailed, setCopyFailed] = useState(false)
  const codeRef = useRef<HTMLElement | null>(null)
  const timerRef = useRef<number | null>(null)
  const tabsId = useId()

  useEffect(() => () => {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current)
  }, [])

  const active = UPGRADE_COMMANDS.find(c => c.id === tab) ?? UPGRADE_COMMANDS[0]
  const latest = withV(status.latestVersion)
  const versionLabel = [status.currentVersion ? withV(status.currentVersion) : null, latest].filter(Boolean).join(' → ')

  async function handleCopy() {
    const ok = await copyText(active.command, codeRef.current)
    setCopyFailed(!ok)
    if (!ok) return
    setCopied(active.id)
    if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    timerRef.current = window.setTimeout(() => {
      setCopied(null)
      timerRef.current = null
    }, 2000)
  }

  function onTabKey(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return
    event.preventDefault()
    const i = UPGRADE_COMMANDS.findIndex(c => c.id === tab)
    const next = UPGRADE_COMMANDS[(i + (event.key === 'ArrowRight' ? 1 : UPGRADE_COMMANDS.length - 1)) % UPGRADE_COMMANDS.length]!
    setTab(next.id)
    setCopyFailed(false)
    document.getElementById(`${tabsId}-tab-${next.id}`)?.focus()
  }

  return (
    <Dialog
      open={open}
      onOpenChange={next => { if (!next) onClose() }}
      onOpenChangeComplete={next => {
        if (!next) {
          setTab('cli')
          setCopied(null)
          setCopyFailed(false)
        }
      }}
    >
      <DialogContent
        data-testid="update-kovo-dialog"
        className="flex max-h-[calc(100vh-56px)] max-w-[468px] flex-col overflow-hidden rounded-2xl border-line-2 bg-raise p-0"
      >
        <header className="flex flex-none items-center justify-between gap-3 border-b border-line py-[13px] pl-[18px] pr-3.5">
          <div className="flex min-w-0 items-center gap-2">
            <UpdateDot />
            <DialogTitle className="truncate text-[13.5px] font-semibold leading-5 tracking-[-0.012em] text-fg">Update Kovo</DialogTitle>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-[26px] flex-none p-0 text-fg-subtle"
            onClick={onClose}
            aria-label="Close"
            title="Close (Esc)"
          >
            <Icon name="close" size={14} className="size-3.5" />
          </Button>
        </header>

        <div className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-[18px]">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
            <span
              data-testid="update-version-pill"
              className="inline-flex h-6 items-center rounded-full border border-accent-line bg-accent-soft px-2.5 font-mono text-[12px] tabular-nums text-accent-text"
            >
              {versionLabel}
            </span>
            {status.releaseUrl ? (
              <a
                href={status.releaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[12.5px] font-medium text-accent-text underline-offset-2 hover:underline"
              >
                View release notes ↗
              </a>
            ) : null}
          </div>

          {status.releaseSummary ? (
            <DialogDescription className="m-0 line-clamp-4 text-[12.5px] leading-[18px] text-fg-muted" data-testid="update-release-summary">
              {status.releaseSummary}
            </DialogDescription>
          ) : (
            <DialogDescription className="m-0 text-[12.5px] leading-[18px] text-fg-muted">
              A newer Kovo release is available.
            </DialogDescription>
          )}

          {activeScan ? (
            <div
              role="alert"
              data-testid="update-active-scan-warning"
              className="flex items-start gap-2 rounded-[7px] border border-warn/30 bg-warn-soft px-[11px] py-[9px] text-[12px] leading-[17px] text-warn-text"
            >
              <span className="mt-[5px] inline-block size-1.5 flex-none rounded-full bg-warn" aria-hidden="true" />
              <span>A scan is currently in progress — wait for it to finish before upgrading.</span>
            </div>
          ) : null}

          <div className="flex flex-col gap-2">
            <div role="tablist" aria-label="Upgrade method" className="flex gap-1 rounded-control bg-sunk p-0.5" onKeyDown={onTabKey}>
              {UPGRADE_COMMANDS.map(c => {
                const selected = c.id === tab
                return (
                  <button
                    key={c.id}
                    id={`${tabsId}-tab-${c.id}`}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    aria-controls={`${tabsId}-panel`}
                    tabIndex={selected ? 0 : -1}
                    onClick={() => { setTab(c.id); setCopyFailed(false) }}
                    className={cn(
                      'flex h-auto min-h-7 flex-1 cursor-pointer items-center justify-center gap-1.5 whitespace-normal rounded-[5px] border-0 px-2 py-1 text-[12px] font-medium leading-4 shadow-none transition-colors duration-[var(--d1)] active:scale-100',
                      selected ? 'bg-raise text-fg shadow-hairline' : 'bg-transparent text-fg-subtle hover:text-fg-muted',
                    )}
                  >
                    {c.label}
                    {c.recommended ? <span className="text-[11px] font-normal text-fg-subtle">(Recommended)</span> : null}
                  </button>
                )
              })}
            </div>

            <div id={`${tabsId}-panel`} role="tabpanel" aria-labelledby={`${tabsId}-tab-${tab}`} className="flex flex-col gap-2">
              <div className="flex items-center gap-2 rounded-[7px] border border-line bg-sunk py-1.5 pl-3 pr-1.5">
                <code
                  ref={codeRef}
                  data-testid="update-command"
                  className="min-w-0 flex-1 select-all overflow-x-auto whitespace-nowrap font-mono text-[12px] leading-5 text-fg"
                >
                  {active.command}
                </code>
                <Button
                  type="button"
                  variant="outline"
                  className="h-auto min-h-[26px] flex-none whitespace-normal py-0.5"
                  onClick={() => void handleCopy()}
                  aria-label={`Copy ${active.label} upgrade command`}
                  data-testid="update-copy-command"
                >
                  {copied === active.id ? 'Copied!' : 'Copy'}
                </Button>
              </div>
              <p className="m-0 text-[12px] leading-[17px] text-fg-subtle">
                {copyFailed ? 'Copy failed — select the command above and copy it manually.' : active.help}
              </p>
            </div>
          </div>

          <p className="m-0 text-[11.5px] leading-4 text-fg-subtle">
            Kovo never updates itself. Run the command on the host that runs your Kovo stack.
          </p>
        </div>

        <footer className="flex flex-none items-center justify-between gap-2 border-t border-line px-[18px] py-2.5">
          <Button type="button" variant="ghost" className="h-auto min-h-[26px] whitespace-normal py-0.5" onClick={onDismiss} data-testid="update-dismiss">
            Dismiss for {latest}
          </Button>
          <Button type="button" variant="outline" className="h-auto min-h-[26px] whitespace-normal py-0.5" onClick={onClose}>
            Done
          </Button>
        </footer>
      </DialogContent>
    </Dialog>
  )
}
