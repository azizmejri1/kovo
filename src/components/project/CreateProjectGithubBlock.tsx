import { Link, useRouter } from '@tanstack/react-router'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { listGithubRepositories } from '../../actions.ts'
import { cn } from '../../lib/cn.ts'
import type { GithubAppInstallationSummary } from '../../shared/github-types.ts'
import { adoptLoaderStatus } from '../github/github-inline-connect.ts'
import { GithubInlineConnect, GithubMarkIcon, type GithubInlineConnected } from '../github/GithubInlineConnect.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { GithubInstallBanner } from './GithubInstallBanner.tsx'
import { GroupedRepoPicker } from './GroupedRepoPicker.tsx'
import type { DiscoveredGithubRepo } from './types.ts'

export interface GithubPatStatusSummary {
  configured: boolean
  source: 'vault' | 'fixture' | null
  tokenKind: 'fine_grained' | 'classic' | 'github_app' | 'unknown' | null
  authKind?: 'github_app_device' | 'pat' | null
  login?: string | null
  expiresAt?: string | null
  githubDeviceFlowConfigured?: boolean
  clientIdSource?: 'env' | 'vault' | null
  appSlug?: string | null
  installUrl?: string | null
  installations?: GithubAppInstallationSummary[]
  privateRepoCount?: number
  needsAppInstall?: boolean
}

interface Props {
  initialPatStatus: GithubPatStatusSummary
  selectedRepos: string[]
  onChangeSelectedRepos: (repos: string[]) => void
  disabled?: boolean
}

const MAX_SYNC_REPOS = 20

function connectionBadge(status: GithubPatStatusSummary): string {
  if (status.login) return `@${status.login}`
  return 'Connected'
}

/** sessionStorage key for the in-progress New project draft (non-secret fields only). */
export const NEW_PROJECT_DRAFT_KEY = 'kovo:new-project-draft'

export interface NewProjectDraft {
  name: string
  sites: string
}

/** Serialises only the non-secret `name` / `sites` fields; returns null when there is nothing worth keeping. */
export function serializeProjectDraft(draft: Partial<NewProjectDraft>): string | null {
  const name = typeof draft.name === 'string' ? draft.name.slice(0, 160) : ''
  const sites = typeof draft.sites === 'string' ? draft.sites.slice(0, 20_000) : ''
  if (!name.trim() && !sites.trim()) return null
  return JSON.stringify({ name, sites })
}

/** Parses a stored draft defensively: unknown keys are dropped, wrong types yield null. */
export function parseProjectDraft(raw: string | null | undefined): NewProjectDraft | null {
  if (!raw) return null
  try {
    const value: unknown = JSON.parse(raw)
    if (!value || typeof value !== 'object') return null
    const { name, sites } = value as Record<string, unknown>
    if (typeof name !== 'string' || typeof sites !== 'string') return null
    if (!name.trim() && !sites.trim()) return null
    return { name: name.slice(0, 160), sites: sites.slice(0, 20_000) }
  } catch {
    return null
  }
}

function sessionStore(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.sessionStorage
  } catch {
    return null
  }
}

type DraftField = HTMLInputElement | HTMLTextAreaElement

function draftFields(root: HTMLElement | null): { name: DraftField | null; sites: DraftField | null } {
  const form = root?.closest('form')
  const pick = (fieldName: string): DraftField | null => {
    const el = form?.elements.namedItem(fieldName)
    return el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? el : null
  }
  return { name: pick('name'), sites: pick('seeds') }
}

/** Saves the surrounding form's name/sites before leaving for Settings. */
function persistDraftFrom(root: HTMLElement | null) {
  const store = sessionStore()
  if (!store) return
  const fields = draftFields(root)
  const serialized = serializeProjectDraft({ name: fields.name?.value, sites: fields.sites?.value })
  try {
    if (serialized) store.setItem(NEW_PROJECT_DRAFT_KEY, serialized)
  } catch {
    // Storage full or disabled: navigation still proceeds, only the draft is lost.
  }
}

/** Restores a saved draft into empty fields once, then clears it. */
function useRestoreProjectDraft(rootRef: React.RefObject<HTMLElement | null>) {
  useEffect(() => {
    const store = sessionStore()
    if (!store) return
    const draft = parseProjectDraft(store.getItem(NEW_PROJECT_DRAFT_KEY))
    if (!draft) return
    const fields = draftFields(rootRef.current)
    if (!fields.name && !fields.sites) return
    if (fields.name && !fields.name.value) fields.name.value = draft.name
    if (fields.sites && !fields.sites.value) fields.sites.value = draft.sites
    store.removeItem(NEW_PROJECT_DRAFT_KEY)
  }, [rootRef])
}

export function CreateProjectGithubBlock({
  initialPatStatus,
  selectedRepos,
  onChangeSelectedRepos,
  disabled = false,
}: Props) {
  const [patStatus, setPatStatus] = useState<GithubPatStatusSummary>(initialPatStatus)
  const [loadingRepos, setLoadingRepos] = useState(false)
  const [repos, setRepos] = useState<DiscoveredGithubRepo[]>([])
  const [reposLoaded, setReposLoaded] = useState(false)
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [expanded, setExpanded] = useState(false)
  const [focusPicker, setFocusPicker] = useState(false)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const panelId = useId()
  const router = useRouter()
  useRestoreProjectDraft(rootRef)

  useEffect(() => {
    setPatStatus(prev => adoptLoaderStatus(prev, initialPatStatus))
  }, [initialPatStatus])

  // After an inline connect, hand focus to the repo search once the list is on screen.
  useEffect(() => {
    if (!focusPicker || !expanded || !reposLoaded) return
    setFocusPicker(false)
    rootRef.current?.querySelector<HTMLInputElement>('input[type=search]')?.focus()
  }, [focusPicker, expanded, reposLoaded])

  /** Swaps the inline connect card for the repo picker in place: no navigation, form fields untouched. */
  const handleInlineConnected = useCallback((result: GithubInlineConnected) => {
    setError('')
    setSearch('')
    setPatStatus(result.status)
    if (result.via === 'pat') {
      setRepos(result.repos)
      setReposLoaded(true)
      if (result.repos.length === 1) onChangeSelectedRepos([result.repos[0]!.fullName])
    } else {
      setReposLoaded(false)
    }
    setExpanded(true)
    setFocusPicker(true)
    // Refresh loader data so a re-opened New project modal sees the connection; inputs are uncontrolled and keep their values.
    void router.invalidate().catch(() => {})
  }, [onChangeSelectedRepos, router])

  useEffect(() => {
    if (!patStatus.configured || reposLoaded) return
    let cancelled = false
    setLoadingRepos(true)
    setError('')
    void listGithubRepositories()
      .then(result => {
        if (cancelled) return
        setPatStatus(result.status)
        setRepos(result.repos)
        setReposLoaded(true)
        if (result.repos.length === 1) {
          onChangeSelectedRepos([result.repos[0]!.fullName])
        }
      })
      .catch(err => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : 'Could not load GitHub repositories.')
      })
      .finally(() => {
        if (!cancelled) setLoadingRepos(false)
      })
    return () => { cancelled = true }
  }, [patStatus.configured, reposLoaded, onChangeSelectedRepos])

  async function handleRefresh() {
    if (loadingRepos || disabled) return
    setLoadingRepos(true)
    setError('')
    try {
      const result = await listGithubRepositories()
      setPatStatus(result.status)
      setRepos(result.repos)
      setReposLoaded(true)
      if (result.repos.length === 1 && selectedRepos.length === 0) {
        onChangeSelectedRepos([result.repos[0]!.fullName])
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not refresh repositories.')
    } finally {
      setLoadingRepos(false)
    }
  }

  const settingsLinkClass = cn(buttonVariants({ variant: 'ghost' }), 'h-6 px-[7px] text-[12px] text-fg-muted no-underline')

  if (!patStatus.configured) {
    return (
      <GithubInlineConnect
        rootRef={rootRef}
        deviceFlowConfigured={patStatus.githubDeviceFlowConfigured}
        disabled={disabled}
        onConnected={handleInlineConnected}
        settingsLink={(
          <Link
            to="/settings"
            search={{}}
            onClick={() => persistDraftFrom(rootRef.current)}
            className={cn(settingsLinkClass, 'h-auto min-h-6 whitespace-normal px-0 hover:bg-transparent hover:text-fg', disabled && 'pointer-events-none opacity-50')}
          >
            Manage in Settings
          </Link>
        )}
      />
    )
  }

  const repoStatus = loadingRepos && !reposLoaded
    ? 'Loading repositories…'
    : error
      ? 'Could not load repositories'
      : patStatus.needsAppInstall
        ? 'App not installed on any account yet'
        : reposLoaded
          ? `${repos.length} ${repos.length === 1 ? 'repository' : 'repositories'} available · optional`
          : 'Optional'

  return (
    <div ref={rootRef} data-slot="create-project-github" className="overflow-hidden rounded-card border border-line-2 bg-panel">
      {/* Wraps on phones: the status line drops to its own row so "Choose repos" never clips off-edge. */}
      <div className="flex min-h-9 min-w-0 flex-wrap items-center gap-x-2 gap-y-1 bg-sunk py-[5px] pl-3 pr-[5px]" data-slot="create-project-github-bar">
        <GithubMarkIcon />
        <strong className="flex-none text-[12.5px] font-semibold leading-[18px] text-fg">GitHub</strong>
        <Badge className="max-w-[160px] flex-none bg-panel font-medium text-fg-muted">
          {connectionBadge(patStatus)}
        </Badge>
        {selectedRepos.length > 0 && (
          <Badge variant="accent" className="flex-none text-[11px] font-medium tabular-nums">
            {selectedRepos.length} selected
          </Badge>
        )}
        <span className="min-w-0 flex-1 basis-[120px] truncate text-[12px] text-fg-subtle max-[520px]:order-last max-[520px]:basis-full" title={repoStatus}>{repoStatus}</span>
        {expanded && (
          <>
            <Link to="/settings" search={{}} onClick={() => persistDraftFrom(rootRef.current)} className={cn(settingsLinkClass, 'max-[520px]:hidden')}>
              Settings
            </Link>
            <Button
              type="button"
              variant="ghost"
              className="h-6 flex-none px-[7px] text-[12px] text-fg-muted"
              disabled={loadingRepos || disabled}
              onClick={() => void handleRefresh()}
            >
              {loadingRepos ? 'Loading…' : 'Refresh'}
            </Button>
          </>
        )}
        <button
          type="button"
          aria-expanded={expanded}
          aria-controls={panelId}
          className="ml-auto inline-flex h-[26px] flex-none cursor-pointer items-center gap-1 whitespace-nowrap rounded-[6px] border border-line-2 bg-panel px-2 text-[12px] font-medium text-fg shadow-none hover:bg-hover pointer-coarse:h-9"
          onClick={() => setExpanded(open => !open)}
        >
          {expanded ? 'Hide repos' : 'Choose repos'}
          <Icon
            name="chevD"
            size={12}
            className={cn('text-fg-subtle transition-[rotate] duration-150 ease-kovo motion-reduce:transition-none', expanded && 'rotate-180')}
          />
        </button>
      </div>

      {expanded && (
        <div id={panelId} className="border-t border-line transition-opacity duration-150 ease-kovo starting:opacity-0">
          <GithubInstallBanner
            authKind={patStatus.authKind}
            tokenKind={patStatus.tokenKind}
            login={patStatus.login}
            installUrl={patStatus.installUrl}
            installations={patStatus.installations}
            privateRepoCount={patStatus.privateRepoCount}
            needsAppInstall={patStatus.needsAppInstall}
            loading={loadingRepos}
            onRefresh={() => void handleRefresh()}
            compact
            flush
          />

          <div className="border-t border-line bg-panel">
            {loadingRepos && !reposLoaded ? (
              <div className="px-3.5 py-3 text-[12.5px]">
                <span className="text-fg-subtle">Loading repositories…</span>
              </div>
            ) : error ? (
              <div className="flex items-center justify-between gap-2 px-3.5 py-3 text-[12.5px]">
                <span role="alert" className="text-[12px] text-danger">{error}</span>
                <Button type="button" variant="ghost" onClick={() => void handleRefresh()}>Retry</Button>
              </div>
            ) : (
              <GroupedRepoPicker
                repos={repos}
                selectedRepos={selectedRepos}
                onChangeSelectedRepos={onChangeSelectedRepos}
                search={search}
                onSearchChange={setSearch}
                maxSelectable={MAX_SYNC_REPOS}
                disabled={disabled}
                variant="compact"
                emptyMessage="No repositories found. You can sync repos later in the project."
              />
            )}
          </div>
        </div>
      )}
    </div>
  )
}
