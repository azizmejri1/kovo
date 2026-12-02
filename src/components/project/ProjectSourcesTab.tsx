import { Dialog as DialogPrimitive } from '@base-ui/react/dialog'
import { Link } from '@tanstack/react-router'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  importSpec,
  listGithubRepositories,
  removeProjectSpec,
  syncGithubRepositories,
} from '../../actions.ts'
import {
  listProjectReposAction,
  readProjectSpecContentAction,
  resyncProjectRepoAction,
  unlinkProjectRepoAction,
  updateProjectSpecAction,
} from '../../actions-sources.ts'
import { maxSpecBytes } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import type { ProjectMountedRepo } from '../../shared/github-types.ts'
import { formatHumanTime, FormError, useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { Card, CardBody, CardFooter, CardHeader } from '../ui/card.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { EmptyState } from '../ui/empty-state.tsx'
import { Input, NativeSelect, Textarea } from '../ui/input.tsx'
import { GithubInstallBanner } from './GithubInstallBanner.tsx'
import { GroupedRepoPicker } from './GroupedRepoPicker.tsx'
import type { DiscoveredGithubRepo, ProjectLoaderData } from './types.ts'
import { safeHost } from './types.ts'

/** Above this many specs the list gets a name / kind / host filter. */
const SPEC_FILTER_THRESHOLD = 5

interface Props {
  data: ProjectLoaderData
}

type SpecKind = ProjectLoaderData['specs'][number]['kind']

function SourcesEmptyIllustration() {
  return (
    <svg
      width="180"
      height="88"
      viewBox="0 0 180 88"
      fill="none"
      aria-hidden="true"
      className="block text-fg"
    >
      <rect x="6" y="8" width="168" height="72" rx="10" fill="var(--sunk)" stroke="var(--line-2)" strokeWidth="1.2" />
      <rect x="22" y="22" width="46" height="44" rx="6" fill="var(--panel)" stroke="var(--line-strong)" strokeWidth="1.2" />
      <circle cx="34" cy="34" r="3" fill="var(--accent)" />
      <circle cx="34" cy="54" r="3" fill="var(--panel)" stroke="var(--accent)" strokeWidth="1.4" />
      <circle cx="52" cy="44" r="3" fill="var(--panel)" stroke="currentColor" strokeWidth="1.4" />
      <path d="M34 37v14M37 35.5c5 0 6 8.5 12 8.5" stroke="var(--accent)" strokeWidth="1.4" strokeLinecap="round" />
      <path d="M74 44h30" stroke="var(--line-strong)" strokeWidth="1.4" strokeLinecap="round" strokeDasharray="3 3" />
      <path d="M99 39.5 104.5 44 99 48.5" stroke="var(--accent)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <rect x="112" y="22" width="46" height="44" rx="6" fill="var(--panel)" stroke="var(--accent)" strokeWidth="1.4" />
      <path d="M122 34h26M122 43h18M122 52h22" stroke="var(--fg-3)" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="147" cy="43" r="2.2" fill="var(--accent)" />
    </svg>
  )
}

function formatGithubConnectionBadge(status: ProjectLoaderData['githubPatStatus']): string {
  if (!status.configured) return 'Not connected'
  return status.login ? `GitHub connected · @${status.login}` : 'GitHub connected'
}

/** "Installed on 3 accounts" */
export function formatInstallationSummary(count: number): string {
  return `Installed on ${count} ${count === 1 ? 'account' : 'accounts'}`
}

interface RepoDiscoverySheetProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  status: ProjectLoaderData['githubPatStatus']
  loading: boolean
  reposLoaded: boolean
  reposTruncated: boolean
  repos: DiscoveredGithubRepo[]
  selectedRepos: string[]
  onChangeSelectedRepos: (repos: string[]) => void
  search: string
  onSearchChange: (value: string) => void
  maxSyncBatch: number
  showBroadNote: boolean
  error: string
  onRefresh: () => void
  onSync: () => void
}

const SHEET_MOTION = [
  'transition-[opacity,translate] duration-200 ease-[cubic-bezier(0.23,1,0.32,1)]',
  'data-[starting-style]:translate-x-6 data-[starting-style]:opacity-0',
  'data-[ending-style]:translate-x-6 data-[ending-style]:opacity-0 data-[ending-style]:duration-150',
  'motion-reduce:data-[starting-style]:translate-x-0 motion-reduce:data-[ending-style]:translate-x-0',
].join(' ')

/**
 * Repo discovery as a right-hand slide-over ([U15]): pinned search/filter bar
 * with a collapsed installation pill, one scroll region with sticky org headers,
 * and a bottom selection tray that is always on screen.
 */
function RepoDiscoverySheet({
  open,
  onOpenChange,
  status,
  loading,
  reposLoaded,
  reposTruncated,
  repos,
  selectedRepos,
  onChangeSelectedRepos,
  search,
  onSearchChange,
  maxSyncBatch,
  showBroadNote,
  error,
  onRefresh,
  onSync,
}: RepoDiscoverySheetProps) {
  const [installationsOpen, setInstallationsOpen] = useState(false)
  const installations = status.installations ?? []
  const overCap = selectedRepos.length > maxSyncBatch
  const banner = (
    <GithubInstallBanner
      authKind={status.authKind}
      tokenKind={status.tokenKind}
      login={status.login}
      installUrl={status.installUrl}
      installations={installations}
      privateRepoCount={status.privateRepoCount}
      needsAppInstall={status.needsAppInstall}
      loading={loading}
      onRefresh={onRefresh}
      flush
    />
  )
  const installPill = installations.length > 0 && !status.needsAppInstall ? (
    <button
      type="button"
      aria-expanded={installationsOpen}
      data-slot="installations-pill"
      className="ml-1 inline-flex h-6 flex-none cursor-pointer items-center gap-1 whitespace-nowrap rounded-full border border-line-2 bg-sunk px-2 text-[11.5px] font-medium text-fg-muted shadow-none hover:bg-hover hover:text-fg"
      onClick={() => setInstallationsOpen(prev => !prev)}
    >
      {formatInstallationSummary(installations.length)}
      <Icon
        name="chevD"
        size={11}
        className={cn('transition-[rotate] duration-150 ease-kovo motion-reduce:transition-none', installationsOpen && 'rotate-180')}
      />
    </button>
  ) : null
  const notes = (
    <>
      {(installationsOpen || status.needsAppInstall || (installations.length === 0 && (status.authKind === 'github_app_device' || status.tokenKind === 'github_app'))) && banner}
      {(reposTruncated || status.source === 'fixture' || (showBroadNote && repos.length > 0)) && (
        <div className="grid gap-1.5 border-b border-line bg-panel px-4 py-2 text-[12px] text-fg-subtle">
          {reposTruncated && <p className="m-0">Showing the 200 most recently updated repositories.</p>}
          {status.source === 'fixture' && (
            <p className="m-0 text-[11.5px]">
              Using a local fallback GitHub token. Open{' '}
              <Link to="/settings" search={{}} className="font-medium text-accent hover:underline">
                Settings
              </Link>{' '}
              to sign in with GitHub or save your own read-only token instead.
            </p>
          )}
          {showBroadNote && repos.length > 0 && (
            <p className="m-0 rounded-[7px] border border-warn-line bg-warn-soft px-2.5 py-1.5 text-fg-muted">
              {status.tokenKind === 'classic'
                ? `Classic GitHub token detected (${repos.length} accessible repos).`
                : `Found ${repos.length} accessible repos.`}{' '}
              {repos.length > 10
                ? 'Nothing was pre-selected so you do not accidentally clone everything.'
                : 'Consider scoping a read-only token or GitHub App installation to only the target repositories.'}
            </p>
          )}
        </div>
      )}
    </>
  )

  return (
    <DialogPrimitive.Root open={open} onOpenChange={next => onOpenChange(next)}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Backdrop
          data-slot="repo-sheet-backdrop"
          className="fixed inset-0 z-[60] bg-scrim transition-opacity duration-200 ease-kovo data-[ending-style]:opacity-0 data-[starting-style]:opacity-0"
        />
        <DialogPrimitive.Popup
          data-slot="repo-discovery-sheet"
          aria-label="Discover repositories"
          className={cn(
            'pw-repo-sheet fixed inset-y-0 right-0 z-[60] flex h-dvh w-[min(640px,100vw)] max-w-[100vw] flex-col overflow-hidden border-l border-line-2 bg-panel text-fg shadow-popover outline-none',
            SHEET_MOTION,
          )}
        >
          <header className="flex min-h-12 flex-none flex-wrap items-center gap-x-2 gap-y-1 border-b border-line bg-raise py-2 pl-4 pr-2.5">
            <Icon name="search" size={14} className="flex-none text-fg-subtle" />
            <DialogPrimitive.Title className="m-0 min-w-0 text-[13px] font-semibold text-fg">
              Discover repositories
            </DialogPrimitive.Title>
            <DialogPrimitive.Description className="m-0 min-w-0 flex-1 truncate text-[12px] text-fg-subtle">
              Read-only shallow clone + OpenAPI, GraphQL, route &amp; lockfile extraction
            </DialogPrimitive.Description>
            <div className="ml-auto flex flex-none items-center gap-1">
              <Button type="button" variant="ghost" disabled={loading} onClick={onRefresh}>
                {loading && !reposLoaded ? 'Loading…' : 'Refresh'}
              </Button>
              <Link to="/settings" search={{}} className={cn(buttonVariants({ variant: 'ghost' }), 'no-underline')}>
                GitHub settings
              </Link>
              <DialogPrimitive.Close
                aria-label="Close"
                className={cn(buttonVariants({ variant: 'ghost', size: 'icon' }), 'size-[26px]')}
              >
                <Icon name="close" size={14} />
              </DialogPrimitive.Close>
            </div>
          </header>

          {loading && !reposLoaded ? (
            <div className="flex min-h-0 flex-1 flex-col">
              {notes}
              <div className="px-4 py-3.5 text-[12.5px] text-fg-subtle">Discovering accessible repositories…</div>
            </div>
          ) : (
            <GroupedRepoPicker
              repos={repos}
              selectedRepos={selectedRepos}
              onChangeSelectedRepos={onChangeSelectedRepos}
              search={search}
              onSearchChange={onSearchChange}
              maxSelectable={maxSyncBatch}
              disabled={loading}
              variant="detailed"
              layout="sheet"
              toolbarAccessory={installPill}
              toolbarPanel={notes}
              searchPlaceholder="Filter repositories by name, branch, or description…"
              emptyMessage="No repositories were returned for this account. Verify the GitHub App installation or token grants Contents: Read-only on at least one repository."
            />
          )}

          <footer
            className="flex flex-none flex-wrap items-center gap-2 border-t border-line bg-raise px-4 py-2.5"
            data-slot="repo-selection-tray"
          >
            {(overCap || error) && (
              <div className="grid basis-full gap-1">
                {overCap && (
                  <p role="alert" className="m-0 text-[12px] text-danger">
                    Select at most {maxSyncBatch} repositories per sync batch.
                  </p>
                )}
                <FormError error={error} />
              </div>
            )}
            <span className="mr-auto text-[12.5px] font-medium tabular-nums text-fg" data-slot="repo-selection-count" aria-live="polite">
              {selectedRepos.length} selected
              <span className="font-normal text-fg-subtle">{` of ${repos.length}`}</span>
            </span>
            {selectedRepos.length > 0 && (
              <Button type="button" variant="ghost" disabled={loading} onClick={() => onChangeSelectedRepos([])}>
                Clear
              </Button>
            )}
            <DialogPrimitive.Close className={buttonVariants({ variant: 'ghost' })} disabled={loading && reposLoaded}>
              Cancel
            </DialogPrimitive.Close>
            <Button
              type="button"
              variant="default"
              disabled={loading || selectedRepos.length === 0 || overCap}
              onClick={onSync}
            >
              {loading && reposLoaded ? 'Syncing…' : 'Sync'}
            </Button>
          </footer>
        </DialogPrimitive.Popup>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

export function ProjectSourcesTab({ data }: Props) {
  const { project, specs, githubPatStatus } = data
  const [liveGithubStatus, setLiveGithubStatus] = useState(githubPatStatus)
  const [repoPickerOpen, setRepoPickerOpen] = useState(false)
  const [discoveredRepos, setDiscoveredRepos] = useState<DiscoveredGithubRepo[]>([])
  const [reposLoaded, setReposLoaded] = useState(false)
  const [reposTruncated, setReposTruncated] = useState(false)
  const [repoSearch, setRepoSearch] = useState('')
  const [selectedRepos, setSelectedRepos] = useState<string[]>([])
  const [githubNotice, setGithubNotice] = useState('')
  const [specNotice, setSpecNotice] = useState('')
  const [specFilter, setSpecFilter] = useState('')
  // Inline two-step delete: the trash button arms a row, "Confirm delete" removes it.
  const [specPendingDelete, setSpecPendingDelete] = useState<string | null>(null)
  const specListRef = useRef<HTMLDivElement | null>(null)
  const [specName, setSpecName] = useState('')
  const [specContent, setSpecContent] = useState('')
  const [manualUploadOpen, setManualUploadOpen] = useState(false)
  const manualUploadRef = useRef<HTMLDivElement | null>(null)

  const [linkedRepos, setLinkedRepos] = useState<ProjectMountedRepo[]>([])
  const [reposLoadingMounted, setReposLoadingMounted] = useState(true)
  const [reposLoadError, setReposLoadError] = useState('')
  const [resyncingRepoSlug, setResyncingRepoSlug] = useState<string | null>(null)
  const [repoToUnlink, setRepoToUnlink] = useState<ProjectMountedRepo | null>(null)

  const [editingSpec, setEditingSpec] = useState<ProjectLoaderData['specs'][number] | null>(null)
  const [specModalLoading, setSpecModalLoading] = useState(false)
  const [specModalLoadError, setSpecModalLoadError] = useState('')
  const [editSpecName, setEditSpecName] = useState('')
  const [editSpecKind, setEditSpecKind] = useState<SpecKind>('openapi')
  const [editSpecOrigin, setEditSpecOrigin] = useState('')
  const [editSpecContent, setEditSpecContent] = useState('')
  const specLoadSeqRef = useRef(0)

  const githubAction = useAction()
  const repoAction = useAction()
  const specAction = useAction()
  const specEditAction = useAction()

  const specQuery = specFilter.trim().toLowerCase()
  const visibleSpecs = specs.length > SPEC_FILTER_THRESHOLD && specQuery
    ? specs.filter(spec =>
      spec.name.toLowerCase().includes(specQuery) ||
      spec.kind.toLowerCase().includes(specQuery) ||
      (spec.origin ? safeHost(spec.origin).toLowerCase().includes(specQuery) : false))
    : specs

  function armSpecDelete(specId: string) {
    setSpecNotice('')
    setSpecPendingDelete(specId)
    // Land on Cancel: a second Enter must never delete by accident.
    requestAnimationFrame(() => {
      specListRef.current?.querySelector<HTMLElement>('[data-slot=spec-delete-cancel]')?.focus()
    })
  }

  function cancelSpecDelete(specId: string) {
    setSpecPendingDelete(null)
    requestAnimationFrame(() => {
      specListRef.current?.querySelector<HTMLElement>(`[data-spec-delete="${CSS.escape(specId)}"]`)?.focus()
    })
  }

  useEffect(() => {
    setLiveGithubStatus(githubPatStatus)
  }, [githubPatStatus])

  const refreshLinkedRepos = useCallback(async (showSpinner = false) => {
    if (showSpinner) setReposLoadingMounted(true)
    setReposLoadError('')
    try {
      const repos = await listProjectReposAction({ data: { projectId: project.id } })
      setLinkedRepos(repos)
    } catch (err) {
      setReposLoadError(err instanceof Error ? err.message : 'Failed to load linked repositories.')
    } finally {
      setReposLoadingMounted(false)
    }
  }, [project.id])

  useEffect(() => {
    let cancelled = false
    setReposLoadingMounted(true)
    setReposLoadError('')
    listProjectReposAction({ data: { projectId: project.id } })
      .then(repos => {
        if (!cancelled) setLinkedRepos(repos)
      })
      .catch(err => {
        if (!cancelled) {
          setReposLoadError(err instanceof Error ? err.message : 'Failed to load linked repositories.')
        }
      })
      .finally(() => {
        if (!cancelled) setReposLoadingMounted(false)
      })
    return () => {
      cancelled = true
    }
  }, [project.id])

  function openManualUpload() {
    setManualUploadOpen(true)
    manualUploadRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }

  function loadGithubRepos() {
    setGithubNotice('')
    void githubAction.submit(() => listGithubRepositories(), result => {
      setLiveGithubStatus(result.status)
      setDiscoveredRepos(result.repos)
      setSelectedRepos(result.defaultSelected)
      setReposTruncated(result.truncated)
      setReposLoaded(true)
      setRepoPickerOpen(true)
    })
  }

  function openRepoPicker() {
    setGithubNotice('')
    setRepoPickerOpen(true)
    if (!reposLoaded) loadGithubRepos()
  }

  async function loadSpecIntoModal(spec: ProjectLoaderData['specs'][number]) {
    const seq = ++specLoadSeqRef.current
    setEditingSpec(spec)
    setSpecModalLoading(true)
    setSpecModalLoadError('')
    setEditSpecName(spec.name)
    setEditSpecKind(spec.kind)
    setEditSpecOrigin(spec.origin ?? '')
    setEditSpecContent('')
    try {
      const full = await readProjectSpecContentAction({
        data: { projectId: project.id, specId: spec.id },
      })
      if (specLoadSeqRef.current !== seq) return
      setEditSpecName(full.name)
      setEditSpecKind(full.kind)
      setEditSpecOrigin(full.origin ?? '')
      setEditSpecContent(full.content)
    } catch (err) {
      if (specLoadSeqRef.current !== seq) return
      setSpecModalLoadError(err instanceof Error ? err.message : 'Failed to load spec content.')
    } finally {
      if (specLoadSeqRef.current === seq) {
        setSpecModalLoading(false)
      }
    }
  }

  function closeSpecModal() {
    if (specEditAction.pending) return
    specLoadSeqRef.current += 1
    setEditingSpec(null)
    setSpecModalLoading(false)
    setSpecModalLoadError('')
  }

  async function onSpecFileSelected(file: File | undefined) {
    if (!file) return
    if (file.size > maxSpecBytes) {
      setSpecNotice(`File exceeds the ${Math.round(maxSpecBytes / (1024 * 1024))} MiB spec limit.`)
      return
    }
    const text = await file.text()
    setSpecName(current => current || file.name.slice(0, 160))
    setSpecContent(text)
  }

  const maxSyncBatch = 20
  const showBroadNote = discoveredRepos.length > 10 || liveGithubStatus.tokenKind === 'classic'
  const showRepoSheet = liveGithubStatus.configured && repoPickerOpen
  const showLinkedReposCard = linkedRepos.length > 0 || reposLoadingMounted || Boolean(reposLoadError) || specs.length > 0
  // Keep strictly ONE primary CTA visible at a time across header, active sheet, and empty state.
  const emptyOwnsPrimary = specs.length === 0 && linkedRepos.length === 0 && liveGithubStatus.configured && !showRepoSheet
  const headerShowDiscoverBtn = specs.length > 0 || linkedRepos.length > 0 || showRepoSheet
  const editSpecByteCount = new TextEncoder().encode(editSpecContent).length
  const editSpecTooLarge = editSpecByteCount > maxSpecBytes

  return (
    <section aria-label="Source repositories">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="m-0 text-[13px] font-semibold text-fg">Source repositories (read-only)</h2>
            <Badge
              variant={liveGithubStatus.configured ? 'ok' : 'neutral'}
              className={!liveGithubStatus.configured ? 'bg-sunk' : undefined}
            >
              {formatGithubConnectionBadge(liveGithubStatus)}
            </Badge>
          </div>
          <p
            className="mt-0.5 text-[12px] text-fg-subtle"
            title="Credentials are stored privately on this machine and never shown again"
          >
            Optional read-only GitHub sync for source code, API schemas, and dependency checks. GitHub credentials are managed centrally in Settings.
          </p>
        </div>
        {liveGithubStatus.configured && (
          <div className="flex flex-wrap items-center gap-1.5">
            {headerShowDiscoverBtn && (
              <Button
                type="button"
                variant="outline"
                disabled={githubAction.pending}
                onClick={openRepoPicker}
                aria-haspopup="dialog"
              >
                Discover &amp; sync repos
              </Button>
            )}
            <Link
              to="/settings"
              search={{}}
              className={cn(buttonVariants({ variant: 'ghost' }), 'no-underline')}
            >
              Manage in Settings
            </Link>
          </div>
        )}
      </div>

      {githubNotice && (
        <p
          role="status"
          className="mb-3.5 flex items-center gap-2 rounded-[7px] border border-line bg-sunk px-3 py-[7px] text-[12.5px] text-fg-muted"
        >
          {githubNotice}
        </p>
      )}
      {specNotice && (
        <p
          role="status"
          className="mb-3.5 flex items-center gap-2 rounded-[7px] border border-line bg-sunk px-3 py-[7px] text-[12.5px] text-fg-muted"
        >
          {specNotice}
        </p>
      )}

      {!liveGithubStatus.configured && (
        <Card id="pw-github-connect" className="mb-4 overflow-hidden border-line">
          <CardBody className="flex flex-wrap items-center justify-between gap-3 py-3.5">
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[13px] font-semibold text-fg">Connect GitHub in Settings</span>
                <Badge variant="neutral" className="bg-sunk">Read-only · Auto-refresh</Badge>
              </div>
              <p className="m-0 text-[12px] text-fg-subtle">
                Sign in with the read-only GitHub App or save a scoped access token in Settings to discover and sync repositories for this project.
              </p>
            </div>
            <Link
              to="/settings"
              search={{}}
              className={cn(buttonVariants({ variant: 'outline' }), 'flex-none no-underline')}
            >
              Connect GitHub in Settings
            </Link>
          </CardBody>
        </Card>
      )}

      <RepoDiscoverySheet
        open={showRepoSheet}
        onOpenChange={next => {
          if (!next && githubAction.pending && reposLoaded) return
          setRepoPickerOpen(next)
        }}
        status={liveGithubStatus}
        loading={githubAction.pending}
        reposLoaded={reposLoaded}
        reposTruncated={reposTruncated}
        repos={discoveredRepos}
        selectedRepos={selectedRepos}
        onChangeSelectedRepos={setSelectedRepos}
        search={repoSearch}
        onSearchChange={setRepoSearch}
        maxSyncBatch={maxSyncBatch}
        showBroadNote={showBroadNote}
        error={githubAction.error}
        onRefresh={loadGithubRepos}
        onSync={() => {
          setGithubNotice('')
          void githubAction.submit(
            () => syncGithubRepositories({ data: { projectId: project.id, repos: selectedRepos } }),
            async result => {
              setRepoPickerOpen(false)
              await refreshLinkedRepos()
              const warnText = result.warnings.length ? ` Warnings: ${result.warnings.join('; ')}` : ''
              setGithubNotice(`Synced ${result.repos.length} ${result.repos.length === 1 ? 'repo' : 'repos'}: ${result.specsImported} specs imported, ${result.dependenciesExtracted} dependencies extracted.${warnText}`)
            },
          )
        }}
      />

      {showLinkedReposCard && (
        <Card className="mb-4 overflow-hidden border-line">
          <CardHeader className="flex-wrap items-center gap-y-1.5 py-2.5">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="text-[13px] font-semibold text-fg">
                Linked repositories{' '}
                <span className="font-normal tabular-nums text-fg-subtle">({linkedRepos.length})</span>
              </span>
              <Badge variant="neutral" className="bg-sunk">Read-only checkout</Badge>
            </div>
            <Button
              type="button"
              variant="ghost"
              disabled={reposLoadingMounted || repoAction.pending}
              onClick={() => void refreshLinkedRepos(true)}
            >
              <Icon name="replay" size={12} />
              Refresh
            </Button>
          </CardHeader>
          <CardBody className="p-0">
            {reposLoadingMounted ? (
              <div className="px-4 py-3 text-[12.5px] text-fg-subtle">Loading linked repositories…</div>
            ) : reposLoadError ? (
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12.5px]">
                <span role="alert" className="text-danger">{reposLoadError}</span>
                <Button type="button" variant="outline" onClick={() => void refreshLinkedRepos(true)}>
                  Retry
                </Button>
              </div>
            ) : linkedRepos.length === 0 ? (
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12.5px] text-fg-subtle">
                <span>No repositories synced to this project yet.</span>
                {/* The open picker already offers Refresh; don't stack a third discover/refresh action. */}
                {liveGithubStatus.configured && !showRepoSheet && (
                  <Button type="button" variant="outline" onClick={openRepoPicker}>
                    Discover repositories
                  </Button>
                )}
              </div>
            ) : (
              <div>
                {linkedRepos.map(repo => {
                  const updated = formatHumanTime(repo.updatedAt)
                  const isResyncing = repoAction.pending && resyncingRepoSlug === repo.fullName
                  return (
                    <div
                      key={repo.fullName}
                      className="flex min-h-[48px] flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2.5 last:border-b-0 transition-colors hover:bg-hover"
                    >
                      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <strong className="font-mono text-[12px] font-semibold text-fg">{repo.fullName}</strong>
                          {repo.branch && (
                            <Badge variant="neutral" className="bg-sunk">{repo.branch}</Badge>
                          )}
                          {repo.commitSha && (
                            <Badge variant="neutral" className="bg-sunk font-mono">{repo.commitSha}</Badge>
                          )}
                        </div>
                        <div className="text-[12px] tabular-nums text-fg-subtle">
                          {Math.max(1, Math.round(repo.sizeBytes / 1024))} KiB
                          {updated.label && (
                            <>
                              {' · '}
                              <span title={updated.full}>Updated {updated.label}</span>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-none items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          disabled={repoAction.pending || !liveGithubStatus.configured}
                          title={!liveGithubStatus.configured ? 'Connect GitHub in Settings to re-sync' : undefined}
                          onClick={() => {
                            setGithubNotice('')
                            setResyncingRepoSlug(repo.fullName)
                            void repoAction.submit(
                              () => resyncProjectRepoAction({ data: { projectId: project.id, repoSlug: repo.fullName } }),
                              async result => {
                                setResyncingRepoSlug(null)
                                await refreshLinkedRepos()
                                const warnText = result.warnings.length ? ` Warnings: ${result.warnings.join('; ')}` : ''
                                setGithubNotice(
                                  `Re-synced ${result.fullName}: ${result.specsImported} specs updated, ${result.dependenciesCount} dependencies extracted.${warnText}`,
                                )
                              },
                            ).finally(() => setResyncingRepoSlug(null))
                          }}
                        >
                          <Icon name="replay" size={12} />
                          {isResyncing ? 'Re-syncing…' : 'Re-sync'}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          className="data-[slot=button]:text-danger data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger"
                          disabled={repoAction.pending}
                          onClick={() => setRepoToUnlink(repo)}
                        >
                          Unlink
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
            {repoAction.error && !repoToUnlink && (
              <div className="border-t border-line px-4 py-2.5">
                <FormError error={repoAction.error} />
              </div>
            )}
          </CardBody>
        </Card>
      )}

      <div className="mb-2 mt-[18px] flex flex-wrap items-center justify-between gap-3">
        <h2 className="m-0 text-[13px] font-semibold text-fg">
          Synced snapshots &amp; specs <span className="font-normal tabular-nums text-fg-subtle">({specs.length})</span>
        </h2>
        {specs.length > SPEC_FILTER_THRESHOLD && (
          <div className="flex h-[26px] w-[220px] min-w-0 items-center gap-1.5 rounded-control bg-sunk px-2 text-fg-subtle shadow-hairline focus-within:text-fg-muted max-[480px]:w-full pointer-coarse:h-9">
            <Icon name="search" size={13} className="flex-none" />
            <input
              type="search"
              value={specFilter}
              onChange={e => setSpecFilter(e.target.value)}
              placeholder="Filter specs…"
              aria-label="Filter specs"
              className="h-full min-w-0 flex-1 rounded-none border-0 bg-transparent p-0 text-[12.5px] text-fg shadow-none outline-none placeholder:text-fg-subtle focus:shadow-none focus:outline-none [&::-webkit-search-cancel-button]:appearance-none [&::-webkit-search-decoration]:appearance-none"
            />
            {specFilter && (
              <button
                type="button"
                className="inline-flex size-6 h-6 flex-none cursor-pointer items-center justify-center rounded-sm border-0 bg-transparent p-0 text-fg-subtle shadow-none hover:bg-hover hover:text-fg"
                onClick={() => setSpecFilter('')}
                aria-label="Clear spec filter"
              >
                <Icon name="x" size={12} />
              </button>
            )}
          </div>
        )}
      </div>
      {specs.length > SPEC_FILTER_THRESHOLD && specFilter.trim() && (
        <p className="mb-2 mt-0 text-[12px] tabular-nums text-fg-subtle" role="status" data-slot="spec-filter-count">
          {visibleSpecs.length} of {specs.length} specs
        </p>
      )}

      {specs.length > 0 && visibleSpecs.length === 0 ? (
        <p className="m-0 rounded-card border border-line bg-sunk px-4 py-3 text-[12.5px] text-fg-subtle" data-slot="spec-filter-empty">
          No specs match “{specFilter.trim()}”.
        </p>
      ) : specs.length > 0 ? (
        <div className="border-t border-line" ref={specListRef} data-slot="spec-list">
          {visibleSpecs.map(spec => {
            const imported = formatHumanTime(spec.createdAt)
            const confirming = specPendingDelete === spec.id
            return (
              <div
                key={spec.id}
                className={cn(
                  'flex min-h-[44px] flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-line px-1 py-2 transition-colors hover:bg-hover',
                  confirming && 'bg-danger-soft/40 hover:bg-danger-soft/40',
                )}
                data-slot="spec-row"
                onKeyDown={e => {
                  if (confirming && e.key === 'Escape') {
                    e.preventDefault()
                    e.stopPropagation()
                    cancelSpecDelete(spec.id)
                  }
                }}
              >
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5 font-medium text-fg">
                    <strong className="font-mono text-[12px] font-semibold">{spec.name}</strong>
                    <Badge variant="neutral" className="bg-sunk">{spec.kind}</Badge>
                    {spec.origin && <Badge variant="accent">{safeHost(spec.origin)}</Badge>}
                  </div>
                  <div className="text-[12px] tabular-nums text-fg-subtle">
                    {Math.max(1, Math.round(spec.bytes / 1024))} KiB
                    {imported.label && (
                      <>
                        {' · '}
                        <span title={imported.full}>Imported {imported.label}</span>
                      </>
                    )}
                  </div>
                </div>
                {confirming ? (
                  <div className="flex flex-none flex-wrap items-center justify-end gap-2" role="group" aria-label={`Confirm deleting ${spec.name}`} data-slot="spec-delete-confirm">
                    <span className="text-[12px] text-fg-muted">Delete this spec?</span>
                    <Button
                      type="button"
                      variant="ghost"
                      disabled={specAction.pending}
                      data-slot="spec-delete-cancel"
                      onClick={() => cancelSpecDelete(spec.id)}
                    >
                      Cancel
                    </Button>
                    <Button
                      type="button"
                      variant="default"
                      className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
                      disabled={specAction.pending}
                      aria-label={`Confirm delete ${spec.name}`}
                      onClick={() => {
                        void specAction.submit(() => removeProjectSpec({ data: {
                          requestId: crypto.randomUUID(),
                          projectId: project.id,
                          specId: spec.id,
                        } }), () => {
                          setSpecPendingDelete(null)
                          setSpecNotice(`Removed spec "${spec.name}".`)
                        })
                      }}
                    >
                      <Icon name="trash" size={13} />
                      {specAction.pending ? 'Deleting…' : 'Confirm delete'}
                    </Button>
                  </div>
                ) : (
                  <div className="flex flex-none items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      disabled={specAction.pending || specEditAction.pending}
                      onClick={() => void loadSpecIntoModal(spec)}
                    >
                      <Icon name="edit" size={12} />
                      View / Edit
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="data-[slot=button]:text-fg-subtle data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger data-[slot=button]:focus-visible:text-danger"
                      disabled={specAction.pending}
                      aria-label={`Delete ${spec.name}`}
                      title="Delete spec…"
                      data-spec-delete={spec.id}
                      onClick={() => armSpecDelete(spec.id)}
                    >
                      <Icon name="trash" size={14} />
                    </Button>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      ) : linkedRepos.length === 0 && !reposLoadingMounted && !reposLoadError ? (
        <div className="mt-3.5 rounded-card border border-line bg-sunk">
          <EmptyState
            icon={<SourcesEmptyIllustration />}
            title="No repositories or specs synced yet"
            description="Connect GitHub to pull read-only code and dependency context, or upload an OpenAPI or GraphQL schema manually."
            className="max-w-[440px] py-9 [&_[data-slot=empty-state-icon]]:size-auto [&_[data-slot=empty-state-icon]>svg]:h-[88px] [&_[data-slot=empty-state-icon]>svg]:w-[180px]"
            action={
              emptyOwnsPrimary ? (
                <>
                  <Button
                    type="button"
                    variant="default"
                    disabled={githubAction.pending}
                    onClick={openRepoPicker}
                  >
                    Discover repositories
                  </Button>
                  <Button type="button" variant="ghost" onClick={openManualUpload}>
                    Upload schema manually
                  </Button>
                </>
              ) : (
                <Button type="button" variant="outline" onClick={openManualUpload}>
                  Upload schema manually
                </Button>
              )
            }
          />
        </div>
      ) : (
        <p className="m-0 rounded-card border border-line bg-sunk px-4 py-3 text-[12.5px] text-fg-subtle">
          No snapshots or specs recorded yet. Re-sync a linked repository or upload a schema manually below.
        </p>
      )}

      <div ref={manualUploadRef}>
        <Disclosure
          open={manualUploadOpen}
          onOpenChange={setManualUploadOpen}
          className="mt-3.5 border-t border-line pt-2.5"
        >
          <DisclosureTrigger className="h-auto bg-transparent px-0 py-1 text-fg-muted shadow-none hover:bg-transparent hover:text-fg">
            Advanced configuration
          </DisclosureTrigger>
          <DisclosureContent className="grid gap-2.5 pt-2.5">
            <p className="m-0 text-[12px] text-fg-subtle">
              Kovo automatically discovers runtime schemas and extracts OpenAPI, GraphQL, and lockfile specs from synced repositories. Use manual upload only when you need to supply an extra schema or lockfile directly.
            </p>
            <Card className="overflow-hidden border-line">
              <form
                onSubmit={event => {
                  event.preventDefault()
                  const form = new FormData(event.currentTarget)
                  const originVal = String(form.get('origin') ?? '').trim()
                  const kindRaw = String(form.get('kind') ?? 'openapi')
                  const kind = (['openapi', 'graphql', 'routes', 'notes'] as const).includes(kindRaw as 'openapi')
                    ? kindRaw as 'openapi' | 'graphql' | 'routes' | 'notes' : 'notes'
                  void specAction.submit(() => importSpec({ data: {
                    requestId: crypto.randomUUID(),
                    projectId: project.id,
                    name: specName.trim() || String(form.get('name') ?? '').trim(),
                    kind,
                    ...(originVal ? { origin: originVal } : {}),
                    content: specContent,
                  } }), saved => {
                    setSpecName('')
                    setSpecContent('')
                    setSpecNotice(`Imported spec "${saved.name}" (${saved.kind}).`)
                  })
                }}
              >
                <CardHeader className="items-center py-2.5">
                  <span className="text-[13px] font-semibold text-fg">Upload OpenAPI, GraphQL, or lockfile</span>
                </CardHeader>
                <CardBody className="grid gap-3 py-3.5">
                  <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Name
                      <Input
                        className="w-full"
                        name="name"
                        required
                        maxLength={160}
                        value={specName}
                        onChange={e => setSpecName(e.target.value)}
                        placeholder="openapi.yaml or package-lock.json"
                      />
                    </label>
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Kind
                      <NativeSelect className="w-full" name="kind" defaultValue="openapi">
                        <option value="openapi">OpenAPI / Swagger</option>
                        <option value="graphql">GraphQL schema</option>
                        <option value="routes">Route map / Server handlers</option>
                        <option value="notes">Lockfile / Dependencies / Notes</option>
                      </NativeSelect>
                    </label>
                  </div>
                  <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Target origin (optional)
                      <Input
                        className="w-full"
                        name="origin"
                        placeholder={project.seeds[0] ?? 'https://api.example.com'}
                      />
                    </label>
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Load from file (optional, up to 2 MiB)
                      <Input
                        className="w-full pt-[3px]!"
                        type="file"
                        accept=".json,.yaml,.yml,.graphql,.gql,.txt,.md,.lock"
                        onChange={e => {
                          void onSpecFileSelected(e.target.files?.[0])
                        }}
                      />
                    </label>
                  </div>
                  <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                    Content
                    <Textarea
                      className="w-full font-mono text-[12px]"
                      name="content"
                      rows={6}
                      required
                      value={specContent}
                      onChange={e => setSpecContent(e.target.value)}
                      placeholder="Paste OpenAPI, GraphQL SDL, lockfile JSON, or route notes…"
                    />
                  </label>
                  <FormError error={specAction.error} />
                </CardBody>
                <CardFooter className="py-2.5">
                  <Button type="submit" variant="outline" disabled={specAction.pending || !specContent.trim()}>
                    Import spec
                  </Button>
                </CardFooter>
              </form>
            </Card>
          </DisclosureContent>
        </Disclosure>
      </div>

      <Dialog
        open={Boolean(repoToUnlink)}
        closeOnEscape={!repoAction.pending}
        onOpenChange={nextOpen => {
          if (!nextOpen && !repoAction.pending) setRepoToUnlink(null)
        }}
      >
        <DialogContent
          role="alertdialog"
          className="flex max-h-[calc(100vh-56px)] max-w-[440px] flex-col overflow-hidden p-0"
        >
          {repoToUnlink && (
            <>
              <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
                <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                  <Icon name="trash" size={15} className="text-danger" />
                  <span>Unlink repository</span>
                </DialogTitle>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="size-[26px]"
                  disabled={repoAction.pending}
                  onClick={() => setRepoToUnlink(null)}
                  aria-label="Close"
                >
                  <Icon name="close" size={14} />
                </Button>
              </DialogHeader>
              <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
                <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
                  Remove the local checkout of{' '}
                  <strong className="font-mono font-semibold text-fg">{repoToUnlink.fullName}</strong> from this project.
                  Imported snapshots &amp; specs remain until deleted separately, and you can re-sync the repository anytime.
                </DialogDescription>
                <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-line bg-sunk px-3 py-2.5 tabular-nums">
                  {repoToUnlink.branch && (
                    <Badge variant="neutral" className="bg-panel">{repoToUnlink.branch}</Badge>
                  )}
                  {repoToUnlink.commitSha && (
                    <Badge variant="neutral" className="bg-panel font-mono">{repoToUnlink.commitSha}</Badge>
                  )}
                  <Badge variant="neutral" className="bg-panel">
                    {Math.max(1, Math.round(repoToUnlink.sizeBytes / 1024))} KiB
                  </Badge>
                </div>
                {repoAction.error && (
                  <p className="m-0 text-[12px] text-danger" role="alert">
                    {repoAction.error}
                  </p>
                )}
              </DialogBody>
              <DialogFooter>
                <Button
                  type="button"
                  variant="ghost"
                  disabled={repoAction.pending}
                  onClick={() => setRepoToUnlink(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="button"
                  variant="default"
                  className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
                  disabled={repoAction.pending}
                  onClick={() => {
                    const target = repoToUnlink
                    setGithubNotice('')
                    void repoAction.submit(
                      () => unlinkProjectRepoAction({ data: { projectId: project.id, repoSlug: target.fullName } }),
                      async () => {
                        setRepoToUnlink(null)
                        await refreshLinkedRepos()
                        setGithubNotice(`Unlinked repository "${target.fullName}".`)
                      },
                    )
                  }}
                >
                  <Icon name="trash" size={13} />
                  {repoAction.pending ? 'Unlinking…' : 'Unlink repository'}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(editingSpec)}
        closeOnEscape={!specEditAction.pending}
        onOpenChange={nextOpen => {
          if (!nextOpen) closeSpecModal()
        }}
      >
        <DialogContent className="flex max-h-[calc(100vh-48px)] max-w-[760px] flex-col overflow-hidden p-0">
          {editingSpec && (
            <form
              className="flex min-h-0 flex-1 flex-col"
              onSubmit={event => {
                event.preventDefault()
                if (specModalLoading || specModalLoadError || editSpecTooLarge) return
                const target = editingSpec
                void specEditAction.submit(
                  () => updateProjectSpecAction({
                    data: {
                      requestId: crypto.randomUUID(),
                      projectId: project.id,
                      specId: target.id,
                      name: editSpecName.trim(),
                      kind: editSpecKind,
                      origin: editSpecOrigin.trim() || null,
                      content: editSpecContent,
                    },
                  }),
                  saved => {
                    closeSpecModal()
                    setSpecNotice(`Updated spec "${saved.name}" (${saved.kind}).`)
                  },
                )
              }}
            >
              <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
                <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                  <Icon name="edit" size={14} className="text-accent" />
                  <span>View / Edit spec</span>
                </DialogTitle>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="size-[26px]"
                  disabled={specEditAction.pending}
                  onClick={closeSpecModal}
                  aria-label="Close"
                >
                  <Icon name="close" size={14} />
                </Button>
              </DialogHeader>
              <DialogBody className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
                {specModalLoading ? (
                  <p className="m-0 py-6 text-center text-[12.5px] text-fg-subtle">Loading spec content…</p>
                ) : specModalLoadError ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-sunk px-3 py-2.5">
                    <span role="alert" className="text-[12.5px] text-danger">{specModalLoadError}</span>
                    <Button type="button" variant="outline" onClick={() => void loadSpecIntoModal(editingSpec)}>
                      Retry
                    </Button>
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                      <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                        Name
                        <Input
                          className="w-full"
                          name="name"
                          required
                          maxLength={160}
                          value={editSpecName}
                          onChange={e => setEditSpecName(e.target.value)}
                        />
                      </label>
                      <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                        Kind
                        <NativeSelect
                          className="w-full"
                          name="kind"
                          value={editSpecKind}
                          onChange={e => setEditSpecKind(e.target.value as SpecKind)}
                        >
                          <option value="openapi">OpenAPI / Swagger</option>
                          <option value="graphql">GraphQL schema</option>
                          <option value="routes">Route map / Server handlers</option>
                          <option value="notes">Lockfile / Dependencies / Notes</option>
                        </NativeSelect>
                      </label>
                    </div>
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      Target origin (optional)
                      <Input
                        className="w-full"
                        name="origin"
                        value={editSpecOrigin}
                        onChange={e => setEditSpecOrigin(e.target.value)}
                        placeholder={project.seeds[0] ?? 'https://api.example.com'}
                      />
                    </label>
                    <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                      <span className="flex items-center justify-between gap-2">
                        <span>Content</span>
                        <span className="font-normal tabular-nums text-fg-subtle">
                          {Math.max(1, Math.round(editSpecByteCount / 1024))} KiB
                        </span>
                      </span>
                      <Textarea
                        className="w-full font-mono text-[12px]"
                        name="content"
                        rows={14}
                        required
                        value={editSpecContent}
                        onChange={e => setEditSpecContent(e.target.value)}
                      />
                    </label>
                    {editSpecTooLarge && (
                      <p role="alert" className="m-0 text-[12px] text-danger">
                        Spec content exceeds the {Math.round(maxSpecBytes / (1024 * 1024))} MiB limit.
                      </p>
                    )}
                    <FormError error={specEditAction.error} />
                  </>
                )}
              </DialogBody>
              <DialogFooter>
                <Button
                  type="button"
                  variant="ghost"
                  disabled={specEditAction.pending}
                  onClick={closeSpecModal}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="default"
                  disabled={
                    specModalLoading
                    || Boolean(specModalLoadError)
                    || specEditAction.pending
                    || !editSpecName.trim()
                    || !editSpecContent.trim()
                    || editSpecTooLarge
                  }
                >
                  {specEditAction.pending ? 'Saving…' : 'Save changes'}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </section>
  )
}
