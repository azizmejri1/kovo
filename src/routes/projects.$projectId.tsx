import { createFileRoute, Link, notFound, useLocation, useNavigate, useRouter } from '@tanstack/react-router'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { projectData, removeProject, removeProjectAsset, testPersonaAuthAction } from '../actions.ts'
import { isRunDeleteBlocked } from '../shared/run-status.ts'
import { Icon } from '../components/run/icons.tsx'
import { formatCount } from '../components/run-state.ts'
import { ProjectEditModal } from '../components/project/ProjectEditModal.tsx'
import { ProjectGuardrailsTab } from '../components/project/ProjectGuardrailsTab.tsx'
import { ProjectInventoryTab } from '../components/project/ProjectInventoryTab.tsx'
import { ProjectNewRunSheet } from '../components/project/ProjectNewRunSheet.tsx'
import { ProjectOverviewTab } from '../components/project/ProjectOverviewTab.tsx'
import { ProjectPersonasTab } from '../components/project/ProjectPersonasTab.tsx'
import { ProjectRunsTab } from '../components/project/ProjectRunsTab.tsx'
import { ProjectSourcesTab } from '../components/project/ProjectSourcesTab.tsx'
import type { PersonaTestState, ProjectLoaderData, ProjectTabId } from '../components/project/types.ts'
import { isProjectTab, PROJECT_TABS, safeHost } from '../components/project/types.ts'
import { Badge } from '../components/ui/badge.tsx'
import { Button, buttonVariants } from '../components/ui/button.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../components/ui/dialog.tsx'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../components/ui/dropdown-menu.tsx'
import { id as uuidSchema, type PublicPersona } from '../domain.ts'
import { cn } from '../lib/cn.ts'

type ProjectSearch = {
  tab?: ProjectTabId
  newRun?: string
  syncError?: string
}

/**
 * Fixed banner copy per initial-sync error code. `?syncError=` is
 * user-controllable (any crafted link can set it), so the banner only ever
 * renders one of these strings — never the raw query value.
 */
const SYNC_ERROR_COPY = {
  auth: 'GitHub rejected the saved credentials. Reconnect GitHub in Settings, then retry.',
  repo_access: 'Kovo could not access one or more of the selected repositories. Check the token or app installation permissions.',
  rate_limited: 'GitHub rate-limited the sync. Wait a few minutes, then retry.',
  network: 'Kovo could not reach GitHub. Check the network connection, then retry.',
  too_large: 'One or more repositories exceeded the sync size limit.',
  unknown: 'Something went wrong while syncing the selected repositories.',
} as const satisfies Record<string, string>

type SyncErrorCode = keyof typeof SYNC_ERROR_COPY

function normalizeSyncErrorCode(raw: string): SyncErrorCode {
  const code = raw.trim()
  return Object.hasOwn(SYNC_ERROR_COPY, code) ? code as SyncErrorCode : 'unknown'
}

export const Route = createFileRoute('/projects/$projectId')({
  validateSearch: (search: Record<string, unknown>): ProjectSearch => ({
    ...(isProjectTab(search.tab) ? { tab: search.tab } : {}),
    ...(search.newRun === '1' || search.newRun === 1 || search.newRun === true ? { newRun: '1' } : {}),
    ...(typeof search.syncError === 'string' && search.syncError.trim().length > 0
      ? { syncError: normalizeSyncErrorCode(search.syncError) }
      : {}),
  }),
  // Malformed ids never reach the server fn (whose validator would 500 with a
  // ZodError); a missing project maps to the same 404 view inside the shell.
  params: {
    parse: (raw: { projectId: string }) => {
      if (!uuidSchema.safeParse(raw.projectId).success) throw notFound()
      return raw
    },
  },
  loader: async ({ params }) => {
    try {
      return await projectData({ data: { projectId: params.projectId } })
    } catch (err) {
      if (err instanceof Error && /project not found/i.test(err.message)) throw notFound()
      throw err
    }
  },
  notFoundComponent: ProjectNotFound,
  component: ProjectPage,
})

function ProjectNotFound() {
  return (
    <main className="flex min-h-0 flex-1 flex-col bg-panel" data-slot="project-not-found">
      <header className="sticky top-0 z-20 flex h-11 flex-none items-center gap-2 border-b border-line bg-panel px-3.5 md:px-[22px]">
        <Link className="whitespace-nowrap text-[13px] text-fg-subtle transition-colors hover:text-fg" to="/">
          Projects
        </Link>
      </header>
      <div className="mx-auto flex w-full max-w-[360px] flex-col items-center gap-3 px-6 py-16 text-center">
        <h1 className="m-0 text-[13px] font-medium leading-5 text-fg">Project not found</h1>
        <p className="m-0 text-balance text-[12px] leading-5 text-fg-subtle">
          This project may have been deleted, or the link is incomplete.
        </p>
        <Link to="/" className={cn(buttonVariants({ variant: 'outline' }), 'mt-1')}>
          Back to projects
        </Link>
      </div>
    </main>
  )
}

/** Header seed summary: first origin plus a neutral "+N" so long lists never crush the name. */
function HeaderSeedSummary({ seeds }: { seeds: readonly string[] }) {
  if (seeds.length === 0) return null
  return (
    <span
      className="flex min-w-0 max-w-[40%] flex-none items-center gap-1.5 text-fg-subtle max-[720px]:hidden"
      title={seeds.join('\n')}
      data-slot="header-seed-summary"
    >
      <span className="min-w-0 truncate font-mono text-[12px]">{safeHost(seeds[0]!)}</span>
      {seeds.length > 1 && (
        // One text node: "+" and the count as separate nodes read back as "+\n29".
        <Badge variant="neutral" className="bg-sunk tabular-nums">{`+${formatCount(seeds.length - 1)}`}</Badge>
      )}
    </span>
  )
}

const PROJECT_TABPANEL_ID = 'project-tabpanel'
const projectTabId = (tab: ProjectTabId) => `project-tab-${tab}`

/** Count noun for a tab's screen-reader label ("Inventory, 24 hosts"). */
const TAB_COUNT_NOUN: Partial<Record<ProjectTabId, [string, string]>> = {
  runs: ['run', 'runs'],
  inventory: ['host', 'hosts'],
  personas: ['account', 'accounts'],
  sources: ['spec', 'specs'],
  guardrails: ['write rule', 'write rules'],
}

/**
 * WAI-ARIA tabs with automatic activation: one tab stop (roving tabIndex),
 * ←/→ wrap, Home/End jump. The strip scrolls horizontally on phones with edge
 * fades as an affordance, and the active tab is always scrolled into view.
 */
function ProjectTabStrip({ activeTab, tabCounts, onSelectTab }: {
  activeTab: ProjectTabId
  tabCounts: Partial<Record<ProjectTabId, number>>
  onSelectTab: (tab: ProjectTabId) => void
}) {
  const scrollerRef = useRef<HTMLDivElement>(null)
  const tabRefs = useRef(new Map<ProjectTabId, HTMLButtonElement>())
  const [edges, setEdges] = useState({ start: false, end: false })

  const syncEdges = useCallback(() => {
    const el = scrollerRef.current
    if (!el) return
    const start = el.scrollLeft > 1
    const end = el.scrollLeft + el.clientWidth < el.scrollWidth - 1
    setEdges(prev => (prev.start === start && prev.end === end ? prev : { start, end }))
  }, [])

  useEffect(() => {
    const el = scrollerRef.current
    if (!el) return
    syncEdges()
    el.addEventListener('scroll', syncEdges, { passive: true })
    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(syncEdges) : null
    ro?.observe(el)
    return () => {
      el.removeEventListener('scroll', syncEdges)
      ro?.disconnect()
    }
  }, [syncEdges])

  // Keep the active tab fully visible (deep links and keyboard moves on narrow screens).
  useEffect(() => {
    const el = scrollerRef.current
    const tab = tabRefs.current.get(activeTab)
    if (!el || !tab) return
    const pad = 24
    // The strip is `relative`, so offsetLeft is measured in its scroll-content coordinates.
    const left = tab.offsetLeft
    const right = left + tab.offsetWidth
    if (left - pad < el.scrollLeft) el.scrollLeft = Math.max(0, left - pad)
    else if (right + pad > el.scrollLeft + el.clientWidth) el.scrollLeft = right + pad - el.clientWidth
    syncEdges()
  }, [activeTab, syncEdges])

  function focusTab(tab: ProjectTabId) {
    onSelectTab(tab)
    tabRefs.current.get(tab)?.focus()
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLElement>) {
    const index = PROJECT_TABS.findIndex(t => t.id === activeTab)
    const last = PROJECT_TABS.length - 1
    let next = -1
    if (e.key === 'ArrowRight') next = index >= last ? 0 : index + 1
    else if (e.key === 'ArrowLeft') next = index <= 0 ? last : index - 1
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = last
    if (next < 0) return
    e.preventDefault()
    focusTab(PROJECT_TABS[next]!.id)
  }

  const fade = 'linear-gradient(to right, transparent, black 24px, black calc(100% - 24px), transparent)'
  const fadeStart = 'linear-gradient(to right, transparent, black 24px)'
  const fadeEnd = 'linear-gradient(to right, black calc(100% - 24px), transparent)'
  const mask = edges.start && edges.end ? fade : edges.start ? fadeStart : edges.end ? fadeEnd : undefined

  return (
    <div
      ref={scrollerRef}
      className="relative flex h-10 flex-none items-center gap-1.5 overflow-x-auto border-b border-line bg-panel px-3.5 [scrollbar-width:none] md:px-[22px]"
      style={mask ? { maskImage: mask, WebkitMaskImage: mask } : undefined}
      data-slot="project-tab-strip"
      data-overflow-start={edges.start ? '' : undefined}
      data-overflow-end={edges.end ? '' : undefined}
    >
      <nav className="flex h-full items-center gap-0.5" role="tablist" aria-label="Project sections" onKeyDown={onKeyDown}>
        {PROJECT_TABS.map(tab => {
          const isActive = activeTab === tab.id
          const count = tabCounts[tab.id]
          const noun = TAB_COUNT_NOUN[tab.id]
          // Explicit name so the badge never fuses with the label ("Inventory24").
          const accessibleName = typeof count === 'number'
            ? [tab.label, [formatCount(count), noun ? (count === 1 ? noun[0] : noun[1]) : ''].filter(Boolean).join(' ')].join(', ')
            : undefined
          return (
            <button
              key={tab.id}
              ref={el => {
                if (el) tabRefs.current.set(tab.id, el)
                else tabRefs.current.delete(tab.id)
              }}
              id={projectTabId(tab.id)}
              type="button"
              role="tab"
              aria-selected={isActive}
              aria-label={accessibleName}
              aria-controls={PROJECT_TABPANEL_ID}
              tabIndex={isActive ? 0 : -1}
              className={cn(
                'inline-flex h-[26px] flex-none cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-control border-0 px-[9px] text-[12.5px] font-medium shadow-none transition-colors max-[720px]:h-8 pointer-coarse:h-8',
                isActive
                  ? 'bg-press text-fg hover:bg-press'
                  : 'bg-transparent text-fg-muted hover:bg-hover hover:text-fg',
              )}
              onClick={() => onSelectTab(tab.id)}
            >
              <span>{tab.label}</span>
              {typeof count === 'number' && (
                <span className="text-[11.5px] font-normal tabular-nums text-fg-subtle" aria-hidden="true" data-slot="tab-count">
                  {formatCount(count)}
                </span>
              )}
            </button>
          )
        })}
      </nav>
    </div>
  )
}

function ProjectPage() {
  const data = Route.useLoaderData()
  return <ProjectPageContent key={data.project.id} data={data} />
}

function ProjectPageContent({ data }: { data: ProjectLoaderData }) {
  const { project, assets, personas, specs, runs } = data
  const search = Route.useSearch()
  const location = useLocation()
  const navigate = useNavigate()
  const router = useRouter()

  const activeTab: ProjectTabId = search.tab ?? 'overview'
  const hashWantsNewRun = location.hash === 'new-run' || location.hash === '#new-run'
  const [newRunOpen, setNewRunOpen] = useState(() => Boolean(search.newRun) || hashWantsNewRun)
  const [syncErrorBanner, setSyncErrorBanner] = useState<SyncErrorCode | ''>(() => (search.syncError ? normalizeSyncErrorCode(search.syncError) : ''))
  const [editProjectOpen, setEditProjectOpen] = useState(false)
  const [deleteProjectOpen, setDeleteProjectOpen] = useState(false)
  const [deletingProject, setDeletingProject] = useState(false)
  const [deleteProjectError, setDeleteProjectError] = useState('')
  const [selectedPersonaIds, setSelectedPersonaIds] = useState<string[]>(() => personas.map(p => p.id))
  const [personaTests, setPersonaTests] = useState<Record<string, PersonaTestState>>({})
  const deleteCancelRef = useRef<HTMLButtonElement | null>(null)

  const validPersonaIds = useMemo(() => new Set(personas.map(p => p.id)), [personas])
  const activeSelectedPersonaIds = useMemo(
    () => selectedPersonaIds.filter(pid => validPersonaIds.has(pid)),
    [selectedPersonaIds, validPersonaIds],
  )

  useEffect(() => {
    setSelectedPersonaIds(prev => {
      const filtered = prev.filter(pid => validPersonaIds.has(pid))
      return filtered.length === prev.length ? prev : filtered
    })
  }, [validPersonaIds])

  useEffect(() => {
    if (!search.syncError) return
    setSyncErrorBanner(normalizeSyncErrorCode(search.syncError))
    void navigate({
      to: '/projects/$projectId',
      params: { projectId: project.id },
      search: {
        ...(search.tab ? { tab: search.tab } : {}),
        ...(search.newRun ? { newRun: search.newRun } : {}),
      },
      replace: true,
    })
  }, [search.syncError, search.tab, search.newRun, project.id, navigate])

  const activeRunsCount = runs.filter(r => (r.activity ? isRunDeleteBlocked(r.activity) : r.isActive)).length
  const totalFindings = runs.reduce((sum, r) => sum + r.findingCount, 0)
  const totalConfirmed = runs.reduce((sum, r) => sum + r.confirmedCount, 0)

  async function confirmDeleteProject() {
    if (deletingProject) return
    setDeletingProject(true)
    setDeleteProjectError('')
    try {
      await removeProject({ data: { projectId: project.id, stopActive: activeRunsCount > 0 } })
      setDeleteProjectOpen(false)
      await router.invalidate()
      await navigate({ to: '/', replace: true })
    } catch (err) {
      setDeleteProjectError(err instanceof Error ? err.message : 'Could not delete the project.')
      setDeletingProject(false)
    }
  }

  useEffect(() => {
    const openAndCleanUrl = () => {
      setNewRunOpen(true)
      void navigate({
        to: '/projects/$projectId',
        params: { projectId: project.id },
        search: search.tab ? { tab: search.tab } : {},
        hash: '',
        replace: true,
      })
    }
    const windowHashWantsNewRun =
      typeof window !== 'undefined' && window.location.hash === '#new-run'
    if (search.newRun || hashWantsNewRun || windowHashWantsNewRun) {
      openAndCleanUrl()
    }
    if (typeof window === 'undefined') return
    const onHashChange = () => {
      if (window.location.hash === '#new-run') {
        openAndCleanUrl()
      }
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [search.newRun, search.tab, hashWantsNewRun, project.id, navigate])

  function selectTab(next: ProjectTabId) {
    if (next === activeTab) return
    void navigate({
      to: '/projects/$projectId',
      params: { projectId: project.id },
      search: next === 'overview' ? {} : { tab: next },
      replace: false,
    })
  }

  async function handleTestPersonaAuth(persona: PublicPersona) {
    setPersonaTests(prev => ({
      ...prev,
      [persona.id]: {
        status: 'testing',
        message: persona.authKind === 'login' ? 'Signing in and checking access…' : 'Checking access…',
      },
    }))
    try {
      const cfg = persona.loginConfig
      const preferredOrigin = typeof cfg?.verifyOrigin === 'string' && persona.originAllowlist.includes(cfg.verifyOrigin)
        ? cfg.verifyOrigin
        : undefined
      const preferredPath = typeof cfg?.verifyPath === 'string' && cfg.verifyPath.startsWith('/') && !cfg.verifyPath.startsWith('//')
        ? cfg.verifyPath
        : undefined
      const res = await testPersonaAuthAction({
        data: {
          projectId: project.id,
          personaId: persona.id,
          ...(preferredOrigin ? { origin: preferredOrigin } : {}),
          ...(preferredPath ? { path: preferredPath } : {}),
        },
      })
      setPersonaTests(prev => ({
        ...prev,
        [persona.id]: {
          status: res.ok ? 'ok' : 'warn',
          message: `HTTP ${res.status} (${res.durationMs}ms) · ${res.authHint}`,
        },
      }))
    } catch (err) {
      setPersonaTests(prev => ({
        ...prev,
        [persona.id]: {
          status: 'error',
          message: err instanceof Error ? err.message : 'Sign-in check failed.',
        },
      }))
    }
  }

  const allowlistCount = (project.sandboxWriteAllowlist ?? []).length
  const tabCounts: Partial<Record<ProjectTabId, number>> = {
    runs: runs.length,
    inventory: assets.length,
    personas: personas.length,
    sources: specs.length,
    ...(allowlistCount > 0 ? { guardrails: allowlistCount } : {}),
  }

  return (
    <main className="flex min-h-0 flex-1 flex-col bg-panel font-sans text-base text-fg antialiased">
      <header className="sticky top-0 z-20 flex-none border-b border-line bg-panel px-3.5 md:px-[22px]">
        <div className="flex h-11 min-w-0 items-center gap-2">
          {/* Below 720px the rail already links Projects; give the name the room instead. */}
          <Link className="whitespace-nowrap text-[13px] text-fg-subtle transition-colors hover:text-fg max-[720px]:hidden" to="/">
            Projects
          </Link>
          <span className="text-fg-faint max-[720px]:hidden" aria-hidden="true">/</span>
          <h1 className="min-w-[4ch] truncate text-[13.5px] font-semibold tracking-[-0.005em] text-fg" title={project.name}>
            {project.name}
          </h1>
          {project.environment === 'local-lab' && <Badge variant="warn">Local Lab</Badge>}
          <HeaderSeedSummary seeds={project.seeds} />
          <div className="ml-auto flex flex-none items-center gap-1.5">
            <Button
              variant="default"
              className="max-[720px]:size-7 max-[720px]:px-0"
              aria-label="New run"
              onClick={() => setNewRunOpen(true)}
            >
              <Icon name="plus" size={13} />
              <span className="max-[720px]:sr-only">New run</span>
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger
                className={cn(
                  buttonVariants({ variant: 'ghost', size: 'icon' }),
                  'size-[26px] border-0 bg-transparent shadow-none hover:bg-hover hover:text-fg',
                )}
                aria-label="Project actions"
              >
                <Icon name="dots" size={15} />
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="min-w-[168px]">
                <DropdownMenuItem
                  className="justify-start gap-2"
                  onClick={() => setEditProjectOpen(true)}
                >
                  <Icon name="edit" size={13} />
                  Edit project
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  variant="destructive"
                  className="justify-start gap-2"
                  onClick={() => {
                    setDeleteProjectError('')
                    setDeleteProjectOpen(true)
                  }}
                >
                  <Icon name="trash" size={13} />
                  Delete project
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </header>

      <ProjectTabStrip activeTab={activeTab} tabCounts={tabCounts} onSelectTab={selectTab} />

      {syncErrorBanner && (
        <div
          role="alert"
          className="flex flex-none flex-wrap items-center gap-2.5 border-b border-warn-line bg-warn-soft px-3.5 py-2 text-[12.5px] text-fg md:px-[22px]"
        >
          <Icon name="alert" size={14} className="flex-none text-warn" />
          <span className="min-w-0 flex-1">
            <strong className="font-medium">Initial GitHub repository sync failed:</strong>{' '}
            <span className="text-fg-muted" data-slot="sync-error-detail">{SYNC_ERROR_COPY[syncErrorBanner]}</span>
          </span>
          <div className="flex flex-none items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setSyncErrorBanner('')
                selectTab('sources')
              }}
            >
              Retry in Source &amp; Specs
            </Button>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setSyncErrorBanner('')}
            >
              Dismiss
            </Button>
          </div>
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-auto">
        <div
          role="tabpanel"
          id={PROJECT_TABPANEL_ID}
          aria-labelledby={projectTabId(activeTab)}
          tabIndex={0}
          className="w-full max-w-[1020px] px-3.5 pb-12 pt-4 outline-none md:px-6 md:pb-16 md:pt-[22px]"
          data-slot="project-tabpanel"
        >
          {activeTab === 'overview' && (
            <ProjectOverviewTab
              key={project.id}
              data={data}
              onSelectTab={selectTab}
              onNewRun={() => setNewRunOpen(true)}
            />
          )}
          {activeTab === 'runs' && (
            <ProjectRunsTab
              key={project.id}
              data={data}
              onNewRun={() => setNewRunOpen(true)}
            />
          )}
          {activeTab === 'inventory' && (
            <ProjectInventoryTab
              key={project.id}
              data={data}
              onDeleteAsset={assetId =>
                removeProjectAsset({ data: { requestId: crypto.randomUUID(), projectId: project.id, assetId } })
              }
            />
          )}
          {activeTab === 'personas' && (
            <ProjectPersonasTab
              key={project.id}
              data={data}
              assets={assets}
              personaTests={personaTests}
              onTestPersona={persona => void handleTestPersonaAuth(persona)}
              onPersonaCreated={created => {
                setSelectedPersonaIds(prev => prev.includes(created.id) ? prev : [...prev, created.id])
              }}
              onPersonaUpdated={updated => {
                setPersonaTests(prev => {
                  if (!(updated.id in prev)) return prev
                  const next = { ...prev }
                  delete next[updated.id]
                  return next
                })
              }}
            />
          )}
          {activeTab === 'sources' && <ProjectSourcesTab key={project.id} data={data} />}
          {activeTab === 'guardrails' && <ProjectGuardrailsTab key={project.id} data={data} />}
        </div>
      </div>

      <ProjectNewRunSheet
        key={project.id}
        open={newRunOpen}
        onClose={() => setNewRunOpen(false)}
        data={data}
        hasModel={data.hasModel}
        selectedPersonaIds={activeSelectedPersonaIds}
        setSelectedPersonaIds={setSelectedPersonaIds}
        personaTests={personaTests}
        onTestPersona={persona => void handleTestPersonaAuth(persona)}
      />

      <ProjectEditModal
        open={editProjectOpen}
        project={project}
        onClose={() => setEditProjectOpen(false)}
      />

      <Dialog
        open={deleteProjectOpen}
        closeOnEscape={!deletingProject}
        onOpenChange={nextOpen => {
          if (!nextOpen && !deletingProject) {
            setDeleteProjectOpen(false)
            setDeleteProjectError('')
          }
        }}
      >
        <DialogContent
          role="alertdialog"
          initialFocus={deleteCancelRef}
          className="flex max-h-[calc(100vh-56px)] max-w-[460px] flex-col overflow-hidden p-0"
        >
          <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
            <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
              <Icon name="trash" size={15} className="text-danger" />
              <span>Delete project</span>
            </DialogTitle>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-[26px]"
              disabled={deletingProject}
              onClick={() => {
                setDeleteProjectOpen(false)
                setDeleteProjectError('')
              }}
              aria-label="Close"
            >
              <Icon name="close" size={14} />
            </Button>
          </DialogHeader>
          <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
            <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
              Permanently delete <strong className="font-semibold text-fg [overflow-wrap:anywhere]">{project.name}</strong> and all associated data, local synced repos, and test account credentials. This cannot be undone.
            </DialogDescription>
            <div className="flex flex-col gap-2 rounded-lg border border-line bg-sunk px-3 py-2.5">
              <div className="line-clamp-2 text-[13px] font-medium text-fg [overflow-wrap:anywhere]" title={project.name}>
                {project.name}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                <Badge variant="neutral" className="bg-panel">
                  {formatCount(runs.length)} {runs.length === 1 ? 'run' : 'runs'}
                </Badge>
                <Badge variant="neutral" className="bg-panel">
                  {formatCount(totalFindings)} {totalFindings === 1 ? 'finding' : 'findings'}
                  {totalConfirmed > 0 ? ` (${formatCount(totalConfirmed)} confirmed)` : ''}
                </Badge>
                {personas.length > 0 && (
                  <Badge variant="neutral" className="bg-panel">
                    {personas.length} {personas.length === 1 ? 'test account' : 'test accounts'}
                  </Badge>
                )}
                {specs.length > 0 && (
                  <Badge variant="neutral" className="bg-panel">
                    {specs.length} {specs.length === 1 ? 'spec' : 'specs'}
                  </Badge>
                )}
              </div>
            </div>
            {activeRunsCount > 0 && (
              <div
                className="flex items-start gap-2 rounded-lg border border-warn-line bg-warn-soft px-3 py-2 text-[12px] leading-[17px] text-fg"
                role="status"
              >
                <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
                <span>
                  {activeRunsCount} {activeRunsCount === 1 ? 'run is' : 'runs are'} currently active. Confirming will stop active runs before deleting the project.
                </span>
              </div>
            )}
            {deleteProjectError && (
              <p className="m-0 text-[12px] text-danger" role="alert">
                {deleteProjectError}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button
              ref={deleteCancelRef}
              type="button"
              variant="ghost"
              disabled={deletingProject}
              onClick={() => {
                setDeleteProjectOpen(false)
                setDeleteProjectError('')
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="default"
              className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
              disabled={deletingProject}
              onClick={() => void confirmDeleteProject()}
            >
              <Icon name="trash" size={13} />
              {deletingProject
                ? (activeRunsCount > 0 ? 'Stopping & deleting…' : 'Deleting…')
                : (activeRunsCount > 0 ? 'Stop runs & delete project' : 'Delete project')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </main>
  )
}
