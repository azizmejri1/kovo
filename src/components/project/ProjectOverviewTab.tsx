import { Link, useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { createRun, removeRun } from '../../actions.ts'
import { listProjectReposAction } from '../../actions-sources.ts'
import { getRunRerunPresetAction, listProjectRunLabelsAction } from '../../actions-run-controls.ts'
import { cn } from '../../lib/cn.ts'
import { isRunDeleteBlocked, isRunInProgress } from '../../shared/run-status.ts'
import { runLabel } from '../run/format.ts'
import { Icon } from '../run/icons.tsx'
import { runStatusLabel } from '../run/meta.ts'
import { formatCount, formatUsd, lifecycleBreakdown, phaseNames, runLifecycleMeta, runLifecycleOf, runModeMeta, runModeOf } from '../run-state.ts'
import { formatFullDateTime, formatRelativeTime, useNow } from '../shell/AppShell.tsx'
import { useQuickAddModel } from '../settings/ModelRequiredGate.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { EmptyState } from '../ui/empty-state.tsx'
import { RunLifecycleBadge } from './ProjectRunsTab.tsx'
import type { ProjectLoaderData, ProjectTabId } from './types.ts'
import { formatGithubPatBadge } from './types.ts'
import { confirmedLeadsLabel, runLeadsCount } from '../../report-summary.ts'

interface Props {
  data: ProjectLoaderData
  onSelectTab: (tab: ProjectTabId) => void
  onNewRun?: () => void
}

type ProjectRun = ProjectLoaderData['runs'][number]

/**
 * Posture title built from the canonical lifecycle buckets so "in progress" never hides that runs
 * are actually paused or awaiting approval ("1 running · 1 paused · 1 awaiting approval").
 * `needsAttention` drives the amber dot (only when a human has to act).
 */
function describeRunLifecycle(runs: readonly Pick<ProjectRun, 'status'>[]): {
  title: string
  needsAttention: boolean
} {
  const { counts, text } = lifecycleBreakdown(runs, { liveOnly: true })
  return { title: text, needsAttention: counts.paused > 0 || counts.awaiting_approval > 0 }
}

/** Posture headline that reads as a sentence. */
function describePosture(input: {
  runs: readonly Pick<ProjectRun, 'status'>[]
  inProgress: readonly Pick<ProjectRun, 'status'>[]
  /** Hosts approved in the project's default scope — the ones a run will actually assess. */
  hostCount: number
  /** Every inventory host, approved or not (third-party and discovered hosts included). */
  assetCount: number
}): { title: string; dot: string | undefined } {
  const { runs, inProgress, hostCount, assetCount } = input
  if (runs.length === 0) {
    const title = hostCount > 0
      ? `Ready to assess ${plural(hostCount, 'host')}`
      : assetCount > 0 ? 'Approve a host in Inventory to start assessing' : 'Add a host to start assessing'
    return { title, dot: undefined }
  }
  if (inProgress.length > 0) {
    const lifecycle = describeRunLifecycle(inProgress)
    return { title: lifecycle.title, dot: lifecycle.needsAttention ? 'paused' : 'running' }
  }
  const latestStatus = runs[0]!.status
  return { title: `Latest run ${runStatusLabel(latestStatus).toLowerCase()}`, dot: latestStatus }
}

const SETUP_GRID_COLS: Record<number, string> = {
  1: 'sm:grid-cols-1',
  2: 'sm:grid-cols-2',
  3: 'sm:grid-cols-3',
}

function plural(count: number, singular: string, pluralWord = `${singular}s`): string {
  return `${formatCount(count)} ${count === 1 ? singular : pluralWord}`
}

/** Status dot from the canonical lifecycle (no status → quiet neutral dot). */
function statusDotClass(status: string | undefined): string {
  return status ? runLifecycleMeta[runLifecycleOf(status)].dot : 'bg-fg-faint'
}

function RunsEmptySvg() {
  return (
    <svg
      className="block"
      width="180"
      height="88"
      viewBox="0 0 180 88"
      fill="none"
      aria-hidden="true"
    >
      {/* Left card: Target surface radar */}
      <rect
        x="4"
        y="14"
        width="64"
        height="60"
        rx="8"
        fill="var(--panel)"
        stroke="var(--line-2)"
        strokeWidth="1.2"
      />
      <circle cx="36" cy="44" r="18" stroke="var(--line-2)" strokeWidth="1.1" />
      <circle cx="36" cy="44" r="10.5" stroke="var(--line-strong)" strokeWidth="1.1" strokeDasharray="2.5 2.5" />
      <path d="M36 44L48.5 31.5" stroke="var(--accent)" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="36" cy="44" r="2.6" fill="var(--panel)" stroke="var(--fg-2)" strokeWidth="1.25" />
      <circle cx="48.5" cy="31.5" r="2.6" fill="var(--accent)" />
      <circle cx="25.5" cy="51.5" r="2" fill="var(--fg-3)" />

      {/* Center dashed connector + launch emblem */}
      <line
        x1="68"
        y1="44"
        x2="77"
        y2="44"
        stroke="var(--line-strong)"
        strokeWidth="1.25"
        strokeDasharray="2.5 2.5"
        strokeLinecap="round"
      />
      <line
        x1="103"
        y1="44"
        x2="112"
        y2="44"
        stroke="var(--line-strong)"
        strokeWidth="1.25"
        strokeDasharray="2.5 2.5"
        strokeLinecap="round"
      />
      <circle
        cx="90"
        cy="44"
        r="13"
        fill="var(--panel)"
        stroke="var(--accent)"
        strokeWidth="1.4"
      />
      <circle cx="90" cy="44" r="10.5" fill="var(--accent-soft)" />
      <path
        d="M87.5 39.2L95.2 44L87.5 48.8V39.2Z"
        fill="var(--accent)"
        stroke="var(--accent)"
        strokeWidth="1.1"
        strokeLinejoin="round"
      />

      {/* Right card: Verified findings report */}
      <rect
        x="112"
        y="14"
        width="64"
        height="60"
        rx="8"
        fill="var(--panel)"
        stroke="var(--line-2)"
        strokeWidth="1.2"
      />
      <circle
        cx="127"
        cy="30"
        r="6.5"
        fill="var(--ok-soft)"
        stroke="color-mix(in srgb, var(--ok) 45%, transparent)"
        strokeWidth="1.1"
      />
      <path
        d="M124.2 30.1L126.2 32.1L130.1 28.1"
        stroke="var(--ok)"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <rect x="138" y="27.75" width="28" height="4.5" rx="2.25" fill="var(--line-strong)" />
      <rect x="121" y="45" width="45" height="4.5" rx="2.25" fill="var(--line-2)" />
      <rect x="121" y="54" width="33" height="4.5" rx="2.25" fill="var(--line)" />
    </svg>
  )
}

function PersonasSetupSvg({ ready }: { ready: boolean }) {
  const accent = ready ? 'var(--ok)' : 'var(--accent)'
  const border = ready ? 'color-mix(in srgb, var(--ok) 35%, var(--line-2))' : 'var(--line-2)'
  return (
    <svg width="36" height="26" viewBox="0 0 36 26" fill="none" aria-hidden="true" className="mb-1 block text-fg">
      <rect x="0.75" y="0.75" width="34.5" height="24.5" rx="5.5" fill="var(--sunk)" stroke={border} strokeWidth="1.1" />
      <circle cx="11.5" cy="9.75" r="2.25" stroke="currentColor" strokeWidth="1.25" />
      <path d="M7.5 17.75c.5-2.1 2-3.25 4-3.25s3.5 1.15 4 3.25" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
      <path d="M18 6v14" stroke={accent} strokeWidth="1.2" strokeLinecap="round" strokeDasharray="2 2.2" />
      <circle cx="24.5" cy="9.75" r="2.25" fill={ready ? accent : 'var(--panel)'} stroke={accent} strokeWidth="1.25" />
      <path d="M20.5 17.75c.5-2.1 2-3.25 4-3.25s3.5 1.15 4 3.25" stroke={accent} strokeWidth="1.25" strokeLinecap="round" />
    </svg>
  )
}

function GithubSetupSvg({ ready }: { ready: boolean }) {
  const accent = ready ? 'var(--ok)' : 'var(--accent)'
  const border = ready ? 'color-mix(in srgb, var(--ok) 35%, var(--line-2))' : 'var(--line-2)'
  return (
    <svg width="36" height="26" viewBox="0 0 36 26" fill="none" aria-hidden="true" className="mb-1 block text-fg">
      <rect x="0.75" y="0.75" width="34.5" height="24.5" rx="5.5" fill="var(--sunk)" stroke={border} strokeWidth="1.1" />
      <circle cx="10.5" cy="8.5" r="1.75" fill="var(--panel)" stroke="currentColor" strokeWidth="1.25" />
      <circle cx="10.5" cy="17.5" r="1.75" fill="var(--panel)" stroke="currentColor" strokeWidth="1.25" />
      <circle cx="17.5" cy="11" r="1.75" fill={accent} />
      <path d="M10.5 10.25v5.5" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
      <path d="M10.5 15.75c0-2.5 7-1.75 7-4.75" stroke={accent} strokeWidth="1.25" strokeLinecap="round" />
      <rect x="22.5" y="12.25" width="7" height="5.5" rx="1.25" fill="var(--panel)" stroke={accent} strokeWidth="1.25" />
      <path d="M24.25 12.25V10.5a1.75 1.75 0 0 1 3.5 0v1.75" stroke={accent} strokeWidth="1.25" strokeLinecap="round" />
    </svg>
  )
}

export function ProjectOverviewTab({ data, onSelectTab, onNewRun }: Props) {
  const { project, assets, personas, specs, runs, githubPatStatus } = data
  const navigate = useNavigate()
  const router = useRouter()
  const now = useNow()
  const [runToDelete, setRunToDelete] = useState<ProjectLoaderData['runs'][number] | null>(null)
  const [deletingRun, setDeletingRun] = useState(false)
  const [deleteError, setDeleteError] = useState('')
  const [rerunningRunId, setRerunningRunId] = useState<string | null>(null)
  const [rerunError, setRerunError] = useState('')
  const [runLabels, setRunLabels] = useState<Record<string, string | null>>({})
  const runIdsKey = runs.map(r => r.id).join(',')
  // Linked GitHub checkouts are not in the loader payload; null = still loading or unavailable.
  const [linkedRepoCount, setLinkedRepoCount] = useState<number | null>(null)
  const [linkedReposError, setLinkedReposError] = useState('')

  useEffect(() => {
    let active = true
    setLinkedReposError('')
    listProjectReposAction({ data: { projectId: project.id } }).then(
      repos => {
        if (active) setLinkedRepoCount(repos.length)
      },
      err => {
        if (active) setLinkedReposError(err instanceof Error ? err.message : 'Could not load linked repositories.')
      },
    )
    return () => { active = false }
  }, [project.id])

  useEffect(() => {
    let active = true
    void listProjectRunLabelsAction({ data: { projectId: project.id } }).then(
      labels => {
        if (active) setRunLabels(labels)
      },
      () => {},
    )
    return () => { active = false }
  }, [project.id, runIdsKey])

  const displayRunLabel = (run: ProjectLoaderData['runs'][number]): string =>
    runLabel(run.goal, runLabels[run.id] || (run as { label?: string | null }).label)

  // No enabled model profile: Re-run opens the in-place quick-add sheet, then re-runs once saved.
  const pendingRerunRef = useRef<ProjectLoaderData['runs'][number] | null>(null)
  const quickAddModel = useQuickAddModel(async () => {
    await router.invalidate()
    const pending = pendingRerunRef.current
    pendingRerunRef.current = null
    if (pending) await startRerun(pending)
  })

  function handleRerun(run: ProjectLoaderData['runs'][number]) {
    if (rerunningRunId) return
    if (!data.hasModel) {
      setRerunError('')
      pendingRerunRef.current = run
      quickAddModel.openSheet()
      return
    }
    void startRerun(run)
  }

  async function startRerun(run: ProjectLoaderData['runs'][number]) {
    if (rerunningRunId) return
    setRerunningRunId(run.id)
    setRerunError('')
    try {
      const preset = await getRunRerunPresetAction({ data: { runId: run.id } })
      const created = await createRun({
        data: {
          requestId: crypto.randomUUID(),
          ...preset,
        },
      })
      await navigate({ to: '/runs/$runId', params: { runId: created.id } })
    } catch (err) {
      setRerunError(err instanceof Error ? err.message : 'Could not start a re-run.')
      setRerunningRunId(null)
    }
  }
  const latestRun = runs[0]
  const completedRuns = runs.filter(r => r.status === 'complete').length
  const inProgressRuns = runs.filter(r => isRunInProgress(r.activity ?? r.status))
  const wildcardCount = assets.filter(a => a.includeSubdomains && !a.thirdParty).length
  const thirdPartyCount = assets.filter(a => a.thirdParty).length
  const allowlistCount = (project.sandboxWriteAllowlist ?? []).length
  const approvedHostCount = project.defaultScope.length
  const repoCount = linkedRepoCount ?? 0
  // Repos and specs are separate sources: an uploaded spec never counts as a linked repo.
  const sourcesSummary = [
    linkedRepoCount === null ? '' : plural(repoCount, 'repo'),
    plural(specs.length, 'spec'),
  ].filter(Boolean).join(' · ')

  const setupItems = [
    {
      id: 'personas' as const,
      done: personas.length > 0,
      title: `${plural(personas.length, 'test account')} set up`,
      pending: 'Add test accounts',
      description: 'Scan behind sign-in and catch cross-account access leaks.',
      art: <PersonasSetupSvg ready={false} />,
    },
    {
      id: 'sources' as const,
      done: repoCount > 0,
      title: sourcesSummary,
      pending: 'Connect GitHub repos',
      description: specs.length > 0
        ? `${plural(specs.length, 'spec')} uploaded — link repos to add source code to the analysis.`
        : 'Add source code to enrich vulnerability analysis.',
      art: <GithubSetupSvg ready={false} />,
    },
  ]
  const pendingSetup = setupItems.filter(item => !item.done)
  const completedSetup = setupItems.length - pendingSetup.length
  const posture = describePosture({ runs, inProgress: inProgressRuns, hostCount: approvedHostCount, assetCount: assets.length })
  const postureSub = latestRun
    ? [
      runModeMeta[runModeOf(latestRun)].label,
      phaseNames[latestRun.phase],
      plural(completedRuns, 'completed run'),
      formatRelativeTime(latestRun.createdAt, { compact: false, now }),
    ].join(' · ')
    : `No scans yet — start with a ${runModeMeta.passive.scanLabel} to map the surface.`

  async function confirmDeleteRun() {
    if (!runToDelete || deletingRun) return
    const needsStop = runToDelete.activity
      ? isRunDeleteBlocked(runToDelete.activity)
      : Boolean(runToDelete.isActive)
    setDeletingRun(true)
    setDeleteError('')
    try {
      await removeRun({ data: { runId: runToDelete.id, stopActive: needsStop } })
      setRunToDelete(null)
      await router.invalidate()
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : 'Could not delete the run.')
    } finally {
      setDeletingRun(false)
    }
  }

  const isRunToDeleteActive = Boolean(
    runToDelete && (runToDelete.activity ? isRunDeleteBlocked(runToDelete.activity) : runToDelete.isActive),
  )
  const isRunToDeleteParkedOnly = Boolean(
    runToDelete?.activity && !runToDelete.activity.hasLiveWork && runToDelete.activity.hasParkedApprovals,
  )

  return (
    <>
      <section
        className="flex flex-wrap items-center justify-between gap-x-6 gap-y-4 border-y border-line py-3"
        aria-label="Project posture"
      >
        <div className="flex min-w-0 flex-[1_1_320px] items-center gap-2.5">
          <span
            className={cn('inline-block size-2 flex-none rounded-full', statusDotClass(posture.dot))}
            aria-hidden="true"
          />
          <div className="flex min-w-0 flex-col gap-0.5">
            <div
              className="flex flex-wrap items-center gap-2 text-[15px] font-semibold leading-[22px] tracking-[-0.012em] text-fg"
              data-slot="posture-title"
            >
              {posture.title}
              {project.environment === 'local-lab' && <Badge variant="warn">Local Lab</Badge>}
            </div>
            {/* postureSub embeds a useNow() relative time; SSR and hydration clocks can straddle a minute. */}
            <div className="text-[12px] leading-[18px] text-fg-subtle" suppressHydrationWarning>{postureSub}</div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-[12px] tabular-nums text-fg-subtle">
          <span>
            <b className="font-semibold text-fg-muted">{formatCount(assets.length)}</b> hosts
            {approvedHostCount !== assets.length ? ` · ${formatCount(approvedHostCount)} in scope` : ''}
            {wildcardCount > 0 ? ` · ${formatCount(wildcardCount)} *.domain` : ''}
          </span>
          <span>
            <b className="font-semibold text-fg-muted">{formatCount(personas.length)}</b> accounts
          </span>
          {linkedReposError && (
            <span className="text-fg-subtle" title={linkedReposError} data-slot="posture-repo-count">
              Repos unavailable
            </span>
          )}
          {linkedRepoCount !== null && (
            <span data-slot="posture-repo-count">
              <b className="font-semibold text-fg-muted">{formatCount(linkedRepoCount)}</b> {linkedRepoCount === 1 ? 'repo' : 'repos'}
            </span>
          )}
          <span data-slot="posture-spec-count">
            <b className="font-semibold text-fg-muted">{formatCount(specs.length)}</b> {specs.length === 1 ? 'spec' : 'specs'}
          </span>
          {allowlistCount > 0 && (
            <span>
              <b className="font-semibold text-fg-muted">{formatCount(allowlistCount)}</b> write rules
            </span>
          )}
          {thirdPartyCount > 0 && (
            <span>
              <b className="font-semibold text-fg-muted">{formatCount(thirdPartyCount)}</b> third-party
            </span>
          )}
          <span className={githubPatStatus.configured ? 'text-fg-muted' : 'text-fg-subtle'}>
            {githubPatStatus.configured ? formatGithubPatBadge(githubPatStatus) : 'GitHub not connected'}
          </span>
          {latestRun && latestRun.spentRequests > 0 && (
            <span>
              <b className="font-semibold text-fg-muted">{formatCount(latestRun.spentRequests)}</b> reqs · {formatUsd(latestRun.spentUsd)}
            </span>
          )}
        </div>
      </section>

      {pendingSetup.length > 0 ? (
        <section className="mt-[22px]" aria-label="Setup readiness">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
            <h2 className="m-0 text-[13px] font-semibold text-fg">Finish setup</h2>
            <span className="text-[12px] tabular-nums text-fg-subtle">
              {completedSetup} of {setupItems.length} complete
            </span>
          </div>
          <div
            className={cn(
              'grid grid-cols-1 divide-y divide-line overflow-hidden rounded-lg border border-line bg-panel sm:divide-x sm:divide-y-0',
              SETUP_GRID_COLS[pendingSetup.length] ?? 'sm:grid-cols-3',
            )}
          >
            {pendingSetup.map(item => (
              <button
                key={item.id}
                type="button"
                className="flex h-auto min-h-[60px] cursor-pointer flex-col items-start gap-[3px] whitespace-normal rounded-none border-0 bg-transparent px-3.5 py-3 text-left shadow-none transition-colors hover:bg-hover"
                onClick={() => onSelectTab(item.id)}
              >
                {item.art}
                <span className="flex items-center gap-1.5 text-[13.5px] font-semibold text-fg">
                  {item.pending}
                </span>
                <span className="text-[11.5px] font-normal leading-4 text-fg-subtle">
                  {item.description}
                </span>
              </button>
            ))}
          </div>
        </section>
      ) : (
        <div
          className="mt-[18px] flex flex-wrap items-center gap-x-3.5 gap-y-2 rounded-lg border border-line bg-sunk px-3 py-2 text-[12px] text-fg-muted"
          role="status"
        >
          <span className="inline-flex items-center gap-1.5 font-medium text-fg">
            <Icon name="check" size={13} className="text-fg-subtle" />
            Setup complete
          </span>
          <span className="tabular-nums text-fg-subtle">
            {[plural(personas.length, 'test account'), sourcesSummary].filter(Boolean).join(' · ')}
          </span>
          <Button type="button" variant="ghost" className="ml-auto" onClick={() => onSelectTab('personas')}>
            Review
          </Button>
        </div>
      )}

      <section className="mt-[22px]" aria-label="Run history">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
          <h2 className="m-0 text-[13px] font-semibold text-fg">
            Runs <span className="font-normal tabular-nums text-fg-subtle">({runs.length})</span>
          </h2>
          <div className="flex items-center gap-3">
            {rerunError && <span className="text-[12px] text-danger" role="alert">{rerunError}</span>}
            {runs.length > 0 && (
              <Link
                to="/projects/$projectId"
                params={{ projectId: project.id }}
                search={{ tab: 'runs' }}
                className="text-[12px] font-medium text-fg-muted no-underline transition-colors hover:text-fg"
              >
                View all runs ({runs.length}) →
              </Link>
            )}
          </div>
        </div>
        {runs.length > 0 ? (
          <div className="border-t border-line">
            {runs.slice(0, 3).map(run => {
              const runTitle = displayRunLabel(run)
              return (
              <div
                key={run.id}
                className="group flex items-center gap-1 border-b border-line transition-colors hover:bg-hover"
              >
                <Link
                  to="/runs/$runId"
                  params={{ runId: run.id }}
                  className="flex min-h-[42px] min-w-0 flex-1 items-center gap-3 px-1.5 py-[7px] text-inherit no-underline max-[480px]:flex-wrap max-[480px]:gap-y-1"
                  data-slot="overview-run-row"
                >
                  <span
                    className={cn('inline-block size-[7px] flex-none rounded-full', statusDotClass(run.status))}
                    aria-hidden="true"
                  />
                  <span className="flex min-w-0 flex-1 flex-col gap-0.5 [overflow-wrap:anywhere]">
                    <span className="flex min-w-0 flex-wrap items-center gap-1.5 font-medium text-fg">
                      <span className="truncate" title={runTitle !== run.goal ? run.goal : undefined}>{runTitle}</span>
                    </span>
                    <span className="text-[12px] tabular-nums text-fg-subtle" data-slot="overview-run-meta">
                      {runModeMeta[runModeOf(run)].label} · {phaseNames[run.phase]}
                      {run.findingCount > 0 || runLeadsCount(run) > 0
                        ? ` · ${confirmedLeadsLabel(run.confirmedCount, runLeadsCount(run))}`
                        : ''}
                      {' '}· {formatCount(run.turnsUsed)} turns · {formatCount(run.spentRequests)} reqs · {formatUsd(run.spentUsd)}
                    </span>
                  </span>
                  <span className="flex flex-none items-center gap-2.5 max-[480px]:min-w-0 max-[480px]:max-w-full max-[480px]:basis-full max-[480px]:flex-wrap max-[480px]:gap-y-1 max-[480px]:pl-[19px]">
                    <RunLifecycleBadge status={run.status} dot={false} />
                    <time
                      className="text-[12px] tabular-nums text-fg-subtle"
                      dateTime={new Date(run.createdAt).toISOString()}
                      title={formatFullDateTime(run.createdAt)}
                      suppressHydrationWarning
                    >
                      {formatRelativeTime(run.createdAt, { compact: false, now })}
                    </time>
                  </span>
                </Link>
                {run.status === 'complete' && (
                  <Button
                    type="button"
                    variant="ghost"
                    className="h-7 flex-none px-2 text-[12px] text-fg-muted hover:text-fg"
                    disabled={rerunningRunId !== null || quickAddModel.opening}
                    aria-label={`Re-run: ${runTitle}`}
                    title={data.hasModel ? undefined : 'Configure an AI model provider to re-run this scan.'}
                    onClick={() => handleRerun(run)}
                  >
                    <Icon name="replay" size={12} />
                    <span className="max-[480px]:sr-only">{rerunningRunId === run.id ? 'Starting…' : 'Re-run'}</span>
                  </Button>
                )}
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="mr-1 flex-none text-fg-subtle opacity-55 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus-visible:opacity-100 data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger"
                  title="Delete run"
                  aria-label={`Delete run: ${runTitle}`}
                  onClick={() => {
                    setDeleteError('')
                    setRunToDelete(run)
                  }}
                >
                  <Icon name="trash" size={14} />
                </Button>
              </div>
              )
            })}
          </div>
        ) : (
          <div className="mt-3.5 rounded-card border border-line bg-sunk">
            <EmptyState
              icon={<RunsEmptySvg />}
              title="No runs yet"
              description={`Start a ${runModeMeta.passive.scanLabel} to map your surface, then add test accounts to verify access controls across ${project.name}.`}
              action={onNewRun ? (
                // Distinct name from the header's "New run" so the two controls are distinguishable.
                <Button type="button" variant="default" onClick={onNewRun}>
                  <Icon name="plus" size={13} />
                  Start first run
                </Button>
              ) : undefined}
              className="max-w-[440px] py-9 [overflow-wrap:anywhere] [&_[data-slot=empty-state-icon]]:size-auto [&_[data-slot=empty-state-icon]>svg]:h-[88px] [&_[data-slot=empty-state-icon]>svg]:w-[180px]"
            />
          </div>
        )}
      </section>

      {quickAddModel.sheet}

      <Dialog
        open={Boolean(runToDelete)}
        closeOnEscape={!deletingRun}
        onOpenChange={nextOpen => {
          if (!nextOpen && !deletingRun) {
            setRunToDelete(null)
            setDeleteError('')
          }
        }}
      >
        <DialogContent
          role="alertdialog"
          className="flex max-h-[calc(100vh-56px)] max-w-[460px] flex-col overflow-hidden p-0"
        >
          {runToDelete && (
            <>
              <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
                <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                  <Icon name="trash" size={15} className="text-danger" />
                  <span>{isRunToDeleteActive ? 'Stop & delete run' : 'Delete run'}</span>
                </DialogTitle>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="size-[26px]"
                  disabled={deletingRun}
                  onClick={() => {
                    setRunToDelete(null)
                    setDeleteError('')
                  }}
                  aria-label="Close"
                >
                  <Icon name="close" size={14} />
                </Button>
              </DialogHeader>
              <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
                <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
                  Permanently remove this run and all of its findings, HTTP traffic, reports, and artifacts. This cannot be undone.
                </DialogDescription>
                <div className="flex flex-col gap-2 rounded-lg border border-line bg-sunk px-3 py-2.5">
                  <div className="line-clamp-2 text-[13px] font-medium text-fg" title={runToDelete.goal}>
                    {displayRunLabel(runToDelete)}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                    <RunLifecycleBadge status={runToDelete.status} />
                    <Badge variant="neutral" className="bg-panel">
                      {confirmedLeadsLabel(runToDelete.confirmedCount, runLeadsCount(runToDelete))}
                    </Badge>
                    <Badge variant="neutral" className="bg-panel">
                      {formatCount(runToDelete.spentRequests)} req · {formatUsd(runToDelete.spentUsd)}
                    </Badge>
                  </div>
                </div>
                {isRunToDeleteActive && (
                  <div
                    className="flex items-start gap-2 rounded-lg border border-warn-line bg-warn-soft px-3 py-2 text-[12px] leading-[17px] text-fg"
                    role="status"
                  >
                    <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
                    <span>
                      {isRunToDeleteParkedOnly
                        ? 'This paused run has parked approval requests awaiting decision. Confirming will cancel parked approvals before deleting.'
                        : 'This run is currently running. Confirming will stop active workers and clean up containers before deleting.'}
                    </span>
                  </div>
                )}
                {deleteError && (
                  <p className="m-0 text-[12px] text-danger" role="alert">
                    {deleteError}
                  </p>
                )}
              </DialogBody>
              <DialogFooter>
                <Button
                  type="button"
                  variant="ghost"
                  disabled={deletingRun}
                  onClick={() => {
                    setRunToDelete(null)
                    setDeleteError('')
                  }}
                >
                  Cancel
                </Button>
                <Button
                  type="button"
                  variant="default"
                  className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
                  disabled={deletingRun}
                  onClick={() => void confirmDeleteRun()}
                >
                  <Icon name="trash" size={13} />
                  {deletingRun
                    ? (isRunToDeleteActive ? 'Stopping & deleting…' : 'Deleting…')
                    : (isRunToDeleteActive ? 'Stop & delete run' : 'Delete run')}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  )
}
