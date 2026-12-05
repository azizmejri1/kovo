import { readFileSync } from 'node:fs'
import { endpointSources, type Candidate } from '../../../domain.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'; export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { classifyHostTier, routeStepToSpecialist } from '../../runtime/agent/agent-session.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import {
  collectAllPages,
  structuredCoverageKey,
  templatesMentionedInText,
  type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import {
  isProfileHealthy,
  privateModelProfiles,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { providerOptionsFor } from '../../provider-runtime-policy.ts'
import { providerPool } from '../../runtime/llm/provider.ts'
import type { SemanticAuditLlmPort } from '../../core/ports/semantic-audit-runtime.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import type { findings } from '../../storage/schema.ts'
import { runVariantSweepForFinding } from '../../discovery/audit/semantic-audit.ts'
import type { ChainStep, Run, Store } from '../../store.ts'
import {
  VARIANT_SWEEP_MAX_FILE_BYTES,
  collectVariantSweepSiblingHits,
  resolveSafeVariantSweepLocation,
} from './exec-recon-planner-variant-sweep.ts'
import type { CoordinatorTask } from './exec-recon-planner-state.ts'
import { ExecReconPlannerPhase0 } from './exec-recon-planner-phase0.ts'
import { startReconCoordinatorChat } from './exec-recon-planner-coordinator.ts'

// Facade: the planner is split into a class chain (state -> quarantine -> phase0 -> this) plus
// free-function modules; every previously exported symbol is re-exported here unchanged.
export {
  VARIANT_SWEEP_MAX_FILE_BYTES,
  collectVariantSweepSiblingHits,
  resolveSafeVariantSweepFile,
  resolveSafeVariantSweepLocation,
} from './exec-recon-planner-variant-sweep.ts'
export type { ExecReconPlannerHost } from './exec-recon-planner-state.ts'
export { prioritizePhase0Origins, sortPersonasLowPrivFirst } from './exec-recon-planner-phase0.ts'

/**
 * Normalize concrete resource ID segments (UUIDs, ULIDs, numeric IDs, opaque tokens, prefixed IDs,
 * and framework param templates) to `:id` via the canonical `normalizeRouteTemplate`.
 */
export function normalizeConfirmedRouteTemplate(path?: string | null): string {
  return normalizeRouteTemplate(path, { preserveCase: false })
}

export class ExecReconPlanner extends ExecReconPlannerPhase0 {
  /** Emit structured warning telemetry for non-fatal planner lifecycle failures (never silent catch). */
  protected noteLifecycleWarning(
    runId: string,
    hook: string,
    error: unknown,
    extra: Record<string, unknown> = {},
  ): void {
    const reason = (error instanceof Error ? error.message : String(error)).slice(0, 240)
    try {
      this.storage.event(
        runId,
        'planner.lifecycle_warning',
        `Planner lifecycle hook "${hook}" failed: ${reason}`,
        { hook, error: reason, ...extra },
      )
    } catch { /* run may already be deleted */ }
  }

  /**
   * Bind structured `(origin, METHOD, route, class)` target(s) to a chain step at creation time
   * so coverage, confirmed-exclusion, and bounded-retry accounting never depend on prose parsing.
   */
  registerStepTargets(
    runId: string,
    stepId: string,
    targets: readonly StructuredStepTarget[],
  ): void {
    const deduped: StructuredStepTarget[] = []
    const seen = new Set<string>()
    for (const raw of targets) {
      const origin = (raw.origin ?? '').trim()
      const method = (raw.method ?? 'ANY').trim().toUpperCase() || 'ANY'
      const rawRoute = (raw.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
      const route = normalizeConfirmedRouteTemplate(rawRoute)
      const vulnClass = (raw.vulnClass ?? '').trim() || 'unknown'
      if (!origin || !route) continue
      const target: StructuredStepTarget = { origin, method, route, vulnClass }
      const key = structuredCoverageKey(target)
      if (seen.has(key)) continue
      seen.add(key)
      deduped.push(target)
    }
    if (!deduped.length) return
    this.trackRunLifecycle(runId)
    this.structuredStepTargets.set(stepId, deduped)
    const stepIds = this.stepIdsByRun.get(runId) ?? new Set<string>()
    stepIds.add(stepId)
    this.stepIdsByRun.set(runId, stepIds)
  }

  private approvedAsset(run: Run, origin: string): Candidate | undefined {
    return run.candidates.find(c => c.origin === origin && run.approved.includes(c.id))
  }

  /** Pre-v9 hook: Phase-0 for every unmapped live run (white-box included), then the fresh row so v9 bootstraps from the mapped surface. */
  async prepareRunForV9(run: Run, task: CoordinatorTask): Promise<ReturnType<Store['run']>> {
    if (this.needsPhase0BeforeV9(run)) await this.runPhase0IfNeeded(run, task)
    return this.storage.run(run.id)
  }

  /** Phase-0 runs before v9 until the live surface is mapped (local-lab included). Linked repos / JSON OpenAPI specs never skip it (white-box + authenticated
   *  scans still need the browser crawl); only a pre-seeded declared (non-`surface_probe`) surface covering every approved persona-allowlisted origin does. */
  needsPhase0BeforeV9(run: Run): boolean {
    if (run.phase0CompletedAt || run.capabilityTier === 0) return false
    const mapped = (origin?: string) => endpointSources.some(source => source !== 'surface_probe' && this.storage.listEndpoints(run.id, { source, ...(origin ? { origin } : {}), limit: 1 }).length > 0)
    if (!mapped()) return true
    return [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()].some(p => p.originAllowlist.some(o => !mapped(o) && run.candidates.some(c => c.origin === o && run.approved.includes(c.id))))
  }

  protected async runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void> {
    const freshRun = this.storage.run(run.id)
    const approvedAssets = freshRun.candidates.filter(c => freshRun.approved.includes(c.id))
    const approvedOrigins = new Set(approvedAssets.map(a => a.origin))
    if (freshRun.phase0CompletedAt || approvedOrigins.size === 0) return
    const { claimed, job } = this.claimThreatModelWorker(freshRun, approvedAssets, task, 'Phase-0 Surface Discovery',
      `Map the deterministic surface (endpoints, JS, forms, subdomains) of ${approvedAssets.length} approved hosts before planning.`)
    try {
      const { grant, secrets } = this.host.buildGrant(job, freshRun, approvedOrigins)
      const { reposDir } = this.host.projectReposMount(freshRun.projectId)
      const outcome = await this.runPhase0IfNeeded(freshRun, task, { job, claimed, approvedOrigins, approvedAssets, reposDir, grant, secrets })
      if (this.storage.worker(claimed.id).status !== 'running') return
      const latest = this.storage.run(freshRun.id)
      const endpoints = this.storage.listEndpoints(freshRun.id, { limit: 250 }).length
      this.host.completeWorker(claimed, latest, latest.phase0CompletedAt
        ? `Phase-0 surface discovery mapped ${endpoints}${endpoints >= 250 ? '+' : ''} endpoints across ${approvedOrigins.size} approved hosts.`
        : 'Phase-0 surface discovery did not complete; planning continues from the approved roots.', [], undefined, outcome.secrets)
    } finally {
      this.host.active.delete(claimed.id)
    }
  }

  async runPostConfirmationVariantSweep(
    run: Run,
    findingRow: typeof findings.$inferSelect,
    reposDir: string,
    mountedRepos: readonly string[],
  ) {
    const locs = findingRow.finding.codeLocations ?? []
    const primaryLoc = locs[0]
    if (!primaryLoc) return

    const approvedOrigins = this.host.approvedOriginsSet(run)
    const targetOrigin = approvedOrigins.has(findingRow.finding.origin)
      ? findingRow.finding.origin
      : [...approvedOrigins][0]
    if (!targetOrigin) return
    const asset = this.approvedAsset(run, targetOrigin) ?? run.candidates.find(c => run.approved.includes(c.id))
    if (!asset) return

    // 1. Fast deterministic sibling pattern sweep over mounted /repos (matches static_ast_proof ruleOrPattern or primary call signature)
    const searchTokens: string[] = []
    if (findingRow.replaySpecId) {
      try {
        const sp = this.storage.getReplaySpec(run.id, findingRow.replaySpecId)
        if (sp.spec.kind === 'static_ast_proof' && sp.spec.ruleOrPattern.trim()) {
          searchTokens.push(sp.spec.ruleOrPattern.trim())
        }
      } catch { /* ignore */ }
    }
    const safePrimary = resolveSafeVariantSweepLocation(
      reposDir,
      primaryLoc.repo,
      primaryLoc.file,
      mountedRepos,
      VARIANT_SWEEP_MAX_FILE_BYTES,
    )
    if (safePrimary) {
      try {
        const lines = readFileSync(safePrimary.realPath, 'utf8').split('\n')
        const lineText = lines[Math.max(0, primaryLoc.startLine - 1)] ?? ''
        const callSig = /[A-Za-z_$][A-Za-z0-9_$]*\.[A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\)/.exec(lineText)
        if (callSig && !searchTokens.includes(callSig[0])) searchTokens.push(callSig[0])
      } catch { /* ignore */ }
    }

    const siblingHits = collectVariantSweepSiblingHits(reposDir, mountedRepos, searchTokens, locs)
    const seenHit = new Set<string>(siblingHits.map(h => `${h.repo}:${h.file}:${h.line}`))

    // 2. Also invoke runVariantSweepForFinding (semantic-audit.ts) when no direct deterministic sibling hits were found
    if (siblingHits.length === 0) {
      try {
        const currentRun = this.storage.run(run.id)
        const profiles = privateModelProfiles(this.storage)
        const sweepRes = await runVariantSweepForFinding({
          storage: this.storage,
          run: currentRun,
          backend: this.backend,
          reposDir,
          mountedRepos,
          approvedOrigins: [...approvedOrigins],
          reasoningLlm: semanticAuditReasoningPort(profiles),
          hostTiers: Object.fromEntries([...approvedOrigins, findingRow.finding.origin].map(o => [o, classifyHostTier(o)])),
          signal: AbortSignal.timeout(15_000),
        }, {
          finding: findingRow.finding,
          mountedRepos,
        })
        for (const s of sweepRes.newSuspects) {
          const key = `${s.repo}:${s.file}:${s.line}`
          if (seenHit.has(key)) continue
          seenHit.add(key)
          siblingHits.push({ repo: s.repo, file: s.file, line: s.line, preview: s.hypothesis.slice(0, 180) })
        }
      } catch { /* best-effort */ }
    }

    if (siblingHits.length === 0) return

    const currentRun = this.storage.run(run.id)
    const existingSteps = this.storage.listChainSteps(currentRun.id, currentRun.goalRevision)
    const existingTitles = new Set(existingSteps.map(s => s.title.trim().toLowerCase()))
    for (const hit of siblingHits.slice(0, 12)) {
      const title = `Variant sweep · ${hit.file}:${hit.line} (sibling of ${findingRow.finding.title.slice(0, 60)})`
      if (existingTitles.has(title.toLowerCase())) continue
      const specialistProfile = routeStepToSpecialist({
        title: `${title} ${findingRow.finding.title}`,
        hypothesis: hit.preview,
        category: findingRow.finding.category,
      })
      this.storage.addChainStep(currentRun, {
        title,
        hypothesis: `Post-confirmation Variant Sweep matched sibling pattern of confirmed finding ${findingRow.id} (${findingRow.finding.title}) at ${hit.repo}/${hit.file}:${hit.line}: ${hit.preview}`,
        category: findingRow.finding.category ?? 'broken-access-control',
        priority: 92,
        targetAssetIds: [asset.id],
        skills: ['source-first-audit', 'bola-idor-race', 'false-positive-elimination'],
        sourceOrigins: [targetOrigin],
        specialistProfile,
      })
      existingTitles.add(title.toLowerCase())
    }
    this.storage.event(
      currentRun.id,
      'variant_sweep.complete',
      `Variant sweep for finding "${findingRow.finding.title}" discovered ${siblingHits.length} sibling target(s).`,
      { findingId: findingRow.id, siblingsFound: siblingHits.length },
    )
  }

  /** Legacy helper retained for `execution.ts` compatibility; prefers structured step targets. */
  stepMentionedRoutes(step: Pick<ChainStep, 'title' | 'hypothesis'> & { id?: string }): string[] {
    if (step.id) {
      const structured = this.structuredStepTargets.get(step.id)
      if (structured && structured.length > 0) {
        return [...new Set(structured.map(t => normalizeConfirmedRouteTemplate(t.route)).filter(Boolean))]
      }
    }
    return [...new Set(templatesMentionedInText(`${step.title} ${step.hypothesis}`).map(normalizeConfirmedRouteTemplate))]
  }

  pageAll<T>(fetchPage: (offset: number, limit: number) => readonly T[], pageSize = 500): T[] {
    return collectAllPages(fetchPage, pageSize)
  }


  // --- Coordinator Chat ---

  startCoordinator(run: Run, profiles: readonly ResolvedModelProfile[]) {
    startReconCoordinatorChat(this.host, run, profiles)
  }
}

/** Reasoning-role `semantic-audit` adapter for the variant sweep; `undefined` when no reasoning profile routes. */
function semanticAuditReasoningPort(profiles: readonly ResolvedModelProfile[]): SemanticAuditLlmPort | undefined {
  const routed = resolveProfilePoolForRole('reasoning', profiles)
  if (routed.length === 0) return undefined
  return {
    openReasoningStream: (request, { runId, ...callbacks }) => {
      const primary = routed.find(p => isProfileHealthy(p, Date.now())) ?? routed[0]
      const options = providerOptionsFor(runId, 'reasoning', 'semantic-audit', {
        profile: primary,
        ...callbacks,
        maxCalls: 4,
        thinkingLevel: primary?.thinkingLevel === 'off' ? 'off' : 'high',
      })
      const { models, model } = providerPool(routed, 'semantic-audit', options)
      return models.stream(model, request)
    },
  }
}
