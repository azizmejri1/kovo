import { randomUUID } from 'node:crypto'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import {
  computeDynamicStepBudget,
  type DetectQuarantinedOriginsInput,
} from '../assignments/exec-dispatch.ts'
import { recordBrokerExchange } from '../exec-exchange.ts'
import { runPhase0Recon } from '../../discovery/providers/phase0-recon.ts'
import { resolveRunCapturedWireVault } from '../../engine/run-world-state.ts'
import { getRunWireCatalog } from '../../engine/wire-template-catalog.ts'
import {
  applyDiscoveredSubdomainsToRun,
  discoverSubdomainsForOrigins,
  extractDiscoverableApex,
  isMultiTenantSaasOrigin,
  isSharedPaasOrigin,
} from '../../discovery/surface/subdomain-discovery.ts'
import type { Phase0GraphwireExtras } from '../frontier/probe-plan.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import type { Active, CoordinatorTask, ExecReconPlannerHost } from './exec-recon-planner-state.ts'
import { ExecReconPlannerQuarantine } from './exec-recon-planner-quarantine.ts'

type Phase0Grant = Pick<ReturnType<ExecReconPlannerHost['buildGrant']>, 'grant' | 'secrets'>
/** Assignment/grant context `runStandalonePhase0` lends Phase-0 so it runs inside its threat-model worker. */
type Phase0Context = Phase0Grant & {
  job: Active
  claimed: Assignment
  approvedOrigins: Set<string>
  approvedAssets: Run['candidates']
  reposDir: string | undefined
}
/** `phase0RootExchanges`: root `GET /` exchanges recorded by Phase-0, reused by the baseline capture. */
type Phase0Outcome = Phase0Grant & {
  freshRun: ReturnType<Store['run']>
  phase0RootExchanges: Map<string, BrokerExchangeResult>
}

/** Phase-0 pool order: persona-allowlisted origins, then project seeds, then the rest (stable), so authenticated crawling starts first and a hanging tail host cannot starve it. */
export function prioritizePhase0Origins(
  origins: readonly string[],
  personaOrigins: readonly string[],
  seeds: readonly string[],
): string[] {
  const rank = (o: string) => (personaOrigins.includes(o) ? 0 : seeds.includes(o) ? 1 : 2)
  return [...origins].sort((a, b) => rank(a) - rank(b))
}

/** Sort personas lowest-privilege-first via `classifyPersonaPrivilege`, preserving configured order (`configIndex` ASC). */
export function sortPersonasLowPrivFirst<
  T extends {
    handle: string
    roleLabel?: string
    tenantRef?: string | null
    privilege?: string | null
    configIndex?: number
  },
>(personas: readonly T[]): T[] {
  return personas
    .map((persona, idx) => ({
      persona,
      rank: classifyPersonaPrivilege({
        handle: persona.handle,
        roleLabel: persona.roleLabel,
        tenantRef: persona.tenantRef,
        privilege: persona.privilege,
      }).rank,
      configIndex:
        typeof persona.configIndex === 'number' && Number.isFinite(persona.configIndex)
          ? persona.configIndex
          : idx,
    }))
    .sort((a, b) => a.rank - b.rank || a.configIndex - b.configIndex)
    .map(entry => entry.persona)
}

/** Phase-0 deterministic surface-discovery layer of the `ExecReconPlanner` class chain. */
export abstract class ExecReconPlannerPhase0 extends ExecReconPlannerQuarantine {
  /**
   * Phase-0 deterministic surface discovery (CT/DNS subdomain admission, `runPhase0Recon` crawl,
   * graphwire bookkeeping). Idempotent on `phase0CompletedAt`, so a resumed run never maps twice.
   * Without `ctx` it claims its own `threat_model` worker.
   */
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask): Promise<void>
  async runPhase0IfNeeded(
    run: Run,
    task: CoordinatorTask,
    ctx: Phase0Context,
  ): Promise<Phase0Outcome>
  async runPhase0IfNeeded(
    run: Run,
    task: CoordinatorTask,
    ctx?: Phase0Context,
  ): Promise<Phase0Outcome | void> {
    if (!ctx) return this.runStandalonePhase0(run, task)
    let freshRun = this.storage.run(run.id),
      { grant, secrets } = ctx
    const { job, claimed, approvedOrigins, approvedAssets, reposDir } = ctx
    // 0b. Persist initial dynamic step budget from pre-existing endpoints + suspects
    this.storage.updateRunDynamicStepBudget(
      freshRun.id,
      computeDynamicStepBudget(this.storage, freshRun.id),
    )

    // 0c. Zero-LLM Phase-0 deterministic surface mapper (runs before LLM Turn 1)
    const phase0RootExchanges = new Map<string, BrokerExchangeResult>()
    if (!freshRun.phase0CompletedAt && approvedOrigins.size > 0 && this.host.authorize(job)) {
      // Passive CT-log + live DNS subdomain discovery for public HTTPS origins only (skipped for local-lab/localhost, shared-PaaS, SaaS, and third-party CNAME hosts).
      if (
        freshRun.sourceMode !== 'prepared' &&
        freshRun.capabilityTier > 0 &&
        this.storage.project(freshRun.projectId).environment === 'public'
      ) {
        try {
          const discoverableOrigins = [...approvedOrigins].filter(origin => {
            if (isSharedPaasOrigin(origin) || isMultiTenantSaasOrigin(origin)) return false
            if (extractDiscoverableApex(origin) === null) return false
            const asset = approvedAssets.find(a => a.origin === origin)
            if (asset && (asset.thirdParty || (asset.dnsSource?.externalAliases?.length ?? 0) > 0))
              return false
            return true
          })
          if (discoverableOrigins.length > 0) {
            const subResult = await discoverSubdomainsForOrigins(discoverableOrigins, {
              signal: task.controller.signal,
            })
            if (subResult.queriedApexes.length > 0) {
              const applied = applyDiscoveredSubdomainsToRun(
                this.storage,
                freshRun.id,
                subResult,
                approvedOrigins,
              )
              if (applied.admitted.length > 0) {
                for (const cand of applied.admitted) {
                  if (isSharedPaasOrigin(cand.origin) || isMultiTenantSaasOrigin(cand.origin))
                    continue
                  job.origins.add(cand.origin)
                  if (!approvedAssets.some(a => a.origin === cand.origin)) {
                    approvedAssets.push(cand)
                  }
                }
                freshRun = this.storage.run(freshRun.id)
                const refreshed = this.host.buildGrant(job, freshRun, approvedOrigins)
                grant = refreshed.grant
                secrets = refreshed.secrets
              }
            }
          }
        } catch {
          // Passive CT discovery must never fail or block Phase-0
        }
      }
      try {
        const phase0Browser = freshRun.capabilityTier >= 2 ? this.browser : undefined
        if (!phase0Browser) {
          const firstOrigin = [...approvedOrigins][0] ?? 'run'
          this.emitPreconditionUnmet(freshRun.id, {
            dedupeKey: `phase0:browser:${freshRun.capabilityTier}`,
            origin: firstOrigin,
            precondition: freshRun.capabilityTier < 2 ? 'tier' : 'browser',
            vulnClass: 'dom-xss',
            required: freshRun.capabilityTier < 2 ? 'tier>=2' : 'browser_available',
            observed:
              freshRun.capabilityTier < 2
                ? `tier=${freshRun.capabilityTier}`
                : 'browser=unavailable',
            method: 'GET',
            route: '*',
            skippedCount: Math.max(1, approvedOrigins.size),
            source: 'planner.phase0_browser_crawl',
          })
        }
        const reconResult = (await runPhase0Recon({
          storage: this.storage,
          runId: freshRun.id,
          scopeRevision: freshRun.scopeRevision,
          tier: freshRun.capabilityTier,
          origins: prioritizePhase0Origins(
            [...approvedOrigins],
            [...(grant.personas?.values() ?? [])].flatMap(p => p.originAllowlist),
            this.storage.project(freshRun.projectId).seeds,
          ),
          budgetRequests: freshRun.budgetRequests,
          reposDir,
          personas: sortPersonasLowPrivFirst([...(grant.personas?.values() ?? [])]).map(
            p => p.handle,
          ),
          broker: this.broker,
          browser: phase0Browser,
          canaryBroker: this.canaryBroker,
          capturedWireVault: resolveRunCapturedWireVault(freshRun.id),
          grant,
          signal: task.controller.signal,
          assignmentId: claimed.id,
          onExchange: ex => {
            if (
              ex.method === 'GET' &&
              ex.pathAndQuery === '/' &&
              !phase0RootExchanges.has(ex.origin)
            )
              phase0RootExchanges.set(ex.origin, ex)
            const savedId = recordBrokerExchange(this.storage, freshRun, claimed.id, ex, secrets).id
            const catalog = getRunWireCatalog(freshRun.id)
            if (catalog && !catalog.disposed) {
              const body =
                typeof ex.body === 'string' && ex.body.length > 0 ? ex.body : ex.bodyPreview
              const capturable =
                /\b(?:json|x-component|javascript|form-urlencoded|xml|text\/plain)\b/i.test(
                  ex.mediaType ?? '',
                )
              catalog.record({
                origin: ex.origin,
                method: ex.method,
                path: ex.pathAndQuery,
                requestHeaders: ex.reqHeaders ?? {},
                responseStatus: ex.status,
                responseHeaders: ex.respHeaders ?? {},
                ...(capturable && body ? { responseBody: body } : {}),
                personaLabel: ex.personaHandle?.trim() || 'anon',
                hostExchangeId: savedId,
                secrets,
              })
            }
            return savedId
          },
        })) as Awaited<ReturnType<typeof runPhase0Recon>> &
          Phase0GraphwireExtras & {
            edgeProtectedOrigins?: DetectQuarantinedOriginsInput['edgeProtectedOrigins']
          }
        // v6 graphwire: the ranked plan bounds probe breadth without trimming the store, and
        // AST code→runtime hypotheses become prioritized leads for the floor/agentic lane.
        this.host.probePlans.record(this.storage, freshRun.id, reconResult.probePlan)
        this.host.seedCodeToRuntimeLeads(
          this.storage.run(freshRun.id),
          claimed,
          reconResult.codeToRuntimeHypotheses ?? [],
        )
        this.refreshQuarantinedOriginsFromPhase0(this.storage.run(freshRun.id), {
          approvedOrigins,
          edgeProtectedOrigins: reconResult.edgeProtectedOrigins,
          skippedDeadHosts: reconResult.skippedDeadHosts,
          extraExchanges: [...phase0RootExchanges.values()].map(ex => ({
            origin: ex.origin,
            status: ex.status,
            pathAndQuery: ex.pathAndQuery,
          })),
          assignmentId: claimed.id,
        })
        this.storage.updateRunDynamicStepBudget(
          freshRun.id,
          computeDynamicStepBudget(this.storage, freshRun.id),
        )
      } catch {
        // Phase-0 failure must not block threat model progression
      }
    }
    return { freshRun, grant, secrets, phase0RootExchanges }
  }

  /** Claim a leased `threat_model` assignment over all approved origins and register it as active. */
  protected claimThreatModelWorker(
    run: Run,
    approvedAssets: Run['candidates'],
    task: CoordinatorTask,
    title: string,
    summary: string,
  ): { claimed: Assignment; job: Active } {
    const origins = [...new Set(approvedAssets.map(a => a.origin))]
    const worker = this.storage.makeWorker(run, 'threat_model', approvedAssets[0], title, summary, {
      sourceOrigins: origins,
    })
    const claimed = this.storage.updateWorker(worker.id, {
      status: 'running',
      lease: randomUUID(),
      leaseExpiresAt: Date.now() + 10 * 60_000,
    })!
    const job: Active = {
      assignment: claimed,
      origins: new Set(origins),
      controller: task.controller,
    }
    this.host.active.set(claimed.id, job)
    return { claimed, job }
  }

  protected abstract runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void>
}
