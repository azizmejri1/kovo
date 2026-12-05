/**
 * Lead Market driver: deterministic specialist seeds + v11 uncuffed multi-lens Flash hunters.
 *
 * The four deterministic specialist seeds (`SPECIALIST_AUDITORS`) turn host-derived static evidence (data-access
 * obligations, Auth X-Ray guard asymmetries, sink hypotheses) into `operationKey`-bound leads with zero LLM calls (the
 * `--no-llm` floor). Agentic runs add the 5 parallel class-agnostic hunters (`multi-lens-hunters.ts`), which read the
 * repository freely and replace the retired 1-turn zero-code specialist prompts. Leads without an `operationKey` are
 * retained as `CodeObservation`s and never waste blind HTTP turns.
 */
import type { DataAccessObligation, DataAccessObligationKind } from '../discovery/audit/data-access-obligations.ts'
import { resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { HIGH_CONFIDENCE_LEAD_EVIDENCE, LeadMarket, leadEscalationRejectThreshold, obligationVulnClass, type CodeObservation, type ExecutableLead, type ExecutableLeadInput, type LeadMarketOptions, type LeadMarketSnapshot, type LeadOracleKind } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { matchObligationRoute, renderWireDossier, routeLeadBinding } from './lead-operation-binding.ts'
import { applyReachabilitySkeptic, reHuntSiblings, runMultiLensHunters, type DomainTopologyManifest, type HunterLiveExecutor, type HunterSessionSummary, type HunterSourceExecutor, type MultiLensHuntInput } from './multi-lens-hunters.ts'
import type { Option7TurnDriver } from './option7-coordinator.ts'
import { proveLeadHypothesis, type ProveHypothesisConfirmedHook, type ProveHypothesisHost } from './option7-prove-hypothesis.ts'
import { escalateStuckLead, isLeadEligibleForEscalation, type FailedTraceEntry, type ProofSynthesisSubmitVerdict } from './proof-synthesizer.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { SpendController, type SpendControllerTelemetry, type SpendFrontierSnapshot } from './spend-controller.ts'
import type { WorkflowPlan } from './workflow-synthesizer.ts'

export type SpecialistAuditorId =
  | 'tenant_isolation_bola'
  | 'rbac_bfla_authn'
  | 'ssrf_injection_xss_storage'
  | 'state_machine_mass_assignment'

export interface SpecialistAuditorConfig {
  readonly id: SpecialistAuditorId
  readonly title: string
  readonly focusSummary: string
  readonly obligationKinds: readonly DataAccessObligationKind[]
  readonly defaultVulnClass: string
  readonly defaultOracle: LeadOracleKind
  readonly allowedOracles: readonly LeadOracleKind[]
}

export interface ResolvedSpecialistPool {
  readonly role: 'reasoning' | 'tactical'
  readonly pool: readonly ResolvedModelProfile[]
  readonly hasDedicatedReasoning: boolean
}

export interface SpecialistAuditorRunInput {
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly obligations?: readonly DataAccessObligation[]
  readonly authXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly workflowPlans?: readonly WorkflowPlan[]
  readonly seedLeads?: readonly ExecutableLeadInput[]
  readonly turnDriver?: Option7TurnDriver | null
  readonly spendController?: SpendController | null
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  /** Host-side repo-jailed source executor + offered source tools for the hunters (white-box runs only). */
  readonly executeSourceTool?: HunterSourceExecutor | null
  readonly sourceToolNames?: readonly string[]
  /** Full-duplex hunters: host-side live wire / verification executor + offered live tools (absent => source-only). */
  readonly executeLiveTool?: HunterLiveExecutor | null
  readonly liveToolNames?: readonly string[]
  /**
   * Streaming sink for reachability-kept leads: the deterministic seeds synchronously during the call (before its first
   * await), then each hunter lead on the hunter turn that accepted it. The returned aggregate is unchanged by streaming.
   */
  readonly onLead?: (lead: ExecutableLeadInput) => void
}

export interface SpecialistRunSummary {
  readonly specialistId: SpecialistAuditorId
  readonly leadsEmitted: number
  readonly observationsRetained: number
  readonly llmInvoked: boolean
  readonly error?: string
}

export interface SpecialistAuditorsResult {
  readonly leads: readonly ExecutableLeadInput[]
  readonly observations: readonly CodeObservation[]
  readonly summaries: readonly SpecialistRunSummary[]
  readonly hunterSummaries: readonly HunterSessionSummary[]
  readonly topology: DomainTopologyManifest
  /** Leads the reachability skeptic proved dead (test-only handler, no live operation). */
  readonly skepticDropped: number
}

export const SPECIALIST_AUDITORS: readonly SpecialistAuditorConfig[] = [
  {
    id: 'tenant_isolation_bola',
    title: 'Tenant Isolation & Secondary-FK BOLA Specialist',
    focusSummary: 'Cross-tenant PK lookups (`unscoped_entity_lookup`) and unverified caller-supplied secondary tenant-owned FKs (`unverified_secondary_fk_binding`) across TS/Python/Ruby/Go/Java.',
    obligationKinds: ['unscoped_entity_lookup', 'unverified_secondary_fk_binding'],
    defaultVulnClass: 'cross_tenant_data_access',
    defaultOracle: 'authz',
    allowedOracles: ['authz', 'script_proof'],
  },
  {
    id: 'rbac_bfla_authn',
    title: 'Intra-Tenant RBAC / BFLA / AuthN / Token-Scope Specialist',
    focusSummary: 'Role/privilege boundaries (`org_a_member` vs `org_a_owner`), pre-2FA / UI-only guards, missing route-level auth middleware, and overly broad token scopes.',
    obligationKinds: [],
    defaultVulnClass: 'bfla',
    defaultOracle: 'authz',
    allowedOracles: ['authz', 'crypto', 'script_proof'],
  },
  {
    id: 'ssrf_injection_xss_storage',
    title: 'SSRF / Injection / Storage / XSS / PDF Sinks Specialist',
    focusSummary: 'Outbound webhook/URL fetchers (OOB SSRF via `mint_canary`/`check_canary`), HTML/PDF renderers, stored/reflected DOM sinks (`browser_verify`), storage Content-Type, and file-path traversal sinks.',
    obligationKinds: [],
    defaultVulnClass: 'ssrf',
    defaultOracle: 'oob',
    allowedOracles: ['oob', 'browser', 'redirect', 'injection', 'script_proof'],
  },
  {
    id: 'state_machine_mass_assignment',
    title: 'State-Machine & Mass-Assignment Specialist',
    focusSummary: 'Permissive schema mass assignment (`z.looseObject`, `permit!`, `extra="allow"`, raw body ORM writes) and multi-step approval/billing/invite/conservation state-machine transitions.',
    obligationKinds: ['permissive_schema_mass_assignment'],
    defaultVulnClass: 'mass_assignment',
    defaultOracle: 'state_conservation',
    allowedOracles: ['state_conservation', 'authz', 'script_proof'],
  },
]

/**
 * Resolve Kovo's `'reasoning'` model pool for specialist auditors and Tier-2 escalation,
 * falling back to `'tactical'` ONLY if no dedicated reasoning profile is configured.
 */
export function resolveSpecialistModelPool(profiles: readonly ResolvedModelProfile[]): ResolvedSpecialistPool {
  const enabled = profiles.filter(p => p.enabled)
  const hasExplicitReasoning = enabled.some(p => p.roleAffinity === 'reasoning')
  const reasoningPool = resolveProfilePoolForRole('reasoning', enabled)
  if (hasExplicitReasoning && reasoningPool.length > 0) {
    return { role: 'reasoning', pool: reasoningPool, hasDedicatedReasoning: true }
  }
  const tacticalPool = resolveProfilePoolForRole('tactical', enabled)
  if (tacticalPool.length > 0) {
    return { role: 'tactical', pool: tacticalPool, hasDedicatedReasoning: false }
  }
  return { role: 'reasoning', pool: reasoningPool, hasDedicatedReasoning: hasExplicitReasoning }
}

/** ORM obligation -> live operation (REST path, GraphQL SDL op, tRPC procedure, Server Action) via the shared matcher. */
export function routeForObligation(ob: DataAccessObligation, routes: readonly GridRoute[]): GridRoute | undefined {
  return matchObligationRoute(ob, routes)
}

function deterministicLeadsForSpecialist(
  spec: SpecialistAuditorConfig,
  input: SpecialistAuditorRunInput,
): { leads: ExecutableLeadInput[]; observations: CodeObservation[] } {
  const leads: ExecutableLeadInput[] = []
  const observations: CodeObservation[] = []
  const personas = input.principals.map(p => p.id)

  if (spec.obligationKinds.length > 0) {
    const allowedKinds = new Set(spec.obligationKinds)
    for (const ob of input.obligations ?? []) {
      if (!allowedKinds.has(ob.kind)) continue
      const matched = routeForObligation(ob, input.routes)
      const vulnClass = obligationVulnClass(ob.kind)
      const missingCheck = ob.missingPredicates.join(', ') || ob.secondaryFkFields.join(', ') || ob.kind
      if (!matched) {
        observations.push({
          id: `obs_${spec.id}_${ob.id}`,
          vulnClass,
          targetOracle: spec.defaultOracle,
          handlerFileLine: `${ob.file}:${ob.line}`,
          obligationKind: ob.kind,
          missingCheck,
          specialistId: spec.id,
          summary: ob.summary,
        })
        continue
      }
      const binding = routeLeadBinding(matched, input.routes)
      leads.push({
        id: `spec_${spec.id}_${ob.id}`,
        operationKey: binding.operationKey,
        origin: binding.origin,
        method: binding.method,
        pathTemplate: binding.pathTemplate,
        vulnClass,
        targetOracle: spec.defaultOracle,
        handlerFileLine: `${ob.file}:${ob.line}`,
        obligationKind: ob.kind,
        missingCheck,
        requiredPersonas: personas,
        evidenceStrength: ob.severityHint === 'high' ? 0.9 : 0.72,
        specialistId: spec.id,
        summary: ob.summary,
      })
    }
  }

  if (spec.id === 'rbac_bfla_authn' && input.authXRay) {
    for (const asym of input.authXRay.asymmetries.slice(0, 32)) {
      const normPath = normalizePathTemplate(asym.path)
      const matched = input.routes.find(r => normalizePathTemplate(r.pathTemplate) === normPath)
      const method = asym.method === 'ALL' ? (matched?.method ?? 'POST') : asym.method
      leads.push({
        id: `spec_rbac_${asym.service}_${method}_${normPath}`,
        operationKey: `${method.toUpperCase()} ${normPath}`,
        ...(matched ? { origin: matched.origin } : input.allowedOrigins[0] ? { origin: input.allowedOrigins[0] } : {}),
        method,
        pathTemplate: normPath,
        vulnClass: 'bfla',
        targetOracle: 'authz',
        handlerFileLine: `${asym.file}:${asym.line}`,
        missingCheck: asym.expectedGuard,
        requiredPersonas: personas,
        evidenceStrength: asym.severity === 'high' ? 0.88 : 0.7,
        specialistId: spec.id,
        summary: `Auth guard asymmetry (${asym.kind}): missing ${asym.expectedGuard} on ${method} ${normPath}`,
      })
    }
  }

  if (spec.id === 'ssrf_injection_xss_storage') {
    for (const hyp of input.codeAuditHypotheses ?? []) {
      const sk = (hyp.sinkKind ?? '').toLowerCase()
      const cat = (hyp.category ?? '').toLowerCase()
      const isSink = sk === 'outbound_fetch' || sk === 'webhook' || sk === 'upload_storage' || sk === 'redirect'
        || cat.includes('ssrf') || cat.includes('xss') || cat.includes('inject') || cat.includes('pdf') || cat.includes('storage')
      if (!isSink) continue
      const path = hyp.pathTemplate ? normalizePathTemplate(hyp.pathTemplate) : ''
      const method = (hyp.method ?? 'POST').toUpperCase()
      const oracle: LeadOracleKind = sk === 'redirect' || cat.includes('redirect')
        ? 'redirect'
        : cat.includes('xss') || cat.includes('csrf')
          ? 'browser'
          : sk === 'outbound_fetch' || sk === 'webhook' || cat.includes('ssrf')
            ? 'oob'
            : 'injection'
      if (!path) {
        observations.push({
          id: `obs_${spec.id}_${hyp.id}`,
          vulnClass: cat || sk || 'ssrf',
          targetOracle: oracle,
          ...(hyp.file ? { handlerFileLine: hyp.line !== undefined ? `${hyp.file}:${hyp.line}` : hyp.file } : {}),
          specialistId: spec.id,
          summary: hyp.summary,
        })
        continue
      }
      leads.push({
        id: `spec_sink_${hyp.id}`,
        operationKey: `${method} ${path}`,
        ...(hyp.origin ? { origin: hyp.origin } : input.allowedOrigins[0] ? { origin: input.allowedOrigins[0] } : {}),
        method,
        pathTemplate: path,
        vulnClass: cat || (oracle === 'oob' ? 'ssrf' : oracle === 'browser' ? 'xss' : 'injection'),
        targetOracle: oracle,
        ...(hyp.file ? { handlerFileLine: hyp.line !== undefined ? `${hyp.file}:${hyp.line}` : hyp.file } : {}),
        requiredPersonas: personas,
        evidenceStrength: 0.82,
        specialistId: spec.id,
        summary: hyp.summary,
      })
    }
  }

  return { leads, observations }
}

/**
 * Deterministic specialist seeds (zero LLM) plus, when a turn driver is present, the 5 uncuffed multi-lens hunters.
 * All leads pass the recall-biased reachability skeptic before any live probe turn is spent. With `onLead`, kept leads
 * stream out as they appear (seeds at call time, hunter leads per turn) so callers verify live while the hunt runs.
 */
export async function runSpecialistAuditors(input: SpecialistAuditorRunInput): Promise<SpecialistAuditorsResult> {
  const det = runDeterministicSpecialists(input)
  const streamKept = (leads: readonly ExecutableLeadInput[]): void => { if (input.onLead) for (const kept of applyReachabilitySkeptic(leads, input.routes).kept) input.onLead(kept) }
  streamKept(det.leads)
  const hunt = await runMultiLensHunters({ ...hunterInputOf(input), ...(input.onLead ? { onLead: (lead: ExecutableLeadInput) => streamKept([lead]) } : {}) })
  const skeptic = applyReachabilitySkeptic([...det.leads, ...hunt.leads], input.routes)
  return {
    leads: skeptic.kept, observations: [...det.observations, ...hunt.observations], summaries: det.summaries,
    hunterSummaries: hunt.summaries, topology: hunt.topology, skepticDropped: skeptic.dropped.length,
  }
}

/** The four deterministic specialist seeds (zero LLM, synchronous): the `--no-llm` floor, available at T=0. */
function runDeterministicSpecialists(input: SpecialistAuditorRunInput): { readonly leads: readonly ExecutableLeadInput[]; readonly observations: readonly CodeObservation[]; readonly summaries: readonly SpecialistRunSummary[] } {
  const perSpec = SPECIALIST_AUDITORS.map(spec => {
    const det = deterministicLeadsForSpecialist(spec, input)
    return { ...det, summary: { specialistId: spec.id, leadsEmitted: det.leads.length, observationsRetained: det.observations.length, llmInvoked: false } satisfies SpecialistRunSummary }
  })
  return { leads: perSpec.flatMap(r => r.leads), observations: perSpec.flatMap(r => r.observations), summaries: perSpec.map(r => r.summary) }
}

function hunterInputOf(input: SpecialistAuditorRunInput): MultiLensHuntInput {
  return {
    routes: input.routes, principals: input.principals, allowedOrigins: input.allowedOrigins,
    ...(input.obligations ? { obligations: input.obligations } : {}), ...(input.authXRay !== undefined ? { authXRay: input.authXRay } : {}),
    ...(input.codeAuditHypotheses ? { codeAuditHypotheses: input.codeAuditHypotheses } : {}), ...(input.turnDriver ? { turnDriver: input.turnDriver } : {}),
    ...(input.executeSourceTool ? { executeSourceTool: input.executeSourceTool } : {}), ...(input.sourceToolNames ? { sourceToolNames: input.sourceToolNames } : {}),
    ...(input.executeLiveTool ? { executeLiveTool: input.executeLiveTool } : {}), ...(input.liveToolNames ? { liveToolNames: input.liveToolNames } : {}),
    ...(input.spendController ? { spendController: input.spendController } : {}), ...(input.signal ? { signal: input.signal } : {}), ...(input.shouldStop ? { shouldStop: input.shouldStop } : {}),
  }
}

/** Live handle on the background hunters streaming into the Lead Market (see `startStreamingHunters`). */
interface StreamingHunt {
  /** True until every hunter session has ended (settled, stalled, budget-stopped, or cancelled). */
  active(): boolean
  /** Resolves on the next streamed lead admission, hunt completion, cancellation, or run abort. */
  waitForWork(): Promise<void>
  /** Wake every waiting drain worker and run the `onWork` hook (lead arrival / halt / abort). */
  notify(): void
  /** Hook run on every notify (the drain pass uses it to grow its worker pool as the queue grows). */
  onWork: () => void
  /** Stop the hunters at their next turn boundary and await the authoritative specialist + hunter aggregate (idempotent). */
  cancel(reason: string): Promise<SpecialistAuditorsResult>
  streamedLeads(): number
  firstLeadAtMs(): number | null
}

/**
 * v11 no-waterfall: run `runSpecialistAuditors` in the background. The deterministic seeds are admitted synchronously
 * (T=0), and every lead a hunter turn accepts is admitted into the live `LeadMarket` immediately, so focused live
 * verification (`http_send`, kernel verdicts, proof scripts) runs in parallel with the hunt instead of after it. The
 * hunters share the run's spend / deadline / host-stop predicates and are cancelled cleanly (turn boundary) when the
 * sweep finishes or aborts.
 */
function startStreamingHunters(
  specInput: SpecialistAuditorRunInput,
  admit: (lead: ExecutableLeadInput) => boolean,
  opts: { readonly now: () => number },
): StreamingHunt {
  let done = false, seeding = true, cancelReason: string | null = null, streamed = 0, firstLeadAt: number | null = null
  let wakers: Array<() => void> = []
  const startedAt = opts.now()
  const handle: StreamingHunt = {
    active: () => !done,
    waitForWork: () => (done ? Promise.resolve() : new Promise<void>(resolve => { wakers.push(resolve) })),
    notify: () => { const w = wakers; wakers = []; for (const wake of w) wake(); handle.onWork() },
    onWork: () => undefined,
    cancel: reason => { cancelReason ??= reason; return promise },
    streamedLeads: () => streamed,
    firstLeadAtMs: () => firstLeadAt,
  }
  const onAbort = (): void => handle.notify()
  specInput.signal?.addEventListener('abort', onAbort, { once: true })
  const promise: Promise<SpecialistAuditorsResult> = runSpecialistAuditors({
    ...specInput,
    shouldStop: () => cancelReason ?? specInput.shouldStop?.() ?? null,
    onLead: lead => {
      if (!admit(lead) || seeding) return
      streamed += 1
      if (firstLeadAt === null) firstLeadAt = Math.max(0, opts.now() - startedAt)
      handle.notify()
    },
  }).finally(() => {
    done = true
    specInput.signal?.removeEventListener('abort', onAbort)
    handle.notify()
  })
  seeding = false // deterministic seeds were admitted synchronously above; later admissions are streamed hunter leads
  // A hunt failure is rethrown where the sweep awaits `cancel()`; mark it handled so it cannot fire as an unhandled rejection mid-drain.
  promise.catch(() => undefined)
  return handle
}

/**
 * Uncovered-operation frontier (replaces the retired route x 5-class Cartesian sweep): exactly one class-agnostic
 * free-exploration lead per live operation that no executed lead has touched yet. Obligation-bound routes keep their
 * obligation class. The caller re-derives it each closed-loop pass, so the frontier only shrinks.
 */
const frontierOpKey = (origin: string | undefined, operationKey: string): string => `${origin?.trim().toLowerCase() || '*'}|${operationKey}`
export function buildUncoveredFrontierLeads(input: Pick<LeadMarketSweepInput, 'routes' | 'principals' | 'obligations'>, attemptedOperations: ReadonlySet<string>): ExecutableLeadInput[] {
  const personas = input.principals.map(p => p.id), out: ExecutableLeadInput[] = [], seen = new Set<string>(), obligationByOp = new Map<string, DataAccessObligation>()
  for (const ob of input.obligations ?? []) {
    const r = routeForObligation(ob, input.routes)
    if (!r) continue
    const opKey = routeLeadBinding(r, input.routes).operationKey
    obligationByOp.set(frontierOpKey(r.origin, opKey), ob); if (!obligationByOp.has(opKey)) obligationByOp.set(opKey, ob)
  }
  for (const r of input.routes) {
    const { method, pathTemplate, operationKey } = routeLeadBinding(r, input.routes), fKey = frontierOpKey(r.origin, operationKey)
    if (seen.has(fKey) || attemptedOperations.has(fKey) || attemptedOperations.has(operationKey)) continue
    seen.add(fKey)
    const ob = obligationByOp.get(fKey) ?? obligationByOp.get(operationKey)
    out.push({
      operationKey, origin: r.origin, method, pathTemplate, requiredPersonas: personas, specialistId: 'wildcard_free_cook',
      ...(ob
        ? { vulnClass: obligationVulnClass(ob.kind), targetOracle: 'authz' as const, evidenceStrength: 0.6, handlerFileLine: `${ob.file}:${ob.line}`, obligationKind: ob.kind, summary: ob.summary }
        : { vulnClass: 'unclassified', targetOracle: 'script_proof' as const, evidenceStrength: 0.45, summary: `Uncovered operation ${operationKey}: explore freely for any vulnerability class` }),
    })
  }
  return out
}

export interface LeadMarketSweepInput {
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly obligations?: readonly DataAccessObligation[]
  readonly authXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly workflowPlans?: readonly WorkflowPlan[]
  readonly seedLeads?: readonly ExecutableLeadInput[]
  readonly turnDriver?: Option7TurnDriver | null
  readonly budgetUsd?: number
  readonly spentUsd?: () => number
  readonly deadlineMs?: number
  readonly startedAtMs?: number
  readonly now?: () => number
  readonly requestBudget?: number
  readonly hasReasoningPool?: boolean
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly runFocusedAsset: (asset: CrownJewelAsset, lead: ExecutableLead) => Promise<{
    readonly confirmedDelta: number
    readonly kernelRejectReasons: readonly string[]
    readonly failedTrace: readonly FailedTraceEntry[]
    readonly hitSetupWall?: boolean
    /** Optional bounded source snippet of the handler under test for Tier-2 proof synthesis. */
    readonly handlerSlice?: string
    /** Model turns the focused branch actually executed (`0` = the turn driver served nothing for this lead). */
    readonly turnsUsed?: number
    /** True when the turn driver reported exhaustion (turn ceiling / budget / deadline) during the branch. */
    readonly driverExhausted?: boolean
  }>
  readonly resolveHandlerSlice?: (lead: ExecutableLead) => string | undefined
  readonly submitVerifyScript?: ((req: {
    readonly script: string; readonly title: string; readonly vulnClass: string; readonly leadId: string
  }) => Promise<ProofSynthesisSubmitVerdict>) & {
    readonly getScriptBudget?: () => { readonly cap: number; readonly used: number; readonly remaining: number; readonly source?: string }
  }
  readonly getRemainingVerifyScriptBudget?: () => number
  /** C11 Proof Compiler host: Tier-2 `use_prove_hypothesis` redirects run here (absent => the lead stays inconclusive, never refuted). */
  readonly proveHypothesis?: ProveHypothesisHost | null
  /** Run-ledger recorder for a Tier-2 `prove_hypothesis` confirmation on `asset` (the model call's `onConfirmed`). */
  readonly onProveHypothesisConfirmed?: (asset: CrownJewelAsset) => ProveHypothesisConfirmedHook
  /** C7 durable SQLite `FrontierStore` backing (`{ db, runId }`); absent => the in-memory frontier twin. */
  readonly frontierStore?: LeadMarketOptions['store']
  readonly onNote?: (note: string) => void
  /** Host-side repo-jailed source executor + offered source tools for hunters and the sibling re-hunter. */
  readonly executeSourceTool?: HunterSourceExecutor | null
  readonly sourceToolNames?: readonly string[]
  /** Full-duplex hunters: live wire / verification executor + offered live tools (absent => hunters stay source-only). */
  readonly executeLiveTool?: HunterLiveExecutor | null
  readonly liveToolNames?: readonly string[]
}

/** Consecutive zero-turn focused branches that prove the turn driver is exhausted (halts the drain, leads stay queued). */
export const EMPTY_BRANCH_EXHAUSTION_STREAK = 2
/** Live probes a high-confidence lead must spend without a confirm before its branch counts as a setup wall. */
export const SETUP_WALL_MIN_LIVE_ATTEMPTS = 2

/** Host choreography / setup / bookkeeping failure codes: the proof never reached a real live verdict. */
const CHOREOGRAPHY_FAILURE_RE = /victim_mint_unbound|\bmissing_[a-z0-9_]+|principal_scope_denied|transcript_adjudication_rejected|choreograph|_unbound\b|setup_failed/i
/** Live statuses that are a genuine denial of the probe itself. */
const LIVE_DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

/**
 * True when a failed proof attempt is a host choreography / setup / bookkeeping failure (every kernel reject names such a
 * code) and the live wire never answered with a denial (401 / 403 / 404). Such a lead is inconclusive, never refuted.
 */
export function isChoreographyFailure(outcome: { readonly kernelRejectReasons: readonly string[]; readonly failedTrace: readonly FailedTraceEntry[] }): boolean {
  if (outcome.kernelRejectReasons.length === 0 || !outcome.kernelRejectReasons.every(r => CHOREOGRAPHY_FAILURE_RE.test(r))) return false
  return !outcome.failedTrace.some(t => LIVE_DENIAL_STATUSES.has(t.status))
}

/**
 * Setup-wall detector feeding Tier-2 `ProofSynthesizer`: a high-confidence lead (`evidenceStrength >= 0.7`) that made
 * `>= 2` live attempts with 0 confirms AND either drew a compiled kernel reject or failed every attempt (no 2xx —
 * the prerequisite state / session the proof needs was never established) needs a multi-step setup + proof script.
 */
export function detectLeadSetupWall(
  lead: Pick<ExecutableLead, 'evidenceStrength'>,
  outcome: { readonly confirmedDelta: number; readonly kernelRejectReasons: readonly string[]; readonly failedTrace: readonly FailedTraceEntry[] },
): boolean {
  if (outcome.confirmedDelta > 0 || !(lead.evidenceStrength >= HIGH_CONFIDENCE_LEAD_EVIDENCE)) return false
  if (outcome.failedTrace.length < SETUP_WALL_MIN_LIVE_ATTEMPTS) return false
  if (outcome.kernelRejectReasons.length >= 1) return true
  return outcome.failedTrace.every(t => !(t.status >= 200 && t.status < 300))
}

const MAX_LEAD_HANDLER_SLICE_CHARS = 4_000

/** Resolve a bounded handler context slice for Tier-2 ProofSynthesizer from branch output, resolver, or lead metadata. */
function resolveLeadHandlerSlice(
  lead: ExecutableLead,
  asset: CrownJewelAsset,
  outcome: { readonly handlerSlice?: string },
  input: Pick<LeadMarketSweepInput, 'resolveHandlerSlice' | 'obligations' | 'codeAuditHypotheses'>,
): string | undefined {
  if (typeof outcome.handlerSlice === 'string' && outcome.handlerSlice.trim().length > 0) {
    return outcome.handlerSlice.trim().slice(0, MAX_LEAD_HANDLER_SLICE_CHARS)
  }
  const resolved = input.resolveHandlerSlice?.(lead)
  if (typeof resolved === 'string' && resolved.trim().length > 0) {
    return resolved.trim().slice(0, MAX_LEAD_HANDLER_SLICE_CHARS)
  }
  const parts: string[] = lead.wireDossier ? [renderWireDossier(lead.wireDossier)] : []
  const fileLoc = lead.handlerFileLine?.trim()
  const normLeadPath = lead.pathTemplate ? normalizePathTemplate(lead.pathTemplate) : ''
  for (const ob of input.obligations ?? []) {
    const loc = `${ob.file}:${ob.line}`
    if ((fileLoc && loc === fileLoc) || (lead.obligationKind && ob.kind === lead.obligationKind && fileLoc?.startsWith(ob.file))) {
      parts.push(`[${ob.kind}] ${loc} (${ob.enclosingSymbol}, model=${ob.model}): missing=${ob.missingPredicates.join(',') || ob.secondaryFkFields.join(',')} — ${ob.summary}`)
    }
  }
  for (const hyp of [...(input.codeAuditHypotheses ?? []), ...(asset.codeAuditHypotheses ?? [])]) {
    const loc = hyp.file ? (hyp.line !== undefined ? `${hyp.file}:${hyp.line}` : hyp.file) : ''
    const pathHit = Boolean(normLeadPath && hyp.pathTemplate && normalizePathTemplate(hyp.pathTemplate) === normLeadPath)
    if ((fileLoc && loc === fileLoc) || pathHit) {
      parts.push([loc ? `[${loc}]` : '', hyp.summary, hyp.detail ? `\n${hyp.detail}` : ''].filter(Boolean).join(' '))
    }
  }
  const unique = [...new Set(parts)].join('\n').trim()
  return unique.length > 0 ? unique.slice(0, MAX_LEAD_HANDLER_SLICE_CHARS) : undefined
}

export interface LeadMarketSweepResult {
  readonly assets: readonly CrownJewelAsset[]
  readonly market: LeadMarketSnapshot
  readonly spend: SpendControllerTelemetry
  readonly specialistSummaries: readonly SpecialistRunSummary[]
  readonly hunterSummaries: readonly HunterSessionSummary[]
  readonly topology: DomainTopologyManifest
  readonly skepticDropped: number
  /** Leads enqueued by the live-feedback sibling re-hunter after confirmations. */
  readonly siblingLeadsEnqueued: number
  readonly closedLoopPasses: number
  /** Hunter leads admitted into the live market while the hunt was still running (streaming, not waterfall). */
  readonly hunterLeadsStreamed: number
  /** Milliseconds from hunt start to the first streamed hunter lead (absent when none streamed). */
  readonly firstHunterLeadMs?: number
}

/**
 * Lead Market execution driver (extracted from `option7-coordinator.ts` for the 800-LOC cap):
 *   1. Deterministic specialist seeds + the 5 uncuffed multi-lens Flash hunters emit `operationKey`-bound leads,
 *      filtered by the recall-biased reachability skeptic.
 *   2. Seeds the `LeadMarket` with online Beta-posterior value-per-dollar scoring.
 *   3. Drains leads concurrently at `SpendController.recommendedConcurrency()`, escalating stuck leads to Tier-2
 *      `ProofSynthesizer`; every confirmation triggers the live-feedback sibling re-hunter (siblings go straight into
 *      the active frontier). Stops popping the instant the host / turn driver stops; never-run leads stay queued.
 *   4. While operator budget remains, keeps working the uncovered-operation frontier (plus deepenable leads) until a
 *      pass adds zero new work (provable frontier exhaustion). No pass cap, no remaining-fraction floor.
 */
export async function executeLeadMarketSweep(input: LeadMarketSweepInput): Promise<LeadMarketSweepResult> {
  const spend = new SpendController({
    ...(input.budgetUsd !== undefined ? { budgetUsd: input.budgetUsd } : {}),
    ...(input.spentUsd ? { spentUsd: input.spentUsd } : {}),
    ...(input.deadlineMs !== undefined ? { deadlineMs: input.deadlineMs } : {}),
    ...(input.startedAtMs !== undefined ? { startedAtMs: input.startedAtMs } : {}),
    ...(input.now ? { now: input.now } : {}),
    ...(input.requestBudget !== undefined ? { requestBudget: input.requestBudget } : {}),
    ...(input.hasReasoningPool !== undefined ? { hasReasoningPool: input.hasReasoningPool } : {}),
  })
  const market = new LeadMarket(input.frontierStore ? { store: input.frontierStore } : {})
  const specInput: SpecialistAuditorRunInput = {
    routes: input.routes,
    principals: input.principals,
    allowedOrigins: input.allowedOrigins,
    ...(input.obligations ? { obligations: input.obligations } : {}),
    ...(input.authXRay !== undefined ? { authXRay: input.authXRay } : {}),
    ...(input.codeAuditHypotheses ? { codeAuditHypotheses: input.codeAuditHypotheses } : {}),
    ...(input.turnDriver !== undefined ? { turnDriver: input.turnDriver } : {}),
    spendController: spend,
    ...(input.signal ? { signal: input.signal } : {}), ...(input.shouldStop ? { shouldStop: input.shouldStop } : {}),
    ...(input.executeSourceTool ? { executeSourceTool: input.executeSourceTool } : {}), ...(input.sourceToolNames ? { sourceToolNames: input.sourceToolNames } : {}),
    ...(input.executeLiveTool ? { executeLiveTool: input.executeLiveTool } : {}), ...(input.liveToolNames ? { liveToolNames: input.liveToolNames } : {}),
  }
  // No waterfall barrier: deterministic seeds land at T=0 and the hunters stream reachability-kept leads into the live
  // market while the drain below verifies them; the hunters keep cooking in the background.
  const admit = (lead: ExecutableLeadInput): boolean => { const r = market.enqueue(lead); return r.accepted && !r.deduplicated }
  const hunt = startStreamingHunters(specInput, admit, { now: input.now ?? Date.now })
  market.seedFromDiscovery({
    routes: input.routes,
    principals: input.principals,
    ...(input.codeAuditHypotheses ? { codeAuditHypotheses: input.codeAuditHypotheses } : {}),
    ...(input.obligations ? { obligations: input.obligations } : {}),
  })
  if (input.workflowPlans && input.workflowPlans.length > 0) {
    const wfIngest = market.ingestWorkflowPlans(input.workflowPlans)
    if (wfIngest.ingested > 0 || wfIngest.superseded > 0) {
      input.onNote?.(`lead-market ingested ${wfIngest.ingested} workflow plan(s) (${wfIngest.superseded} superseded, ${wfIngest.deduplicated} deduplicated)`)
    }
  }
  for (const lead of input.seedLeads ?? []) market.enqueue(lead)
  /** An active hunt keeps the frontier open: an empty queue is "waiting for streamed leads", never provable exhaustion. */
  const frontier = (): SpendFrontierSnapshot => { const f = market.frontierState(); return hunt.active() ? { ...f, unresolvedOperations: Math.max(1, f.unresolvedOperations) } : f }

  const executedAssets: CrownJewelAsset[] = []
  // Run-wide halt latch: once the turn driver is provably exhausted no worker pops another lead (no zombie empty turns).
  let haltReason: string | null = null, zeroTurnStreak = 0, verifyScriptCapExhausted = false, inFlightEscalations = 0, siblingLeadsEnqueued = 0
  const attemptedOperations = new Set<string>(), confirmedOperations = new Set<string>()
  const reHunt = async (lead: ExecutableLead): Promise<void> => {
    confirmedOperations.add(lead.operationKey)
    try {
      const res = await reHuntSiblings({
        trigger: { kind: 'confirmed', operationKey: lead.operationKey, ...(lead.method ? { method: lead.method } : {}), ...(lead.pathTemplate ? { pathTemplate: lead.pathTemplate } : {}),
          vulnClass: lead.vulnClass, targetOracle: lead.targetOracle, ...(lead.handlerFileLine ? { handlerFileLine: lead.handlerFileLine } : {}), ...(lead.missingCheck ? { antipattern: lead.missingCheck } : {}) },
        knownOperationKeys: confirmedOperations, routes: input.routes, principals: input.principals, allowedOrigins: input.allowedOrigins,
        ...(input.turnDriver ? { turnDriver: input.turnDriver } : {}), ...(input.executeSourceTool ? { executeSourceTool: input.executeSourceTool } : {}),
        ...(input.sourceToolNames ? { sourceToolNames: input.sourceToolNames } : {}), ...(input.executeLiveTool ? { executeLiveTool: input.executeLiveTool } : {}),
        ...(input.liveToolNames ? { liveToolNames: input.liveToolNames } : {}), spendController: spend, ...(input.signal ? { signal: input.signal } : {}), ...(input.shouldStop ? { shouldStop: input.shouldStop } : {}),
      })
      let added = 0
      for (const sib of applyReachabilitySkeptic(res.leads, input.routes).kept) { const r = market.enqueue(sib); if (r.accepted && !r.deduplicated) added += 1 }
      siblingLeadsEnqueued += added
      if (added > 0) input.onNote?.(`sibling re-hunter enqueued ${added} lead(s) after confirming ${lead.operationKey}`)
    } catch (err) { input.onNote?.(`sibling re-hunter error on ${lead.id}: ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`) }
  }
  const wrappedSubmitVerifyScript = input.submitVerifyScript
    ? async (req: { readonly script: string; readonly title: string; readonly vulnClass: string; readonly leadId: string }): Promise<ProofSynthesisSubmitVerdict> => {
        const verdict = await input.submitVerifyScript!(req)
        if (verdict.errorCode === 'VERIFY_SCRIPT_CAP_REACHED') verifyScriptCapExhausted = true
        return verdict
      }
    : undefined
  const activeStopReason = (): string | null => {
    if (haltReason !== null) return haltReason
    if (input.signal?.aborted) return 'aborted'
    const host = input.shouldStop?.() ?? null
    if (host !== null) return host
    const stop = spend.evaluateStop()
    return stop.shouldStop ? stop.reason : null
  }
  const halt = (reason: string): void => {
    if (haltReason !== null) return
    haltReason = reason
    void hunt.cancel(reason)
    hunt.notify()
    spend.noteStop(reason === 'aborted' ? 'aborted' : reason.includes('turn driver') || reason === 'turn_driver_exhausted' ? 'turn_driver_exhausted'
      : reason === 'deadline_reached' || reason === 'request_budget_reached' || reason === 'budget_exhausted' ? reason : 'host_stop', reason)
    input.onNote?.(`lead-market halted: ${reason} (${market.listQueued().length} lead(s) left queued, not refuted)`)
  }
  /** Branch that never ran (driver served nothing): release the lead back to the queue instead of refuting it. */
  const releaseIdle = (lead: ExecutableLead, asset: CrownJewelAsset): void => {
    market.releaseUnattempted(lead.id)
    const idx = executedAssets.lastIndexOf(asset)
    if (idx >= 0) executedAssets.splice(idx, 1)
  }
  const runDrainPass = async (): Promise<void> => {
    const worker = async (): Promise<void> => {
      while (true) {
        if (haltReason !== null) return
        if (input.signal?.aborted) return
        const hostStop = input.shouldStop?.() ?? null
        if (hostStop !== null) {
          spend.noteStop('host_stop', hostStop)
          input.onNote?.(`lead-market stopped: ${hostStop}`)
          return
        }
        const stop = spend.evaluateStop(frontier())
        if (stop.shouldStop) {
          input.onNote?.(`lead-market stopped: ${stop.reason}`)
          return
        }
        const lead = market.popNext()
        if (!lead) {
          if (!hunt.active()) return
          await hunt.waitForWork()
          continue
        }
        const asset = market.toFocusedAsset(lead, input.routes, input.principals)
        executedAssets.push(asset); attemptedOperations.add(frontierOpKey(lead.origin ?? asset.origins[0], lead.operationKey))
        try {
          const outcome = await input.runFocusedAsset(asset, lead)
          if (outcome.confirmedDelta > 0) {
            zeroTurnStreak = 0
            market.recordConfirm(lead.id)
            await reHunt(lead)
            continue
          }
          const noEvidence = outcome.failedTrace.length === 0 && outcome.kernelRejectReasons.length === 0
          if (noEvidence && (outcome.driverExhausted === true || outcome.turnsUsed === 0 || activeStopReason() !== null)) {
            releaseIdle(lead, asset)
            if (outcome.turnsUsed === 0) zeroTurnStreak += 1
            const stopNow = outcome.driverExhausted === true ? 'turn_driver_exhausted' : activeStopReason()
            if (stopNow !== null) halt(stopNow)
            else if (zeroTurnStreak >= EMPTY_BRANCH_EXHAUSTION_STREAK) halt(`${zeroTurnStreak} consecutive zero-turn branches (turn driver exhausted)`)
            continue
          }
          zeroTurnStreak = 0
          market.recordProbeSignal(lead.id, outcome.failedTrace.length)
          const hitSetupWall = outcome.hitSetupWall === true || detectLeadSetupWall(lead, outcome), rejectThreshold = leadEscalationRejectThreshold(lead.evidenceStrength)
          let escalateNow = false, requeuedAfterReject = false
          for (const rej of outcome.kernelRejectReasons) {
            const shouldRequeue = !lead.escalated && lead.kernelRejects + 1 < rejectThreshold
            const r = market.recordKernelReject(lead.id, rej, { ...(hitSetupWall ? { hitSetupWall: true } : {}), ...(shouldRequeue ? { requeue: true } : {}) })
            if (r.shouldEscalate) { escalateNow = true; requeuedAfterReject = false }
            else if (shouldRequeue && r.lead?.status === 'queued') requeuedAfterReject = true
          }
          if (!escalateNow && hitSetupWall && isLeadEligibleForEscalation(lead, { hitSetupWall: true })) escalateNow = true
          if (escalateNow && input.turnDriver && wrappedSubmitVerifyScript) {
            const budgetSnap = input.submitVerifyScript?.getScriptBudget?.(), remainingScripts = input.getRemainingVerifyScriptBudget ? input.getRemainingVerifyScriptBudget() : (budgetSnap ? budgetSnap.remaining : Number.POSITIVE_INFINITY)
            if (verifyScriptCapExhausted || (Number.isFinite(remainingScripts) && remainingScripts - inFlightEscalations <= 0)) {
              market.recordRefute(lead.id)
              input.onNote?.(`tier-2 proof-synthesizer skipped on ${lead.id}: verify_script_cap_reached (${budgetSnap ? `used=${budgetSnap.used}/${budgetSnap.cap}` : `remaining=${Math.max(0, remainingScripts)}`})`)
            } else {
              market.markEscalated(lead.id); inFlightEscalations += 1
              try {
                const targetOrigin = lead.origin ?? asset.origins[0] ?? input.allowedOrigins[0], handlerSlice = resolveLeadHandlerSlice(lead, asset, outcome, input)
                const synth = await escalateStuckLead({
                  lead, asset, failedTrace: outcome.failedTrace, ...(targetOrigin ? { targetOrigin } : {}), availablePersonas: input.principals, ...(handlerSlice ? { handlerSlice } : {}),
                  turnDriver: input.turnDriver, submitVerifyScript: wrappedSubmitVerifyScript, spendController: spend, shouldStop: activeStopReason, ...(input.signal ? { signal: input.signal } : {}),
                })
                if (synth.redirect === 'use_prove_hypothesis') { // typed hand-off: only a kernel confirm / refute from the declarative compiler settles the lead
                  const onConfirmed = input.onProveHypothesisConfirmed?.(asset), personaIds = input.principals.map(p => p.id)
                  const proof = await proveLeadHypothesis({ host: input.proveHypothesis, lead, asset, allowedOrigins: input.allowedOrigins, personaIds, ...(targetOrigin ? { fallbackOrigin: targetOrigin } : {}), ...(onConfirmed ? { onConfirmed } : {}) })
                  if (proof.verdict === 'inconclusive') market.recordInconclusive(lead.id); else market.resolveEscalation(lead.id, proof.verdict === 'confirmed')
                  input.onNote?.(`tier-2 prove_hypothesis on ${lead.id}: ${proof.verdict} (${proof.reasonCode})`)
                } else { market.resolveEscalation(lead.id, synth.confirmed); input.onNote?.(`tier-2 proof-synthesizer on ${lead.id}: confirmed=${synth.confirmed} (${synth.reason})`) }
              } finally { inFlightEscalations -= 1 }
            }
          } else if (!escalateNow && requeuedAfterReject) {
            input.onNote?.(`lead '${lead.id}' re-queued after kernel reject ${lead.kernelRejects}/${rejectThreshold} (not refuted)`)
          } else if (isChoreographyFailure(outcome)) {
            market.recordInconclusive(lead.id) // host choreography / setup failure is not a live denial: never bury the lead
            input.onNote?.(`lead '${lead.id}' inconclusive (choreography/setup failure, not refuted): ${outcome.kernelRejectReasons[0]!.slice(0, 120)}`)
          } else market.recordRefute(lead.id)
        } catch (err) {
          const stopNow = activeStopReason()
          if (stopNow !== null && market.getLead(lead.id)?.status === 'in_flight') {
            releaseIdle(lead, asset)
            halt(stopNow)
          } else {
            market.recordInconclusive(lead.id) // an isolated host error is never evidence against the lead
          }
          input.onNote?.(`lead '${lead.id}' isolated error: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`)
        }
      }
    }
    // Elastic pool: sized from the live queue (`SpendController.recommendedConcurrency`) and grown as hunters stream leads.
    const running = new Set<Promise<void>>()
    const grow = (): void => {
      const queued = market.listQueued().length
      const target = Math.min(Math.max(1, queued), spend.recommendedConcurrency(queued))
      while (running.size < target) { const p: Promise<void> = worker().finally(() => { running.delete(p) }); running.add(p) }
    }
    hunt.onWork = () => { if (haltReason === null && running.size > 0) grow() }
    grow()
    try { while (running.size > 0) await Promise.all([...running]) } finally { hunt.onWork = () => undefined }
  }

  // Closed loop: while operator budget remains, re-queue deepenable leads plus every still-uncovered live operation.
  // Exits only on budget / deadline / abort / host stop, or a pass that adds zero new work (provable exhaustion).
  let closedLoopPass = 0
  const runClosedLoop = async (): Promise<void> => {
    while (haltReason === null && !input.signal?.aborted && (input.shouldStop?.() ?? null) === null && spend.shouldEnterClosedLoop(market.frontierState())) {
      let deepened = 0, swept = 0
      for (const cand of market.listDeepeningCandidates()) if (market.reopenForDeepening(cand.id)) deepened += 1
      for (const lead of buildUncoveredFrontierLeads(input, attemptedOperations)) {
        const res = market.enqueue(lead)
        if (res.accepted && !res.deduplicated) swept += 1
        else if (res.accepted && res.lead && res.lead.status !== 'queued' && res.lead.status !== 'in_flight') attemptedOperations.add(frontierOpKey(lead.origin, lead.operationKey!))
      }
      if (deepened + swept === 0) {
        spend.noteStop('frontier_provably_empty')
        input.onNote?.(`lead-market frontier exhausted after ${closedLoopPass} closed-loop pass(es): no uncovered operations or deepenable leads remain`)
        break
      }
      closedLoopPass = spend.noteClosedLoopPass()
      input.onNote?.(`lead-market closed-loop pass #${closedLoopPass} (${deepened} deepened, ${swept} uncovered operation(s) queued)`)
      await runDrainPass()
    }
  }

  let huntResult: SpecialistAuditorsResult
  try {
    await runDrainPass() // waits on streamed hunter leads until the hunt ends or the run stops
    await runClosedLoop()
    const finalStop = activeStopReason()
    if (finalStop !== null && haltReason === null) halt(finalStop)
  } finally {
    // Cancel background hunters cleanly (turn boundary) whether the sweep finished, stopped, or threw.
    huntResult = await hunt.cancel(haltReason ?? 'lead_market_finished')
  }
  const hunterSummaries = huntResult.hunterSummaries
  for (const h of hunterSummaries) input.onNote?.(`hunter ${h.lensId}: ${h.turns} turn(s), ${h.sourceCalls} source call(s), ${h.liveCalls ? `${h.liveCalls} live call(s) (${h.liveConfirmations ?? 0} verified), ` : ''}${h.leadsEmitted} lead(s), stop=${h.stopReason}${h.streamError ? ` streamError=${h.streamError}` : ''}`)
  if (hunt.streamedLeads() > 0) input.onNote?.(`hunters streamed ${hunt.streamedLeads()} lead(s) into the live market (first after ${hunt.firstLeadAtMs() ?? 0}ms)`)
  if (huntResult.skepticDropped > 0) input.onNote?.(`reachability skeptic dropped ${huntResult.skepticDropped} test-only unreachable lead(s)`)

  return {
    assets: executedAssets,
    market: market.snapshot(),
    spend: spend.snapshot(market.listQueued().length),
    specialistSummaries: huntResult.summaries,
    hunterSummaries,
    topology: huntResult.topology,
    skepticDropped: huntResult.skepticDropped,
    hunterLeadsStreamed: hunt.streamedLeads(),
    ...(hunt.firstLeadAtMs() !== null ? { firstHunterLeadMs: hunt.firstLeadAtMs()! } : {}),
    siblingLeadsEnqueued,
    closedLoopPasses: closedLoopPass,
  }
}
