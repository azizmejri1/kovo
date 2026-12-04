/**
 * V10 Phase 2 — 4 Parallel `'reasoning'` Specialist Auditors.
 *
 * Each specialist focuses on one orthogonal vulnerability domain with a stable prompt-cache prefix
 * (zero volatile per-run data in the system prompt) and routes to Kovo's `'reasoning'` model pool
 * (`resolveProfilePoolForRole('reasoning', profiles)`, falling back to `'tactical'` only when no
 * reasoning profile is configured). Every emitted candidate MUST bind to a concrete `operationKey`;
 * findings without an `operationKey` are retained strictly as `CodeObservation`s and never waste
 * blind HTTP turns.
 */
import type { DataAccessObligation, DataAccessObligationKind } from '../discovery/audit/data-access-obligations.ts'
import { resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { ContextMessage } from './context-fork.ts'
import { HIGH_CONFIDENCE_LEAD_EVIDENCE, LeadMarket, obligationVulnClass, type CodeObservation, type ExecutableLead, type ExecutableLeadInput, type LeadMarketSnapshot, type LeadOracleKind } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { escalateStuckLead, isLeadEligibleForEscalation, type FailedTraceEntry, type ProofSynthesisSubmitVerdict } from './proof-synthesizer.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { SpendController, type SpendControllerTelemetry } from './spend-controller.ts'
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
  /** Stable, cache-friendly system prompt prefix (constant per specialist ID). */
  readonly systemPromptPrefix: string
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
    systemPromptPrefix: [
      'You are Kovo Specialist Auditor #1: Tenant Isolation & Secondary-FK BOLA (defensive verification).',
      'Audit unscoped primary-key reads/updates/deletes and caller-supplied secondary foreign-key bindings (environmentId, projectId, segmentId, organizationId, workspaceId) across TypeScript, Python, Ruby, Go, and Java handlers.',
      'Emit ONLY structured leads via `submit_specialist_leads` bound to an exact concrete `operationKey` (`METHOD /path/template`, `trpc:...`, `graphql:...`, or `next_action:...`).',
      'If a code defect has no reachable live `operationKey`, omit `operationKey` so it is retained as a code observation instead of wasting blind HTTP turns.',
    ].join('\n'),
  },
  {
    id: 'rbac_bfla_authn',
    title: 'Intra-Tenant RBAC / BFLA / AuthN / Token-Scope Specialist',
    focusSummary: 'Role/privilege boundaries (`org_a_member` vs `org_a_owner`), pre-2FA / UI-only guards, missing route-level auth middleware, and overly broad token scopes.',
    obligationKinds: [],
    defaultVulnClass: 'bfla',
    defaultOracle: 'authz',
    allowedOracles: ['authz', 'crypto', 'script_proof'],
    systemPromptPrefix: [
      'You are Kovo Specialist Auditor #2: Intra-Tenant RBAC, BFLA, AuthN & Token-Scope (defensive verification).',
      'Identify routes where low-privilege members (`org_a_member`) can invoke owner/admin mutations (`org_a_owner`), where auth or 2FA checks are enforced only in UI/client code, or where sibling routes enforce a guard that the target route omits.',
      'Emit ONLY structured leads via `submit_specialist_leads` bound to an exact concrete `operationKey`. Retain unmapped findings without `operationKey` as code observations.',
    ].join('\n'),
  },
  {
    id: 'ssrf_injection_xss_storage',
    title: 'SSRF / Injection / Storage / XSS / PDF Sinks Specialist',
    focusSummary: 'Outbound webhook/URL fetchers (OOB SSRF via `mint_canary`/`check_canary`), HTML/PDF renderers, stored/reflected DOM sinks (`browser_verify`), storage Content-Type, and file-path traversal sinks.',
    obligationKinds: [],
    defaultVulnClass: 'ssrf',
    defaultOracle: 'oob',
    allowedOracles: ['oob', 'browser', 'redirect', 'injection', 'script_proof'],
    systemPromptPrefix: [
      'You are Kovo Specialist Auditor #3: SSRF, Injection, Storage, XSS & PDF Sinks (defensive verification).',
      'Map outbound URL/webhook fetchers and PDF/HTML renderers to `oob` (`mint_canary` + `check_canary`), DOM/stored/reflected HTML & CSRF flows to `browser` (`browser_verify`), open redirects to `redirect`, and query/template/path sinks to `injection`.',
      'Emit ONLY structured leads via `submit_specialist_leads` bound to an exact concrete `operationKey`. Retain unmapped sink notes without `operationKey` as code observations.',
    ].join('\n'),
  },
  {
    id: 'state_machine_mass_assignment',
    title: 'State-Machine & Mass-Assignment Specialist',
    focusSummary: 'Permissive schema mass assignment (`z.looseObject`, `permit!`, `extra="allow"`, raw body ORM writes) and multi-step approval/billing/invite/conservation state-machine transitions.',
    obligationKinds: ['permissive_schema_mass_assignment'],
    defaultVulnClass: 'mass_assignment',
    defaultOracle: 'state_conservation',
    allowedOracles: ['state_conservation', 'authz', 'script_proof'],
    systemPromptPrefix: [
      'You are Kovo Specialist Auditor #4: State-Machine & Mass-Assignment (defensive verification).',
      'Audit permissive schema validators (`z.looseObject`, `permit!`, `extra="allow"`, raw body binding into ORM updates) and multi-step approval, billing, credit, redemption, or invite state-machine transitions susceptible to step-skipping or concurrent double-spend.',
      'Emit ONLY structured leads via `submit_specialist_leads` bound to an exact concrete `operationKey`. Retain unmapped observations without `operationKey`.',
    ].join('\n'),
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

const VALID_ORACLES: ReadonlySet<string> = new Set([
  'authz', 'oob', 'browser', 'redirect', 'state_conservation', 'crypto', 'injection', 'script_proof',
])

function normalizeOracle(raw: unknown, fallback: LeadOracleKind): LeadOracleKind {
  return typeof raw === 'string' && VALID_ORACLES.has(raw.trim().toLowerCase())
    ? (raw.trim().toLowerCase() as LeadOracleKind)
    : fallback
}

function routeForObligation(ob: DataAccessObligation, routes: readonly GridRoute[]): GridRoute | undefined {
  const modelLower = ob.model.trim().toLowerCase()
  const symLower = ob.enclosingSymbol.trim().toLowerCase()
  return routes.find(r => {
    const p = r.pathTemplate.toLowerCase()
    return (modelLower.length >= 3 && p.includes(modelLower)) || (symLower.length >= 4 && p.includes(symLower))
  })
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
      const normPath = normalizePathTemplate(matched.pathTemplate)
      leads.push({
        id: `spec_${spec.id}_${ob.id}`,
        operationKey: `${matched.method.toUpperCase()} ${normPath}`,
        origin: matched.origin,
        method: matched.method,
        pathTemplate: normPath,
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

function buildSpecialistUserBrief(spec: SpecialistAuditorConfig, input: SpecialistAuditorRunInput): string {
  const routesSample = input.routes.slice(0, 40).map(r => `- ${r.method.toUpperCase()} ${normalizePathTemplate(r.pathTemplate)} (${r.origin})`)
  const obsSlice = (input.obligations ?? [])
    .filter(o => spec.obligationKinds.length === 0 || spec.obligationKinds.includes(o.kind))
    .slice(0, 24)
    .map(o => `- [${o.kind}] ${o.model} at ${o.file}:${o.line} (${o.enclosingSymbol}): missing=${o.missingPredicates.join(',') || o.secondaryFkFields.join(',')}`)
  const personas = input.principals.map(p => `${p.id}(${p.role}/${p.privilegeTier})`).join(', ')
  return [
    `Specialist task: ${spec.title}`,
    `Focus: ${spec.focusSummary}`,
    `Personas: ${personas || 'anon'}`,
    `Known routes (${routesSample.length} of ${input.routes.length}):`,
    ...(routesSample.length > 0 ? routesSample : ['- (no routes discovered yet)']),
    ...(obsSlice.length > 0 ? [`Relevant data-access obligations (${obsSlice.length}):`, ...obsSlice] : []),
    'Call `submit_specialist_leads` with your concrete operationKey-bound leads (or `complete` if none apply).',
  ].join('\n')
}

function parseSpecialistActions(
  spec: SpecialistAuditorConfig,
  actions: readonly InvestigatorAction[],
  personas: readonly string[],
  defaultOrigin?: string,
): { leads: ExecutableLeadInput[]; observations: CodeObservation[] } {
  const leads: ExecutableLeadInput[] = []
  const observations: CodeObservation[] = []
  let idx = 0
  for (const action of actions) {
    if (action.tool !== 'submit_specialist_leads') continue
    const rawLeads = Array.isArray(action.leads) ? action.leads : []
    for (const item of rawLeads) {
      if (!item || typeof item !== 'object') continue
      const opKey = typeof item.operationKey === 'string' ? item.operationKey.trim() : ''
      const vulnClass = typeof item.vulnClass === 'string' && item.vulnClass.trim() ? item.vulnClass.trim().toLowerCase() : spec.defaultVulnClass
      const targetOracle = normalizeOracle(item.targetOracle, spec.defaultOracle)
      const handlerFileLine = typeof item.handlerFileLine === 'string' && item.handlerFileLine.trim() ? item.handlerFileLine.trim() : undefined
      const missingCheck = typeof item.missingCheck === 'string' && item.missingCheck.trim() ? item.missingCheck.trim() : undefined
      const summary = typeof item.summary === 'string' && item.summary.trim() ? item.summary.trim() : undefined
      idx += 1
      if (!opKey) {
        observations.push({
          id: `obs_${spec.id}_llm_${idx}`,
          vulnClass,
          targetOracle,
          ...(handlerFileLine ? { handlerFileLine } : {}),
          ...(missingCheck ? { missingCheck } : {}),
          specialistId: spec.id,
          ...(summary ? { summary } : {}),
        })
        continue
      }
      const parts = opKey.split(/\s+/)
      const method = parts.length >= 2 && parts[1]!.startsWith('/') ? parts[0]!.toUpperCase() : undefined
      const pathTemplate = parts.length >= 2 && parts[1]!.startsWith('/') ? normalizePathTemplate(parts[1]!) : undefined
      leads.push({
        id: `spec_${spec.id}_llm_${idx}`,
        operationKey: opKey,
        ...(typeof item.origin === 'string' && item.origin.trim() ? { origin: item.origin.trim().toLowerCase() } : defaultOrigin ? { origin: defaultOrigin } : {}),
        ...(method ? { method } : {}),
        ...(pathTemplate ? { pathTemplate } : {}),
        vulnClass,
        targetOracle,
        ...(handlerFileLine ? { handlerFileLine } : {}),
        ...(typeof item.obligationKind === 'string' && item.obligationKind.trim() ? { obligationKind: item.obligationKind.trim() } : {}),
        ...(missingCheck ? { missingCheck } : {}),
        requiredPersonas: Array.isArray(item.requiredPersonas) && item.requiredPersonas.length > 0
          ? item.requiredPersonas.filter((p: unknown): p is string => typeof p === 'string' && p.trim().length > 0)
          : personas,
        evidenceStrength: typeof item.confidence === 'number' && Number.isFinite(item.confidence) ? item.confidence : 0.8,
        specialistId: spec.id,
        ...(summary ? { summary } : {}),
      })
    }
  }
  return { leads, observations }
}

function syntheticSpecialistAsset(spec: SpecialistAuditorConfig, input: SpecialistAuditorRunInput): CrownJewelAsset {
  return {
    assetId: `asset_specialist_${spec.id}`,
    category: spec.id,
    title: spec.title,
    origins: [...input.allowedOrigins],
    routes: input.routes.slice(0, 24),
    principals: [...input.principals],
    invariants: [],
    crossServiceSecretFlows: [],
    asymmetryCount: 0,
    score: 100,
  }
}

/** Run all 4 orthogonal specialist auditors in parallel, routing LLM turns to the `'reasoning'` pool. */
export async function runSpecialistAuditors(input: SpecialistAuditorRunInput): Promise<SpecialistAuditorsResult> {
  const personas = input.principals.map(p => p.id)
  const defaultOrigin = input.allowedOrigins[0]

  const perSpec = await Promise.all(SPECIALIST_AUDITORS.map(async spec => {
    const det = deterministicLeadsForSpecialist(spec, input)
    const leads: ExecutableLeadInput[] = [...det.leads]
    const observations: CodeObservation[] = [...det.observations]
    let llmInvoked = false
    let error: string | undefined

    const canCallLlm = Boolean(
      input.turnDriver
      && !input.signal?.aborted
      && (input.spendController ? input.spendController.canSpendFromPool('reasoning', 0.02) : true),
    )

    if (canCallLlm && input.turnDriver) {
      llmInvoked = true
      const messages: ContextMessage[] = [
        { role: 'system', content: spec.systemPromptPrefix },
        { role: 'user', content: buildSpecialistUserBrief(spec, input) },
      ]
      try {
        const actions = await input.turnDriver({
          asset: syntheticSpecialistAsset(spec, input),
          branchId: `specialist_${spec.id}`,
          turn: 1,
          messages,
          toolNames: ['submit_specialist_leads', 'complete'],
          role: 'reasoning',
        })
        const parsed = parseSpecialistActions(spec, actions, personas, defaultOrigin)
        leads.push(...parsed.leads)
        observations.push(...parsed.observations)
      } catch (err) {
        error = (err instanceof Error ? err.message : String(err)).slice(0, 180)
      }
    }

    return {
      leads,
      observations,
      summary: {
        specialistId: spec.id,
        leadsEmitted: leads.length,
        observationsRetained: observations.length,
        llmInvoked,
        ...(error ? { error } : {}),
      } satisfies SpecialistRunSummary,
    }
  }))

  return {
    leads: perSpec.flatMap(r => r.leads),
    observations: perSpec.flatMap(r => r.observations),
    summaries: perSpec.map(r => r.summary),
  }
}

/** Minimum leads re-queued per closed-loop pass (scaled up by `2 x recommendedConcurrency`). */
const CLOSED_LOOP_MIN_BATCH = 16
const SSRF_PATH_HINTS: readonly string[] = ['url', 'webhook', 'callback', 'fetch', 'import', 'proxy', 'integration', 'preview']

/**
 * Deterministic closed-loop sweep frontier over ALL routes and route-matched obligations (paginated by the caller):
 * tier 0 obligations + cross-tenant isolation, tier 1 intra-tenant RBAC / BFLA, tier 2 SSRF / injection / stateful mutation.
 */
export function buildClosedLoopSweepLeads(input: Pick<LeadMarketSweepInput, 'routes' | 'principals' | 'obligations'>): ExecutableLeadInput[] {
  const personas = input.principals.map(p => p.id)
  const tiers: ExecutableLeadInput[][] = [[], [], []]
  const push = (tier: number, r: GridRoute, vulnClass: string, targetOracle: LeadOracleKind, evidenceStrength: number, extra: Partial<ExecutableLeadInput> = {}): void => {
    const pathTemplate = normalizePathTemplate(r.pathTemplate), method = r.method.toUpperCase()
    tiers[tier]!.push({
      operationKey: `${method} ${pathTemplate}`, origin: r.origin, method, pathTemplate, vulnClass, targetOracle, requiredPersonas: personas, evidenceStrength,
      summary: `Closed-loop ${vulnClass} sweep on ${method} ${pathTemplate}`, ...extra,
    })
  }
  for (const ob of input.obligations ?? []) {
    const r = routeForObligation(ob, input.routes)
    if (r) push(0, r, obligationVulnClass(ob.kind), 'authz', 0.6, { handlerFileLine: `${ob.file}:${ob.line}`, obligationKind: ob.kind, summary: ob.summary })
  }
  const seen = new Set<string>()
  for (const r of input.routes) {
    const key = `${r.origin.toLowerCase()}|${r.method.toUpperCase()} ${normalizePathTemplate(r.pathTemplate)}`
    if (seen.has(key)) continue
    seen.add(key)
    push(0, r, 'cross_tenant_data_access', 'authz', 0.45)
    push(1, r, r.isMutation ? 'privilege_escalation' : 'bfla', 'authz', 0.42)
    const lowerPath = r.pathTemplate.toLowerCase()
    if (SSRF_PATH_HINTS.some(h => lowerPath.includes(h))) push(2, r, 'ssrf', 'oob', 0.45)
    if (r.isMutation && !r.isAuthInfra) {
      push(2, r, 'mass_assignment', 'state_conservation', 0.4)
      push(2, r, 'injection', 'injection', 0.38)
    }
  }
  return tiers.flat()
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
  readonly onNote?: (note: string) => void
}

/** Consecutive zero-turn focused branches that prove the turn driver is exhausted (halts the drain, leads stay queued). */
export const EMPTY_BRANCH_EXHAUSTION_STREAK = 2
/** Live probes a high-confidence lead must spend without a confirm before its branch counts as a setup wall. */
export const SETUP_WALL_MIN_LIVE_ATTEMPTS = 2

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
  const parts: string[] = []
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
}

/**
 * Full v10 Phase-2 Lead Market execution driver (extracted from `option7-coordinator.ts` for the 800-LOC cap):
 *   1. Runs the 4 parallel `'reasoning'` Specialist Auditors to emit `operationKey`-bound `ExecutableLead`s.
 *   2. Seeds the `LeadMarket` (250-lead priority queue) with online Beta-posterior value-per-dollar scoring.
 *   3. Drains leads concurrently at `SpendController.recommendedConcurrency()` (8–12 in Flash-only fallback),
 *      escalating stuck leads (`>=2` kernel rejects with `missingEvidence`; `>=1` or a detected setup wall on a
 *      high-confidence lead) to Tier-2 `ProofSynthesizer`. Stops popping the instant the host / turn driver stops
 *      (or `EMPTY_BRANCH_EXHAUSTION_STREAK` zero-turn branches); never-run leads go back to the queue, never refuted.
 *   4. Runs bounded multi-round closed-loop passes (Wave-2 deepening + paginated uncovered-route sweeps across
 *      tenancy / RBAC / SSRF / injection / stateful classes) while `>25%` USD & wall-clock remain.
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
  const market = new LeadMarket()
  const specRes = await runSpecialistAuditors({
    routes: input.routes,
    principals: input.principals,
    allowedOrigins: input.allowedOrigins,
    ...(input.obligations ? { obligations: input.obligations } : {}),
    ...(input.authXRay !== undefined ? { authXRay: input.authXRay } : {}),
    ...(input.codeAuditHypotheses ? { codeAuditHypotheses: input.codeAuditHypotheses } : {}),
    ...(input.turnDriver !== undefined ? { turnDriver: input.turnDriver } : {}),
    spendController: spend,
    ...(input.signal ? { signal: input.signal } : {}),
  })
  for (const lead of specRes.leads) market.enqueue(lead)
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

  const executedAssets: CrownJewelAsset[] = []
  // Run-wide halt latch: once the turn driver is provably exhausted no worker pops another lead (no zombie empty turns).
  let haltReason: string | null = null, zeroTurnStreak = 0, verifyScriptCapExhausted = false, inFlightEscalations = 0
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
    input.onNote?.(`lead-market halted: ${reason} (${market.listQueued().length} lead(s) left queued, not refuted)`)
  }
  /** Branch that never ran (driver served nothing): release the lead back to the queue instead of refuting it. */
  const releaseIdle = (lead: ExecutableLead, asset: CrownJewelAsset): void => {
    market.releaseUnattempted(lead.id)
    const idx = executedAssets.lastIndexOf(asset)
    if (idx >= 0) executedAssets.splice(idx, 1)
  }
  const runDrainPass = async (): Promise<void> => {
    const concurrency = Math.min(Math.max(1, market.listQueued().length), spend.recommendedConcurrency(market.listQueued().length))
    const worker = async (): Promise<void> => {
      while (true) {
        if (haltReason !== null) return
        if (input.signal?.aborted) return
        const hostStop = input.shouldStop?.() ?? null
        if (hostStop !== null) {
          input.onNote?.(`lead-market stopped: ${hostStop}`)
          return
        }
        const stop = spend.evaluateStop(market.frontierState())
        if (stop.shouldStop) {
          input.onNote?.(`lead-market stopped: ${stop.reason}`)
          return
        }
        const lead = market.popNext()
        if (!lead) return
        const asset = market.toFocusedAsset(lead, input.routes, input.principals)
        executedAssets.push(asset)
        try {
          const outcome = await input.runFocusedAsset(asset, lead)
          if (outcome.confirmedDelta > 0) {
            zeroTurnStreak = 0
            market.recordConfirm(lead.id)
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
          const hitSetupWall = outcome.hitSetupWall === true || detectLeadSetupWall(lead, outcome)
          let escalateNow = false
          for (const rej of outcome.kernelRejectReasons) {
            const r = market.recordKernelReject(lead.id, rej, { ...(hitSetupWall ? { hitSetupWall: true } : {}) })
            if (r.shouldEscalate) escalateNow = true
          }
          if (!escalateNow && hitSetupWall && isLeadEligibleForEscalation(lead, { hitSetupWall: true })) {
            escalateNow = true
          }
          if (escalateNow && input.turnDriver && wrappedSubmitVerifyScript) {
            const budgetSnap = input.submitVerifyScript?.getScriptBudget?.()
            const remainingScripts = input.getRemainingVerifyScriptBudget
              ? input.getRemainingVerifyScriptBudget()
              : (budgetSnap ? budgetSnap.remaining : Number.POSITIVE_INFINITY)
            if (verifyScriptCapExhausted || (Number.isFinite(remainingScripts) && remainingScripts - inFlightEscalations <= 0)) {
              market.recordRefute(lead.id)
              const capInfo = budgetSnap ? `used=${budgetSnap.used}/${budgetSnap.cap}` : `remaining=${Math.max(0, remainingScripts)}`
              input.onNote?.(`tier-2 proof-synthesizer skipped on ${lead.id}: verify_script_cap_reached (${capInfo})`)
            } else {
              market.markEscalated(lead.id)
              inFlightEscalations += 1
              try {
                const targetOrigin = lead.origin ?? asset.origins[0] ?? input.allowedOrigins[0]
                const handlerSlice = resolveLeadHandlerSlice(lead, asset, outcome, input)
                const synth = await escalateStuckLead({
                  lead, asset, failedTrace: outcome.failedTrace, ...(targetOrigin ? { targetOrigin } : {}),
                  availablePersonas: input.principals, ...(handlerSlice ? { handlerSlice } : {}),
                  turnDriver: input.turnDriver, submitVerifyScript: wrappedSubmitVerifyScript,
                  spendController: spend, shouldStop: activeStopReason, ...(input.signal ? { signal: input.signal } : {}),
                })
                market.resolveEscalation(lead.id, synth.confirmed)
                input.onNote?.(`tier-2 proof-synthesizer on ${lead.id}: confirmed=${synth.confirmed} (${synth.reason})`)
              } finally { inFlightEscalations -= 1 }
            }
          } else {
            market.recordRefute(lead.id)
          }
        } catch (err) {
          const stopNow = activeStopReason()
          if (stopNow !== null && market.getLead(lead.id)?.status === 'in_flight') {
            releaseIdle(lead, asset)
            halt(stopNow)
          } else {
            market.recordRefute(lead.id)
          }
          input.onNote?.(`lead '${lead.id}' isolated error: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`)
        }
      }
    }
    await Promise.all(Array.from({ length: concurrency }, () => worker()))
  }

  await runDrainPass()
  // Bounded multi-round closed loop: each pass re-queues capped Wave-2 deepening leads, then the next page of uncovered
  // route x oracle-class sweep leads. Exits on pass cap, USD / wall-clock floor, abort, host stop, or a pass adding 0 leads.
  const sweepQueue = buildClosedLoopSweepLeads(input)
  const maxPasses = Math.min(spend.maxClosedLoopPasses, spend.maxDynamicRounds())
  let cursor = 0, closedLoopPass = 0
  while (closedLoopPass < maxPasses && haltReason === null && !input.signal?.aborted && (input.shouldStop?.() ?? null) === null
    && spend.shouldEnterClosedLoop(market.frontierState())) {
    const batch = Math.max(CLOSED_LOOP_MIN_BATCH, 2 * spend.recommendedConcurrency(market.listQueued().length))
    let deepened = 0, swept = 0
    for (const cand of market.listDeepeningCandidates().slice(0, Math.ceil(batch / 2))) if (market.reopenForDeepening(cand.id)) deepened += 1
    while (cursor < sweepQueue.length && deepened + swept < batch) {
      const res = market.enqueue(sweepQueue[cursor++]!)
      if (res.accepted && !res.deduplicated) swept += 1
    }
    if (deepened + swept === 0) {
      input.onNote?.(`lead-market closed loop exhausted after ${closedLoopPass} pass(es): no uncovered routes or deepenable leads remain`)
      break
    }
    closedLoopPass = spend.noteClosedLoopPass()
    input.onNote?.(`lead-market closed-loop pass #${closedLoopPass} (${deepened} deepened, ${swept} swept; ${sweepQueue.length - cursor} sweep lead(s) pending)`)
    await runDrainPass()
  }
  if (closedLoopPass >= maxPasses && cursor < sweepQueue.length) {
    input.onNote?.(`lead-market closed loop truncated at ${maxPasses} pass(es) with ${sweepQueue.length - cursor} sweep lead(s) unvisited`)
  }

  return {
    assets: executedAssets,
    market: market.snapshot(),
    spend: spend.snapshot(market.listQueued().length),
    specialistSummaries: specRes.summaries,
  }
}
