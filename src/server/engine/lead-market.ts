/**
 * V10 Phase 2 — Priority Lead Market (`LeadMarket`).
 *
 * Bounded priority queue (up to 250 `ExecutableLead` items, never 10–12) scored by online Beta-posterior
 * expected value per dollar:
 *
 *     priorityScore = P(confirm | vulnClass, evidence) * severityWeight / expectedCostUsd
 *
 * Updates posteriors online as leads confirm or refute, tracks kernel rejection counts to trigger Tier-2
 * `ProofSynthesizer` escalation after `>= 2` rejections with `missingEvidence` (`>= 1` on a high-confidence lead, or a setup wall),
 * retains leads without an `operationKey` strictly as `CodeObservation`s (never wasting blind HTTP turns),
 * and provides a thin fallback unmapped-endpoint sweeper for black-box-only targets with zero source/schema leads.
 */
import type { DataAccessObligation, DataAccessObligationKind } from '../discovery/audit/data-access-obligations.ts'
import type { CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import { focusedWireHints, matchObligationRoute, resolveLeadWireRoute, routeLeadBinding } from './lead-operation-binding.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { FOCUSED_LEAD_ASSET_ID_PREFIX } from './source-call-budgets.ts'
import type { SpendFrontierSnapshot } from './spend-controller.ts'
import {
  synthesizeWorkflowPlans,
  workflowPlanToLeadInput,
  type WorkflowPlan,
  type WorkflowSynthesisInput,
} from './workflow-synthesizer.ts'

export const MAX_LEAD_MARKET_CAPACITY = 250
export const LEAD_ESCALATION_REJECT_THRESHOLD = 2
/** High-confidence leads (`evidenceStrength >= 0.7`) escalate to Tier-2 after ONE compiled kernel reject (or a setup wall). */
export const HIGH_CONFIDENCE_LEAD_EVIDENCE = 0.7
export const leadEscalationRejectThreshold = (evidenceStrength: number): number => (evidenceStrength >= HIGH_CONFIDENCE_LEAD_EVIDENCE ? 1 : LEAD_ESCALATION_REJECT_THRESHOLD)
/** Per-lead Wave-2 deepening cap: a high-signal unconfirmed lead is re-queued at most once (never loops). */
export const MAX_LEAD_DEEPENINGS = 1
const WORKFLOW_SPECIALIST_ID = 'workflow_synthesizer' // stamped by `workflowPlanToLeadInput`

export type LeadOracleKind =
  | 'authz'
  | 'oob'
  | 'browser'
  | 'redirect'
  | 'state_conservation'
  | 'crypto'
  | 'injection'
  | 'script_proof'

/** Hunter-discovered wire format handed off with a lead so investigators never re-derive it (secret-free, bounded). */
export interface LeadWireDossier {
  readonly handlerFileLine?: string
  /** Exact request shape (method, path, content-type, body) — credential headers are redacted at parse time. */
  readonly wireExemplar?: string
  readonly setupSteps?: readonly string[]
  readonly suspectedOracle?: LeadOracleKind
}

export type ExecutableLeadStatus = 'queued' | 'in_flight' | 'confirmed' | 'refuted' | 'escalated_resolved'

export interface ExecutableLead {
  readonly id: string
  readonly operationKey: string
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly vulnClass: string
  readonly targetOracle: LeadOracleKind
  readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string
  readonly missingCheck?: string
  readonly requiredPersonas: readonly string[]
  readonly expectedCostUsd: number
  readonly severityWeight: number
  readonly evidenceStrength: number
  readonly specialistId?: string
  readonly summary?: string
  readonly wireDossier?: LeadWireDossier
  priorityScore: number
  attempts: number
  kernelRejects: number
  escalated: boolean
  status: ExecutableLeadStatus
  missingEvidenceHistory: string[]
}

export interface ExecutableLeadInput {
  readonly id?: string
  readonly operationKey?: string
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly vulnClass: string
  readonly targetOracle: LeadOracleKind
  readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string
  readonly missingCheck?: string
  readonly requiredPersonas?: readonly string[]
  readonly expectedCostUsd?: number
  readonly severityWeight?: number
  readonly evidenceStrength?: number
  readonly specialistId?: string
  readonly summary?: string
  readonly wireDossier?: LeadWireDossier
}

/** Retained white-box observation lacking a bound `operationKey` — never wastes blind HTTP turns. */
export interface CodeObservation {
  readonly id: string
  readonly vulnClass: string
  readonly targetOracle: LeadOracleKind
  readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string
  readonly missingCheck?: string
  readonly specialistId?: string
  readonly summary?: string
  readonly wireDossier?: LeadWireDossier
}

export interface BetaPosterior { alpha: number; beta: number }

export interface LeadEnqueueResult {
  readonly accepted: boolean
  readonly lead?: ExecutableLead
  readonly observation?: CodeObservation
  readonly deduplicated?: boolean
  readonly evictedId?: string
}

/** `ingestWorkflowPlans` outcome counts (`superseded` = raw queued leads replaced by a workflow lead on the same operation). */
export interface WorkflowIngestResult {
  readonly ingested: number; readonly deduplicated: number; readonly superseded: number; readonly rejected: number; readonly leadIds: readonly string[]
}

export interface LeadKernelRejectResult {
  readonly lead: ExecutableLead | null; readonly kernelRejects: number; readonly shouldEscalate: boolean; readonly escalationReason?: string
}

export interface LeadMarketSnapshot {
  readonly totalQueued: number
  readonly totalInFlight: number
  readonly totalConfirmed: number
  readonly totalRefuted: number
  readonly totalEscalated: number
  readonly observationsRetained: number
  readonly truncatedCount: number
  readonly topLeads: ReadonlyArray<{ readonly id: string; readonly operationKey: string; readonly vulnClass: string; readonly priorityScore: number }>
}

const SEVERITY_WEIGHT_BY_CLASS: Readonly<Record<string, number>> = {
  cross_tenant_data_access: 10.0, bola: 9.5, secondary_fk_bola: 9.5, privilege_escalation: 9.5, bfla: 9.0, broken_access_control: 8.5,
  authn_bypass: 9.5, ssrf: 9.0, oob_ssrf: 9.0, sqli: 9.5, command_injection: 10.0, injection: 9.0, stored_xss: 8.0, reflected_xss: 7.0,
  xss: 7.5, csrf: 6.5, open_redirect: 5.5, mass_assignment: 8.5, economic_conservation: 9.0, state_machine_bypass: 8.5,
  webhook_forgery: 9.0, cryptographic_scope_replay: 8.5,
}

const DEFAULT_COST_BY_ORACLE: Readonly<Record<LeadOracleKind, number>> = {
  authz: 0.08, oob: 0.10, browser: 0.12, redirect: 0.07, state_conservation: 0.14, crypto: 0.12, injection: 0.10, script_proof: 0.18,
}

/** Single authoritative data-access obligation kind -> lead vuln class mapping (seeding, specialists, closed-loop sweeps). */
export const obligationVulnClass = (kind: DataAccessObligationKind | string): string =>
  kind === 'permissive_schema_mass_assignment' ? 'mass_assignment' : kind === 'unverified_secondary_fk_binding' ? 'secondary_fk_bola' : 'cross_tenant_data_access'

const clamp = (n: number, lo: number, hi: number): number => Math.max(lo, Math.min(hi, n))
const normalizeKey = (raw?: string): string => (typeof raw === 'string' ? raw.trim() : '')
const normalizeClass = (raw: string): string => raw.trim().toLowerCase() || 'broken_access_control'

function inferOracleForVulnClass(vulnClass: string, sinkKind?: string): LeadOracleKind {
  const vc = vulnClass.toLowerCase()
  const sk = (sinkKind ?? '').toLowerCase()
  if (vc.includes('ssrf') || vc.includes('oob') || sk === 'outbound_fetch' || sk === 'webhook') return 'oob'
  if (vc.includes('xss') || vc.includes('csrf') || vc.includes('dom')) return 'browser'
  if (vc.includes('redirect') || sk === 'redirect') return 'redirect'
  if (vc.includes('race') || vc.includes('conservation') || vc.includes('state_machine')) return 'state_conservation'
  if (vc.includes('hmac') || vc.includes('crypto') || vc.includes('forgery')) return 'crypto'
  if (vc.includes('sql') || vc.includes('inject') || vc.includes('ssti') || vc.includes('rce') || vc.includes('path_traversal')) return 'injection'
  return 'authz'
}

function invariantKindForLead(lead: Pick<ExecutableLead, 'vulnClass' | 'targetOracle'>): SecurityInvariantKind {
  const vc = lead.vulnClass.toLowerCase()
  if (vc.includes('tenant') || vc.includes('bola') || vc.includes('idor') || vc.includes('secondary_fk')) return 'tenant_isolation'
  if (lead.targetOracle === 'state_conservation') return 'state_conservation'
  if (lead.targetOracle === 'crypto') return 'trust_boundary_forgery'
  if (lead.targetOracle === 'oob' || lead.targetOracle === 'browser' || lead.targetOracle === 'injection') return 'input_execution_safety'
  if (vc.includes('revok') || vc.includes('token') || vc.includes('session')) return 'credential_revocation'
  return 'privilege_boundary'
}

function operationKeyFromHypothesis(h: CodeAuditHypothesis): string {
  const method = (h.method ?? '').trim().toUpperCase()
  const raw = typeof h.routeOrAction === 'string' ? h.routeOrAction.trim() : ''
  // Multiplexed wire paths (one page / GraphQL endpoint, many operations) keep their per-operation fragment.
  const frag = /#((?:next-action|gql|graphql):\S+)/i.exec(raw)?.[1]
  const path = typeof h.pathTemplate === 'string' && h.pathTemplate.trim().startsWith('/') ? normalizePathTemplate(h.pathTemplate.trim()) : ''
  if (path) return `${method || 'GET'} ${path}${frag ? `#${frag}` : ''}`
  if (raw.startsWith('trpc:') || raw.startsWith('graphql:') || raw.startsWith('next_action:')) return raw
  const parts = raw.split(/\s+/).filter(Boolean)
  if (parts.length >= 2 && parts[1]!.startsWith('/')) return `${parts[0]!.toUpperCase()} ${normalizePathTemplate(parts[1]!)}${frag ? `#${frag}` : ''}`
  if (parts.length === 1 && parts[0]!.startsWith('/')) return `GET ${normalizePathTemplate(parts[0]!)}${frag ? `#${frag}` : ''}`
  return ''
}

export class LeadMarket {
  /** Active cap (`queued` + `in_flight`); resolved leads stop counting so closed-loop passes keep enqueuing up to `hardCapacity` (finite OOM bound). */
  readonly capacity: number
  readonly hardCapacity: number
  private readonly leads = new Map<string, ExecutableLead>()
  private readonly dedupIndex = new Map<string, string>()
  private readonly observations: CodeObservation[] = []
  private readonly posteriors = new Map<string, BetaPosterior>()
  private readonly catalogOperations = new Set<string>()
  private readonly resolvedOperations = new Set<string>()
  private readonly trackedObligations = new Set<string>()
  private readonly resolvedObligations = new Set<string>()
  private readonly deepenings = new Map<string, number>()
  private readonly probeSignals = new Map<string, number>()
  private seq = 0
  private truncatedCount = 0

  constructor(options: { readonly capacity?: number } = {}) {
    const raw = typeof options.capacity === 'number' && Number.isFinite(options.capacity) && options.capacity > 0
      ? Math.floor(options.capacity)
      : MAX_LEAD_MARKET_CAPACITY
    this.capacity = Math.min(MAX_LEAD_MARKET_CAPACITY, Math.max(1, raw))
    this.hardCapacity = Math.max(this.capacity * 4, 1000)
  }

  /** Current Beta(alpha, beta) posterior parameters for a vulnerability class. */
  getPosterior(vulnClass: string): BetaPosterior {
    const key = normalizeClass(vulnClass)
    let p = this.posteriors.get(key)
    if (!p) {
      p = { alpha: 1.5, beta: 2.0 }
      this.posteriors.set(key, p)
    }
    return { ...p }
  }

  /** Online confirmation probability `P(confirm | vulnClass, evidence)` in (0, 1). */
  estimateConfirmProbability(vulnClass: string, evidenceStrength: number): number {
    const p = this.getPosterior(vulnClass)
    const ev = clamp(Number.isFinite(evidenceStrength) ? evidenceStrength : 0.5, 0.05, 1.0)
    const alphaEff = p.alpha + ev * 1.5
    const betaEff = p.beta + (1 - ev) * 0.5
    return alphaEff / (alphaEff + betaEff)
  }

  /** Compute expected value per dollar: `P(confirm | vulnClass, evidence) * severityWeight / expectedCostUsd`. */
  scoreLead(lead: Pick<ExecutableLead, 'vulnClass' | 'evidenceStrength' | 'severityWeight' | 'expectedCostUsd' | 'attempts' | 'escalated'>): number {
    const prob = this.estimateConfirmProbability(lead.vulnClass, lead.evidenceStrength)
    const cost = Math.max(0.01, Number.isFinite(lead.expectedCostUsd) ? lead.expectedCostUsd : 0.1)
    const decay = 1 / (1 + Math.max(0, lead.attempts) * 0.45)
    const escalationBoost = lead.escalated ? 1.25 : 1.0
    const raw = ((prob * lead.severityWeight) / cost) * decay * escalationBoost
    return Math.round(raw * 1000) / 1000
  }

  /** Register catalog operations or obligations so `frontierState()` can prove genuine frontier exhaustion. */
  registerFrontierUnits(input: { readonly operationKeys?: readonly string[]; readonly obligationIds?: readonly string[] }): void {
    for (const op of input.operationKeys ?? []) {
      const k = op.trim()
      if (k) this.catalogOperations.add(k)
    }
    for (const ob of input.obligationIds ?? []) {
      const k = ob.trim()
      if (k) this.trackedObligations.add(k)
    }
  }

  /** Enqueue one structured lead. Leads without an `operationKey` are retained as `CodeObservation`s, never queued. */
  enqueue(input: ExecutableLeadInput): LeadEnqueueResult {
    const operationKey = normalizeKey(input.operationKey)
    const vulnClass = normalizeClass(input.vulnClass)
    if (!operationKey) {
      const obs: CodeObservation = {
        id: input.id?.trim() || `obs_${++this.seq}`,
        vulnClass,
        targetOracle: input.targetOracle,
        ...(input.handlerFileLine ? { handlerFileLine: input.handlerFileLine } : {}),
        ...(input.obligationKind ? { obligationKind: input.obligationKind } : {}),
        ...(input.missingCheck ? { missingCheck: input.missingCheck } : {}),
        ...(input.specialistId ? { specialistId: input.specialistId } : {}),
        ...(input.summary ? { summary: input.summary } : {}),
        ...(input.wireDossier ? { wireDossier: input.wireDossier } : {}),
      }
      if (this.observations.length < MAX_LEAD_MARKET_CAPACITY * 2) this.observations.push(obs)
      return { accepted: false, observation: obs }
    }

    this.catalogOperations.add(operationKey)
    const dedupKey = `${operationKey}|${vulnClass}|${input.targetOracle}`
    const existingId = this.dedupIndex.get(dedupKey)
    if (existingId) {
      const existing = this.leads.get(existingId)
      if (existing) {
        const nextEv = clamp(input.evidenceStrength ?? 0.5, 0.05, 1.0)
        // A duplicate that brings a hunter wire dossier the queued lead lacks hands it over (never lost on dedup).
        const dossier = !existing.wireDossier && input.wireDossier ? { wireDossier: input.wireDossier } : {}
        if (nextEv > existing.evidenceStrength || dossier.wireDossier) {
          const evidenceStrength = Math.max(nextEv, existing.evidenceStrength)
          const upgraded: ExecutableLead = {
            ...existing, ...dossier,
            evidenceStrength,
            priorityScore: this.scoreLead({ ...existing, evidenceStrength }),
          }
          this.leads.set(existingId, upgraded)
          return { accepted: true, lead: upgraded, deduplicated: true }
        }
        return { accepted: true, lead: existing, deduplicated: true }
      }
    }

    const severityWeight = typeof input.severityWeight === 'number' && Number.isFinite(input.severityWeight) && input.severityWeight > 0
      ? input.severityWeight
      : (SEVERITY_WEIGHT_BY_CLASS[vulnClass] ?? 7.5)
    const expectedCostUsd = typeof input.expectedCostUsd === 'number' && Number.isFinite(input.expectedCostUsd) && input.expectedCostUsd > 0
      ? input.expectedCostUsd
      : (DEFAULT_COST_BY_ORACLE[input.targetOracle] ?? 0.1)
    const evidenceStrength = clamp(
      typeof input.evidenceStrength === 'number' && Number.isFinite(input.evidenceStrength) ? input.evidenceStrength : 0.55,
      0.05,
      1.0,
    )

    const id = input.id?.trim() || `lead_${++this.seq}`
    const lead: ExecutableLead = {
      id,
      operationKey,
      ...(input.origin ? { origin: input.origin.trim().toLowerCase() } : {}),
      ...(input.method ? { method: input.method.trim().toUpperCase() } : {}),
      ...(input.pathTemplate ? { pathTemplate: normalizePathTemplate(input.pathTemplate) } : {}),
      vulnClass,
      targetOracle: input.targetOracle,
      ...(input.handlerFileLine ? { handlerFileLine: input.handlerFileLine } : {}),
      ...(input.obligationKind ? { obligationKind: input.obligationKind } : {}),
      ...(input.missingCheck ? { missingCheck: input.missingCheck } : {}),
      requiredPersonas: input.requiredPersonas ? [...input.requiredPersonas] : [],
      expectedCostUsd,
      severityWeight,
      evidenceStrength,
      ...(input.specialistId ? { specialistId: input.specialistId } : {}),
      ...(input.summary ? { summary: input.summary } : {}),
      ...(input.wireDossier ? { wireDossier: input.wireDossier } : {}),
      priorityScore: 0, attempts: 0, kernelRejects: 0, escalated: false, status: 'queued', missingEvidenceHistory: [],
    }
    lead.priorityScore = this.scoreLead(lead)

    let evictedId: string | undefined
    if (this.atCapacity()) {
      const lowest = this.lowestPriorityQueued()
      if (!lowest || lowest.priorityScore >= lead.priorityScore) {
        this.truncatedCount += 1
        return { accepted: false }
      }
      this.leads.delete(lowest.id)
      this.dedupIndex.delete(`${lowest.operationKey}|${lowest.vulnClass}|${lowest.targetOracle}`)
      evictedId = lowest.id
      this.truncatedCount += 1
    }

    this.leads.set(id, lead)
    this.dedupIndex.set(dedupKey, id)
    if (lead.obligationKind) this.trackedObligations.add(id)
    return { accepted: true, lead, ...(evictedId ? { evictedId } : {}) }
  }

  /** Pop the highest-priority queued lead, marking it `in_flight` and incrementing its attempt count. */
  popNext(): ExecutableLead | null {
    let best: ExecutableLead | null = null
    for (const lead of this.leads.values()) {
      if (lead.status !== 'queued') continue
      if (best === null || lead.priorityScore > best.priorityScore || (lead.priorityScore === best.priorityScore && lead.id < best.id)) {
        best = lead
      }
    }
    if (!best) return null
    best.status = 'in_flight'
    best.attempts += 1
    return best
  }

  /** Mark a lead confirmed, raise its vuln-class Beta posterior `alpha`, and rescore queued leads. */
  recordConfirm(leadId: string): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead) return null
    lead.status = 'confirmed'
    this.resolvedOperations.add(lead.operationKey)
    this.resolvedObligations.add(lead.id)
    this.updatePosterior(lead.vulnClass, 1.0, 0)
    return lead
  }

  /** Mark a lead refuted, raise its vuln-class Beta posterior `beta`, and rescore queued leads. */
  recordRefute(leadId: string): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead) return null
    lead.status = 'refuted'
    this.resolvedOperations.add(lead.operationKey)
    this.resolvedObligations.add(lead.id)
    this.updatePosterior(lead.vulnClass, 0, 1.0)
    return lead
  }

  /** Record a `missingEvidence` kernel reject; escalates at `leadEscalationRejectThreshold` (1 if high-confidence, else 2) or a high-confidence setup wall. */
  recordKernelReject(
    leadId: string,
    missingEvidence: string,
    opts: { readonly hitSetupWall?: boolean; readonly requeue?: boolean } = {},
  ): LeadKernelRejectResult {
    const lead = this.leads.get(leadId)
    if (!lead) return { lead: null, kernelRejects: 0, shouldEscalate: false }
    lead.kernelRejects += 1
    const cleanReason = missingEvidence.trim().slice(0, 240)
    if (cleanReason) lead.missingEvidenceHistory.push(cleanReason)
    this.updatePosterior(lead.vulnClass, 0, 0.35)

    const hitRejectThreshold = lead.kernelRejects >= leadEscalationRejectThreshold(lead.evidenceStrength) && lead.missingEvidenceHistory.length > 0
    const hitHighConfSetupWall = opts.hitSetupWall === true && lead.evidenceStrength >= HIGH_CONFIDENCE_LEAD_EVIDENCE
    const shouldEscalate = !lead.escalated && (hitRejectThreshold || hitHighConfSetupWall)
    const escalationReason = !shouldEscalate ? undefined
      : hitRejectThreshold ? `accumulated ${lead.kernelRejects} kernel rejection(s) with missingEvidence` : 'multi-step setup wall on high-confidence lead'

    if (!shouldEscalate && opts.requeue === true && lead.status === 'in_flight') {
      lead.status = 'queued'
      lead.priorityScore = this.scoreLead(lead)
    }
    return {
      lead,
      kernelRejects: lead.kernelRejects,
      shouldEscalate,
      ...(escalationReason ? { escalationReason } : {}),
    }
  }

  /** Record live wire probes sent while investigating a lead (a Wave-2 deepening signal if it resolves unconfirmed). */
  recordProbeSignal(leadId: string, httpSends: number): void {
    if (this.leads.has(leadId) && Number.isFinite(httpSends) && httpSends > 0) this.probeSignals.set(leadId, (this.probeSignals.get(leadId) ?? 0) + Math.floor(httpSends))
  }

  /** High-signal unconfirmed leads (kernel rejects or live probes, never confirmed) still under `MAX_LEAD_DEEPENINGS`. */
  listDeepeningCandidates(): ExecutableLead[] {
    return [...this.leads.values()].filter(l => this.isDeepenable(l))
      .sort((a, b) => b.kernelRejects - a.kernelRejects || b.priorityScore - a.priorityScore || (a.id < b.id ? -1 : 1))
  }

  /** Wave-2 deepening: re-queue one high-signal unconfirmed lead for a focused second pass (bounded per lead; null if ineligible). */
  reopenForDeepening(leadId: string): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead || !this.isDeepenable(lead)) return null
    this.deepenings.set(leadId, (this.deepenings.get(leadId) ?? 0) + 1)
    const gap = lead.missingEvidenceHistory.at(-1)
    const base = lead.summary ?? `verify ${lead.vulnClass} on ${lead.operationKey} via ${lead.targetOracle} oracle`
    const reopened: ExecutableLead = { ...lead, status: 'queued', summary: `Wave-2 deepening of ${lead.id}${gap ? ` (prior kernel gap: ${gap})` : ''}: ${base}` }
    reopened.priorityScore = this.scoreLead(reopened)
    this.leads.set(leadId, reopened)
    return reopened
  }

  /** Return an in-flight lead whose branch never ran (driver exhausted / host stop) to the queue uncharged, never refuted. */
  releaseUnattempted(leadId: string): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead || lead.status !== 'in_flight') return null
    lead.status = 'queued'; lead.attempts = Math.max(0, lead.attempts - 1); lead.priorityScore = this.scoreLead(lead)
    return lead
  }

  markEscalated(leadId: string): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead) return null
    lead.escalated = true
    lead.priorityScore = this.scoreLead(lead)
    return lead
  }

  resolveEscalation(leadId: string, confirmed: boolean): ExecutableLead | null {
    const lead = this.leads.get(leadId)
    if (!lead) return null
    lead.escalated = true
    lead.status = confirmed ? 'confirmed' : 'escalated_resolved'
    this.resolvedOperations.add(lead.operationKey)
    this.resolvedObligations.add(lead.id)
    this.updatePosterior(lead.vulnClass, confirmed ? 1.0 : 0, confirmed ? 0 : 0.75)
    return lead
  }

  getLead(leadId: string): ExecutableLead | undefined { return this.leads.get(leadId) }

  listQueued(): ExecutableLead[] {
    return [...this.leads.values()]
      .filter(l => l.status === 'queued')
      .sort((a, b) => b.priorityScore - a.priorityScore || (a.id < b.id ? -1 : 1))
  }

  listObservations(): readonly CodeObservation[] { return this.observations }

  size(): number { return this.leads.size }
  private atCapacity(): boolean { return this.leads.size >= this.hardCapacity || [...this.leads.values()].filter(l => l.status === 'queued' || l.status === 'in_flight').length >= this.capacity }

  frontierState(): SpendFrontierSnapshot {
    let queuedLeads = 0
    let inFlightLeads = 0
    for (const lead of this.leads.values()) {
      if (lead.status === 'queued') queuedLeads += 1
      else if (lead.status === 'in_flight') inFlightLeads += 1
    }
    let unresolvedOperations = 0
    for (const op of this.catalogOperations) if (!this.resolvedOperations.has(op)) unresolvedOperations += 1
    let unresolvedObligations = 0
    for (const ob of this.trackedObligations) if (!this.resolvedObligations.has(ob)) unresolvedObligations += 1
    return { queuedLeads, inFlightLeads, unresolvedOperations, unresolvedObligations }
  }

  /** Seed leads from white-box hypotheses, data-access obligations, and (if empty) black-box routes. */
  seedFromDiscovery(input: {
    readonly routes: readonly GridRoute[]
    readonly principals: readonly GridPrincipal[]
    readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
    readonly obligations?: readonly DataAccessObligation[]
  }): { readonly seededFromSource: number; readonly seededFromFallback: number; readonly observations: number } {
    const personaIds = input.principals.map(p => p.id)
    let seededFromSource = 0
    for (const hyp of input.codeAuditHypotheses ?? []) {
      const opKey = operationKeyFromHypothesis(hyp)
      const vulnClass = (hyp.category ?? hyp.sinkKind ?? 'broken_access_control').trim().toLowerCase()
      const res = this.enqueue({
        id: `hyp_${hyp.id}`,
        operationKey: opKey,
        ...(hyp.origin ? { origin: hyp.origin } : {}),
        ...(hyp.method ? { method: hyp.method } : {}),
        ...(hyp.pathTemplate ? { pathTemplate: hyp.pathTemplate } : {}),
        vulnClass,
        targetOracle: inferOracleForVulnClass(vulnClass, hyp.sinkKind),
        ...(hyp.file ? { handlerFileLine: hyp.line !== undefined ? `${hyp.file}:${hyp.line}` : hyp.file } : {}),
        ...(hyp.ownershipCheck || hyp.authCheck ? { missingCheck: hyp.ownershipCheck ?? hyp.authCheck } : {}),
        requiredPersonas: personaIds,
        evidenceStrength: hyp.leadSignal ? 0.9 : clamp((hyp.priority ?? 75) / 100, 0.3, 0.9),
        summary: hyp.summary,
      })
      if (res.accepted && !res.deduplicated) seededFromSource += 1
    }

    for (const ob of input.obligations ?? []) {
      this.trackedObligations.add(ob.id)
      const matchedRoute = matchObligationRoute(ob, input.routes)
      const binding = matchedRoute ? routeLeadBinding(matchedRoute, input.routes) : undefined
      const vulnClass = obligationVulnClass(ob.kind)
      const res = this.enqueue({
        id: `ob_${ob.id}`,
        operationKey: binding?.operationKey ?? '',
        ...(binding ? { origin: binding.origin, method: binding.method, pathTemplate: binding.pathTemplate } : {}),
        vulnClass,
        targetOracle: 'authz',
        handlerFileLine: `${ob.file}:${ob.line}`,
        obligationKind: ob.kind,
        missingCheck: ob.missingPredicates.join(', ') || ob.secondaryFkFields.join(', '),
        requiredPersonas: personaIds,
        evidenceStrength: ob.severityHint === 'high' ? 0.9 : 0.7,
        summary: ob.summary,
      })
      if (res.accepted && !res.deduplicated) seededFromSource += 1
    }

    // Thin black-box-only fallback sweeper when zero source/schema leads were discovered.
    let seededFromFallback = 0
    if (seededFromSource === 0) {
      for (const fallbackLead of buildUnmappedEndpointSweepLeads(input.routes, input.principals, this.capacity)) {
        if (this.atCapacity()) break
        const res = this.enqueue(fallbackLead)
        if (res.accepted && !res.deduplicated) seededFromFallback += 1
      }
    }

    return { seededFromSource, seededFromFallback, observations: this.observations.length }
  }

  /**
   * Ingest `WorkflowPlan`s as prioritized stateful leads; call after `seedFromDiscovery`. A plan never duplicates a raw lead on the same
   * operation + oracle + invariant: a queued raw lead is superseded (citation + stronger evidence kept), an in-flight/resolved one wins.
   */
  ingestWorkflowPlans(plans: readonly WorkflowPlan[]): WorkflowIngestResult {
    let ingested = 0, deduplicated = 0, superseded = 0, rejected = 0
    const leadIds: string[] = []
    for (const plan of plans) {
      const base = workflowPlanToLeadInput(plan), raw = this.rawLeadsCovering(base)
      const active = raw.find(l => l.status !== 'queued')
      if (active) { leadIds.push(active.id); deduplicated += 1; continue }
      const cited = base.handlerFileLine ?? raw.find(l => l.handlerFileLine)?.handlerFileLine
      const dossier = base.wireDossier ?? raw.find(l => l.wireDossier)?.wireDossier
      const input: ExecutableLeadInput = raw.length === 0 ? base : {
        ...base, ...(cited ? { handlerFileLine: cited } : {}), ...(dossier ? { wireDossier: dossier } : {}), evidenceStrength: Math.max(base.evidenceStrength ?? 0, ...raw.map(l => l.evidenceStrength)),
      }
      for (const l of raw) this.retireLead(l)
      const res = this.enqueue(input)
      if (!res.accepted || !res.lead) { rejected += 1; continue }
      leadIds.push(res.lead.id)
      if (res.deduplicated) deduplicated += 1
      else ingested += 1
      superseded += raw.length
    }
    return { ingested, deduplicated, superseded, rejected, leadIds }
  }

  /** Synthesize stateful multi-actor workflow plans from catalog + ledger and ingest them into the market. */
  seedWorkflowPlans(input: WorkflowSynthesisInput): WorkflowIngestResult & { readonly synthesized: number } {
    const plans = synthesizeWorkflowPlans(input)
    return { synthesized: plans.length, ...this.ingestWorkflowPlans(plans) }
  }

  /** Materialize one popped `ExecutableLead` into a focused single-lead `CrownJewelAsset` for branch execution. */
  toFocusedAsset(lead: ExecutableLead, allRoutes: readonly GridRoute[], principals: readonly GridPrincipal[]): CrownJewelAsset {
    // Non-REST keys (`trpc:` / `graphql:` / `next_action:` / `...#gql:`) resolve to their real HTTP transport.
    const wire = resolveLeadWireRoute(lead, allRoutes)
    // Multiplexed GraphQL endpoints / Server-Action pages never match by wire path alone (it carries every operation).
    const pathKey = wire.transport === 'rest' ? lead.pathTemplate : wire.transport === 'trpc' ? wire.pathTemplate : undefined
    const matched = allRoutes.filter(r => r.pathTemplate.startsWith('/') && (r.operationKey === lead.operationKey
      || `${r.method.toUpperCase()} ${normalizePathTemplate(r.pathTemplate)}` === lead.operationKey
      || Boolean(pathKey && normalizePathTemplate(r.pathTemplate) === pathKey)))
    const origin = lead.origin ?? matched[0]?.origin ?? wire.origin ?? allRoutes[0]?.origin ?? 'http://127.0.0.1'
    const fallbackRoute: GridRoute = {
      routeKey: `${origin} ${lead.operationKey}`, origin, method: wire.method, pathTemplate: wire.pathTemplate,
      authSchemes: [], isMutation: wire.isMutation, isAuthInfra: false, authoritative: true, operationKey: lead.operationKey,
    }
    const routes = matched.length > 0 ? matched : [fallbackRoute]
    const invKind = invariantKindForLead(lead)
    const invariant: SecurityInvariant = {
      id: `inv_lead_${lead.id}_${invKind}`,
      kind: invKind,
      targetRouteKeys: routes.map(r => r.routeKey),
      requiredEvidence: lead.missingCheck ? [lead.missingCheck] : ['kernel_confirmed_proof'],
      priority: Math.round(Math.min(100, Math.max(50, lead.priorityScore))),
    }
    const handlerLine = Number(/:(\d+)$/.exec(lead.handlerFileLine ?? '')?.[1])
    const hypothesis: CodeAuditHypothesis = {
      id: lead.id,
      origin,
      method: wire.method,
      pathTemplate: wire.pathTemplate,
      routeOrAction: lead.operationKey,
      ...(lead.handlerFileLine ? { file: lead.handlerFileLine.split(':')[0] } : {}),
      ...(handlerLine > 0 ? { line: handlerLine } : {}),
      ...focusedWireHints(lead, wire),
      category: lead.vulnClass,
      priority: invariant.priority,
      summary: lead.summary ?? `Lead ${lead.id}: verify ${lead.vulnClass} on ${lead.operationKey} via ${lead.targetOracle} oracle`,
      ...(lead.missingCheck ? { ownershipCheck: lead.missingCheck } : {}),
    }
    return {
      assetId: `${FOCUSED_LEAD_ASSET_ID_PREFIX}${lead.id}`, category: lead.vulnClass, title: `Focused lead ${lead.operationKey} (${lead.vulnClass} / ${lead.targetOracle})`,
      origins: [...new Set(routes.map(r => r.origin))], routes, principals: [...principals], invariants: [invariant], crossServiceSecretFlows: [],
      codeAuditHypotheses: [hypothesis], asymmetryCount: lead.obligationKind ? 1 : 0, score: Math.round(lead.priorityScore * 100),
    }
  }

  snapshot(): LeadMarketSnapshot {
    let totalQueued = 0, totalInFlight = 0, totalConfirmed = 0, totalRefuted = 0, totalEscalated = 0
    for (const lead of this.leads.values()) {
      if (lead.status === 'queued') totalQueued += 1
      else if (lead.status === 'in_flight') totalInFlight += 1
      else if (lead.status === 'confirmed') totalConfirmed += 1
      else if (lead.status === 'refuted') totalRefuted += 1
      if (lead.escalated) totalEscalated += 1
    }
    return {
      totalQueued, totalInFlight, totalConfirmed, totalRefuted, totalEscalated,
      observationsRetained: this.observations.length, truncatedCount: this.truncatedCount,
      topLeads: this.listQueued().slice(0, 8).map(l => ({ id: l.id, operationKey: l.operationKey, vulnClass: l.vulnClass, priorityScore: l.priorityScore })),
    }
  }

  private updatePosterior(vulnClass: string, deltaAlpha: number, deltaBeta: number): void {
    const key = normalizeClass(vulnClass)
    const cur = this.posteriors.get(key) ?? { alpha: 1.5, beta: 2.0 }
    cur.alpha += deltaAlpha
    cur.beta += deltaBeta
    this.posteriors.set(key, cur)
    for (const lead of this.leads.values()) {
      if (lead.status === 'queued') lead.priorityScore = this.scoreLead(lead)
    }
  }

  /** Raw (non-workflow) leads on the same operation, oracle and security invariant as a workflow lead input. */
  private rawLeadsCovering(input: ExecutableLeadInput): ExecutableLead[] {
    const operationKey = normalizeKey(input.operationKey), invariant = invariantKindForLead({ ...input, vulnClass: normalizeClass(input.vulnClass) })
    return operationKey ? [...this.leads.values()].filter(l => l.specialistId !== WORKFLOW_SPECIALIST_ID && l.operationKey === operationKey
      && l.targetOracle === input.targetOracle && invariantKindForLead(l) === invariant) : []
  }

  /** Drop a superseded queued lead; its tracked obligation is carried forward by the superseding workflow lead. */
  private retireLead(lead: ExecutableLead): void {
    this.leads.delete(lead.id)
    this.dedupIndex.delete(`${lead.operationKey}|${lead.vulnClass}|${lead.targetOracle}`)
    if (this.trackedObligations.has(lead.id)) this.resolvedObligations.add(lead.id)
  }

  private isDeepenable(l: ExecutableLead): boolean {
    return (l.status === 'refuted' || l.status === 'escalated_resolved') && (this.deepenings.get(l.id) ?? 0) < MAX_LEAD_DEEPENINGS
      && (l.kernelRejects > 0 || (this.probeSignals.get(l.id) ?? 0) > 0)
  }

  private lowestPriorityQueued(): ExecutableLead | null {
    let worst: ExecutableLead | null = null
    for (const lead of this.leads.values()) {
      if (lead.status !== 'queued') continue
      if (worst === null || lead.priorityScore < worst.priorityScore) worst = lead
    }
    return worst
  }
}

/**
 * Thin fallback unmapped-endpoint sweeper for black-box-only targets with zero source/schema leads:
 * partitions routes by origin so `asset-triage.ts` stays <=800 LOC when delegating Lead Market fallback sweeps.
 */
export function buildUnmappedEndpointSweepLeads(
  routes: readonly GridRoute[],
  principals: readonly GridPrincipal[],
  maxLeads: number = MAX_LEAD_MARKET_CAPACITY,
): ExecutableLeadInput[] {
  const personaIds = principals.map(p => p.id)
  const cap = Math.min(MAX_LEAD_MARKET_CAPACITY, Math.max(1, Math.floor(maxLeads)))
  const out: ExecutableLeadInput[] = []
  const seen = new Set<string>()
  for (const r of routes) {
    if (out.length >= cap) break
    const normPath = normalizePathTemplate(r.pathTemplate)
    const opKey = `${r.method.toUpperCase()} ${normPath}`
    const dedup = `${r.origin.toLowerCase()}|${opKey}`
    if (seen.has(dedup)) continue
    seen.add(dedup)
    out.push({
      operationKey: opKey,
      origin: r.origin.toLowerCase(),
      method: r.method.toUpperCase(),
      pathTemplate: normPath,
      vulnClass: r.isMutation ? 'privilege_escalation' : 'broken_access_control',
      targetOracle: 'authz',
      requiredPersonas: personaIds,
      evidenceStrength: r.isMutation ? 0.55 : 0.35,
      summary: `Unmapped black-box endpoint sweep: ${opKey}`,
    })
  }
  return out
}

const ROUTE_DIR_MUTATION_VERBS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** Compact deduped exact-route directory by approved origin (extracted from `option7-coordinator.ts` for the 800-LOC cap). */
export function renderOriginRouteDirectory(input: {
  readonly asset: CrownJewelAsset
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes: readonly GridRoute[]
  readonly authXRay: { readonly routes: ReadonlyArray<{ readonly service: string; readonly method: string; readonly path: string }>; readonly asymmetries: ReadonlyArray<{ readonly method: string; readonly path: string }> } | null
  readonly serviceOriginMap: Readonly<Record<string, readonly string[]>>
  readonly maxEntries?: number
  readonly perOriginFloor?: number
}): string {
  const maxEntries = input.maxEntries ?? 24
  const perOriginFloor = input.perOriginFloor ?? 4
  const primary = input.allowedOrigins[0] ?? ''
  const split = (raw: string): string => { try { return new URL(raw.trim()).origin.toLowerCase() } catch { return '' } }
  const methodPath = (method: string, path: string): string => `${method} ${normalizePathTemplate(path)}`
  const assetKeys = new Set(input.asset.routes.map(r => methodPath(r.method.toUpperCase(), r.pathTemplate)))
  const asymKeys = new Set((input.authXRay?.asymmetries ?? []).map(f => methodPath(f.method.toUpperCase(), f.path)))
  type Entry = { origin: string; method: string; path: string; score: number; tags: string[] }
  const entries = new Map<string, Entry>()
  const add = (originRaw: string, methodRaw: string, path: string, isMutation: boolean, source: 'live' | 'xray'): void => {
    const origin = split(originRaw), method = methodRaw.toUpperCase() === 'ALL' ? 'GET' : methodRaw.toUpperCase()
    if (!origin || !input.allowedOrigins.includes(origin) || !path.startsWith('/') || normalizePathTemplate(path) === '/') return
    const mp = methodPath(method, path), key = `${origin} ${mp}`, existing = entries.get(key)
    if (existing) { if (!existing.tags.includes(source)) { existing.tags.push(source); existing.score += 2 } return }
    const tags: string[] = [source]; let score = (source === 'live' ? 2 : 0) + (origin !== primary ? 6 : 0)
    if (assetKeys.has(mp)) { score += 5; tags.push('asset') }
    if (isMutation) { score += 3; tags.push('mutation') }
    if (asymKeys.has(mp)) { score += 3; tags.push('auth_asymmetry') }
    entries.set(key, { origin, method, path, score, tags })
  }
  for (const r of input.liveRoutes) if (!r.origin.startsWith('service:')) add(r.origin, r.method, r.pathTemplate, r.isMutation, 'live')
  for (const r of input.authXRay?.routes ?? []) {
    const mapped = input.serviceOriginMap[`service:${r.service.toLowerCase()}`] ?? []
    if (mapped.length === 1) add(mapped[0]!, r.method, r.path, ROUTE_DIR_MUTATION_VERBS.has(r.method.toUpperCase()), 'xray')
  }
  if (entries.size === 0) return ''
  const byOrigin = new Map<string, Entry[]>(input.allowedOrigins.map(o => [o, []]))
  for (const e of entries.values()) byOrigin.get(e.origin)!.push(e)
  for (const list of byOrigin.values()) list.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path) || a.method.localeCompare(b.method))
  const chosen = new Set<Entry>()
  for (const list of byOrigin.values()) for (const e of list.slice(0, perOriginFloor)) if (chosen.size < maxEntries) chosen.add(e)
  for (const e of [...entries.values()].sort((a, b) => b.score - a.score)) { if (chosen.size >= maxEntries) break; chosen.add(e) }
  const lines = [`## Exact Known Routes by Origin (${chosen.size} of ${entries.size} known; X-Ray + live discovery — use these exact paths, do NOT guess unlisted routes)`]
  for (const [origin, list] of byOrigin) {
    const picked = list.filter(e => chosen.has(e))
    const role = origin === primary ? 'primary origin' : 'SECONDARY origin — under-probed, exercise its real routes and cross-service hops'
    lines.push(`### ${origin} (${role}; ${list.length} known route(s))`)
    if (picked.length === 0) lines.push('- (no exact routes known yet — start from GET / and follow returned links)')
    for (const e of picked) lines.push(`- ${e.method} ${e.path} [${e.tags.join(',')}]`)
  }
  return lines.join('\n')
}
