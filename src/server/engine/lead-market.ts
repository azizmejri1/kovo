/**
 * V10 Phase 2 — Priority Lead Market (`LeadMarket`), promoted by C7 into the Unified Frontier Queue.
 *
 * Zero-eviction priority frontier of `ExecutableLead`s backed by `FrontierBacking` (durable SQLite `FrontierStore` with a
 * byte-bounded hot window that spills, or the unbounded in-memory twin): no count cap, 0 dropped leads. Structural score:
 *
 *     priorityScore = P(confirm | vulnClass, evidence) * severityWeight * blastRadius * stratification / expectedCostUsd
 *
 * Updates posteriors online as leads confirm or refute, tracks kernel rejection counts to trigger Tier-2
 * `ProofSynthesizer` escalation after `>= 2` rejections with `missingEvidence` (`>= 1` on a high-confidence lead, or a setup wall),
 * retains leads without an `operationKey` strictly as `CodeObservation`s (never wasting blind HTTP turns),
 * and provides a thin fallback unmapped-endpoint sweeper for black-box-only targets with zero source/schema leads.
 */
import type { DataAccessObligation, DataAccessObligationKind } from '../discovery/audit/data-access-obligations.ts'
import type { CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import type { FrontierCoverageSnapshot } from './frontier-ledger.ts'
import { leadFrontierCoverage, renderTopLeads } from './lead-frontier-coverage.ts'
import { focusedWireHints, matchObligationRoute, resolveLeadWireRoute, routeLeadBinding } from './lead-operation-binding.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { FOCUSED_LEAD_ASSET_ID_PREFIX } from './source-call-budgets.ts'
import {
  blastRadiusFactor, frontierClassSig, frontierProtocol, FrontierStore, MemoryFrontier, stratificationFactor, type FrontierBacking, type FrontierStats,
  type FrontierStoreOptions,
} from '../storage/repos/frontier-store.ts'
import type { SpendFrontierSnapshot } from './spend-controller.ts'
import { synthesizeWorkflowPlans, workflowPlanToLeadInput, type WorkflowPlan, type WorkflowSynthesisInput } from './workflow-synthesizer.ts'

export const LEAD_ESCALATION_REJECT_THRESHOLD = 2
/** High-confidence leads (`evidenceStrength >= 0.7`) escalate to Tier-2 after ONE compiled kernel reject (or a setup wall). */
export const HIGH_CONFIDENCE_LEAD_EVIDENCE = 0.7
export const leadEscalationRejectThreshold = (evidenceStrength: number): number => (evidenceStrength >= HIGH_CONFIDENCE_LEAD_EVIDENCE ? 1 : LEAD_ESCALATION_REJECT_THRESHOLD)
/** Per-lead Wave-2 deepening cap: a high-signal unconfirmed lead is re-queued at most once (never loops). */
export const MAX_LEAD_DEEPENINGS = 1
/** Attempts before a choreography-failed (inconclusive, never refuted) lead stops re-queueing. */
export const MAX_INCONCLUSIVE_LEAD_ATTEMPTS = 2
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

/** Structural scheduling features (protocol-neutral; never route or domain names). */
export interface LeadStructuralFeatures {
  /** Guard-chain signature (stratification key part): leads behind the same guard chain share an equivalence class. */
  readonly guardChainSig?: string
  /** Routes protected by the lead's guard (graph fan-in): blast radius `1 + 0.2 * log2(1 + guardFanIn)`. */
  readonly guardFanIn?: number
  /** `read` / `mutate` override (default: from the HTTP verb or GraphQL root type). */
  readonly effectKind?: string
}

export interface ExecutableLead extends LeadStructuralFeatures {
  readonly id: string; readonly operationKey: string; readonly origin?: string; readonly method?: string; readonly pathTemplate?: string
  readonly vulnClass: string; readonly targetOracle: LeadOracleKind; readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string; readonly missingCheck?: string; readonly requiredPersonas: readonly string[]
  readonly expectedCostUsd: number; readonly severityWeight: number; readonly evidenceStrength: number
  readonly specialistId?: string; readonly summary?: string; readonly wireDossier?: LeadWireDossier
  priorityScore: number; attempts: number; kernelRejects: number; escalated: boolean; status: ExecutableLeadStatus; missingEvidenceHistory: string[]
}

export interface ExecutableLeadInput extends LeadStructuralFeatures {
  readonly id?: string; readonly operationKey?: string; readonly origin?: string; readonly method?: string; readonly pathTemplate?: string
  readonly vulnClass: string; readonly targetOracle: LeadOracleKind; readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string; readonly missingCheck?: string; readonly requiredPersonas?: readonly string[]
  readonly expectedCostUsd?: number; readonly severityWeight?: number; readonly evidenceStrength?: number
  readonly specialistId?: string; readonly summary?: string; readonly wireDossier?: LeadWireDossier
}

/** Retained white-box observation lacking a bound `operationKey` — never wastes blind HTTP turns. */
export interface CodeObservation {
  readonly id: string; readonly vulnClass: string; readonly targetOracle: LeadOracleKind; readonly handlerFileLine?: string
  readonly obligationKind?: DataAccessObligationKind | string; readonly missingCheck?: string; readonly specialistId?: string
  readonly summary?: string; readonly wireDossier?: LeadWireDossier
}

export interface BetaPosterior { alpha: number; beta: number }

export interface LeadEnqueueResult {
  readonly accepted: boolean; readonly lead?: ExecutableLead; readonly observation?: CodeObservation; readonly deduplicated?: boolean
  /** @deprecated Never set: the frontier spills instead of evicting. */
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
  /** Highest-priority queued leads, byte-bounded (`renderTopLeads`); `topLeadsOmitted` queued leads did not fit the window. */
  readonly topLeads: ReadonlyArray<{ readonly id: string; readonly operationKey: string; readonly vulnClass: string; readonly priorityScore: number }>
  readonly topLeadsOmitted: number
  /** FrontierLedger coverage over every lead (conservation-asserted; `truncatedCount` = its `physicallyTruncated`). */
  readonly coverage: FrontierCoverageSnapshot
}

const SEVERITY_WEIGHT_BY_CLASS: Readonly<Record<string, number>> = {
  cross_tenant_data_access: 10.0, tenant_isolation: 10.0, bola: 9.5, secondary_fk_bola: 9.5, privileged_read_bola: 9.5,
  privilege_escalation: 9.5, identity_access: 9.5, bfla: 9.0, weak_guard_bfla: 9.0, broken_access_control: 8.5,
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
const normalizeOriginKey = (raw?: string): string => normalizeKey(raw).toLowerCase()
const leadDedupKey = (origin: string | undefined, operationKey: string, vulnClass: string, targetOracle: LeadOracleKind): string =>
  `${normalizeOriginKey(origin) || '*'}|${operationKey}|${vulnClass}|${targetOracle}`
const normalizeClass = (raw: string): string => raw.trim().toLowerCase() || 'broken_access_control'
const finiteNonNegative = (n: number | undefined): number | undefined => (typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : undefined)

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

const LEAD_LANE = 'lead', OBSERVATION_LANE = 'observation', META_LANE = 'meta'
const META_POSTERIORS = '__lead_market_meta__:posteriors', META_STATE = '__lead_market_meta__:state'
const RESOLVED_STATUSES: ReadonlySet<ExecutableLeadStatus> = new Set(['confirmed', 'refuted', 'escalated_resolved'])
interface LeadMarketStateMeta {
  readonly catalog: readonly string[]; readonly tracked: readonly string[]; readonly resolved: readonly string[]
  readonly deepenings: ReadonlyArray<readonly [string, number]>; readonly probes: ReadonlyArray<readonly [string, number]>
}
/** Numeric suffix of a host-minted `lead_N` / `obs_N` id (0 otherwise), so a reopened market never re-mints a live id. */
const mintedSeqOf = (id: string): number => {
  const tail = id.startsWith('lead_') ? id.slice(5) : id.startsWith('obs_') ? id.slice(4) : ''
  const n = tail && Number.isSafeInteger(Number(tail)) ? Number(tail) : 0
  return n > 0 ? n : 0
}

export interface LeadMarketOptions {
  /** @deprecated Ignored: the market is unbounded (spill, never evict); kept so older call sites still type-check. */
  readonly capacity?: number
  /** Any `FrontierBacking` (wins over `store`); with neither, the unbounded-spill in-memory twin backs the market. */
  readonly frontier?: FrontierBacking
  /** Durable SQLite frontier: a `node:sqlite` handle or file path + the run id (required: fail fast, never an unkeyed table). */
  readonly store?: Pick<FrontierStoreOptions, 'db' | 'runId' | 'hotWindowBytes'>
}

function resolveFrontier(options: LeadMarketOptions): FrontierBacking {
  if (options.frontier) return options.frontier
  if (!options.store) return new MemoryFrontier()
  if (!options.store.runId?.trim()) throw new Error('LeadMarket: a durable frontier store requires a non-empty runId')
  return new FrontierStore(options.store)
}

export class LeadMarket {
  /** @deprecated Always `Infinity`: leads spill to the frontier backing and are never evicted (C7 zero-drop frontier). */
  readonly capacity = Number.POSITIVE_INFINITY
  /** @deprecated Always `Infinity` (see `capacity`). */
  readonly hardCapacity = Number.POSITIVE_INFINITY
  private readonly frontier: FrontierBacking
  private readonly dedupIndex = new Map<string, string>()
  private readonly posteriors = new Map<string, BetaPosterior>()
  /** `SUM(attempts)` per equivalence class (stratification state, rebuilt from the backing on reopen). */
  private readonly classAttempts: Map<string, number>
  private readonly catalogOperations = new Set<string>()
  /** Operations registered via `registerFrontierUnits` (persisted; lead operations are re-derived on reopen). */
  private readonly registeredOperations = new Set<string>()
  private readonly resolvedOperations = new Set<string>()
  private readonly trackedObligations = new Set<string>()
  private readonly resolvedObligations = new Set<string>()
  private readonly deepenings = new Map<string, number>()
  private readonly probeSignals = new Map<string, number>()
  private seq = 0
  private observationCount = 0

  constructor(options: LeadMarketOptions = {}) {
    this.frontier = resolveFrontier(options)
    this.classAttempts = this.frontier.attemptsByClass(LEAD_LANE)
    this.hydrate()
  }

  /** Current Beta(alpha, beta) posterior parameters for a vulnerability class. */
  getPosterior(vulnClass: string): BetaPosterior {
    const key = normalizeClass(vulnClass)
    const p = this.posteriors.get(key) ?? { alpha: 1.5, beta: 2.0 }
    this.posteriors.set(key, p)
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

  /**
   * Class-independent structural priority (`priorityScore`): `P(confirm | vulnClass, evidence) * severityWeight / expectedCostUsd`,
   * times the per-lead attempt decay, the escalation boost, and the blast radius `1 + 0.2 * log2(1 + guardFanIn)`. Pulls multiply
   * it by the class stratification `1 / sqrt(1 + attemptedInClass)` (`effectivePriority`). Workflow leads rank at the oracle's
   * single-shot cost: their multi-actor choreography is host-planned (a raw lead must still discover it), so the plan's full step
   * cost (kept on `expectedCostUsd` for budgeting) must not rank them below the raw single-shot leads they supersede.
   */
  scoreLead(lead: Pick<ExecutableLead, 'vulnClass' | 'evidenceStrength' | 'severityWeight' | 'expectedCostUsd' | 'attempts' | 'escalated'>
    & Partial<Pick<ExecutableLead, 'specialistId' | 'targetOracle' | 'guardFanIn'>>): number {
    const prob = this.estimateConfirmProbability(lead.vulnClass, lead.evidenceStrength)
    const planned = Math.max(0.01, Number.isFinite(lead.expectedCostUsd) ? lead.expectedCostUsd : 0.1)
    const singleShot = lead.specialistId === WORKFLOW_SPECIALIST_ID && lead.targetOracle ? DEFAULT_COST_BY_ORACLE[lead.targetOracle] : undefined
    const cost = singleShot !== undefined ? Math.min(planned, singleShot) : planned
    const decay = 1 / (1 + Math.max(0, lead.attempts) * 0.45)
    const escalationBoost = lead.escalated ? 1.25 : 1.0
    const raw = ((prob * lead.severityWeight) / cost) * decay * escalationBoost * blastRadiusFactor(lead.guardFanIn ?? 0)
    return Math.round(raw * 1000) / 1000
  }

  /** Pull priority: `priorityScore * 1 / sqrt(1 + attemptedInClass)` over `(origin, protocol, guardChainSig, effectKind)`. */
  effectivePriority(lead: ExecutableLead): number { return lead.priorityScore * this.classWeight(frontierClassSig(lead)) }

  /** Register catalog operations or obligations so `frontierState()` can prove genuine frontier exhaustion. */
  registerFrontierUnits(input: { readonly operationKeys?: readonly string[]; readonly obligationIds?: readonly string[] }): void {
    for (const op of input.operationKeys ?? []) {
      const k = op.trim()
      if (k) { this.catalogOperations.add(k); this.registeredOperations.add(k) }
    }
    for (const ob of input.obligationIds ?? []) {
      const k = ob.trim()
      if (k) this.trackedObligations.add(k)
    }
    this.saveState()
  }

  /**
   * Enqueue one structured lead (upsert / enrich in place on `(origin|operationKey|vulnClass|oracle)`); never evicts or drops.
   * Leads without an `operationKey` are retained as `CodeObservation`s, never queued.
   */
  enqueue(input: ExecutableLeadInput): LeadEnqueueResult {
    const operationKey = normalizeKey(input.operationKey)
    const vulnClass = normalizeClass(input.vulnClass)
    if (!operationKey) {
      const obs: CodeObservation = {
        id: input.id?.trim() || `obs_${++this.seq}`, vulnClass, targetOracle: input.targetOracle,
        ...(input.handlerFileLine ? { handlerFileLine: input.handlerFileLine } : {}), ...(input.obligationKind ? { obligationKind: input.obligationKind } : {}),
        ...(input.missingCheck ? { missingCheck: input.missingCheck } : {}), ...(input.specialistId ? { specialistId: input.specialistId } : {}),
        ...(input.summary ? { summary: input.summary } : {}), ...(input.wireDossier ? { wireDossier: input.wireDossier } : {}),
      }
      const key = `${OBSERVATION_LANE}:${++this.observationCount}`
      this.frontier.put({ itemKey: key, lane: OBSERVATION_LANE, protocol: '', origin: '*', classSig: '', status: 'retained', score: 0, tieKey: key, features: {}, payload: obs, attempts: 0 })
      return { accepted: false, observation: obs }
    }

    this.catalogOperations.add(operationKey)
    const normOrigin = normalizeOriginKey(input.origin)
    const dedupKey = leadDedupKey(normOrigin, operationKey, vulnClass, input.targetOracle)
    const existingId = this.dedupIndex.get(dedupKey)
    const existing = existingId ? this.leadById(existingId) : undefined
    if (existing) {
      const nextEv = clamp(input.evidenceStrength ?? 0.5, 0.05, 1.0)
      // A duplicate that brings a hunter wire dossier the queued lead lacks hands it over (never lost on dedup).
      const dossier = !existing.wireDossier && input.wireDossier ? { wireDossier: input.wireDossier } : {}
      const fanIn = finiteNonNegative(input.guardFanIn)
      const enrichFanIn = fanIn !== undefined && fanIn > (existing.guardFanIn ?? 0) ? { guardFanIn: fanIn } : {}
      if (nextEv > existing.evidenceStrength || dossier.wireDossier || enrichFanIn.guardFanIn !== undefined) {
        const evidenceStrength = Math.max(nextEv, existing.evidenceStrength)
        const upgraded: ExecutableLead = { ...existing, ...dossier, ...enrichFanIn, evidenceStrength }
        upgraded.priorityScore = this.scoreLead(upgraded)
        return { accepted: true, lead: this.save(upgraded), deduplicated: true }
      }
      return { accepted: true, lead: existing, deduplicated: true }
    }

    const severityWeight = typeof input.severityWeight === 'number' && Number.isFinite(input.severityWeight) && input.severityWeight > 0
      ? input.severityWeight
      : (SEVERITY_WEIGHT_BY_CLASS[vulnClass] ?? 7.5)
    const expectedCostUsd = typeof input.expectedCostUsd === 'number' && Number.isFinite(input.expectedCostUsd) && input.expectedCostUsd > 0
      ? input.expectedCostUsd
      : (DEFAULT_COST_BY_ORACLE[input.targetOracle] ?? 0.1)
    const evidenceStrength = clamp(typeof input.evidenceStrength === 'number' && Number.isFinite(input.evidenceStrength) ? input.evidenceStrength : 0.55, 0.05, 1.0)
    const guardFanIn = finiteNonNegative(input.guardFanIn)

    const id = input.id?.trim() || `lead_${++this.seq}`
    const lead: ExecutableLead = {
      id, operationKey, ...(normOrigin ? { origin: normOrigin } : {}), ...(input.method ? { method: input.method.trim().toUpperCase() } : {}),
      ...(input.pathTemplate ? { pathTemplate: normalizePathTemplate(input.pathTemplate) } : {}), vulnClass, targetOracle: input.targetOracle,
      ...(input.handlerFileLine ? { handlerFileLine: input.handlerFileLine } : {}), ...(input.obligationKind ? { obligationKind: input.obligationKind } : {}),
      ...(input.missingCheck ? { missingCheck: input.missingCheck } : {}), requiredPersonas: input.requiredPersonas ? [...input.requiredPersonas] : [],
      expectedCostUsd, severityWeight, evidenceStrength, ...(input.specialistId ? { specialistId: input.specialistId } : {}),
      ...(input.summary ? { summary: input.summary } : {}),
      ...(input.wireDossier ? { wireDossier: input.wireDossier } : {}),
      ...(input.guardChainSig?.trim() ? { guardChainSig: input.guardChainSig.trim() } : {}),
      ...(guardFanIn !== undefined ? { guardFanIn } : {}),
      ...(input.effectKind?.trim() ? { effectKind: input.effectKind.trim() } : {}),
      priorityScore: 0, attempts: 0, kernelRejects: 0, escalated: false, status: 'queued', missingEvidenceHistory: [],
    }
    lead.priorityScore = this.scoreLead(lead)
    this.save(lead)
    this.dedupIndex.set(dedupKey, id)
    if (lead.obligationKind) this.trackedObligations.add(id)
    return { accepted: true, lead }
  }

  /** Pop the stratified best queued lead (max `effectivePriority`), marking it `in_flight` and charging its equivalence class. */
  popNext(): ExecutableLead | null {
    const top = this.frontier.peekBest(LEAD_LANE, 'queued', this.classWeight)
    if (!top) return null
    const lead = top.payload as ExecutableLead
    lead.status = 'in_flight'
    lead.attempts += 1
    this.save(lead)
    this.chargeClass(lead, 1)
    return lead
  }

  /** Mark a lead confirmed, raise its vuln-class Beta posterior `alpha` (sibling boost), and rescore queued leads. */
  recordConfirm(leadId: string): ExecutableLead | null { return this.resolve(leadId, 'confirmed', 1.0, 0) }

  /** Mark a lead refuted, raise its vuln-class Beta posterior `beta`, and rescore queued leads. */
  recordRefute(leadId: string): ExecutableLead | null { return this.resolve(leadId, 'refuted', 0, 1.0) }

  /** Record a `missingEvidence` kernel reject; escalates at `leadEscalationRejectThreshold` (1 if high-confidence, else 2) or a high-confidence setup wall. */
  recordKernelReject(
    leadId: string,
    missingEvidence: string,
    opts: { readonly hitSetupWall?: boolean; readonly requeue?: boolean } = {},
  ): LeadKernelRejectResult {
    const lead = this.leadById(leadId)
    if (!lead) return { lead: null, kernelRejects: 0, shouldEscalate: false }
    lead.kernelRejects += 1
    const cleanReason = missingEvidence.trim().slice(0, 240)
    if (cleanReason) lead.missingEvidenceHistory.push(cleanReason)
    this.save(lead)
    this.updatePosterior(lead.vulnClass, 0, 0.35)

    const hitRejectThreshold = lead.kernelRejects >= leadEscalationRejectThreshold(lead.evidenceStrength) && lead.missingEvidenceHistory.length > 0
    const hitHighConfSetupWall = opts.hitSetupWall === true && lead.evidenceStrength >= HIGH_CONFIDENCE_LEAD_EVIDENCE
    const shouldEscalate = !lead.escalated && (hitRejectThreshold || hitHighConfSetupWall)
    const escalationReason = !shouldEscalate ? undefined
      : hitRejectThreshold ? `accumulated ${lead.kernelRejects} kernel rejection(s) with missingEvidence` : 'multi-step setup wall on high-confidence lead'

    if (!shouldEscalate && opts.requeue === true && lead.status === 'in_flight') {
      lead.status = 'queued'
      lead.priorityScore = this.scoreLead(lead)
      this.save(lead)
    }
    return { lead, kernelRejects: lead.kernelRejects, shouldEscalate, ...(escalationReason ? { escalationReason } : {}) }
  }

  /** Record live wire probes sent while investigating a lead (a Wave-2 deepening signal if it resolves unconfirmed). */
  recordProbeSignal(leadId: string, httpSends: number): void {
    if (!this.leadById(leadId) || !Number.isFinite(httpSends) || httpSends <= 0) return
    this.probeSignals.set(leadId, (this.probeSignals.get(leadId) ?? 0) + Math.floor(httpSends))
    this.saveState()
  }

  /** High-signal unconfirmed leads (kernel rejects or live probes, never confirmed) still under `MAX_LEAD_DEEPENINGS`. */
  listDeepeningCandidates(): ExecutableLead[] {
    return [...this.leads()].filter(l => this.isDeepenable(l))
      .sort((a, b) => b.kernelRejects - a.kernelRejects || b.priorityScore - a.priorityScore || (a.id < b.id ? -1 : 1))
  }

  /** Wave-2 deepening: re-queue one high-signal unconfirmed lead for a focused second pass (bounded per lead; null if ineligible). */
  reopenForDeepening(leadId: string): ExecutableLead | null {
    const lead = this.leadById(leadId)
    if (!lead || !this.isDeepenable(lead)) return null
    this.deepenings.set(leadId, (this.deepenings.get(leadId) ?? 0) + 1)
    const gap = lead.missingEvidenceHistory.at(-1)
    const base = lead.summary ?? `verify ${lead.vulnClass} on ${lead.operationKey} via ${lead.targetOracle} oracle`
    const reopened: ExecutableLead = { ...lead, status: 'queued', summary: `Wave-2 deepening of ${lead.id}${gap ? ` (prior kernel gap: ${gap})` : ''}: ${base}` }
    reopened.priorityScore = this.scoreLead(reopened)
    this.saveState()
    return this.save(reopened)
  }

  /** Return an in-flight lead whose branch never ran (driver exhausted / host stop) to the queue uncharged, never refuted. */
  releaseUnattempted(leadId: string): ExecutableLead | null {
    const lead = this.leadById(leadId)
    if (!lead || lead.status !== 'in_flight') return null
    lead.status = 'queued'; lead.attempts = Math.max(0, lead.attempts - 1)
    this.save(lead)
    this.chargeClass(lead, -1)
    return this.leadById(leadId) ?? lead
  }

  /**
   * A proof attempt that failed on host choreography / setup / bookkeeping (not a live denial): never refuted, never charged
   * to the vuln-class posterior. Re-queued while `attempts < MAX_INCONCLUSIVE_LEAD_ATTEMPTS`, then parked as resolved
   * (still Wave-2 deepenable) so the frontier converges.
   */
  recordInconclusive(leadId: string): ExecutableLead | null {
    const lead = this.leadById(leadId)
    if (!lead || lead.status !== 'in_flight') return lead ?? null
    if (lead.attempts < MAX_INCONCLUSIVE_LEAD_ATTEMPTS) { lead.status = 'queued'; lead.priorityScore = this.scoreLead(lead); return this.save(lead) }
    lead.status = 'escalated_resolved'
    this.markResolved(lead)
    return this.save(lead)
  }

  markEscalated(leadId: string): ExecutableLead | null {
    const lead = this.leadById(leadId)
    if (!lead) return null
    lead.escalated = true
    lead.priorityScore = this.scoreLead(lead)
    return this.save(lead)
  }

  resolveEscalation(leadId: string, confirmed: boolean): ExecutableLead | null {
    const lead = this.leadById(leadId)
    if (!lead) return null
    lead.escalated = true
    return this.resolve(leadId, confirmed ? 'confirmed' : 'escalated_resolved', confirmed ? 1.0 : 0, confirmed ? 0 : 0.75, lead)
  }

  getLead(leadId: string): ExecutableLead | undefined { return this.leadById(leadId) }

  /** Every queued lead ranked by current stratified pull priority (`effectivePriority`; tie: operation key, then id). */
  listQueued(): ExecutableLead[] {
    return [...this.leads('queued')].map(l => ({ l, p: this.effectivePriority(l) }))
      .sort((a, b) => b.p - a.p || (a.l.operationKey < b.l.operationKey ? -1 : a.l.operationKey > b.l.operationKey ? 1 : a.l.id < b.l.id ? -1 : 1)).map(e => e.l)
  }

  listObservations(): readonly CodeObservation[] {
    return [...this.frontier.scan({ lane: OBSERVATION_LANE })].map(it => it.payload as CodeObservation)
  }

  size(): number { return this.frontier.count({ lane: LEAD_LANE }) }

  /** Secret-free backing counters (hot-window items / bytes, spills, keyset refills; `dropped` is always 0). */
  frontierStats(): FrontierStats { return this.frontier.stats() }

  frontierState(): SpendFrontierSnapshot {
    const queuedLeads = this.frontier.count({ lane: LEAD_LANE, status: 'queued' })
    const inFlightLeads = this.frontier.count({ lane: LEAD_LANE, status: 'in_flight' })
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
        id: `hyp_${hyp.id}`, operationKey: opKey, ...(hyp.origin ? { origin: hyp.origin } : {}), ...(hyp.method ? { method: hyp.method } : {}),
        ...(hyp.pathTemplate ? { pathTemplate: hyp.pathTemplate } : {}), vulnClass, targetOracle: inferOracleForVulnClass(vulnClass, hyp.sinkKind),
        ...(hyp.file ? { handlerFileLine: hyp.line !== undefined ? `${hyp.file}:${hyp.line}` : hyp.file } : {}),
        ...(hyp.ownershipCheck || hyp.authCheck ? { missingCheck: hyp.ownershipCheck ?? hyp.authCheck } : {}), requiredPersonas: personaIds,
        evidenceStrength: hyp.leadSignal ? 0.9 : clamp((hyp.priority ?? 75) / 100, 0.3, 0.9), summary: hyp.summary,
      })
      if (res.accepted && !res.deduplicated) seededFromSource += 1
    }

    for (const ob of input.obligations ?? []) {
      this.trackedObligations.add(ob.id)
      const matchedRoute = matchObligationRoute(ob, input.routes)
      const binding = matchedRoute ? routeLeadBinding(matchedRoute, input.routes) : undefined
      const vulnClass = obligationVulnClass(ob.kind)
      const res = this.enqueue({
        id: `ob_${ob.id}`, operationKey: binding?.operationKey ?? '',
        ...(binding ? { origin: binding.origin, method: binding.method, pathTemplate: binding.pathTemplate } : {}), vulnClass, targetOracle: 'authz',
        handlerFileLine: `${ob.file}:${ob.line}`, obligationKind: ob.kind, missingCheck: ob.missingPredicates.join(', ') || ob.secondaryFkFields.join(', '),
        requiredPersonas: personaIds, evidenceStrength: ob.severityHint === 'high' ? 0.9 : 0.7, summary: ob.summary,
      })
      if (res.accepted && !res.deduplicated) seededFromSource += 1
    }
    this.saveState()

    // Thin black-box-only fallback sweeper when zero source/schema leads were discovered (every route, never truncated).
    let seededFromFallback = 0
    if (seededFromSource === 0) {
      for (const fallbackLead of buildUnmappedEndpointSweepLeads(input.routes, input.principals)) {
        const res = this.enqueue(fallbackLead)
        if (res.accepted && !res.deduplicated) seededFromFallback += 1
      }
    }

    return { seededFromSource, seededFromFallback, observations: this.observationCount }
  }

  /**
   * Ingest `WorkflowPlan`s as prioritized stateful leads; call after `seedFromDiscovery`. A plan never duplicates a raw lead on the same
   * operation + oracle + invariant: a queued raw lead is superseded (citation + stronger evidence/severity kept), an in-flight/resolved one wins.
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
        severityWeight: Math.max(base.severityWeight ?? 0, ...raw.map(l => l.severityWeight)),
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
    let totalEscalated = 0
    for (const lead of this.leads()) if (lead.escalated) totalEscalated += 1
    const n = (status: ExecutableLeadStatus): number => this.frontier.count({ lane: LEAD_LANE, status })
    const coverage = leadFrontierCoverage(this.leads(), { queued: n('queued'), inFlight: n('in_flight') })
    return {
      totalQueued: n('queued'), totalInFlight: n('in_flight'), totalConfirmed: n('confirmed'), totalRefuted: n('refuted'), totalEscalated,
      observationsRetained: this.observationCount, truncatedCount: coverage.totals.physicallyTruncated, coverage,
      ...renderTopLeads(this.listQueued().map(l => ({ id: l.id, operationKey: l.operationKey, vulnClass: l.vulnClass, priorityScore: l.priorityScore }))),
    }
  }

  private leadById(leadId: string): ExecutableLead | undefined {
    const item = this.frontier.get(leadId)
    return item?.lane === LEAD_LANE ? item.payload as ExecutableLead : undefined
  }

  private *leads(status?: ExecutableLeadStatus): Generator<ExecutableLead> {
    for (const item of this.frontier.scan({ lane: LEAD_LANE, ...(status ? { status } : {}) })) yield item.payload as ExecutableLead
  }

  /** Write-through upsert (crash-safe): the backing re-ranks the lead in place; nothing is ever evicted. */
  private save(lead: ExecutableLead): ExecutableLead {
    this.frontier.put({
      itemKey: lead.id, lane: LEAD_LANE, protocol: frontierProtocol(lead.operationKey), origin: lead.origin ?? '*', classSig: frontierClassSig(lead),
      status: lead.status, score: lead.priorityScore, tieKey: `${lead.operationKey}\u0000${lead.id}`,
      features: { vulnClass: lead.vulnClass, targetOracle: lead.targetOracle, guardFanIn: lead.guardFanIn ?? 0, kernelRejects: lead.kernelRejects, escalated: lead.escalated },
      payload: lead, attempts: lead.attempts,
    })
    return lead
  }

  private putMeta(itemKey: string, payload: unknown): void {
    this.frontier.put({ itemKey, lane: META_LANE, protocol: '', origin: '*', classSig: '', status: 'meta', score: 0, tieKey: itemKey, features: {}, payload, attempts: 0 })
  }

  private saveState(): void {
    this.putMeta(META_STATE, {
      catalog: [...this.registeredOperations], tracked: [...this.trackedObligations], resolved: [...this.resolvedObligations],
      deepenings: [...this.deepenings], probes: [...this.probeSignals],
    } satisfies LeadMarketStateMeta)
  }

  /** Rebuild indexes from the backing (reopen) and return leads orphaned in flight by a crash to the queue uncharged. */
  private hydrate(): void {
    for (const [k, p] of (this.frontier.get(META_POSTERIORS)?.payload as ReadonlyArray<readonly [string, BetaPosterior]> | undefined) ?? []) this.posteriors.set(k, { alpha: p.alpha, beta: p.beta })
    const state = this.frontier.get(META_STATE)?.payload as LeadMarketStateMeta | undefined
    for (const op of state?.catalog ?? []) { this.registeredOperations.add(op); this.catalogOperations.add(op) }
    for (const ob of state?.tracked ?? []) this.trackedObligations.add(ob)
    for (const ob of state?.resolved ?? []) this.resolvedObligations.add(ob)
    for (const [k, v] of state?.deepenings ?? []) this.deepenings.set(k, v)
    for (const [k, v] of state?.probes ?? []) this.probeSignals.set(k, v)
    for (const item of this.frontier.scan({ lane: OBSERVATION_LANE })) { this.observationCount += 1; this.seq = Math.max(this.seq, mintedSeqOf((item.payload as CodeObservation).id)) }
    const orphaned: string[] = []
    for (const lead of this.leads()) {
      this.dedupIndex.set(leadDedupKey(lead.origin, lead.operationKey, lead.vulnClass, lead.targetOracle), lead.id)
      this.catalogOperations.add(lead.operationKey)
      if (lead.obligationKind) this.trackedObligations.add(lead.id)
      if (RESOLVED_STATUSES.has(lead.status)) this.markResolved(lead)
      if (lead.status === 'in_flight') orphaned.push(lead.id)
      this.seq = Math.max(this.seq, mintedSeqOf(lead.id))
    }
    for (const id of orphaned) this.releaseUnattempted(id)
  }

  private markResolved(lead: ExecutableLead): void {
    this.resolvedOperations.add(lead.operationKey)
    this.resolvedObligations.add(lead.id)
  }

  private resolve(leadId: string, status: ExecutableLeadStatus, deltaAlpha: number, deltaBeta: number, loaded?: ExecutableLead): ExecutableLead | null {
    const lead = loaded ?? this.leadById(leadId)
    if (!lead) return null
    lead.status = status
    this.markResolved(lead)
    this.save(lead)
    this.updatePosterior(lead.vulnClass, deltaAlpha, deltaBeta)
    return lead
  }

  /** Charge (or refund) one attempt to the lead's equivalence class (a pull-time weight: no stored row is rewritten). */
  private chargeClass(lead: ExecutableLead, delta: number): void {
    const sig = frontierClassSig(lead)
    this.classAttempts.set(sig, Math.max(0, (this.classAttempts.get(sig) ?? 0) + delta))
  }

  private readonly classWeight = (classSig: string): number => stratificationFactor(this.classAttempts.get(classSig) ?? 0)

  /** Refresh stored base scores of queued leads of one vuln class after a posterior update; writes only changed rows. */
  private rescoreQueued(vulnClass: string): void {
    this.frontier.transaction(() => {
      for (const item of this.frontier.scan({ lane: LEAD_LANE, status: 'queued' })) {
        const lead = item.payload as ExecutableLead
        if (lead.vulnClass !== vulnClass) continue
        const next = this.scoreLead(lead)
        if (next !== lead.priorityScore) { lead.priorityScore = next; this.save(lead) }
      }
    })
  }

  private updatePosterior(vulnClass: string, deltaAlpha: number, deltaBeta: number): void {
    const key = normalizeClass(vulnClass)
    const cur = this.posteriors.get(key) ?? { alpha: 1.5, beta: 2.0 }
    cur.alpha += deltaAlpha
    cur.beta += deltaBeta
    this.posteriors.set(key, cur)
    this.putMeta(META_POSTERIORS, [...this.posteriors])
    this.rescoreQueued(key)
  }

  /** Raw (non-workflow) leads on the same operation, oracle and security invariant as a workflow lead input. */
  private rawLeadsCovering(input: ExecutableLeadInput): ExecutableLead[] {
    const operationKey = normalizeKey(input.operationKey), invariant = invariantKindForLead({ ...input, vulnClass: normalizeClass(input.vulnClass) })
    const normOrigin = normalizeOriginKey(input.origin)
    return operationKey ? [...this.leads()].filter(l => l.specialistId !== WORKFLOW_SPECIALIST_ID && l.operationKey === operationKey
      && (!normOrigin || !l.origin || l.origin === normOrigin)
      && l.targetOracle === input.targetOracle && invariantKindForLead(l) === invariant) : []
  }

  /** Drop a superseded queued lead; its tracked obligation is carried forward by the superseding workflow lead. */
  private retireLead(lead: ExecutableLead): void {
    this.frontier.delete(lead.id)
    this.dedupIndex.delete(leadDedupKey(lead.origin, lead.operationKey, lead.vulnClass, lead.targetOracle))
    if (this.trackedObligations.has(lead.id)) { this.resolvedObligations.add(lead.id); this.saveState() }
  }

  private isDeepenable(l: ExecutableLead): boolean {
    return (l.status === 'refuted' || l.status === 'escalated_resolved') && (this.deepenings.get(l.id) ?? 0) < MAX_LEAD_DEEPENINGS
      && (l.kernelRejects > 0 || (this.probeSignals.get(l.id) ?? 0) > 0)
  }
}

/**
 * Thin fallback unmapped-endpoint sweeper for black-box-only targets with zero source/schema leads:
 * partitions routes by origin so `asset-triage.ts` stays <=800 LOC when delegating Lead Market fallback sweeps.
 */
export function buildUnmappedEndpointSweepLeads(
  routes: readonly GridRoute[],
  principals: readonly GridPrincipal[],
  maxLeads: number = Number.POSITIVE_INFINITY,
): ExecutableLeadInput[] {
  const personaIds = principals.map(p => p.id)
  const cap = Math.max(1, Math.floor(maxLeads))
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

/** Investigator route directory (moved to `route-directory.ts` for the 800-LOC cap; canonical operation-key dedup). */
export { renderOriginRouteDirectory } from './route-directory.ts'
