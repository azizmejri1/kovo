/**
 * Track B Cut 1 — lightweight single-turn closed-loop planner over the pure-fact World Graph.
 *
 * Agentic rounds make exactly one tool-free `providerPool` + `models.stream` call carrying only the
 * byte-bounded World Graph JSON, the run goal, and the remaining step cap. `$0` / `--no-llm` rounds
 * (no tactical profile) make zero provider calls and convert World Graph observations into bounded
 * typed step proposals. Malformed output or provider failure returns a structured `parseError`.
 */
import type { z } from 'zod'
import { plannerResponseSchema as dispatchPlannerResponseSchema, stripJsonFences } from './orchestration/assignments/exec-dispatch.ts'
import { isProfileHealthy, resolveProfilePoolForRole, type ResolvedModelProfile } from './runtime/llm/model-settings.ts'
import { providerOptionsFor } from './provider-runtime-policy.ts'
import { providerPool, type UsageCallback } from './runtime/llm/provider.ts'
import { classifyPersonaMetadata, classifyPersonaPrivilege } from './persona-privilege.ts'
import { formatBoundRoute, observedAuthFromMatrix } from './boundary/transport/route-binding.ts'
import {
  rankCapabilitiesForPlanner, serializeWorldGraph, type WorldGraphCausalEdge, type WorldGraphEndpointGroup, type WorldGraphFact, type WorldGraphOpenChain, type WorldGraphSnapshot,
} from './discovery/graph/world-graph.ts'

const DEFAULT_MAX_NEW_STEPS = 8
const SNAPSHOT_BYTE_BUDGET = 4096
const PLANNER_MAX_PROVIDER_CALLS = 2
const RAW_PREVIEW_CHARS = 160
const TENANCY_PERSONA_CAP = 8
const TENANCY_TENANT_CAP = 6
const TENANCY_ROLE_RE = /(?:^|[^a-z])(owner|admin|administrator|maintainer|manager|editor|developer|operator|support|billing|analyst|contributor|member|reader|viewer|readonly|guest|outsider|external|unauthenticated|anonymous|anon)(?=$|[^a-z])/i

/** Single authoritative planner response contract (shared with `applyPlannerNewSteps`). */
export const plannerResponseSchema = dispatchPlannerResponseSchema

export type LlmPlannerResponse = z.output<typeof plannerResponseSchema>
export type LlmPlannerStepProposal = LlmPlannerResponse['newSteps'][number]

export interface LlmPlannerParseError {
  stage: 'json' | 'schema' | 'provider'
  message: string
}

export interface LlmPlannerDecision {
  mode: 'llm' | 'deterministic-fallback'
  usedFallback: boolean
  providerCalls: number
  summary: string
  newSteps: LlmPlannerStepProposal[]
  cancelStepIds: string[]
  done: boolean
  parseError: LlmPlannerParseError | null
  droppedSteps: number
  snapshotBytes: number
  rawLength: number
  rawPreview: string
  /** True when the provider call was skipped: the planner already returned zero steps at this unchanged evidence watermark. */
  suppressed?: boolean
  /** Monotonic evidence watermark observed for this LLM round (absent on the `--no-llm` floor). */
  evidence?: PlannerEvidenceObservation
}

export interface PlanWithWorldGraphInput {
  runId: string
  goal: string
  roundNo: number
  snapshot: WorldGraphSnapshot
  /** Pre-serialized byte-bounded snapshot; serialized from `snapshot` at its `truncation.byteBudget` when omitted. */
  snapshotJson?: string
  approvedOrigins: readonly string[]
  profiles: readonly ResolvedModelProfile[]
  /** Per-persona tenant→role labels (no credentials) from `derivePersonaTenancy`. */
  personaTenancy?: readonly PersonaTenancy[]
  remainingStepCap: number
  maxNewSteps?: number
  noLlm?: boolean
  signal?: AbortSignal
  onUsage?: UsageCallback
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (profileId: string, err: string, hard: boolean) => void
}

/** Credential-free persona metadata used to derive tenant-role context (never secrets/sessions). */
export interface PersonaTenancyInput {
  handle: string; roleLabel: string; tenantRef?: string | null; privilege?: string | null
  rolesByTenant?: Readonly<Record<string, string | null | undefined>> | null
}
/** Compact per-persona tenant→role map surfaced to the planner (labels only). */
export interface PersonaTenancy { handle: string; rolesByTenant: Record<string, string> }

/**
 * Derive `rolesByTenant` per persona from structured persona metadata. Explicit `rolesByTenant`
 * maps win when provided; otherwise tenants come from the authoritative `classifyPersonaMetadata`
 * and each tenant's role is extracted from its co-located membership segment (handling bracketed
 * `[memberships=...]` blocks and hyphenated tenant names), falling back to explicit `privilege`
 * for single-tenant personas. Only labels are read — secrets, login config and sessions are never accepted.
 */
export function derivePersonaTenancy(personas: readonly PersonaTenancyInput[]): PersonaTenancy[] {
  const ordered = personas
    .map((persona, idx) => ({
      persona,
      rank: classifyPersonaPrivilege({ handle: persona.handle, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege }).rank,
      idx,
    }))
    .sort((a, b) => (a.rank - b.rank) || (a.idx - b.idx))
    .map(entry => entry.persona)
  return ordered.slice(0, TENANCY_PERSONA_CAP).flatMap(persona => {
    const rolesByTenant: Record<string, string> = {}
    if (persona.rolesByTenant && typeof persona.rolesByTenant === 'object') {
      for (const [rawTenant, rawRole] of Object.entries(persona.rolesByTenant).slice(0, TENANCY_TENANT_CAP)) {
        const tenant = rawTenant.trim().toLowerCase().replace(/[\s-]+/g, '_')
        if (!tenant) continue
        rolesByTenant[clip(tenant, 40)] = clip((rawRole ?? 'unknown').trim().toLowerCase() || 'unknown', 32)
      }
      if (Object.keys(rolesByTenant).length > 0) return [{ handle: clip(persona.handle, 48), rolesByTenant }]
    }
    const roleLabel = persona.roleLabel ?? ''
    const { tenants } = classifyPersonaMetadata({ handle: persona.handle, roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege })
    if (!tenants.length) {
      const role = (persona.privilege ?? TENANCY_ROLE_RE.exec(roleLabel)?.[1] ?? TENANCY_ROLE_RE.exec(persona.handle)?.[1] ?? 'unknown').trim().toLowerCase() || 'unknown'
      return [{ handle: clip(persona.handle, 48), rolesByTenant: { _none: clip(role, 32) } }]
    }
    const membershipBlock = /\bmemberships?\s*[:=]\s*([^\])]+)/i.exec(roleLabel)?.[1] ?? roleLabel
    const segments = membershipBlock.split(/[,;|]+/).map(seg => ({ seg, norm: seg.trim().toLowerCase().replace(/[\s-]+/g, '_') }))
    const fallback = tenants.length === 1 ? (persona.privilege ?? TENANCY_ROLE_RE.exec(roleLabel)?.[1]) : undefined
    for (const tenant of tenants.slice(0, TENANCY_TENANT_CAP)) {
      const segNorm = segments.find(s => s.norm.includes(tenant))?.norm ?? ''
      rolesByTenant[clip(tenant, 40)] = (TENANCY_ROLE_RE.exec(segNorm.replace(tenant, ' '))?.[1] ?? fallback ?? 'unknown').toLowerCase()
    }
    return [{ handle: clip(persona.handle, 48), rolesByTenant }]
  })
}

/** Multi-tenant run: some persona holds roles in >1 real tenant, or personas span >1 distinct real tenant. */
export function isMultiTenantTenancy(tenancy: readonly PersonaTenancy[]): boolean {
  const realTenants = (p: PersonaTenancy) => Object.keys(p.rolesByTenant).filter(t => t !== '_none')
  if (tenancy.some(p => realTenants(p).length > 1)) return true
  return new Set(tenancy.flatMap(realTenants)).size > 1
}

const MULTI_TENANT_PLANNER_GUIDANCE = [
  'Multi-tenant authorization boundary verification: personaTenancy lists each approved persona\'s rolesByTenant (role labels only, no credentials). A persona holding roles in several tenants may need a tenant-scoped session (re-authenticate or switch session with the explicit tenant selector/parameter the app exposes) before a control-vs-variant replay; do not assume the default-tenant session is the right scope, and do not silently substitute a different persona. Name the intended persona + tenant scope for each actor in the hypothesis.',
  'Persona scope: generic investigation steps that do not explicitly target a cross-tenant / peer-tenant resource must name only attacker-side personas (primary-tenant single-tenant low-privilege or anonymous); never route search, query, listing, or filter probes of primary-tenant or anonymous flows through a secondary/peer-tenant or multi-tenant persona.',
  'Capability scoping: when an earlier verified hop leaks or mints a service/runner/machine token that the worker sealed via ctx.seal_capability, downstream privileged operations on sibling endpoints may expect that sealed capability as the Authorization Bearer credential (or a service-specific header) rather than the original user session; plan the next hop to present the sealed capability handle and verify the boundary with control (user session) vs. variant (sealed capability).',
]

function clip(text: string, max: number): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}

function hostOf(origin: string): string {
  try {
    return new URL(origin).host
  } catch {
    return clip(origin, 60)
  }
}

function stepCap(input: Pick<PlanWithWorldGraphInput, 'remainingStepCap' | 'maxNewSteps'>): number {
  const cap = Math.min(input.remainingStepCap, input.maxNewSteps ?? DEFAULT_MAX_NEW_STEPS)
  return Number.isFinite(cap) ? Math.max(0, Math.floor(cap)) : 0
}

function matrixSummary(group: WorldGraphEndpointGroup): string {
  return Object.entries(group.authMatrix).slice(0, 4)
    .map(([principal, c]) => `${principal}: 2xx=${c['2xx']} 401=${c['401']} 403=${c['403']} other=${c.other}`).join('; ')
}

/** `/path` → `https://host:port/path` (non-path labels pass through) so every proposal binds routes to their origin. */
function boundPath(origin: string, route: string): string {
  return route.startsWith('/') ? formatBoundRoute({ origin, pathTemplate: route }) : route
}

function groupProposal(group: WorldGraphEndpointGroup): LlmPlannerStepProposal {
  const auth = observedAuthFromMatrix(group.authMatrix)
  return {
    title: clip(`World-graph access boundary · ${hostOf(group.origin)} · ${group.prefix}`, 200),
    hypothesis: clip(`Observed per-principal status asymmetry on ${group.methods.join('/')} ${group.sampleTemplates.map(t => boundPath(group.origin, t)).join(', ')}${auth ? ` [auth=${auth}]` : ''} (${matrixSummary(group)}). ` +
      'Verify whether the access boundary holds for every approved principal with control-vs-variant replays; read-only first, reversible benign deltas only for mutating routes.', 1200),
    category: 'broken-access-control', priority: group.mutating ? 88 : 84, origins: [group.origin],
    skills: ['access-control-bola-bfla', 'false-positive-elimination'], dependsOnFactIds: [], dependsOnStepIds: [],
  }
}

function factCategory(fact: WorldGraphFact): string {
  if (fact.kind === 'auth' || fact.kind === 'object_ref') return 'broken-access-control'
  if (fact.kind === 'cors') return 'cors-client-side'
  return 'misconfig-exposure'
}

function factProposal(fact: WorldGraphFact): LlmPlannerStepProposal {
  return {
    title: clip(`World-graph lead follow-up · ${hostOf(fact.origin)} · ${fact.route ?? fact.kind}`, 200),
    hypothesis: clip(`Verify unconfirmed ${fact.kind} observation${fact.route ? ` on ${boundPath(fact.origin, fact.route)}` : ''}: ${fact.summary}. Confirm or refute with a benign host-verified differential.`, 1200),
    category: factCategory(fact), priority: 80, origins: [fact.origin],
    skills: ['false-positive-elimination'], dependsOnFactIds: [fact.id], dependsOnStepIds: [],
  }
}

function edgeProposal(edge: WorldGraphCausalEdge): LlmPlannerStepProposal {
  const resource = edge.resourceKey ? ` carrying ${edge.resourceKey}` : ''
  return {
    title: clip(`World-graph cross-origin chain · ${hostOf(edge.fromOrigin)} → ${hostOf(edge.toOrigin)} · ${edge.to}`, 200),
    hypothesis: clip(`Observed ${edge.hostVerified ? 'host-verified' : 'runtime'} causal edge ${edge.from} on ${edge.fromOrigin} -> ${edge.to} on ${edge.toOrigin}${resource}. ` +
      'Verify whether the consumer independently enforces authorization for producer-derived identifiers.', 1200),
    category: 'broken-access-control', priority: 84, origins: [...new Set([edge.toOrigin, edge.fromOrigin])],
    skills: ['cross-host-chaining', 'multihop-chains'], dependsOnFactIds: [], dependsOnStepIds: [],
  }
}

function openChainProposal(chain: WorldGraphOpenChain): LlmPlannerStepProposal {
  const target = boundPath(chain.origin, chain.stalledEndpoint ?? chain.nextHop ?? 'next declared hop')
  return {
    title: clip(`World-graph open chain continuation · ${hostOf(chain.origin)} · Hop ${chain.maxVerifiedHop + 1}/${chain.declaredHops} · ${target}`, 200),
    hypothesis: clip(`Source-predicted chain hypothesis ${chain.id} verified ${chain.maxVerifiedHop}/${chain.declaredHops} hop(s) and stalled at ${target}` +
      `${chain.nextHop ? ` (${chain.nextHop})` : ''}. Continue from the verified hops toward the next declared hop with a control-vs-variant verification; ` +
      'the endpoint may be source-predicted rather than runtime-observed.', 1200),
    category: 'broken-access-control', priority: 90, origins: [chain.origin],
    skills: ['multihop-chains', 'chain-primitives'], dependsOnFactIds: [chain.id], dependsOnStepIds: [],
  }
}

/**
 * `$0` / `--no-llm` floor: zero provider calls. Round-robins open chain hypotheses, auth-asymmetric
 * unconfirmed groups, unconfirmed leads/facts, and observed cross-origin causal edges into bounded
 * typed proposals.
 */
export function buildDeterministicFallbackPlan(input: {
  snapshot: WorldGraphSnapshot
  approvedOrigins: readonly string[]
  remainingStepCap: number
  maxNewSteps?: number
}): LlmPlannerStepProposal[] {
  const cap = stepCap(input)
  const approved = new Set(input.approvedOrigins)
  const lanes: LlmPlannerStepProposal[][] = [
    (input.snapshot.openChains ?? []).map(openChainProposal),
    input.snapshot.groups.filter(g => g.authAsymmetric && !g.confirmed).map(groupProposal),
    input.snapshot.facts.filter(f => !f.confirmed && (f.lead || f.route)).map(factProposal),
    input.snapshot.edges.filter(e => e.crossOrigin).map(edgeProposal),
  ]
  const out: LlmPlannerStepProposal[] = []
  const titles = new Set<string>()
  for (let i = 0; out.length < cap && lanes.some(lane => i < lane.length); i += 1) {
    for (const lane of lanes) {
      const proposal = lane[i]
      if (!proposal || out.length >= cap) continue
      const origins = proposal.origins.filter(origin => approved.size === 0 || approved.has(origin))
      const key = proposal.title.toLowerCase()
      if (!origins.length || titles.has(key)) continue
      titles.add(key)
      out.push({ ...proposal, origins })
    }
  }
  return out
}

const PLANNER_CTRL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+/g
const PLANNER_HTTP_400_RE = /\b400\b|bad\s+request|invalid_request_error|MissingSessionID/i
const COMPACT_RETRY_BYTE_BUDGET = 4096

/** Strip invalid UTF-16 lone surrogates and ASCII control bytes (preserving `\t`, `\n`, `\r`) so upstream JSON parsers never 400. */
export function sanitizePlannerText(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += text[i]! + text[i + 1]!
        i += 1
      }
      continue
    }
    if (code >= 0xdc00 && code <= 0xdfff) continue
    out += text[i]!
  }
  return out.replace(PLANNER_CTRL_CHARS_RE, ' ')
}

/**
 * Compact a WorldGraph snapshot for resilient HTTP 400 retry: strips verbose worker note prose
 * while preserving structured endpoints, openChains, declaredOperations, capabilities, causal edges,
 * and behavioral dossier summary.
 */
export function compactWorldGraphForRetry(snapshot: WorldGraphSnapshot): WorldGraphSnapshot {
  const groups = [...snapshot.groups]
    .sort((a, b) => (Number(b.authAsymmetric && !b.confirmed) - Number(a.authAsymmetric && !a.confirmed)) || (Number(!b.confirmed) - Number(!a.confirmed)))
    .slice(0, 24)
  const facts = snapshot.facts
    .filter(f => !f.confirmed && (f.lead || f.route))
    .slice(0, 12)
    .map(f => ({
      ...f,
      summary: clip(sanitizePlannerText(f.summary), 80),
      ...(f.route ? { route: sanitizePlannerText(f.route) } : {}),
    }))
  const openChains = (snapshot.openChains ?? []).slice(0, 12).map(c => ({
    ...c,
    ...(c.stalledEndpoint ? { stalledEndpoint: sanitizePlannerText(c.stalledEndpoint) } : {}),
    ...(c.nextHop ? { nextHop: sanitizePlannerText(c.nextHop) } : {}),
  }))
  const declaredOperations = (snapshot.declaredOperations ?? []).slice(0, 40)
  const capabilities = rankCapabilitiesForPlanner(snapshot.capabilities ?? [], { limit: 20 })
  const edges = snapshot.edges.slice(0, 24)
  const codeRoutes = snapshot.codeRoutes.slice(0, 24)
  const byteBudget = Math.min(COMPACT_RETRY_BYTE_BUDGET, snapshot.truncation?.byteBudget ?? SNAPSHOT_BYTE_BUDGET)
  return {
    ...snapshot,
    groups,
    facts,
    edges,
    codeRoutes,
    ...(snapshot.openChains ? { openChains } : {}),
    ...(snapshot.declaredOperations ? { declaredOperations } : {}),
    ...(snapshot.capabilities ? { capabilities } : {}),
    truncation: { ...snapshot.truncation, byteBudget },
  }
}

function isPlannerHttp400Error(message: string): boolean {
  return PLANNER_HTTP_400_RE.test(message)
}

function selectRetryPoolAfter400(pool: readonly ResolvedModelProfile[], failedPrimaryId?: string): ResolvedModelProfile[] {
  if (pool.length <= 1 || !failedPrimaryId) return [...pool]
  const now = Date.now()
  const otherHealthy = pool.filter(p => p.id !== failedPrimaryId && isProfileHealthy(p, now))
  return otherHealthy.length > 0 ? otherHealthy : [...pool]
}

// ---------------------------------------------------------------------------
// Evidence watermark: suppress redundant zero-step LLM rounds, wake on new evidence
// ---------------------------------------------------------------------------

const WATERMARK_RUN_CAP = 64
const WATERMARK_KEY_CAP = 4096
const EVIDENCE_DELTA_CAPABILITY_CAP = 6

/** New evidence since the previous LLM planner round (credential-free labels only). */
export interface PlannerEvidenceDelta {
  newCapabilities: Array<{ kind: string; surface: string; origin: string; endpoint?: string }>
  newLedgerHops: number; maxVerifiedHop: number; hopAdvanced: boolean; newAnomalies: number; newConfirmed: number
}
export interface PlannerEvidenceObservation {
  /** Monotonic per-run revision; bumps only when strictly new evidence appears. */
  revision: number
  /** Evidence advanced since the previous round: the stall counter was reset and the planner woken. */
  wake: boolean
  /** Consecutive zero-step LLM rounds (including suppressed ones) at the current revision. */
  consecutiveEmptyRounds: number
  delta: PlannerEvidenceDelta | null
}

interface WatermarkState {
  revision: number; seenCaps: Set<string>; seenEdges: Set<string>; seenAnomalies: Set<string>
  maxVerifiedHop: number; confirmed: number; emptyAtRevision: number | null; lastDone: boolean; consecutiveEmpty: number
  /** Wake delta whose LLM round failed (provider/parse); replayed on the next round so it is never lost. */
  pendingDelta: PlannerEvidenceDelta | null
}

const plannerWatermarks = new Map<string, WatermarkState>()

function boundedAdd(set: Set<string>, key: string): void {
  set.add(key)
  if (set.size > WATERMARK_KEY_CAP) set.delete(set.values().next().value as string)
}

/** Non-opaque capability (any kind but plain leaked IDs) keyed by its credential-free canonical shape. */
function snapshotEvidenceKeys(snapshot: WorldGraphSnapshot) {
  const caps = (snapshot.capabilities ?? []).filter(c => c.kind !== 'opaque_object_ref')
    .map(c => ({ key: [c.kind, c.tenantScope, c.serviceOrigin, c.surface, c.endpoint ?? ''].join('|'), cap: c }))
  const edges = snapshot.edges.filter(e => e.source === 'capability_ledger').map(e => e.id)
  const anomalies = [
    ...snapshot.facts.filter(f => f.lead && !f.confirmed).map(f => `fact:${f.id}`),
    ...snapshot.groups.filter(g => g.authAsymmetric && !g.confirmed).map(g => `group:${g.origin}|${g.prefix}`),
  ]
  const confirmed = snapshot.facts.filter(f => f.confirmed).length + snapshot.groups.filter(g => g.confirmed).length
  const maxVerifiedHop = Math.max(0, ...(snapshot.openChains ?? []).map(c => c.maxVerifiedHop))
  return { caps, edges, anomalies, confirmed, maxVerifiedHop }
}

/**
 * Fold one World Graph snapshot into the run's monotonic evidence watermark. The first observation is the
 * baseline (never a wake). Later rounds bump `revision` only for strictly new non-opaque capabilities,
 * capability-ledger hop edges, max verified hop depth, lead anomalies, or confirmed findings; evictions from
 * the bounded snapshot never count as progress. A bump resets the zero-step stall counter (`wake`).
 */
export function observePlannerEvidence(runId: string, snapshot: WorldGraphSnapshot): PlannerEvidenceObservation {
  const keys = snapshotEvidenceKeys(snapshot)
  const prior = plannerWatermarks.get(runId)
  if (prior) plannerWatermarks.delete(runId)
  const state: WatermarkState = prior ?? {
    revision: 0, seenCaps: new Set(), seenEdges: new Set(), seenAnomalies: new Set(), maxVerifiedHop: 0, confirmed: 0,
    emptyAtRevision: null, lastDone: false, consecutiveEmpty: 0, pendingDelta: null,
  }
  plannerWatermarks.set(runId, state)
  if (plannerWatermarks.size > WATERMARK_RUN_CAP) plannerWatermarks.delete(plannerWatermarks.keys().next().value as string)
  const newCaps = keys.caps.filter(c => !state.seenCaps.has(c.key))
  const newEdges = keys.edges.filter(id => !state.seenEdges.has(id))
  const newAnomalies = keys.anomalies.filter(k => !state.seenAnomalies.has(k))
  const hopAdvanced = keys.maxVerifiedHop > state.maxVerifiedHop
  const newConfirmed = Math.max(0, keys.confirmed - state.confirmed)
  for (const c of newCaps) boundedAdd(state.seenCaps, c.key)
  for (const id of newEdges) boundedAdd(state.seenEdges, id)
  for (const k of newAnomalies) boundedAdd(state.seenAnomalies, k)
  state.maxVerifiedHop = Math.max(state.maxVerifiedHop, keys.maxVerifiedHop)
  state.confirmed = Math.max(state.confirmed, keys.confirmed)
  const advanced = Boolean(prior) && (newCaps.length > 0 || newEdges.length > 0 || hopAdvanced || newAnomalies.length > 0 || newConfirmed > 0)
  if (!advanced) {
    const pending = state.pendingDelta
    state.pendingDelta = null
    return { revision: state.revision, wake: Boolean(pending), consecutiveEmptyRounds: state.consecutiveEmpty, delta: pending }
  }
  state.revision += 1
  state.consecutiveEmpty = 0
  state.emptyAtRevision = null
  const ranked = rankCapabilitiesForPlanner(newCaps.map(c => c.cap), { limit: EVIDENCE_DELTA_CAPABILITY_CAP })
  return {
    revision: state.revision, wake: true, consecutiveEmptyRounds: 0,
    delta: {
      newCapabilities: ranked.map(c => ({ kind: c.kind, surface: c.surface, origin: c.serviceOrigin, ...(c.endpoint ? { endpoint: c.endpoint } : {}) })),
      newLedgerHops: newEdges.length, maxVerifiedHop: state.maxVerifiedHop, hopAdvanced, newAnomalies: newAnomalies.length, newConfirmed,
    },
  }
}

/** True when the planner already answered with zero steps at this exact evidence revision. */
function plannerStalledAtWatermark(runId: string, observation: PlannerEvidenceObservation): boolean {
  const state = plannerWatermarks.get(runId)
  return Boolean(state && state.emptyAtRevision !== null && state.emptyAtRevision === observation.revision)
}

/** Record an LLM round outcome; provider/parse failures never mark a stall (retrying them is legitimate). */
function recordPlannerRoundOutcome(runId: string, observation: PlannerEvidenceObservation, decision: LlmPlannerDecision): PlannerEvidenceObservation {
  const state = plannerWatermarks.get(runId)
  if (!state) return observation
  if (decision.parseError) {
    if (observation.delta) state.pendingDelta = observation.delta
    return observation
  }
  if (decision.newSteps.length > 0) {
    state.emptyAtRevision = null
    state.consecutiveEmpty = 0
  } else {
    state.emptyAtRevision = observation.revision
    state.consecutiveEmpty += 1
  }
  state.lastDone = decision.done
  return { ...observation, consecutiveEmptyRounds: state.consecutiveEmpty }
}

/** Zero-provider-call decision for a round whose evidence watermark is unchanged since a zero-step answer. */
function suppressedPlannerDecision(runId: string, observation: PlannerEvidenceObservation, snapshotBytes: number): LlmPlannerDecision {
  const state = plannerWatermarks.get(runId)!
  state.consecutiveEmpty += 1
  return {
    mode: 'llm', usedFallback: false, providerCalls: 0, newSteps: [], cancelStepIds: [], done: state.lastDone, parseError: null,
    droppedSteps: 0, snapshotBytes, rawLength: 0, rawPreview: '', suppressed: true,
    summary: `suppressed: planner returned no steps at evidence watermark r${observation.revision}; awaiting a new capability, hop, or anomaly`,
    evidence: { ...observation, consecutiveEmptyRounds: state.consecutiveEmpty },
  }
}

const ORIGIN_AUTH_BINDING_GUIDANCE = 'Origin + auth binding (multi-origin run): boundRoutes / declaredOperations bind every route to its full origin and discovered auth scheme (authScheme/authRequirement, observed [auth=...]). Copy that exact origin into chainHops[].origin and the route verbatim into chainHops[].endpoint, and present the matching credential kind for that scheme; never retarget a route onto a sibling origin it was not discovered on.'

const EVIDENCE_WAKE_GUIDANCE = 'EVIDENCE WAKE: header.evidenceDelta lists capabilities, verified hops, or anomalies acquired since your previous (empty) round. Re-plan from them first: propose the next hop that presents each newly sealed capability (signing material, minted session, scoped token, signed URL, state/internal handle) to its downstream consumer, or continues the advanced chain to its next declared hop, with a control-vs-variant verification.'

/** Planner prompt (exported for prompt-contract tests); pure, no provider calls. */
export function plannerMessages(input: PlanWithWorldGraphInput, snapshotJson: string, cap: number, evidenceDelta?: PlannerEvidenceDelta | null): { systemPrompt: string; user: string } {
  const tenancy = input.personaTenancy ?? []
  const multiTenant = isMultiTenantTenancy(tenancy)
  const isGreyBox = input.snapshot.codeRoutes.length === 0
  const systemPrompt = sanitizePlannerText([
    'You are the chain planner for Kovo, a defensive web-application QA and security verification scanner running an authorized assessment.',
    'You receive a bounded pure-fact World Graph of already-observed run state: endpoint groups with per-principal status matrices, causal edges (capability-ledger edges carry the endpoint each verified hop landed on), derived capabilities (with exact producer field/header names and producerRoute), observedHeaders (verbatim custom response headers observed on producer routes), declaredOperations (OpenAPI/discovered operation schemas when codeRoutes is empty), facts/leads, controller routes, and openChains (chain hypotheses with declaredHops, maxVerifiedHop, and the stalledEndpoint/nextHop where verification stopped).',
    'Propose verification steps that target observed, unconfirmed surfaces (auth-asymmetric or mutating groups, unconfirmed leads, cross-origin edges).',
    'Artifact-name fidelity: when planning a chain that consumes a dossier-observed header (observedHeaders / behavioralDossier) or a promoted signing_material / scoped_token capability (capabilities[].field / capabilities[].header / producerRoute), copy the EXACT header/field name and producer route verbatim into the step hypothesis and chainHops — NEVER paraphrase or invent synonym header/field names.',
    'Signing-material chains: when capabilities includes signing_material alongside any webhook or signed POST/PUT endpoint, prioritize a multi_hop_chain step (producer route -> ctx.seal_capability -> ctx.hmac_sign -> consumer endpoint) referencing the exact producer route and field name verbatim.',
    'Next-hop steps may target source-predicted / code-audit / declared endpoints (openChains stalledEndpoint/nextHop, declaredOperations, code-audit lead routes) even when no runtime exchange has observed them yet; for each open chain, prefer one step that continues from its verified hops to the next declared hop and cite the chain id in dependsOnFactIds.',
    ...(isGreyBox ? [
      'Grey-box multi-hop synthesis (codeRoutes is empty): compose observed facts, capabilities, causal edges, and declaredOperations across all approved origins into structured stepKind="multi_hop_chain" steps with ordered chainHops=[{hop, origin, method, endpoint, role}] and terminalVulnClass. Push past intermediate handles, jobs, or derived tokens to terminal protected impact.',
      'End-to-end consolidation: once hops 1..K of a trajectory are observed in facts/capabilities/edges, emit ONE end-to-end stepKind="multi_hop_chain" consolidation step targeting Hop 1 -> ... -> Terminal in a single ctx.prove_composite script (Mode A fresh_clean_replay) rather than isolated single-hop retries.',
      'Dual-terminal capability fan-out: when a newly minted session or scoped token capability is recorded in capabilities, fan out across BOTH privileged state-mutation routes (PATCH/POST/PUT on billing, payout, user/role, deployment, settings) AND read/export routes on the matching origin rather than locking onto a single terminal family.',
      'Do NOT return done=true in grey-box mode while unconfirmed declaredOperations, unprobed approved origins, or untested cross-origin / cross-endpoint multi-hop pairs remain; propose a fresh bounded wave of multi_hop_chain steps covering remaining declaredOperations and sibling origins instead.',
    ] : []),
    ...(input.snapshot.boundRoutes?.length ? [ORIGIN_AUTH_BINDING_GUIDANCE] : []),
    ...(multiTenant ? MULTI_TENANT_PLANNER_GUIDANCE : []),
    ...(evidenceDelta ? [EVIDENCE_WAKE_GUIDANCE] : []),
    'Describe hypotheses by verification class and route template only; never include raw probe strings or credentials.',
    'Respond with ONLY one JSON object, no prose.',
  ].join('\n'))
  const header = JSON.stringify({
    task: 'world-graph single-turn planner round',
    goal: clip(sanitizePlannerText(input.goal), 400),
    roundNo: input.roundNo,
    remainingStepCap: cap,
    approvedOrigins: input.approvedOrigins.slice(0, 16),
    ...(multiTenant ? { personaTenancy: tenancy } : {}),
    ...(evidenceDelta ? { evidenceDelta } : {}),
    responseContract: {
      summary: 'string',
      newSteps: `array (<= ${cap}) of {title, hypothesis, category, priority 0-100, origins (subset of approvedOrigins), skills, dependsOnFactIds (World Graph fact ids), dependsOnStepIds, stepKind?: "single_surface"|"multi_hop_chain", chainHops?: [{hop?, origin?, method?, endpoint, role?}], terminalVulnClass?: string}`,
      cancelStepIds: 'array of step ids (usually empty)',
      done: isGreyBox
        ? 'boolean: true only when no observed unconfirmed surface, unconfirmed declaredOperations, unprobed approved origins, or untested cross-origin multi-hop pairs remain AND openChains is empty'
        : 'boolean: true only when no observed unconfirmed surface remains worth verifying AND openChains is empty (an open chain hypothesis is not done)',
    },
  })
  return { systemPrompt, user: `${header}\nWORLD_GRAPH=${sanitizePlannerText(snapshotJson)}` }
}

async function streamPlannerAnswer(
  input: PlanWithWorldGraphInput,
  pool: ResolvedModelProfile[],
  prompt: { systemPrompt: string; user: string },
  sessionId: string,
): Promise<string> {
  const primary = pool.find(p => isProfileHealthy(p, Date.now())) ?? pool[0]
  const { models, model } = providerPool(pool, 'chain-planner', providerOptionsFor(input.runId, 'tactical', 'worker', {
    profile: primary, signal: input.signal, onUsage: input.onUsage, maxCalls: PLANNER_MAX_PROVIDER_CALLS,
    onProfileSuccess: input.onProfileSuccess, onProfileFailure: input.onProfileFailure,
  }))
  const stream = models.stream(model, {
    systemPrompt: prompt.systemPrompt,
    messages: [{ role: 'user', content: prompt.user, timestamp: Date.now() }],
    tools: [],
  }, { sessionId })
  let out = ''
  for await (const ev of stream) {
    if (ev.type === 'text_delta' && typeof ev.delta === 'string') out += ev.delta
  }
  const res = await stream.result()
  if (res.stopReason === 'error' || res.stopReason === 'aborted') {
    throw new Error(clip(res.errorMessage ?? `planner stream ${res.stopReason}`, 240))
  }
  if (!out && Array.isArray(res.content)) {
    out = res.content
      .filter((p): p is { type: 'text'; text: string } => p.type === 'text' && typeof p.text === 'string')
      .map(p => p.text).join('')
  }
  return out.trim()
}

/** Parse a planner answer (fenced or bare JSON) into the shared contract with a typed parse error. */
function parsePlannerAnswer(answer: string): { data: LlmPlannerResponse | null; parseError: LlmPlannerParseError | null } {
  let json: unknown
  try {
    json = JSON.parse(stripJsonFences(answer))
  } catch (error) {
    return { data: null, parseError: { stage: 'json', message: clip(error instanceof Error ? error.message : String(error), 240) } }
  }
  const parsed = plannerResponseSchema.safeParse(json)
  if (!parsed.success) {
    const message = parsed.error.issues.slice(0, 4).map(i => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')
    return { data: null, parseError: { stage: 'schema', message: clip(message, 240) } }
  }
  return { data: parsed.data, parseError: null }
}

/**
 * Turn one raw planner answer into a typed decision (shared by the World Graph turn and the gated
 * legacy tool planner). Proposals beyond `cap` are reported via `droppedSteps`; origin scoping,
 * dedupe and budget attribution stay in `applyPlannerNewSteps` so funnel accounting stays exact.
 */
export function decidePlannerAnswer(answer: string, cap: number, snapshotBytes = 0): LlmPlannerDecision {
  const { data, parseError } = parsePlannerAnswer(answer)
  const newSteps = data ? data.newSteps.slice(0, Math.max(0, cap)) : []
  return {
    mode: 'llm', usedFallback: false, providerCalls: 1, summary: data ? clip(data.summary, 300) : '', newSteps,
    cancelStepIds: data?.cancelStepIds ?? [], done: data?.done ?? false, parseError,
    droppedSteps: data ? data.newSteps.length - newSteps.length : 0, snapshotBytes,
    rawLength: answer.length, rawPreview: clip(answer, RAW_PREVIEW_CHARS),
  }
}

/** Closed-loop single-turn planner: deterministic `$0` floor or bounded LLM call with HTTP-400 compacted retry. Never throws. */
export async function planWithWorldGraph(input: PlanWithWorldGraphInput): Promise<LlmPlannerDecision> {
  const cap = stepCap(input)
  const rawSnapshotJson = input.snapshotJson ?? serializeWorldGraph(input.snapshot, input.snapshot.truncation?.byteBudget ?? SNAPSHOT_BYTE_BUDGET)
  const snapshotJson = sanitizePlannerText(rawSnapshotJson)
  const base = { cancelStepIds: [] as string[], done: false, parseError: null, droppedSteps: 0, snapshotBytes: Buffer.byteLength(snapshotJson, 'utf8'), rawLength: 0, rawPreview: '' }
  const pool = input.noLlm ? [] : resolveProfilePoolForRole('tactical', input.profiles)
  if (pool.length === 0) {
    const newSteps = buildDeterministicFallbackPlan({ ...input, remainingStepCap: cap })
    return { ...base, mode: 'deterministic-fallback', usedFallback: true, providerCalls: 0, summary: `deterministic world-graph floor: ${newSteps.length} proposal(s)`, newSteps }
  }
  // Evidence watermark (LLM rounds only; the `--no-llm` floor above never reaches here).
  const observation = observePlannerEvidence(input.runId, input.snapshot)
  if (plannerStalledAtWatermark(input.runId, observation)) return suppressedPlannerDecision(input.runId, observation, base.snapshotBytes)
  const decision = await planWithProvider(input, pool, snapshotJson, cap, base, observation.delta)
  return { ...decision, evidence: recordPlannerRoundOutcome(input.runId, observation, decision) }
}

async function planWithProvider(
  input: PlanWithWorldGraphInput, pool: ResolvedModelProfile[], snapshotJson: string, cap: number,
  base: Pick<LlmPlannerDecision, 'cancelStepIds' | 'done' | 'parseError' | 'droppedSteps' | 'snapshotBytes' | 'rawLength' | 'rawPreview'>,
  evidenceDelta: PlannerEvidenceDelta | null,
): Promise<LlmPlannerDecision> {
  const sessionId = `chain-planner:${input.runId}`
  let answer = ''
  try {
    answer = await streamPlannerAnswer(input, pool, plannerMessages(input, snapshotJson, cap, evidenceDelta), sessionId)
  } catch (error) {
    const message = clip(error instanceof Error ? error.message : String(error), 240)
    if (isPlannerHttp400Error(message) && !input.signal?.aborted) {
      const compactedSnapshot = compactWorldGraphForRetry(input.snapshot)
      const compactedJson = sanitizePlannerText(serializeWorldGraph(compactedSnapshot, compactedSnapshot.truncation.byteBudget))
      const failedPrimary = pool.find(p => isProfileHealthy(p, Date.now())) ?? pool[0]
      const retryPool = selectRetryPoolAfter400(pool, failedPrimary?.id)
      try {
        const retryAnswer = await streamPlannerAnswer(input, retryPool, plannerMessages(input, compactedJson, cap, evidenceDelta), `${sessionId}:compact`)
        return { ...decidePlannerAnswer(retryAnswer, cap, Buffer.byteLength(compactedJson, 'utf8')), providerCalls: 2 }
      } catch (retryError) {
        const retryMessage = clip(retryError instanceof Error ? retryError.message : String(retryError), 240)
        return { ...base, mode: 'llm', usedFallback: false, providerCalls: 2, summary: '', newSteps: [], parseError: { stage: 'provider', message: retryMessage } }
      }
    }
    return { ...base, mode: 'llm', usedFallback: false, providerCalls: 1, summary: '', newSteps: [], parseError: { stage: 'provider', message } }
  }
  return decidePlannerAnswer(answer, cap, base.snapshotBytes)
}
