/**
 * Grey-box capability fan-out + generic route-archetype verification hypotheses.
 *
 * 1. Dual-terminal capability fan-out: when a session / scoped-token capability is recorded in the
 *    CapabilityLedger, plan verification of its authorization boundary on BOTH privileged
 *    state-mutation terminals and read/export terminals of the matching origin, interleaved so a
 *    bounded slot budget never collapses onto a single terminal family.
 * 2. Route-shape archetype hypotheses: SSE/event-stream, OAuth/OIDC/SSO redirect, numeric/ledger
 *    state-transition, and search/facet routes are recognized purely from generic HTTP methods,
 *    media types, parameter names, and standard path vocabulary (zero app-specific hardcoding) and
 *    turned into bounded defensive verification hypotheses.
 *
 * Every rendered route carries its full origin and discovered auth scheme. Strictly LLM-gated
 * grey-box; idempotent via hypothesis tags.
 */
import { canonicalOrigin, formatBoundRoute } from '../../boundary/transport/route-binding.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, type WorldGraphDeclaredOperation } from '../../discovery/graph/world-graph.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE } from '../../runtime/agent/agent-prompts.ts'
import type { ChainStep, Run, Store } from '../../store.ts'

export type GreyBoxTerminalFamily = 'mutation' | 'read_export'
export type GreyBoxRouteArchetype = 'event_stream' | 'auth_redirect' | 'state_transition' | 'search_facet'

export interface GreyBoxFanoutProposal {
  tag: string
  title: string
  hypothesis: string
  category: string
  priority: number
  origins: string[]
  skills: string[]
  terminalFamily?: GreyBoxTerminalFamily | 'dual'
  archetype?: GreyBoxRouteArchetype
}

export interface FanoutCapabilityInput {
  capId: string
  kind: string
  serviceOrigin: string
  provenance?: string
  actorPersona?: string
  temporalState?: string
}

export interface FanoutPersonaInput {
  handle: string
  roleLabel?: string | null
  tenantRef?: string | null
  privilege?: string | null
  configIndex?: number
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READS = new Set(['GET', 'HEAD'])
/** Minted-session / scoped-token / secret-material kinds whose authorization boundary is fanned out across terminal families. */
const FANOUT_CAPABILITY_KINDS = new Set(['identity_session', 'scoped_token', 'signing_material'])
const INACTIVE_CAPABILITY_STATES = new Set(['revoked', 'expired', 'demoted'])
/** Per-run idempotent budgets + dispatch priorities (deduped against ALL existing steps via hypothesis tags). */
export const MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN = 6
export const MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN = 8
export const GREYBOX_ARCHETYPE_PRIORITY = 92
export const GREYBOX_CAPABILITY_FANOUT_PRIORITY = 94
const ARCHETYPE_TAG = '[gb_archetype:', FANOUT_TAG = '[cap_fanout:'
const PRIVILEGED_MUTATION_RE = /\/(?:billing|payouts?|payments?|users?|members?|roles?|permissions?|deploy(?:ments?)?|releases?|settings?|config(?:uration)?|keys?|tokens?|credentials?|webhooks?|approv(?:e|als?)|admin|plans?|subscriptions?|policies?|secrets?)(?:\/|$)/i
const READ_EXPORT_RE = /\/(?:data|exports?|reports?|secrets?|invoices?|profiles?|audits?|audit[-_]?logs?|downloads?|archives?|records?|statements?|backups?|snapshots?|vaults?)(?:\/|$)/i
const EVENT_STREAM_PATH_RE = /\/(?:events?|streams?|sse|subscribe|subscriptions?\/stream|notifications\/stream)(?:\/|$)/i
const AUTH_REDIRECT_PATH_RE = /\/(?:authorize|authorization|oauth2?|oidc|openid|sso|login|signin|sign[-_]in|callback)(?:\/|$)/i
const REDIRECT_PARAM_RE = /^(?:next|redirect(?:_?uri|_?url|_?to)?|return(?:_?to|_?url)?|continue|callback(?:_?url)?|dest(?:ination)?|target(?:_?url)?)$/i
const STATE_TRANSITION_RE = /(?:balances?|transfers?|credits?|quotas?|orders?|refunds?|redeem|redemptions?|payouts?|vouchers?|coupons?|limits?|wallets?|ledgers?|points|amount|quantity|qty)/i
const STATE_TRANSITION_PATH_RE = /\/(?:billing|invoices?|subscriptions?|automations?|deploy(?:ments?)?|approv(?:e|als?)|workflows?|releases?|transitions?|state|status|withdraw(?:als?)?)(?:\/|$)/i
const STATE_TRANSITION_KEY_RE = /^(?:status|state|stage|phase)$/i
const AUTH_FLOW_PATH_RE = /\/(?:login|logout|sign[-_]?(?:in|out|up)|register|oauth2?|oidc|token|sessions?|authorize|authorization|callback|sso|password|mfa|2fa)(?:\/|$)/i
const SEARCH_PATH_RE = /\/(?:search|query|facets?|autocomplete|suggest(?:ions)?|filters?)(?:\/|$)/i
const SEARCH_PARAM_RE = /^(?:q|query|search|term|keyword|facets?|filters?)$/i
const MAX_ARCHETYPE_TARGETS = 3
const MAX_FANOUT_TERMINALS_PER_FAMILY = 3

const opKey = (op: Pick<WorldGraphDeclaredOperation, 'origin' | 'method' | 'pathTemplate'>) =>
  `${canonicalOrigin(op.origin) || op.origin}|${op.method.toUpperCase()}|${normalizeRouteTemplate(op.pathTemplate)}`
const opAuth = (op: WorldGraphDeclaredOperation) => op.authScheme ?? op.authRequirement
const boundOp = (op: WorldGraphDeclaredOperation) =>
  formatBoundRoute({ origin: op.origin, method: op.method, pathTemplate: op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate, authScheme: opAuth(op) })
const hostOf = (origin: string): string => { try { return new URL(origin).host } catch { return origin } }

/** Terminal family of a declared operation (`null` for neither privileged mutation nor read/export). */
export function classifyTerminalFamily(op: Pick<WorldGraphDeclaredOperation, 'method' | 'pathTemplate'>): GreyBoxTerminalFamily | null {
  const method = op.method.toUpperCase(), path = normalizeRouteTemplate(op.pathTemplate)
  if (MUTATING.has(method) && PRIVILEGED_MUTATION_RE.test(path)) return 'mutation'
  if (READS.has(method) && READ_EXPORT_RE.test(path)) return 'read_export'
  return null
}

/**
 * Interleaved mutation / read-export terminal selection on the capability's origin (falling back to
 * other origins only when the matching origin lacks a family). Both families are represented
 * whenever both exist and `limit >= 2`.
 */
export function selectDualTerminalFanout(
  ops: readonly WorldGraphDeclaredOperation[],
  input: { origin: string; limit?: number; excludeKeys?: ReadonlySet<string> },
): WorldGraphDeclaredOperation[] {
  const limit = Math.max(0, Math.floor(input.limit ?? 4))
  const targetOrigin = canonicalOrigin(input.origin) || input.origin
  const pick = (family: GreyBoxTerminalFamily) => {
    const eligible = ops.filter(op => classifyTerminalFamily(op) === family && !input.excludeKeys?.has(opKey(op)))
    const sameOrigin = eligible.filter(op => (canonicalOrigin(op.origin) || op.origin) === targetOrigin)
    const pool = sameOrigin.length ? sameOrigin : eligible
    return [...pool].sort((a, b) => Number((canonicalOrigin(b.origin) || b.origin) === targetOrigin) - Number((canonicalOrigin(a.origin) || a.origin) === targetOrigin) || a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))
  }
  const mutation = pick('mutation'), reads = pick('read_export')
  const out: WorldGraphDeclaredOperation[] = []
  for (let i = 0; out.length < limit && (i < mutation.length || i < reads.length); i += 1) {
    if (i < mutation.length) out.push(mutation[i]!)
    if (out.length < limit && i < reads.length) out.push(reads[i]!)
  }
  return out
}

/** Generic route-shape archetypes for one declared operation (methods, media types, params, path vocabulary). */
export function classifyRouteArchetypes(op: WorldGraphDeclaredOperation): GreyBoxRouteArchetype[] {
  const method = op.method.toUpperCase(), path = normalizeRouteTemplate(op.pathTemplate)
  const params = op.params ?? [], bodyKeys = op.bodyKeys ?? []
  const out: GreyBoxRouteArchetype[] = []
  if (op.eventStream || (READS.has(method) && EVENT_STREAM_PATH_RE.test(path))) out.push('event_stream')
  if (READS.has(method) && AUTH_REDIRECT_PATH_RE.test(path) && (params.some(p => REDIRECT_PARAM_RE.test(p)) || /\/(?:authorize|authorization|callback)(?:\/|$)/i.test(path))) out.push('auth_redirect')
  if (MUTATING.has(method) && method !== 'DELETE' && !AUTH_FLOW_PATH_RE.test(path)
    && (STATE_TRANSITION_RE.test(path) || STATE_TRANSITION_PATH_RE.test(path) || bodyKeys.some(k => STATE_TRANSITION_RE.test(k) || STATE_TRANSITION_KEY_RE.test(k)))) out.push('state_transition')
  if ((method === 'GET' || method === 'POST') && (SEARCH_PATH_RE.test(path) || params.some(p => SEARCH_PARAM_RE.test(p)))) out.push('search_facet')
  return out
}

const ARCHETYPE_SPEC: Record<GreyBoxRouteArchetype, { label: string; category: string; skills: string[]; priority: number; check: string }> = {
  event_stream: {
    label: 'event-stream session lifecycle', category: 'broken-access-control', priority: GREYBOX_ARCHETYPE_PRIORITY,
    skills: ['jwt-session-security', 'access-control-bola-bfla', 'false-positive-elimination'],
    check: 'Verify the stream re-validates credentials: compare an active-credential subscription (control) against revoked/stale/expired credential subscriptions (variant), and confirm a subscriber only receives events for its own tenant.',
  },
  auth_redirect: {
    label: 'authorization redirect validation', category: 'auth-session', priority: GREYBOX_ARCHETYPE_PRIORITY,
    skills: ['auth-oauth-oidc', 'ssrf-canary-redirects', 'false-positive-elimination'],
    check: 'Verify redirect-target validation: compare the registered redirect target (control) against cross-origin and sibling-subpath redirect targets (variant) on redirect/return parameters (next, redirect_uri, return_to) and confirm only registered targets are honored.',
  },
  state_transition: {
    label: 'numeric state-transition integrity', category: 'business-logic', priority: GREYBOX_ARCHETYPE_PRIORITY,
    skills: ['business-logic-race', 'false-positive-elimination'],
    check: 'Verify ledger/order/quota state-transition invariants: test concurrent replay bursts, duplicate-key JSON payloads, and negative/boundary numeric quantities against a benign single-request control and confirm totals/quotas cannot be double-spent or inverted.',
  },
  search_facet: {
    label: 'search and facet tenant isolation', category: 'broken-access-control', priority: GREYBOX_ARCHETYPE_PRIORITY,
    skills: ['access-control-bola-bfla', 'false-positive-elimination'],
    check: 'Verify cross-tenant search/facet isolation using a single-tenant low-privilege attacker persona ONLY (never a multi-tenant or peer/victim-tenant persona): compare own-tenant search results (control) against wildcard, empty-filter, and cross-tenant filter variants.',
  },
}

const ARCHETYPE_ORDER: readonly GreyBoxRouteArchetype[] = ['event_stream', 'auth_redirect', 'state_transition', 'search_facet']

function classifyFanoutPersona(p: FanoutPersonaInput) {
  const splitTenants = typeof p.tenantRef === 'string' && /[,;+/]/.test(p.tenantRef)
    ? p.tenantRef.split(/[,;+/]/).map(s => s.trim()).filter(Boolean)
    : undefined
  return classifyPersonaMetadata({
    handle: p.handle, roleLabel: p.roleLabel ?? '', tenantRef: splitTenants ? undefined : p.tenantRef,
    ...(splitTenants ? { tenants: splitTenants } : {}), privilege: p.privilege,
  })
}

function pickSingleTenantLowPrivPersona(personas: readonly FanoutPersonaInput[]): string | undefined {
  const classified = personas.map(p => ({ p, cls: classifyFanoutPersona(p) }))
  const eligible = classified.filter(x => x.cls.privilege === 'low' && !x.cls.multiTenant && !x.cls.revokedStale && x.cls.tenants.length <= 1)
  if (!eligible.length) return undefined
  const withTenant = eligible.find(x => x.cls.tenants.length === 1)
  return (withTenant ?? eligible[0])!.p.handle
}

function pickRevokedStalePersona(personas: readonly FanoutPersonaInput[]): string | undefined {
  for (const p of personas) {
    if (classifyFanoutPersona(p).revokedStale) return p.handle
  }
  return undefined
}

/**
 * Dual-terminal capability fan-out proposals for recorded session / scoped-token capabilities.
 * Interleaves privileged state-mutation and read/export proposals on the capability's matching
 * origin so bounded slot budgets always cover both terminal families when both exist.
 */
export function buildCapabilityDualTerminalFanoutProposals(input: {
  capabilities: readonly FanoutCapabilityInput[]
  declaredOperations: readonly WorldGraphDeclaredOperation[]
  approvedOrigins?: readonly string[]
  existingSteps?: readonly { title: string; hypothesis: string }[]
  confirmedKeys?: ReadonlySet<string>
  maxSteps?: number
}): GreyBoxFanoutProposal[] {
  const maxSteps = Math.max(0, Math.floor(input.maxSteps ?? 4))
  if (maxSteps === 0 || !input.capabilities.length || !input.declaredOperations.length) return []
  const approvedSet = input.approvedOrigins?.length ? new Set(input.approvedOrigins.map(o => canonicalOrigin(o) || o)) : null
  const existingBlob = (input.existingSteps ?? []).map(s => `${s.title} ${s.hypothesis}`).join('\n')
  const eligibleCaps = input.capabilities.filter(c =>
    FANOUT_CAPABILITY_KINDS.has(c.kind)
    && !INACTIVE_CAPABILITY_STATES.has(c.temporalState ?? 'active')
    && c.provenance !== 'static_analysis'
    && c.provenance !== 'attacker_seed'
    && (!approvedSet || approvedSet.has(canonicalOrigin(c.serviceOrigin) || c.serviceOrigin)),
  )
  const seenOriginKind = new Set<string>()
  const mutationQueue: GreyBoxFanoutProposal[] = []
  const readQueue: GreyBoxFanoutProposal[] = []
  const combinedFallback: GreyBoxFanoutProposal[] = []

  for (const cap of eligibleCaps) {
    const origin = canonicalOrigin(cap.serviceOrigin) || cap.serviceOrigin
    if (!origin) continue
    const dedupeKey = `${origin}|${cap.kind}|${cap.capId}`
    if (seenOriginKind.has(dedupeKey)) continue
    seenOriginKind.add(dedupeKey)
    const selected = selectDualTerminalFanout(input.declaredOperations, { origin, limit: MAX_FANOUT_TERMINALS_PER_FAMILY * 2, excludeKeys: input.confirmedKeys })
    const mutOps = selected.filter(op => classifyTerminalFamily(op) === 'mutation').slice(0, MAX_FANOUT_TERMINALS_PER_FAMILY)
    const readOps = selected.filter(op => classifyTerminalFamily(op) === 'read_export').slice(0, MAX_FANOUT_TERMINALS_PER_FAMILY)
    if (!mutOps.length && !readOps.length) continue
    if (maxSteps === 1 && mutOps.length && readOps.length) {
      const tag = `[cap_fanout:${cap.capId}:dual]`
      if (!existingBlob.includes(tag)) {
        const origins = [...new Set([origin, ...mutOps.map(o => o.origin), ...readOps.map(o => o.origin)])]
        combinedFallback.push({
          tag, terminalFamily: 'dual', category: 'broken-access-control', priority: GREYBOX_CAPABILITY_FANOUT_PRIORITY, origins,
          skills: ['multihop-chains', 'chain-primitives', 'access-control-bola-bfla', 'false-positive-elimination'],
          title: `Capability dual-terminal fan-out (${cap.kind}) · ${hostOf(origin)} · mutation + read/export`.slice(0, 200),
          hypothesis: `${tag} ${STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE} Present recorded ${cap.kind} capability (${cap.capId}) on ${origin} across BOTH privileged state-mutation routes (${mutOps.slice(0, 2).map(boundOp).join(', ')}) AND read/export routes (${readOps.slice(0, 2).map(boundOp).join(', ')}). Verify each terminal's authorization boundary with a pre-chain control vs. capability-bearing variant.`.slice(0, 1200),
        })
      }
      continue
    }
    if (mutOps.length) {
      const tag = `[cap_fanout:${cap.capId}:mutation]`
      if (!existingBlob.includes(tag)) {
        const origins = [...new Set([origin, ...mutOps.map(o => o.origin)])]
        mutationQueue.push({
          tag, terminalFamily: 'mutation', category: 'broken-access-control', priority: GREYBOX_CAPABILITY_FANOUT_PRIORITY, origins,
          skills: ['multihop-chains', 'chain-primitives', 'access-control-bola-bfla', 'false-positive-elimination'],
          title: `Capability fan-out (state-mutation) · ${hostOf(origin)} · ${mutOps[0]!.method} ${mutOps[0]!.pathTemplate}`.slice(0, 200),
          hypothesis: `${tag} ${STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE} Fan out recorded ${cap.kind} capability (${cap.capId}) onto privileged state-mutation terminal(s) on ${origin}: ${mutOps.map(boundOp).join(', ')}. Compare an unprivileged/pre-chain control against a benign reversible capability-bearing mutation and confirm whether scope/role checks hold.`.slice(0, 1200),
        })
      }
    }
    if (readOps.length) {
      const tag = `[cap_fanout:${cap.capId}:read_export]`
      if (!existingBlob.includes(tag)) {
        const origins = [...new Set([origin, ...readOps.map(o => o.origin)])]
        readQueue.push({
          tag, terminalFamily: 'read_export', category: 'broken-access-control', priority: GREYBOX_CAPABILITY_FANOUT_PRIORITY, origins,
          skills: ['multihop-chains', 'chain-primitives', 'access-control-bola-bfla', 'false-positive-elimination'],
          title: `Capability fan-out (read/export) · ${hostOf(origin)} · ${readOps[0]!.method} ${readOps[0]!.pathTemplate}`.slice(0, 200),
          hypothesis: `${tag} ${STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE} Fan out recorded ${cap.kind} capability (${cap.capId}) onto read/export terminal(s) on ${origin}: ${readOps.map(boundOp).join(', ')}. Compare an own-tenant/unprivileged control against the capability-bearing read/export request and confirm whether tenant/scope boundaries hold.`.slice(0, 1200),
        })
      }
    }
  }
  if (maxSteps === 1 && combinedFallback.length) return combinedFallback.slice(0, 1)
  const out: GreyBoxFanoutProposal[] = []
  for (let i = 0; out.length < maxSteps && (i < mutationQueue.length || i < readQueue.length); i += 1) {
    if (i < mutationQueue.length) out.push(mutationQueue[i]!)
    if (out.length < maxSteps && i < readQueue.length) out.push(readQueue[i]!)
  }
  return out
}

/**
 * Generic route-shape-driven grey-box hypotheses across standard web-app archetypes:
 * SSE/event-stream, OAuth/OIDC/SSO redirect, numeric/ledger state-transition, and search/facet.
 */
export function buildGenericRouteArchetypeProposals(input: {
  declaredOperations: readonly WorldGraphDeclaredOperation[]
  approvedOrigins?: readonly string[]
  personas?: readonly FanoutPersonaInput[]
  existingSteps?: readonly { title: string; hypothesis: string }[]
  confirmedKeys?: ReadonlySet<string>
  maxSteps?: number
}): GreyBoxFanoutProposal[] {
  const maxSteps = Math.max(0, Math.floor(input.maxSteps ?? 4))
  if (maxSteps === 0 || !input.declaredOperations.length) return []
  const approvedSet = input.approvedOrigins?.length ? new Set(input.approvedOrigins.map(o => canonicalOrigin(o) || o)) : null
  const existingBlob = (input.existingSteps ?? []).map(s => `${s.title} ${s.hypothesis}`).join('\n')
  const byArchetype = new Map<GreyBoxRouteArchetype, WorldGraphDeclaredOperation[]>()
  for (const op of input.declaredOperations) {
    const origin = canonicalOrigin(op.origin) || op.origin
    if (approvedSet && !approvedSet.has(origin)) continue
    if (input.confirmedKeys?.has(opKey(op))) continue
    for (const kind of classifyRouteArchetypes(op)) {
      const list = byArchetype.get(kind) ?? []
      if (!list.some(prev => opKey(prev) === opKey(op))) list.push(op)
      byArchetype.set(kind, list)
    }
  }
  const singleTenantPersona = pickSingleTenantLowPrivPersona(input.personas ?? [])
  const revokedPersona = pickRevokedStalePersona(input.personas ?? [])
  // One step per (archetype, origin); round-robin across archetypes so a bounded budget covers every
  // archetype before a second origin of the same archetype. Tags are stable per origin (idempotent).
  const pending = ARCHETYPE_ORDER.map(archetype => {
    const byOrigin = new Map<string, WorldGraphDeclaredOperation[]>()
    for (const op of byArchetype.get(archetype) ?? []) {
      const origin = canonicalOrigin(op.origin) || op.origin
      byOrigin.set(origin, [...(byOrigin.get(origin) ?? []), op])
    }
    const groups = [...byOrigin.entries()].sort(([a], [b]) => a.localeCompare(b))
      .filter(([origin]) => !existingBlob.includes(`[gb_archetype:${archetype}:${hostOf(origin)}]`))
    return { archetype, groups }
  })
  const out: GreyBoxFanoutProposal[] = []
  for (let round = 0; out.length < maxSteps && pending.some(p => round < p.groups.length); round += 1) {
    for (const { archetype, groups } of pending) {
      if (out.length >= maxSteps) break
      const group = groups[round]
      if (!group) continue
      const [origin, ops] = group
      const matches = [...ops].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method)).slice(0, MAX_ARCHETYPE_TARGETS)
      const primary = matches[0]!
      const tag = `[gb_archetype:${archetype}:${hostOf(origin)}]`
      const spec = ARCHETYPE_SPEC[archetype]
      const personaNote = archetype === 'search_facet' && singleTenantPersona
        ? ` Execute as single-tenant low-privilege persona "${singleTenantPersona}" only.`
        : archetype === 'event_stream' && revokedPersona
          ? ` Include revoked/stale persona "${revokedPersona}" as the stale-credential variant.`
          : ''
      out.push({
        tag, archetype, category: spec.category, priority: spec.priority, origins: [origin], skills: [...spec.skills],
        title: `Grey-box ${spec.label} · ${hostOf(origin)} · ${primary.method} ${primary.pathTemplate}`.slice(0, 200),
        hypothesis: `${tag} Discovered ${spec.label} route(s): ${matches.map(boundOp).join(', ')}. ${spec.check}${personaNote}`.slice(0, 1200),
      })
    }
  }
  return out
}

/** Compact Round-0 threat-model directive listing discovered generic route archetypes bound to origin + auth scheme. */
export function summarizeGreyBoxArchetypes(ops: readonly WorldGraphDeclaredOperation[]): string {
  const buckets: string[] = []
  for (const archetype of ARCHETYPE_ORDER) {
    const matched = ops.filter(op => classifyRouteArchetypes(op).includes(archetype)).slice(0, MAX_ARCHETYPE_TARGETS)
    if (!matched.length) continue
    buckets.push(`${archetype}=[${matched.map(boundOp).join(', ')}]`)
  }
  return buckets.length
    ? `Route-archetype coverage (${buckets.join('; ')}): test event_stream with revoked/stale credentials, auth_redirect with cross-origin/subpath redirect params, state_transition with concurrent/duplicate-key JSON, and search_facet with single-tenant low-priv personas only.`
    : ''
}

/** Count existing steps (any status) carrying a hypothesis tag prefix — the per-run budget ledger. */
function countTaggedSteps(steps: readonly { title: string; hypothesis: string }[], tagPrefix: string): number {
  return steps.filter(s => `${s.title} ${s.hypothesis}`.includes(tagPrefix)).length
}

/**
 * Store-backed idempotent enqueuer for dual-terminal capability fan-out + generic route-archetype
 * hypotheses (strictly LLM-gated grey-box; never runs under `--no-llm` / tier 0 / white-box).
 * Runs every dispatch tick independent of ready-queue depth / free slots, bounded by explicit per-run
 * budgets (`MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN`, `MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN`) counted
 * over ALL existing steps (created/ready/running/completed/failed/canceled) via their hypothesis tags.
 */
export function enqueueGreyBoxCapabilityFanoutAndArchetypes(
  storage: Store,
  run: Run,
  options: { maxFanoutSteps?: number; maxArchetypeSteps?: number } = {},
): ChainStep[] {
  const approvedAssets = run.candidates.filter(c => run.approved.includes(c.id))
  const approvedOrigins = approvedAssets.map(c => c.origin)
  if (!approvedOrigins.length) return []
  const assetByOrigin = new Map(approvedAssets.map(c => [canonicalOrigin(c.origin) || c.origin, c]))
  const declaredOperations = extractDeclaredOperations({
    specs: storage.listProjectSpecsFull(run.projectId),
    endpoints: storage.listEndpoints(run.id, { limit: 250 }),
    approvedOrigins,
    maxOperations: Math.min(240, Math.max(160, approvedOrigins.length * 48)),
  })
  if (!declaredOperations.length) return []
  const existingSteps = storage.listChainSteps(run.id, run.goalRevision)
  const fanoutBudget = Math.max(0, Math.min(options.maxFanoutSteps ?? MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN, MAX_GREYBOX_CAPABILITY_FANOUT_STEPS_PER_RUN - countTaggedSteps(existingSteps, FANOUT_TAG)))
  const archetypeBudget = Math.max(0, Math.min(options.maxArchetypeSteps ?? MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN, MAX_GREYBOX_ARCHETYPE_STEPS_PER_RUN - countTaggedSteps(existingSteps, ARCHETYPE_TAG)))
  if (fanoutBudget === 0 && archetypeBudget === 0) return []
  const capabilities = storage.capabilityLedger(run.id).listCapabilities()
  const personas: FanoutPersonaInput[] = (storage.projectDetail(run.projectId)?.personas ?? []).map((p, idx) => ({
    handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege, configIndex: idx,
  }))
  const confirmedKeys = new Set<string>()
  for (const f of storage.queryFindings(run.id)) {
    if (f.status !== 'confirmed' || f.supersededByFindingId) continue
    const raw = f as unknown as Record<string, unknown>
    const hint = typeof raw.endpoint === 'string' ? raw.endpoint.trim() : ''
    const m = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+)/i.exec(hint)
    if (m) confirmedKeys.add(`${canonicalOrigin(f.origin) || f.origin}|${m[1]!.toUpperCase()}|${normalizeRouteTemplate(m[2]!)}`)
  }
  const fanout = buildCapabilityDualTerminalFanoutProposals({
    capabilities, declaredOperations, approvedOrigins, existingSteps, confirmedKeys, maxSteps: fanoutBudget,
  })
  const archetypes = buildGenericRouteArchetypeProposals({
    declaredOperations, approvedOrigins, personas, existingSteps: [...existingSteps, ...fanout], confirmedKeys, maxSteps: archetypeBudget,
  })
  const created: ChainStep[] = []
  for (const prop of [...fanout, ...archetypes]) {
    const targetAssetIds = prop.origins.map(o => assetByOrigin.get(canonicalOrigin(o) || o)?.id).filter((id): id is string => Boolean(id))
    if (!targetAssetIds.length) continue
    created.push(storage.addChainStep(run, {
      title: prop.title, hypothesis: prop.hypothesis, category: prop.category, priority: prop.priority,
      targetAssetIds, skills: prop.skills, dependsOnFactIds: [], sourceOrigins: prop.origins,
    }))
  }
  if (created.length > 0) {
    storage.event(run.id, 'greybox.fanout_archetypes_enqueued', `Enqueued ${created.length} grey-box capability fan-out / route-archetype step(s).`, {
      fanoutCount: fanout.length, archetypeCount: archetypes.length, stepIds: created.map(s => s.id),
    })
  }
  return created
}

const SEARCH_HOP1_PATH_RE = /\/(?:search|facets?)(?:\/|[?#]|$)/i
const ROUTE_REF_RE = /\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(?:https?:\/\/[^\s/]+)?(\/[^\s,;)\]'"`]*)/i
const VERSION_SEGMENT_RE = /^v\d+(?:\.\d+)*$/i
const OBJECT_ID_SEGMENT_RE = /^(?::[\w-]+|\{[^}]+\}|<[^>]+>|\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[a-z][a-z0-9]*[-_][a-z0-9_-]*\d[a-z0-9_-]*)$/i
const escapeRe = (v: string) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

export interface SearchHop1PlannedStep {
  title: string
  hypothesis: string
  chainHops?: readonly { hop?: number; origin?: string; method?: string; endpoint: string; role?: string }[]
}

/** Hop-1 route of a planned step: first structured chain hop, else the first `METHOD /path` reference in title/hypothesis. */
function plannedHop1Route(step: SearchHop1PlannedStep): { method: string; path: string } | null {
  const hop = [...(step.chainHops ?? [])].sort((a, b) => (a.hop ?? 0) - (b.hop ?? 0))[0]
  if (hop?.endpoint) {
    const ref = ROUTE_REF_RE.exec(`${hop.method ?? 'GET'} ${hop.endpoint.startsWith('/') || /^https?:/i.test(hop.endpoint) ? hop.endpoint : `/${hop.endpoint}`}`)
    if (ref) return { method: ref[1]!.toUpperCase(), path: ref[2]! }
  }
  const ref = ROUTE_REF_RE.exec(step.title) ?? ROUTE_REF_RE.exec(step.hypothesis)
  return ref ? { method: ref[1]!.toUpperCase(), path: ref[2]! } : null
}

/** True for a GET/HEAD search/facet discovery Hop 1 that does NOT target a specific (foreign) object ID segment. */
export function isSearchDiscoveryHop1Route(method: string, path: string): boolean {
  if (!READS.has(method.toUpperCase())) return false
  const pathOnly = path.split(/[?#]/)[0] ?? ''
  if (!SEARCH_HOP1_PATH_RE.test(`${pathOnly}/`)) return false
  return !pathOnly.split('/').filter(Boolean).some(seg => !VERSION_SEGMENT_RE.test(seg) && OBJECT_ID_SEGMENT_RE.test(seg))
}

/**
 * Search Hop-1 persona discipline for LLM-planned steps: a search/facet discovery Hop 1 (GET, no
 * foreign object-ID segment) that names a secondary/peer-tenant or multi-tenant persona is rewritten
 * to the primary single-tenant low-privilege persona. Object-level differential steps (explicit object
 * ID in the path) are returned untouched. Returns the same object when nothing changes.
 */
export function normalizeSearchHop1StepPersona<T extends SearchHop1PlannedStep>(step: T, personas: readonly FanoutPersonaInput[]): T {
  const route = plannedHop1Route(step)
  if (!route || !isSearchDiscoveryHop1Route(route.method, route.path)) return step
  const primary = pickSingleTenantLowPrivPersona(personas)
  if (!primary) return step
  const primaryTenants = classifyFanoutPersona(personas.find(p => p.handle === primary)!).tenants
  const offenders = personas.filter(p => {
    if (p.handle === primary) return false
    const cls = classifyFanoutPersona(p)
    return cls.multiTenant || cls.tenants.length > 1 || (primaryTenants.length > 0 && cls.tenants.some(t => !primaryTenants.includes(t)))
  }).map(p => p.handle).sort((a, b) => b.length - a.length)
  const offenderRe = offenders.length ? new RegExp(`(?<![A-Za-z0-9_-])(?:${offenders.map(escapeRe).join('|')})(?![A-Za-z0-9_-])`, 'g') : null
  const swap = (text: string) => offenderRe ? text.replace(offenderRe, primary) : text
  const title = swap(step.title), hypothesis = swap(step.hypothesis)
  const chainHops = step.chainHops?.map(h => (h.role && swap(h.role) !== h.role ? { ...h, role: swap(h.role) } : h))
  const changed = title !== step.title || hypothesis !== step.hypothesis || chainHops?.some((h, i) => h !== step.chainHops![i])
  if (!changed) return step
  const note = `[search_hop1_persona=${primary}] Run this search-discovery Hop 1 as single-tenant low-privilege persona "${primary}" only (never a secondary/peer-tenant or multi-tenant persona).`
  return { ...step, title, hypothesis: hypothesis.includes('[search_hop1_persona=') ? hypothesis : `${hypothesis} ${note}`, ...(chainHops ? { chainHops } : {}) }
}

/** Store-backed wrapper: normalizes LLM-planned steps against the run's approved project personas (config order). */
export function normalizeSearchHop1PlannedSteps<T extends SearchHop1PlannedStep>(storage: Store, run: Run, steps: readonly T[]): T[] {
  const approved = new Set(run.approvedPersonaIds ?? [])
  const personas: FanoutPersonaInput[] = (storage.projectDetail(run.projectId)?.personas ?? [])
    .filter(p => !approved.size || approved.has(p.id))
    .map((p, idx) => ({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege, configIndex: idx }))
  return personas.length ? steps.map(step => normalizeSearchHop1StepPersona(step, personas)) : [...steps]
}
