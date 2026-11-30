/**
 * Universal LLM-gated grey-box coverage guidance, anti-spin continuation capping,
 * minted-capability read-only -> mutating terminal escalation, and code-audit closure guards.
 *
 * Strictly zero app/route hardcoding, zero `new RegExp(...)`, and strictly 0% effect under
 * `--no-llm` / `capabilityTier === 0` / white-box (`sourceMounted === true`).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, type WorldGraphDeclaredOperation } from '../../discovery/graph/world-graph.ts'
import { declaredOperationResourcePrefix } from '../../discovery/graph/world-graph-openapi.ts'
import type { LlmPlannerStepProposal } from '../../llm-planner.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { listMountedRepos, projectReposDir } from '../../remediation/github-repo-sync.ts'
import { privateModelProfiles } from '../../runtime/llm/model-settings.ts'
import type { ChainStep, Run, Store } from '../../store.ts'

export interface StructuredChainHopInput { hop?: number; origin?: string; method?: string; endpoint: string; role?: string }
export interface StructuredMultiHopStepFields { stepKind?: 'single_surface' | 'multi_hop_chain'; chainHops?: readonly StructuredChainHopInput[]; terminalVulnClass?: string }

export const MODE_A_COMPOSITE_PROOF_DIRECTIVE =
  'Probe hops cheaply with request_http / request_http_batch first; call kovo_verify ONLY for a complete end-to-end chain ending on a high-impact terminal. In ONE cohesive kovo_verify script (unauth, revoked/stale, or low-priv Hop 1 — never elevated/target-tenant; multi-persona handoffs via sealed capabilities allowed): bind ch.control(...) to the terminal BEFORE Hop 1, link every ch.hop(...) to terminalHopId via ch.seal(...) / ctx.seal_capability ({ capability: cap }) or ch.stateTransition(...), and confirm via ch.prove() / ctx.prove_composite (Mode A fresh_clean_replay) — never stop at an intermediate stub.'

/** Maximum unproductive continuations per lineage root in Grey-Box without new verified capability/edge progress. */
export const MAX_UNPRODUCTIVE_GREYBOX_CONTINUATIONS = 2

const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READ_ONLY_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const CONTINUATION_SKILL_PREFIX = 'chain_continuation:'
const CHECKPOINT_CAP_SKILL_PREFIX = 'checkpoint_cap:'
const CONTINUATION_TITLE_SUFFIX_RE = /\s*\[continuation\s*#\d+\]\s*$/i
const CONTINUATION_TITLE_NUM_RE = /\[continuation\s*#(\d+)\]/i
const DERIVED_CAP_HANDLE_RE = /\bcap:hop_(?!synth:|seed_)[A-Za-z0-9._-]+:[A-Za-z0-9._-]+/g

const CODE_AUDIT_CLOSED_TEXT_RE = /\b(?:closed|ruled[-_\s]?out|refuted|hardened|not[\s-]+vulnerable|false[\s-]+positive|re-?verified|benign|confirmed[\s-]+safe)\b/i
const CODE_AUDIT_CLOSED_STATUSES = new Set([
  'closed', 'ruled_out', 'ruled-out', 'refuted', 'hardened', 'not_vulnerable', 'not-vulnerable',
  'false_positive', 'false-positive', 're_verified', 're-verified', 'reverified', 'benign',
  'confirmed_safe', 'confirmed-safe', 'safe', 'negative', 'not_reproducible',
])

const NOISE_HEALTH_PATH_RE = /\/(?:health|healthz|ready|readyz|livez|metrics|ping|version)(?:\/|$)/i
const PURE_NOISE_DISCOVERY_RE = /\/(?:search|query|find|discover|catalog|list|health|healthz|ready|readyz|livez|status|metrics|ping|version)(?:\/|$)/i
const STREAM_EVENT_SURFACE_RE = /\/(?:events?|streams?|sse|feeds?|subscribe|notifications?|webhooks?|deliveries|callbacks?)(?:\/|$)/i
const SEARCH_QUERY_SURFACE_RE = /\/(?:search|query|find|filter|lookup|index|discover)(?:\/|$)/i
const CACHE_EXPORT_SURFACE_RE = /\/(?:caches?|exports?|archives?|downloads?|reports?|snapshots?|bundles?|artifacts?|files?|backups?)(?:\/|$)/i
const AUTH_TOKEN_SURFACE_RE = /\/(?:auth|oauth|tokens?|invites?|sessions?|keys?|pats?|credentials?|login|register|exchange|mint|sign|grants?|tickets?|redirects?)(?:\/|$)/i
const HIGH_VALUE_GET_OP_RE = /\/(?:events?|streams?|sse|exports?|archives?|audits?|vaults?|tokens?|secrets?|artifacts?|downloads?|profiles?|caches?|feeds?|webhooks?|deliveries|callbacks?|jobs?|tasks?|runs?|sessions?|keys?|credentials?|bundles?|snapshots?|reports?)(?:\/|$)/i
const PRODUCER_BRIDGE_OP_RE = /\/(?:events?|streams?|sse|webhooks?|callbacks?|tokens?|mint|exchange|sign|invites?|oauth|auth|login|register|sessions?|jobs?|tasks?|runs?|uploads?|shares?|links?|caches?|relays?|keys?|tickets?|grants?)(?:\/|$)/i
const HIGH_IMPACT_TERM_OP_RE = /\/(?:admin|internal|exports?|archives?|downloads?|secrets?|vaults?|audits?|billing|plans?|roles?|permissions?|policies?|members?|settings?|config|deploy|execute|delete|transfer|approve|impersonate|credentials?|keys?|records?|orders?|invoices?|projects?|users?|orgs?|tenants?|accounts?|files?|artifacts?|bundles?|snapshots?)(?:\/|$)/i
const MINTED_CAPABILITY_HOP_RE = /\b(?:mint(?:ed|s|ing)?|issu(?:e|ed|es|ing)|exchang(?:e|ed|ing)|resolv(?:e|ed|ing)|redeem(?:ed|ing)?|forg(?:e|ed|ing)|impersonat(?:e|ed|ing)|token|jwt|session|cookie|credential|invite|oauth|bearer|pat|api[-_\s]?key|grant|elevat(?:e|ed|ion)|privilege|scope)\b/i
const HIGH_IMPACT_MUTATION_TERMINAL_RE = /\/(?:approve|approval|transfer|transfers|payout|payouts|withdraw|disburse|roles?|permissions?|policies?|billing|plans?|admin|internal|execute|deploy|delete|revoke|impersonate|secrets?|vaults?|keys?|tokens?|members?|invites?|settings?|config|exports?|webhooks?|automations?|orders?|invoices?|records?|projects?|accounts?|orgs?|tenants?)(?:\/|$)/i

export function normalizeHopEndpoint(raw: string): { origin?: string; path: string } {
  const trimmed = raw.trim()
  if (/^https?:\/\//i.test(trimmed)) {
    try { const url = new URL(trimmed); return { origin: url.origin, path: normalizeRouteTemplate(`${url.pathname}${url.search}`) } } catch { return { path: '/' } }
  }
  return { path: normalizeRouteTemplate(trimmed.startsWith('/') ? trimmed : `/${trimmed}`) }
}

/** Format structured `chainHops` into canonical `Hop 1 (METHOD /path) -> Hop 2 (...)` syntax. */
export function formatCanonicalChainHops(
  chainHops: readonly StructuredChainHopInput[] | undefined,
  defaultOrigin?: string,
  terminalVulnClass?: string,
): string {
  if (!chainHops?.length) return ''
  const ordered = chainHops
    .map((h, idx) => ({ ...h, hopNum: typeof h.hop === 'number' && Number.isInteger(h.hop) && h.hop > 0 ? h.hop : idx + 1 }))
    .sort((a, b) => a.hopNum - b.hopNum)
  const parts = ordered.map(h => {
    const parsed = normalizeHopEndpoint(h.endpoint), method = (h.method?.trim() || 'ANY').toUpperCase()
    const hopOrigin = h.origin?.trim() || parsed.origin
    return `Hop ${h.hopNum} (${method} ${parsed.path}${hopOrigin && hopOrigin !== defaultOrigin ? ` on ${hopOrigin}` : ''}${h.role?.trim() ? ` as ${h.role.trim()}` : ''})`
  })
  return `${parts.join(' -> ')}${terminalVulnClass?.trim() ? ` [terminal=${terminalVulnClass.trim()}]` : ''}`
}

/** True when a code-audit / policy-gap fact reports closure, refutation, or hardening (never promotable). */
export function isClosedOrRefutedAuditFact(fact: { summary: string; data: unknown }): boolean {
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.closed === true || data.ruledOut === true || data.vulnerable === false || data.confirmedSafe === true) return true
  for (const key of ['status', 'verdict', 'outcome', 'resolution', 'disposition']) {
    const raw = data[key]
    if (typeof raw === 'string' && CODE_AUDIT_CLOSED_STATUSES.has(raw.trim().toLowerCase())) return true
  }
  const fields: string[] = [fact.summary]
  for (const key of ['title', 'status', 'verdict', 'outcome', 'resolution', 'hypothesis', 'summary', 'detail', 'notes']) {
    const raw = data[key]
    if (typeof raw === 'string' && raw.trim()) fields.push(raw.trim())
  }
  return CODE_AUDIT_CLOSED_TEXT_RE.test(fields.join(' ').slice(0, 2400))
}

/** True when a run has mounted source repositories or an active Source-First Code Audit worker. */
export function hasActiveSourceAuditContext(
  storage: Store,
  run: Pick<Run, 'id' | 'projectId'>,
  explicitSourceMounted?: boolean,
): boolean {
  if (explicitSourceMounted !== undefined) return explicitSourceMounted
  let mounted = false
  try { mounted = listMountedRepos(projectReposDir(storage.directory, run.projectId)).length > 0 } catch { mounted = false }
  if (mounted) return true
  try { return storage.workerList(run.id).some(w => w.phase === 'threat_model' && /code\s+audit/i.test(w.title)) } catch { return false }
}

/** Strictly LLM-gated grey-box check: false in white-box, tier 0, or `--no-llm`. */
export function isGreyBoxLlmActive(
  storage: Store,
  run: Pick<Run, 'capabilityTier'>,
  options: { sourceMounted?: boolean; capabilityTier?: number; noLlm?: boolean; hasLlmProfile?: boolean } = {},
): boolean {
  if (options.sourceMounted === true || options.noLlm === true) return false
  if ((options.capabilityTier ?? run.capabilityTier) <= 0) return false
  if (options.hasLlmProfile !== undefined) return options.hasLlmProfile
  try { return privateModelProfiles(storage).length > 0 } catch { return false }
}

function stepContinuationDepth(step: Pick<ChainStep, 'title' | 'skills'>): number {
  let maxDepth = 0
  for (const skill of step.skills) {
    if (!skill.startsWith(CONTINUATION_SKILL_PREFIX)) continue
    const parsed = Number(skill.slice(CONTINUATION_SKILL_PREFIX.length).trim())
    if (Number.isInteger(parsed) && parsed > maxDepth) maxDepth = parsed
  }
  if (maxDepth > 0) return maxDepth
  const titleMatch = CONTINUATION_TITLE_NUM_RE.exec(step.title)
  const parsedTitle = titleMatch?.[1] ? Number(titleMatch[1]) : 0
  return Number.isInteger(parsedTitle) && parsedTitle > 0 ? parsedTitle : 0
}

function extractDerivedHandlesFromStep(step: Pick<ChainStep, 'hypothesis' | 'skills'>): string[] {
  const handles = new Set<string>()
  for (const skill of step.skills) {
    if (!skill.startsWith(CHECKPOINT_CAP_SKILL_PREFIX)) continue
    const val = skill.slice(CHECKPOINT_CAP_SKILL_PREFIX.length).trim()
    if (val.startsWith('cap:hop_') && !val.startsWith('cap:hop_synth:') && !val.startsWith('cap:hop_seed_')) handles.add(val)
  }
  for (const match of step.hypothesis.matchAll(DERIVED_CAP_HANDLE_RE)) handles.add(match[0]!)
  return [...handles]
}

function lineageRootKey(step: ChainStep, stepById: ReadonlyMap<string, ChainStep>): string {
  let cur: ChainStep | undefined = step
  const visited = new Set<string>([step.id])
  while (cur) {
    const parentId = cur.dependsOnStepIds.find(id => stepById.has(id) && !visited.has(id))
    if (!parentId) break
    visited.add(parentId); cur = stepById.get(parentId)
  }
  const rootTitle = (cur ?? step).title.replace(CONTINUATION_TITLE_SUFFIX_RE, '').trim().toLowerCase()
  return rootTitle ? `title:${rootTitle}` : `id:${(cur ?? step).id}`
}

/**
 * Anti-spin cap for Grey-Box (`!sourceMounted && capabilityTier > 0 && !noLlm`):
 * limits continuations per step/lineage root to `maxUnproductive` (default 2) when no new
 * host-verified derived capability or causal edge was produced, canceling excess pending/ready
 * continuations so worker slots stay free for uncovered OpenAPI surfaces.
 */
export function capUnproductiveGreyBoxContinuations(
  storage: Store,
  run: Run,
  options: { sourceMounted?: boolean; capabilityTier?: number; noLlm?: boolean; hasLlmProfile?: boolean; maxUnproductive?: number } = {},
): { cappedStepIds: string[]; cappedLineages: number } {
  if (!isGreyBoxLlmActive(storage, run, options)) return { cappedStepIds: [], cappedLineages: 0 }
  const maxUnproductive = Math.max(1, Math.floor(options.maxUnproductive ?? MAX_UNPRODUCTIVE_GREYBOX_CONTINUATIONS))
  const steps = storage.listChainSteps(run.id, run.goalRevision)
  if (!steps.length) return { cappedStepIds: [], cappedLineages: 0 }

  const ledger = storage.capabilityLedger(run.id)
  const verifiedCaps = new Set(
    ledger.listCapabilities()
      .filter(n => n.provenance !== 'static_analysis' && n.provenance !== 'attacker_seed'
        && !n.capId.startsWith('cap:hop_synth:') && !n.capId.startsWith('cap:hop_seed_'))
      .map(n => n.capId),
  )
  for (const edge of ledger.listCausalEdges()) {
    if (edge.postconditionCapId) verifiedCaps.add(edge.postconditionCapId)
    for (const pre of edge.preconditionCapIds) verifiedCaps.add(pre)
  }

  const stepById = new Map(steps.map(s => [s.id, s]))
  const byLineage = new Map<string, ChainStep[]>()
  for (const step of steps) {
    if (stepContinuationDepth(step) <= 0) continue
    const key = lineageRootKey(step, stepById)
    const list = byLineage.get(key) ?? []; list.push(step); byLineage.set(key, list)
  }

  const cappedStepIds: string[] = []
  let cappedLineages = 0
  for (const [, group] of byLineage) {
    const ordered = [...group].sort((a, b) =>
      (stepContinuationDepth(a) - stepContinuationDepth(b)) || (a.createdAt - b.createdAt) || a.id.localeCompare(b.id),
    )
    const seenCaps = new Set<string>()
    let unproductiveCount = 0
    let lineageCapped = false
    for (const step of ordered) {
      if (step.status === 'canceled') continue
      const newCaps = extractDerivedHandlesFromStep(step).filter(h => verifiedCaps.has(h) && !seenCaps.has(h))
      for (const cap of newCaps) seenCaps.add(cap)
      const progressed = newCaps.length > 0
      if (!progressed) unproductiveCount += 1
      if (!progressed && (unproductiveCount > maxUnproductive || stepContinuationDepth(step) > maxUnproductive)
        && (step.status === 'ready' || step.status === 'pending')) {
        storage.updateChainStep(step.id, { status: 'canceled' })
        cappedStepIds.push(step.id); lineageCapped = true
      }
    }
    if (lineageCapped) cappedLineages += 1
  }
  if (cappedStepIds.length > 0) {
    storage.event(
      run.id, 'greybox.unproductive_continuation_capped',
      `Capped ${cappedStepIds.length} unproductive grey-box continuation(s) across ${cappedLineages} lineage(s) (limit=${maxUnproductive}).`,
      { cappedStepIds, cappedLineages, maxUnproductive },
    )
  }
  return { cappedStepIds, cappedLineages }
}

export type GreyBoxSurfaceKind = 'stream_event' | 'search_query' | 'cache_export' | 'auth_token' | 'mutating_write' | 'other_read'
export type GreyBoxPersonaTierKey = 'unauthenticated' | 'standard_member' | 'revoked_stale' | 'cross_tenant_member' | 'multi_tenant'

export interface GreyBoxOperationCoverageEntry {
  origin: string; method: string; endpoint: string; pathTemplate: string
  surfaceKind: GreyBoxSurfaceKind; authRequirement?: string; stepCount: number
  recommendedPersonaTiers: GreyBoxPersonaTierKey[]
}

export interface GreyBoxOperationPersonaCoverage {
  availablePersonaTiers: Record<Exclude<GreyBoxPersonaTierKey, 'unauthenticated'>, string[]>
  uncoveredOperations: GreyBoxOperationCoverageEntry[]
  uncoveredBySurface: Record<GreyBoxSurfaceKind, number>
  zeroStepCount: number
  directive: string
}

interface CoveragePersonaInput {
  handle: string; roleLabel?: string | null; tenantRef?: string | null; privilege?: string | null
  revokedStale?: boolean; multiTenant?: boolean; elevated?: boolean; tenants?: readonly string[]
}

function classifyOperationSurfaceKind(op: WorldGraphDeclaredOperation): GreyBoxSurfaceKind {
  const path = op.pathTemplate
  if (STREAM_EVENT_SURFACE_RE.test(path)) return 'stream_event'
  if (SEARCH_QUERY_SURFACE_RE.test(path)) return 'search_query'
  if (CACHE_EXPORT_SURFACE_RE.test(path)) return 'cache_export'
  if (AUTH_TOKEN_SURFACE_RE.test(path)) return 'auth_token'
  return MUTATING_HTTP_METHODS.has(op.method.toUpperCase()) ? 'mutating_write' : 'other_read'
}

const isPublicAuthSpec = (auth?: string) => Boolean(auth?.split('|').some(t => /^(?:none|optional|public|anonymous|unauthenticated)$/i.test(t.trim())))
const formatDeclaredOpTarget = (op: WorldGraphDeclaredOperation) => (op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate)
const originHost = (origin: string) => { try { return new URL(origin).host.toLowerCase() } catch { return origin.toLowerCase() } }
const isNoiseEarlyExitOp = (op: WorldGraphDeclaredOperation) =>
  !MUTATING_HTTP_METHODS.has(op.method) && PURE_NOISE_DISCOVERY_RE.test(op.pathTemplate) && !HIGH_VALUE_GET_OP_RE.test(op.pathTemplate)

function summarizeAvailablePersonaTiers(personas: readonly CoveragePersonaInput[] = []): Record<Exclude<GreyBoxPersonaTierKey, 'unauthenticated'>, string[]> {
  const standardMember: string[] = [], revokedStale: string[] = [], multiTenant: string[] = []
  const tenantMembers = new Map<string, string[]>()
  for (const p of personas) {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege })
    if (p.elevated ?? cls.elevated) continue
    const isRev = p.revokedStale ?? cls.revokedStale
    const isMulti = !isRev && (p.multiTenant ?? (cls.multiTenant || cls.tenants.length >= 2))
    if (isRev) { revokedStale.push(p.handle); continue }
    if (isMulti) { multiTenant.push(p.handle); continue }
    if (cls.rank === 1) {
      standardMember.push(p.handle)
      for (const tenant of (p.tenants?.length ? p.tenants : cls.tenants)) {
        const list = tenantMembers.get(tenant) ?? []; list.push(p.handle); tenantMembers.set(tenant, list)
      }
    }
  }
  const tenantEntries = [...tenantMembers.entries()].sort((a, b) => b[1].length - a[1].length)
  const crossTenantMember = tenantEntries.length >= 2 ? tenantEntries.slice(1).flatMap(([, handles]) => handles) : []
  return { standard_member: standardMember, revoked_stale: revokedStale, cross_tenant_member: crossTenantMember, multi_tenant: multiTenant }
}

/**
 * Build a compact **Uncovered Operation × Persona-Tier Coverage Matrix** over declared OpenAPI
 * operations (stream/events, search, cache/export, auth/token, and mutating writes) so the LLM
 * grey-box synthesizer and Round-1+ follow-ups prioritize 0-step surfaces with matching persona tiers.
 */
export function buildGreyBoxOperationPersonaCoverage(input: {
  declaredOperations: readonly WorldGraphDeclaredOperation[]
  personas?: readonly CoveragePersonaInput[]
  existingSteps?: readonly { title: string; hypothesis: string; sourceOrigins?: readonly string[]; status?: string }[]
  confirmedRefs?: readonly { origin?: string | null; method?: string | null; path: string }[]
  maxEntries?: number
}): GreyBoxOperationPersonaCoverage {
  const tiers = summarizeAvailablePersonaTiers(input.personas)
  const confirmedOriginPaths = new Set((input.confirmedRefs ?? []).map(r => `${r.origin ?? ''}|${normalizeRouteTemplate(r.path)}`))
  const confirmedAnyPaths = new Set((input.confirmedRefs ?? []).filter(r => !r.origin).map(r => normalizeRouteTemplate(r.path)))
  const stepBlobs = (input.existingSteps ?? []).filter(s => s.status !== 'canceled').map(s => ({
    text: `${s.title} ${s.hypothesis}`.toLowerCase(), origins: new Set(s.sourceOrigins ?? []),
  }))

  const entries: GreyBoxOperationCoverageEntry[] = []
  const uncoveredBySurface: Record<GreyBoxSurfaceKind, number> = { stream_event: 0, search_query: 0, cache_export: 0, auth_token: 0, mutating_write: 0, other_read: 0 }
  for (const op of input.declaredOperations) {
    if (!MUTATING_HTTP_METHODS.has(op.method.toUpperCase()) && NOISE_HEALTH_PATH_RE.test(op.pathTemplate)) continue
    const norm = normalizeRouteTemplate(op.pathTemplate)
    if (confirmedOriginPaths.has(`${op.origin}|${norm}`) || confirmedAnyPaths.has(norm)) continue
    const endpoint = formatDeclaredOpTarget(op), endpointLower = endpoint.toLowerCase(), pathLower = norm.toLowerCase(), host = originHost(op.origin)
    let stepCount = 0
    for (const sb of stepBlobs) {
      if ((sb.origins.size === 0 || sb.origins.has(op.origin) || sb.text.includes(host)) && (sb.text.includes(endpointLower) || sb.text.includes(pathLower))) stepCount += 1
    }
    const surfaceKind = classifyOperationSurfaceKind(op)
    const recommended: GreyBoxPersonaTierKey[] = []
    if (isPublicAuthSpec(op.authRequirement)) recommended.push('unauthenticated')
    if (tiers.standard_member.length > 0 && (surfaceKind !== 'other_read' || stepCount === 0)) recommended.push('standard_member')
    if (tiers.revoked_stale.length > 0 && surfaceKind !== 'other_read') recommended.push('revoked_stale')
    if (tiers.cross_tenant_member.length > 0 && surfaceKind !== 'other_read') recommended.push('cross_tenant_member')
    if (tiers.multi_tenant.length > 0 && surfaceKind !== 'other_read' && surfaceKind !== 'search_query') recommended.push('multi_tenant')
    uncoveredBySurface[surfaceKind] += 1
    entries.push({ origin: op.origin, method: op.method.toUpperCase(), endpoint, pathTemplate: norm, surfaceKind, ...(op.authRequirement ? { authRequirement: op.authRequirement } : {}), stepCount, recommendedPersonaTiers: recommended })
  }

  const bucketOrder: GreyBoxSurfaceKind[] = ['stream_event', 'search_query', 'cache_export', 'auth_token', 'mutating_write', 'other_read']
  const surfacePriority: Record<GreyBoxSurfaceKind, number> = { stream_event: 0, auth_token: 1, cache_export: 2, search_query: 3, mutating_write: 4, other_read: 5 }
  entries.sort((a, b) => (a.stepCount - b.stepCount) || (surfacePriority[a.surfaceKind] - surfacePriority[b.surfaceKind]) || (b.recommendedPersonaTiers.length - a.recommendedPersonaTiers.length) || a.origin.localeCompare(b.origin) || a.endpoint.localeCompare(b.endpoint))

  const maxEntries = Math.max(6, input.maxEntries ?? 36)
  const buckets = new Map<GreyBoxSurfaceKind, GreyBoxOperationCoverageEntry[]>()
  for (const e of entries) { const list = buckets.get(e.surfaceKind) ?? []; list.push(e); buckets.set(e.surfaceKind, list) }
  const selected: GreyBoxOperationCoverageEntry[] = [], seenOpKeys = new Set<string>(), seenPrefixRound = new Set<string>()
  let progress = true
  while (selected.length < maxEntries && progress) {
    progress = false
    for (const kind of bucketOrder) {
      const list = buckets.get(kind)
      if (!list?.length) continue
      const idx = list.findIndex(e => !seenPrefixRound.has(`${e.origin}|${declaredOperationResourcePrefix(e.pathTemplate)}`))
      const picked = idx >= 0 ? list.splice(idx, 1)[0]! : list.shift()!
      const key = `${picked.origin}|${picked.method}|${picked.endpoint}`
      if (seenOpKeys.has(key)) continue
      seenOpKeys.add(key); seenPrefixRound.add(`${picked.origin}|${declaredOperationResourcePrefix(picked.pathTemplate)}`)
      selected.push(picked); progress = true
      if (selected.length >= maxEntries) break
    }
    seenPrefixRound.clear()
  }

  const zeroStepCount = entries.filter(e => e.stepCount === 0 && e.surfaceKind !== 'other_read').length
  const tierSummary = (Object.entries(tiers) as Array<[string, string[]]>).filter(([, h]) => h.length > 0).map(([k, h]) => `${k}=[${h.join(',')}]`).join('; ')
  const surfaceSummary = bucketOrder.filter(k => k !== 'other_read' && uncoveredBySurface[k] > 0).map(k => `${k}=${uncoveredBySurface[k]}`).join(', ')
  const directive = selected.length > 0
    ? `Coverage-guided grey-box matrix (${zeroStepCount} high-value 0-step ops: ${surfaceSummary || 'none'}; tiers: ${tierSummary || 'default'}): prioritize uncovered stream/events, search, cache/export, auth/token, and mutating POST/PATCH/PUT operations with the appropriate Hop-1 persona tier (standard_member for tenant workflows/writes, revoked_stale for stale-credential reuse, cross_tenant_member/unauthenticated for public-cache/redirect/invite chains, multi_tenant for dual-org pivots — never read-only viewer on write/workflow Hop 1).`
    : ''
  return { availablePersonaTiers: tiers, uncoveredOperations: selected, uncoveredBySurface, zeroStepCount, directive }
}

function buildEarlyExitProposal(hops: readonly WorldGraphDeclaredOperation[], hop1RoleOverride?: string): LlmPlannerStepProposal {
  const orderedHops = hops.slice(0, 5), origins = [...new Set(orderedHops.map(h => h.origin))], crossOrigin = origins.length >= 2
  const first = orderedHops[0]!, last = orderedHops[orderedHops.length - 1]!, epFirst = formatDeclaredOpTarget(first), epLast = formatDeclaredOpTarget(last)
  const hop1Role = isPublicAuthSpec(first.authRequirement) ? 'unauthenticated' : hop1RoleOverride
  const chainHops: StructuredChainHopInput[] = orderedHops.map((op, idx) => ({
    hop: idx + 1, origin: op.origin, method: op.method, endpoint: formatDeclaredOpTarget(op), ...(idx === 0 && hop1Role ? { role: hop1Role } : {}),
  }))
  const terminalVulnClass = crossOrigin ? 'cross_origin_privilege_chain' : 'multi_hop_access_boundary'
  const canonical = formatCanonicalChainHops(chainHops, origins[0], terminalVulnClass)
  const title = (crossOrigin
    ? `Grey-box cross-origin ${chainHops.length}-hop chain · ${originHost(first.origin)} → ${originHost(last.origin)} · ${epFirst} -> ${epLast}`
    : `Grey-box ${chainHops.length}-hop chain · ${originHost(first.origin)} · ${epFirst} -> ${epLast}`).slice(0, 200)
  return {
    title, hypothesis: `Explore unconfirmed declaredOperations trajectory: ${canonical}. ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`.slice(0, 1200),
    category: 'broken-access-control', priority: crossOrigin ? 88 : 84, origins,
    skills: crossOrigin ? ['multihop-chains', 'chain-primitives', 'cross-host-chaining'] : ['multihop-chains', 'chain-primitives'],
    dependsOnFactIds: [], dependsOnStepIds: [], stepKind: 'multi_hop_chain', chainHops, terminalVulnClass,
  }
}

const opKeyOf = (op: WorldGraphDeclaredOperation) => `${op.origin}|${op.method.toUpperCase()}|${formatDeclaredOpTarget(op)}`
const prefixKeyOf = (op: WorldGraphDeclaredOperation) => `${op.origin}|${declaredOperationResourcePrefix(op.pathTemplate)}`

function pickEntryOp(ops: readonly WorldGraphDeclaredOperation[]): WorldGraphDeclaredOperation {
  const clean = ops.filter(op => !isNoiseEarlyExitOp(op)), pool = clean.length ? clean : ops
  return pool.find(op => isPublicAuthSpec(op.authRequirement) && PRODUCER_BRIDGE_OP_RE.test(op.pathTemplate))
    ?? pool.find(op => isPublicAuthSpec(op.authRequirement)) ?? pool.find(op => PRODUCER_BRIDGE_OP_RE.test(op.pathTemplate))
    ?? pool.find(op => !MUTATING_HTTP_METHODS.has(op.method)) ?? pool[0]!
}

function pickBridgeOp(ops: readonly WorldGraphDeclaredOperation[], exclude: readonly WorldGraphDeclaredOperation[]): WorldGraphDeclaredOperation | undefined {
  const exKeys = new Set(exclude.map(opKeyOf)), exPrefixes = new Set(exclude.map(prefixKeyOf))
  const clean = ops.filter(op => !exKeys.has(opKeyOf(op)) && !isNoiseEarlyExitOp(op))
  return clean.find(op => PRODUCER_BRIDGE_OP_RE.test(op.pathTemplate) && !exPrefixes.has(prefixKeyOf(op)))
    ?? clean.find(op => PRODUCER_BRIDGE_OP_RE.test(op.pathTemplate))
}

function pickTerminalOp(ops: readonly WorldGraphDeclaredOperation[], exclude: readonly WorldGraphDeclaredOperation[] = []): WorldGraphDeclaredOperation {
  const exKeys = new Set(exclude.map(opKeyOf)), exPrefixes = new Set(exclude.map(prefixKeyOf))
  const pool = ops.filter(op => !exKeys.has(opKeyOf(op))), clean = pool.filter(op => !isNoiseEarlyExitOp(op)), active = clean.length ? clean : pool
  const distinctPrefix = (op: WorldGraphDeclaredOperation) => !exPrefixes.has(prefixKeyOf(op))
  return active.find(op => HIGH_IMPACT_TERM_OP_RE.test(op.pathTemplate) && (MUTATING_HTTP_METHODS.has(op.method) || HIGH_VALUE_GET_OP_RE.test(op.pathTemplate)) && distinctPrefix(op))
    ?? active.find(op => MUTATING_HTTP_METHODS.has(op.method) && distinctPrefix(op))
    ?? active.find(op => HIGH_IMPACT_TERM_OP_RE.test(op.pathTemplate) && distinctPrefix(op))
    ?? active.find(distinctPrefix) ?? active.find(op => HIGH_IMPACT_TERM_OP_RE.test(op.pathTemplate))
    ?? active.find(op => MUTATING_HTTP_METHODS.has(op.method)) ?? active[0] ?? ops[0]!
}

/** Coverage-guided early-exit / follow-up chain synthesizer prioritizing 0-step uncovered high-value surfaces. */
export function synthesizeCoverageGuidedGreyBoxChains(input: {
  unconfirmedOps: readonly WorldGraphDeclaredOperation[]; unprobedOrigins: readonly string[]; approvedOrigins: readonly string[]
  existingSteps?: readonly { title: string; hypothesis: string; sourceOrigins?: readonly string[]; status?: string }[]
  plannedNewSteps?: readonly { title: string }[]; confirmedRefs?: readonly { origin?: string | null; method?: string | null; path: string }[]
  personas?: readonly CoveragePersonaInput[]; maxSteps: number
}): LlmPlannerStepProposal[] {
  const coverage = buildGreyBoxOperationPersonaCoverage({ declaredOperations: input.unconfirmedOps, personas: input.personas, existingSteps: input.existingSteps, confirmedRefs: input.confirmedRefs, maxEntries: 120 })
  const stepCountByOp = new Map(coverage.uncoveredOperations.map(e => [`${e.origin}|${e.method}|${e.endpoint}`, e.stepCount]))
  const approvedSet = new Set(input.approvedOrigins)
  const seenTitles = new Set<string>([...(input.existingSteps ?? []).map(s => s.title.trim().toLowerCase()), ...(input.plannedNewSteps ?? []).map(s => s.title.trim().toLowerCase())])
  const existingBlob = (input.existingSteps ?? []).map(s => `${s.title} ${s.hypothesis}`).join('\n').toLowerCase()
  const synthesized: LlmPlannerStepProposal[] = [], seenChains = new Set<string>()
  const pickHop1Role = (op: WorldGraphDeclaredOperation): string | undefined => {
    if (isPublicAuthSpec(op.authRequirement)) return 'unauthenticated'
    if (classifyOperationSurfaceKind(op) === 'auth_token' && coverage.availablePersonaTiers.revoked_stale.length > 0 && synthesized.length === 1) return coverage.availablePersonaTiers.revoked_stale[0]
    return coverage.availablePersonaTiers.standard_member[0]
  }
  const tryAddChain = (hops: readonly WorldGraphDeclaredOperation[]) => {
    if (synthesized.length >= input.maxSteps || hops.length < 2) return
    const chainKey = hops.map(opKeyOf).join('->')
    if (seenChains.has(chainKey)) return
    const proposal = buildEarlyExitProposal(hops, pickHop1Role(hops[0]!)), titleKey = proposal.title.trim().toLowerCase()
    if (seenTitles.has(titleKey)) return
    if (hops.every(h => existingBlob.includes(formatDeclaredOpTarget(h).toLowerCase()) && existingBlob.includes(originHost(h.origin)))) return
    seenChains.add(chainKey); seenTitles.add(titleKey); synthesized.push(proposal)
  }

  const byOrigin = new Map<string, WorldGraphDeclaredOperation[]>()
  for (const op of [...input.unconfirmedOps].sort((a, b) => (stepCountByOp.get(opKeyOf(a)) ?? 0) - (stepCountByOp.get(opKeyOf(b)) ?? 0))) {
    const list = byOrigin.get(op.origin) ?? []; list.push(op); byOrigin.set(op.origin, list)
  }
  const orderedOrigins = [...new Set([...input.unprobedOrigins, ...byOrigin.keys()])].filter(o => approvedSet.size === 0 || approvedSet.has(o))
  for (let i = 0; i < orderedOrigins.length && synthesized.length < input.maxSteps; i += 1) {
    const originA = orderedOrigins[i]!, originB = orderedOrigins.length >= 2 ? orderedOrigins[(i + 1) % orderedOrigins.length] : undefined
    if (!originB || originB === originA) continue
    const opsA = byOrigin.get(originA), opsB = byOrigin.get(originB)
    const hop1 = opsA?.length ? pickEntryOp(opsA) : { origin: originA, method: 'GET', pathTemplate: '/' }
    const originC = orderedOrigins.length >= 3 ? orderedOrigins[(i + 2) % orderedOrigins.length] : undefined
    const opsC = originC && originC !== originA && originC !== originB ? byOrigin.get(originC) : undefined
    const bridgeInA = opsA?.length ? pickBridgeOp(opsA, [hop1]) : undefined
    const bridgeInB = opsB?.length ? pickBridgeOp(opsB, [hop1]) : undefined
    if (originC && opsC?.length && (bridgeInB || opsB?.length)) { const hop2 = bridgeInB ?? pickEntryOp(opsB!); tryAddChain([hop1, hop2, pickTerminalOp(opsC, [hop1, hop2])]); continue }
    if (bridgeInA && opsB?.length) { tryAddChain([hop1, bridgeInA, pickTerminalOp(opsB, [hop1, bridgeInA])]); continue }
    tryAddChain([hop1, opsB?.length ? pickTerminalOp(opsB, [hop1]) : { origin: originB, method: 'POST', pathTemplate: '/' }])
  }
  for (const [, ops] of byOrigin) {
    if (synthesized.length >= input.maxSteps || ops.length < 2) continue
    const hop1 = pickEntryOp(ops), bridge = pickBridgeOp(ops, [hop1])
    if (bridge) { const term = pickTerminalOp(ops, [hop1, bridge]); if (term && opKeyOf(term) !== opKeyOf(hop1) && opKeyOf(term) !== opKeyOf(bridge)) tryAddChain([hop1, bridge, term]) }
    const hop2 = pickTerminalOp(ops, [hop1])
    if (hop2 && opKeyOf(hop1) !== opKeyOf(hop2)) tryAddChain([hop1, hop2])
    for (const candidate of ops) {
      if (synthesized.length >= input.maxSteps) break
      if (opKeyOf(candidate) !== opKeyOf(hop1) && !isNoiseEarlyExitOp(candidate) && prefixKeyOf(candidate) !== prefixKeyOf(hop1)) tryAddChain([hop1, candidate])
    }
  }
  for (const origin of input.unprobedOrigins) {
    if (synthesized.length >= input.maxSteps) break
    const ops = byOrigin.get(origin)
    const hop1 = ops?.length ? pickEntryOp(ops) : { origin, method: 'GET', pathTemplate: '/' }
    const hop2 = ops && ops.length >= 2 ? pickTerminalOp(ops, [hop1]) : { origin, method: 'POST', pathTemplate: hop1.pathTemplate === '/' ? '/api' : hop1.pathTemplate }
    tryAddChain([hop1, hop2])
  }
  return synthesized
}

interface MintedReadOnlyLineage {
  findingId: string; entryHops: StructuredChainHopInput[]; readOnlyTerminal: StructuredChainHopInput
  sealedCapabilities: string[]; lineageOrigin: string
}

const asRecord = (v: unknown): Record<string, unknown> | null =>
  (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null)

type StoredFindingRow = ReturnType<Store['queryFindings']>[number]
type StoredReplaySpec = ReturnType<Store['listReplaySpecs']>[number]

function extractCompositeReceiptForFinding(finding: StoredFindingRow, replaySpec?: StoredReplaySpec): Record<string, unknown> | null {
  const specProof = asRecord(replaySpec?.proofReceipt)
  const ev = asRecord((finding as unknown as Record<string, unknown>).evidence)
  const pr = asRecord(ev?.proofReceipt)
  return asRecord(specProof?.compositeReceipt) ?? asRecord(ev?.compositeReceipt) ?? asRecord(pr?.compositeReceipt)
}

function resolveFindingEndpointHint(finding: StoredFindingRow): string {
  const raw = finding as unknown as Record<string, unknown>
  if (typeof raw.endpoint === 'string' && raw.endpoint.trim()) return raw.endpoint.trim()
  if (typeof raw.url === 'string' && raw.url.trim()) return raw.url.trim()
  return ''
}

function extractMintedReadOnlyLineage(finding: StoredFindingRow, replaySpec?: StoredReplaySpec): MintedReadOnlyLineage | null {
  const receipt = extractCompositeReceiptForFinding(finding, replaySpec)
  if (!receipt || !Array.isArray(receipt.hops) || receipt.hops.length < 2) return null
  const rawHops = receipt.hops.map(asRecord).filter((h): h is Record<string, unknown> => Boolean(h))
  if (rawHops.length < 2) return null

  const terminalHopId = typeof asRecord(receipt.terminalImpact)?.terminalHopId === 'string' ? (asRecord(receipt.terminalImpact)!.terminalHopId as string) : null
  const idx = terminalHopId ? rawHops.findIndex(h => h.hopId === terminalHopId) : rawHops.length - 1
  const termIdx = idx >= 0 ? idx : rawHops.length - 1
  const termHop = rawHops[termIdx]!, termTarget = asRecord(termHop.target)
  const endpointHint = resolveFindingEndpointHint(finding)
  const termMethod = (typeof termTarget?.method === 'string' && termTarget.method.trim()
    ? termTarget.method.trim().toUpperCase()
    : (/^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\b/i.exec(endpointHint)?.[1]?.toUpperCase() ?? 'GET'))
  if (!READ_ONLY_HTTP_METHODS.has(termMethod)) return null

  const entryRawHops = rawHops.filter((_, i) => i !== termIdx)
  if (!entryRawHops.length) return null
  const sealedCaps = new Set<string>()
  let hasMintedSignal = false
  for (const h of entryRawHops) {
    if (Array.isArray(h.producedCapabilities)) for (const c of h.producedCapabilities) if (typeof c === 'string' && c.trim()) { sealedCaps.add(c.trim()); hasMintedSignal = true }
    const target = asRecord(h.target)
    if (MINTED_CAPABILITY_HOP_RE.test(`${typeof h.claimedDelta === 'string' ? h.claimedDelta : ''} ${typeof target?.pathAndQuery === 'string' ? target.pathAndQuery : ''} ${typeof h.surface === 'string' ? h.surface : ''}`)) hasMintedSignal = true
  }
  if (Array.isArray(termHop.consumedCapabilities)) for (const c of termHop.consumedCapabilities) if (typeof c === 'string' && c.trim()) { sealedCaps.add(c.trim()); hasMintedSignal = true }
  if (Array.isArray(receipt.causalEdges)) {
    for (const edge of receipt.causalEdges.map(asRecord)) {
      if (!edge) continue
      if (edge.kind === 'value_binding' || edge.kind === 'derived_crypto_binding') hasMintedSignal = true
      for (const k of ['capabilityHandle', 'sourceCapabilityId', 'derivedCapabilityId']) { const val = edge[k]; if (typeof val === 'string' && val.trim()) sealedCaps.add(val.trim()) }
    }
  }
  if (!hasMintedSignal) return null

  const toHopInput = (h: Record<string, unknown>, hopNum: number): StructuredChainHopInput => {
    const target = asRecord(h.target)
    return {
      hop: hopNum,
      origin: typeof target?.origin === 'string' && target.origin.trim() ? target.origin.trim() : finding.origin,
      method: typeof target?.method === 'string' && target.method.trim() ? target.method.trim().toUpperCase() : 'POST',
      endpoint: normalizeHopEndpoint(typeof target?.pathAndQuery === 'string' && target.pathAndQuery.trim() ? target.pathAndQuery.trim() : '/').path,
    }
  }
  const entryHops = entryRawHops.map((h, i) => toHopInput(h, i + 1))
  const readOnlyTerminal = { ...toHopInput(termHop, entryHops.length + 1), method: termMethod }
  return { findingId: finding.id, entryHops, readOnlyTerminal, sealedCapabilities: [...sealedCaps].slice(0, 6), lineageOrigin: entryHops[0]?.origin ?? finding.origin }
}

function selectUncoveredMutatingTerminals(
  mutatingOps: readonly WorldGraphDeclaredOperation[],
  lineage: MintedReadOnlyLineage,
  fallbackOrigin: string,
): WorldGraphDeclaredOperation[] {
  const entryKeys = new Set(lineage.entryHops.map(h => `${h.origin ?? fallbackOrigin}|${(h.method ?? 'POST').toUpperCase()}|${normalizeRouteTemplate(h.endpoint)}`))
  const score = (op: WorldGraphDeclaredOperation) =>
    (HIGH_IMPACT_MUTATION_TERMINAL_RE.test(op.pathTemplate) ? 10 : 0)
    + (op.origin === lineage.readOnlyTerminal.origin ? 4 : op.origin === lineage.lineageOrigin ? 3 : 0)
    + (/\/:[^/]+/.test(op.pathTemplate) ? 2 : 0) + ((op.bodyKeys?.length ?? 0) > 0 ? 1 : 0)
  const candidates = mutatingOps
    .filter(op => !entryKeys.has(`${op.origin}|${op.method.toUpperCase()}|${normalizeRouteTemplate(op.pathTemplate)}`))
    .sort((a, b) => (score(b) - score(a)) || a.pathTemplate.localeCompare(b.pathTemplate))
  const top: WorldGraphDeclaredOperation[] = [], seenPrefixes = new Set<string>()
  for (const op of candidates) {
    const pfx = prefixKeyOf(op)
    if (seenPrefixes.has(pfx) && top.length > 0) continue
    seenPrefixes.add(pfx); top.push(op)
    if (top.length >= 3) break
  }
  return top
}

/**
 * Minted-Capability Terminal Escalation (strictly LLM-gated grey-box: `!sourceMounted && capabilityTier > 0 && !noLlm`):
 * pairs confirmed read-only (`GET`) findings backed by a minted/derived capability (`compositeReceipt`)
 * with uncovered state-mutating OpenAPI terminals (`POST`/`PATCH`/`PUT`/`DELETE`) in ONE Mode-A step.
 */
export function escalateMintedCapabilityReadOnlyFindings(
  storage: Store,
  run: Run,
  options: { sourceMounted?: boolean; capabilityTier?: number; noLlm?: boolean; hasLlmProfile?: boolean; maxSteps?: number } = {},
): ChainStep[] {
  if (!isGreyBoxLlmActive(storage, run, options)) return []
  const maxSteps = Math.max(0, Math.floor(options.maxSteps ?? 2))
  if (maxSteps === 0) return []
  const approvedAssets = run.candidates.filter(c => run.approved.includes(c.id))
  const approvedOrigins = approvedAssets.map(c => c.origin)
  if (!approvedOrigins.length) return []
  const assetByOrigin = new Map(approvedAssets.map(c => [c.origin, c]))
  const findings = storage.queryFindings(run.id).filter(f => f.status === 'confirmed' && !f.supersededByFindingId)
  if (!findings.length) return []
  const specById = new Map(storage.listReplaySpecs(run.id).map(s => [s.id, s]))

  const confirmedMutatingKeys = new Set<string>()
  for (const f of findings) {
    const receipt = extractCompositeReceiptForFinding(f, f.replaySpecId ? specById.get(f.replaySpecId) : undefined)
    if (receipt && Array.isArray(receipt.hops)) {
      for (const h of receipt.hops.map(asRecord)) {
        const tgt = asRecord(h?.target)
        const m = typeof tgt?.method === 'string' ? tgt.method.trim().toUpperCase() : ''
        const p = typeof tgt?.pathAndQuery === 'string' ? tgt.pathAndQuery.trim() : ''
        if (m && p && MUTATING_HTTP_METHODS.has(m)) {
          confirmedMutatingKeys.add(`${typeof tgt?.origin === 'string' && tgt.origin.trim() ? tgt.origin.trim() : f.origin}|${m}|${normalizeHopEndpoint(p).path}`)
        }
      }
    }
    const hint = resolveFindingEndpointHint(f)
    const m = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+)/i.exec(hint)
    if (m && MUTATING_HTTP_METHODS.has(m[1]!.toUpperCase())) confirmedMutatingKeys.add(`${f.origin}|${m[1]!.toUpperCase()}|${normalizeRouteTemplate(m[2]!)}`)
  }
  const declaredOps = extractDeclaredOperations({
    specs: storage.listProjectSpecsFull(run.projectId), endpoints: storage.listEndpoints(run.id, { limit: 250 }),
    approvedOrigins, maxOperations: Math.min(240, Math.max(160, approvedOrigins.length * 48)),
  })
  const mutatingOps = declaredOps.filter(op =>
    MUTATING_HTTP_METHODS.has(op.method.toUpperCase())
    && !confirmedMutatingKeys.has(`${op.origin}|${op.method.toUpperCase()}|${normalizeRouteTemplate(op.pathTemplate)}`),
  )
  if (!mutatingOps.length) return []

  const existingBlob = storage.listChainSteps(run.id, run.goalRevision).map(s => `${s.title} ${s.hypothesis}`).join('\n')
  const anchorWorker = storage.workerList(run.id).find(w => w.phase === 'investigation') ?? storage.workerList(run.id)[0]
  const created: ChainStep[] = []
  for (const finding of findings) {
    if (created.length >= maxSteps) break
    const tag = `[mint_escalation:${finding.id}]`
    if (existingBlob.includes(tag)) continue
    const lineage = extractMintedReadOnlyLineage(finding, finding.replaySpecId ? specById.get(finding.replaySpecId) : undefined)
    if (!lineage) continue
    const topTargets = selectUncoveredMutatingTerminals(mutatingOps, lineage, finding.origin)
    if (!topTargets.length) continue
    const primary = topTargets[0]!
    const chainHops: StructuredChainHopInput[] = [
      ...lineage.entryHops,
      { hop: lineage.entryHops.length + 1, origin: primary.origin, method: primary.method.toUpperCase(), endpoint: formatDeclaredOpTarget(primary) },
    ]
    const origins = [...new Set(chainHops.map(h => h.origin ?? finding.origin).filter(o => assetByOrigin.has(o)))]
    const targetAssetIds = origins.map(o => assetByOrigin.get(o)!.id)
    if (!targetAssetIds.length) continue
    const canonical = formatCanonicalChainHops(chainHops, origins[0], 'unauthorized_state_mutation')
    const termLabel = `${primary.method.toUpperCase()} ${formatDeclaredOpTarget(primary)}`
    const title = `Minted-capability escalation · ${lineage.entryHops[0]!.method ?? 'POST'} ${lineage.entryHops[0]!.endpoint} -> ${termLabel} (${originHost(primary.origin)})`.slice(0, 200)
    const alternates = topTargets.slice(1).map(op => `${op.method.toUpperCase()} ${formatDeclaredOpTarget(op)} (${originHost(op.origin)})`).join(', ')
    const hypothesis = [
      `${tag} Escalate confirmed read-only finding (${lineage.readOnlyTerminal.method} ${lineage.readOnlyTerminal.endpoint}) by chaining the exact minted capability lineage onto uncovered state-mutating OpenAPI terminal(s): ${canonical}.`,
      alternates ? `Additional uncovered mutating terminals: ${alternates}.` : '',
      lineage.sealedCapabilities.length ? `Minted capability refs: ${lineage.sealedCapabilities.join(', ')}.` : '',
      MODE_A_COMPOSITE_PROOF_DIRECTIVE,
    ].filter(Boolean).join(' ').slice(0, 1200)
    let chainFactId: string | null = null
    if (anchorWorker) {
      try {
        chainFactId = storage.addFact(run, anchorWorker, {
          kind: 'note', origin: origins[0]!, summary: `Chain hypothesis: ${title} | ${canonical}`.slice(0, 580), sourceOrigins: origins,
          data: { subkind: 'chain_hypothesis', producer: 'greybox_mint_escalation', source: 'greybox_mint_escalation', sourceFindingId: finding.id, hypothesis: canonical, category: 'broken-access-control', chainHops, terminalVulnClass: 'unauthorized_state_mutation' },
        }).id
      } catch { chainFactId = null }
    }
    const step = storage.addChainStep(run, {
      title, hypothesis, category: 'broken-access-control', priority: 95, targetAssetIds,
      skills: ['multihop-chains', 'chain-primitives', 'minted-capability-escalation', ...(origins.length >= 2 ? ['cross-host-chaining'] : [])],
      dependsOnFactIds: chainFactId ? [chainFactId] : [], sourceOrigins: origins,
    })
    created.push(step)
    storage.event(run.id, 'greybox.minted_capability_escalated', `Escalated read-only minted-capability finding ${finding.id} onto mutating terminal ${termLabel}.`, { findingId: finding.id, stepId: step.id, terminal: termLabel, candidates: topTargets.map(formatDeclaredOpTarget) })
  }
  return created
}
