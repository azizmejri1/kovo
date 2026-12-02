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

const DEFAULT_MAX_GREYBOX_REVOKED_STEPS = 3
const HRC_STUB_TITLE_RE = /^High-risk route coverage\b/i

/** True when a chain step is a single-route High-risk route coverage (HRC) stub (or its continuation). */
export function isSingleRouteHrcStub(step: { title?: string | null }): boolean { return typeof step.title === 'string' && HRC_STUB_TITLE_RE.test(step.title.trim()) }

const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

const CODE_AUDIT_CLOSED_TEXT_RE = /\b(?:closed|ruled[-_\s]?out|refuted|hardened|not[\s-]+vulnerable|false[\s-]+positive|re-?verified|benign|confirmed[\s-]+safe)\b/i
const CODE_AUDIT_CLOSED_STATUSES = new Set([
  'closed', 'ruled_out', 'ruled-out', 'refuted', 'hardened', 'not_vulnerable', 'not-vulnerable',
  'false_positive', 'false-positive', 're_verified', 're-verified', 'reverified', 'benign',
  'confirmed_safe', 'confirmed-safe', 'safe', 'negative', 'not_reproducible',
])

const NOISE_HEALTH_PATH_RE = /\/(?:health|healthz|ready|readyz|livez|metrics|ping|version)(?:\/|$)/i
const STREAM_EVENT_SURFACE_RE = /\/(?:events?|streams?|sse|feeds?|subscribe|notifications?|webhooks?|deliveries|callbacks?)(?:\/|$)/i
const SEARCH_QUERY_SURFACE_RE = /\/(?:search|query|find|filter|facets?|lookup|suggest|index|discover)(?:\/|$)/i
const CACHE_EXPORT_SURFACE_RE = /\/(?:caches?|exports?|archives?|downloads?|reports?|snapshots?|bundles?|artifacts?|files?|backups?)(?:\/|$)/i
const AUTH_TOKEN_SURFACE_RE = /\/(?:auth|oauth|tokens?|invites?|sessions?|keys?|pats?|credentials?|login|register|exchange|mint|sign|grants?|tickets?|redirects?)(?:\/|$)/i

export function normalizeHopEndpoint(raw: string): { origin?: string; path: string } {
  const trimmed = raw.trim()
  if (/^https?:\/\//i.test(trimmed)) { try { const url = new URL(trimmed); return { origin: url.origin, path: normalizeRouteTemplate(`${url.pathname}${url.search}`) } } catch { return { path: '/' } } }
  return { path: normalizeRouteTemplate(trimmed.startsWith('/') ? trimmed : `/${trimmed}`) }
}
/** Format structured `chainHops` into canonical `Hop 1 (METHOD /path) -> Hop 2 (...)` syntax. */
export function formatCanonicalChainHops(chainHops: readonly StructuredChainHopInput[] | undefined, defaultOrigin?: string, terminalVulnClass?: string): string {
  if (!chainHops?.length) return ''
  const ordered = chainHops.map((h, idx) => ({ ...h, hopNum: typeof h.hop === 'number' && Number.isInteger(h.hop) && h.hop > 0 ? h.hop : idx + 1 })).sort((a, b) => a.hopNum - b.hopNum)
  const parts = ordered.map(h => {
    const parsed = normalizeHopEndpoint(h.endpoint), method = (h.method?.trim() || 'ANY').toUpperCase(), hopOrigin = h.origin?.trim() || parsed.origin
    return `Hop ${h.hopNum} (${method} ${parsed.path}${hopOrigin && hopOrigin !== defaultOrigin ? ` on ${hopOrigin}` : ''}${h.role?.trim() ? ` as ${h.role.trim()}` : ''})`
  })
  return `${parts.join(' -> ')}${terminalVulnClass?.trim() ? ` [terminal=${terminalVulnClass.trim()}]` : ''}`
}
/** True when a code-audit / policy-gap fact reports closure, refutation, or hardening (never promotable). */
export function isClosedOrRefutedAuditFact(fact: { summary: string; data: unknown }): boolean {
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.closed === true || data.ruledOut === true || data.vulnerable === false || data.confirmedSafe === true) return true
  for (const key of ['status', 'verdict', 'outcome', 'resolution', 'disposition']) { const raw = data[key]; if (typeof raw === 'string' && CODE_AUDIT_CLOSED_STATUSES.has(raw.trim().toLowerCase())) return true }
  const fields: string[] = [fact.summary]
  for (const key of ['title', 'status', 'verdict', 'outcome', 'resolution', 'hypothesis', 'summary', 'detail', 'notes']) { const raw = data[key]; if (typeof raw === 'string' && raw.trim()) fields.push(raw.trim()) }
  return CODE_AUDIT_CLOSED_TEXT_RE.test(fields.join(' ').slice(0, 2400))
}
/** True when a run has mounted source repositories or an active Source-First Code Audit worker. */
export function hasActiveSourceAuditContext(storage: Store, run: Pick<Run, 'id' | 'projectId'>, explicitSourceMounted?: boolean): boolean {
  if (explicitSourceMounted !== undefined) return explicitSourceMounted
  let mounted = false
  try { mounted = listMountedRepos(projectReposDir(storage.directory, run.projectId)).length > 0 } catch { mounted = false }
  if (mounted) return true
  try { return storage.workerList(run.id).some(w => w.phase === 'threat_model' && /code\s+audit/i.test(w.title)) } catch { return false }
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
    if (tiers.cross_tenant_member.length > 0 && surfaceKind !== 'other_read' && surfaceKind !== 'search_query') recommended.push('cross_tenant_member')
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

  if (selected.length > 4 && tiers.revoked_stale.length > 0) {
    const revCap = Math.min(DEFAULT_MAX_GREYBOX_REVOKED_STEPS, Math.max(2, Math.floor(selected.length * 0.2)))
    const revEntries = selected.filter(e => e.recommendedPersonaTiers.includes('revoked_stale'))
    if (revEntries.length > revCap) {
      const revRank: Record<GreyBoxSurfaceKind, number> = { stream_event: 0, auth_token: 1, search_query: 2, cache_export: 3, mutating_write: 4, other_read: 5 }
      const keep = new Set([...revEntries].sort((a, b) => (revRank[a.surfaceKind] - revRank[b.surfaceKind]) || (a.stepCount - b.stepCount)).slice(0, revCap))
      for (const e of revEntries) if (!keep.has(e)) e.recommendedPersonaTiers = e.recommendedPersonaTiers.filter(t => t !== 'revoked_stale')
    }
  }
  const zeroStepCount = entries.filter(e => e.stepCount === 0 && e.surfaceKind !== 'other_read').length
  const tierSummary = (Object.entries(tiers) as Array<[string, string[]]>).filter(([, h]) => h.length > 0).map(([k, h]) => `${k}=[${h.join(',')}]`).join('; ')
  const surfaceSummary = bucketOrder.filter(k => k !== 'other_read' && uncoveredBySurface[k] > 0).map(k => `${k}=${uncoveredBySurface[k]}`).join(', ')
  const directive = selected.length > 0
    ? `Coverage-guided grey-box matrix (${zeroStepCount} high-value 0-step ops: ${surfaceSummary || 'none'}; tiers: ${tierSummary || 'default'}): prioritize uncovered stream/events, search, cache/export, auth/token, and mutating POST/PATCH/PUT operations with the appropriate Hop-1 persona tier (standard_member for tenant workflows/writes, revoked_stale for <=3 stale-credential reuse checks so producer->consumer, secret/salt leak, and write->finalize chains are never crowded out, cross_tenant_member/unauthenticated for public-cache/redirect/invite chains, multi_tenant for dual-org pivots — never read-only viewer on write/workflow Hop 1).`
    : ''
  return { availablePersonaTiers: tiers, uncoveredOperations: selected, uncoveredBySurface, zeroStepCount, directive }
}






