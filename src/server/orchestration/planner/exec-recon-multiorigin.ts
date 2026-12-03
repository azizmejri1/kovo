import type { ThreatModelSummary } from '../../../domain.ts'
import type { HostTier } from '../../runtime/agent/agent-session.ts'
import type { ChainStep, Run, Store } from '../../store.ts'

export interface Wave1OriginFallbackEndpoint {
  origin: string
  method?: string
  pathTemplate: string
  riskScore?: number
  source?: string
}

export interface Wave1OriginFallbackInput {
  hypEntity: string
  candidateRouteRefs: readonly string[]
  approvedList: readonly string[]
  activeOrigins: ReadonlySet<string>
  storedEndpoints: readonly Wave1OriginFallbackEndpoint[]
  staticOnlySources: ReadonlySet<string>
  /** True only when a white-box hypothesis comes from an explicitly unmapped repo in a multi-repo mount. */
  explicitlyUnmappedMountedRepo: boolean
  normalizeRoute: (raw: string) => string | null
  classifyTier: (origin: string) => HostTier
}

export interface Wave1OriginFallbackResult {
  origins: string[]
  unmapped: boolean
}

export interface BalancedRepoCandidate {
  full: string
  relPath: string
  depth: number
}

export interface Wave1SeededStepDraft {
  title: string
  hypothesis: string
  category: string
  priority: number
  origins: string[]
  skills: string[]
}

export interface Wave1UncoveredFallbackInput {
  reachableFinalEntries: readonly ThreatModelSummary[]
  seededSteps: readonly Wave1SeededStepDraft[]
  existingSteps: readonly (Pick<ChainStep, 'status' | 'sourceOrigins'> & { title?: string; hypothesis?: string })[]
  discoveredEndpointOrigins: ReadonlySet<string>
  discoveredEndpoints?: readonly Wave1OriginFallbackEndpoint[]
  finalHostTiers: Record<string, HostTier>
  sourceMounted: boolean
  codeAuditStepsCreated: number
  capabilityTier: number
  whiteBoxCapPriority: number
  classifyTier: (origin: string, tags?: readonly string[]) => HostTier
  storage?: Store
  run?: Run
}

export interface Wave1UncoveredFallbackResult {
  seededSteps: Wave1SeededStepDraft[]
  uncoveredAddedCount: number
}

const GENERIC_ROUTE_PREFIX_SEGMENTS = new Set([
  'api', 'v1', 'v2', 'v3', 'v4', 'rest', 'public', 'internal', 'service', 'services', 'app',
])

const GENERIC_ENTITY_TOKENS = new Set([
  'service', 'boundary', 'item', 'resource', 'entity', 'endpoint', 'api', 'app', 'data', 'object', 'record', 'default',
])

const HOST_TIER_RANK: Record<HostTier, number> = {
  crown_jewel: 0,
  standard: 1,
  low_value_static: 2,
}

const PRIORITY_RUNTIME_DIRS = new Set([
  'src', 'server', 'api', 'routes', 'route', 'handlers', 'handler', 'services', 'service',
  'controllers', 'controller', 'app', 'apps', 'backend', 'cmd', 'internal', 'pkg',
  'middleware', 'middlewares', 'endpoints', 'graphql', 'resolvers', 'workers', 'gateway',
  'packages', 'modules', 'core', 'lib',
])

const DEPRIORITIZED_REPO_DIRS = new Set([
  'docs', 'doc', 'test', 'tests', '__tests__', '__mocks__', 'spec', 'specs',
  'fixtures', 'fixture', '__fixtures__', 'migrations', 'migration', 'seeds', 'seed',
  'examples', 'example', 'samples', 'sample', 'benchmarks', 'benchmark',
  'e2e', 'cypress', 'playwright', 'storybook', '.storybook',
  'scripts', 'tools', 'infra', 'k8s', 'helm', 'terraform', 'deploy', 'charts',
  'assets', 'static', 'public', 'locales', 'i18n',
])

const SERVICE_CONTAINER_DIRS = new Set([
  'services', 'apps', 'packages', 'modules', 'microservices', 'backends', 'workers', 'cmd', 'internal', 'pkg', 'src',
])

const TEST_OR_FIXTURE_FILE_RE = /(?:^|\/)(?:test_[^/]+|[^/]+\.(?:test|spec|mock|fixture)\.[^./]+|[^/]+_test\.go)$/i
const RUNTIME_ENTRYPOINT_SEGMENT_RE = /(?:^|\/)(?:routes?|handlers?|controllers?|middlewares?|auth|server|index|app|main|graphql|resolvers?)(?:\.|\/|$)/i
const PARAM_SEGMENT_RE = /^(?::[^/]+|\{[^}]+\}|\[[^\]]+\]|<[^>]+>|\*|\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i

function extractNormalizedSegments(raw: string, normalizeRoute: (r: string) => string | null): string[] {
  const norm = normalizeRoute(raw)
  const cleaned = norm ?? (raw.trim().replace(/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+/i, '').split(/[?#]/, 1)[0] ?? '')
  if (!cleaned.startsWith('/')) return []
  return cleaned
    .split('/')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
    .map(s => (PARAM_SEGMENT_RE.test(s) ? ':param' : s))
}

function stripLeadingGenericSegments(segs: readonly string[]): string[] {
  let idx = 0
  while (idx < segs.length && GENERIC_ROUTE_PREFIX_SEGMENTS.has(segs[idx]!)) idx += 1
  return segs.slice(idx)
}

function scoreSegmentPrefixMatch(cand: readonly string[], ep: readonly string[]): number {
  if (!cand.length || !ep.length) return 0
  const maxLen = Math.min(cand.length, ep.length)
  let lcp = 0
  let distinctive = 0
  while (lcp < maxLen && cand[lcp] === ep[lcp]) {
    const seg = cand[lcp]!
    if (seg !== ':param' && !GENERIC_ROUTE_PREFIX_SEGMENTS.has(seg)) distinctive += 1
    lcp += 1
  }
  let score = 0
  if (lcp > 0 && (distinctive > 0 || (lcp === cand.length && lcp === ep.length))) {
    score = lcp === cand.length && lcp === ep.length ? lcp * 4 : distinctive * 3 + lcp
  }
  const candTail = stripLeadingGenericSegments(cand)
  const epTail = stripLeadingGenericSegments(ep)
  if (candTail.length && epTail.length) {
    const tailMax = Math.min(candTail.length, epTail.length)
    let tailLcp = 0
    let tailDistinctive = 0
    while (tailLcp < tailMax && candTail[tailLcp] === epTail[tailLcp]) {
      const seg = candTail[tailLcp]!
      if (seg !== ':param' && !GENERIC_ROUTE_PREFIX_SEGMENTS.has(seg)) tailDistinctive += 1
      tailLcp += 1
    }
    if (tailDistinctive > 0) {
      score = Math.max(score, tailDistinctive * 2 + (tailLcp === candTail.length ? 1 : 0))
    }
  }
  return score
}

/**
 * Fallback origin resolution for Wave-1 invariant hypotheses when explicit `serviceOrigin`,
 * repo-origin affinity, exact host mention, and exact live-route overlap did not resolve an origin.
 *
 * 1. Fuzzy path-prefix matching across all discovered endpoints on `approvedList`.
 * 2. If still ambiguous on multi-origin runs, preserves Grey-Box / single-monorepo hypotheses by
 *    attaching them to the highest-risk approved active origin plus sibling active origins (so
 *    `publicOrigins` covers all approved origins), while keeping explicitly unmapped repos in
 *    multi-repo mounts skipped.
 */
export function resolveWave1MultiOriginFallback(input: Wave1OriginFallbackInput): Wave1OriginFallbackResult {
  const { approvedList, activeOrigins, storedEndpoints, staticOnlySources, normalizeRoute, classifyTier } = input
  if (!approvedList.length) return { origins: [], unmapped: true }
  if (approvedList.length === 1) return { origins: [approvedList[0]!], unmapped: false }

  const approvedSet = new Set(approvedList)
  const liveEndpoints = storedEndpoints.filter(
    ep => approvedSet.has(ep.origin) && !(ep.source && staticOnlySources.has(ep.source.toLowerCase())),
  )
  const endpointsForMatch = liveEndpoints.length > 0
    ? liveEndpoints
    : storedEndpoints.filter(ep => approvedSet.has(ep.origin))

  const statsByOrigin = new Map<string, { epCount: number; maxRisk: number; tierRank: number }>()
  for (const origin of approvedList) {
    statsByOrigin.set(origin, { epCount: 0, maxRisk: 0, tierRank: HOST_TIER_RANK[classifyTier(origin)] })
  }
  for (const ep of endpointsForMatch) {
    const st = statsByOrigin.get(ep.origin)
    if (!st) continue
    st.epCount += 1
    if (typeof ep.riskScore === 'number' && ep.riskScore > st.maxRisk) st.maxRisk = ep.riskScore
  }

  const compareOriginsByRisk = (a: string, b: string): number => {
    const activeDiff = Number(activeOrigins.has(b)) - Number(activeOrigins.has(a))
    if (activeDiff !== 0) return activeDiff
    const stA = statsByOrigin.get(a)!
    const stB = statsByOrigin.get(b)!
    return (
      Number(stB.epCount > 0) - Number(stA.epCount > 0)
      || stB.maxRisk - stA.maxRisk
      || stB.epCount - stA.epCount
      || stA.tierRank - stB.tierRank
      || a.localeCompare(b)
    )
  }

  const parsedEndpoints = endpointsForMatch
    .map(ep => ({ origin: ep.origin, segs: extractNormalizedSegments(ep.pathTemplate, normalizeRoute) }))
    .filter(ep => ep.segs.length > 0)

  const originScores = new Map<string, number>()
  for (const ref of input.candidateRouteRefs) {
    const candSegs = extractNormalizedSegments(ref, normalizeRoute)
    if (!candSegs.length) continue
    const bestPerOrigin = new Map<string, number>()
    for (const ep of parsedEndpoints) {
      const s = scoreSegmentPrefixMatch(candSegs, ep.segs)
      if (s > (bestPerOrigin.get(ep.origin) ?? 0)) bestPerOrigin.set(ep.origin, s)
    }
    for (const [origin, score] of bestPerOrigin.entries()) {
      originScores.set(origin, (originScores.get(origin) ?? 0) + score)
    }
  }

  if (originScores.size === 0 && parsedEndpoints.length > 0) {
    const entityToken = input.hypEntity.toLowerCase().replace(/[^a-z0-9]/g, '')
    if (entityToken.length >= 3 && !GENERIC_ENTITY_TOKENS.has(entityToken)) {
      const matchedOrigins = new Set<string>()
      for (const ep of parsedEndpoints) {
        if (ep.segs.some(seg => seg !== ':param' && (seg === entityToken || seg.includes(entityToken)))) {
          matchedOrigins.add(ep.origin)
        }
      }
      if (matchedOrigins.size > 0 && matchedOrigins.size < approvedList.length) {
        for (const origin of matchedOrigins) originScores.set(origin, 2)
      }
    }
  }

  if (originScores.size > 0) {
    const ranked = [...originScores.entries()].sort((a, b) => b[1] - a[1] || compareOriginsByRisk(a[0], b[0]))
    const topScore = ranked[0]![1]
    const topOrigins = ranked.filter(([, score]) => score === topScore).map(([origin]) => origin)
    return { origins: topOrigins, unmapped: false }
  }

  if (input.explicitlyUnmappedMountedRepo) {
    return { origins: [], unmapped: true }
  }

  const activeRanked = approvedList.filter(o => activeOrigins.has(o)).sort(compareOriginsByRisk)
  if (!activeRanked.length) return { origins: [...approvedList], unmapped: false }
  return { origins: activeRanked, unmapped: false }
}

/** Classify a directory name into BFS traversal priority: 0=runtime, 1=normal, 2=deprioritized. */
export function classifyRepoDirTier(dirName: string, parentTier: 0 | 1 | 2): 0 | 1 | 2 {
  const lower = dirName.toLowerCase()
  if (parentTier === 2 || DEPRIORITIZED_REPO_DIRS.has(lower)) return 2
  if (PRIORITY_RUNTIME_DIRS.has(lower)) return 0
  return parentTier === 0 ? 0 : 1
}

function classifySourceFileTier(relPath: string): 0 | 1 | 2 {
  const lower = relPath.toLowerCase()
  const segs = lower.split('/').filter(Boolean)
  const dirSegs = segs.slice(0, -1)
  if (dirSegs.some(seg => DEPRIORITIZED_REPO_DIRS.has(seg)) || TEST_OR_FIXTURE_FILE_RE.test(lower)) return 2
  if (dirSegs.some(seg => PRIORITY_RUNTIME_DIRS.has(seg)) || RUNTIME_ENTRYPOINT_SEGMENT_RE.test(lower)) return 0
  return 1
}

const FLAT_FILE_ROLE_SUFFIX_RE = /(?:[-_.](?:routes?|handlers?|controllers?|middlewares?|helpers?|utils?|models?|schemas?|types?|clients?|workers?|views?|pages?|spec|test|mock|fixture)|[-_.]?\d{2,})+$/i

function deriveFlatServiceStem(fileName: string): string {
  const noExt = fileName.replace(/\.[^./]+$/, '').toLowerCase()
  if (!noExt) return fileName.toLowerCase()
  const stripped = noExt.replace(FLAT_FILE_ROLE_SUFFIX_RE, '').replace(/[-_.]+$/, '')
  return stripped.length >= 2 ? stripped : noExt
}

function deriveServiceBranchKey(relPath: string): string {
  const segs = relPath.split('/').filter(Boolean)
  if (segs.length <= 1) return '.'
  if (SERVICE_CONTAINER_DIRS.has(segs[0]!.toLowerCase())) {
    if (segs.length >= 3) return `${segs[0]!}/${segs[1]!}`
    return `${segs[0]!}/${deriveFlatServiceStem(segs[1]!)}`
  }
  return segs[0]!
}

/**
 * Select up to `cap` repo source files using priority tiers (runtime source -> normal source ->
 * docs/tests/fixtures/migrations) and round-robin across sibling service/subtree branches so no
 * early directory starves later services in a multi-service repository.
 */
export function selectBalancedRepoSourceCandidates<T extends BalancedRepoCandidate>(
  candidates: readonly T[],
  cap: number,
): T[] {
  if (cap <= 0 || !candidates.length) return []
  const byTier: Array<Map<string, T[]>> = [new Map(), new Map(), new Map()]
  for (const cand of candidates) {
    const tier = classifySourceFileTier(cand.relPath)
    const branch = deriveServiceBranchKey(cand.relPath)
    const map = byTier[tier]!
    let bucket = map.get(branch)
    if (!bucket) {
      bucket = []
      map.set(branch, bucket)
    }
    bucket.push(cand)
  }

  const selected: T[] = []
  for (const tierMap of byTier) {
    if (selected.length >= cap) break
    const branches = [...tierMap.keys()].sort((a, b) => a.localeCompare(b))
    const queues = branches.map(branch => {
      const list = tierMap.get(branch)!
      list.sort((a, b) =>
        a.depth - b.depth
        || Number(RUNTIME_ENTRYPOINT_SEGMENT_RE.test(b.relPath)) - Number(RUNTIME_ENTRYPOINT_SEGMENT_RE.test(a.relPath))
        || a.relPath.localeCompare(b.relPath),
      )
      return { list, cursor: 0 }
    })
    let progressed = true
    while (selected.length < cap && progressed) {
      progressed = false
      for (const q of queues) {
        if (selected.length >= cap) break
        if (q.cursor < q.list.length) {
          selected.push(q.list[q.cursor++]!)
          progressed = true
        }
      }
    }
  }
  return selected
}

const AUTHZ_CLASS_ALIAS_RE = /(?:access[-_ ]?control|authz|bola|bfla|idor|abac|rbac|cross[-_ ]?tenant|dual[-_ ]?tenant|tenant[-_ ]?(?:isolation|bleed|leak|bypass)|priv(?:ilege)?[-_ ]?esc(?:alation)?|auth[-_ ]?bypass|unauthorized[-_ ]?(?:read|write|access))/i

/**
 * Canonicalize vulnerability class/category aliases onto a unified planner dedup family so
 * authz synonyms (`bola`, `bfla`, `idor`, `broken_access_control`, `dual_tenant_abac`,
 * `cross_tenant_read`, etc.) never bypass already-confirmed suppression while unrelated classes
 * (`sqli`, `xss`, `ssrf`, etc.) remain strictly distinct.
 */
export function canonicalPlannerDedupeFamily(
  categoryOrClass: string,
  baseFamily: (raw: string) => string,
): string {
  const raw = (categoryOrClass ?? '').trim()
  if (!raw) return ''
  if (AUTHZ_CLASS_ALIAS_RE.test(raw)) return 'authz'
  return baseFamily(raw)
}
