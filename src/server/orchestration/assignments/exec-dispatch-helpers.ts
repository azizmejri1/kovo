/**
 * Pure helpers for the exec scheduler (split out of `exec-dispatch.ts`, which re-exports every
 * public name here): paging, provider-error classification, evidence-based origin quarantine,
 * det-lead/route text helpers, turn-latency telemetry, and code-audit suspect normalization.
 */
import type { OwaspCategory } from '../../../domain.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import { intentFamily } from '../../discovery/detectors/deterministic-engine.ts'
import { classifyProviderFailure } from '../../runtime/llm/provider.ts'
import { resolveRunSafetyBudgets } from '../../run-safety-budgets.ts'
import type {
  DetectQuarantinedOriginsInput,
  DetectQuarantinedOriginsResult,
  DispatchLaneStep,
  QuarantineObservedExchange,
  QuarantinedOriginRecord,
  TurnLatencySummary,
} from './exec-dispatch-types.ts'

/** Page a Store listing to exhaustion; the coordinator never plans from a fixed-size snapshot. */
export function collectAllPages<T>(
  fetchPage: (offset: number, limit: number) => readonly T[],
  pageSize = 500,
): T[] {
  const size = Math.max(1, Math.floor(pageSize))
  const out: T[] = []
  for (let offset = 0; ;) {
    const page = fetchPage(offset, size)
    out.push(...page)
    if (page.length < size) return out
    offset += page.length
  }
}

/** Classify an uncaught worker error into `model_failure` vs `infra_failed` via the single typed provider classifier. */
export function classifyWorkerErrorToStepStatus(error: unknown): 'model_failure' | 'infra_failed' {
  return classifyProviderFailure(error) !== null ? 'model_failure' : 'infra_failed'
}

function isDead52xStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 520 && status <= 526
}

/** True for any live HTTP response from the target that is neither an edge 52x error nor a 401/407 auth wall. */
export function isLiveNon401HttpStatus(status: number | null | undefined): boolean {
  return (
    typeof status === 'number' &&
    status >= 100 &&
    status < 600 &&
    status !== 401 &&
    status !== 407 &&
    !isDead52xStatus(status)
  )
}

function isReachableHttpStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 100 && status < 600 && !isDead52xStatus(status)
}

function isHostOriginatedQuarantineProbe(ex: QuarantineObservedExchange): boolean {
  if (ex.probeSource === 'worker') return false
  if (ex.probeSource === 'phase0' || ex.probeSource === 'host') return true
  if (typeof ex.assignmentPhase === 'string' && ex.assignmentPhase.trim()) {
    const phase = ex.assignmentPhase.trim().toLowerCase()
    return phase === 'discovery' || phase === 'threat_model'
  }
  return true
}

function normalizeQuarantineProbePath(pathAndQuery: string | undefined): string {
  const raw = (pathAndQuery ?? '/').trim()
  const base = raw.split(/[?#]/, 1)[0]?.trim() || '/'
  return base.startsWith('/') ? base : `/${base}`
}

const SCHEMED_ORIGIN_RE = /^[a-z][a-z0-9+.-]*:\/\//i
/** True when an authenticated persona may access `origin`; schemed allowlist entries must match the FULL origin (scheme+host+port). */
export function hasAuthenticatedPersonaForOrigin(
  origin: string,
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>,
): boolean {
  if (!personas || personas.length === 0) return false
  let target: URL | null = null
  try {
    target = new URL(origin)
  } catch {
    target = null
  }
  const hostname = target?.hostname.toLowerCase() ?? origin.toLowerCase(),
    host = target?.host.toLowerCase() ?? hostname
  for (const persona of personas) {
    const allowlist = persona.originAllowlist
    if (!allowlist || allowlist.length === 0) return true
    for (const allowed of allowlist) {
      const clean = allowed.trim(),
        bare = clean.toLowerCase()
      if (!clean) continue
      if (bare === origin.toLowerCase()) return true
      if (!SCHEMED_ORIGIN_RE.test(clean)) {
        if (bare === (bare.includes(':') ? host : hostname)) return true
        continue
      }
      // A malformed entry never grants.
      if (target && URL.canParse(clean) && new URL(clean).origin === target.origin) return true
    }
  }
  return false
}

/**
 * Evidence-based per-origin quarantine detector (`R4-H-11`).
 *
 * Thresholds come strictly from `resolveRunSafetyBudgets()`:
 *   - `originQuarantineMin52xCount` (default 3)
 *   - `originQuarantineMin401Count` (default 3)
 *   - `originQuarantineMinDistinctPaths` (default 2)
 *   - `originQuarantineWindowMs` (default 300_000 ms)
 *
 * Invariants:
 *   1. Samples strictly per origin (busy origin A can never scroll origin B's live rows out).
 *   2. Any live non-401 HTTP response ever recorded for an origin (host OR worker traffic) grants
 *      quarantine immunity and releases prior `unreachable` / `edge_protected` quarantine.
 *   3. Telemetry quarantine uses only Phase-0 / host-originated probes (never worker traffic) and
 *      requires both minimum probe count AND minimum distinct paths within `originQuarantineWindowMs`.
 */
export function detectQuarantinedOrigins(
  input: DetectQuarantinedOriginsInput,
): DetectQuarantinedOriginsResult {
  const approvedList = [...new Set(input.approvedOrigins.map(o => o.trim()).filter(Boolean))]
  const approvedSet = new Set(approvedList)
  const quarantined = new Map<string, QuarantinedOriginRecord>()

  const budgets = resolveRunSafetyBudgets({ overrides: input.budgets })
  const min52xCount = budgets.originQuarantineMin52xCount
  const min401Count = budgets.originQuarantineMin401Count
  const minDistinctPaths = budgets.originQuarantineMinDistinctPaths
  const windowMs = budgets.originQuarantineWindowMs

  // Collect per-origin lifetime liveness across ALL exchanges (host AND worker) + caller sets.
  const liveNon401Origins = new Set<string>(input.everLiveOrigins ?? [])
  const reachableOrigins = new Set<string>(input.everReachableOrigins ?? [])
  for (const o of liveNon401Origins) reachableOrigins.add(o)

  const hostProbesByOrigin = new Map<string, QuarantineObservedExchange[]>()
  for (const ex of input.observedExchanges ?? []) {
    const origin = (ex?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin)) continue
    if (isLiveNon401HttpStatus(ex.status)) {
      liveNon401Origins.add(origin)
      reachableOrigins.add(origin)
    } else if (isReachableHttpStatus(ex.status)) {
      reachableOrigins.add(origin)
    }
    if (isHostOriginatedQuarantineProbe(ex)) {
      const list = hostProbesByOrigin.get(origin)
      if (list) list.push(ex)
      else hostProbesByOrigin.set(origin, [ex])
    }
  }

  // 1. Explicit Phase-0 dead / unreachable hosts (superseded if a live/reachable response arrived).
  for (const dead of input.skippedDeadHosts ?? []) {
    const origin = (dead?.origin ?? '').trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin) || reachableOrigins.has(origin)) continue
    quarantined.set(origin, {
      origin,
      reason: 'unreachable',
      detail: dead.reason?.trim() || 'Phase-0 short-circuited host as unreachable',
      ...(typeof dead.requestsUsed === 'number' ? { requestsObserved: dead.requestsUsed } : {}),
      source: 'phase0_dead_host',
    })
  }

  // 2. Explicit Phase-0 uniform edge-protected hosts (superseded by authenticated persona or live non-401 response).
  for (const entry of input.edgeProtectedOrigins ?? []) {
    const origin = (typeof entry === 'string' ? entry : (entry?.origin ?? '')).trim()
    if (!origin || !approvedSet.has(origin) || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue
    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const detail =
      typeof entry === 'string'
        ? 'uniform edge authentication wall (no authenticated persona configured)'
        : entry.reason?.trim() ||
          `uniform edge auth wall (HTTP ${entry.status ?? 401}) with no authenticated persona`
    quarantined.set(origin, {
      origin,
      reason: 'edge_protected',
      detail,
      ...(typeof entry !== 'string' && typeof entry.status === 'number'
        ? { observedStatuses: [entry.status] }
        : { observedStatuses: [401] }),
      ...(typeof entry !== 'string' && typeof entry.requestsUsed === 'number'
        ? { requestsObserved: entry.requestsUsed }
        : {}),
      source: 'phase0_edge_protected',
    })
  }

  // 3. Per-origin evidence-based telemetry fallback (strictly Phase-0 / host-originated probes).
  for (const [origin, probes] of hostProbesByOrigin.entries()) {
    if (!probes.length || quarantined.has(origin)) continue
    if (liveNon401Origins.has(origin)) continue

    const timestamps = probes
      .map(ex => ex.createdAt)
      .filter((ts): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts > 0)
    const refNow =
      typeof input.nowMs === 'number' && Number.isFinite(input.nowMs)
        ? input.nowMs
        : timestamps.length > 0
          ? Math.max(...timestamps)
          : Date.now()
    const windowed = probes.filter(
      ex =>
        typeof ex.createdAt !== 'number' ||
        !Number.isFinite(ex.createdAt) ||
        ex.createdAt <= 0 ||
        (ex.createdAt <= refNow && refNow - ex.createdAt <= windowMs),
    )
    if (!windowed.length) continue

    const statuses = windowed.map(ex =>
      typeof ex.status === 'number' && ex.status > 0 ? ex.status : 0,
    )
    const uniqueStatuses = [...new Set(statuses.filter(s => s > 0))].sort((a, b) => a - b)
    const allDeadOrError = windowed.every((ex, idx) => {
      const st = statuses[idx]!
      return isDead52xStatus(st) || (st === 0 && Boolean(ex.error))
    })
    const distinctWindowPaths = new Set(
      windowed.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)),
    )
    const hasDead52x = statuses.some(isDead52xStatus)
    if (
      !reachableOrigins.has(origin) &&
      allDeadOrError &&
      windowed.length >= min52xCount &&
      distinctWindowPaths.size >= minDistinctPaths
    ) {
      quarantined.set(origin, {
        origin,
        reason: 'unreachable',
        detail: hasDead52x
          ? `host returned only origin/TLS error status(es) [${uniqueStatuses.join(', ')}] across ${windowed.length} host probe(s) (${distinctWindowPaths.size} path(s))`
          : `host failed all ${windowed.length} transport host probe(s) (${distinctWindowPaths.size} path(s)) with no live HTTP response`,
        ...(uniqueStatuses.length ? { observedStatuses: uniqueStatuses } : {}),
        requestsObserved: windowed.length,
        source: 'telemetry_52x_dead',
      })
      continue
    }

    if (hasAuthenticatedPersonaForOrigin(origin, input.personas)) continue
    const anonList = windowed.filter(ex => !ex.personaHandle || ex.personaHandle === 'anonymous')
    if (anonList.length < min401Count) continue
    const all401Wall = anonList.every(ex => ex.status === 401 || ex.status === 407)
    if (!all401Wall) continue
    const distinct401Paths = new Set(
      anonList.map(ex => normalizeQuarantineProbePath(ex.pathAndQuery)),
    )
    if (distinct401Paths.size >= minDistinctPaths) {
      quarantined.set(origin, {
        origin,
        reason: 'edge_protected',
        detail: `uniform edge 401 auth wall across ${anonList.length} host probe(s) (${distinct401Paths.size} path(s)) with no authenticated persona`,
        observedStatuses: [...new Set(anonList.map(ex => ex.status!).filter(Boolean))].sort(
          (a, b) => a - b,
        ),
        requestsObserved: anonList.length,
        source: 'telemetry_401_wall',
      })
    }
  }

  const records = approvedList
    .map(origin => quarantined.get(origin))
    .filter((rec): rec is QuarantinedOriginRecord => Boolean(rec))
  const quarantinedSet = new Set(quarantined.keys())
  const activeOrigins = approvedList.filter(origin => !quarantinedSet.has(origin))
  return { quarantined, quarantinedSet, activeOrigins, records }
}

/** A det_lead upgrade is identified by its title/hypothesis contract, not by numeric priority. */
export function isDetLeadDispatchStep(
  step: Pick<DispatchLaneStep, 'title' | 'hypothesis'>,
): boolean {
  const text = `${step.title} ${step.hypothesis ?? ''}`
  return (
    /\bdet[_ ]lead\b/i.test(text) ||
    /\btier[- ]a code lead\b/i.test(text) ||
    /deterministic floor observed an unproven/i.test(text) ||
    /\bunproven\b[^.]{0,80}\blead\b/i.test(text) ||
    /\blead upgrade\b/i.test(text)
  )
}

/** Endpoint templates named inside free text (title/hypothesis), normalized. */
export function templatesMentionedInText(text: string): string[] {
  const routes = new Set<string>()
  for (const match of text.matchAll(/(?:^|[\s`'"(,])((?:\/[A-Za-z0-9_\-.:{}[\]]+){2,})/g)) {
    const raw = match[1].replace(/[),.;:'"`]+$/, '')
    if (!raw.startsWith('/')) continue
    if (/^\/(?:api|v\d+)$/i.test(raw)) continue
    routes.add(normalizeEndpointTemplate(raw))
  }
  return [...routes]
}

/** A provider generation longer than this is recorded as a stall turn (flag threshold). */
export const PROVIDER_STALL_TURN_MS = 10_000

/** Nearest-rank percentile (0 for an empty sample). */
export function percentile(values: readonly number[], p: number): number {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[rank]!
}

/** Per-turn generation latencies: p50/p90 + how many turns crossed the stall flag threshold. */
export function summarizeTurnLatencies(
  samples: readonly number[],
  stallMs = PROVIDER_STALL_TURN_MS,
): TurnLatencySummary {
  const clean = samples.filter(ms => Number.isFinite(ms) && ms >= 0)
  return {
    samples: clean.length,
    p50: Math.round(percentile(clean, 50)),
    p90: Math.round(percentile(clean, 90)),
    stallTurns: clean.filter(ms => ms > stallMs).length,
    stallMs,
  }
}

export function sinkCategoryAndSkills(sinkKind: string): {
  category: OwaspCategory
  skills: string[]
} {
  switch (sinkKind) {
    case 'server_action':
    case 'api_route':
      return {
        category: 'broken-access-control',
        skills: ['source-first-audit', 'bola-idor-race', 'false-positive-elimination'],
      }
    case 'webhook':
    case 'auth_config':
      return {
        category: 'auth-identity',
        skills: ['source-first-audit', 'false-positive-elimination'],
      }
    case 'outbound_fetch':
    case 'redirect':
      return {
        category: 'ssrf-redirects',
        skills: ['source-first-audit', 'oob-ssrf-browser-chain', 'false-positive-elimination'],
      }
    case 'postmessage_iframe':
      return {
        category: 'cors-client-side',
        skills: ['cross-host-chaining', 'oob-ssrf-browser-chain'],
      }
    case 'upload_storage':
      return {
        category: 'upload-storage',
        skills: ['source-first-audit', 'false-positive-elimination'],
      }
    case 'db_query':
      return {
        category: 'injection-input',
        skills: ['source-first-audit', 'false-positive-elimination'],
      }
    default:
      return {
        category: 'broken-access-control',
        skills: ['source-first-audit', 'false-positive-elimination'],
      }
  }
}

/**
 * First-seen dedupe of code-audit suspects by source location `(repo, file, line, sinkKind)`; suspects with no file
 * fall back to their id. Inlined here (pure) so the exec scheduler does not depend on the semantic-audit pipeline.
 */
function dedupeCodeAuditSuspects<T extends { id: string; data: unknown }>(
  suspects: readonly T[],
): T[] {
  const kept = new Map<string, T>()
  for (const suspect of suspects) {
    const raw = suspect.data
    const d = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
    const text = (v: unknown): string => (typeof v === 'string' ? v : '')
    const line = typeof d.line === 'number' && Number.isFinite(d.line) ? d.line : 0
    const key = text(d.file)
      ? [text(d.repo), text(d.file), String(line), text(d.sinkKind)].join('|')
      : `id:${suspect.id}`
    if (!kept.has(key)) kept.set(key, suspect)
  }
  return [...kept.values()]
}

/**
 * Deduplicate promotable code-audit facts, keeping explicit `code_audit_suspect` facts ahead of
 * general cross-cutting facts and collapsing duplicates by `(repo, file, line, sinkKind)`,
 * normalized endpoint+sink, or normalized summary prefix.
 */
export function dedupePromotableCodeAuditFacts<
  T extends { id: string; kind: string; summary: string; data: unknown },
>(facts: readonly T[]): T[] {
  const ordered = [...facts].sort((a, b) => {
    const aExplicit =
      String(a.kind) === 'code_audit_suspect' ||
      (a.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    const bExplicit =
      String(b.kind) === 'code_audit_suspect' ||
      (b.data as Record<string, unknown> | undefined)?.subkind === 'code_audit_suspect'
    return Number(bExplicit) - Number(aExplicit)
  })
  const byLocation = dedupeCodeAuditSuspects(ordered)
  const seenKeys = new Set<string>()
  const out: T[] = []
  for (const fact of byLocation) {
    const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<
      string,
      unknown
    >
    const file = typeof data.file === 'string' ? data.file.trim().toLowerCase() : ''
    const line =
      typeof data.line === 'number' && Number.isFinite(data.line) ? String(data.line) : ''
    const sink = typeof data.sinkKind === 'string' ? data.sinkKind.trim().toLowerCase() : ''
    let key: string
    if (file) {
      // Preserve distinct source locations (matching `codeAuditSuspectLocationKey`), while collapsing
      // duplicate explicit suspects and plain notes that cite the exact same file:line:sink.
      key = `loc:${file}:${line}:${sink}`
    } else {
      const endpoint =
        typeof data.endpoint === 'string' && data.endpoint.trim()
          ? normalizeEndpointTemplate(data.endpoint.trim())
          : typeof data.routeOrAction === 'string' && data.routeOrAction.trim()
            ? normalizeEndpointTemplate(data.routeOrAction.trim())
            : ''
      const summaryKey = fact.summary.trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 96)
      key =
        endpoint && sink
          ? `ep:${endpoint}:${sink}`
          : summaryKey
            ? `sum:${summaryKey}`
            : `id:${fact.id}`
    }
    if (seenKeys.has(key)) continue
    seenKeys.add(key)
    out.push(fact)
  }
  return out
}

export function inferSinkKindFromFactText(text: string): string {
  const lower = text.toLowerCase()
  if (/\bwebhook\b|hmac|x-signature|x-hub-signature/.test(lower)) return 'webhook'
  if (/\boutbound[- ]?fetch\b|\bssrf\b|internal\s+service|proxy|redirect/.test(lower))
    return 'outbound_fetch'
  if (
    /\bjwt\b|\boauth\b|\boidc\b|signing\s+key|auth[-_ ]?config|token\s+(?:mint|forg|leak|expos)/.test(
      lower,
    )
  )
    return 'auth_config'
  if (/\bupload\b|\bstorage\b|\bbucket\b|\bexport\b/.test(lower)) return 'upload_storage'
  if (/\bsql\b|db[._]query|raw\s+query|injection/.test(lower)) return 'db_query'
  return 'api_route'
}

export function inferServiceScopeFromSuspect(
  fileLoc: string,
  endpointHint: string,
  origin: string,
): string {
  const cleanFile = fileLoc.replace(/:\d+$/, '').replace(/^\/+/, '')
  if (cleanFile) {
    const parts = cleanFile.split('/').filter(Boolean)
    if (
      parts.length >= 2 &&
      /^(?:services|apps|packages|microservices|workers|modules|src)$/i.test(parts[0]!)
    ) {
      return `${parts[0]!.toLowerCase()}/${parts[1]!.toLowerCase()}`
    }
    if (parts.length >= 2) return parts[0]!.toLowerCase()
  }
  const routeSeg = endpointHint
    .replace(/^[A-Z]+\s+/, '')
    .split('/')
    .filter(Boolean)[0]
  const host = (() => {
    try {
      return new URL(origin).hostname.toLowerCase()
    } catch {
      return origin.toLowerCase()
    }
  })()
  return routeSeg ? `${host}/${routeSeg.toLowerCase()}` : host
}

const CONFIRMED_CATEGORY_FAMILY_RULES: ReadonlyArray<[RegExp, string]> = [
  [/access-control|authz|bola|bfla|idor/, 'authz'],
  [/injection/, 'sqli'],
  [/xss/, 'xss'],
  [/ssrf/, 'ssrf'],
  [/xxe/, 'xxe'],
  [/traversal/, 'traversal'],
  [/redirect/, 'redirect'],
  [/mass|overpost/, 'mass_assign'],
  [/csrf/, 'csrf'],
  [/logic|business/, 'logic'],
  [/disclos|exposure/, 'disclosure'],
  [/cmdi|command/, 'cmdi'],
]

/** v6 Phase 1: map a persisted finding category onto the engine family namespace. */
export function confirmedCategoryFamily(category: string): string {
  const raw = category.toLowerCase()
  return CONFIRMED_CATEGORY_FAMILY_RULES.find(([re]) => re.test(raw))?.[1] ?? intentFamily(category)
}
