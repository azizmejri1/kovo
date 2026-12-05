/**
 * Deterministic-engine shared primitives.
 *
 * The legacy in-product deterministic closed loop (`runDeterministicEngine`) and its floor-lane
 * planning/harvest/probe helpers were retired in Tier-B (PR-N3/PR-N4): the Recall v10 matrix sweep is
 * the sole `--no-llm` path. What remains are the small primitives still consumed by live callers:
 * run budget defaults (`execution.ts`), the conventional-wordlist flag, parameter name-shape
 * scoring (`discovery/detectors/index.ts`), intent families (`exec-dispatch.ts`), and run-scoped
 * staging cleanup (`run-actor.ts`).
 */
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { PersonaPrivilege } from '../../../domain.ts'

export const defaultEngineMaxRequests = 1800
export const defaultEngineMaxDurationMs = 240_000
export const defaultEnginePerProbeRequests = 28
/** Wall-clock safety margin over `maxDurationMs` for `--no-llm` runs (request-count driven). */
export const deterministicWallMarginMs = 120_000
/** Conventional wordlist routes default OFF unless `KOVO_CONVENTIONAL_WORDLIST=1|true|on|yes`. */
export const conventionalWordlistEnv = 'KOVO_CONVENTIONAL_WORDLIST'

export function conventionalWordlistEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env[conventionalWordlistEnv]
  if (raw === undefined) return false
  const value = raw.trim().toLowerCase()
  if (value === '') return false
  return value === '1' || value === 'true' || value === 'on' || value === 'yes'
}

export interface EnginePersona {
  handle: string
  roleLabel: string
  privilege: PersonaPrivilege | null
  tenant?: string
}

// ---------------------------------------------------------------------------------------------
// Explicit parameter / risk ranking (v6 Phase 1)
// ---------------------------------------------------------------------------------------------
//
// Name heuristics are *scores*, never eligibility gates. The structural inputs are the declared
// schema type, the value shape the target itself returned, the parameter family (identifier,
// number, URL, path, XML, JWT), the HTTP method semantics and whether the route requires auth.

export type ParamValueShape = 'url' | 'path' | 'xml' | 'jwt' | 'uuid' | 'number' | 'email' | 'text' | 'unknown'

/** Name-shape family: id/number/url/path/xml/jwt. Used as one score input, never a gate. */
export function paramNameShape(name: string): ParamValueShape | 'id' {
  const lower = name.toLowerCase()
  const camelEnd = (suffixes: readonly string[]) => suffixes.some(suffix =>
    name.endsWith(suffix) || name.endsWith(suffix[0].toUpperCase() + suffix.slice(1)))
  if (/(?:^|[_-])(?:id|uuid|uid|ref|key|slug)$/.test(lower) || /^(?:id|uuid|uid|ref)$/.test(lower) || camelEnd(['id', 'uuid', 'uid', 'ref', 'key'])) return 'id'
  if (/(?:url|uri|href|callback|webhook|redirect|avatar|image|photo|logo|src|destination|return_to|returnto|next)$/.test(lower)) return 'url'
  if (/(?:path|file|filename|filepath|document|attachment|log|journal)$/.test(lower)) return 'path'
  if (/(?:xml|soap)/i.test(name) || /(?:payload|body|markup)$/.test(lower)) return 'xml'
  if (/(?:jwt|token|assertion|bearer|auth)$/.test(lower)) return 'jwt'
  if (/(?:page|limit|offset|cursor|count|size|qty|quantity|amount|price|total|num|number|index|since|until)$/.test(lower)) return 'number'
  return 'text'
}

/**
 * Find the fixture/application run-scoped cleanup hook. Only a declared `POST …/cleanup` route is
 * used, and the run id is passed as a query parameter so teardown can never address a broad sweep.
 */
export interface StagingCleanupEndpoint { origin: string; method: string; pathTemplate: string }

export function stagingCleanupTarget(
  endpoints: readonly StagingCleanupEndpoint[],
  runId: string,
): { origin: string; pathAndQuery: string } | null {
  if (!runId) return null
  for (const endpoint of endpoints) {
    if ((endpoint.method || '').toUpperCase() !== 'POST') continue
    const bare = (endpoint.pathTemplate.split('?')[0] || '/')
    if (!/(?:^|\/)cleanup$/i.test(bare)) continue
    return {
      origin: endpoint.origin,
      pathAndQuery: `${bare}?runId=${encodeURIComponent(runId)}`,
    }
  }
  return null
}

/**
 * Every in-scope origin that can host the declared run-scoped cleanup hook. Declared-surface label
 * mapping can associate the hook with any approved target origin (e.g. an app origin that was
 * discovered alongside an h2 origin), so teardown tries each until one acknowledges the run id.
 */
export function stagingCleanupTargets(
  endpoints: readonly StagingCleanupEndpoint[],
  runId: string,
): Array<{ origin: string; pathAndQuery: string }> {
  const target = stagingCleanupTarget(endpoints, runId)
  if (!target) return []
  const origins = [...new Set([target.origin, ...endpoints.map(endpoint => endpoint.origin)])]
    .filter((origin, index, all) => Boolean(origin) && all.indexOf(origin) === index)
  return origins.map(origin => ({ origin, pathAndQuery: target.pathAndQuery }))
}

/**
 * Invoke the run-scoped cleanup hook with an explicit `cleanup` scope context (allowed by the
 * staging contract without weakening it). Returns the number of tagged entities the target removed.
 */
export async function cleanupStagedEntities(input: {
  endpoints: readonly StagingCleanupEndpoint[]
  runId: string
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  assignmentId?: string
  log?: (kind: string, message: string, data?: Record<string, unknown>) => void
}): Promise<number> {
  const targets = stagingCleanupTargets(input.endpoints, input.runId)
  if (!targets.length) return 0
  let lastStatus: number | null = null
  for (const target of targets) {
    try {
      const exchange = await input.broker.executeHttp({
        origin: target.origin,
        method: 'POST',
        pathAndQuery: target.pathAndQuery,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runId: input.runId }),
        scopeHook: 'cleanup',
        runId: input.runId,
        ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
        followRedirects: false,
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      if (exchange.status < 200 || exchange.status >= 300) {
        lastStatus = exchange.status
        continue
      }
      let removed = 0
      try {
        const parsed = JSON.parse(exchange.body) as { removed?: unknown }
        if (typeof parsed.removed === 'number' && Number.isFinite(parsed.removed)) removed = Math.max(0, parsed.removed)
      } catch { /* non-JSON cleanup ack: nothing countable */ }
      input.log?.('staging.cleanup', `Run-scoped cleanup removed ${removed} tagged entit${removed === 1 ? 'y' : 'ies'}.`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
        removed,
      })
      return removed
    } catch (error) {
      input.log?.('staging.cleanup_error', `Run-scoped cleanup hook failed: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
      })
    }
  }
  if (lastStatus !== null) {
    input.log?.('staging.cleanup_error', `Run-scoped cleanup hook returned HTTP ${lastStatus} on every candidate origin.`, {
      hook: targets[0].pathAndQuery.split('?')[0],
      status: lastStatus,
      origins: targets.length,
    })
  }
  return 0
}

// ---------------------------------------------------------------------------------------------
// Class-family helpers shared with the agentic scope guard
// ---------------------------------------------------------------------------------------------

export function intentFamily(intent: string): string {
  switch (intent) {
    case 'authz': case 'graphql': return 'authz'
    case 'sqli': return 'sqli'
    case 'xxe': return 'xxe'
    case 'ssrf': return 'ssrf'
    case 'traversal': return 'traversal'
    case 'redirect': return 'redirect'
    case 'xss': case 'stored_xss': return 'xss'
    case 'mass_assignment': return 'mass_assign'
    case 'csrf': return 'csrf'
    case 'cache': return 'cache'
    case 'secret_disclosure': return 'disclosure'
    case 'workflow': return 'logic'
    case 'race': return 'race'
    case 'ssti': return 'ssti'
    case 'command_injection': return 'cmdi'
    case 'webhook': return 'webhook'
    case 'auth_protocol': return 'auth'
    default: return intent
  }
}
