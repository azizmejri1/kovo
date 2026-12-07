/**
 * R3-05 W10: structural created-object id for NON-ECHOING victim setup creates (`tenancy_canary` read mode).
 *
 * A victim create such as `POST /api/groups {name: <canary>}` -> `{groupId: 8}` never echoes the canary, so the
 * innermost-canary-object walk cannot bind the victim object id. This helper binds the created id structurally and
 * returns `null` on any doubt:
 *   - the anchor is a successful 2xx non-read whose request carries the canary and whose stripped response root is a
 *     plain object that does NOT carry it (an echoing response stays on the innermost-object walk);
 *   - the anchor path template ends in a static collection segment (a create, never an update of `/{param}`);
 *   - candidates are ROOT scalar fields whose key is exactly `id|uid|uuid`, or `<collection>` + `id|uid|uuid`
 *     where `<collection>` is that segment or its singular — foreign keys of other collections (a parent id) and
 *     bearer-style `key` fields never qualify;
 *   - a candidate must be an exact, unambiguous path segment of the probe, and exactly one distinct value may remain.
 * Every later `tenancy_canary` gate (canary in probe data, public/shared vetoes, boundary witness, intervening
 * mutations, denied control) still runs on the bound id.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { stripErrorSubtrees, targetsExactObject } from './tenancy-secondary-fk.ts'
import { PUBLIC_TENANTS, ambiguousTarget, requestContainsLiteral, type OracleExchangeLike } from './tenancy-visibility.ts'
import { responseLeaf, subtreeContainsCanary } from './tenancy-context-swap.ts'

const STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
const ID_SUFFIXES: readonly string[] = ['id', 'uid', 'uuid']
const normKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')
const singular = (s: string): string =>
  s.endsWith('ies') ? `${s.slice(0, -3)}y` : s.endsWith('s') && !s.endsWith('ss') ? s.slice(0, -1) : s
const pathSegments = (raw: string): string[] => (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)

/** Normalized created-id keys for a create on `pathTemplate`, or null when the template does not end in a static collection. */
function createdIdKeys(pathTemplate: string): ReadonlySet<string> | null {
  const last = pathSegments(pathTemplate).at(-1)
  if (!last || !STATIC_SEGMENT_RE.test(last)) return null
  const stems = new Set([normKey(last), normKey(singular(last))])
  return new Set([...ID_SUFFIXES, ...[...stems].flatMap(stem => ID_SUFFIXES.map(sfx => stem + sfx))])
}

/** The single created-object id of a non-echoing victim create that the probe addresses by exact path segment, else null. */
export function createdObjectIdForProbe(
  anchorFact: FactExchange, probe: OracleExchangeLike, probeFact: FactExchange, victimCanary: string,
): string | null {
  if (anchorFact.isReadOperation || anchorFact.semanticOutcome !== 'ok' || anchorFact.hasTypedDenialError) return null
  if (!isHttp2xx(anchorFact.status) || !requestContainsLiteral(anchorFact, victimCanary) || ambiguousTarget(probe.path)) return null
  const root = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!root || typeof root !== 'object' || Array.isArray(root) || subtreeContainsCanary(root, victimCanary)) return null
  const keys = createdIdKeys(anchorFact.pathTemplate)
  if (!keys) return null
  const probeSegs = new Set(pathSegments(probe.path))
  const bound = new Set<string>()
  for (const [k, v] of Object.entries(root as Record<string, unknown>)) {
    if (!keys.has(normKey(k))) continue
    const id = typeof v === 'string' ? v : typeof v === 'number' && Number.isSafeInteger(v) ? String(v) : null
    if (!id || PUBLIC_TENANTS.has(id.toLowerCase()) || !probeSegs.has(id)) continue
    if (targetsExactObject(probe, id, probeFact, true)) bound.add(id)
  }
  return bound.size === 1 ? [...bound][0]! : null
}
