/**
 * R3-05 W10: structural created-object id for NON-ECHOING victim setup creates (`tenancy_canary` read mode), e.g.
 * `POST /api/groups {name: <canary>}` -> `{groupId: 8}`. Returns `null` on any doubt:
 *   - the anchor is a 2xx non-read whose request carries the canary and whose stripped plain-object response root
 *     does NOT (echoing responses stay on the innermost-object walk);
 *   - the anchor template ends in a static collection segment (a create, never an update of `/{param}`);
 *   - candidates are ROOT scalars keyed `id|uid|uuid` or `<collection>` + `id|uid|uuid` (segment or singular), so
 *     parent foreign keys and bearer-style `key` fields never qualify;
 *   - a candidate must be an unambiguous probe segment directly after the created collection segment (never a
 *     numeric coincidence with a parent/other-collection segment), and exactly one distinct value may remain.
 * Every later `tenancy_canary` gate still runs on the bound id.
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

const collStem = (seg: string): string => normKey(singular(seg))
/** Normalized created-id keys for a create on `pathTemplate`, or null when the template does not end in a static collection. */
function createdIdKeys(last: string | undefined): ReadonlySet<string> | null {
  if (!last || !STATIC_SEGMENT_RE.test(last)) return null
  const stems = new Set([normKey(last), collStem(last)])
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
  const last = pathSegments(anchorFact.pathTemplate).at(-1), keys = createdIdKeys(last)
  if (!keys) return null
  const stem = collStem(last!), segs = pathSegments(probe.path)
  const bound = new Set<string>()
  for (const [k, v] of Object.entries(root as Record<string, unknown>)) {
    if (!keys.has(normKey(k))) continue
    const id = typeof v === 'string' ? v : typeof v === 'number' && Number.isSafeInteger(v) ? String(v) : null
    if (!id || PUBLIC_TENANTS.has(id.toLowerCase()) || !segs.includes(id)) continue
    if (targetsExactObject(probe, id, probeFact, true)) bound.add(id)
  }
  const [id] = bound
  return bound.size === 1 && segs.some((seg, i) => seg === id && i > 0 && collStem(segs[i - 1]!) === stem) ? id! : null
}
