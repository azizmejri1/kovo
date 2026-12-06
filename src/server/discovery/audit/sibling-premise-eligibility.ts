/**
 * Structural sibling-premise eligibility and route-template slot matching (pure: no word lists, no app identifiers).
 *
 * 1. `routerSiblingPremiseEligible` mirrors the kernel's structural acceptance rules for a per-round router-dir
 *    sibling guard (`scope: 'sibling'`, `tenant_resource_admin`): a non-read probe, an admin-or-higher required role,
 *    and on EVERY replayed probe a non-self templated path subject with enough entropy (>= 3 chars carrying a digit,
 *    or >= 16 chars). An ineligible sibling guard can never bind, so it must not shadow the operation's own premise.
 * 2. `slotResolvedRouteKey` binds a concrete REST operation key (non-digit slug / channel segments are not folded to
 *    `:id`) onto the ONE most specific extracted route template whose `:param` / `{param}` / `<param>` / `[param]`
 *    slots fill those segments. An exact (shape-equal) route always wins; ties at the best specificity fail closed.
 */
import { ROLE_RANK } from './policy-model-extractor.ts'

/** Read operations (REST read verbs, GraphQL queries): never bind a sibling inference. */
export const READ_OPERATION_KEY_RE = /^(?:GET|HEAD|OPTIONS)\s|#gql:query:/i
/** One templated route path segment (single-segment parameter; catch-all `[...x]` never fills one slot). */
const PARAM_SEG_RE = /^(?::\w+|\{[^}/]+\}|<[^>/]+>|\[(?!\.\.\.)[^\]/]+\])$/
const REST_KEY_RE = /^([A-Za-z]+) (\/[^\s#?]*)$/
const MIN_SUBJECT_CHARS = 3
const UNDIGITED_SUBJECT_CHARS = 16

export interface SiblingProbeShape {
  /** Decoded route template of the replayed probe (`/api/teams/:id/members`). */
  readonly pathTemplate: string
  /** Concrete wire path of the replayed probe (query / fragment allowed). */
  readonly concretePath: string
}

const segs = (p: string): string[] => (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
const norm = (s: string): string => s.trim().toLowerCase()
/** Parameter-name-agnostic shape of a REST route template (`/a/{x}` and `/a/:y` are one route). */
const shapeOf = (route: string): string =>
  route
    .trim()
    .split('/')
    .map(s => (PARAM_SEG_RE.test(s) ? ':' : s))
    .join('/')
const atLeastAdmin = (role: string): boolean => {
  const r = ROLE_RANK.indexOf(norm(role))
  return r >= 0 && r <= ROLE_RANK.indexOf('admin')
}
/** The kernel's non-self lattice subject entropy floor (a 1–2 char or low-entropy id never binds). */
const subjectHasEntropy = (subject: string, actor: string): boolean =>
  subject.length >= MIN_SUBJECT_CHARS &&
  subject !== actor &&
  (/\d/.test(subject) || subject.length >= UNDIGITED_SUBJECT_CHARS)

/** Last templated, non-self subject segment of one probe (index >= 1), mirroring the per-round router binding. */
function probeSubject(probe: SiblingProbeShape, actor: string): string | undefined {
  const q = segs(probe.pathTemplate)
  const c = segs(probe.concretePath)
  if (q.length !== c.length) return undefined
  const i = q.findLastIndex((seg, k) => /^[:{]/.test(seg) && norm(c[k]!) !== actor)
  return i < 1 ? undefined : norm(c[i]!)
}

/**
 * True only when a router-dir sibling guard can satisfy the kernel's structural sibling-premise rules on every
 * replayed probe; otherwise it must not suppress the operation's own (declared / extracted) role premise.
 */
export function routerSiblingPremiseEligible(args: {
  readonly operationKey: string
  readonly requiredRole: string
  readonly actorSubject: string | undefined
  readonly probes: readonly SiblingProbeShape[]
}): boolean {
  const actor = norm(args.actorSubject ?? '')
  if (READ_OPERATION_KEY_RE.test(args.operationKey) || !atLeastAdmin(args.requiredRole))
    return false
  if (actor.length < MIN_SUBJECT_CHARS || args.probes.length === 0) return false
  return args.probes.every(p => {
    const subject = probeSubject(p, actor)
    return subject !== undefined && subjectHasEntropy(subject, actor)
  })
}

/** Literal-segment specificity of `template` when its slots fill the concrete REST `key`, else `-1`. */
export function routeSlotSpecificity(template: string, key: string): number {
  const t = REST_KEY_RE.exec(template.trim())
  const k = REST_KEY_RE.exec(key.trim())
  if (!t || !k || t[1]!.toUpperCase() !== k[1]!.toUpperCase()) return -1
  const ts = segs(t[2]!)
  const ks = segs(k[2]!)
  if (ts.length !== ks.length) return -1
  let literal = 0
  for (let i = 0; i < ts.length; i += 1) {
    if (PARAM_SEG_RE.test(ts[i]!)) continue
    if (ts[i] !== ks[i]) return -1
    literal += 1
  }
  return literal
}

/**
 * Route template a concrete REST key binds to: `key` itself when any extracted route matches it exactly (`exact`),
 * else the unique most specific slot-matching template, else `key` (no match, or an ambiguous tie: fail closed).
 */
export function slotResolvedRouteKey(
  key: string,
  routes: Iterable<string>,
  exact: (route: string) => boolean,
): string {
  if (!REST_KEY_RE.test(key.trim())) return key
  let best = -1
  const top = new Map<string, string>()
  for (const route of routes) {
    if (exact(route)) return key
    const score = routeSlotSpecificity(route, key)
    if (score < 0 || score < best) continue
    if (score > best) top.clear()
    best = score
    top.set(shapeOf(route), route.trim())
  }
  return top.size === 1 ? [...top.values()][0]! : key
}
