/**
 * Generic app / service -> live origin name-token matcher (pure; zero `src/server/*` imports beyond `core`).
 * Shared by the v9 white-box auditor / planner / pipeline and by Phase-0 program-graph service binding and Next.js
 * page seeding, so every layer binds a repo or app to the same in-scope origin from the same evidence: config-declared
 * hostnames, `basePath`s served by an origin's live routes, subdomain token overlap, front-door apex names, and an app
 * token as an origin's first live path segment. Zero hardcoded app or domain names; no I/O.
 */
import { normalizePathTemplate } from './path-shape.ts'

const lowerCmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

const IGNORED_HOST_TOKENS: ReadonlySet<string> = new Set(['www', 'com', 'net', 'org', 'io'])
/** Generic name tokens of a public front-door app (served at the apex / `www` host rather than a named subdomain). */
export const FRONT_DOOR_TOKENS: ReadonlySet<string> = new Set(['landing', 'marketing', 'web', 'www', 'site', 'website', 'homepage', 'home', 'frontend'])
/** Minimum per-app origin evidence (an exact / stem subdomain token, a front-door apex match, or a config / basePath hit). */
const MIN_APP_BINDING_SCORE = 2

export function splitTokens(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of raw.toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) cur += ch
    else if (cur) { out.push(cur); cur = '' }
  }
  if (cur) out.push(cur)
  return out
}

function isSubsequence(short: string, long: string): boolean {
  let j = 0
  for (let i = 0; i < long.length && j < short.length; i += 1) if (long[i] === short[j]) j += 1
  return j === short.length
}

/** Score one repo token against one host token: exact (3), prefix stem (2), same-initial abbreviation (1). */
export function tokenPairScore(a: string, b: string): number {
  if (a === b) return a.length >= 3 ? 3 : /\d/.test(a) ? 1 : 0
  const [short, long] = a.length <= b.length ? [a, b] : [b, a]
  if (short.length >= 4 && long.startsWith(short)) return 2
  if (short.length >= 3 && short[0] === long[0] && long.length <= short.length * 3 && isSubsequence(short, long)) return 1
  return 0
}

export interface HostShape { readonly origin: string; readonly host: string; readonly subTokens: readonly string[]; readonly domainLabel?: string; readonly matchable: boolean }

export function hostShape(origin: string): HostShape | null {
  let host: string
  try { host = new URL(origin).hostname.toLowerCase() } catch { return null }
  const isIp = host.split('.').every(p => p.length > 0 && [...p].every(ch => ch >= '0' && ch <= '9')) || host.includes(':')
  const labels = host.split('.').filter(Boolean)
  if (isIp || labels.length < 2) return { origin, host, subTokens: [], matchable: false }
  const subTokens = labels.slice(0, -2).flatMap(splitTokens).filter(t => !IGNORED_HOST_TOKENS.has(t))
  return { origin, host, subTokens, domainLabel: labels[labels.length - 2], matchable: true }
}

/** Route path with every param segment (`:id`, `{id}`, `<id>`, `[id]`, `*`) collapsed so static and live templates compare equal. */
export function canonicalRoutePath(raw: string): string {
  return normalizePathTemplate(raw).split('/').map(seg => {
    const s = seg.trim()
    const isParam = s.startsWith(':') || s === '*' || (s.length > 2 && ((s[0] === '{' && s.endsWith('}')) || (s[0] === '<' && s.endsWith('>')) || (s[0] === '[' && s.endsWith(']'))))
    return isParam ? ':p' : s.toLowerCase()
  }).join('/')
}

/**
 * Name tokens shared by >= 2 and >= half of >= 3 peer names — org / product prefixes such as `<org>-api`, `<org>-web`
 * that say nothing about which host serves an app. Callers fall back to the full token list when stripping empties it.
 */
export function sharedNameTokens(names: readonly string[]): Set<string> {
  const distinct = [...new Set(names.map(n => n.toLowerCase()))]
  if (distinct.length < 3) return new Set()
  const counts = new Map<string, number>()
  for (const n of distinct) for (const t of new Set(splitTokens(n))) counts.set(t, (counts.get(t) ?? 0) + 1)
  return new Set([...counts].filter(([, c]) => c >= 2 && c * 2 >= distinct.length).map(([t]) => t))
}

export interface AppOriginMatchInput {
  /** App / repo name (`<org>-<service>`, `apps/<app>` -> `<app>`). */
  readonly name: string
  readonly allowedOrigins: readonly string[]
  /** Tokens to ignore (see {@link sharedNameTokens}). */
  readonly sharedTokens?: ReadonlySet<string>
  /** Hostnames declared by the app's own deploy config (`wrangler.toml` routes, `vercel.json` aliases, ...). */
  readonly hostHints?: readonly string[]
  /** `basePath` values from `next.config.*` / deploy config (`/hub`). */
  readonly basePaths?: readonly string[]
  readonly liveRoutes?: ReadonlyArray<{ readonly origin: string; readonly pathTemplate: string }>
}

export interface AppOriginMatch { readonly origins: readonly string[]; readonly score: number; readonly signals: readonly string[] }

/**
 * Best in-scope origin(s) for one app from generic signals only: config-declared hostnames (10), a `basePath` served
 * by an origin's live routes (6), subdomain token overlap (exact 3 / stem 2 / abbreviation 1 per host token), a
 * front-door name (`landing`, `web`, ...) on the apex / `www` host (2), and an app token as an origin's first live path
 * segment (2). Returns `null` below {@link MIN_APP_BINDING_SCORE} or when every origin ties (no discrimination).
 */
export function matchAppToOrigins(input: AppOriginMatchInput): AppOriginMatch | null {
  const shapes = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))]
    .map(hostShape).filter((sh): sh is HostShape => sh !== null && sh.matchable)
  if (shapes.length === 0) return null
  const full = splitTokens(input.name), stripped = full.filter(t => !(input.sharedTokens?.has(t) ?? false))
  const core = stripped.length > 0 ? stripped : full
  const hostHints = new Set((input.hostHints ?? []).map(h => h.trim().toLowerCase()).filter(Boolean))
  const basePaths = (input.basePaths ?? []).map(b => canonicalRoutePath(b)).filter(b => b.length > 1 && b.startsWith('/'))
  const livePaths = new Map<string, string[]>()
  for (const r of input.liveRoutes ?? []) {
    const o = r.origin.trim().toLowerCase()
    livePaths.set(o, [...(livePaths.get(o) ?? []), canonicalRoutePath(r.pathTemplate)])
  }
  const scored = shapes.map(shape => {
    let score = 0
    const signals: string[] = []
    if (hostHints.has(shape.host)) { score += 10; signals.push(`config-host:${shape.host}`) }
    const paths = livePaths.get(shape.origin) ?? []
    const bp = basePaths.find(b => paths.some(p => p === b || p.startsWith(`${b}/`)))
    if (bp) { score += 6; signals.push(`base-path:${bp}`) }
    if (shape.subTokens.length > 0) {
      let tok = 0
      for (const st of shape.subTokens) tok += Math.max(0, ...core.map(t => tokenPairScore(t, st)))
      if (tok > 0) { score += tok; signals.push(`subdomain:${shape.subTokens.join('-')}`) }
    } else if (core.some(t => FRONT_DOOR_TOKENS.has(t)) || (shape.domainLabel !== undefined && core.every(t => t === shape.domainLabel))) {
      score += 2; signals.push('apex:front-door')
    }
    const seg = core.find(t => t.length >= 3 && paths.some(p => p === `/${t}` || p.startsWith(`/${t}/`)))
    if (seg) { score += 2; signals.push(`path-segment:/${seg}`) }
    return { origin: shape.origin, score, signals }
  }).sort((a, b) => b.score - a.score || lowerCmp(a.origin, b.origin))
  const best = scored[0]!.score
  if (best < MIN_APP_BINDING_SCORE) return null
  const winners = scored.filter(x => x.score === best)
  if (winners.length > 1 && winners.length >= shapes.length) return null
  return { origins: winners.map(w => w.origin), score: best, signals: [...new Set(winners.flatMap(w => w.signals))].slice(0, 6) }
}

/** Structural subset of the program-graph `ServiceOriginMapping` (kept local so this module never imports discovery). */
export interface NamedServiceOriginMapping {
  readonly service: string
  readonly origin?: string
  readonly confidence: string
  readonly evidence: readonly string[]
}

/**
 * C10-A: second-chance binding for program-graph services left `unmapped` by compose / ingress / port evidence.
 * Uses the same generic {@link matchAppToOrigins} name-token matcher as the WB-3 auditor (org prefixes shared by
 * peer services stripped via {@link sharedNameTokens}) and binds only when exactly one in-scope origin wins, so a
 * repo such as `<org>-<service>` reaches `<service>.<domain>` instead of being stranded. Ambiguous ties stay
 * `unmapped` (never misattributed to `origins[0]`). Pure; returns the input array when nothing changes.
 */
export function bindUnmappedServicesByName<T extends NamedServiceOriginMapping>(mappings: readonly T[], origins: readonly string[]): T[] {
  if (origins.length < 2 || !mappings.some(m => m.confidence === 'unmapped' && !m.origin)) return [...mappings]
  const sharedTokens = sharedNameTokens(mappings.map(m => m.service))
  return mappings.map(m => {
    if (m.confidence !== 'unmapped' || m.origin) return m
    const match = matchAppToOrigins({ name: m.service.split('/').pop() ?? m.service, allowedOrigins: origins, sharedTokens })
    const origin = match && match.origins.length === 1 ? origins.find(o => o.trim().toLowerCase() === match.origins[0]) : undefined
    if (!origin) return m
    return { ...m, origin, confidence: 'host', evidence: [`name-token binding (score ${match!.score}): ${match!.signals.join(', ')}`] } as T
  })
}
