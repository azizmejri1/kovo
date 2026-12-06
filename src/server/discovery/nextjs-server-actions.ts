/**
 * C7-B: deterministic Next.js Server Action reference extractor for Phase-0 client chunks.
 *
 * Next.js App Router Server Actions are invoked as `POST <pageRoute>` with a `Next-Action: <id>`
 * header, where `<id>` (40 hex, or 42 with a Next 15 type prefix) only exists in the client
 * bundle: `createServerReference("<id>", callServer, void 0, findSourceMapURL, "<exportName>")`
 * (often minified as `(0, n.createServerReference)(...)`). White-box WB-1 sees the `"use server"`
 * export names; this extractor pairs each live action id with its export name and host page so
 * workers can match the two and actually exercise the action.
 *
 * Structural, bounded scan only: `indexOf` on the marker + a small quote/bracket-aware argument
 * tokenizer (no dynamic RegExp, no AST parse of multi-MB bundles on the main thread).
 */
import { lstatSync, readdirSync, realpathSync } from 'node:fs'
import { basename, join } from 'node:path'
import type { Store } from '../store.ts'
import { readBoundedText } from './bounded-read.ts'
import { DISCOVERY_PARSE_CEILINGS, NEXT_ACTIONS_PER_CHUNK_MAX, NEXT_ACTIONS_PER_ORIGIN_MAX } from '../run-safety-budgets.ts'
import { matchAppToOrigins, sharedNameTokens } from '../core/url/app-origin-match.ts'
import { actionEntryNames, exportNameFromGetter, localBindingBefore, serverReferenceCallSites } from './next-action-export-names.ts'

const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/
const MAX_ARG_SCAN_CHARS = 2_000
const MAX_ARGS = 8
/** Minified bindings (`a`, `n`, `eR`) are not export names; only trust longer binding names. */
const MIN_BINDING_NAME_LEN = 4

/** Physical per-chunk / per-origin action ceilings live in `run-safety-budgets.ts` (re-exported for existing importers). */
export const MAX_NEXT_ACTIONS_PER_CHUNK = NEXT_ACTIONS_PER_CHUNK_MAX
export const MAX_NEXT_ACTIONS_PER_ORIGIN = NEXT_ACTIONS_PER_ORIGIN_MAX

export interface NextServerActionRef {
  /** Live `Next-Action` header value. */
  actionId: string
  /** `"use server"` export name when the chunk carries it (Next 14.1+/15 trailing argument or a non-minified binding). */
  exportName?: string
}

const APP_CHUNK_MARKER = '/_next/static/chunks/app/'
/** App Router page entry chunk file: `page.js`, `page-<hash>.js`, or `page.<hash>.js`. */
const PAGE_CHUNK_FILE_RE = /^page(?:[-.][A-Za-z0-9_-]{1,64})?\.m?js$/
const STATIC_ROUTE_SEG_RE = /^[A-Za-z0-9._~-]{1,128}$/
const DYNAMIC_ROUTE_SEG_RE = /^\[{1,2}(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_-]{0,63})\]{1,2}$/

function decodeSegment(seg: string): string | undefined {
  try { return decodeURIComponent(seg) } catch { return undefined }
}

/**
 * C9-A: infer the App Router page route from a client chunk URL path.
 * `/_next/static/chunks/app/page-<h>.js` -> `/`; `.../app/checkout/page-<h>.js` -> `/checkout`;
 * `.../app/(dashboard)/referrals/page-<h>.js` -> `/referrals` (route groups stripped);
 * `.../app/orders/[id]/page-<h>.js` -> `/orders/:id`. A path prefix before `/_next/` (basePath) is kept.
 * Returns `undefined` for shared/layout/vendor chunks, private folders, parallel slots, and intercepting routes.
 */
export function inferAppRouterPageRoute(chunkPath: string | undefined): string | undefined {
  if (typeof chunkPath !== 'string') return undefined
  let path = chunkPath.trim().split(/[?#]/, 1)[0] ?? ''
  if (/^https?:\/\//i.test(path)) { try { path = new URL(path).pathname } catch { return undefined } }
  const at = path.indexOf(APP_CHUNK_MARKER)
  if (at < 0) return undefined
  const prefix = path.slice(0, at).replace(/\/+$/, '')
  const parts = path.slice(at + APP_CHUNK_MARKER.length).split('/')
  const file = parts.pop()
  if (!file || !PAGE_CHUNK_FILE_RE.test(file)) return undefined
  const segs: string[] = []
  for (const raw of parts) {
    const seg = decodeSegment(raw)
    if (!seg) return undefined
    if (seg.startsWith('(') && seg.endsWith(')')) {
      if (seg.startsWith('(.')) return undefined // intercepting route: not an addressable page
      continue // route group: no URL segment
    }
    if (seg.startsWith('@') || seg.startsWith('_')) return undefined // parallel slot / private folder
    const dyn = DYNAMIC_ROUTE_SEG_RE.exec(seg)
    if (dyn) { segs.push(`:${dyn[1]}`); continue }
    if (!STATIC_ROUTE_SEG_RE.test(seg)) return undefined
    segs.push(seg)
  }
  const route = `/${segs.join('/')}`
  return prefix && prefix.startsWith('/') && !prefix.startsWith('//') ? (route === '/' ? prefix : `${prefix}${route}`) : route
}

/** True for an App Router page entry chunk (carries that page's Server Action references). */
export function isAppRouterPageChunkPath(chunkPath: string): boolean {
  return inferAppRouterPageRoute(chunkPath) !== undefined
}

const NEXT_CLIENT_CHUNK_MARKER = '/_next/static/chunks/'
const NEXT_CLIENT_CHUNK_FILE_RE = /\.m?js$/i

/**
 * C21 Unlock-1: a same-origin Next.js build client chunk (`[<basePath>]/_next/static/chunks/**.js`). Any of them may
 * carry `createServerReference` calls (split chunks hold the actions of client modules shared across pages), so they
 * ride the Next.js action-chunk lane: queued up to the build-wide chunk-URL ceiling instead of the generic JS queue.
 */
export function isNextClientChunkPath(chunkPath: string): boolean {
  const path = chunkPath.split(/[?#]/, 1)[0] ?? ''
  return path.includes(NEXT_CLIENT_CHUNK_MARKER) && !path.includes('//') && NEXT_CLIENT_CHUNK_FILE_RE.test(path)
}

/**
 * Queue ceiling for Next.js client chunks: a build's chunk set is enumerated by its runtime / manifests, so the
 * registered per-body chunk-URL ceiling ({@link DISCOVERY_PARSE_CEILINGS}.nextChunkMapUrlsPerBody) also bounds the
 * per-origin union (strings only; the per-origin request budget bounds what is actually fetched).
 */
export const NEXT_CLIENT_CHUNK_QUEUE_CEILING = DISCOVERY_PARSE_CEILINGS.nextChunkMapUrlsPerBody

/**
 * C9-A: bounded JS-chunk queue insert that fetches App Router page chunks before generic
 * vendor/shared chunks. Page chunks go ahead of every unprocessed (index >= `cursor`) non-page
 * chunk (FIFO among page chunks); when the queue is full a page chunk evicts the last unprocessed
 * non-page chunk. Returns false when the chunk was not queued. C21: Next.js client chunks may grow the
 * queue past `maxQueue` up to {@link NEXT_CLIENT_CHUNK_QUEUE_CEILING} (generic chunks keep `maxQueue`).
 */
export function enqueuePrioritizedJsChunk(queue: string[], chunkPath: string, cursor: number, maxQueue: number): boolean {
  const cap = isNextClientChunkPath(chunkPath) ? Math.max(maxQueue, NEXT_CLIENT_CHUNK_QUEUE_CEILING) : maxQueue
  if (!isAppRouterPageChunkPath(chunkPath)) {
    if (queue.length >= cap) return false
    queue.push(chunkPath)
    return true
  }
  const start = Math.max(0, Math.min(cursor, queue.length))
  if (queue.length >= cap) {
    let evict = -1
    for (let i = queue.length - 1; i >= start; i -= 1) if (!isAppRouterPageChunkPath(queue[i]!)) { evict = i; break }
    if (evict < 0) return false
    queue.splice(evict, 1)
  }
  let at = start
  while (at < queue.length && isAppRouterPageChunkPath(queue[at]!)) at += 1
  queue.splice(at, 0, chunkPath)
  return true
}

/** Resolve a dynamic chunk route against the concrete HTML page that loaded it when they agree. */
function resolvePageRoute(chunkRoute: string | undefined, htmlPageRoute: string | undefined): string | undefined {
  if (!chunkRoute) return htmlPageRoute
  if (!chunkRoute.includes('/:') || !htmlPageRoute) return chunkRoute
  const t = chunkRoute.split('/'), h = htmlPageRoute.split(/[?#]/, 1)[0]!.split('/')
  return t.length === h.length && t.every((seg, i) => seg.startsWith(':') ? Boolean(h[i]) : seg === h[i]) ? htmlPageRoute : chunkRoute
}

/**
 * C10-A: high-value first-party App Router pages fetched per Next.js origin before the JS pass. Authenticated dashboards
 * spread their Server Actions over dozens of pages; the per-origin request budget (`shouldStop`) is the physical guard.
 */
export const MAX_NEXT_PAGE_SEEDS_PER_ORIGIN = 48
const MAX_PAGE_WALK_ENTRIES = 8_000, MAX_PAGE_WALK_DEPTH = 14, MAX_PAGE_FILE_BYTES = 96_000, MAX_REPO_PAGE_SEEDS = 400
const PAGE_WALK_SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', '.next', 'dist', 'build', 'out', 'coverage', 'vendor', '.turbo', '.vercel', '.cache'])
const APP_PAGE_FILE_RE = /^page\.(?:tsx|ts|jsx|js|mdx)$/
const NEXT_CONFIG_FILES: readonly string[] = ['next.config.js', 'next.config.mjs', 'next.config.ts', 'next.config.cjs']
const NEXT_BASE_PATH_RE = /basePath\s{0,4}:\s{0,4}['"`](\/[A-Za-z0-9._~/-]{0,96})['"`]/
/** Generic stems of pages that commonly host state-changing Server Actions / forms (no app or customer names). */
const HIGH_VALUE_PAGE_STEMS: ReadonlySet<string> = new Set([
  'checkout', 'billing', 'subscription', 'subscriptions', 'plans', 'plan', 'pricing', 'upgrade', 'payment', 'payments', 'cart', 'orders',
  'referrals', 'referral', 'invite', 'invites', 'invitations', 'settings', 'account', 'profile', 'security', 'team', 'teams', 'members',
  'organization', 'workspace', 'admin', 'credits', 'wallet', 'keys', 'tokens', 'integrations', 'webhooks', 'onboarding', 'redeem',
])

/** One statically routable App Router page discovered in the mounted repo (`app/<route>/page.tsx`). */
export interface AppRouterPageSeed {
  readonly appName: string
  readonly route: string
  readonly score: number
  readonly basePath?: string
}

const routeStemScore = (route: string): number =>
  route.split('/').some(seg => seg.split('-').some(t => HIGH_VALUE_PAGE_STEMS.has(t.toLowerCase()))) ? 5 : 0

/** Score a page source by structural Server Action / form signals (bounded `includes`; no parsing). */
function pageSourceScore(src: string): number {
  let score = 0
  if (src.includes("'use server'") || src.includes('"use server"')) score += 8
  if (src.includes("/actions'") || src.includes('/actions"') || src.includes("/actions.ts'") || src.includes('/actions.ts"')) score += 6
  if (src.includes('<form')) score += 4
  if (src.includes('action={') || src.includes('useActionState') || src.includes('useFormState')) score += 4
  return score
}

/**
 * Map `app/...` directory segments to a URL route template: dynamic `[param]` / `[...param]` segments are preserved as
 * `:param` (materialized later from authenticated URLs / persona ids); `undefined` for private, parallel, intercepting,
 * or optional catch-all (`[[...param]]`) pages.
 */
function appRouteTemplate(dirSegs: readonly string[]): string | undefined {
  const out: string[] = []
  for (const seg of dirSegs) {
    if (seg.startsWith('(') && seg.endsWith(')')) { if (seg.startsWith('(.')) return undefined; continue }
    if (seg.startsWith('@') || seg.startsWith('_') || seg.startsWith('[[')) return undefined
    const dyn = DYNAMIC_ROUTE_SEG_RE.exec(seg)
    if (dyn) { out.push(`:${dyn[1]}`); continue }
    if (!STATIC_ROUTE_SEG_RE.test(seg)) return undefined
    out.push(seg)
  }
  return `/${out.join('/')}`
}

/** Structural id source for {@link materializeAppRouterRoute} (mirrors the persona object ledger entry shape). */
export interface RouteParamIdSource {
  readonly fieldName: string
  readonly entityKind: string
  readonly resourceId: string
}

const isRouteParamSeg = (seg: string): boolean => seg.startsWith(':') || (seg.startsWith('[') && seg.endsWith(']'))
const routeParamName = (seg: string): string => seg.replace(/^:/, '').replace(/^\[+(?:\.\.\.)?/, '').replace(/\]+$/, '')
const idStem = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '').replace(/(?:id|ids|slug|key)$/, '')
const pathSegs = (raw: string): string[] => {
  let path = raw.trim()
  // An unparseable absolute URL yields no segments, so its params stay unbound (fail-closed: never a guessed id).
  if (/^https?:\/\//i.test(path)) { if (!URL.canParse(path)) return []; path = new URL(path).pathname }
  return (path.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
}

/** Query keys naming an entity id (`environmentId`, `team_id`, `orgSlug`): the stem before the id suffix names the entity. */
const ID_QUERY_KEY_RE = /^([A-Za-z][A-Za-z0-9]{1,63}?)(?:[_-](?:id|slug)|Id|ID|Slug)$/

/**
 * Id sources carried by concrete authenticated URLs' query strings (`/onboarding?environmentId=<id>` redirect targets,
 * page links): each id-shaped key binds `:param` templates whose stem matches (`:environmentId` <- `environmentId`).
 */
export function routeParamIdsFromUrls(urls: readonly string[]): RouteParamIdSource[] {
  const out: RouteParamIdSource[] = []
  for (const raw of urls) {
    const q = raw.indexOf('?')
    if (q < 0) continue
    for (const [key, value] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0])) {
      const entity = ID_QUERY_KEY_RE.exec(key)?.[1]
      if (entity && STATIC_ROUTE_SEG_RE.test(value) && !out.some(e => e.fieldName === key && e.resourceId === value))
        out.push({ fieldName: key, entityKind: entity, resourceId: value })
    }
  }
  return out
}

/**
 * Id sources from observed JSON collection listings (`/api/v1/environments` -> its first record id): the collection's
 * last static segment is the entity kind (`environments` binds `:environmentId` by stem prefix).
 */
export function routeParamIdsFromCollections(idsByCollection: ReadonlyMap<string, readonly string[]>): RouteParamIdSource[] {
  const out: RouteParamIdSource[] = []
  for (const [template, ids] of idsByCollection) {
    const entity = pathSegs(template).filter(seg => !isRouteParamSeg(seg) && STATIC_ROUTE_SEG_RE.test(seg)).pop()
    const id = ids.find(v => STATIC_ROUTE_SEG_RE.test(v))
    if (entity && id) out.push({ fieldName: 'id', entityKind: entity, resourceId: id })
  }
  return out
}

/**
 * Materialize a parameterized App Router route template (`/:envId/settings`, `/[envId]/settings`) into a concrete
 * URL. Each param binds positionally from a concrete authenticated URL (redirect target, final URL, or page link)
 * that shares the template's static segments up to that param; otherwise from an id source whose field name or
 * entity kind shares the param's stem (`envId` <- `environmentId` / entity `environment`). Returns `undefined` when
 * any param stays unbound (never guesses an id). Templates without params are returned unchanged.
 */
export function materializeAppRouterRoute(
  template: string, sources: { readonly concreteUrls?: readonly string[]; readonly ids?: readonly RouteParamIdSource[] },
): string | undefined {
  const tSegs = pathSegs(template)
  if (!tSegs.some(isRouteParamSeg)) return template.split(/[?#]/, 1)[0] || '/'
  const bound = new Map<number, string>()
  for (const url of sources.concreteUrls ?? []) {
    const cSegs = pathSegs(url)
    for (let i = 0; i < tSegs.length && i < cSegs.length; i += 1) {
      const t = tSegs[i]!, c = cSegs[i]!
      if (!isRouteParamSeg(t)) { if (t !== c) break; continue }
      if (!bound.has(i) && STATIC_ROUTE_SEG_RE.test(c)) bound.set(i, c)
    }
  }
  const out: string[] = []
  for (let i = 0; i < tSegs.length; i += 1) {
    const t = tSegs[i]!
    if (!isRouteParamSeg(t)) { out.push(t); continue }
    let value = bound.get(i)
    if (!value) {
      const stem = idStem(routeParamName(t))
      const hit = stem.length >= 2 ? (sources.ids ?? []).find(e => {
        const f = idStem(e.fieldName), k = idStem(e.entityKind)
        return f === stem || k === stem || (stem.length >= 3 && (k.startsWith(stem) || f.startsWith(stem)))
      }) : undefined
      value = hit?.resourceId
    }
    if (!value) return undefined
    out.push(encodeURIComponent(value))
  }
  return `/${out.join('/')}`
}

function nextConfigBasePath(appRootAbs: string): string | undefined {
  for (const name of NEXT_CONFIG_FILES) {
    const src = readBoundedText(join(appRootAbs, name), MAX_PAGE_FILE_BYTES)
    const bp = src ? NEXT_BASE_PATH_RE.exec(src)?.[1]?.replace(/\/+$/, '') : undefined
    if (bp && bp.length > 1) return bp
  }
  return undefined
}

/**
 * C10-A: bounded walk of the mounted repo(s) for App Router pages (`[src/]app/<route>/page.{tsx,ts,jsx,js,mdx}`),
 * scored by Server Action / form signals and high-value route stems. Dynamic segments stay `:param` templates;
 * route groups are stripped; the owning app's `next.config.*` `basePath` is attached. Never follows symlinks.
 */
export function discoverAppRouterPageSeeds(repoDir: string | undefined): AppRouterPageSeed[] {
  if (!repoDir) return []
  let root: string
  try { root = realpathSync(repoDir) } catch { return [] }
  const seeds: AppRouterPageSeed[] = [], basePaths = new Map<string, string | undefined>()
  const stack: Array<{ abs: string; segs: string[] }> = [{ abs: root, segs: [] }]
  let entries = 0
  while (stack.length > 0 && entries < MAX_PAGE_WALK_ENTRIES && seeds.length < MAX_REPO_PAGE_SEEDS) {
    const dir = stack.pop()!
    let names: string[]
    try { names = readdirSync(dir.abs).sort() } catch { continue }
    for (const name of names) {
      if ((entries += 1) > MAX_PAGE_WALK_ENTRIES) break
      const abs = join(dir.abs, name)
      const st = lstatSync(abs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (!PAGE_WALK_SKIP_DIRS.has(name) && dir.segs.length < MAX_PAGE_WALK_DEPTH) stack.push({ abs, segs: [...dir.segs, name] })
        continue
      }
      const appIdx = dir.segs.lastIndexOf('app')
      if (!APP_PAGE_FILE_RE.test(name) || appIdx < 0) continue
      const route = appRouteTemplate(dir.segs.slice(appIdx + 1))
      if (!route || route === '/') continue
      const ownerSegs = dir.segs.slice(0, appIdx), rootSegs = ownerSegs[ownerSegs.length - 1] === 'src' ? ownerSegs.slice(0, -1) : ownerSegs
      const appRootRel = rootSegs.join('/')
      if (!basePaths.has(appRootRel)) basePaths.set(appRootRel, nextConfigBasePath(join(root, ...rootSegs)))
      const bp = basePaths.get(appRootRel)
      const score = 1 + routeStemScore(route) + pageSourceScore(readBoundedText(abs, MAX_PAGE_FILE_BYTES) ?? '')
      seeds.push({ appName: rootSegs[rootSegs.length - 1] ?? basename(root), route, score, ...(bp ? { basePath: bp } : {}) })
    }
  }
  return seeds
}

const withPrefix = (prefix: string | undefined, route: string): string =>
  !prefix || route === prefix || route.startsWith(`${prefix}/`) ? route : `${prefix}${route === '/' ? '' : route}`

/** Live basePath from the root page's Next.js script URLs (`/<base>/_next/static/...`), when present. */
function liveNextPrefix(origin: string, scripts: readonly string[]): string | undefined {
  for (const raw of scripts) {
    let path = raw
    if (raw.startsWith('http://') || raw.startsWith('https://')) {
      try { const u = new URL(raw); if (u.origin.toLowerCase() !== origin.toLowerCase()) continue; path = u.pathname } catch { continue }
    }
    const at = path.indexOf('/_next/')
    if (at < 0) continue
    const prefix = path.slice(0, at).replace(/\/+$/, '')
    return prefix.startsWith('/') && !prefix.startsWith('//') && prefix.length > 1 ? prefix : undefined
  }
  return undefined
}

const isNextScript = (s: string): boolean => s.includes('/_next/')

/**
 * C10-A: choose up to {@link MAX_NEXT_PAGE_SEEDS_PER_ORIGIN} first-party page routes to fetch on a Next.js origin before the
 * JS pass, so each page's App Router client chunk (and its route-specific Server Actions) is queued with its exact
 * `pageRoute`. Candidates: repo App Router pages bound to this origin through the shared name-token matcher (an app that
 * binds elsewhere is skipped; an unbindable app stays eligible at lower priority) plus same-origin HTML `<a href>` links.
 * Returns `[]` for non-Next.js origins.
 */
export function selectNextPageSeeds(input: {
  readonly origin: string; readonly origins: readonly string[]; readonly scripts: readonly string[]; readonly links: readonly string[]
  readonly repoSeeds?: readonly AppRouterPageSeed[]; readonly max?: number
  /** Concrete authenticated URLs (redirect targets / final URLs) that materialize `:param` page templates. */
  readonly concreteUrls?: readonly string[]
  /** Routes already visited (excluded from the selection). */
  readonly exclude?: ReadonlySet<string>
  /** Discovered seed / persona object ids that bind multi-param `:param` templates by field / entity stem. */
  readonly ids?: readonly RouteParamIdSource[]
}): string[] {
  if (!input.scripts.some(isNextScript)) return []
  const origin = input.origin.trim().toLowerCase(), livePrefix = liveNextPrefix(origin, input.scripts)
  const scored = new Map<string, number>()
  const add = (route: string, score: number): void => {
    const clean = route.split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
    if (!clean.startsWith('/') || clean.startsWith('//') || clean === livePrefix || clean.includes('/_next/') || clean.includes('.')) return
    if (input.exclude?.has(clean)) return
    scored.set(clean, Math.max(scored.get(clean) ?? -Infinity, score))
  }
  const repoSeeds = input.repoSeeds ?? []
  const appNames = [...new Set(repoSeeds.map(s => s.appName))]
  const sharedTokens = sharedNameTokens(appNames)
  const appBinding = new Map(appNames.map(name => {
    const m = appNames.length > 1 && input.origins.length > 1 ? matchAppToOrigins({ name, allowedOrigins: input.origins, sharedTokens }) : null
    return [name, m ? (m.origins.includes(origin) ? 2 : -1) : 0] as const
  }))
  const concreteUrls = [...(input.concreteUrls ?? []), ...input.links]
  for (const seed of repoSeeds) {
    const bind = appBinding.get(seed.appName) ?? 0
    if (bind < 0) continue
    const route = materializeAppRouterRoute(seed.route, { concreteUrls, ...(input.ids ? { ids: input.ids } : {}) })
    if (route) add(withPrefix(seed.basePath ?? livePrefix, route), seed.score + bind)
  }
  for (const raw of input.links) {
    let path = raw
    if (raw.startsWith('http://') || raw.startsWith('https://')) {
      try { const u = new URL(raw); if (u.origin.toLowerCase() !== origin) continue; path = u.pathname } catch { continue }
    }
    add(path, 1 + routeStemScore(path))
  }
  return [...scored].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([route]) => route).slice(0, Math.max(0, input.max ?? MAX_NEXT_PAGE_SEEDS_PER_ORIGIN))
}

const CHUNK_LITERAL_RE = /["'`]((?:\/?_next\/)?static\/chunks\/[A-Za-z0-9_.~%@()[\]\/-]{1,240}\.m?js)\\?["'`]/g
const WEBPACK_CHUNK_TEMPLATE_MARKER = '"static/chunks/"'
const CHUNK_MAP_ENTRY_RE = /(?:^|[{,])\s*(?:"([^"\\]{1,128})"|(\d{1,12}))\s*:\s*"([^"\\]{1,128})"/g
const HEX_HASH_RE = /^[0-9a-f]{6,64}$/i
const chunkIdentity = (origin: string, chunkPath: string): string => `${origin}${chunkPath.split(/[?#]/, 1)[0]}`
const {
  nextChunkMapUrlsPerBody: chunkUrlCeiling, nextChunkTemplateWindowChars: chunkTemplateWindow,
  nextChunkMapLiteralEntries: chunkMapEntryCeiling, nextChunkTemplateSepLookbehindChars: chunkSepLookbehind,
} = DISCOVERY_PARSE_CEILINGS

/** Structured truncation sink (`category`, `cap`, `observed` lower bound) — Phase-0 `noteTruncation`. */
export type ChunkMapTruncationSink = (category: string, cap: number, observed: number) => void

/** One chunk id->value object literal; `clipped` = entries seen past the registered per-literal ceiling (reported). */
function parseChunkMapLiteral(text: string): { readonly map: Map<string, string>; readonly clipped: number } {
  const map = new Map<string, string>()
  let clipped = 0
  CHUNK_MAP_ENTRY_RE.lastIndex = 0
  for (let m = CHUNK_MAP_ENTRY_RE.exec(text); m; m = CHUNK_MAP_ENTRY_RE.exec(text)) {
    const id = m[1] ?? m[2]!
    if (map.size < chunkMapEntryCeiling || map.has(id)) map.set(id, m[3]!)
    else clipped += 1
  }
  return { map, clipped }
}

/**
 * C20: every client chunk URL a Next.js runtime or build manifest can load, so Server Action references in lazily
 * loaded route chunks are not missed. Harvests (1) `static/chunks/*.js` literals (`__BUILD_MANIFEST`, turbopack chunk
 * lists, app-build manifests) and (2) the webpack runtime chunk-URL template `"static/chunks/"+(names[e]||e)+"."+hashes[e]+".js"`,
 * reconstructing one URL per chunk id from its id->hash (and optional id->name) object literals. Same-origin
 * `/_next/static/chunks/...` paths only; pure and bounded by {@link DISCOVERY_PARSE_CEILINGS}. Every ceiling hit is
 * reported to `onTruncate` (`next_chunk_map_urls` / `next_chunk_template_window` / `next_chunk_map_literal_entries`)
 * instead of being dropped silently.
 */
export function extractNextChunkMapUrls(code: string, onTruncate?: ChunkMapTruncationSink): string[] {
  if (!code || !code.includes('static/chunks/')) return []
  const out = new Set<string>()
  let full = false, oversizedTemplates = 0, widestTemplate = 0, widestLiteral = 0
  const add = (raw: string): void => {
    if (raw.includes('//') || raw.includes('..')) return
    const url = `/_next/${raw.replace(/^\/?(?:_next\/)?/, '')}`
    if (out.size < chunkUrlCeiling) out.add(url)
    else if (!out.has(url)) full = true
  }
  CHUNK_LITERAL_RE.lastIndex = 0
  for (let m = CHUNK_LITERAL_RE.exec(code); m && !full; m = CHUNK_LITERAL_RE.exec(code)) add(m[1]!)
  const marker = WEBPACK_CHUNK_TEMPLATE_MARKER
  for (let at = code.indexOf(marker); at >= 0 && !full; at = code.indexOf(marker, at + 1)) {
    const end = code.indexOf('".js"', at)
    if (end < 0) continue
    if (end - at > chunkTemplateWindow) { oversizedTemplates += 1; widestTemplate = Math.max(widestTemplate, end - at); continue }
    const tmpl = code.slice(at + marker.length, end)
    const maps: Array<{ map: Map<string, string>; sep: string }> = []
    for (let i = tmpl.indexOf('{'); i >= 0; i = tmpl.indexOf('{', i + 1)) {
      const close = tmpl.indexOf('}', i)
      if (close < 0) break
      const { map, clipped } = parseChunkMapLiteral(tmpl.slice(i, close + 1))
      if (clipped > 0) widestLiteral = Math.max(widestLiteral, map.size + clipped)
      const sepWindow = tmpl.slice(Math.max(0, i - chunkSepLookbehind), i)
      if (map.size > 0) maps.push({ map, sep: /"([.-])"\s*\+\s*\(?\s*$/.exec(sepWindow)?.[1] ?? '.' })
      i = close
    }
    const hashes = [...maps].reverse().find(e => [...e.map.values()].every(v => HEX_HASH_RE.test(v)))
    if (!hashes) continue
    const names = maps.find(e => e !== hashes)?.map
    for (const [id, hash] of hashes.map) {
      const name = names?.get(id) ?? id
      if (/^[A-Za-z0-9_.~@()[\]\/-]{1,200}$/.test(name)) add(`static/chunks/${name}${hashes.sep}${hash}.js`)
    }
  }
  if (full) onTruncate?.('next_chunk_map_urls', chunkUrlCeiling, chunkUrlCeiling + 1)
  if (oversizedTemplates > 0) onTruncate?.('next_chunk_template_window', chunkTemplateWindow, widestTemplate)
  if (widestLiteral > 0) onTruncate?.('next_chunk_map_literal_entries', chunkMapEntryCeiling, widestLiteral)
  return [...out]
}

export interface NextServerActionHint extends NextServerActionRef {
  origin: string
  /** Page route whose client chunk referenced the action (invoke as `POST <pageRoute>` + `Next-Action`). */
  pageRoute?: string
  headerHint: 'Next-Action'
}

/** Split the top-level arguments of the call whose `(` is at `open`; bounded by chars and arg count. */
function readCallArgs(code: string, open: number): string[] | null {
  const args: string[] = []
  const end = Math.min(code.length, open + 1 + MAX_ARG_SCAN_CHARS)
  let depth = 0, quote = '', start = open + 1
  for (let i = open + 1; i < end; i += 1) {
    const c = code[i]!
    if (quote) {
      if (c === '\\') i += 1
      else if (c === quote) quote = ''
      continue
    }
    if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) {
        if (c !== ')') return null
        args.push(code.slice(start, i).trim())
        return args
      }
      depth -= 1
    } else if (c === ',' && depth === 0) {
      args.push(code.slice(start, i).trim())
      start = i + 1
      if (args.length >= MAX_ARGS) return args
    }
  }
  return null
}

/** Value of a plain single/double-quoted string literal argument (no escapes or template parts). */
function stringLiteralValue(arg: string | undefined): string | undefined {
  if (!arg || arg.length < 2) return undefined
  const q = arg[0]
  if ((q !== '"' && q !== "'") || arg[arg.length - 1] !== q) return undefined
  const inner = arg.slice(1, -1)
  return inner.includes('\\') || inner.includes(q) ? undefined : inner
}

/**
 * Export name of one reference: the trailing name literal (Next 14.1+/15), else the same module's bundler export
 * getter for the minified binding (`n.d(t,{updateFoo:()=>s})`), else a non-minified binding name.
 */
function exportNameAt(code: string, markerIdx: number, args: readonly string[]): string | undefined {
  const trailing = args.slice(1).map(stringLiteralValue).filter((v): v is string => v !== undefined && JS_IDENT_RE.test(v))
  if (trailing.length > 0) return trailing[trailing.length - 1]
  const binding = localBindingBefore(code, markerIdx)
  if (!binding) return undefined
  return exportNameFromGetter(code, binding, markerIdx) ?? (binding.length >= MIN_BINDING_NAME_LEN ? binding : undefined)
}

/** Extract `(actionId, exportName?)` pairs from one JS chunk; deduped by action id, first export name wins. */
export function extractNextServerActionRefs(code: string, max = MAX_NEXT_ACTIONS_PER_CHUNK): NextServerActionRef[] {
  const byId = new Map<string, NextServerActionRef>()
  if (typeof code !== 'string' || code.length === 0) return []
  const annotated = code.includes('__next_internal_action_entry_do_not_use__') ? actionEntryNames(code) : undefined
  // Direct `(0,r.createServerReference)(` calls and aliased factory calls (`o(` after `o=r.createServerReference`).
  for (const { markerIdx: idx, open } of serverReferenceCallSites(code)) {
    if (byId.size >= max) break
    const args = readCallArgs(code, open)
    const actionId = stringLiteralValue(args?.[0])?.toLowerCase()
    if (!args || !actionId || !ACTION_ID_RE.test(actionId)) continue
    const exportName = annotated?.get(actionId) ?? exportNameAt(code, idx, args)
    const prev = byId.get(actionId)
    if (!prev) byId.set(actionId, { actionId, ...(exportName ? { exportName } : {}) })
    else if (!prev.exportName && exportName) prev.exportName = exportName
  }
  return [...byId.values()]
}

/**
 * Per-run accumulator: merges extractor refs with ids the sandboxed JS harvester already found,
 * keyed by `(origin, actionId)`, and persists one bounded `next_server_actions` fact per origin.
 */
export class NextServerActionLedger {
  private readonly byOrigin = new Map<string, Map<string, NextServerActionHint>>()
  /** `(origin, actionId)` keys whose `pageRoute` came from an App Router page chunk path (authoritative). */
  private readonly chunkRouted = new Set<string>()
  private dropped = 0

  /**
   * Record a chunk's actions; returns that chunk's hints for endpoint/param recording.
   * `pageRoute` is inferred from an App Router page chunk path (`chunkPath`) first; the discovered HTML
   * page (`pageRoute`) is only the fallback for shared/layout chunks.
   */
  add(input: { origin: string; pageRoute?: string; chunkPath?: string; code: string; harvestedIds?: readonly (string | undefined)[] }): NextServerActionHint[] {
    const chunkRoute = inferAppRouterPageRoute(input.chunkPath)
    const pageRoute = resolvePageRoute(chunkRoute, input.pageRoute)
    const refs = extractNextServerActionRefs(input.code)
    for (const raw of input.harvestedIds ?? []) {
      const id = raw?.trim().toLowerCase()
      if (id && ACTION_ID_RE.test(id) && !refs.some(r => r.actionId === id)) refs.push({ actionId: id })
    }
    const bucket = this.byOrigin.get(input.origin) ?? new Map<string, NextServerActionHint>()
    this.byOrigin.set(input.origin, bucket)
    const out: NextServerActionHint[] = []
    const chunkKey = input.chunkPath ? chunkIdentity(input.origin, input.chunkPath) : undefined
    const chunkIds = chunkKey ? (this.chunkActionIds.get(chunkKey) ?? new Set<string>()) : undefined
    if (chunkKey && chunkIds) this.chunkActionIds.set(chunkKey, chunkIds)
    for (const ref of refs.slice(0, MAX_NEXT_ACTIONS_PER_CHUNK)) {
      const hint: NextServerActionHint = { origin: input.origin, ...ref, ...(pageRoute ? { pageRoute } : {}), headerHint: 'Next-Action' }
      const prev = bucket.get(ref.actionId), routedKey = `${input.origin}|${ref.actionId}`
      if (prev) {
        if (!prev.exportName && hint.exportName) prev.exportName = hint.exportName
        if (hint.pageRoute && (!prev.pageRoute || (chunkRoute && !this.chunkRouted.has(routedKey)))) prev.pageRoute = hint.pageRoute
      } else if (bucket.size < MAX_NEXT_ACTIONS_PER_ORIGIN) bucket.set(ref.actionId, hint)
      else { this.dropped += 1; continue }
      if (chunkRoute) this.chunkRouted.add(routedKey)
      chunkIds?.add(ref.actionId)
      out.push(bucket.get(ref.actionId)!)
    }
    return out
  }

  /** In-stream pairing counters (`autorize.harvest.next_actions_paired`: hints bound to a live page route). */
  private readonly harvestCounters = new Map<string, number>()
  private readonly ingestedChunks = new Set<string>()

  /**
   * In-stream chunk pairing: a `/_next/static/chunks/*.js` body observed while the browser rendered `pageRoute` binds
   * its `(actionId, exportName)` refs to that live page (an App Router page chunk path still wins). Non-client chunks,
   * empty bodies, unparsable URLs and repeat `(chunk, page)` pairs are ignored.
   */
  ingestChunkBody(chunkUrl: string, jsBody: string, pageRoute: string | undefined): NextServerActionHint[] {
    let url: URL
    try { url = new URL(chunkUrl) } catch { return [] }
    if (!isNextClientChunkPath(url.pathname) || typeof jsBody !== 'string' || jsBody.length === 0) return []
    const page = pageRoute?.split(/[?#]/, 1)[0] || undefined
    const key = `${url.origin}${url.pathname}|${page ?? ''}`
    if (this.ingestedChunks.has(key)) return []
    this.ingestedChunks.add(key)
    const out = this.add({ origin: url.origin, chunkPath: url.pathname, code: jsBody, ...(page ? { pageRoute: page } : {}) })
    const paired = out.filter(hint => hint.pageRoute).length
    if (paired > 0) this.bumpHarvest('autorize.harvest.next_actions_paired', paired)
    return out
  }

  /** `origin + chunk pathname` -> action ids that chunk carried (every chunk body this ledger parsed, any lane). */
  private readonly chunkActionIds = new Map<string, Set<string>>()
  /** A page referenced an already-parsed chunk: bind its unrouted actions to that page (no re-fetch); `undefined` = unseen. */
  pairSeenChunk(chunkUrl: string, pageRoute: string): NextServerActionHint[] | undefined {
    let url: URL
    try { url = new URL(chunkUrl) } catch { return undefined }
    const ids = this.chunkActionIds.get(chunkIdentity(url.origin, url.pathname))
    if (!ids) return undefined
    const bucket = this.byOrigin.get(url.origin), page = pageRoute.split(/[?#]/, 1)[0] || undefined, out: NextServerActionHint[] = []
    for (const id of ids) {
      const hint = bucket?.get(id)
      if (hint && page && !hint.pageRoute) { hint.pageRoute = page; out.push(hint) }
    }
    if (out.length > 0) this.bumpHarvest('autorize.harvest.next_actions_paired', out.length)
    return out
  }

  private bumpHarvest(counter: string, by: number): void {
    this.harvestCounters.set(counter, (this.harvestCounters.get(counter) ?? 0) + by)
  }

  harvestCounts(): Record<string, number> { return Object.fromEntries(this.harvestCounters) }

  hints(): NextServerActionHint[] { return [...this.byOrigin.values()].flatMap(bucket => [...bucket.values()]) }

  /** Per-run memo of the repo App Router page walk (one bounded walk per `reposDir`, shared by every origin). */
  private readonly repoPageSeeds = new Map<string, AppRouterPageSeed[]>()
  private pageSeedsVisited = 0
  /** Concrete App Router page routes visited / landed per origin: browser-crawl frontier seeds. */
  private readonly pageRoutesByOrigin = new Map<string, Set<string>>()

  /** Concrete (param-free) App Router page routes this ledger visited or landed on for `origin`, in visit order. */
  crawlSeedRoutes(origin: string): string[] { return [...(this.pageRoutesByOrigin.get(origin) ?? [])] }

  private notePageRoute(origin: string, raw: string): void {
    const route = raw.split(/[?#]/, 1)[0]!.replace(/\/+$/, '') || '/'
    if (!route.startsWith('/') || route.startsWith('//') || route.includes(':') || route.includes('[')) return
    const routes = this.pageRoutesByOrigin.get(origin) ?? new Set<string>()
    this.pageRoutesByOrigin.set(origin, routes)
    routes.add(route)
  }

  /**
   * C10-A: on a Next.js origin, visit the selected high-value page routes (see {@link selectNextPageSeeds}) through the
   * caller's budgeted fetch so their page chunks enter the JS queue with the exact `pageRoute` before the JS pass runs.
   * Sequential and stop-aware; returns the number of pages visited.
   */
  /** Repo App Router page templates (walked once per repo dir, cached). */
  appRouterPageSeeds(reposDir: string | undefined): readonly AppRouterPageSeed[] {
    const key = reposDir ?? ''
    if (!this.repoPageSeeds.has(key)) this.repoPageSeeds.set(key, discoverAppRouterPageSeeds(reposDir))
    return this.repoPageSeeds.get(key)!
  }

  async visitPageSeeds(input: {
    readonly origin: string; readonly origins: readonly string[]; readonly reposDir?: string
    readonly scripts: readonly string[]; readonly links: readonly string[]
    /** Visit one route; may return concrete authenticated URLs it landed on (redirect targets / final URL). */
    readonly visit: (route: string) => Promise<readonly string[] | void>; readonly shouldStop: () => boolean
    /**
     * Seed / persona object ids forwarded to {@link materializeAppRouterRoute} for multi-param page templates. A
     * function is re-read every pass (ids harvested while earlier seeds were visited bind later templates).
     */
    readonly ids?: readonly RouteParamIdSource[] | (() => readonly RouteParamIdSource[])
    /**
     * Concrete URLs the caller already landed on (e.g. the root document's flight canonical path after an unseen
     * authenticated redirect): they materialize `:param` templates and are never re-selected as seeds.
     */
    readonly concreteUrls?: readonly string[]
    /** Page templates observed live (App Router page chunk paths) that the repo walk may not carry (black-box). */
    readonly extraSeeds?: readonly AppRouterPageSeed[]
  }): Promise<number> {
    if (!input.scripts.some(isNextScript)) return 0
    const repoSeeds = [...this.appRouterPageSeeds(input.reposDir), ...(input.extraSeeds ?? [])], max = MAX_NEXT_PAGE_SEEDS_PER_ORIGIN
    // Routes an earlier pass on this origin already visited are never re-selected (a post-harvest pass only adds pages).
    const priorRoutes = this.pageRoutesByOrigin.get(input.origin) ?? new Set<string>()
    const visitedRoutes = new Set<string>(), excluded = new Set<string>(priorRoutes), concreteUrls: string[] = []
    for (const url of input.concreteUrls ?? []) {
      const landed = url.split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
      if (!landed || concreteUrls.includes(url)) continue
      concreteUrls.push(url)
      excluded.add(landed)
    }
    const visit = async (route: string): Promise<number> => {
      visitedRoutes.add(route)
      excluded.add(route)
      this.notePageRoute(input.origin, route)
      let added = 0
      for (const url of (await input.visit(route)) ?? []) {
        if (!url || concreteUrls.includes(url)) continue
        this.notePageRoute(input.origin, url)
        concreteUrls.push(url)
        added += 1
        // A landed URL (redirect target / final URL) was already fetched by this visit: never re-select it as a seed.
        const landed = url.split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
        if (landed) excluded.add(landed)
      }
      return added
    }
    // Each pass visits what is concrete now; `:param` templates materialize from authenticated URLs learned by earlier
    // passes (e.g. `/` -> `/<tenant>/<scope>/...`), so passes repeat while new URLs arrive and page budget remains.
    // Query-string ids of landed / linked URLs first (this session's tenant scope), then the caller's harvested ids.
    const idsNow = (): RouteParamIdSource[] => [
      ...routeParamIdsFromUrls([...concreteUrls, ...input.links]),
      ...((typeof input.ids === 'function' ? input.ids() : input.ids) ?? []),
    ]
    let rootProbed = false
    while (visitedRoutes.size < max && !input.shouldStop()) {
      const ids = idsNow()
      const routes = selectNextPageSeeds({ ...input, repoSeeds, concreteUrls, exclude: excluded, ids, max: max - visitedRoutes.size })
      let learned = 0
      for (const route of routes) {
        if (input.shouldStop()) break
        learned += await visit(route)
      }
      // Ids harvested from the bodies just visited (caller's `ids` re-read) bind nested templates: another pass.
      if (learned > 0 || input.shouldStop() || idsNow().length > ids.length) continue
      // Nothing concrete learned yet while `:param` page templates stay unbound: the authenticated landing page's
      // redirect target is the canonical source of the session's tenant/scope ids (visited once, then re-select).
      const unbound = repoSeeds.some(seed => !materializeAppRouterRoute(seed.route, {
        concreteUrls: [...concreteUrls, ...input.links], ids: idsNow(),
      }))
      const root = liveNextPrefix(input.origin.trim().toLowerCase(), input.scripts) ?? '/'
      if (rootProbed || !unbound || excluded.has(root)) break
      rootProbed = true
      if ((await visit(root)) === 0 && idsNow().length <= ids.length) break
    }
    this.pageSeedsVisited += visitedRoutes.size
    return visitedRoutes.size
  }

  /** Persist one structured fact per origin (worker briefs / planner snapshot); no-op without a run + assignment row. */
  flush(storage: Pick<Store, 'run' | 'worker' | 'addFact' | 'event'>, runId: string, assignmentId: string | undefined): number {
    const all = this.hints()
    if (all.length === 0) return 0
    storage.event(runId, 'phase0.next_server_actions', `Phase-0 extracted ${all.length} Next.js Server Action reference(s) from client chunks.`, {
      actions: all.length, named: all.filter(h => h.exportName).length, withPageRoute: all.filter(h => h.pageRoute).length, dropped: this.dropped,
      pageSeedsVisited: this.pageSeedsVisited, distinctPageRoutes: new Set(all.map(h => h.pageRoute).filter(Boolean)).size,
      harvest: this.harvestCounts(),
    })
    const runRow = storage.run(runId)
    const assignmentRow = assignmentId ? storage.worker(assignmentId) : undefined
    if (!runRow || !assignmentRow) return 0
    let facts = 0
    for (const [origin, bucket] of this.byOrigin) {
      const hints = [...bucket.values()]
      if (hints.length === 0) continue
      const lines = hints.slice(0, 12).map(h => [`POST ${h.pageRoute ?? '<host page>'}`, `Next-Action: ${h.actionId}`, h.exportName ? `-> ${h.exportName}` : ''].filter(Boolean).join(' '))
      try {
        storage.addFact(runRow, assignmentRow, {
          kind: 'note',
          origin,
          summary: `Next.js Server Actions on ${origin} (invoke via the page route + Next-Action header): ${lines.join('; ')}${hints.length > 12 ? `; +${hints.length - 12} more` : ''}`,
          // Every ledger hint (already bounded by MAX_NEXT_ACTIONS_PER_ORIGIN; overflow counted as `dropped`).
          data: { subkind: 'next_server_actions', origin, actions: hints },
          sourceOrigins: [origin],
        })
        facts += 1
      } catch (err) {
        storage.event(runId, 'phase0.next_server_actions_fact_failed', `Could not persist Next.js Server Action fact for ${origin}.`, {
          origin, error: (err instanceof Error ? err.message : String(err)).slice(0, 240),
        })
      }
    }
    return facts
  }
}
