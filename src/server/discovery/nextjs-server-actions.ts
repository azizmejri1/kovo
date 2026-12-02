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
import { matchAppToOrigins, sharedNameTokens } from '../core/url/app-origin-match.ts'

const MARKER = 'createServerReference'
const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/
/** `name = ` / `name = (0, mod.` / `name = mod.` immediately before the marker (bounded lookbehind slice). */
const BINDING_BEFORE_RE = /([A-Za-z_$][A-Za-z0-9_$]{0,127})\s{0,4}=\s{0,4}(?:\(\s{0,4}0\s{0,4},\s{0,4})?(?:[A-Za-z_$][A-Za-z0-9_$]{0,63}\s{0,4}\.\s{0,4})?$/
const MAX_ARG_SCAN_CHARS = 2_000
const MAX_ARGS = 8
/** Minified bindings (`a`, `n`, `eR`) are not export names; only trust longer binding names. */
const MIN_BINDING_NAME_LEN = 4

export const MAX_NEXT_ACTIONS_PER_CHUNK = 40
export const MAX_NEXT_ACTIONS_PER_ORIGIN = 100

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

/**
 * C9-A: bounded JS-chunk queue insert that fetches App Router page chunks before generic
 * vendor/shared chunks. Page chunks go ahead of every unprocessed (index >= `cursor`) non-page
 * chunk (FIFO among page chunks); when the queue is full a page chunk evicts the last unprocessed
 * non-page chunk. Returns false when the chunk was not queued.
 */
export function enqueuePrioritizedJsChunk(queue: string[], chunkPath: string, cursor: number, maxQueue: number): boolean {
  if (!isAppRouterPageChunkPath(chunkPath)) {
    if (queue.length >= maxQueue) return false
    queue.push(chunkPath)
    return true
  }
  const start = Math.max(0, Math.min(cursor, queue.length))
  if (queue.length >= maxQueue) {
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

/** C10-A: high-value first-party App Router pages fetched per Next.js origin before the JS pass. */
export const MAX_NEXT_PAGE_SEEDS_PER_ORIGIN = 12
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

/** Map `app/...` directory segments to a static URL route; `undefined` for dynamic, private, parallel or intercepting pages. */
function staticAppRoute(dirSegs: readonly string[]): string | undefined {
  const out: string[] = []
  for (const seg of dirSegs) {
    if (seg.startsWith('(') && seg.endsWith(')')) { if (seg.startsWith('(.')) return undefined; continue }
    if (seg.startsWith('@') || seg.startsWith('_') || seg.startsWith('[')) return undefined
    if (!STATIC_ROUTE_SEG_RE.test(seg)) return undefined
    out.push(seg)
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
 * C10-A: bounded walk of the mounted repo(s) for static App Router pages (`[src/]app/<route>/page.{tsx,ts,jsx,js,mdx}`),
 * scored by Server Action / form signals and high-value route stems. Dynamic segments are skipped (no concrete URL);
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
      const route = staticAppRoute(dir.segs.slice(appIdx + 1))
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
}): string[] {
  if (!input.scripts.some(isNextScript)) return []
  const origin = input.origin.trim().toLowerCase(), livePrefix = liveNextPrefix(origin, input.scripts)
  const scored = new Map<string, number>()
  const add = (route: string, score: number): void => {
    const clean = route.split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
    if (!clean.startsWith('/') || clean.startsWith('//') || clean === livePrefix || clean.includes('/_next/') || clean.includes('.')) return
    scored.set(clean, Math.max(scored.get(clean) ?? -Infinity, score))
  }
  const repoSeeds = input.repoSeeds ?? []
  const appNames = [...new Set(repoSeeds.map(s => s.appName))]
  const sharedTokens = sharedNameTokens(appNames)
  const appBinding = new Map(appNames.map(name => {
    const m = appNames.length > 1 && input.origins.length > 1 ? matchAppToOrigins({ name, allowedOrigins: input.origins, sharedTokens }) : null
    return [name, m ? (m.origins.includes(origin) ? 2 : -1) : 0] as const
  }))
  for (const seed of repoSeeds) {
    const bind = appBinding.get(seed.appName) ?? 0
    if (bind < 0) continue
    add(withPrefix(seed.basePath ?? livePrefix, seed.route), seed.score + bind)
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

export interface NextServerActionHint extends NextServerActionRef {
  origin: string
  /** Page route whose client chunk referenced the action (invoke as `POST <pageRoute>` + `Next-Action`). */
  pageRoute?: string
  headerHint: 'Next-Action'
}

function skipWs(code: string, i: number): number {
  while (i < code.length && (code[i] === ' ' || code[i] === '\n' || code[i] === '\t' || code[i] === '\r')) i += 1
  return i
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

function bindingNameBefore(code: string, markerIdx: number): string | undefined {
  const m = BINDING_BEFORE_RE.exec(code.slice(Math.max(0, markerIdx - 160), markerIdx))
  const name = m?.[1]
  return name && name.length >= MIN_BINDING_NAME_LEN ? name : undefined
}

/** Extract `(actionId, exportName?)` pairs from one JS chunk; deduped by action id, first export name wins. */
export function extractNextServerActionRefs(code: string, max = MAX_NEXT_ACTIONS_PER_CHUNK): NextServerActionRef[] {
  const byId = new Map<string, NextServerActionRef>()
  if (typeof code !== 'string' || code.length === 0) return []
  for (let idx = code.indexOf(MARKER); idx >= 0 && byId.size < max; idx = code.indexOf(MARKER, idx + MARKER.length)) {
    let i = skipWs(code, idx + MARKER.length)
    if (code[i] === ')') i = skipWs(code, i + 1)
    if (code[i] !== '(') continue
    const args = readCallArgs(code, i)
    const actionId = stringLiteralValue(args?.[0])?.toLowerCase()
    if (!args || !actionId || !ACTION_ID_RE.test(actionId)) continue
    const trailing = args.slice(1).map(stringLiteralValue).filter((v): v is string => v !== undefined && JS_IDENT_RE.test(v))
    const exportName = trailing[trailing.length - 1] ?? bindingNameBefore(code, idx)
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
    for (const ref of refs.slice(0, MAX_NEXT_ACTIONS_PER_CHUNK)) {
      const hint: NextServerActionHint = { origin: input.origin, ...ref, ...(pageRoute ? { pageRoute } : {}), headerHint: 'Next-Action' }
      const prev = bucket.get(ref.actionId), routedKey = `${input.origin}|${ref.actionId}`
      if (prev) {
        if (!prev.exportName && hint.exportName) prev.exportName = hint.exportName
        if (hint.pageRoute && (!prev.pageRoute || (chunkRoute && !this.chunkRouted.has(routedKey)))) prev.pageRoute = hint.pageRoute
      } else if (bucket.size < MAX_NEXT_ACTIONS_PER_ORIGIN) bucket.set(ref.actionId, hint)
      else { this.dropped += 1; continue }
      if (chunkRoute) this.chunkRouted.add(routedKey)
      out.push(bucket.get(ref.actionId)!)
    }
    return out
  }

  hints(): NextServerActionHint[] { return [...this.byOrigin.values()].flatMap(bucket => [...bucket.values()]) }

  /** Per-run memo of the repo App Router page walk (one bounded walk per `reposDir`, shared by every origin). */
  private readonly repoPageSeeds = new Map<string, AppRouterPageSeed[]>()
  private pageSeedsVisited = 0

  /**
   * C10-A: on a Next.js origin, visit the selected high-value page routes (see {@link selectNextPageSeeds}) through the
   * caller's budgeted fetch so their page chunks enter the JS queue with the exact `pageRoute` before the JS pass runs.
   * Sequential and stop-aware; returns the number of pages visited.
   */
  async visitPageSeeds(input: {
    readonly origin: string; readonly origins: readonly string[]; readonly reposDir?: string
    readonly scripts: readonly string[]; readonly links: readonly string[]
    readonly visit: (route: string) => Promise<void>; readonly shouldStop: () => boolean
  }): Promise<number> {
    if (!input.scripts.some(isNextScript)) return 0
    const key = input.reposDir ?? ''
    if (!this.repoPageSeeds.has(key)) this.repoPageSeeds.set(key, discoverAppRouterPageSeeds(input.reposDir))
    let visited = 0
    for (const route of selectNextPageSeeds({ ...input, repoSeeds: this.repoPageSeeds.get(key)! })) {
      if (input.shouldStop()) break
      await input.visit(route)
      visited += 1
    }
    this.pageSeedsVisited += visited
    return visited
  }

  /** Persist one structured fact per origin (worker briefs / planner snapshot); no-op without a run + assignment row. */
  flush(storage: Pick<Store, 'run' | 'worker' | 'addFact' | 'event'>, runId: string, assignmentId: string | undefined): number {
    const all = this.hints()
    if (all.length === 0) return 0
    storage.event(runId, 'phase0.next_server_actions', `Phase-0 extracted ${all.length} Next.js Server Action reference(s) from client chunks.`, {
      actions: all.length, named: all.filter(h => h.exportName).length, withPageRoute: all.filter(h => h.pageRoute).length, dropped: this.dropped,
      pageSeedsVisited: this.pageSeedsVisited, distinctPageRoutes: new Set(all.map(h => h.pageRoute).filter(Boolean)).size,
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
          data: { subkind: 'next_server_actions', origin, actions: hints.slice(0, 40) },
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
