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
import type { Store } from '../store.ts'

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

  /** Persist one structured fact per origin (worker briefs / planner snapshot); no-op without a run + assignment row. */
  flush(storage: Pick<Store, 'run' | 'worker' | 'addFact' | 'event'>, runId: string, assignmentId: string | undefined): number {
    const all = this.hints()
    if (all.length === 0) return 0
    storage.event(runId, 'phase0.next_server_actions', `Phase-0 extracted ${all.length} Next.js Server Action reference(s) from client chunks.`, {
      actions: all.length, named: all.filter(h => h.exportName).length, withPageRoute: all.filter(h => h.pageRoute).length, dropped: this.dropped,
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
