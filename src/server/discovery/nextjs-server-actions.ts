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
  private dropped = 0

  /** Record a chunk's actions; returns that chunk's hints for endpoint/param recording. */
  add(input: { origin: string; pageRoute?: string; code: string; harvestedIds?: readonly (string | undefined)[] }): NextServerActionHint[] {
    const refs = extractNextServerActionRefs(input.code)
    for (const raw of input.harvestedIds ?? []) {
      const id = raw?.trim().toLowerCase()
      if (id && ACTION_ID_RE.test(id) && !refs.some(r => r.actionId === id)) refs.push({ actionId: id })
    }
    const bucket = this.byOrigin.get(input.origin) ?? new Map<string, NextServerActionHint>()
    this.byOrigin.set(input.origin, bucket)
    const out: NextServerActionHint[] = []
    for (const ref of refs.slice(0, MAX_NEXT_ACTIONS_PER_CHUNK)) {
      const hint: NextServerActionHint = { origin: input.origin, ...ref, ...(input.pageRoute ? { pageRoute: input.pageRoute } : {}), headerHint: 'Next-Action' }
      const prev = bucket.get(ref.actionId)
      if (prev) {
        if (!prev.exportName && hint.exportName) prev.exportName = hint.exportName
        if (!prev.pageRoute && hint.pageRoute) prev.pageRoute = hint.pageRoute
      } else if (bucket.size < MAX_NEXT_ACTIONS_PER_ORIGIN) bucket.set(ref.actionId, hint)
      else { this.dropped += 1; continue }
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
