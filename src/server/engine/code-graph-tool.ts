/**
 * V10 Phase 3e — bounded, deterministic, zero-shell `code_graph` query tool for white-box Option 7 agents.
 *
 * One structured call answers what otherwise costs 15–30 `repo_bash` grep turns:
 *   - `definitions` (`symbol`, optional `language`) · `callers` (`symbol`) · `route_handler` (`routeHint`)
 *   - `middleware_chain` (`file`, `symbol`) · `stats`
 *
 * Scoping: a `CodeGraphToolSession` is created per run (inside `createV9LiveOracleHandlers`) and bound to that run's
 * jailed repo root; the agent can never choose the root. The `CodeGraphPort` index is built lazily on the first query,
 * cached for the rest of the run, and released by `dispose()` (no module-level state, so nothing leaks across runs).
 * Output is cursor-paged (`offset` -> `{ offset, nextOffset, total }`) at `CODE_GRAPH_MAX_RESULTS` rows per page and
 * capped at the session's `toolResultBytes` (default `CODE_GRAPH_MAX_OUTPUT_BYTES`) of JSON; a byte-capped page reports
 * `truncated / totalBytes / shownBytes` and its `nextOffset` resumes at the first held-back row. Every path returned
 * is a repo-relative POSIX path inside the root (anything else is dropped and counted in `droppedUnsafePaths`).
 */
import { realpathSync, statSync } from 'node:fs'
import { isAbsolute, posix, relative, sep } from 'node:path'
import { createPolyglotCodeGraph, type CodeGraphOptions, type CodeGraphPort, type CodeLanguage } from '../discovery/graph/code-graph-port.ts'
import { fitPagedToolResult, resolveToolResultBytes, type ToolResultByteTruncation } from './source-tools.ts'

const CODE_GRAPH_ACTIONS = ['definitions', 'callers', 'route_handler', 'middleware_chain', 'stats'] as const
const CODE_LANGUAGES: readonly CodeLanguage[] = ['typescript', 'python', 'ruby', 'go', 'php', 'java']
const CODE_GRAPH_MAX_RESULTS = 25
const CODE_GRAPH_DEFAULT_RESULTS = 10
const CODE_GRAPH_MAX_OUTPUT_BYTES = 16 * 1024
const MAX_SYMBOL_CHARS = 200
const MAX_HINT_CHARS = 300
const MAX_FIELD_CHARS = 300
const SYMBOL_RE = /^[\w$.#@:\\/!?=-]+$/
const CONTROL_RE = /[\u0000-\u001f\u007f]/

export type CodeGraphQueryAction = typeof CODE_GRAPH_ACTIONS[number]

/** Raw (untrusted, model-supplied) arguments; every field is validated before it reaches the index. */
export interface CodeGraphToolArgs {
  readonly action?: unknown
  readonly symbol?: unknown
  readonly language?: unknown
  readonly routeHint?: unknown
  readonly file?: unknown
  readonly maxResults?: unknown
  /** 0-based index of the first row to return (pass the previous page's `nextOffset`). */
  readonly offset?: unknown
}

export interface CodeGraphToolAction extends CodeGraphToolArgs {
  readonly tool: 'code_graph'
  readonly callId?: string
}

export interface CodeGraphToolOutcome {
  readonly ok: boolean
  readonly tool: 'code_graph'
  readonly wireSent: false
  readonly action?: CodeGraphQueryAction
  readonly errorCode?: string
  readonly message?: string
  readonly results?: readonly Record<string, unknown>[]
  /** Safe rows the index returned (queried with an `offset + maxResults + 1` probe) before the count / byte caps were applied. */
  readonly total?: number
  readonly offset?: number
  /** Cursor for the next page (`offset` of the first row not shown), or `null` when every row was shown. */
  readonly nextOffset?: number | null
  /** Byte-cap metadata: present when trailing rows were held back to fit the session's `toolResultBytes`. */
  readonly truncated?: true
  readonly totalBytes?: number
  readonly shownBytes?: number
  readonly resultCap?: number
  readonly truncatedResults?: boolean
  readonly droppedUnsafePaths?: number
  readonly stats?: Record<string, unknown>
  /** The index hit a file/byte/record cap, so absence of a row is not proof of absence in the repo. */
  readonly indexTruncated?: boolean
}

export interface CodeGraphToolSession {
  /** Run one bounded query; never throws for bad args, a missing root, or a disposed session (fail-closed outcome). */
  query(args: CodeGraphToolArgs): CodeGraphToolOutcome
  /** Release the cached index; later queries fail closed with `CODE_GRAPH_DISPOSED`. Idempotent. */
  dispose(): void
  readonly disposed: boolean
  /** Whether a built index is currently held in memory. */
  readonly cached: boolean
}

export interface CodeGraphToolSessionOptions {
  readonly repoRoot?: string | null
  readonly graphOptions?: Pick<CodeGraphOptions, 'external' | 'maxFiles' | 'maxFileBytes' | 'maxTotalBytes'>
  /** Index builder seam (defaults to the built-in polyglot provider). */
  readonly build?: (root: string, opts: CodeGraphOptions) => CodeGraphPort
  /** Serialized result byte budget (C22-W1 passes `contextBudget.toolResultBytes`); default `CODE_GRAPH_MAX_OUTPUT_BYTES`. */
  readonly toolResultBytes?: number
}

type Validated =
  | {
    ok: true; action: CodeGraphQueryAction; symbol: string; language?: CodeLanguage; routeHint: string; file: string; limit: number
    offset: number
  }
  | { ok: false; message: string }

const fail = (errorCode: string, message: string, action?: CodeGraphQueryAction): CodeGraphToolOutcome =>
  ({ ok: false, tool: 'code_graph', wireSent: false, ...(action ? { action } : {}), errorCode, message })

function str(v: unknown, max: number): string | undefined {
  if (typeof v !== 'string') return undefined
  const t = v.trim()
  return t.length > 0 && t.length <= max && !CONTROL_RE.test(t) ? t : undefined
}

/** Repo-relative POSIX path inside the root, or `null` for absolute-outside, `..`-escaping, empty, or NUL-bearing paths. */
function toRepoRel(root: string, p: unknown): string | null {
  if (typeof p !== 'string' || p.length === 0 || CONTROL_RE.test(p)) return null
  const raw = isAbsolute(p) ? relative(root, p).split(sep).join('/') : p.replace(/\\/g, '/')
  const rel = posix.normalize(raw).replace(/^\.\//, '')
  if (!rel || rel === '.' || rel === '..' || rel.startsWith('../') || posix.isAbsolute(rel) || /^[A-Za-z]:/.test(rel)) return null
  return rel
}

function validate(args: CodeGraphToolArgs): Validated {
  const action = CODE_GRAPH_ACTIONS.find(a => a === args.action)
  if (!action) return { ok: false, message: `code_graph \`action\` must be one of: ${CODE_GRAPH_ACTIONS.join(', ')}.` }
  let limit = CODE_GRAPH_DEFAULT_RESULTS
  if (args.maxResults !== undefined) {
    if (typeof args.maxResults !== 'number' || !Number.isFinite(args.maxResults)) return { ok: false, message: '`maxResults` must be a finite number.' }
    limit = Math.max(1, Math.min(CODE_GRAPH_MAX_RESULTS, Math.floor(args.maxResults)))
  }
  let offset = 0
  if (args.offset !== undefined) {
    if (typeof args.offset !== 'number' || !Number.isFinite(args.offset) || args.offset < 0) {
      return { ok: false, message: '`offset` must be a non-negative number (pass the previous `nextOffset`).' }
    }
    offset = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(args.offset))
  }
  let language: CodeLanguage | undefined
  if (args.language !== undefined) {
    language = CODE_LANGUAGES.find(l => l === args.language)
    if (!language) return { ok: false, message: `\`language\` must be one of: ${CODE_LANGUAGES.join(', ')}.` }
  }
  const symbol = str(args.symbol, MAX_SYMBOL_CHARS) ?? ''
  const needsSymbol = action === 'definitions' || action === 'callers' || action === 'middleware_chain'
  if (needsSymbol && !SYMBOL_RE.test(symbol)) {
    return { ok: false, message: `code_graph ${action} requires a \`symbol\` identifier (<= ${MAX_SYMBOL_CHARS} chars, no whitespace).` }
  }
  const routeHint = str(args.routeHint, MAX_HINT_CHARS) ?? ''
  if (action === 'route_handler' && !routeHint) {
    return { ok: false, message: 'code_graph route_handler requires `routeHint` (e.g. `GET /users/42`, `/trpc/a.b`, or `Ctrl@action`).' }
  }
  let file = ''
  if (action === 'middleware_chain') {
    const rawFile = str(args.file, MAX_HINT_CHARS)
    const rel = rawFile && !isAbsolute(rawFile) ? toRepoRel('', rawFile) : null
    if (!rel) return { ok: false, message: 'code_graph middleware_chain requires a repo-relative `file` inside the repo root.' }
    file = rel
  }
  return { ok: true, action, symbol, ...(language ? { language } : {}), routeHint, file, limit, offset }
}

const clipField = (v: unknown): unknown => (typeof v === 'string' && v.length > MAX_FIELD_CHARS ? `${v.slice(0, MAX_FIELD_CHARS)}…` : v)

/** Sanitize one row: clip strings/arrays and re-root every path field; returns `null` when a path escapes the root. */
function sanitizeRow(root: string, row: object): Record<string, unknown> | null {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(row)) {
    if (v === undefined) continue
    if (k === 'file' || k === 'handlerFile') {
      const rel = toRepoRel(root, v)
      if (!rel) return null
      out[k] = rel
    } else out[k] = Array.isArray(v) ? v.slice(0, CODE_GRAPH_MAX_RESULTS).map(clipField) : clipField(v)
  }
  return out
}

function runQuery(port: CodeGraphPort, root: string, q: Extract<Validated, { ok: true }>, maxBytes: number): CodeGraphToolOutcome {
  const base = { ok: true, tool: 'code_graph', wireSent: false, action: q.action } as const
  const rawStats = port.stats()
  const stats = { filesIndexed: rawStats.filesIndexed, symbolsIndexed: rawStats.symbolsIndexed, languages: [...rawStats.languages],
    truncated: rawStats.truncated, ...(rawStats.adapterErrors !== undefined ? { adapterErrors: rawStats.adapterErrors } : {}) }
  if (q.action === 'stats') return { ...base, stats }
  // Ask the index for one row beyond the page so `total` / `nextOffset` stay truthful without unbounded work.
  const probe = q.offset + q.limit + 1
  const rows: readonly object[] = q.action === 'definitions' ? port.findDefinitions(q.symbol, { limit: probe, ...(q.language ? { language: q.language } : {}) })
    : q.action === 'callers' ? port.findCallers(q.symbol, { limit: probe })
      : q.action === 'route_handler' ? port.resolveRouteHandler(q.routeHint)
        : port.traceMiddlewareChain(q.file, q.symbol)
  let dropped = 0
  const safe: Record<string, unknown>[] = []
  for (const row of rows) {
    const s = sanitizeRow(root, row)
    if (s) safe.push(s); else dropped += 1
  }
  const outcome = (results: readonly Record<string, unknown>[], meta?: ToolResultByteTruncation): CodeGraphToolOutcome => {
    const next = q.offset + results.length
    const more = next < safe.length
    return { ...base, results, total: safe.length, offset: q.offset, nextOffset: more ? next : null, resultCap: q.limit,
      truncatedResults: more, ...meta, ...(dropped > 0 ? { droppedUnsafePaths: dropped } : {}), indexTruncated: stats.truncated }
  }
  return fitPagedToolResult(safe.slice(q.offset, q.offset + q.limit), maxBytes, outcome).result
}

/** Run-scoped `code_graph` session bound to one repo root; the index is built lazily and cached until `dispose()`. */
export function createCodeGraphToolSession(opts: CodeGraphToolSessionOptions = {}): CodeGraphToolSession {
  const requested = typeof opts.repoRoot === 'string' ? opts.repoRoot.trim() : ''
  const build = opts.build ?? createPolyglotCodeGraph
  const maxBytes = resolveToolResultBytes(opts.toolResultBytes, CODE_GRAPH_MAX_OUTPUT_BYTES)
  let port: CodeGraphPort | null = null
  let root: string | null = null
  let disposed = false

  const resolveRoot = (): string | null => {
    if (root) return root
    if (!requested || !isAbsolute(requested)) return null
    try {
      const real = realpathSync(requested)
      if (!statSync(real).isDirectory()) return null
      root = real
    } catch { return null }
    return root
  }

  return {
    get disposed() { return disposed },
    get cached() { return port !== null },
    dispose() { port = null; root = null; disposed = true },
    query(args) {
      if (disposed) return fail('CODE_GRAPH_DISPOSED', 'code_graph session was released at the end of its run.')
      const q = validate(args ?? {})
      if (!q.ok) return fail('INVALID_TOOL_ARGS', q.message)
      const dir = resolveRoot()
      if (!dir) {
        return fail('REPO_ROOT_UNAVAILABLE', 'code_graph requires a white-box run with a synced repo root; use http_send against approved origins.', q.action)
      }
      try {
        port ??= build(dir, { ...(opts.graphOptions ?? {}) })
        return runQuery(port, dir, q, maxBytes)
      } catch (err) {
        const name = err instanceof Error ? err.name : 'Error'
        return fail('CODE_GRAPH_ERROR', `code_graph index query failed (${name}); fall back to grep_source/read_source.`, q.action)
      }
    },
  }
}
