/**
 * Council 17 Phase 2A — pooled `--network none` brokered TypeScript exploration REPL (`run_sandbox_script`).
 *
 * The model hands us an exploratory snippet (`async function (ctx) { ... }`). We run it inside a warm
 * pooled worker session (the same `--network none --read-only` container backend as `kovo_verify`, so it is
 * `docker-proxy EXEC=0` safe) whose only egress is the `ExploreRpcServer` Unix socket. Every request goes
 * through the host `RequestBroker` with host-injected persona credentials; the container never sees one.
 *
 * Exploration is NOT verification: no oracle runs, no claims are parsed, and nothing touches a
 * `VerdictGate` strike or the verify-script cap. The caller gets back the script's return value, its
 * stdout, and every broker exchange (exact `hostExchangeId`, full worker-redacted response preview), all
 * passed through the session's worker-plane redaction. Each run emits `swarm.repl.scripts_executed` (C17-E4).
 *
 * Helper SDK on `ctx` (every call is a host op on `ExploreRpcServer`; protocol framing is shaped host-side):
 * - `ctx.personas()` -> `[{ handle, roleLabel, tenantRef, privilege }]` (no secrets)
 * - `ctx.world()` -> `{ targetOrigins, origins, personas, exchangeCount, totalObservedExchanges,
 *   scannedObservedExchanges, truncatedObservedExchanges, routes, routesTruncated, recentExchanges }`
 * - `ctx.actions()` -> `{ actions: [{ transport, operationKey, opId, method, path, source, actionId?, exportName?,
 *   page?, paramShape? }], truncated, totalObservedExchanges, scannedObservedExchanges, truncatedObservedExchanges }`
 *   (host catalog of static + live Server Actions / tRPC procedures / GraphQL ops on Turn 1, plus observed ones)
 * - `ctx.nextAction(exportNameOrId, args, opts?)` -> Next.js Server Action POST to its bound page with the
 *   `Next-Action` header (`opts.persona`, `opts.path`); legacy `(persona, path, actionId, args, opts?)` still works
 * - `ctx.ids(persona?)` -> secret-free host-known resource ids + observed tenant headers per persona
 * - `ctx.trpc(persona, procedure, input, opts?)` -> GET `?input=` query, or POST when `opts.mutation`/`opts.method: 'POST'`
 *   (`opts.base` / `opts.superjson` default to the target's resolved tRPC mount and SuperJSON convention)
 * - `ctx.gql(persona, endpoint, query, variables?, opts?)` -> POST JSON `{ query, variables }` (`opts.method: 'GET'` supported)
 * - `ctx.seal(exchangeId, jsonPath)` -> `{ handle, exchangeId, jsonPath }` (sealed `cap:` handle, never the raw value)
 * - `ctx.captured(filter?)` -> `{ templates: [{ captureId, operationKey, method, pathAndQuery, replayHeaders, concreteBody,
 *   diffClass?, exchangeIds }], total, truncated }` (concrete captured wire, cookies / credentials / CSRF stripped;
 *   filter `{ transport, method, pathContains, anomalyOnly, limit }`)
 * - `ctx.replay(captureId, { persona, headers, patch, body }?)` -> exchange (+ `captureId`, `patched` slot paths):
 *   re-sends the captured request host-side as `persona` with fresh credentials, CSRF and observed tenant headers
 * - `ctx.fork(captureId, { asPersona, patch, pathPatch, queryPatch, headerPatch, swapEntityId, unset, method,
 *   pathOverride }?)` -> the same host op (alias of `ctx.replay`) through the universal `forkCapturedRequest`
 *   primitive: path `:id` / dynamic segments, query, JSON (parent-qualified new keys), GraphQL variables, tRPC
 *   SuperJSON and Next.js Flight slots are forked without breaking framing
 * - `ctx.setupVictim({ kind, captureId?, listOp?, createOp?, persona? })` -> `{ ok, entityId, canary, createExchangeId }`
 *   (run `RunEntityFactory` mint as the victim persona; `listOp` / a GET `captureId` -> `{ victimBaselineId, ... }`;
 *   `createOp.body` is an untrusted hint carrying `{{canary}}`; failures return `{ ok: false, reasonCode }`)
 * `opts` may carry `headers`, `origin`, `arm`, `method`, `authChannel` (`cookie` | `apiKey` | `bearer`); `persona`
 * may be `null` for an anonymous call. Each persona's observed tenant headers (`ctx.ids()`) ride `ctx.nextAction` /
 * `ctx.trpc` / `ctx.gql` / `ctx.replay` automatically; an explicit `opts.headers` entry always wins. Every exchange-returning helper adds `json` (JSON, `application/*+json`, or
 * the decoded data row of a Next.js Flight `text/x-component` stream) and `data` (tRPC result / SuperJSON
 * `{ json, meta }` / next-safe-action `{ data }` unwrapped; the action envelope rides as `action`).
 *
 * The backend port is structural (`WorkerBackend` satisfies it); `createLocalLoopbackReplBackend` is the
 * hermetic host-process adapter for unit tests and local-lab runs only.
 */
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { Tool } from '@earendil-works/pi-ai'
import { num, obj, opt, str } from '@earendil-works/pi-schema'
import { stripCodeFences } from '../core/ports/runtime-execution-ports.ts'
import { resolveAppAsset } from '../runtime/app-paths.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../core/ports/runtime-and-boundary.ts'
import type { ExploreExchangeSummary, ExploreRpcServer } from '../verify/rpc/explore-rpc.ts'
import { forkTelemetryCounters } from '../protocol/fork-captured-request.ts'

export const SWARM_REPL_SCRIPTS_EXECUTED = 'swarm.repl.scripts_executed'
const MAX_SCRIPT_BYTES = 256 * 1024
const DEFAULT_TIMEOUT_MS = 30_000
const MIN_TIMEOUT_MS = 1_000
const MAX_TIMEOUT_MS = 120_000
// kovo-cap: render:model-facing stdout/stderr preview of one exploration snippet
const MAX_STDOUT_CHARS = 64 * 1024
// kovo-cap: render:model-supplied run_sandbox_script purpose label recorded on the seam event
const MAX_PURPOSE_CHARS = 200

/** Tool schema for the Phase 2 cutover (`OPTION7_PI_TOOLS` registration). */
export const RUN_SANDBOX_SCRIPT_PI_TOOL = {
  name: 'run_sandbox_script' as const,
  description:
    'Run an exploratory TypeScript snippet `async function (ctx) { ... }` in a pooled --network none sandbox. ' +
    'ctx.http({ method, path, persona, json, headers, query }), ctx.race({ requests }), ctx.browser({ path, persona }), ' +
    'ctx.oast({ label }), ctx.canary({ purpose }), ctx.deriveCredential({ kind, ... }), ctx.repos.read(path), ' +
    'ctx.repos.list(path). Helpers: ctx.personas(), ctx.world(), ctx.actions(), ctx.ids(persona?), ' +
    'ctx.nextAction(exportNameOrId, args, { persona, path }?), ctx.trpc(persona, procedure, input, opts?), ' +
    'ctx.gql(persona, endpoint, query, variables?, opts?), ctx.seal(exchangeId, jsonPath) -> { handle } ' +
    '(pass the cap:... handle inline in a later ctx.http header/path/body), ' +
    'ctx.captured({ transport, method, pathContains, anomalyOnly, limit }?) -> { templates: [{ captureId, ' +
    'operationKey, method, pathAndQuery, replayHeaders, concreteBody, exchangeIds }] }, ' +
    'ctx.replay(captureId, { persona, headers, patch, body }?) (re-send a captured working request as another ' +
    'persona; patch rewrites path params/query/body leaves), ctx.fork(captureId, { asPersona, patch, pathPatch, ' +
    'queryPatch, headerPatch, swapEntityId: { from?, to }, unset, method, pathOverride }?) (fork a captured frame: ' +
    'path :id, query, JSON incl. new parent-qualified keys like "json.flag", GraphQL variables, tRPC SuperJSON, ' +
    'Next.js Flight; credentials/CSRF always re-bound host-side), ctx.setupVictim({ kind, captureId?, listOp?, createOp?, persona? }) ' +
    '-> { entityId, canary, createExchangeId } (host seeds a benign victim entity; listOp/GET captureId -> victimBaselineId). ' +
    'Observed per-persona tenant headers ride ctx.trpc/ctx.gql/' +
    'ctx.nextAction/ctx.replay automatically (explicit headers win). ' +
    'Responses carry .json (JSON or decoded Next.js Flight) and .data (tRPC/SuperJSON/next-safe-action unwrapped). ' +
    'Credentials are injected host-side. Returns the snippet result, stdout, and every ' +
    'broker exchange with its hostExchangeId. Exploration only: it never confirms a finding and costs no verify budget.',
  parameters: obj({
    code: str(),
    timeoutMs: opt(num()),
    purpose: opt(str()),
  }),
} satisfies Tool

export interface SandboxReplExecRequest {
  readonly runtime: 'ts'
  readonly code: string
  readonly nonce: string
  readonly timeoutMs?: number
}

export interface SandboxReplExecResult {
  readonly exitCode: number
  readonly result: unknown
  readonly stdout: string
  readonly stderr: string
  readonly durationMs: number
  readonly timedOut: boolean
}

/** Structural subset of `WorkerSession` the REPL needs. */
export interface SandboxReplSessionPort {
  verifyScript?(req: SandboxReplExecRequest, signal: AbortSignal): Promise<SandboxReplExecResult>
  close(): Promise<void>
}

/** Structural subset of `WorkerBackend` (`rpcMountDir` is mounted read-only at `/kovo-rpc`). */
export interface SandboxReplBackendPort {
  openSession(
    assignmentId: string,
    signal: AbortSignal,
    options: { rpcMountDir: string; reposDir?: string; runId?: string },
  ): Promise<SandboxReplSessionPort>
}

export interface SandboxReplSeamEvent {
  readonly name: typeof SWARM_REPL_SCRIPTS_EXECUTED
  readonly ok: boolean
  readonly exchangeCount: number
  readonly durationMs: number
  /** Model-supplied intent label (trimmed, whitespace-collapsed, redacted, bounded); absent when none was given. */
  readonly purpose?: string
  /**
   * `forkCapturedRequest` live-trace counter deltas over the script (`fork.captured_frame_resolved`, ...); absent when
   * the script forked nothing. Process-level counters: concurrent scripts on other pool slots may share a delta.
   */
  readonly forkCounters?: Readonly<Record<string, number>>
}

export interface SandboxReplPoolOptions {
  readonly backend: SandboxReplBackendPort
  /** Host-owned factory: one `ExploreRpcServer` (broker + grant + personas) per pooled session. */
  readonly createServer: (slot: number) => ExploreRpcServer
  readonly assignmentId: string
  readonly runId: string
  readonly reposDir?: string
  /** Warm sessions (one container each); the caller derives it from the run's worker-slot budget. */
  readonly capacity?: number
  readonly onSeamEvent?: (event: SandboxReplSeamEvent) => void
}

type PoolEntry = Pick<SandboxReplLease, 'server' | 'session'>

export interface SandboxReplLease {
  readonly server: ExploreRpcServer
  readonly session: SandboxReplSessionPort
  release(broken?: boolean): Promise<void>
}

export interface SandboxReplPool {
  readonly options: SandboxReplPoolOptions
  acquire(signal: AbortSignal): Promise<SandboxReplLease>
  stats(): { live: number; idle: number; waiting: number; created: number }
  close(): Promise<void>
}

export function createSandboxReplPool(options: SandboxReplPoolOptions): SandboxReplPool {
  const capacity = Math.max(1, Math.floor(options.capacity ?? 1)) // caller sizes from run budgets
  const idle: PoolEntry[] = []
  const waiters: Array<(entry: PoolEntry | null) => void> = []
  let live = 0
  let created = 0
  let closed = false

  const dispose = async (entry: PoolEntry): Promise<void> => {
    await Promise.allSettled([entry.session.close(), entry.server.close()])
  }
  const open = async (signal: AbortSignal): Promise<PoolEntry> => {
    const slot = created++
    const server = options.createServer(slot)
    try {
      // REPL-1: start() inside the try so a listen/chmod failure still removes hostDir (token + context.json).
      await server.start()
      const { reposDir, runId } = options
      const mount = { rpcMountDir: server.hostDir, runId, ...(reposDir ? { reposDir } : {}) }
      const session = await options.backend.openSession(
        `${options.assignmentId}-repl-${slot}`,
        signal,
        mount,
      )
      if (typeof session.verifyScript !== 'function') {
        await session.close()
        throw new Error('Sandbox REPL backend session cannot run scripts.')
      }
      return { server, session }
    } catch (error) {
      await server.close()
      throw error
    }
  }
  const lease = (entry: PoolEntry): SandboxReplLease => {
    let released = false
    return {
      server: entry.server,
      session: entry.session,
      async release(broken = false) {
        if (released) return
        released = true
        if (broken || closed) {
          live -= 1
          await dispose(entry)
          waiters.shift()?.(null)
          return
        }
        const next = waiters.shift()
        if (next) next(entry)
        else idle.push(entry)
      },
    }
  }

  return {
    options,
    async acquire(signal) {
      if (closed) throw new Error('Sandbox REPL pool is closed.')
      // BH7: a pre-aborted signal never fires 'abort' again — refuse up front instead of parking a waiter forever.
      if (signal.aborted) throw new Error('Sandbox REPL acquire aborted.')
      const warm = idle.pop()
      if (warm) return lease(warm)
      if (live < capacity) {
        live += 1
        try {
          return lease(await open(signal))
        } catch (error) {
          live -= 1
          throw error
        }
      }
      const handed = await new Promise<PoolEntry | null>((resolveWaiter, reject) => {
        const onAbort = () => {
          const i = waiters.indexOf(wake)
          if (i >= 0) waiters.splice(i, 1)
          reject(new Error('Sandbox REPL acquire aborted.'))
        }
        const wake = (entry: PoolEntry | null) => {
          signal.removeEventListener('abort', onAbort)
          resolveWaiter(entry)
        }
        signal.addEventListener('abort', onAbort, { once: true })
        waiters.push(wake)
      })
      return handed ? lease(handed) : this.acquire(signal)
    },
    stats: () => ({ live, idle: idle.length, waiting: waiters.length, created }),
    async close() {
      closed = true
      for (const wake of waiters.splice(0)) wake(null)
      const entries = idle.splice(0)
      live -= entries.length
      await Promise.allSettled(entries.map(dispose))
    },
  }
}

/** Accepts `async function (ctx) {..}`, `async (ctx) => {..}`, `export default ...`, or a bare body. */
function normalizeReplSnippet(raw: string): string {
  let code = stripCodeFences(raw).trim()
  if (code.startsWith('export default ')) code = code.slice('export default '.length).trim()
  while (code.endsWith(';')) code = code.slice(0, -1).trimEnd()
  const isExpr = ['async ', 'async(', 'function ', 'function(', '('].some(p => code.startsWith(p))
  return isExpr ? code : `async (ctx) => {\n${code}\n}`
}

/** Container-side prelude: node builtins only; the RPC socket is the ONLY channel to the host. */
export function buildReplScript(snippet: string): string {
  const prelude = `import { request as __kovoHttp } from 'node:http'
import { readFileSync as __kovoRead, writeFileSync as __kovoWrite } from 'node:fs'
import { env as __kovoEnv } from 'node:process'
const __kovoSock = __kovoEnv.KOVO_RPC_SOCKET ?? '/kovo-rpc/verify.sock'
const __kovoTok = __kovoRead(__kovoEnv.KOVO_RPC_TOKEN_FILE ?? '/kovo-rpc/token', 'utf8').trim()
const __kovoCtx = JSON.parse(__kovoRead(__kovoEnv.KOVO_RPC_CONTEXT_FILE ?? '/kovo-rpc/context.json', 'utf8'))
const __kovoNonce = __kovoEnv.KOVO_VERIFY_NONCE ?? __kovoCtx.nonce
function __kovoRpc(op, args) {
  const payload = JSON.stringify({ op, args: args ?? {} })
  return new Promise((resolve, reject) => {
    const req = __kovoHttp({ socketPath: __kovoSock, path: '/rpc', method: 'POST', timeout: 60000, headers: {
      'content-type': 'application/json', 'content-length': Buffer.byteLength(payload),
      'x-kovo-rpc-token': __kovoTok, 'x-kovo-verify-nonce': __kovoNonce } }, res => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => {
        let env
        try { env = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { return reject(new Error('RPC returned malformed JSON')) }
        if (env.ok) resolve(env.result); else reject(new Error(env.error ?? 'RPC failed'))
      })
    })
    req.on('timeout', () => req.destroy(new Error('RPC timed out')))
    req.on('error', reject)
    req.end(payload)
  })
}
function __kovoParse(text) {
  try { return { ok: true, value: JSON.parse(text) } } catch { return { ok: false, value: null } }
}
const __kovoIsObj = v => v !== null && typeof v === 'object' && !Array.isArray(v)
function __kovoFlight(body) {
  const rows = new Map()
  let error = null
  // Rows that match the Flight row shape but carry an unparseable JSON payload are counted, never silently dropped.
  let malformedRows = 0
  for (const line of body.split('\\n')) {
    const m = /^([0-9a-fA-F]{1,8}):([A-Z]?)([[{"].*|-?\\d.*|true|false|null)$/.exec(line.trim())
    if (!m) continue
    const parsed = __kovoParse(m[3])
    if (!parsed.ok) { malformedRows++; continue }
    if (m[2] === 'E') error = parsed.value
    else if (!m[2]) rows.set(m[1].toLowerCase(), parsed.value)
  }
  if (rows.size === 0 && error === null) return malformedRows > 0 ? { json: null, flight: { rows: 0, error, malformedRows } } : null
  const seen = new Set()
  const resolve = (v, depth) => {
    if (depth > 32) return v
    if (typeof v === 'string' && /^[$]@?[0-9a-f]+$/i.test(v) && !v.startsWith('$$')) {
      const id = v.replace(/^[$]@?/, '').toLowerCase()
      if (!rows.has(id) || seen.has(id)) return v
      seen.add(id)
      const out = resolve(rows.get(id), depth + 1)
      seen.delete(id)
      return out
    }
    if (Array.isArray(v)) return v.map(x => resolve(x, depth + 1))
    if (__kovoIsObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolve(x, depth + 1)]))
    return v
  }
  const root = rows.get('0')
  const ref = __kovoIsObj(root) && typeof root.a === 'string' ? root.a : Array.isArray(root) ? root[0] : null
  const first = [...rows.entries()].find(([id]) => id !== '0')
  const data = typeof ref === 'string' && ref.startsWith('$@') ? resolve(ref, 0) : first ? resolve(first[1], 0) : resolve(root, 0)
  return { json: data === undefined ? null : data, flight: { rows: rows.size, error, malformedRows } }
}
function __kovoUnwrap(json) {
  let v = Array.isArray(json) && json.length === 1 && __kovoIsObj(json[0]) && 'result' in json[0] ? json[0] : json
  if (__kovoIsObj(v) && __kovoIsObj(v.result) && 'data' in v.result) v = v.result.data
  if (__kovoIsObj(v) && __kovoIsObj(v.json) && Object.keys(v).every(k => k === 'json' || k === 'meta')) v = v.json
  const keys = __kovoIsObj(v) ? Object.keys(v) : []
  const envelope = keys.length > 0 && keys.every(k => ['data', 'serverError', 'validationErrors', 'fetchError'].includes(k))
  if (envelope && keys.length === 1 && keys[0] === 'data') return { data: v.data }
  if (!envelope) return { data: v }
  const action = { data: v.data ?? null, serverError: v.serverError ?? null, validationErrors: v.validationErrors ?? null }
  return { data: action.data, action }
}
function __kovoJson(ex) {
  if (!ex || typeof ex !== 'object' || typeof ex.body !== 'string') return ex
  const ct = String(ex.mediaType || Object.entries(ex.headers || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] || '').toLowerCase()
  const parsed = __kovoParse(ex.body)
  let json = parsed.ok ? parsed.value : null
  let flight
  if (!parsed.ok && (ct.includes('text/x-component') || /^0:/.test(ex.body))) {
    const decoded = __kovoFlight(ex.body)
    if (decoded) { json = decoded.json; flight = decoded.flight }
  }
  return { ...ex, json, ...__kovoUnwrap(json), ...(flight ? { flight } : {}) }
}
const ctx = Object.freeze({
  targetOrigins: __kovoCtx.targetOrigins ?? [],
  targetOrigin: (__kovoCtx.targetOrigins ?? [])[0] ?? '',
  http: req => __kovoRpc('ctx.http', req).then(__kovoJson),
  browser: req => __kovoRpc('ctx.browser', req),
  race: req => __kovoRpc('ctx.race', Array.isArray(req) ? { requests: req } : req)
    .then(r => (r && Array.isArray(r.results) ? { ...r, results: r.results.map(__kovoJson) } : r)),
  oast: req => __kovoRpc('ctx.oast', req ?? {}),
  canary: req => __kovoRpc('ctx.canary', req ?? {}),
  deriveCredential: req => __kovoRpc('ctx.deriveCredential', req ?? {}),
  repos: Object.freeze({
    read: path => __kovoRpc('ctx.repos.read', { path }),
    list: path => __kovoRpc('ctx.repos.list', { path: path ?? '' }),
  }),
  personas: () => __kovoRpc('ctx.personas'),
  world: () => __kovoRpc('ctx.world'),
  actions: () => __kovoRpc('ctx.actions'),
  ids: persona => __kovoRpc('ctx.ids', { persona: persona ?? null }),
  nextAction: (...a) => __kovoRpc('ctx.nextAction', typeof a[1] === 'string' && a[1].startsWith('/')
    ? { persona: a[0], path: a[1], actionId: a[2], actionArgs: a[3], opts: a[4] }
    : { action: a[0], actionArgs: a[1], opts: a[2] ?? {} }).then(__kovoJson),
  trpc: (persona, procedure, input, opts) =>
    __kovoRpc('ctx.trpc', { persona, procedure, input, opts }).then(__kovoJson),
  gql: (persona, endpoint, query, variables, opts) =>
    __kovoRpc('ctx.gql', { persona, endpoint, query, variables, opts }).then(__kovoJson),
  seal: (exchangeId, jsonPath) => __kovoRpc('ctx.seal', { exchangeId, jsonPath }),
  captured: filter => __kovoRpc('ctx.captured', { filter: filter ?? {} }),
  replay: (captureId, opts) => __kovoRpc('ctx.replay', { captureId, opts: opts ?? {} }).then(__kovoJson),
  fork: (captureId, opts) => __kovoRpc('ctx.replay', { captureId, opts: opts ?? {} }).then(__kovoJson),
  setupVictim: spec => __kovoRpc('ctx.setupVictim', spec ?? {}),
  log: (...a) => console.log(...a),
})
`
  const runner = `
let __kovoOut
try {
  const value = await __kovoUser(ctx)
  __kovoOut = { ok: true, value: value === undefined ? null : value }
} catch (error) {
  __kovoOut = { ok: false, error: String((error && error.message) || error).slice(0, 2000) }
  process.exitCode = 1
}
let __kovoText
try { __kovoText = JSON.stringify(__kovoOut, (_k, v) => (typeof v === 'bigint' ? String(v) : v)) }
catch { __kovoText = JSON.stringify({ ok: false, error: 'Snippet result is not JSON-serializable.' }) }
__kovoWrite(__kovoEnv.KOVO_PROOF_RESULT_FILE, __kovoText, { mode: 0o600 })
`
  return prelude + 'const __kovoUser = (' + normalizeReplSnippet(snippet) + '\n)\n' + runner
}

export interface RunSandboxScriptInput {
  readonly code: string
  readonly timeoutMs?: number
  readonly purpose?: string
}

export interface RunSandboxScriptResult {
  readonly ok: boolean
  readonly exitCode: number
  readonly scriptRunId: string
  readonly stdout: string
  readonly stderr: string
  readonly result: unknown
  readonly error?: string
  readonly timedOut: boolean
  readonly durationMs: number
  readonly exchanges: readonly ExploreExchangeSummary[]
}

function redactJson(server: ExploreRpcServer, value: unknown): unknown {
  if (value === undefined || value === null) return null
  const text = server.redactForCaller(JSON.stringify(value))
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

/** REPL-2: bounded, single-line, caller-redacted copy of the model's `purpose` (or `undefined` when blank). */
function normalizeReplPurpose(server: ExploreRpcServer, purpose: unknown): string | undefined {
  if (typeof purpose !== 'string') return undefined
  const flat = purpose.replace(/\s+/g, ' ').trim()
  if (!flat) return undefined
  const redacted = server.redactForCaller(flat.slice(0, MAX_PURPOSE_CHARS * 2))
  return redacted.slice(0, MAX_PURPOSE_CHARS)
}

/** Positive counter deltas between two snapshots (`undefined` when nothing moved). */
function counterDeltas(
  before: Readonly<Record<string, number>>,
  after: Readonly<Record<string, number>>,
): Record<string, number> | undefined {
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(after))
    if (v > (before[k] ?? 0)) out[k] = v - (before[k] ?? 0)
  return Object.keys(out).length > 0 ? out : undefined
}

function clampTimeout(ms: number | undefined): number {
  const n = typeof ms === 'number' && Number.isFinite(ms) ? Math.floor(ms) : DEFAULT_TIMEOUT_MS
  return Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS, n))
}

/** Execute one exploratory snippet on a pooled session (no oracle, no verdict, no script-cap burn). */
export async function runSandboxScript(
  pool: SandboxReplPool,
  input: RunSandboxScriptInput,
  signal: AbortSignal,
): Promise<RunSandboxScriptResult> {
  if (typeof input.code !== 'string' || !input.code.trim())
    throw new Error('run_sandbox_script requires non-empty code.')
  if (Buffer.byteLength(input.code) > MAX_SCRIPT_BYTES)
    throw new Error('run_sandbox_script code exceeds the 256 KiB limit.')
  const scriptRunId = `repl-${randomUUID()}`
  const started = Date.now()
  const lease = await pool.acquire(signal)
  const { server, session } = lease
  const cursor = server.exchangeCursor
  const forkBefore = forkTelemetryCounters()
  let broken = true // a thrown/timed-out run evicts the session instead of returning it warm
  try {
    const code = buildReplScript(input.code)
    const timeoutMs = clampTimeout(input.timeoutMs)
    const exec = await session.verifyScript!(
      { runtime: 'ts', code, nonce: server.nonce, timeoutMs },
      signal,
    )
    // BH7: handlers still in flight after the drain would attribute their exchanges to the next leaseholder — evict.
    const stillPending = await server.drainPending(500)
    broken = exec.timedOut || stillPending > 0
    const envelope = (exec.result && typeof exec.result === 'object' ? exec.result : {}) as Record<
      string,
      unknown
    >
    const ok = envelope.ok === true && exec.exitCode === 0 && !exec.timedOut
    const timeoutError = exec.timedOut ? 'Snippet timed out.' : ''
    const rawError = typeof envelope.error === 'string' ? envelope.error : timeoutError
    const out: RunSandboxScriptResult = {
      ok,
      exitCode: exec.exitCode,
      scriptRunId,
      stdout: server.redactForCaller(exec.stdout.slice(0, MAX_STDOUT_CHARS)),
      stderr: server.redactForCaller(exec.stderr.slice(0, MAX_STDOUT_CHARS)),
      result: redactJson(server, envelope.value),
      ...(rawError ? { error: server.redactForCaller(rawError) } : {}),
      timedOut: exec.timedOut,
      durationMs: Date.now() - started,
      exchanges: server.exchangesSince(cursor),
    }
    const purpose = normalizeReplPurpose(server, input.purpose)
    const forkCounters = counterDeltas(forkBefore, forkTelemetryCounters())
    pool.options.onSeamEvent?.({
      name: SWARM_REPL_SCRIPTS_EXECUTED,
      ok,
      exchangeCount: out.exchanges.length,
      durationMs: out.durationMs,
      ...(purpose ? { purpose } : {}),
      ...(forkCounters ? { forkCounters } : {}),
    })
    return out
  } finally {
    await lease.release(broken)
  }
}

/** Hermetic host-process adapter (unit tests / local-lab only): runs the script with host `node`. */
export function createLocalLoopbackReplBackend(sdkDir?: string): SandboxReplBackendPort {
  const dir = sdkDir ?? resolveAppAsset('worker/kovo_verify', import.meta.url)
  return {
    async openSession(assignmentId, _signal, { rpcMountDir }) {
      return {
        async verifyScript(req, signal) {
          const exec = await runCandidateLocally(
            { name: `${assignmentId}.ts`, runtime: 'ts', code: req.code },
            {
              socketPath: join(rpcMountDir, VERIFY_RPC_SOCKET_NAME),
              tokenPath: join(rpcMountDir, VERIFY_RPC_TOKEN_NAME),
              contextPath: join(rpcMountDir, VERIFY_RPC_CONTEXT_NAME),
              nonce: req.nonce,
              sdkDir: dir,
              timeoutMs: req.timeoutMs ?? DEFAULT_TIMEOUT_MS,
              signal,
            },
          )
          return { ...exec, timedOut: exec.timedOut === true }
        },
        close: async () => undefined,
      }
    },
  }
}
