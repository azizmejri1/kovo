/**
 * Zero-LLM full-loop flight simulator harness (stream S0 foundation).
 *
 * Boots a REAL isolated Kovo run end-to-end without Docker, external network, or model spend:
 *
 *   - isolated temp `KOVO_DATA_DIR` (`mkdtempSync`) + REAL SQLite `Store`;
 *   - REAL model profile + credential (`saveModelProfile`) pointing at the loopback
 *     `createMockResponsesServer()` (`tests/sim/mock-provider.ts`);
 *   - one or more loopback target origins on `127.0.0.1:0` (inline route tables / handlers, or
 *     pre-started origin URLs) approved through the real project → discover → scope flow
 *     (`setupApprovedRun`, local-lab environment);
 *   - optional seeded personas, OpenAPI/route specs, and explicit chain steps;
 *   - a REAL `Execution` (agent loop + tool dispatch + broker + SQLite persistence) driven by an
 *     in-process stub `WorkerBackend` (no containers).
 *
 * `inspectRunState(store, runId)` reads the persisted SQLite state (runs / chain_steps / capability_nodes /
 * broker_exchanges / findings / events) into a structured snapshot for assertions.
 *
 * Process-env note: Kovo reads loopback/local-model opt-ins from `process.env`, so a flight sim applies
 * its env overrides on create and restores them on `close()`. Run at most ONE sim at a time per process
 * (node:test files run in separate processes, so suites stay isolated).
 */
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders, IncomingMessage, Server, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import type { AppRuntime } from '../../src/server/app-runtime.ts'
import { Execution } from '../../src/server/execution.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend, WorkerSession } from '../../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../../src/server/store.ts'
import { chainStepTerminalStatuses } from '../../src/step-status.ts'
import { setupApprovedRun, stopExecution } from '../v4-tier-helpers.ts'
import { createMockResponsesServer } from './mock-provider.ts'
import type { MockResponsesServer, MockResponsesServerOptions } from './mock-provider.ts'

// ---------------------------------------------------------------------------------------------
// Loopback target origins
// ---------------------------------------------------------------------------------------------

export interface FlightSimRouteReply {
  readonly status?: number
  readonly json?: unknown
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}

export type FlightSimHandler = (req: IncomingMessage, body: string, res: ServerResponse) => void | Promise<void>

export interface FlightSimOriginSpec {
  /** Stable fixture name (e.g. `api`, `svc`, `ledger-clean`); used to address the origin in steps. */
  readonly name: string
  /** Route table keyed by `"METHOD /path"` (query string ignored). */
  readonly routes?: Readonly<Record<string, FlightSimRouteReply | FlightSimHandler>>
  /** Catch-all handler for routes not in `routes` (default: JSON 404). */
  readonly handler?: FlightSimHandler
  /** Use an already-running origin instead of spinning one up (no request recording). */
  readonly url?: string
}

export interface FlightSimRecordedRequest {
  readonly method: string
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly at: number
}

export interface FlightSimOrigin {
  readonly name: string
  readonly url: string
  readonly requests: FlightSimRecordedRequest[]
  readonly server: Server | null
}

async function startOrigin(spec: FlightSimOriginSpec): Promise<FlightSimOrigin> {
  if (spec.url) return { name: spec.name, url: new URL(spec.url).origin, requests: [], server: null }
  const requests: FlightSimRecordedRequest[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      const method = req.method ?? 'GET'
      requests.push({ method, path, headers: req.headers, at: Date.now() })
      const body = Buffer.concat(chunks).toString('utf8')
      const route = spec.routes?.[`${method} ${path}`]
      const respond = async () => {
        if (typeof route === 'function') return route(req, body, res)
        if (route) {
          const payload = route.json !== undefined ? JSON.stringify(route.json) : route.body ?? ''
          res.writeHead(route.status ?? 200, {
            'content-type': route.json !== undefined ? 'application/json' : 'text/plain; charset=utf-8',
            ...(route.headers ?? {}),
          })
          res.end(payload)
          return
        }
        if (spec.handler) return spec.handler(req, body, res)
        res.writeHead(404, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'not_found' }))
      }
      respond().catch(() => {
        if (!res.headersSent) res.writeHead(500)
        res.end()
      })
    })
  })
  server.keepAliveTimeout = 1_000
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  return { name: spec.name, url: `http://127.0.0.1:${port}`, requests, server }
}

async function closeServer(server: Server): Promise<void> {
  const closing = new Promise<void>(resolveClose => server.close(() => resolveClose()))
  server.closeAllConnections?.()
  await closing
}

// ---------------------------------------------------------------------------------------------
// Stub worker backend (no containers)
// ---------------------------------------------------------------------------------------------

/** In-process no-op worker backend: Execution's HTTP tools go through the real broker; sandbox calls are inert. */
export function createStubWorkerBackend(): WorkerBackend {
  const staticAst = (req: { engine: string; repo: string; file: string; startLine: number; endLine: number }) => ({
    verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine,
    matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
  })
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => staticAst(req) as Awaited<ReturnType<WorkerSession['verifyStaticAst']>>,
        close: async () => undefined,
      }
    },
    async verifyStaticAst(_aid, req) { return staticAst(req) as Awaited<ReturnType<WorkerBackend['verifyStaticAst']>> },
  }
}

// ---------------------------------------------------------------------------------------------
// Run-state inspection
// ---------------------------------------------------------------------------------------------

export interface FlightSimStepSummary {
  readonly id: string
  readonly seq: number
  readonly title: string
  readonly status: string
  readonly category: string
  readonly priority: number
  readonly specialistProfile: string | null
  readonly trialIndex: number
  readonly sourceOrigins: readonly string[]
  /** `[gb_archetype:...]` / `[cap_fanout:...]` tags found in title + hypothesis. */
  readonly tags: readonly string[]
}

export interface FlightSimArchetypeStep {
  readonly stepId: string
  readonly status: string
  readonly archetype: string
  readonly host: string
  readonly title: string
}

export interface FlightSimFanoutStep {
  readonly stepId: string
  readonly status: string
  readonly capId: string
  readonly variant: string
  readonly title: string
}

export interface FlightSimExchangeSummary {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly personaHandle: string | null
  readonly durationMs: number | null
}

export interface FlightSimFindingSummary {
  readonly id: string
  readonly status: string
  readonly severity: string | null
  readonly verificationClass: string | null
  readonly origin: string | null
  readonly title: string | null
}

export interface FlightSimCapabilityNode {
  readonly capId: string
  readonly kind: string
  readonly promotionStatus: string
  readonly tenantScope: string | null
  readonly actorPersona: string | null
  readonly serviceOrigin: string | null
  readonly surface: string | null
}

export interface RunStateSnapshot {
  readonly run: {
    readonly id: string
    readonly status: string
    readonly phase: string
    readonly roundNo: number
    readonly spentRequests: number
    readonly spentUsd: number
    readonly budgetRequests: number
  } | null
  readonly stepCountsByStatus: Record<string, number>
  readonly steps: readonly FlightSimStepSummary[]
  readonly gbArchetypeSteps: readonly FlightSimArchetypeStep[]
  readonly capFanoutSteps: readonly FlightSimFanoutStep[]
  readonly canceledSteps: { readonly count: number; readonly items: readonly FlightSimStepSummary[] }
  readonly capabilityNodes: { readonly count: number; readonly items: readonly FlightSimCapabilityNode[] }
  readonly brokerExchanges: { readonly count: number; readonly byOrigin: Record<string, number>; readonly items: readonly FlightSimExchangeSummary[] }
  readonly findings: { readonly total: number; readonly confirmed: number; readonly unconfirmed: number; readonly items: readonly FlightSimFindingSummary[] }
  readonly eventCountsByKind: Record<string, number>
}

type Row = Record<string, unknown>

const ARCHETYPE_TAG_RE = /\[gb_archetype:([a-z_]+):([^\]\s]+)\]/g
const FANOUT_TAG_RE = /\[cap_fanout:([^\]]+):([a-z_]+)\]/g

function hasTable(store: Store, name: string): boolean {
  const row = store.client.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`).get(name) as Row | undefined
  return row?.name === name
}

function jsonArray(value: unknown): string[] {
  if (typeof value !== 'string') return []
  try {
    const parsed: unknown = JSON.parse(value)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : value === null || value === undefined ? '' : String(value)
}

function strOrNull(value: unknown): string | null {
  return value === null || value === undefined ? null : String(value)
}

function numOrNull(value: unknown): number | null {
  return typeof value === 'number' ? value : typeof value === 'bigint' ? Number(value) : null
}

function countBy<T>(items: readonly T[], key: (item: T) => string): Record<string, number> {
  const out: Record<string, number> = {}
  for (const item of items) out[key(item)] = (out[key(item)] ?? 0) + 1
  return out
}

/** Structured snapshot of the persisted SQLite run state (schema: `src/server/store.ts` / `storage/schema.ts`). */
export function inspectRunState(store: Store, runId: string): RunStateSnapshot {
  const db = store.client
  const runRow = db.prepare(
    'SELECT id, status, phase, round_no, spent_requests, spent_usd, budget_requests FROM runs WHERE id = ?',
  ).get(runId) as Row | undefined

  const archetypeSteps: FlightSimArchetypeStep[] = []
  const fanoutSteps: FlightSimFanoutStep[] = []
  const stepRows = db.prepare(
    `SELECT id, seq, title, hypothesis, status, category, priority, specialist_profile, trial_index, source_origins
       FROM chain_steps WHERE run_id = ? ORDER BY seq, created_at`,
  ).all(runId) as Row[]
  const steps: FlightSimStepSummary[] = stepRows.map(row => {
    const id = str(row.id)
    const title = str(row.title)
    const status = str(row.status)
    const text = `${title}\n${str(row.hypothesis)}`
    const tags = new Set<string>()
    for (const m of text.matchAll(ARCHETYPE_TAG_RE)) {
      if (!tags.has(m[0])) archetypeSteps.push({ stepId: id, status, archetype: m[1]!, host: m[2]!, title })
      tags.add(m[0])
    }
    for (const m of text.matchAll(FANOUT_TAG_RE)) {
      if (!tags.has(m[0])) fanoutSteps.push({ stepId: id, status, capId: m[1]!, variant: m[2]!, title })
      tags.add(m[0])
    }
    return {
      id,
      seq: Number(row.seq ?? 0),
      title,
      status,
      category: str(row.category),
      priority: Number(row.priority ?? 0),
      specialistProfile: strOrNull(row.specialist_profile),
      trialIndex: Number(row.trial_index ?? 0),
      sourceOrigins: jsonArray(row.source_origins),
      tags: [...tags],
    }
  })
  const canceled = steps.filter(s => s.status === 'canceled')

  const capabilityNodes: FlightSimCapabilityNode[] = hasTable(store, 'capability_nodes')
    ? (db.prepare(
        `SELECT cap_id, kind, promotion_status, tenant_scope, actor_persona, service_origin, surface
           FROM capability_nodes WHERE run_id = ? ORDER BY created_at_ms, cap_id`,
      ).all(runId) as Row[]).map(row => ({
        capId: str(row.cap_id),
        kind: str(row.kind),
        promotionStatus: str(row.promotion_status),
        tenantScope: strOrNull(row.tenant_scope),
        actorPersona: strOrNull(row.actor_persona),
        serviceOrigin: strOrNull(row.service_origin),
        surface: strOrNull(row.surface),
      }))
    : []

  const exchanges: FlightSimExchangeSummary[] = (db.prepare(
    `SELECT id, origin, method, path_and_query, status, persona_handle, duration_ms
       FROM broker_exchanges WHERE run_id = ? ORDER BY created_at, id`,
  ).all(runId) as Row[]).map(row => ({
    id: str(row.id),
    origin: str(row.origin),
    method: str(row.method),
    pathAndQuery: str(row.path_and_query),
    status: numOrNull(row.status),
    personaHandle: strOrNull(row.persona_handle),
    durationMs: numOrNull(row.duration_ms),
  }))

  const findings: FlightSimFindingSummary[] = (db.prepare(
    `SELECT id, COALESCE(json_extract(finding, '$.status'), status) AS status, severity, verification_class, origin,
            json_extract(finding, '$.title') AS title
       FROM findings WHERE run_id = ? ORDER BY id`,
  ).all(runId) as Row[]).map(row => ({
    id: str(row.id),
    status: str(row.status),
    severity: strOrNull(row.severity),
    verificationClass: strOrNull(row.verification_class),
    origin: strOrNull(row.origin),
    title: strOrNull(row.title),
  }))
  const confirmed = findings.filter(f => f.status === 'confirmed').length

  const eventRows = db.prepare('SELECT kind, COUNT(*) AS n FROM events WHERE run_id = ? GROUP BY kind').all(runId) as Row[]
  const eventCountsByKind: Record<string, number> = {}
  for (const row of eventRows) eventCountsByKind[str(row.kind)] = Number(row.n ?? 0)

  return {
    run: runRow
      ? {
          id: str(runRow.id),
          status: str(runRow.status),
          phase: str(runRow.phase),
          roundNo: Number(runRow.round_no ?? 0),
          spentRequests: Number(runRow.spent_requests ?? 0),
          spentUsd: Number(runRow.spent_usd ?? 0),
          budgetRequests: Number(runRow.budget_requests ?? 0),
        }
      : null,
    stepCountsByStatus: countBy(steps, s => s.status),
    steps,
    gbArchetypeSteps: archetypeSteps,
    capFanoutSteps: fanoutSteps,
    canceledSteps: { count: canceled.length, items: canceled },
    capabilityNodes: { count: capabilityNodes.length, items: capabilityNodes },
    brokerExchanges: { count: exchanges.length, byOrigin: countBy(exchanges, e => e.origin), items: exchanges },
    findings: { total: findings.length, confirmed, unconfirmed: findings.length - confirmed, items: findings },
    eventCountsByKind,
  }
}

// ---------------------------------------------------------------------------------------------
// Flight simulator
// ---------------------------------------------------------------------------------------------

export interface FlightSimPersona {
  readonly handle: string
  readonly roleLabel: string
  readonly authKind: 'bearer' | 'cookie' | 'header'
  readonly headerName?: string
  /** Synthetic per-test credential (never a real secret). */
  readonly secret: string
  readonly canaryMarkers?: string[]
}

export interface FlightSimSpec {
  readonly name: string
  readonly kind: 'openapi' | 'graphql' | 'routes' | 'notes'
  /** Origin fixture name (or URL) this spec describes. */
  readonly origin?: string
  /** Spec document; objects are JSON-encoded. */
  readonly content: string | Readonly<Record<string, unknown>>
}

export interface FlightSimStep {
  readonly title: string
  readonly hypothesis: string
  readonly category?: string
  readonly priority?: number
  /** Origin fixture names (or URLs); default: every origin. Hypothesis/title may use `{{origin:<name>}}`. */
  readonly origins?: readonly string[]
}

export interface FlightSimOptions {
  /** Mock provider scenario + options (scripted turns, strategy, chaos, usage). */
  readonly provider?: MockResponsesServerOptions
  readonly origins: readonly FlightSimOriginSpec[]
  readonly personas?: readonly FlightSimPersona[]
  readonly specs?: readonly FlightSimSpec[]
  /** Explicit chain steps seeded before dispatch. */
  readonly steps?: readonly FlightSimStep[]
  readonly goal?: string
  readonly tier?: 0 | 1 | 2 | 3
  readonly budgetUsd?: number
  readonly budgetRequests?: number
  readonly workerConcurrency?: number
  readonly workerMaxTurns?: number
  /** Override the worker backend (default: in-process stub, no containers). */
  readonly backend?: WorkerBackend
  /** Extra env overrides applied for the sim lifetime (restored on close). */
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface FlightSimRunOptions {
  /** Wall-clock deadline for the run loop (default 8000ms). */
  readonly timeoutMs?: number
  /** Poll interval (default 20ms). */
  readonly pollMs?: number
  /** Stop condition (default: every seeded step reached a terminal status). */
  readonly until?: (state: RunStateSnapshot) => boolean
}

export interface FlightSimRunResult {
  readonly state: RunStateSnapshot
  readonly timedOut: boolean
  readonly elapsedMs: number
}

export interface FlightSim {
  readonly dataDir: string
  readonly store: Store
  readonly mock: MockResponsesServer
  readonly origins: Readonly<Record<string, FlightSimOrigin>>
  readonly projectId: string
  readonly runId: string
  readonly seededStepIds: readonly string[]
  readonly execution: Execution
  /** Start the real Execution, wait for `until`/timeout, then stop it (idempotent per call). */
  run(options?: FlightSimRunOptions): Promise<FlightSimRunResult>
  inspect(): RunStateSnapshot
  close(): Promise<void>
}

const TERMINAL_STEP_STATUSES = new Set<string>(chainStepTerminalStatuses)

const BASE_ENV: Readonly<Record<string, string | undefined>> = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  // NOT `KOVO_OFFLINE=1`: offline mode swaps the broker resolver for `async () => []`, which denies
  // every target (loopback included). Zero external traffic is instead guaranteed structurally: the only
  // model profile points at the loopback mock and every approved seed is a 127.0.0.1 origin.
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  // Kill-v8 Stage 1: a flight seeds chain steps straight into `investigation` to drive v8 specialist workers, but pure
  // Option 7 v9 owns live runs by default (it never enters v8 `driveInvestigation`). Pin the legacy rollback for the
  // flight (restored on close); Kill-v8 Stage 2 deletes this v8 harness path.
  KOVO_V9_ENGINE: '0',
}

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

function expandOriginTemplates(text: string, origins: Readonly<Record<string, FlightSimOrigin>>): string {
  return text.replace(/\{\{origin:([a-z0-9_-]+)\}\}/gi, (whole, name: string) => origins[name]?.url ?? whole)
}

function resolveOriginRef(ref: string, origins: Readonly<Record<string, FlightSimOrigin>>): string {
  const named = origins[ref]
  if (named) return named.url
  if (/^https?:\/\//i.test(ref)) return new URL(ref).origin
  throw new Error(`flight-sim: unknown origin reference "${ref}"`)
}

export async function createFlightSim(options: FlightSimOptions): Promise<FlightSim> {
  if (options.origins.length === 0) throw new Error('flight-sim: at least one origin is required')
  const names = new Set<string>()
  for (const o of options.origins) {
    if (names.has(o.name)) throw new Error(`flight-sim: duplicate origin name "${o.name}"`)
    names.add(o.name)
  }

  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-flight-sim-'))
  const restoreEnv = applyEnv({ ...BASE_ENV, KOVO_DATA_DIR: dataDir, ...(options.env ?? {}) })
  const servers: Server[] = []
  let mock: MockResponsesServer | null = null
  let store: Store | null = null
  let runtime: AppRuntime | null = null
  let execution: Execution | null = null
  let closed = false
  let stopped = false

  const teardown = async () => {
    if (closed) return
    closed = true
    const errors: string[] = []
    const attempt = async (label: string, fn: () => unknown) => {
      try { await fn() } catch (err) { errors.push(`${label}: ${err instanceof Error ? err.message : String(err)}`) }
    }
    if (execution && !stopped) {
      const exec = execution
      await attempt('execution.stop', () => stopExecution(exec as never))
    }
    if (runtime && !runtime.isDisposed) {
      const rt = runtime
      await attempt('runtime.dispose', () => rt.dispose({ timeoutMs: 2_000 }))
    }
    if (store) {
      const s = store
      // AppRuntime.dispose closes the Store it owns; a second close is a benign no-op/throw.
      try { s.close() } catch { /* already closed by runtime.dispose */ }
    }
    if (mock) {
      const m = mock
      await attempt('mock.close', () => m.close())
    }
    for (const server of servers) await attempt('origin.close', () => closeServer(server))
    restoreEnv()
    await attempt('rm dataDir', () => rmSync(dataDir, { recursive: true, force: true }))
    if (errors.length > 0) throw new Error(`flight-sim teardown errors: ${errors.join('; ')}`)
  }

  try {
    mock = await createMockResponsesServer(options.provider ?? {})
    const originEntries: Array<[string, FlightSimOrigin]> = []
    for (const spec of options.origins) {
      const origin = await startOrigin(spec)
      if (origin.server) servers.push(origin.server)
      originEntries.push([spec.name, origin])
    }
    const origins: Readonly<Record<string, FlightSimOrigin>> = Object.freeze(Object.fromEntries(originEntries))
    const seeds = originEntries.map(([, o]) => o.url)

    store = new Store(dataDir)
    const storage = store
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'Flight-Sim-Mock',
      endpoint: mock.baseUrl,
      model: options.provider?.model ?? 'kovo-sim-mock',
      protocol: 'responses',
      key: `sk-sim-${randomUUID().replace(/-/g, '')}`,
      priority: 100,
      enabled: true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'medium',
      roleAffinity: 'tactical',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds,
      tier: options.tier ?? 2,
      budgetUsd: options.budgetUsd ?? 5,
      budgetRequests: options.budgetRequests ?? 200,
      ...(options.personas ? { personas: options.personas.map(p => ({ ...p })) } : {}),
      ...(options.goal ? { goal: options.goal } : {}),
    })

    for (const spec of options.specs ?? []) {
      storage.importProjectSpec({
        requestId: randomUUID(),
        projectId: setup.projectId,
        name: spec.name,
        kind: spec.kind,
        ...(spec.origin ? { origin: resolveOriginRef(spec.origin, origins) } : {}),
        content: typeof spec.content === 'string' ? spec.content : JSON.stringify(spec.content),
      })
    }

    const seededStepIds: string[] = []
    for (const step of options.steps ?? []) {
      const stepOrigins = (step.origins ?? originEntries.map(([name]) => name)).map(ref => resolveOriginRef(ref, origins))
      const assetIds = setup.run.candidates.filter(c => stepOrigins.includes(c.origin)).map(c => c.id)
      const added = storage.addChainStep(setup.run, {
        title: expandOriginTemplates(step.title, origins),
        hypothesis: expandOriginTemplates(step.hypothesis, origins),
        category: step.category ?? 'broken-access-control',
        priority: step.priority ?? 80,
        targetAssetIds: assetIds.length > 0 ? assetIds : setup.run.approved,
        sourceOrigins: stepOrigins,
      })
      seededStepIds.push(added.id)
    }
    storage.updateRun(setup.runId, {
      phase: 'investigation',
      status: 'running',
      workerConcurrency: options.workerConcurrency ?? 1,
      ...(options.workerMaxTurns !== undefined ? { workerMaxTurns: options.workerMaxTurns } : {}),
      multiTrialEnabled: false,
    })

    execution = new Execution(storage, { backend: options.backend ?? createStubWorkerBackend(), deterministicSweep: false, runtime })
    const exec = execution
    const runId = setup.runId
    const mockServer = mock

    const inspect = () => inspectRunState(storage, runId)
    const defaultUntil = (state: RunStateSnapshot) => seededStepIds.length > 0 &&
      seededStepIds.every(id => TERMINAL_STEP_STATUSES.has(state.steps.find(s => s.id === id)?.status ?? ''))

    return {
      dataDir,
      store: storage,
      mock: mockServer,
      origins,
      projectId: setup.projectId,
      runId,
      seededStepIds,
      execution: exec,
      inspect,
      async run(runOptions: FlightSimRunOptions = {}) {
        if (stopped || closed) throw new Error('flight-sim: run() may only be called once before close()')
        const t0 = Date.now()
        const deadline = t0 + (runOptions.timeoutMs ?? 8_000)
        const until = runOptions.until ?? defaultUntil
        let timedOut = true
        exec.start()
        exec.wake()
        while (Date.now() < deadline) {
          if (until(inspect())) { timedOut = false; break }
          await delay(runOptions.pollMs ?? 20)
        }
        stopped = true
        await stopExecution(exec as never)
        return { state: inspect(), timedOut, elapsedMs: Date.now() - t0 }
      },
      close: teardown,
    }
  } catch (err) {
    await teardown().catch(() => undefined)
    throw err
  }
}

/** Convenience: create → run → inspect → close (always closes, even on failure). */
export async function runFlightSim(
  options: FlightSimOptions & { readonly run?: FlightSimRunOptions },
): Promise<FlightSimRunResult & { readonly telemetry: MockResponsesServer['telemetry']; readonly originRequests: Record<string, readonly FlightSimRecordedRequest[]> }> {
  const sim = await createFlightSim(options)
  try {
    const result = await sim.run(options.run)
    const originRequests: Record<string, readonly FlightSimRecordedRequest[]> = {}
    for (const [name, origin] of Object.entries(sim.origins)) originRequests[name] = [...origin.requests]
    return { ...result, telemetry: sim.mock.telemetry, originRequests }
  } finally {
    await sim.close()
  }
}
