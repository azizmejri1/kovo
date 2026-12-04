/**
 * Phase 0 WorldState feed + structured script-verify rejection guards:
 *   1. every rejected `submit_verify_script` (host preflight, missing backend, kernel rejection, script error) emits a
 *      `v9.option7.submit_verify_script` event carrying enum-only `failedStage` / `rejectedBy` codes that the dogfood
 *      scorecard accepts verbatim — never a URL, token, secret, or reason fragment;
 *   2. Phase 0 discovery exchanges land directly in the run's registered `WireTemplateCatalog` as they are captured,
 *      are a clean no-op without a registered (or with a disposed) catalog, and never cross into another run's catalog;
 *   3. a real `Execution` Phase 0 against a loopback app fills the run catalog before any v9 seam backfill runs.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { recordPhase0ExchangeInRunCatalog } from '../src/server/orchestration/planner/phase0-wire-catalog.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store, type Assignment, type Run } from '../src/server/store.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers, executeOracleToolAction, type Option7OracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { openV9RunWorldState, releaseV9RunWorldState } from '../src/server/engine/run-world-state.ts'
import { VERIFY_REJECT_CODE_RE } from '../src/server/engine/verify-reject-telemetry.ts'
import { getRunWireCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4810'
const SECRET = 'sk-live-phase0-canary-7f3c9a21b4d8e6f0'
const VALID_SCRIPT = 'export default async function (ctx) { const r = await ctx.http({ method: "GET", path: "/" }); ctx.expect.status(r, 200); return ctx.result({ title: "t" }) }'

// Same acceptance logic as the dogfood scorecard (`scripts/oss-dogfood-vm.sh` enumCode): strict snake_case, no hex runs.
const scorecardAccepts = (v: unknown): boolean => typeof v === 'string' && v.length <= 64 && VERIFY_REJECT_CODE_RE.test(v) && !/[0-9a-f]{16,}/.test(v)

interface EventRow { kind: string; message: string; detail: Record<string, unknown> }

function makeHarness(opts: { backend: WorkerBackend | null; hostError?: string }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-phase0-rejects-'))
  const events: EventRow[] = []
  const host = {
    storage: {
      get directory(): string { if (opts.hostError) throw new Error(opts.hostError); return dir },
      event: (_runId: string, kind: string, message: string, detail: Record<string, unknown>) => { events.push({ kind, message, detail }) },
    },
    broker: {}, canaryBroker: {}, signal: new AbortController().signal,
  } as unknown as V9LiveSeamHost
  const run = { id: `run-${Math.random().toString(36).slice(2)}` } as Run
  const assignment = { id: 'asg-1' } as Assignment
  const grant = { canRead: () => true, secrets: [{ value: SECRET, placeholder: '[api_key]' }] } as unknown as Grant
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const handlers = createV9LiveOracleHandlers({
    host, run, assignment, grant, secrets: [{ value: SECRET, placeholder: '[api_key]' }], metrics, approvedOrigins: [ORIGIN], verifyBackend: opts.backend,
  })
  return { handlers, events, metrics, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

function assertLeakFreeReject(row: EventRow | undefined, expectStage?: string): void {
  assert.ok(row, 'a submit_verify_script event was emitted')
  assert.equal(row.kind, 'v9.option7.submit_verify_script')
  assert.equal(row.detail.confirmed, false)
  assert.ok(scorecardAccepts(row.detail.failedStage), `failedStage is enum-shaped: ${String(row.detail.failedStage)}`)
  assert.ok(scorecardAccepts(row.detail.rejectedBy), `rejectedBy is enum-shaped: ${String(row.detail.rejectedBy)}`)
  if (expectStage) assert.equal(row.detail.failedStage, expectStage)
  const serialized = JSON.stringify(row)
  assert.ok(!serialized.includes(SECRET), 'secret never reaches the event')
  for (const code of [row.detail.failedStage, row.detail.rejectedBy] as string[]) {
    assert.ok(!/[:/?=&@.]/.test(code), `code carries no URL/path/token punctuation: ${code}`)
  }
}

// ---- 1. structured submit_verify_script reject codes ---------------------------------------------------------

test('submit_verify_script: host-preflight invalid script emits enum codes and redacts nothing into a code', async () => {
  const h = makeHarness({ backend: createStubWorkerBackend() })
  try {
    const res = await h.handlers.submitVerifyScript!({ script: `${ORIGIN}/api?token=${SECRET}`, leadId: 'lead-1' })
    assert.equal(res.confirmed, false)
    assert.equal(res.errorCode, 'INVALID_VERIFY_SCRIPT')
    assert.equal(res.failedStage, 'script_validation_failed')
    assert.equal(res.rejectedBy, 'host_preflight')
    assert.equal(h.events.length, 1)
    assertLeakFreeReject(h.events[0], 'script_validation_failed')
  } finally { h.cleanup() }
})

test('submit_verify_script: a missing verify backend maps to the shared v9 backend-unavailable codes', async () => {
  const h = makeHarness({ backend: null })
  try {
    const res = await h.handlers.submitVerifyScript!({ script: VALID_SCRIPT })
    assert.equal(res.errorCode, 'VERIFY_BACKEND_UNAVAILABLE')
    assert.deepEqual({ failedStage: res.failedStage, rejectedBy: res.rejectedBy }, { failedStage: 'verify_backend_unavailable', rejectedBy: 'host_preflight' })
    assertLeakFreeReject(h.events[0], 'verify_backend_unavailable')
  } finally { h.cleanup() }
})

test('submit_verify_script: a script error with URL/token/secret text yields fixed codes and a redacted reason', async () => {
  const leaky = `boom at ${ORIGIN}/admin/users?session=${SECRET} Authorization: Bearer ${SECRET}`
  const h = makeHarness({ backend: createStubWorkerBackend(), hostError: leaky })
  try {
    const res = await h.handlers.submitVerifyScript!({ script: VALID_SCRIPT, vulnClass: 'idor' })
    assert.equal(res.confirmed, false)
    assert.equal(res.errorCode, 'VERIFY_SCRIPT_ERROR')
    assert.deepEqual({ failedStage: res.failedStage, rejectedBy: res.rejectedBy }, { failedStage: 'script_execution_error', rejectedBy: 'script_runtime' })
    assert.ok(!JSON.stringify(res).includes(SECRET), 'tool outcome never echoes the secret')
    assert.equal(h.events.length, 1)
    assertLeakFreeReject(h.events[0], 'script_execution_error')
    assert.equal(h.events[0]!.detail.errorCode, 'VERIFY_SCRIPT_ERROR')
  } finally { h.cleanup() }
})

test('submit_verify_script: a kernel rejection from a stub worker emits enum-shaped kernel codes', async () => {
  const h = makeHarness({ backend: createStubWorkerBackend() })
  try {
    const res = await h.handlers.submitVerifyScript!({ script: VALID_SCRIPT, leadId: 'lead-k' })
    assert.equal(res.confirmed, false)
    // The kernel's own enum verdict + rejecting validator become the codes (namespaced when single-word).
    assert.deepEqual({ failedStage: res.failedStage, rejectedBy: res.rejectedBy }, { failedStage: 'claims_missing', rejectedBy: 'kernel_execution' })
    assert.equal(h.events.length, 1)
    assertLeakFreeReject(h.events[0], 'claims_missing')
    assert.equal(h.metrics.confirmedPersisted, 0)
  } finally { h.cleanup() }
})

test('submit_verify_script: identical-script loop guard rejects duplicate failing scripts without arbitrary submission cap', async () => {
  const backend: WorkerBackend = { ...createStubWorkerBackend(), openSession: async () => { throw new Error('worker offline') } }
  const h = makeHarness({ backend })
  try {
    const first = await h.handlers.submitVerifyScript!({ script: VALID_SCRIPT })
    assert.equal(first.confirmed, false)
    // Submitting the exact same failing script triggers identical-script loop guard (not arbitrary count cap).
    const dup = await h.handlers.submitVerifyScript!({ script: VALID_SCRIPT })
    assert.equal(dup.errorCode, 'IDENTICAL_SCRIPT_LOOP')
    assertLeakFreeReject(h.events.at(-1), 'identical_script_loop')
    assert.equal(h.events.at(-1)!.detail.rejectedBy, 'host_loop_guard')
    // Distinct modified scripts are NOT blocked by any arbitrary micro-cap.
    const distinct = await h.handlers.submitVerifyScript!({ script: `${VALID_SCRIPT}\n// variant 2` })
    assert.equal(distinct.confirmed, false)
    assert.notEqual(distinct.errorCode, 'IDENTICAL_SCRIPT_LOOP')
    // Every rejection along the way was structured: the scorecard never sees `unclassified`.
    for (const row of h.events) assertLeakFreeReject(row)
  } finally { h.cleanup() }
})

test('executeOracleToolAction: dispatcher-level script rejects also carry enum codes', async () => {
  const asset = { assetId: 'a1', origins: [ORIGIN], routes: [], invariants: [] } as unknown as CrownJewelAsset
  const ctx = (oracleHandlers: Option7OracleHandlers | null) => ({ allowedOrigins: [ORIGIN], oracleHandlers, confirmed: [], notes: [] })
  const unconfigured = JSON.parse(await executeOracleToolAction(ctx(null), asset, { tool: 'submit_verify_script', script: VALID_SCRIPT } as never)) as Record<string, unknown>
  assert.equal(unconfigured.failedStage, 'verify_backend_unavailable')
  assert.ok(scorecardAccepts(unconfigured.rejectedBy))
  const invalid = JSON.parse(await executeOracleToolAction(ctx({ submitVerifyScript: async () => { throw new Error('must not run') } }), asset, { tool: 'submit_verify_script', script: 'nope' } as never)) as Record<string, unknown>
  assert.equal(invalid.errorCode, 'INVALID_VERIFY_SCRIPT')
  assert.equal(invalid.failedStage, 'script_validation_failed')
  assert.equal(invalid.rejectedBy, 'host_preflight')
})

// ---- 2. Phase 0 exchanges feed the registered run catalog -------------------------------------------------------

const exchange = (over: Partial<BrokerExchangeResult> = {}): BrokerExchangeResult => ({
  origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: 'GET', pathAndQuery: '/api/orgs/42/projects', personaHandle: 'org_a_member',
  status: 200, mediaType: 'application/json', reqHeaders: { accept: 'application/json', authorization: `Bearer ${SECRET}`, cookie: `sid=${SECRET}` },
  respHeaders: {}, setCookies: [], bodyPreview: '', body: JSON.stringify({ data: [{ id: 'prj_8f2a', ownerId: 'usr_1b7c', apiKey: SECRET }] }),
  bodySha256: '', bodyBytes: 0, bodyTruncated: false, durationMs: 3, observation: {} as BrokerExchangeResult['observation'],
  ...over,
})

test('Phase 0 exchange ingestion populates the registered run catalog directly, secrets never retained', () => {
  const runId = `run-phase0-${Math.random().toString(36).slice(2)}`
  const catalog = openV9RunWorldState(runId)
  try {
    assert.equal(recordPhase0ExchangeInRunCatalog(runId, exchange(), [{ value: SECRET, placeholder: '[api_key]' }]), true)
    assert.equal(recordPhase0ExchangeInRunCatalog(runId, exchange({ method: 'POST', pathAndQuery: '/login', personaHandle: null, mediaType: 'text/html', body: '<html></html>' }), []), true)
    assert.equal(catalog.size, 2)
    const [api] = catalog.list({ method: 'GET' })
    assert.equal(api!.origin, ORIGIN)
    assert.equal(api!.personaLabel, 'org_a_member')
    assert.equal(api!.responseStatus, 200)
    assert.ok(api!.extractedEntityIds.length > 0, 'JSON response bodies yield entity IDs for the WorldState ledger')
    const [login] = catalog.list({ method: 'POST' })
    assert.equal(login!.personaLabel, 'anon')
    assert.equal(login!.extractedEntityIds.length, 0, 'non-JSON bodies are never parsed')
    assert.ok(!JSON.stringify(catalog.snapshot()).includes(SECRET), 'cookies, Authorization, and secret values never enter the catalog')
  } finally { releaseV9RunWorldState(runId, catalog) }
})

test('Phase 0 exchange ingestion is a clean no-op without a registered or with a disposed catalog', async () => {
  const runId = `run-phase0-none-${Math.random().toString(36).slice(2)}`
  assert.equal(recordPhase0ExchangeInRunCatalog(runId, exchange(), []), false)
  assert.equal(getRunWireCatalog(runId), undefined, 'ingestion never creates or registers a catalog')
  const catalog = openV9RunWorldState(runId)
  await catalog.dispose()
  assert.equal(recordPhase0ExchangeInRunCatalog(runId, exchange(), []), false)
  assert.equal(catalog.size, 0)
  releaseV9RunWorldState(runId, catalog)
})

test('Phase 0 exchange ingestion never crosses into another run catalog', () => {
  const runA = `run-a-${Math.random().toString(36).slice(2)}`, runB = `run-b-${Math.random().toString(36).slice(2)}`
  const a = openV9RunWorldState(runA), b = openV9RunWorldState(runB)
  try {
    recordPhase0ExchangeInRunCatalog(runA, exchange(), [])
    assert.equal(a.size, 1)
    assert.equal(b.size, 0)
  } finally { releaseV9RunWorldState(runA, a); releaseV9RunWorldState(runB, b) }
})

test('Phase 0 exchange ingestion survives a throwing catalog subscriber without breaking recording', () => {
  const runId = `run-phase0-throw-${Math.random().toString(36).slice(2)}`
  const catalog = openV9RunWorldState(runId)
  const warn = console.warn
  const warnings: string[] = []
  console.warn = (msg: string) => { warnings.push(String(msg)) }
  try {
    catalog.onRecord(() => { throw new Error(`listener failed for ${SECRET}`) })
    assert.equal(recordPhase0ExchangeInRunCatalog(runId, exchange(), []), false)
    assert.equal(warnings.length, 1)
    assert.ok(warnings[0]!.includes(runId) && !warnings[0]!.includes(SECRET), 'failure is logged with the run id, never the error text')
  } finally { console.warn = warn; releaseV9RunWorldState(runId, catalog) }
})

// ---- 3. live Phase 0 -> run catalog (real Execution + planner, loopback app) ------------------------------------

test('Execution Phase 0 against a loopback app records discovery exchanges into the registered run catalog as they happen', async () => {
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ path: (req.url ?? '/').split('?')[0], data: [{ id: 'prj_8f2a', ownerId: 'usr_1b7c' }] }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-phase0-catalog-exec-'))
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    await saveModelProfile({
      name: 'P0-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-p0-inert', protocol: 'responses', key: `sk-p0-${randomUUID().replace(/-/g, '')}`,
      priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 1, budgetRequests: 40 })
    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    const internals = execution as unknown as {
      reconPlanner: { prepareRunForV9: (run: Run, task: unknown) => Promise<unknown> }
      startThreatModel: (run: unknown, profiles: unknown) => void
    }
    const realPrepare = internals.reconPlanner.prepareRunForV9.bind(internals.reconPlanner)
    let afterPhase0: { size: number; origins: string[]; storedExchanges: number; entityIds: number } | undefined
    internals.reconPlanner.prepareRunForV9 = async (run, task) => {
      await realPrepare(run, task) // the real planner Phase 0 (no seam backfill has run yet)
      const catalog = getRunWireCatalog(run.id)
      const snap = catalog?.snapshot() ?? []
      afterPhase0 = {
        size: snap.length, origins: [...new Set(snap.map(ex => ex.origin))],
        storedExchanges: storage.searchExchanges(run.id, '', { limit: 100 }).length,
        entityIds: snap.reduce((n, ex) => n + ex.extractedEntityIds.length, 0),
      }
      throw new Error('stop after phase 0')
    }
    internals.startThreatModel(storage.run(runId), privateModelProfiles(storage))
    const deadline = Date.now() + 60_000
    while (!afterPhase0) {
      if (Date.now() > deadline) throw new Error('Phase 0 did not finish')
      await new Promise(resolve => setTimeout(resolve, 20))
    }
    assert.ok(afterPhase0.storedExchanges > 0, 'Phase 0 recorded exchanges')
    assert.ok(afterPhase0.size > 0, 'the run catalog was populated during Phase 0, before any seam backfill')
    assert.deepEqual(afterPhase0.origins, [origin])
    assert.ok(afterPhase0.entityIds > 0, 'JSON discovery responses fed entity IDs into WorldState')
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage.close() } catch { /* already closed */ }
    rmSync(dataDir, { recursive: true, force: true })
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
})
