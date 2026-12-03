/**
 * Kill-v8 / Pure-v9 cutover (Stage 1 + Stage 2 hard deletion) — behavioral guards (REAL `Execution` + REAL SQLite `Store` + REAL
 * `RequestBroker` + mock Responses model + live loopback `fortress-clean`; zero source-text regexes):
 *
 *   1. A live v9 run never runs v8 investigation machinery: ZERO `planner.round`, `scheduler.dispatch`,
 *      `invariants.wave1_chains_seeded`, `deterministic_lane.tier_a_seeded`; ONLY Phase-0 + Option 7 v9
 *      workers. v9 itself populates Report parity: OWASP coverage cells, a v9 threat model, settled
 *      seeded steps (nothing left queued), and a real round counter.
 *   2. Server-restart resume of an `investigation`-phase v9 run re-enters v9 (Phase-0 skipped), never v8.
 *   3. A live v9 run with no model profile fails loudly (`v9.option7.unconfigured` + `threat_model.failed`)
 *      before Phase-0, instead of silently falling back to v8.
 *   4. `--no-llm` (`deterministicOnly`) keeps its own deterministic path; the deleted `KOVO_V9_ENGINE=0`
 *      rollback is inert (a live run without a model still fails loudly as v9, never reaches v8).
 *   5. Unit guards for the cutover primitives (seeded-step settlement, coverage recorder,
 *      Wave-2 round tracker, unsettled-run close).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { LEGACY_V8_ENGINE_RULES, scanSourceTreeForLegacyEngine } from '../scripts/check-v8-contamination.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { closeUnsettledV9Run, createV9CoverageRecorder, resolveV9AssetConcurrency } from '../src/server/orchestration/v9-cutover-helper.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { createV9RoundTracker, settleV9SeededSteps, v9Wave2RoundOf } from '../src/server/v9/live-seam-helpers.ts'
import { V9_MODEL_REQUIRED_CODE } from '../src/server/v9/index.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { createMockResponsesServer, type MockReply } from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

const V8_LEAK_EVENTS = ['planner.round', 'scheduler.dispatch', 'invariants.wave1_chains_seeded', 'deterministic_lane.tier_a_seeded'] as const
const V9_WORKER_TITLE_RE = /^(?:Phase-0 Surface Discovery|Option 7 v9 Engine|Option 7 v9 · .+)$/
const OPEN_STEP = new Set(['pending', 'ready', 'blocked', 'running'])

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

type EventRow = { id: number; kind: string; message: string; detail: Record<string, unknown> | null }
function events(storage: Store, runId: string): EventRow[] {
  const rows = storage.client.prepare('SELECT id, kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ id: number; kind: string; message: string; detail: string | null }>
  return rows.map(r => ({ id: r.id, kind: r.kind, message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : null }))
}

function assertNoV8Leak(evs: readonly EventRow[], label: string): void {
  for (const kind of V8_LEAK_EVENTS) assert.equal(evs.filter(e => e.kind === kind).length, 0, `${label}: v8 event '${kind}' leaked onto a v9 run`)
}

async function waitFor(storage: Store, runId: string, done: (run: ReturnType<Store['run']>) => boolean, timeoutMs: number): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (done(cur)) return cur
    await delay(50)
  }
  return storage.run(runId)
}
const isTerminal = (r: ReturnType<Store['run']>): boolean => ['complete', 'failed', 'stopped', 'budget_paused'].includes(r.status)

interface Harness {
  readonly storage: Store
  readonly runId: string
  readonly origins: { readonly api: string; readonly edge: string; readonly idp: string }
  readonly modelCalls: () => number
  /** Workers spawned by `Execution` (excludes the pre-consent scope-discovery inventory worker from run setup). */
  readonly executionWorkers: () => ReturnType<Store['workerList']>
}

/** One fortress-clean run through a REAL `Execution`; `prepare` mutates the run before `Execution.start()`. */
async function withFortressRun(opts: {
  readonly engineEnv: string | undefined
  readonly withProfile: boolean
  readonly deterministicOnly?: boolean
  readonly prepare?: (h: Harness) => void
  readonly until: (run: ReturnType<Store['run']>) => boolean
  readonly timeoutMs?: number
}, check: (h: Harness, finalRun: ReturnType<Store['run']>) => void | Promise<void>): Promise<void> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-only-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: opts.engineEnv,
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const fortress = await startFortressClean()
  const api = fortress.origins.api.toLowerCase(), edge = fortress.origins.edge.toLowerCase(), idp = fortress.origins.idp.toLowerCase()
  let step = 0
  const mock = await createMockResponsesServer({
    strategy: (): MockReply => {
      step += 1
      if (step === 1) return { kind: 'tool_calls', calls: [
        { name: 'http_send', arguments: { principalId: 'member_a', origin: edge, method: 'GET', path: '/assets/theme/acme.css' } },
        { name: 'http_send', arguments: { principalId: 'member_a', origin: idp, method: 'GET', path: '/whoami' } },
      ] }
      if (step === 2) return { kind: 'tool_calls', calls: [
        { name: 'http_send', arguments: { principalId: 'member_b', origin: api, method: 'GET', path: '/v1/orgs/acme/exports' } },
        { name: 'http_send', arguments: { principalId: 'member_a', origin: api, method: 'GET', path: '/v1/orgs/acme/exports' } },
      ] }
      if (step === 3) return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: {} }] }
      return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress settled' } }] }
    },
  })
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    if (opts.withProfile) {
      await saveModelProfile({
        name: 'V9-Only-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
        key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
        contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
        inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
      }, storage, { skipConnectionCheck: true })
    }
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab', seeds: [fortress.origins.edge, fortress.origins.api, fortress.origins.idp],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'tenant_a member', authKind: 'bearer', secret: fortress.personas.member_a.sessionToken },
        { handle: 'member_b', roleLabel: 'tenant_b member', authKind: 'bearer', secret: fortress.personas.member_b.sessionToken },
      ],
    })
    for (const [origin, method, pathTemplate] of [
      [fortress.origins.edge, 'GET', '/assets/theme/acme.css'], [fortress.origins.idp, 'GET', '/whoami'], [fortress.origins.api, 'GET', '/v1/orgs/:org/exports'],
    ] as const) storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    const preExisting = new Set(storage.workerList(setup.runId).map(w => w.id))
    const harness: Harness = { storage, runId: setup.runId, origins: fortress.origins, modelCalls: () => step, executionWorkers: () => storage.workerList(setup.runId).filter(w => !preExisting.has(w.id)) }
    opts.prepare?.(harness)
    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime, ...(opts.deterministicOnly ? { deterministicOnly: true } : {}) })
    execution.start()
    const finalRun = await waitFor(storage, setup.runId, opts.until, opts.timeoutMs ?? 20_000)
    await stopExecution(execution as never)
    execution = null
    await check(harness, finalRun)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage.close() } catch { /* already closed */ }
    await mock.close().catch(() => undefined)
    await fortress.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

test('1: live v9 run emits ZERO v8 investigation events, spawns ONLY Phase-0 + v9 workers, and v9 alone populates coverage, threat model, settled steps and rounds', async () => {
  let seededStepIds: string[] = []
  await withFortressRun({
    engineEnv: undefined, withProfile: true, until: isTerminal,
    prepare: ({ storage, runId }) => {
      const run = storage.run(runId)
      const assetIds = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.id)
      seededStepIds = [
        storage.addChainStep(run, { title: 'Cross-tenant export read', hypothesis: 'member_b reads tenant_a exports', category: 'broken-access-control', targetAssetIds: assetIds }).id,
        storage.addChainStep(run, { title: 'Theme asset tamper', hypothesis: 'unauthenticated theme overwrite', category: 'misconfig-exposure', targetAssetIds: assetIds }).id,
      ]
    },
  }, ({ storage, runId, origins, executionWorkers }, finalRun) => {
    assert.equal(finalRun.status, 'complete', `expected the v9 run to complete, got ${finalRun.status}`)
    const evs = events(storage, runId)
    assertNoV8Leak(evs, 'live v9 run')
    assert.ok(evs.some(e => e.kind === 'v9.option7.completed'), 'v9 engine must complete')
    assert.equal(evs.filter(e => e.kind === 'v9.option7.deferred' || e.kind === 'v9.option7.unconfigured').length, 0)

    const workers = executionWorkers()
    assert.ok(workers.some(w => w.title === 'Option 7 v9 Engine'), 'the v9 engine worker must exist')
    const foreign = workers.filter(w => !V9_WORKER_TITLE_RE.test(w.title))
    assert.deepEqual(foreign.map(w => `${w.phase}:${w.title}`), [], 'only Phase-0 + Option 7 v9 workers may exist on a v9 run')
    assert.equal(workers.filter(w => w.status === 'queued' || w.status === 'running').length, 0, 'no v9 worker may stay queued/running after close')

    // Coverage: v9 writes OWASP cells on the exact approved origins (kernel rejection and/or sweep close-out).
    const approved = new Set(finalRun.candidates.filter(c => finalRun.approved.includes(c.id)).map(c => c.origin))
    const cells = storage.runDetail(runId).coverageEntries.filter(c => c.goalRevision === finalRun.goalRevision)
    assert.ok(cells.length > 0, 'v9 must populate coverage entries with zero v8 workers')
    assert.ok(cells.every(c => approved.has(c.origin)), `coverage origins must be canonical approved origins: ${cells.map(c => c.origin).join(', ')}`)
    assert.ok(cells.some(c => c.status === 'no_issue_found'), `expected a tested (no_issue_found) cell, got ${cells.map(c => `${c.category}:${c.status}`).join(', ')}`)

    // Threat model: v9 asset triage persists per-origin entries that the Report renders.
    const tm = storage.latestThreatModel(runId)
    assert.ok(tm, 'v9 must persist a threat model')
    assert.match(tm.summary, /^Option 7 v9 asset triage/)
    assert.ok(tm.entries.some(e => e.origin === origins.api), 'threat model must cover the approved api origin by its exact origin')
    const report = storage.runDetail(runId).reports.at(-1)
    assert.ok(report, 'run must have a report')
    const body = report.body as { threatModel?: unknown[]; owaspCoverage?: unknown[] }
    assert.ok((body.threatModel?.length ?? 0) > 0, 'report threat model must render real v9 data')
    assert.ok((body.owaspCoverage?.length ?? 0) > 0, 'report coverage table must render v9 cells')

    // Seeded steps settle: nothing stays queued for the Workflow; one settle event accounts for every step.
    const steps = storage.listChainSteps(runId, finalRun.goalRevision).filter(s => seededStepIds.includes(s.id))
    assert.equal(steps.length, 2)
    assert.deepEqual(steps.filter(s => OPEN_STEP.has(s.status)).map(s => s.status), [], 'seeded steps must not remain open after v9 closes the run')
    const settled = evs.find(e => e.kind === 'v9.option7.steps_settled')
    assert.ok(settled, 'expected v9.option7.steps_settled')
    assert.equal(Number(settled.detail?.completed) + Number(settled.detail?.canceled), 2)

    // Round telemetry: Wave 1 is round 1 (never the v8 planner's "Round 0").
    assert.ok(finalRun.roundNo >= 1, `v9 run must advance roundNo, got ${finalRun.roundNo}`)
  })
})

test('2: server-restart resume of an investigation-phase v9 run re-enters v9 (Phase-0 skipped) instead of v8 driveInvestigation', async () => {
  await withFortressRun({
    engineEnv: '1', withProfile: true, until: isTerminal,
    prepare: ({ storage, runId }) => { storage.updateRun(runId, { phase: 'investigation', phase0CompletedAt: Date.now() }) },
  }, ({ storage, runId, modelCalls, executionWorkers }, finalRun) => {
    assert.equal(finalRun.status, 'complete', `resumed v9 run must complete, got ${finalRun.status}`)
    const evs = events(storage, runId)
    assertNoV8Leak(evs, 'restart resume')
    assert.ok(evs.some(e => e.kind === 'v9.option7.completed'), 'resume must re-enter the v9 engine')
    assert.ok(modelCalls() > 0, 'resumed v9 engine must drive model turns')
    const workers = executionWorkers()
    assert.equal(workers.filter(w => w.title === 'Phase-0 Surface Discovery').length, 0, 'Phase-0 must not re-run on resume')
    assert.deepEqual(workers.filter(w => !V9_WORKER_TITLE_RE.test(w.title)).map(w => w.title), [])
  })
})

test('3: a live v9 run without a model profile fails loudly before Phase-0 (no silent v8 fallback)', async () => {
  await withFortressRun({ engineEnv: undefined, withProfile: false, until: isTerminal, timeoutMs: 8_000 }, ({ storage, runId, modelCalls, executionWorkers }, finalRun) => {
    assert.equal(finalRun.status, 'failed', `unconfigured v9 run must fail, got ${finalRun.status}`)
    const evs = events(storage, runId)
    const unconfigured = evs.filter(e => e.kind === 'v9.option7.unconfigured')
    assert.equal(unconfigured.length, 1, 'exactly one structured v9.option7.unconfigured event')
    assert.equal(unconfigured[0]!.detail?.code, V9_MODEL_REQUIRED_CODE)
    const failed = evs.find(e => e.kind === 'threat_model.failed')
    assert.ok(failed && failed.message.includes(V9_MODEL_REQUIRED_CODE), 'threat_model.failed must carry the actionable V9_MODEL_REQUIRED diagnostic')
    assertNoV8Leak(evs, 'unconfigured')
    assert.equal(evs.filter(e => e.kind === 'threat_model.saved').length, 0, 'v8 threat model must not run')
    assert.equal(executionWorkers().length, 0, 'fail-fast happens before any Phase-0 / v8 worker is spawned')
    assert.equal(modelCalls(), 0)
  })
})

test('4: --no-llm (deterministicOnly) keeps its own (non-v9) deterministic path intact', async () => {
  await withFortressRun({
    engineEnv: undefined, withProfile: false, deterministicOnly: true, timeoutMs: 8_000,
    until: run => run.phase !== 'threat_model' || run.status !== 'running',
  }, ({ storage, runId }, finalRun) => {
    const evs = events(storage, runId)
    assert.deepEqual(evs.filter(e => e.kind.startsWith('v9.option7.')).map(e => e.kind), [], '--no-llm must never touch the v9 engine')
    assert.notEqual(finalRun.status, 'failed', '--no-llm must not fail on a missing model profile')
    assert.ok(finalRun.phase !== 'threat_model' || finalRun.status !== 'running', `--no-llm must advance past threat modeling (phase=${finalRun.phase})`)
  })
})

test('4b: the deleted KOVO_V9_ENGINE=0 rollback is inert — a live run is still v9 and fails loudly without a model', async () => {
  await withFortressRun({ engineEnv: '0', withProfile: false, until: isTerminal, timeoutMs: 8_000 }, ({ storage, runId, executionWorkers }, finalRun) => {
    assert.equal(finalRun.status, 'failed', `live run must stay v9-owned (and fail without a model), got ${finalRun.status}`)
    const evs = events(storage, runId)
    assert.equal(evs.filter(e => e.kind === 'v9.option7.unconfigured').length, 1, 'the v9 engine (not v8) must own the run')
    assertNoV8Leak(evs, 'rollback env ignored')
    assert.equal(evs.filter(e => e.kind === 'threat_model.saved').length, 0, 'the legacy threat model must not run')
    assert.equal(executionWorkers().length, 0)
  })
})

test('5: cutover primitives — step settlement, coverage recorder, Wave-2 rounds, unsettled-run close', async () => {
  assert.equal(v9Wave2RoundOf([{ role: 'system', content: 'sys' }, { role: 'user', content: 'Wave 1 brief' }]), 0)
  assert.equal(v9Wave2RoundOf([{ role: 'user', content: "Wave-2 deep-dive continuation (round 2) for asset 'a': 8 extra turn(s)" }]), 2)

  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-only-unit-'))
  const restoreEnv = applyEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' })
  const storage = new Store(dataDir)
  try {
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: ['http://Svc.Example.test:8080'], tier: 2, budgetUsd: 1, budgetRequests: 10 })
    let run = storage.run(setup.runId)
    const assetIds = run.candidates.map(c => c.id)
    const consumed = storage.addChainStep(run, { title: 'consumed', hypothesis: 'h1', category: 'broken-access-control', targetAssetIds: assetIds })
    const ignored = storage.addChainStep(run, { title: 'ignored', hypothesis: 'h2', category: 'misconfig-exposure', targetAssetIds: assetIds })
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'unit')
    const settled = settleV9SeededSteps(storage, run, worker.id, [{ codeAuditHypotheses: [{ id: `step:${consumed.id}`, summary: 'consumed', priority: 90 }] }])
    assert.deepEqual(settled, { completed: 1, canceled: 1 })
    const byId = new Map(storage.listChainSteps(run.id, run.goalRevision).map(s => [s.id, s]))
    assert.equal(byId.get(consumed.id)?.status, 'complete')
    assert.equal(byId.get(consumed.id)?.assignedWorkerId, worker.id)
    assert.equal(byId.get(ignored.id)?.status, 'canceled')
    assert.deepEqual(settleV9SeededSteps(storage, run, worker.id, null), { completed: 0, canceled: 0 }, 'settlement is idempotent')

    // Coverage recorder: taxonomy -> OWASP cell, canonical approved-origin casing, unmapped categories skipped.
    const approvedOrigin = run.candidates.find(c => run.approved.includes(c.id))!.origin
    const record = createV9CoverageRecorder(storage, () => true)
    record(run, worker.id, { origin: approvedOrigin.toLowerCase(), category: 'broken-access-control', status: 'needs_follow_up', summary: 'v9 kernel did not run', proofGapReason: 'v9_no_verify_backend', route: 'GET /v1/x' })
    record(run, worker.id, { origin: approvedOrigin, category: 'not-a-real-category', status: 'needs_follow_up', summary: 'skip', proofGapReason: 'skip_me' })
    const cells = storage.runDetail(run.id).coverageEntries
    assert.equal(cells.length, 1)
    assert.equal(cells[0]!.origin, approvedOrigin)
    assert.equal(cells[0]!.category, 'broken-access-control')
    assert.equal(cells[0]!.status, 'needs_follow_up')
    const denied = createV9CoverageRecorder(storage, () => false)
    denied(run, worker.id, { origin: approvedOrigin, category: 'injection-input', status: 'needs_follow_up', summary: 'out of scope', proofGapReason: 'scope' })
    assert.equal(storage.runDetail(run.id).coverageEntries.length, 1, 'out-of-scope origins are never recorded')

    // Rounds: Wave 1 = 1, Wave-2 round N = 1 + N, monotonic, one event per new round.
    const rounds = createV9RoundTracker(storage, run.id)
    rounds.observe(0); rounds.observe(0); rounds.observe(1); rounds.observe(1); rounds.observe(2); rounds.observe(1)
    run = storage.run(run.id)
    assert.equal(run.roundNo, 3)
    assert.deepEqual(events(storage, run.id).filter(e => e.kind === 'v9.option7.wave2_round').map(e => e.detail?.wave2Round), [1, 2])

    // Unsettled close: an un-aborted v9 task that left the run running in investigation fails it (no re-entry loop).
    storage.updateRun(run.id, { phase: 'investigation' })
    closeUnsettledV9Run(storage, run.id, true)
    assert.equal(storage.run(run.id).status, 'running', 'aborted tasks (pause/stop/goal change) are left for the operator flow')
    closeUnsettledV9Run(storage, run.id, false)
    assert.equal(storage.run(run.id).status, 'failed')
    assert.ok(events(storage, run.id).some(e => e.kind === 'v9.option7.unsettled'))
  } finally {
    try { storage.close() } catch { /* closed */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('6: v9 asset pool width honors the authoritative run.workerConcurrency precedence (explicit > env > scaled)', () => {
  const noEnv: NodeJS.ProcessEnv = {}
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 6 }, undefined, noEnv), undefined, 'default runs keep the engine default')
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 1 }, undefined, noEnv), undefined, 'legacy single-slot starvation guard')
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, undefined, noEnv), 8, 'workload-scaled concurrency sizes the v9 pool')
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 99 }, undefined, noEnv), 16, 'clamped to the shared hard ceiling')
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, undefined, { KOVO_PHASE_B_CONCURRENCY: '3' }), 3, 'env override beats the scaled value')
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, 2, { KOVO_PHASE_B_CONCURRENCY: '3' }), 2, 'explicit option beats env')
})

test('7: static guard — the deleted legacy v8 engine identifiers never reappear in src/server (zero allowlist)', t => {
  const live = scanSourceTreeForLegacyEngine(process.cwd())
  assert.equal(live.ok, true, `legacy v8 engine identifiers in src/server: ${live.hits.map(h => `${h.file}:${h.line} ${h.token}`).join(', ')}`)
  assert.ok(live.filesScanned > 100, 'the guard must scan the real server tree')

  const root = mkdtempSync(join(tmpdir(), 'kovo-legacy-engine-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/server/orchestration'), { recursive: true })
  const reintroduced = [
    "if (process.env.KOVO_V9_ENGINE === '0') this.driveInvestigation(run)",
    'void this.runChainPlanner(run)',
    '// shouldUseV9Option7Engine() / v9OwnsLiveRuns() gate',
    'new PhaseBConcurrencyController()',
    'this.runInvestigationWorker(job); this.handleInvestigationWorkerError(err)',
    'await runAgentSession({ handlers: {} })',
    'new PtcRpcServer({ dispatch })',
  ]
  writeFileSync(join(root, 'src/server/orchestration/revived.ts'), `${reintroduced.join('\n')}\n`)
  writeFileSync(join(root, 'src/server/orchestration/revived.test.ts'), 'driveInvestigation()\n')
  const hit = scanSourceTreeForLegacyEngine(root)
  assert.equal(hit.ok, false)
  assert.ok(hit.hits.every(h => h.file === 'src/server/orchestration/revived.ts'), 'test files stay excluded')
  assert.deepEqual(
    [...new Set(hit.hits.map(h => h.ruleId))].sort(),
    LEGACY_V8_ENGINE_RULES.map(r => r.id).sort(),
    'every legacy-engine rule must fire on its reintroduction',
  )
})
