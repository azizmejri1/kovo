/**
 * WorldState + persona wiring guards (pre-Phase-2 funnel gaps):
 *   1. server-first repo walk: a monorepo's backend is indexed before its frontend under a tight `maxFiles` budget;
 *   2. enum-safe verify rejection telemetry (`failedStage` / `rejectedBy`) that the dogfood scorecard accepts verbatim;
 *   3. the run's `WireTemplateCatalog` is registered BEFORE Phase 0, adopted + backfilled by the live v9 seam, and
 *      released instance-safely on every exit path (no cross-run / superseded-task leaks).
 * The OSS dogfood target-plugin persona seeding checks live with those plugins in the external benchmark repo.
 */
import type { RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { buildRepoSourceIndex, orderRepoWalkEntries, repoWalkPriority } from '../src/server/discovery/audit/data-access-obligations.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { Execution } from '../src/server/execution.ts'
import { hydrateWireCatalogFromStoredExchanges, openV9RunWorldState, releaseV9RunWorldState } from '../src/server/engine/run-world-state.ts'
import type { Option7RunResult } from '../src/server/engine/option7-coordinator.ts'
import { classifyV9VerifyRejection, toVerifyRejectCode, type V9VerifyGap } from '../src/server/engine/verify-reject-telemetry.ts'
import { REGISTERED_SINGLE_HOP_RULES } from '../src/server/oracle-spec.ts'
import { getRunWireCatalog, WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const tempDir = (prefix: string): string => mkdtempSync(join(tmpdir(), prefix))
const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
async function waitUntil(cond: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('timed out waiting for condition')
    await new Promise(resolve => setTimeout(resolve, 10))
  }
}
const inertProfile = (tag: string) => ({
  name: `${tag}-Inert`, endpoint: 'http://127.0.0.1:9/v1', model: `kovo-${tag.toLowerCase()}-inert`, protocol: 'responses' as const,
  key: `sk-${tag.toLowerCase()}-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096,
  thinkingLevel: 'medium' as const, roleAffinity: 'tactical' as const, inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
})

// ---- 1. server-first obligation walk ---------------------------------------------------------------------------

test('walk priority: server/backend/data-access dirs first, frontend/docs/test last, a server token always wins', () => {
  for (const name of ['twenty-server', 'app-server', 'backend', 'api', 'prisma', 'graphql', 'trpc', 'resolvers', 'controllers', 'models', 'handlers', 'routes', 'actions', 'appServer', 'web-server']) {
    assert.equal(repoWalkPriority(name), 0, name)
  }
  for (const name of ['twenty-front', 'app-front', 'frontend', 'ui', 'web', 'client', 'mobile', 'docs', 'storybook', 'tests', 'twenty-e2e-testing']) {
    assert.equal(repoWalkPriority(name), 2, name)
  }
  for (const name of ['shared', 'lib', 'packages', 'src', 'utils', 'index.ts']) assert.equal(repoWalkPriority(name), 1, name)
  // Deterministic: tiers first, then code-unit lexicographic inside each tier, independent of input order.
  const names = ['twenty-ui', 'shared', 'twenty-server', 'twenty-front', 'b-api', 'a-api', 'lib', 'docs']
  const expected = ['a-api', 'b-api', 'twenty-server', 'lib', 'shared', 'docs', 'twenty-front', 'twenty-ui']
  assert.deepEqual(orderRepoWalkEntries(names), expected)
  assert.deepEqual(orderRepoWalkEntries([...names].reverse()), expected)
})

test('monorepo walk indexes packages/app-server before a much larger packages/app-front under a tight maxFiles budget', () => {
  const repo = tempDir('kovo-walk-order-')
  try {
    const front = join(repo, 'packages', 'app-front', 'src')
    mkdirSync(front, { recursive: true })
    for (let i = 0; i < 40; i += 1) writeFileSync(join(front, `component-${String(i).padStart(2, '0')}.tsx`), `export const C${i} = () => null\n`)
    const server = join(repo, 'packages', 'app-server', 'src')
    mkdirSync(server, { recursive: true })
    writeFileSync(join(server, 'documents.service.ts'), 'export async function getDoc(id: string) { return prisma.document.findUnique({ where: { id } }) }\n')
    writeFileSync(join(server, 'folders.service.ts'), 'export async function getFolder(id: string) { return prisma.folder.findFirst({ where: { id } }) }\n')
    const budgets = { ...resolveDataAccessObligationScanBudgets({ env: {} }), maxFiles: 3 }
    const index = buildRepoSourceIndex(repo, budgets)
    assert.equal(index.truncated, true, 'the tight budget truncates the walk')
    assert.deepEqual(index.files.slice(0, 2).map(f => f.rel), [
      'packages/app-server/src/documents.service.ts', 'packages/app-server/src/folders.service.ts',
    ], 'every backend file is indexed before any frontend file')
    assert.equal(index.files.filter(f => f.rel.startsWith('packages/app-server/')).length, 2)
    // Same budget, same order on a re-walk (deterministic).
    assert.deepEqual(buildRepoSourceIndex(repo, budgets).files.map(f => f.rel), index.files.map(f => f.rel))
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

// ---- 2. structured verify rejection telemetry -------------------------------------------------------------------

/** The external OSS dogfood scorecard's acceptance shape (its `enumCode`; that harness pins its CODE_RE to
 * `VERIFY_REJECT_CODE_RE`). */
function dogfoodEnumCode(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const t = v.trim().toLowerCase()
  return t.length <= 64 && /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(t) && !/[0-9a-f]{16,}/.test(t) ? t : null
}

test('every host verify gap classifies to a distinct, dogfood-accepted failedStage + rejectedBy', () => {
  const gaps: V9VerifyGap[] = ['v9_kernel_rejected', 'v9_kernel_compile_failed', 'v9_kernel_script_error', 'v9_no_verify_backend', 'v9_no_recorded_exchanges', 'v9_no_matched_host_exchanges']
  const stages = new Set<string>()
  for (const gap of gaps) {
    const codes = classifyV9VerifyRejection({ gap })
    assert.equal(dogfoodEnumCode(codes.failedStage), codes.failedStage, `${gap} failedStage`)
    assert.equal(dogfoodEnumCode(codes.rejectedBy), codes.rejectedBy, `${gap} rejectedBy`)
    stages.add(codes.failedStage)
  }
  assert.equal(stages.size, gaps.length, 'each gap tallies under its own stage')
  // Kernel rejections carry the kernel's own enum verdict and first rejecting validator.
  assert.deepEqual(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'oracle_failed', kernelRejectedBy: 'execution' }), { failedStage: 'oracle_failed', rejectedBy: 'kernel_execution' })
  assert.deepEqual(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'claims_missing', kernelRejectedBy: 'status_differential' }), { failedStage: 'claims_missing', rejectedBy: 'status_differential' })
  assert.equal(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'confirmed' }).failedStage, 'receipt_unconfirmed')
  assert.equal(classifyV9VerifyRejection({ gap: 'v9_kernel_compile_failed', kernelReason: 'oracle_failed' }).failedStage, 'trace_compile_failed', 'host gaps never borrow kernel codes')
})

test('claim-free host preflight rejections keep their concrete code as the stage (never opaque claims_missing)', () => {
  const kernel = (kernelRejectedBy: string | null) =>
    classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'claims_missing', kernelRejectedBy })
  for (const code of ['oob_privileged_persona_forbidden', 'boolean_privileged_persona_forbidden', 'missing_victim_seed_canary']) {
    assert.deepEqual(kernel(code), { failedStage: code, rejectedBy: code })
  }
  // Generic runner buckets and kernel single-hop rule validators still settle as claims_missing.
  assert.deepEqual(kernel('claims'), { failedStage: 'claims_missing', rejectedBy: 'kernel_claims' })
  assert.deepEqual(kernel('execution'), { failedStage: 'claims_missing', rejectedBy: 'kernel_execution' })
  assert.deepEqual(kernel(null), { failedStage: 'claims_missing', rejectedBy: 'confirmation_kernel' })
  assert.deepEqual(kernel('sdk_preflight'), { failedStage: 'claims_missing', rejectedBy: 'sdk_preflight' })
  // Every registered kernel single-hop rule validator stays a claims_missing validator, never a promoted stage.
  for (const rule of REGISTERED_SINGLE_HOP_RULES) {
    assert.equal(kernel(rule).failedStage, 'claims_missing', `${rule} must stay listed in NON_PREFLIGHT_REJECTORS`)
  }
  // Free-form text is never promoted into a stage.
  assert.deepEqual(kernel('https://victim.example.com/x'), { failedStage: 'claims_missing', rejectedBy: 'confirmation_kernel' })
})

test('free-form or sensitive rejection inputs are refused, never rewritten into telemetry codes', () => {
  const hostile = [
    'https://victim.example.com/api/users/42', '/api/v1/orgs/7/members', 'Bearer eyJhbGciOiJIUzI1NiJ9', 'user@example.com',
    'deadbeefdeadbeefdeadbeef_stage', 'status 403 on GET /admin', 'a'.repeat(80), '', '   ', '127.0.0.1', 'Cookie: sid=abc',
  ]
  for (const raw of hostile) assert.equal(toVerifyRejectCode(raw, 'kernel'), null, raw)
  for (const raw of hostile) {
    const codes = classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: raw, kernelRejectedBy: raw })
    assert.deepEqual(codes, { failedStage: 'kernel_verdict_rejected', rejectedBy: 'confirmation_kernel' }, raw)
  }
  assert.equal(toVerifyRejectCode('Claims-Missing', 'kernel'), 'claims_missing')
  assert.equal(toVerifyRejectCode('checkpoint', 'kernel'), 'kernel_checkpoint')
})

// ---- 3. pre-Phase-0 WorldState registration ---------------------------------------------------------------------

test('openV9RunWorldState registers a fresh run catalog; release is instance-aware across superseded tasks and runs', async () => {
  const runA = `ws-${randomUUID()}`, runB = `ws-${randomUUID()}`
  const first = openV9RunWorldState(runA)
  assert.equal(getRunWireCatalog(runA), first)
  const other = openV9RunWorldState(runB)
  // A superseding task registers its own catalog; the stale task's release must not tear the new one down.
  const second = openV9RunWorldState(runA)
  assert.notEqual(second, first)
  releaseV9RunWorldState(runA, first)
  await settle()
  assert.equal(getRunWireCatalog(runA), second, 'stale release leaves the live catalog registered')
  assert.equal(first.disposed, true, 'the orphaned catalog is disposed')
  assert.equal(second.disposed, false)
  releaseV9RunWorldState(runA, second)
  releaseV9RunWorldState(runA, second) // idempotent
  await settle()
  assert.equal(getRunWireCatalog(runA), undefined)
  assert.equal(second.disposed, true)
  assert.equal(getRunWireCatalog(runB), other, 'a concurrent run is untouched')
  releaseV9RunWorldState(runB, other)
  await settle()
  assert.equal(getRunWireCatalog(runB), undefined)
})

test('stored-exchange backfill is approved-origin scoped, JSON-only for entity IDs, bounded, and never throws', () => {
  const catalog = new WireTemplateCatalog()
  const id = randomUUID()
  const rows = [
    { origin: 'http://app.test', method: 'GET', pathAndQuery: `/api/projects/${id}`, personaHandle: null, status: 200, mediaType: 'application/json', reqHeaders: {}, bodyPreview: JSON.stringify({ project: { id } }) },
    { origin: 'http://app.test', method: 'GET', pathAndQuery: '/', personaHandle: 'org_a_owner', status: 200, mediaType: 'text/html', reqHeaders: {}, bodyPreview: '<html></html>' },
    { origin: 'http://offscope.test', method: 'GET', pathAndQuery: '/api/x', personaHandle: null, status: 200, mediaType: 'application/json', reqHeaders: {}, bodyPreview: '{}' },
  ]
  let limit = 0
  const storage = { searchExchanges: (_runId: string, query: string, opts: { limit?: number } = {}) => { assert.equal(query, ''); limit = opts.limit ?? 0; return rows } } as never
  assert.equal(hydrateWireCatalogFromStoredExchanges(catalog, storage, 'r1', ['http://app.test'], []), 2)
  assert.equal(limit, 600)
  const list = catalog.list()
  assert.deepEqual(list.map(e => e.origin).sort(), ['http://app.test', 'http://app.test'])
  assert.equal(list.find(e => e.personaLabel === 'anon')?.extractedEntityIds.length ? true : false, true, 'JSON previews yield entity IDs')
  assert.ok(list.some(e => e.personaLabel === 'org_a_owner'))
  const throwing = { searchExchanges: () => { throw new Error('store closed') } } as never
  const warn = console.warn
  console.warn = () => undefined
  try { assert.equal(hydrateWireCatalogFromStoredExchanges(new WireTemplateCatalog(), throwing, 'r1', [], []), 0) } finally { console.warn = warn }
})

test('live v9 seam adopts the pre-Phase-0 catalog, backfills Phase-0 exchanges into WorldState, and releases it on completion', async () => {
  const dataDir = tempDir('kovo-worldstate-seam-')
  const storage = new Store(dataDir)
  const ac = new AbortController()
  try {
    await saveModelProfile(inertProfile('WS'), storage, { skipConnectionCheck: true })
    const ORIGIN = 'http://127.0.0.1:9'
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetRequests: 50 })
    const run = storage.run(runId)
    const preCatalog = openV9RunWorldState(runId) // what Execution does before prepareRunForV9 (Phase 0)
    // A Phase-0 exchange recorded through the host store (the path Phase 0 persists every exchange through).
    const phase0 = storage.makeWorker(run, 'threat_model', run.candidates[0]!, 'Phase-0 Surface Discovery', 'phase0')
    const entityId = randomUUID()
    storage.recordExchange({
      runId, assignmentId: phase0.id, scopeRevision: run.scopeRevision, origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [],
      method: 'GET', pathAndQuery: `/api/documents/${entityId}`, personaHandle: null, status: 200, mediaType: 'application/json',
      reqHeaders: { accept: 'application/json' }, respHeaders: { 'content-type': 'application/json' }, body: JSON.stringify({ document: { id: entityId } }), durationMs: 3,
    })
    const host: RunComposeDeps = {
      storage, broker: new RequestBroker(), canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage),
      signal: ac.signal, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
    }
    const seam = buildLiveTestSeam(host, storage.run(runId))
    assert.equal(seam.wireCatalog, preCatalog, 'the seam adopts the catalog registered before Phase 0')
    assert.equal(getRunWireCatalog(runId), preCatalog)
    const exemplar = preCatalog.list().find(e => e.path.startsWith('/api/documents/'))
    assert.ok(exemplar, 'the Phase-0 exchange is backfilled into the run catalog')
    assert.ok(exemplar.extractedEntityIds.some(e => e.resourceId === entityId))
    assert.ok((seam.personaLedger?.list() ?? []).some(e => e.resourceId === entityId), 'WorldState ledger is populated at engine start')
    // C17: the only verdict path is the unified `verify_finding` tool (`seam.swarmRuntime.verifyFinding`). A rejected
    // live verify_finding emits enum-safe failedStage / rejectedBy codes the dogfood scorecard tallies verbatim.
    assert.equal(seam.v9Verifier, undefined, 'C17 retired the factory verifier; verify rides on swarmRuntime')
    const verifyFinding = seam.swarmRuntime?.verifyFinding
    assert.ok(verifyFinding, 'the live seam wires verify_finding')
    const verdict = await verifyFinding({ exchangeIds: ['ex-missing'] })
    assert.equal(verdict.verified, false)
    const rejected = storage.client.prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result'").all(runId) as Array<{ detail: string }>
    assert.equal(rejected.length, 1)
    const detail = JSON.parse(rejected[0]!.detail) as Record<string, unknown>
    assert.equal(detail.verified, false)
    assert.equal(dogfoodEnumCode(detail.failedStage), detail.failedStage, 'failedStage is a dogfood enum code')
    assert.equal(dogfoodEnumCode(detail.rejectedBy), detail.rejectedBy, 'rejectedBy is a dogfood enum code')
    assert.deepEqual([detail.failedStage, detail.rejectedBy], ['trace_not_found', 'verify_finding_args'])
    seam.onComplete?.({ turnsExecuted: 0, confirmedFindings: [], notes: [], assets: [] } as unknown as Option7RunResult)
    await settle()
    assert.equal(getRunWireCatalog(runId), undefined, 'finalize releases the run catalog')
    assert.equal(preCatalog.disposed, true)
  } finally {
    ac.abort()
    try { storage.close() } catch { /* already closed */ }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('Execution opens the run WorldState before Phase 0 and releases it on every exit path (a failing Phase 0 included)', async () => {
  const dataDir = tempDir('kovo-worldstate-exec-')
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    await saveModelProfile(inertProfile('EX'), storage, { skipConnectionCheck: true })
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: ['http://127.0.0.1:9'], tier: 2, budgetRequests: 50 })
    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    const internals = execution as unknown as {
      reconPlanner: { prepareRunForV9: (run: { id: string }) => Promise<unknown> }
      startThreatModel: (run: unknown, profiles: unknown) => void
    }
    let atPhase0: WireTemplateCatalog | undefined
    internals.reconPlanner.prepareRunForV9 = async run => {
      atPhase0 = getRunWireCatalog(run.id)
      throw new Error('phase-0 stub halt')
    }
    internals.startThreatModel(storage.run(runId), privateModelProfiles(storage))
    await waitUntil(() => atPhase0 !== undefined && getRunWireCatalog(runId) === undefined)
    assert.ok(atPhase0 instanceof WireTemplateCatalog, 'the run catalog is registered when Phase 0 starts')
    await settle()
    assert.equal(atPhase0.disposed, true, 'the failed task released (and disposed) its catalog')
    assert.equal(storage.run(runId).status, 'failed')
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage.close() } catch { /* already closed */ }
    rmSync(dataDir, { recursive: true, force: true })
  }
})
