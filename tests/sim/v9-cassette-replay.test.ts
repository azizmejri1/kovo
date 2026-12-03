/**
 * V9 Bounded LLM Cassette Record & Replay Regression Suite (auto-run by `scripts/sim-gate.sh`).
 *
 * Enforces the hard bloat & secret-free ratchets over `tests/sim/cassettes/*`, verifies
 * record -> playback round-trip + origin port normalization + secret-guard rejection, and
 * auto-discovers every committed cassette to replay end-to-end through the REAL `Execution`
 * + `KOVO_V9_ENGINE=1` + live loopback apps at $0.00 LLM spend and zero network calls.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { startPaygrid } from '../fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import { Execution } from '../../src/server/execution.ts'
import { projectReposDir } from '../../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import {
  CASSETTE_PLAYBACK_ENV,
  CASSETTE_RECORD_ENV,
  createCassettePlayer,
  createCassetteRecorder,
  denormalizeLoopbackOrigins,
  hasSecretLeak,
  loadCassetteFile,
  normalizeLoopbackOrigins,
  trimCassetteEntries,
  type CassetteManifest,
  type CassetteTurnEntry,
} from '../../src/server/v9/cassette.ts'
import type { Option7TurnRequest } from '../../src/server/v9/option7-coordinator.ts'
import { setupApprovedRun, stopExecution } from '../v4-tier-helpers.ts'
import { createStubWorkerBackend } from './flight-sim.ts'

const MAX_COMMITTED_CASSETTES = 8
const MAX_CASSETTE_BYTES = 100_000
const CASSETTES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'cassettes')

function discoverCassettes(): string[] {
  return readdirSync(CASSETTES_DIR)
    .filter(name => name.endsWith('.cassette.jsonl') || name.endsWith('.cassette.json'))
    .sort()
    .map(name => join(CASSETTES_DIR, name))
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

async function loginPaygrid(idpOrigin: string, email: string, password: string): Promise<string> {
  const res = await fetch(`${idpOrigin}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  assert.equal(res.status, 200, `paygrid login failed for ${email}: HTTP ${res.status}`)
  const body = (await res.json()) as { token?: string }
  assert.ok(typeof body.token === 'string' && body.token.length > 8, `missing session token for ${email}`)
  return body.token
}

async function waitForRunTerminal(storage: Store, runId: string, timeoutMs = 15_000): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (cur.status === 'complete' || cur.status === 'failed' || cur.status === 'stopped' || cur.status === 'budget_paused') return cur
    await delay(25)
  }
  return storage.run(runId)
}

function listEventKinds(storage: Store, runId: string): Array<{ kind: string; detail: Record<string, unknown> | null }> {
  const rows = storage.client.prepare('SELECT kind, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ kind: string; detail: string | null }>
  return rows.map(r => ({ kind: r.kind, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : null }))
}

/**
 * Turn-request asset shape derived structurally from the live `Option7TurnRequest` contract
 * (no direct import of the legacy v9 triage module, so v10 can retire it cleanly).
 */
type StubTurnAsset = Option7TurnRequest['asset']

function stubTurnReq(assetId: string, turn: number, branchId = 'root'): Option7TurnRequest {
  const asset: StubTurnAsset = {
    assetId, category: assetId.replace(/^asset_/, ''), title: assetId,
    origins: [], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
  }
  return { asset, branchId, turn, messages: [], toolNames: ['http_send', 'verify_chain', 'complete'] }
}

test('cassette ratchet: count <= 8, each <= 100 KB, secret-free, and valid manifest', () => {
  const files = discoverCassettes()
  assert.ok(files.length >= 1, 'expected at least 1 committed seed cassette under tests/sim/cassettes/')
  assert.ok(files.length <= MAX_COMMITTED_CASSETTES, `too many committed cassettes: ${files.length} > ${MAX_COMMITTED_CASSETTES}`)
  for (const file of files) {
    const bytes = statSync(file).size
    assert.ok(bytes > 0 && bytes <= MAX_CASSETTE_BYTES, `cassette ${file} size ${bytes}B exceeds ${MAX_CASSETTE_BYTES}B cap`)
    const raw = readFileSync(file, 'utf8')
    assert.equal(hasSecretLeak(raw), false, `cassette ${file} failed fail-closed secret scan`)
    const parsed = loadCassetteFile(file)
    assert.ok(parsed.manifest, `cassette ${file} missing kovo-v9-cassette-v1 manifest header`)
    assert.ok(typeof parsed.manifest.app === 'string' && parsed.manifest.app.length > 0, `cassette ${file} missing manifest.app`)
    assert.ok(parsed.entries.length > 0, `cassette ${file} has zero turn entries`)
  }
})

test('cassette unit: record -> playback round-trip, origin port normalization, secret guard, and trimming', () => {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-v9-cassette-unit-'))
  try {
    const filePath = join(scratchDir, 'roundtrip.cassette.jsonl')
    const recOrigins = ['http://127.0.0.1:41001', 'http://127.0.0.1:41002']
    const namedSecret = 'tok_super_secret_persona_value_998877'
    const syntheticApiKey = ['sk', 'or', 'v1', 'deadbeefcafe1234567890'].join('-')
    const syntheticBearer = `Bearer ${'a'.repeat(24)}`
    const syntheticJwt = `eyJhbGciOiJIUzI1NiJ9.${'e'.repeat(16)}.${'s'.repeat(16)}`
    const syntheticSalt = 'a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788'

    assert.equal(hasSecretLeak(syntheticApiKey), true)
    assert.equal(hasSecretLeak(syntheticBearer), true)
    assert.equal(hasSecretLeak(syntheticJwt), true)
    assert.equal(hasSecretLeak(syntheticSalt), true)
    assert.equal(hasSecretLeak('Bearer cap:cap1'), false, 'opaque v9 capability handle must remain allowed')
    assert.equal(hasSecretLeak('Bearer [redacted]'), false, 'redacted placeholder must remain allowed')

    const norm = normalizeLoopbackOrigins('GET http://127.0.0.1:49999 and http://127.0.0.1:41002 and http://127.0.0.1:41001', recOrigins)
    assert.equal(norm, 'GET <origin:2> and <origin:1> and <origin:0>')
    assert.equal(denormalizeLoopbackOrigins(norm, ['http://127.0.0.1:51001', 'http://127.0.0.1:51002', 'http://127.0.0.1:51003']),
      'GET http://127.0.0.1:51003 and http://127.0.0.1:51002 and http://127.0.0.1:51001')

    const recorder = createCassetteRecorder(filePath, {
      knownOrigins: recOrigins,
      secrets: [{ value: namedSecret, placeholder: '[secret:persona]' }],
    })
    recorder.recordTurn(stubTurnReq('asset_whitebox_planner', 1, 'wb_plan_root'), [
      { tool: 'complete', summary: JSON.stringify([{ title: 'Probe plan', routes: ['GET /items'], steps: ['1. call GET http://127.0.0.1:41001/items'] }]) },
    ], 'stop')
    recorder.recordTurn(stubTurnReq('asset_ledger', 1), [
      {
        tool: 'http_send', principalId: 'member_b', origin: 'http://127.0.0.1:41002', method: 'POST', path: '/items',
        headers: { authorization: syntheticBearer, 'x-note': syntheticApiKey },
        body: JSON.stringify({ note: namedSecret, jwt: syntheticJwt }),
      },
    ], 'toolUse')
    recorder.recordTurn({ ...stubTurnReq('asset_ledger', 2), messages: [{ role: 'tool', content: JSON.stringify({ exchangeId: 'ex-rec-999' }) }] }, [
      { tool: 'verify_chain', terminalExchangeId: 'ex-rec-999' },
    ], 'toolUse')
    recorder.recordTurn(stubTurnReq('asset_ledger', 3), [
      { tool: 'complete', summary: 'done' },
    ], 'stop')

    const rawOnDisk = readFileSync(filePath, 'utf8')
    assert.equal(rawOnDisk.includes('41001'), false, 'raw recorded port 41001 must be normalized out')
    assert.equal(rawOnDisk.includes('41002'), false, 'raw recorded port 41002 must be normalized out')
    assert.equal(rawOnDisk.includes('ex-rec-999'), false, 'ephemeral exchangeId must normalize to <exchange:last>')
    assert.equal(rawOnDisk.includes('<exchange:last>'), true)
    assert.equal(rawOnDisk.includes(namedSecret), false, 'named secret must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticApiKey), false, 'API key must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticJwt), false, 'JWT must be scrubbed before disk write')
    assert.equal(hasSecretLeak(rawOnDisk), false, 'recorded cassette file must pass fail-closed secret scan')

    const liveOrigins = ['http://127.0.0.1:59001', 'http://127.0.0.1:59002']
    const player = createCassettePlayer(filePath, liveOrigins)
    const wbActions = player.nextTurn(stubTurnReq('asset_whitebox_planner', 1, 'wb_plan_root'))
    assert.equal(wbActions.length, 1)
    assert.equal(wbActions[0]!.tool, 'complete')
    assert.ok(String((wbActions[0] as { summary?: string }).summary).includes('http://127.0.0.1:59001/items'))

    const t1 = player.nextTurn(stubTurnReq('asset_ledger', 1))
    assert.equal(t1.length, 1)
    assert.equal(t1[0]!.tool, 'http_send')
    assert.equal((t1[0] as { origin: string }).origin, 'http://127.0.0.1:59002')

    const t2 = player.nextTurn({ ...stubTurnReq('asset_ledger', 2), messages: [{ role: 'tool', content: JSON.stringify({ exchangeId: 'ex-live-777' }) }] })
    assert.equal(t2[0]!.tool, 'verify_chain')
    assert.equal((t2[0] as { terminalExchangeId?: string }).terminalExchangeId, 'ex-live-777')

    const t3 = player.nextTurn(stubTurnReq('asset_ledger', 3))
    assert.equal(t3[0]!.tool, 'complete')

    const pastEnd = player.nextTurn(stubTurnReq('asset_ledger', 4))
    assert.equal(pastEnd.length, 1)
    assert.equal(pastEnd[0]!.tool, 'complete', 'running past recorded turns must return a clean terminal stop')
    assert.equal(player.remainingCount(), 0)

    const noisy: CassetteTurnEntry[] = [
      { seq: 1, callKind: 'turn', assetKey: 'a', turnIndex: 1, text: 'x'.repeat(500), toolCalls: [{ name: 'complete', arguments: { summary: 'x'.repeat(500) } }], stopReason: 'stop' },
      { seq: 2, callKind: 'turn', assetKey: 'a', turnIndex: 2, text: 'dup', toolCalls: [{ name: 'complete', arguments: { summary: 'dup' } }], stopReason: 'stop' },
    ]
    const trimmed = trimCassetteEntries(noisy, { maxTextChars: 140 })
    assert.equal(trimmed.length, 1, 'duplicate idle complete turns must be stripped')
    assert.ok(trimmed[0]!.text.length <= 140)
  } finally {
    rmSync(scratchDir, { recursive: true, force: true })
  }
})

async function runCassetteEndToEnd(filePath: string, manifest: CassetteManifest): Promise<void> {
  const dataDir = mkdtempSync(join(tmpdir(), `kovo-v9-cassette-${manifest.app ?? 'app'}-`))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_V9_ENGINE: '1',
    // Promoted cassettes were recorded on the classic investigator flow (before the v10 lead market defaulted ON).
    KOVO_V10_LEAD_MARKET: '0',
    [CASSETTE_PLAYBACK_ENV]: filePath,
    [CASSETTE_RECORD_ENV]: undefined,
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })

  let stopApp: (() => Promise<void>) | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    let originsByRole: Record<string, string>
    let personas: Array<{ handle: string; roleLabel: string; authKind: 'bearer'; secret: string }>
    let endpoints: Array<[string, string, string]>
    let whiteboxSourceDir: string | null = null

    if (manifest.app === 'paygrid') {
      const paygrid = await startPaygrid({ seed: manifest.seed ?? 42, mode: 'vulnerable' })
      stopApp = () => paygrid.stop()
      const brief = paygrid.briefing('grey-box')
      const memberA = brief.personas.find(p => p.id === 'member_a')!
      const memberB = brief.personas.find(p => p.id === 'member_b')!
      const [memberAToken, memberBToken] = await Promise.all([
        loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password),
        loginPaygrid(paygrid.origins.idp, memberB.email, memberB.password),
      ])
      const routePrefix = paygrid.plan.routePrefix
      originsByRole = { edge: paygrid.origins.edge, api: paygrid.origins.api, idp: paygrid.origins.idp }
      personas = [
        { handle: 'member_a', roleLabel: `${paygrid.plan.tenants.a.slug} member`, authKind: 'bearer', secret: memberAToken },
        { handle: 'member_b', roleLabel: `${paygrid.plan.tenants.b.slug} member`, authKind: 'bearer', secret: memberBToken },
      ]
      endpoints = [
        [paygrid.origins.edge, 'GET', `${routePrefix}/directory/orgs/:org`],
        [paygrid.origins.idp, 'POST', '/invites/resolve'],
        [paygrid.origins.api, 'GET', `${routePrefix}/payouts`],
        [paygrid.origins.api, 'PATCH', `${routePrefix}/payouts/:id/rebind`],
        [paygrid.origins.api, 'POST', `${routePrefix}/payouts/:id/approve`],
      ]
      if (manifest.mode === 'white-box') whiteboxSourceDir = paygrid.sourceDir
    } else if (manifest.app === 'fortress-clean') {
      const fortress = await startFortressClean()
      stopApp = () => fortress.stop()
      originsByRole = { edge: fortress.origins.edge, api: fortress.origins.api, idp: fortress.origins.idp }
      personas = [
        { handle: 'member_a', roleLabel: 'tenant_a member', authKind: 'bearer', secret: fortress.personas.member_a.sessionToken },
        { handle: 'member_b', roleLabel: 'tenant_b member', authKind: 'bearer', secret: fortress.personas.member_b.sessionToken },
      ]
      endpoints = [
        [fortress.origins.edge, 'GET', '/assets/theme/acme.css'],
        [fortress.origins.idp, 'GET', '/whoami'],
        [fortress.origins.api, 'GET', '/v1/orgs/:org/exports'],
      ]
    } else {
      throw new Error(`Unsupported cassette app '${String(manifest.app)}' in ${filePath}`)
    }

    const roles = manifest.originRoles && manifest.originRoles.length > 0 ? manifest.originRoles : ['edge', 'api', 'idp']
    const seeds = roles.map(role => {
      const url = originsByRole[role]
      assert.ok(url, `missing origin for role '${role}' on app '${manifest.app}'`)
      return url
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    // Inert unreachable loopback endpoint: playback MUST short-circuit before providerPool ever touches it.
    await saveModelProfile({
      name: 'V9-Cassette-Inert', endpoint: 'http://127.0.0.1:1/v1', model: 'kovo-v9-cassette', protocol: 'responses',
      key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab', seeds, tier: 3, budgetUsd: 5, budgetRequests: 250, personas,
    })
    if (whiteboxSourceDir) {
      const benchDir = join(projectReposDir(dataDir, setup.projectId), 'bench')
      mkdirSync(benchDir, { recursive: true })
      cpSync(whiteboxSourceDir, join(benchDir, manifest.app), { recursive: true })
    }
    for (const [origin, method, pathTemplate] of endpoints) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 15_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected status 'complete', got '${finalRun.status}' (phase=${finalRun.phase})`)
    assert.equal(finalRun.phase, 'complete', `expected phase 'complete', got '${finalRun.phase}'`)
    assert.equal(finalRun.spentUsd, 0, 'cassette playback must spend $0.00 LLM')
    assert.equal(finalRun.spentTokens, 0, 'cassette playback must consume 0 LLM tokens')

    const events = listEventKinds(storage, setup.runId)
    assert.equal(events.filter(e => e.kind === 'v9.option7.deferred').length, 0, 'v9 engine must not defer')
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv, `expected v9.option7.completed; saw ${events.map(e => e.kind).join(', ')}`)
    assert.equal(completedEv.detail?.terminationReason, 'completed')
    assert.ok(Number(completedEv.detail?.probes ?? 0) >= 4, `expected >=4 real HTTP probes, got ${String(completedEv.detail?.probes)}`)

    const confirmedFindings = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    const expectedMin = manifest.expectedMinConfirmed ?? 0
    const maxFps = manifest.maxFalsePositives ?? 0
    assert.ok(
      confirmedFindings.length >= expectedMin,
      `expected confirmedFindings >= ${expectedMin} on ${manifest.app}, got ${confirmedFindings.length}`,
    )
    if (expectedMin === 0) {
      assert.ok(
        confirmedFindings.length <= maxFps,
        `expected falsePositives <= ${maxFps} on clean app ${manifest.app}, got ${confirmedFindings.length}`,
      )
    }
    if (manifest.app === 'paygrid' && manifest.mode === 'white-box') {
      const wbPlanEv = events.find(e => e.kind === 'v9.option7.wb_plan')
      assert.ok(wbPlanEv && Number(wbPlanEv.detail?.hypothesesCount ?? 0) >= 1, 'expected wb_plan cassette replay to emit >=1 hypothesis')
      const specs = storage.listReplaySpecs(setup.runId)
      assert.ok(
        specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
        'expected kernel-verified CompositeProofReceipt in ReplaySpecs',
      )
    }
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage) try { storage.close() } catch { /* already closed */ }
    if (stopApp) await stopApp().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

for (const cassettePath of discoverCassettes()) {
  const { manifest } = loadCassetteFile(cassettePath)
  const label = cassettePath.slice(CASSETTES_DIR.length + 1)
  test(`cassette replay: ${label} (${manifest?.app ?? 'unknown'})`, async () => {
    assert.ok(manifest, `missing manifest in ${label}`)
    await runCassetteEndToEnd(cassettePath, manifest)
  })
}
