/**
 * Shared `$0`-LLM cassette replay harness for `scripts/sim-gate.sh` suites.
 *
 * Replays one committed cassette end-to-end through the REAL `Execution` + live loopback apps: the cassette is served
 * by Synth-LLM's `replayCassettePolicy` over the real `/v1/responses` SSE wire (full provider path, `$0`-cost
 * profile; no in-process driver bypass). Enforces the common replay invariants ($0 spend, run complete,
 * `v9.option7.completed`, confirmed/FP floors) and returns a secret-free structured snapshot (events, findings,
 * durable-transcript tool calls) captured BEFORE teardown. Every committed cassette replays under the production
 * default profile (`v10-default-on`: no Recall env flag set).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { startPaygrid } from '../fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import { Execution } from '../../src/server/execution.ts'
import { projectReposDir } from '../../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import { CASSETTE_PLAYBACK_ENV, CASSETTE_RECORD_ENV } from '../../src/server/core/config/schema.ts'
import { replayCassettePolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { loadCassetteFile, type CassetteManifest } from '../../src/server/engine/cassette.ts'
import { readWorkerSession } from '../../src/server/worker-session-reader.ts'
import { setupApprovedRun, stopExecution } from '../v4-tier-helpers.ts'
import { createStubWorkerBackend } from './flight-sim.ts'

export const MAX_COMMITTED_CASSETTES = 8
export const MAX_CASSETTE_BYTES = 100_000
export const CASSETTES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'cassettes')

/**
 * The Recall env flags flipped default-ON in cf62a8cf, all since retired (Plan M1-M3): the Lead Market, matrix sweep,
 * policy leads and browser discovery are unconditional stages that read no env, so setting any of these is a no-op.
 */
export const RETIRED_RECALL_FLAGS = ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V10_POLICY_LEADS', 'KOVO_V9_BROWSER_DISCOVERY'] as const

export type RecallProfile = 'v10-default-on'
export const DEFAULT_ON_RECALL_PROFILE: RecallProfile = 'v10-default-on'

/** Env overrides per profile; every Recall v10 flag is pinned explicitly (value or `undefined` = unset). */
export const RECALL_PROFILE_ENV: Readonly<Record<RecallProfile, Readonly<Record<string, string | undefined>>>> = {
  'v10-default-on': {},
}

/**
 * Hermetic `$0` sim gate: real Chromium is hidden (same missing-path sentinel convention as the backend fast gate),
 * so the default-ON browser-discovery stage is still built and attempted but fails soft in milliseconds instead of
 * spending seconds on a browser launch. Real-Chromium discovery is certified by the Layer 1 UI E2E, not here.
 */
export const SIM_GATE_NO_CHROMIUM = '/nonexistent/kovo-sim-gate-has-no-chromium--browser-discovery-is-certified-by-layer1-ui-e2e'

export interface DiscoveredCassette {
  readonly path: string
  readonly label: string
  readonly manifest: CassetteManifest | null
  readonly profile: RecallProfile
}

/** Recall profile a cassette was recorded under (manifest `recallProfile`; the retired pre-flip profile fails closed). */
export function cassetteRecallProfile(manifest: CassetteManifest | null): RecallProfile {
  const raw = (manifest as { recallProfile?: unknown } | null)?.recallProfile
  if (raw === 'v10-default-on') return raw
  throw new Error(`Unsupported cassette recallProfile '${String(raw)}' (fail-closed; only 'v10-default-on' replays).`)
}

export function discoverCassettes(): DiscoveredCassette[] {
  return readdirSync(CASSETTES_DIR)
    .filter(name => name.endsWith('.cassette.jsonl') || name.endsWith('.cassette.json'))
    .sort()
    .map(name => {
      const path = join(CASSETTES_DIR, name)
      const { manifest } = loadCassetteFile(path)
      return { path, label: name, manifest, profile: cassetteRecallProfile(manifest) }
    })
}

export function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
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

export interface ReplayEvent { readonly kind: string; readonly detail: Record<string, unknown> | null }

function listEventKinds(storage: Store, runId: string): ReplayEvent[] {
  const rows = storage.client.prepare('SELECT kind, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ kind: string; detail: string | null }>
  return rows.map(r => ({ kind: r.kind, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : null }))
}

/** Durable-transcript tool call (name + bounded result preview), read from `agent-sessions/<session_id>.sqlite`. */
export interface ReplayTranscriptTool { readonly turn: number; readonly name: string; readonly resultPreview: string }

export interface CassetteReplayOutcome {
  readonly events: readonly ReplayEvent[]
  readonly completed: Record<string, unknown>
  readonly confirmedCount: number
  readonly inlineKernelConfirmedSpecs: number
  readonly v9WorkerTurnsUsed: number
  readonly transcriptTools: readonly ReplayTranscriptTool[]
}

const V9_WORKER_TITLE = 'Option 7 v9 Engine'

/** Replay one cassette through the real `Execution` under `profile`, enforce shared invariants, and return a structured snapshot. */
export async function replayCassetteThroughExecution(filePath: string, manifest: CassetteManifest, profile: RecallProfile): Promise<CassetteReplayOutcome> {
  const dataDir = mkdtempSync(join(tmpdir(), `kovo-v9-cassette-${manifest.app ?? 'app'}-`))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_V9_ENGINE: '1',
    PLAYWRIGHT_BROWSERS_PATH: SIM_GATE_NO_CHROMIUM,
    ...RECALL_PROFILE_ENV[profile],
    [CASSETTE_PLAYBACK_ENV]: undefined,
    [CASSETTE_RECORD_ENV]: undefined,
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })

  let stopApp: (() => Promise<void>) | null = null
  const synth = await createSynthLlmServer()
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

    const policy = replayCassettePolicy(filePath, seeds)
    synth.registerSession('replay', { policy, seed: 1, secrets: personas.map(p => p.secret) })
    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    // `$0`-cost profile on the Synth-LLM replay session: every cassette turn crosses the real provider SSE path.
    await saveModelProfile({
      name: 'V9-Cassette-Replay', endpoint: synth.baseUrlFor('replay'), model: 'kovo-v9-cassette', protocol: 'responses',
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
    assert.equal(finalRun.spentUsd, 0, 'cassette replay must spend $0.00 LLM')
    assert.ok(policy.served() >= 1, 'cassette entries must be served over the real SSE wire')
    const wire = synth.getTelemetry('replay')
    assert.ok(wire.sseStreamsCompleted > 0, 'replayed turns must complete real /v1/responses SSE streams')
    assert.equal(wire.secretLeaksDetected, 0, 'no persona secret may reach the model wire')

    const events = listEventKinds(storage, setup.runId)
    assert.equal(events.filter(e => e.kind === 'v9.option7.deferred').length, 0, 'v9 engine must not defer')
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv?.detail, `expected v9.option7.completed; saw ${events.map(e => e.kind).join(', ')}`)
    assert.equal(completedEv.detail.terminationReason, 'completed')
    assert.ok(Number(completedEv.detail.probes ?? 0) >= 4, `expected >=4 real HTTP probes, got ${String(completedEv.detail.probes)}`)

    const confirmedFindings = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    const expectedMin = manifest.expectedMinConfirmed ?? 0
    const maxFps = manifest.maxFalsePositives ?? 0
    assert.ok(
      confirmedFindings.length >= expectedMin,
      `expected confirmedFindings >= ${expectedMin} on ${manifest.app} (${profile}), got ${confirmedFindings.length}`,
    )
    if (expectedMin === 0) {
      assert.ok(
        confirmedFindings.length <= maxFps,
        `expected falsePositives <= ${maxFps} on clean app ${manifest.app} (${profile}), got ${confirmedFindings.length}`,
      )
    }
    const inlineKernelConfirmedSpecs = storage.listReplaySpecs(setup.runId).filter(s =>
      s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true,
    ).length

    const v9Worker = storage.workerList(setup.runId).find(w => w.title === V9_WORKER_TITLE)
    const transcriptTools: ReplayTranscriptTool[] = []
    if (v9Worker && v9Worker.turnsUsed > 0) {
      for (const turn of readWorkerSession(storage, setup.runId, v9Worker.id).turns) {
        for (const tool of turn.tools) transcriptTools.push({ turn: turn.turn, name: tool.name, resultPreview: tool.resultPreview ?? '' })
      }
    }

    return {
      events,
      completed: completedEv.detail,
      confirmedCount: confirmedFindings.length,
      inlineKernelConfirmedSpecs,
      v9WorkerTurnsUsed: v9Worker?.turnsUsed ?? 0,
      transcriptTools,
    }
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage) try { storage.close() } catch { /* already closed */ }
    if (stopApp) await stopApp().catch(() => undefined)
    await synth.close().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
}
