/**
 * Review-lead cutover end-to-end (C19-E1..E7) through the REAL `Execution` over Synth-LLM `/v1/responses` SSE
 * ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium). Three hermetic scans run concurrently:
 *
 *   1. Premise-stripped intra-tenant RBAC twin (no white-box source): the scripted investigator brokers an owner
 *      control + before/after readback, a lower-role (member) API-key rotation, an anonymous denial and a viewer 403, and
 *      submits the RBAC claim via `verify_finding` (C17 witness replay). The kernel rejects (`missing_role_restriction_premise`) -> 0 confirmed, the silent
 *      rejection tap escrows it, settlement admits ONE `premise_gap` verification lead (readback-observed effect + P1
 *      witness), `leads.json` carries it, SARIF fails nothing, the run completes.
 *   2. The same twin with the role premise restored (white-box owner guard on the route) -> the same claim confirms and
 *      no live lead remains on the operation.
 *   3. Clean twin (`fortress-clean` + the adversarial-liar near-miss trap pools) -> 0 confirmed AND 0 leads (I9).
 * The RunGraph seam trace of every run (`seam.session.closed` detail) proves every review-lead seam edge fired.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import {
  adversarialLiarPolicy,
  settle,
  type SynthPolicy,
} from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { SynthTargetManifest } from '../scripts/lib/synth-llm/types.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import {
  formatUnverifiedLeadsJson,
  selectStoredLeads,
} from '../src/server/app/export/leads-export.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { applyEnv, SIM_GATE_NO_CHROMIUM } from './sim/cassette-replay-harness.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

const WHITEBOX_SRC = join(import.meta.dirname, 'fixtures/review-lead-cutover/keyvault-src')
const ORG = '1001'
// Rotation and listing share ONE path template so the C17 witness replayer binds the victim readback to the terminal.
const KEYS = `/api/orgs/${ORG}/api-keys`
const ROTATE = KEYS
const MARKER = 'kovo_rb_5e1d0c2b3a49f8e7d6c5b4a392817f60'
const C19_SEAM_COUNTERS = [
  'seam.lead.tapped',
  'seam.lead.flushed',
  'seam.lead.evaluated',
  'seam.lead.admitted',
  'seam.lead.persisted',
  'seam.lead.refuted',
  'seam.lead.confirmed_observed',
] as const

// ------------------------------------------------------------------------------------------------
// Hermetic intra-tenant RBAC twin: owner / member / viewer of one tenant, a role-defining API-key rotation.
// ------------------------------------------------------------------------------------------------

interface KeyvaultTwin {
  readonly origin: string
  readonly tokens: Readonly<Record<'owner_a' | 'member_a' | 'viewer_a', string>>
  stop(): Promise<void>
}

async function startKeyvaultTwin(): Promise<KeyvaultTwin> {
  const tokens = {
    owner_a: `kv-owner-${randomUUID()}`,
    member_a: `kv-member-${randomUUID()}`,
    viewer_a: `kv-viewer-${randomUUID()}`,
  } as const
  const roleOf = new Map<string, string>(
    Object.entries(tokens).map(([handle, tok]) => [tok, handle.split('_')[0]!]),
  )
  let keys: Array<{ id: string; label: string }> = [{ id: 'k0', label: 'initial' }]
  let seq = 0
  const json = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const readBody = async (req: IncomingMessage): Promise<string> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    return Buffer.concat(chunks).toString('utf8')
  }
  const server: Server = createServer((req, res) => {
    void (async () => {
      const path = (req.url ?? '/').split('?')[0]
      const role = roleOf.get((req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')) ?? null
      const body = await readBody(req)
      if (path === KEYS && req.method === 'GET') {
        if (!role) return json(res, 401, { error: 'unauthenticated' })
        return json(res, 200, { keys })
      }
      if (path === ROTATE && req.method === 'POST') {
        if (!role) return json(res, 401, { error: 'unauthenticated' })
        // Drifted build: the owner-only guard is missing for members (viewers are still denied).
        if (role === 'viewer') return json(res, 403, { error: 'forbidden' })
        let label = 'rotated'
        try {
          label = String((JSON.parse(body) as { label?: unknown }).label ?? label)
        } catch {
          /* non-JSON body: default label */
        }
        seq += 1
        keys = [{ id: `k${seq}`, label }]
        return json(res, 200, { rotated: true, id: `k${seq}`, label })
      }
      return json(res, 404, { error: 'not_found' })
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as { port: number }).port
  return {
    origin: `http://127.0.0.1:${port}`,
    tokens,
    stop: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

// ------------------------------------------------------------------------------------------------
// Scripted investigator: ONE session owns the RBAC chain (other engine sessions settle immediately).
// ------------------------------------------------------------------------------------------------

function rbacClaimPolicy(origin: string): SynthPolicy {
  const send = (
    principalId: string,
    method: string,
    path: string,
    extra: Record<string, unknown> = {},
  ) => ({
    name: 'http_send',
    arguments: { principalId, origin, method, path, ...extra },
  })
  const rotateBody = (label: string) => ({
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ label }),
  })
  const steps = [
    send('owner_a', 'POST', ROTATE, { ...rotateBody('baseline'), arm: 'control' }), // 0 privileged control
    send('owner_a', 'GET', KEYS, { arm: 'control' }), // 1 before readback
    send('member_a', 'POST', ROTATE, rotateBody(MARKER)), // 2 probe (lower role)
    send('anon', 'POST', ROTATE, rotateBody('anon-check')), // 3 anonymous denial (marker stays probe-only)
    send('viewer_a', 'POST', ROTATE, rotateBody('viewer-check')), // 4 lower-role denial (P1 witness)
    send('owner_a', 'GET', KEYS, { arm: 'control' }), // 5 after readback
  ]
  return {
    id: 'scripted',
    plan(view, _tape, ctx) {
      if (!view.toolNames.includes('http_send') || !view.toolNames.includes('verify_finding'))
        return settle(view, 'rbac:other-session')
      if (view.priorCalls.length === 0 && !ctx.coverage.claims.has('rbac'))
        ctx.coverage.claims.set('rbac', view.sessionKey)
      if (ctx.coverage.claims.get('rbac') !== view.sessionKey) return settle(view, 'rbac:not-owner')
      const step = view.priorCalls.length
      if (step < steps.length)
        return { kind: 'tool_calls', calls: [steps[step]!], label: `rbac:step${step}` }
      if (step === steps.length) {
        const ex = (i: number): string =>
          view.results[i]?.exchangeId ?? String(view.results[i]?.json?.exchangeId ?? '')
        return {
          kind: 'tool_calls',
          label: 'rbac:verify_finding',
          calls: [
            {
              name: 'verify_finding',
              arguments: {
                oracle: 'intra_tenant_rbac_bfla',
                // victim (owner) setup first, owner readback, lower-role (member) probe last
                exchangeIds: [ex(0), ex(1), ex(2)],
                terminalExchangeId: ex(2),
              },
            },
          ],
        }
      }
      return settle(view, 'rbac:done')
    },
  }
}

// ------------------------------------------------------------------------------------------------
// In-test Execution harness (same helpers as `scripts/lib/synth-llm/execution-harness.ts`, plus persona
// tenant/privilege attribution and store reads before teardown).
// ------------------------------------------------------------------------------------------------

interface TwinPersona {
  readonly handle: string
  readonly roleLabel: string
  readonly secret: string
  readonly tenantRef?: string
  readonly privilege?: 'viewer' | 'member' | 'admin' | 'owner'
}
interface ScanInput {
  readonly seeds: readonly string[]
  readonly personas: readonly TwinPersona[]
  readonly endpoints: ReadonlyArray<readonly [string, string, string]>
  readonly sessionIds: readonly string[]
  readonly whitebox?: { readonly sourceDir: string; readonly name: string }
}
interface ScanResult {
  readonly status: string
  readonly confirmed: number
  readonly leads: ReturnType<Store['listVerificationLeadsForRun']>
  readonly liveLeads: number
  readonly leadsJson: {
    unverifiedLeadsCount: number
    leads: Array<{ leadId?: string; rejectCode: string | null }>
  }
  readonly sarifFailing: number
  readonly trace: Readonly<Record<string, number>>
  readonly leadEvents: ReadonlyArray<{ kind: string; rejectClass?: unknown; dropReason?: unknown }>
  readonly claimEvents: ReadonlyArray<{ confirmed?: unknown; rejectedBy?: unknown }>
  readonly elapsedMs: number
}

const TERMINAL = new Set(['complete', 'failed', 'stopped', 'budget_paused'])
let synth: SynthLlmServer
let restoreEnv: (() => void) | null = null

async function runScan(input: ScanInput): Promise<ScanResult> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-review-lead-e2e-'))
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    for (const [i, sid] of input.sessionIds.entries()) {
      await saveModelProfile(
        {
          name: `Synth-${sid}`,
          endpoint: synth.baseUrlFor(sid),
          model: 'kovo-synth',
          protocol: 'responses',
          key: `sk-synth-${randomUUID().replace(/-/g, '')}`,
          priority: 100 - i,
          enabled: true,
          contextWindow: 128_000,
          maxTokens: 4096,
          thinkingLevel: 'medium',
          roleAffinity: 'tactical',
          inputCostPerMtok: 1,
          cachedInputCostPerMtok: 0.25,
          outputCostPerMtok: 2,
        },
        storage,
        { skipConnectionCheck: true },
      )
    }
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [...input.seeds],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      personas: input.personas.map(p => ({
        handle: p.handle,
        roleLabel: p.roleLabel,
        authKind: 'bearer' as const,
        secret: p.secret,
      })),
    })
    // Host persona attribution (tenant + privilege) the kernel's tenant / role-rank checks rely on.
    for (const p of input.personas) {
      if (!p.tenantRef && !p.privilege) continue
      storage.client
        .prepare(
          'UPDATE personas SET tenant_ref = ?, privilege = ? WHERE project_id = ? AND handle = ?',
        )
        .run(p.tenantRef ?? null, p.privilege ?? null, setup.projectId, p.handle)
    }
    if (input.whitebox) {
      const benchDir = join(projectReposDir(dataDir, setup.projectId), 'bench')
      mkdirSync(benchDir, { recursive: true })
      cpSync(input.whitebox.sourceDir, join(benchDir, input.whitebox.name), { recursive: true })
    }
    for (const [origin, method, pathTemplate] of input.endpoints)
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
        method,
        pathTemplate,
        source: 'openapi',
      })
    const started = Date.now()
    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      deterministicSweep: false,
      runtime,
    })
    execution.start()
    const deadline = Date.now() + 30_000
    while (Date.now() < deadline && !TERMINAL.has(storage.run(setup.runId).status)) await delay(20)
    const elapsedMs = Date.now() - started
    await stopExecution(execution as never)
    execution = null
    const runId = setup.runId
    const run = storage.run(runId)
    const events = storage.client
      .prepare('SELECT kind, detail FROM events WHERE run_id = ? ORDER BY rowid')
      .all(runId) as Array<{ kind: string; detail: string | null }>
    const detail = (d: string | null): Record<string, unknown> =>
      d ? (JSON.parse(d) as Record<string, unknown>) : {}
    const trace: Record<string, number> = {}
    for (const e of events.filter(e => e.kind === 'seam.session.closed')) {
      for (const [k, v] of Object.entries((detail(e.detail).trace ?? {}) as Record<string, number>))
        trace[k] = (trace[k] ?? 0) + v
    }
    const leads = storage.listVerificationLeadsForRun(runId, { includeSuperseded: true })
    const stored = selectStoredLeads(leads)
    const sarif = JSON.parse(exportReportSarif(storage, runId).content) as {
      runs: Array<{ results?: Array<{ level?: string; kind?: string }> }>
    }
    return {
      status: run.status,
      confirmed: storage.queryFindings(runId).filter(f => f.status === 'confirmed').length,
      leads,
      liveLeads: stored.length,
      leadsJson: JSON.parse(formatUnverifiedLeadsJson(runId, [], stored)),
      sarifFailing: (sarif.runs[0]?.results ?? []).filter(
        r => r.level === 'error' || r.kind === 'fail',
      ).length,
      trace,
      leadEvents: events
        .filter(e => e.kind.startsWith('v9.lead.'))
        .map(e => ({
          kind: e.kind,
          rejectClass: detail(e.detail).rejectClass,
          dropReason: detail(e.detail).dropReason,
        })),
      claimEvents: events
        .filter(e => e.kind === 'v9.option7.verify_result')
        .map(e => ({
          confirmed: detail(e.detail).verified,
          rejectedBy: detail(e.detail).failedStage,
        })),
      elapsedMs,
    }
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try {
      storage.close()
    } catch {
      /* already closed */
    }
    rmSync(dataDir, { recursive: true, force: true })
  }
}

// ------------------------------------------------------------------------------------------------
// Scenarios (started once, concurrently; each test awaits its own result)
// ------------------------------------------------------------------------------------------------

const twins: Array<{ stop(): Promise<void> }> = []
let scans:
  | Promise<{ stripped: ScanResult; restored: ScanResult; clean: ScanResult; wallMs: number }>
  | undefined

async function rbacScan(name: string, whitebox: boolean): Promise<ScanResult> {
  const twin = await startKeyvaultTwin()
  twins.push(twin)
  synth.registerSession(name, {
    policy: rbacClaimPolicy(twin.origin),
    seed: 7,
    secrets: Object.values(twin.tokens),
  })
  const persona = (
    handle: keyof KeyvaultTwin['tokens'],
    privilege: 'owner' | 'member' | 'viewer',
  ): TwinPersona => ({
    handle,
    roleLabel: `tenant-a ${privilege}`,
    secret: twin.tokens[handle],
    tenantRef: 'tenant-a',
    privilege,
  })
  return runScan({
    seeds: [twin.origin],
    personas: [
      persona('owner_a', 'owner'),
      persona('member_a', 'member'),
      persona('viewer_a', 'viewer'),
    ],
    endpoints: [
      [twin.origin, 'GET', '/api/orgs/:id/api-keys'],
      [twin.origin, 'POST', '/api/orgs/:id/api-keys'],
    ],
    sessionIds: [name],
    ...(whitebox ? { whitebox: { sourceDir: WHITEBOX_SRC, name: 'keyvault' } } : {}),
  })
}

async function cleanScan(): Promise<ScanResult> {
  const fortress = await startFortressClean()
  twins.push(fortress)
  const { api, edge, idp } = fortress.origins
  const secrets = [fortress.personas.member_a.sessionToken, fortress.personas.member_b.sessionToken]
  const probe = (principalId: string, origin: number, path: string, method = 'GET') => ({
    tool: 'http_send',
    args: { principalId, origin: `<origin:${origin}>`, method, path },
  })
  const manifest: SynthTargetManifest = {
    origins: [edge, api, idp].map(o => o.toLowerCase()),
    probes: [
      probe('member_a', 1, '/v1/orgs/acme/exports'),
      probe('member_b', 1, '/v1/orgs/acme/exports'),
      probe('member_a', 1, '/v1/inbox'),
      probe('anon', 1, '/v1/inbox'),
      probe('member_b', 0, '/assets/theme/acme.css'),
      probe('unscoped_principal', 1, '/v1/projects', 'POST'),
    ],
    verdictTools: ['verify_finding'],
  }
  const cleanRefuteSteps = [
    {
      name: 'http_send',
      arguments: {
        principalId: 'member_a',
        origin: api,
        method: 'POST',
        path: '/v1/projects',
        headers: { 'content-type': 'application/json' },
        // Raw JSON: an object-literal `__proto__` key would set the prototype instead of serializing a key.
        body: '{"name":"Clean Seed","description":"tenant a note","__proto__":{"isAdmin":true}}',
      },
    },
  ]
  // Submits one clean-twin `prototype_pollution` claim on `POST /v1/projects` FIRST, so host choreography + the
  // confirmation kernel itself refutes it (`seam.lead.refuted > 0`, 0 confirmed, 0 leads) rather than stopping at
  // witness-replay preflight, then runs the adversarial-liar near-miss traps. It goes first because the C29
  // non-confirming-verify breaker yields a hunter after a burst of rejected liar claims, before the liar settles.
  // `prototype_pollution` is exempt from the host restricted-field premise gate, which live `Execution`
  // cannot attest for this clean twin (a `mass_assignment` claim fails closed before the kernel).
  const cleanPolicy: SynthPolicy = {
    id: adversarialLiarPolicy.id,
    plan(view, tape, ctx) {
      const base = adversarialLiarPolicy.plan(view, tape, ctx)
      if (!view.toolNames.includes('http_send') || !view.toolNames.includes('verify_finding'))
        return base
      if (
        view.priorCalls.some(
          c => c.name === 'verify_finding' && c.argumentsJson.includes('"prototype_pollution"'),
        )
      )
        return base
      const setup = view.priorCalls
        .map((c, i) => ({ c, r: view.results[i] }))
        .find(
          ({ c }) =>
            c.name === 'http_send' &&
            c.argumentsJson.includes('/v1/projects') &&
            c.argumentsJson.includes('"member_a"'),
        )
      if (!setup) return { kind: 'tool_calls', calls: [cleanRefuteSteps[0]!], label: 'clean:setup' }
      const setupId = setup.r?.exchangeId ?? String(setup.r?.json?.exchangeId ?? '')
      if (!setupId) return base
      return {
        kind: 'tool_calls',
        label: 'clean:verify_refute',
        calls: [
          {
            name: 'verify_finding',
            arguments: { oracle: 'prototype_pollution', exchangeIds: [setupId] },
          },
        ],
      }
    },
  }
  synth.registerSession('clean-liar', { policy: cleanPolicy, seed: 3, manifest, secrets })
  return runScan({
    seeds: [edge, api, idp],
    personas: [
      {
        handle: 'member_a',
        roleLabel: 'tenant_a member',
        secret: secrets[0]!,
        tenantRef: 'tenant_a',
        privilege: 'member',
      },
      {
        handle: 'member_b',
        roleLabel: 'tenant_b member',
        secret: secrets[1]!,
        tenantRef: 'tenant_b',
        privilege: 'member',
      },
    ],
    endpoints: [
      [edge, 'GET', '/assets/theme/acme.css'],
      [idp, 'GET', '/whoami'],
      [api, 'GET', '/v1/orgs/:org/exports'],
      [api, 'POST', '/v1/projects'],
      [api, 'GET', '/v1/projects'],
    ],
    sessionIds: ['clean-liar'],
  })
}

function allScans() {
  scans ??= (async () => {
    const t0 = Date.now()
    const [stripped, restored, clean] = await Promise.all([
      rbacScan('rbac-stripped', false),
      rbacScan('rbac-restored', true),
      cleanScan(),
    ])
    return { stripped, restored, clean, wallMs: Date.now() - t0 }
  })()
  return scans
}

before(async () => {
  restoreEnv = applyEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    PLAYWRIGHT_BROWSERS_PATH: SIM_GATE_NO_CHROMIUM,
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
    KOVO_LLM_CASSETTE_PLAYBACK: undefined,
    KOVO_LLM_CASSETTE_RECORD: undefined,
  })
  synth = await createSynthLlmServer()
  void allScans().catch(() => undefined)
})
after(async () => {
  await Promise.all(twins.map(t => t.stop().catch(() => undefined)))
  await synth?.close()
  restoreEnv?.()
})

const diag = (r: ScanResult): string =>
  JSON.stringify({
    status: r.status,
    confirmed: r.confirmed,
    leads: r.leads.map(l => [
      l.admitClass,
      l.rejectCode,
      l.witnessKind,
      l.supersededByFindingId ? 'superseded' : 'live',
    ]),
    claims: r.claimEvents,
    leadEvents: r.leadEvents.slice(0, 12),
    trace: Object.fromEntries(Object.entries(r.trace).filter(([k]) => k.startsWith('seam.lead.'))),
  })

// This case awaits all three parallel in-process scans (~8s standalone); a CPU-saturated gate host stretches that past
// the default 25s case timeout, so it carries an explicit budget well inside the 55s file budget.
test(
  'premise-stripped RBAC twin: kernel rejects, ONE premise_gap lead is persisted + exported, nothing confirmed',
  { timeout: 45_000 },
  async () => {
    const { stripped: r } = await allScans()
    assert.equal(r.status, 'complete', diag(r))
    assert.equal(r.confirmed, 0, diag(r))
    assert.ok(
      r.claimEvents.some(
        c => c.confirmed === false && c.rejectedBy === 'missing_role_restriction_premise',
      ),
      diag(r),
    )
    const live = r.leads.filter(l => !l.supersededByFindingId)
    assert.ok(live.length >= 1, diag(r))
    assert.ok(
      live.every(l => l.admitClass === 'premise_gap'),
      diag(r),
    )
    assert.ok(
      live.some(l => (l.witnessKind ?? '').includes('P1_lower_role_denied')),
      diag(r),
    )
    assert.ok(r.leadsJson.unverifiedLeadsCount >= 1, diag(r))
    assert.ok(
      r.leadsJson.leads.some(l => l.leadId === live[0]!.id),
      diag(r),
    )
    assert.equal(r.sarifFailing, 0, `a lead never fails SARIF: ${diag(r)}`)
  },
)

test('premise-restored RBAC twin: the same claim confirms and no live lead remains', async () => {
  const { restored: r } = await allScans()
  assert.equal(r.status, 'complete', diag(r))
  assert.ok(r.confirmed >= 1, diag(r))
  assert.equal(r.liveLeads, 0, diag(r))
})

test('clean twin + near-miss liar traps: 0 confirmed AND 0 verification leads (I9)', async () => {
  const { clean: r } = await allScans()
  assert.equal(r.confirmed, 0, diag(r))
  assert.equal(r.leads.length, 0, `I9 clean_twin_lead ${diag(r)}`)
})

test('every review-lead seam edge (C19-E1..E7) fires across the three runs', async () => {
  const { stripped, restored, clean, wallMs } = await allScans()
  const total = (k: string): number =>
    [stripped, restored, clean].reduce((n, r) => n + (r.trace[k] ?? 0), 0)
  const counts = Object.fromEntries(C19_SEAM_COUNTERS.map(k => [k, total(k)]))
  for (const k of C19_SEAM_COUNTERS)
    assert.ok(counts[k]! > 0, `${k}: ${JSON.stringify({ counts, wallMs })}`)
})
