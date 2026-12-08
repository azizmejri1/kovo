/**
 * C32 W1 Slice 2A: the duplicate Plane-1 confirmer is gone. Every Plane-1 anomaly is adjudicated through the ONE shared
 * `adjudicateTranscriptWithChoreography` path (`verifyPlane1Anomalies`), the outer concurrent pre-swarm stream settles
 * within its ceiling even when every later probe hangs, and `LiveRoleDenialLedger` records same-tenant role denials.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { resolvePreSwarmWallclockCeiling } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import type { AutorizeReplayTransport } from '../src/server/engine/autorize-replay.ts'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import {
  Plane1ExchangeCapture,
  raceStageSignal,
  verifyPlane1Anomalies,
  type VerifyPlane1AnomaliesDeps,
} from '../src/server/orchestration/run-session-plane1-verify.ts'
import type { TranscriptAdjudicationOutcome } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { startAsyncPreSwarmStream } from '../src/server/orchestration/run-session-pre-swarm.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://plane1-collapse.example.test'

type Responder = (
  req: BrokerHttpRequest,
  signal: AbortSignal | undefined,
) => Promise<{ status: number; body: string }>

const persona = (handle: string, roleLabel: string, tenantRef: string) => ({
  handle,
  roleLabel,
  authKind: 'bearer' as const,
  secret: `tok_${handle}_${randomUUID()}`,
  tenantRef,
})
const CROSS_TENANT = [
  persona('owner-a', 'org-a owner', 'org-a'),
  persona('member-b', 'org-b member', 'org-b'),
]

async function approvedRun(
  t: { after: (fn: () => void) => void },
  routes: [string, string][],
  personas: ReturnType<typeof persona>[] = CROSS_TENANT,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-plane1-collapse-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 5_000,
    personas,
  })
  for (const [method, pathTemplate] of routes)
    storage.upsertEndpoint({ runId, origin: ORIGIN, method, pathTemplate, source: 'openapi' })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { storage, runId }
}

function composeDeps(storage: Store, respond: Responder, maxDurationMs: number): RunComposeDeps {
  const broker = {
    executeHttp: async (req: BrokerHttpRequest, _grant: unknown, signal?: AbortSignal) => {
      const res = await respond(req, signal)
      return {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: req.persona ?? null,
        status: res.status,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: { 'content-type': 'application/json' },
        body: res.body,
        durationMs: 1,
      }
    },
  }
  return {
    storage,
    broker: broker as never,
    personaAuth: new PersonaAuthManager(),
    canaryBroker: new CanaryBroker({ storage }),
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs,
    permitted: () => true,
  }
}

const eventsOf = (storage: Store, runId: string, kind: string) =>
  storage
    .eventsAfter(runId, 0, 5_000)
    .filter(e => e.kind === kind)
    .map(e => e.detail as Record<string, unknown>)

/** IDOR fixture: any authenticated persona reads any note by id; anonymous denied. `hang` = later attacker reads hang. */
function idorFixture(hang: boolean): Responder {
  const noteA = '6f1c2d3e-4a5b-4c6d-8e7f-a1b2c3d4e5f6'
  const noteB = '7a2b3c4d-5e6f-4a7b-9c8d-b2c3d4e5f6a7'
  const owner = new Map<string, string>([
    [noteA, 'org-a'],
    [noteB, 'org-b'],
  ])
  const titles = new Map<string, string>()
  let attackerDetailReads = 0
  return async (req, signal) => {
    await new Promise(resolve => setImmediate(resolve))
    if (!req.persona) return { status: 401, body: '{"error":"unauthorized"}' }
    const path = req.pathAndQuery.split('?')[0] ?? ''
    const tenant = req.persona === 'owner-a' ? 'org-a' : 'org-b'
    if (path === '/api/notes' && req.method === 'POST') {
      const id = randomUUID()
      owner.set(id, tenant)
      const body =
        typeof req.body === 'string' ? (JSON.parse(req.body) as Record<string, unknown>) : {}
      titles.set(id, String(body.title ?? `t-${id}`))
      return { status: 201, body: JSON.stringify({ id, orgId: tenant, title: titles.get(id) }) }
    }
    if (req.method !== 'GET') return { status: 404, body: '{"error":"not found"}' }
    if (path === '/api/notes') {
      const ids = [...owner].filter(([, t]) => t === tenant).map(([id]) => id)
      return {
        status: 200,
        body: JSON.stringify(
          ids.map(id => ({ id, orgId: tenant, title: titles.get(id) ?? `t-${id}` })),
        ),
      }
    }
    const id = path.split('/').pop() ?? ''
    if (
      hang &&
      req.persona === 'member-b' &&
      owner.get(id) === 'org-a' &&
      ++attackerDetailReads > 1
    )
      await new Promise((_resolve, reject) =>
        signal?.addEventListener('abort', () => reject(new Error('aborted'))),
      )
    const t = owner.get(id)
    if (t)
      return {
        status: 200,
        body: JSON.stringify({ id, orgId: t, title: titles.get(id) ?? `t-${id}` }),
      }
    return { status: 404, body: '{"error":"not found"}' }
  }
}

describe('Plane-1 collapse onto the shared host adjudication path', () => {
  it('outer concurrent pre-swarm stream settles within ceilingMs + 300ms; 100% unconfirmed anomalies become leads', async t => {
    const { storage, runId } = await approvedRun(t, [
      ['GET', '/api/notes'],
      ['GET', '/api/notes/:id'],
    ])
    const maxDurationMs = 2_000
    const session = openRunSession(
      composeRun(composeDeps(storage, idorFixture(true), maxDurationMs), storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const { ceilingMs } = resolvePreSwarmWallclockCeiling(session.deadlineMs - Date.now())
    const startedAt = Date.now()
    const outcome = await startAsyncPreSwarmStream(session, []).settled()
    const elapsedMs = Date.now() - startedAt
    assert.ok(outcome.ok)
    assert.ok(
      elapsedMs <= ceilingMs + 300,
      `outer stream settled in ${elapsedMs}ms (ceiling ${ceilingMs}ms)`,
    )
    const sweep = outcome.handoff.matrixSweep
    assert.ok(
      sweep && sweep.anomaliesFound > 0,
      'the fixture yields a replayed differential anomaly',
    )
    const unconfirmed = outcome.handoff.autorizeDossiers.filter(d => d.status !== 'confirmed')
    assert.equal(
      sweep.leadsProduced.length,
      unconfirmed.length,
      '100% of unconfirmed anomalies ride as leads',
    )
    assert.equal(
      sweep.leadsProduced.length + outcome.handoff.confirmed.length,
      sweep.anomaliesFound,
    )
    await session.dispose()
  })

  it('a vulnerable IDOR is kernel-confirmed + persisted through the shared adjudicator ($0, both modes share it)', async t => {
    const { storage, runId } = await approvedRun(t, [
      ['GET', '/api/notes'],
      ['GET', '/api/notes/:id'],
      ['POST', '/api/notes'],
    ])
    const session = openRunSession(
      composeRun(composeDeps(storage, idorFixture(false), 20_000), storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const outcome = await startAsyncPreSwarmStream(session, []).settled()
    assert.ok(outcome.ok)
    assert.equal(outcome.handoff.matrixSweep?.anomaliesFound, 1)
    assert.equal(
      outcome.handoff.confirmed.length,
      1,
      'kernel-confirmed through adjudicateTranscriptWithChoreography',
    )
    const [c] = outcome.handoff.confirmed
    assert.equal(c?.outcome.oracleId, 'tenancy_canary')
    assert.ok(
      c?.findingId &&
        storage
          .queryFindings(runId, {})
          .some(f => f.id === c.findingId && f.status === 'confirmed'),
    )
    assert.equal(outcome.handoff.matrixSweep?.leadsProduced.length, 0)
    await session.dispose()
  })

  for (const ownDataEcho of [false, true])
    it(`clean twin (tenant-scoped detail read${ownDataEcho ? ', own-data echo' : ''}) yields 0 confirmed findings`, async t => {
      const { storage, runId } = await approvedRun(t, [
        ['GET', '/api/notes'],
        ['GET', '/api/notes/:id'],
        ['POST', '/api/notes'],
      ])
      const vulnerable = idorFixture(false)
      // Same app, but the detail read answers 404 unless the caller's tenant owns the note.
      const seen = new Map<string, string>()
      const clean: Responder = async (req, signal) => {
        const res = await vulnerable(req, signal)
        const path = req.pathAndQuery.split('?')[0] ?? ''
        const tenant =
          req.persona === 'owner-a' ? 'org-a' : req.persona === 'member-b' ? 'org-b' : ''
        if (res.status < 300) {
          try {
            const json = JSON.parse(res.body) as unknown
            for (const row of Array.isArray(json) ? json : [json])
              if (row && typeof row === 'object' && 'id' in row && 'orgId' in row)
                seen.set(String(row.id), String(row.orgId))
          } catch {
            /* non-JSON fixture body */
          }
        }
        const id = path.split('/').pop() ?? ''
        if (req.method === 'GET' && /^\/api\/notes\/[^/]+$/.test(path) && seen.get(id) !== tenant) {
          if (!ownDataEcho) return { status: 404, body: '{"error":"not found"}' }
          // Own-data echo twin: a foreign id answers 200 with the CALLER's own note (substantive, never the victim's).
          const own = [...seen].find(([, t]) => t === tenant)?.[0] ?? randomUUID()
          return {
            status: 200,
            body: JSON.stringify({ id: own, orgId: tenant, title: `t-${own}` }),
          }
        }
        return res
      }
      const session = openRunSession(
        composeRun(composeDeps(storage, clean, 20_000), storage.run(runId)),
        storage.run(runId),
        createLlmTurnSource(),
      )
      const outcome = await startAsyncPreSwarmStream(session, []).settled()
      assert.ok(outcome.ok)
      assert.equal(outcome.handoff.confirmed.length, 0)
      assert.equal(storage.queryFindings(runId, {}).filter(f => f.status === 'confirmed').length, 0)
      await session.dispose()
    })
})

/** Every legacy module retired by the C32 Plane-1 collapse / seam cutover (one authoritative path each). */
const RETIRED_LEGACY_MODULES = [
  'autorize-confirm',
  'autorize-confirm-helpers',
  'autorize-seed-binding',
  'proposer-sandbox',
  'matrix-tenancy-corroborator',
  'static-obligation-sweep-probe',
  'async-pre-swarm-handoff',
  'capability-matrix-prober',
  'evidence-bus',
  'rbac-weak-perm-pivot',
  'option7-reject-feedback',
] as const

describe('Plane-1 confirmer modules are deleted (one authoritative path)', () => {
  it('all 11 retired legacy modules are absent anywhere under src/server/ and src/ never imports them', () => {
    assert.equal(RETIRED_LEGACY_MODULES.length, 11)
    const retired = new Set(RETIRED_LEGACY_MODULES.map(m => `${m}.ts`))
    const importRe = new RegExp(`from '[^']*/(?:${RETIRED_LEGACY_MODULES.join('|')})(?:\\.ts)?'`)
    const present: string[] = []
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else if (p.endsWith('.ts')) {
          if (p.startsWith(join('src', 'server')) && retired.has(e.name)) present.push(p)
          if (importRe.test(readFileSync(p, 'utf8'))) offenders.push(p)
        }
      }
    }
    walk('src')
    assert.deepEqual(present, [])
    assert.deepEqual(offenders, [])
  })
})

const anomaly = (captureId: string, kind: AutorizeAnomaly['kind']): AutorizeAnomaly =>
  ({
    kind,
    captureId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/api/notes/${captureId}`,
    pathTemplate: '/api/notes/:id',
    transport: 'rest',
    operationKey: 'GET /api/notes/:id',
    isMutation: false,
    ownerPersona: 'owner-a',
    victimTenant: 'org-a',
    attackerPersona: 'member-b',
    attackerTenant: 'org-b',
    attackerRole: 'member',
    hostExchangeIds: {
      owner: `ex-o-${captureId}`,
      variant: `ex-v-${captureId}`,
      anon: `ex-n-${captureId}`,
    },
  }) as unknown as AutorizeAnomaly

const rejectedOut = (
  extra: Partial<TranscriptAdjudicationOutcome> = {},
): TranscriptAdjudicationOutcome => ({
  confirmed: false,
  adjudicatorPath: 'tenancy_canary',
  oracleId: 'tenancy_canary',
  vulnClass: 'cross_tenant_data_access',
  transport: 'rest',
  operationKey: 'GET /api/notes/:id',
  reason: 'typed reject',
  rejectedBy: 'no_victim_canary',
  missingFact: null,
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: [],
  evidence: {},
  ...extra,
})

/** A capture pre-filled with each anomaly's recorded replay arms (owner / variant / anon). */
async function capturedArms(anomalies: readonly AutorizeAnomaly[]) {
  const capture = new Plane1ExchangeCapture()
  let next = 0
  const ids: string[] = anomalies.flatMap(a => [
    a.hostExchangeIds.owner!,
    a.hostExchangeIds.variant,
    a.hostExchangeIds.anon,
  ])
  const base: AutorizeReplayTransport = async () => ({
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    hostExchangeId: ids[next++] ?? `ex-extra-${next}`,
  })
  const transport = capture.wrap(base)
  for (const _ of ids)
    await transport({ origin: ORIGIN, method: 'GET', pathAndQuery: '/api/notes/x', headers: {} })
  return { capture, transport }
}

function unitDeps(
  anomalies: readonly AutorizeAnomaly[],
  arms: Awaited<ReturnType<typeof capturedArms>>,
  adjudicate: VerifyPlane1AnomaliesDeps['adjudicate'],
  signal: AbortSignal = new AbortController().signal,
) {
  const persisted: string[] = []
  const streamed: string[] = []
  const events: string[] = []
  const deps: VerifyPlane1AnomaliesDeps = {
    anomalies,
    capture: arms.capture,
    transport: arms.transport,
    personas: new Map(),
    signal,
    shouldStop: () => null,
    persist: async out => {
      persisted.push(out.oracleId)
      return {
        findingId: `f-${persisted.length}`,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/notes/x',
        vulnClass: out.vulnClass,
      }
    },
    onDossier: d => void streamed.push(d.status),
    onEvent: kind => void events.push(kind),
    adjudicate,
  }
  return { deps, persisted, streamed, events }
}

describe('verifyPlane1Anomalies (shared adjudicator seam)', () => {
  it('feeds the recorded replay arms as the transcript and pins probe/owner/anon exchange ids', async () => {
    const a = anomaly('c1', 'ANOMALY_CROSS_TENANT_READ')
    const arms = await capturedArms([a])
    let seen: Parameters<NonNullable<VerifyPlane1AnomaliesDeps['adjudicate']>>[0] | undefined
    const u = unitDeps([a], arms, async input => {
      seen = input
      return rejectedOut()
    })
    const res = await verifyPlane1Anomalies(u.deps)
    assert.equal(seen?.terminalExchangeId, 'ex-v-c1')
    assert.equal(seen?.ownerExchangeId, 'ex-o-c1')
    assert.equal(seen?.controlExchangeId, 'ex-n-c1')
    assert.equal(seen?.oracleHint, 'tenancy_canary')
    assert.deepEqual(seen?.recordedExchanges?.map(e => e.exchangeId).sort(), [
      'ex-n-c1',
      'ex-o-c1',
      'ex-v-c1',
    ])
    assert.equal(typeof seen?.sendAsPersona, 'function', 'missing controls are host-choreographed')
    assert.equal(res.rejected, 1)
    assert.deepEqual(u.persisted, [])
    assert.deepEqual(u.streamed, ['rejected'])
  })

  it('only a confirmed outcome WITH a kernel receipt persists; a premise gap is an unpremised dossier', async () => {
    const as = [
      anomaly('c1', 'ANOMALY_INTRA_TENANT_RBAC'),
      anomaly('c2', 'ANOMALY_CROSS_TENANT_READ'),
    ]
    const arms = await capturedArms(as)
    const u = unitDeps(as, arms, async input =>
      input.terminalExchangeId === 'ex-v-c1'
        ? rejectedOut({
            oracleId: 'intra_tenant_rbac_bfla',
            missingFact: 'role_restriction_premise',
            rejectedBy: 'missing_premise',
          })
        : rejectedOut({ confirmed: true, rejectedBy: null }),
    )
    const res = await verifyPlane1Anomalies(u.deps)
    assert.deepEqual(u.persisted, [], 'confirmed without a receipt row never persists')
    assert.deepEqual(
      res.dossiers.map(d => d.status),
      ['unpremised_dossier', 'rejected'],
    )
    assert.equal(res.confirmed.length, 0)
  })

  it('an adjudicator fault settles as a typed rejected dossier + event (never a stage-wide failure)', async () => {
    const a = anomaly('c1', 'ANOMALY_CROSS_TENANT_WRITE')
    const arms = await capturedArms([a])
    const u = unitDeps([a], arms, async () => {
      throw new RangeError('fixture fault')
    })
    const res = await verifyPlane1Anomalies(u.deps)
    assert.deepEqual(res.rejectedReasons, ['plane1:adjudicator_fault:RangeError'])
    assert.ok(u.events.includes('autorize.confirm.adjudicator_fault'))
  })

  it('a hanging adjudication is abandoned at the stage deadline; the anomaly stays unreached (lead)', async () => {
    const a = anomaly('c1', 'ANOMALY_CROSS_TENANT_READ')
    const arms = await capturedArms([a])
    const ctl = new AbortController()
    const u = unitDeps(
      [a],
      arms,
      () => new Promise<TranscriptAdjudicationOutcome>(() => undefined),
      ctl.signal,
    )
    const timer = setTimeout(() => ctl.abort(), 50)
    const startedAt = Date.now()
    const res = await verifyPlane1Anomalies(u.deps)
    clearTimeout(timer)
    assert.ok(Date.now() - startedAt < 300)
    assert.equal(res.attempted, 0)
    assert.equal(
      res.dossiers.length,
      0,
      'unreached anomalies are dossiered by the caller (unreachedAnomalyDossiers)',
    )
  })

  it('raceStageSignal resolves null on abort and passes values through otherwise', async () => {
    const ctl = new AbortController()
    assert.equal(await raceStageSignal(Promise.resolve(7), ctl.signal), 7)
    const pending = raceStageSignal(new Promise<number>(() => undefined), ctl.signal)
    ctl.abort()
    assert.equal(await pending, null)
    assert.equal(await raceStageSignal(Promise.resolve(1), ctl.signal), null)
  })
})

describe('LiveRoleDenialLedger (same-tenant live role denials)', () => {
  const ex = (over: Partial<LiveRoleDenialExchange>): LiveRoleDenialExchange => ({
    exchangeId: randomUUID(),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/settings',
    status: 200,
    credKey: 'owner-a',
    tenant: 'org-a',
    requestHeaders: { accept: 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"plan":"pro","seats":5}',
    ...over,
  })
  const denied = { status: 403, responseBody: '{"error":"forbidden"}' }

  it('records a same-tenant (owner 200, member 403) pair and fires the pairs_recorded counter', () => {
    const counts: string[] = []
    const ledger = new LiveRoleDenialLedger({ count: c => void counts.push(c) })
    ledger.recordExchange(ex({}))
    ledger.recordExchange(ex({ credKey: 'member-a', ...denied }))
    assert.equal(ledger.pairsRecorded, 1)
    assert.deepEqual(counts, [LIVE_DENIAL_LEDGER_PAIRS_RECORDED])
    assert.equal(ledger.pairs()[0]?.memberCredKey, 'member-a')
    ledger.dispose()
    assert.equal(ledger.pairs().length, 0)
  })

  it('never records anonymous or cross-tenant denials', () => {
    const ledger = new LiveRoleDenialLedger()
    ledger.recordExchange(ex({}))
    ledger.recordExchange(ex({ credKey: null, tenant: null, ...denied }))
    ledger.recordExchange(ex({ credKey: 'member-b', tenant: 'org-b', ...denied }))
    assert.equal(
      ledger.recordPair(ex({}), ex({ credKey: 'member-b', tenant: 'org-b', ...denied })),
      false,
    )
    assert.equal(ledger.recordPair(ex({}), ex({ credKey: null, ...denied })), false)
    assert.equal(ledger.pairsRecorded, 0)
  })

  it('the shared pre-swarm replay taps the session ledger (same-tenant member denied a substantive read)', async t => {
    const { storage, runId } = await approvedRun(
      t,
      [['GET', '/api/settings']],
      [persona('owner-a', 'org-a owner', 'org-a'), persona('member-a', 'org-a member', 'org-a')],
    )
    const respond: Responder = async req => {
      await new Promise(resolve => setImmediate(resolve))
      if (!req.persona) return { status: 401, body: '{"error":"unauthorized"}' }
      if (req.persona === 'member-a') return { status: 403, body: '{"error":"forbidden"}' }
      return {
        status: 200,
        body: '{"plan":"pro","seats":5,"billingEmail":"ops@org-a.example.test"}',
      }
    }
    const session = openRunSession(
      composeRun(composeDeps(storage, respond, 20_000), storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const outcome = await startAsyncPreSwarmStream(session, []).settled()
    assert.ok(outcome.ok)
    assert.ok(session.liveRoleDenialLedger.pairsRecorded > 0, 'same-tenant replay pair recorded')
    assert.ok(session.graph.trace.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED) > 0)
    assert.ok(
      session.liveRoleDenialLedger
        .pairs()
        .every(p => p.tenant === 'org-a' && p.memberCredKey === 'member-a'),
    )
    const lane = eventsOf(storage, runId, 'v10.matrix_sweep.lane_summary')[0]
    assert.ok(Number(lane?.liveDenialPairs) > 0)
    await session.dispose()
    assert.equal(
      session.liveRoleDenialLedger.pairs().length,
      0,
      'disposed with the session (run-scoped)',
    )
  })
})
