/**
 * C32 W1 Plane-1 pre-swarm class guards (hermetic fake broker, < 3s):
 *   - a tarpit origin answering every seed probe with a slow HTTP-200 GraphQL auth-error envelope can never hold the
 *     concurrent stage past its hard child-signal deadline (`ceilingMs ~ 400ms` settles in `<= 700ms`), seed probes
 *     never auto-re-authenticate (`disableAutoReauth`), and the stage leaks no timers;
 *   - every unconfirmed differential anomaly becomes a dossier + `leadsProduced` entry
 *     (`anomalies_found > 0 => leads_produced > 0`, `pre_swarm.differential_leads_emitted`), including anomalies a
 *     deadline-cut confirmation never reached.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  PRE_SWARM_STAGE_DEADLINES,
  PRE_SWARM_STAGE_DEADLINE_STOP_REASON,
  PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
  resolvePreSwarmStageDeadlines,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  AUTORIZE_UNREACHED_REJECTION,
  autorizeDifferentialLeads,
  unreachedAnomalyDossiers,
} from '../src/server/engine/autorize-handoff.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import { openRunSession, runRunSession } from '../src/server/orchestration/run-session.ts'
import { startAsyncPreSwarmStream } from '../src/server/orchestration/run-session-pre-swarm.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://plane1-deadline.example.test'

type Responder = (
  req: BrokerHttpRequest,
  signal: AbortSignal | undefined,
) => Promise<{
  status: number
  body: string
}>

async function approvedRun(t: { after: (fn: () => void) => void }, routes: [string, string][]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-plane1-deadline-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 5_000,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_a_${randomUUID()}`,
        tenantRef: 'org-a',
      },
      {
        handle: 'member-b',
        roleLabel: 'org-b member',
        authKind: 'bearer',
        secret: `tok_b_${randomUUID()}`,
        tenantRef: 'org-b',
      },
    ],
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

const activeTimers = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'Timeout').length

describe('Plane-1 hard stage deadline (tarpit + auth-error envelope)', () => {
  it('settles a ~400ms-ceiling stage in <= 700ms with zero re-auth-eligible seed probes and no leaked timers', async t => {
    const routes: [string, string][] = Array.from({ length: 40 }, (_, i) => ['GET', `/api/r${i}`])
    const { storage, runId } = await approvedRun(t, routes)
    let seedProbes = 0
    let reauthEligible = 0
    // Every probe hangs (until the caller's signal aborts it), then answers 200 + a GraphQL auth-error envelope.
    const tarpit: Responder = (req, signal) => {
      seedProbes += 1
      if (req.persona && req.disableAutoReauth !== true) reauthEligible += 1
      return new Promise((resolve, reject) => {
        const timer = setTimeout(
          () =>
            resolve({
              status: 200,
              body: '{"errors":[{"extensions":{"code":"UNAUTHENTICATED"}}]}',
            }),
          5_000,
        )
        signal?.addEventListener('abort', () => {
          clearTimeout(timer)
          reject(new Error('aborted'))
        })
      })
    }
    // A 2s run window -> the registered 0.2 wall-clock fraction is a ~400ms stage ceiling.
    const deps = composeDeps(storage, tarpit, 2_000)
    const session = openRunSession(
      composeRun(deps, storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const timersBefore = activeTimers()
    const startedAt = Date.now()
    const outcome = await startAsyncPreSwarmStream(session, []).settled()
    const elapsedMs = Date.now() - startedAt
    assert.ok(outcome.ok, 'the deadline-cut stage still settles ok')
    assert.ok(elapsedMs <= 700, `stage settled in ${elapsedMs}ms (ceiling ~400ms)`)
    assert.ok(seedProbes > 0, 'the tarpit really received seed probes')
    assert.equal(reauthEligible, 0, 'every persona seed probe carries disableAutoReauth')
    assert.ok(
      [PRE_SWARM_STAGE_DEADLINE_STOP_REASON, PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON].includes(
        String(outcome.handoff.matrixSweep?.stopReason),
      ),
    )
    const tripped = eventsOf(storage, runId, 'pre_swarm.stage_deadline_reached')
    assert.equal(tripped.length, 1, 'deadline truncation telemetry')
    assert.ok(Number(tripped[0]?.stageMs) <= PRE_SWARM_STAGE_DEADLINES.stageMaxMs)
    await new Promise(resolve => setImmediate(resolve))
    assert.ok(
      activeTimers() <= timersBefore,
      'stage + seed deadline timers and tarpit timers are released',
    )
    await session.dispose()
  })

  it('clamps only the concurrent stage to the hard ceiling; the seed sweep is always bounded', () => {
    assert.deepEqual(resolvePreSwarmStageDeadlines(900_000, true), {
      stageMs: 120_000,
      seedSweepMs: 45_000,
    })
    assert.deepEqual(resolvePreSwarmStageDeadlines(400, true), { stageMs: 400, seedSweepMs: 400 })
    assert.deepEqual(resolvePreSwarmStageDeadlines(900_000, false), {
      stageMs: 900_000,
      seedSweepMs: 45_000,
    })
    assert.equal(
      resolvePreSwarmStageDeadlines(Number.POSITIVE_INFINITY, false).stageMs,
      Number.POSITIVE_INFINITY,
    )
  })
})

// Only the identity + arm fields the dossier/lead primitives read (observations are irrelevant to them).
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

describe('Plane-1 differential leads', () => {
  it('an anomaly the confirmation stage never reached still becomes a dossier + lead', () => {
    const reached = unreachedAnomalyDossiers([anomaly('c1', 'ANOMALY_CROSS_TENANT_READ')], [])
    const all = unreachedAnomalyDossiers(
      [anomaly('c1', 'ANOMALY_CROSS_TENANT_READ'), anomaly('c2', 'ANOMALY_INTRA_TENANT_RBAC')],
      reached,
    )
    assert.equal(all.length, 1, 'already-settled anomalies are not duplicated')
    assert.equal(all[0]?.rejectedBy, AUTORIZE_UNREACHED_REJECTION)
    assert.deepEqual(all[0]?.armExchangeIds, {
      owner: 'ex-o-c2',
      probe: 'ex-v-c2',
      anon: 'ex-n-c2',
      attackerBaseline: null,
    })
    const leads = autorizeDifferentialLeads([...reached, ...all])
    assert.deepEqual(
      leads.map(l => [l.vulnClass, l.targetOracle, l.operationKey]),
      [
        ['cross_tenant_data_access', 'authz', 'GET /api/notes/:id'],
        ['bfla', 'authz', 'GET /api/notes/:id'],
      ],
    )
    assert.equal(autorizeDifferentialLeads([{ ...reached[0]!, status: 'confirmed' }]).length, 0)
  })

  it('a deadline-cut confirmation still reports every unconfirmed anomaly as a lead + telemetry', async t => {
    const { storage, runId } = await approvedRun(t, [
      ['GET', '/api/notes'],
      ['GET', '/api/notes/:id'],
    ])
    const noteA = '6f1c2d3e-4a5b-4c6d-8e7f-a1b2c3d4e5f6'
    const noteB = '7a2b3c4d-5e6f-4a7b-9c8d-b2c3d4e5f6a7'
    const owner: Record<string, string> = { [noteA]: 'org-a', [noteB]: 'org-b' }
    let attackerDetailReads = 0
    // IDOR fixture: any authenticated persona reads any note by id (anonymous callers are denied, writes 404). The
    // attacker's FIRST cross-tenant detail read (the replay arm) answers; every later one (kernel confirmation) hangs
    // until the stage's hard deadline aborts it.
    const idor: Responder = async (req, signal) => {
      await new Promise(resolve => setImmediate(resolve))
      if (!req.persona) return { status: 401, body: '{"error":"unauthorized"}' }
      if (req.method !== 'GET') return { status: 404, body: '{"error":"not found"}' }
      const path = req.pathAndQuery.split('?')[0] ?? ''
      if (path === '/api/notes') {
        const id = req.persona === 'owner-a' ? noteA : noteB
        return { status: 200, body: JSON.stringify([{ id, orgId: owner[id], title: `t-${id}` }]) }
      }
      const id = path.split('/').pop() ?? ''
      if (req.persona === 'member-b' && id === noteA && ++attackerDetailReads > 1)
        await new Promise((_resolve, reject) =>
          signal?.addEventListener('abort', () => reject(new Error('aborted'))),
        )
      if (owner[id])
        return { status: 200, body: JSON.stringify({ id, orgId: owner[id], title: `t-${id}` }) }
      return { status: 404, body: '{"error":"not found"}' }
    }
    const deps = composeDeps(storage, idor, 2_000)
    const session = openRunSession(
      composeRun(deps, storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const outcome = await startAsyncPreSwarmStream(session, []).settled()
    assert.ok(outcome.ok)
    const sweep = outcome.handoff.matrixSweep
    assert.ok(sweep)
    assert.ok(
      sweep.anomaliesFound > 0,
      'the IDOR fixture yields a host-replayed differential anomaly',
    )
    assert.equal(
      outcome.handoff.confirmed.length,
      0,
      'the hanging confirmation never kernel-confirmed it',
    )
    assert.equal(
      sweep.leadsProduced.length,
      sweep.anomaliesFound,
      'anomalies_found > 0 => leads_produced > 0',
    )
    assert.deepEqual(
      sweep.leadsProduced.map(l => [l.vulnClass, l.targetOracle, l.pathTemplate]),
      [['cross_tenant_data_access', 'authz', '/api/notes/:id']],
    )
    assert.ok(outcome.handoff.autorizeDossiers.every(d => d.status !== 'confirmed'))
    const emitted = eventsOf(storage, runId, 'pre_swarm.differential_leads_emitted')
    assert.equal(emitted.length, 1)
    assert.ok(Number(emitted[0]?.leads) > 0)
    assert.equal(eventsOf(storage, runId, 'pre_swarm.stage_deadline_reached').length, 1)
    await session.dispose()
  })
})
