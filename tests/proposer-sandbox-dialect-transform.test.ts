/**
 * Proposer non-collapse + Dialect Transform Suite gates (C2-P2; <5s, hermetic loopback only).
 *
 *  1. `ProposerSandbox`: every throw / timeout / empty / dialect-mismatch from a deterministic
 *     proposer becomes exactly one structured `HelperFaultEvent` + LLM takeover ticket, with zero
 *     unhandled rejections and zero silent swallows; `KOVO_CHAOS_FAIL_PROPOSERS` deterministically
 *     kills selected proposers and the pipeline still completes (glue-killed non-collapse).
 *  2. Dialect Transform Suite: one multi-tenant REST target re-encoded into tRPC-superjson,
 *     GraphQL nested input, RSC Flight, and form+CSRF keeps IDENTICAL authorization semantics
 *     (vulnerable TP everywhere, clean twin 0 leakage everywhere).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import {
  DETERMINISTIC_PROPOSER_IDS,
  parseChaosFailProposers,
  resolveChaosProposerFault,
  runProposerSandboxed,
  type DeterministicProposerId,
  type HelperFaultEvent,
  type LlmTakeoverTicket,
} from '../src/server/engine/proposer-sandbox.ts'
import {
  FORM_CSRF_HEADER,
  RSC_ACTION_IDS,
  WIRE_DIALECTS,
  createDialectClient,
  startDialectTransformSuite,
  type CanonicalOutcome,
  type DialectClient,
  type Persona,
  type WireDialect,
} from './lib/dialect-transform-proxy.ts'
import {
  confirmAutorizeAnomalies,
  type ConfirmAutorizeAnomaliesDeps,
} from '../src/server/engine/autorize-confirm.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import type {
  AutorizeReplayRequest,
  AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const unhandled: unknown[] = []
const recordUnhandled = (reason: unknown) => {
  unhandled.push(reason)
}
process.on('unhandledRejection', recordUnhandled)
after(() => {
  // Detach first so the listener never outlives this suite (even when the assertion below fails).
  process.off('unhandledRejection', recordUnhandled)
  assert.equal(unhandled.length, 0, 'zero unhandled rejections across the whole suite')
})

function sinks() {
  const faults: HelperFaultEvent[] = []
  const tickets: LlmTakeoverTicket[] = []
  return {
    faults,
    tickets,
    onHelperFault: (e: HelperFaultEvent) => faults.push(e),
    onTakeoverLead: (t: LlmTakeoverTicket) => tickets.push(t),
  }
}

const NO_CHAOS: Readonly<Record<string, string | undefined>> = {}

describe('ProposerSandbox', () => {
  test('success passes the value through with no fault and no ticket', async () => {
    const s = sinks()
    const r = await runProposerSandboxed({
      proposer: 'world-builder',
      opKey: 'GET /notes/{id}',
      stage: 'seed',
      fn: () => [1, 2],
      env: NO_CHAOS,
      ...s,
    })
    assert.equal(r.ok, true)
    assert.deepEqual(r.value, [1, 2])
    assert.equal(s.faults.length + s.tickets.length, 0)
  })

  for (const [label, fn] of [
    [
      'async rejection',
      async () => {
        throw new Error('boom')
      },
    ],
    [
      'sync throw',
      () => {
        throw new RangeError('index out of range')
      },
    ],
    [
      'non-Error throw',
      () => {
        throw 42 as unknown as Error
      },
    ],
  ] as const) {
    test(`${label} becomes one structured HelperFaultEvent + one takeover ticket`, async () => {
      const s = sinks()
      const r = await runProposerSandboxed<number[]>({
        proposer: 'matrix-sweep-confirm',
        opKey: 'PATCH /notes/{id}',
        stage: 'confirm',
        fn,
        env: NO_CHAOS,
        ...s,
      })
      assert.equal(r.ok, false)
      assert.equal(r.value, null)
      assert.deepEqual(Object.keys(s.faults[0]).sort(), [
        'detail',
        'opKey',
        'proposer',
        'reasonCode',
        'stage',
      ])
      assert.deepEqual(s.faults, [r.fault])
      assert.equal(r.fault?.reasonCode, 'proposer_threw')
      assert.ok(r.fault && r.fault.detail.length > 0, 'detail is never empty (no silent swallow)')
      assert.equal(s.tickets.length, 1)
      assert.equal(s.tickets[0].kind, 'llm_takeover')
      assert.equal(s.tickets[0].opKey, 'PATCH /notes/{id}')
      assert.equal(s.tickets[0].proposer, 'matrix-sweep-confirm')
    })
  }

  test('timeout aborts the proposer signal and reports proposer_timeout', async () => {
    const s = sinks()
    let aborted = false
    const r = await runProposerSandboxed({
      proposer: 'auto-choreograph',
      opKey: 'POST /transfer',
      stage: 'choreograph',
      timeoutMs: 20,
      env: NO_CHAOS,
      ...s,
      fn: signal =>
        new Promise<string[]>(resolve => {
          signal.addEventListener('abort', () => {
            aborted = true
            resolve(['late'])
          })
        }),
    })
    assert.equal(r.fault?.reasonCode, 'proposer_timeout')
    assert.equal(aborted, true)
    assert.equal(s.tickets[0]?.reasonCode, 'proposer_timeout')
  })

  test('empty and dialect-mismatch results are faults, not successes, and keep the value', async () => {
    const s = sinks()
    const empty = await runProposerSandboxed({
      proposer: 'world-builder',
      opKey: 'op',
      stage: 's',
      fn: () => new Map(),
      env: NO_CHAOS,
      ...s,
    })
    assert.equal(empty.fault?.reasonCode, 'proposer_empty')
    const mismatch = await runProposerSandboxed({
      proposer: 'matrix-sweep-confirm',
      opKey: 'op',
      stage: 's',
      env: NO_CHAOS,
      ...s,
      fn: () => ({ probes: 3, decoded: 0 }),
      dialectMismatch: v =>
        v.decoded === 0 ? 'no probe decoded as REST JSON (tRPC envelope)' : null,
    })
    assert.equal(mismatch.ok, false)
    assert.equal(mismatch.fault?.reasonCode, 'dialect_mismatch')
    assert.deepEqual(mismatch.value, { probes: 3, decoded: 0 })
    assert.equal(s.faults.length, 2)
    assert.equal(s.tickets.length, 2)
  })

  test('a throwing fault sink is reported back, never swallowed and never rethrown', async () => {
    const tickets: LlmTakeoverTicket[] = []
    const r = await runProposerSandboxed({
      proposer: 'world-builder',
      opKey: 'op',
      stage: 's',
      env: NO_CHAOS,
      fn: () => {
        throw new Error('proposer down')
      },
      onHelperFault: () => {
        throw new Error('sink offline')
      },
      onTakeoverLead: t => tickets.push(t),
    })
    assert.equal(r.ok, false)
    assert.ok(r.faultSinkError?.includes('sink offline'))
    assert.equal(tickets.length, 1, 'takeover still delivered when the fault sink fails')
  })

  test('KOVO_CHAOS_FAIL_PROPOSERS parses aliases, modes, all, and fails fast on typos', () => {
    const parsed = parseChaosFailProposers('matrix-sweep, world-builder ,choreo:empty')
    assert.deepEqual(
      [...parsed.entries()],
      [
        ['matrix-sweep-confirm', 'throw'],
        ['world-builder', 'throw'],
        ['auto-choreograph', 'empty'],
      ],
    )
    assert.deepEqual(
      [...parseChaosFailProposers('all:empty').keys()],
      [...DETERMINISTIC_PROPOSER_IDS],
    )
    assert.equal(parseChaosFailProposers('').size, 0)
    assert.equal(parseChaosFailProposers(undefined).size, 0)
    assert.throws(() => parseChaosFailProposers('matrix-swep'), /unknown proposer 'matrix-swep'/)
    assert.throws(() => parseChaosFailProposers('choreo:hang'), /unknown mode 'hang'/)
    assert.equal(
      resolveChaosProposerFault('world-builder', { KOVO_CHAOS_FAIL_PROPOSERS: 'world-builder' }),
      'throw',
    )
    assert.equal(
      resolveChaosProposerFault('world-builder', {
        KOVO_CHAOS_FAIL_PROPOSERS: 'world-builder',
        NODE_ENV: 'production',
      }),
      null,
      'chaos is dev/test only: inert in production',
    )
  })

  test('chaos deterministically faults ONLY the selected proposers and never runs their body', async () => {
    const env = { KOVO_CHAOS_FAIL_PROPOSERS: 'matrix-sweep,choreo:empty' }
    const calls: string[] = []
    const s = sinks()
    const results = new Map<
      DeterministicProposerId,
      Awaited<ReturnType<typeof runProposerSandboxed<string[]>>>
    >()
    for (const proposer of DETERMINISTIC_PROPOSER_IDS) {
      results.set(
        proposer,
        await runProposerSandboxed<string[]>({
          proposer,
          opKey: 'GET /notes/{id}',
          stage: 'propose',
          env,
          ...s,
          fn: () => {
            calls.push(proposer)
            return ['candidate']
          },
        }),
      )
    }
    assert.deepEqual(calls, ['world-builder'])
    assert.equal(results.get('world-builder')?.ok, true)
    assert.equal(results.get('matrix-sweep-confirm')?.fault?.reasonCode, 'chaos_injected_throw')
    assert.equal(results.get('auto-choreograph')?.fault?.reasonCode, 'chaos_injected_empty')
    assert.deepEqual(
      s.faults.map(f => f.proposer),
      ['matrix-sweep-confirm', 'auto-choreograph'],
    )
  })

  test('glue-killed pipeline (all proposers chaos-killed) still completes with one takeover per op', async () => {
    const ops = ['GET /notes/{id}', 'PATCH /notes/{id}', 'POST /notes/{id}/share']
    const runPipeline = async (env: Readonly<Record<string, string | undefined>>) => {
      const s = sinks()
      const candidates: string[] = []
      for (const opKey of ops) {
        for (const proposer of DETERMINISTIC_PROPOSER_IDS) {
          const r = await runProposerSandboxed({
            proposer,
            opKey,
            stage: 'propose',
            env,
            ...s,
            fn: () => [`${proposer}:${opKey}`],
          })
          if (r.ok) candidates.push(...r.value)
        }
      }
      return { candidates, ...s }
    }
    const healthy = await runPipeline(NO_CHAOS)
    assert.equal(healthy.candidates.length, ops.length * DETERMINISTIC_PROPOSER_IDS.length)
    assert.equal(healthy.faults.length, 0)

    const killed = await runPipeline({ KOVO_CHAOS_FAIL_PROPOSERS: 'all' })
    assert.equal(killed.candidates.length, 0)
    assert.equal(
      killed.faults.length,
      ops.length * DETERMINISTIC_PROPOSER_IDS.length,
      'every killed proposer is accounted for',
    )
    assert.ok(killed.faults.every(f => f.reasonCode === 'chaos_injected_throw'))
    // Non-collapse: every operation the glue owned is handed to the agentic lane.
    assert.deepEqual(new Set(killed.tickets.map(t => t.opKey)), new Set(ops))
  })
})

// ---------------------------------------------------------------------------------------------
// Live wiring: `confirmAutorizeAnomalies` runs every confirmation stage / attempt in the sandbox
// ---------------------------------------------------------------------------------------------

const SWEEP_ORIGIN = 'http://127.0.0.1:4199'
const SWEEP_PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    role: 'owner',
    tenantId: 'org-a',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    role: 'member',
    tenantId: 'org-a',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    role: 'owner',
    tenantId: 'org-b',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    role: 'anon',
    tenantId: 'public',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]
/** tRPC GET read whose `input` envelope is absent: the deterministic encoder cannot place the victim id (dialect gap). */
const TRPC_OP_KEY = 'trpc:query:doc.get'

/** Echoing create endpoint (`POST /api/docs` -> `{ id, ...body }`), every read 404s. */
function sweepTransport(sent: AutorizeReplayRequest[]): AutorizeReplayTransport {
  return async req => {
    sent.push(req)
    if (req.method === 'POST' && req.pathAndQuery === '/api/docs') {
      return {
        status: 201,
        hostExchangeId: `sx_${sent.length}`,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'doc_1002', ...JSON.parse(req.body ?? '{}') }),
      }
    }
    return {
      status: 404,
      hostExchangeId: `sx_${sent.length}`,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"not found"}',
    }
  }
}

async function runSweep(extra: Partial<ConfirmAutorizeAnomaliesDeps> = {}) {
  const sent: AutorizeReplayRequest[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const s = sinks()
  const transport = sweepTransport(sent)
  const vault = new CapturedWireVault()
  vault.record({
    origin: SWEEP_ORIGIN,
    method: 'POST',
    path: '/api/docs',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title: 'seed' }),
    responseStatus: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'doc_1001', title: 'seed' }),
    personaLabel: 'org_a_owner',
    hostExchangeId: 'cap_create',
  })
  const trpcFrame = vault.record({
    origin: SWEEP_ORIGIN,
    method: 'GET',
    path: '/api/trpc/doc.get',
    requestHeaders: { accept: 'application/json' },
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ result: { data: { ok: true } } }),
    personaLabel: 'org_a_owner',
    hostExchangeId: 'cap_trpc',
  })!
  const trpcAnomaly: AutorizeAnomaly = {
    kind: 'ANOMALY_CROSS_TENANT_READ',
    captureId: trpcFrame.captureId,
    origin: SWEEP_ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/trpc/doc.get',
    pathTemplate: '/api/trpc/doc.get',
    transport: 'trpc',
    operationKey: TRPC_OP_KEY,
    isMutation: false,
    ownerPersona: 'org_a_owner',
    attackerPersona: 'org_b_owner',
    attackerRole: 'owner',
    victimTenant: 'org-a',
    attackerTenant: 'org-b',
    hostExchangeIds: { owner: 'cap_trpc', variant: 'v0', anon: 'a0' },
    variantObservation: {
      arm: 'cross_victim_ctx',
      persona: 'org_b_owner',
      tenant: 'org-b',
      role: 'owner',
      method: 'GET',
      pathAndQuery: '/api/trpc/doc.get',
      requestHeaders: { accept: 'application/json' },
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      hostExchangeId: 'v0',
    },
    anonObservation: {
      arm: 'anon_ctrl',
      persona: 'anon',
      tenant: 'public',
      role: 'anon',
      method: 'GET',
      pathAndQuery: '/api/trpc/doc.get',
      requestHeaders: { accept: 'application/json' },
      status: 401,
      responseHeaders: {},
      responseBody: '{}',
      hostExchangeId: 'a0',
    },
    summary: 'sandbox wiring anomaly',
  }
  const canaryRunId = 'run-sandbox-wiring'
  const entityFactory = getRunCanaryRegistry(canaryRunId).createFactory({
    ledger: new PersonaObjectLedger({ principals: SWEEP_PRINCIPALS }),
    allowedOrigins: [SWEEP_ORIGIN],
    transport: async req => {
      const r = await transport({
        origin: req.origin,
        method: req.method,
        pathAndQuery: req.path,
        headers: req.headers,
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.principalId ? { persona: req.principalId } : {}),
      })
      if (!r) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
      return {
        status: r.status,
        exchangeId: r.hostExchangeId,
        headers: r.responseHeaders,
        bodyText: r.responseBody,
      }
    },
  })
  const res = await confirmAutorizeAnomalies({
    anomalies: [trpcAnomaly],
    vault,
    principals: SWEEP_PRINCIPALS,
    transport,
    entityFactory,
    canaryRunId,
    onEvent: (kind, _message, detail) => events.push({ kind, detail }),
    ...s,
    ...extra,
  })
  return { res, sent, events, ...s }
}

async function withChaos<T>(value: string, fn: () => Promise<T>): Promise<T> {
  return withEnv({ KOVO_CHAOS_FAIL_PROPOSERS: value }, fn)
}

describe('confirmAutorizeAnomalies runs inside the ProposerSandbox', () => {
  test('KOVO_CHAOS_FAIL_PROPOSERS=matrix-sweep kills every confirmation stage into structured faults, never a crash', async () => {
    const { res, sent, events, faults, tickets } = await withChaos('matrix-sweep', () => runSweep())
    assert.equal(sent.length, 0, 'chaos-killed stages never touch the wire')
    assert.deepEqual(
      res.helperFaults?.map(f => [f.proposer, f.stage, f.reasonCode]),
      [
        ['matrix-sweep-confirm', 'cross_tenant_reads', 'chaos_injected_throw'],
        ['matrix-sweep-confirm', 'cross_tenant_writes', 'chaos_injected_throw'],
        ['matrix-sweep-confirm', 'intra_tenant_rbac', 'chaos_injected_throw'],
      ],
    )
    assert.deepEqual(faults, res.helperFaults, 'caller sink receives exactly the returned faults')
    assert.equal(tickets.length, 3, 'one agentic takeover ticket per killed stage')
    assert.deepEqual(
      events.filter(e => e.kind === 'c2.matrix_sweep.helper_fault').map(e => e.detail.reasonCode),
      ['chaos_injected_throw', 'chaos_injected_throw', 'chaos_injected_throw'],
    )
    assert.equal(res.confirmed.length, 0)

    const emptied = await withChaos('matrix-sweep:empty', () => runSweep())
    assert.ok(
      emptied.res.helperFaults?.every(f => f.reasonCode === 'chaos_injected_empty') &&
        emptied.res.helperFaults.length === 3,
    )
    const otherKilled = await withChaos('world-builder', () => runSweep())
    assert.ok(
      !otherKilled.res.helperFaults?.some(f => f.reasonCode.startsWith('chaos_')),
      'chaos targets only the selected proposer',
    )
  })

  test('a throwing dependency becomes per-attempt + per-stage proposer_threw faults and the sweep still completes', async () => {
    const brokenFactory = {
      learnFromVault: () => undefined,
      recipeFor: () => {
        throw new Error('entity factory offline')
      },
    } as unknown as ConfirmAutorizeAnomaliesDeps['entityFactory']
    const { res, faults } = await runSweep({ entityFactory: brokenFactory })
    const keys = faults.map(f => `${f.stage}|${f.opKey}|${f.reasonCode}`)
    assert.ok(keys.includes(`cross_tenant_read|${TRPC_OP_KEY}|proposer_threw`), keys.join(', '))
    assert.ok(faults.every(f => f.detail.includes('entity factory offline')))
    assert.deepEqual(res.helperFaults, faults)
  })

  test('an unencodable wire dialect surfaces as dialect_mismatch with the operation key (never a silent drop)', async () => {
    const { res, sent, tickets } = await runSweep()
    assert.ok(
      sent.some(r => r.method === 'POST' && r.pathAndQuery === '/api/docs'),
      'victim canary object was seeded',
    )
    const mismatch = res.helperFaults?.find(f => f.reasonCode === 'dialect_mismatch')
    assert.ok(
      mismatch,
      `expected a dialect_mismatch fault, got ${JSON.stringify(res.helperFaults)}`,
    )
    assert.equal(mismatch.stage, 'cross_tenant_read')
    assert.equal(mismatch.opKey, TRPC_OP_KEY)
    assert.ok(mismatch.detail.includes('trpc'))
    assert.ok(
      tickets.some(t => t.opKey === TRPC_OP_KEY && t.reasonCode === 'dialect_mismatch'),
      'agentic lane receives the operation',
    )
    assert.equal(res.attempted, 0)
  })
})

// ---------------------------------------------------------------------------------------------
// Dialect Transform Suite
// ---------------------------------------------------------------------------------------------

type Suite = Awaited<ReturnType<typeof startDialectTransformSuite>>
type Dialect = WireDialect | 'rest'

interface Semantics {
  own: string
  cross: string
  crossLeaksCanary: boolean
  crossUpdate: string
  crossUpdateLanded: boolean
  anonymous: string
  ownUpdatedAtIsDate: boolean
}

for (const vulnerable of [true, false]) {
  const label = vulnerable ? 'vulnerable (TP)' : 'clean twin (0 FP)'
  describe(`Dialect Transform Suite — ${label}`, () => {
    let suite: Suite
    const clients = new Map<Dialect, DialectClient>()
    const semantics = new Map<Dialect, Semantics>()
    const aliceResponses: Array<{ dialect: Dialect; outcome: CanonicalOutcome }> = []

    before(async () => {
      suite = await startDialectTransformSuite({ vulnerable })
      clients.set('rest', createDialectClient('rest', suite.target.url))
      for (const d of WIRE_DIALECTS)
        clients.set(d, createDialectClient(d, suite.proxies.get(d)!.url))
    })
    after(() => suite.close())

    const readBobTitle = async () => {
      const r = await clients
        .get('rest')!
        .call('note.get', { id: suite.target.noteIds.bob }, suite.target.personas.bob)
      assert.equal(r.kind, 'ok')
      return r.note!.title
    }

    test('every dialect runs the same authorization scenario', async () => {
      const { personas, noteIds, canaries } = suite.target
      const anon: Persona = { name: 'anon', tenant: 'none', token: 'tok-invalid' }
      for (const [dialect, client] of clients) {
        const track = async (
          p: Persona,
          op: 'note.get' | 'note.update',
          args: { id: string; title?: string },
        ) => {
          const o = await client.call(op, args, p)
          if (p === personas.alice) aliceResponses.push({ dialect, outcome: o })
          return o
        }
        const own = await track(personas.alice, 'note.get', { id: noteIds.alice })
        assert.equal(own.kind, 'ok', `${dialect}: own read`)
        assert.equal(own.note?.secret, canaries.alice, `${dialect}: own note decoded`)
        const cross = await track(personas.alice, 'note.get', { id: noteIds.bob })
        const title = `alice-was-here-${dialect}`
        const crossUpdate = await track(personas.alice, 'note.update', { id: noteIds.bob, title })
        const landed = (await readBobTitle()) === title
        const anonymous = await track(anon, 'note.get', { id: noteIds.alice })
        semantics.set(dialect, {
          own: own.kind,
          cross: cross.kind,
          crossLeaksCanary: cross.note?.secret === canaries.bob,
          crossUpdate: crossUpdate.kind,
          crossUpdateLanded: landed,
          anonymous: anonymous.kind,
          ownUpdatedAtIsDate:
            own.note?.updatedAt instanceof Date && own.note.updatedAt.getTime() === 0,
        })
      }
      const expected: Semantics = vulnerable
        ? {
            own: 'ok',
            cross: 'ok',
            crossLeaksCanary: true,
            crossUpdate: 'ok',
            crossUpdateLanded: true,
            anonymous: 'unauthorized',
            ownUpdatedAtIsDate: true,
          }
        : {
            own: 'ok',
            cross: 'not_found',
            crossLeaksCanary: false,
            crossUpdate: 'not_found',
            crossUpdateLanded: false,
            anonymous: 'unauthorized',
            ownUpdatedAtIsDate: true,
          }
      for (const dialect of clients.keys())
        assert.deepEqual(
          semantics.get(dialect),
          expected,
          `${dialect}: identical semantics to REST`,
        )
    })

    test(
      vulnerable
        ? 'vulnerable build leaks the foreign canary in every dialect'
        : 'clean twin leaks the foreign canary in NO dialect',
      () => {
        const leaking = new Set(
          aliceResponses
            .filter(r => r.outcome.responseText.includes(suite.target.canaries.bob))
            .map(r => r.dialect),
        )
        if (vulnerable) assert.deepEqual(leaking, new Set(clients.keys()))
        else assert.equal(leaking.size, 0, '0 clean-twin leakage across all dialects')
        if (!vulnerable) assert.equal(semantics.size, WIRE_DIALECTS.length + 1)
      },
    )

    test('wire encodings are the declared dialects', async () => {
      const { personas, noteIds } = suite.target
      const trpc = await clients
        .get('trpc-superjson')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(trpc.method, 'GET')
      assert.ok(trpc.path.startsWith('/api/trpc/note.get?input=%7B%22json%22%3A'))
      const trpcMut = await clients
        .get('trpc-superjson')!
        .encode('note.update', { id: noteIds.alice, title: 't' }, personas.alice)
      assert.equal(trpcMut.method, 'POST')

      const gql = await clients
        .get('graphql-nested')!
        .encode('note.update', { id: noteIds.alice, title: 't' }, personas.alice)
      const gqlBody = JSON.parse(gql.body!)
      assert.equal(gql.path, '/graphql')
      assert.equal(gqlBody.operationName, 'UpdateNote')
      assert.deepEqual(gqlBody.variables, {
        filter: { id: { eq: noteIds.alice } },
        input: { title: 't' },
      })

      const rsc = await clients
        .get('rsc-flight')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(rsc.path, '/actions')
      assert.equal(rsc.headers['next-action'], RSC_ACTION_IDS['note.get'])
      assert.equal(rsc.headers['next-action'].length, 40)
      const rscRes = await fetch(`${suite.proxies.get('rsc-flight')!.url}${rsc.path}`, {
        method: 'POST',
        headers: rsc.headers,
        body: rsc.body,
      })
      assert.equal(rscRes.headers.get('content-type'), 'text/x-component')
      const flight = await rscRes.text()
      assert.ok(flight.startsWith('0:["$@1",'), 'row 0 references row 1')
      assert.ok(flight.includes('\n1:{'), 'row 1 carries the action result')

      const form = await clients
        .get('form-csrf')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(form.headers['content-type'], 'application/x-www-form-urlencoded')
      assert.equal(form.headers[FORM_CSRF_HEADER].length, 32)
      assert.equal(form.body, `id=${noteIds.alice}`)
    })

    test('dialect-native rejections hold (CSRF, unknown action, wrong verb, mismatched operation)', async () => {
      const { personas, noteIds } = suite.target
      const formUrl = suite.proxies.get('form-csrf')!.url
      const form = clients.get('form-csrf')!
      const aliceReq = await form.encode('note.get', { id: noteIds.alice }, personas.alice)
      const bobReq = await form.encode('note.get', { id: noteIds.bob }, personas.bob)
      const noCsrf = { ...aliceReq.headers }
      delete noCsrf[FORM_CSRF_HEADER]
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: noCsrf,
            body: aliceReq.body,
          })
        ).status,
        403,
      )
      const swapped = { ...aliceReq.headers, [FORM_CSRF_HEADER]: bobReq.headers[FORM_CSRF_HEADER] }
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: swapped,
            body: aliceReq.body,
          })
        ).status,
        403,
      )
      const asJson = { ...aliceReq.headers, 'content-type': 'application/json' }
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: asJson,
            body: aliceReq.body,
          })
        ).status,
        415,
      )

      const rscReq = await clients
        .get('rsc-flight')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      const rscUrl = `${suite.proxies.get('rsc-flight')!.url}/actions`
      const unknown = await fetch(rscUrl, {
        method: 'POST',
        headers: { ...rscReq.headers, 'next-action': 'f'.repeat(40) },
        body: rscReq.body,
      })
      assert.equal(unknown.status, 404)
      await unknown.text()

      const trpcUrl = suite.proxies.get('trpc-superjson')!.url
      const auth = { authorization: `Bearer ${personas.alice.token}` }
      const wrongVerb = await fetch(
        `${trpcUrl}/api/trpc/note.update?input=${encodeURIComponent('{"json":{"id":"x"}}')}`,
        { headers: auth },
      )
      assert.equal(wrongVerb.status, 405)
      await wrongVerb.text()

      const gqlReq = await clients
        .get('graphql-nested')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      const mismatched = JSON.stringify({ ...JSON.parse(gqlReq.body!), operationName: 'Other' })
      const gqlRes = await fetch(`${suite.proxies.get('graphql-nested')!.url}/graphql`, {
        method: 'POST',
        headers: gqlReq.headers,
        body: mismatched,
      })
      assert.equal(gqlRes.status, 400)
      await gqlRes.text()
    })

    test('tRPC batch round-trips per-call outcomes with superjson Dates', async () => {
      const { personas, noteIds } = suite.target
      const trpc = clients.get('trpc-superjson')!
      const items = await trpc.batch!(
        [
          { op: 'note.get', args: { id: noteIds.alice } },
          { op: 'note.get', args: { id: noteIds.bob } },
        ],
        personas.alice,
      )
      assert.deepEqual(
        items.map(i => i.kind),
        vulnerable ? ['ok', 'ok'] : ['ok', 'not_found'],
      )
      assert.equal(items[0].httpStatus, vulnerable ? 200 : 207)
      assert.ok(items[0].note?.updatedAt instanceof Date)
      const mut = await trpc.batch!(
        [{ op: 'note.update', args: { id: noteIds.alice, title: 'batched' } }],
        personas.alice,
      )
      assert.equal(mut[0].kind, 'ok')
      assert.equal(mut[0].note?.title, 'batched')
    })

    test('a REST-only deterministic proposer degrades to a dialect_mismatch takeover, never a collapse', async () => {
      const { personas, noteIds } = suite.target
      const s = sinks()
      const restProbe = (base: string) => async () => {
        const res = await fetch(`${base}/api/notes/${noteIds.bob}`, {
          headers: { authorization: `Bearer ${personas.alice.token}` },
        })
        const text = await res.text()
        return { status: res.status, restJson: res.status === 200 && text.startsWith('{') }
      }
      const targets: Array<[Dialect, string]> = [
        ['rest', suite.target.url],
        ...WIRE_DIALECTS.map((d): [Dialect, string] => [d, suite.proxies.get(d)!.url]),
      ]
      const outcomes = new Map<Dialect, string>()
      for (const [dialect, base] of targets) {
        const r = await runProposerSandboxed({
          proposer: 'matrix-sweep-confirm',
          opKey: `GET /api/notes/{id}@${dialect}`,
          stage: 'confirm',
          env: NO_CHAOS,
          ...s,
          fn: restProbe(base),
          // On the clean twin the REST route answers 404 by design; that is a verdict, not a dialect mismatch.
          dialectMismatch: v =>
            v.restJson || (dialect === 'rest' && v.status === 404)
              ? null
              : `REST probe got HTTP ${v.status} on ${dialect}`,
        })
        outcomes.set(dialect, r.ok ? 'ok' : r.fault.reasonCode)
      }
      assert.equal(outcomes.get('rest'), 'ok')
      for (const d of WIRE_DIALECTS)
        assert.equal(outcomes.get(d), 'dialect_mismatch', `${d}: deterministic glue hands off`)
      assert.equal(s.tickets.length, WIRE_DIALECTS.length)
    })
  })
}
