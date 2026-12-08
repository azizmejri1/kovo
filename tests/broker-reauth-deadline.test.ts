/**
 * Broker persona re-auth is bounded by the caller: the exchange's abort signal (plus the re-auth deadline) settles a
 * hanging re-login promptly, the observed pool generation reaches the re-auth handler for single-flight dedup, and
 * `disableAutoReauth` requests never trigger a re-login on an expired-session response (401 or 200 GraphQL envelope).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  BrokerReauthHandler,
  BrokerReauthOptions,
} from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import type { Store } from '../src/server/store.ts'
import { composeExecutionServices } from '../src/server/app/compose/compose-app.ts'

const APP_ORIGIN = 'https://app.reauth-deadline.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GRAPHQL_UNAUTH = JSON.stringify({
  data: null,
  errors: [{ message: 'not signed in', extensions: { code: 'UNAUTHENTICATED' } }],
})

function makePersona(generation?: number): ResolvedPersona {
  return {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member:tenant-a',
    originAllowlist: [APP_ORIGIN],
    authKind: 'login',
    headerName: 'Authorization',
    secret: 'pw',
    canaryMarkers: [],
    session: {
      headerType: 'bearer',
      value: 'stale_tok_v1_abcdef1234',
      adapterUsed: 'json',
      ...(generation !== undefined ? { generation } : {}),
    },
  }
}

function makeGrant(persona: ResolvedPersona): Grant {
  return {
    origin: APP_ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
}

/** Broker whose transport always answers an expired session (401, or 200 GraphQL UNAUTHENTICATED on `/graphql`). */
function makeBroker(reauth: BrokerReauthHandler): {
  broker: RequestBroker
  wireCalls: () => number
} {
  let wire = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth,
    transport: async url => {
      wire += 1
      if (url.pathname === '/graphql')
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: GRAPHQL_UNAUTH,
        }
      return {
        status: 401,
        headers: { 'content-type': 'application/json' },
        body: '{"error":"unauthorized"}',
      }
    },
  })
  return { broker, wireCalls: () => wire }
}

const restRequest: BrokerHttpRequest = {
  origin: APP_ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/me',
  persona: 'member_a',
}
const graphqlRequest: BrokerHttpRequest = {
  origin: APP_ORIGIN,
  method: 'GET',
  pathAndQuery: `/graphql?query=${encodeURIComponent('query Me { me { id } }')}`,
  persona: 'member_a',
}

test(
  'hanging persona re-auth settles within 250ms of the caller abort and sees an aborted signal',
  { timeout: 2_000 },
  async t => {
    let seen: BrokerReauthOptions | undefined
    const { broker } = makeBroker(async (_handle, _runId, _origin, options) => {
      seen = options
      return new Promise<boolean>(() => {}) // a browser re-login that never finishes
    })
    t.after(() => broker.closeTransport())
    const controller = new AbortController()
    const resourcesBefore = process.getActiveResourcesInfo().filter(r => r === 'Timeout').length
    const exchange = broker.executeHttp(restRequest, makeGrant(makePersona(3)), controller.signal)
    const outcome = exchange.then(
      () => 'settled',
      () => 'rejected',
    )
    while (!seen) await new Promise(resolve => setImmediate(resolve))
    assert.ok(seen.signal, 'the re-auth handler receives an abort signal')
    assert.equal(seen.signal.aborted, false)
    const abortedAt = performance.now()
    controller.abort()
    await outcome
    const elapsed = performance.now() - abortedAt
    assert.ok(
      elapsed <= 250,
      `exchange settled ${Math.round(elapsed)}ms after the caller abort (want <= 250ms)`,
    )
    assert.equal(seen.signal.aborted, true, 'the caller abort propagates into the re-auth signal')
    const resourcesAfter = process.getActiveResourcesInfo().filter(r => r === 'Timeout').length
    assert.ok(
      resourcesAfter <= resourcesBefore,
      'no ref-counted timer outlives the aborted re-auth',
    )
  },
)

test('observed pool generation and a live bounded signal are forwarded into the re-auth handler', async t => {
  const calls: Array<{ runId: string | undefined; options: BrokerReauthOptions | undefined }> = []
  const { broker } = makeBroker(async (_handle, runId, _origin, options) => {
    calls.push({ runId, options })
    return false
  })
  t.after(() => broker.closeTransport())
  const res = await broker.executeHttp(
    { ...restRequest, runId: 'run-gen' },
    makeGrant(makePersona(7)),
    AbortSignal.timeout(5_000),
  )
  assert.equal(res.status, 401)
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.runId, 'run-gen')
  assert.equal(calls[0]!.options?.observedGeneration, 7)
  assert.equal(calls[0]!.options?.signal?.aborted, false)
})

test('a persona without a served generation forwards no observedGeneration', async t => {
  const calls: Array<BrokerReauthOptions | undefined> = []
  const { broker } = makeBroker(async (_handle, _runId, _origin, options) => {
    calls.push(options)
    return false
  })
  t.after(() => broker.closeTransport())
  await broker.executeHttp(restRequest, makeGrant(makePersona()), AbortSignal.timeout(5_000))
  assert.equal(calls.length, 1)
  assert.equal(Object.hasOwn(calls[0] ?? {}, 'observedGeneration'), false)
})

test('disableAutoReauth makes zero re-auth calls on 401 and 200 GraphQL UNAUTHENTICATED (control: one each)', async t => {
  let reauthCalls = 0
  const { broker, wireCalls } = makeBroker(async () => {
    reauthCalls += 1
    return false
  })
  t.after(() => broker.closeTransport())
  const grant = makeGrant(makePersona(1))
  for (const req of [restRequest, graphqlRequest]) {
    reauthCalls = 0
    const wireBefore = wireCalls()
    const optedOut = await broker.executeHttp(
      { ...req, disableAutoReauth: true },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(reauthCalls, 0, `${req.pathAndQuery}: opted-out exchange must not re-authenticate`)
    assert.equal(
      wireCalls() - wireBefore,
      1,
      `${req.pathAndQuery}: opted-out exchange is sent exactly once`,
    )
    assert.equal(optedOut.status, req === graphqlRequest ? 200 : 401)
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    assert.equal(reauthCalls, 1, `${req.pathAndQuery}: control exchange re-authenticates once`)
  }
})

test('composed broker threads the caller signal and observed generation into PersonaAuthManager.requestReauth', async () => {
  const requested: unknown[][] = []
  const personaAuth = {
    sessions: { has: () => true },
    requestReauth: async (...args: unknown[]) => {
      requested.push(args)
      return true
    },
  } as unknown as PersonaAuthManager
  let captured: BrokerReauthHandler | undefined
  const fakeBroker = {
    setReauth: (fn: BrokerReauthHandler) => {
      captured = fn
    },
    setMintIsolatedSession: () => {},
  } as unknown as RequestBroker
  const canaryBroker = {} as CanaryBroker
  composeExecutionServices(
    {} as Store,
    { isDisposed: true, hasCanaryBroker: () => false, canaryBroker, attachCanaryBroker: () => {} },
    {
      personaAuth,
      canaryBroker,
      browser: {} as ScopedBrowser,
      backend: {} as WorkerBackend,
      labRunner: {} as LabRunner,
    },
    () => fakeBroker,
  )
  assert.ok(captured, 'owned broker is wired to persona re-auth')
  const signal = new AbortController().signal
  assert.equal(
    await captured('member_a', 'run-1', APP_ORIGIN, { signal, observedGeneration: 4 }),
    true,
  )
  assert.deepEqual(requested, [['member_a', 4, 'run-1', signal]])
})
