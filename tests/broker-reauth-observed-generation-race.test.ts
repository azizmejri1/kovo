/**
 * Broker re-auth dedup baseline is the generation a request was SENT under, not a post-response read of the
 * live persona clone. Two requests depart under pool generation N; A's 401 refreshes N -> N+1 and A's retry
 * re-syncs the shared clone to N+1. B's slower stale 401 then lands inside `minRefreshIntervalMs`: with the
 * send-time baseline (N) the pool answers `'already-fresh'` and B retries on N+1; a post-response read (N+1)
 * would answer `'paced'` and surface B's stale-credential 401 as a spurious denial.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { PersonaSessionRefreshOutcome } from '../src/server/boundary/auth/persona-auth-types.ts'

const APP_ORIGIN = 'https://app.observed-gen-race.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'

function tokenSession(token: string): MintedPersonaSession {
  return { headerType: 'bearer', value: token, adapterUsed: 'json' } as MintedPersonaSession
}

/** Persona whose session reads live through one shared pool clone (models the run-session persona clone). */
function setup() {
  const pool = new PersonaSessionPool({ minRefreshIntervalMs: 5_000 })
  let mints = 0
  pool.register(HANDLE, {
    session: tokenSession('tok_gen1_aaaaaaaa'),
    allowlist: [APP_ORIGIN],
    refresh: async () => tokenSession(`tok_gen${++mints + 1}_bbbbbbbb`),
  })
  const clone = pool.clone(HANDLE)!
  const header = (): string => clone.headersFor(APP_ORIGIN)?.['Authorization'] ?? ''
  const persona: ResolvedPersona = {
    id: `persona-${HANDLE}`,
    handle: HANDLE,
    roleLabel: 'member:tenant-a',
    originAllowlist: [APP_ORIGIN],
    authKind: 'login',
    headerName: 'Authorization',
    secret: 'pw',
    canaryMarkers: [],
    session: {
      headerType: 'bearer',
      adapterUsed: 'json',
      get value() {
        return header().replace(/^Bearer /, '')
      },
      get generation() {
        return clone.servedGeneration
      },
    },
  }
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    personas: new Map([[HANDLE, persona]]),
  }
  return { pool, grant }
}

test(
  'slow sibling 401 sent under gen N retries as already-fresh after a fast sibling refreshed to N+1',
  { timeout: 2_000 },
  async t => {
    const { pool, grant } = setup()
    const outcomes: PersonaSessionRefreshOutcome[] = []
    const observed: Array<number | undefined> = []
    let staleArrivals = 0
    let releaseSecondStale!: () => void
    const secondStaleHeld = new Promise<void>(resolve => (releaseSecondStale = resolve))
    let releaseFirstStale!: () => void
    const bothDeparted = new Promise<void>(resolve => (releaseFirstStale = resolve))
    const sentTokens: string[] = []
    const unauthorized = {
      status: 401,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }

    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async (handle, runId, _origin, options) => {
        observed.push(options?.observedGeneration)
        const outcome = await pool.refresh(handle, options?.observedGeneration, runId, {
          ...(options?.signal ? { signal: options.signal } : {}),
        })
        outcomes.push(outcome)
        return outcome === 'refreshed' || outcome === 'already-fresh'
      },
      transport: async (_url, _address, _signal, options) => {
        const headers = options?.headers ?? {}
        const auth =
          Object.entries(headers).find(([k]) => k.toLowerCase() === 'authorization')?.[1] ?? ''
        sentTokens.push(auth.includes('gen1') ? 'gen1' : 'fresh')
        if (!auth.includes('gen1')) {
          releaseSecondStale() // A's retry on the refreshed credential hit the wire: N+1 is now served
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            body: '{"ok":true}',
          }
        }
        staleArrivals += 1
        if (staleArrivals === 1) {
          await bothDeparted // A's 401 waits until B departed under the same stale gen N
          return unauthorized
        }
        releaseFirstStale()
        await secondStaleHeld // B's 401 is slow: it lands after A refreshed and re-synced the clone
        return unauthorized
      },
    })
    t.after(() => broker.closeTransport())

    const req: BrokerHttpRequest = {
      origin: APP_ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      persona: HANDLE,
    }
    const [a, b] = await Promise.all([
      broker.executeHttp(req, grant, AbortSignal.timeout(1_500)),
      broker.executeHttp(req, grant, AbortSignal.timeout(1_500)),
    ])

    assert.equal(a.status, 200, 'fast sibling retries on the refreshed credential')
    assert.equal(
      b.status,
      200,
      'slow sibling is not surfaced as a spurious stale-credential denial',
    )
    assert.deepEqual(
      observed,
      [1, 1],
      'both re-auths carry the send-time generation N, never the post-response N+1',
    )
    assert.deepEqual(outcomes, ['refreshed', 'already-fresh'])
    assert.equal(pool.refreshCount(HANDLE), 1, 'exactly one upstream re-login')
    assert.equal(pool.generation(HANDLE), 2)
    assert.deepEqual(
      sentTokens.filter(s => s === 'fresh').length,
      2,
      'both retries ride the N+1 credential',
    )
  },
)

test(
  'a stale 401 sent under the latest generation is still paced (no IdP thrash)',
  { timeout: 2_000 },
  async t => {
    const { pool, grant } = setup()
    assert.equal(await pool.refresh(HANDLE, 1), 'refreshed')
    const outcomes: PersonaSessionRefreshOutcome[] = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async (handle, runId, _origin, options) => {
        const outcome = await pool.refresh(handle, options?.observedGeneration, runId)
        outcomes.push(outcome)
        return outcome === 'refreshed' || outcome === 'already-fresh'
      },
      transport: async () => ({
        status: 401,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    })
    t.after(() => broker.closeTransport())
    const res = await broker.executeHttp(
      { origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/api/me', persona: HANDLE },
      grant,
      AbortSignal.timeout(1_500),
    )
    assert.equal(res.status, 401)
    assert.deepEqual(
      outcomes,
      ['paced'],
      'sent under gen N+1 inside minRefreshIntervalMs: paced, not re-refreshed',
    )
    assert.equal(pool.refreshCount(HANDLE), 1)
  },
)
