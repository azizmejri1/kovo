/**
 * Behavioral identity-cookie detection (`IdentityCarrierSet`): the broker's shared-session persona
 * quarantine decides which cookies carry identity from their values across personas, never from
 * cookie names. Shared auxiliary cookies must never quarantine; a shared session cookie must
 * quarantine whatever it is called; active ablation attests opaque bearers.
 */

import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  ablateIdentityCookies,
  attestIdentityBearers,
  classifyIdentityCookies,
  cookieValueStrength,
  forgetPersonaCookieJars,
  isBehavioralIdentityCookie,
  notePersonaCookieJar,
} from '../src/server/boundary/identity/cookie-ablation.ts'
import type { PersonaCookieLedger } from '../src/server/boundary/identity/cookie-ablation.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'

const origin = 'https://app.cookie-ablation.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

const tokenA = 'a3f9c2e17b4d8f60e5a1c9d3b7f2e8a4c6d0b9e3f7a1c5d8e2b6f0a4c8d3e7b1'
const tokenB = '7e2b9d4f1a6c3e8b0d5f2a7c4e9b1d6f3a8c5e0b2d7f4a9c6e1b3d8f5a0c7e2b'
const tokenC = 'c1e5a9d3f7b2e6a0d4c8f3b7e1a5d9c2f6b0e4a8d3c7f1b5e9a2d6c0f4b8e3a7'
const jwtFor = (sub: string) => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub })).toString('base64url')}.c2lnbmF0dXJlLXZhbHVlLWZvci10ZXN0`

function cookiePersona(handle: string, cookie: string): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: cookie,
    canaryMarkers: [],
  }
}

function makeGrant(personas: ReadonlyArray<ResolvedPersona>): Grant {
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 50,
    personas: new Map(personas.map(entry => [entry.handle, entry])),
    canRead: (value: string) => value === origin,
    audit: () => {},
  }
}

async function runPersonas(cookies: Readonly<Record<string, string>>) {
  const transport = async (): Promise<RawHttpResponse> => ({
    status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}', bodyBytes: 11,
  })
  const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
  const grant = makeGrant(Object.entries(cookies).map(([handle, cookie]) => cookiePersona(handle, cookie)))
  const signal = AbortSignal.timeout(30_000)
  const outcomes: Record<string, 'ok' | 'quarantined'> = {}
  for (const handle of Object.keys(cookies)) {
    try {
      await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/api/v1/me', persona: handle }, grant, signal)
      outcomes[handle] = 'ok'
    } catch (err) {
      assert.match(String(err), /Persona scope mismatch/)
      outcomes[handle] = 'quarantined'
    }
  }
  const mismatches = broker.getPersonaScopeMismatches().map(m => ({ expected: m.expected, observed: m.observed, source: m.source }))
  return { outcomes, mismatches }
}

describe('value-shape strength is name-agnostic', () => {
  test('URLs, paths, booleans and short flags are trivial; high-entropy and JWT values are identity-shaped', () => {
    for (const value of [`${encodeURIComponent(origin)}%2Fdashboard`, '/dashboard?next=1', 'true', 'FALSE', 'google', '1', 'en-US', 'dark']) {
      assert.equal(cookieValueStrength(value), 0, value)
    }
    assert.equal(cookieValueStrength('session_b'), 1, 'non-trivial low-entropy handle is weak')
    assert.equal(cookieValueStrength(tokenA), 2)
    assert.equal(cookieValueStrength(jwtFor('u1')), 3)
    assert.equal(isBehavioralIdentityCookie(tokenA), true)
    assert.equal(isBehavioralIdentityCookie('google'), false)
  })
})

describe('shared auxiliary cookies never quarantine', () => {
  const sharedAux = [
    `next-auth.callback-url=${encodeURIComponent(origin)}%2Fdashboard`,
    'auth_provider_sid=google',
    'clerk_session_hint=1',
    'x_shared=abc',
    `x_shared_opaque=${tokenC}`,
  ].join('; ')

  test('classifier: shared aux cookies are non-carriers next to distinct JWT session cookies', () => {
    const set = classifyIdentityCookies({
      org_a_owner: `${sharedAux}; __session=${jwtFor('user-a')}`,
      org_b_owner: `${sharedAux}; __session=${jwtFor('user-b')}`,
    })
    assert.deepEqual([...set.carriers], ['__session'])
    assert.deepEqual(Object.fromEntries(set.auxiliary), {
      'next-auth.callback-url': 'trivial_value',
      'auth_provider_sid': 'trivial_value',
      'clerk_session_hint': 'trivial_value',
      'x_shared': 'trivial_value',
      'x_shared_opaque': 'uniform_with_distinct_witness',
    })
  })

  test('broker: personas sharing aux cookies with distinct high-entropy sessions are both served', async () => {
    const { outcomes, mismatches } = await runPersonas({
      org_a_owner: `${sharedAux}; c_9f2a=${tokenA}`,
      org_b_owner: `${sharedAux}; c_9f2a=${tokenB}`,
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'ok' })
    assert.deepEqual(mismatches, [])
  })
})

describe('shared session cookies quarantine fail-closed, whatever their name', () => {
  for (const name of ['c_9f2a', 'zz', 'next-auth.callback-url', 'locale']) {
    test(`two personas presenting the same high-entropy "${name}" value are quarantined`, async () => {
      const shared = `theme=dark; ${name}=${tokenA}`
      const { outcomes, mismatches } = await runPersonas({ org_a_owner: shared, org_b_owner: shared })
      assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'quarantined' })
      assert.deepEqual(mismatches, [{ expected: 'org_b_owner', observed: 'org_a_owner', source: `vault_session:${name}` }])
    })
  }

  test('a session cookie that varies across other personas stays a carrier even beside a distinct witness', async () => {
    const { outcomes, mismatches } = await runPersonas({
      org_a_owner: `c_9f2a=${tokenA}; x_tok=${jwtFor('csrf-a')}`,
      org_b_owner: `c_9f2a=${tokenB}; x_tok=${jwtFor('csrf-b')}`,
      org_c_owner: `c_9f2a=${tokenA}; x_tok=${jwtFor('csrf-c')}`,
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'ok', org_c_owner: 'quarantined' })
    assert.deepEqual(mismatches, [{ expected: 'org_c_owner', observed: 'org_a_owner', source: 'vault_session:c_9f2a' }])
  })

  test('a shared JWT is only demoted by a distinct witness at least as strong (opaque witness is not enough)', () => {
    const set = classifyIdentityCookies({
      a: `c_jwt=${jwtFor('same-user')}; c_tok=${tokenA}`,
      b: `c_jwt=${jwtFor('same-user')}; c_tok=${tokenB}`,
    })
    assert.equal(set.carriers.has('c_jwt'), true)
  })

  test('weak shared handles with no distinct witness still quarantine', () => {
    const ledger: PersonaCookieLedger = new Map()
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'a', cookies: new Map([['k', 'session_b']]) }), [])
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'b', cookies: new Map([['k', 'session_b']]) }), [{ observed: 'a', cookie: 'k' }])
  })
})

describe('active 1-shot ablation attests opaque identity bearers', () => {
  const jar = `c_9f2a=${tokenA}; x_tok=${tokenB}; theme=dark`
  const probeAuth = async (cookieHeader: string) => (cookieHeader.includes(`c_9f2a=${tokenA}`) ? 200 : 401)

  test('stripping c_9f2a turns 2xx into 401: c_9f2a is the attested bearer', async () => {
    const result = await ablateIdentityCookies({ cookies: jar, probeAuth })
    assert.equal(result.baselineStatus, 200)
    assert.deepEqual(result.bearers, ['c_9f2a'])
    assert.deepEqual(result.probes.map(p => p.name).sort(), ['c_9f2a', 'theme', 'x_tok'])
  })

  test('an unauthenticated baseline attests nothing', async () => {
    const result = await ablateIdentityCookies({ cookies: jar, probeAuth: async () => 302 })
    assert.deepEqual({ baselineStatus: result.baselineStatus, bearers: result.bearers }, { baselineStatus: 302, bearers: [] })
  })

  test('an attested bearer stays a carrier even when uniform beside a distinct witness', async () => {
    const { bearers } = await ablateIdentityCookies({ cookies: jar, probeAuth })
    const jars = { a: `c_9f2a=${tokenA}; x_tok=${tokenB}`, b: `c_9f2a=${tokenA}; x_tok=${tokenC}` }
    assert.equal(classifyIdentityCookies(jars).carriers.has('c_9f2a'), false, 'unattested: demoted by the distinct witness')
    assert.equal(classifyIdentityCookies(jars, { attested: bearers }).carriers.has('c_9f2a'), true)

    const ledger: PersonaCookieLedger = new Map()
    attestIdentityBearers(ledger, origin, bearers)
    const cookies = (raw: string) => new Map(raw.split('; ').map(pair => pair.split('=') as [string, string]))
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'a', cookies: cookies(jars.a) }), [])
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'b', cookies: cookies(jars.b) }), [{ observed: 'a', cookie: 'c_9f2a' }])
  })
})

describe('ledger hygiene', () => {
  test('raw cookie values are never retained and eviction forgets the persona', () => {
    const ledger: PersonaCookieLedger = new Map()
    notePersonaCookieJar(ledger, { origin, persona: 'a', cookies: new Map([['c_9f2a', tokenA]]) })
    const dump = JSON.stringify([...ledger].map(([o, e]) => [o, [...e.jars].map(([p, j]) => [p, [...j]])]))
    assert.equal(dump.includes(tokenA), false)
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'b', cookies: new Map([['c_9f2a', tokenA]]) }), [{ observed: 'a', cookie: 'c_9f2a' }])
    forgetPersonaCookieJars(ledger, 'a')
    assert.equal(ledger.size, 0)
    assert.deepEqual(notePersonaCookieJar(ledger, { origin, persona: 'b', cookies: new Map([['c_9f2a', tokenA]]) }), [], 're-minted owner')
  })
})
