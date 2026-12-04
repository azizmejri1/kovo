/**
 * Shared-session persona quarantine must key on identity cookies only.
 *
 * Auth frameworks (NextAuth/Auth.js, Clerk, Supabase, ...) set auxiliary cookies whose names contain
 * `auth`/`session` but whose values repeat across identities: the callback URL, the CSRF double-submit
 * token, the PKCE verifier, locale. Treating one of those as a session handle quarantined every persona
 * of the app (`broker.persona_scope_mismatch` on every request). Two personas that present the same
 * real session token must still be quarantined.
 */

import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { classifyIdentityCookies } from '../src/server/boundary/identity/cookie-ablation.ts'

const origin = 'https://app.aux-cookie.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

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

function okTransport() {
  return async (): Promise<RawHttpResponse> => ({
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: '{"ok":true}',
    bodyBytes: 11,
  })
}

const sharedAux = [
  `next-auth.callback-url=${encodeURIComponent(origin)}%2Fdashboard`,
  'next-auth.csrf-token=0123456789abcdef0123456789abcdef%7Cfeedfacefeedfacefeedface',
  'authjs.pkce.code_verifier=shared-pkce-verifier-value-0001',
  'locale=en-US-shared-preference',
].join('; ')

async function runPair(cookieA: string, cookieB: string) {
  const broker = new RequestBroker({ resolve: async () => [publicAddr], transport: okTransport() })
  const grant = makeGrant([cookiePersona('org_a_owner', cookieA), cookiePersona('org_b_owner', cookieB)])
  const signal = AbortSignal.timeout(30_000)
  const request = (persona: string) => ({ origin, method: 'GET' as const, pathAndQuery: '/api/v1/me', persona })
  const first = await broker.executeHttp(request('org_a_owner'), grant, signal)
  return { broker, grant, signal, request, first }
}

describe('broker shared-session quarantine ignores auxiliary auth cookies', () => {
  test('shared auxiliary cookies classify as non-carriers next to distinct session tokens', () => {
    const set = classifyIdentityCookies({
      org_a_owner: `${sharedAux}; next-auth.session-token=session-token-for-org-a-0001`,
      org_b_owner: `${sharedAux}; next-auth.session-token=session-token-for-org-b-0002`,
    })
    assert.deepEqual([...set.carriers], ['next-auth.session-token'])
    assert.deepEqual(Object.fromEntries(set.auxiliary), {
      'next-auth.callback-url': 'trivial_value',
      'next-auth.csrf-token': 'uniform_with_distinct_witness',
      'authjs.pkce.code_verifier': 'uniform_with_distinct_witness',
      'locale': 'uniform_with_distinct_witness',
    })
  })

  test('personas sharing aux cookies but holding distinct session tokens are not quarantined', async () => {
    const { broker, grant, signal, request, first } = await runPair(
      `${sharedAux}; next-auth.session-token=session-token-for-org-a-0001`,
      `${sharedAux}; next-auth.session-token=session-token-for-org-b-0002`,
    )
    assert.equal(first.status, 200)
    const second = await broker.executeHttp(request('org_b_owner'), grant, signal)
    assert.equal(second.status, 200, 'shared callback-url/csrf/pkce/locale must not quarantine org_b_owner')
    const again = await broker.executeHttp(request('org_a_owner'), grant, signal)
    assert.equal(again.status, 200, 'and org_a_owner stays usable')
    assert.deepEqual(broker.getPersonaScopeMismatches(), [])
  })

  test('personas sharing the same session token are still quarantined', async () => {
    const shared = `${sharedAux}; next-auth.session-token=one-shared-login-session-0001`
    const { broker, grant, signal, request, first } = await runPair(shared, shared)
    assert.equal(first.status, 200, 'the first persona to use a session owns it')
    await assert.rejects(broker.executeHttp(request('org_b_owner'), grant, signal), /Persona scope mismatch/)
    const mismatches = broker.getPersonaScopeMismatches()
    assert.equal(mismatches.length, 1, 'one mismatch per persona pair')
    // Identical jars: nothing tells the identities apart, so every non-trivial shared cookie is a
    // fail-closed carrier; the source names one of them (never the trivial callback URL).
    assert.deepEqual(
      { expected: mismatches[0]?.expected, observed: mismatches[0]?.observed },
      { expected: 'org_b_owner', observed: 'org_a_owner' },
    )
    assert.match(mismatches[0]?.source ?? '', /^vault_session:(?!next-auth\.callback-url$)/)
  })
})
