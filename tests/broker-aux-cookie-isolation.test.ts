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
import { isIdentitySessionCookieName } from '../src/server/boundary/transport/session-cookie-names.ts'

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
  test('identity cookie names participate; auxiliary names never do', () => {
    for (const name of [
      'next-auth.session-token', '__Secure-next-auth.session-token', '__Secure-next-auth.session-token.0',
      'authjs.session-token', 'sid', 'connect.sid', 'jwt', 'access_token', 'id_token', 'auth_token', 'rb_sid',
    ]) assert.equal(isIdentitySessionCookieName(name), true, name)
    for (const name of [
      'next-auth.callback-url', '__Secure-next-auth.callback-url', 'next-auth.csrf-token', '__Host-next-auth.csrf-token',
      'authjs.callback-url', 'authjs.csrf-token', 'authjs.pkce.code_verifier', 'next-auth.pkce.code_verifier',
      'next-auth.state', 'authjs.nonce', 'sb-project-auth-token-code-verifier', '__clerk_redirect_url', 'auth_return_to',
      'session_locale', 'auth_lang', 'session_theme', 'auth_consent', 'auth_provider', 'auth_error', 'XSRF-TOKEN', 'csrf_session',
      'locale', '_ga', '_gid',
    ]) assert.equal(isIdentitySessionCookieName(name), false, name)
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
    assert.equal(mismatches.length, 1)
    assert.deepEqual(
      { expected: mismatches[0]?.expected, observed: mismatches[0]?.observed, source: mismatches[0]?.source },
      { expected: 'org_b_owner', observed: 'org_a_owner', source: 'vault_session:next-auth.session-token' },
    )
  })
})
