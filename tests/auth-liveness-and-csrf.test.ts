/**
 * Browser-session liveness oracle, wire-truth credential precedence and vault revocation epochs.
 *
 * - A refresh whose verify probe lands on a login route, renders a 200 login shell, answers 401, or
 *   returns a GraphQL UNAUTHENTICATED envelope is a typed `dead` verdict (never `refreshed`).
 * - MFA / CAPTCHA interstitials are a typed `blocked` verdict.
 * - Wire-observed bearers (opaque or JWT) beat storage tokens; access tokens beat `id_token`; a
 *   credential observed on one origin never binds to a sibling origin.
 * - `revokePersona` fails closed synchronously.
 */
import assert from 'node:assert/strict'
import { performance } from 'node:perf_hooks'
import { test } from 'node:test'
import {
  bindWireTruthBearers,
  classifyStorageToken,
  collectStorageTokenCandidates,
  fingerprintLivenessBody,
  observeWireBearer,
  selectLoginWireTruthBearers,
  selectWireTruthCredential,
  SessionLivenessError,
  verifySessionLiveness,
  wireTruthStorageBearer,
  type AuthLivenessSignature,
  type LivenessProbeResult,
} from '../src/server/boundary/auth/session-liveness.ts'
import { isPersonaRevoked, personaRevocationEpoch, revokePersona } from '../src/server/boundary/custody/vault.ts'
import type { BrowserSessionChromiumLaunchOptions, PlaywrightBrowserLike, PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'

const APP = 'https://app.lab.example'
const API = 'https://api.lab.example'
const SIGNATURE: AuthLivenessSignature = { verifyMethod: 'GET', verifyPath: '/dashboard', expectedStatus: 200 }

const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const fakeJwt = (claims: Record<string, unknown>) => `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ sub: 'canary-user', ...claims })}.c2lnbmF0dXJlLWNhbmFyeQ`
const ACCESS_JWT = fakeJwt({ token_use: 'access', scope: 'read' })
const ID_JWT = fakeJwt({ token_use: 'id', nonce: 'n-canary' })
const OPAQUE = 'opaque_canary_bearer_0123456789abcdef'

const AUTHED_HTML = '<html><body><nav>Projects <a href="/logout">Log out</a></nav><main>Dashboard</main></body></html>'
const LOGIN_SHELL_HTML = '<html><body><h1>Sign in</h1><form><input type="email" name="email"><input type="password" name="pw"><button>Log in</button></form></body></html>'

function probe(result: LivenessProbeResult) {
  return async () => result
}

test('liveness: login redirect, 200 login shell, 401 and GraphQL UNAUTHENTICATED are typed dead verdicts', async () => {
  const cases: Array<[LivenessProbeResult, string]> = [
    [{ status: 200, finalUrl: `${APP}/login?next=%2Fdashboard`, renderedBody: LOGIN_SHELL_HTML }, 'redirect_login'],
    [{ status: 302, location: '/users/sign_in', finalUrl: `${APP}/dashboard` }, 'redirect_login'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: LOGIN_SHELL_HTML }, 'login_shell'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, body: '{"error":"unauthorized"}' }, 'unauthorized_status'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, body: '{"data":null,"errors":[{"message":"denied","extensions":{"code":"UNAUTHENTICATED"}}]}' }, 'graphql_unauthenticated'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, headers: { 'WWW-Authenticate': 'Bearer error="invalid_token", error_description="token revoked"' } }, 'revoked'],
  ]
  for (const [result, reason] of cases) {
    assert.deepEqual(await verifySessionLiveness(probe(result), SIGNATURE), { status: 'dead', reason }, reason)
  }
  // Calibrated login-shell fingerprint matches even without heuristics (SPA shell with no password field rendered yet).
  const shell = '<html><body><div id="root" data-route="login">Welcome back</div></body></html>'
  const calibrated = { ...SIGNATURE, loginShellFp: fingerprintLivenessBody(shell) }
  assert.deepEqual(await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: shell }), calibrated), { status: 'dead', reason: 'login_shell' })
  // A shell fingerprint equal to the SPA catch-all cannot discriminate and is ignored.
  const catchall = { ...calibrated, spaCatchallFp: calibrated.loginShellFp }
  assert.deepEqual(await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: shell }), catchall), { status: 'alive' })
})

test('liveness: MFA / CAPTCHA / lockout interstitials are typed blocked verdicts', async () => {
  const cases: Array<[LivenessProbeResult, string]> = [
    [{ status: 200, finalUrl: `${APP}/account/mfa`, renderedBody: '<p>Enter your verification code</p>' }, 'mfa'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: '<input autocomplete="one-time-code">' }, 'mfa'],
    [{ status: 403, finalUrl: `${APP}/dashboard`, body: '<title>Just a moment</title><p>Verify you are human</p>' }, 'captcha'],
    [{ status: 423, finalUrl: `${APP}/dashboard` }, 'lockout'],
  ]
  for (const [result, reason] of cases) {
    assert.deepEqual(await verifySessionLiveness(probe(result), SIGNATURE), { status: 'blocked', reason }, reason)
  }
})

test('liveness: authenticated page is alive; settings pages with MFA copy and a sign-out link stay alive', async () => {
  assert.deepEqual(await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: AUTHED_HTML }), SIGNATURE), { status: 'alive' })
  const settings = `${AUTHED_HTML}<section>Two-factor authentication: enter the 6-digit code from your app to enable</section>`
  assert.deepEqual(await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, renderedBody: settings }), SIGNATURE), { status: 'alive' })
  assert.deepEqual(await verifySessionLiveness(probe({ status: 502, finalUrl: `${APP}/dashboard` }), SIGNATURE), { status: 'inconclusive', reason: 'server_error' })
  let revoked = false
  const flip = async () => { revoked = true; return { status: 200, finalUrl: `${APP}/dashboard`, renderedBody: AUTHED_HTML } }
  assert.deepEqual(await verifySessionLiveness(flip, SIGNATURE, () => revoked), { status: 'dead', reason: 'revoked' }, 'mid-probe revocation fails closed')
})

function mockBrowser(nav: { status: number; finalUrl: string; html: string }, onGoto?: (fire: (url: string, headers: Record<string, string>) => void) => void, returnedState?: PlaywrightStorageState) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<PlaywrightBrowserLike> => ({
    async newContext(ctxOpts) {
      let listener: ((req: unknown) => void) | undefined
      let currentUrl = ''
      const page = {
        async goto(url: string) {
          currentUrl = nav.finalUrl
          onGoto?.((reqUrl, headers) => listener?.({ url: () => reqUrl, headers: () => headers }))
          void url
          return { status: () => nav.status, headers: () => ({ 'content-type': 'text/html' }), text: async () => nav.html }
        },
        async waitForLoadState() {},
        async waitForTimeout() {},
        url: () => currentUrl,
        async content() { return nav.html },
        on(event: string, fn: (...args: unknown[]) => void) { if (event === 'request') listener = fn as (req: unknown) => void },
        async close() {},
      }
      return {
        async newPage() { return page },
        async addInitScript() {},
        async route() {},
        async routeWebSocket() {},
        async storageState() { return returnedState ?? (ctxOpts?.storageState as PlaywrightStorageState) ?? { cookies: [], origins: [] } },
        async close() {},
      }
    },
    async close() {},
  })
}

const STATE: PlaywrightStorageState = {
  cookies: [{ name: 'sid', value: 'canary_session_cookie_value_0001', domain: 'app.lab.example', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' }],
  origins: [],
}

const refresh = (launchBrowser: ReturnType<typeof mockBrowser>, extra: Partial<Parameters<typeof refreshBrowserSessionForTest>[0]> = {}) =>
  refreshBrowserSessionForTest({
    storageState: STATE,
    targetOrigin: APP,
    originAllowlist: [APP, API],
    verifyPath: '/dashboard',
    settleMs: 200,
    launchBrowser,
    resolveHost: async () => ['93.184.216.34'],
    ...extra,
  })

test('refreshBrowserSession never returns refreshed for login redirect / login shell / 401 and surfaces typed verdicts', async () => {
  const dead: Array<[{ status: number; finalUrl: string; html: string }, string]> = [
    [{ status: 200, finalUrl: `${APP}/login`, html: LOGIN_SHELL_HTML }, 'redirect_login'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, html: LOGIN_SHELL_HTML }, 'login_shell'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, html: '{"error":"unauthorized"}' }, 'unauthorized_status'],
  ]
  for (const [nav, reason] of dead) {
    await assert.rejects(refresh(mockBrowser(nav)), (err: unknown) => {
      assert.ok(err instanceof SessionLivenessError, reason)
      assert.equal(err.code, 'SESSION_DEAD')
      assert.deepEqual(err.verdict, { status: 'dead', reason })
      return true
    })
  }
  await assert.rejects(refresh(mockBrowser({ status: 200, finalUrl: `${APP}/2fa`, html: '<p>Enter your verification code</p>' })), (err: unknown) =>
    err instanceof SessionLivenessError && err.code === 'SESSION_BLOCKED' && err.verdict.reason === 'mfa')
  await assert.rejects(refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }), { isRevoked: () => true }), (err: unknown) =>
    err instanceof SessionLivenessError && err.verdict.reason === 'revoked')
  const alive = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }))
  assert.equal(alive.cookiesCount, 1)
})

test('refresh keeps a prior wire-observed opaque bearer over a storage id_token; storage-derived bearers still rotate', async () => {
  const withIdToken: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'oidc.user', value: JSON.stringify({ id_token: ID_JWT }) }] }] }
  const kept = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, undefined, withIdToken), {
    priorObservedHeaders: { Authorization: `Bearer ${OPAQUE}` },
  })
  assert.equal(kept.observedHeaders.Authorization, `Bearer ${OPAQUE}`, 'wire opaque bearer is never overwritten by a storage id_token')

  // Opaque bearer captured fresh on the wire for app origin.
  const captured = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, fire => fire(`${APP}/api/me`, { authorization: `Bearer ${OPAQUE}` })))
  assert.equal(captured.observedHeaders.Authorization, `Bearer ${OPAQUE}`)

  // Prior bearer that came from storage rotates to the fresh storage access token (access beats id_token).
  const rotatedAccess = fakeJwt({ token_use: 'access', scope: 'read', v: 2 })
  const priorStorage: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'access_token', value: ACCESS_JWT }] }] }
  const freshStorage: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'id_token', value: ID_JWT }, { name: 'access_token', value: rotatedAccess }] }] }
  const rotated = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, undefined, freshStorage), {
    storageState: priorStorage,
    priorObservedHeaders: { Authorization: `Bearer ${ACCESS_JWT}` },
  })
  assert.equal(rotated.observedHeaders.Authorization, `Bearer ${rotatedAccess}`)
})

test('wire-truth precedence: wire bearer (opaque or JWT) > wire CSRF/cookies > storage access > storage id_token, per origin', () => {
  const storage = [
    ...collectStorageTokenCandidates(APP, [['auth', JSON.stringify({ idToken: ID_JWT, accessToken: ACCESS_JWT })]]),
    ...collectStorageTokenCandidates(API, [['session', JSON.stringify({ id_token: ID_JWT })]]),
  ]
  assert.equal(classifyStorageToken('auth.idToken', ID_JWT), 'id')
  assert.equal(classifyStorageToken('auth.accessToken', ACCESS_JWT), 'access')
  assert.equal(classifyStorageToken('valid_token', fakeJwt({})), 'unknown')

  const storageOnly = selectWireTruthCredential({}, storage)
  const appPick = storageOnly.get(APP)
  assert.ok(appPick?.source === 'storage_token' && appPick.token === ACCESS_JWT && appPick.kind === 'access', 'access token beats id_token')

  const picks = selectWireTruthCredential({ [API]: { Authorization: `Bearer ${OPAQUE}` }, [APP]: { 'X-CSRF-Token': 'csrf-canary' } }, storage)
  const api = picks.get(API)
  assert.ok(api?.source === 'wire_bearer' && api.token === OPAQUE && api.tokenShape === 'opaque', 'opaque wire bearer captured')
  assert.equal(picks.get(APP)?.source, 'wire_session', 'wire CSRF beats storage tokens')
  assert.ok(!JSON.stringify(picks.get(APP)).includes(OPAQUE), 'api origin bearer never leaks to app origin')

  assert.equal(wireTruthStorageBearer({
    targetOrigin: APP, priorHeaders: { Authorization: `Bearer ${OPAQUE}` }, freshHeaders: {},
    priorStorage: { cookies: [], origins: [] }, freshStorage: { cookies: [], origins: [{ origin: APP, localStorage: [{ name: 'id_token', value: ID_JWT }] }] },
    origins: new Set([APP, API]),
  }), null)
})

test('login harvesting binds each origin its own wire bearer; api token never leaks to app origin', () => {
  const sink = new Map<string, Record<string, string>>()
  const inScope = (origin: string) => origin === APP || origin === API
  assert.equal(observeWireBearer(sink, `${API}/v1/me`, { authorization: `Bearer ${OPAQUE}` }, inScope), OPAQUE)
  assert.equal(observeWireBearer(sink, 'https://idp.other.example/userinfo', { authorization: `Bearer ${ACCESS_JWT}` }, inScope), ACCESS_JWT, 'scrubbed')
  assert.deepEqual([...sink.keys()], [API], 'out-of-scope origins never contribute credentials')

  const storage = collectStorageTokenCandidates(APP, [['id_token', ID_JWT]])
  const picks = selectLoginWireTruthBearers(API, sink, storage)
  assert.equal(picks.primary, OPAQUE, 'wire bearer for target beats storage')
  const bound = bindWireTruthBearers(new Map(), picks.byOrigin, inScope)
  assert.equal(bound.get(API)?.Authorization, `Bearer ${OPAQUE}`)
  assert.equal(bound.get(APP)?.Authorization, `Bearer ${ID_JWT}`, 'app origin keeps only its own storage credential')
  assert.equal(selectLoginWireTruthBearers(APP, new Map(), storage).primary, ID_JWT)
})

test('vault revokePersona fails closed synchronously in <1ms', () => {
  const runId = `run-${process.pid}-${Date.now()}`
  const epoch = personaRevocationEpoch(runId, 'persona-a')
  assert.equal(isPersonaRevoked(runId, 'persona-a', epoch), false)
  const started = performance.now()
  revokePersona(runId, 'persona-a')
  const revoked = isPersonaRevoked(runId, 'persona-a', epoch)
  const elapsed = performance.now() - started
  assert.equal(revoked, true)
  assert.ok(elapsed < 1, `revocation took ${elapsed}ms`)
  assert.equal(isPersonaRevoked(runId, 'persona-b', personaRevocationEpoch(runId, 'persona-b')), false, 'other personas unaffected')
  assert.equal(isPersonaRevoked(`${runId}-other`, 'persona-a', 0), false, 'other runs unaffected')
  assert.equal(isPersonaRevoked(runId, 'persona-a', personaRevocationEpoch(runId, 'persona-a')), false, 'fresh epoch after revocation is valid')
  runAllRunDisposers(runId)
  assert.equal(personaRevocationEpoch(runId, 'persona-a'), 0, 'run cleanup drops the run epochs')
})
