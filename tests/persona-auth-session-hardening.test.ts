/**
 * Stream 17 regression suite: 2-persona auth, cookie jar & browser session lifecycle hardening.
 *
 * Class-level guards (fast, hermetic — no Playwright/Docker/network):
 *   - cookie-jar deletion tombstones (Max-Age<=0 / epoch Expires / empty value) mask stale cookies;
 *   - Set-Cookie overlays on flat Cookie/Bearer sessions keep the base credential;
 *   - pre-refresh jarred cookies never overwrite freshly refreshed bundle cookies;
 *   - JSON login sends Origin/Referer, retains CSRF pre-fetch cookies, and refresh is a process-wide
 *     per-persona single-flight that never replays a rotated single-use refresh token;
 *   - post-refresh session reload failures surface as `persona.refresh_failed`;
 *   - multi-origin observed auth headers survive capture + refresh per origin;
 *   - Playwright seed cookies: ms->s expiry, SameSite=None repair, subdomain domain alignment,
 *     and storage-seed fingerprints that change after a token refresh.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  PersonaAuthManager,
  PersonaSessionPool,
} from '../src/server/boundary/auth/persona-auth.ts'
import {
  bindBearerToOrigin,
  credentialOriginHeaders,
  mergeBundleCookies,
  parseSetCookieLine,
  promoteFlatSessionBundle,
} from '../src/server/boundary/auth/persona-cookie-jar.ts'
import {
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
  runPersonaRefreshFlight,
} from '../src/server/boundary/auth/persona-refresh-flight.ts'
import {
  buildObservedHeaderMaps,
  createTargetRequestObserver,
  mergeRefreshObservedHeaders,
} from '../src/server/boundary/auth/browser-session-headers.ts'
import {
  alignSeedCookieDomain,
  seedStorageInitScript,
  storageSeedFingerprint,
  toPlaywrightSeedCookie,
} from '../src/server/boundary/browser/session-seed.ts'
import { filterCookiesForOrigin } from '../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserSeedCookie } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  buildSessionFromBrowserBundle,
  createProjectPersona,
  frameForSessionOrigin,
  normalizeBrowserStorageBundle,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'

const APP = 'https://app.northstar.example'
const API = 'https://api.northstar.example'

function makeJwt(payload: Record<string, unknown>, tag: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig_${tag}_00112233445566778899`
}

function requestUrl(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
}

function headerOf(init: RequestInit | undefined, name: string): string | null {
  return new Headers(init?.headers).get(name)
}

function makeStore(t: { after: (fn: () => void) => void }, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Session hardening',
    seeds: [APP],
    environment: 'public',
  })
  return { storage, projectId }
}

// ---------------------------------------------------------------------------
// 1. Cookie jar: tombstones, flat-session promotion, generation-aware overlays
// ---------------------------------------------------------------------------

test('parseSetCookieLine records deletions as tombstones and honours Max-Age precedence', () => {
  const origin = new URL(APP)
  for (const line of [
    'sid=; Path=/',
    'sid=gone; Max-Age=0; Path=/',
    'sid=gone; Max-Age=-5',
    'sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    // Max-Age wins over a future Expires regardless of attribute order (RFC 6265 §5.3).
    'sid=gone; Expires=Fri, 01 Jan 2100 00:00:00 GMT; Max-Age=0',
  ]) {
    const parsed = parseSetCookieLine(line, origin)
    assert.ok(parsed, line)
    assert.equal(parsed.value, '', `${line} must be a tombstone`)
    assert.equal(parsed.expires, 0, `${line} must carry expires: 0 (not dropped as falsy)`)
  }
  const live = parseSetCookieLine('Sid=v1; Domain=.NorthStar.Example; Path=/a; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=None', origin)
  assert.ok(live)
  assert.equal(live.value, 'v1')
  assert.equal(live.domain, 'northstar.example')
  assert.equal(live.path, '/a')
  assert.ok(typeof live.expires === 'number' && live.expires > Date.now(), 'Max-Age wins over a past Expires')
  assert.equal(live.sameSite, 'None')
  assert.equal(parseSetCookieLine('=novalue', origin), null)
})

test('mergeBundleCookies applies tombstones as removals and never emits them', () => {
  const base = {
    v: 2 as const,
    cookies: [
      { name: 'sid', value: 'old', domain: 'app.northstar.example', path: '/' },
      { name: 'theme', value: 'dark', domain: 'app.northstar.example', path: '/' },
    ],
  }
  const tomb = parseSetCookieLine('sid=; Max-Age=0', new URL(APP))!
  const merged = mergeBundleCookies(base, [tomb])
  assert.deepEqual(merged?.cookies?.map(c => c.name), ['theme'])
  assert.equal(merged?.cookies?.some(c => c.value === ''), false)
})

test('Set-Cookie overlay on a flat Cookie session keeps the base pairs; deletion masks them', () => {
  const pool = new PersonaSessionPool()
  pool.register('alice', {
    session: { headerType: 'cookie', value: 'sid=base_session_value; theme=dark', adapterUsed: 'json' },
    allowlist: [APP, API],
  })
  const clone = pool.clone('alice')!
  assert.equal(clone.headersFor(APP)?.Cookie, 'sid=base_session_value; theme=dark')

  clone.applySetCookie(APP, ['csrf_token=c1; Path=/; SameSite=Lax'])
  const cookie = clone.headersFor(APP)?.Cookie ?? ''
  assert.match(cookie, /sid=base_session_value/)
  assert.match(cookie, /theme=dark/)
  assert.match(cookie, /csrf_token=c1/)
  // Sibling allowlisted origin still receives the flat base pairs (but not the host-scoped jar cookie).
  const apiCookie = clone.headersFor(API)?.Cookie ?? ''
  assert.match(apiCookie, /sid=base_session_value/)
  assert.doesNotMatch(apiCookie, /csrf_token/)

  clone.applySetCookie(APP, ['sid=; Max-Age=0; Path=/'])
  const afterLogout = clone.headersFor(APP)?.Cookie ?? ''
  assert.doesNotMatch(afterLogout, /sid=/)
  assert.match(afterLogout, /csrf_token=c1/)
})

test('Set-Cookie overlay on a flat Bearer session keeps the Authorization header', () => {
  const pool = new PersonaSessionPool()
  pool.register('bob', {
    session: { headerType: 'bearer', value: 'bearer_token_value_123456', adapterUsed: 'json' },
    allowlist: [APP],
  })
  const clone = pool.clone('bob')!
  clone.applySetCookie(APP, ['__cf_bm=edge; Path=/'])
  const headers = clone.headersFor(APP)!
  assert.equal(headers.Authorization, 'Bearer bearer_token_value_123456')
  assert.equal(headers.Cookie, '__cf_bm=edge')
  assert.deepEqual(promoteFlatSessionBundle({ headerType: 'header', headerName: 'X-Api-Key', value: 'k', adapterUsed: 'x' }, [APP]), { v: 2, headers: { 'X-Api-Key': 'k' } })
})

test('pre-refresh jarred cookies never overwrite freshly refreshed bundle cookies', () => {
  const pool = new PersonaSessionPool()
  const sessionFor = (sid: string): MintedPersonaSession => ({
    headerType: 'cookie',
    value: `sid=${sid}`,
    adapterUsed: 'json',
    bundle: { v: 2, cookies: [{ name: 'sid', value: sid, domain: 'app.northstar.example', path: '/' }] },
  })
  pool.register('carol', { session: sessionFor('initial'), allowlist: [APP] })
  const clone = pool.clone('carol')!
  clone.applySetCookie(APP, ['sid=jarred_pre_refresh; Path=/'])
  assert.equal(clone.headersFor(APP)?.Cookie, 'sid=jarred_pre_refresh')

  const nextGeneration = pool.rotate('carol', sessionFor('fresh_after_refresh'))
  assert.equal(typeof nextGeneration, 'number')
  assert.equal(clone.headersFor(APP)?.Cookie, 'sid=fresh_after_refresh', 'refresh must clear stale jar overlays')

  clone.applySetCookie(APP, ['sid=post_refresh_rotation; Path=/'])
  assert.equal(clone.headersFor(APP)?.Cookie, 'sid=post_refresh_rotation', 'post-refresh overlays still apply')
})

// ---------------------------------------------------------------------------
// 2. JSON login: Origin/Referer, CSRF cookie retention, refresh single-flight
// ---------------------------------------------------------------------------

test('credentialOriginHeaders derives Origin/Referer and lets operator headers win', () => {
  assert.deepEqual(credentialOriginHeaders(`${APP}/api/auth/login?x=1`), { Origin: APP, Referer: `${APP}/api/auth/login?x=1` })
  assert.deepEqual(credentialOriginHeaders(`${APP}/login`, { origin: 'https://www.northstar.example' }), {
    Origin: 'https://www.northstar.example',
    Referer: `${APP}/login`,
  })
  assert.deepEqual(credentialOriginHeaders('not a url'), {})
})

test('JSON login sends Origin/Referer and retains CSRF pre-fetch cookies unless overwritten', async t => {
  const { storage, projectId } = makeStore(t, 'kovo-json-csrf-')
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'nextauth_user',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'member@northstar.example',
      loginUrl: `${APP}/api/auth/callback/credentials`,
      csrfPrefetchUrl: `${APP}/api/auth/csrf`,
    },
    secret: 'MemberPassword!77',
    canaryMarkers: [],
  })
  const seen: Array<{ url: string; origin: string | null; referer: string | null; cookie: string | null }> = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = requestUrl(input)
      seen.push({ url, origin: headerOf(init, 'origin'), referer: headerOf(init, 'referer'), cookie: headerOf(init, 'cookie') })
      if (url.endsWith('/api/auth/csrf')) {
        const headers = new Headers({ 'content-type': 'application/json' })
        headers.append('set-cookie', 'next-auth.csrf-token=csrf_cookie_value_abc; Path=/; HttpOnly')
        headers.append('set-cookie', 'next-auth.callback-url=stale_callback; Path=/')
        return new Response(JSON.stringify({ csrfToken: 'csrf_body_token' }), { status: 200, headers })
      }
      const headers = new Headers({ 'content-type': 'application/json' })
      headers.append('set-cookie', 'next-auth.session-token=session_cookie_value_xyz; Path=/; HttpOnly')
      headers.append('set-cookie', 'next-auth.callback-url=fresh_callback; Path=/')
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers })
    },
  })
  t.after(() => manager.stopAll())

  const res = await manager.authenticatePersona(storage, projectId, created.id)
  assert.equal(res.headerType, 'cookie')
  const login = seen.find(s => s.url.endsWith('/callback/credentials'))!
  assert.equal(login.origin, APP)
  assert.equal(login.referer, `${APP}/api/auth/callback/credentials`)
  assert.match(login.cookie ?? '', /next-auth\.csrf-token=csrf_cookie_value_abc/)

  const session = resolveRunPersonas(storage, projectId, [created.id]).get('nextauth_user')!.session!
  assert.match(session.value, /next-auth\.session-token=session_cookie_value_xyz/)
  assert.match(session.value, /next-auth\.csrf-token=csrf_cookie_value_abc/, 'CSRF cookie must be retained')
  assert.match(session.value, /next-auth\.callback-url=fresh_callback/, 'login Set-Cookie overwrites by name')
  assert.doesNotMatch(session.value, /stale_callback/)
})

test('JSON refresh is a process-wide per-persona single-flight that never replays a rotated refresh token', async t => {
  const { storage, projectId } = makeStore(t, 'kovo-json-flight-')
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'rotating',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'rotate@northstar.example',
      loginUrl: `${APP}/api/login`,
      tokenJsonPath: 'access_token',
      refreshUrl: `${APP}/api/refresh`,
    },
    secret: 'RotatePassword!88',
    canaryMarkers: [],
  })
  let loginCount = 0
  let validRefresh = ''
  let refreshCalls = 0
  const burned: string[] = []
  const refreshHeaders: Array<{ origin: string | null; referer: string | null }> = []
  let releaseRefresh!: () => void
  const refreshGate = new Promise<void>(resolve => { releaseRefresh = resolve })
  const exp = Math.floor(Date.now() / 1000) + 3600
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = requestUrl(input)
      if (url.endsWith('/api/login')) {
        loginCount += 1
        validRefresh = `refresh_login_${loginCount}_single_use`
        return Response.json({ access_token: makeJwt({ exp, n: loginCount }, `login${loginCount}`), refresh_token: validRefresh })
      }
      refreshCalls += 1
      refreshHeaders.push({ origin: headerOf(init, 'origin'), referer: headerOf(init, 'referer') })
      const sent = (JSON.parse(String(init?.body ?? '{}')) as { refresh_token?: string }).refresh_token ?? ''
      await refreshGate
      if (sent !== validRefresh || burned.includes(sent)) return new Response('{"error":"invalid_grant"}', { status: 401 })
      burned.push(sent)
      validRefresh = `refresh_rotated_${refreshCalls}_single_use`
      return Response.json({ access_token: makeJwt({ exp, r: refreshCalls }, `refresh${refreshCalls}`), refresh_token: validRefresh })
    },
  })
  t.after(() => manager.stopAll())

  // Two independent authenticatePersona() closures (two runs) for the same persona credential.
  const first = await manager.authenticatePersona(storage, projectId, created.id, undefined, 'run-flight-a')
  const second = await manager.authenticatePersona(storage, projectId, created.id, undefined, 'run-flight-b')
  assert.ok(first.refresh && second.refresh)

  const concurrent = Promise.all([first.refresh(), second.refresh(), first.refresh()])
  releaseRefresh()
  await concurrent
  assert.equal(refreshCalls, 1, 'concurrent refreshes across closures must coalesce into one upstream call')
  assert.deepEqual(refreshHeaders[0], { origin: APP, referer: `${APP}/api/refresh` })

  // Every closure must replay only the newest rotated token, never its own stale token.
  await second.refresh()
  await first.refresh()
  assert.equal(refreshCalls, 3)
  assert.equal(burned.length, 3, 'every refresh used a still-valid single-use token')
  const key = personaRefreshFlightKey('json', resolveRunPersonas(storage, projectId, [created.id]).get('rotating')!)
  assert.equal(latestPersonaRefreshToken(key, null), validRefresh)

  // Run disposal releases ownership; rotated tokens never outlive their runs.
  runAllRunDisposers('run-flight-a')
  assert.equal(latestPersonaRefreshToken(key, null), validRefresh, 'still owned by run-flight-b')
  runAllRunDisposers('run-flight-b')
  assert.equal(latestPersonaRefreshToken(key, null), null)
})

test('runPersonaRefreshFlight: non-persisting callers join; a persisting caller never joins a non-persisting flight', async () => {
  const key = `test:${randomUUID()}`
  const order: string[] = []
  let release!: () => void
  const gate = new Promise<void>(resolve => { release = resolve })
  const isolated = runPersonaRefreshFlight(key, async () => { order.push('isolated:start'); await gate; order.push('isolated:end'); return 'iso' }, { persist: false })
  const joinedIsolated = runPersonaRefreshFlight(key, async () => { order.push('never'); return 'x' }, { persist: false })
  const persisting = runPersonaRefreshFlight(key, async () => { order.push('persist:start'); return 'persist' })
  const joinedPersisting = runPersonaRefreshFlight(key, async () => { order.push('never2'); return 'y' }, { persist: false })
  release()
  assert.deepEqual(await Promise.all([isolated, joinedIsolated, persisting]), ['iso', 'iso', 'persist'])
  // The 4th caller joined the still-running isolated flight (it registered before the persisting one).
  assert.equal(await joinedPersisting, 'iso')
  assert.deepEqual(order, ['isolated:start', 'isolated:end', 'persist:start'])

  // A synchronously throwing task never leaves a stuck flight behind.
  await assert.rejects(runPersonaRefreshFlight(key, () => { throw new Error('boom') }))
  assert.equal(await runPersonaRefreshFlight(key, async () => 'recovered'), 'recovered')
  recordPersonaRefreshToken(key, '')
  assert.equal(latestPersonaRefreshToken(key, 'fallback'), 'fallback', 'empty tokens are never recorded')
})

test('post-refresh session reload failure surfaces as persona.refresh_failed (not a silent null)', async t => {
  const { storage, projectId } = makeStore(t, 'kovo-json-reload-')
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'reloader',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'reload@northstar.example',
      loginUrl: `${APP}/api/login`,
      tokenJsonPath: 'access_token',
      refreshUrl: `${APP}/api/refresh`,
      refreshIntervalSec: 3600,
    },
    secret: 'ReloadPassword!99',
    canaryMarkers: [],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'reload failure surfacing',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [created.id],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const exp = Math.floor(Date.now() / 1000) + 3600
  let n = 0
  const manager = new PersonaAuthManager({
    fetchImpl: async () => {
      n += 1
      return Response.json({ access_token: makeJwt({ exp, n }, `t${n}`), refresh_token: `refresh_reload_${n}_value` })
    },
    sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
  })
  t.after(() => manager.stopAll())
  await manager.startRunRefreshers(storage, runId, projectId, [created.id])

  // Arm a persona-table read failure only for the post-refresh reload (events use a separate session).
  const realDb = storage.db
  let armed = true
  Object.defineProperty(storage, 'db', {
    configurable: true,
    value: new Proxy(realDb, {
      get(target, prop, receiver) {
        if (prop === 'select' && armed) throw new Error('persona table temporarily unreadable')
        return Reflect.get(target, prop, receiver)
      },
    }),
  })
  const ok = await manager.requestReauth('reloader', undefined, runId)
  armed = false
  Object.defineProperty(storage, 'db', { configurable: true, value: realDb })
  assert.equal(ok, false)
  storage.flushNow()
  const events = storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.refresh_failed')
  assert.equal(events.length, 1, 'reload errors must reach onRefreshError')
  assert.match(events[0]!.message, /persona table temporarily unreadable/)
})

test('OIDC/form bundles keep a harvested Bearer JWT next to cookies for the target origin', () => {
  const headersByOrigin = new Map<string, Record<string, string>>()
  bindBearerToOrigin(headersByOrigin, APP, 'eyJharvested.jwt.value')
  assert.deepEqual(headersByOrigin.get(APP), { Authorization: 'Bearer eyJharvested.jwt.value' })
  const operator = new Map([[APP, { authorization: 'Bearer operator', 'X-Tenant': 't1' }]])
  bindBearerToOrigin(operator, APP, 'eyJother')
  assert.deepEqual(operator.get(APP), { authorization: 'Bearer operator', 'X-Tenant': 't1' }, 'operator Authorization wins')
})

// ---------------------------------------------------------------------------
// 3. browser_session: per-origin observed headers across capture + refresh
// ---------------------------------------------------------------------------

test('capture keeps per-origin observed headers for multi-origin apps and the legacy shape for one origin', () => {
  const buckets = new Map<string, Record<string, string>>([
    [API, { Authorization: 'Bearer api_scoped_token_1234567890' }],
    [APP, { Authorization: 'Bearer app_scoped_token_1234567890', 'x-csrf-token': 'csrf_app' }],
  ])
  const multi = buildObservedHeaderMaps(buckets, [API, APP], APP, () => null)
  assert.equal(multi.observedHeaders.Authorization, 'Bearer app_scoped_token_1234567890', 'verify origin wins the flat map')
  assert.deepEqual(multi.observedHeadersByOrigin?.[API], { Authorization: 'Bearer api_scoped_token_1234567890' })

  const single = buildObservedHeaderMaps(new Map([[APP, { Authorization: 'Bearer only' }]]), [APP], APP, () => null)
  assert.equal(single.observedHeadersByOrigin, undefined)
  const jwtOnly = buildObservedHeaderMaps(new Map(), [APP], APP, () => 'eyJstorage')
  assert.deepEqual(jwtOnly, { observedHeaders: { Authorization: 'Bearer eyJstorage' } })

  // End to end through the vault: each origin receives its own Authorization header.
  const bundle = normalizeBrowserStorageBundle({
    v: 1,
    kind: 'browser_session',
    targetOrigin: APP,
    capturedAt: Date.now(),
    storageState: { cookies: [], origins: [] },
    observedHeaders: multi.observedHeaders,
    observedHeadersByOrigin: multi.observedHeadersByOrigin,
  }, APP)
  const session = buildSessionFromBrowserBundle(bundle, [APP, API], [])
  assert.equal(frameForSessionOrigin(session, [APP, API], API)?.headers.Authorization, 'Bearer api_scoped_token_1234567890')
  assert.equal(frameForSessionOrigin(session, [APP, API], APP)?.headers.Authorization, 'Bearer app_scoped_token_1234567890')
})

test('refresh merges observed headers per origin and never drops prior per-origin buckets', () => {
  const observer = createTargetRequestObserver(new Set([APP, API]), APP)
  observer.onRequest({ url: () => `${APP}/dash`, headers: () => ({ authorization: 'Bearer app_fresh' }) })
  observer.onRequest({ url: () => `${API}/v1/me`, headers: () => ({ authorization: 'Bearer api_fresh', 'x-api-key': 'k1' }) })
  observer.onRequest({ url: () => 'https://idp.example.org/x', headers: () => ({ authorization: 'Bearer idp' }) })
  assert.deepEqual(Object.keys(observer.observedHeadersByOrigin).sort(), [API, APP])

  const preserved = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    priorObservedHeaders: { Authorization: 'Bearer app_old' },
    priorObservedHeadersByOrigin: { [APP]: { Authorization: 'Bearer app_old' }, [API]: { Authorization: 'Bearer api_old' } },
    freshObservedHeaders: { Authorization: 'Bearer app_fresh' },
    freshObservedHeadersByOrigin: { [APP]: { Authorization: 'Bearer app_fresh' } },
    storageJwt: () => null,
  })
  assert.deepEqual(preserved.observedHeadersByOrigin, {
    [APP]: { Authorization: 'Bearer app_fresh' },
    [API]: { Authorization: 'Bearer api_old' },
  })

  // Legacy single-map prior + multi-origin refresh: upgrade, seeding the target from the flat map.
  const upgraded = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    priorObservedHeaders: { 'x-csrf-token': 'csrf_old', Authorization: 'Bearer app_old' },
    freshObservedHeaders: observer.observedHeaders,
    freshObservedHeadersByOrigin: observer.observedHeadersByOrigin,
    storageJwt: () => null,
  })
  assert.deepEqual(upgraded.observedHeadersByOrigin?.[APP], { 'x-csrf-token': 'csrf_old', Authorization: 'Bearer app_fresh' })
  assert.deepEqual(upgraded.observedHeadersByOrigin?.[API], { Authorization: 'Bearer api_fresh', 'x-api-key': 'k1' })

  // Legacy single-map prior + single-origin refresh keeps the legacy shape exactly.
  const legacy = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    priorObservedHeaders: { Authorization: 'Bearer app_old' },
    freshObservedHeaders: {},
    freshObservedHeadersByOrigin: {},
    storageJwt: () => 'eyJstorage_fresh',
  })
  assert.deepEqual(legacy, { observedHeaders: { Authorization: 'Bearer eyJstorage_fresh' } })
})

// ---------------------------------------------------------------------------
// 4. Scoped browser: Playwright cookie normalization + storage seed freshness
// ---------------------------------------------------------------------------

test('toPlaywrightSeedCookie normalizes ms expiry and repairs SameSite=None so Chromium accepts the batch', () => {
  const future = Date.now() + 3_600_000
  const fromMs = toPlaywrightSeedCookie({ name: 'a', value: '1', domain: 'localhost', path: '/', expires: future }, 'http://localhost:3000')!
  assert.equal(fromMs.expires, Math.floor(future / 1000))
  const fromSec = toPlaywrightSeedCookie({ name: 'a', value: '1', domain: 'localhost', path: '/', expires: Math.floor(future / 1000) }, 'http://localhost:3000')!
  assert.equal(fromSec.expires, Math.floor(future / 1000))
  assert.equal(toPlaywrightSeedCookie({ name: 'a', value: '1', domain: 'localhost', path: '/', expires: Date.now() - 1000 }, 'http://localhost:3000'), null)

  const httpNone = toPlaywrightSeedCookie({ name: 'b', value: '2', domain: '127.0.0.1', path: '/', sameSite: 'None', secure: false }, 'http://127.0.0.1:8080')!
  assert.equal(httpNone.sameSite, 'Lax')
  assert.equal(httpNone.secure, false)
  const httpsNone = toPlaywrightSeedCookie<BrowserSeedCookie>({ name: 'b', value: '2', domain: 'app.northstar.example', path: '/', sameSite: 'None' }, APP)!
  assert.equal(httpsNone.sameSite, 'None')
  assert.equal(httpsNone.secure, true)
  assert.equal('expires' in httpsNone, false, 'session cookies carry no expiry')
})

test('vault domain cookies re-dot only for strict subdomains; host-only cookies never leak to siblings', () => {
  const parent = { name: 'sid', value: 'v', domain: 'northstar.example', path: '/' }
  const aligned = alignSeedCookieDomain(parent, APP)
  assert.equal(aligned.domain, '.northstar.example')
  assert.equal(filterCookiesForOrigin([aligned], APP).length, 1)

  const hostOnly = { name: 'sid', value: 'v', domain: 'app.northstar.example', path: '/' }
  assert.equal(alignSeedCookieDomain(hostOnly, APP).domain, 'app.northstar.example')
  assert.equal(filterCookiesForOrigin([alignSeedCookieDomain(hostOnly, APP)], 'https://admin.northstar.example').length, 0)
  assert.equal(alignSeedCookieDomain(hostOnly, 'https://admin.northstar.example').domain, 'app.northstar.example', 'unrelated sibling stays unmatched')
  assert.equal(alignSeedCookieDomain({ ...parent, domain: '0.0.1' }, 'https://127.0.0.1').domain, '0.0.1')
  assert.equal(alignSeedCookieDomain({ ...parent, domain: 'localhost' }, 'http://localhost:3000').domain, 'localhost')
})

test('storage seed fingerprint changes when a refresh rotates the seeded token', () => {
  const before = seedStorageInitScript({ localStorage: { token: 'eyJpre.refresh.token' } }, APP)
  const same = seedStorageInitScript({ localStorage: { token: 'eyJpre.refresh.token' } }, APP)
  const after = seedStorageInitScript({ localStorage: { token: 'eyJpost.refresh.token' } }, APP)
  assert.equal(storageSeedFingerprint(before), storageSeedFingerprint(same))
  assert.notEqual(storageSeedFingerprint(before), storageSeedFingerprint(after))
  assert.equal(storageSeedFingerprint(null), 'none')
  assert.match(storageSeedFingerprint(after), /^[0-9a-f]{16}$/)
  assert.equal(storageSeedFingerprint(after).includes('post'), false, 'fingerprint never embeds seed material')
})
