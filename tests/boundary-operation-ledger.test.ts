import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { decodeOperationIntent, OperationLedger, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { OperationIntent } from '../src/server/boundary/ledger/operation-ledger.ts'
import { classifyBrowserHttpRequest, resolvePersonaForBrowserRequest, ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser.ts'
import { affordanceFingerprint, installWireTap, interceptBrowserRequest, routerTrailInitScript } from '../src/server/boundary/browser/wire-tap.ts'
import type { WireTapContext, WireTapDeps, WireTapRecord, WireTapRoute, WireTapSite } from '../src/server/boundary/browser/wire-tap.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard, isVerifiedReadOnlyGraphqlQuery } from '../src/server/core/scope/policy.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'

const APP = 'https://app.lab'
const API = 'https://api.lab'
const SECRET = 'sk_live_LEDGERSECRET_77'
const RAW_VALUES = ['alice@example.test', 'hunter2-raw-password', SECRET, 'deadbeef-raw-file-bytes']
const deps: WireTapDeps = { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest }
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

function fakeRoute(init: { url: string; method?: string; headers?: Record<string, string>; body?: string | null; resourceType?: string }) {
  const out: { fulfilled: { status?: number; body?: unknown; contentType?: string } | null; aborted: string | null } = { fulfilled: null, aborted: null }
  const route: WireTapRoute = {
    request: () => ({
      url: () => init.url,
      method: () => init.method ?? 'GET',
      headers: () => init.headers ?? {},
      postData: () => init.body ?? null,
      resourceType: () => init.resourceType ?? 'fetch',
    }),
    abort: async code => { out.aborted = code ?? 'aborted' },
    fulfill: async response => { out.fulfilled = response },
  }
  return { route, out }
}

function fakeBroker(body = '{"items":[{"id":1}]}') {
  const calls: Array<{ origin: string; method: string; pathAndQuery: string; persona?: string }> = []
  const broker = {
    executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; persona?: string }) => {
      calls.push({ origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery, ...(req.persona ? { persona: req.persona } : {}) })
      return { status: 200, respHeaders: { 'content-type': 'application/json' }, mediaType: 'application/json', body } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
  }
  return { broker: broker as unknown as RequestBroker, calls }
}

function makeSite(opts: { runId: string; tier?: number; persona?: string; readOnlyPrivileged?: { primaryHref: string } | null; broker?: RequestBroker; apq?: ReadonlySet<string> }) {
  const denied: string[] = []
  const records: WireTapRecord[] = []
  const audits: string[] = []
  const grant = {
    canRead: (origin: string) => origin === APP || origin === API,
    audit: (decision: string, origin: string) => { audits.push(`${decision}:${origin}`) },
    scopePolicy: undefined,
  } as unknown as Grant
  const site: WireTapSite = {
    broker: opts.broker ?? fakeBroker().broker,
    grant,
    tier: opts.tier ?? 1,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: opts.persona,
    brokerScope: { runId: opts.runId },
    secrets: [{ value: SECRET, placeholder: '[redacted:secret]' }],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    ...(opts.readOnlyPrivileged !== undefined ? { readOnlyPrivileged: opts.readOnlyPrivileged } : {}),
    ...(opts.apq ? { apqVerifiedReadOnlyHashes: opts.apq } : {}),
    onDenied: origin => { denied.push(origin) },
    onRecord: rec => { records.push(rec) },
  }
  return { site, denied, records, audits }
}

const noopContext: WireTapContext = { addInitScript: async () => undefined, route: async () => undefined }

async function tap(site: WireTapSite, init: Parameters<typeof fakeRoute>[0]) {
  const { route, out } = fakeRoute(init)
  await interceptBrowserRequest(route, noopContext, deps, site)
  return out
}

function assertNoRawValues(value: unknown): void {
  const text = JSON.stringify(value)
  for (const raw of RAW_VALUES) assert.equal(text.includes(raw), false, `ledger must never carry raw value ${raw.slice(0, 6)}…`)
}

describe('boundary Operation Ledger: opKey parity with the Operation IR', () => {
  const MULTIPART_BOUNDARY = '----kovoBoundary'
  const multipartBody = [
    `--${MULTIPART_BOUNDARY}`, 'Content-Disposition: form-data; name="title"', '', 'quarterly', `--${MULTIPART_BOUNDARY}`,
    'Content-Disposition: form-data; name="upload"; filename="a.bin"', 'Content-Type: application/octet-stream', '', 'deadbeef-raw-file-bytes',
    `--${MULTIPART_BOUNDARY}--`, '',
  ].join('\r\n')
  const cases: Array<{ name: string; path: string; method: string; headers: Record<string, string>; body?: string; transport: string }> = [
    { name: 'JSON', path: '/api/users/42', method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'alice@example.test', admin: true }), transport: 'rest' },
    { name: 'form', path: '/login', method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'user=alice%40example.test&password=hunter2-raw-password', transport: 'rest' },
    { name: 'multipart', path: '/api/files', method: 'POST', headers: { 'content-type': `multipart/form-data; boundary=${MULTIPART_BOUNDARY}` }, body: multipartBody, transport: 'rest' },
    { name: 'GraphQL', path: '/graphql', method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'query Me($id: ID!) { user(id: $id) { email } }', operationName: 'Me', variables: { id: 'alice@example.test' } }), transport: 'graphql' },
    { name: 'tRPC', path: '/api/trpc/user.byId', method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'alice@example.test' }), transport: 'trpc' },
    { name: 'Next-Action', path: '/settings', method: 'POST', headers: { 'next-action': 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2', 'content-type': 'text/plain;charset=UTF-8' }, body: JSON.stringify(['alice@example.test']), transport: 'next-action' },
  ]
  for (const c of cases) {
    test(`${c.name}: opKey/transport match decodeProtocolRequest + mintOperationKey and the shape carries no raw values`, () => {
      const url = new URL(c.path, API)
      const intent = decodeOperationIntent({ url, method: c.method, headers: c.headers, body: c.body ?? null, secrets: [] })
      const decoded = decodeProtocolRequest({ origin: API, method: c.method, path: c.path, headers: c.headers, ...(c.body !== undefined ? { body: c.body } : {}) })
      assert.equal(intent.opKey, mintOperationKey(decoded))
      assert.equal(intent.opKey, decoded.operationKey)
      assert.equal(intent.transport, c.transport)
      assert.equal(intent.origin, API)
      assertNoRawValues(intent)
    })
  }
  test('multipart: part names are shape-only slots and file parts are typed `file`', () => {
    const url = new URL('/api/files', API)
    const intent = decodeOperationIntent({ url, method: 'POST', headers: cases[2]!.headers, body: multipartBody, secrets: [] })
    assert.deepEqual(intent.bodyShape.map(s => `${s.name}:${s.valueType}`), ['title:string', 'upload:file'])
    assert.equal(intent.contentType, 'multipart/form-data')
  })
})

describe('boundary WireTap -> Operation Ledger', () => {
  test('Tier-1 policy denial records a shape-only denied_policy row (zero raw values) and never reaches the broker', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = fakeBroker()
    const { site, denied, audits } = makeSite({ runId, broker })
    const out = await tap(site, {
      url: `${APP}/api/users/42?token=${SECRET}`, method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${SECRET}` },
      body: JSON.stringify({ email: 'alice@example.test', password: 'hunter2-raw-password' }),
    })
    assert.equal(out.aborted, 'blockedbyclient')
    assert.equal(calls.length, 0)
    assert.deepEqual(denied, [APP])
    assert.deepEqual(audits, [`denied:${APP}`])
    const snap = operationLedgerForRun(runId).snapshot()
    assert.equal(snap.rows.length, 1)
    const row = snap.rows[0]!
    assert.equal(row.disposition, 'denied_policy')
    assert.equal(row.source, 'denied_intent')
    assert.equal(row.denyReason, 'tier_too_low')
    assert.equal(row.opKey, 'PATCH /api/users/:id')
    assert.deepEqual(row.bodyShape.filter(s => s.location === 'body').map(s => s.name).sort(), ['email', 'password'])
    assert.ok(row.headerNames.includes('authorization'))
    assert.match(row.stateId, /^[0-9a-f]{16}$/)
    assertNoRawValues(snap)
    assert.ok(Object.isFrozen(row) && Object.isFrozen(snap.rows))
  })

  test('cross-origin XHR rows are attributed to the TRUE origin (api.lab, zero rows on app.lab) and keep in-grant previews', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = fakeBroker()
    const { site, records } = makeSite({ runId, broker })
    const out = await tap(site, { url: `${API}/v1/items?page=2`, headers: { referer: `${APP}/dashboard` }, resourceType: 'xhr' })
    assert.equal(out.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.origin} ${c.pathAndQuery}`), [`${API} /v1/items?page=2`])
    const snap = operationLedgerForRun(runId).snapshot()
    assert.deepEqual(Object.keys(snap.byOrigin), [API])
    assert.equal(snap.byOrigin[APP], undefined)
    assert.equal(snap.rows[0]!.disposition, 'sent')
    assert.equal(snap.rows[0]!.stateId, affordanceFingerprint(['', APP, '/dashboard', '']))
    assert.equal(records[0]!.origin, API)
    assert.ok(records[0]!.bodyPreview?.includes('items'), 'cross-origin in-grant XHR keeps its response preview')
    await tap(site, { url: `${API}/v1/items?page=3`, headers: { referer: `${APP}/dashboard` }, resourceType: 'xhr' })
    const again = operationLedgerForRun(runId).snapshot()
    assert.equal(again.rows.length, 1, 'identical observations dedupe onto one row')
    assert.equal(again.repeatHits[again.rows[0]!.ledgerId], 1)
  })

  test('Apollo APQ: hash-only Tier-1 request is negotiated locally, full read re-send is sent, mutation re-send is denied + recorded', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = fakeBroker()
    const { site } = makeSite({ runId, broker })
    const query = 'query Feed { feed { id title } }'
    const hash = sha256(query)
    const ext = { persistedQuery: { version: 1, sha256Hash: hash } }
    const headers = { 'content-type': 'application/json' }
    const negotiated = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ operationName: 'Feed', variables: {}, extensions: ext }) })
    assert.equal(negotiated.fulfilled?.status, 200)
    assert.match(String(negotiated.fulfilled?.body), /PersistedQueryNotFound/)
    assert.equal(calls.length, 0, 'hash-only APQ is never sent blind')

    const resend = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ query, operationName: 'Feed', variables: {}, extensions: ext }) })
    assert.equal(resend.fulfilled?.status, 200)
    assert.equal(calls.length, 1)

    const mutation = 'mutation Wipe { wipe { ok } }'
    const blocked = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ query: mutation, extensions: { persistedQuery: { version: 1, sha256Hash: sha256(mutation) } } }) })
    assert.equal(blocked.aborted, 'blockedbyclient')
    assert.equal(calls.length, 1)
    const dispositions = operationLedgerForRun(runId).snapshot().rows.map(r => `${r.disposition}:${r.opKey}`)
    assert.deepEqual(dispositions, [
      `negotiated:${decodeProtocolRequest({ method: 'POST', path: '/graphql', headers, body: JSON.stringify({ operationName: 'Feed', variables: {}, extensions: ext }) }).operationKey}`,
      'sent:POST /graphql#gql:query:feed',
      'denied_policy:POST /graphql#gql:mutation:wipe',
    ])
  })

  test('classifyApqTier1Negotiation + strict read-only parser: hash binding, verified pass, Tier gate, GET form', () => {
    const query = 'query Feed { feed { id } }'
    const hash = sha256(query)
    const hashOnly = JSON.stringify({ extensions: { persistedQuery: { version: 1, sha256Hash: hash } } })
    assert.deepEqual(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 1 }), { kind: 'negotiate', sha256Hash: hash })
    assert.deepEqual(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 1, verifiedReadOnlyHashes: new Set([hash]) }), { kind: 'pass', sha256Hash: hash })
    assert.equal(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 2 }).kind, 'not_apq')
    assert.equal(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: JSON.stringify({ query }), tier: 1 }).kind, 'not_apq')
    const getPath = `/graphql?operationName=Feed&extensions=${encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, sha256Hash: hash } }))}`
    assert.equal(classifyApqTier1Negotiation({ method: 'GET', pathAndQuery: getPath, tier: 1 }).kind, 'negotiate')
    const headers = { 'content-type': 'application/json' }
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', JSON.stringify({ query, extensions: { persistedQuery: { version: 1, sha256Hash: hash } } }), headers), true)
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', JSON.stringify({ query, extensions: { persistedQuery: { version: 1, sha256Hash: sha256('mutation X { x }') } } }), headers), false)
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', JSON.stringify({ query, extensions: { persistedQuery: { version: 1, sha256Hash: hash }, other: 1 } }), headers), false)
  })

  test('readOnlyPrivileged guard: reads pass, mutations / overrides / session-destroying GETs are denied', () => {
    const guard = (method: string, pathAndQuery: string, extra: { body?: string; headers?: Record<string, string>; readOperation?: boolean } = {}) =>
      evaluateReadOnlyPrivilegedGuard({ method, pathAndQuery, readOperation: extra.readOperation ?? false, ...(extra.body ? { body: extra.body } : {}), ...(extra.headers ? { headers: extra.headers } : {}) }).reason
    assert.equal(guard('GET', '/api/users?sort=name'), null)
    assert.equal(guard('GET', '/assets/reset.css'), null)
    assert.equal(guard('POST', '/graphql', { body: '{"query":"query { me { id } }"}', readOperation: true }), null)
    assert.equal(guard('GET', '/logout'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/account/signOut'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/auth/log-out'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/admin/users/7?action=impersonate'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/api/tokens/revokeAll'), 'privileged_side_effect_get')
    assert.equal(guard('POST', '/api/users', { body: '{"name":"x"}' }), 'privileged_mutation')
    assert.equal(guard('GET', '/api/users', { headers: { 'X-HTTP-Method-Override': 'DELETE' } }), 'privileged_mutation')
  })

  test('readOnlyPrivileged WireTap: persona SPA logout XHR is denied + recorded; the explicitly requested navigation is exempt', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = fakeBroker()
    const primaryHref = `${APP}/account/delete-confirm`
    const { site } = makeSite({ runId, broker, persona: 'admin', readOnlyPrivileged: { primaryHref } })
    const logout = await tap(site, { url: `${APP}/api/session/logout`, resourceType: 'fetch' })
    assert.equal(logout.aborted, 'blockedbyclient')
    const nav = await tap(site, { url: primaryHref, resourceType: 'document' })
    assert.equal(nav.fulfilled?.status, 200)
    const read = await tap(site, { url: `${APP}/api/me`, resourceType: 'fetch' })
    assert.equal(read.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.pathAndQuery}:${c.persona}`), ['/account/delete-confirm:admin', '/api/me:admin'])
    const rows = operationLedgerForRun(runId).snapshot().rows
    assert.deepEqual(rows.map(r => `${r.disposition}:${r.denyReason ?? ''}:${r.persona}`), [
      'denied_policy:privileged_side_effect_get:admin', 'sent::admin', 'sent::admin',
    ])
  })

  test('byte-bounded ledger reports ledger_truncated telemetry and is disposed with its run', () => {
    const intent: OperationIntent = { origin: API, method: 'GET', routeTemplate: '/a', opKey: 'GET /a', transport: 'rest', isReadOperation: true, bodyShape: [], headerNames: [] }
    const small = new OperationLedger('run-cap', 400)
    const warn = console.warn
    console.warn = () => undefined
    try {
      for (let i = 0; i < 5; i += 1) small.record({ ...intent, opKey: `GET /a/${i}`, routeTemplate: `/a/${i}` }, { persona: null, stateId: '0', disposition: 'sent', source: 'wire' })
    } finally { console.warn = warn }
    const snap = small.snapshot()
    assert.ok(snap.rows.length >= 1 && snap.rows.length < 5)
    assert.deepEqual(snap.truncation, { code: 'ledger_truncated', droppedRows: 5 - snap.rows.length, capBytes: 400 })

    const runId = `run-${randomUUID()}`
    operationLedgerForRun(runId).record(intent, { persona: null, stateId: '0', disposition: 'sent', source: 'wire' })
    assert.equal(operationLedgerForRun(runId).snapshot().rows.length, 1)
    runAllRunDisposers(runId)
    assert.equal(operationLedgerForRun(runId).snapshot().rows.length, 0)
  })

  test('installWireTap installs the router-history capture script and exactly one route handler', async () => {
    const scripts: string[] = []
    const patterns: string[] = []
    await installWireTap({ addInitScript: async s => { scripts.push(s) }, route: async p => { patterns.push(p) } }, deps, () => null)
    assert.deepEqual(patterns, ['**/*'])
    assert.deepEqual(scripts, [routerTrailInitScript])
    for (const hook of ['pushState', 'replaceState', 'hashchange', 'popstate']) assert.ok(routerTrailInitScript.includes(hook))
    assert.match(affordanceFingerprint(['admin', APP, '/x', '#/tab']), /^[0-9a-f]{16}$/)
  })

  test('ScopedBrowser pooled, inspect, and session contexts each install exactly ONE route handler: the WireTap', async t => {
    const contexts: Array<{ patterns: string[]; scripts: string[]; handler?: (route: WireTapRoute) => Promise<void> | void }> = []
    const fakeBrowser = {
      newContext: async () => {
        const ctx: (typeof contexts)[number] = { patterns: [], scripts: [] }
        contexts.push(ctx)
        return {
          addInitScript: async (script: string | (() => void)) => { ctx.scripts.push(String(script)) },
          route: async (pattern: string, handler: (route: WireTapRoute) => Promise<void> | void) => { ctx.patterns.push(pattern); ctx.handler = handler },
          newPage: async () => { throw new Error('stop-after-route-install') },
          close: async () => undefined,
        }
      },
      close: async () => undefined,
    }
    const { broker, calls } = fakeBroker()
    Object.assign(broker, { getRegisteredSecrets: () => [], getStorage: () => undefined })
    const scoped = new ScopedBrowser(broker, { launchBrowser: async () => fakeBrowser as unknown as PlaywrightBrowserLike, captureWebSockets: false })
    t.after(() => scoped.close())
    const grant = { canRead: (o: string) => o === APP || o === API, audit: () => undefined, allowLocalLab: false, tier: 1 } as unknown as Grant
    const runId = `run-${randomUUID()}`
    const signal = () => AbortSignal.timeout(5_000)
    await assert.rejects(scoped.visitPages([{ origin: APP, pathAndQuery: '/pooled', runId }], grant, signal()), /stop-after-route-install/)
    await assert.rejects(scoped.visitPage({ origin: APP, pathAndQuery: '/inspect', runId }, grant, signal()), /stop-after-route-install/)
    await assert.rejects(scoped.runBrowserSession([{ id: 's1', role: 'control', origin: APP, pathAndQuery: '/session', runId }], grant, signal()), /stop-after-route-install/)
    assert.equal(contexts.length, 3)
    for (const ctx of contexts) {
      assert.deepEqual(ctx.patterns, ['**/*'], 'exactly one route handler per context')
      assert.equal(ctx.scripts.filter(s => s === routerTrailInitScript).length, 1, 'the route handler is the WireTap (router capture installed with it)')
    }
    // The inspect context's handler is live WireTap: a cross-origin XHR is brokered and attributed to its TRUE origin.
    const { route, out } = fakeRoute({ url: `${API}/v2/orders`, headers: { referer: `${APP}/inspect` }, resourceType: 'xhr' })
    await contexts[1]!.handler!(route)
    assert.equal(out.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.origin}${c.pathAndQuery}`), [`${API}/v2/orders`])
    assert.deepEqual(operationLedgerForRun(runId).snapshot().rows.map(r => `${r.origin} ${r.opKey} ${r.disposition}`), [`${API} GET /v2/orders sent`])
  })
})
