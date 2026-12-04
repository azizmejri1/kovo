/**
 * Typed semantic protocol outcomes (C8-S2) for retest health, Verify Fix predicates, floor recipes, and session expiry.
 *
 *   - GraphQL / tRPC `200` FORBIDDEN / UNAUTHENTICATED envelopes are denials (patched), never a served bypass;
 *   - a 302 to the auth target (codec-recognized or calibrated against the anon control) is a healed boundary;
 *   - 429 throttling is inconclusive, never fixed;
 *   - clean twin (non-vulnerable GraphQL app answering `200` + FORBIDDEN) is never `reproduced` / confirmed;
 *   - session expiry covers protocol UNAUTHENTICATED + SPA soft-200 login shells, never RBAC FORBIDDEN;
 *   - re-auth returns a typed `ReauthOutcome` instead of an erased `false`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { assessRetestHealth, calibrateAnonRedirects, classifyRetestArmOutcome, decodeRetestStatusesAsOutcomes, encodeRetestOutcomesAsStatuses, observeRetestArm } from '../src/server/retest-health.ts'
import { compileVerifyFixPredicate, evaluateCompiledVerifyFixPredicate } from '../src/server/verify-fix-predicate.ts'
import { detectSessionExpiry, fingerprintLoginShell, PersonaAuthManager, reauthSucceeded } from '../src/server/boundary/auth/persona-auth.ts'
import { poolRefreshToReauthOutcome } from '../src/server/boundary/auth/session-expiry.ts'
import { floorRecipe, runFloorRecipe, type AccessBoundaryArgs, type FloorExchange, type FloorRecipeDeps, type FloorRequestSpec } from '../src/server/verify/floor/floor-recipes.ts'

const KEY = 'c8-s2-signing-key-0123456789abcdef'
const RETEST_KEY = 'c8-s2-retest-key-fedcba9876543210'
const ORIGIN = 'https://gql.example.test'
const GQL_PATH = '/graphql'
const GQL_REQ = { query: 'query Doc($id: ID!) { doc(id: $id) { id owner title } }', variables: { id: '42' }, operationName: 'Doc' }
const DOC = { data: { doc: { id: '42', owner: 'tenant-b', title: 'Quarterly plan' } } }
const gqlDenied = (code: string) => ({ data: { doc: null }, errors: [{ message: code === 'FORBIDDEN' ? 'Forbidden' : 'Not authenticated', path: ['doc'], extensions: { code } }] })

interface EntryOpts {
  id: string; stepId?: string; status: number | null; persona?: string | null; arm: 'control' | 'probe'; ts: number
  path?: string; method?: string; json?: unknown; requestJson?: unknown; responseHeaders?: Record<string, string>
}
function entry(o: EntryOpts, key: string): HostTranscriptEntry {
  const path = o.path ?? GQL_PATH
  const base: HostTranscriptEntry = {
    exchangeId: o.id, origin: ORIGIN, timestampMs: o.ts, actorPersona: o.persona ?? null,
    step: {
      id: o.stepId ?? o.id, arm: o.arm, method: o.method ?? 'POST', route: path, pathAndQuery: path, status: o.status,
      actor: { handle: o.persona ?? null, role: 'member', tenant: null, auth: 'cookie', sameSite: null },
      ...(o.json !== undefined ? { json: o.json, body: JSON.stringify(o.json) } : {}),
      ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      ...(o.responseHeaders ? { responseHeaders: o.responseHeaders } : {}),
    },
  }
  return { ...base, hostSignature: signHostRecord(base, key) }
}

const receipt = { chainId: 'c8', terminalVulnClass: 'idor', hops: [{ hopId: 'hop_1', exchangeIds: ['ex-probe'] }], causalEdges: [], terminalImpact: { terminalHopId: 'hop_1', preChainControlExchangeIds: ['ex-ctrl'], postChainReadbackExchangeIds: [] }, replayMode: 'fresh_clean_replay' } as unknown as CompositeProofReceipt

/* ───────────── classifier ───────────── */

test('classifyRetestArmOutcome decodes protocol envelopes, auth redirects, and throttling', () => {
  const gql = (json: unknown) => classifyRetestArmOutcome({ status: 200, method: 'POST', pathAndQuery: GQL_PATH, requestBody: GQL_REQ, json })
  assert.equal(gql(gqlDenied('FORBIDDEN')).outcome, 'forbidden')
  assert.equal(gql(gqlDenied('UNAUTHENTICATED')).outcome, 'unauthenticated')
  assert.equal(gql(DOC).outcome, 'served')
  assert.equal(gql({ data: { doc: { id: '42' } }, errors: [{ message: 'nope', extensions: { code: 'FORBIDDEN' } }] }).outcome, 'envelope_error', 'partial data + denial is ambiguous (never served, never a denial)')
  const trpc = classifyRetestArmOutcome({ status: 200, method: 'GET', pathAndQuery: '/api/trpc/doc.get?input=%7B%22id%22%3A42%7D', json: { error: { json: { message: 'UNAUTHORIZED', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } } })
  assert.equal(trpc.transport, 'trpc'); assert.equal(trpc.outcome, 'unauthenticated')
  assert.equal(classifyRetestArmOutcome({ status: 200, method: 'GET', pathAndQuery: '/api/docs/42', json: { error: 'not found' } }).outcome, 'served', 'REST 2xx error envelopes are not a typed contract')
  const login = classifyRetestArmOutcome({ status: 302, responseHeaders: { Location: '/login?next=%2Fdocs' } })
  assert.equal(login.outcome, 'auth_redirect'); assert.equal(login.redirectTarget, '/login')
  assert.equal(classifyRetestArmOutcome({ status: 302, responseHeaders: { location: '/dashboard' } }).outcome, 'redirect')
  assert.equal(classifyRetestArmOutcome({ status: 429 }).outcome, 'throttled')
  assert.equal(classifyRetestArmOutcome({ status: null }).outcome, 'transport_error')
  assert.deepEqual(encodeRetestOutcomesAsStatuses(['invalid', 'unauthenticated', 'forbidden', 'not_found', 'conflict']), [400, 401, 403, 404, 409, 422], 'canonical encoding is stable with pre-C8 predicates')
  assert.ok(decodeRetestStatusesAsOutcomes([401, 403, 404]).has('auth_redirect'))
})

/* ───────────── assessRetestHealth ───────────── */

test('assessRetestHealth: 302 auth redirect on an anon probe is a healed denial, not an unhealthy redirect', () => {
  const control = observeRetestArm({ role: 'entitled', authenticated: true }, { status: 200 })
  const probe = observeRetestArm({ role: 'probe', authenticated: false, method: 'GET' }, { status: 302, responseHeaders: { location: 'https://gql.example.test/sign-in' } })
  const health = assessRetestHealth({ controlArms: [control] }, { arms: [probe], requireDefinitiveDenial: true }, {})
  assert.equal(health.healthy, true, health.reason ?? '')
  const redirect = observeRetestArm({ role: 'probe', authenticated: false }, { status: 302, responseHeaders: { location: '/home' } })
  assert.equal(assessRetestHealth({ controlArms: [control] }, { arms: [redirect] }, {}).code, 'probe_status_unhealthy', 'a non-auth redirect stays unhealthy')
  const drifted = observeRetestArm({ role: 'probe', authenticated: true }, { status: 302, responseHeaders: { location: '/login' } })
  assert.equal(assessRetestHealth({ controlArms: [control] }, { arms: [drifted] }, {}).code, 'session_drifted', 'an authenticated arm bounced to login is session drift')
})

test('assessRetestHealth: calibrated anon-control redirect equivalence', () => {
  const anonControl = observeRetestArm({ role: 'denied_control', authenticated: false, expectDenied: true }, { status: 302, responseHeaders: { location: '/portal/gate?r=1' } })
  const probe = observeRetestArm({ role: 'probe', authenticated: false }, { status: 302, responseHeaders: { location: 'https://gql.example.test/portal/gate/' } })
  assert.equal(probe.outcome, 'redirect')
  assert.equal(calibrateAnonRedirects([anonControl], [probe])[0]!.outcome, 'auth_redirect')
  assert.equal(calibrateAnonRedirects([anonControl], [anonControl])[0]!.outcome, 'redirect', 'a calibration source never self-justifies')
  assert.equal(assessRetestHealth({ controlArms: [anonControl] }, { arms: [probe], requireDefinitiveDenial: true }, {}).healthy, true)
  const elsewhere = observeRetestArm({ role: 'probe', authenticated: false }, { status: 302, responseHeaders: { location: '/promo' } })
  assert.equal(assessRetestHealth({ controlArms: [anonControl] }, { arms: [elsewhere], requireDefinitiveDenial: true }, {}).healthy, false)
  assert.equal(assessRetestHealth({ controlArms: [anonControl] }, { arms: [probe], allowRedirect: true, requireDefinitiveDenial: true }, {}).healthy, false, 'redirect-class retests never calibrate')
})

test('assessRetestHealth: GraphQL 200 UNAUTHENTICATED on an authenticated arm is session drift; 429 is inconclusive', () => {
  const control = observeRetestArm({ role: 'control', authenticated: true, allowDenied: true }, { status: 200, method: 'POST', pathAndQuery: GQL_PATH, requestBody: GQL_REQ, json: DOC })
  const unauth = observeRetestArm({ role: 'probe', authenticated: true }, { status: 200, method: 'POST', pathAndQuery: GQL_PATH, requestBody: GQL_REQ, json: gqlDenied('UNAUTHENTICATED') })
  assert.equal(assessRetestHealth({ controlArms: [control] }, { arms: [unauth] }, {}).code, 'session_drifted')
  const throttled = observeRetestArm({ role: 'probe', authenticated: true }, { status: 429 })
  const h = assessRetestHealth({ controlArms: [control] }, { arms: [throttled] }, {})
  assert.equal(h.healthy, false); assert.equal(h.code, 'probe_status_unhealthy'); assert.match(h.reason ?? '', /throttled/)
  const entitledDenied = observeRetestArm({ role: 'entitled_read', authenticated: true }, { status: 200, method: 'POST', pathAndQuery: GQL_PATH, requestBody: GQL_REQ, json: gqlDenied('FORBIDDEN') })
  const forbiddenProbe = observeRetestArm({ role: 'probe', authenticated: true }, { status: 200, method: 'POST', pathAndQuery: GQL_PATH, requestBody: GQL_REQ, json: gqlDenied('FORBIDDEN') })
  assert.equal(assessRetestHealth({ controlArms: [entitledDenied] }, { arms: [forbiddenProbe] }, {}).code, 'control_status_unhealthy', 'a 200 GraphQL denial on the entitled control is not a served baseline')
})

/* ───────────── Verify Fix predicate (GraphQL) ───────────── */

/** `controlStatus` 200 = denial carried only by the GraphQL envelope; 403 = GraphQL server that also sets the HTTP status. */
function compileGql(probePersona: string | null = 'alice', controlStatus = 403) {
  const confirmed = [
    entry({ id: 'ex-ctrl', status: controlStatus, persona: 'alice', arm: 'control', ts: 1_000, json: gqlDenied('FORBIDDEN'), requestJson: GQL_REQ }, KEY),
    entry({ id: 'ex-probe', status: 200, persona: probePersona, arm: 'probe', ts: 2_000, json: DOC, requestJson: GQL_REQ }, KEY),
  ]
  const p = compileVerifyFixPredicate(receipt, { entries: confirmed }, { confirmed: true, signingKey: KEY })
  assert.ok(p, 'GraphQL access receipt compiles')
  return p
}
const gqlRetest = (probe: Partial<EntryOpts>, probePersona: string | null = 'alice', controlStatus = 403) => ({
  entries: [
    entry({ id: 'rt-ctrl', stepId: 'ex-ctrl', status: controlStatus, persona: 'alice', arm: 'control', ts: 10_000, json: gqlDenied('FORBIDDEN'), requestJson: GQL_REQ }, RETEST_KEY),
    entry({ id: 'rt-probe', stepId: 'ex-probe', status: 200, persona: probePersona, arm: 'probe', ts: 11_000, requestJson: GQL_REQ, ...probe }, RETEST_KEY),
  ],
})

test('Verify Fix: a GraphQL 200 control denial compiles as a denied control (semantic, not status)', () => {
  const p = compileGql('alice', 200)
  assert.equal(p.steps.find(s => s.id === 'ex-ctrl')!.expectDenied, true)
  assert.deepEqual(p.expectedPatchedStatuses, [403, 404])
  const fixed = evaluateCompiledVerifyFixPredicate(p, gqlRetest({ json: gqlDenied('FORBIDDEN') }, 'alice', 200), RETEST_KEY)
  assert.equal(fixed.health?.healthy, true, 'a 200 GraphQL denial keeps the denied control healthy')
  assert.equal(fixed.verdict, 'fixed', fixed.reason)
  const stillServed = evaluateCompiledVerifyFixPredicate(p, gqlRetest({ json: DOC }, 'alice', 200), RETEST_KEY)
  assert.notEqual(stillServed.verdict, 'fixed', 'a served probe is never fixed')
})

test('Verify Fix: GraphQL 200 FORBIDDEN probe -> fixed', () => {
  const r = evaluateCompiledVerifyFixPredicate(compileGql(), gqlRetest({ json: gqlDenied('FORBIDDEN') }), RETEST_KEY)
  assert.equal(r.verdict, 'fixed', r.reason)
  assert.equal(r.health?.healthy, true)
})

test('Verify Fix: 302 auth redirect on an anonymous probe -> healthy + fixed', () => {
  const p = compileGql(null)
  assert.deepEqual(p.expectedPatchedStatuses, [401, 403, 404])
  const r = evaluateCompiledVerifyFixPredicate(p, gqlRetest({ status: 302, json: undefined, responseHeaders: { location: '/login?next=%2Fgraphql' } }, null), RETEST_KEY)
  assert.equal(r.health?.healthy, true, r.health?.reason ?? '')
  assert.equal(r.verdict, 'fixed', r.reason)
})

test('Verify Fix: 429 throttled probe -> inconclusive (never fixed)', () => {
  const r = evaluateCompiledVerifyFixPredicate(compileGql(), gqlRetest({ status: 429, json: { errors: [{ message: 'slow down' }] } }), RETEST_KEY)
  assert.equal(r.verdict, 'inconclusive')
  assert.equal(r.health?.code, 'probe_status_unhealthy')
})

test('Verify Fix: GraphQL 200 UNAUTHENTICATED on the authenticated probe -> inconclusive session drift, not fixed', () => {
  const r = evaluateCompiledVerifyFixPredicate(compileGql(), gqlRetest({ json: gqlDenied('UNAUTHENTICATED') }), RETEST_KEY)
  assert.equal(r.verdict, 'inconclusive')
  assert.equal(r.health?.code, 'session_drifted')
})

test('Verify Fix: still-vulnerable GraphQL probe -> reproduced; clean twin (200 + FORBIDDEN) -> reproduced=false', () => {
  const vuln = evaluateCompiledVerifyFixPredicate(compileGql(), gqlRetest({ json: DOC }), RETEST_KEY)
  assert.equal(vuln.verdict, 'reproduced', vuln.reason)
  const twin = evaluateCompiledVerifyFixPredicate(compileGql(), gqlRetest({ json: gqlDenied('FORBIDDEN') }), RETEST_KEY)
  assert.notEqual(twin.verdict, 'reproduced', 'a 200 status carrying a typed denial is never a bypass')
})

/* ───────────── floor recipe clean twin ───────────── */

const TRPC_PATH = '/api/trpc/invoice.get?input=%7B%22id%22%3A42%7D'
const trpcForbidden = { error: { json: { message: 'FORBIDDEN', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } } }
const trpcServed = { result: { data: { json: { id: 42, owner_id: 'u-owner', total: 1200 } } } }

function trpcFloorDeps(probeJson: unknown): FloorRecipeDeps {
  let seq = 0
  return {
    runId: 'run-c8-s2-trpc',
    request: (spec: FloorRequestSpec): FloorExchange => {
      const json = spec.role === 'entitled_read' ? trpcServed : spec.role === 'denied_control' ? trpcForbidden : probeJson
      return { status: 200, json, body: JSON.stringify(json), responseHeaders: { 'content-type': 'application/json' } }
    },
    nextExchangeId: () => `c8-${++seq}`,
  }
}
const trpcAccessArgs = (): AccessBoundaryArgs => ({
  origin: ORIGIN, method: 'GET', pathAndQuery: TRPC_PATH, vulnClass: 'bola',
  owner: { handle: 'owner', role: 'owner', tenant: 'acme' }, probe: { handle: 'viewer', role: 'viewer', tenant: 'acme' },
  denied: { handle: 'peer', role: 'viewer', tenant: 'acme' }, requiredRole: 'admin',
})

test('floor access_boundary over tRPC: 200 FORBIDDEN control is a denial; clean twin (probe 200 FORBIDDEN) never confirms', async () => {
  const roles = (run: Awaited<ReturnType<typeof runFloorRecipe>>) => (run.failure?.requireFailures ?? []).map(f => f.role)
  const vuln = await runFloorRecipe(floorRecipe('access_boundary', trpcAccessArgs()), trpcFloorDeps(trpcServed))
  assert.deepEqual(roles(vuln), [], 'served probe + 200-envelope denied control pass every recipe precondition (the kernel owns the verdict)')
  const twin = await runFloorRecipe(floorRecipe('access_boundary', trpcAccessArgs()), trpcFloorDeps(trpcForbidden))
  assert.equal(twin.result.confirmed, false, 'clean twin must stay reproduced=false')
  assert.deepEqual(roles(twin), ['probe_request'], 'the 200 denial envelope is not a served probe')
})

/* ───────────── session expiry + typed re-auth ───────────── */

test('detectSessionExpiry: GraphQL/tRPC 200 UNAUTHENTICATED expires; FORBIDDEN (RBAC) never does', () => {
  const body = (j: unknown) => JSON.stringify(j)
  assert.deepEqual(detectSessionExpiry({ status: 200, body: body(gqlDenied('UNAUTHENTICATED')) }), { expired: true, reason: 'protocol_unauthenticated' })
  assert.equal(detectSessionExpiry({ status: 200, body: body(gqlDenied('FORBIDDEN')) }).expired, false)
  assert.equal(detectSessionExpiry({ status: 200, body: body(gqlDenied('UNAUTHENTICATED')), request: { method: 'POST', pathAndQuery: GQL_PATH, body: GQL_REQ } }).reason, 'protocol_unauthenticated')
  assert.equal(detectSessionExpiry({ status: 200, body: body({ error: { json: { message: 'x', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } }) }).reason, 'protocol_unauthenticated')
  assert.equal(detectSessionExpiry({ status: 200, body: body(DOC) }).expired, false)
  assert.equal(detectSessionExpiry({ status: 200, body: body({ errors: ['not authenticated'], items: [1] }), request: { pathAndQuery: '/api/items' } }).expired, false, 'REST envelopes never trigger re-auth')
  assert.equal(detectSessionExpiry({ status: 401 }).reason, 'http_401')
  assert.equal(detectSessionExpiry({ status: 302, headers: { location: '/login' } }).reason, 'login_redirect')
  assert.equal(detectSessionExpiry({ status: 403, body: 'role admin required' }).expired, false)
})

test('detectSessionExpiry: calibrated SPA soft-200 login shell triggers re-auth; the login page itself does not', () => {
  const shell = (nonce: string) => `<!doctype html><html><head><script nonce="${nonce}">window.__b="${nonce}"</script><title>Sign in</title></head><body><div id="root"></div><form action="/session"><input type="password" name="pw"><input type="hidden" name="csrf" value="${nonce}"></form></body></html>`
  const fp = fingerprintLoginShell(shell('aaa'))
  assert.ok(fp); assert.equal(fingerprintLoginShell(shell('bbb')), fp, 'nonce/csrf/inline-script churn normalizes away')
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ccc'), loginShellFingerprint: fp, request: { pathAndQuery: '/app/settings' } }).reason, 'spa_login_shell')
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ccc'), loginShellFingerprint: fp, loginUrl: 'https://gql.example.test/signin', requestOrigin: ORIGIN, request: { pathAndQuery: '/signin' } }).expired, false)
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ddd'), request: { method: 'GET', pathAndQuery: '/api/me' } }).reason, 'spa_login_shell', 'a data request answered with a login form')
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ddd'), request: { method: 'GET', pathAndQuery: '/settings/password' } }).expired, false, 'an uncalibrated HTML page with a password field is not expiry')
  assert.equal(detectSessionExpiry({ status: 200, body: '<!doctype html><html><body>dashboard</body></html>', loginShellFingerprint: fp }).expired, false)
})

test('requestReauthOutcome returns typed outcomes instead of an erased false', async () => {
  const mgr = new PersonaAuthManager({ reauthMinIntervalMs: 1_000 })
  try {
    assert.deepEqual(await mgr.requestReauthOutcome('ghost'), { kind: 'skipped', reason: 'no_handler' })
    const boom = Object.assign(new Error('secret-bearing message sk_live_abc'), { name: 'IdpTimeoutError' })
    mgr.registerReauth('alice', async () => { throw boom })
    const failed = await mgr.requestReauthOutcome('alice')
    assert.deepEqual(failed, { kind: 'failed', reason: 'handler_threw', errorClass: 'IdpTimeoutError' })
    assert.ok(!JSON.stringify(failed).includes('sk_live'), 'error messages never leak into the outcome')
    assert.deepEqual(await mgr.requestReauthOutcome('alice'), { kind: 'skipped', reason: 'paced' })
    assert.equal(await mgr.requestReauth('alice'), false, 'boolean adapter derives from the typed outcome')
    mgr.registerReauth('bob', async () => {})
    assert.deepEqual(await mgr.requestReauthOutcome('bob'), { kind: 'refreshed' })
    const ac = new AbortController(); ac.abort()
    assert.deepEqual(await mgr.requestReauthOutcome('bob', undefined, undefined, ac.signal), { kind: 'skipped', reason: 'aborted' })
    assert.equal(reauthSucceeded(poolRefreshToReauthOutcome('already-fresh')), true)
    assert.deepEqual(poolRefreshToReauthOutcome('circuit-open'), { kind: 'skipped', reason: 'circuit_open' })
    assert.deepEqual(poolRefreshToReauthOutcome('failed'), { kind: 'failed', reason: 'refresh_failed' })
  } finally {
    mgr.stopAll()
  }
})
