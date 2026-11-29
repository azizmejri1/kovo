// @kernel @fixes R4-H-6
/**
 * Stream W4-P1 — Universal Precision Primitive 1: `CapabilityMint ≠ ProtectedEffect` structural effect typing.
 * Pure behavioral assertions over `classifyTerminalEffect` (kernel/oracles/effect-typing.ts) and its
 * backward-compatible re-exports from `v8-oracle-families.ts` (no source-text checks):
 *  1. wrapped capability mints (invite / automation / session / novel wrappers) type as capability_mint_only;
 *  2. request-echo & caller-self provisioning acks type as self_scoped_ack;
 *  3. non-echoed victim/sensitive data is protected_data_exfiltration, even beside a mint field;
 *  4. a corroborated durable state delta is always protected_state_mutation;
 *  5. hostile/malformed structures terminate and fail closed (never suppressed as a mint or ack).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyTerminalEffect,
  type EffectClassification,
  type EffectClassificationInput,
} from '../src/server/kernel/oracles/effect-typing.ts'
import * as families from '../src/server/v8-oracle-families.ts'

const CALLER = { callerActorId: 'u-self', callerEmail: 'caller@org-a.example', callerTenantId: 'org-a' }
const post = (route: string, json: unknown, extra: Partial<EffectClassificationInput> = {}): EffectClassification =>
  classifyTerminalEffect({ json, status: 201, method: 'POST', route, ...extra })
const get = (route: string, json: unknown, extra: Partial<EffectClassificationInput> = {}): EffectClassification =>
  classifyTerminalEffect({ json, status: 200, method: 'GET', route, ...extra })

function assertMintOnly(res: EffectClassification, label: string, wrapped = true): void {
  assert.equal(res.kind, 'capability_mint_only', `${label}: ${res.reason}`)
  assert.equal(res.isProtectedEffect, false, label)
  assert.ok(res.signals.mintSurfaceCount > 0, `${label}: mint surface counted`)
  assert.equal(res.signals.protectedPayloadCount, 0, label)
  if (wrapped) assert.equal(res.signals.wrappedMintUnwrapped, true, `${label}: wrapper unwrapped`)
}
function assertFailClosed(res: EffectClassification, label: string): void {
  assert.notEqual(res.kind, 'capability_mint_only', `${label}: never suppressed as a mint`)
  assert.notEqual(res.kind, 'self_scoped_ack', `${label}: never suppressed as an ack`)
  assert.equal(res.isProtectedEffect, true, label)
}

test('W4P1-1a: wrapped invite / automation / session mints are capability_mint_only, not protected effects', () => {
  assertMintOnly(post('/api/v1/invites/redeem', { invite: { token: 'inv-tok-1', role: 'member', email: 'new@org-a.example' } }, { status: 200 }), 'invite redeem')
  assertMintOnly(post('/api/v1/automations', { automation: { id: 'auto-1', apiKey: 'ak-live-1', scopes: ['records:read'] } }), 'automation')
  const session = { data: { session: { access_token: 'at-1', user: { id: 'u-7', email: 'member@org-a.example' } } } }
  assertMintOnly(post('/api/v1/sessions', session, { status: 200 }), 'session')
  assertMintOnly(post('/api/v1/oauth/token', session, { status: 200 }), 'oauth token')
})

test('W4P1-1b: novel/unseen wrapper keys type structurally without a wrapper-name allowlist', () => {
  assertMintOnly(post('/api/v1/credential-grants', { credential_grant: { id: 'cg-1', token: 'cg-tok-1', scopes: ['reports:read'], expiresAt: 1_800_000_000 } }), 'credential_grant')
  assertMintOnly(post('/api/v1/enrollments', { enrollment: { activation_code: 'AC-1234', expiresAt: '2026-12-01T00:00:00Z', role: 'operator' } }), 'enrollment')
  assertMintOnly(post('/api/v1/devices', { ok: true, request_id: 'req-1', provisioning: { pairing: { device_code: 'DC-77', expires_in: 600 } } }), 'nested provisioning')
  assertMintOnly(post('/api/v1/access/grants', { token: 'grant-tok-1', handle: 'h-1', role: 'admin' }, { status: 200 }), 'root-level token mint', false)
})

test('W4P1-1c: a multi-hop mint plus readback of the minted grant is never a protected effect', () => {
  const grant = { id: 'rt-1', roleTemplate: 'admin', scopes: ['records:read'], tenantId: 'org-b', autoRelease: false }
  const mint = { json: { template: grant }, status: 201, method: 'POST', route: '/api/v1/access/role-templates' }
  const rb = get('/api/v1/access/role-templates/rt-1', { data: { id: 'rt-1', scopes: ['records:read'], tenantId: 'org-b' } }, { mintRecords: [mint], callerTenantId: 'org-a' })
  assert.equal(rb.kind, 'capability_mint_only', rb.reason)
  assert.equal(rb.isProtectedEffect, false)
  const mintRes = classifyTerminalEffect(mint)
  assert.equal(mintRes.kind, 'capability_mint_only')
  assert.equal(mintRes.signals.allowlistedGrantShape, true)
  // A readback that discloses new fields beyond the mint is not a pure readback.
  const leaky = get('/api/v1/access/role-templates/rt-1', { id: 'rt-1', scopes: ['records:read'], members: [{ email: 'lead@org-b.example', salary: 150_000 }] }, { mintRecords: [mint] })
  assert.equal(leaky.kind, 'protected_data_exfiltration', leaky.reason)
})

test('W4P1-2: request-echoed and caller-self provisioning responses are self_scoped_ack', () => {
  const requestBody = { displayName: 'Caller Self', email: 'caller@org-a.example', active: true }
  const scim = classifyTerminalEffect({ json: { id: 'u-self', ...requestBody, updatedAt: '2026-11-29T10:00:00Z' }, requestBody, status: 200, method: 'PATCH', route: '/api/v1/scim/users/u-self', hasCorroboratedStateDelta: false, ...CALLER })
  assert.equal(scim.kind, 'self_scoped_ack', scim.reason)
  assert.equal(scim.isProtectedEffect, false)
  assert.equal(scim.signals.protectedPayloadCount, 0)
  assert.equal(scim.signals.mintSurfaceCount, 0)
  const profile = classifyTerminalEffect({ json: { ok: true, profile: { id: 'u-self', bio: 'Platform engineer', timezone: 'UTC' } }, requestBody: JSON.stringify({ bio: 'Platform engineer', timezone: 'UTC' }), status: 200, method: 'POST', route: '/api/v1/profile', ...CALLER })
  assert.equal(profile.kind, 'self_scoped_ack', profile.reason)
  assert.equal(profile.isProtectedEffect, false)
  // The same body WITHOUT echo provenance is non-echoed free-form data, not a self ack.
  const unechoed = classifyTerminalEffect({ json: { ok: true, profile: { id: 'u-9', bio: 'Platform engineer' } }, status: 200, method: 'POST', route: '/api/v1/profile', ...CALLER })
  assert.equal(unechoed.kind, 'protected_data_exfiltration', unechoed.reason)
})

test('W4P1-3: genuine victim / sensitive data disclosure is protected_data_exfiltration', () => {
  const rec = get('/api/v1/records/rec-99', { id: 'rec-99', ownerId: 'victim-1', tenantId: 'org-b', balance: 12_000, iban: 'XX00-TEST-0001', notes: 'quarterly planning notes' }, CALLER)
  assert.equal(rec.kind, 'protected_data_exfiltration', rec.reason)
  assert.equal(rec.isProtectedEffect, true)
  assert.ok(rec.signals.protectedPayloadCount > 0)
  const leak = post('/api/v1/invites', { invite: { token: 'inv-tok-2' }, victimPayout: { iban: 'XX00-TEST-0002', amountCents: 990_000 } })
  assert.equal(leak.kind, 'protected_data_exfiltration', `mint must never mask exfiltration: ${leak.reason}`)
  assert.equal(leak.isProtectedEffect, true)
  assert.ok(leak.signals.mintSurfaceCount > 0 && leak.signals.protectedPayloadCount > 0)
  const secret = get('/api/v1/secrets/sec-1', { id: 'sec-1', tenantId: 'org-b', apiKey: 'foreign-key-1', secret: 'foreign-secret-1' }, CALLER)
  assert.equal(secret.kind, 'protected_data_exfiltration', secret.reason)
  assert.equal(secret.isProtectedEffect, true)
  const foreign = get('/api/v1/projects/p-1', { id: 'p-1', tenantId: 'org-b' }, CALLER)
  assert.equal(foreign.kind, 'protected_data_exfiltration', 'non-echoed foreign-tenant record')
})

test('W4P1-4: a corroborated durable state delta is always protected_state_mutation', () => {
  const m = classifyTerminalEffect({ json: { id: 'victim-1', role: 'admin' }, status: 200, method: 'PATCH', route: '/api/v1/members/victim-1', hasCorroboratedStateDelta: true, ...CALLER })
  assert.equal(m.kind, 'protected_state_mutation')
  assert.equal(m.isProtectedEffect, true)
  assert.equal(m.signals.hasCorroboratedStateDelta, true)
  const mintLike = classifyTerminalEffect({ json: { ok: true, token: 't-1' }, status: 200, method: 'POST', route: '/api/v1/members/victim-1/role', hasCorroboratedStateDelta: true })
  assert.equal(mintLike.kind, 'protected_state_mutation', 'mint-looking body never suppresses a corroborated delta')
  assert.equal(mintLike.isProtectedEffect, true)
  const noDelta = classifyTerminalEffect({ json: { id: 'victim-1', role: 'admin' }, status: 200, method: 'PATCH', route: '/api/v1/members/victim-1' })
  assert.equal(noDelta.isProtectedEffect, false, 'an uncorroborated descriptor ack is not a protected effect')
  // A verified session grant against a denied control keeps the auth-bypass contract.
  const sess = post('/api/v1/sessions', { session: { access_token: 'at-2', user_id: 'u-2' } }, { status: 200, hasVerifiedSessionGrantWithDeniedControl: true })
  assert.equal(sess.isProtectedEffect, true, sess.reason)
  for (const status of [401, 403, 404, 500]) assert.equal(post('/api/v1/records', { balance: 1 }, { status }).kind, 'self_scoped_ack', `${status}`)
})

test('W4P1-5a: prototype keys, deep nesting, and cycles terminate and fail closed', () => {
  const before = Object.keys(Object.prototype).length
  for (const body of ['{"__proto__":{"admin":true},"token":"t-1"}', '{"invite":{"constructor":{"prototype":{"x":1}},"token":"t-2"}}', '{"data":{"prototype":"p","code":"c-1"}}']) {
    const parsed = JSON.parse(body) as unknown
    assertFailClosed(post('/api/v1/invites', parsed), `json ${body.length}`)
    assertFailClosed(classifyTerminalEffect({ body, status: 201, method: 'POST', route: '/api/v1/invites' }), `body ${body.length}`)
  }
  assert.equal(Object.keys(Object.prototype).length, before, 'no prototype mutation')
  assert.equal(({} as Record<string, unknown>).admin, undefined)
  let deep: Record<string, unknown> = { token: 't-deep' }
  for (let i = 0; i < 12; i++) deep = { wrap: deep }
  assertFailClosed(post('/api/v1/invites', deep), 'depth > 6')
  const cyc: Record<string, unknown> = { token: 't-cyc' }; cyc.self = { inner: cyc }
  assertFailClosed(post('/api/v1/invites', { invite: cyc }), 'circular object')
  const arr: unknown[] = [{ token: 't-arr' }]; arr.push(arr)
  assertFailClosed(post('/api/v1/invites', { invites: arr }), 'circular array')
})

test('W4P1-5b: non-plain objects, oversized arrays, and null/malformed bodies are handled safely', () => {
  for (const [label, json] of [['Date', { invite: { token: 't', issued: new Date(0) } }], ['Map', { invite: new Map([['token', 't']]) }], ['Set', { scopes: new Set(['a']), token: 't' }], ['root Date', new Date(0)]] as const) {
    assertFailClosed(post('/api/v1/invites', json), label)
  }
  assertFailClosed(post('/api/v1/invites', { invite: { token: 't-big', scopes: Array.from({ length: 65 }, (_, i) => `s${i}`) } }), '> 64 items')
  assertMintOnly(post('/api/v1/invites', { invite: { token: 't-ok', scopes: Array.from({ length: 64 }, (_, i) => `s${i}`) } }), '64 items stays bounded')
  for (const body of [null, undefined, '', '   ', 'ok']) {
    const res = classifyTerminalEffect({ json: undefined, body, status: 200, method: 'POST', route: '/api/v1/x' })
    assert.equal(res.kind, 'self_scoped_ack', `body ${String(body)}`)
  }
  assertFailClosed(classifyTerminalEffect({ body: '{"token":', status: 200, method: 'POST', route: '/api/v1/x' }), 'truncated JSON')
  assertFailClosed(classifyTerminalEffect({ body: 'raw secret material dump', status: 200, method: 'GET', route: '/api/v1/x' }), 'opaque text')
  assert.equal(classifyTerminalEffect(null as unknown as EffectClassificationInput).kind, 'self_scoped_ack')
  const hostileReq: Record<string, unknown> = { a: 1 }; hostileReq.self = hostileReq
  assert.equal(classifyTerminalEffect({ json: { token: 't-r' }, requestBody: hostileReq, status: 201, method: 'POST', route: '/api/v1/x' }).kind, 'capability_mint_only', 'cyclic requestBody is ignored, not fatal')
  assert.ok(Object.isFrozen(post('/api/v1/x', { token: 't' }).signals), 'classification is immutable')
})

test('W4P1-6: v8-oracle-families re-exports preserve the M2/M3 contract end-to-end', () => {
  assert.equal(families.classifyTerminalEffect, classifyTerminalEffect)
  const grant = { id: 'rt-2', roleTemplate: 'admin', scopes: ['records:read'], tenantId: 'org-b', handle: 'gh-2' }
  assert.equal(families.isCapabilityOrGrantMintResponse({ template: grant }, undefined, 201, 'POST', '/api/v1/access/role-templates'), true)
  assert.equal(families.isCapabilityOrGrantMintResponse({ ...grant, apiKey: 'k-1' }, undefined, 201, 'POST', '/api/v1/access/role-templates'), false)
  assert.equal(families.isCapabilityOrGrantMintResponse({ token: 'session-value-1', handle: 'h-1', role: 'admin' }, undefined, 200, 'POST', '/api/v1/access/grants'), false)
  assert.equal(families.isCapabilityOrGrantMintResponse({ template: grant }, undefined, 200, 'POST', '/api/v1/auth/session'), false)
  assert.equal(families.isCapabilityOrGrantMintResponse({ template: grant }, undefined, 200, 'PATCH', '/api/v1/access/role-templates/rt-2'), false)
  assert.equal(families.isJobOrHandleStub({ template: grant }, undefined, 201, 'POST', '/api/v1/access/role-templates'), true, 'stub detector routes through the effect classifier')
  const mint = { json: { template: grant }, status: 201, method: 'POST', route: '/api/v1/access/role-templates' }
  const rb = { json: { id: 'rt-2', scopes: ['records:read'], tenantId: 'org-b' }, status: 200, method: 'GET', route: '/api/v1/access/role-templates/rt-2' }
  assert.equal(families.isCapabilityMintReadback(rb, [mint]), true)
  assert.equal(families.isCapabilityMintReadback(mint, [mint]), false)
  // The allowlisted grant shape is the conservative context-free subset of capability_mint_only.
  for (const json of [{ template: grant }, { ok: true, items: [grant] }, { data: { automation: { id: 'a-1', roleTemplate: 'org:admin', autoRelease: true } } }]) {
    const res = classifyTerminalEffect({ json, status: 200, method: 'GET', route: '/api/v1/access/role-templates' })
    assert.equal(res.signals.allowlistedGrantShape, families.isCapabilityOrGrantMintResponse(json, undefined, 200, 'GET', '/api/v1/access/role-templates'))
    assert.equal(res.kind, 'capability_mint_only')
  }
})
