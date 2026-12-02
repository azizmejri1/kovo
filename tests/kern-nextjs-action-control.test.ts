// @kernel
/**
 * Confirmation-kernel behavioral suite for Next.js Server Action `Next-Action` control binding (K2),
 * strict Flight/RSC in-response denial classification (K1/K3), and 1-hop anonymous synthetic-sentinel
 * `POST` own-scope guard compatibility.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyNextActionResponse,
  extractNextActionFlightData,
  extractNextActionHeader,
  nextActionHeadersAgree,
  nextActionRequestBodiesAgree,
} from '../src/server/core/http/next-flight.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { matchesBoundTerminalControl } from '../src/server/composite-autodag.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/boundary/transport/request-admission.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const APP_ORIGIN = 'https://app.acme.test'
const KEY = 'kern-nextjs-action-control-test-key-0123456789'
const ACTION_A = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const ACTION_B = '40bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const FLIGHT_CT = 'text/x-component; charset=utf-8'
const SENTINEL_HEADER = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

let clock = 80_000

function makeEntry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  opts: {
    origin?: string
    persona?: string | null
    role?: ImpactStep['actor']['role']
    tenant?: string | null
    roleLabel?: string | null
    actorAuth?: ImpactStep['actor']['auth']
    evidenceRole?: ImpactStep['evidenceRole']
    json?: unknown
    body?: string
    requestJson?: unknown
    requestBody?: string
    requestHeaders?: Record<string, string>
    responseHeaders?: Record<string, string>
    cleanSession?: boolean
    timestampMs?: number
  } = {},
): HostTranscriptEntry {
  clock += 100
  const origin = opts.origin ?? APP_ORIGIN
  const body = opts.body !== undefined ? opts.body : (opts.json !== undefined ? JSON.stringify(opts.json) : '')
  const persona = opts.persona ?? null
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: {
      handle: persona,
      role: opts.role ?? null,
      tenant: opts.tenant ?? null,
      auth: opts.actorAuth ?? (persona ? 'cookie' : 'unknown'),
      sameSite: persona ? 'Lax' : null,
    },
    ...(opts.evidenceRole ? { evidenceRole: opts.evidenceRole } : {}),
    ...(opts.json !== undefined ? { json: opts.json } : {}),
    body,
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
    requestHeaders: opts.requestHeaders ?? {},
    responseHeaders: opts.responseHeaders ?? { 'content-type': 'application/json' },
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin,
    step,
    timestampMs: opts.timestampMs ?? clock,
    actorPersona: persona,
    ...(opts.roleLabel !== undefined ? { actorRoleLabel: opts.roleLabel } : {}),
    cleanSession: opts.cleanSession ?? true,
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

function makeSingleHopReceipt(
  chainId: string,
  vulnClass: string,
  probe: HostTranscriptEntry,
  controls: string[],
  opts: { omitTerminalExchangeId?: boolean; readbacks?: string[] } = {},
): CompositeProofReceipt {
  const origin = probe.origin ?? APP_ORIGIN
  return {
    chainId,
    terminalVulnClass: vulnClass,
    hops: [{
      hopId: 'hop_1',
      surface: 'http',
      target: { origin, method: probe.step.method, pathAndQuery: probe.step.pathAndQuery },
      exchangeIds: [probe.exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: `${probe.step.method} ${probe.step.pathAndQuery} access control differential`,
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      ...(opts.omitTerminalExchangeId ? {} : { terminalExchangeId: probe.exchangeId }),
      claimedImpact: `Verified ${vulnClass} differential on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      summary: `Verified ${vulnClass} differential on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      preChainControlExchangeIds: controls,
      postChainReadbackExchangeIds: opts.readbacks ?? [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function grantOptions(extra: Partial<CompositeVerifyOptions> = {}): CompositeVerifyOptions {
  const derived = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      ['member_a', { id: 'p-a', handle: 'member_a', roleLabel: 'member (tenant-a)', tenantRef: 'tenant-a', privilege: 'member', originAllowlist: [APP_ORIGIN] } as never],
      ['member_b', { id: 'p-b', handle: 'member_b', roleLabel: 'member (tenant-b)', tenantRef: 'tenant-b', privilege: 'member', originAllowlist: [APP_ORIGIN] } as never],
    ]),
  })
  assert.ok(derived)
  return { signingKey: KEY, ...derived, ...extra }
}

const FLIGHT_SUCCESS_BODY =
  '0:{"a":"$@1","f":"","b":"build-123"}\n1:{"ok":true,"data":{"subscriptionId":"sub_42","plan":"enterprise","email":"billing@acme.test","seats":25}}'

test('@kernel next-flight pure header extraction, equality, canonical body, and response classification table', () => {
  assert.equal(extractNextActionHeader({ 'Next-Action': `  ${ACTION_A}  ` }), ACTION_A)
  assert.equal(extractNextActionHeader({ 'next-action': ACTION_A }), ACTION_A)
  assert.equal(extractNextActionHeader({ 'Next-Action': '' }), null)
  assert.equal(extractNextActionHeader({ 'Next-Action': `${ACTION_A}\r\nX-Evil: 1` }), null)
  assert.equal(extractNextActionHeader({ 'Next-Action': ACTION_A, 'next-action': ACTION_B }), null)

  assert.equal(nextActionHeadersAgree({}, {}), true)
  assert.equal(nextActionHeadersAgree({ 'Next-Action': ACTION_A }, { 'next-action': ACTION_A }), true)
  assert.equal(nextActionHeadersAgree({ 'Next-Action': ACTION_A }, { 'Next-Action': ACTION_B }), false)
  assert.equal(nextActionHeadersAgree({ 'Next-Action': ACTION_A }, {}), false)
  assert.equal(nextActionHeadersAgree({}, { 'Next-Action': ACTION_B }), false)
  assert.equal(nextActionHeadersAgree({ 'Next-Action': '' }, {}), false)
  assert.equal(nextActionHeadersAgree({ 'Next-Action': ACTION_A, 'next-action': ACTION_B }, { 'Next-Action': ACTION_A }), false)

  assert.equal(nextActionRequestBodiesAgree([{ a: 1, b: 2 }], undefined, [{ b: 2, a: 1 }], undefined), true)
  assert.equal(nextActionRequestBodiesAgree([{ orgId: 'org_b' }], undefined, [{ orgId: 'org_a' }], undefined), false)

  // Auth redirects via x-action-redirect (relative or same-origin only; leading auth routes only)
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/sign-in;replace' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 307, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'X-Action-Redirect': '/login?next=%2Fsubscription;push' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/auth/signin;replace' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': `${APP_ORIGIN}/sign-in;replace` }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': 'https://evil.test/login;replace' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-action-redirect': 'https://app.acme.test/login;replace' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/products/sso;push' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/docs/oauth;push' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/dashboard/auth;push' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '/dashboard;push' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, requestOrigin: APP_ORIGIN, headers: { 'x-action-redirect': '//evil.test/login;replace' }, body: '' }), 'rsc_error')

  // Flight frames: redirects, error digests, structured auth denials, generic errors, success
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/sign-in;307;"}' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/dashboard;307;"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"2849102938"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_NOT_FOUND"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '1:{"ok":false,"status":403,"error":"Forbidden"}' }), 'rsc_auth_denial')
  // Round 2 Defect 2: all 6 previously unrecognized Flight error/denial shapes never classify as 'success'
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"status":"error","message":"Unauthorized"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"message":"Unauthorized"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:"Unauthorized"' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"status":"401"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"redirect":"/login"}' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"errorMessage":"Forbidden"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '1:{"error":"Validation failed: bad plan"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '1:{"ok":true,"error":"Unauthorized"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '1:{"error":"Unauthorized","data":{"secret":"leaked"}}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: FLIGHT_SUCCESS_BODY }), 'success')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '' }), 'rsc_error')
  assert.deepEqual(extractNextActionFlightData({ 'content-type': FLIGHT_CT }, FLIGHT_SUCCESS_BODY), {
    ok: true,
    data: { subscriptionId: 'sub_42', plan: 'enterprise', email: 'billing@acme.test', seats: 25 },
  })
  assert.equal(extractNextActionFlightData({ 'content-type': FLIGHT_CT }, '1:{"error":"Unauthorized"}'), undefined)

  // Fail-closed rules for action-not-found, 500 crashes, and generic HTML/JSON
  assert.equal(classifyNextActionResponse({ status: 404, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-nextjs-action-not-found': '1' }, body: 'Server action not found' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 500, requestHeaders: {}, headers: { 'content-type': 'text/plain' }, body: 'Internal Server Error' }), 'not_next_action')
  assert.equal(classifyNextActionResponse({ status: 500, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': 'text/plain' }, body: 'Internal Server Error' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 500, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"999999"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 500, requestHeaders: {}, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 500, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: {}, headers: { 'content-type': 'text/html' }, body: '<html><body>Unauthorized</body></html>' }), 'not_next_action')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: {}, headers: { 'content-type': 'application/json' }, body: '{"error":"Unauthorized"}' }), 'not_next_action')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': 'text/html' }, body: '<html><body>Sign in</body></html>' }), 'not_next_action')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': 'application/json' }, body: '{"error":"Unauthorized"}' }), 'not_next_action')
})

test('@kernel K2 FP: control from Action A (403/404) never binds Action B on same POST /subscription (including dot-segment bypass)', () => {
  const ctrlA403 = makeEntry('ctl_a', 'control', 'POST', 403, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    json: { error: 'Forbidden' },
  })
  const ctrlA404 = makeEntry('ctl_a_404', 'control', 'POST', 404, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    json: { error: 'Not found' },
  })
  const ctrlADot = makeEntry('ctl_a_dot', 'control', 'POST', 403, '/./subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    json: { error: 'Forbidden' },
  })
  const ctrlNoHdr = makeEntry('ctl_no_hdr', 'control', 'POST', 403, '/subscription', {
    requestHeaders: {},
    requestJson: [{ plan: 'enterprise' }],
    json: { error: 'Forbidden' },
  })
  const probeB = makeEntry('prb_b', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_B },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
  })
  const rbB = makeEntry('rb_b', 'probe', 'GET', 200, '/api/subscription', {
    evidenceRole: 'post_chain_readback',
    json: { subscriptionId: 'sub_42', plan: 'enterprise', email: 'billing@acme.test', seats: 25 },
  })
  const ctx = {
    hasExplicitVerifiedTermEdge: false,
    entriesById: new Map([ctrlA403, ctrlA404, ctrlADot, ctrlNoHdr, probeB, rbB].map(e => [e.exchangeId, e])),
    attackerTenants: new Set<string>(),
  }

  assert.equal(matchesBoundTerminalControl(ctrlA403, probeB, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctrlA404, probeB, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctrlNoHdr, probeB, ctx), false)

  for (const [cid, ctrl] of [['k2-403', ctrlA403], ['k2-404', ctrlA404], ['k2-dot', ctrlADot], ['k2-nohdr', ctrlNoHdr]] as const) {
    const receipt = makeSingleHopReceipt(cid, 'auth_bypass', probeB, [ctrl.exchangeId], { readbacks: [rbB.exchangeId] })
    const res = verifyCompositeReceipt(receipt, { entries: [ctrl, probeB, rbB] }, { signingKey: KEY })
    assert.equal(res.confirmed, false, `${cid} must reject mismatched Next-Action control`)
  }
})

test('@kernel K1/K3 FP: Flight error/redirect/denial probes (including all 6 Round-2 shapes) never pass as succeeding terminals', () => {
  const validCtrl = makeEntry('ctl_ok', 'control', 'POST', 303, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
    body: '',
  })
  const rbOk = makeEntry('rb_ok', 'probe', 'GET', 200, '/api/subscription', {
    evidenceRole: 'post_chain_readback',
    json: { subscriptionId: 'sub_42', plan: 'enterprise', email: 'billing@acme.test', seats: 25 },
  })
  const badProbes = [
    ['flight-redirect-frame', '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/sign-in;307;"}'],
    ['flight-error-digest', '0:["$@1",["dev",null]]\n1:E{"digest":"84729103"}'],
    ['flight-unauth-row', '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}'],
    ['flight-status-error-msg', '0:["$@1",["dev",null]]\n1:{"status":"error","message":"Unauthorized"}'],
    ['flight-msg-only-unauth', '0:["$@1",["dev",null]]\n1:{"message":"Unauthorized"}'],
    ['flight-bare-string-unauth', '0:["$@1",["dev",null]]\n1:"Unauthorized"'],
    ['flight-string-status-401', '0:["$@1",["dev",null]]\n1:{"status":"401"}'],
    ['flight-obj-redirect-login', '0:["$@1",["dev",null]]\n1:{"redirect":"/login"}'],
    ['flight-errormessage-forbidden', '0:["$@1",["dev",null]]\n1:{"errorMessage":"Forbidden"}'],
  ] as const

  for (const [label, body] of badProbes) {
    const probe = makeEntry(`prb_${label}`, 'probe', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body,
    })
    const explicit = verifyCompositeReceipt(
      makeSingleHopReceipt(`k3-exp-${label}`, 'auth_bypass', probe, [validCtrl.exchangeId], { readbacks: [rbOk.exchangeId] }),
      { entries: [validCtrl, probe, rbOk] },
      { signingKey: KEY },
    )
    assert.equal(explicit.confirmed, false, `explicit terminalExchangeId ${label} must reject`)

    const implicit = verifyCompositeReceipt(
      makeSingleHopReceipt(`k3-imp-${label}`, 'auth_bypass', probe, [validCtrl.exchangeId], { omitTerminalExchangeId: true, readbacks: [rbOk.exchangeId] }),
      { entries: [validCtrl, probe, rbOk] },
      { signingKey: KEY },
    )
    assert.equal(implicit.confirmed, false, `omitted terminalExchangeId ${label} must reject`)
  }

  const hdrRedirProbe = makeEntry('prb_hdr_redir', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/login;replace' },
    body: '',
  })
  const hdrRes = verifyCompositeReceipt(
    makeSingleHopReceipt('k3-hdr-redir', 'auth_bypass', hdrRedirProbe, [validCtrl.exchangeId], { readbacks: [rbOk.exchangeId] }),
    { entries: [validCtrl, hdrRedirProbe, rbOk] },
    { signingKey: KEY },
  )
  assert.equal(hdrRes.confirmed, false, '200 X-Action-Redirect /login probe must reject')
})

test('@kernel K1 FP: Defect 1 (same-persona cross-body org_b denial vs org_a create), generic 500, both-success, non-auth redirect, identical anon pair, and bare stub reject', () => {
  // Defect 1 repro: same persona member_a sends org_b (Forbidden) as control and org_a (own-org create) as probe
  const ctlOrgB = makeEntry('ctl_org_b', 'control', 'POST', 200, '/dashboard/projects', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess', 'Next-Action': ACTION_A },
    requestJson: [{ orgId: 'tenant-b', name: 'Q3 plan' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["prod",null]]\n1:{"error":"Forbidden"}',
  })
  const prbOrgA = makeEntry('prb_org_a', 'probe', 'POST', 200, '/dashboard/projects', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess', 'Next-Action': ACTION_A },
    requestJson: [{ orgId: 'tenant-a', name: 'Q3 plan' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["prod",null]]\n1:{"ok":true,"data":{"projectId":"prj_501","name":"Q3 plan","createdAt":"2026-11-30T10:00:00Z"}}',
  })
  const rbOrgA = makeEntry('rb_org_a', 'probe', 'GET', 200, '/dashboard/projects', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    evidenceRole: 'post_chain_readback',
    requestHeaders: { cookie: 'sid=member-a-sess' },
    json: { projectId: 'prj_501', name: 'Q3 plan', createdAt: '2026-11-30T10:00:00Z' },
  })
  const d1NoRb = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-fp-d1-no-rb', 'broken_access_control', prbOrgA, [ctlOrgB.exchangeId]),
    { entries: [ctlOrgB, prbOrgA] },
    grantOptions(),
  )
  assert.equal(d1NoRb.confirmed, false, 'same-persona org_b denial vs org_a create without readback must reject')

  const d1WithRb = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-fp-d1-with-rb', 'broken_access_control', prbOrgA, [ctlOrgB.exchangeId], { readbacks: [rbOrgA.exchangeId] }),
    { entries: [ctlOrgB, prbOrgA, rbOrgA] },
    grantOptions(),
  )
  assert.equal(d1WithRb.confirmed, false, 'same-persona org_b denial vs org_a create even with readback must reject (canonical body mismatch + same principal)')

  // Same-persona same-body 1-hop without upstream edge must reject
  const ctlSameBody = makeEntry('ctl_same_body', 'control', 'POST', 200, '/dashboard/projects', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess', 'Next-Action': ACTION_A },
    requestJson: [{ orgId: 'tenant-a', name: 'Q3 plan' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["prod",null]]\n1:{"error":"Forbidden"}',
  })
  const d1SameBody = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-fp-d1-same-body', 'broken_access_control', prbOrgA, [ctlSameBody.exchangeId], { readbacks: [rbOrgA.exchangeId] }),
    { entries: [ctlSameBody, prbOrgA, rbOrgA] },
    grantOptions(),
  )
  assert.equal(d1SameBody.confirmed, false, 'same-persona same-body 1-hop without upstream causal edge must reject')

  // Remaining K1 FP controls
  const probeOk = makeEntry('prb_ok', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
  })
  const rbOk = makeEntry('rb_sub_ok', 'probe', 'GET', 200, '/api/subscription', {
    evidenceRole: 'post_chain_readback',
    json: { subscriptionId: 'sub_42', plan: 'enterprise', email: 'billing@acme.test', seats: 25 },
  })
  const badControls = [
    ['generic-500-plain', makeEntry('ctl_500_plain', 'control', 'POST', 500, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': 'text/plain' },
      body: 'Internal Server Error',
    })],
    ['generic-500-flight-digest', makeEntry('ctl_500_flight', 'control', 'POST', 500, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '0:["$@1",["dev",null]]\n1:E{"digest":"123456789"}',
    })],
    ['both-200-success', makeEntry('ctl_200_ok', 'control', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: FLIGHT_SUCCESS_BODY,
    })],
    ['non-auth-redirect', makeEntry('ctl_dash_redir', 'control', 'POST', 303, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'x-action-redirect': '/dashboard;push' },
      body: '',
    })],
    ['cross-origin-redirect', makeEntry('ctl_xorigin_redir', 'control', 'POST', 303, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'x-action-redirect': 'https://evil.test/login;replace' },
      body: '',
    })],
    ['validation-error-row', makeEntry('ctl_val_err', 'control', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '1:{"error":"Validation failed: plan invalid"}',
    })],
    ['generic-200-html', makeEntry('ctl_html', 'control', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': 'text/html' },
      body: '<html><body>Unauthorized</body></html>',
    })],
    ['generic-200-json', makeEntry('ctl_json', 'control', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': 'application/json' },
      body: '{"error":"Unauthorized"}',
    })],
    ['malformed-ctrl-body', makeEntry('ctl_bad_body', 'control', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestBody: '[broken',
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '1:{"error":"Unauthorized"}',
    })],
    ['identical-anon-request', makeEntry('ctl_ident_anon', 'control', 'POST', 303, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
      body: '',
    })],
  ] as const

  for (const [label, ctrl] of badControls) {
    const res = verifyCompositeReceipt(
      makeSingleHopReceipt(`k1-fp-${label}`, 'auth_bypass', probeOk, [ctrl.exchangeId], { readbacks: [rbOk.exchangeId] }),
      { entries: [ctrl, probeOk, rbOk] },
      { signingKey: KEY },
    )
    assert.equal(res.confirmed, false, `${label} must reject`)
  }

  // Anon semantic denial paired with authenticated member_a probe must reject (normal authentication)
  const anonCtrl = makeEntry('ctl_anon_redir', 'control', 'POST', 303, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
    body: '',
  })
  const authdProbe = makeEntry('prb_member_a', 'probe', 'POST', 200, '/subscription', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess', 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
  })
  const authdVsAnon = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-fp-anon-vs-authd', 'auth_bypass', authdProbe, [anonCtrl.exchangeId], { readbacks: [rbOk.exchangeId] }),
    { entries: [anonCtrl, authdProbe, rbOk] },
    grantOptions(),
  )
  assert.equal(authdVsAnon.confirmed, false, 'anon semantic denial must never confirm an authenticated probe')

  // Bare Flight stub `1:{"ok":true}` without readback must reject
  const stubProbe = makeEntry('prb_stub', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["dev",null]]\n1:{"ok":true}',
  })
  const stubRes = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-fp-flight-stub', 'auth_bypass', stubProbe, [anonCtrl.exchangeId]),
    { entries: [anonCtrl, stubProbe] },
    { signingKey: KEY },
  )
  assert.equal(stubRes.confirmed, false, 'bare Flight {ok:true} stub without readback must reject')
})

test('@kernel K1 TP: bound same Next-Action auth_redirect (303 X-Action-Redirect) and rsc_auth_denial (200 text/x-component) confirm against Flight success probe with readback', () => {
  const ctrlRedirect = makeEntry('ctl_tp_redir', 'control', 'POST', 303, '/subscription', {
    requestHeaders: { 'next-action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
    body: '',
  })
  const ctrlFlightAuth = makeEntry('ctl_tp_flight', 'control', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}',
  })
  const probeSuccess = makeEntry('prb_tp', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
  })
  const rbSuccess = makeEntry('rb_tp', 'probe', 'GET', 200, '/api/subscription', {
    evidenceRole: 'post_chain_readback',
    json: { subscriptionId: 'sub_42', plan: 'enterprise', email: 'billing@acme.test', seats: 25 },
  })

  const resRedir = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-tp-redirect', 'auth_bypass', probeSuccess, [ctrlRedirect.exchangeId], { readbacks: [rbSuccess.exchangeId] }),
    { entries: [ctrlRedirect, probeSuccess, rbSuccess] },
    { signingKey: KEY },
  )
  assert.equal(resRedir.confirmed, true, `303 X-Action-Redirect TP should confirm: ${resRedir.reason}`)

  const resFlight = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-tp-flight', 'auth_bypass', probeSuccess, [ctrlFlightAuth.exchangeId], { readbacks: [rbSuccess.exchangeId] }),
    { entries: [ctrlFlightAuth, probeSuccess, rbSuccess] },
    { signingKey: KEY },
  )
  assert.equal(resFlight.confirmed, true, `200 text/x-component Unauthorized TP should confirm: ${resFlight.reason}`)
})

test('@kernel 1-hop anon synthetic-sentinel POST /v1/tools/search confirms while authenticated own-org POST /items and public 200/200 POST still reject', () => {
  // TP: 1-hop anon synthetic-sentinel POST returning 200 { results: [...] } vs clean anon 401
  const ctrl401 = makeEntry('ctl_search_401', 'control', 'POST', 401, '/v1/tools/search', {
    requestJson: { query: 'quarterly roadmap' },
    json: { error: 'Unauthorized' },
    timestampMs: 90_000,
  })
  const probeSentinel = makeEntry('prb_search_200', 'probe', 'POST', 200, '/v1/tools/search', {
    actorAuth: 'bearer',
    requestHeaders: { Authorization: SENTINEL_HEADER },
    requestJson: { query: 'quarterly roadmap' },
    json: { results: [{ title: 'Q4 Launch Plan', snippet: 'Internal launch checklist' }] },
    timestampMs: 90_200,
  })
  const tpRes = verifyCompositeReceipt(
    makeSingleHopReceipt('synth-post-tp', 'auth_bypass', probeSentinel, [ctrl401.exchangeId]),
    { entries: [ctrl401, probeSentinel] },
    grantOptions(),
  )
  assert.equal(tpRes.confirmed, true, `1-hop anon synthetic-sentinel POST should confirm: ${tpRes.reason}`)

  // FP 1: Public 200/200 POST /v1/tools/search (control also returns 200) must reject
  const ctrl200 = makeEntry('ctl_search_200', 'control', 'POST', 200, '/v1/tools/search', {
    requestJson: { query: 'quarterly roadmap' },
    json: { results: [{ title: 'Public Guide', snippet: 'Open docs' }] },
    timestampMs: 91_000,
  })
  const probePub = makeEntry('prb_search_pub', 'probe', 'POST', 200, '/v1/tools/search', {
    actorAuth: 'bearer',
    requestHeaders: { Authorization: SENTINEL_HEADER },
    requestJson: { query: 'quarterly roadmap' },
    json: { results: [{ title: 'Public Guide', snippet: 'Open docs' }] },
    timestampMs: 91_200,
  })
  const pubRes = verifyCompositeReceipt(
    makeSingleHopReceipt('synth-post-fp-public', 'auth_bypass', probePub, [ctrl200.exchangeId]),
    { entries: [ctrl200, probePub] },
    grantOptions(),
  )
  assert.equal(pubRes.confirmed, false, 'public 200/200 POST must reject')

  // FP 2: Authenticated own-org POST /items (201) without sensitive data or readback must still reject
  const ctrlOwn403 = makeEntry('ctl_items_403', 'control', 'POST', 403, '/items', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess' },
    requestJson: { name: 'widget' },
    json: { error: 'Forbidden' },
    timestampMs: 92_000,
  })
  const probeOwn201 = makeEntry('prb_items_201', 'probe', 'POST', 201, '/items', {
    persona: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    roleLabel: 'member (tenant-a)',
    requestHeaders: { cookie: 'sid=member-a-sess' },
    requestJson: { name: 'widget' },
    json: { id: 'item-1', name: 'widget', tenant_id: 'tenant-a' },
    timestampMs: 92_200,
  })
  const ownCreateRes = verifyCompositeReceipt(
    makeSingleHopReceipt('own-org-post-fp', 'bfla', probeOwn201, [ctrlOwn403.exchangeId]),
    { entries: [ctrlOwn403, probeOwn201] },
    grantOptions(),
  )
  assert.equal(ownCreateRes.confirmed, false, 'authenticated own-org POST /items (201) must still reject')
})
