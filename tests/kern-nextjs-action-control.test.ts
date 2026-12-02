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

test('@kernel next-flight pure header extraction, equality, and response classification table', () => {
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

  // Auth redirects via x-action-redirect
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-action-redirect': '/sign-in;replace' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 307, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'X-Action-Redirect': '/login?next=%2Fsubscription;push' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-action-redirect': '/auth/signin;replace' }, body: '' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-action-redirect': '/dashboard;push' }, body: '' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 303, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'x-action-redirect': '//evil.test/login;replace' }, body: '' }), 'rsc_error')

  // Flight frames: redirects, error digests, structured auth denials, generic errors, success
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/sign-in;307;"}' }), 'auth_redirect')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/dashboard;307;"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"2849102938"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_NOT_FOUND"}' }), 'rsc_error')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}' }), 'rsc_auth_denial')
  assert.equal(classifyNextActionResponse({ status: 200, requestHeaders: { 'Next-Action': ACTION_A }, headers: { 'content-type': FLIGHT_CT }, body: '1:{"ok":false,"status":403,"error":"Forbidden"}' }), 'rsc_auth_denial')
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
  const ctx = {
    hasExplicitVerifiedTermEdge: false,
    entriesById: new Map([ctrlA403, ctrlA404, ctrlADot, ctrlNoHdr, probeB].map(e => [e.exchangeId, e])),
    attackerTenants: new Set<string>(),
  }

  assert.equal(matchesBoundTerminalControl(ctrlA403, probeB, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctrlA404, probeB, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctrlNoHdr, probeB, ctx), false)

  for (const [cid, ctrl] of [['k2-403', ctrlA403], ['k2-404', ctrlA404], ['k2-dot', ctrlADot], ['k2-nohdr', ctrlNoHdr]] as const) {
    const receipt = makeSingleHopReceipt(cid, 'auth_bypass', probeB, [ctrl.exchangeId])
    const res = verifyCompositeReceipt(receipt, { entries: [ctrl, probeB] }, { signingKey: KEY })
    assert.equal(res.confirmed, false, `${cid} must reject mismatched Next-Action control`)
  }
})

test('@kernel K1/K3 FP: Flight error/redirect/denial probes never pass as succeeding terminals', () => {
  const validCtrl = makeEntry('ctl_ok', 'control', 'POST', 303, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
    body: '',
  })
  const badProbes = [
    ['flight-redirect-frame', makeEntry('prb_redir', 'probe', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '0:["$@1",["dev",null]]\n1:E{"digest":"NEXT_REDIRECT;replace;/sign-in;307;"}',
    })],
    ['flight-error-digest', makeEntry('prb_err', 'probe', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '0:["$@1",["dev",null]]\n1:E{"digest":"84729103"}',
    })],
    ['flight-unauth-row', makeEntry('prb_unauth', 'probe', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'content-type': FLIGHT_CT },
      body: '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}',
    })],
    ['header-action-redirect', makeEntry('prb_hdr_redir', 'probe', 'POST', 200, '/subscription', {
      requestHeaders: { 'Next-Action': ACTION_A },
      requestJson: [{ plan: 'enterprise' }],
      responseHeaders: { 'x-action-redirect': '/login;replace' },
      body: '',
    })],
  ] as const

  for (const [label, probe] of badProbes) {
    const explicit = verifyCompositeReceipt(
      makeSingleHopReceipt(`k3-exp-${label}`, 'auth_bypass', probe, [validCtrl.exchangeId]),
      { entries: [validCtrl, probe] },
      { signingKey: KEY },
    )
    assert.equal(explicit.confirmed, false, `explicit terminalExchangeId ${label} must reject`)

    const implicit = verifyCompositeReceipt(
      makeSingleHopReceipt(`k3-imp-${label}`, 'auth_bypass', probe, [validCtrl.exchangeId], { omitTerminalExchangeId: true }),
      { entries: [validCtrl, probe] },
      { signingKey: KEY },
    )
    assert.equal(implicit.confirmed, false, `omitted terminalExchangeId ${label} must reject`)
  }
})

test('@kernel K1 FP: generic 500 crash, both-success, non-auth redirect, validation error, HTML fallback, malformed body, and anon-vs-authd controls reject', () => {
  const probeOk = makeEntry('prb_ok', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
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
  ] as const

  for (const [label, ctrl] of badControls) {
    const res = verifyCompositeReceipt(
      makeSingleHopReceipt(`k1-fp-${label}`, 'auth_bypass', probeOk, [ctrl.exchangeId]),
      { entries: [ctrl, probeOk] },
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
    makeSingleHopReceipt('k1-fp-anon-vs-authd', 'auth_bypass', authdProbe, [anonCtrl.exchangeId]),
    { entries: [anonCtrl, authdProbe] },
    grantOptions(),
  )
  assert.equal(authdVsAnon.confirmed, false, 'anon semantic denial must never confirm an authenticated probe')

  // Bare Flight stub `1:{"ok":true}` without substantive data or readback must reject
  const stubProbe = makeEntry('prb_stub', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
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

test('@kernel K1 TP: bound same Next-Action auth_redirect (303 X-Action-Redirect) and rsc_auth_denial (200 text/x-component) confirm against Flight success probe', () => {
  const probeSuccess = makeEntry('prb_tp', 'probe', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A, 'x-forwarded-for': '127.0.0.1' },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: FLIGHT_SUCCESS_BODY,
  })

  const ctrlRedirect = makeEntry('ctl_tp_redir', 'control', 'POST', 303, '/subscription', {
    requestHeaders: { 'next-action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'x-action-redirect': '/sign-in;replace' },
    body: '',
  })
  const resRedir = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-tp-redirect', 'auth_bypass', probeSuccess, [ctrlRedirect.exchangeId]),
    { entries: [ctrlRedirect, probeSuccess] },
    { signingKey: KEY },
  )
  assert.equal(resRedir.confirmed, true, `303 X-Action-Redirect TP should confirm: ${resRedir.reason}`)

  const ctrlFlightAuth = makeEntry('ctl_tp_flight', 'control', 'POST', 200, '/subscription', {
    requestHeaders: { 'Next-Action': ACTION_A },
    requestJson: [{ plan: 'enterprise' }],
    responseHeaders: { 'content-type': FLIGHT_CT },
    body: '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}',
  })
  const resFlight = verifyCompositeReceipt(
    makeSingleHopReceipt('k1-tp-flight', 'auth_bypass', probeSuccess, [ctrlFlightAuth.exchangeId]),
    { entries: [ctrlFlightAuth, probeSuccess] },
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
