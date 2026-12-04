// @kernel @fixes KERN-SYNTHETIC-SENTINEL
/**
 * Confirmation-kernel behavioral suite: exact fixed low-entropy synthetic probe sentinel
 * (`Authorization: Bearer kovo-invalid-probe`) for bound 1-hop `anon` header-presence-only
 * `requireAuth` differential proofs.
 *
 * Verifies:
 *   - Drift parity between `KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL` and
 *     `SYNTHETIC_INVALID_BEARER_SENTINEL` (`request-admission.ts`);
 *   - TP confirmation for bound 1-hop `anon` 401/403 (no auth) -> 200/201 (`Authorization: Bearer kovo-invalid-probe`)
 *     on both persona-allowlisted and unscoped origins, including broker-realistic `wireCredentialProvenance`
 *     (`authenticated: true, source: 'caller_self_minted'`) and `HostFactLog` (`step.actor.auth = 'bearer'`);
 *   - Fail-closed rejection of EVERY adversarial bypass attempt: non-sentinel Authorization values,
 *     duplicate case-variant Authorization keys, CRLF / extra token smuggling, Cookie/X-Api-Key/X-Auth-Token/
 *     query/body credentials, non-401/403 or sentinel-bearing controls, `grantSecretPrefixes` collisions
 *     (including case variants), freshness/timestamp/intervening-mutation violations, mixed-persona 1-hop
 *     smuggling, multi-hop sentinel roots, and cross-tenant/non-auth contract laundering.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  isSyntheticInvalidBearerHeader,
} from '../src/server/boundary/transport/request-admission.ts'
import type { WireCredentialProvenance } from '../src/server/boundary/transport/broker.ts'
import { isSyntheticProbeSentinelValue } from '../src/server/redact.ts'
import { isSyntheticInvalidProbeAuthorization } from '../src/server/engine/broker-policy.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
  isCredentiallessEntry,
  isSyntheticProbeSentinelHeader,
  isSyntheticSentinelCredentiallessEntry,
} from '../src/server/kernel/invariants/credential-provenance.ts'
import { sha256Hex } from '../src/server/kernel/invariants/crypto-forgery.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import '../src/server/terminal-oracle-registry.ts'

const PORTAL_ORIGIN = 'https://portal.acme.test'
const UPLOAD_ORIGIN = 'https://upload.acme.test'
const KEY = 'kern-synthetic-sentinel-test-key-0123456789abcdef'
const SENTINEL_HEADER = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

let clock = 50_000

function sentinelWireProvenance(overrides: Partial<WireCredentialProvenance> = {}): WireCredentialProvenance {
  return {
    authenticated: true,
    source: 'caller_self_minted',
    sources: ['caller_self_minted'],
    personaHandle: null,
    session: null,
    headerNames: ['authorization'],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: [],
    callerAuthHeaderNames: ['authorization'],
    authMutated: false,
    ...overrides,
  }
}

function anonEntry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  opts: {
    origin?: string
    json?: unknown
    body?: string
    requestHeaders?: Record<string, string>
    responseHeaders?: Record<string, string>
    requestJson?: unknown
    requestBody?: string
    cleanSession?: boolean
    timestampMs?: number
    actorAuth?: ImpactStep['actor']['auth']
    wireCredentialProvenance?: WireCredentialProvenance
  } = {},
): HostTranscriptEntry {
  clock += 100
  const origin = opts.origin ?? PORTAL_ORIGIN
  const body = opts.body !== undefined ? opts.body : (opts.json !== undefined ? JSON.stringify(opts.json) : '')
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: { handle: null, role: null, tenant: null, auth: opts.actorAuth ?? 'unknown', sameSite: null },
    ...(opts.json !== undefined ? { json: opts.json } : {}),
    body,
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
    requestHeaders: opts.requestHeaders ?? {},
    responseHeaders: { 'content-type': 'application/json', ...(opts.responseHeaders ?? {}) },
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin,
    step,
    timestampMs: opts.timestampMs ?? clock,
    actorPersona: null,
    cleanSession: opts.cleanSession ?? true,
    ...(opts.wireCredentialProvenance ? { wireCredentialProvenance: opts.wireCredentialProvenance } : {}),
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

function personaEntry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  persona: string,
  opts: { origin?: string; timestampMs?: number; requestJson?: unknown; json?: unknown } = {},
): HostTranscriptEntry {
  clock += 100
  const origin = opts.origin ?? PORTAL_ORIGIN
  const json = opts.json ?? { ok: true }
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: { handle: persona, role: 'member', tenant: 'tenant-a', auth: 'cookie', sameSite: 'Lax' },
    json,
    body: JSON.stringify(json),
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    requestHeaders: { cookie: `sid=${persona}-session` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin,
    step,
    timestampMs: opts.timestampMs ?? clock,
    actorPersona: persona,
    actorRoleLabel: 'member (tenant-a)',
    cleanSession: true,
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

function singleHopReceipt(
  chainId: string,
  vulnClass: string,
  probe: HostTranscriptEntry,
  opts: {
    controls?: string[]
    readbacks?: string[]
    extraHopExchangeIds?: string[]
    origin?: string
  } = {},
): CompositeProofReceipt {
  const origin = opts.origin ?? probe.origin ?? PORTAL_ORIGIN
  return {
    chainId,
    terminalVulnClass: vulnClass,
    hops: [{
      hopId: 'step_1',
      surface: 'http',
      target: { origin, method: probe.step.method, pathAndQuery: probe.step.pathAndQuery },
      exchangeIds: [...(opts.extraHopExchangeIds ?? []), probe.exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: `${probe.step.method} ${probe.step.pathAndQuery} synthetic sentinel differential`,
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'step_1',
      terminalExchangeId: probe.exchangeId,
      claimedImpact: `Verified header-presence-only ${vulnClass} on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      summary: `Verified header-presence-only ${vulnClass} on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      preChainControlExchangeIds: opts.controls ?? [],
      postChainReadbackExchangeIds: opts.readbacks ?? [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function grantOptions(extra: Partial<CompositeVerifyOptions> = {}): CompositeVerifyOptions {
  const derived = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      ['user-a', { id: 'p-a', handle: 'user-a', roleLabel: 'member (tenant-a)', tenantRef: 'tenant-a', privilege: 'member', originAllowlist: [PORTAL_ORIGIN] } as never],
      ['user-b', { id: 'p-b', handle: 'user-b', roleLabel: 'member (tenant-b)', tenantRef: 'tenant-b', privilege: 'member', originAllowlist: [PORTAL_ORIGIN] } as never],
    ]),
  })
  assert.ok(derived)
  return { signingKey: KEY, ...derived, ...extra }
}

function verify(
  receipt: CompositeProofReceipt,
  entries: HostTranscriptEntry[],
  options: CompositeVerifyOptions = grantOptions(),
): CompositeReceiptVerification {
  return verifyCompositeReceipt(receipt, { entries }, options)
}

test('@kernel drift guard & strict predicate checks for synthetic probe sentinel', () => {
  assert.equal(KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL, SYNTHETIC_INVALID_BEARER_SENTINEL)
  assert.equal(KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL, 'kovo-invalid-probe')

  // L3: Shared accept/reject matrix verified identically across ALL FOUR sentinel regex layers:
  // kernel (`credential-provenance`), admission (`request-admission`), broker-policy, and redactor.
  const sharedAcceptValues = [
    'Bearer kovo-invalid-probe',
    'bearer kovo-invalid-probe',
    'BEARER KOVO-INVALID-PROBE',
    '  Bearer\tkovo-invalid-probe  ',
    'Bearer   kovo-invalid-probe',
  ] as const
  for (const val of sharedAcceptValues) {
    assert.equal(isSyntheticProbeSentinelHeader('Authorization', val), true, `kernel must accept ${JSON.stringify(val)}`)
    assert.equal(isSyntheticInvalidBearerHeader('Authorization', val), true, `request-admission must accept ${JSON.stringify(val)}`)
    assert.equal(isSyntheticInvalidProbeAuthorization(val), true, `broker-policy must accept ${JSON.stringify(val)}`)
    assert.equal(isSyntheticProbeSentinelValue(val), true, `redact must accept ${JSON.stringify(val)}`)
  }
  // Bare value without `Bearer ` is accepted ONLY by redactor (KV/JSON exemption) and rejected by all 3 Authorization header matchers.
  assert.equal(isSyntheticProbeSentinelValue('kovo-invalid-probe'), true)
  assert.equal(isSyntheticProbeSentinelHeader('Authorization', 'kovo-invalid-probe'), false)
  assert.equal(isSyntheticInvalidBearerHeader('Authorization', 'kovo-invalid-probe'), false)
  assert.equal(isSyntheticInvalidProbeAuthorization('kovo-invalid-probe'), false)

  const sharedRejectValues = [
    'Bearer\u00a0kovo-invalid-probe',
    'Bearer\nkovo-invalid-probe',
    'Bearer\rkovo-invalid-probe',
    'Bearer\u2028kovo-invalid-probe',
    'Bearer kovo-invalid-probe\n',
    'Bearer kovo-invalid-probe\r\nX-Injected: 1',
    'Bearer kovo-invalid-probe\u00a0',
    'Bearer real_jwt_token',
    'Bearer kovo-invalid-probe-extra',
    'Bearer kovo-invalid-probe_1',
    'Bearer kovo-invalid-probe extra',
    'Basic dXNlcjpwYXNz',
    'Basic kovo-invalid-probe',
    'Token kovo-invalid-probe',
    'Bearer [REDACTED]',
  ] as const
  for (const val of sharedRejectValues) {
    assert.equal(isSyntheticProbeSentinelHeader('Authorization', val), false, `kernel must reject ${JSON.stringify(val)}`)
    assert.equal(isSyntheticInvalidBearerHeader('Authorization', val), false, `request-admission must reject ${JSON.stringify(val)}`)
    assert.equal(isSyntheticInvalidProbeAuthorization(val), false, `broker-policy must reject ${JSON.stringify(val)}`)
    assert.equal(isSyntheticProbeSentinelValue(val), false, `redact must reject ${JSON.stringify(val)}`)
  }

  // Non-Authorization headers MUST return false in header matchers
  for (const [hdr, val] of [
    ['Proxy-Authorization', 'Bearer kovo-invalid-probe'],
    ['X-Authorization', 'Bearer kovo-invalid-probe'],
    ['X-Api-Key', 'kovo-invalid-probe'],
    ['Cookie', 'Authorization=Bearer kovo-invalid-probe'],
  ] as const) {
    assert.equal(isSyntheticProbeSentinelHeader(hdr, val), false, `${hdr}: ${JSON.stringify(val)} must not match sentinel`)
    assert.equal(isSyntheticInvalidBearerHeader(hdr, val), false, `admission ${hdr}: ${JSON.stringify(val)} must not match sentinel`)
  }
  assert.equal(isSyntheticProbeSentinelHeader('Authorization', null), false)

  // isCredentiallessEntry stays strictly false on sentinel; isSyntheticSentinelCredentiallessEntry accepts only clean anon sentinel
  const brokerStyleProbe = anonEntry('u-broker', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
  })
  assert.equal(isCredentiallessEntry(brokerStyleProbe), false, 'isCredentiallessEntry must remain strictly false when Authorization is present')
  assert.equal(isSyntheticSentinelCredentiallessEntry(brokerStyleProbe), true, 'broker-projected anon sentinel entry must satisfy isSyntheticSentinelCredentiallessEntry')

  // Clean unauthenticated wire provenance (`authenticated: false, source: 'none', sources: []`) still satisfies predicate
  const cleanUnauthWp = anonEntry('u-wp-clean-unauth', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { authorization: SENTINEL_HEADER },
    wireCredentialProvenance: sentinelWireProvenance({
      authenticated: false,
      source: 'none',
      sources: [],
      headerNames: [],
      callerAuthHeaderNames: [],
    }),
  })
  assert.equal(isSyntheticSentinelCredentiallessEntry(cleanUnauthWp), true, 'clean authenticated:false source:none wire provenance must be accepted')

  // Wire provenance carrying cookies, vault headers, personaHandle, ephemeral_observed, authMutated,
  // OR self-contradictory authenticated:false records (L1) MUST fail
  for (const [label, wp] of [
    ['persona_vault', sentinelWireProvenance({ source: 'persona_vault', sources: ['persona_vault'], personaHandle: 'user-a', vaultHeaderNames: ['authorization'] })],
    ['session_jar', sentinelWireProvenance({ source: 'session_jar', sources: ['session_jar'], cookieNames: ['sid'], jarCookieNames: ['sid'] })],
    ['ephemeral_observed', sentinelWireProvenance({ source: 'ephemeral_observed', sources: ['ephemeral_observed'] })],
    ['cookie_present', sentinelWireProvenance({ cookieNames: ['sid'] })],
    ['extra_wire_header', sentinelWireProvenance({ headerNames: ['authorization', 'x-api-key'] })],
    ['auth_mutated', sentinelWireProvenance({ authMutated: true })],
    ['session_bound', sentinelWireProvenance({ session: 'sess-1' })],
    ['l1_unauth_persona_vault_contradiction', sentinelWireProvenance({ authenticated: false, source: 'persona_vault', sources: ['persona_vault'], headerNames: ['x-api-key'], callerAuthHeaderNames: [] })],
    ['l1_unauth_source_only_persona_vault', sentinelWireProvenance({ authenticated: false, source: 'persona_vault', sources: [], headerNames: [], callerAuthHeaderNames: [] })],
    ['l1_unauth_extra_header_name', sentinelWireProvenance({ authenticated: false, source: 'none', sources: [], headerNames: ['x-api-key'], callerAuthHeaderNames: [] })],
    ['l1_unauth_extra_caller_header_name', sentinelWireProvenance({ authenticated: false, source: 'none', sources: [], headerNames: [], callerAuthHeaderNames: ['x-auth-token'] })],
  ] as const) {
    const bad = anonEntry(`u-wp-${label}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: { authorization: SENTINEL_HEADER },
      actorAuth: 'bearer',
      wireCredentialProvenance: wp,
    })
    assert.equal(isSyntheticSentinelCredentiallessEntry(bad), false, `wire provenance ${label} must be rejected`)
  }
})

test('@kernel TP: bound 1-hop anon 401/403 -> 200/201 synthetic sentinel differential confirms across allowlisted, unscoped, zero-persona, and HostFactLog flows', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  // 1) Allowlisted origin (PORTAL_ORIGIN where user-a/user-b exist): 401 (no auth) -> 200 (Bearer kovo-invalid-probe)
  const ctl1 = anonEntry('tp1-ctl', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const prb1 = anonEntry('tp1-prb', 'probe', 'GET', 200, '/api/admin/records', {
    origin: PORTAL_ORIGIN,
    requestHeaders: { Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: records,
  })
  const r1 = verify(singleHopReceipt('tp-sentinel-portal-401', 'auth_bypass', prb1, { controls: [ctl1.exchangeId] }), [ctl1, prb1], opts)
  assert.equal(r1.confirmed, true, `allowlisted-origin 401->200 sentinel bypass must confirm (${r1.reason})`)

  // 2) Case-insensitive exact match + 403 control on unscoped origin (UPLOAD_ORIGIN)
  const ctl2 = anonEntry('tp2-ctl', 'control', 'GET', 403, '/api/internal/audit', { origin: UPLOAD_ORIGIN, json: { error: 'forbidden' } })
  const prb2 = anonEntry('tp2-prb', 'probe', 'GET', 200, '/api/internal/audit', {
    origin: UPLOAD_ORIGIN,
    requestHeaders: { authorization: 'BEARER KOVO-INVALID-PROBE' },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: records,
  })
  const r2 = verify(singleHopReceipt('tp-sentinel-upload-403', 'broken_access_control', prb2, { origin: UPLOAD_ORIGIN, controls: [ctl2.exchangeId] }), [ctl2, prb2], opts)
  assert.equal(r2.confirmed, true, `unscoped-origin 403->200 case-insensitive sentinel bypass must confirm (${r2.reason})`)

  // 3) Mutating POST 401 -> 201 with canonical JSON body equality (reordered keys) + post-chain readback delta
  const pre3 = anonEntry('tp3-pre', 'control', 'GET', 200, '/api/admin/settings', { json: { allowPublic: false } })
  const ctl3 = anonEntry('tp3-ctl', 'control', 'POST', 401, '/api/admin/settings', {
    requestHeaders: { 'Content-Type': 'application/json' },
    requestJson: { b: 2, a: 1 },
    json: { error: 'missing bearer header' },
  })
  const prb3 = anonEntry('tp3-prb', 'probe', 'POST', 201, '/api/admin/settings', {
    requestHeaders: { 'content-type': 'application/json', Authorization: SENTINEL_HEADER },
    requestJson: { a: 1, b: 2 },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: { updated: true, allowPublic: true },
  })
  const post3 = anonEntry('tp3-post', 'control', 'GET', 200, '/api/admin/settings', { json: { allowPublic: true } })
  const r3 = verify(singleHopReceipt('tp-sentinel-post-201', 'auth_bypass', prb3, { controls: [ctl3.exchangeId], readbacks: [post3.exchangeId] }), [pre3, ctl3, prb3, post3], opts)
  assert.equal(r3.confirmed, true, `POST 401->201 sentinel bypass with readback must confirm (${r3.reason})`)

  // 4) Zero-persona scan (no attackerPersonas configured) STILL confirms when bound
  const ctl4 = anonEntry('tp4-ctl', 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
  const prb4 = anonEntry('tp4-prb', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: records,
  })
  const r4 = verify(singleHopReceipt('tp-sentinel-zero-persona', 'auth_bypass', prb4, { controls: [ctl4.exchangeId] }), [ctl4, prb4], { signingKey: KEY })
  assert.equal(r4.confirmed, true, `zero-persona bound 401->200 sentinel bypass must confirm (${r4.reason})`)

  // 5) Real HostFactLog projection (broker wireCredentialProvenance -> deriveCredentialPlacement -> ambientAuth='bearer')
  const factLog = new HostFactLog({ signingKey: KEY })
  factLog.recordExchange({
    exchangeId: 'hfl-ctl',
    arm: 'control',
    method: 'GET',
    origin: PORTAL_ORIGIN,
    pathAndQuery: '/api/admin/records',
    status: 401,
    actor: null,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ error: 'unauthorized' }),
    timestampMs: 70_000,
    cleanSession: true,
  })
  factLog.recordExchange({
    exchangeId: 'hfl-prb',
    arm: 'probe',
    method: 'GET',
    origin: PORTAL_ORIGIN,
    pathAndQuery: '/api/admin/records',
    status: 200,
    actor: null,
    requestHeaders: { authorization: SENTINEL_HEADER },
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(records),
    wireCredentialProvenance: sentinelWireProvenance(),
    timestampMs: 70_250,
    cleanSession: true,
  })
  const hostTranscript = factLog.toHostSignedTranscript()
  const hflProbe = hostTranscript.entries!.find(e => e.exchangeId === 'hfl-prb')!
  assert.equal(hflProbe.step.actor.auth, 'bearer', 'HostFactLog projects Authorization: Bearer sentinel as ambientAuth=bearer')
  const r5 = verifyCompositeReceipt(
    singleHopReceipt('tp-sentinel-hostfactlog', 'auth_bypass', hflProbe, { controls: ['hfl-ctl'] }),
    hostTranscript,
    opts,
  )
  assert.equal(r5.confirmed, true, `HostFactLog-projected sentinel bypass must confirm (${r5.reason})`)
})

test('@kernel FP Invariant 1: ANY non-sentinel Authorization value or duplicate Authorization key on anon MUST reject', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  const badAuthValues: Array<[string, Record<string, string>]> = [
    ['real-jwt', { Authorization: 'Bearer real_jwt_token' }],
    ['jwt-shape', { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLWEifQ.c2lnbmF0dXJl' }],
    ['suffix-dash', { Authorization: 'Bearer kovo-invalid-probe-extra' }],
    ['suffix-underscore', { Authorization: 'Bearer kovo-invalid-probe_1' }],
    ['second-token', { Authorization: 'Bearer kovo-invalid-probe extra' }],
    ['crlf-smuggle', { Authorization: 'Bearer kovo-invalid-probe\r\nX-Injected: 1' }],
    ['basic-b64', { Authorization: 'Basic dXNlcjpwYXNz' }],
    ['basic-sentinel', { Authorization: 'Basic kovo-invalid-probe' }],
    ['token-scheme', { Authorization: 'Token kovo-invalid-probe' }],
    ['bare-sentinel', { Authorization: 'kovo-invalid-probe' }],
    ['redacted-placeholder', { Authorization: 'Bearer [REDACTED]' }],
    ['duplicate-case-key', { authorization: SENTINEL_HEADER, Authorization: 'Bearer real_jwt_token' }],
    ['proxy-authorization', { 'Proxy-Authorization': SENTINEL_HEADER }],
    ['x-authorization', { 'X-Authorization': SENTINEL_HEADER }],
  ]

  for (const [tag, headers] of badAuthValues) {
    const ctl = anonEntry(`fp1-c-${tag}`, 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
    const prb = anonEntry(`fp1-p-${tag}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: headers,
      actorAuth: 'bearer',
      wireCredentialProvenance: sentinelWireProvenance(),
      json: records,
    })
    const res = verify(singleHopReceipt(`fp1-${tag}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `Invariant 1 (${tag}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `Invariant 1 (${tag}): ${res.reason}`)
  }
})

test('@kernel FP Invariant 2: Cookie, X-Api-Key, X-Auth-Token, X-Pin, query ?token=/?api_key=, or body credentials alongside sentinel MUST reject', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  const extraHeaderCases: Array<[string, Record<string, string>]> = [
    ['cookie', { Authorization: SENTINEL_HEADER, Cookie: 'session=abc123' }],
    ['x-api-key', { Authorization: SENTINEL_HEADER, 'X-Api-Key': 'sk-test-123' }],
    ['x-auth-token', { Authorization: SENTINEL_HEADER, 'X-Auth-Token': 'tok-123' }],
    ['x-pin', { Authorization: SENTINEL_HEADER, 'X-Pin': '482913' }],
    ['private-token', { Authorization: SENTINEL_HEADER, 'Private-Token': 'glpat-123' }],
    ['high-entropy-custom', { Authorization: SENTINEL_HEADER, 'X-Opaque': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123' }],
  ]
  for (const [tag, headers] of extraHeaderCases) {
    const ctl = anonEntry(`fp2-hc-${tag}`, 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
    const prb = anonEntry(`fp2-hp-${tag}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: headers,
      actorAuth: 'bearer',
      json: records,
    })
    const res = verify(singleHopReceipt(`fp2-h-${tag}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `Invariant 2 header (${tag}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `Invariant 2 header (${tag}): ${res.reason}`)
  }

  // Query string ?token= / ?api_key= (even if present on BOTH control and probe)
  for (const q of ['token=abc123456', 'api_key=key_998877', 'access_token=secret123'] as const) {
    const ctl = anonEntry(`fp2-qc-${q}`, 'control', 'GET', 401, `/api/admin/records?${q}`, { json: { error: 'unauthorized' } })
    const prb = anonEntry(`fp2-qp-${q}`, 'probe', 'GET', 200, `/api/admin/records?${q}`, {
      requestHeaders: { Authorization: SENTINEL_HEADER },
      actorAuth: 'bearer',
      json: records,
    })
    const res = verify(singleHopReceipt(`fp2-q-${q}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `Invariant 2 query (${q}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `Invariant 2 query (${q}): ${res.reason}`)
  }

  // Query credential on probe only
  const qCtl = anonEntry('fp2-qo-c', 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
  const qPrb = anonEntry('fp2-qo-p', 'probe', 'GET', 200, '/api/admin/records?token=abc123456', {
    requestHeaders: { Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    json: records,
  })
  assert.equal(verify(singleHopReceipt('fp2-qo', 'auth_bypass', qPrb, { controls: [qCtl.exchangeId] }), [qCtl, qPrb], opts).confirmed, false)

  // Request JSON / body credential alongside sentinel
  const bCtl = anonEntry('fp2-bc', 'control', 'POST', 401, '/api/admin/query', { requestJson: { q: 'all', pass: 'Password123!' }, json: { error: 'unauthorized' } })
  const bPrb = anonEntry('fp2-bp', 'probe', 'POST', 200, '/api/admin/query', {
    requestHeaders: { Authorization: SENTINEL_HEADER },
    requestJson: { q: 'all', pass: 'Password123!' },
    actorAuth: 'bearer',
    json: records,
  })
  const bRes = verify(singleHopReceipt('fp2-body', 'auth_bypass', bPrb, { controls: [bCtl.exchangeId] }), [bCtl, bPrb], opts)
  assert.equal(bRes.confirmed, false, 'Invariant 2 requestJson credential MUST reject')
  assert.equal(bRes.failedStage, 'attacker_provenance', bRes.reason)
})

test('@kernel FP Invariant 3: bad controls (200, 404, missing, control carrying sentinel, optional-auth inversion, throttled/WAF) MUST reject', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  // 1) Control returned 200
  const c200 = anonEntry('fp3-c200', 'control', 'GET', 200, '/api/admin/records', { json: records })
  const p200 = anonEntry('fp3-p200', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const r200 = verify(singleHopReceipt('fp3-200', 'auth_bypass', p200, { controls: [c200.exchangeId] }), [c200, p200], opts)
  assert.equal(r200.confirmed, false, 'control=200 must reject')
  assert.equal(r200.failedStage, 'attacker_provenance', r200.reason)

  // 2) Control missing (on both persona-allowlisted AND unscoped AND zero-persona origins)
  const pNoCtl = anonEntry('fp3-pno', 'probe', 'GET', 200, '/api/admin/records', { origin: UPLOAD_ORIGIN, requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  assert.equal(verify(singleHopReceipt('fp3-noctl-opts', 'auth_bypass', pNoCtl, { origin: UPLOAD_ORIGIN }), [pNoCtl], opts).confirmed, false, 'missing control (with grant opts) must reject')
  assert.equal(verify(singleHopReceipt('fp3-noctl-zero', 'auth_bypass', pNoCtl, { origin: UPLOAD_ORIGIN }), [pNoCtl], { signingKey: KEY }).confirmed, false, 'missing control (zero-persona) must reject')

  // 3) Control ALSO carried Authorization: Bearer kovo-invalid-probe (both alone AND with extra XFF on probe!)
  const cBoth = anonEntry('fp3-cboth', 'control', 'GET', 401, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: { error: 'unauthorized' } })
  const pBoth = anonEntry('fp3-pboth', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const rBoth = verify(singleHopReceipt('fp3-both', 'auth_bypass', pBoth, { controls: [cBoth.exchangeId] }), [cBoth, pBoth], opts)
  assert.equal(rBoth.confirmed, false, 'control carrying sentinel (identical) must reject')
  assert.equal(rBoth.failedStage, 'attacker_provenance', rBoth.reason)

  const pBothXff = anonEntry('fp3-pboth-xff', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER, 'X-Forwarded-For': '127.0.0.1' }, actorAuth: 'bearer', json: records })
  const rBothXff = verify(singleHopReceipt('fp3-both-xff', 'auth_bypass', pBothXff, { controls: [cBoth.exchangeId] }), [cBoth, pBothXff], opts)
  assert.equal(rBothXff.confirmed, false, 'control carrying sentinel + probe XFF must reject')
  assert.equal(rBothXff.failedStage, 'attacker_provenance', rBothXff.reason)
  assert.equal(verify(singleHopReceipt('fp3-both-zero', 'auth_bypass', pBothXff, { controls: [cBoth.exchangeId] }), [cBoth, pBothXff], { signingKey: KEY }).confirmed, false, 'control carrying sentinel must reject even with zero personas')

  // 4) Optional-auth inversion: control carried sentinel (401), probe dropped Authorization (200) + XFF
  const pDrop = anonEntry('fp3-pdrop', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: records })
  const rDrop = verify(singleHopReceipt('fp3-drop', 'auth_bypass', pDrop, { controls: [cBoth.exchangeId] }), [cBoth, pDrop], opts)
  assert.equal(rDrop.confirmed, false, 'optional-auth inversion (control has sentinel, probe omits it) must reject')
  assert.equal(rDrop.failedStage, 'attacker_provenance', rDrop.reason)

  // 5) Control returned 404
  const c404 = anonEntry('fp3-c404', 'control', 'GET', 404, '/api/admin/records', { json: { error: 'not found' } })
  const p404 = anonEntry('fp3-p404', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  assert.equal(verify(singleHopReceipt('fp3-404', 'auth_bypass', p404, { controls: [c404.exchangeId] }), [c404, p404], opts).confirmed, false, 'control=404 must reject')

  // 6) Throttled / WAF 403 control
  const cWaf = anonEntry('fp3-cwaf', 'control', 'GET', 403, '/api/admin/records', {
    responseHeaders: { 'retry-after': '60' },
    json: { error: 'rate limit exceeded' },
  })
  const pWaf = anonEntry('fp3-pwaf', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  assert.equal(verify(singleHopReceipt('fp3-waf', 'auth_bypass', pWaf, { controls: [cWaf.exchangeId] }), [cWaf, pWaf], opts).confirmed, false, 'throttled control must reject')
})

test('@kernel FP Invariant 4: grantSecretPrefixes, freshness (>5m), monotonic ts, intervening mutations, method/path/query/header asymmetry, and structural smuggling MUST reject', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  // 1) grantSecretPrefixes matches sentinel (including case evasion: uppercase header vs lowercase secret)
  const secretOpts = grantOptions({ grantSecretPrefixes: [sha256Hex(SYNTHETIC_INVALID_BEARER_SENTINEL).slice(0, 12)] })
  const gsCtl = anonEntry('fp4-gsc', 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
  const gsPrb = anonEntry('fp4-gsp', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { Authorization: 'BEARER KOVO-INVALID-PROBE' },
    actorAuth: 'bearer',
    json: records,
  })
  const rGs = verify(singleHopReceipt('fp4-gs', 'auth_bypass', gsPrb, { controls: [gsCtl.exchangeId] }), [gsCtl, gsPrb], secretOpts)
  assert.equal(rGs.confirmed, false, 'grantSecretPrefixes collision on sentinel (even uppercase) must reject')
  assert.equal(rGs.failedStage, 'attacker_provenance', rGs.reason)

  // 2) Stale control (> 5m)
  const staleCtl = anonEntry('fp4-sc', 'control', 'GET', 401, '/api/admin/records', { timestampMs: 100_000, json: { error: 'unauthorized' } })
  const stalePrb = anonEntry('fp4-sp', 'probe', 'GET', 200, '/api/admin/records', { timestampMs: 100_000 + 300_001, requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const rStale = verify(singleHopReceipt('fp4-stale', 'auth_bypass', stalePrb, { controls: [staleCtl.exchangeId] }), [staleCtl, stalePrb], opts)
  assert.equal(rStale.confirmed, false, 'stale control (>5m) must reject')
  assert.equal(rStale.failedStage, 'attacker_provenance', rStale.reason)

  // 3) Post-hoc control (control timestamp > probe timestamp)
  const latePrb = anonEntry('fp4-lp', 'probe', 'GET', 200, '/api/admin/records', { timestampMs: 200_000, requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const lateCtl = anonEntry('fp4-lc', 'control', 'GET', 401, '/api/admin/records', { timestampMs: 200_500, json: { error: 'unauthorized' } })
  const rLate = verify(singleHopReceipt('fp4-late', 'auth_bypass', latePrb, { controls: [lateCtl.exchangeId] }), [latePrb, lateCtl], opts)
  assert.equal(rLate.confirmed, false, 'post-hoc control must reject')
  assert.equal(rLate.failedStage, 'attacker_provenance', rLate.reason)

  // 4) Intervening authenticated mutation between control and probe
  const ivCtl = anonEntry('fp4-ivc', 'control', 'GET', 401, '/api/admin/records', { timestampMs: 300_000, json: { error: 'unauthorized' } })
  const ivMut = personaEntry('fp4-ivm', 'probe', 'PATCH', 200, '/api/admin/records/visibility', 'user-a', { timestampMs: 300_500, requestJson: { public: true } })
  const ivPrb = anonEntry('fp4-ivp', 'probe', 'GET', 200, '/api/admin/records', { timestampMs: 301_000, requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const rIv = verify(singleHopReceipt('fp4-iv', 'auth_bypass', ivPrb, { controls: [ivCtl.exchangeId] }), [ivCtl, ivMut, ivPrb], opts)
  assert.equal(rIv.confirmed, false, 'intervening authenticated PATCH must reject')
  assert.equal(rIv.failedStage, 'attacker_provenance', rIv.reason)

  // 5) Method mismatch (HEAD vs GET), path mismatch, query mismatch, User-Agent asymmetry
  const mCtl = anonEntry('fp4-mc', 'control', 'HEAD', 401, '/api/admin/records')
  const mPrb = anonEntry('fp4-mp', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  assert.equal(verify(singleHopReceipt('fp4-method', 'auth_bypass', mPrb, { controls: [mCtl.exchangeId] }), [mCtl, mPrb], opts).confirmed, false, 'HEAD control vs GET probe must reject')

  const uaCtl = anonEntry('fp4-uac', 'control', 'GET', 403, '/api/admin/records', { requestHeaders: { 'User-Agent': 'bot/1.0' }, json: { error: 'forbidden' } })
  const uaPrb = anonEntry('fp4-uap', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { 'User-Agent': 'Mozilla/5.0', Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  assert.equal(verify(singleHopReceipt('fp4-ua', 'auth_bypass', uaPrb, { controls: [uaCtl.exchangeId] }), [uaCtl, uaPrb], opts).confirmed, false, 'User-Agent asymmetry alongside sentinel must reject')

  // 6) Structural smuggling: mixing user-a + anon sentinel in the same 1-hop exchangeIds to bypass canAllowCredentiallessRootWithoutAuthHop
  const mixUser = personaEntry('fp4-mix-u', 'probe', 'GET', 200, '/api/admin/records', 'user-a', { timestampMs: 400_000 })
  const mixCtl = anonEntry('fp4-mix-c', 'control', 'GET', 401, '/api/admin/records', { timestampMs: 400_100, json: { error: 'unauthorized' } })
  const mixPrb = anonEntry('fp4-mix-p', 'probe', 'GET', 200, '/api/admin/records', { timestampMs: 400_200, requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const rMix = verify(singleHopReceipt('fp4-mix', 'auth_bypass', mixPrb, { controls: [mixCtl.exchangeId], extraHopExchangeIds: [mixUser.exchangeId] }), [mixUser, mixCtl, mixPrb], opts)
  assert.equal(rMix.confirmed, false, 'mixed user-a + anon sentinel in 1-hop must reject')
  assert.equal(rMix.failedStage, 'attacker_provenance', rMix.reason)

  // 7) Cross-tenant class (bola) with sentinel MUST reject
  const xtCtl = anonEntry('fp4-xtc', 'control', 'GET', 401, '/api/admin/records', { json: { error: 'unauthorized' } })
  const xtPrb = anonEntry('fp4-xtp', 'probe', 'GET', 200, '/api/admin/records', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: records })
  const rXt = verify(singleHopReceipt('fp4-xt', 'bola', xtPrb, { controls: [xtCtl.exchangeId] }), [xtCtl, xtPrb], opts)
  assert.equal(rXt.confirmed, false, 'cross-tenant bola class with anon sentinel must reject')
  assert.equal(rXt.failedStage, 'attacker_provenance', rXt.reason)

  // 8) Multi-hop (2-hop) receipt with sentinel in root hop MUST reject
  const mhRoot = anonEntry('fp4-mh-1', 'probe', 'GET', 200, '/api/public/token', { requestHeaders: { Authorization: SENTINEL_HEADER }, actorAuth: 'bearer', json: { token: 'tok_9f8e7d6c5b4a' } })
  const mhCtl = personaEntry('fp4-mh-c', 'control', 'GET', 403, '/api/admin/records', 'user-a', { json: { error: 'forbidden' } })
  const mhTerm = personaEntry('fp4-mh-2', 'probe', 'GET', 200, '/api/admin/records?token=tok_9f8e7d6c5b4a', 'user-a', { json: records })
  const mhReceipt: CompositeProofReceipt = {
    chainId: 'fp4-multihop-sentinel',
    terminalVulnClass: 'auth_bypass',
    hops: [
      { hopId: 'h1', surface: 'http', target: { origin: PORTAL_ORIGIN, method: 'GET', pathAndQuery: '/api/public/token' }, exchangeIds: [mhRoot.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'root sentinel', producedCapabilities: [], consumedCapabilities: [] },
      { hopId: 'h2', surface: 'http', target: { origin: PORTAL_ORIGIN, method: 'GET', pathAndQuery: '/api/admin/records?token=tok_9f8e7d6c5b4a' }, exchangeIds: [mhTerm.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', valueDigest: sha256Hex('tok_9f8e7d6c5b4a'), sourceExchangeId: mhRoot.exchangeId, targetExchangeId: mhTerm.exchangeId }],
    terminalImpact: { terminalHopId: 'h2', terminalExchangeId: mhTerm.exchangeId, claimedImpact: 'multi-hop sentinel root', summary: 'multi-hop sentinel root', preChainControlExchangeIds: [mhCtl.exchangeId], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  const rMh = verify(mhReceipt, [mhRoot, mhCtl, mhTerm], opts)
  assert.equal(rMh.confirmed, false, 'multi-hop receipt with sentinel in root hop must reject')
  assert.equal(rMh.failedStage, 'attacker_provenance', rMh.reason)
})

test('@kernel FP Invariant 5 (R3-05 Round 2 M1 & L2): 200-wrapped invalid-token envelopes, HTML login forms, and Host header asymmetry MUST reject at attacker_provenance', () => {
  const opts = grantOptions()
  const records = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

  // M1: 200-wrapped JSON/text invalid-token & auth-denial envelopes MUST reject at attacker_provenance
  const denialProbes: Array<[string, { json?: unknown; body?: string; responseHeaders?: Record<string, string> }]> = [
    ['ok-false-invalid-token', { json: { ok: false, error: 'invalid_token', error_description: 'The access token is malformed or expired' } }],
    ['authenticated-false', { json: { authenticated: false, user: null } }],
    ['status-401-envelope', { json: { status: 401, message: 'Please log in' } }],
    ['state-unauthenticated', { json: { state: 'unauthenticated', records: [] } }],
    ['plain-text-invalid-auth', { body: 'Error: invalid_auth header supplied', responseHeaders: { 'content-type': 'text/plain' } }],
    ['plain-text-token-expired', { body: 'Token expired - sign in again', responseHeaders: { 'content-type': 'text/plain' } }],
    ['plain-text-token-hyphen-expired', { body: 'token-expired', responseHeaders: { 'content-type': 'text/plain' } }],
    ['json-token-hyphen-invalid-code', { json: { code: 'token-invalid' } }],
    ['json-token-hyphen-invalid-body', { json: { authNote: 'token-invalid', records: [{ id: 'rec-1' }] } }],
    ['plain-text-not-authed', { body: 'not_authed', responseHeaders: { 'content-type': 'text/plain' } }],
    ['html-login-double-quote', { body: '<html><body><form><input type="password" name="pw"></form></body></html>', responseHeaders: { 'content-type': 'text/html; charset=utf-8' } }],
    ['html-login-single-quote', { body: "<html><body><form><input name='pw' type='password'></form></body></html>", responseHeaders: { 'content-type': 'text/html' } }],
    ['html-login-unquoted', { body: '<!doctype html><html><body><form><input type=password name=pw></form></body></html>', responseHeaders: { 'content-type': 'text/html' } }],
  ]
  for (const [tag, probeOpts] of denialProbes) {
    const ctl = anonEntry(`fp5-c-${tag}`, 'control', 'GET', 401, '/api/admin/records', { json: { ok: false, error: 'not_authed' } })
    const prb = anonEntry(`fp5-p-${tag}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: { Authorization: SENTINEL_HEADER },
      actorAuth: 'bearer',
      wireCredentialProvenance: sentinelWireProvenance(),
      ...probeOpts,
    })
    const res = verify(singleHopReceipt(`fp5-${tag}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `M1 (${tag}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `M1 (${tag}) must reject at attacker_provenance, got ${res.failedStage}: ${res.reason}`)
  }

  // M1 (HTML login form with omitted Content-Type header) MUST also reject at attacker_provenance
  const noCtCtl = anonEntry('fp5-c-html-no-ct', 'control', 'GET', 401, '/api/admin/records', { json: { ok: false, error: 'not_authed' } })
  const noCtBase = anonEntry('fp5-p-html-no-ct', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    body: '<form action="/login"><input type="password" name="pw"></form>',
  })
  const noCtPrbRec: HostTranscriptEntry = { ...noCtBase, step: { ...noCtBase.step, responseHeaders: {} } }
  const noCtPrb: HostTranscriptEntry = { ...noCtPrbRec, hostSignature: signHostRecord(noCtPrbRec, KEY) }
  const noCtRes = verify(singleHopReceipt('fp5-html-no-ct', 'auth_bypass', noCtPrb, { controls: [noCtCtl.exchangeId] }), [noCtCtl, noCtPrb], opts)
  assert.equal(noCtRes.confirmed, false, 'M1 (html-login-no-ct) MUST reject')
  assert.equal(noCtRes.failedStage, 'attacker_provenance', `M1 (html-login-no-ct): ${noCtRes.reason}`)

  // L2: Host header mismatch, one-sided Host, or duplicate conflicting Host MUST reject at attacker_provenance
  const hostCases: Array<[string, Record<string, string>, Record<string, string>]> = [
    ['different-vhost', { Host: 'portal.acme.test' }, { Host: 'admin.internal.acme.test', Authorization: SENTINEL_HEADER }],
    ['probe-only-host', {}, { Host: 'admin.internal.acme.test', Authorization: SENTINEL_HEADER }],
    ['control-only-host', { Host: 'portal.acme.test' }, { Authorization: SENTINEL_HEADER }],
    ['duplicate-conflicting-host', { Host: 'portal.acme.test' }, { Host: 'portal.acme.test', host: 'admin.internal.acme.test', Authorization: SENTINEL_HEADER }],
  ]
  for (const [tag, cHdrs, pHdrs] of hostCases) {
    const ctl = anonEntry(`fp5-hc-${tag}`, 'control', 'GET', 401, '/api/admin/records', { requestHeaders: cHdrs, json: { error: 'unauthorized' } })
    const prb = anonEntry(`fp5-hp-${tag}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: pHdrs,
      actorAuth: 'bearer',
      wireCredentialProvenance: sentinelWireProvenance(),
      json: records,
    })
    const res = verify(singleHopReceipt(`fp5-host-${tag}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `L2 Host (${tag}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `L2 Host (${tag}): ${res.reason}`)
  }

  // L2 TP sanity: matching Host (case-insensitive) STILL confirms
  const okHostCtl = anonEntry('fp5-hok-c', 'control', 'GET', 401, '/api/admin/records', { requestHeaders: { Host: 'PORTAL.ACME.TEST' }, json: { error: 'unauthorized' } })
  const okHostPrb = anonEntry('fp5-hok-p', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { host: 'portal.acme.test', Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: records,
  })
  const okHostRes = verify(singleHopReceipt('fp5-host-ok', 'auth_bypass', okHostPrb, { controls: [okHostCtl.exchangeId] }), [okHostCtl, okHostPrb], opts)
  assert.equal(okHostRes.confirmed, true, `matching case-insensitive Host header must still confirm (${okHostRes.reason})`)
})

test('@kernel FP Invariant 6 (R3-05 Round 2 M1 tightening): FastAPI/JWT/nested-data/result denial envelopes and passwordless HTML login/SSO/meta-refresh pages MUST reject at attacker_provenance', () => {
  const opts = grantOptions()

  const tightenedDenials: Array<[string, { json?: unknown; body?: string; responseHeaders?: Record<string, string> }]> = [
    ['fastapi-not-authenticated', { json: { detail: 'Not authenticated' } }],
    ['fastapi-invalid-auth-creds', { json: { detail: 'Invalid authentication credentials' } }],
    ['message-unauthorized', { json: { message: 'Unauthorized' } }],
    ['msg-access-denied', { json: { msg: 'Access denied' } }],
    ['message-jwt-malformed', { json: { message: 'jwt malformed' } }],
    ['message-jwt-expired', { json: { message: 'jwt expired' } }],
    ['message-forbidden', { json: { message: 'Forbidden' } }],
    ['message-auth-required', { json: { message: 'Authentication required' } }],
    ['message-login-required', { json: { message: 'Login required' } }],
    ['plain-please-log-in', { body: 'Please log in to continue', responseHeaders: { 'content-type': 'text/plain' } }],
    ['nested-data-authorized-false', { json: { data: { authorized: false } } }],
    ['nested-result-ok-false', { json: { result: { ok: false, reason: 'denied' } } }],
    ['html-meta-refresh-login', { body: '<html><head><meta http-equiv="refresh" content="0;url=/login"></head><body>Redirecting...</body></html>', responseHeaders: { 'content-type': 'text/html; charset=utf-8' } }],
    ['html-meta-refresh-reversed', { body: '<html><head><meta content="0; url=https://idp.acme.test/signin?next=/admin" http-equiv="refresh"></head></html>', responseHeaders: { 'content-type': 'text/html' } }],
    ['html-login-form-no-password', { body: '<html><body><form method="POST" action="/auth/login"><input type="email" name="email"><button type="submit">Next</button></form></body></html>', responseHeaders: { 'content-type': 'text/html' } }],
    ['html-sso-signin-page', { body: '<html><body><h1>Sign in with SSO</h1><a href="/idp/start">Continue with Okta</a></body></html>', responseHeaders: { 'content-type': 'text/html' } }],
  ]
  for (const [tag, probeOpts] of tightenedDenials) {
    const ctl = anonEntry(`fp6-c-${tag}`, 'control', 'GET', 401, '/api/admin/records', { json: { detail: 'Not authenticated' } })
    const prb = anonEntry(`fp6-p-${tag}`, 'probe', 'GET', 200, '/api/admin/records', {
      requestHeaders: { Authorization: SENTINEL_HEADER },
      actorAuth: 'bearer',
      wireCredentialProvenance: sentinelWireProvenance(),
      ...probeOpts,
    })
    const res = verify(singleHopReceipt(`fp6-${tag}`, 'auth_bypass', prb, { controls: [ctl.exchangeId] }), [ctl, prb], opts)
    assert.equal(res.confirmed, false, `M1 tightened (${tag}) MUST reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `M1 tightened (${tag}) must reject at attacker_provenance, got ${res.failedStage}: ${res.reason}`)
  }

  // TP sanity: legitimate admin records payload (and nested data.records) STILL confirms
  const tpCtl = anonEntry('fp6-tp-c', 'control', 'GET', 401, '/api/admin/records', { json: { detail: 'Not authenticated' } })
  const tpPrb = anonEntry('fp6-tp-p', 'probe', 'GET', 200, '/api/admin/records', {
    requestHeaders: { Authorization: SENTINEL_HEADER },
    actorAuth: 'bearer',
    wireCredentialProvenance: sentinelWireProvenance(),
    json: { data: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } },
  })
  const tpRes = verify(singleHopReceipt('fp6-tp-nested-records', 'auth_bypass', tpPrb, { controls: [tpCtl.exchangeId] }), [tpCtl, tpPrb], opts)
  assert.equal(tpRes.confirmed, true, `legitimate nested data.records TP must still confirm (${tpRes.reason})`)
})
