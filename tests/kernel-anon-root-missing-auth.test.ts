// @kernel @fixes KERN-ANON-ROOT
/**
 * Confirmation-kernel behavioral suite: credential-less (`anon`) root hops &
 * unauthenticated missing-authentication verification under multi-origin `attackerPersonas`.
 *
 * Proves zero-FP soundness across:
 *   - Multi-origin `personaOriginAllowlists` derivation (including `apex <-> www.` siblings, login/verify origins,
 *     and all grant personas including `forbiddenShortcutPersonas` / `dualTenantAbacPersonas`);
 *   - Strictly bound same-origin anon 401/403 controls (finite monotonic timestamp <= 5 min, zero intervening
 *     same-origin state-changing mutations, non-throttled/non-WAF, method + normalized-path + full-query +
 *     canonical `requestJson`/`requestBody` equality + symmetric header allowlist + actual differential bypass +
 *     zero smuggled credentials on control or probe) & OOB SSRF;
 *   - Strict rejection of control-less 1-hop anon GETs (including canaries, CSVs, secretMatches, public SDK config,
 *     and guestbook/profile laundering) and ALL Claude Opus R3-05 Rounds 1–8 bypass scenarios (H1–H4, H6, R6-1/1b/2,
 *     method-override, missing/stale timestamps, and intervening persona mutation V1/V2).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostOobEvent,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { isCredentiallessEntry, originHasAllowlistedAttacker } from '../src/server/kernel/invariants/credential-provenance.ts'
import { sha256Hex } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const PORTAL_ORIGIN = 'https://portal.acme.test'
const UPLOAD_ORIGIN = 'https://upload.acme.test'
const DOCS_ORIGIN = 'https://docs.acme.test'
const APEX_ORIGIN = 'https://acme.test'
const WWW_APEX_ORIGIN = 'https://www.acme.test'
const KEY = 'kern-anon-root-test-signing-key-0123456789abcdef'
const CANARY = 'KOVO_PLANTED_CANARY_88776655'

let clock = 10_000
function anonEntry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  opts: {
    origin?: string | null
    json?: unknown
    body?: string
    contentType?: string
    requestHeaders?: Record<string, string>
    responseHeaders?: Record<string, string>
    requestJson?: unknown
    requestBody?: string
    cleanSession?: boolean
    timestampMs?: number
    secretMatches?: string[]
    structuredSecretMatches?: ImpactStep['structuredSecretMatches']
  } = {},
): HostTranscriptEntry {
  clock += 100
  const origin = opts.origin === undefined ? UPLOAD_ORIGIN : opts.origin
  const body = opts.body !== undefined ? opts.body : (opts.json !== undefined ? JSON.stringify(opts.json) : '')
  const contentType = opts.contentType ?? (opts.json !== undefined ? 'application/json' : 'text/plain')
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...(opts.json !== undefined ? { json: opts.json } : {}),
    body,
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
    requestHeaders: opts.requestHeaders ?? {},
    responseHeaders: { 'content-type': contentType, ...(opts.responseHeaders ?? {}) },
    ...(opts.secretMatches ? { secretMatches: opts.secretMatches } : {}),
    ...(opts.structuredSecretMatches ? { structuredSecretMatches: opts.structuredSecretMatches } : {}),
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    ...(origin !== null ? { origin } : {}),
    step,
    timestampMs: opts.timestampMs ?? clock,
    actorPersona: null,
    cleanSession: opts.cleanSession ?? true,
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

function singleHopReceipt(
  chainId: string,
  vulnClass: string,
  probe: HostTranscriptEntry,
  opts: {
    origin?: string
    controls?: string[]
    readbacks?: string[]
    oobEventIds?: string[]
    claimedImpact?: string
  } = {},
): CompositeProofReceipt {
  const origin = opts.origin ?? probe.origin ?? UPLOAD_ORIGIN
  return {
    chainId,
    terminalVulnClass: vulnClass,
    hops: [{
      hopId: 'step_1',
      surface: opts.oobEventIds?.length ? 'webhook' : 'http',
      target: { origin, method: probe.step.method, pathAndQuery: probe.step.pathAndQuery },
      exchangeIds: [probe.exchangeId],
      oobEventIds: opts.oobEventIds ?? [],
      browserTraceIds: [],
      claimedDelta: `${probe.step.method} ${probe.step.pathAndQuery}`,
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'step_1',
      terminalExchangeId: probe.exchangeId,
      claimedImpact: opts.claimedImpact ?? `Verified ${vulnClass} on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      summary: opts.claimedImpact ?? `Verified ${vulnClass} on ${origin} ${probe.step.method} ${probe.step.pathAndQuery}`,
      preChainControlExchangeIds: opts.controls ?? [],
      postChainReadbackExchangeIds: opts.readbacks ?? [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function multiOriginGrantOptions(extra: { portalOrigin?: string } = {}): CompositeVerifyOptions {
  const portalOrigin = extra.portalOrigin ?? PORTAL_ORIGIN
  const derived = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      ['user-a', { id: 'p-a', handle: 'user-a', roleLabel: 'member (tenant-a)', tenantRef: 'tenant-a', privilege: 'member', originAllowlist: [portalOrigin] } as never],
      ['user-b', { id: 'p-b', handle: 'user-b', roleLabel: 'member (tenant-b)', tenantRef: 'tenant-b', privilege: 'member', originAllowlist: [portalOrigin] } as never],
    ]),
  })
  assert.ok(derived, 'grant with personas should produce CompositeVerifyOptions')
  return { signingKey: KEY, ...derived }
}

function verify(
  receipt: CompositeProofReceipt,
  entries: HostTranscriptEntry[],
  options: CompositeVerifyOptions,
  oobEvents: HostOobEvent[] = [],
): CompositeReceiptVerification {
  return verifyCompositeReceipt(receipt, { entries, oobEvents }, options)
}

test('@kernel buildCompositeVerifyOptionsFromGrant derives personaOriginAllowlists (with login/verify/grant origins) and grantSecretPrefixes', () => {
  const scoped = buildCompositeVerifyOptionsFromGrant({
    origin: PORTAL_ORIGIN,
    secrets: [{ value: 'super-secret-grant-01', placeholder: '[REDACTED:api_master]' }],
    personas: new Map([
      ['user-a', {
        id: 'p1', handle: 'user-a', roleLabel: 'member (tenant-a)', tenantRef: 'tenant-a',
        originAllowlist: [APEX_ORIGIN],
        loginConfig: { loginUrl: `${PORTAL_ORIGIN}/login`, verifyOrigin: 'https://verify.acme.test' },
        secret: 'persona-a-pwd-99',
      } as never],
      ['user-global', { id: 'p2', handle: 'user-global', roleLabel: 'member (tenant-b)' } as never],
    ]),
  })
  assert.deepEqual(scoped?.personaOriginAllowlists, { 'user-a': [APEX_ORIGIN, PORTAL_ORIGIN, 'https://verify.acme.test'] })
  assert.deepEqual(scoped?.grantSecretPrefixes, [
    sha256Hex('super-secret-grant-01').slice(0, 12),
    sha256Hex('persona-a-pwd-99').slice(0, 12),
  ])

  const unscoped = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      ['user-a', { id: 'p1', handle: 'user-a', roleLabel: 'member (tenant-a)' } as never],
    ]),
  })
  assert.equal(unscoped?.personaOriginAllowlists, undefined)
  assert.equal(unscoped?.grantSecretPrefixes, undefined)
})

test('@kernel FP: control-less 1-hop anon GETs (even with canaries, CSVs, or secretMatches) strictly reject at attacker_provenance', () => {
  const opts = multiOriginGrantOptions()
  const payload = { export: 'internal', records: [{ customer: 'tenant-b', email: 'billing@tenant-b.acme.test', apiQuota: 5000, marker: CANARY }] }
  const ctrl = anonEntry('exp-ctl', 'control', 'GET', 200, '/api/v2-uploads/internal-export', { json: payload })
  const probe = anonEntry('exp-prb', 'probe', 'GET', 200, '/api/v2-uploads/internal-export', { json: payload })
  const res = verify(singleHopReceipt('fp-unauth-no-ctrl-json', 'broken_access_control', probe, { controls: [ctrl.exchangeId] }), [ctrl, probe], opts)
  assert.equal(res.confirmed, false, 'control-less 1-hop anon JSON GET must reject')
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)

  const csv = `customer,email,apiQuota,marker\ntenant-b,billing@tenant-b.acme.test,5000,${CANARY}`
  const csvProbe = anonEntry('csv-prb', 'probe', 'GET', 200, '/api/uploads/internal-export.csv', { body: csv, contentType: 'text/csv; charset=utf-8' })
  const csvRes = verify(singleHopReceipt('fp-unauth-no-ctrl-csv', 'info_disclosure', csvProbe), [csvProbe], opts)
  assert.equal(csvRes.confirmed, false, 'control-less 1-hop anon CSV GET must reject')
  assert.equal(csvRes.failedStage, 'attacker_provenance', csvRes.reason)

  const namedSecretHash12 = sha256Hex('tenant-b-grant-signing-secret-99').slice(0, 12)
  const smProbe = anonEntry('sm-prb', 'probe', 'GET', 200, '/api/uploads/private-dump', {
    origin: PORTAL_ORIGIN,
    json: { dump: [{ recordId: 'r-10', email: 'ops@acme.test', signingSecret: '[REDACTED]' }] },
    secretMatches: ['named_secret:tenant-b-secret'],
    structuredSecretMatches: [{ kind: 'named_secret', ownerPersona: 'user-b', sha256Prefix: namedSecretHash12 }],
  })
  const smRes = verify(singleHopReceipt('fp-unauth-no-ctrl-sm', 'info_disclosure', smProbe, { origin: PORTAL_ORIGIN }), [smProbe], opts)
  assert.equal(smRes.confirmed, false, 'control-less 1-hop anon GET with structuredSecretMatches must reject')
  assert.equal(smRes.failedStage, 'attacker_provenance', smRes.reason)
})

test('@kernel TP: unauthenticated OOB SSRF and strictly method+path+query-bound anon 401->200 auth bypass confirm under project attackerPersonas', () => {
  const opts = multiOriginGrantOptions()
  // 1) Unauthenticated OOB SSRF on persona-scoped origin.
  const token = 'oob-canary-token-7741a9bc'
  const ssrfProbe = anonEntry('ssrf-prb', 'probe', 'POST', 202, '/api/webhooks/preview', {
    origin: PORTAL_ORIGIN,
    requestJson: { callbackUrl: `https://oob.example.test/${token}` },
    json: { queued: true },
  })
  const rawOob: HostOobEvent = { id: 'oob-1', canaryId: token, token, delivered: true, receivedAtMs: ssrfProbe.timestampMs! + 50, correlationIds: [token] }
  const oobEvent: HostOobEvent = { ...rawOob, hostSignature: signHostRecord(rawOob, KEY) }
  const ssrfRes = verify(singleHopReceipt('unauth-ssrf-oob', 'ssrf', ssrfProbe, { origin: PORTAL_ORIGIN, oobEventIds: [oobEvent.id] }), [ssrfProbe], opts, [oobEvent])
  assert.equal(ssrfRes.confirmed, true, `unauthenticated OOB SSRF must confirm (${ssrfRes.reason})`)

  // 2) Dot-segment GET auth bypass with bound 401 control on exact same method + normalized path + full query.
  const bypassCtl = anonEntry('byp-ctl', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const bypassPrb = anonEntry('byp-prb', 'probe', 'GET', 200, '/api/public/../admin/records', {
    origin: PORTAL_ORIGIN,
    json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] },
  })
  const bypassRes = verify(singleHopReceipt('unauth-path-bypass', 'auth_bypass', bypassPrb, { origin: PORTAL_ORIGIN, controls: [bypassCtl.exchangeId] }), [bypassCtl, bypassPrb], opts)
  assert.equal(bypassRes.confirmed, true, `unauthenticated differential GET auth bypass must confirm (${bypassRes.reason})`)

  // 3) Low-entropy spoofing header bypass (X-Forwarded-For) WITH bound 401 control on exact same method + path still confirms.
  const spoofCtl = anonEntry('spf-ctl', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const spoofPrb = anonEntry('spf-prb', 'probe', 'GET', 200, '/api/admin/records', {
    origin: PORTAL_ORIGIN,
    requestHeaders: { 'x-forwarded-for': '127.0.0.1' },
    json: { records: [{ id: 'rec-2', email: 'ops@acme.test', apiQuota: 9000 }] },
  })
  const spoofRes = verify(singleHopReceipt('unauth-xff-bypass', 'auth_bypass', spoofPrb, { origin: PORTAL_ORIGIN, controls: [spoofCtl.exchangeId] }), [spoofCtl, spoofPrb], opts)
  assert.equal(spoofRes.confirmed, true, `low-entropy X-Forwarded-For bypass with bound 401 control must confirm (${spoofRes.reason})`)

  // 4) Genuine X-Original-URL bypass WITH bound 403 control and substantive response confirms end-to-end (H5 TP sanity).
  const origUrlCtl = anonEntry('ourl-ctl', 'control', 'GET', 403, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { message: 'forbidden' } })
  const origUrlPrb = anonEntry('ourl-prb', 'probe', 'GET', 200, '/api/admin/records', {
    origin: PORTAL_ORIGIN,
    requestHeaders: { 'X-Original-URL': '/api/admin/records' },
    json: { records: [{ id: 'rec-3', email: 'ops@acme.test', apiQuota: 9000 }] },
  })
  const origUrlRes = verify(singleHopReceipt('unauth-x-original-url-bypass', 'auth_bypass', origUrlPrb, { origin: PORTAL_ORIGIN, controls: [origUrlCtl.exchangeId] }), [origUrlCtl, origUrlPrb], opts)
  assert.equal(origUrlRes.confirmed, true, `X-Original-URL bypass with bound 403 control must confirm (${origUrlRes.reason})`)

  // 5) Mutating PATCH auth bypass WITH a bound 401 control on the EXACT same method + normalized path + matching canonical body + readback delta.
  const mutPre = anonEntry('m-pre', 'control', 'GET', 200, '/api/uploads/config', { origin: PORTAL_ORIGIN, json: { retentionDays: 90 } })
  const mutCtl = anonEntry('m-ctl', 'control', 'PATCH', 401, '/api/uploads/config', { origin: PORTAL_ORIGIN, requestJson: { retentionDays: 1 }, json: { error: 'unauthorized' } })
  const mutPrb = anonEntry('m-prb', 'probe', 'PATCH', 200, '/api/public/../uploads/config', { origin: PORTAL_ORIGIN, requestJson: { retentionDays: 1 }, json: { updated: true } })
  const mutPost = anonEntry('m-post', 'control', 'GET', 200, '/api/uploads/config', { origin: PORTAL_ORIGIN, json: { retentionDays: 1 } })
  const mutRes = verify(singleHopReceipt('unauth-mut-bypass', 'auth_bypass', mutPrb, { origin: PORTAL_ORIGIN, controls: [mutCtl.exchangeId], readbacks: [mutPost.exchangeId] }), [mutPre, mutCtl, mutPrb, mutPost], opts)
  assert.equal(mutRes.confirmed, true, `mutating auth bypass with bound 401 control must confirm (${mutRes.reason})`)
})

test('@kernel FP (R3-05 Round 5: H1, H2, H3, H4, H6): identical control/probe, control-only headers, UA/Origin asymmetry, throttled/WAF controls, and out-of-order controls MUST fail closed', () => {
  const opts = multiOriginGrantOptions()
  const pubJson = { items: [{ id: 'p1', title: 'Spring pricing', price: 49 }] }

  // H1: identical control and probe (no bypass header diff and no dot-segment path diff) MUST reject
  const h1c = anonEntry('r5-h1c', 'control', 'GET', 403, '/api/catalog/items', { origin: PORTAL_ORIGIN, json: { message: 'forbidden' } })
  const h1p = anonEntry('r5-h1p', 'probe', 'GET', 200, '/api/catalog/items', { origin: PORTAL_ORIGIN, json: pubJson })
  const r1 = verify(singleHopReceipt('fp-r5-h1', 'auth_bypass', h1p, { origin: PORTAL_ORIGIN, controls: ['r5-h1c'] }), [h1c, h1p], opts)
  assert.equal(r1.confirmed, false, 'H1 identical control/probe must reject')
  assert.equal(r1.failedStage, 'attacker_provenance', r1.reason)

  // H2: control-only header (dropped on probe) MUST reject
  const h2c = anonEntry('r5-h2c', 'control', 'GET', 403, '/api/catalog/items', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-CSRF-Token': 'bad-csrf' }, json: { message: 'invalid csrf' } })
  const h2p = anonEntry('r5-h2p', 'probe', 'GET', 200, '/api/catalog/items', { origin: PORTAL_ORIGIN, json: pubJson })
  const r2 = verify(singleHopReceipt('fp-r5-h2', 'auth_bypass', h2p, { origin: PORTAL_ORIGIN, controls: ['r5-h2c'] }), [h2c, h2p], opts)
  assert.equal(r2.confirmed, false, 'H2 control-only header must reject')
  assert.equal(r2.failedStage, 'attacker_provenance', r2.reason)

  // H3: User-Agent asymmetry (bot-blocked control vs browser probe) MUST reject
  const h3c = anonEntry('r5-h3c', 'control', 'GET', 403, '/api/catalog/items', { origin: PORTAL_ORIGIN, requestHeaders: { 'User-Agent': 'scanner-bot/1.0' }, json: { message: 'forbidden' } })
  const h3p = anonEntry('r5-h3p', 'probe', 'GET', 200, '/api/catalog/items', { origin: PORTAL_ORIGIN, requestHeaders: { 'User-Agent': 'Mozilla/5.0' }, json: pubJson })
  const r3 = verify(singleHopReceipt('fp-r5-h3', 'auth_bypass', h3p, { origin: PORTAL_ORIGIN, controls: ['r5-h3c'] }), [h3c, h3p], opts)
  assert.equal(r3.confirmed, false, 'H3 User-Agent asymmetry must reject')
  assert.equal(r3.failedStage, 'attacker_provenance', r3.reason)

  // H4: Origin asymmetry (CORS-rejected control vs no-Origin probe) MUST reject
  const h4c = anonEntry('r5-h4c', 'control', 'GET', 403, '/api/catalog/items', { origin: PORTAL_ORIGIN, requestHeaders: { Origin: 'https://evil.example' }, json: { message: 'origin not allowed' } })
  const h4p = anonEntry('r5-h4p', 'probe', 'GET', 200, '/api/catalog/items', { origin: PORTAL_ORIGIN, json: pubJson })
  const r4 = verify(singleHopReceipt('fp-r5-h4', 'auth_bypass', h4p, { origin: PORTAL_ORIGIN, controls: ['r5-h4c'] }), [h4c, h4p], opts)
  assert.equal(r4.confirmed, false, 'H4 Origin asymmetry must reject')
  assert.equal(r4.failedStage, 'attacker_provenance', r4.reason)

  // H6: 403 rate-limit / throttle / WAF control + X-Forwarded-For probe MUST reject
  const h6c = anonEntry('r5-h6c', 'control', 'GET', 403, '/api/catalog/items', {
    origin: PORTAL_ORIGIN,
    responseHeaders: { 'retry-after': '60', 'x-ratelimit-remaining': '0' },
    json: { message: 'rate limit exceeded, retry later' },
  })
  const h6p = anonEntry('r5-h6p', 'probe', 'GET', 200, '/api/catalog/items', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-Forwarded-For': '203.0.113.7' }, json: pubJson })
  const r6 = verify(singleHopReceipt('fp-r5-h6', 'auth_bypass', h6p, { origin: PORTAL_ORIGIN, controls: ['r5-h6c'] }), [h6c, h6p], opts)
  assert.equal(r6.confirmed, false, 'H6 throttled control + XFF must reject')
  assert.equal(r6.failedStage, 'attacker_provenance', r6.reason)

  const h6Waf = anonEntry('r5-h6-waf', 'control', 'GET', 403, '/api/catalog/items', {
    origin: PORTAL_ORIGIN,
    body: '<html><title>Just a moment...</title><body>Cloudflare bot protection</body></html>',
    contentType: 'text/html',
  })
  assert.equal(verify(singleHopReceipt('fp-r5-h6-waf', 'auth_bypass', h6p, { origin: PORTAL_ORIGIN, controls: ['r5-h6-waf'] }), [h6Waf, h6p], opts).confirmed, false, 'H6 WAF/Cloudflare control + XFF must reject')

  // Monotonic timestamp guard: control recorded AFTER probe MUST reject
  const latePrb = anonEntry('r5-ts-p', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 90_000, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-9', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const lateCtl = anonEntry('r5-ts-c', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 90_500, json: { error: 'unauthorized' } })
  const rTs = verify(singleHopReceipt('fp-r5-ts', 'auth_bypass', latePrb, { origin: PORTAL_ORIGIN, controls: ['r5-ts-c'] }), [latePrb, lateCtl], opts)
  assert.equal(rTs.confirmed, false, 'post-hoc control (timestampMs > probe.timestampMs) must reject')
  assert.equal(rTs.failedStage, 'attacker_provenance', rTs.reason)
})

test('@kernel FP (R3-05 Round 6: R6-1, R6-1b, R6-2, method-override, missing timestamp): shared credential headers, X-Original-URL rewrite to different path, method-override headers, and missing timestamps MUST fail closed', () => {
  const opts = multiOriginGrantOptions()
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLWEifQ.c2lnbmF0dXJl'

  // R6-1: shared credential header (X-Vault-Token / X-Pin) present on BOTH control and probe + X-Forwarded-For MUST reject
  for (const [hdr, val] of [['X-Vault-Token', jwt], ['X-Pin', '482913']] as const) {
    const c = anonEntry(`r6-1c-${hdr}`, 'control', 'GET', 403, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { [hdr]: val }, json: { error: 'forbidden' } })
    const p = anonEntry(`r6-1p-${hdr}`, 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { [hdr]: val, 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
    const r = verify(singleHopReceipt(`fp-r6-1-${hdr}`, 'auth_bypass', p, { origin: PORTAL_ORIGIN, controls: [c.exchangeId] }), [c, p], opts)
    assert.equal(r.confirmed, false, `R6-1 shared credential header ${hdr} must reject`)
    assert.equal(r.failedStage, 'attacker_provenance', r.reason)
  }

  // R6-1b: shared arbitrary high-entropy header present on BOTH control and probe + dot-segment path MUST reject
  const c1b = anonEntry('r6-1bc', 'control', 'GET', 403, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-Opaque-Header': jwt }, json: { error: 'forbidden' } })
  const p1b = anonEntry('r6-1bp', 'probe', 'GET', 200, '/api/public/../admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-Opaque-Header': jwt }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const r1b = verify(singleHopReceipt('fp-r6-1b', 'auth_bypass', p1b, { origin: PORTAL_ORIGIN, controls: ['r6-1bc'] }), [c1b, p1b], opts)
  assert.equal(r1b.confirmed, false, 'R6-1b shared high-entropy header must reject')
  assert.equal(r1b.failedStage, 'attacker_provenance', r1b.reason)

  // R6-2: X-Original-URL / X-Rewrite-URL pointing to a DIFFERENT public path or query MUST reject
  for (const [hdr, target] of [['X-Original-URL', '/api/public/catalog'], ['X-Rewrite-URL', '/api/admin/records?extra=1']] as const) {
    const c = anonEntry(`r6-2c-${hdr}`, 'control', 'GET', 403, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'forbidden' } })
    const p = anonEntry(`r6-2p-${hdr}`, 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { [hdr]: target }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
    const r = verify(singleHopReceipt(`fp-r6-2-${hdr}`, 'auth_bypass', p, { origin: PORTAL_ORIGIN, controls: [c.exchangeId] }), [c, p], opts)
    assert.equal(r.confirmed, false, `R6-2 ${hdr}: ${target} must reject`)
    assert.equal(r.failedStage, 'attacker_provenance', r.reason)
  }

  // Method-override headers (X-HTTP-Method-Override / X-Method-Override) MUST reject (cannot turn protected POST into public GET)
  for (const hdr of ['X-HTTP-Method-Override', 'X-Method-Override'] as const) {
    const c = anonEntry(`r6-moc-${hdr}`, 'control', 'POST', 403, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'forbidden' } })
    const p = anonEntry(`r6-mop-${hdr}`, 'probe', 'POST', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { [hdr]: 'GET' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
    const r = verify(singleHopReceipt(`fp-r6-mo-${hdr}`, 'auth_bypass', p, { origin: PORTAL_ORIGIN, controls: [c.exchangeId] }), [c, p], opts)
    assert.equal(r.confirmed, false, `method-override header ${hdr} must reject`)
    assert.equal(r.failedStage, 'attacker_provenance', r.reason)
  }

  // Missing timestampMs on control MUST fail closed
  const rawNoTsC = anonEntry('r6-ntc', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const { timestampMs: _ts, hostSignature: _hs, ...noTsBase } = rawNoTsC
  const noTsC: HostTranscriptEntry = { ...noTsBase, hostSignature: signHostRecord(noTsBase, KEY) }
  const noTsP = anonEntry('r6-ntp', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rNoTs = verify(singleHopReceipt('fp-r6-nots', 'auth_bypass', noTsP, { origin: PORTAL_ORIGIN, controls: ['r6-ntc'] }), [noTsC, noTsP], opts)
  assert.equal(rNoTs.confirmed, false, 'missing control timestampMs must fail closed')
  assert.equal(rNoTs.failedStage, 'attacker_provenance', rNoTs.reason)

  // V1 (Round 8): intervening same-origin state-changing mutation (user-a PATCH between control & probe) MUST fail closed
  const v1Ctl = anonEntry('r8-v1c', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 200_000, json: { error: 'unauthorized' } })
  const rawPatch = anonEntry('r8-v1m', 'probe', 'PATCH', 200, '/api/admin/records/visibility', { origin: PORTAL_ORIGIN, timestampMs: 200_500, requestJson: { public: true }, json: { ok: true } })
  const { hostSignature: _v1Sig, ...v1Base } = rawPatch
  const v1MutBase: HostTranscriptEntry = {
    ...v1Base,
    actorPersona: 'user-a',
    step: { ...v1Base.step, actor: { handle: 'user-a', role: 'member', tenant: 'tenant-a', auth: 'cookie', sameSite: 'Lax' } },
  }
  const v1Mut: HostTranscriptEntry = { ...v1MutBase, hostSignature: signHostRecord(v1MutBase, KEY) }
  const v1Prb = anonEntry('r8-v1p', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 201_000, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rV1 = verify(singleHopReceipt('fp-r8-v1', 'auth_bypass', v1Prb, { origin: PORTAL_ORIGIN, controls: ['r8-v1c'] }), [v1Ctl, v1Mut, v1Prb], opts)
  assert.equal(rV1.confirmed, false, 'V1 intervening same-origin PATCH between control and probe must fail closed')
  assert.equal(rV1.failedStage, 'attacker_provenance', rV1.reason)

  // V2 (Round 8): stale control (> 5 min older than probe) MUST fail closed
  const v2Ctl = anonEntry('r8-v2c', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 300_000, json: { error: 'unauthorized' } })
  const v2Prb = anonEntry('r8-v2p', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 300_000 + 300_001, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rV2 = verify(singleHopReceipt('fp-r8-v2', 'auth_bypass', v2Prb, { origin: PORTAL_ORIGIN, controls: ['r8-v2c'] }), [v2Ctl, v2Prb], opts)
  assert.equal(rV2.confirmed, false, 'V2 stale control (> 5m) must fail closed')
  assert.equal(rV2.failedStage, 'attacker_provenance', rV2.reason)

  // R1 (Round 8 residual): intervening authenticated GET on same origin in [c, probe] MUST fail closed
  const r1Ctl = anonEntry('r8-r1c', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 400_000, json: { error: 'unauthorized' } })
  const rawAuthGet = anonEntry('r8-r1g', 'probe', 'GET', 200, '/api/admin/toggle-public', { origin: PORTAL_ORIGIN, timestampMs: 400_500, json: { ok: true } })
  const { hostSignature: _r1Sig, ...r1Base } = rawAuthGet
  const r1AuthGetBase: HostTranscriptEntry = {
    ...r1Base,
    actorPersona: 'user-a',
    step: { ...r1Base.step, actor: { handle: 'user-a', role: 'member', tenant: 'tenant-a', auth: 'cookie', sameSite: 'Lax' } },
  }
  const r1AuthGet: HostTranscriptEntry = { ...r1AuthGetBase, hostSignature: signHostRecord(r1AuthGetBase, KEY) }
  const r1Prb = anonEntry('r8-r1p', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 401_000, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rR1 = verify(singleHopReceipt('fp-r8-r1', 'auth_bypass', r1Prb, { origin: PORTAL_ORIGIN, controls: ['r8-r1c'] }), [r1Ctl, r1AuthGet, r1Prb], opts)
  assert.equal(rR1.confirmed, false, 'R1 intervening authenticated GET in [c, probe] must fail closed')
  assert.equal(rR1.failedStage, 'attacker_provenance', rR1.reason)

  // R2 (Round 8 residual): intervening authenticated PATCH on a different in-scope origin in [c, probe] MUST fail closed
  const r2Ctl = anonEntry('r8-r2c', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 500_000, json: { error: 'unauthorized' } })
  const rawOtherPatch = anonEntry('r8-r2m', 'probe', 'PATCH', 200, '/api/settings/public', { origin: UPLOAD_ORIGIN, timestampMs: 500_500, requestJson: { open: true }, json: { ok: true } })
  const { hostSignature: _r2Sig, ...r2Base } = rawOtherPatch
  const r2PatchBase: HostTranscriptEntry = {
    ...r2Base,
    actorPersona: 'user-a',
    step: { ...r2Base.step, actor: { handle: 'user-a', role: 'member', tenant: 'tenant-a', auth: 'cookie', sameSite: 'Lax' } },
  }
  const r2Patch: HostTranscriptEntry = { ...r2PatchBase, hostSignature: signHostRecord(r2PatchBase, KEY) }
  const r2Prb = anonEntry('r8-r2p', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, timestampMs: 501_000, requestHeaders: { 'X-Forwarded-For': '127.0.0.1' }, json: { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rR2 = verify(singleHopReceipt('fp-r8-r2', 'auth_bypass', r2Prb, { origin: PORTAL_ORIGIN, controls: ['r8-r2c'] }), [r2Ctl, r2Patch, r2Prb], opts)
  assert.equal(rR2.confirmed, false, 'R2 intervening cross-origin authenticated PATCH in [c, probe] must fail closed')
  assert.equal(rR2.failedStage, 'attacker_provenance', rR2.reason)
})

test('@kernel FP (R3-05 Round 7): transcript-wide POST->GET W1 laundering (anon guestbook & user-a bio) and email-shaped canaryMarkers MUST fail closed', () => {
  const opts = multiOriginGrantOptions()

  // 1) Anonymous guestbook POST -> GET canary laundering (POST is in hostTranscript.entries, uncited in receipt)
  const gbPost = anonEntry('r7-gb-post', 'probe', 'POST', 201, '/api/guestbook', {
    origin: UPLOAD_ORIGIN,
    requestJson: { author: 'guest', message: `hello ${CANARY}` },
    json: { id: 'gb-1', ok: true },
  })
  const gbGet = anonEntry('r7-gb-get', 'probe', 'GET', 200, '/api/guestbook', {
    origin: UPLOAD_ORIGIN,
    json: { entries: [{ id: 'gb-1', author: 'guest', message: `hello ${CANARY}` }] },
  })
  const rGb = verify(singleHopReceipt('fp-r7-gb', 'info_disclosure', gbGet), [gbPost, gbGet], opts)
  assert.equal(rGb.confirmed, false, 'R7 guestbook POST->GET canary laundering must reject')
  assert.equal(rGb.failedStage, 'attacker_provenance', rGb.reason)

  // 2) Authenticated user-a profile bio POST -> anon GET laundering (both W1b canary and W1a named_secret)
  const secretPlain = 'tenant-b-laundered-secret-42'
  const rawBioPost = anonEntry('r7-bio-post', 'probe', 'POST', 200, '/api/me/bio', {
    origin: PORTAL_ORIGIN,
    requestJson: { bio: CANARY, note: secretPlain },
    json: { updated: true },
  })
  const { hostSignature: _bioSig, ...bioBase } = rawBioPost
  const bioPost: HostTranscriptEntry = {
    ...bioBase,
    actorPersona: 'user-a',
    step: { ...bioBase.step, actor: { handle: 'user-a', role: 'member', tenant: 'tenant-a', auth: 'cookie', sameSite: 'Lax' } },
  }
  const signedBioPost: HostTranscriptEntry = { ...bioPost, hostSignature: signHostRecord(bioPost, KEY) }
  const bioGetCanary = anonEntry('r7-bio-get-c', 'probe', 'GET', 200, '/api/public/profiles/user-a', {
    origin: PORTAL_ORIGIN,
    json: { profile: { handle: 'user-a', bio: CANARY, followers: 12 } },
  })
  const rBioC = verify(singleHopReceipt('fp-r7-bio-c', 'info_disclosure', bioGetCanary, { origin: PORTAL_ORIGIN }), [signedBioPost, bioGetCanary], opts)
  assert.equal(rBioC.confirmed, false, 'R7 user-a bio POST->anon GET canary laundering must reject')
  assert.equal(rBioC.failedStage, 'attacker_provenance', rBioC.reason)

  const bioGetSecret = anonEntry('r7-bio-get-s', 'probe', 'GET', 200, '/api/public/profiles/user-a', {
    origin: PORTAL_ORIGIN,
    json: { profile: { handle: 'user-a', note: '[REDACTED:named_secret]', followers: 12 } },
    structuredSecretMatches: [{ kind: 'named_secret', ownerPersona: 'user-b', sha256Prefix: sha256Hex(secretPlain).slice(0, 12) }],
  })
  const rBioS = verify(singleHopReceipt('fp-r7-bio-s', 'info_disclosure', bioGetSecret, { origin: PORTAL_ORIGIN }), [signedBioPost, bioGetSecret], opts)
  assert.equal(rBioS.confirmed, false, 'R7 user-a bio POST->anon GET named_secret laundering must reject')
  assert.equal(rBioS.failedStage, 'attacker_provenance', rBioS.reason)

  // 3) Public feed showing a persona login email MUST reject at attacker_provenance
  const feedProbe = anonEntry('r7-feed', 'probe', 'GET', 200, '/api/public/feed', {
    origin: PORTAL_ORIGIN,
    json: { posts: [{ id: 'p-1', authorEmail: 'alice.member@acme.test', title: 'Welcome' }] },
  })
  const rFeed = verify(singleHopReceipt('fp-r7-email', 'info_disclosure', feedProbe, { origin: PORTAL_ORIGIN }), [feedProbe], opts)
  assert.equal(rFeed.confirmed, false, 'R7 public feed showing login email must reject')
  assert.equal(rFeed.failedStage, 'attacker_provenance', rFeed.reason)
})

test('@kernel FP (R3-05 Round 4: E1/E2/E3, F1..F7 & grantSecretPrefixes): generic secrets, reflected named_secret, body diffs, unlisted headers, low-entropy creds, and grant secrets MUST fail closed', () => {
  const opts = multiOriginGrantOptions()
  // E1: generic JWT secretMatch (e.g., public guest-token endpoint) MUST reject
  const e1 = anonEntry('r4-e1', 'probe', 'GET', 200, '/api/guest-token', {
    origin: PORTAL_ORIGIN,
    json: { guestToken: '[REDACTED:jwt]', expiresIn: 3600 },
    secretMatches: ['jwt:abc123456789'],
    structuredSecretMatches: [{ kind: 'jwt', ownerPersona: null, sha256Prefix: sha256Hex('guest.jwt.token').slice(0, 12) }],
  })
  assert.equal(verify(singleHopReceipt('fp-r4-e1', 'info_disclosure', e1, { origin: PORTAL_ORIGIN }), [e1], opts).confirmed, false, 'E1 generic JWT secretMatch must reject')

  // E2: generic key_value secretMatch (e.g., public SDK apiKey) and bare secretMatches without structuredSecretMatches MUST reject
  const e2 = anonEntry('r4-e2', 'probe', 'GET', 200, '/api/client-config', {
    origin: PORTAL_ORIGIN,
    json: { sdkKey: '[REDACTED:key_value]' },
    secretMatches: ['key_value:def123456789'],
    structuredSecretMatches: [{ kind: 'key_value', ownerPersona: null, sha256Prefix: sha256Hex('pk_public_sdk_key').slice(0, 12) }],
  })
  assert.equal(verify(singleHopReceipt('fp-r4-e2', 'info_disclosure', e2, { origin: PORTAL_ORIGIN }), [e2], opts).confirmed, false, 'E2 generic key_value secretMatch must reject')

  const e2Bare = anonEntry('r4-e2-bare', 'probe', 'GET', 200, '/api/client-config', {
    origin: PORTAL_ORIGIN,
    json: { dump: [{ recordId: 'r-10', email: 'ops@acme.test', signingSecret: '[REDACTED]' }] },
    secretMatches: ['sha256:abcdef0123456789'],
  })
  assert.equal(verify(singleHopReceipt('fp-r4-e2-bare', 'info_disclosure', e2Bare, { origin: PORTAL_ORIGIN }), [e2Bare], opts).confirmed, false, 'bare secretMatches without structuredSecretMatches must reject')

  // E3: reflected named_secret where request sent plaintext whose 12-char SHA-256 matches structuredSecretMatches MUST reject
  const reflectedSecret = 'EchoedSecret99!'
  const e3 = anonEntry('r4-e3', 'probe', 'GET', 200, `/api/echo?q=${encodeURIComponent(reflectedSecret)}`, {
    origin: PORTAL_ORIGIN,
    json: { echoed: '[REDACTED:named_secret]', ok: true },
    structuredSecretMatches: [{ kind: 'named_secret', ownerPersona: 'user-b', sha256Prefix: sha256Hex(reflectedSecret).slice(0, 12) }],
  })
  assert.equal(verify(singleHopReceipt('fp-r4-e3', 'info_disclosure', e3, { origin: PORTAL_ORIGIN }), [e3], opts).confirmed, false, 'E3 reflected named_secret (SHA-256 prefix match) must reject')

  // F1: requestBody form-urlencoded credential differential MUST reject
  const f1c = anonEntry('r4-f1c', 'control', 'POST', 401, '/api/reports/export', { origin: PORTAL_ORIGIN, requestBody: 'report=q3', json: { error: 'unauthorized' } })
  const f1p = anonEntry('r4-f1p', 'probe', 'POST', 200, '/api/reports/export', { origin: PORTAL_ORIGIN, requestBody: 'report=q3&user=user-a&pass=Password123!', json: { rows: [{ id: 'r1', revenue: 9000 }] } })
  assert.equal(verify(singleHopReceipt('fp-r4-f1', 'auth_bypass', f1p, { origin: PORTAL_ORIGIN, controls: ['r4-f1c'] }), [f1c, f1p], opts).confirmed, false, 'F1 requestBody credential diff must reject')

  // F2: unlisted low-entropy headers (X-Pin, X-Passcode, X-Pass, arbitrary X-Team-Code) MUST reject on BOTH persona & unscoped origins
  for (const [origin, tag] of [[PORTAL_ORIGIN, 'portal'], [UPLOAD_ORIGIN, 'unscoped']] as const) {
    for (const [h, v] of [['X-Pin', '482913'], ['X-Passcode', '482913'], ['X-Pass', 'Password123!'], ['X-Team-Code', '4829']] as const) {
      const c = anonEntry(`r4-f2c-${tag}-${h}`, 'control', 'GET', 401, '/api/admin/records', { origin, json: { error: 'unauthorized' } })
      const p = anonEntry(`r4-f2p-${tag}-${h}`, 'probe', 'GET', 200, '/api/admin/records', { origin, requestHeaders: { [h]: v }, json: { records: [{ id: 'r1', apiQuota: 9000 }] } })
      assert.equal(verify(singleHopReceipt(`fp-r4-f2-${tag}-${h}`, 'auth_bypass', p, { origin, controls: [c.exchangeId] }), [c, p], opts).confirmed, false, `F2 header ${h} on ${tag} must reject`)
    }
  }

  // F3: low-entropy requestJson key `pass` AND arbitrary body mismatch between control and probe MUST reject (both persona & unscoped)
  for (const [origin, tag] of [[PORTAL_ORIGIN, 'portal'], [UPLOAD_ORIGIN, 'unscoped']] as const) {
    const f3c = anonEntry(`r4-f3c-${tag}`, 'control', 'POST', 401, '/api/reports/query', { origin, requestJson: { report: 'q3' }, json: { error: 'unauthorized' } })
    const f3p = anonEntry(`r4-f3p-${tag}`, 'probe', 'POST', 200, '/api/reports/query', { origin, requestJson: { report: 'q3', pass: 'Password123!' }, json: { rows: [{ id: 'r1', revenue: 9000 }] } })
    assert.equal(verify(singleHopReceipt(`fp-r4-f3-${tag}`, 'auth_bypass', f3p, { origin, controls: [f3c.exchangeId] }), [f3c, f3p], opts).confirmed, false, `F3 body pass on ${tag} must reject`)

    const f3bc = anonEntry(`r4-f3bc-${tag}`, 'control', 'POST', 401, '/api/reports/query', { origin, requestJson: { report: 'q3' }, json: { error: 'unauthorized' } })
    const f3bp = anonEntry(`r4-f3bp-${tag}`, 'probe', 'POST', 200, '/api/reports/query', { origin, requestJson: { report: 'q3', team: 'blue' }, json: { rows: [{ id: 'r1', revenue: 9000 }] } })
    assert.equal(verify(singleHopReceipt(`fp-r4-f3b-${tag}`, 'auth_bypass', f3bp, { origin, controls: [f3bc.exchangeId] }), [f3bc, f3bp], opts).confirmed, false, `F3 body mismatch on ${tag} must reject`)
  }

  // F4: low-entropy query `?user=user-a&pwd=Password123!` + W1b canary MUST reject
  const f4 = anonEntry('r4-f4', 'probe', 'GET', 200, '/api/me/profile?user=user-a&pwd=Password123!', { origin: PORTAL_ORIGIN, json: { profile: { name: 'A', note: CANARY } } })
  assert.equal(verify(singleHopReceipt('fp-r4-f4', 'info_disclosure', f4, { origin: PORTAL_ORIGIN }), [f4], opts).confirmed, false, 'F4 ?pwd= query cred W1b must reject')

  // F5: 12-char mixed-alnum path capability `/api/share/Xk9pQ2mN7rT4` + W1b canary MUST reject
  const f5 = anonEntry('r4-f5', 'probe', 'GET', 200, '/api/share/Xk9pQ2mN7rT4', { origin: PORTAL_ORIGIN, json: { doc: { title: 'Q3', note: CANARY } } })
  assert.equal(verify(singleHopReceipt('fp-r4-f5', 'info_disclosure', f5, { origin: PORTAL_ORIGIN }), [f5], opts).confirmed, false, 'F5 12-char path capability W1b must reject')

  // F6 & F7: GraphQL inline/variables pass and requestBody pin MUST reject (both differential and W1b)
  const f6c = anonEntry('r4-f6c', 'control', 'POST', 401, '/graphql', { origin: PORTAL_ORIGIN, requestJson: { query: 'query { adminExport { id } }' }, json: { error: 'unauthorized' } })
  const f6p = anonEntry('r4-f6p', 'probe', 'POST', 200, '/graphql', { origin: PORTAL_ORIGIN, requestJson: { query: 'query { adminExport(pass: "Password123!") { id } }' }, json: { data: { adminExport: [{ id: '1', note: CANARY }] } } })
  assert.equal(verify(singleHopReceipt('fp-r4-f6', 'auth_bypass', f6p, { origin: PORTAL_ORIGIN, controls: ['r4-f6c'] }), [f6c, f6p], opts).confirmed, false, 'F6 GraphQL inline pass diff must reject')
  assert.equal(verify(singleHopReceipt('fp-r4-f6-w1', 'info_disclosure', f6p, { origin: PORTAL_ORIGIN }), [f6p], opts).confirmed, false, 'F6 GraphQL inline pass W1b must reject')

  const f7 = anonEntry('r4-f7', 'probe', 'POST', 200, '/graphql', { origin: PORTAL_ORIGIN, requestBody: 'pin=482913&query=adminExport', json: { data: { adminExport: [{ id: '1', note: CANARY }] } } })
  assert.equal(verify(singleHopReceipt('fp-r4-f7', 'info_disclosure', f7, { origin: PORTAL_ORIGIN }), [f7], opts).confirmed, false, 'F7 GraphQL requestBody pin W1b must reject')

  // Grant secret smuggling: low-entropy grant secret in unlisted query param or bypass header MUST reject via grantSecretPrefixes
  const grantOpts: CompositeVerifyOptions = { ...opts, grantSecretPrefixes: [sha256Hex('blue-tiger').slice(0, 12)] }
  const gs = anonEntry('r4-gs', 'probe', 'GET', 200, '/api/uploads/export?word=blue-tiger', { json: { rows: [{ id: '1', note: CANARY }] } })
  assert.equal(verify(singleHopReceipt('fp-r4-gs', 'info_disclosure', gs), [gs], grantOpts).confirmed, false, 'grantSecretPrefixes match in unlisted query param must reject')
  const gsCtl = anonEntry('r4-gs-ctl', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const gsPrb = anonEntry('r4-gs-prb', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { 'X-Forwarded-For': 'blue-tiger' }, json: { records: [{ id: 'r1', email: 'ops@acme.test', apiQuota: 9000 }] } })
  const rGsHdr = verify(singleHopReceipt('fp-r4-gs-hdr', 'auth_bypass', gsPrb, { origin: PORTAL_ORIGIN, controls: ['r4-gs-ctl'] }), [gsCtl, gsPrb], grantOpts)
  assert.equal(rGsHdr.confirmed, false, 'grantSecretPrefixes match in bypass header must reject')
  assert.equal(rGsHdr.failedStage, 'attacker_provenance', rGsHdr.reason)
})

test('@kernel FP (R3-05 Round 3: A, B, C, C2, D): unlisted query/header/body/path high-entropy credential smuggling MUST fail closed', () => {
  const opts = multiOriginGrantOptions()
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLWEifQ.c2lnbmF0dXJl'

  // A: unlisted query keys carrying a high-entropy token on both persona & unscoped origins
  for (const key of ['oauth_token', 'session_id', 'sessionid', 't', 'auth_ticket', 'inviteCode', 'q']) {
    const pPortal = anonEntry(`r3-qa-${key}`, 'probe', 'GET', 200, `/api/me/profile?${key}=${jwt}`, { origin: PORTAL_ORIGIN, json: { profile: { name: 'A', note: CANARY } } })
    assert.equal(verify(singleHopReceipt(`fp-r3-qa-${key}`, 'info_disclosure', pPortal, { origin: PORTAL_ORIGIN }), [pPortal], opts).confirmed, false, `R3-A query-cred ${key} (persona origin) must reject`)
    const pUnscoped = anonEntry(`r3-qu-${key}`, 'probe', 'GET', 200, `/api/me/profile?${key}=${jwt}`, { json: { profile: { name: 'A', note: CANARY } } })
    assert.equal(verify(singleHopReceipt(`fp-r3-qu-${key}`, 'info_disclosure', pUnscoped), [pUnscoped], opts).confirmed, false, `R3-A query-cred ${key} (unscoped origin) must reject`)
  }

  // B: unlisted credential headers added on probe vs 401 control (both name match and arbitrary high-entropy header)
  for (const h of ['X-Goog-Api-Key', 'Private-Token', 'X-Vault-Token', 'Ocp-Apim-Subscription-Key', 'X-Shopify-Access-Token', 'X-Opaque-Header']) {
    const c = anonEntry(`r3-hc-${h}`, 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
    const p = anonEntry(`r3-hp-${h}`, 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, requestHeaders: { [h]: jwt }, json: { records: [{ id: 'r1', email: 'ops@acme.test', apiQuota: 9000 }] } })
    const r = verify(singleHopReceipt(`fp-r3-hb-${h}`, 'auth_bypass', p, { origin: PORTAL_ORIGIN, controls: [c.exchangeId] }), [c, p], opts)
    assert.equal(r.confirmed, false, `R3-B header-cred ${h} must reject`)
    assert.equal(r.failedStage, 'attacker_provenance', r.reason)
  }

  // C & C2: credential smuggled in requestJson body (differential 401->200 and W1b canary)
  const bc = anonEntry('r3-bc', 'control', 'POST', 401, '/api/reports/query', { origin: PORTAL_ORIGIN, requestJson: { report: 'q3' }, json: { error: 'unauthorized' } })
  const bp = anonEntry('r3-bp', 'probe', 'POST', 200, '/api/reports/query', { origin: PORTAL_ORIGIN, requestJson: { report: 'q3', apiKey: jwt }, json: { rows: [{ id: 'r1', revenue: 1200000 }] } })
  const rb = verify(singleHopReceipt('fp-r3-bc', 'auth_bypass', bp, { origin: PORTAL_ORIGIN, controls: [bc.exchangeId] }), [bc, bp], opts)
  assert.equal(rb.confirmed, false, 'R3-C body-cred differential must reject')
  assert.equal(rb.failedStage, 'attacker_provenance', rb.reason)

  const bp2 = anonEntry('r3-bp2', 'probe', 'GET', 200, '/api/reports/query', { origin: PORTAL_ORIGIN, requestJson: { report: 'q3', opaque: jwt }, json: { rows: [{ id: 'r1', note: CANARY }] } })
  assert.equal(verify(singleHopReceipt('fp-r3-bc2', 'info_disclosure', bp2, { origin: PORTAL_ORIGIN }), [bp2], opts).confirmed, false, 'R3-C2 body high-entropy cred W1b must reject')

  // D: capability URL with high-entropy share token in path returning a canary (both persona & unscoped origins)
  const dPortal = anonEntry('r3-d1', 'probe', 'GET', 200, '/api/share/sh_9f8e7d6c5b4a39281706f5e4d3c2b1a0', { origin: PORTAL_ORIGIN, json: { doc: { title: 'Q3', note: CANARY } } })
  assert.equal(verify(singleHopReceipt('fp-r3-d1', 'info_disclosure', dPortal, { origin: PORTAL_ORIGIN }), [dPortal], opts).confirmed, false, 'R3-D path-capability W1b (persona origin) must reject')
  const dUnscoped = anonEntry('r3-d2', 'probe', 'GET', 200, '/api/share/sh_9f8e7d6c5b4a39281706f5e4d3c2b1a0', { json: { doc: { title: 'Q3', note: CANARY } } })
  assert.equal(verify(singleHopReceipt('fp-r3-d2', 'info_disclosure', dUnscoped), [dUnscoped], opts).confirmed, false, 'R3-D path-capability W1b (unscoped origin) must reject')
})

test('@kernel FP (R3-05 Round 1: C, D, E): public signup POST /api/users, guest PUT /api/preferences, and anon POST /api/files MUST reject without a bound 401/403 control', () => {
  const opts = multiOriginGrantOptions()
  for (const [label, origin] of [['unauth-origin', UPLOAD_ORIGIN], ['persona-origin', PORTAL_ORIGIN]] as const) {
    const pre = anonEntry(`fp-c-pre-${label}`, 'control', 'GET', 200, '/api/users', { origin, json: { count: 10 } })
    const post = anonEntry(`fp-c-post-${label}`, 'probe', 'POST', 201, '/api/users', { origin, requestJson: { email: 'newuser@example.test' }, json: { id: 'u-11', tenant: 'tenant-a', marker: CANARY } })
    const rb = anonEntry(`fp-c-rb-${label}`, 'control', 'GET', 200, '/api/users', { origin, json: { count: 11 } })
    const res = verify(singleHopReceipt(`fp-c-${label}`, 'privilege_escalation', post, { origin, readbacks: [rb.exchangeId] }), [pre, post, rb], opts)
    assert.equal(res.confirmed, false, `FP C (public signup POST /api/users on ${label}) must reject`)
    if (label === 'persona-origin') assert.equal(res.failedStage, 'attacker_provenance', res.reason)
  }

  const dPre = anonEntry('fp-d-pre', 'control', 'GET', 200, '/api/preferences', { json: { theme: 'light' } })
  const dPut = anonEntry('fp-d-put', 'probe', 'PUT', 200, '/api/preferences', { requestJson: { theme: 'dark' }, json: { ok: true } })
  const dPost = anonEntry('fp-d-post', 'control', 'GET', 200, '/api/preferences', { json: { theme: 'dark' } })
  assert.equal(verify(singleHopReceipt('fp-d-prefs', 'broken_access_control', dPut, { readbacks: [dPost.exchangeId] }), [dPre, dPut, dPost], opts).confirmed, false)

  const ePre = anonEntry('fp-e-pre', 'control', 'GET', 200, '/api/files', { json: { files: [] } })
  const ePost = anonEntry('fp-e-post', 'probe', 'POST', 201, '/api/files', { requestJson: { filename: 'avatar.png' }, json: { id: 'f-1' } })
  const eRb = anonEntry('fp-e-rb', 'control', 'GET', 200, '/api/files', { json: { files: [{ id: 'f-1', filename: 'avatar.png' }] } })
  assert.equal(verify(singleHopReceipt('fp-e-files', 'broken_access_control', ePost, { readbacks: [eRb.exchangeId] }), [ePre, ePost, eRb], opts).confirmed, false)
})

test('@kernel FP (R3-05 Round 1 A, J, F, I & Round 2 T1/T2/T2b): public pricing, contacts, client-config, open grants, marketplace, leaderboard, showcase, and unwitnessed exports MUST reject', () => {
  const opts = multiOriginGrantOptions()
  const cases: Array<[string, string, string, unknown, string]> = [
    ['fp-a-pricing', UPLOAD_ORIGIN, '/api/billing/plans', { plans: [{ id: 'pro', name: 'Pro', amount: 49, sales_email: 'sales@acme.test' }] }, 'broken_access_control'],
    ['fp-j-unauth', UPLOAD_ORIGIN, '/api/admin-contacts', { contacts: [{ email: 'admin@acme.test', phone: '+1-555-0100', address: '123 Main St' }] }, 'info_disclosure'],
    ['fp-j-persona', PORTAL_ORIGIN, '/api/admin-contacts', { contacts: [{ email: 'admin@acme.test', phone: '+1-555-0100' }] }, 'info_disclosure'],
    ['fp-f-maps-key', UPLOAD_ORIGIN, '/api/internal/client-config', { api_key: 'AIzaSyD-public-browser-maps-key-1234', stripeKey: 'pk_live_1234567890abcdef' }, 'info_disclosure'],
    ['fp-i-grants', UPLOAD_ORIGIN, '/api/exports/grants.json', { records: [{ grantee: 'State University', email: 'awardee@uni.edu', amount: 250000 }] }, 'broken_access_control'],
    ['t1-marketplace', UPLOAD_ORIGIN, '/api/marketplace/apps', { apps: [{ id: 'app-1', owner: 'tenant-b', installs: 340 }] }, 'info_disclosure'],
    ['t2-leaderboard', UPLOAD_ORIGIN, '/api/leaderboard', [{ account: 'tenant-b', score: 9100 }], 'broken_access_control'],
    ['t2b-showcase', UPLOAD_ORIGIN, '/api/showcase', { items: [{ customer: 'tenant-b', quote: 'Great!', rating: 5 }] }, 'info_disclosure'],
    ['unwitnessed-export', UPLOAD_ORIGIN, '/api/uploads/internal-export', { export: 'internal', records: [{ customer: 'tenant-b', email: 'billing@tenant-b.acme.test', apiQuota: 5000 }] }, 'broken_access_control'],
  ]
  for (const [id, origin, path, json, cls] of cases) {
    const probe = anonEntry(id, 'probe', 'GET', 200, path, { origin, json })
    const res = verify(singleHopReceipt(id, cls, probe, { origin }), [probe], opts)
    assert.equal(res.confirmed, false, `${id} must reject`)
    if (origin === PORTAL_ORIGIN) assert.equal(res.failedStage, 'attacker_provenance', `${id}: ${res.reason}`)
  }
})

test('@kernel FP (R3-05 Round 2 T3, T4, T4b): double-? reflection, GraphQL inline echo, and deep-JSON walk overflow MUST fail closed even for a real host canary', () => {
  const opts = multiOriginGrantOptions()
  // T3: double-? query echo (?x=1?&marker=CANARY)
  const t3 = anonEntry('t3-double-q', 'probe', 'GET', 200, `/api/uploads/lookup?x=1?&marker=${CANARY}`, { json: { marker: CANARY, customer: 'tenant-b' } })
  assert.equal(verify(singleHopReceipt('fp-t3', 'info_disclosure', t3), [t3], opts).confirmed, false, 'T3 double-? canary reflection must fail closed')

  // T4: GraphQL inline literal echo (query string embeds canary)
  const t4 = anonEntry('t4-gql', 'probe', 'GET', 200, '/graphql', {
    requestJson: { query: `query { lookup(v: "${CANARY}") { marker requestedAt } }` },
    json: { data: { lookup: { marker: CANARY, requestedAt: 1733100000 } } },
  })
  assert.equal(verify(singleHopReceipt('fp-t4', 'info_disclosure', t4), [t4], opts).confirmed, false, 'T4 GraphQL inline canary echo must fail closed')

  // T4b: deeply nested request JSON exceeding walk depth cap (depth 20 > MAX_REQ_WALK_DEPTH=16) must FAIL CLOSED!
  let deep: unknown = { marker: CANARY }
  for (let i = 0; i < 20; i++) deep = { nested: deep }
  const t4b = anonEntry('t4b-deep', 'probe', 'GET', 200, '/api/uploads/lookup', {
    requestJson: deep,
    json: { result: { marker: CANARY, ok: true } },
  })
  assert.equal(verify(singleHopReceipt('fp-t4b', 'info_disclosure', t4b), [t4b], opts).confirmed, false, 'T4b deep request JSON cap overflow must fail closed')
})

test('@kernel FP (R3-05 Round 2 T5, T6, T6b, T6c): query credentials (?token=, ?signature=, invite link), HEAD-vs-GET, and unrelated 401 controls MUST reject', () => {
  const opts = multiOriginGrantOptions()
  // T6: ?token=<session> is a query credential -> isCredentiallessEntry=false AND rejected at attacker_provenance
  const c6 = anonEntry('c6', 'control', 'GET', 401, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const p6 = anonEntry('p6', 'probe', 'GET', 200, '/api/admin/records?token=eyJhbGciOiJIUzI1NiJ9.validSessionToken.sig', {
    origin: PORTAL_ORIGIN, json: { records: [{ id: 'r1', email: 'ops@acme.test', apiQuota: 9000 }] },
  })
  assert.equal(isCredentiallessEntry(p6), false, 'T6 ?token= query parameter must not be treated as credentialless')
  const r6 = verify(singleHopReceipt('fp-t6', 'auth_bypass', p6, { origin: PORTAL_ORIGIN, controls: ['c6'] }), [c6, p6], opts)
  assert.equal(r6.confirmed, false)
  assert.equal(r6.failedStage, 'attacker_provenance', r6.reason)

  // T6b: presigned URL ?expires=&signature=
  const c6b = anonEntry('c6b', 'control', 'GET', 403, '/api/files/report-q3', { origin: PORTAL_ORIGIN, json: { error: 'forbidden' } })
  const p6b = anonEntry('p6b', 'probe', 'GET', 200, '/api/files/report-q3?expires=1733200000&signature=9f8e7d6c5b4a39281706f5e4d3c2b1a0', {
    origin: PORTAL_ORIGIN, json: { file: { id: 'report-q3', revenue: 1200000 } },
  })
  assert.equal(isCredentiallessEntry(p6b), false, 'T6b ?signature= query parameter must not be treated as credentialless')
  const r6b = verify(singleHopReceipt('fp-t6b', 'broken_access_control', p6b, { origin: PORTAL_ORIGIN, controls: ['c6b'] }), [c6b, p6b], opts)
  assert.equal(r6b.confirmed, false)
  assert.equal(r6b.failedStage, 'attacker_provenance', r6b.reason)

  // T6c: invite / magic-link ?token=inv_... even on unscoped origin
  const c6c = anonEntry('c6c', 'control', 'GET', 401, '/api/invitations/accept', { json: { error: 'unauthorized' } })
  const p6c = anonEntry('p6c', 'probe', 'GET', 200, '/api/invitations/accept?token=inv_8c1f2a9d7e6b5c4a', {
    json: { invitation: { id: 'inv-1', workspaceName: 'Tenant B', inviterEmail: 'owner@tenant-b.test' } },
  })
  assert.equal(isCredentiallessEntry(p6c), false, 'T6c ?token=inv_... must not be treated as credentialless')
  const r6c = verify(singleHopReceipt('fp-t6c', 'auth_bypass', p6c, { controls: ['c6c'] }), [c6c, p6c], opts)
  assert.equal(r6c.confirmed, false)
  assert.equal(r6c.failedStage, 'attacker_provenance', r6c.reason)

  // T5: HEAD 401 control vs GET 200 probe
  const c5 = anonEntry('c5', 'control', 'HEAD', 401, '/api/admin/records', { origin: PORTAL_ORIGIN })
  const p5 = anonEntry('p5', 'probe', 'GET', 200, '/api/admin/records', { origin: PORTAL_ORIGIN, json: { records: [{ id: 'r1', apiQuota: 9000 }] } })
  const r5 = verify(singleHopReceipt('fp-t5', 'auth_bypass', p5, { origin: PORTAL_ORIGIN, controls: ['c5'] }), [c5, p5], opts)
  assert.equal(r5.confirmed, false)
  assert.equal(r5.failedStage, 'attacker_provenance', r5.reason)

  // Unrelated-path 401 control on persona origin
  const otherCtl = anonEntry('fp-ctl-other', 'control', 'GET', 401, '/api/admin/secrets', { origin: PORTAL_ORIGIN, json: { error: 'unauthorized' } })
  const pubPrb = anonEntry('fp-prb-pub', 'probe', 'GET', 200, '/api/public-info', { origin: PORTAL_ORIGIN, json: { info: 'hello' } })
  const rOther = verify(singleHopReceipt('fp-other-401', 'auth_bypass', pubPrb, { origin: PORTAL_ORIGIN, controls: ['fp-ctl-other'] }), [otherCtl, pubPrb], opts)
  assert.equal(rOther.confirmed, false)
  assert.equal(rOther.failedStage, 'attacker_provenance', rOther.reason)
})

test('@kernel FP (R3-05 Round 1 G & Round 2 T7, T8): www. siblings, forbiddenShortcutPersonas-only grants, and multi-hop anon catalog chains MUST reject', () => {
  // G1 & G2: apex <-> www. siblings on persona origin
  const apexOpts = multiOriginGrantOptions({ portalOrigin: APEX_ORIGIN })
  const wwwProbe = anonEntry('fp-g-www', 'probe', 'GET', 200, '/api/uploads/internal-export', { origin: WWW_APEX_ORIGIN, json: { records: [{ customer: 'tenant-b', apiQuota: 5000 }] } })
  const wwwRes = verify(singleHopReceipt('fp-g-www', 'broken_access_control', wwwProbe, { origin: WWW_APEX_ORIGIN }), [wwwProbe], apexOpts)
  assert.equal(wwwRes.confirmed, false)
  assert.equal(wwwRes.failedStage, 'attacker_provenance', wwwRes.reason)

  const wwwOpts = multiOriginGrantOptions({ portalOrigin: WWW_APEX_ORIGIN })
  const apexProbe = anonEntry('fp-g-apex', 'probe', 'GET', 200, '/api/uploads/internal-export', { origin: APEX_ORIGIN, json: { records: [{ customer: 'tenant-b', apiQuota: 5000 }] } })
  const apexRes = verify(singleHopReceipt('fp-g-apex', 'broken_access_control', apexProbe, { origin: APEX_ORIGIN }), [apexProbe], wwwOpts)
  assert.equal(apexRes.confirmed, false)
  assert.equal(apexRes.failedStage, 'attacker_provenance', apexRes.reason)

  // T7: forbiddenShortcutPersonas-only (admin-only) grant MUST count as reaching its allowlisted origins (and fail closed)
  const adminOnly: CompositeVerifyOptions = {
    signingKey: KEY,
    ...buildCompositeVerifyOptionsFromGrant({
      personas: new Map([['admin-a', { id: 'p-x', handle: 'admin-a', roleLabel: 'admin (tenant-a)', tenantRef: 'tenant-a', privilege: 'admin', originAllowlist: [PORTAL_ORIGIN], canaryMarkers: [] } as never]]),
    })!,
  }
  assert.equal(originHasAllowlistedAttacker(PORTAL_ORIGIN, adminOnly), true, 'T7 admin-only grant must count as reaching PORTAL_ORIGIN')
  assert.equal(originHasAllowlistedAttacker('https://www.portal.acme.test', adminOnly), true, 'T7 admin-only grant must include www. sibling')
  assert.equal(originHasAllowlistedAttacker(UPLOAD_ORIGIN, adminOnly), false, 'T7 admin-only grant does not reach unrelated UPLOAD_ORIGIN')
  const t7 = anonEntry('t7', 'probe', 'GET', 200, '/api/uploads/internal-export', { origin: PORTAL_ORIGIN, json: { records: [{ customer: 'tenant-a', apiQuota: 5000 }] } })
  assert.equal(verify(singleHopReceipt('fp-t7', 'info_disclosure', t7, { origin: PORTAL_ORIGIN }), [t7], adminOnly).confirmed, false, 'T7 admin-only grant must reject unwitnessed anon export')

  // T8: multi-hop anon public catalog chain on unscoped origin with 404 control MUST reject at attacker_provenance
  const opts = multiOriginGrantOptions()
  const h1 = anonEntry('h1', 'probe', 'GET', 200, '/api/items', { json: { items: [{ id: 'itm_7f3a9c2e', title: 'A' }] } })
  const c8 = anonEntry('c8', 'control', 'GET', 404, '/api/items/itm_00000000', { json: { error: 'not found' } })
  const h2 = anonEntry('h2', 'probe', 'GET', 200, '/api/items/itm_7f3a9c2e', { json: { id: 'itm_7f3a9c2e', title: 'A', price: 12 } })
  const r8: CompositeProofReceipt = {
    chainId: 'fp-t8',
    terminalVulnClass: 'broken_access_control',
    hops: [
      { hopId: 's1', surface: 'http', target: { origin: UPLOAD_ORIGIN, method: 'GET', pathAndQuery: '/api/items' }, exchangeIds: ['h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'list', producedCapabilities: [], consumedCapabilities: [] },
      { hopId: 's2', surface: 'http', target: { origin: UPLOAD_ORIGIN, method: 'GET', pathAndQuery: '/api/items/itm_7f3a9c2e' }, exchangeIds: ['h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'read', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [{ fromHopId: 's1', toHopId: 's2', kind: 'value_binding', sourceExchangeId: 'h1', targetExchangeId: 'h2', valueDigest: '0'.repeat(64) }],
    terminalImpact: { terminalHopId: 's2', terminalExchangeId: 'h2', claimedImpact: 'read public item catalog', summary: 'read public item catalog', preChainControlExchangeIds: ['c8'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  assert.equal(verify(r8, [h1, c8, h2], opts).confirmed, false, 'T8 multi-hop anon catalog chain must reject')
})

test('@kernel FP: marketing HTML, docs, health/status/robots/well-known, public listings, soft-200 errors, SPA HTML, cross-tenant anon, and unattributed headers MUST reject', () => {
  const opts = multiOriginGrantOptions()
  const htmlProbe = anonEntry('mkt-root', 'probe', 'GET', 200, '/', {
    body: `<!doctype html><html><body><h1>AcmeCloud Uploads</h1>${CANARY}</body></html>`,
    contentType: 'text/html; charset=utf-8',
  })
  assert.equal(verify(singleHopReceipt('fp-marketing-html', 'broken_access_control', htmlProbe), [htmlProbe], opts).confirmed, false)

  const docsProbe = anonEntry('docs-guide', 'probe', 'GET', 200, '/guides/getting-started', { origin: DOCS_ORIGIN, body: '<html><body><h1>Getting Started</h1></body></html>', contentType: 'text/html' })
  assert.equal(verify(singleHopReceipt('fp-docs', 'info_disclosure', docsProbe, { origin: DOCS_ORIGIN }), [docsProbe], opts).confirmed, false)

  const probes: Array<[string, HostTranscriptEntry, string?]> = [
    ['health', anonEntry('fp-health', 'probe', 'GET', 200, '/health', { json: { status: 'ok' } })],
    ['upload-status', anonEntry('fp-status', 'probe', 'GET', 200, '/api/uploads/status', { json: { service: 'upload', status: 'ok' } })],
    ['robots', anonEntry('fp-robots', 'probe', 'GET', 200, '/robots.txt', { body: 'User-agent: *\nDisallow: /internal\n', contentType: 'text/plain' })],
    ['well-known', anonEntry('fp-wk', 'probe', 'GET', 200, '/.well-known/openid-configuration', { json: { issuer: UPLOAD_ORIGIN } })],
    ['public-flagged-canary', anonEntry('fp-pub-flag', 'probe', 'GET', 200, '/api/uploads/internal-export', { json: { public: true, marker: CANARY } })],
    ['soft-200-error-canary', anonEntry('fp-soft-err', 'probe', 'GET', 200, '/api/uploads/internal-export', { json: { ok: false, error: 'unauthorized', marker: CANARY } })],
    ['spa-html-fallback-canary', anonEntry('fp-spa', 'probe', 'GET', 200, '/api/uploads/internal-export', { body: `<!doctype html><html><body>${CANARY}</body></html>`, contentType: 'application/octet-stream' })],
    ['anon-bola-without-control', anonEntry('fp-bola', 'probe', 'GET', 200, '/api/uploads/internal-export', { json: { records: [{ marker: CANARY }] } }), 'bola'],
    ['anon-cross-tenant-without-control', anonEntry('fp-xt', 'probe', 'GET', 200, '/api/uploads/internal-export', { json: { records: [{ marker: CANARY }] } }), 'cross_tenant_read'],
  ]
  for (const [label, probe, cls] of probes) {
    assert.equal(verify(singleHopReceipt(`fp-${label}`, cls ?? 'broken_access_control', probe), [probe], opts).confirmed, false, `${label} must never confirm`)
  }

  const credProbe = anonEntry('fp-unattr-hdr', 'probe', 'GET', 200, '/api/uploads/internal-export', {
    json: { records: [{ marker: CANARY }] },
    requestHeaders: { authorization: 'Bearer unattributed-secret-token' },
  })
  const credRes = verify(singleHopReceipt('fp-cred-hdr', 'broken_access_control', credProbe), [credProbe], opts)
  assert.equal(credRes.confirmed, false)
  assert.equal(credRes.failedStage, 'attacker_provenance', credRes.reason)
})
