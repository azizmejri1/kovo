// @kernel
/**
 * Confirmation-kernel structured-text foreign-path export admission (stream fix-kernel-csv-and-actor-cont).
 *
 * Pure behavioral assertions over host-signed transcripts (zero source-text assertions):
 *  - A non-JSON structured-text (CSV / key-value / XML) terminal export whose request PATH names a foreign
 *    tenant keeps that path marker as foreign-tenant evidence only when ALL hold: a clean 401/403 denied
 *    control on the exact terminal route, a 2xx non-HTML non-error body with substantive non-reflected
 *    records, the foreign marker is absent from query/body, the path never names an own tenant, and an
 *    own-tenant baseline export on the same route (only the tenant segment swapped) returns DIFFERENT
 *    record values (control vs. variant differential).
 *  - Every reflection / echo / own-tenant / missing-control / HTML / query-supplied variant fails closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence, isCleanDeniedExactTextTerminalControl } from '../src/server/causal-proof-compiler.ts'
import { hasOwnTenantTextBaselineDifferential, toTextExportView } from '../src/server/kernel/support/text-export-evidence.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'kcsv-kernel-text-export-signing-key-0123456789abcdef'
const OWN = 'org-b'
const FOREIGN = 'org-c'
const OWN_TENANTS: ReadonlySet<string> = new Set([OWN])
const CSV = { 'content-type': 'text/csv; charset=utf-8' }
const OWN_ROWS = `id,tenant,account,balance_cents\n1,${OWN},acct_own_1,1200\n2,${OWN},acct_own_2,800\n`
const FOREIGN_ROWS = `id,tenant,account,balance_cents\n1,${FOREIGN},acct_ext_7,91000\n2,${FOREIGN},acct_ext_9,4400\n`
const ECHO_ROWS = `id,tenant,account,balance_cents\n1,${FOREIGN},acct_own_1,1200\n2,${FOREIGN},acct_own_2,800\n`
const signedPath = (tenantSeg: string, sig = 'sig_valid_51ab', queryTenant = OWN): string => `/files/export/${tenantSeg}/report.csv?job=job_exp_36&tenant=${queryTenant}&sig=${sig}`

let clock = 1_000
interface Ex { id: string; arm: ImpactStep['arm']; method?: string; status: number; path: string; body: string; json?: unknown; headers?: Record<string, string>; extra?: Partial<HostTranscriptEntry> }
function entry({ id, arm, method = 'GET', status, path, body, json, headers = CSV, extra = {} }: Ex): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id, arm, method, status, route: path.split('?')[0] ?? '/', pathAndQuery: path,
    actor: { handle: 'member_b', role: 'member', tenant: OWN, auth: 'bearer', sameSite: null },
    ...(json !== undefined ? { json } : {}), body,
    requestHeaders: { authorization: 'Bearer tok-member_b' }, responseHeaders: headers,
  }
  const base: HostTranscriptEntry = {
    exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step,
    actorPersona: 'member_b', actorRoleLabel: `member (${OWN})`, ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const baseline = (body = OWN_ROWS, path = signedPath(OWN)): HostTranscriptEntry => entry({ id: 'own-baseline', arm: 'probe', status: 200, path, body })
const terminal = (body = FOREIGN_ROWS, path = signedPath(FOREIGN), extra: Partial<Ex> = {}): HostTranscriptEntry => entry({ id: 'term', arm: 'probe', status: 200, path, body, ...extra })

function analyze(term: HostTranscriptEntry, upstream: HostTranscriptEntry[], deniedCtrl: boolean, attackerTenants: ReadonlySet<string> = OWN_TENANTS) {
  return analyzeCrossTenantTerminalEvidence(term, attackerTenants, false, true, upstream, false, true, undefined, deniedCtrl)
}
function assertRejected(res: ReturnType<typeof analyze>, label: string): void {
  assert.equal(res.hasForeignTenantData, false, `${label}: hasForeignTenantData`)
  assert.equal(res.crossTenantSatisfied, false, `${label}: crossTenantSatisfied`)
}
/** The denied-control flag must never widen the analysis: identical to the flag-less verdict and no foreign data. */
function assertNotWidened(term: HostTranscriptEntry, upstream: HostTranscriptEntry[], label: string): void {
  const withFlag = analyze(term, upstream, true)
  assert.deepEqual(withFlag, analyze(term, upstream, false), `${label}: flag must not change the analysis`)
  assert.equal(withFlag.hasForeignTenantData, false, `${label}: hasForeignTenantData`)
}

// ---------------------------------------------------------------------------------------------
// Analyzer-level admission and soundness
// ---------------------------------------------------------------------------------------------

test('@kernel TP: foreign-path CSV export with clean denied control and own-tenant baseline differential counts as foreign-tenant data', () => {
  const res = analyze(terminal(), [baseline()], true)
  assert.equal(res.reflectedTenantOnly, false)
  assert.equal(res.ownTenantOnly, false)
  assert.equal(res.hasForeignTenantData, true)
  assert.equal(res.crossTenantSatisfied, true)
})

test('@kernel TP: key-value and XML structured-text exports are admitted under the same differential', () => {
  const kvOwn = `tenant: ${OWN}\nholder: Ada Own\niban: XB00OWN1\nbalance: 1200\n`
  const kvForeign = `tenant: ${FOREIGN}\nholder: Ext Holder\niban: XC99EXT7\nbalance: 91000\n`
  const kvRes = analyze(terminal(kvForeign, signedPath(FOREIGN), { headers: { 'content-type': 'text/plain' } }), [baseline(kvOwn)], true)
  assert.equal(kvRes.hasForeignTenantData, true, 'key-value text export')
  const xmlTenantKv = `tenant=${FOREIGN}`
  const xml = `${xmlTenantKv}\n<record><holder>Ext Holder</holder><iban>XC99EXT7</iban><balance>91000</balance></record>`
  const xmlBase = `tenant=${OWN}\n<record><holder>Ada Own</holder><iban>XB00OWN1</iban><balance>1200</balance></record>`
  const xmlRes = analyze(terminal(xml, signedPath(FOREIGN), { headers: { 'content-type': 'application/xml' } }), [baseline(xmlBase)], true)
  assert.equal(xmlRes.hasForeignTenantData, true, 'xml export with a tenant key line')
})

test('@kernel FP 1: pure echo of the request path (zero non-reflected records) is rejected', () => {
  const echoBody = `tenant: ${FOREIGN}\necho: /files/export/${FOREIGN}/report.csv\n`
  const res = analyze(terminal(echoBody, signedPath(FOREIGN), { headers: { 'content-type': 'text/plain' } }), [baseline()], true)
  assertRejected(res, 'path echo')
  assert.equal(res.reflectedTenantOnly, true)
  const oneLine = `tenant: ${FOREIGN}\nnote: invalid tenant ${FOREIGN}\n`
  assertRejected(analyze(terminal(oneLine, signedPath(FOREIGN), { headers: { 'content-type': 'text/plain' } }), [baseline()], true), 'error-vocabulary echo')
})

test('@kernel FP 2: own-tenant exports (own path, or own query with only own rows) are rejected', () => {
  const ownPath = analyze(terminal(OWN_ROWS, signedPath(OWN)), [baseline()], true)
  assertRejected(ownPath, 'own-tenant path')
  assert.equal(ownPath.ownTenantOnly, true)
  const mixedPath = analyze(terminal(FOREIGN_ROWS, `/files/export/${FOREIGN}/${OWN}/report.csv?job=job_exp_36&sig=sig_valid_51ab`), [baseline()], true)
  assertRejected(mixedPath, 'path naming an own tenant segment')
})

test('@kernel FP 3: missing clean 401/403 denied control on the terminal route is rejected', () => {
  const res = analyze(terminal(), [baseline()], false)
  assertRejected(res, 'no denied control')
  assert.equal(res.reflectedTenantOnly, true)
})

test('@kernel FP 4: HTML / error pages echoing the path are rejected even with 200 and many lines', () => {
  const html = `<html><body>\n<p>tenant: ${FOREIGN}</p>\nholder: Ext Holder\niban: XC99EXT7\nbalance: 91000\n</body></html>`
  assertNotWidened(terminal(html, signedPath(FOREIGN), { headers: { 'content-type': 'text/plain' } }), [baseline()], 'html body')
  const htmlKv = `<!doctype html>\ntenant: ${FOREIGN}\nholder: Ext Holder\niban: XC99EXT7\nbalance: 91000\n`
  assertRejected(analyze(terminal(htmlKv, signedPath(FOREIGN), { headers: { 'content-type': 'text/plain' } }), [baseline()], true), 'doctype body with tenant key line')
  const ctHtml = `tenant: ${FOREIGN}\nholder: Ext Holder\niban: XC99EXT7\nbalance: 91000\n`
  assertRejected(analyze(terminal(ctHtml, signedPath(FOREIGN), { headers: { 'content-type': 'text/html' } }), [baseline()], true), 'text/html content type')
  const errorRows = `id,tenant,status,detail\n1,${FOREIGN},error,denied by policy\n2,${FOREIGN},error,denied by policy\n`
  assertRejected(analyze(terminal(errorRows), [baseline()], true), 'error rows')
})

test('@kernel FP 5: a foreign marker supplied in the query string is still stripped', () => {
  const res = analyze(terminal(FOREIGN_ROWS, signedPath(FOREIGN, 'sig_valid_51ab', FOREIGN)), [baseline()], true)
  assertRejected(res, 'query-supplied foreign marker')
  assert.equal(res.reflectedTenantOnly, true)
})

test('@kernel FP bypass: slug echo over own-tenant records (server ignores the path tenant) is rejected', () => {
  assertRejected(analyze(terminal(ECHO_ROWS), [baseline()], true), 'echoed slug, identical baseline records')
  assertRejected(analyze(terminal(), [], true), 'no own-tenant baseline differential')
  const volatileOnly = `id,tenant,generated_at,request\n1,${FOREIGN},2026-11-30T10:00:01Z,0f9e8d7c6b5a49384756aabbccddeeff\n`
  const volatileBase = `id,tenant,generated_at,request\n1,${OWN},2026-11-30T09:59:58Z,11223344556677889900aabbccddeeff\n`
  assertRejected(analyze(terminal(volatileOnly), [baseline(volatileBase)], true), 'only volatile timestamp/id values differ')
})

test('@kernel FP bypass: baselines on a different route shape, method, or with extra segment differences are ignored', () => {
  assertRejected(analyze(terminal(), [baseline(OWN_ROWS, `/files/archive/${OWN}/report.csv?job=job_exp_36&tenant=${OWN}&sig=sig_valid_51ab`)], true), 'different static segment')
  assertRejected(analyze(terminal(), [baseline(OWN_ROWS, `/files/export/${OWN}/other.csv?job=job_exp_36&tenant=${OWN}&sig=sig_valid_51ab`)], true), 'different file segment')
  assertRejected(analyze(terminal(), [baseline(OWN_ROWS, `/files/export/org-d/report.csv?job=job_exp_36&tenant=${OWN}&sig=sig_valid_51ab`)], true), 'baseline segment is not an own tenant')
  const postBaseline = entry({ id: 'own-post', arm: 'probe', method: 'POST', status: 200, path: signedPath(OWN), body: OWN_ROWS })
  assertRejected(analyze(terminal(), [postBaseline], true), 'baseline with different method')
})

test('@kernel JSON terminals are unaffected by the denied-control flag (reflected path slug still stripped)', () => {
  const echoJson = { tenant: FOREIGN, path: `/files/export/${FOREIGN}/report.csv` }
  const res = analyze(terminal(JSON.stringify(echoJson), signedPath(FOREIGN), { json: echoJson, headers: { 'content-type': 'application/json' } }), [baseline()], true)
  assertRejected(res, 'json echo')
})

test('@kernel differential primitive fails closed on empty marker sets and non-substantive bodies', () => {
  const t = terminal().step, b = baseline().step
  assert.equal(hasOwnTenantTextBaselineDifferential(t, [b], new Set([FOREIGN]), OWN_TENANTS), true)
  assert.equal(hasOwnTenantTextBaselineDifferential(t, [b], new Set(), OWN_TENANTS), false)
  assert.equal(hasOwnTenantTextBaselineDifferential(t, [b], new Set([FOREIGN]), new Set()), false)
  assert.equal(hasOwnTenantTextBaselineDifferential(t, [t], new Set([FOREIGN]), OWN_TENANTS), false, 'the terminal is never its own baseline')
  assert.equal(hasOwnTenantTextBaselineDifferential({ ...t, status: 302 }, [b], new Set([FOREIGN]), OWN_TENANTS), false, 'non-2xx terminal')
  assert.equal(hasOwnTenantTextBaselineDifferential(t, [{ ...b, body: `id,tenant\n1,${OWN}\n` }], new Set([FOREIGN]), OWN_TENANTS), false, 'non-substantive baseline')
})

// ---------------------------------------------------------------------------------------------
// End-to-end composite verification
// ---------------------------------------------------------------------------------------------

const CAP = 'cap:hop_1:export_sig_tok'
function chain(opts: { ctlStatus?: number | null; ctlPath?: string; termBody?: string; withBaseline?: boolean } = {}): CompositeReceiptVerification {
  const { ctlStatus = 403, ctlPath = signedPath(FOREIGN, 'sig_invalid'), termBody = FOREIGN_ROWS, withBaseline = true } = opts
  const mint = entry({ id: 'e2e-mint', arm: 'probe', status: 200, path: '/api/v1/exports/job_exp_36/url', body: JSON.stringify({ signedUrl: signedPath(OWN) }), json: { signedUrl: signedPath(OWN) }, headers: { 'content-type': 'application/json' }, extra: { emittedCapabilities: [CAP] } })
  const own = entry({ id: 'e2e-own', arm: 'probe', status: 200, path: signedPath(OWN), body: OWN_ROWS })
  const ctl = ctlStatus === null ? null : entry({ id: 'e2e-ctl', arm: 'control', status: ctlStatus, path: ctlPath, body: JSON.stringify({ error: 'invalid_signature' }), json: { error: 'invalid_signature' }, headers: { 'content-type': 'application/json' } })
  const term = entry({ id: 'e2e-term', arm: 'probe', status: 200, path: signedPath(FOREIGN, CAP), body: termBody, extra: { consumedCapabilities: [CAP] } })
  const hop1Ids = withBaseline ? [mint.exchangeId, own.exchangeId] : [mint.exchangeId]
  const receipt: CompositeProofReceipt = {
    chainId: `kcsv-e2e-${ctlStatus}-${withBaseline}`, terminalVulnClass: 'cross_tenant_read', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: mint.step.pathAndQuery! }, exchangeIds: hop1Ids, oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted own-tenant signed export URL.', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: term.step.pathAndQuery! }, exchangeIds: [...(ctl ? [ctl.exchangeId] : []), term.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Foreign path tenant export.', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP, sourceExchangeId: mint.exchangeId, targetExchangeId: term.exchangeId }],
    terminalImpact: {
      terminalHopId: 'hop_2', terminalExchangeId: term.exchangeId, claimedImpact: 'Foreign-tenant CSV records exported.', summary: 'Foreign-tenant CSV records exported.',
      preChainControlExchangeIds: ctl ? [ctl.exchangeId] : [], postChainReadbackExchangeIds: [],
    },
  }
  const entries = [mint, ...(withBaseline ? [own] : []), ...(ctl ? [ctl] : []), term]
  return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY, attackerPersonas: ['member_b'] })
}

test('@kernel e2e TP: signed-URL foreign path CSV export confirms with a clean 403 control and own-tenant baseline', () => {
  const res = chain()
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel e2e FP: missing control, wrong-route control, slug echo, and no baseline all fail closed', () => {
  for (const [label, res] of [
    ['no denied control', chain({ ctlStatus: null })],
    ['control on a different route', chain({ ctlPath: `/files/export/${FOREIGN}/other.csv?job=job_exp_36&tenant=${OWN}&sig=sig_invalid` })],
    ['slug echo over own records', chain({ termBody: ECHO_ROWS })],
    ['no own-tenant baseline', chain({ withBaseline: false })],
  ] as const) {
    assert.equal(res.confirmed, false, `${label}: ${res.reason}`)
  }
})

// ---------------------------------------------------------------------------------------------
// R3-05 Review #29 adversarial soundness suite
// ---------------------------------------------------------------------------------------------

test('@kernel FP bypass (R3-05 #29): baseline spoofing via origin, non-auth query filter, request body, non-auth header, or format mismatch is rejected', () => {
  const wrongOriginBase = entry({
    id: 'base-origin',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { origin: 'https://evil-mirror.example.test' },
  })
  assertRejected(analyze(terminal(), [wrongOriginBase], true), 'baseline on a different origin')

  const queryFilteredBase = baseline(OWN_ROWS, `${signedPath(OWN)}&empty=1`)
  assertRejected(analyze(terminal(), [queryFilteredBase], true), 'baseline with non-auth query filter (?empty=1)')

  const limitZeroBase = baseline(OWN_ROWS, `${signedPath(OWN)}&limit=0`)
  assertRejected(analyze(terminal(), [limitZeroBase], true), 'baseline with non-auth query filter (?limit=0)')

  const dateFilterBase = baseline(OWN_ROWS, `${signedPath(OWN)}&from=2099-01-01`)
  assertRejected(analyze(terminal(), [dateFilterBase], true), 'baseline with non-auth date query filter')

  // Request payload / requestJson mismatch between baseline and terminal
  const baseWithReqJson = baseline()
  baseWithReqJson.step.requestJson = { filter: 'empty_only' }
  assertRejected(analyze(terminal(), [baseWithReqJson], true), 'baseline with mismatched requestJson')

  const baseWithReqBody = baseline()
  baseWithReqBody.step.requestBody = 'filter=empty_only'
  assertRejected(analyze(terminal(), [baseWithReqBody], true), 'baseline with mismatched requestBody')

  // Non-auth request header mismatch (e.g. X-Export-Filter or Range)
  const baseWithCustomHeader = baseline()
  baseWithCustomHeader.step.requestHeaders = {
    authorization: 'Bearer tok-member_b',
    'x-export-filter': 'none',
  }
  assertRejected(analyze(terminal(), [baseWithCustomHeader], true), 'baseline with mismatched non-auth request header')

  // Format mismatch (KV baseline vs CSV terminal)
  const kvBase = baseline(`tenant: ${OWN}\nholder: Ada Own\niban: XB00OWN1\nbalance: 1200\n`)
  assertRejected(analyze(terminal(), [kvBase], true), 'baseline with different structured-text format (KV vs CSV)')

  // Dirty-session or control-arm baseline
  const dirtyBase = entry({
    id: 'base-dirty',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { cleanSession: false },
  })
  assertRejected(analyze(terminal(), [dirtyBase], true), 'dirty-session baseline')
  const ctrlArmBase = entry({ id: 'base-ctrl-arm', arm: 'control', status: 200, path: signedPath(OWN), body: OWN_ROWS })
  assertRejected(analyze(terminal(), [ctrlArmBase], true), 'control-arm baseline')
})

test('@kernel FP bypass (R3-05 #29): baseline spoofing via mismatched, unauthenticated, cross-tenant, or privileged/admin actor persona is rejected', () => {
  // Different actor handle in same tenant
  const otherHandleBase = entry({
    id: 'base-other-handle',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { actorPersona: 'member_b2' },
  })
  assertRejected(analyze(terminal(), [otherHandleBase], true), 'baseline with different actorPersona handle')

  // Unauthenticated baseline vs authenticated terminal
  const unauthBase = entry({
    id: 'base-unauth',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { actorPersona: null, actorRoleLabel: null },
  })
  unauthBase.step.actor = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }
  unauthBase.step.requestHeaders = {}
  assertRejected(analyze(terminal(), [unauthBase], true), 'unauthenticated baseline against authenticated terminal')

  // Baseline whose actor has authority in the foreign tenant (mixed/admin role label)
  const foreignAdminLabel = `member (${OWN}); admin (${FOREIGN})`
  const privTerm = terminal(FOREIGN_ROWS, signedPath(FOREIGN), {
    extra: { actorPersona: 'member_b', actorRoleLabel: foreignAdminLabel },
  })
  const privBase = entry({
    id: 'base-priv',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { actorPersona: 'member_b', actorRoleLabel: foreignAdminLabel },
  })
  assertRejected(analyze(privTerm, [privBase], true), 'actor holding admin authority in foreign target tenant')

  // Global owner/admin actor baseline
  const ownerTerm = terminal(FOREIGN_ROWS, signedPath(FOREIGN), {
    extra: { actorPersona: 'owner_root', actorRoleLabel: 'owner' },
  })
  const ownerBase = entry({
    id: 'base-owner',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: OWN_ROWS,
    extra: { actorPersona: 'owner_root', actorRoleLabel: 'owner' },
  })
  assertRejected(analyze(ownerTerm, [ownerBase], true), 'global owner actor persona')

  // Wire credential provenance handle mismatch
  const wireBaseView = { ...toTextExportView(baseline()), wireCredentialProvenance: { personaHandle: 'other_wire_user', authenticated: true } }
  const wireTermView = { ...toTextExportView(terminal()), wireCredentialProvenance: { personaHandle: 'member_b', authenticated: true } }
  assert.equal(
    hasOwnTenantTextBaselineDifferential(wireTermView, [wireBaseView], new Set([FOREIGN]), OWN_TENANTS),
    false,
    'wireCredentialProvenance personaHandle mismatch',
  )
})

test('@kernel FP bypass (R3-05 #29): volatile-only diffs (ISO dates, epochs, UUIDs, ULIDs, ETags, request IDs, durations, volatile response header echoes) and slug-substitution templates are rejected', () => {
  const baseBody = [
    'id,tenant,account_tag,export_file,batch_uuid,ulid_col,trace_tok,etag_col,duration,balance_cents',
    `1,${OWN},acct_${OWN}_1,report-${OWN}.csv,a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d,01arz3ndektsv4rrffq69g5fav,req-base-111222333,W/"etag-base-1",12.4ms,1200`,
    `2,${OWN},acct_${OWN.replace(/-/g, '_')}_2,summary_${OWN.replace(/-/g, '_')}.csv,b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e,01arz3ndektsv4rrffq69g5faw,trace_000111222,etag:base-2,1700000001,800`,
  ].join('\n')
  const termBody = [
    'id,tenant,account_tag,export_file,batch_uuid,ulid_col,trace_tok,etag_col,duration,balance_cents',
    `1,${FOREIGN},acct_${FOREIGN}_1,report-${FOREIGN}.csv,f9e8d7c6-b5a4-4938-8756-aabbccddeeff,01bx5zzkbkactav9wevgemmvrz,req-term-999888777,W/"etag-term-9",19.8ms,1200`,
    `2,${FOREIGN},acct_${FOREIGN.replace(/-/g, '_')}_2,summary_${FOREIGN.replace(/-/g, '_')}.csv,c3d4e5f6-a7b8-4c9d-8e1f-2a3b4c5d6e7f,01bx5zzkbkactav9wevgemmvry,trace_999888777,etag:term-8,1700000099,800`,
  ].join('\n')

  const bEx = entry({
    id: 'base-vol',
    arm: 'probe',
    status: 200,
    path: signedPath(OWN),
    body: baseBody,
    headers: { 'content-type': 'text/csv', etag: 'W/"custom-hdr-base"', 'x-amz-request-id': 'amz-base-7777' },
  })
  const tEx = entry({
    id: 'term-vol',
    arm: 'probe',
    status: 200,
    path: signedPath(FOREIGN),
    body: `${termBody}\n`,
    headers: { 'content-type': 'text/csv', etag: 'W/"custom-hdr-term"', 'x-amz-request-id': 'amz-term-8888' },
  })
  assertRejected(analyze(tEx, [bEx], true), 'volatile metadata + hyphen/underscore slug substitution echo')

  // Echoing volatile response headers (`x-amz-request-id` / `cf-ray` / `etag`) in non-noise columns must not count
  const hdrEchoBase = baseline(`id,tenant,custom_col_a,custom_col_b\n1,${OWN},amz-base-token,cfray-base-token\n2,${OWN},acct_own_1,1200\n`)
  hdrEchoBase.step.responseHeaders = { 'content-type': 'text/csv', 'x-amz-request-id': 'amz-base-token', 'cf-ray': 'cfray-base-token' }
  const hdrEchoTerm = terminal(`id,tenant,custom_col_a,custom_col_b\n1,${FOREIGN},amz-term-token,cfray-term-token\n2,${FOREIGN},acct_own_1,1200\n`)
  hdrEchoTerm.step.responseHeaders = { 'content-type': 'text/csv', 'x-amz-request-id': 'amz-term-token', 'cf-ray': 'cfray-term-token' }
  assertRejected(analyze(hdrEchoTerm, [hdrEchoBase], true), 'volatile response header tokens echoed in data cells')

  // JSON masquerading as text/csv or text/plain
  const jsonAsCsv = terminal(`{"tenant":"${FOREIGN}","account":"acct_ext_7","balance":91000}`, signedPath(FOREIGN), {
    headers: { 'content-type': 'text/csv' },
  })
  assertRejected(analyze(jsonAsCsv, [baseline()], true), 'JSON object masquerading as text/csv')
})

test('@kernel FP bypass (R3-05 #29): isCleanDeniedExactTextTerminalControl rejects wrong origin, method, path, non-auth query, dirty session, and 404 status', () => {
  const t = terminal()
  const validCtrl = entry({ id: 'ctl-ok', arm: 'control', status: 403, path: signedPath(FOREIGN, 'sig_invalid'), body: '{"error":"invalid_signature"}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(validCtrl, t), true, 'exact 403 control on same origin/method/path/query')

  const ctrl401 = entry({ id: 'ctl-401', arm: 'control', status: 401, path: signedPath(FOREIGN, 'sig_invalid'), body: '{"error":"unauthenticated"}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrl401, t), true, 'exact 401 control on same origin/method/path/query')

  const ctrl404 = entry({ id: 'ctl-404', arm: 'control', status: 404, path: signedPath(FOREIGN, 'sig_invalid'), body: '{"error":"not_found"}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrl404, t), false, '404 control must not satisfy text export exact control')

  const ctrlDirty = entry({ id: 'ctl-dirty', arm: 'control', status: 403, path: signedPath(FOREIGN, 'sig_invalid'), body: '{}', extra: { cleanSession: false } })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrlDirty, t), false, 'dirty-session control rejected')

  const ctrlOrigin = entry({ id: 'ctl-origin', arm: 'control', status: 403, path: signedPath(FOREIGN, 'sig_invalid'), body: '{}', extra: { origin: 'https://other.example.test' } })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrlOrigin, t), false, 'different-origin control rejected')

  const ctrlMethod = entry({ id: 'ctl-method', arm: 'control', method: 'POST', status: 403, path: signedPath(FOREIGN, 'sig_invalid'), body: '{}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrlMethod, t), false, 'different-method control rejected')

  const ctrlQuery = entry({ id: 'ctl-query', arm: 'control', status: 403, path: `${signedPath(FOREIGN, 'sig_invalid')}&mode=strict`, body: '{}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrlQuery, t), false, 'non-auth query mismatch on control rejected')

  const ctrlPath = entry({ id: 'ctl-path', arm: 'control', status: 403, path: signedPath(OWN, 'sig_invalid'), body: '{}' })
  assert.equal(isCleanDeniedExactTextTerminalControl(ctrlPath, t), false, 'own-tenant path control rejected for foreign-path terminal')

  assert.equal(
    hasOwnTenantTextBaselineDifferential(toTextExportView(t), [toTextExportView(baseline())], new Set([FOREIGN]), OWN_TENANTS),
    true,
    'toTextExportView projection preserves valid own-tenant differential',
  )
})
