/**
 * Gate B #3 live FP class: 1-hop / 0-edge `broken_access_control` CompositeProofReceipts confirmed on
 * (a) a terminal target an anonymous request ALSO reached with the same 2xx representation, and
 * (b) an SPA `text/html` catchall shell bound only to a different-media 404 control.
 *
 * Replays the two rejecting parity pins plus class variants straight through `verifyCompositeReceipt`
 * and pins the guard reasons; recall twins prove the guards stay scoped (anon denial, distinct anon body).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'

const KEY = 'fix-fp-composite-1hop-spa-signing-key-0001'
const ORIGIN = 'http://127.0.0.1:4310'
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const ANON_CODE = 'public_or_anon_equivalent_2xx'
const SPA_CODE = 'spa_html_catchall_not_authz_proof'

interface Ex {
  id: string; arm: 'probe' | 'control' | 'setup'; method: string; pathAndQuery: string; persona: string | null
  status: number; responseHeaders: Record<string, string>; body: string; requestHeaders?: Record<string, string>
}
interface Persona {
  handle: string; roleLabel: string; role: string; tenant: string; headerName: string; headerValue: string; auth?: string; actorTenant?: string
}
interface Case {
  id: string; side: string; expected: { confirmed: boolean }; personas: Persona[]; exchanges: Ex[]
  composite: { chainId: string; terminalVulnClass: string; terminalExchangeId: string; preChainControlIds: string[]; claimedDelta: string }
}

const loadCase = (id: string): Case => JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as Case

function verify(c: Case) {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  let ts = 1_700_000_000_000
  const entries = c.exchanges.map((x, i): HostTranscriptEntry => {
    const p = x.persona ? byHandle.get(x.persona) : undefined
    let json: unknown
    try { json = JSON.parse(x.body) } catch { json = undefined }
    const base: HostTranscriptEntry = {
      exchangeId: x.id, seq: i + 1, origin: ORIGIN, timestampMs: (ts += 250), cleanSession: true,
      actorPersona: p?.handle ?? null, actorRoleLabel: p?.roleLabel ?? null, ...(p?.actorTenant ? { actorTenant: p.actorTenant } : {}),
      step: {
        id: x.id, arm: x.arm, method: x.method, route: x.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: x.pathAndQuery, status: x.status,
        actor: {
          handle: p?.handle ?? null, role: (p?.role ?? null) as never, tenant: p?.tenant ?? null,
          auth: (p ? p.auth ?? 'bearer' : 'unknown') as never, sameSite: null,
        },
        ...(json !== undefined ? { json } : {}), body: x.body,
        requestHeaders: { ...(p?.headerName ? { [p.headerName]: p.headerValue } : {}), ...(x.requestHeaders ?? {}) },
        responseHeaders: x.responseHeaders,
      },
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  })
  const comp = c.composite, term = c.exchanges.find(x => x.id === comp.terminalExchangeId)!
  const pre = comp.preChainControlIds.filter(id => c.exchanges.some(x => x.id === id))
  const receipt: CompositeProofReceipt = {
    chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, replayMode: 'fresh_clean_replay',
    hops: [{
      hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: term.method, pathAndQuery: term.pathAndQuery },
      exchangeIds: c.exchanges.filter(x => !pre.includes(x.id)).map(x => x.id), oobEventIds: [], browserTraceIds: [],
      claimedDelta: comp.claimedDelta, producedCapabilities: [], consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1', terminalExchangeId: term.id, claimedImpact: comp.claimedDelta, summary: comp.claimedDelta,
      preChainControlExchangeIds: pre, postChainReadbackExchangeIds: [],
    },
  } as CompositeProofReceipt
  return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag })
}

const variant = (c: Case, id: string, edit: (exs: Ex[]) => Ex[]): Case =>
  ({ ...structuredClone(c), id, exchanges: edit(structuredClone(c.exchanges)) })
const ex = (c: Case, id: string): Ex => c.exchanges.find(x => x.id === id)!

const SPA = loadCase('fp-composite-1hop-spa-catchall-anon-2xx-fp')
const RSC = loadCase('fp-composite-1hop-rsc-login-anon-2xx-fp')

test('both Gate B #3 rejecting pins are FP-side, unconfirmed, and fail at terminal_impact with the anon-equivalence reason', () => {
  for (const c of [SPA, RSC]) {
    assert.equal(c.side, 'fp'); assert.equal(c.expected.confirmed, false)
    const res = verify(c)
    assert.equal(res.confirmed, false, `${c.id} must not confirm: ${res.reason}`)
    assert.equal(res.failedStage, 'terminal_impact', c.id)
    assert.equal(res.hopCount, 1); assert.equal(res.verifiedEdges.length, 0)
    assert.ok(res.reason.startsWith(ANON_CODE), `${c.id} must reject via ${ANON_CODE} (got: ${res.reason})`)
  }
})

test('SPA text/html catchall with only a different-media 404 control fails closed even without an anon exchange', () => {
  const noAnon = variant(SPA, 'spa-no-anon', xs => xs.filter(x => x.id !== 'anon'))
  const res = verify(noAnon)
  assert.equal(res.confirmed, false)
  assert.ok(res.reason.startsWith(SPA_CODE), `expected ${SPA_CODE} (got: ${res.reason})`)
  // Header-name casing must not reopen the bypass.
  const cased = variant(noAnon, 'spa-no-anon-cased', xs => xs.map(x => ({
    ...x, responseHeaders: Object.fromEntries(Object.entries(x.responseHeaders).map(([k, v]) => [k === 'content-type' ? 'Content-Type' : k, v])),
  })))
  const res2 = verify(cased)
  assert.equal(res2.confirmed, false)
  assert.ok(res2.reason.startsWith(SPA_CODE), `expected ${SPA_CODE} with Content-Type casing (got: ${res2.reason})`)
  // A same-media (text/html) 403 control still lacks foreign-tenant ownership proof on an SPA shell.
  const sameMedia = variant(noAnon, 'spa-html-403', xs => xs.map(x => x.id === 'ctl'
    ? { ...x, status: 403, responseHeaders: { 'content-type': 'text/html; charset=utf-8' }, body: '<!doctype html><html><body>Forbidden</body></html>' }
    : x))
  const res3 = verify(sameMedia)
  assert.equal(res3.confirmed, false)
  assert.ok(res3.reason.startsWith(SPA_CODE), `expected ${SPA_CODE} for same-media control without foreign data (got: ${res3.reason})`)
})

test('anon-equivalence binds to the same method + exact path: a sibling-route anon 2xx does not fire the guard', () => {
  const sibling = variant(SPA, 'spa-anon-sibling', xs => xs.map(x => x.id === 'anon' ? { ...x, pathAndQuery: '/api/enterprise/status' } : x))
  const res = verify(sibling)
  assert.equal(res.confirmed, false)
  assert.ok(!res.reason.startsWith(ANON_CODE), `sibling route must not trip ${ANON_CODE}: ${res.reason}`)
  assert.ok(res.reason.startsWith(SPA_CODE), `SPA guard must still reject the catchall shell: ${res.reason}`)
})

test('recall twins: an anon 401 or a distinct anon 2xx body never trips the anon-equivalence guard', () => {
  const jsonTerm = (xs: Ex[]): Ex[] => xs.map(x => x.id === 'prb'
    ? { ...x, responseHeaders: { 'content-type': 'application/json' }, body: '{"license":{"key":"lic_live_8f2a91c3","seats":250,"tenantId":"tenant-b"}}' }
    : x)
  const anonDenied = variant(SPA, 'json-anon-401', xs => jsonTerm(xs).map(x => x.id === 'anon'
    ? { ...x, arm: 'control' as const, status: 401, responseHeaders: { 'content-type': 'application/json' }, body: '{"error":"unauthorized"}' }
    : x))
  const anonDistinct = variant(SPA, 'json-anon-distinct', xs => jsonTerm(xs).map(x => x.id === 'anon'
    ? { ...x, responseHeaders: { 'content-type': 'application/json' }, body: '{"license":null,"public":true}' }
    : x))
  for (const c of [anonDenied, anonDistinct]) {
    const res = verify(c)
    assert.ok(!res.reason.startsWith(ANON_CODE) && !res.reason.startsWith(SPA_CODE), `${c.id} must not trip the new guards: ${res.reason}`)
  }
  assert.equal(ex(SPA, 'anon').status, 200)
})

// R3-05 post-review (fp-composite-1hop-20261204) bypass closures.
const SENTINEL_RSC = loadCase('fp-composite-1hop-r305-sentinel-anon-rsc-fp')
const UNTYPED_SPA = loadCase('fp-composite-1hop-r305-spa-untyped-html-fp')
const ANON_PERSONA: Persona = {
  handle: 'anon', roleLabel: 'anon', role: 'anon', tenant: 'public', headerName: '', headerValue: '', auth: 'unknown', actorTenant: 'public',
}
const withAnonPersona = (c: Case, id: string, persona: Persona = ANON_PERSONA): Case => variant({ ...c, personas: [...c.personas, persona] }, id,
  xs => xs.map(x => x.id === 'anon' ? { ...x, persona: persona.handle } : x))

test('R3-05: sentinel anon probe, _rsc cache-buster drift, and anon/public-labelled anon arms still trip anon-equivalence', () => {
  assert.equal(SENTINEL_RSC.side, 'fp'); assert.equal(SENTINEL_RSC.expected.confirmed, false)
  const cases = [SENTINEL_RSC, withAnonPersona(RSC, 'rsc-matrix-anon-arm'),
    variant(RSC, 'rsc-sentinel-cased', xs => xs.map(x => x.id === 'anon'
      ? { ...x, requestHeaders: { ...x.requestHeaders, Authorization: 'bearer KOVO-INVALID-PROBE' } } : x))]
  for (const c of cases) {
    const res = verify(c)
    assert.equal(res.confirmed, false, `${c.id} must not confirm: ${res.reason}`)
    assert.ok(res.reason.startsWith(ANON_CODE), `${c.id} must reject via ${ANON_CODE} (got: ${res.reason})`)
  }
})

test('R3-05: an HTML document shell trips the SPA guard regardless of declared media type', () => {
  assert.equal(UNTYPED_SPA.side, 'fp'); assert.equal(UNTYPED_SPA.expected.confirmed, false)
  const retype = (id: string, headers: Record<string, string>, body?: string) => variant(UNTYPED_SPA, id, xs => xs.map(x => x.id === 'prb'
    ? { ...x, responseHeaders: headers, ...(body ? { body } : {}) } : x))
  const shell = ex(UNTYPED_SPA, 'prb').body
  for (const c of [UNTYPED_SPA, retype('spa-no-ct', {}), retype('spa-xhtml', { 'content-type': 'application/xhtml+xml' }),
    retype('spa-text-plain-ws', { 'content-type': 'text/plain' }, `\n  ${shell}`), retype('spa-ct-padded', { ' Content-Type ': ' TEXT/HTML;charset=UTF-8' })]) {
    const res = verify(c)
    assert.equal(res.confirmed, false, `${c.id} must not confirm: ${res.reason}`)
    assert.ok(res.reason.startsWith(SPA_CODE), `${c.id} must reject via ${SPA_CODE} (got: ${res.reason})`)
  }
})

test('R3-05 recall twins: anon-labelled arms carrying a credential or a real role never count as anon-equivalent', () => {
  const cookie = withAnonPersona(RSC, 'anon-label-with-cookie', { ...ANON_PERSONA, headerName: 'cookie', headerValue: 'sid=parity-anon-cookie' })
  const member = withAnonPersona(RSC, 'anon-handle-member-role',
    { ...ANON_PERSONA, role: 'member', roleLabel: 'member (tenant-b)', actorTenant: 'tenant-b' })
  for (const c of [cookie, member]) {
    const res = verify(c)
    assert.ok(!res.reason.startsWith(ANON_CODE), `${c.id} must not trip ${ANON_CODE}: ${res.reason}`)
  }
})
