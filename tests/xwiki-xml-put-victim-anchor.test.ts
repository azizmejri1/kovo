/**
 * XML / text REST `PUT` setup writes as tenancy victim anchors (hermetic, in-memory transcript, defensive control vs. variant).
 *
 * XML REST apps create a page with `PUT <collection>/<name>` answered `201` + an `application/xml` / `text/xml` echo of the
 * host-minted `kovo_tc_` canary inside an element (`<content>`). The live verifier projects XML-typed response bodies into a
 * faithful record tree for the UNTOUCHED tenancy kernel, so the victim anchor binds to the object (and its id) carrying
 * the canary:
 *   - TP: XML `PUT` create + `GET` readback confirms a cross-tenant read and a cross-tenant write;
 *   - clean twin (0 FP): a 401 / 403 attacker probe, an empty-XML probe, or a public (anon 2xx) page never confirm;
 *   - `text/plain` bodies bind the anchor but never gain invented structure (fail closed at object binding);
 *   - the projection is fail-closed on malformed / DOCTYPE-subset / HTML / XHTML bodies and prototype-safe.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  mintHostTenancyCanary,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  evaluateLiveTenancyOrRbac,
  type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import {
  parseXmlDocument,
  structuredResponseField,
} from '../src/server/verify/inline/xml-response-projection.ts'

const ORIGIN = 'http://127.0.0.1:49377'
const TENANT = { wiki_a_editor: 'wiki-a', wiki_b_editor: 'wiki-b' } as const
type PersonaKey = keyof typeof TENANT
const PAGE_ID = 'pg_4f19c2ab7e'
const PAGE = `/rest/wikis/main/spaces/Ops/pages/${PAGE_ID}`
/** Kernel rejections that map to the adjudicator `victim_anchor` slot (`missing_victim_anchor`). */
const ANCHOR_REJECTS = new Set([
  'missing_victim_setup_exchange',
  'missing_victim_before_readback',
  'victim_mint_unbound',
  'victim_setup_exchange_id_mismatch',
  'probe_precedes_victim_anchor',
  'missing_victim_seed_canary',
])

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `editor (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'member',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['wiki_a_editor', mk('wiki_a_editor')],
    ['wiki_b_editor', mk('wiki_b_editor')],
  ])
}

const pageXml = (content: string): string =>
  '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
  `<page xmlns="http://www.example.org/rest"><link rel="self" href="${PAGE}"/><id>${PAGE_ID}</id>` +
  `<title>Runbook</title><content>${content}</content></page>`
const putXml = (content: string): string =>
  `<page xmlns="http://www.example.org/rest"><title>Runbook</title><content>${content}</content></page>`

/** Hermetic live egress: record each exchange and feed the SAME ledger hook `recordV9Exchange` calls. */
function transcript(ctype: string) {
  const recorded: RecordedRequestExchange[] = [],
    ledger: HostCanaryMintRecord[] = []
  const send = (
    persona: PersonaKey | null,
    method: string,
    status: number,
    resBody: string | undefined,
    reqBody?: string,
  ): string => {
    const exchangeId = `ex_${recorded.length + 1}`
    const requestHeaders = {
      accept: ctype,
      ...(reqBody !== undefined ? { 'content-type': ctype } : {}),
    }
    const responseHeaders = { 'content-type': `${ctype}; charset=UTF-8` }
    recorded.push({
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery: PAGE,
      ...(persona ? { persona } : {}),
      requestHeaders,
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      status,
      responseHeaders,
      ...(resBody !== undefined ? { responseBody: resBody } : {}),
      timestampMs: recorded.length * 10,
    })
    registerBaselineIdsFromExchange(ledger, {
      exchangeId,
      seq: recorded.length,
      method,
      status,
      pathAndQuery: PAGE,
      requestHeaders,
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      responseHeaders,
      actorPersona: persona ?? 'anon',
      actorTenant: persona ? TENANT[persona] : null,
    })
    return exchangeId
  }
  return { recorded, ledger, send }
}

type Twin = 'vulnerable' | 'denied_401' | 'denied_403' | 'empty_xml' | 'public_page'
/** Each clean twin rejects on its own denial / emptiness / publicness signal, never on a missing anchor. */
const TWIN_REJECT: Readonly<
  Record<Exclude<Twin, 'vulnerable'>, Readonly<Record<'read' | 'write', string>>>
> = {
  denied_401: { read: 'probe_not_ok_or_empty_data', write: 'probe_not_ok_or_empty_data' },
  denied_403: { read: 'probe_not_ok_or_empty_data', write: 'probe_not_ok_or_empty_data' },
  empty_xml: { read: 'probe_not_ok_or_empty_data', write: 'mutation_canary_not_in_bound_object' },
  public_page: {
    read: 'public_route_or_anon_canary_leak',
    write: 'public_route_or_anon_canary_leak',
  },
}

function scenario(ctype: string, mode: 'read' | 'write', twin: Twin) {
  const t = transcript(ctype),
    seed = mintHostTenancyCanary('wiki_a_editor', 'victim_seed')
  const mut = mintHostTenancyCanary('wiki_b_editor', 'attacker_mutation')
  t.ledger.push({
    canary: mut,
    ownerPersona: 'wiki_b_editor',
    ownerTenant: TENANT.wiki_b_editor,
    purpose: 'attacker_mutation',
  }) // host-minted pre-send
  const plain = ctype === 'text/plain'
  const res = (c: string) => (plain ? c : pageXml(c)),
    req = (c: string) => (plain ? c : putXml(c))
  const create = t.send('wiki_a_editor', 'PUT', 201, res(seed), req(seed))
  t.send('wiki_a_editor', 'GET', 200, res(seed))
  const deny = twin === 'denied_401' ? 401 : twin === 'denied_403' ? 403 : 0
  let probe: string
  if (mode === 'read') {
    probe = deny
      ? t.send('wiki_b_editor', 'GET', deny, '<error><message>forbidden</message></error>')
      : t.send(
          'wiki_b_editor',
          'GET',
          200,
          twin === 'empty_xml' ? (plain ? '' : '<page/>') : res(seed),
        )
    t.send(
      null,
      'GET',
      twin === 'public_page' ? 200 : 401,
      twin === 'public_page' ? res(seed) : 'unauthenticated',
    )
  } else {
    const landed = twin === 'vulnerable' || twin === 'public_page'
    probe = t.send(
      'wiki_b_editor',
      'PUT',
      deny || 202,
      deny ? 'forbidden' : twin === 'empty_xml' ? '<page/>' : res(mut),
      req(mut),
    )
    t.send(
      null,
      'PUT',
      twin === 'public_page' ? 202 : 401,
      twin === 'public_page' ? res(mut) : 'unauthenticated',
      req(mut),
    )
    t.send('wiki_a_editor', 'GET', 200, res(landed ? mut : seed))
  }
  return { ...t, seed, create, probe }
}

const evaluate = (s: ReturnType<typeof scenario>, mode: 'read' | 'write') =>
  evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode,
    recordedExchanges: s.recorded,
    personas: personas(),
    terminalExchangeId: s.probe,
    hostMintLedger: s.ledger,
  })

for (const [ctype, mode] of [
  ['application/xml', 'read'],
  ['text/xml', 'read'],
  ['application/xml', 'write'],
  ['text/xml', 'write'],
] as const) {
  test(`XML PUT create binds the victim anchor and confirms a cross-tenant ${mode} (${ctype})`, () => {
    const s = scenario(ctype, mode, 'vulnerable')
    assert.equal(
      s.ledger.find(m => m.canary === s.seed)?.mintedInExchangeId,
      s.create,
      'victim_seed binds to the PUT create',
    )
    const out = evaluate(s, mode)
    assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
    assert.ok(out.exchangeIds.includes(s.probe))
    assert.equal(out.vulnClass, 'cross_tenant_data_access')
  })
  for (const twin of ['denied_401', 'denied_403', 'empty_xml', 'public_page'] as const) {
    test(`XML clean twin ${twin} never confirms a cross-tenant ${mode} (${ctype}, 0 FP)`, () => {
      const out = evaluate(scenario(ctype, mode, twin), mode)
      assert.equal(out.confirmed, false, `clean twin ${twin} must reject`)
      assert.equal(out.rejectedBy, TWIN_REJECT[twin][mode], out.reason)
      assert.ok(
        !ANCHOR_REJECTS.has(out.rejectedBy ?? ''),
        `anchor still binds on the twin (got ${out.rejectedBy})`,
      )
    })
  }
}

for (const mode of ['read', 'write'] as const) {
  test(`text/plain PUT create binds the victim anchor but never gains invented structure (${mode}, fail closed)`, () => {
    const s = scenario('text/plain', mode, 'vulnerable')
    assert.equal(s.ledger.find(m => m.canary === s.seed)?.mintedInExchangeId, s.create)
    const out = evaluate(s, mode)
    assert.ok(!ANCHOR_REJECTS.has(out.rejectedBy ?? ''), `anchor binds (got ${out.rejectedBy})`)
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'victim_object_binding_missing')
  })
}

test('XML projection: faithful record tree (namespaces, attributes, repeated siblings, entities, CDATA)', () => {
  const doc = parseXmlDocument(
    '<?xml version="1.0"?><!-- c --><ns:pages xmlns:ns="urn:x"><ns:page id="7"><t>a &amp; b &#x41;</t></ns:page>' +
      '<ns:page id="8"><t><![CDATA[<raw>]]></t></ns:page><empty/></ns:pages>',
  )
  assert.deepEqual(doc, {
    pages: {
      page: [
        { t: 'a & b A', id: '7' },
        { t: '<raw>', id: '8' },
      ],
      empty: '',
    },
  })
  assert.deepEqual(parseXmlDocument('<r><x>1</x>tail</r>'), { r: { x: '1', '#text': 'tail' } })
})

test('XML projection is fail-closed on malformed, entity-subset, multi-root and oversized documents', () => {
  for (const bad of [
    '<a><b></a>',
    '<a>',
    '<a>x &bogus; y</a>',
    '<a>x & y</a>',
    '<a/><b/>',
    'text<a/>',
    '<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>',
    '<a b=unquoted/>',
    '',
    `<a>${'x'.repeat(1_048_577)}</a>`,
  ]) {
    assert.equal(parseXmlDocument(bad), null, `rejects ${bad.slice(0, 40)}`)
  }
  let deep = ''
  for (let i = 0; i < 40; i++) deep += '<d>'
  for (let i = 0; i < 40; i++) deep += '</d>'
  assert.equal(parseXmlDocument(deep), null, 'depth cap')
})

test('XML projection is prototype-safe and content-type gated (HTML / XHTML / text never projected)', () => {
  const doc = parseXmlDocument(
    '<r><__proto__><polluted>1</polluted></__proto__><constructor>c</constructor></r>',
  ) as Record<string, Record<string, unknown>>
  assert.ok(Object.prototype.hasOwnProperty.call(doc.r, '__proto__'))
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
  const body = '<page><id>1</id></page>'
  assert.deepEqual(
    structuredResponseField({
      responseHeaders: { 'Content-Type': 'application/atom+xml' },
      responseBody: body,
    }),
    { responseJson: { page: { id: '1' } } },
  )
  for (const ct of [
    'text/html',
    'application/xhtml+xml',
    'text/plain',
    'application/octet-stream',
  ]) {
    assert.deepEqual(
      structuredResponseField({ responseHeaders: { 'content-type': ct }, responseBody: body }),
      {},
      ct,
    )
  }
  assert.deepEqual(
    structuredResponseField({
      responseJson: { a: 1 },
      responseHeaders: { 'content-type': 'application/xml' },
      responseBody: body,
    }),
    { responseJson: { a: 1 } },
  )
})
