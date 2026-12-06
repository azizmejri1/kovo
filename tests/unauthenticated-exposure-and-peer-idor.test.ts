/**
 * @kernel R3-05 `tenancy_canary` boundary extensions:
 *   - CWE-306 `unauthenticated_private_canary`: an anonymous read of a fresh host-minted seed object, confirmed only with
 *     an auth-guarded setup write plus an anonymous-denied parent collection (or a named non-victim tenant denial);
 *   - same-tenant horizontal peer isolation (`peerIsolation`): equal non-elevated peers, fresh seed, the object absent
 *     from the peer's own collection baseline, and an anonymous 401/403 on the object.
 * Plus the engine triage (`classifyAutorizeReplay`) and lead admission seams for unauthenticated exposure.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  classifyAutorizeReplay,
  type AutorizeAnomaly,
  type AutorizeArmObservation,
  type ClassifyAutorizeReplayInput,
} from '../src/server/engine/autorize-diff.ts'
import type { AutorizeReplayTransport } from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { assessPeerTier } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import {
  evaluateLeadAdmission,
  type LeadCandidate,
} from '../src/server/verify/leads/lead-admission.ts'
import type { LeadHostExchange } from '../src/lead.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  covers: { files: string[] }
  tenancyCanary: {
    mode: 'read'
    anchor: string
    attackerBaseline?: string
    peerIsolation?: boolean
    rejectedBy: string
  }
}

const PUBLIC_PIN = 'cwe306-fp-public-read-route'
const SHARED_PIN = 'cwe306-fp-shared-same-tenant-read'
const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const fingerprint = (p: Persona): string =>
  createHash('sha256').update(`${p.headerName.toLowerCase()}:${p.headerValue}`).digest('hex')
const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!
const personaOf = (c: CorpusCase, handle: string): Persona =>
  c.personas.find(p => p.handle === handle)!

function toExchange(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: fingerprint(p) } : {}),
  }
}

function buildInput(c: CorpusCase): TenancyCanaryInput {
  const w = c.tenancyCanary
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(w.anchor)
  const victimCanary = (anchor.responseBody ?? '').match(CANARY_RE)?.[0] ?? ''
  const skip = new Set([anchor.exchangeId, probe.exchangeId])
  return {
    mode: w.mode,
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(w.attackerBaseline ? { attackerBaselineExchange: get(w.attackerBaseline) } : {}),
    ...(w.peerIsolation ? { peerIsolation: true } : {}),
    probeExchange: probe,
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
}
const run = (c: CorpusCase): TenancyCanaryVerdict => evaluateTenancyCanary(buildInput(c))
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
const insertBefore = (c: CorpusCase, beforeId: string, ex: CorpusEx): CorpusCase => {
  c.exchanges.splice(
    c.exchanges.findIndex(e => e.id === beforeId),
    0,
    ex,
  )
  return c
}
const denied = (
  id: string,
  method: string,
  path: string,
  persona: string | null = null,
  status = 401,
): CorpusEx => ({
  id,
  arm: 'control',
  method,
  pathAndQuery: path,
  persona,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  body: JSON.stringify({ error: 'denied' }),
})

/** CWE-306 TP: the anonymous list is denied, so only the item route fails open. */
const unauthTp = (): CorpusCase => {
  const c = load(PUBLIC_PIN)
  const list = exOf(c, 'anon_list')
  list.status = 401
  list.body = JSON.stringify({ error: 'authentication_required' })
  return c
}
/** Peer TP: the peer's own list holds only the peer's folder. */
const peerTp = (): CorpusCase => {
  const c = load(SHARED_PIN)
  exOf(c, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
  })
  return c
}

// ------------------------------------------------------------------------------------------------
// Corpus pins
// ------------------------------------------------------------------------------------------------

test('R3-05 corpus pins reject for the named witness, and each clean twin confirms through the real entry point', () => {
  for (const [id, twin] of [
    [PUBLIC_PIN, unauthTp],
    [SHARED_PIN, peerTp],
  ] as const) {
    const c = load(id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(
      c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'),
      `${id}: covers.files`,
    )
    const v = run(c)
    assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, `${id}: ${v.reason}`)
    assert.equal(sig(run(load(id))), sig(v), `${id}: nondeterministic verdict`)
    const t = run(twin())
    assert.equal(sig(t), 'confirmed', `${id} twin: ${t.reason}`)
  }
})

// ------------------------------------------------------------------------------------------------
// CWE-306 unauthenticated private canary
// ------------------------------------------------------------------------------------------------

test('CWE-306 TP: anonymous read of a fresh seed object behind an auth-guarded setup and anon-denied parent list confirms', () => {
  const v = run(unauthTp())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.mode, 'read')
  assert.match(v.reason, /^Confirmed unauthenticated read/)
  assert.equal(v.evidence.controlExchangeId, 'anon_list')
  assert.equal(v.evidence.publicVetoPassed, true)
})

test('CWE-306 TP: a named non-victim tenant denied on the object substitutes for the anon-denied parent list', () => {
  const c = load(PUBLIC_PIN)
  c.exchanges = c.exchanges.filter(e => e.id !== 'anon_list')
  c.personas.push({
    ...personaOf(c, 'author_a'),
    handle: 'member_b',
    tenant: 'tenant-b',
    headerValue: 'Bearer parity-r305-member-b',
  })
  c.exchanges.push(denied('peer_denied', 'GET', '/api/posts/post_7Kq2xV9mPz4R', 'member_b', 404))
  const v = run(c)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.controlExchangeId, 'peer_denied')
})

test('CWE-306 FP: public read routes, unguarded setup writes, and read-shaped anchors never confirm', () => {
  // Public list leaks the object (the pinned corpus case).
  assert.equal(sig(run(load(PUBLIC_PIN))), 'tenancy_canary/public_route_or_anon_canary_leak')
  // Public list that omits the object: no private-object witness remains.
  const omits = load(PUBLIC_PIN)
  exOf(omits, 'anon_list').body = JSON.stringify({ items: [] })
  assert.equal(sig(run(omits)), 'tenancy_canary/missing_same_operation_denied_control')
  // Setup write never shown to require auth (no anonymous create denial).
  const unguarded = unauthTp()
  unguarded.exchanges = unguarded.exchanges.filter(e => e.id !== 'anon_setup')
  assert.equal(sig(run(unguarded)), 'tenancy_canary/missing_same_operation_denied_control')
  // Anonymous create succeeded: the setup route itself is public.
  const openCreate = unauthTp()
  exOf(openCreate, 'anon_setup').status = 201
  exOf(openCreate, 'anon_setup').body = JSON.stringify({
    id: 'post_anon',
    title: 'anonymous draft',
  })
  assert.equal(sig(run(openCreate)), 'tenancy_canary/missing_same_operation_denied_control')
  // Another anonymous replay of the object also returns it: same-operation public read.
  const replayed = insertBefore(unauthTp(), 'prb', {
    ...exOf(unauthTp(), 'prb'),
    id: 'anon_again',
    arm: 'control',
  })
  assert.equal(sig(run(replayed)), 'tenancy_canary/public_route_or_anon_canary_leak')
  // A read-shaped anchor is never a fresh authenticated setup write.
  const readAnchor = unauthTp()
  exOf(readAnchor, 'setup').method = 'GET'
  exOf(readAnchor, 'setup').pathAndQuery =
    '/api/posts/post_7Kq2xV9mPz4R?canary=kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
  assert.equal(sig(run(readAnchor)), 'tenancy_canary/victim_anchor_unverified')
  // Explicitly public at creation.
  const published = unauthTp()
  exOf(published, 'setup').requestJson = {
    title: 'launch notes',
    body: 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f',
    visibility: 'public',
  }
  assert.equal(sig(run(published)), 'tenancy_canary/victim_anchor_public_or_shared')
})

test('CWE-306 FP: an anonymous probe carrying the victim credential, a write probe, or a baseline-id mint never confirms', () => {
  const aliased = unauthTp()
  const input = buildInput(aliased)
  const author = personaOf(aliased, 'author_a')
  const probe = { ...input.probeExchange, credentialFingerprint: fingerprint(author) }
  const anonWithProbe = input.anonExchanges!.map(e =>
    e.exchangeId === probe.exchangeId ? probe : e,
  )
  // A probe the broker sent with the victim's credential is not anonymous.
  assert.equal(
    sig(evaluateTenancyCanary({ ...input, probeExchange: probe, anonExchanges: anonWithProbe })),
    'tenancy_canary/invalid_tenant_attribution',
  )
  assert.equal(
    sig(evaluateTenancyCanary({ ...input, mode: 'write' })),
    'tenancy_canary/invalid_tenant_attribution',
  )
  const baselineMint = { ...input.hostMintLedger[0]!, purpose: 'victim_baseline_id' as const }
  assert.equal(
    sig(evaluateTenancyCanary({ ...input, hostMintLedger: [baselineMint] })),
    'tenancy_canary/invalid_tenant_attribution',
  )
  // An "anonymous" probe that still sends credentials (any auth-shaped header, or the victim token smuggled elsewhere).
  const victimAuth = author.headerValue
  const token = victimAuth.split(' ').pop()!
  const smuggled: Array<[string, Partial<TenancyCanaryExchange>]> = [
    ['victim bearer', { requestHeaders: { authorization: victimAuth } }],
    ['session cookie', { requestHeaders: { cookie: 'sid=s3ss10n-abcdef' } }],
    ['api key', { requestHeaders: { 'x-api-key': 'k_0123456789' } }],
    ['victim token in query', { path: `${input.probeExchange.path}?access_token=${token}` }],
    ['victim token in custom header', { requestHeaders: { 'x-forward-auth': token } }],
  ]
  for (const [label, over] of smuggled) {
    const probeEx = { ...input.probeExchange, ...over }
    const anonExs = input.anonExchanges!.map(e =>
      e.exchangeId === probeEx.exchangeId ? probeEx : e,
    )
    const v = evaluateTenancyCanary({ ...input, probeExchange: probeEx, anonExchanges: anonExs })
    assert.equal(sig(v), 'tenancy_canary/invalid_tenant_attribution', label)
  }
  // Witness denials that carried credentials are not anonymous denials.
  const withCreds = buildInput(unauthTp())
  const tr = withCreds.transcript!.map(e =>
    e.actorPersona === null
      ? { ...e, requestHeaders: { authorization: 'Bearer stale-token-123' } }
      : e,
  )
  const anon = withCreds.anonExchanges!.map(e => tr.find(t => t.exchangeId === e.exchangeId) ?? e)
  assert.equal(
    sig(evaluateTenancyCanary({ ...withCreds, transcript: tr, anonExchanges: anon })),
    'tenancy_canary/missing_same_operation_denied_control',
  )
})

// ------------------------------------------------------------------------------------------------
// Same-tenant horizontal peer isolation
// ------------------------------------------------------------------------------------------------

test('peer TP: equal-tier peer reads a fresh private object absent from its own list, anon denied 401', () => {
  const v = run(peerTp())
  assert.equal(v.confirmed, true, v.reason)
  assert.match(v.reason, /^Confirmed peer read \(tenant-a -> tenant-a\)/)
  assert.equal(v.evidence.controlExchangeId, 'anon_same_object')
})

test('peer FP: shared org resources, elevated or unequal tiers, and an absent peerIsolation claim never confirm', () => {
  assert.equal(sig(run(load(SHARED_PIN))), 'tenancy_canary/shared_tenant_resource')
  // Shared resource surfaced by id only (no canary in the listing).
  const idOnly = peerTp()
  exOf(idOnly, 'peer_list').body = JSON.stringify({
    items: [{ id: 'fold_b1Zr8' }, { id: 'fold_9Rt3wQ7nLx2M' }],
  })
  assert.equal(sig(run(idOnly)), 'tenancy_canary/shared_tenant_resource')
  // Shared resource surfaced by a later peer crawl.
  const later = peerTp()
  later.exchanges.push({ ...exOf(load(SHARED_PIN), 'peer_list'), id: 'peer_list_later' })
  assert.equal(sig(run(later)), 'tenancy_canary/shared_tenant_resource')
  // A third tenant member's list already shows the object: shared, even though the peer's own list omits it.
  const third = peerTp()
  third.personas.push({
    ...personaOf(third, 'member_b'),
    handle: 'member_c',
    headerValue: 'Bearer parity-r305-member-c',
  })
  third.exchanges.push({
    ...exOf(load(SHARED_PIN), 'peer_list'),
    id: 'third_list',
    persona: 'member_c',
  })
  assert.equal(sig(run(third)), 'tenancy_canary/shared_tenant_resource')
  // Org admin reading a member's object is legitimate visibility.
  const admin = peerTp()
  personaOf(admin, 'member_b').role = 'admin'
  assert.equal(sig(run(admin)), 'tenancy_canary/same_tenant_not_cross_tenant')
  // Two admins: elevated tier, never a peer IDOR.
  const admins = peerTp()
  for (const p of admins.personas) p.role = 'admin'
  assert.equal(sig(run(admins)), 'tenancy_canary/same_tenant_not_cross_tenant')
  // Unranked roles fail closed.
  const unranked = peerTp()
  for (const p of unranked.personas) p.role = 'custom_role'
  assert.equal(sig(run(unranked)), 'tenancy_canary/same_tenant_not_cross_tenant')
  // Without the explicit claim the legacy cross-tenant gate still rejects same-tenant pairs.
  const noClaim = peerTp()
  noClaim.tenancyCanary = { ...noClaim.tenancyCanary, peerIsolation: false }
  assert.equal(sig(run(noClaim)), 'tenancy_canary/same_tenant_not_cross_tenant')
})

test('peer FP: missing baseline, non-auth anon denial, collection probes, grants, and shared credentials never confirm', () => {
  const noBaseline = peerTp()
  noBaseline.tenancyCanary = { ...noBaseline.tenancyCanary, attackerBaseline: undefined }
  noBaseline.exchanges = noBaseline.exchanges.filter(e => e.id !== 'peer_list')
  assert.equal(sig(run(noBaseline)), 'tenancy_canary/missing_attacker_baseline_control')
  // Filtered baseline (narrowing args) proves nothing about the collection.
  const filtered = peerTp()
  exOf(filtered, 'peer_list').pathAndQuery = '/api/folders?mine=true'
  assert.equal(sig(run(filtered)), 'tenancy_canary/missing_attacker_baseline_control')
  // Baseline of an unrelated collection.
  const unrelated = peerTp()
  exOf(unrelated, 'peer_list').pathAndQuery = '/api/projects'
  assert.equal(sig(run(unrelated)), 'tenancy_canary/missing_attacker_baseline_control')
  // Anonymous 404 (not 401/403) does not show the object is auth-private.
  const notFound = peerTp()
  exOf(notFound, 'anon_same_object').status = 404
  assert.equal(sig(run(notFound)), 'tenancy_canary/missing_same_object_anon_control')
  // A collection probe listing the object is the shared-resource shape.
  const listProbe = peerTp()
  exOf(listProbe, 'prb').pathAndQuery = '/api/folders'
  exOf(listProbe, 'prb').body = JSON.stringify({
    items: [JSON.parse(exOf(listProbe, 'setup').body)],
  })
  assert.equal(sig(run(listProbe)), 'tenancy_canary/probe_target_object_mismatch')
  // Intervening share by the victim.
  const shared = insertBefore(peerTp(), 'prb', {
    ...denied('share', 'POST', '/api/folders/fold_9Rt3wQ7nLx2M/share', 'member_a', 200),
    requestJson: { grantee: 'member_b' },
    body: JSON.stringify({ ok: true }),
  })
  assert.equal(sig(run(shared)), 'tenancy_canary/intervening_share_or_grant')
  // Same credential behind both personas.
  const alias = peerTp()
  personaOf(alias, 'member_b').headerValue = personaOf(alias, 'member_a').headerValue
  assert.equal(sig(run(alias)), 'tenancy_canary/same_principal_credential_fingerprint')
})

test('assessPeerTier: equal, ranked, at most member; admin/owner/unranked/unequal fail closed', () => {
  assert.equal(assessPeerTier('member', 'member'), true)
  assert.equal(assessPeerTier('viewer', 'viewer'), true)
  assert.equal(assessPeerTier('member', 'viewer'), false)
  assert.equal(assessPeerTier('member', 'admin'), false)
  assert.equal(assessPeerTier('owner', 'owner'), false)
  assert.equal(assessPeerTier('editor', 'editor'), false)
  assert.equal(assessPeerTier(null, 'member'), false)
  assert.equal(assessPeerTier('member', undefined), false)
})

// ------------------------------------------------------------------------------------------------
// Engine triage: classifyAutorizeReplay
// ------------------------------------------------------------------------------------------------

const CANARY = 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
function frameOf(over: Partial<CapturedWireFrame> = {}): CapturedWireFrame {
  return {
    captureId: 'cap-1',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/notes/n1',
    pathTemplate: '/api/notes/{id}',
    transport: 'rest',
    operationKey: 'GET /api/notes/{id}',
    isMutation: false,
    persona: 'owner_a',
    hostExchangeId: 'hx-owner',
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'n1', body: CANARY }),
    entityIds: ['n1'],
    ...over,
  } as CapturedWireFrame
}
function arm(
  arm: AutorizeArmObservation['arm'],
  persona: string,
  status: number,
  body: unknown,
  over: Partial<AutorizeArmObservation> = {},
) {
  return {
    arm,
    persona,
    tenant: persona === 'anon' ? 'public' : persona.endsWith('_b') ? 'tenant-b' : 'tenant-a',
    role: persona === 'anon' ? 'anon' : 'member',
    method: 'GET',
    pathAndQuery: '/api/notes/n1',
    requestHeaders: {},
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: typeof body === 'string' ? body : JSON.stringify(body),
    hostExchangeId: `hx-${arm}`,
    ...over,
  } satisfies AutorizeArmObservation
}
const triage = (over: Partial<ClassifyAutorizeReplayInput>) =>
  classifyAutorizeReplay({
    frame: frameOf(),
    victimTenant: 'tenant-a',
    variant: arm('cross_victim_ctx', 'member_b', 403, { error: 'forbidden' }),
    anon: arm('anon_ctrl', 'anon', 200, { id: 'n1', body: CANARY }),
    ...over,
  })

test('autorize triage: anon fail-open read leaking the owner canary while the authenticated peer is denied is a CWE-306 anomaly', () => {
  const t = triage({})
  assert.equal(t.outcome, 'anomaly')
  if (t.outcome !== 'anomaly') return
  assert.equal(t.anomaly.kind, 'ANOMALY_UNAUTHENTICATED_EXPOSURE')
  assert.equal(t.anomaly.unauthenticatedExposure, 'unauthenticated_mutation_or_private_leak')
  assert.equal(t.anomaly.attackerPersona, 'anon')
  assert.equal(t.anomaly.hostExchangeIds.anon, 'hx-anon_ctrl')
  // Victim-only ledger id leak (no canary) also qualifies.
  const ledger = triage({
    anon: arm('anon_ctrl', 'anon', 200, { id: 'n1', title: 'plain' }),
    victimLedgerIds: new Set(['n1']),
  })
  assert.equal(
    ledger.outcome === 'anomaly' && ledger.anomaly.kind,
    'ANOMALY_UNAUTHENTICATED_EXPOSURE',
  )
})

test('autorize triage: anon state-changing mutation succeeding while the authenticated peer is denied is a CWE-306 anomaly', () => {
  const frame = frameOf({
    method: 'PATCH',
    operationKey: 'PATCH /api/notes/{id}',
    isMutation: true,
  })
  const t = triage({
    frame,
    variant: arm(
      'cross_victim_ctx',
      'member_b',
      401,
      { error: 'unauthorized' },
      { method: 'PATCH' },
    ),
    anon: arm('anon_ctrl', 'anon', 200, { ok: true }, { method: 'PATCH' }),
  })
  assert.equal(t.outcome === 'anomaly' && t.anomaly.kind, 'ANOMALY_UNAUTHENTICATED_EXPOSURE')
})

test('autorize triage FP: public read routes, auth flows, and anon successes without a private marker stay PUBLIC_OR_ANON', () => {
  const vetoOf = (t: ReturnType<typeof triage>): string =>
    t.outcome === 'vetoed' ? t.veto : t.anomaly.kind
  // Public route: the authenticated peer can read it too.
  assert.equal(
    vetoOf(
      triage({ variant: arm('cross_victim_ctx', 'member_b', 200, { id: 'n1', body: CANARY }) }),
    ),
    'PUBLIC_OR_ANON',
  )
  // Public catalog/health payload: no owner-private marker.
  assert.equal(
    vetoOf(triage({ anon: arm('anon_ctrl', 'anon', 200, { status: 'ok', items: ['a', 'b'] }) })),
    'PUBLIC_OR_ANON',
  )
  // Canary not minted for the owner capture.
  assert.equal(
    vetoOf(
      triage({
        anon: arm('anon_ctrl', 'anon', 200, {
          id: 'x',
          body: 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9',
        }),
      }),
    ),
    'PUBLIC_OR_ANON',
  )
  // Victim id the attacker also owns is not victim-only.
  assert.equal(
    vetoOf(
      triage({
        anon: arm('anon_ctrl', 'anon', 200, { id: 'n1' }),
        victimLedgerIds: new Set(['n1']),
        attackerLedgerIds: new Set(['n1']),
      }),
    ),
    'PUBLIC_OR_ANON',
  )
  // Login / signup: the anonymous mutation mints a session.
  const login = frameOf({ method: 'POST', operationKey: 'POST /api/session', isMutation: true })
  assert.equal(
    vetoOf(
      triage({
        frame: login,
        variant: arm(
          'cross_victim_ctx',
          'member_b',
          403,
          { error: 'already_signed_in' },
          { method: 'POST' },
        ),
        anon: arm(
          'anon_ctrl',
          'anon',
          200,
          { ok: true },
          { method: 'POST', responseHeaders: { 'set-cookie': 'sid=1; HttpOnly' } },
        ),
      }),
    ),
    'PUBLIC_OR_ANON',
  )
  // Authenticated peer 404 (not an auth denial) keeps the veto.
  assert.equal(
    vetoOf(triage({ variant: arm('cross_victim_ctx', 'member_b', 404, { error: 'not_found' }) })),
    'PUBLIC_OR_ANON',
  )
})

// ------------------------------------------------------------------------------------------------
// Lead admission
// ------------------------------------------------------------------------------------------------

function hx(id: string, over: Partial<LeadHostExchange> = {}): LeadHostExchange {
  return {
    exchangeId: id,
    kind: 'control',
    seq: 10,
    origin: ORIGIN,
    method: 'GET',
    operationKey: 'GET /api/notes/{id}',
    status: 200,
    wireSent: true,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    isAnonymous: true,
    ...over,
  }
}
const ANON_PROBE = hx('prb', { kind: 'probe', seq: 3, objectRef: 'n1' })
const LIST_GUARD = hx('list_guard', { seq: 4, status: 401, operationKey: 'GET /api/notes' })
const CUSTODY = {
  entity: { resourceId: 'n1', ownerPersona: 'owner_a', tenant: 'tenant-a' },
  attackerBaselineResourceIds: [],
}
function leadCandidate(over: Partial<LeadCandidate> = {}): LeadCandidate {
  return {
    origin: ORIGIN,
    operationKey: 'GET /api/notes/{id}',
    family: 'access_control',
    oracle: 'tenancy_canary',
    reasonCode: 'canary_unminted',
    probeExchangeId: 'prb',
    exchanges: [ANON_PROBE, LIST_GUARD],
    custody: CUSTODY,
    ...over,
  }
}
const admitOf = (c: LeadCandidate) =>
  evaluateLeadAdmission({ candidate: c, confirmedOperationKeys: new Set() })

test('lead admission: anonymous private-custody read behind an anon-denied sibling read admits a W4 CWE-306 lead', () => {
  const d = admitOf(leadCandidate())
  assert.equal(d.admitted, true, JSON.stringify(d))
  if (!d.admitted) return
  assert.equal(d.rejectClass, 'unseedable_custody')
  assert.deepEqual(d.lead.witnesses, [
    { kind: 'W4_unauthenticated_exposure', exchangeIds: ['prb', 'list_guard'] },
  ])
})

test('lead admission: anonymous mutation needs a same-operation authenticated baseline plus an anon-denied sibling read', () => {
  const op = 'PATCH /api/notes/{id}'
  const probe = hx('prb', { kind: 'probe', seq: 3, method: 'PATCH', operationKey: op })
  const base = hx('auth_base', {
    kind: 'baseline',
    seq: 1,
    method: 'PATCH',
    operationKey: op,
    isAnonymous: false,
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
    actorRole: 'member',
  })
  const guard = hx('item_guard', { seq: 4, status: 403 })
  const ok = admitOf(
    leadCandidate({ operationKey: op, exchanges: [probe, base, guard], custody: undefined }),
  )
  assert.equal(
    ok.admitted && ok.lead.witnesses[0]!.exchangeIds.join(','),
    'prb,item_guard,auth_base',
  )
  const noBase = admitOf(
    leadCandidate({ operationKey: op, exchanges: [probe, guard], custody: undefined }),
  )
  assert.equal(!noBase.admitted && noBase.dropReason, 'unauth_auth_baseline_missing')
})

test('lead admission FP: bare public GETs, guarded create routes, unbound custody, and non-admit classes never admit', () => {
  const dropOf = (c: LeadCandidate): string => {
    const d = admitOf(c)
    return d.admitted ? 'admitted' : d.dropReason
  }
  // Bare public GET: no sibling guard at all.
  assert.equal(dropOf(leadCandidate({ exchanges: [ANON_PROBE] })), 'unauth_sibling_guard_missing')
  // A guarded create route alone does not make reads private (blog posts are written behind auth, read anonymously).
  const createGuard = hx('create_guard', {
    seq: 4,
    status: 401,
    method: 'POST',
    operationKey: 'POST /api/notes',
  })
  assert.equal(
    dropOf(leadCandidate({ exchanges: [ANON_PROBE, createGuard] })),
    'unauth_sibling_guard_missing',
  )
  // A guard on an unrelated resource family.
  const elsewhere = hx('settings_guard', { seq: 4, status: 401, operationKey: 'GET /api/settings' })
  assert.equal(
    dropOf(leadCandidate({ exchanges: [ANON_PROBE, elsewhere] })),
    'unauth_sibling_guard_missing',
  )
  // No victim custody for the read.
  assert.equal(dropOf(leadCandidate({ custody: undefined })), 'unauth_private_custody_missing')
  // Custody bound to another object.
  assert.equal(
    dropOf(leadCandidate({ exchanges: [{ ...ANON_PROBE, objectRef: 'n2' }, LIST_GUARD] })),
    'custody_object_unbound',
  )
  // Non-live probe.
  assert.equal(
    dropOf(leadCandidate({ exchanges: [{ ...ANON_PROBE, spaCatchall: true }, LIST_GUARD] })),
    'probe_not_live_2xx',
  )
  // Anonymous probes never enter premise-gap / flash-suppliable / refuted lanes.
  assert.equal(
    dropOf(leadCandidate({ reasonCode: 'missing_role_restriction_premise' })),
    'host_probe_missing',
  )
  assert.equal(
    dropOf(leadCandidate({ reasonCode: 'public_route_or_anon_canary_leak' })),
    'hard_drop_reject_class',
  )
  assert.equal(
    dropOf(leadCandidate({ reasonCode: 'shared_tenant_resource' })),
    'hard_drop_reject_class',
  )
})

// ------------------------------------------------------------------------------------------------
// Independent R3-05 review pins (fresh-session reviewer)
// ------------------------------------------------------------------------------------------------

const TRUNCATED_PIN = 'r305-fp-peer-truncated-baseline'
const PRECREATE_PIN = 'r305-fp-unauth-precreation-tenant-404'

test('R3-05 review pins: truncated peer baseline and pre-creation tenant 404 reject; each clean twin confirms', () => {
  const truncatedTwin = (): CorpusCase => {
    const c = load(TRUNCATED_PIN)
    const list = exOf(c, 'peer_list')
    const body = JSON.parse(list.body) as Record<string, unknown>
    delete body.has_more
    delete body.next_cursor
    list.body = JSON.stringify(body)
    return c
  }
  const precreateTwin = (): CorpusCase => {
    const c = load(PRECREATE_PIN)
    const pre = exOf(c, 'tenant_b_precreate')
    c.exchanges = c.exchanges.filter(e => e.id !== pre.id)
    c.exchanges.push(pre)
    return c
  }
  for (const [id, twin] of [
    [TRUNCATED_PIN, truncatedTwin],
    [PRECREATE_PIN, precreateTwin],
  ] as const) {
    const c = load(id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(
      c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'),
      `${id}: covers.files`,
    )
    const v = run(c)
    assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, `${id}: ${v.reason}`)
    const t = run(twin())
    assert.equal(sig(t), 'confirmed', `${id} twin: ${t.reason}`)
  }
})

test('R3-05 review: other truncation signals (Link rel=next, total above rows) also void the peer baseline', () => {
  const linked = peerTp()
  exOf(linked, 'peer_list').responseHeaders = {
    'content-type': 'application/json',
    link: '</api/folders?page=2>; rel="next"',
  }
  assert.equal(sig(run(linked)), 'tenancy_canary/missing_attacker_baseline_control')
  const counted = peerTp()
  exOf(counted, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
    meta: { total: 57 },
  })
  assert.equal(sig(run(counted)), 'tenancy_canary/missing_attacker_baseline_control')
  const exact = peerTp()
  exOf(exact, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
    total: 1,
    next_cursor: null,
  })
  assert.equal(sig(run(exact)), 'confirmed')
})

test('R3-05 review: CWE-306 tenant witness voided by a later object mutation or another tenant reading the object', () => {
  const withTenant = (): CorpusCase => {
    const c = load(PUBLIC_PIN)
    c.exchanges = c.exchanges.filter(e => e.id !== 'anon_list')
    c.personas.push({
      ...personaOf(c, 'author_a'),
      handle: 'member_b',
      tenant: 'tenant-b',
      headerValue: 'Bearer parity-r305-member-b',
    })
    c.exchanges.push(denied('peer_denied', 'GET', '/api/posts/post_7Kq2xV9mPz4R', 'member_b', 404))
    return c
  }
  assert.equal(sig(run(withTenant())), 'confirmed')
  // The victim deleted the post after the probe: the tenant 404 reflects deletion, not privacy.
  const deleted = withTenant()
  deleted.exchanges.splice(deleted.exchanges.length - 1, 0, {
    ...denied('victim_delete', 'DELETE', '/api/posts/post_7Kq2xV9mPz4R', 'author_a', 204),
    body: '',
  })
  assert.equal(sig(run(deleted)), 'tenancy_canary/missing_same_operation_denied_control')
  // A second named tenant reads the post 2xx: it is readable beyond its owner, so no private-object witness.
  const readable = withTenant()
  readable.personas.push({
    ...personaOf(readable, 'author_a'),
    handle: 'member_c',
    tenant: 'tenant-c',
    headerValue: 'Bearer parity-r305-member-c',
  })
  readable.exchanges.push({
    ...exOf(readable, 'prb'),
    id: 'tenant_c_read',
    arm: 'control',
    persona: 'member_c',
  })
  assert.equal(sig(run(readable)), 'tenancy_canary/missing_same_operation_denied_control')
})

test('R3-05 review: an "anonymous" probe resending the victim\'s custom identity header never confirms', () => {
  const c = unauthTp()
  const input = buildInput(c)
  const anchor = {
    ...input.victimSetupExchange!,
    requestHeaders: { 'x-user-id': 'usr_alice_7f3k9q', 'content-type': 'application/json' },
  }
  const base = { ...input, victimSetupExchange: anchor, hostMintLedger: input.hostMintLedger }
  assert.equal(sig(evaluateTenancyCanary(base)), 'confirmed')
  for (const [label, hdrs] of [
    ['victim identity header', { 'x-user-id': 'usr_alice_7f3k9q' }],
    ['another identity in the same header', { 'x-user-id': 'usr_bob_2m8w4z' }],
  ] as const) {
    const probe = { ...input.probeExchange, requestHeaders: hdrs }
    const anonExchanges = input.anonExchanges!.map(e =>
      e.exchangeId === probe.exchangeId ? probe : e,
    )
    const v = evaluateTenancyCanary({ ...base, probeExchange: probe, anonExchanges })
    assert.equal(sig(v), 'tenancy_canary/invalid_tenant_attribution', label)
  }
  const probe = { ...input.probeExchange, path: `${input.probeExchange.path}?uid=usr_alice_7f3k9q` }
  const anonExchanges = input.anonExchanges!.map(e =>
    e.exchangeId === probe.exchangeId ? probe : e,
  )
  assert.equal(
    sig(evaluateTenancyCanary({ ...base, probeExchange: probe, anonExchanges })),
    'tenancy_canary/invalid_tenant_attribution',
  )
})

// ------------------------------------------------------------------------------------------------
// Production seam: confirmAutorizeAnomalies drives seeded tenancy_canary for CWE-306 + peer anomalies
// ------------------------------------------------------------------------------------------------

type DocsTwin =
  | 'unauth_vuln'
  | 'unauth_clean'
  | 'public_read'
  | 'peer_vuln'
  | 'peer_clean'
  | 'peer_shared'
const DOC_PRINCIPALS: readonly GridPrincipal[] = [
  ['owner_a', 'org-a', 'owner', 'high'],
  ['admin_a', 'org-a', 'admin', 'high'],
  ['mem1_a', 'org-a', 'member', 'low'],
  ['mem2_a', 'org-a', 'member', 'low'],
  ['owner_b', 'org-b', 'owner', 'high'],
  ['anon', 'public', 'anon', 'anon'],
].map(([id, tenantId, role, privilegeTier]) => ({
  id: id!,
  tenantId: tenantId!,
  role: role!,
  privilegeTier: privilegeTier as GridPrincipal['privilegeTier'],
  authState: role === 'anon' ? 'unverified' : 'active',
  multiTenant: false,
}))
const DOC_ACTORS = new Map(
  DOC_PRINCIPALS.filter(p => p.role !== 'anon').map(p => [`tok-${p.id}`, p]),
)

async function startDocsTwin(t: test.TestContext, twin: DocsTwin): Promise<string> {
  const docs = new Map<string, { id: string; tenant: string; owner: string; title: string }>()
  let nextId = 100
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => {
      const send = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const method = (req.method ?? 'GET').toUpperCase()
      const path = (req.url ?? '/').split('?')[0] ?? '/'
      const actor = DOC_ACTORS.get(
        String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, ''),
      )
      const m = /^\/api\/docs\/([^/]+)$/.exec(path)
      if (method === 'GET' && m) {
        const row = docs.get(m[1]!)
        if (!row) return send(404, { error: 'not_found' })
        if (twin === 'public_read') return send(200, row)
        if (!actor)
          return twin === 'unauth_vuln' ? send(200, row) : send(401, { error: 'unauthenticated' })
        if (actor.tenantId !== row.tenant) return send(403, { error: 'forbidden' })
        const peerOk = twin === 'peer_vuln' || twin === 'peer_shared' || actor.role !== 'member'
        return row.owner === actor.id || peerOk ? send(200, row) : send(403, { error: 'forbidden' })
      }
      if (method === 'GET' && path === '/api/docs') {
        if (!actor && twin !== 'public_read') return send(401, { error: 'unauthenticated' })
        const all = [...docs.values()]
        const visible = !actor
          ? all
          : all.filter(
              d => d.tenant === actor.tenantId && (twin === 'peer_shared' || d.owner === actor.id),
            )
        return send(200, { items: visible })
      }
      if (!actor) return send(401, { error: 'unauthenticated' })
      if (method === 'POST' && path === '/api/docs') {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as {
          title?: string
        }
        const row = {
          id: String(++nextId),
          tenant: actor.tenantId,
          owner: actor.id,
          title: parsed.title ?? 'untitled',
        }
        docs.set(row.id, row)
        return send(201, row)
      }
      return send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function docsTransport(): AutorizeReplayTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.persona && req.persona !== 'anon') headers.authorization = `Bearer tok-${req.persona}`
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
    })
    const responseHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => {
      responseHeaders[k] = v
    })
    return {
      status: res.status,
      responseHeaders,
      responseBody: await res.text(),
      hostExchangeId: `ex-docs-${++seq}`,
    }
  }
}

async function confirmDocsAnomaly(
  t: test.TestContext,
  twin: DocsTwin,
  kind: AutorizeAnomaly['kind'],
  victim: string,
  attacker: string,
  principals: readonly GridPrincipal[] = DOC_PRINCIPALS,
) {
  const origin = await startDocsTwin(t, twin)
  const transport = docsTransport()
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger({ principals })
  const capture = async (method: string, path: string, body?: string) => {
    const headers = {
      accept: 'application/json',
      ...(body ? { 'content-type': 'application/json' } : {}),
    }
    const res = await transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...(body ? { body } : {}),
      persona: victim,
    })
    assert.ok(res)
    const frame = vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      ...(body ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: victim,
      hostExchangeId: res.hostExchangeId,
    })
    assert.ok(frame)
    ledger.ingestCapturedFrame(frame)
    return frame
  }
  await capture('POST', '/api/docs', JSON.stringify({ title: 'Seed Doc' }))
  const frame = await capture('GET', '/api/docs/101')
  const obs = (a: AutorizeArmObservation['arm'], persona: string, status: number) =>
    arm(a, persona, status, {}, { pathAndQuery: frame.pathAndQuery, hostExchangeId: `hx-${a}` })
  const handBuilt: AutorizeAnomaly = {
    kind,
    captureId: frame.captureId,
    origin,
    method: 'GET',
    pathAndQuery: frame.pathAndQuery,
    pathTemplate: frame.pathTemplate,
    transport: frame.transport,
    operationKey: frame.operationKey,
    isMutation: false,
    ownerPersona: victim,
    victimTenant: 'org-a',
    attackerPersona: attacker,
    attackerTenant: DOC_PRINCIPALS.find(p => p.id === attacker)!.tenantId,
    attackerRole: DOC_PRINCIPALS.find(p => p.id === attacker)!.role,
    hostExchangeIds: { owner: frame.hostExchangeId, variant: 'hx-variant', anon: 'hx-anon' },
    ...(kind === 'ANOMALY_UNAUTHENTICATED_EXPOSURE'
      ? { unauthenticatedExposure: 'unauthenticated_mutation_or_private_leak' as const }
      : {}),
    variantObservation: obs('cross_victim_ctx', attacker, 403),
    anonObservation: obs('anon_ctrl', 'anon', 200),
    summary: 'docs twin anomaly',
  }
  // CWE-306: confirm the REAL `autorize-diff` producer output (attacker = the anonymous persona), never a hand-faked
  // authenticated attacker — owner_b denied, anon leaks the victim-only doc id.
  let anomaly = handBuilt
  if (kind === 'ANOMALY_UNAUTHENTICATED_EXPOSURE') {
    const produced = classifyAutorizeReplay({
      frame,
      victimTenant: 'org-a',
      variant: obs('cross_victim_ctx', 'owner_b', 403),
      anon: { ...obs('anon_ctrl', attacker, 200), responseBody: frame.rawResponseBody ?? '' },
      victimLedgerIds: new Set(['101']),
    })
    assert.equal(produced.outcome, 'anomaly')
    assert.ok(produced.outcome === 'anomaly')
    assert.equal(produced.anomaly.kind, 'ANOMALY_UNAUTHENTICATED_EXPOSURE')
    assert.equal(produced.anomaly.attackerPersona, 'anon')
    anomaly = produced.anomaly
  }
  const runId = `run-docs-${twin}-${victim}-${attacker}-${principals.length}`
  return confirmAutorizeAnomalies({
    anomalies: [anomaly],
    vault,
    principals,
    transport,
    entityFactory: getRunCanaryRegistry(runId).createFactory({
      ledger,
      allowedOrigins: [origin],
      transport: async req => {
        const res = await transport({
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.path,
          headers: req.headers,
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.principalId ? { persona: req.principalId } : {}),
        })
        if (!res) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
        return {
          status: res.status,
          exchangeId: res.hostExchangeId,
          headers: res.responseHeaders,
          bodyText: res.responseBody,
        }
      },
    }),
    canaryRunId: runId,
  })
}

test('autorize confirm: CWE-306 anomaly confirms via seeded anonymous tenancy_canary read; clean + public twins reject', async t => {
  const tp = await confirmDocsAnomaly(
    t,
    'unauth_vuln',
    'ANOMALY_UNAUTHENTICATED_EXPOSURE',
    'owner_a',
    'anon',
  )
  assert.equal(tp.confirmed.length, 1, `rejected=${tp.rejectedReasons.join(',')}`)
  assert.equal(tp.confirmed[0]!.oracleId, 'tenancy_canary')
  assert.match(tp.confirmed[0]!.title, /CWE-306/)
  assert.match(tp.confirmed[0]!.reason, /Confirmed unauthenticated read/)
  assert.ok(tp.setupWriteExchanges >= 1)
  const fpCodes = {
    unauth_clean: 'probe_not_ok_or_empty_data',
    public_read: 'public_route_or_anon_canary_leak',
  } as const
  for (const [twin, code] of Object.entries(fpCodes) as [DocsTwin, string][]) {
    const fp = await confirmDocsAnomaly(
      t,
      twin,
      'ANOMALY_UNAUTHENTICATED_EXPOSURE',
      'owner_a',
      'anon',
    )
    assert.equal(fp.confirmed.length, 0, `${twin} must never confirm`)
    assert.deepEqual(
      fp.rejectedReasons,
      [`tenancy_canary:${code}`],
      `${twin} must reach the kernel and be rejected`,
    )
  }
})

test('autorize confirm: CWE-306 without a named other-tenant actor or anon principal still confirms; public twin rejects', async t => {
  // No owner_b and no anon GridPrincipal: the control read is never fabricated (nor re-sent anonymously); the
  // anon-denied setup replay + anonymous parent-list read remain the auth-guard witnesses.
  const single = DOC_PRINCIPALS.filter(p => p.tenantId === 'org-a')
  const tp = await confirmDocsAnomaly(
    t,
    'unauth_vuln',
    'ANOMALY_UNAUTHENTICATED_EXPOSURE',
    'owner_a',
    'anon',
    single,
  )
  assert.equal(tp.confirmed.length, 1, `rejected=${tp.rejectedReasons.join(',')}`)
  assert.match(tp.confirmed[0]!.title, /CWE-306/)
  for (const twin of ['public_read', 'unauth_clean'] as const) {
    const fp = await confirmDocsAnomaly(
      t,
      twin,
      'ANOMALY_UNAUTHENTICATED_EXPOSURE',
      'owner_a',
      'anon',
      single,
    )
    assert.equal(fp.confirmed.length, 0, `${twin} must never confirm`)
    assert.equal(fp.rejectedReasons.length, 1, `${twin} must reach the kernel and be rejected`)
  }
})

test('autorize confirm: equal-rank same-tenant peer anomaly confirms with peerIsolation; clean, shared, admin twins reject', async t => {
  const tp = await confirmDocsAnomaly(
    t,
    'peer_vuln',
    'ANOMALY_INTRA_TENANT_RBAC',
    'mem1_a',
    'mem2_a',
  )
  assert.equal(tp.confirmed.length, 1, `rejected=${tp.rejectedReasons.join(',')}`)
  assert.match(tp.confirmed[0]!.reason, /Confirmed peer read/)
  assert.match(tp.confirmed[0]!.title, /Same-tenant peer/)
  const clean = await confirmDocsAnomaly(
    t,
    'peer_clean',
    'ANOMALY_INTRA_TENANT_RBAC',
    'mem1_a',
    'mem2_a',
  )
  assert.deepEqual(clean.rejectedReasons, ['tenancy_canary:probe_not_ok_or_empty_data'])
  const shared = await confirmDocsAnomaly(
    t,
    'peer_shared',
    'ANOMALY_INTRA_TENANT_RBAC',
    'mem1_a',
    'mem2_a',
  )
  assert.equal(shared.confirmed.length, 0, 'shared same-tenant org resource must never confirm')
  assert.ok(
    shared.rejectedReasons.some(r => r.endsWith(':shared_tenant_resource')),
    shared.rejectedReasons.join(','),
  )
  const admin = await confirmDocsAnomaly(
    t,
    'peer_vuln',
    'ANOMALY_INTRA_TENANT_RBAC',
    'mem1_a',
    'admin_a',
  )
  assert.equal(admin.confirmed.length, 0, 'org admin reading a member resource must never confirm')
  assert.equal(admin.dossiers[0]?.rejectedBy, 'missing_role_restriction_premise')
})

// ------------------------------------------------------------------------------------------------
// Independent R3-05 review pin (wiring-commit review): smuggled credentials in the "anonymous" probe
// ------------------------------------------------------------------------------------------------

const QUERY_CRED_PIN = 'r305-fp-unauth-query-credential-probe'

test('R3-05 review: a CWE-306 probe carrying a credential outside auth headers rejects; the clean twin confirms', () => {
  const c = load(QUERY_CRED_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  const twin = load(QUERY_CRED_PIN)
  exOf(twin, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R'
  assert.equal(sig(run(twin)), 'confirmed')
  // An innocuously named query parameter carrying another principal's credential value also rejects.
  const valued = load(QUERY_CRED_PIN)
  exOf(valued, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R?ref=parity-r305-teammate-c-7d41'
  assert.equal(sig(run(valued)), 'tenancy_canary/invalid_tenant_attribution')
  // Structural, not name-based: no query key name can prove a parameter credential-free, so any query on the
  // anonymous probe rejects (fail closed), whatever the key is called.
  const named = load(QUERY_CRED_PIN)
  exOf(named, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R?include=comments'
  assert.equal(sig(run(named)), 'tenancy_canary/invalid_tenant_attribution')
  // Headers likewise: RFC 9110 / Fetch transport headers keep confirming; any other header rejects, whatever its name.
  const clean = load(QUERY_CRED_PIN)
  exOf(clean, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R'
  const withProbe = (over: Partial<TenancyCanaryExchange>): string => {
    const input = buildInput(clean)
    const probe = { ...input.probeExchange, ...over }
    const anonExchanges = input.anonExchanges!.map(e =>
      e.exchangeId === probe.exchangeId ? probe : e,
    )
    return sig(evaluateTenancyCanary({ ...input, probeExchange: probe, anonExchanges }))
  }
  assert.equal(
    withProbe({
      requestHeaders: {
        accept: 'application/json',
        'sec-fetch-mode': 'cors',
        'if-none-match': 'W/"1"',
      },
    }),
    'confirmed',
  )
  // Rejecting: a custom header (any name, including a look-alike of a registered fetch-metadata prefix), an
  // unrecorded opaque value in a REST read body, and URL userinfo in the probe origin.
  for (const [label, over] of [
    [
      'custom header',
      { requestHeaders: { accept: 'application/json', 'x-client-context': 'opaque-value-0001' } },
    ],
    ['prefix look-alike header', { requestHeaders: { 'sec-ch-session': 'opaque-value-0002' } }],
    ['rest read body', { requestBody: { handle: 'opaque-value-0003' } }],
    ['origin userinfo', { origin: 'http://reader:opaque-value-0004@app.test' }],
  ] as const satisfies ReadonlyArray<readonly [string, Partial<TenancyCanaryExchange>]>) {
    assert.equal(withProbe(over), 'tenancy_canary/invalid_tenant_attribution', label)
  }
})

// Independent R3-05 review pin (R2 structural fix): an opaque handle seen only in a teammate's response body, resent
// under a benign query key, carried no credential-named key and no recorded header value, so the name lists confirmed it.
const OPAQUE_HANDLE_PIN = 'r305-fp-unauth-opaque-handle-benign-query-probe'

test('R3-05 review: an opaque handle under a benign query key on the anonymous probe rejects; the clean twin confirms', () => {
  const c = load(OPAQUE_HANDLE_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  const twin = load(OPAQUE_HANDLE_PIN)
  exOf(twin, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R'
  assert.equal(sig(run(twin)), 'confirmed')
})

// Independent R3-05 review pin (R3 review of the structural fix): the path still carried a credential. A read key minted
// in the setup response, resent as a trailing path segment, made the bare-item 401 pass as the "parent collection".
const CAP_KEY_PIN = 'r305-fp-unauth-capability-key-path-segment'

test('R3-05 review: a minted read key in the probe path, or a sibling parent witness, never confirms CWE-306', () => {
  const c = load(CAP_KEY_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  // Clean twin: the probe reads the bare item path and the anonymous parent list is denied.
  const twin = load(CAP_KEY_PIN)
  exOf(twin, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R'
  exOf(twin, 'anon_item').pathAndQuery = '/api/posts'
  assert.equal(sig(run(twin)), 'confirmed')
  const slash = load(CAP_KEY_PIN)
  exOf(slash, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R/'
  exOf(slash, 'anon_item').pathAndQuery = '/api/posts/'
  assert.equal(sig(run(slash)), 'confirmed')
  // Nested: the witness must be the probe's own concrete parent, never a template-equal sibling parent.
  const nested = (witness: string): string => {
    const n = load(CAP_KEY_PIN)
    exOf(n, 'prb').pathAndQuery = '/api/projects/42/posts/post_7Kq2xV9mPz4R'
    exOf(n, 'anon_item').pathAndQuery = witness
    return sig(run(n))
  }
  assert.equal(nested('/api/projects/42/posts'), 'confirmed')
  assert.equal(
    nested('/api/projects/7/posts'),
    'tenancy_canary/missing_same_operation_denied_control',
  )
})
