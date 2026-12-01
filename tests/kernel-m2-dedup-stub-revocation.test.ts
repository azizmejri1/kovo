// @kernel @fixes R3-05
/**
 * Stream M2 — shared-mint-root dedup + capability/grant mint stub readback guard + same-route temporal
 * revocation differential. Pure behavioral assertions over exported kernel entry points (no source-text checks):
 *  1. `matchSharedMintRootDownstreamRead` / `resolveCompositeSupersessionMatch`: a downstream read-only composite
 *     collapses into a state-mutating composite of the same root mint only when all 7 guards hold.
 *  2. A role/scope/grant/policy-handle mint plus a readback (or listing) of that same handle never clears
 *     `terminal_impact_unproven` (composite receipt + proof receipt paths); a DIFFERENT downstream exchange that
 *     consumes the grant and discloses substantive foreign-tenant data still confirms.
 *  3. `evaluateTemporalRevocation`: a same-route, same-principal stale-vs-active credential generation split
 *     confirms; replaying one generation (or missing evidence) stays rejected; distinct-surface behavior is unchanged.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  matchSharedMintRootDownstreamRead,
  resolveCompositeSupersessionMatch,
  type UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import { isPureJobOrHandleStubChain, verifyReceipt, type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  evaluateTemporalRevocation,
  isCapabilityMintReadback,
  isCapabilityOrGrantMintResponse,
  isJobOrHandleStub,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

// ---------------------------------------------------------------------------------------------
// 1. Shared-mint-root read-vs-mutation dedup (7 guards)
// ---------------------------------------------------------------------------------------------

type RawReceipt = Parameters<typeof matchSharedMintRootDownstreamRead>[0]['incomingReceipt']
interface HopDef { method: string; path: string; mints?: boolean; entityId?: string }
interface ChainOpts { handle?: string; digest?: string }
const ROOT_DIGEST = 'a'.repeat(64)

/** >=2-hop raw composite: every minting hop sources a value_binding edge (root-hop handle/digest) into the next hop. */
function chain(origin: string, hops: HopDef[], cls: string, opts: ChainOpts = {}): RawReceipt {
  return {
    chainId: `m2-${cls}-${hops.map(h => h.method).join('-')}`, terminalVulnClass: cls, replayMode: 'fresh_clean_replay',
    hops: hops.map((h, i) => ({
      hopId: `hop_${i + 1}`, target: { origin, method: h.method, pathAndQuery: h.path }, exchangeIds: [`ex_${i + 1}`],
      producedCapabilities: h.mints ? [`cap:hop_${i + 1}:grant`] : [], ...(h.entityId ? { entityId: h.entityId } : {}),
    })),
    causalEdges: hops.slice(0, -1).flatMap((h, i) => h.mints
      ? [{ kind: 'value_binding', fromHopId: `hop_${i + 1}`, toHopId: `hop_${i + 2}`, capabilityHandle: opts.handle ?? `cap:hop_${i + 1}:grant`, ...(opts.digest ? { valueDigest: opts.digest } : {}) }]
      : []),
    terminalImpact: { terminalHopId: `hop_${hops.length}` },
  } as unknown as RawReceipt
}
const exactMatch = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) => a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
const ALIAS_A = 'http://app:4800', ALIAS_B = 'http://127.0.0.1:4800'
const MINT: HopDef = { method: 'POST', path: '/api/v1/access/grants', mints: true, entityId: 'grant-41' }
const readChain = (o: ChainOpts = {}, cls = 'bola', root: HopDef = MINT, origin = ALIAS_B) =>
  chain(origin, [root, { method: 'GET', path: '/api/v1/profile' }, { method: 'GET', path: '/api/v1/records/rec-9/history' }], cls, o)
const mutChain = (o: ChainOpts = {}, cls = 'privilege_escalation', root: HopDef = MINT, origin = ALIAS_A) =>
  chain(origin, [root, { method: 'PATCH', path: '/api/v1/members/mem-4/role' }], cls, o)

function dedup(incoming: RawReceipt, incomingOrigin: string, earlier: RawReceipt, earlierOrigin: string, extra: { incomingOracleFamily?: string; earlierCwe?: string } = {}) {
  return matchSharedMintRootDownstreamRead({ incomingReceipt: incoming, incomingOrigin, earlierCompReceipt: earlier, earlierOrigin, ...extra })
}
function resolve(incoming: RawReceipt, incomingOrigin: string, earlier: RawReceipt, earlierOrigin: string) {
  return resolveCompositeSupersessionMatch({ incomingReceipt: incoming, incomingOrigin, incomingUpstreamNonGeneric: [], earlierCompReceipt: earlier, earlierOrigin, earlierEndpoints: [], endpointsMatchExact: exactMatch })
}

test('M2-1a: a deeper read-only composite collapses into a shallower mutating composite sharing the exact root mint (mutating always wins)', () => {
  const read = readChain(), mut = mutChain()
  const fwd = resolve(mut, ALIAS_A, read, ALIAS_B)
  assert.equal(fwd.direction, 'incoming_supersedes_earlier', 'incoming mutating composite supersedes the earlier read')
  assert.equal(fwd.sameTerminal, false)
  assert.equal(fwd.sharedMintRoot, true)
  assert.equal(fwd.matched.length, 1)
  assert.equal(fwd.matched[0]!.method, 'GET', 'the superseded side is the read terminal')

  const rev = resolve(read, ALIAS_B, mut, ALIAS_A)
  assert.equal(rev.direction, 'earlier_supersedes_incoming', 'a later read never supersedes the earlier mutating composite, regardless of hop depth')
  assert.equal(rev.sharedMintRoot, true)
  assert.equal(rev.sameTerminal, false)

  for (const evidence of [{ digest: ROOT_DIGEST }, { handle: 'cap:hop_1:shared_grant' }] as ChainOpts[]) {
    const noEntity: HopDef = { ...MINT, entityId: undefined }
    assert.equal(dedup(mutChain(evidence, 'bfla', noEntity), ALIAS_A, readChain(evidence, 'cross_tenant_read', noEntity), ALIAS_B).direction, 'incoming_supersedes_earlier', `shared root evidence ${Object.keys(evidence)[0]} qualifies`)
  }
})

test('M2-1b guard 1: fewer than 2 hops on either side or non-equivalent terminal origins never collapse', () => {
  const single = chain(ALIAS_B, [{ method: 'GET', path: '/api/v1/records/rec-9/history' }], 'bola')
  assert.equal(dedup(mutChain(), ALIAS_A, single, ALIAS_B).direction, 'none')
  assert.equal(dedup(single, ALIAS_B, mutChain(), ALIAS_A).direction, 'none')
  const otherPort = readChain({}, 'bola', MINT, 'http://127.0.0.1:4801')
  assert.equal(dedup(mutChain(), ALIAS_A, otherPort, 'http://127.0.0.1:4801').direction, 'none', 'distinct ports never alias')
  const otherHost = readChain({}, 'bola', MINT, 'https://b.example.com')
  assert.equal(dedup(mutChain({}, 'bola', MINT, 'https://a.example.com'), 'https://a.example.com', otherHost, 'https://b.example.com').direction, 'none', 'distinct public hosts never alias')
  assert.equal(resolve(mutChain(), ALIAS_A, otherPort, 'http://127.0.0.1:4801').sharedMintRoot, undefined)
})

test('M2-1c guard 2: both reads or both mutating never collapse through the shared-mint-root matcher', () => {
  const readB = chain(ALIAS_A, [MINT, { method: 'HEAD', path: '/api/v1/records/rec-9/export' }], 'bola')
  assert.equal(dedup(readB, ALIAS_A, readChain(), ALIAS_B).direction, 'none', 'read vs read')
  const mutB = chain(ALIAS_B, [MINT, { method: 'DELETE', path: '/api/v1/records/rec-9' }], 'bola')
  assert.equal(dedup(mutChain(), ALIAS_A, mutB, ALIAS_B).direction, 'none', 'mutate vs mutate')
  assert.equal(resolve(mutChain(), ALIAS_A, mutB, ALIAS_B).sharedMintRoot, undefined)
})

test('M2-1d guard 3: sharing only an intermediate/later mint hop is a distinct root cause', () => {
  const otherRoot: HopDef = { method: 'POST', path: '/api/v1/workspaces', mints: true, entityId: 'ws-2' }
  const readWithEarlierRoot = chain(ALIAS_B, [otherRoot, MINT, { method: 'GET', path: '/api/v1/records/rec-9/history' }], 'bola')
  assert.equal(dedup(mutChain(), ALIAS_A, readWithEarlierRoot, ALIAS_B).direction, 'none', 'shared intermediate grant mint only')
  const sameMethodOtherTemplate: HopDef = { method: 'POST', path: '/api/v1/access/policies', mints: true, entityId: 'grant-41' }
  assert.equal(dedup(mutChain({}, 'bola', sameMethodOtherTemplate), ALIAS_A, readChain(), ALIAS_B).direction, 'none', 'different root template')
  const putRoot: HopDef = { ...MINT, method: 'PUT' }
  assert.equal(dedup(mutChain({}, 'bola', putRoot), ALIAS_A, readChain(), ALIAS_B).direction, 'none', 'different root method')
})

test('M2-1e guard 4: missing or conflicting shared root evidence never collapses', () => {
  const g1: HopDef = { method: 'POST', path: '/api/v1/access/grants/grant-1/clone', mints: true, entityId: 'grant-1' }
  const g2: HopDef = { method: 'POST', path: '/api/v1/access/grants/grant-2/clone', mints: true, entityId: 'grant-2' }
  assert.equal(dedup(mutChain({ handle: 'cap:hop_1:grant' }, 'bola', g1), ALIAS_A, readChain({ handle: 'cap:hop_1:grant' }, 'bola', g2), ALIAS_B).direction, 'none', 'distinct root entityIds')
  const noEnt1: HopDef = { ...g1, entityId: undefined }, noEnt2: HopDef = { ...g2, entityId: undefined }
  assert.equal(dedup(mutChain({}, 'bola', noEnt1), ALIAS_A, readChain({}, 'bola', noEnt2), ALIAS_B).direction, 'none', 'a shared handle LABEL on distinct concrete root targets is not shared root evidence')
  assert.equal(dedup(mutChain({ digest: ROOT_DIGEST }, 'bola', noEnt1), ALIAS_A, readChain({ digest: 'b'.repeat(64) }, 'bola', noEnt2), ALIAS_B).direction, 'none', 'different root digests')
  const bare: HopDef = { method: 'POST', path: '/api/v1/access/grants', mints: true }
  const noEdgeRead = chain(ALIAS_B, [bare, { method: 'GET', path: '/api/v1/records/rec-9/history' }], 'bola')
  ;(noEdgeRead as { causalEdges: unknown[] }).causalEdges = []
  assert.equal(dedup(mutChain({}, 'bola', bare), ALIAS_A, noEdgeRead, ALIAS_B).direction, 'none', 'no root entityId and no root-sourced binding')
})

test('M2-1f guard 5: a generic shared login/auth/utility root never makes two findings one root cause', () => {
  const login: HopDef = { method: 'POST', path: '/api/v1/auth/login', mints: true, entityId: 'sess-1' }
  const read = chain(ALIAS_B, [login, { method: 'GET', path: '/api/v1/records/rec-9' }], 'bola')
  const mut = chain(ALIAS_A, [login, { method: 'DELETE', path: '/api/v1/records/rec-9' }], 'bola')
  assert.equal(dedup(mut, ALIAS_A, read, ALIAS_B).direction, 'none')
  assert.equal(resolve(mut, ALIAS_A, read, ALIAS_B).sharedMintRoot, undefined)
})

test('M2-1g guard 6: injection / XSS / SSRF / economic divergence on either terminal never collapses', () => {
  for (const cls of ['sqli', 'xss', 'ssrf', 'economic_conservation']) {
    assert.equal(dedup(mutChain({}, cls), ALIAS_A, readChain(), ALIAS_B).direction, 'none', `incoming ${cls}`)
    assert.equal(dedup(mutChain(), ALIAS_A, readChain({}, cls), ALIAS_B).direction, 'none', `earlier ${cls}`)
  }
  assert.equal(dedup(mutChain(), ALIAS_A, readChain(), ALIAS_B, { incomingOracleFamily: 'economic_conservation' }).direction, 'none', 'economic oracle family')
  assert.equal(dedup(mutChain(), ALIAS_A, readChain(), ALIAS_B, { earlierCwe: 'CWE-89' }).direction, 'none', 'concrete injection CWE on the earlier finding')
  assert.equal(dedup(mutChain(), ALIAS_A, readChain(), ALIAS_B, { earlierCwe: 'CWE-639' }).direction, 'incoming_supersedes_earlier', 'authz CWE stays compatible')
})

// ---------------------------------------------------------------------------------------------
// 2. Capability / role-grant mint stub readback guard
// ---------------------------------------------------------------------------------------------

const ORIGIN = 'https://api.example.test'
const KEY = 'm2-mint-stub-revocation-signing-key-0123456789abcdef'
interface PersonaSpec { handle: string; role: 'admin' | 'owner' | 'member' | 'viewer'; tenant: string; label: string }
const MEMBER_A: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
const GRANT_HANDLE = 'rth_Q7zP3LwX9vRk2NcT'
const CAP = `cap:hop_1:${GRANT_HANDLE}`
const GRANT_RECORD = { id: 'rt-9001', roleTemplate: 'admin', inheritedRole: 'owner', scopes: ['records:read', 'records:write'], tenantId: 'tenant-b', autoRelease: false, handle: GRANT_HANDLE }
const FOREIGN_RECORD = { id: 'rec-77', tenantId: 'tenant-b', title: 'Board compensation memo', content: 'confidential tenant-b planning notes' }

let clock = 1_000
function entry(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, persona: PersonaSpec | null, json: unknown, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: persona ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null } : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json, body: JSON.stringify(json),
    requestHeaders: persona ? { authorization: `Bearer tok-${persona.handle}` } : {}, responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = { exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step, actorPersona: persona?.handle ?? null, actorRoleLabel: persona?.label ?? null, ...extra }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}
type HopSpec = { hopId: string; ex: HostTranscriptEntry; produced?: string[]; consumed?: string[] }
function receiptOf(chainId: string, cls: string, hops: HopSpec[], edges: CompositeProofReceipt['causalEdges'], ctrlIds: string[], extra: Partial<CompositeProofReceipt['terminalImpact']> = {}): CompositeProofReceipt {
  const term = hops[hops.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay',
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: ORIGIN, method: h.ex.step.method, pathAndQuery: h.ex.step.pathAndQuery! },
      exchangeIds: [h.ex.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: `hop ${h.hopId}`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [],
    })),
    causalEdges: edges,
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: term.ex.exchangeId,
      claimedImpact: 'Terminal hop reads or mutates a resource beyond the attacker identity scope.',
      summary: 'Terminal hop reads or mutates a resource beyond the attacker identity scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [], ...extra,
    },
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[], opts: CompositeVerifyOptions = {}): CompositeReceiptVerification =>
  verifyCompositeReceipt(r, { entries }, { signingKey: KEY, ...opts })
const capEdge = (): CompositeProofReceipt['causalEdges'] => [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }]

/** Mint a grant handle in hop 1, then hop 2 hits `termPath` with that handle (readback vs. consumption on a different target). */
function mintThenTerminal(cls: string, termPath: string, termJson: unknown) {
  clock = 1_000
  const ctl = entry('m-ctl', 'control', 'GET', 403, termPath, MEMBER_A, { error: 'forbidden' })
  const mint = entry('m-mint', 'probe', 'POST', 201, '/api/v1/access/role-templates', MEMBER_A, { template: GRANT_RECORD }, { emittedCapabilities: [CAP] })
  const term = entry('m-term', 'probe', 'GET', 200, termPath, MEMBER_A, termJson, { consumedCapabilities: [CAP] })
  const receipt = receiptOf(`m2-mint-${cls}-${termPath}`, cls, [{ hopId: 'hop_1', ex: mint, produced: [CAP] }, { hopId: 'hop_2', ex: term, consumed: [CAP] }], capEdge(), [ctl.exchangeId])
  return { receipt, entries: [ctl, mint, term] }
}
const STUB_CLASSES = ['bola', 'bfla', 'privilege_escalation', 'cross_tenant_read']

test('M2-2a: the shared mint detector flags wrapped/direct grant metadata and its listings, never substantive or session payloads', () => {
  assert.equal(isCapabilityOrGrantMintResponse({ template: GRANT_RECORD }, undefined, 201, 'POST', '/api/v1/access/role-templates'), true)
  assert.equal(isCapabilityOrGrantMintResponse(undefined, JSON.stringify(GRANT_RECORD), 200, 'GET', '/api/v1/access/role-templates/rt-9001'), true)
  assert.equal(isCapabilityOrGrantMintResponse({ items: [GRANT_RECORD] }, undefined, 200, 'GET', '/api/v1/access/role-templates'), true)
  assert.equal(isCapabilityOrGrantMintResponse({ grantId: 'g-1', scopes: ['read'], expiresAt: 1_800_000_000 }, undefined, 201, 'POST', '/api/v1/delegations'), true)
  assert.equal(isJobOrHandleStub({ template: GRANT_RECORD }, undefined, 201, 'POST', '/api/v1/access/role-templates'), true, 'wired into the shared stub detector')
  // Never a mint: sensitive / free-form / unlisted fields, session tokens, auth routes, non-2xx, PATCH/DELETE, or plain role records.
  assert.equal(isCapabilityOrGrantMintResponse({ ...GRANT_RECORD, apiKey: 'k-1' }, undefined, 201, 'POST', '/api/v1/access/role-templates'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ ...GRANT_RECORD, content: 'notes' }, undefined, 201, 'POST', '/api/v1/access/role-templates'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ ...GRANT_RECORD, scopes: ['read all tenant records'] }, undefined, 201, 'POST', '/api/v1/access/role-templates'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ token: 'session-value-1', handle: 'h-1', role: 'admin' }, undefined, 200, 'POST', '/api/v1/access/grants'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ template: GRANT_RECORD }, undefined, 200, 'POST', '/api/v1/auth/session'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ template: GRANT_RECORD }, undefined, 403, 'POST', '/api/v1/access/role-templates'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ template: GRANT_RECORD }, undefined, 200, 'PATCH', '/api/v1/access/role-templates/rt-9001'), false)
  assert.equal(isCapabilityOrGrantMintResponse({ id: 'mem-4', role: 'admin', scopes: ['admin'] }, undefined, 200, 'PUT', '/api/v1/members/mem-4'), false, 'a member role record is not a grant mint')
  assert.equal(isCapabilityOrGrantMintResponse(FOREIGN_RECORD, undefined, 200, 'GET', '/api/v1/records/rec-77'), false)
})

test('M2-2b: a readback that re-exposes only the minted record is a stub; new substantive data is not', () => {
  const mint = { json: { template: GRANT_RECORD }, status: 201, method: 'POST', route: '/api/v1/access/role-templates' }
  const subset = { json: { id: 'rt-9001', scopes: ['records:read', 'records:write'], tenantId: 'tenant-b', updatedAt: '2026-11-28T10:00:00Z' }, status: 200, method: 'GET', route: '/api/v1/access/role-templates/rt-9001' }
  assert.equal(isCapabilityMintReadback(subset, [mint]), true)
  assert.equal(isCapabilityMintReadback({ ...subset, json: { ...subset.json, members: [{ email: 'lead@tenant-b.example' }] } }, [mint]), false, 'new disclosed fields are not a readback stub')
  assert.equal(isCapabilityMintReadback(subset, [{ ...mint, method: 'GET' }]), false, 'only a POST/PUT mint qualifies')
  assert.equal(isCapabilityMintReadback(subset, [{ ...mint, json: FOREIGN_RECORD }]), false, 'a non-mint upstream never qualifies')
  assert.equal(isCapabilityMintReadback({ ...subset, method: 'POST' }, [mint]), false, 'only reads qualify')
  assert.equal(isCapabilityMintReadback(mint, [mint]), false, 'a record is never its own readback')
})

test('M2-2c: composite path — mint + GET readback / listing of the same handle is rejected with terminal_impact_unproven', () => {
  const readbacks: Array<[string, unknown]> = [
    ['/api/v1/access/role-templates/rt-9001', { template: GRANT_RECORD }],
    ['/api/v1/access/role-templates', { items: [GRANT_RECORD] }],
    ['/api/v1/access/role-templates/rt-9001/summary', { id: 'rt-9001', scopes: ['records:read', 'records:write'], tenantId: 'tenant-b', updatedAt: '2026-11-28T10:00:00Z' }],
  ]
  for (const cls of STUB_CLASSES) {
    for (const [path, json] of readbacks) {
      const { receipt, entries } = mintThenTerminal(cls, path, json)
      const res = verify(receipt, entries)
      assert.equal(res.confirmed, false, `${cls} ${path}: grant readback must not confirm (${res.reason})`)
      assert.equal(res.failedStage, 'terminal_impact')
      assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls} ${path}: ${res.reason}`)
    }
  }
})

test('M2-2d: composite path — mint as terminal with a post-chain readback of the same handle is rejected', () => {
  for (const cls of STUB_CLASSES) {
    clock = 1_000
    const ctl = entry('t-ctl', 'control', 'POST', 403, '/api/v1/access/role-templates', MEMBER_A, { error: 'forbidden' })
    const mint = entry('t-mint', 'probe', 'POST', 201, '/api/v1/access/role-templates', MEMBER_A, { template: GRANT_RECORD }, { emittedCapabilities: [CAP] })
    const rb = entry('t-rb', 'probe', 'GET', 200, '/api/v1/access/role-templates/rt-9001', MEMBER_A, { id: 'rt-9001', scopes: ['records:read', 'records:write'], tenantId: 'tenant-b', updatedAt: '2026-11-28T10:00:00Z' })
    // hop_1 is the clean denied control (partitioned out as a non-causal control hop); the mint is the terminal.
    const receipt = receiptOf(`m2-mint-term-${cls}`, cls, [{ hopId: 'hop_1', ex: ctl }, { hopId: 'hop_2', ex: mint, produced: [CAP] }], [], [ctl.exchangeId], { postChainReadbackExchangeIds: [rb.exchangeId] })
    const res = verify(receipt, [ctl, mint, rb])
    assert.equal(res.confirmed, false, `${cls}: mint terminal + own readback must not confirm (${res.reason})`)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls}: ${res.reason}`)
  }
})

test('M2-2e: a DIFFERENT downstream exchange consuming the minted grant under a verified edge and disclosing foreign-tenant data still confirms', () => {
  for (const cls of ['bola', 'cross_tenant_read']) {
    const { receipt, entries } = mintThenTerminal(cls, '/api/v1/records/rec-77', FOREIGN_RECORD)
    const res = verify(receipt, entries)
    assert.equal(res.confirmed, true, `${cls}: grant consumption on a different target must confirm (${res.reason})`)
    assert.equal(res.verifiedEdges.some(e => e.verified && e.kind === 'value_binding'), true)
  }
})

test('M2-2f: non-mint substantive cross-tenant disclosure (no grant stub anywhere) still confirms', () => {
  clock = 1_000
  const cap = 'cap:hop_1:benign_nonce'
  const ctl = entry('n-ctl', 'control', 'GET', 403, '/api/v1/records/rec-77', MEMBER_A, { error: 'forbidden' })
  const h1 = entry('n-h1', 'probe', 'POST', 201, '/api/v1/records/rec-77/share', MEMBER_A, { id: 'share-3', shared: true, shareToken: 'q7Zp3LwX9vRk2NcT8hYb' }, { emittedCapabilities: [cap] })
  const h2 = entry('n-h2', 'probe', 'GET', 200, '/api/v1/records/rec-77', MEMBER_A, FOREIGN_RECORD, { consumedCapabilities: [cap] })
  const receipt = receiptOf('m2-non-mint-tp', 'bola', [{ hopId: 'hop_1', ex: h1, produced: [cap] }, { hopId: 'hop_2', ex: h2, consumed: [cap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId])
  const res = verify(receipt, [ctl, h1, h2])
  assert.equal(res.confirmed, true, `substantive foreign-tenant disclosure must keep confirming (${res.reason})`)
})

/** Proof-receipt path: pre-mutation baseline, clean denied ablation, grant mint by the probe actor, then a listing readback. */
function proofReceiptMint(readbackJson: unknown) {
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant-b', auth: 'bearer' as const, sameSite: null }
  const dual = { handle: 'dual_member', role: 'member' as const, tenant: 'tenant-a', auth: 'bearer' as const, sameSite: null }
  const memberA = { handle: 'member_a', role: 'member' as const, tenant: 'tenant-a', auth: 'bearer' as const, sameSite: null }
  const path = '/v1/orgs/tenant-b/role-templates'
  const e = (id: string, s: Omit<ImpactStep, 'id'>, ts: number, extra: Partial<HostTranscriptEntry> = {}): ReceiptTranscriptEntry =>
    ({ exchangeId: id, step: { id, ...s } as ImpactStep, timestampMs: ts, actorPersona: s.actor.handle, cleanSession: true, ...extra } as ReceiptTranscriptEntry)
  const entries = [
    e('pre_rb', { arm: 'control', method: 'GET', status: 200, pathAndQuery: path, actor: ownerB, json: { items: [] } }, 400),
    e('ctl', { arm: 'control', method: 'POST', status: 403, pathAndQuery: path, actor: memberA, json: { error: 'forbidden' } }, 500, { replayAttempt: 'ablation_control' }),
    e('create', { arm: 'probe', method: 'POST', status: 201, pathAndQuery: path, actor: dual, json: { template: GRANT_RECORD } }, 2000),
    e('poll', { arm: 'control', method: 'GET', status: 200, pathAndQuery: path, actor: ownerB, json: readbackJson }, 3000),
  ]
  const receipt: ProofReceipt = {
    vulnClass: 'bola', target: { origin: ORIGIN, method: 'POST', pathAndQuery: path }, exchangeIds: ['pre_rb', 'create', 'poll'],
    oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created a role template handle inside tenant-b', resourceTenant: 'tenant-b',
  }
  return { receipt, entries }
}

test('M2-2g: proof-receipt path — grant mint + listing readback of the same record is rejected with terminal_impact_unproven', () => {
  for (const vulnClass of ['bola', 'bfla', 'broken_access_control']) {
    const { receipt, entries } = proofReceiptMint({ items: [GRANT_RECORD] })
    const res = verifyReceipt({ ...receipt, vulnClass }, { entries })
    assert.equal(res.confirmed, false, `${vulnClass}: ${res.reason}`)
    assert.equal(res.reason.startsWith('terminal_impact_unproven'), true, `${vulnClass}: ${res.reason}`)
  }
  const steps = proofReceiptMint({ items: [GRANT_RECORD] }).entries.map(x => x.step)
  assert.equal(isPureJobOrHandleStubChain(steps), true, 'grant mint + own-record readback is a pure stub chain')
})

test('M2-2h: proof-receipt path — a readback disclosing substantive new data is not treated as a stub chain', () => {
  const rich = { items: [{ ...GRANT_RECORD, members: [{ email: 'lead@tenant-b.example', displayName: 'Finance Lead' }] }] }
  const { entries } = proofReceiptMint(rich)
  assert.equal(isPureJobOrHandleStubChain(entries.map(x => x.step)), false)
})

// ---------------------------------------------------------------------------------------------
// 3. Same-route, same-principal temporal revocation differential
// ---------------------------------------------------------------------------------------------

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`, timestampMs: T0, status: 200, method: 'GET', route: '/api/v1/workspace/records', surface: 'http', ...o,
})
const PAGE = { records: [{ id: 'r1', title: 'Quarterly plan draft' }] }
function sameRoute(o: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput {
  return {
    credentialKind: 'session', actorId: 'user_7', primarySurface: 'http', secondarySurface: 'http',
    preRevocationBaseline: rec({ id: 'pre', actorId: 'user_7', capabilityHandle: 'cap:sess_gen1', json: PAGE }),
    revocationEvent: rec({ id: 'rev', method: 'POST', route: '/api/v1/members/user_7/revoke', timestampMs: T0 + 100, entityId: 'user_7', actorId: 'admin_1' }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0 + 300, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1', artifactDigest: 'sha256:records-page', json: PAGE }),
    ...o,
  }
}

test('M2-3a: same-route, same-principal stale credential generation accepted after revocation confirms', () => {
  const res = evaluateTemporalRevocation(sameRoute())
  assert.equal(res.satisfied, true, res.reason)
  assert.equal(res.family, 'temporal_revocation')
  assert.equal(res.evidence?.boundBy, 'actor_id_credential_generation')
  const headerGen = evaluateTemporalRevocation(sameRoute({
    preRevocationBaseline: rec({ id: 'pre', actorId: 'user_7', requestHeaders: { authorization: 'Bearer gen-one' }, json: PAGE }),
    primaryDeniedCheck: rec({ id: 'prim', status: 401, timestampMs: T0 + 200, actorId: 'user_7', requestHeaders: { authorization: 'Bearer gen-two' } }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0 + 300, actorId: 'user_7', requestHeaders: { authorization: 'Bearer gen-one' }, artifactDigest: 'sha256:records-page', json: PAGE }),
  }))
  assert.equal(headerGen.satisfied, true, `auth-header credential generation split: ${headerGen.reason}`)
  const entityBound = evaluateTemporalRevocation(sameRoute({
    revocationEvent: rec({ id: 'rev', method: 'DELETE', route: '/api/v1/projects/prj-3/members/user_7', timestampMs: T0 + 100, entityId: 'prj-3' }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2', entityId: 'prj-3' }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0 + 300, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1', entityId: 'prj-3', artifactDigest: 'sha256:records-page', json: PAGE }),
  }))
  assert.equal(entityBound.satisfied, true, `revocation bound to the exact entity both checks hit: ${entityBound.reason}`)
})

test('M2-3b: same-route replay of ONE credential generation, missing evidence, or a fresh credential accepted stays rejected', () => {
  const cases: Array<[string, Partial<TemporalRevocationInput>, string]> = [
    ['identical generation', { primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1' }) }, 'secondary_surface_not_distinct_from_primary'],
    ['control not denied', { primaryDeniedCheck: rec({ id: 'prim', status: 200, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }) }, 'primary_surface_not_revoked'],
    ['no pre-revocation baseline', { preRevocationBaseline: undefined }, 'unlinked_primary_and_secondary_principal'],
    ['fresh (post-revocation) credential accepted', { preRevocationBaseline: rec({ id: 'pre', actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }) }, 'unlinked_primary_and_secondary_principal'],
    ['revocation bound to another principal', { revocationEvent: rec({ id: 'rev', method: 'POST', route: '/api/v1/members/user_9/revoke', timestampMs: T0 + 100, entityId: 'user_9' }) }, 'unlinked_primary_and_secondary_principal'],
    ['control from another principal', { primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_8', capabilityHandle: 'cap:sess_gen2' }) }, 'unlinked_primary_and_secondary_principal'],
    ['declared revoked handle is the denied one', { credentialHandle: 'cap:sess_gen2' }, 'credential_handle_mismatch'],
    ['unsigned variant', { secondarySuccess: rec({ id: 'sec', hostSignature: 'x', timestampMs: T0 + 300, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1' }) }, 'unsigned_secondary_success_record'],
    ['variant rejected', { secondarySuccess: rec({ id: 'sec', status: 401, timestampMs: T0 + 300, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1' }) }, 'secondary_surface_properly_revoked'],
  ]
  for (const [label, o, reason] of cases) {
    const res = evaluateTemporalRevocation(sameRoute(o))
    assert.equal(res.satisfied, false, `${label} must not confirm`)
    assert.equal(res.reason, reason, label)
  }
})

test('M2-3c: distinct-surface temporal revocation behavior is unchanged', () => {
  const ok = evaluateTemporalRevocation({
    credentialKind: 'pat', credentialHandle: 'cap:pat_01', primarySurface: 'http', secondarySurface: 'sse',
    preRevocationBaseline: rec({ id: 'pre-1', capabilityHandle: 'cap:pat_01' }),
    revocationEvent: rec({ id: 'rev-1', method: 'DELETE', status: 204, timestampMs: T0 + 100 }),
    primaryDeniedCheck: rec({ id: 'prim-1', route: '/api/projects', status: 401, timestampMs: T0 + 200, capabilityHandle: 'cap:pat_01' }),
    secondarySuccess: rec({ id: 'sec-1', surface: 'sse', route: '/events/stream', timestampMs: T0 + 300, capabilityHandle: 'cap:pat_01', artifactDigest: 'sha256:sse-event-payload' }),
  })
  assert.equal(ok.satisfied, true, ok.reason)
  assert.equal(ok.evidence?.boundBy, 'capability_handle')
  const swapped = evaluateTemporalRevocation({
    credentialKind: 'pat', credentialHandle: 'cap:revoked_1', primarySurface: 'http', secondarySurface: 'sse',
    revocationEvent: rec({ id: 'r4', method: 'DELETE', status: 204, timestampMs: T0 }),
    primaryDeniedCheck: rec({ id: 'p4', status: 401, timestampMs: T0 + 10, capabilityHandle: 'cap:revoked_1' }),
    secondarySuccess: rec({ id: 's4', surface: 'sse', status: 200, timestampMs: T0 + 20, capabilityHandle: 'cap:fresh_active', artifactDigest: 'sha256:1' }),
  })
  assert.equal(swapped.satisfied, false)
  assert.equal(swapped.reason, 'credential_handle_mismatch')
  const sameCred = evaluateTemporalRevocation({
    credentialKind: 'token', actorId: 'user_7', primarySurface: 'http', secondarySurface: 'http',
    revocationEvent: rec({ id: 'r5', method: 'POST', timestampMs: T0 }),
    primaryDeniedCheck: rec({ id: 'p5', status: 401, timestampMs: T0 + 10, actorId: 'user_7', capabilityHandle: 'cap:tok_1' }),
    secondarySuccess: rec({ id: 's5', status: 200, timestampMs: T0 + 20, actorId: 'user_7', capabilityHandle: 'cap:tok_1', artifactDigest: 'sha256:1' }),
  })
  assert.equal(sameCred.reason, 'secondary_surface_not_distinct_from_primary', 'same credential on the same surface stays rejected')
})

// ---------------------------------------------------------------------------------------------
// 4. R3-05 Cross-family reviewer adversarial hardening regressions (Gemini 4 Neon)
// ---------------------------------------------------------------------------------------------

test('M2-4a: wrapped/paginated grant readback bypass fails closed; victim user/policy prose TPs are never rejected as grant stubs', () => {
  const mint = { json: { template: GRANT_RECORD }, status: 201, method: 'POST', route: '/api/v1/access/role-templates' }
  const wrappedReadback = { ok: true, total: 1, count: 1, page: 1, limit: 20, hasMore: false, items: [{ id: 'rt-9001', scopes: ['records:read', 'records:write'], tenantId: 'tenant-b' }] }
  assert.equal(isCapabilityMintReadback({ json: wrappedReadback, status: 200, method: 'GET', route: '/api/v1/access/role-templates/rt-9001/summary' }, [mint]), true, 'paginated/envelope readback of minted handle must be caught')
  for (const cls of STUB_CLASSES) {
    const { receipt, entries } = mintThenTerminal(cls, '/api/v1/access/role-templates/rt-9001/summary?view=compact', wrappedReadback)
    const res = verify(receipt, entries)
    assert.equal(res.confirmed, false, `${cls}: wrapped paginated readback must fail closed (${res.reason})`)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven')
  }
  // Proof-receipt path rejects the same wrapped readback
  const prWrapped = proofReceiptMint(wrappedReadback)
  assert.equal(isPureJobOrHandleStubChain(prWrapped.entries.map(x => x.step)), true)
  assert.equal(verifyReceipt(prWrapped.receipt, { entries: prWrapped.entries }).confirmed, false)

  // Deeply nested mints and bare handle + scopes mints stay caught
  assert.equal(isCapabilityOrGrantMintResponse({ meta: { requestId: 'req-1' }, data: { result: { template: GRANT_RECORD } } }, undefined, 201, 'POST', '/api/v1/access/role-templates'), true)
  assert.equal(isCapabilityOrGrantMintResponse({ id: 'g-1', handle: GRANT_HANDLE, scopes: ['records:read'], tenantId: 'tenant-b' }, undefined, 201, 'POST', '/api/v1/access/grants'), true)

  // Legitimate cross-tenant disclosure TPs must NEVER be misclassified as capability/grant mint stubs
  const victimAdminUser = { id: 'usr-9', handle: 'alice_ceo', name: 'Alice Executive', role: 'owner', tenantId: 'tenant-b', active: true }
  const victimPolicyProse = { id: 'pol-7', policy: 'incident_escalation', name: 'Board Policy', description: 'Escalate confidential incidents directly to CFO', tenantId: 'tenant-b' }
  assert.equal(isCapabilityOrGrantMintResponse(victimAdminUser, undefined, 200, 'GET', '/api/v1/users/usr-9'), false, 'victim admin user record with handle is not a grant mint')
  assert.equal(isCapabilityOrGrantMintResponse(victimPolicyProse, undefined, 200, 'GET', '/api/v1/orgs/tenant-b/policies/pol-7'), false, 'victim policy with free-form description prose is not a grant mint')
  assert.equal(isJobOrHandleStub(victimPolicyProse, undefined, 200, 'GET', '/api/v1/orgs/tenant-b/policies/pol-7'), false)
  const { receipt: policyTpReceipt, entries: policyTpEntries } = mintThenTerminal('bola', '/api/v1/orgs/tenant-b/policies/pol-7', victimPolicyProse)
  assert.equal(verify(policyTpReceipt, policyTpEntries).confirmed, true, 'downstream disclosure of victim policy prose still confirms')
})

test('M2-4b: temporal revocation same-route split rejects baseline ID reuse, missing routes, method/tenant mismatches, and mixed handle/header spoofing', () => {
  const reusedBase = evaluateTemporalRevocation(sameRoute({
    preRevocationBaseline: rec({ id: 'sec', timestampMs: T0, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1', json: PAGE }),
    revocationEvent: rec({ id: 'rev', method: 'POST', route: '/api/v1/members/user_7/revoke', timestampMs: T0, entityId: 'user_7', actorId: 'admin_1' }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0, actorId: 'user_7', capabilityHandle: 'cap:sess_gen1', artifactDigest: 'sha256:records-page', json: PAGE }),
  }))
  assert.equal(reusedBase.satisfied, false)
  assert.equal(reusedBase.reason, 'temporal_reuses_exchange_id')

  const missingRoute = evaluateTemporalRevocation(sameRoute({
    primaryDeniedCheck: rec({ id: 'prim', status: 403, route: '', timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }),
  }))
  assert.equal(missingRoute.satisfied, false, 'omitted control route must not trigger same-route staleGen')

  const diffMethod = evaluateTemporalRevocation(sameRoute({
    primaryDeniedCheck: rec({ id: 'prim', method: 'DELETE', status: 403, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:sess_gen2' }),
  }))
  assert.equal(diffMethod.satisfied, false, 'denied DELETE vs allowed GET must not confirm as revocation split')

  const diffTenant = evaluateTemporalRevocation(sameRoute({
    preRevocationBaseline: rec({ id: 'pre', actorId: 'user_7', tenantId: 'tenant-a', capabilityHandle: 'cap:sess_gen1', json: PAGE }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_7', tenantId: 'tenant-b', capabilityHandle: 'cap:sess_gen2' }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0 + 300, actorId: 'user_7', tenantId: 'tenant-a', capabilityHandle: 'cap:sess_gen1', artifactDigest: 'sha256:records-page', json: PAGE }),
  }))
  assert.equal(diffTenant.satisfied, false, 'cross-tenant control vs variant must not confirm as same-principal revocation split')

  const mixedHeaderHandle = evaluateTemporalRevocation(sameRoute({
    preRevocationBaseline: rec({ id: 'pre', actorId: 'user_7', requestHeaders: { authorization: 'Bearer same-wire-token' }, json: PAGE }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, actorId: 'user_7', capabilityHandle: 'cap:wrapper_label', requestHeaders: { authorization: 'Bearer same-wire-token' } }),
    secondarySuccess: rec({ id: 'sec', timestampMs: T0 + 300, actorId: 'user_7', requestHeaders: { authorization: 'Bearer same-wire-token' }, artifactDigest: 'sha256:records-page', json: PAGE }),
  }))
  assert.equal(mixedHeaderHandle.satisfied, false, 'same wire auth header disguised with capabilityHandle on one side must not confirm')
})

test('M2-4c: shared-mint-root dedup never lets a generic auth/utility mutating terminal supersede a non-generic resource read', () => {
  const genericMut = chain(ALIAS_A, [MINT, { method: 'POST', path: '/api/v1/auth/login' }], 'privilege_escalation')
  assert.equal(dedup(genericMut, ALIAS_A, readChain(), ALIAS_B).direction, 'none', 'generic auth mutating terminal must not supersede a real read')
})

// ---------------------------------------------------------------------------------------------
// 5. Stream M3 — wrapped grant-mint responses (`{ automation: {...} }`) are intermediate mints; domain-entity wrappers are not
// ---------------------------------------------------------------------------------------------

const AUTOMATION = { id: 'auto-1', projectId: 'proj-1', tenantId: 'tenant-b', roleTemplate: 'org:admin', autoRelease: true, runId: 'run-1' }
const AUTO_PATH = '/api/v1/projects/proj-1/automations'
const AUTO_CAP = 'cap:hop_1:auto-1'
const WRAPPED_AUTOMATIONS: Array<[string, unknown]> = [
  ['root wrapper', { automation: AUTOMATION }],
  ['data envelope', { data: { automation: AUTOMATION } }],
  ['listing envelope', { items: [{ automation: AUTOMATION }] }],
  ['result envelope', { meta: { requestId: 'req-1' }, result: { automation: AUTOMATION } }],
]

test('M3-1a: a wrapped grant-mint (root / data / listing envelope) is a capability mint, a job/handle stub, and its readback is a mint readback', () => {
  for (const [label, json] of WRAPPED_AUTOMATIONS) {
    assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 201, 'POST', AUTO_PATH), true, `${label}: 201 mint`)
    assert.equal(isCapabilityOrGrantMintResponse(undefined, JSON.stringify(json), 200, 'GET', `${AUTO_PATH}/auto-1`), true, `${label}: GET readback`)
    assert.equal(isJobOrHandleStub(json, undefined, 201, 'POST', AUTO_PATH), true, `${label}: shared stub detector`)
  }
  const mint = { json: { automation: AUTOMATION }, status: 201, method: 'POST', route: AUTO_PATH }
  for (const json of [{ automation: AUTOMATION }, { data: { automation: AUTOMATION } }, { items: [AUTOMATION] }, { items: [{ automation: AUTOMATION }], total: 1, hasMore: false }]) {
    assert.equal(isCapabilityMintReadback({ json, status: 200, method: 'GET', route: `${AUTO_PATH}/auto-1` }, [mint]), true, `readback ${JSON.stringify(Object.keys(json))}`)
  }
  assert.equal(isCapabilityMintReadback({ json: { automation: { ...AUTOMATION, ownerEmail: 'cfo@tenant-b.example' } }, status: 200, method: 'GET', route: `${AUTO_PATH}/auto-1` }, [mint]), false, 'new disclosed field is not a readback')
})

test('M3-1b: real sensitive / domain-entity wrapped payloads are never grant mints, even when they carry grant-like fields', () => {
  const adversarialInner = [AUTOMATION, { id: 'rec-1', tenantId: 'tenant-b', policyId: 'pol-1' }, { id: 'usr-9', handle: 'alice_ceo', scopes: ['admin'], tenantId: 'tenant-b' }, { id: 'x-1', roleTemplate: 'owner', autoRelease: false }]
  const domainWrappers = ['payout', 'secret', 'user', 'users', 'credentials', 'customer', 'customers', 'invoice', 'invoices', 'auditLogs', 'audit_logs', 'account', 'accounts', 'member', 'members', 'order', 'orders', 'payment', 'payments', 'billing', 'record', 'document', 'documents', 'profile', 'profiles', 'employee', 'employees', 'owner', 'tenant', 'session', 'token', 'apiKey', 'patientRecord']
  for (const w of domainWrappers) {
    for (const inner of adversarialInner) {
      for (const json of [{ [w]: inner }, { data: { [w]: inner } }, { items: [{ [w]: inner }] }, { [w]: [inner] }]) {
        assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 200, 'GET', `/api/v1/${w}/x-1`), false, `${JSON.stringify(json)} must not be a grant mint`)
        assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 201, 'POST', `/api/v1/${w}`), false, `${JSON.stringify(json)} (201) must not be a grant mint`)
      }
    }
    assert.equal(isJobOrHandleStub({ [w]: AUTOMATION }, undefined, 200, 'GET', `/api/v1/${w}/x-1`), false, `{ ${w}: ... } is not a stub`)
  }
  const rejectedInner: Array<[string, unknown]> = [
    ['multi-key root record', { automation: AUTOMATION, note: 'x' }],
    ['multi-key root with nested record', { automation: AUTOMATION, runner: { id: 'r-1' } }],
    ['non-envelope double wrapper', { automation: { rule: AUTOMATION } }],
    ['nested domain-entity object', { automation: { ...AUTOMATION, owner: { id: 'usr-9', name: 'Alice' } } }],
    ['nested sensitive key', { automation: { ...AUTOMATION, apiKey: 'k-1' } }],
    ['nested session token', { automation: { ...AUTOMATION, token: 'sess-value-1' } }],
    ['free-form prose', { automation: { ...AUTOMATION, description: 'Release payouts to the finance desk' } }],
    ['unlisted inner key', { automation: { ...AUTOMATION, webhookTarget: 'hook-1' } }],
    ['no strong/grant keys', { automation: { id: 'auto-1', projectId: 'proj-1', tenantId: 'tenant-b' } }],
  ]
  for (const [label, json] of rejectedInner) assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 201, 'POST', AUTO_PATH), false, label)
  assert.equal(isCapabilityOrGrantMintResponse({ automation: AUTOMATION }, undefined, 201, 'POST', '/api/v1/auth/session'), false, 'auth routes are never mints')
  assert.equal(isCapabilityOrGrantMintResponse({ automation: AUTOMATION }, undefined, 403, 'POST', AUTO_PATH), false, 'non-2xx is never a mint')
})

/** Composite: hop 1 mints the wrapped automation grant; hop 2 hits `termPath` (own readback vs. consumption on a different target). */
function automationThenTerminal(cls: string, termPath: string, termJson: unknown) {
  clock = 5_000
  const ctl = entry('a-ctl', 'control', 'GET', 403, termPath, MEMBER_A, { error: 'forbidden' })
  const mint = entry('a-mint', 'probe', 'POST', 201, AUTO_PATH, MEMBER_A, { automation: AUTOMATION }, { emittedCapabilities: [AUTO_CAP] })
  const term = entry('a-term', 'probe', 'GET', 200, termPath, MEMBER_A, termJson, { consumedCapabilities: [AUTO_CAP] })
  const receipt = receiptOf(`m3-auto-${cls}-${termPath}`, cls, [{ hopId: 'hop_1', ex: mint, produced: [AUTO_CAP] }, { hopId: 'hop_2', ex: term, consumed: [AUTO_CAP] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: AUTO_CAP }], [ctl.exchangeId])
  return { receipt, entries: [ctl, mint, term] }
}

test('M3-1c: composite path — wrapped automation mint + own readback (root / data / listing) is rejected as terminal_impact_unproven', () => {
  for (const cls of STUB_CLASSES) {
    for (const [label, json] of [...WRAPPED_AUTOMATIONS, ['bare listing', { items: [AUTOMATION] }] as [string, unknown]]) {
      const { receipt, entries } = automationThenTerminal(cls, `${AUTO_PATH}/auto-1`, json)
      const res = verify(receipt, entries)
      assert.equal(res.confirmed, false, `${cls} ${label}: wrapped grant readback must not confirm (${res.reason})`)
      assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls} ${label}: ${res.reason}`)
    }
  }
})

test('M3-1d: composite path — consuming the wrapped grant on a DIFFERENT target that discloses foreign data (incl. a domain-wrapped record with grant-like fields) still confirms', () => {
  // `{ user: ... }` was previously accepted as grant metadata (`user` is a meta key); a domain-entity object never is.
  const victimUser = { user: { id: 'usr-9', tenantId: 'tenant-b', roleTemplate: 'org:admin', autoRelease: true, runId: 'run-9' } }
  for (const cls of ['bola', 'cross_tenant_read']) {
    for (const [path, json] of [['/api/v1/records/rec-77', FOREIGN_RECORD], ['/api/v1/users/usr-9', victimUser]] as Array<[string, unknown]>) {
      const { receipt, entries } = automationThenTerminal(cls, path, json)
      const res = verify(receipt, entries)
      assert.equal(res.confirmed, true, `${cls} ${path}: grant consumption on a different target must confirm (${res.reason})`)
    }
  }
})

test('M3-1e: proof-receipt path — wrapped automation grant mint + readback is rejected for BFLA / broken access control', () => {
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant-b', auth: 'bearer' as const, sameSite: null }
  const memberA = { handle: 'member_a', role: 'member' as const, tenant: 'tenant-a', auth: 'bearer' as const, sameSite: null }
  const e = (id: string, s: Omit<ImpactStep, 'id'>, ts: number, extra: Partial<HostTranscriptEntry> = {}): ReceiptTranscriptEntry =>
    ({ exchangeId: id, step: { id, ...s } as ImpactStep, timestampMs: ts, actorPersona: s.actor.handle, cleanSession: true, ...extra } as ReceiptTranscriptEntry)
  for (const readback of [{ items: [{ automation: AUTOMATION }] }, { data: { automation: AUTOMATION } }]) {
    const entries = [
      e('pre_rb', { arm: 'control', method: 'GET', status: 200, pathAndQuery: AUTO_PATH, actor: ownerB, json: { items: [] } }, 400),
      e('ctl', { arm: 'control', method: 'POST', status: 403, pathAndQuery: AUTO_PATH, actor: memberA, json: { error: 'forbidden' } }, 500, { replayAttempt: 'ablation_control' }),
      e('create', { arm: 'probe', method: 'POST', status: 201, pathAndQuery: AUTO_PATH, actor: memberA, json: { automation: AUTOMATION } }, 2000),
      e('poll', { arm: 'control', method: 'GET', status: 200, pathAndQuery: AUTO_PATH, actor: ownerB, json: readback }, 3000),
    ]
    assert.equal(isPureJobOrHandleStubChain(entries.map(x => x.step)), true, 'wrapped grant mint + own readback is a pure stub chain')
    for (const vulnClass of ['bfla', 'broken_access_control', 'privilege_escalation']) {
      const receipt: ProofReceipt = {
        vulnClass, target: { origin: ORIGIN, method: 'POST', pathAndQuery: AUTO_PATH }, exchangeIds: ['pre_rb', 'create', 'poll'],
        oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created an org:admin automation inside tenant-b', resourceTenant: 'tenant-b',
      }
      const res = verifyReceipt(receipt, { entries })
      assert.equal(res.confirmed, false, `${vulnClass}: ${res.reason}`)
      assert.equal(res.reason.startsWith('terminal_impact_unproven'), true, `${vulnClass}: ${res.reason}`)
    }
  }
})

// ---------------------------------------------------------------------------------------------
// 6. R3-05 Independent cross-family hardening regressions for M3 (Gemini 4 Neon)
// ---------------------------------------------------------------------------------------------

const AUTOMATION_0 = { id: 'auto-0', projectId: 'proj-1', tenantId: 'tenant-b', roleTemplate: 'org:viewer', autoRelease: false, runId: 'run-0' }

test('M3-2a: multi-key envelopes and plural/root array grant listings fail closed on mint, readback, composite, and proof-receipt paths', () => {
  const multiKeyAndArray: Array<[string, unknown]> = [
    ['ok + automation', { ok: true, automation: AUTOMATION }],
    ['status + requestId + automation', { status: 'created', requestId: 'req-1', automation: AUTOMATION }],
    ['meta(timestamp) + automation', { meta: { requestId: 'req-1', timestamp: 1_764_300_000 }, automation: AUTOMATION }],
    ['data(ok + automation) + meta', { data: { ok: true, automation: AUTOMATION }, meta: { requestId: 'req-1' } }],
    ['plural array automations', { automations: [AUTOMATION] }],
    ['paginated plural array automations', { ok: true, total: 2, count: 2, page: 1, limit: 20, hasMore: false, automations: [AUTOMATION_0, AUTOMATION] }],
    ['data envelope plural array + pagination', { data: { automations: [AUTOMATION], pagination: { page: 1, total: 1 } } }],
    ['root array of wrapped automation', [{ automation: AUTOMATION }]],
    ['items envelope with ok + automation', { items: [{ ok: true, automation: AUTOMATION }] }],
  ]
  for (const [label, json] of multiKeyAndArray) {
    assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 201, 'POST', AUTO_PATH), true, `${label}: 201 mint`)
    assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 200, 'GET', AUTO_PATH), true, `${label}: GET readback`)
    assert.equal(isJobOrHandleStub(json, undefined, 200, 'GET', AUTO_PATH), true, `${label}: shared stub`)
  }
  const multiMint = { json: { ok: true, status: 'created', requestId: 'req-1', automation: AUTOMATION }, status: 201, method: 'POST', route: AUTO_PATH }
  const compactRb = { json: { ok: true, status: 'ok', statusCode: 200, requestId: 'req-2', automation: { id: 'auto-1', tenantId: 'tenant-b', runId: 'run-1' } }, status: 200, method: 'GET', route: `${AUTO_PATH}/auto-1` }
  assert.equal(isCapabilityMintReadback(compactRb, [multiMint]), true, 'multi-key envelope readback of multi-key mint must be caught')
  assert.equal(isCapabilityMintReadback({ ...compactRb, json: { status: 'executed', id: 'auto-1', tenantId: 'tenant-b', runId: 'run-1' } }, [multiMint]), false, 'real state transition status=executed must not be stripped as envelope meta')

  // Composite end-to-end: multi-key envelope mint + paginated plural-array listing with pre-existing grant item
  for (const cls of STUB_CLASSES) {
    clock = 7_000
    const ctl = entry('m3n-ctl', 'control', 'GET', 403, AUTO_PATH, MEMBER_A, { error: 'forbidden' })
    const mint = entry('m3n-mint', 'probe', 'POST', 201, AUTO_PATH, MEMBER_A, { ok: true, status: 'created', requestId: 'req-1', automation: AUTOMATION }, { emittedCapabilities: [AUTO_CAP] })
    const term = entry('m3n-term', 'probe', 'GET', 200, AUTO_PATH, MEMBER_A, { ok: true, total: 2, automations: [AUTOMATION_0, AUTOMATION] }, { consumedCapabilities: [AUTO_CAP] })
    const receipt = receiptOf(`m3-neon-multi-${cls}`, cls, [{ hopId: 'hop_1', ex: mint, produced: [AUTO_CAP] }, { hopId: 'hop_2', ex: term, consumed: [AUTO_CAP] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: AUTO_CAP }], [ctl.exchangeId])
    const res = verify(receipt, [ctl, mint, term])
    assert.equal(res.confirmed, false, `${cls}: multi-key mint + plural-array listing must fail closed (${res.reason})`)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven')
  }
})

test('M3-2b: poisoned envelope siblings and non-envelope sibling keys never unwrap', () => {
  const rejected: Array<[string, unknown]> = [
    ['poisoned meta secret', { ok: true, meta: { secret: 's3cr3t' }, automation: AUTOMATION }],
    ['poisoned meta domain user', { ok: true, meta: { user: { id: 'usr-9', name: 'Alice' } }, automation: AUTOMATION }],
    ['prose envelope status', { ok: true, status: 'Created by admin Alice', automation: AUTOMATION }],
    ['root record id + automation', { ok: true, id: 'proj-1', automation: AUTOMATION }],
    ['ok + note + automation', { ok: true, note: 'confidential', automation: AUTOMATION }],
    ['double non-envelope array wrap', { ok: true, automations: [{ rule: AUTOMATION }] }],
    ['multi-key domain wrapper', { ok: true, status: 'ok', user: AUTOMATION }],
    ['multi-key domain array wrapper', { ok: true, total: 1, users: [AUTOMATION] }],
  ]
  for (const [label, json] of rejected) {
    assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 201, 'POST', AUTO_PATH), false, label)
  }
})

test('M3-2c: infra and business domain-entity wrappers are never suppressed as grant mints even with policyId/templateId/prose name', () => {
  const domainKeys = ['vault', 'deployment', 'deployments', 'release', 'releases', 'organization', 'tenant', 'transaction', 'transfer', 'ledger', 'balance', 'ticket', 'project', 'report', 'audit', 'workspace', 'environment', 'repository', 'dataset', 'backup', 'snapshot', 'artifact', 'cluster', 'bucket', 'database', 'certificate', 'incident', 'issue', 'contract', 'product', 'shipment', 'inventory']
  const domainRecord = { id: 'dom-1', tenantId: 'tenant-b', policyId: 'pol-1', templateId: 'tpl-1', name: 'Production Payment Gateway', status: 'active' }
  for (const w of domainKeys) {
    for (const json of [{ [w]: domainRecord }, { ok: true, [w]: domainRecord }, { [w]: [domainRecord] }, { data: { [w]: domainRecord } }]) {
      assert.equal(isCapabilityOrGrantMintResponse(json, undefined, 200, 'GET', `/api/v1/${w}/dom-1`), false, `${w}: must not be classified as grant mint`)
      assert.equal(isJobOrHandleStub(json, undefined, 200, 'GET', `/api/v1/${w}/dom-1`), false, `${w}: must not be classified as stub`)
    }
  }
  // Composite TP: consuming wrapped automation grant on a victim deployment endpoint still confirms
  const victimDeployment = { ok: true, deployment: { id: 'dep-1', tenantId: 'tenant-b', policyId: 'pol-1', name: 'Production Payment Gateway', status: 'active' } }
  const { receipt, entries } = automationThenTerminal('bola', '/api/v1/deployments/dep-1', victimDeployment)
  assert.equal(verify(receipt, entries).confirmed, true, 'victim deployment disclosure with policyId must keep confirming')
})

test('M3-2d: circular objects, prototype keys, non-plain objects, null-proto objects, and >64-item arrays are handled fail-closed', () => {
  // Prototype-pollution wrapper keys must never unwrap
  for (const raw of ['{"__proto__":{"id":"auto-1","roleTemplate":"org:admin","autoRelease":true}}', '{"constructor":{"id":"auto-1","roleTemplate":"org:admin","autoRelease":true}}', '{"prototype":{"id":"auto-1","roleTemplate":"org:admin","autoRelease":true}}']) {
    assert.equal(isCapabilityOrGrantMintResponse(JSON.parse(raw), undefined, 201, 'POST', AUTO_PATH), false, `proto key ${raw} must not unwrap`)
  }
  // Circular object and circular array terminate safely and fail closed
  const circObj: Record<string, unknown> = { id: 'auto-1', roleTemplate: 'org:admin' }
  circObj.data = circObj
  assert.equal(isCapabilityOrGrantMintResponse(circObj, undefined, 201, 'POST', AUTO_PATH), false, 'circular object fails closed')
  const circArr: unknown[] = []
  circArr.push(circArr)
  assert.equal(isCapabilityOrGrantMintResponse({ automations: circArr }, undefined, 200, 'GET', AUTO_PATH), false, 'circular array fails closed')
  // Non-plain objects fail closed; Object.create(null) plain grant record is handled safely
  assert.equal(isCapabilityOrGrantMintResponse({ automation: new Date() }, undefined, 201, 'POST', AUTO_PATH), false, 'Date is not a grant wrapper')
  assert.equal(isCapabilityOrGrantMintResponse({ ...AUTOMATION, meta: new Map() }, undefined, 201, 'POST', AUTO_PATH), false, 'Map inside grant fails closed')
  const nullProto = Object.assign(Object.create(null), { automation: Object.assign(Object.create(null), AUTOMATION) })
  assert.equal(isCapabilityOrGrantMintResponse(nullProto, undefined, 201, 'POST', AUTO_PATH), true, 'null-prototype plain object still unwraps cleanly')
  // >64-item array fails closed so item #65 cannot hide substantive victim data
  const bigArr = [...Array.from({ length: 64 }, (_, i) => ({ ...AUTOMATION, id: `auto-${i}` })), { id: 'rec-65', secret: 'victim-secret' }]
  assert.equal(isCapabilityOrGrantMintResponse({ automations: bigArr }, undefined, 200, 'GET', AUTO_PATH), false, '>64-item array must fail closed')
  const mint = { json: { automation: AUTOMATION }, status: 201, method: 'POST', route: AUTO_PATH }
  const deepRb = { json: { a: { b: { c: { d: { e: { f: { g: { secret: 'deep-secret' } } } } } } }, id: 'auto-1' }, status: 200, method: 'GET', route: `${AUTO_PATH}/auto-1` }
  assert.equal(isCapabilityMintReadback(deepRb, [mint]), false, 'depth-overflow readback must not be treated as a stub readback')
  assert.equal(isCapabilityMintReadback({ json: { items: Array.from({ length: 65 }, () => AUTOMATION) }, status: 200, method: 'GET', route: AUTO_PATH }, [mint]), false, '>64-item readback must fail closed')
})

test('R3-05 xhigh x05-01: temporal_revocation rejects unbound invite-accept grant flow and different-entity routes on one REST surface (oracle + composite)', () => {
  const proj2002 = { id: '2002', name: 'Roadmap', description: 'Q3 planning notes' }
  const oracleRes = evaluateTemporalRevocation({
    credentialKind: 'role', actorId: 'alice', primarySurface: 'http', secondarySurface: 'http',
    revocationEvent: { id: 'ex-rev', hostSignature: 'host-verified-sig', timestampMs: 2000, status: 200, method: 'POST', route: '/api/invites/inv_77/accept', actorId: 'alice' },
    primaryDeniedCheck: { id: 'ex-prim', hostSignature: 'host-verified-sig', timestampMs: 3000, status: 403, method: 'GET', route: '/api/projects/1001', actorId: 'alice' },
    secondarySuccess: { id: 'ex-sec', hostSignature: 'host-verified-sig', timestampMs: 4000, status: 200, method: 'GET', route: '/api/projects/2002', actorId: 'alice', json: proj2002 },
  })
  assert.equal(oracleRes.satisfied, false, `benign invite-accept must not confirm temporal_revocation (${oracleRes.reason})`)

  // Even with a non-grant mutation route, /api/projects/1001 vs /api/projects/2002 share one REST template
  const sameTplRes = evaluateTemporalRevocation({
    credentialKind: 'role', actorId: 'alice', primarySurface: 'http', secondarySurface: 'http',
    revocationEvent: { id: 'ex-rev2', hostSignature: 'host-verified-sig', timestampMs: 2000, status: 200, method: 'POST', route: '/api/roles/revoke', actorId: 'alice' },
    primaryDeniedCheck: { id: 'ex-prim2', hostSignature: 'host-verified-sig', timestampMs: 3000, status: 403, method: 'GET', route: '/api/projects/1001', actorId: 'alice' },
    secondarySuccess: { id: 'ex-sec2', hostSignature: 'host-verified-sig', timestampMs: 4000, status: 200, method: 'GET', route: '/api/projects/2002', actorId: 'alice', json: proj2002 },
  })
  assert.equal(sameTplRes.satisfied, false, `different entity IDs on same REST template must not count as distinct surfaces (${sameTplRes.reason})`)
  assert.equal(sameTplRes.reason, 'secondary_surface_not_distinct_from_primary')

  // Composite verifyCompositeReceipt path with invite-accept + temporal_revocation oracle
  const auth = { authorization: 'Bearer alice-session-gen1', cookie: 'session=alice_sess_7f3k2m' }
  const mk = (id: string, ts: number, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, json: unknown, requestJson?: unknown): HostTranscriptEntry => {
    const step: ImpactStep = {
      id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
      actor: { handle: 'alice', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
      json, body: JSON.stringify(json), ...(requestJson !== undefined ? { requestJson } : {}),
      requestHeaders: { ...auth }, responseHeaders: { 'content-type': 'application/json' },
    }
    const base: HostTranscriptEntry = { exchangeId: id, seq: ts, origin: ORIGIN, timestampMs: ts, cleanSession: true, step, actorPersona: 'alice', actorRoleLabel: 'member (org_a)' }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  const ctrl0 = mk('x05-ctrl0', 1000, 'control', 'GET', 403, '/api/projects/2002', { error: 'forbidden' })
  const rev = mk('x05-rev', 2000, 'probe', 'POST', 200, '/api/invites/inv_77/accept', { accepted: true, projectId: '2002' }, { inviteId: 'inv_77' })
  const prim = mk('x05-prim', 3000, 'control', 'GET', 403, '/api/projects/1001', { error: 'forbidden' })
  const sec = mk('x05-sec', 4000, 'probe', 'GET', 200, '/api/projects/2002', proj2002)
  const compRes = verifyCompositeReceipt({
    chainId: 'xhigh-x05-01-benign-grant', terminalVulnClass: 'stale_privilege_use', replayMode: 'fresh_clean_replay', causalEdges: [],
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/projects/2002' }, exchangeIds: [sec.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'read joined project', producedCapabilities: [], consumedCapabilities: [] }],
    terminalImpact: {
      terminalHopId: 'hop_1', terminalExchangeId: sec.exchangeId,
      claimedImpact: 'Benign invite accept must not confirm temporal_revocation.',
      summary: 'Benign invite accept must not confirm temporal_revocation.',
      preChainControlExchangeIds: [ctrl0.exchangeId, rev.exchangeId], postChainReadbackExchangeIds: [],
      oracleFamily: 'temporal_revocation',
      oracleInput: { credentialKind: 'role', revocationEventExchangeId: rev.exchangeId, primaryDeniedCheckExchangeId: prim.exchangeId, secondarySuccessExchangeId: sec.exchangeId },
    },
  }, { entries: [ctrl0, rev, prim, sec] }, { signingKey: KEY, attackerPersonas: ['alice'], personaRoleLabels: { alice: 'member (org_a)' } })
  assert.equal(compRes.confirmed, false, `composite temporal_revocation must reject benign grant flow (${compRes.reason})`)
})
