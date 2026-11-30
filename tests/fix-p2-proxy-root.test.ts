/**
 * Universal Primitive 2 proxy/root fixes (`agents/fix-p2-proxy-root`). Hermetic: pure structural fixtures plus a
 * temp SQLite store; no network, no model, no app- or route-specific rules.
 *
 *  Fix 2a — transcript-witnessed transparent-proxy origin aliases (`deriveTranscriptOriginAliases`), fed by a proof's
 *           signed transcript AND the run's `broker_exchanges` (cross-script proxies), threaded through the store chokepoint, quotient, same-class composite and supersession matchers, the canonical fingerprint
 *           origin, and in-chain response-minted id scrubbing of the root `targetAuthority`.
 *  Fix 3  — earliest persona-originated privilege-crossing root mint (`selectPersonaRootMintHop`, R1+R2+R3), shared by
 *           `extractRootViolationEdge` and the composite `rootMintSpec`.
 *  Fix F8 — a distinct confirmed composite deduplicated onto a reused confirmed spec survives as a secondary receipt.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  classifyRootViolationQuotientPair,
  compositeChainSignatureKey,
  matchesSameClassCompositeDuplicateRow,
  mergeChainFindingWithCompositeUpgrade,
  extractCompositeChainDedupSignature,
  resolveCompositeSupersessionMatch,
  withSecondaryConfirmedCompositeReceipt,
  type UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import { computeFindingFingerprint, normalizeOrigin } from '../src/server/core/dedup/finding-fingerprint.ts'
import * as dedupIndex from '../src/server/core/dedup/index.ts'
import {
  DEFAULT_ORIGIN_POLICY,
  brokerOriginExchangesOf,
  canonicalAliasOrigin,
  createOriginPolicy,
  deriveTranscriptOriginAliases,
  originPolicyFromBrokerExchanges,
  originPolicyFromVerifyTranscript,
  transcriptOriginExchangesOf,
  type TranscriptOriginExchange,
} from '../src/server/core/dedup/origin-policy.ts'
import {
  extractRootViolationEdge,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  selectPersonaRootMintHop,
  withCallerDenials,
  type RootMintSubject,
} from '../src/server/core/dedup/root-violation-edge.ts'
import { DEFAULT_DEDUP_POLICY } from '../src/server/core/dedup/spi.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const EDGE = 'http://127.0.0.1:4911'
const API = 'http://127.0.0.1:4912'
const TWIN = 'http://127.0.0.1:4913'
const SYNC = '/v1/integrations/registry/sync'
type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

// ---------------------------------------------------------------------------------------------
// Fix 2a fixtures
// ---------------------------------------------------------------------------------------------

function ex(origin: string, over: Partial<TranscriptOriginExchange> = {}): TranscriptOriginExchange {
  return {
    origin, method: 'POST', pathAndQuery: SYNC, credentialIdentity: 'alice', status: 200,
    bodyDigest: 'a'.repeat(64), bodyBytes: 180, mediaType: 'application/json', mintedIds: [], ...over,
  }
}

const proxyPair = (over: Partial<TranscriptOriginExchange> = {}) => [ex(EDGE, over), ex(API, over)]

test('2a: same (method, path+query, credential) on two origins with identical non-trivial 2xx bodies is a declared alias', () => {
  const rules = deriveTranscriptOriginAliases(proxyPair())
  assert.equal(rules.length, 1)
  assert.deepEqual(rules[0]!.origins, [EDGE, API].map(normalizeOrigin).sort())
  const policy = createOriginPolicy(rules)
  assert.equal(policy.explain(EDGE, API).reason, 'declared_alias')
  assert.equal(policy.equivalent(EDGE, TWIN), false, 'an unwitnessed origin never joins the group')
  // A run-minted id in a small body also witnesses the alias.
  assert.equal(deriveTranscriptOriginAliases(proxyPair({ bodyBytes: 9, mediaType: 'text/plain', mintedIds: ['reg_81f2'] })).length, 1)
  // Deterministic regardless of transcript order.
  const shuffled = [ex(API, { pathAndQuery: '/v1/a' }), ...proxyPair(), ex(EDGE, { pathAndQuery: '/v1/a' })]
  assert.deepEqual(deriveTranscriptOriginAliases(shuffled), deriveTranscriptOriginAliases([...shuffled].reverse()))
})

test('2a: a contradicting pair anywhere (status or body) means distinct apps / hardened twins — never aliased', () => {
  const statusConflict = [...proxyPair(), ex(EDGE, { method: 'GET', pathAndQuery: '/v1/profile' }), ex(API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403 })]
  assert.deepEqual(deriveTranscriptOriginAliases(statusConflict), [], 'hardened twin denies where the other serves')
  const bodyConflict = [...proxyPair(), ex(EDGE, { method: 'GET', pathAndQuery: '/v1/profile' }), ex(API, { method: 'GET', pathAndQuery: '/v1/profile', bodyDigest: 'b'.repeat(64) })]
  assert.deepEqual(deriveTranscriptOriginAliases(bodyConflict), [], 'conflicting bodies on a shared key')
  assert.deepEqual(deriveTranscriptOriginAliases([ex(EDGE), ex(API, { bodyDigest: 'c'.repeat(64) })]), [], 'same route, different body')
  // Transitive grouping never bridges a contradiction: EDGE~API and API~TWIN witnessed, EDGE vs TWIN contradicts.
  const bridged = [
    ...proxyPair(),
    ex(API, { pathAndQuery: '/v1/b', bodyDigest: 'd'.repeat(64) }), ex(TWIN, { pathAndQuery: '/v1/b', bodyDigest: 'd'.repeat(64) }),
    ex(EDGE, { pathAndQuery: '/v1/c' }), ex(TWIN, { pathAndQuery: '/v1/c', status: 401 }),
  ]
  const rules = deriveTranscriptOriginAliases(bridged)
  assert.equal(rules.length, 1)
  assert.equal(rules[0]!.origins.includes(normalizeOrigin(EDGE)) && rules[0]!.origins.includes(normalizeOrigin(TWIN)), false)
})

test('2a: utility routes, trivial / empty bodies, non-2xx, and distinct credentials never witness an alias', () => {
  for (const pathAndQuery of ['/health', '/api/healthz', '/status', '/metrics', '/', '/static/app.js', '/assets/logo.svg', '/login', '/v1/auth/token', '/favicon.ico']) {
    assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ pathAndQuery })), [], pathAndQuery)
  }
  assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ bodyBytes: 2 })), [], 'empty {} body')
  assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ mediaType: 'text/plain', bodyBytes: 2 })), [], 'trivial constant string')
  assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ status: 404 })), [], 'non-2xx')
  assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ bodyDigest: null })), [], 'no recorded digest')
  assert.deepEqual(deriveTranscriptOriginAliases([ex(EDGE), ex(API, { credentialIdentity: 'bob' })]), [], 'different credential identity')
})

test('2a: originPolicyFromVerifyTranscript reads signed transcript records + host entries; no witness keeps the default policy', () => {
  const rec = (exchangeId: string, origin: string, status = 200, bodySha256 = 'e'.repeat(64)) => ({
    exchangeId, request: { origin, method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' }, response: { status, bodyBytes: 4, bodySha256, mediaType: 'application/json' },
  })
  const proof = { transcriptRecords: [rec('x1', EDGE), rec('x2', API)], hostTranscript: { entries: [{ exchangeId: 'x1', emittedCapabilities: ['cap:reg'] }, { exchangeId: 'x2', entityId: 'reg_1' }] } }
  assert.equal(transcriptOriginExchangesOf(proof).length, 2)
  assert.equal(originPolicyFromVerifyTranscript(proof).explain(EDGE, API).reason, 'declared_alias')
  assert.equal(originPolicyFromVerifyTranscript({ transcriptRecords: [rec('x1', EDGE), rec('x2', API, 403)] }), DEFAULT_ORIGIN_POLICY)
  assert.equal(originPolicyFromVerifyTranscript(null), DEFAULT_ORIGIN_POLICY)
})

test('2a: canonical fingerprint origin collapses declared aliases and leaves everything else untouched', () => {
  const policy = createOriginPolicy(deriveTranscriptOriginAliases(proxyPair()))
  assert.equal(canonicalAliasOrigin(API, policy), canonicalAliasOrigin(EDGE, policy))
  assert.equal(canonicalAliasOrigin(TWIN, policy), TWIN)
  assert.equal(canonicalAliasOrigin(API), API, 'default policy is identity')
  const fp = (origin: string) => computeFindingFingerprint({ origin: canonicalAliasOrigin(origin, policy), cwe: 'CWE-639', category: 'broken-access-control', endpoint: SYNC, method: 'POST' }).hash
  assert.equal(fp(EDGE), fp(API))
  assert.notEqual(fp(EDGE), fp(TWIN))
  assert.equal(typeof dedupIndex.originPolicyFromVerifyTranscript, 'function', 'exported through the dedup barrel')
})

// ---------------------------------------------------------------------------------------------
// Chain fixtures (Fix 2a threading + Fix 3 + F8)
// ---------------------------------------------------------------------------------------------

interface Hop { hopId: string; method: string; path: string; origin?: string; caps?: string[]; entityId?: string; vulnClass?: string }

function receipt(chainId: string, hops: Hop[], edges: Array<[string, string, string]>, terminalVulnClass = 'bola') {
  return {
    chainId, terminalVulnClass, replayMode: 'fresh_clean_replay',
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http', target: { origin: h.origin ?? EDGE, method: h.method, pathAndQuery: h.path }, exchangeIds: [`${chainId}-${h.hopId}`],
      oobEventIds: [], browserTraceIds: [], claimedDelta: 'step', producedCapabilities: h.caps ?? [], consumedCapabilities: [],
      ...(h.entityId ? { entityId: h.entityId } : {}), ...(h.vulnClass ? { proofReceipt: { vulnClass: h.vulnClass } } : {}),
    })),
    causalEdges: edges.map(([fromHopId, toHopId, capabilityHandle]) => ({ kind: 'value_binding', fromHopId, toHopId, capabilityHandle })),
    terminalImpact: { terminalHopId: hops[hops.length - 1]!.hopId, claimedImpact: 'impact', summary: 'impact', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
  }
}

/** Two-hop root mint -> terminal on `origin` (root + terminal on the same origin, as an upstream API or its edge proxy). */
function proxiedChain(chainId: string, origin: string, terminalPath = '/v1/registry/items/7') {
  return receipt(chainId, [
    { hopId: 'h1', method: 'POST', path: SYNC, origin, caps: ['cap:registry'] },
    { hopId: 'h2', method: 'GET', path: terminalPath, origin },
  ], [['h1', 'h2', 'cap:registry']])
}

function chainFinding(id: string, origin: string, rec: unknown, hopActors: Record<string, string | null> = { h1: 'alice', h2: 'cap:registry' }, extra: Record<string, unknown> = {}): EvidenceFinding {
  return {
    id, origin, title: `chain ${id}`, status: 'confirmed', severity: 'high', category: 'broken-access-control', cwe: 'CWE-639',
    reason: 'r', remediation: 'fix', confidence: 'high', evidenceIds: [`ev-${id}`], exchangeIds: [], scopeRevision: 1, findingKind: 'multi_step_chain',
    fingerprintHash: `fp-${id}`, evidence: { compositeReceipt: rec, hopActors, hopCount: 2, multiStepChain: true, ...extra },
  } as EvidenceFinding
}

const aliasPolicy = () => createOriginPolicy(deriveTranscriptOriginAliases(proxyPair()))

test('2a: the alias policy threads through the quotient pair, same-class composite row, and composite supersession', () => {
  const onEdge = chainFinding('edge', EDGE, proxiedChain('c-edge', EDGE))
  const onApi = chainFinding('api', API, proxiedChain('c-api', API))
  const policy = aliasPolicy()
  assert.equal(classifyRootViolationQuotientPair(onApi, onEdge), 'none', 'default D2=B keeps distinct ports apart')
  assert.equal(classifyRootViolationQuotientPair(onApi, onEdge, policy), 'same_terminal')
  const twin = chainFinding('twin', TWIN, proxiedChain('c-twin', TWIN))
  assert.equal(classifyRootViolationQuotientPair(twin, onEdge, policy), 'none', 'unaliased twin stays separate')

  const sig = extractCompositeChainDedupSignature({ origin: API, evidence: onApi.evidence })
  assert.equal(matchesSameClassCompositeDuplicateRow(API, sig, { finding: onEdge }).matched, false)
  assert.equal(matchesSameClassCompositeDuplicateRow(API, sig, { finding: onEdge }, policy).matched, true)
  assert.equal(matchesSameClassCompositeDuplicateRow(TWIN, sig, { finding: onEdge }, policy).matched, false)

  const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) =>
    normalizeOrigin(a.origin) === normalizeOrigin(b.origin) && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
  const resolve = (originPolicy?: typeof policy) => resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
    incomingReceipt: proxiedChain('c-api', API) as never, incomingOrigin: API, incomingUpstreamNonGeneric: [],
    earlierCompReceipt: proxiedChain('c-edge', EDGE) as never, earlierOrigin: EDGE, earlierEndpoints: [], endpointsMatchExact: exact, originPolicy,
  })
  assert.equal(resolve().direction, 'none')
  assert.notEqual(resolve(policy).direction, 'none')
})

test('2a: findDuplicateChainFinding collapses a proxied duplicate only under the transcript-witnessed policy', async t => {
  const ctx = await setup(t)
  const edgeHash = computeFindingFingerprint({ origin: EDGE, cwe: 'CWE-639', category: 'broken-access-control', endpoint: SYNC, method: 'POST' }).hash
  const row = upsert(ctx, { ...chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)), fingerprintHash: edgeHash })
  const policy = aliasPolicy()
  // Canonical fingerprint origin: an un-hashed candidate on the upstream origin hashes onto the edge row.
  const byHash = { origin: API, cwe: 'CWE-639', category: 'broken-access-control' as Finding['category'], title: 't', fingerprintHash: undefined, endpoint: SYNC, method: 'POST' }
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, byHash), undefined)
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, byHash, undefined, policy)?.id, row.id)
  // Quotient / same-class composite path on a hashed candidate.
  const candidate = chainFinding(randomUUID(), API, proxiedChain('c-api', API))
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate), undefined)
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate, undefined, policy)?.id, row.id)
  const merged = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate, row.replaySpecId!, [API], { originPolicy: policy })
  assert.equal(merged.id, row.id, 'upsert threads the policy through its own duplicate lookup')
})

test('2a: in-chain response-minted ids are scrubbed from the root targetAuthority; pre-existing entities are kept', () => {
  const minted = (id: string) => receipt(`c-${id}`, [
    { hopId: 'h0', method: 'POST', path: '/v1/invites', entityId: id },
    { hopId: 'h1', method: 'POST', path: `/v1/invites/${id}/resolve`, caps: ['cap:member'] },
    { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
  ], [['h1', 'h2', 'cap:member']])
  const subject = (rec: unknown): RootMintSubject => ({ origin: EDGE, compositeReceipt: rec, hopActors: { h0: 'alice', h1: 'alice', h2: 'cap:member' } })
  const a = extractRootViolationEdge(subject(minted('inv_9f3a')))!, b = extractRootViolationEdge(subject(minted('inv_77b1')))!
  assert.equal(a.targetAuthority, null)
  assert.equal(rootViolationEdgesEquivalent(a, b, DEFAULT_DEDUP_POLICY), true, 'per-run minted ids never fragment one root edge')
  // A root hop whose explicit entityId was minted in-chain falls back to the scrubbed route.
  const explicit = receipt('c-x', [
    { hopId: 'h0', method: 'POST', path: '/v1/invites', entityId: 'inv_5c' },
    { hopId: 'h1', method: 'POST', path: '/v1/invites/resolve', caps: ['cap:member'], entityId: 'inv_5c' },
    { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
  ], [['h1', 'h2', 'cap:member']])
  assert.equal(extractRootViolationEdge(subject(explicit))!.targetAuthority, null)
  // A pre-existing entity read from the path (not response-minted) stays an anchor.
  const existing = (project: string) => receipt(`c-p${project}`, [
    { hopId: 'h0', method: 'GET', path: `/v1/projects/${project}`, entityId: project },
    { hopId: 'h1', method: 'POST', path: `/v1/projects/${project}/invite`, caps: ['cap:member'] },
    { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
  ], [['h1', 'h2', 'cap:member']])
  const p7 = extractRootViolationEdge(subject(existing('7')))!, p8 = extractRootViolationEdge(subject(existing('8')))!
  assert.equal(p7.targetAuthority, 'path:/v1/projects/7/invite')
  assert.equal(rootViolationEdgesEquivalent(p7, p8, DEFAULT_DEDUP_POLICY), false)
})

// ---------------------------------------------------------------------------------------------
// Fix 2a — run-level `broker_exchanges` witnesses (cross-script transparent proxy)
// ---------------------------------------------------------------------------------------------

const SYNC_BODY = '{"registry":{"id":"reg_81f2","items":[{"sku":"a-1"},{"sku":"b-2"}]}}'

/** A `broker_exchanges` row subset as `listRunBrokerOriginRows` returns it. */
function brokerRow(origin: string, over: Record<string, unknown> = {}) {
  return {
    origin, finalOrigin: origin, redirectOrigins: [] as string[], method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' as string | null,
    status: 200, mediaType: 'application/json', reqHeaders: { 'content-type': 'application/json' } as Record<string, string>,
    bodyPreview: SYNC_BODY, bodySha256: 'f'.repeat(64), ...over,
  }
}

/** A proof whose signed transcript touched exactly one origin. */
function singleOriginProof(origin: string, bodySha256 = 'f'.repeat(64)) {
  return { transcriptRecords: [{ exchangeId: `x-${origin}`, request: { origin, method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' }, response: { status: 200, bodyBytes: SYNC_BODY.length, bodySha256, mediaType: 'application/json' } }] }
}

function recordBroker(ctx: Awaited<ReturnType<typeof setup>>, origin: string, over: Partial<Parameters<Store['recordExchange']>[0]> = {}) {
  return ctx.storage.recordExchange({
    runId: ctx.run.id, assignmentId: ctx.worker.id, scopeRevision: ctx.run.scopeRevision, origin, finalOrigin: origin, redirectOrigins: [],
    method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice', status: 200, mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' }, respHeaders: {}, body: SYNC_BODY, durationMs: 3, ...over,
  })
}

test('2a broker: two single-origin proofs alias through the run broker_exchanges (proof transcript ∪ run rows)', () => {
  const rows = [brokerRow(EDGE), brokerRow(API)]
  const edgeProof = singleOriginProof(EDGE), apiProof = singleOriginProof(API)
  assert.equal(originPolicyFromVerifyTranscript(edgeProof), DEFAULT_ORIGIN_POLICY, 'one proof alone touches one origin: no witness')
  assert.equal(originPolicyFromVerifyTranscript(apiProof), DEFAULT_ORIGIN_POLICY)
  for (const proof of [edgeProof, apiProof, null]) {
    const policy = originPolicyFromVerifyTranscript(proof, rows)
    assert.equal(policy.explain(EDGE, API).reason, 'declared_alias')
    assert.equal(canonicalAliasOrigin(API, policy), canonicalAliasOrigin(EDGE, policy), 'one canonical fingerprint origin')
    assert.equal(policy.equivalent(EDGE, TWIN), false)
  }
  assert.equal(originPolicyFromBrokerExchanges(rows).explain(EDGE, API).reason, 'declared_alias')
  // The broker body length (preview) and an explicit bodyBytes both count.
  assert.equal(brokerOriginExchangesOf([brokerRow(EDGE)])[0]!.bodyBytes, SYNC_BODY.length)
  assert.equal(brokerOriginExchangesOf([brokerRow(EDGE, { bodyPreview: undefined, bodyBytes: 512 })])[0]!.bodyBytes, 512)
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { bodyPreview: '{}' }), brokerRow(API, { bodyPreview: '{}' })]), DEFAULT_ORIGIN_POLICY, 'trivial body')
  // A redirected exchange is answered by another origin: never a witness of its request origin.
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { finalOrigin: API }), brokerRow(API)]), DEFAULT_ORIGIN_POLICY)
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { redirectOrigins: [EDGE, API] }), brokerRow(API)]), DEFAULT_ORIGIN_POLICY)
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { redirectOrigins: [EDGE] }), brokerRow(API, { redirectOrigins: [API] })]).explain(EDGE, API).reason, 'declared_alias', 'the broker lists the request origin itself')
  assert.equal(typeof dedupIndex.originPolicyFromBrokerExchanges, 'function', 'exported through the dedup barrel')
})

test('2a broker: persona-less rows carrying a credential header are skipped (fail closed), never lumped into anonymous', () => {
  const anon = (headers: Record<string, string>) => [EDGE, API].map(o => brokerRow(o, { personaHandle: null, reqHeaders: headers }))
  for (const headers of [{ Authorization: '[redacted]' }, { cookie: '[redacted]' }, { 'X-API-Key': '[redacted]' }, { 'x-auth-token': '[redacted]' }, { AUTHORIZATION: '' }] as Array<Record<string, string>>) {
    assert.deepEqual(brokerOriginExchangesOf(anon(headers)), [], JSON.stringify(Object.keys(headers)))
    assert.equal(originPolicyFromBrokerExchanges(anon(headers)), DEFAULT_ORIGIN_POLICY)
  }
  // Two DIFFERENT ad-hoc bearer tokens on edge vs api must not alias as one anonymous caller (redacted values match).
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { personaHandle: '', reqHeaders: { authorization: '[redacted]' } }), brokerRow(API, { personaHandle: null, reqHeaders: { Cookie: '[redacted]' } })]), DEFAULT_ORIGIN_POLICY)
  // Truly anonymous (no persona, no credential header) rows are attributed to `anonymous` and may witness.
  const plain = brokerOriginExchangesOf(anon({ accept: 'application/json' }))
  assert.equal(plain.length, 2)
  assert.equal(plain[0]!.credentialIdentity, null)
  assert.equal(originPolicyFromBrokerExchanges(anon({ accept: 'application/json' })).explain(EDGE, API).reason, 'declared_alias')
  // A host persona is the identity even when the persona's injected credential header is recorded.
  const persona = brokerOriginExchangesOf([brokerRow(EDGE, { reqHeaders: { authorization: '[redacted]' } })])
  assert.equal(persona[0]!.credentialIdentity, 'alice')
  // Distinct personas never witness each other.
  assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE), brokerRow(API, { personaHandle: 'bob' })]), DEFAULT_ORIGIN_POLICY)
})

test('2a broker: one contradicting exchange anywhere on the run blocks aliasing run-wide (hardened twin / distinct app)', () => {
  const witness = [brokerRow(EDGE), brokerRow(API)]
  const deny = [brokerRow(EDGE, { method: 'GET', pathAndQuery: '/v1/profile', bodySha256: '1'.repeat(64) }), brokerRow(API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403, bodySha256: '2'.repeat(64) })]
  assert.equal(originPolicyFromBrokerExchanges([...witness, ...deny]), DEFAULT_ORIGIN_POLICY, 'hardened twin denies where the other serves')
  const body = [brokerRow(EDGE, { pathAndQuery: '/v1/items' }), brokerRow(API, { pathAndQuery: '/v1/items', bodySha256: '3'.repeat(64) })]
  assert.equal(originPolicyFromBrokerExchanges([...witness, ...body]), DEFAULT_ORIGIN_POLICY, 'distinct app answers differently')
  // A proof that alone witnesses the alias is still vetoed by a run-level contradiction (union, fail closed).
  const witnessingProof = { transcriptRecords: [EDGE, API].map(origin => singleOriginProof(origin).transcriptRecords[0]!) }
  assert.equal(originPolicyFromVerifyTranscript(witnessingProof).explain(EDGE, API).reason, 'declared_alias')
  assert.equal(originPolicyFromVerifyTranscript(witnessingProof, deny), DEFAULT_ORIGIN_POLICY)
})

test('2a broker: the store derives the run policy from broker_exchanges when no explicit policy is passed', async t => {
  const ctx = await setup(t)
  const row = upsert(ctx, chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)))
  const candidate = () => chainFinding(randomUUID(), API, proxiedChain('c-api', API))
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined, 'no broker witnesses yet')
  // Script 1 only touched the edge; a single distinct origin short-circuits to the default policy.
  recordBroker(ctx, EDGE)
  assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY)
  // Script 2 only touched the upstream api: the run now witnessed both origins answering identically.
  recordBroker(ctx, API)
  const rows = ctx.storage.findingsRepo.listRunBrokerOriginRows(ctx.run.id)
  assert.equal(rows.length, 2)
  assert.equal(rows[0]!.bodyBytes, SYNC_BODY.length, 'body length only; the preview body is never loaded')
  assert.equal('bodyPreview' in rows[0]!, false)
  assert.equal(originPolicyFromVerifyTranscript(singleOriginProof(API, rows[0]!.bodySha256!), rows).explain(EDGE, API).reason, 'declared_alias')
  assert.equal(originPolicyFromVerifyTranscript(singleOriginProof(API), rows), DEFAULT_ORIGIN_POLICY, 'the proof transcript disagrees with the run: contradiction')
  assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id).explain(EDGE, API).reason, 'declared_alias')
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate())?.id, row.id)
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate(), undefined, DEFAULT_ORIGIN_POLICY), undefined, 'an explicit policy wins')
  const merged = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate(), row.replaySpecId!, [API])
  assert.equal(merged.id, row.id, 'upsert collapses the cross-script proxied duplicate with no explicit policy')
})

test('2a broker: store-level fail-closed credential rows and run-level contradictions never alias', async t => {
  const ctx = await setup(t)
  const row = upsert(ctx, chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)))
  const candidate = () => chainFinding(randomUUID(), API, proxiedChain('c-api', API))
  recordBroker(ctx, EDGE, { personaHandle: null, reqHeaders: { Authorization: 'Bearer edge-token' } })
  recordBroker(ctx, API, { personaHandle: null, reqHeaders: { Cookie: 'sid=api-session' } })
  assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY, 'ad-hoc credentials are skipped')
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined)
  // Persona-witnessed pair, plus one contradicting exchange on the run: still no alias.
  recordBroker(ctx, EDGE)
  recordBroker(ctx, API)
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate())?.id, row.id, 'witnessed')
  recordBroker(ctx, EDGE, { method: 'GET', pathAndQuery: '/v1/profile', body: '{"profile":{"name":"alice","plan":"pro","seats":4}}' })
  recordBroker(ctx, API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403, body: '{"error":"forbidden"}' })
  assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY, 'hardened twin')
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined)
  assert.notEqual(ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate(), row.replaySpecId!, [API]).id, row.id)
})

// ---------------------------------------------------------------------------------------------
// Fix 3 — earliest persona-originated privilege-crossing root mint
// ---------------------------------------------------------------------------------------------

/** login (shared) -> invite resolve (persona mint, root) -> downstream signed-URL mint (cap-called) -> terminal. */
function multiMint(downstream: string, opts: { rootVulnClass?: string | null; terminal?: string; terminalClass?: string; rootPath?: string; rootOrigin?: string } = {}) {
  return receipt(`c-${downstream}`, [
    { hopId: 'h0', method: 'POST', path: '/login', caps: ['cap:session'], vulnClass: 'bola' },
    { hopId: 'h1', method: 'POST', path: opts.rootPath ?? '/invites/resolve', origin: opts.rootOrigin, caps: ['cap:member'], ...(opts.rootVulnClass === null ? {} : { vulnClass: opts.rootVulnClass ?? 'bola' }) },
    { hopId: 'h2', method: 'GET', path: downstream, caps: ['cap:signed_url'] },
    { hopId: 'h3', method: 'GET', path: opts.terminal ?? '/v1/files/download' },
  ], [['h0', 'h1', 'cap:session'], ['h1', 'h2', 'cap:member'], ['h2', 'h3', 'cap:signed_url']], opts.terminalClass ?? 'bola')
}
const ACTORS = { h0: 'alice', h1: 'alice', h2: 'cap:member', h3: 'cap:signed_url' }
const subj = (rec: unknown, hopActors: Record<string, string | null> | null = ACTORS, extra: Partial<RootMintSubject> = {}): RootMintSubject =>
  ({ origin: EDGE, compositeReceipt: rec, hopActors, vulnClass: (rec as { terminalVulnClass: string }).terminalVulnClass, ...extra })

test('3: the root is the earliest persona-originated mint (R3-i), skipping shared login and downstream cap:-called mints', () => {
  const edge = extractRootViolationEdge(subj(multiMint('/v1/exports/55/url')))!
  assert.equal(edge.rootStepRouteTemplate, '/invites/resolve')
  assert.equal(edge.sourcePrincipal, 'alice')
  assert.equal(selectPersonaRootMintHop(multiMint('/v1/exports/55/url'), ACTORS)?.hopId, 'h1')
  // Distinct downstream signed-URL mints of one root fold into one quotient (lateral blast radius).
  assert.equal(rootViolationQuotientMatches(subj(multiMint('/v1/exports/55/url')), subj(multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' })), DEFAULT_DEDUP_POLICY), true)
})

test('3: R3-ii (minted credential resolves to another principal) and R3-iii (caller denied downstream) qualify; nothing else does', () => {
  const rec = multiMint('/v1/exports/55/url', { rootVulnClass: null })
  assert.equal(selectPersonaRootMintHop(rec, ACTORS), null, 'no privilege-crossing evidence')
  assert.equal(extractRootViolationEdge(subj(rec))!.rootStepRouteTemplate, '/v1/exports/:id/url', 'falls back to the last-mint selector')
  assert.equal(selectPersonaRootMintHop(rec, { ...ACTORS, h2: 'admin' })?.hopId, 'h1', 'R3-ii')
  const denial = [{ principal: 'alice', method: 'GET', route: '/v1/files/download' }]
  assert.equal(selectPersonaRootMintHop(rec, ACTORS, denial)?.hopId, 'h1', 'R3-iii')
  assert.equal(extractRootViolationEdge(subj(rec, ACTORS, { callerDenials: denial }))!.rootStepRouteTemplate, '/invites/resolve')
  assert.equal(selectPersonaRootMintHop(rec, ACTORS, [{ principal: 'bob', method: 'GET', route: '/v1/files/download' }]), null, 'another persona denied')
  assert.equal(selectPersonaRootMintHop(rec, ACTORS, [{ principal: 'alice', method: 'GET', route: '/v1/unrelated' }]), null, 'denied off-lineage')
})

test('3: R2 rejects cap:-called mints; absent hopActors falls back to the last mint', () => {
  const rec = multiMint('/v1/exports/55/url')
  assert.equal(selectPersonaRootMintHop(rec, { ...ACTORS, h1: 'cap:session' }), null)
  assert.equal(selectPersonaRootMintHop(rec, null), null)
  assert.equal(extractRootViolationEdge(subj(rec, null))!.rootStepRouteTemplate, '/v1/exports/:id/url')
})

test('3: injection terminals, distinct root endpoints, and distinct root origins stay separate', () => {
  const base = subj(multiMint('/v1/exports/55/url'))
  assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/reports/9/link', { terminalClass: 'sql_injection' })), DEFAULT_DEDUP_POLICY), false)
  assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/exports/55/url', { rootPath: '/invites/accept' })), DEFAULT_DEDUP_POLICY), false)
  assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/exports/55/url', { rootOrigin: TWIN })), DEFAULT_DEDUP_POLICY), false)
})

test('3: the composite rootMintSpec uses the same selector (shared-mint-root read-vs-mutation supersession)', () => {
  // Distinct cap:-called preparation mints precede one persona-originated root; the legacy earliest-mint rule sees two roots.
  const chain = (prep: string, terminalMethod: string, terminal: string) => receipt(`c-${prep}-${terminalMethod}`, [
    { hopId: 'h0', method: 'POST', path: prep, caps: ['cap:boot'] },
    { hopId: 'h1', method: 'POST', path: '/invites/resolve', caps: ['cap:member'], entityId: 'g-1', vulnClass: 'bola' },
    { hopId: 'h2', method: terminalMethod, path: terminal },
  ], [['h0', 'h1', 'cap:boot'], ['h1', 'h2', 'cap:member']])
  const actors = { h0: 'cap:boot', h1: 'alice', h2: 'cap:member' }
  const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) => a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
  const run = (withActors: boolean) => resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
    incomingReceipt: chain('/v1/widgets/prepare', 'PUT', '/v1/projects/7/owner') as never, incomingOrigin: EDGE, incomingUpstreamNonGeneric: [], incomingVulnClass: 'bola',
    earlierCompReceipt: chain('/v1/gadgets/prepare', 'GET', '/v1/projects/7/settings') as never, earlierOrigin: EDGE, earlierEndpoints: [], earlierVulnClass: 'bola',
    endpointsMatchExact: exact, ...(withActors ? { incomingHopActors: actors, earlierHopActors: actors } : {}),
  })
  assert.equal(run(false).sharedMintRoot, undefined)
  const hit = run(true)
  assert.equal(hit.sharedMintRoot, true)
  assert.equal(hit.direction, 'incoming_supersedes_earlier', 'the mutating side supersedes the read')
})

test('3: withCallerDenials records host-observed 401/403 per host persona only', () => {
  const rec = (persona: string, status: number, path: string) => ({ request: { origin: EDGE, method: 'GET', pathAndQuery: path, personaHandle: persona }, response: { status } })
  const ev = withCallerDenials<Record<string, unknown>>({ hopCount: 3 }, { transcriptRecords: [rec('alice', 403, '/v1/files/download/91'), rec('cap:member', 403, '/v1/x'), rec('alice', 200, '/v1/y'), rec('alice', 403, '/v1/files/download/92')] })
  assert.deepEqual(ev.callerDenials, [{ principal: 'alice', method: 'GET', route: '/v1/files/download/:id' }])
  const plain = { hopCount: 3 }
  assert.equal(withCallerDenials(plain, { transcriptRecords: [] }), plain)
})

// ---------------------------------------------------------------------------------------------
// Fix F8 — distinct confirmed composite receipts survive dedup
// ---------------------------------------------------------------------------------------------

test('F8: a distinct confirmed composite is preserved once as a secondary receipt; identical chain signatures never duplicate', () => {
  const primaryEv = { compositeReceipt: multiMint('/v1/exports/55/url'), hopActors: ACTORS }
  const distinctEv = { compositeReceipt: multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' }), hopActors: ACTORS }
  const sameShapeEv = { compositeReceipt: { ...multiMint('/v1/exports/56/url'), chainId: 'c-rerun' }, hopActors: ACTORS }
  assert.equal(compositeChainSignatureKey(primaryEv), compositeChainSignatureKey(sameShapeEv), 'per-run ids/chainIds do not change the signature')
  assert.equal(withSecondaryConfirmedCompositeReceipt(primaryEv, sameShapeEv), primaryEv, 'identical signature: unchanged')
  const once = withSecondaryConfirmedCompositeReceipt(primaryEv, distinctEv)!
  const secondaries = once.secondaryCompositeReceipts as Array<{ chainId: string; hopCount: number; compositeReceipt: unknown }>
  assert.equal(secondaries.length, 1)
  assert.equal(secondaries[0]!.chainId, 'c-/v1/reports/9/link')
  assert.equal(secondaries[0]!.hopCount, 4)
  assert.equal(withSecondaryConfirmedCompositeReceipt(once, distinctEv), once, 'appending the same chain again is a no-op')
  assert.equal(withSecondaryConfirmedCompositeReceipt(primaryEv, { hopCount: 1 }), primaryEv, 'no composite: unchanged')

  // The store merge keeps secondaries carried by either side.
  const existing = { ...chainFinding('ex', EDGE, primaryEv.compositeReceipt, ACTORS), evidence: primaryEv } as EvidenceFinding
  const incoming = { ...existing, evidence: once } as EvidenceFinding
  const merged = mergeChainFindingWithCompositeUpgrade(existing, incoming) as EvidenceFinding
  assert.equal((merged.evidence?.secondaryCompositeReceipts as unknown[]).length, 1)
  assert.equal(merged.evidence?.compositeReceipt, primaryEv.compositeReceipt, 'the primary composite is unchanged')
})

test('F8: the store upsert persists the preserved secondary receipt on the surviving confirmed finding', async t => {
  const ctx = await setup(t)
  const primaryEv = { compositeReceipt: multiMint('/v1/exports/55/url'), hopActors: ACTORS, hopCount: 4, multiStepChain: true }
  const row = upsert(ctx, { ...chainFinding(randomUUID(), EDGE, primaryEv.compositeReceipt, ACTORS), evidence: primaryEv })
  const distinct = { compositeReceipt: multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' }), hopActors: ACTORS }
  const reuse = { ...row, evidence: withSecondaryConfirmedCompositeReceipt(row.evidence, distinct) } as EvidenceFinding
  const saved = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, reuse, row.replaySpecId!, [EDGE]) as EvidenceFinding
  assert.equal(saved.id, row.id)
  assert.equal((saved.evidence?.secondaryCompositeReceipts as unknown[] | undefined)?.length, 1)
  const again = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, { ...saved, evidence: withSecondaryConfirmedCompositeReceipt(saved.evidence, distinct) } as EvidenceFinding, row.replaySpecId!, [EDGE]) as EvidenceFinding
  assert.equal((again.evidence?.secondaryCompositeReceipts as unknown[] | undefined)?.length, 1, 'never duplicated')
})

// ---------------------------------------------------------------------------------------------
// Store harness
// ---------------------------------------------------------------------------------------------

async function setup(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-proxy-root-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [EDGE, API], environment: 'local-lab', tier: 3 })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'p2 proxy root')
  return { storage, run, worker }
}

function upsert(ctx: Awaited<ReturnType<typeof setup>>, f: EvidenceFinding): EvidenceFinding {
  const spec = {
    version: 1, kind: 'http_chain', origin: f.origin, title: 'chain', category: 'broken-access-control', cwe: 'CWE-639', severity: 'high',
    severityRationale: 'boundary', impact: 'impact', remediation: 'fix', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
    steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin: f.origin, method: 'GET', pathAndQuery: '/x', followRedirects: false } }],
  } as DeclarativeReplaySpec
  const row = ctx.storage.createReplaySpec(ctx.run, ctx.worker, f.id, spec, [f.origin], { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed' } as never })
  return ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, f, row.id, [f.origin]) as EvidenceFinding
}
