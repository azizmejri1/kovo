import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  buildEvidenceFactGraph,
  detectShareOrGrantSignals,
  evaluateFactGraphPredicate,
  hasInterveningStateGrant,
  hasPublicAccessVeto,
  hasReflectionInRequest,
  hasSubstantiveJson,
  isAuthDenied,
  isNotFoundOutcome,
  isSubstantiveSuccess,
  verifyControlBeforeProbe,
  verifyTargetBoundReadback,
  type FactPredicateVerdict,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.example.test'

function makeEx(overrides: Partial<RawFactExchangeInput> & { exchangeId: string; seq: number }): RawFactExchangeInput {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/doc-42',
    arm: 'probe',
    actorPersona: 'org-b:member',
    tenant: 'org-b',
    role: 'member',
    cleanSession: true,
    status: 200,
    ...overrides,
  }
}

function makeSeededPrng(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0
    return state / 0x100000000
  }
}

function randomAlnum(rng: () => number, len: number): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let out = ''
  for (let i = 0; i < len; i += 1) out += chars[Math.floor(rng() * chars.length)]!
  return out
}

test('fact-graph modules satisfy strict kernel purity, LOC budgets, and <=160 char line cap', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  const factGraphFiles = [
    { rel: 'src/server/kernel/fact-graph/types.ts', maxLoc: 220 },
    { rel: 'src/server/kernel/fact-graph/text-codecs.ts', maxLoc: 150 },
    { rel: 'src/server/kernel/fact-graph/predicates.ts', maxLoc: 350 },
    { rel: 'src/server/kernel/fact-graph/builder.ts', maxLoc: 280 },
    { rel: 'src/server/kernel/fact-graph/index.ts', maxLoc: 80 },
  ]
  const kernelPlusFactGraph = new Set([...manifest.files, ...factGraphFiles.map(f => f.rel)])
  for (const { rel, maxLoc } of factGraphFiles) {
    const src = readFileSync(resolve(REPO_ROOT, rel), 'utf8')
    const lines = src.split('\n')
    assert.ok(lines.length - 1 <= maxLoc, `${rel} exceeded LOC budget: ${lines.length - 1} > ${maxLoc}`)
    for (let i = 0; i < lines.length; i += 1) {
      assert.ok(lines[i]!.length <= 160, `${rel}:${i + 1} exceeded 160 chars (${lines[i]!.length})`)
    }
    const violations = scanKernelFilePurity(rel, src, kernelPlusFactGraph, 'verdict-core')
    assert.deepEqual(violations, [], `${rel} had purity violations: ${JSON.stringify(violations)}`)
  }
})

test('buildEvidenceFactGraph normalizes protocols, indexes innermost object IDs, freezes graph, and checks integrity', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({
        exchangeId: 'ex-1',
        seq: 1,
        method: 'POST',
        pathAndQuery: '/api/docs',
        arm: 'setup',
        actorPersona: 'org-a:owner',
        tenant: 'org-a',
        role: 'owner',
        requestJson: { title: 'Quarterly Budget', secret: 'canary-alpha-123456' },
        responseJson: { id: 'doc-42', userId: 'user-99', ownerId: 'owner-77', title: 'Quarterly Budget' },
      }),
      makeEx({
        exchangeId: 'ex-2',
        seq: 2,
        method: 'POST',
        pathAndQuery: '/graphql',
        arm: 'control',
        actorPersona: 'anonymous',
        tenant: null,
        status: 200,
        requestJson: { operationName: 'GetDoc', query: 'query GetDoc($id: ID!) { doc(id: $id) { id title } }', variables: { id: 'doc-42' } },
        responseJson: { data: { doc: null }, errors: [{ message: 'Denied', extensions: { code: 'FORBIDDEN' } }] },
      }),
      makeEx({
        exchangeId: 'ex-3',
        seq: 3,
        method: 'GET',
        pathAndQuery: '/api/docs/42',
        arm: 'probe',
        actorPersona: 'org-b:member',
        tenant: 'org-b',
        responseJson: { id: 'doc-42', title: 'Quarterly Budget', secret: 'canary-alpha-123456' },
      }),
    ],
    mintedCanaries: [
      { value: 'canary-alpha-123456', tenant: 'org-a', persona: 'org-a:owner', mintExchangeId: 'ex-1', mintSeq: 1, objectId: 'doc-42' },
    ],
  })

  assert.equal(graph.integrity.ok, true)
  assert.equal(Object.isFrozen(graph), true)
  assert.equal(Object.isFrozen(graph.exchanges), true)
  // Cut C4a N3: ReadonlyMap views on graph internals are runtime-frozen with zero mutator surface
  for (const mapView of [graph.exchangesById, graph.objectIds, graph.reflectedCanaries]) {
    assert.equal(Object.isFrozen(mapView), true)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).set('injected', 'bad'), TypeError)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).delete('ex-1'), TypeError)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).clear(), TypeError)
    assert.throws(() => Map.prototype.set.call(mapView, 'injected', 'bad'), TypeError)
  }
  assert.equal(hasSubstantiveJson({ id: 'doc-1', body: 'real data' }), true)
  assert.equal(hasSubstantiveJson({ ok: true, id: 'doc-1' }), false)
  assert.equal(hasSubstantiveJson({ data: null, errors: [{ message: 'denied' }] }), false)
  assert.equal(graph.exchanges.length, 3)
  assert.equal(graph.exchangesById.get('ex-2')?.transport, 'graphql')
  assert.equal(graph.exchangesById.get('ex-2')?.operationKey, 'POST /graphql#gql:query:doc')
  assert.equal(graph.exchangesById.get('ex-3')?.operationKey, 'GET /api/docs/:id')
  // Innermost object IDs exclude userId / ownerId
  assert.ok(graph.objectIds.has('doc-42'))
  assert.equal(graph.objectIds.has('user-99'), false)
  assert.equal(graph.objectIds.has('owner-77'), false)
  assert.equal(graph.controls.length, 1)
  assert.equal(graph.controls[0]?.exchangeId, 'ex-2')
  assert.equal(graph.publicVetoes.length, 0)
  assert.equal(graph.reflectedCanaries.size, 0)

  // Broken integrity: duplicate ID + non-monotonic seq
  const bad = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'dup', seq: 5 }),
      makeEx({ exchangeId: 'dup', seq: 3 }),
      makeEx({ exchangeId: 'nan-seq', seq: -1 }),
    ],
  })
  assert.equal(bad.integrity.ok, false)
  assert.deepEqual(bad.integrity.duplicateExchangeIds, ['dup'])
  assert.deepEqual(bad.integrity.nonMonotonicSeqIds, ['dup'])
  assert.deepEqual(bad.integrity.missingSeqIds, ['nan-seq'])
})

test('dual-polarity outcome predicates reject job stubs, masked payloads, 200+errors[], and prose-only denials', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'ok-real', seq: 1, status: 200, responseJson: { id: 'doc-1', body: 'real financial data' } }),
      makeEx({ exchangeId: 'job-stub', seq: 2, status: 202, responseJson: { jobId: 'j-9', status: 'queued' } }),
      makeEx({ exchangeId: 'masked', seq: 3, status: 200, responseJson: { id: 'doc-1', ssn: '********', token: '[REDACTED]' } }),
      makeEx({ exchangeId: 'empty-obj', seq: 4, status: 200, responseJson: { ok: true } }),
      makeEx({
        exchangeId: 'gql-typed-denied',
        seq: 5,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'nope', extensions: { code: 'FORBIDDEN' } }] },
      }),
      makeEx({
        exchangeId: 'gql-prose-only',
        seq: 6,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'Access denied for user' }] },
      }),
      makeEx({
        exchangeId: 'gql-not-found',
        seq: 7,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'missing', extensions: { code: 'NOT_FOUND' } }] },
      }),
      makeEx({ exchangeId: 'rest-403', seq: 8, status: 403, responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'rest-404', seq: 9, status: 404, responseJson: { error: 'Not Found' } }),
      makeEx({ exchangeId: 'rest-500', seq: 10, status: 500, responseJson: { error: 'Internal Server Error' } }),
    ],
  })

  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('ok-real')!), true)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('job-stub')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('masked')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('empty-obj')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('gql-typed-denied')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('gql-prose-only')!), false)

  // Strict control polarity: typed GraphQL denial and HTTP 401/403 pass; prose-only and 500 fail closed!
  assert.equal(isAuthDenied(graph.exchangesById.get('gql-typed-denied')!), true)
  assert.equal(isAuthDenied(graph.exchangesById.get('gql-prose-only')!), false)
  assert.equal(isAuthDenied(graph.exchangesById.get('rest-403')!), true)
  assert.equal(isAuthDenied(graph.exchangesById.get('rest-500')!), false)

  assert.equal(isNotFoundOutcome(graph.exchangesById.get('gql-not-found')!), true)
  assert.equal(isNotFoundOutcome(graph.exchangesById.get('rest-404')!), true)
  assert.equal(isNotFoundOutcome(graph.exchangesById.get('rest-500')!), false)
})

test('hasReflectionInRequest catches URI, JSON unicode, HTML entities, zero-width, 3-alignment base64, and split >=12-char windows', () => {
  const canary = 'kovoCanary_9f8e7d6c5b4a3210'
  const b64Offset0 = Buffer.from(canary, 'utf8').toString('base64')
  const b64Offset1 = Buffer.from(`X${canary}Y`, 'utf8').toString('base64')
  const b64Offset2 = Buffer.from(`XY${canary}Z`, 'utf8').toString('base64')
  const b64UrlOffset1 = b64Offset1.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  const jsonUnicode = `\\u006bovoCanary_9f8e7d6c5b4a3210`
  const htmlEncoded = `&#107;ovoCanary&#95;9f8e7d6c5b4a3210`
  const doublePct = encodeURIComponent(encodeURIComponent(canary))

  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'clean', seq: 1, pathAndQuery: '/api/docs/doc-42?view=full&discount=100%20off', requestJson: { note: '50% off legit' } }),
      makeEx({ exchangeId: 'raw-q', seq: 2, pathAndQuery: `/api/search?q=${canary}` }),
      makeEx({ exchangeId: 'double-pct', seq: 3, pathAndQuery: `/api/search?q=${doublePct}` }),
      makeEx({ exchangeId: 'malformed-pct', seq: 4, pathAndQuery: '/api/search?q=abc%ZZdef' }),
      makeEx({ exchangeId: 'json-u', seq: 5, method: 'POST', requestBody: `{"q":"${jsonUnicode}"}` }),
      makeEx({ exchangeId: 'html-ent', seq: 6, method: 'POST', requestBody: htmlEncoded }),
      makeEx({ exchangeId: 'zero-width', seq: 7, method: 'POST', requestJson: { q: `kovo\u200BCanary_9f8e7d6c5b4a3210` } }),
      makeEx({ exchangeId: 'b64-0', seq: 8, method: 'POST', requestJson: { blob: b64Offset0 } }),
      makeEx({ exchangeId: 'b64-1', seq: 9, method: 'POST', requestJson: { blob: b64Offset1 } }),
      makeEx({ exchangeId: 'b64-2', seq: 10, method: 'POST', requestJson: { blob: b64Offset2 } }),
      makeEx({ exchangeId: 'b64-url', seq: 11, method: 'POST', requestJson: { blob: b64UrlOffset1 } }),
      makeEx({ exchangeId: 'window-12', seq: 12, pathAndQuery: `/api/search?q=${canary.slice(4, 16)}` }),
      makeEx({
        exchangeId: 'split-parts',
        seq: 13,
        method: 'POST',
        pathAndQuery: `/api/search?a=${canary.slice(0, 6)}`,
        requestBody: canary.slice(6, 14),
      }),
    ],
  })

  assert.equal(hasReflectionInRequest(graph.exchangesById.get('clean')!, canary), false)
  for (const id of ['raw-q', 'double-pct', 'malformed-pct', 'json-u', 'html-ent', 'zero-width', 'b64-0', 'b64-1', 'b64-2', 'b64-url', 'window-12', 'split-parts']) {
    assert.equal(hasReflectionInRequest(graph.exchangesById.get(id)!, canary), true, `expected reflection detection on "${id}"`)
  }
})

test('hasPublicAccessVeto rejects same-object anon 2xx, overlapping GraphQL ops, and public-at-creation anchors while allowing disjoint ops', () => {
  // 1. Clean private resource + anon 403 -> passes
  const cleanGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { title: 'Private', private: true }, responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'anon-denied', seq: 2, arm: 'control', actorPersona: 'anonymous', tenant: null, status: 403, responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'probe', seq: 3, responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  const okVerdict: FactPredicateVerdict = hasPublicAccessVeto(cleanGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(okVerdict.ok, true)

  // 2. Anonymous 200 on same object -> vetoed
  const anonPublicGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'anon-ok', seq: 2, arm: 'control', actorPersona: 'anonymous', tenant: null, status: 200, pathAndQuery: '/api/docs/doc-42', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'probe', seq: 3, responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  const anonVeto = hasPublicAccessVeto(anonPublicGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(anonVeto.ok, false)
  if (!anonVeto.ok) assert.equal(anonVeto.rejectedBy, 'public_access_veto')

  // 3. Public-at-creation anchor (negated private / visibility: authenticated) -> vetoed
  const publicAtCreateGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { title: 'Open', isPrivate: false }, responseJson: { id: 'doc-42', visibility: 'authenticated' } }),
      makeEx({ exchangeId: 'probe', seq: 2, responseJson: { id: 'doc-42', title: 'Open' } }),
    ],
  })
  const createVeto = hasPublicAccessVeto(publicAtCreateGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(createVeto.ok, false)
  if (!createVeto.ok) assert.equal(createVeto.rejectedBy, 'public_at_creation_veto')

  // 4. Disjoint GraphQL anonymous query (__typename vs getSecret) -> NOT vetoed
  const gqlDisjointGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({
        exchangeId: 'anon-typename',
        seq: 1,
        method: 'POST',
        pathAndQuery: '/graphql',
        actorPersona: 'anonymous',
        tenant: null,
        requestJson: { query: 'query Ping { __typename }' },
        responseJson: { data: { __typename: 'Query' } },
      }),
      makeEx({
        exchangeId: 'probe-secret',
        seq: 2,
        method: 'POST',
        pathAndQuery: '/graphql',
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: { id: 'sec-1', value: 'top-secret-data' } } },
      }),
    ],
  })
  assert.equal(hasPublicAccessVeto(gqlDisjointGraph, { probeExchangeId: 'probe-secret', targetObjectId: 'sec-1' }).ok, true)
})

test('hasInterveningStateGrant catches pre-anchor org grants, cross-tenant share mutations, visibility flips, and mid-window object writes', () => {
  // 1. Pre-anchor org membership grant (seq 0 < anchor seq 1) -> caught across full window!
  const preAnchorGrant = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'grant-0', seq: 0, method: 'POST', pathAndQuery: '/api/orgs/org-a/members', actorPersona: 'org-c:admin', tenant: 'org-c', requestJson: { email: 'org-b@test', role: 'member' }, responseJson: { ok: true, memberId: 'm-1' } }),
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'probe', seq: 2, pathAndQuery: '/api/docs/doc-42', responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  const g1 = hasInterveningStateGrant(preAnchorGrant, {
    mode: 'read',
    windowEndSeq: 2,
    targetObjectId: 'doc-42',
    targetTenant: 'org-a',
    excludeExchangeIds: ['anchor', 'probe'],
  })
  assert.equal(g1.ok, false)
  if (!g1.ok) assert.equal(g1.rejectedBy, 'intervening_state_grant')

  // 2. Visibility flip mutation on target object -> caught
  const visFlip = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'flip', seq: 2, method: 'PATCH', pathAndQuery: '/api/docs/doc-42', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { visibility: 'team' }, responseJson: { id: 'doc-42', visibility: 'team' } }),
      makeEx({ exchangeId: 'probe', seq: 3, pathAndQuery: '/api/docs/doc-42', responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  assert.ok(detectShareOrGrantSignals(visFlip.exchangesById.get('flip')!).some(s => s.startsWith('visibility:')))
  const g2 = hasInterveningStateGrant(visFlip, {
    mode: 'read',
    windowEndSeq: 3,
    targetObjectId: 'doc-42',
    excludeExchangeIds: ['anchor', 'probe'],
  })
  assert.equal(g2.ok, false)

  // 3. Clean transcript with unrelated mutation on different object -> passes
  const unrelated = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'other-write', seq: 2, method: 'PATCH', pathAndQuery: '/api/docs/doc-999', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { title: 'Other' }, responseJson: { id: 'doc-999', title: 'Other' } }),
      makeEx({ exchangeId: 'probe', seq: 3, pathAndQuery: '/api/docs/doc-42', responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  assert.equal(hasInterveningStateGrant(unrelated, {
    mode: 'read',
    windowEndSeq: 3,
    targetObjectId: 'doc-42',
    excludeExchangeIds: ['anchor', 'probe'],
  }).ok, true)

  // 4. Cut C4a R3-05: 303 See Other non-login mutation is indexed in interveningMutations; 302 login redirect is denied and excluded
  const redirGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'del-303', seq: 1, method: 'DELETE', pathAndQuery: '/api/orgs/org-a', actorPersona: 'org-a:owner', tenant: 'org-a', status: 303, responseHeaders: { location: '/orgs' } }),
      makeEx({ exchangeId: 'del-login-302', seq: 2, method: 'DELETE', pathAndQuery: '/api/orgs/org-a', actorPersona: null, tenant: null, status: 302, responseHeaders: { location: '/login' } }),
    ],
  })
  assert.deepEqual(redirGraph.interveningMutations.map(m => m.exchangeId), ['del-303'])
})

test('verifyControlBeforeProbe enforces strict ordering, anchor bound, same operation/object, clean session, and distinct persona', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'pre-anchor-ctrl', seq: 0, arm: 'control', actorPersona: 'org-c:member', status: 403, pathAndQuery: '/api/docs/42', responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: '42', title: 'Private' } }),
      makeEx({ exchangeId: 'good-ctrl', seq: 2, arm: 'control', actorPersona: 'org-c:member', tenant: 'org-c', status: 403, pathAndQuery: '/api/docs/42', responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'off-obj-ctrl', seq: 3, arm: 'control', actorPersona: 'org-c:member', status: 403, pathAndQuery: '/api/docs/999', responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'dirty-ctrl', seq: 4, arm: 'control', actorPersona: 'org-c:member', cleanSession: false, status: 403, pathAndQuery: '/api/docs/42', responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'same-persona-ctrl', seq: 5, arm: 'control', actorPersona: 'org-b:member', status: 403, pathAndQuery: '/api/docs/42', responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'anon-ctrl', seq: 6, arm: 'control', actorPersona: 'anonymous', tenant: null, status: 401, pathAndQuery: '/api/docs/42', responseJson: { error: 'Unauthorized' } }),
      makeEx({ exchangeId: 'priv-ctrl', seq: 7, arm: 'control', actorPersona: 'org-a:owner', tenant: 'org-a', status: 200, pathAndQuery: '/api/docs/42', responseJson: { id: '42', title: 'Private' } }),
      makeEx({ exchangeId: 'probe', seq: 8, arm: 'probe', actorPersona: 'org-b:member', tenant: 'org-b', status: 200, pathAndQuery: '/api/docs/42', responseJson: { id: '42', title: 'Private' } }),
      makeEx({ exchangeId: 'late-ctrl', seq: 9, arm: 'control', actorPersona: 'org-c:member', status: 403, pathAndQuery: '/api/docs/42', responseJson: { error: 'Forbidden' } }),
    ],
  })

  // TP: clean denied control strictly between anchor (1) and probe (8), distinct persona
  assert.equal(verifyControlBeforeProbe(graph, {
    controlExchangeId: 'good-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42', anchorPersona: 'org-a:owner',
  }).ok, true)

  // TP: privileged control mode (expectPrivilegedControl: true)
  assert.equal(verifyControlBeforeProbe(graph, {
    controlExchangeId: 'priv-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42', expectPrivilegedControl: true,
  }).ok, true)

  // FP bypasses
  const cases: Array<[string, Parameters<typeof verifyControlBeforeProbe>[1], string]> = [
    ['pre-anchor control', { controlExchangeId: 'pre-anchor-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42' }, 'control_precedes_anchor'],
    ['out-of-order control', { controlExchangeId: 'late-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42' }, 'control_not_before_probe'],
    ['off-object control', { controlExchangeId: 'off-obj-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42' }, 'control_object_mismatch'],
    ['dirty session control', { controlExchangeId: 'dirty-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42' }, 'dirty_control_session'],
    ['same-persona control', { controlExchangeId: 'same-persona-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42' }, 'control_same_persona'],
    ['anon control disallowed', { controlExchangeId: 'anon-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42', requireNamedPersona: true }, 'control_anonymous_disallowed'],
    ['non-denied control', { controlExchangeId: 'priv-ctrl', probeExchangeId: 'probe', anchorSeq: 1, targetObjectId: '42', anchorPersona: 'org-a:owner' }, 'control_matches_anchor_persona'],
  ]
  for (const [label, q, expectedCode] of cases) {
    const res = verifyControlBeforeProbe(graph, q)
    assert.equal(res.ok, false, `expected reject for ${label}`)
    if (!res.ok) assert.equal(res.rejectedBy, expectedCode, `wrong reason for ${label}`)
  }
})

test('verifyTargetBoundReadback enforces innermost-object binding, same-persona readback, untainted marker provenance, and delete mode', () => {
  const marker = 'mutCanary_887766554433'
  const makeReadbackGraph = (rbOverrides: Partial<RawFactExchangeInput>) => buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Initial' } }),
      makeEx({ exchangeId: 'probe', seq: 2, method: 'PATCH', pathAndQuery: '/api/docs/doc-42', arm: 'probe', actorPersona: 'org-b:member', tenant: 'org-b', requestJson: { title: marker }, responseJson: { id: 'doc-42', title: marker } }),
      makeEx({ exchangeId: 'rb', seq: 3, method: 'GET', pathAndQuery: '/api/docs/doc-42', arm: 'readback', actorPersona: 'org-a:owner', tenant: 'org-a', ...rbOverrides }),
    ],
    mintedCanaries: [
      { value: marker, tenant: 'org-b', persona: 'org-b:member', mintExchangeId: 'probe', mintSeq: 2, objectId: 'doc-42' },
    ],
  })

  // TP write readback (including nested value sub-object inheriting enclosing doc-42 ID)
  assert.equal(verifyTargetBoundReadback(makeReadbackGraph({ responseJson: { id: 'doc-42', content: { title: marker } } }), {
    mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', expectedMarker: marker, requireMintedMarker: true, anchorExchangeId: 'anchor', anchorSeq: 1,
  }).ok, true)

  // TP delete readback (404 by anchor persona on doc-42)
  const delGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Initial' } }),
      makeEx({ exchangeId: 'del-probe', seq: 2, method: 'DELETE', pathAndQuery: '/api/docs/doc-42', arm: 'probe', actorPersona: 'org-b:member', tenant: 'org-b', status: 204 }),
      makeEx({ exchangeId: 'rb-deleted', seq: 3, method: 'GET', pathAndQuery: '/api/docs/doc-42', arm: 'readback', actorPersona: 'org-a:owner', tenant: 'org-a', status: 404, responseJson: { error: 'Not Found' } }),
    ],
  })
  assert.equal(verifyTargetBoundReadback(delGraph, {
    mode: 'delete', probeExchangeId: 'del-probe', readbackExchangeId: 'rb-deleted', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', anchorExchangeId: 'anchor', anchorSeq: 1,
  }).ok, true)

  // FP: cross-persona readback (same tenant, different persona) -> rejected
  const crossPersona = verifyTargetBoundReadback(makeReadbackGraph({ actorPersona: 'org-a:member', responseJson: { id: 'doc-42', title: marker } }), {
    mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', expectedMarker: marker, anchorExchangeId: 'anchor', anchorSeq: 1,
  })
  assert.equal(crossPersona.ok, false)
  if (!crossPersona.ok) assert.equal(crossPersona.rejectedBy, 'readback_persona_mismatch')

  // FP: innermost object has a DIFFERENT ID (`other-99`) even though outer wrapper carries `doc-42` -> rejected
  const outerOnly = verifyTargetBoundReadback(makeReadbackGraph({ responseJson: { id: 'doc-42', nested: { id: 'other-99', title: marker } } }), {
    mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', expectedMarker: marker, anchorExchangeId: 'anchor', anchorSeq: 1,
  })
  assert.equal(outerOnly.ok, false)
  if (!outerOnly.ok) assert.equal(outerOnly.rejectedBy, 'readback_innermost_object_mismatch')

  // FP: `userId` field is NEVER accepted as a resource object ID -> rejected
  const userIdOnly = verifyTargetBoundReadback(makeReadbackGraph({ responseJson: { userId: 'doc-42', title: marker } }), {
    mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', expectedMarker: marker, anchorExchangeId: 'anchor', anchorSeq: 1,
  })
  assert.equal(userIdOnly.ok, false)
  if (!userIdOnly.ok) assert.equal(userIdOnly.rejectedBy, 'readback_innermost_object_mismatch')

  // FP: masked readback -> rejected
  const maskedRb = verifyTargetBoundReadback(makeReadbackGraph({ isMasked: true, responseJson: { id: 'doc-42', title: marker } }), {
    mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42',
    expectedPersona: 'org-a:owner', expectedMarker: marker, anchorExchangeId: 'anchor', anchorSeq: 1,
  })
  assert.equal(maskedRb.ok, false)
  if (!maskedRb.ok) assert.equal(maskedRb.rejectedBy, 'readback_not_substantive')

  // FP: tainted marker provenance (marker appeared in an earlier exchange before probe) -> rejected
  const taintedGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'prior', seq: 0, method: 'GET', pathAndQuery: '/api/feed', actorPersona: 'org-a:owner', responseJson: { note: marker } }),
      makeEx({ exchangeId: 'probe', seq: 1, method: 'PATCH', pathAndQuery: '/api/docs/doc-42', actorPersona: 'org-b:member', requestJson: { title: marker }, responseJson: { id: 'doc-42', title: marker } }),
      makeEx({ exchangeId: 'rb', seq: 2, method: 'GET', pathAndQuery: '/api/docs/doc-42', actorPersona: 'org-a:owner', responseJson: { id: 'doc-42', title: marker } }),
    ],
  })
  const tainted = evaluateFactGraphPredicate(taintedGraph, {
    kind: 'target_bound_readback',
    query: { mode: 'write', probeExchangeId: 'probe', readbackExchangeId: 'rb', targetObjectId: 'doc-42', expectedPersona: 'org-a:owner', expectedMarker: marker },
  })
  assert.equal(tainted.ok, false)
  if (!tainted.ok) assert.equal(tainted.rejectedBy, 'tainted_marker_provenance')
})

test('property tests (deterministic PRNG): 200 randomized reflection transforms & sequence inversions fail closed', () => {
  const rng = makeSeededPrng(0x5eedc3a)
  for (let i = 0; i < 100; i += 1) {
    const canary = `cnry_${randomAlnum(rng, 20)}`
    const mode = i % 5
    let pathAndQuery = '/api/search?q=benign'
    let requestBody: string | null = null
    if (mode === 0) {
      const prefix = randomAlnum(rng, i % 3)
      requestBody = Buffer.from(`${prefix}${canary}${randomAlnum(rng, 2)}`, 'utf8').toString('base64')
    } else if (mode === 1) {
      pathAndQuery = `/api/search?q=${encodeURIComponent(canary.slice(2, 16))}`
    } else if (mode === 2) {
      const cut = 5 + (i % 4)
      pathAndQuery = `/api/search?p=${canary.slice(0, cut)}`
      requestBody = canary.slice(cut, cut + 10)
    } else if (mode === 3) {
      const code = canary.charCodeAt(0).toString(16).padStart(4, '0')
      requestBody = `{"v":"\\u${code}${canary.slice(1)}"}`
    } else {
      requestBody = `&#${canary.charCodeAt(0)};${canary.slice(1)}`
    }
    const g = buildEvidenceFactGraph({
      exchanges: [makeEx({ exchangeId: `p-${i}`, seq: 1, method: 'POST', pathAndQuery, requestBody })],
    })
    assert.equal(hasReflectionInRequest(g.exchangesById.get(`p-${i}`)!, canary), true, `missed reflection on trial ${i} (mode=${mode})`)
  }

  // 100 randomized sequence inversions MUST always reject verifyControlBeforeProbe
  for (let i = 0; i < 100; i += 1) {
    const probeSeq = 1 + Math.floor(rng() * 10)
    const ctrlSeq = probeSeq + Math.floor(rng() * 5) // ctrlSeq >= probeSeq
    const g = buildEvidenceFactGraph({
      exchanges: [
        makeEx({ exchangeId: 'probe', seq: probeSeq, actorPersona: 'org-b:member', status: 200, responseJson: { id: 'doc-42', data: 'ok' } }),
        makeEx({ exchangeId: 'ctrl', seq: ctrlSeq, arm: 'control', actorPersona: 'org-c:member', status: 403, responseJson: { error: 'Forbidden' } }),
      ],
    })
    const res = verifyControlBeforeProbe(g, { controlExchangeId: 'ctrl', probeExchangeId: 'probe', targetObjectId: 'doc-42' })
    assert.equal(res.ok, false, `sequence inversion ctrlSeq=${ctrlSeq} >= probeSeq=${probeSeq} unexpectedly passed`)
  }
})
