/**
 * C8-S4 canonical operation identity: REST fingerprints / dedup keys stay byte-identical, while multiplexed protocol
 * operations (GraphQL mutations on one `POST /graphql`, Next.js Server Actions on one page) get distinct fingerprints,
 * distinct composite dedup keys, and never cross-match trace-proof controls or race groups.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { checkOperationIdentity, scanOperationIdentity } from '../scripts/check-operation-identity.ts'
import { extractCompositeChainDedupSignature } from '../src/server/core/dedup/composite-chain-dedup.ts'
import { computeFindingFingerprint, normalizeEndpointTemplate, type FindingFingerprintInput } from '../src/server/core/dedup/finding-fingerprint.ts'
import { decodeProtocolRequest, formatOperationKey, type ProtocolRequestInput } from '../src/server/protocol/index.ts'
import { mintOperationKey, protocolOpIdOf, splitOperationSuffix, withOperationSuffix } from '../src/server/protocol/operation-key.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'

const ORIGIN = 'https://app.example.test'
const ACTION_A = '7f3c9a2b1d4e5f60718293a4b5c6d7e8f9012345'
const ACTION_B = '00aa11bb22cc33dd44ee55ff6677889900aabbcc'

/** REST corpus pinned against the pre-C8-S4 implementation (`key`, `hash`); must never churn. */
const REST_CORPUS: FindingFingerprintInput[] = [
  { origin: 'https://App.Example.test/', cwe: 'CWE-639', endpoint: '/api/orders/42', method: 'get' },
  { origin: 'https://app.example.test', cwe: 'CWE-639', endpoint: '/api/orders/42', method: 'DELETE' },
  { origin: 'https://app.example.test', cwe: 'CWE-89', endpoint: '/api/search?q=1', param: 'q' },
  { origin: 'https://app.example.test', category: 'idor', endpoint: 'https://app.example.test/api/Users/3f2a9c1e-1b2c-4d5e-8f90-123456789abc/profile' },
  { origin: 'http://localhost:3000', cwe: 'CWE-284', endpoint: '/api/v1/teams/team_8f3k2l9x/members/', method: 'POST', mutated: { kind: 'param', name: 'Role', location: 'json' } },
  { origin: 'http://localhost:3000', cwe: 'CWE-284', endpoint: '/api/v1/invoices/inv-9001', method: 'PATCH', handler: 'PATCH /svc/billing/invoices/:id' },
  { origin: 'http://localhost:3000', cwe: 'CWE-284', endpoint: '/api/orders/:id', verifiedEndpoint: 'https://internal.svc/orders/{id}' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/#/admin/users' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/docs/page#section-2', method: 'GET' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: 'https://app.example.test/a/b?x=1#frag' },
  { origin: 'http://localhost:3000', cwe: 'CWE-79', endpoint: '//api///items//507f1f77bcf86cd799439011/', param: 'Name' },
  { origin: 'http://localhost:3000', cwe: 'CWE-918', endpoint: '/api/fetch', method: 'post', mutated: { kind: 'header', name: 'X-Forwarded-Host' } },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/graphql', method: 'POST', graphqlField: 'User' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/rpc', method: 'POST', mutated: { kind: 'rpc', name: 'getUser' } },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/files/%5Bredacted%5D/download' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/share/cap:share.token-1/view' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: null, method: null },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/jobs/job_export_38_c4f8e5/status', method: 'GET' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/settle-race/api-v2/oauth2-callback' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/t/abcDEF1234567890xyz/q', method: 'GET', authState: 'anon', specKind: 'x' },
  { origin: 'http://localhost:3000', cwe: 'CWE-639', endpoint: '/api/trpc/user.get?input=%7B%7D', method: 'GET' },
]
const REST_GOLDEN: ReadonlyArray<readonly [string, string]> = [
  ['https://app.example.test|/api/orders/:id|GET||CWE-639', '2127a3780c4f969b27de02cb9ee1ea258c0da018e15fd80c93080bfd2d2b5f15'],
  ['https://app.example.test|/api/orders/:id|DELETE||CWE-639', 'b1a97d15497a81a2c1af393539cc4d0e2da59988f38683352b448b72b4600f10'],
  ['https://app.example.test|/api/search|ANY|q|CWE-89', '9045fb42dd51345fcefa756bdca098c52dc2fac6cf635b8c6ffbb855e0e93763'],
  ['https://app.example.test|/api/users/:id/profile|ANY||idor', '221594919cdc662f54bd9dfa09f6d91a81c941f29dd4ced321bf7c8583355e4c'],
  ['http://localhost:3000|/api/v1/teams/:id/members|POST|mutated:param:role|CWE-284', 'f332994e6887bdc26b2f9e7041db98f57f9013fa92a687696a8bdac4d153210a'],
  ['http://localhost:3000|/api/v1/invoices/:id#/svc/billing/invoices/:id|PATCH||CWE-284', '79850067aceeecb5b702bdeb6ecb43626ab5eba4fa191364125e74bdac29b1e6'],
  ['http://localhost:3000|/api/orders/:id#/orders/:id|ANY||CWE-284', '66706ebd12a1dc554e1d466ca7595d78b646b9c4d81325daad8c963017249c01'],
  ['http://localhost:3000|/|ANY||CWE-639', '8fa67ed131f37f744cb60043d9774cc8e6278f7147e0c0f0b29c407d3f43fd3c'],
  ['http://localhost:3000|/docs/page|GET||CWE-639', 'eba4f5aded419fbba71901ed2177777b6ffcdae719f186f0fc9b8ffb2e2ac534'],
  ['http://localhost:3000|/a/b|ANY||CWE-639', 'bd97f9ff5e7f78baeb2850fe65b1037caad3e792e7d39f8843f9604f36a6b937'],
  ['http://localhost:3000|/api/items/:id|ANY|name|CWE-79', '120630b5a2263a39d729599a7ee6c4ef688951e13f48e6ca37af0c65ee9e93c5'],
  ['http://localhost:3000|/api/fetch|POST|mutated:header:x-forwarded-host|CWE-918', '8890b9c44eb6ce1dd5944821ca35005dbe151a7ebc80baca91c91518bef96aa5'],
  ['http://localhost:3000|/graphql|POST|gql:user|CWE-639', 'afd28d65f744bffd3173d5f279c35ec9c1715668659748f6d6f307a14182f205'],
  ['http://localhost:3000|/rpc|POST|mutated:rpc:getUser|CWE-639', 'bae364e5bd8af9ec5ce10a9604d3eb3a6bf1461395226a329750066a29f7f6ed'],
  ['http://localhost:3000|/files/:id/download|ANY||CWE-639', '7d8918d6341b38efc342bac3074f816b020bc835ddca322ecab1960163e28cf4'],
  ['http://localhost:3000|/share/:id/view|ANY||CWE-639', '2714fb6d493f8a8234c9990ba18ac3ef6083a63b3a21e1cf4241b1a09a5e4fa6'],
  ['http://localhost:3000|/|ANY||CWE-639', '8fa67ed131f37f744cb60043d9774cc8e6278f7147e0c0f0b29c407d3f43fd3c'],
  ['http://localhost:3000|/|ANY||CWE-639', '8fa67ed131f37f744cb60043d9774cc8e6278f7147e0c0f0b29c407d3f43fd3c'],
  ['http://localhost:3000|/jobs/:id/status|GET||CWE-639', '57ca6465a9d577c8bd7d9c5523eecb45bbdc9836402b1c9990f0f0921a9f48e2'],
  ['http://localhost:3000|/settle-race/api-v2/oauth2-callback|ANY||CWE-639', 'eb4742d706f0792837d0c5a788da0d4cd1331fce3eea72cd9da88f20e59fed95'],
  ['http://localhost:3000|/t/:id/q|GET||CWE-639', '0158b6db6975f0f6aa2a94a6d328bc0d24505053ab0b920e7f6eccd4c7d83eb6'],
  ['http://localhost:3000|/api/trpc/user.get|GET||CWE-639', '31b192fe90d8c1c21517d467e7581159c01ce4babaefe7aa7fb72075147d0292'],
]

const gqlBody = (field: string): string => JSON.stringify({ query: `mutation M($id: ID!) { ${field}(id: $id) { id } }`, variables: { id: 'u_1' } })
const gqlExchange = (exchangeId: string, field: string, persona: string, timestampMs: number, status = 200): RecordedRequestExchange => ({
  exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', persona, status, timestampMs,
  requestHeaders: { 'content-type': 'application/json' }, requestBody: gqlBody(field), responseJson: { data: { [field]: { id: 'u_1' } } },
})

describe('C8-S4 canonical operation key', () => {
  it('(a) REST finding fingerprints are 100% byte-identical to the legacy implementation', () => {
    assert.equal(REST_CORPUS.length, REST_GOLDEN.length)
    REST_CORPUS.forEach((input, i) => {
      const fp = computeFindingFingerprint(input)
      assert.equal(fp.key, REST_GOLDEN[i]![0], `key drift for corpus[${i}]`)
      assert.equal(fp.hash, REST_GOLDEN[i]![1], `hash drift for corpus[${i}]`)
      // A REST opId (or a tRPC opId already encoded in the path) supplied alongside never changes the key.
      const decoded = decodeProtocolRequest({ origin: input.origin, method: input.method ?? 'GET', path: input.endpoint || '/' })
      assert.ok(decoded.transport === 'rest' || decoded.transport === 'trpc', decoded.transport)
      assert.equal(computeFindingFingerprint({ ...input, opId: decoded.opId }).hash, REST_GOLDEN[i]![1])
    })
  })

  it('(a) REST operation keys keep the legacy `METHOD /template` byte form (composite dedup keys unchanged)', () => {
    assert.equal(mintOperationKey({ method: 'get', endpoint: '/api/orders/:id' }), 'GET /api/orders/:id')
    assert.equal(mintOperationKey({ method: null, endpoint: '/api/orders' }), '* /api/orders')
    assert.equal(mintOperationKey({ method: 'POST', endpoint: '/docs#section' }), 'POST /docs')
    assert.equal(mintOperationKey({ method: 'GET', endpoint: '/x', opId: 'GET /x' }), 'GET /x', 'REST opIds never become a suffix')
    assert.equal(mintOperationKey({ method: 'GET', endpoint: '/orders/42' }, { normalizePath: normalizeEndpointTemplate }), 'GET /orders/:id')
    const hop = (hopId: string, method: string, pathAndQuery: string) => ({ hopId, target: { origin: ORIGIN, method, pathAndQuery } })
    const sig = extractCompositeChainDedupSignature({ origin: ORIGIN, compositeReceipt: { hops: [hop('h1', 'POST', '/api/orders'), hop('h2', 'GET', '/api/orders/42')] } })
    assert.equal(sig?.terminalKey, 'GET /api/orders/:id')
    assert.deepEqual([...sig!.nonGenericHopKeys], ['POST /api/orders', 'GET /api/orders/:id'])
  })

  it('mints the Operation IR canonical string from decoded requests', () => {
    const requests: ProtocolRequestInput[] = [
      { origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: gqlBody('deleteUser') },
      { origin: ORIGIN, method: 'POST', path: '/settings', headers: { 'Next-Action': ACTION_A }, body: '[]' },
      { origin: ORIGIN, method: 'POST', path: '/rpc', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'user.delete', params: {} }) },
      { origin: ORIGIN, method: 'GET', path: '/api/trpc/user.get?input=%7B%7D' },
      { origin: ORIGIN, method: 'GET', path: '/api/orders/42' },
    ]
    for (const req of requests) {
      const decoded = decodeProtocolRequest(req)
      assert.equal(mintOperationKey(decoded), formatOperationKey(decoded.key), decoded.transport)
      assert.equal(mintOperationKey(decoded.key), decoded.operationKey)
    }
    assert.equal(protocolOpIdOf('gql:mutation:deleteUser'), 'gql:mutation:deleteUser')
    assert.equal(protocolOpIdOf('POST /graphql'), '')
    assert.deepEqual(splitOperationSuffix('/graphql?x=1#gql:query:me'), { path: '/graphql?x=1', opId: 'gql:query:me' })
    assert.equal(withOperationSuffix('/api/trpc/user.get', 'trpc:user.get'), '/api/trpc/user.get', 'tRPC path already encodes the procedure')
    assert.equal(withOperationSuffix('/api/trpc', 'trpc:user.get'), '/api/trpc#trpc:user.get')
    assert.equal(withOperationSuffix('/graphql#gql:query:me', 'gql:mutation:x'), '/graphql#gql:query:me', 'an existing suffix wins')
    assert.equal(mintOperationKey({ method: 'POST', endpoint: '/rpc', opId: 'jsonrpc:user.delete' }), 'POST /rpc#jsonrpc:user.delete')
  })

  it('(b) two GraphQL mutations on POST /graphql produce two distinct fingerprints and composite keys', () => {
    const base = { origin: ORIGIN, cwe: 'CWE-639', method: 'POST' }
    const viaSuffix = ['deleteUser', 'updateUser'].map(f => computeFindingFingerprint({ ...base, endpoint: `/graphql#gql:mutation:${f}` }))
    assert.notEqual(viaSuffix[0]!.hash, viaSuffix[1]!.hash)
    assert.equal(viaSuffix[0]!.normalizedEndpoint, '/graphql#gql:mutation:deleteUser')
    // Decoded from the wire: the opId (not the protocol-blind POST verb) distinguishes the operations.
    const viaDecode = ['deleteUser', 'updateUser'].map(f => {
      const decoded = decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: gqlBody(f) })
      return computeFindingFingerprint({ ...base, endpoint: '/graphql', opId: decoded.opId })
    })
    assert.notEqual(viaDecode[0]!.hash, viaDecode[1]!.hash)
    assert.deepEqual(viaDecode.map(f => f.hash), viaSuffix.map(f => f.hash), 'suffix and decoded opId mint the same identity')
    // Composite dedup terminal keys keep the multiplexed opId instead of collapsing onto `POST /graphql`.
    const terminalKeys = ['deleteUser', 'updateUser'].map(f => extractCompositeChainDedupSignature({
      origin: ORIGIN,
      compositeReceipt: { hops: [
        { hopId: 'h1', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/session/elevate' } },
        { hopId: 'h2', target: { origin: ORIGIN, method: 'POST', pathAndQuery: `/graphql#gql:mutation:${f}` } },
      ] },
    })?.terminalKey)
    assert.deepEqual(terminalKeys, ['POST /graphql#gql:mutation:deleteUser', 'POST /graphql#gql:mutation:updateUser'])
  })

  it('(b) a different GraphQL mutation on the same POST /graphql never matches as the clean control', () => {
    const compile = (controlField: string) => compileTraceToKovoVerifyScript({
      submission: { title: 'GraphQL mutation BOLA', vulnClass: 'bola', exchangeIds: ['ctrl', 'term'], controlExchangeId: 'ctrl', terminalExchangeId: 'term', attackerPersona: 'member_b' },
      exchanges: [gqlExchange('ctrl', controlField, 'member_a', 100, 403), gqlExchange('term', 'deleteUser', 'member_b', 200)],
      runOrigin: ORIGIN,
    })
    const mismatched = compile('updateUser')
    assert.ok(mismatched.warnings.some(w => /Ignoring mismatched controlExchangeId "ctrl"/.test(w)), 'cross-operation control must be rejected')
    assert.equal(mismatched.controlSynthesized, true)
    const matched = compile('deleteUser')
    assert.ok(!matched.warnings.some(w => /Ignoring mismatched controlExchangeId/.test(w)), 'same-operation control is kept')
    assert.equal(matched.controlSynthesized, false)
  })

  it('(b) race groups key on the decoded operation: distinct mutations never merge, a POST query is a read', () => {
    const econ = (exchanges: RecordedRequestExchange[]) => compileTraceToKovoVerifyScript({
      submission: { title: 'GraphQL double spend', vulnClass: 'double_spend', exchangeIds: exchanges.map(e => e.exchangeId), attackerPersona: 'member_a' },
      exchanges, runOrigin: ORIGIN,
    })
    const balance = (id: string, t: number): RecordedRequestExchange => ({
      ...gqlExchange(id, 'wallet', 'member_a', t), requestBody: JSON.stringify({ query: 'query { wallet { balance } }' }), responseJson: { data: { wallet: { balance: 150 } } },
    })
    const same = econ([gqlExchange('r1', 'redeemCoupon', 'member_a', 100), gqlExchange('r2', 'redeemCoupon', 'member_a', 101), gqlExchange('r3', 'redeemCoupon', 'member_a', 102), balance('bal', 200)])
    assert.equal(same.ok, true, same.uncompilableReasons.join('; '))
    assert.match(same.script!, /ch\.race\(/)
    assert.match(same.script!, /concurrency:\s*3\b/)
    assert.match(same.script!, /#gql:mutation:redeemCoupon/, 'claimedDelta carries the canonical operation key')
    const mixed = econ([gqlExchange('m1', 'applyCoupon', 'member_a', 100), gqlExchange('m2', 'redeemCoupon', 'member_a', 101), gqlExchange('m3', 'transferCredits', 'member_a', 102), balance('bal', 200)])
    assert.doesNotMatch(mixed.script ?? '', /ch\.race\(|race_burst/, 'distinct GraphQL mutations must never form one race group')
  })

  it('(c) two Next.js Server Actions on /settings produce two distinct fingerprints', () => {
    const base = { origin: ORIGIN, cwe: 'CWE-862', method: 'POST' }
    const viaSuffix = [ACTION_A, ACTION_B].map(id => computeFindingFingerprint({ ...base, endpoint: `/settings#next-action:${id}` }))
    assert.notEqual(viaSuffix[0]!.hash, viaSuffix[1]!.hash)
    assert.equal(viaSuffix[0]!.normalizedEndpoint, `/settings#next-action:${ACTION_A}`, 'the 40-hex action id is never folded to :id')
    const viaDecode = [ACTION_A, ACTION_B].map(id => {
      const decoded = decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: '/settings', headers: { 'Next-Action': id }, body: '["x"]' })
      assert.equal(decoded.transport, 'next-action')
      return computeFindingFingerprint({ ...base, endpoint: '/settings', opId: decoded.opId })
    })
    assert.notEqual(viaDecode[0]!.hash, viaDecode[1]!.hash)
    assert.deepEqual(viaDecode.map(f => f.hash), viaSuffix.map(f => f.hash))
    // The legacy protocol-blind shape (no opId) is exactly what used to collapse both actions into one finding.
    assert.equal(computeFindingFingerprint({ ...base, endpoint: '/settings' }).hash, computeFindingFingerprint({ ...base, endpoint: '/settings#not-a-protocol-suffix' }).hash)
  })

  it('AST guard: watched files hold zero raw METHOD+path keys and the scanner catches both key shapes', () => {
    const { violations, missing } = checkOperationIdentity(process.cwd())
    assert.deepEqual(missing, [])
    assert.deepEqual(violations, [])
    const hits = scanOperationIdentity([
      'const a = `${method} ${normalizedEndpoint}`',
      "const b = ex.method.toUpperCase() + ' ' + ex.pathAndQuery",
      'const c = `${method} ${path}` // opkey-ok: display text only',
      'const d = `${persona} ${path}`',
    ].join('\n'), 'fixture.ts')
    assert.deepEqual(hits.map(h => [h.line, h.kind]), [[1, 'template'], [2, 'concat']])
  })
})
