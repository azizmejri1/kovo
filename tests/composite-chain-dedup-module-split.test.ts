/**
 * Composite chain dedup is a facade over cohesive `composite-chain-dedup-*.ts` sub-modules. These tests pin the
 * backward-compatible public surface (same runtime keys, identical bindings) and walk the supersession resolver
 * through stages that now live in different sub-modules so the cross-module wiring cannot drift.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as classCompat from '../src/server/core/dedup/composite-chain-dedup-class-compat.ts'
import * as rootViolation from '../src/server/core/dedup/composite-chain-dedup-root-violation.ts'
import * as signature from '../src/server/core/dedup/composite-chain-dedup-signature.ts'
import * as supersession from '../src/server/core/dedup/composite-chain-dedup-supersession.ts'
import * as terminal from '../src/server/core/dedup/composite-chain-dedup-terminal.ts'
import * as facade from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { UpstreamSupersessionEndpointLike } from '../src/server/core/dedup/composite-chain-dedup.ts'

const ORIGIN = 'https://app.example.test'

type Hop = { hopId: string; target: { origin: string; method: string; pathAndQuery: string } }
const hop = (hopId: string, method: string, pathAndQuery: string): Hop => ({
  hopId,
  target: { origin: ORIGIN, method, pathAndQuery },
})
const receipt = (chainId: string, hops: Hop[]) => ({
  chainId,
  hops,
  causalEdges: [],
  terminalImpact: { terminalHopId: hops[hops.length - 1]!.hopId },
})
const spec = (method: string, normalizedEndpoint: string): UpstreamSupersessionEndpointLike => ({
  origin: ORIGIN,
  method,
  normalizedEndpoint,
})
const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike): boolean =>
  a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint

describe('composite-chain-dedup facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'brokerOriginExchangesOf',
      'canonicalAliasOrigin',
      'chainFindingCallerDenials',
      'chainFindingHopActors',
      'chainFindingHopPrincipals',
      'chainFindingRootViolationKey',
      'classifyCompositeChainOverlap',
      'classifyRootViolationQuotientPair',
      'compositeChainOriginsEquivalent',
      'compositeChainRichnessScore',
      'compositeChainSignatureKey',
      'compositeOriginsHostAliasEquivalent',
      'extractCompositeChainDedupSignature',
      'extractRowCompositeSignature',
      'isAuthzPrivescClassSupersessionCompatible',
      'isGenericSharedAuthOrUtilityEndpoint',
      'isSameTerminalCompositeClassCompatible',
      'matchCausalPrefixPartialChainSupersession',
      'matchRootViolationQuotientComposite',
      'matchRootViolationQuotientFindings',
      'matchSameTerminalCompositeDedup',
      'matchSharedMintRootDownstreamRead',
      'matchSharedRootCauseCompositeDedup',
      'matchSubstantialUpstreamCompositeOverlap',
      'matchesSameClassCompositeDuplicateRow',
      'matchesSameTerminalCrossClassCompositeRow',
      'mergeChainFindingWithCompositeUpgrade',
      'originPolicyFromBrokerExchanges',
      'originPolicyFromVerifyTranscript',
      'planRestoredChainRededup',
      'resolveCompositeSupersessionMatch',
      'rollupRootViolationBlastRadius',
      'sortChainDuplicateRows',
      'withSecondaryConfirmedCompositeReceipt',
    ])
  })

  test('re-exported bindings are the sub-module originals', () => {
    const pairs: Array<[unknown, unknown]> = [
      [facade.classifyCompositeChainOverlap, signature.classifyCompositeChainOverlap],
      [facade.compositeChainOriginsEquivalent, signature.compositeChainOriginsEquivalent],
      [facade.compositeChainRichnessScore, signature.compositeChainRichnessScore],
      [facade.compositeOriginsHostAliasEquivalent, signature.compositeOriginsHostAliasEquivalent],
      [facade.extractCompositeChainDedupSignature, signature.extractCompositeChainDedupSignature],
      [facade.extractRowCompositeSignature, signature.extractRowCompositeSignature],
      [facade.classifyRootViolationQuotientPair, rootViolation.classifyRootViolationQuotientPair],
      [facade.planRestoredChainRededup, rootViolation.planRestoredChainRededup],
      [facade.rollupRootViolationBlastRadius, rootViolation.rollupRootViolationBlastRadius],
      [
        facade.isAuthzPrivescClassSupersessionCompatible,
        classCompat.isAuthzPrivescClassSupersessionCompatible,
      ],
      [
        facade.isSameTerminalCompositeClassCompatible,
        classCompat.isSameTerminalCompositeClassCompatible,
      ],
      [facade.matchSameTerminalCompositeDedup, terminal.matchSameTerminalCompositeDedup],
      [
        facade.matchSubstantialUpstreamCompositeOverlap,
        terminal.matchSubstantialUpstreamCompositeOverlap,
      ],
      [
        facade.matchRootViolationQuotientComposite,
        supersession.matchRootViolationQuotientComposite,
      ],
      [facade.matchSharedMintRootDownstreamRead, supersession.matchSharedMintRootDownstreamRead],
      [facade.matchSharedRootCauseCompositeDedup, supersession.matchSharedRootCauseCompositeDedup],
    ]
    for (const [viaFacade, original] of pairs) assert.strictEqual(viaFacade, original)
  })
})

describe('composite supersession resolver wiring across sub-modules', () => {
  const base = {
    incomingOrigin: ORIGIN,
    earlierOrigin: ORIGIN,
    earlierEndpoints: [] as UpstreamSupersessionEndpointLike[],
    endpointsMatchExact: exact,
  }

  test('same-terminal stage (terminal module) supersedes the shallower chain', () => {
    const deeper = receipt('c-deep', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'GET', '/api/projects/7'),
      hop('h3', 'PATCH', '/api/projects/7/owner'),
    ])
    const shallow = receipt('c-shallow', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'PATCH', '/api/projects/7/owner'),
    ])
    const res = facade.resolveCompositeSupersessionMatch({
      ...base,
      incomingReceipt: deeper,
      incomingUpstreamNonGeneric: [],
      earlierCompReceipt: shallow,
    })
    assert.equal(res.direction, 'incoming_supersedes_earlier')
    assert.equal(res.sameTerminal, true)
  })

  test('causal-prefix stage (facade) supersedes a read-only partial chain on the same resource family', () => {
    const winner = receipt('c-win', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'GET', '/api/projects/7'),
      hop('h3', 'DELETE', '/api/projects/7'),
    ])
    const partial = receipt('c-part', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'GET', '/api/projects/7/members'),
    ])
    const winnerUpstream =
      terminal.extractCompositeNonGenericUpstreamFromReceipt<UpstreamSupersessionEndpointLike>(
        winner,
        ORIGIN,
      )
    assert.equal(winnerUpstream.length, 2)
    const res = facade.resolveCompositeSupersessionMatch({
      ...base,
      incomingReceipt: winner,
      incomingUpstreamNonGeneric: winnerUpstream,
      earlierCompReceipt: partial,
    })
    assert.equal(res.direction, 'incoming_supersedes_earlier')
    assert.equal(res.sameTerminal, undefined)
    assert.equal(res.sharedMintRoot, undefined)
    assert.equal(res.rootViolationQuotient, undefined)
    assert.ok(res.matched.some(m => m.method === 'POST'))
  })

  test('unrelated chains resolve to none through every stage', () => {
    const a = receipt('c-a', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'PATCH', '/api/projects/7/owner'),
    ])
    const b = receipt('c-b', [
      hop('h1', 'POST', '/api/billing/9/plan'),
      hop('h2', 'PUT', '/api/billing/9/card'),
    ])
    const res = facade.resolveCompositeSupersessionMatch({
      ...base,
      incomingReceipt: a,
      incomingUpstreamNonGeneric: [spec('POST', '/api/projects/7/share')],
      earlierCompReceipt: b,
    })
    assert.equal(res.direction, 'none')
  })
})

describe('secondary composite receipts and root-violation projection', () => {
  const evA = {
    compositeReceipt: receipt('c-a', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'PATCH', '/api/projects/7/owner'),
    ]),
  }
  const evB = {
    compositeReceipt: receipt('c-b', [
      hop('h1', 'POST', '/api/teams/3/join'),
      hop('h2', 'GET', '/api/teams/3/keys'),
      hop('h3', 'PUT', '/api/teams/3/keys'),
    ]),
  }

  test('a distinct incoming chain is preserved once as a secondary receipt', () => {
    const merged = facade.withSecondaryConfirmedCompositeReceipt(evA, evB)
    const secondary = (merged?.secondaryCompositeReceipts ?? []) as Array<{
      chainSignature: string
      hopCount: number
    }>
    assert.equal(secondary.length, 1)
    assert.equal(secondary[0]!.chainSignature, facade.compositeChainSignatureKey(evB))
    assert.equal(secondary[0]!.hopCount, 3)
    assert.strictEqual(facade.withSecondaryConfirmedCompositeReceipt(merged, evB), merged)
    assert.strictEqual(facade.withSecondaryConfirmedCompositeReceipt(evA, evA), evA)
  })

  test('chain finding projections read host evidence through the root-violation module', () => {
    const finding = { origin: ORIGIN, evidence: { ...evA, hopActors: { h1: 'alice', h2: null } } }
    assert.deepEqual(facade.chainFindingHopActors(finding), { h1: 'alice', h2: null })
    assert.equal(facade.chainFindingCallerDenials(finding), null)
    assert.equal(facade.chainFindingHopPrincipals(finding), null)
    assert.equal(facade.planRestoredChainRededup(finding, null, 'f-1'), null)
    assert.equal(
      facade.planRestoredChainRededup(
        finding,
        { ...finding, id: 'f-1', status: 'confirmed' },
        'f-1',
      ),
      null,
    )
  })
})
