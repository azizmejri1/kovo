/**
 * Golden characterization suite for `src/server/composite-chain-dedup.ts`.
 *
 * Locks in the CURRENT deterministic dedup / supersession decisions for multi-step composite
 * chains (control vs. variant chain pairs). This is characterization, not a spec: if a decision
 * here changes, the change must be intentional and the golden updated in the same diff.
 *
 * All endpoints are neutral synthetic placeholders; the suite is hermetic (no I/O, no timers).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { Finding } from '../src/domain.ts'
import { findingStatusOrder, mergeChainFindings } from '../src/findings-view.ts'
import {
  classifyCompositeChainOverlap,
  compositeChainOriginsEquivalent,
  compositeChainRichnessScore,
  compositeOriginsHostAliasEquivalent,
  extractCompositeChainDedupSignature,
  extractRowCompositeSignature,
  isAuthzPrivescClassSupersessionCompatible,
  isGenericSharedAuthOrUtilityEndpoint,
  isSameTerminalCompositeClassCompatible,
  matchCausalPrefixPartialChainSupersession,
  matchesSameClassCompositeDuplicateRow,
  matchSameTerminalCompositeDedup,
  matchSharedMintRootDownstreamRead,
  matchSharedRootCauseCompositeDedup,
  matchSubstantialUpstreamCompositeOverlap,
  mergeChainFindingWithCompositeUpgrade,
  resolveCompositeSupersessionMatch,
  sortChainDuplicateRows,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type {
  CompositeChainDedupSignature,
  CompositeChainOverlapDecision,
  UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/composite-chain-dedup.ts'

// The raw receipt shape is module-private; derive it from an exported signature.
type Receipt = Parameters<typeof matchSameTerminalCompositeDedup>[0]['incomingReceipt']
type Hop = NonNullable<Receipt['hops']>[number]
type Ep = UpstreamSupersessionEndpointLike
type FindingWithEvidence = Finding & { evidence?: Record<string, unknown> }

const ORIGIN = 'http://localhost:3000'

function hop(hopId: string, method: string | null, pathAndQuery: string, extra: Partial<Hop> = {}): Hop {
  return { hopId, target: { method, pathAndQuery }, ...extra }
}

function receipt(hops: Hop[], extra: Partial<Receipt> = {}): Receipt {
  return { hops, ...extra }
}

function ep(method: string | null, normalizedEndpoint: string, origin: string = ORIGIN): Ep {
  return { origin, method, normalizedEndpoint }
}

const exact = (a: Ep, b: Ep): boolean =>
  a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint

function sigOf(r: Receipt, origin: string = ORIGIN): CompositeChainDedupSignature {
  const s = extractCompositeChainDedupSignature({ origin, compositeReceipt: r })
  assert.ok(s, 'expected a non-null signature')
  return s
}

function finding(overrides: Partial<FindingWithEvidence>): FindingWithEvidence {
  return {
    id: 'f-1',
    origin: ORIGIN,
    title: 'Composite chain',
    status: 'confirmed',
    severity: 'high',
    reason: 'reason',
    remediation: 'remediation',
    evidenceIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    ...overrides,
  }
}

// Reusable chains.
const checkout2 = receipt([hop('h1', 'POST', '/api/carts'), hop('h2', 'POST', '/api/checkout')], { chainId: 'c-checkout' })
const checkout4 = receipt([
  hop('h1', 'POST', '/api/carts'),
  hop('h2', 'POST', '/api/checkout'),
  hop('h3', 'POST', '/api/payments'),
  hop('h4', 'POST', '/api/refunds'),
])
const checkout3 = receipt([hop('h1', 'POST', '/api/carts'), hop('h2', 'POST', '/api/checkout'), hop('h3', 'POST', '/api/refunds')])

describe('golden: endpoint and origin primitives', () => {
  it('isGenericSharedAuthOrUtilityEndpoint classification table', () => {
    const table: Array<[string, boolean]> = [
      ['', false],
      ['   ', false],
      ['/', false],
      ['/login', true],
      ['/login/', true],
      ['/LOGIN', true],
      ['/api/login', true],
      ['/api/v1/me', true],
      ['/v2/token', true],
      ['/health', true],
      ['/healthz', true],
      ['/oauth/token', true],
      ['/auth', true],
      ['/auth/refresh', true],
      ['/api/session', true],
      ['/api/login/history', false],
      ['/api/users/me', false],
      ['/api/orders/:id', false],
    ]
    assert.deepEqual(table.map(([p]) => [p, isGenericSharedAuthOrUtilityEndpoint(p)]), table)
  })

  it('compositeChainOriginsEquivalent: exact scheme+port, loopback aliasing only', () => {
    const table: Array<[string | null | undefined, string | null | undefined, boolean]> = [
      ['http://localhost:3000', 'http://localhost:3000', true],
      ['HTTP://LOCALHOST:3000/', 'http://localhost:3000', true],
      ['http://localhost:3000', 'http://127.0.0.1:3000', true],
      ['http://[::1]:3000', 'http://localhost:3000', true],
      ['http://localhost:3000', 'http://localhost:3001', false],
      ['http://localhost:3000', 'https://localhost:3000', false],
      ['http://app:3000', 'http://localhost:3000', false],
      ['https://a.example.test', 'https://b.example.test', false],
      [null, 'http://localhost:3000', false],
      ['', '', false],
      [undefined, undefined, false],
    ]
    assert.deepEqual(table.map(([a, b]) => [a, b, compositeChainOriginsEquivalent(a, b)]), table)
  })

  it('compositeOriginsHostAliasEquivalent: local-lab aliases on the same scheme+port', () => {
    const table: Array<[string | null | undefined, string | null | undefined, boolean]> = [
      ['http://app:3000', 'http://localhost:3000', true],
      ['http://api.internal:8080', 'http://10.0.0.5:8080', true],
      ['http://svc.local:8080', 'http://192.168.1.9:8080', true],
      ['http://app:3000', 'http://app:3001', false],
      ['http://app:3000', 'https://app:3000', false],
      ['https://a.example.test', 'https://b.example.test', false],
      ['http://app:3000', 'http://203.0.113.7:3000', false],
      [null, null, false],
    ]
    assert.deepEqual(table.map(([a, b]) => [a, b, compositeOriginsHostAliasEquivalent(a, b)]), table)
  })
})

describe('golden: extractCompositeChainDedupSignature', () => {
  it('returns null for degenerate inputs', () => {
    assert.equal(extractCompositeChainDedupSignature({}), null)
    assert.equal(extractCompositeChainDedupSignature({ evidence: null }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: receipt([]) }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: { hops: 'x' } }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: 'not-an-object' }), null)
  })

  it('3-hop mutate-then-read chain: effective action key is the mutating penultimate hop', () => {
    const r = receipt(
      [hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/orders'), hop('h3', 'GET', '/api/orders/42')],
      { chainId: '  c-1  ', replayMode: 'fresh_clean_replay', causalEdges: [{}, {}] },
    )
    assert.deepEqual(extractCompositeChainDedupSignature({ origin: '  http://localhost:3000 ', compositeReceipt: r }), {
      chainId: 'c-1',
      hopCount: 3,
      verifiedEdgeCount: 2,
      isModeA: true,
      origin: 'http://localhost:3000',
      terminalMethod: 'GET',
      terminalNormalizedEndpoint: '/api/orders/:id',
      terminalKey: 'GET /api/orders/:id',
      effectiveActionTerminalKey: 'POST /api/orders',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id']),
      upstreamNonGenericKeys: new Set(['POST /api/orders']),
    })
  })

  it('verification terminalEndpoint (leading verb) and verifiedEdges override receipt data', () => {
    const r = receipt([hop('h1', 'POST', '/api/orders'), hop('h2', 'GET', '/api/orders/{id}')], { causalEdges: [{}] })
    const s = extractCompositeChainDedupSignature({
      evidence: { compositeReceipt: r, compositeVerification: { terminalEndpoint: 'patch /api/orders/{id}', verifiedEdges: [{}, {}, {}] } },
    })
    assert.deepEqual(s, {
      chainId: null,
      hopCount: 2,
      verifiedEdgeCount: 3,
      isModeA: false,
      origin: null,
      terminalMethod: 'PATCH',
      terminalNormalizedEndpoint: '/api/orders/:id',
      terminalKey: 'PATCH /api/orders/:id',
      effectiveActionTerminalKey: 'PATCH /api/orders/:id',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id', 'PATCH /api/orders/:id']),
      upstreamNonGenericKeys: new Set(['POST /api/orders', 'GET /api/orders/:id']),
    })
  })

  it('generic terminal falls back to last non-generic hop; ANY method becomes wildcard', () => {
    const r = receipt([hop('h1', 'ANY', '/api/projects/7'), hop('h2', 'POST', '/api/session')])
    const s = sigOf(r)
    assert.deepEqual(
      [s.terminalKey, s.effectiveActionTerminalKey, [...s.nonGenericHopKeys], [...s.upstreamNonGenericKeys]],
      ['POST /api/session', '* /api/projects/:id', ['* /api/projects/:id'], ['* /api/projects/:id']],
    )
  })

  it('hostExchanges override hop targets; terminalHopId selects a non-last terminal', () => {
    const r = receipt(
      [
        hop('h1', 'GET', '/placeholder-a', { exchangeIds: ['ex-1'] }),
        hop('h2', 'GET', '/api/reports/9'),
        hop('h3', 'GET', '/api/audit'),
      ],
      { terminalImpact: { terminalHopId: 'h2' } },
    )
    const hostExchanges = new Map([['ex-1', { method: 'PUT', pathAndQuery: '/api/reports/9?draft=1' }]])
    const s = extractCompositeChainDedupSignature({ origin: ORIGIN, compositeReceipt: r, hostExchanges })
    assert.ok(s)
    assert.deepEqual(
      [s.terminalKey, s.effectiveActionTerminalKey, [...s.nonGenericHopKeys].sort(), [...s.upstreamNonGenericKeys].sort()],
      [
        'GET /api/reports/:id',
        'GET /api/reports/:id',
        ['GET /api/audit', 'GET /api/reports/:id', 'PUT /api/reports/:id'],
        ['GET /api/audit', 'PUT /api/reports/:id'],
      ],
    )
  })

  it('extractRowCompositeSignature reads evidence, then proofReceipt, then spec', () => {
    const viaProof = extractRowCompositeSignature({ finding: finding({}) }, { proofReceipt: { compositeReceipt: checkout2 } })
    const viaSpec = extractRowCompositeSignature({ finding: finding({}) }, { spec: { compositeReceipt: checkout3 } })
    const none = extractRowCompositeSignature({ finding: finding({}) }, null)
    assert.deepEqual(
      [viaProof?.chainId, viaProof?.terminalKey, viaSpec?.hopCount, viaSpec?.terminalKey, none],
      ['c-checkout', 'POST /api/checkout', 3, 'POST /api/refunds', null],
    )
  })

  it('compositeChainRichnessScore = hops*100 + edges*10 + modeA*5', () => {
    const rich = sigOf(receipt([hop('a', 'POST', '/api/x'), hop('b', 'POST', '/api/y'), hop('c', 'GET', '/api/z')], {
      replayMode: 'fresh_clean_replay',
      causalEdges: [{}, {}],
    }))
    assert.deepEqual(
      [compositeChainRichnessScore(null), compositeChainRichnessScore(undefined), compositeChainRichnessScore(rich), compositeChainRichnessScore(sigOf(checkout2))],
      [0, 0, 325, 200],
    )
  })
})

describe('golden: classifyCompositeChainOverlap', () => {
  const both = { originsEquivalent: true, vulnClassesEquivalent: true }
  const diffClass = { originsEquivalent: true, vulnClassesEquivalent: false }

  it('identical chains collapse in place; non-equivalent origins or <2 hops never collapse', () => {
    const a = sigOf(checkout2)
    const single = sigOf(receipt([hop('h1', 'POST', '/api/checkout')]))
    const decisions: CompositeChainOverlapDecision[] = [
      classifyCompositeChainOverlap(a, sigOf(checkout2), both),
      classifyCompositeChainOverlap(a, a, { originsEquivalent: false, vulnClassesEquivalent: true }),
      classifyCompositeChainOverlap(a, single, both),
      classifyCompositeChainOverlap(single, a, both),
    ]
    assert.deepEqual(decisions, ['collapse_in_place', 'none', 'none', 'none'])
  })

  it('same terminal with different vuln class: depends on shared upstream or shared chainId', () => {
    const term = (up: string, chainId?: string) =>
      sigOf(receipt([hop('h1', 'POST', up), hop('h2', 'PATCH', '/api/orders/5')], chainId ? { chainId } : {}))
    assert.deepEqual(
      [
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/wallets'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/coupons'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons', 'same'), term('/api/wallets', 'same'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/wallets'), both),
      ],
      ['none', 'collapse_in_place', 'collapse_in_place', 'collapse_in_place'],
    )
  })

  it('same path with incompatible terminal methods and disjoint hops stays distinct', () => {
    const a = sigOf(receipt([hop('h1', 'POST', '/api/a'), hop('h2', 'PATCH', '/api/orders/5')]))
    const b = sigOf(receipt([hop('h1', 'POST', '/api/b'), hop('h2', 'DELETE', '/api/orders/5')]))
    assert.deepEqual([classifyCompositeChainOverlap(a, b, both), classifyCompositeChainOverlap(b, a, both)], ['none', 'none'])
  })

  it('subset chains: shallower incoming collapses, deeper incoming defers to supersession', () => {
    const shallow = sigOf(checkout2)
    const deep = sigOf(checkout3)
    assert.deepEqual(
      [classifyCompositeChainOverlap(shallow, deep, both), classifyCompositeChainOverlap(deep, shallow, both)],
      ['collapse_in_place', 'defer_to_supersession'],
    )
  })

  it('shared effective action key (mutate-then-read) with >=1 overlap collapses in place', () => {
    const a = sigOf(receipt([hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/invoices'), hop('h3', 'GET', '/api/invoices/9')]))
    const b = sigOf(receipt([hop('h1', 'POST', '/api/teams'), hop('h2', 'POST', '/api/invoices'), hop('h3', 'GET', '/api/invoices/9/summary')]))
    assert.deepEqual(
      [a.effectiveActionTerminalKey, b.effectiveActionTerminalKey, classifyCompositeChainOverlap(a, b, diffClass), classifyCompositeChainOverlap(b, a, diffClass)],
      ['POST /api/invoices', 'POST /api/invoices', 'collapse_in_place', 'collapse_in_place'],
    )
  })

  it('pairwise decision matrix is stable under argument order and hop-list identity', () => {
    const chains: Record<string, CompositeChainDedupSignature> = {
      c2: sigOf(checkout2),
      c3: sigOf(checkout3),
      c4: sigOf(checkout4),
      other: sigOf(receipt([hop('h1', 'POST', '/api/tickets'), hop('h2', 'PUT', '/api/tickets/3')])),
    }
    const names = Object.keys(chains)
    const matrix = names.map(i => names.map(j => classifyCompositeChainOverlap(chains[i]!, chains[j]!, both)))
    assert.deepEqual(matrix, [
      ['collapse_in_place', 'collapse_in_place', 'collapse_in_place', 'none'],
      ['defer_to_supersession', 'collapse_in_place', 'collapse_in_place', 'none'],
      // c4 vs c3 share the exact terminal, so the same-terminal branch collapses before subset/defer logic.
      ['defer_to_supersession', 'collapse_in_place', 'collapse_in_place', 'none'],
      ['none', 'none', 'none', 'collapse_in_place'],
    ])
    // Re-running is deterministic.
    assert.deepEqual(names.map(i => names.map(j => classifyCompositeChainOverlap(chains[i]!, chains[j]!, both))), matrix)
  })
})

describe('golden: row-level duplicate matching, sorting and merge upgrade', () => {
  it('matchesSameClassCompositeDuplicateRow decisions', () => {
    const cand = sigOf(checkout2)
    const sameRow = { finding: finding({ evidence: { compositeReceipt: checkout2 } }) }
    const aliasRow = { finding: finding({ origin: 'http://other:9000', evidence: { compositeReceipt: checkout2 } }), sourceOrigins: ['http://127.0.0.1:3000'] }
    const otherPortRow = { finding: finding({ origin: 'http://localhost:4000', evidence: { compositeReceipt: checkout2 } }) }
    const singleRow = { finding: finding({ evidence: { compositeReceipt: receipt([hop('h1', 'POST', '/api/checkout')]) } }) }
    const same = matchesSameClassCompositeDuplicateRow(ORIGIN, cand, sameRow)
    assert.deepEqual(same, { matched: true, rowSig: sigOf(checkout2) })
    assert.deepEqual(
      [
        matchesSameClassCompositeDuplicateRow(ORIGIN, null, sameRow),
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, aliasRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, otherPortRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, singleRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, singleRow).rowSig?.hopCount,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, { finding: finding({}) }),
      ],
      [{ matched: false, rowSig: null }, true, false, false, 1, { matched: false, rowSig: null }],
    )
  })

  it('sortChainDuplicateRows: status rank first, then richer chain first (in place)', () => {
    const sigs: Record<string, CompositeChainDedupSignature | null> = {
      pendingRich: sigOf(checkout4),
      confirmedPoor: sigOf(checkout2),
      confirmedRich: sigOf(checkout3),
      confirmedNone: null,
    }
    const rows = [
      { id: 'pendingRich', finding: finding({ status: 'pending' }) },
      { id: 'confirmedNone', finding: finding({}) },
      { id: 'confirmedPoor', finding: finding({}) },
      { id: 'confirmedRich', finding: finding({}) },
    ]
    const out = sortChainDuplicateRows(rows, findingStatusOrder, r => sigs[r.id] ?? null)
    assert.equal(out, rows)
    assert.deepEqual(out.map(r => r.id), ['confirmedRich', 'confirmedPoor', 'confirmedNone', 'pendingRich'])
  })

  it('mergeChainFindingWithCompositeUpgrade upgrades only confirmed+confirmed with strictly richer incoming', () => {
    const exEv = { compositeReceipt: checkout2 }
    const inEv = { compositeReceipt: checkout4 }
    const existing = finding({ id: 'ex', reason: 'ex-reason', verification: 'ex-ver', impact: 'ex-impact', replaySpecId: 'spec-ex', evidence: exEv })
    const incoming = finding({ id: 'in', reason: 'in-reason', verification: 'in-ver', impact: 'in-impact', replaySpecId: 'spec-in', evidence: inEv })
    const up = mergeChainFindingWithCompositeUpgrade(existing, incoming) as FindingWithEvidence
    assert.deepEqual(
      { id: up.id, reason: up.reason, verification: up.verification, impact: up.impact, replaySpecId: up.replaySpecId, evidence: up.evidence },
      { id: 'ex', reason: 'in-reason', verification: 'in-ver', impact: 'in-impact', replaySpecId: 'spec-in', evidence: inEv },
    )
    // Poorer incoming, or a non-confirmed side: identical to the plain chain merge.
    assert.deepEqual(mergeChainFindingWithCompositeUpgrade(incoming, existing), mergeChainFindings(incoming, existing))
    const pendingIncoming = { ...incoming, status: 'pending' as const }
    assert.deepEqual(mergeChainFindingWithCompositeUpgrade(existing, pendingIncoming), mergeChainFindings(existing, pendingIncoming))
    // Equal richness does not upgrade.
    const twin = finding({ id: 'twin', reason: 'twin-reason', evidence: { compositeReceipt: checkout2 } })
    assert.equal(mergeChainFindingWithCompositeUpgrade(existing, twin).reason, mergeChainFindings(existing, twin).reason)
  })
})

describe('golden: class compatibility gates', () => {
  it('isAuthzPrivescClassSupersessionCompatible table', () => {
    const table: Array<[{ cwe: string; vulnClass: string }, string[], boolean]> = [
      [{ cwe: 'CWE-639', vulnClass: '' }, ['idor'], true],
      [{ cwe: '', vulnClass: 'Broken Access Control' }, ['bola'], true],
      [{ cwe: 'unknown', vulnClass: 'privesc' }, ['Cross-Tenant Read'], true],
      [{ cwe: 'CWE-89', vulnClass: 'idor' }, ['idor'], false],
      [{ cwe: 'CWE-639', vulnClass: '' }, ['sql_injection'], false],
      [{ cwe: 'CWE-639', vulnClass: '' }, [], false],
      [{ cwe: '', vulnClass: 'xss' }, ['idor'], false],
      [{ cwe: '', vulnClass: '' }, ['idor'], false],
    ]
    assert.deepEqual(
      table.map(([e, c]) => [e, c, isAuthzPrivescClassSupersessionCompatible(e, { vulnClasses: c })]),
      table,
    )
  })

  it('isSameTerminalCompositeClassCompatible table', () => {
    type Side = Parameters<typeof isSameTerminalCompositeClassCompatible>[0]
    const table: Array<[Side, Side, boolean]> = [
      [{ cwe: 'CWE-362' }, { vulnClass: 'idor' }, true],
      [{ cwe: 'cwe-840' }, { vulnClass: 'Race Condition' }, true],
      [{ terminalOracleFamily: 'cross_surface_pivot' }, { terminalOracleFamily: 'temporal-revocation' }, true],
      [{ vulnClass: 'xss' }, { vulnClass: 'idor' }, false],
      [{ cwe: 'CWE-79', vulnClass: 'idor' }, { vulnClass: 'idor' }, false],
      [{ cwe: null, vulnClass: null, terminalOracleFamily: null }, { vulnClass: 'idor' }, false],
      [{}, {}, false],
    ]
    assert.deepEqual(table.map(([a, b]) => [a, b, isSameTerminalCompositeClassCompatible(a, b)]), table)
  })
})

describe('golden: upstream overlap and causal-prefix supersession', () => {
  it('matchSubstantialUpstreamCompositeOverlap returns the matched upstream specs or []', () => {
    const earlierEndpoints = [ep('POST', '/api/carts'), ep('POST', '/api/checkout')]
    const upstream = [ep('POST', '/api/carts'), ep('POST', '/api/checkout'), ep('POST', '/api/payments')]
    const base = { earlierCompReceipt: checkout2, incomingHopCount: 4, earlierOrigin: ORIGIN, earlierEndpoints, upstreamNonGeneric: upstream, endpointsMatchExact: exact }
    assert.deepEqual(matchSubstantialUpstreamCompositeOverlap(base), [ep('POST', '/api/carts'), ep('POST', '/api/checkout')])
    assert.deepEqual(
      [
        matchSubstantialUpstreamCompositeOverlap({ ...base, incomingHopCount: 2 }),
        matchSubstantialUpstreamCompositeOverlap({ ...base, earlierEndpoints: earlierEndpoints.slice(0, 1) }),
        matchSubstantialUpstreamCompositeOverlap({ ...base, upstreamNonGeneric: [ep('POST', '/api/carts'), ep('POST', '/api/payments')] }),
        matchSubstantialUpstreamCompositeOverlap({ ...base, upstreamNonGeneric: [] }),
        matchSubstantialUpstreamCompositeOverlap({ ...base, earlierCompReceipt: undefined }),
      ],
      [[], [], [], [], []],
    )
  })

  const winner = receipt([hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/projects'), hop('h3', 'DELETE', '/api/projects/7')])
  const partial = receipt([hop('p1', 'POST', '/api/projects'), hop('p2', 'GET', '/api/projects/7/settings')])

  it('matchCausalPrefixPartialChainSupersession: mutating winner dominates read-only partial on same family root', () => {
    const base = {
      winnerReceipt: winner,
      winnerOrigin: ORIGIN,
      winnerUpstreamNonGeneric: [ep('POST', '/api/projects')],
      partialReceipt: partial,
      partialOrigin: ORIGIN,
      endpointsMatchExact: exact,
    }
    assert.deepEqual(matchCausalPrefixPartialChainSupersession(base), [ep('POST', '/api/projects')])
    const otherRoot = receipt([hop('p1', 'POST', '/api/projects'), hop('p2', 'GET', '/api/billing/7')])
    const readWinner = receipt([hop('w1', 'POST', '/api/projects'), hop('w2', 'GET', '/api/projects/7')])
    assert.deepEqual(
      [
        matchCausalPrefixPartialChainSupersession({ ...base, partialOrigin: 'http://localhost:3001' }),
        matchCausalPrefixPartialChainSupersession({ ...base, partialReceipt: otherRoot }),
        matchCausalPrefixPartialChainSupersession({ ...base, winnerReceipt: readWinner }),
        matchCausalPrefixPartialChainSupersession({ ...base, winnerUpstreamNonGeneric: [] }),
        matchCausalPrefixPartialChainSupersession({ ...base, partialReceipt: winner }),
      ],
      [[], [], [], [], []],
    )
  })
})

describe('golden: same-terminal, shared-root-cause and shared-mint-root dedup', () => {
  const term2 = receipt([hop('a1', 'POST', '/api/coupons'), hop('a2', 'PATCH', '/api/orders/5')])
  const term3 = receipt([hop('b1', 'POST', '/api/carts'), hop('b2', 'POST', '/api/coupons'), hop('b3', 'PATCH', '/api/orders/8')])
  const sameTermBase = {
    incomingOrigin: ORIGIN,
    earlierOrigin: ORIGIN,
    endpointsMatchExact: exact,
  }

  it('matchSameTerminalCompositeDedup ranking: depth, then oracle family, then edges, earlier wins ties', () => {
    const withEdges = (r: Receipt, n: number): Receipt => ({ ...r, causalEdges: Array.from({ length: n }, () => ({})) })
    const results = [
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term3, earlierCompReceipt: term2 }),
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: term3 }),
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: term2, earlierOracleFamily: 'dual_tenant_abac' }),
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: term2, incomingOracleFamily: 'dual_tenant_abac', earlierOracleFamily: '  ' }),
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: withEdges(term2, 2), earlierCompReceipt: withEdges(term2, 1) }),
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: term2 }),
    ].map(r => r.direction)
    assert.deepEqual(results, [
      'incoming_supersedes_earlier',
      'earlier_supersedes_incoming',
      'earlier_supersedes_incoming',
      'incoming_supersedes_earlier',
      'incoming_supersedes_earlier',
      'earlier_supersedes_incoming',
    ])
    assert.deepEqual(
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term3, earlierCompReceipt: term2 }).matched,
      [ep('PATCH', '/api/orders/:id')],
    )
  })

  it('matchSameTerminalCompositeDedup rejections', () => {
    const genericTerm = receipt([hop('g1', 'POST', '/api/coupons'), hop('g2', 'POST', '/api/session')])
    const noMethodTerm = receipt([hop('n1', 'POST', '/api/coupons'), hop('n2', null, '/api/orders/5')])
    const loginOnlyUp = receipt([hop('l1', 'POST', '/api/login'), hop('l2', 'PATCH', '/api/orders/5')], { terminalVulnClass: 'idor' })
    const classed = { ...term2, terminalVulnClass: 'business_logic' }
    const none = { direction: 'none', matched: [] }
    assert.deepEqual(
      [
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: undefined }),
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: term2, earlierCompReceipt: term3, earlierOrigin: 'http://localhost:3001' }),
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: genericTerm, earlierCompReceipt: genericTerm }),
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: noMethodTerm, earlierCompReceipt: noMethodTerm }),
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: loginOnlyUp, earlierCompReceipt: classed }),
        matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: receipt([hop('s', 'PATCH', '/api/orders/5')]), earlierCompReceipt: term2 }),
      ],
      [none, none, none, none, none, none],
    )
    // Different classes with real upstream on both sides still merge.
    assert.equal(
      matchSameTerminalCompositeDedup({ ...sameTermBase, incomingReceipt: { ...term3, terminalVulnClass: 'idor' }, earlierCompReceipt: classed }).direction,
      'incoming_supersedes_earlier',
    )
  })

  const mint = (id: string): Hop => hop(id, 'POST', '/api/invites', { producedCapabilities: ['invite_handle'] })
  const rootIn = receipt([mint('i1'), hop('i2', 'POST', '/api/teams/5/members'), hop('i3', 'PUT', '/api/teams/5/roles')])
  const rootEx = receipt([mint('e1'), hop('e2', 'PUT', '/api/teams/5/roles')])

  it('matchSharedRootCauseCompositeDedup: host-alias terminal + shared mint lineage', () => {
    const base = { incomingReceipt: rootIn, incomingOrigin: ORIGIN, earlierCompReceipt: rootEx, earlierOrigin: 'http://app:3000' }
    assert.deepEqual(matchSharedRootCauseCompositeDedup(base), {
      direction: 'incoming_supersedes_earlier',
      matched: [ep('PUT', '/api/teams/:id/roles')],
    })
    const noMint = receipt([hop('e1', 'POST', '/api/invites'), hop('e2', 'PUT', '/api/teams/5/roles')])
    const genericMint = receipt([hop('e1', 'POST', '/api/login', { producedCapabilities: ['session'] }), hop('e2', 'PUT', '/api/teams/5/roles')])
    const genericMintIn = receipt([hop('i1', 'POST', '/api/login', { producedCapabilities: ['session'] }), hop('i2', 'POST', '/api/x'), hop('i3', 'PUT', '/api/teams/5/roles')])
    assert.deepEqual(
      [
        matchSharedRootCauseCompositeDedup({ ...base, earlierCompReceipt: noMint }).direction,
        matchSharedRootCauseCompositeDedup({ ...base, earlierOrigin: 'http://app:3001' }).direction,
        matchSharedRootCauseCompositeDedup({ ...base, incomingReceipt: genericMintIn, earlierCompReceipt: genericMint }).direction,
        matchSharedRootCauseCompositeDedup({ ...base, incomingReceipt: rootEx, earlierCompReceipt: rootIn }).direction,
      ],
      ['none', 'none', 'none', 'earlier_supersedes_incoming'],
    )
  })

  const acctMint = (id: string, entityId: string | null, path = '/api/accounts'): Hop =>
    hop(id, 'POST', path, { producedCapabilities: ['account_handle'], ...(entityId ? { entityId } : {}) })
  const readChain = (entityId: string | null, extra: Partial<Receipt> = {}, path?: string) =>
    receipt([acctMint('r1', entityId, path), hop('r2', 'GET', '/api/accounts/1/statements')], extra)
  const mutChain = (entityId: string | null, extra: Partial<Receipt> = {}, path?: string) =>
    receipt([acctMint('m1', entityId, path), hop('m2', 'POST', '/api/accounts/1/transfers')], extra)

  it('matchSharedMintRootDownstreamRead: mutating side always supersedes read side', () => {
    const base = {
      incomingOrigin: ORIGIN,
      earlierOrigin: ORIGIN,
      incomingVulnClass: 'idor',
      earlierVulnClass: 'privilege_escalation',
    }
    assert.deepEqual(matchSharedMintRootDownstreamRead({ ...base, incomingReceipt: readChain('Acct-1'), earlierCompReceipt: mutChain('acct-1') }), {
      direction: 'earlier_supersedes_incoming',
      matched: [ep('GET', '/api/accounts/:id/statements')],
    })
    assert.deepEqual(matchSharedMintRootDownstreamRead({ ...base, incomingReceipt: mutChain('acct-1'), earlierCompReceipt: readChain('acct-1') }), {
      direction: 'incoming_supersedes_earlier',
      matched: [ep('GET', '/api/accounts/:id/statements')],
    })
  })

  it('matchSharedMintRootDownstreamRead evidence and class guards', () => {
    const base = { incomingOrigin: ORIGIN, earlierOrigin: ORIGIN, incomingVulnClass: 'idor', earlierVulnClass: 'bola' }
    const digestEdge = (from: string) => ({ causalEdges: [{ kind: 'value_binding', fromHopId: from, valueDigest: 'ABC123' }] })
    const capEdge = (from: string) => ({ causalEdges: [{ kind: 'value_binding', fromHopId: from, capabilityHandle: 'acct_handle' }] })
    const run = (inc: Receipt, ear: Receipt, over: Partial<typeof base> & { earlierOracleFamily?: string } = {}) =>
      matchSharedMintRootDownstreamRead({ ...base, ...over, incomingReceipt: inc, earlierCompReceipt: ear }).direction
    assert.deepEqual(
      [
        run(readChain('acct-1'), mutChain('acct-2')),
        run(readChain(null), mutChain(null)),
        run(readChain(null, digestEdge('r1')), mutChain(null, digestEdge('m1'))),
        run(readChain(null, capEdge('r1')), mutChain(null, capEdge('m1'))),
        run(readChain(null, capEdge('r1'), '/api/accounts?x=1'), mutChain(null, capEdge('m1'), '/api/accounts/')),
        run(readChain('acct-1'), readChain('acct-1')),
        run(readChain('acct-1'), mutChain('acct-1'), { earlierOracleFamily: 'economic_conservation' }),
        run(readChain('acct-1'), mutChain('acct-1'), { earlierVulnClass: 'xss' }),
        run(readChain('acct-1'), mutChain('acct-1'), { incomingVulnClass: '' }),
      ],
      [
        'none',
        'none',
        'earlier_supersedes_incoming',
        'earlier_supersedes_incoming',
        'earlier_supersedes_incoming',
        'none',
        'none',
        'none',
        'none',
      ],
    )
  })
})

describe('golden: resolveCompositeSupersessionMatch precedence', () => {
  const base = { incomingOrigin: ORIGIN, earlierOrigin: ORIGIN, endpointsMatchExact: exact }

  it('same-terminal path wins first and is order-antisymmetric', () => {
    const a = receipt([hop('b1', 'POST', '/api/carts'), hop('b2', 'POST', '/api/coupons'), hop('b3', 'PATCH', '/api/orders/8')])
    const b = receipt([hop('a1', 'POST', '/api/coupons'), hop('a2', 'PATCH', '/api/orders/5')])
    const fwd = resolveCompositeSupersessionMatch({ ...base, incomingReceipt: a, earlierCompReceipt: b, incomingUpstreamNonGeneric: [], earlierEndpoints: [] })
    const rev = resolveCompositeSupersessionMatch({ ...base, incomingReceipt: b, earlierCompReceipt: a, incomingUpstreamNonGeneric: [], earlierEndpoints: [] })
    assert.deepEqual(fwd, { direction: 'incoming_supersedes_earlier', matched: [ep('PATCH', '/api/orders/:id')], sameTerminal: true })
    assert.deepEqual(rev, { direction: 'earlier_supersedes_incoming', matched: [ep('PATCH', '/api/orders/:id')], sameTerminal: true })
  })

  it('shared-root-cause (host alias) reports sameTerminal; shared-mint-root reports sharedMintRoot', () => {
    const rootIn = receipt([hop('i1', 'POST', '/api/invites', { producedCapabilities: ['h'] }), hop('i2', 'POST', '/api/teams/5/members'), hop('i3', 'PUT', '/api/teams/5/roles')])
    const rootEx = receipt([hop('e1', 'POST', '/api/invites', { producedCapabilities: ['h'] }), hop('e2', 'PUT', '/api/teams/5/roles')])
    assert.deepEqual(
      resolveCompositeSupersessionMatch({ ...base, earlierOrigin: 'http://app:3000', incomingReceipt: rootIn, earlierCompReceipt: rootEx, incomingUpstreamNonGeneric: [], earlierEndpoints: [] }),
      { direction: 'incoming_supersedes_earlier', matched: [ep('PUT', '/api/teams/:id/roles')], sameTerminal: true },
    )
    const readR = receipt([hop('r1', 'POST', '/api/accounts', { producedCapabilities: ['h'], entityId: 'acct-1' }), hop('r2', 'GET', '/api/accounts/1/statements')])
    const mutR = receipt([hop('m1', 'POST', '/api/accounts', { producedCapabilities: ['h'], entityId: 'acct-1' }), hop('m2', 'POST', '/api/accounts/1/transfers')])
    assert.deepEqual(
      resolveCompositeSupersessionMatch({
        ...base,
        incomingReceipt: readR,
        earlierCompReceipt: mutR,
        incomingVulnClass: 'idor',
        earlierVulnClass: 'idor',
        incomingUpstreamNonGeneric: [],
        earlierEndpoints: [],
      }),
      { direction: 'earlier_supersedes_incoming', matched: [ep('GET', '/api/accounts/:id/statements')], sameTerminal: false, sharedMintRoot: true },
    )
  })

  it('substantial upstream overlap (forward and reverse) carries no sameTerminal flag', () => {
    const shallowEndpoints = [ep('POST', '/api/carts'), ep('POST', '/api/checkout')]
    const deepUpstream = [ep('POST', '/api/carts'), ep('POST', '/api/checkout'), ep('POST', '/api/payments')]
    assert.deepEqual(
      resolveCompositeSupersessionMatch({ ...base, incomingReceipt: checkout4, earlierCompReceipt: checkout2, incomingUpstreamNonGeneric: deepUpstream, earlierEndpoints: shallowEndpoints }),
      { direction: 'incoming_supersedes_earlier', matched: [ep('POST', '/api/carts'), ep('POST', '/api/checkout')] },
    )
    assert.deepEqual(
      resolveCompositeSupersessionMatch({ ...base, incomingReceipt: checkout2, earlierCompReceipt: checkout4, incomingUpstreamNonGeneric: [ep('POST', '/api/carts')], earlierEndpoints: [] }),
      { direction: 'earlier_supersedes_incoming', matched: [ep('POST', '/api/carts'), ep('POST', '/api/checkout')] },
    )
  })

  it('causal-prefix fallback and unrelated chains', () => {
    const winner = receipt([hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/projects'), hop('h3', 'DELETE', '/api/projects/7')])
    const partial = receipt([hop('p1', 'POST', '/api/projects'), hop('p2', 'GET', '/api/projects/7/settings')])
    assert.deepEqual(
      resolveCompositeSupersessionMatch({
        ...base,
        incomingReceipt: winner,
        earlierCompReceipt: partial,
        incomingUpstreamNonGeneric: [ep('POST', '/api/projects')],
        earlierEndpoints: [ep('POST', '/api/projects'), ep('GET', '/api/projects/:id/settings')],
      }),
      { direction: 'incoming_supersedes_earlier', matched: [ep('POST', '/api/projects')] },
    )
    assert.deepEqual(
      resolveCompositeSupersessionMatch({
        ...base,
        incomingReceipt: partial,
        earlierCompReceipt: winner,
        incomingUpstreamNonGeneric: [ep('POST', '/api/projects')],
        earlierEndpoints: [],
      }),
      { direction: 'earlier_supersedes_incoming', matched: [ep('POST', '/api/projects')] },
    )
    const unrelated = receipt([hop('u1', 'POST', '/api/tickets'), hop('u2', 'PUT', '/api/tickets/3')])
    assert.deepEqual(
      resolveCompositeSupersessionMatch({ ...base, incomingReceipt: unrelated, earlierCompReceipt: checkout2, incomingUpstreamNonGeneric: [ep('POST', '/api/tickets')], earlierEndpoints: [] }),
      { direction: 'none', matched: [] },
    )
    assert.deepEqual(
      resolveCompositeSupersessionMatch({ ...base, incomingReceipt: unrelated, earlierCompReceipt: undefined, incomingUpstreamNonGeneric: [], earlierEndpoints: [] }),
      { direction: 'none', matched: [] },
    )
  })
})
