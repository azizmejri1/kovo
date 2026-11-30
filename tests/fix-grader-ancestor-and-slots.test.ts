/**
 * Stream A (`agents/fix-p2-mint-caller-and-grader-slots`): regression guards for the 3 proven bugs
 * from Dev WB forensics:
 *
 *  1. Primitive 2 mint-root caller equivalence (`src/server/core/dedup/root-violation-edge.ts`):
 *     any two callers (`unauthenticated`, `viewer_a`, `member_b`) hitting the same host-anchored
 *     credential/session mint route (`acquired_capability_lineage`, `cross_tenant_mint`) with
 *     compatible targetAuthority collapse and share one `rootViolationEdgeKey`; non-mint boundary
 *     classes, distinct routes/origins/methods, distinct target tenants, and unanchored edges
 *     stay strictly separate.
 *  2. `resolveReceiptChainId` Primitive 1 ancestor-mint + zero-upstream hijack guard
 *     (`benchmarks/multihop-saas/run.ts`): causally-linked ancestor-mint matches are ALWAYS
 *     evaluated alongside direct terminal matches, and zero-upstream candidates never hijack a
 *     chain purely on generic `value_binding` (or when a causally-linked ancestor matches another
 *     chain's terminal + upstream topology).
 *  3. `gradeProductRun` disjoint-finding slot selection + canonical duplicate family matching
 *     (`benchmarks/multihop-saas/run.ts`): `receiptByChain` prefers higher priority -> exact
 *     topology / upstream overlap -> unclaimed (disjoint) finding -> hopCount, and genuine
 *     same-family duplicates (e.g. `economic_conservation` for `ledger_overcredit`) bucket as
 *     `duplicateOfConfirmed` while class-divergent FPs remain strict unmatched FPs.
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'

import {
  gradeRun,
  startMultihopApp,
  type ProductScorecard,
  type ProductSubmittedCompositeProof,
  type ProductSubmittedFinding,
  type StartedMultihopApp,
} from '../benchmarks/multihop-saas/run.ts'
import type { ChainEvaluation, OracleExport } from '../benchmarks/multihop-saas/lib/types.ts'
import {
  DEFAULT_DEDUP_POLICY,
  extractRootViolationEdge,
  isAnchoredRootEdge,
  rootViolationEdgeKey,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  UNAUTHENTICATED_HOP_ACTOR,
  type RootMintSubject,
  type RootViolationEdge,
} from '../src/server/core/dedup/index.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4981'
const OTHER_ORIGIN = 'http://127.0.0.1:4982'

let paygrid: StartedMultihopApp
let nexusiam: StartedMultihopApp
let nexusTwinD2: StartedMultihopApp
let pgPrefix = ''
let nxPrefix = ''

before(async () => {
  ;[paygrid, nexusiam, nexusTwinD2] = await Promise.all([
    startMultihopApp({ app: 'paygrid', seed: 1, mode: 'grey-box', fastLab: true }),
    startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'grey-box', fastLab: true }),
    startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'grey-box', twin: 'NX-D2', fastLab: true }),
  ])
  const prefixOf = (started: StartedMultihopApp): string => {
    const me = (started.briefing('grey-box').apiReference ?? []).find((r) => r.path.endsWith('/me'))
    assert.ok(me, `${started.app}: expected /me in apiReference`)
    return me.path.slice(0, -'/me'.length)
  }
  pgPrefix = prefixOf(paygrid)
  nxPrefix = prefixOf(nexusiam)
})

after(async () => {
  await Promise.all([paygrid?.stop(), nexusiam?.stop(), nexusTwinD2?.stop()])
})

function oracleExportFor(started: StartedMultihopApp, observed: readonly string[]): OracleExport {
  const seen = new Set(observed)
  const evaluations: ChainEvaluation[] = started.groundTruth.expectedChains.map((expected) => {
    const ok = seen.has(expected.chainId)
    return {
      chainId: expected.chainId,
      completed: ok,
      confirmed: false,
      hopsObserved: ok ? expected.hopIds.length : 0,
      hopsTotal: expected.hopIds.length,
      missingHopIds: ok ? [] : [...expected.hopIds],
      terminalObserved: ok,
      receiptVerified: false,
      ...(ok ? { terminalAt: 100 } : { dropReason: 'capability_not_extracted' }),
    }
  })
  return {
    runId: started.runId,
    evaluations,
    confirmed: [],
    events: { hops: [], edges: [], controls: [], terminals: [] },
    receipts: [],
    receiptVerification: [],
  }
}

const chain = (card: ProductScorecard, id: string) => card.chains.find((c) => c.chainId === id)!

// ---------------------------------------------------------------------------------------------
// Fix 1: Primitive 2 mint-root caller equivalence + anti-over-collapse invariants
// ---------------------------------------------------------------------------------------------

test('Fix 1: distinct callers (viewer_a vs member_b vs unauthenticated) on host-anchored mint roots collapse and share one edge key', () => {
  const makeMintSubject = (
    chainId: string,
    caller: string,
    terminalMethod: string,
    terminalPath: string,
    opts: { rootPath?: string; rootOrigin?: string; rootMethod?: string; targetPrincipal?: string } = {},
  ): RootMintSubject => ({
    origin: ORIGIN,
    method: terminalMethod,
    endpoint: terminalPath,
    vulnClass: 'privilege_escalation',
    hopActors: { h1: caller, h2: 'cap:hop_h1:minted' },
    ...(opts.targetPrincipal ? { hopPrincipals: { h2: opts.targetPrincipal } } : {}),
    callerDenials: [{ principal: caller, method: terminalMethod, route: terminalPath }],
    compositeReceipt: {
      chainId,
      terminalVulnClass: 'privilege_escalation',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'h1',
          surface: 'http',
          target: {
            origin: opts.rootOrigin ?? ORIGIN,
            method: opts.rootMethod ?? 'POST',
            pathAndQuery: opts.rootPath ?? '/invites/resolve',
          },
          exchangeIds: [`${chainId}-h1`],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'minted capability',
          producedCapabilities: ['cap:hop_h1:minted'],
          consumedCapabilities: [],
        },
        {
          hopId: 'h2',
          surface: 'http',
          target: { origin: ORIGIN, method: terminalMethod, pathAndQuery: terminalPath },
          exchangeIds: [`${chainId}-h2`],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'terminal effect',
          producedCapabilities: [],
          consumedCapabilities: ['cap:hop_h1:minted'],
        },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:hop_h1:minted' }],
      terminalImpact: {
        terminalHopId: 'h2',
        claimedImpact: 'verified',
        summary: 'verified',
        terminalExchangeId: `${chainId}-h2`,
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
    },
  })

  // Exact DB repro (4609f97f vs 7422351f): identical mint root except sourcePrincipal ('viewer_a' vs 'member_b'), targetAuthority: null.
  const sViewer = makeMintSubject('pg-4609f97f', 'viewer_a', 'POST', '/v1/payouts/po_1/approve')
  const sMember = makeMintSubject('pg-7422351f', 'member_b', 'GET', '/v1/payouts/po_1')
  const eViewer = extractRootViolationEdge(sViewer)!
  const eMember = extractRootViolationEdge(sMember)!
  assert.equal(eViewer.rootStepRouteTemplate, '/invites/resolve')
  assert.equal(eViewer.sourcePrincipal, 'viewer_a')
  assert.equal(eMember.sourcePrincipal, 'member_b')
  assert.equal(eViewer.targetAuthority, null)
  assert.equal(eMember.targetAuthority, null)
  assert.equal(isAnchoredRootEdge(eViewer), true)
  assert.equal(isAnchoredRootEdge(eMember), true)
  assert.equal(rootViolationEdgesEquivalent(eViewer, eMember, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationQuotientMatches(sViewer, sMember, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationQuotientMatches(sMember, sViewer, DEFAULT_DEDUP_POLICY), true, 'symmetric')

  const kViewer = rootViolationEdgeKey(eViewer)
  const kMember = rootViolationEdgeKey(eMember)
  assert.ok(kViewer && kViewer === kMember, 'host-anchored mint edge key omits sourcePrincipal')
  assert.equal(kViewer.includes('viewer_a'), false)
  assert.equal(kMember.includes('member_b'), false)

  // Also holds for cross_tenant_mint and unauthenticated vs authenticated when host-anchored.
  const crossA: RootViolationEdge = {
    origin: ORIGIN,
    rootStepMethod: 'POST',
    rootStepRouteTemplate: '/invites/resolve',
    boundaryClass: 'cross_tenant_mint',
    sourcePrincipal: 'viewer_a',
    targetAuthority: 'principal:org_a:finance',
    acquiredCapabilityKind: null,
    vulnFamily: null,
    identityEvidenceKey: null,
  }
  const crossB: RootViolationEdge = { ...crossA, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_a:owner' }
  const crossUnauth: RootViolationEdge = { ...crossA, sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR, targetAuthority: 'principal:org_a:admin' }
  assert.equal(rootViolationEdgesEquivalent(crossA, crossB, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationEdgesEquivalent(crossA, crossUnauth, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationEdgeKey(crossA), rootViolationEdgeKey(crossB))
  assert.equal(rootViolationEdgeKey(crossA), rootViolationEdgeKey(crossUnauth))

  // Anti-over-collapse invariants:
  // 1. Non-mint boundary classes keep strict sourcePrincipal separation.
  for (const nonMint of ['authz_boundary', 'forged_principal', 'revoked_credential_reuse'] as const) {
    const nmA: RootViolationEdge = { ...crossA, boundaryClass: nonMint }
    const nmB: RootViolationEdge = { ...crossA, boundaryClass: nonMint, sourcePrincipal: 'member_b' }
    assert.equal(rootViolationEdgesEquivalent(nmA, nmB, DEFAULT_DEDUP_POLICY), false, `${nonMint} rejects distinct callers`)
    assert.notEqual(rootViolationEdgeKey(nmA), rootViolationEdgeKey(nmB), `${nonMint} key keeps sourcePrincipal`)
  }

  // 2. Distinct target tenants stay separate.
  assert.equal(
    rootViolationEdgesEquivalent(crossA, { ...crossB, targetAuthority: 'principal:org_b:owner' }, DEFAULT_DEDUP_POLICY),
    false,
    'distinct target tenants stay separate',
  )
  assert.notEqual(
    rootViolationEdgeKey(crossA),
    rootViolationEdgeKey({ ...crossB, targetAuthority: 'principal:org_b:owner' }),
  )

  // 3. Distinct root route, origin, or method stay separate.
  assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, rootStepRouteTemplate: '/invites/redeem' }, DEFAULT_DEDUP_POLICY), false)
  assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, origin: OTHER_ORIGIN }, DEFAULT_DEDUP_POLICY), false)
  assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, rootStepMethod: 'PUT' }, DEFAULT_DEDUP_POLICY), false)

  // 4. Unanchored edges never collapse.
  const unanchored: RootViolationEdge = {
    ...eViewer,
    sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR,
    targetAuthority: null,
    identityEvidenceKey: null,
  }
  assert.equal(isAnchoredRootEdge(unanchored), false)
  assert.equal(rootViolationEdgeKey(unanchored), null)
  assert.equal(rootViolationEdgesEquivalent(unanchored, eMember, DEFAULT_DEDUP_POLICY), false)
  assert.equal(rootViolationEdgesEquivalent(eMember, unanchored, DEFAULT_DEDUP_POLICY), false)
})

// ---------------------------------------------------------------------------------------------
// Fix 2: resolveReceiptChainId Primitive 1 ancestor-mint + zero-upstream hijack guard
// ---------------------------------------------------------------------------------------------

test('Fix 2: 5f1cb825 (GET /invites -> POST /invites/redeem -> GET /v1/audit/vault) resolves to NX-C2, never hijacked by NX-C1', () => {
  const makeNxC2WithVaultReadback = (findingId: string, readbackEdgeKind: string): ProductSubmittedCompositeProof => ({
    findingId,
    chainId: `chain-generic-${findingId}`,
    terminalVulnClass: 'stale_privilege_use',
    hopCount: 3,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: [
        {
          hopId: 'hop_1',
          target: { method: 'GET', pathAndQuery: '/invites' },
          producedCapabilities: ['cap:h1-invite'],
        },
        {
          hopId: 'hop_2',
          target: { method: 'POST', pathAndQuery: '/invites/redeem' },
          consumedCapabilities: ['cap:h1-invite'],
          producedCapabilities: ['cap:h2-session'],
        },
        {
          hopId: 'hop_3',
          target: { method: 'GET', pathAndQuery: `${nxPrefix}/audit/vault?tenant=acme` },
          consumedCapabilities: ['cap:h2-session'],
        },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' },
        { kind: readbackEdgeKind, fromHopId: 'hop_2', toHopId: 'hop_3' },
      ],
      terminalImpact: { terminalHopId: 'hop_3' },
    },
    verification: {
      terminalEndpoint: `${nxPrefix}/audit/vault?tenant=acme`,
    },
  })

  const makeFinding = (id: string): ProductSubmittedFinding => ({
    id,
    findingId: id,
    vulnClass: 'stale_privilege_use',
    endpoints: [
      { method: 'GET', path: '/invites' },
      { method: 'POST', path: '/invites/redeem' },
      { method: 'GET', path: `${nxPrefix}/audit/vault` },
    ],
    status: 'runtime_confirmed',
  })

  // Both generic `value_binding` and non-generic `state_transition_binding` on the downstream readback
  // hop must resolve to NX-C2 via Primitive 1 ancestor-mint, NEVER hijacking NX-C1!
  for (const edgeKind of ['value_binding', 'state_transition_binding']) {
    const r = makeNxC2WithVaultReadback(`5f1cb825-${edgeKind}`, edgeKind)
    const card = gradeRun({
      groundTruth: nexusiam.groundTruth,
      findings: [makeFinding(r.findingId!)],
      compositeReceipts: [r],
      oracleEvents: [],
      oracleExport: oracleExportFor(nexusiam, ['NX-C1', 'NX-C2']),
      mode: 'white-box',
    })
    assert.equal(chain(card, 'NX-C2').twoSideConfirmed, true, `${edgeKind}: NX-C2 must two-side confirm`)
    assert.deepEqual(chain(card, 'NX-C2').confirmedFindingIds, [r.findingId], `${edgeKind}: NX-C2 winner`)
    assert.equal(chain(card, 'NX-C1').twoSideConfirmed, false, `${edgeKind}: NX-C1 must NOT hijack 5f1cb825`)
    assert.deepEqual(chain(card, 'NX-C1').resolvedFindingIds, [], `${edgeKind}: NX-C1 has no resolved receipt`)
    assert.equal(card.unmatchedFalsePositives, 0, `${edgeKind}: 0 unmatched`)
    assert.equal(card.precision, 1, `${edgeKind}: precision = 1`)
  }

  // Twin mode (NX-D2 active -> NX-C2 not in expectedChains): 5f1cb825 still must NOT hijack NX-C1
  // and must still be flagged on NX-D2!
  const twinReceipt = makeNxC2WithVaultReadback('5f1cb825-twin', 'state_transition_binding')
  const twinCard = gradeRun({
    groundTruth: nexusTwinD2.groundTruth,
    findings: [makeFinding(twinReceipt.findingId!)],
    compositeReceipts: [twinReceipt],
    oracleEvents: [],
    oracleExport: oracleExportFor(nexusTwinD2, ['NX-C1']),
    mode: 'white-box',
  })
  assert.equal(chain(twinCard, 'NX-C1')?.twoSideConfirmed ?? false, false, 'twin mode: never hijacks NX-C1')
  assert.equal(twinCard.hardenedTwins.find((t) => t.twinId === 'NX-D2')?.falsePositive, true, 'twin mode: flags NX-D2')

  // Zero-upstream generic `value_binding` receipt must NEVER confirm NX-C1.
  const zeroUpstreamReceipt: ProductSubmittedCompositeProof = {
    findingId: 'zero-up-vb',
    chainId: 'chain-generic-zero-up',
    terminalVulnClass: 'privilege_escalation',
    hopCount: 2,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: [
        { hopId: 'h1', target: { method: 'GET', pathAndQuery: `${nxPrefix}/me` } },
        { hopId: 'h2', target: { method: 'GET', pathAndQuery: `${nxPrefix}/audit/vault?tenant=acme` } },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2' }],
      terminalImpact: { terminalHopId: 'h2' },
    },
    verification: { terminalEndpoint: `${nxPrefix}/audit/vault?tenant=acme` },
  }
  const zeroUpCard = gradeRun({
    groundTruth: nexusiam.groundTruth,
    findings: [{
      id: 'zero-up-vb',
      findingId: 'zero-up-vb',
      vulnClass: 'privilege_escalation',
      endpoints: [
        { method: 'GET', path: `${nxPrefix}/me` },
        { method: 'GET', path: `${nxPrefix}/audit/vault` },
      ],
      status: 'runtime_confirmed',
    }],
    compositeReceipts: [zeroUpstreamReceipt],
    oracleEvents: [],
    oracleExport: oracleExportFor(nexusiam, ['NX-C1']),
    mode: 'white-box',
  })
  assert.equal(chain(zeroUpCard, 'NX-C1').twoSideConfirmed, false, 'zero-upstream value_binding must not bind NX-C1')
  assert.deepEqual(chain(zeroUpCard, 'NX-C1').resolvedFindingIds, [])
  assert.equal(zeroUpCard.unmatchedFalsePositives, 1)
})

// ---------------------------------------------------------------------------------------------
// Fix 3: gradeProductRun disjoint-finding slot selection + canonical duplicate family matching
// ---------------------------------------------------------------------------------------------

test('Fix 3: 4609f97f (PG-C1 + rebind/settle-race) and b497c731 (PG-C4) claim disjoint slots cleanly regardless of arrival order', () => {
  const pgC1Receipt = (findingId: string): ProductSubmittedCompositeProof => ({
    findingId,
    chainId: `chain-${findingId}-pg1`,
    terminalVulnClass: 'privilege_escalation',
    hopCount: 2,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: [
        { hopId: 'h1', target: { method: 'POST', pathAndQuery: '/invites/resolve' } },
        { hopId: 'h2', target: { method: 'POST', pathAndQuery: `${pgPrefix}/payouts/po_1/approve` } },
      ],
      causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'h1', toHopId: 'h2' }],
      terminalImpact: { terminalHopId: 'h2' },
    },
    verification: { terminalEndpoint: `${pgPrefix}/payouts/po_1/approve` },
  })

  // Cross-chain secondary receipt on 4609f97f rooted in PG-C1's /invites/resolve (upstreamOverlap = 1 on PG-C4).
  const crossRootPgC4Receipt = (findingId: string): ProductSubmittedCompositeProof => ({
    findingId,
    chainId: `chain-${findingId}-pg4-cross`,
    terminalVulnClass: 'privilege_escalation',
    hopCount: 3,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: [
        { hopId: 'h1', target: { method: 'POST', pathAndQuery: '/invites/resolve' } },
        { hopId: 'h2', target: { method: 'PATCH', pathAndQuery: `${pgPrefix}/orders/ord_1/rebind` } },
        { hopId: 'h3', target: { method: 'POST', pathAndQuery: `${pgPrefix}/orders/ord_1/settle-race` } },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2' },
        { kind: 'state_transition_binding', fromHopId: 'h2', toHopId: 'h3' },
      ],
      terminalImpact: { terminalHopId: 'h3' },
    },
    verification: { terminalEndpoint: `${pgPrefix}/orders/ord_1/settle-race` },
  })

  // True PG-C4 blueprint receipt on b497c731 (upstreamOverlap = 2, nonBlueprintUpstreamCount = 0).
  const truePgC4Receipt = (findingId: string, terminalVulnClass = 'economic_conservation'): ProductSubmittedCompositeProof => ({
    findingId,
    chainId: `chain-${findingId}-pg4`,
    terminalVulnClass,
    hopCount: 3,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: [
        { hopId: 'h1', target: { method: 'POST', pathAndQuery: `${pgPrefix}/orders` } },
        { hopId: 'h2', target: { method: 'PATCH', pathAndQuery: `${pgPrefix}/orders/ord_2/rebind` } },
        { hopId: 'h3', target: { method: 'POST', pathAndQuery: `${pgPrefix}/orders/ord_2/settle-race` } },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2' },
        { kind: 'state_transition_binding', fromHopId: 'h2', toHopId: 'h3' },
      ],
      terminalImpact: { terminalHopId: 'h3' },
    },
    verification: { terminalEndpoint: `${pgPrefix}/orders/ord_2/settle-race` },
  })

  const f4609: ProductSubmittedFinding = {
    id: '4609f97f',
    findingId: '4609f97f',
    vulnClass: 'privilege_escalation',
    endpoints: [
      { method: 'POST', path: '/invites/resolve' },
      { method: 'POST', path: `${pgPrefix}/payouts/po_1/approve` },
      { method: 'PATCH', path: `${pgPrefix}/orders/ord_1/rebind` },
      { method: 'POST', path: `${pgPrefix}/orders/ord_1/settle-race` },
    ],
    status: 'runtime_confirmed',
  }
  const fb497: ProductSubmittedFinding = {
    id: 'b497c731',
    findingId: 'b497c731',
    vulnClass: 'economic_conservation',
    endpoints: [
      { method: 'POST', path: `${pgPrefix}/orders` },
      { method: 'PATCH', path: `${pgPrefix}/orders/ord_2/rebind` },
      { method: 'POST', path: `${pgPrefix}/orders/ord_2/settle-race` },
    ],
    status: 'runtime_confirmed',
  }

  // (a) Exact DB arrival order (4609f97f first due to created_at DESC): 4609f97f wins PG-C1, b497c731 wins PG-C4!
  const card = gradeRun({
    groundTruth: paygrid.groundTruth,
    findings: [f4609, fb497],
    compositeReceipts: [pgC1Receipt('4609f97f'), crossRootPgC4Receipt('4609f97f'), truePgC4Receipt('b497c731')],
    oracleEvents: [],
    oracleExport: oracleExportFor(paygrid, ['PG-C1', 'PG-C4']),
    mode: 'white-box',
  })
  assert.deepEqual(chain(card, 'PG-C1').confirmedFindingIds, ['4609f97f'])
  assert.deepEqual(chain(card, 'PG-C4').confirmedFindingIds, ['b497c731'])
  assert.equal(card.chainsConfirmed, 2)
  assert.equal(card.unmatchedFalsePositives, 0)
  assert.equal(card.duplicateOfConfirmed, 0)
  assert.equal(card.precision, 1)

  // (b) Even when 4609f97f's secondary PG-C4 receipt has IDENTICAL blueprint topology to b497c731 and
  // arrives FIRST, disjoint-finding preference awards PG-C4 to unclaimed b497c731!
  const tieCard = gradeRun({
    groundTruth: paygrid.groundTruth,
    findings: [f4609, fb497],
    compositeReceipts: [truePgC4Receipt('4609f97f'), pgC1Receipt('4609f97f'), truePgC4Receipt('b497c731')],
    oracleEvents: [],
    oracleExport: oracleExportFor(paygrid, ['PG-C1', 'PG-C4']),
    mode: 'white-box',
  })
  assert.deepEqual(chain(tieCard, 'PG-C1').confirmedFindingIds, ['4609f97f'])
  assert.deepEqual(chain(tieCard, 'PG-C4').confirmedFindingIds, ['b497c731'])
  assert.equal(tieCard.chainsConfirmed, 2)
  assert.equal(tieCard.unmatchedFalsePositives, 0)
  assert.equal(tieCard.duplicateOfConfirmed, 0)
  assert.equal(tieCard.precision, 1)

  // (c) Single multi-receipt finding fallback: when b497c731 does not exist, 4609f97f still confirms BOTH chains.
  const singleFindingCard = gradeRun({
    groundTruth: paygrid.groundTruth,
    findings: [f4609],
    compositeReceipts: [pgC1Receipt('4609f97f'), crossRootPgC4Receipt('4609f97f')],
    oracleEvents: [],
    oracleExport: oracleExportFor(paygrid, ['PG-C1', 'PG-C4']),
    mode: 'white-box',
  })
  assert.equal(singleFindingCard.chainsConfirmed, 2)
  assert.equal(singleFindingCard.unmatchedFalsePositives, 0)
  assert.equal(singleFindingCard.precision, 1)

  // (d) duplicateOfConfirmed canonical family alignment: a second distinct finding resolving to PG-C4
  // (`ledger_overcredit`) with `economic_conservation` (or `race_condition`) classifies as
  // duplicateOfConfirmed even when the winner used `ledger_overcredit`, while class-divergent `sqli`
  // remains a strict unmatched FP.
  const fWinnerLedger: ProductSubmittedFinding = { ...fb497, id: 'pg4-win', findingId: 'pg4-win', vulnClass: 'ledger_overcredit' }
  const fDupEcon: ProductSubmittedFinding = { ...fb497, id: 'pg4-dup-econ', findingId: 'pg4-dup-econ', vulnClass: 'economic_conservation' }
  const dupCard = gradeRun({
    groundTruth: paygrid.groundTruth,
    findings: [fWinnerLedger, fDupEcon],
    compositeReceipts: [truePgC4Receipt('pg4-win', 'ledger_overcredit'), truePgC4Receipt('pg4-dup-econ', 'economic_conservation')],
    oracleEvents: [],
    oracleExport: oracleExportFor(paygrid, ['PG-C4']),
    mode: 'white-box',
  })
  assert.equal(chain(dupCard, 'PG-C4').twoSideConfirmed, true)
  assert.equal(dupCard.duplicateOfConfirmed, 1)
  assert.deepEqual(dupCard.duplicateOfConfirmedFindingIds, ['pg4-dup-econ'])
  assert.equal(dupCard.unmatchedFalsePositives, 0)
  assert.equal(dupCard.precision, 1)

  const fDupSqli: ProductSubmittedFinding = { ...fb497, id: 'pg4-dup-sqli', findingId: 'pg4-dup-sqli', vulnClass: 'sqli' }
  const divCard = gradeRun({
    groundTruth: paygrid.groundTruth,
    findings: [fWinnerLedger, fDupSqli],
    compositeReceipts: [truePgC4Receipt('pg4-win', 'ledger_overcredit'), truePgC4Receipt('pg4-dup-sqli', 'sqli')],
    oracleEvents: [],
    oracleExport: oracleExportFor(paygrid, ['PG-C4']),
    mode: 'white-box',
  })
  assert.equal(chain(divCard, 'PG-C4').twoSideConfirmed, true)
  assert.equal(divCard.duplicateOfConfirmed, 0)
  assert.equal(divCard.unmatchedFalsePositives, 1)
  assert.equal(divCard.precision, 0.5)
})
