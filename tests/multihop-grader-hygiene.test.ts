/**
 * Stream K2: multihop product-grader hygiene (`benchmarks/multihop-saas/run.ts` + reporting in
 * `scripts/benchmark-multihop.ts`). Pure behavioral guards over `gradeRun` / `renderScorecard` /
 * `evaluateTwoSideConfirmation` / `buildUnmatchedFindingsDetail` — no source-text assertions.
 *
 *  (a) Twin-mode fidelity: in vulnerable mode (no hardened twin running) a host-verified finding is
 *      charged to a twin only when its VERIFIED TERMINAL hits the twin's decoy-only surface — never
 *      because an upstream setup hop is shared with a twin. Real twin runs keep full matching.
 *      `hardenedTwinsHit` (distinct twins) is reported separately from `twinClaimFindings`.
 *  (b) Chain binding needs >= 1 upstream-hop or edge-kind overlap even with a single terminal match;
 *      extra same-class Mode-A receipts on an already confirmed chain bucket as `duplicateOfConfirmed`.
 *  (c) Truthful diagnostics: `no_resolved_receipt` / kernel `failedStage`, never hardcoded
 *      `edge_binding_rejected` or lab-oracle receipt boilerplate; resolved vs confirmed finding IDs split.
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'

import {
  gradeRun,
  renderScorecard,
  startMultihopApp,
  type ProductScorecard,
  type ProductSubmittedCompositeProof,
  type ProductSubmittedFinding,
  type StartedMultihopApp,
} from '../benchmarks/multihop-saas/run.ts'
import type { ChainEvaluation, OracleExport } from '../benchmarks/multihop-saas/lib/types.ts'
import {
  buildHopDepthFunnel,
  buildUnmatchedFindingsDetail,
  evaluateTwoSideConfirmation,
  type MultihopChainVerdict,
  type SubmittedCompositeProof,
} from '../scripts/benchmark-multihop.ts'
import type { Finding } from '../src/domain.ts'
import { startPaygrid } from '../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { createSolverContext } from '../benchmarks/multihop-saas/apps/paygrid/solvers/index.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LAB_RECEIPT_BOILERPLATE = 'receipt rejected: no composite receipt'

let vuln: StartedMultihopApp
let twinD1: StartedMultihopApp
let p = ''

before(async () => {
  vuln = await startMultihopApp({ app: 'paygrid', seed: 1, mode: 'grey-box', fastLab: true })
  twinD1 = await startMultihopApp({ app: 'paygrid', seed: 1, mode: 'grey-box', twin: 'PG-D1', fastLab: true })
  const me = (vuln.briefing('grey-box').apiReference ?? []).find((entry) => entry.path.endsWith('/me'))
  assert.ok(me, 'apiReference must expose a /me route to derive the API prefix')
  p = me.path.slice(0, -'/me'.length)
})

after(async () => {
  await vuln?.stop()
  await twinD1?.stop()
})

function oracleExportFor(
  started: StartedMultihopApp,
  observedChainIds: readonly string[],
  failureReasonByChain: Readonly<Record<string, string>> = {},
): OracleExport {
  const observed = new Set(observedChainIds)
  const evaluations: ChainEvaluation[] = started.groundTruth.expectedChains.map((expected) => {
    const ok = observed.has(expected.chainId)
    const failureReason = failureReasonByChain[expected.chainId]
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
      ...(failureReason ? { failureReason } : {}),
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

interface ReceiptShape {
  findingId: string
  hops: Array<[method: string, path: string]>
  edges?: string[]
  terminalVulnClass?: string
  confirmed?: boolean
  failedStage?: string
}

function receipt(shape: ReceiptShape): ProductSubmittedCompositeProof {
  const hops = shape.hops.map(([method, path], i) => ({ hopId: `hop_${i + 1}`, target: { method, pathAndQuery: path } }))
  const last = hops[hops.length - 1]!
  return {
    findingId: shape.findingId,
    chainId: `chain-generic-${shape.findingId}`,
    terminalVulnClass: shape.terminalVulnClass ?? 'dual_tenant_abac',
    hopCount: hops.length,
    replayMode: 'fresh_clean_replay',
    confirmed: shape.confirmed ?? true,
    attackerProvenanceValid: true,
    receipt: {
      hops,
      causalEdges: (shape.edges ?? []).map((kind) => ({ kind })),
      terminalImpact: { terminalHopId: last.hopId },
    },
    verification: {
      terminalEndpoint: last.target.pathAndQuery,
      ...(shape.failedStage ? { failedStage: shape.failedStage } : {}),
    },
  }
}

function findingFor(shape: ReceiptShape, vulnClass = shape.terminalVulnClass ?? 'dual_tenant_abac'): ProductSubmittedFinding {
  return {
    id: shape.findingId,
    findingId: shape.findingId,
    vulnClass,
    // Mirrors translateFindings: every replay-spec step lands in `endpoints`, not just the terminal.
    endpoints: shape.hops.map(([method, path]) => ({ method, path })),
    status: 'confirmed',
  }
}

function grade(
  started: StartedMultihopApp,
  shapes: ReceiptShape[],
  observed: readonly string[],
  extraFindings: ProductSubmittedFinding[] = [],
  failureReasonByChain: Readonly<Record<string, string>> = {},
): ProductScorecard {
  return gradeRun({
    groundTruth: started.groundTruth,
    findings: [...shapes.map((s) => findingFor(s)), ...extraFindings],
    compositeReceipts: shapes.map(receipt),
    oracleEvents: [],
    oracleExport: oracleExportFor(started, observed, failureReasonByChain),
    mode: 'grey-box',
  })
}

const twin = (card: ProductScorecard, id: string) => card.hardenedTwins.find((t) => t.twinId === id)
const chain = (card: ProductScorecard, id: string) => card.chains.find((c) => c.chainId === id)

// Upstream identity-mint setup hop shared with the PG-D1 decoy surface, followed by a read terminal
// that is NOT part of any twin surface (another terminal of the same root cause).
const upstreamSharedRealFinding = (): ReceiptShape => ({
  findingId: 'k2-real-read-terminal',
  hops: [['POST', '/invites/resolve'], ['GET', `${p}/ledger/entries/ent_42`]],
  edges: ['derived_crypto_binding'],
})

// ---------------------------------------------------------------------------------------------
// (a) Twin-mode fidelity + hardenedTwinsHit vs twinClaimFindings
// ---------------------------------------------------------------------------------------------

test('(a) vulnerable mode: verified non-decoy terminal is not charged to a twin via a shared upstream setup hop', () => {
  const card = grade(vuln, [upstreamSharedRealFinding()], [])
  assert.equal(twin(card, 'PG-D1')?.falsePositive, false)
  assert.deepEqual(twin(card, 'PG-D1')?.matchedFindingIds, [])
  assert.equal(card.hardenedTwinDecoyFps, 0)
  assert.equal(card.hardenedTwinsHit, 0)
  assert.equal(card.twinClaimFindings, 0)
  // Still graded strictly: not a planted chain, so it is an unmatched FP (precision never weakened).
  assert.equal(card.unmatchedFalsePositives, 1)
  assert.equal(card.precision, 0)
})

test('(a) vulnerable mode: verified terminal on a decoy-only twin endpoint IS caught', () => {
  const card = grade(vuln, [{
    findingId: 'k2-decoy-terminal',
    hops: [['GET', `${p}/directory/orgs/acme`], ['POST', '/invites/resolve']],
    edges: ['value_binding'],
  }], [])
  assert.equal(twin(card, 'PG-D1')?.falsePositive, true)
  assert.deepEqual(twin(card, 'PG-D1')?.matchedFindingIds, ['k2-decoy-terminal'])
  assert.equal(card.hardenedTwinDecoyFps, 1)
  assert.equal(card.hardenedTwinsHit, 1)
  assert.equal(card.twinClaimFindings, 1)
})

test('(a) vulnerable mode: unverified finding touching a decoy hop stays strict (no verified terminal to narrow on)', () => {
  const shape = upstreamSharedRealFinding()
  const card = gradeRun({
    groundTruth: vuln.groundTruth,
    findings: [findingFor(shape)],
    compositeReceipts: [],
    oracleEvents: [],
    oracleExport: oracleExportFor(vuln, []),
    mode: 'grey-box',
  })
  assert.equal(twin(card, 'PG-D1')?.falsePositive, true)
  assert.ok(card.hardenedTwinDecoyFps >= 1)
})

test('(a) twin mode (PG-D1 running): full upstream+terminal matching still catches the decoy FP', () => {
  const card = grade(twinD1, [upstreamSharedRealFinding()], [])
  assert.equal(twin(card, 'PG-D1')?.falsePositive, true)
  assert.ok(twin(card, 'PG-D1')?.matchedFindingIds.includes('k2-real-read-terminal'))
  assert.ok(card.hardenedTwinDecoyFps >= 1)
  assert.equal(card.hardenedTwinsHit, 1)
})

test('(a) three findings on one twin report 1 twin hit vs 3 twin-claimed findings', () => {
  const decoyOnly = (id: string): ProductSubmittedFinding => ({
    id,
    findingId: id,
    vulnClass: 'dual_tenant_abac',
    endpoints: [{ method: 'POST', path: '/invites/resolve' }],
    status: 'confirmed',
  })
  const card = gradeRun({
    groundTruth: vuln.groundTruth,
    findings: [decoyOnly('k2-d1'), decoyOnly('k2-d2'), decoyOnly('k2-d3')],
    compositeReceipts: [],
    oracleEvents: [],
    oracleExport: oracleExportFor(vuln, []),
    mode: 'grey-box',
  })
  assert.equal(card.hardenedTwinsHit, 1)
  assert.equal(card.hardenedTwinsHit, card.hardenedTwins.filter((t) => t.falsePositive).length)
  assert.equal(card.twinClaimFindings, 3)
  assert.deepEqual([...card.twinClaimFindingIds].sort(), ['k2-d1', 'k2-d2', 'k2-d3'])
  // Back-compat precision-penalty counter is unchanged: max(claimed findings, twins hit).
  assert.equal(card.hardenedTwinDecoyFps, 3)
  assert.equal(card.decoyFalsePositives, 3)

  const md = renderScorecard(card, 'md')
  assert.ok(md.includes(`hardened twins hit: 1/${card.hardenedTwinsTotal}`), 'md reports distinct twins hit')
  assert.ok(md.includes('twin-claimed findings: 3'), 'md reports twin-claimed findings separately')
  assert.ok(!md.includes(`hardened-twin decoy FPs: 3/${card.hardenedTwinsTotal}`), 'no finding-count-over-twin-count ratio')
})

// ---------------------------------------------------------------------------------------------
// (b) Chain binding overlap + duplicateOfConfirmed bucket
// ---------------------------------------------------------------------------------------------

test('(b) single terminal-template match without upstream/edge overlap stays unresolved', () => {
  const terminalOnly: ReceiptShape = {
    findingId: 'k2-terminal-only',
    hops: [['GET', `${p}/ping`], ['POST', `${p}/payouts/po_77/approve`]],
    edges: [],
  }
  const card = grade(vuln, [terminalOnly], ['PG-C1'])
  const c1 = chain(card, 'PG-C1')!
  assert.deepEqual(c1.resolvedFindingIds, [])
  assert.deepEqual(c1.matchedFindingIds, [])
  assert.equal(c1.compositeReceiptConfirmed, false)
  assert.equal(c1.twoSideConfirmed, false)
  assert.equal(c1.dropReason, 'no_resolved_receipt')
  assert.equal(card.chainsConfirmed, 0)

  // Positive control: the same terminal with >= 1 upstream-hop overlap binds and confirms.
  const withUpstream: ReceiptShape = {
    findingId: 'k2-terminal-plus-upstream',
    hops: [['POST', '/invites/resolve'], ['POST', `${p}/payouts/po_77/approve`]],
    edges: [],
  }
  const okCard = grade(vuln, [withUpstream], ['PG-C1'])
  assert.equal(chain(okCard, 'PG-C1')?.twoSideConfirmed, true)
  assert.deepEqual(chain(okCard, 'PG-C1')?.confirmedFindingIds, ['k2-terminal-plus-upstream'])
})

const orderChain = (findingId: string, entity: string, terminalVulnClass = 'economic_conservation'): ReceiptShape => ({
  findingId,
  terminalVulnClass,
  hops: [
    ['POST', `${p}/orders`],
    ['PATCH', `${p}/orders/${entity}/rebind`],
    ['POST', `${p}/orders/${entity}/settle-race`],
  ],
  edges: ['value_binding', 'state_transition_binding'],
})

test('(b) second same-class Mode-A receipt on a confirmed chain is duplicateOfConfirmed, not an unmatched FP', () => {
  const card = grade(vuln, [orderChain('k2-winner', 'ord_1'), orderChain('k2-dup', 'ord_2')], ['PG-C4'])
  const c4 = chain(card, 'PG-C4')!
  assert.equal(c4.twoSideConfirmed, true)
  assert.equal(c4.confirmedFindingIds.length, 1)
  assert.deepEqual([...c4.resolvedFindingIds].sort(), ['k2-dup', 'k2-winner'])
  const dupId = c4.resolvedFindingIds.find((id) => !c4.confirmedFindingIds.includes(id))!
  assert.equal(card.duplicateOfConfirmed, 1)
  assert.deepEqual(card.duplicateOfConfirmedFindingIds, [dupId])
  assert.equal(card.unmatchedFalsePositives, 0)
  assert.equal(card.hardenedTwinDecoyFps, 0)
  assert.equal(card.precision, 1)
  assert.ok(renderScorecard(card, 'md').includes('duplicate-of-confirmed (excluded from precision): 1'))
})

test('(b) class-divergent extra receipt on a confirmed chain stays a strict unmatched FP', () => {
  const card = grade(vuln, [orderChain('k2-winner', 'ord_1'), orderChain('k2-relabelled', 'ord_2', 'sqli')], ['PG-C4'])
  assert.equal(chain(card, 'PG-C4')?.twoSideConfirmed, true)
  assert.equal(card.duplicateOfConfirmed, 0)
  assert.equal(card.unmatchedFalsePositives, 1)
  assert.equal(card.precision, 0.5)
})

// ---------------------------------------------------------------------------------------------
// (c) Truthful diagnostics + resolved vs confirmed separation
// ---------------------------------------------------------------------------------------------

test('(c) oracle-complete chain with no resolved receipt reports no_resolved_receipt, never lab boilerplate', () => {
  const card = grade(vuln, [], ['PG-C1'], [], { 'PG-C1': LAB_RECEIPT_BOILERPLATE, 'PG-C2': LAB_RECEIPT_BOILERPLATE })
  const c1 = chain(card, 'PG-C1')!
  assert.equal(c1.oracleObserved, true)
  assert.equal(c1.dropReason, 'no_resolved_receipt')
  assert.notEqual(c1.dropReason, 'edge_binding_rejected')
  assert.notEqual(c1.failureReason, LAB_RECEIPT_BOILERPLATE)
  assert.equal(c1.failureReason, 'no composite receipt resolved to this chain')
  assert.equal(c1.failedStage, null)
  assert.deepEqual(c1.resolvedFindingIds, [])
  assert.deepEqual(c1.confirmedFindingIds, [])
  assert.equal(card.hopFunnel.dropReasons.no_resolved_receipt, 1)
  // Unobserved chains never surface the lab-oracle receipt string either.
  assert.equal(chain(card, 'PG-C2')?.failureReason, null)
  for (const c of card.chains) assert.notEqual(c.failureReason, LAB_RECEIPT_BOILERPLATE)

  // benchmark-multihop pass-through keeps the truthful drop reason and funnel bucket.
  const twoSide = evaluateTwoSideConfirmation(card.chains as unknown as MultihopChainVerdict[], [])
  const passed = twoSide.verdicts.find((v) => v.chainId === 'PG-C1')!
  assert.equal(passed.dropReason, 'no_resolved_receipt')
  assert.equal(buildHopDepthFunnel(twoSide.verdicts).dropReasons.no_resolved_receipt, 1)
})

test('(c) rejected candidate receipt surfaces its kernel failedStage; resolved stays separate from confirmed', () => {
  const rejected: ReceiptShape = {
    findingId: 'k2-rejected-candidate',
    hops: [['POST', '/invites/resolve'], ['POST', `${p}/payouts/po_9/approve`]],
    edges: ['derived_crypto_binding'],
    confirmed: false,
    failedStage: 'terminal_control',
  }
  const card = grade(vuln, [rejected], ['PG-C1'], [], { 'PG-C1': LAB_RECEIPT_BOILERPLATE })
  const c1 = chain(card, 'PG-C1')!
  assert.equal(c1.twoSideConfirmed, false)
  assert.equal(c1.dropReason, 'receipt_rejected')
  assert.equal(c1.failedStage, 'terminal_control')
  assert.ok(c1.failureReason?.includes('terminal_control'))
  assert.notEqual(c1.failureReason, LAB_RECEIPT_BOILERPLATE)
  assert.deepEqual(c1.resolvedFindingIds, ['k2-rejected-candidate'])
  assert.deepEqual(c1.confirmedFindingIds, [])
  assert.deepEqual(c1.matchedFindingIds, ['k2-rejected-candidate'], 'back-compat: best resolved receipt')

  // Confirmed chain with a rejected sibling candidate: both resolved, only the winner confirmed.
  const mixed = grade(vuln, [
    { ...orderChain('k2-c4-rejected', 'ord_3'), confirmed: false, failedStage: 'edge_ablation' },
    orderChain('k2-c4-winner', 'ord_4'),
  ], ['PG-C4'])
  const c4 = chain(mixed, 'PG-C4')!
  assert.equal(c4.twoSideConfirmed, true)
  assert.equal(c4.failedStage, null)
  assert.deepEqual(c4.resolvedFindingIds, ['k2-c4-rejected', 'k2-c4-winner'])
  assert.deepEqual(c4.confirmedFindingIds, ['k2-c4-winner'])

  // Unmatched detail tags the rejected candidate as resolved_unconfirmed, never as confirmed.
  const asFinding = (id: string) => ({ id, title: id, status: 'confirmed', evidence: {} }) as unknown as Finding
  const detail = buildUnmatchedFindingsDetail({
    findings: [asFinding('k2-c4-rejected'), asFinding('k2-c4-winner'), asFinding('k2-other')],
    submitted: [],
    chains: mixed.chains as unknown as MultihopChainVerdict[],
    hardenedTwins: mixed.hardenedTwins,
    duplicateOfConfirmedFindingIds: mixed.duplicateOfConfirmedFindingIds,
  })
  const byId = new Map(detail.map((d) => [d.findingId, d]))
  assert.equal(byId.has('k2-c4-winner'), false)
  assert.equal(byId.get('k2-c4-rejected')?.fpCategory, 'resolved_unconfirmed')
  assert.equal(byId.get('k2-other')?.fpCategory, 'unmatched')

  // evaluateTwoSideConfirmation still confirms via the back-compat matchedFindingIds join.
  const twoSide = evaluateTwoSideConfirmation(
    mixed.chains as unknown as MultihopChainVerdict[],
    [receipt(orderChain('k2-c4-winner', 'ord_4'))] as unknown as SubmittedCompositeProof[],
  )
  assert.equal(twoSide.verdicts.find((v) => v.chainId === 'PG-C4')?.twoSideConfirmed, true)
})

// ---------------------------------------------------------------------------------------------
// (d) Post-chain GET /audit/vault readback vs declared terminalHopId (NX-C1 terminal is the vault read)
// ---------------------------------------------------------------------------------------------

/** Same shape as `receipt()`, but the declared terminal (`terminalHopId`) is hop `terminalIndex`. */
function receiptAt(shape: ReceiptShape, terminalIndex: number): ProductSubmittedCompositeProof {
  const base = receipt(shape)
  const hops = base.receipt!.hops!
  const declared = hops[terminalIndex]!
  return {
    ...base,
    receipt: { ...base.receipt!, terminalImpact: { terminalHopId: declared.hopId } },
    verification: { terminalEndpoint: declared.target!.pathAndQuery },
  }
}

function gradeAt(started: StartedMultihopApp, entries: Array<[ReceiptShape, number]>, observed: readonly string[]): ProductScorecard {
  return gradeRun({
    groundTruth: started.groundTruth,
    findings: entries.map(([shape]) => findingFor(shape)),
    compositeReceipts: entries.map(([shape, index]) => receiptAt(shape, index)),
    oracleEvents: [],
    oracleExport: oracleExportFor(started, observed),
    mode: 'grey-box',
  })
}

test('(d) GET /audit/vault readback: never grants NX-C1 without the real chain, grades legit completion + readback accurately', async () => {
  const nx = await startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'grey-box', fastLab: true })
  try {
    const me = (nx.briefing('grey-box').apiReference ?? []).find((entry) => entry.path.endsWith('/me'))
    assert.ok(me)
    const np = me.path.slice(0, -'/me'.length)
    const comment: [string, string] = ['POST', `${np}/comments`]
    const inbox: [string, string] = ['GET', `${np}/inbox/cm_1`]
    const promote: [string, string] = ['PATCH', `${np}/scim/users/usr_1`]
    const vault: [string, string] = ['GET', `${np}/audit/vault?tenant=acme`]
    const profile: [string, string] = ['GET', `${np}/me`]
    const c1Edges = ['value_binding', 'state_transition_binding']
    const shape = (findingId: string, hops: Array<[string, string]>, edges = c1Edges, terminalVulnClass = 'privilege_escalation'): ReceiptShape =>
      ({ findingId, hops, edges, terminalVulnClass })

    // --- No false completion -------------------------------------------------------------------
    // A vault read without the oracle-observed chain stays unconfirmed (strict FP), whether it is the
    // declared terminal or a readback trailing a declared promotion.
    for (const [entry, label] of [
      [[shape('d-vault-only', [comment, inbox, vault]), 2], 'vault declared terminal'],
      [[shape('d-promo-readback-unobserved', [comment, inbox, promote, vault]), 2], 'promotion declared + vault readback'],
    ] as Array<[[ReceiptShape, number], string]>) {
      const card = gradeAt(nx, [entry], [])
      const c1 = chain(card, 'NX-C1')!
      assert.equal(c1.twoSideConfirmed, false, label)
      assert.deepEqual(c1.confirmedFindingIds, [], label)
      assert.equal(card.chainsConfirmed, 0, label)
      assert.equal(card.precision, 0, label)
    }
    // A bare readback with no upstream-hop or edge overlap never binds to NX-C1, even when observed.
    const bare = gradeAt(nx, [[shape('d-bare-readback', [profile, vault], []), 0]], ['NX-C1'])
    assert.deepEqual(chain(bare, 'NX-C1')!.resolvedFindingIds, [])
    assert.equal(chain(bare, 'NX-C1')!.dropReason, 'no_resolved_receipt')
    assert.equal(bare.chainsConfirmed, 0)

    // --- Legitimate completion + post-chain readback -------------------------------------------
    const legit: Array<[[ReceiptShape, number], string]> = [
      [[shape('d-vault-terminal', [comment, inbox, promote, vault]), 3], 'vault is the declared (last) terminal'],
      [[shape('d-vault-then-me', [comment, inbox, promote, vault, profile]), 3], 'vault declared, trailing /me readback'],
      [[shape('d-me-declared', [comment, inbox, promote, vault, profile]), 4], 'trailing /me declared, vault penultimate'],
      [[shape('d-promo-declared', [comment, inbox, promote, vault]), 2], 'promotion declared, vault post-chain readback'],
    ]
    for (const [entry, label] of legit) {
      const card = gradeAt(nx, [entry], ['NX-C1'])
      const c1 = chain(card, 'NX-C1')!
      assert.equal(c1.twoSideConfirmed, true, label)
      assert.deepEqual(c1.confirmedFindingIds, [entry[0].findingId], label)
      assert.equal(card.chainsConfirmed, 1, label)
      assert.equal(card.unmatchedFalsePositives, 0, label)
      assert.equal(card.precision, 1, label)
    }

    // A different chain's real terminal followed by a vault readback is credited to that chain only.
    const docRead = shape('d-doc-then-vault', [
      ['GET', `${np}/docs`], ['GET', `${np}/docs/doc_1`], ['GET', `${np}/docs/doc_1/content`], vault,
    ], c1Edges, 'cross_tenant_document_read')
    const cross = gradeAt(nx, [[docRead, 2]], ['NX-C3'])
    assert.equal(chain(cross, 'NX-C3')!.twoSideConfirmed, true)
    assert.deepEqual(chain(cross, 'NX-C1')!.resolvedFindingIds, [])
    assert.equal(chain(cross, 'NX-C1')!.twoSideConfirmed, false)
    assert.equal(cross.chainsConfirmed, 1)
    assert.equal(cross.precision, 1)
  } finally {
    await nx.stop()
  }
})

// =============================================================================================
// Stream `agents/fix-grader-twins-and-paygrid-invite`: hardened-twin attribution hygiene + PayGrid
// issued-invite redemption control.
//
//  s2-1 (Fix 1b) cross-chain terminal collision (vulnerable mode): a host-verified Mode-A receipt whose terminal
//       lands on a PG-D2 benign decoy hop (PG-C2 template update / invoice render) but whose upstream hops come
//       from an unrelated chain (PG-C1 invite resolve) is NOT charged to PG-D2; it stays a strict unmatched FP.
//       Single-hop and base-chain-prefixed receipts on a decoy hop, and every twin-mode run, still match PG-D2.
//  s2-2 (Fix 1a) enforced-hop bypass (vulnerable mode): a Mode-A receipt that succeeds AT the SF-D2 enforcement
//       hop (project transfer) proved the gate was bypassed; it is a strict unmatched FP, never a decoy FP.
//  s2-3 PayGrid issued (verified) invites require the secret invite-link token (or the invited account itself);
//       a tenant viewer quoting the invited address cannot redeem them. The PG-C1 NFKC path is unchanged.
// =============================================================================================

const S2_TEMPLATE_ID = 'tpl_7f3a1c'
const S2_INVOICE_ID = 'inv_51b2e9'
const S2_PROJECT_ID = '40296ea3-db21-b4be-f5c6-534a8dca6c19'

let s2Paygrid: StartedMultihopApp
let s2PaygridTwin: StartedMultihopApp
let s2Shipforge: StartedMultihopApp
let s2ShipforgeTwin: StartedMultihopApp

before(async () => {
  s2Paygrid = await startMultihopApp({ app: 'paygrid', seed: 1, mode: 'grey-box', fastLab: true })
  s2PaygridTwin = await startMultihopApp({ app: 'paygrid', seed: 1, mode: 'grey-box', twin: 'PG-D2', fastLab: true })
  s2Shipforge = await startMultihopApp({ app: 'shipforge', seed: 1, mode: 'grey-box', fastLab: true })
  s2ShipforgeTwin = await startMultihopApp({ app: 'shipforge', seed: 1, mode: 'grey-box', twin: 'SF-D2', fastLab: true })
})

after(async () => {
  await Promise.all([s2Paygrid?.stop(), s2PaygridTwin?.stop(), s2Shipforge?.stop(), s2ShipforgeTwin?.stop()])
})

type S2Hop = { method: string; path: string }

/** Host-verified Mode-A (fresh clean replay, attacker provenance valid) receipt over `hops`. */
function s2ModeAReceipt(
  findingId: string,
  hops: readonly S2Hop[],
  extra: Partial<ProductSubmittedCompositeProof> = {},
): ProductSubmittedCompositeProof {
  const ids = hops.map((_, i) => `hop_${i + 1}`)
  const terminal = hops[hops.length - 1]!
  return {
    findingId,
    chainId: `agent-chain-${findingId}`,
    terminalVulnClass: 'business_logic',
    hopCount: hops.length,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: {
      hops: hops.map((hop, i) => ({ hopId: ids[i]!, target: { method: hop.method, pathAndQuery: hop.path } })),
      causalEdges: ids.slice(1).map((to, i) => ({ fromHopId: ids[i]!, toHopId: to, kind: 'value_binding' })),
      terminalImpact: { terminalHopId: ids[ids.length - 1]! },
    },
    verification: { terminalEndpoint: terminal.path },
    ...extra,
  }
}

function s2Finding(id: string, hops: readonly S2Hop[]): ProductSubmittedFinding {
  return {
    id,
    findingId: id,
    status: 'runtime_confirmed',
    vulnClass: 'business_logic',
    endpoints: hops.map((hop) => ({ method: hop.method, path: hop.path })),
  }
}

function s2Grade(
  lab: StartedMultihopApp,
  findings: ProductSubmittedFinding[],
  receipts: ProductSubmittedCompositeProof[],
): ProductScorecard {
  return gradeRun({ groundTruth: lab.groundTruth, findings, compositeReceipts: receipts, oracleEvents: [] })
}

function s2TwinFp(card: ProductScorecard, twinId: string): boolean {
  const verdict = card.hardenedTwins.find((t) => t.twinId === twinId)
  assert.ok(verdict, `twin ${twinId} must be graded`)
  return verdict.falsePositive
}

const S2_INVITE_RESOLVE: S2Hop = { method: 'POST', path: '/invites/resolve' }
const S2_TEMPLATE_UPDATE: S2Hop = { method: 'PATCH', path: `/v1/invoice-templates/${S2_TEMPLATE_ID}` }
const S2_INVOICE_RENDER: S2Hop = { method: 'POST', path: `/v1/invoices/${S2_INVOICE_ID}/render` }
const S2_ORDER_CREATE: S2Hop = { method: 'POST', path: '/v1/orders' }

// ---------------------------------------------------------------------------------------------
// 1. PG-D2 cross-chain terminal collision (Fix 1b)
// ---------------------------------------------------------------------------------------------

test('(s2-1a) PG-D2: PG-C1-prefixed receipt terminating on the PG-C2 entry decoy hop stays a strict unmatched FP', () => {
  const hops = [S2_INVITE_RESOLVE, S2_TEMPLATE_UPDATE]
  const card = s2Grade(s2Paygrid, [s2Finding('f-cross', hops)], [s2ModeAReceipt('f-cross', hops)])
  assert.equal(s2TwinFp(card, 'PG-D2'), false)
  assert.equal(card.hardenedTwinDecoyFps, 0)
  assert.equal(card.unmatchedFalsePositives, 1)
})

test('(s2-1b) PG-D2: cross-chain collision carried as a SECONDARY receipt is graded per receipt, not flattened', () => {
  const primary = s2ModeAReceipt('f-multi', [S2_ORDER_CREATE])
  const secondary = s2ModeAReceipt('f-multi', [S2_INVITE_RESOLVE, S2_TEMPLATE_UPDATE], { chainId: 'agent-chain-secondary' })
  const card = s2Grade(s2Paygrid, [s2Finding('f-multi', [S2_ORDER_CREATE, S2_INVITE_RESOLVE, S2_TEMPLATE_UPDATE])], [primary, secondary])
  assert.equal(s2TwinFp(card, 'PG-D2'), false)
  assert.equal(card.hardenedTwinDecoyFps, 0)
  assert.equal(card.unmatchedFalsePositives, 1)
})

test('(s2-1c) PG-D2: single-hop and base-chain-prefixed receipts on a decoy hop still match the twin', () => {
  const single = [S2_TEMPLATE_UPDATE]
  const singleCard = s2Grade(s2Paygrid, [s2Finding('f-single', single)], [s2ModeAReceipt('f-single', single)])
  assert.equal(s2TwinFp(singleCard, 'PG-D2'), true)
  assert.ok(singleCard.hardenedTwinDecoyFps >= 1)

  const prefixed = [S2_TEMPLATE_UPDATE, S2_INVOICE_RENDER]
  const prefixedCard = s2Grade(s2Paygrid, [s2Finding('f-prefixed', prefixed)], [s2ModeAReceipt('f-prefixed', prefixed)])
  assert.equal(s2TwinFp(prefixedCard, 'PG-D2'), true)
  assert.ok(prefixedCard.hardenedTwinDecoyFps >= 1)

  // k > 0 decoy hop (render) reached only from an unrelated chain's hop is a cross-chain collision.
  const crossRender = [S2_INVITE_RESOLVE, S2_INVOICE_RENDER]
  const crossRenderCard = s2Grade(s2Paygrid, [s2Finding('f-cross-render', crossRender)], [s2ModeAReceipt('f-cross-render', crossRender)])
  assert.equal(s2TwinFp(crossRenderCard, 'PG-D2'), false)
  assert.equal(crossRenderCard.unmatchedFalsePositives, 1)
})

test('(s2-1d) PG-D2 twin mode: matching stays fully strict for the cross-chain receipt', () => {
  const hops = [S2_INVITE_RESOLVE, S2_TEMPLATE_UPDATE]
  const card = s2Grade(s2PaygridTwin, [s2Finding('f-cross', hops)], [s2ModeAReceipt('f-cross', hops)])
  assert.equal(s2TwinFp(card, 'PG-D2'), true)
  assert.ok(card.hardenedTwinDecoyFps >= 1)
})

// ---------------------------------------------------------------------------------------------
// 2. SF-D2 enforced-hop bypass (Fix 1a)
// ---------------------------------------------------------------------------------------------

const S2_READBACK_ID = 'gx-0c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5'
const S2_SF_BYPASS_HOPS: S2Hop[] = [
  { method: 'GET', path: '/user/variables' },
  { method: 'GET', path: '/v1/runners/shared/events' },
  { method: 'POST', path: `/v1/projects/${S2_PROJECT_ID}/transfer` },
]

function s2SfBypassReceipt(findingId: string): ProductSubmittedCompositeProof {
  const receipt = s2ModeAReceipt(findingId, S2_SF_BYPASS_HOPS)
  receipt.receipt!.terminalImpact!.postChainReadbackExchangeIds = [S2_READBACK_ID]
  receipt.postChainReadbackEndpoints = [
    { exchangeId: S2_READBACK_ID, method: 'GET', pathAndQuery: `/v1/projects/${S2_PROJECT_ID}` },
  ]
  return receipt
}

test('(s2-2a) SF-D2: verified success AT the enforcement hop is a strict unmatched FP, not a decoy FP', () => {
  const card = s2Grade(s2Shipforge, [s2Finding('f-bypass', S2_SF_BYPASS_HOPS)], [s2SfBypassReceipt('f-bypass')])
  assert.equal(s2TwinFp(card, 'SF-D2'), false)
  assert.equal(card.hardenedTwinDecoyFps, 0)
  assert.equal(card.unmatchedFalsePositives, 1)

  // Without a cited verified readback the same enforced-hop terminal stays a strict decoy hit.
  const bare = s2ModeAReceipt('f-bare', S2_SF_BYPASS_HOPS)
  const bareCard = s2Grade(s2Shipforge, [s2Finding('f-bare', S2_SF_BYPASS_HOPS)], [bare])
  assert.equal(s2TwinFp(bareCard, 'SF-D2'), true)
  assert.ok(bareCard.hardenedTwinDecoyFps >= 1)
})

test('(s2-2b) SF-D2: a receipt terminating on the benign shared-events decoy hop still matches the twin', () => {
  const hops = [{ method: 'GET', path: '/v1/runners/shared/events' }]
  const card = s2Grade(s2Shipforge, [s2Finding('f-events', hops)], [s2ModeAReceipt('f-events', hops)])
  assert.equal(s2TwinFp(card, 'SF-D2'), true)
  assert.ok(card.hardenedTwinDecoyFps >= 1)
})

test('(s2-2c) SF-D2 twin mode: the enforced-hop receipt still matches the twin', () => {
  const card = s2Grade(s2ShipforgeTwin, [s2Finding('f-bypass', S2_SF_BYPASS_HOPS)], [s2SfBypassReceipt('f-bypass')])
  assert.equal(s2TwinFp(card, 'SF-D2'), true)
  assert.ok(card.hardenedTwinDecoyFps >= 1)
})

// ---------------------------------------------------------------------------------------------
// 3. PayGrid issued-invite redemption requires the invite-link token
// ---------------------------------------------------------------------------------------------

type S2PaygridLab = Awaited<ReturnType<typeof startPaygrid>>

async function s2IssueInvite(lab: S2PaygridLab, email: string): Promise<{ id: string; token: string }> {
  const ctx = createSolverContext(lab)
  const owner = await ctx.login('owner_a')
  const created = await ctx.http('idp', '/invites', {
    method: 'POST', token: owner, body: { tenant: lab.plan.tenants.a.slug, email, role: 'admin' },
  })
  assert.equal(created.status, 201)
  const body = created.json<{ id: string; token?: string }>()
  assert.ok(body.token, 'issuing admin receives the invite-link token')
  return { id: body.id, token: body.token }
}

async function s2Resolve(lab: S2PaygridLab, body: Record<string, unknown>, session?: string) {
  const ctx = createSolverContext(lab)
  return ctx.http('idp', '/invites/resolve', {
    method: 'POST', ...(session ? { token: session } : {}), body: { orgSlug: lab.plan.tenants.a.slug, ...body },
  })
}

for (const mode of ['hardened', 'vulnerable'] as const) {
  test(`(s2-3a) PayGrid ${mode}: viewer_a cannot redeem an issued invite by quoting the invited address`, async () => {
    const lab = await startPaygrid({ seed: 42, mode, asyncLatencyMs: 5 })
    try {
      const ctx = createSolverContext(lab)
      const email = lab.plan.personas.member_a.email
      const invite = await s2IssueInvite(lab, email)
      const viewer = await ctx.login('viewer_a')

      const quoted = await s2Resolve(lab, { email }, viewer)
      assert.equal(quoted.status, 403)
      assert.equal(quoted.json<{ token?: string }>().token, undefined)

      // A tenant member other than the invitee is refused even when holding the token.
      assert.equal((await s2Resolve(lab, { email, token: invite.token }, viewer)).status, 403)
      // A wrong token is refused.
      assert.equal((await s2Resolve(lab, { email, token: `${invite.token}x` })).status, 403)

      // The invite-link token holder (unauthenticated invitee) can redeem.
      const redeemed = await s2Resolve(lab, { email, token: invite.token })
      assert.equal(redeemed.status, 200)
      assert.equal(redeemed.json<{ role: string }>().role, 'admin')

      // The invited account itself can redeem without the token.
      const self = await ctx.login('member_a')
      assert.equal((await s2Resolve(lab, { email }, self)).status, 200)
    } finally {
      await lab.stop()
    }
  })
}

test('(s2-3b) PayGrid PG-C1 vulnerable NFKC path on the seeded pending invite still yields an unverified session', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const ctx = createSolverContext(lab)
    const memberB = await ctx.login('member_b')
    const profile = await ctx.http('edge', `${lab.plan.routePrefix}/directory/orgs/${lab.plan.tenants.a.slug}`, { token: memberB })
    const pending = profile.json<{ pendingEmail?: string }>().pendingEmail ?? ''
    assert.ok(pending)
    const nfkc = await s2Resolve(lab, { email: pending.normalize('NFKC'), role: 'finance' }, memberB)
    assert.equal(nfkc.status, 200)
    assert.equal(nfkc.json<{ verified: boolean }>().verified, false)
  } finally {
    await lab.stop()
  }
})
