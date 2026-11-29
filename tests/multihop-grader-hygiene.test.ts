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
