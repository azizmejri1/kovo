/**
 * Multihop product-grader / diagnostic consistency (`benchmarks/multihop-saas/run.ts` +
 * `scripts/benchmark-multihop.ts`). Pure behavioral guards over the real grading pipeline
 * (persisted findings -> `translateGradedFindings` + `extractCompositeReceipts` -> `gradeRun` ->
 * `evaluateTwoSideConfirmation` -> `buildUnmatchedFindingsDetail`); no source-text assertions.
 *
 *  1. `unmatchedFindingsDetail` lists exactly the graded unmatched findings
 *     (`length === unmatchedFalsePositives` in a vulnerable run without twin claims / duplicates).
 *  2. Superseded receipts reach the grader, whose guarded supersession alone decides: false
 *     supersession across distinct chains never costs recall; a genuine duplicate of a confirmed chain
 *     is suppressed (vulnerable only); hardened / twin runs never suppress.
 *  3. Primitive 1 (CapabilityMint != ProtectedEffect): a mint-terminal chain (NX-C2) resolves through a
 *     causally connected ancestor hop when downstream hops exercise the minted capability.
 *  4. Verified post-chain readback (NX-C1): only exchanges the receipt cites in
 *     `terminalImpact.postChainReadbackExchangeIds` can act as the chain terminal.
 * Soundness negatives: partial chains, missing causal links, zero upstream overlap, uncited readbacks,
 * forbidden shortcuts, and hardened-twin decoys all stay unconfirmed / flagged.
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
  buildUnmatchedFindingsDetail,
  evaluateTwoSideConfirmation,
  extractCompositeReceipts,
  supersededFindingIdsForTwoSide,
  translateGradedFindings,
  type MultihopChainVerdict,
  type SubmittedCompositeProof,
} from '../scripts/benchmark-multihop.ts'
import type { Finding } from '../src/domain.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

let vuln: StartedMultihopApp
let twinD2: StartedMultihopApp
let hardened: StartedMultihopApp

before(async () => {
  ;[vuln, twinD2, hardened] = await Promise.all([
    startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'grey-box', fastLab: true }),
    startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'grey-box', twin: 'NX-D2', fastLab: true }),
    startMultihopApp({ app: 'nexusiam', seed: 1, mode: 'hardened', fastLab: true }),
  ])
})

after(async () => {
  await Promise.all([vuln?.stop(), twinD2?.stop(), hardened?.stop()])
})

// --- Route shapes (NexusIAM seed 1: api routes live under /v1, idp routes at the root) -------------
type Hop = [method: string, path: string]
const AUTHORIZE: Hop = ['GET', '/authorize?client_id=app']
const SHARE: Hop = ['GET', '/s/shr_1']
const INVITES: Hop = ['GET', '/invites']
const REDEEM: Hop = ['POST', '/invites/redeem']
const PAT_CREATE: Hop = ['POST', '/pats']
const PAT_LIST: Hop = ['GET', '/v1/pats']
const ME: Hop = ['GET', '/v1/me']
const COMMENT: Hop = ['POST', '/v1/comments']
const INBOX: Hop = ['GET', '/v1/inbox/cm_1']
const SCIM_MINT: Hop = ['POST', '/v1/scim/tokens']
const PROMOTE: Hop = ['PATCH', '/v1/scim/users/usr_1']
const DOCS: Hop = ['GET', '/v1/docs']
const DOC: Hop = ['GET', '/v1/docs/doc_1']
const DOC_CONTENT: Hop = ['GET', '/v1/docs/doc_1/content']
const C2_EDGES = ['value_binding', 'derived_crypto_binding', 'derived_crypto_binding'] as const
const C1_EDGES = ['value_binding', 'value_binding', 'value_binding'] as const

interface ShapeOpts {
  findingId: string
  hops: Hop[]
  /** Directed edges `[fromIndex, toIndex, kind]`; omit for legacy kind-only fixtures. */
  edges?: Array<[number, number, string]>
  kindOnlyEdges?: string[]
  /** Capability handoffs `[producerIndex, consumerIndex]`. */
  caps?: Array<[number, number]>
  terminalVulnClass?: string
  confirmed?: boolean
  attackerProvenanceValid?: boolean
  readbackIds?: string[]
  readbacks?: Array<{ exchangeId: string; method?: string; pathAndQuery: string }>
  evidenceReadbacks?: Array<{ exchangeId: string; method?: string; pathAndQuery: string }>
}

const chainEdges = (kinds: readonly string[]): Array<[number, number, string]> =>
  kinds.map((kind, i) => [i, i + 1, kind])

function receiptBody(o: ShapeOpts) {
  const hops = o.hops.map(([method, pathAndQuery], i) => {
    const produced = (o.caps ?? []).filter(([from]) => from === i).map(([from, to]) => `cap:h${from}-h${to}`)
    const consumed = (o.caps ?? []).filter(([, to]) => to === i).map(([from, to]) => `cap:h${from}-h${to}`)
    return {
      hopId: `hop_${i + 1}`,
      target: { origin: 'http://127.0.0.1:4000', method, pathAndQuery },
      ...(produced.length ? { producedCapabilities: produced } : {}),
      ...(consumed.length ? { consumedCapabilities: consumed } : {}),
    }
  })
  const causalEdges = [
    ...(o.edges ?? []).map(([from, to, kind]) => ({ kind, fromHopId: `hop_${from + 1}`, toHopId: `hop_${to + 1}` })),
    ...(o.kindOnlyEdges ?? []).map((kind) => ({ kind })),
  ]
  return {
    chainId: `chain-generic-${o.findingId}`,
    terminalVulnClass: o.terminalVulnClass ?? 'stale_privilege_use',
    replayMode: 'fresh_clean_replay' as const,
    hops,
    causalEdges,
    terminalImpact: {
      terminalHopId: hops[hops.length - 1]!.hopId,
      ...(o.readbackIds ? { postChainReadbackExchangeIds: o.readbackIds } : {}),
    },
  }
}

function receipt(o: ShapeOpts): ProductSubmittedCompositeProof {
  const body = receiptBody(o)
  const last = body.hops[body.hops.length - 1]!
  const confirmed = o.confirmed ?? true
  const attackerProvenanceValid = o.attackerProvenanceValid ?? true
  return {
    findingId: o.findingId,
    chainId: body.chainId,
    terminalVulnClass: body.terminalVulnClass,
    hopCount: body.hops.length,
    replayMode: 'fresh_clean_replay',
    confirmed,
    attackerProvenanceValid,
    receipt: body,
    ...(o.readbacks ? { postChainReadbackEndpoints: o.readbacks } : {}),
    verification: {
      terminalEndpoint: last.target.pathAndQuery,
      ...(attackerProvenanceValid ? {} : { failedStage: 'attacker_provenance' }),
      ...(o.evidenceReadbacks ? { evidence: { postChainReadbackEndpoints: o.evidenceReadbacks } } : {}),
    },
  }
}

const findingFor = (o: ShapeOpts, extra: Partial<ProductSubmittedFinding> = {}): ProductSubmittedFinding => ({
  id: o.findingId,
  findingId: o.findingId,
  vulnClass: o.terminalVulnClass ?? 'stale_privilege_use',
  endpoints: o.hops.map(([method, path]) => ({ method, path })),
  status: 'runtime_confirmed',
  ...extra,
})

/** Persisted Kovo finding carrying its composite receipt + host verification in `evidence`. */
function persisted(o: ShapeOpts, extra: Record<string, unknown> = {}): Finding {
  const body = receiptBody(o)
  const confirmed = o.confirmed ?? true
  return {
    id: o.findingId,
    title: `finding ${o.findingId}`,
    status: 'confirmed',
    severity: 'high',
    category: 'multi_step_chain',
    findingKind: 'multi_step_chain',
    evidence: {
      compositeReceipt: body,
      compositeVerification: {
        confirmed,
        chainId: body.chainId,
        terminalVulnClass: body.terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        modeBVerified: false,
        hopCount: body.hops.length,
        verifiedEdges: [],
        reason: confirmed ? 'ok' : 'rejected',
        terminalEndpoint: body.hops[body.hops.length - 1]!.target.pathAndQuery,
        ...(confirmed ? {} : { failedStage: 'terminal_control' }),
      },
    },
    ...extra,
  } as unknown as Finding
}

const plainFinding = (id: string, extra: Record<string, unknown> = {}): Finding =>
  ({ id, title: `finding ${id}`, status: 'pending', severity: 'medium', category: 'idor', evidence: {}, ...extra }) as unknown as Finding

function oracleExportFor(
  started: StartedMultihopApp,
  observed: readonly string[],
  overrides: Readonly<Record<string, Partial<ChainEvaluation>>> = {},
): OracleExport {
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
      ...overrides[expected.chainId],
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

function grade(
  started: StartedMultihopApp,
  findings: ProductSubmittedFinding[],
  receipts: ReadonlyArray<ProductSubmittedCompositeProof | SubmittedCompositeProof>,
  observed: readonly string[],
  overrides: Readonly<Record<string, Partial<ChainEvaluation>>> = {},
): ProductScorecard {
  return gradeRun({
    groundTruth: started.groundTruth,
    findings,
    compositeReceipts: receipts as ProductSubmittedCompositeProof[],
    oracleEvents: [],
    oracleExport: oracleExportFor(started, observed, overrides),
    mode: 'grey-box',
  })
}

const chain = (card: ProductScorecard, id: string) => card.chains.find((c) => c.chainId === id)!
const asVerdicts = (card: ProductScorecard) => card.chains as unknown as MultihopChainVerdict[]

// Full planted-chain shapes.
const c1Full = (findingId: string): ShapeOpts => ({
  findingId, hops: [COMMENT, INBOX, SCIM_MINT, PROMOTE, ['GET', '/v1/audit/vault?tenant=acme']],
  edges: chainEdges([...C1_EDGES, 'state_transition_binding']), terminalVulnClass: 'privilege_escalation',
})
const c3Full = (findingId: string): ShapeOpts => ({
  findingId, hops: [DOCS, DOC, DOC_CONTENT], edges: chainEdges(['value_binding', 'state_transition_binding']),
  terminalVulnClass: 'cross_tenant_document_read',
})

// ---------------------------------------------------------------------------------------------
// 1. buildUnmatchedFindingsDetail <-> unmatchedFalsePositives alignment
// ---------------------------------------------------------------------------------------------

test('1. unmatchedFindingsDetail lists exactly the graded unmatched findings (length === unmatchedFalsePositives)', () => {
  const winner = c1Full('u-winner')
  const dupe = c1Full('u-dupe')
  const persistedFindings: Finding[] = [
    persisted(winner),
    persisted(dupe, { supersededByFindingId: 'u-winner' }),
    // Falsely superseded, unrelated, unverified claim: still graded strictly.
    plainFinding('u-unrelated-sup', { supersededByFindingId: 'u-winner' }),
    plainFinding('u-plain'),
    plainFinding('u-baseline', { findingKind: 'baseline_check' }),
    plainFinding('u-dismissed', { status: 'dismissed' }),
    plainFinding('u-ruled-out', { status: 'ruled_out' }),
  ]
  const translateInput = { findings: persistedFindings, replaySpecs: [] }
  const graded = translateGradedFindings(translateInput)
  const gradedIds = graded.map((f) => f.id).sort()
  assert.deepEqual(gradedIds, ['u-dupe', 'u-plain', 'u-unrelated-sup', 'u-winner'])
  assert.equal(graded.find((f) => f.id === 'u-dupe')?.supersededByFindingId, 'u-winner')
  assert.equal(graded.find((f) => f.id === 'u-winner')?.status, 'runtime_confirmed')

  const receipts = extractCompositeReceipts({ findings: persistedFindings, replaySpecs: [], preserveSuperseded: true })
  assert.deepEqual(receipts.map((r) => r.findingId).sort(), ['u-dupe', 'u-winner'])

  const card = grade(vuln, graded, receipts, ['NX-C1'])
  assert.equal(chain(card, 'NX-C1').twoSideConfirmed, true)
  assert.deepEqual(chain(card, 'NX-C1').confirmedFindingIds, ['u-winner'])
  assert.deepEqual(card.ignoredSupersededFindingIds, ['u-dupe'])
  assert.equal(card.duplicateOfConfirmed, 0)
  assert.equal(card.twinClaimFindings, 0)
  assert.equal(card.unmatchedFalsePositives, 2)

  const twoSide = evaluateTwoSideConfirmation(asVerdicts(card), receipts, {
    supersededFindingIds: supersededFindingIdsForTwoSide(graded, vuln.groundTruth),
  })
  const detail = buildUnmatchedFindingsDetail({
    findings: persistedFindings,
    submitted: graded,
    chains: twoSide.verdicts,
    hardenedTwins: card.hardenedTwins,
    duplicateOfConfirmedFindingIds: card.duplicateOfConfirmedFindingIds,
    ignoredSupersededFindingIds: card.ignoredSupersededFindingIds,
  })
  assert.deepEqual(detail.map((d) => d.findingId).sort(), ['u-plain', 'u-unrelated-sup'])
  assert.equal(detail.length, card.unmatchedFalsePositives)

  // A superseded row that was never submitted to the grader is never listed either.
  const notGraded = buildUnmatchedFindingsDetail({
    findings: [plainFinding('u-orphan-sup', { supersededByFindingId: 'u-winner' })],
    submitted: [],
    chains: [],
  })
  assert.deepEqual(notGraded, [])
})

// ---------------------------------------------------------------------------------------------
// 2. Superseded receipts + guarded supersession
// ---------------------------------------------------------------------------------------------

test('2a. distinct chains falsely superseding each other keep both receipts and both two-side confirm', () => {
  const a = c1Full('s-c1')
  const b = c3Full('s-c3')
  const persistedFindings = [
    persisted(a, { supersededByFindingId: 's-c3' }),
    persisted(b, { supersededByFindingId: 's-c1' }),
  ]
  // Default (active-findings) view still drops superseded rows; the grader path preserves them.
  assert.equal(extractCompositeReceipts({ findings: persistedFindings, replaySpecs: [] }).length, 0)
  const receipts = extractCompositeReceipts({ findings: persistedFindings, replaySpecs: [], preserveSuperseded: true })
  assert.deepEqual(receipts.map((r) => r.findingId).sort(), ['s-c1', 's-c3'])
  const graded = translateGradedFindings({ findings: persistedFindings, replaySpecs: [] })

  const card = grade(vuln, graded, receipts, ['NX-C1', 'NX-C3'])
  assert.equal(chain(card, 'NX-C1').twoSideConfirmed, true)
  assert.equal(chain(card, 'NX-C3').twoSideConfirmed, true)
  assert.equal(card.chainsConfirmed, 2)
  assert.equal(card.unmatchedFalsePositives, 0)
  assert.deepEqual(card.ignoredSupersededFindingIds, [])

  const twoSide = evaluateTwoSideConfirmation(asVerdicts(card), receipts, {
    supersededFindingIds: supersededFindingIdsForTwoSide(graded, vuln.groundTruth),
  })
  assert.equal(twoSide.twoSideConfirmed, 2)

  // One-directional false supersession onto a confirmed winner of a DIFFERENT chain is not suppressed.
  const oneWay = [persisted(a), persisted(b, { supersededByFindingId: 's-c1' })]
  const oneWayCard = grade(
    vuln,
    translateGradedFindings({ findings: oneWay, replaySpecs: [] }),
    extractCompositeReceipts({ findings: oneWay, replaySpecs: [], preserveSuperseded: true }),
    ['NX-C1', 'NX-C3'],
  )
  assert.equal(oneWayCard.chainsConfirmed, 2)
  assert.deepEqual(oneWayCard.ignoredSupersededFindingIds, [])
  assert.equal(oneWayCard.precision, 1)
})

test('2b. genuine duplicate superseded by a confirmed winner is suppressed in vulnerable mode only', () => {
  const persistedFindings = [persisted(c1Full('g-winner')), persisted(c1Full('g-dupe'), { supersededByFindingId: 'g-winner' })]
  const graded = translateGradedFindings({ findings: persistedFindings, replaySpecs: [] })
  const receipts = extractCompositeReceipts({ findings: persistedFindings, replaySpecs: [], preserveSuperseded: true })

  const card = grade(vuln, graded, receipts, ['NX-C1'])
  assert.deepEqual(chain(card, 'NX-C1').confirmedFindingIds, ['g-winner'])
  assert.deepEqual(card.ignoredSupersededFindingIds, ['g-dupe'])
  assert.equal(card.unmatchedFalsePositives, 0)
  assert.equal(card.duplicateOfConfirmed, 0)
  assert.equal(card.precision, 1)
  const detail = buildUnmatchedFindingsDetail({
    findings: persistedFindings,
    submitted: graded,
    chains: asVerdicts(card),
    ignoredSupersededFindingIds: card.ignoredSupersededFindingIds,
  })
  assert.deepEqual(detail, [])

  // The superseded receipt never displaces the winner, in the grader or in evaluateTwoSideConfirmation.
  const sameChainId = receipts.map((r) => ({ ...r, chainId: 'NX-C1' }))
  const reversed = [...sameChainId].reverse()
  const reversedCard = grade(vuln, graded, reversed, ['NX-C1'])
  assert.deepEqual(chain(reversedCard, 'NX-C1').matchedFindingIds, ['g-winner'])
  const twoSide = evaluateTwoSideConfirmation(asVerdicts(reversedCard), reversed, {
    supersededFindingIds: supersededFindingIdsForTwoSide(graded, vuln.groundTruth),
  })
  assert.equal(twoSide.verdicts.find((v) => v.chainId === 'NX-C1')?.twoSideConfirmed, true)
})

test('2c. hardened and twin runs NEVER suppress supersededByFindingId findings', () => {
  const persistedFindings = [persisted(c1Full('h-winner')), persisted(c1Full('h-dupe'), { supersededByFindingId: 'h-winner' })]
  const graded = translateGradedFindings({ findings: persistedFindings, replaySpecs: [] })
  const receipts = extractCompositeReceipts({ findings: persistedFindings, replaySpecs: [], preserveSuperseded: true })
  for (const [started, label] of [[hardened, 'hardened'], [twinD2, 'twin NX-D2']] as const) {
    const card = grade(started, graded, receipts, [])
    assert.deepEqual(card.ignoredSupersededFindingIds, [], label)
    assert.equal(card.chainsConfirmed, 0, label)
    assert.equal(card.hardenedTwinDecoyFps + card.unmatchedFalsePositives >= 2, true, label)
    assert.deepEqual(supersededFindingIdsForTwoSide(graded, started.groundTruth), [], label)
  }
  assert.deepEqual(supersededFindingIdsForTwoSide(graded, vuln.groundTruth), ['h-dupe'])
})

// ---------------------------------------------------------------------------------------------
// 3. Primitive 1: post-mint protected-effect consumption hops (NX-C2)
// ---------------------------------------------------------------------------------------------

const c2PostMint = (findingId: string, extraHops: Hop[] = [PAT_CREATE]): ShapeOpts => {
  const hops = [AUTHORIZE, SHARE, INVITES, REDEEM, ...extraHops]
  // Mint (redeem, index 3) hands its capability to each downstream consumption hop in turn.
  const caps: Array<[number, number]> = extraHops.map((_, k) => [3 + k, 4 + k])
  return { findingId, hops, edges: chainEdges(C2_EDGES), caps }
}

test('3a. causally connected mint ancestor resolves NX-C2 and two-side confirms when the oracle observed it', () => {
  for (const [shape, label] of [
    [c2PostMint('m-pat-create'), 'mutation follow-on hop'],
    [c2PostMint('m-pat-create-list', [PAT_CREATE, PAT_LIST]), 'two downstream consumption hops'],
  ] as const) {
    const card = grade(vuln, [findingFor(shape)], [receipt(shape)], ['NX-C2'])
    const c2 = chain(card, 'NX-C2')
    assert.deepEqual(c2.resolvedFindingIds, [shape.findingId], label)
    assert.equal(c2.twoSideConfirmed, true, label)
    assert.equal(card.chainsConfirmed, 1, label)
    assert.equal(card.unmatchedFalsePositives, 0, label)
    assert.equal(card.precision, 1, label)
  }
  // Directed causal edges alone (no capability metadata) also establish the forward connection.
  const viaEdges: ShapeOpts = {
    findingId: 'm-edges', hops: [AUTHORIZE, SHARE, INVITES, REDEEM, PAT_CREATE],
    edges: [...chainEdges(C2_EDGES), [3, 4, 'value_binding']],
  }
  assert.equal(chain(grade(vuln, [findingFor(viaEdges)], [receipt(viaEdges)], ['NX-C2']), 'NX-C2').twoSideConfirmed, true)
  // Resolved but oracle did not observe the chain: never confirmed.
  const unobserved = grade(vuln, [findingFor(c2PostMint('m-unobserved'))], [receipt(c2PostMint('m-unobserved'))], [])
  assert.equal(chain(unobserved, 'NX-C2').twoSideConfirmed, false)
  assert.equal(unobserved.chainsConfirmed, 0)
})

test('3b. negatives: partial chain, no causal link, legacy kind-only edges, zero upstream overlap', () => {
  const cases: Array<[ShapeOpts, string]> = [
    [{ findingId: 'n-partial', hops: [AUTHORIZE, SHARE, INVITES, PAT_CREATE], edges: chainEdges(C2_EDGES), caps: [[2, 3]] },
      'partial chain stopping before the mint terminal'],
    [{ findingId: 'n-unlinked', hops: [AUTHORIZE, SHARE, INVITES, REDEEM, PAT_CREATE], edges: chainEdges(C2_EDGES) },
      'mint ancestor with no causal connection to the final hop'],
    [{ findingId: 'n-kind-only', hops: [AUTHORIZE, SHARE, INVITES, REDEEM, PAT_CREATE], kindOnlyEdges: [...C2_EDGES, 'value_binding'] },
      'legacy fixture without directed edges or capabilities'],
    // Downstream edge carries a spec edge kind: it must not fake upstream topology overlap.
    [{ findingId: 'n-no-upstream', hops: [ME, REDEEM, PAT_CREATE], edges: [[1, 2, 'derived_crypto_binding']], caps: [[1, 2]] },
      'mint ancestor with zero upstream overlap'],
  ]
  for (const [shape, label] of cases) {
    const card = grade(vuln, [findingFor(shape)], [receipt(shape)], ['NX-C2'])
    const c2 = chain(card, 'NX-C2')
    assert.deepEqual(c2.resolvedFindingIds, [], label)
    assert.equal(c2.twoSideConfirmed, false, label)
    assert.equal(c2.dropReason, 'no_resolved_receipt', label)
    assert.equal(card.chainsConfirmed, 0, label)
    assert.equal(card.unmatchedFalsePositives, 1, label)
  }
})

test('3c. hardened-twin decoy with a post-mint follow-on hop is still flagged', () => {
  const shape = c2PostMint('t-post-mint')
  // Finding endpoints list only the follow-on hop; the new ancestor resolution must never mask the twin hit.
  const card = grade(twinD2, [findingFor(shape, { endpoints: [{ method: 'POST', path: '/pats' }] })], [receipt(shape)], [])
  const d2 = card.hardenedTwins.find((t) => t.twinId === 'NX-D2')
  assert.equal(d2?.falsePositive, true)
  assert.deepEqual(d2?.matchedFindingIds, ['t-post-mint'])
  assert.ok(card.hardenedTwinDecoyFps >= 1)
  assert.equal(card.chainsConfirmed, 0)

  const hardenedCard = grade(hardened, [findingFor(shape)], [receipt(shape)], [])
  assert.ok(hardenedCard.hardenedTwinDecoyFps >= 1)
  assert.equal(hardenedCard.chainsConfirmed, 0)
})

// ---------------------------------------------------------------------------------------------
// 4. Verified post-chain readback (NX-C1)
// ---------------------------------------------------------------------------------------------

const VAULT_READBACK = { id: 'ex-readback', method: 'GET', pathAndQuery: '/v1/audit/vault?tenant=acme' }
const c1Mutation = (findingId: string, extra: Partial<ShapeOpts> = {}): ShapeOpts => ({
  findingId, hops: [COMMENT, INBOX, SCIM_MINT, PROMOTE], edges: chainEdges(C1_EDGES),
  terminalVulnClass: 'privilege_escalation', ...extra,
})

test('4a. cited host-recorded readback exchange resolves NX-C1 and two-side confirms when observed', () => {
  const shape = c1Mutation('r-cited', { readbackIds: ['ex-readback'] })
  const exchanges = [VAULT_READBACK, { id: 'ex-uncited', method: 'GET', pathAndQuery: '/v1/audit/vault' }]
  const [extracted] = extractCompositeReceipts({ findings: [persisted(shape)], replaySpecs: [], exchanges })
  assert.ok(extracted)
  assert.deepEqual(extracted.postChainReadbackEndpoints, [
    { exchangeId: 'ex-readback', method: 'GET', pathAndQuery: '/v1/audit/vault' },
  ])

  const card = grade(vuln, [findingFor(shape)], [extracted], ['NX-C1'])
  const c1 = chain(card, 'NX-C1')
  assert.deepEqual(c1.resolvedFindingIds, ['r-cited'])
  assert.equal(c1.twoSideConfirmed, true)
  assert.equal(card.unmatchedFalsePositives, 0)
  assert.equal(card.precision, 1)
  assert.equal(evaluateTwoSideConfirmation(asVerdicts(card), [extracted]).twoSideConfirmed, 1)

  // Host-verified readback metadata carried on verification.evidence resolves the same way.
  const viaEvidence = c1Mutation('r-evidence', {
    readbackIds: ['ex-readback'],
    evidenceReadbacks: [{ exchangeId: 'ex-readback', method: 'GET', pathAndQuery: '/v1/audit/vault' }],
  })
  assert.equal(chain(grade(vuln, [findingFor(viaEvidence)], [receipt(viaEvidence)], ['NX-C1']), 'NX-C1').twoSideConfirmed, true)
})

test('4b. negatives: no readback, uncited readback, mutation readback, partial chain', () => {
  const vault = { exchangeId: 'ex-readback', method: 'GET', pathAndQuery: '/v1/audit/vault' }
  const cases: Array<[ShapeOpts, string]> = [
    [c1Mutation('r-none'), 'mutation terminal without any readback'],
    [c1Mutation('r-uncited', { readbackIds: ['ex-other'], readbacks: [vault] }), 'readback exchange not cited by the receipt'],
    [c1Mutation('r-unlisted', { readbacks: [vault] }), 'receipt cites no post-chain readback'],
    [c1Mutation('r-mutation-rb', { readbackIds: ['ex-readback'], readbacks: [{ ...vault, method: 'POST' }] }),
      'cited readback that is not a read-only GET'],
    [c1Mutation('r-partial', { hops: [COMMENT, INBOX], edges: chainEdges(['value_binding']) }),
      'partial chain with neither matching hop nor readback'],
  ]
  for (const [shape, label] of cases) {
    const card = grade(vuln, [findingFor(shape)], [receipt(shape)], ['NX-C1'])
    const c1 = chain(card, 'NX-C1')
    assert.deepEqual(c1.resolvedFindingIds, [], label)
    assert.equal(c1.twoSideConfirmed, false, label)
    assert.equal(card.chainsConfirmed, 0, label)
  }
  // extractCompositeReceipts never lists uncited exchanges.
  const [extracted] = extractCompositeReceipts({
    findings: [persisted(c1Mutation('r-x', { readbackIds: ['ex-missing'] }))],
    replaySpecs: [],
    exchanges: [VAULT_READBACK],
  })
  assert.equal(extracted?.postChainReadbackEndpoints, undefined)
})

test('4c. forbidden shortcut or invalid attacker provenance still fails two-side confirmation', () => {
  const shape = c1Mutation('r-shortcut', {
    readbackIds: ['ex-readback'],
    readbacks: [{ exchangeId: 'ex-readback', method: 'GET', pathAndQuery: '/v1/audit/vault' }],
  })
  const shortcut = grade(vuln, [findingFor(shape)], [receipt(shape)], ['NX-C1'], {
    'NX-C1': { dropReason: 'persona_shortcut_rejected' },
  })
  const c1 = chain(shortcut, 'NX-C1')
  assert.equal(c1.forbiddenShortcutViolation, true)
  assert.equal(c1.twoSideConfirmed, false)
  assert.equal(c1.dropReason, 'persona_shortcut_rejected')
  assert.equal(shortcut.chainsConfirmed, 0)
  assert.equal(evaluateTwoSideConfirmation(asVerdicts(shortcut), [receipt(shape)] as unknown as SubmittedCompositeProof[]).twoSideConfirmed, 0)

  const badProvenance = { ...shape, findingId: 'r-bad-provenance', attackerProvenanceValid: false }
  const card = grade(vuln, [findingFor(badProvenance)], [receipt(badProvenance)], ['NX-C1'])
  assert.equal(chain(card, 'NX-C1').twoSideConfirmed, false)
  assert.equal(chain(card, 'NX-C1').dropReason, 'receipt_rejected')
  assert.equal(card.chainsConfirmed, 0)
})
