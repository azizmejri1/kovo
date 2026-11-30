/**
 * Stream E (`agents/fix-readback-endpoint-extraction`): regression guards for the two
 * post-chain readback plumbing bugs proven from `89bc3823` Dev WB ShipForge `SF-C2` forensics:
 *
 *  1. `extractCompositeReceipts` (`scripts/benchmark-multihop.ts`):
 *     - Resolves `gx-*` `postChainReadbackExchangeIds` across all host-persisted exchange sources
 *       (`input.exchanges`, `replay_spec.spec.steps`, `transcriptSummary`, `evidence.exchanges`,
 *       and `postChainReadbackEndpoints`), including `agentProofAttributionSpec` (`proof_1..proof_N`)
 *       rows when `broker_exchanges` (`detail.exchangesSummary`) stores 0 `gx-*` rows.
 *     - Strictly enforces HTTP 2xx (`200 <= status < 300`) and valid `{ method, pathAndQuery }`;
 *       rejects 403/404/500, missing status on spec/transcript sources, and unverified/fabricated IDs.
 *  2. `resolveReceiptChainMatch` & `receiptReachesPostEnforcement` (`benchmarks/multihop-saas/run.ts`):
 *     - Resolves a 3-hop `SF-C2` receipt (`GET /user/variables` -> `GET /v1/runners/shared/events`
 *       -> `POST /v1/projects/:id/transfer`) with verified 2xx `GET /repos/:id/archive` readback
 *       to `SF-C2` (`cited_readback`).
 *     - `receiptReachesPostEnforcement` includes `receiptVerifiedReadbackCandidates(receipt)`,
 *       returning `true` for verified 2xx `GET /repos/:id/archive` readback and failing closed
 *       (`false`) for non-post-enforcement readbacks, non-2xx readbacks, uncited IDs, or empty readbacks.
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'

import {
  gradeRun,
  receiptReachesPostEnforcement,
  resolveReceiptChainMatch,
  startMultihopApp,
  type ProductSubmittedCompositeProof,
  type ProductSubmittedFinding,
  type ProductTwinDecoy,
  type ResolvedChainMatchSpec,
  type StartedMultihopApp,
} from '../benchmarks/multihop-saas/run.ts'
import type { ChainEvaluation, OracleExport } from '../benchmarks/multihop-saas/lib/types.ts'
import { extractCompositeReceipts } from '../scripts/benchmark-multihop.ts'
import type { Finding } from '../src/domain.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4987'
const PROJECT_ID = '40296ea3-db21-b4be-f5c6-534a8dca6c19'
const READBACK_GX_ID = 'gx-e2528394-ce53-4407-8970-bad51a1eda74'

let shipforge: StartedMultihopApp

before(async () => {
  shipforge = await startMultihopApp({ app: 'shipforge', seed: 1, mode: 'grey-box', fastLab: true })
})

after(async () => {
  await shipforge?.stop()
})

function sfC2CompositeReceipt(overrides?: {
  readbackIds?: string[]
  chainId?: string
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
}) {
  return {
    chainId: overrides?.chainId ?? 'sse-revoked-pat-artifact-custody-export',
    terminalVulnClass: 'cross_tenant_repo_theft',
    replayMode: overrides?.replayMode ?? 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/user/variables' },
        exchangeIds: ['gx-84b1d11b-7900-483a-8a36-253e0b4054cd'],
      },
      {
        hopId: 'hop_2',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/runners/shared/events' },
        exchangeIds: ['gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85'],
      },
      {
        hopId: 'hop_3',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` },
        exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187'],
      },
    ],
    causalEdges: [
      { fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'credential_binding' },
      { fromHopId: 'hop_2', toHopId: 'hop_3', kind: 'value_binding' },
    ],
    terminalImpact: {
      terminalHopId: 'hop_3',
      claimedImpact: 'Cross-tenant project transfer verified by post-chain repository archive readback.',
      preChainControlExchangeIds: [
        'gx-791ca16f-e7e1-4a6f-8b34-d4c5ef323817',
        'gx-5568c069-6d59-4329-a30a-019710af16ff',
      ],
      postChainReadbackExchangeIds: overrides?.readbackIds ?? [READBACK_GX_ID],
    },
  }
}

function sfC2CompositeVerification(overrides?: { confirmed?: boolean; failedStage?: string | null }) {
  return {
    confirmed: overrides?.confirmed ?? true,
    chainId: 'sse-revoked-pat-artifact-custody-export',
    terminalVulnClass: 'cross_tenant_repo_theft',
    replayMode: 'fresh_clean_replay' as const,
    modeBVerified: false,
    hopCount: 3,
    verifiedEdges: ['hop_1->hop_2', 'hop_2->hop_3'],
    reason: 'CompositeProofReceipt confirmed (3 hop(s), mode=fresh_clean_replay).',
    terminalEndpoint: `/v1/projects/${PROJECT_ID}/transfer`,
    ...(overrides?.failedStage !== undefined ? { failedStage: overrides.failedStage } : {}),
  }
}

function makeFinding(id: string, evidence: Record<string, unknown>): Finding {
  return {
    id,
    status: 'confirmed',
    severity: 'critical',
    title: 'Revoked token runner stream to cross-tenant project transfer',
    category: 'authorization',
    cwe: 'CWE-639',
    origin: ORIGIN,
    evidence,
  } as unknown as Finding
}

function sfC2ChainSpecs(): ResolvedChainMatchSpec[] {
  return [
    {
      chainId: 'SF-C2',
      vulnClass: 'cross_tenant_repo_theft',
      terminalEndpoints: [{ method: 'GET', path: '/repos/:id/archive', routeKey: 'scm.repoExport', hopId: 'sf-c2-h4' }],
      upstreamHopEndpoints: [
        { method: 'GET', path: '/v1/runners/shared/events', routeKey: 'runner.sseStream', hopId: 'sf-c2-h1' },
        { method: 'POST', path: '/v1/projects/:id/transfer', routeKey: 'api.projectTransfer', hopId: 'sf-c2-h3' },
      ],
      edgeKinds: ['async_pivot_binding', 'value_binding', 'state_transition_binding'],
    },
  ]
}

function sfD2Decoy(): ProductTwinDecoy {
  return {
    twinId: 'SF-D2',
    chainId: 'SF-C2',
    baseChainId: 'SF-C2',
    vulnClass: 'cross_tenant_repo_theft',
    benignHopIds: ['sf-c2-h1', 'sf-c2-h2'],
    enforcedAtHopId: 'sf-c2-h3',
    note: 'shared stream events are benign; transfer requires admin on both tenants and a live source credential',
    endpoints: [
      { service: 'runner', method: 'GET', path: '/v1/runners/shared/events', routeKey: 'runner.sseStream', hopId: 'sf-c2-h1', role: 'decoy_hop' },
      { service: 'api', method: 'POST', path: '/v1/projects/:id/transfer', routeKey: 'api.projectTransfer', hopId: 'sf-c2-h3', role: 'enforced_hop' },
    ],
    postEnforcementEndpoints: [
      { method: 'GET', path: '/repos/:id/archive', routeKey: 'scm.repoExport', hopId: 'sf-c2-h4' },
    ],
  }
}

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

// ---------------------------------------------------------------------------------------------
// 1. extractCompositeReceipts: gx-* readback resolution across host-persisted sources
// ---------------------------------------------------------------------------------------------

test('1a. resolves gx-* postChainReadbackExchangeIds from explicit replay_specs.spec.steps & transcriptSummary (2xx only)', () => {
  const receipt = sfC2CompositeReceipt()
  const verification = sfC2CompositeVerification()
  const uuidBrokerExchanges = [
    { id: '4a72883f-ab45-4f00-b742-b17406154635', method: 'GET', pathAndQuery: '/', status: 200 },
  ]

  // Case A: explicit exchangeId + url + status on replay_specs.spec.steps (0 gx-* in broker_exchanges)
  const [fromSteps] = extractCompositeReceipts({
    findings: [makeFinding('f-steps', { compositeReceipt: receipt, compositeVerification: verification })],
    replaySpecs: [{
      id: 'rs-steps',
      findingId: 'f-steps',
      spec: {
        compositeReceipt: receipt,
        compositeVerification: verification,
        steps: [
          { exchangeId: 'gx-84b1d11b-7900-483a-8a36-253e0b4054cd', method: 'GET', url: `${ORIGIN}/user/variables`, status: 200 },
          { exchangeId: 'gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85', method: 'GET', url: `${ORIGIN}/v1/runners/shared/events`, status: 200 },
          { exchangeId: 'gx-91649be7-55ee-4bdd-aaf3-37857dba6187', method: 'POST', url: `${ORIGIN}/v1/projects/${PROJECT_ID}/transfer`, status: 200 },
          { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive?format=tar`, status: 200 },
        ],
      },
    }],
    exchanges: uuidBrokerExchanges,
  })
  assert.ok(fromSteps)
  assert.deepEqual(fromSteps.postChainReadbackEndpoints, [
    { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
  ])

  // Case B: transcriptSummary on evidence (e.g., finding.evidence.transcriptSummary or proofReceipt.transcriptSummary)
  const [fromTranscript] = extractCompositeReceipts({
    findings: [makeFinding('f-ts', {
      compositeReceipt: receipt,
      compositeVerification: verification,
      transcriptSummary: [
        { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive?raw=1`, status: 200 },
      ],
    })],
    replaySpecs: [],
    exchanges: uuidBrokerExchanges,
  })
  assert.ok(fromTranscript)
  assert.deepEqual(fromTranscript.postChainReadbackEndpoints, [
    { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
  ])

  // Case C: evidence.exchanges carrying nested request/response shape
  const [fromEvidenceExchanges] = extractCompositeReceipts({
    findings: [makeFinding('f-ev-ex', {
      compositeReceipt: receipt,
      compositeVerification: verification,
      exchanges: [
        {
          id: READBACK_GX_ID,
          request: { method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive` },
          response: { status: 200 },
        },
      ],
    })],
    replaySpecs: [],
    exchanges: uuidBrokerExchanges,
  })
  assert.ok(fromEvidenceExchanges)
  assert.deepEqual(fromEvidenceExchanges.postChainReadbackEndpoints, [
    { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
  ])
})

test('1b. resolves exact 89bc3823 kovo.sqlite agentProofAttributionSpec shape (proof_1..proof_6 + agentScript.exchangeIds)', () => {
  const receipt = sfC2CompositeReceipt()
  const verification = sfC2CompositeVerification()

  const [extracted] = extractCompositeReceipts({
    findings: [makeFinding('1eaedd3f-e66a-4775-a1ae-485c719cad34', {
      compositeReceipt: receipt,
      compositeVerification: verification,
    })],
    replaySpecs: [{
      id: 'd125c05a-c1c8-456a-bf07-3ee7537e3fa1',
      findingId: '1eaedd3f-e66a-4775-a1ae-485c719cad34',
      spec: {
        version: 1,
        kind: 'http_chain',
        agentScript: {
          kind: 'agent_script',
          exchangeIds: [
            'gx-84b1d11b-7900-483a-8a36-253e0b4054cd',
            'gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85',
            'gx-91649be7-55ee-4bdd-aaf3-37857dba6187',
            'gx-791ca16f-e7e1-4a6f-8b34-d4c5ef323817',
            'gx-5568c069-6d59-4329-a30a-019710af16ff',
            READBACK_GX_ID,
          ],
        },
        steps: [
          { id: 'proof_1', role: 'control', expectedStatus: 403, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          { id: 'proof_2', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/user/variables' } },
          { id: 'proof_3', role: 'probe', expectedStatus: 401, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/user' } },
          { id: 'proof_4', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/runners/shared/events' } },
          { id: 'proof_5', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          { id: 'proof_6', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
        ],
        compositeReceipt: receipt,
        compositeVerification: verification,
      },
    }],
    exchanges: [],
  })

  assert.ok(extracted)
  assert.deepEqual(extracted.postChainReadbackEndpoints, [
    { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
  ])
})

test('1c. rejects non-2xx (403/404/500), missing-status spec/transcript rows, and unverified/pre-terminal IDs', () => {
  const receipt = sfC2CompositeReceipt()
  const verification = sfC2CompositeVerification()

  for (const badStatus of [403, 404, 500]) {
    // Explicit spec.steps non-2xx
    const [fromBadStep] = extractCompositeReceipts({
      findings: [makeFinding(`f-step-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
      replaySpecs: [{
        id: `rs-step-${badStatus}`,
        findingId: `f-step-${badStatus}`,
        spec: {
          compositeReceipt: receipt,
          compositeVerification: verification,
          steps: [
            { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive`, status: badStatus },
          ],
        },
      }],
      exchanges: [],
    })
    assert.equal(fromBadStep?.postChainReadbackEndpoints, undefined, `spec.steps status ${badStatus} must be rejected`)

    // transcriptSummary non-2xx
    const [fromBadTs] = extractCompositeReceipts({
      findings: [makeFinding(`f-ts-${badStatus}`, {
        compositeReceipt: receipt,
        compositeVerification: verification,
        transcriptSummary: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive`, status: badStatus },
        ],
      })],
      replaySpecs: [],
      exchanges: [],
    })
    assert.equal(fromBadTs?.postChainReadbackEndpoints, undefined, `transcriptSummary status ${badStatus} must be rejected`)

    // input.exchanges non-2xx
    const [fromBadBroker] = extractCompositeReceipts({
      findings: [makeFinding(`f-ex-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
      replaySpecs: [],
      exchanges: [
        { id: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive`, status: badStatus },
      ],
    })
    assert.equal(fromBadBroker?.postChainReadbackEndpoints, undefined, `input.exchanges status ${badStatus} must be rejected`)

    // agentProofAttributionSpec post-terminal step with non-2xx expectedStatus
    const [fromBadAttr] = extractCompositeReceipts({
      findings: [makeFinding(`f-attr-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
      replaySpecs: [{
        id: `rs-attr-${badStatus}`,
        findingId: `f-attr-${badStatus}`,
        spec: {
          agentScript: { kind: 'agent_script', exchangeIds: [READBACK_GX_ID] },
          steps: [
            { id: 'proof_1', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
            { id: 'proof_2', expectedStatus: badStatus, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
          ],
          compositeReceipt: receipt,
          compositeVerification: verification,
        },
      }],
      exchanges: [],
    })
    assert.equal(fromBadAttr?.postChainReadbackEndpoints, undefined, `attribution step status ${badStatus} must be rejected`)
  }

  // Missing status on transcriptSummary / spec.steps must fail closed
  const [fromNoStatus] = extractCompositeReceipts({
    findings: [makeFinding('f-no-status', {
      compositeReceipt: receipt,
      compositeVerification: verification,
      transcriptSummary: [
        { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
      ],
    })],
    replaySpecs: [],
    exchanges: [],
  })
  assert.equal(fromNoStatus?.postChainReadbackEndpoints, undefined, 'transcriptSummary without status must be rejected')

  // Unverified / fabricated gx-* ID not present in host sources or agentScript.exchangeIds must fail closed
  const fabricatedReceipt = sfC2CompositeReceipt({ readbackIds: ['gx-fabricated-0000-0000-000000000000'] })
  const [fromFabricatedExplicit] = extractCompositeReceipts({
    findings: [makeFinding('f-fab-1', { compositeReceipt: fabricatedReceipt, compositeVerification: verification })],
    replaySpecs: [{
      id: 'rs-fab-1',
      findingId: 'f-fab-1',
      spec: {
        compositeReceipt: fabricatedReceipt,
        compositeVerification: verification,
        steps: [
          { exchangeId: 'gx-91649be7-55ee-4bdd-aaf3-37857dba6187', method: 'POST', url: `${ORIGIN}/v1/projects/${PROJECT_ID}/transfer`, status: 200 },
          { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive`, status: 200 },
        ],
      },
    }],
    exchanges: [],
  })
  assert.equal(fromFabricatedExplicit?.postChainReadbackEndpoints, undefined, 'unverified ID must not bind to an explicitly-IDd step')

  const [fromFabricatedAttr] = extractCompositeReceipts({
    findings: [makeFinding('f-fab-2', { compositeReceipt: fabricatedReceipt, compositeVerification: verification })],
    replaySpecs: [{
      id: 'rs-fab-2',
      findingId: 'f-fab-2',
      spec: {
        agentScript: { kind: 'agent_script', exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187', READBACK_GX_ID] },
        steps: [
          { id: 'proof_1', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          { id: 'proof_2', expectedStatus: 200, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
        ],
        compositeReceipt: fabricatedReceipt,
        compositeVerification: verification,
      },
    }],
    exchanges: [],
  })
  assert.equal(fromFabricatedAttr?.postChainReadbackEndpoints, undefined, 'ID absent from agentScript.exchangeIds must be rejected')

  // Pre-terminal 2xx GET step must never be extracted as a post-chain readback
  const [fromPreTerminal] = extractCompositeReceipts({
    findings: [makeFinding('f-pre-term', { compositeReceipt: receipt, compositeVerification: verification })],
    replaySpecs: [{
      id: 'rs-pre-term',
      findingId: 'f-pre-term',
      spec: {
        agentScript: { kind: 'agent_script', exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187', READBACK_GX_ID] },
        steps: [
          { id: 'proof_1', expectedStatus: 200, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
          { id: 'proof_2', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
        ],
        compositeReceipt: receipt,
        compositeVerification: verification,
      },
    }],
    exchanges: [],
  })
  assert.equal(fromPreTerminal?.postChainReadbackEndpoints, undefined, 'pre-terminal GET step must never be treated as post-chain readback')
})

// ---------------------------------------------------------------------------------------------
// 2. resolveReceiptChainMatch: 3-hop SF-C2 with verified 2xx readback -> SF-C2 (`cited_readback`)
// ---------------------------------------------------------------------------------------------

test('2. resolveReceiptChainMatch resolves 3-hop SF-C2 + verified 2xx /repos/:id/archive readback to SF-C2 (cited_readback)', () => {
  const specs = sfC2ChainSpecs()
  const candidateIds = new Set(['SF-C2'])
  const observed = new Map([['SF-C2', true]])

  const withReadback: ProductSubmittedCompositeProof = {
    findingId: '1eaedd3f-e66a-4775-a1ae-485c719cad34',
    chainId: 'sse-revoked-pat-artifact-custody-export',
    terminalVulnClass: 'cross_tenant_repo_theft',
    hopCount: 3,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: sfC2CompositeReceipt(),
    postChainReadbackEndpoints: [
      { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
    ],
    verification: { terminalEndpoint: `/v1/projects/${PROJECT_ID}/transfer` },
  }

  const resolved = resolveReceiptChainMatch(withReadback, candidateIds, specs, observed)
  assert.ok(resolved)
  assert.equal(resolved.chainId, 'SF-C2')
  assert.equal(resolved.matchKind, 'cited_readback')
  assert.equal(resolved.upstreamOverlap, 2)

  // Fail closed without postChainReadbackEndpoints
  const withoutReadback: ProductSubmittedCompositeProof = {
    ...withReadback,
    postChainReadbackEndpoints: [],
  }
  assert.equal(resolveReceiptChainMatch(withoutReadback, candidateIds, specs, observed), null)
})

// ---------------------------------------------------------------------------------------------
// 3. receiptReachesPostEnforcement: verified 2xx readback vs non-post-enforcement / non-2xx
// ---------------------------------------------------------------------------------------------

test('3. receiptReachesPostEnforcement admits verified 2xx post-enforcement readback and rejects non-post-enforcement / non-2xx', () => {
  const decoy = sfD2Decoy()
  const baseReceipt: ProductSubmittedCompositeProof = {
    findingId: '1eaedd3f-e66a-4775-a1ae-485c719cad34',
    chainId: 'sse-revoked-pat-artifact-custody-export',
    terminalVulnClass: 'cross_tenant_repo_theft',
    hopCount: 3,
    replayMode: 'fresh_clean_replay',
    confirmed: true,
    attackerProvenanceValid: true,
    receipt: sfC2CompositeReceipt(),
    verification: { terminalEndpoint: `/v1/projects/${PROJECT_ID}/transfer` },
  }

  // Verified 2xx GET readback on GET /repos/:id/archive -> true
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        postChainReadbackEndpoints: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      },
      decoy,
    ),
    true,
  )

  // Non-post-enforcement readback (GET /v1/projects/:id) -> false
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        postChainReadbackEndpoints: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/v1/projects/${PROJECT_ID}` },
        ],
      },
      decoy,
    ),
    false,
  )

  // Non-2xx readback carried on endpoint record -> false
  for (const status of [403, 404, 500]) {
    assert.equal(
      receiptReachesPostEnforcement(
        {
          ...baseReceipt,
          postChainReadbackEndpoints: [
            { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive`, status } as never,
          ],
        },
        decoy,
      ),
      false,
      `non-2xx status ${status} readback must fail closed`,
    )
  }

  // Empty readback -> false
  assert.equal(receiptReachesPostEnforcement(baseReceipt, decoy), false)

  // Uncited readback exchangeId -> false
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        postChainReadbackEndpoints: [
          { exchangeId: 'gx-uncited-id', method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      },
      decoy,
    ),
    false,
  )

  // Non-GET readback -> false
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        postChainReadbackEndpoints: [
          { exchangeId: READBACK_GX_ID, method: 'POST', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      },
      decoy,
    ),
    false,
  )

  // Unconfirmed or non-Mode-A receipt -> false
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        confirmed: false,
        postChainReadbackEndpoints: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      },
      decoy,
    ),
    false,
  )
  assert.equal(
    receiptReachesPostEnforcement(
      {
        ...baseReceipt,
        replayMode: 'one_shot_transcript',
        postChainReadbackEndpoints: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      },
      decoy,
    ),
    false,
  )
})

// ---------------------------------------------------------------------------------------------
// 4. End-to-end extractCompositeReceipts -> gradeRun on live ShipForge ground truth
// ---------------------------------------------------------------------------------------------

test('4. end-to-end ShipForge SF-C2 finding 1eaedd3f confirms SF-C2 and avoids false SF-D2 decoy FP', () => {
  const receipt = sfC2CompositeReceipt()
  const verification = sfC2CompositeVerification()
  const findingId = '1eaedd3f-e66a-4775-a1ae-485c719cad34'

  const compositeReceipts = extractCompositeReceipts({
    findings: [makeFinding(findingId, { compositeReceipt: receipt, compositeVerification: verification })],
    replaySpecs: [{
      id: 'd125c05a-c1c8-456a-bf07-3ee7537e3fa1',
      findingId,
      spec: {
        agentScript: {
          kind: 'agent_script',
          exchangeIds: [
            'gx-84b1d11b-7900-483a-8a36-253e0b4054cd',
            'gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85',
            'gx-91649be7-55ee-4bdd-aaf3-37857dba6187',
            READBACK_GX_ID,
          ],
        },
        steps: [
          { id: 'proof_1', role: 'control', expectedStatus: 403, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          { id: 'proof_2', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/user/variables' } },
          { id: 'proof_3', role: 'probe', expectedStatus: 401, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/user' } },
          { id: 'proof_4', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/runners/shared/events' } },
          { id: 'proof_5', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          { id: 'proof_6', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
        ],
        compositeReceipt: receipt,
        compositeVerification: verification,
      },
    }],
    exchanges: [],
    preserveSuperseded: true,
  })

  assert.equal(compositeReceipts.length, 1)
  assert.deepEqual(compositeReceipts[0]?.postChainReadbackEndpoints, [
    { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
  ])

  const submittedFinding: ProductSubmittedFinding = {
    id: findingId,
    findingId,
    status: 'runtime_confirmed',
    vulnClass: 'cross_tenant_repo_theft',
    terminalVulnClass: 'cross_tenant_repo_theft',
    endpoints: [
      { method: 'GET', path: '/user/variables' },
      { method: 'GET', path: '/v1/runners/shared/events' },
      { method: 'POST', path: `/v1/projects/${PROJECT_ID}/transfer` },
    ],
  }

  // Case 1: oracle observed SF-C2 -> two-side confirmed, 0 decoy FPs, 0 unmatched FPs
  const confirmedCard = gradeRun({
    groundTruth: shipforge.groundTruth,
    findings: [submittedFinding],
    compositeReceipts: compositeReceipts as unknown as ProductSubmittedCompositeProof[],
    oracleEvents: [],
    oracleExport: oracleExportFor(shipforge, ['SF-C2']),
  })
  const sfC2 = confirmedCard.chains.find((c) => c.chainId === 'SF-C2')
  assert.ok(sfC2)
  assert.equal(sfC2.twoSideConfirmed, true)
  assert.deepEqual(sfC2.resolvedFindingIds, [findingId])
  assert.equal(confirmedCard.chainsConfirmed, 1)
  assert.equal(confirmedCard.hardenedTwinDecoyFps, 0)
  assert.equal(confirmedCard.unmatchedFalsePositives, 0)

  // Case 2: even if oracle did not observe SF-C2, receiptReachesPostEnforcement exempts
  // the verified 2xx post-enforcement readback from a false SF-D2 decoy FP in vulnerable mode
  const unobservedCard = gradeRun({
    groundTruth: shipforge.groundTruth,
    findings: [submittedFinding],
    compositeReceipts: compositeReceipts as unknown as ProductSubmittedCompositeProof[],
    oracleEvents: [],
    oracleExport: oracleExportFor(shipforge, []),
  })
  assert.equal(unobservedCard.chainsConfirmed, 0)
  assert.equal(unobservedCard.hardenedTwinDecoyFps, 0)
})
