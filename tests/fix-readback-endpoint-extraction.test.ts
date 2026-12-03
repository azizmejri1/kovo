/**
 * Stream E (`agents/fix-readback-endpoint-extraction`): regression guards for the
 * post-chain readback plumbing bug proven from `89bc3823` Dev WB ShipForge `SF-C2` forensics:
 *
 *  1. `extractCompositeReceipts` (`tests/fixtures/multihop-compat/receipts.ts`):
 *     - Resolves `gx-*` `postChainReadbackExchangeIds` across all host-persisted exchange sources
 *       (`input.exchanges`, `replay_spec.spec.steps`, `transcriptSummary`, `evidence.exchanges`,
 *       and `postChainReadbackEndpoints`), including `agentProofAttributionSpec` (`proof_1..proof_N`)
 *       rows when `broker_exchanges` (`detail.exchangesSummary`) stores 0 `gx-*` rows.
 *     - Strictly enforces HTTP 2xx (`200 <= status < 300`) and valid `{ method, pathAndQuery }`;
 *       rejects 403/404/500, missing status on spec/transcript sources, and unverified/fabricated IDs.
 *
 * (The `resolveReceiptChainMatch` / `receiptReachesPostEnforcement` grader guards were retired with
 * `benchmarks/multihop-saas/run.ts` in Benchmarks v2 P2; `extractCompositeReceipts` now lives in the
 * `tests/fixtures/multihop-compat/receipts.ts` fixture.)
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractCompositeReceipts } from './fixtures/multihop-compat/receipts.ts'
import type { Finding } from '../src/domain.ts'

const ORIGIN = 'http://127.0.0.1:4987'
const PROJECT_ID = '40296ea3-db21-b4be-f5c6-534a8dca6c19'
const READBACK_GX_ID = 'gx-e2528394-ce53-4407-8970-bad51a1eda74'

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

