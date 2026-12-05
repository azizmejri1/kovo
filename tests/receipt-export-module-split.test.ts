/**
 * `receipt-export.ts` is a facade over cohesive `app/export/receipt-export-*.ts` sub-modules:
 * public types, shared scrub/digest primitives, signing-key custody, composite DAG records,
 * composite patch-retest resolution, and single-hop record pieces. This suite locks the facade's
 * runtime surface (re-exports are the sub-module definitions, not copies) and smoke-checks a
 * signed composite bundle round trip plus patch-retest resolution across the module seams.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, test } from 'node:test'

import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { canonicalJson } from '../src/server/core/scope/policy.ts'
import * as facade from '../src/server/receipt-export.ts'
import type { ProofReceiptExportPayload } from '../src/server/receipt-export.ts'
import { sha256Hex } from '../src/server/app/export/receipt-export-common.ts'
import * as compositeModule from '../src/server/app/export/receipt-export-composite.ts'
import * as retestModule from '../src/server/app/export/receipt-export-retest.ts'
import * as signingModule from '../src/server/app/export/receipt-export-signing.ts'

const FACADE_RUNTIME_EXPORTS = [
  'buildCommandHint',
  'buildPortableCompositeReceiptRecord',
  'exportRunReceiptBundle',
  'extractStoreCompositeReceipts',
  'getReceiptSigningPublicKey',
  'isPortableCompositeReceiptRecord',
  'loadOrCreateReceiptSigningKeyPair',
  'loadRetestCompositeArtifacts',
  'orderCompositeHops',
  'verifyProofReceiptBundle',
]

const SECRET = 'receipt-export-split-hmac-secret'
const ORIGIN = 'https://app.example.test'

function compositeFixture(): CompositeProofReceipt {
  const hop = (hopId: string, produced: string[], consumed: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/${hopId}` },
    exchangeIds: [`ex-${hopId}`],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `benign canary delta for ${hopId}`,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  return {
    chainId: 'chain-split-1',
    terminalVulnClass: 'dual_tenant_abac',
    // Declared out of topological order: export must order hops by causal edges.
    hops: [hop('hop-2', [], ['cap:a']), hop('hop-1', ['cap:a'], [])],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop-1',
        toHopId: 'hop-2',
        capabilityHandle: 'cap:a',
        sourceExchangeId: 'ex-hop-1',
        targetExchangeId: 'ex-hop-2',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop-2',
      summary: 'control vs. variant differential',
      claimedImpact: 'control vs. variant differential',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function signHmacBundle(payload: ProofReceiptExportPayload) {
  const payloadSha256 = sha256Hex(canonicalJson(payload))
  const algorithm = 'hmac-sha256' as const
  const bytes = signingModule.payloadSigningBytes(payload, payloadSha256, {
    algorithm,
    keyId: 'k1',
  })
  const signature = createHmac('sha256', SECRET).update(bytes).digest('base64url')
  return { payload, payloadSha256, algorithm, keyId: 'k1', signature }
}

describe('receipt-export module split', () => {
  test('facade exposes exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('facade re-exports are the sub-module definitions', () => {
    assert.strictEqual(facade.orderCompositeHops, compositeModule.orderCompositeHops)
    assert.strictEqual(
      facade.buildPortableCompositeReceiptRecord,
      compositeModule.buildPortableCompositeReceiptRecord,
    )
    assert.strictEqual(
      facade.isPortableCompositeReceiptRecord,
      compositeModule.isPortableCompositeReceiptRecord,
    )
    assert.strictEqual(
      facade.extractStoreCompositeReceipts,
      retestModule.extractStoreCompositeReceipts,
    )
    assert.strictEqual(
      facade.loadRetestCompositeArtifacts,
      retestModule.loadRetestCompositeArtifacts,
    )
    assert.strictEqual(
      facade.loadOrCreateReceiptSigningKeyPair,
      signingModule.loadOrCreateReceiptSigningKeyPair,
    )
  })

  test('signed composite bundle round-trips through facade verification', () => {
    const record = facade.buildPortableCompositeReceiptRecord(
      { receipt: compositeFixture(), compositeVerdict: 'fixed', patchBrokeHopId: 'hop-2' },
      { secrets: [], zdr: false },
    )
    assert.deepEqual(
      record.hops.map(h => h.hopId),
      ['hop-1', 'hop-2'],
    )
    assert.equal(record.patchRetestVerdict, 'fixed')
    assert.equal(record.patchBrokeHopId, 'hop-2')
    assert.equal(facade.isPortableCompositeReceiptRecord(record), true)

    const payload = {
      schemaVersion: 1,
      exportedAt: new Date(0).toISOString(),
      runId: 'run-split',
      tenantId: 'tenant-split',
      zdrRedacted: false,
      receiptCount: 0,
      records: [],
      compositeReceipts: [record],
      coverageGaps: {},
    } as unknown as ProofReceiptExportPayload
    const bundle = signHmacBundle(payload)
    assert.deepEqual(facade.verifyProofReceiptBundle(bundle, { secret: SECRET }), {
      valid: true,
      verifiedRecords: 0,
      verifiedCompositeRecords: 1,
    })

    const tampered = signHmacBundle({
      ...payload,
      compositeReceipts: [{ ...record, terminalVulnClass: 'other_class' }],
    })
    const result = facade.verifyProofReceiptBundle(tampered, { secret: SECRET })
    assert.equal(result.valid, false)
    assert.match(result.reason ?? '', /Composite receipt SHA-256 mismatch/)
  })

  test('patch-retest resolution fails closed across the retest seam', () => {
    type Specs = Parameters<typeof facade.extractStoreCompositeReceipts>[0]
    type Retests = Parameters<typeof facade.extractStoreCompositeReceipts>[1]
    const specs = [
      { findingId: 'f-1', proofReceipt: { compositeReceipt: compositeFixture() } },
    ] as unknown as Specs
    const retests = [
      {
        id: 'rt-old',
        findingId: 'f-1',
        createdAt: 1,
        verdict: 'fixed',
        summary: 'patchBrokeHopId: hop-1',
        evidenceIds: [],
        exchangeIds: [],
      },
      {
        id: 'rt-new',
        findingId: 'f-1',
        createdAt: 2,
        verdict: 'reproduced',
        summary: 'still reproduces',
        evidenceIds: [],
        exchangeIds: [],
        compositeVerdict: 'still_vulnerable',
        patchBrokeHopId: 'hop-2',
      },
    ] as unknown as Retests
    const [extracted] = facade.extractStoreCompositeReceipts(specs, retests)
    assert.ok(extracted)
    assert.equal(extracted.compositeVerdict, 'still_vulnerable')
    assert.equal(extracted.patchRetestVerdict, 'reproduced')
    assert.equal(extracted.patchBrokeHopId, undefined)

    const proofs = retestModule.buildPortablePatchRetests(retests ?? [], new Map(), [], false)
    assert.deepEqual(
      proofs.map(p => [p.retestId, p.verdict, p.patchBrokeHopId]),
      [
        ['rt-old', 'fixed', undefined],
        ['rt-new', 'reproduced', null],
      ],
    )
  })
})
