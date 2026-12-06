/**
 * `receipt-export.ts` is a facade over cohesive `app/export/receipt-export-*.ts` sub-modules:
 * public types, shared scrub/digest primitives, signing-key custody, composite DAG records,
 * composite patch-retest resolution, and single-hop record pieces. This suite locks the facade's
 * runtime surface (re-exports are the sub-module definitions, not copies) and smoke-checks a
 * signed composite bundle round trip plus patch-retest resolution across the module seams.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { canonicalJson } from '../src/server/core/scope/policy.ts'
import * as facade from '../src/server/receipt-export.ts'
import type { ProofReceiptExportPayload } from '../src/server/receipt-export.ts'
import { sha256Hex } from '../src/server/app/export/receipt-export-common.ts'
import * as compositeModule from '../src/server/app/export/receipt-export-composite.ts'
import * as retestModule from '../src/server/app/export/receipt-export-retest.ts'
import * as signingModule from '../src/server/app/export/receipt-export-signing.ts'
import { findings as findingsTable, replaySpecs } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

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

function compositeFixture(chainId = 'chain-split-1', hopOrigin = ORIGIN): CompositeProofReceipt {
  const hop = (hopId: string, produced: string[], consumed: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: hopOrigin, method: 'GET', pathAndQuery: `/api/${hopId}` },
    exchangeIds: [`ex-${hopId}`],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `benign canary delta for ${hopId}`,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  return {
    chainId,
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

const OUT_OF_SCOPE_ORIGIN = 'https://unapproved.example.test'

interface CompositeFindingSeed {
  chainId: string
  status?: 'confirmed' | 'needs_review'
  goalRevision?: number
  supersededBy?: string
  hopOrigin?: string
}

function seedScopedRun(storage: Store) {
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'composite export gate',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'composite receipt export gate',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 1,
    budgetRequests: 10,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const assets = storage.run(runId).candidates.filter(c => c.origin === ORIGIN)
  storage.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: assets.map(a => a.id),
    consent: true,
    capabilityTier: 2,
  })
  const worker = storage.makeWorker(
    storage.run(runId),
    'investigation',
    assets[0]!,
    'Probe',
    'gate',
  )
  const seed = (s: CompositeFindingSeed): string => {
    const findingId = randomUUID()
    const specId = randomUUID()
    const status = s.status ?? 'confirmed'
    const goalRevision = s.goalRevision ?? 0
    storage.db
      .insert(replaySpecs)
      .values({
        id: specId,
        runId,
        findingId,
        assignmentId: worker.id,
        scopeRevision: 1,
        goalRevision,
        spec: { kind: 'idor', origin: ORIGIN, pathAndQuery: '/api/hop-2' } as never,
        specSha256: createHash('sha256').update(specId).digest('hex'),
        sourceOrigins: [ORIGIN],
        lastVerificationDiff: {
          verdict: status === 'confirmed' ? 'confirmed' : 'inconclusive',
        } as never,
        proofReceipt: { compositeReceipt: compositeFixture(s.chainId, s.hopOrigin) } as never,
        createdAt: 1_765_000_000_000,
      })
      .run()
    storage.db
      .insert(findingsTable)
      .values({
        id: findingId,
        runId,
        assetId: assets[0]!.id,
        goalRevision,
        checkId: 'chain',
        caseId: `case-${findingId}`,
        findingKind: 'multi_step_chain',
        replaySpecId: specId,
        sourceOrigins: [ORIGIN],
        status,
        origin: ORIGIN,
        ...(s.supersededBy ? { supersededByFindingId: s.supersededBy } : {}),
        fingerprintHash: createHash('sha256').update(findingId).digest('hex'),
        finding: {
          id: findingId,
          title: `composite ${s.chainId}`,
          severity: 'high',
          category: 'broken-access-control',
          origin: ORIGIN,
          status,
          reason: 'control vs. variant differential',
          exchangeIds: [],
          evidenceIds: [],
        } as never,
      })
      .run()
    return findingId
  }
  return { runId, seed }
}

describe('receipt-export composite gate', () => {
  test('store composites follow the single-hop view gate and never collide on chainId', () => {
    const dir = mkdtempSync(join(tmpdir(), 'receipt-composite-gate-'))
    const storage = new Store(join(dir, 'data'))
    try {
      const { runId, seed } = seedScopedRun(storage)
      const sharedA = seed({ chainId: 'chain-shared' })
      const sharedB = seed({ chainId: 'chain-shared' })
      seed({ chainId: 'chain-unconfirmed', status: 'needs_review' })
      seed({ chainId: 'chain-superseded', supersededBy: sharedA })
      seed({ chainId: 'chain-stale-goal', goalRevision: 7 })
      const hopEscape = seed({ chainId: 'chain-hop-out-of-scope', hopOrigin: OUT_OF_SCOPE_ORIGIN })

      const bundle = facade.exportRunReceiptBundle(storage, runId, {
        signing: { algorithm: 'hmac-sha256', secret: SECRET },
        compositeReceipts: [
          {
            findingId: sharedA,
            receipt: compositeFixture('chain-supplied-out-of-scope', OUT_OF_SCOPE_ORIGIN),
          },
        ],
        now: 1_765_000_000_000,
      })
      const composites = bundle.payload.compositeReceipts ?? []
      assert.deepEqual(
        composites.map(c => [c.chainId, c.findingId]),
        [
          ['chain-shared', sharedA],
          ['chain-shared', sharedB],
        ].sort((a, b) => a[1]!.localeCompare(b[1]!)),
      )
      // The hop-escape finding's own origin is in scope, so its single-hop record survives; only its
      // composite (with an unapproved hop origin) is dropped.
      assert.deepEqual(
        new Set(bundle.payload.records.map(r => r.findingId)),
        new Set([sharedA, sharedB, hopEscape]),
      )
      assert.deepEqual(facade.verifyProofReceiptBundle(bundle, { secret: SECRET }), {
        valid: true,
        verifiedRecords: 3,
        verifiedCompositeRecords: 2,
      })

      // A finding-scoped explicit override still replaces its own store composite only.
      const overridden = facade.exportRunReceiptBundle(storage, runId, {
        signing: { algorithm: 'hmac-sha256', secret: SECRET },
        compositeReceipts: [
          {
            findingId: sharedA,
            receipt: compositeFixture('chain-shared'),
            compositeVerdict: 'fixed',
          },
        ],
        now: 1_765_000_000_000,
      })
      const byFinding = new Map(
        (overridden.payload.compositeReceipts ?? []).map(c => [c.findingId, c]),
      )
      assert.equal(byFinding.size, 2)
      assert.equal(byFinding.get(sharedA)?.patchRetestVerdict, 'fixed')
      assert.notEqual(byFinding.get(sharedB)?.patchRetestVerdict, 'fixed')
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
