/**
 * Stream I (`agents/fix-secondary-receipt-preservation`): regression guards for symmetric
 * `evidence.secondaryCompositeReceipts[]` preservation across all dedup/merge paths in
 * `FindingsRepository` (`upsertChainFinding` / `updateProposedFinding`) and multi-spec
 * post-chain readback resolution in `extractCompositeReceipts`.
 *
 * Covers the proven `27ee13ba` NexusIAM Dev WB audit bugs:
 *  1. Existing 2-edge finding (`PATCH /v1/scim/users/:id`) receives incoming 1-edge confirmed
 *     receipt with verified 2xx `GET /v1/audit/vault` readback via `fingerprintHash` AND via
 *     `RootViolationEdge` quotient -> existing stays primary AND incoming receipt is preserved
 *     in `evidence.secondaryCompositeReceipts[]` (never `[]`), idempotently, with `replaySpecId`
 *     and verified 2xx readbacks attached, and both `replay_specs` rows stay linked to the finding.
 *  2. Incoming richer finding (`NX-C4`) overwrites primary (`NX-C2`, `POST /invites/redeem ->
 *     GET /v1/exports/:id/result`) on `fingerprintHash` collision -> displaced existing confirmed
 *     receipt is symmetrically preserved in `evidence.secondaryCompositeReceipts[]`.
 *  3. Bounds (`<= 8`) and fail-closed rejection of unconfirmed (`confirmed: false`) receipts.
 *  4. `extractCompositeReceipts` extracts BOTH primary and secondary receipts and resolves
 *     `postChainReadbackExchangeIds` across ALL `replay_specs` rows for the finding, the
 *     secondary's embedded `replaySpecId`, `postChainReadbackEndpoints`, and `transcriptSummary`,
 *     strictly requiring HTTP 2xx.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { Store } from '../src/server/store.ts'
import { extractCompositeReceipts } from './fixtures/multihop-compat/receipts.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4991'
type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

async function setupStore(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-secondary-receipt-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* best-effort */ }
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], environment: 'local-lab', tier: 3 })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'secondary receipt preservation')
  return { storage, run, worker, assetId: run.candidates[0]!.id }
}

function makeVerification(chainId: string, terminalEndpoint: string, hopCount: number, verifiedEdges: string[], confirmed = true) {
  return {
    confirmed,
    chainId,
    terminalVulnClass: 'privilege_escalation',
    replayMode: 'fresh_clean_replay' as const,
    modeBVerified: false,
    hopCount,
    verifiedEdges,
    reason: confirmed ? `CompositeProofReceipt confirmed (${hopCount} hops).` : 'Failed verification.',
    terminalEndpoint,
  }
}

function scimReceipt(opts: {
  chainId: string
  edgeCount: 1 | 2
  readbackIds?: string[]
  userId?: string
}): CompositeProofReceipt {
  const userId = opts.userId ?? 'u-victim-1'
  const edges = opts.edgeCount === 2
    ? [
        { kind: 'credential_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:scim:tok' },
        { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:scim:uid' },
      ]
    : [{ kind: 'credential_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:scim:tok' }]
  return {
    chainId: opts.chainId,
    terminalVulnClass: 'privilege_escalation',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/scim/tokens' },
        exchangeIds: [`${opts.chainId}-h1`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'minted scim token',
        producedCapabilities: ['cap:scim:tok', 'cap:scim:uid'],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: `/v1/scim/users/${userId}` },
        exchangeIds: [`${opts.chainId}-h2`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'promoted user role',
        producedCapabilities: [],
        consumedCapabilities: ['cap:scim:tok'],
      },
    ],
    causalEdges: edges,
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact: 'Cross-tenant SCIM escalation.',
      summary: 'Cross-tenant SCIM escalation.',
      terminalExchangeId: `${opts.chainId}-h2`,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: opts.readbackIds ?? [],
    },
  } as unknown as CompositeProofReceipt
}

function createConfirmedSpec(
  ctx: Awaited<ReturnType<typeof setupStore>>,
  findingId: string,
  receipt: CompositeProofReceipt,
  verification: ReturnType<typeof makeVerification>,
  extraSpec?: Record<string, unknown>,
) {
  const spec = {
    version: 1,
    kind: 'http_chain',
    steps: [],
    compositeReceipt: receipt,
    compositeVerification: verification,
    ...(extraSpec ?? {}),
  } as unknown as DeclarativeReplaySpec
  return ctx.storage.createReplaySpec(ctx.run, ctx.worker, findingId, spec, [ORIGIN], {
    initialAttemptCount: 1,
    verifiedInline: true,
    proof: {
      replaySpecId: '',
      findingId,
      verdict: 'confirmed',
      runtime: 'ts',
      scriptSha256: randomUUID().replace(/-/g, ''),
      artifactId: randomUUID(),
      receipt: {
        compositeReceipt: receipt,
        compositeVerification: verification,
      } as unknown as never,
      createdAt: Date.now(),
    },
  })
}

function makeChainFinding(opts: {
  id: string
  fingerprintHash: string
  receipt: CompositeProofReceipt
  verification: ReturnType<typeof makeVerification>
  hopActors?: Record<string, string | null>
  hopPrincipals?: Record<string, string | null>
  terminalEndpoint: string
  extraEvidence?: Record<string, unknown>
}): EvidenceFinding {
  return {
    id: opts.id,
    origin: ORIGIN,
    title: `Chain ${opts.receipt.chainId}`,
    status: 'confirmed',
    severity: 'critical',
    category: 'broken-access-control',
    cwe: 'CWE-269',
    reason: `Confirmed ${opts.receipt.chainId}`,
    remediation: 'Enforce tenant authorization.',
    impact: 'Privilege escalation.',
    confidence: 'high',
    verification: `ProofReceipt (Composite) ${opts.receipt.chainId}`,
    evidenceIds: [`ev-${opts.id}`],
    exchangeIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    fingerprintHash: opts.fingerprintHash,
    evidence: {
      compositeReceipt: opts.receipt,
      compositeVerification: opts.verification,
      ...(opts.hopActors ? { hopActors: opts.hopActors } : {}),
      ...(opts.hopPrincipals ? { hopPrincipals: opts.hopPrincipals } : {}),
      terminalEndpoint: opts.terminalEndpoint,
      hopCount: opts.receipt.hops.length,
      multiStepChain: true,
      ...(opts.extraEvidence ?? {}),
    },
  } as unknown as EvidenceFinding
}

// ---------------------------------------------------------------------------------------------
// 1. fingerprintHash dedup: existing 2-edge stays primary, incoming 1-edge + vault readback preserved
// ---------------------------------------------------------------------------------------------

test('1. fingerprintHash dedup: existing 2-edge stays primary AND incoming 1-edge vault readback receipt is preserved (never [])', async t => {
  const ctx = await setupStore(t)
  const sharedFp = 'fp-scim-users-patch'
  const vaultGxId = 'gx-audit-vault-200-a'

  const existingId = randomUUID()
  const existingReceipt = scimReceipt({ chainId: 'nx-scim-2edge', edgeCount: 2 })
  const existingVer = makeVerification('nx-scim-2edge', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2:cred', 'h1->h2:val'])
  const existingSpec = createConfirmedSpec(ctx, existingId, existingReceipt, existingVer)
  const existingSaved = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: existingId,
      fingerprintHash: sharedFp,
      receipt: existingReceipt,
      verification: existingVer,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    existingSpec.id,
    [ORIGIN],
  ) as EvidenceFinding

  const incomingId = randomUUID()
  const incomingReceipt = scimReceipt({ chainId: 'nx-c1-vault-readback', edgeCount: 1, readbackIds: [vaultGxId] })
  const incomingVer = makeVerification('nx-c1-vault-readback', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2:cred'])
  const incomingSpec = createConfirmedSpec(ctx, incomingId, incomingReceipt, incomingVer, {
    steps: [
      { exchangeId: 'nx-c1-vault-readback-h1', method: 'POST', url: `${ORIGIN}/v1/scim/tokens`, status: 200 },
      { exchangeId: 'nx-c1-vault-readback-h2', method: 'PATCH', url: `${ORIGIN}/v1/scim/users/u-victim-1`, status: 200 },
      { exchangeId: vaultGxId, method: 'GET', url: `${ORIGIN}/v1/audit/vault?limit=10`, status: 200 },
    ],
  })

  const merged = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: incomingId,
      fingerprintHash: sharedFp,
      receipt: incomingReceipt,
      verification: incomingVer,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    incomingSpec.id,
    [ORIGIN],
  ) as EvidenceFinding

  assert.equal(merged.id, existingSaved.id, 'deduped onto surviving existing finding')
  assert.equal(merged.replaySpecId, existingSpec.id, 'stronger 2-edge existing receipt stays primary')
  assert.equal((merged.evidence?.compositeReceipt as CompositeProofReceipt)?.chainId, 'nx-scim-2edge')

  const secondaries = merged.evidence?.secondaryCompositeReceipts as Array<Record<string, unknown>> | undefined
  assert.ok(Array.isArray(secondaries) && secondaries.length === 1, 'incoming vault receipt must be preserved in secondaryCompositeReceipts[] (never [])')
  assert.equal(secondaries[0]!.chainId, 'nx-c1-vault-readback')
  assert.equal(secondaries[0]!.replaySpecId, incomingSpec.id)
  assert.deepEqual(secondaries[0]!.postChainReadbackEndpoints, [
    { exchangeId: vaultGxId, method: 'GET', pathAndQuery: '/v1/audit/vault', status: 200 },
  ])

  // Idempotent: re-upserting the same incoming receipt does not duplicate the secondary entry.
  const again = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: randomUUID(),
      fingerprintHash: sharedFp,
      receipt: incomingReceipt,
      verification: incomingVer,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    incomingSpec.id,
    [ORIGIN],
  ) as EvidenceFinding
  assert.equal((again.evidence?.secondaryCompositeReceipts as unknown[])?.length, 1, 'idempotent: never duplicated')

  // Both replay_specs rows remain linked to the surviving finding.
  const specsForFinding = ctx.storage.listReplaySpecsForFinding(ctx.run.id, merged.id)
  assert.deepEqual(
    specsForFinding.map(s => s.id).sort(),
    [existingSpec.id, incomingSpec.id].sort(),
    'both primary and secondary replay_specs must remain linked to the surviving finding',
  )
})

// ---------------------------------------------------------------------------------------------
// 2. RootViolationEdge quotient dedup: distinct fingerprintHash, shared host-anchored root
// ---------------------------------------------------------------------------------------------

test('2. RootViolationEdge quotient dedup: existing stays primary AND incoming vault readback receipt is preserved', async t => {
  const ctx = await setupStore(t)
  const vaultGxId = 'gx-audit-vault-quotient-200'
  const hopActors = { h1: 'member_a', h2: 'cap:h1:scim_tok' }
  const hopPrincipals = { h1: 'principal:org_a:member', h2: 'principal:org_b:admin' }

  const existingId = randomUUID()
  const existingReceipt = scimReceipt({ chainId: 'nx-root-primary', edgeCount: 2 })
  const existingVer = makeVerification('nx-root-primary', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2:cred', 'h1->h2:val'])
  const existingSpec = createConfirmedSpec(ctx, existingId, existingReceipt, existingVer)
  ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: existingId,
      fingerprintHash: 'fp-quotient-primary',
      receipt: existingReceipt,
      verification: existingVer,
      hopActors,
      hopPrincipals,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    existingSpec.id,
    [ORIGIN],
  )

  // Distinct fingerprintHash & lateral terminal endpoint, same anchored root mint -> matches via RootViolationEdge quotient.
  const incomingId = randomUUID()
  const incomingReceipt: CompositeProofReceipt = {
    chainId: 'nx-root-lateral-vault',
    terminalVulnClass: 'privilege_escalation',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/scim/tokens' },
        exchangeIds: ['nx-root-lateral-h1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'minted scim token',
        producedCapabilities: ['cap:h1:scim_tok'],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/scim/groups' },
        exchangeIds: ['nx-root-lateral-h2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'listed privileged groups',
        producedCapabilities: [],
        consumedCapabilities: ['cap:h1:scim_tok'],
      },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:h1:scim_tok' }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact: 'Read vault after SCIM root mint.',
      summary: 'Read vault after SCIM root mint.',
      terminalExchangeId: 'nx-root-lateral-h2',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [vaultGxId],
    },
  } as unknown as CompositeProofReceipt
  const incomingVer = makeVerification('nx-root-lateral-vault', 'GET /v1/scim/groups', 2, ['h1->h2:val'])
  const incomingSpec = createConfirmedSpec(ctx, incomingId, incomingReceipt, incomingVer, {
    transcriptSummary: [
      { exchangeId: vaultGxId, method: 'GET', pathAndQuery: '/v1/audit/vault', status: 200 },
    ],
  })

  const merged = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: incomingId,
      fingerprintHash: 'fp-quotient-lateral-distinct',
      receipt: incomingReceipt,
      verification: incomingVer,
      hopActors,
      hopPrincipals,
      terminalEndpoint: 'GET /v1/scim/groups',
    }),
    incomingSpec.id,
    [ORIGIN],
  ) as EvidenceFinding

  assert.equal(merged.id, existingId, 'collapsed onto existing finding via RootViolationEdge quotient')
  assert.equal((merged.evidence?.compositeReceipt as CompositeProofReceipt)?.chainId, 'nx-root-primary', 'higher-impact PATCH write stays primary')
  const secondaries = merged.evidence?.secondaryCompositeReceipts as Array<Record<string, unknown>> | undefined
  assert.ok(Array.isArray(secondaries) && secondaries.length === 1, 'lateral incoming receipt preserved in secondaryCompositeReceipts[]')
  assert.equal(secondaries[0]!.chainId, 'nx-root-lateral-vault')
  assert.equal(secondaries[0]!.replaySpecId, incomingSpec.id)
  assert.deepEqual(secondaries[0]!.postChainReadbackEndpoints, [
    { exchangeId: vaultGxId, method: 'GET', pathAndQuery: '/v1/audit/vault', status: 200 },
  ])
})

// ---------------------------------------------------------------------------------------------
// 3. Symmetric displacement: incoming overwrites primary on fingerprintHash -> displaced existing preserved
// ---------------------------------------------------------------------------------------------

test('3. fingerprintHash primary overwrite: displaced NX-C2 receipt is symmetrically preserved in secondaryCompositeReceipts[]', async t => {
  const ctx = await setupStore(t)
  const sharedFp = 'fp-exports-result-collision'
  const c2ReadbackId = 'gx-c2-export-result-200'
  const c4ReadbackId = 'gx-c4-export-result-200'

  // Existing NX-C2 (2 hops: POST /invites/redeem -> GET /v1/exports/:id/result)
  const c2Id = randomUUID()
  const c2Receipt: CompositeProofReceipt = {
    chainId: 'nx-c2-invite-export',
    terminalVulnClass: 'cross_tenant_data_exfil',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1', surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/invites/redeem' },
        exchangeIds: ['c2-h1'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'redeemed invite', producedCapabilities: ['cap:inv'], consumedCapabilities: [],
      },
      {
        hopId: 'h2', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/exp-1/result' },
        exchangeIds: ['c2-h2'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'downloaded export result', producedCapabilities: [], consumedCapabilities: ['cap:inv'],
      },
    ],
    causalEdges: [{ kind: 'credential_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:inv' }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact: 'NX-C2 export theft.',
      summary: 'NX-C2 export theft.',
      terminalExchangeId: 'c2-h2',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [c2ReadbackId],
    },
  } as unknown as CompositeProofReceipt
  const c2Ver = makeVerification('nx-c2-invite-export', 'GET /v1/exports/exp-1/result', 2, ['h1->h2'])
  const c2Spec = createConfirmedSpec(ctx, c2Id, c2Receipt, c2Ver, {
    steps: [{ exchangeId: c2ReadbackId, method: 'GET', url: `${ORIGIN}/v1/exports/exp-1/result`, status: 200 }],
  })
  ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: c2Id,
      fingerprintHash: sharedFp,
      receipt: c2Receipt,
      verification: c2Ver,
      terminalEndpoint: 'GET /v1/exports/exp-1/result',
    }),
    c2Spec.id,
    [ORIGIN],
  )

  // Incoming NX-C4 (3 hops, richer -> promotes to primary, displacing NX-C2!)
  const c4Id = randomUUID()
  const c4Receipt: CompositeProofReceipt = {
    chainId: 'nx-c4-export-job-chain',
    terminalVulnClass: 'cross_tenant_data_exfil',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1', surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/oauth/exchange' },
        exchangeIds: ['c4-h1'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'exchanged token', producedCapabilities: ['cap:tok'], consumedCapabilities: [],
      },
      {
        hopId: 'h2', surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/exports/jobs' },
        exchangeIds: ['c4-h2'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'created export job', producedCapabilities: ['cap:job'], consumedCapabilities: ['cap:tok'],
      },
      {
        hopId: 'h3', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/exp-2/result' },
        exchangeIds: ['c4-h3'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'downloaded export result', producedCapabilities: [], consumedCapabilities: ['cap:job'],
      },
    ],
    causalEdges: [
      { kind: 'credential_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:tok' },
      { kind: 'value_binding', fromHopId: 'h2', toHopId: 'h3', capabilityHandle: 'cap:job' },
    ],
    terminalImpact: {
      terminalHopId: 'h3',
      claimedImpact: 'NX-C4 export theft.',
      summary: 'NX-C4 export theft.',
      terminalExchangeId: 'c4-h3',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [c4ReadbackId],
    },
  } as unknown as CompositeProofReceipt
  const c4Ver = makeVerification('nx-c4-export-job-chain', 'GET /v1/exports/exp-2/result', 3, ['h1->h2', 'h2->h3'])
  const c4Spec = createConfirmedSpec(ctx, c4Id, c4Receipt, c4Ver, {
    steps: [{ exchangeId: c4ReadbackId, method: 'GET', url: `${ORIGIN}/v1/exports/exp-2/result`, status: 200 }],
  })

  const merged = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: c4Id,
      fingerprintHash: sharedFp,
      receipt: c4Receipt,
      verification: c4Ver,
      terminalEndpoint: 'GET /v1/exports/exp-2/result',
    }),
    c4Spec.id,
    [ORIGIN],
  ) as EvidenceFinding

  assert.equal(merged.id, c2Id, 'merged into surviving row')
  assert.equal(merged.replaySpecId, c4Spec.id, 'richer NX-C4 promoted to primary')
  assert.equal((merged.evidence?.compositeReceipt as CompositeProofReceipt)?.chainId, 'nx-c4-export-job-chain')

  const secondaries = merged.evidence?.secondaryCompositeReceipts as Array<Record<string, unknown>> | undefined
  assert.ok(Array.isArray(secondaries) && secondaries.length === 1, 'displaced NX-C2 must be preserved in secondaryCompositeReceipts[]')
  assert.equal(secondaries[0]!.chainId, 'nx-c2-invite-export')
  assert.equal(secondaries[0]!.replaySpecId, c2Spec.id)
  assert.deepEqual(secondaries[0]!.postChainReadbackEndpoints, [
    { exchangeId: c2ReadbackId, method: 'GET', pathAndQuery: '/v1/exports/exp-1/result', status: 200 },
  ])

  const specs = ctx.storage.listReplaySpecsForFinding(ctx.run.id, merged.id)
  assert.deepEqual(specs.map(s => s.id).sort(), [c2Spec.id, c4Spec.id].sort())
})

// ---------------------------------------------------------------------------------------------
// 4. Bounds (<= 8) and fail-closed rejection of unconfirmed receipts
// ---------------------------------------------------------------------------------------------

test('4. secondaryCompositeReceipts[] is bounded <= 8 and rejects confirmed:false receipts', async t => {
  const ctx = await setupStore(t)
  const sharedFp = 'fp-bounded-secondaries'

  const baseId = randomUUID()
  const baseReceipt = scimReceipt({ chainId: 'chain-base', edgeCount: 2 })
  const baseVer = makeVerification('chain-base', 'PATCH /v1/scim/users/u-0', 2, ['h1->h2:a', 'h1->h2:b'])
  const baseSpec = createConfirmedSpec(ctx, baseId, baseReceipt, baseVer)
  ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({ id: baseId, fingerprintHash: sharedFp, receipt: baseReceipt, verification: baseVer, terminalEndpoint: 'PATCH /v1/scim/users/u-0' }),
    baseSpec.id,
    [ORIGIN],
  )

  // Unconfirmed receipt must NOT be preserved
  const badId = randomUUID()
  const badReceipt = scimReceipt({ chainId: 'chain-unconfirmed', edgeCount: 1, readbackIds: ['gx-bad-1'] })
  const badVer = makeVerification('chain-unconfirmed', 'PATCH /v1/scim/users/u-bad', 2, ['h1->h2'], false)
  const afterBad = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({ id: badId, fingerprintHash: sharedFp, receipt: badReceipt, verification: badVer, terminalEndpoint: 'PATCH /v1/scim/users/u-bad' }),
    baseSpec.id,
    [ORIGIN],
  ) as EvidenceFinding
  assert.equal(afterBad.evidence?.secondaryCompositeReceipts, undefined, 'unconfirmed receipt must never be preserved')

  // 10 distinct confirmed receipts -> bounded <= 8
  const buckets = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet']
  let lastSaved = afterBad
  for (let i = 0; i < buckets.length; i++) {
    const id = randomUUID()
    const bucket = buckets[i]!
    const r = scimReceipt({ chainId: `chain-sec-${bucket}`, edgeCount: 1, readbackIds: [`gx-rb-${bucket}`] })
    const v = makeVerification(`chain-sec-${bucket}`, `PATCH /v1/scim/users/u-${i}`, 2, ['h1->h2'])
    const spec = createConfirmedSpec(ctx, id, r, v, {
      steps: [{ exchangeId: `gx-rb-${bucket}`, method: 'GET', url: `${ORIGIN}/v1/audit/${bucket}/vault`, status: 200 }],
    })
    lastSaved = ctx.storage.upsertChainFinding(
      ctx.run,
      ctx.assetId,
      makeChainFinding({ id, fingerprintHash: sharedFp, receipt: r, verification: v, terminalEndpoint: `PATCH /v1/scim/users/u-${i}` }),
      spec.id,
      [ORIGIN],
    ) as EvidenceFinding
  }
  const secondaries = lastSaved.evidence?.secondaryCompositeReceipts as Array<Record<string, unknown>> | undefined
  assert.ok(Array.isArray(secondaries) && secondaries.length === 8, `expected bounded length 8, got ${secondaries?.length}`)
})

// ---------------------------------------------------------------------------------------------
// 5. extractCompositeReceipts: primary + secondary readbacks across ALL replay_specs, 2xx only
// ---------------------------------------------------------------------------------------------

test('5. extractCompositeReceipts extracts both primary & secondary receipts with 2xx readbacks across all replay_specs', async t => {
  const ctx = await setupStore(t)
  const sharedFp = 'fp-extract-e2e'
  const primaryRbId = 'gx-primary-scim-200'
  const secondaryRbId = 'gx-secondary-vault-200'

  const existingId = randomUUID()
  const primaryReceipt = scimReceipt({ chainId: 'chain-primary-scim', edgeCount: 2, readbackIds: [primaryRbId] })
  const primaryVer = makeVerification('chain-primary-scim', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2:a', 'h1->h2:b'])
  const primarySpec = createConfirmedSpec(ctx, existingId, primaryReceipt, primaryVer, {
    agentScript: { kind: 'agent_script', exchangeIds: ['chain-primary-scim-h1', 'chain-primary-scim-h2', primaryRbId] },
    steps: [
      { id: 'proof_1', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/scim/tokens' } },
      { id: 'proof_2', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/v1/scim/users/u-victim-1' } },
      { id: 'proof_3', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/scim/users/u-victim-1' } },
    ],
  })
  ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: existingId,
      fingerprintHash: sharedFp,
      receipt: primaryReceipt,
      verification: primaryVer,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    primarySpec.id,
    [ORIGIN],
  )

  // Secondary receipt uses positional proof_1..proof_3 attribution spec (no explicit exchangeId on steps!)
  const incomingId = randomUUID()
  const secondaryReceipt = scimReceipt({ chainId: 'chain-secondary-vault', edgeCount: 1, readbackIds: [secondaryRbId] })
  const secondaryVer = makeVerification('chain-secondary-vault', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2:a'])
  const secondarySpec = createConfirmedSpec(ctx, incomingId, secondaryReceipt, secondaryVer, {
    agentScript: { kind: 'agent_script', exchangeIds: ['chain-secondary-vault-h1', 'chain-secondary-vault-h2', secondaryRbId] },
    steps: [
      { id: 'proof_1', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/scim/tokens' } },
      { id: 'proof_2', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/v1/scim/users/u-victim-1' } },
      { id: 'proof_3', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/audit/vault' } },
    ],
  })
  const merged = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    makeChainFinding({
      id: incomingId,
      fingerprintHash: sharedFp,
      receipt: secondaryReceipt,
      verification: secondaryVer,
      terminalEndpoint: 'PATCH /v1/scim/users/u-victim-1',
    }),
    secondarySpec.id,
    [ORIGIN],
  ) as EvidenceFinding

  const allSpecs = ctx.storage.listReplaySpecsForFinding(ctx.run.id, merged.id)
  const extracted = extractCompositeReceipts({
    findings: [merged],
    replaySpecs: allSpecs.map(s => ({ id: s.id, findingId: s.findingId, spec: s.spec, proofReceipt: s.proofReceipt })),
    exchanges: [],
  })

  const byChainId = new Map(extracted.map(r => [r.chainId, r]))
  assert.deepEqual([...byChainId.keys()].sort(), ['chain-primary-scim', 'chain-secondary-vault'])
  assert.deepEqual(byChainId.get('chain-primary-scim')?.postChainReadbackEndpoints, [
    { exchangeId: primaryRbId, method: 'GET', pathAndQuery: '/v1/scim/users/u-victim-1' },
  ])
  assert.deepEqual(byChainId.get('chain-secondary-vault')?.postChainReadbackEndpoints, [
    { exchangeId: secondaryRbId, method: 'GET', pathAndQuery: '/v1/audit/vault' },
  ])

  // Also test resolving a secondary receipt whose embedded replaySpecId points to a spec with findingId=null,
  // and strict 2xx rejection for 403/404/500 & missing status on secondary transcriptSummary/postChainReadbackEndpoints.
  const unlinkedRbId = 'gx-unlinked-spec-200'
  const unlinkedReceipt = scimReceipt({ chainId: 'chain-unlinked-spec', edgeCount: 1, readbackIds: [unlinkedRbId] })
  const unlinkedVer = makeVerification('chain-unlinked-spec', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2'])
  const non2xxReceipt = scimReceipt({ chainId: 'chain-non2xx-sec', edgeCount: 1, readbackIds: ['gx-403-sec', 'gx-nostatus-sec'] })
  const non2xxVer = makeVerification('chain-non2xx-sec', 'PATCH /v1/scim/users/u-victim-1', 2, ['h1->h2'])

  const syntheticFinding = {
    ...merged,
    evidence: {
      compositeReceipt: primaryReceipt,
      compositeVerification: primaryVer,
      secondaryCompositeReceipts: [
        {
          chainSignature: 'sig-unlinked',
          chainId: 'chain-unlinked-spec',
          hopCount: 2,
          replaySpecId: 'rs-unlinked-null-finding',
          compositeReceipt: unlinkedReceipt,
          compositeVerification: unlinkedVer,
        },
        {
          chainSignature: 'sig-non2xx',
          chainId: 'chain-non2xx-sec',
          hopCount: 2,
          compositeReceipt: non2xxReceipt,
          compositeVerification: non2xxVer,
          postChainReadbackEndpoints: [
            { exchangeId: 'gx-403-sec', method: 'GET', pathAndQuery: '/v1/audit/vault', status: 403 },
          ],
          transcriptSummary: [
            { exchangeId: 'gx-nostatus-sec', method: 'GET', pathAndQuery: '/v1/audit/vault' },
          ],
        },
      ],
    },
  } as unknown as Finding

  const extracted2 = extractCompositeReceipts({
    findings: [syntheticFinding],
    replaySpecs: [
      {
        id: 'rs-unlinked-null-finding',
        findingId: null,
        spec: {
          agentScript: { kind: 'agent_script', exchangeIds: ['chain-unlinked-spec-h1', 'chain-unlinked-spec-h2', unlinkedRbId] },
          steps: [
            { id: 'proof_1', expectedStatus: 200, request: { method: 'POST', pathAndQuery: '/v1/scim/tokens' } },
            { id: 'proof_2', expectedStatus: 200, request: { method: 'PATCH', pathAndQuery: '/v1/scim/users/u-victim-1' } },
            { id: 'proof_3', expectedStatus: 200, request: { method: 'GET', pathAndQuery: '/v1/audit/vault' } },
          ],
        },
      },
    ],
    exchanges: [],
  })
  const byChain2 = new Map(extracted2.map(r => [r.chainId, r]))
  assert.deepEqual(byChain2.get('chain-unlinked-spec')?.postChainReadbackEndpoints, [
    { exchangeId: unlinkedRbId, method: 'GET', pathAndQuery: '/v1/audit/vault' },
  ], 'secondary receipt resolves 2xx readback via its embedded replaySpecId even when findingId is null')
  assert.equal(byChain2.get('chain-non2xx-sec')?.postChainReadbackEndpoints, undefined, 'non-2xx (403) and missing-status secondary readbacks must be rejected fail-closed')
})
