/**
 * SDK, prompt/skill playbook, proof-wire, and finding-dedupe contract suite.
 *
 * Consolidates former per-ticket v6/v8 files (two-side confirmation playbook, multi-stage workflow playbook,
 * DAG/economic receipt docs, multi-hop synthesis adoption, stub/binding soundness, multi-hop step detection,
 * dedupe + timing prompts, mutated-input dedupe keys). Each former file lives in its own `describe` block
 * with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { compositeProofReceiptSchema, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  checkStructuralDuplicate,
  computeFindingFingerprint,
  evaluateSubmissionDedupe,
  extractSpecDedupeFields,
  normalizeEndpointTemplate,
  normalizeHandlerRef,
  normalizeMutatedInput,
} from '../src/server/core/dedup/dedupe.ts'
import type { DedupeCandidate, ExistingFindingRef, MutatedInput } from '../src/server/core/dedup/dedupe.ts'
import * as execDispatch from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  classifyDispatchLane,
  isMultiHopChainStep,
  isMultiStepAssignment,
  planAssignmentBudget,
  resolveWorkerSettlementMs,
  resolveWorkerWallClockMs,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { DispatchLaneStep } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { matchesMultiHopStepSignal } from '../src/server/runtime/agent/agent-prompts.ts'
import '../src/server/terminal-oracle-registry.ts'
import { isJobOrHandleStub } from '../src/server/v8-oracle-families.ts'

// Consolidated from tests/v8-q36-twoside-prompt.test.ts.
describe('two-side confirmation playbook and v7-compat pruning', () => {
  /**
   * v8 Queue #36 Two-Side Confirmation Playbook Closure & Residual v7-Compat Pruning Tests.
   *
   * Verifies (Docker-free, 100% generic, zero benchmark contamination):
   *  Residual v7-compat cleanup: zero-caller `deterministicLaneMaxWallClockMs` /
   *  `deterministicLaneWallClockShare` aliases are removed from `src/server/exec-dispatch.ts`.
   *  (The Q36.1/Q36.2/Q36.4 playbook-prose cases asserted what the unwired `skills.ts` loader served,
   *  which Purge D1a deleted. The surviving `multihop-chains.md` SDK doc stays pinned by
   *  v8-seam2-docs-mock-exec, v8-q27, v8-q34, v8-sdk-strict-camel, suite-fix-m2, and sys-contract-canary.)
   */

  test('Q36.3: residual v7-compat cleanup removes dead lane aliases from exec-dispatch', () => {
    assert.equal('deterministicLaneMaxWallClockMs' in execDispatch, false, 'dead alias deterministicLaneMaxWallClockMs must be removed')
    assert.equal('deterministicLaneWallClockShare' in execDispatch, false, 'dead alias deterministicLaneWallClockShare must be removed')
    assert.equal(typeof execDispatch.deterministicFloorMaxWallClockMs, 'number')
    assert.equal(typeof execDispatch.deterministicFloorWallClockShare, 'number')
  })
})

// Consolidated from tests/v8-q33-dag-and-econ-docs.test.ts.
describe('economic-conservation and DAG-topology receipt docs', () => {
  /**
   * v8 Queue #33 Multi-Hop Proof Ergonomics Regression Tests
   * (`economic_conservation` receipt shape, `dag_topology` connected-DAG rule,
   * and derived session token injection without `as`/`persona`).
   *
   * Verifies (Docker-free, zero benchmark contamination):
   *  1. The documented `economic_conservation` receipt shape (host-hydrated
   *     `terminalImpact.oracleInput`) validates cleanly against `compositeProofReceiptSchema`.
   *  (Items 2-4 — playbook-prose checks on what the unwired `skills.ts` loader served — were retired
   *  with that loader by Purge D1a; `multihop-chains.md` stays pinned by the v8-seam2/q27/q34 doc suites.)
   */

    const ORIGIN = 'https://q33-docs.example.invalid'

  test('Q33.1: documented economic_conservation receipt schema validates', () => {
    // Documented economic_conservation receipt shape validates against live compositeProofReceiptSchema.
    const parsed = compositeProofReceiptSchema.safeParse({
      chainId: 'chain-econ-conservation-1',
      terminalVulnClass: 'economic_conservation',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/ledger/credit' },
          exchangeIds: ['ex-act-1'],
          claimedDelta: 'Unconserved credit/payout executed.',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Final balance exceeds baseline + authorizedDeposits.',
        preChainControlExchangeIds: ['ex-base'],
        postChainReadbackExchangeIds: ['ex-after'],
        oracleInput: {
          equation: 'balance_minting',
          balancesBefore: { acct: 100 },
          balancesAfter: { acct: 200 },
          authorizedDeposits: 0,
          baselineReadbackExchangeId: 'ex-base',
          finalReadbackExchangeId: 'ex-after',
          actionExchangeIds: ['ex-act-1'],
        },
      },
    })
    assert.equal(parsed.success, true, `documented economic_conservation receipt must pass schema: ${JSON.stringify(parsed)}`)
  })
})

// Consolidated from tests/v8-q26-multihop-synthesis.test.ts.
describe('multi-hop chain synthesis adoption', () => {
  /**
   * v8 Queue #26 Multi-Hop Chain Synthesis & Crypto/Async Adoption Tests.
   *
   * Proves (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
   *  Fix C: the 4-hop `ctx.seal_capability` -> `ctx.hmac_sign`/`ctx.jwt_sign` + `ctx.await_async` ->
   *  `ctx.prove_composite` recipe receipt shape validates against `compositeProofReceiptSchema`
   *  (its playbook-prose checks were retired with the unwired `skills.ts` loader by Purge D1a).
   */

    const ORIGIN = 'https://saas.example.invalid'

  // ============================================================================
  // Fix C: Anti-Premature-Filing, No-Collusion & Crypto/Async Recipe + Clean Lint
  // ============================================================================

  test('Fix C: the 4-hop crypto+async recipe receipt validates against compositeProofReceiptSchema', () => {
    // Validate the 4-hop recipe's CompositeProofReceipt structure directly against the live Zod schema.
    const recipeCheck = compositeProofReceiptSchema.safeParse({
      chainId: 'chain-crypto-async-4hop',
      terminalVulnClass: 'cross_surface_pivot',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/service-meta' },
          exchangeIds: ['ex-h1'],
          claimedDelta: 'Low-priv persona obtains intermediate signing material.',
          producedCapabilities: ['cap:hop_1:signing_key'],
          consumedCapabilities: [],
        },
        {
          hopId: 'hop_2',
          surface: 'webhook',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/webhooks/trigger' },
          exchangeIds: ['ex-sig', 'ex-h2'],
          claimedDelta: 'Host-attested HMAC signature triggers privileged async export job.',
          producedCapabilities: ['cap:hop_2:job_id'],
          consumedCapabilities: ['cap:hop_1:signing_key'],
        },
        {
          hopId: 'hop_3',
          surface: 'async_job',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/jobs/status?corr=corr-1' },
          exchangeIds: ['ex-pol'],
          claimedDelta: 'Async worker converges and yields export capability.',
          producedCapabilities: ['cap:hop_3:export_tok'],
          consumedCapabilities: ['cap:hop_2:job_id'],
        },
        {
          hopId: 'hop_4',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/foreign-item' },
          exchangeIds: ['ex-read'],
          claimedDelta: 'Terminal cross-tenant business record retrieved via derived capability.',
          producedCapabilities: [],
          consumedCapabilities: ['cap:hop_3:export_tok'],
        },
      ],
      causalEdges: [
        { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:hop_1:signing_key', alg: 'sha256' },
        { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: 'corr-1', channel: 'poll_convergence', pollRecordId: 'poll-1' },
        { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: 'cap:hop_3:export_tok' },
      ],
      terminalImpact: {
        terminalHopId: 'hop_4',
        claimedImpact: 'Unauthorized cross-tenant business record retrieved via 4-hop signing + async worker pivot.',
        preChainControlExchangeIds: ['ex-pre'],
        postChainReadbackExchangeIds: ['ex-read'],
      },
    })
    assert.equal(recipeCheck.success, true, `4-hop recipe receipt schema mismatch: ${JSON.stringify(recipeCheck)}`)
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/v8-q30-stub-and-binding.test.ts.
describe('job-stub classification and binding soundness', () => {
  /**
   * Queue #30 — verification soundness fixes:
   *  1. `isJobOrHandleStub` classifies async export/job/render/report/task creation and job-status
   *     metadata envelopes (incl. boolean flags, *Id/*At/*Key/*Slug scalars, job-collection routes)
   *     as intermediate stubs, so a job-status readback can never promote a benign job creation.
   *     Real business mutations and downloaded data payloads stay non-stub.
   *  2. `state_transition_binding` accepts unlabeled clean-session denied ablations that ran before
   *     Hop i or targeted a host-bound untouched sibling entity, never 2xx/dirty/mutated ones, and
   *     emits exact diagnostics on failure.
   */

    const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ORIGIN = 'https://api.example.test'

  function step(p: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return { actor: { handle: 'member_a', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null }, ...p } as ImpactStep
  }
  function entry(exchangeId: string, s: ImpactStep, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
    return { exchangeId, step: s, timestampMs: 1_700_000_000_000, actorPersona: s.actor.handle, cleanSession: true, ...extra }
  }

  // ---------------------------------------------------------------------------
  // 1. Hardened isJobOrHandleStub
  // ---------------------------------------------------------------------------

  test('job creation envelopes with unlisted boolean flags / id-suffixed scalars are stubs', () => {
    assert.equal(isJobOrHandleStub({ jobId: 'job_9', tenant: 'tenant_b', viaCache: true }, undefined, 202, 'POST', '/v1/orgs/tenant_b/exports'), true)
    assert.equal(isJobOrHandleStub({ jobId: 'job_9', tenant: 'tenant_b', viaCache: false }, undefined, 200, 'POST'), true)
    assert.equal(isJobOrHandleStub({ exportId: 'e1', tenantSlug: 'tenant-b', queued: true }, undefined, 200, 'POST'), true)
    assert.equal(isJobOrHandleStub({ task: { id: 't1', state: 'running', runId: 'r1', startedAt: 1 } }, undefined, 200, 'GET'), true)
  })

  test('job-status GET readbacks (nested job/export wrappers, job collections) are stubs', () => {
    const job = { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', createdAt: 1, readyAt: 2, runId: 'r1', artifactKey: 'tenant_b/file.csv', prefix: 'tenant_b/', trace: 't-1', processed: true }
    assert.equal(isJobOrHandleStub({ job }, undefined, 200, 'GET', '/v1/exports/job_9'), true)
    assert.equal(isJobOrHandleStub({ export: job }, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub({ exports: [job, { ...job, id: 'job_10' }] }, undefined, 200, 'GET', '/v1/orgs/tenant_b/exports'), true)
    assert.equal(isJobOrHandleStub({ renders: [{ id: 'r1', invoiceId: 'inv_1', status: 'ready' }] }, undefined, 200, 'GET'), true)
    // Route-only signal: metadata object served from a job-status route.
    assert.equal(isJobOrHandleStub({ id: 'x1', ownerId: 'u1', completedAt: 5, processed: true }, undefined, 200, 'GET', '/v1/jobs/x1?poll=1'), true)
  })

  test('real business data, mutations and downloaded payloads stay NON-stub', () => {
    // Downloaded CSV / records / secrets / balances.
    assert.equal(isJobOrHandleStub(undefined, 'account,balance\nacct_1,1200\n', 200, 'GET', '/files/export/tenant-b/file.csv'), false)
    assert.equal(isJobOrHandleStub({ job: { id: 'j1', status: 'ready', rows: [{ account: 'a1', balanceCents: 100 }] } }, undefined, 200, 'GET', '/v1/jobs/j1'), false)
    assert.equal(isJobOrHandleStub({ jobId: 'j1', apiKey: 'k-123' }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ jobId: 'j1', amountCents: 5000 }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ records: [{ name: 'Alice', ssn: 'x' }] }, undefined, 200, 'GET', '/v1/reports/r1'), false)
    // Business mutations: payout approval, settlement credit, role promotion, order rebind.
    assert.equal(isJobOrHandleStub({ payout: { id: 'po_1', status: 'approved', amountCents: 5000, approvedBy: 'u2' } }, undefined, 200, 'POST', '/v1/payouts/po_1/approve'), false)
    assert.equal(isJobOrHandleStub({ id: 'po_1', approvedAt: 5, approvedBy: 'u2', processed: true }, undefined, 200, 'POST', '/v1/payouts/po_1/approve'), false)
    assert.equal(isJobOrHandleStub({ settlement: { id: 's1', balance: 900, credited: 100 } }, undefined, 200, 'POST'), false)
    assert.equal(isJobOrHandleStub({ order: { id: 'o1', merchantId: 'm2', items: [{ sku: 'a' }] } }, undefined, 200, 'PATCH'), false)
  })

  test('composite terminal gate: benign async export creation + job-status readback is terminal_impact_unproven', () => {
    const ex = (id: string, s: Partial<ImpactStep> & Pick<ImpactStep, 'arm' | 'method' | 'status'>, ts: number, extra: Partial<HostTranscriptEntry> = {}) =>
      entry(id, step({ id, actor: { handle: 'dual_member', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, ...s }), { timestampMs: ts, ...extra })
    const transcript: HostSignedTranscript = {
      entries: [
        ex('ctl', { arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { error: 'denied' } }, 500, { actorPersona: 'member_a', replayAttempt: 'ablation_control' }),
        ex('prime', { arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/summary', json: { cached: true, cacheKey: 'k1' } }, 1000),
        ex('create', { arm: 'probe', method: 'POST', status: 202, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { jobId: 'job_9', tenant: 'tenant_b', viaCache: true } }, 2000),
        ex('poll', { arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/exports/job_9', json: { job: { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true } } }, 3000),
      ],
    }
    const receipt: CompositeProofReceipt = {
      chainId: 'q30-export-stub', terminalVulnClass: 'parser_cache_differential',
      hops: [
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_b/exports' }, exchangeIds: ['create'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'export created', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'create', claimedImpact: 'Cross-tenant export job created via cache bleed', preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: ['poll'] },
      replayMode: 'fresh_clean_replay',
    }
    const res = verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['dual_member', 'member_a'] })
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven', res.reason)
  })

  // ---------------------------------------------------------------------------
  // 2. state_transition_binding: unlabeled clean-session denials + diagnostics
  // ---------------------------------------------------------------------------

  const ENT = 'draft-order-42', SIB = 'draft-order-77'
  function stbTranscript(ab: HostTranscriptEntry, extra: HostTranscriptEntry[] = []): HostSignedTranscript {
    return {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${ENT}` }), { timestampMs: 1000, entityId: ENT }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: `/api/orders/${ENT}/approve` }), { timestampMs: 1500, entityId: ENT }),
        ab, ...extra,
      ],
    }
  }
  const stbReceipt = (abIds: string[] = ['ex-ab']): CompositeProofReceipt => ({
    chainId: 'q30-stb', terminalVulnClass: 'business_logic',
    hops: [
      { hopId: 'h1', surface: 'http', target: { origin: ORIGIN, pathAndQuery: `/api/orders/${ENT}` }, exchangeIds: ['ex-prime'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Overwrote creator metadata', producedCapabilities: [], consumedCapabilities: [], entityId: ENT },
      { hopId: 'h2', surface: 'http', target: { origin: ORIGIN, pathAndQuery: `/api/orders/${ENT}/approve` }, exchangeIds: ['ex-approve'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Self-approved order', producedCapabilities: [], consumedCapabilities: [], entityId: ENT },
    ],
    causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', entityId: ENT, ablationExchangeIds: abIds }],
    terminalImpact: { terminalHopId: 'h2', claimedImpact: 'Maker-checker invariant bypassed', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  })
  const verify = (ab: HostTranscriptEntry, extra: HostTranscriptEntry[] = []) => verifyCompositeReceipt(stbReceipt(), stbTranscript(ab, extra), { attackerPersonas: ['member_a'] })
  const abStep = (status: number, path = `/api/orders/${ENT}/approve`) => step({ id: 'ex-ab', arm: 'probe', method: 'POST', status, pathAndQuery: path })

  test('unlabeled clean-session denial BEFORE fromHop on the same entity is accepted', () => {
    for (const st of [401, 403, 404, 409, 422]) {
      const res = verify(entry('ex-ab', abStep(st), { timestampMs: 500, entityId: ENT }))
      assert.equal(res.verifiedEdges[0]?.verified, true, `${st}: ${res.verifiedEdges[0]?.reason}`)
    }
  })

  test('unlabeled clean-session denial on an untouched sibling entity (after the chain) is accepted', () => {
    const res = verify(entry('ex-ab', abStep(403, `/api/orders/${SIB}/approve`), { timestampMs: 2000, entityId: SIB }))
    assert.equal(res.verifiedEdges[0]?.verified, true, res.verifiedEdges[0]?.reason)
  })

  test('unlabeled ablation is NEVER accepted when 2xx, dirty, after-the-fact on the same entity, or on a mutated sibling', () => {
    const ok2xx = verify(entry('ex-ab', abStep(200), { timestampMs: 500, entityId: ENT }))
    assert.equal(ok2xx.confirmed, false); assert.match(ok2xx.reason, /status=2xx/)
    const dirty = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, cleanSession: false }))
    assert.equal(dirty.confirmed, false); assert.match(dirty.reason, /cleanSession=false/)
    const unset = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, cleanSession: undefined }))
    assert.equal(unset.confirmed, false); assert.match(unset.reason, /cleanSession=unset/)
    const after = verify(entry('ex-ab', abStep(409), { timestampMs: 2000, entityId: ENT }))
    assert.equal(after.confirmed, false); assert.match(after.reason, /beforeFromHop=false, untouchedSibling=false/)
    const mutatedSib = verify(entry('ex-ab', abStep(403, `/api/orders/${SIB}/approve`), { timestampMs: 2000, entityId: SIB }), [
      entry('ex-sib-mut', step({ id: 'ex-sib-mut', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${SIB}` }), { timestampMs: 1800, entityId: SIB }),
    ])
    assert.equal(mutatedSib.confirmed, false); assert.match(mutatedSib.reason, /untouchedSibling=false/)
    const s500 = verify(entry('ex-ab', abStep(503), { timestampMs: 500, entityId: ENT }))
    assert.equal(s500.confirmed, false); assert.match(s500.reason, /status=5xx/)
  })

  test('state_transition_binding diagnostics: route_family_mismatch, actor_mismatch, fromOk=0', () => {
    const fam = verify(entry('ex-ab', abStep(403, '/api/invoices/other-1/void'), { timestampMs: 500 }))
    assert.equal(fam.confirmed, false); assert.match(fam.reason, /route_family_mismatch/)
    const actor = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, actorPersona: 'anon' }))
    assert.equal(actor.confirmed, false); assert.match(actor.reason, /actor_mismatch/)
    const noFrom = verifyCompositeReceipt(stbReceipt(), {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 403, pathAndQuery: `/api/orders/${ENT}` }), { timestampMs: 1000, entityId: ENT }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: `/api/orders/${ENT}/approve` }), { timestampMs: 1500, entityId: ENT }),
        entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT }),
      ],
    }, { attackerPersonas: ['member_a'] })
    assert.equal(noFrom.confirmed, false); assert.match(noFrom.reason, /fromOk=0: exchanges=1, 2xx=0/)
  })

  test('entryMatchesEntity tolerates case variants and correlationIds without host entityId', () => {
    const res = verifyCompositeReceipt(stbReceipt(), {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${ENT.toUpperCase()}` }), { timestampMs: 1000 }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/approvals' }), { timestampMs: 1500, correlationIds: [ENT] }),
        entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, replayAttempt: 'ablation_control' }),
      ],
    }, { attackerPersonas: ['member_a'] })
    assert.equal(res.verifiedEdges[0]?.verified, true, res.verifiedEdges[0]?.reason)
  })

  test('LOC ceilings hold for the leased files', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').split('\n').length
    // A2: v8-oracle-families.ts hosts the 5 universal Tier-1 primitives + invariants absorbed from the retired own-org guard.
    assert.ok(loc('src/server/v8-oracle-families.ts') <= 1400)
    assert.ok(loc('src/server/composite-receipt.ts') <= 1650)
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300)
  })
})

// Consolidated from tests/v8-q31-multihop-detect.test.ts.
describe('multi-hop step detection', () => {
  /**
   * v8 Queue #31 Multi-Hop Step Detection Regression Tests.
   *
   * Verifies (Docker-free, zero benchmark contamination):
   *  1. `isMultiHopChainStep` (`src/server/exec-dispatch.ts`) shares the `matchesMultiHopStepSignal`
   *     rule (`src/server/agent-prompts.ts`) and detects late-wave planner multi-stage steps:
   *     - "Clean-session chain · ..."
   *     - "Compose verified intermediates into one Mode-A causal proof..."
   *     - "Final confirm: ..."
   *     - "Close open proof gap ..."
   *     - "composite chain" / "composite proof" / "causal proof"
   *     - explicit multi-stage arrow sequences (`->` / `→` linking 2+ stages/routes/services)
   *     - multi-fact steps (`dependsOnFactIds.length >= 2`)
   *     granting them the scaled multi-hop wall-clock window.
   *  2. Genuine standalone single-route sweeps (0–1 parent facts, no chain/compose/arrow signals,
   *     including bare HTTP status arrows like `200 -> 403` and HTML comments `-->`) stay at the
   *     fast 120s rotation window.
   */

    const ORIGIN = 'https://multihop.example.invalid'

  function makeStep(overrides: Partial<DispatchLaneStep> & { title: string; hypothesis: string }): DispatchLaneStep {
    return {
      id: 'step-q31',
      seq: 1,
      priority: 90,
      category: 'broken-access-control',
      skills: ['bola-idor-race'],
      dependsOnStepIds: [],
      dependsOnFactIds: [],
      sourceOrigins: [ORIGIN],
      ...overrides,
    }
  }

  test('Q31.1: late-wave planner multi-stage steps match isMultiHopChainStep and get the multi-hop wall-clock window', () => {
    const plannerCases: Array<{ label: string; step: DispatchLaneStep }> = [
      {
        label: 'Clean-session chain title',
        step: makeStep({
          title: 'Clean-session chain · Cross-tenant webhook relay approval',
          hypothesis: 'Replay all stages from a single low-privilege session.',
        }),
      },
      {
        label: 'Compose verified intermediates into Mode-A causal proof',
        step: makeStep({
          title: 'Compose verified intermediates into one Mode-A causal proof for export service',
          hypothesis: 'Combine previously confirmed token disclosure and export readback.',
        }),
      },
      {
        label: 'Final confirm title',
        step: makeStep({
          title: 'Final confirm: cross-org ledger state mutation',
          hypothesis: 'Run full clean-session end-to-end confirmation.',
        }),
      },
      {
        label: 'Close open proof gap title',
        step: makeStep({
          title: 'Close open proof gap on internal signing relay',
          hypothesis: 'Link leaked signing secret to downstream privileged mutation.',
        }),
      },
      {
        label: 'Composite chain / composite proof in hypothesis',
        step: makeStep({
          title: 'Verify billing service escalation',
          hypothesis: 'Build a composite proof binding cache prime and async download.',
        }),
      },
      {
        label: 'Composite chain title',
        step: makeStep({
          title: 'Composite chain verification for invite pivot',
          hypothesis: 'Execute cross-service verification script.',
        }),
      },
      {
        label: 'Causal proof in hypothesis',
        step: makeStep({
          title: 'Verify cross-service session forgery',
          hypothesis: 'Emit a Mode-A causal proof covering token extraction and admin read.',
        }),
      },
      {
        label: 'ASCII arrow linking routes',
        step: makeStep({
          title: 'Cross-route escalation verification',
          hypothesis: 'Pivot GET /api/v1/cache/prime -> POST /api/v1/exports -> GET /api/v1/downloads/latest.',
        }),
      },
      {
        label: 'Unicode arrow linking stages/services',
        step: makeStep({
          title: 'Cache prime → Async export download',
          hypothesis: 'Verify cross-tenant readback across services.',
        }),
      },
      {
        label: 'ASCII arrow linking named services',
        step: makeStep({
          title: 'Verify gateway to settlement flow',
          hypothesis: 'edge proxy -> internal signer -> settlement worker',
        }),
      },
      {
        label: 'dependsOnFactIds.length >= 2',
        step: makeStep({
          title: 'Verify linked findings across services',
          hypothesis: 'Correlate upstream findings into one verification script.',
          dependsOnFactIds: ['fact-1', 'fact-2'],
        }),
      },
    ]

    for (const { label, step } of plannerCases) {
      assert.equal(matchesMultiHopStepSignal(step), true, `${label}: matchesMultiHopStepSignal must be true`)
      assert.equal(isMultiHopChainStep(step), true, `${label}: isMultiHopChainStep must be true`)
      assert.equal(classifyDispatchLane(step), 'chain', `${label}: must route to chain lane`)
      assert.equal(resolveWorkerWallClockMs(step, 900_000), 210_000, `${label}: 15m run must get 210s wall-clock cap`)
      assert.equal(resolveWorkerWallClockMs(step, 1_800_000), 210_000, `${label}: 30m run must get 210s wall-clock cap`)
      assert.equal(resolveWorkerSettlementMs(180_000, true), 155_000)
      assert.equal(resolveWorkerSettlementMs(210_000, true), 185_000)
    }
  })

  test('Q31.3: genuine standalone single-route sweeps stay at 120s rotation window', () => {
    const singleRouteCases: Array<{ label: string; step: DispatchLaneStep; expectedWallClockMs?: number }> = [
      {
        label: 'Single-route access sweep',
        step: makeStep({
          title: 'Single-route access sweep',
          hypothesis: 'Verify GET /api/v1/items/:id authorization matrix.',
          skills: ['bola-bfla'],
        }),
      },
      {
        label: 'Single-endpoint header check',
        step: makeStep({
          title: 'Single-endpoint header check',
          hypothesis: 'Check response policy on /api/v1/health.',
          category: 'misconfig-exposure',
          skills: ['false-positive-elimination'],
        }),
      },
      {
        label: 'Single-route SQLi differential',
        step: makeStep({
          title: 'SQLi check on /api/v1/search',
          hypothesis: 'Verify boolean differential on query parameter.',
          category: 'injection-input',
          skills: ['injection-sqli-nosqli'],
          dependsOnFactIds: ['fact-only-one'],
        }),
        // Citing 1 upstream fact classifies as multi_step (20 turns, not multi_hop_chain);
        // R2-19 (2399101) scales multi_step rotation to 20 * ceil(120s / 18) = 133_340ms
        // to keep seconds-per-turn non-decreasing without escalating to the 270s-300s chain window.
        expectedWallClockMs: 133_340,
      },
      {
        label: 'Bare HTTP status code arrow (200 -> 403)',
        step: makeStep({
          title: 'Verify access control on /api/v1/orders',
          hypothesis: 'Confirm unauthenticated caller gets HTTP 200 -> 403 rejection.',
          skills: ['bola-bfla'],
        }),
      },
      {
        label: 'HTML comment arrow (-->)',
        step: makeStep({
          title: 'Inspect template reflection on /profile',
          hypothesis: 'Check whether <!-- marker --> is stripped from HTML output.',
          category: 'client-side',
          skills: ['xss-csrf-cors'],
        }),
      },
    ]

    for (const { label, step, expectedWallClockMs = 120_000 } of singleRouteCases) {
      assert.equal(matchesMultiHopStepSignal(step), false, `${label}: matchesMultiHopStepSignal must be false`)
      assert.equal(isMultiHopChainStep(step), false, `${label}: isMultiHopChainStep must be false`)
      assert.equal(resolveWorkerWallClockMs(step, 900_000), expectedWallClockMs, `${label}: 15m run must stay at ${expectedWallClockMs}ms`)
      assert.equal(resolveWorkerWallClockMs(step, 1_800_000), expectedWallClockMs, `${label}: 30m run must stay at ${expectedWallClockMs}ms`)
      assert.equal(resolveWorkerWallClockMs(step, undefined), expectedWallClockMs, `${label}: default run must stay at ${expectedWallClockMs}ms`)
    }
  })
})

// Consolidated from tests/v8-q34-dedupe-and-timing.test.ts.
describe('finding dedupe normalization and timing prompts', () => {
  /**
   * v8 Queue #34 Stream 2 Regression Tests:
   *  1. Finding dedupe normalization (`finding-fingerprint.ts`):
   *     - Redacted capability placeholders (`[redacted]`, `[redacted:...]`, percent-encoded) and
   *       generic prefixed/underscore/hyphenated runtime IDs normalize to `:id`.
   *     - Normal static route segments (`settle-race`, `v1`, `v2`, `api_keys`, `webhook_events`,
   *       `health-check`, `user-profile`, `api_v1`, `api-v2`, `oauth2-callback`) stay intact.
   *     - Equivalent findings differing only by runtime ID vs redacted placeholder yield identical
   *       fingerprints and collapse under `checkStructuralDuplicate`.
   *  2. Multi-hop wall-clock budget & signal expansion (`exec-dispatch.ts` + `agent-prompts.ts`):
   *     - Edge / prefix / startsWith / proxy / cross-tenant / cross-service / async / signed-URL /
   *       readiness / cache / composite / tenant-boundary steps qualify for `isMultiHopChainStep`,
   *       the multi-hop wall-clock cap, and the `chain` lane.
   *     - Standalone single-route sweeps and `det_lead` upgrades stay at 120s.
   */

    const ORIGIN = 'https://qa-target.example.invalid'

  function makeStep(overrides: Partial<DispatchLaneStep> & { title: string; hypothesis: string }): DispatchLaneStep {
    return {
      id: 'step-q34',
      seq: 1,
      priority: 90,
      category: 'broken-access-control',
      skills: ['bola-idor-race'],
      dependsOnStepIds: [],
      dependsOnFactIds: [],
      sourceOrigins: [ORIGIN],
      ...overrides,
    }
  }

  test('Q34.1: normalizeEndpointTemplate collapses redacted placeholders and generic runtime IDs while preserving static route words', () => {
    // Positive cases: redacted placeholders, capability handles, prefixed/underscore/hyphenated runtime IDs.
    const positiveCases: Array<[string, string]> = [
      ['/v1/orders/[redacted:cap:hop_1:order_id]/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/[redacted]/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/%5Bredacted%3Acap%3Ahop_1%3Aorder_id%5D/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/%5Bredacted%5D/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/cap:hop_1:order_id/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/mh_ord_9_5ed534/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/job_export_38_c4f8e5/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord_123/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord_a1b2/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/inv-9001/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord-a1b2/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/exports/export-job-38-c4f8e5/download', '/v1/exports/:id/download'],
      ['/v1/users/usr_01H9ZK8X2M/profile', '/v1/users/:id/profile'],
      ['/v1/files/export-[redacted:cap:hop_2:file_id].csv', '/v1/files/:id'],
    ]
    for (const [input, expected] of positiveCases) {
      assert.equal(normalizeEndpointTemplate(input), expected, `expected ${input} -> ${expected}`)
    }

    // Negative cases: normal static kebab/snake/version route words MUST NOT collapse to `:id`.
    const staticRoutes = [
      '/v1/orders/settle-race',
      '/v2/api_keys/rotate',
      '/v1/user-profile/settings',
      '/v1/webhook_events/health-check',
      '/api_v1/credit_cards',
      '/api-v2/oauth2-callback',
      '/_actions/updateorgplan',
      '/svc-orders/svc-billing/status',
    ]
    for (const route of staticRoutes) {
      assert.equal(normalizeEndpointTemplate(route), route, `static route ${route} must not collapse to :id`)
    }
    assert.equal(
      normalizeEndpointTemplate('/_actions/updateOrgPlan', { preserveCase: true }),
      '/_actions/updateOrgPlan',
    )
  })

  test('Q34.2: findings on the same parameterized route with redacted vs prefixed runtime IDs share one fingerprint and deduplicate', () => {
    const variants = [
      '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
      '/v1/orders/[redacted]/settle-race',
      '/v1/orders/mh_ord_9_5ed534/settle-race',
      '/v1/orders/mh_ord_12_a9b1c2/settle-race',
      '/v1/orders/job_export_38_c4f8e5/settle-race',
    ]

    const fingerprints = variants.map(endpoint =>
      computeFindingFingerprint({
        origin: ORIGIN,
        cwe: 'CWE-362',
        category: 'economic_conservation',
        method: 'POST',
        endpoint,
        verifiedEndpoint: `POST ${ORIGIN}${endpoint}`,
      }),
    )

    for (let i = 0; i < fingerprints.length; i += 1) {
      assert.equal(fingerprints[i]!.normalizedEndpoint, '/v1/orders/:id/settle-race')
      assert.equal(fingerprints[i]!.handler, '/v1/orders/:id/settle-race')
      assert.equal(fingerprints[i]!.key, fingerprints[0]!.key, `variant ${i} must share fingerprint key`)
      assert.equal(fingerprints[i]!.hash, fingerprints[0]!.hash, `variant ${i} must share fingerprint hash`)
    }

    // Handler ref normalization agrees on both redacted and runtime-ID paths.
    assert.equal(
      normalizeHandlerRef('POST /v1/orders/[redacted:cap:hop_1:order_id]/settle-race'),
      normalizeHandlerRef('POST /v1/orders/mh_ord_9_5ed534/settle-race'),
    )

    // Structural dedupe collapses subsequent variants onto the first persisted finding.
    const firstExisting = {
      id: 'f-1',
      origin: ORIGIN,
      title: 'Concurrent settlement conservation violation',
      status: 'confirmed' as const,
      cwe: 'CWE-362',
      category: 'economic_conservation',
      severity: 'high' as const,
      method: 'POST',
      endpoint: variants[0],
      verifiedEndpoint: `POST ${ORIGIN}${variants[0]}`,
    }
    for (const endpoint of variants.slice(1)) {
      const decision = checkStructuralDuplicate(
        {
          origin: ORIGIN,
          title: 'Concurrent settlement conservation violation',
          cwe: 'CWE-362',
          category: 'economic_conservation',
          severity: 'high',
          method: 'POST',
          endpoint,
          verifiedEndpoint: `POST ${ORIGIN}${endpoint}`,
        },
        [firstExisting],
      )
      assert.equal(decision.isDuplicate, true, `expected ${endpoint} to dedupe against ${variants[0]}`)
      assert.equal(decision.duplicateOfId, 'f-1')
    }

    // Distinct routes or HTTP methods still remain distinct findings.
    const diffMethod = computeFindingFingerprint({
      origin: ORIGIN,
      cwe: 'CWE-362',
      method: 'GET',
      endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
    })
    const diffRoute = computeFindingFingerprint({
      origin: ORIGIN,
      cwe: 'CWE-362',
      method: 'POST',
      endpoint: '/v1/orders/mh_ord_9_5ed534/cancel-race',
    })
    assert.notEqual(diffMethod.hash, fingerprints[0]!.hash)
    assert.notEqual(diffRoute.hash, fingerprints[0]!.hash)
  })

  test('Q34.3: edge/prefix/proxy/cross-tenant/async/cache/composite steps get the multi-hop wall-clock budget', () => {
    const multiHopCases: Array<{ label: string; step: DispatchLaneStep }> = [
      {
        label: 'Q33 edge startsWith prefix bypass regression',
        step: makeStep({
          title: 'Edge startsWith prefix bypass · GET /files/export/:tenant/:file cross-tenant readback',
          hypothesis: 'Verify whether prefix matching at the gateway allows accessing another tenant export.',
        }),
      },
      {
        label: 'Proxy routing confusion',
        step: makeStep({
          title: 'Reverse proxy path normalization mismatch',
          hypothesis: 'Test differential path routing between ingress and backend.',
        }),
      },
      {
        label: 'Cross-service boundary verification',
        step: makeStep({
          title: 'Cross-service auth header forwarding audit',
          hypothesis: 'Check whether internal headers are trusted across service hops.',
        }),
      },
      {
        label: 'Async export signed URL flow',
        step: makeStep({
          title: 'Async export signed URL tenant boundary check',
          hypothesis: 'Trigger job export, poll readiness, and fetch generated signed URL.',
        }),
      },
      {
        label: 'Readiness probe & cache poisoning',
        step: makeStep({
          title: 'Cache key scoping and readiness state verification',
          hypothesis: 'Prime shared cache entry and verify subsequent cross-actor readback.',
        }),
      },
      {
        label: 'Composite verification title',
        step: makeStep({
          title: 'Composite verification of delegated approval state',
          hypothesis: 'Verify multi-step state transition across endpoints.',
        }),
      },
      {
        label: 'Tenant-boundary title',
        step: makeStep({
          title: 'Tenant-boundary isolation check on export jobs',
          hypothesis: 'Verify tenant isolation across job creation and download.',
        }),
      },
    ]

    for (const { label, step } of multiHopCases) {
      assert.equal(matchesMultiHopStepSignal(step), true, `${label}: matchesMultiHopStepSignal must be true`)
      assert.equal(isMultiHopChainStep(step), true, `${label}: isMultiHopChainStep must be true`)
      assert.equal(isMultiStepAssignment(step), true, `${label}: isMultiStepAssignment must be true`)
      assert.equal(classifyDispatchLane(step), 'chain', `${label}: must route to chain lane`)
      assert.equal(resolveWorkerWallClockMs(step, 900_000), 210_000, `${label}: 15m run must get 210s wall-clock cap`)
      assert.equal(resolveWorkerWallClockMs(step, 1_800_000), 210_000, `${label}: 30m run must get 210s wall-clock cap`)
      assert.equal(resolveWorkerWallClockMs(step, undefined), 210_000, `${label}: default run must get 210s wall-clock`)

      const budget = planAssignmentBudget({
        routes: ['/files/export/:id/:id'],
        parentEvidenceIds: [],
        dependsOnStepIds: [],
        multiHopChain: isMultiHopChainStep(step),
        runDurationMs: 900_000,
        baseMaxTurns: 30,
        baseWallClockMs: 120_000,
      })
      assert.equal(budget.kind, 'chain')
      assert.equal(budget.wallClockMs, 210_000)
      assert.equal(budget.wallClockSettlementMs, resolveWorkerSettlementMs(210_000, true))
    }

    // Standalone single-route sweeps and det_lead upgrades must stay at 120s.
    const singleRouteCases: Array<{ label: string; step: DispatchLaneStep }> = [
      {
        label: 'Single-route access sweep',
        step: makeStep({
          title: 'Single-route access sweep',
          hypothesis: 'Verify GET /api/v1/items/:id authorization matrix.',
          skills: ['bola-bfla'],
        }),
      },
      {
        label: 'Single-endpoint header check',
        step: makeStep({
          title: 'Single-endpoint header check',
          hypothesis: 'Check response policy on /api/v1/health.',
          category: 'misconfig-exposure',
          skills: ['false-positive-elimination'],
        }),
      },
      {
        label: 'det_lead upgrade mentioning cache path',
        step: makeStep({
          title: 'det_lead upgrade · /api/v1/cache-status',
          hypothesis: 'Verify single-endpoint header response.',
          skills: ['false-positive-elimination'],
        }),
      },
    ]

    for (const { label, step } of singleRouteCases) {
      assert.equal(matchesMultiHopStepSignal(step), false, `${label}: must stay single-route`)
      assert.equal(isMultiHopChainStep(step), false, `${label}: isMultiHopChainStep must be false`)
      assert.equal(resolveWorkerWallClockMs(step, 900_000), 120_000, `${label}: must keep 120s wall-clock`)
    }
  })
})

// Consolidated from tests/v6-dedupe-mutated.test.ts.
describe('mutated-input dedupe keys', () => {
  /**
   * v6 Phase 1: accurate dedupe keyed on the **explicitly mutated input** + verified handler.
   *
   * v5 keyed findings on `Object.keys(jsonBody)[0]`, so a proof that mutated `ownerId` could collide
   * with a different proof that mutated `id`, and reverse-proxy front paths collapsed findings that
   * resolve to different microservice handlers. The v6 key is
   *
   *   (origin, endpoint, method, mutated.kind+name, cwe)   [endpoint includes the verified handler]
   *
   * with the deprecated first-key heuristic kept only as a fallback when a finding carries no
   * explicit mutation.
   */

    const origin = 'https://app.northstar.example'

  function candidate(over: Partial<DedupeCandidate>): DedupeCandidate {
    return {
      origin,
      title: 'Injection finding',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      ...over,
    }
  }

  function existing(id: string, over: Partial<ExistingFindingRef>): ExistingFindingRef {
    return {
      id,
      origin,
      title: 'Injection finding',
      status: 'confirmed',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      ...over,
    }
  }

  function mutation(kind: MutatedInput['kind'], name: string, location?: string): MutatedInput {
    return location ? { kind, name, location } : { kind, name }
  }

  describe('mutated-input structural key', () => {
    test('key encodes origin, endpoint, method, mutation kind+name and CWE', () => {
      const fp = computeFindingFingerprint({
        origin,
        cwe: 'CWE-639',
        endpoint: '/api/invoices/123',
        method: 'get',
        mutated: mutation('param', 'ownerId', 'query'),
      })
      assert.equal(fp.normalizedEndpoint, '/api/invoices/:id')
      assert.equal(fp.key, `${origin}|/api/invoices/:id|GET|mutated:param:ownerid|CWE-639`)
      assert.equal(fp.mutatedSource, 'explicit')
      assert.deepEqual(fp.mutated, { kind: 'param', name: 'ownerid', location: 'query' })
    })

    test('same mutation is the same fingerprint across personas/spec kinds', () => {
      const a = computeFindingFingerprint({
        origin, cwe: 'CWE-89', endpoint: '/search', method: 'GET', mutated: mutation('param', 'q'),
        authState: 'persona:a', specKind: 'sql_boolean_diff',
      })
      const b = computeFindingFingerprint({
        origin, cwe: 'CWE-89', endpoint: '/search', method: 'GET', mutated: mutation('param', 'q'),
        authState: 'persona:b', specKind: 'browser_chain',
      })
      assert.equal(a.hash, b.hash)
    })

    test('two parameters on one endpoint stay distinct', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'ownerId') }),
        existingFindings: [existing('f-id', { endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'id') })],
      })
      assert.equal(decision.isDuplicate, false)
      assert.equal(decision.action, 'accept')
    })

    test('the same parameter on different endpoints stays distinct', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/api/orders/1', method: 'GET', mutated: mutation('param', 'id') }),
        existingFindings: [existing('f-invoices', { endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'id') })],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('a header mutation never merges with a body parameter of the same name', async () => {
      const header = mutation('header', 'x-tenant-id')
      const bodyParam = mutation('param', 'x-tenant-id', 'json')
      const headerFp = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/api/me', method: 'GET', mutated: header })
      const paramFp = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/api/me', method: 'GET', mutated: bodyParam })
      assert.notEqual(headerFp.hash, paramFp.hash)

      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/api/me', method: 'GET', mutated: header }),
        existingFindings: [existing('f-param', { endpoint: '/api/me', method: 'GET', mutated: bodyParam })],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('two GraphQL operations on POST /graphql stay distinct', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/graphql', method: 'POST', mutated: mutation('graphql', 'updateOrder') }),
        existingFindings: [existing('f-invoice', { endpoint: '/graphql', method: 'POST', mutated: mutation('graphql', 'invoice') })],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('two RPC procedures on one endpoint stay distinct', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/rpc', method: 'POST', mutated: mutation('rpc', 'admin.deleteUser') }),
        existingFindings: [existing('f-get', { endpoint: '/rpc', method: 'POST', mutated: mutation('rpc', 'user.get') })],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('an identical mutation still dedupes structurally', () => {
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/rpc', method: 'POST', mutated: mutation('rpc', 'user.get') }),
        [existing('f-rpc', { endpoint: '/rpc', method: 'POST', mutated: mutation('rpc', 'user.get') })],
      )
      assert.equal(decision.isDuplicate, true)
      assert.equal(decision.duplicateOfId, 'f-rpc')
      assert.equal(decision.fingerprint.mutatedSource, 'explicit')
    })
  })

  describe('verified handler identity (reverse proxy)', () => {
    test('different handlers behind one public path stay distinct', () => {
      const front = candidate({ endpoint: '/api/orders/1', method: 'GET', handler: '/svc-orders/orders/:id', mutated: mutation('param', 'id') })
      const other = existing('f-billing', { endpoint: '/api/orders/1', method: 'GET', handler: '/svc-billing/orders/:id', mutated: mutation('param', 'id') })
      const decision = checkStructuralDuplicate(front, [other])
      assert.equal(decision.isDuplicate, false)
      assert.equal(decision.fingerprint.handler, '/svc-orders/orders/:id')
    })

    test('a handler difference also blocks the semantic fallback', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: candidate({ endpoint: '/api/orders/1', method: 'GET', handler: '/svc-orders/orders/:id' }),
        existingFindings: [existing('f-billing', { endpoint: '/api/orders/1', method: 'GET', verifiedEndpoint: 'GET https://app.northstar.example/svc-billing/orders/:id' })],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('the same handler and mutation dedupes', () => {
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/api/orders/1', method: 'GET', handler: '/svc-orders/orders/:id', mutated: mutation('param', 'id') }),
        [existing('f-orders', { endpoint: '/api/orders/999', method: 'GET', handler: '/svc-orders/orders/:id', mutated: mutation('param', 'id') })],
      )
      assert.equal(decision.isDuplicate, true)
      assert.equal(decision.duplicateOfId, 'f-orders')
    })

    test('handler normalization accepts bare paths, URLs and METHOD-prefixed refs', () => {
      assert.equal(normalizeHandlerRef('/svc-orders/Orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef('https://app.northstar.example/svc-orders/orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef('GET /svc-orders/orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef(''), '')
    })
  })

  describe('deprecated first-key fallback', () => {
    test('legacy keys are byte-identical when no mutation is present', () => {
      const fp = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: 'https://app.northstar.example/api/invoices/123', method: 'get', param: 'id',
        authState: 'persona:a', specKind: 'http_chain',
      })
      assert.equal(fp.key, `${origin}|/api/invoices/:id|GET|id|CWE-639`)
      assert.equal(fp.mutatedSource, 'legacy')
      assert.equal(fp.mutated, null)

      const gql = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/graphql', method: 'POST', graphqlField: 'Invoice' })
      assert.equal(gql.key, `${origin}|/graphql|POST|gql:invoice|CWE-639`)
    })

    test('http_chain specs without an explicit mutation keep the first-key heuristic', () => {
      const fields = extractSpecDedupeFields({
        kind: 'http_chain',
        steps: [{ role: 'probe', request: { method: 'POST', pathAndQuery: '/api/prefs', persona: 'p', jsonBody: { theme: 'dark', locale: 'en' } } }],
      })
      assert.equal(fields.mutated, undefined)
      assert.equal(fields.param, 'theme')
    })

    test('a v5 finding without mutated data still matches the same explicit mutation', () => {
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'id') }),
        [existing('f-v5', { endpoint: '/api/invoices/1', method: 'GET', param: 'id' })],
      )
      assert.equal(decision.isDuplicate, true)
      assert.equal(decision.duplicateOfId, 'f-v5')
    })

    test('a stored legacy fingerprintHash still matches a formerly-written finding', () => {
      const legacyHash = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: '/api/invoices/1', method: 'GET', param: 'id',
      }).hash
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'id') }),
        [existing('f-stored', { endpoint: '/api/invoices/1', method: 'GET', fingerprintHash: legacyHash })],
      )
      assert.equal(decision.isDuplicate, true)
    })

    test('a header mutation never falls back onto a legacy first-key collision', () => {
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/api/prefs', method: 'POST', mutated: mutation('header', 'x-tenant') }),
        [existing('f-v5', { endpoint: '/api/prefs', method: 'POST', param: 'x-tenant' })],
      )
      assert.equal(decision.isDuplicate, false)
    })

    test('a colliding stored legacy hash never merges two different explicit mutations', () => {
      const collision = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: '/api/invoices/1', method: 'GET', param: 'id',
      }).hash
      const decision = checkStructuralDuplicate(
        candidate({ endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'id'), fingerprintHash: collision }),
        [existing('f-owner', { endpoint: '/api/invoices/1', method: 'GET', mutated: mutation('param', 'ownerId'), fingerprintHash: collision })],
      )
      assert.equal(decision.isDuplicate, false)
    })
  })

  describe('spec-declared mutations', () => {
    test('sql specs declare param, header and graphql-var mutations', () => {
      const body = extractSpecDedupeFields({
        kind: 'sql_boolean_diff', targetOrigin: origin, method: 'POST', pathAndQuery: '/api/search', paramName: 'filter.name', paramLocation: 'json',
      })
      assert.deepEqual(body.mutated, { kind: 'param', name: 'filter.name', location: 'json' })

      const header = extractSpecDedupeFields({
        kind: 'sql_time_diff', targetOrigin: origin, method: 'GET', pathAndQuery: '/api/search', paramName: 'X-Filter', paramLocation: 'header',
      })
      assert.deepEqual(header.mutated, { kind: 'header', name: 'X-Filter', location: 'header' })

      const gqlVar = extractSpecDedupeFields({
        kind: 'sql_boolean_diff', targetOrigin: origin, method: 'POST', pathAndQuery: '/graphql', paramName: 'id', paramLocation: 'graphql_var',
      })
      assert.deepEqual(gqlVar.mutated, { kind: 'graphql', name: 'id', location: 'graphql_var' })
    })

    test('graphql, cache and upload specs declare their mutated input', () => {
      const gql = extractSpecDedupeFields({
        kind: 'http_chain',
        steps: [{ role: 'probe', request: { method: 'POST', pathAndQuery: '/graphql', persona: 'p', jsonBody: { query: 'query Order($id: ID) { order(id: $id) { id } }' } } }],
      })
      assert.deepEqual(gql.mutated, { kind: 'graphql', name: 'order' })

      const cache = extractSpecDedupeFields({
        kind: 'cache_differential', probePath: '/api/page', method: 'GET', poisonHeaders: { 'X-Forwarded-Host': 'evil.example' },
      })
      assert.deepEqual(cache.mutated, { kind: 'header', name: 'x-forwarded-host', location: 'header' })

      const upload = extractSpecDedupeFields({
        kind: 'upload_probe', uploadRequest: { pathAndQuery: '/api/upload', method: 'POST', fieldName: 'avatar' },
      })
      assert.deepEqual(upload.mutated, { kind: 'param', name: 'avatar', location: 'form' })
    })

    test('two sql params on one endpoint stay distinct', async () => {
      const byName = extractSpecDedupeFields({
        kind: 'sql_boolean_diff', targetOrigin: origin, method: 'GET', pathAndQuery: '/api/search', paramName: 'authorName', paramLocation: 'query',
      })
      const byTag = extractSpecDedupeFields({
        kind: 'sql_boolean_diff', targetOrigin: origin, method: 'GET', pathAndQuery: '/api/search', paramName: 'tag', paramLocation: 'query',
      })
      const decision = await evaluateSubmissionDedupe({
        candidate: { ...candidate({ cwe: 'CWE-89', category: 'injection' }), ...byTag },
        existingFindings: [{ ...existing('f-name', { cwe: 'CWE-89', category: 'injection' }), ...byName }],
      })
      assert.equal(decision.isDuplicate, false)
    })
  })

  describe('origin-wide classes keep collapsing', () => {
    test('CORS reflections on different paths still collapse per host', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: { origin, title: 'CORS on /b', cwe: 'CWE-942', category: 'cors-client-side', severity: 'low', endpoint: '/b' },
        existingFindings: [{ id: 'f-cors', origin, title: 'CORS on /a', status: 'confirmed', cwe: 'CWE-942', category: 'cors-client-side', severity: 'medium', endpoint: '/a' }],
      })
      assert.equal(decision.isDuplicate, true)
      assert.equal(decision.duplicateOfId, 'f-cors')
    })

    test('origin-wide collapse ignores handler differences by design', async () => {
      const decision = await evaluateSubmissionDedupe({
        candidate: { origin, title: 'CORS on /b', cwe: 'CWE-942', category: 'cors-client-side', severity: 'low', endpoint: '/b', handler: '/svc-b' },
        existingFindings: [{ id: 'f-cors', origin, title: 'CORS on /a', status: 'confirmed', cwe: 'CWE-942', category: 'cors-client-side', severity: 'medium', endpoint: '/a', handler: '/svc-a' }],
      })
      assert.equal(decision.isDuplicate, true)
    })
  })

  describe('mutated input normalization', () => {
    test('rejects empty/unknown mutations and lowercases case-insensitive kinds', () => {
      assert.equal(normalizeMutatedInput(null), null)
      assert.equal(normalizeMutatedInput({ kind: 'param', name: '  ' }), null)
      assert.deepEqual(normalizeMutatedInput({ kind: 'header', name: 'X-Tenant-Id' }), { kind: 'header', name: 'x-tenant-id' })
      assert.deepEqual(normalizeMutatedInput({ kind: 'rpc', name: 'Admin.GetUser' }), { kind: 'rpc', name: 'Admin.GetUser' })
    })
  })
})
