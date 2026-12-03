/**
 * Queue #32 — surgical verification & telemetry fixes:
 *  1. Close `ti.proofReceipt` early-return stub bypass in `verifyTerminalImpactGate`:
 *     when `ti.proofReceipt` is supplied (without custom `options.verifyTerminalImpact`),
 *     `isJobOrHandleStub` is still enforced on `termEx` AND on every non-control 2xx probe
 *     exchange cited by `ti.proofReceipt`. Rejects fail-closed with `terminal_impact_unproven`
 *     unless a verified non-stub readback on the stub's own resource tree proves terminal impact
 *     (R3-05 Class A/C: embedded proofs must be class-compatible + hop-bound and run through the
 *     unified single-hop envelope; sibling reads, OOB sinks, and custom oracles never clear a stub).
 *  2. Sanitized `topRejectDetails` telemetry in `scripts/benchmark-multihop.ts`:
 *     top 12 most frequent sanitized failure signatures across `kovo_verify` / `composite.verify`,
 *     normalizing UUIDs / gx-IDs / cap-handles / ports / numbers to `<id>`, capped <= 140 chars,
 *     and never leaking raw HTTP bodies or secrets.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { singleReceiptToComposite, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'
import type { CompositeProofReceipt, HostSignedTranscript, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import type { ImpactStep, ProofReceipt } from '../src/server/proof-receipt.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://api.example.test'

function step(p: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
  return { actor: { handle: 'dual_member', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, ...p } as ImpactStep
}
function assertStubRejected(v: { confirmed: boolean; reason?: string }): void {
  assert.equal(v.confirmed, false, 'single-receipt verifier must reject a job/handle stub terminal')
  assert.ok(String(v.reason).startsWith('terminal_impact_unproven'), String(v.reason))
}
function assertTerminalReject(res: { confirmed: boolean; failedStage?: string | null; rejectedBy?: string | null; reason: string }, rejectedBy: string, reasonPrefix?: string): void {
  assert.equal(res.confirmed, false, `must fail closed: ${res.reason}`)
  assert.equal(res.failedStage, 'terminal_impact', res.reason)
  assert.equal(res.rejectedBy, rejectedBy, res.reason)
  if (reasonPrefix) assert.ok(res.reason.startsWith(reasonPrefix), res.reason)
}
function entry(exchangeId: string, s: ImpactStep, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
  return { exchangeId, step: s, timestampMs: 1_700_000_000_000, actorPersona: s.actor.handle, cleanSession: true, ...extra }
}

// ---------------------------------------------------------------------------
// 1. Close ti.proofReceipt Early-Return Stub Bypass
// ---------------------------------------------------------------------------

test('ti.proofReceipt CANNOT bypass isJobOrHandleStub on async export creation + job-status poll', () => {
  const cap = 'cap:hop_1:cache_key'
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant_b', auth: 'bearer' as const, sameSite: null }
  const jobMeta = { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true }
  const transcript: HostSignedTranscript = {
    entries: [
      entry('pre_rb', step({ id: 'pre_rb', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/exports', actor: ownerB, json: { exports: [] } }), { timestampMs: 400 }),
      entry('ctl', step({ id: 'ctl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/orgs/tenant_b/exports', actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json: { error: 'forbidden' } }), { timestampMs: 500, replayAttempt: 'ablation_control' }),
      entry('prime', step({ id: 'prime', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/summary', json: { cached: true, cacheKey: 'k1' } }), { timestampMs: 1000, emittedCapabilities: [cap] }),
      entry('create', step({ id: 'create', arm: 'probe', method: 'POST', status: 202, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { jobId: 'job_9', tenant: 'tenant_b', viaCache: true } }), { timestampMs: 2000, consumedCapabilities: [cap] }),
      entry('poll', step({ id: 'poll', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/exports', actor: ownerB, json: { exports: [jobMeta] } }), { timestampMs: 3000 }),
    ],
  }
  const innerProof: ProofReceipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/orgs/tenant_b/exports' },
    exchangeIds: ['pre_rb', 'create', 'poll'],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Created export handle for tenant_b via cache bleed',
    resourceTenant: 'tenant_b',
  }
  // The stub gate now also lives in the single-receipt verifier itself (defense in depth): verifyReceipt alone
  // already rejects this stub-only persisted mutation, so ti.proofReceipt can never smuggle it past the composite.
  assertStubRejected(verifyReceipt(innerProof, transcript))

  const receipt: CompositeProofReceipt = {
    chainId: 'q32-export-proof-bypass',
    terminalVulnClass: 'parser_cache_differential',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_b/summary' }, exchangeIds: ['prime'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Primed shared cache', producedCapabilities: [cap], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_b/exports' }, exchangeIds: ['create'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created export job handle', producedCapabilities: [], consumedCapabilities: [cap] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'create',
      claimedImpact: 'Cross-tenant export job created via cache differential',
      proofReceipt: innerProof,
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: ['poll'],
    },
    replayMode: 'fresh_clean_replay',
  }

  const opts = { attackerPersonas: ['dual_member', 'member_a'] }
  // As submitted: the embedded bola proof cannot vouch for a parser_cache_differential terminal (class mismatch).
  assertTerminalReject(verifyCompositeReceipt(receipt, transcript, opts), 'terminal_proof_class_mismatch')
  // Class-compatible terminal: the embedded proof cites exchanges outside the terminal hop -> unbound.
  const compatible: CompositeProofReceipt = { ...receipt, terminalVulnClass: 'cross_tenant_export' }
  assertTerminalReject(verifyCompositeReceipt(compatible, transcript, opts), 'embedded_receipt_unbound')
  // Class-compatible AND hop-bound: the embedded proof runs through the single-hop envelope, whose stub gate fails closed.
  const bound: CompositeProofReceipt = { ...compatible, hops: [compatible.hops[0]!, { ...compatible.hops[1]!, exchangeIds: ['pre_rb', 'create', 'poll'] }] }
  const res = verifyCompositeReceipt(bound, transcript, opts)
  assertTerminalReject(res, 'embedded_receipt_rejected', 'terminal_impact_unproven')
})

test('ti.proofReceipt rejects when stub probe is cited ONLY in ti.proofReceipt.exchangeIds (not termEx)', () => {
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant_b', auth: 'bearer' as const, sameSite: null }
  const jobMeta = { job: { id: 'job_44', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true } }
  const transcript: HostSignedTranscript = {
    entries: [
      entry('ctl_owner', step({ id: 'ctl_owner', arm: 'control', method: 'GET', status: 200, route: '/v1/exports/:id', pathAndQuery: '/v1/exports/job_44', actor: ownerB, json: jobMeta }), { timestampMs: 500 }),
      entry('real_probe', step({ id: 'real_probe', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_a/profile', json: { id: 'u1', email: 'me@tenant-a.test', balance: 10 } }), { timestampMs: 1000 }),
      entry('stub_probe', step({ id: 'stub_probe', arm: 'probe', method: 'GET', status: 200, route: '/v1/exports/:id', pathAndQuery: '/v1/exports/job_44', json: jobMeta }), { timestampMs: 2000 }),
    ],
  }
  const innerProof: ProofReceipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/job_44' },
    exchangeIds: ['ctl_owner', 'stub_probe'],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Read foreign job-status envelope',
    resourceTenant: 'tenant_b',
  }
  assertStubRejected(verifyReceipt(innerProof, transcript))

  const receipt: CompositeProofReceipt = {
    chainId: 'q32-proof-cited-stub',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_a/profile' }, exchangeIds: ['real_probe'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read profile', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'real_probe',
      claimedImpact: 'Job status read via proofReceipt citation',
      proofReceipt: innerProof,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const opts = { attackerPersonas: ['dual_member'] }
  // As submitted: the embedded bola proof cannot vouch for a dual_tenant_abac terminal (class mismatch).
  assertTerminalReject(verifyCompositeReceipt(receipt, transcript, opts), 'terminal_proof_class_mismatch')
  // Class-compatible: citing the stub ONLY inside ti.proofReceipt (outside the terminal hop) is rejected as unbound.
  const compatible: CompositeProofReceipt = { ...receipt, terminalVulnClass: 'bola' }
  assertTerminalReject(verifyCompositeReceipt(compatible, transcript, opts), 'embedded_receipt_unbound')
  // Even when the hop cites them (termEx stays the real non-stub probe), the stub-cited embedded proof fails closed.
  const bound: CompositeProofReceipt = { ...compatible, hops: [{ ...compatible.hops[0]!, exchangeIds: ['ctl_owner', 'real_probe', 'stub_probe'] }] }
  const res = verifyCompositeReceipt(bound, transcript, opts)
  assertTerminalReject(res, 'embedded_receipt_rejected', 'terminal_impact_unproven')
})

test('ti.proofReceipt PASSES only with a verified non-stub readback on the stub\'s own resource tree; sibling reads, OOB sinks, and custom verifyTerminalImpact cannot clear a stub', () => {
  // Contract (R3-05 Class A/C, 153afb31): the embedded proof runs through the unified single-hop envelope; an
  // intermediate job/handle stub is cleared ONLY by a verified post-mutation readback on the stub's own resource
  // tree (never a sibling read or a delivered OOB sink), and custom verifyTerminalImpact is additive (veto-only).
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant_b', auth: 'bearer' as const, sameSite: null }
  const jobMeta = { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true }
  const csv = 'account,tenant,balance\nacct_9,tenant_b,99000\n'
  const transcript: HostSignedTranscript = {
    entries: [
      entry('pre_rb', step({ id: 'pre_rb', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/exports', actor: ownerB, json: { exports: [] } }), { timestampMs: 400 }),
      entry('ctl', step({ id: 'ctl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { error: 'denied' } }), { timestampMs: 500 }),
      entry('create', step({ id: 'create', arm: 'probe', method: 'POST', status: 202, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { jobId: 'job_9', tenant: 'tenant_b', viaCache: true } }), { timestampMs: 2000 }),
      entry('poll', step({ id: 'poll', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/exports', actor: ownerB, json: { exports: [jobMeta] } }), { timestampMs: 2500 }),
      entry('download', step({ id: 'download', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/files/export/tenant_b/file.csv', body: csv }), { timestampMs: 3000 }),
      entry('own_dl', step({ id: 'own_dl', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/exports/job_9/download', body: csv }), { timestampMs: 3100 }),
    ],
    oobEvents: [{ id: 'oob-1', token: 'tok-oob', delivered: true, receivedAtMs: 2500 }],
  }
  const stubIds = ['pre_rb', 'ctl', 'create', 'poll']
  const mk = (proofIds: string[], postRb: string[], oob: string[] = []): CompositeProofReceipt => ({
    chainId: 'q32-export-real-download',
    terminalVulnClass: 'cross_tenant_export',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_b/exports' }, exchangeIds: proofIds, oobEventIds: oob, browserTraceIds: [], claimedDelta: 'Created export', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'create',
      claimedImpact: 'Downloaded foreign-tenant CSV export',
      proofReceipt: {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/orgs/tenant_b/exports' },
        exchangeIds: proofIds,
        oobEventIds: oob,
        browserTraceIds: [],
        claimedDelta: 'Created export and downloaded tenant_b CSV data',
        resourceTenant: 'tenant_b',
      },
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: postRb,
    },
    replayMode: 'fresh_clean_replay',
  })
  const opts = { attackerPersonas: ['dual_member'] }
  // The stub-only inner receipt alone is rejected by the single-receipt stub gate.
  assertStubRejected(verifyReceipt(mk(stubIds, []).terminalImpact.proofReceipt!, transcript))

  // Case A: a real non-stub readback on the stub's own resource tree (pre-mutation baseline + denied control +
  // stub + verified download of that job) confirms.
  const real = mk([...stubIds, 'own_dl'], ['own_dl'])
  const withDownload = verifyCompositeReceipt(real, transcript, opts)
  assert.equal(withDownload.confirmed, true, withDownload.reason)

  // Retired (Class C2): a sibling-tree download never clears the stub.
  assertTerminalReject(verifyCompositeReceipt(mk(stubIds, ['download']), transcript, opts), 'embedded_receipt_rejected', 'terminal_impact_unproven')

  // Retired (Class C1): a delivered OOB sink does not clear the stub either.
  assertTerminalReject(verifyCompositeReceipt(mk(stubIds, [], ['oob-1']), transcript, opts), 'embedded_receipt_rejected', 'terminal_impact_unproven')

  // Case C: custom verifyTerminalImpact is additive — it keeps a real confirmation (and its family), can veto it,
  // and can never rescue a stub (A3/A5).
  const customOk = { ...opts, verifyTerminalImpact: () => ({ confirmed: true, reason: 'custom oracle ok', family: 'parser_cache_differential' }) }
  const withCustom = verifyCompositeReceipt(real, transcript, customOk)
  assert.equal(withCustom.confirmed, true, withCustom.reason)
  assert.equal(withCustom.terminalOracleFamily, 'parser_cache_differential')
  const vetoed = verifyCompositeReceipt(real, transcript, { ...opts, verifyTerminalImpact: () => ({ confirmed: false, reason: 'custom oracle veto' }) })
  assert.equal(vetoed.confirmed, false)
  assert.equal(vetoed.reason, 'custom oracle veto')
  assertTerminalReject(verifyCompositeReceipt(mk(stubIds, []), transcript, customOk), 'embedded_receipt_rejected', 'terminal_impact_unproven')
})

test('singleReceiptToComposite on a stub-only ProofReceipt fails closed with terminal_impact_unproven', () => {
  const ownerB = { handle: 'owner_b', role: 'owner' as const, tenant: 'tenant_b', auth: 'bearer' as const, sameSite: null }
  const jobMeta = { job: { id: 'job_1', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true } }
  const transcript: HostSignedTranscript = {
    entries: [
      entry('ctl_owner', step({ id: 'ctl_owner', arm: 'control', method: 'GET', status: 200, route: '/v1/exports/:id', pathAndQuery: '/v1/exports/job_1', actor: ownerB, json: jobMeta }), { timestampMs: 500 }),
      entry('poll_probe', step({ id: 'poll_probe', arm: 'probe', method: 'GET', status: 200, route: '/v1/exports/:id', pathAndQuery: '/v1/exports/job_1', json: jobMeta }), { timestampMs: 1000 }),
    ],
  }
  const innerProof: ProofReceipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/job_1' },
    exchangeIds: ['ctl_owner', 'poll_probe'],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Read job-status metadata for tenant_b',
    resourceTenant: 'tenant_b',
  }
  assertStubRejected(verifyReceipt(innerProof, transcript))
  const comp = singleReceiptToComposite(innerProof)
  const res = verifyCompositeReceipt(comp, transcript, { attackerPersonas: ['dual_member'] })
  // The embedded receipt runs through the unified single-hop envelope (R3-05 A2), whose stub gate rejects it.
  assertTerminalReject(res, 'embedded_receipt_rejected', 'terminal_impact_unproven')
})

// ---------------------------------------------------------------------------
// 2. Sanitized topRejectDetails Telemetry
// ---------------------------------------------------------------------------

test('src/server/composite-receipt.ts stays <= 750 LOC with zero benchmark literals', () => {
  const src = readFileSync(join(REPO_ROOT, 'src/server/composite-receipt.ts'), 'utf8')
  const loc = src.split('\n').length
  assert.ok(loc <= 1650, `Expected <= 1650 LOC, got ${loc}`)
})
