/**
 * Twenty white-box unblock + live KIS capture wiring.
 *
 * 1. Repo staging / repo disk caps default to 1 GiB so real-world monorepos (Twenty is ~256 MiB + 4 KB) are not
 *    blinded by a 256 MiB micro-cap (`repo_bash session_open_failed`).
 * 2. `evaluateV11Claim` persists a redacted `KernelInputSnapshotV1` for `flow_canary` / `intra_tenant_rbac_bfla` when a
 *    `kisSink` is provided, best-effort: the verdict is byte-identical with or without the sink, and a failing store
 *    never throws out of the adjudicator.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { createKernel, evaluateFlowCanary, type HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { DEFAULT_MAX_PROJECT_DISK_BYTES, DEFAULT_MAX_REPO_DISK_BYTES } from '../src/server/remediation/github-repo-sync.ts'
import { DEFAULT_MAX_STAGE_BYTES } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  evaluateV11Claim, type V11ClaimContext, type V11FlowCanaryClaim, type V11KisPersistResult, type V11KisSink,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { hydrateFlowCanaryInput, parseKernelInputSnapshot, type KisStoreLike } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'

const GiB = 1024 * 1024 * 1024
/** Twenty's observed staged size in Gate B #4 (4 KB over the old 256 MiB default). */
const TWENTY_STAGED_BYTES = 268_439_668

test('repo staging and repo disk caps default to 1 GiB (real monorepos fit; project cap still bounds the total)', () => {
  assert.equal(DEFAULT_MAX_STAGE_BYTES, GiB)
  assert.equal(DEFAULT_MAX_REPO_DISK_BYTES, GiB)
  assert.ok(TWENTY_STAGED_BYTES < DEFAULT_MAX_STAGE_BYTES)
  assert.ok(TWENTY_STAGED_BYTES < DEFAULT_MAX_REPO_DISK_BYTES)
  assert.ok(DEFAULT_MAX_REPO_DISK_BYTES <= DEFAULT_MAX_PROJECT_DISK_BYTES, 'one repo may never exceed the project cap')
})

// ------------------------------------------------------------------------------------------------
// KIS wiring fixtures
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const CANARY = 'kovo_fc_9f3a7b2c1d8e4f60a5'
const PERSONA_SECRET = 'persona-secret-value-never-persisted-7c1e'
const BEARER = 'kis-test-bearer-credential-3b9d0f6a2e'

const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: privilege, tenantRef, privilege, authKind: 'bearer', secret: PERSONA_SECRET, canaryMarkers: [] }) as unknown as ResolvedPersona
const PERSONAS = new Map<string, ResolvedPersona>([
  ['org_a_owner', persona('org_a_owner', 'org_a', 'owner')],
  ['org_b_owner', persona('org_b_owner', 'org_b', 'owner')],
])
const MINT: HostCanaryMintRecord = {
  canary: CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'ex_seed', mintedSeq: 1,
}

type Ex = Omit<HostExchangeFactInput, 'origin' | 'responseHeaders'>
function logOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog({})
  for (const e of exchanges) {
    log.recordExchange({
      origin: ORIGIN, responseHeaders: { 'content-type': 'application/json' },
      actorTenant: e.actor ? PERSONAS.get(e.actor)?.tenantRef ?? null : null, ...e,
    })
  }
  return log
}
const authed = { accept: 'application/json', authorization: `Bearer ${BEARER}` }
function flowLog(): HostFactLog {
  return logOf([
    { seq: 1, exchangeId: 'ex_seed', actor: 'org_a_owner', status: 201, method: 'POST', pathAndQuery: '/api/docs', requestHeaders: authed,
      rawRequestBody: JSON.stringify({ title: CANARY }), rawResponseBody: JSON.stringify({ id: 'doc_1' }) },
    { seq: 2, exchangeId: 'ex_probe', actor: 'org_b_owner', status: 200, method: 'GET', pathAndQuery: '/api/docs/doc_1', requestHeaders: authed,
      rawRequestBody: null, rawResponseBody: JSON.stringify({ id: 'doc_1', title: CANARY }) },
    { seq: 3, exchangeId: 'ex_anon', actor: null, status: 401, method: 'GET', pathAndQuery: '/api/docs/doc_1', requestHeaders: { accept: 'application/json' },
      rawRequestBody: null, rawResponseBody: '{"error":"unauthorized"}' },
  ])
}
const FLOW_CLAIM: V11FlowCanaryClaim = {
  oracle: 'flow_canary', canary: CANARY, seedExchangeId: 'ex_seed', probeExchangeId: 'ex_probe', anonControlExchangeId: 'ex_anon',
}

function memoryStore(): KisStoreLike & { rows: KernelInputSnapshotRow[] } {
  const rows: KernelInputSnapshotRow[] = []
  return {
    rows,
    insertKernelInputSnapshot(r) {
      const row = { ...r, id: `kis_${rows.length + 1}`, createdAt: '2026-12-04T00:00:00.000Z' } as KernelInputSnapshotRow
      rows.push(row)
      return row
    },
  }
}
const ctxOf = (factLog: HostFactLog, kisSink?: V11KisSink): V11ClaimContext =>
  ({ kernel: createKernel(), factLog, personas: PERSONAS, hostMintLedger: [MINT], ...(kisSink ? { kisSink } : {}) })

test('flow_canary: kisSink persists one redacted, hydratable KernelInputSnapshotV1 and leaves the verdict untouched', () => {
  const store = memoryStore()
  const results: V11KisPersistResult[] = []
  const baseline = evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog()))
  const wired = evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog(), {
    store, runId: 'run_kis', attemptIndex: 7, opId: 'GET /api/docs/{id}', onResult: r => results.push(r),
  }))
  assert.equal(baseline.confirmed, true, baseline.reason)
  assert.deepEqual(wired, baseline, 'diagnostic capture must never change the adjudication')

  assert.equal(store.rows.length, 1)
  const row = store.rows[0]!
  assert.equal(row.runId, 'run_kis')
  assert.equal(row.attemptIndex, 7)
  assert.equal(row.oracle, 'flow_canary')
  assert.equal(row.outcome, 'confirmed')
  assert.equal(row.opId, 'GET /api/docs/{id}')
  assert.deepEqual(results, [{ saved: true, oracle: 'flow_canary', snapshotId: row.id }])

  // Secret-free: bearer credential fingerprinted, persona secrets never captured; the canary survives verbatim.
  assert.ok(!row.snapshotJson.includes(BEARER), 'bearer credential must not be persisted')
  assert.ok(!row.snapshotJson.includes(PERSONA_SECRET), 'persona secret must not be persisted')
  assert.ok(row.snapshotJson.includes('kis-fp:'), 'credential headers become equality-preserving fingerprints')
  assert.ok(row.snapshotJson.includes(CANARY))

  const snap = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(snap)
  assert.equal(snap.claims.probe, 'ex_probe')
  assert.deepEqual(snap.personas.map(p => [p.handle, p.tenantRef, p.role]), [
    ['org_a_owner', 'org_a', 'owner'], ['org_b_owner', 'org_b', 'owner'], ['anonymous', null, null],
  ])
  // Offline re-evaluation against the unchanged kernel reproduces the live verdict (kovo-why counterfactual base).
  assert.equal(evaluateFlowCanary(hydrateFlowCanaryInput(snap)).confirmed, true)
})

test('intra_tenant_rbac_bfla: kisSink persists an access_control snapshot for a rejected claim', () => {
  const store = memoryStore()
  const log = logOf([
    { seq: 1, exchangeId: 'ex_rbac_probe', actor: 'org_a_owner', status: 200, method: 'DELETE', pathAndQuery: '/api/members/m_2',
      requestHeaders: authed, rawRequestBody: null, rawResponseBody: '{"ok":true}' },
  ])
  const out = evaluateV11Claim({ oracle: 'intra_tenant_rbac', probeExchangeId: 'ex_rbac_probe' }, ctxOf(log, { store, runId: 'run_rbac', attemptIndex: 0 }))
  assert.equal(out.confirmed, false)
  assert.equal(store.rows.length, 1)
  const row = store.rows[0]!
  assert.equal(row.oracle, 'access_control')
  assert.equal(row.outcome, 'rejected')
  assert.equal(row.reasonCode, out.rejectedBy)
  assert.ok(!row.snapshotJson.includes(BEARER))
  assert.equal(parseKernelInputSnapshot(row.snapshotJson)?.claims.probe, 'ex_rbac_probe')
})

test('KIS persistence is best-effort: a throwing store or callback never fails the adjudication', async () => {
  const baseline = evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog()))
  const results: V11KisPersistResult[] = []
  const broken: KisStoreLike = { insertKernelInputSnapshot() { throw new TypeError('database is locked') } }
  const out = evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog(), { store: broken, runId: 'run_x', attemptIndex: 1, onResult: r => results.push(r) }))
  assert.deepEqual(out, baseline)
  assert.deepEqual(results, [{ saved: false, oracle: 'flow_canary', reason: 'persist_failed', errorName: 'TypeError' }])

  // Without a callback (or with a throwing one) the failure surfaces as a structured process warning, never a throw.
  const warnings: string[] = []
  const onWarning = (w: Error & { code?: string }): void => { warnings.push(`${w.code}:${w.message}`) }
  process.on('warning', onWarning)
  try {
    assert.deepEqual(evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog(), { store: broken, runId: 'run_x', attemptIndex: 2 })), baseline)
    const store = memoryStore()
    const throwingCb = evaluateV11Claim(FLOW_CLAIM, ctxOf(flowLog(), {
      store, runId: 'run_x', attemptIndex: 3, onResult: () => { throw new RangeError('callback bug') },
    }))
    assert.deepEqual(throwingCb, baseline)
    assert.equal(store.rows.length, 1)
    // emitWarning dispatches on the next tick.
    await new Promise<void>(resolve => setImmediate(resolve))
  } finally {
    process.off('warning', onWarning)
  }
  assert.ok(warnings.some(w => w.startsWith('KOVO_KIS_PERSIST:') && w.includes('persist_failed')), warnings.join('\n'))
  assert.ok(warnings.some(w => w.startsWith('KOVO_KIS_PERSIST:') && w.includes('RangeError')), warnings.join('\n'))
  assert.ok(warnings.every(w => !w.includes('database is locked')), 'raw error messages stay out of warnings')
})
