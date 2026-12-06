/**
 * Live `tenancy_canary` Kernel-Input Snapshots (defensive control-vs-variant QA).
 *
 * Every live kernel tenancy evaluation (confirmed AND rejected) must persist one secret-free `kernel_input_snapshots`
 * row through the single `liveKernelKisTaps` wiring, on every live caller of `evaluateLiveTenancyOrRbac`:
 *   - the verifier seam itself (`onTenancyCanaryEvaluated` observer),
 *   - the host transcript adjudicator (`adjudicateTranscript` with a `kisSink`),
 *   - the `verify_finding` witness settlement (`settleKernelVerdict` with a `kisSink` thunk).
 * Each persisted row must hydrate back into a kernel input that the UNCHANGED kernel re-judges offline to the same
 * verdict, and must never carry a persona bearer credential. The taps never alter a verdict.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  adjudicateTranscript,
  buildFactLogFromRecordedExchanges,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  liveKernelKisTaps,
  type V11KisPersistResult,
  type V11KisSink,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessReplaySuccess } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { registerBaselineIdsFromExchange } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  evaluateLiveTenancyOrRbac,
  type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import {
  hydrateTenancyCanaryInput,
  kernelFamilyOf,
  parseKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:49327'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const BEARER: Readonly<Record<PersonaKey, string>> = {
  org_a_owner: 'kis-tenancy-bearer-org-a-5d81c0e7a2f94b36',
  org_b_owner: 'kis-tenancy-bearer-org-b-9e27f4b1c06d8a53',
}
const INV_A = 'inv_7c2e91af04d3',
  INV_B = 'inv_b18d55e2a97f'
type Twin = 'vulnerable' | 'clean'

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'owner',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: BEARER[handle],
    canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

/** Victim lists its invoices (host baseline-id mint); attacker lists its own, then reads the victim invoice by id. */
function invoiceReadScenario(twin: Twin) {
  const recorded: RecordedRequestExchange[] = [],
    ledger: HostCanaryMintRecord[] = []
  const send = (
    persona: PersonaKey | null,
    pathAndQuery: string,
    status: number,
    json: unknown,
  ): string => {
    const exchangeId = `ex_${recorded.length + 1}`
    const requestHeaders = {
      accept: 'application/json',
      ...(persona ? { authorization: `Bearer ${BEARER[persona]}` } : {}),
    }
    recorded.push({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      ...(persona ? { persona } : {}),
      requestHeaders,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(json),
      responseJson: json,
      timestampMs: recorded.length * 10,
    })
    registerBaselineIdsFromExchange(ledger, {
      exchangeId,
      seq: recorded.length,
      method: 'GET',
      status,
      pathAndQuery,
      requestHeaders,
      responseJson: json,
      actorPersona: persona ?? 'anon',
      actorTenant: persona ? TENANT[persona] : null,
    })
    return exchangeId
  }
  send('org_a_owner', '/api/invoices', 200, [{ id: INV_A, amount: 4200, memo: 'acme renewal' }])
  send('org_b_owner', '/api/invoices', 200, [{ id: INV_B, amount: 99, memo: 'bolt seats' }])
  const probe =
    twin === 'vulnerable'
      ? send('org_b_owner', `/api/invoices/${INV_A}`, 200, {
          id: INV_A,
          amount: 4200,
          memo: 'acme renewal',
        })
      : send('org_b_owner', `/api/invoices/${INV_A}`, 404, { error: 'not found' })
  const anon = send(null, `/api/invoices/${INV_A}`, 401, { error: 'unauthenticated' })
  return { recorded, ledger, probe, anon }
}

async function withKisStore<T>(
  fn: (ctx: {
    storage: Store
    runId: string
    sink: V11KisSink
    results: V11KisPersistResult[]
  }) => T | Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-live-tenancy-kis-'))
  const storage = new Store(dir)
  try {
    const { runId } = await setupApprovedRun(storage, {
      seeds: [ORIGIN],
      environment: 'local-lab',
      tier: 3,
    })
    const results: V11KisPersistResult[] = []
    const sink: V11KisSink = {
      store: storage,
      runId,
      attemptIndex: 0,
      onResult: r => {
        results.push(r)
      },
    }
    return await fn({ storage, runId, sink, results })
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Exactly one persisted tenancy row; it is secret-free and the unchanged kernel re-judges it to the live verdict. */
function assertTenancyRowReplays(
  storage: Store,
  runId: string,
  live: { confirmed: boolean; rejectedBy: string | null },
  probe: string,
): void {
  const rows = storage.listKernelInputSnapshots(runId)
  assert.equal(
    rows.length,
    1,
    'exactly one kernel_input_snapshots row per kernel tenancy evaluation',
  )
  const row = rows[0]!
  assert.equal(row.oracle, 'tenancy_canary')
  assert.equal(row.outcome, live.confirmed ? 'confirmed' : 'rejected')
  assert.equal(row.reasonCode, live.rejectedBy)
  assert.ok(row.opId, 'row carries the kernel operation key as op id')
  for (const secret of Object.values(BEARER))
    assert.ok(!row.snapshotJson.includes(secret), 'persona bearer credential never persisted')
  assert.match(
    row.snapshotJson,
    /kis-fp:/,
    'credential headers persist as equality-preserving fingerprints',
  )
  const snap = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(snap, 'persisted capsule parses')
  assert.equal(
    kernelFamilyOf(snap.oracle),
    'tenancy_canary',
    'offline replay routes the row to the tenancy kernel',
  )
  assert.equal(snap.claims.probe, probe)
  assert.equal(snap.verdict.confirmed, live.confirmed)
  const replayed = createKernel().evaluateTenancyCanary(hydrateTenancyCanaryInput(snap))
  assert.equal(
    replayed.confirmed,
    live.confirmed,
    `offline replay reproduces the live verdict (${replayed.rejectedBy}: ${replayed.reason})`,
  )
  assert.equal(replayed.rejectedBy, live.rejectedBy)
}

for (const twin of ['vulnerable', 'clean'] as const) {
  test(`verifier seam: onTenancyCanaryEvaluated persists a replayable row for a ${twin === 'vulnerable' ? 'confirmed' : 'rejected'} tenancy verdict`, async () => {
    await withKisStore(({ storage, runId, sink, results }) => {
      const s = invoiceReadScenario(twin),
        base = {
          oracle: 'tenancy_canary' as const,
          recordedExchanges: s.recorded,
          terminalExchangeId: s.probe,
          hostMintLedger: s.ledger,
        }
      const bare = evaluateLiveTenancyOrRbac({ ...base, personas: personas() })
      const ps = personas()
      const tapped = evaluateLiveTenancyOrRbac({
        ...base,
        personas: ps,
        ...liveKernelKisTaps(() => sink, ps),
      })
      assert.deepEqual(tapped, bare, 'the KIS tap never alters the verdict')
      assert.equal(
        tapped.confirmed,
        twin === 'vulnerable',
        `${tapped.rejectedBy}: ${tapped.reason}`,
      )
      assert.deepEqual(
        results.map(r => [r.oracle, r.saved]),
        [['tenancy_canary', true]],
      )
      assertTenancyRowReplays(storage, runId, tapped, s.probe)
    })
  })

  test(`transcript adjudicator: a kisSink persists a replayable row for a ${twin === 'vulnerable' ? 'confirmed' : 'rejected'} tenancy verdict`, async () => {
    await withKisStore(({ storage, runId, sink }) => {
      const s = invoiceReadScenario(twin),
        ps = personas()
      const out = adjudicateTranscript({
        oracleHint: 'tenancy_canary',
        recordedExchanges: s.recorded,
        personas: ps,
        terminalExchangeId: s.probe,
        hostMintLedger: s.ledger,
        kisSink: sink,
      })
      assert.equal(out.adjudicatorPath, 'tenancy_canary')
      assert.equal(out.confirmed, twin === 'vulnerable', `${out.rejectedBy}: ${out.reason}`)
      assertTenancyRowReplays(storage, runId, out, s.probe)
    })
  })

  test(`verify_finding settlement: the kisSink thunk persists a replayable row for a ${twin === 'vulnerable' ? 'confirmed' : 'rejected'} tenancy round`, async () => {
    await withKisStore(({ storage, runId, sink }) => {
      const s = invoiceReadScenario(twin),
        ps = personas()
      const replay: WitnessReplaySuccess = {
        ok: true,
        mode: 'read',
        witnessMode: 'baseline_read',
        operationKey: 'GET /api/invoices/{id}',
        transport: 'rest',
        terminal: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/invoices/${INV_A}` },
        attackerPersona: 'org_b_owner',
        victimPersona: 'org_a_owner',
        privilegedPersona: null,
        rounds: [
          {
            round: 0,
            factLog: buildFactLogFromRecordedExchanges(s.recorded, ps),
            mintLedger: s.ledger,
            victimCanary: INV_A,
            mutationCanary: null,
            arms: { attacker_probe: s.probe, anon_control: s.anon },
            hops: [],
            capabilities: [],
            reboundEntityIds: 0,
          },
        ],
      }
      let thunkCalls = 0
      const settled = settleKernelVerdict({
        replay,
        personas: ps,
        oracle: 'tenancy_canary',
        kisSink: () => {
          thunkCalls += 1
          return sink
        },
      })
      assert.equal(
        settled.verified,
        twin === 'vulnerable',
        settled.verified ? 'confirmed' : `${settled.failureCode}: ${settled.reason}`,
      )
      assert.equal(thunkCalls, 1, 'the sink thunk is read once per kernel evaluation')
      const rows = storage.listKernelInputSnapshots(runId)
      assert.equal(rows.length, 1)
      const snap = parseKernelInputSnapshot(rows[0]!.snapshotJson)!
      assertTenancyRowReplays(
        storage,
        runId,
        { confirmed: snap.verdict.confirmed, rejectedBy: snap.verdict.rejectedBy },
        s.probe,
      )
      assert.equal(snap.verdict.confirmed, twin === 'vulnerable')
    })
  })
}

test('verifier seam: no kisSink => taps stay inert (no rows, no warnings)', async () => {
  await withKisStore(({ storage, runId }) => {
    const s = invoiceReadScenario('vulnerable'),
      ps = personas()
    const out = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      recordedExchanges: s.recorded,
      personas: ps,
      terminalExchangeId: s.probe,
      hostMintLedger: s.ledger,
      ...liveKernelKisTaps(() => undefined, ps),
    })
    assert.equal(out.confirmed, true)
    assert.equal(storage.listKernelInputSnapshots(runId).length, 0)
  })
})
