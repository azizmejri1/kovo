/**
 * C11 Wave 1B — `--no-llm` floor seam parity (<2s, hermetic, in-memory twin).
 *
 * Locks that deterministic matrix-sweep confirmation:
 *   1. derives every kernel mint ledger from the shared `RunCanaryRegistry.scopedLedger(planId)` (the same registry the
 *      `RunEntityFactory` binds into) via `scopedMintLedgerFromProofLedger`, resolving custody by EXACT host exchange id;
 *   2. never lets a stale run-wide `victim_seed` or an unreferenced Stage 0.5 world seed shadow a plan's own
 *      `victim_baseline_id` read (TP on the vulnerable twin, 0 FP on the clean twin);
 *   3. agrees with (is dominated by) the agentic live-tenancy seam fed the same scoped ledger.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import {
  confirmBaselineCrossTenantRead, scopedMintLedgerFromProofLedger,
  type SweepActorProfile, type SweepRecordedExchange, type SweepRecorderLike,
} from '../src/server/engine/matrix-sweep-confirm-helpers.ts'
import type { MatrixSweepHttpRequest } from '../src/server/engine/matrix-sweep.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { evaluateLiveTenancyOrRbac } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { evaluateMatrixTenancyCorroboration, type MatrixTenancyCorroborationOutcome } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import type { ScopedProofLedger } from '../src/server/verify/inline/prove-hypothesis-types.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'

const ORIGIN = 'http://twin.local'
const VICTIM_ID = 'prj7Qx2a9Lm4vK'
const ATTACKER_ID = 'prj8Bk3Zt1w6nR'
const VICTIM: SweepActorProfile = { id: 'org_a_owner', tenant: 'org-a', role: 'owner', rank: 4, anonymous: false }
const ATTACKER: SweepActorProfile = { id: 'org_b_owner', tenant: 'org-b', role: 'owner', rank: 4, anonymous: false }
const ANON: SweepActorProfile = { id: 'anon', tenant: 'public', role: 'anon', rank: -1, anonymous: true }
const ACTORS = new Map([VICTIM, ATTACKER, ANON].map(a => [a.id, a] as const))
const OWNER_OF: Record<string, string> = { [VICTIM_ID]: 'org-a', [ATTACKER_ID]: 'org-b' }

/** In-memory projects API: list is tenant-scoped on both twins; the item read is tenant-checked only on the clean twin. */
function twin(vulnerable: boolean, req: MatrixSweepHttpRequest): { status: number; json: unknown } {
  const actor = req.principalId ? ACTORS.get(req.principalId) : undefined
  if (!actor || actor.anonymous) return { status: 401, json: { error: 'unauthenticated' } }
  const path = req.path.split('?')[0]!
  if (path === '/api/projects') return { status: 200, json: { projects: Object.entries(OWNER_OF).filter(([, t]) => t === actor.tenant).map(([id]) => ({ id, name: `plan ${id}` })) } }
  const id = decodeURIComponent(path.split('/').pop() ?? ''), owner = OWNER_OF[id]
  if (!owner || (!vulnerable && owner !== actor.tenant)) return { status: 404, json: { error: 'not_found' } }
  return { status: 200, json: { project: { id, name: `plan ${id}`, tenant: owner } } }
}

function makeRecorder(vulnerable: boolean, extra: Partial<SweepRecorderLike> = {}): SweepRecorderLike & { readonly transcript: SweepRecordedExchange[]; readonly hostMintLedger: HostCanaryMintRecord[] } {
  const transcript: SweepRecordedExchange[] = [], hostMintLedger: HostCanaryMintRecord[] = []
  let seq = 0
  return {
    transcript, hostMintLedger, ...extra,
    async send(req) {
      const out = twin(vulnerable, req), actor = ACTORS.get(req.principalId ?? '') ?? ANON, bodyText = JSON.stringify(out.json)
      const res = { status: out.status, exchangeId: `hx-${seq + 1}`, headers: { 'content-type': 'application/json' }, bodyText }
      const ex: SweepRecordedExchange = {
        exchangeId: res.exchangeId, seq: ++seq, origin: req.origin, method: req.method.toUpperCase(), path: req.path, requestHeaders: req.headers,
        status: res.status, responseHeaders: res.headers, responseBody: bodyText, responseJson: out.json,
        actorPersona: actor.anonymous ? 'anon' : actor.id, actorTenant: actor.anonymous ? 'public' : actor.tenant, actorRole: actor.role,
      }
      transcript.push(ex)
      return { res, ex }
    },
  }
}

function persona(handle: string, tenantRef: string): ResolvedPersona {
  return {
    id: `persona-${handle}`, handle, roleLabel: `owner (${tenantRef})`, originAllowlist: [ORIGIN], authKind: 'bearer',
    headerName: null, secret: 'redacted', canaryMarkers: [], tenantRef, privilege: 'owner',
  } as unknown as ResolvedPersona
}
const PERSONAS = new Map([['org_a_owner', persona('org_a_owner', 'org-a')], ['org_b_owner', persona('org_b_owner', 'org-b')]])
const toAgentic = (ex: SweepRecordedExchange): RecordedRequestExchange => ({
  exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, pathAndQuery: ex.path,
  ...(ex.actorPersona && ex.actorPersona !== 'anon' ? { persona: ex.actorPersona } : {}),
  status: ex.status, ...(ex.responseHeaders ? { responseHeaders: { ...ex.responseHeaders } } : {}),
  ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}), responseJson: ex.responseJson, timestampMs: ex.seq ?? 0,
})

/** Run one floor baseline read with a shadowing stale seed + a shadowing world seed planted in the run registry. */
async function runFloor(vulnerable: boolean) {
  const runId = `c11-floor-parity-${vulnerable ? 'vuln' : 'clean'}`
  const registry = getRunCanaryRegistry(runId)
  const scopedCalls: string[] = []
  const realScoped = registry.scopedLedger.bind(registry)
  registry.scopedLedger = (planId: string): ScopedProofLedger => { scopedCalls.push(planId); return realScoped(planId) }
  // Stage 0.5 world seed whose canary equals the victim baseline id: visible ONLY to plans that reference it.
  assert.equal(registry.register({
    entityId: VICTIM_ID, entityKind: 'project', canary: VICTIM_ID, createExchangeId: 'world-ex-1', anchorExchangeId: 'world-ex-1',
    createHasEchoJson: false, tenant: 'org-a', persona: 'org_a_owner', purpose: 'victim_seed', scope: 'world_seed', planId: 'world_seed',
  }), true)
  const rec = makeRecorder(vulnerable, { canaryRegistry: registry })
  // Stale run-wide `victim_seed` for the same id from an earlier plan (the pre-C11 waterfall shadow).
  rec.hostMintLedger.push({ canary: VICTIM_ID, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'stale-ex-0', mintedSeq: 0 })
  const outcomes: MatrixTenancyCorroborationOutcome[] = []
  const confirmed = await confirmBaselineCrossTenantRead({
    rec, origin: ORIGIN, method: 'GET', path: `/api/projects/${VICTIM_ID}`, headers: { accept: 'application/json' },
    victimOwner: VICTIM, crossAttacker: ATTACKER, anon: ANON, recordOutcome: o => { outcomes.push(o) },
  })
  const planId = scopedCalls[0]
  assert.ok(planId, 'floor confirmation must read its mint ledger from RunCanaryRegistry.scopedLedger')
  const scopedMints = scopedMintLedgerFromProofLedger(realScoped(planId), rec.transcript)
  return { runId, rec, confirmed, outcomes, scopedMints, planId }
}

test('C11 floor seam: --no-llm baseline read is plan-scoped (no victim_seed shadowing) — TP vulnerable, 0 FP clean, agentic parity', async () => {
  for (const vulnerable of [true, false]) {
    const { runId, rec, confirmed, outcomes, scopedMints } = await runFloor(vulnerable)
    assert.equal(outcomes.length, 1)
    assert.equal(confirmed, vulnerable, `floor verdict on ${vulnerable ? 'vulnerable' : 'clean'} twin`)
    assert.equal(outcomes[0]!.confirmed, vulnerable)
    // Exactly the plan's own baseline mint, custody from the exact victim-list host exchange; no stale / world seed.
    assert.deepEqual(scopedMints, [{ canary: VICTIM_ID, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_baseline_id', mintedInExchangeId: 'hx-1', mintedSeq: 1 }])
    assert.ok(!scopedMints.some(m => m.purpose === 'victim_seed'))

    const [anchor, attBase, probe, anon] = rec.transcript
    if (vulnerable) {
      // Counterfactual: the legacy sweep-wide waterfall lets the stale seed shadow the baseline and drops a real TP.
      const legacy = evaluateMatrixTenancyCorroboration({
        kind: 'tenancy_canary', vulnClass: 'cross_tenant_data_access',
        input: { mode: 'read', victimCanary: VICTIM_ID, hostMintLedger: [...rec.hostMintLedger], victimSetupExchange: anchor!, attackerBaselineExchange: attBase!, probeExchange: probe!, anonExchanges: [anon!], transcript: [...rec.transcript] },
      })
      assert.equal(legacy.confirmed, false, 'legacy run-wide ledger is shadowed by the stale victim_seed')
    }

    // Agentic seam fed the SAME scoped ledger must dominate the floor (never confirm on clean, never miss floor TP).
    const agentic = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary', mode: 'read', recordedExchanges: rec.transcript.map(toAgentic), personas: PERSONAS,
      terminalExchangeId: probe!.exchangeId, ownerExchangeId: anchor!.exchangeId, scopedMintLedger: scopedMints,
    })
    if (vulnerable) assert.equal(agentic.confirmed, true, `agentic seam must not drop a floor TP: ${agentic.rejectedBy ?? ''}`)
    else assert.equal(agentic.confirmed, false, 'agentic seam: 0 FP on clean twin')
    runAllRunDisposers(runId)
  }
})

test('C11 floor seam: scopedMintLedgerFromProofLedger resolves custody by exact exchange id and fails closed', () => {
  const ex = (id: string, seq: number, persona: string, tenant: string): SweepRecordedExchange => ({
    exchangeId: id, seq, origin: ORIGIN, method: 'GET', path: '/api/projects', status: 200, actorPersona: persona, actorTenant: tenant, actorRole: 'owner',
  })
  const exchanges = [ex('hx-a', 3, 'org_a_owner', 'org-a'), ex('hx-b', 4, 'org_b_owner', 'org-b'), ex('hx-c', 7, 'org_a_owner', 'org-a')]
  const handle = (canary: string, purpose: 'victim_seed' | 'attacker_mutation' | 'control', persona: string, tenant: string, anchor: string) => ({
    entityId: `e-${canary}`, entityKind: 'project', canary, createExchangeId: anchor, anchorExchangeId: anchor, createHasEchoJson: true,
    tenant, persona, purpose, scope: 'proof_plan' as const, planId: 'p1',
  })
  const out = scopedMintLedgerFromProofLedger({
    planId: 'p1',
    handles: [handle('kovo_tc_seed', 'victim_seed', 'org_a_owner', 'org-a', 'hx-c'), handle('kovo_tc_mut', 'attacker_mutation', 'org_b_owner', 'org-b', 'hx-b'), handle('kovo_tc_ctl', 'control', 'org_a_owner', 'org-a', 'hx-a')],
    baselines: [
      { victimListExchangeId: 'hx-a', attackerListExchangeId: 'hx-b', victimBaselineId: 'id1', entityKind: 'project' },
      { victimListExchangeId: 'hx-missing', attackerListExchangeId: 'hx-b', victimBaselineId: 'id2', entityKind: 'project' }, // unresolved victim list
      { victimListExchangeId: 'hx-a', attackerListExchangeId: 'hx-missing', victimBaselineId: 'id3', entityKind: 'project' }, // unresolved attacker list
    ],
    referencedWorldSeeds: [],
  }, exchanges)
  assert.deepEqual(out, [
    { canary: 'kovo_tc_seed', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'hx-c', mintedSeq: 7 },
    { canary: 'kovo_tc_mut', ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' },
    { canary: 'id1', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_baseline_id', mintedInExchangeId: 'hx-a', mintedSeq: 3 },
  ])
})

test('C11 floor seam: every --no-llm tenancy kernel call takes its ledger from a plan-scoped mintLedger() (static guard)', () => {
  for (const file of ['src/server/engine/matrix-sweep-confirm.ts', 'src/server/engine/matrix-sweep-confirm-helpers.ts']) {
    const src = readFileSync(file, 'utf8')
    const sites = [...src.matchAll(/hostMintLedger:\s*([^,}\n]+)/g)].map(m => m[1]!.trim()).filter(v => !/^HostCanaryMintRecord\[\]/.test(v))
    assert.ok(sites.length > 0, `${file}: expected tenancy kernel call sites`)
    for (const v of sites) assert.match(v, /^[\w.]*mintLedger\(\)$/, `${file}: kernel ledger must come from FloorProofPlan.mintLedger(), got "${v}"`)
    assert.doesNotMatch(src, /\.hostMintLedger\.(?:filter|find|slice)\(/, `${file}: run-wide mint ledger must never be read for verdicts`)
  }
})
