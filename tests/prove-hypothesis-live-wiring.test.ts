/**
 * Council 11 (Wave 1C) — live `prove_hypothesis` wiring (defensive QA verification, control vs. variant).
 *
 * Exercises `executeProveHypothesis` with the LIVE host built by `createLiveProveHypothesisHost` (the same factory
 * `buildV9LiveSeam` wires into `Option7OracleHandlers.proveHypothesis`): a run-scoped `RunEntityFactory` joined over a
 * real `PersonaObjectLedger` + `WireTemplateCatalog` (create recipe learned from a recorded wire exemplar), the real
 * 2-pass Proof Compiler, and the untouched confirmation kernel, over a hermetic loopback broker that records every
 * exchange under an exact host exchange id (like the live v9 transport). The vulnerable twin confirms and persists
 * exactly once through the injected `verify_chain` persistence seam; the clean twin yields 0 FP and 0 persists.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import type { EngineHttpRequest, EngineHttpResponse } from '../src/server/engine/option7-coordinator.ts'
import {
  createLiveProveHypothesisHost, executeProveHypothesis, type ProveHypothesisPersistInput,
} from '../src/server/engine/option7-prove-hypothesis.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { createTenantCustodyLease, type TenantCustodyLease } from '../src/server/verify/inline/tenant-custody-lease.ts'

const ORIGIN = 'https://notes.kovo-fixture.test' // in-memory loopback (no network); public-shaped so the persisted replay spec validates without KOVO_ALLOW_LOCAL_LAB
const asset: CrownJewelAsset = {
  assetId: 'asset_live_ph', category: 'tenancy', title: 'Notes', origins: [ORIGIN], routes: [], principals: [],
  invariants: [{ id: 'inv_t', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: [], priority: 100 }],
  crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
}
const TENANT: Readonly<Record<string, string>> = { org_a_owner: 'org-a', org_b_owner: 'org-b', org_a_admin: 'org-a' }

function buildPersonas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: ResolvedPersona['privilege']): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${privilege} (${TENANT[handle]})`, tenantRef: TENANT[handle], privilege,
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: randomBytes(16).toString('hex'), canaryMarkers: [],
  })
  return new Map([['org_a_owner', mk('org_a_owner', 'owner')], ['org_b_owner', mk('org_b_owner', 'owner')], ['org_a_admin', mk('org_a_admin', 'admin')]])
}

/** Hermetic notes app: `strict` enforces tenant scoping on reads (clean twin), `permissive` does not (vulnerable twin). */
function createLiveHarness(twin: 'permissive' | 'strict') {
  const personas = buildPersonas(), recorded: RecordedRequestExchange[] = [], persisted: ProveHypothesisPersistInput[] = [], events: Array<Record<string, unknown>> = []
  const notes = new Map<string, { tenant: string; memo: string }>()
  let seq = 0
  const app = (method: string, path: string, persona: string | undefined, body: unknown): { status: number; json: unknown } => {
    const tenant = persona ? TENANT[persona] : undefined
    if (!tenant) return { status: 401, json: { error: 'unauthenticated' } }
    if (method === 'POST' && path === '/api/notes') {
      const id = `note_${randomBytes(6).toString('hex')}`, memo = String((body as { memo?: unknown } | undefined)?.memo ?? '')
      notes.set(id, { tenant, memo }); return { status: 201, json: { id, memo } }
    }
    const row = method === 'GET' && path.startsWith('/api/notes/') ? notes.get(path.slice('/api/notes/'.length)) : undefined
    if (!row) return { status: 404, json: { error: 'not found' } }
    if (twin === 'strict' && row.tenant !== tenant) return { status: 403, json: { error: 'forbidden' } }
    return { status: 200, json: { id: path.slice('/api/notes/'.length), memo: row.memo } }
  }
  /** Live-transport shape: every exchange recorded into the run transcript under its exact host exchange id. */
  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const exchangeId = `bx_${++seq}`, method = req.method.toUpperCase(), persona = req.principalId
    let requestJson: unknown
    try { requestJson = req.body ? JSON.parse(req.body) as unknown : undefined } catch { requestJson = undefined }
    const res = app(method, req.path, persona, requestJson), bodyText = JSON.stringify(res.json)
    const p = persona ? personas.get(persona) : undefined
    recorded.push({
      exchangeId, origin: req.origin, method, pathAndQuery: req.path, ...(persona ? { persona } : {}),
      requestHeaders: { ...req.headers, ...(p ? { authorization: `Bearer ${p.secret}` } : {}) },
      ...(req.body !== undefined ? { requestBody: req.body } : {}), ...(requestJson !== undefined ? { requestJson } : {}),
      status: res.status, responseHeaders: { 'content-type': 'application/json' }, responseBody: bodyText, responseJson: res.json, timestampMs: seq * 10,
    })
    return { status: res.status, exchangeId, headers: { 'content-type': 'application/json' }, bodyText }
  }
  const personaLedger = new PersonaObjectLedger({ principals: [{ id: 'org_a_owner', tenantId: 'org-a', role: 'owner' }, { id: 'org_b_owner', tenantId: 'org-b', role: 'owner' }, { id: 'org_a_admin', tenantId: 'org-a', role: 'admin' }] })
  const wireCatalog = new WireTemplateCatalog()
  wireCatalog.record({ origin: ORIGIN, method: 'POST', path: '/api/notes', requestHeaders: { 'content-type': 'application/json' }, requestBody: JSON.stringify({ memo: 'quarterly plan' }), responseStatus: 201, responseHeaders: { 'content-type': 'application/json' }, responseBody: JSON.stringify({ id: 'note_0a1b2c3d4e5f', memo: 'quarterly plan' }), personaLabel: 'org_a_owner' })
  // C20: the run's custody lease (production: `RunGraph.tenantCustodyLease`), spied to prove every pass holds it.
  const base = createTenantCustodyLease(), leaseKeys: string[][] = []
  const custodyLease: TenantCustodyLease = {
    acquire: (keys, signal) => (leaseKeys.push([...keys]), base.acquire(keys, signal)), heldKeys: base.heldKeys,
  }
  const host = createLiveProveHypothesisHost({
    runId: `run_c11_live_${twin}_${randomBytes(4).toString('hex')}`, allowedOrigins: [ORIGIN], personaLedger, wireCatalog, personas,
    armOnlyPrincipalIds: ['org_a_admin'], transport, getRecordedExchanges: () => recorded, custodyLease,
    persistFinding: input => { persisted.push(input); return `finding_${persisted.length}` },
    onEvent: (kind, message, detail) => { events.push({ kind, message, ...detail }) },
  })
  return { host, recorded, persisted, events, leaseKeys, custodyLease, personaIds: [...personas.keys(), 'anon'] }
}

const parse = (raw: string): Record<string, unknown> => JSON.parse(raw) as Record<string, unknown>
const readArgs = (): Record<string, unknown> => ({
  hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner', entityKind: 'note',
  target: { origin: ORIGIN, method: 'GET', path: '/api/notes/{id}' },
})

test('live prove_hypothesis host is always built and constructing it is zero-wire / zero-persist', () => {
  const h = createLiveProveHypothesisHost({
    runId: 'run_build_only', allowedOrigins: [ORIGIN], personaLedger: new PersonaObjectLedger({ principals: [] }), personas: new Map(),
    transport: async () => assert.fail('no wire at construction'), getRecordedExchanges: () => [], custodyLease: createTenantCustodyLease(),
    persistFinding: () => assert.fail('no persist at construction'),
  })
  assert.equal(typeof h.run, 'function')
  assert.ok(h.factory, 'run-scoped entity factory is wired')
})

test('vulnerable twin: live wiring confirms via the untouched kernel over exact host exchange ids and persists once', async () => {
  const h = createLiveHarness('permissive')
  assert.ok(h.host?.run && h.host.factory, 'live host carries the compiler runner + RunEntityFactory')
  const confirmed: string[] = []
  const out = parse(await executeProveHypothesis({
    allowedOrigins: [ORIGIN], personaIds: h.personaIds, host: h.host,
    onConfirmed: (o, attacker) => confirmed.push(`${o.oracleId}:${attacker}:${o.findingId ?? ''}`),
  }, asset, readArgs()))
  assert.equal(out.status, 'confirmed', String(out.reasonCode))
  assert.equal(out.verified, true)
  assert.equal(out.oracle, 'tenancy_canary')
  assert.equal(out.findingId, 'finding_1')
  assert.deepEqual(confirmed, ['tenancy_canary:org_b_owner:finding_1'])
  assert.equal(h.persisted.length, 1, 'exactly one persisted finding')
  const p = h.persisted[0]!, ids = new Set(h.recorded.map(ex => ex.exchangeId))
  assert.ok(p.exchangeIds.length > 0 && p.exchangeIds.every(id => ids.has(id)), 'receipt cites exact host exchange ids')
  assert.ok(p.receiptRow.verification.confirmed, 'kernel receipt carried to persistence')
  assert.equal(p.draft.terminal.method, 'GET')
  assert.equal(p.draft.hops[0]?.personaId, 'org_b_owner', 'terminal hop is the attacker variant')
  assert.ok(ids.has(p.draft.terminal.exchangeId))
  assert.equal(p.draft.replaySpec.kind, 'http_chain')
  const steps = out.steps as Array<{ exchangeId?: string }>
  assert.ok(steps.length > 0 && steps.every(s => s.exchangeId && ids.has(s.exchangeId)), 'every compiler step bound to a recorded exchange')
  assert.ok(h.events.some(e => e.kind === 'v9.option7.prove_hypothesis' && e.status === 'confirmed' && e.replayVerifiedCount === 2))
  assert.ok(h.recorded.filter(ex => ex.method === 'POST').length >= 2, 'each pass mints its own victim entity')
  assert.equal(h.leaseKeys.length, 2, 'each of the 2 passes holds the run-supplied custody lease')
  assert.ok(h.leaseKeys.every(keys => keys.length === 2), 'victim + attacker tenants are both leased')
  assert.deepEqual(h.custodyLease.heldKeys(), [], 'the lease is released after the proof')
})

test('clean twin: live wiring yields 0 FP and never persists', async () => {
  const h = createLiveHarness('strict')
  const out = parse(await executeProveHypothesis({
    allowedOrigins: [ORIGIN], personaIds: h.personaIds, host: h.host, onConfirmed: () => assert.fail('clean twin must not confirm'),
  }, asset, readArgs()))
  assert.equal(out.verified, false)
  assert.equal(out.status, 'refuted', 'clean twin reaches the kernel and is refuted (not a precondition skip)')
  assert.equal(h.persisted.length, 0)
  assert.ok(h.recorded.length > 0, 'the clean twin was actually exercised on the wire')
})

test('arm-only (high-privilege) personas are never a prove_hypothesis attacker (zero wire)', async () => {
  const h = createLiveHarness('permissive')
  const crossTenant = { ...readArgs(), attackerPersona: 'org_a_admin', victimPersona: 'org_b_owner' }
  const out = parse(await executeProveHypothesis({ allowedOrigins: [ORIGIN], personaIds: h.personaIds, host: h.host }, asset, crossTenant))
  assert.equal(out.status, 'precondition_unsynthesizable')
  assert.equal(out.reasonCode, 'attacker_persona_arm_only')
  assert.equal(h.recorded.length, 0)
  assert.equal(h.persisted.length, 0)
})

