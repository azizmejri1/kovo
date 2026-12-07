/**
 * Witness planner / replayer / verifier parity cutover (defensive control-vs-variant QA):
 *   1. one authoritative plan-time replay mode (`resolvePlannedReplayMode`, applied once by `composeTracePlan`);
 *   2. factory-seed fallback gated on `!seedBound` (not only a missing victim persona);
 *   3. `rbac_setup_free` target-id alignment from the terminal's lookup values (never generic / numeric scalars);
 *   4. verifier `victim_baseline_id` harvest admits a read scoped by the reader's attested own scope (tenant header
 *      value), in parity with the planner baseline pool, while an unattested scope arg stays unharvested (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { TracePlanWitnessMode } from '../src/server/verify/compiler/trace-witness-plan-types.ts'
import {
  composeTracePlan,
  factorySeedFallbackApplies,
  rbacSetupFreeTargetIds,
  resolvePlannedReplayMode,
} from '../src/server/verify/compiler/trace-witness-plan-mode.ts'
import { selectSecondaryTenancyOracle } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:49533'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b', org_a_member: 'org-a' } as const
type PersonaKey = keyof typeof TENANT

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
    secret: `cutover-bearer-${handle}-0f3a9c5e71d24b86`,
    canaryMarkers: [],
  })
  return new Map((Object.keys(TENANT) as PersonaKey[]).map(k => [k, mk(k)]))
}

let seq = 0
function step(
  persona: string,
  method: string,
  path: string,
  o: { headers?: Record<string, string>; body?: string } = {},
): TraceStep {
  seq += 1
  const headers = o.headers ?? {}
  const body = o.body !== undefined ? { body: o.body } : {}
  const tpl = decodeTemplate({ origin: ORIGIN, method, path, headers, ...body })
  const fact = {
    seq,
    exchangeId: `ex_${seq}`,
    method,
    url: `${ORIGIN}${path}`,
    origin: ORIGIN,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: o.body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"ok":true}',
    actor: persona,
  } as unknown as HostExchangeFact
  return { fact, persona, tpl }
}

const JSON_HDR = { 'content-type': 'application/json' }
const NO_AUX = { auxCredMints: [], stepCredBindings: new Map() }
const SEEDED = (anchor: TraceStep) => ({ witnessMode: 'victim_seed', anchor }) as const
const draftOf = (terminal: TraceStep, victimPersona: string) => ({
  terminal,
  hops: [],
  prelude: [],
  readback: null,
  victimPersona,
  privilegedPersona: null,
  anonKeepsMutation: false,
  hopCredentialBindings: [],
  seedSlots: new Map(),
})
/** Pre-composition mode view: a recorded `write` terminal on a typed arm discriminant (no flat plan cast). */
const planOf = (
  terminal: TraceStep,
  victimPersona: string,
  witnessMode: TracePlanWitnessMode = 'victim_seed',
) => ({ ...draftOf(terminal, victimPersona), mode: 'write' as const, witnessMode })

test('plan-time mode: cross-tenant id-only write resolves delete; free-text / same-tenant / RBAC keep write', () => {
  const ps = { personas: personas() }
  const idOnly = step('org_a_owner', 'POST', '/api/docs/doc_b7f31c9e42/archive')
  assert.equal(resolvePlannedReplayMode(planOf(idOnly, 'org_b_owner'), ps), 'delete')
  const resolved = composeTracePlan(
    draftOf(idOnly, 'org_b_owner'),
    SEEDED(idOnly),
    NO_AUX,
    'write',
    ps,
  )
  assert.equal(resolved.mode, 'delete', 'the planner (not the replayer) settles delete mode')
  assert.ok(Object.isFrozen(resolved), 'the composed plan arm is immutable')

  const freeText = step('org_a_owner', 'PATCH', '/api/docs/doc_b7f31c9e42', {
    headers: JSON_HDR,
    body: JSON.stringify({ title: 'quarterly notes draft' }),
  })
  assert.equal(resolvePlannedReplayMode(planOf(freeText, 'org_b_owner'), ps), 'write')
  assert.equal(
    resolvePlannedReplayMode(planOf(idOnly, 'org_a_member'), ps),
    'write',
    'same-tenant victim keeps the write lane',
  )
  const rbac = { ...ps, oracle: 'intra_tenant_rbac_bfla' }
  assert.equal(resolvePlannedReplayMode(planOf(idOnly, 'org_b_owner'), rbac), 'write')
  const setupFree = planOf(idOnly, 'org_b_owner', 'rbac_setup_free')
  assert.equal(resolvePlannedReplayMode(setupFree, ps), 'write')
  const read = composeTracePlan(draftOf(idOnly, 'org_b_owner'), SEEDED(idOnly), NO_AUX, 'read', ps)
  assert.equal(read.mode, 'read', 'an authoritative recorded mode is kept')
})

test('factory-seed fallback fires on !seedBound, never without a wired factory', () => {
  const factory = { entityFactory: {} as never }
  assert.equal(factorySeedFallbackApplies(factory, false), true)
  assert.equal(
    factorySeedFallbackApplies(factory, true),
    false,
    'a bound recorded victim setup wins',
  )
  assert.equal(factorySeedFallbackApplies({ entityFactory: null }, false), false)
  assert.equal(factorySeedFallbackApplies({}, false), false)
})

test('rbac_setup_free target ids: path + lookup-key body slots, never numerals or free text', () => {
  const rest = step('org_a_member', 'PATCH', '/api/projects/prj_9c41e7a2b3/settings?page=2', {
    headers: JSON_HDR,
    body: JSON.stringify({ name: 'renamed project', ownerId: 'usr_5e8d20c1f7' }),
  })
  const ids = rbacSetupFreeTargetIds(rest)
  assert.ok(ids.includes('prj_9c41e7a2b3'), JSON.stringify(ids))
  assert.ok(ids.includes('usr_5e8d20c1f7'), 'id-keyed body slot is a lookup value')
  assert.ok(!ids.includes('2'), 'numeric query scalars are never bound')
  assert.ok(!ids.includes('renamed project'), 'free-text body fields are never bound')
  const rpc = step('org_a_member', 'POST', '/api/trpc/project.update', {
    headers: JSON_HDR,
    body: JSON.stringify({ json: { id: 'prj_d42f8a61c0', name: 'x' } }),
  })
  assert.ok(rbacSetupFreeTargetIds(rpc).includes('prj_d42f8a61c0'))
})

function scopedListScenario(victimArg: string): RecordedRequestExchange[] {
  const out: RecordedRequestExchange[] = []
  const rec = (persona: PersonaKey, pathAndQuery: string, ws: string, json: unknown) =>
    out.push({
      exchangeId: `rx_${out.length + 1}`,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      persona,
      requestHeaders: { accept: 'application/json', 'x-workspace-id': ws },
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify(json),
      responseJson: json,
      timestampMs: out.length * 10,
    } as RecordedRequestExchange)
  const input = encodeURIComponent(JSON.stringify({ json: { space: victimArg } }))
  const docs = { result: { data: { json: [{ id: 'doc_8f3k2j9x7qz1', title: 'board minutes' }] } } }
  rec('org_a_owner', '/api/me', 'ws_a_31c9f0e7', { ok: true })
  rec('org_b_owner', `/api/trpc/doc.list?input=${input}`, 'ws_b_7d42a6c1', docs)
  rec('org_a_owner', '/api/docs/doc_8f3k2j9x7qz1', 'ws_a_31c9f0e7', { id: 'doc_8f3k2j9x7qz1' })
  return out
}

test('verifier baseline harvest honours the reader attested own scope (planner pool parity, 0 FP)', () => {
  const ps = personas()
  ps.delete('org_a_member')
  const scoped = scopedListScenario('ws_b_7d42a6c1')
  assert.equal(
    selectSecondaryTenancyOracle(scoped, ps, scoped.at(-1)!.exchangeId),
    'tenancy_canary',
    'a victim list scoped by its own tenant header value anchors the cross-tenant read',
  )
  const foreign = scopedListScenario('ws_z_unattested9')
  assert.equal(
    selectSecondaryTenancyOracle(foreign, ps, foreign.at(-1)!.exchangeId),
    null,
    'an unattested scope argument is never a clean baseline listing',
  )
})
