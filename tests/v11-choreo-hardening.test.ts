/**
 * Recall v11 — Choreography Hardening Regression & Loopback Tests.
 *
 * Covers all 6 P1 fixes:
 *   1. Real app tenant rewrite (UUIDs/slugs from metadata/World Builder/readback facts across path, query/body, headers).
 *   2. Shared `classifyPersonaMetadata` persona classification (tenant/role carried in `roleLabel`).
 *   3. Attacker-only baseline collection selection & never re-sending mutating probes in `replayBaselineSequence`.
 *   4. Stripping anti-forgery headers, anti-forgery body fields, and tenant headers on cross-persona replays.
 *   5. Bound `victim_seed` choreography slot (write + delete E2E + 0 FP clean twins) & accurate `hasBoundVictimSeedInFactLog`.
 *   6. Provenance enrichment before `buildFactLogFromRecordedExchanges` in `adjudicateTranscriptWithChoreography` (K1/K4).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CredentialProvenanceStore } from '../src/server/core/auth/credential-provenance.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  adjudicateTranscriptWithChoreography,
  buildFactLogFromRecordedExchanges,
  classifyMissingFactSlot,
  type ChoreographRequest,
  type ChoreographSendAsPersona,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  choreographMissingControls,
  hasBoundVictimSeedInFactLog,
  resolvePersonaAppTenantIds,
  rewriteTenantContext,
} from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORG_A_UUID = '11111111-1111-4111-8111-111111111111'
const ORG_B_UUID = '22222222-2222-4222-8222-222222222222'
const TEAM_A_SLUG = 'acme-platform-team'
const TEAM_B_SLUG = 'beta-growth-team'
const PROJ_A_UUID = 'aaaa1111-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const PROJ_B_UUID = 'bbbb2222-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const ENV_A_ID = 'env_prod_acme_01'
const ENV_B_ID = 'env_prod_beta_02'
const WS_A_ID = 'ws_acme_901'
const WS_B_ID = 'ws_beta_902'
const VICTIM_CANARY = 'kovo_tc_8f4c1a9b2e8d3f6a5c0b4d7f1a2e9c44'

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(typeof c === 'string' ? Buffer.from(c) : c)
  return Buffer.concat(chunks).toString('utf8')
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

test('1: real app tenant rewrite resolves UUIDs/slugs from metadata & prior readbacks and rewrites path, query/body, and headers', () => {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'me_a', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/orgs/${ORG_A_UUID}/me`,
    status: 200, requestHeaders: { 'x-workspace-id': WS_A_ID }, rawRequestBody: null, responseHeaders: {},
    rawResponseBody: JSON.stringify({
      user: { id: 'usr_a', organizationId: ORG_A_UUID, teamId: TEAM_A_SLUG, projectId: PROJ_A_UUID, environmentId: ENV_A_ID },
      workspaces: [{ id: WS_A_ID, name: 'Acme' }],
    }),
    actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', arm: 'setup',
  })
  factLog.recordExchange({
    exchangeId: 'me_b', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/orgs/${ORG_B_UUID}/me`,
    status: 200, requestHeaders: { 'x-workspace-id': WS_B_ID }, rawRequestBody: null, responseHeaders: {},
    rawResponseBody: JSON.stringify({
      user: { id: 'usr_b', organizationId: ORG_B_UUID, teamId: TEAM_B_SLUG, projectId: PROJ_B_UUID, environmentId: ENV_B_ID },
      workspaces: [{ id: WS_B_ID, name: 'Beta' }],
    }),
    actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'setup',
  })
  // Suspect cross-tenant probe returning victim's UUID must NOT pollute attacker's resolved tenant IDs when excluded!
  factLog.recordExchange({
    exchangeId: 'probe_idor', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/docs/doc_a_1`,
    status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
    rawResponseBody: JSON.stringify({ id: 'doc_a_1', organizationId: ORG_A_UUID, teamId: TEAM_A_SLUG }),
    actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
  })

  const personaA = { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', appTenant: ORG_A_UUID } as unknown as ResolvedPersona
  const personaB = { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner', appTenant: ORG_B_UUID } as unknown as ResolvedPersona

  const ctxA = resolvePersonaAppTenantIds(personaA, factLog, undefined, { excludeExchangeId: 'probe_idor' })
  const ctxB = resolvePersonaAppTenantIds(personaB, factLog, undefined, { excludeExchangeId: 'probe_idor' })
  assert.equal(ctxA.byKind.get('org'), ORG_A_UUID)
  assert.equal(ctxB.byKind.get('org'), ORG_B_UUID)
  assert.equal(ctxA.byKind.get('team'), TEAM_A_SLUG)
  assert.equal(ctxB.byKind.get('team'), TEAM_B_SLUG)
  assert.equal(ctxA.byKind.get('project'), PROJ_A_UUID)
  assert.equal(ctxB.byKind.get('project'), PROJ_B_UUID)
  assert.equal(ctxA.byKind.get('environment'), ENV_A_ID)
  assert.equal(ctxB.byKind.get('environment'), ENV_B_ID)
  assert.ok(!ctxB.allIds.includes(ORG_A_UUID), 'suspect probe response must not pollute attacker observed tenant IDs')

  const attackerReq: ChoreographRequest = {
    role: 'attacker_baseline',
    origin: 'https://app.test',
    method: 'POST',
    path: `/api/orgs/${ORG_B_UUID}/teams/${TEAM_B_SLUG}/projects/${PROJ_B_UUID}/docs?environmentId=${ENV_B_ID}&workspaceId=${WS_B_ID}`,
    headers: {
      'content-type': 'application/json',
      'x-tenant-id': ORG_B_UUID,
      'x-team-id': TEAM_B_SLUG,
      'x-project-id': PROJ_B_UUID,
      'x-workspace-id': WS_B_ID,
    },
    body: JSON.stringify({
      organizationId: ORG_B_UUID,
      teamId: TEAM_B_SLUG,
      projectId: PROJ_B_UUID,
      environmentId: ENV_B_ID,
      workspaceId: WS_B_ID,
      nested: { scope: ORG_B_UUID },
    }),
  }

  const rewritten = rewriteTenantContext(attackerReq, ctxB, ctxA)
  assert.equal(
    rewritten.path,
    `/api/orgs/${ORG_A_UUID}/teams/${TEAM_A_SLUG}/projects/${PROJ_A_UUID}/docs?environmentId=${ENV_A_ID}&workspaceId=${WS_A_ID}`,
  )
  assert.equal(rewritten.headers?.['x-tenant-id'], ORG_A_UUID)
  assert.equal(rewritten.headers?.['x-team-id'], TEAM_A_SLUG)
  assert.equal(rewritten.headers?.['x-project-id'], PROJ_A_UUID)
  assert.equal(rewritten.headers?.['x-workspace-id'], WS_A_ID)
  const bodyObj = JSON.parse(rewritten.body!) as Record<string, unknown>
  assert.equal(bodyObj.organizationId, ORG_A_UUID)
  assert.equal(bodyObj.teamId, TEAM_A_SLUG)
  assert.equal(bodyObj.projectId, PROJ_A_UUID)
  assert.equal(bodyObj.environmentId, ENV_A_ID)
  assert.equal(bodyObj.workspaceId, WS_A_ID)
  assert.equal((bodyObj.nested as Record<string, unknown>).scope, ORG_A_UUID)
})

test('2: shared classifyPersonaMetadata finds same-tenant peers & cross-tenant victims when tenant/role are in roleLabel', async () => {
  // Personas carry tenant & role ONLY in `roleLabel` (`tenantRef: null`, `privilege: null`) — matches live-tenancy-verifier!
  const personas = new Map<string, ResolvedPersona>([
    ['alice', { handle: 'alice', roleLabel: 'Org Owner (tenant: acme)', tenantRef: null, privilege: null, canaryMarkers: [] } as unknown as ResolvedPersona],
    ['bob', { handle: 'bob', roleLabel: 'Team Member (tenant: acme)', tenantRef: null, privilege: null, canaryMarkers: [] } as unknown as ResolvedPersona],
    ['carol', { handle: 'carol', roleLabel: 'Workspace Admin [beta]', tenantRef: null, privilege: null, canaryMarkers: [] } as unknown as ResolvedPersona],
  ])

  // 2a) Same-tenant privileged_control for `bob` finds `alice` (no spurious `no_same_tenant_peer`)!
  {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'ex_bob', origin: 'https://app.test', method: 'GET', pathAndQuery: '/api/admin/billing',
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {}, rawResponseBody: JSON.stringify({ plan: 'enterprise' }),
      actor: 'bob', arm: 'probe',
    })
    const sent: Array<{ persona: string; role: string }> = []
    let seq = 1
    const res = await choreographMissingControls({
      slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog, personas, terminalExchangeId: 'ex_bob',
      sendAsPersona: async (persona, req) => {
        sent.push({ persona, role: req.role })
        return { exchangeId: `ex_${++seq}`, status: persona === 'anon' ? 401 : 200, json: persona === 'anon' ? { error: 'unauth' } : { plan: 'enterprise' } }
      },
    })
    assert.equal(res.choreographed, true, `expected privileged_control choreography, got skipReason=${res.skipReason}`)
    assert.equal(res.skipReason, null)
    assert.equal(sent[0]?.persona, 'alice')
    assert.equal(sent[0]?.role, 'privileged_control')
  }

  // 2b) Cross-tenant victim_anchor for `carol` ([beta]) finds `alice` (acme) (no spurious `no_cross_tenant_victim`)!
  {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'ex_carol', origin: 'https://app.test', method: 'POST', pathAndQuery: '/graphql',
      status: 200, requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ query: 'query GetSecret { secret { id } }' }),
      responseHeaders: {}, rawResponseBody: JSON.stringify({ data: { secret: { id: 'sec_1' } } }),
      actor: 'carol', arm: 'probe',
    })
    const sent: string[] = []
    let seq = 1
    const res = await choreographMissingControls({
      slot: 'victim_anchor', oracleId: 'tenancy_canary', factLog, personas, terminalExchangeId: 'ex_carol',
      sendAsPersona: async persona => {
        sent.push(persona)
        return { exchangeId: `ex_${++seq}`, status: persona === 'anon' ? 401 : 200, json: { data: { secret: { id: 'sec_1' } } } }
      },
    })
    assert.equal(res.choreographed, true, `expected victim_anchor choreography, got skipReason=${res.skipReason}`)
    assert.equal(sent[0], 'alice')
  }
})

test('3: attacker-only baseline selection ignores victim collection reads and never re-sends mutating probes', async () => {
  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', appTenant: ORG_A_UUID } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner', appTenant: ORG_B_UUID } as unknown as ResolvedPersona],
  ])

  // 3a) FactLog has ONLY a victim collection GET (tRPC) -> MUST NOT pick victim's collection read!
  {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'vic_list', origin: 'https://app.test', method: 'GET',
      pathAndQuery: `/api/trpc/doc.list?input=${encodeURIComponent(JSON.stringify({ json: { orgId: ORG_A_UUID } }))}`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ result: { data: { json: [{ id: 'doc_a_9182' }] } } }),
      actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', arm: 'setup',
    })
    factLog.recordExchange({
      exchangeId: 'att_probe', origin: 'https://app.test', method: 'GET',
      pathAndQuery: `/api/trpc/doc.byId?input=${encodeURIComponent(JSON.stringify({ json: { id: 'doc_a_9182' } }))}`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ result: { data: { json: { id: 'doc_a_9182', secret: 'acme' } } } }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const res = await choreographMissingControls({
      slot: 'attacker_baseline', oracleId: 'tenancy_canary', factLog, personas,
      terminalExchangeId: 'att_probe', ownerExchangeId: 'vic_list',
      sendAsPersona: async () => { throw new Error('must not dispatch using victim-only collection fact') },
    })
    assert.equal(res.choreographed, false)
    assert.equal(res.skipReason, 'no_baseline_collection_arm')
  }

  // 3b) FactLog has attacker's own collection GET AND victim's collection GET -> picks attacker's own GET, rewrites to victim for anchor, keeps attacker UUID for attacker baseline!
  {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'vic_list', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/orgs/${ORG_A_UUID}/docs`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ items: [{ id: 'doc_a_9182' }] }),
      actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', arm: 'setup',
    })
    factLog.recordExchange({
      exchangeId: 'att_list', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/orgs/${ORG_B_UUID}/docs`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ items: [{ id: 'doc_b_4410' }] }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    factLog.recordExchange({
      exchangeId: 'att_probe', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/docs/doc_a_9182`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ id: 'doc_a_9182', secret: 'acme' }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const dispatched: Array<{ persona: string; method: string; path: string; role: string }> = []
    let seq = 10
    const res = await choreographMissingControls({
      slot: 'attacker_baseline', oracleId: 'tenancy_canary', factLog, personas, terminalExchangeId: 'att_probe',
      sendAsPersona: async (persona, req) => {
        dispatched.push({ persona, method: req.method, path: req.path, role: req.role })
        return { exchangeId: `ex_${++seq}`, status: persona === 'anon' ? 401 : 200, json: { items: [{ id: persona === 'org_a_owner' ? 'doc_a_9182' : 'doc_b_4410' }] } }
      },
    })
    assert.equal(res.choreographed, true)
    assert.equal(dispatched[0]?.persona, 'org_a_owner')
    assert.equal(dispatched[0]?.path, `/api/orgs/${ORG_A_UUID}/docs`)
    assert.equal(dispatched[1]?.persona, 'org_b_owner')
    assert.equal(dispatched[1]?.path, `/api/orgs/${ORG_B_UUID}/docs`)
  }

  // 3c) Mutating probe inside `replayBaselineSequence` MUST NEVER be re-sent!
  {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'att_list', origin: 'https://app.test', method: 'GET', pathAndQuery: `/api/orgs/${ORG_B_UUID}/docs`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {},
      rawResponseBody: JSON.stringify({ items: [{ id: 'doc_b_4410' }] }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    factLog.recordExchange({
      exchangeId: 'att_delete', origin: 'https://app.test', method: 'DELETE', pathAndQuery: `/api/docs/doc_a_9182`,
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: {}, rawResponseBody: JSON.stringify({ deleted: true }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const dispatched: Array<{ method: string; path: string }> = []
    let seq = 20
    const res = await choreographMissingControls({
      slot: 'attacker_baseline', oracleId: 'tenancy_canary', factLog, personas, terminalExchangeId: 'att_delete',
      sendAsPersona: async (_persona, req) => {
        dispatched.push({ method: req.method, path: req.path })
        return { exchangeId: `ex_${++seq}`, status: 200, json: { items: [] } }
      },
    })
    assert.equal(res.choreographed, true)
    assert.ok(dispatched.every(d => d.method === 'GET'), `expected ZERO mutating re-sends, got: ${JSON.stringify(dispatched)}`)
  }
})

test('4: cross-persona replays strip CSRF headers, anti-forgery body fields, and tenant context headers', async () => {
  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner' } as unknown as ResolvedPersona],
    ['org_a_member', { handle: 'org_a_member', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
  ])
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'ex_mut', origin: 'https://app.test', method: 'POST', pathAndQuery: '/api/settings/role',
    status: 200,
    requestHeaders: {
      'content-type': 'application/json',
      'x-csrf-token': 'stale_csrf_1',
      'x-xsrf-token': 'stale_xsrf_2',
      'csrf-token': 'stale_csrf_3',
      'x-csrftoken': 'stale_csrf_4',
      'x-tenant-id': ORG_A_UUID,
      'x-org-id': ORG_A_UUID,
      'x-team-id': TEAM_A_SLUG,
      'x-workspace-id': WS_A_ID,
      'x-project-id': PROJ_A_UUID,
      'x-custom-keep': 'ok',
    },
    rawRequestBody: JSON.stringify({
      role: 'admin',
      _csrf: 'body_csrf_1',
      csrfToken: 'body_csrf_2',
      authenticity_token: 'rails_csrf_3',
      nested: { csrf_token: 'nested_csrf_4', keep: true },
    }),
    responseHeaders: {}, rawResponseBody: JSON.stringify({ ok: true }),
    actor: 'org_a_member', actorTenant: 'org-a', actorRole: 'member', arm: 'probe',
  })

  const sent: Array<{ persona: string; req: ChoreographRequest }> = []
  let seq = 1
  await choreographMissingControls({
    slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog, personas, terminalExchangeId: 'ex_mut',
    sendAsPersona: async (persona, req) => {
      sent.push({ persona, req })
      return { exchangeId: `ex_${++seq}`, status: persona === 'anon' ? 401 : 200, json: { ok: true } }
    },
  })

  const privCall = sent.find(s => s.persona === 'org_a_owner')
  const anonCall = sent.find(s => s.persona === 'anon')
  const probeCall = sent.find(s => s.persona === 'org_a_member')
  assert.ok(privCall && anonCall && probeCall)

  for (const call of [privCall, anonCall]) {
    const hdrKeys = Object.keys(call.req.headers ?? {}).map(k => k.toLowerCase())
    for (const forbidden of [
      'x-csrf-token', 'x-xsrf-token', 'csrf-token', 'x-csrftoken',
      'x-tenant-id', 'x-org-id', 'x-team-id', 'x-workspace-id', 'x-project-id',
    ]) {
      assert.ok(!hdrKeys.includes(forbidden), `cross-persona replay (${call.persona}) leaked header "${forbidden}"`)
    }
    assert.equal(call.req.headers?.['x-custom-keep'], 'ok')
    const body = JSON.parse(call.req.body!) as Record<string, unknown>
    assert.equal(body._csrf, undefined)
    assert.equal(body.csrfToken, undefined)
    assert.equal(body.authenticity_token, undefined)
    assert.equal((body.nested as Record<string, unknown>).csrf_token, undefined)
    assert.equal((body.nested as Record<string, unknown>).keep, true)
    assert.equal(body.role, 'admin')
  }
  // Same-persona probe replay preserves intentional tenant header (for tenant-header IDOR repros) while stripping stale CSRF headers.
  assert.equal(probeCall.req.headers?.['x-tenant-id'], ORG_A_UUID)
  assert.equal(probeCall.req.headers?.['x-csrf-token'], undefined)
})

test('5: victim_seed slot confirms write & delete E2E (0 FP on clean twins) and hasBoundVictimSeedInFactLog ignores login emails & unbound grants', async t => {
  // 5a) Slot routing for write/delete vs read
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'missing_victim_seed_canary', undefined, { mode: 'write' }), 'victim_seed')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'missing_victim_seed_canary', undefined, { mode: 'delete' }), 'victim_seed')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'victim_mint_unbound', undefined, { isWriteOrDelete: true }), 'victim_seed')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'missing_victim_seed_canary', undefined, { mode: 'read' }), 'attacker_baseline')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'victim_mint_unbound'), 'victim_anchor')

  // 5b) hasBoundVictimSeedInFactLog rejects login emails & pre-seeded unbound grants; accepts ONLY bound TENANCY_CANARY_RE!
  {
    const log = new HostFactLog()
    const victimWithEmail = { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: ['alice@org-a.test'] } as unknown as ResolvedPersona
    assert.equal(hasBoundVictimSeedInFactLog(log, 'org-b', [], victimWithEmail), false, 'login email must never count as bound victim_seed')

    const unboundLedger: HostCanaryMintRecord[] = [{ canary: VICTIM_CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }]
    const victimWithUnbound = { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: [VICTIM_CANARY] } as unknown as ResolvedPersona
    assert.equal(hasBoundVictimSeedInFactLog(log, 'org-b', unboundLedger, victimWithUnbound), false, 'pre-seeded unbound canary not in factLog must return false')

    log.recordExchange({
      exchangeId: 'vic_create_1', origin: 'https://app.test', method: 'POST', pathAndQuery: '/api/docs',
      status: 201, requestHeaders: {}, rawRequestBody: JSON.stringify({ title: VICTIM_CANARY }),
      responseHeaders: {}, rawResponseBody: JSON.stringify({ id: 'doc_1', title: VICTIM_CANARY }),
      actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner', arm: 'setup',
    })
    const boundLedger: HostCanaryMintRecord[] = [{ canary: VICTIM_CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'vic_create_1', mintedSeq: 1 }]
    assert.equal(hasBoundVictimSeedInFactLog(log, 'org-b', boundLedger, victimWithUnbound), true, 'bound TENANCY_CANARY_RE exchange must return true')
  }

  // 5c) Real loopback server for cross-tenant WRITE (PATCH) & DELETE via `victim_seed` choreography -> CONFIRMS TP & REJECTS clean twins (0 FP)!
  let serverMode: 'vulnerable' | 'enforced' | 'noop' | 'public' = 'vulnerable'
  let nextDocId = 0
  const docs = new Map<string, { id: string; owner: string; title: string }>()
  const TOKENS: Record<string, string> = { org_a_owner: 'Bearer tok-a', org_b_owner: 'Bearer tok-b' }
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const who = Object.entries(TOKENS).find(([, tok]) => tok === req.headers.authorization)?.[0] ?? 'anon'
    const bodyText = req.method === 'POST' || req.method === 'PATCH' ? await readBody(req) : ''

    if (url.pathname === '/api/docs' && req.method === 'POST') {
      if (who === 'anon') return sendJson(res, 401, { error: 'unauth' })
      const parsed = JSON.parse(bodyText || '{}') as { title?: string }
      const id = `doc_seed_${++nextDocId}`
      const rec = { id, owner: who, title: parsed.title ?? '' }
      docs.set(id, rec)
      return sendJson(res, 201, rec)
    }
    const m = /^\/api\/docs\/([^/]+)$/.exec(url.pathname)
    if (m) {
      const id = decodeURIComponent(m[1]!), rec = docs.get(id)
      if (req.method === 'GET') {
        if (who === 'anon') return serverMode === 'public' && rec ? sendJson(res, 200, rec) : sendJson(res, 401, { error: 'unauth' })
        if (!rec) return sendJson(res, 404, { error: 'not_found' })
        if (rec.owner !== who) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, rec)
      }
      if (req.method === 'PATCH') {
        if (who === 'anon') return serverMode === 'public' ? sendJson(res, 200, { ok: true }) : sendJson(res, 401, { error: 'unauth' })
        if (!rec) return sendJson(res, 404, { error: 'not_found' })
        if (rec.owner !== who && serverMode === 'enforced') return sendJson(res, 403, { error: 'forbidden' })
        const parsed = JSON.parse(bodyText || '{}') as { title?: string }
        if (serverMode !== 'noop' && parsed.title) rec.title = parsed.title
        return sendJson(res, 200, rec)
      }
      if (req.method === 'DELETE') {
        if (who === 'anon') return serverMode === 'public' ? sendJson(res, 200, { deleted: true }) : sendJson(res, 401, { error: 'unauth' })
        if (!rec) return sendJson(res, 404, { error: 'not_found' })
        if (rec.owner !== who && serverMode === 'enforced') return sendJson(res, 403, { error: 'forbidden' })
        if (serverMode !== 'noop') docs.delete(id)
        return sendJson(res, 200, { deleted: true, id })
      }
    }
    return sendJson(res, 404, { error: 'not_found' })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>((resolve, reject) => server.close(e => (e ? reject(e) : resolve()))))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: ['alice@org-a.test'] } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner', canaryMarkers: [] } as unknown as ResolvedPersona],
  ])
  const makeSender = (): ChoreographSendAsPersona => {
    let seq = 0
    return async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (TOKENS[persona]) headers.authorization = TOKENS[persona]!
      const resp = await fetch(new URL(req.path, origin), {
        method: req.method, headers, ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
      })
      const body = await resp.text()
      let json: unknown
      try { json = JSON.parse(body) } catch { json = undefined }
      return { exchangeId: `ex_s_${++seq}`, status: resp.status, body, ...(json !== undefined ? { json } : {}) }
    }
  }

  // Cross-tenant WRITE (PATCH) TP -> auto-choreographs victim_seed + before/after readback + mutation canary + anon -> CONFIRMS!
  {
    serverMode = 'vulnerable'
    docs.set('doc_existing_1', { id: 'doc_existing_1', owner: 'org_a_owner', title: 'plain' })
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'probe_patch_0', origin, method: 'PATCH', pathAndQuery: '/api/docs/doc_existing_1',
      status: 200, requestHeaders: { 'content-type': 'application/json' }, rawRequestBody: JSON.stringify({ title: 'tampered' }),
      responseHeaders: {}, rawResponseBody: JSON.stringify({ id: 'doc_existing_1', title: 'tampered' }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const out = await adjudicateTranscriptWithChoreography({
      bugClass: 'authz_tenancy', mode: 'write', factLog, personas, terminalExchangeId: 'probe_patch_0', sendAsPersona: makeSender(),
    })
    assert.equal(out.confirmed, true, `expected cross-tenant WRITE confirmation via victim_seed, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.autoChoreographed, true)
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('victim_seed_create:org_a_owner:POST:201')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('victim_seed_after_readback:org_a_owner:GET:200')))
  }

  // Cross-tenant DELETE TP -> auto-choreographs victim_seed + before/after readback + delete + anon -> CONFIRMS!
  {
    serverMode = 'vulnerable'
    docs.set('doc_existing_2', { id: 'doc_existing_2', owner: 'org_a_owner', title: 'plain' })
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'probe_del_0', origin, method: 'DELETE', pathAndQuery: '/api/docs/doc_existing_2',
      status: 200, requestHeaders: {}, rawRequestBody: null,
      responseHeaders: {}, rawResponseBody: JSON.stringify({ deleted: true }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const out = await adjudicateTranscriptWithChoreography({
      bugClass: 'authz_tenancy', mode: 'delete', factLog, personas, terminalExchangeId: 'probe_del_0', sendAsPersona: makeSender(),
    })
    assert.equal(out.confirmed, true, `expected cross-tenant DELETE confirmation via victim_seed, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.autoChoreographed, true)
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('victim_seed_after_readback:org_a_owner:GET:404')))
  }

  // Clean twins for WRITE & DELETE (enforced 403, silent noop 200, public route) -> ALL reject (0 FP)!
  for (const twin of ['enforced', 'noop', 'public'] as const) {
    serverMode = twin
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: `probe_twin_${twin}`, origin, method: 'PATCH', pathAndQuery: '/api/docs/doc_existing_1',
      status: 200, requestHeaders: { 'content-type': 'application/json' }, rawRequestBody: JSON.stringify({ title: 'tampered' }),
      responseHeaders: {}, rawResponseBody: JSON.stringify({ id: 'doc_existing_1', title: 'tampered' }),
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const out = await adjudicateTranscriptWithChoreography({
      bugClass: 'authz_tenancy', mode: 'write', factLog, personas, terminalExchangeId: `probe_twin_${twin}`, sendAsPersona: makeSender(),
    })
    assert.equal(out.confirmed, false, `HARD FAIL: clean twin (${twin}) confirmed on victim_seed write!`)
  }
})

test('6: adjudicateTranscriptWithChoreography enriches provenance before building FactLog and preserves consumedCapabilities / derivedCredentialId', async () => {
  const provenance = new CredentialProvenanceStore()
  const derived = provenance.registerDerived({
    contextId: 'dcred_b_key',
    capabilityHandle: 'cap:api_key_b',
    parentPersona: 'org_b_owner',
    parentTenant: 'org-b',
    parentRole: 'owner',
    mintedExchangeId: 'ex_mint_b',
    mintedSeq: 1,
    kind: 'api_key',
    transport: 'header',
    headerName: 'x-api-key',
    origin: 'https://app.test',
    rawSecret: 'kovo-test-derived-api-key-9876543210',
  })

  // 6a) buildFactLogFromRecordedExchanges preserves consumedCapabilities & derivedCredentialId into HostFactLog
  {
    const exWithMeta = {
      exchangeId: 'ex_derived_1', origin: 'https://app.test', method: 'GET', pathAndQuery: '/api/secret/doc_a_1',
      status: 200, requestHeaders: { 'x-api-key': 'cap:api_key_b' },
      responseHeaders: {}, responseBody: JSON.stringify({ id: 'doc_a_1', secret: VICTIM_CANARY }), timestampMs: 100,
      consumedCapabilities: ['cap:api_key_b'], derivedCredentialId: derived.contextId,
    } as unknown as RecordedRequestExchange
    const fl = buildFactLogFromRecordedExchanges([exWithMeta])
    const fact = fl.getExchange('ex_derived_1')
    assert.ok(fact)
    assert.deepEqual(fact.consumedCapabilities, ['cap:api_key_b', 'dcred_b_key'])
    assert.equal(fact.consumedCapabilityId, 'dcred_b_key')
  }

  // 6b) adjudicateTranscriptWithChoreography runs provenance enrichment BEFORE buildFactLogFromRecordedExchanges
  //     so an unattributed derived-credential probe resolves to `org_b_owner`, choreographs victim_anchor + anon, and CONFIRMS!
  {
    const personas = new Map<string, ResolvedPersona>([
      ['org_a_owner', { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: [VICTIM_CANARY] } as unknown as ResolvedPersona],
    ])
    const recordedExchanges: RecordedRequestExchange[] = [{
      exchangeId: 'ex_probe_derived',
      origin: 'https://app.test',
      method: 'POST',
      pathAndQuery: '/graphql',
      // Deliberately NO `persona` on wire — attribution MUST come from CredentialProvenanceStore!
      requestHeaders: { 'content-type': 'application/json', 'x-api-key': 'cap:api_key_b' },
      requestBody: JSON.stringify({ query: 'query GetSecret { secretDoc(id: "doc_a_1") { id secret } }' }),
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { secretDoc: { id: 'doc_a_1', secret: VICTIM_CANARY } } }),
      responseJson: { data: { secretDoc: { id: 'doc_a_1', secret: VICTIM_CANARY } } },
      timestampMs: 200,
      derivedCredentialId: derived.contextId,
    } as unknown as RecordedRequestExchange]

    const ledger: HostCanaryMintRecord[] = [{ canary: VICTIM_CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }]
    let seq = 10
    const out = await adjudicateTranscriptWithChoreography({
      bugClass: 'authz_tenancy',
      mode: 'read',
      recordedExchanges,
      personas,
      terminalExchangeId: 'ex_probe_derived',
      hostMintLedger: ledger,
      credentialProvenance: provenance,
      sendAsPersona: async persona => ({
        exchangeId: `ex_c_${++seq}`,
        status: persona === 'anon' ? 401 : 200,
        json: persona === 'anon'
          ? { data: { secretDoc: null }, errors: [{ message: 'UNAUTHORIZED', extensions: { code: 'UNAUTHORIZED' } }] }
          : { data: { secretDoc: { id: 'doc_a_1', secret: VICTIM_CANARY } } },
      }),
    })
    assert.equal(out.confirmed, true, `expected derived-credential choreography confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.autoChoreographed, true)
    assert.equal(out.evidence.attackerTenant, 'org-b')
    assert.equal(out.evidence.victimTenant, 'org-a')
  }
})
