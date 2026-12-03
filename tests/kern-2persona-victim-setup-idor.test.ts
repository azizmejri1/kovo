/**
 * @kernel
 * R3-05 2-Persona Victim-Setup IDOR Kernel Suite.
 *
 * Verifies every fail-closed invariant of `evaluateVictimSetupIdorQualification` wired into
 * `verifyCompositeReceipt`:
 *  - Positive TPs:
 *    - READ IDOR (distinct tenants + anon 401/403, personal B2C accounts `tenant=null` + anon 401,
 *      same-tenant workspace + attacker 403, sighted victim sibling 404, PUT setup + non-credential
 *      capabilityHandle + query-param ID, minimal `{ id }` create + substantive read, dual_tenant_abac).
 *    - WRITE IDOR (PATCH with attacker-written value in readback, POST action with bracketing baseline delta).
 *    - DELETE IDOR (victim pre-DELETE 2xx GET baseline + victim post-DELETE exact-path 404 readback).
 *  - Negative FPs (ALL MUST REJECT):
 *    - Opus R3-05 Round 1 bypasses (Items 1-7 + 3-hop admin middle hop):
 *      1. Ignored query param returning attacker's own list / echo-wrapped victimId / prior-attacker value.
 *      2. Unsighted attacker 404 on non-existent sibling ID.
 *      3. Public-route normalized template veto (`anon 200` on sibling ID).
 *      4. DELETE readback on ancestor prefix (`/api/notes`, `/api`) or exact-path 404 without victim pre-DELETE 2xx baseline.
 *      5. Ignored PATCH with minimal `{ id }` / `{ id, owner }` setup and unchanged readback.
 *      6. Credential/secret reuse via `Authorization` header, secret/token keys, or credential capability handle.
 *      7. Same-tenant workspace teammates with `anon`-only 401/403 control.
 *      8. 3-hop chain with elevated admin middle hop.
 *    - Core FP guards: same-user, account-alias sibling handle, elevated/admin/owner/mixed-dual/forbiddenShortcut
 *      victim or attacker, attacker outside allowedSet, setup arm=probe, GET/PATCH setup, non-2xx setup,
 *      smuggled exchange in setup hop, missing value_binding, pre-existing ID, client-supplied hardcoded POST ID,
 *      tenant-key binding, junk-bearer anon spoof, wrong-method control, stub/denial/login-HTML/masked GET body,
 *      write/delete without readback, zero-delta readback, unrelated readback, attacker-404 delete readback,
 *      and non-IDOR classes (`privilege_escalation`, `bfla`, `business_logic`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { hasShareOrGrantInput } from '../src/server/kernel/fact-graph/predicates.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'kern-2persona-victim-setup-idor-test-key'

function makeEntry(
  exchangeId: string,
  opts: {
    arm: 'setup' | 'control' | 'probe' | 'cleanup'
    method: string
    pathAndQuery: string
    status: number
    timestampMs: number
    seq?: number
    origin?: string
    actorPersona?: string | null
    actorRole?: 'viewer' | 'member' | 'admin' | 'owner' | null
    actorTenant?: string | null
    actorRoleLabel?: string | null
    json?: unknown
    body?: string
    requestJson?: unknown
    requestHeaders?: Record<string, string>
    responseHeaders?: Record<string, string>
    emittedCapabilities?: string[]
    consumedCapabilities?: string[]
    observedResponseDigests?: string[]
    injectedRequestDigests?: string[]
    entityId?: string
    cleanSession?: boolean
  },
): HostTranscriptEntry {
  const actor = opts.actorPersona !== undefined ? opts.actorPersona : 'user_b'
  const role = opts.actorRole !== undefined ? opts.actorRole : (actor ? 'member' : null)
  const tenant = opts.actorTenant !== undefined
    ? opts.actorTenant
    : (actor === 'user_a' ? 'tenant_a' : actor === 'user_b' ? 'tenant_b' : null)
  const step: ImpactStep = {
    id: exchangeId,
    arm: opts.arm,
    method: opts.method,
    status: opts.status,
    route: opts.pathAndQuery.split('?')[0]!,
    pathAndQuery: opts.pathAndQuery,
    actor: {
      handle: actor,
      role,
      tenant,
      auth: actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(opts.json !== undefined ? { json: opts.json } : {}),
    ...(opts.body !== undefined ? { body: opts.body } : {}),
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    requestHeaders: opts.requestHeaders ?? (actor ? { authorization: `Bearer tok-${actor}` } : {}),
    responseHeaders: opts.responseHeaders ?? { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: opts.origin ?? ORIGIN,
    step,
    timestampMs: opts.timestampMs,
    ...(opts.seq !== undefined ? { seq: opts.seq } : {}),
    actorPersona: actor,
    ...(opts.actorRoleLabel !== undefined ? { actorRoleLabel: opts.actorRoleLabel } : { actorRoleLabel: actor ? `${role ?? 'member'}${tenant ? ` (${tenant})` : ''}` : null }),
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: opts.cleanSession ?? true,
    ...(opts.emittedCapabilities ? { emittedCapabilities: opts.emittedCapabilities } : {}),
    ...(opts.consumedCapabilities ? { consumedCapabilities: opts.consumedCapabilities } : {}),
    ...(opts.observedResponseDigests ? { observedResponseDigests: opts.observedResponseDigests } : {}),
    ...(opts.injectedRequestDigests ? { injectedRequestDigests: opts.injectedRequestDigests } : {}),
    ...(opts.entityId ? { entityId: opts.entityId } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

function makeReceipt(opts: {
  terminalVulnClass?: string
  oracleFamily?: 'dual_tenant_abac'
  hop1Method?: string
  hop1Path?: string
  hop1ExIds?: string[]
  hop2Method?: string
  hop2Path?: string
  hop2ExIds?: string[]
  terminalExchangeId?: string
  preChainControlIds?: string[]
  postChainReadbackIds?: string[]
  causalEdges?: CompositeProofReceipt['causalEdges']
}): CompositeProofReceipt {
  return {
    chainId: 'vsi-test-chain',
    terminalVulnClass: opts.terminalVulnClass ?? 'idor',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: opts.hop1Method ?? 'POST', pathAndQuery: opts.hop1Path ?? '/api/notes' },
        exchangeIds: opts.hop1ExIds ?? ['ex_setup'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Victim creates fresh private resource.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: ORIGIN, method: opts.hop2Method ?? 'GET', pathAndQuery: opts.hop2Path ?? '/api/notes/note_a9c4e7' },
        exchangeIds: opts.hop2ExIds ?? ['ex_probe'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Attacker accesses victim private resource across accounts.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: opts.causalEdges ?? [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex('note_a9c4e7'),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: opts.terminalExchangeId ?? 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: opts.terminalExchangeId ?? 'ex_probe',
      ...(opts.oracleFamily ? { oracleFamily: opts.oracleFamily } : {}),
      claimedImpact: 'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      summary: 'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      preChainControlExchangeIds: opts.preChainControlIds ?? ['ex_ctrl'],
      postChainReadbackExchangeIds: opts.postChainReadbackIds ?? [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function verify(receipt: CompositeProofReceipt, entries: HostTranscriptEntry[], opts: Partial<CompositeVerifyOptions> = {}) {
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
    ...opts,
  })
}

// ============================================================================
// Positive TP cases
// ============================================================================

test('2-persona victim-setup READ IDOR confirms with anon 401 control across distinct tenants and personal B2C accounts (tenant=null)', () => {
  for (const [terminalVulnClass, tA, tB] of [
    ['idor', null, null],
    ['idor', 'tenant_a', 'tenant_b'],
    ['bola', 'tenant_a', 'tenant_b'],
    ['broken_access_control', 'tenant_a', 'tenant_b'],
    ['cross_tenant_read', 'tenant_a', 'tenant_b'],
    ['dual_tenant_abac', 'tenant_a', 'tenant_b'],
  ] as const) {
    const setup = makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: 'user_a', actorTenant: tA,
      requestJson: { title: 'Private', content: 'Secret medical record' },
      json: { id: 'note_a9c4e7', ownerId: 'user_a', title: 'Private', content: 'Secret medical record' },
    })
    const ctrl = makeEntry('ex_ctrl', {
      arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
      actorPersona: null, actorRole: null, actorTenant: null,
      json: { error: 'unauthorized' },
    })
    const probe = makeEntry('ex_probe', {
      arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
      actorPersona: 'user_b', actorTenant: tB,
      json: { id: 'note_a9c4e7', ownerId: 'user_a', title: 'Private', content: 'Secret medical record' },
    })
    const res = verify(makeReceipt({ terminalVulnClass }), [setup, ctrl, probe])
    assert.equal(res.confirmed, true, `expected ${terminalVulnClass} (${tA}/${tB}) to confirm, got: ${res.reason}`)
  }
})

test('2-persona victim-setup READ IDOR confirms for same-tenant teammates with attacker 403 or sighted victim sibling 404 control', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', actorTenant: 'ws_shared',
    json: { id: 'note_a9c4e7', title: 'Private draft', content: 'Confidential Q4 forecast' },
  })
  const ctrl403 = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_locked_11', status: 403, timestampMs: 1500,
    actorPersona: 'user_b', actorTenant: 'ws_shared',
    json: { error: 'forbidden' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'ws_shared',
    json: { id: 'note_a9c4e7', title: 'Private draft', content: 'Confidential Q4 forecast' },
  })
  const r403 = verify(makeReceipt({ terminalVulnClass: 'idor' }), [setup, ctrl403, probe])
  assert.equal(r403.confirmed, true, `expected same-tenant attacker-403 IDOR to confirm, got: ${r403.reason}`)

  // Also confirms with attacker 404 when the sibling resource WAS previously sighted in a 2xx victim response!
  const sightedSib = makeEntry('ex_sight', {
    arm: 'control', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 800,
    actorPersona: 'user_a', actorTenant: 'ws_shared',
    json: { id: 'note_locked_11', title: 'Locked note', content: 'Private locked item' },
  })
  const ctrlSighted404 = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_locked_11', status: 404, timestampMs: 1500,
    actorPersona: 'user_b', actorTenant: 'ws_shared',
    json: { error: 'not_found' },
  })
  const rSighted404 = verify(makeReceipt({ terminalVulnClass: 'idor' }), [sightedSib, setup, ctrlSighted404, probe])
  assert.equal(rSighted404.confirmed, true, `expected sighted-sibling attacker-404 IDOR to confirm, got: ${rSighted404.reason}`)
})

test('2-persona victim-setup READ IDOR confirms with PUT setup + non-credential capabilityHandle + query-param ID and minimal { id } create', () => {
  const cap = 'cap:hop_1:draft_f3a9b2'
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'PUT', pathAndQuery: '/api/drafts/current', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', emittedCapabilities: [cap],
    requestJson: { title: 'Confidential draft', body: 'Executive compensation table' },
    json: { id: 'draft_f3a9b2' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/drafts?id=draft_other_999', status: 403, timestampMs: 1500,
    actorPersona: 'user_b', json: { error: 'forbidden' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/drafts?id=draft_f3a9b2', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', consumedCapabilities: [cap],
    json: { id: 'draft_f3a9b2', title: 'Confidential draft', body: 'Executive compensation table' },
  })
  const receipt = makeReceipt({
    hop1Method: 'PUT', hop1Path: '/api/drafts/current',
    hop2Method: 'GET', hop2Path: '/api/drafts?id=draft_f3a9b2',
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }],
  })
  const res = verify(receipt, [setup, ctrl, probe])
  assert.equal(res.confirmed, true, `expected PUT+cap+query minimal-create IDOR to confirm, got: ${res.reason}`)
})

test('2-persona victim-setup WRITE IDOR confirms with attacker-written readback delta OR bracketing pre-mutation baseline delta', () => {
  // (a) Attacker-written value reflected in post-mutation readback
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a',
    json: { id: 'note_a9c4e7', title: 'Original', content: 'Untouched body' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null,
    requestJson: { content: 'Hijacked' }, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestJson: { content: 'Hijacked' },
    json: { ok: true },
  })
  const rb = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2500,
    actorPersona: 'user_a',
    json: { id: 'note_a9c4e7', title: 'Original', content: 'Hijacked' },
  })
  const resWrite = verify(makeReceipt({ hop2Method: 'PATCH', hop2Path: '/api/notes/note_a9c4e7', postChainReadbackIds: ['ex_rb'] }), [setup, ctrl, probe, rb])
  assert.equal(resWrite.confirmed, true, `expected PATCH IDOR with attacker-written readback to confirm, got: ${resWrite.reason}`)

  // (b) Bodyless POST action (`/archive`) proven via bracketing pre-mutation baseline readback
  const preRead = makeEntry('ex_pre_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Original', archived: false },
  })
  const ctrlArchive = makeEntry('ex_ctrl', {
    arm: 'control', method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7/archive', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeArchive = makeEntry('ex_probe', {
    arm: 'probe', method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7/archive', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { ok: true },
  })
  const postRead = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2500,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Original', archived: true },
  })
  const resBracket = verify(
    makeReceipt({ hop2Method: 'POST', hop2Path: '/api/notes/note_a9c4e7/archive', postChainReadbackIds: ['ex_rb'] }),
    [setup, preRead, ctrlArchive, probeArchive, postRead],
  )
  assert.equal(resBracket.confirmed, true, `expected bodyless POST action with bracketing baseline delta to confirm, got: ${resBracket.reason}`)
})

test('2-persona victim-setup DELETE IDOR confirms with victim pre-DELETE 2xx GET baseline and victim exact-path 404 readback', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a',
    json: { id: 'note_a9c4e7', title: 'Will be deleted', content: 'Important content' },
  })
  const preBaseline = makeEntry('ex_pre_get', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200,
    actorPersona: 'user_a',
    json: { id: 'note_a9c4e7', title: 'Will be deleted', content: 'Important content' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 403, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null,
    json: { error: 'forbidden' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { deleted: true },
  })
  const rb = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 2500,
    actorPersona: 'user_a', json: { error: 'not_found' },
  })
  const receipt = makeReceipt({
    hop2Method: 'DELETE', hop2Path: '/api/notes/note_a9c4e7',
    postChainReadbackIds: ['ex_rb'],
  })
  const res = verify(receipt, [setup, preBaseline, ctrl, probe, rb])
  assert.equal(res.confirmed, true, `expected DELETE IDOR with victim pre-DELETE baseline + 404 readback to confirm, got: ${res.reason}`)
})

// ============================================================================
// Opus R3-05 Round 1 Bypass Closure Tests (Items 1-7 + 3-hop admin)
// ============================================================================

test('Opus Item 1: rejects GET IDOR when response returns attacker own list, echo-wrapped victimId, or prior-attacker value', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes?id=note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })

  // Ignored `?id=` returning attacker's own list
  const probeOwnList = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes?id=note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: [{ id: 'note_b0001', title: 'My groceries', content: 'eggs milk bread' }],
  })
  const r1 = verify(makeReceipt({ hop2Path: '/api/notes?id=note_a9c4e7' }), [setup, ctrl, probeOwnList])
  assert.equal(r1.confirmed, false, 'ignored query param returning attacker own list must reject')
  assert.ok(r1.reason.includes('victim_setup_idor_victim_data_unproven'), `expected victim_data_unproven, got: ${r1.reason}`)

  // Echoed `?id=` under `query` / `requestedId` key alongside attacker's own list
  const probeEcho = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes?id=note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { requestedId: 'note_a9c4e7', items: [{ id: 'note_b0001', content: 'eggs milk bread' }] },
  })
  const r2 = verify(makeReceipt({ hop2Path: '/api/notes?id=note_a9c4e7' }), [setup, ctrl, probeEcho])
  assert.equal(r2.confirmed, false, 'echo-wrapped victimId with attacker own list must reject')

  // Generic shared string already seen in prior attacker 2xx response
  const priorAttacker = makeEntry('ex_att_pre', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/templates', status: 200, timestampMs: 900,
    actorPersona: 'user_b', json: { defaultTitle: 'Private' },
  })
  const probeGeneric = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes?id=note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_b0001', title: 'Private', content: 'My own note' },
  })
  const r3 = verify(makeReceipt({ hop2Path: '/api/notes?id=note_a9c4e7' }), [priorAttacker, setup, ctrl, probeGeneric])
  assert.equal(r3.confirmed, false, 'value already present in prior attacker 2xx response must reject')
})

test('Opus Item 2: rejects attacker 404 on an unsighted/non-existent sibling ID even across distinct tenants', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', actorTenant: 'tenant_a',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const unsightedCtrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_missing_999', status: 404, timestampMs: 1500,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { error: 'not_found' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const res = verify(makeReceipt({}), [setup, unsightedCtrl, probe])
  assert.equal(res.confirmed, false, 'unsighted attacker 404 on non-existent sibling ID must reject')
  assert.ok(res.reason.includes('victim_setup_idor_missing_denied_control'), `expected missing_denied_control, got: ${res.reason}`)
})

test('Opus Item 3: public-route veto rejects when anon gets 200 on ANY sibling ID of the same route template', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Public', content: 'Public post body' },
  })
  const anonSibling200 = makeEntry('ex_anon_pub', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_public_1', status: 200, timestampMs: 1400,
    actorPersona: null, actorRole: null, actorTenant: null,
    json: { id: 'note_public_1', title: 'Hello', content: 'World post' },
  })
  const attacker403 = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_locked_1', status: 403, timestampMs: 1500,
    actorPersona: 'user_b', json: { error: 'forbidden' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Public', content: 'Public post body' },
  })
  const res = verify(makeReceipt({ preChainControlIds: ['ex_ctrl', 'ex_anon_pub'] }), [setup, anonSibling200, attacker403, probe])
  assert.equal(res.confirmed, false, 'anon 200 on sibling route template must veto')
  assert.ok(res.reason.includes('victim_setup_idor_public_route'), `expected public_route veto, got: ${res.reason}`)
})

test('Opus Item 4: rejects DELETE readback on ancestor prefix (/api/notes, /api) and exact-path 404 without victim pre-DELETE 2xx baseline', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const preBaseline = makeEntry('ex_pre_get', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { deleted: true },
  })

  // Ancestor prefix `/api/notes` 404
  const rbPrefix = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes', status: 404, timestampMs: 2500,
    actorPersona: 'user_a', json: { error: 'not_found' },
  })
  assert.equal(
    verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'] }), [setup, preBaseline, ctrl, probe, rbPrefix]).confirmed,
    false, 'DELETE readback on collection prefix /api/notes must reject',
  )

  // Ancestor prefix `/api` 404
  const rbRoot = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api', status: 404, timestampMs: 2500,
    actorPersona: 'user_a', json: { error: 'not_found' },
  })
  assert.equal(
    verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'] }), [setup, preBaseline, ctrl, probe, rbRoot]).confirmed,
    false, 'DELETE readback on ancestor /api must reject',
  )

  // Exact-path 404 WITHOUT positive victim pre-DELETE 2xx GET/HEAD baseline
  const rbExact = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 2500,
    actorPersona: 'user_a', json: { error: 'not_found' },
  })
  const rNoPre = verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'] }), [setup, ctrl, probe, rbExact])
  assert.equal(rNoPre.confirmed, false, 'DELETE exact-path 404 without prior victim 2xx GET baseline must reject')
  assert.ok(rNoPre.reason.includes('victim_setup_idor_missing_readback'), `expected missing_readback, got: ${rNoPre.reason}`)
})

test('Opus Item 5: rejects silently ignored PATCH when setup returned only { id } or { id, owner } and readback is unchanged', () => {
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, requestJson: { content: 'Hijacked' }, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestJson: { content: 'Hijacked' }, json: { ok: true },
  })
  const rbUnchanged = makeEntry('ex_rb', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2500,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', owner: 'user_a', title: 'Private', content: 'Secret medical record' },
  })

  for (const setupBody of [{ id: 'note_a9c4e7' }, { id: 'note_a9c4e7', owner: 'user_a' }]) {
    const setup = makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: 'user_a', json: setupBody,
    })
    const res = verify(makeReceipt({ hop2Method: 'PATCH', postChainReadbackIds: ['ex_rb'] }), [setup, ctrl, probe, rbUnchanged])
    assert.equal(res.confirmed, false, `ignored PATCH with setup=${JSON.stringify(setupBody)} must reject`)
    assert.ok(res.reason.includes('victim_setup_idor_missing_readback'), `expected missing_readback, got: ${res.reason}`)
  }
})

test('Opus Item 6: rejects credential/secret reuse via Authorization header, secret/token keys, or credential capability handle', () => {
  const key = 'sk_live_9f8e7d6c5b4a3f2e1d0c'

  // (a) POST /api/keys -> token bound into attacker Authorization header
  const setupKeys = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/keys', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'key_77c1', name: 'ci', token: key },
  })
  const ctrlKeys = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/keys/key_77c1', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeKeys = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/keys/key_77c1', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestHeaders: { authorization: `Bearer ${key}` },
    json: { id: 'key_77c1', name: 'ci', scopes: ['notes:read'], lastUsed: '2026-01-01' },
  })
  const rKeys = verify(makeReceipt({
    hop1Path: '/api/keys', hop2Path: '/api/keys/key_77c1',
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex(key), sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }],
  }), [setupKeys, ctrlKeys, probeKeys])
  assert.equal(rKeys.confirmed, false, 'victim-minted API key bound into attacker Authorization must reject')

  // (b) Non-`/api/keys` route returning an `accessToken` field bound into `Authorization` header
  const setupProj = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/integrations', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'int_9941a', name: 'sync', accessToken: key },
  })
  const ctrlProj = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/integrations/int_9941a', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeProj = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/integrations/int_9941a', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestHeaders: { authorization: `Bearer ${key}` },
    json: { id: 'int_9941a', name: 'sync', webhookSecret: 'whsec_1234' },
  })
  const rProj = verify(makeReceipt({
    hop1Path: '/api/integrations', hop2Path: '/api/integrations/int_9941a',
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex(key), sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }],
  }), [setupProj, ctrlProj, probeProj])
  assert.equal(rProj.confirmed, false, 'accessToken bound into attacker Authorization on non-keys route must reject')

  // (c) Credential-named capability handle `cap:hop_1:auth_token_99` must never bypass forbidden-emitter check
  const credCap = 'cap:hop_1:auth_token_99'
  const setupCap = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', emittedCapabilities: [credCap],
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret data' },
  })
  const ctrlCap = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeCap = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', consumedCapabilities: [credCap],
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret data' },
  })
  const rCap = verify(makeReceipt({
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: credCap, sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }],
  }), [setupCap, ctrlCap, probeCap])
  assert.equal(rCap.confirmed, false, 'credential-named capability handle must reject')
})

test('Opus Item 7: same-tenant workspace teammates reject anon-only 401/403 controls (require attacker-actor ACL denial)', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', actorTenant: 'org_shared',
    json: { id: 'note_a9c4e7', title: 'Team doc', content: 'Shared workspace doc' },
  })
  const anon401 = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'org_shared',
    json: { id: 'note_a9c4e7', title: 'Team doc', content: 'Shared workspace doc' },
  })
  const res = verify(makeReceipt({}), [setup, anon401, probe])
  assert.equal(res.confirmed, false, 'same-tenant teammates with anon-only 401 control must reject')
  assert.ok(res.reason.includes('same-tenant'), `expected same-tenant denial reason, got: ${res.reason}`)
})

test('Opus Test F: 3-hop chain with elevated admin middle hop (victim setup -> admin share -> attacker) rejects', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const mid = makeEntry('ex_mid', {
    arm: 'probe', method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7/share', status: 200, timestampMs: 1200,
    actorPersona: 'admin_1', actorRole: 'admin', actorTenant: 'tenant_a',
    json: { shared: true, with: 'user_b', note: 'note_a9c4e7' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const r = makeReceipt({})
  r.hops.splice(1, 0, {
    hopId: 'hop_m', surface: 'http',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7/share' },
    exchangeIds: ['ex_mid'], oobEventIds: [], browserTraceIds: [],
    claimedDelta: 'Admin shares note.', producedCapabilities: [], consumedCapabilities: [],
  })
  r.causalEdges.push(
    { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_m', valueDigest: sha256Hex('note_a9c4e7'), sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_mid' },
    { kind: 'value_binding', fromHopId: 'hop_m', toHopId: 'hop_2', valueDigest: sha256Hex('note_a9c4e7'), sourceExchangeId: 'ex_mid', targetExchangeId: 'ex_probe' },
  )
  assert.equal(verify(r, [setup, mid, ctrl, probe]).confirmed, false, '3-hop chain with elevated admin middle hop must reject')
})

test('Opus R2 N1b/N2/N3/N4/N5/N6: closes ID-only echo, mixed-case tenant, setup self-share, header-agnostic/Basic cred reuse, and intervening mutations', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', actorTenant: 'tenant_a',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeOk = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })

  // N1b: Response only echoes requested ID + non-victim hint
  const rN1b = verify(makeReceipt({}), [setup, ctrl, makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { noteId: 'note_a9c4e7', hint: 'You have no access to this note' },
  })])
  assert.equal(rN1b.confirmed, false, 'N1b echoed requested ID + hint must reject')
  assert.ok(rN1b.reason.includes('victim_setup_idor_victim_data_unproven'), `expected victim_data_unproven, got: ${rN1b.reason}`)

  // N2: Mixed-case & trailing-whitespace same tenant must reject anon-only control
  assert.equal(verify(makeReceipt({}), [
    makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', actorTenant: 'Org_Shared ', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' } }),
    ctrl,
    makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'org_shared', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' } }),
  ]).confirmed, false, 'N2 mixed-case/whitespace same tenant must reject anon-only control')

  // N3: Multi-exchange setup hop (create + share) AND setup body with visibility=public / shared_with
  const shareEx = makeEntry('ex_share', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7/share', status: 200, timestampMs: 1100,
    actorPersona: 'user_a', actorTenant: 'tenant_a', requestJson: { with: 'user_b' }, json: { shared: true },
  })
  assert.equal(verify(makeReceipt({ hop1ExIds: ['ex_setup', 'ex_share'] }), [setup, shareEx, ctrl, probeOk]).confirmed, false, 'N3 multi-exchange setup hop with share must reject')
  const setupSharedBody = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', actorTenant: 'tenant_a',
    requestJson: { title: 'Private', content: 'Secret medical record', visibility: 'public', shared_with: ['user_b'] },
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  assert.equal(verify(makeReceipt({}), [setupSharedBody, ctrl, probeOk]).confirmed, false, 'N3 setup body granting public/shared access must reject')

  // N4 + N7: Header-agnostic credential reuse (private-token, x-token, plaintext_key, Basic auth base64, X-API-KEY)
  const key = 'sk_live_9f8e7d6c5b4a3f2e1d0c'
  const mkN4 = (json: unknown, hdrs: Record<string, string>, path = '/api/integrations') => {
    const s = makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: path, status: 201, timestampMs: 1000, actorPersona: 'user_a', actorTenant: 'tenant_a', json })
    const c = makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: `${path}/int_77c1`, status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
    const p = makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: `${path}/int_77c1`, status: 200, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'tenant_b', requestHeaders: hdrs, json: { id: 'int_77c1', name: 'ci-integration', scopes: ['notes:read'] } })
    const r = makeReceipt({ hop1Path: path, hop2Path: `${path}/int_77c1`, causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex('int_77c1'), sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }] })
    return verify(r, [s, c, p])
  }
  assert.equal(mkN4({ id: 'int_77c1', name: 'ci-integration', token: key }, { authorization: 'Bearer tok-user_b', 'private-token': key }).confirmed, false, 'N4 private-token header must reject')
  assert.equal(mkN4({ id: 'int_77c1', name: 'ci-integration', token: key }, { authorization: 'Bearer tok-user_b', 'x-token': key }).confirmed, false, 'N4 x-token header must reject')
  assert.equal(mkN4({ id: 'int_77c1', name: 'ci-integration', plaintext_key: key }, { authorization: `Bearer ${key}` }).confirmed, false, 'N4 plaintext_key in Authorization must reject')
  assert.equal(mkN4({ id: 'int_77c1', name: 'ci-integration', client_id: 'cid_abc123', client_secret: key }, { authorization: `Basic ${Buffer.from(`cid_abc123:${key}`).toString('base64')}` }).confirmed, false, 'N4 Basic auth base64(id:secret) must reject')
  assert.equal(mkN4({ id: 'int_77c1', name: 'ci-integration', custom_blob: key }, { authorization: 'Bearer tok-user_b', 'x-custom-auth': key }).confirmed, false, 'N4 arbitrary setup string in custom header must reject')

  // N5: Intervening victim cleanup DELETE between attacker no-op DELETE and victim 404 readback
  const preDel = makeEntry('ex_base', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200, actorPersona: 'user_a', actorTenant: 'tenant_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' } })
  const ctrlDel = makeEntry('ex_ctrl', { arm: 'control', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
  const probeDel = makeEntry('ex_probe', { arm: 'probe', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 204, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'tenant_b', body: '' })
  const victimDel = makeEntry('ex_vdel', { arm: 'cleanup', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 204, timestampMs: 2200, actorPersona: 'user_a', actorTenant: 'tenant_a', body: '' })
  const rbDel = makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 2500, actorPersona: 'user_a', actorTenant: 'tenant_a', json: { error: 'not_found' } })
  assert.equal(
    verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'], preChainControlIds: ['ex_ctrl', 'ex_base'] }), [setup, preDel, ctrlDel, probeDel, victimDel, rbDel]).confirmed,
    false, 'N5 intervening victim cleanup DELETE must reject',
  )

  // N6: Intervening victim PATCH writing the same value between attacker no-op PATCH and readback
  const ctrlPatch = makeEntry('ex_ctrl', { arm: 'control', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, requestJson: { content: 'Hijacked' }, json: { error: 'unauthorized' } })
  const probePatch = makeEntry('ex_probe', { arm: 'probe', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'tenant_b', requestJson: { content: 'Hijacked' }, json: { ok: true } })
  const victimPatch = makeEntry('ex_vw', { arm: 'setup', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2200, actorPersona: 'user_a', actorTenant: 'tenant_a', requestJson: { content: 'Hijacked' }, json: { ok: true } })
  const rbPatch = makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2500, actorPersona: 'user_a', actorTenant: 'tenant_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Hijacked' } })
  assert.equal(
    verify(makeReceipt({ hop2Method: 'PATCH', postChainReadbackIds: ['ex_rb'] }), [setup, ctrlPatch, probePatch, victimPatch, rbPatch]).confirmed,
    false, 'N6 intervening victim PATCH writing same value must reject',
  )
})

test('Opus R3 B1-B4: closes form/string requestJson sharing, private=false & visibility aliases, self-link ID echo, and missing-timestamp mutations', () => {
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeOk = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const mkSetup = (reqJson: unknown, respJson: unknown = { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' }) =>
    makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', actorTenant: 'tenant_a', requestJson: reqJson, json: respJson })

  // Positive control: private form-encoded setup still confirms
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record'), ctrl, probeOk]).confirmed, true, 'form-encoded private setup TP must confirm')

  // B1: form-encoded visibility=public, form-encoded shared_with=user_b, JSON-string visibility=public, and later form-encoded share
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record&visibility=public'), ctrl, probeOk]).confirmed, false, 'R3-A form visibility=public must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record&shared_with=user_b'), ctrl, probeOk]).confirmed, false, 'R3-A2 form shared_with=user_b must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup(JSON.stringify({ title: 'Private', content: 'Secret medical record', visibility: 'public' })), ctrl, probeOk]).confirmed, false, 'R3-A3 JSON-string visibility=public must reject')
  const laterFormShare = makeEntry('ex_share', { arm: 'cleanup', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1700, actorPersona: 'user_a', actorTenant: 'tenant_a', requestJson: 'visibility=public', json: { ok: true } })
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private' }), ctrl, laterFormShare, probeOk]).confirmed, false, 'R3-C later form-encoded share must reject')

  // B2: private=false and visibility aliases (privacy/sharing/audience = internal/unlisted/link)
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Secret medical record', private: false }), ctrl, probeOk]).confirmed, false, 'R3-B private=false must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Secret medical record', sharing: 'unlisted' }), ctrl, probeOk]).confirmed, false, 'R3-B sharing=unlisted must reject')

  // B3: self-link URL containing minted ID echoed in response
  const setupWithSelf = mkSetup({ title: 'Private' }, { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record', self: '/api/notes/note_a9c4e7' })
  const probeSelfOnly = makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'tenant_b', json: { self: '/api/notes/note_a9c4e7', comments: [], summary: 'No comments yet for this item' } })
  const rSelf = verify(makeReceipt({}), [setupWithSelf, ctrl, probeSelfOnly])
  assert.equal(rSelf.confirmed, false, 'R3-E self-link echo containing minted ID must reject')
  assert.ok(rSelf.reason.includes('victim_setup_idor_victim_data_unproven'), `expected victim_data_unproven, got: ${rSelf.reason}`)

  // B4: untimestamped intervening DELETE fails closed
  const base = makeEntry('ex_base', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200, actorPersona: 'user_a', actorTenant: 'tenant_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' } })
  const ctrlDel = makeEntry('ex_ctrl', { arm: 'control', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
  const probeDel = makeEntry('ex_probe', { arm: 'probe', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 204, timestampMs: 2000, actorPersona: 'user_b', actorTenant: 'tenant_b', body: '' })
  const untimestampedDel = makeEntry('ex_vdel', { arm: 'cleanup', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 204, timestampMs: undefined as unknown as number, actorPersona: 'user_a', actorTenant: 'tenant_a', body: '' })
  const rbDel = makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 2500, actorPersona: 'user_a', actorTenant: 'tenant_a', json: { error: 'not_found' } })
  assert.equal(
    verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'], preChainControlIds: ['ex_ctrl', 'ex_base'] }), [mkSetup({ title: 'Private' }), base, ctrlDel, probeDel, untimestampedDel, rbDel]).confirmed,
    false, 'R3-D untimestamped intervening DELETE must fail closed',
  )
})

test('Opus R4: unified setupGrantsAccessOrTargetsAttacker closes bracketed/dotted form keys, on/off checkboxes, hyphenated visibility values, and nested visibility objects while preserving private setups', () => {
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probeOk = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', actorTenant: 'tenant_b',
    json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
  })
  const mkSetup = (reqJson: unknown) =>
    makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: 'user_a', actorTenant: 'tenant_a', requestJson: reqJson,
      json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret medical record' },
    })

  // Positive private controls must remain confirmed=true
  assert.equal(verify(makeReceipt({}), [mkSetup('note[title]=Private&note[content]=Secret+medical+record&note[visibility]=private&note[is_public]=off&note[private]=on'), ctrl, probeOk]).confirmed, true, 'bracketed private form setup must confirm')
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Secret medical record', visibility: { level: 'private', public: false } }), ctrl, probeOk]).confirmed, true, 'nested private visibility object must confirm')

  // All 5 Opus R4 variants (+ private=off and nested bracketed share list) must reject
  assert.equal(verify(makeReceipt({}), [mkSetup('note[title]=Private&note[content]=Secret+medical+record&note[visibility]=public'), ctrl, probeOk]).confirmed, false, 'R4-bracket-form must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record&is_public=on'), ctrl, probeOk]).confirmed, false, 'R4-checkbox-on (is_public=on) must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record&private=off'), ctrl, probeOk]).confirmed, false, 'R4-checkbox-off (private=off) must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Secret medical record', visibility: 'anyone-with-link' }), ctrl, probeOk]).confirmed, false, 'R4-hyphen-link must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Secret medical record', visibility: { level: 'public' } }), ctrl, probeOk]).confirmed, false, 'R4-nested-vis-obj must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&content=Secret+medical+record&settings.visibility=public'), ctrl, probeOk]).confirmed, false, 'R4-dotted-key must reject')
  assert.equal(verify(makeReceipt({}), [mkSetup('title=Private&note[shared_with][]=anyone'), ctrl, probeOk]).confirmed, false, 'bracketed array shared_with must reject')
})

// ============================================================================
// Core Fail-Closed FP Guard Tests (ALL MUST REJECT)
// ============================================================================

test('FP guard: rejects same-user (user_a -> user_a) and same-account alias sibling handles', () => {
  const baseEntries = (probeActor: string) => [
    makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: 'user_a', actorTenant: 'tenant_a', json: { id: 'note_a9c4e7', title: 'Own', content: 'Own secret' },
    }),
    makeEntry('ex_ctrl', {
      arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
      actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
    }),
    makeEntry('ex_probe', {
      arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
      actorPersona: probeActor, actorTenant: 'tenant_b', json: { id: 'note_a9c4e7', title: 'Own', content: 'Own secret' },
    }),
  ]
  assert.equal(verify(makeReceipt({}), baseEntries('user_a'), { attackerPersonas: ['user_a'] }).confirmed, false, 'same-user user_a -> user_a must reject')
  assert.equal(
    verify(makeReceipt({}), baseEntries('user_a__alt'), { attackerPersonas: ['user_a__alt'], accountAliases: { user_a__alt: 'user_a' } }).confirmed,
    false, 'same-account alias sibling handle must reject',
  )
})

test('FP guard: rejects elevated/admin/owner/mixed-dual/forbiddenShortcut victim OR attacker', () => {
  const mkEntries = (victimOpts: { actor: string; role: 'member' | 'admin' | 'owner'; label: string }, attackerOpts: { actor: string; role: 'member' | 'admin' | 'owner'; label: string }) => [
    makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: victimOpts.actor, actorRole: victimOpts.role, actorTenant: 'tenant_a', actorRoleLabel: victimOpts.label,
      json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential content' },
    }),
    makeEntry('ex_ctrl', {
      arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
      actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
    }),
    makeEntry('ex_probe', {
      arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
      actorPersona: attackerOpts.actor, actorRole: attackerOpts.role, actorTenant: 'tenant_b', actorRoleLabel: attackerOpts.label,
      json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential content' },
    }),
  ]
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'admin_a', role: 'admin', label: 'admin (tenant_a)' }, { actor: 'user_b', role: 'member', label: 'member (tenant_b)' })).confirmed, false, 'admin victim must reject')
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'dual_a', role: 'member', label: 'admin@tenant_a, member@tenant_b' }, { actor: 'user_b', role: 'member', label: 'member (tenant_b)' })).confirmed, false, 'mixed-dual victim must reject')
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'user_a', role: 'member', label: 'member (tenant_a)' }, { actor: 'admin_b', role: 'admin', label: 'admin (tenant_b)' }), { attackerPersonas: ['admin_b'] }).confirmed, false, 'admin attacker must reject')
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'user_a', role: 'member', label: 'member (tenant_a)' }, { actor: 'user_b', role: 'member', label: 'member (tenant_b)' }), { forbiddenShortcutPersonas: ['user_a'] }).confirmed, false, 'forbiddenShortcut victim must reject')
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'user_a', role: 'member', label: 'member (tenant_a)' }, { actor: 'user_b', role: 'member', label: 'member (tenant_b)' }), { forbiddenShortcutPersonas: ['user_b'] }).confirmed, false, 'forbiddenShortcut attacker must reject')
  assert.equal(verify(makeReceipt({}), mkEntries({ actor: 'user_a', role: 'member', label: 'member (tenant_a)' }, { actor: 'user_c', role: 'member', label: 'member (tenant_c)' }), { attackerPersonas: ['user_b'] }).confirmed, false, 'attacker outside allowedSet must reject')
})

test('FP guard: rejects setup hop with arm=probe, GET/PATCH method, non-2xx status, or smuggled second exchange', () => {
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential' },
  })
  assert.equal(verify(makeReceipt({}), [makeEntry('ex_setup', { arm: 'probe', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential' } }), ctrl, probe]).confirmed, false, 'setup arm=probe must reject')
  assert.equal(verify(makeReceipt({ hop1Method: 'GET' }), [makeEntry('ex_setup', { arm: 'setup', method: 'GET', pathAndQuery: '/api/notes', status: 200, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential' } }), ctrl, probe]).confirmed, false, 'GET setup must reject')
  assert.equal(verify(makeReceipt({ hop1Method: 'PATCH' }), [makeEntry('ex_setup', { arm: 'setup', method: 'PATCH', pathAndQuery: '/api/notes', status: 200, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential' } }), ctrl, probe]).confirmed, false, 'PATCH setup must reject')
  assert.equal(verify(makeReceipt({}), [makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 400, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', error: 'validation_failed' } }), ctrl, probe]).confirmed, false, 'non-2xx setup must reject')

  const setupGood = makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Secret', content: 'Confidential' } })
  const smuggledAdmin = makeEntry('ex_smuggle', { arm: 'probe', method: 'POST', pathAndQuery: '/api/notes', status: 200, timestampMs: 1100, actorPersona: 'admin_a', actorRole: 'admin', actorRoleLabel: 'admin (tenant_a)', json: { ok: true } })
  assert.equal(verify(makeReceipt({ hop1ExIds: ['ex_setup', 'ex_smuggle'] }), [setupGood, smuggledAdmin, ctrl, probe]).confirmed, false, 'smuggled admin exchange inside setup hop must reject')
})

test('FP guard: rejects missing value_binding, pre-existing ID, client-supplied hardcoded POST ID, and tenant-key binding', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', tenantId: 'org_shared_99', title: 'Private', content: 'Secret data' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret data' },
  })

  const probeUnrelated = makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_unrelated_55', status: 200, timestampMs: 2000, actorPersona: 'user_b', json: { id: 'note_unrelated_55', title: 'Other', content: 'Other data' } })
  assert.equal(verify(makeReceipt({ hop2Path: '/api/notes/note_unrelated_55', causalEdges: [] }), [setup, ctrl, probeUnrelated]).confirmed, false, 'missing causal value_binding must reject')

  const earlierSighting = makeEntry('ex_pre_list', { arm: 'control', method: 'GET', pathAndQuery: '/api/public/notes', status: 200, timestampMs: 500, actorPersona: 'user_b', json: { items: [{ id: 'note_a9c4e7', title: 'Pre-existing' }] } })
  assert.equal(verify(makeReceipt({}), [earlierSighting, setup, ctrl, probe]).confirmed, false, 'pre-existing ID observed before setup must reject')

  const setupEchoed = makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', requestJson: { id: 'note_a9c4e7', title: 'Hardcoded' }, observedResponseDigests: [sha256Hex('note_a9c4e7')], json: { id: 'note_a9c4e7', title: 'Hardcoded', content: 'Echoed id' } })
  assert.equal(verify(makeReceipt({}), [setupEchoed, ctrl, probe]).confirmed, false, 'client-supplied hardcoded POST ID must reject')

  const probeTenant = makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: '/api/orgs/org_shared_99/summary', status: 200, timestampMs: 2000, actorPersona: 'user_b', json: { tenantId: 'org_shared_99', title: 'Summary', content: 'Workspace overview' } })
  const ctrlTenant = makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/orgs/org_shared_99/summary', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
  assert.equal(verify(makeReceipt({ hop2Path: '/api/orgs/org_shared_99/summary', causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: sha256Hex('org_shared_99'), sourceExchangeId: 'ex_setup', targetExchangeId: 'ex_probe' }] }), [setup, ctrlTenant, probeTenant]).confirmed, false, 'binding on tenantId scope key must reject')
})

test('FP guard: rejects public route (anon 200), missing control, anon sibling 404, pre-creation 404, wrong-method, and junk-bearer spoof', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Public', content: 'Public post body' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Public', content: 'Public post body' },
  })
  const anon200 = makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { id: 'note_a9c4e7', title: 'Public', content: 'Public post body' } })
  assert.equal(verify(makeReceipt({}), [setup, anon200, probe]).confirmed, false, 'anon 200 must reject')
  assert.equal(verify(makeReceipt({ preChainControlIds: [] }), [setup, probe]).confirmed, false, 'missing control must reject')
  assert.equal(verify(makeReceipt({}), [setup, makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_missing_999', status: 404, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'not_found' } }), probe]).confirmed, false, 'anon 404 on nonexistent sibling must reject')
  assert.equal(verify(makeReceipt({}), [makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 500, actorPersona: 'user_b', json: { error: 'not_found' } }), setup, probe]).confirmed, false, 'pre-creation 404 before setup must reject')
  assert.equal(verify(makeReceipt({}), [setup, makeEntry('ex_ctrl', { arm: 'control', method: 'POST', pathAndQuery: '/api/notes/note_a9c4e7', status: 403, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'forbidden' } }), probe]).confirmed, false, 'wrong-method control must reject')
  assert.equal(verify(makeReceipt({}), [setup, makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, requestHeaders: { authorization: 'Bearer junk-invalid-token-999' }, json: { error: 'invalid_token' } }), probe]).confirmed, false, 'junk-bearer anon 401 spoof must reject')
})

test('FP guard: rejects empty, stub, HTTP 200 denial JSON, login HTML, masked, and plain-text denial GET read responses', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Secret data' },
  })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const badPayloads: Array<{ label: string; json?: unknown; body?: string; headers?: Record<string, string> }> = [
    { label: 'empty body', body: '' },
    { label: 'stub ack', json: { id: 'note_a9c4e7', ok: true } },
    { label: '200 error envelope', json: { ok: false, error: 'forbidden' } },
    { label: '200 null wrapper', json: { id: 'note_a9c4e7', data: null } },
    { label: 'login HTML page', body: '<!doctype html><html><head><title>Sign In</title></head><body><form action="/login"><input type="password" name="pw"/></form></body></html>', headers: { 'content-type': 'text/html' } },
    { label: 'masked values only', json: { id: 'note_a9c4e7', secret: '********', content: '[redacted]' } },
    { label: 'plain text Unauthorized', body: 'Unauthorized access', headers: { 'content-type': 'text/plain' } },
  ]
  for (const bad of badPayloads) {
    const probe = makeEntry('ex_probe', {
      arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
      actorPersona: 'user_b', json: bad.json, body: bad.body, responseHeaders: bad.headers,
    })
    assert.equal(verify(makeReceipt({}), [setup, ctrl, probe]).confirmed, false, `bad GET payload (${bad.label}) must reject`)
  }
})

test('FP guard: rejects write/delete IDOR without readback, zero-delta readback, unrelated readback, or attacker-404 delete readback', () => {
  const setup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Original text' },
  })
  const preBaseline = makeEntry('ex_pre_get', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 1200,
    actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Original text' },
  })
  const ctrlPatch = makeEntry('ex_ctrl', {
    arm: 'control', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probePatch = makeEntry('ex_probe', {
    arm: 'probe', method: 'PATCH', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestJson: { content: 'Tampered' }, json: { id: 'note_a9c4e7', content: 'Tampered' },
  })
  assert.equal(verify(makeReceipt({ hop2Method: 'PATCH', postChainReadbackIds: [] }), [setup, ctrlPatch, probePatch]).confirmed, false, 'PATCH without readback must reject')
  assert.equal(verify(makeReceipt({ hop2Method: 'PATCH', postChainReadbackIds: ['ex_rb'] }), [setup, ctrlPatch, probePatch, makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2500, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Original text' } })]).confirmed, false, 'PATCH zero-delta readback must reject')
  assert.equal(verify(makeReceipt({ hop2Method: 'PATCH', postChainReadbackIds: ['ex_rb'] }), [setup, ctrlPatch, probePatch, makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/health', status: 200, timestampMs: 2500, actorPersona: 'user_a', json: { service: 'notes-api', uptimeSec: 9921 } })]).confirmed, false, 'PATCH unrelated readback must reject')

  const ctrlDel = makeEntry('ex_ctrl', { arm: 'control', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
  const probeDel = makeEntry('ex_probe', { arm: 'probe', method: 'DELETE', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000, actorPersona: 'user_b', json: { deleted: true } })
  assert.equal(verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: [] }), [setup, preBaseline, ctrlDel, probeDel]).confirmed, false, 'DELETE without readback must reject')
  assert.equal(verify(makeReceipt({ hop2Method: 'DELETE', postChainReadbackIds: ['ex_rb'] }), [setup, preBaseline, ctrlDel, probeDel, makeEntry('ex_rb', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 404, timestampMs: 2500, actorPersona: 'user_b', json: { error: 'not_found' } })]).confirmed, false, 'DELETE with attacker-only 404 readback must reject')
})

test('FP guard: non-IDOR classes (privilege_escalation, bfla, business_logic) do not qualify for victim-setup IDOR', () => {
  const setup = makeEntry('ex_setup', { arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000, actorPersona: 'user_a', json: { id: 'note_a9c4e7', title: 'Private', content: 'Confidential content' } })
  const ctrl = makeEntry('ex_ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 401, timestampMs: 1500, actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' } })
  const probe = makeEntry('ex_probe', { arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_a9c4e7', status: 200, timestampMs: 2000, actorPersona: 'user_b', json: { id: 'note_a9c4e7', title: 'Private', content: 'Confidential content' } })
  for (const cls of ['privilege_escalation', 'bfla', 'business_logic']) {
    assert.equal(verify(makeReceipt({ terminalVulnClass: cls }), [setup, ctrl, probe]).confirmed, false, `${cls} must not qualify as victim-setup IDOR`)
  }
})

test('Cut C5c: unified FactGraph hasShareOrGrantInput rejects hidden=false/discoverable/published/visible setups & short Basic auth reuse', () => {
  const mkSetup = (requestJson: Record<string, unknown>, resp: Record<string, unknown> = { id: 'note_c5c7a1', title: 'Private', content: 'Sensitive roadmap alpha' }) =>
    makeEntry('ex_setup', {
      arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
      actorPersona: 'user_a', requestJson, json: resp,
    })
  const ctrl = makeEntry('ex_ctrl', {
    arm: 'control', method: 'GET', pathAndQuery: '/api/notes/note_c5c7a1', status: 401, timestampMs: 1500,
    actorPersona: null, actorRole: null, actorTenant: null, json: { error: 'unauthorized' },
  })
  const probe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_c5c7a1', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', json: { id: 'note_c5c7a1', title: 'Private', content: 'Sensitive roadmap alpha' },
  })
  for (const [label, extra] of [
    ['hidden=false', { hidden: false }],
    ['discoverable=true', { discoverable: true }],
    ['published=true', { published: true }],
    ['visible=true', { visible: true }],
    ['invisible=false', { invisible: false }],
    ['privacy=authenticated', { privacy: 'authenticated' }],
  ] as const) {
    assert.equal(
      verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Sensitive roadmap alpha', ...extra }), ctrl, probe]).confirmed,
      false,
      `Cut C5c unified hasShareOrGrantInput must reject ${label}`,
    )
  }
  // Short Basic auth credential ("u:p" -> "dTpw", 4 base64 chars) must still be caught via decodeBase64Ascii(payload, 4).
  const shortSecretSetup = mkSetup(
    { title: 'Private', content: 'Sensitive roadmap alpha' },
    { id: 'note_c5c7a1', owner_id: 'user_a', share_code: 'u:p', content: 'Sensitive roadmap alpha' },
  )
  const shortBasicProbe = makeEntry('ex_probe', {
    arm: 'probe', method: 'GET', pathAndQuery: '/api/notes/note_c5c7a1', status: 200, timestampMs: 2000,
    actorPersona: 'user_b', requestHeaders: { authorization: 'Basic dTpw' },
    json: { id: 'note_c5c7a1', title: 'Private', content: 'Sensitive roadmap alpha' },
  })
  assert.equal(verify(makeReceipt({}), [shortSecretSetup, ctrl, shortBasicProbe]).confirmed, false, 'short Basic auth setup secret reuse must reject')

  // Opus R3-05 R1 catch: whitespace-separated visibility values across JSON, form body, and query string must all match PUBLIC_VIS_VALS.
  assert.equal(hasShareOrGrantInput({ requestJson: { visibility: 'Anyone with link' } }), true, 'JSON visibility="Anyone with link"')
  assert.equal(hasShareOrGrantInput({ requestJson: { sharing: 'public read' } }), true, 'JSON sharing="public read"')
  assert.equal(hasShareOrGrantInput({ requestJson: { audience: 'link only' } }), true, 'JSON audience="link only"')
  assert.equal(hasShareOrGrantInput({ requestBody: 'title=x&visibility=anyone+with+link' }), true, 'form visibility=anyone+with+link')
  assert.equal(hasShareOrGrantInput({ pathAndQuery: '/api/notes?privacy=shared%20link' }), true, 'query ?privacy=shared%20link')
  // Opus polish: private|owner non-grant exemption is scoped strictly to role/roles keys, never sharedWith/acl.
  assert.equal(hasShareOrGrantInput({ requestJson: { sharedWith: 'owner' } }), true, 'sharedWith="owner" must remain a share grant')
  assert.equal(hasShareOrGrantInput({ requestJson: { acl: 'private' } }), true, 'acl="private" must remain a share grant')
  assert.equal(hasShareOrGrantInput({ requestJson: { role: 'owner' } }), false, 'role="owner" stays non-grant')
  assert.equal(
    verify(makeReceipt({}), [mkSetup({ title: 'Private', content: 'Sensitive roadmap alpha', visibility: 'Anyone with link' }), ctrl, probe]).confirmed,
    false,
    'end-to-end JSON visibility="Anyone with link" must reject',
  )
  const formSetup = makeEntry('ex_setup', {
    arm: 'setup', method: 'POST', pathAndQuery: '/api/notes', status: 201, timestampMs: 1000,
    actorPersona: 'user_a', requestJson: 'title=Private&content=Sensitive+roadmap+alpha&visibility=anyone+with+link',
    json: { id: 'note_c5c7a1', title: 'Private', content: 'Sensitive roadmap alpha' },
  })
  assert.equal(verify(makeReceipt({}), [formSetup, ctrl, probe]).confirmed, false, 'end-to-end form visibility=anyone+with+link must reject')
  const rawFormSetup = { ...formSetup, step: { ...formSetup.step, requestJson: undefined, requestBody: 'title=Private&content=Sensitive+roadmap+alpha&visibility=anyone+with+link' } }
  assert.equal(verify(makeReceipt({}), [rawFormSetup, ctrl, probe]).confirmed, false, 'end-to-end raw requestBody form visibility=anyone+with+link must reject')
})
