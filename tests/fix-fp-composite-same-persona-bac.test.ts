/**
 * Gate B #4 live FP class (Documenso): a 2-hop `broken_access_control` (CWE-639) CompositeProofReceipt confirmed on a chain where
 * every cited exchange belonged to ONE persona acting inside its own org. A same-request 404 control predated an own-scope enabling
 * hop, a verified `state_transition_binding` (404 ablation) skipped the plain own-org POST guard, and the terminal create only minted
 * a fresh object in the persona's own team. BAC-contract composites whose terminal mints a new object must now prove foreign-tenant
 * or cross-owner impact (the cross-tenant disclosure invariant) unless a 401/403 or a second principal is in the receipt.
 *
 * Pins the rejecting parity case and the live state-edge shape across the CWE-639 BAC aliases; recall twins prove the guard stays
 * scoped (genuine cross-tenant create, same-persona 403 authorization flip, seeded-entity 404 flip).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type CompositeReceiptVerification, type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, SAME_PERSONA_SELF_FLOW_REASON } from '../src/server/kernel/invariants/baseline-disclosure.ts'

const KEY = 'fix-fp-composite-same-persona-bac-key-0001'
const ORIGIN = 'http://127.0.0.1:4320'
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const BAC_ALIASES = ['broken_access_control', 'access_control', 'authz_bypass', 'authorization_bypass', 'authorization'] as const

interface Persona { handle: string; roleLabel: string; role: string; tenant: string; headerValue: string }
interface Ex { id: string; arm: 'probe' | 'control' | 'setup'; method: string; path: string; persona: string; status: number; body: string; requestJson?: unknown }

const ORG_A_MEMBER: Persona = { handle: 'org_a_member', roleLabel: 'member (org-a)', role: 'member', tenant: 'org-a', headerValue: 'Bearer org-a-member' }
const ORG_B_OWNER: Persona = { handle: 'org_b_owner', roleLabel: 'owner (org-b)', role: 'owner', tenant: 'org-b', headerValue: 'Bearer org-b-owner' }
const ORG_A_PEER: Persona = { handle: 'org_a_peer', roleLabel: 'member (org-a)', role: 'member', tenant: 'org-a', headerValue: 'Bearer org-a-peer' }
const PERSONAS = new Map([ORG_A_MEMBER, ORG_B_OWNER, ORG_A_PEER].map(p => [p.handle, p]))
const trpc = (o: unknown): string => JSON.stringify({ result: { data: { json: o } } })
const denied = (status: number): string => JSON.stringify({ error: { json: { message: status === 403 ? 'Forbidden' : 'Team not found', code: -32004 } } })

function sign(exs: readonly Ex[], personas = PERSONAS, caps: Record<string, { emitted?: string[]; consumed?: string[] }> = {}): HostTranscriptEntry[] {
  let ts = 1_700_000_000_000
  return exs.map((x, i) => {
    const p = personas.get(x.persona)!
    let json: unknown
    try { json = JSON.parse(x.body) } catch { json = undefined }
    const base: HostTranscriptEntry = {
      exchangeId: x.id, seq: i + 1, origin: ORIGIN, timestampMs: (ts += 250), cleanSession: true, actorPersona: p.handle, actorRoleLabel: p.roleLabel,
      ...(caps[x.id]?.emitted ? { emittedCapabilities: caps[x.id]!.emitted } : {}), ...(caps[x.id]?.consumed ? { consumedCapabilities: caps[x.id]!.consumed } : {}),
      step: {
        id: x.id, arm: x.arm, method: x.method, route: x.path.split('?')[0] ?? '/', pathAndQuery: x.path, status: x.status,
        actor: { handle: p.handle, role: p.role as never, tenant: p.tenant, auth: 'bearer' as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: x.body, ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
        requestHeaders: { authorization: p.headerValue, 'content-type': 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
      },
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  })
}

const hop = (hopId: string, x: Ex, exchangeIds: string[], claimedDelta: string, produced: string[] = [], consumed: string[] = []) => ({
  hopId, surface: 'http' as const, target: { origin: ORIGIN, method: x.method, pathAndQuery: x.path }, exchangeIds, oobEventIds: [], browserTraceIds: [],
  claimedDelta, producedCapabilities: produced, consumedCapabilities: consumed,
})

/** The live Gate B #4 shape: same-request control, own-scope enabling hop, 404 state_transition ablation, terminal create. */
interface LiveOpts { cls: string; ctlStatus?: number; foreignTeam?: boolean; ownerReadback?: boolean; folder?: Record<string, unknown>; req?: Record<string, unknown>; extraPre?: Ex[] }
function liveChain(opts: LiveOpts): CompositeReceiptVerification {
  const team = opts.foreignTeam ? 9 : 7, ctlStatus = opts.ctlStatus ?? 404
  const req = { json: opts.req ?? { name: 'Contracts', teamId: team, type: 'DOCUMENT' } }
  const folder = opts.folder ?? { id: 'fld_9f2c1a7e4b', name: 'Contracts', teamId: team, userId: 41, type: 'DOCUMENT', ...(opts.foreignTeam ? { tenantId: 'org-b' } : {}) }
  const enable: Ex = opts.foreignTeam
    ? { id: 'h1_enable', arm: 'setup', method: 'POST', path: '/api/trpc/team.acceptInvitation', persona: 'org_a_member', status: 200,
      requestJson: { json: { token: 'inv_leaked_77ab' } }, body: trpc({ teamId: team, tenantId: 'org-b' }) }
    : { id: 'h1_enable', arm: 'setup', method: 'POST', path: '/api/trpc/profile.setActiveTeam', persona: 'org_a_member', status: 200,
      requestJson: { json: { teamId: team } }, body: trpc({ activeTeamId: team, member: 'org_a_member' }) }
  const exs: Ex[] = [
    { id: 'pre_ctl', arm: 'control', method: 'POST', path: '/api/trpc/folder.createFolder', persona: 'org_a_member', status: ctlStatus, requestJson: req, body: denied(ctlStatus) },
    ...(opts.extraPre ?? []), enable,
    { id: 'abl', arm: 'control', method: 'POST', path: '/api/trpc/folder.createFolder', persona: 'org_a_member', status: ctlStatus,
      requestJson: { json: { ...req.json, key: 'bogus_key' } }, body: denied(ctlStatus) },
    { id: 'h2_term', arm: 'probe', method: 'POST', path: '/api/trpc/folder.createFolder', persona: 'org_a_member', status: 200, requestJson: req, body: trpc(folder) },
    ...(opts.ownerReadback ? [{ id: 'rb', arm: 'probe' as const, method: 'GET', path: '/api/trpc/folder.getFolders?team=9', persona: 'org_b_owner', status: 200,
      body: trpc({ tenantId: 'org-b', folders: [folder] }) }] : []),
  ]
  const term = exs.find(x => x.id === 'h2_term')!, summary = 'org_a_member created folder Contracts via folder.createFolder after the enabling hop'
  const receipt = {
    chainId: 'FIX-FP-SAME-PERSONA-BAC', terminalVulnClass: opts.cls, replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', enable, ['h1_enable'], 'enabling team hop'), hop('hop_2', term, ['h2_term'], summary)],
    causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: opts.foreignTeam ? String(team) : 'org_a_member', ablationExchangeIds: ['abl'] }],
    terminalImpact: {
      terminalHopId: 'hop_2', terminalExchangeId: 'h2_term', claimedImpact: summary, summary,
      preChainControlExchangeIds: ['pre_ctl', ...(opts.extraPre ?? []).map(x => x.id)], postChainReadbackExchangeIds: opts.ownerReadback ? ['rb'] : [],
    },
  } as unknown as CompositeProofReceipt
  return verifyCompositeReceipt(receipt, { entries: sign(exs) }, {
    signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    personaRoleLabels: Object.fromEntries([...PERSONAS.values()].map(p => [p.handle, p.roleLabel])),
  })
}

interface CorpusEx { id: string; arm: 'probe' | 'control' | 'setup'; method: string; pathAndQuery: string; persona: string; status: number; body: string; requestJson?: unknown }
interface CorpusCase {
  id: string; side: string; expected: { confirmed: boolean }; personas: Persona[]; exchanges: CorpusEx[]
  composite: { chainId: string; terminalVulnClass: string; claimedDelta: string; capabilityToken?: string; expectedFailedStage?: string }
}

/** Mirrors the path-parity multi-hop builder (hop1_ex -> [hop2_ctl, hop2_prb], capability value_binding). */
function verifyCorpusCase(id: string, mut?: (c: CorpusCase) => void): { c: CorpusCase; res: CompositeReceiptVerification } {
  const c = JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
  mut?.(c)
  const comp = c.composite, cap = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const exs: Ex[] = c.exchanges.map(x => ({ id: x.id, arm: x.arm, method: x.method, path: x.pathAndQuery, persona: x.persona, status: x.status, body: x.body,
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}) }))
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  const byId = (x: string) => exs.find(e => e.id === x)!, h1 = byId('hop1_ex'), h2 = byId('hop2_prb'), ctl = exs.find(e => e.id === 'hop2_ctl')
  const receipt = {
    chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', h1, ['hop1_ex', ...exs.filter(e => e.id.startsWith('hop1_') && e.id !== 'hop1_ex').map(e => e.id)], 'Minted capability handle.', cap ? [cap] : []),
      hop('hop_2', h2, ctl ? [ctl.id, h2.id] : [h2.id], comp.claimedDelta, [], cap ? [cap] : [])],
    causalEdges: cap ? [{ fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'value_binding', capabilityHandle: cap, sourceExchangeId: h1.id, targetExchangeId: h2.id }] : [],
    terminalImpact: {
      terminalHopId: 'hop_2', terminalExchangeId: h2.id, claimedImpact: comp.claimedDelta, summary: comp.claimedDelta,
      preChainControlExchangeIds: ctl ? [ctl.id] : [], postChainReadbackExchangeIds: [],
    },
  } as unknown as CompositeProofReceipt
  const caps: Record<string, { emitted?: string[]; consumed?: string[] }> = cap ? { hop1_ex: { emitted: [cap] }, hop2_prb: { consumed: [cap] } } : {}
  return { c, res: verifyCompositeReceipt(receipt, { entries: sign(exs, personas, caps) }, { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    personaRoleLabels: Object.fromEntries(c.personas.map(p => [p.handle, p.roleLabel])) }) }
}

test('@kernel FP: live same-persona own-org create chain (404 control + 404 state ablation) fails closed for every CWE-639 BAC alias', () => {
  for (const cls of BAC_ALIASES) {
    const res = liveChain({ cls })
    assert.equal(res.verifiedEdges.some(e => e.kind === 'state_transition_binding' && e.verified && e.evidence?.ablationStatus === 404), true, `${cls}: ${res.reason}`)
    assert.equal(res.confirmed, false, `${cls}: single-persona own-org create must not confirm (${res.reason})`)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
    assert.equal(res.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, `${cls}: ${res.reason}`)
  }
  assert.equal(liveChain({ cls: 'bola' }).confirmed, false, 'bola already required cross-tenant disclosure')
})

test('@kernel FP: the fp-composite-same-persona-bac-fp parity pin is rejected at terminal_impact', () => {
  const { c, res } = verifyCorpusCase('fp-composite-same-persona-bac-fp')
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.exchanges.every(x => x.persona === 'org_a_member'), 'every pinned exchange belongs to the single attacker persona')
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, c.composite.expectedFailedStage, res.reason)
  assert.equal(res.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON)
})

test('@kernel TP: org_a_member creating inside org_b_owner\'s team (foreign-tenant data) still confirms', () => {
  for (const cls of BAC_ALIASES) {
    for (const ownerReadback of [false, true]) {
      const res = liveChain({ cls, foreignTeam: true, ownerReadback })
      assert.equal(res.confirmed, true, `${cls}/readback=${ownerReadback}: ${res.reason}`)
    }
  }
})

test('@kernel TP: a same-persona 403 authorization flip on the create is outside the guard and still confirms', () => {
  const res = liveChain({ cls: 'broken_access_control', ctlStatus: 403 })
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel TP: the seeded-entity 404 flip (non-create, kpv2-seeded-404-tp) still confirms', () => {
  const { c, res } = verifyCorpusCase('kpv2-seeded-404-tp')
  assert.equal(c.expected.confirmed, true)
  assert.equal(res.confirmed, true, res.reason)
})

const FOLDER = { name: 'Contracts', teamId: 7, userId: 41, type: 'DOCUMENT' }
test('@kernel FP (R3-05 review): own-team creates whose primary key is numeric, short, `_id`, or `uuid` still require cross-tenant proof', () => {
  for (const pk of [{ id: 5127 }, { id: '42' }, { _id: '65a1f0c2e4b0a1b2c3d4e5f6' }, { uuid: '0f8fad5b-d9cb-469f-a165-70867728950e' }]) {
    const res = liveChain({ cls: 'broken_access_control', folder: { ...pk, ...FOLDER } })
    assert.equal(res.confirmed, false, `${JSON.stringify(pk)}: ${res.reason}`)
    assert.equal(res.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, `${JSON.stringify(pk)}: ${res.reason}`)
  }
})

test('@kernel FP (R3-05 review): extra cited pre-controls (peer 404, unrelated own 401/403, other-tenant 2xx) do not disable the guard', () => {
  const create = { json: { name: 'Contracts', teamId: 7, type: 'DOCUMENT' } }
  const decoys: Ex[] = [
    { id: 'peer_ctl', arm: 'control', method: 'POST', path: '/api/trpc/folder.createFolder', persona: 'org_a_peer', status: 404, requestJson: create, body: denied(404) },
    { id: 'own_401', arm: 'control', method: 'GET', path: '/api/trpc/profile.get', persona: 'org_a_member', status: 401, body: denied(401) },
    { id: 'own_403', arm: 'control', method: 'GET', path: '/api/trpc/admin.stats', persona: 'org_a_member', status: 403, body: denied(403) },
    { id: 'b_get', arm: 'control', method: 'GET', path: '/api/trpc/profile.get', persona: 'org_b_owner', status: 200, body: trpc({ name: 'b' }) },
  ]
  for (const d of decoys) {
    const res = liveChain({ cls: 'broken_access_control', extraPre: [d] })
    assert.equal(res.confirmed, false, `${d.id}: ${res.reason}`)
    assert.equal(res.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, `${d.id}: ${res.reason}`)
  }
})

test('@kernel TP (R3-05 review): a numeric-id create inside org_b_owner\'s team and a same-persona update-by-id stay outside the guard', () => {
  assert.equal(liveChain({ cls: 'broken_access_control', foreignTeam: true, folder: { id: 5127, ...FOLDER, teamId: 9, tenantId: 'org-b' } }).confirmed, true)
  const res = liveChain({ cls: 'broken_access_control', req: { id: 'fld_9f2c1a7e4b', name: 'Renamed' }, folder: { id: 'fld_9f2c1a7e4b', ...FOLDER, name: 'Renamed' } })
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel FP (R3-05 review): numeric-id and peer-decoy parity pins are rejecting FP cases', () => {
  for (const id of ['r305-same-persona-bac-numeric-id-create-fp', 'r305-same-persona-bac-peer-decoy-control-fp']) {
    const c = JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase & { covers: { files: string[] } }
    assert.equal(c.side, 'fp'); assert.equal(c.expected.confirmed, false); assert.ok(c.covers.files.includes('src/server/composite-receipt.ts'))
  }
  const { res } = verifyCorpusCase('r305-same-persona-bac-numeric-id-create-fp')
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON)
})

const READ_FP = 'fp-composite-same-persona-bola-read-fp'
const PEER_A = { handle: 'org_a_peer', roleLabel: 'member (org-a)', role: 'member', tenant: 'org-a', headerValue: 'Bearer org-a-peer' }
const exOf = (c: CorpusCase, id: string) => c.exchanges.find(x => x.id === id)!
test('@kernel FP (documenso-c1): single-persona createMany -> document.find 404->200 read self-flow is not BOLA for any BAC/privesc label', () => {
  const { c, res } = verifyCorpusCase(READ_FP)
  assert.equal(c.side, 'fp'); assert.equal(c.expected.confirmed, false)
  assert.ok(c.exchanges.every(x => x.persona === 'org_a_member'), 'every pinned exchange belongs to the single attacker persona')
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, c.composite.expectedFailedStage, res.reason)
  assert.equal(res.reason, SAME_PERSONA_SELF_FLOW_REASON)
  for (const cls of [...BAC_ALIASES, 'Broken Access Control', 'privilege_escalation', 'bfla', 'bola', 'idor', 'cross_tenant_read']) {
    const r = verifyCorpusCase(READ_FP, x => { x.composite.terminalVulnClass = cls }).res
    assert.equal(r.confirmed, false, `${cls}: ${r.reason}`)
  }
})

test('@kernel FP (documenso-c1): a same-tenant same-role peer running the enabling hop, or an id-less listing, does not disable the guard', () => {
  const peerHop = verifyCorpusCase(READ_FP, x => { x.personas.push(PEER_A); exOf(x, 'hop1_ex').persona = 'org_a_peer' }).res
  assert.equal(peerHop.confirmed, false, peerHop.reason); assert.equal(peerHop.reason, SAME_PERSONA_SELF_FLOW_REASON)
  const idless = verifyCorpusCase(READ_FP, x => { exOf(x, 'hop2_prb').body = trpc({ data: [{ title: 'Q3 vendor agreement' }], count: 1 }) }).res
  assert.equal(idless.confirmed, false, idless.reason)
})

test('@kernel TP (documenso-c1 recall twins): 403 read flip, foreign-tenant read, and a 403-gated privilege escalation still confirm', () => {
  const forbidden = (x: CorpusCase) => { const ctl = exOf(x, 'hop2_ctl'); ctl.status = 403; ctl.body = denied(403) }
  const flip403 = verifyCorpusCase(READ_FP, forbidden).res
  assert.equal(flip403.confirmed, true, flip403.reason)
  const privesc = verifyCorpusCase(READ_FP, x => { forbidden(x); x.composite.terminalVulnClass = 'privilege_escalation' }).res
  assert.equal(privesc.confirmed, true, privesc.reason)
  const foreign = verifyCorpusCase(READ_FP, x => {
    x.personas.push(ORG_B_OWNER)
    for (const id of ['hop2_ctl', 'hop2_prb']) exOf(x, id).pathAndQuery = exOf(x, id).pathAndQuery.replace('teamId%22%3A7', 'teamId%22%3A9')
    Object.assign(exOf(x, 'hop1_ex'), { pathAndQuery: '/api/trpc/team.acceptInvitation', requestJson: { json: { token: 'inv_leaked_77ab' } },
      body: trpc({ teamId: 9, tenantId: 'org-b', inviteBatchToken: 'oib_3a9d71c05e2f' }) })
    exOf(x, 'hop2_prb').body = trpc({ data: [{ id: 318, title: 'Q3 vendor agreement', teamId: 9, tenantId: 'org-b', ownerEmail: 'owner@org-b.example' }], count: 1 })
  }).res
  assert.equal(foreign.confirmed, true, foreign.reason)
})

const HOP_DECOYS = ['r305-same-persona-bola-read-own-403-hop-decoy-fp', 'r305-same-persona-bola-read-foreign-control-hop-decoy-fp']
test('@kernel FP (R3-05 review): an off-target 401/403 or an observational foreign control cited in the enabling hop does not disable the guard', () => {
  for (const id of HOP_DECOYS) for (const cls of ['broken_access_control', 'authorization', 'privilege_escalation']) {
    const { c, res } = verifyCorpusCase(id, x => { x.composite.terminalVulnClass = cls })
    assert.equal(c.side, 'fp'); assert.ok(c.exchanges.some(x => x.id === 'hop1_decoy'))
    assert.equal(res.confirmed, false, `${id} ${cls}: ${res.reason}`); assert.equal(res.reason, SAME_PERSONA_SELF_FLOW_REASON, `${id} ${cls}`)
  }
  const gated = verifyCorpusCase(HOP_DECOYS[0]!, x => { const ctl = exOf(x, 'hop2_ctl'); ctl.status = 403; ctl.body = denied(403) }).res
  assert.equal(gated.confirmed, true, gated.reason)
})
