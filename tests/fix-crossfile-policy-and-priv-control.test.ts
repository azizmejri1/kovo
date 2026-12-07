/**
 * BFLA / RBAC recall blockers:
 *   1. Policy extraction: plural `roles:` guard arguments and role guards that live in a 1-hop imported helper module
 *      (TS + Python), with 0-premise clean twins (no guard, unreachable helper, write payload / response bodies).
 *   2. Auto-choreography `priv_control`: reuse an earlier honest 2xx privileged exchange on the same concrete target, or
 *      retry a colliding REST create with distinct unique-field suffixes, never weakening the kernel's control rules.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { extractPolicyModel, type PolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { choreographMissingControls, type ChoreographRequest, type ChoreographResponse } from '../src/server/verify/inline/verify-auto-choreograph.ts'

// ---- 1. policy-model extraction -------------------------------------------------------------------------------

function modelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const index = {
    files: Object.entries(files).map(([rel, text]) => ({ rel, ext: rel.slice(rel.lastIndexOf('.')), text })), truncated: false, bytesRead: 0,
  }
  return extractPolicyModel({ index, env: {} })
}
const premisesFor = (m: PolicyModel, symbolHint: string) => m.rolePremises.filter(p => p.operationHint.includes(symbolHint))

const trpcRouter = (accessArgs: string): string => [
  `import { z } from 'zod'`,
  `import { router, authedProcedure } from '../trpc'`,
  `export const teamRouter = router({`,
  `  deleteTeam: authedProcedure.input(z.object({ teamId: z.string() })).mutation(async ({ ctx, input }) => {`,
  `    await checkTeamAccess({ teamId: input.teamId, userId: ctx.user.id${accessArgs} })`,
  `    return db.team.delete({ where: { id: input.teamId } })`,
  `  }),`,
  `})`,
].join('\n')

test('plural `roles:` guard argument yields a white-box role premise; no roles / write payloads / response bodies yield none', () => {
  const guarded = modelOf({ 'src/server/routers/team-router.ts': trpcRouter(`, roles: ['ADMIN', 'OWNER']`) })
  const p = premisesFor(guarded, 'deleteTeam')
  assert.equal(p.length, 1, `expected one premise, got ${JSON.stringify(guarded.rolePremises)}`)
  assert.equal(p[0]!.kind, 'whitebox_guard_premise')
  assert.deepEqual([...p[0]!.requiredRoles], ['owner', 'admin'])

  // The map must resolve to ONE repo definition whose entries are all privileged (an undefined map binds nothing).
  const teamMap = `export const TEAM_PERMISSIONS_MAP = { MANAGE_TEAM: [Role.ADMIN, Role.OWNER], VIEW_TEAM: [Role.ADMIN, Role.MEMBER] }`
  const viaMap = modelOf({
    'src/server/constants/team.ts': teamMap,
    'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['MANAGE_TEAM']`),
  })
  assert.equal(premisesFor(viaMap, 'deleteTeam').length, 1, 'permission-map lookup on a privileged key is a role restriction')
  const readMap = modelOf({
    'src/server/constants/team.ts': teamMap,
    'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['VIEW_TEAM']`),
  })
  assert.equal(readMap.rolePremises.length, 0, 'a map key admitting members is not a privileged restriction')
  const undefinedMap = modelOf({ 'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['MANAGE_TEAM']`) })
  assert.equal(undefinedMap.rolePremises.length, 0, 'an unresolved map never defaults to admin')

  assert.equal(modelOf({ 'src/server/routers/team-router.ts': trpcRouter('') }).rolePremises.length, 0, 'no guard => 0 premises')

  const payloads = [
    `export const keyRouter = router({`,
    `  rotateKey: authedProcedure.mutation(async ({ ctx }) => {`,
    `    const key = await db.apiKey.create({ data: { ownerId: ctx.user.id, roles: ['ADMIN'] } })`,
    `    return res.json({ id: key.id, roles: ['OWNER'] })`,
    `  }),`,
    `})`,
  ].join('\n')
  assert.equal(modelOf({ 'src/server/routers/key-router.ts': payloads }).rolePremises.length, 0, 'write payload / response `roles:` is not a guard (0 FP)')
})

const tsHelper = (guarded: boolean): string => [
  `import { db } from './db'`,
  `export async function loadManageableTeam(teamId: string, userId: string) {`,
  `  const member = await db.teamMember.findFirst({ where: { teamId, userId } })`,
  guarded ? `  if (!member || member.role !== 'ADMIN') throw new Error('forbidden')` : `  if (!member) throw new Error('not found')`,
  `  return member`,
  `}`,
].join('\n')
const tsHandler = (importLine: string): string => [
  importLine,
  `export const memberRouter = router({`,
  `  removeMember: authedProcedure.input(schema).mutation(async ({ ctx, input }) => {`,
  `    await loadManageableTeam(input.teamId, ctx.user.id)`,
  `    return db.teamMember.delete({ where: { id: input.memberId } })`,
  `  }),`,
  `})`,
].join('\n')

test('1-hop imported helper role guard (TypeScript) is extracted onto the calling handler; unguarded or unimported helpers are not', () => {
  const imp = `import { loadManageableTeam } from '../../lib/team-access'`
  const vuln = modelOf({ 'src/lib/team-access.ts': tsHelper(true), 'src/server/routers/member-router.ts': tsHandler(imp) })
  const p = premisesFor(vuln, 'removeMember')
  assert.equal(p.length, 1, `expected callee-guard premise, got ${JSON.stringify(vuln.rolePremises)}`)
  assert.deepEqual([...p[0]!.requiredRoles], ['admin'])
  assert.equal(p[0]!.file, 'src/server/routers/member-router.ts', 'premise binds the handler, not the helper file')
  assert.ok(vuln.rules.some(r => r.enclosingSymbol === 'removeMember' && r.role === 'admin'))

  const unguarded = modelOf({ 'src/lib/team-access.ts': tsHelper(false), 'src/server/routers/member-router.ts': tsHandler(imp) })
  assert.equal(unguarded.rolePremises.length, 0, 'helper without a role check => 0 premises')

  // Same helper name defined in a module the handler never imports: not reachable => no inherited guard.
  const unrelated = modelOf({
    'src/lib/team-access.ts': tsHelper(true),
    'src/server/routers/member-router.ts': tsHandler(`import { loadManageableTeam } from '../../lib/team-loader'`),
  })
  assert.equal(premisesFor(unrelated, 'removeMember').length, 0, 'unimported helper never resolves')

  // Ambiguous: two imported modules both define the name => skip (0-FP direction).
  const ambiguous = modelOf({
    'src/lib/team-access.ts': tsHelper(true), 'src/lib/team-access-v2/index.ts': tsHelper(true),
    'src/server/routers/member-router.ts': tsHandler(`${imp}\nimport * as v2 from '../../lib/team-access-v2'`),
  })
  assert.equal(premisesFor(ambiguous, 'removeMember').length, 0, 'ambiguous helper definitions never resolve')
})

test('1-hop imported helper role guard (Python) is extracted onto the calling view', () => {
  const helper = (guarded: boolean): string => [
    'from app.models import Membership',
    '',
    'def load_manageable_team(user, team_id):',
    '    membership = Membership.objects.get(user=user, team_id=team_id)',
    guarded ? "    if membership.role != 'admin':" : '    if membership is None:',
    '        raise PermissionDenied()',
    '    return membership.team',
  ].join('\n')
  const view = [
    'from app.services.authz import load_manageable_team',
    '',
    'def delete_team(request, team_id):',
    '    team = load_manageable_team(request.user, team_id)',
    '    team.delete()',
    '    return JsonResponse({})',
  ].join('\n')
  const vuln = modelOf({ 'app/services/authz.py': helper(true), 'app/views/teams.py': view })
  const p = premisesFor(vuln, 'delete_team')
  assert.equal(p.length, 1, `expected python callee-guard premise, got ${JSON.stringify(vuln.rolePremises)}`)
  assert.deepEqual([...p[0]!.requiredRoles], ['admin'])
  assert.equal(modelOf({ 'app/services/authz.py': helper(false), 'app/views/teams.py': view }).rolePremises.length, 0)
})

// ---- 2. priv_control choreography -----------------------------------------------------------------------------

const ORIGIN = 'https://app.test'
const personas = new Map<string, ResolvedPersona>([
  ['org_a_owner', { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner' } as unknown as ResolvedPersona],
  ['org_a_member', { handle: 'org_a_member', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
  ['org_a_member2', { handle: 'org_a_member2', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
  ['org_b_owner', { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
])
const JSON_HDR = { 'content-type': 'application/json' }
const roleOfHandle: Readonly<Record<string, 'owner' | 'member'>> = { org_a_owner: 'owner', org_a_member: 'member', org_a_member2: 'member', org_b_owner: 'owner' }

function record(log: HostFactLog, id: string, actor: string, path: string, body: unknown, status: number, method = 'POST'): void {
  log.recordExchange({
    exchangeId: id, origin: ORIGIN, method, pathAndQuery: path, status, requestHeaders: JSON_HDR, rawRequestBody: body === null ? null : JSON.stringify(body),
    responseHeaders: JSON_HDR, rawResponseBody: JSON.stringify(status < 300 ? { ok: true, id: `${id}_obj` } : { error: 'conflict' }),
    actor, actorTenant: actor.startsWith('org_a') ? 'org-a' : 'org-b', actorRole: roleOfHandle[actor]!, arm: actor === 'org_a_member' ? 'probe' : 'setup',
  })
}
function recorder(respond: (persona: string, req: ChoreographRequest) => number): {
  sent: Array<{ persona: string; req: ChoreographRequest }>; send: (persona: string, req: ChoreographRequest) => Promise<ChoreographResponse>
} {
  const sent: Array<{ persona: string; req: ChoreographRequest }> = []
  let n = 0
  return {
    sent,
    send: async (persona, req) => {
      sent.push({ persona, req })
      const status = respond(persona, req)
      return { exchangeId: `ch_${++n}`, status, json: status < 300 ? { ok: true } : { error: 'denied' } }
    },
  }
}
const MEMBERS = '/api/orgs/org-a/members'

test('priv_control reuses an earlier 2xx same-tenant privileged exchange on the same concrete target (no failing replay)', async () => {
  const log = new HostFactLog()
  record(log, 'ex_owner_create', 'org_a_owner', MEMBERS, { email: 'first.invitee@org-a.test' }, 201)
  record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'second.invitee@org-a.test' }, 201)
  const r = recorder(p => (p === 'anon' ? 401 : 201))
  const res = await choreographMissingControls({
    slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog: log, personas, terminalExchangeId: 'ex_probe', sendAsPersona: r.send,
  })
  assert.equal(res.choreographed, true)
  assert.equal(res.ownerExchangeId, 'ex_owner_create', 'cites the honest earlier privileged control')
  assert.equal(res.terminalExchangeId, 'ex_probe', 'keeps the original probe (priv.seq < probe.seq)')
  assert.ok(res.steps.some(s => s.startsWith('priv_control_reused:org_a_owner:POST:201')))
  assert.deepEqual(r.sent.map(s => s.persona), ['anon'], 'no non-idempotent mutation is replayed')
  assert.ok(res.controlExchangeId)
})

test('priv_control reuse is 0-FP: never later, failed, cross-tenant, same-rank, or different-body (multiplexed) exchanges', async () => {
  const cases: Array<{ name: string; build: (log: HostFactLog) => void; terminal: string }> = [
    { name: 'privileged exchange AFTER the probe', terminal: 'ex_probe', build: log => {
      record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'b@org-a.test' }, 201)
      record(log, 'ex_owner_late', 'org_a_owner', MEMBERS, { email: 'a@org-a.test' }, 201)
    } },
    { name: 'failed privileged exchange', terminal: 'ex_probe', build: log => {
      record(log, 'ex_owner_409', 'org_a_owner', MEMBERS, { email: 'a@org-a.test' }, 409)
      record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'b@org-a.test' }, 201)
    } },
    { name: 'cross-tenant owner', terminal: 'ex_probe', build: log => {
      record(log, 'ex_other_owner', 'org_b_owner', MEMBERS, { email: 'a@org-a.test' }, 201)
      record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'b@org-a.test' }, 201)
    } },
    { name: 'same-rank peer', terminal: 'ex_probe', build: log => {
      record(log, 'ex_peer_member', 'org_a_member2', MEMBERS, { email: 'a@org-a.test' }, 201)
      record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'b@org-a.test' }, 201)
    } },
    { name: 'different concrete path', terminal: 'ex_probe', build: log => {
      record(log, 'ex_owner_other_path', 'org_a_owner', '/api/orgs/org-a/invites', { email: 'a@org-a.test' }, 201)
      record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'b@org-a.test' }, 201)
    } },
    { name: 'tRPC with a different body', terminal: 'ex_probe', build: log => {
      record(log, 'ex_owner_trpc', 'org_a_owner', '/api/trpc/team.member.createMany', { json: { emails: ['a@org-a.test'] } }, 200)
      record(log, 'ex_probe', 'org_a_member', '/api/trpc/team.member.createMany', { json: { emails: ['b@org-a.test'] } }, 200)
    } },
  ]
  for (const c of cases) {
    const log = new HostFactLog()
    c.build(log)
    const r = recorder(p => (p === 'anon' ? 401 : 409))
    const res = await choreographMissingControls({
      slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog: log, personas, terminalExchangeId: c.terminal, sendAsPersona: r.send,
    })
    assert.ok(!res.steps.some(s => s.startsWith('priv_control_reused')), `${c.name}: must not be reused`)
    assert.equal(res.ownerExchangeId, undefined, `${c.name}: no privileged control bound`)
  }
})

test('priv_control on a colliding REST create retries with distinct unique-field suffixes for both legs', async () => {
  const log = new HostFactLog()
  record(log, 'ex_probe', 'org_a_member', MEMBERS, { email: 'dup.invitee@org-a.test', name: 'Dup Invitee', role: 'member' }, 201)
  const taken = new Set<string>(['dup.invitee@org-a.test'])
  const r = recorder((persona, req) => {
    if (persona === 'anon') return 401
    const email = (JSON.parse(req.body ?? '{}') as { email?: string }).email ?? ''
    if (taken.has(email)) return 409
    taken.add(email)
    return 201
  })
  const res = await choreographMissingControls({
    slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog: log, personas, terminalExchangeId: 'ex_probe', sendAsPersona: r.send,
  })
  assert.ok(res.steps.some(s => s === 'priv_control:org_a_owner:POST:409'), 'verbatim replay collides first')
  assert.ok(res.steps.some(s => s === 'priv_control_perturbed:org_a_owner:POST:201'))
  assert.ok(res.steps.some(s => s === 'probe_replay:org_a_member:POST:201'))
  const priv = r.sent.find(s => s.persona === 'org_a_owner' && s.req.body?.includes('-kcp'))
  const probe = r.sent.find(s => s.persona === 'org_a_member')
  assert.ok(priv && probe)
  const privBody = JSON.parse(priv.req.body!) as Record<string, string>, probeBody = JSON.parse(probe.req.body!) as Record<string, string>
  assert.match(privBody.email!, /^dup\.invitee-kcp[0-9a-f]{8}@org-a\.test$/)
  assert.match(probeBody.email!, /^dup\.invitee-kca[0-9a-f]{8}@org-a\.test$/)
  assert.notEqual(privBody.email, probeBody.email)
  assert.equal(privBody.role, 'member', 'non-unique fields are untouched')
  assert.equal(priv.req.path, MEMBERS)
  assert.equal(probe.req.path, MEMBERS, 'same concrete REST target (op + path + query)')
  assert.ok(res.ownerExchangeId && res.terminalExchangeId && res.ownerExchangeId !== res.terminalExchangeId)
})

test('priv_control never perturbs multiplexed (tRPC) bodies: the kernel binds those controls by identical body', async () => {
  const log = new HostFactLog()
  record(log, 'ex_probe', 'org_a_member', '/api/trpc/team.member.createMany', { json: { emails: ['dup@org-a.test'] } }, 200)
  const r = recorder(p => (p === 'anon' ? 401 : 409))
  const res = await choreographMissingControls({
    slot: 'privileged_control', oracleId: 'intra_tenant_rbac_bfla', factLog: log, personas, terminalExchangeId: 'ex_probe', sendAsPersona: r.send,
  })
  assert.ok(!res.steps.some(s => s.startsWith('priv_control_perturbed')))
  assert.equal(res.ownerExchangeId, undefined)
})
