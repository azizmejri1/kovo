/**
 * RBAC role-premise provenance (control vs. variant, clean twins at 0 FP):
 *  - live verifier: a multiplexed JSON-RPC endpoint binds a host role premise ONLY by `METHOD /path#<opId>`; a bare-path
 *    premise (`POST /rpc`) never covers every method on the endpoint nor re-keys onto the probe;
 *  - matrix sweep: a role-defining premise is host-verified only from evidence (white-box lead / host premise role on the
 *    same operation, or an observed self-role binding); a member-editable `contact.role` / `deviceToken` field never is.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import { resolveHostRolePremiseForAutorize } from '../src/server/engine/autorize-confirm-helpers.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { rankOfRole } from '../src/server/engine/principal-topology.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import type { IntraTenantRbacInput, IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { evaluateLiveTenancyOrRbac } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'https://app.example.test'
const MARK = 'kovo_rb_Q7m2Xc9Lp4Rt8Vw1Zy6Nb3'
const JSON_HDRS = { accept: 'application/json', 'content-type': 'application/json' }

// ---------------------------------------------------------------------------------------------------------------
// Live verifier: multiplexed JSON-RPC premise binding
// ---------------------------------------------------------------------------------------------------------------

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: 'owner' | 'member'): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `${handle} (org-a ${privilege})`,
    tenantRef: 'org-a',
    privilege,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}-placeholder`,
    canaryMarkers: privilege === 'member' ? [MARK] : [],
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'owner')],
    ['org_a_member', mk('org_a_member', 'member')],
  ])
}

type Rec = Partial<RecordedRequestExchange> &
  Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status'>
const rec = (r: Rec): RecordedRequestExchange => ({
  origin: ORIGIN,
  timestampMs: 1_700_000_000_000,
  requestHeaders: JSON_HDRS,
  responseHeaders: { 'content-type': 'application/json' },
  ...r,
})
const rpcBody = (method: string, note: string) => ({
  jsonrpc: '2.0',
  method,
  params: { noteId: 'n_81f2', note },
  id: 1,
})
const rpcCall = (
  id: string,
  persona: string | undefined,
  method: string,
  note: string,
  status: number,
) =>
  rec({
    exchangeId: id,
    method: 'POST',
    pathAndQuery: '/rpc',
    status,
    ...(persona ? { persona } : {}),
    requestJson: rpcBody(method, note),
    requestBody: JSON.stringify(rpcBody(method, note)),
    responseJson:
      status < 300 ? { jsonrpc: '2.0', result: { ok: true }, id: 1 } : { error: 'unauthorized' },
  })
/** Owner write -> owner read -> member marked write -> owner readback -> anon denied, all on `POST /rpc` method `rpcMethod`. */
function rpcTranscript(rpcMethod: string): RecordedRequestExchange[] {
  const read = (id: string, note: string) =>
    rec({
      exchangeId: id,
      method: 'GET',
      pathAndQuery: '/api/notes/n_81f2',
      persona: 'org_a_owner',
      status: 200,
      responseJson: { id: 'n_81f2', note },
    })
  return [
    rpcCall('priv', 'org_a_owner', rpcMethod, 'owner-set', 200),
    read('before', 'owner-set'),
    rpcCall('probe', 'org_a_member', rpcMethod, MARK, 200),
    read('after', MARK),
    rpcCall('anon', undefined, rpcMethod, 'anon-probe', 401),
  ]
}
const guard = (operationKey: string, requiredRole = 'owner'): IntraTenantRolePremise => ({
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey,
  file: 'src/server/rpc/notes.ts',
  line: 12,
  symbol: 'updateNote',
  guardPattern: `requireRole("${requiredRole}")`,
  requiredRole,
  scope: 'target',
})
function runRpcRbac(recorded: RecordedRequestExchange[], premises: IntraTenantRolePremise[]) {
  let kernelIn: IntraTenantRbacInput | null = null
  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    recordedExchanges: recorded,
    personas: personas(),
    terminalExchangeId: 'probe',
    controlExchangeId: 'anon',
    hostRolePremises: premises,
    onRbacKernel: i => {
      kernelIn = i
    },
  })
  return { out, premise: (kernelIn as IntraTenantRbacInput | null)?.premise ?? null }
}
const rpcOpKey = (method: string): string =>
  decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: '/rpc',
    headers: JSON_HDRS,
    body: rpcBody(method, ''),
  }).operationKey

test('JSON-RPC: a bare-path admin premise never binds a member-readable getProfile probe (0 FP)', () => {
  const recorded = rpcTranscript('getProfile')
  for (const key of ['POST /rpc', 'ANY /rpc', 'POST /rpc#jsonrpc:updateNote']) {
    const { out, premise } = runRpcRbac(recorded, [guard(key, 'admin')])
    assert.equal(premise, null, `${key} must not bind POST /rpc#jsonrpc:getProfile`)
    assert.equal(out.confirmed, false, key)
  }
})

test('JSON-RPC: only a `METHOD /path#<opId>` premise binds the same method (vulnerable control)', () => {
  const recorded = rpcTranscript('updateNote')
  for (const key of ['POST /rpc#jsonrpc:updateNote', 'ANY /rpc#jsonrpc:updateNote']) {
    assert.equal(
      runRpcRbac(recorded, [guard(key)]).premise?.operationKey,
      rpcOpKey('updateNote'),
      key,
    )
  }
  // The bare path never re-keys onto the probe's full operation key, even next to an unrelated opId premise.
  for (const premises of [
    [guard('POST /rpc')],
    [guard('POST /rpc'), guard('POST /rpc#jsonrpc:deleteNote')],
  ]) {
    assert.equal(
      runRpcRbac(recorded, premises).premise,
      null,
      premises.map(p => p.operationKey).join(' + '),
    )
  }
})

// ---------------------------------------------------------------------------------------------------------------
// Autorize confirmer: role-defining premise provenance via `resolveVerifiedRolePremise` (0 FP on unpremised writes)
// ---------------------------------------------------------------------------------------------------------------

test('resolveHostRolePremiseForAutorize: only a host-verified premise strictly above actor rank resolves', () => {
  const hostPremise = guard('PATCH /api/contacts/:id', 'owner')
  const matchDec = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'PATCH',
    path: '/api/contacts/1041',
    headers: JSON_HDRS,
  })
  const diffMethodDec = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'DELETE',
    path: '/api/contacts/1041',
    headers: JSON_HDRS,
  })
  const unpremisedDec = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'PATCH',
    path: '/api/me',
    headers: JSON_HDRS,
  })
  const memberRank = rankOfRole('member')
  const ownerRank = rankOfRole('owner')
  assert.equal(
    resolveHostRolePremiseForAutorize([hostPremise], matchDec, memberRank, true)?.requiredRole,
    'owner',
  )
  assert.equal(
    resolveHostRolePremiseForAutorize([hostPremise], diffMethodDec, memberRank, true),
    null,
    'different method',
  )
  assert.equal(
    resolveHostRolePremiseForAutorize([hostPremise], unpremisedDec, memberRank, true),
    null,
    'no premise at all',
  )
  assert.equal(
    resolveHostRolePremiseForAutorize(
      [{ ...hostPremise, hostVerified: false }],
      matchDec,
      memberRank,
      true,
    ),
    null,
    'unverified premise fails closed',
  )
  assert.equal(
    resolveHostRolePremiseForAutorize([hostPremise], matchDec, ownerRank, true),
    null,
    'actor at or above requiredRole cannot trigger BFLA premise',
  )
})

// End-to-end through Plane-1 Autorize replay + untouched-kernel confirmation, in-memory app.
const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'active',
    multiTenant: false,
  },
]

/** Member-editable profile (`deviceToken`) and shared contact (`role` = job title); owner-guarded membership endpoint. */
function inMemoryApp(membershipVulnerable: boolean): AutorizeReplayTransport {
  const users = new Map(
    PRINCIPALS.filter(p => p.id !== 'anon').map(p => [
      p.id,
      { role: p.role, deviceToken: `dtk_${p.id}` },
    ]),
  )
  const contact = { id: 'c_1', role: 'Account Executive' }
  const membership = { id: 'mem_org_a', role: 'member', label: 'baseline' }
  let seq = 0
  return async req => {
    const user = req.persona ? users.get(req.persona) : undefined
    const reply = (status: number, json: unknown) => ({
      status,
      hostExchangeId: `ex_rbac_fp_${++seq}`,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(json),
    })
    if (!user) return reply(401, { error: 'unauthenticated' })
    let body: Record<string, unknown> = {}
    try {
      body = req.body ? (JSON.parse(req.body) as Record<string, unknown>) : {}
    } catch {
      return reply(400, { error: 'bad_json' })
    }
    const path = req.pathAndQuery.split('?')[0]
    const profile = () => ({ id: req.persona, role: user.role, deviceToken: user.deviceToken })
    if (path === '/api/me' && req.method === 'GET') return reply(200, profile())
    if (path === '/api/me' && req.method === 'PATCH') {
      if (typeof body.deviceToken === 'string') user.deviceToken = body.deviceToken
      return reply(200, profile())
    }
    if (path === '/api/org/membership' && req.method === 'GET') return reply(200, membership)
    if (path === '/api/org/membership' && req.method === 'PATCH') {
      if (!membershipVulnerable && user.role !== 'owner')
        return reply(403, { error: 'owner_required' })
      if (typeof body.label === 'string') membership.label = body.label
      return reply(200, membership)
    }
    if (path === '/api/contacts/c_1' && req.method === 'GET') return reply(200, { contact })
    if (path === '/api/contacts/c_1' && req.method === 'PATCH') {
      const nested = (body.contact ?? body) as Record<string, unknown>
      if (typeof nested.role === 'string') contact.role = nested.role
      return reply(200, { contact })
    }
    return reply(404, { error: 'not_found' })
  }
}

async function runAutorizeRbacFlow(
  membershipVulnerable: boolean,
  hostRolePremises: readonly IntraTenantRolePremise[],
  runId: string,
) {
  const transport = inMemoryApp(membershipVulnerable)
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const capture = async (method: string, path: string, body?: string) => {
    const res = await transport({
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      headers: JSON_HDRS,
      ...(body !== undefined ? { body } : {}),
      persona: 'org_a_owner',
    })
    assert.ok(res)
    const f = vault.record({
      origin: ORIGIN,
      method,
      path,
      requestHeaders: JSON_HDRS,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: 'org_a_owner',
      hostExchangeId: res.hostExchangeId,
    })
    if (f) ledger.ingestCapturedFrame(f)
  }
  await capture('PATCH', '/api/me', JSON.stringify({ deviceToken: 'dtk_base' }))
  await capture('GET', '/api/me')
  await capture(
    'PATCH',
    '/api/contacts/c_1',
    JSON.stringify({ contact: { role: 'Account Executive' } }),
  )
  await capture('GET', '/api/contacts/c_1')
  await capture('PATCH', '/api/org/membership', JSON.stringify({ label: 'owner-init' }))
  await capture('GET', '/api/org/membership')

  const personaMap = new Map<string, ResolvedPersona>(
    PRINCIPALS.filter(p => p.id !== 'anon').map(p => [
      p.id,
      {
        id: p.id,
        handle: p.id,
        tenantRef: p.tenantId,
        originAllowlist: [ORIGIN],
      } as unknown as ResolvedPersona,
    ]),
  )
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: ledger,
    principals: PRINCIPALS,
    personas: personaMap,
    allowedOrigins: [ORIGIN],
    transport,
  })
  const factory = getRunCanaryRegistry(runId).createFactory({
    ledger,
    allowedOrigins: [ORIGIN],
    transport: async () => ({ status: 0, exchangeId: '', headers: {}, bodyText: '' }),
  })
  return confirmAutorizeAnomalies({
    anomalies: replay.anomalies.filter(a => a.kind === 'ANOMALY_INTRA_TENANT_RBAC'),
    vault,
    principals: PRINCIPALS,
    transport,
    entityFactory: factory,
    hostRolePremises,
    canaryRunId: runId,
  })
}

test('autorize confirm: member-editable contact.role / deviceToken without a host role premise never confirm as owner-only BFLA (0 FP)', async () => {
  const conf = await runAutorizeRbacFlow(false, [], 'run-rbac-fp-unpremised')
  assert.deepEqual(
    conf.confirmed.map(c => `${c.method} ${c.path}`),
    [],
    `rejected=${conf.rejectedReasons.join(',')}`,
  )
})

test('autorize confirm: host-verified role premise confirms on vulnerable twin; clean twin produces 0 FP', async () => {
  const premise = guard('PATCH /api/org/membership', 'owner')
  const vuln = await runAutorizeRbacFlow(true, [premise], 'run-rbac-fp-vuln')
  assert.ok(
    vuln.confirmed.some(
      c => c.path === '/api/org/membership' && c.oracleId === 'intra_tenant_rbac_bfla',
    ),
    `rejected=${vuln.rejectedReasons.join(',')}`,
  )
  const clean = await runAutorizeRbacFlow(false, [premise], 'run-rbac-fp-clean')
  assert.equal(clean.confirmed.length, 0)
})
