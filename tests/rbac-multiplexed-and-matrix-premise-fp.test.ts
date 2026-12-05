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
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { confirmMatrixSweepAnomalies } from '../src/server/engine/matrix-sweep-confirm.ts'
import {
  buildRbacRolePremise,
  rbacRoleEvidence,
  type RbacConfirmTarget,
} from '../src/server/engine/matrix-sweep-confirm-helpers.ts'
import type {
  MatrixSweepAnomaly,
  MatrixSweepHttpRequest,
  MatrixSweepHttpResponse,
} from '../src/server/engine/matrix-sweep.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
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
// Matrix sweep: role-defining premise provenance
// ---------------------------------------------------------------------------------------------------------------

const target = (over: Partial<RbacConfirmTarget>): RbacConfirmTarget => ({
  origin: ORIGIN,
  method: 'PATCH',
  path: '/api/me',
  headers: JSON_HDRS,
  baseBody: {},
  targetField: 'role',
  requiredRole: null,
  vulnClass: 'mass_assignment',
  ...over,
})
const PROBE_OP = { operationKey: 'PATCH /api/me', opId: 'PATCH /api/me' }
const seenAs = (before: unknown, escalated: string | null = null) => ({
  escalated,
  before,
  actor: 'member',
  priv: 'owner',
})

test('buildRbacRolePremise: contact.role / deviceToken without an evidenced role never self-attests', () => {
  const contactRole = target({ path: '/api/contacts/c_1', wrapKey: 'contact' })
  for (const [t, before] of [
    [contactRole, 'Account Executive'],
    [contactRole, undefined],
    [target({ targetField: 'deviceToken' }), 'dtk_7f2a'],
    [target({ targetField: 'paymentMethodId' }), 'pm_51c0'],
  ] as const) {
    const premise = buildRbacRolePremise(t, PROBE_OP, seenAs(before, 'owner'))
    assert.equal(premise.hostVerified, false, `${t.targetField}=${String(before)}`)
  }
  // A token-named field never borrows an English-substring effect kind without evidence.
  assert.equal(
    buildRbacRolePremise(target({ targetField: 'deviceToken' }), PROBE_OP, seenAs('dtk'))
      .hostVerified,
    false,
  )
})

test('buildRbacRolePremise: evidenced role or observed self-role binding host-verifies (vulnerable controls)', () => {
  const evidenced = buildRbacRolePremise(
    target({ requiredRole: 'owner' }),
    PROBE_OP,
    seenAs('Account Executive'),
  )
  assert.equal(evidenced.hostVerified, true)
  assert.equal(evidenced.requiredRole, 'owner')
  const selfEscalated = buildRbacRolePremise(target({}), PROBE_OP, seenAs('member', 'admin'))
  assert.deepEqual([selfEscalated.hostVerified, selfEscalated.requiredRole], [true, 'admin'])
  const selfMarker = buildRbacRolePremise(target({}), PROBE_OP, seenAs('Member'))
  assert.deepEqual([selfMarker.hostVerified, selfMarker.requiredRole], [true, 'owner'])
  // An observed control actor that is not above the actor evidences nothing.
  const flat = buildRbacRolePremise(target({}), PROBE_OP, { ...seenAs('member'), priv: 'member' })
  assert.equal(flat.hostVerified, false)
})

const lead = (over: Partial<MissingRoleGuardLead>): MissingRoleGuardLead => ({
  id: 'lead_contacts',
  language: 'typescript',
  resource: 'contact',
  file: 'src/contacts.ts',
  line: 20,
  enclosingSymbol: 'updateContact',
  operationHint: 'PATCH /api/contacts/:id',
  requiredRoles: ['owner'],
  guardedSiblings: ['deleteContact'],
  confidence: 'high',
  reason: 'privileged_sibling_divergence',
  routeHint: 'PATCH /api/contacts/:id',
  rolePremise: {
    kind: 'sibling_handler_premise',
    resource: 'contact',
    operationHint: 'PATCH /api/contacts/:id',
    requiredRoles: ['owner'],
    file: 'src/contacts.ts',
    line: 20,
    evidenceSummary: 'deleteContact enforces owner',
  },
  ...over,
})

test('rbacRoleEvidence: only a same-operation lead role or host premise evidences a required role', () => {
  const roleOf = rbacRoleEvidence([lead({})], [])
  assert.equal(roleOf('PATCH', '/api/contacts/c_1'), 'owner')
  assert.equal(roleOf('PATCH', '/api/contacts/:contactId'), 'owner')
  assert.equal(roleOf('DELETE', '/api/contacts/c_1'), null, 'different method')
  assert.equal(roleOf('PATCH', '/api/contacts/c_1/notes'), null, 'different path')
  assert.equal(roleOf('PATCH', '/api/me'), null, 'no lead / premise at all')
  assert.equal(
    rbacRoleEvidence([lead({ requiredRoles: [] })], [])('PATCH', '/api/contacts/c_1'),
    null,
    'roleless lead',
  )
  const hostPremise = guard('PATCH /api/me', 'admin')
  assert.equal(
    rbacRoleEvidence([], [hostPremise])('PATCH', '/api/me', undefined, 'PATCH /api/me'),
    'admin',
  )
  assert.equal(
    rbacRoleEvidence([], [{ ...hostPremise, hostVerified: false }])(
      'PATCH',
      '/api/me',
      undefined,
      'PATCH /api/me',
    ),
    null,
  )
})

// End-to-end through the deterministic matrix-sweep confirmation, in-memory app.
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
const ROUTES: GridRoute[] = [
  ['GET', '/api/me'],
  ['PATCH', '/api/me'],
  ['PATCH', '/api/me/membership'],
  ['GET', '/api/contacts/:id'],
  ['PATCH', '/api/contacts/:id'],
].map(([method, pathTemplate]) => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method: method!,
  pathTemplate: pathTemplate!,
  authSchemes: ['bearer'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
}))

/** Member-editable profile (`deviceToken`) and shared contact (`role` = job title); membership role escalation when vulnerable. */
function inMemoryApp(membershipEscalation: boolean) {
  const users = new Map(
    PRINCIPALS.filter(p => p.id !== 'anon').map(p => [
      p.id,
      { role: p.role, deviceToken: `dtk_${p.id}` },
    ]),
  )
  const contact = { id: 'c_1', role: 'Account Executive' }
  let seq = 0
  return async (req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse> => {
    const user = req.principalId ? users.get(req.principalId) : undefined
    const reply = (status: number, json: unknown): MatrixSweepHttpResponse => ({
      status,
      exchangeId: `ex_rbac_fp_${++seq}`,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify(json),
    })
    if (!user) return reply(401, { error: 'unauthenticated' })
    let body: Record<string, unknown> = {}
    try {
      body = req.body ? (JSON.parse(req.body) as Record<string, unknown>) : {}
    } catch {
      return reply(400, { error: 'bad_json' })
    }
    const path = req.path.split('?')[0]
    const profile = () => ({ id: req.principalId, role: user.role, deviceToken: user.deviceToken })
    if (path === '/api/me' && req.method === 'GET') return reply(200, profile())
    if (path === '/api/me' && req.method === 'PATCH') {
      if (typeof body.deviceToken === 'string') user.deviceToken = body.deviceToken
      return reply(200, profile())
    }
    if (path === '/api/me/membership' && req.method === 'PATCH') {
      if (membershipEscalation && typeof body.role === 'string') user.role = body.role
      return reply(200, { id: `mem_${req.principalId}`, role: user.role })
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

function massAnomaly(
  id: string,
  path: string,
  field: string,
  value: string,
  wrapKey?: string,
): MatrixSweepAnomaly {
  const body = wrapKey ? { [wrapKey]: { [field]: value } } : { [field]: value }
  const pathTemplate = path.replace(/c_1$/, ':id')
  return {
    origin: ORIGIN,
    method: 'PATCH',
    path,
    headers: JSON_HDRS,
    body: JSON.stringify(body),
    sentMassValues: { [field]: value },
    variantRes: { status: 200, exchangeId: `ex_${id}_v` },
    anonRes: { status: 401, exchangeId: `ex_${id}_a` },
    lead: {
      id: `lead_${id}`,
      operationKey: `PATCH ${pathTemplate}`,
      origin: ORIGIN,
      method: 'PATCH',
      pathTemplate,
      vulnClass: 'mass_assignment',
      targetOracle: 'authz',
      missingCheck: field,
      requiredPersonas: ['org_a_member'],
      evidenceStrength: 0.9,
      specialistId: 'matrix_sweep',
      summary: field,
    },
    slot: {
      slotId: `slot_${id}`,
      kind: 'permissive_mass_assignment',
      oracleId: 'intra_tenant_rbac_bfla',
      mode: 'bfla',
      attackerPersona: 'org_a_member',
      victimPersona: null,
      attackerTenant: 'org-a',
      victimTenant: 'org-a',
      request: {
        transport: 'rest',
        method: 'PATCH',
        path,
        pathTemplate,
        operationKey: `PATCH ${pathTemplate}`,
      },
      canaryRole: 'none',
      requiresExplicitPremise: true,
      requiredRole: 'owner', // upstream default for permissive-schema slots: NOT evidence
      massAssignmentFields: [field],
      reason: `permissive mass assignment on ${field} requires an explicit role premise`,
    },
  }
}

async function confirmOn(membershipEscalation: boolean, anomalies: MatrixSweepAnomaly[]) {
  return confirmMatrixSweepAnomalies({
    transport: inMemoryApp(membershipEscalation),
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    routes: ROUTES,
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    anomalies,
  })
}

test('matrix sweep: member-editable contact.role / deviceToken never confirm as owner-only BFLA (0 FP)', async () => {
  const conf = await confirmOn(false, [
    massAnomaly('device', '/api/me', 'deviceToken', 'dtk_new'),
    massAnomaly('contact', '/api/contacts/c_1', 'role', 'owner', 'contact'),
  ])
  assert.deepEqual(
    conf.confirmed.map(c => `${c.method} ${c.path}`),
    [],
    `rejected=${conf.rejectedReasons.join(',')}`,
  )
})

test('matrix sweep: an observed self-role escalation still confirms without a lead (vulnerable control); clean twin 0 FP', async () => {
  const membership = () => [massAnomaly('membership', '/api/me/membership', 'role', 'owner')]
  const vuln = await confirmOn(true, membership())
  assert.ok(
    vuln.confirmed.some(c => c.path === '/api/me/membership'),
    `rejected=${vuln.rejectedReasons.join(',')}`,
  )
  const clean = await confirmOn(false, membership())
  assert.equal(clean.confirmed.length, 0)
})
