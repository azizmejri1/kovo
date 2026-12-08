/**
 * RBAC role-premise provenance (control vs. variant, clean twins at 0 FP):
 *  - live verifier: a multiplexed JSON-RPC endpoint binds a host role premise ONLY by `METHOD /path#<opId>`; a bare-path
 *    premise (`POST /rpc`) never covers every method on the endpoint nor re-keys onto the probe.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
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
