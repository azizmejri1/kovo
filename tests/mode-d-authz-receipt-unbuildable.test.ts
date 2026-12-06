/**
 * Mode-D AuthZ scripts on POST-based protocols (GraphQL `POST /gql`, RPC): the single-hop ProofReceipt only models
 * GET/HEAD access probes, so the live verdict is `{ reason: 'receipt_unbuildable', rejectedBy: 'boundary' }`. Those
 * rejections are re-adjudicated from the host-signed script transcript through the untouched confirmation kernels
 * (`intra_tenant_rbac_bfla`, `tenancy_canary`) with every kernel veto intact (control vs. variant, clean twins at 0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  adjudicateScriptProofTranscript,
  scriptProofAdjudicationTrigger,
  scriptWitnessFallback,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'

const ORIGIN = 'http://127.0.0.1:4110'
const GQL = '/gql'
const CANARY = 'kovo_tc_7c1e9a4b2d6f8e30a1b5c9d24f0e6a83'

const persona = (
  handle: string,
  tenantRef: string,
  privilege: 'owner' | 'member',
): ResolvedPersona => ({
  id: `p_${handle}`,
  handle,
  roleLabel: `${handle} (${tenantRef} ${privilege})`,
  tenantRef,
  privilege,
  originAllowlist: [ORIGIN],
  authKind: 'bearer',
  headerName: 'Authorization',
  secret: `tok-${handle}-placeholder`,
  canaryMarkers: [],
})
const PERSONAS = new Map<string, ResolvedPersona>([
  ['org_a_admin', persona('org_a_admin', 'org-a', 'owner')],
  ['org_a_member', persona('org_a_member', 'org-a', 'member')],
  ['org_b_owner', persona('org_b_owner', 'org-b', 'owner')],
])

const ADMIN_QUERY = JSON.stringify({ query: 'query { auditLog { id actorEmail action } }' })
const ROTATED = JSON.stringify({
  data: { auditLog: [{ id: 'a1', actorEmail: 'teammate@corp.test', action: 'member.invite' }] },
})
const FORBIDDEN = JSON.stringify({
  errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
  data: null,
})
const opKeyOf = (origin: string, body: string): string =>
  decodeProtocolRequest({
    origin,
    method: 'POST',
    path: GQL,
    headers: { 'content-type': 'application/json' },
    body,
  }).operationKey ?? ''

const schemaPremise = (origin: string): IntraTenantRolePremise => ({
  kind: 'schema_role_annotation',
  hostVerified: true,
  operationKey: opKeyOf(origin, ADMIN_QUERY),
  requiredRole: 'owner',
  schemaRef: 'schema.graphql',
  operationRef: opKeyOf(origin, ADMIN_QUERY),
  annotation: '@requiresRole(role: "owner")',
})

type Ex = Pick<
  HostExchangeFactInput,
  'exchangeId' | 'actor' | 'status' | 'rawRequestBody' | 'rawResponseBody'
> & {
  readonly sessionRole?: string
}
function logOf(exchanges: readonly Ex[], origin = ORIGIN): HostFactLog {
  const log = new HostFactLog()
  exchanges.forEach((e, i) => {
    log.recordExchange({
      origin,
      method: 'POST',
      pathAndQuery: GQL,
      seq: i + 1,
      requestHeaders: {
        'content-type': 'application/json',
        ...(e.actor ? { authorization: `Bearer tok-${e.actor}-placeholder` } : {}),
      },
      responseHeaders: { 'content-type': 'application/json' },
      actorTenant: e.actor ? (PERSONAS.get(e.actor)?.tenantRef ?? null) : null,
      ...e,
    } as HostExchangeFactInput)
  })
  return log
}

/** Admin control -> 2x member probe rounds -> anon denied control on the same owner-only GraphQL query. */
const rbacFlow = (probeBody: string): Ex[] => [
  {
    exchangeId: 'ex_control',
    actor: 'org_a_admin',
    status: 200,
    rawRequestBody: ADMIN_QUERY,
    rawResponseBody: ROTATED,
    sessionRole: 'control',
  },
  {
    exchangeId: 'ex_probe_1',
    actor: 'org_a_member',
    status: 200,
    rawRequestBody: ADMIN_QUERY,
    rawResponseBody: probeBody,
    sessionRole: 'probe',
  },
  {
    exchangeId: 'ex_probe_2',
    actor: 'org_a_member',
    status: 200,
    rawRequestBody: ADMIN_QUERY,
    rawResponseBody: probeBody,
    sessionRole: 'probe',
  },
  {
    exchangeId: 'ex_anon',
    actor: null,
    status: 401,
    rawRequestBody: ADMIN_QUERY,
    rawResponseBody: FORBIDDEN,
    sessionRole: 'control',
  },
]

const THING_ID = 'thing_4f2a91c7e3'
const SEED = JSON.stringify({
  query: 'mutation($t:String!){createThing(title:$t){id}}',
  variables: { t: CANARY },
})
const READ = JSON.stringify({
  query: 'query($id:ID!){thing(id:$id){id title}}',
  variables: { id: THING_ID },
})
const LEAK = JSON.stringify({ data: { thing: { id: THING_ID, title: CANARY } } })
const MINT: HostCanaryMintRecord = {
  canary: CANARY,
  ownerPersona: 'org_a_admin',
  ownerTenant: 'org-a',
  purpose: 'victim_seed',
  mintedInExchangeId: 'ex_seed',
  mintedSeq: 1,
}
/** Victim seed (org-a) -> cross-tenant attacker read (org-b) -> anon control replaying the probe bytes. */
const tenancyFlow = (probeBody: string): Ex[] => [
  {
    exchangeId: 'ex_seed',
    actor: 'org_a_admin',
    status: 200,
    rawRequestBody: SEED,
    rawResponseBody: JSON.stringify({ data: { createThing: { id: THING_ID, title: CANARY } } }),
  },
  {
    exchangeId: 'ex_probe',
    actor: 'org_b_owner',
    status: 200,
    rawRequestBody: READ,
    rawResponseBody: probeBody,
    sessionRole: 'probe',
  },
  {
    exchangeId: 'ex_anon',
    actor: null,
    status: 401,
    rawRequestBody: READ,
    rawResponseBody: FORBIDDEN,
    sessionRole: 'control',
  },
]

/** The observed live verdict: the single-hop receipt cannot model a POST probe, the boundary rejector reports it. */
const unbuildable = (log: HostFactLog, rejectedBy = 'boundary'): ScriptProofTranscriptView => ({
  verdict: { confirmed: false, reason: 'receipt_unbuildable', rejectedBy },
  receipt: null,
  compositeReceipt: null,
  hostTranscript: log.toHostSignedTranscript(),
})

const adjudicate = (
  log: HostFactLog,
  hint: string | null,
  extra: Partial<Parameters<typeof adjudicateScriptProofTranscript>[0]> = {},
) =>
  adjudicateScriptProofTranscript({
    proof: unbuildable(log),
    runId: 'run-mode-d-unbuildable',
    personas: PERSONAS,
    vulnClassHint: hint,
    ...extra,
  })

test('live shape: a boundary receipt_unbuildable GraphQL bfla script confirms via intra_tenant_rbac_bfla', () => {
  const out = adjudicate(logOf(rbacFlow(ROTATED)), 'intra_tenant_rbac_bfla', {
    hostRolePremises: [schemaPremise(ORIGIN)],
  })
  assert.ok(out)
  assert.equal(out.trigger, 'rbac_role_premise')
  assert.equal(out.oracleId, 'intra_tenant_rbac_bfla')
  assert.equal(out.confirmed, true, out.reason)
  assert.ok(out.receiptRow)
})

test('clean twin: a 200 GraphQL FORBIDDEN error envelope for the member rejects (0 FP)', () => {
  const out = adjudicate(logOf(rbacFlow(FORBIDDEN)), 'intra_tenant_rbac_bfla', {
    hostRolePremises: [schemaPremise(ORIGIN)],
  })
  assert.ok(out)
  assert.equal(out.trigger, 'rbac_role_premise')
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptRow, undefined)
  assert.equal(out.rejectedBy, 'probe_not_ok')
})

test('clean twin: no attested role premise rejects and the witness replay stays closed (0 FP)', () => {
  const log = logOf(rbacFlow(ROTATED))
  const out = adjudicate(log, 'intra_tenant_rbac_bfla')
  assert.ok(out)
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptRow, undefined)
  assert.equal(out.rejectedBy, 'missing_role_restriction_premise')
  assert.equal(scriptWitnessFallback(unbuildable(log), out, 'run-mode-d-unbuildable'), null)
})

test('tenancy: a cross-tenant GraphQL canary read confirms via tenancy_canary; the null-row twin rejects (0 FP)', () => {
  const vuln = adjudicate(logOf(tenancyFlow(LEAK)), 'tenancy_canary', { hostMintLedger: [MINT] })
  assert.ok(vuln)
  assert.equal(vuln.trigger, 'authz_receipt_unbuildable')
  assert.equal(vuln.confirmed, true, vuln.reason)
  assert.ok(vuln.receiptRow)
  const clean = adjudicate(
    logOf(tenancyFlow(JSON.stringify({ data: { thing: null } }))),
    'tenancy_canary',
    { hostMintLedger: [MINT] },
  )
  assert.ok(clean)
  assert.equal(clean.trigger, 'authz_receipt_unbuildable')
  assert.equal(clean.confirmed, false)
  assert.equal(clean.receiptRow, undefined)
})

test('trigger scope: receipt_unbuildable maps by AuthZ class for any rejector; non-AuthZ classes stay final', () => {
  const two = logOf(tenancyFlow(LEAK))
  for (const rejectedBy of ['boundary', 'receipt']) {
    assert.equal(
      scriptProofAdjudicationTrigger(unbuildable(two, rejectedBy), 'tenancy_canary'),
      'authz_receipt_unbuildable',
    )
    assert.equal(
      scriptProofAdjudicationTrigger(unbuildable(two, rejectedBy), 'bfla'),
      'rbac_role_premise',
    )
  }
  // Unlabeled scripts: >= 2 distinct authenticated actors is the structural AuthZ signal.
  for (const hint of [null, '', 'script'])
    assert.equal(
      scriptProofAdjudicationTrigger(unbuildable(two), hint),
      'authz_receipt_unbuildable',
    )
  const single = logOf([rbacFlow(ROTATED)[0]!, rbacFlow(ROTATED)[3]!])
  for (const hint of [null, 'script'])
    assert.equal(scriptProofAdjudicationTrigger(unbuildable(single), hint), null)
  // Non-AuthZ classes keep the unbuildable verdict final.
  assert.equal(scriptProofAdjudicationTrigger(unbuildable(two), 'sqli_boolean'), null)
  // Other boundary rejections are not widened.
  assert.equal(
    scriptProofAdjudicationTrigger(
      {
        ...unbuildable(two),
        verdict: { confirmed: false, reason: 'probe_unhealthy', rejectedBy: 'boundary' },
      },
      'tenancy_canary',
    ),
    null,
  )
  assert.equal(
    scriptProofAdjudicationTrigger(unbuildable(new HostFactLog()), 'tenancy_canary'),
    null,
  )
})

test('witness fallback: only recoverable seed / control gaps of unbuildable AuthZ scripts yield the signed fact log', () => {
  const proof = unbuildable(logOf(rbacFlow(ROTATED)))
  for (const trigger of ['authz_receipt_unbuildable', 'rbac_role_premise'] as const) {
    const fb = scriptWitnessFallback(
      proof,
      { trigger, confirmed: false, missingFact: 'privileged_control' },
      'r1',
    )
    assert.ok(fb, trigger)
    assert.ok(fb.exchangeIds.length > 0)
    assert.equal(
      scriptWitnessFallback(
        proof,
        { trigger, confirmed: false, missingFact: 'role_restriction_premise' },
        'r1',
      ),
      null,
    )
    assert.equal(
      scriptWitnessFallback(proof, { trigger, confirmed: true, missingFact: null }, 'r1'),
      null,
    )
  }
  // A receipt that actually judged the probe keeps its RBAC rejection final.
  const judged = {
    ...proof,
    verdict: { confirmed: false, reason: 'probe_unhealthy', rejectedBy: 'receipt' },
  }
  assert.equal(
    scriptWitnessFallback(
      judged,
      { trigger: 'rbac_role_premise', confirmed: false, missingFact: 'privileged_control' },
      'r1',
    ),
    null,
  )
})

/** Loopback GraphQL fixture: the owner-only query is either unguarded (vulnerable) or role-enforced (clean twin). */
async function withGqlServer<T>(enforced: boolean, fn: (origin: string) => Promise<T>): Promise<T> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const auth = req.headers.authorization ?? ''
    req.resume()
    req.on('end', () => {
      res.setHeader('content-type', 'application/json')
      if (!auth) {
        res.statusCode = 401
        res.end(FORBIDDEN)
        return
      }
      res.statusCode = 200
      res.end(enforced && !auth.includes('org_a_admin') ? FORBIDDEN : ROTATED)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  try {
    return await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)
  } finally {
    await new Promise<void>(r => server.close(() => r()))
  }
}

async function captureLoopback(origin: string): Promise<HostFactLog> {
  const plan: Array<[string, string | null, string]> = [
    ['ex_control', 'org_a_admin', 'control'],
    ['ex_probe_1', 'org_a_member', 'probe'],
    ['ex_probe_2', 'org_a_member', 'probe'],
    ['ex_anon', null, 'control'],
  ]
  const exchanges: Ex[] = []
  for (const [exchangeId, actor, sessionRole] of plan) {
    const res = await fetch(`${origin}${GQL}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(actor ? { authorization: `Bearer tok-${actor}-placeholder` } : {}),
      },
      body: ADMIN_QUERY,
    })
    exchanges.push({
      exchangeId,
      actor,
      status: res.status,
      rawRequestBody: ADMIN_QUERY,
      rawResponseBody: await res.text(),
      sessionRole,
    })
  }
  return logOf(exchanges, origin)
}

test('loopback: vulnerable POST /gql confirms; the role-enforced clean twin yields 0 findings', async () => {
  for (const enforced of [false, true]) {
    await withGqlServer(enforced, async origin => {
      const personas = new Map(
        [...PERSONAS].map(([k, p]) => [k, { ...p, originAllowlist: [origin] }]),
      )
      const out = adjudicateScriptProofTranscript({
        proof: unbuildable(await captureLoopback(origin)),
        runId: 'run-mode-d-loopback',
        personas,
        vulnClassHint: 'bfla',
        hostRolePremises: [schemaPremise(origin)],
      })
      assert.ok(out)
      assert.equal(out.trigger, 'rbac_role_premise')
      assert.equal(out.confirmed, !enforced, out.reason)
      assert.equal(Boolean(out.receiptRow), !enforced)
    })
  }
})
