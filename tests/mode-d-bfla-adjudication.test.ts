/**
 * Mode-D same-tenant RBAC / BFLA (`ctx.prove.isolation({ vulnClass: 'bfla' })`, `oracle: 'intra_tenant_rbac_bfla'`):
 * the single-hop ProofReceipt envelope never sees the host role premises, so its rejection (`terminal_impact_unproven`
 * -> `probe_unhealthy`) is re-adjudicated from the host-signed script transcript through the untouched
 * `intra_tenant_rbac_bfla` kernel WITH `hostRolePremises` (control vs. variant, clean twins at 0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import {
  adjudicateScriptProofTranscript,
  scriptProofAdjudicationTrigger,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'

const ORIGIN = 'https://grafana.example.test'
const PATH = '/api/teams/1/members'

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
    canaryMarkers: [],
  })
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'owner')],
    ['org_a_viewer', mk('org_a_viewer', 'member')],
  ])
}

const guardPremise: IntraTenantRolePremise = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: `GET ${PATH}`,
  file: 'pkg/api/api.go',
  line: 170,
  symbol: 'GetTeamMembers',
  guardPattern: 'requireRole("owner")',
  requiredRole: 'owner',
  scope: 'target',
}

const MEMBERS = { members: [{ userId: 2, login: 'teammate', email: 'teammate@corp.test' }] }

/** Admin control -> 2x viewer probe rounds -> anon denied control, all on the same team-members read. */
function scriptLog(probeStatus: number, anonStatus = 401): HostFactLog {
  const log = new HostFactLog()
  const ex = (id: string, actor: string | null, status: number, sessionRole: string): void => {
    log.recordExchange({
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: PATH,
      status,
      requestHeaders: actor ? { authorization: `Bearer tok-${actor}-placeholder` } : {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify(status === 200 ? MEMBERS : { message: 'Permission denied' }),
      actor,
      sessionRole,
    } as Parameters<HostFactLog['recordExchange']>[0])
  }
  ex('ex_control', 'org_a_admin', 200, 'control')
  ex('ex_probe_1', 'org_a_viewer', probeStatus, 'probe')
  ex('ex_probe_2', 'org_a_viewer', probeStatus, 'probe')
  ex('ex_anon', null, anonStatus, 'control')
  return log
}

/** The observed Grafana Mode-D rejection: single-hop receipt said `probe_unhealthy` (no role premise in its envelope). */
const receiptRejected = (
  log: HostFactLog,
  reason = 'probe_unhealthy',
): ScriptProofTranscriptView => ({
  verdict: { confirmed: false, reason, rejectedBy: 'receipt' },
  receipt: null,
  compositeReceipt: null,
  hostTranscript: log.toHostSignedTranscript(),
})

const adjudicate = (
  probeStatus: number,
  premises: readonly IntraTenantRolePremise[],
  hint = 'bfla',
) =>
  adjudicateScriptProofTranscript({
    proof: receiptRejected(scriptLog(probeStatus)),
    runId: 'run-mode-d-bfla',
    personas: personas(),
    vulnClassHint: hint,
    hostRolePremises: premises,
  })

test('vulnerable: a receipt-rejected bfla script confirms via the intra_tenant_rbac_bfla kernel with an attested premise', () => {
  for (const hint of ['bfla', 'intra_tenant_rbac_bfla']) {
    const out = adjudicate(200, [guardPremise], hint)
    assert.ok(out, `${hint}: re-adjudicated`)
    assert.equal(out.trigger, 'rbac_role_premise')
    assert.equal(out.oracleId, 'intra_tenant_rbac_bfla')
    assert.equal(out.confirmed, true, out.reason)
    assert.ok(out.receiptRow, 'confirmed verdict carries the kernel receipt row')
  }
})

test('clean twin: a denied (403) lower-privilege probe still rejects (0 FP)', () => {
  const out = adjudicate(403, [guardPremise])
  assert.ok(out)
  assert.equal(out.trigger, 'rbac_role_premise')
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptRow, undefined)
  assert.equal(out.rejectedBy, 'probe_not_ok')
})

test('org-shared read: a 200 probe without an attested role premise still rejects (0 FP)', () => {
  for (const premises of [[], undefined] as const) {
    const out = adjudicateScriptProofTranscript({
      proof: receiptRejected(scriptLog(200)),
      runId: 'run-mode-d-bfla',
      personas: personas(),
      vulnClassHint: 'bfla',
      ...(premises ? { hostRolePremises: premises } : {}),
    })
    assert.ok(out)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptRow, undefined)
    assert.equal(out.rejectedBy, 'missing_role_restriction_premise')
  }
})

test('trigger scope: only receipt-rejected RBAC-class scripts take the role-premise path', () => {
  const log = scriptLog(200)
  for (const reason of [
    'probe_unhealthy',
    'receipt_unbuildable',
    'baseline_unhealthy',
    'claim_not_reproduced',
  ])
    assert.equal(
      scriptProofAdjudicationTrigger(receiptRejected(log, reason), 'bfla'),
      'rbac_role_premise',
      reason,
    )
  // Non-RBAC classes keep the single-hop receipt verdict final.
  for (const hint of ['tenancy_canary', 'sqli', null])
    assert.equal(scriptProofAdjudicationTrigger(receiptRejected(log), hint), null, String(hint))
  // Non-receipt rejections (preflight / script errors) stay final even for bfla.
  assert.equal(
    scriptProofAdjudicationTrigger(
      {
        ...receiptRejected(log),
        verdict: { confirmed: false, reason: 'probe_unhealthy', rejectedBy: 'oracle' },
      },
      'bfla',
    ),
    null,
  )
  // No host transcript evidence -> nothing to adjudicate.
  assert.equal(scriptProofAdjudicationTrigger(receiptRejected(new HostFactLog()), 'bfla'), null)
})

test('public endpoint: an anonymous 200 with the same substantive data rejects even with an attested premise (0 FP)', () => {
  const out = adjudicateScriptProofTranscript({
    proof: receiptRejected(scriptLog(200, 200)),
    runId: 'run-mode-d-bfla',
    personas: personas(),
    vulnClassHint: 'bfla',
    hostRolePremises: [guardPremise],
  })
  assert.ok(out)
  assert.equal(out.trigger, 'rbac_role_premise')
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptRow, undefined)
  assert.equal(out.rejectedBy, 'public_operation_veto')
})
