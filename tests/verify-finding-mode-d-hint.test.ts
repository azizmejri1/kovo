/**
 * Mode-D `verify_finding({ script })` routing hint: an unlabelled script (no `oracle`, no `ctx.prove.*({ vulnClass })`)
 * must reach the host script-proof seam WITHOUT a fabricated class, so the transcript adjudicator's own inference
 * (anon / OOB / race / tenancy) picks the oracle. A blanket `tenancy_canary` default short-circuited an anonymous
 * CWE-306 differential into the cross-tenant oracle (`missing_authenticated_probe`). Explicit hints stay unchanged.
 * Hermetic: in-memory host fact log, control vs. variant on vuln / clean twins (`0` FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  executeVerifyFinding,
  type VerifyFindingScriptProofRunner,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { adjudicateScriptProofTranscript } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'

const ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'
const TOKEN = 'tok-alice-0123456789'
const DENIED = '{"error":"Unauthorized"}'
const doc = (id: string): string =>
  JSON.stringify({ id, type: 'BYTES_64', data: 'JVBERi0xLjcKJcfs' })

const alice: ResolvedPersona = {
  id: 'p_alice',
  handle: 'alice',
  roleLabel: 'owner (acme)',
  tenantRef: 'acme',
  privilege: 'owner',
  originAllowlist: [ORIGIN],
  authKind: 'bearer',
  headerName: 'Authorization',
  secret: TOKEN,
  canaryMarkers: [],
}

/** Anonymous sibling guard (401) -> owner upload control (200) -> anonymous upload probe (vuln 200 / clean 401). */
function anonUploadLog(probeStatus: number): HostFactLog {
  const log = new HostFactLog()
  const ex = (
    id: string,
    actor: string | null,
    status: number,
    path: string,
    body: string,
    role?: string,
  ): void => {
    log.recordExchange({
      exchangeId: id,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: path,
      status,
      requestHeaders: actor
        ? { authorization: `Bearer ${TOKEN}` }
        : { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor,
      ...(role ? { sessionRole: role } : {}),
    } as Parameters<HostFactLog['recordExchange']>[0])
  }
  ex('ex-guard', null, 401, SIBLING, DENIED)
  ex('ex-ctl', 'alice', 200, UPLOAD, doc('doc_1'), 'control')
  ex('ex-prb', null, probeStatus, UPLOAD, probeStatus === 200 ? doc('doc_2') : DENIED, 'probe')
  return log
}

/** Host seam stand-in: a claim-less script transcript adjudicated with exactly the hint verify_finding forwarded. */
function hostSeam(
  log: HostFactLog,
  seen: Array<string | undefined>,
): VerifyFindingScriptProofRunner {
  return async req => {
    seen.push(req.vulnClass)
    const adj = adjudicateScriptProofTranscript({
      proof: {
        verdict: { confirmed: false, reason: 'claims_missing', rejectedBy: 'claims' },
        receipt: null,
        compositeReceipt: null,
        hostTranscript: log.toHostSignedTranscript(),
      },
      runId: 'run-mode-d-hint',
      personas: new Map([['alice', alice]]),
      ...(req.vulnClass ? { vulnClassHint: req.vulnClass } : {}),
    })
    assert.ok(adj, 'claim-less transcript is adjudicated')
    return adj.confirmed
      ? {
          confirmed: true,
          reason: adj.reason,
          vulnClass: adj.vulnClass,
          exchangeIds: [...adj.exchangeIds],
        }
      : {
          confirmed: false,
          reason: adj.reason,
          failedStage: adj.rejectedBy ?? 'kernel_rejected',
          rejectedBy: adj.oracleId,
        }
  }
}

const modeD = (body: string): string =>
  [
    'export default async function (ctx) {',
    body,
    "  return ctx.summary({ title: 'mode d hint' })",
    '}',
  ].join('\n')
const UNLABELLED = modeD(
  "  await ctx.prove.mutation({ route: '/api/files/upload-pdf', method: 'POST', probePersona: null })",
)

async function verify(script: string, log: HostFactLog, oracle?: string) {
  const seen: Array<string | undefined> = []
  const out = await executeVerifyFinding(
    { script, title: 'Anonymous upload', ...(oracle ? { oracle } : {}) },
    {
      factLog: createHostFactLog(),
      personas: new Map([['alice', alice]]),
      transport: async () => {
        throw new Error('Mode D never uses the choreography transport')
      },
      runScriptProof: hostSeam(log, seen),
    },
  )
  return { out, seen }
}

test('unlabelled Mode-D script: no fabricated tenancy hint; the anon differential confirms on the vuln twin', async () => {
  const { out, seen } = await verify(UNLABELLED, anonUploadLog(200))
  assert.deepEqual(seen, [undefined], 'runScriptProof never receives a fabricated vulnClass')
  assert.equal(out.mode, 'D')
  assert.equal(out.verified, true, JSON.stringify(out))
  if (!out.verified) return
  assert.equal(
    out.vulnClass,
    'missing_authentication',
    'host-stamped class from transcript inference',
  )
  assert.notEqual(out.oracleId, 'tenancy_canary')
})

test('unlabelled Mode-D script: the clean twin rejects on the anon rule, never missing_authenticated_probe (0 FP)', async () => {
  const { out, seen } = await verify(UNLABELLED, anonUploadLog(401))
  assert.deepEqual(seen, [undefined])
  assert.equal(out.verified, false)
  if (out.verified) return
  assert.notEqual(out.failureCode, 'missing_authenticated_probe')
  assert.notEqual(out.rejectedBy, 'tenancy_canary')
  assert.match(out.reason ?? '', /probe_denied|enforces authentication/)
})

test('explicit hints are forwarded unchanged (oracle arg and ctx.prove.*({ vulnClass }))', async () => {
  const tenancy = await verify(UNLABELLED, anonUploadLog(200), 'tenancy_canary')
  assert.deepEqual(tenancy.seen, ['tenancy_canary'])
  assert.equal(
    tenancy.out.verified,
    false,
    'cross-tenant oracle still fails closed on an anonymous probe',
  )

  const declared = modeD(
    "  await ctx.prove.isolation({ route: '/api/files/upload-pdf', method: 'POST', vulnClass: 'missing_authentication' })",
  )
  const vuln = await verify(declared, anonUploadLog(200))
  assert.deepEqual(vuln.seen, ['missing_authentication'])
  assert.equal(vuln.out.verified, true)
  if (vuln.out.verified) assert.equal(vuln.out.oracleId, 'missing_authentication')
  const clean = await verify(declared, anonUploadLog(401))
  assert.deepEqual(clean.seen, ['missing_authentication'])
  assert.equal(clean.out.verified, false, 'declared class still rejects the clean twin (0 FP)')
})

test('unlabelled confirmation labels the oracle from the HOST vulnClass (tenancy / RBAC keep their kernel ids)', async () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['cross_tenant_data_access', 'tenancy_canary'],
    ['bfla', 'intra_tenant_rbac_bfla'],
    ['missing_authentication', 'missing_authentication'],
  ]
  for (const [hostVulnClass, oracleId] of cases) {
    const out = await executeVerifyFinding(
      { script: UNLABELLED, title: 'label' },
      {
        factLog: createHostFactLog(),
        personas: new Map(),
        transport: async () => {
          throw new Error('unused')
        },
        runScriptProof: async () => ({
          confirmed: true,
          reason: 'host_settled',
          vulnClass: hostVulnClass,
        }),
      },
    )
    assert.equal(out.verified, true, hostVulnClass)
    if (out.verified) assert.equal(out.oracleId, oracleId, hostVulnClass)
  }
})
