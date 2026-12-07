/**
 * CVSS cut-over: `FindingSink.confirm` (`deriveVerifiedCvss31`) is the single confirmed-severity authority. Kernel
 * producers hand it the band of the SAME engine over the same receipt provenance (never a hardcoded or worker band),
 * thread tenancy provenance onto their receipts, and carry host-attested static `file:line` sites into
 * `codeLocations`:
 *   - a metadata-only cross-tenant overwrite confirmed by the matrix tenancy kernel calibrates to 5.0 Medium;
 *   - a pre-auth command-injection proof calibrates to 9.8 Critical (sink + replay-confirmation path);
 *   - restricted-field / white-box guard sites survive `FindingSink.confirm` as repo-relative `codeLocations`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { IntraTenantRolePremise, TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import type { ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  restrictedFieldSinkSites,
  staticSiteCodeLocations,
  targetGuardSinkSites,
  UNCALIBRATED_CONFIRMED_SEVERITY,
  withTenantProvenance,
} from '../src/server/verify/confirmed-finding-copy.ts'
import { createFindingSink } from '../src/server/verify/finding-sink.ts'
import { buildReplayFindingPatch } from '../src/server/verify/inline/exec-verify.ts'
import { bindConfirmedFindingIdentity } from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import {
  evaluateMatrixTenancyCorroboration,
  persistMatrixTenancyFinding,
} from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import type { NonAuthzCustodyRequest } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestJson?: unknown
}
interface CorpusPersona {
  handle: string
  tenant: string
  role: string
  headerName: string
  headerValue: string
}
const WRITE_CASE = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/v10-tenancy-canary-cross-tenant-write-tp.json'),
    'utf8',
  ),
) as { personas: CorpusPersona[]; exchanges: CorpusEx[] }
const SEQ: Readonly<Record<string, number>> = { before: 1, prb: 2, after: 3, denied: 4 }

function tenancyExchange(ex: CorpusEx): TenancyCanaryExchange {
  const p = WRITE_CASE.personas.find(x => x.handle === ex.persona)
  return {
    exchangeId: ex.id,
    seq: SEQ[ex.id] ?? 9,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    responseJson: JSON.parse(ex.body),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

function crossTenantOverwrite() {
  const byId = new Map(WRITE_CASE.exchanges.map(ex => [ex.id, tenancyExchange(ex)]))
  const before = byId.get('before')!
  const probe = byId.get('prb')!
  const victimCanary = CANARY_RE.exec(before.responseBody ?? '')![0]
  const mutationCanary = CANARY_RE.exec(JSON.stringify(probe.requestBody))![0]
  return evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary',
    input: {
      mode: 'write',
      victimCanary,
      mutationCanary,
      hostMintLedger: [
        {
          canary: victimCanary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'before',
        },
        {
          canary: mutationCanary,
          ownerPersona: 'member_b',
          ownerTenant: 'tenant-b',
          purpose: 'attacker_mutation',
        },
      ],
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: byId.get('after')!,
      anonExchanges: [byId.get('denied')!],
      controlExchanges: [],
      transcript: [],
    },
  })
}

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cvss-cutover-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'cvss', 'test')
  const sink = createFindingSink({ storage, run, assignment, secrets: [] })
  const findingOf = (id: string): Finding | undefined =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  const specOf = (id: string) => storage.listReplaySpecsForFinding(run.id, id)[0]?.spec
  return { storage, run, assignment, sink, findingOf, specOf }
}

function kernelReceipt(vulnClass: string, method: string, path: string): ReplayProofReceiptRow {
  return {
    receipt: {
      vulnClass,
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'host custody verdict',
    },
    verification: {
      confirmed: true,
      vulnClass,
      rule: `kernel:${vulnClass}`,
      reason: 'confirmed',
      observed: 'confirmed',
      expected: 'confirmed',
    },
  }
}

test('metadata-only cross-tenant overwrite calibrates to 5.0 Medium on the finding AND its replay spec', async t => {
  const outcome = crossTenantOverwrite()
  assert.equal(outcome.confirmed, true, `${outcome.rejectedBy ?? ''} ${outcome.reason}`)
  assert.equal(
    outcome.receiptRow?.receipt.resourceTenant,
    'tenant-a',
    'victim tenant bound on the receipt',
  )
  const { storage, run, assignment, findingOf, specOf } = await harness(t)
  const ref = persistMatrixTenancyFinding({ storage, run, assignment, outcome, secrets: [] })
  const row = findingOf(ref.findingId)
  assert.ok(row)
  assert.equal(row.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N')
  assert.equal(row.cvssScore, 5.0)
  assert.equal(row.severity, 'medium', 'never the legacy hardcoded high')
  assert.equal(specOf(ref.findingId)?.severity, 'medium', 'replay spec agrees with the sink band')
})

test('pre-auth command injection calibrates to 9.8 Critical through the sink and the replay-confirmation path', async t => {
  const { sink, findingOf, specOf } = await harness(t)
  const path = '/api/render'
  const receipt = kernelReceipt('cmdi', 'POST', path)
  const severity = calibratedConfirmedSeverity({ vulnClass: 'cmdi', receipt, hostCustody: true })
  assert.equal(severity, 'critical')
  const spec = buildConfirmedProbeReplaySpec({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    stepDescription: 'POST /api/render (compute_expr)',
    title: 'OS command injection on POST /api/render',
    category: 'injection',
    cwe: 'CWE-78',
    severity,
    severityRationale: 'Confirmed by host compute_expr custody.',
    impact: 'Arbitrary command execution.',
    remediation: 'Never pass request input to a shell.',
    recheckInstructions: 'Re-run differential verification.',
  })
  const ref = sink.confirm({
    kind: 'kernel',
    origin: ORIGIN,
    method: 'POST',
    path,
    vulnClass: 'cmdi',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: 'kernel', payload: {} },
    replaySpec: spec,
    finding: {
      title: spec.title,
      status: 'confirmed',
      severity: spec.severity,
      reason: 'confirmed',
      remediation: spec.remediation,
      category: spec.category,
      cwe: spec.cwe,
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  })
  const row = findingOf(ref.findingId)
  assert.equal(row?.cvssScore, 9.8)
  assert.equal(row?.severity, 'critical')
  assert.equal(specOf(ref.findingId)?.severity, 'critical')

  const bound = bindConfirmedFindingIdentity({ ...row!, severity: 'low' }, spec, {
    receipt: { mode: 'strict', ...kernelReceipt('command_injection', 'POST', path) },
    exchanges: [],
    evidencePayload: {},
  } as unknown as Parameters<typeof bindConfirmedFindingIdentity>[2])
  assert.equal(bound.severity, 'critical', 'replay confirmation ignores the stale producer band')
  assert.equal(bound.cvssScore, 9.8)

  const { patch } = buildReplayFindingPatch(
    spec,
    {
      receipt: { mode: 'strict', ...kernelReceipt('command_injection', 'POST', path) },
      exchanges: [],
      exchangeIds: [],
      evidencePayload: {},
      outcome: { controlPassed: true, reason: 'confirmed', observed: 'confirmed' },
    } as unknown as Parameters<typeof buildReplayFindingPatch>[1],
    {
      ...row!,
      severity: 'low',
      cvssScore: undefined,
      cvssVector: undefined,
      cvssComponents: undefined,
    },
    'confirmed',
    'runtime_confirmed',
    'replay',
    [],
  )
  assert.equal(patch.severity, 'critical', 'the persisted replay patch keeps the calibrated band')
  assert.equal(patch.cvssScore, 9.8)
  assert.equal(patch.cvssVector, bound.cvssVector)
  assert.ok(patch.cvssVector?.startsWith('CVSS:3.1/'))
  assert.deepEqual(patch.cvssComponents, bound.cvssComponents)
  assert.ok(patch.cvssComponents, 'CVSS components persisted on the confirmation patch')
})

test('unmapped confirmed classes carry the visible uncalibrated band, never a hardcoded high', () => {
  const receipt = kernelReceipt('step_up_bypass', 'POST', '/api/settings')
  assert.equal(
    calibratedConfirmedSeverity({ vulnClass: 'step_up_bypass', receipt, hostCustody: true }),
    UNCALIBRATED_CONFIRMED_SEVERITY,
  )
  const leak = kernelReceipt('info_disclosure', 'GET', '/api/keys')
  const sensitive = { ...leak, receipt: { ...leak.receipt, oracleEvents: ['secret_disclosed'] } }
  const read = (hostCustody: boolean) =>
    calibratedConfirmedSeverity({
      vulnClass: 'info_disclosure',
      method: 'GET',
      receipt: sensitive,
      hostCustody,
    })
  assert.equal(read(false), 'medium', 'a worker-built receipt can never raise the band')
  assert.equal(read(true), 'high', 'a host-custody secret disclosure is sensitive')
})

test('tenant provenance binds only named, distinct tenants and never overwrites a receipt', () => {
  const row = kernelReceipt('bola', 'PATCH', '/api/items/item_1')
  assert.equal(
    withTenantProvenance(row, { victimTenant: 'T1', attackerTenant: 't1' }).receipt.resourceTenant,
    undefined,
  )
  assert.equal(
    withTenantProvenance(row, { victimTenant: 'T1', attackerTenant: null }).receipt.resourceTenant,
    undefined,
  )
  const bound = withTenantProvenance(row, {
    victimTenant: 't1',
    attackerTenant: 't2',
    requiredRole: 'admin',
  })
  assert.equal(bound.receipt.resourceTenant, 't1')
  assert.equal(bound.receipt.requiredRole, 'admin')
  const kept = withTenantProvenance(bound, {
    victimTenant: 't9',
    attackerTenant: 't2',
    requiredRole: 'owner',
  })
  assert.equal(kept.receipt.resourceTenant, 't1')
  assert.equal(kept.receipt.requiredRole, 'admin')
})

test('restricted-field and white-box guard sink sites survive FindingSink.confirm as codeLocations', async t => {
  const { sink, findingOf } = await harness(t)
  const massAssign = {
    family: 'protocol_state',
    input: {
      oracle: 'authority_twin_mass_assign',
      input: {
        restrictedFieldPremise: {
          kind: 'whitebox_server_managed',
          marker: 'derived_recompute',
          bindSite: { file: 'app/src/routes/items.ts', line: 42, obligationId: 'ob_1' },
          managedSite: { file: 'app/src/models/item.ts', line: 7 },
        },
      },
    },
  } as unknown as NonAuthzCustodyRequest
  const guard = {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: 'PATCH /api/items/{id}',
    requiredRole: 'admin',
    file: 'app/src/routes/items.ts',
    line: 30,
    symbol: 'updateItem',
    guardPattern: 'requireRole(admin)',
    scope: 'target',
  } satisfies IntraTenantRolePremise
  const locations = staticSiteCodeLocations([
    ...restrictedFieldSinkSites(massAssign),
    ...targetGuardSinkSites([guard], 'PATCH /api/items/{id}'),
    ...targetGuardSinkSites([guard], 'PATCH /api/other/{id}'),
    { file: 'app/src/routes/items.ts', line: 42, label: 'duplicate' },
    { file: 'items.ts', line: 3, label: 'no repo segment' },
    { file: 'app/src/x.ts', line: 0, label: 'invalid line' },
  ])
  assert.deepEqual(
    locations.map(l => `${l.repo}|${l.file}:${l.startLine}`),
    [
      'app|app/src/routes/items.ts:42',
      'app|app/src/models/item.ts:7',
      'app|app/src/routes/items.ts:30',
    ],
  )
  const path = '/api/items/item_1'
  const receipt = kernelReceipt('mass_assignment', 'PATCH', path)
  const ref = sink.confirm({
    kind: 'kernel',
    origin: ORIGIN,
    method: 'PATCH',
    path,
    vulnClass: 'mass_assignment',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: 'kernel', payload: {} },
    replaySpec: buildConfirmedProbeReplaySpec({
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: path,
      stepDescription: 'PATCH probe',
      title: 'Authority-field mass assignment',
      category: 'mass_assignment',
      cwe: 'CWE-915',
      severity: calibratedConfirmedSeverity({
        vulnClass: 'mass_assignment',
        receipt,
        hostCustody: true,
      }),
      severityRationale: 'Confirmed by host protocol_state custody.',
      impact: 'Restricted field persisted.',
      remediation: 'Allowlist writable fields.',
      recheckInstructions: 'Re-run differential verification.',
    }),
    finding: {
      title: 'Authority-field mass assignment',
      status: 'confirmed',
      severity: 'medium',
      reason: 'confirmed',
      remediation: 'Allowlist writable fields.',
      category: 'mass_assignment',
      cwe: 'CWE-915',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
      codeLocations: locations,
    },
  })
  const persisted = findingOf(ref.findingId)?.codeLocations ?? []
  assert.deepEqual(
    persisted.map(l => `${l.file}:${l.startLine}`),
    ['app/src/routes/items.ts:42', 'app/src/models/item.ts:7', 'app/src/routes/items.ts:30'],
  )
  assert.equal(persisted[0]?.label, 'request body bound to model')
})
