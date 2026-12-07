/**
 * Deterministic CVSS v3.1 calibration: the FIRST.org base-score calculator against published reference vectors, the
 * verified-finding vector derivation (no metadata-only overwrite ever rated high/critical, every true critical/high
 * class >= 7.0), `FindingSink.confirm` calibration + seam counter, and SARIF `security-severity` / CVSS fidelity.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import {
  cvssRoundUp,
  cvssV31BaseScore,
  cvssV31Severity,
  cvssV31Vector,
  type CvssV31Components,
} from '../src/shared/cvss-v31.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { buildSarifLog, type SarifFindingInput } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import {
  CLASS_DATA_DEFAULTS,
  deriveVerifiedCvss31,
  type VerifiedCvssInput,
} from '../src/server/verify/cvss-v31.ts'
import { createFindingSink, type ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { lookupVulnTaxonomy, vulnTaxonomyKey } from '../src/vuln-taxonomy.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

function parseVector(vector: string): CvssV31Components {
  const parts = vector.split('/')
  assert.equal(parts[0], 'CVSS:3.1')
  const m = Object.fromEntries(parts.slice(1).map(p => p.split(':') as [string, string]))
  return m as unknown as CvssV31Components
}

/** Published CVSS v3.1 base vectors + scores (NVD entries and the FIRST.org v3.1 specification examples). */
const REFERENCE_CORPUS: ReadonlyArray<readonly [id: string, vector: string, score: number]> = [
  ['CVE-2021-44228', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0],
  ['CVE-2017-5638', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
  ['CVE-2014-0160', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5],
  ['CVE-2021-3156', 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
  ['CVE-2013-1937', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
  ['CVE-2013-0375', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N', 6.4],
  ['CVE-2014-3566', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', 3.1],
  ['CVE-2012-1516', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9],
  ['CVE-2009-0783', 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L', 4.2],
  ['CVE-2012-0384', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8],
  ['CVE-2015-1098', 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 7.8],
  ['CVE-2014-0224', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 7.4],
  ['CVE-2012-5376', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H', 9.6],
  ['CVE-2016-1645', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 8.8],
  ['CVE-2016-0128', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N', 6.8],
  ['CVE-2016-2118', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H', 7.5],
  ['CVE-2014-2005', 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 6.8],
  ['CVE-2010-0467', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N', 5.8],
  ['CVE-2012-1342', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N', 5.8],
  ['CVE-2013-6014', 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H', 9.3],
  ['CVE-2014-9253', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N', 5.4],
  ['CVE-2011-1265', 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 8.8],
  ['CVE-2014-2019', 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N', 4.6],
  ['CVE-2015-0970', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 8.8],
  ['CVE-2016-5729', 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H', 8.2],
]

test('CVSS v3.1 calculator reproduces 25 published reference scores (MAE <= 0.5, vectors round-trip)', () => {
  assert.equal(REFERENCE_CORPUS.length, 25)
  let absError = 0
  for (const [id, vector, published] of REFERENCE_CORPUS) {
    const components = parseVector(vector)
    const score = cvssV31BaseScore(components)
    absError += Math.abs(score - published)
    assert.equal(score, published, `${id}: ${vector}`)
    assert.equal(cvssV31Vector(components), vector, `${id}: canonical vector`)
  }
  assert.ok(absError / REFERENCE_CORPUS.length <= 0.5)
})

test('CVSS v3.1 Roundup and qualitative bands follow the specification', () => {
  assert.equal(cvssRoundUp(4.02), 4.1)
  assert.equal(cvssRoundUp(4.0), 4.0)
  assert.equal(cvssRoundUp(4.000001), 4.0, 'floating-point noise never bumps a whole tenth')
  assert.equal(cvssV31BaseScore(parseVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')), 0)
  assert.equal(cvssV31Severity(9.0), 'critical')
  assert.equal(cvssV31Severity(8.9), 'high')
  assert.equal(cvssV31Severity(7.0), 'high')
  assert.equal(cvssV31Severity(6.9), 'medium')
  assert.equal(cvssV31Severity(4.0), 'medium')
  assert.equal(cvssV31Severity(3.9), 'low')
  assert.equal(cvssV31Severity(0.1), 'low')
  assert.equal(cvssV31Severity(0), 'informational')
})

const verified = (overrides: Partial<VerifiedCvssInput> & Pick<VerifiedCvssInput, 'vulnClass'>) => {
  const cvss = deriveVerifiedCvss31({
    method: 'GET',
    authenticatedActor: false,
    crossTenant: false,
    ...overrides,
  })
  assert.ok(cvss, `${overrides.vulnClass} must have a calibrated profile`)
  return cvss
}

test('deriveVerifiedCvss31: verified-class calibration anchors', () => {
  const rce = verified({ vulnClass: 'command_injection', method: 'POST' })
  assert.equal(rce.vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
  assert.equal(rce.score, 9.8)
  assert.equal(rce.severity, 'critical')
  assert.equal(verified({ vulnClass: 'ssti', method: 'POST' }).score, 9.8)
  assert.equal(verified({ vulnClass: 'ssti', method: 'POST', authenticatedActor: true }).score, 8.8)
  assert.equal(verified({ vulnClass: 'sqli' }).score, 9.8)
  assert.equal(verified({ vulnClass: 'path_traversal' }).score, 7.5, 'pre-auth arbitrary file read')
  assert.equal(verified({ vulnClass: 'ssrf' }).score, 8.6, 'pre-auth internal SSRF (scope changed)')
  const zipSlip = verified({
    vulnClass: 'path_traversal',
    method: 'POST',
    authenticatedActor: true,
  })
  assert.equal(zipSlip.score, 8.1, 'authenticated archive-extraction write')

  const metadataOverwrite = verified({
    vulnClass: 'cross_tenant_write',
    method: 'PATCH',
    authenticatedActor: true,
    crossTenant: true,
  })
  assert.equal(metadataOverwrite.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N')
  assert.equal(metadataOverwrite.score, 5.0)
  assert.equal(metadataOverwrite.severity, 'medium')

  assert.equal(verified({ vulnClass: 'idor', authenticatedActor: true }).score, 4.3)
  assert.equal(verified({ vulnClass: 'bola', crossTenant: true }).score, 5.0)
  const secretRead = verified({ vulnClass: 'cross_tenant_secret_read', crossTenant: true })
  assert.equal(secretRead.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N')
  assert.equal(secretRead.score, 7.7)
  assert.equal(verified({ vulnClass: 'cross_tenant_secret_read' }).score, 6.5)

  const reflected = verified({ vulnClass: 'xss' })
  assert.equal(reflected.vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')
  assert.equal(reflected.score, 6.1)
  assert.equal(
    verified({ vulnClass: 'stored_xss', method: 'POST', authenticatedActor: true }).score,
    5.4,
  )
})

test('deriveVerifiedCvss31: 0/10 metadata-only CRUD overwrites rated high or critical', () => {
  const overwrites: VerifiedCvssInput[] = []
  for (const vulnClass of [
    'bola',
    'cross_tenant_write',
    'mass_assignment',
    'idor',
    'dual_tenant_abac',
  ]) {
    for (const [method, crossTenant] of [
      ['PATCH', true],
      ['PUT', false],
    ] as const) {
      overwrites.push({ vulnClass, method, authenticatedActor: true, crossTenant })
    }
  }
  assert.equal(overwrites.length, 10)
  const inflated = overwrites.filter(input => {
    const cvss = deriveVerifiedCvss31(input)
    assert.ok(cvss, input.vulnClass)
    assert.equal(cvss.components.C, 'N', `${input.vulnClass}: metadata overwrite discloses nothing`)
    assert.equal(cvss.components.I, 'L', `${input.vulnClass}: metadata overwrite is low integrity`)
    return cvss.score >= 7
  })
  assert.deepEqual(inflated, [])
})

test('deriveVerifiedCvss31: every true critical/high class scores >= 7.0', () => {
  const trueHigh: VerifiedCvssInput[] = [
    {
      vulnClass: 'command_injection',
      method: 'POST',
      authenticatedActor: false,
      crossTenant: false,
    },
    { vulnClass: 'ssti', method: 'POST', authenticatedActor: true, crossTenant: false },
    { vulnClass: 'deserialization', method: 'POST', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'sqli', method: 'GET', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'sqli', method: 'GET', authenticatedActor: true, crossTenant: false },
    { vulnClass: 'path_traversal', method: 'GET', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'path_traversal', method: 'POST', authenticatedActor: true, crossTenant: false },
    { vulnClass: 'ssrf', method: 'POST', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'xxe', method: 'POST', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'auth_bypass', method: 'GET', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'jwt_forgery', method: 'GET', authenticatedActor: false, crossTenant: false },
    { vulnClass: 'bfla', method: 'POST', authenticatedActor: true, crossTenant: false },
    {
      vulnClass: 'cross_tenant_secret_read',
      method: 'GET',
      authenticatedActor: true,
      crossTenant: true,
    },
  ]
  for (const input of trueHigh) {
    const cvss = deriveVerifiedCvss31(input)
    assert.ok(
      cvss && cvss.score >= 7,
      `${input.vulnClass} ${input.method}: ${cvss?.vector} ${cvss?.score}`,
    )
  }
})

test('deriveVerifiedCvss31: data class comes from typed provenance or the registered alias, never label words', () => {
  for (const [key, dataClass] of Object.entries(CLASS_DATA_DEFAULTS)) {
    assert.equal(vulnTaxonomyKey(key), key, `${key} is a registered, normalized taxonomy key`)
    assert.ok(
      deriveVerifiedCvss31({
        vulnClass: key,
        method: 'GET',
        authenticatedActor: true,
        crossTenant: false,
      }),
    )
    assert.notEqual(dataClass, 'metadata', `${key}: metadata is the implicit default`)
  }
  // Registered aliases whose label merely contains data-ish words stay metadata without typed provenance.
  for (const vulnClass of [
    'internal_token_exfiltration',
    'ledger_overcredit',
    'cross_tenant_admin_takeover',
  ]) {
    assert.ok(lookupVulnTaxonomy(vulnClass), vulnClass)
    assert.equal(Object.hasOwn(CLASS_DATA_DEFAULTS, vulnClass), false, vulnClass)
  }
  const crossTenantWrite = {
    vulnClass: 'bola',
    method: 'PATCH',
    authenticatedActor: true,
    crossTenant: true,
  }
  assert.equal(verified(crossTenantWrite).score, 5.0)
  const takeover = verified({ ...crossTenantWrite, effectDataClass: 'carrier' })
  assert.equal(takeover.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N')
  assert.equal(takeover.score, 8.1)
  const sensitiveRead = verified({
    vulnClass: 'bola',
    crossTenant: true,
    effectDataClass: 'sensitive',
  })
  assert.equal(sensitiveRead.score, 7.7)
  const typedMetadata = verified({
    vulnClass: 'cross_tenant_secret_read',
    crossTenant: true,
    effectDataClass: 'metadata',
  })
  assert.equal(typedMetadata.score, 5.0, 'typed provenance overrides the class default')
  assert.equal(verified({ vulnClass: 'Cross-Tenant Secret Read', crossTenant: true }).score, 7.7)
})

test('deriveVerifiedCvss31: unmapped classes stay uncalibrated', () => {
  assert.equal(
    deriveVerifiedCvss31({
      vulnClass: 'novel_class',
      method: 'GET',
      authenticatedActor: false,
      crossTenant: false,
    }),
    null,
  )
  assert.equal(
    deriveVerifiedCvss31({
      vulnClass: 'vulnerable_component',
      method: 'GET',
      authenticatedActor: false,
      crossTenant: false,
    }),
    null,
  )
})

const ORIGIN = 'http://127.0.0.1:4419'

async function sinkHarness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cvss-sink-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'cvss sink',
    'test',
  )
  const trace = createSeamTrace()
  const sink = createFindingSink({ storage, run, assignment, secrets: [], trace })
  const findingOf = (id: string): Finding | undefined =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  return { sink, trace, findingOf }
}

function writeOutcome(
  vulnClass: string,
  receiptExtra: Record<string, unknown>,
  path = '/api/projects/p_2',
): ConfirmedOutcome {
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method: 'PATCH',
    path,
    vulnClass,
    sourceOrigins: [ORIGIN],
    receipt: {
      receipt: {
        vulnClass,
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: path },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'readback changed',
        ...receiptExtra,
      },
      verification: {
        confirmed: true,
        vulnClass,
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: 'kernel', payload: {} },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      steps: [],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: 'Cross-tenant project overwrite',
      status: 'confirmed',
      severity: 'high',
      reason: 'r',
      remediation: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
      codeLocations: [{ repo: 'app', file: 'src/projects.ts', startLine: 4, endLine: 9 }],
    },
  }
}

test('FindingSink.confirm calibrates severity from the verified CVSS vector and counts the seam', async t => {
  const { sink, trace, findingOf } = await sinkHarness(t)
  const ref = sink.confirm(
    writeOutcome('bola', { requiredRole: 'member', resourceTenant: 'org_b' }),
  )
  const row = findingOf(ref.findingId)
  assert.ok(row)
  assert.equal(row.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N')
  assert.equal(row.cvssScore, 5.0)
  assert.equal(row.cvssComponents?.S, 'C')
  assert.equal(
    row.severity,
    'medium',
    'producer "high" on a metadata-only overwrite is calibrated down',
  )
  assert.equal(row.codeLocations?.[0]?.file, 'src/projects.ts')
  assert.equal(trace.get('finding.cvss_v31.calibrated'), 1)

  const unmapped = sink.confirm(writeOutcome('novel_class', {}, '/api/widgets/w_9'))
  const raw = findingOf(unmapped.findingId)
  assert.equal(raw?.severity, 'high', 'unmapped classes keep the producer severity')
  assert.equal(raw?.cvssScore, undefined)
  assert.equal(trace.get('finding.cvss_v31.calibrated'), 1)
})

test('FindingSink.confirm calibrates from outcome fields when an untyped producer omits receipt provenance', async t => {
  const { sink, findingOf } = await sinkHarness(t)
  const partial = writeOutcome('bola', {}, '/api/notes/n_4')
  const ref = sink.confirm({
    ...partial,
    receipt: { receipt: { exchangeIds: [] }, verification: { confirmed: true } } as never,
  })
  const row = findingOf(ref.findingId)
  assert.equal(row?.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N')
  assert.equal(row?.severity, 'medium')
})

test('FindingSink.confirm derives the effect data class structurally from the host-custody receipt', async t => {
  const { sink, findingOf } = await sinkHarness(t)
  const provenance = { requiredRole: 'member', resourceTenant: 'org_b' }
  const baseline = sink.confirm(writeOutcome('bola', provenance, '/api/notes/n_1'))
  const metadataScore = findingOf(baseline.findingId)?.cvssScore
  const disclosed = { ...provenance, oracleEvents: ['cross_tenant_read', 'secret_disclosed'] }
  const hostSensitive = sink.confirm(writeOutcome('bola', disclosed, '/api/files/f_2'))
  const sensitiveRow = findingOf(hostSensitive.findingId)
  assert.ok(
    (sensitiveRow?.cvssScore ?? 0) > (metadataScore ?? 0),
    'host secret_disclosed raises the data class',
  )
  assert.equal(sensitiveRow?.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:N')
  const workerScript = sink.confirm({
    ...writeOutcome('bola', disclosed, '/api/tasks/t_3'),
    kind: 'script_proof',
  })
  assert.equal(
    findingOf(workerScript.findingId)?.cvssScore,
    metadataScore,
    'worker-built script_proof receipts never raise the data class',
  )
})

function sarifFinding(overrides: Partial<SarifFindingInput>): SarifFindingInput {
  return {
    id: 'f-1',
    origin: 'https://app.example.test',
    title: 'Cross-tenant overwrite',
    status: 'confirmed',
    severity: 'medium',
    reason: 'r',
    remediation: 'r',
    evidenceIds: [],
    scopeRevision: 1,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    verificationTier: 'runtime_confirmed',
    endpoint: '/api/projects/:id',
    ...overrides,
  }
}

const sarifOf = (findings: SarifFindingInput[]) =>
  buildSarifLog({
    runId: 'run-1',
    reportVersion: 1,
    goal: 'g',
    capabilityTier: 1,
    scopeRevision: 1,
    goalRevision: 0,
    approvedOrigins: ['https://app.example.test'],
    findings,
  })

test('SARIF export: real CVSS security-severity, vector, and code locations', () => {
  const log = sarifOf([
    sarifFinding({
      cvssScore: 5.0,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N',
      codeLocations: [{ repo: 'app', file: 'src/projects.ts', startLine: 4, endLine: 9 }],
    }),
  ])
  const rule = log.runs[0].tool.driver.rules.find(r => r.id === 'CWE-639')!
  assert.equal(rule.properties['security-severity'], '5.0')
  const result = log.runs[0].results.find(r => r.kind === 'fail')!
  assert.equal(result.properties.kovo.cvssScore, 5.0)
  assert.equal(result.properties.kovo.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N')
  assert.equal(result.locations[0].physicalLocation?.artifactLocation.uri, 'app/src/projects.ts')
  assert.equal(result.locations[0].physicalLocation?.region.startLine, 4)
})

test('SARIF export: rule keeps the highest calibrated score; legacy/overridden rows use the band floor', () => {
  const log = sarifOf([
    sarifFinding({
      id: 'a',
      cvssScore: 5.0,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N',
    }),
    sarifFinding({
      id: 'b',
      severity: 'high',
      cvssScore: 7.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
    }),
  ])
  assert.equal(
    log.runs[0].tool.driver.rules.find(r => r.id === 'CWE-639')!.properties['security-severity'],
    '7.7',
  )
  const legacy = sarifOf([sarifFinding({ severity: 'high' })])
  assert.equal(legacy.runs[0].tool.driver.rules[0]!.properties['security-severity'], '7.0')
  const outOfBand = sarifOf([sarifFinding({ severity: 'low', cvssScore: 5.0 })])
  assert.equal(outOfBand.runs[0].tool.driver.rules[0]!.properties['security-severity'], '0.1')
})
