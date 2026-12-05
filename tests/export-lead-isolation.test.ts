/**
 * Export isolation for unverified leads: signed ProofReceipt bundles, SARIF 2.1.0, the CLI exit
 * code / summary classifier, Markdown + `leads.json`, and the MCP fix brief never present an
 * unverified lead as a confirmed finding.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { TestContext } from 'node:test'
import { determineExitCode, projectCliFindings } from '../scripts/cli.ts'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import { projectRunFindings } from '../src/findings-view.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  UNVERIFIED_LEADS_HEADING,
  buildUnverifiedLeadsAppendix,
  buildUnverifiedLeadsDocument,
} from '../src/server/app/export/leads-export.ts'
import { exportRunReceiptBundle } from '../src/server/receipt-export.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import type { SarifBuildInput, SarifFindingInput } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'

const fixPromptUrl = pathToFileURL(
  join(import.meta.dirname, '../packages/cli/src/fix-prompt.mjs'),
).href
const { findingDisposition, formatFixPrompt, isVerifiedFinding } = (await import(fixPromptUrl)) as {
  findingDisposition: (f: Record<string, unknown>) => 'confirmed' | 'advisory' | 'unverified'
  formatFixPrompt: (detail: Record<string, unknown>) => string
  isVerifiedFinding: (f: Record<string, unknown>) => boolean
}

const ORIGIN = 'https://exports-isolation.example.test'
const LEAD_STATUSES = ['needs_review', 'pending', 'inconclusive'] as const
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const

function confirmedRow(id = 'f-confirmed'): SarifFindingInput {
  return {
    id,
    origin: ORIGIN,
    title: 'Cross-account invoice read',
    status: 'confirmed',
    severity: 'high',
    reason: 'Control denied, variant returned foreign record.',
    remediation: 'Enforce ownership.',
    evidenceIds: ['ev-1'],
    scopeRevision: 1,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    verificationTier: 'runtime_confirmed',
    endpoint: `GET ${ORIGIN}/api/invoices/42`,
    exchangeIds: ['ex-1'],
  }
}

function leadRow(i: number, rand: () => number): SarifFindingInput & Record<string, unknown> {
  const status = LEAD_STATUSES[Math.floor(rand() * LEAD_STATUSES.length)]!
  return {
    id: `lead-${i}`,
    origin: ORIGIN,
    title: `Lead ${i}`,
    status,
    severity: SEVERITIES[Math.floor(rand() * 5)]!,
    reason: 'Differential probe anomaly without kernel confirmation.',
    remediation: 'Review.',
    evidenceIds: [],
    scopeRevision: 1,
    category: i % 2 ? 'broken-access-control' : 'injection-input',
    endpoint: `POST ${ORIGIN}/api/orders/${1000 + i}`,
    exchangeIds: [`ex-lead-${i}`],
    missingFact: 'victim_anchor',
    rejectCode: 'missing_role_restriction_premise',
    witnessKind: 'differential',
  }
}

function seeded(seed: number) {
  let s = seed >>> 0
  return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32
}

function sarifInput(
  findings: readonly SarifFindingInput[],
  extra: Partial<SarifBuildInput> = {},
): SarifBuildInput {
  return {
    runId: 'run-1',
    reportVersion: 1,
    goal: 'QA',
    capabilityTier: 2,
    scopeRevision: 1,
    goalRevision: 1,
    approvedOrigins: [ORIGIN],
    findings,
    generatedAtIso: '2026-01-01T00:00:00.000Z',
    ...extra,
  }
}

test('SARIF default: results byte-identical with 0 vs 25 leads; count only in run properties', () => {
  const rand = seeded(7)
  const leads = Array.from({ length: 25 }, (_, i) => leadRow(i, rand))
  const without = buildSarifLog(sarifInput([confirmedRow()]))
  const withLeads = buildSarifLog(sarifInput([confirmedRow(), ...leads]))
  assert.equal(JSON.stringify(withLeads.runs[0]!.results), JSON.stringify(without.runs[0]!.results))
  assert.equal(JSON.stringify(withLeads.runs[0]!.tool), JSON.stringify(without.runs[0]!.tool))
  assert.equal(withLeads.runs[0]!.properties.unverifiedLeadsCount, 25)
  assert.equal(without.runs[0]!.properties.unverifiedLeadsCount, 0)
  assert.equal(withLeads.runs[0]!.properties.confirmedCount, 1)
  assert.ok(withLeads.runs[0]!.results.every(r => !String(r.ruleId).startsWith('KOVO-LEAD-')))
})

test('SARIF opt-in includeLeads: disjoint KOVO-LEAD-* review rows with level none', () => {
  const rand = seeded(11)
  const leads = Array.from({ length: 6 }, (_, i) => leadRow(i, rand))
  const log = buildSarifLog(sarifInput([confirmedRow(), ...leads], { includeLeads: true }))
  const run = log.runs[0]!
  const leadResults = run.results.filter(r => r.ruleId.startsWith('KOVO-LEAD-'))
  assert.equal(leadResults.length, 6)
  for (const r of leadResults) {
    assert.equal(r.kind, 'review')
    assert.equal(r.level, 'none')
    assert.equal(r.properties.kovo.runtimeConfirmed, false)
    assert.equal(r.properties.kovo.disposition, 'unverified')
    assert.equal(r.properties.kovo.pathTemplate, '/api/orders/{id}')
    assert.equal(r.properties.kovo.method, 'POST')
    assert.ok(!r.message.text.includes('Runtime Confirmed'))
    const rule = run.tool.driver.rules[r.ruleIndex]!
    assert.equal(rule.id, r.ruleId)
    assert.equal(rule.defaultConfiguration.level, 'none')
  }
  const failing = run.results.filter(r => r.level === 'error' || r.level === 'warning')
  assert.deepEqual(
    failing.map(r => r.properties.kovo.findingId),
    ['f-confirmed'],
  )
  assert.equal(run.properties.confirmedCount, 1)
})

test('SARIF: a confirmed status with a non-runtime verification class is a lead, never "Runtime Confirmed"', () => {
  const shadow = { ...confirmedRow('f-shadow'), verificationStatus: 'needs_review' }
  const log = buildSarifLog(sarifInput([shadow]))
  assert.equal(log.runs[0]!.results.length, 0)
  assert.equal(log.runs[0]!.properties.unverifiedLeadsCount, 1)
})

test('CLI determineExitCode routes through projectRunFindings: N leads + 0 confirmed always exit 0', () => {
  for (let seed = 1; seed <= 40; seed++) {
    const rand = seeded(seed)
    const leads = Array.from({ length: 1 + Math.floor(rand() * 30) }, (_, i) => {
      const row = leadRow(i, rand)
      return rand() < 0.3
        ? { ...row, status: 'confirmed', verificationStatus: 'needs_review', severity: 'critical' }
        : row
    })
    assert.equal(determineExitCode(leads, 'low', 'complete'), 0, `seed ${seed}`)
    const view = projectCliFindings(leads)
    assert.equal(view.counts.confirmed, 0)
    assert.equal(view.counts.reportable, 0)
  }
  assert.equal(determineExitCode([confirmedRow()], 'high', 'complete'), 2)
  assert.equal(
    determineExitCode(
      [{ ...confirmedRow(), operatorTriage: { status: 'false_positive' } } as never],
      'high',
      'complete',
    ),
    0,
  )
})

test('leads.json + Markdown appendix: unverified tuple rows, unambiguous heading, never confirmed', () => {
  const rand = seeded(3)
  const rows = [
    confirmedRow(),
    ...Array.from({ length: 3 }, (_, i) => leadRow(i, rand)),
    { ...leadRow(9, rand), status: 'dismissed' },
  ]
  const view = projectRunFindings(rows, { approvedOrigins: [ORIGIN] })
  const doc = buildUnverifiedLeadsDocument('run-1', view.items)
  assert.equal(doc.confirmed, false)
  assert.equal(doc.unverifiedLeadsCount, 3)
  assert.deepEqual(doc.leads.map(l => l.findingId).sort(), ['lead-0', 'lead-1', 'lead-2'])
  const first = doc.leads.find(l => l.findingId === 'lead-0')!
  assert.deepEqual(
    [
      first.method,
      first.pathTemplate,
      first.missingFact,
      first.rejectCode,
      first.witnessKind,
      first.exchangeIds,
    ],
    [
      'POST',
      '/api/orders/{id}',
      'victim_anchor',
      'missing_role_restriction_premise',
      'differential',
      ['ex-lead-0'],
    ],
  )
  const md = buildUnverifiedLeadsAppendix(view.items, []).join('\n')
  assert.ok(md.startsWith(UNVERIFIED_LEADS_HEADING))
  assert.equal(UNVERIFIED_LEADS_HEADING, '## Unverified Leads (Not Confirmed Findings)')
  assert.ok(!md.includes('Cross-account invoice read'))
  assert.ok(!md.includes('Lead 9'))
  assert.deepEqual(buildUnverifiedLeadsAppendix(projectRunFindings([confirmedRow()]).items, []), [])
})

test('MCP fix brief (L7): only runtime-confirmed rows say "What Kovo confirmed"', () => {
  const base = {
    id: 'f',
    runId: 'r',
    title: 'T',
    severity: 'high',
    status: 'confirmed',
    triageStatus: 'open',
    reason: 'Observed.',
    replayable: false,
    origin: ORIGIN,
  }
  assert.match(
    formatFixPrompt({ ...base, disposition: findingDisposition(base) }),
    /## What Kovo confirmed/,
  )
  for (const lead of [
    { ...base, status: 'needs_review' },
    { ...base, status: 'pending' },
    { ...base, status: 'confirmed', verificationStatus: 'needs_review' },
  ]) {
    assert.equal(isVerifiedFinding(lead), false)
    const md = formatFixPrompt({ ...lead, disposition: findingDisposition(lead) })
    assert.ok(!md.includes('What Kovo confirmed'), JSON.stringify(lead))
    assert.match(md, /Unverified lead \(not confirmed by Kovo\)/)
    assert.ok(
      !formatFixPrompt(lead).includes('What Kovo confirmed'),
      'fallback derives disposition from the row',
    )
  }
  const advisory = { ...base, status: 'static_verified' }
  assert.ok(!formatFixPrompt(advisory).includes('What Kovo confirmed'))
})

function tempStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-export-leads-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch {
      /* closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function httpSpec(title: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'r',
    impact: 'i',
    remediation: 'm',
    recheckInstructions: 'c',
    assertionsJq: '.status == 200',
    spaCatchallControl: false,
    steps: [
      {
        id: 'probe-1',
        role: 'probe',
        description: 'd',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/r/1',
          followRedirects: false,
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

test('L1: exportRunReceiptBundle never signs a non-confirmed row even when a receipt is persisted', t => {
  const store = tempStore(t)
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'L1',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const created = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'QA', capabilityTier: 2 }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    saveProject: true,
    capabilityTier: 2,
  })
  const run = store.run(created.id)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'W', 'Verify')
  const confirmedDiff: InlineVerifyFeedback = {
    verdict: 'confirmed',
    verificationTier: 'runtime_confirmed',
    controlPassed: true,
    assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
    stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 48 }],
    retriesRemaining: 0,
  }
  const specIds: string[] = []
  for (const [status, title] of [
    ['confirmed', 'Confirmed'],
    ['needs_review', 'Lead'],
  ] as const) {
    const id = randomUUID()
    const spec = store.createReplaySpec(
      run,
      worker,
      id,
      httpSpec(title),
      [ORIGIN],
      status === 'confirmed'
        ? { verifiedInline: true, lastVerificationDiff: confirmedDiff }
        : { verifiedInline: false },
    )
    specIds.push(spec.id)
    store.upsertChainFinding(
      run,
      asset.id,
      {
        id,
        origin: ORIGIN,
        title,
        status,
        severity: 'high',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        reason: 'r',
        remediation: 'm',
        evidenceIds: [],
        scopeRevision: run.scopeRevision,
        fingerprintHash: `fp-${id}`,
      } satisfies Finding,
      spec.id,
      [ORIGIN],
    )
  }
  const receipt = {
    receipt: {
      vulnClass: 'bola',
      target: { origin: ORIGIN },
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'd',
    },
    verification: {
      confirmed: true,
      vulnClass: 'bola',
      rule: 'r',
      reason: 'r',
      observed: 'o',
      expected: 'e',
    },
  }
  store.flushNow()
  for (const id of specIds)
    store.client
      .prepare('UPDATE replay_specs SET proof_receipt = ? WHERE id = ?')
      .run(JSON.stringify(receipt), id)

  const detail = store.runDetail(run.id)
  const leadId = detail.findings.find(f => f.title === 'Lead')!.id
  assert.equal(detail.findings.find(f => f.id === leadId)!.status, 'needs_review')
  const bundle = exportRunReceiptBundle(store, run.id, {
    signing: { algorithm: 'hmac-sha256', secret: 'export-lead-l1-test-secret' },
  })
  const ids = bundle.payload.records.map(r => r.findingId)
  assert.ok(!ids.includes(leadId), 'needs_review lead with a persisted receipt must not be signed')
  assert.ok(bundle.payload.records.every(r => r.disposition === 'confirmed'))
})
