// Confirmed-vs-leads non-inflation guard (fast, pure): unverified leads never reach a severity tally,
// the Overview confirmed chart, the confidence ratio or a run-list "findings" total, and persisted
// (Wave 1) lead records are normalized fail-closed.
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildVerdict } from '../src/components/run/model.ts'
import type { Detail, FindingRow } from '../src/components/run/model.ts'
import { projectRunFindings } from '../src/findings-view.ts'
import {
  confirmedLeadsLabel,
  openLeadCount,
  projectRunLeads,
  runLeadsCount,
} from '../src/report-summary.ts'

const ORIGIN = 'https://app.leads-projection.example'

function row(
  id: string,
  status: string,
  severity: string,
  extra: Record<string, unknown> = {},
): FindingRow {
  return {
    id,
    origin: ORIGIN,
    title: `Finding ${id}`,
    status,
    severity,
    reason: 'r',
    remediation: 'fix',
    evidenceIds: [],
    scopeRevision: 1,
    category: 'broken-access-control',
    cwe: `CWE-${id.length}${id.charCodeAt(id.length - 1)}`,
    ...extra,
  } as unknown as FindingRow
}

const ROWS: FindingRow[] = [
  row('c1', 'confirmed', 'high', { verificationTier: 'runtime_confirmed' }),
  row('c2', 'confirmed', 'medium', { verificationTier: 'runtime_confirmed' }),
  row('l1', 'needs_review', 'critical', {
    rejectCode: 'missing_role_restriction_premise',
    missingFact: 'victim_anchor',
    exchangeIds: ['x1', 'x1', 'x2'],
  }),
  row('l2', 'pending', 'critical'),
  row('l3', 'inconclusive', 'high'),
]

function detail(status: string): Detail {
  return {
    run: {
      id: 'run-leads',
      status,
      phase: status === 'complete' ? 'complete' : 'investigation',
      approved: ['a1'],
      candidates: [{ id: 'a1', origin: ORIGIN }],
    },
    approvals: [],
    coverageEntries: [],
    facts: [],
  } as unknown as Detail
}

test('bySeverity counts confirmed + advisory only; unverified leads never inflate a severity tally', () => {
  const c = projectRunFindings(ROWS, { approvedOrigins: [ORIGIN] }).counts
  assert.equal(c.confirmed, 2)
  assert.equal(c.unverified, 3)
  assert.equal(
    Object.values(c.bySeverity).reduce((a, b) => a + b, 0),
    2,
  )
  assert.equal(c.bySeverity.critical, 0, 'critical leads must not reach bySeverity')
  assert.deepEqual(c.bySeverity, c.byConfirmedSeverity)
})

test('verdict: confirmed chart = 2, leads = 3 disclosed apart, confidence ratio ignores leads', () => {
  const v = buildVerdict(detail('complete'), ROWS, false)
  assert.equal(v.confirmed, 2)
  assert.equal(
    Object.values(v.confirmedBySeverity).reduce((a, b) => a + b, 0),
    2,
  )
  assert.equal(v.openLeads, 3)
  assert.equal(v.leads.length, 3)
  assert.equal(v.conf.word, 'High', 'leads never lower the confirmed confidence')
  assert.match(v.conf.text, /2 of 2 reportable findings confirmed/)
  assert.match(v.conf.text, /3 unverified leads not counted/)
  assert.ok(v.conf.seg.every(([, , label]) => label === 'Confirmed' || label === 'Static advisory'))
  assert.equal(v.worst?.status, 'confirmed')
  assert.doesNotMatch(`${v.hed} ${v.dek ?? ''}`, /\b5\b|five/i)
})

test('verdict: 0 confirmed + 3 leads → empty confirmed chart, no lead headlines as "worst"', () => {
  const leadsOnly = ROWS.filter(r => r.status !== 'confirmed')
  for (const status of ['complete', 'running']) {
    const v = buildVerdict(detail(status), leadsOnly, false)
    assert.equal(v.confirmed, 0)
    assert.equal(
      Object.values(v.confirmedBySeverity).reduce((a, b) => a + b, 0),
      0,
    )
    assert.equal(v.openLeads, 3)
    assert.equal(
      v.worst,
      null,
      `${status}: an unverified lead never stands in as the worst finding`,
    )
    assert.doesNotMatch(v.hed, /three findings|3 findings/i)
  }
})

test('lead projection: structured codes, deduped trace, operator-dismissed, persisted Wave 1 records fail-closed', () => {
  const leads = projectRunLeads({
    leads: [
      {
        id: 'p1',
        title: 'Persisted lead',
        findingId: 'l2',
        origin: ORIGIN,
        reasonCode: 'oast_callback',
        trace: [{ exchangeId: 'x9' }],
        state: 'open',
      },
      { id: '', title: 'no id' },
      { title: 'missing id' },
      'garbage',
      null,
    ],
    findings: ROWS,
    dismissedFindingIds: new Set(['l3']),
  })
  assert.deepEqual(
    leads.map(l => l.id).sort(),
    ['finding:l1', 'finding:l3', 'p1'],
    'persisted lead covers l2; confirmed rows are never leads',
  )
  const l1 = leads.find(l => l.id === 'finding:l1')!
  assert.equal(l1.rejectCode, 'missing_role_restriction_premise')
  assert.equal(l1.missingFact, 'victim_anchor')
  assert.equal(l1.witnessKind, null)
  assert.deepEqual(l1.trace, [{ exchangeId: 'x1' }, { exchangeId: 'x2' }])
  assert.equal(leads.find(l => l.id === 'p1')?.rejectCode, 'oast_callback')
  assert.equal(leads.at(-1)?.state, 'dismissed', 'dismissed leads sort last')
  assert.equal(openLeadCount(leads), 2)
})

test('run-list label never folds leads into a findings total; leadsCount read defensively', () => {
  assert.equal(confirmedLeadsLabel(2, 0), '2 confirmed')
  assert.equal(confirmedLeadsLabel(0, 3), '0 confirmed · 3 leads')
  assert.equal(confirmedLeadsLabel(2, 1), '2 confirmed · 1 lead')
  assert.equal(runLeadsCount({}), 0)
  assert.equal(runLeadsCount({ leadsCount: 4 }), 4)
  for (const bad of [null, -1, Number.NaN, '3']) assert.equal(runLeadsCount({ leadsCount: bad }), 0)
})
