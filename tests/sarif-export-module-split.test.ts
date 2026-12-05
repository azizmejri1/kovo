/**
 * `sarif-export.ts` is a backward-compatible facade over cohesive `app/export/sarif-export-*.ts`
 * siblings (types, rules, redact, code-flows, results, coverage, store). These checks pin the
 * facade's public runtime surface, prove re-exports are the sibling-owned bindings, and smoke the
 * lifted result/coverage/code-flow builders through the facade. Layer/cycle rules are enforced by
 * the static gates.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/sarif-export.ts'
import type {
  ExportReportSarifOptions,
  SarifArtifactChange,
  SarifArtifactLocation,
  SarifBuildInput,
  SarifCodeFlow,
  SarifCodeFlowOptions,
  SarifCodeLocation,
  SarifCompositeReceiptInput,
  SarifCoverageInput,
  SarifFindingInput,
  SarifFix,
  SarifLocation,
  SarifLog,
  SarifPatchInput,
  SarifRegion,
  SarifReportingDescriptor,
  SarifResult,
  SarifRun,
  SarifSuppression,
  SarifThreadFlow,
  SarifThreadFlowLocation,
} from '../src/server/sarif-export.ts'
import * as rules from '../src/server/app/export/sarif-export-rules.ts'
import * as redactMod from '../src/server/app/export/sarif-export-redact.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type SarifExportFacadeTypes = [
  ExportReportSarifOptions,
  SarifArtifactChange,
  SarifArtifactLocation,
  SarifBuildInput,
  SarifCodeFlow,
  SarifCodeFlowOptions,
  SarifCodeLocation,
  SarifCompositeReceiptInput,
  SarifCoverageInput,
  SarifFindingInput,
  SarifFix,
  SarifLocation,
  SarifLog,
  SarifPatchInput,
  SarifRegion,
  SarifReportingDescriptor,
  SarifResult,
  SarifRun,
  SarifSuppression,
  SarifThreadFlow,
  SarifThreadFlowLocation,
]

/** The pre-split module's runtime export surface. */
const FACADE_VALUE_EXPORTS = [
  'buildSarifLog',
  'canonicalRuleId',
  'compositeReceiptsToSarifCodeFlows',
  'exportReportSarif',
]

const ORIGIN = 'https://app.example.test'

function finding(overrides: Partial<SarifFindingInput> = {}): SarifFindingInput {
  return {
    id: 'finding-split-1',
    origin: ORIGIN,
    title: 'Missing object-level authorization',
    severity: 'high',
    status: 'confirmed',
    reason: 'Peer persona read another tenant record.',
    impact: 'Cross-tenant read.',
    remediation: 'Enforce tenant ownership on lookup.',
    recheck: 'Replay the control vs. variant pair.',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    endpoint: '/api/items/1',
    exchangeIds: ['ex-1', 'ex-unapproved'],
    receiptId: 'receipt-1',
    ...overrides,
  } as SarifFindingInput
}

function buildInput(overrides: Partial<SarifBuildInput> = {}): SarifBuildInput {
  return {
    runId: 'run-split-1',
    reportVersion: 1,
    goal: 'split parity',
    capabilityTier: 2,
    scopeRevision: 1,
    goalRevision: 1,
    approvedOrigins: [ORIGIN],
    findings: [finding()],
    approvedExchangeIds: new Set(['ex-1']),
    generatedAtIso: '2026-12-04T00:00:00.000Z',
    ...overrides,
  }
}

describe('sarif-export facade split', () => {
  test('facade keeps the exact pre-split runtime export surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('re-exports are the sibling-owned bindings, not copies', () => {
    assert.equal(facade.canonicalRuleId, rules.canonicalRuleId)
  })

  test('rule taxonomy maps explicit CWE, check ids, categories and the fallback', () => {
    assert.deepEqual(rules.canonicalRuleId(finding({ category: undefined })), {
      id: 'CWE-639',
      name: 'CWE-639',
      cweNumber: '639',
    })
    const hsts = rules.canonicalRuleId(
      finding({ cwe: undefined, category: undefined, check: { id: 'hsts' } as never }),
    )
    assert.equal(hsts.id, 'CWE-319')
    const fallback = rules.canonicalRuleId(finding({ cwe: undefined, category: undefined }))
    assert.equal(fallback.id, 'CWE-693')
    assert.equal(rules.severityToSarifLevel('critical'), 'error')
    assert.equal(rules.severityToSarifLevel('medium'), 'warning')
    assert.equal(rules.severityToSarifLevel('low'), 'note')
  })

  test('patch diffs become artifact changes; unparseable diffs fall back to codeLocations', () => {
    const patch: SarifPatchInput = {
      id: 'patch-0001',
      findingId: 'finding-split-1',
      repo: 'acme/app',
      status: 'approved',
      diff: '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -2,1 +2,1 @@\n-old\n+new\n',
    }
    const changes = redactMod.parseArtifactChangesFromPatch(patch, [])
    assert.equal(changes.length, 1)
    assert.equal(changes[0]!.artifactLocation.uri, 'src/a.ts')
    assert.equal(changes[0]!.replacements[0]!.insertedContent.text, 'new\n')
    const fallback = redactMod.parseArtifactChangesFromPatch(
      { ...patch, diff: '', fixAfter: 'fixed', codeLocations: [{ file: 'b.ts', startLine: 4 }] },
      [],
    )
    assert.deepEqual(fallback[0]!.replacements[0]!.deletedRegion, { startLine: 4, endLine: 4 })
  })

  test('buildSarifLog emits failing results, approved fixes and non-failing coverage rows', () => {
    const log = facade.buildSarifLog(
      buildInput({
        patches: [
          {
            id: 'patch-0001-abcdef',
            findingId: 'finding-split-1',
            repo: 'acme/app',
            status: 'approved',
            diff: '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -2,1 +2,1 @@\n-old\n+new\n',
          },
        ],
        coverageEntries: [
          {
            origin: ORIGIN,
            category: 'auth-identity',
            status: 'ruled_out',
            summary: 'Session rotation enforced.',
          },
          {
            origin: 'https://out-of-scope.test',
            category: 'auth-identity',
            status: 'reported',
            summary: 'x',
          },
        ],
      }),
    )
    const run = log.runs[0]!
    assert.equal(log.version, '2.1.0')
    assert.equal(run.results.length, 2)
    const [fail, coverage] = run.results
    assert.equal(fail!.kind, 'fail')
    assert.equal(fail!.level, 'error')
    assert.equal(fail!.ruleId, 'CWE-639')
    assert.equal(run.tool.driver.rules[fail!.ruleIndex]!.id, 'CWE-639')
    assert.deepEqual(fail!.properties.kovo.exchangeIds, ['ex-1'])
    assert.equal(fail!.fixes?.length, 1)
    assert.match(fail!.fixes![0]!.description.text, /patch-00/)
    assert.equal(coverage!.kind, 'pass')
    assert.equal(coverage!.level, 'none')
    assert.equal(run.tool.driver.rules[coverage!.ruleIndex]!.id, 'KOVO-COVERAGE-auth-identity')
    assert.equal(run.properties.confirmedCount, 1)
    assert.equal(run.properties.suppressedCount, 0)
  })

  test('operator triage suppresses the result and bumps suppressedCount', () => {
    const log = facade.buildSarifLog(
      buildInput({
        findings: [
          finding({
            operatorTriage: { status: 'false_positive', notes: 'benign', updatedAt: 0 } as never,
          }),
        ],
      }),
    )
    const run = log.runs[0]!
    assert.equal(run.properties.suppressedCount, 1)
    const suppressed = run.results.find(r => r.suppressions)
    assert.equal(suppressed?.suppressions?.[0]?.status, 'accepted')
  })

  test('compositeReceiptsToSarifCodeFlows keeps the empty-input fast path', () => {
    assert.deepEqual(facade.compositeReceiptsToSarifCodeFlows([]), [])
  })

  test('redactDeep scrubs nested strings and drops undefined keys', () => {
    const secret = 'sk-split-secret-value-0001'
    const out = redactMod.redactDeep({ a: [`token ${secret}`], b: undefined, c: 3 }, [
      { value: secret, placeholder: '[redacted:test]' },
    ])
    assert.deepEqual(Object.keys(out), ['a', 'c'])
    assert.ok(!JSON.stringify(out).includes(secret))
  })
})
