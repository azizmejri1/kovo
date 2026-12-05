import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as appendix from '../src/server/app/export/report-export-appendix.ts'
import * as composite from '../src/server/app/export/report-export-composite.ts'
import * as context from '../src/server/app/export/report-export-context.ts'
import * as evidence from '../src/server/app/export/report-export-evidence.ts'
import * as finding from '../src/server/app/export/report-export-finding.ts'
import * as gaps from '../src/server/app/export/report-export-gaps.ts'
import * as markdown from '../src/server/app/export/report-export-markdown.ts'
import * as summary from '../src/server/app/export/report-export-summary.ts'
import * as receiptExport from '../src/server/receipt-export.ts'
import type { PortableCompositeReceiptRecord } from '../src/server/receipt-export.ts'
import * as facade from '../src/server/report-export.ts'

const portableRecord = (): PortableCompositeReceiptRecord => ({
  chainId: 'chain-split-1',
  findingId: null,
  title: 'Split <check> chain',
  severity: 'high',
  cwe: 'CWE-284',
  terminalVulnClass: 'broken_access_control',
  replayMode: 'fresh_clean_replay',
  confirmed: true,
  modeBVerified: false,
  verificationReason: null,
  hopCount: 2,
  hops: [
    {
      hopId: 'hop_1',
      order: 1,
      surface: 'http',
      actor: 'member_a',
      origin: 'https://app.example.test',
      method: 'GET',
      pathAndQuery: '/a',
      param: null,
      claimedDelta: 'mint handle',
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [],
      producedCapabilities: [],
      consumedCapabilities: [],
      entityId: null,
    },
    {
      hopId: 'hop_2',
      order: 2,
      surface: 'http',
      actor: null,
      origin: 'https://app.example.test',
      method: 'POST',
      pathAndQuery: '/b',
      param: null,
      claimedDelta: 'use handle',
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [],
      producedCapabilities: [],
      consumedCapabilities: [],
      entityId: null,
    },
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      verified: true,
      bindingDetail: { capabilityHandle: 'cap-1', valueDigest: '0123456789abcdef0123456789abcdef' },
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    claimedImpact: 'cross-actor write',
    preChainControlExchangeIds: [],
    postChainReadbackExchangeIds: [],
    modeAFailureExchangeId: null,
  },
  patchBrokeHopId: null,
  patchRetestVerdict: null,
  transcriptSlices: [],
  recordSha256: 'f'.repeat(64),
})

describe('report-export module split', () => {
  test('facade keeps its public export surface and re-exports receipt-bundle helpers by identity', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'exportReportMarkdown',
      'exportRunReceiptBundle',
      'formatCompositeChainMarkdown',
      'snapshotReportCoverageGaps',
      'verifyProofReceiptBundle',
    ])
    assert.equal(facade.exportRunReceiptBundle, receiptExport.exportRunReceiptBundle)
    assert.equal(facade.verifyProofReceiptBundle, receiptExport.verifyProofReceiptBundle)
  })

  test('sub-modules expose the decomposed renderer steps', () => {
    const fns: Array<[Record<string, unknown>, string[]]> = [
      [markdown, ['inline', 'linkTo', 'scrubMarkdownText', 'codeSpan']],
      [composite, ['renderCompositeChainMarkdown']],
      [gaps, ['filterCoverageGapsAsOfReport']],
      [context, ['loadReportExportContext', 'projectReportFindingsView']],
      [evidence, ['createReportEvidenceRegistry']],
      [finding, ['appendFindingMarkdown']],
      [summary, ['buildReportHeaderLines', 'appendReportFindingSections']],
      [appendix, ['appendRemediationSections', 'appendCoverageAndEvidenceSections']],
    ]
    for (const [mod, names] of fns) {
      for (const name of names) assert.equal(typeof mod[name], 'function', name)
    }
    assert.equal(markdown.evidenceLabels.replay, 'Zero-LLM replay verification')
  })

  test('formatCompositeChainMarkdown normalizes then delegates to the composite renderer', () => {
    assert.equal(facade.formatCompositeChainMarkdown([]), '')
    const record = portableRecord()
    const viaFacade = facade.formatCompositeChainMarkdown([record], { zdr: false })
    assert.equal(viaFacade, composite.renderCompositeChainMarkdown([record], [], false))
    assert.match(viaFacade, /^## Multi-Hop Causal Chains/)
    assert.match(viaFacade, /Split &lt;check&gt; chain/)
    assert.match(viaFacade, /\[Mode-A Verified\]/)
    assert.match(viaFacade, /Hop 1 \(`hop_1`\) -> Hop 2 \(`hop_2`\) -> \*\*Terminal Impact\*\*/)
    assert.match(viaFacade, /digest `0123456789abcdef\.\.\.`/)
  })

  test('markdown primitives escape inline copy and link numbered evidence', () => {
    assert.equal(markdown.inline('a  <b>\n*c*', []), 'a &lt;b&gt; \\*c\\*')
    assert.equal(markdown.codeSpan('x`y\nz', [], false), '`x y z`')
    assert.equal(
      markdown.linkTo({ number: 3, origin: 'https://app.example.test' }),
      '[Evidence 3](#evidence-3)',
    )
  })
})
