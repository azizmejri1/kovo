/**
 * SSRF / outbound-fetch and file-boundary / path-traversal Mode D routing (hermetic, <5s, no network):
 *   (a) blueprint briefs, Tier-0 hypothesis-unit recipes and unit sink dossiers teach `ctx.prove.oob` (readback /
 *       IMDS boundary tier) and `ctx.prove.fileBoundary` instead of the legacy Mode B `run_sandbox_script` path;
 *   (b) an `oob_external_blind_webhook_only` rejection keeps that exact `failedStage` (never `receipt_unbuildable` /
 *       `baseline_unhealthy`) and carries the Mode D `ctx.prove.oob` pivot hint;
 *   (c) unrelated classes keep their existing routing (0 FP: no boundary recipe on an AuthZ / query-diff unit).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HIGH_IMPACT_KIND_META } from '../src/server/discovery/audit/sink-high-impact-families.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { buildUnitSinkDossier } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { hypothesisUnitModuleOf } from '../src/server/engine/swarm-blackboard.ts'
import {
  blueprintBrief,
  boundaryProveRecipeOf,
  fileBoundaryProveRecipe,
  hypothesisUnitRecipe,
  ssrfProveRecipe,
} from '../src/server/engine/swarm-unit-planning.ts'
import {
  OOB_BLIND_WEBHOOK_PIVOT_HINT,
  oobBoundaryStageOf,
  withOobBoundaryPivot,
} from '../src/server/engine/verify-reject-telemetry.ts'

const ORIGIN = 'http://127.0.0.1:9'
const LEGACY_MODE_B = /prove it live with a control vs\. variant run_sandbox_script/

const blueprint = (vulnClass: string, oracleId?: string): string =>
  blueprintBrief({
    vulnClass,
    ...(oracleId ? { oracleId } : {}),
    origin: ORIGIN,
    method: 'POST',
    endpoint: '/api/imports/fetch',
    sinkFile: 'src/imports/fetch.ts',
    emittedBy: 'auditor-1',
  })

describe('ssrf / file-boundary Mode D recipes', () => {
  it('the ssrf recipe is ctx.prove.oob with readback / IMDS and never the blind sandbox mint', () => {
    const r = ssrfProveRecipe()
    for (const token of [
      'ctx.prove.oob',
      '{{readbackJsonUrl}}',
      'readback:',
      '{{imdsUrl}}',
      'oracle: "ssrf"',
    ])
      assert.ok(r.includes(token), token)
    assert.match(r, /omit scriptRunId and exchangeIds/)
    assert.match(r, /never ctx\.oob\.mint\(\)/)
  })

  it('the file-boundary recipe is ctx.prove.fileBoundary with the lab FS sentinel', () => {
    const r = fileBoundaryProveRecipe()
    for (const token of [
      'ctx.prove.fileBoundary',
      '{{sentinelPath}}',
      'out_of_root_read',
      'archive_slip',
    ])
      assert.ok(r.includes(token), token)
  })

  it('resolves labels structurally (oracle, family, kind, sink class) and leaves other classes alone', () => {
    for (const label of [
      'ssrf',
      'SSRF via ctx.prove.oob',
      'outbound_fetch',
      'outbound_ssrf',
      'outbound_ssrf_sink',
    ])
      assert.equal(boundaryProveRecipeOf(label), ssrfProveRecipe(), label)
    assert.equal(
      boundaryProveRecipeOf(HIGH_IMPACT_KIND_META.outbound_fetch_url[1]),
      ssrfProveRecipe(),
    )
    assert.equal(boundaryProveRecipeOf('outbound_fetch_url'), ssrfProveRecipe())
    for (const label of [
      'file_boundary',
      'path_traversal',
      'Zip-Slip',
      'path_archive_write',
      'path_archive',
    ])
      assert.equal(boundaryProveRecipeOf(label), fileBoundaryProveRecipe(), label)
    for (const label of [
      'sqli_boolean',
      'idor',
      'xxe',
      'auth_state_machine',
      'ssti',
      '',
      undefined,
    ])
      assert.equal(boundaryProveRecipeOf(label), null, String(label))
  })
})

describe('blueprint briefs and Tier-0 hunter recipes', () => {
  it('ssrf / outbound_fetch blueprints route to Mode D ctx.prove.oob, not Mode B', () => {
    for (const brief of [
      blueprint('ssrf'),
      blueprint('outbound_fetch'),
      blueprint('injection', 'ssrf'),
    ]) {
      assert.ok(brief.includes(ssrfProveRecipe()))
      assert.doesNotMatch(brief, LEGACY_MODE_B)
      assert.doesNotMatch(brief, /submit the scriptRunId/)
    }
  })

  it('file_boundary / path_traversal blueprints route to Mode D ctx.prove.fileBoundary', () => {
    for (const brief of [
      blueprint('path_traversal'),
      blueprint('file_boundary'),
      blueprint('lfi'),
    ]) {
      assert.ok(brief.includes(fileBoundaryProveRecipe()))
      assert.doesNotMatch(brief, LEGACY_MODE_B)
    }
  })

  it('unrelated blueprint classes keep the legacy brief (0 FP)', () => {
    assert.match(blueprint('idor'), LEGACY_MODE_B)
  })

  it('hyp/* units of outbound / path sinks carry the matching recipe', () => {
    assert.equal(
      hypothesisUnitRecipe('outbound_ssrf', new Set(['outbound_ssrf_sink'])),
      ` ${ssrfProveRecipe()}`,
    )
    assert.equal(
      hypothesisUnitRecipe('high_impact', new Set(['outbound_fetch_url'])),
      ` ${ssrfProveRecipe()}`,
    )
    assert.equal(
      hypothesisUnitRecipe('high_impact', new Set(['path_archive_write'])),
      ` ${fileBoundaryProveRecipe()}`,
    )
    assert.equal(hypothesisUnitRecipe('orm_tenant_scope', new Set(['unscoped_orm_access'])), '')
  })
})

describe('unit sink dossiers', () => {
  const hyp = (
    id: string,
    kind: string,
    family: string,
    oracle: string,
    line: number,
  ): CompiledSinkHypothesis => ({
    id,
    family: family as CompiledSinkHypothesis['family'],
    kind: kind as CompiledSinkHypothesis['kind'],
    file: 'src/imports/fetch.ts',
    line,
    entrypointFile: 'src/imports/routes.ts',
    entrypointLine: 10,
    entrypointKind: 'http',
    operationKey: 'http:POST /api/imports/fetch',
    hops: 1,
    unboundParams: ['url'],
    codeSlice: '',
    suggestedOracle: oracle,
    summary: 'caller input reaches a sink',
  })
  const dossierOf = (hyps: CompiledSinkHypothesis[]) =>
    buildUnitSinkDossier(
      buildAppKnowledgeIndex({
        routes: [],
        staticSurface: { routeIr: [], sinkHypotheses: hyps, serverActions: { sourceOnly: [] } },
      }),
      { module: hypothesisUnitModuleOf(hyps[0]!), origin: ORIGIN },
    )

  it('an outbound_ssrf unit dossier carries the ctx.prove.oob recipe once', () => {
    const a = hyp('h_ssrf_1', 'outbound_ssrf_sink', 'outbound_ssrf', 'ssrf', 40)
    const d = dossierOf([a, { ...a, id: 'h_ssrf_2', line: 48 }])
    assert.equal(d.listed, 2)
    assert.equal(d.text.split(`prove recipe: ${ssrfProveRecipe()}`).length - 1, 1)
  })

  it('a high_impact unit renders each boundary recipe once per shape (ssrf + file boundary)', () => {
    const ssrf = hyp('h_hi_ssrf', 'outbound_fetch_url', 'high_impact', 'ssrf', 40)
    const file = hyp('h_hi_path', 'path_archive_write', 'high_impact', 'path_traversal', 60)
    const d = dossierOf([ssrf, file, { ...file, id: 'h_hi_path_2', line: 70 }])
    assert.equal(d.text.split(`prove recipe: ${ssrfProveRecipe()}`).length - 1, 1)
    assert.equal(d.text.split(`prove recipe: ${fileBoundaryProveRecipe()}`).length - 1, 1)
    assert.doesNotMatch(d.text, /run_sandbox_script scriptRunId to verify_finding/)
  })
})

describe('oob_external_blind_webhook_only stage preservation', () => {
  const receiptReason =
    'oob_external_blind_webhook_only: no K4 boundary tier (readback / IMDS) on the carrier.'

  for (const failedStage of ['receipt_unbuildable', 'baseline_unhealthy', 'claims_missing']) {
    it(`a ${failedStage} relabel keeps the exact boundary stage + Mode D pivot`, () => {
      const verdict = {
        reason: failedStage,
        rejectedBy: 'receipt',
        detail: `Host proof rejected: ${receiptReason}`,
      }
      const out = withOobBoundaryPivot(
        {
          codes: { failedStage, rejectedBy: 'receipt' },
          diag: { usageHint: 'generic' },
          adj: null,
        },
        [verdict, null, 'kernel rejected script'],
      )
      assert.deepEqual(out.codes, {
        failedStage: 'oob_external_blind_webhook_only',
        rejectedBy: 'receipt',
      })
      assert.equal(out.diag.usageHint, OOB_BLIND_WEBHOOK_PIVOT_HINT)
      assert.equal(out.adj, null)
    })
  }

  it('an adjudicated rejection carrying the code gets the pivot as its recovery hint', () => {
    const adj = { reason: receiptReason, rejectedBy: 'oob_custody', recoveryHint: 'generic' }
    const out = withOobBoundaryPivot(
      {
        codes: { failedStage: 'transcript_adjudication_rejected', rejectedBy: 'oob_custody' },
        diag: {},
        adj,
      },
      [{ reason: 'receipt_unbuildable' }, adj, receiptReason],
    )
    assert.equal(out.codes.failedStage, 'oob_external_blind_webhook_only')
    assert.equal(out.adj?.recoveryHint, OOB_BLIND_WEBHOOK_PIVOT_HINT)
  })

  it('the pivot hint names ctx.prove.oob + readbackJsonUrl + readback + imdsUrl within the 320-char bound', () => {
    for (const token of ['ctx.prove.oob', '{{readbackJsonUrl}}', 'readback:', '{{imdsUrl}}'])
      assert.ok(OOB_BLIND_WEBHOOK_PIVOT_HINT.includes(token), token)
    assert.ok(OOB_BLIND_WEBHOOK_PIVOT_HINT.length <= 320)
  })

  it('never fires on other rejections or embedded sub-tokens (0 FP)', () => {
    const rejection = {
      codes: { failedStage: 'receipt_unbuildable', rejectedBy: 'receipt' },
      diag: {},
      adj: null,
    }
    const fields = [{ reason: 'receipt_unbuildable', detail: 'oob_missing_inert_control' }, null, 7]
    assert.equal(withOobBoundaryPivot(rejection, fields), rejection)
    assert.equal(oobBoundaryStageOf(['xoob_external_blind_webhook_only_y']), null)
  })
})
