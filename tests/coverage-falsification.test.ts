/**
 * Coverage-loop ground-truth falsification harness: a genuine cross-app lift certifies (CLI exit 0), while a
 * held-out regression, one clean-twin FP, a runtime non-Flash provider call, above-ceiling spend, or an
 * incomplete ground-truth stage ledger each falsify it fail-closed; per-stage loss deltas are conserved.
 * Hermetic: synthetic manifest, ground truth, and scorecards in temp files; one empty read-only sqlite.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, Fn>
const lib = await load('scripts/lib/coverage-falsification.mjs')
const compiler = await load('scripts/lib/coverage-cluster-compiler.mjs')
const cli = await load('scripts/coverage-gt-cert.mjs')

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'coverage-falsification-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const entry = (cohort: string) => ({ cohort, assignedAt: '2026-12-01T00:00:00.000Z' })
const MANIFEST = {
  schema: 'kovo.oss-corpus-manifest/v1',
  heldOutPct: 20,
  repos: {
    'acme/widgethub': entry('train'),
    'globex/ledgerly': entry('train'),
    'umbrella/vaultkeep': entry('held_out_sealed'),
    'hooli/nucleus': entry('held_out_cve'),
    'acme/widgethub-twin': { ...entry('clean_twin'), cleanTwinOf: 'acme/widgethub' },
  },
}

const gt = (id: string, repo: string, pathTemplate: string) => ({
  schema: 'kovo.ground-truth/v2',
  id,
  repo,
  vulnClass: 'broken_access',
  status: 'kernel_confirmed',
  method: 'GET',
  pathTemplate,
  oracleId: 'tenancy',
  receipts: { mode: 'internal', coldBoots: 2, vulnPass: [true, true], patchedFail: [true, true] },
})
const GT = {
  w1: gt('gt-w1', 'acme/widgethub', '/api/widgets/:id'),
  w2: gt('gt-w2', 'acme/widgethub', '/api/boards/:id'),
  l1: gt('gt-l1', 'globex/ledgerly', '/api/ledgers/:id'),
  v1: gt('gt-v1', 'umbrella/vaultkeep', '/api/vaults/:id'),
  n1: gt('gt-n1', 'hooli/nucleus', '/api/nodes/:id'),
}
const GROUND_TRUTH = Object.values(GT)

type Gt = ReturnType<typeof gt>
const converted = (r: Gt) =>
  compiler.classifyGroundTruthLoss(r, {
    confirmed: [{ method: 'GET', pathTemplate: r.pathTemplate, oracleId: 'tenancy' }],
  })
const noReach = (r: Gt) =>
  compiler.classifyGroundTruthLoss(r, {
    staticRows: [{ method: 'GET', pathTemplate: r.pathTemplate }],
    schedulerUnits: [{ method: 'GET', pathTemplate: r.pathTemplate, status: 'completed' }],
  })
const staticMiss = (r: Gt) => compiler.classifyGroundTruthLoss(r, {})

const FLASH = 'deepseek/deepseek-v4.1-flash-1017'
const row = (target: string, confirmed: number | null, gapDiffs: unknown[] | null, over = {}) => ({
  target,
  twin: false,
  confirmed,
  costUsd: 6.5,
  providerCalls: [{ model: FLASH, calls: 40 }],
  ...(gapDiffs ? { gapDiffs } : {}),
  ...over,
})
const twinRow = (confirmed: number | null, over = {}) =>
  row('widgethub', confirmed, null, { twin: true, ...over })

const BEFORE = {
  perTarget: [
    row('widgethub', 1, [converted(GT.w1), staticMiss(GT.w2)]),
    row('ledgerly', 0, [noReach(GT.l1)]),
    row('vaultkeep', 1, [converted(GT.v1)]),
    row('nucleus', 0, [staticMiss(GT.n1)]),
    twinRow(0),
  ],
}
type Over = { held?: number; twin?: number | null; rows?: Record<string, object> }
const afterCard = ({ held = 1, twin = 0, rows = {} }: Over = {}) => ({
  perTarget: [
    row('widgethub', 2, [converted(GT.w1), converted(GT.w2)], rows.widgethub),
    row('ledgerly', 1, [converted(GT.l1)], rows.ledgerly),
    row('vaultkeep', held, [held ? converted(GT.v1) : noReach(GT.v1)], rows.vaultkeep),
    row('nucleus', 0, [staticMiss(GT.n1)], rows.nucleus),
    twinRow(twin, rows.twin),
  ],
})
const evaluate = (after: unknown, before: unknown = BEFORE) =>
  lib.evaluateCoverageLift({ before, after, groundTruth: GROUND_TRUTH, manifest: MANIFEST })

const writeJson = (name: string, doc: unknown) => {
  const p = join(ROOT, name)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, JSON.stringify(doc))
  return p
}
const MANIFEST_PATH = writeJson('manifest.json', MANIFEST)
const GT_PATH = join(ROOT, 'gt', 'ledger.jsonl')
mkdirSync(dirname(GT_PATH), { recursive: true })
writeFileSync(GT_PATH, GROUND_TRUTH.map(r => `${JSON.stringify(r)}\n`).join(''))

async function runCli(before: string, after: string, extra: string[] = []) {
  let stdout = ''
  const args = ['--before', before, '--after', after, '--ground-truth', dirname(GT_PATH)]
  const code = await cli.main([...args, '--manifest', MANIFEST_PATH, ...extra], {
    out: (s: string) => {
      stdout += s
    },
  })
  return { code, stdout }
}

describe('coverage falsification: lift certification', () => {
  it('certifies a genuine cross-app lift and the CLI exits 0', async () => {
    const card = evaluate(afterCard())
    assert.equal(card.schema, 'kovo.coverage-scorecard/v1')
    assert.deepEqual(card.reasons, [])
    assert.equal(card.verdict, 'LIFT_CERTIFIED')
    assert.deepEqual(
      [card.dev.devConfirmedBefore, card.dev.devConfirmedAfter, card.dev.devLift],
      [1, 3, 2],
    )
    assert.equal(card.heldOut.heldOutLift, 0)
    assert.equal(card.cleanTwin.cleanTwinFp, 0)
    assert.equal(card.stageLoss.gtConverted.gtDevLift, 2)
    assert.deepEqual(card.overfitGuard.failedLayers, [])
    assert.equal(card.flash.defaultUsdPerRepo, 8)
    assert.equal(card.flash.ceilingUsdPerRepo, 10)
    assert.equal(card.flash.flashCostPerRepoUsd, 6.5)
    assert.equal(card.flash.runtimeClaudeCalls, 0)

    const out = join(ROOT, 'cert-out.json')
    const before = writeJson('before.json', BEFORE)
    const res = await runCli(before, writeJson('after.json', afterCard()), ['--out', out, '--json'])
    assert.equal(res.code, 0, res.stdout)
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).verdict, 'LIFT_CERTIFIED')
    const text = await runCli(before, join(ROOT, 'after.json'))
    assert.equal(text.code, 0)
    assert.ok(text.stdout.startsWith('coverage-gt-cert: LIFT_CERTIFIED'))
  })

  it('fails closed on a held-out regression (lift claim + overfit-guard L3)', async () => {
    const card = evaluate(afterCard({ held: 0 }))
    assert.equal(card.ok, false)
    assert.equal(card.heldOut.heldOutLift, -1)
    assert.deepEqual(card.reasons, ['ground_truth_regression', 'heldout_regression'])
    assert.ok(card.overfitGuard.failedLayers.includes('heldOutLift'))
    const res = await runCli(
      writeJson('before.json', BEFORE),
      writeJson('after-heldout.json', afterCard({ held: 0 })),
    )
    assert.equal(res.code, 1)
  })

  it('fails closed on one clean-twin FP and on an unknown twin count', async () => {
    const fp = evaluate(afterCard({ twin: 1 }))
    assert.equal(fp.cleanTwin.cleanTwinFp, 1)
    assert.deepEqual(fp.reasons, ['clean_twin_fp'])
    assert.ok(fp.overfitGuard.failedLayers.includes('cleanTwinFp'))
    const unknown = evaluate(afterCard({ twin: null }))
    assert.ok(unknown.reasons.includes('clean_twin_unknown'))
    const res = await runCli(
      writeJson('before.json', BEFORE),
      writeJson('after-twin.json', afterCard({ twin: 1 })),
    )
    assert.equal(res.code, 1)
  })

  it('fails closed on a runtime non-Flash provider call or missing provider evidence', async () => {
    const calls = [
      { model: FLASH, calls: 30 },
      { model: 'anthropic/claude-opus-5-5', calls: 1 },
    ]
    const card = evaluate(afterCard({ rows: { ledgerly: { providerCalls: calls } } }))
    assert.equal(card.ok, false)
    assert.deepEqual(card.reasons, ['non_flash_runtime_call'])
    assert.equal(card.flash.runtimeClaudeCalls, 1)
    const other = [{ model: 'openai/gpt-oss-large', calls: 2 }]
    const otherCard = evaluate(afterCard({ rows: { nucleus: { providerCalls: other } } }))
    assert.ok(otherCard.reasons.includes('non_flash_runtime_call'))
    const missing = evaluate(afterCard({ rows: { twin: { providerCalls: undefined } } }))
    assert.ok(missing.reasons.includes('provider_evidence_missing'))
    const inert = [{ model: FLASH, calls: 0 }]
    const inertRows = Object.fromEntries(
      ['widgethub', 'ledgerly', 'vaultkeep', 'nucleus', 'twin'].map(k => [
        k,
        { providerCalls: inert },
      ]),
    )
    assert.ok(evaluate(afterCard({ rows: inertRows })).reasons.includes('flash_runtime_inert'))
    const res = await runCli(
      writeJson('before.json', BEFORE),
      writeJson('after-claude.json', afterCard({ rows: { ledgerly: { providerCalls: calls } } })),
    )
    assert.equal(res.code, 1)
  })

  it('enforces the $10.00/repo Flash ceiling and known spend', () => {
    const over = evaluate(afterCard({ rows: { vaultkeep: { costUsd: 10.5 } } }))
    assert.deepEqual(over.reasons, ['flash_cost_above_ceiling'])
    assert.equal(over.flash.after.reposAboveCeiling, 1)
    const aboveDefault = evaluate(afterCard({ rows: { vaultkeep: { costUsd: 9 } } }))
    assert.deepEqual(aboveDefault.reasons, [])
    assert.equal(aboveDefault.flash.after.reposAboveBudget, 1)
    const unknown = evaluate(afterCard({ rows: { nucleus: { costUsd: null } } }))
    assert.ok(unknown.reasons.includes('flash_cost_unknown'))
    const declared = evaluate({ ...afterCard(), budgetUsdPerRepo: 12 })
    assert.ok(declared.reasons.includes('budget_above_ceiling'))
  })
})

describe('coverage falsification: ground-truth stage losses', () => {
  it('stage-loss deltas sum accurately and conserve the ground-truth set', () => {
    const { stageLoss: s } = evaluate(afterCard())
    assert.equal(s.groundTruthFindings, 5)
    assert.deepEqual(
      [s.before.CONVERTED, s.before.S0_STATIC_MISS, s.before.S2_NO_DYNAMIC_REACH],
      [2, 2, 1],
    )
    assert.deepEqual([s.after.CONVERTED, s.after.S0_STATIC_MISS], [4, 1])
    assert.equal(s.delta.CONVERTED, 2)
    assert.equal(s.delta.S0_STATIC_MISS, -1)
    assert.equal(s.delta.S2_NO_DYNAMIC_REACH, -1)
    const sum = (o: Record<string, number>) => Object.values(o).reduce((a, n) => a + n, 0)
    assert.equal(sum(s.before), 5)
    assert.equal(sum(s.after), 5)
    assert.equal(sum(s.delta), 0)
    assert.equal(s.deltaSum, 0)
    assert.equal(s.lossRecovered, s.delta.CONVERTED)
  })

  it('fails closed on missing, incomplete, duplicated, or out-of-scope stage evidence', () => {
    const strip = afterCard()
    for (const r of strip.perTarget) delete (r as { gapDiffs?: unknown }).gapDiffs
    assert.ok(evaluate(strip).reasons.includes('stage_evidence_missing'))
    const partial = afterCard({ rows: { widgethub: { gapDiffs: [converted(GT.w1)] } } })
    assert.ok(evaluate(partial).reasons.includes('stage_ledger_incomplete'))
    const dup = converted(GT.w1)
    const doubled = afterCard({ rows: { widgethub: { gapDiffs: [dup, dup, converted(GT.w2)] } } })
    assert.ok(evaluate(doubled).reasons.includes('duplicate_gap_diff'))
    const stray = { ...converted(GT.w1), repo: 'initech-tpsboard', fingerprint: 'gt-x9' }
    const strayCard = { ...afterCard(), gapDiffs: [stray] }
    assert.ok(evaluate(strayCard).reasons.includes('gap_diff_out_of_scope'))
    assert.ok(
      lib
        .evaluateCoverageLift({
          before: BEFORE,
          after: afterCard(),
          groundTruth: [],
          manifest: MANIFEST,
        })
        .reasons.includes('ground_truth_empty'),
    )
  })

  it('classifies a run directory read-only from kovo.sqlite against the ground truth', async () => {
    const dir = join(ROOT, 'before-dir')
    const rows = BEFORE.perTarget.map(r => {
      const { gapDiffs: _drop, ...rest } = r as typeof r & { gapDiffs?: unknown }
      return rest
    })
    writeJson('before-dir/scorecard.json', { perTarget: rows })
    for (const t of ['widgethub', 'ledgerly', 'vaultkeep', 'nucleus']) {
      mkdirSync(join(dir, t), { recursive: true })
      new DatabaseSync(join(dir, t, 'kovo.sqlite')).close()
    }
    const side = await lib.loadCoverageSide(dir, GROUND_TRUTH)
    const stages = side.perTarget.flatMap((r: { gapDiffs?: { failedStage: string }[] }) =>
      (r.gapDiffs ?? []).map(g => g.failedStage),
    )
    assert.equal(stages.length, 5)
    assert.ok(stages.every((s: string) => s === 'S0_STATIC_MISS'))
    const res = await runCli(dir, writeJson('after.json', afterCard()), ['--json'])
    assert.equal(res.code, 0, res.stdout)
    assert.equal(JSON.parse(res.stdout).stageLoss.delta.CONVERTED, 4)
  })

  it('exits 2 on unreadable evidence and missing flags', async () => {
    const res = await runCli(join(ROOT, 'nope.json'), join(ROOT, 'nope.json'))
    assert.equal(res.code, 2)
    assert.equal(await cli.main(['--before', 'x'], { out: () => {} }), 2)
  })
})
