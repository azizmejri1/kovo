/**
 * Coverage-loop 4-layer anti-overfit guard: each layer rejects its violation fail-closed (single-app
 * cluster, corpus slug / route literal / keyword-list leak in the fix diff, held-out regression, clean-twin
 * FP), a clean multi-app fix promotes, and quota pacing pauses offline Claude jobs on `r305_only` while never
 * gating standalone Flash scans. Hermetic: synthetic manifest + diffs, temp files for the CLI.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const guard = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/coverage-overfit-guard.mjs')).href
)) as Record<string, any>
const cli = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/coverage-overfit-check.mjs')).href
)) as {
  main: Fn
}

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'coverage-overfit-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const entry = (cohort: string) => ({ cohort, assignedAt: '2026-12-01T00:00:00.000Z' })
const MANIFEST = {
  schema: 'kovo.oss-corpus-manifest/v1',
  heldOutPct: 20,
  repos: {
    'acme/widgethub': entry('train'),
    'globex/ledgerly': entry('train'),
    'initech/tpsboard': entry('train'),
    'umbrella/vaultkeep': entry('held_out_sealed'),
    'hooli/nucleus': entry('held_out_cve'),
    'acme/widgethub-twin': { ...entry('clean_twin'), cleanTwinOf: 'acme/widgethub' },
  },
}

const cluster = (apps: string[], over: Record<string, unknown> = {}) => ({
  clusterId: 'cc-test-1',
  lossStage: 'S5_KERNEL_REJECT',
  sinkFamily: 'authz',
  reasonCode: 'premise_gap',
  oracleId: 'tenancy',
  distinctAppsCount: apps.length,
  apps,
  missedFindingsCount: apps.length,
  maxCvss: 7,
  singleAppDiagnostic: apps.length < 2,
  exemplars: [{ pathTemplate: '/api/widgets/:widgetId' }],
  ...over,
})
const MULTI_APP = cluster(['acme/widgethub', 'globex/ledgerly'])

const diffOf = (file: string, lines: string[]) =>
  [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -10,0 +11,${lines.length} @@`,
    ...lines.map(l => `+${l}`),
  ].join('\n')
const CLEAN_DIFF = diffOf('src/server/discovery/premise-ladder.ts', [
  'export function premiseRank(slots: readonly string[]): number {',
  "  return slots.filter(s => s.startsWith(':')).length",
  '}',
])

const row = (target: string, confirmed: number | null, twin = false) => ({
  target,
  confirmed,
  twin,
})
const card = (dev: [number, number], heldOut: [number, number], twinFp = 0) => ({
  perTarget: [
    row('widgethub', dev[0]),
    row('ledgerly', dev[1]),
    row('vaultkeep', heldOut[0]),
    row('nucleus', heldOut[1]),
    row('widgethub-twin', twinFp, true),
  ],
})
const GOOD_SCORECARDS = { before: card([1, 0], [1, 1]), after: card([2, 1], [1, 2]) }

const evaluate = (over: Record<string, unknown> = {}) =>
  guard.evaluateOverfitGuard({
    cluster: MULTI_APP,
    manifest: MANIFEST,
    diffText: CLEAN_DIFF,
    scorecards: GOOD_SCORECARDS,
    ...over,
  })

describe('coverage-overfit guard: 4 layers', () => {
  it('promotes a clean multi-app fix with dev lift, held-out non-regression, and 0 twin FP', () => {
    const r = evaluate()
    assert.equal(r.verdict, 'PROMOTE', JSON.stringify(r.failedLayers))
    assert.deepEqual(r.failedLayers, [])
    assert.equal(r.layers.crossAppGenerality.devApps, 2)
    assert.equal(r.layers.heldOutLift.devLift, 2)
    assert.equal(r.layers.heldOutLift.heldOutDelta, 1)
    assert.equal(r.layers.cleanTwinFp.cleanTwinFp, 0)
  })

  it('L1 rejects a single-app cluster and a cluster that leans on a held-out repo', () => {
    const single = evaluate({ cluster: cluster(['acme/widgethub']) })
    assert.equal(single.verdict, 'REJECT')
    assert.deepEqual(single.failedLayers, ['crossAppGenerality'])
    assert.ok(single.layers.crossAppGenerality.reasons.includes('below_min_dev_apps'))
    const leaky = evaluate({ cluster: cluster(['acme/widgethub', 'umbrella/vaultkeep']) })
    assert.ok(leaky.layers.crossAppGenerality.reasons.includes('heldout_app_in_cluster'))
    const lying = evaluate({ cluster: { ...MULTI_APP, distinctAppsCount: 3 } })
    assert.ok(lying.layers.crossAppGenerality.reasons.includes('distinct_apps_count_mismatch'))
    assert.equal(guard.checkCrossAppGenerality(null, MANIFEST).ok, false)
  })

  it('L2 rejects a corpus slug in any spelling, route / URL literals, and keyword-list regexes', () => {
    const slugDiff = diffOf('src/server/verify/premise.ts', [
      '  if (ctx.appName === "WidgetHub") return 1',
    ])
    const slug = evaluate({ diffText: slugDiff })
    assert.deepEqual(slug.failedLayers, ['zeroLeakage'])
    assert.deepEqual(
      slug.layers.zeroLeakage.hits.map((h: any) => [h.rule, h.line, h.token]),
      [['app_slug', 11, 'widgethub']],
    )
    const camel = guard.checkZeroLeakage(diffOf('tests/x.test.ts', ['const isTpsBoard = true']), {
      tokens: guard.forbiddenTokensFor(MANIFEST, MULTI_APP),
    })
    assert.equal(camel.ok, false, 'camelCase identifier spelling of a slug leaks too')

    const route = evaluate({
      diffText: diffOf('src/server/discovery/seed.ts', [
        "const seed = '/api/widgets/:widgetId'",
        "const other = '/rest/v2/items'",
        "const base = 'https://example.test/x'",
      ]),
    })
    const rules = route.layers.zeroLeakage.hits.map((h: any) => h.rule)
    assert.deepEqual(rules, ['cluster_route_literal', 'route_literal', 'url_literal'])

    const regex = evaluate({
      diffText: diffOf('src/server/verify/role-guess.ts', [
        'const PRIV_RE = /\\b(?:admin|owner|superuser)\\b/i',
        "const KIND_RE = new RegExp('^(?:alpha|bravo|charlie|delta|echo|foxtrot|golf)$')",
      ]),
    })
    assert.deepEqual(
      regex.layers.zeroLeakage.hits.map((h: any) => h.rule),
      ['semantic_regex', 'keyword_list_regex'],
    )

    const wordList = guard.checkZeroLeakage(
      diffOf('src/server/verify/roles.ts', [
        'const PRIVILEGED = new Set([',
        "  'admin',",
        "  'owner',",
        "  'staff',",
        "  'billing',",
        '])',
      ]),
    )
    assert.deepEqual(
      wordList.hits.map((h: any) => [h.rule, h.line]),
      [['semantic_wordlist', 12]],
    )
  })

  it('L2 ignores comments, non-product files for route / R2 rules, and fails closed on a missing diff', () => {
    const benign = guard.checkZeroLeakage(
      [
        diffOf('src/server/a.ts', [
          "// see '/api/widgets/:widgetId' in the cluster",
          "const ct = 'application/json'",
        ]),
        diffOf('tests/a.test.ts', ["const p = '/api/a/b'"]),
      ].join('\n'),
      { cluster: MULTI_APP },
    )
    assert.equal(benign.ok, true, JSON.stringify(benign.hits))
    assert.equal(guard.checkZeroLeakage(undefined).ok, false)
  })

  it('L3 rejects a held-out regression, zero dev lift, missing held-out split, and unknown counts', () => {
    const regress = evaluate({ scorecards: { ...GOOD_SCORECARDS, after: card([2, 1], [0, 1]) } })
    assert.deepEqual(regress.failedLayers, ['heldOutLift'])
    assert.ok(regress.layers.heldOutLift.reasons.includes('heldout_regression'))
    const swap = evaluate({ scorecards: { ...GOOD_SCORECARDS, after: card([2, 1], [0, 3]) } })
    assert.ok(swap.layers.heldOutLift.reasons.includes('heldout_target_regression'))
    const flat = evaluate({
      scorecards: { before: card([1, 1], [1, 1]), after: card([1, 1], [1, 1]) },
    })
    assert.ok(flat.layers.heldOutLift.reasons.includes('no_dev_lift'))
    const noHeldOut = (c: any) => ({
      perTarget: c.perTarget.slice(0, 2).concat(c.perTarget.slice(4)),
    })
    const blind = evaluate({
      scorecards: {
        before: noHeldOut(GOOD_SCORECARDS.before),
        after: noHeldOut(GOOD_SCORECARDS.after),
      },
    })
    assert.ok(blind.layers.heldOutLift.reasons.includes('heldout_split_empty'))
    const unknown = evaluate({
      scorecards: {
        ...GOOD_SCORECARDS,
        after: { perTarget: [...card([2, 1], [1, 1]).perTarget, row('stranger', 3)] },
      },
    })
    assert.ok(unknown.layers.heldOutLift.reasons.includes('unmanaged_target'))
    const nulls = {
      perTarget: card([2, 1], [1, 1]).perTarget.map((r, i) => (i === 2 ? row(r.target, null) : r)),
    }
    assert.ok(
      evaluate({
        scorecards: { ...GOOD_SCORECARDS, after: nulls },
      }).layers.heldOutLift.reasons.includes('confirmed_unknown'),
    )
  })

  it('L4 hard-fails any clean-twin confirm (1 > 0), unknown twin counts, and missing twins', () => {
    const fp = evaluate({ scorecards: { ...GOOD_SCORECARDS, after: card([2, 1], [1, 2], 1) } })
    assert.deepEqual(fp.failedLayers, ['cleanTwinFp'])
    assert.equal(fp.layers.cleanTwinFp.cleanTwinFp, 1)
    const unknownTwin = {
      perTarget: [...card([2, 1], [1, 2]).perTarget.slice(0, 4), row('widgethub-twin', null, true)],
    }
    const unk = evaluate({ scorecards: { ...GOOD_SCORECARDS, after: unknownTwin } })
    assert.ok(unk.layers.cleanTwinFp.reasons.includes('clean_twin_unknown'))
    const noTwin = { perTarget: card([2, 1], [1, 2]).perTarget.slice(0, 4) }
    assert.ok(
      evaluate({
        scorecards: { ...GOOD_SCORECARDS, after: noTwin },
      }).layers.cleanTwinFp.reasons.includes('clean_twin_missing'),
    )
    assert.equal(guard.checkCleanTwinFp(undefined, MANIFEST).ok, false)
  })
})

describe('coverage-overfit guard: quota pacing', () => {
  const CANDIDATES = [
    { id: 'audit-1', jobKind: 'code-audit' },
    { id: 'fix-1', jobKind: 'coding-worker' },
    { id: 'scan-1', jobKind: 'flash-scan' },
    { id: 'sneaky', jobKind: 'code-audit', lane: 'r305-review' },
    { id: 'bogus', jobKind: 'not-a-kind' },
  ]
  it('pauses offline Claude coverage-loop jobs on r305_only and never gates Flash scans', () => {
    const plan = guard.planQuotaPacedWork(CANDIDATES, { tier: 'r305_only' })
    assert.deepEqual(
      plan.admitted.map((a: any) => [a.id, a.gated]),
      [['scan-1', false]],
    )
    assert.deepEqual(
      plan.paused.map((p: any) => [p.id, p.reason]),
      [
        ['audit-1', 'quota_r305_only'],
        ['fix-1', 'quota_r305_only'],
        ['sneaky', 'reserved_lane'],
        ['bogus', 'unknown_job_kind'],
      ],
    )
  })
  it('runs coverage-loop jobs on full / priority tiers and fails closed on an unknown tier', () => {
    for (const tier of ['full', 'priority_and_r305']) {
      const ids = guard
        .planQuotaPacedWork(CANDIDATES.slice(0, 3), { tier })
        .admitted.map((a: any) => a.id)
      assert.deepEqual(ids, ['audit-1', 'fix-1', 'scan-1'], tier)
    }
    const unknown = guard.planQuotaPacedWork(CANDIDATES.slice(0, 3), { tier: 'mystery' })
    assert.equal(unknown.tierSource, 'unknown_tier_fail_closed')
    assert.deepEqual(
      unknown.admitted.map((a: any) => a.id),
      ['scan-1'],
    )
  })
})

describe('coverage-overfit-check CLI', () => {
  const write = (name: string, doc: unknown) => {
    const p = join(ROOT, name)
    writeFileSync(p, typeof doc === 'string' ? doc : JSON.stringify(doc))
    return p
  }
  const manifest = write('manifest.json', MANIFEST)
  const scorecards = write('scorecards.json', GOOD_SCORECARDS)
  const run = (args: string[], cwd = ROOT) => {
    let stdout = ''
    const code = cli.main([...args, '--manifest', manifest, '--json'], {
      cwd,
      out: (s: string) => (stdout += s),
      quota: { tier: 'r305_only' },
    })
    return { code, report: stdout ? JSON.parse(stdout) : null }
  }

  it('exits 0 with per-layer PASS for a clean fix and 1 with structured failures for a leaky one', () => {
    const report = {
      schema: 'kovo.coverage-cluster/v1',
      actionableClusters: [MULTI_APP],
      singleAppDiagnostics: [],
      skippedClusters: [],
    }
    const base = [
      '--cluster',
      write('report.json', report),
      '--cluster-id',
      'cc-test-1',
      '--scorecards',
      scorecards,
    ]
    const ok = run([...base, '--diff-file', write('clean.diff', CLEAN_DIFF)])
    assert.equal(ok.code, 0)
    assert.equal(ok.report.verdict, 'PROMOTE')
    assert.deepEqual(Object.keys(ok.report.layers), guard.LAYERS)
    const leakDiff = diffOf('src/server/x.ts', ['const LEDGERLY_MODE = 1'])
    const bad = run([...base, '--diff-file', write('leak.diff', leakDiff)])
    assert.equal(bad.code, 1)
    assert.deepEqual(bad.report.failedLayers, ['zeroLeakage'])
    assert.equal(bad.report.layers.zeroLeakage.hits[0].token, 'ledgerly')
  })

  it('exits 2 on unreadable evidence and 1 on bad usage; plans quota-paced work', () => {
    const missing = run([
      '--cluster',
      join(ROOT, 'nope.json'),
      '--scorecards',
      scorecards,
      '--diff-file',
      'x',
    ])
    assert.equal(missing.code, 2)
    assert.equal(run(['--cluster', join(ROOT, 'report.json'), '--scorecards', scorecards]).code, 1)
    assert.equal(
      run(['--diff-base', '--evil', '--cluster', manifest, '--scorecards', scorecards]).code,
      1,
    )
    const plan = run(['--plan-work', write('work.json', [{ id: 'scan-9', jobKind: 'flash-scan' }])])
    assert.equal(plan.code, 0)
    assert.deepEqual(
      plan.report.admitted.map((a: any) => a.id),
      ['scan-9'],
    )
  })

  it('reads the proposed fix from git diff <base> (tracked working-tree edits included)', () => {
    const repo = join(ROOT, 'repo')
    mkdirSync(join(repo, 'src'), { recursive: true })
    const git = (...a: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
        cwd: repo,
        encoding: 'utf8',
      })
    git('init', '-q')
    writeFileSync(join(repo, 'src/a.ts'), 'export const a = 1\n')
    git('add', '.')
    git('commit', '-qm', 'base')
    const base = git('rev-parse', 'HEAD').trim()
    writeFileSync(join(repo, 'src/a.ts'), "export const a = 1\nexport const vaultkeepMode = 'x'\n")
    const cl = write('cluster.json', MULTI_APP)
    const r = run(['--cluster', cl, '--scorecards', scorecards, '--diff-base', base], repo)
    assert.equal(r.code, 1)
    assert.deepEqual(
      r.report.layers.zeroLeakage.hits.map((h: any) => [h.file, h.line, h.token]),
      [['src/a.ts', 2, 'vaultkeep']],
    )
  })
})
