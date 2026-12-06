/**
 * recall-ladder: `$0` 5-stage recall ladder projection + CLI + shadow-sentinel `ladderSummary`.
 * Hermetic (no farm, no git, no LLM, no sqlite):
 *  1. Stage classification across real failure tuples (fixture mint, role premise, empty probe data,
 *     confirmed vuln, clean-twin FP fail-closed).
 *  2. S4=PASS && S5=FAIL Flash conversion gap detection from a death-map report.
 *  3. `milestoneLiftDelta >= 3` raises `triggerLiveWave`; s4Ceiling drop / clean FP exit 1.
 *  4. Sentinel scorecard carries `ladderSummary` and the lift baseline carries forward across commits.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

// @ts-expect-error -- untyped ESM script
import * as ladder from '../scripts/lib/recall-ladder-helpers.mjs'
// @ts-expect-error -- untyped ESM script
import * as cli from '../scripts/recall-ladder.mjs'
// @ts-expect-error -- untyped ESM script
import * as sentinel from '../scripts/shadow-warm-farm-sentinel.mjs'

const TMP_BASE = process.env.KOVO_TMPDIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'recall-ladder-test-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
const SECRET_CANARY = 'Bearer sk-live-canary-0badc0de'

interface UbCase {
  id: string
  app: string
  variant: 'vuln' | 'clean'
  oracleFamily: string
  expectedConfirmed: boolean
  confirmed: boolean
  passed: boolean
  outcome: 'ran' | 'skipped'
  skipReason: string | null
  rejectedBy: string | null
  failedStage: string | null
  verifyRejections: number
  topRejectedAttempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

function vuln(id: string, app: string, reject: [string, string] | null): UbCase {
  return {
    id,
    app,
    variant: 'vuln',
    oracleFamily: 'tenancy',
    expectedConfirmed: true,
    confirmed: reject === null,
    passed: reject === null,
    outcome: 'ran',
    skipReason: null,
    rejectedBy: reject ? reject[0] : null,
    failedStage: reject ? reject[1] : null,
    verifyRejections: reject ? 1 : 0,
    topRejectedAttempts: reject
      ? [{ failedStage: reject[1], reasonCode: reject[0], count: 1 }]
      : [],
  }
}
function clean(id: string, app: string, confirmed: boolean): UbCase {
  return {
    ...vuln(id, app, null),
    variant: 'clean',
    expectedConfirmed: false,
    confirmed,
    passed: !confirmed,
    verifyRejections: confirmed ? 0 : 1,
  }
}
const ub = (cases: UbCase[]) => ({
  format: 'kovo.oracle-upper-bound.v1',
  targetMode: 'farm',
  cases,
})

const FIXTURE_MINT = vuln('fixture-mint', 'app-a', ['no_victim_setup', 'witness_replay'])
const PREMISE = vuln('premise-gap', 'app-b', ['missing_role_restriction_premise', 'kernel'])
const EMPTY_PROBE = vuln('empty-probe', 'app-c', ['probe_not_ok_or_empty_data', 'kernel'])
const CONFIRMED = vuln('confirmed', 'app-d', null)

describe('recall-ladder 5-stage classification', () => {
  it('maps real failure tuples onto the exact stage where recall dies', () => {
    const m = ladder.projectCase(FIXTURE_MINT)
    assert.deepEqual(
      [m.s1Discovered, m.s2Premise, m.s3FixtureMint, m.s4Confirm, m.deathStage],
      ['pass', 'pass', 'fail', 'fail', 'S3'],
    )
    assert.equal(m.topBlocker, 'no_victim_setup:witness_replay')
    assert.equal(m.s5FlashConfirm, 'unmeasured')

    const p = ladder.projectCase(PREMISE)
    assert.deepEqual(
      [p.s1Discovered, p.s2Premise, p.s3FixtureMint, p.s4Confirm, p.deathStage],
      ['pass', 'fail', 'na', 'fail', 'S2'],
    )
    assert.equal(p.topBlocker, 'missing_role_restriction_premise:kernel')

    const e = ladder.projectCase(EMPTY_PROBE)
    assert.deepEqual(
      [e.s1Discovered, e.s2Premise, e.s3FixtureMint, e.deathStage],
      ['fail', 'na', 'na', 'S1'],
    )

    const c = ladder.projectCase(CONFIRMED)
    assert.deepEqual(
      [c.s1Discovered, c.s2Premise, c.s3FixtureMint, c.s4Confirm, c.topBlocker],
      ['pass', 'pass', 'pass', 'pass', null],
    )
    const unknown = ladder.projectCase(
      vuln('kernel-reject', 'app-e', ['tenant_marker_absent', 'kernel']),
    )
    assert.equal(unknown.deathStage, 'S4')
  })

  it('fails closed on a clean-twin FP and never counts a skipped case as a stage death', () => {
    const fp = ladder.projectCase(clean('twin', 'app-a', true))
    assert.equal(fp.cleanFp, true)
    assert.equal(fp.s4Confirm, 'fail')
    assert.equal(fp.topBlocker, 'clean_fp')
    const ok = ladder.projectCase(clean('twin-ok', 'app-a', false))
    assert.equal(ok.cleanFp, false)
    assert.equal(ok.s4Confirm, 'pass')
    const sk = ladder.projectCase({
      ...vuln('sk', 'app-z', null),
      outcome: 'skipped',
      skipReason: 'target_unreachable',
    })
    assert.equal(sk.s1Discovered, 'unknown')
    assert.equal(sk.topBlocker, 'skipped:target_unreachable')

    const l = ladder.buildLadder(
      ub([FIXTURE_MINT, PREMISE, EMPTY_PROBE, CONFIRMED, clean('twin', 'app-a', true)]),
    )
    assert.equal(l.aggregate.s4Ceiling, 1)
    assert.equal(l.aggregate.cleanTwinFp, 1)
    assert.deepEqual(l.aggregate.stageBottlenecks, { S1: 1, S2: 1, S3: 1, S4: 0 })
    assert.equal(ladder.ladderRegression(l.aggregate).regression, true)
  })

  it('keeps every emitted string a sanitized code (no secrets, paths or free text)', () => {
    const leaky = vuln('leak', 'app-a', [SECRET_CANARY, '/api/v1/users?id=1'])
    const l = ladder.buildLadder(ub([leaky]))
    const out = JSON.stringify(l) + ladder.renderLadderMarkdown(l)
    assert.equal(out.includes('sk-live'), false)
    assert.equal(out.includes('/api/'), false)
    assert.equal(l.cases[0].topBlocker, 'redacted:redacted')
  })
})

describe('recall-ladder S5 gaps + live-wave signal', () => {
  const deathMap = {
    schema: 'kovo.recall-death-map/v1',
    targets: [
      { target: 'app-d', confirmed: 0, harvested2xxOps: 12 },
      { target: 'app-f', confirmed: 2, harvested2xxOps: 9 },
      { target: 'app-a', confirmed: 0, harvested2xxOps: 0 },
    ],
  }

  it('flags S4=PASS && S5=FAIL apps as Flash conversion gaps', () => {
    const l = ladder.buildLadder(ub([CONFIRMED, vuln('f1', 'app-f', null), FIXTURE_MINT]), {
      deathMap,
    })
    const byId = Object.fromEntries(l.cases.map((c: { id: string }) => [c.id, c]))
    assert.equal(byId.confirmed.s5FlashConfirm, 'fail')
    assert.equal(byId.f1.s5FlashConfirm, 'pass')
    assert.equal(
      byId['fixture-mint'].deathStage,
      'S1',
      'zero harvested 2xx ops = S1 never discovered',
    )
    assert.deepEqual(l.aggregate.s4ToS5Gaps, ['app-d'])
    assert.match(ladder.renderLadderMarkdown(l), /GAP/)
    assert.ok(ladder.renderLadderMarkdown(l).split('\n').length <= 45)
  })

  it('raises triggerLiveWave only when milestoneLiftDelta >= 3', () => {
    const four = ub(['a', 'b', 'c', 'd'].map(x => vuln(x, `app-${x}`, null)))
    const lifted = ladder.buildLadder(four, { baseline: { s4Ceiling: 1 } }).aggregate
    assert.equal(lifted.milestoneLiftDelta, 3)
    assert.equal(lifted.triggerLiveWave, true)
    const small = ladder.buildLadder(four, {
      baseline: { ceiling: { vulnConfirmed: 2 } },
    }).aggregate
    assert.equal(small.milestoneLiftDelta, 2)
    assert.equal(small.triggerLiveWave, false)
    const none = ladder.buildLadder(four).aggregate
    assert.equal(none.milestoneLiftDelta, null)
    assert.equal(none.triggerLiveWave, false)
    const drop = ladder.buildLadder(four, { baseline: { s4Ceiling: 5 } }).aggregate
    assert.deepEqual(ladder.ladderRegression(drop).regressionReasons, ['s4_ceiling_drop=5->4'])
  })
})

describe('recall-ladder CLI', () => {
  const file = (name: string, doc: unknown) => {
    const p = join(ROOT, name)
    writeFileSync(p, JSON.stringify(doc))
    return p
  }

  it('exits 2 on usage errors, 0 when clean, 1 on clean FP or ceiling drop', async () => {
    assert.equal(await cli.main([], { write: () => {} }), cli.EXIT.USAGE)
    assert.equal(
      await cli.main(['--ub-json', 'x', '--json', '--markdown'], { write: () => {} }),
      cli.EXIT.USAGE,
    )
    const green = file('green.json', ub([CONFIRMED, FIXTURE_MINT, clean('t', 'app-d', false)]))
    const outPath = join(ROOT, 'ladder.json')
    let printed = ''
    const code = await cli.main(['--ub-json', green, '--json', '--out', outPath], {
      write: (s: string) => (printed += s),
    })
    assert.equal(code, cli.EXIT.OK)
    assert.equal(JSON.parse(printed).aggregate.s4Ceiling, 1)
    assert.equal(JSON.parse(readFileSync(outPath, 'utf8')).schema, ladder.LADDER_SCHEMA)
    const fp = file('fp.json', ub([CONFIRMED, clean('t', 'app-d', true)]))
    assert.equal(await cli.main(['--ub-json', fp], { write: () => {} }), cli.EXIT.REGRESSION)
    const base = file('base.json', { s4Ceiling: 3 })
    assert.equal(
      await cli.main(['--ub-json', green, '--baseline-json', base], { write: () => {} }),
      cli.EXIT.REGRESSION,
    )
  })

  it('--farm-dir runs the upper-bound stub verifier through the shared sentinel plan', async () => {
    const farmDir = join(ROOT, 'farm')
    const tmpRoot = join(ROOT, 'tmp')
    mkdirSync(farmDir, { recursive: true })
    mkdirSync(tmpRoot, { recursive: true })
    const calls: string[][] = []
    const code = await cli.main(['--farm-dir', farmDir, '--repo', ROOT, '--json'], {
      tmpRoot,
      write: () => {},
      exec: async (_cmd: string, args: string[]) => {
        calls.push(args)
        writeFileSync(args[args.indexOf('--out') + 1], JSON.stringify(ub([CONFIRMED])))
        return { code: 0, timedOut: false, stdout: '' }
      },
    })
    assert.equal(code, cli.EXIT.OK)
    assert.equal(calls.length, 1)
    assert.ok(calls[0].includes('scripts/oracle-upper-bound.ts'))
    assert.deepEqual(
      calls[0].slice(calls[0].indexOf('--verifier'), calls[0].indexOf('--verifier') + 2),
      ['--verifier', 'stub'],
    )
  })
})

describe('shadow sentinel ladderSummary', () => {
  it('persists stage bottlenecks, S4->S5 gaps and a carried-forward lift baseline', async () => {
    const base = mkdtempSync(join(ROOT, 'sentinel-'))
    const dirs = ['farm', 'repo', 'runs', 'tmp'].map(d => join(base, d))
    for (const d of dirs) mkdirSync(d, { recursive: true })
    const [farmDir, repo, runsDir, tmpRoot] = dirs
    const out = join(base, 'scorecard.json')
    const deathMap = {
      targets: [{ target: 'app-d', confirmed: 0, harvested2xxOps: 5 }],
      rankedBottleneck: null,
    }
    const run = async (cases: UbCase[], sha: string) =>
      sentinel.tick(
        sentinel.parseCli([
          '--farm-dir',
          farmDir,
          '--repo',
          repo,
          '--runs-dir',
          runsDir,
          '--out',
          out,
        ]),
        {
          readHead: async () => sha,
          tmpRoot,
          log: () => {},
          exec: async (_cmd: string, args: string[]) => {
            if (args.includes('scripts/oracle-upper-bound.ts')) {
              writeFileSync(args[args.indexOf('--out') + 1], JSON.stringify(ub(cases)))
              return { code: 0, timedOut: false, stdout: '' }
            }
            return { code: 0, timedOut: false, stdout: JSON.stringify(deathMap) }
          },
        },
      )
    const first = await run([CONFIRMED, PREMISE], 'a'.repeat(40))
    assert.deepEqual(first.card.ladderSummary.stageBottlenecks, { S1: 0, S2: 1, S3: 0, S4: 0 })
    assert.deepEqual(first.card.ladderSummary.s4ToS5Gaps, ['app-d'])
    assert.equal(first.card.ladderSummary.milestoneLiftDelta, null)
    assert.equal(first.card.ladderSummary.liftBaselineS4Ceiling, 1)

    const three = [CONFIRMED, ...['x', 'y', 'z'].map(x => vuln(x, `app-${x}`, null))]
    const second = await run(three.slice(0, 3), 'b'.repeat(40))
    assert.equal(second.card.ladderSummary.milestoneLiftDelta, 2)
    assert.equal(second.card.ladderSummary.triggerLiveWave, false)
    assert.equal(second.card.ladderSummary.liftBaselineS4Ceiling, 1, 'baseline carries forward')
    const third = await run(three, 'c'.repeat(40))
    assert.equal(third.card.ladderSummary.milestoneLiftDelta, 3)
    assert.equal(third.card.ladderSummary.triggerLiveWave, true)
    assert.equal(
      third.card.ladderSummary.liftBaselineS4Ceiling,
      4,
      'baseline resets after a live wave',
    )
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).ladderSummary.triggerLiveWave, true)
  })
})
