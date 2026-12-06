/**
 * shadow-warm-farm-sentinel.mjs: `$0` post-merge Verifier-Ceiling + Funnel Death-Map scorecard.
 * Hermetic via the injectable `exec` / `readHead` hooks (no farm, no git, no LLM):
 *  1. CLI parsing fails fast on missing / conflicting flags.
 *  2. --dry-run plans without running anything or writing the scorecard.
 *  3. GREEN cycle writes an atomic, secret-free scorecard and exits 0.
 *  4. Regression: clean-twin FP > 0, or vulnConfirmed dropping vs the previous scorecard, exits 1.
 *  5. --watch dedup: unchanged HEAD does zero work; an advanced HEAD runs exactly one check.
 *  6. Infra: upper-bound producing no scorecard exits 3 without overwriting the previous card.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
} from 'node:fs'
import { writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

// @ts-expect-error -- untyped ESM script
import * as sentinel from '../scripts/shadow-warm-farm-sentinel.mjs'

interface ExecCall {
  cmd: string
  args: string[]
}
interface Case {
  id: string
  expectedConfirmed: boolean
  confirmed: boolean
  passed: boolean
  outcome: 'ran' | 'skipped'
  failedStage?: string | null
  rejectedBy?: string | null
}

const TMP_BASE = process.env.KOVO_TMPDIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'swfs-test-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const SECRET_CANARY = 'Bearer sk-live-canary-0badc0de'

let dirSeq = 0
function fixtureDirs() {
  const base = join(ROOT, `case-${dirSeq++}`)
  const farmDir = join(base, 'farm')
  const repo = join(base, 'repo')
  const runsDir = join(base, 'runs')
  const tmpRoot = join(base, 'tmp')
  for (const d of [farmDir, repo, runsDir, tmpRoot]) mkdirSync(d, { recursive: true })
  return { farmDir, repo, runsDir, tmpRoot, out: join(base, 'state', 'scorecard.json') }
}

function vuln(id: string, confirmed: boolean): Case {
  return {
    id,
    expectedConfirmed: true,
    confirmed,
    passed: confirmed,
    outcome: 'ran',
    failedStage: confirmed ? null : 'replay',
  }
}
function clean(id: string, confirmed: boolean): Case {
  return { id, expectedConfirmed: false, confirmed, passed: !confirmed, outcome: 'ran' }
}

function upperBoundDoc(cases: Case[]) {
  const ran = cases.filter(c => c.outcome === 'ran')
  return {
    format: 'kovo.oracle-upper-bound.v1',
    targetMode: 'farm',
    cases,
    aggregate: {
      verifierCeilingPct: 0,
      cleanTwinFp: ran.filter(c => !c.expectedConfirmed && c.confirmed).length,
      totalCases: ran.length,
      passed: ran.filter(c => c.passed).length,
      failed: ran.filter(c => !c.passed).length,
      skipped: cases.length - ran.length,
    },
  }
}

const DEATH_MAP = {
  schema: 'kovo.recall-death-map.v1',
  truncated: false,
  targets: [
    { target: 'app-one', triggers: ['FUNNEL_CLIFF', 'LOW_CONVERSION'] },
    { target: 'app-two', triggers: [] },
  ],
  rankedBottleneck: {
    target: 'app-one',
    cliff: 'low_2xx_rate',
    cliffReasons: ['low_2xx_rate'],
    cliffScore: 1.2,
  },
}

/** Mock exec: upper-bound writes `--out`, death-map prints JSON; records every call. */
function mockExec(cases: Case[] | null, calls: ExecCall[], deathMap: unknown = DEATH_MAP) {
  return async (cmd: string, args: string[]) => {
    calls.push({ cmd, args })
    if (args.includes('scripts/oracle-upper-bound.ts')) {
      if (cases)
        writeFileSync(args[args.indexOf('--out') + 1], JSON.stringify(upperBoundDoc(cases)))
      return { code: cases && cases.every(c => c.passed) ? 0 : 1, timedOut: false, stdout: '' }
    }
    if (args.includes('scripts/recall-death-map.mjs'))
      return { code: 0, timedOut: false, stdout: `${JSON.stringify(deathMap)}\n` }
    throw new Error(`unexpected command ${cmd}`)
  }
}

function opts(dirs: ReturnType<typeof fixtureDirs>, extra: string[] = []) {
  return sentinel.parseCli([
    '--farm-dir',
    dirs.farmDir,
    '--repo',
    dirs.repo,
    '--runs-dir',
    dirs.runsDir,
    '--out',
    dirs.out,
    ...extra,
  ])
}

describe('shadow-warm-farm-sentinel CLI parsing', () => {
  it('requires --farm-dir and --repo and rejects conflicting modes', () => {
    assert.throws(() => sentinel.parseCli(['--repo', '.']), /--farm-dir/)
    assert.throws(() => sentinel.parseCli(['--farm-dir', '.']), /--repo/)
    assert.throws(
      () => sentinel.parseCli(['--farm-dir', '.', '--repo', '.', '--once', '--watch']),
      /only one/,
    )
    assert.throws(
      () => sentinel.parseCli(['--farm-dir', '.', '--repo', '.', '--interval-sec', '5']),
      /--watch/,
    )
    assert.throws(
      () => sentinel.parseCli(['--farm-dir', '.', '--repo', '.', '--watch', '--interval-sec', '0']),
      /positive integer/,
    )
    const o = sentinel.parseCli(['--farm-dir', '.', '--repo', '.', '--watch'])
    assert.equal(o.mode, 'watch')
    assert.equal(o.intervalSec, sentinel.DEFAULT_INTERVAL_SEC)
    assert.equal(sentinel.parseCli(['--farm-dir', '.', '--repo', '.']).mode, 'once')
  })

  it('main returns the usage exit code on bad flags', async () => {
    assert.equal(await sentinel.main(['--bogus']), sentinel.EXIT.USAGE)
  })
})

describe('shadow-warm-farm-sentinel cycles', () => {
  it('--dry-run plans both steps without executing or writing the scorecard', async () => {
    const dirs = fixtureDirs()
    const calls: ExecCall[] = []
    const lines: string[] = []
    const r = await sentinel.tick(opts(dirs, ['--dry-run']), {
      readHead: async () => SHA_A,
      exec: mockExec([vuln('v1', true)], calls),
      log: (l: string) => lines.push(l),
      tmpRoot: dirs.tmpRoot,
    })
    assert.equal(r.exitCode, sentinel.EXIT.GREEN)
    assert.equal(calls.length, 0)
    assert.equal(existsSync(dirs.out), false)
    assert.deepEqual(JSON.parse(lines[0]).plan, ['upper-bound', 'death-map'])
  })

  it('GREEN cycle writes an atomic owner-only scorecard with ceiling + cliff and exits 0', async () => {
    const dirs = fixtureDirs()
    const calls: ExecCall[] = []
    const lines: string[] = []
    const r = await sentinel.tick(opts(dirs, ['--once']), {
      readHead: async () => SHA_A,
      exec: mockExec(
        [
          vuln('v1', true),
          vuln('v2', true),
          clean('c1', false),
          { ...clean('c2', false), outcome: 'skipped' },
        ],
        calls,
      ),
      log: (l: string) => lines.push(l),
      tmpRoot: dirs.tmpRoot,
    })
    assert.equal(r.exitCode, sentinel.EXIT.GREEN)
    assert.deepEqual(
      calls.map(c => c.cmd),
      ['npx', 'node'],
    )
    const ubArgs = calls[0].args
    assert.deepEqual(ubArgs.slice(ubArgs.indexOf('--mode'), ubArgs.indexOf('--mode') + 2), [
      '--mode',
      'farm',
    ])
    assert.equal(ubArgs[ubArgs.indexOf('--verifier') + 1], 'stub')
    assert.ok(
      ubArgs[ubArgs.indexOf('--out') + 1].startsWith(dirs.tmpRoot),
      'scratch lives under the kovo tmp root',
    )
    const card = JSON.parse(readFileSync(dirs.out, 'utf8'))
    assert.equal(card.schema, sentinel.SCHEMA)
    assert.equal(card.lastCheckedSha, SHA_A)
    assert.equal(card.regression, false)
    assert.deepEqual(
      { ...card.ceiling, failedCases: undefined },
      {
        passed: 3,
        total: 3,
        vulnConfirmed: 2,
        vulnTotal: 2,
        cleanTwinFp: 0,
        skipped: 1,
        failedCases: undefined,
      },
    )
    assert.deepEqual(card.deathMap.topFunnelCliff, {
      target: 'app-one',
      cliff: 'low_2xx_rate',
      cliffScore: 1.2,
    })
    assert.deepEqual(card.deathMap.triggers, {
      targets: 2,
      fired: 1,
      counts: { FUNNEL_CLIFF: 1, LOW_CONVERSION: 1 },
    })
    assert.equal(
      lines.at(-1),
      `SHADOW_SENTINEL: GREEN sha=${SHA_A.slice(0, 12)} ceiling=2/2 cleanFp=0 cliff=app-one:low_2xx_rate`,
    )
    assert.equal(statSync(dirs.out).mode & 0o777, 0o600)
    assert.deepEqual(
      readdirSync(join(dirs.out, '..')),
      ['scorecard.json'],
      'no leftover temp files',
    )
    assert.deepEqual(readdirSync(dirs.tmpRoot), [], 'scratch dir cleaned up')
  })

  it('flags a clean-twin FP as REGRESSION (exit 1) even on a first run', async () => {
    const dirs = fixtureDirs()
    const lines: string[] = []
    const r = await sentinel.tick(opts(dirs, ['--once']), {
      readHead: async () => SHA_A,
      exec: mockExec([vuln('v1', true), clean('c1', true)], []),
      log: (l: string) => lines.push(l),
      tmpRoot: dirs.tmpRoot,
    })
    assert.equal(r.exitCode, sentinel.EXIT.REGRESSION)
    assert.equal(r.card.regression, true)
    assert.deepEqual(r.card.regressionReasons, ['clean_twin_fp=1'])
    assert.ok(lines.at(-1)?.startsWith('SHADOW_SENTINEL: REGRESSION '))
  })

  it('flags a verifier-ceiling drop vs the previous scorecard as REGRESSION', async () => {
    const dirs = fixtureDirs()
    const deps = { log: () => {}, tmpRoot: dirs.tmpRoot }
    const first = await sentinel.tick(opts(dirs, ['--once']), {
      ...deps,
      readHead: async () => SHA_A,
      exec: mockExec([vuln('v1', true), vuln('v2', true)], []),
    })
    assert.equal(first.exitCode, sentinel.EXIT.GREEN)
    const second = await sentinel.tick(opts(dirs, ['--once']), {
      ...deps,
      readHead: async () => SHA_B,
      exec: mockExec([vuln('v1', true), vuln('v2', false)], []),
    })
    assert.equal(second.exitCode, sentinel.EXIT.REGRESSION)
    assert.deepEqual(second.card.regressionReasons, ['ceiling_drop=2->1'])
    assert.equal(second.card.previousSha, SHA_A)
    assert.deepEqual(second.card.ceiling.failedCases, [
      {
        id: 'v2',
        expectedConfirmed: true,
        confirmed: false,
        failedStage: 'replay',
        rejectedBy: null,
      },
    ])
  })

  it('computeRegression stays GREEN when the ceiling holds or rises', () => {
    const base = { cleanTwinFp: 0, vulnConfirmed: 3 }
    assert.equal(sentinel.computeRegression(base, null).regression, false)
    assert.equal(
      sentinel.computeRegression(base, { ceiling: { vulnConfirmed: 3 } }).regression,
      false,
    )
    assert.equal(
      sentinel.computeRegression(base, { ceiling: { vulnConfirmed: 2 } }).regression,
      false,
    )
  })

  it('--watch dedup: unchanged HEAD does zero work, an advanced HEAD runs once', async () => {
    const dirs = fixtureDirs()
    const calls: ExecCall[] = []
    let head = SHA_A
    const deps = {
      readHead: async () => head,
      exec: mockExec([vuln('v1', true)], calls),
      log: () => {},
      tmpRoot: dirs.tmpRoot,
    }
    const o = opts(dirs, ['--watch', '--interval-sec', '1'])
    assert.equal((await sentinel.tick(o, deps)).skipped, false)
    const afterFirst = calls.length
    const idle = await sentinel.tick(o, deps)
    assert.equal(idle.skipped, true)
    assert.equal(calls.length, afterFirst, 'unchanged SHA spawns nothing')
    head = SHA_B
    const next = await sentinel.tick(o, deps)
    assert.equal(next.skipped, false)
    assert.equal(next.card.lastCheckedSha, SHA_B)
    assert.equal(
      sentinel.shouldCheck(SHA_B, { lastCheckedSha: SHA_B }, 'once'),
      true,
      '--once always runs',
    )
  })

  it('watch loop sleeps between ticks and only checks each new SHA once', async () => {
    const dirs = fixtureDirs()
    const calls: ExecCall[] = []
    const sleeps: number[] = []
    const code = await sentinel.main(
      [
        '--farm-dir',
        dirs.farmDir,
        '--repo',
        dirs.repo,
        '--out',
        dirs.out,
        '--watch',
        '--interval-sec',
        '7',
      ],
      {
        readHead: async () => SHA_A,
        exec: mockExec([vuln('v1', true)], calls),
        log: () => {},
        tmpRoot: dirs.tmpRoot,
        sleep: async (ms: number) => void sleeps.push(ms),
        maxTicks: 3,
      },
    )
    assert.equal(code, sentinel.EXIT.GREEN)
    assert.equal(
      calls.length,
      1,
      'no --runs-dir: only the upper-bound step, and only for the first tick',
    )
    assert.deepEqual(sleeps, [7000, 7000])
  })

  it('upper-bound without a scorecard is INFRA (exit 3) and keeps the previous card', async () => {
    const dirs = fixtureDirs()
    const deps = { log: () => {}, tmpRoot: dirs.tmpRoot }
    await sentinel.tick(opts(dirs, ['--once']), {
      ...deps,
      readHead: async () => SHA_A,
      exec: mockExec([vuln('v1', true)], []),
    })
    const r = await sentinel.tick(opts(dirs, ['--once']), {
      ...deps,
      readHead: async () => SHA_B,
      exec: mockExec(null, []),
    })
    assert.equal(r.exitCode, sentinel.EXIT.INFRA)
    assert.equal(JSON.parse(readFileSync(dirs.out, 'utf8')).lastCheckedSha, SHA_A)
  })

  it('scorecard is secret-free: no paths, no raw death-map fields beyond the summary', async () => {
    const dirs = fixtureDirs()
    const leaky = {
      ...DEATH_MAP,
      targets: [
        {
          target: 'app-one',
          triggers: ['FUNNEL_CLIFF'],
          rawBody: SECRET_CANARY,
          path: dirs.runsDir,
        },
      ],
    }
    await sentinel.tick(opts(dirs, ['--once']), {
      readHead: async () => SHA_A,
      exec: mockExec([vuln('v1', true)], [], leaky),
      log: () => {},
      tmpRoot: dirs.tmpRoot,
    })
    const raw = readFileSync(dirs.out, 'utf8')
    assert.equal(raw.includes(SECRET_CANARY), false)
    for (const p of [dirs.farmDir, dirs.runsDir, dirs.repo, dirs.tmpRoot])
      assert.equal(raw.includes(p), false)
  })

  it('unparseable death-map output degrades to an error summary without failing the cycle', async () => {
    const dirs = fixtureDirs()
    const r = await sentinel.tick(opts(dirs, ['--once']), {
      readHead: async () => SHA_A,
      exec: async (cmd: string, args: string[]) => {
        if (args.includes('scripts/recall-death-map.mjs'))
          return { code: 0, timedOut: false, stdout: 'not json' }
        return mockExec([vuln('v1', true)], [])(cmd, args)
      },
      log: () => {},
      tmpRoot: dirs.tmpRoot,
    })
    assert.equal(r.exitCode, sentinel.EXIT.GREEN)
    assert.deepEqual(r.card.deathMap, { error: 'unparseable_json' })
    assert.equal(sentinel.cliffSummary(r.card.deathMap), 'error:unparseable_json')
  })
})
