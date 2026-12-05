// Hermetic: pure-timeout CI flake classification + rerun-without-red-lock, and the local slow-test
// timing-budget guard. No real gh / git / network.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const heal = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any>
const budget = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href
)) as Record<string, any>

const HEAD = 'a'.repeat(40)
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const STEP = 'fast-tests (2)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z '
const logOf = (...msgs: string[]) => msgs.map(m => `${STEP}${m}`).join('\n')
const timeoutLog = logOf(
  'Failing test files (unlisted failures):',
  '  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 25210ms) — widget renders — test timed out after 25000ms',
  '    - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  '      test timed out after 25000ms',
  'run-fast-tests: FAIL',
  '##[error]Process completed with exit code 1.',
)
const fileKillLog = logOf(
  '  FAIL tests/slow.test.ts (1 unlisted / 0 cases, 55002ms) — <timeout> — TIMEOUT (>55s)',
  '    - [unlisted] <timeout> (tests/slow.test.ts)',
)
const timeoutJobs = {
  jobs: [
    {
      name: 'fast-tests (2)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}

describe('pure timeout flake classification', () => {
  it('accepts pure node:test 25000ms timeouts and run-fast-tests file kills', () => {
    assert.equal(heal.isPureTimeoutFlake(timeoutLog), true)
    assert.equal(heal.isPureTimeoutFlake(fileKillLog), true)
    assert.equal(heal.isPureTimeoutFlake(timeoutLog.split('\n')), true)
    assert.equal(
      heal.isPureTimeoutFlake({ log: timeoutLog, failedSteps: ['Run fast hermetic unit suites'] }),
      true,
    )
  })

  it('rejects logs with any assertion, compile, lint, or format evidence', () => {
    for (const bad of [
      'AssertionError [ERR_ASSERTION]: Expected values to be strictly equal',
      'code: ERR_ASSERTION',
      'actual !== expected',
      "src/x.ts(3,1): error TS2322: Type 'string' is not assignable",
      'npx tsc --noEmit failed',
      'oxfmt: 2 files need formatting',
      'TypeError: cannot read properties of undefined',
    ]) {
      assert.equal(heal.isPureTimeoutFlake(`${timeoutLog}\n${STEP}${bad}`), false, bad)
    }
  })

  it('rejects when there is no timeout signal, a non-timeout failing file, or a non-test failed step', () => {
    assert.equal(heal.isPureTimeoutFlake(''), false)
    assert.equal(
      heal.isPureTimeoutFlake(
        logOf('  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1'),
      ),
      false,
    )
    const mixed = `${timeoutLog}\n${STEP}  FAIL tests/other.test.ts (1 unlisted / 2 cases, 90ms) — other case — exit 1`
    assert.equal(heal.isPureTimeoutFlake(mixed), false)
    assert.equal(
      heal.isPureTimeoutFlake({
        log: timeoutLog,
        failedSteps: ['Run fast hermetic unit suites', 'Static boundary checks'],
      }),
      false,
    )
  })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'accel-v2-heal-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [], entries: [] }),
  )
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  return {
    root,
    env,
    lockFile: join(dir, 'state', 'main-red.lock'),
    stateFile: join(dir, 'state', 'ci-heal-state.json'),
  }
}

function scenario({
  attempt,
  log,
  rerunCode = 0,
}: {
  attempt?: number
  log: string
  rerunCode?: number
}) {
  const sb = sandbox()
  const run = {
    databaseId: 901,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-04T10:00:00Z',
    url: '',
    ...(attempt ? { attempt } : {}),
  }
  const calls: Array<{ cmd: string; args: string[] }> = []
  const exec = (cmd: string, args: string[]) => {
    calls.push({ cmd, args })
    if (cmd === 'gh' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify([run]), stderr: '' }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return { code: 0, stdout: JSON.stringify(timeoutJobs), stderr: '' }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed'))
      return { code: 0, stdout: log, stderr: '' }
    if (cmd === 'gh' && args[1] === 'rerun') return { code: rerunCode, stdout: '', stderr: '' }
    if (cmd === 'git' && args.includes('log'))
      return { code: 0, stdout: `${HEAD}\tfeat: widget\n`, stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const go = (argv: string[]) => {
    const out: string[] = []
    const code = heal.main([...argv, '--json', '--root', sb.root], {
      exec: exec as Fn,
      env: sb.env,
      now: () => '2026-12-04T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }
  return { sb, calls, go }
}

describe('ci-auto-heal pure timeout rerun ladder', () => {
  it('attempt 1 pure timeout: reruns failed jobs once and never writes main-red.lock', () => {
    const { sb, calls, go } = scenario({ attempt: 1, log: timeoutLog })
    const r = go(['--heal'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'RERUN_TRANSIENT')
    assert.equal(r.json.reason, 'pure_timeout_flake')
    assert.equal(existsSync(sb.lockFile), false)
    assert.ok(
      calls.some(
        c =>
          c.cmd === 'gh' &&
          c.args[1] === 'rerun' &&
          c.args.includes('--failed') &&
          c.args.includes('901'),
      ),
    )
    assert.ok(!calls.some(c => c.cmd === 'node'), 'no Opus heal dispatch')
    assert.equal(JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['901'].rerunCount, 1)
    assert.ok(
      calls
        .find(c => c.args[1] === 'list')!
        .args.join(' ')
        .includes('attempt'),
    )
  })

  it('missing attempt field defaults to attempt 1; --check also defers the lock', () => {
    const { sb, calls, go } = scenario({ log: timeoutLog })
    const r = go(['--check'])
    assert.equal(r.json.status, 'FAILED')
    assert.equal(existsSync(sb.lockFile), false)
    assert.ok(!calls.some(c => c.args[1] === 'rerun'), '--check never reruns')
  })

  it('attempt 2 reproduced timeout writes main-red.lock and does not rerun again', () => {
    const { sb, calls, go } = scenario({ attempt: 2, log: timeoutLog })
    const r = go(['--heal', '--dry-run'])
    assert.equal(r.json.status, 'HEAL_OPUS')
    assert.ok(!calls.some(c => c.args[1] === 'rerun'))
    const live = scenario({ attempt: 2, log: timeoutLog })
    live.go(['--check'])
    assert.ok(readFileSync(live.sb.lockFile, 'utf8').includes(`sha=${HEAD}`))
    assert.equal(existsSync(sb.lockFile), false, 'dry-run never writes the lock')
  })

  it('attempt 1 with an assertion failure alongside the timeout writes main-red.lock', () => {
    const { sb, calls, go } = scenario({
      attempt: 1,
      log: `${timeoutLog}\n${STEP}AssertionError: expected 1 to equal 2`,
    })
    const r = go(['--check'])
    assert.equal(r.json.status, 'FAILED')
    assert.equal(existsSync(sb.lockFile), true)
    assert.ok(!calls.some(c => c.args[1] === 'rerun'))
  })

  it('a failed rerun of a timeout flake locks main and escalates', () => {
    const { sb, go } = scenario({ attempt: 1, log: timeoutLog, rerunCode: 1 })
    const r = go(['--heal'])
    assert.equal(r.code, 2)
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(r.json.reason, 'rerun_failed')
    assert.equal(existsSync(sb.lockFile), true)
  })
})

const TAP = [
  'TAP version 13',
  '# Subtest: widget suite',
  '    # Subtest: renders fast',
  '    ok 1 - renders fast',
  '      ---',
  '      duration_ms: 12.5',
  "      type: 'test'",
  '      ...',
  '    # Subtest: crawls slowly',
  '    ok 2 - crawls slowly',
  '      ---',
  '      duration_ms: 19500.25',
  "      type: 'test'",
  '      ...',
  '    1..2',
  'ok 1 - widget suite',
  '  ---',
  '  duration_ms: 19600',
  "  type: 'suite'",
  '  ...',
  '1..1',
].join('\n')

describe('slow-test timing budget', () => {
  it('parses leaf case durations from node TAP and skips suite rollups', () => {
    assert.deepEqual(budget.parseTapCaseDurations(TAP), [
      { name: 'widget suite > renders fast', ms: 13 },
      { name: 'widget suite > crawls slowly', ms: 19500 },
    ])
  })

  it('formats a concise top-5 SLOW_TEST_BUDGET_WARN summary over 12000ms', () => {
    const results = [
      {
        file: 'tests/a.test.ts',
        ms: 30000,
        cases: [
          { name: 'big case', ms: 26000 },
          { name: 'small', ms: 50 },
        ],
      },
      { file: 'tests/b.test.ts', ms: 15000 },
      { file: 'tests/c.test.ts', ms: 900 },
      ...Array.from({ length: 6 }, (_, i) => ({ file: `tests/m${i}.test.ts`, ms: 13000 + i })),
    ]
    const entries = budget.collectSlowEntries(results)
    assert.equal(entries.length, 8)
    const lines: string[] = budget.formatSlowTestBudgetSummary(entries)
    assert.equal(lines.length, 6)
    assert.match(
      lines[0],
      /^SLOW_TEST_BUDGET_WARN: 8 file\(s\)\/case\(s\) > 12000ms locally .*top 5:$/,
    )
    assert.match(lines[1], /26000ms {2}tests\/a\.test\.ts :: big case$/)
    assert.match(lines[2], /15000ms {2}tests\/b\.test\.ts \(whole file\)$/)
    assert.ok(!lines.some(l => l.includes('tests/c.test.ts')))
    assert.deepEqual(budget.formatSlowTestBudgetSummary([]), [])
  })

  it('flags a changed test case over 18000ms unless the file opts out; strict mode fails closed', () => {
    const results = [
      { file: 'tests/new.test.ts', ms: 20000, cases: [{ name: 'slow case', ms: 19000 }] },
      { file: 'tests/old.test.ts', ms: 20000, cases: [{ name: 'legacy', ms: 19000 }] },
    ]
    const changedTests = new Set(['tests/new.test.ts'])
    const sources: Record<string, string> = {
      'tests/new.test.ts': "import x from 'y'\n",
      'tests/old.test.ts': '',
    }
    const warn = budget.evaluateSlowTestBudget({
      results,
      changedTests,
      readFile: (f: string) => sources[f],
    })
    assert.equal(warn.exitCode, 0)
    assert.deepEqual(
      warn.violations.map((v: any) => v.file),
      ['tests/new.test.ts'],
    )
    assert.ok(
      warn.lines.some((l: string) =>
        l.startsWith(
          'SLOW_TEST_BUDGET_WARN: changed test tests/new.test.ts :: slow case took 19000ms',
        ),
      ),
    )
    const strict = budget.evaluateSlowTestBudget({
      results,
      changedTests,
      readFile: (f: string) => sources[f],
      strict: true,
    })
    assert.equal(strict.exitCode, 1)
    assert.ok(strict.lines.some((l: string) => l.startsWith('SLOW_TEST_BUDGET_FAIL:')))
    sources['tests/new.test.ts'] = '// @slow-budget-ok: golden multi-hop e2e\n'
    const optedOut = budget.evaluateSlowTestBudget({
      results,
      changedTests,
      readFile: (f: string) => sources[f],
      strict: true,
    })
    assert.equal(optedOut.exitCode, 0)
    assert.equal(optedOut.violations.length, 0)
  })

  it('resolves changed tests from KOVO_CHANGED_TESTS before BASE_SHA', () => {
    const env = {
      KOVO_CHANGED_TESTS: 'tests/a.test.ts, ./tests/b.test.ts\nsrc/x.ts',
      BASE_SHA: 'abc',
    }
    const r = budget.resolveChangedTests({
      env,
      exec: () => {
        throw new Error('git must not run')
      },
    })
    assert.deepEqual([...r.files], ['tests/a.test.ts', 'tests/b.test.ts'])
    const viaGit = budget.resolveChangedTests({
      env: { BASE_SHA: 'abc123' },
      exec: (_c: string, args: string[]) => {
        assert.deepEqual(args.slice(-4), ['--diff-filter=AMR', 'abc123', '--', 'tests'])
        return { status: 0, stdout: 'tests/c.test.ts\ntests/fixtures/x.json\n' }
      },
    })
    assert.equal(viaGit.source, 'BASE_SHA')
    assert.deepEqual([...viaGit.files], ['tests/c.test.ts'])
    assert.equal(
      budget.resolveChangedTests({ env: { BASE_SHA: '--evil' } }).source,
      'invalid_base_sha',
    )
  })
})
