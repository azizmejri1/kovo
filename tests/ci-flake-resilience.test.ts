/**
 * CI flake resilience:
 *   1. `scripts/run-fast-tests.mjs` contention-flake retry: a file that failed while overlapping another in-flight
 *      unit is re-run ONCE in isolation after the pool drains. An isolated pass is a visible `FLAKY_PASS` plus a
 *      `{ ts, sha, file, reason }` row in `${KOVO_STATE_DIR}/flake-ledger.jsonl`; a 2nd failure stays a hard FAIL.
 *      Covered as pure helpers and end to end through `scripts/run-fast-tests.sh`.
 *   2. `scripts/merge-stream.sh` red-lock auto-clear: a CI-sourced stale `main-red.lock` is removed when verify.yml
 *      concluded `success` on the locked sha (or a newer main sha) and kept on `failure`, on a missing `gh`, and
 *      for a manual operator lock.
 * Hermetic: temp dirs, temp git repos, a fake `gh`; no network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface FakeResult {
  file: string
  ok: boolean
  overlapped?: boolean
  reason?: string
}
interface RetryEntry {
  file: string
  reason: string
}
interface RetryOutcome {
  concurrency: number
  skipped: string | null
  flaky: RetryEntry[]
  failedAgain: RetryEntry[]
}
interface LedgerOutcome {
  path: string
  written: number
  error: string | null
}
/** Typed view of the untyped ESM helpers in scripts/run-fast-tests.mjs. */
const {
  appendFlakeLedger,
  flakeLedgerEntries,
  flakeLedgerPath,
  flakeRetryDisabled,
  formatFlakeRetrySummary,
  planFlakeRetries,
  runIsolatedFlakeRetries,
} = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href)) as {
  appendFlakeLedger: (entries: unknown[], opts: { path: string }) => LedgerOutcome
  flakeLedgerEntries: (
    flaky: Array<{ file: string; reason: string }>,
    opts: { sha: string; now?: () => Date },
  ) => Array<Record<string, string>>
  flakeLedgerPath: (env: Record<string, string>) => string
  flakeRetryDisabled: (opts: { argv?: string[]; env: Record<string, string> }) => boolean
  formatFlakeRetrySummary: (outcome: RetryOutcome, ledger?: LedgerOutcome | null) => string[]
  planFlakeRetries: (
    results: FakeResult[],
    opts: { concurrency: number; enabled?: boolean },
  ) => { candidates: FakeResult[]; skipped: string | null }
  runIsolatedFlakeRetries: (
    results: FakeResult[],
    opts: {
      concurrency: number
      enabled?: boolean
      rerun: (file: string) => Promise<{ file: string; ok: boolean }>
    },
  ) => Promise<RetryOutcome>
}

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('run-fast-tests.mjs: contention-flake isolated retry', () => {
  const failing = (file: string, overlapped = true): FakeResult => ({
    file,
    ok: false,
    overlapped,
    reason: 'case timed out',
  })

  test('only overlapped failures under concurrency > 1 are planned; mass failures and opt-out retry nothing', () => {
    const results = [
      failing('tests/a.test.ts'),
      failing('tests/b.test.ts', false),
      { file: 'tests/c.test.ts', ok: true },
    ]
    assert.deepEqual(
      planFlakeRetries(results, { concurrency: 4 }).candidates.map(r => r.file),
      ['tests/a.test.ts'],
    )
    assert.equal(planFlakeRetries(results, { concurrency: 1 }).skipped, 'serial_run')
    assert.equal(planFlakeRetries(results, { concurrency: 4, enabled: false }).skipped, 'disabled')
    assert.equal(
      planFlakeRetries([failing('tests/b.test.ts', false)], { concurrency: 4 }).skipped,
      'no_overlap',
    )
    const mass = ['a', 'b', 'c'].map(n => failing(`tests/${n}.test.ts`))
    assert.deepEqual(planFlakeRetries(mass, { concurrency: 2 }), {
      candidates: [],
      skipped: 'mass_failure',
    })
    assert.deepEqual(
      planFlakeRetries([{ file: 'tests/c.test.ts', ok: true }], { concurrency: 4 }),
      {
        candidates: [],
        skipped: null,
      },
    )
  })

  test('fail in parallel + pass in isolation -> FLAKY_PASS; fail twice -> failedAgain; retries never overlap', async () => {
    const results = [failing('tests/flaky.test.ts'), failing('tests/broken.test.ts')]
    let running = 0
    let peak = 0
    const calls: string[] = []
    const outcome = await runIsolatedFlakeRetries(results, {
      concurrency: 4,
      rerun: async (file: string) => {
        calls.push(file)
        running += 1
        peak = Math.max(peak, running)
        await new Promise(r => setTimeout(r, 5))
        running -= 1
        return { file, ok: file === 'tests/flaky.test.ts' }
      },
    })
    assert.deepEqual(
      calls,
      ['tests/flaky.test.ts', 'tests/broken.test.ts'],
      'each candidate re-runs exactly once',
    )
    assert.equal(peak, 1, 'isolated retries run with zero concurrent neighbours')
    assert.deepEqual(
      outcome.flaky.map(f => f.file),
      ['tests/flaky.test.ts'],
    )
    assert.deepEqual(
      outcome.failedAgain.map(f => f.file),
      ['tests/broken.test.ts'],
    )
    const lines = formatFlakeRetrySummary(outcome)
    assert.match(lines.join('\n'), /^FLAKY_PASS: tests\/flaky\.test\.ts/m)
    assert.match(lines.join('\n'), /^FLAKE_RETRY_FAIL: tests\/broken\.test\.ts/m)

    const thrown = await runIsolatedFlakeRetries([failing('tests/x.test.ts')], {
      concurrency: 2,
      rerun: async () => {
        throw new Error('spawn failed')
      },
    })
    assert.deepEqual(
      thrown.failedAgain.map(f => f.file),
      ['tests/x.test.ts'],
      'a crashing retry is a failure',
    )
  })

  test('flake ledger: KOVO_STATE_DIR path, structured JSONL rows, unwritable dir never throws', t => {
    const dir = tempDir(t, 'kovo-flake-ledger-')
    const path = flakeLedgerPath({ KOVO_STATE_DIR: dir })
    assert.equal(path, join(dir, 'flake-ledger.jsonl'))
    assert.equal(flakeLedgerPath({ HOME: '/home/u' }), '/home/u/.config/kovo/flake-ledger.jsonl')
    const rows = flakeLedgerEntries(
      [{ file: './tests/flaky.test.ts', reason: 'case\n timed out' }],
      {
        sha: 'abc1234',
        now: () => new Date('2026-12-07T00:00:00Z'),
      },
    )
    assert.deepEqual(rows, [
      {
        ts: '2026-12-07T00:00:00.000Z',
        sha: 'abc1234',
        file: 'tests/flaky.test.ts',
        reason: 'contention_fail_isolated_pass: case timed out',
      },
    ])
    assert.deepEqual(appendFlakeLedger(rows, { path }), { path, written: 1, error: null })
    appendFlakeLedger(rows, { path })
    const lines = readFileSync(path, 'utf8').trim().split('\n')
    assert.equal(lines.length, 2, 'the ledger is append-only')
    assert.deepEqual(JSON.parse(lines[0]!), rows[0])

    const blocker = join(dir, 'not-a-dir')
    writeFileSync(blocker, 'x')
    const bad = appendFlakeLedger(rows, { path: join(blocker, 'flake-ledger.jsonl') })
    assert.equal(bad.written, 0)
    assert.ok(bad.error, 'an unwritable state dir is reported, not thrown')
    assert.match(
      formatFlakeRetrySummary(
        { concurrency: 2, skipped: null, flaky: [], failedAgain: [] },
        bad,
      ).join('\n'),
      /^WARN: flake-ledger not written/m,
    )
  })

  test('opt-out: --no-flake-retry flag or KOVO_NO_FLAKE_RETRY=1', () => {
    assert.equal(flakeRetryDisabled({ argv: ['--no-flake-retry'], env: {} }), true)
    assert.equal(flakeRetryDisabled({ env: { KOVO_NO_FLAKE_RETRY: '1' } }), true)
    assert.equal(flakeRetryDisabled({ env: { KOVO_NO_FLAKE_RETRY: '0' } }), false)
    assert.equal(flakeRetryDisabled({ env: {} }), false)
  })
})

describe('run-fast-tests.sh: isolated retry end to end', () => {
  const HDR = ['@', 'isolated'].join('')
  const PURE_SRC =
    "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('x', () => { assert.equal(1, 1) })\n"

  function runner(
    t: { after: (fn: () => void) => void },
    fixture: string,
    extraArgs: string[] = [],
    { withoutHelper = false }: { withoutHelper?: boolean } = {},
  ) {
    const dir = tempDir(t, 'kovo-flake-e2e-')
    const root = join(dir, 'shadow-root')
    const testsDir = join(root, 'tests')
    mkdirSync(testsDir, { recursive: true })
    if (withoutHelper) {
      // Synthetic checkout without scripts/run-fast-tests.mjs (fixture repos copy only the .sh).
      mkdirSync(join(root, 'scripts'))
      for (const name of readdirSync(join(REPO_ROOT, 'scripts'))) {
        if (name !== 'run-fast-tests.mjs')
          symlinkSync(join(REPO_ROOT, 'scripts', name), join(root, 'scripts', name))
      }
    } else {
      symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    }
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    writeFileSync(
      join(testsDir, 'subject.test.ts'),
      fixture.replaceAll('__MARKER__', JSON.stringify(join(dir, 'ran-once'))),
    )
    writeFileSync(join(testsDir, 'neighbour.test.ts'), PURE_SRC)
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const stateDir = join(dir, 'state')
    const res = spawnSync(
      'bash',
      [
        join(root, 'scripts/run-fast-tests.sh'),
        '--suites-only',
        '--json',
        '--jobs',
        '2',
        '--tests-dir',
        testsDir,
        '--quarantine',
        qPath,
        ...extraArgs,
      ],
      {
        cwd: root,
        env: {
          ...process.env,
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_STATE_DIR: stateDir,
          KOVO_NO_FLAKE_RETRY: '',
        },
        encoding: 'utf8',
        timeout: 90_000,
      },
    )
    const parsed = JSON.parse(res.stdout) as {
      ok: boolean
      failedFiles: Array<{ file: string }>
      flakeRetry: {
        enabled: boolean
        flakyPass: Array<{ file: string }>
        failedAgain: string[]
        skipped: string | null
      }
      files: Array<{ file: string; mode: string; ok: boolean }>
    }
    const ledgerPath = join(stateDir, 'flake-ledger.jsonl')
    const ledger = existsSync(ledgerPath)
      ? readFileSync(ledgerPath, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as Record<string, string>)
      : []
    return { status: res.status, stderr: res.stderr, parsed, ledger }
  }

  // Fails on its first execution (beside its neighbour) and passes on any later run.
  const FLAKY_ONCE =
    [
      `// ${HDR}: deliberately order-dependent fixture`,
      "import assert from 'node:assert/strict'",
      "import { existsSync, writeFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      "test('fails first, passes on retry', () => {",
      '  const seen = existsSync(__MARKER__)',
      "  writeFileSync(__MARKER__, 'x')",
      '  assert.equal(seen, true)',
      '})',
    ].join('\n') + '\n'
  const ALWAYS_FAILS =
    [
      `// ${HDR}: deterministic failure`,
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('always fails', () => { assert.equal(1, 2) })",
    ].join('\n') + '\n'

  test('1 fail in parallel + 1 pass in isolation -> FLAKY_PASS, exit 0, flake-ledger JSONL row', t => {
    const r = runner(t, FLAKY_ONCE)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.parsed.ok, true)
    assert.deepEqual(
      r.parsed.flakeRetry.flakyPass.map(f => f.file),
      ['tests/subject.test.ts'],
    )
    assert.equal(
      r.parsed.files.find(f => f.file === 'tests/subject.test.ts')?.mode,
      'isolated-retry',
    )
    assert.match(r.stderr, /FLAKY_PASS: tests\/subject\.test\.ts/)
    assert.equal(r.ledger.length, 1)
    assert.deepEqual(Object.keys(r.ledger[0]!).sort(), ['file', 'reason', 'sha', 'ts'])
    assert.equal(r.ledger[0]!.file, 'tests/subject.test.ts')
    assert.match(r.ledger[0]!.reason!, /^contention_fail_isolated_pass: /)
  })

  test('2 consecutive fails -> hard FAIL exit 1, no ledger row', t => {
    const r = runner(t, ALWAYS_FAILS)
    assert.equal(r.status, 1)
    assert.equal(r.parsed.ok, false)
    assert.deepEqual(
      r.parsed.failedFiles.map(f => f.file),
      ['tests/subject.test.ts'],
    )
    assert.deepEqual(r.parsed.flakeRetry.failedAgain, ['tests/subject.test.ts'])
    assert.deepEqual(r.ledger, [])
  })

  test('--no-flake-retry keeps the first failure a hard FAIL', t => {
    const r = runner(t, FLAKY_ONCE, ['--no-flake-retry'])
    assert.equal(r.status, 1)
    assert.deepEqual(
      r.parsed.failedFiles.map(f => f.file),
      ['tests/subject.test.ts'],
    )
    assert.equal(r.parsed.flakeRetry.skipped, 'disabled')
    assert.deepEqual(r.ledger, [])
  })

  test('checkout without scripts/run-fast-tests.mjs: no retry, failure stays hard FAIL with a visible WARN', t => {
    const r = runner(t, FLAKY_ONCE, [], { withoutHelper: true })
    assert.equal(r.status, 1)
    assert.deepEqual(
      r.parsed.failedFiles.map(f => f.file),
      ['tests/subject.test.ts'],
    )
    assert.equal(r.parsed.flakeRetry.enabled, false)
    assert.equal(r.parsed.flakeRetry.skipped, 'helper_missing')
    assert.match(r.stderr, /WARN: flake retry unavailable \(scripts\/run-fast-tests\.mjs missing\)/)
    assert.deepEqual(r.ledger, [])
  })
})

describe('merge-stream.sh: stale main-red.lock auto-clear', () => {
  function mergeStream(
    t: { after: (fn: () => void) => void },
    opts: {
      runs?: Array<Record<string, unknown>>
      ghMissing?: boolean
      ghFails?: boolean
      manualLock?: boolean
      lockOnParent?: boolean
    },
  ) {
    const dir = tempDir(t, 'kovo-ms-autoclear-')
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        [
          '-C',
          repo,
          '-c',
          'user.name=t',
          '-c',
          'user.email=t@t',
          '-c',
          'commit.gpgsign=false',
          ...args,
        ],
        {
          encoding: 'utf8',
        },
      ).trim()
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), 'base\n')
    git('add', '.')
    git('commit', '-qm', 'base')
    const parent = git('rev-parse', 'main')
    writeFileSync(join(repo, 'a.txt'), 'fix\n')
    git('commit', '-qam', 'fix')
    const head = git('rev-parse', 'main')
    git('checkout', '-qb', 'feat/x')
    writeFileSync(join(repo, 'b.txt'), 'feature\n')
    git('add', '.')
    git('commit', '-qm', 'feature')
    git('checkout', '-q', 'main')
    const lockedSha = opts.lockOnParent ? parent : head
    const runs = (opts.runs ?? []).map(r => ({
      ...r,
      headSha: r.headSha === 'PARENT' ? parent : r.headSha === 'HEAD' ? head : r.headSha,
    }))
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const gh = join(bin, 'fake-gh')
    writeFileSync(join(dir, 'runs.json'), JSON.stringify(runs))
    writeFileSync(
      gh,
      `#!/usr/bin/env bash\n${opts.ghFails ? 'exit 4' : `case "$*" in *list*) cat '${join(dir, 'runs.json')}';; *) exit 0;; esac`}\n`,
    )
    chmodSync(gh, 0o755)
    const stateDir = join(dir, 'state')
    mkdirSync(stateDir)
    const lockFile = join(stateDir, 'main-red.lock')
    writeFileSync(
      lockFile,
      opts.manualLock
        ? `locked_at=x\nbase=main\nsha=${lockedSha}\nreason=operator hold\n`
        : `locked_at=x\nbase=main\nsha=${lockedSha}\nreason=CI verify.yml run #41 concluded failure on main\nsource=ci_check\n`,
    )
    const res = spawnSync(
      'bash',
      [
        join(REPO_ROOT, 'scripts', 'merge-stream.sh'),
        'feat/x',
        '--base',
        'main',
        '--gate-cmd',
        'true',
        '--dry-run',
        '--json',
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_CI_HEAL_STATE_DIR: stateDir,
          KOVO_GH_BIN: opts.ghMissing ? join(bin, 'no-such-gh') : gh,
          KOVO_MERGE_SKIP_CI_CHECK: '',
          KOVO_MERGE_SKIP_KERNEL_REVIEW: '1',
          KOVO_MERGE_LOCK_DIR: 'off',
          KOVO_NO_REMOTE_SYNC: '1',
          KOVO_MERGE_WARM_SLOTS: '0',
        },
      },
    )
    const status = (JSON.parse(res.stdout.trim().split('\n').pop() || '{}') as { status?: string })
      .status
    return { status, locked: existsSync(lockFile), stderr: res.stderr }
  }

  test('success on the locked sha (re-run) clears the lock and the merge proceeds', t => {
    const r = mergeStream(t, { runs: [{ databaseId: 77, headSha: 'HEAD', conclusion: 'success' }] })
    assert.equal(r.locked, false, r.stderr)
    assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
    assert.match(
      r.stderr,
      /AUTO_CLEARED_RED_LOCK — CI verify\.yml run #77 succeeded on [0-9a-f]{40}/,
    )
  })

  test('success on a newer main sha (descendant of the locked sha) clears the lock', t => {
    const r = mergeStream(t, {
      lockOnParent: true,
      runs: [
        { databaseId: 78, headSha: 'HEAD', conclusion: 'success' },
        { databaseId: 41, headSha: 'PARENT', conclusion: 'failure' },
      ],
    })
    assert.equal(r.locked, false, r.stderr)
    assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
  })

  test('failure, in-progress, missing gh, gh error, or a manual lock keep main-red.lock', t => {
    for (const opts of [
      { runs: [{ databaseId: 79, headSha: 'HEAD', conclusion: 'failure' }] },
      { runs: [{ databaseId: 80, headSha: 'HEAD', conclusion: '' }] },
      {
        lockOnParent: true,
        runs: [
          { databaseId: 81, headSha: 'HEAD', conclusion: 'failure' },
          { databaseId: 82, headSha: 'PARENT', conclusion: 'success' },
        ],
      },
      { ghMissing: true, runs: [{ databaseId: 83, headSha: 'HEAD', conclusion: 'success' }] },
      { ghFails: true },
      { manualLock: true, runs: [{ databaseId: 84, headSha: 'HEAD', conclusion: 'success' }] },
    ]) {
      const r = mergeStream(t, opts)
      assert.equal(r.status, 'BLOCKED_RED_MAIN', `${JSON.stringify(opts)}\n${r.stderr}`)
      assert.equal(r.locked, true, JSON.stringify(opts))
    }
  })
})
