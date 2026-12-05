// Hermetic: GHA gets 2x test timeouts (run-fast-tests), and a GHA-only timeout whose test files pass
// locally never red-locks main (ci-auto-heal LOCAL_GREEN_CI_TIMEOUT + merge-stream ci_check). No real
// gh / network; local test re-runs go through an injected exec or a fake `npx` on PATH.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const heal = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any>

const HEAD = 'd'.repeat(40)
const RUN_ID = 931
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(d)
  return d
}

const STEP = 'fast-tests (3)\tRun fast hermetic unit suites\t2026-12-05T10:01:00.000Z '
const logOf = (...msgs: string[]) => msgs.map(m => `${STEP}${m}`).join('\n')
const caseTimeoutLog = logOf(
  'Failing test files (unlisted failures):',
  '  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 50210ms) — widget renders — test timed out after 50000ms',
  '    - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  '      test timed out after 50000ms',
  'run-fast-tests: FAIL',
  '##[error]Process completed with exit code 1.',
)
const fileKillLog = logOf(
  '  FAIL tests/slow.test.ts (1 unlisted / 0 cases, 110002ms) — <timeout> — TIMEOUT (>110s)',
  '    - [unlisted] <timeout> (tests/slow.test.ts)',
)
const timeoutJobs = {
  jobs: [
    {
      name: 'fast-tests (3)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}

describe('run-fast-tests: GHA gets 2x test timeouts', () => {
  const budgets = (env: Record<string, string | undefined>) => {
    const childEnv: Record<string, string | undefined> = {
      ...process.env,
      CI: undefined,
      GITHUB_ACTIONS: undefined,
      ...env,
    }
    for (const k of Object.keys(childEnv)) if (childEnv[k] === undefined) delete childEnv[k]
    const r = spawnSync(
      'bash',
      [join(REPO_ROOT, 'scripts', 'run-fast-tests.sh'), '--print-timeouts'],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: childEnv as NodeJS.ProcessEnv,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout.split('\n').find(l => l.startsWith('{'))!)
  }

  it('local runs keep the fast 25000ms per-case / 55s per-file budgets', () => {
    const b = budgets({})
    assert.equal(b.isCi, false)
    assert.equal(b.caseTimeoutMs, 25_000)
    assert.equal(b.fileTimeoutMs, 55_000)
    assert.equal(b.uiCaseTimeoutMs, 180_000)
  })

  it('CI=true or GITHUB_ACTIONS=true doubles per-case (25000 -> 50000) and per-file (55 -> 110s) timeouts', () => {
    for (const env of [{ CI: 'true' }, { GITHUB_ACTIONS: 'true' }]) {
      const b = budgets(env)
      assert.equal(b.isCi, true)
      assert.equal(b.caseTimeoutMs, 50_000)
      assert.equal(b.fileTimeoutMs, 110_000)
      assert.equal(b.uiCaseTimeoutMs, 360_000)
      assert.equal(b.batchTimeoutCapMs, 360_000)
    }
  })

  it('the scaled TIMEOUT (>110s) file kill is still a pure timeout flake', () => {
    assert.equal(heal.isPureTimeoutFlake(fileKillLog), true)
    assert.deepEqual(heal.extractTimedOutTestFiles(fileKillLog), ['tests/slow.test.ts'])
    assert.deepEqual(heal.extractTimedOutTestFiles(caseTimeoutLog.split('\n')), [
      'tests/widget.test.ts',
    ])
    assert.deepEqual(
      heal.extractTimedOutTestFiles(
        logOf('FAIL tests/../etc/x.test.ts (1 / 1, 1ms) — TIMEOUT (>110s)'),
      ),
      [],
    )
  })
})

interface Scenario {
  attempt?: number
  log?: string
  localCode?: number
  hasHead?: boolean
  lockRunId?: number
}

function scenario({
  attempt = 1,
  log = caseTimeoutLog,
  localCode = 0,
  hasHead = true,
  lockRunId,
}: Scenario = {}) {
  const dir = tmp('gha-timeout-heal-')
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(join(root, 'tests', 'widget.test.ts'), '')
  writeFileSync(join(root, 'tests', 'slow.test.ts'), '')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const lockFile = join(dir, 'state', 'main-red.lock')
  const stateFile = join(dir, 'state', 'ci-heal-state.json')
  if (lockRunId !== undefined) {
    mkdirSync(dirname(lockFile), { recursive: true })
    writeFileSync(
      lockFile,
      `locked_at=x\nbase=main\nsha=${HEAD}\nreason=CI verify.yml run #${lockRunId} concluded failure on main\nsource=ci_check\n`,
    )
  }
  const run = {
    databaseId: RUN_ID,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-05T10:00:00Z',
    url: '',
    attempt,
  }
  const calls: Array<{ cmd: string; args: string[]; opts?: any }> = []
  const exec = (cmd: string, args: string[], opts?: any) => {
    calls.push({ cmd, args, opts })
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'gh' && args[1] === 'list') return ok(JSON.stringify([run]))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return ok(JSON.stringify(timeoutJobs))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed')) return ok(log)
    if (cmd === 'git' && args.includes('rev-parse') && args.includes('HEAD')) return ok(`${HEAD}\n`)
    if (cmd === 'git' && args.includes('merge-base'))
      return { code: hasHead ? 0 : 1, stdout: '', stderr: '' }
    if (cmd === 'npx') return { code: localCode, stdout: '', stderr: '' }
    return ok()
  }
  const go = (argv: string[]) => {
    const out: string[] = []
    const code = heal.main([...argv, '--json', '--root', root], {
      exec: exec as Fn,
      env,
      now: () => '2026-12-05T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }
  const state = () => JSON.parse(readFileSync(stateFile, 'utf8')).runs[String(RUN_ID)]
  const reruns = () => calls.filter(c => c.cmd === 'gh' && c.args[1] === 'rerun')
  const localRuns = () => calls.filter(c => c.cmd === 'npx')
  return { calls, go, lockFile, state, reruns, localRuns }
}

describe('ci-auto-heal: GHA-only timeouts that pass locally never lock main', () => {
  it('attempt 1: timed-out file passes locally -> LOCAL_GREEN_CI_TIMEOUT, rerun --failed, no lock, exit 0', () => {
    const s = scenario()
    const r = s.go(['--heal'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(r.json.runId, String(RUN_ID))
    assert.equal(r.json.headSha, HEAD)
    assert.deepEqual(r.json.localVerifiedFiles, ['tests/widget.test.ts'])
    assert.equal(r.json.rerunQueued, true)
    assert.equal(existsSync(s.lockFile), false)
    const [local] = s.localRuns()
    assert.deepEqual(local.args, ['tsx', '--test', '--test-timeout=25000', 'tests/widget.test.ts'])
    assert.equal(local.opts.timeout, 55_000, 'local re-run keeps the fast 55s file budget')
    assert.equal(s.reruns().length, 1)
    assert.ok(
      s.reruns()[0].args.includes('--failed') && s.reruns()[0].args.includes(String(RUN_ID)),
    )
    assert.ok(!s.calls.some(c => c.cmd === 'node'), 'no Opus heal dispatch')
    assert.equal(s.state().classification.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(s.state().classification.runAttempt, 1)
  })

  it('clears a main-red.lock stamped for this exact runId, but never a lock for another run', () => {
    const same = scenario({ lockRunId: RUN_ID })
    const r = same.go(['--check'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(r.json.lockCleared, true)
    assert.equal(existsSync(same.lockFile), false)
    assert.equal(same.reruns().length, 0, '--check never reruns')
    const other = scenario({ lockRunId: RUN_ID + 1 })
    assert.equal(other.go(['--check']).json.lockCleared, false)
    assert.equal(existsSync(other.lockFile), true)
  })

  it('attempt 2 that still passes locally: no lock and no second rerun', () => {
    const s = scenario({ attempt: 2, log: fileKillLog })
    const r = s.go(['--heal'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.deepEqual(r.json.localVerifiedFiles, ['tests/slow.test.ts'])
    assert.equal(r.json.rerunQueued, false)
    assert.equal(s.reruns().length, 0)
    assert.equal(existsSync(s.lockFile), false)
  })

  it('locks main when the timed-out file also fails / times out locally', () => {
    const s = scenario({ localCode: 1 })
    const r = s.go(['--check'])
    assert.equal(r.code, 1)
    assert.equal(r.json.status, 'FAILED')
    assert.ok(readFileSync(s.lockFile, 'utf8').includes(`run #${RUN_ID}`))
    assert.equal(s.state().classification.status, 'LOCAL_RED_CI_TIMEOUT')
    const dry = scenario({ localCode: 1 }).go(['--heal', '--dry-run'])
    assert.equal(
      dry.json.status,
      'HEAL_OPUS',
      'a locally reproduced timeout heals like any real failure',
    )
  })

  it('locks main on an assertion failure alongside the timeout without re-running anything locally', () => {
    const s = scenario({ log: `${caseTimeoutLog}\n${STEP}AssertionError: expected 1 to equal 2` })
    const r = s.go(['--check'])
    assert.equal(r.json.status, 'FAILED')
    assert.equal(existsSync(s.lockFile), true)
    assert.equal(s.localRuns().length, 0)
    assert.equal(s.state().classification.status, 'RED')
  })

  it('a checkout lacking the run headSha is unverifiable: keeps the attempt-1 rerun ladder', () => {
    const s = scenario({ hasHead: false })
    const r = s.go(['--heal'])
    assert.equal(r.json.status, 'RERUN_TRANSIENT')
    assert.equal(r.json.reason, 'pure_timeout_flake')
    assert.equal(s.localRuns().length, 0)
    assert.equal(s.state().localVerify.reason, 'local_checkout_lacks_run_head')
  })
})

describe('merge-stream.sh ci_check: LOCAL_GREEN_CI_TIMEOUT never stamps main-red.lock', () => {
  function mergeStream(opts: {
    attempt?: number
    classification?: unknown
    npxCode?: number
    preLock?: boolean
  }) {
    const dir = tmp('gha-timeout-ms-')
    const repo = join(dir, 'repo')
    const git = (...args: string[]) =>
      spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).stdout.trim()
    mkdirSync(join(repo, 'tests'), { recursive: true })
    writeFileSync(join(repo, 'tests', 'widget.test.ts'), '')
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'base')
    const head = git('rev-parse', 'main')
    const runs = [
      {
        databaseId: RUN_ID,
        headSha: head,
        status: 'completed',
        conclusion: 'failure',
        createdAt: '2026-12-05T10:00:00Z',
        url: '',
        attempt: opts.attempt ?? 1,
      },
    ]
    writeFileSync(join(dir, 'runs.json'), JSON.stringify(runs))
    writeFileSync(join(dir, 'jobs.json'), JSON.stringify(timeoutJobs))
    writeFileSync(join(dir, 'log.txt'), caseTimeoutLog)
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const gh = join(bin, 'fake-gh')
    writeFileSync(
      gh,
      [
        '#!/usr/bin/env bash',
        `case "$*" in *list*) cat '${join(dir, 'runs.json')}';; *--log-failed*) cat '${join(dir, 'log.txt')}';;`,
        `  *jobs*) cat '${join(dir, 'jobs.json')}';; *) exit 0;; esac`,
      ].join('\n'),
    )
    writeFileSync(
      join(bin, 'npx'),
      `#!/usr/bin/env bash\necho "$*" >> '${join(dir, 'npx.calls')}'\nexit ${opts.npxCode ?? 0}\n`,
    )
    chmodSync(gh, 0o755)
    chmodSync(join(bin, 'npx'), 0o755)
    const stateDir = join(dir, 'state')
    mkdirSync(stateDir)
    if (opts.classification) {
      writeFileSync(
        join(stateDir, 'ci-heal-state.json'),
        JSON.stringify({
          version: 1,
          consecutive: 0,
          runs: { [RUN_ID]: { classification: opts.classification } },
        }),
      )
    }
    const lockFile = join(stateDir, 'main-red.lock')
    if (opts.preLock)
      writeFileSync(
        lockFile,
        `locked_at=x\nbase=main\nsha=${head}\nreason=CI verify.yml run #${RUN_ID} concluded failure on main\nsource=ci_check\n`,
      )
    const res = spawnSync(
      'bash',
      [
        join(REPO_ROOT, 'scripts', 'merge-stream.sh'),
        'main',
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
          PATH: `${bin}:${process.env.PATH}`,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_CI_HEAL_STATE_DIR: stateDir,
          KOVO_GH_BIN: gh,
        },
      },
    )
    const status = JSON.parse(res.stdout.trim().split('\n').pop()!).status as string
    const npxCalls = existsSync(join(dir, 'npx.calls'))
      ? readFileSync(join(dir, 'npx.calls'), 'utf8')
      : ''
    return { locked: existsSync(lockFile), status, npxCalls }
  }

  it('already classified LOCAL_GREEN_CI_TIMEOUT for this run attempt: no lock (and a stale lock for it is cleared)', () => {
    const r = mergeStream({
      classification: { status: 'LOCAL_GREEN_CI_TIMEOUT', runAttempt: 1 },
      preLock: true,
    })
    assert.equal(r.locked, false)
    assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
    assert.equal(r.npxCalls, '', 'cached classification: no local re-run')
  })

  it('unclassified pure timeout: delegates to ci-auto-heal, which re-runs the file locally; green -> no lock', () => {
    const r = mergeStream({})
    assert.match(r.npxCalls, /--test .*tests\/widget\.test\.ts/)
    assert.equal(r.locked, false)
    assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
  })

  it('locks when the timed-out file fails locally or the classification is for another attempt', () => {
    const red = mergeStream({ npxCode: 1 })
    assert.equal(red.locked, true)
    assert.equal(red.status, 'BLOCKED_RED_MAIN')
    const stale = mergeStream({
      attempt: 2,
      classification: { status: 'LOCAL_GREEN_CI_TIMEOUT', runAttempt: 1 },
      npxCode: 1,
    })
    assert.equal(stale.locked, true)
  })
})
