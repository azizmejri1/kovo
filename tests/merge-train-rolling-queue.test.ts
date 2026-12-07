/**
 * scripts/lib/merge-train-queue.mjs — single rolling merge-train queue + its merge-batch / red-lock wiring.
 * Hermetic: temp git repos, injected gate / Opus review, stub `gh`; no network, no worker-gate.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mtq-test',
  GIT_AUTHOR_EMAIL: 'mtq@test.local',
  GIT_COMMITTER_NAME: 'mtq-test',
  GIT_COMMITTER_EMAIL: 'mtq@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const REVIEWER = 'claude-opus-5-5'
const fakeSha = (i: number) => i.toString(16).padStart(40, 'a')

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupRepo(t: TestContext, branches: string[]) {
  const repo = tmp(t, 'kovo-mtq-repo-')
  const stateDir = tmp(t, 'kovo-mtq-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `touch ${file}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  for (const b of branches) {
    git('checkout', '-q', '-b', b, 'main')
    commit(`${b}.txt`, b)
  }
  git('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const head = (ref: string) => git('rev-parse', ref)
  const note = (sha: string, fields: Record<string, string>) =>
    git(
      'notes',
      `--ref=${q.PREMERGE_NOTES_REF}`,
      'add',
      '-f',
      '-m',
      q.formatPremergeReviewNote(fields),
      sha,
    )
  return { repo, stateDir, file, git, commit, head, note }
}

const okKernel = () => ({ ok: true })

/** Run `script` (ESM, `lib` bound to the queue module) in N concurrent node processes. */
function runConcurrent(n: number, script: (i: number) => string): Promise<string[]> {
  return Promise.all(
    Array.from(
      { length: n },
      (_, i) =>
        new Promise<string>((res, rej) => {
          const src = `const lib = await import(${JSON.stringify(pathToFileURL(LIB).href)});\n${script(i)}`
          const c = spawn(process.execPath, ['--input-type=module', '-e', src], {
            stdio: ['ignore', 'pipe', 'pipe'],
          })
          let out = ''
          let err = ''
          c.stdout.on('data', d => {
            out += d
          })
          c.stderr.on('data', d => {
            err += d
          })
          c.on('close', code =>
            code === 0 ? res(out.trim()) : rej(new Error(`child ${i} rc=${code}: ${err}`)),
          )
        }),
    ),
  )
}

describe('merge-train queue: atomic concurrent producers / consumers', () => {
  test('concurrent enqueue from 6 processes loses no ticket and never tears the file', async t => {
    const file = join(tmp(t, 'kovo-mtq-c-'), 'merge-train-queue.json')
    await runConcurrent(
      6,
      i =>
        `for (let k = 0; k < 5; k++) lib.enqueueBranch({ branch: 'agents/p${i}-' + k, sha: '${'b'.repeat(39)}' + k }, { file: ${JSON.stringify(file)} })`,
    )
    const data = q.readQueue(file)
    assert.equal(data.entries.length, 30)
    assert.ok(data.entries.every((e: { state: string }) => e.state === 'queued'))
  })

  test('concurrent dequeue claims every ticket exactly once', async t => {
    const file = join(tmp(t, 'kovo-mtq-d-'), 'merge-train-queue.json')
    for (let i = 0; i < 20; i++)
      q.enqueueBranch({ branch: `agents/s${i}`, sha: fakeSha(i) }, { file })
    // Claims are owned by this (live) test process so no consumer reclaims a sibling's claim as dead.
    const outs = await runConcurrent(
      4,
      () =>
        `console.log(JSON.stringify(lib.dequeueReadyBatch({ file: ${JSON.stringify(file)}, max: 7, claimant: ${process.pid} }).map((e) => e.branch)))`,
    )
    const claimed = outs.flatMap(o => JSON.parse(o) as string[])
    assert.equal(claimed.length, 20)
    assert.equal(new Set(claimed).size, 20)
    assert.equal(q.dequeueReadyBatch({ file }).length, 0)
  })

  test('same-head re-enqueue is idempotent; a failed head stays failed until the branch moves', t => {
    const file = join(tmp(t, 'kovo-mtq-i-'), 'merge-train-queue.json')
    q.enqueueBranch(
      { branch: 'agents/x', sha: fakeSha(1), stream: 'x-stream', preflightVerified: true },
      { file },
    )
    assert.equal(q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(1) }, { file }).enqueued, false)
    const [c] = q.dequeueReadyBatch({ file })
    assert.equal(c.stream, 'x-stream')
    assert.equal(c.preflightVerified, true)
    assert.equal(q.markFailed('agents/x', fakeSha(1), { file, status: 'GATE_FAILED' }), true)
    q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(1) }, { file })
    assert.equal(q.dequeueReadyBatch({ file }).length, 0)
    q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(2) }, { file })
    assert.deepEqual(
      q.dequeueReadyBatch({ file }).map((e: { sha: string }) => e.sha),
      [fakeSha(2)],
    )
  })

  test('SHA-guarded settlement + requeue budget + dead-consumer reclaim', t => {
    const file = join(tmp(t, 'kovo-mtq-g-'), 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/a', sha: fakeSha(1) }, { file })
    q.enqueueBranch({ branch: 'agents/b', sha: fakeSha(2) }, { file })
    const claimed = q.dequeueReadyBatch({ file })
    q.enqueueBranch({ branch: 'agents/a', sha: fakeSha(3) }, { file }) // new head arrives while in flight
    const s = q.applyBatchResults(
      claimed,
      [
        { branch: 'agents/a', status: 'MERGED' },
        { branch: 'agents/b', status: 'CONFLICT_DEFERRED' },
      ],
      { file },
    )
    assert.deepEqual(s, { landed: [], requeued: ['agents/b'], failed: [], stale: ['agents/a'] })
    for (let i = 0; i < q.MAX_ATTEMPTS; i++) {
      const c = q.dequeueReadyBatch({ file })
      q.applyBatchResults(
        c,
        [
          { branch: 'agents/a', status: 'BLOCKED_RED_MAIN' },
          { branch: 'agents/b', status: 'BASE_MOVED' },
        ],
        { file },
      )
    }
    const b = q.readQueue(file).entries.find((e: { branch: string }) => e.branch === 'agents/b')
    assert.equal(b.state, 'failed')
    assert.match(b.reason, /budget exhausted/)
    q.dequeueReadyBatch({ file, claimant: 2 ** 22 + 7 }) // a consumer pid that is not alive
    assert.deepEqual(
      q.dequeueReadyBatch({ file }).map((e: { branch: string }) => e.branch),
      ['agents/a'],
    )
  })
})

describe('merge-train queue: rolling drain through merge-batch --from-queue', () => {
  test('one gate per cycle; a branch arriving mid-gate lands in the very next cycle', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/b', 'agents/late'])
    for (const b of ['agents/a', 'agents/b'])
      q.enqueueBranch({ branch: b, sha: env.head(b) }, { file: env.file })
    let gates = 0
    const gate = async () => {
      gates += 1
      if (gates === 1)
        q.enqueueBranch({ branch: 'agents/late', sha: env.head('agents/late') }, { file: env.file })
      return { ok: true, host: 'mock' }
    }
    const runCycle = () =>
      mb.runQueuedBatch(
        {
          base: 'main',
          repo: env.repo,
          remoteGate: 'off',
          stateDir: env.stateDir,
          opusReview: false,
        },
        { gate, kernelReview: okKernel, skipSync: true },
        { file: env.file },
      )
    const r = await q.drainRollingTrain(
      { base: 'main' },
      {
        file: env.file,
        lockPath: join(env.stateDir, 'merge-queue.lock'),
        redLock: join(env.stateDir, 'main-red.lock'),
        stopped: () => false,
        runCycle: async () => {
          const s = await runCycle()
          return { dequeued: s.queue.dequeued, merged: s.merged, queue: s.queue }
        },
      },
    )
    assert.equal(r.status, 'DRAINED')
    assert.deepEqual(
      r.cycles.map((c: { dequeued: number }) => c.dequeued),
      [2, 1],
    )
    assert.equal(gates, 2)
    for (const b of ['agents/a', 'agents/b', 'agents/late']) {
      assert.equal(
        spawnSync('git', ['merge-base', '--is-ancestor', env.head(b), 'main'], { cwd: env.repo })
          .status,
        0,
        b,
      )
    }
    assert.ok(q.readQueue(env.file).entries.every((e: { state: string }) => e.state === 'landed'))
  })

  test('drain stops at main-red.lock and surfaces its structured diagnostics', async t => {
    const stateDir = tmp(t, 'kovo-mtq-r-')
    const redLock = join(stateDir, 'main-red.lock')
    writeFileSync(
      redLock,
      'locked_at=x\nreason=CI verify.yml run #9 concluded failure on main\nfailed_jobs=unit > test\nfailed_tests=tests/a.test.ts\n',
    )
    let cycles = 0
    const r = await q.drainRollingTrain(
      { base: 'main' },
      {
        file: join(stateDir, 'q.json'),
        lockPath: join(stateDir, 'l'),
        redLock,
        stopped: () => false,
        runCycle: async () => {
          cycles += 1
          return { dequeued: 0 }
        },
      },
    )
    assert.equal(r.status, 'BLOCKED_RED_LOCK')
    assert.equal(cycles, 0)
    assert.match(r.redLock, /failed_jobs=unit > test; failed_tests=tests\/a\.test\.ts/)
  })
})

describe('merge-batch: tree-SHA-bound premerge Opus review note', () => {
  async function reviewCalls(
    t: TestContext,
    stamp: (env: ReturnType<typeof setupRepo>) => void,
    extra = {},
  ) {
    const env = setupRepo(t, ['agents/r'])
    const prevKill = process.env.KOVO_NO_OPUS_REVIEW
    delete process.env.KOVO_NO_OPUS_REVIEW // these cases assert whether the seam review runs at all
    t.after(() => {
      if (prevKill !== undefined) process.env.KOVO_NO_OPUS_REVIEW = prevKill
    })
    stamp(env)
    let reviews = 0
    let gates = 0
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: ['agents/r'],
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        ...extra,
      },
      {
        kernelReview: okKernel,
        skipSync: true,
        gate: async () => {
          gates += 1
          return { ok: true }
        },
        opusReview: async () => {
          reviews += 1
          return { verdict: 'PASS' }
        },
      },
    )
    assert.deepEqual(s.merged, ['agents/r'])
    assert.equal(gates, 1, 'the merged-tree gate always runs')
    return reviews
  }
  const tree = (env: ReturnType<typeof setupRepo>, ref: string) =>
    env.git('rev-parse', `${ref}^{tree}`)

  test('fresh note bound to exact tree + base skips only the per-branch seam review', async t => {
    const n = await reviewCalls(t, env =>
      env.note(env.head('agents/r'), {
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    )
    assert.equal(n, 0)
  })

  for (const [name, mk] of [
    [
      'tampered tree SHA',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'main'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    ],
    [
      'moved base SHA',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'agents/r'),
        base: env.head('agents/r'),
        reviewer: REVIEWER,
      }),
    ],
    [
      'placeholder reviewer',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: 'tbd',
      }),
    ],
    [
      'non-PASS verdict',
      (env: ReturnType<typeof setupRepo>) => ({
        verdict: 'BLOCK',
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    ],
  ] as const) {
    test(`${name} -> full review runs (fail-closed)`, async t => {
      assert.equal(await reviewCalls(t, env => env.note(env.head('agents/r'), mk(env))), 1)
    })
  }

  test('ticket opusReviewSha naming an older head -> full review even with a valid note', async t => {
    const n = await reviewCalls(
      t,
      env =>
        env.note(env.head('agents/r'), {
          tree: tree(env, 'agents/r'),
          base: env.head('main'),
          reviewer: REVIEWER,
        }),
      { opusReviewShas: { 'agents/r': fakeSha(9) } },
    )
    assert.equal(n, 1)
  })
})

describe('main-red.lock structured diagnostics', () => {
  const JOBS = JSON.stringify({
    jobs: [
      {
        name: 'unit',
        conclusion: 'failure',
        steps: [
          { name: 'setup', conclusion: 'success' },
          { name: 'node --test', conclusion: 'failure' },
        ],
      },
      { name: 'lint', conclusion: 'success', steps: [] },
    ],
  })
  const LOG = [
    'unit\tnode --test\t2026-12-07T10:00:00.0000000Z not ok 3 - queue drains, under load',
    'unit\tnode --test\t2026-12-07T10:00:00.1000000Z ✖ settles stale claims (12.5ms)',
    'unit\tnode --test\t2026-12-07T10:00:00.2000000Z   at file:///w/tests/merge-train-rolling-queue.test.ts:10:3',
  ].join('\n')

  test('jobs + failed log -> failed_jobs / failed_tests fields that round-trip through parseRedLock', () => {
    const run = (_bin: string, args: string[]) => ({
      status: 0,
      stdout: args.includes('--json') ? JOBS : LOG,
    })
    const diag = q.diagnoseCiRun({ runId: '42', run })
    const fields = q.redLockFields(diag)
    assert.match(fields, /^failed_jobs=unit > node --test$/m)
    const parsed = q.parseRedLock(`reason=r\n${fields}`)
    assert.deepEqual(parsed.failedJobs, ['unit > node --test'])
    assert.deepEqual(parsed.failedTests, [
      'tests/merge-train-rolling-queue.test.ts',
      'queue drains under load',
      'settles stale claims',
    ])
  })

  test('gh failure is reported explicitly, never silently dropped', () => {
    const fields = q.redLockFields(
      q.diagnoseCiRun({ runId: '42', run: () => ({ status: 1, stdout: '' }) }),
    )
    assert.match(fields, /^failed_jobs=none$/m)
    assert.match(fields, /^diagnostics_error=gh run view --json jobs rc 1$/m)
  })

  test('CLI (as merge-stream.sh invokes it) against a stub gh binary', t => {
    const dir = tmp(t, 'kovo-mtq-gh-')
    const gh = join(dir, 'gh')
    writeFileSync(join(dir, 'jobs.json'), JOBS)
    writeFileSync(join(dir, 'log.txt'), LOG)
    writeFileSync(
      gh,
      `#!/usr/bin/env bash\nfor a in "$@"; do [[ "$a" == --json ]] && exec cat ${JSON.stringify(join(dir, 'jobs.json'))}; done\nexec cat ${JSON.stringify(join(dir, 'log.txt'))}\n`,
    )
    chmodSync(gh, 0o755)
    const r = spawnSync(process.execPath, [LIB, 'red-lock-fields', '--run', '77', '--gh', gh], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^failed_tests=tests\/merge-train-rolling-queue\.test\.ts,/m)
  })

  test('merge-batch BLOCKED_RED_MAIN note carries the failing jobs / tests', async t => {
    const env = setupRepo(t, ['agents/z'])
    writeFileSync(
      join(env.stateDir, 'main-red.lock'),
      'locked_at=x\nreason=CI red\nfailed_jobs=unit > node --test\nfailed_tests=tests/x.test.ts\n',
    )
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: ['agents/z'],
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
      },
      { kernelReview: okKernel, skipSync: true, gate: async () => ({ ok: true }) },
    )
    assert.equal(s.results[0].status, 'BLOCKED_RED_MAIN')
    assert.match(
      s.results[0].note,
      /CI red; failed_jobs=unit > node --test; failed_tests=tests\/x\.test\.ts/,
    )
    assert.ok(readFileSync(join(env.stateDir, 'main-red.lock'), 'utf8').includes('failed_jobs='))
  })
})
