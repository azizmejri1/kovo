/**
 * scripts/lib/kovo-dispatch-preflight-review.mjs — worker-side pre-merge preflight + Opus seam review,
 * one self-repair turn, the tree+base-bound premerge note merge-batch.mjs verifies, and merge-train enqueue.
 * Hermetic: temp git repos + worktrees, injected gate / review / repair runners (one end-to-end case drives
 * the real job-done hook through a stub gate script and a KOVO_OPUS_REVIEW_CMD reviewer stub).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const q = await load('scripts/lib/merge-train-queue.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pr-test',
  GIT_AUTHOR_EMAIL: 'pr@test.local',
  GIT_COMMITTER_NAME: 'pr-test',
  GIT_COMMITTER_EMAIL: 'pr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const PASS = { verdict: 'PASS', findings: [] }
const finding = (ruleId: string, severity: string) => ({
  ruleId,
  severity,
  file: 'scripts/feature.mjs',
  line: 3,
  proof: `${ruleId} seam defect`,
  overridden: false,
})

type Review = { verdict: string; findings: ReturnType<typeof finding>[] }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/<stream> checked out in its own worktree, one production-file commit ahead. */
function setup(t: TestContext, stream = 'feat') {
  const repo = tmp(t, 'kovo-pr-repo-')
  const state = tmp(t, 'kovo-pr-state-')
  const wt = join(tmp(t, 'kovo-pr-wt-'), stream)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(repo, 'scripts/worker-gate.sh', '#!/usr/bin/env bash\nexit 0\n')
  const base = git(repo, 'rev-parse', 'HEAD')
  const branch = `agents/${stream}`
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  commit(wt, 'scripts/feature.mjs', 'export const x = 1\n')
  const job = { stream, mode: 'implement', branch, baseSha: base, localWorktree: wt }
  const queueFile = join(state, 'merge-train-queue.json')
  const lines: string[] = []
  const deps = { repoRoot: repo, env: GIT_ENV, say: (l: string) => lines.push(l), queueFile }
  const head = () => git(repo, 'rev-parse', branch)
  const verify = (sha = head(), opusReviewSha: string | null = sha) =>
    q.verifyPremergeReview({ repo, branchSha: sha, baseSha: base, opusReviewSha })
  return { repo, state, wt, git, commit, base, branch, job, deps, lines, head, verify, queueFile }
}

/** Scripted reviews (last one repeats) + a gate result + a repair that commits a fix. */
function runners(s: ReturnType<typeof setup>, reviews: Review[], { gateOk = [true] } = {}) {
  const calls = { gate: 0, review: 0, repair: [] as string[] }
  return {
    calls,
    runGate: () => ({
      ok: gateOk[Math.min(calls.gate++, gateOk.length - 1)],
      tail: 'tsc: TS2322 in scripts/feature.mjs',
    }),
    runReview: (r: { base: string; head: string }) => {
      assert.equal(r.base, s.base, 'reviews merge-base(main, branch)..head')
      return reviews[Math.min(calls.review++, reviews.length - 1)]
    },
    runRepair: ({ prompt }: { prompt: string }) => {
      calls.repair.push(prompt)
      s.commit(s.wt, 'scripts/feature.mjs', `export const x = ${calls.repair.length + 1}\n`)
      return { ok: true, exit: 0 }
    },
  }
}

describe('preflight review chain', () => {
  test('clean PASS writes the note merge-batch.mjs verifies, bound to the exact tree + base', t => {
    const s = setup(t)
    const r = runners(s, [PASS])
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(out.noted, true)
    assert.equal(r.calls.repair.length, 0)
    assert.deepEqual(s.verify(), { ok: true, reason: 'premerge review claude-opus-5-5' })
    const raw = s.git(s.repo, 'notes', `--ref=${q.PREMERGE_NOTES_REF}`, 'show', s.head())
    const tree = s.git(s.repo, 'rev-parse', `${s.head()}^{tree}`)
    assert.equal(
      `${raw}\n`,
      q.formatPremergeReviewNote({ tree, base: s.base, reviewer: 'claude-opus-5-5' }),
    )
    // A later commit moves the tree: the old note no longer clears the new head (fail closed).
    s.commit(s.wt, 'scripts/feature.mjs', 'export const x = 9\n')
    assert.equal(s.verify().ok, false)
  })

  test('an R1 finding triggers exactly one self-repair, then the repaired head is noted', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'PASS', findings: [finding('R1', 'P1')] }, PASS])
    const before = s.head()
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(out.repaired, 1)
    assert.equal(r.calls.repair.length, 1)
    assert.match(r.calls.repair[0], /P1 R1 `scripts\/feature\.mjs:3`/)
    assert.notEqual(out.head, before)
    assert.equal(s.verify(out.head).ok, true)
    assert.equal(s.verify(before).ok, false, 'pre-repair head never got a PASS note')
  })

  test('still dirty after the single repair fails closed with no note', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'BLOCK', findings: [finding('R1', 'P0')] }])
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r, queueFile: s.queueFile })
    assert.equal(out.ok, false)
    assert.equal(out.detail, pr.PREFLIGHT_REVIEW_FAILED)
    assert.equal(r.calls.repair.length, pr.MAX_SELF_REPAIR)
    assert.equal(r.calls.review, pr.MAX_SELF_REPAIR + 1)
    assert.equal(s.verify().ok, false)
    assert.ok(s.lines.some(l => l.includes('PREFLIGHT_REVIEW_FAILED')))
  })

  test('a failing static preflight repairs with the gate tail; advisory R8 P1 never triggers repair', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'PASS', findings: [finding('R8', 'P1')] }], {
      gateOk: [false, true],
    })
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(r.calls.repair.length, 1)
    assert.match(r.calls.repair[0], /worker-gate\.sh --preflight` failed[\s\S]*TS2322/)
    assert.doesNotMatch(r.calls.repair[0], /R8/)
  })

  test('overridden findings and R7 P1 are not repair triggers; any un-overridden P0 is', () => {
    const over = { ...finding('R2', 'P0'), overridden: true }
    assert.deepEqual(pr.repairFindings({ findings: [over, finding('R7', 'P1')] }), [])
    assert.equal(pr.repairFindings({ findings: [finding('R7', 'P0')] }).length, 1)
  })
})

describe('--enqueue-merge', () => {
  test('a verified head is enqueued atomically with preflightVerified + opusReviewSha', t => {
    const s = setup(t)
    const out = pr.runPreflightReviewChain(
      { ...s.job, enqueueMerge: true },
      { ...s.deps, ...runners(s, [PASS]) },
    )
    assert.equal(out.enqueued, true)
    const [e] = q.readQueue(s.queueFile).entries
    assert.equal(e.branch, s.branch)
    assert.equal(e.sha, s.head())
    assert.equal(e.state, 'queued')
    assert.equal(e.preflightVerified, true)
    assert.equal(e.opusReviewSha, s.head())
    assert.equal(s.verify(e.sha, e.opusReviewSha).ok, true)
  })

  test('a degraded review writes no note and enqueues without opusReviewSha (full merge review)', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'DEGRADED_ASYNC', findings: [] }])
    const out = pr.runPreflightReviewChain({ ...s.job, enqueueMerge: true }, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(out.noted, false)
    const [e] = q.readQueue(s.queueFile).entries
    assert.equal(e.preflightVerified, true)
    assert.equal(e.opusReviewSha, null)
    assert.equal(s.verify().ok, false)
  })

  test('a dirty branch is never enqueued', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'BLOCK', findings: [finding('R4', 'P0')] }])
    pr.runPreflightReviewChain({ ...s.job, enqueueMerge: true }, { ...s.deps, ...r })
    assert.deepEqual(q.readQueue(s.queueFile).entries, [])
  })
})

describe('kovo-dispatch wiring', () => {
  const parse = (...flags: string[]) =>
    kd.parseDispatchArgs(['--stream', 's', '--prompt-file', 'p.md', ...flags], {
      readFile: () => 'x',
      cwd: '/r',
    })

  test('flags: --enqueue-merge implies --preflight-review and excludes --auto-merge / --target-branch', () => {
    assert.equal(parse('--preflight-review').preflightReview, true)
    const o = parse('--enqueue-merge')
    assert.equal(o.preflightReview, true)
    assert.equal(o.enqueueMerge, true)
    assert.throws(() => parse('--enqueue-merge', '--auto-merge'), /--auto-merge/)
    assert.throws(
      () => parse('--enqueue-merge', '--target-branch', 'agents/int'),
      /--target-branch/,
    )
    assert.equal(
      parse('--dry-run', '--promote-main', '--target-branch', 'agents/int', '--auto-merge')
        .promoteMain,
      true,
    )
  })

  test('job ctx keeps the R3-05 lane distinct and only implement jobs get the preflight', () => {
    const plan = pr.premergePlan({ preflightReview: true, enqueueMerge: true })
    assert.deepEqual(pr.premergeJobCtx({ mode: 'implement', kernelReview: false }, plan), {
      kernelReview: true,
      kernelLane: false,
      preflightReview: true,
      enqueueMerge: true,
      reviewBase: 'main',
    })
    assert.equal(pr.premergeJobCtx({ mode: 'review' }, plan).preflightReview, false)
    assert.equal(pr.premergePlan({}), null)
  })

  test('runPreMergeChain: kernel lane first, a kernel failure short-circuits the preflight', () => {
    const seen: string[] = []
    const chains = (kernelOk: boolean) => ({
      kernel: () => (seen.push('kernel'), { ok: kernelOk, detail: 'kernel-review-failed' }),
      preflight: () => (seen.push('preflight'), { ok: true }),
    })
    const job = { kernelLane: true, preflightReview: true }
    assert.equal(pr.runPreMergeChain(job, {}, chains(true)).ok, true)
    assert.deepEqual(seen.splice(0), ['kernel', 'preflight'])
    assert.equal(pr.runPreMergeChain(job, {}, chains(false)).detail, 'kernel-review-failed')
    assert.deepEqual(seen.splice(0), ['kernel'])
    assert.equal(
      pr.runPreMergeChain({ kernelLane: false, preflightReview: true }, {}, chains(true)).ok,
      true,
    )
    assert.deepEqual(seen, ['preflight'])
  })

  test('end to end: the job-done hook runs the branch gate + real opus-diff-review CLI and enqueues', async t => {
    const s = setup(t)
    chmodSync(join(s.wt, 'scripts', 'worker-gate.sh'), 0o755)
    const stub = join(s.state, 'reviewer.sh')
    writeFileSync(
      stub,
      `#!/usr/bin/env bash\ncat >/dev/null\necho '{"verdict":"PASS","findings":[]}'\n`,
    )
    chmodSync(stub, 0o755)
    const resultsDir = join(s.state, 'results')
    mkdirSync(resultsDir)
    const ctxJob = { ...s.job, out: null, autoMerge: false, deferMerge: false }
    const job = {
      ...ctxJob,
      ...pr.premergeJobCtx(ctxJob, pr.premergePlan({ preflightReview: true, enqueueMerge: true })),
    }
    const ctxFile = join(s.state, 'ctx.json')
    writeFileSync(
      ctxFile,
      JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { [s.job.stream]: job } }),
    )
    const env = {
      ...GIT_ENV,
      JOB_NAME: s.job.stream,
      JOB_EXIT: '0',
      KOVO_STATE_DIR: s.state,
      KOVO_OPUS_REVIEW_CMD: stub,
      KOVO_REVIEW_QUEUE_FILE: join(s.state, 'review-queue.json'),
    }
    const err: string[] = []
    const code = await kd.runJobDoneWithResume(['--ctx', ctxFile], {
      env,
      stderr: { write: (l: string) => err.push(l) },
    })
    assert.equal(code, 0)
    const result = JSON.parse(readFileSync(join(resultsDir, `${s.job.stream}.json`), 'utf8'))
    assert.equal(result.exit, 0, err.join(''))
    assert.ok(
      err.some(l => l.includes('PREFLIGHT_REVIEW_PASS')),
      err.join(''),
    )
    const [e] = q.readQueue(q.queuePath(env)).entries
    assert.equal(e.sha, s.head())
    assert.equal(e.opusReviewSha, s.head())
    assert.equal(s.verify().ok, true)
  })
})
