/**
 * kovo-dispatch velocity primitives (hermetic, zero LLM / network): the implement-brief seam-contract
 * preamble, the one-shot structured BLOCKED_OPUS_REVIEW auto-repair, and the fail-closed salvage of a
 * summary-time exit 42 whose clean worker commit passes tsc + sim-gate (stubbed).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Mod
const vel = await load('scripts/lib/kovo-dispatch-velocity.mjs')
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const preflight = await load('scripts/lib/dispatch-preflight.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-velocity-test-')))
  roots.push(d)
  return d
}
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

describe('withSeamContractPreamble', () => {
  const brief = '# Task\nDo the thing.\n'

  it('appends the 8-rule checklist to implement briefs only', () => {
    const r = vel.withSeamContractPreamble(brief, { mode: 'implement' })
    assert.equal(r.applied, true)
    assert.ok(r.prompt.startsWith(brief))
    assert.ok(r.prompt.includes(vel.SEAM_CONTRACT_SENTINEL))
    for (const rule of ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
      assert.match(r.prompt, new RegExp(`- ${rule} `))
    assert.ok(vel.SEAM_CONTRACT_PREAMBLE.split('\n').every((l: string) => l.length <= 140))
    for (const mode of ['research', 'review']) {
      const s = vel.withSeamContractPreamble(brief, { mode })
      assert.deepEqual(s, { prompt: brief, applied: false, reason: 'mode' })
    }
  })

  it('honors --no-seam-preamble, is idempotent, and omits itself rather than exceed the byte cap', () => {
    assert.deepEqual(vel.withSeamContractPreamble(brief, { mode: 'implement', disabled: true }), {
      prompt: brief,
      applied: false,
      reason: 'disabled',
    })
    const once = vel.withSeamContractPreamble(brief, { mode: 'implement' }).prompt
    const twice = vel.withSeamContractPreamble(once, { mode: 'implement' })
    assert.deepEqual(twice, { prompt: once, applied: false, reason: 'present' })
    const max = cli.MAX_PROMPT_BYTES
    const big = 'x'.repeat(max - 10)
    assert.deepEqual(vel.withSeamContractPreamble(big, { mode: 'implement', maxBytes: max }), {
      prompt: big,
      applied: false,
      reason: 'max-prompt-bytes',
    })
  })

  it('buildDispatchPlan encodes the preamble into implement jobs (dry-run visible), never into research', () => {
    const dir = tmp()
    const files: Record<string, string> = {
      [join(dir, 'impl.md')]: brief,
      [join(dir, 'res.md')]: brief,
      [join(dir, 'big.md')]: 'y'.repeat(cli.MAX_PROMPT_BYTES - 64),
    }
    const ctx = {
      repoRoot: dir,
      headSha: 'a'.repeat(40),
      worktreeByBranch: new Map(),
      worktreesDir: join(dir, 'wts'),
      branchExists: () => false,
      branchTip: () => null,
      mergeLockDir: join(dir, 'lock'),
      commonDir: join(dir, '.git'),
      selfInHead: true,
    }
    const readFile = (p: string) => files[p]
    const planDeps = { readFile, trackedFiles: preflight.indexTrackedFiles([]), lineCount: () => 0 }
    const batch = join(dir, 'jobs.json')
    writeFileSync(
      batch,
      JSON.stringify([
        { stream: 'impl', promptFile: 'impl.md' },
        { stream: 'res', promptFile: 'res.md', mode: 'research' },
        { stream: 'big', promptFile: 'big.md' },
      ]),
    )
    const plan = cli.buildDispatchPlan(
      cli.parseDispatchArgs(['--batch', batch, '--pool', 'local'], { cwd: dir }),
      ctx,
      planDeps,
    )
    const [impl, res, big] = plan.jobs
    assert.equal(impl.seamPreamble, 'applied')
    assert.equal(
      impl.promptSha256,
      sha256(vel.withSeamContractPreamble(brief, { mode: 'implement' }).prompt),
    )
    assert.ok(
      impl.runBatchJob.cmd.includes(
        Buffer.from(vel.withSeamContractPreamble(brief, { mode: 'implement' }).prompt).toString(
          'base64',
        ),
      ),
    )
    assert.equal(res.seamPreamble, undefined)
    assert.equal(res.promptSha256, sha256(brief))
    assert.equal(big.seamPreamble, 'skipped:max-prompt-bytes')
    assert.equal(big.promptSha256, sha256(files[join(dir, 'big.md')]))

    const off = cli.parseDispatchArgs(['--batch', batch, '--pool', 'local', '--no-seam-preamble'], {
      cwd: dir,
    })
    const offPlan = cli.buildDispatchPlan(off, ctx, planDeps)
    assert.equal(offPlan.jobs[0].seamPreamble, 'skipped:disabled')
    assert.equal(offPlan.jobs[0].promptSha256, sha256(brief))
  })
})

const FINDINGS = [
  {
    severity: 'P0',
    ruleId: 'R1',
    file: 'src/server/a.ts',
    line: 12,
    proof: 'exported helper has no production reader',
    edge: 'a.ts -> (none)',
  },
  {
    severity: 'P0',
    ruleId: 'R3',
    file: 'src/server/b.ts',
    line: 40,
    proof: 'walk ceiling 500 not in budgets',
    edge: '',
  },
  { severity: 'P1', ruleId: 'R6', file: 'src/server/c.ts', line: 3, proof: 'p1 only', edge: '' },
]
const OPUS_LINE =
  'merge-batch: BLOCKED_OPUS_REVIEW agents/s 1234abcd — opus P0: R1 src/server/a.ts:12, R3 src/server/b.ts:40'

describe('structured BLOCKED_OPUS_REVIEW capture', () => {
  it('parseMergeBatchResult attaches normalized findings to the blocked branch only', () => {
    const summary = {
      results: [
        { branch: 'agents/s', status: 'BLOCKED_OPUS_REVIEW', sha: '1234abcd', note: 'opus P0: R1' },
        { branch: 'agents/t', status: 'MERGED', sha: 'feedbeef' },
      ],
      opusFindings: [
        { branch: 'agents/s', sha: '1234abcd', findings: [...FINDINGS, { bogus: true }] },
      ],
    }
    const out = results.parseMergeBatchResult(
      { status: 1, stdout: `noise\n${JSON.stringify(summary)}\n` },
      ['agents/s', 'agents/t'],
    )
    assert.equal(out['agents/s'].exit, 1)
    assert.deepEqual(out['agents/s'].opusFindings, FINDINGS)
    assert.equal(out['agents/t'].opusFindings, undefined)
    assert.equal(results.classifyMergeFailure(out['agents/s'].summary).reason, 'opus-review')
  })

  it('runDeferredMerges saves a compact findings JSON under the Kovo tmp dir; merge-stream text is parsed too', async () => {
    const dir = tmp()
    const env = { KOVO_TMPDIR: join(dir, 'kt') }
    const summary = {
      results: [
        { branch: 'agents/s', status: 'BLOCKED_OPUS_REVIEW', sha: '1' },
        { branch: 'agents/t', status: 'MERGED', sha: '2' },
      ],
      opusFindings: [{ branch: 'agents/s', sha: '1', findings: FINDINGS }],
    }
    const say: string[] = []
    const merges = await results.runDeferredMerges(['agents/s', 'agents/t'], {
      repoRoot: dir,
      lockDir: join(dir, 'lock'),
      env,
      exists: () => true,
      say: (l: string) => say.push(l),
      spawnSync: () => ({ status: 1, stdout: JSON.stringify(summary), stderr: '' }),
    })
    const path = merges['agents/s'].opusFindingsPath
    assert.ok(path.startsWith(join(dir, 'kt', vel.OPUS_FINDINGS_DIRNAME)))
    assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), {
      branch: 'agents/s',
      findings: FINDINGS,
    })
    assert.ok(
      say.some(l => l.startsWith('[kovo-dispatch] OPUS_FINDINGS branch=agents/s count=3 path=')),
    )

    const text = `${OPUS_LINE}\nmerge-batch: opus-review P0 findings: ${JSON.stringify(summary.opusFindings)}\n`
    const single = results.runMergeStream('agents/s', {
      repoRoot: dir,
      env,
      spawnSync: () => ({ status: 1, stdout: text, stderr: '' }),
    })
    assert.deepEqual(single.opusFindings, FINDINGS)
    assert.equal(results.mergeFailureDetail(single), 'merge-failed')
    const plain = results.runMergeStream('agents/s', {
      repoRoot: dir,
      env,
      spawnSync: () => ({ status: 1, stdout: OPUS_LINE, stderr: '' }),
    })
    assert.equal(plain.opusFindings, undefined)
  })
})

describe('--auto-repair on BLOCKED_OPUS_REVIEW', () => {
  const blocked = (extra: Mod = {}) => ({
    stream: 's',
    branch: 'agents/s',
    model: 'opus',
    exit: 1,
    detail: 'merge-failed',
    merge: { exit: 1, line: OPUS_LINE, summary: OPUS_LINE, opusFindings: FINDINGS },
    ...extra,
  })
  const stub = (prompts: string[], say: string[], next: () => Mod) => ({
    attempts: 3,
    say: (l: string) => say.push(l),
    rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    remerge: async () => assert.fail('opus-review needs a worker, not a bare re-merge'),
    redispatch: async (_r: unknown, prompt: string) => (prompts.push(prompt), next()),
  })

  it('repairs at most ONCE with every P0 ruleId / file:line / proof / edge embedded verbatim', async () => {
    const prompts: string[] = []
    const say: string[] = []
    const out = await dag.runAutoRepair(
      blocked(),
      stub(prompts, say, () => blocked()),
    )
    assert.equal(prompts.length, 1)
    assert.equal(out.repaired, 1)
    assert.equal(out.exit, 1)
    for (const f of FINDINGS.slice(0, 2)) {
      assert.ok(prompts[0].includes(`${f.ruleId} \`${f.file}:${f.line}\``))
      assert.ok(prompts[0].includes(f.proof))
      if (f.edge) assert.ok(prompts[0].includes(f.edge))
    }
    assert.ok(!prompts[0].includes('p1 only'), 'only P0 findings are repaired')
    assert.match(prompts[0], /NEVER bypass the review: no `--no-opus-review`/)
    assert.match(prompts[0], /NEVER touch the R3-05 kernel review lane/)
    assert.match(prompts[0], /sim-gate\.sh/)
    assert.ok(say.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/3 reason=opus-review p0=2'))
    assert.match(
      say.at(-1) ?? '',
      /AUTO_REPAIR_STOP job=s reason=opus-review \(opus-review repair budget 1 spent\)/,
    )
  })

  it('a successful repair returns the clean row', async () => {
    const out = await dag.runAutoRepair(
      blocked(),
      stub([], [], () => ({ exit: 0, detail: null, merge: { exit: 0, line: 'ok' } })),
    )
    assert.equal(out.exit, 0)
    assert.equal(out.repaired, 1)
  })

  it('fails closed (AUTO_REPAIR_STOP) without structured P0 findings', async () => {
    for (const findings of [undefined, [], FINDINGS.slice(2)]) {
      const say: string[] = []
      const row = blocked({
        merge: { exit: 1, line: OPUS_LINE, summary: OPUS_LINE, opusFindings: findings },
      })
      const out = await dag.runAutoRepair(
        row,
        stub([], say, () => assert.fail('no redispatch')),
      )
      assert.equal(out.repaired, 0)
      assert.match(
        say.at(-1) ?? '',
        /AUTO_REPAIR_STOP job=s reason=opus-review \(no structured opusFindings\)/,
      )
    }
  })

  it('never repairs kernel-review or red-main, even with findings attached', async () => {
    for (const [line, reason] of [
      ['merge-stream: BLOCKED_KERNEL_REVIEW — lane exited 1', 'kernel-review'],
      ['merge-batch: BLOCKED_RED_MAIN agents/s', 'red-main'],
    ]) {
      const say: string[] = []
      const row = blocked({
        opusFindings: FINDINGS,
        merge: { exit: 1, line, summary: line, opusFindings: FINDINGS },
      })
      const out = await dag.runAutoRepair(
        row,
        stub([], say, () => assert.fail('no redispatch')),
      )
      assert.equal(out.repaired, 0)
      assert.match(
        say.at(-1) ?? '',
        new RegExp(`AUTO_REPAIR_STOP job=s reason=${reason} \\(not mechanically repairable\\)`),
      )
    }
  })

  const repairHarness = (tips: string[], { batchExists = true, worker = 0 } = {}) => {
    const dir = tmp()
    const plan = {
      repoRoot: dir,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      pool: 'local',
      jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
    }
    const dispatched: Mod[] = []
    const spawned: string[][] = []
    const say: string[] = []
    const queue = [...tips]
    const run = () =>
      dag.repairMergeFailedRow(blocked(), {
        plan,
        attempts: 2,
        env: { KOVO_TMPDIR: join(dir, 'kt') },
        say: (l: string) => say.push(l),
        git: (_cwd: string, args: string[]) => {
          assert.equal(args[0], 'rev-parse', 'only tip reads hit git (rebase is stubbed)')
          return { code: 0, stdout: queue.shift() ?? 'f'.repeat(40) }
        },
        rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
        mergeDeps: {
          exists: () => batchExists,
          spawnSync: (cmd: string, args: string[]) => {
            spawned.push([cmd, ...args])
            const summary = {
              results: [{ branch: 'agents/s', status: 'MERGED', sha: 'c'.repeat(40) }],
            }
            return { status: 0, stdout: JSON.stringify(summary), stderr: '' }
          },
        },
        dispatchRepair: async (o: Mod) => {
          dispatched.push({ ...o, prompt: readFileSync(o.jobs[0].promptFile, 'utf8') })
          return {
            rows: [
              { stream: 's', exit: worker, detail: worker ? 'worker-failed' : null, merge: null },
            ],
          }
        },
      })
    return { run, dispatched, spawned, say }
  }

  it('opus-review repair commits without merging, then lands ONLY via merge-batch.mjs (never merge-stream.sh)', async () => {
    const h = repairHarness(['b'.repeat(40), 'c'.repeat(40)])
    const out = await h.run()
    assert.equal(out.exit, 0)
    assert.equal(h.dispatched.length, 1)
    assert.equal(h.dispatched[0].jobs[0].mode, 'implement')
    assert.equal(h.dispatched[0].autoMerge, false, 'worker must not self-merge via merge-stream.sh')
    assert.equal(h.dispatched[0].autoRepair, 0)
    assert.match(h.dispatched[0].prompt, /Opus seam review blocked `agents\/s`/)
    assert.equal(h.spawned.length, 1)
    assert.ok(
      h.spawned[0].some(a => a.endsWith('merge-batch.mjs')),
      'single repaired branch still runs merge-batch',
    )
    assert.ok(h.spawned[0].includes('agents/s'))
    assert.ok(!h.spawned.flat().some(a => a.includes('merge-stream.sh')))
  })

  it('opus-review repair fails closed when the branch did not advance past the blocked tip', async () => {
    const h = repairHarness(['b'.repeat(40), 'b'.repeat(40)])
    const out = await h.run()
    assert.equal(out.exit, 1)
    assert.equal(out.detail, 'repair-no-advance')
    assert.deepEqual(h.spawned, [], 'nothing is merged')
    assert.ok(h.say.some(l => l.includes('AUTO_REPAIR_NO_ADVANCE job=s')))
  })

  it('opus-review repair never merges a failed worker, and never falls back to merge-stream.sh', async () => {
    const failed = repairHarness(['b'.repeat(40), 'c'.repeat(40)], { worker: 1 })
    const out = await failed.run()
    assert.equal(out.exit, 1)
    assert.deepEqual(failed.spawned, [])
    const noBatch = repairHarness(['b'.repeat(40), 'c'.repeat(40)], { batchExists: false })
    const out2 = await noBatch.run()
    assert.equal(out2.exit, 1)
    assert.deepEqual(
      noBatch.spawned,
      [],
      'missing merge-batch.mjs is a hard stop, not a serial fallback',
    )
    assert.ok(noBatch.say.some(l => l.includes('MERGE_BATCH_REQUIRED_UNAVAILABLE')))
  })
})

/** Temp repo with `main` + `agents/s` (one commit ahead), its worktree, a ctx file and a results dir. */
const HANDOFF = {
  schemaVersion: 2,
  stopKind: 'safety_stop',
  salvageEligible: true,
  retryable: false,
  modelMismatch: 0,
  reasons: ['safety_stops:1'],
  reason: 'safety_stops:1',
  safetyStops: 1,
  fallbackCredit: null,
}

function salvageFixture({
  subject = 'feat(s): wire the thing',
  commit = true,
  handoff = JSON.stringify(HANDOFF) as string | null,
} = {}) {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'init')
  const baseSha = git(repo, 'rev-parse', 'HEAD')
  const wt = join(root, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt, baseSha)
  if (commit) {
    writeFileSync(join(wt, 'feature.txt'), 'done\n')
    git(wt, 'add', '.')
    git(wt, 'commit', '-q', '-m', subject)
  }
  if (handoff !== null) writeFileSync(join(wt, '.kovo-handoff.json'), `${handoff}\n`)
  const resultsDir = join(root, 'results')
  mkdirSync(resultsDir)
  const job = {
    stream: 's',
    mode: 'implement',
    branch: 'agents/s',
    baseSha,
    startTip: null,
    localWorktree: wt,
    out: null,
    autoMerge: true,
  }
  const ctxFile = join(root, 'ctx.json')
  writeFileSync(
    ctxFile,
    JSON.stringify({
      repoRoot: repo,
      mergeLockDir: join(root, 'lock'),
      resultsDir,
      jobs: { s: job },
    }),
  )
  const log = join(root, 's.log')
  writeFileSync(log, '[kovo-dispatch] DONE status=handoff exit=42\n')
  const env = { JOB_NAME: 's', JOB_EXIT: '42', JOB_LOG: log, KOVO_TMPDIR: join(root, 'kt') }
  return { root, repo, wt, baseSha, job, ctxFile, resultsDir, env }
}

async function jobDone(fx: Mod, deps: Mod = {}) {
  let err = ''
  const checks: Mod[] = []
  const merges: string[][] = []
  const fail = new Set<string>(deps.fail ?? [])
  await results.runJobDone(['--ctx', fx.ctxFile], {
    env: fx.env,
    stderr: { write: (c: string) => ((err += c), true) },
    preGateOxfmt: () => (merges.push(['oxfmt']), { fixed: false }),
    spawnSync: (cmd: string, args: string[]) => (
      merges.push([cmd, ...args]),
      { status: 0, stdout: 'merge-stream: PASS', stderr: '' }
    ),
    // One fork-join spawn runs every salvage check concurrently; the stub reports per-check statuses.
    salvageSpawnSync: (cmd: string, args: string[], o: Mod) => {
      assert.equal(cmd, process.execPath)
      const spec = JSON.parse(args.at(-1) as string) as Mod[]
      const worktree = existsSync(join(o.cwd, 'feature.txt'))
      for (const c of spec) checks.push({ ...c, cwd: o.cwd, worktree, spawns: spec.length })
      const out = spec.map(c => ({ name: c.name, status: fail.has(c.name) ? 1 : 0 }))
      return { status: 0, stdout: `${JSON.stringify(out)}\n`, stderr: '' }
    },
    ...deps.extra,
  })
  return {
    err,
    checks,
    merges,
    result: JSON.parse(readFileSync(join(fx.resultsDir, 's.json'), 'utf8')),
  }
}

describe('summary-time exit-42 salvage', () => {
  it('salvages a clean worker commit that passes tsc + sim-gate, then runs the normal pre-merge gates', async () => {
    const fx = salvageFixture()
    const { err, checks, merges, result } = await jobDone(fx)
    assert.deepEqual(
      checks.map(c => [c.name, c.cmd, ...c.args]),
      [
        ['tsc', './node_modules/.bin/tsc', '--noEmit'],
        ['sim-gate', 'bash', 'scripts/sim-gate.sh'],
      ],
    )
    assert.ok(
      checks.every(c => c.spawns === 2),
      'tsc + sim-gate run concurrently in ONE fork-join spawn',
    )
    assert.ok(
      checks.every(c => c.worktree && c.cwd.startsWith(join(fx.root, 'kt'))),
      'checks run in a scratch worktree at the tip',
    )
    assert.equal(result.exit, 0)
    assert.equal(result.handoffPath, null)
    const tip = git(fx.repo, 'rev-parse', 'agents/s')
    assert.equal(result.salvaged, tip)
    assert.match(
      err,
      new RegExp(`SALVAGED_CLEAN_COMMIT job=s sha=${tip.slice(0, 8)} reason=summary-exit-42`),
    )
    assert.ok(!existsSync(join(fx.wt, '.kovo-handoff.json')), 'handoff state cleared')
    assert.deepEqual(merges, [
      ['oxfmt'],
      ['bash', 'scripts/merge-stream.sh', 'agents/s', '--remote-gate', 'auto'],
    ])
    assert.equal(
      git(fx.repo, 'worktree', 'list', '--porcelain')
        .split('\n')
        .filter(l => l.startsWith('worktree ')).length,
      2,
    )
    assert.deepEqual(
      readdirSync(join(fx.root, 'kt')).filter(n => n.startsWith('kovo-salvage-')),
      [],
    )
  })

  it('salvaged kernel branches still face the R3-05 lane (fail closed when it rejects)', async () => {
    const fx = salvageFixture()
    const ctx = JSON.parse(readFileSync(fx.ctxFile, 'utf8'))
    ctx.jobs.s.kernelReview = true
    writeFileSync(fx.ctxFile, JSON.stringify(ctx))
    const { merges, result } = await jobDone(fx, {
      extra: { runKernelReview: () => ({ ok: false, detail: 'kernel-review-failed' }) },
    })
    assert.equal(result.exit, 1)
    assert.equal(result.detail, 'kernel-review-failed')
    assert.deepEqual(merges, [])
  })

  for (const [name, setup, why] of [
    ['an automated rescue WIP tip', { subject: vel.rescueWipSubject('s', 42) }, 'rescue-wip-tip'],
    ['zero commits ahead of base', { commit: false }, 'no-commits-ahead'],
    ['a wip: checkpoint tip', { subject: 'wip: half-done checkpoint' }, 'wip-checkpoint-tip'],
    [
      'a wip(stream) checkpoint tip',
      { subject: 'wip(s): checkpoint before refactor' },
      'wip-checkpoint-tip',
    ],
    ['a [WIP] checkpoint tip', { subject: '[WIP] partial wiring' }, 'wip-checkpoint-tip'],
    [
      'a model-mismatch downgrade handoff',
      {
        handoff: JSON.stringify({
          ...HANDOFF,
          stopKind: 'model_downgrade',
          modelMismatch: 1,
          safetyStops: 0,
        }),
      },
      'handoff-not-salvageable:model_downgrade',
    ],
    [
      'a safety stop mixed with a model mismatch (tampered salvageEligible)',
      { handoff: JSON.stringify({ ...HANDOFF, modelMismatch: 1, salvageEligible: true }) },
      'handoff-not-salvageable:safety_stop',
    ],
    [
      'a persistent CLI error handoff',
      { handoff: JSON.stringify({ ...HANDOFF, stopKind: 'cli_error', safetyStops: 0 }) },
      'handoff-not-salvageable:cli_error',
    ],
    ['an unparsable handoff record', { handoff: '{not json' }, 'handoff-unreadable'],
    ['a missing handoff record', { handoff: null }, 'handoff-unreadable'],
    ['an empty legacy record', { handoff: '{}' }, 'handoff-legacy-v1'],
    [
      'a legacy v1 safety-stop record (reason text is never inspected)',
      {
        handoff: JSON.stringify({ reason: 'safety_stops:1', safetyStops: 1, fallbackCredit: null }),
      },
      'handoff-legacy-v1',
    ],
  ] as const) {
    it(`fails closed to the 42 handoff on ${name}`, async () => {
      const fx = salvageFixture(setup)
      const { err, checks, merges, result } = await jobDone(fx)
      assert.equal(result.exit, 42)
      assert.equal(result.salvaged, undefined)
      assert.deepEqual(checks, [])
      assert.deepEqual(merges, [])
      assert.match(err, new RegExp(`SALVAGE_SKIPPED job=s reason=${why}`))
    })
  }

  for (const failing of ['tsc', 'sim-gate']) {
    it(`fails closed to the 42 handoff when ${failing} fails`, async () => {
      const fx = salvageFixture()
      const { err, checks, merges, result } = await jobDone(fx, { fail: [failing] })
      assert.equal(result.exit, 42)
      assert.deepEqual(merges, [])
      assert.deepEqual(
        checks.map(c => c.name),
        ['tsc', 'sim-gate'],
        'both checks ran (concurrently)',
      )
      assert.match(err, new RegExp(`SALVAGE_FAILED job=s sha=\\w{8} failed=${failing}`))
      assert.equal(
        git(fx.repo, 'worktree', 'list', '--porcelain')
          .split('\n')
          .filter(l => l.startsWith('worktree ')).length,
        2,
      )
    })
  }

  it('isCleanWorkerCommit: dirty worktree, committed handoff record, and resume start tips fail closed', () => {
    const fx = salvageFixture()
    assert.equal(
      vel.isCleanWorkerCommit(fx.repo, fx.baseSha, 'agents/s', { worktree: fx.wt }).ok,
      true,
    )
    writeFileSync(join(fx.wt, 'half-done.ts'), 'x\n')
    assert.equal(
      vel.isCleanWorkerCommit(fx.repo, fx.baseSha, 'agents/s', { worktree: fx.wt }).why,
      'dirty-worktree:1',
    )
    rmSync(join(fx.wt, 'half-done.ts'))
    const tip = git(fx.repo, 'rev-parse', 'agents/s')
    assert.equal(vel.branchStartTip(fx.repo, 'agents/s'), tip)
    assert.equal(vel.branchStartTip(fx.repo, 'agents/missing'), null)
    const resumed = vel.salvageSummaryHandoff(
      { ...fx.job, startTip: tip },
      { repoRoot: fx.repo, verify: () => assert.fail('no verify') },
    )
    assert.deepEqual(resumed, { salvaged: false, why: 'no-commits-ahead' })
    git(fx.wt, 'add', '-f', '.kovo-handoff.json')
    git(fx.wt, 'commit', '-q', '-m', 'oops')
    assert.equal(
      vel.isCleanWorkerCommit(fx.repo, fx.baseSha, 'agents/s', { worktree: fx.wt }).why,
      'handoff-record-committed',
    )
    assert.equal(
      vel.isCleanWorkerCommit(fx.repo, 'b'.repeat(40), 'agents/s').why,
      'rev-list-failed',
    )
  })

  it('the rescue subject builder matches what worker-exec commits', () => {
    assert.ok(vel.RESCUE_WIP_SUBJECT_RE.test(vel.rescueWipSubject('infra-x', 42)))
    assert.ok(vel.RESCUE_WIP_SUBJECT_RE.test(vel.rescueWipSubject('a.b_c', 137)))
    assert.ok(!vel.RESCUE_WIP_SUBJECT_RE.test('wip(s): checkpoint before refactor'))
    for (const subj of ['wip: x', 'WIP(s): x', 'wip', '[wip]: x', 'WIP x'])
      assert.ok(vel.WIP_CHECKPOINT_SUBJECT_RE.test(subj), subj)
    for (const subj of ['feat(s): wipe stale cache', 'fix: wiper', 'wiping: x'])
      assert.ok(!vel.WIP_CHECKPOINT_SUBJECT_RE.test(subj), subj)
    assert.ok(
      !vel.RESCUE_WIP_SUBJECT_RE.test(
        'feat(s): preserve remote worktree after worker exit 42 (kovo-dispatch rescue)',
      ),
    )
  })

  it('research / review exit 42 rows are never salvaged', () => {
    const r = vel.salvageSummaryHandoff(
      { stream: 'r', mode: 'research', branch: null },
      { repoRoot: '/nope' },
    )
    assert.deepEqual(r, { salvaged: false, why: 'not-implement' })
  })
})
