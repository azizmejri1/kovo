import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
type Mod = Record<string, any>
const load = async (rel: string): Promise<Mod> =>
  (await import(new URL(rel, import.meta.url).href)) as Mod
const preflight = await load('../scripts/lib/dispatch-preflight.mjs')
const kernelReview = await load('../scripts/lib/kovo-dispatch-kernel-review.mjs')
const results = await load('../scripts/lib/kovo-dispatch-results.mjs')
const dispatch = await load('../scripts/kovo-dispatch.mjs')
const {
  MAX_PREFLIGHT_NOTES,
  PREFLIGHT_HEADING,
  applyPathPreflight,
  extractCitedPaths,
  preflightPromptPaths,
} = preflight
const { KERNEL_REVIEW_FAILED, KERNEL_REVIEW_MODEL, buildKernelReviewPrompt, kernelFilesTouched } =
  kernelReview
const { parseKernelManifest, runKernelReviewChain } = kernelReview
const { PRE_GATE_OXFMT_MSG, runJobDone, runPreGateOxfmtAll } = results
const { parseDispatchArgs, runKovoDispatch } = dispatch

const TRACKED = [
  'src/server/proof-receipt.ts',
  'src/server/kernel/oracles/compute-expr.ts',
  'scripts/kovo-dispatch.mjs',
  'tests/kovo-dispatch.test.ts',
  'src/a/util.ts',
  'src/b/util.ts',
]

describe('dispatch path preflight', () => {
  test('resolves a wrong cited path to the uniquely matching tracked file', () => {
    const prompt =
      'Edit `src/server/verify/receipt/proof-receipt.ts` and keep `scripts/kovo-dispatch.mjs` intact.\n'
    const { prompt: out, notes } = applyPathPreflight(prompt, TRACKED)
    assert.deepEqual(notes, [
      {
        cited: 'src/server/verify/receipt/proof-receipt.ts',
        actual: 'src/server/proof-receipt.ts',
      },
    ])
    assert.ok(out.startsWith(prompt))
    assert.match(out, new RegExp(`${PREFLIGHT_HEADING}\\n`))
    assert.match(
      out,
      /`src\/server\/verify\/receipt\/proof-receipt\.ts` -> `src\/server\/proof-receipt\.ts`/,
    )
  })

  test('ignores globs, existing files, directories and explicitly new paths (zero-op)', () => {
    const prompt = [
      'Scope `src/server/**` and `src/server/` only; run `node scripts/kovo-dispatch.mjs --dry-run`.',
      'Create a new file `src/server/verify/proof-receipt.ts` for the extraction.',
      'Tests live in `tests/kovo-dispatch.test.ts:12`.',
    ].join('\n')
    const { prompt: out, notes } = applyPathPreflight(prompt, TRACKED)
    assert.deepEqual(notes, [])
    assert.equal(out, prompt)
    assert.ok(
      extractCitedPaths(prompt).some(
        (c: { path: string }) => c.path === 'tests/kovo-dispatch.test.ts',
      ),
    )
  })

  test('ambiguous basenames stay unnoted; extension drift resolves by stem; notes are capped', () => {
    assert.deepEqual(preflightPromptPaths('see `src/c/util.ts`', TRACKED), [])
    assert.deepEqual(preflightPromptPaths('see `src/a/x/util.ts`', TRACKED), [
      { cited: 'src/a/x/util.ts', actual: 'src/a/util.ts' },
    ])
    assert.deepEqual(preflightPromptPaths('see `scripts/kovo-dispatch.ts`', TRACKED), [
      { cited: 'scripts/kovo-dispatch.ts', actual: 'scripts/kovo-dispatch.mjs' },
    ])
    const many = Array.from({ length: 20 }, (_, i) => `- \`src/x${i}/proof-receipt.ts\``).join('\n')
    assert.equal(preflightPromptPaths(many, TRACKED).length, MAX_PREFLIGHT_NOTES)
    assert.deepEqual(preflightPromptPaths('see `src/zzz.ts`', []), [])
  })
})

const KERNEL_FILE = 'src/server/kernel/oracles/compute-expr.ts'
const MANIFEST = JSON.stringify({ version: 1, files: [KERNEL_FILE] })
const job = {
  stream: 's1',
  mode: 'implement',
  branch: 'agents/s1',
  localWorktree: '/wt/s1',
  baseSha: 'a'.repeat(40),
}

function fakeSpawn(diff: string, failOn?: RegExp) {
  const calls: string[][] = []
  const spawnSync = (cmd: string, args: string[]) => {
    calls.push([cmd, ...args])
    const line = [cmd, ...args].join(' ')
    if (args.includes('diff') && args.includes('--name-only'))
      return { status: 0, stdout: diff, stderr: '' }
    return {
      status: failOn?.test(line) ? 1 : 0,
      stdout: '',
      stderr: failOn?.test(line) ? 'nope' : '',
    }
  }
  return { calls, spawnSync }
}

describe('kernel review chain', () => {
  test('detects kernel-manifest intersection and fails closed on a bad manifest', () => {
    const kernel = parseKernelManifest(MANIFEST)
    assert.deepEqual(kernelFilesTouched(['README.md', KERNEL_FILE, KERNEL_FILE], kernel), [
      KERNEL_FILE,
    ])
    assert.deepEqual(kernelFilesTouched(['scripts/x.mjs'], kernel), [])
    assert.throws(() => parseKernelManifest('{"files": []}'))
  })

  test('builds a concrete R3-05 prompt and refuses an empty kernel set', () => {
    const p = buildKernelReviewPrompt({
      stream: 's1',
      branch: 'agents/s1',
      kernelFiles: [KERNEL_FILE],
    })
    for (const s of [
      KERNEL_FILE,
      'git diff main...HEAD',
      'tests/parity/corpus/',
      '"side": "fp"',
      'src/server/oracle-spec.ts',
    ])
      assert.ok(p.includes(s), s)
    assert.ok(p.includes(`Reviewed-by: ${KERNEL_REVIEW_MODEL} <case-id>`))
    assert.ok(p.includes(`Author-model: ${KERNEL_REVIEW_MODEL}`))
    assert.throws(() =>
      buildKernelReviewPrompt({ stream: 's1', branch: 'agents/s1', kernelFiles: [] }),
    )
  })

  const deps = (spawnSync: unknown) => ({
    repoRoot: '/repo',
    spawnSync,
    exists: () => true,
    readFile: () => MANIFEST,
  })

  test('non-kernel diff skips cleanly without spawning a reviewer', () => {
    const f = fakeSpawn('README.md\nscripts/x.mjs\n')
    const r = runKernelReviewChain(job, deps(f.spawnSync))
    assert.deepEqual([r.ok, r.skipped], [true, true])
    assert.equal(f.calls.length, 1)
  })

  test('kernel diff spawns a pinned Opus reviewer then both check-kernel-review gates', () => {
    const f = fakeSpawn(`${KERNEL_FILE}\n`)
    const r = runKernelReviewChain(job, deps(f.spawnSync))
    assert.equal(r.ok, true)
    const reviewer = f.calls.find(c => c.includes('scripts/dispatch-worker.mjs'))!
    assert.ok(reviewer.includes(KERNEL_REVIEW_MODEL) && reviewer.includes('/wt/s1'))
    const checks = f.calls
      .filter(c => c.includes('scripts/check-kernel-review.ts'))
      .map(c => c.slice(3).join(' '))
    assert.deepEqual(checks, ['--base main', '--fail-on-pending'])
  })

  test('a failing check-kernel-review fails closed', () => {
    const f = fakeSpawn(`${KERNEL_FILE}\n`, /--fail-on-pending/)
    const r = runKernelReviewChain(job, deps(f.spawnSync))
    assert.deepEqual([r.ok, r.detail], [false, KERNEL_REVIEW_FAILED])
  })

  test('job-done never merges a job whose kernel review failed', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'accel-v2-'))
    try {
      const ctx = {
        repoRoot: tmp,
        resultsDir: tmp,
        jobs: { s1: { ...job, autoMerge: true, kernelReview: true } },
      }
      writeFileSync(join(tmp, 'ctx.json'), JSON.stringify(ctx))
      let merged = false
      const err: string[] = []
      await runJobDone(['--ctx', join(tmp, 'ctx.json')], {
        env: { JOB_NAME: 's1', JOB_EXIT: '0' },
        stderr: { write: (l: string) => err.push(l) },
        git: () => ({ code: 0, stdout: '', stderr: '' }),
        spawnSync: () => ((merged = true), { status: 0, stdout: '', stderr: '' }),
        runKernelReview: () => ({ ok: false, detail: KERNEL_REVIEW_FAILED }),
      })
      const result = JSON.parse(readFileSync(join(tmp, 's1.json'), 'utf8'))
      assert.deepEqual([result.exit, result.detail, merged], [1, KERNEL_REVIEW_FAILED, false])
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})

describe('pre-gate oxfmt', () => {
  function harness(firstFailures: unknown[], { dirty = false } = {}) {
    const gitCalls: string[] = []
    let checks = 0
    const git = (_wt: string, args: string[]) => {
      gitCalls.push(args.join(' '))
      if (args[0] === 'rev-parse') return { code: 0, stdout: 'agents/s1', stderr: '' }
      if (args.join(' ') === 'diff --quiet HEAD')
        return { code: dirty ? 1 : 0, stdout: '', stderr: '' }
      if (args.join(' ') === 'diff --name-only')
        return { code: 0, stdout: 'scripts/x.mjs', stderr: '' }
      if (args[0] === 'config') return { code: 0, stdout: 'x@y', stderr: '' }
      return { code: 0, stdout: '', stderr: '' }
    }
    const spawnSync = (_c: string, args: string[]) => {
      checks++
      if (args.includes('--json'))
        return { status: 1, stdout: JSON.stringify({ failures: firstFailures }) }
      return { status: 0, stdout: '' }
    }
    const lines: string[] = []
    const r = runPreGateOxfmtAll(job, {
      git,
      spawnSync,
      exists: () => true,
      kernelFiles: new Set<string>(),
      say: (l: string) => lines.push(l),
    })
    return { r, gitCalls, lines, checks: () => checks }
  }

  test('format-only failure is auto-fixed and committed before the gate', () => {
    const h = harness([{ path: 'scripts/x.mjs' }])
    assert.equal(h.r.fixed, true)
    assert.ok(h.gitCalls.some(c => c.includes(`commit --no-verify -q -m ${PRE_GATE_OXFMT_MSG}`)))
    assert.match(h.lines.at(-1)!, /PRE_GATE_OXFMT job=s1 fixed=1/)
  })

  test('legacy line-length failures and dirty trees are left untouched', () => {
    const legacy = harness([{ path: 'scripts/x.mjs', line: 3, length: 200 }])
    assert.deepEqual([legacy.r.fixed, legacy.r.reason], [false, 'legacy-lines-only'])
    assert.ok(!legacy.gitCalls.some(c => c.startsWith('commit')))
    const dirty = harness([{ path: 'scripts/x.mjs' }], { dirty: true })
    assert.deepEqual([dirty.r.fixed, dirty.r.reason, dirty.checks()], [false, 'dirty', 0])
  })
})

describe('kovo-dispatch --kernel-review flag', () => {
  test('--dry-run --kernel-review parses cleanly and marks implement jobs', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'accel-v2-'))
    try {
      const promptFile = join(tmp, 'p.md')
      writeFileSync(promptFile, 'Edit `src/server/verify/receipt/proof-receipt.ts`.\n')
      const out: string[] = []
      const err: string[] = []
      const argv = [
        '--stream',
        'accel-v2-probe',
        '--prompt-file',
        promptFile,
        '--kernel-review',
        '--dry-run',
        '--pool',
        'local',
      ]
      const code = await runKovoDispatch(argv, {
        stdout: { write: (s: string) => out.push(s) },
        stderr: { write: (s: string) => err.push(s) },
        env: {},
      })
      assert.equal(code, 0, err.join(''))
      const plan = JSON.parse(out.join(''))
      assert.equal(plan.jobs[0].kernelReview, true)
      assert.deepEqual(plan.jobs[0].pathPreflight, [
        {
          cited: 'src/server/verify/receipt/proof-receipt.ts',
          actual: 'src/server/proof-receipt.ts',
        },
      ])
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  test('manifest kernelReview must be a boolean', () => {
    const readFile = () =>
      JSON.stringify([{ stream: 'a', promptFile: 'p.md', kernelReview: 'yes' }])
    assert.throws(
      () => parseDispatchArgs(['--batch', 'b.json'], { readFile }),
      /kernelReview must be a boolean/,
    )
    const ok = () => JSON.stringify([{ stream: 'a', promptFile: 'p.md', kernelReview: true }])
    assert.equal(
      parseDispatchArgs(['--batch', 'b.json'], { readFile: ok }).jobs[0].kernelReview,
      true,
    )
  })
})
