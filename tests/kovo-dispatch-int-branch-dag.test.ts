/**
 * kovo-dispatch: integration-branch `--target-branch` DAG landings (+ `--promote-main`), the single
 * transient `<synthetic>` exit-42 retry (safetyStops 0 only), and the >= 720-line file-size headroom
 * preflight. Hermetic: temp git repos, a fake `claude`, a hermetic pool probe, no SSH, no real merge gate.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const HELPERS = join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-helpers.mjs')
const RESULTS = join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-results.mjs')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

type Fn = (...args: any[]) => any
const mod = (await import(pathToFileURL(SCRIPT).href)) as Record<string, Fn>
const h = (await import(pathToFileURL(HELPERS).href)) as Record<string, any>
const res = (await import(pathToFileURL(RESULTS).href)) as Record<string, any>
const rb = (await import(pathToFileURL(RUN_BATCH).href)) as { runBatch: Fn }

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-int-dag-test-')))
  tmpRoots.push(d)
  return d
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const lines = (n: number) =>
  Array.from({ length: n }, (_, i) => `// line ${i + 1}`).join('\n') + '\n'

/** Temp repo `<root>/repo` on main; `linkScripts` symlinks the real scripts/ (end-to-end runs). */
function makeRepo({ linkScripts = false, files = {} as Record<string, string> } = {}) {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  if (linkScripts) symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  else {
    mkdirSync(join(repo, 'scripts'))
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Wire the seam.\n')
  return { root, repo, head: git(repo, 'rev-parse', 'HEAD'), brief }
}

function cli(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '' },
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

function writeDag(root: string, brief: string) {
  const dag = join(root, 'dag.json')
  writeFileSync(
    dag,
    JSON.stringify([
      { id: 'producer', stream: 'w0-producer', promptFile: brief },
      { id: 'side', stream: 'w0-side', promptFile: brief },
      { id: 'caller', stream: 'w1-caller', promptFile: brief, dependsOn: ['producer'] },
    ]),
  )
  return dag
}

describe('--target-branch / --promote-main planning', () => {
  it('--dry-run --dag + --target-branch agents/test-int + --promote-main prints waves + integration wiring, creates nothing', () => {
    const { root, repo, brief } = makeRepo()
    const dag = writeDag(root, brief)
    const r = cli(
      [
        '--dag',
        dag,
        '--auto-merge',
        '--target-branch',
        'agents/test-int',
        '--promote-main',
        '--dry-run',
      ],
      repo,
    )
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stdout, /DAG dry-run jobs=3 waves=2/)
    assert.match(r.stdout, /wave 1: producer, side/)
    assert.match(r.stdout, /wave 2: caller/)
    assert.match(
      r.stdout,
      /target-branch: agents\/test-int \(ensured: branched from main when absent/,
    )
    assert.match(r.stdout, /fast-merge each green implement job onto agents\/test-int/)
    assert.match(r.stdout, /check-unwired \/ R1 hollow-seam gate deferred to promotion/)
    assert.match(
      r.stdout,
      /promote-main: bash scripts\/merge-stream\.sh agents\/test-int --remote-gate auto \(once, after all 3 jobs succeed\)/,
    )
    assert.equal(
      spawnSync('git', [
        '-C',
        repo,
        'show-ref',
        '--verify',
        '--quiet',
        'refs/heads/agents/test-int',
      ]).status,
      1,
      'dry-run never creates the branch',
    )
  })

  it('--dry-run --batch plans every job from the existing target tip; no main merge, a per-target fast-merge instead', () => {
    const { root, repo, brief, head } = makeRepo()
    git(repo, 'checkout', '-q', '-b', 'agents/test-int')
    writeFileSync(join(repo, 'int.txt'), 'int\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'int work')
    const intTip = git(repo, 'rev-parse', 'HEAD')
    git(repo, 'checkout', '-q', 'main')
    const manifest = join(root, 'jobs.json')
    writeFileSync(
      manifest,
      JSON.stringify([
        { stream: 'b-a', promptFile: brief },
        { stream: 'b-b', promptFile: brief },
      ]),
    )
    const r = cli(
      [
        '--batch',
        manifest,
        '--auto-merge',
        '--target-branch',
        'agents/test-int',
        '--promote-main',
        '--dry-run',
      ],
      repo,
    )
    assert.equal(r.code, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.notEqual(intTip, head)
    assert.equal(plan.baseSha, intTip)
    assert.equal(plan.autoMerge, false, 'no per-job main merge under --target-branch')
    assert.equal(plan.batchMerge, null, 'no merge-batch.mjs onto main')
    assert.equal(plan.autoRepair, 0)
    assert.equal(plan.targetBranch.ref, 'agents/test-int')
    assert.equal(plan.targetBranch.from, 'agents/test-int')
    assert.match(plan.targetBranch.lock, /kovo-dispatch-int-agents_test-int\.lock$/)
    assert.deepEqual(plan.targetBranch.promoteMain, [
      'bash',
      'scripts/merge-stream.sh',
      'agents/test-int',
      '--remote-gate',
      'auto',
    ])
    for (const j of plan.jobs) {
      assert.equal(j.baseSha, intTip)
      assert.equal(j.autoMerge, null)
      assert.equal(j.targetMerge.into, 'agents/test-int')
      assert.deepEqual(j.local.setup.slice(-1), [intTip])
    }
  })

  it('an absent target plans from main; dry-run without --target-branch is unchanged (targetBranch null)', () => {
    const { repo, brief, head } = makeRepo()
    const withTarget = JSON.parse(
      cli(
        [
          '--stream',
          's1',
          '--prompt-file',
          brief,
          '--target-branch',
          'agents/new-int',
          '--dry-run',
        ],
        repo,
      ).stdout,
    )
    assert.equal(withTarget.baseSha, head)
    assert.equal(withTarget.targetBranch.from, 'main')
    assert.equal(withTarget.targetBranch.intMerge, false)
    assert.equal(withTarget.jobs[0].targetMerge, undefined)
    const plain = JSON.parse(
      cli(['--stream', 's1', '--prompt-file', brief, '--dry-run'], repo).stdout,
    )
    assert.equal(plain.targetBranch, null)
  })

  it('usage errors: --promote-main needs --target-branch and --auto-merge; main / a job branch / bad refs are refused', () => {
    const { repo, brief } = makeRepo()
    const base = ['--stream', 's1', '--prompt-file', brief, '--dry-run']
    const err = (extra: string[], re: RegExp) => {
      const r = cli([...base, ...extra], repo)
      assert.equal(r.code, 2, `${extra.join(' ')}: ${r.stderr}`)
      assert.match(r.stderr, re)
    }
    err(['--promote-main', '--auto-merge'], /--promote-main requires --target-branch/)
    err(
      ['--promote-main', '--target-branch', 'agents/x-int'],
      /--promote-main requires --auto-merge/,
    )
    err(['--target-branch', 'main'], /cannot be an integration branch/)
    err(['--target-branch', 'agents/s1'], /also job s1's own branch/)
    err(['--target-branch', 'agents/../x'], /invalid branch name/)
    err(['--target-branch', 'agents/x.lock'], /invalid branch name/)
    assert.equal(h.targetBranchProblem('agents/c25-int'), null)
  })
})

describe('integration-branch landing primitives', () => {
  it('ensureTargetBranch creates from main once; fastMergeOntoTarget fast-forwards, merge-trees, no-ops, and refuses conflicts', () => {
    const { repo } = makeRepo()
    const g = (cwd: string, args: string[]) => {
      const r = spawnSync(
        'git',
        ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args],
        { encoding: 'utf8' },
      )
      return {
        code: r.status ?? 1,
        stdout: (r.stdout ?? '').trim(),
        stderr: (r.stderr ?? '').trim(),
      }
    }
    const first = h.ensureTargetBranch({ repoRoot: repo, ref: 'agents/t-int', git: g })
    assert.equal(first.created, true)
    assert.equal(
      h.ensureTargetBranch({ repoRoot: repo, ref: 'agents/t-int', git: g }).created,
      false,
    )
    const commitOn = (branch: string, from: string, file: string, text: string) => {
      git(repo, 'checkout', '-q', '-B', branch, from)
      writeFileSync(join(repo, file), text)
      git(repo, 'add', '-A')
      git(repo, 'commit', '-q', '-m', `${branch} ${file}`)
      git(repo, 'checkout', '-q', 'main')
    }
    commitOn('agents/a', 'main', 'a.txt', 'a\n')
    commitOn('agents/b', 'main', 'b.txt', 'b\n')
    commitOn('agents/c', 'main', 'a.txt', 'conflict\n')
    const land = (branch: string) =>
      h.fastMergeOntoTarget({ repoRoot: repo, target: 'agents/t-int', branch, git: g })
    assert.equal(land('agents/a').status, 'fast-forward')
    assert.equal(git(repo, 'rev-parse', 'agents/t-int'), git(repo, 'rev-parse', 'agents/a'))
    const merged = land('agents/b')
    assert.equal(merged.status, 'merged')
    assert.equal(
      git(repo, 'rev-list', '--parents', '-n1', 'agents/t-int').split(' ').length,
      3,
      'two-parent merge commit',
    )
    assert.deepEqual(git(repo, 'ls-tree', '--name-only', 'agents/t-int').split('\n').sort(), [
      'README.md',
      'a.txt',
      'b.txt',
      'scripts',
    ])
    assert.equal(land('agents/a').status, 'noop')
    const tipBefore = git(repo, 'rev-parse', 'agents/t-int')
    const conflict = land('agents/c')
    assert.equal(conflict.status, 'conflict')
    assert.equal(conflict.exit, 1)
    assert.match(conflict.line, /a\.txt/)
    assert.equal(
      git(repo, 'rev-parse', 'agents/t-int'),
      tipBefore,
      'a conflict never moves the target',
    )
    assert.equal(
      git(repo, 'symbolic-ref', '--short', 'HEAD'),
      'main',
      'landing never touches the checked-out branch',
    )
  })
})

describe('transient <synthetic> retry classifier', () => {
  const rec = (o: Record<string, unknown>) => ({
    schemaVersion: 2,
    stopKind: 'transient_synthetic',
    reason: 'model-mismatch:assistant:<synthetic>',
    safetyStops: 0,
    modelMismatch: 1,
    fallbackCredit: null,
    ...o,
  })

  it('retries ONLY a v2 transient_synthetic record', () => {
    assert.deepEqual(h.classifySyntheticHandoff(rec({})), {
      retry: true,
      verdict: 'transient-synthetic',
    })
    assert.equal(h.classifySyntheticHandoff(rec({ modelMismatch: 2 })).retry, true)
  })

  it('never retries a genuine safety stop, a real downgrade, fallback credit, legacy, or a missing record', () => {
    assert.deepEqual(h.classifySyntheticHandoff(rec({ stopKind: 'safety_stop', safetyStops: 1 })), {
      retry: false,
      verdict: 'genuine-safety-stop',
    })
    assert.equal(
      h.classifySyntheticHandoff(rec({ safetyStops: undefined })).verdict,
      'invalid-handoff',
      'unknown stops fail closed',
    )
    assert.equal(
      h.classifySyntheticHandoff(rec({ stopKind: 'model_downgrade' })).verdict,
      'not-synthetic',
    )
    assert.equal(
      h.classifySyntheticHandoff(rec({ safetyStops: 1 })).retry,
      false,
      'a transient_synthetic record contradicting its own counters is corrupt',
    )
    assert.equal(h.classifySyntheticHandoff(rec({ fallbackCredit: 3 })).retry, false)
    assert.equal(
      h.classifySyntheticHandoff(
        rec({ stopKind: 'fallback_credit', modelMismatch: 0, fallbackCredit: 3 }),
      ).verdict,
      'fallback-credit',
    )
    const legacy = {
      reason: 'model-mismatch:assistant:<synthetic>',
      safetyStops: 0,
      fallbackCredit: null,
    }
    assert.deepEqual(h.classifySyntheticHandoff(legacy), {
      retry: false,
      verdict: 'invalid-handoff',
    })
    assert.equal(h.classifySyntheticHandoff(null).verdict, 'no-handoff')
  })

  it('reads only a fresh handoff record; the retry ladder tries a headless sibling before local unless the pool is pinned', () => {
    const now = Date.parse('2026-12-05T12:00:00Z')
    const read = (createdAt: string) =>
      h.readFreshHandoff('/x', {
        notBefore: now,
        readFile: () => JSON.stringify(rec({ createdAt })),
      })
    assert.ok(read('2026-12-05T12:00:01Z'))
    assert.equal(
      read('2026-12-05T11:00:00Z'),
      null,
      'a stale record from an earlier run never triggers a retry',
    )
    assert.equal(h.readFreshHandoff('/x', { readFile: () => '{torn' }), null)
    assert.equal(h.readFreshHandoff(null), null)
    const registry = [
      { name: 'local', local: true },
      { name: 'kovo-worker-1' },
      { name: 'kovo-worker-2' },
      { name: 'desk-2', interactive: true },
    ]
    const ladder = (node: string, pool: string) => h.retryPlacementLadder({ node, pool, registry })
    // auto: a headless sibling first (never the node that just failed), then local.
    assert.deepEqual(ladder('kovo-worker-1', 'auto'), [
      { pool: 'remote', nodes: ['kovo-worker-2'] },
      { pool: 'local', nodes: ['local'] },
    ])
    assert.deepEqual(ladder('local', 'auto'), [
      { pool: 'remote', nodes: ['kovo-worker-1', 'kovo-worker-2'] },
      { pool: 'local', nodes: ['local'] },
    ])
    // Pinned pools stay pinned; a lone headless node retries on itself rather than leaving the pool.
    assert.deepEqual(ladder('kovo-worker-1', 'local'), [{ pool: 'local', nodes: ['local'] }])
    assert.deepEqual(ladder('kovo-worker-1', 'remote'), [
      { pool: 'remote', nodes: ['kovo-worker-2'] },
    ])
    assert.deepEqual(
      h.retryPlacementLadder({
        node: 'kovo-worker-1',
        pool: 'remote',
        registry: registry.slice(0, 2),
      }),
      [{ pool: 'remote', nodes: ['kovo-worker-1'] }],
    )
    assert.deepEqual(h.retryPlacementLadder({ node: 'local', pool: 'auto', registry: [] }), [
      { pool: 'local', nodes: ['local'] },
    ])
  })
})

describe('file-size headroom preflight (>= 720 lines)', () => {
  it('appends one warning section for tight backticked src/ scripts/ files only', () => {
    const counts: Record<string, number> = {
      'src/server/big.ts': 760,
      'scripts/edge.mjs': 720,
      'scripts/small.mjs': 719,
      'tests/huge.test.ts': 2000,
    }
    const prompt =
      'Edit `src/server/big.ts`, `scripts/edge.mjs:12`, `scripts/small.mjs` and `tests/huge.test.ts`.\n'
    const r = h.applyFileSizePreflight(prompt, { lineCount: (p: string) => counts[p] ?? null })
    assert.deepEqual(r.tight, [
      { path: 'src/server/big.ts', lines: 760 },
      { path: 'scripts/edge.mjs', lines: 720 },
    ])
    assert.ok(r.prompt.startsWith(prompt))
    assert.match(r.prompt, /\n## File-Size Headroom Warning\n/)
    assert.match(
      r.prompt,
      /- `src\/server\/big\.ts`: 760\/800 lines — extract a helper module instead of growing past 800L/,
    )
    const section = r.prompt.slice(prompt.length)
    assert.doesNotMatch(section, /small\.mjs|huge\.test/)
    assert.equal(
      h.applyFileSizePreflight(r.prompt, { lineCount: () => 900 }).prompt,
      r.prompt,
      'idempotent',
    )
    assert.equal(
      h.applyFileSizePreflight('no paths\n', { lineCount: () => 900 }).prompt,
      'no paths\n',
    )
    assert.equal(h.countLines('a\nb\n'), 2)
    assert.equal(h.countLines('a\nb'), 2)
  })

  it('kovo-dispatch injects the warning into the shipped brief (dry-run plan carries fileSizeWarnings)', () => {
    const { root, repo } = makeRepo({
      files: { 'scripts/tight.mjs': lines(750), 'src/ok.ts': lines(100) },
    })
    const brief = join(root, 'tight.md')
    writeFileSync(brief, 'Lease: `scripts/tight.mjs`, `src/ok.ts`.\n')
    const plan = JSON.parse(
      cli(['--stream', 'tight', '--prompt-file', brief, '--dry-run'], repo).stdout,
    )
    const job = plan.jobs[0]
    assert.deepEqual(job.fileSizeWarnings, [{ path: 'scripts/tight.mjs', lines: 750 }])
    assert.ok(
      job.promptBytes > Buffer.byteLength(readFileSync(brief, 'utf8')),
      'brief grew by the warning section',
    )
    const cmd = job.runBatchJob.cmd as string
    const b64 = cmd.match(/--prompt-b64'? '?([A-Za-z0-9+/=]+)/)?.[1] ?? ''
    assert.match(
      Buffer.from(b64, 'base64').toString('utf8'),
      /`scripts\/tight\.mjs`: 750\/800 lines/,
    )
  })
})

describe('end-to-end (local pool, fake claude)', () => {
  /** Fake claude: commits feature-<worktree>.txt; FAKE_MODE synthetic-once | safety-stop shapes the first run. */
  function fakeEnv(root: string, extra: Record<string, string> = {}) {
    const bin = join(root, 'bin')
    mkdirSync(bin, { recursive: true })
    const claude = join(bin, 'claude')
    writeFileSync(
      claude,
      `#!/usr/bin/env node
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const model = 'claude-opus-5-5'
const calls = process.env.FAKE_CALLS
if (calls) fs.appendFileSync(calls, 'x\\n')
const mode = process.env.FAKE_MODE || ''
const marker = process.env.FAKE_MARKER
const first = marker && !fs.existsSync(marker)
if (first) fs.writeFileSync(marker, '1')
process.stdin.on('data', () => {})
process.stdin.on('end', () => {
  const out = (f) => process.stdout.write(JSON.stringify(f) + '\\n')
  out({ type: 'system', subtype: 'init', model, session_id: 's' })
  if (mode === 'synthetic-once' && first) {
    out({ type: 'assistant', message: { model: '<synthetic>', content: [] } })
    out({ type: 'result', subtype: 'success', is_error: false, result: 'gateway', modelUsage: {} })
    return
  }
  if (mode === 'safety-stop') {
    out({ type: 'assistant', message: { model, content: [], usage: { safety_stops: 1 } } })
    out({ type: 'result', subtype: 'success', is_error: false, result: 'stop', modelUsage: {} })
    return
  }
  const file = 'feature-' + path.basename(process.cwd()) + '.txt'
  fs.writeFileSync(file, 'done\\n')
  execFileSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', 'add', file])
  execFileSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', 'commit', '-q', '-m', 'feat: ' + file])
  out({ type: 'assistant', message: { model, content: [] } })
  out({ type: 'result', subtype: 'success', is_error: false, result: 'ok', modelUsage: { [model]: { inputTokens: 1, outputTokens: 1 } } })
})
`,
    )
    chmodSync(claude, 0o755)
    const state = join(root, 'state')
    mkdirSync(state, { recursive: true })
    return {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_COMPUTE_POOL: 'local',
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_STATE_DIR: state,
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '1',
      KOVO_DISPATCH_AUTO_FALLBACK: 'none',
      KOVO_NO_REMOTE_SYNC: '1',
      KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
      ...extra,
    } as Record<string, string>
  }

  const IDLE_NODE = {
    online: true,
    load1: 0,
    load5: 0,
    nproc: 8,
    memTotalKb: 16 * 1024 * 1024,
    memAvailKb: 16 * 1024 * 1024,
    hasClaude: true,
    hasDocker: false,
    hasKvm: false,
    heavyProcs: null,
  }
  async function dispatch(argv: string[], env: Record<string, string>, cwd: string) {
    const io = {
      stdout: '',
      stderr: '',
      merges: [] as string[][],
      bases: [] as Array<[string, string]>,
    }
    const runBatch = (
      opts: { jobs: Array<{ name: string; cmd: string }> },
      deps: Record<string, unknown>,
    ) => {
      for (const j of opts.jobs)
        io.bases.push([j.name, j.cmd.match(/--base'? '?([0-9a-f]{40})/)?.[1] ?? ''])
      return rb.runBatch(opts, {
        ...deps,
        probePool: async (nodes: Array<Record<string, unknown>>) => ({
          probedAt: Date.now(),
          nodes: nodes.map(n => ({ ...n, ...IDLE_NODE })),
        }),
      })
    }
    const code = await mod.runKovoDispatch(argv, {
      env,
      cwd,
      runBatch,
      mergeScriptExists: () => true,
      mergeSpawnSync: (cmd: string, args: string[]) => {
        io.merges.push([cmd, ...args])
        return { status: 0, stdout: 'merge-stream: MERGED\n', stderr: '' }
      },
      signalTarget: { on: () => {}, off: () => {} },
      stdout: { write: (c: string) => ((io.stdout += c), true) },
      stderr: { write: (c: string) => ((io.stderr += c), true) },
    })
    return { code, ...io }
  }

  it('--dag --target-branch --auto-merge --promote-main: wave-0 lands on the int branch, wave-1 branches from it, ONE promotion', async () => {
    const { root, repo, brief, head } = makeRepo({ linkScripts: true })
    const gateLog = join(root, 'preflight-gate.log')
    const env = fakeEnv(root, {
      KOVO_PREFLIGHT_GATE_CMD: `echo "$(git rev-parse --abbrev-ref HEAD) $KOVO_GATE_BASE_REF" >> '${gateLog}'`,
    })
    const dag = writeDag(root, brief)
    const r = await dispatch(
      [
        '--dag',
        dag,
        '--auto-merge',
        '--target-branch',
        'agents/c25-int',
        '--promote-main',
        '--pool',
        'local',
      ],
      env,
      repo,
    )
    const why = `${r.stdout}\n${r.stderr}`
    assert.equal(r.code, 0, why)
    assert.match(r.stderr, /TARGET_BRANCH created agents\/c25-int from main/)
    for (const s of ['w0-producer', 'w0-side', 'w1-caller']) {
      assert.match(r.stderr, new RegExp(`INT_MERGE_DONE job=${s} into=agents/c25-int exit=0`))
      assert.equal(
        git(repo, 'cat-file', '-p', `agents/c25-int:feature-${s}.txt`),
        'done',
        `${s} landed on the int branch`,
      )
    }
    const baseOf = (s: string) => r.bases.find(([n]) => n === s)?.[1]
    assert.equal(baseOf('w0-producer'), head)
    assert.equal(baseOf('w0-side'), head)
    const callerBase = baseOf('w1-caller') ?? ''
    assert.notEqual(
      callerBase,
      head,
      'the dependent branched from the updated int branch, not main',
    )
    assert.equal(
      spawnSync('git', [
        '-C',
        repo,
        'merge-base',
        '--is-ancestor',
        'agents/w0-producer',
        callerBase,
      ]).status,
      0,
    )
    assert.equal(git(repo, 'rev-parse', 'main'), head, 'intermediate landings never touch main')
    assert.deepEqual(
      r.merges,
      [['bash', 'scripts/merge-stream.sh', 'agents/c25-int', '--remote-gate', 'auto']],
      'exactly one promotion merge',
    )
    assert.match(r.stderr, /PROMOTE_MAIN_DONE target=agents\/c25-int exit=0/)
    const gated = readFileSync(gateLog, 'utf8').trim().split('\n').sort()
    assert.deepEqual(
      gated.map(l => l.split(' ')[0]),
      ['agents/w0-producer', 'agents/w0-side', 'agents/w1-caller'],
      'every landing ran the fail-fast preflight gate before fastMergeOntoTarget',
    )
    assert.equal(gated.find(l => l.startsWith('agents/w0-side'))?.split(' ')[1], head)
    assert.equal(
      gated.find(l => l.startsWith('agents/w1-caller'))?.split(' ')[1],
      callerBase,
      'the gate diffs against merge-base(target, branch), not main',
    )
  })

  it('a transient <synthetic> exit 42 (safetyStops 0) is retried once and lands clean', async () => {
    const { root, repo, brief } = makeRepo({ linkScripts: true })
    const calls = join(root, 'calls.log')
    const env = fakeEnv(root, {
      FAKE_MODE: 'synthetic-once',
      FAKE_MARKER: join(root, 'synthetic.marker'),
      FAKE_CALLS: calls,
    })
    const r = await dispatch(
      ['--stream', 'syn-a', '--prompt-file', brief, '--pool', 'local'],
      env,
      repo,
    )
    const why = `${r.stdout}\n${r.stderr}`
    assert.equal(r.code, 0, why)
    assert.match(r.stderr, /SYNTHETIC_CHECK job=syn-a verdict=transient-synthetic safety_stops=0/)
    assert.match(r.stderr, /SYNTHETIC_RETRY job=syn-a from_node=local pool=local \(1\/1\)/)
    assert.match(r.stderr, /SYNTHETIC_RETRY_DONE job=syn-a exit=0/)
    assert.equal(readFileSync(calls, 'utf8').trim().split('\n').length, 2, 'exactly one retry')
    assert.equal(git(repo, 'log', '-1', '--format=%s', 'agents/syn-a'), 'feat: feature-syn-a.txt')
    assert.ok(
      !existsSync(join(root, 'worktrees', 'syn-a', '.kovo-handoff.json')),
      'the transient handoff record was consumed',
    )
  })

  it('a genuine safety stop (safetyStops 1) is NEVER retried: exit 42 surfaces with the handoff preserved', async () => {
    const { root, repo, brief } = makeRepo({ linkScripts: true })
    const calls = join(root, 'calls.log')
    const env = fakeEnv(root, { FAKE_MODE: 'safety-stop', FAKE_CALLS: calls })
    const r = await dispatch(
      ['--stream', 'stop-a', '--prompt-file', brief, '--pool', 'local'],
      env,
      repo,
    )
    assert.equal(r.code, 42, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /SYNTHETIC_CHECK job=stop-a verdict=genuine-safety-stop safety_stops=1/)
    assert.doesNotMatch(r.stderr, /SYNTHETIC_RETRY/)
    assert.equal(readFileSync(calls, 'utf8').trim().split('\n').length, 1, 'no retry')
    const handoff = JSON.parse(
      readFileSync(join(root, 'worktrees', 'stop-a', '.kovo-handoff.json'), 'utf8'),
    )
    assert.equal(handoff.safetyStops, 1)
  })
})

describe('unconditional PRE_GATE_OXFMT (merge_bounce_rate: no not-format-only bailout)', () => {
  const MSG = 'style: auto-oxfmt before merge gate'
  const KERNEL = 'scripts/kernel-fixture.mjs' // injected kernel set (non-src fixture path)
  const CANON = 'export const a = 1\n'
  /** Branch `agents/fmt` (checked out in its own worktree) with drift, a clean edit, a legacy and a kernel file. */
  function fmtBranch() {
    const { root, repo } = makeRepo({ files: { 'scripts/legacy.mjs': 'x\n', [KERNEL]: 'k\n' } })
    const wt = join(root, 'wt')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/fmt', wt)
    writeFileSync(join(wt, 'scripts', 'a.mjs'), 'export const a=1\n')
    writeFileSync(join(wt, 'scripts', 'b.mjs'), 'export const b = 2\n')
    writeFileSync(join(wt, 'scripts', 'legacy.mjs'), `x\n${'y'.repeat(200)}\n`)
    writeFileSync(join(wt, KERNEL), 'k=1\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'feat: drift')
    return {
      wt,
      job: { stream: 'fmt', mode: 'implement', branch: 'agents/fmt', localWorktree: wt },
    }
  }
  /** Fake check-oxfmt-changed: a.mjs drifts until `--write`; legacy + kernel failures never clear. */
  function fakeCheck(wt: string, seen: string[][], { writeExtra = '' } = {}) {
    return (_cmd: string, args: string[]) => {
      seen.push(args)
      const fi = args.indexOf('--files')
      const only = fi > 0 ? args[fi + 1].split(',') : null
      if (args.includes('--write')) {
        for (const f of only ?? []) writeFileSync(join(wt, f), CANON)
        if (writeExtra) writeFileSync(join(wt, writeExtra), 'export const b=2\n')
        return { status: 0, stdout: '' }
      }
      const drift = readFileSync(join(wt, 'scripts', 'a.mjs'), 'utf8') !== CANON
      const failures = [
        ...(drift ? [{ path: 'scripts/a.mjs' }, { path: 'scripts/a.mjs' }] : []),
        ...(only
          ? []
          : [{ path: 'scripts/legacy.mjs', line: 2, length: 200, code: 200 }, { path: KERNEL }]),
      ]
      return { status: failures.length ? 1 : 0, stdout: JSON.stringify({ failures }) }
    }
  }

  it('formats only drifted non-kernel files alongside legacy line failures and commits at $0 LLM', () => {
    const { wt, job } = fmtBranch()
    const seen: string[][] = []
    const said: string[] = []
    const r = res.runPreGateOxfmtAll(job, {
      spawnSync: fakeCheck(wt, seen),
      kernelFiles: new Set([KERNEL]),
      say: (l: string) => said.push(l),
    })
    assert.deepEqual([r.fixed, r.reason, r.files, r.legacy], [true, null, ['scripts/a.mjs'], 1])
    assert.doesNotMatch(said.join('\n'), /not-format-only/)
    assert.match(said.at(-1)!, /PRE_GATE_OXFMT job=fmt fixed=1 files=1 legacy=1/)
    assert.equal(git(wt, 'log', '-1', '--format=%s'), MSG)
    assert.equal(git(wt, 'show', '--name-only', '--format=', 'HEAD'), 'scripts/a.mjs')
    assert.equal(readFileSync(join(wt, 'scripts', 'a.mjs'), 'utf8'), CANON)
    assert.equal(
      readFileSync(join(wt, KERNEL), 'utf8'),
      'k=1\n',
      'kernel file never auto-formatted',
    )
    const writes = seen.filter(a => a.includes('--write'))
    assert.deepEqual(
      writes.map(a => a[a.indexOf('--files') + 1]),
      ['scripts/a.mjs'],
    )
    assert.equal(git(wt, 'status', '--porcelain'), '')
  })

  it('legacy-only failures are left for the gate; a write touching non-drifted files is rolled back', () => {
    const plan = res.planOxfmtFix(
      { failures: [{ path: 'scripts/legacy.mjs', line: 2 }, { path: KERNEL }] },
      new Set([KERNEL]),
    )
    assert.deepEqual(plan, { drifted: [], legacy: 1, kernel: 1 })
    const { wt, job } = fmtBranch()
    const head = git(wt, 'rev-parse', 'HEAD')
    const r = res.runPreGateOxfmtAll(job, {
      spawnSync: fakeCheck(wt, [], { writeExtra: 'scripts/b.mjs' }),
      kernelFiles: new Set([KERNEL]),
    })
    assert.deepEqual([r.fixed, r.reason], [false, 'touched-non-drifted'])
    assert.equal(git(wt, 'rev-parse', 'HEAD'), head)
    assert.equal(git(wt, 'status', '--porcelain'), '')
  })

  it('fails closed on a missing or corrupt kernel manifest without formatting any file', () => {
    assert.equal(res.readKernelFiles('/nonexistent-kovo-wt'), null)
    assert.equal(
      res.readKernelFiles('/x', () => '{not json'),
      null,
    )
    assert.equal(
      res.readKernelFiles('/x', () => '{"files":"nope"}'),
      null,
    )
    assert.deepEqual([...res.readKernelFiles('/x', () => '{"files":["a.ts"]}')], ['a.ts'])
    for (const manifest of [null, '{not json']) {
      const { wt, job } = fmtBranch()
      const manifestPath = join(wt, 'scripts', 'kernel-manifest.json')
      if (manifest !== null) {
        writeFileSync(manifestPath, manifest)
        git(wt, 'add', '-A')
        git(wt, 'commit', '-q', '-m', 'chore: corrupt manifest')
      }
      const head = git(wt, 'rev-parse', 'HEAD')
      const seen: string[][] = []
      const r = res.runPreGateOxfmtAll(job, { spawnSync: fakeCheck(wt, seen) })
      assert.deepEqual([r.fixed, r.reason, r.files], [false, 'kernel-manifest-unreadable', []])
      assert.equal(seen.length, 0, 'check-oxfmt-changed never spawned')
      assert.equal(git(wt, 'rev-parse', 'HEAD'), head)
      assert.equal(git(wt, 'status', '--porcelain'), '')
      assert.equal(readFileSync(join(wt, 'scripts', 'a.mjs'), 'utf8'), 'export const a=1\n')
    }
  })

  it('diffs drifted non-kernel files against job.targetBranch, else main', () => {
    for (const [extra, want] of [
      [{ targetBranch: 'int/c24' }, 'int/c24'],
      [{}, 'main'],
    ] as const) {
      const { wt, job } = fmtBranch()
      const seen: string[][] = []
      const r = res.runPreGateOxfmtAll(
        { ...job, ...extra },
        { spawnSync: fakeCheck(wt, seen), kernelFiles: new Set([KERNEL]) },
      )
      assert.deepEqual([r.fixed, r.files], [true, ['scripts/a.mjs']])
      assert.ok(seen.length >= 3)
      for (const a of seen) assert.equal(a[a.indexOf('--base') + 1], want)
      assert.equal(git(wt, 'log', '-1', '--format=%s'), MSG)
      assert.equal(readFileSync(join(wt, KERNEL), 'utf8'), 'k=1\n')
    }
  })

  it('is the ONE PRE_GATE_OXFMT path: no legacy export, and runJobDone defaults to it', async () => {
    assert.equal(typeof res.runPreGateOxfmtAll, 'function')
    assert.equal('runPreGateOxfmt' in res, false, 'legacy not-format-only implementation is gone')
    assert.equal('runPreGateOxfmtAll' in h, false, 'no second copy in kovo-dispatch-helpers')
    assert.equal('runPreGateOxfmt' in mod, false)
    const { wt, job } = fmtBranch()
    writeFileSync(join(wt, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [KERNEL] }))
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'chore: kernel manifest')
    const dir = tmp()
    const ctxFile = join(dir, 'ctx.json')
    const jobs = { fmt: { ...job, autoMerge: true, deferMerge: true } }
    writeFileSync(ctxFile, JSON.stringify({ repoRoot: wt, resultsDir: dir, jobs }))
    const said: string[] = []
    await res.runJobDone(['--ctx', ctxFile], {
      env: { JOB_NAME: 'fmt', JOB_EXIT: '0' },
      stderr: { write: (l: string) => said.push(l) },
      spawnSync: fakeCheck(wt, []),
    })
    const text = said.join('')
    assert.match(text, /PRE_GATE_OXFMT job=fmt fixed=1 files=1 legacy=1/)
    assert.doesNotMatch(text, /not-format-only/)
    assert.equal(git(wt, 'log', '-1', '--format=%s'), MSG)
    assert.equal(readFileSync(join(wt, KERNEL), 'utf8'), 'k=1\n')
  })
})
