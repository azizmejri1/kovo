/**
 * 2-node sharded fast gate (`scripts/lib/remote-sharded-gate.mjs` + `worker-gate.sh --shard`), hermetic, < 5s:
 *  1. the real fast-test inventory splits into a 2-way exact disjoint cover (union == all, intersection == empty);
 *  2. shard aggregation fails closed (any shard exit/verdict/marker/count/stale failure, missing shard);
 *  3. node selection (headless first, local owns shard 1, < 2 eligible -> single-node fallback);
 *  4. the orchestrator end to end with injected pool deps (parallel shards, unreachable -> local rerun);
 *  5. worker-gate `--shard` validation and headless gate-node fast-test scaling (`--print-parallelism`);
 *  6. the warm `.kovo/tsc.tsbuildinfo` reuse rule (`tsc_should_seed`), executed from worker-gate.sh itself.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
type Fn = (...args: any[]) => any
interface ShardedGateModule {
  aggregateGateShards: Fn
  parseGateShardOutput: Fn
  parseShardSpec: Fn
  planGateShards: Fn
  runShardedGate: (opts: Record<string, unknown>) => Promise<number>
  selectShardNodes: (...args: any[]) => Promise<any>
  shardCommand: (spec: string, o: { remote: boolean }) => string[]
  verifyExactCover: Fn
}
const {
  aggregateGateShards,
  parseGateShardOutput,
  parseShardSpec,
  planGateShards,
  runShardedGate,
  selectShardNodes,
  shardCommand,
  verifyExactCover,
} = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/remote-sharded-gate.mjs')).href
)) as ShardedGateModule
const WORKER_GATE_SH = join(REPO_ROOT, 'scripts/worker-gate.sh')

/** Synthetic worker-gate shard output (same lines worker-gate.sh / run-fast-tests.sh print). */
function gateOutput(
  spec: string,
  files: number,
  opts: { verdict?: string; failed?: number; stale?: number } = {},
) {
  const failed = opts.failed ?? 0
  const lines = [
    `worker-gate shard: ${spec} (static/tsc/unwired run only on shard 1)`,
    `Fast-test summary (9.1s): ${files - failed}/${files} files passed, ${failed} failed ` +
      `(100/100 cases passed, ${failed} unlisted fail, 2 quarantined fail, 0 skipped)`,
  ]
  if (opts.stale)
    lines.push(`Stale quarantine entries (${opts.stale} — remove from tests/QUARANTINE.json):`)
  lines.push('', `worker-gate: ${opts.verdict ?? 'PASS'} (12s)`)
  return lines.join('\n')
}

const node = (name: string, ratio: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: name,
  online: true,
  local: false,
  interactive: false,
  headroom: { effectiveFreeRatio: ratio },
  ...extra,
})

describe('sharded worker gate: partition + fail-closed aggregation', () => {
  test('real fast-test inventory: 2-way shards are an exact disjoint cover of every file', () => {
    const plan = planGateShards({ root: REPO_ROOT, total: 2 })
    assert.equal(plan.ok, true, plan.reason)
    assert.equal(plan.shards.length, 2)
    const [a, b] = plan.shards
    const all = new Set(plan.all)
    assert.ok(all.size > 100, `inventory too small: ${all.size}`)
    assert.deepEqual(new Set([...a, ...b]), all, 'union == all')
    assert.equal(a.filter((f: string) => b.includes(f)).length, 0, 'intersection == empty')
    assert.ok(Math.abs(a.length - b.length) <= 1, `balanced counts ${a.length}/${b.length}`)
    assert.equal(plan.cover.ok, true)
  })

  test('verifyExactCover reports missing, duplicated and extraneous files', () => {
    assert.equal(verifyExactCover(['a', 'b', 'c'], [['a'], ['b', 'c']]).ok, true)
    const bad = verifyExactCover(
      ['a', 'b', 'c'],
      [
        ['a', 'b'],
        ['b', 'x'],
      ],
    )
    assert.equal(bad.ok, false)
    assert.deepEqual(bad.missing, ['c'])
    assert.deepEqual(bad.duplicated, ['b'])
    assert.deepEqual(bad.extraneous, ['x'])
    assert.deepEqual(parseShardSpec('2/2'), { index: 2, total: 2 })
    assert.throws(() => parseShardSpec('3/2'))
    assert.throws(() => parseShardSpec('0/2'))
  })

  test('aggregation passes only when every shard passes with its exact planned file count', () => {
    const expected = { '1/2': 10, '2/2': 9 }
    const ok = (out1: string, out2: string, codes = [0, 0]) =>
      aggregateGateShards(
        [
          { shard: '1/2', node: 'local', exitCode: codes[0], output: out1 },
          { shard: '2/2', node: 'kovo-worker-1', exitCode: codes[1], output: out2 },
        ],
        { expected },
      )
    const pass = ok(gateOutput('1/2', 10), gateOutput('2/2', 9))
    assert.equal(pass.ok, true, pass.errors.join('; '))
    assert.equal(pass.totals.files, 19)
    assert.equal(pass.totals.quarantinedFail, 4)

    const failing: Array<[string, ReturnType<typeof ok>]> = [
      ['shard exit', ok(gateOutput('1/2', 10), gateOutput('2/2', 9), [0, 1])],
      ['verdict FAIL', ok(gateOutput('1/2', 10), gateOutput('2/2', 9, { verdict: 'FAIL' }))],
      ['verdict missing', ok(gateOutput('1/2', 10), 'worker-gate shard: 2/2\n')],
      ['file count drift', ok(gateOutput('1/2', 10), gateOutput('2/2', 8))],
      ['wrong shard marker', ok(gateOutput('1/2', 10), gateOutput('1/2', 9))],
      ['failed files', ok(gateOutput('1/2', 10, { failed: 1 }), gateOutput('2/2', 9))],
      ['stale quarantine', ok(gateOutput('1/2', 10), gateOutput('2/2', 9, { stale: 1 }))],
    ]
    for (const [label, agg] of failing) assert.equal(agg.ok, false, `${label} must fail closed`)

    const missing = aggregateGateShards(
      [{ shard: '1/2', node: 'local', exitCode: 0, output: gateOutput('1/2', 10) }],
      {
        expected,
      },
    )
    assert.equal(missing.ok, false)
    assert.ok(missing.errors.some((e: string) => e.includes('2/2')))
  })

  test('prebuild-split shard output (two summaries) sums file counts', () => {
    const two = `${gateOutput('2/2', 4).replace(/\nworker-gate: PASS.*$/, '')}\n${gateOutput('2/2', 5)}`
    const p = parseGateShardOutput(two)
    assert.equal(p.summaries, 2)
    assert.equal(p.fast.files, 9)
    assert.equal(p.verdict, 'PASS')
    assert.equal(p.shard, '2/2')
  })
})

describe('sharded worker gate: node selection + orchestration', () => {
  test('headless first, local owns shard 1, unready remotes skipped, < 2 eligible falls back', async () => {
    const local = node('local', 0.5, { local: true, interactive: true })
    const w1 = node('kovo-worker-1', 0.6)
    const w2 = node('kovo-worker-2', 0.9)
    const sat = node('kovo-worker-3', 0.05)
    const two = await selectShardNodes([local, w1, w2, sat])
    assert.equal(two.ok, true)
    assert.deepEqual(
      two.nodes.map((n: { name: string }) => n.name),
      ['kovo-worker-2', 'kovo-worker-1'],
    )
    const withLocal = await selectShardNodes([local, w1, sat], { remoteReady: async () => true })
    assert.deepEqual(
      withLocal.nodes.map((n: { name: string }) => n.name),
      ['local', 'kovo-worker-1'],
    )
    const unready = await selectShardNodes([local, w1], { remoteReady: async () => false })
    assert.equal(unready.ok, false)
    assert.match(unready.reason, /not ready: kovo-worker-1/)
    assert.equal((await selectShardNodes([local, sat, { ...w1, online: false }])).ok, false)
  })

  test('remote shard command reuses build/ only through the stamp guard', () => {
    assert.deepEqual(shardCommand('1/2', { remote: false }), [
      'bash',
      'scripts/worker-gate.sh',
      '--shard',
      '1/2',
    ])
    const [remote] = shardCommand('2/2', { remote: true })
    assert.ok(remote.endsWith('bash scripts/worker-gate.sh --shard 2/2'))
    assert.ok(remote.includes('build/.kovo-build-sha'))
    assert.ok(remote.includes('git ls-files --others --exclude-standard'))
  })

  const sink = () => {
    let text = ''
    return { write: (c: string) => ((text += c), true), text: () => text }
  }
  const baseDeps = (plan: { shards: string[][] }) => ({
    exec: () => ({ code: 0, stdout: JSON.stringify({ mode: 'full', baseRef: null }), stderr: '' }),
    probeNodes: async () => [
      node('local', 0.5, { local: true, interactive: true }),
      node('kovo-worker-1', 0.8),
    ],
    remoteReady: async () => true,
    planShards: () => ({
      ok: true,
      all: plan.shards.flat(),
      shards: plan.shards,
      cover: verifyExactCover(plan.shards.flat(), plan.shards),
    }),
  })

  test('two eligible nodes: shards run in parallel and merge PASS; one failing shard fails the gate', async () => {
    const plan = { shards: [['tests/a.test.ts', 'tests/b.test.ts'], ['tests/c.test.ts']] }
    const calls: Array<{ node: string; cmd: string[]; env: Record<string, string> }> = []
    let inFlight = 0
    let maxInFlight = 0
    const runPoolExec = (fail: string | null) => async (opts: any, cmd: string[]) => {
      calls.push({ node: opts.node, cmd, env: opts.extraEnv })
      inFlight += 1
      maxInFlight = Math.max(maxInFlight, inFlight)
      await new Promise(r => setTimeout(r, 20))
      inFlight -= 1
      const spec = opts.node === 'local' ? '1/2' : '2/2'
      const files = spec === '1/2' ? 2 : 1
      opts.stdout.write(gateOutput(spec, files, { verdict: fail === spec ? 'FAIL' : 'PASS' }))
      return { exitCode: fail === spec ? 1 : 0, node: opts.node }
    }
    const out = sink()
    const err = sink()
    const code = await runShardedGate({
      argv: ['--sharded-nodes'],
      root: REPO_ROOT,
      env: { ...process.env, CI: '' },
      deps: { ...baseDeps(plan), runPoolExec: runPoolExec(null), stdout: out, stderr: err },
    })
    assert.equal(code, 0, `${out.text()}\n${err.text()}`)
    assert.equal(maxInFlight, 2, 'both shards ran concurrently')
    assert.deepEqual(calls.map(c => c.node).sort(), ['kovo-worker-1', 'local'])
    for (const c of calls) {
      assert.equal(c.env.KOVO_GATE_SHARD_CHILD, '1')
      assert.equal(c.env.KOVO_GATE_FULL, '1')
    }
    assert.match(out.text(), /files 3\/3 \(cover 3\)/)
    assert.match(out.text(), /worker-gate: PASS \(\d+s\)\s*$/)

    const out2 = sink()
    const failed = await runShardedGate({
      root: REPO_ROOT,
      env: { ...process.env, CI: '' },
      deps: { ...baseDeps(plan), runPoolExec: runPoolExec('2/2'), stdout: out2, stderr: sink() },
    })
    assert.equal(failed, 1)
    assert.match(out2.text(), /worker-gate: FAIL/)
  })

  test('unreachable remote reruns its shard locally; < 2 nodes or narrow scope run the single-node gate', async () => {
    const plan = { shards: [['tests/a.test.ts'], ['tests/c.test.ts']] }
    const localRuns: string[][] = []
    const code = await runShardedGate({
      root: REPO_ROOT,
      env: { ...process.env, CI: '' },
      deps: {
        ...baseDeps(plan),
        runPoolExec: async (opts: any) => {
          if (opts.node !== 'local')
            return { ok: false, exitCode: 75, fallbackLocal: true, reason: 'ssh_unreachable' }
          opts.stdout.write(gateOutput('1/2', 1))
          return { exitCode: 0 }
        },
        spawnLocal: async (_cmd: string, args: string[]) => {
          localRuns.push(args)
          return { code: 0, output: gateOutput('2/2', 1) }
        },
        stdout: sink(),
        stderr: sink(),
      },
    })
    assert.equal(code, 0)
    assert.deepEqual(localRuns, [['scripts/worker-gate.sh', '--shard', '2/2']])

    const singleArgs: string[][] = []
    const runLocalGate = (args: string[]) => (singleArgs.push(args), 7)
    const oneNode = await runShardedGate({
      argv: ['--sharded-nodes', '--scope=graph'],
      root: REPO_ROOT,
      env: { ...process.env, CI: '' },
      deps: {
        ...baseDeps(plan),
        probeNodes: async () => [node('local', 0.9, { local: true })],
        runLocalGate,
        stderr: sink(),
      },
    })
    assert.equal(oneNode, 7, 'single-node fallback propagates the gate exit code')
    assert.deepEqual(singleArgs, [['--scope=graph']])
    const narrow = await runShardedGate({
      root: REPO_ROOT,
      env: { ...process.env, CI: '' },
      deps: {
        ...baseDeps(plan),
        exec: () => ({ code: 0, stdout: '{"mode":"narrow"}', stderr: '' }),
        runLocalGate: () => 0,
        stderr: sink(),
      },
    })
    assert.equal(narrow, 0)
  })
})

describe('worker-gate.sh shard flags, headless scaling, warm tsc reuse', () => {
  const gate = (args: string[], env: Record<string, string> = {}) => {
    const base: NodeJS.ProcessEnv = { ...process.env, ...env }
    for (const k of ['KOVO_FAST_TEST_JOBS', 'CI', 'KOVO_POOL_REMOTE', 'KOVO_POOL_JOB_KIND'])
      if (!(k in env)) delete base[k]
    return spawnSync('bash', [WORKER_GATE_SH, ...args], {
      cwd: REPO_ROOT,
      env: base,
      encoding: 'utf8',
    })
  }

  test('--shard rejects malformed specs and incompatible modes', () => {
    for (const args of [
      ['--shard', '3/2'],
      ['--shard', '0/2'],
      ['--shard', 'x'],
      ['--shard', '1/2', '--preflight'],
    ]) {
      const r = gate(args)
      assert.equal(r.status, 2, `${args.join(' ')}: ${r.stderr}`)
      assert.match(r.stderr, /--shard needs/)
    }
  })

  test('gate jobs leased on a headless pool node scale fast suites to min(24, cpus - 4)', () => {
    const plan = (cpus: number, kind: string, mem = 128000) =>
      JSON.parse(
        gate(['--print-parallelism'], {
          KOVO_GATE_CPUS: String(cpus),
          KOVO_GATE_MEM_MB: String(mem),
          KOVO_POOL_REMOTE: '1',
          KOVO_POOL_JOB_KIND: kind,
        }).stdout,
      )
    assert.equal(plan(32, 'worker-gate').fastTestJobs, 24)
    assert.equal(plan(32, 'worker-gate').fastTestJobsSource, 'headless-pool-node')
    assert.equal(plan(16, 'merge-gate').fastTestJobs, 12)
    assert.equal(plan(32, 'worker-gate', 12000).fastTestJobs, 7, 'still <= 1 job per 1.5 GiB')
    assert.equal(plan(32, 'coding-worker').fastTestJobsSource, 'run-fast-tests-default')
  })

  test('warm local buildinfo stamped on HEAD history is kept; stale or unstamped follows the seed', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tsc-warm-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 'gate@example.invalid')
    git('config', 'user.name', 'Gate')
    const commit = (msg: string) => {
      writeFileSync(join(dir, `${msg}.txt`), msg)
      git('add', '.')
      git('commit', '-q', '-m', msg)
      return git('rev-parse', 'HEAD')
    }
    const a = commit('a')
    git('checkout', '-q', '-b', 'side')
    const side = commit('side')
    git('checkout', '-q', 'main')
    const b = commit('b')

    const src = readFileSync(WORKER_GATE_SH, 'utf8')
    const fn = (name: string) => {
      const start = src.indexOf(`\n${name}() {\n`)
      assert.ok(start >= 0, `${name} defined in worker-gate.sh`)
      return src.slice(start + 1, src.indexOf('\n}\n', start) + 2)
    }
    const defs = ['tsc_buildinfo_valid', 'tsc_local_warm', 'tsc_should_seed'].map(fn).join('\n')
    mkdirSync(join(dir, '.kovo'))
    const local = join(dir, '.kovo/tsc.tsbuildinfo')
    const seed = join(dir, 'seed.tsbuildinfo')
    const valid = JSON.stringify({ version: '5.9.3', fileNames: ['../src/x.ts'] })
    const decide = (o: {
      localStamp?: string
      seedStamp?: string
      localBody?: string
      seedNewer?: boolean
    }) => {
      writeFileSync(local, o.localBody ?? valid)
      writeFileSync(seed, valid)
      rmSync(`${local}.sha`, { force: true })
      rmSync(`${seed}.sha`, { force: true })
      if (o.localStamp) writeFileSync(`${local}.sha`, `${o.localStamp}\n`)
      if (o.seedStamp) writeFileSync(`${seed}.sha`, `${o.seedStamp}\n`)
      const when = new Date(Date.now() + (o.seedNewer === false ? -60_000 : 60_000))
      utimesSync(seed, when, when)
      const script =
        `${defs}\nTSC_LOCAL_BUILDINFO=${JSON.stringify(local)}\nTSC_CACHE_FILE=${JSON.stringify(seed)}\n` +
        'if tsc_should_seed; then echo SEED; else echo KEEP; fi\n'
      return execFileSync('bash', ['-c', script], { cwd: dir, encoding: 'utf8' }).trim()
    }
    assert.equal(
      decide({ localStamp: b, seedStamp: a }),
      'KEEP',
      'warm local on HEAD history beats older seed',
    )
    assert.equal(decide({ localStamp: b, seedStamp: b }), 'KEEP')
    assert.equal(
      decide({ localStamp: side, seedStamp: a }),
      'SEED',
      'local stamp not an ancestor of HEAD',
    )
    assert.equal(
      decide({ localStamp: a, seedStamp: b }),
      'SEED',
      'seed is newer history than local',
    )
    assert.equal(decide({ seedStamp: a }), 'SEED', 'unstamped local keeps the mtime rule')
    assert.equal(decide({ seedNewer: false }), 'KEEP', 'older seed never reseeds')
    assert.equal(
      decide({ localStamp: b, seedStamp: a, localBody: '{}' }),
      'SEED',
      'invalid local buildinfo',
    )
  })
})
