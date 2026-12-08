/**
 * kovo-dispatch DAG file leases (parse-time concurrent-overlap rejection + post-run lease audit) and the
 * automated greening fan-out (worker-gate FAILED_PHASES + Opus P0 JSON -> disjoint leased micro-repair
 * jobs + serialized ratchet node). Hermetic: temp dirs / temp git repo, no workers, no network.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const green = await load('scripts/lib/kovo-dispatch-greening.mjs')
const greenCli = await load('scripts/kovo-dispatch-greening.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-greening-test-'))
  roots.push(d)
  return d
}
const parse = (list: Rec[]) =>
  dag.parseDagManifest(list, { baseDir: tmp(), normalizeJob: cli.normalizeJob })
const job = (id: string, extra: Rec = {}) => ({ stream: id, promptFile: `${id}.md`, ...extra })
const sink = () => {
  const o = { text: '' }
  return { o, w: { write: (c: string) => ((o.text += c), true) } }
}

const GATE_LOG = [
  '== phase summary',
  '  FAIL      10.0s  typecheck',
  'worker-gate: FAILED_PHASES=typecheck; static: oxfmt changed-files format gate; ' +
    'unwired-export ratchet; fast behavioral suites / quarantine / orphan check',
  '-- FAIL typecheck (last 12 log lines)',
  '   | src/server/verify/alpha.ts(12,3): error TS2322: type mismatch',
  '   | tests/alpha-verify.test.ts(4,1): error TS2304: missing name',
  '-- FAIL static: oxfmt changed-files format gate (last 12 log lines)',
  '   | scripts/lib/fmt-me.mjs: not formatted',
  '-- FAIL unwired-export ratchet (last 12 log lines)',
  '   | FAIL [new-unwired]: src/server/discovery/beta.ts#betaHelper',
  '-- FAIL fast behavioral suites / quarantine / orphan check (last 12 log lines)',
  '   | not ok 7 - suite crashed before reporting a file',
  'worker-gate: FAIL (42s)',
].join('\n')

const OPUS_JSON = {
  opusFindings: [
    {
      branch: 'agents/x',
      sha: 'abc',
      findings: [
        {
          severity: 'P0',
          ruleId: 'R5',
          file: 'src/server/verify/gamma.ts',
          line: 9,
          proof: 'swallowed error',
        },
        {
          severity: 'P0',
          ruleId: 'R1',
          file: 'src/server/discovery/beta.ts',
          proof: 'hollow export',
        },
        { severity: 'P0', ruleId: 'R3', file: '', proof: 'unregistered cap somewhere' },
        { severity: 'P1', ruleId: 'R2', file: 'src/server/other.ts', proof: 'not a P0' },
      ],
    },
  ],
}

describe('DAG lease guard', () => {
  it('lease glob overlap algebra', () => {
    const o = green.leaseGlobsOverlap
    assert.equal(o('src/server/*', 'src/server/x.ts'), true)
    assert.equal(o('src/**', 'src/a/b/c.ts'), true)
    assert.equal(o('src/*/x.ts', 'src/a/*'), true)
    assert.equal(o('**/*.test.ts', 'tests/*'), true)
    assert.equal(o('scripts/', 'scripts/lib/x.mjs'), true, 'trailing slash = whole subtree')
    assert.equal(o('tests/{a,b}.ts', 'tests/b.ts'), true)
    assert.equal(o('src/a/*', 'src/b/*'), false)
    assert.equal(o('src/a/*', 'src/a/b/*'), false, 'single-level * never crosses /')
    assert.equal(o('tests/{a,b}.ts', 'tests/c.ts'), false)
    assert.equal(o('a?b', 'ab'), false)
    assert.equal(green.fileInLease('src/a/x.ts', ['src/a/*']), true)
    assert.equal(green.fileInLease('src/a/b/x.ts', ['src/a/*']), false)
  })

  it('rejects overlapping leases on concurrent sibling jobs', () => {
    const list = [
      job('root'),
      job('a', { lease: ['src/server/verify/*'], dependsOn: ['root'] }),
      job('b', { lease: ['src/server/**'], dependsOn: ['root'] }),
    ]
    assert.throws(() => parse(list), /concurrent jobs a and b have overlapping leases/)
    const noDeps = [job('a', { lease: ['tests/x.test.ts'] }), job('b', { lease: ['tests/*'] })]
    assert.throws(() => parse(noDeps), /overlapping leases/)
  })

  it('allows overlapping leases on serialized (dependsOn, incl. transitive) jobs and disjoint siblings', () => {
    const nodes = parse([
      job('a', { lease: ['src/server/**'] }),
      job('mid', { dependsOn: ['a'] }),
      job('b', { lease: ['src/server/verify/*'], dependsOn: ['mid'] }),
      job('c', { lease: ['tests/*'] }),
    ])
    assert.deepEqual(
      nodes.map((n: Rec) => [n.id, n.lease ?? null]),
      [
        ['a', ['src/server/**']],
        ['mid', null],
        ['b', ['src/server/verify/*']],
        ['c', ['tests/*']],
      ],
    )
  })

  it('rejects malformed leases and leases on cmd nodes', () => {
    for (const lease of [
      [],
      [''],
      ['../x'],
      ['/abs/x'],
      ['src/[ab].ts'],
      ['!src/x'],
      'src/*',
      ['a/{b'],
    ]) {
      assert.throws(() => parse([job('a', { lease })]), /lease/, JSON.stringify(lease))
    }
    assert.throws(
      () => parse([{ id: 'c', cmd: 'true', lease: ['x'] }]),
      /a cmd job takes only id, dependsOn and cmd/,
    )
  })

  it('post-run audit flags out-of-lease modified files', () => {
    const node = { id: 'a', lease: ['src/server/verify/*', 'tests/alpha-*.test.ts'] }
    const r = dag.auditLeaseFiles(node, [
      'src/server/verify/alpha.ts',
      'tests/alpha-verify.test.ts',
      'src/server/core/budgets/x.ts',
      'src/server/verify/deep/y.ts',
    ])
    assert.deepEqual(r, {
      ok: false,
      outOfLease: ['src/server/core/budgets/x.ts', 'src/server/verify/deep/y.ts'],
    })
    assert.deepEqual(dag.auditLeaseFiles({ id: 'x' }, ['anything']), { ok: true, outOfLease: [] })
  })

  it('branchTouchedFiles reads non-merge commits since the plan base from git', () => {
    const repo = tmp()
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        encoding: 'utf8',
      }).trim()
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const base = git('rev-parse', 'HEAD')
    git('checkout', '-q', '-b', 'agents/s')
    writeFileSync(join(repo, 'in.ts'), '1\n')
    writeFileSync(join(repo, 'out.ts'), '1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'work')
    const files = dag.branchTouchedFiles({ repoRoot: repo, baseSha: base, branch: 'agents/s' })
    assert.deepEqual([...files].sort(), ['in.ts', 'out.ts'])
    const node = { id: 's', lease: ['in.ts'], job: { mode: 'implement' } }
    const plan = { repoRoot: repo, baseSha: base, jobs: [{ branch: 'agents/s' }] }
    assert.deepEqual(dag.auditNodeLease(node, plan).outOfLease, ['out.ts'])
    const missing = { ...plan, jobs: [{ branch: 'agents/nope' }] }
    assert.equal(dag.auditNodeLease(node, missing).ok, false, 'unreadable history fails closed')
  })

  it('runDagDispatch fails a green node that committed outside its lease and skips its dependents', async () => {
    const nodes = parse([
      job('a', { lease: ['src/server/verify/*'] }),
      job('b', { lease: ['tests/*'], dependsOn: ['a'] }),
      job('c', { lease: ['docs/*'] }),
    ])
    const touched: Rec = {
      'agents/a': ['src/server/verify/x.ts', 'src/server/kernel/k.ts'],
      'agents/c': ['docs/ok.md'],
    }
    const ran: string[] = []
    const err = sink()
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true },
      {
        planFor: (o: Rec) => ({
          repoRoot: '/r',
          baseSha: 'b',
          jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
        }),
        executePlan: async (_p: unknown, o: Rec) => {
          ran.push(o.jobs[0].stream)
          return { exitCode: 0, rows: [{ stream: o.jobs[0].stream, exit: 0, detail: null }] }
        },
        leaseTouchedFiles: ({ branch }: Rec) => touched[branch] ?? [],
        poolOk: () => true,
        env: {},
        stdout: sink().w,
        stderr: err.w,
        signalTarget: {},
      },
    )
    assert.notEqual(code, 0)
    assert.deepEqual(ran.sort(), ['a', 'c'], 'b is skipped behind the lease violation')
    assert.match(
      err.o.text,
      /DAG_LEASE_VIOLATION id=a lease-violation \(1 file\(s\) outside lease\): src\/server\/kernel\/k\.ts/,
    )
    assert.match(err.o.text, /DAG_SKIP id=b reason=upstream-failed upstream=a/)
    assert.doesNotMatch(err.o.text, /DAG_LEASE_VIOLATION id=c/)
  })
})

describe('greening fan-out', () => {
  const failures = green.parseGateFailures(GATE_LOG)
  const findings = green.parseOpusP0(OPUS_JSON)

  it('parses FAILED_PHASES tails and Opus P0 JSON', () => {
    assert.deepEqual(
      failures.map((f: Rec) => [f.label, f.ratchet, f.pure, f.tail.length]),
      [
        ['typecheck', null, false, 2],
        ['static: oxfmt changed-files format gate', 'oxfmt', true, 1],
        ['unwired-export ratchet', 'unwired-baseline', false, 1],
        ['fast behavioral suites / quarantine / orphan check', null, false, 1],
      ],
    )
    assert.deepEqual(
      findings.map((f: Rec) => f.ruleId),
      ['R5', 'R1', 'R3'],
      'P0 only',
    )
    assert.deepEqual(green.parseOpusP0([{ severity: 'P0', ruleId: 'R7', file: 'a.ts' }]).length, 1)
    assert.deepEqual(green.parseGateFailures('worker-gate: PASS (3s)'), [])
  })

  it('clusters mixed failures + P0s into disjoint leased micro-jobs and a serialized final ratchet node', () => {
    const {
      dag: list,
      prompts,
      summary,
    } = green.buildGreeningDag({ failures, findings, prefix: 'gt' })
    const nodes = parse(structuredClone(list)) // real --dag parser: refs, cycles, concurrent lease overlap
    const byId = new Map(nodes.map((n: Rec) => [n.id, n]))
    assert.equal(nodes[0].id, 'main-sync')
    assert.match(nodes[0].cmd, /merge-base --is-ancestor 'main\^\{commit\}' HEAD/)
    const leased = nodes.filter((n: Rec) => n.lease)
    assert.deepEqual(
      leased.map((n: Rec) => n.lease),
      [['src/server/discovery/*'], ['src/server/verify/*'], ['tests/*']],
    )
    for (const n of leased)
      assert.deepEqual(n.dependsOn, ['main-sync'], `${n.id} starts right after sync`)
    for (const a of leased)
      for (const b of leased)
        if (a !== b) assert.equal(green.leaseGlobsOverlap(a.lease[0], b.lease[0]), false)
    const triage = nodes.find((n: Rec) => n.id.endsWith('-triage'))
    assert.ok(triage && !triage.lease, 'file-less failures go to one lease-less triage job')
    assert.deepEqual([...triage.dependsOn].sort(), leased.map((n: Rec) => n.id).sort())
    const ratchet = byId.get('ratchet') as Rec
    assert.equal(ratchet.kind, 'cmd')
    assert.deepEqual(
      [...ratchet.dependsOn].sort(),
      [...leased, triage].map((n: Rec) => n.id).sort(),
    )
    assert.match(ratchet.cmd, /check-unwired\.ts --write-baseline/)
    assert.match(ratchet.cmd, /check-oxfmt-changed\.mjs --write --base 'main'/)
    assert.match(ratchet.cmd, /merge-stream\.sh 'agents\/gt-ratchet'/)
    assert.equal(nodes.at(-1).id, 'ratchet')
    assert.deepEqual(summary, { clusters: 3, jobs: 4, ratchets: ['oxfmt', 'unwired-baseline'] })
    const verify = prompts.find((p: Rec) => p.name.includes('src-server-verify'))
    assert.match(verify.text, /`src\/server\/verify\/\*`/)
    assert.match(verify.text, /\[R5\] src\/server\/verify\/gamma\.ts:9/)
    assert.match(verify.text, /alpha\.ts\(12,3\)/)
    assert.doesNotMatch(
      verify.text,
      /alpha-verify\.test\.ts/,
      'tests/ evidence goes to the tests job',
    )
    assert.ok(
      !prompts.some((p: Rec) => p.text.includes('fmt-me.mjs')),
      'pure ratchet phases get no job',
    )
  })

  it('links dirs named on one line into one cluster and chains oversized clusters as serialized slices', () => {
    const tail = Array.from({ length: 8 }, (_, i) => `src/server/big/f${i}.ts(1,1): error`)
    tail.push('tests/link.test.ts imports src/server/big/f0.ts')
    const { dag: list } = green.buildGreeningDag({
      failures: [{ label: 'typecheck', tail, ratchet: null, pure: false }],
      prefix: 'gs',
      baseRef: 'agents/c31-cutover',
      baseSha: 'abc1234',
    })
    const nodes = parse(structuredClone(list))
    const jobs = nodes.filter((n: Rec) => n.kind === 'job')
    assert.equal(jobs.length, 2, '9 files / 6 per slice -> 2 slices')
    assert.deepEqual(jobs[0].lease, ['src/server/big/*', 'tests/*'])
    assert.deepEqual(
      jobs[1].lease,
      jobs[0].lease,
      'same lease is legal because the slices are serialized',
    )
    assert.deepEqual(jobs[1].dependsOn, [jobs[0].id])
    assert.match(nodes[0].cmd, /= 'abc1234'/)
    assert.match(
      (nodes.at(-1) as Rec).cmd,
      /git push -q \. 'agents\/gs-ratchet:refs\/heads\/agents\/c31-cutover'/,
    )
  })

  it('fails closed on nothing to green and invalid refs', () => {
    assert.throws(() => green.buildGreeningDag({ failures: [], prefix: 'x' }), /nothing to green/)
    assert.throws(
      () => green.buildGreeningDag({ failures, prefix: 'x', baseRef: 'a..b' }),
      /invalid base ref/,
    )
    assert.throws(
      () => green.buildGreeningDag({ failures, prefix: 'bad prefix' }),
      /invalid prefix/,
    )
  })

  it('CLI writes a ready-to-run --dag manifest + prompts and validates usage', () => {
    const dir = tmp()
    writeFileSync(join(dir, 'gate.log'), GATE_LOG)
    writeFileSync(join(dir, 'opus.json'), JSON.stringify(OPUS_JSON))
    const out = sink()
    const argv = [
      '--gate-log',
      'gate.log',
      '--opus-json',
      'opus.json',
      '--out',
      'round/dag.json',
      '--prefix',
      'gc',
    ]
    assert.equal(greenCli.main(argv, { cwd: dir, stdout: out.w, stderr: sink().w }), 0)
    assert.match(out.o.text, /clusters=3 jobs=4 ratchets=oxfmt,unwired-baseline/)
    const written = JSON.parse(readFileSync(join(dir, 'round', 'dag.json'), 'utf8'))
    for (const n of written.filter((x: Rec) => x.promptFile))
      assert.ok(existsSync(join(dir, 'round', n.promptFile)), n.promptFile)
    const opts = cli.parseDispatchArgs(['--dag', join(dir, 'round', 'dag.json'), '--auto-merge'], {
      cwd: dir,
      env: {},
    })
    assert.equal(
      opts.dag.length,
      written.length,
      'kovo-dispatch --dag accepts the generated manifest',
    )
    const err = sink()
    assert.equal(
      greenCli.main(['--out', 'x.json'], { cwd: dir, stdout: sink().w, stderr: err.w }),
      2,
    )
    assert.match(err.o.text, /--gate-log and --out are required/)
    writeFileSync(join(dir, 'green.log'), 'worker-gate: PASS (3s)\n')
    const none = ['--gate-log', 'green.log', '--out', 'n/dag.json']
    assert.equal(greenCli.main(none, { cwd: dir, stdout: sink().w, stderr: sink().w }), 1)
  })
})
