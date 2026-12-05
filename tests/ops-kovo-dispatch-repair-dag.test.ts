/**
 * kovo-dispatch `--dag` eager dependency runner + `--auto-repair` hot-resume merge repair (hermetic, <2s).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...args: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dag-test-'))
  roots.push(d)
  return d
}
const io = () => {
  const o = { out: '', err: '' }
  return {
    o,
    stdout: { write: (c: string) => ((o.out += c), true) },
    stderr: { write: (c: string) => ((o.err += c), true) },
  }
}
const parse = (list: unknown) =>
  dag.parseDagManifest(list, {
    baseDir: '/tmp',
    normalizeJob: cli.normalizeJob,
    UsageError: cli.KovoDispatchUsageError,
  })
const node = (id: string, dependsOn: string[] = []) => ({ id, kind: 'cmd', cmd: 'true', dependsOn })
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

describe('--dag validation', () => {
  it('detects cycles and reports the cycle path', () => {
    assert.throws(
      () =>
        parse([
          { stream: 'a', promptFile: 'a.md', dependsOn: ['c'] },
          { stream: 'b', promptFile: 'b.md', dependsOn: ['a'] },
          { stream: 'c', promptFile: 'c.md', dependsOn: ['b'] },
        ]),
      (err: Error) =>
        err instanceof cli.KovoDispatchUsageError && /cycle a -> c -> b -> a/.test(err.message),
    )
    assert.throws(() => parse([{ id: 's', cmd: 'true', dependsOn: ['s'] }]), /depends on itself/)
  })

  it('detects missing dependsOn references, duplicate ids and malformed entries', () => {
    assert.throws(
      () => parse([{ stream: 'a', promptFile: 'a.md', dependsOn: ['ghost'] }]),
      /unknown job "ghost"/,
    )
    assert.throws(
      () =>
        parse([
          { id: 'x', cmd: 'true' },
          { id: 'x', cmd: 'true' },
        ]),
      /duplicate id "x"/,
    )
    assert.throws(() => parse([{ cmd: 'true' }]), /cmd job needs an id/)
    assert.throws(
      () => parse([{ id: 'p', cmd: 'true', stream: 's' }]),
      /takes only id, dependsOn and cmd/,
    )
    assert.throws(
      () => parse([{ stream: 'a', promptFile: 'a.md', bogus: 1 }]),
      /unknown key\(s\): bogus/,
    )
    assert.throws(() => parse([]), /non-empty JSON array/)
  })

  it('CLI flags: --dag excludes --batch / single-job flags; --auto-repair is bounded', () => {
    const readFile = () => JSON.stringify([{ stream: 'a', promptFile: 'a.md' }])
    const p = (argv: string[]) => cli.parseDispatchArgs(argv, { readFile, cwd: '/tmp' })
    assert.throws(
      () => p(['--dag', 'd.json', '--batch', 'b.json']),
      /--batch cannot be combined with --dag/,
    )
    assert.throws(
      () => p(['--dag', 'd.json', '--stream', 'x']),
      /--dag cannot be combined with --stream/,
    )
    assert.throws(
      () => p(['--dag', 'd.json', '--auto-repair', '11']),
      /--auto-repair must be an integer 0\.\.10/,
    )
    const opts = p(['--dag', 'd.json', '--auto-merge'])
    assert.equal(opts.autoRepair, undefined, 'default resolved per job: 2 under auto-merge')
    assert.equal(opts.dag[0].id, 'a')
    assert.equal(p(['--dag', 'd.json', '--auto-repair=0']).autoRepair, 0)
  })
})

describe('--dag planning + eager execution', () => {
  it('--dry-run prints the topological wave plan and spawns nothing', async () => {
    const dir = tmp()
    const file = join(dir, 'dag.json')
    writeFileSync(
      file,
      JSON.stringify([
        { stream: 'core', promptFile: 'core.md' },
        { stream: 'ui', promptFile: 'ui.md', mode: 'research', dependsOn: ['core'] },
        { stream: 'api', promptFile: 'api.md', dependsOn: ['core'], autoMerge: false },
        { id: 'push', cmd: 'git push origin main', dependsOn: ['ui', 'api'] },
        { stream: 'docs', promptFile: 'docs.md' },
      ]),
    )
    const t = io()
    const code = await cli.runKovoDispatch(['--dag', file, '--auto-merge', '--dry-run'], {
      cwd: dir,
      ...t,
    })
    assert.equal(code, 0, t.o.err)
    const lines = t.o.out.trim().split('\n')
    assert.match(lines[0], /DAG dry-run jobs=5 waves=3/)
    assert.ok(lines.includes('wave 1: core, docs'))
    assert.ok(lines.includes('wave 2: ui, api'))
    assert.ok(lines.includes('wave 3: push'))
    assert.ok(lines.includes('  core [implement/opus auto-merge]'))
    assert.ok(lines.includes('  api [implement/opus] <- core'), 'per-job autoMerge:false override')
    assert.ok(lines.includes('  push [cmd] git push origin main <- ui, api'))
  })

  it('launches a downstream job the moment its upstream finishes (no wait for a slow sibling)', async () => {
    const events: string[] = []
    const nodes = [
      node('slow'),
      node('fast'),
      node('child', ['fast']),
      node('join', ['slow', 'child']),
    ]
    const delays: Record<string, number> = { slow: 150, fast: 5, child: 5, join: 1 }
    const res = await dag.runDag(nodes, {
      runNode: async (n: { id: string }) => {
        events.push(`start:${n.id}`)
        await sleep(delays[n.id])
        events.push(`end:${n.id}`)
        return { exit: 0 }
      },
    })
    assert.ok(events.indexOf('start:child') < events.indexOf('end:slow'), events.join(' '))
    assert.ok(events.indexOf('end:child') < events.indexOf('end:slow'), events.join(' '))
    assert.ok(
      events.indexOf('start:join') > events.indexOf('end:slow'),
      'join waits for both upstreams',
    )
    assert.deepEqual(
      [...res.values()].map((r: { status: string }) => r.status),
      ['ok', 'ok', 'ok', 'ok'],
    )
  })

  it('an upstream failure skips only its transitive dependents', async () => {
    const nodes = [
      node('a'),
      node('b', ['a']),
      node('c', ['b']),
      node('d'),
      node('e', ['d']),
      node('f', ['c', 'e']),
    ]
    const ran: string[] = []
    const t = io()
    const res = await dag.runDag(nodes, {
      runNode: async (n: { id: string }) => (ran.push(n.id), { exit: n.id === 'a' ? 7 : 0 }),
      say: (l: string) => t.stderr.write(`${l}\n`),
    })
    assert.deepEqual(ran.sort(), ['a', 'd', 'e'])
    const st = (id: string) => res.get(id).status
    assert.equal(st('a'), 'failed')
    assert.equal(st('d'), 'ok')
    assert.equal(st('e'), 'ok')
    for (const id of ['b', 'c', 'f']) assert.equal(st(id), dag.DAG_SKIPPED)
    assert.match(t.o.err, /DAG_SKIP id=b reason=upstream-failed upstream=a/)
    const summary = dag.formatDagSummary(nodes, res, 7)
    assert.match(summary, /DAG_DONE exit=7 jobs=6 ok=2 failed=1 skipped=3/)
    assert.match(summary, /\nc \| cmd \| skipped-upstream-failed \| - \| 0 \| upstream b/)
  })

  it('CLI: cmd jobs run at the repo root; failure exit propagates, independent branch completes', async () => {
    const repo = tmp()
    const g = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
    g('init', '-q', '-b', 'main')
    g('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'init')
    const file = join(repo, 'dag.json')
    writeFileSync(
      file,
      JSON.stringify([
        { id: 'ok', cmd: 'echo ran > ok.txt' },
        { id: 'after-ok', cmd: 'test -f ok.txt', dependsOn: ['ok'] },
        { id: 'bad', cmd: 'exit 3' },
        { id: 'after-bad', cmd: 'touch never.txt', dependsOn: ['bad'] },
      ]),
    )
    const t = io()
    const code = await cli.runKovoDispatch(['--dag', file], { cwd: repo, env: process.env, ...t })
    assert.equal(code, 3, `${t.o.out}\n${t.o.err}`)
    assert.match(t.o.out, /DAG_DONE exit=3 jobs=4 ok=2 failed=1 skipped=1/)
    assert.match(t.o.out, /after-ok \| cmd \| ok \| 0/)
    assert.match(t.o.out, /after-bad \| cmd \| skipped-upstream-failed/)
    assert.throws(() => g('ls-files', '--error-unmatch', 'never.txt'))
  })
})

describe('--auto-repair', () => {
  it('classifyMergeFailure: mechanical bounces repair; red main and R3-05 kernel review never do', () => {
    const c = results.classifyMergeFailure as Fn
    const cases: Array<[string, boolean, string]> = [
      [
        '  | check-oxfmt-changed: 2 files need oxfmt\nmerge-stream: GATE_FAILED — gate exited 1',
        true,
        'oxfmt',
      ],
      [
        '  | check-unwired: FAIL new unwired export foo\nmerge-stream: GATE_FAILED',
        true,
        'unwired',
      ],
      ['  | check-architecture-ratchets: layer edge grew', true, 'architecture-ratchets'],
      ['  | check-function-growth: runX 301 lines > 300', true, 'function-growth'],
      ["src/a.ts(3,1): error TS2322: Type 'x' is not assignable", true, 'tsc'],
      ['  first-failing-test: tests/foo.test.ts\nmerge-stream: GATE_FAILED', true, 'fast-test'],
      ["merge-stream: CONFLICT — merge conflict merging 'agents/x' onto 'main'", true, 'conflict'],
      ["merge-stream: BASE_MOVED — 'main' moved from aaaa to bbbb", true, 'base-moved'],
      ['merge-stream: BLOCKED_RED_MAIN — main is locked red', false, 'red-main'],
      [
        '  | oxfmt\nmerge-stream: KERNEL_REVIEW_FAILED — independent kernel review lane check exited 1',
        false,
        'kernel-review',
      ],
      ['  | check-kernel-review: missing Reviewed-by trailer', false, 'kernel-review'],
      ['merge-stream: FAIL — something novel', false, 'unknown'],
    ]
    for (const [text, repairable, reason] of cases)
      assert.deepEqual(c(text), { repairable, reason }, text)
  })

  it('extractMergeErrorSummary: <= 60 signal lines, deduped, secrets redacted', () => {
    const noise = Array.from({ length: 200 }, (_, i) => `progress ${i}`)
    const fails = Array.from({ length: 90 }, (_, i) => `not ok ${i} - tests/t${i}.test.ts`)
    const fakeToken = `ghp_${'A'.repeat(30)}`
    const text = [
      ...noise,
      ...fails,
      `error: push rejected token=${fakeToken}`,
      'not ok 89 - tests/t89.test.ts',
    ].join('\n')
    const s = results.extractMergeErrorSummary(text).split('\n')
    assert.ok(s.length <= 60)
    assert.ok(!s.some((l: string) => l.startsWith('progress')))
    assert.ok(!s.join('\n').includes(fakeToken))
    assert.match(s.join('\n'), /token=<redacted>/)
  })

  it('runAutoRepair: retries a mechanical bounce up to N, stops on a hard block, prints AUTO_REPAIR', async () => {
    const say: string[] = []
    const gate = {
      exit: 1,
      detail: 'merge-failed',
      merge: { exit: 1, line: 'x', summary: '  | check-unwired: FAIL' },
    }
    const prompts: string[] = []
    const row = { stream: 's', branch: 'agents/s', ...gate }
    const out = await dag.runAutoRepair(row, {
      attempts: 2,
      say: (l: string) => say.push(l),
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      remerge: async () => assert.fail('oxfmt/unwired bounces need a worker, not a bare re-merge'),
      redispatch: async (_r: unknown, prompt: string) => (prompts.push(prompt), gate),
    })
    assert.equal(out.repaired, 2)
    assert.equal(out.exit, 1)
    assert.equal(prompts.length, 2)
    assert.match(prompts[0], /Auto-repair 1\/2: merge gate bounce on agents\/s/)
    assert.match(prompts[0], /check-unwired: FAIL/)
    assert.ok(say.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/2 reason=unwired'))
    assert.ok(say.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=2/2 reason=unwired'))

    const blocked = {
      ...row,
      merge: { exit: 1, line: 'merge-stream: KERNEL_REVIEW_FAILED — lane exited 1' },
    }
    const deps = {
      attempts: 2,
      say: (l: string) => say.push(l),
      rebase: assert.fail,
      remerge: assert.fail,
      redispatch: assert.fail,
    }
    const kept = await dag.runAutoRepair(blocked, deps)
    assert.equal(kept.repaired, 0)
    assert.equal(kept.exit, 1)
    assert.match(say.at(-1) ?? '', /AUTO_REPAIR_STOP job=s reason=kernel-review/)
  })

  it('repairMergeFailedRow: a moved-main conflict that rebases cleanly re-merges without a worker', async () => {
    const dir = tmp()
    const merges: string[][] = []
    const plan = {
      repoRoot: dir,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
    }
    const row = {
      stream: 's',
      branch: 'agents/s',
      model: 'opus',
      exit: 1,
      detail: 'merge-failed',
      merge: {
        exit: 1,
        line: "merge-stream: CONFLICT — merge conflict merging 'agents/s' onto 'main'",
      },
    }
    const out = await dag.repairMergeFailedRow(row, {
      plan,
      attempts: 2,
      env: {},
      say: () => {},
      git: () => assert.fail('rebase is stubbed'),
      rebaseStream: (a: { branch: string; worktree: string }) => {
        assert.equal(a.worktree, join(dir, 'wt'))
        return { ok: true, conflict: false, note: 'rebased onto main' }
      },
      mergeDeps: {
        spawnSync: (cmd: string, args: string[]) => (
          merges.push([cmd, ...args]),
          { status: 0, stdout: 'merge-stream: PASS', stderr: '' }
        ),
      },
      dispatchRepair: () => assert.fail('clean rebase of a conflict needs no worker'),
    })
    assert.equal(out.exit, 0)
    assert.equal(out.repaired, 1)
    assert.equal(out.detail, null)
    assert.deepEqual(merges, [
      ['bash', 'scripts/merge-stream.sh', 'agents/s', '--remote-gate', 'auto'],
    ])
  })
})
