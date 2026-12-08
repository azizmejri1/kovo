/**
 * scripts/merge-batch.mjs exact Opus-finding attribution (git blame + hunk overlap) and the tree-SHA
 * refs/notes/gate-cache. Hermetic: real temp git repos, injected gate / opus review, no network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const blameLib = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-blame.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mbb-test',
  GIT_AUTHOR_EMAIL: 'mbb@test.local',
  GIT_COMMITTER_NAME: 'mbb-test',
  GIT_COMMITTER_EMAIL: 'mbb@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const lines = (n: number, tag = 'base') =>
  Array.from({ length: n }, (_, i) => `${tag} line ${i + 1}`)
const text = (ls: string[]) => `${ls.join('\n')}\n`
const edit = (ls: string[], at: number, value: string) =>
  ls.map((l, i) => (i === at - 1 ? value : l))

type Files = Record<string, string>
function setup(
  t: TestContext,
  base: Files,
  branches: Record<string, Files | ((cur: (f: string) => string) => Files)>,
) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mbb-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-mbb-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit(base, 'base')
  for (const [name, files] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, 'main')
    commit(
      typeof files === 'function' ? files(f => git('show', `main:${f}`)) : files,
      `work on ${name}`,
    )
  }
  git('checkout', '-q', 'main')
  const show = (rev: string, file: string) =>
    spawnSync('git', ['show', `${rev}:${file}`], { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      .stdout
  const lineOf = (rev: string, file: string, needle: string) =>
    show(rev, file)
      .split('\n')
      .findIndex(l => l.includes(needle)) + 1
  return { repo, stateDir, git, commit, show, lineOf }
}

const okKernel = () => ({ ok: true })
type Env = ReturnType<typeof setup>
const run = (env: Env, branches: string[], deps: Record<string, unknown>) =>
  mb.runMergeBatch(
    { repo: env.repo, branches, base: 'main', remoteGate: 'off', stateDir: env.stateDir },
    { kernelReview: okKernel, skipSync: true, ...deps },
  )
const status = (s: { results: Array<{ branch: string; status: string }> }, name: string) =>
  s.results.find(r => r.branch === name)?.status

describe('merge-batch exact git-blame attribution', () => {
  test('disjoint hunk edits to the same file blame ONLY the offending branch', async t => {
    const env = setup(
      t,
      { 'src/seam.ts': text(lines(30)) },
      {
        clean: { 'src/seam.ts': text(edit(lines(30), 4, 'clean edit')) },
        bad: { 'src/seam.ts': text(edit(lines(30), 25, 'bad edit')) },
      },
    )
    let reviews = 0
    const opusReview = async ({ tipSha }: { tipSha: string }) => {
      reviews += 1
      const line = env.lineOf(tipSha, 'src/seam.ts', 'bad edit')
      if (!line) return { verdict: 'PASS', findings: [] }
      return {
        verdict: 'BLOCK',
        findings: [
          { severity: 'P0', ruleId: 'R1', file: 'src/seam.ts', line, proof: 'hollow wiring' },
        ],
      }
    }
    const s = await run(env, ['clean', 'bad'], { gate: async () => ({ ok: true }), opusReview })
    assert.equal(
      status(s, 'clean'),
      'MERGED',
      'the same-file branch with a disjoint hunk is NOT ejected',
    )
    assert.equal(status(s, 'bad'), 'BLOCKED_OPUS_REVIEW')
    assert.deepEqual(
      s.opusFindings.map((f: { branch: string }) => f.branch),
      ['bad'],
    )
    assert.equal(s.opusFindings[0].findings[0].blame, 'blame')
    assert.equal(reviews, 2, 'combined review + one re-review of the clean rest')
    assert.match(env.show('main', 'src/seam.ts'), /clean edit/)
    assert.doesNotMatch(env.show('main', 'src/seam.ts'), /bad edit/)
  })

  test('a deletion next to an unchanged line is attributed by hunk overlap through shifted line numbers', t => {
    const base = lines(30)
    const env = setup(
      t,
      { 'src/seam.ts': text(base) },
      {
        // Inserts 3 lines at the top: every later tip line number shifts by +3 relative to `deleter`.
        shifter: { 'src/seam.ts': text(['top a', 'top b', 'top c', ...base]) },
        deleter: { 'src/seam.ts': text(base.filter((_, i) => i !== 19 && i !== 20)) },
        bystander: { 'other.txt': 'x\n' },
      },
    )
    const group = ['shifter', 'deleter', 'bystander'].map(name => ({
      name,
      sha: env.git('rev-parse', name),
    }))
    const baseSha = env.git('rev-parse', 'main')
    const built = mb.buildTip(env.repo, baseSha, group)
    assert.equal(built.conflicts.length, 0)
    // In the tip, `base line 22` now follows `base line 19`: it is unchanged (blame -> base), adjacent to the deletion.
    const line = env.lineOf(built.tip, 'src/seam.ts', 'base line 22')
    assert.equal(line, 23, '22 - 2 deleted + 3 inserted')
    const finding = {
      severity: 'P0',
      ruleId: 'R6',
      file: 'src/seam.ts',
      line,
      proof: 'removed guard',
    }
    const blame = mb.blameBranches(env.repo, baseSha, built.tip, group, [finding])
    assert.deepEqual([...blame.byBranch.keys()], ['deleter'])
    assert.equal(blame.byBranch.get('deleter')[0].blame, 'hunk')
    assert.deepEqual(blame.unattributed, [])
    // An untouched line far away is owned by nobody (no file-level over-attribution).
    const far = mb.blameBranches(env.repo, baseSha, built.tip, group, [
      { ...finding, line: env.lineOf(built.tip, 'src/seam.ts', 'base line 10') },
    ])
    assert.equal(far.byBranch.size, 0)
    assert.equal(far.unattributed.length, 1)
    // The top inserts are blamed exactly to `shifter`.
    const top = mb.blameBranches(env.repo, baseSha, built.tip, group, [{ ...finding, line: 2 }])
    assert.deepEqual([...top.byBranch.keys()], ['shifter'])
    // A line blame cannot resolve at all (past EOF) is invalid line evidence: file-level touch decides.
    const eof = mb.blameBranches(env.repo, baseSha, built.tip, group, [{ ...finding, line: 999 }])
    assert.deepEqual([...eof.byBranch.keys()].sort(), ['deleter', 'shifter'])
    assert.equal(eof.byBranch.get('deleter')[0].blame, 'file')
  })

  test('hunk mapping primitives: new->old line mapping and deletion adjacency', () => {
    const hunks = blameLib.parseHunks('@@ -0,0 +1,3 @@\n+a\n@@ -20,2 +22,0 @@\n-x\n')
    assert.deepEqual(hunks, [
      { oldStart: 0, oldLen: 0, newStart: 1, newLen: 3 },
      { oldStart: 20, oldLen: 2, newStart: 22, newLen: 0 },
    ])
    assert.equal(blameLib.mapNewLineToOld(hunks, 2), null, 'inserted line has no old twin')
    assert.equal(blameLib.mapNewLineToOld(hunks, 4), 1)
    assert.equal(blameLib.mapNewLineToOld(hunks, 22), 19)
    assert.equal(blameLib.mapNewLineToOld(hunks, 23), 22)
    assert.ok(blameLib.lineInHunks([{ oldStart: 20, oldLen: 2, newStart: 19, newLen: 0 }], 20))
    assert.ok(!blameLib.lineInHunks([{ oldStart: 20, oldLen: 2, newStart: 19, newLen: 0 }], 21))
  })

  test('unattributable (null blame) external-seam finding isolates per-branch re-tests, not a mass ejection', async t => {
    const env = setup(
      t,
      { 'src/caller.ts': text(lines(10)) },
      {
        b1: { 'b1.txt': '1\n' },
        culprit: { 'culprit.txt': 'c\n' },
        b3: { 'b3.txt': '3\n' },
      },
    )
    const reviewed: string[][] = []
    const opusReview = async ({ branches }: { branches: string[] }) => {
      reviewed.push([...branches].sort())
      if (!branches.includes('culprit')) return { verdict: 'PASS', findings: [] }
      // External seam: flags an unchanged caller line in a file no batch branch touched.
      return {
        verdict: 'BLOCK',
        findings: [
          {
            severity: 'P0',
            ruleId: 'R1',
            file: 'src/caller.ts',
            line: 3,
            proof: 'orphaned caller',
          },
        ],
      }
    }
    const gates: string[][] = []
    const s = await run(env, ['b1', 'culprit', 'b3'], {
      gate: async ({ branches }: { branches: string[] }) => {
        gates.push(branches)
        return { ok: true }
      },
      opusReview,
    })
    assert.equal(status(s, 'b1'), 'MERGED')
    assert.equal(status(s, 'b3'), 'MERGED')
    assert.equal(status(s, 'culprit'), 'BLOCKED_OPUS_REVIEW')
    assert.deepEqual(
      s.opusFindings.map((f: { branch: string }) => f.branch),
      ['culprit'],
    )
    assert.ok(
      reviewed.some(g => g.length === 1 && g[0] === 'culprit'),
      'the culprit is re-checked in isolation',
    )
    for (const f of ['b1.txt', 'b3.txt']) assert.ok(env.show('main', f), `${f} landed`)
    assert.equal(env.show('main', 'culprit.txt'), '')
  })

  test('planOpusEjection: single-branch groups are their own culprit; fully attributed groups re-run combined', () => {
    const a = { name: 'a', sha: '1'.repeat(40) }
    const b = { name: 'b', sha: '2'.repeat(40) }
    const f = { severity: 'P0', ruleId: 'R1', file: 'x', line: 1 }
    assert.deepEqual(blameLib.planOpusEjection([a], [f], null), {
      ejected: [{ branch: a, findings: [f] }],
      rest: [],
      isolate: false,
    })
    const attributed = blameLib.planOpusEjection([a, b], [f], {
      byBranch: new Map([['a', [f]]]),
      unattributed: [],
    })
    assert.deepEqual([attributed.rest, attributed.isolate], [[b], false])
    const external = blameLib.planOpusEjection([a, b], [f], {
      byBranch: new Map(),
      unattributed: [f],
    })
    assert.deepEqual([external.ejected, external.rest, external.isolate], [[], [a, b], true])
  })
})

describe('merge-batch tree-SHA refs/notes/gate-cache', () => {
  test('identical merged tree hits the cache and skips worker-gate.sh; a 1-byte tree change misses', async t => {
    const env = setup(
      t,
      { 'scripts/worker-gate.sh': 'exit 0\n', 'app.txt': 'a\n' },
      { b1: { 'b1.txt': '1\n' } },
    )
    const prev = {
      cmd: process.env.KOVO_MERGE_BATCH_GATE_CMD,
      bypass: process.env.KOVO_GATE_CACHE_BYPASS,
    }
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    delete process.env.KOVO_GATE_CACHE_BYPASS
    t.after(() => {
      for (const [k, v] of [
        ['KOVO_MERGE_BATCH_GATE_CMD', prev.cmd],
        ['KOVO_GATE_CACHE_BYPASS', prev.bypass],
      ] as const) {
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
      }
    })
    let runs = 0
    const gate = mb.makeDefaultGate(
      { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir },
      {
        runLogged: async () => {
          runs += 1
          return 0
        },
      },
    )
    const baseSha = env.git('rev-parse', 'main')
    const tip = env.git('rev-parse', 'b1')
    const tree = env.git('rev-parse', 'b1^{tree}')
    const call = (tipSha: string, base = baseSha) =>
      gate({ baseSha: base, tipSha, label: 'lbl', hint: 'local' })

    assert.deepEqual([(await call(tip)).ok, runs], [true, 1])
    assert.match(
      env.git('notes', '--ref=refs/notes/gate-cache', 'show', tree),
      new RegExp(`^gate-cache: PASS [0-9a-f]{64} tree=${tree} `),
    )

    // A different commit with the IDENTICAL tree (e.g. a re-merged tip) reuses the PASS.
    const twin = env.git('commit-tree', tree, '-p', baseSha, '-m', 're-merged tip, same tree')
    const hit = await call(twin)
    assert.deepEqual([hit.ok, hit.cached, hit.host, runs], [true, true, 'cache', 1])

    // Any 1-byte tree change misses cleanly and runs the gate fresh.
    env.git('checkout', '-q', 'b1')
    env.commit({ 'b1.txt': '1\n\n' }, 'one more byte')
    const changed = env.git('rev-parse', 'HEAD')
    env.git('checkout', '-q', 'main')
    const miss = await call(changed)
    assert.deepEqual([miss.ok, miss.cached, runs], [true, undefined, 2])

    // Same tip tree on a different base tree is a different key.
    env.commit({ 'hotfix.txt': 'h\n' }, 'base moved')
    await call(twin, env.git('rev-parse', 'main'))
    assert.equal(runs, 3)

    // KOVO_GATE_CACHE_BYPASS=1 forces a fresh run even for a cached tree.
    process.env.KOVO_GATE_CACHE_BYPASS = '1'
    await call(tip)
    assert.equal(runs, 4)
    delete process.env.KOVO_GATE_CACHE_BYPASS

    // A different gate command (gate fingerprint) never reuses the entry.
    process.env.KOVO_MERGE_BATCH_GATE_CMD = 'bash scripts/worker-gate.sh --preflight'
    const otherCmd = mb.makeDefaultGate(
      { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir },
      {
        runLogged: async () => {
          runs += 1
          return 0
        },
      },
    )
    await otherCmd({ baseSha, tipSha: tip, label: 'lbl', hint: 'local' })
    assert.equal(runs, 5)
  })

  test('a gate FAIL is never cached, and forged / stale entries are rejected', async t => {
    const env = setup(t, { 'scripts/worker-gate.sh': 'exit 0\n' }, { b1: { 'b1.txt': '1\n' } })
    const prev = process.env.KOVO_MERGE_BATCH_GATE_CMD
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    t.after(() => {
      if (prev !== undefined) process.env.KOVO_MERGE_BATCH_GATE_CMD = prev
    })
    const rcs = [1, 0]
    let runs = 0
    const gate = mb.makeDefaultGate(
      { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir },
      {
        runLogged: async () => {
          runs += 1
          return rcs.shift() ?? 0
        },
      },
    )
    const baseSha = env.git('rev-parse', 'main')
    const tip = env.git('rev-parse', 'b1')
    const tree = env.git('rev-parse', 'b1^{tree}')
    // Forged entry: right tree, wrong digest / gate fingerprint.
    env.git(
      'notes',
      '--ref=refs/notes/gate-cache',
      'add',
      '-f',
      '-m',
      `gate-cache: PASS ${'0'.repeat(64)} tree=${tree} base-tree=${env.git('rev-parse', 'main^{tree}')} gate=${'f'.repeat(64)}`,
      tree,
    )
    assert.equal((await gate({ baseSha, tipSha: tip, label: 'lbl', hint: 'local' })).ok, false)
    assert.equal(runs, 1, 'forged entry ignored')
    assert.equal((await gate({ baseSha, tipSha: tip, label: 'lbl', hint: 'local' })).ok, true)
    assert.equal(runs, 2, 'the earlier FAIL was not cached')
    const hit = await gate({ baseSha, tipSha: tip, label: 'lbl', hint: 'local' })
    assert.deepEqual([hit.cached, runs], [true, 2])
  })

  test('--dry-run reads but never writes the gate cache', async t => {
    const env = setup(t, { 'scripts/worker-gate.sh': 'exit 0\n' }, { b1: { 'b1.txt': '1\n' } })
    const prev = process.env.KOVO_MERGE_BATCH_GATE_CMD
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    t.after(() => {
      if (prev !== undefined) process.env.KOVO_MERGE_BATCH_GATE_CMD = prev
    })
    const gate = mb.makeDefaultGate(
      { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir, dryRun: true },
      {
        runLogged: async () => 0,
      },
    )
    await gate({
      baseSha: env.git('rev-parse', 'main'),
      tipSha: env.git('rev-parse', 'b1'),
      label: 'lbl',
      hint: 'local',
    })
    const r = spawnSync('git', ['show-ref', '--verify', '--quiet', 'refs/notes/gate-cache'], {
      cwd: env.repo,
      env: GIT_ENV,
    })
    assert.notEqual(r.status, 0)
  })
})
