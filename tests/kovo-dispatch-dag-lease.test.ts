// DAG post-run lease audit: only the job's OWN commits count, even after a rebase onto a newer main.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dag = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href
)) as Rec

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

function repo() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-lease-test-'))
  dirs.push(dir)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const commit = (file: string, msg: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${msg}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'init')
  const base = git('rev-parse', 'HEAD')
  return { dir, git, commit, base }
}

const node = { id: 's', lease: ['src/mine/*'], job: { mode: 'implement' } }
const planOf = (dir: string, base: string, extra: Rec = {}) => ({
  repoRoot: dir,
  baseSha: base,
  jobs: [{ branch: 'agents/s' }],
  ...extra,
})

/** Job branches at `base`; another stream lands on main; the job rebases onto the newer main. */
function rebasedScenario(jobFile = 'src/mine/a.ts') {
  const r = repo()
  r.git('checkout', '-q', '-b', 'agents/s')
  r.commit(jobFile, 'job work')
  r.git('checkout', '-q', 'main')
  r.commit('src/other/b.ts', 'other stream lands')
  r.commit('tests/other.test.ts', 'other stream test')
  r.git('checkout', '-q', 'agents/s')
  r.git('rebase', '-q', 'main')
  return r
}

describe('DAG lease audit vs a moved / rebased base', () => {
  it('rebased onto a newer main (not yet merged): audits only the job commits', () => {
    const { dir, base } = rebasedScenario()
    const range = dag.branchLeaseRange({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(range, { files: ['src/mine/a.ts'], range: 'unmerged' })
    assert.deepEqual(dag.auditNodeLease(node, planOf(dir, base)), {
      ok: true,
      outOfLease: [],
      note: null,
    })
  })

  it('rebased then fast-forward merged onto main: the reflog pre-merge head bounds the range', () => {
    const { dir, git, base } = rebasedScenario()
    git('checkout', '-q', 'main')
    git('merge', '-q', '--ff-only', 'agents/s')
    const range = dag.branchLeaseRange({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(range, { files: ['src/mine/a.ts'], range: 'merged' })
    assert.equal(dag.auditNodeLease(node, planOf(dir, base)).ok, true)
  })

  it('merged with a merge commit after main moved again: diffs only the merge parents', () => {
    const { dir, git, commit, base } = rebasedScenario()
    git('checkout', '-q', 'main')
    commit('src/third/c.ts', 'third stream lands')
    git('merge', '-q', '--no-ff', '-m', 'merge s', 'agents/s')
    commit('src/fourth/d.ts', 'fourth stream lands after')
    const range = dag.branchLeaseRange({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(range, { files: ['src/mine/a.ts'], range: 'merged' })
  })

  it('main merged INTO the job branch: upstream commits are not attributed to the job', () => {
    const r = repo()
    r.git('checkout', '-q', '-b', 'agents/s')
    r.commit('src/mine/a.ts', 'job work')
    r.git('checkout', '-q', 'main')
    r.commit('src/other/b.ts', 'other stream lands')
    r.git('checkout', '-q', 'agents/s')
    r.git('merge', '-q', '--no-edit', 'main')
    assert.equal(dag.auditNodeLease(node, planOf(r.dir, r.base)).ok, true)
  })

  it('honors --target-branch: the integration ref, not main, bounds the range', () => {
    const r = repo()
    r.git('checkout', '-q', '-b', 'agents/c9-cutover')
    r.commit('src/other/b.ts', 'sibling stream on cutover')
    r.git('checkout', '-q', '-b', 'agents/s', r.base)
    r.commit('src/mine/a.ts', 'job work')
    r.git('rebase', '-q', 'agents/c9-cutover')
    const plan = planOf(r.dir, r.base, { targetBranch: { ref: 'agents/c9-cutover' } })
    assert.equal(dag.auditNodeLease(node, plan).ok, true)
    assert.equal(
      dag.auditNodeLease(node, planOf(r.dir, r.base)).ok,
      false,
      'vs main it over-attributes',
    )
  })

  it('a real out-of-lease edit by the rebased job still fails closed (unmerged and merged)', () => {
    const { dir, git, commit, base } = rebasedScenario()
    commit('src/server/kernel/k.ts', 'job strays out of lease')
    const audit = dag.auditNodeLease(node, planOf(dir, base))
    assert.equal(audit.ok, false)
    assert.deepEqual(audit.outOfLease, ['src/server/kernel/k.ts'])
    assert.match(
      audit.note,
      /lease-violation \(1 file\(s\) outside lease\): src\/server\/kernel\/k\.ts/,
    )
    git('checkout', '-q', 'main')
    git('merge', '-q', '--ff-only', 'agents/s')
    assert.deepEqual(dag.auditNodeLease(node, planOf(dir, base)).outOfLease, [
      'src/server/kernel/k.ts',
    ])
  })

  it('auto-maintained ledgers pass by default and fail under allowLedgers: false', () => {
    const { dir, commit, base } = rebasedScenario()
    commit('scripts/clone-baseline.json', 'ledger refresh')
    const audit = dag.auditNodeLease(node, planOf(dir, base))
    assert.equal(audit.ok, true)
    assert.deepEqual(audit.ledgers, ['scripts/clone-baseline.json'])
    const strict = dag.auditNodeLease({ ...node, allowLedgers: false }, planOf(dir, base))
    assert.deepEqual(strict.outOfLease, ['scripts/clone-baseline.json'])
  })

  it('parses allowLedgers on job entries and rejects non-booleans', () => {
    const d = mkdtempSync(join(tmpdir(), 'kovo-dag-lease-parse-'))
    dirs.push(d)
    writeFileSync(join(d, 'p.md'), 'x\n')
    const normalizeJob = (j: Rec) => ({ ...j, mode: 'implement' })
    const parse = (list: unknown[]) => dag.parseDagManifest(list, { baseDir: d, normalizeJob })
    const [n] = parse([{ stream: 's', promptFile: 'p.md', lease: ['a/*'], allowLedgers: false }])
    assert.equal(n.allowLedgers, false)
    assert.throws(() => parse([{ stream: 's', promptFile: 'p.md', allowLedgers: 'no' }]), /boolean/)
  })

  it('missing branch fails closed', () => {
    const { dir, base } = repo()
    assert.equal(
      dag.branchTouchedFiles({ repoRoot: dir, baseSha: base, branch: 'agents/nope' }),
      null,
    )
    assert.equal(dag.auditNodeLease(node, planOf(dir, base)).ok, false)
  })
})
