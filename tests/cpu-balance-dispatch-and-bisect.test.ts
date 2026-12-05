/**
 * CPU balance: clean agents/<stream> resumes go remote (dirty worktrees stay local), auto-repair
 * re-dispatches on the freest pool node, and merge-batch bisects on worker-1 + worker-2 (hermetic, <2s).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const mb = await load('scripts/merge-batch.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-cpu-balance-'))
  roots.push(d)
  return d
}
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

const SHA = 'b'.repeat(40)
const WT = '/wt/s'
function ctx({ checkedOut = true, dirty = false, exists = true } = {}) {
  return {
    repoRoot: '/repo',
    worktreesDir: '/wts',
    headSha: 'a'.repeat(40),
    selfInHead: true,
    mergeLockDir: '/repo/.git/lock',
    worktreeByBranch: new Map(checkedOut ? [['agents/s', WT]] : []),
    branchExists: () => exists,
    branchTip: () => (exists ? SHA : null),
    worktreeDirty: () => dirty,
  }
}
const job = { stream: 's', mode: 'implement', model: 'opus', promptFile: '/p.md' }

describe('localPinReason / buildJobPlan: clean resumes are remote-eligible', () => {
  it('clean existing branch + clean worktree -> null pin, remote resume from the branch tip', () => {
    assert.equal(cli.localPinReason(job, ctx()), null)
    assert.equal(cli.localPinReason(job, ctx({ checkedOut: false })), null)
    const plan = cli.buildJobPlan(job, ctx(), { prompt: 'brief' })
    assert.deepEqual(plan.placement.candidates, ['local', 'remote'])
    assert.equal(plan.placement.remoteEligible, true)
    assert.equal(plan.placement.branchTipSha, SHA)
    assert.equal(plan.runBatchJob.remoteBaseRef, SHA)
    assert.equal(plan.runBatchJob.remoteBranch, 'agents/s')
    assert.deepEqual(plan.resume, {
      branch: 'agents/s',
      branchTipSha: SHA,
      worktree: WT,
      detachDuringRemote: true,
    })
    assert.doesNotMatch(plan.runBatchJob.cmd, /--resume-tip/)
    assert.match(plan.runBatchJob.cmd, new RegExp(`KOVO_RESUME_TIP=${SHA}`))
  })

  it('remote resume never passes --resume-tip to an older branch worker-exec; local still gets the tip', () => {
    const { cmd } = cli.buildJobPlan(job, ctx(), { prompt: 'brief' }).runBatchJob
    // Stub `node` records argv + KOVO_RESUME_TIP, like a pre-179bac2c worker-exec that rejects unknown flags.
    const bin = tmp()
    writeFileSync(
      join(bin, 'node'),
      '#!/bin/sh\nfor a in "$@"; do [ "$a" = --resume-tip ] && { echo "unknown option --resume-tip"; exit 2; }; done\n' +
        'echo "tip=${KOVO_RESUME_TIP:-}"\n',
      { mode: 0o755 },
    )
    const run = (remote: string) =>
      execFileSync('bash', ['-c', cmd], {
        encoding: 'utf8',
        env: {
          HOME: bin,
          PATH: `${bin}:/usr/bin:/bin`,
          KOVO_POOL_REMOTE: remote,
          KOVO_DISPATCH_CLAUDE_BIN: 'x',
        },
      }).trim()
    assert.equal(run('1'), 'tip=')
    assert.equal(run('0'), `tip=${SHA}`)
    assert.throws(
      () =>
        cli.buildJobCommand({
          stream: 's',
          mode: 'implement',
          model: 'opus',
          baseSha: SHA,
          localWorktree: WT,
          promptB64: 'eA==',
          resumeTip: 'x;rm',
        }),
      /commit sha/,
    )
  })

  it('dirty worktree, --pool local, unresolvable tip, or a ctx without probes -> concrete local pin', () => {
    assert.match(cli.localPinReason(job, ctx({ dirty: true })), /uncommitted changes/)
    assert.match(cli.localPinReason(job, ctx(), { pool: 'local' }), /--pool local/)
    const noProbe = { ...ctx(), branchTip: undefined, worktreeDirty: undefined }
    assert.match(cli.localPinReason(job, noProbe), /tip cannot be resolved/)
    const plan = cli.buildJobPlan(job, ctx({ dirty: true }), { prompt: 'brief' })
    assert.deepEqual(plan.placement.candidates, ['local'])
    assert.equal(plan.remote, null)
    assert.equal(plan.resume, null)
    assert.equal(plan.runBatchJob.remoteBaseRef, 'a'.repeat(40))
    assert.throws(
      () => cli.buildJobPlan(job, ctx({ dirty: true }), { prompt: 'b', pool: 'remote' }),
      /--pool remote impossible/,
    )
    // a brand-new stream is not a resume
    assert.equal(
      cli.buildJobPlan(job, ctx({ checkedOut: false, exists: false }), { prompt: 'b' }).resume,
      null,
    )
  })

  it('detach -> re-attach a clean worktree onto the pulled-back tip; refuses to clobber dirty edits', () => {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(repo)
    sh(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), '1\n')
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', 'init')
    const wt = join(root, 'wt')
    sh(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt)
    assert.equal(cli.worktreeIsDirty(wt), false)
    assert.deepEqual(cli.detachResumeWorktree({ worktree: wt }), { ok: true })
    // the remote pull-back can now update the (no longer checked-out) branch ref
    writeFileSync(join(repo, 'a.txt'), '2\n')
    sh(repo, 'commit', '-q', '-am', 'main moves')
    sh(repo, 'update-ref', 'refs/heads/agents/s', 'main')
    assert.deepEqual(cli.reattachResumeWorktree({ worktree: wt, branch: 'agents/s' }), {
      ok: true,
      action: 'reattached',
    })
    assert.equal(sh(wt, 'rev-parse', 'HEAD'), sh(repo, 'rev-parse', 'main'))
    assert.equal(
      cli.reattachResumeWorktree({ worktree: wt, branch: 'agents/s' }).action,
      'attached',
    )
    // dirty while remote runs -> refused, edits intact
    sh(wt, 'checkout', '-q', '--detach')
    writeFileSync(join(wt, 'a.txt'), 'local edit\n')
    const said: string[] = []
    const r = cli.syncResumeWorktree(
      's',
      { branch: 'agents/s', worktree: wt },
      { say: (l: string) => said.push(l) },
    )
    assert.equal(r.ok, false)
    assert.match(said[0], /RESUME_SYNC_REFUSED job=s/)
    assert.equal(execFileSync('cat', [join(wt, 'a.txt')], { encoding: 'utf8' }), 'local edit\n')
    assert.equal(cli.detachResumeWorktree({ worktree: wt }).ok, false)
  })

  it('prepareResume pins a job local when its worktree turned dirty after planning', () => {
    const plan = cli.buildJobPlan(job, ctx(), { prompt: 'brief' })
    const said: string[] = []
    const dirtyGit = (_cwd: string, args: string[]) =>
      args[0] === 'status' ? { code: 0, stdout: ' M a.txt' } : assert.fail('no checkout')
    cli.prepareResume(plan, { git: dirtyGit, say: (l: string) => said.push(l) })
    assert.match(said[0], /RESUME_PINNED_LOCAL job=s/)
    assert.equal(plan.resume, null)
    assert.equal(plan.runBatchJob.remoteBundle, false)
    assert.equal(plan.runBatchJob.remoteBranch, undefined)
    assert.deepEqual(plan.placement.candidates, ['local'])
  })
})

describe('repairMergeFailedRow: auto-repair placement', () => {
  const row = {
    stream: 's',
    branch: 'agents/s',
    model: 'opus',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      line: 'merge-stream: FAIL oxfmt',
      summary: 'check-oxfmt-changed: 1 file needs formatting',
    },
  }
  async function poolFor(rebase: object, { env = {}, pool = 'auto' } = {}) {
    const dir = tmp()
    const plan = {
      repoRoot: dir,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      pool,
      jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
    }
    const pools: string[] = []
    await dag.repairMergeFailedRow(row, {
      plan,
      attempts: 1,
      env,
      say: () => {},
      git: () => assert.fail('stubbed'),
      rebaseStream: () => rebase,
      mergeDeps: {},
      dispatchRepair: async (o: { pool: string }) => (
        pools.push(o.pool),
        { rows: [{ exit: 0, detail: null }] }
      ),
    })
    return pools
  }

  it("plans pool 'auto' after a clean rebase (or an aborted conflict), never a hardcoded 'local'", async () => {
    assert.equal(results.classifyMergeFailure(row.merge.summary).repairable, true)
    assert.deepEqual(await poolFor({ ok: true, conflict: false, note: 'rebased' }), ['auto'])
    assert.deepEqual(await poolFor({ ok: false, conflict: true, note: 'conflicts' }), ['auto'])
  })

  it("falls back to 'local' under KOVO_POOL_OFF=1, --pool local, or a dirty/failed rebase", async () => {
    assert.deepEqual(await poolFor({ ok: true }, { env: { KOVO_POOL_OFF: '1' } }), ['local'])
    assert.deepEqual(await poolFor({ ok: true }, { pool: 'local' }), ['local'])
    assert.deepEqual(await poolFor({ ok: false, conflict: false, note: 'dirty worktree?' }), [
      'local',
    ])
    assert.equal(dag.repairPoolFor({ rebase: null, pool: 'auto' }), 'local')
  })
})

describe('merge-batch bisect placement', () => {
  const GB = 1024 * 1024
  const node = (name: string, extra: object = {}) => ({
    name,
    host: name,
    online: true,
    nproc: 32,
    load1: 0,
    memTotalKb: 64 * GB,
    memAvailKb: 60 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    ...extra,
  })
  const local = node('local', { local: true, interactive: true })

  it('picks kovo-worker-1 + kovo-worker-2 over local when both remotes have headroom', () => {
    assert.deepEqual(
      mb.pickBisectNodes({ nodes: [local, node('kovo-worker-1'), node('kovo-worker-2')] }),
      ['kovo-worker-1', 'kovo-worker-2'],
    )
    // ranked by headroom: a busier worker-1 goes second
    const busy = node('kovo-worker-1', { load1: 10 })
    assert.deepEqual(mb.pickBisectNodes([local, busy, node('kovo-worker-2')]), [
      'kovo-worker-2',
      'kovo-worker-1',
    ])
  })

  it('falls back to [kovo-worker-1, local] with one remote online, null (gate placement) with none', () => {
    assert.deepEqual(
      mb.pickBisectNodes([local, node('kovo-worker-1'), node('kovo-worker-2', { online: false })]),
      ['kovo-worker-1', 'local'],
    )
    assert.equal(mb.pickBisectNodes([local, node('kovo-worker-1', { online: false })]), null)
  })

  it('resolves picked node names to SSH host aliases (local stays local, unknown passes through)', () => {
    const nodes = [local, node('kovo-worker-1', { host: 'w1.internal' }), node('kovo-worker-2')]
    assert.deepEqual(mb.resolveBisectHosts(['kovo-worker-1', 'local'], nodes), [
      'w1.internal',
      'local',
    ])
    assert.deepEqual(mb.resolveBisectHosts(['kovo-worker-2', 'kovo-worker-9'], nodes), [
      'kovo-worker-2',
      'kovo-worker-9',
    ])
    assert.equal(mb.resolveBisectHosts(null, nodes), null)
    // end to end over probe-shaped state: no eligible remote stays null (gate placement applies)
    assert.deepEqual(mb.resolveBisectHosts(mb.pickBisectNodes({ nodes }), nodes), [
      'w1.internal',
      'kovo-worker-2',
    ])
    assert.equal(mb.resolveBisectHosts(mb.pickBisectNodes({ nodes: [local] }), [local]), null)
  })

  it('defaultBisectHosts takes no injection seams (one production placement path)', () => {
    assert.equal(mb.defaultBisectHosts.length, 0)
  })

  it('runMergeBatch hands the picked hosts to the two bisect halves', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(repo)
    sh(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'base.txt'), 'x\n')
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', 'init')
    for (const b of ['b1', 'b2']) {
      sh(repo, 'checkout', '-q', '-b', b, 'main')
      writeFileSync(join(repo, `${b}.txt`), `${b}\n`)
      sh(repo, 'add', '-A')
      sh(repo, 'commit', '-q', '-m', b)
    }
    sh(repo, 'checkout', '-q', 'main')
    const calls: Array<{ hint: string; host?: string }> = []
    const gate = async ({ hint, host }: { hint: string; host?: string }) => (
      calls.push({ hint, host }),
      { ok: hint !== 'any', host: host ?? hint }
    )
    await mb.runMergeBatch(
      {
        repo,
        branches: ['b1', 'b2'],
        dryRun: true,
        opusReview: false,
        stateDir: join(root, 'state'),
      },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        pickBisectHosts: async () => ['kovo-worker-1', 'kovo-worker-2'],
      },
    )
    assert.deepEqual(
      calls
        .filter(c => c.hint !== 'any')
        .map(c => c.host)
        .sort(),
      ['kovo-worker-1', 'kovo-worker-2'],
    )
  })
})
