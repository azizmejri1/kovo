/**
 * scripts/merge-stream.sh --clear-red-lock waiver identity (BH20-02 parity with merge-batch.mjs
 * isWaivedRedLock): the flag waives ONLY the exact main-red.lock (inode + content) observed at
 * preflight. A lock created, rewritten, or replaced while the gate runs must block the landing
 * (BLOCKED_RED_MAIN), leave the base ref untouched, and survive on disk.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts', 'merge-stream.sh')
const ORIGINAL_LOCK = 'locked_at=preflight\nreason=ci failure on main\n'
const NEW_LOCK = 'locked_at=mid-gate\nreason=fresh ci failure\n'

function setup(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ms-redlock-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  execFileSync('mkdir', ['-p', repo, stateDir])
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      [
        '-C',
        repo,
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@t',
        '-c',
        'commit.gpgsign=false',
        ...args,
      ],
      {
        encoding: 'utf8',
      },
    ).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'base\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const baseSha = git('rev-parse', 'main')
  git('checkout', '-qb', 'feat/x')
  writeFileSync(join(repo, 'b.txt'), 'feature\n')
  git('add', '.')
  git('commit', '-qm', 'feature')
  const featSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const lockPath = join(stateDir, 'main-red.lock')
  const run = (gateCmd: string) => {
    const r = spawnSync(
      'bash',
      [
        MERGE_STREAM_SH,
        'feat/x',
        '--base',
        'main',
        '--clear-red-lock',
        '--gate-cmd',
        gateCmd,
        '--json',
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_MERGE_SKIP_CI_CHECK: '1',
          KOVO_MERGE_SKIP_KERNEL_REVIEW: '1',
          KOVO_MERGE_LOCK_DIR: 'off',
          KOVO_NO_REMOTE_SYNC: '1',
          KOVO_MERGE_WARM_SLOTS: '0',
          KOVO_DEFER_RED_LOCK_CLEAR: '',
        },
      },
    )
    const line = r.stdout.trim().split('\n').pop() || '{}'
    return {
      status: r.status,
      json: JSON.parse(line) as { ok: boolean; status: string; redLockCleared?: boolean },
      stderr: r.stderr,
    }
  }
  return { git, baseSha, featSha, lockPath, run }
}

const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

test('--clear-red-lock: a lock replaced mid-gate (new inode + content) blocks landing and survives', t => {
  const { git, baseSha, lockPath, run } = setup(t)
  writeFileSync(lockPath, ORIGINAL_LOCK)
  const r = run(`rm -f ${q(lockPath)} && printf %s ${q(NEW_LOCK)} > ${q(lockPath)}`)
  assert.notEqual(r.status, 0, r.stderr)
  assert.equal(r.json.status, 'BLOCKED_RED_MAIN')
  assert.equal(git('rev-parse', 'main'), baseSha, 'main must not advance onto a freshly-red base')
  assert.equal(readFileSync(lockPath, 'utf8'), NEW_LOCK, 'the new lock must never be removed')
})

test('--clear-red-lock: a lock rewritten in place mid-gate (same inode, new content) blocks and survives', t => {
  const { git, baseSha, lockPath, run } = setup(t)
  writeFileSync(lockPath, ORIGINAL_LOCK)
  const r = run(`printf %s ${q(NEW_LOCK)} > ${q(lockPath)}`)
  assert.equal(r.json.status, 'BLOCKED_RED_MAIN', r.stderr)
  assert.equal(git('rev-parse', 'main'), baseSha)
  assert.equal(readFileSync(lockPath, 'utf8'), NEW_LOCK)
})

test('--clear-red-lock: a lock created mid-gate when none existed at preflight blocks and survives', t => {
  const { git, baseSha, lockPath, run } = setup(t)
  const r = run(`printf %s ${q(NEW_LOCK)} > ${q(lockPath)}`)
  assert.equal(r.json.status, 'BLOCKED_RED_MAIN', r.stderr)
  assert.equal(git('rev-parse', 'main'), baseSha)
  assert.equal(readFileSync(lockPath, 'utf8'), NEW_LOCK)
})

test('--clear-red-lock: the untouched preflight lock is waived and cleared only on PASS', t => {
  const { git, featSha, lockPath, run } = setup(t)
  writeFileSync(lockPath, ORIGINAL_LOCK)
  const r = run('true')
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.json.status, 'PASS')
  assert.equal(r.json.redLockCleared, true)
  assert.equal(git('rev-parse', 'main'), featSha)
  assert.equal(existsSync(lockPath), false)
})
