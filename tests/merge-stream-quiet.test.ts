/**
 * merge-stream.sh quiet output (token budget): by default every progress / gate line goes to a log
 * file OUTSIDE the repo and only the final `merge-stream: <STATUS> (...)` line (+ a <= 15-line failure
 * digest) reaches stdout/stderr. `--verbose` / KOVO_MERGE_STREAM_VERBOSE=1 restore full streaming.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')

function tempDir(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext) {
  const repo = tempDir(t, 'kovo-ms-quiet-repo-')
  const stateDir = tempDir(t, 'kovo-ms-quiet-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.com')
  git('config', 'user.name', 'T')
  git('config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  git('checkout', '-q', '-b', 'feat/x')
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '.')
  git('commit', '-q', '-m', 'feat: b')
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}

function run(repo: string, stateDir: string, args: string[], extraEnv: Record<string, string> = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_STATE_DIR: stateDir, ...extraEnv }
  for (const k of ['KOVO_STATE_DIR', 'KOVO_MERGE_LOG_DIR', 'KOVO_MERGE_STREAM_VERBOSE', 'KOVO_GATE_FULL', 'KOVO_MAIN_GUARD_OVERRIDE']) {
    if (!(k in extraEnv)) delete env[k]
  }
  return spawnSync(
    'bash',
    [MERGE_STREAM_SH, ...args, '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--no-warm-slot'],
    { cwd: repo, env, encoding: 'utf8', timeout: 60_000 },
  )
}

const NOISY_GATE = 'for i in $(seq 1 200); do echo "gate progress line $i"; done'

describe('merge-stream.sh quiet output', () => {
  test('PASS: stdout is the single result line with log=<path>; gate output only in the log', (t) => {
    const { repo, stateDir, git } = setup(t)
    const featSha = git('rev-parse', 'feat/x')
    const res = run(repo, stateDir, ['feat/x', '--gate-cmd', NOISY_GATE])
    assert.equal(res.status, 0, res.stderr)
    const lines = res.stdout.trimEnd().split('\n')
    assert.equal(lines.length, 1, res.stdout)
    assert.match(lines[0], /^merge-stream: PASS \(base=main [0-9a-f]{8}\.\.[0-9a-f]{8}, stream=feat\/x, elapsed=\d+s, log=\S+\)$/)
    assert.equal(res.stderr, '', 'no stderr noise on PASS')
    assert.equal(git('rev-parse', 'main'), featSha, 'fast-forwarded')
    const logPath = /log=(\S+)\)$/.exec(lines[0])![1]
    assert.ok(logPath.startsWith(join(stateDir, 'merge-logs')), logPath)
    assert.ok(!logPath.startsWith(repo))
    const log = readFileSync(logPath, 'utf8')
    assert.ok(log.includes('gate progress line 200'))
    assert.ok(log.includes('== merge-stream: running fast gate'))
    assert.equal(log.trimEnd().split('\n').at(-1), lines[0], 'final status line (with elapsed) is teed into the log')
  })

  test('GATE_FAILED: preserves exit code; stderr = result line + first failing test + <= 15 tail lines', (t) => {
    const { repo, stateDir, git } = setup(t)
    const mainSha = git('rev-parse', 'main')
    const gate = `${NOISY_GATE}; echo "not ok 3 - tests/widget.test.ts fails"; echo "FAILED: fast behavioral suites"; exit 7`
    const res = run(repo, stateDir, ['feat/x', '--gate-cmd', gate])
    assert.equal(res.status, 7)
    assert.equal(res.stdout, '')
    const lines = res.stderr.trimEnd().split('\n')
    assert.match(lines[0], /^merge-stream: GATE_FAILED — merged-tree gate exited 7; .* log=\S+\)$/)
    assert.equal(lines[1], '  first-failing-test: tests/widget.test.ts')
    assert.ok(lines.length <= 17, `${lines.length} lines:\n${res.stderr}`)
    assert.ok(lines.some((l) => l.includes('FAILED: fast behavioral suites')))
    assert.ok(!res.stderr.includes('gate progress line 1\n'), 'early gate noise stays in the log')
    assert.equal(git('rev-parse', 'main'), mainSha, 'base untouched')
    const log = readFileSync(/log=(\S+)\)$/.exec(lines[0])![1], 'utf8').trimEnd().split('\n')
    assert.equal(log.at(-1), lines[0], 'failure status line teed into the log after the digest')
    assert.equal(log.filter((l) => l.startsWith('merge-stream: GATE_FAILED')).length, 1, 'digest never echoes the status line')
  })

  test('--json keeps stdout pure JSON (with a log field) and stderr empty on PASS', (t) => {
    const { repo, stateDir } = setup(t)
    const res = run(repo, stateDir, ['feat/x', '--gate-cmd', NOISY_GATE, '--json', '--dry-run'])
    assert.equal(res.status, 0, res.stderr)
    const parsed = JSON.parse(res.stdout) as { status: string; log: string }
    assert.equal(parsed.status, 'PASS_DRY_RUN')
    assert.ok(parsed.log.startsWith(join(stateDir, 'merge-logs')))
    assert.match(readFileSync(parsed.log, 'utf8').trimEnd().split('\n').at(-1)!, /^merge-stream: PASS_DRY_RUN \(base=main .*elapsed=\d+s, log=/)
    assert.equal(res.stderr, '')
  })

  test('--verbose (and KOVO_MERGE_STREAM_VERBOSE=1) restore full streaming and write no log', (t) => {
    const { repo, stateDir } = setup(t)
    const a = run(repo, stateDir, ['feat/x', '--gate-cmd', NOISY_GATE, '--dry-run', '--verbose'])
    assert.equal(a.status, 0, a.stderr)
    assert.ok(a.stdout.includes('gate progress line 200'))
    assert.match(a.stdout, /merge-stream: PASS_DRY_RUN \(base=main [0-9a-f]{8}\.\.[0-9a-f]{8}, stream=feat\/x, elapsed=\d+s\)\n$/)
    const b = run(repo, stateDir, ['feat/x', '--gate-cmd', NOISY_GATE, '--dry-run'], { KOVO_MERGE_STREAM_VERBOSE: '1' })
    assert.ok(b.stdout.includes('gate progress line 200'))
    assert.deepEqual(readdirSync(stateDir).filter((f) => f === 'merge-logs'), [], 'verbose runs never create merge-logs')
  })

  test('--train quiet: summary + status line on stdout, per-branch chatter only in the log', (t) => {
    const { repo, stateDir } = setup(t)
    const res = run(repo, stateDir, ['--train', 'feat/x', '--gate-cmd', NOISY_GATE])
    assert.equal(res.status, 0, res.stderr)
    const lines = res.stdout.trimEnd().split('\n')
    assert.equal(lines.length, 2, res.stdout)
    assert.equal(lines[0], 'TRAIN_MERGED=feat/x TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL=')
    assert.match(lines[1], /^merge-stream: TRAIN_PASS \(base=main .*gate-runs=1, elapsed=\d+s, log=\S+\)$/)
    assert.equal(res.stderr, '')
    const log = readFileSync(/log=(\S+)\)$/.exec(lines[1])![1], 'utf8')
    assert.equal(log.trimEnd().split('\n').at(-1), lines[1], 'train status line teed into the log')
  })
})
