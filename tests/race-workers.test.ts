/**
 * race-workers.mjs: speculative Best-of-N worker racer. Every race runs in a throwaway git repo with
 * deterministic `--worker-cmd` / `--score-cmd` shell mocks (the prompt file IS the mock worker script),
 * so no real dispatch-worker / model is ever spawned.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'race-workers.mjs')

interface Contestant { index: number; status: string; score?: number | null; fp?: number | null; workerExit?: number | null }
interface ParseScoreResult { ok: boolean; score?: number; fp?: number; reason?: string }
interface RaceOpts { name: string; promptFiles: string[]; race: number; scoreCmd: string; workerCmd?: string; keepWinnerBranch: boolean; dryRun: boolean }
interface RaceModule {
  parseArgs(argv: string[], deps?: { exists?: (p: string) => boolean; cwd?: string }): RaceOpts
  parseScore(stdout: string): ParseScoreResult
  pickWinner<T extends Contestant & { workerMs?: number | null }>(c: T[]): T | null
  RaceUsageError: new (m: string) => Error
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as RaceModule

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** Env without git location overrides (gate runs may export GIT_DIR) so every git call hits the fixture. */
function cleanEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env }
  for (const k of Object.keys(env)) if (k.startsWith('GIT_')) delete env[k]
  return { ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
}

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: cleanEnv() })
  assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}`)
  return r.stdout.trim()
}

function branchExists(repo: string, branch: string): boolean {
  return spawnSync('git', ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`], { cwd: repo, env: cleanEnv() }).status === 0
}

interface Fixture { repo: string; wtRoot: string; logDir: string; prompts: string }

function fixture(): Fixture {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-race-workers-')))
  roots.push(root)
  const repo = join(root, 'repo')
  spawnSync('mkdir', ['-p', repo, join(root, 'prompts')])
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['config', 'user.name', 'Race Test'])
  git(repo, ['config', 'user.email', 'race-test@example.invalid'])
  git(repo, ['config', 'commit.gpgsign', 'false'])
  writeFileSync(join(repo, 'README.md'), 'race fixture\n')
  git(repo, ['add', 'README.md'])
  git(repo, ['commit', '-qm', 'init'])
  return { repo, wtRoot: join(root, 'wt'), logDir: join(root, 'logs'), prompts: join(root, 'prompts') }
}

/** A prompt file whose body is the mock worker (run via `--worker-cmd 'sh "$RACE_PROMPT_FILE"'`). */
function prompt(fx: Fixture, name: string, body: string): string {
  const p = join(fx.prompts, `${name}.sh`)
  writeFileSync(p, `set -e\n${body}\n`)
  return p
}

const commitResult = (content: string, extra = '') =>
  `printf '%s\\n' '${content}' > result.txt\n${extra}\ngit add -A\ngit commit -qm "contestant $RACE_INDEX"`

const WORKER_CMD = 'sh "$RACE_PROMPT_FILE"'
const SCORE_CMD = 'echo "scoring $RACE_BRANCH" && test ! -f fail-score && cat result.txt'

function race(fx: Fixture, name: string, promptFiles: string[], extra: string[] = []) {
  const args = [SCRIPT, '--name', name, ...promptFiles.flatMap((p) => ['--prompt-file', p]),
    '--worker-cmd', WORKER_CMD, '--score-cmd', SCORE_CMD,
    '--repo', fx.repo, '--worktree-root', fx.wtRoot, '--log-dir', fx.logDir, ...extra]
  const r = spawnSync(process.execPath, args, { cwd: fx.repo, encoding: 'utf8', env: cleanEnv(), timeout: 60_000 })
  const line = r.stdout.split('\n').find((l) => l.startsWith('RACE_WINNER ') || l.startsWith('RACE_PLAN '))
  const board = line ? JSON.parse(line.slice(line.indexOf(' ') + 1)) : null
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, board }
}

const wt = (fx: Fixture, name: string, i: number) => join(fx.wtRoot, `wt-race-${name}-${i}`)
const br = (name: string, i: number) => `agents/race-${name}-${i}`

describe('race-workers: end-to-end races (mock worker + score commands)', () => {
  it('3-way race keeps the highest-scoring 0-FP winner, disqualifies fp>0 and failing workers, cleans up losers', () => {
    const fx = fixture()
    const baseSha = git(fx.repo, ['rev-parse', 'HEAD'])
    const p1 = prompt(fx, 'winner', commitResult('SCORE=5'))
    const p2 = prompt(fx, 'high-fp', commitResult('{"score":99,"fp":1}'))
    const p3 = prompt(fx, 'crash', 'echo partial > partial.txt\nexit 3')
    const r = race(fx, 'tri', [p1, p2, p3], ['--race', '3'])

    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.board, 'RACE_WINNER line present')
    assert.equal(r.stdout.trim().split('\n').at(-1)?.startsWith('RACE_WINNER '), true)
    assert.equal(r.board.baseSha, baseSha)
    assert.equal(r.board.race, 3)
    assert.deepEqual(r.board.winner && { index: r.board.winner.index, branch: r.board.winner.branch, score: r.board.winner.score, fp: r.board.winner.fp },
      { index: 1, branch: br('tri', 1), score: 5, fp: 0 })
    assert.equal(r.board.winner.worktree, wt(fx, 'tri', 1))

    const byIndex = new Map<number, { status: string; reason: string | null; score: number | null; fp: number | null; workerExit: number | null; worktreeKept: boolean; branchKept: boolean }>(
      r.board.contestants.map((c: { index: number }) => [c.index, c]))
    assert.equal(byIndex.get(1)?.status, 'winner')
    assert.equal(byIndex.get(2)?.status, 'disqualified')
    assert.equal(byIndex.get(2)?.reason, 'fp-1')
    assert.equal(byIndex.get(2)?.score, 99)
    assert.equal(byIndex.get(3)?.status, 'disqualified')
    assert.equal(byIndex.get(3)?.reason, 'worker-exit-3')
    assert.equal(byIndex.get(3)?.workerExit, 3)

    // Winner preserved: worktree + branch carrying its commit on top of the base.
    assert.ok(existsSync(wt(fx, 'tri', 1)))
    assert.ok(branchExists(fx.repo, br('tri', 1)))
    assert.equal(git(fx.repo, ['rev-parse', `${br('tri', 1)}~1`]), baseSha)
    assert.equal(git(fx.repo, ['show', `${br('tri', 1)}:result.txt`]), 'SCORE=5')
    // Losers removed: no worktree dir, no branch, not registered with git.
    for (const i of [2, 3]) {
      assert.equal(existsSync(wt(fx, 'tri', i)), false, `worktree ${i} removed`)
      assert.equal(branchExists(fx.repo, br('tri', i)), false, `branch ${i} deleted`)
      assert.equal(byIndex.get(i)?.worktreeKept, false)
      assert.equal(byIndex.get(i)?.branchKept, false)
    }
    const listed = git(fx.repo, ['worktree', 'list', '--porcelain']).split('\n').filter((l) => l.startsWith('worktree '))
    assert.deepEqual(listed.map((l) => l.slice('worktree '.length)).sort(), [fx.repo, wt(fx, 'tri', 1)].sort())
    // The base checkout is untouched.
    assert.equal(git(fx.repo, ['rev-parse', 'HEAD']), baseSha)
    assert.equal(git(fx.repo, ['status', '--porcelain']), '')
    // Logs live outside the repo; score output went to the log, not to stdout.
    assert.ok(readFileSync(join(fx.logDir, 'contestant-1.score.log'), 'utf8').includes(`scoring ${br('tri', 1)}`))
    assert.equal(r.stdout.includes('scoring '), false)
  })

  it('picks the highest score among several 0-FP finishers and disqualifies score failures, no-commit and dirty trees', () => {
    const fx = fixture()
    const prompts = [
      prompt(fx, 'low', commitResult('SCORE=3')),
      prompt(fx, 'best', commitResult('{"score":7,"fp":0}')),
      prompt(fx, 'score-fails', commitResult('SCORE=100', 'touch fail-score')),
      prompt(fx, 'no-commit', 'true'),
      prompt(fx, 'dirty', `${commitResult('SCORE=50')}\necho stray > stray.txt`),
    ]
    const r = race(fx, 'five', prompts, ['--keep-winner-branch'])

    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.board.race, 5, 'default race size = number of prompt files')
    assert.equal(r.board.winner.index, 2)
    assert.equal(r.board.winner.score, 7)
    const reasons = Object.fromEntries(r.board.contestants.map((c: { index: number; status: string; reason: string | null }) => [c.index, `${c.status}:${c.reason}`]))
    assert.deepEqual(reasons, {
      1: 'lost:score 3 < 7',
      2: 'winner:null',
      3: 'disqualified:score-exit-1',
      4: 'disqualified:no-new-commit',
      5: 'disqualified:dirty-worktree',
    })
    // --keep-winner-branch: winner branch kept, its worktree released.
    assert.ok(branchExists(fx.repo, br('five', 2)))
    assert.equal(existsSync(wt(fx, 'five', 2)), false)
    assert.equal(r.board.winner.worktree, null)
    assert.equal(git(fx.repo, ['show', `${br('five', 2)}:result.txt`]), '{"score":7,"fp":0}')
    for (const i of [1, 3, 4, 5]) {
      assert.equal(existsSync(wt(fx, 'five', i)), false)
      assert.equal(branchExists(fx.repo, br('five', i)), false)
    }
    assert.equal(git(fx.repo, ['worktree', 'list', '--porcelain']).split('\n').filter((l) => l.startsWith('worktree ')).length, 1)
  })

  it('exits 1 with winner=null and removes every contestant when nobody qualifies (incl. a timed-out worker)', () => {
    const fx = fixture()
    const r = race(fx, 'none', [
      prompt(fx, 'slow', 'sleep 30'),
      prompt(fx, 'fp', commitResult('SCORE=9 FP=2')),
      prompt(fx, 'garbage', commitResult('not a score')),
    ], ['--worker-timeout-sec', '1'])

    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.board.winner, null)
    const reasons = r.board.contestants.map((c: { reason: string }) => c.reason)
    assert.deepEqual(reasons, ['worker-timeout', 'fp-2', 'score-unparseable'])
    for (const i of [1, 2, 3]) {
      assert.equal(existsSync(wt(fx, 'none', i)), false)
      assert.equal(branchExists(fx.repo, br('none', i)), false)
    }
  })

  it('--dry-run prints the plan (default dispatch-worker invocation) and creates nothing', () => {
    const fx = fixture()
    const p = prompt(fx, 'task', 'true')
    const args = [SCRIPT, '--name', 'plan', '--prompt-file', p, '--score-cmd', 'echo SCORE=1', '--dry-run',
      '--repo', fx.repo, '--worktree-root', fx.wtRoot, '--log-dir', fx.logDir]
    const r = spawnSync(process.execPath, args, { cwd: fx.repo, encoding: 'utf8', env: cleanEnv() })
    assert.equal(r.status, 0, r.stderr)
    const line = r.stdout.trim().split('\n').at(-1) ?? ''
    assert.ok(line.startsWith('RACE_PLAN '))
    const plan = JSON.parse(line.slice('RACE_PLAN '.length))
    assert.equal(plan.race, 3)
    assert.equal(plan.baseSha, git(fx.repo, ['rev-parse', 'HEAD']))
    assert.deepEqual(plan.contestants.map((c: { branch: string }) => c.branch), [1, 2, 3].map((i) => br('plan', i)))
    assert.deepEqual(plan.contestants.map((c: { worktree: string }) => c.worktree), [1, 2, 3].map((i) => wt(fx, 'plan', i)))
    const worker = plan.contestants[0].worker
    assert.equal(worker.command, process.execPath)
    assert.deepEqual(worker.args, [join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs'), '--tier', 'standard', '--auto-fallback', 'opencode',
      '--worktree', wt(fx, 'plan', 1), '--prompt-file', p])
    assert.equal(existsSync(fx.wtRoot), false)
    assert.equal(existsSync(fx.logDir), false)
    assert.equal(branchExists(fx.repo, br('plan', 1)), false)
  })

  it('refuses to start (and creates nothing) when a target branch already exists', () => {
    const fx = fixture()
    git(fx.repo, ['branch', br('clash', 2)])
    const r = race(fx, 'clash', [prompt(fx, 'a', commitResult('SCORE=1'))], ['--race', '2'])
    assert.equal(r.status, 1)
    assert.ok(r.stderr.includes(`branch exists: ${br('clash', 2)}`))
    assert.equal(existsSync(wt(fx, 'clash', 1)), false)
    assert.equal(branchExists(fx.repo, br('clash', 1)), false)
    assert.ok(branchExists(fx.repo, br('clash', 2)), 'pre-existing branch untouched')
  })
})

describe('race-workers: pure helpers', () => {
  it('parseScore reads only the last non-empty line (SCORE= / JSON) and fails closed otherwise', () => {
    assert.deepEqual(mod.parseScore('noise\nSCORE=12.5\n\n'), { ok: true, score: 12.5, fp: 0 })
    assert.deepEqual(mod.parseScore('SCORE=4 FP=1'), { ok: true, score: 4, fp: 1 })
    assert.deepEqual(mod.parseScore('log\n{"score":7,"fp":0,"extra":"x"}'), { ok: true, score: 7, fp: 0 })
    assert.deepEqual(mod.parseScore('{"score":3}'), { ok: true, score: 3, fp: 0 })
    assert.deepEqual(mod.parseScore('SCORE=9\ntrailing chatter'), { ok: false, reason: 'score-unparseable' })
    assert.deepEqual(mod.parseScore(''), { ok: false, reason: 'score-empty-output' })
    assert.deepEqual(mod.parseScore('{"score":"7"}'), { ok: false, reason: 'score-unparseable' })
    assert.deepEqual(mod.parseScore('{"score":7,"fp":"0"}'), { ok: false, reason: 'fp-unparseable' })
    assert.deepEqual(mod.parseScore('{"score":7,"fp":-1}'), { ok: false, reason: 'fp-unparseable' })
    assert.deepEqual(mod.parseScore('{broken'), { ok: false, reason: 'score-unparseable' })
    assert.deepEqual(mod.parseScore('SCORE=NaN'), { ok: false, reason: 'score-unparseable' })
  })

  it('pickWinner: highest 0-FP score, ties -> faster worker -> lower index; never an fp>0 or unscored entry', () => {
    const base = { workerExit: 0 }
    const c = [
      { ...base, index: 1, status: 'scored', score: 10, fp: 0, workerMs: 900 },
      { ...base, index: 2, status: 'scored', score: 10, fp: 0, workerMs: 300 },
      { ...base, index: 3, status: 'disqualified', score: 50, fp: 2, workerMs: 100 },
      { ...base, index: 4, status: 'scored', score: 10, fp: 0, workerMs: 300 },
    ]
    assert.equal(mod.pickWinner(c)?.index, 2)
    assert.equal(mod.pickWinner([c[2]]), null)
    assert.equal(mod.pickWinner([]), null)
  })

  it('parseArgs validates slug, prompt files, race bounds and required score command', () => {
    const exists = () => true
    const ok = mod.parseArgs(['--name', 'x1', '--prompt-file', 'a', '--prompt-file', 'b', '--score-cmd', 'true'], { exists, cwd: '/w' })
    assert.equal(ok.race, 2)
    assert.deepEqual(ok.promptFiles, ['/w/a', '/w/b'])
    assert.equal(mod.parseArgs(['--name=x1', '--prompt-file=a', '--score-cmd=true', '--race=4'], { exists, cwd: '/w' }).race, 4)
    const bad: string[][] = [
      ['--prompt-file', 'a', '--score-cmd', 'true'],
      ['--name', 'Bad_Slug', '--prompt-file', 'a', '--score-cmd', 'true'],
      ['--name', 'x', '--score-cmd', 'true'],
      ['--name', 'x', '--prompt-file', 'a'],
      ['--name', 'x', '--prompt-file', 'a', '--score-cmd', 'true', '--race', '1'],
      ['--name', 'x', '--prompt-file', 'a', '--score-cmd', 'true', '--race', '9'],
      ['--name', 'x', '--prompt-file', 'a', '--prompt-file', 'b', '--prompt-file', 'c', '--score-cmd', 'true', '--race', '2'],
      ['--name', 'x', '--prompt-file', 'a', '--score-cmd', 'true', '--bogus'],
    ]
    for (const argv of bad) assert.throws(() => mod.parseArgs(argv, { exists, cwd: '/w' }), mod.RaceUsageError, argv.join(' '))
    assert.throws(() => mod.parseArgs(['--name', 'x', '--prompt-file', 'missing', '--score-cmd', 'true'], { exists: () => false }), /not found/)
  })

  it('CLI usage errors exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--name', 'x'], { encoding: 'utf8', env: cleanEnv() })
    assert.equal(r.status, 2)
    assert.ok(r.stderr.includes('Usage:'))
  })
})
