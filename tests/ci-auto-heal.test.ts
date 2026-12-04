/**
 * ci-auto-heal.mjs: zero-ping verify.yml watcher + bounded Opus self-healer, and merge-stream.sh's
 * stale-SHA CI guard. Hermetic: every gh / git / dispatch / merge call goes through an injected
 * fake `exec`; state, lock, and prompt files live in per-test temp dirs. No network, no SSH.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href)) as Record<string, any> & {
  main: Fn
  classifyRuns: Fn
  buildDossier: Fn
  parseArgs: Fn
}

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const KERNEL_FILE = 'src/server/composite-receipt.ts'
const HEAD = 'c'.repeat(40)
const OLD = 'b'.repeat(40)
const GREEN_SHA = 'a'.repeat(40)

interface Call { cmd: string; args: string[] }
interface Reply { code?: number; stdout?: string }
type Responder = (cmd: string, args: string[]) => Reply | undefined

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-auto-heal-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ version: 1, files: [KERNEL_FILE], entries: [] }))
  const env = { KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'), KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'), KOVO_GH_BIN: 'gh' }
  const lockFile = join(dir, 'state', 'main-red.lock')
  const stateFile = join(dir, 'state', 'ci-heal-state.json')
  return { dir, root, env, lockFile, stateFile }
}

function fakeExec(runs: unknown[], respond: Responder = () => undefined) {
  const calls: Call[] = []
  const exec = (cmd: string, args: string[]) => {
    calls.push({ cmd, args })
    const custom = respond(cmd, args)
    if (custom) return { code: custom.code ?? 0, stdout: custom.stdout ?? '', stderr: '' }
    if (cmd === 'gh' && args[0] === 'run' && args[1] === 'list') return { code: 0, stdout: JSON.stringify(runs), stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }
  return { exec, calls }
}

function run(sb: ReturnType<typeof sandbox>, argv: string[], exec: Fn) {
  const out: string[] = []
  const code = mod.main([...argv, '--root', sb.root], { exec, env: sb.env, now: () => '2026-12-04T00:00:00Z', stdout: (s: string) => out.push(s) })
  const text = out.join('')
  return { code, text, json: text.trim() ? JSON.parse(text.trim().split('\n').pop()!) : null }
}

const failedRun = (id = 900, sha = HEAD) => ({ databaseId: id, headSha: sha, status: 'completed', conclusion: 'failure', createdAt: '2026-12-04T10:00:00Z', url: `https://example.invalid/runs/${id}` })
const greenRun = { databaseId: 800, headSha: GREEN_SHA, status: 'completed', conclusion: 'success', createdAt: '2026-12-04T09:00:00Z', url: '' }

const realJobs = { jobs: [{ name: 'fast-tests (1)', conclusion: 'failure', steps: [{ name: 'Set up job', conclusion: 'success' }, { name: 'Run fast hermetic unit suites', conclusion: 'failure' }] }] }
const realLog = [
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z Failing test files (unlisted failures):',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z   FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z     - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z       AssertionError: expected 1 to equal 2',
].join('\n')
const transientJobs = { jobs: [{ name: 'static', conclusion: 'failure', steps: [{ name: 'Set up job', conclusion: 'failure' }] }] }
const transientLog = 'static\tSet up job\t2026-12-04T10:00:01.000Z ##[error]The runner has received a shutdown signal.'

function ghFailure(jobs: unknown, log: string, extra: Responder = () => undefined): Responder {
  return (cmd, args) => {
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json')) return { stdout: JSON.stringify(jobs) }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed')) return { stdout: log }
    if (cmd === 'git' && args.includes('log')) return { stdout: `${HEAD}\tfeat: widget tweak\n` }
    return extra(cmd, args)
  }
}

const isMutating = (c: Call) =>
  (c.cmd === 'git' && ['push', 'revert', 'reset'].some(v => c.args.includes(v))) ||
  (c.cmd === 'bash' && c.args[0] === 'scripts/merge-stream.sh') ||
  (c.cmd === 'node' && c.args[0] === 'scripts/kovo-dispatch.mjs') ||
  (c.cmd === 'gh' && c.args[1] === 'rerun')

describe('ci-auto-heal classification', () => {
  it('GREEN: clears a stale main-red.lock whose SHA is an ancestor of the green SHA, silently', () => {
    const sb = sandbox()
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    writeFileSync(sb.lockFile, `locked_at=x\nbase=main\nsha=${OLD}\nreason=old red\nsource=ci_check\n`)
    writeFileSync(sb.stateFile, JSON.stringify({ version: 1, consecutive: 1, runs: {}, lastGreen: null }))
    const { exec, calls } = fakeExec([{ ...greenRun, status: 'completed', conclusion: 'cancelled', createdAt: '2026-12-04T11:00:00Z' }, greenRun],
      (cmd, args) => (cmd === 'git' && args.includes('merge-base') ? { code: args.includes(OLD) ? 0 : 1 } : undefined))
    const res = run(sb, ['--check'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.text, '', 'green must be silent without --json')
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(JSON.parse(readFileSync(sb.stateFile, 'utf8')).consecutive, 0, 'green resets the consecutive heal counter')
    assert.equal(calls.some(isMutating), false)

    // A lock for an unrelated (non-ancestor) SHA, or a manual lock without sha=, stays.
    writeFileSync(sb.lockFile, `sha=${'d'.repeat(40)}\nreason=manual\n`)
    assert.equal(run(sb, ['--check', '--json'], exec).json.lockCleared, false)
    assert.equal(existsSync(sb.lockFile), true)
  })

  it('IN_PROGRESS: a newer queued/in_progress run supersedes an older failure (no false lock)', () => {
    const sb = sandbox()
    const runs = [
      { databaseId: 903, headSha: HEAD, status: 'completed', conclusion: 'cancelled', createdAt: '2026-12-04T12:00:00Z' },
      { databaseId: 902, headSha: HEAD, status: 'in_progress', conclusion: '', createdAt: '2026-12-04T11:00:00Z' },
      failedRun(901, OLD),
    ]
    const { exec, calls } = fakeExec(runs)
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(res.json.runId, '902')
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(calls.some(c => c.args[1] === 'view' || isMutating(c)), false)
    assert.equal(mod.classifyRuns([{ ...failedRun(), status: 'queued', conclusion: null }]).state, 'IN_PROGRESS')
  })

  it('FAILED (--check): exits 1, records state + lock, extracts structured tuples only', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun(), greenRun], ghFailure(realJobs, realLog))
    const res = run(sb, ['--check', '--json'], exec)
    assert.equal(res.code, 1)
    assert.equal(res.json.status, 'FAILED')
    const [job] = res.json.dossier.failedJobs
    assert.deepEqual(job.failedSteps, ['Run fast hermetic unit suites'])
    assert.deepEqual(job.failingTests, ['tests/widget.test.ts :: widget renders'])
    assert.equal(res.json.dossier.transient, false)
    assert.deepEqual(res.json.dossier.suspectCommits, [{ sha: HEAD, subject: 'feat: widget tweak' }])
    assert.ok(calls.some(c => c.cmd === 'git' && c.args.includes(`${GREEN_SHA}..${HEAD}`)), 'suspects span last green..failed head')
    assert.ok(readFileSync(sb.lockFile, 'utf8').includes(`sha=${HEAD}`))
    assert.ok(JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['900'])
    assert.equal(calls.some(isMutating), false)
  })
})

describe('ci-auto-heal healing ladder', () => {
  it('RERUN_TRANSIENT: reruns failed jobs at most once per runId, then escalates', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun()], ghFailure(transientJobs, transientLog))
    const first = run(sb, ['--heal', '--json'], exec)
    assert.equal(first.code, 0)
    assert.equal(first.json.status, 'RERUN_TRANSIENT')
    assert.equal(first.json.reason, 'runner_lost')
    const second = run(sb, ['--heal', '--json'], exec)
    assert.equal(second.code, 2)
    assert.equal(second.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(calls.filter(c => c.cmd === 'gh' && c.args[1] === 'rerun').length, 1)
    assert.deepEqual(calls.find(c => c.args[1] === 'rerun')!.args, ['run', 'rerun', '900', '--repo', 'kovo-sh/kovo', '--failed'])
    assert.equal(calls.some(c => c.cmd === 'node'), false, 'transient flakes never dispatch an LLM')
  })

  it('HEAL_OPUS dry-run: attempt 1 plan, attempt 2 plan with kernel-review detection', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun()], ghFailure(realJobs, realLog, (cmd, args) => {
      if (cmd === 'git' && args.includes('rev-parse')) return { code: 0 }
      if (cmd === 'git' && args.includes('diff')) return { stdout: `docs/x.md\n${KERNEL_FILE}\n` }
      return undefined
    }))
    const a1 = run(sb, ['--heal', '--dry-run', '--json'], exec)
    assert.equal(a1.code, 0)
    assert.equal(a1.json.status, 'HEAL_OPUS')
    assert.equal(a1.json.attempt, 1)
    assert.deepEqual(a1.json.plan.dispatch, ['node', 'scripts/kovo-dispatch.mjs', '--stream', 'ci-heal-900', '--prompt-file', a1.json.promptFile, '--model', 'opus', '--mode', 'implement', '--pool', 'auto'])
    assert.deepEqual(a1.json.plan.merge, ['bash', 'scripts/merge-stream.sh', 'agents/ci-heal-900', '--base', 'main', '--clear-red-lock', '--remote-gate', 'auto', '--json'])
    assert.equal(a1.json.plan.kernelReview, true)
    assert.deepEqual(a1.json.plan.kernelFiles, [KERNEL_FILE])
    assert.ok(a1.json.promptFile.endsWith('ci-heal-900-attempt1.prompt.md'))
    const prompt = readFileSync(a1.json.promptFile, 'utf8')
    assert.ok(prompt.includes('NEVER skip, delete'))
    assert.ok(prompt.includes('NEVER raise a ratchet baseline'))
    assert.ok(prompt.includes('agents/ci-heal-900'))
    assert.ok(prompt.includes('tests/widget.test.ts :: widget renders'))
    assert.equal(existsSync(sb.stateFile), false, 'dry-run never writes state')
    assert.equal(existsSync(sb.lockFile), false, 'dry-run never writes the lock')

    mkdirSync(dirname(sb.stateFile), { recursive: true })
    writeFileSync(sb.stateFile, JSON.stringify({ version: 1, consecutive: 1, runs: {}, lastGreen: null }))
    const a2 = run(sb, ['--heal', '--dry-run', '--json'], exec)
    assert.equal(a2.json.attempt, 2)
    assert.ok(a2.json.promptFile.endsWith('ci-heal-900-attempt2.prompt.md'))
    assert.equal(calls.some(isMutating), false)
  })

  it('HEAL_OPUS live: kernel-touching fix gets a fresh Opus R3-05 review, then merge + push', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun()], ghFailure(realJobs, realLog, (cmd, args) =>
      cmd === 'git' && args.includes('diff') ? { stdout: `${KERNEL_FILE}\n` } : undefined))
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0, res.text)
    assert.equal(res.json.status, 'HEALED')
    assert.equal(res.json.kernelReviewed, true)
    const steps = calls.filter(isMutating).map(c => `${c.cmd} ${c.args.slice(0, 5).join(' ')}`)
    assert.deepEqual(steps.map(s => s.split(' ').slice(0, 2).join(' ')), ['node scripts/kovo-dispatch.mjs', 'node scripts/kovo-dispatch.mjs', 'bash scripts/merge-stream.sh', 'git -C'])
    const review = readFileSync(join(sb.env.KOVO_CI_HEAL_PROMPT_DIR, 'ci-heal-900-attempt1-kernel-review.prompt.md'), 'utf8')
    assert.ok(review.includes('Reviewed-by: claude-opus-5-5 <bypass-case-id>'))
    assert.ok(review.includes('"side": "fp"'))
    assert.ok(calls.some(c => c.cmd === 'git' && c.args.join(' ').endsWith('push origin main')))
    const state = JSON.parse(readFileSync(sb.stateFile, 'utf8'))
    assert.equal(state.consecutive, 1)
    assert.equal(state.runs['900'].attempts[0].outcome, 'merged')
    assert.equal(existsSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal.pid')), false, 'pid lock released')
    const events = readFileSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal-log.jsonl'), 'utf8').trim().split('\n').map(l => JSON.parse(l))
    assert.ok(events.some(e => e.type === 'heal_attempt' && e.outcome === 'merged'))

    // The merged heal awaits CI on the new origin HEAD: no second dispatch for the same failed run.
    const awaiting = fakeExec([failedRun()], ghFailure(realJobs, realLog, (cmd, args) =>
      cmd === 'git' && args.includes('rev-parse') ? { stdout: `${'e'.repeat(40)}\n` } : undefined))
    const again = run(sb, ['--heal', '--json'], awaiting.exec)
    assert.equal(again.json.status, 'NOOP_AWAITING_CI')
    assert.equal(awaiting.calls.some(isMutating), false)
  })

  it('COORDINATOR_ESCALATE: exits 2 after 2 failed attempts, keeps the lock, never touches main', () => {
    const sb = sandbox()
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    const lockText = `sha=${HEAD}\nreason=red\nsource=ci_check\n`
    writeFileSync(sb.lockFile, lockText)
    const { exec, calls } = fakeExec([failedRun()], ghFailure(realJobs, realLog, (cmd, args) =>
      cmd === 'node' && args[0] === 'scripts/kovo-dispatch.mjs' ? { code: 1 } : undefined))
    const res = run(sb, ['--heal'], exec)
    assert.equal(res.code, 2)
    assert.equal(res.json.status, 'COORDINATOR_ESCALATE', 'escalation always emits JSON')
    assert.equal(res.json.runId, '900')
    assert.equal(res.json.headSha, HEAD)
    assert.equal(res.json.attempts, 2)
    assert.deepEqual(res.json.failedJobs, ['fast-tests (1)'])
    assert.deepEqual(res.json.failingTests, ['tests/widget.test.ts :: widget renders'])
    assert.equal(calls.filter(c => c.cmd === 'node').length, 2)
    assert.equal(calls.some(c => c.cmd === 'bash' || (c.cmd === 'git' && ['push', 'revert', 'reset', 'checkout'].some(v => c.args.includes(v)))), false)
    assert.equal(readFileSync(sb.lockFile, 'utf8'), lockText)

    // Subsequent ticks keep escalating without new dispatches.
    const again = run(sb, ['--heal'], exec)
    assert.equal(again.code, 2)
    assert.equal(again.json.repeat, true)
    assert.equal(calls.filter(c => c.cmd === 'node').length, 2)
  })

  it('COORDINATOR_ESCALATE: a verdict-flip merge rejection escalates immediately', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun()], ghFailure(realJobs, realLog, (cmd, args) =>
      cmd === 'bash' ? { code: 1, stdout: JSON.stringify({ ok: false, status: 'FAIL', reason: 'check-verdict-flip: missing Verdict-flip trailer' }) } : undefined))
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 2)
    assert.equal(res.json.reason, 'merge_rejected_verdict_flip')
    assert.equal(calls.filter(c => c.cmd === 'node').length, 1)
    assert.equal(calls.some(c => c.cmd === 'git' && c.args.includes('push')), false)
  })
})

describe('ci-auto-heal dossier bounds', () => {
  it('error snippets stay <= 40 lines total, lines are clipped, secrets redacted', () => {
    const jobs = { jobs: ['a', 'b'].map(name => ({ name, conclusion: 'failure', steps: [{ name: 'tests', conclusion: 'failure' }] })) }
    const token = `ghp_${'Z'.repeat(36)}`
    const lines: string[] = []
    for (const job of ['a', 'b']) {
      for (let i = 0; i < 400; i += 1) lines.push(`${job}\ttests\t2026-12-04T10:00:00.000Z Error: boom ${i} ${token} ${'x'.repeat(i === 0 ? 900 : 0)}`)
      lines.push(`${job}\ttests\t2026-12-04T10:00:00.000Z not ok 7 - ${job} case fails # time=3ms`)
    }
    const d = mod.buildDossier({ run: failedRun(), jobsJson: jobs, logText: lines.join('\n') })
    const total = d.failedJobs.reduce((n: number, j: { errorSnippet: string[] }) => n + j.errorSnippet.length, 0)
    assert.ok(total <= 40, `snippet lines ${total}`)
    for (const j of d.failedJobs) for (const l of j.errorSnippet) {
      assert.ok(l.length <= 300)
      assert.equal(l.includes(token), false)
    }
    assert.deepEqual(d.failingTests, ['a case fails', 'b case fails'])
    assert.equal(d.transient, false)
  })

  it('CLI usage errors exit 64 (distinct from the escalation exit 2)', () => {
    assert.equal(mod.main(['--max-attempts', '0'], { stdout: () => {}, stderr: () => {} }), 64)
    assert.equal(mod.parseArgs(['--heal', '--max-attempts=2']).mode, 'heal')
  })
})

describe('merge-stream.sh stale-SHA CI guard', () => {
  function mergeStreamCiCheck(runsFor: (head: string) => unknown[]) {
    const dir = mkdtempSync(join(tmpdir(), 'ci-heal-ms-'))
    tmpRoots.push(dir)
    const repo = join(dir, 'repo')
    const git = (...args: string[]) => spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).stdout.trim()
    mkdirSync(repo)
    git('init', '-q', '-b', 'main')
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'base')
    const gh = join(dir, 'fake-gh')
    writeFileSync(gh, `#!/usr/bin/env bash\nprintf '%s\\n' '${JSON.stringify(runsFor(git('rev-parse', 'main')))}'\n`)
    chmodSync(gh, 0o755)
    const stateDir = join(dir, 'state')
    const res = spawnSync('bash', [join(REPO_ROOT, 'scripts', 'merge-stream.sh'), 'main', '--base', 'main', '--gate-cmd', 'true', '--dry-run', '--json'], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: gh },
    })
    return { locked: existsSync(join(stateDir, 'main-red.lock')), status: JSON.parse(res.stdout.trim().split('\n').pop()!).status as string }
  }

  it('does not re-lock main on an older failure when a newer run (or a run for HEAD) is in flight', () => {
    // gh lists the older failed run first: the newest non-cancelled run (by createdAt) wins.
    const listedFirst = mergeStreamCiCheck(head => [
      { databaseId: 1, headSha: OLD, status: 'completed', conclusion: 'failure', createdAt: '2026-12-04T10:00:00Z' },
      { databaseId: 2, headSha: head, status: 'in_progress', conclusion: '', createdAt: '2026-12-04T11:00:00Z' },
    ])
    assert.equal(listedFirst.locked, false)
    assert.notEqual(listedFirst.status, 'BLOCKED_RED_MAIN')
    // A later-created failed rerun of an OLD sha never outranks the queued run for the current HEAD.
    const headRun = mergeStreamCiCheck(head => [
      { databaseId: 1, headSha: OLD, status: 'completed', conclusion: 'failure', createdAt: '2026-12-04T12:00:00Z' },
      { databaseId: 2, headSha: head, status: 'queued', conclusion: '', createdAt: '2026-12-04T11:00:00Z' },
    ])
    assert.equal(headRun.locked, false)
  })

  it('still locks when the newest non-cancelled run failed (a newer cancelled run proves nothing)', () => {
    const red = mergeStreamCiCheck(() => [
      { databaseId: 3, headSha: HEAD, status: 'completed', conclusion: 'cancelled', createdAt: '2026-12-04T12:00:00Z' },
      { databaseId: 1, headSha: OLD, status: 'completed', conclusion: 'failure', createdAt: '2026-12-04T10:00:00Z' },
    ])
    assert.equal(red.locked, true)
    assert.equal(red.status, 'BLOCKED_RED_MAIN')
  })
})
