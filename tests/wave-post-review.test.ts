/**
 * wave-post-review.mjs (Tier 2 async post-merge wave audit) + ci-auto-heal.mjs verdict-flip classifier.
 * Hermetic + offline: seats run through a KOVO_WAVE_REVIEW_DISPATCH_CMD stub in a temp git repo; the
 * ci-auto-heal flow uses an injected fake `exec`. No network, no model calls.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'wave-post-review.mjs')
const OPUS_SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
type Fn = (...args: any[]) => any
const wave = (await import(pathToFileURL(SCRIPT).href)) as Record<string, any>
const heal = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href)) as Record<string, any> & { main: Fn }

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const tmp = (p: string) => {
  const d = mkdtempSync(join(tmpdir(), p))
  tmpRoots.push(d)
  return d
}

const KERNEL_FILE = 'src/server/kernel/oracles/flow-canary.ts'
const EXEC_FILE = 'src/server/execution.ts'
const CLI_FILE = 'src/cli.ts'
const f = (severity: string, ruleId: string, file: string, line: number, edge = 'producer -> consumer') => ({ severity, ruleId, file, line, edge, proof: `${file}:${line} seam` })

describe('wave-post-review aggregation', () => {
  it('merges both seats, deduplicates by (ruleId, file, line bucket), and tags corroboratedBy', () => {
    const opus = wave.normalizeFindings([f('P1', 'R1', EXEC_FILE, 12), f('P0', 'R6', CLI_FILE, 40), { severity: 'P9', ruleId: 'R1', file: 'x', line: 1 }], 'opus')
    const fable = wave.normalizeFindings([f('P0', 'R1', EXEC_FILE, 14, 'stronger edge'), f('P1', 'R5', EXEC_FILE, 99)], 'fable')
    assert.equal(opus.dropped, 1, 'invalid severity rows are counted, never kept')
    const merged = wave.mergeSeatFindings({ opus: opus.findings, fable: fable.findings }, new Set([KERNEL_FILE]))
    assert.equal(merged.length, 3)
    const corroborated = merged.find((m: any) => m.ruleId === 'R1')
    assert.deepEqual(corroborated.corroboratedBy, ['opus', 'fable'])
    assert.equal(corroborated.severity, 'P0', 'the stronger severity wins on merge')
    assert.equal(corroborated.edge, 'stronger edge')
    assert.equal(merged[0], corroborated, 'corroborated P0 sorts first')
    assert.equal(merged.find((m: any) => m.ruleId === 'R6').corroboratedBy, undefined)
    // Same rule + file but a different 5-line bucket stays distinct.
    const split = wave.mergeSeatFindings({ opus: wave.normalizeFindings([f('P1', 'R3', 'a.ts', 4)], 'opus').findings, fable: wave.normalizeFindings([f('P1', 'R3', 'a.ts', 5)], 'fable').findings })
    assert.equal(split.length, 2)
  })

  it('parses raw, fenced, and prose-embedded seat JSON; rejects non-findings output', () => {
    assert.equal(wave.parseSeatOutput('{"findings":[]}').findings.length, 0)
    assert.equal(wave.parseSeatOutput('Audit done.\n```json\n{"findings":[{"severity":"P1"}]}\n```\n').findings.length, 1)
    assert.equal(wave.parseSeatOutput('Result: {"findings":[1,2]} end').findings.length, 2)
    assert.equal(wave.parseSeatOutput('no json here'), null)
    assert.equal(wave.parseSeatOutput('{"other":1}'), null)
  })
})

describe('wave-post-review queue persistence', () => {
  it('appends atomically with bounded history and refuses to clobber a corrupt queue', () => {
    const dir = tmp('wave-queue-')
    const q = join(dir, 'nested', 'review-queue.json')
    for (let i = 0; i < 4; i++) wave.appendToQueue(q, { wave: `w${i}`, findings: [] }, 3)
    const saved = JSON.parse(readFileSync(q, 'utf8'))
    assert.deepEqual(saved.waves.map((w: any) => w.wave), ['w1', 'w2', 'w3'])
    assert.deepEqual(readdirSync(dirname(q)), ['review-queue.json'], 'no tmp files left behind')
    writeFileSync(q, 'not json')
    assert.throws(() => wave.appendToQueue(q, { wave: 'x' }), /refusing to overwrite/)
    assert.equal(readFileSync(q, 'utf8'), 'not json')
    for (const bad of ['null', '"str"', '{"waves":{}}']) {
      writeFileSync(q, bad)
      assert.throws(() => wave.appendToQueue(q, { wave: 'x' }), /refusing to overwrite/)
      assert.equal(readFileSync(q, 'utf8'), bad)
    }
  })

  it('never refuses a queue the Tier 1 gate created: preserves entries and normalizes legacy/partial shapes', () => {
    const dir = tmp('wave-queue-shared-')
    const q = join(dir, 'review-queue.json')
    writeFileSync(q, JSON.stringify({ version: 1, entries: [{ type: 'P1_FINDING', ruleId: 'R8' }] }))
    wave.appendToQueue(q, { wave: 'w1' })
    assert.deepEqual(JSON.parse(readFileSync(q, 'utf8')), { version: 1, entries: [{ type: 'P1_FINDING', ruleId: 'R8' }], waves: [{ wave: 'w1' }] })
    writeFileSync(q, JSON.stringify([{ type: 'DEGRADED_ASYNC' }]))
    wave.appendToQueue(q, { wave: 'w2' })
    assert.deepEqual(JSON.parse(readFileSync(q, 'utf8')), { version: 1, entries: [{ type: 'DEGRADED_ASYNC' }], waves: [{ wave: 'w2' }] })
    writeFileSync(q, JSON.stringify({ waves: Array.from({ length: 250 }, (_, i) => ({ wave: `old${i}` })) }))
    wave.appendToQueue(q, { wave: 'new' })
    const saved = JSON.parse(readFileSync(q, 'utf8'))
    assert.equal(wave.MAX_QUEUE_WAVES, 200)
    assert.equal(saved.waves.length, 200)
    assert.equal(saved.waves.at(-1).wave, 'new')
    assert.deepEqual(saved.entries, [])
    assert.deepEqual(readdirSync(dir), ['review-queue.json'], 'no lock/tmp files left behind')
  })
})

/** Temp repo with two commits + a kernel manifest; a stub dispatcher answers per seat and logs every call. */
function waveSandbox(seatOutputs: Record<string, unknown>, { stdoutSeats = [] as string[], prodFile = false } = {}) {
  const dir = tmp('wave-review-')
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ version: 1, files: [KERNEL_FILE] }))
  const g = (...args: string[]) => spawnSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...args], { encoding: 'utf8' })
  g('init', '-q')
  g('add', '.')
  g('commit', '-qm', 'base')
  const base = g('rev-parse', 'HEAD').stdout.trim()
  writeFileSync(join(repo, 'feature.ts'), 'export const x = 1\n')
  if (prodFile) {
    mkdirSync(join(repo, 'src'), { recursive: true })
    writeFileSync(join(repo, 'src', 'feature.ts'), 'export const y = 1\n')
  }
  g('add', '.')
  g('commit', '-qm', 'wave')
  const calls = join(dir, 'calls.jsonl')
  const stub = join(dir, 'stub.mjs')
  writeFileSync(stub, `
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
appendFileSync(${JSON.stringify(calls)}, JSON.stringify(argv) + '\\n')
const seats = ${JSON.stringify(seatOutputs)}
const viaStdout = ${JSON.stringify(stdoutSeats)}
const bi = argv.indexOf('--batch')
if (bi >= 0) {
  for (const job of JSON.parse(readFileSync(argv[bi + 1], 'utf8'))) {
    if (job.mode !== 'research') process.exit(9)
    const out = seats[job.model]
    if (out === undefined) continue
    if (viaStdout.includes(job.model)) console.log(JSON.stringify({ seat: job.model, ...out }))
    else writeFileSync(job.out, typeof out === 'string' ? out : 'Audit complete.\\n\`\`\`json\\n' + JSON.stringify(out) + '\\n\`\`\`\\n')
  }
}
`)
  const env = { ...process.env, KOVO_WAVE_REVIEW_DISPATCH_CMD: `${process.execPath} ${stub}`, KOVO_WAVE_REVIEW_WORK_DIR: dir }
  const queue = join(dir, 'queue.json')
  const run = (extra: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--base', base, '--root', repo, '--queue-file', queue, '--wave-name', 'Wave 7', '--json', ...extra], { encoding: 'utf8', env })
    const callList = existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : []
    return { code: r.status, stderr: r.stderr, json: r.stdout.trim() ? JSON.parse(r.stdout.trim()) : null, calls: callList }
  }
  return { dir, repo, base, run, queue }
}

describe('wave-post-review CLI (stub dispatcher)', () => {
  it('--dispatch-fix dispatches non-kernel P0s and holds kernel-manifest findings for the R3-05 lane', () => {
    const sb = waveSandbox({
      opus: { findings: [f('P0', 'R1', EXEC_FILE, 20), f('P0', 'R6', KERNEL_FILE, 7), f('P1', 'R3', CLI_FILE, 3)] },
      fable: { findings: [f('P0', 'R1', EXEC_FILE, 21)] },
    }, { stdoutSeats: ['fable'] })
    const r = sb.run(['--dispatch-fix', '--out', join(sb.dir, 'report.json')])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.status, 'QUEUED')
    assert.equal(r.json.seats.fable.source, 'stdout')
    assert.equal(r.calls.length, 2)
    const [seatCall, fixCall] = r.calls
    assert.deepEqual(seatCall.slice(2), ['--pool', 'auto'])
    const batch = JSON.parse(readFileSync(seatCall[1], 'utf8'))
    assert.deepEqual(batch.map((j: any) => [j.stream, j.model, j.mode]), [['wr-wave-7-opus', 'opus', 'research'], ['wr-wave-7-fable', 'fable', 'research']])
    assert.deepEqual(fixCall.filter((a: string) => a.startsWith('--')), ['--stream', '--prompt-file', '--model', '--mode', '--pool', '--auto-merge'])
    assert.equal(fixCall[fixCall.indexOf('--stream') + 1], 'wave-fix-wave-7')
    const prompt = readFileSync(fixCall[fixCall.indexOf('--prompt-file') + 1], 'utf8')
    assert.ok(prompt.split('\n').some((l: string) => l.startsWith(`- ${EXEC_FILE}:2`) && l.includes(' R1 [opus+fable] ')))
    assert.equal(prompt.includes(KERNEL_FILE), false, 'kernel files are never auto-dispatched')
    assert.equal(prompt.includes(CLI_FILE), false, 'P1s are queued, not dispatched')
    const byRule = Object.fromEntries(r.json.findings.map((x: any) => [x.ruleId, x]))
    assert.equal(byRule.R1.status, 'fix_dispatched')
    assert.deepEqual(byRule.R1.corroboratedBy, ['opus', 'fable'])
    assert.equal(byRule.R6.status, wave.NEEDS_R305_LANE)
    assert.equal(byRule.R3.status, 'open')
    assert.equal(r.json.counts.kernelHeld, 1)
    const queued = JSON.parse(readFileSync(sb.queue, 'utf8'))
    assert.equal(queued.waves.length, 1)
    assert.equal(queued.waves[0].findings.length, 3)
    assert.equal(JSON.parse(readFileSync(join(sb.dir, 'report.json'), 'utf8')).counts.p0, 2)
  })

  it('kernel-only P0s never dispatch; a broken seat is surfaced as a seat error, not swallowed', () => {
    const sb = waveSandbox({ opus: { findings: [f('P0', 'R2', KERNEL_FILE, 9)] }, fable: 'I could not finish.' })
    const r = sb.run(['--dispatch-fix'])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.calls.length, 1, 'only the seat batch ran')
    assert.equal(r.json.findings[0].status, wave.NEEDS_R305_LANE)
    assert.equal(r.json.seats.fable.ok, false)
    assert.equal(r.json.seats.fable.error, 'unparseable_output')
    assert.equal(r.json.fix, undefined)
  })

  it('clean wave queues CLEAN; --dry-run spawns nothing; bad args exit 1', () => {
    const sb = waveSandbox({ opus: { findings: [] }, fable: { findings: [] } })
    const dry = sb.run(['--dry-run'])
    assert.equal(dry.code, 0, dry.stderr)
    assert.equal(dry.json.status, 'DRY_RUN')
    assert.equal(dry.calls.length, 0)
    assert.equal(existsSync(sb.queue), false)
    const clean = sb.run([])
    assert.equal(clean.json.status, 'CLEAN')
    assert.equal(JSON.parse(readFileSync(sb.queue, 'utf8')).waves[0].status, 'CLEAN')
    assert.equal(spawnSync(process.execPath, [SCRIPT, '--head', 'HEAD'], { encoding: 'utf8' }).status, 1)
    assert.equal(spawnSync(process.execPath, [SCRIPT, '--base', '-x'], { encoding: 'utf8' }).status, 1)
  })
})

describe('wave-post-review + opus-diff-review shared queue', () => {
  it('opus-diff-review -> wave-post-review -> opus-diff-review share one --queue-file and keep both histories', () => {
    const sb = waveSandbox({ opus: { findings: [f('P1', 'R1', EXEC_FILE, 3)] }, fable: { findings: [] } }, { prodFile: true })
    const reviewer = join(sb.dir, 'reviewer.mjs')
    writeFileSync(reviewer, `console.log(JSON.stringify({ verdict: 'PASS', findings: [{ severity: 'P1', ruleId: 'R8', file: 'src/feature.ts', line: 1, proof: 'stub' }] }))\n`)
    const opus = () => {
      const r = spawnSync(process.execPath, [OPUS_SCRIPT, '--base', sb.base, '--cwd', sb.repo, '--queue-file', sb.queue, '--json'], {
        encoding: 'utf8', env: { ...process.env, KOVO_OPUS_REVIEW_CMD: `${process.execPath} ${reviewer}` },
      })
      assert.equal(r.status, 0, r.stderr)
      assert.doesNotMatch(r.stderr, /refusing/)
      return JSON.parse(r.stdout.trim())
    }
    assert.equal(opus().verdict, 'PASS')
    assert.equal(JSON.parse(readFileSync(sb.queue, 'utf8')).entries.length, 1)
    const w = sb.run([])
    assert.equal(w.code, 0, w.stderr)
    assert.equal(w.json.status, 'QUEUED')
    let q = JSON.parse(readFileSync(sb.queue, 'utf8'))
    assert.equal(q.version, 1)
    assert.equal(q.entries.length, 1, 'wave-post-review preserved the gate entry written first')
    assert.equal(q.waves.length, 1)
    opus()
    q = JSON.parse(readFileSync(sb.queue, 'utf8'))
    assert.equal(q.entries.length, 2)
    assert.equal(q.waves.length, 1, 'opus-diff-review preserved the wave')
    assert.equal(q.waves[0].findings[0].ruleId, 'R1')
  })
})

describe('ci-auto-heal verdict-flip classifier', () => {
  const PASS_LINE = 'ok 22ms in-proc verdict-flip & gate-repair guard'
  const FAIL_LINES = [
    'FAILED: verdict-flip & gate-repair guard',
    'check-verdict-flip [HEAD~1..HEAD]: FAIL (1 violation(s) across 1 commit(s)):',
    'check-verdict-flip: missing Verdict-flip trailer',
  ]

  it('never matches a passing in-proc step; matches real verdict-flip failures', () => {
    assert.equal(heal.VERDICT_FLIP_RE.test(PASS_LINE), false)
    assert.equal(heal.VERDICT_FLIP_RE.test('check-verdict-flip [x]: PASS (3 commit(s) scanned, failures=0)'), false)
    for (const line of FAIL_LINES) assert.equal(heal.VERDICT_FLIP_RE.test(line), true, line)
  })

  function healOnce(mergeLog: string) {
    const dir = tmp('ci-heal-vf-')
    const root = join(dir, 'repo')
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ version: 1, files: [], entries: [] }))
    const log = join(dir, 'merge.log')
    writeFileSync(log, mergeLog)
    const sha = 'c'.repeat(40)
    const run = { databaseId: 900, headSha: sha, status: 'completed', conclusion: 'failure', createdAt: '2026-12-04T10:00:00Z', url: '' }
    const jobs = { jobs: [{ name: 'fast-tests (1)', conclusion: 'failure', steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }] }] }
    const exec = (cmd: string, args: string[]) => {
      const reply = (stdout = '', code = 0) => ({ code, stdout, stderr: '' })
      if (cmd === 'gh' && args[1] === 'list') return reply(JSON.stringify([run]))
      if (cmd === 'gh' && args.includes('--json')) return reply(JSON.stringify(jobs))
      if (cmd === 'gh' && args.includes('--log-failed')) return reply('fast-tests (1)\tRun\t2026-12-04T10:01:00.000Z   FAIL tests/widget.test.ts — exit 1')
      if (cmd === 'bash') return reply(JSON.stringify({ ok: false, status: 'FAIL', reason: 'worker-gate failed', log }), 1)
      return reply()
    }
    const out: string[] = []
    const env = { KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'), KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'), KOVO_GH_BIN: 'gh' }
    const code = heal.main(['--heal', '--json', '--root', root], { exec, env, now: () => '2026-12-04T00:00:00Z', stdout: (s: string) => out.push(s) })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }

  it('a downstream flake after a passing verdict-flip step is NOT merge_rejected_verdict_flip', () => {
    const res = healOnce(`ok 4ms in-proc fix-provenance guard\n${PASS_LINE}\nFAILED: fast behavioral suites / quarantine / orphan check\n`)
    assert.equal(res.json.status, 'COORDINATOR_ESCALATE')
    assert.notEqual(res.json.reason, 'merge_rejected_verdict_flip')
    assert.match(res.json.reason, /^max_attempts_exhausted/)
  })

  it('an actual verdict-flip guard failure in the merge log still escalates immediately', () => {
    const res = healOnce(`${PASS_LINE.replace('verdict-flip', 'contract')}\nFAILED: verdict-flip & gate-repair guard\n`)
    assert.equal(res.json.reason, 'merge_rejected_verdict_flip')
  })
})
