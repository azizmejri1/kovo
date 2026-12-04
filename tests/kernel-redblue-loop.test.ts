/**
 * Hermetic tests for `scripts/kernel-redblue-loop.mjs` (autonomous red-blue kernel review loop).
 *
 * Unit layer: `runRedBlueLoop(options, { run, readFile, ... })` with a scripted fake runner (no git / claude / node
 * children). CLI layer: the real script against a throwaway git repo with `KOVO_REDBLUE_DISPATCH_BIN` pointing at a
 * mock dispatch-worker, proving the env hook, the Pre-R1 fuzz-fix ordering and the exit-42 handoff contract.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kernel-redblue-loop.mjs')
const FAKE_BIN = '/fake/bin/dispatch-worker.mjs'
const BYPASS = 'k9-redblue-dup-key-collapse-fp'

interface RunResult { code: number; output: string }
interface RunOpts { cwd?: string; env?: Record<string, string | undefined>; logPath?: string }
type Runner = (command: string, args: string[], opts: RunOpts) => Promise<RunResult>
interface Finding { file: string | null; line: number | null; invariant: string | null; probeClass: string | null; summary: string | null; reproTest: string | null }
interface LoopResult { exitCode: number; status: string; rounds?: number; head?: string | null; logPath?: string; summary?: string; plan?: Record<string, unknown> }
interface LoopModule {
  parseArgs(argv: string[]): Record<string, unknown>
  sanitizeText(text: string, max?: number): string
  sanitizeFinding(raw: unknown): Finding | null
  parseVerdict(input: { verdictFileText?: string; stdoutText?: string }): { verdict: string; findings: Finding[]; source: string } | null
  summarizeTestFailure(output: string): string[]
  checkCorpusCase(worktree: string, id: string, readFile?: (p: string) => string): { ok: boolean; reason: string | null }
  buildReviewerPrompt(input: Record<string, unknown>): string
  buildAuthorPrompt(input: Record<string, unknown>): string
  runRedBlueLoop(options: string[] | Record<string, unknown>, deps?: Record<string, unknown>): Promise<LoopResult>
  REVIEWER_WRITABLE_RE: RegExp
  HANDOFF_EXIT_CODE: number
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as LoopModule

class Sink { text = ''; write(s: string) { this.text += s; return true } }

// ------------------------------------------------------------------------------------------------
// Scripted fake runner
// ------------------------------------------------------------------------------------------------
interface Scenario {
  fuzz: number[]
  reviewer: Array<{ code?: number; verdict?: Record<string, unknown> | null; stdout?: string; commit?: { files: string[]; body: string } }>
  author?: Array<{ code?: number }>
  checkKernelReview?: number[]
  preflight?: number[]
  dirty?: boolean
}
interface Call { kind: string; role?: string; round?: string; prompt?: string }

function makeFake(scn: Scenario) {
  const calls: Call[] = []
  let headN = 0
  let pending: { files: string[]; body: string } | null = null
  const fuzz = [...scn.fuzz], reviewer = [...scn.reviewer], author = [...(scn.author ?? [])]
  const ckr = [...(scn.checkKernelReview ?? [])], pre = [...(scn.preflight ?? [])]
  const run: Runner = async (command, args, opts) => {
    if (command === 'git') {
      if (args[0] === 'rev-parse') return { code: 0, output: args.includes('--short') ? `abc${headN}` : `abc${headN}000000` }
      if (args[0] === 'log') { calls.push({ kind: 'git-log' }); return { code: 0, output: pending?.body ?? '' } }
      if (args[0] === 'diff') return { code: 0, output: (pending?.files ?? []).join('\n') }
      if (args[0] === 'status') return { code: 0, output: scn.dirty ? ' M src/server/x.ts' : '' }
      return { code: 0, output: '' }
    }
    if (args[0] === '--test') { calls.push({ kind: 'fuzz' }); const code = fuzz.shift() ?? 0; return { code, output: code ? '✖ kernel adversarial property fuzz\n  AssertionError [ERR_ASSERTION]: adversarial FP shapes confirmed\n  3x rest_canary_read/attacker_echo_query noise=- -> confirmed' : '✔ ok' } }
    if (args[0] === 'scripts/check-kernel-review.ts') { calls.push({ kind: 'check-kernel-review' }); return { code: ckr.shift() ?? 0, output: '' } }
    if (command === 'bash') { calls.push({ kind: 'preflight' }); return { code: pre.shift() ?? 0, output: '' } }
    if (args[0] === FAKE_BIN) {
      const role = opts.env?.KOVO_REDBLUE_ROLE ?? '?'
      const prompt = readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8')
      calls.push({ kind: 'dispatch', role, round: opts.env?.KOVO_REDBLUE_ROUND, prompt })
      if (role === 'reviewer') {
        const step = reviewer.shift() ?? { code: 0, verdict: null }
        pending = step.commit ?? null
        if (step.commit) headN++
        if (step.verdict && opts.env?.KOVO_REDBLUE_VERDICT_FILE) writeFileSync(opts.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify(step.verdict))
        const code = step.code ?? 0
        return { code, output: step.stdout ?? `[dispatch-worker] DONE status=${code === 42 ? 'handoff' : 'clean'} exit=${code} mode=implement\n${code === 42 ? 'handoff: /wt/.kovo-handoff.json reason=safety_stops' : ''}` }
      }
      headN++
      const code = author.shift()?.code ?? 0
      return { code, output: `[dispatch-worker] DONE status=${code === 42 ? 'handoff' : 'clean'} exit=${code} mode=implement` }
    }
    throw new Error(`unexpected command ${command} ${args.join(' ')}`)
  }
  return { run, calls }
}

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-redblue-unit-'))
  const worktree = join(root, 'wt')
  mkdirSync(join(worktree, 'tests'), { recursive: true })
  writeFileSync(join(worktree, 'tests', 'kernel-adversarial-fuzz.test.ts'), '// stub\n')
  return { root, worktree, logDir: join(root, 'logs'), cleanup: () => rmSync(root, { recursive: true, force: true }) }
}
const CORPUS_OK = JSON.stringify({ id: BYPASS, side: 'fp', expected: { confirmed: false } })
const corpusReader = (doc = CORPUS_OK) => (p: string) => p.endsWith(`tests/parity/corpus/${BYPASS}.json`) ? doc : readFileSync(p, 'utf8')
const APPROVE_COMMIT = { files: [`tests/parity/corpus/${BYPASS}.json`], body: `test(parity): bypass case\n\nReviewed-by: claude-opus-5-5 ${BYPASS}\n` }
const REJECTED = {
  verdict: 'REJECTED',
  findings: [{ file: 'src/server/verify/inline/live-tenancy-verifier.ts', line: 196, invariant: 'duplicate query keys reach the kernel verbatim', probeClass: 'hpp_dup_key', summary: 'parsePathAndQuery collapses ?a=1&a=2 last-wins so `<payload-ish>` and "quoted probe" erase the conflict', reproTest: '/tmp/probe/k1.test.ts' }],
}

async function loop(scn: Scenario, extra: Record<string, unknown> = {}, readFile = corpusReader()) {
  const s = setup()
  const fake = makeFake(scn)
  const stdout = new Sink(), stderr = new Sink()
  try {
    const res = await mod.runRedBlueLoop({ worktree: s.worktree, base: 'main', bypassId: BYPASS, logDir: s.logDir, ...extra }, {
      run: fake.run, readFile, stdout, stderr, env: { ...process.env, KOVO_REDBLUE_DISPATCH_BIN: FAKE_BIN },
    })
    const events = existsSync(join(s.logDir, 'loop.jsonl'))
      ? readFileSync(join(s.logDir, 'loop.jsonl'), 'utf8').trim().split('\n').map(l => JSON.parse(l) as Record<string, unknown>) : []
    return { res, calls: fake.calls, stdout: stdout.text, stderr: stderr.text, events }
  } finally { s.cleanup() }
}

// ------------------------------------------------------------------------------------------------
describe('kernel-redblue-loop: arg parsing + pure helpers', () => {
  it('parses required flags and defaults; rejects unsafe/missing values', () => {
    const o = mod.parseArgs(['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS])
    assert.equal(o.maxRounds, 5)
    assert.equal(o.fuzzTest, 'tests/kernel-adversarial-fuzz.test.ts')
    assert.equal(o.reviewerModel, 'claude-opus-5-5')
    assert.equal(mod.parseArgs(['--worktree=/w', '--base=main', `--bypass-id=${BYPASS}`, '--max-rounds=2']).maxRounds, 2)
    for (const bad of [
      ['--base', 'main', '--bypass-id', BYPASS],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', '../../etc/x'],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS, '--max-rounds', '0'],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS, '--max-rounds', '21'],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS, '--reviewer-model', 'opus'],
      ['--worktree', '/w', '--base', '--oops', '--bypass-id', BYPASS],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS, '--fuzz-test', '../x.test.ts'],
      ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS, '--frobnicate'],
    ]) assert.throws(() => mod.parseArgs(bad), { name: 'RedBlueUsageError' }, bad.join(' '))
  })

  it('sanitizes findings: allowlisted fields only, quoted/payload-shaped spans redacted', () => {
    const f = mod.sanitizeFinding({ ...REJECTED.findings[0], extra: 'dropped', file: 'src/../../etc/passwd' })!
    assert.equal(f.file, null, 'traversal paths are dropped')
    assert.equal(f.probeClass, 'hpp_dup_key')
    assert.ok(!/[<>"`]/.test(f.summary!), f.summary!)
    assert.ok(f.summary!.includes('[redacted-probe]'))
    assert.ok(f.summary!.includes('last-wins'), 'structural prose survives')
    assert.equal(mod.sanitizeText("the control can't bind; done"), "the control can't bind; done")
    assert.equal(mod.sanitizeText('x'.repeat(500)).length, 300)
  })

  it('parses verdicts: verdict file wins, VERDICT: line fallback, none -> null (fail closed)', () => {
    const v = mod.parseVerdict({ verdictFileText: JSON.stringify(REJECTED), stdoutText: 'VERDICT: APPROVED' })!
    assert.equal(v.verdict, 'REJECTED')
    assert.equal(v.source, 'verdict_file')
    assert.equal(v.findings.length, 1)
    const t = mod.parseVerdict({ verdictFileText: '{not json', stdoutText: '--- result ---\nVERDICT: rejected\n- src/a.ts:3 control binding gap\n- second gap\nprose' })!
    assert.equal(t.verdict, 'REJECTED')
    assert.deepEqual(t.findings.map(f => f.summary), ['src/a.ts:3 control binding gap', 'second gap'])
    assert.equal(mod.parseVerdict({ verdictFileText: '{"verdict":"MAYBE"}', stdoutText: 'looks fine to me' }), null)
  })

  it('validates the reviewer corpus case and the reviewer write allowlist', () => {
    assert.equal(mod.checkCorpusCase('/w', BYPASS, () => CORPUS_OK).ok, true)
    assert.equal(mod.checkCorpusCase('/w', BYPASS, () => JSON.stringify({ side: 'fp', expected: { confirmed: true } })).ok, false)
    assert.equal(mod.checkCorpusCase('/w', BYPASS, () => JSON.stringify({ side: 'tp', expected: { confirmed: false } })).ok, false)
    assert.equal(mod.checkCorpusCase('/w', BYPASS, () => { throw Object.assign(new Error('x'), { code: 'ENOENT' }) }).ok, false)
    assert.ok(mod.REVIEWER_WRITABLE_RE.test('tests/parity/corpus/a.json') && mod.REVIEWER_WRITABLE_RE.test('tests/path-parity.test.ts'))
    assert.ok(!mod.REVIEWER_WRITABLE_RE.test('src/server/kernel/oracles/tenancy-canary.ts') && !mod.REVIEWER_WRITABLE_RE.test('tests/parity-other.test.ts'))
  })

  it('prompts carry the contract: reviewer gets diff/base/trailer/verdict file; author never gets Reviewed-by authority', () => {
    const r = mod.buildReviewerPrompt({ base: 'main', bypassId: BYPASS, round: 2, maxRounds: 5, verdictFile: '/logs/v.json', reviewerModel: 'claude-opus-5-5' })
    for (const s of ['git diff main..HEAD', `tests/parity/corpus/${BYPASS}.json`, `Reviewed-by: claude-opus-5-5 ${BYPASS}`, 'check-kernel-review.ts --base main', 'VERDICT_FILE: /logs/v.json', 'round 2/5']) assert.ok(r.includes(s), s)
    const a = mod.buildAuthorPrompt({ base: 'main', round: 1, findings: [mod.sanitizeFinding(REJECTED.findings[0])], fuzzTest: 'tests/kernel-adversarial-fuzz.test.ts' })
    assert.ok(a.includes('NEVER add a `Reviewed-by:` trailer'))
    assert.ok(a.includes('live-tenancy-verifier.ts:196') && a.includes('probe class hpp_dup_key'))
    assert.ok(!a.includes('<payload-ish>') && !a.includes('quoted probe'), 'raw probe strings never reach the author')
  })
})

describe('kernel-redblue-loop: runRedBlueLoop orchestration (scripted fake runner)', () => {
  it('REJECTED -> sanitized findings feed an Author Opus fix -> fresh reviewer APPROVES round 2 -> gates verified -> exit 0', async () => {
    const { res, calls, stdout } = await loop({
      fuzz: [0, 0], reviewer: [{ verdict: REJECTED }, { verdict: { verdict: 'APPROVED', findings: [] }, commit: APPROVE_COMMIT }],
    })
    assert.equal(res.exitCode, 0, stdout)
    assert.equal(res.status, 'approved')
    assert.equal(stdout.trim().split('\n').length, 1, 'approved prints exactly one DONE line')
    assert.match(stdout, /^\[kernel-redblue\] DONE status=approved exit=0 rounds=2 head=abc\d+ log=\S+loop\.jsonl$/m)
    assert.deepEqual(calls.filter(c => c.kind !== 'git-log').map(c => c.kind + (c.role ? `:${c.role}` : '')),
      ['fuzz', 'dispatch:reviewer', 'dispatch:author', 'fuzz', 'dispatch:reviewer', 'check-kernel-review', 'preflight'])
    const authorPrompt = calls.find(c => c.role === 'author')!.prompt!
    assert.ok(authorPrompt.includes('live-tenancy-verifier.ts:196') && !authorPrompt.includes('<payload-ish>'))
    const reviewers = calls.filter(c => c.role === 'reviewer')
    assert.notEqual(reviewers[0]!.prompt, reviewers[1]!.prompt, 'each round is a fresh reviewer prompt (round-numbered)')
  })

  it('Pre-R1 fuzz gate: a red fuzzer dispatches the Author BEFORE any review round is spent', async () => {
    const { res, calls, events } = await loop({ fuzz: [1, 0], reviewer: [{ verdict: { verdict: 'APPROVED' }, commit: APPROVE_COMMIT }] })
    assert.equal(res.exitCode, 0)
    assert.equal(res.rounds, 1, 'the fuzz fix does not consume a review round')
    const kinds = calls.filter(c => c.kind === 'fuzz' || c.kind === 'dispatch').map(c => c.kind + (c.role ? `:${c.role}` : ''))
    assert.deepEqual(kinds, ['fuzz', 'dispatch:author', 'fuzz', 'dispatch:reviewer'])
    const fuzzPrompt = calls.find(c => c.role === 'author')!.prompt!
    assert.ok(fuzzPrompt.includes('Pre-R1 adversarial fuzz gate') && fuzzPrompt.includes('rest_canary_read/attacker_echo_query'))
    assert.ok(events.some(e => e.kind === 'fuzz' && e.code === 1))
  })

  it('fuzz gate still red after --max-fuzz-fixes -> fuzz_failed (exit 1), reviewer never dispatched', async () => {
    const { res, calls, stdout } = await loop({ fuzz: [1, 1, 1], reviewer: [] }, { maxFuzzFixes: 2 })
    assert.equal(res.exitCode, 1)
    assert.equal(res.status, 'fuzz_failed')
    assert.equal(calls.filter(c => c.role === 'reviewer').length, 0)
    assert.equal(calls.filter(c => c.role === 'author').length, 2)
    assert.match(stdout, /^\[kernel-redblue\] DONE status=fuzz_failed exit=1 rounds=0 /)
  })

  it('reviewer dispatch exit 42 (safety_stops) stops cleanly with exit 42 + handoff summary, no author dispatch', async () => {
    const { res, calls, stdout } = await loop({ fuzz: [0], reviewer: [{ code: 42 }] })
    assert.equal(res.exitCode, mod.HANDOFF_EXIT_CODE)
    assert.equal(res.status, 'handoff')
    assert.equal(calls.filter(c => c.role === 'author').length, 0)
    assert.match(stdout, /^\[kernel-redblue\] DONE status=handoff exit=42 rounds=1 /)
    assert.ok(stdout.includes('Gemini Neon') && stdout.includes('handoff: /wt/.kovo-handoff.json'))
    assert.ok(stdout.trim().split('\n').length <= 11)
  })

  it('author dispatch exit 42 after a rejection also hands off with exit 42', async () => {
    const { res } = await loop({ fuzz: [0], reviewer: [{ verdict: REJECTED }], author: [{ code: 42 }] })
    assert.equal(res.exitCode, 42)
    assert.equal(res.status, 'handoff')
  })

  it('max rounds exhausted on repeated REJECTED -> exit 1 with sanitized findings, no wasted final author dispatch', async () => {
    const { res, calls, stdout } = await loop({ fuzz: [0, 0], reviewer: [{ verdict: REJECTED }, { verdict: REJECTED }] }, { maxRounds: 2 })
    assert.equal(res.exitCode, 1)
    assert.equal(res.status, 'exhausted')
    assert.equal(calls.filter(c => c.role === 'author').length, 1)
    assert.ok(stdout.includes('live-tenancy-verifier.ts:196') && !stdout.includes('<payload-ish>'))
  })

  it('APPROVED that fails independent gates is NOT accepted: reviewer touching src/ or a failing check-kernel-review re-reviews', async () => {
    const breach = { files: ['src/server/kernel/oracles/tenancy-canary.ts', `tests/parity/corpus/${BYPASS}.json`], body: APPROVE_COMMIT.body }
    const { res, calls } = await loop({
      fuzz: [0, 0], reviewer: [{ verdict: { verdict: 'APPROVED' }, commit: breach }, { verdict: { verdict: 'APPROVED' }, commit: APPROVE_COMMIT }],
      checkKernelReview: [1, 0],
    })
    assert.equal(res.exitCode, 0)
    assert.equal(res.rounds, 2)
    const second = calls.filter(c => c.role === 'reviewer')[1]!.prompt!
    assert.ok(second.includes('independence breach') && second.includes('check-kernel-review.ts --base main exited 1'))
    assert.equal(calls.filter(c => c.role === 'author').length, 0, 'reviewer-side gate failures go back to a fresh reviewer, not the author')
  })

  it('APPROVED without the Reviewed-by trailer or with a confirming corpus case fails closed', async () => {
    const noTrailer = await loop({ fuzz: [0], reviewer: [{ verdict: { verdict: 'APPROVED' }, commit: { files: APPROVE_COMMIT.files, body: 'test: no trailer' } }] }, { maxRounds: 1 })
    assert.equal(noTrailer.res.status, 'exhausted')
    assert.ok(noTrailer.stdout.includes('Reviewed-by: claude-opus-5-5'))
    const tpCase = await loop({ fuzz: [0], reviewer: [{ verdict: { verdict: 'APPROVED' }, commit: APPROVE_COMMIT }] }, { maxRounds: 1 },
      corpusReader(JSON.stringify({ side: 'fp', expected: { confirmed: true } })))
    assert.equal(tpCase.res.exitCode, 1)
    assert.ok(tpCase.stdout.includes('expected.confirmed=false'))
  })

  it('preflight-only failure after APPROVED routes to the Author, then a fresh reviewer re-audits', async () => {
    const { res, calls } = await loop({
      fuzz: [0, 0], reviewer: [{ verdict: { verdict: 'APPROVED' }, commit: APPROVE_COMMIT }, { verdict: { verdict: 'APPROVED' }, commit: APPROVE_COMMIT }],
      preflight: [1, 0],
    })
    assert.equal(res.exitCode, 0)
    assert.equal(res.rounds, 2)
    const authorPrompt = calls.find(c => c.role === 'author')!.prompt!
    assert.ok(authorPrompt.includes('worker-gate.sh --preflight exited 1'))
  })

  it('no verdict (no file, no VERDICT: line) fails closed with exit 1', async () => {
    const { res, stdout } = await loop({ fuzz: [0], reviewer: [{ verdict: null, stdout: '[dispatch-worker] DONE status=clean exit=0\nlooks good' }] })
    assert.equal(res.exitCode, 1)
    assert.equal(res.status, 'no_verdict')
    assert.match(stdout, /status=no_verdict/)
  })

  it('non-42 dispatch failure is an error (exit 1), never a silent pass', async () => {
    const { res } = await loop({ fuzz: [0], reviewer: [{ code: 3 }] })
    assert.equal(res.exitCode, 1)
    assert.equal(res.status, 'error')
  })

  it('refuses a log dir inside the worktree and a missing fuzz test (usage exit 2)', async () => {
    const s = setup()
    try {
      const fake = makeFake({ fuzz: [], reviewer: [] })
      const inside = await mod.runRedBlueLoop({ worktree: s.worktree, base: 'main', bypassId: BYPASS, logDir: join(s.worktree, 'logs') }, { run: fake.run, stdout: new Sink(), stderr: new Sink() })
      assert.equal(inside.exitCode, 2)
      const missing = await mod.runRedBlueLoop({ worktree: s.worktree, base: 'main', bypassId: BYPASS, logDir: s.logDir, fuzzTest: 'tests/nope.test.ts' }, { run: fake.run, stdout: new Sink(), stderr: new Sink() })
      assert.equal(missing.exitCode, 2)
      assert.equal(fake.calls.length, 0)
    } finally { s.cleanup() }
  })
})

// ------------------------------------------------------------------------------------------------
describe('kernel-redblue-loop: CLI', () => {
  const gitInit = (dir: string) => {
    const g = (...a: string[]) => spawnSync('git', a, { cwd: dir, encoding: 'utf8' })
    g('init', '-q', '-b', 'kernel-branch'); g('config', 'user.email', 't@example.invalid'); g('config', 'user.name', 't'); g('config', 'commit.gpgsign', 'false')
    g('add', '-A'); g('commit', '-q', '-m', 'init', '--no-verify')
  }
  const cli = (args: string[], env: Record<string, string>) => spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8', env: { ...process.env, ...env, NODE_TEST_CONTEXT: undefined } as NodeJS.ProcessEnv, timeout: 60_000,
  })

  it('--dry-run prints the JSON plan and writes nothing; --help exits 0; missing flags exit 2', () => {
    const s = setup()
    try {
      const r = cli(['--worktree', s.worktree, '--base', 'main', '--bypass-id', BYPASS, '--max-rounds', '3', '--dry-run'], { KOVO_REDBLUE_LOG_DIR: s.logDir })
      assert.equal(r.status, 0, r.stderr)
      const plan = JSON.parse(r.stdout) as Record<string, unknown> & { fuzzGate: { args: string[] }; reviewer: { args: string[] }; approvalGates: string[] }
      assert.equal(plan.maxRounds, 3)
      assert.equal(plan.fuzzTestExists, true)
      assert.deepEqual(plan.fuzzGate.args, ['--test', 'tests/kernel-adversarial-fuzz.test.ts'])
      assert.ok(plan.reviewer.args.includes('--tier') && plan.reviewer.args.includes('standard') && plan.reviewer.args.includes('implement'))
      assert.ok(plan.approvalGates.some(g => g.includes('check-kernel-review.ts --base main')))
      assert.equal(existsSync(s.logDir), false, 'dry-run writes nothing')
      assert.equal(cli(['--help'], {}).status, 0)
      const bad = cli(['--worktree', s.worktree], {})
      assert.equal(bad.status, 2)
      assert.match(bad.stderr, /--base is required/)
    } finally { s.cleanup() }
  })

  it('KOVO_REDBLUE_DISPATCH_BIN mock: red fuzz -> author fix -> green -> reviewer exit 42 -> CLI exits 42 with one DONE line', () => {
    const s = setup()
    try {
      writeFileSync(join(s.worktree, 'tests', 'fuzz.test.ts'), "import test from 'node:test'\nimport assert from 'node:assert'\ntest('fuzz', () => assert.equal(1, 2))\n")
      gitInit(s.worktree)
      const bin = join(s.root, 'mock-dispatch.mjs')
      writeFileSync(bin, [
        "import { writeFileSync, appendFileSync } from 'node:fs'",
        `appendFileSync(${JSON.stringify(join(s.root, 'roles.log'))}, process.env.KOVO_REDBLUE_ROLE + '\\n')`,
        "if (process.env.KOVO_REDBLUE_ROLE === 'author') {",
        "  writeFileSync('tests/fuzz.test.ts', \"import test from 'node:test'\\ntest('fuzz', () => {})\\n\")",
        "  console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')",
        '} else {',
        "  console.log('[dispatch-worker] DONE status=handoff exit=42 mode=implement')",
        "  console.log('handoff: ' + process.cwd() + '/.kovo-handoff.json reason=safety_stops')",
        '  process.exitCode = 42',
        '}',
      ].join('\n'))
      const r = cli(['--worktree', s.worktree, '--base', 'HEAD', '--bypass-id', BYPASS, '--fuzz-test', 'tests/fuzz.test.ts'],
        { KOVO_REDBLUE_DISPATCH_BIN: bin, KOVO_REDBLUE_LOG_DIR: s.logDir })
      assert.equal(r.status, 42, `${r.stdout}\n${r.stderr}`)
      const lines = r.stdout.trim().split('\n')
      assert.match(lines[0]!, /^\[kernel-redblue\] DONE status=handoff exit=42 rounds=1 head=[0-9a-f]{7,} log=\S+loop\.jsonl$/)
      assert.ok(lines.length <= 11)
      assert.deepEqual(readFileSync(join(s.root, 'roles.log'), 'utf8').trim().split('\n'), ['author', 'reviewer'], 'fuzz fix precedes round 1 review')
      const runDir = join(s.logDir, readdirSync(s.logDir)[0]!)
      assert.ok(existsSync(join(runDir, 'review-r1.prompt.md')) && existsSync(join(runDir, 'author-r1-fuzzfix0.prompt.md')))
    } finally { s.cleanup() }
  })
})
