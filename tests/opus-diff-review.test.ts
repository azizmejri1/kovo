/**
 * scripts/opus-diff-review.mjs — 8-Rule Opus seam gate — and its parallel wiring in scripts/merge-batch.mjs.
 * Hermetic: temp git repos + KOVO_OPUS_REVIEW_CMD reviewer stubs; zero network, no claude binary.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const WAVE_SCRIPT = join(REPO_ROOT, 'scripts', 'wave-post-review.mjs')
const odr = await import(pathToFileURL(SCRIPT).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'odr-test', GIT_AUTHOR_EMAIL: 'odr@test.local',
  GIT_COMMITTER_NAME: 'odr-test', GIT_COMMITTER_EMAIL: 'odr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
}

/**
 * Reviewer stub. STUB_MODE: pass | p0 | p1 | r2 | crash | hang | garbage | blame (BLOCK only when the
 * reviewed range touches src/bad.ts). Records every invocation in STUB_CALLS so tests can assert skips.
 */
const STUB_SRC = `import { appendFileSync, existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const mode = process.env.STUB_MODE
if (process.env.STUB_CALLS) appendFileSync(process.env.STUB_CALLS, mode + '\\n')
if (!existsSync(process.env.KOVO_REVIEW_PROMPT_FILE || '')) { console.log('{"verdict":"PASS","findings":[]} no prompt'); process.exit(0) }
const f = (severity, ruleId, file) => ({ severity, ruleId, file, line: 3, proof: 'stub proof' })
const out = (verdict, findings) => console.log(JSON.stringify({ verdict, findings }))
if (mode === 'pass') out('PASS', [])
else if (mode === 'p0') out('BLOCK', [f('P0', 'R1', 'src/feature.ts')])
else if (mode === 'p1') out('PASS', [f('P1', 'R8', 'src/feature.ts'), f('P0', 'r8', 'src/feature.ts')])
else if (mode === 'r2') console.log('\`\`\`json\\n' + JSON.stringify({ verdict: 'BLOCK', findings: [f('P0', 'R2', 'src/feature.ts')] }) + '\\n\`\`\`')
else if (mode === 'crash') process.exit(3)
else if (mode === 'hang') setTimeout(() => {}, 60_000)
else if (mode === 'garbage') console.log('I think this looks fine!')
else if (mode === 'blame') {
  const files = execFileSync('git', ['diff', '--name-only', process.env.KOVO_REVIEW_BASE, process.env.KOVO_REVIEW_HEAD], { encoding: 'utf8' })
  if (files.split('\\n').includes('src/bad.ts')) out('BLOCK', [f('P0', 'R3', 'src/bad.ts')])
  else out('PASS', [])
}
`

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-odr-repo-'))
  const aux = mkdtempSync(join(tmpdir(), 'kovo-odr-aux-'))
  t.after(() => { rmSync(repo, { recursive: true, force: true }); rmSync(aux, { recursive: true, force: true }) })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) { mkdirSync(dirname(join(repo, f)), { recursive: true }); writeFileSync(join(repo, f), c) }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({ 'README.md': 'base\n', 'src/keep.ts': 'export const keep = 1\n' }, 'base')
  const stub = join(aux, 'stub.mjs')
  writeFileSync(stub, STUB_SRC)
  const queueFile = join(aux, 'state', 'review-queue.json')
  const calls = join(aux, 'calls.txt')
  const run = (mode: string, extra: string[] = []) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--base', base, '--cwd', repo, '--queue-file', queueFile, '--json', ...extra], {
      encoding: 'utf8', env: { ...GIT_ENV, KOVO_OPUS_REVIEW_CMD: `node ${stub}`, STUB_MODE: mode, STUB_CALLS: calls },
    })
    return { code: r.status, out: JSON.parse(r.stdout.trim()), stderr: r.stderr }
  }
  const queue = () => (existsSync(queueFile) ? JSON.parse(readFileSync(queueFile, 'utf8')).entries : [])
  const stubCalls = () => (existsSync(calls) ? readFileSync(calls, 'utf8').split('\n').filter(Boolean) : [])
  return { repo, aux, base, git, commit, run, queue, queueFile, stub, stubCalls }
}

describe('opus-diff-review CLI', () => {
  test('pure test/docs diff fast-skips without invoking the reviewer', (t) => {
    const env = setup(t)
    env.commit({ 'tests/x.test.ts': 'test\n', 'docs/a.md': 'doc\n', 'scripts/README.md': 'doc\n', 'scripts/baseline.json': '{}\n' }, 'tests + docs')
    const r = env.run('crash')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.skipped, true)
    assert.equal(r.out.reason, 'no_prod_files')
    assert.deepEqual(r.out.findings, [])
    assert.deepEqual(r.out.overrides, [])
    assert.ok(r.out.elapsedMs < 100, `skip took ${r.out.elapsedMs}ms`)
    assert.deepEqual(env.stubCalls(), [])
    assert.deepEqual(env.queue(), [])
  })

  test('un-overridden P0 finding blocks with exit 1', (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const r = env.run('p0')
    assert.equal(r.code, 1)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.deepEqual(r.out.files, ['src/feature.ts'])
    assert.equal(r.out.blocking.length, 1)
    assert.equal(r.out.blocking[0].ruleId, 'R1')
    assert.equal(r.out.blocking[0].overridden, false)
  })

  test('P1 findings pass and append to the queue; R8 is always advisory', (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const r = env.run('p1')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.deepEqual(r.out.findings.map((f: { severity: string }) => f.severity), ['P1', 'P1'])
    const q = env.queue()
    assert.equal(q.length, 2)
    for (const e of q) { assert.equal(e.type, 'P1_FINDING'); assert.equal(e.ruleId, 'R8'); assert.equal(e.base, env.base) }
  })

  test('Review-override trailer downgrades the matching rule and records an audit entry', (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature\n\nReview-override: r2 protocol framing parser')
    const r = env.run('r2')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.findings[0].overridden, true)
    assert.equal(r.out.findings[0].overrideReason, 'protocol framing parser')
    assert.deepEqual(r.out.overrides.map((o: { ruleId: string }) => o.ruleId), ['R2'])
    const q = env.queue()
    assert.equal(q.length, 1)
    assert.equal(q[0].type, 'OVERRIDE')
    assert.equal(q[0].ruleId, 'R2')
  })

  test('placeholder or too-short override reasons fail closed', (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature\n\nReview-override: R2 tbd\nReview-override: R2 <reason>\nReview-override: R1 protocol framing parser')
    const r = env.run('r2')
    assert.equal(r.code, 1)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.deepEqual(r.out.overrides, [])
    assert.match(r.stderr, /ignoring Review-override R2/)
  })

  for (const [mode, reason] of [['hang', /timeout/], ['crash', /exit 3/], ['garbage', /malformed reviewer output/]] as const) {
    test(`${mode} reviewer degrades to DEGRADED_ASYNC (exit 0) and queues it`, (t) => {
      const env = setup(t)
      env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
      const t0 = Date.now()
      const r = env.run(mode, ['--timeout-sec', '0.5'])
      assert.ok(Date.now() - t0 < 5000, 'never waits on a hung reviewer')
      assert.equal(r.code, 0)
      assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
      assert.match(r.out.reason, reason)
      const q = env.queue()
      assert.equal(q.length, 1)
      assert.equal(q[0].type, 'DEGRADED_ASYNC')
      assert.match(q[0].reason, reason)
      assert.ok(q[0].head && q[0].base && q[0].ts)
    })
  }

  test('usage errors exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--base <sha> is required/)
  })
})

describe('opus-diff-review helpers', () => {
  test('isProdFile scopes to src/worker/scripts minus tests, docs and script JSON', () => {
    for (const f of ['src/server/a.ts', 'worker/x.mjs', 'scripts/merge-batch.mjs', 'src/data/table.json', 'worker/package-lock.json']) assert.equal(odr.isProdFile(f), true, f)
    for (const f of ['tests/a.test.ts', 'src/skills/a.md', 'scripts/baseline.json', 'docs/a.ts', 'README.md', 'benchmarks/x.ts']) assert.equal(odr.isProdFile(f), false, f)
  })

  test('parseReviewOutput unwraps the claude json envelope and rejects model downgrades', () => {
    const inner = JSON.stringify({ verdict: 'BLOCK', findings: [{ severity: 'p0', ruleId: 'r6', file: '/wt/src/a.ts', line: 9, proof: 'catch erases error' }] })
    const ok = odr.parseReviewOutput(JSON.stringify({ type: 'result', is_error: false, result: `\`\`\`json\n${inner}\n\`\`\``, modelUsage: { 'claude-opus-5-5': {} } }), { cwd: '/wt' })
    assert.deepEqual(ok.findings, [{ severity: 'P0', ruleId: 'R6', file: 'src/a.ts', line: 9, proof: 'catch erases error' }])
    assert.throws(() => odr.parseReviewOutput(JSON.stringify({ result: inner, modelUsage: { 'claude-sonnet-5-5': {} } })), /model-mismatch/)
    assert.throws(() => odr.parseReviewOutput(JSON.stringify({ result: inner, is_error: true })), /error envelope/)
    assert.throws(() => odr.parseReviewOutput('{"verdict":"PASS","findings":[{"severity":"P0","ruleId":"R9"}]}'), /invalid ruleId/)
    assert.throws(() => odr.parseReviewOutput('{"verdict":"MAYBE","findings":[]}'), /missing verdict/)
  })

  test('appendQueue keeps a bounded history', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-odr-q-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'nested', 'q.json')
    odr.appendQueue(file, Array.from({ length: 300 }, (_, i) => ({ type: 'P1_FINDING', i })))
    odr.appendQueue(file, Array.from({ length: 300 }, (_, i) => ({ type: 'P1_FINDING', i: 300 + i })))
    const entries = JSON.parse(readFileSync(file, 'utf8')).entries
    assert.equal(entries.length, odr.QUEUE_MAX_ENTRIES)
    assert.equal(entries.at(-1).i, 599)
    assert.equal(entries[0].i, 600 - odr.QUEUE_MAX_ENTRIES)
    assert.equal(existsSync(`${file}.lock`), false)
  })
})

/** Parse a JSON artifact (queue file) written by the scripts under test. */
const readJson = (path: string) => JSON.parse(readFileSync(path, 'utf8'))

describe('opus-diff-review shared review queue', () => {
  const qdir = (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-odr-sq-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  test('normalizeReviewQueue canonicalizes legacy and partial shapes and rejects non-queues', () => {
    assert.deepEqual(odr.normalizeReviewQueue([{ a: 1 }]), { version: 1, entries: [{ a: 1 }], waves: [] })
    assert.deepEqual(odr.normalizeReviewQueue({ entries: [{ a: 1 }] }), { version: 1, entries: [{ a: 1 }], waves: [] })
    assert.deepEqual(odr.normalizeReviewQueue({ version: 1, waves: [{ w: 1 }] }), { version: 1, entries: [], waves: [{ w: 1 }] })
    assert.deepEqual(odr.normalizeReviewQueue({}), { version: 1, entries: [], waves: [] })
    for (const bad of [null, 'x', 3, true, { entries: {} }, { waves: 'w' }]) assert.throws(() => odr.normalizeReviewQueue(bad), odr.ReviewQueueFormatError)
  })

  test('appendQueue preserves waves, upgrades a legacy bare array, and bounds waves', (t) => {
    const dir = qdir(t)
    const file = join(dir, 'q.json')
    writeFileSync(file, JSON.stringify({ version: 1, waves: Array.from({ length: odr.QUEUE_MAX_WAVES + 5 }, (_, i) => ({ wave: `w${i}` })) }))
    odr.appendQueue(file, [{ type: 'P1_FINDING', i: 1 }])
    let q = JSON.parse(readFileSync(file, 'utf8'))
    assert.deepEqual(Object.keys(q).sort(), ['entries', 'version', 'waves'])
    assert.deepEqual(q.entries, [{ type: 'P1_FINDING', i: 1 }])
    assert.equal(q.waves.length, odr.QUEUE_MAX_WAVES)
    assert.equal(q.waves.at(-1).wave, `w${odr.QUEUE_MAX_WAVES + 4}`)
    writeFileSync(file, JSON.stringify([{ type: 'DEGRADED_ASYNC', legacy: true }]))
    odr.appendQueue(file, [{ type: 'OVERRIDE' }])
    q = JSON.parse(readFileSync(file, 'utf8'))
    assert.deepEqual(q, { version: 1, entries: [{ type: 'DEGRADED_ASYNC', legacy: true }, { type: 'OVERRIDE' }], waves: [] })
  })

  test('appendQueue refuses a corrupt queue without throwing or clobbering it', (t) => {
    const dir = qdir(t)
    for (const raw of ['not json', '"a string"', '{"entries":{}}']) {
      const file = join(dir, 'q.json')
      writeFileSync(file, raw)
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', `import(${JSON.stringify(pathToFileURL(SCRIPT).href)}).then((m) => { m.appendQueue(${JSON.stringify(file)}, [{ type: 'P1_FINDING' }]) })`], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      assert.match(r.stderr, /not a valid queue file .*refusing to overwrite, 1 audit entry not recorded/)
      assert.equal(readFileSync(file, 'utf8'), raw)
      assert.equal(existsSync(`${file}.lock`), false)
    }
  })

  test('wave-post-review -> opus-diff-review -> wave-post-review share one --queue-file and keep both histories', (t) => {
    const env = setup(t)
    env.commit({ 'scripts/kernel-manifest.json': '{"version":1,"files":[]}\n', 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const wave = () => {
      const r = spawnSync(process.execPath, [WAVE_SCRIPT, '--base', env.base, '--root', env.repo, '--queue-file', env.queueFile, '--json'], {
        encoding: 'utf8', env: { ...GIT_ENV, KOVO_WAVE_REVIEW_DISPATCH_CMD: 'true', KOVO_WAVE_REVIEW_WORK_DIR: env.aux },
      })
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout.trim())
    }
    assert.equal(wave().status, 'INCOMPLETE')
    const r = env.run('p1')
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'PASS')
    assert.doesNotMatch(r.stderr, /refusing/)
    let q = readJson(env.queueFile)
    assert.equal(q.version, 1)
    assert.equal(q.waves.length, 1, 'opus-diff-review preserved the wave written first')
    assert.deepEqual(q.entries.map((e: { type: string }) => e.type), ['P1_FINDING', 'P1_FINDING'])
    wave()
    q = readJson(env.queueFile)
    assert.equal(q.waves.length, 2)
    assert.equal(q.entries.length, 2, 'wave-post-review preserved the gate entries')
  })
})

describe('opus-diff-review prompt budget', () => {
  test('reviewer runs turn-capped with the raised default timeout', () => {
    assert.equal(odr.DEFAULT_TIMEOUT_SEC, 120)
    assert.equal(odr.parseArgs(['--base', 'x']).timeoutSec, 120)
    const args: string[] = odr.claudeReviewArgs()
    assert.equal(args[args.indexOf('--max-turns') + 1], String(odr.REVIEWER_MAX_TURNS))
    assert.equal(odr.REVIEWER_MAX_TURNS, 4)
    assert.ok(args.includes('-p') && args.includes('--safe-mode'))
  })

  test('inline -U2 diff is capped at 28 KB on a line boundary with an explicit truncation notice', (t) => {
    const env = setup(t)
    const big = Array.from({ length: 3000 }, (_, i) => `export const v${i} = ${i}`).join('\n') + '\n'
    const head = env.commit({ 'src/a-small.ts': 'export const s = 1\n', 'src/b-big.ts': big, 'src/c-after.ts': 'export const c = 1\n', 'tests/t.test.ts': 'x\n' }, 'wide')
    const files: string[] = odr.changedProdFiles(env.repo, env.base, head)
    assert.deepEqual(files, ['src/a-small.ts', 'src/b-big.ts', 'src/c-after.ts'])
    const d = odr.collectDiff(env.repo, env.base, head, files)
    assert.ok(d.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES && odr.MAX_PROMPT_DIFF_BYTES === 28 * 1024, `diff ${d.diffBytes}B`)
    assert.ok(d.totalDiffBytes > d.diffBytes)
    assert.deepEqual(d.truncatedFiles, ['src/b-big.ts', 'src/c-after.ts'])
    assert.match(d.diff, /^\+export const s = 1$/m, 'small file shown whole')
    assert.match(d.diff, /\n\[\.\.\. src\/b-big\.ts: diff truncated \.\.\.\]\n$/, 'cut on a line boundary with a marker')
    assert.doesNotMatch(d.diff, /c-after/)
    const prompt: string = odr.buildPrompt({ base: env.base, head, files, diffStat: odr.collectDiffStat(env.repo, env.base, head), ...d })
    assert.match(prompt, /DIFF TRUNCATED: showing \d+ of \d+ bytes/)
    assert.match(prompt, /- src\/c-after\.ts/)
    assert.match(prompt, /tests\/t\.test\.ts/, 'diff stat covers the whole range')
    assert.match(prompt, /hard limit: 4 turns/)
    assert.match(prompt, /emit your JSON verdict IMMEDIATELY/)
    assert.match(prompt, /Production diff \(-U2\)/)
    const small = odr.collectDiff(env.repo, env.base, head, ['src/a-small.ts'])
    assert.deepEqual(small.truncatedFiles, [])
    assert.doesNotMatch(odr.buildPrompt({ base: env.base, head, files: ['src/a-small.ts'], ...small }), /DIFF TRUNCATED/)
  })
})

describe('merge-batch parallel Opus review', () => {
  const withStub = (t: TestContext, stub: string, mode: string, calls: string) => {
    const saved = { cmd: process.env.KOVO_OPUS_REVIEW_CMD, mode: process.env.STUB_MODE, calls: process.env.STUB_CALLS }
    process.env.KOVO_OPUS_REVIEW_CMD = `node ${stub}`
    process.env.STUB_MODE = mode
    process.env.STUB_CALLS = calls
    t.after(() => {
      for (const [k, v] of [['KOVO_OPUS_REVIEW_CMD', saved.cmd], ['STUB_MODE', saved.mode], ['STUB_CALLS', saved.calls]] as const) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v
      }
    })
  }
  const branchRepo = (t: TestContext, branches: Record<string, Record<string, string>>) => {
    const env = setup(t)
    for (const [name, files] of Object.entries(branches)) { env.git('checkout', '-q', '-b', name, 'main'); env.commit(files, `work on ${name}`) }
    env.git('checkout', '-q', 'main')
    return env
  }
  const run = (env: ReturnType<typeof setup>, branches: string[], deps: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) =>
    mb.runMergeBatch({ repo: env.repo, branches, base: 'main', remoteGate: 'off', stateDir: join(env.aux, 'state'), ...extra },
      { kernelReview: () => ({ ok: true }), skipSync: true, gate: async () => ({ ok: true, host: 'mock' }), ...deps })

  test('P0 ejects ONLY the blamed branch; the clean sibling still lands', async (t) => {
    const env = branchRepo(t, { good: { 'src/good.ts': 'export const g = 1\n' }, bad: { 'src/bad.ts': 'export const b = 1\n' } })
    withStub(t, env.stub, 'blame', join(env.aux, 'calls.txt'))
    const s = await run(env, ['good', 'bad'])
    assert.deepEqual(s.merged, ['good'])
    const byName = Object.fromEntries(s.results.map((r: { branch: string }) => [r.branch, r]))
    assert.equal(byName.bad.status, 'BLOCKED_OPUS_REVIEW')
    assert.match(byName.bad.note, /R3 src\/bad\.ts:3/)
    assert.match(byName.good.note, /opus=PASS/)
    assert.deepEqual(s.opusFindings.map((f: { branch: string }) => f.branch), ['bad'])
    assert.equal(s.opusFindings[0].findings[0].ruleId, 'R3')
    assert.equal(s.gateCalls, 2)
    const main = env.git('rev-parse', 'main')
    assert.equal(spawnSync('git', ['cat-file', '-e', `${main}:src/good.ts`], { cwd: env.repo }).status, 0)
    assert.notEqual(spawnSync('git', ['cat-file', '-e', `${main}:src/bad.ts`], { cwd: env.repo }).status, 0)
    assert.match(mb.formatTable(s), /opus-review P0 findings: \[\{"branch":"bad"/)
  })

  test('unattributable P0 ejects the whole batch cleanly', async (t) => {
    const env = branchRepo(t, { a: { 'src/a.ts': '1\n' }, b: { 'src/b.ts': '2\n' } })
    const s = await run(env, ['a', 'b'], { opusReview: async () => ({ verdict: 'BLOCK', findings: [{ severity: 'P0', ruleId: 'R5', file: 'src/elsewhere.ts', overridden: false }] }) })
    assert.deepEqual(s.merged, [])
    for (const r of s.results) assert.equal(r.status, 'BLOCKED_OPUS_REVIEW')
  })

  test('review runs in parallel with the gate, once per branch, and DEGRADED_ASYNC still lands', async (t) => {
    const env = branchRepo(t, { a: { 'src/a.ts': '1\n' }, b: { 'src/b.ts': '2\n' } })
    let reviews = 0
    let overlap = false
    let gateRunning = false
    const gate = async () => { gateRunning = true; await new Promise((r) => setTimeout(r, 30)); gateRunning = false; return { ok: false, host: 'mock' } }
    const opusReview = async () => { reviews += 1; await new Promise((r) => setTimeout(r, 5)); overlap ||= gateRunning; return { verdict: 'DEGRADED_ASYNC', reason: 'timeout', findings: [] } }
    const s = await run(env, ['a', 'b'], { gate, opusReview })
    assert.equal(overlap, true)
    assert.equal(reviews, 1, 'bisect halves reuse the batch review')
    assert.deepEqual(s.failed, ['a', 'b'])
    const env2 = branchRepo(t, { c: { 'src/c.ts': '3\n' } })
    const s2 = await run(env2, ['c'], { opusReview })
    assert.match(s2.results[0].note, /opus=DEGRADED_ASYNC/)
    assert.deepEqual(s2.merged, ['c'])
  })

  test('--no-opus-review and KOVO_NO_OPUS_REVIEW=1 disable the review', async (t) => {
    assert.equal(mb.parseArgs(['x', '--no-opus-review']).opusReview, false)
    const env = branchRepo(t, { a: { 'src/a.ts': '1\n' } })
    const opusReview = () => { throw new Error('review must not run') }
    assert.deepEqual((await run(env, ['a'], { opusReview }, { opusReview: false })).merged, ['a'])
    const env2 = branchRepo(t, { b: { 'src/b.ts': '1\n' } })
    process.env.KOVO_NO_OPUS_REVIEW = '1'
    t.after(() => { delete process.env.KOVO_NO_OPUS_REVIEW })
    assert.deepEqual((await run(env2, ['b'], { opusReview })).merged, ['b'])
  })

  test('test-only batch fast-skips in-process without spawning the reviewer', async (t) => {
    const env = branchRepo(t, { a: { 'tests/a.test.ts': '1\n' } })
    const calls = join(env.aux, 'calls.txt')
    withStub(t, env.stub, 'crash', calls)
    const s = await run(env, ['a'])
    assert.deepEqual(s.merged, ['a'])
    assert.match(s.results[0].note, /opus=SKIP/)
    assert.equal(existsSync(calls), false)
  })
})
