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

import { withEnv } from './helpers/with-env.ts'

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
 * reviewed range touches src/bad.ts) | shard (one finding per file in this shard's diff: P0 R1 for *p0* files,
 * else P1 R8, plus a P1 duplicated across every shard) | shardfail (shard mode, but shard 2 crashes).
 * Records every invocation (mode + KOVO_REVIEW_SHARD) in STUB_CALLS so tests can assert skips and fan-out.
 */
const STUB_SRC = `import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const mode = process.env.STUB_MODE
if (process.env.STUB_CALLS) appendFileSync(process.env.STUB_CALLS, mode + ' ' + process.env.KOVO_REVIEW_SHARD + '\\n')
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
else if (mode === 'shard' || mode === 'shardfail') {
  if (mode === 'shardfail' && process.env.KOVO_REVIEW_SHARD.startsWith('2/')) process.exit(4)
  const prompt = readFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, 'utf8')
  const files = [...prompt.matchAll(/^diff --git a\\/(\\S+) /gm)].map((m) => m[1])
  const findings = files.map((file) => f(file.includes('p0') ? 'P0' : 'P1', file.includes('p0') ? 'R1' : 'R8', file))
  findings.push({ severity: 'P1', ruleId: 'R7', file: 'src/shared.ts', line: 1, proof: 'cross-shard duplicate' })
  out(findings.some((x) => x.severity === 'P0') ? 'BLOCK' : 'PASS', findings)
}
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
  test('reviewer runs with no turn cap under a per-shard stall watchdog + runaway ceiling', () => {
    assert.equal(odr.DEFAULT_TIMEOUT_SEC, 1800)
    assert.equal(odr.DEFAULT_STALL_SEC, 300)
    assert.deepEqual(odr.parseArgs(['--base', 'x']), { ...odr.parseArgs(['--base', 'x']), timeoutSec: 1800, stallSec: 300 })
    assert.equal(odr.parseArgs(['--base', 'x', '--stall-sec', '7']).stallSec, 7)
    assert.throws(() => odr.parseArgs(['--base', 'x', '--stall-sec', '0']), /--stall-sec must be a positive number/)
    const args: string[] = odr.claudeReviewArgs()
    assert.equal(args.includes('--max-turns'), false)
    assert.equal(odr.REVIEWER_MAX_TURNS, undefined)
    assert.equal(args[args.indexOf('--output-format') + 1], 'stream-json')
    assert.ok(args.includes('-p') && args.includes('--safe-mode') && args.includes('--verbose'))
  })

  /** `n` lines of exported constants: ~`n * 30` bytes of `-U2` diff. */
  const bigFile = (tag: string, n: number) => Array.from({ length: n }, (_, i) => `export const ${tag}${i} = ${i}`).join('\n') + '\n'

  test('diffs <= the shard ceiling review as ONE holistic shard with no excerpt notice', (t) => {
    const env = setup(t)
    const head = env.commit({ 'src/a-small.ts': 'export const s = 1\n', 'src/b-mid.ts': bigFile('m', 1200), 'src/c-after.ts': 'export const c = 1\n', 'tests/t.test.ts': 'x\n' }, 'wide')
    const files: string[] = odr.changedProdFiles(env.repo, env.base, head)
    assert.deepEqual(files, ['src/a-small.ts', 'src/b-mid.ts', 'src/c-after.ts'])
    assert.equal(odr.MAX_PROMPT_DIFF_BYTES, 280 * 1024)
    const shards = odr.collectDiffShards(env.repo, env.base, head, files)
    assert.equal(shards.length, 1)
    const [d] = shards
    assert.ok(d.diffBytes > 28 * 1024 && d.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES, `diff ${d.diffBytes}B`)
    assert.equal(d.totalDiffBytes, d.diffBytes)
    assert.deepEqual(d.files, files)
    assert.deepEqual(d.truncatedFiles, [])
    const prompt: string = odr.buildPrompt({ base: env.base, head, files, diffStat: odr.collectDiffStat(env.repo, env.base, head), ...d })
    assert.doesNotMatch(prompt, /DIFF EXCERPT|REVIEW SHARD/)
    assert.match(prompt, /tests\/t\.test\.ts/, 'diff stat covers the whole range')
    assert.doesNotMatch(prompt, /SPEED CONTRACT|turns?, then you are cut off|IMMEDIATELY/)
    assert.match(prompt, /VERIFICATION CONTRACT \(full depth, no turn budget\)/)
    assert.match(prompt, /EXHAUSTIVE CONTRACT/)
    assert.match(prompt, /Check EVERY rule R1-R8 against EVERY file/)
    assert.match(prompt, /Production diff \(-U2\)/)
    for (const f of files) assert.match(d.diff, new RegExp(`^diff --git a/${f} `, 'm'))
  })

  test('planDiffShards packs subsystem-coherent file-boundary shards and never drops a file', () => {
    const fd = (file: string, kb: number) => {
      const diff = `diff --git a/${file} b/${file}\n${'+x\n'.repeat(Math.floor((kb * 1024 - 40) / 3))}`
      return { file, diff, bytes: Buffer.byteLength(diff) }
    }
    const input = [
      fd('scripts/s.ts', 20),
      fd('src/server/a/x.ts', 150), fd('src/server/a/y.ts', 100),
      fd('src/server/b/w.ts', 100), fd('src/server/b/z.ts', 120),
    ]
    const shards = odr.planDiffShards(input)
    assert.deepEqual(shards.map((s: { files: string[] }) => s.files), [
      ['scripts/s.ts'],
      ['src/server/a/x.ts', 'src/server/a/y.ts'],
      ['src/server/b/w.ts', 'src/server/b/z.ts'],
    ])
    for (const s of shards) {
      assert.ok(s.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES, `${s.files} ${s.diffBytes}B`)
      assert.deepEqual(s.truncatedFiles, [])
      assert.equal(s.diff, input.filter((x) => s.files.includes(x.file)).map((x) => x.diff).join(''), 'whole files in path order')
    }
    assert.deepEqual(odr.planDiffShards([]), [{ files: [], diff: '', truncatedFiles: [], diffBytes: 0, totalDiffBytes: 0, fileDiffs: [] }])
  })

  test('only a single file whose own diff exceeds the shard ceiling becomes an excerpt in its own shard', (t) => {
    const env = setup(t)
    const head = env.commit(
      { 'src/a-small.ts': 'export const s = 1\n', 'src/b-huge.ts': bigFile('v', 12000), 'src/c-after.ts': 'export const c = 1\n' },
      'huge',
    )
    const files: string[] = odr.changedProdFiles(env.repo, env.base, head)
    const shards = odr.collectDiffShards(env.repo, env.base, head, files)
    assert.equal(shards.length, 2)
    const huge = shards.find((s: { files: string[] }) => s.files.includes('src/b-huge.ts'))
    const rest = shards.find((s: { files: string[] }) => !s.files.includes('src/b-huge.ts'))
    assert.deepEqual(huge.files, ['src/b-huge.ts'])
    assert.deepEqual(huge.truncatedFiles, ['src/b-huge.ts'])
    assert.ok(huge.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES && huge.totalDiffBytes > odr.MAX_PROMPT_DIFF_BYTES)
    assert.match(huge.diff, /\n\[\.\.\. src\/b-huge\.ts: diff excerpt, \d+ bytes exceed the 286720-byte per-file cap \.\.\.\]\n$/)
    assert.deepEqual(rest.files, ['src/a-small.ts', 'src/c-after.ts'], 'small files are never dropped behind a big one')
    assert.deepEqual(rest.truncatedFiles, [])
    const prompt: string = odr.buildPrompt({ base: env.base, head, allFiles: files, shardIndex: 2, shardCount: 2, ...huge })
    assert.match(prompt, /DIFF EXCERPT: showing \d+ of \d+ bytes/)
    assert.match(prompt, /REVIEW SHARD 2 of 2: this review covers ONLY the 1 file/)
    assert.match(prompt, /Changed production files \(3\)/)
  })

  test('a multi-subsystem diff over the ceiling fans out one shard per subsystem and merges every finding', (t) => {
    const env = setup(t)
    env.commit(
      {
        'src/alpha/a-p0.ts': bigFile('a', 6000),
        'src/beta/b-ok.ts': bigFile('b', 6000),
        'src/gamma/c-p0.ts': bigFile('c', 6000),
        'src/delta/d-ok.ts': bigFile('d', 6000),
      },
      'wide',
    )
    const r = env.run('shard')
    assert.equal(r.code, 1, r.stderr)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.equal(r.out.reviewerVerdict, 'BLOCK')
    assert.equal(r.out.shards, 4, 'one ~165 KB subsystem per shard')
    assert.deepEqual(env.stubCalls().sort(), ['shard 1/4', 'shard 2/4', 'shard 3/4', 'shard 4/4'])
    const key = (f: { severity: string; ruleId: string; file: string }) => `${f.severity} ${f.ruleId} ${f.file}`
    assert.deepEqual(r.out.findings.map(key).sort(), [
      'P0 R1 src/alpha/a-p0.ts', 'P0 R1 src/gamma/c-p0.ts', 'P1 R7 src/shared.ts', 'P1 R8 src/beta/b-ok.ts', 'P1 R8 src/delta/d-ok.ts',
    ])
    assert.deepEqual(r.out.blocking.map(key).sort(), ['P0 R1 src/alpha/a-p0.ts', 'P0 R1 src/gamma/c-p0.ts'])
    assert.deepEqual(
      env
        .queue()
        .map((e: { type: string; file: string }) => `${e.type} ${e.file}`)
        .sort(),
      ['P1_FINDING src/beta/b-ok.ts', 'P1_FINDING src/delta/d-ok.ts', 'P1_FINDING src/shared.ts'],
    )
  })

  test('a failed shard degrades only its files; surviving shard findings are kept and P0 still blocks', (t) => {
    const env = setup(t)
    env.commit({ 'src/a/a-ok.ts': bigFile('a', 6000), 'src/b/b-ok.ts': bigFile('b', 6000), 'src/c/c-ok.ts': bigFile('c', 6000) }, 'wide')
    const r = env.run('shardfail')
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.shards, 3, '~165 KB subsystems: no two fit one shard')
    assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
    assert.equal(r.out.reason, 'shard 2/3 (src/b/b-ok.ts): reviewer exit 4')
    assert.deepEqual(r.out.findings.map((f: { file: string }) => f.file).sort(), ['src/a/a-ok.ts', 'src/c/c-ok.ts', 'src/shared.ts'])
    const degraded = env.queue().filter((e: { type: string }) => e.type === 'DEGRADED_ASYNC')
    assert.deepEqual(degraded.map((e: { files: string[] }) => e.files), [['src/b/b-ok.ts']])
    const env2 = setup(t)
    env2.commit({ 'src/a/a-p0.ts': bigFile('a', 6000), 'src/b/b-ok.ts': bigFile('b', 6000), 'src/c/c-ok.ts': bigFile('c', 6000) }, 'wide')
    const r2 = env2.run('shardfail')
    assert.equal(r2.code, 1, 'a confirmed P0 in a healthy shard blocks despite the failed shard')
    assert.equal(r2.out.verdict, 'BLOCK')
    assert.deepEqual(r2.out.blocking.map((f: { file: string }) => f.file), ['src/a/a-p0.ts'])
    assert.deepEqual(
      env2
        .queue()
        .filter((e: { type: string }) => e.type === 'DEGRADED_ASYNC')
        .map((e: { files: string[] }) => e.files),
      [['src/b/b-ok.ts']],
    )
  })

  test('mergeShardFindings dedupes across shards and keeps the stronger severity', () => {
    const f = (severity: string, ruleId: string, file: string, line: number | null, proof = 'p') => ({
      severity,
      ruleId,
      file,
      line,
      proof,
    })
    const merged = odr.mergeShardFindings([
      [f('P1', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan x')],
      [f('P0', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan y'), f('P0', 'R1', 'src/b.ts', null, 'orphan x')],
    ])
    assert.deepEqual(merged, [f('P0', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan x'), f('P0', 'R1', 'src/b.ts', null, 'orphan y')])
  })
})

describe('merge-batch parallel Opus review', () => {
  const withStub = (t: TestContext, stub: string, mode: string, calls: string) => {
    const env = withEnv({ KOVO_OPUS_REVIEW_CMD: `node ${stub}`, STUB_MODE: mode, STUB_CALLS: calls })
    t.after(() => env[Symbol.dispose]())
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
    using _env = withEnv({ KOVO_NO_OPUS_REVIEW: '1' })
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
