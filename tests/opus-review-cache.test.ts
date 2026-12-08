/**
 * scripts/lib/opus-review-cache.mjs + its wiring in scripts/opus-diff-review.mjs: no turn cap, per-shard stall
 * watchdog vs runaway ceiling, subsystem-coherent shards, content-addressed verdict cache, stateful delta re-review.
 * Hermetic: temp git repos + KOVO_OPUS_REVIEW_CMD stubs + a temp KOVO_OPUS_REVIEW_CACHE_DIR; no claude binary.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const odr = await import(pathToFileURL(SCRIPT).href)
const cache = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'opus-review-cache.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'orc-test',
  GIT_AUTHOR_EMAIL: 'orc@test.local',
  GIT_COMMITTER_NAME: 'orc-test',
  GIT_COMMITTER_EMAIL: 'orc@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/**
 * Reviewer stub: copies every prompt into STUB_PROMPTS/<n>.md and logs KOVO_REVIEW_SHARD to STUB_CALLS. STUB_MODE
 * `pass` -> PASS; `p0` -> BLOCK with one P0 R1 on STUB_P0_FILE when that file's diff is in the prompt.
 */
const STUB_SRC = `import { appendFileSync, copyFileSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
const prompt = readFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, 'utf8')
appendFileSync(process.env.STUB_CALLS, process.env.KOVO_REVIEW_SHARD + '\\n')
copyFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, join(process.env.STUB_PROMPTS, readdirSync(process.env.STUB_PROMPTS).length + '.md'))
const target = process.env.STUB_P0_FILE || ''
const hit = process.env.STUB_MODE === 'p0' && prompt.includes('diff --git a/' + target + ' ')
const findings = hit ? [{ severity: 'P0', ruleId: 'R1', file: target, line: 1, proof: 'orphan export' }] : []
console.log(JSON.stringify({ verdict: hit ? 'BLOCK' : 'PASS', findings }))
`

/** `n` lines of exported constants: ~`n * 27` bytes of `-U2` diff. */
const bigFile = (tag: string, n: number) =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i} = ${i}`).join('\n') + '\n'

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-orc-repo-'))
  const aux = mkdtempSync(join(tmpdir(), 'kovo-orc-aux-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(aux, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({ 'README.md': 'base\n', 'src/keep.ts': 'export const keep = 1\n' }, 'base')
  const stub = join(aux, 'stub.mjs')
  writeFileSync(stub, STUB_SRC)
  const prompts = join(aux, 'prompts')
  mkdirSync(prompts)
  const calls = join(aux, 'calls.txt')
  const cacheDir = join(aux, 'cache')
  const run = (mode: string, { from = base, p0File = '' } = {}) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--base', from, '--cwd', repo, '--queue-file', join(aux, 'q.json'), '--json'],
      {
        encoding: 'utf8',
        env: {
          ...GIT_ENV,
          KOVO_OPUS_REVIEW_CMD: `node ${stub}`,
          KOVO_OPUS_REVIEW_CACHE_DIR: cacheDir,
          STUB_MODE: mode,
          STUB_CALLS: calls,
          STUB_PROMPTS: prompts,
          STUB_P0_FILE: p0File,
        },
      },
    )
    assert.ok(r.stdout.trim(), r.stderr)
    return { code: r.status, out: JSON.parse(r.stdout.trim()), stderr: r.stderr }
  }
  const stubCalls = () =>
    existsSync(calls) ? readFileSync(calls, 'utf8').split('\n').filter(Boolean) : []
  const lastPrompt = () =>
    readFileSync(join(prompts, `${readdirSync(prompts).length - 1}.md`), 'utf8')
  return { repo, base, git, commit, run, stubCalls, lastPrompt, cacheDir }
}

describe('reviewer depth: no turn cap, no speed contract', () => {
  test('claude argv carries no --max-turns and the reviewer prompt has no SPEED CONTRACT', t => {
    const args: string[] = odr.claudeReviewArgs()
    assert.equal(args.includes('--max-turns'), false)
    assert.ok(!args.some(a => /max-turns/.test(a)))
    assert.deepEqual(
      args.slice(args.indexOf('--output-format'), args.indexOf('--output-format') + 2),
      ['--output-format', 'stream-json'],
    )
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const r = env.run('pass')
    assert.equal(r.out.verdict, 'PASS')
    const prompt = env.lastPrompt()
    assert.doesNotMatch(prompt, /SPEED CONTRACT/)
    assert.doesNotMatch(prompt, /drop unconfirmed candidates|cut off|IMMEDIATELY/)
    assert.match(prompt, /VERIFICATION CONTRACT \(full depth, no turn budget\)/)
    assert.match(prompt, /PROVE or FALSIFY each candidate/)
  })
})

describe('per-shard stall watchdog vs runaway ceiling', () => {
  const review = (cmd: string, stallSec: number, ceilingSec: number) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-orc-wd-'))
    const promptFile = join(dir, 'p.md')
    writeFileSync(promptFile, 'prompt')
    const t0 = Date.now()
    return odr
      .runReviewer({
        cwd: dir,
        prompt: 'prompt',
        promptFile,
        base: 'b',
        head: 'h',
        stallSec,
        ceilingSec,
        env: { ...process.env, KOVO_OPUS_REVIEW_CMD: cmd },
      })
      .then((r: { ok: boolean; reason?: string; stdout?: string }) => {
        rmSync(dir, { recursive: true, force: true })
        return { ...r, ms: Date.now() - t0 }
      })
  }
  const VERDICT = `'{"verdict":"PASS","findings":[]}'`

  test('a silent reviewer is killed by the stall watchdog long before the ceiling', async () => {
    const r = await review('sleep 30', 0.3, 20)
    assert.equal(r.ok, false)
    assert.match(r.reason, /^timeout: stalled, no reviewer output for 0\.3s$/)
    assert.ok(r.ms < 5000, `${r.ms}ms`)
  })

  test('stdout or stderr output resets the stall watchdog: a slow but live reviewer completes', async () => {
    const live = `for i in 1 2 3 4 5 6 7 8; do echo tick >&2; sleep 0.15; done; for i in 1 2 3; do echo; sleep 0.15; done; echo ${VERDICT}`
    const r = await review(live, 0.5, 20)
    assert.equal(r.ok, true, r.reason)
    assert.ok(r.ms > 1000, `outlived the 0.5s stall window: ${r.ms}ms`)
    assert.deepEqual(odr.parseReviewOutput(r.stdout).findings, [])
  })

  test('a reviewer that keeps talking forever hits the runaway ceiling', async () => {
    const r = await review('while true; do echo chatter; sleep 0.05; done', 0.5, 1.2)
    assert.equal(r.ok, false)
    assert.match(r.reason, /^timeout: runaway ceiling of 1\.2s exceeded$/)
    assert.ok(r.ms >= 1100 && r.ms < 6000, `${r.ms}ms`)
  })

  test('stream-json frames are inspected live: final result text returned, a model downgrade rejected', async () => {
    const frame = (o: unknown) => `echo '${JSON.stringify(o)}'`
    const result = {
      type: 'result',
      subtype: 'success',
      is_error: false,
      result: '{"verdict":"PASS","findings":[]}',
    }
    const ok = await review(
      [
        frame({ type: 'system', subtype: 'init', model: 'claude-opus-5-5' }),
        frame({ ...result, modelUsage: { 'claude-opus-5-5': {} } }),
      ].join('; '),
      5,
      20,
    )
    assert.equal(ok.ok, true, ok.reason)
    assert.equal(ok.stdout, result.result)
    const bad = await review(
      [frame({ type: 'system', subtype: 'init', model: 'claude-sonnet-5-5' }), frame(result)].join(
        '; ',
      ),
      5,
      20,
    )
    assert.equal(bad.ok, false)
    assert.match(bad.reason, /^reviewer stream violation: /)
  })

  test('the watchdog clears both timers once disarmed', async () => {
    let fired = ''
    const wd = cache.armReviewWatchdog({
      child: { pid: 2 ** 22 + 1 },
      stallSec: 0.05,
      ceilingSec: 0.1,
      onTimeout: (r: string) => {
        fired = r
      },
    })
    wd.clear()
    await new Promise(r => setTimeout(r, 200))
    assert.equal(fired, '')
  })
})

describe('subsystem-coherent ~280 KB shards', () => {
  const fd = (file: string, kb: number) => ({
    file,
    diff: `diff --git a/${file} b/${file}\n${'+y\n'.repeat(Math.floor((kb * 1024) / 3))}`,
  })

  test('a normal multi-directory PR is ONE holistic shard', () => {
    const input = Array.from({ length: 24 }, (_, i) => fd(`src/server/mod${i % 6}/f${i}.ts`, 8))
    const shards = cache.planDiffShards(input)
    assert.equal(cache.SHARD_DIFF_BYTES, 280 * 1024)
    assert.equal(shards.length, 1)
    assert.equal(shards[0].files.length, 24)
  })

  test('a large PR splits along directory subtrees; no subsystem is torn across shards', () => {
    const input = [
      fd('src/server/verify/a.ts', 90),
      fd('src/server/verify/b.ts', 90),
      fd('src/server/verify/replay/c.ts', 60),
      fd('src/server/discovery/d.ts', 120),
      fd('src/server/discovery/e.ts', 100),
      fd('worker/w.ts', 40),
      fd('scripts/s.mjs', 30),
    ]
    const shards = cache.planDiffShards(input)
    assert.equal(shards.length, 3)
    const subsystems = shards.map((s: { files: string[] }) => [
      ...new Set(s.files.map(f => f.split('/').slice(0, 3).join('/'))),
    ])
    assert.deepEqual(subsystems, [
      ['scripts/s.mjs', 'worker/w.ts'],
      ['src/server/discovery'],
      ['src/server/verify'],
    ])
    for (const s of shards) assert.ok(s.diffBytes <= cache.SHARD_DIFF_BYTES)
    assert.deepEqual(
      shards.flatMap((s: { files: string[] }) => s.files).sort(),
      input.map(x => x.file).sort(),
      'never drops a file',
    )
  })
})

describe('content-addressed shard verdict cache', () => {
  const fds = [
    { file: 'src/a.ts', diff: 'diff a\n+1\n' },
    { file: 'src/b.ts', diff: 'diff b\n+2\n' },
  ]
  const base = { contractVersion: 'v1', reviewer: 'model:claude-opus-5-5' }

  test('key is canonical over file order and changes with the diff, contract version, or reviewer', () => {
    const k = cache.shardCacheKey({ fileDiffs: fds, ...base })
    assert.equal(cache.shardCacheKey({ fileDiffs: [...fds].reverse(), ...base }), k)
    assert.notEqual(
      cache.shardCacheKey({ fileDiffs: [fds[0], { ...fds[1], diff: 'diff b\n+3\n' }], ...base }),
      k,
    )
    assert.notEqual(cache.shardCacheKey({ fileDiffs: fds, ...base, contractVersion: 'v2' }), k)
    assert.notEqual(cache.shardCacheKey({ fileDiffs: fds, ...base, reviewer: 'stub:x' }), k)
    assert.match(odr.REVIEW_CONTRACT_VERSION, /^[0-9a-f]{16}$/)
  })

  test('only P0-free verdicts are stored; a hit is a fast single-file read; stub runs never touch the default cache', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-orc-cache-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const key = cache.shardCacheKey({ fileDiffs: fds, ...base })
    const p1 = { severity: 'P1', ruleId: 'R8', file: 'src/a.ts', line: 1, proof: 'creep' }
    assert.equal(
      cache.writeShardCache(dir, key, {
        parsed: { reviewerVerdict: 'BLOCK', findings: [{ ...p1, severity: 'P0', ruleId: 'R1' }] },
        files: ['src/a.ts'],
      }),
      false,
    )
    assert.equal(cache.readShardCache(dir, key), null)
    assert.equal(
      cache.writeShardCache(dir, key, {
        parsed: { reviewerVerdict: 'PASS', findings: [p1] },
        files: ['src/a.ts'],
      }),
      true,
    )
    const t0 = performance.now()
    const hit = cache.readShardCache(dir, key)
    const ms = performance.now() - t0
    assert.deepEqual(hit, { reviewerVerdict: 'PASS', findings: [p1] })
    assert.ok(ms < 10, `cache hit took ${ms.toFixed(2)}ms`)
    writeFileSync(join(dir, 'shards', `${key}.json`), '{corrupt')
    assert.equal(cache.readShardCache(dir, key), null, 'a corrupt entry is a miss')
    assert.equal(cache.resolveReviewCacheDir({ HOME: dir, KOVO_OPUS_REVIEW_CMD: 'stub' }), '')
    assert.equal(
      cache.resolveReviewCacheDir({ HOME: dir }),
      join(dir, '.cache', 'kovo', 'opus-review'),
    )
    assert.equal(
      cache.resolveReviewCacheDir({
        HOME: dir,
        KOVO_OPUS_REVIEW_CMD: 'stub',
        KOVO_OPUS_REVIEW_CACHE_DIR: '/x',
      }),
      '/x',
    )
  })

  test('pruneCacheDir bounds entries by count and age', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-orc-prune-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    for (let i = 0; i < 5; i += 1) writeFileSync(join(dir, `${i}.json`), '{}')
    assert.equal(cache.pruneCacheDir(dir, { maxEntries: 3 }), 2)
    assert.equal(readdirSync(dir).length, 3)
    assert.equal(cache.pruneCacheDir(dir, { now: Date.now() + cache.CACHE_TTL_MS + 1000 }), 3)
    assert.equal(cache.pruneCacheDir(join(dir, 'missing')), 0)
  })

  test('round 2 skips unchanged subsystems and re-reviews only the shard whose diff changed', t => {
    const env = setup(t)
    env.commit(
      { 'src/alpha/a.ts': bigFile('a', 6000), 'src/beta/b.ts': bigFile('b', 6000) },
      'two subsystems',
    )
    const r1 = env.run('pass')
    assert.equal(r1.out.verdict, 'PASS')
    assert.equal(r1.out.shards, 2)
    assert.equal(r1.out.cachedShards, 0)
    assert.equal(env.stubCalls().length, 2)
    env.commit(
      { 'src/beta/b.ts': `${bigFile('b', 6000)}export const late = 1\n` },
      'touch beta only',
    )
    const r2 = env.run('pass')
    assert.equal(r2.out.verdict, 'PASS')
    assert.equal(r2.out.cachedShards, 1, 'alpha is a cache hit')
    assert.equal(env.stubCalls().length, 3, 'only the changed beta shard was re-reviewed')
    assert.match(env.lastPrompt(), /diff --git a\/src\/beta\/b\.ts /)
    const r3 = env.run('pass')
    assert.equal(r3.out.cachedShards, 2)
    assert.equal(env.stubCalls().length, 3, 'an unchanged PR re-runs with zero reviewer sessions')
  })
})

describe('stateful delta re-review', () => {
  test('after a BLOCK, round 2 sends the prior P0 list + ONLY the delta diff', t => {
    const env = setup(t)
    const round1 = env.commit(
      {
        'src/feature.ts': 'export const orphanSymbol = 1\n',
        'src/util.ts': 'export const helperOne = 1\n',
      },
      'feature',
    )
    const r1 = env.run('p0', { p0File: 'src/feature.ts' })
    assert.equal(r1.code, 1)
    assert.equal(r1.out.verdict, 'BLOCK')
    assert.equal(r1.out.deltaFrom, undefined)
    env.commit(
      { 'src/feature.ts': 'export const orphanSymbol = 1\nexport const wiredFix = orphanSymbol\n' },
      'fix',
    )
    const r2 = env.run('pass')
    assert.equal(r2.code, 0)
    assert.equal(r2.out.verdict, 'PASS')
    assert.equal(r2.out.deltaFrom, round1)
    const prompt = env.lastPrompt()
    assert.match(prompt, /PRIOR P0 FINDINGS/)
    assert.match(prompt, /- R1 src\/feature\.ts:1: orphan export/)
    assert.match(
      prompt,
      new RegExp(`DELTA RE-REVIEW: the diff below is ONLY the delta ${round1}\\.\\.`),
    )
    assert.match(prompt, /\+export const wiredFix/)
    assert.doesNotMatch(
      prompt,
      /\+export const orphanSymbol/,
      'unchanged lines from round 1 are not re-sent',
    )
    assert.doesNotMatch(
      prompt,
      /diff --git a\/src\/util\.ts /,
      'an unchanged clean file is not re-audited',
    )
    assert.match(
      prompt,
      /Changed production files \(2\)/,
      'the full file list still frames the review',
    )
  })

  test('a rebased branch (different base) or a clean prior round gets a full review', t => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    assert.equal(env.run('pass').out.verdict, 'PASS')
    env.commit({ 'src/feature.ts': 'export const f = 2\n' }, 'edit')
    const clean = env.run('pass')
    assert.equal(clean.out.deltaFrom, undefined, 'no prior P0: full review')
    assert.doesNotMatch(env.lastPrompt(), /DELTA RE-REVIEW|PRIOR P0/)
    const env2 = setup(t)
    env2.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    assert.equal(env2.run('p0', { p0File: 'src/feature.ts' }).out.verdict, 'BLOCK')
    const newBase = env2.commit({ 'src/other.ts': 'export const o = 1\n' }, 'more')
    env2.commit({ 'src/feature.ts': 'export const f = 3\n' }, 'edit')
    const r = env2.run('pass', { from: newBase })
    assert.equal(r.out.deltaFrom, undefined, 'delta state is bound to the exact base')
  })

  test('planDeltaShard reuses an untouched clean shard and re-reviews one carrying a prior P0', () => {
    const p0 = { severity: 'P0', ruleId: 'R1', file: 'src/a.ts', line: 2, proof: 'orphan' }
    const p1 = {
      severity: 'P1',
      ruleId: 'R8',
      file: 'src/b.ts',
      line: 1,
      proof: 'creep',
      overridden: false,
    }
    const delta = {
      priorHead: 'f'.repeat(40),
      p0: [p0],
      findings: [{ ...p0, overridden: false }, p1],
      files: ['src/a.ts', 'src/b.ts'],
    }
    const reuse = cache.planDeltaShard({
      shard: { files: ['src/b.ts'] },
      delta,
      deltaFileDiffs: [{ file: 'src/b.ts', diff: '' }],
    })
    assert.deepEqual(reuse, {
      reuse: {
        reviewerVerdict: 'PASS',
        findings: [{ severity: 'P1', ruleId: 'R8', file: 'src/b.ts', line: 1, proof: 'creep' }],
      },
    })
    const again = cache.planDeltaShard({
      shard: { files: ['src/a.ts'] },
      delta,
      deltaFileDiffs: [{ file: 'src/a.ts', diff: '' }],
    })
    assert.deepEqual(
      again,
      { priorP0: [p0], diff: '', diffBytes: 0, deltaFiles: [] },
      'an unchanged file with a prior P0 is still verified',
    )
  })
})
