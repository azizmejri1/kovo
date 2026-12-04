/**
 * Plan K CI speedup contract for `.github/workflows/verify.yml`:
 *  1. `fast-tests` and `e2e-ui` are 4-way matrices (fail-fast off) whose `--shard ${{ matrix.shard }}/N`
 *     denominator equals the matrix length, and run-fast-tests.sh partitions the UI tier exactly
 *     (0 dropped, 0 duplicated) for that N, so no suite is skipped by sharding.
 *  2. Shard-invariant extras (build-artifact contracts) run on exactly one e2e-ui shard.
 *  3. `npm run test:boundaries` runs in its own parallel `boundaries` job (never on the docker-smoke
 *     critical path); `docker-smoke` stays Docker-only and is the only GHA Buildx cache writer.
 *  4. NODE_COMPILE_CACHE + tsc `.tsbuildinfo` caches are restored per job/shard and only saved from
 *     `main` pushes; tsc still feeds check-tsc-budget.ts, and every `| tee` runs under pipefail.
 *  5. The `verify` aggregator needs EVERY other job and fails closed on any non-success result.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const VERIFY_YML = join(REPO_ROOT, '.github/workflows/verify.yml')
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

type Step = { id?: string; name?: string; if?: string; run?: string; uses?: string; with?: Record<string, unknown>; env?: Record<string, unknown> }
type Job = {
  needs?: string[] | string
  if?: string
  env?: Record<string, unknown>
  strategy?: { 'fail-fast'?: boolean; matrix?: { shard?: number[] } }
  steps?: Step[]
}

function loadWorkflow(): { raw: string; jobs: Record<string, Job> } {
  const raw = readFileSync(VERIFY_YML, 'utf8')
  const py = spawnSync('python3', ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'], {
    input: raw,
    encoding: 'utf8',
  })
  assert.equal(py.status, 0, `verify.yml is not valid YAML: ${py.stderr}`)
  const doc = JSON.parse(py.stdout) as { jobs?: Record<string, Job> }
  assert.ok(doc.jobs, 'verify.yml must define jobs')
  return { raw, jobs: doc.jobs }
}

const steps = (job: Job | undefined): Step[] => job?.steps ?? []
const runText = (job: Job | undefined): string => steps(job).map(s => s.run ?? '').join('\n')
const stepText = (job: Job | undefined): string =>
  steps(job).map(s => [s.name, s.uses, s.run].filter(Boolean).join('\n')).join('\n')

function shardMatrix(job: Job | undefined, name: string): number[] {
  assert.equal(job?.strategy?.['fail-fast'], false, `${name} strategy.fail-fast must be false`)
  const shards = job?.strategy?.matrix?.shard ?? []
  assert.deepEqual(shards, [1, 2, 3, 4], `${name} must run shards [1, 2, 3, 4]`)
  return shards
}

test('fast-tests and e2e-ui are 4-way sharded with a matching --shard denominator', () => {
  const { jobs } = loadWorkflow()
  const fastN = shardMatrix(jobs['fast-tests'], 'fast-tests').length
  assert.ok(
    runText(jobs['fast-tests']).includes(
      `bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --jobs 2 --shard \${{ matrix.shard }}/${fastN}`,
    ),
    `fast-tests must run --shard \${{ matrix.shard }}/${fastN}`,
  )
  const uiN = shardMatrix(jobs['e2e-ui'], 'e2e-ui').length
  const uiRuns = steps(jobs['e2e-ui']).filter(s => s.run?.includes('--ui-only'))
  assert.equal(uiRuns.length, 1, 'e2e-ui must run the tests/ui tier exactly once per shard')
  assert.equal(
    uiRuns[0]!.run,
    `bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json --jobs 2 --shard \${{ matrix.shard }}/${uiN}`,
  )
  assert.equal(uiRuns[0]!.if, undefined, 'the UI tier step must run on every shard')
  // Every shard needs the SSR bundle + Chromium before the UI tier.
  const ui = steps(jobs['e2e-ui'])
  const build = ui.findIndex(s => s.run === 'npm run build')
  const install = ui.findIndex(s => s.run?.includes('npx playwright install chromium'))
  const uiTier = ui.indexOf(uiRuns[0]!)
  assert.ok(build >= 0 && install >= 0 && build < uiTier && install < uiTier, 'e2e-ui must build + install Chromium before the UI tier')
  const shardGated = ui.filter(s => s.if !== undefined && /matrix\.shard/.test(s.if)).map(s => s.name)
  assert.deepEqual(shardGated, ['Run build-artifact contracts (skip without build/; fast-tests no longer builds)'], 'only build-artifact contracts may be shard-gated')
})

test('run-fast-tests.sh --ui-only --shard k/N partitions the UI tier exactly for the workflow N', () => {
  const { jobs } = loadWorkflow()
  const n = shardMatrix(jobs['e2e-ui'], 'e2e-ui').length
  const runCheck = (extra: string[]) => {
    const res = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--check-only', '--ui-only', '--json', '--jobs', '2', '--quarantine', 'tests/QUARANTINE.json', ...extra],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 60_000 },
    )
    assert.equal(res.status, 0, `run-fast-tests --check-only ${extra.join(' ')} failed: ${res.stderr}`)
    return JSON.parse(res.stdout) as { ok: boolean; fast: number; orphans: string[]; shardFiles?: string[] }
  }
  const full = runCheck([])
  assert.equal(full.ok, true)
  assert.ok(full.fast >= 4, `expected >= 4 UI suites, got ${full.fast}`)
  const seen = new Map<string, number>()
  for (let k = 1; k <= n; k += 1) {
    const shard = runCheck(['--shard', `${k}/${n}`])
    assert.equal(shard.ok, true)
    assert.equal(shard.fast, full.fast, 'every shard must validate the same full UI inventory')
    assert.deepEqual(shard.orphans, [], 'sharding must not produce orphan false positives')
    const files = shard.shardFiles ?? []
    assert.ok(files.length > 0, `UI shard ${k}/${n} is empty`)
    for (const f of files) seen.set(f, (seen.get(f) ?? 0) + 1)
  }
  const dupes = [...seen].filter(([, c]) => c > 1).map(([f]) => f)
  assert.deepEqual(dupes, [], `UI suites duplicated across shards: ${dupes.join(', ')}`)
  assert.equal(seen.size, full.fast, `UI shards cover ${seen.size}/${full.fast} suites`)
})

test('build-artifact contracts run on exactly one e2e-ui shard', () => {
  const { jobs } = loadWorkflow()
  const shards = shardMatrix(jobs['e2e-ui'], 'e2e-ui')
  const contracts = steps(jobs['e2e-ui']).filter(s => s.run?.includes('--file tests/cli-mcp-build-hash.test.ts'))
  assert.equal(contracts.length, 1)
  const m = /^matrix\.shard == (\d+)$/.exec(contracts[0]!.if ?? '')
  assert.ok(m && shards.includes(Number(m[1])), `build-artifact contracts must be pinned to one existing shard, got if: ${contracts[0]!.if}`)
  for (const f of ['cli-mcp-build-hash', 'tw4-foundation', 'arch-u1u4-ui-scale', 't1-killswitch-nav']) {
    assert.ok(contracts[0]!.run!.includes(`--file tests/${f}.test.ts`), `build-artifact contracts dropped ${f}`)
  }
})

test('test:boundaries runs in its own parallel job; docker-smoke is Docker-only and the sole cache writer', () => {
  const { jobs } = loadWorkflow()
  const withBoundaries = Object.entries(jobs).filter(([, j]) => runText(j).includes('npm run test:boundaries')).map(([n]) => n)
  assert.deepEqual(withBoundaries, ['boundaries'], 'npm run test:boundaries must run exactly once, in the boundaries job')

  const boundaries = steps(jobs.boundaries)
  const workerBuild = boundaries.findIndex(s => s.uses?.startsWith('docker/build-push-action@') && s.with?.context === './worker')
  const run = boundaries.findIndex(s => s.run === 'npm run test:boundaries')
  const chromium = boundaries.findIndex(s => s.run?.includes('npx playwright install-deps chromium'))
  assert.ok(workerBuild >= 0 && chromium >= 0 && workerBuild < run && chromium < run, 'boundaries needs kovo-worker:local + Chromium first')
  const bw = boundaries[workerBuild]!.with!
  assert.match(String(bw.tags), /kovo-worker:local/)
  assert.equal(bw['cache-from'], 'type=gha,scope=kovo-worker-amd64')
  assert.equal(bw['cache-to'], undefined, 'boundaries must read the worker cache read-only (docker-smoke owns writes)')
  assert.equal(boundaries[run]!.env?.KOVO_ALLOW_LOCAL_MODEL, '1')

  const docker = stepText(jobs['docker-smoke'])
  assert.doesNotMatch(docker, /playwright/i, 'docker-smoke must not install Playwright/Chromium')
  assert.match(docker, /bash scripts\/docker-smoke\.sh/)
  assert.match(docker, /bash scripts\/docker-prod-smoke\.sh/)
  for (const s of steps(jobs['docker-smoke']).filter(x => x.uses?.startsWith('docker/build-push-action@'))) {
    assert.match(String(s.with?.['cache-from']), /^type=gha,scope=kovo-(?:worker-amd64|server)$/)
    assert.match(String(s.with?.['cache-to']), /type=gha,mode=max,scope=kovo-(?:worker-amd64|server)/)
  }
})

test('compile cache + tsbuildinfo are restored per job/shard, saved only from main pushes, and tsc stays budgeted', () => {
  const { jobs } = loadWorkflow()
  for (const [name, sharded] of [['static-and-typecheck', false], ['fast-tests', true], ['e2e-ui', true]] as const) {
    const job = jobs[name]
    assert.equal(job?.env?.NODE_COMPILE_CACHE, '/tmp/node-compile-cache', `${name} must set NODE_COMPILE_CACHE`)
    const restore = steps(job).find(s => s.uses?.startsWith('actions/cache/restore@v4') && s.with?.path === '/tmp/node-compile-cache')
    assert.ok(restore?.id, `${name} must restore the Node compile cache with an id`)
    const key = String(restore.with?.key)
    assert.match(key, /\$\{\{ runner\.os \}\}/, `${name} compile cache key must include the OS`)
    assert.match(key, /hashFiles\('package-lock\.json'/, `${name} compile cache key must include the lockfile`)
    if (sharded) assert.match(key, /\$\{\{ matrix\.shard \}\}/, `${name} compile cache key must be per shard`)
    assert.ok(String(restore.with?.['restore-keys'] ?? '').trim().length > 0, `${name} must declare restore-keys`)
    const restoreIdx = steps(job).indexOf(restore)
    const npmCi = steps(job).findIndex(s => s.run === 'npm ci')
    assert.ok(restoreIdx < npmCi, `${name} must restore the compile cache before npm ci`)
    const save = steps(job).find(s => s.uses?.startsWith('actions/cache/save@v4') && s.with?.path === '/tmp/node-compile-cache')
    assert.ok(save, `${name} must save the Node compile cache`)
    assert.equal(save.with?.key, `\${{ steps.${restore.id}.outputs.cache-primary-key }}`)
    assert.match(String(save.if), /github\.event_name == 'push'/, `${name} must only save caches from main pushes`)
  }
  for (const name of ['fast-tests', 'e2e-ui']) {
    assert.equal(jobs[name]?.env?.KOVO_FAST_TEST_COMPILE_CACHE, '/tmp/node-compile-cache', `${name} must hand the cache to run-fast-tests.sh`)
  }

  const st = steps(jobs['static-and-typecheck'])
  const tsbuild = st.find(s => s.uses?.startsWith('actions/cache/restore@v4') && s.with?.path === '.kovo/tsc.tsbuildinfo')
  assert.ok(tsbuild?.id, 'static-and-typecheck must restore .kovo/tsc.tsbuildinfo')
  const tsc = st.find(s => s.run?.includes('npm run check --'))
  assert.ok(tsc, 'static-and-typecheck must run npm run check')
  assert.match(tsc.run!, /--incremental --tsBuildInfoFile \.kovo\/tsc\.tsbuildinfo --extendedDiagnostics/)
  assert.match(tsc.run!, /node scripts\/check-tsc-budget\.ts --from-file \/tmp\/tsc-extended-diagnostics\.txt/)
  assert.equal(tsc.env?.NODE_OPTIONS, '--max-old-space-size=6144')
  const tsSave = st.find(s => s.uses?.startsWith('actions/cache/save@v4') && s.with?.path === '.kovo/tsc.tsbuildinfo')
  assert.match(String(tsSave?.if), /github\.event_name == 'push'/)
  assert.ok(st.indexOf(tsbuild) < st.indexOf(tsc) && st.indexOf(tsc) < st.indexOf(tsSave!))

  // The default `bash -e` step shell has no pipefail, so any `| tee` would mask the producer's exit code.
  for (const [name, job] of Object.entries(jobs)) {
    for (const s of steps(job)) {
      if (s.run && /\|\s*tee\b/.test(s.run)) {
        assert.match(s.run, /set -[a-z]*o pipefail|set -o pipefail/, `${name}: '${s.name}' pipes into tee without pipefail`)
      }
    }
  }
})

test('verify aggregator needs every job and fails closed on any non-success result', () => {
  const { jobs } = loadWorkflow()
  const verify = jobs.verify
  assert.ok(verify, 'verify job must exist')
  const needs = Array.isArray(verify.needs) ? verify.needs : [verify.needs]
  const others = Object.keys(jobs).filter(n => n !== 'verify').sort()
  assert.deepEqual([...needs].sort(), others, 'verify must need every other job')
  for (const required of ['static-and-typecheck', 'fast-tests', 'e2e-ui', 'boundaries', 'docker-smoke']) {
    assert.ok(needs.includes(required), `verify must need ${required}`)
  }
  assert.equal(verify.if, 'always()', 'verify must run even when a needed job failed or was cancelled')
  const gate = steps(verify)
  assert.equal(gate.length, 1)
  const step = gate[0]!
  assert.equal(step.env?.NEEDS_JSON, '${{ toJSON(needs) }}')
  assert.deepEqual(String(step.env?.REQUIRED_JOBS).split(/\s+/).sort(), others, 'REQUIRED_JOBS must list every needed job')
  assert.match(step.run!, /set -euo pipefail/)
  assert.match(step.run!, /\.result \/\/ "missing"/, 'a required job absent from needs must count as missing')
  assert.match(step.run!, /if \[ "\$res" != "success" \]/, 'anything but success (failure/cancelled/skipped) must fail')
  assert.match(step.run!, /is not in REQUIRED_JOBS/, 'unlisted needs entries must fail closed')
  assert.match(step.run!, /exit "\$failed"/)
})

test('verify gate script fails closed on failure, cancelled, skipped, and missing results', (t) => {
  const { jobs } = loadWorkflow()
  const step = steps(jobs.verify)[0]!
  const required = String(step.env?.REQUIRED_JOBS)
  const names = required.split(/\s+/)
  const runGate = (needs: Record<string, { result: string }>) =>
    spawnSync('bash', ['-c', step.run!], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', NEEDS_JSON: JSON.stringify(needs), REQUIRED_JOBS: required },
    })
  const all = (result: string) => Object.fromEntries(names.map(n => [n, { result }]))
  if (spawnSync('jq', ['--version']).status !== 0) {
    t.skip('jq not installed (it ships on every GitHub ubuntu runner)')
    return
  }
  assert.equal(runGate(all('success')).status, 0, 'all-success must pass')
  for (const bad of ['failure', 'cancelled', 'skipped']) {
    const needs = all('success')
    needs[names[1]!] = { result: bad }
    assert.notEqual(runGate(needs).status, 0, `${bad} must fail the gate`)
  }
  const missing = all('success')
  delete missing[names[0]!]
  assert.notEqual(runGate(missing).status, 0, 'a missing required job must fail the gate')
  assert.notEqual(runGate({ ...all('success'), extra: { result: 'success' } }).status, 0, 'unlisted needs must fail the gate')
})
