// @isolated: slow CI-shard and batch-boundary subprocess fixtures (~13s combined)
/**
 * CI sharding, batch-boundary, ledger provenance, and TMPDIR tooling suite.
 *
 * Consolidates former per-ticket r3 gate/benchmark tooling files (fast-test shard layout, batch-boundary
 * credential and argument handling, ledger provenance/drift guards, tmpfs-safe TMPDIR defaults). Each former
 * file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  appendLedgerRow,
  appendPerRunLedgerRow,
  computeEffectiveConfig,
  DEFAULT_PER_RUN_LEDGER_DIR,
  EXPOSED_SEEDS_PATH,
  LEDGER_SCHEMA_VERSION,
  loadExposedSeedState,
  perRunLedgerPath,
  promoteLedgerRows,
  readLedgerRows,
  resolveDefaultPerRunLedgerDir,
  resolveGitState,
  validateLedgerRow,
  verifyGitShaProvenance,
} from '../scripts/bench-ledger.ts'
import type { LedgerRow } from '../scripts/bench-ledger.ts'
import { cellEnv, parseMatrixArgs, prepareGatedCellDataDirs } from '../scripts/benchmark-agentic-matrix.ts'
import type { MatrixCell } from '../scripts/benchmark-agentic-matrix.ts'
import { ModelGate } from '../scripts/benchmark-parallel.ts'
import {
  acquireCredentialsDirEnv,
  assertAgenticPreflight,
  PreflightError,
  prepareIsolatedDataDir,
} from '../scripts/benchmark-realistic.ts'
import { buildHermeticTestEnv, prepareHermeticTestDir } from '../scripts/runtime-profile.ts'
import { agentTurn } from '../src/server/runtime/agent/agent-session.ts'
import { CREDENTIALS_DIR_ENV, privateModelProfiles } from '../src/server/runtime/llm/model-settings.ts'
import { classifyProviderFailure, providerPool } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/r3-01-ci-sharding.test.ts.
describe('CI fast-test sharding and verify.yml shard layout', () => {
  /**
   * R3-01 CI parallelization & sharding tests:
   *  1. `scripts/run-fast-tests.sh --shard 1/6 .. 6/6` forms an exact disjoint union of all fast
   *     test files (0 missing, 0 duplicates, balanced counts).
   *  2. Playwright/UI suites (`tests/ux-*.test.ts`, `tests/fix-*.test.ts`) are spread evenly
   *     across all 6 shards (max difference <= 1).
   *  3. Invalid `--shard` specs (`0/6`, `7/6`, `abc`, `1/0`, `-1/6`, `01/6`) fail fast with
   *     non-zero exit.
   *  4. Execution & stale-quarantine detection are scoped to the shard's files while orphan
   *     check and `maxQuarantinedCases` cap still validate the full repo inventory.
   *  5. `.github/workflows/verify.yml` is valid YAML, parallelizes across 4 jobs + `verify`
   *     aggregator, covers both backend fast-test shards (Test-Suite v2 Move 2a cut 6 -> 2 once the
   *     Playwright suites moved to tests/ui/ + the e2e-ui job), and preserves every mandatory check.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')
  const VERIFY_YML = join(REPO_ROOT, '.github/workflows/verify.yml')

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function runFastRunner(args: string[]) {
    const res = spawnSync('bash', [RUN_FAST_TESTS_SH, '--suites-only', '--json', '--jobs', '2', ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 60_000,
    })
    let parsed: Record<string, unknown> | null = null
    try {
      parsed = JSON.parse(res.stdout)
    } catch {
      parsed = null
    }
    return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr, parsed }
  }

  test('R3-01: --shard 1/6..6/6 forms an exact disjoint union and spreads ux-/fix- UI suites evenly', () => {
    const full = runFastRunner(['--check-only', '--quarantine', 'tests/QUARANTINE.json'])
    assert.equal(full.status, 0, `full --check-only failed: ${full.stdout} ${full.stderr}`)
    assert.equal(full.parsed?.ok, true)
    const expectedFastCount = Number(full.parsed?.fast)
    assert.ok(expectedFastCount > 50, `expected >50 fast files, got ${expectedFastCount}`)

    const N = 6
    const shardFileLists: string[][] = []
    for (let k = 1; k <= N; k += 1) {
      const res = runFastRunner(['--check-only', '--quarantine', 'tests/QUARANTINE.json', '--shard', `${k}/${N}`])
      assert.equal(res.status, 0, `shard ${k}/${N} --check-only failed: ${res.stdout} ${res.stderr}`)
      assert.equal(res.parsed?.ok, true)
      assert.equal(res.parsed?.shard, `${k}/${N}`)
      assert.equal(res.parsed?.fast, expectedFastCount)
      const files = (res.parsed?.shardFiles as string[]) ?? []
      assert.equal(res.parsed?.shardFast, files.length)
      shardFileLists.push(files)
    }

    // Exact disjoint union: 0 duplicates, 0 dropped.
    const seen = new Set<string>()
    const duplicates: string[] = []
    for (const list of shardFileLists) {
      for (const f of list) {
        if (seen.has(f)) duplicates.push(f)
        seen.add(f)
      }
    }
    assert.deepEqual(duplicates, [], `duplicate files across shards: ${duplicates.join(', ')}`)
    assert.equal(seen.size, expectedFastCount, `union size ${seen.size} != total fast count ${expectedFastCount}`)

    // Total file counts balanced (max - min <= 1).
    const totals = shardFileLists.map(l => l.length)
    assert.ok(
      Math.max(...totals) - Math.min(...totals) <= 1,
      `unbalanced shard sizes: ${totals.join(', ')}`,
    )

    // Playwright/UI suites (tests/ux-*.test.ts and tests/fix-*.test.ts) spread evenly (max - min <= 1).
    const uiRe = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
    const uiCounts = shardFileLists.map(l => l.filter(f => uiRe.test(f)).length)
    const totalUi = uiCounts.reduce((a, b) => a + b, 0)
    assert.ok(totalUi >= 20, `expected >=20 ux-/fix- files, got ${totalUi}`)
    assert.ok(
      Math.max(...uiCounts) - Math.min(...uiCounts) <= 1,
      `uneven ux-/fix- distribution across shards: ${uiCounts.join(', ')}`,
    )

    // Determinism: shard 1/6 returns identical file list on repeated calls.
    const repeat = runFastRunner(['--check-only', '--quarantine', 'tests/QUARANTINE.json', '--shard', '1/6'])
    assert.deepEqual(repeat.parsed?.shardFiles, shardFileLists[0])
  })

  test('R3-01: invalid --shard specs fail fast with non-zero exit', () => {
    for (const bad of ['0/6', '7/6', 'abc', '1/0', '-1/6', '01/6', '2/', '/6', '1/2/3']) {
      const res = runFastRunner(['--check-only', '--shard', bad])
      assert.notEqual(res.status, 0, `expected non-zero exit for --shard ${bad}`)
      assert.match(res.stderr, /invalid --shard/i, `expected error diagnostic for --shard ${bad}`)
    }
  })

  test('R3-01: sharded execution scopes stale-quarantine checks to own shard while keeping global orphan/cap validation', (t) => {
    const dir = makeTempDir(t, 'r301-shard-exec-')
    const testsDir = join(dir, 'tests')
    mkdirSync(testsDir, { recursive: true })

    // Create 4 files: 2 ux-* (indices 0, 1 -> shard 1, shard 2) and 2 regular (indices 2, 3 -> shard 1, shard 2).
    writeFileSync(join(testsDir, 'ux-alpha.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('ux alpha pass', () => { assert.ok(true) })",
      "test('ux alpha known fail', () => { assert.equal(1, 2) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'ux-beta.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('ux beta pass', () => { assert.ok(true) })",
      "test('ux beta known fail', () => { assert.equal(1, 2) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'unit-a.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('unit a pass', () => { assert.ok(true) })",
    ].join('\n') + '\n')

    writeFileSync(join(testsDir, 'unit-b.test.ts'), [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      "test('unit b pass', () => { assert.ok(true) })",
    ].join('\n') + '\n')

    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 2,
      entries: [
        {
          file: 'tests/ux-alpha.test.ts',
          testName: 'ux alpha known fail',
          ownerStream: 'team-ux',
          reason: 'known shard 1 failure',
          expires: '2026-12-26',
        },
        {
          file: 'tests/ux-beta.test.ts',
          testName: 'ux beta known fail',
          ownerStream: 'team-ux',
          reason: 'known shard 2 failure',
          expires: '2026-12-26',
        },
      ],
    }, null, 2))

    // Shard 1/2 runs ux-alpha + unit-a; ux-beta's quarantine entry must NOT trigger false stale/missing errors.
    const s1 = runFastRunner(['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26', '--shard', '1/2'])
    assert.equal(s1.status, 0, `shard 1/2 should PASS: ${s1.stdout} ${s1.stderr}`)
    assert.equal(s1.parsed?.ok, true)
    assert.equal(s1.parsed?.fast, 2)
    assert.equal(s1.parsed?.totalQuarantinedFail, 1)
    assert.deepEqual(s1.parsed?.staleEntries, [])

    // Shard 2/2 runs ux-beta + unit-b; passes cleanly too.
    const s2 = runFastRunner(['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26', '--shard', '2/2'])
    assert.equal(s2.status, 0, `shard 2/2 should PASS: ${s2.stdout} ${s2.stderr}`)
    assert.equal(s2.parsed?.ok, true)
    assert.equal(s2.parsed?.fast, 2)
    assert.equal(s2.parsed?.totalQuarantinedFail, 1)
    assert.deepEqual(s2.parsed?.staleEntries, [])

    // Global validation still catches an orphan nested test even when running shard 1/2.
    const nestedDir = join(testsDir, 'nested')
    mkdirSync(nestedDir, { recursive: true })
    writeFileSync(join(nestedDir, 'orphan.test.ts'), 'export {}\n')
    const orphanRes = runFastRunner(['--check-only', '--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26', '--shard', '1/2'])
    assert.notEqual(orphanRes.status, 0, 'sharded mode must still fail on orphan nested test')
    const orphanErrors = (orphanRes.parsed?.errors as string[]) ?? []
    assert.ok(orphanErrors.some(e => /orphan/i.test(e)), `expected orphan error: ${orphanErrors.join('; ')}`)
    rmSync(nestedDir, { recursive: true, force: true })

    // Global validation still enforces maxQuarantinedCases across all entries even in shard 1/2.
    const overCapQ = join(dir, 'QUARANTINE.overcap.json')
    writeFileSync(overCapQ, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 1,
      entries: [
        {
          file: 'tests/ux-alpha.test.ts',
          testName: 'ux alpha known fail',
          ownerStream: 'team-ux',
          reason: 'known',
          expires: '2026-12-26',
        },
        {
          file: 'tests/ux-beta.test.ts',
          testName: 'ux beta known fail',
          ownerStream: 'team-ux',
          reason: 'known',
          expires: '2026-12-26',
        },
      ],
    }, null, 2))
    const capRes = runFastRunner(['--check-only', '--tests-dir', testsDir, '--quarantine', overCapQ, '--now', '2026-11-26', '--shard', '1/2'])
    assert.notEqual(capRes.status, 0, 'sharded mode must still enforce full maxQuarantinedCases cap')
    const capErrors = (capRes.parsed?.errors as string[]) ?? []
    assert.ok(capErrors.some(e => /quarantine cap exceeded/i.test(e)), `expected cap error: ${capErrors.join('; ')}`)
  })

  test('R3-01: .github/workflows/verify.yml is valid YAML, 2-way sharded, parallelized, and preserves every mandatory check', () => {
    const raw = readFileSync(VERIFY_YML, 'utf8')

    // Validate YAML syntax and parse structure using PyYAML.
    const py = spawnSync(
      'python3',
      ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
      { input: raw, encoding: 'utf8' },
    )
    assert.equal(py.status, 0, `verify.yml is not valid YAML: ${py.stderr}`)
    const doc = JSON.parse(py.stdout) as {
      concurrency?: { group?: string; 'cancel-in-progress'?: unknown }
      jobs?: Record<string, {
        needs?: string[] | string
        if?: string
        strategy?: { 'fail-fast'?: boolean; matrix?: { shard?: number[] } }
        steps?: Array<{ run?: string; uses?: string; with?: Record<string, unknown> }>
      }>
    }

    assert.ok(doc.jobs, 'verify.yml must define jobs')
    const expectedJobs = ['static-and-typecheck', 'fast-tests', 'docker-and-boundaries', 'e2e-ui', 'verify']
    for (const jobName of expectedJobs) {
      assert.ok(doc.jobs[jobName], `verify.yml missing required job '${jobName}'`)
    }

    // Matrix sharding invariants on fast-tests.
    const fastJob = doc.jobs['fast-tests']!
    assert.equal(fastJob.strategy?.['fail-fast'], false, 'fast-tests strategy.fail-fast must be false')
    assert.deepEqual(fastJob.strategy?.matrix?.shard, [1, 2], 'fast-tests must run shards [1, 2]')

    // Aggregator job preserves `verify` name and waits on all 4 parallel jobs.
    const verifyJob = doc.jobs.verify!
    const needs = Array.isArray(verifyJob.needs) ? verifyJob.needs : [verifyJob.needs]
    for (const reqJob of ['static-and-typecheck', 'fast-tests', 'docker-and-boundaries', 'e2e-ui']) {
      assert.ok(needs.includes(reqJob), `verify aggregator job must need '${reqJob}'`)
    }
    assert.equal(verifyJob.if, 'always()', 'verify aggregator must use if: always() and fail if any needed job is not success')

    // Preserve every mandatory check in verify.yml.
    const mandatorySubstrings = [
      'node scripts/check-v8-contamination.ts',
      'node scripts/check-fixture-contamination.ts',
      'node scripts/check-unwired.ts',
      'node scripts/check-contract-change.ts --base',
      'NODE_OPTIONS: "--max-old-space-size=6144"',
      '--extendedDiagnostics',
      'node scripts/check-tsc-budget.ts',
      'bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --jobs 2 --shard ${{ matrix.shard }}/2',
      'worker:build',
      'kovo-worker:v4',
      'bash scripts/docker-smoke.sh',
      'npm run test:boundaries',
      'run: npm run build',
      'bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json',
      '~/.cache/ms-playwright',
      'npx playwright install-deps chromium',
      'kernel.apparmor_restrict_unprivileged_userns=0',
    ]
    for (const snippet of mandatorySubstrings) {
      assert.ok(raw.includes(snippet), `verify.yml missing mandatory check: ${snippet}`)
    }
  })
})

// Consolidated from tests/r3-02-batch-boundary.test.ts.
describe('batch-boundary credential resolution and argument validation', () => {
  /**
   * R3-02 batch-boundary real-run defect fixes:
   *  1. Model credential resolution across nested `prepareIsolatedDataDir` + `benchmark-agentic-matrix.ts`
   *     model-gate cell data dirs via read-only `KOVO_CREDENTIALS_DIR` (preserving M-15 anti-symlink hardening).
   *  2. `scripts/batch-boundary.sh` early argument validation (`--apps`, `--modes`, `--verifier`, seeds) and
   *     deferred `benchmarks/realistic-bench/EXPOSED_SEEDS.json` recording so certifying benchmark legs observe
   *     a clean working tree (`dirty: false`) and failed pre-held-out runs do not self-dirty the repo.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const TEST_KEY_CANARY = 'sk-or-v1-r302-batch-boundary-synthetic-test-key'

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function createHostSourceDataDir(t: { after: (fn: () => void) => void }): {
    dir: string
    credDir: string
    credentialId: string
    profileName: string
  } {
    const dir = makeTmpDir(t, 'r302-host-data-')
    const store = new Store(dir)
    const workspaceId = store.workspace.id
    const credDir = join(dir, 'credentials')
    mkdirSync(credDir, { recursive: true, mode: 0o700 })
    chmodSync(credDir, 0o700)
    const credentialId = `model-${randomUUID()}`
    const credPath = join(credDir, credentialId)
    writeFileSync(credPath, TEST_KEY_CANARY, { mode: 0o600 })
    chmodSync(credPath, 0o600)

    const profileName = 'OpenRouter DeepSeek V4.1 Flash'
    store.db.$client.prepare(
      'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, '
      + 'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, '
      + 'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) '
      + 'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
    ).run(
      randomUUID(),
      workspaceId,
      profileName,
      'https://openrouter.ai/api/v1',
      'deepseek/deepseek-v4.1-flash-1017',
      'responses',
      credentialId,
      100,
      128_000,
      4_096,
      'off',
      'any',
      0,
      0,
      0,
      'closed',
      Date.now(),
    )
    store.close()
    return { dir, credDir, credentialId, profileName }
  }

  function walkRegularFiles(root: string): string[] {
    const out: string[] = []
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) walk(full)
        else if (st.isFile()) out.push(full)
      }
    }
    walk(root)
    return out
  }

  function hasAnySymlink(root: string): boolean {
    let found = false
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) {
          found = true
          return
        }
        if (st.isDirectory()) walk(full)
      }
    }
    walk(root)
    return found
  }

  // ============================================================================
  // 1. Model credential lookup across gated nested isolation
  // ============================================================================

  describe('R3-02 batch-fix: gated matrix nested isolation resolves host credentials via KOVO_CREDENTIALS_DIR', () => {
    test('prepareGatedCellDataDirs + cellEnv + nested prepareIsolatedDataDir loads profile with zero key copies/symlinks', async (t) => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-matrix-out-')
      const gate = new ModelGate({ maxInFlightStreams: 4 })
      await gate.start()
      t.after(async () => {
        await gate.close()
      })

      const args = parseMatrixArgs(
        ['--apps', 'acme-saas', '--seeds', '1', '--modes', 'grey-box', '--data-dir', host.dir, '--out-dir', outDir],
        {},
      )
      const overrides = prepareGatedCellDataDirs(args, gate)
      const cell: MatrixCell = {
        app: 'acme-saas',
        seed: 1,
        mode: 'grey-box',
        seedSet: 'dev',
        label: 'acme-saas-seed1-grey-box',
      }
      const gatedDir = overrides[cell.label]
      assert.ok(gatedDir && existsSync(join(gatedDir, 'kovo.sqlite')))
      assert.equal(existsSync(join(gatedDir, 'credentials', host.credentialId)), false, 'gated dir must not copy or symlink keys')

      const childEnvironment = cellEnv(
        cell,
        { ...args, dataDirOverrides: overrides, credentialsDirOverride: host.credDir },
        { PATH: process.env.PATH },
      )
      assert.equal(childEnvironment[CREDENTIALS_DIR_ENV], host.credDir)
      assert.equal(childEnvironment.KOVO_DATA_DIR, gatedDir)
      assert.equal(childEnvironment.KOVO_ALLOW_LOCAL_MODEL, '1', 'gated agentic cell must export KOVO_ALLOW_LOCAL_MODEL=1 for loopback ModelGate')

      // --no-llm and --no-model-gate must NOT widen egress with KOVO_ALLOW_LOCAL_MODEL
      const noLlmEnv = cellEnv(cell, { ...args, noLlm: true }, { PATH: process.env.PATH })
      assert.equal(noLlmEnv[CREDENTIALS_DIR_ENV], undefined)
      assert.equal(noLlmEnv.KOVO_ALLOW_LOCAL_MODEL, undefined)
      const noGateEnv = cellEnv(cell, { ...args, modelGate: false }, { PATH: process.env.PATH })
      assert.equal(noGateEnv.KOVO_ALLOW_LOCAL_MODEL, undefined)

      // Simulate child benchmark-realistic.ts running prepareIsolatedDataDir on the gated source dir
      const cellDataDir = join(outDir, 'cell-runtime-data')
      const prevCredEnv = process.env[CREDENTIALS_DIR_ENV]
      process.env[CREDENTIALS_DIR_ENV] = childEnvironment[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevCredEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevCredEnv
      })

      const nested = prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: cellDataDir })
      assert.equal(nested.credentialsDir, host.credDir)
      assert.deepEqual(nested.profileNames, [host.profileName])

      const release = acquireCredentialsDirEnv(nested.credentialsDir)
      t.after(() => release())
      const cellStore = new Store(cellDataDir)
      t.after(() => cellStore.close())
      const resolved = privateModelProfiles(cellStore)
      assert.equal(resolved.length, 1)
      assert.equal(resolved[0]!.name, host.profileName)
      assert.equal(resolved[0]!.key, TEST_KEY_CANARY)
      assert.match(resolved[0]!.endpoint, new RegExp(`^http://127\\.0\\.0\\.1:${gate.port}/`))

      // M-15 invariant: zero symlinks and zero key copies anywhere in outDir
      assert.equal(hasAnySymlink(outDir), false, 'isolated/gated dirs must never contain symlinks')
      const leaked = walkRegularFiles(outDir).filter(f => readFileSync(f, 'utf8').includes(TEST_KEY_CANARY))
      assert.deepEqual(leaked, [], 'API key must never be copied into gated or cell data dirs')
    })

    test('nested prepareIsolatedDataDir still fails closed when KOVO_CREDENTIALS_DIR is missing or symlinked', async (t) => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-nested-fail-')
      const gatedDir = join(outDir, 'gated')
      prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: gatedDir })

      const prevCredEnv = process.env[CREDENTIALS_DIR_ENV]
      delete process.env[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevCredEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevCredEnv
      })

      // 1. No KOVO_CREDENTIALS_DIR -> empty gated credentials dir fails closed
      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-1') }),
        (err: unknown) => err instanceof PreflightError && /has no readable credential file/i.test(err.message),
      )

      // 2. Symlinked KOVO_CREDENTIALS_DIR -> rejected by anti-symlink hardening
      const symlinkCredDir = join(outDir, 'cred-link')
      symlinkSync(host.credDir, symlinkCredDir, 'dir')
      process.env[CREDENTIALS_DIR_ENV] = symlinkCredDir
      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-2') }),
        (err: unknown) => err instanceof PreflightError && /symbolic link/i.test(err.message),
      )

      // 3. Real 0700 KOVO_CREDENTIALS_DIR containing a symlinked credential file -> rejected
      const fakeCredDir = join(outDir, 'real-dir-symlink-file')
      mkdirSync(fakeCredDir, { mode: 0o700 })
      chmodSync(fakeCredDir, 0o700)
      symlinkSync(join(host.credDir, host.credentialId), join(fakeCredDir, host.credentialId))
      process.env[CREDENTIALS_DIR_ENV] = fakeCredDir
      assert.throws(
        () => prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-3') }),
        (err: unknown) => err instanceof PreflightError && /symbolic link/i.test(err.message),
      )
    })
  })

  // ============================================================================
  // 2. batch-boundary.sh early arg validation & deferred EXPOSED_SEEDS.json write
  // ============================================================================

  function initBatchBoundaryTempRepo(t: { after: (fn: () => void) => void }): {
    repoDir: string
    gitSha: string
    git: (args: string[]) => string
  } {
    const repoDir = makeTmpDir(t, 'r302-batch-boundary-repo-')
    const git = (args: string[]) =>
      execFileSync('git', args, {
        cwd: repoDir,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Kovo Test',
          GIT_AUTHOR_EMAIL: 'test@kovo.local',
          GIT_COMMITTER_NAME: 'Kovo Test',
          GIT_COMMITTER_EMAIL: 'test@kovo.local',
        },
      }).trim()

    git(['init', '-b', 'main'])
    writeFileSync(join(repoDir, '.gitignore'), '/.kovo/\n')
    mkdirSync(join(repoDir, 'scripts'), { recursive: true })
    mkdirSync(join(repoDir, 'benchmarks/realistic-bench'), { recursive: true })
    writeFileSync(join(repoDir, 'benchmarks/realistic-bench/BURNED_SEEDS'), '# test\n')
    writeFileSync(
      join(repoDir, 'scripts/batch-boundary.sh'),
      readFileSync(join(REPO_ROOT, 'scripts/batch-boundary.sh'), 'utf8'),
    )
    // Re-export real bench-ledger functions from the workspace checkout so EXPOSED_SEEDS.json and
    // ledger promotion operate strictly inside `repoDir` (via `process.cwd()`).
    const ledgerModuleUrl = pathToFileURL(join(REPO_ROOT, 'scripts/bench-ledger.ts')).href
    writeFileSync(
      join(repoDir, 'scripts/bench-ledger.ts'),
      `export * from ${JSON.stringify(ledgerModuleUrl)}\n`,
    )

    // Stub matrix runner: verifies `git status --porcelain` during each leg, logs observed dirty state,
    // optionally fails a named leg, and writes valid per-run ledger rows into KOVO_LEDGER_ROOT.
    writeFileSync(
      join(repoDir, 'scripts/benchmark-agentic-matrix.ts'),
      `import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync, appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { appendPerRunLedgerRow, LEDGER_SCHEMA_VERSION, resolveGitState } from './bench-ledger.ts'

const argv = process.argv.slice(2)
const flag = (k) => {
  const idx = argv.indexOf(k)
  return idx >= 0 ? argv[idx + 1] : undefined
}
const noLlm = argv.includes('--no-llm')
const certify = argv.includes('--certify')
const outDir = flag('--out-dir')
const seeds = (flag('--seeds') ?? '1').split(',').map(Number)
const apps = (flag('--apps') ?? 'acme-saas').split(',')
const mode = (flag('--modes') ?? 'grey-box').split(',')[0]
const legName = outDir.split('/').pop()

const gitState = resolveGitState(process.cwd())
const exposedExists = existsSync(join(process.cwd(), 'benchmarks/realistic-bench/EXPOSED_SEEDS.json'))
const traceFile = process.env.TEST_LEG_TRACE
if (traceFile) {
  appendFileSync(traceFile, JSON.stringify({ legName, dirty: gitState.dirty, exposedExists, seeds }) + '\\n')
}
if (process.env.TEST_FAIL_LEG && process.env.TEST_FAIL_LEG === legName) {
  process.stderr.write('simulated failure in ' + legName + '\\n')
  process.exit(1)
}

mkdirSync(outDir, { recursive: true })
const ledgerRoot = process.env.KOVO_LEDGER_ROOT
for (const app of apps) {
  for (const seed of seeds) {
    appendPerRunLedgerRow(
      {
        schemaVersion: LEDGER_SCHEMA_VERSION,
        recordedAt: new Date().toISOString(),
        suite: 'realistic-bench',
        gitSha: gitState.gitSha,
        dirty: gitState.dirty,
        benchmarkVersion: 'a'.repeat(64),
        effectiveConfigHash: 'b'.repeat(64),
        app,
        split: seed >= 1_000_000 ? 'held-out' : 'dev',
        mode,
        llm: noLlm ? 'deterministic-no-llm' : 'agentic',
        seed,
        repeat: 1,
        certifying: certify && !gitState.dirty,
        reportable: true,
        status: 'VALID',
        targets: 10,
        confirmed: 5,
        recall: 0.5,
        rawPrecision: 1,
        strictPrecision: 1,
        precision: 1,
        decoyFalsePositives: 0,
        unmatchedFalsePositives: 0,
        validUnplantedCount: 0,
        costUsd: noLlm ? 0 : 0.1,
        durationMs: 500,
      },
      { runsDir: ledgerRoot, runId: legName + '-' + app + '-' + seed, repoRoot: process.cwd() },
    )
  }
}
`,
    )

    git(['add', '.'])
    git(['commit', '-m', 'init batch-boundary test repo'])
    const gitSha = git(['rev-parse', '--short=12', 'HEAD'])
    return { repoDir, gitSha, git }
  }

  describe('R3-02 batch-fix: scripts/batch-boundary.sh arg validation & deferred EXPOSED_SEEDS.json write', () => {
    test('validates --apps, --modes, --verifier, and seeds before drawing or writing EXPOSED_SEEDS.json', (t) => {
      const { repoDir, git } = initBatchBoundaryTempRepo(t)
      const salt = 'test-heldout-salt-do-not-leak-0123456789abcdef'
      const exposedFile = join(repoDir, EXPOSED_SEEDS_PATH)

      const badCases: Array<{ args: string[]; pattern: RegExp }> = [
        { args: ['--apps', 'not-an-app', '--data-dir', '/tmp/fake'], pattern: /unknown --apps value/i },
        { args: ['--modes', 'ultra-box', '--data-dir', '/tmp/fake'], pattern: /unknown --modes value/i },
        { args: ['--verifier', 'bogus', '--data-dir', '/tmp/fake'], pattern: /unknown --verifier value/i },
        { args: ['--dev-seeds', 'abc', '--data-dir', '/tmp/fake'], pattern: /positive integer/i },
        { args: ['--apps', 'acme-saas', '--modes', 'grey-box'], pattern: /require --data-dir or KOVO_DATA_DIR/i },
      ]

      for (const tc of badCases) {
        const env: NodeJS.ProcessEnv = { ...process.env, KOVO_RB_HELDOUT_SALT: salt }
        delete env.KOVO_DATA_DIR
        const res = spawnSync('bash', ['scripts/batch-boundary.sh', ...tc.args], {
          cwd: repoDir,
          encoding: 'utf8',
          env,
        })
        assert.equal(res.status, 2, `expected exit 2 for ${tc.args.join(' ')}, got ${res.status}: ${res.stderr}`)
        assert.match(res.stderr, tc.pattern)
        assert.equal(existsSync(exposedFile), false, `EXPOSED_SEEDS.json must NOT be written on arg error (${tc.args.join(' ')})`)
        assert.equal(git(['status', '--porcelain']), '', 'working tree must remain clean after arg validation failure')
      }
    })

    test('does not write EXPOSED_SEEDS.json if a dev leg fails, and keeps git clean during all 4 certifying legs before recording exposure', (t) => {
      const { repoDir, gitSha, git } = initBatchBoundaryTempRepo(t)
      const salt = 'test-heldout-salt-do-not-leak-fedcba9876543210'
      const exposedFile = join(repoDir, EXPOSED_SEEDS_PATH)
      const traceFile = join(repoDir, '.kovo/leg-trace.jsonl')
      mkdirSync(join(repoDir, '.kovo'), { recursive: true })

      // 1. Failing dev leg leaves working tree completely clean (EXPOSED_SEEDS.json NOT written)
      const failRun = spawnSync(
        'bash',
        [
          'scripts/batch-boundary.sh',
          '--apps', 'acme-saas',
          '--modes', 'grey-box',
          '--data-dir', '/tmp/fake-data-dir',
          '--skip-regression-floor',
          '--skip-render',
        ],
        {
          cwd: repoDir,
          encoding: 'utf8',
          env: {
            ...process.env,
            KOVO_RB_HELDOUT_SALT: salt,
            TEST_LEG_TRACE: traceFile,
            TEST_FAIL_LEG: 'dev-agentic',
          },
        },
      )
      assert.notEqual(failRun.status, 0, 'simulated dev-agentic failure must exit non-zero')
      assert.equal(existsSync(exposedFile), false, 'EXPOSED_SEEDS.json must NOT be created when dev leg fails before held-out starts')
      assert.equal(git(['status', '--porcelain']), '', 'repo must stay clean for immediate retry after dev leg failure')

      // 2. Clean retry: all 4 legs run, observe dirty=false and no EXPOSED_SEEDS.json, then EXPOSED_SEEDS.json
      //    is written AFTER held-out legs complete and certifying rows promote into ledger.jsonl!
      rmSync(traceFile, { force: true })
      const passRun = spawnSync(
        'bash',
        [
          'scripts/batch-boundary.sh',
          '--apps', 'acme-saas',
          '--modes', 'grey-box',
          '--data-dir', '/tmp/fake-data-dir',
          '--skip-regression-floor',
          '--skip-render',
        ],
        {
          cwd: repoDir,
          encoding: 'utf8',
          env: {
            ...process.env,
            KOVO_RB_HELDOUT_SALT: salt,
            TEST_LEG_TRACE: traceFile,
          },
        },
      )
      assert.equal(passRun.status, 0, `expected clean batch-boundary PASS:\nSTDOUT:\n${passRun.stdout}\nSTDERR:\n${passRun.stderr}`)

      // Verify all 4 legs ran and EVERY leg saw dirty: false and EXPOSED_SEEDS.json absent
      const legTraces = readFileSync(traceFile, 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line) as { legName: string; dirty: boolean; exposedExists: boolean; seeds: number[] })
      assert.deepEqual(
        legTraces.map(x => x.legName),
        ['dev-no-llm', 'dev-agentic', 'heldout-no-llm', 'heldout-agentic'],
      )
      for (const trace of legTraces) {
        assert.equal(trace.dirty, false, `leg '${trace.legName}' must observe dirty: false`)
        assert.equal(trace.exposedExists, false, `leg '${trace.legName}' must run before EXPOSED_SEEDS.json is written`)
      }

      // Verify EXPOSED_SEEDS.json WAS written after held-out legs completed, with exact drawn seeds
      assert.equal(existsSync(exposedFile), true, 'EXPOSED_SEEDS.json must be written once held-out legs complete')
      const state = loadExposedSeedState(EXPOSED_SEEDS_PATH, repoDir)
      assert.equal(state.records.length, 1)
      assert.equal(state.records[0]!.domain, 'certify')
      assert.equal(state.records[0]!.gitSha, gitSha)
      assert.deepEqual(state.records[0]!.seeds, legTraces[2]!.seeds)
      assert.equal(state.records[0]!.seeds.length, 3)

      // Verify certifying held-out rows promoted cleanly into benchmarks/results/ledger.jsonl
      const promoted = readLedgerRows('benchmarks/results/ledger.jsonl', repoDir)
      const heldoutCertifying = promoted.filter(r => r.split === 'held-out' && r.certifying && !r.dirty)
      assert.equal(heldoutCertifying.length, 3, 'all 3 certifying held-out agentic rows must promote cleanly')

      // Held-out salt never leaked anywhere
      assert.equal(passRun.stdout.includes(salt), false, 'salt must never appear in stdout')
      assert.equal(passRun.stderr.includes(salt), false, 'salt must never appear in stderr')
      assert.equal(readFileSync(exposedFile, 'utf8').includes(salt), false, 'salt must never appear in EXPOSED_SEEDS.json')
    })
  })

  describe('R3-02 loopback ModelGate egress, preflight fail-fast, and model_error detail preservation', () => {
    test('gated cell profile streams through loopback ModelGate (peak>=1) with cellEnv, fails closed without KOVO_ALLOW_LOCAL_MODEL, and preserves EgressDenied detail without stream_drop misclassification', async (t) => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-gate-e2e-')
      const responseId = 'resp_r302_gate_ok'
      const ssePayload = [
        `event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: { id: responseId, status: 'in_progress', output: [] } })}\n\n`,
        `event: response.output_item.added\ndata: ${JSON.stringify({ type: 'response.output_item.added', output_index: 0, item: { id: 'msg_1', type: 'message', status: 'in_progress', role: 'assistant', content: [] } })}\n\n`,
        `event: response.output_text.delta\ndata: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, item_id: 'msg_1', content_index: 0, delta: 'gate-ok' })}\n\n`,
        `event: response.output_text.done\ndata: ${JSON.stringify({ type: 'response.output_text.done', output_index: 0, item_id: 'msg_1', content_index: 0, text: 'gate-ok' })}\n\n`,
        `event: response.output_item.done\ndata: ${JSON.stringify({ type: 'response.output_item.done', output_index: 0, item: { id: 'msg_1', type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text: 'gate-ok' }] } })}\n\n`,
        `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response: { id: responseId, status: 'completed', output: [{ id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'gate-ok' }] }], usage: { input_tokens: 10, output_tokens: 4, total_tokens: 14 } } })}\n\n`,
      ].join('')
      const gate = new ModelGate({
        maxInFlightStreams: 4,
        fetchImpl: (async () => new Response(ssePayload, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        })) as typeof fetch,
      })
      await gate.start()
      t.after(async () => { await gate.close() })

      const args = parseMatrixArgs(
        ['--apps', 'acme-saas', '--seeds', '1', '--modes', 'grey-box', '--data-dir', host.dir, '--out-dir', outDir],
        {},
      )
      const overrides = prepareGatedCellDataDirs(args, gate)
      const cell: MatrixCell = {
        app: 'acme-saas',
        seed: 1,
        mode: 'grey-box',
        seedSet: 'dev',
        label: 'acme-saas-seed1-grey-box',
      }
      const childEnvironment = cellEnv(
        cell,
        { ...args, dataDirOverrides: overrides, credentialsDirOverride: host.credDir },
        { PATH: process.env.PATH },
      )
      assert.equal(childEnvironment.KOVO_ALLOW_LOCAL_MODEL, '1')

      const prevCredEnv = process.env[CREDENTIALS_DIR_ENV]
      const prevLocalModel = process.env.KOVO_ALLOW_LOCAL_MODEL
      const prevOffline = process.env.KOVO_OFFLINE
      process.env[CREDENTIALS_DIR_ENV] = childEnvironment[CREDENTIALS_DIR_ENV]
      t.after(() => {
        if (prevCredEnv === undefined) delete process.env[CREDENTIALS_DIR_ENV]
        else process.env[CREDENTIALS_DIR_ENV] = prevCredEnv
        if (prevLocalModel === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
        else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocalModel
        if (prevOffline === undefined) delete process.env.KOVO_OFFLINE
        else process.env.KOVO_OFFLINE = prevOffline
      })

      const cellDataDir = join(outDir, 'cell-runtime')
      const nested = prepareIsolatedDataDir({ sourceDataDir: overrides[cell.label]!, targetDir: cellDataDir })
      const release = acquireCredentialsDirEnv(nested.credentialsDir)
      t.after(() => release())
      const cellStore = new Store(cellDataDir)
      t.after(() => cellStore.close())
      const resolved = privateModelProfiles(cellStore)
      assert.equal(resolved.length, 1)

      // 1. Without KOVO_ALLOW_LOCAL_MODEL: EgressGateway blocks before hitting gate (peak=0),
      //    agentTurn preserves the redacted EgressDenied detail, and classifyProviderFailure
      //    MUST NOT misclassify it as retryable stream_drop.
      delete process.env.KOVO_ALLOW_LOCAL_MODEL
      delete process.env.KOVO_OFFLINE
      const sessionDir = makeTmpDir(t, 'r302-session-')
      let blockedErr: Error | null = null
      try {
        await agentTurn({
          directory: sessionDir,
          sessionId: 'r302-blocked-check',
          requestId: randomUUID(),
          settings: resolved[0]!,
          profiles: resolved,
          scenario: 'worker-investigation',
          prompt: 'ping',
          signal: AbortSignal.timeout(10_000),
        })
      } catch (err) {
        blockedErr = err instanceof Error ? err : new Error(String(err))
      }
      assert.ok(blockedErr, 'loopback ModelGate call without KOVO_ALLOW_LOCAL_MODEL must fail closed')
      assert.match(blockedErr.message, /model_error.*Plaintext HTTP egress/i, 'agentTurn must preserve redacted model_error detail')
      assert.equal(blockedErr.message.includes(TEST_KEY_CANARY), false, 'error detail must never leak API key')
      assert.equal(gate.stats().peak, 0, 'EgressGateway must block before reaching loopback gate when KOVO_ALLOW_LOCAL_MODEL is unset')
      assert.equal(
        classifyProviderFailure(blockedErr),
        null,
        'EgressDenied detail in model_error must never be misclassified as retryable stream_drop',
      )

      // 2. With childEnvironment.KOVO_ALLOW_LOCAL_MODEL applied: providerPool reaches the loopback
      //    ModelGate cleanly and streams the response (peak >= 1).
      process.env.KOVO_ALLOW_LOCAL_MODEL = childEnvironment.KOVO_ALLOW_LOCAL_MODEL
      const { models, model } = providerPool(resolved, 'worker-investigation', {
        signal: AbortSignal.timeout(10_000),
        maxCalls: 2,
        maxTransportRetries: 0,
      })
      const stream = models.stream(model, {
        systemPrompt: 'Reply concisely.',
        messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
        tools: [],
      })
      for await (const _ev of stream) { /* consume */ }
      const res = await stream.result()
      assert.equal(res.stopReason, 'stop')
      assert.ok(gate.stats().peak >= 1, `expected loopback ModelGate peak >= 1, got ${gate.stats().peak}`)
    })

    test('assertAgenticPreflight fails fast (PreflightError exit 2) on loopback HTTP model profiles without KOVO_ALLOW_LOCAL_MODEL', () => {
      assert.throws(
        () => assertAgenticPreflight({
          hasProfiles: true,
          noLlm: false,
          allowInertWorkers: false,
          backendKind: 'docker',
          workerSessions: true,
          profileEndpoints: ['http://127.0.0.1:41234/kovo-gate/aHR0cHM6Ly9vcGVucm91dGVyLmFpL2FwaS92MQ'],
          localModelEnabled: false,
        }),
        (err: unknown) => err instanceof PreflightError && err.exitCode === 2 && /KOVO_ALLOW_LOCAL_MODEL=1/.test(err.message),
      )

      // Passes when KOVO_ALLOW_LOCAL_MODEL is enabled or when endpoint is public HTTPS
      assert.doesNotThrow(() => assertAgenticPreflight({
        hasProfiles: true,
        noLlm: false,
        allowInertWorkers: false,
        backendKind: 'docker',
        workerSessions: true,
        profileEndpoints: ['http://127.0.0.1:41234/kovo-gate/aHR0cHM6Ly9vcGVucm91dGVyLmFpL2FwaS92MQ'],
        localModelEnabled: true,
      }))
      assert.doesNotThrow(() => assertAgenticPreflight({
        hasProfiles: true,
        noLlm: false,
        allowInertWorkers: false,
        backendKind: 'docker',
        workerSessions: true,
        profileEndpoints: ['https://openrouter.ai/api/v1'],
        localModelEnabled: false,
      }))
    })
  })
})

// Consolidated from tests/r3-02-ledger-guard.test.ts.
describe('ledger provenance, isolation, drift gate, and worker source hash', () => {
  /**
   * R3-02 Stream A: Ledger Provenance Integrity, Hermetic Ledger Isolation & Drift Gate,
   * Real Floor Baseline Guard, and Deterministic Worker Source Hash Build.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha
  const WORKER_HASH = execFileSync('git', ['rev-parse', '--verify', 'HEAD:worker'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  }).trim()

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeValidRow(overrides: Partial<LedgerRow> = {}): LedgerRow {
    return {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      recordedAt: '2026-11-26T00:00:00.000Z',
      suite: 'realistic-bench',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: 'b'.repeat(64),
      app: 'acme-saas',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1,
      repeat: 1,
      certifying: true,
      reportable: true,
      status: 'VALID',
      targets: 22,
      confirmed: 14,
      recall: 14 / 22,
      rawPrecision: 1,
      strictPrecision: 1,
      precision: 1,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      validUnplantedCount: 0,
      costUsd: 0,
      durationMs: 12_000,
      ...overrides,
    }
  }

  function initTempGitRepo(dir: string): { rootSha: string; mainSha: string; sideSha: string } {
    const git = (args: string[]) =>
      execFileSync('git', args, {
        cwd: dir,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Kovo Test',
          GIT_AUTHOR_EMAIL: 'test@kovo.local',
          GIT_COMMITTER_NAME: 'Kovo Test',
          GIT_COMMITTER_EMAIL: 'test@kovo.local',
        },
      }).trim()

    git(['init', '-b', 'main'])
    writeFileSync(join(dir, 'README.md'), 'root\n')
    git(['add', 'README.md'])
    git(['commit', '-m', 'root'])
    const rootSha = git(['rev-parse', '--short=12', 'HEAD'])

    git(['checkout', '-b', 'side'])
    writeFileSync(join(dir, 'side.txt'), 'side\n')
    git(['add', 'side.txt'])
    git(['commit', '-m', 'side commit'])
    const sideSha = git(['rev-parse', '--short=12', 'HEAD'])

    git(['checkout', 'main'])
    writeFileSync(join(dir, 'main.txt'), 'main\n')
    git(['add', 'main.txt'])
    git(['commit', '-m', 'main commit'])
    const mainSha = git(['rev-parse', '--short=12', 'HEAD'])

    return { rootSha, mainSha, sideSha }
  }

  // ============================================================================
  // 1. Ledger Provenance Integrity (`validateLedgerRow` & `promoteLedgerRows`)
  // ============================================================================

  describe('R3-02 Step 1: validateLedgerRow & promoteLedgerRows provenance enforcement', () => {
    test('accepts real HEAD and ancestor commits, rejects fake SHAs and non-ancestor branch commits', (t) => {
      const repoDir = makeTmpDir(t, 'r302-git-')
      const { rootSha, mainSha, sideSha } = initTempGitRepo(repoDir)

      // Real HEAD & ancestor commit succeed
      assert.doesNotThrow(() => verifyGitShaProvenance(mainSha, repoDir))
      assert.doesNotThrow(() => verifyGitShaProvenance(rootSha, repoDir))
      assert.doesNotThrow(() => validateLedgerRow(makeValidRow({ gitSha: mainSha }), { repoRoot: repoDir }))
      assert.doesNotThrow(() => validateLedgerRow(makeValidRow({ gitSha: rootSha }), { repoRoot: repoDir }))

      // Fake hex SHAs rejected
      for (const fake of ['abc123def456', 'deadbeef1234', '000000000000']) {
        assert.throws(
          () => validateLedgerRow(makeValidRow({ gitSha: fake }), { repoRoot: repoDir }),
          /does not resolve to a commit in git/,
          `fake SHA '${fake}' must be rejected`,
        )
      }

      // Null / empty / non-hex SHAs rejected
      for (const bad of ['', '   ', 'unknown', 'sha-base', null as unknown as string]) {
        assert.throws(
          () => validateLedgerRow(makeValidRow({ gitSha: bad }), { repoRoot: repoDir }),
          /gitSha/,
          `invalid SHA '${String(bad)}' must be rejected`,
        )
      }

      // Real commit on a side branch that is NOT an ancestor of HEAD is rejected
      assert.throws(
        () => validateLedgerRow(makeValidRow({ gitSha: sideSha }), { repoRoot: repoDir }),
        /not an ancestor of HEAD/,
      )

      // Pure unit-test opt-out skipGitCheck bypasses git ancestry only when explicitly requested
      assert.doesNotThrow(() =>
        validateLedgerRow(makeValidRow({ gitSha: 'abc123def456' }), { repoRoot: repoDir, skipGitCheck: true }),
      )
    })

    test('rejects certifying=true && dirty=true and unknown workerSourceHash on certifying Docker rows', (t) => {
      const repoDir = makeTmpDir(t, 'r302-dirty-')
      const { mainSha } = initTempGitRepo(repoDir)

      // certifying=true && dirty=true is ALWAYS rejected (even with skipGitCheck: true)
      assert.throws(
        () => validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }), { repoRoot: repoDir }),
        /certifying=true while dirty=true/,
      )
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }), {
            repoRoot: repoDir,
            skipGitCheck: true,
          }),
        /certifying=true while dirty=true/,
      )

      // Non-certifying dirty dev run is permitted with a real ancestor commit
      assert.doesNotThrow(() =>
        validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: false, dirty: true }), { repoRoot: repoDir }),
      )

      // Certifying rows refuse workerSourceHash === 'unknown' (top-level, effectiveConfig, or alias)
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, workerSourceHash: 'unknown' }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )
      const { effectiveConfig } = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
        workerSourceHash: 'unknown',
      })
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, effectiveConfig }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )
      assert.throws(
        () =>
          validateLedgerRow(
            {
              ...makeValidRow({ gitSha: mainSha, certifying: true }),
              workerImageSourceHash: 'unknown',
            } as LedgerRow,
            { repoRoot: repoDir },
          ),
        /workerSourceHash/,
      )

      // Certifying Docker row missing workerSourceHash altogether is also refused
      const dockerMissingHash = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
      }).effectiveConfig
      assert.throws(
        () =>
          validateLedgerRow(makeValidRow({ gitSha: mainSha, certifying: true, effectiveConfig: dockerMissingHash }), {
            repoRoot: repoDir,
          }),
        /workerSourceHash/,
      )

      // Certifying Docker row with valid deterministic workerSourceHash succeeds
      const dockerValidHash = computeEffectiveConfig({
        verifierBackend: 'docker',
        workerImageId: 'sha256:1234567890abcdef',
        workerSourceHash: WORKER_HASH,
      }).effectiveConfig
      assert.doesNotThrow(() =>
        validateLedgerRow(
          makeValidRow({
            gitSha: mainSha,
            certifying: true,
            workerImageId: 'sha256:1234567890abcdef',
            workerSourceHash: WORKER_HASH,
            effectiveConfig: dockerValidHash,
          }),
          { repoRoot: repoDir },
        ),
      )
    })

    test('promoteLedgerRows rejects fake-SHA, non-ancestor, certifying+dirty, and unknown-hash rows while promoting clean HEAD rows', (t) => {
      const repoDir = makeTmpDir(t, 'r302-promote-')
      const { mainSha, sideSha } = initTempGitRepo(repoDir)
      const targetLedger = join(repoDir, 'committed.jsonl')

      // 1. Fake SHA file refused on promote
      const fakeFile = join(repoDir, 'fake.jsonl')
      writeFileSync(fakeFile, `${JSON.stringify(makeValidRow({ gitSha: 'abc123def456' }))}\n`)
      assert.throws(
        () => promoteLedgerRows(fakeFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /does not resolve to a commit in git/,
      )

      // 2. Non-ancestor SHA refused on promote
      const sideFile = join(repoDir, 'side.jsonl')
      writeFileSync(sideFile, `${JSON.stringify(makeValidRow({ gitSha: sideSha }))}\n`)
      assert.throws(
        () => promoteLedgerRows(sideFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /not an ancestor of HEAD/,
      )

      // 3. certifying && dirty refused on promote
      const dirtyFile = join(repoDir, 'dirty.jsonl')
      writeFileSync(dirtyFile, `${JSON.stringify(makeValidRow({ gitSha: mainSha, certifying: true, dirty: true }))}\n`)
      assert.throws(
        () => promoteLedgerRows(dirtyFile, { targetLedgerPath: targetLedger, repoRoot: repoDir }),
        /certifying=true while dirty=true/,
      )

      // 4. Clean HEAD row promotes cleanly and idempotently
      const cleanFile = join(repoDir, 'clean.jsonl')
      appendLedgerRow(makeValidRow({ gitSha: mainSha, dirty: false, certifying: true }), cleanFile, repoDir)
      const first = promoteLedgerRows(cleanFile, { targetLedgerPath: targetLedger, repoRoot: repoDir })
      assert.equal(first.promoted, 1)
      assert.equal(readLedgerRows(targetLedger, repoDir).length, 1)

      const second = promoteLedgerRows(cleanFile, { targetLedgerPath: targetLedger, repoRoot: repoDir })
      assert.equal(second.promoted, 0)
      assert.equal(second.skippedDuplicate, 1)
    })
  })

  // ============================================================================
  // 2. Hermetic KOVO_LEDGER_ROOT Isolation & run-fast-tests.sh Drift Gate
  // ============================================================================

  describe('R3-02 Step 2: KOVO_LEDGER_ROOT isolation and run-fast-tests.sh drift gate', () => {
    test('buildHermeticTestEnv isolates KOVO_LEDGER_ROOT outside repo checkout without altering effectiveConfigHash', (t) => {
      const sandbox = prepareHermeticTestDir(tmpdir(), 'r302-herm-')
      t.after(() => rmSync(sandbox, { recursive: true, force: true }))

      const env = buildHermeticTestEnv(sandbox, {
        baseEnv: {
          PATH: process.env.PATH,
          KOVO_LEDGER_ROOT: join(REPO_ROOT, 'benchmarks/results/runs'),
        },
      })
      assert.equal(env.KOVO_LEDGER_ROOT, join(resolve(sandbox), 'ledger'))
      assert.ok(existsSync(env.KOVO_LEDGER_ROOT!), 'prepareHermeticTestDir must create KOVO_LEDGER_ROOT')
      assert.equal(env.KOVO_LEDGER_ROOT!.startsWith(REPO_ROOT), false, 'KOVO_LEDGER_ROOT must be outside repo checkout')

      // KOVO_LEDGER_ROOT is non-behavioral and must never alter effectiveConfigHash
      const cfgA = computeEffectiveConfig({ env: { KOVO_LEDGER_ROOT: '/tmp/ledger-a' } })
      const cfgB = computeEffectiveConfig({ env: { KOVO_LEDGER_ROOT: '/tmp/ledger-b' } })
      assert.equal(cfgA.effectiveConfigHash, cfgB.effectiveConfigHash)
      assert.equal('KOVO_LEDGER_ROOT' in cfgA.effectiveConfig.kovoEnv, false)

      // resolveDefaultPerRunLedgerDir & appendPerRunLedgerRow honor KOVO_LEDGER_ROOT
      assert.equal(resolveDefaultPerRunLedgerDir({}), DEFAULT_PER_RUN_LEDGER_DIR)
      assert.equal(resolveDefaultPerRunLedgerDir({ KOVO_LEDGER_ROOT: env.KOVO_LEDGER_ROOT }), env.KOVO_LEDGER_ROOT)

      const ledgerEnv = withEnv({ KOVO_LEDGER_ROOT: env.KOVO_LEDGER_ROOT })
      t.after(() => ledgerEnv[Symbol.dispose]())

      const resolvedPath = perRunLedgerPath('r302-isolated-check')
      assert.ok(resolvedPath.startsWith(env.KOVO_LEDGER_ROOT!))

      const written = appendPerRunLedgerRow(makeValidRow(), { runId: 'r302-isolated-check' })
      assert.ok(written.path.startsWith(env.KOVO_LEDGER_ROOT!))
      assert.ok(existsSync(written.path))
      assert.equal(existsSync(join(REPO_ROOT, 'benchmarks/results/runs/r302-isolated-check.jsonl')), false)
    })

    test('run-fast-tests.sh passes when writing to KOVO_LEDGER_ROOT and fails on benchmarks/results drift', (t) => {
      const tmpTests = makeTmpDir(t, 'r302-drift-tests-')
      const leakFile = join(REPO_ROOT, `benchmarks/results/runs/r302-synthetic-leak-${process.pid}.jsonl`)
      t.after(() => {
        rmSync(leakFile, { force: true })
      })

      // 1. Clean test using KOVO_LEDGER_ROOT passes with zero drift
      writeFileSync(
        join(tmpTests, 'clean-ledger.test.ts'),
        `
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

test('writes inside KOVO_LEDGER_ROOT only', () => {
  assert.ok(process.env.KOVO_LEDGER_ROOT, 'KOVO_LEDGER_ROOT must be set by run-fast-tests.sh')
  writeFileSync(join(process.env.KOVO_LEDGER_ROOT!, 'isolated.jsonl'), '{"ok":true}\\n')
})
`,
      )

      const passRes = spawnSync(
        'bash',
        ['scripts/run-fast-tests.sh', '--suites-only', '--tests-dir', tmpTests, '--jobs', '1', '--json'],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.equal(passRes.status, 0, `expected clean run PASS: ${passRes.stderr}\n${passRes.stdout}`)
      const passJson = JSON.parse(passRes.stdout) as { ok: boolean; ledgerDrift: string[] }
      assert.equal(passJson.ok, true)
      assert.deepEqual(passJson.ledgerDrift, [])

      // 2. Rogue test leaking into benchmarks/results/runs/ fails fast-test drift gate
      writeFileSync(
        join(tmpTests, 'leaking-ledger.test.ts'),
        `
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { test } from 'node:test'

test('rogue leak into benchmarks/results/runs', () => {
  const target = ${JSON.stringify(leakFile)}
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, '{"leaked":true}\\n')
})
`,
      )

      const failRes = spawnSync(
        'bash',
        ['scripts/run-fast-tests.sh', '--suites-only', '--tests-dir', tmpTests, '--jobs', '1', '--json'],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      rmSync(leakFile, { force: true })
      assert.notEqual(failRes.status, 0, 'leaking into benchmarks/results/runs/ MUST fail run-fast-tests.sh')
      const failJson = JSON.parse(failRes.stdout) as { ok: boolean; ledgerDrift: string[] }
      assert.equal(failJson.ok, false)
      assert.ok(failJson.ledgerDrift.length > 0, 'ledgerDrift must report the leaked file')
      assert.ok(
        failJson.ledgerDrift.some(entry => entry.includes('benchmarks/results/runs/')),
        `expected benchmarks/results/runs/ in ledgerDrift, got: ${JSON.stringify(failJson.ledgerDrift)}`,
      )
    })
  })

  // ============================================================================
  // 3. Vacuous Floor Baseline Guard (`scripts/regression-floor.sh`)
  // ============================================================================

  describe('R3-02 Step 3: regression-floor.sh refuses vacuous baselines', () => {
    test('fails closed on null gitSha or empty confirmedIds (and on vacuous --write-baseline)', (t) => {
      const dir = makeTmpDir(t, 'r302-floor-')
      const actualPass = join(dir, 'actual-pass.json')
      writeFileSync(
        actualPass,
        JSON.stringify({
          gitSha: HEAD_SHA,
          targetsTotal: 2,
          confirmedCount: 2,
          falsePositiveCount: 0,
          perTarget: [
            { id: 'acme-saas:42:site-01', vulnClass: 'sqli', isDecoy: false, outcome: 'confirmed' },
            { id: 'acme-saas:42:site-02', vulnClass: 'bola', isDecoy: false, outcome: 'confirmed' },
          ],
        }),
      )

      // Case A: gitSha: null with populated confirmedIds -> FAIL
      const nullShaBaseline = join(dir, 'null-sha.json')
      writeFileSync(
        nullShaBaseline,
        JSON.stringify({
          schemaVersion: 1,
          suites: {
            'realistic-no-llm': {
              gitSha: null,
              targetsTotal: 2,
              confirmedCount: 2,
              falsePositiveCount: 0,
              confirmedIds: ['acme-saas:42:site-01', 'acme-saas:42:site-02'],
            },
          },
        }),
      )
      const resNullSha = spawnSync(
        'bash',
        [
          'scripts/regression-floor.sh',
          '--skip-golden', '--skip-boundaries', '--with-floor',
          '--baseline', nullShaBaseline,
          '--actual-json', actualPass,
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.notEqual(resNullSha.status, 0, 'null gitSha baseline MUST fail closed')
      assert.match(resNullSha.stderr, /missing or null gitSha/)

      // Case B: valid gitSha with empty confirmedIds: [] -> FAIL
      const emptyIdsBaseline = join(dir, 'empty-ids.json')
      writeFileSync(
        emptyIdsBaseline,
        JSON.stringify({
          schemaVersion: 1,
          suites: {
            'realistic-no-llm': {
              gitSha: HEAD_SHA,
              targetsTotal: 2,
              confirmedCount: 2,
              falsePositiveCount: 0,
              confirmedIds: [],
            },
          },
        }),
      )
      const resEmptyIds = spawnSync(
        'bash',
        [
          'scripts/regression-floor.sh',
          '--skip-golden', '--skip-boundaries', '--with-floor',
          '--baseline', emptyIdsBaseline,
          '--actual-json', actualPass,
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.notEqual(resEmptyIds.status, 0, 'empty confirmedIds baseline MUST fail closed')
      assert.match(resEmptyIds.stderr, /empty confirmedIds/)

      // Case C: --write-baseline refuses vacuous actual (null gitSha or empty confirmedIds)
      const vacuousActual = join(dir, 'actual-vacuous.json')
      writeFileSync(
        vacuousActual,
        JSON.stringify({
          gitSha: null,
          targetsTotal: 2,
          confirmedCount: 0,
          falsePositiveCount: 0,
          perTarget: [],
        }),
      )
      const resVacuousWrite = spawnSync(
        'bash',
        [
          'scripts/regression-floor.sh',
          '--skip-golden', '--skip-boundaries', '--with-floor',
          '--baseline', join(dir, 'should-not-write.json'),
          '--actual-json', vacuousActual,
          '--write-baseline',
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.notEqual(resVacuousWrite.status, 0, '--write-baseline MUST refuse vacuous actual')
      assert.equal(existsSync(join(dir, 'should-not-write.json')), false)

      // Case D: Real baseline with non-null gitSha and non-empty confirmedIds PASSES
      const realBaseline = join(dir, 'real.json')
      const writeReal = spawnSync(
        'bash',
        [
          'scripts/regression-floor.sh',
          '--skip-golden', '--skip-boundaries', '--with-floor',
          '--baseline', realBaseline,
          '--actual-json', actualPass,
          '--write-baseline',
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.equal(writeReal.status, 0, writeReal.stderr)
      const checkReal = spawnSync(
        'bash',
        [
          'scripts/regression-floor.sh',
          '--skip-golden', '--skip-boundaries', '--with-floor',
          '--baseline', realBaseline,
          '--actual-json', actualPass,
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      )
      assert.equal(checkReal.status, 0, checkReal.stderr)
    })
  })

  // ============================================================================
  // 4. Deterministic Worker Source Hash (`scripts/worker-source-hash.sh` & `package.json`)
  // ============================================================================

  describe('R3-02 Step 4: worker-source-hash.sh & package.json worker:build', () => {
    test('prints deterministic 40-hex git tree hash matching HEAD:worker and is wired in package.json', (t) => {
      const res = spawnSync('bash', ['scripts/worker-source-hash.sh', '--print-hash'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
      })
      assert.equal(res.status, 0, res.stderr)
      const printed = res.stdout.trim()
      assert.match(printed, /^[0-9a-f]{40}$/)
      assert.notEqual(printed, 'unknown')
      assert.equal(printed, WORKER_HASH)

      // Non-git fallback still prints a deterministic 40-hex non-'unknown' hash
      const nonGitRoot = makeTmpDir(t, 'r302-nongit-')
      mkdirSync(join(nonGitRoot, 'scripts'), { recursive: true })
      mkdirSync(join(nonGitRoot, 'worker'), { recursive: true })
      writeFileSync(
        join(nonGitRoot, 'scripts/worker-source-hash.sh'),
        readFileSync(join(REPO_ROOT, 'scripts/worker-source-hash.sh'), 'utf8'),
      )
      writeFileSync(join(nonGitRoot, 'worker/bridge.ts'), '// worker fixture\n')
      const fb1 = spawnSync('bash', [join(nonGitRoot, 'scripts/worker-source-hash.sh'), '--print-hash'], {
        cwd: nonGitRoot,
        encoding: 'utf8',
      })
      const fb2 = spawnSync('bash', [join(nonGitRoot, 'scripts/worker-source-hash.sh'), '--print-hash'], {
        cwd: nonGitRoot,
        encoding: 'utf8',
      })
      assert.equal(fb1.status, 0, fb1.stderr)
      assert.match(fb1.stdout.trim(), /^[0-9a-f]{40}$/)
      assert.notEqual(fb1.stdout.trim(), 'unknown')
      assert.equal(fb1.stdout.trim(), fb2.stdout.trim())

      // package.json worker:build invokes scripts/worker-source-hash.sh and preserves kovo-worker:v4
      const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as {
        scripts: Record<string, string>
      }
      assert.ok(pkg.scripts['worker:build']?.includes('scripts/worker-source-hash.sh'))
      assert.ok(pkg.scripts['worker:build']?.includes('kovo-worker:v4'))
    })
  })
})

// Consolidated from tests/r3-tmpdir-default.test.ts.
describe('tmpfs-safe TMPDIR defaults for merge and fast-test runners', () => {
  /**
   * Regression tests for `/tmp` tmpfs protection + short AF_UNIX-safe TMPDIR paths in
   * `scripts/merge-stream.sh` and `scripts/run-fast-tests.sh`.
   *
   * Verifies:
   *  1. When `TMPDIR` is unset/empty and `KOVO_TMPDIR` (or `$HOME/guardian-bench-tmp`)
   *     exists and is writable, both scripts create a per-invocation `kg-*` subdirectory
   *     on disk; when that path exceeds 24 bytes, they bridge it via a short `/tmp/kt-*`
   *     symlink (`<= 24` bytes) resolving via `realpathSync` into `KOVO_TMPDIR`, and remove
   *     BOTH the symlink and target directory cleanly on exit (pass or fail).
   *  2. When the real `kg-*` path is already `<= 24` bytes, `TMPDIR` points directly to it
   *     without creating an unnecessary `/tmp/kt-*` symlink.
   *  3. When neither `KOVO_TMPDIR` nor `$HOME/guardian-bench-tmp` exists, both scripts
   *     fall back cleanly to `/tmp` with zero errors.
   *  4. When `TMPDIR` is already explicitly set by the caller, both scripts preserve it
   *     and never delete the caller's directory on exit.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
  const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function pathAbsent(p: string): boolean {
    try {
      lstatSync(p)
      return false
    } catch {
      return true
    }
  }

  function cleanTmpEnv(overrides: Record<string, string | undefined>): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = { ...process.env }
    delete env.TMPDIR
    delete env.TMP
    delete env.TEMP
    delete env.KOVO_TMPDIR
    for (const [k, v] of Object.entries(overrides)) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
    return env
  }

  function initTempGitRepo(t: { after: (fn: () => void) => void }): {
    repo: string
    git: (...args: string[]) => string
  } {
    const repo = makeTempDir(t, 'kt-repo-')
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
    git('init', '-b', 'main')
    git('config', 'user.email', 'tmpdir-test@example.invalid')
    git('config', 'user.name', 'Tmpdir Tester')
    writeFileSync(join(repo, 'app.txt'), 'ok\n')
    git('add', '.')
    git('commit', '-m', 'initial main')
    git('checkout', '-b', 'feat/change')
    writeFileSync(join(repo, 'app.txt'), 'updated\n')
    git('add', '.')
    git('commit', '-m', 'update app')
    git('checkout', 'main')
    return { repo, git }
  }

  interface MergeProbeData {
    cwd: string
    tmpdir: string
    tmpdirReal: string
    tmpdirIsSymlink: boolean
  }

  function makeMergeProbeGate(markerPath: string, exitCode = 0): string {
    const script =
      `const fs = require("node:fs");` +
      `const td = process.env.TMPDIR || "";` +
      `fs.writeFileSync(process.argv[1], JSON.stringify({` +
      `  cwd: process.cwd(),` +
      `  tmpdir: td,` +
      `  tmpdirReal: td ? fs.realpathSync(td) : "",` +
      `  tmpdirIsSymlink: td ? fs.lstatSync(td).isSymbolicLink() : false,` +
      `}));` +
      (exitCode !== 0 ? `process.exit(${exitCode});` : '')
    return `node -e '${script}' ${JSON.stringify(markerPath)}`
  }

  test('merge-stream.sh uses short symlinked TMPDIR for long KOVO_TMPDIR, cleans up symlink + target on pass/fail, and falls back cleanly', (t) => {
    const { repo } = initTempGitRepo(t)
    const stateDir = makeTempDir(t, 'kt-state-')
    const kovoTmpRoot = makeTempDir(t, 'kt-kovo-')
    const longKovoTmp = join(kovoTmpRoot, 'deeply-nested-btrfs-storage-path-exceeding-fifty-bytes')
    mkdirSync(longKovoTmp, { recursive: true })
    assert.ok(longKovoTmp.length > 50, `expected long KOVO_TMPDIR > 50 bytes, got ${longKovoTmp.length}`)
    const longKovoTmpReal = realpathSync(longKovoTmp)
    const markerDir = makeTempDir(t, 'kt-mark-')

    // (a) Long KOVO_TMPDIR (>50 bytes) & TMPDIR unset -> short TMPDIR (<=24 bytes) resolving into KOVO_TMPDIR/kg-*, both cleaned on EXIT (pass)
    const passMarker = join(markerDir, 'pass.json')
    const passRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(passMarker), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, KOVO_TMPDIR: longKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(passRes.status, 0, `merge-stream dry-run failed: ${passRes.stderr}`)
    const passData = JSON.parse(readFileSync(passMarker, 'utf8')) as MergeProbeData
    assert.ok(
      passData.tmpdir.length > 0 && passData.tmpdir.length <= 24,
      `expected short TMPDIR <= 24 bytes, got ${passData.tmpdir.length} (${passData.tmpdir})`,
    )
    assert.equal(passData.tmpdirIsSymlink, true, `expected symlinked TMPDIR for long KOVO_TMPDIR, got ${passData.tmpdir}`)
    assert.ok(
      passData.tmpdirReal.startsWith(`${longKovoTmpReal}/kg-`),
      `expected realpath(TMPDIR) under ${longKovoTmpReal}/kg-*, got ${passData.tmpdirReal}`,
    )
    assert.ok(
      passData.cwd.startsWith(`${passData.tmpdirReal}/kovo-merge-stream-`),
      `expected merge worktree under ${passData.tmpdirReal}/kovo-merge-stream-*, got ${passData.cwd}`,
    )
    assert.equal(pathAbsent(passData.tmpdir), true, 'short TMPDIR symlink must be removed on exit')
    assert.equal(pathAbsent(passData.tmpdirReal), true, 'real TMPDIR target dir must be removed on exit')
    assert.deepEqual(readdirSync(longKovoTmp), [], 'KOVO_TMPDIR must have no leftover kg-* subdirs after pass')

    // (a2) Cleanup removes BOTH symlink and target dir even on gate failure
    const failMarker = join(markerDir, 'fail.json')
    const failRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(failMarker, 1), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, KOVO_TMPDIR: longKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.notEqual(failRes.status, 0, 'failing gate must exit non-zero')
    const failData = JSON.parse(readFileSync(failMarker, 'utf8')) as MergeProbeData
    assert.ok(failData.tmpdir.length <= 24, `expected short TMPDIR <= 24 bytes on failure, got ${failData.tmpdir}`)
    assert.ok(failData.tmpdirReal.startsWith(`${longKovoTmpReal}/kg-`))
    assert.equal(pathAbsent(failData.tmpdir), true, 'short TMPDIR symlink must be removed even on gate failure')
    assert.equal(pathAbsent(failData.tmpdirReal), true, 'real TMPDIR target dir must be removed even on gate failure')
    assert.deepEqual(readdirSync(longKovoTmp), [], 'KOVO_TMPDIR must have no leftovers after failure')

    // (a3) Short KOVO_TMPDIR where REAL_TMPDIR <= 24 bytes -> exported directly without symlink
    const shortKovoTmp = mkdtempSync('/tmp/ks-')
    t.after(() => rmSync(shortKovoTmp, { recursive: true, force: true }))
    // '/tmp/ks-XXXXXX' is 14 bytes; '/tmp/ks-XXXXXX/kg-YYYYYY' is 24 bytes (<= 24).
    assert.ok(shortKovoTmp.length + '/kg-XXXXXX'.length <= 24, `expected short real tmpdir <= 24 bytes for ${shortKovoTmp}`)
    const shortMarker = join(markerDir, 'short.json')
    const shortRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(shortMarker), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, KOVO_TMPDIR: shortKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(shortRes.status, 0, `short KOVO_TMPDIR merge-stream failed: ${shortRes.stderr}`)
    const shortData = JSON.parse(readFileSync(shortMarker, 'utf8')) as MergeProbeData
    assert.equal(shortData.tmpdirIsSymlink, false, `expected direct TMPDIR without symlink when <= 24 bytes, got ${shortData.tmpdir}`)
    assert.ok(shortData.tmpdir.startsWith(`${shortKovoTmp}/kg-`), `expected ${shortKovoTmp}/kg-*, got ${shortData.tmpdir}`)
    assert.equal(pathAbsent(shortData.tmpdir), true, 'direct short TMPDIR must be removed on exit')
    assert.deepEqual(readdirSync(shortKovoTmp), [], 'short KOVO_TMPDIR must be clean after exit')

    // (b) KOVO_TMPDIR points to nonexistent dir & TMPDIR unset -> falls back cleanly to /tmp
    const missingKovoTmp = join(markerDir, 'does-not-exist')
    const fbMarker = join(markerDir, 'fallback.json')
    const fbRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(fbMarker), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, KOVO_TMPDIR: missingKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(fbRes.status, 0, `fallback merge-stream failed: ${fbRes.stderr}`)
    const fbData = JSON.parse(readFileSync(fbMarker, 'utf8')) as MergeProbeData
    assert.equal(fbData.tmpdir, '', 'TMPDIR should remain unset when KOVO_TMPDIR does not exist')
    assert.ok(fbData.cwd.startsWith('/tmp/kovo-merge-stream-'), `expected /tmp fallback worktree, got ${fbData.cwd}`)
    assert.equal(existsSync(missingKovoTmp), false, 'nonexistent KOVO_TMPDIR must not be created')

    // (c) Explicit caller TMPDIR is preserved and never deleted on exit
    const callerTmp = makeTempDir(t, 'kt-caller-')
    const expMarker = join(markerDir, 'explicit.json')
    const expRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(expMarker), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, TMPDIR: callerTmp, KOVO_TMPDIR: longKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(expRes.status, 0, `explicit TMPDIR merge-stream failed: ${expRes.stderr}`)
    const expData = JSON.parse(readFileSync(expMarker, 'utf8')) as MergeProbeData
    assert.equal(expData.tmpdir, callerTmp, 'caller TMPDIR must be preserved')
    assert.ok(expData.cwd.startsWith(`${realpathSync(callerTmp)}/kovo-merge-stream-`), 'worktree must use caller TMPDIR')
    assert.equal(existsSync(callerTmp), true, 'caller TMPDIR must NOT be deleted on exit')
    assert.deepEqual(readdirSync(longKovoTmp), [], 'KOVO_TMPDIR must remain untouched when TMPDIR is set')

    // (d) Default $HOME/guardian-bench-tmp discovery when KOVO_TMPDIR and TMPDIR are both unset
    const fakeHome = makeTempDir(t, 'kt-home-')
    const defaultBenchTmp = join(fakeHome, 'guardian-bench-tmp')
    mkdirSync(defaultBenchTmp, { recursive: true })
    const defaultBenchTmpReal = realpathSync(defaultBenchTmp)
    const homeMarker = join(markerDir, 'home.json')
    const homeRes = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'feat/change', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', makeMergeProbeGate(homeMarker), '--json'],
      {
        cwd: repo,
        env: cleanTmpEnv({ KOVO_GATE_STATE_DIR: stateDir, HOME: fakeHome }),
        encoding: 'utf8',
      },
    )
    assert.equal(homeRes.status, 0, `default HOME bench-tmp merge-stream failed: ${homeRes.stderr}`)
    const homeData = JSON.parse(readFileSync(homeMarker, 'utf8')) as MergeProbeData
    assert.ok(homeData.tmpdir.length > 0 && homeData.tmpdir.length <= 24, `expected short TMPDIR <= 24 bytes, got ${homeData.tmpdir}`)
    assert.ok(
      homeData.tmpdirReal.startsWith(`${defaultBenchTmpReal}/kg-`),
      `expected realpath(TMPDIR) under ${defaultBenchTmpReal}/kg-*, got ${homeData.tmpdirReal}`,
    )
    assert.equal(pathAbsent(homeData.tmpdir), true, 'short TMPDIR symlink must be removed after exit')
    assert.equal(pathAbsent(homeData.tmpdirReal), true, 'real TMPDIR under $HOME/guardian-bench-tmp must be removed after exit')
    assert.deepEqual(readdirSync(defaultBenchTmp), [], '$HOME/guardian-bench-tmp must be clean after exit')
  })

  interface RftProbeData {
    childTmp: string
    childTmpReal: string
    parentTmp: string
    parentTmpReal: string
    parentIsSymlink: boolean
  }

  test('run-fast-tests.sh uses short symlinked TMPDIR for long KOVO_TMPDIR, cleans up symlink + target on exit, and falls back cleanly', (t) => {
    const miniTestsDir = makeTempDir(t, 'kt-tests-')
    const kovoTmpRoot = makeTempDir(t, 'kt-rft-')
    const longKovoTmp = join(kovoTmpRoot, 'deeply-nested-btrfs-storage-path-exceeding-fifty-bytes')
    mkdirSync(longKovoTmp, { recursive: true })
    assert.ok(longKovoTmp.length > 50, `expected long KOVO_TMPDIR > 50 bytes, got ${longKovoTmp.length}`)
    const longKovoTmpReal = realpathSync(longKovoTmp)
    const markerDir = makeTempDir(t, 'kt-rft-m-')

    const markerFile = join(markerDir, 'observed.json')
    // Mini test records its observed hermetic TMPDIR and parent run TMPDIR before exit cleanup runs.
    writeFileSync(
      join(miniTestsDir, 'probe-tmpdir.test.ts'),
      `import { lstatSync, realpathSync, writeFileSync } from 'node:fs'\n` +
        `import { dirname } from 'node:path'\n` +
        `import { test } from 'node:test'\n` +
        `test('record tmpdir', () => {\n` +
        `  const childTmp = process.env.TMPDIR || ''\n` +
        `  const parentTmp = childTmp ? dirname(dirname(childTmp)) : ''\n` +
        `  writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify({\n` +
        `    childTmp,\n` +
        `    childTmpReal: childTmp ? realpathSync(childTmp) : '',\n` +
        `    parentTmp,\n` +
        `    parentTmpReal: parentTmp ? realpathSync(parentTmp) : '',\n` +
        `    parentIsSymlink: parentTmp ? lstatSync(parentTmp).isSymbolicLink() : false,\n` +
        `  }))\n` +
        `})\n`,
    )

    // (a) Long KOVO_TMPDIR (>50 bytes) & TMPDIR unset -> effective parent TMPDIR <= 24 bytes resolving into KOVO_TMPDIR/kg-*, both cleaned on exit
    const res = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--tests-dir', miniTestsDir, '--jobs', '1', '--json'],
      {
        cwd: REPO_ROOT,
        env: cleanTmpEnv({ KOVO_TMPDIR: longKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(res.status, 0, `run-fast-tests failed: ${res.stdout}\n${res.stderr}`)
    const observed = JSON.parse(readFileSync(markerFile, 'utf8')) as RftProbeData
    assert.ok(
      observed.parentTmp.length > 0 && observed.parentTmp.length <= 24,
      `expected effective run TMPDIR <= 24 bytes, got ${observed.parentTmp.length} (${observed.parentTmp})`,
    )
    assert.equal(observed.parentIsSymlink, true, `expected symlinked run TMPDIR for long KOVO_TMPDIR, got ${observed.parentTmp}`)
    assert.ok(
      observed.parentTmpReal.startsWith(`${longKovoTmpReal}/kg-`),
      `expected realpath(TMPDIR) under ${longKovoTmpReal}/kg-*, got ${observed.parentTmpReal}`,
    )
    assert.ok(
      observed.childTmpReal.startsWith(`${observed.parentTmpReal}/kf-`),
      `expected child sandbox realpath inside ${observed.parentTmpReal}/kf-*, got ${observed.childTmpReal}`,
    )
    assert.equal(pathAbsent(observed.parentTmp), true, 'short TMPDIR symlink must be removed on exit')
    assert.equal(pathAbsent(observed.parentTmpReal), true, 'real TMPDIR target dir must be removed on exit')
    assert.deepEqual(readdirSync(longKovoTmp), [], 'run-fast-tests must remove per-run kg-* dir on exit')

    // (b) KOVO_TMPDIR points to nonexistent dir & TMPDIR unset -> falls back cleanly to /tmp
    const missingDir = join(markerDir, 'missing-kovo-tmp')
    const fbRes = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--tests-dir', miniTestsDir, '--jobs', '1', '--json'],
      {
        cwd: REPO_ROOT,
        env: cleanTmpEnv({ KOVO_TMPDIR: missingDir }),
        encoding: 'utf8',
      },
    )
    assert.equal(fbRes.status, 0, `run-fast-tests fallback failed: ${fbRes.stdout}\n${fbRes.stderr}`)
    const observedFallback = JSON.parse(readFileSync(markerFile, 'utf8')) as RftProbeData
    assert.ok(
      observedFallback.childTmp.startsWith('/tmp/kf-'),
      `expected /tmp/kf-* fallback when KOVO_TMPDIR is absent, got ${observedFallback.childTmp}`,
    )
    assert.equal(existsSync(missingDir), false, 'nonexistent KOVO_TMPDIR must not be created')

    // (c) Explicit caller TMPDIR is preserved and not deleted on exit
    const callerTmp = makeTempDir(t, 'kt-rft-caller-')
    const expRes = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--tests-dir', miniTestsDir, '--jobs', '1', '--json'],
      {
        cwd: REPO_ROOT,
        env: cleanTmpEnv({ TMPDIR: callerTmp, KOVO_TMPDIR: longKovoTmp }),
        encoding: 'utf8',
      },
    )
    assert.equal(expRes.status, 0, `run-fast-tests explicit TMPDIR failed: ${expRes.stdout}\n${expRes.stderr}`)
    const observedExplicit = JSON.parse(readFileSync(markerFile, 'utf8')) as RftProbeData
    assert.ok(
      observedExplicit.childTmp.startsWith(`${resolve(callerTmp)}/kf-`),
      `expected child TMPDIR under explicit caller TMPDIR ${callerTmp}, got ${observedExplicit.childTmp}`,
    )
    assert.equal(existsSync(callerTmp), true, 'explicit caller TMPDIR must not be deleted on exit')
    assert.deepEqual(readdirSync(longKovoTmp), [], 'KOVO_TMPDIR must remain unused when TMPDIR is set')
  })
})
