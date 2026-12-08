// @isolated: spawns worker-gate.sh / merge-stream.sh in temp git worktrees and walks the live repo with check-unwired; formerly path-isolated as r3-gate* and slow-seeded r3-09
/**
 * @fixes R3-09
 *
 * Gate scoping & reachability suite.
 *
 * Consolidates the former per-ticket gate-infrastructure suites: the `worker-gate.sh` /
 * `merge-stream.sh` / `run-fast-tests.sh` narrow-diff scoping and seeded incremental `tsc` speedups,
 * and the run-scoped state / direct DB write / production-entrypoint reachability ratchets
 * (`check-run-scoped-state.ts`, `check-direct-db-writes.ts`, `check-unwired.ts`).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type * as CheckDirectDbWrites from '../scripts/check-direct-db-writes.ts'
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'
import type * as CheckRunScopedState from '../scripts/check-run-scoped-state.ts'
import { runUnwiredCheck } from '../scripts/check-unwired.ts'
import type * as CheckUnwired from '../scripts/check-unwired.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { RunOrchestrationStateStore } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { defaultRetryGovernor } from '../src/server/runtime/llm/retry-backoff.ts'
import { runExportInWorker } from './helpers/run-export-in-worker.ts'

// Consolidated from tests/r3-gate-speedups.test.ts.
describe('R3 gate speedups (narrow-diff scoping, seeded incremental tsc)', () => {
  /**
   * Behavioral regression tests for `scripts/worker-gate.sh`, `scripts/merge-stream.sh`,
   * and `scripts/run-fast-tests.sh` speedups:
   *
   *  1. Narrow non-code diff (`.github/workflows/release.yml`, `docs/foo.md`):
   *     skips `tsc`, `check-unwired.ts`, and fast test suites while still running all fast
   *     static & trailer guards and exiting PASS cleanly. Touching `ARCHITECTURE.md` still
   *     runs `check-unwired.ts` while skipping `tsc` and fast tests.
   *  2. Narrow test-only diff (`tests/some-fast.test.ts` only):
   *     runs seeded incremental `tsc` and ONLY that touched test file (skipping unrelated suites).
   *  3. Code/config/helper/kernel/empty/invalid-base diffs:
   *     fail closed to FULL gate (`tsc` + `check-unwired.ts` + all fast suites), never scoping down.
   *  4. `KOVO_GATE_FULL=1` and `--full` (`worker-gate.sh` & `merge-stream.sh`):
   *     override narrow scoping and force full gate.
   *  5. Seeded `tsc --incremental` caching:
   *     produces `.kovo/tsc.tsbuildinfo` invisible to `git status --porcelain`, atomically updates
   *     `KOVO_TSC_CACHE_FILE` on clean `main` PASS and on `merge-stream.sh` fast-forward PASS
   *     (never on `--dry-run`), seeds & rebases paths into a second worktree at a different depth,
   *     recovers cleanly from a corrupt seed, and fails closed on a real TypeScript type error.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  const STATIC_CHECK_STUBS = [
    'check-v8-contamination.ts',
    'check-fixture-contamination.ts',
    'check-direct-db-writes.ts',
    'check-run-scoped-state.ts',
    'check-clones.ts',
    'check-function-growth.ts',
    'check-test-shape.ts',
    'check-security-optional.ts',
    'check-empty-catch.ts',
    'check-exhaustive.ts',
    'check-kernel-purity.ts',
    'check-layer-boundaries.ts',
    'check-boundaries-fast.ts',
    'check-no-prose-regex.ts',
    'check-extension-footprint.ts',
    'check-prod-deps.ts',
    'check-contract-change.ts',
    'check-verdict-flip.ts',
    'check-fix-provenance.ts',
    'check-unwired.ts',
    'check-kernel-review.ts',
  ] as const

  interface ScopePlan {
    mode: 'full' | 'narrow'
    reason: string
    baseRef: string | null
    changedFiles: string[]
    runTsc: boolean
    runUnwired: boolean
    fastTestMode: 'full' | 'scoped' | 'skip'
    scopedTestFiles: string[]
  }

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  /**
   * Immutable fixture template, built ONCE per file and copied per test (each test still gets its
   * own private repo copy). The stub static/trailer check scripts live in a shared read-only dir and
   * are committed into the template as symlinks: `node` resolves the main module to that stable
   * realpath. The realpath is a plain `.mjs` file, so the gate's `node scripts/check-*.ts`
   * invocations (~300 per file) load it as plain ESM with no TypeScript type-strip startup cost.
   */
  interface GateRepoTemplate {
    repo: string
    baseSha: string
  }

  let gateRepoTemplate: GateRepoTemplate | null = null

  function buildGateRepoTemplate(templateRoot: string): GateRepoTemplate {
    const repo = join(templateRoot, 'repo')
    const stubDir = join(templateRoot, 'stubs')
    mkdirSync(repo, { recursive: true })
    mkdirSync(stubDir, { recursive: true })
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

    git('init', '-b', 'main')
    git('config', 'user.email', 'gate-speedups-test@example.invalid')
    git('config', 'user.name', 'Gate Speedups Tester')

    mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })
    mkdirSync(join(repo, 'plans'), { recursive: true })
    mkdirSync(join(repo, 'docs'), { recursive: true })
    mkdirSync(join(repo, '.github/workflows'), { recursive: true })
    mkdirSync(join(repo, 'build/server'), { recursive: true })
    mkdirSync(join(repo, 'build/client'), { recursive: true })
    writeFileSync(join(repo, 'build/server/server.js'), '// stub\n')

    writeFileSync(join(repo, '.gitignore'), 'node_modules\nnode_modules/\n/build/\n/.kovo/\n')
    writeFileSync(
      join(repo, 'package.json'),
      JSON.stringify({ name: 'mini-kovo-gate', private: true, type: 'module', scripts: { check: 'tsc --noEmit' } }, null, 2) + '\n',
    )
    writeFileSync(
      join(repo, 'tsconfig.json'),
      JSON.stringify(
        {
          compilerOptions: {
            target: 'ES2024',
            module: 'ESNext',
            moduleResolution: 'bundler',
            allowImportingTsExtensions: true,
            verbatimModuleSyntax: true,
            lib: ['ES2024'],
            // Minimal ambient `node:*` declarations (src/node-ambient.d.ts below) instead of the full
            // @types/node graph: every gate run's tsc (~11 per file) stays ~0.4s CPU instead of ~1.2s,
            // while still exercising the same seeded incremental tsc + TS diagnostics behavior.
            types: [],
            strict: true,
            skipLibCheck: true,
            noEmit: true,
          },
          include: ['src', 'tests'],
        },
        null,
        2,
      ) + '\n',
    )

    // Copy real gate scripts & test runner helpers under test.
    for (const rel of [
      'scripts/worker-gate.sh',
      'scripts/merge-stream.sh',
      'scripts/lib/merge-early-layer1.sh',
      'scripts/run-fast-tests.sh',
      'scripts/test-tiers.ts',
      'scripts/runtime-profile.ts',
      'scripts/kernel-manifest.json',
    ]) {
      copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
    }

    // Lightweight stub static/trailer scripts that record every invocation to GATE_CHECK_LOG.
    // Same ESM `type: module` package scope as the mini repo; committed as symlinks (see above).
    writeFileSync(join(stubDir, 'package.json'), JSON.stringify({ private: true, type: 'module' }) + '\n')
    for (const name of STATIC_CHECK_STUBS) {
      const stubTarget = join(stubDir, name.replace(/\.ts$/, '.mjs'))
      writeFileSync(
        stubTarget,
        `import { appendFileSync } from 'node:fs'\n` +
          `const log = process.env.GATE_CHECK_LOG\n` +
          `if (log) appendFileSync(log, ${JSON.stringify(name)} + '\\n')\n` +
          `console.log(${JSON.stringify(`PASS: ${name}`)})\n`,
      )
      symlinkSync(stubTarget, join(repo, 'scripts', name))
    }

    // Minimal wiring-invariant anchor files + typed source module.
    writeFileSync(
      join(repo, 'src/server/execution.ts'),
      `export function evaluateDispatchStop(): boolean { return false }\n` +
        `export function planMultiTrialExpansion(): number { return 1 }\n`,
    )
    writeFileSync(
      join(repo, 'src/server/store.ts'),
      `export const TAG = 'invariant.confirmation_evidence'\n` +
        `export const SQL = 'findings_confirmation_evidence_insert'\n` +
        `export function enforceConfirmationEvidence(): boolean { return true }\n`,
    )
    writeFileSync(
      join(repo, 'src/mod.ts'),
      `export function addNumbers(a: number, b: number): number { return a + b }\n`,
    )
    // Ambient declarations for the only `node:*` APIs the fixture tests use (see tsconfig `types: []`).
    writeFileSync(
      join(repo, 'src/node-ambient.d.ts'),
      `declare module 'node:assert/strict' {\n` +
        `  const assert: { equal(actual: unknown, expected: unknown): void; fail(message?: string): never }\n` +
        `  export default assert\n` +
        `}\n` +
        `declare module 'node:test' {\n` +
        `  export function test(name: string, fn: () => void | Promise<void>): void\n` +
        `}\n` +
        `declare module 'node:fs' {\n` +
        `  export function existsSync(path: string): boolean\n` +
        `}\n`,
    )

    writeFileSync(join(repo, 'plans/STREAM-BACKLOG.md'), '# Backlog\n\n| Stream | Status |\n| --- | --- |\n')
    writeFileSync(join(repo, 'ARCHITECTURE.md'), '# Architecture\n')
    writeFileSync(join(repo, 'docs/guide.md'), '# Guide\n')
    writeFileSync(join(repo, '.github/workflows/release.yml'), 'name: Release\n')
    writeFileSync(
      join(repo, 'tests/QUARANTINE.json'),
      JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }, null, 2) + '\n',
    )

    // Placeholder files matching EXCLUDE_SPECS in run-fast-tests.sh so full-mode stale-exclude checks pass.
    const excludedPlaceholders = [
      'tests/boundaries.test.ts',
      'tests/v2-upgrades.test.ts',
      'tests/v3-boundaries.test.ts',
      'tests/v4-boundaries.test.ts',
      'tests/v4-e2e-tiers.test.ts',
      'tests/v4-m1-schema-verify-routing.test.ts',
      'tests/v4-m3-worker-sast-templates.test.ts',
      'tests/v4-m5-lab-iast-ui.test.ts',
      'tests/v5-gate-worker-lifecycle.test.ts',
      'tests/v5-m4-sast-templates-patch.test.ts',
      'tests/v6-verify.test.ts',
      'tests/e2e-ui-journeys.test.ts',
      'tests/e2e-findings-ux.test.ts',
      'tests/ui-polish-foundation.test.ts',
      'tests/ui-polish-projects.test.ts',
      'tests/ui-polish-run-workbench.test.ts',
      'tests/v7-realism1-spa.test.ts',
      'tests/v8-seam1-golden-e2e.test.ts',
    ]
    for (const rel of excludedPlaceholders) {
      writeFileSync(join(repo, rel), '// excluded placeholder\n')
    }

    // Two fast behavioral tests: `some-fast.test.ts` and `unrelated-sentinel.test.ts`.
    // Both print deterministic markers into stdout (captured by TAP / summary) and check
    // `tests/some-fast.test.ts` vs `tests/unrelated-sentinel.test.ts`.
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers', () => {\n` +
        `  assert.equal(addNumbers(2, 3), 5)\n` +
        `})\n`,
    )
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { existsSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('unrelated sentinel runs only in full gate', () => {\n` +
        `  assert.equal(addNumbers(10, 5), 15)\n` +
        `  if (existsSync('tests/.fail-unrelated-sentinel')) {\n` +
        `    assert.fail('UNRELATED_SENTINEL_EXECUTED')\n` +
        `  }\n` +
        `})\n`,
    )

    git('add', '.')
    git('commit', '-m', 'initial mini repo')
    const baseSha = git('rev-parse', 'HEAD')
    // BH7: merge-stream reuses the root build/ only when its stamp proves which commit built it.
    writeFileSync(join(repo, 'build/.kovo-build-sha'), `${baseSha}\n`)
    return { repo, baseSha }
  }

  function createMiniGateRepo(t: { after: (fn: () => void) => void }): {
    repo: string
    git: (...args: string[]) => string
    baseSha: string
  } {
    assert.ok(gateRepoTemplate, 'gate repo template must be built in before()')
    const repo = makeTempDir(t, 'kovo-gate-spd-')
    cpSync(gateRepoTemplate.repo, repo, { recursive: true, verbatimSymlinks: true })
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

    // Symlink node_modules AFTER initial commit (never tracked in git, matching real worktrees).
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
    return { repo, git, baseSha: gateRepoTemplate.baseSha }
  }

  interface SpawnResult {
    status: number | null
    stdout: string
    stderr: string
  }

  /**
   * Async twin of `spawnSync` (same status/stdout/stderr contract). Gate runs are long-lived child
   * processes; awaiting them instead of blocking lets the `concurrency: true` tests below overlap.
   */
  function spawnAsync(cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }): Promise<SpawnResult> {
    return new Promise((resolvePromise, reject) => {
      const child = spawn(cmd, args, { cwd: opts.cwd, env: opts.env, stdio: ['ignore', 'pipe', 'pipe'] })
      let stdout = ''
      let stderr = ''
      child.stdout.setEncoding('utf8').on('data', (d: string) => {
        stdout += d
      })
      child.stderr.setEncoding('utf8').on('data', (d: string) => {
        stderr += d
      })
      child.on('error', reject)
      child.on('close', status => resolvePromise({ status, stdout, stderr }))
    })
  }

  async function readPlan(repo: string, extraArgs: string[] = [], envOverrides: Record<string, string | undefined> = {}): Promise<ScopePlan> {
    const env: NodeJS.ProcessEnv = { ...process.env }
    delete env.KOVO_GATE_FULL
    delete env.KOVO_GATE_BASE_REF
    delete env.KOVO_CONTRACT_BASE
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
    const res = await spawnAsync('bash', ['scripts/worker-gate.sh', '--print-plan', ...extraArgs], { cwd: repo, env })
    assert.equal(res.status, 0, `--print-plan failed: ${res.stderr}`)
    return JSON.parse(res.stdout) as ScopePlan
  }

  function runWorkerGate(
    cwd: string,
    extraArgs: string[] = [],
    envOverrides: Record<string, string | undefined> = {},
  ): Promise<SpawnResult> {
    const env: NodeJS.ProcessEnv = { ...process.env }
    delete env.KOVO_GATE_FULL
    delete env.KOVO_GATE_BASE_REF
    delete env.KOVO_CONTRACT_BASE
    delete env.KOVO_TSC_CACHE_FILE
    delete env.KOVO_TSC_CACHE_DIR
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
    return spawnAsync('bash', ['scripts/worker-gate.sh', ...extraArgs], { cwd, env })
  }

  describe('R3 gate speedups: narrow-diff scoping and seeded incremental tsc', { concurrency: true }, () => {
  let templateRoot = ''
  before(() => {
    templateRoot = mkdtempSync(join(tmpdir(), 'kovo-gate-spd-tpl-'))
    gateRepoTemplate = buildGateRepoTemplate(templateRoot)
  })
  after(() => {
    gateRepoTemplate = null
    if (templateRoot) rmSync(templateRoot, { recursive: true, force: true })
  })

  test('1. Narrow non-code diff (.github/workflows/release.yml + docs/foo.md) skips tsc, check-unwired, and fast suites while running static/trailer guards', async (t) => {
    const { repo, git, baseSha } = createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-checklog-')
    const checkLog = join(logDir, 'checks.log')
    const cacheFile = join(logDir, 'main.tsbuildinfo')

    // Arm sentinel: if full fast-test corpus runs, it will FAIL!
    git('checkout', '-b', 'feat/ci-docs-only')
    writeFileSync(join(repo, '.github/workflows/release.yml'), 'name: Release\n# tweaked\n')
    writeFileSync(join(repo, 'docs/foo.md'), '# New Doc\n')
    git('add', '.github/workflows/release.yml', 'docs/foo.md')
    git('commit', '-m', 'docs(ci): tweak release workflow and add docs/foo.md')

    // Verify sentinel does not break narrow non-code diff (even if build/ is a symlink like in merge-stream).
    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: baseSha,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(res.status, 0, `narrow non-code worker-gate failed:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('mode=narrow'), `expected narrow mode in stdout:\n${res.stdout}`)
    assert.ok(res.stdout.includes('typecheck: SKIPPED (narrow non-TS diff: 2 files)'), `expected tsc SKIPPED:\n${res.stdout}`)
    assert.ok(res.stdout.includes('unwired-export ratchet: SKIPPED'), `expected check-unwired SKIPPED:\n${res.stdout}`)
    assert.ok(res.stdout.includes('fast-tests: SKIPPED (narrow non-code diff)'), `expected fast-tests SKIPPED:\n${res.stdout}`)
    assert.equal(existsSync(join(repo, '.kovo/tsc.tsbuildinfo')), false, 'tsc must not have run on non-TS diff')

    const ranChecks = readFileSync(checkLog, 'utf8').trim().split('\n')
    assert.ok(ranChecks.includes('check-contract-change.ts'), 'contract-change guard must still run')
    assert.ok(ranChecks.includes('check-verdict-flip.ts'), 'verdict-flip guard must still run')
    assert.ok(ranChecks.includes('check-fix-provenance.ts'), 'fix-provenance guard must still run')
    assert.ok(ranChecks.includes('check-v8-contamination.ts'), 'v8-contamination guard must still run')
    assert.equal(ranChecks.includes('check-unwired.ts'), false, 'check-unwired must be skipped when ARCHITECTURE.md untouched')

    // Touching ARCHITECTURE.md MUST still run check-unwired.ts (since it checks ARCHITECTURE.md citations) while skipping tsc + fast-tests.
    writeFileSync(checkLog, '')
    writeFileSync(join(repo, 'ARCHITECTURE.md'), '# Architecture\nUpdated section.\n')
    const archRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: baseSha,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(archRes.status, 0, `ARCHITECTURE.md narrow gate failed:\n${archRes.stdout}\n${archRes.stderr}`)
    assert.ok(archRes.stdout.includes('typecheck: SKIPPED'), 'ARCHITECTURE.md still skips tsc')
    assert.ok(archRes.stdout.includes('fast-tests: SKIPPED'), 'ARCHITECTURE.md still skips fast tests')
    const archChecks = readFileSync(checkLog, 'utf8').trim().split('\n')
    assert.ok(archChecks.includes('check-unwired.ts'), 'ARCHITECTURE.md change MUST run check-unwired.ts')
  })

  test('2. Narrow test-only diff (tests/some-fast.test.ts) runs incremental tsc + ONLY the touched test file', async (t) => {
    const { repo, git, baseSha } = createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-testonly-')
    const cacheFile = join(logDir, 'main.tsbuildinfo')

    // Arm the unrelated sentinel by committing a marker on main? Instead, put a failing unrelated test on main!
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('unrelated sentinel fails if full corpus runs', () => {\n` +
        `  assert.fail('UNRELATED_SENTINEL_MUST_NOT_RUN')\n` +
        `})\n`,
    )
    git('add', 'tests/unrelated-sentinel.test.ts')
    git('commit', '-m', 'arm unrelated sentinel on main')
    const armedBase = git('rev-parse', 'HEAD')
    assert.notEqual(armedBase, baseSha)

    // Branch touching ONLY `tests/some-fast.test.ts`.
    git('checkout', '-b', 'feat/test-only')
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers', () => {\n` +
        `  assert.equal(addNumbers(4, 6), 10)\n` +
        `})\n`,
    )
    git('add', 'tests/some-fast.test.ts')
    git('commit', '-m', 'test: update some-fast assertion')

    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(res.status, 0, `narrow test-only gate should pass without running unrelated sentinel:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('mode=narrow'), `expected narrow mode:\n${res.stdout}`)
    assert.ok(res.stdout.includes('PASS: typecheck (incremental'), `expected tsc to run on test-only diff:\n${res.stdout}`)
    assert.ok(res.stdout.includes('Scoped fast-test run: 1/1 file(s) selected'), `expected scoped 1/1 fast-test run:\n${res.stdout}`)
    assert.ok(res.stdout.includes('1/1 files passed, 0 failed'), `expected exactly 1 test file executed:\n${res.stdout}`)
    assert.equal(res.stdout.includes('UNRELATED_SENTINEL_MUST_NOT_RUN'), false)

    // Introduce a TypeScript type error in `tests/some-fast.test.ts` -> MUST fail tsc!
    writeFileSync(
      join(repo, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast type error', () => {\n` +
        `  assert.equal(addNumbers('bad', 6), 10)\n` +
        `})\n`,
    )
    const badRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(badRes.status, 0, 'type error in narrow test-only diff MUST fail worker-gate')
    assert.ok(badRes.stdout.includes('TS2345'), `expected TS2345 diagnostic:\n${badRes.stdout}`)
  })

  test('3. Code, config, test-helper, kernel, and empty/invalid-base diffs fail closed to FULL gate', async (t) => {
    const { repo, git } = createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-full-')
    const cacheFile = join(logDir, 'main.tsbuildinfo')

    // Arm unrelated sentinel on main so FULL gate provably executes it.
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('unrelated sentinel proves full corpus ran', () => {\n` +
        `  assert.fail('FULL_CORPUS_RAN_SENTINEL')\n` +
        `})\n`,
    )
    git('add', 'tests/unrelated-sentinel.test.ts')
    git('commit', '-m', 'arm sentinel')
    const armedBase = git('rev-parse', 'HEAD')

    // 3a. Empty diff on clean main -> fail closed to full!
    const emptyPlan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: armedBase })
    assert.equal(emptyPlan.mode, 'full')
    assert.equal(emptyPlan.runTsc, true)
    assert.equal(emptyPlan.fastTestMode, 'full')

    // 3b. Invalid base ref -> fail closed to full!
    const badBasePlan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: 'nonexistent-ref-xyz' })
    assert.equal(badBasePlan.mode, 'full')
    assert.equal(badBasePlan.runTsc, true)
    assert.equal(badBasePlan.fastTestMode, 'full')

    // 3c. Verify EVERY code/config/helper/kernel category classifies as FULL.
    const fullTriggerFiles: Array<{ rel: string; content: string }> = [
      { rel: 'src/mod.ts', content: 'export function addNumbers(a: number, b: number): number { return a + b + 0 }\n' },
      { rel: 'scripts/extra-helper.ts', content: 'export const x = 1\n' },
      { rel: 'worker/tool.ts', content: 'export const w = 1\n' },
      { rel: 'benchmarks/bench.ts', content: 'export const b = 1\n' },
      { rel: 'public/asset.txt', content: 'hi\n' },
      { rel: 'tsconfig.json', content: readFileSync(join(repo, 'tsconfig.json'), 'utf8') + '\n' },
      { rel: 'package.json', content: readFileSync(join(repo, 'package.json'), 'utf8') + '\n' },
      { rel: 'tests/helpers/foo.ts', content: 'export const helper = 1\n' },
      { rel: 'tests/nested/orphan.test.ts', content: 'export const orphan = 1\n' },
      { rel: 'tests/parity/case.json', content: '{}\n' },
      { rel: 'tests/QUARANTINE.json', content: '{\n  "version": 2,\n  "maxQuarantinedCases": 0,\n  "entries": []\n}\n' },
      { rel: '.githooks/reference-transaction', content: '#!/usr/bin/env bash\n' },
      { rel: 'src/server/proof-receipt.ts', content: 'export const kernelFile = true\n' },
    ]

    for (const item of fullTriggerFiles) {
      git('reset', '--hard', armedBase)
      git('checkout', '-B', 'feat/probe-full', armedBase)
      git('clean', '-fd', '-e', 'node_modules', '-e', 'build')
      const abs = join(repo, item.rel)
      mkdirSync(resolve(abs, '..'), { recursive: true })
      writeFileSync(abs, item.content)
      const plan = await readPlan(repo, [], { KOVO_GATE_BASE_REF: armedBase })
      assert.equal(plan.mode, 'full', `expected FULL gate for ${item.rel}, got: ${JSON.stringify(plan)}`)
      assert.equal(plan.runTsc, true, `expected tsc for ${item.rel}`)
      assert.equal(plan.runUnwired, true, `expected check-unwired for ${item.rel}`)
      assert.equal(plan.fastTestMode, 'full', `expected full fast tests for ${item.rel}`)
    }

    // 3d. End-to-end execution on a `src/mod.ts` change MUST run FULL corpus (hitting the unrelated sentinel!).
    git('reset', '--hard', armedBase)
    git('checkout', '-B', 'feat/src-change', armedBase)
    git('clean', '-fd', '-e', 'node_modules', '-e', 'build')
    writeFileSync(join(repo, 'src/mod.ts'), 'export function addNumbers(a: number, b: number): number { return a + b }\n// edit\n')
    git('add', 'src/mod.ts')
    git('commit', '-m', 'refactor: touch src/mod.ts')

    const srcRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(srcRes.status, 0, 'src/ diff must run full corpus and hit armed sentinel')
    assert.ok(srcRes.stdout.includes('mode=full (touches code/config path: src/mod.ts)'), `expected full mode for src/mod.ts:\n${srcRes.stdout}`)
    assert.ok(srcRes.stdout.includes('FULL_CORPUS_RAN_SENTINEL'), `expected unrelated sentinel to execute:\n${srcRes.stdout}`)
  })

  test('4. KOVO_GATE_FULL=1 and --full override narrow scoping in worker-gate.sh and merge-stream.sh', async (t) => {
    const { repo, git } = createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-override-')
    const stateDir = join(logDir, 'state')
    const checkLog = join(logDir, 'checks.log')
    const cacheFile = join(logDir, 'main.tsbuildinfo')

    // Arm unrelated sentinel on main.
    writeFileSync(
      join(repo, 'tests/unrelated-sentinel.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `test('sentinel proves --full ran all suites', () => {\n` +
        `  assert.fail('FORCED_FULL_HIT_SENTINEL')\n` +
        `})\n`,
    )
    git('add', 'tests/unrelated-sentinel.test.ts')
    git('commit', '-m', 'arm sentinel')
    const armedBase = git('rev-parse', 'HEAD')

    // Pure non-code branch that would normally narrow-scope and PASS.
    git('checkout', '-b', 'feat/docs-only')
    writeFileSync(join(repo, 'docs/foo.md'), '# Narrow docs change\n')
    git('add', 'docs/foo.md')
    git('commit', '-m', 'docs: add foo.md')

    // Sanity check: without override, narrow diff PASSES (sentinel skipped).
    const narrowRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(narrowRes.status, 0, `expected narrow pass without override:\n${narrowRes.stdout}\n${narrowRes.stderr}`)

    // `--full --print-plan` on worker-gate.sh forces mode=full.
    const fullFlagPlan = await readPlan(repo, ['--full'], { KOVO_GATE_BASE_REF: armedBase })
    assert.equal(fullFlagPlan.mode, 'full')
    assert.equal(fullFlagPlan.runTsc, true)
    assert.equal(fullFlagPlan.fastTestMode, 'full')

    // `KOVO_GATE_FULL=1` forces FULL execution -> runs tsc + check-unwired + sentinel -> FAILS on sentinel!
    writeFileSync(checkLog, '')
    const envFullRes = await runWorkerGate(repo, [], {
      KOVO_GATE_BASE_REF: armedBase,
      KOVO_GATE_FULL: '1',
      GATE_CHECK_LOG: checkLog,
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(envFullRes.status, 0, 'KOVO_GATE_FULL=1 must force full corpus and hit sentinel')
    assert.ok(envFullRes.stdout.includes('mode=full'), `expected mode=full:\n${envFullRes.stdout}`)
    assert.ok(envFullRes.stdout.includes('FORCED_FULL_HIT_SENTINEL'), `expected sentinel failure:\n${envFullRes.stdout}`)
    assert.ok(readFileSync(checkLog, 'utf8').includes('check-unwired.ts'), 'KOVO_GATE_FULL=1 must run check-unwired.ts')

    // `merge-stream.sh` without `--full` on pure docs branch -> narrow-scoped -> PASSES (dry-run)!
    git('checkout', 'main')
    const msNarrow = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/docs-only', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--json', '--verbose'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_TSC_CACHE_FILE: cacheFile, KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots') },
      },
    )
    assert.equal(msNarrow.status, 0, `merge-stream narrow dry-run should pass:\n${msNarrow.stdout}\n${msNarrow.stderr}`)
    assert.ok(msNarrow.stderr.includes('mode=narrow'), `expected narrow mode inside merge-stream:\n${msNarrow.stderr}`)

    // `merge-stream.sh --full` on the SAME pure docs branch -> forces KOVO_GATE_FULL=1 -> hits sentinel -> FAILS!
    const msFull = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/docs-only', '--base', 'main', '--dry-run', '--full', '--skip-ci-check', '--skip-kernel-review', '--json', '--verbose'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_TSC_CACHE_FILE: cacheFile, KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots') },
      },
    )
    assert.notEqual(msFull.status, 0, 'merge-stream --full must force full gate and hit sentinel')
    assert.ok(msFull.stderr.includes('mode=full'), `expected mode=full under merge-stream --full:\n${msFull.stderr}`)
    assert.ok(msFull.stderr.includes('FORCED_FULL_HIT_SENTINEL'), `expected sentinel hit under merge-stream --full:\n${msFull.stderr}`)
  })

  test('5. Seeded tsc --incremental caches cleanly across worktrees, stays invisible to git status, catches type errors, and refreshes atomically on main/merge-stream PASS', async (t) => {
    const { repo, git } = createMiniGateRepo(t)
    const cacheDir = makeTempDir(t, 'kovo-tsc-cache-')
    const cacheFile = join(cacheDir, 'main.tsbuildinfo')
    const stateDir = join(cacheDir, 'state')

    // 5a. Run worker-gate.sh on clean `main` -> produces local `.kovo/tsc.tsbuildinfo`,
    //     atomically populates `KOVO_TSC_CACHE_FILE`, and keeps `git status --porcelain` clean!
    const mainRes = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(mainRes.status, 0, `main worker-gate failed:\n${mainRes.stdout}\n${mainRes.stderr}`)
    const localInfo = join(repo, '.kovo/tsc.tsbuildinfo')
    assert.ok(existsSync(localInfo), 'local .kovo/tsc.tsbuildinfo must be created')
    assert.ok(existsSync(cacheFile), 'host seed cache KOVO_TSC_CACHE_FILE must be atomically written on clean main PASS')

    const seedParsed = JSON.parse(readFileSync(cacheFile, 'utf8')) as { fileNames: string[]; version: string }
    assert.ok(Array.isArray(seedParsed.fileNames) && seedParsed.fileNames.length > 0, 'seed tsbuildinfo must have fileNames')
    assert.ok(typeof seedParsed.version === 'string' && seedParsed.version.length > 0, 'seed tsbuildinfo must have TS version')
    assert.equal(git('status', '--porcelain'), '', 'git status --porcelain MUST remain 100% clean after incremental tsc')

    // 5b. Create a second detached worktree at a DIFFERENT nested path depth with symlinked node_modules.
    const wtParent = makeTempDir(t, 'kovo-wt-depth-')
    const wt2 = join(wtParent, 'nested/deep/wt2')
    mkdirSync(join(wtParent, 'nested/deep'), { recursive: true })
    git('worktree', 'add', '--quiet', '--detach', wt2, 'HEAD')
    t.after(() => {
      try {
        git('worktree', 'remove', '--force', wt2)
      } catch {}
    })
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(wt2, 'node_modules'))

    // Touch a single test file in wt2 so incremental tsc runs seeded from `cacheFile`.
    writeFileSync(
      join(wt2, 'tests/some-fast.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { test } from 'node:test'\n` +
        `import { addNumbers } from '../src/mod.ts'\n` +
        `test('some-fast adds numbers in wt2', () => {\n` +
        `  assert.equal(addNumbers(7, 8), 15)\n` +
        `})\n`,
    )
    const wt2Res = await runWorkerGate(wt2, [], {
      KOVO_GATE_BASE_REF: git('rev-parse', 'main'),
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.equal(wt2Res.status, 0, `seeded wt2 worker-gate failed:\n${wt2Res.stdout}\n${wt2Res.stderr}`)
    assert.ok(wt2Res.stdout.includes('PASS: typecheck (incremental, seeded=1)'), `expected seeded=1 in wt2:\n${wt2Res.stdout}`)
    const wt2Info = join(wt2, '.kovo/tsc.tsbuildinfo')
    assert.ok(existsSync(wt2Info), 'wt2 must have its own local .kovo/tsc.tsbuildinfo')
    const wt2Parsed = JSON.parse(readFileSync(wt2Info, 'utf8')) as { fileNames: string[] }
    assert.ok(wt2Parsed.fileNames.some((f) => f.endsWith('src/mod.ts')), 'wt2 tsbuildinfo must include src/mod.ts')
    // Only our edited `tests/some-fast.test.ts` (never `.kovo/tsc.tsbuildinfo`) may show in git status!
    const wt2Status = execFileSync('git', ['status', '--porcelain'], { cwd: wt2, encoding: 'utf8' }).trim()
    assert.equal(wt2Status.includes('.kovo'), false, `.kovo/ must never appear in git status: ${wt2Status}`)

    // 5c. Deliberate type error in wt2 with warm cache MUST fail closed immediately!
    writeFileSync(
      join(wt2, 'tests/some-fast.test.ts'),
      `import { addNumbers } from '../src/mod.ts'\nexport const broken: string = addNumbers(1, 2)\n`,
    )
    const errRes = await runWorkerGate(wt2, [], {
      KOVO_GATE_BASE_REF: git('rev-parse', 'main'),
      KOVO_TSC_CACHE_FILE: cacheFile,
    })
    assert.notEqual(errRes.status, 0, 'deliberate type error MUST fail even with warm incremental cache')
    assert.ok(errRes.stdout.includes('TS2322'), `expected TS2322 error diagnostic:\n${errRes.stdout}`)

    // 5d. Corrupt host seed cache recovers cleanly without failing typecheck.
    const corruptCache = join(cacheDir, 'corrupt.tsbuildinfo')
    writeFileSync(corruptCache, '{not valid json!!!')
    rmSync(join(repo, '.kovo/tsc.tsbuildinfo'), { force: true })
    const recoverRes = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: corruptCache,
    })
    assert.equal(recoverRes.status, 0, `corrupt seed cache should recover cleanly:\n${recoverRes.stdout}\n${recoverRes.stderr}`)
    const recoveredParsed = JSON.parse(readFileSync(corruptCache, 'utf8')) as { fileNames: string[] }
    assert.ok(Array.isArray(recoveredParsed.fileNames), 'clean main pass should replace corrupt seed with valid tsbuildinfo')

    // 5e. `merge-stream.sh` refreshes host seed cache on real fast-forward PASS (and NOT on `--dry-run`)
    //     and preserves valid `refs/notes/merge-gate` stamping!
    git('checkout', '-b', 'feat/add-helper', 'main')
    writeFileSync(
      join(repo, 'src/mod.ts'),
      `export function addNumbers(a: number, b: number): number { return a + b }\n` +
        `export function mulNumbers(a: number, b: number): number { return a * b }\n`,
    )
    git('add', 'src/mod.ts')
    git('commit', '-m', 'feat: add mulNumbers')
    const branchSha = git('rev-parse', 'HEAD')
    git('checkout', 'main')

    // Set cacheFile mtime far in the past so we can verify `--dry-run` does NOT overwrite it,
    // while real merge DOES overwrite it atomically.
    const oldTime = new Date('2020-01-01T00:00:00Z')
    utimesSync(cacheFile, oldTime, oldTime)
    const beforeDryMtime = statSync(cacheFile).mtimeMs

    const dryMs = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/add-helper', '--base', 'main', '--dry-run', '--skip-ci-check', '--skip-kernel-review', '--json'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_TSC_CACHE_FILE: cacheFile, KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots') },
      },
    )
    assert.equal(dryMs.status, 0, `merge-stream dry-run failed:\n${dryMs.stdout}\n${dryMs.stderr}`)
    assert.equal(statSync(cacheFile).mtimeMs, beforeDryMtime, '--dry-run must NOT overwrite host seed cache')

    const realMs = await spawnAsync(
      'bash',
      ['scripts/merge-stream.sh', 'feat/add-helper', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--json'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_TSC_CACHE_FILE: cacheFile, KOVO_MERGE_SLOTS_DIR: join(stateDir, 'merge-slots') },
      },
    )
    assert.equal(realMs.status, 0, `merge-stream real merge failed:\n${realMs.stdout}\n${realMs.stderr}`)
    assert.equal(git('rev-parse', 'main'), branchSha, 'main must fast-forward to branchSha')
    assert.ok(statSync(cacheFile).mtimeMs > beforeDryMtime, 'real merge-stream PASS must atomically refresh host seed cache')
    const mergeNote = git('notes', '--ref=refs/notes/merge-gate', 'show', branchSha)
    assert.ok(mergeNote.startsWith('merge-gate: PASS '), `expected valid merge-gate note, got: ${mergeNote}`)
  })

  /**
   * Arms a mini repo whose build/ is missing: a fake `npm run build` (HOLD=1 writes the completion
   * sentinel first, then hangs), a stub check-prod-deps that records whether the bundle existed when it
   * ran, one backend suite, and one build-consumer suite. Probe events land in `.gate-probe/events.log`.
   */
  function armBackgroundPrebuildRepo(repo: string, git: (...args: string[]) => string, holdBuild: boolean, failCheck?: string): string {
    rmSync(join(repo, 'build'), { recursive: true, force: true })
    const probeDir = join(repo, '.gate-probe')
    mkdirSync(probeDir, { recursive: true })
    const pkg = JSON.parse(readFileSync(join(repo, 'package.json'), 'utf8'))
    pkg.scripts.build = 'node fake-vite-build.mjs'
    writeFileSync(join(repo, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
    writeFileSync(
      join(repo, 'fake-vite-build.mjs'),
      `import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'\n` +
        `const log = (e) => appendFileSync('.gate-probe/events.log', e + '\\n')\n` +
        `const bundle = () => { mkdirSync('build/server', { recursive: true }); mkdirSync('build/client', { recursive: true }); writeFileSync('build/server/server.js', '// bundle\\n') }\n` +
        (holdBuild
          ? `bundle()\nlog('build:hold')\nawait new Promise((r) => setTimeout(r, 60000))\nlog('build:hold-finished')\n`
          : `const deadline = Date.now() + 20000\n` +
            `while (!existsSync('.gate-probe/backend-started') && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50))\n` +
            `log(existsSync('.gate-probe/backend-started') ? 'build:overlapped' : 'build:no-overlap')\n` +
            `bundle()\nlog('build:done')\n`),
    )
    rmSync(join(repo, 'scripts/check-prod-deps.ts'))
    writeFileSync(
      join(repo, 'scripts/check-prod-deps.ts'),
      `import { appendFileSync, existsSync } from 'node:fs'\n` +
        `appendFileSync('.gate-probe/events.log', 'prod-deps:bundle=' + existsSync('build/server/server.js') + '\\n')\n` +
        `console.log('PASS: check-prod-deps.ts')\n`,
    )
    writeFileSync(
      join(repo, 'src/node-ambient-probe.d.ts'),
      `declare module 'node:fs' {\n` +
        `  export function appendFileSync(path: unknown, data: string): void\n` +
        `}\n` +
        `declare class URL {\n` +
        `  constructor(input: string, base?: string)\n` +
        `  readonly pathname: string\n` +
        `}\n` +
        `interface ImportMeta { readonly url: string }\n`,
    )
    writeFileSync(
      join(repo, 'tests/backend-overlap.test.ts'),
      `import { appendFileSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `test('backend suite starts while the bundle is still building', () => {\n` +
        // Log BEFORE releasing the fake build: the build polls the marker and would otherwise race
        // build:overlapped/build:done ahead of backend:ran on a slow runner.
        `  appendFileSync(new URL('../.gate-probe/events.log', import.meta.url), 'backend:ran\\n')\n` +
        `  appendFileSync(new URL('../.gate-probe/backend-started', import.meta.url), 'x')\n` +
        `})\n`,
    )
    writeFileSync(
      join(repo, 'tests/bundle-consumer.test.ts'),
      `import assert from 'node:assert/strict'\n` +
        `import { appendFileSync, existsSync } from 'node:fs'\n` +
        `import { test } from 'node:test'\n` +
        `test('build consumer sees the complete bundle', () => {\n` +
        `  const ok = existsSync(new URL('../build/server/server.js', import.meta.url).pathname)\n` +
        `  appendFileSync(new URL('../.gate-probe/events.log', import.meta.url), 'consumer:bundle=' + ok + '\\n')\n` +
        `  assert.equal(ok, true)\n` +
        `})\n`,
    )
    if (failCheck) {
      rmSync(join(repo, 'scripts', failCheck))
      writeFileSync(join(repo, 'scripts', failCheck), `console.log('STUB_FAILURE: ${failCheck}')\nprocess.exit(1)\n`)
    }
    git('checkout', '-b', 'feat/background-prebuild')
    git('add', '-A', '.')
    git('commit', '-m', 'arm background prebuild fixture')
    return join(probeDir, 'events.log')
  }

  test('6. Missing build/: vite prebuild overlaps tsc/static/backend suites; only check-prod-deps + build consumers wait, fail-fast kills it', async (t) => {
    const { repo, git } = createMiniGateRepo(t)
    const logDir = makeTempDir(t, 'kovo-prebuild-bg-')
    const eventsLog = armBackgroundPrebuildRepo(repo, git, false)

    const res = await runWorkerGate(repo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_TSC_CACHE_FILE: join(logDir, 'main.tsbuildinfo'),
      KOVO_FAST_TESTS_POOL: undefined,
    })
    assert.equal(res.status, 0, `background-prebuild gate failed:\n${res.stdout}\n${res.stderr}`)
    assert.ok(res.stdout.includes('prebuild (build/ missing; background)'), `expected background prebuild:\n${res.stdout}`)
    assert.ok(
      /fast suites: [1-9]\d* start now, [1-9]\d* build consumer\(s\) wait for the background prebuild/.test(res.stdout),
      `expected a now/late fast-suite split:\n${res.stdout}`,
    )
    assert.ok(res.stdout.includes('PASS: npm run build (background'), `expected build PASS report:\n${res.stdout}`)
    assert.ok(res.stdout.includes('build-consumer suites (after background prebuild)'), `expected late suite run:\n${res.stdout}`)
    const events = readFileSync(eventsLog, 'utf8').trim().split('\n')
    assert.ok(events.includes('build:overlapped'), `a backend suite must run while vite builds: ${events.join(', ')}`)
    const done = events.indexOf('build:done')
    assert.ok(done >= 0 && events.indexOf('backend:ran') < done, `backend suite ran before build finished: ${events.join(', ')}`)
    assert.ok(events.indexOf('prod-deps:bundle=true') > done, `check-prod-deps must run after the build: ${events.join(', ')}`)
    assert.ok(events.indexOf('consumer:bundle=true') > done, `build consumer must see the bundle: ${events.join(', ')}`)
    assert.equal(events.filter(e => e.startsWith('prod-deps:')).length, 1, 'check-prod-deps runs exactly once')

    // Fail-fast while the build hangs: the build is killed, its completion sentinel invalidated, the
    // deferred prod-deps check reported ABORTED, and the build-consumer suite never starts.
    const { repo: failRepo, git: failGit } = createMiniGateRepo(t)
    const failEvents = armBackgroundPrebuildRepo(failRepo, failGit, true, 'check-clones.ts')
    const started = Date.now()
    const failRes = await runWorkerGate(failRepo, [], {
      KOVO_GATE_FULL: '1',
      KOVO_GATE_FAILFAST_GRACE_S: '1',
      KOVO_TSC_CACHE_FILE: join(logDir, 'fail.tsbuildinfo'),
      KOVO_FAST_TESTS_POOL: undefined,
    })
    assert.notEqual(failRes.status, 0, 'a failing static check must fail the gate')
    assert.ok(Date.now() - started < 45_000, 'fail-fast must not wait for the hung build')
    assert.ok(failRes.stderr.includes('prebuild: KILLED'), `expected killed prebuild:\n${failRes.stdout}\n${failRes.stderr}`)
    assert.ok(
      failRes.stderr.includes('ABORTED (fail-fast): production dependency reachability'),
      `deferred prod-deps must be reported ABORTED:\n${failRes.stderr}`,
    )
    assert.equal(existsSync(join(failRepo, 'build/server/server.js')), false, 'killed build must invalidate its sentinel')
    const failLog = readFileSync(failEvents, 'utf8')
    assert.ok(!failLog.includes('consumer:'), `build consumer must not run after fail-fast: ${failLog}`)
    assert.ok(!failLog.includes('prod-deps:'), `deferred prod-deps must not run after fail-fast: ${failLog}`)
  })
  })
})

// Consolidated from tests/r3-09-reach-gate.test.ts.
describe('R3-09 run-scoped state, direct DB writes and reachability ratchets', () => {
  /**
   * R3-09 Fast Guard Suite (`tests/r3-09-reach-gate.test.ts`).
   *
   * Covers:
   *  1. `scripts/check-run-scoped-state.ts` detects undisposed class-field `Map`/`Set` keyed by
   *     `runId`/`assignmentId`, passes when backed by `runState.mapView(...)` or explicitly disposed,
   *     and passes on the live repo (with `ExecWorkerRunner.providerRetryCountsByRun` and
   *     `providerRetriesTotalByRun` migrated onto `runState.mapView`).
   *  2. `ExecWorkerRunner` disposes `providerRetryCountsByRun` & `providerRetriesTotalByRun`
   *     automatically via `runState.disposeRun(runId)` AND via `runAllRunDisposers(runId)` fallback.
   *  3. `scripts/check-direct-db-writes.ts` passes with 0 violations on the live repo, and
   *     `src/server/report-export.ts` has 0 direct `.db` writes.
   *  4. `scripts/check-unwired.ts` production-entrypoint reachability walker reports exact
   *     `reachable` / `testOnly` / `unreachable` counts on synthetic graphs (including dead-to-dead
   *     chains that syntactic checks miss) and passes on the live repo with
   *     `resolveProviderStallNoTokenMs` deleted.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  // The multi-second live-repo walks run the REAL exports on worker threads, started at collection
  // time: they overlap the gate-speedup block's subprocess waits above instead of running after it.
  const liveRunScopedState = runExportInWorker<typeof CheckRunScopedState, 'scanRunScopedState'>(
    new URL('../scripts/check-run-scoped-state.ts', import.meta.url), 'scanRunScopedState', REPO_ROOT)
  const liveUnwiredCheck = runExportInWorker<typeof CheckUnwired, 'runUnwiredCheck'>(
    new URL('../scripts/check-unwired.ts', import.meta.url), 'runUnwiredCheck', { rootDir: REPO_ROOT })
  const liveDirectDbWrites = runExportInWorker<typeof CheckDirectDbWrites, 'scanDirectDbWrites'>(
    new URL('../scripts/check-direct-db-writes.ts', import.meta.url), 'scanDirectDbWrites', REPO_ROOT)

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  describe('R3-09 #1: class-field run-scoped Map detection & ExecWorkerRunner disposal', () => {
    test('check-run-scoped-state flags undisposed class-field Maps keyed by runId/assignmentId and passes when disposed or mapView-backed', (t) => {
      const tmpRoot = makeTmpDir(t, 'r309-class-map-')
      mkdirSync(join(tmpRoot, 'src/server'), { recursive: true })

      // 1. Undisposed class-field Maps keyed by runId and assignmentId -> MUST FAIL
      writeFileSync(
        join(tmpRoot, 'src/server/leaky-runner.ts'),
        [
          'export class LeakyRunner {',
          '  private readonly retryCountsByRun = new Map<string, number>()',
          '  private readonly pendingByAssign = new Map<string, string>()',
          '  track(runId: string, assignmentId: string) {',
          '    this.retryCountsByRun.set(runId, 1)',
          '    this.pendingByAssign.set(assignmentId, "busy")',
          '  }',
          '}',
        ].join('\n') + '\n',
      )
      const failed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
      assert.equal(failed.ok, false, 'undisposed class-field Maps MUST fail check-run-scoped-state')
      assert.deepEqual(
        failed.newViolations.map(v => v.key),
        [
          'src/server/leaky-runner.ts::LeakyRunner.pendingByAssign',
          'src/server/leaky-runner.ts::LeakyRunner.retryCountsByRun',
        ],
      )
      assert.ok(failed.newViolations.every(v => v.scope === 'class-field'))

      // 2. Same class migrated onto runState.mapView(...) + explicit delete -> MUST PASS
      writeFileSync(
        join(tmpRoot, 'src/server/leaky-runner.ts'),
        [
          'export class CleanRunner {',
          '  private readonly retryCountsByRun: Map<string, number>',
          '  private readonly pendingByAssign = new Map<string, string>()',
          '  constructor(runState: { mapView: (k: string) => Map<string, number> }) {',
          '    this.retryCountsByRun = runState.mapView("providerRetriesTotal")',
          '  }',
          '  track(runId: string, assignmentId: string) {',
          '    this.retryCountsByRun.set(runId, 1)',
          '    this.pendingByAssign.set(assignmentId, "busy")',
          '  }',
          '  cleanup(assignmentId: string) {',
          '    this.pendingByAssign.delete(assignmentId)',
          '  }',
          '}',
        ].join('\n') + '\n',
      )
      const passed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
      assert.equal(passed.ok, true, `expected PASS after mapView + delete, got: ${JSON.stringify(passed.newViolations)}`)
      assert.equal(passed.newViolations.length, 0)
      assert.equal(passed.unregisteredCount, 0)
    })

    test('check-run-scoped-state passes on live repo and reports zero violations in exec-worker-runner.ts', async () => {
      const res = await liveRunScopedState
      assert.equal(res.ok, true, `live repo check-run-scoped-state failed: ${JSON.stringify(res.newViolations)}`)
      assert.equal(res.newViolations.length, 0)
      assert.equal(
        res.unregistered.some(f => f.file === resolveCanonicalPath('src/server/exec-worker-runner.ts', loadRepoMoveLedger(REPO_ROOT))),
        false,
        'exec-worker-runner.ts must have 0 unregistered per-run Maps',
      )
    })

    test('per-run retry state lives in RunOrchestrationStateStore and the disposer-registered RetryGovernor, and both dispose cleanly', () => {
      // Kill-v8 Stage 2 retired the ExecWorkerRunner-owned runState (the v8 worker loop is gone); the shared store stays.
      const sharedRunState = new RunOrchestrationStateStore()
      sharedRunState.ensure('run-r309-a').providerRetriesTotal = 2
      assert.equal(sharedRunState.get('run-r309-a')?.providerRetriesTotal, 2)
      sharedRunState.disposeRun('run-r309-a')
      assert.equal(sharedRunState.get('run-r309-a'), undefined)

      defaultRetryGovernor.recordRetry('run-r309-b', 'GET /r309::bola', 'provider_transient')
      assert.ok(defaultRetryGovernor.getRunStats('run-r309-b') !== null)
      runAllRunDisposers('run-r309-b')
      assert.equal(defaultRetryGovernor.getRunStats('run-r309-b'), null)
    })
  })

  describe('R3-09 #2: direct DB writes ratchet passes cleanly', () => {
    test('check-direct-db-writes passes on live repo with 0 violations and 0 hits in report-export.ts', async () => {
      const res = await liveDirectDbWrites
      assert.equal(res.ok, true, `expected 0 direct-db regressions, got: ${res.regressions.join('; ')}`)
      assert.equal(res.regressions.length, 0)
      assert.equal(res.findingsWriteHits.length, 0)
      assert.equal(res.countsByFile['src/server/report-export.ts'] ?? 0, 0, 'report-export.ts must have 0 direct .db writes')
    })
  })

  describe('R3-09 #5: production-entrypoint reachability walker & dead export removal', () => {
    test('reachability walker classifies reachable, testOnly, and unreachable exports accurately (including dead-to-dead chains)', (t) => {
      const dir = makeTmpDir(t, 'r309-reach-')
      mkdirSync(join(dir, 'src/server'), { recursive: true })
      mkdirSync(join(dir, 'scripts'), { recursive: true })
      mkdirSync(join(dir, 'tests'), { recursive: true })

      // Production entrypoint reaches `liveRoot` -> `liveHelper`
      writeFileSync(join(dir, 'src/server.ts'), "import { liveRoot } from './server/core.ts'\nconsole.log(liveRoot())\n")
      writeFileSync(
        join(dir, 'src/server/core.ts'),
        [
          'export function liveHelper(): number { return 7 }',
          'export function liveRoot(): number { return liveHelper() }',
          'export function testOnlyFn(): number { return 9 }',
          'export function deadInternalHelper(): number { return 11 }',
          'export function deadCaller(): number { return deadInternalHelper() }',
        ].join('\n') + '\n',
      )
      // Dead module importing from another dead module: neither is reachable from any entrypoint!
      writeFileSync(
        join(dir, 'src/server/dead-leaf.ts'),
        'export function deadLeaf(): number { return 1 }\n',
      )
      writeFileSync(
        join(dir, 'src/server/dead-consumer.ts'),
        "import { deadLeaf } from './dead-leaf.ts'\nexport function deadConsumer(): number { return deadLeaf() }\n",
      )
      writeFileSync(
        join(dir, 'tests/core.test.ts'),
        "import { testOnlyFn } from '../src/server/core.ts'\nconsole.log(testOnlyFn())\n",
      )

      const baselinePath = join(dir, 'scripts/unwired-baseline.json')
      writeFileSync(
        baselinePath,
        JSON.stringify({
          version: 1,
          allowedCycles: [],
          keepUnwired: [],
          baselinedExports: [
            'src/server/core.ts::deadCaller',
            'src/server/core.ts::testOnlyFn',
            'src/server/dead-consumer.ts::deadConsumer',
          ],
        }),
      )

      const res = runUnwiredCheck({ rootDir: dir, baselinePath, now: '2026-11-26' })
      assert.equal(res.ok, true, `expected baseline PASS: ${JSON.stringify(res)}`)
      assert.equal(res.reachability.entrypoints, 1)
      assert.equal(res.reachability.reachable, 2, 'only liveRoot and liveHelper are reachable from src/server.ts')
      assert.deepEqual(res.reachability.testOnlyKeys, ['src/server/core.ts::testOnlyFn'])
      assert.deepEqual(res.reachability.unreachableKeys, [
        'src/server/core.ts::deadCaller',
        'src/server/core.ts::deadInternalHelper',
        'src/server/dead-consumer.ts::deadConsumer',
        'src/server/dead-leaf.ts::deadLeaf',
      ])
      assert.equal(
        res.reachability.reachable + res.reachability.testOnly + res.reachability.unreachable,
        res.totalServerValueExports,
        'reachability partition must sum exactly to totalServerValueExports',
      )
    })

    test('live repo check-unwired passes with resolveProviderStallNoTokenMs removed and valid reachability partition', async () => {
      const dispatchSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/exec-dispatch.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
      assert.equal(
        dispatchSrc.includes('resolveProviderStallNoTokenMs'),
        false,
        'resolveProviderStallNoTokenMs must be deleted from src/server/exec-dispatch.ts',
      )

      const res = await liveUnwiredCheck
      assert.equal(res.ok, true, `check-unwired failed on live repo: newUnwired=${res.newUnwiredExports.length}, resolved=${res.resolvedBaselineExports.length}`)
      assert.equal(res.newCycles.length, 0)
      assert.equal(res.newUnwiredExports.length, 0)
      assert.equal(res.resolvedBaselineExports.length, 0)
      assert.ok(res.reachability.entrypoints > 0)
      assert.ok(res.reachability.reachable > 0)
      assert.equal(
        res.reachability.reachable + res.reachability.testOnly + res.reachability.unreachable,
        res.totalServerValueExports,
      )

      // Unwired-export, runtime import-cycle, and ARCHITECTURE.md citation ratchet with zero proof-kernel
      // cycle (formerly a second full live-repo walk in tests/capability-manifest.test.ts; asserted here
      // on the same report so the repo is walked once).
      assert.equal(res.proofKernelCyclePresent, false, 'composite-receipt <-> terminal-oracle-registry must be acyclic')
      assert.deepEqual(res.newCycles, [], `Unexpected new runtime cycles: ${res.newCycles.join('; ')}`)
      assert.deepEqual(res.newUnwiredExports, [], `Unexpected new unwired exports: ${res.newUnwiredExports.map(e => e.key).join(', ')}`)
      assert.deepEqual(res.invalidKeepUnwired, [], `Invalid keep-unwired entries: ${res.invalidKeepUnwired.join(', ')}`)
      assert.deepEqual(res.staleDocCitations, [], `Stale ARCHITECTURE.md citations: ${res.staleDocCitations.map(c => `${c.line}:${c.symbol}`).join(', ')}`)
    })
  })
})
