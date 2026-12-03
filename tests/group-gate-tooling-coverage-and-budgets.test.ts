// @fixes R2-03, R2-14, R2-19, R2-20
/**
 * Group suite: merge-gate tooling, truthful coverage, assignment budgets, and fixture-contamination lint.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/r2-03-merge-gate.test.ts
 *   - tests/r2-14-coverage.test.ts
 *   - tests/r2-19-budget-clean.test.ts
 *   - tests/r2-20-fixture-lint.test.ts
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { blueprint as acmeBlueprint } from '../benchmarks/realistic-bench/apps/acme-saas/truth/blueprint.ts'
import {
  blueprint as opsportalBlueprint,
} from '../benchmarks/realistic-bench/apps/opsportal/truth/blueprint.ts'
import {
  blueprint as shopflowBlueprint,
} from '../benchmarks/realistic-bench/apps/shopflow/truth/blueprint.ts'
import { buildGroundTruth } from '../benchmarks/realistic-bench/generator/groundtruth.ts'
import { generateVariant } from '../benchmarks/realistic-bench/generator/variant.ts'
import {
  checkGitRepo,
  detectContractChanges,
  evaluateContractChange,
  isGateOrKernelTestFile,
  isTunableSourceFile,
  resolveCommitBaseRef,
} from '../scripts/check-contract-change.ts'
import {
  deriveFixtureRules,
  runFixtureContaminationCheck,
  updateFixtureBaselineMonotone,
} from '../scripts/check-fixture-contamination.ts'
import { runUnwiredCheck, type UnwiredBaseline, updateBaselineMonotone } from '../scripts/check-unwired.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  categoryToOwaspCoverageCategory,
  coverageStatusRank,
  extractCoverageEvidenceMetadata,
} from '../src/server/coverage-category.ts'
import {
  buildCoverageGapReport,
  formatCoverageGapMarkdown,
} from '../src/server/discovery/audit/coverage-gaps.ts'
import { Execution } from '../src/server/execution.ts'
import {
  CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
  CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS,
  intentLeaseMs,
  MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS,
  resolveAssignmentBudget,
  SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { recordReportedFindingCoverage } from '../src/server/orchestration/exec-exchange.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { endpoints, events, findings } from '../src/server/storage/schema.ts'
import { probeDifferential, type ProbeDifferentialRequest } from '../src/server/surface-engine.ts'
import { makeStore, setupApprovedRun, stopExecution, withEnv } from './v4-tier-helpers.ts'
import { eq } from 'drizzle-orm'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

describe('R2-03 merged-tree merge queue, check-unwired, and check-contract-change (formerly r2-03-merge-gate)', () => {
  /**
   * R2-03 regression tests (`plans/claude_quality_2.md` §3):
   *  1. Merged-tree merge queue (`scripts/merge-stream.sh`) on temp git repos:
   *     passing branch fast-forwards `main` cleanly, failing branch leaves `main` untouched,
   *     `--dry-run` validates without moving `main`, red-main lock blocks merges until
   *     `--clear-red-lock` verifies green, and tests-only branches still run the merged-tree gate.
   *  2. Monotone reachability-aware `scripts/check-unwired.ts`:
   *     own-module-only noise filtering (`usedInternallyInModule: true`), prune-fail on
   *     `resolvedBaselineExports > 0`, stale `keepUnwired` detection, removal-only
   *     `--write-baseline` refusal on additions, and `--allow-add-with-ticket` metadata validation.
   *  3. Widened `scripts/check-contract-change.ts`:
   *     `defaultMaxRpsPerOrigin` in `src/domain.ts`, `*_CAP`/`*_MAX_*`/`*_IN_FLIGHT`/`*_RPS`/`*_LIMIT`,
   *     `tests/r2-*`/`tests/r3-*`/`tests/*security*` assert literal protection, per-ID trailer
   *     enforcement, and graceful `--base` / merge-base resolution (including CI all-zero SHA).
   *  4. Fast-tier CI wiring (`.github/workflows/verify.yml`) and Option 2 fast `<60s` gate guard
   *     in `scripts/worker-gate.sh`.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
  const CHECK_UNWIRED_TS = join(REPO_ROOT, 'scripts/check-unwired.ts')
  const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function initTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
    repo: string
    git: (...args: string[]) => string
  } {
    const repo = makeTempDir(t, prefix)
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
    git('init', '-b', 'main')
    git('config', 'user.email', 'r203-test@example.invalid')
    git('config', 'user.name', 'R203 Tester')
    return { repo, git }
  }

  // ============================================================================
  // 1. scripts/merge-stream.sh E2E tests on temp git repo
  // ============================================================================

  test('merge-stream.sh fast-forwards passing branch, blocks failing branch without touching main, and supports --dry-run', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r203-merge-')
    const stateDir = makeTempDir(t, 'r203-lock-')

    writeFileSync(join(repo, 'app.txt'), 'ok\n')
    git('add', '.')
    git('commit', '-m', 'initial main')
    const baseSha = git('rev-parse', 'main')

    // Create a passing branch (including a tests-only branch to prove tests-only is still gated).
    git('checkout', '-b', 'feat/pass-tests-only')
    mkdirSync(join(repo, 'tests'), { recursive: true })
    writeFileSync(join(repo, 'tests/only-test.test.ts'), 'export const passMarker = 1\n')
    git('add', '.')
    git('commit', '-m', 'tests-only change')
    const passBranchSha = git('rev-parse', 'HEAD')

    // Create a failing branch that breaks the merged-tree gate.
    git('checkout', '-b', 'feat/fail', 'main')
    writeFileSync(join(repo, 'app.txt'), 'BROKEN\n')
    git('add', '.')
    git('commit', '-m', 'break app')

    // Return to main.
    git('checkout', 'main')

    const gateCmd = 'test "$(cat app.txt)" = "ok" && ! grep -q FAIL_MARKER tests/only-test.test.ts 2>/dev/null'
    const runMerge = (args: string[]) =>
      spawnSync('bash', [MERGE_STREAM_SH, ...args], {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
        encoding: 'utf8',
      })

    // 1a. Failing branch: exits non-zero and leaves main untouched at baseSha.
    const failRes = runMerge(['feat/fail', '--base', 'main', '--gate-cmd', gateCmd, '--json'])
    assert.notEqual(failRes.status, 0, 'failing branch must fail merge-stream')
    assert.equal(git('rev-parse', 'main'), baseSha, 'main MUST remain untouched on gate failure')
    assert.equal(git('worktree', 'list', '--porcelain').split('worktree ').length - 1, 1, 'temp worktree must be cleaned up')

    // 1b. Dry-run on passing branch: exits 0, reports PASS_DRY_RUN, leaves main untouched.
    const dryRes = runMerge(['feat/pass-tests-only', '--base', 'main', '--dry-run', '--gate-cmd', gateCmd, '--json'])
    assert.equal(dryRes.status, 0, `dry-run failed: ${dryRes.stderr}`)
    const dryParsed = JSON.parse(dryRes.stdout) as { ok: boolean; status: string; dryRun: boolean }
    assert.equal(dryParsed.ok, true)
    assert.equal(dryParsed.status, 'PASS_DRY_RUN')
    assert.equal(dryParsed.dryRun, true)
    assert.equal(git('rev-parse', 'main'), baseSha, '--dry-run must not advance main')

    // 1c. Real merge of passing branch: fast-forwards main to passBranchSha and cleans temp worktree.
    const passRes = runMerge(['feat/pass-tests-only', '--base', 'main', '--gate-cmd', gateCmd, '--json'])
    assert.equal(passRes.status, 0, `expected merge PASS: ${passRes.stderr}`)
    const passParsed = JSON.parse(passRes.stdout) as { ok: boolean; status: string; newSha: string }
    assert.equal(passParsed.ok, true)
    assert.equal(passParsed.status, 'PASS')
    assert.equal(passParsed.newSha, passBranchSha)
    assert.equal(git('rev-parse', 'main'), passBranchSha, 'main must fast-forward to passing branch SHA')
    assert.ok(existsSync(join(repo, 'tests/only-test.test.ts')), 'checked-out main working tree must reflect fast-forward')
    assert.equal(git('worktree', 'list', '--porcelain').split('worktree ').length - 1, 1, 'temp worktree must be cleaned up')
  })

  test('merge-stream.sh blocks merges when external red-main lock exists and clears lock only after passing with --clear-red-lock', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r203-redlock-')
    const stateDir = makeTempDir(t, 'r203-redlock-state-')
    const lockPath = join(stateDir, 'main-red.lock')

    writeFileSync(join(repo, 'status.txt'), 'green\n')
    git('add', '.')
    git('commit', '-m', 'initial')
    const baseSha = git('rev-parse', 'main')

    git('checkout', '-b', 'feat/good')
    writeFileSync(join(repo, 'extra.txt'), 'ok\n')
    git('add', '.')
    git('commit', '-m', 'good branch')
    const goodSha = git('rev-parse', 'HEAD')

    git('checkout', 'main')

    const runMerge = (args: string[]) =>
      spawnSync('bash', [MERGE_STREAM_SH, ...args], {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
        encoding: 'utf8',
      })

    // Set external red-main lock.
    const setRes = runMerge(['--set-red-lock', 'ci failure on main', '--json'])
    assert.equal(setRes.status, 0, setRes.stderr)
    assert.ok(existsSync(lockPath), 'red-main lock file must exist')

    // Merge WITHOUT --clear-red-lock is refused immediately.
    const blockedRes = runMerge(['feat/good', '--base', 'main', '--gate-cmd', 'true', '--json'])
    assert.notEqual(blockedRes.status, 0, 'red-main lock must block merge')
    const blockedParsed = JSON.parse(blockedRes.stdout) as { ok: boolean; status: string }
    assert.equal(blockedParsed.ok, false)
    assert.equal(blockedParsed.status, 'BLOCKED_RED_MAIN')
    assert.equal(git('rev-parse', 'main'), baseSha)
    assert.ok(existsSync(lockPath), 'lock must remain after blocked merge')

    // Merge WITH --clear-red-lock when gate FAILS must NOT clear the lock or advance main.
    const failClearRes = runMerge(['feat/good', '--base', 'main', '--clear-red-lock', '--gate-cmd', 'false', '--json'])
    assert.notEqual(failClearRes.status, 0)
    assert.equal(git('rev-parse', 'main'), baseSha)
    assert.ok(existsSync(lockPath), 'lock must NOT be cleared if gate fails')

    // Merge WITH --clear-red-lock when gate PASSES advances main AND removes the lock.
    const okClearRes = runMerge(['feat/good', '--base', 'main', '--clear-red-lock', '--gate-cmd', 'true', '--json'])
    assert.equal(okClearRes.status, 0, okClearRes.stderr)
    const okClearParsed = JSON.parse(okClearRes.stdout) as { ok: boolean; redLockCleared: boolean }
    assert.equal(okClearParsed.ok, true)
    assert.equal(okClearParsed.redLockCleared, true)
    assert.equal(git('rev-parse', 'main'), goodSha)
    assert.equal(existsSync(lockPath), false, 'red-main lock must be removed after green --clear-red-lock merge')
  })

  // ============================================================================
  // 2. Monotone reachability-aware scripts/check-unwired.ts
  // ============================================================================

  test('check-unwired filters own-module-only noise, prune-fails on resolvedBaselineExports, and flags stale keepUnwired', (t) => {
    const dir = makeTempDir(t, 'r203-unwired-')
    mkdirSync(join(dir, 'src/server'), { recursive: true })
    mkdirSync(join(dir, 'scripts'), { recursive: true })

    // Entrypoint consumes `liveEntry` from `src/server/mod.ts`.
    // `internalHelper` is exported ONLY for visibility/tests and called by `liveEntry` inside `mod.ts`
    // -> own-module noise (MUST be filtered out of `unwiredExports`).
    // `trulyDead` is exported and called by nobody -> real unwired export.
    writeFileSync(join(dir, 'src/server.ts'), "import { liveEntry } from './server/mod.ts'\nconsole.log(liveEntry())\n")
    writeFileSync(
      join(dir, 'src/server/mod.ts'),
      [
        'export function internalHelper(): number { return 42 }',
        'export function liveEntry(): number { return internalHelper() + 1 }',
        'export function trulyDead(): number { return 0 }',
      ].join('\n') + '\n',
    )
    // A completely unreferenced module: even though deadA calls deadB internally, the module has NO
    // production consumer, so BOTH remain unwired.
    writeFileSync(
      join(dir, 'src/server/orphan.ts'),
      [
        'export function deadB(): number { return 1 }',
        'export function deadA(): number { return deadB() }',
      ].join('\n') + '\n',
    )

    const baselinePath = join(dir, 'scripts/unwired-baseline.json')
    const writeBase = (b: UnwiredBaseline) => writeFileSync(baselinePath, `${JSON.stringify(b, null, 2)}\n`)

    // Exact clean baseline: only trulyDead, deadA, deadB are unwired (NOT internalHelper!).
    writeBase({
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: [
        'src/server/mod.ts::trulyDead',
        'src/server/orphan.ts::deadA',
        'src/server/orphan.ts::deadB',
      ],
    })

    const clean = runUnwiredCheck({ rootDir: dir, baselinePath, now: '2026-11-26' })
    assert.equal(clean.ok, true, `expected clean PASS: ${JSON.stringify(clean)}`)
    assert.equal(clean.ownModuleOnlyExportCount, 1, 'internalHelper must be counted as ownModuleOnly')
    assert.deepEqual(
      clean.unwiredExports.map(u => u.key),
      ['src/server/mod.ts::trulyDead', 'src/server/orphan.ts::deadA', 'src/server/orphan.ts::deadB'],
    )
    assert.equal(clean.unwiredExports.some(u => u.key.includes('internalHelper')), false)

    // Prune-fail: adding a stale/resolved export (e.g. internalHelper or deleted symbol) MUST FAIL!
    writeBase({
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: [
        'src/server/mod.ts::internalHelper',
        'src/server/mod.ts::trulyDead',
        'src/server/orphan.ts::deadA',
        'src/server/orphan.ts::deadB',
      ],
    })
    const staleBaselineRes = runUnwiredCheck({ rootDir: dir, baselinePath, now: '2026-11-26' })
    assert.equal(staleBaselineRes.ok, false, 'resolvedBaselineExports > 0 MUST prune-fail')
    assert.deepEqual(staleBaselineRes.resolvedBaselineExports, ['src/server/mod.ts::internalHelper'])

    // Stale keepUnwired: marking an internally-wired symbol as keep-unwired MUST FAIL!
    writeBase({
      version: 1,
      allowedCycles: [],
      keepUnwired: [
        {
          key: 'src/server/mod.ts::internalHelper',
          disposition: 'keep-unwired',
          ticket: 'OLD-TICKET',
          reason: 'stale keep entry',
        },
      ],
      baselinedExports: [
        'src/server/mod.ts::trulyDead',
        'src/server/orphan.ts::deadA',
        'src/server/orphan.ts::deadB',
      ],
    })
    const staleKeepRes = runUnwiredCheck({ rootDir: dir, baselinePath, now: '2026-11-26' })
    assert.equal(staleKeepRes.ok, false, 'stale keepUnwired wired internally MUST FAIL')
    assert.deepEqual(staleKeepRes.staleKeepUnwired, [
      { key: 'src/server/mod.ts::internalHelper', status: 'wired_internally' },
    ])
  })

  test('check-unwired --write-baseline is removal-only by default and requires ticket metadata for additions', (t) => {
    const dir = makeTempDir(t, 'r203-monotone-')
    mkdirSync(join(dir, 'src/server'), { recursive: true })
    mkdirSync(join(dir, 'scripts'), { recursive: true })

    writeFileSync(join(dir, 'src/server.ts'), "import { used } from './server/a.ts'\nconsole.log(used())\n")
    writeFileSync(
      join(dir, 'src/server/a.ts'),
      'export function used(): number { return 1 }\nexport function oldDead(): number { return 2 }\nexport function newlyAddedDead(): number { return 3 }\n',
    )

    const baselinePath = join(dir, 'scripts/unwired-baseline.json')
    const initialContent = `${JSON.stringify({
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: ['src/server/a.ts::oldDead', 'src/server/a.ts::alreadyDeleted'],
    }, null, 2)}\n`
    writeFileSync(baselinePath, initialContent)

    // 1. Default --write-baseline MUST refuse because `newlyAddedDead` would be added!
    const refusedCli = spawnSync(
      process.execPath,
      [CHECK_UNWIRED_TS, '--root', dir, '--baseline', baselinePath, '--write-baseline', '--now', '2026-11-26'],
      { encoding: 'utf8' },
    )
    assert.notEqual(refusedCli.status, 0, '--write-baseline must refuse additions by default')
    assert.ok(refusedCli.stderr.includes('removal-only'), `expected removal-only error, got: ${refusedCli.stderr}`)
    assert.equal(readFileSync(baselinePath, 'utf8'), initialContent, 'baseline file must remain untouched on refusal')

    // 2. --allow-add-with-ticket WITHOUT valid { owner, ticket, expires } MUST also refuse!
    const missingMeta = updateBaselineMonotone({
      rootDir: dir,
      baselinePath,
      allowAddWithTicket: true,
      defaultTicketMeta: { owner: '', ticket: 'T-1', expires: '2026-12-10' },
      now: '2026-11-26',
    })
    assert.equal(missingMeta.ok, false)
    assert.equal(missingMeta.wrote, false)

    // 3. --allow-add-with-ticket WITH valid { owner, ticket, expires } succeeds, records metadata, and prunes stale entry!
    const addedCli = spawnSync(
      process.execPath,
      [
        CHECK_UNWIRED_TS,
        '--root', dir,
        '--baseline', baselinePath,
        '--write-baseline',
        '--allow-add-with-ticket',
        '--owner', 'r2-03-merge-gate',
        '--ticket', 'R2-03-TEST',
        '--expires', '2026-12-10',
        '--now', '2026-11-26',
      ],
      { encoding: 'utf8' },
    )
    assert.equal(addedCli.status, 0, `expected ticketed add PASS: ${addedCli.stderr}`)
    const updated = JSON.parse(readFileSync(baselinePath, 'utf8')) as UnwiredBaseline
    assert.deepEqual(updated.baselinedExports, ['src/server/a.ts::newlyAddedDead', 'src/server/a.ts::oldDead'])
    assert.deepEqual(updated.ticketedAdditions, [
      {
        key: 'src/server/a.ts::newlyAddedDead',
        owner: 'r2-03-merge-gate',
        ticket: 'R2-03-TEST',
        expires: '2026-12-10',
      },
    ])

    // 4. Removal-only prune succeeds without --allow-add-with-ticket once `newlyAddedDead` is deleted!
    writeFileSync(
      join(dir, 'src/server/a.ts'),
      'export function used(): number { return 1 }\nexport function oldDead(): number { return 2 }\n',
    )
    const pruneCli = spawnSync(
      process.execPath,
      [CHECK_UNWIRED_TS, '--root', dir, '--baseline', baselinePath, '--write-baseline', '--now', '2026-11-26'],
      { encoding: 'utf8' },
    )
    assert.equal(pruneCli.status, 0, `expected removal-only prune PASS: ${pruneCli.stderr}`)
    const pruned = JSON.parse(readFileSync(baselinePath, 'utf8')) as UnwiredBaseline
    assert.deepEqual(pruned.baselinedExports, ['src/server/a.ts::oldDead'])
    assert.equal(pruned.ticketedAdditions, undefined, 'resolved ticketedAddition should be pruned')
  })

  // ============================================================================
  // 3. Widened scripts/check-contract-change.ts
  // ============================================================================

  test('check-contract-change catches src/domain.ts defaultMaxRpsPerOrigin, widened *_CAP/*_IN_FLIGHT/*_RPS/*_LIMIT, and tests/r2-*/r3-*/*security*', () => {
    assert.equal(isTunableSourceFile('src/domain.ts'), true)
    assert.equal(isGateOrKernelTestFile('tests/r2-ws19-graph-dos.test.ts'), true)
    assert.equal(isGateOrKernelTestFile('tests/r3-provider-scrub.test.ts'), true)
    assert.equal(isGateOrKernelTestFile('tests/auth-security-regression.test.ts'), true)

    const diff = [
      'diff --git a/src/domain.ts b/src/domain.ts',
      '--- a/src/domain.ts',
      '+++ b/src/domain.ts',
      '@@ -22,3 +22,3 @@',
      '-export const defaultMaxRpsPerOrigin = 5',
      '+export const defaultMaxRpsPerOrigin = 10',
      'diff --git a/src/server/broker.ts b/src/server/broker.ts',
      '--- a/src/server/broker.ts',
      '+++ b/src/server/broker.ts',
      '@@ -1862,5 +1862,5 @@',
      '-export const EXTERNAL_ORIGIN_MAX_IN_FLIGHT = 4',
      '+export const EXTERNAL_ORIGIN_MAX_IN_FLIGHT = 8',
      '-export const EXTERNAL_ORIGIN_MAX_RPS_CAP = 20',
      '+export const EXTERNAL_ORIGIN_MAX_RPS_CAP = 40',
      '-export const ORIGIN_DEFAULT_RPS = 10',
      '+export const ORIGIN_DEFAULT_RPS = 20',
      '-export const DRY_ROUND_LIMIT = 2',
      '+export const DRY_ROUND_LIMIT = 5',
      'diff --git a/tests/r3-provider-scrub.test.ts b/tests/r3-provider-scrub.test.ts',
      '--- a/tests/r3-provider-scrub.test.ts',
      '+++ b/tests/r3-provider-scrub.test.ts',
      '@@ -50,3 +50,3 @@',
      '-  assert.ok(elapsedMs <= 100)',
      '+  assert.ok(elapsedMs <= 250)',
    ].join('\n')

    const hits = detectContractChanges(diff)
    assert.deepEqual(
      hits.map(h => h.id),
      [
        'defaultMaxRpsPerOrigin',
        'EXTERNAL_ORIGIN_MAX_IN_FLIGHT',
        'EXTERNAL_ORIGIN_MAX_RPS_CAP',
        'ORIGIN_DEFAULT_RPS',
        'DRY_ROUND_LIMIT',
        'tests/r3-provider-scrub.test.ts',
      ],
    )

    // Single generic trailer MUST FAIL under per-ID enforcement!
    const genericFail = evaluateContractChange({
      diffText: diff,
      commitMessages: 'sweep limits\n\nContract-change: raised limits across the board per bench #1\n',
      mode: 'strict',
      sourceLabel: 'test',
      requirePerId: true,
    })
    assert.equal(genericFail.ok, false)
    assert.equal(genericFail.missingTrailerIds.length, 6)

    // Packing two IDs onto ONE Contract-change line MUST STILL FAIL (1 trailer line per ID)!
    const twoOnOneDiff = [
      'diff --git a/src/domain.ts b/src/domain.ts',
      '--- a/src/domain.ts',
      '+++ b/src/domain.ts',
      '@@ -22,3 +22,3 @@',
      '-export const defaultMaxRpsPerOrigin = 5',
      '+export const defaultMaxRpsPerOrigin = 10',
      'diff --git a/tests/r3-provider-scrub.test.ts b/tests/r3-provider-scrub.test.ts',
      '--- a/tests/r3-provider-scrub.test.ts',
      '+++ b/tests/r3-provider-scrub.test.ts',
      '@@ -50,3 +50,3 @@',
      '-  assert.ok(elapsedMs <= 100)',
      '+  assert.ok(elapsedMs <= 250)',
    ].join('\n')

    const packedFail = evaluateContractChange({
      diffText: twoOnOneDiff,
      commitMessages:
        'bump both\n\nContract-change: defaultMaxRpsPerOrigin and tests/r3-provider-scrub.test.ts adjusted together\n',
      mode: 'strict',
      sourceLabel: 'test',
      requirePerId: true,
    })
    assert.equal(packedFail.ok, false, 'one trailer line cannot authorize two changed IDs')
    assert.deepEqual(packedFail.missingTrailerIds, ['tests/r3-provider-scrub.test.ts'])

    // One dedicated Contract-change trailer line per changed ID -> PASS!
    const perIdPass = evaluateContractChange({
      diffText: twoOnOneDiff,
      commitMessages: [
        'bump both intentionally',
        '',
        'Contract-change: defaultMaxRpsPerOrigin raised 5->10 per throughput ledger #7',
        'Contract-change: tests/r3-provider-scrub.test.ts adjusted timing budget after regex engine profile',
      ].join('\n'),
      mode: 'strict',
      sourceLabel: 'test',
      requirePerId: true,
    })
    assert.equal(perIdPass.ok, true)
    assert.deepEqual(perIdPass.missingTrailerIds, [])
  })

  test('check-contract-change CLI enforces per-ID trailers on multi-ID commits and handles CI all-zero --base gracefully', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r203-contract-git-')
    mkdirSync(join(repo, 'src'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })

    writeFileSync(join(repo, 'src/domain.ts'), 'export const defaultMaxRpsPerOrigin = 5\n')
    writeFileSync(join(repo, 'tests/r3-timing.test.ts'), 'assert.ok(ms <= 100)\n')
    git('add', '.')
    git('commit', '-m', 'init')

    // First commit with all-zero --base resolves cleanly to null (0 parents) without crashing.
    assert.equal(resolveCommitBaseRef(repo, '0000000000000000000000000000000000000000'), null)

    // Edit both domain tunable and r3 test with ONLY one generic trailer -> CLI MUST FAIL!
    writeFileSync(join(repo, 'src/domain.ts'), 'export const defaultMaxRpsPerOrigin = 10\n')
    writeFileSync(join(repo, 'tests/r3-timing.test.ts'), 'assert.ok(ms <= 250)\n')
    git('add', '.')
    git('commit', '-m', 'realign\n\nContract-change: one generic trailer for everything')

    const failCli = spawnSync(
      process.execPath,
      [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'],
      { encoding: 'utf8' },
    )
    assert.equal(failCli.status, 1, 'generic trailer covering 2 IDs must FAIL CLI')
    assert.ok(failCli.stderr.includes('defaultMaxRpsPerOrigin'))
    assert.ok(failCli.stderr.includes('tests/r3-timing.test.ts'))

    // Amend with dedicated per-ID trailers -> PASS (including with CI all-zero --base falling back to HEAD~1!).
    git(
      'commit',
      '--amend',
      '-m',
      [
        'realign with per-id justification',
        '',
        'Contract-change: defaultMaxRpsPerOrigin raised 5->10 per bench #42',
        'Contract-change: tests/r3-timing.test.ts updated ceiling after profiling',
      ].join('\n'),
    )
    const passRes = checkGitRepo({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(passRes.ok, true)

    const zeroBaseCli = spawnSync(
      process.execPath,
      [CHECK_CONTRACT_TS, '--root', repo, '--base', '0000000000000000000000000000000000000000'],
      { encoding: 'utf8' },
    )
    assert.equal(zeroBaseCli.status, 0, `CI zero-SHA --base fallback should pass: ${zeroBaseCli.stderr}`)
  })

  // ============================================================================
  // 4. CI workflow & fast worker-gate wiring invariants
  // ============================================================================

  test('verify.yml enforces fast tier + ratchets and worker-gate.sh stays strictly fast (<60s, no Playwright/Docker)', () => {
    const verifyYml = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
    assert.ok(verifyYml.includes('fetch-depth: 0'), 'verify.yml must fetch history for merge-base contract-change lint')
    assert.ok(verifyYml.includes('node scripts/check-unwired.ts'), 'verify.yml must run check-unwired.ts')
    assert.ok(verifyYml.includes('node scripts/check-contract-change.ts --base'), 'verify.yml must run check-contract-change.ts --base')
    assert.ok(
      verifyYml.includes('bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json'),
      'verify.yml must run fast hermetic unit suites with quarantine enforcement',
    )

    const workerGate = readFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), 'utf8')
    assert.ok(workerGate.includes('node scripts/check-unwired.ts'), 'worker-gate.sh must wire check-unwired.ts')
    assert.ok(workerGate.includes('node scripts/check-contract-change.ts'), 'worker-gate.sh must wire check-contract-change.ts')
    assert.equal(workerGate.includes('qa:ui'), false, 'worker-gate.sh must NEVER run slow Playwright qa:ui')
    assert.equal(workerGate.includes('e2e-ui-journeys'), false, 'worker-gate.sh must NEVER run slow Playwright E2E')
    assert.equal(workerGate.includes('docker-smoke.sh'), false, 'worker-gate.sh must NEVER run slow Docker smoke')
  })
})

describe('R2-14 truthful route-scoped coverage (formerly r2-14-coverage)', () => {
  /**
   * R2-14: Truthful 'No issue found' — route-scoped, evidence-backed, monotone coverage,
   * shared class -> OWASP projection, evidence-backed planner closure, observational
   * `coverage.precondition_unmet` events, and typed `(method, route, class)` gap reporting.
   */

  const ORIGIN = 'https://r2-14-app.example.invalid'
  const OTHER_ORIGIN = 'https://r2-14-other.example.invalid'

  function stubBackend(): WorkerBackend {
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async verifyStaticAst(_aid, req) {
        return {
          verified: false, engine: req.engine, repo: req.repo, file: req.file,
          startLine: req.startLine, endLine: req.endLine, matchedLines: [],
          codeExcerpt: '', matchCount: 0, durationMs: 1,
        }
      },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ({
            verified: false, engine: req.engine, repo: req.repo, file: req.file,
            startLine: req.startLine, endLine: req.endLine, matchedLines: [],
            codeExcerpt: '', matchCount: 0, durationMs: 1,
          }),
          close: async () => undefined,
        }
      },
    }
  }

  function internals(engine: Execution) {
    return engine as unknown as {
      reconPlanner: ExecReconPlanner
    }
  }

  function seedExchange(
    storage: ReturnType<typeof makeStore>['storage'],
    input: { runId: string; assignmentId: string; origin: string; method?: string; pathAndQuery?: string; status?: number },
  ) {
    return storage.recordExchange({
      runId: input.runId,
      assignmentId: input.assignmentId,
      scopeRevision: 1,
      origin: input.origin,
      finalOrigin: input.origin,
      redirectOrigins: [input.origin],
      method: input.method ?? 'GET',
      pathAndQuery: input.pathAndQuery ?? '/api/items/1',
      status: input.status ?? 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{"ok":true}',
      durationMs: 10,
    })
  }

  function seedFinding(
    storage: ReturnType<typeof makeStore>['storage'],
    input: {
      id?: string
      run: ReturnType<ReturnType<typeof makeStore>['storage']['run']>
      worker: ReturnType<ReturnType<typeof makeStore>['storage']['makeWorker']>
      assetId: string
      origin: string
      category: string
      route: string
      exchangeId: string
    },
  ) {
    const id = input.id ?? randomUUID()
    const [method = 'GET', pathAndQuery = '/api/test'] = input.route.split(' ')
    const specRow = storage.createReplaySpec(input.run, input.worker, id, {
      version: 1,
      origin: input.origin,
      title: `Floor confirmed ${input.category}`,
      category: input.category,
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Differential verification confirmed',
      impact: 'Unauthorized access or impact',
      remediation: 'Enforce validation/authorization',
      recheckInstructions: `Replay ${input.route}`,
      kind: 'http_chain',
      spaCatchallControl: false,
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "diff", expected: "bound" }',
      steps: [
        { id: 'ctrl', role: 'control', description: 'Control', request: { origin: input.origin, method: method as 'GET' | 'POST', pathAndQuery, followRedirects: false } },
        { id: 'prb', role: 'probe', description: 'Probe', request: { origin: input.origin, method: method as 'GET' | 'POST', pathAndQuery, followRedirects: false } },
      ],
    }, [input.origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'diff', expected: 'bound', reason: 'Differential verification confirmed' },
        stepStatuses: [],
        retriesRemaining: 0,
      },
    })
    const artifact = storage.addArtifact(
      input.run,
      input.worker,
      'replay',
      `Deterministic verified · ${input.category}`,
      JSON.stringify({
        replaySpecId: specRow.id,
        specSha256: specRow.specSha256,
        kind: 'http_chain',
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        outcome: { controlPassed: true, confirmed: true, reason: 'Differential verification confirmed' },
        exchangeIds: [input.exchangeId],
      }),
      `replay:${specRow.id}`,
    )
    const saved = storage.upsertChainFinding(
      input.run,
      input.assetId,
      {
        id,
        origin: input.origin,
        title: `Floor confirmed ${input.category}`,
        severity: 'high',
        category: input.category,
        cwe: 'CWE-639',
        status: 'confirmed',
        verificationTier: 'runtime_confirmed',
        confidence: 'high',
        reason: 'Differential verification confirmed',
        impact: 'Unauthorized access or impact',
        remediation: 'Enforce validation/authorization',
        verification: 'Replay confirmed',
        findingKind: 'multi_step_chain',
        replaySpecId: specRow.id,
        evidenceIds: [artifact.id],
        exchangeIds: [input.exchangeId],
        scopeRevision: input.run.scopeRevision,
      },
      specRow.id,
      [input.origin],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )
    return saved.id
  }

  // ============================================================================
  // 1. Shared class -> OWASP map & monotone floor coverage protection
  // ============================================================================

  test('R2-14.1: categoryToOwaspCoverageCategory maps all floor/agentic classes and floor confirmations mark cells that cannot be overwritten by no_issue_found', async t => {
    const expectedMappings: Array<[string, string]> = [
      ['xxe', 'injection-input'],
      ['sqli', 'injection-input'],
      ['cmdi', 'injection-input'],
      ['command_injection', 'injection-input'],
      ['ssti', 'injection-input'],
      ['nosqli', 'injection-input'],
      ['cache', 'injection-input'],
      ['ssrf', 'ssrf-redirects'],
      ['open-redirect', 'ssrf-redirects'],
      ['xss', 'cors-client-side'],
      ['dom_xss', 'cors-client-side'],
      ['csrf', 'cors-client-side'],
      ['cors', 'cors-client-side'],
      ['path-traversal', 'broken-access-control'],
      ['bola', 'broken-access-control'],
      ['bfla', 'broken-access-control'],
      ['idor', 'broken-access-control'],
      ['cross_tenant_write', 'broken-access-control'],
      ['graphql', 'broken-access-control'],
      ['mass-assignment', 'broken-access-control'],
      ['jwt', 'auth-identity'],
      ['webhook', 'auth-identity'],
      ['race', 'business-logic-race'],
      ['race_double_spend', 'business-logic-race'],
      ['price_tampering', 'business-logic-race'],
      ['information-disclosure', 'misconfig-exposure'],
      ['upload', 'upload-storage'],
      ['dns-takeover', 'dns-takeover-infra'],
      ['prompt-injection', 'llm-ai-security'],
    ]
    for (const [raw, expected] of expectedMappings) {
      assert.equal(categoryToOwaspCoverageCategory(raw), expected, `expected ${raw} -> ${expected}`)
    }
    assert.ok(coverageStatusRank('reported') > coverageStatusRank('no_issue_found'))
    assert.ok(coverageStatusRank('no_issue_found') > coverageStatusRank('unprobed'))

    const { storage } = makeStore(t, 'kovo-r2-14-floor-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Floor worker', 'Floor pass', { sourceOrigins: [ORIGIN] })

    const floorCases = [
      { category: 'xxe', owasp: 'injection-input', route: 'POST /api/xml' },
      { category: 'ssrf', owasp: 'ssrf-redirects', route: 'POST /api/fetch' },
      { category: 'path-traversal', owasp: 'broken-access-control', route: 'GET /api/files' },
      { category: 'jwt', owasp: 'auth-identity', route: 'GET /api/profile' },
      { category: 'race', owasp: 'business-logic-race', route: 'POST /api/redeem' },
    ] as const

    const linkedIds = new Map<string, string>()
    for (const fc of floorCases) {
      const ex = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: fc.route.split(' ')[0], pathAndQuery: fc.route.split(' ')[1] })
      const findingId = seedFinding(storage, { run, worker, assetId: asset.id, origin: ORIGIN, category: fc.category, route: fc.route, exchangeId: ex.id })
      linkedIds.set(fc.owasp, findingId)

      // Verify Finding.category stays untouched as the concrete floor grader key.
      const storedFinding = storage.db.select().from(findings).where(eq(findings.id, findingId)).get()!
      assert.equal(storedFinding.finding.category, fc.category)

      recordReportedFindingCoverage(
        storage,
        run,
        worker.id,
        ORIGIN,
        fc.category,
        `Deterministic verified: ${fc.category}`,
        findingId,
        () => true,
        { route: fc.route, exchangeIds: [ex.id] },
      )

      // Attempt to overwrite the cell with no_issue_found (even WITH a valid run-owned origin-matched exchange!).
      const negEx = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/other' })
      const afterAttempt = storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: fc.owasp,
        status: 'no_issue_found',
        summary: 'Negative probe on another route',
        route: 'GET /api/other',
        exchangeIds: [negEx.id],
      })
      assert.equal(afterAttempt.status, 'reported', `cell ${fc.owasp} must NEVER demote from reported to no_issue_found while finding is active`)
      assert.equal(afterAttempt.linkedFindingId, findingId)
      const meta = extractCoverageEvidenceMetadata(afterAttempt)
      assert.ok(meta.routes.includes(fc.route), `expected route ${fc.route} preserved`)
      assert.ok(meta.exchangeIds.includes(ex.id), 'expected floor exchangeId preserved')
      assert.ok(meta.exchangeIds.includes(negEx.id), 'expected merged negative probe exchangeId preserved')
    }

    // Demotion IS allowed ONLY once the linked confirmed finding is dismissed or superseded!
    const jwtFindingId = linkedIds.get('auth-identity')!
    storage.client.prepare(`UPDATE findings SET status = 'dismissed', finding = json_set(finding, '$.status', 'dismissed') WHERE id = ?`).run(jwtFindingId)
    const cleanEx = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/profile' })
    const demoted = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'ruled_out',
      summary: 'JWT signature verification enforced',
      enforcingControl: `Verified negative control ${cleanEx.id}`,
      route: 'GET /api/profile',
      branchKey: 'branch:jwt-check',
      exchangeIds: [cleanEx.id],
    })
    assert.equal(demoted.status, 'ruled_out', 'demotion must succeed once linked finding is dismissed')
    assert.equal(demoted.linkedFindingId, null)
    const demotedMeta = extractCoverageEvidenceMetadata(demoted)
    assert.equal(demotedMeta.branchKey, 'branch:jwt-check')
    assert.ok(demotedMeta.exchangeIds.includes(cleanEx.id))

    // Also test superseded linked finding allows demotion.
    const raceFindingId = linkedIds.get('business-logic-race')!
    storage.client.prepare(`UPDATE findings SET superseded_by_finding_id = 'superseded-ref' WHERE id = ?`).run(raceFindingId)
    const raceEx = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/redeem' })
    const demotedRace = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'business-logic-race',
      status: 'no_issue_found',
      summary: 'Atomic ledger lock verified',
      route: 'POST /api/redeem',
      exchangeIds: [raceEx.id],
    })
    assert.equal(demotedRace.status, 'no_issue_found', 'demotion must succeed once linked finding is superseded')
  })

  // ============================================================================
  // 2. Evidence-backed negative coverage & fail-closed exchange verification
  // ============================================================================

  test('R2-14.2: no_issue_found/ruled_out require run-owned origin-matched exchangeIds, and reject cross-run/wrong-origin spoofs', async t => {
    const { storage } = makeStore(t, 'kovo-r2-14-evidence-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN, OTHER_ORIGIN], tier: 2 })
    const { runId: otherRunId, run: otherRun } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })

    const asset = run.candidates.find(c => c.origin === ORIGIN && run.approved.includes(c.id))!
    const otherAsset = otherRun.candidates.find(c => c.origin === ORIGIN && otherRun.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Worker A', 'Probe routes', { sourceOrigins: [ORIGIN] })
    const otherRunWorker = storage.makeWorker(otherRun, 'investigation', otherAsset, 'Other Run Worker', 'Probe', { sourceOrigins: [ORIGIN] })

    const crossRunEx = seedExchange(storage, { runId: otherRunId, assignmentId: otherRunWorker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/orders' })
    const wrongOriginEx = seedExchange(storage, { runId, assignmentId: worker.id, origin: OTHER_ORIGIN, method: 'GET', pathAndQuery: '/api/orders' })
    const validEx = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/orders' })

    // (a) Missing exchangeIds -> rejected fail-closed for both no_issue_found and ruled_out.
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'no_issue_found',
        summary: 'Claimed clean without evidence',
        route: 'GET /api/orders',
      }),
      /run-owned, origin-matched exchangeId/i,
    )
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'ruled_out',
        summary: 'Claimed ruled out without evidence',
        enforcingControl: 'src/orders.ts:42',
      }),
      /run-owned, origin-matched exchangeId/i,
    )

    // (b) Fabricated / non-existent exchangeId -> rejected fail-closed.
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'no_issue_found',
        summary: 'Fabricated exchange',
        exchangeIds: ['ex-does-not-exist'],
      }),
      /rejected/i,
    )

    // (c) Cross-run exchangeId -> rejected fail-closed.
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'ruled_out',
        summary: 'Cross-run spoof',
        enforcingControl: 'Cross-run control',
        exchangeIds: [crossRunEx.id],
      }),
      /rejected/i,
    )

    // (d) Wrong-origin exchangeId (same run, different origin!) -> rejected fail-closed.
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'no_issue_found',
        summary: 'Wrong-origin spoof',
        exchangeIds: [wrongOriginEx.id],
      }),
      /rejected/i,
    )

    // (e) A valid evidence-backed no_issue_found row (run-owned, origin-matched exchange) is accepted.
    const verifiedEntry = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'injection-input',
      status: 'no_issue_found',
      summary: 'Parameterized query verified',
      route: 'GET /api/orders',
      branchKey: 'branch:orders-sqli',
      exchangeIds: [validEx.id],
    })
    assert.equal(verifiedEntry.status, 'no_issue_found')
    const meta = extractCoverageEvidenceMetadata(verifiedEntry)
    assert.equal(meta.route, 'GET /api/orders')
    assert.equal(meta.branchKey, 'branch:orders-sqli')
    assert.deepEqual(meta.exchangeIds, [validEx.id])
  })

  // ============================================================================
  // 3. Observational precondition_unmet + typed route+class coverage-gaps.ts
  // ============================================================================

  test('R2-14.3: observational coverage.precondition_unmet, capped_out, host_skipped, and route+class uncovered_routes surface in buildCoverageGapReport', async t => {
    const { storage } = makeStore(t, 'kovo-r2-14-gaps-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 0 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Gap worker', 'Observe gaps', { sourceOrigins: [ORIGIN] })

    const engine = new Execution(storage, { backend: stubBackend() })
    t.after(() => engine.stop())
    const { reconPlanner } = internals(engine)

    // (a) Planner Tier-0 guard emits observational coverage.precondition_unmet without changing return value.
    const promoted = reconPlanner.promoteInvariantHypothesesToWave1ChainSteps(run, {
      mode: 'source',
      hypotheses: [{
        id: 'hyp-1',
        kind: 'cross_surface_authz',
        title: 'Cross-surface invariant',
        summary: 'Invariant summary',
        severity: 'high',
        score: 0.9,
        evidence: ['GET /api/orders'],
        preconditions: [],
        endpoints: ['GET /api/orders'],
        codeLocations: [],
      }],
      summary: '1 hypothesis',
    } as never)
    assert.deepEqual(promoted, [])

    const precondEvents = storage.db.select().from(events).where(eq(events.runId, runId)).all()
      .filter(ev => ev.kind === 'coverage.precondition_unmet')
    assert.equal(precondEvents.length, 1)
    assert.equal(precondEvents[0]!.detail.precondition, 'tier')

    // (c) Seed capped_out event + per-route unprobed tail fact + host_skipped event + sink-bearing route.
    storage.addFact(run, worker, {
      kind: 'note',
      origin: ORIGIN,
      summary: 'Unprobed floor tail (intent_cap, sqli) on POST /api/search',
      data: {
        subkind: 'deterministic_engine_unprobed_tail',
        source: 'deterministic_engine',
        kind: 'det_lead',
        probeClass: 'sqli',
        intent: 'sqli',
        endpoint: '/api/search',
        method: 'POST',
        cappedOutStage: 'intent_cap',
        reason: 'per-class intent cap reached',
      },
      exchangeIds: [],
      sourceOrigins: [ORIGIN],
    })
    storage.event(runId, 'deterministic_engine.capped_out', 'Capped out sqli and ssrf hypotheses.', {
      origin: ORIGIN,
      stoppedReason: 'budget',
      cappedOut: [
        { cap: 8, stage: 'intent_cap', class: 'sqli', kept: 8, dropped: 3 },
        { cap: 4, stage: 'budget', class: 'ssrf', kept: 2, dropped: 2, method: 'POST', route: '/api/webhooks' },
      ],
    })
    storage.event(runId, 'coverage.host_skipped', 'Host skipped due to edge auth wall', {
      origin: OTHER_ORIGIN,
      reason: 'edge_protected',
      method: 'ANY',
      route: '*',
      vulnClass: 'all',
    })

    // Seed discovered routes:
    // 1. GET /api/orders with sinkKinds=['sqli', 'bola'] and only 1 GET exchange (no testedClasses) -> BOTH classes remain uncovered!
    // 2. POST /api/orders with sinkKinds=[] -> GET /api/orders exchange MUST NOT mark POST /api/orders covered!
    const now = Date.now()
    storage.db.insert(endpoints).values([
      {
        id: randomUUID(),
        runId,
        scopeRevision: 1,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/orders',
        source: 'openapi',
        sinkKinds: ['sqli', 'bola'],
        testedClasses: [],
        createdAt: now,
        updatedAt: now,
      },
      {
        id: randomUUID(),
        runId,
        scopeRevision: 1,
        origin: ORIGIN,
        method: 'POST',
        pathTemplate: '/api/orders',
        source: 'openapi',
        sinkKinds: [],
        testedClasses: [],
        createdAt: now,
        updatedAt: now,
      },
    ]).run()
    seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/orders' })

    const report = buildCoverageGapReport(storage, runId)
    assert.ok(report.countsByKind.precondition_unmet >= 1, 'expected precondition_unmet gaps')
    assert.equal(report.countsByKind.capped_out, 2, 'expected 2 route+class capped_out gaps')
    assert.equal(report.countsByKind.host_skipped, 1, 'expected 1 host_skipped gap')
    assert.equal(report.countsByKind.uncovered_routes, 3, 'GET /api/orders must report sqli + bola uncovered AND POST /api/orders must remain uncovered')

    const sqliCapped = report.gaps.find(g => g.kind === 'capped_out' && g.vulnClass === 'sqli')
    assert.ok(sqliCapped)
    assert.equal(sqliCapped.route, 'POST /api/search')
    assert.equal(sqliCapped.method, 'POST')

    const ssrfCapped = report.gaps.find(g => g.kind === 'capped_out' && g.vulnClass === 'ssrf')
    assert.ok(ssrfCapped)
    assert.equal(ssrfCapped.route, 'POST /api/webhooks')
    assert.equal(ssrfCapped.count, 2)

    const uncoveredKeys = report.gaps
      .filter(g => g.kind === 'uncovered_routes')
      .map(g => `${g.route}|${g.vulnClass}`)
      .sort()
    assert.deepEqual(uncoveredKeys, [
      'GET /api/orders|bola',
      'GET /api/orders|sqli',
      'POST /api/orders|all',
    ])

    const md = formatCoverageGapMarkdown(report)
    assert.match(md, /`precondition_unmet`/)
    assert.match(md, /`capped_out`/)
    assert.match(md, /`host_skipped`/)
    assert.match(md, /POST \/api\/search.*\[sqli\]/)
  })
})

describe('R2-19 single-source assignment budget and token telemetry (formerly r2-19-budget-clean)', () => {
  /**
   * R2-19 (`r2-19-budget-clean`) fast class-level guards:
   *  1. Zero remaining references to deleted `@deprecated` legacy specialist wall-clock /
   *     max-turns constants across `src/` and `tests/`.
   *  2. Single-source `resolveAssignmentBudget` derives `wallClockMs` cleanly (bounded by
   *     `intentLeaseMs` and budget caps) with strictly non-decreasing seconds-per-turn as
   *     `maxTurns` grows across `single_step` (8..18), `multi_step` (20..34), and `multi_hop_chain`.
   *  3. `v8-slot-rotation.test.ts` and `gb-planner-wiring.test.ts` are absent from `tests/QUARANTINE.json`.
   *  4. Per-run `token-telemetry.ts` is readable via `Execution.getRunTokenTelemetry(runId)` with
   *     clean disposal on `disposeRun`.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  function walkTsFiles(dir: string, out: string[] = []): string[] {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      const st = statSync(full)
      if (st.isDirectory()) {
        walkTsFiles(full, out)
      } else if (/\.(?:ts|tsx|mts|cts)$/.test(entry)) {
        out.push(full)
      }
    }
    return out
  }

  function stubBackend(): WorkerBackend {
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
          close: async () => undefined,
        }
      },
      async verifyStaticAst(_aid, req) {
        return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
    }
  }

  async function startTelemetryMockLlm(
    t: { after: (fn: () => void | Promise<void>) => void },
    handler: (reqIndex: number) => {
      hang?: boolean
      toolCall?: { callId: string; name: string; argumentsJson: string }
      text?: string
      usage?: { input: number; cached: number; output: number }
    },
  ): Promise<{ endpoint: string; calls: number }> {
    let calls = 0
    const server: Server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        calls += 1
        const reply = handler(calls)
        if (reply.hang) {
          res.on('close', () => { if (!res.writableEnded) res.end() })
          return
        }
        res.statusCode = 200
        res.setHeader('Content-Type', 'text/event-stream')
        res.setHeader('Cache-Control', 'no-cache')
        const idx = calls
        const itemId = `item_${idx}`
        const responseId = `resp_${idx}`
        const u = reply.usage ?? { input: 200, cached: 50, output: 60 }
        const emit = (event: string, data: Record<string, unknown>) => {
          res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
        }
        emit('response.created', { type: 'response.created', response: { id: responseId, status: 'in_progress', output: [] } })
        if (reply.toolCall) {
          emit('response.output_item.added', {
            type: 'response.output_item.added',
            output_index: 0,
            item: { id: itemId, type: 'function_call', status: 'in_progress', call_id: reply.toolCall.callId, name: reply.toolCall.name, arguments: '' },
          })
          emit('response.function_call_arguments.done', {
            type: 'response.function_call_arguments.done',
            output_index: 0,
            item_id: itemId,
            name: reply.toolCall.name,
            arguments: reply.toolCall.argumentsJson,
          })
          emit('response.output_item.done', {
            type: 'response.output_item.done',
            output_index: 0,
            item: { id: itemId, type: 'function_call', status: 'completed', call_id: reply.toolCall.callId, name: reply.toolCall.name, arguments: reply.toolCall.argumentsJson },
          })
          emit('response.completed', {
            type: 'response.completed',
            response: {
              id: responseId,
              status: 'completed',
              output: [{ id: itemId, type: 'function_call', status: 'completed', call_id: reply.toolCall.callId, name: reply.toolCall.name, arguments: reply.toolCall.argumentsJson }],
              usage: {
                input_tokens: u.input,
                output_tokens: u.output,
                total_tokens: u.input + u.output,
                input_tokens_details: { cached_tokens: u.cached },
              },
            },
          })
        } else {
          const text = reply.text ?? 'done'
          emit('response.output_item.added', {
            type: 'response.output_item.added',
            output_index: 0,
            item: { id: itemId, type: 'message', status: 'in_progress', role: 'assistant', content: [] },
          })
          emit('response.output_text.done', {
            type: 'response.output_text.done',
            output_index: 0,
            item_id: itemId,
            content_index: 0,
            text,
          })
          emit('response.output_item.done', {
            type: 'response.output_item.done',
            output_index: 0,
            item: { id: itemId, type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text }] },
          })
          emit('response.completed', {
            type: 'response.completed',
            response: {
              id: responseId,
              status: 'completed',
              output: [{ id: itemId, type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text }] }],
              usage: {
                input_tokens: u.input,
                output_tokens: u.output,
                total_tokens: u.input + u.output,
                input_tokens_details: { cached_tokens: u.cached },
              },
            },
          })
        }
        res.write('data: [DONE]\n\n')
        res.end()
      })
    })
    await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', () => resolveListen()))
    const { port } = server.address() as AddressInfo
    t.after(async () => {
      server.closeAllConnections?.()
      await new Promise<void>(resolveClose => server.close(() => resolveClose()))
    })
    return {
      endpoint: `http://127.0.0.1:${port}/v1`,
      get calls() { return calls },
    }
  }

  // ============================================================================
  // 1. Deleted @deprecated constants & unquarantined budget/rotation tests
  // ============================================================================

  test('R2-19a: deprecated AGENTIC_SPECIALIST_* constants are completely removed across src/ and tests/', () => {
    const prefix = 'AGENTIC_SPECIALIST_'
    const banned = new RegExp([`${prefix}WALL_CLOCK_MS`, `${prefix}MAX_TURNS`].join('|'))
    const hits: string[] = []
    for (const root of [join(REPO_ROOT, 'src'), join(REPO_ROOT, 'tests')]) {
      for (const file of walkTsFiles(root)) {
        const content = readFileSync(file, 'utf8')
        if (banned.test(content)) hits.push(file)
      }
    }
    assert.deepEqual(hits, [], `deprecated specialist constants must have zero references, found in: ${hits.join(', ')}`)
  })

  test('R2-19b: tests/v8-slot-rotation.test.ts and tests/gb-planner-wiring.test.ts are removed from QUARANTINE.json', () => {
    const quarantine = JSON.parse(readFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), 'utf8')) as {
      version: number
      maxQuarantinedCases: number
      entries: Array<{ file: string; testName: string }>
    }
    const files = new Set(quarantine.entries.map(e => e.file))
    assert.equal(files.has('tests/v8-slot-rotation.test.ts'), false, 'v8-slot-rotation.test.ts must be out of quarantine')
    assert.equal(files.has('tests/gb-planner-wiring.test.ts'), false, 'gb-planner-wiring.test.ts must be out of quarantine')
    assert.ok(quarantine.entries.length <= quarantine.maxQuarantinedCases)
  })

  // ============================================================================
  // 2. Monotone non-decreasing seconds-per-turn in resolveAssignmentBudget
  // ============================================================================

  test('R2-19a: resolveAssignmentBudget keeps seconds-per-turn non-decreasing as maxTurns grows and bounds by intentLeaseMs', () => {
    const leaseCeiling = Math.floor(intentLeaseMs * 0.85)

    for (const singleCap of [60_000, 85_000, 90_000, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS]) {
      let prevSingleRate = 0
      for (let turns = 8; turns <= 18; turns += 1) {
        const b = resolveAssignmentBudget(
          { budgetClass: 'single_step' },
          { baseMaxTurns: turns, singleStepWallClockMs: singleCap },
        )
        assert.equal(b.maxTurns, turns)
        assert.ok(b.wallClockMs <= singleCap && b.wallClockMs <= leaseCeiling)
        const rate = b.wallClockMs / b.maxTurns
        assert.ok(
          rate >= prevSingleRate,
          `single_step sec/turn decreased at cap=${singleCap} turns=${turns}: ${rate} < ${prevSingleRate}`,
        )
        prevSingleRate = rate
      }

      let prevMultiRate = prevSingleRate
      const multiByTurns = new Map<number, number>()
      for (let turns = 20; turns <= 34; turns += 1) {
        const b = resolveAssignmentBudget(
          { budgetClass: 'multi_step', dependsOnFactIds: ['f-upstream'] },
          { baseMaxTurns: turns, singleStepWallClockMs: singleCap, runDurationMs: 900_000 },
        )
        assert.equal(b.maxTurns, turns)
        assert.ok(
          b.wallClockMs >= CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS && b.wallClockMs <= CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
          `multi_step wallClockMs=${b.wallClockMs} out of [${CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS}..${CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS}]`,
        )
        assert.ok(b.wallClockMs <= leaseCeiling)
        multiByTurns.set(turns, b.wallClockMs)
        const rate = b.wallClockMs / b.maxTurns
        if (b.wallClockMs < CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS) {
          assert.ok(
            rate >= prevMultiRate,
            `multi_step sec/turn decreased at cap=${singleCap} turns=${turns}: ${rate} < ${prevMultiRate}`,
          )
          prevMultiRate = rate
        } else {
          assert.equal(b.wallClockMs, CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)
        }
      }

      for (const runDurationMs of [600_000, 900_000, 1_800_000]) {
        for (const turns of [20, 25, 30, 34]) {
          const b = resolveAssignmentBudget(
            { budgetClass: 'multi_hop_chain' },
            { baseMaxTurns: turns, singleStepWallClockMs: singleCap, runDurationMs },
          )
          assert.equal(b.maxTurns, turns)
          assert.ok(b.wallClockMs <= MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS && b.wallClockMs <= leaseCeiling)
          const multiWall = multiByTurns.get(turns) ?? CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS
          assert.ok(
            b.wallClockMs >= multiWall,
            `multi_hop_chain wallClockMs (${b.wallClockMs}) must be >= multi_step (${multiWall}) at cap=${singleCap}, runDurationMs=${runDurationMs}, turns=${turns}`,
          )
          const rate = b.wallClockMs / b.maxTurns
          if (b.wallClockMs < MULTI_HOP_CHAIN_MAX_WALL_CLOCK_MS) {
            assert.ok(
              rate >= prevMultiRate,
              `multi_hop_chain sec/turn (${rate}) must be >= multi_step (${prevMultiRate}) at cap=${singleCap}, runDurationMs=${runDurationMs}, turns=${turns}`,
            )
          }
        }
      }
    }
  })

  // ============================================================================
  // 3. Live per-run token telemetry via the Execution summary reader
  // ============================================================================

  test('R2-19c: Execution.getRunTokenTelemetry exposes live worker spend/tokens and purges on disposeRun', async t => {
    const origin = 'https://target.example.invalid'
    const llm = await startTelemetryMockLlm(t, () => ({
      toolCall: {
        callId: 'c_exec_done',
        name: 'complete_intent',
        argumentsJson: JSON.stringify({ status: 'ruled_out', summary: 'Checked route.' }),
      },
      usage: { input: 500, cached: 100, output: 120 },
    }))
    const { storage } = makeStore(t)
    await saveModelProfile({
      name: 'Exec-Tel-Mock',
      endpoint: llm.endpoint,
      model: 'mock-exec-tel',
      protocol: 'responses',
      key: 'sk-mock-exec-tel-1234',
      priority: 100,
      enabled: true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'medium',
      roleAffinity: 'tactical',
      inputCostPerMtok: 1,
      cachedInputCostPerMtok: 0.25,
      outputCostPerMtok: 2,
    }, storage, { skipConnectionCheck: true })

    const { runId, run } = await setupApprovedRun(storage, { seeds: [origin], budgetUsd: 2, budgetRequests: 500 })
    const step = storage.addChainStep(run, {
      title: 'Telemetry check step',
      hypothesis: 'Probe GET /api/v1/health.',
      category: 'broken-access-control',
      priority: 90,
      targetAssetIds: run.approved,
      sourceOrigins: [origin],
    })
    // Second step keeps the run active briefly so we can snapshot live telemetry before run disposal.
    const holdStep = storage.addChainStep(run, {
      title: 'Telemetry hold step',
      hypothesis: 'Probe GET /api/v1/status.',
      category: 'broken-access-control',
      priority: 50,
      targetAssetIds: run.approved,
      sourceOrigins: [origin],
      dependsOnStepIds: [step.id],
    })
    storage.updateRun(runId, { phase: 'investigation', status: 'running', workerConcurrency: 1, multiTrialEnabled: false })

    const engine = new Execution(storage, { backend: stubBackend(), deterministicSweep: false })
    assert.equal(engine.getRunTokenTelemetry(runId), null, 'unknown run must not allocate telemetry')

    let liveTelemetry = engine.getRunTokenTelemetry(runId)
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' }, async () => {
      engine.start()
      engine.wake()
      const deadline = Date.now() + 4_000
      while (Date.now() < deadline) {
        const snap = engine.getRunTokenTelemetry(runId)
        if (snap && snap.providerCalls >= 1) liveTelemetry = snap
        const steps = storage.listChainSteps(runId, run.goalRevision)
        const s1 = steps.find(x => x.id === step.id)
        const s2 = steps.find(x => x.id === holdStep.id)
        if (s1?.status === 'complete' && s2?.status === 'complete') break
        await new Promise(r => setTimeout(r, 15))
      }
      if (!liveTelemetry) liveTelemetry = engine.getRunTokenTelemetry(runId)
      await stopExecution(engine as never)
    })

    const telemetry = liveTelemetry
    assert.ok(telemetry, 'Execution.getRunTokenTelemetry must return live per-run telemetry after worker turns')
    assert.equal(telemetry.runId, runId)
    assert.ok(telemetry.inputTokens >= 500, `expected >= 500 input tokens, got ${telemetry.inputTokens}`)
    assert.ok(telemetry.cachedInputTokens >= 100)
    assert.ok(telemetry.outputTokens >= 120)
    assert.ok(telemetry.totalCostUsd > 0)
    assert.ok(telemetry.providerCalls >= 1)

    await engine.disposeRun(runId)
    assert.equal(engine.getRunTokenTelemetry(runId), null, 'disposeRun must purge per-run token telemetry')
  })
})

describe('R2-20 fixture-contamination ratchet, novelVocab, and cache owner marker (formerly r2-20-fixture-lint)', () => {
  /**
   * R2-20 fast guard suite:
   *   - PR-20a: Blueprint-derived fixture-contamination ratchet (`scripts/check-fixture-contamination.ts`)
   *   - PR-20b: `novelVocab` out-of-distribution mode (`benchmarks/realistic-bench/generator/variant.ts`)
   *   - PR-20c: `src/server/probes/cache.ts` owner-marker replacement (fail-closed without `actorMarkers.owner`)
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  function makeTempDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), prefix))
  }

  async function startFixture(
    handler: (req: IncomingMessage, res: ServerResponse) => void,
  ): Promise<{ origin: string; close: () => Promise<void> }> {
    const srv = createServer(handler)
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    const { port } = srv.address() as AddressInfo
    return {
      origin: `http://127.0.0.1:${port}`,
      close: () => new Promise<void>(r => srv.close(() => r())),
    }
  }

  describe('PR-20a: blueprint-derived fixture-contamination ratchet', () => {
    test('derives canary grammars, VFS paths, and distinctive routes from the benchmark suites without generic lexicon FPs', () => {
      const rules = deriveFixtureRules(REPO_ROOT)

      assert.ok(rules.canaryRegexes.length >= 2, 'derives canary grammar and synthetic secret prefix rules')
      assert.ok(rules.vfsPaths.includes('/app/config/secrets.env'), 'derives realistic-bench VFS secret path')
      assert.ok(rules.vfsPaths.includes('/app/.env'), 'derives realistic-bench VFS env path')
      assert.ok(rules.vfsPaths.includes('/var/log/system/audit.log'), 'derives opsportal VFS audit log path')
      assert.ok(rules.vfsPaths.includes('/etc/opsportal/secrets.env'), 'derives opsportal VFS secrets path')
      assert.ok(!rules.vfsPaths.includes('/etc/passwd'), 'excludes generic OS /etc/passwd from VFS contamination list')

      assert.ok(rules.exactRoutes.has('/api/checkout/return'), 'derives realistic-bench shopflow route')
      assert.ok(rules.exactRoutes.has('/invites/redeem'), 'derives relocated multihop-compat fixture route')
      assert.ok(rules.templateRoutes.has('/api/hooks/:param/ping'), 'derives expanded opsportal route template')
      assert.ok(rules.templateRoutes.has('/api/wares/:param/photos'), 'derives expanded shopflow route template')

      // Generic HTTP/API routes and generic single-noun pool routes must NOT appear
      assert.ok(!rules.exactRoutes.has('/api/users'), 'excludes generic /api/users')
      assert.ok(!rules.exactRoutes.has('/api/orders'), 'excludes generic /api/orders')
      assert.ok(!rules.exactRoutes.has('/api/invoices'), 'excludes generic /api/invoices')
      assert.ok(!rules.exactRoutes.has('/api/auth/login'), 'excludes generic /api/auth/login')
      assert.ok(!rules.exactRoutes.has('/api/health'), 'excludes generic /api/health')
      assert.ok(!rules.exactRoutes.has('/api/graphql'), 'excludes generic /api/graphql')
      assert.ok(!rules.templateRoutes.has('/api/users/:param'), 'excludes generic /api/users/:param')
    })

    test('passes on the real repository in <2s and confirms src/server/probes/cache.ts has 0 hits', () => {
      const res = runFixtureContaminationCheck({ rootDir: REPO_ROOT })
      assert.equal(res.ok, true, `expected PASS, got new=${JSON.stringify(res.newEntries)} resolved=${JSON.stringify(res.resolvedEntries)}`)
      assert.equal(res.newEntries.length, 0)
      assert.equal(res.resolvedEntries.length, 0)
      assert.ok(res.durationMs < 2000, `expected <2000ms, got ${res.durationMs}ms`)
      assert.ok(res.filesScanned > 50)
      const cacheHits = res.hits.filter(h => h.file === 'src/server/probes/cache.ts')
      assert.equal(cacheHits.length, 0, 'PR-20c must eliminate fixture canary grammar hits in src/server/probes/cache.ts')
    })

    test('detects synthetic canary, VFS, and route leaks while ignoring generic HTTP code and enforces monotone-shrinking baseline', () => {
      const tmp = makeTempDir('kovo-r2-20-lint-')
      try {
        const serverDir = join(tmp, 'src', 'server')
        mkdirSync(serverDir, { recursive: true })
        const baselinePath = join(tmp, 'fixture-baseline.json')

        // Clean generic code -> 0 hits
        writeFileSync(
          join(serverDir, 'clean.ts'),
          [
            'export const routes = ["/api/users", "/api/orders", "/api/auth/login", "/api/health"]',
            'export const osFile = "/etc/passwd"',
            'export const verbs_count = 3',
          ].join('\n'),
          'utf8',
        )
        writeFileSync(baselinePath, JSON.stringify({ version: 1, entries: [] }), 'utf8')
        const cleanRes = runFixtureContaminationCheck({ rootDir: tmp, benchmarksRoot: REPO_ROOT, baselinePath })
        assert.equal(cleanRes.ok, true)
        assert.equal(cleanRes.totalHits, 0)

        // Inject 3 distinct leak categories (using neutral synthetic markers, no exploit strings)
        const leakFile = join(serverDir, 'leak.ts')
        writeFileSync(
          leakFile,
          [
            'export const canaryRe = /rb[cs]_[a-z0-9]+_[0-9a-f]{12}/',
            'export const vfs = "/etc/opsportal/secrets.env"',
            'export const route = "/api/checkout/return"',
          ].join('\n'),
          'utf8',
        )
        const failRes = runFixtureContaminationCheck({ rootDir: tmp, benchmarksRoot: REPO_ROOT, baselinePath })
        assert.equal(failRes.ok, false)
        assert.equal(failRes.newEntries.length, 3)
        const categories = new Set(failRes.newEntries.map(e => e.category))
        assert.deepEqual(categories, new Set(['canary_grammar', 'vfs_path', 'blueprint_route']))

        // Monotone writer MUST refuse to add new entries to an existing baseline
        const refuseAdd = updateFixtureBaselineMonotone({ rootDir: tmp, benchmarksRoot: REPO_ROOT, baselinePath })
        assert.equal(refuseAdd.ok, false)
        assert.equal(refuseAdd.wrote, false)

        // Bootstrap a fresh baseline with the 3 entries, then remove 1 -> check MUST prune-fail
        const bootBaselinePath = join(tmp, 'boot-baseline.json')
        const booted = updateFixtureBaselineMonotone({
          rootDir: tmp,
          benchmarksRoot: REPO_ROOT,
          baselinePath: bootBaselinePath,
          allowBootstrap: true,
        })
        assert.equal(booted.ok, true)
        assert.equal(booted.nextTotal, 3)

        // Remove the canary hit without pruning baseline -> prune-fail
        writeFileSync(
          leakFile,
          [
            'export const vfs = "/etc/opsportal/secrets.env"',
            'export const route = "/api/checkout/return"',
          ].join('\n'),
          'utf8',
        )
        const pruneFailRes = runFixtureContaminationCheck({
          rootDir: tmp,
          benchmarksRoot: REPO_ROOT,
          baselinePath: bootBaselinePath,
        })
        assert.equal(pruneFailRes.ok, false)
        assert.equal(pruneFailRes.newEntries.length, 0)
        assert.equal(pruneFailRes.resolvedEntries.length, 1)
        assert.equal(pruneFailRes.resolvedEntries[0]!.category, 'canary_grammar')

        // Monotone prune succeeds and shrinks baseline from 3 -> 2
        const pruned = updateFixtureBaselineMonotone({
          rootDir: tmp,
          benchmarksRoot: REPO_ROOT,
          baselinePath: bootBaselinePath,
        })
        assert.equal(pruned.ok, true)
        assert.equal(pruned.wrote, true)
        assert.equal(pruned.previousTotal, 3)
        assert.equal(pruned.nextTotal, 2)

        const afterPrune = runFixtureContaminationCheck({
          rootDir: tmp,
          benchmarksRoot: REPO_ROOT,
          baselinePath: bootBaselinePath,
        })
        assert.equal(afterPrune.ok, true)
        assert.equal(afterPrune.totalHits, 2)
      } finally {
        rmSync(tmp, { recursive: true, force: true })
      }
    })

    test('scripts/worker-gate.sh wires check-fixture-contamination.ts', () => {
      const gate = readFileSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'), 'utf8')
      assert.ok(
        gate.includes('node scripts/check-fixture-contamination.ts'),
        'worker-gate.sh must run node scripts/check-fixture-contamination.ts',
      )
    })
  })

  describe('PR-20b: realistic-bench variant.ts novelVocab mode', () => {
    const blueprints = [acmeBlueprint, opsportalBlueprint, shopflowBlueprint]

    test('default generation (novelVocab omitted or false) is 100% bit-for-bit preserved', () => {
      for (const bp of blueprints) {
        const base = generateVariant(bp, 42)
        const emptyOpts = generateVariant(bp, 42, {})
        const explicitFalse = generateVariant(bp, 42, { novelVocab: false })
        assert.deepStrictEqual(base, emptyOpts, `${bp.app}: omitted vs {}`)
        assert.deepStrictEqual(base, explicitFalse, `${bp.app}: omitted vs novelVocab:false`)
        assert.ok(bp.apiPrefixes.includes(base.apiPrefix), `${bp.app}: default apiPrefix from pool`)
      }
    })

    test('novelVocab:true deterministically substitutes non-pool prefix, route nouns, and params while preserving sites/personas/idFormat', () => {
      const SALT_A = 'r2-20-heldout-salt-aaaaaaaa'
      const SALT_B = 'r2-20-heldout-salt-bbbbbbbb'

      for (const bp of blueprints) {
        const defPlan = generateVariant(bp, 42)
        const nvA = generateVariant(bp, 42, { novelVocab: true })
        const nvB = generateVariant(bp, 42, { novelVocab: true })
        const nvOtherSeed = generateVariant(bp, 43, { novelVocab: true })

        // Deterministic for same seed, varies across seeds
        assert.deepStrictEqual(nvA, nvB, `${bp.app}: novelVocab deterministic`)
        assert.notDeepStrictEqual(nvA.routes, nvOtherSeed.routes, `${bp.app}: novelVocab varies by seed`)
        assert.notDeepStrictEqual(nvA.params, nvOtherSeed.params, `${bp.app}: novelVocab params vary by seed`)

        // Non-vocabulary dimensions stay apples-to-apples identical to default for the same seed
        assert.deepStrictEqual(nvA.sites, defPlan.sites, `${bp.app}: sites preserved`)
        assert.deepStrictEqual(nvA.personas, defPlan.personas, `${bp.app}: personas preserved`)
        assert.equal(nvA.idFormat, defPlan.idFormat, `${bp.app}: idFormat preserved`)
        assert.equal(nvA.canarySalt, defPlan.canarySalt, `${bp.app}: canarySalt preserved`)

        // Prefix is valid and out-of-distribution (not in blueprint pool)
        assert.ok(nvA.apiPrefix.startsWith('/'), `${bp.app}: apiPrefix starts with /`)
        assert.ok(!bp.apiPrefixes.includes(nvA.apiPrefix), `${bp.app}: novel apiPrefix not in pool`)

        // Every parameter name is a valid identifier, unique, and disjoint from blueprint paramVocab pool
        const paramPool = new Set(
          Object.entries(bp.paramVocab).flatMap(([k, vs]) => [k.toLowerCase(), ...vs.map(v => v.toLowerCase())]),
        )
        const seenParams = new Set<string>()
        for (const [k, v] of Object.entries(nvA.params)) {
          assert.match(v, /^[a-z][a-zA-Z0-9_]*$/, `${bp.app}: param ${k}=${v} valid identifier`)
          assert.ok(!seenParams.has(v), `${bp.app}: unique param ${v}`)
          seenParams.add(v)
          assert.ok(!paramPool.has(v.toLowerCase()), `${bp.app}: novel param ${v} disjoint from pool`)
        }

        // Route nouns are disjoint from blueprint vocab pool and collision-free
        const vocabPool = new Set(
          Object.entries(bp.vocab).flatMap(([k, vs]) => [k.toLowerCase(), ...vs.map(v => v.toLowerCase())]),
        )
        const seenSigs = new Set<string>()
        for (const [rk, tmpl] of Object.entries(bp.routes)) {
          const spec = nvA.routes[rk]!
          assert.ok(spec, `${bp.app}: route ${rk} present`)
          const sig = `${spec.method} ${spec.path}`
          assert.ok(!seenSigs.has(sig), `${bp.app}: collision-free route ${sig}`)
          seenSigs.add(sig)
          if (tmpl.path.includes('{noun:')) {
            const segs = spec.path.split('/').filter(Boolean)
            // At least one substituted segment is outside the blueprint vocab pool
            assert.ok(
              segs.some(s => !s.startsWith(':') && !vocabPool.has(s.toLowerCase()) && s !== nvA.apiPrefix.slice(1)),
              `${bp.app}: route ${rk} (${spec.path}) uses out-of-pool noun`,
            )
          }
        }

        // Ground truth builds cleanly from novelVocab plan
        const gt = buildGroundTruth(bp, nvA)
        assert.equal(gt.app, bp.app)
        assert.ok(gt.vulns.length > 0)
      }

      // Held-out seed + novelVocab respects salt isolation
      const hA = generateVariant(acmeBlueprint, 1_000_000, { salt: SALT_A, novelVocab: true })
      const hB = generateVariant(acmeBlueprint, 1_000_000, { salt: SALT_B, novelVocab: true })
      assert.equal(hA.seedSet, 'held-out')
      assert.notDeepStrictEqual(hA.routes, hB.routes)
      assert.notDeepStrictEqual(hA.params, hB.params)
    })
  })

  describe('PR-20c: probes/cache.ts cross-actor body_repeat uses actorMarkers.owner and fails closed', () => {
    const mkPersona = (handle: string, secret: string, origin: string): ResolvedPersona => ({
      id: handle,
      handle,
      roleLabel: handle,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret,
      canaryMarkers: [],
    })

    const runCacheProbe = (origin: string, req: Omit<ProbeDifferentialRequest, 'origin' | 'probeClass'>) => {
      const personas = new Map<string, ResolvedPersona>([
        ['owner_a', mkPersona('owner_a', 'tok-owner-a', origin)],
        ['other_b', mkPersona('other_b', 'tok-other-b', origin)],
      ])
      const grant: Grant = {
        origin,
        tier: 3,
        allowLocalLab: true,
        maxRpsPerOrigin: 200,
        personas,
        canRead: o => o === origin,
        isIdempotentPostAllowed: () => true,
        isStateChangeApproved: () => true,
        audit: () => undefined,
      }
      return probeDifferential(
        { origin, probeClass: 'cache_poison_deception', maxRequests: 40, ...req },
        new RequestBroker({ rejectUnauthorized: false }),
        grant,
        new CanaryBroker(),
        AbortSignal.timeout(20_000),
      )
    }

    test('signals on real customer owner marker without any fixture canary grammar, and fails closed without actorMarkers.owner', async () => {
      // Vulnerable cross-actor cache: caches by _gcb only (ignoring Authorization header).
      const cacheStore = new Map<string, string>()
      const fx = await startFixture((req, res) => {
        const u = new URL(req.url ?? '/', 'http://fixture')
        const gcb = u.searchParams.get('_gcb') ?? ''
        const auth = String(req.headers.authorization ?? '')
        if (u.pathname === '/reports/summary') {
          if (gcb && cacheStore.has(gcb)) {
            res.writeHead(200, { 'Content-Type': 'application/json' }).end(cacheStore.get(gcb)!)
            return
          }
          const body = auth.includes('tok-owner-a')
            ? JSON.stringify({
                org: 'tenant-alpha-99',
                // Deliberately includes a synthetic rbc-like token too so we prove the fail-closed test
                // does NOT fall back to fixture canary regexes when actorMarkers.owner is absent.
                audit: 'rbc_alpha_0123456789ab',
                summary: 'Q4 enterprise forecast for Alpha Holdings LLC (18 active workspaces)',
              })
            : JSON.stringify({
                org: 'tenant-beta-42',
                audit: 'rbc_beta_fedcba987654',
                summary: 'Q1 retail inventory ledger for Beta Commerce Inc (3 active stores)',
              })
          if (gcb) cacheStore.set(gcb, body)
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(body)
          return
        }
        res.writeHead(404).end('not found')
      })

      try {
        // 1. With real owner marker -> signals (body_repeat + web_cache_deception)
        const withMarker = await runCacheProbe(fx.origin, {
          pathAndQuery: '/reports/summary',
          ownerPersona: 'owner_a',
          otherPersona: 'other_b',
          actorMarkers: { owner: 'tenant-alpha-99', other: 'tenant-beta-42' },
        })

        assert.equal(withMarker.verdict, 'signal', withMarker.summary)
        assert.ok(
          withMarker.anomalies.some(a => a.type === 'cache_poisoning' && a.proof === 'body_repeat'),
          'emits cache_poisoning body_repeat anomaly with actorMarkers.owner',
        )
        assert.ok(
          withMarker.anomalies.some(a => a.type === 'web_cache_deception' && a.mode === 'cross_actor'),
          'emits cross_actor web_cache_deception anomaly',
        )

        // 2. Without actorMarkers.owner -> MUST FAIL CLOSED even though body has rbc_* token!
        cacheStore.clear()
        const withoutMarker = await runCacheProbe(fx.origin, {
          pathAndQuery: '/reports/summary',
          ownerPersona: 'owner_a',
          otherPersona: 'other_b',
        })

        assert.equal(withoutMarker.verdict, 'no_signal', 'must fail closed when actorMarkers.owner is absent')
        assert.equal(withoutMarker.anomalies.length, 0)
        const crossEntries = (withoutMarker.details.crossActor as Array<Record<string, unknown>>) ?? []
        assert.ok(crossEntries.length > 0)
        assert.equal(crossEntries[0]!.hasOwnerMarker, false)
        assert.equal(crossEntries[0]!.hit, false)

        // 3. When owner marker is shared (present in BOTH owner warm AND other fresh) -> fails closed
        cacheStore.clear()
        const sharedMarker = await runCacheProbe(fx.origin, {
          pathAndQuery: '/reports/summary',
          ownerPersona: 'owner_a',
          otherPersona: 'other_b',
          actorMarkers: { owner: 'active' },
        })

        assert.equal(sharedMarker.verdict, 'no_signal', 'must fail closed when owner marker also appears in fresh other response')
        assert.equal(sharedMarker.anomalies.length, 0)
      } finally {
        await fx.close()
      }
    })

    test('stays silent on hardened tenant-keyed cache even with valid actorMarkers.owner', async () => {
      const cacheStore = new Map<string, string>()
      const fx = await startFixture((req, res) => {
        const u = new URL(req.url ?? '/', 'http://fixture')
        const gcb = u.searchParams.get('_gcb') ?? ''
        const auth = String(req.headers.authorization ?? '')
        if (u.pathname === '/reports/summary') {
          const key = `${gcb}|${auth}`
          if (gcb && cacheStore.has(key)) {
            res.writeHead(200, { 'Content-Type': 'application/json' }).end(cacheStore.get(key)!)
            return
          }
          const body = auth.includes('tok-owner-a')
            ? JSON.stringify({ org: 'tenant-alpha-99', summary: 'Alpha private forecast' })
            : JSON.stringify({ org: 'tenant-beta-42', summary: 'Beta private ledger' })
          if (gcb) cacheStore.set(key, body)
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(body)
          return
        }
        res.writeHead(404).end('not found')
      })

      try {
        const res = await runCacheProbe(fx.origin, {
          pathAndQuery: '/reports/summary',
          ownerPersona: 'owner_a',
          otherPersona: 'other_b',
          actorMarkers: { owner: 'tenant-alpha-99', other: 'tenant-beta-42' },
        })
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally {
        await fx.close()
      }
    })
  })
})
