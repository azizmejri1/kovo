import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { checkBudgetSingleSource, main } from '../scripts/check-budget-single-source.ts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'check-budget-single-source.ts')

const CANONICAL = [
  `import { resolveSwarmTurnWindow, resolveV9GlobalTurnBudget } from '../run-safety-budgets.ts'`,
  `export function resolveSwarmGlobalTurnCeiling(input: any) {`,
  `  const window = resolveSwarmTurnWindow(input)`,
  `  return { window, maxTurns: resolveV9GlobalTurnBudget({ maxDurationMs: window.windowMs }).maxTurns }`,
  `}`,
  `export function coordinatorCeiling(deps: any) {`,
  `  const maxTotalTurns = deps.maxTotalTurns ?? resolveSwarmGlobalTurnCeiling({`,
  `    ...(deps.windowMs !== undefined ? { maxDurationMs: deps.windowMs } : {}),`,
  `    deadlineMs: deps.deadlineMs, nowMs: deps.startMs, budgetUsd: deps.usd,`,
  `  }).maxTurns`,
  `  return { maxTotalTurns }`,
  `}`,
].join('\n')

const CLEAN_DRIVER = [
  `import { resolveSwarmGlobalTurnCeiling } from './option7-coordinator.ts'`,
  `export function driverCeiling(deps: any) {`,
  `  const { maxTurns: maxGlobalTurns } = resolveSwarmGlobalTurnCeiling({`,
  `    maxDurationMs: deps.maxDurationMs, deadlineMs: deps.deadlineMs, nowMs: Date.now(), budgetUsd: deps.usd,`,
  `  })`,
  `  return { maxGlobalTurns, pool: { maxTotalTurns: Math.max(1, maxGlobalTurns) } }`,
  `}`,
].join('\n')

/** Split-brain twin: omits maxDurationMs, recomputes the ceiling locally, and calls a primitive directly. */
const DIVERGENT_DRIVER = [
  `import { resolveSwarmGlobalTurnCeiling } from './option7-coordinator.ts'`,
  `import { resolveV9GlobalTurnBudget } from '../run-safety-budgets.ts'`,
  `export function driverCeiling(deps: any) {`,
  `  const { maxTurns } = resolveSwarmGlobalTurnCeiling({ deadlineMs: deps.deadlineMs, nowMs: Date.now(), budgetUsd: deps.usd })`,
  `  const maxGlobalTurns = Math.floor((deps.deadlineMs - Date.now()) / 60_000)`,
  `  return Math.min(maxTurns, maxGlobalTurns, resolveV9GlobalTurnBudget({}).maxTurns)`,
  `}`,
].join('\n')

function withEngineTree(driver: string, fn: (root: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'kovo-budget-single-source-'))
  try {
    const engine = join(root, 'src', 'server', 'engine')
    mkdirSync(engine, { recursive: true })
    writeFileSync(join(engine, 'option7-coordinator.ts'), `${CANONICAL}\n`)
    writeFileSync(join(engine, 'live-turn-driver.ts'), `${driver}\n`)
    writeFileSync(
      join(engine, 'live-turn-driver.test.ts'),
      `const maxGlobalTurns = 3\nexport { maxGlobalTurns }\n`,
    )
    fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const runCli = (root?: string) =>
  spawnSync(process.execPath, [SCRIPT, ...(root ? ['--root', root] : [])], { encoding: 'utf8' })

describe('turn-budget single-source check', () => {
  test('the real src/server/engine tree passes with exit 0', () => {
    const res = runCli()
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /check-budget-single-source: PASS/)
  })

  test('a single-source engine tree (pass-through + clamp + conditional spread) passes', () => {
    withEngineTree(CLEAN_DRIVER, root => {
      assert.deepEqual(checkBudgetSingleSource(root).violations, [])
      assert.equal(main(['--root', root]), 0)
    })
  })

  test('a divergent turn ceiling fails closed with exact file:line diagnostics', () => {
    withEngineTree(DIVERGENT_DRIVER, root => {
      const res = runCli(root)
      assert.equal(res.status, 1)
      const lines = res.stderr
        .split('\n')
        .filter(l => l.startsWith('  '))
        .map(l => l.trim())
      const f = 'src/server/engine/live-turn-driver.ts'
      assert.deepEqual(lines, [
        `${f}:4:24 [divergent-option-bag] option bag lacks maxDurationMs passed by other call sites`,
        `${f}:4:24 [missing-required-key] resolveSwarmGlobalTurnCeiling() option bag omits maxDurationMs`,
        `${f}:5:9 [adhoc-turn-budget] \`maxGlobalTurns\` is recomputed locally; ` +
          'derive it from resolveSwarmGlobalTurnCeiling() or pass it through',
        `${f}:6:45 [primitive-call-outside-resolver] resolveV9GlobalTurnBudget() ` +
          'must only be called inside resolveSwarmGlobalTurnCeiling()',
      ])
    })
  })

  test('a missing canonical resolver fails closed', () => {
    withEngineTree(CLEAN_DRIVER, root => {
      writeFileSync(
        join(root, 'src', 'server', 'engine', 'option7-coordinator.ts'),
        'export const x = 1\n',
      )
      const rules = checkBudgetSingleSource(root).violations.map(v => v.rule)
      assert.ok(rules.includes('canonical-resolver-missing'), rules.join(','))
    })
  })
})

const HELPER = join(import.meta.dirname, '..', 'scripts', 'lib', 'merge-early-layer1.sh')

/** Mini repo: base commit + one candidate commit touching `changed`; a stub flip-gate script exits `stubRc`. */
function withPromotionRepo(changed: string, stubRc: number, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-early-layer1-'))
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
  try {
    git('init', '-q', '-b', 'main')
    mkdirSync(join(dir, 'scripts'), { recursive: true })
    writeFileSync(
      join(dir, 'scripts', 'verify-flip-gates.sh'),
      `echo "$@" > "$PWD/l1-args"\nexit ${stubRc}\n`,
    )
    git('add', '-A')
    git('commit', '-qm', 'base')
    mkdirSync(join(dir, changed, '..'), { recursive: true })
    writeFileSync(join(dir, changed), 'export const x = 1\n')
    git('add', '-A')
    git('commit', '-qm', 'candidate')
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function runHelper(
  dir: string,
  ref: string,
  integration: boolean,
): { status: number | null; out: string } {
  const script = [
    `source "${HELPER}"`,
    'say() { :; }',
    `WORKTREE_DIR="${dir}"; INTEGRATION_PROMOTION=${integration ? 1 : 0}; KOVO_MERGE_LOG_DIR="${dir}/logs"`,
    `base="$(git -C "${dir}" rev-parse HEAD~1)"; merged="$(git -C "${dir}" rev-parse HEAD)"`,
    `early_layer1_start "$base" "$merged" "${ref}"`,
    'started=0; [[ -n "$EARLY_L1_PID" ]] && started=1',
    'rc=0; early_layer1_collect || rc=$?',
    'echo "started=$started rc=$rc"',
  ].join('\n')
  const res = spawnSync('bash', ['-c', script], { encoding: 'utf8' })
  return { status: res.status, out: res.stdout.trim() }
}

describe('early parallel Layer-1 flip gate on integration promotion', () => {
  test('a cutover branch touching engine code runs Layer 1 and surfaces its failure', () => {
    withPromotionRepo('src/server/engine/turns.ts', 1, dir => {
      assert.deepEqual(runHelper(dir, 'agents/c29-cutover-turns', false), {
        status: 0,
        out: 'started=1 rc=1',
      })
    })
  })

  test('--integration with a budgets diff runs Layer 1 (no build/ -> flip gate builds itself)', () => {
    withPromotionRepo('src/server/core/budgets/run-safety-budgets-x.ts', 0, dir => {
      assert.deepEqual(runHelper(dir, 'agents/feature-x', true), {
        status: 0,
        out: 'started=1 rc=0',
      })
      const argv = readFileSync(join(dir, 'l1-args'), 'utf8')
      assert.match(argv, /^--layer1 --artifacts \S+ --out \S+flip-gates\.json$/m)
      mkdirSync(join(dir, 'build', 'server'), { recursive: true })
      writeFileSync(join(dir, 'build', 'server', 'server.js'), '')
      assert.deepEqual(runHelper(dir, 'agents/feature-x', true), {
        status: 0,
        out: 'started=1 rc=0',
      })
      assert.match(readFileSync(join(dir, 'l1-args'), 'utf8'), /--skip-build/)
    })
  })

  test('ordinary feature merges and non-engine cutovers stay on the fast path', () => {
    withPromotionRepo('src/server/engine/turns.ts', 1, dir => {
      assert.deepEqual(runHelper(dir, 'agents/feature-x', false), {
        status: 0,
        out: 'started=0 rc=0',
      })
    })
    withPromotionRepo('docs/notes.md', 1, dir => {
      assert.deepEqual(runHelper(dir, 'agents/c29-cutover-docs', true), {
        status: 0,
        out: 'started=0 rc=0',
      })
    })
  })
})
