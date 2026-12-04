/**
 * Test-Suite v2 Move 2a — UI tier split guard.
 *
 * Real Playwright/Chromium suites live in `tests/ui/*.test.ts` and run only via
 * `scripts/run-fast-tests.sh --ui-only` / `--include-ui` (CI: the `e2e-ui` job). The backend fast gate
 * (top-level `tests/*.test.ts` + `tests/{sim,kernel-prop,chaos}/*.test.ts`) launches zero Chromium.
 *
 *  1. Static: no backend fast suite loads Playwright or calls a Chromium launch API unless it is on
 *     the explicit allowlist below (with a reason) or categorized in run-fast-tests.sh (EXCLUDE_SPECS /
 *     UI_TIER_PINNED — top-level real-Chromium suites whose git mv is blocked on another lease).
 *  2. Static: every `tests/ui/*.test.ts` file really is a Playwright suite (no backend tests hiding
 *     in the UI tier to dodge the fast gate), and the allowlist has no stale entries.
 *  3. Behavioral: the runner selects backend-only by default, tests/ui-only with `--ui-only`, both
 *     with `--include-ui`, never runs more than KOVO_UI_TEST_JOBS UI suites at once, and hides the
 *     Playwright browsers from backend suites (a leaked Chromium launch fails, as in CI).
 *  4. Static: CI `fast-tests` installs no Playwright/Chromium and runs no `npm run build`; the
 *     `e2e-ui` job (4 shards) builds, installs Chromium, and together runs the whole tests/ui tier.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')
const VERIFY_YML = join(REPO_ROOT, '.github/workflows/verify.yml')

// Module specifiers as exact string literals (static/dynamic/require/loader arrays), bare
// `playwright` only in an actual import/require position, and real Chromium launch calls.
const PW_SPECIFIER_LITERAL_RE = /(?<![\w'"])(['"])(?:@playwright\/test|playwright-core)\1(?![\w'"])/
const PW_BARE_LOAD_RE = /\b(?:from\s+|import\s*\(\s*|require\s*\(\s*)(['"])playwright\1/
const CHROMIUM_LAUNCH_RE = /\bchromium\.launch(?:PersistentContext)?\s*\(/

/** Backend fast suites that mention Playwright but never start a real browser. */
const BACKEND_PLAYWRIGHT_ALLOWLIST: Readonly<Record<string, string>> = Object.freeze({
  'tests/r2-22-dedup-perms.test.ts':
    'static single-launcher guard + mocked dynamic loader specifiers; never launches a browser',
  'tests/r3-chromium-sandbox.test.ts':
    'launches playwright-core against a stub executablePath shell script to capture argv; no real Chromium',
})

function looksLikePlaywrightSuite(src: string): boolean {
  return PW_SPECIFIER_LITERAL_RE.test(src) || PW_BARE_LOAD_RE.test(src) || CHROMIUM_LAUNCH_RE.test(src)
}

function listTests(dirRel: string): string[] {
  const abs = join(REPO_ROOT, dirRel)
  if (!existsSync(abs)) return []
  return readdirSync(abs, { withFileTypes: true })
    .filter(e => e.isFile() && e.name.endsWith('.test.ts'))
    .map(e => `${dirRel}/${e.name}`)
    .sort()
}

/** Files categorized in run-fast-tests.sh (EXCLUDE_SPECS + UI_TIER_PINNED `tier|file|reason` rows). */
function categorizedRunnerFiles(): Set<string> {
  const src = readFileSync(RUN_FAST_TESTS_SH, 'utf8')
  const out = new Set<string>()
  for (const m of src.matchAll(/^\s*"[a-z0-9-]+\|(tests\/[^|"]+\.test\.ts)\|/gm)) out.add(m[1]!)
  return out
}

test('t2-ui-tier: no backend fast suite loads Playwright or launches Chromium outside the allowlist', () => {
  const excluded = categorizedRunnerFiles()
  const backend = ['tests', 'tests/sim', 'tests/kernel-prop', 'tests/chaos']
    .flatMap(listTests)
    .filter(f => !excluded.has(f))
  assert.ok(backend.length > 100, `expected >100 backend fast suites, got ${backend.length}`)

  const flagged = backend.filter(f => looksLikePlaywrightSuite(readFileSync(join(REPO_ROOT, f), 'utf8')))
  const leaked = flagged.filter(f => !(f in BACKEND_PLAYWRIGHT_ALLOWLIST))
  assert.deepEqual(
    leaked,
    [],
    `Playwright/Chromium suites leaked into the backend fast gate — git mv them into tests/ui/: ${leaked.join(', ')}`,
  )

  for (const file of Object.keys(BACKEND_PLAYWRIGHT_ALLOWLIST)) {
    assert.ok(existsSync(join(REPO_ROOT, file)), `stale allowlist entry (file missing): ${file}`)
    assert.ok(flagged.includes(file), `stale allowlist entry (no longer mentions Playwright): ${file}`)
  }
})

test('t2-ui-tier: UI_TIER_PINNED and ui-broken entries are live suites', () => {
  const src = readFileSync(RUN_FAST_TESTS_SH, 'utf8')
  const pinned = [...src.matchAll(/^\s*"ui-pinned\|(tests\/[^|"]+\.test\.ts)\|/gm)].map(m => m[1]!)
  for (const file of pinned) {
    assert.match(file, /^tests\/[^/]+\.test\.ts$/, `UI_TIER_PINNED is for top-level suites only: ${file}`)
    assert.ok(existsSync(join(REPO_ROOT, file)), `stale UI_TIER_PINNED entry (moved into tests/ui/? drop it): ${file}`)
  }  const broken = [...src.matchAll(/^\s*"ui-broken\|(tests\/[^|"]+\.test\.ts)\|/gm)].map(m => m[1]!)
  for (const file of broken) {
    assert.match(file, /^tests\/ui\/[^/]+\.test\.ts$/, `ui-broken is for tests/ui suites only: ${file}`)
    assert.ok(existsSync(join(REPO_ROOT, file)), `stale ui-broken EXCLUDE_SPECS entry: ${file}`)
  }
})

test('t2-ui-tier: every tests/ui suite is a real Playwright suite', () => {
  const ui = listTests('tests/ui')
  // 18 after Test-Suite Tune-Up 2 retired the 6 never-run ui-bucket-b*/ui-wave2* suites (static .tsx imports).
  assert.ok(ui.length >= 18, `expected >=18 tests/ui Playwright suites, got ${ui.length}`)
  const notPlaywright = ui.filter(f => !looksLikePlaywrightSuite(readFileSync(join(REPO_ROOT, f), 'utf8')))
  assert.deepEqual(notPlaywright, [], `non-Playwright suites in tests/ui (move them back to tests/): ${notPlaywright.join(', ')}`)
})

test('t2-ui-tier: runner selects backend by default, tests/ui with --ui-only, both with --include-ui, capped UI concurrency', t => {
  const dir = mkdtempSync(join(tmpdir(), 't2-ui-tier-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const testsDir = join(dir, 'tests')
  const marks = join(dir, 'marks')
  mkdirSync(join(testsDir, 'ui'), { recursive: true })
  mkdirSync(marks, { recursive: true })
  const suite = (name: string, sleepMs: number) =>
    [
      "import { writeFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      `test('${name}', async () => {`,
      '  const start = Date.now()',
      `  await new Promise(r => setTimeout(r, ${sleepMs}))`,
      `  writeFileSync(${JSON.stringify(join(marks, `${name}.json`))}, JSON.stringify({ start, end: Date.now(), pw: process.env.PLAYWRIGHT_BROWSERS_PATH ?? null }))`,
      '})',
    ].join('\n') + '\n'
  writeFileSync(join(testsDir, 'backend-a.test.ts'), suite('backend-a', 0))
  for (const n of ['ui-x', 'ui-y', 'ui-z']) writeFileSync(join(testsDir, 'ui', `${n}.test.ts`), suite(n, 250))

  const run = (args: string[], env: Record<string, string> = {}) => {
    const res = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--json', '--jobs', '4', '--tests-dir', testsDir, ...args],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 60_000, env: { ...process.env, KOVO_FAST_TEST_TIMINGS: '0', ...env } },
    )
    let parsed: { ok?: boolean; fast?: number; ui?: number; uiMode?: string; files?: Array<{ file: string; mode: string }> } = {}
    try {
      parsed = JSON.parse(res.stdout)
    } catch {
      assert.fail(`runner emitted no JSON (exit ${res.status}): ${res.stdout}\n${res.stderr}`)
    }
    assert.equal(res.status, 0, `runner failed: ${res.stdout}\n${res.stderr}`)
    assert.equal(parsed.ok, true)
    return parsed
  }
  const ranFiles = (p: { files?: Array<{ file: string }> }) => (p.files ?? []).map(f => f.file).sort()

  const byDefault = run([])
  assert.equal(byDefault.uiMode, 'exclude')
  assert.deepEqual(ranFiles(byDefault), ['tests/backend-a.test.ts'])
  const backendMark = JSON.parse(readFileSync(join(marks, 'backend-a.json'), 'utf8')) as { pw: string | null }
  assert.match(String(backendMark.pw), /^\/nonexistent\//, 'backend suites must not see the Playwright browsers dir')

  const uiOnly = run(['--ui-only'])
  assert.equal(uiOnly.uiMode, 'only')
  assert.deepEqual(ranFiles(uiOnly), ['tests/ui/ui-x.test.ts', 'tests/ui/ui-y.test.ts', 'tests/ui/ui-z.test.ts'])

  for (const n of ['ui-x', 'ui-y', 'ui-z']) rmSync(join(marks, `${n}.json`), { force: true })
  const both = run(['--include-ui'], { KOVO_UI_TEST_JOBS: '1' })
  assert.equal(both.uiMode, 'include')
  assert.equal(both.ui, 3)
  assert.deepEqual(ranFiles(both), [
    'tests/backend-a.test.ts',
    'tests/ui/ui-x.test.ts',
    'tests/ui/ui-y.test.ts',
    'tests/ui/ui-z.test.ts',
  ])
  for (const f of both.files ?? []) {
    if (f.file.startsWith('tests/ui/')) assert.equal(f.mode, 'isolated', `${f.file} must never share a batch process`)
  }
  // KOVO_UI_TEST_JOBS=1 with --jobs 4: the three UI suites must run strictly one after another.
  const spans = ['ui-x', 'ui-y', 'ui-z']
    .map(n => JSON.parse(readFileSync(join(marks, `${n}.json`), 'utf8')) as { start: number; end: number; pw: string | null })
    .sort((a, b) => a.start - b.start)
  for (const span of spans) assert.doesNotMatch(String(span.pw), /^\/nonexistent\//, 'UI suites keep the real Playwright browsers')
  for (let i = 1; i < spans.length; i += 1) {
    assert.ok(spans[i]!.start >= spans[i - 1]!.end, `UI suites overlapped despite KOVO_UI_TEST_JOBS=1: ${JSON.stringify(spans)}`)
  }
})

test('t2-ui-tier: CI fast-tests is Chromium/build-free and e2e-ui runs the whole tests/ui tier', () => {
  const raw = readFileSync(VERIFY_YML, 'utf8')
  const py = spawnSync('python3', ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'], {
    input: raw,
    encoding: 'utf8',
  })
  assert.equal(py.status, 0, `verify.yml is not valid YAML: ${py.stderr}`)
  const doc = JSON.parse(py.stdout) as {
    jobs: Record<string, { strategy?: { matrix?: { shard?: number[] } }; steps?: Array<{ run?: string; uses?: string; name?: string }> }>
  }
  const stepText = (job: string) =>
    (doc.jobs[job]?.steps ?? []).map(s => [s.name, s.uses, s.run].filter(Boolean).join('\n')).join('\n')

  const fast = stepText('fast-tests')
  assert.doesNotMatch(fast, /playwright/i, 'fast-tests must not install or cache Playwright/Chromium')
  assert.doesNotMatch(fast, /npm run build/, 'fast-tests must not run npm run build')
  assert.deepEqual(doc.jobs['fast-tests']?.strategy?.matrix?.shard, [1, 2, 3, 4])
  assert.match(fast, /run-fast-tests\.sh --suites-only --quarantine tests\/QUARANTINE\.json --jobs 2 --shard \$\{\{ matrix\.shard \}\}\/4/)

  const ui = stepText('e2e-ui')
  assert.match(ui, /npm run build/)
  assert.match(ui, /npx playwright install chromium/)
  assert.match(ui, /run-fast-tests\.sh --suites-only --ui-only --quarantine tests\/QUARANTINE\.json/)
})
