/**
 * Ground truth & real-CVE scoreboard in `scripts/parallel-pulse.sh`.
 *
 * The ledger lives outside git (`${KOVO_GROUND_TRUTH_LEDGER:-$HOME/.config/kovo/ground-truth-ledger.json}`).
 * Missing ledger: silent skip, exit 0. Malformed ledger: one warning line, exit 0. Populated ledger: one
 * `<app> (<ref>[, <cve>]): kovo=<confirmed>/<total> fp=<fp> [<kind>]` row per app plus a summary total.
 *
 * Hermetic: temp git repo as cwd, temp HOME/state dir, CI check and host process scan disabled.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PARALLEL_PULSE_SH = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setup(t: TestContext): { repo: string; home: string } {
  const repo = makeTempDir(t, 'pulse-gt-repo-')
  const home = makeTempDir(t, 'pulse-gt-home-')
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { stdio: 'ignore' })
  git('init', '-b', 'main')
  git('config', 'user.email', 'qa@example.test')
  git('config', 'user.name', 'QA Bot')
  writeFileSync(join(repo, 'README.md'), 'ok\n')
  git('add', '.')
  git('commit', '-m', 'initial')
  return { repo, home }
}

function runPulse(repo: string, home: string, ledger?: string): { stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    KOVO_STATE_DIR: home,
    KOVO_GATE_STATE_DIR: home,
    KOVO_PULSE_SKIP_CI_CHECK: '1',
    KOVO_PULSE_SKIP_PROC_SCAN: '1',
    KOVO_PULSE_NOW_EPOCH: '1800000000',
  }
  delete env.KOVO_GROUND_TRUTH_LEDGER
  if (ledger !== undefined) env.KOVO_GROUND_TRUTH_LEDGER = ledger
  const res = spawnSync('bash', [PARALLEL_PULSE_SH], { cwd: repo, env, encoding: 'utf8' })
  assert.equal(res.status, 0, `parallel-pulse.sh must never block: ${res.stderr}`)
  return { stdout: res.stdout, stderr: res.stderr }
}

test('missing ground-truth ledger skips cleanly with no output or warning', t => {
  const { repo, home } = setup(t)
  for (const ledger of [undefined, join(home, 'absent.json')]) {
    const { stdout, stderr } = runPulse(repo, home, ledger)
    assert.doesNotMatch(stdout, /ground_truth|real-vuln confirmed/)
    assert.doesNotMatch(stderr, /ground_truth|ledger/i)
  }
})

test('malformed ground-truth ledger prints one warning and exits 0', t => {
  const { repo, home } = setup(t)
  const ledger = join(home, 'bad.json')
  writeFileSync(ledger, '{ not json')
  const { stdout } = runPulse(repo, home, ledger)
  const warn = stdout.split('\n').filter(l => l.includes('ground_truth'))
  assert.equal(warn.length, 1)
  assert.match(warn[0], /^WARN ground_truth: ledger is not valid JSON/)
  assert.doesNotMatch(stdout, /real-vuln confirmed/)
})

test('populated ground-truth ledger prints per-app rows and summary total', t => {
  const { repo, home } = setup(t)
  const ledger = join(home, 'ledger.json')
  writeFileSync(
    ledger,
    JSON.stringify({
      updatedAt: '2026-12-01',
      apps: [
        {
          app: 'formbricks',
          ref: 'v3.1.0',
          kovoConfirmed: 2,
          verifiedTotal: 5,
          kovoFp: 0,
          kind: 'oss',
        },
        {
          app: 'warmfarm-a',
          ref: 'v1.2',
          cve: 'CVE-2026-0001',
          kovoConfirmed: 1,
          verifiedTotal: 1,
          kovoFp: 1,
          kind: 'cve',
        },
        { app: 'twenty', ref: 'main@abc', kovoConfirmed: 0, verifiedTotal: 3, kovoFp: 0 },
      ],
    }),
  )
  const { stdout } = runPulse(repo, home, ledger)
  const lines = stdout.split('\n')
  const start = lines.indexOf('ground_truth (updated 2026-12-01):')
  assert.ok(start >= 0, `missing ground_truth header:\n${stdout}`)
  assert.deepEqual(lines.slice(start + 1, start + 5), [
    '  formbricks (v3.1.0): kovo=2/5 fp=0 [oss]',
    '  warmfarm-a (v1.2, CVE-2026-0001): kovo=1/1 fp=1 [cve]',
    '  twenty (main@abc): kovo=0/3 fp=0',
    'real-vuln confirmed: 3/9 (fp=1)',
  ])
})
