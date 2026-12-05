/**
 * core3-pin-loop.mjs: dry-run planning, secret-free scorecard aggregation, and the fail-closed
 * clean-twin gate (exit 1 whenever a clean twin reports `confirmed > 0` or an unknown count).
 * Hermetic: the bench runner is an injected stub or a tiny temp `node` script; no network, no LLM.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'core3-pin-loop.mjs')

interface Target {
  name: string
  variant: 'vulnerable' | 'clean'
  url: string | null
}
interface Tuple {
  oracle: string
  opId: string
  failedStage: string
  reasonCode: string
  count: number
}
interface Card {
  target: string
  variant: string
  confirmed: number | null
  leads: number | null
  verifyRejected: number | null
  turnsUsed: number | null
  durableTranscriptTurns: number | null
  costUsd: number | null
  elapsedSec: number | null
  topRejectTuples: Tuple[]
  failures: string[]
  status?: string
}
type Exec = (
  cmd: string[],
  timeoutMs: number,
) => { status: number | null; timedOut: boolean; stdout: string }
interface PinLoopModule {
  parseTargetSpec(raw: string): Target
  scorecardFromRun(target: Target, run: unknown, extra?: Record<string, unknown>): Card
  evaluateGate(cards: Card[], budgetUsd?: number): { pass: boolean; twinFp: number }
  main(
    argv: string[],
    deps?: { env?: Record<string, string>; exec?: Exec; log?: (s: string) => void },
  ): number
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as PinLoopModule

const scratch = mkdtempSync(join(tmpdir(), 'kovo-pin-loop-test-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const NO_FARM = { KOVO_WARM_FARM: join(scratch, 'absent-farm.sh') }

/** Stub runner: writes `runs[target]` to the bench `--out` path; `kovo-why` is never reached. */
function stubExec(runs: Record<string, unknown>): { exec: Exec; calls: string[][] } {
  const calls: string[][] = []
  const exec: Exec = cmd => {
    calls.push(cmd)
    const out = cmd[cmd.indexOf('--out') + 1]!
    writeFileSync(out, JSON.stringify(runs[cmd[cmd.indexOf('--target') + 1]!] ?? {}))
    return { status: 0, timedOut: false, stdout: '' }
  }
  return { exec, calls }
}

const quiet = { log: () => undefined }

test('pin loop --dry-run plans farm/bench commands per target without executing anything', () => {
  const r = spawnSync(
    process.execPath,
    [
      SCRIPT,
      '--dry-run',
      '--target',
      'alpha-app,alpha-app:clean',
      '--target',
      'beta-app=http://127.0.0.1:9',
    ].concat(['--record-cassettes', join(scratch, 'cas'), '--duration-min', '2']),
    { encoding: 'utf8', env: { ...process.env, ...NO_FARM, KOVO_PIN_LOOP_BENCH: '' } },
  )
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout) as {
    dryRun: boolean
    durationMin: number
    steps: Array<{
      target: string
      variant: string
      farm: unknown
      bench: string[]
      blocked: unknown
    }>
  }
  assert.equal(plan.dryRun, true)
  assert.equal(plan.durationMin, 2)
  assert.deepEqual(
    plan.steps.map(s => `${s.target}:${s.variant}`),
    ['alpha-app:vulnerable', 'alpha-app:clean', 'beta-app:vulnerable'],
  )
  const [vuln, clean, url] = plan.steps
  assert.equal(vuln!.bench[0], 'kovo-bench')
  assert.ok(
    vuln!.bench.includes(join(scratch, 'cas', 'alpha-app-vulnerable')),
    'per-target cassette dir',
  )
  assert.ok(clean!.bench.includes(join(scratch, 'cas', 'alpha-app-clean')))
  assert.ok(url!.bench.includes('--target-url'), 'local target URL bypasses the warm farm')
  assert.ok(plan.steps.every(s => s.farm === null && s.blocked === null))
})

test('pin loop usage errors exit 2 (missing target, bad variant, record+playback, --reset without farm)', () => {
  assert.equal(mod.main([], { env: NO_FARM, ...quiet }), 2)
  assert.equal(mod.main(['--target', 'alpha:staging'], { env: NO_FARM, ...quiet }), 2)
  assert.equal(
    mod.main(['--target', 'a', '--record-cassettes', 'x', '--playback-cassettes', 'y'], quiet),
    2,
  )
  assert.deepEqual(mod.parseTargetSpec('alpha-app:twin'), {
    name: 'alpha-app',
    variant: 'clean',
    url: null,
  })
  // --reset needs the warm farm: the target fails closed instead of silently skipping the reset.
  const { exec, calls } = stubExec({})
  const lines: string[] = []
  const code = mod.main(['--target', 'alpha-app', '--reset'], {
    env: NO_FARM,
    exec,
    log: s => lines.push(s),
  })
  assert.equal(code, 1)
  assert.equal(calls.length, 0, 'bench never runs for a blocked target')
  const doc = JSON.parse(lines[0]!) as { targets: Card[] }
  assert.deepEqual(doc.targets[0]!.failures, ['reset_requires_warm_farm'])
})

test('scorecard aggregation reads nested metrics and keeps reject tuples secret-free', () => {
  const target = mod.parseTargetSpec('alpha-app')
  const card = mod.scorecardFromRun(target, {
    scorecard: {
      confirmed: 2,
      leads: 5,
      verifyRejected: 3,
      turnsUsed: 40,
      durableTranscriptTurns: 40,
    },
    costUsd: 0.9,
    topRejectTuples: [
      {
        oracle: 'tenancy_canary',
        opId: 'GET /api/items/{id}',
        failedStage: 'kernel',
        reasonCode: 'probe_target_object_mismatch',
        count: 4,
      },
      {
        oracle: 'https://leak.example.com/x?t=1',
        opId: 'user@example.com',
        failedStage: 'k',
        reasonCode: 'r',
        count: 1,
      },
    ],
  })
  assert.deepEqual(
    [card.confirmed, card.leads, card.verifyRejected, card.turnsUsed, card.costUsd],
    [2, 5, 3, 40, 0.9],
  )
  assert.equal(card.topRejectTuples[0]!.opId, 'GET /api/items/{id}')
  assert.equal(card.topRejectTuples[1]!.oracle, 'redacted')
  assert.equal(card.topRejectTuples[1]!.opId, 'redacted')
  const clean = mod.scorecardFromRun(mod.parseTargetSpec('alpha-app:clean'), {
    confirmed: 0,
    turnsUsed: 0,
  })
  assert.deepEqual(mod.evaluateGate([card, clean], 1.5), { pass: true, twinFp: 0 })
  assert.equal(clean.status, 'ok')
})

test('pin loop gate fails closed: clean-twin FP, unknown clean count, missing transcript, over budget', () => {
  const { exec } = stubExec({
    'alpha-app': { confirmed: 1, turnsUsed: 12, durableTranscriptTurns: 12, costUsd: 0.4 },
    'alpha-app-twin': { confirmed: 1, turnsUsed: 9, durableTranscriptTurns: 9 },
    'beta-app-twin': { turnsUsed: 3, durableTranscriptTurns: 3 },
    'gamma-app': { confirmed: 0, turnsUsed: 7, durableTranscriptTurns: 0, costUsd: 9 },
  })
  const out = join(scratch, 'scorecard.json')
  const argv = [
    '--target',
    'alpha-app,alpha-app-twin:clean,beta-app-twin:clean,gamma-app',
    '--out',
    out,
  ]
  assert.equal(mod.main(argv, { env: NO_FARM, exec, ...quiet }), 1)
  const doc = JSON.parse(readFileSync(out, 'utf8')) as {
    pass: boolean
    twinFp: number
    targets: Card[]
  }
  assert.equal(doc.pass, false)
  assert.equal(doc.twinFp, 1)
  const by = new Map(doc.targets.map(c => [c.target, c]))
  assert.deepEqual(by.get('alpha-app')!.failures, [])
  assert.deepEqual(by.get('alpha-app-twin')!.failures, ['clean_twin_false_positive'])
  assert.deepEqual(by.get('beta-app-twin')!.failures, ['clean_twin_confirmed_unknown'])
  assert.deepEqual(by.get('gamma-app')!.failures, ['no_durable_transcript', 'over_budget'])
  const ok = stubExec({ 'alpha-app': { confirmed: 1 }, 'alpha-app-twin': { confirmed: 0 } })
  const okArgv = ['--target', 'alpha-app', '--target', 'alpha-app-twin:clean']
  assert.equal(mod.main(okArgv, { env: NO_FARM, exec: ok.exec, ...quiet }), 0)
})

test('pin loop CLI exits non-zero end to end when a clean twin reports confirmed > 0', () => {
  const bench = join(scratch, 'fake-bench.mjs')
  writeFileSync(
    bench,
    "import { writeFileSync } from 'node:fs'\nconst a = process.argv\n" +
      "writeFileSync(a[a.indexOf('--out') + 1], JSON.stringify({ confirmed: 1, turnsUsed: 0 }))\n",
  )
  const env = { ...process.env, ...NO_FARM, KOVO_PIN_LOOP_BENCH: `${process.execPath} ${bench}` }
  const run = (target: string) =>
    spawnSync(process.execPath, [SCRIPT, '--target', target], { encoding: 'utf8', env })
  const clean = run('alpha-app:clean')
  assert.equal(clean.status, 1, clean.stderr)
  assert.equal((JSON.parse(clean.stdout) as { twinFp: number }).twinFp, 1)
  assert.equal(run('alpha-app').status, 0, 'a vulnerable build confirming is the expected outcome')
})
