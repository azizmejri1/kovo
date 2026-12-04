/**
 * Autonomous lease / non-parking invariant in `scripts/parallel-pulse.sh`
 * (room-manager SKILL §6 "Autonomous Lease & Non-Parking Invariant").
 *
 * An ACTIVE lease (`goalMet !== true`, `now < untilIso`, budget left, no external blocker) with zero
 * live workers / job markers / benchmark processes must print `ACTION LEASE_IDLE_VIOLATION`. Absent,
 * expired, goal-met, budget-exhausted, blocked, or malformed leases must never print it.
 *
 * Hermetic: temp git repo as cwd, temp `KOVO_STATE_DIR`, CI check and host process scan disabled,
 * pinned `KOVO_PULSE_NOW_EPOCH`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PARALLEL_PULSE_SH = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')
const NOW_EPOCH = 1_800_000_000
const NOW_MS = NOW_EPOCH * 1000
const VIOLATION = 'ACTION LEASE_IDLE_VIOLATION: active autonomous lease has 0 active workers'

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setup(t: TestContext): { repo: string; stateDir: string } {
  const repo = makeTempDir(t, 'pulse-lease-repo-')
  const stateDir = makeTempDir(t, 'pulse-lease-state-')
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { stdio: 'ignore' })
  git('init', '-b', 'main')
  git('config', 'user.email', 'qa@example.test')
  git('config', 'user.name', 'QA Bot')
  writeFileSync(join(repo, 'README.md'), 'ok\n')
  git('add', '.')
  git('commit', '-m', 'initial')
  return { repo, stateDir }
}

function writeLease(stateDir: string, patch: Record<string, unknown>): void {
  const lease = {
    goal: 'lift mechanism-kit conversion at 0 FP',
    untilIso: new Date(NOW_MS + 90 * 60_000).toISOString(),
    spendCapUsd: 40,
    goalMet: false,
    nextQueue: ['bottleneck-a', 'bottleneck-b', 'bottleneck-c'],
    ...patch,
  }
  writeFileSync(join(stateDir, 'autonomous-lease.json'), `${JSON.stringify(lease)}\n`)
}

function runPulse(repo: string, stateDir: string, args: string[] = []): string {
  const res = spawnSync('bash', [PARALLEL_PULSE_SH, ...args], {
    cwd: repo,
    env: {
      ...process.env,
      KOVO_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_PULSE_SKIP_CI_CHECK: '1',
      KOVO_PULSE_SKIP_PROC_SCAN: '1',
      KOVO_PULSE_NOW_EPOCH: String(NOW_EPOCH),
    },
    encoding: 'utf8',
  })
  assert.equal(res.status, 0, `parallel-pulse.sh must never block: ${res.stderr}`)
  return res.stdout
}

test('active lease + 0 active workers emits ACTION LEASE_IDLE_VIOLATION with the next queued item', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, {})
  const out = runPulse(repo, stateDir)
  assert.match(out, /autonomous_lease=ACTIVE \(until=\S+, remaining=90m, queued=3, live_workers=0\)/)
  assert.ok(out.includes(VIOLATION), out)
  assert.ok(out.includes('dispatch next bottleneck from nextQueue immediately'), out)
  assert.ok(out.includes('  next: bottleneck-a'), out)

  const json = JSON.parse(runPulse(repo, stateDir, ['--json']))
  assert.equal(json.autonomousLease.state, 'active')
  assert.equal(json.autonomousLease.idleViolation, true)
  assert.equal(json.autonomousLease.queued, 3)
})

test('active lease with an empty nextQueue still flags idleness and points at kovo-why', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, { nextQueue: [] })
  const out = runPulse(repo, stateDir)
  assert.ok(out.includes(VIOLATION), out)
  assert.ok(out.includes('nextQueue empty — dispatch the top kovo-why reject'), out)
})

test('active lease with a live running worker or a fresh job marker does NOT emit LEASE_IDLE_VIOLATION', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, {})
  const registry = {
    version: 1,
    workers: { 'feat-x': { stream: 'feat-x', pid: process.pid, status: 'running' }, old: { pid: process.pid, status: 'done' } },
  }
  writeFileSync(join(stateDir, 'worker-registry.json'), JSON.stringify(registry))
  let out = runPulse(repo, stateDir)
  assert.match(out, /autonomous_lease=ACTIVE .*live_workers=1\)/)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)

  // Only a done worker + a fresh remote/benchmark job marker.
  registry.workers['feat-x'].status = 'done'
  writeFileSync(join(stateDir, 'worker-registry.json'), JSON.stringify(registry))
  mkdirSync(join(stateDir, 'active-jobs'))
  writeFileSync(join(stateDir, 'active-jobs', 'kvm-shadow-cert'), 'running\n')
  const fresh = new Date(NOW_MS - 60_000)
  execFileSync('touch', ['-d', fresh.toISOString(), join(stateDir, 'active-jobs', 'kvm-shadow-cert')])
  out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
})

test('running registry entry with a dead pid does not count as a live worker', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, {})
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' })
  const deadPid = Number(dead.stdout)
  writeFileSync(
    join(stateDir, 'worker-registry.json'),
    JSON.stringify({ version: 1, workers: { ghost: { pid: deadPid, status: 'running' } } }),
  )
  assert.ok(runPulse(repo, stateDir).includes(VIOLATION))
})

test('active lease + goalMet: true does NOT emit LEASE_IDLE_VIOLATION', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, { goalMet: true })
  const out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.ok(out.includes('autonomous_lease=none (goal met)'), out)
})

test('expired lease (untilIso in the past) does NOT emit LEASE_IDLE_VIOLATION', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, { untilIso: new Date(NOW_MS - 60_000).toISOString() })
  const out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.ok(out.includes('autonomous_lease=none (expired)'), out)
})

test('absent lease file does NOT emit LEASE_IDLE_VIOLATION', (t) => {
  const { repo, stateDir } = setup(t)
  const out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.match(out, /^autonomous_lease=none$/m)
  assert.equal(JSON.parse(runPulse(repo, stateDir, ['--json'])).autonomousLease.state, 'none')
})

test('budget-exhausted, externally blocked, and malformed leases do NOT emit LEASE_IDLE_VIOLATION', (t) => {
  const { repo, stateDir } = setup(t)
  writeLease(stateDir, { spendCapUsd: 40, spentUsd: 40 })
  let out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.ok(out.includes('autonomous_lease=none (budget exhausted)'), out)

  writeLease(stateDir, { blocker: 'operator must rotate the model credential' })
  out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.match(out, /autonomous_lease=BLOCKED \(until=/)

  writeFileSync(join(stateDir, 'autonomous-lease.json'), '{ not json')
  out = runPulse(repo, stateDir)
  assert.ok(!out.includes('LEASE_IDLE_VIOLATION'), out)
  assert.ok(out.includes('autonomous_lease=invalid (unparseable JSON object)'), out)

  writeLease(stateDir, { untilIso: 'tomorrow-ish' })
  out = runPulse(repo, stateDir)
  assert.ok(out.includes('autonomous_lease=invalid (missing/invalid untilIso)'), out)
})
