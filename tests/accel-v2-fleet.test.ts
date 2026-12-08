/**
 * oss-fleet-split.mjs (leased OSS warm-farm fleet across the workers) + verify-flip-gates.sh BuildKit image-input sha.
 * Hermetic and fast: no ssh, no Docker, no network. Remote calls go through an injected in-process exec.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FLEET = join(REPO_ROOT, 'scripts', 'oss-fleet-split.mjs')
const FLIP = join(REPO_ROOT, 'scripts', 'verify-flip-gates.sh')
const fleet = await import(pathToFileURL(FLEET).href)
const TMP = mkdtempSync(join(tmpdir(), 'accel-v2-fleet-'))
after(() => rmSync(TMP, { recursive: true, force: true }))

type ExecRes = { code: number | null; stdout: string; error: string | null }
type Scripted = Record<
  string,
  { confirmed?: number; leads?: number; costUsd?: number; whyConfirmed?: number; fail?: string }
>

/** Fake remote: routes by the shell-quoted `'--target' '<t>'` (+ `'--twin'`) and the kovo-why db path. */
function fakeExec(byScan: Scripted, calls: string[] = []) {
  return async (host: string, script: string): Promise<ExecRes> => {
    calls.push(host)
    const why = /kovo-why\.ts --db .*warm-farm\/([a-z0-9-]+)\/kovo\.sqlite/.exec(script)
    if (why) {
      const r = byScan[why[1]!] ?? {}
      const out = {
        schema: 'kovo.why/v1',
        mode: 'legacy',
        legacy: { rejected: 3, confirmed: r.whyConfirmed ?? 0 },
      }
      return {
        code: 0,
        stdout: `${JSON.stringify({ ...out, unverifiedLeadsOracleGaps: { leads: 2 } })}\n`,
        error: null,
      }
    }
    const t = /'--target' '([a-z0-9-]+)'/.exec(script)![1]!
    const key = script.includes("'--twin'") ? `${t}-twin` : t
    const r = byScan[key] ?? {}
    if (r.fail) return { code: 1, stdout: 'progress noise\n', error: r.fail }
    const line = JSON.stringify({
      confirmed: r.confirmed ?? 0,
      leads: r.leads ?? 1,
      costUsd: r.costUsd ?? 0.25,
      body: 'DROP',
    })
    return { code: 0, stdout: `booting farm...\n${line}\n`, error: null }
  }
}
const okSync = async () => ({ ok: true })
/** Hermetic stand-in for the flash-scan lease placer: the planned worker when it is a candidate, else the first. */
function fakePlacer(log: string[] = []) {
  return {
    gc: async () => [],
    place: async ({ preferred, workers }: { preferred: string; workers: string[] }) => {
      const node = workers.includes(preferred) ? preferred : workers[0]!
      log.push(`place:${node}`)
      return { node, host: node, leaseId: `lease-${log.length}` }
    },
    release: (slot: { leaseId: string }) => log.push(`release:${slot.leaseId}`),
  }
}
const opts = (extra: Record<string, unknown> = {}) => ({ ...fleet.parseArgs([]), ...extra })

describe('oss-fleet-split: partitioning + dry-run', () => {
  it('routes the 8 default targets 4 + 4 (+ 0 on app-less kovo-worker-3) to their topology home nodes', () => {
    const lanes = fleet.partitionTargets(fleet.DEFAULT_TARGETS, fleet.DEFAULT_WORKERS)
    assert.deepEqual(
      lanes.map((l: { targets: string[] }) => l.targets.length),
      [4, 4, 0],
    )
    assert.deepEqual(lanes[0].targets, ['formbricks', 'documenso', 'directus', 'twenty'])
    assert.deepEqual(lanes[1].targets, ['chatwoot', 'label-studio', 'xwiki', 'grafana'])
  })

  it('--dry-run CLI prints one plan scorecard (4 + 4, twins paired on the same worker) and exits 0', () => {
    const r = spawnSync(process.execPath, [FLEET, '--dry-run', '--with-twins'], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_SSH_BIN: '/nonexistent' },
    })
    assert.equal(r.status, 0)
    const card = JSON.parse(r.stdout.trim())
    assert.equal(card.dryRun, true)
    assert.equal(card.passed, null)
    assert.equal(card.totalTargets, 8)
    assert.deepEqual(
      card.lanes.map((l: { worker: string; targets: string[] }) => [l.worker, l.targets.length]),
      [
        ['kovo-worker-1', 4],
        ['kovo-worker-2', 4],
        ['kovo-worker-3', 0],
      ],
    )
    const twin = card.perTarget.find(
      (p: { target: string; twin: boolean }) => p.target === 'xwiki' && p.twin,
    )
    assert.equal(twin.worker, 'kovo-worker-2')
  })

  it('rejects unsafe/duplicate names and non-positive budgets with usage errors', () => {
    assert.throws(() => fleet.parseArgs(['--targets', 'a;rm -rf ~']), fleet.FleetUsageError)
    assert.throws(() => fleet.parseArgs(['--workers', 'w1,w1']), fleet.FleetUsageError)
    assert.throws(() => fleet.parseArgs(['--budget-usd', '0']), fleet.FleetUsageError)
    assert.throws(() => fleet.parseArgs(['--budget-usd', '10.5']), fleet.FleetUsageError)
    assert.throws(() => fleet.parseArgs(['--duration-min', '46']), fleet.FleetUsageError)
    assert.deepEqual([fleet.parseArgs([]).budgetUsd, fleet.parseArgs([]).durationMin], [8, 30])
    assert.equal(
      spawnSync(process.execPath, [FLEET, '--bogus', 'x'], { encoding: 'utf8' }).status,
      2,
    )
  })
})

describe('oss-fleet-split: scorecard aggregation + clean-twin gate', () => {
  it('aggregates confirmed/leads/cost across both workers and keeps only whitelisted counters', async () => {
    const calls: string[] = []
    const exec = fakeExec(
      { formbricks: { confirmed: 2, costUsd: 1.5 }, xwiki: { confirmed: 1, whyConfirmed: 3 } },
      calls,
    )
    const leases: string[] = []
    const card = await fleet.runFleet(opts(), {
      exec,
      sync: okSync,
      env: {},
      placer: fakePlacer(leases),
    })
    assert.equal(
      leases.filter(l => l.startsWith('place:')).length,
      8,
      'every target takes a flash-scan lease',
    )
    assert.equal(leases.filter(l => l.startsWith('release:')).length, 8, 'every lease is released')
    assert.equal(card.passed, true)
    assert.equal(fleet.scorecardExitCode(card), 0)
    assert.equal(card.totalTargets, 8)
    assert.equal(card.totalConfirmed, 2 + 3, 'larger of scan vs kovo-why confirmed wins')
    assert.equal(card.totalLeads, 8)
    assert.equal(card.totalCostUsd, 1.5 + 7 * 0.25)
    assert.equal(
      calls.filter(h => h === 'kovo-worker-1').length,
      8,
      '4 scans + 4 kovo-why on worker 1',
    )
    assert.ok(
      !JSON.stringify(card).includes('DROP'),
      'non-whitelisted remote fields never reach the scorecard',
    )
  })

  it('exits non-zero when a clean twin reports confirmed > 0', async () => {
    const exec = fakeExec({ 'grafana-twin': { confirmed: 0, whyConfirmed: 1 } })
    const card = await fleet.runFleet(opts({ withTwins: true }), {
      exec,
      sync: okSync,
      env: {},
      placer: fakePlacer(),
    })
    assert.equal(card.cleanTwinFp, 1)
    assert.equal(card.passed, false)
    assert.equal(fleet.scorecardExitCode(card), 1)
  })

  it('fails closed on a failed scan, an unknown twin count, or a failed main sync', async () => {
    const failed = await fleet.runFleet(opts({ withTwins: true }), {
      exec: fakeExec({ 'twenty-twin': { fail: 'timeout' } }),
      sync: okSync,
      env: {},
      placer: fakePlacer(),
    })
    assert.deepEqual(failed.failedTargets, ['twenty:twin'])
    assert.equal(failed.cleanTwinUnknown, 1)
    assert.equal(fleet.scorecardExitCode(failed), 1)
    const oneSynced = await fleet.runFleet(opts(), {
      exec: fakeExec({}),
      sync: async (h: string) => ({ ok: h !== 'kovo-worker-2' }),
      env: {},
      placer: fakePlacer(),
    })
    assert.equal(
      oneSynced.failedTargets.length,
      0,
      'an unsynced worker is never a placement candidate',
    )
    assert.deepEqual(
      oneSynced.lanes.map((l: { worker: string }) => l.worker),
      ['kovo-worker-1'],
    )
    const noSync = await fleet.runFleet(opts(), {
      exec: fakeExec({}),
      sync: async () => ({ ok: false }),
      env: {},
      placer: fakePlacer(),
    })
    assert.equal(noSync.failedTargets.length, 8)
    assert.equal(fleet.scorecardExitCode(noSync), 1)
  })
})

describe('verify-flip-gates.sh: syntax + BuildKit image input sha', () => {
  it('parses under bash -n', () => {
    assert.equal(spawnSync('bash', ['-n', FLIP]).status, 0)
  })

  it('content-keys the image: .dockerignore paths do not change the sha, build-context files do', () => {
    const repo = join(TMP, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })
    mkdirSync(join(repo, 'src'), { recursive: true })
    copyFileSync(FLIP, join(repo, 'scripts', 'verify-flip-gates.sh'))
    writeFileSync(join(repo, '.dockerignore'), 'tests\n*.log\n')
    writeFileSync(join(repo, 'Dockerfile'), 'FROM scratch\n')
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
    execFileSync('git', ['init', '-q', repo])
    const sha = () =>
      execFileSync('bash', [join(repo, 'scripts', 'verify-flip-gates.sh'), '--print-input-sha'], {
        encoding: 'utf8',
      }).trim()
    const base = sha()
    assert.match(base, /^[0-9a-f]{64}$/)
    assert.equal(sha(), base, 'deterministic')
    writeFileSync(join(repo, 'tests', 'x.test.ts'), 'x\n')
    writeFileSync(join(repo, 'run.log'), 'noise\n')
    assert.equal(sha(), base, 'dockerignored paths are outside the build context')
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 2\n')
    assert.notEqual(sha(), base, 'a build-context content change invalidates the image')
  })
})
