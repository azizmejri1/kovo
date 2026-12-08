#!/usr/bin/env node
/**
 * shadow-warm-farm-sentinel: `$0`-LLM post-merge health scorecard for every synced `main` commit
 * (max-throughput §1). When `git rev-parse HEAD` in `--repo` advances past the scorecard's
 * `lastCheckedSha` (or `--once` is passed) it:
 *   1. runs `npx tsx scripts/oracle-upper-bound.ts --mode farm --farm-dir <dir> --verifier stub --out <tmp>`
 *      (scratch under the Kovo tmp dir, never /tmp) and extracts the Verifier-Ceiling counts;
 *   2. if `--runs-dir` exists, runs `node scripts/recall-death-map.mjs --runs-dir <dir> --json` and
 *      attaches the ranked funnel cliff + trigger summary;
 *   3. diffs against the previous scorecard (`regression` = cleanTwinFp > 0 OR vulnConfirmed dropped),
 *      projects the 5-stage recall ladder (`scripts/lib/recall-ladder-helpers.mjs`) into `ladderSummary`
 *      (stage bottlenecks, S4->S5 Flash gaps, `$0` lift since the last live wave, `triggerLiveWave`),
 *      atomically writes the secret-free scorecard JSON and prints one status line:
 *      `SHADOW_SENTINEL: GREEN|REGRESSION sha=<short> ceiling=<v>/<t> cleanFp=<n> cliff=<summary>`.
 * On a warm-farm pool node each check holds a renewable `warm-farm` slot lease on that node
 * (scripts/lib/warm-farm-placement.mjs; no open slot -> INFRA) and runs with KOVO_DOCKER_VERIFY_CONCURRENCY <= 4.
 * `--watch` polls every `--interval-sec` seconds and does zero work while HEAD is unchanged.
 * The scorecard holds only counts, ids and short reason codes: no paths, URLs, bodies or probe strings.
 * Exit: 0 GREEN / idle / dry-run, 1 REGRESSION, 2 usage, 3 infra (upper-bound run produced no scorecard).
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from 'node:fs'
import { statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { sentinelLadderSummary } from './lib/recall-ladder-helpers.mjs'
import { loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'
import { holdFarmNodeSlot, verifyConcurrency } from './lib/warm-farm-placement.mjs'

export const SELF = fileURLToPath(import.meta.url)
export const SCHEMA = 'kovo.shadow-warm-farm-sentinel.v1'
export const EXIT = Object.freeze({ GREEN: 0, REGRESSION: 1, USAGE: 2, INFRA: 3 })
export const DEFAULT_INTERVAL_SEC = 60
export const UPPER_BOUND_TIMEOUT_MS = 10 * 60_000
export const DEATH_MAP_TIMEOUT_MS = 2 * 60_000
export const GIT_TIMEOUT_MS = 30_000
export const MAX_REASON_CHARS = 160
export const DEFAULT_OUT = join(homedir(), '.config', 'kovo', 'shadow-sentinel-scorecard.json')

const USAGE = `usage: node scripts/shadow-warm-farm-sentinel.mjs --farm-dir <dir> --repo <dir> [--runs-dir <dir>]
       [--out <json>] [--once | --watch --interval-sec 60] [--dry-run]`

export class UsageError extends Error {}

const expandHome = p => (p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p)

/** @returns {{ farmDir: string, repo: string, runsDir: string | null, out: string, mode: 'once' | 'watch', intervalSec: number, dryRun: boolean }} */
export function parseCli(argv) {
  const { values } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: false,
    options: {
      'farm-dir': { type: 'string' },
      repo: { type: 'string' },
      'runs-dir': { type: 'string' },
      out: { type: 'string' },
      once: { type: 'boolean' },
      watch: { type: 'boolean' },
      'interval-sec': { type: 'string' },
      'dry-run': { type: 'boolean' },
    },
  })
  if (!values['farm-dir']) throw new UsageError('--farm-dir <dir> is required')
  if (!values.repo) throw new UsageError('--repo <dir> is required')
  if (values.once && values.watch) throw new UsageError('pass only one of --once / --watch')
  if (values['interval-sec'] !== undefined && !values.watch)
    throw new UsageError('--interval-sec only applies to --watch')
  const intervalSec =
    values['interval-sec'] === undefined ? DEFAULT_INTERVAL_SEC : Number(values['interval-sec'])
  if (!Number.isInteger(intervalSec) || intervalSec <= 0)
    throw new UsageError('--interval-sec must be a positive integer')
  return {
    farmDir: resolve(expandHome(values['farm-dir'])),
    repo: resolve(expandHome(values.repo)),
    runsDir: values['runs-dir'] ? resolve(expandHome(values['runs-dir'])) : null,
    out: resolve(expandHome(values.out ?? DEFAULT_OUT)),
    mode: values.watch ? 'watch' : 'once',
    intervalSec,
    dryRun: values['dry-run'] === true,
  }
}

/** Default exec: spawn without a shell, capture stdout, hard timeout with process-group kill. */
export function defaultExec(cmd, args, { cwd, env, timeoutMs } = {}) {
  return new Promise(res => {
    const child = spawn(cmd, args, {
      cwd,
      env: env ?? process.env,
      stdio: ['ignore', 'pipe', 'ignore'],
      detached: true,
    })
    let stdout = ''
    let timedOut = false
    child.stdout.on('data', chunk => {
      if (stdout.length < 8 * 1024 * 1024) stdout += chunk
    })
    const timer = timeoutMs
      ? setTimeout(() => {
          timedOut = true
          try {
            process.kill(-child.pid, 'SIGKILL')
          } catch {
            child.kill('SIGKILL')
          }
        }, timeoutMs)
      : null
    child.on('error', () => {
      if (timer) clearTimeout(timer)
      res({ code: 127, timedOut, stdout })
    })
    child.on('close', code => {
      if (timer) clearTimeout(timer)
      res({ code: code ?? 1, timedOut, stdout })
    })
  })
}

export async function readHeadSha(repo, exec = defaultExec) {
  const r = await exec('git', ['-C', repo, 'rev-parse', 'HEAD'], { timeoutMs: GIT_TIMEOUT_MS })
  const sha = String(r.stdout ?? '').trim()
  if (r.code !== 0 || !/^[0-9a-f]{40,64}$/.test(sha)) throw new Error('git_rev_parse_failed')
  return sha
}

/** Dedup gate: `--once` always runs; `--watch` runs only when HEAD differs from `lastCheckedSha`. */
export function shouldCheck(headSha, previous, mode) {
  if (mode === 'once') return true
  return !previous || previous.lastCheckedSha !== headSha
}

export function readScorecard(path) {
  if (!existsSync(path)) return null
  try {
    const doc = JSON.parse(readFileSync(path, 'utf8'))
    return doc && doc.schema === SCHEMA ? doc : null
  } catch {
    process.stderr.write(
      'shadow-warm-farm-sentinel: previous scorecard unreadable; treating as first run\n',
    )
    return null
  }
}

/** Atomic write: temp file in the same dir + rename, owner-only. */
export function writeScorecardAtomic(path, doc) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

/** Structured Verifier-Ceiling counts from a `kovo.oracle-upper-bound` scorecard. */
export function extractCeiling(ub) {
  const cases = Array.isArray(ub?.cases) ? ub.cases : []
  const ran = cases.filter(c => c?.outcome === 'ran')
  const vulns = ran.filter(c => c.expectedConfirmed === true)
  const agg = ub?.aggregate ?? {}
  return {
    passed: Number(agg.passed ?? ran.filter(c => c.passed).length),
    total: Number(agg.totalCases ?? ran.length),
    vulnConfirmed: vulns.filter(c => c.confirmed === true).length,
    vulnTotal: vulns.length,
    cleanTwinFp: Number(
      agg.cleanTwinFp ?? ran.filter(c => !c.expectedConfirmed && c.confirmed).length,
    ),
    skipped: Number(agg.skipped ?? cases.length - ran.length),
    failedCases: ran
      .filter(c => !c.passed)
      .map(c => ({
        id: String(c.id),
        expectedConfirmed: c.expectedConfirmed === true,
        confirmed: c.confirmed === true,
        failedStage: c.failedStage ?? null,
        rejectedBy: c.rejectedBy ?? null,
      })),
  }
}

/** Funnel Death-Map summary: ranked cliff + per-target triggers (no paths, no raw bodies). */
export function extractDeathMap(report) {
  const b = report?.rankedBottleneck ?? null
  const targets = Array.isArray(report?.targets) ? report.targets : []
  const triggerCounts = {}
  for (const t of targets)
    for (const trig of t.triggers ?? []) triggerCounts[trig] = (triggerCounts[trig] ?? 0) + 1
  return {
    topFunnelCliff: b
      ? { target: String(b.target), cliff: String(b.cliff), cliffScore: Number(b.cliffScore) }
      : null,
    triggers: {
      targets: targets.length,
      fired: targets.filter(t => (t.triggers ?? []).length > 0).length,
      counts: triggerCounts,
    },
  }
}

export function computeRegression(ceiling, previous) {
  const reasons = []
  if (ceiling.cleanTwinFp > 0) reasons.push(`clean_twin_fp=${ceiling.cleanTwinFp}`)
  const prev = previous?.ceiling
  if (prev && Number.isFinite(prev.vulnConfirmed) && ceiling.vulnConfirmed < prev.vulnConfirmed)
    reasons.push(`ceiling_drop=${prev.vulnConfirmed}->${ceiling.vulnConfirmed}`)
  return { regression: reasons.length > 0, regressionReasons: reasons }
}

export function cliffSummary(deathMap) {
  const c = deathMap?.topFunnelCliff
  if (!c) return deathMap?.error ? `error:${deathMap.error}` : 'none'
  return `${c.target}:${c.cliff}`.replace(/\s+/g, '_').slice(0, MAX_REASON_CHARS)
}

export function statusLine(card) {
  const c = card.ceiling
  return (
    `SHADOW_SENTINEL: ${card.regression ? 'REGRESSION' : 'GREEN'} sha=${card.lastCheckedSha.slice(0, 12)} ` +
    `ceiling=${c.vulnConfirmed}/${c.vulnTotal} cleanFp=${c.cleanTwinFp} cliff=${cliffSummary(card.deathMap)}`
  )
}

export function plannedCommands(opts, tmpJson = '<kovo-tmp>/upper-bound.json') {
  const cmds = [
    {
      step: 'upper-bound',
      cmd: 'npx',
      args: [
        'tsx',
        'scripts/oracle-upper-bound.ts',
        '--mode',
        'farm',
        '--farm-dir',
        opts.farmDir,
        '--verifier',
        'stub',
        '--out',
        tmpJson,
      ],
    },
  ]
  if (opts.runsDir)
    cmds.push({
      step: 'death-map',
      cmd: 'node',
      args: ['scripts/recall-death-map.mjs', '--runs-dir', opts.runsDir, '--json'],
    })
  return cmds
}

const dirExists = p => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

/**
 * One check cycle for `headSha`. Returns `{ exitCode, card }`; `card` is null on infra failure / dry-run.
 * `deps`: `{ exec, now, tmpRoot, log }` (all injectable for hermetic tests).
 */
export async function runCheck(opts, headSha, previous, deps = {}) {
  const exec = deps.exec ?? defaultExec
  const now = deps.now ?? (() => new Date())
  const log = deps.log ?? (l => process.stdout.write(`${l}\n`))
  if (opts.dryRun) {
    log(
      JSON.stringify({
        dryRun: true,
        sha: headSha.slice(0, 12),
        previousSha: previous?.lastCheckedSha?.slice(0, 12) ?? null,
        plan: plannedCommands(opts).map(p => p.step),
      }),
    )
    return { exitCode: EXIT.GREEN, card: null }
  }
  const startedAt = now()
  const scratch = mkdtempSync(
    join(deps.tmpRoot ?? resolveKovoTmpDir(process.env), 'shadow-warm-farm-'),
  )
  const env = { ...process.env, TMPDIR: dirname(scratch), KOVO_TMPDIR: dirname(scratch) }
  env.KOVO_DOCKER_VERIFY_CONCURRENCY = String(verifyConcurrency(process.env))
  delete env.KOVO_LLM_CASSETTE_RECORD
  let hold = null
  try {
    const topology = deps.topology ?? loadWarmFarmTopology()
    hold = await holdFarmNodeSlot({ topology, waitMs: UPPER_BOUND_TIMEOUT_MS, ...deps.lease })
    if (!hold.held) {
      log(`SHADOW_SENTINEL: INFRA sha=${headSha.slice(0, 12)} warm_farm_slot=${hold.reason}`)
      return { exitCode: EXIT.INFRA, card: null }
    }
    const tmpJson = join(scratch, 'upper-bound.json')
    const [ubCmd, dmCmd] = plannedCommands(opts, tmpJson)
    const ubRun = await exec(ubCmd.cmd, ubCmd.args, {
      cwd: opts.repo,
      env,
      timeoutMs: UPPER_BOUND_TIMEOUT_MS,
    })
    let ub = null
    try {
      ub = JSON.parse(readFileSync(tmpJson, 'utf8'))
    } catch {
      ub = null
    }
    if (!ub || !Array.isArray(ub.cases)) {
      const why = ubRun.timedOut ? 'timeout' : `exit_${ubRun.code}`
      log(`SHADOW_SENTINEL: INFRA sha=${headSha.slice(0, 12)} upper_bound_no_scorecard=${why}`)
      return { exitCode: EXIT.INFRA, card: null }
    }
    const ceiling = extractCeiling(ub)
    let deathMap = null
    let deathMapReport = null
    if (dmCmd && dirExists(opts.runsDir)) {
      const dm = await exec(dmCmd.cmd, dmCmd.args, {
        cwd: opts.repo,
        env,
        timeoutMs: DEATH_MAP_TIMEOUT_MS,
      })
      try {
        if (dm.code === 0) {
          deathMapReport = JSON.parse(String(dm.stdout).trim())
          deathMap = extractDeathMap(deathMapReport)
        } else deathMap = { error: `exit_${dm.code}` }
      } catch {
        deathMapReport = null
        deathMap = { error: 'unparseable_json' }
      }
    }
    const { regression, regressionReasons } = computeRegression(ceiling, previous)
    const card = {
      schema: SCHEMA,
      lastCheckedSha: headSha,
      previousSha: previous?.lastCheckedSha ?? null,
      checkedAt: startedAt.toISOString(),
      durationMs: now().getTime() - startedAt.getTime(),
      upperBoundExit: ubRun.code,
      ceiling,
      verifierCeilingPct: ceiling.vulnTotal
        ? Math.round((ceiling.vulnConfirmed / ceiling.vulnTotal) * 1000) / 10
        : 0,
      previousCeiling: previous?.ceiling
        ? { vulnConfirmed: previous.ceiling.vulnConfirmed, vulnTotal: previous.ceiling.vulnTotal }
        : null,
      deathMap,
      ladderSummary: sentinelLadderSummary(ub, deathMapReport, previous),
      regression,
      regressionReasons,
    }
    writeScorecardAtomic(opts.out, card)
    log(statusLine(card))
    return { exitCode: regression ? EXIT.REGRESSION : EXIT.GREEN, card }
  } finally {
    hold?.release()
    rmSync(scratch, { recursive: true, force: true })
  }
}

/** One poll tick: skip (zero work) on unchanged HEAD in watch mode, else run a check. */
export async function tick(opts, deps = {}) {
  const head = await (deps.readHead ?? (r => readHeadSha(r, deps.exec)))(opts.repo)
  const previous = readScorecard(opts.out)
  if (!shouldCheck(head, previous, opts.mode))
    return { skipped: true, exitCode: EXIT.GREEN, card: previous }
  return { skipped: false, ...(await runCheck(opts, head, previous, deps)) }
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  let opts
  try {
    opts = parseCli(argv)
  } catch (error) {
    process.stderr.write(
      `shadow-warm-farm-sentinel: ${String(error.message).slice(0, 240)}\n${USAGE}\n`,
    )
    return EXIT.USAGE
  }
  if (!dirExists(opts.farmDir) || !dirExists(opts.repo)) {
    process.stderr.write(
      'shadow-warm-farm-sentinel: --farm-dir and --repo must be existing directories\n',
    )
    return EXIT.USAGE
  }
  if (opts.mode === 'once') return (await tick(opts, deps)).exitCode
  const sleep = deps.sleep ?? (ms => new Promise(r => setTimeout(r, ms)))
  let stop = false
  const onSignal = () => {
    stop = true
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  let last = EXIT.GREEN
  const maxTicks = deps.maxTicks ?? Infinity
  try {
    for (let i = 0; !stop && i < maxTicks; i++) {
      try {
        last = (await tick(opts, deps)).exitCode
      } catch (error) {
        process.stderr.write(
          `shadow-warm-farm-sentinel: tick failed: ${String(error?.message).slice(0, 160)}\n`,
        )
        last = EXIT.INFRA
      }
      if (!stop && i + 1 < maxTicks) await sleep(opts.intervalSec * 1000)
    }
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
  return last
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main().then(code => {
    process.exitCode = code
  })
}
