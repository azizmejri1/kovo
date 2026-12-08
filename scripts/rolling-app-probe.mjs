#!/usr/bin/env node
/**
 * rolling-app-probe: one-line single-app warm-farm micro-probe (cassette replay or short live scan)
 * that finishes with a structured verdict table, so a fix doesn't have to wait for a full 12-app wave.
 *
 *   node scripts/rolling-app-probe.mjs --app <name> --mode cassette (--cassette <file> | --runs-dir <dir>)
 *        [--farm-dir <dir>] [--foundry-dir <dir>] [--kovo-repo <dir>] [--host <ssh-host>] [--out-dir <dir>]
 *        [--dry-run] [--json]
 *   node scripts/rolling-app-probe.mjs --app <name> --mode live [--wall-clock-sec 360] [--budget-usd 1.50]
 *        [--farm-dir <dir>] [--foundry-dir <dir>] [--kovo-repo <dir>] [--host <ssh-host>] [--out-dir <dir>]
 *        [--dry-run] [--json]
 *
 * `--mode cassette` is the `$0`-LLM lane. It reuses `scripts/warm-farm-cassette-replay.mjs`:
 *   1. `promote --runs-dir <R> --pack-dir <out>/pack --targets <app>`. `<R>` is `--runs-dir`, which must
 *      contain `<app>/cassettes/`. With `--cassette <file>`, the file is first copied to
 *      `<out>/stage/<app>/cassettes/<base-app>.jsonl` and `<R>` is `<out>/stage`.
 *   2. `replay --pack-dir <out>/pack --farm-dir <F> --targets <app> --concurrency 1 --out-dir <out>/replay
 *      --out <out>/replay-delta.json`.
 * `--mode live` runs one short farm scan that records cassettes for the next `$0` replay:
 *   `bash <foundry>/scripts/warm-oss-farm.sh scan --target <base-app> [--variant clean] --farm-dir <F>
 *        [--kovo-repo <dir>] --budget-usd <usd> --duration-min <ceil(wall/60)> --record-cassettes --out-dir <out>/scan`
 *   (`<app>-clean` / `<app>-twin` scan the clean variant). The child is SIGKILLed at wall clock + grace.
 * Both modes then run `node scripts/wave-forensics-summary.mjs --runs-dir <out> [--json]` when that script
 * exists. Otherwise the verdict comes from the structured `replay-delta.json` / `scan/scorecard.json` (and
 * `summary.json`). In every case the table holds counts and short reason codes only.
 *
 * `--host <ssh-host>` runs the same command on a warm-farm box (`--host auto`: the app's home node from the
 * warm-farm topology, scripts/lib/warm-farm-topology.mjs):
 *   `ssh -o BatchMode=yes -o ConnectTimeout=5 <host> 'cd <remote-repo> && <tmpdir prelude>; node
 *   scripts/rolling-app-probe.mjs <same flags> --json'`. Paths are remote paths; the remote repo is
 *   `--remote-repo`, else `$KOVO_REMOTE_REPO_DIR`, else `~/guardian-lab/repo`; `KOVO_SSH_BIN` overrides ssh.
 *
 * Placement: the probe holds a renewable `warm-farm` slot lease on its topology node (the `--host` node, else
 * this machine when it is a pool node; scripts/lib/warm-farm-placement.mjs) and live scans carry
 * `--env KOVO_DOCKER_VERIFY_CONCURRENCY=<n <= 4>`. No open slot within the scan wall clock is infra (3).
 *
 * `--dry-run` prints the resolved JSON plan (no child process, no copy, no mkdir). Output never holds HTTP
 * bodies, cookies, headers, keys, or finding titles/endpoints. Paths are shown `~`-relative. Scratch lives under
 * the Kovo tmp dir (`resolveKovoTmpDir()`), and a `/tmp` out dir is refused.
 * Exit: 0 pass, 1 regression / probe failure, 2 usage, 3 infra (farm script or ssh host unreachable).
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  ensureKovoTmpEnv,
  KOVO_TMPDIR_SHELL_PRELUDE,
  resolveKovoTmpDir,
} from './lib/kovo-tmpdir.mjs'
import { spawnBounded } from './lib/warm-farm-llm-replay.ts'
import { sanitizeCode } from './recall-death-map.mjs'
import {
  isCleanTwin,
  lastStderrLine,
  redactPath,
  resolveFarmScript,
} from './warm-farm-cassette-replay.mjs'
import { FARM_SCRIPT_REL, SCAN_TIMEOUT_MS } from './warm-farm-cassette-replay.mjs'
import { homeNodeFor, loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'
import { holdFarmNodeSlot, scanEnvPairs } from './lib/warm-farm-placement.mjs'

export const SELF = fileURLToPath(import.meta.url)
export const REPO_ROOT = resolve(dirname(SELF), '..')
export const SCHEMA = 'kovo.rolling-app-probe/v1'
export const EXIT = Object.freeze({ PASS: 0, FAIL: 1, USAGE: 2, INFRA: 3 })
export const REPLAY_SCRIPT_REL = 'scripts/warm-farm-cassette-replay.mjs'
export const FORENSICS_SCRIPT_REL = 'scripts/wave-forensics-summary.mjs'
export const SELF_REL = 'scripts/rolling-app-probe.mjs'
export const DEFAULT_WALL_CLOCK_SEC = 360
export const DEFAULT_BUDGET_USD = 1.5
export const DEFAULT_REMOTE_REPO = '~/guardian-lab/repo'
/** Finite ceilings: the farm accepts --duration-min 1..180 and a $15 full-scan budget. */
export const MIN_WALL_CLOCK_SEC = 60 // kovo-cap: physical:ROLLING_PROBE_MIN_WALL_CLOCK
export const MAX_WALL_CLOCK_SEC = 180 * 60 // kovo-cap: physical:ROLLING_PROBE_MAX_WALL_CLOCK
export const MAX_BUDGET_USD = 15
export const LIVE_GRACE_MS = 5 * 60_000 // kovo-cap: physical:ROLLING_PROBE_LIVE_SETUP_GRACE
export const PROMOTE_TIMEOUT_MS = 5 * 60_000 // kovo-cap: physical:ROLLING_PROBE_PROMOTE_WALL_CLOCK
export const REPLAY_TIMEOUT_MS = 2 * SCAN_TIMEOUT_MS + 60_000 // farm dry-run + replay scan
export const FORENSICS_TIMEOUT_MS = 2 * 60_000 // kovo-cap: physical:ROLLING_PROBE_FORENSICS_WALL_CLOCK
export const SSH_SLACK_MS = 2 * 60_000 // kovo-cap: physical:ROLLING_PROBE_SSH_SLACK
export const STDOUT_CAP_BYTES = 4 * 1024 * 1024 // kovo-cap: physical:ROLLING_PROBE_STDOUT_BYTES
export const STDERR_TAIL_BYTES = 64 * 1024 // kovo-cap: physical:ROLLING_PROBE_STDERR_TAIL_BYTES
export const MAX_TOP_REJECTIONS = 3 // kovo-cap: render:lane=verdict-table

export const USAGE = `usage:
  node ${SELF_REL} --app <name> --mode cassette (--cassette <file> | --runs-dir <dir>) [common]
  node ${SELF_REL} --app <name> --mode live [--wall-clock-sec ${DEFAULT_WALL_CLOCK_SEC}] [--budget-usd ${DEFAULT_BUDGET_USD.toFixed(2)}] [common]
  common: [--farm-dir <dir>] [--foundry-dir <dir>] [--kovo-repo <dir>] [--host <ssh-host>|auto] [--remote-repo <dir>]
          [--out-dir <dir>] [--dry-run] [--json]`

export class UsageError extends Error {}
export class InfraError extends Error {}

const APP_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/
const TWIN_SUFFIX_RE = /-(?:twin|clean)$/
const TMP_RE = /^\/tmp(?:\/|$)/
const PATH_FLAGS = ['cassette', 'runs-dir', 'farm-dir', 'foundry-dir', 'kovo-repo', 'out-dir']
const expandHome = p => (p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p)
const abs = p => resolve(expandHome(p))

/** POSIX single-quote a word for the remote shell. */
export const shQuote = s => `'${String(s).replace(/'/g, `'\\''`)}'`
/** `~/x` stays `$HOME`-relative on the remote host; everything else is single-quoted. */
const shPath = p =>
  p === '~' ? '"$HOME"' : p.startsWith('~/') ? `"$HOME"/${shQuote(p.slice(2))}` : shQuote(p)

function refuseTmp(flag, p) {
  if (TMP_RE.test(p))
    throw new UsageError(`${flag} must not live under /tmp (use the Kovo tmp dir)`)
  return p
}

export function parseCli(argv, env = process.env) {
  const { values } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: false,
    options: {
      app: { type: 'string' },
      mode: { type: 'string' },
      cassette: { type: 'string' },
      'runs-dir': { type: 'string' },
      'farm-dir': { type: 'string' },
      'foundry-dir': { type: 'string' },
      'kovo-repo': { type: 'string' },
      host: { type: 'string' },
      'remote-repo': { type: 'string' },
      'wall-clock-sec': { type: 'string' },
      'budget-usd': { type: 'string' },
      'out-dir': { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
    },
  })
  const app = values.app
  if (!app) throw new UsageError('--app <name> is required')
  if (!APP_RE.test(app)) throw new UsageError(`invalid --app: ${sanitizeCode(app)}`)
  const mode = values.mode
  if (mode !== 'cassette' && mode !== 'live') throw new UsageError('--mode must be cassette | live')
  let host = values.host ?? null
  if (host !== null && !HOST_RE.test(host)) throw new UsageError('invalid --host')
  if (host === 'auto') host = homeNodeFor(loadWarmFarmTopology({ env }), app)
  if (host === null && values.host === 'auto')
    throw new UsageError(`--host auto: ${sanitizeCode(app)} has no warm-farm home node`)
  if (values['remote-repo'] !== undefined && host === null)
    throw new UsageError('--remote-repo only applies with --host')
  if (mode === 'cassette') {
    for (const k of ['wall-clock-sec', 'budget-usd'])
      if (values[k] !== undefined) throw new UsageError(`--${k} only applies to --mode live`)
    if (values.cassette === undefined && values['runs-dir'] === undefined)
      throw new UsageError('--mode cassette needs --cassette <file> or --runs-dir <dir>')
    if (values.cassette !== undefined && values['runs-dir'] !== undefined)
      throw new UsageError('pass only one of --cassette / --runs-dir')
  } else {
    for (const k of ['cassette', 'runs-dir'])
      if (values[k] !== undefined) throw new UsageError(`--${k} only applies to --mode cassette`)
  }
  const wallClockSec =
    values['wall-clock-sec'] === undefined
      ? DEFAULT_WALL_CLOCK_SEC
      : Number(values['wall-clock-sec'])
  if (
    !Number.isInteger(wallClockSec) ||
    wallClockSec < MIN_WALL_CLOCK_SEC ||
    wallClockSec > MAX_WALL_CLOCK_SEC
  )
    throw new UsageError(
      `--wall-clock-sec must be an integer in [${MIN_WALL_CLOCK_SEC}, ${MAX_WALL_CLOCK_SEC}]`,
    )
  const budgetUsd =
    values['budget-usd'] === undefined ? DEFAULT_BUDGET_USD : Number(values['budget-usd'])
  if (!Number.isFinite(budgetUsd) || budgetUsd <= 0 || budgetUsd > MAX_BUDGET_USD)
    throw new UsageError(`--budget-usd must be a number in (0, ${MAX_BUDGET_USD}]`)
  const raw = {}
  for (const k of PATH_FLAGS) {
    if (values[k] === undefined) continue
    if (!values[k].trim()) throw new UsageError(`--${k} needs a value`)
    raw[k] = refuseTmp(`--${k}`, values[k])
  }
  // Remote runs keep the raw (remote-side) paths; local runs resolve them here.
  const p = k => (raw[k] === undefined ? null : host ? raw[k] : refuseTmp(`--${k}`, abs(raw[k])))
  return {
    app,
    mode,
    host,
    remoteRepo: host
      ? (values['remote-repo'] ?? env.KOVO_REMOTE_REPO_DIR ?? DEFAULT_REMOTE_REPO)
      : null,
    cassette: p('cassette'),
    runsDir: p('runs-dir'),
    farmDir: p('farm-dir'),
    foundryDir: p('foundry-dir'),
    kovoRepo: p('kovo-repo'),
    outDir: p('out-dir'),
    wallClockSec,
    budgetUsd,
    raw,
    dryRun: values['dry-run'] === true,
    json: values.json === true,
  }
}

function defaultReadSha() {
  const r = spawnSync('git', ['-C', REPO_ROOT, 'rev-parse', '--short=12', 'HEAD'], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && /^[0-9a-f]{7,64}$/.test(sha) ? sha : 'nosha'
}

/** Remote argv: the same flags (remote paths verbatim), forced `--json`, never `--host`. */
export function buildRemoteArgv(opts) {
  const args = ['--app', opts.app, '--mode', opts.mode]
  for (const k of PATH_FLAGS) if (opts.raw[k] !== undefined) args.push(`--${k}`, opts.raw[k])
  if (opts.mode === 'live')
    args.push('--wall-clock-sec', String(opts.wallClockSec), '--budget-usd', String(opts.budgetUsd))
  args.push('--json')
  return args
}

function planRemote(opts, env) {
  const words = buildRemoteArgv(opts)
  // Path values keep their `~/` -> remote `$HOME` expansion; every other word is single-quoted.
  const quoted = words.map((w, i) =>
    i > 0 && PATH_FLAGS.includes(words[i - 1].slice(2)) ? shPath(w) : shQuote(w),
  )
  // A missing remote checkout exits 3 (infra) before node runs anywhere else.
  const remoteCmd = `cd ${shPath(opts.remoteRepo)} || exit 3; ${KOVO_TMPDIR_SHELL_PRELUDE}; node ${SELF_REL} ${quoted.join(' ')}`
  const inner =
    opts.mode === 'live'
      ? opts.wallClockSec * 1000 + LIVE_GRACE_MS
      : PROMOTE_TIMEOUT_MS + REPLAY_TIMEOUT_MS
  const ssh = env.KOVO_SSH_BIN || 'ssh'
  const connectTimeout = env.KOVO_SSH_CONNECT_TIMEOUT || '5'
  return {
    steps: [
      {
        id: 'remote',
        argv: [
          ssh,
          '-o',
          'BatchMode=yes',
          '-o',
          `ConnectTimeout=${connectTimeout}`,
          opts.host,
          remoteCmd,
        ],
        timeoutMs: inner + FORENSICS_TIMEOUT_MS + SSH_SLACK_MS,
      },
    ],
  }
}

/**
 * Warm-farm script: the shared `resolveFarmScript` candidates (`--foundry-dir`, `$KOVO_WARM_FARM_SCRIPT`,
 * `<repo>/foundry`, `~/foundry`), then the lab layout's sibling checkout (`<repo>/../foundry`,
 * `~/guardian-lab/foundry`). The resolved foundry dir is handed to replay so both lanes use the same farm.
 */
export function resolveFoundry(opts, env, exists = existsSync) {
  const shared = resolveFarmScript({ foundryDir: opts.foundryDir }, env)
  const extra = opts.foundryDir
    ? []
    : [join(REPO_ROOT, '..', 'foundry'), join(homedir(), 'guardian-lab', 'foundry')].map(d =>
        join(d, FARM_SCRIPT_REL),
      )
  const script = shared.script ?? extra.find(c => exists(c)) ?? null
  // Replay re-resolves via `resolveFarmScript`: omit `--foundry-dir` only when it would pick the same
  // `$KOVO_WARM_FARM_SCRIPT` hit; any other hit (incl. a lab sibling) is pinned so both lanes agree.
  const viaEnv =
    !opts.foundryDir && Boolean(env.KOVO_WARM_FARM_SCRIPT) && script === shared.candidates[0]
  const foundryDir = opts.foundryDir ?? (script && !viaEnv ? dirname(dirname(script)) : null)
  return { script: script ?? shared.candidates[0], found: script !== null, foundryDir }
}

export function planProbe(opts, deps = {}) {
  const env = deps.env ?? process.env
  const target = opts.app
  const baseApp = target.replace(TWIN_SUFFIX_RE, '')
  const kind = isCleanTwin(target) ? 'clean_twin' : 'vuln'
  const base = {
    schema: SCHEMA,
    app: target,
    baseApp,
    kind,
    mode: opts.mode,
    host: opts.host ?? 'local',
  }
  if (opts.host) return { ...base, remoteRepo: opts.remoteRepo, ...planRemote(opts, env) }
  const tmpRoot = resolveKovoTmpDir(env, opts.dryRun ? { mkdir: () => {} } : {})
  refuseTmp('Kovo tmp dir ($KOVO_TMPDIR)', tmpRoot)
  const stamp = (deps.now ?? (() => new Date()))().toISOString().replace(/[:.]/g, '-')
  const outDir =
    opts.outDir ??
    join(tmpRoot, 'rolling-probes', `${target}-${(deps.readSha ?? defaultReadSha)()}-${stamp}`)
  const farmDir = opts.farmDir ?? abs(env.WARM_FARM_DIR || '~/warm-farm')
  const farm = resolveFoundry(opts, env, deps.exists ?? existsSync)
  const repoFlags = [
    ...(farm.foundryDir ? ['--foundry-dir', farm.foundryDir] : []),
    ...(opts.kovoRepo ? ['--kovo-repo', opts.kovoRepo] : []),
  ]
  const steps = []
  let cassette = null
  if (opts.mode === 'cassette') {
    let runsDir = opts.runsDir
    if (opts.cassette) {
      if (!existsSync(opts.cassette) || !statSync(opts.cassette).isFile())
        throw new UsageError('cassette_not_found: --cassette must be an existing file')
      runsDir = join(outDir, 'stage')
      const to = join(runsDir, target, 'cassettes', `${baseApp}.jsonl`)
      steps.push({ id: 'stage', action: 'copy', from: opts.cassette, to })
      cassette = { source: 'file', path: opts.cassette }
    } else {
      const dir = join(runsDir, target, 'cassettes')
      if (!existsSync(dir) || !statSync(dir).isDirectory())
        throw new UsageError(`cassette_dir_not_found: <runs-dir>/${target}/cassettes`)
      cassette = { source: 'runs-dir', path: dir }
    }
    const packDir = join(outDir, 'pack')
    const replayScript = ['node', REPLAY_SCRIPT_REL]
    steps.push({
      id: 'promote',
      argv: [
        ...replayScript,
        'promote',
        '--runs-dir',
        runsDir,
        '--pack-dir',
        packDir,
        '--targets',
        target,
      ],
      timeoutMs: PROMOTE_TIMEOUT_MS,
    })
    steps.push({
      id: 'replay',
      argv: [
        ...replayScript,
        'replay',
        '--pack-dir',
        packDir,
        '--farm-dir',
        farmDir,
        ...repoFlags,
        '--targets',
        target,
        '--concurrency',
        '1',
        '--out-dir',
        join(outDir, 'replay'),
        '--out',
        join(outDir, 'replay-delta.json'),
      ],
      timeoutMs: REPLAY_TIMEOUT_MS,
      farmScriptFound: farm.found,
    })
  } else {
    const durationMin = Math.ceil(opts.wallClockSec / 60)
    steps.push({
      id: 'scan',
      argv: [
        'bash',
        farm.script,
        'scan',
        '--target',
        baseApp,
        ...(kind === 'clean_twin' ? ['--variant', 'clean'] : []),
        '--farm-dir',
        farmDir,
        ...(opts.kovoRepo ? ['--kovo-repo', opts.kovoRepo] : []),
        '--budget-usd',
        String(opts.budgetUsd),
        '--duration-min',
        String(durationMin),
        '--record-cassettes',
        '--out-dir',
        join(outDir, 'scan'),
        ...scanEnvPairs(env).flatMap(kv => ['--env', kv]),
      ],
      timeoutMs: opts.wallClockSec * 1000 + LIVE_GRACE_MS,
      farmScriptFound: farm.found,
    })
    base.budgets = { wallClockSec: opts.wallClockSec, durationMin, budgetUsd: opts.budgetUsd }
  }
  const forensicsFound = (deps.exists ?? existsSync)(join(REPO_ROOT, FORENSICS_SCRIPT_REL))
  const forensics = {
    script: FORENSICS_SCRIPT_REL,
    found: forensicsFound,
    // Cassette replay copies each `kovo.sqlite` to `<out>/replay/<app>/`, one level below `<out>`.
    argv: [
      'node',
      FORENSICS_SCRIPT_REL,
      '--runs-dir',
      opts.mode === 'cassette' ? join(outDir, 'replay') : outDir,
      ...(opts.json ? ['--json'] : []),
    ],
    fallback:
      opts.mode === 'cassette'
        ? join(outDir, 'replay-delta.json')
        : join(outDir, 'scan', 'scorecard.json'),
    timeoutMs: FORENSICS_TIMEOUT_MS,
  }
  return { ...base, outDir, farmDir, cassette, steps, forensics }
}

/** Secret-free `~`-relative view of the plan (dry-run output and report header). */
export function redactProbePlan(plan) {
  const r = v => (typeof v === 'string' ? redactPath(v) : v)
  const step = s => ({
    ...s,
    ...(s.argv ? { argv: s.argv.map(r) } : {}),
    ...(s.from ? { from: r(s.from), to: r(s.to) } : {}),
  })
  return {
    ...plan,
    ...(plan.outDir ? { outDir: r(plan.outDir), farmDir: r(plan.farmDir) } : {}),
    ...(plan.cassette ? { cassette: { ...plan.cassette, path: r(plan.cassette.path) } } : {}),
    ...(plan.forensics
      ? {
          forensics: {
            ...plan.forensics,
            argv: plan.forensics.argv.map(r),
            fallback: r(plan.forensics.fallback),
          },
        }
      : {}),
    steps: plan.steps.map(step),
  }
}

export const defaultExec = (cmd, args, { cwd, env, timeoutMs }) =>
  spawnBounded(cmd, args, {
    cwd,
    env,
    timeoutMs,
    stdoutCapBytes: STDOUT_CAP_BYTES,
    stderrTailBytes: STDERR_TAIL_BYTES,
  })

function readJson(path) {
  if (!existsSync(path)) return null
  try {
    const j = JSON.parse(readFileSync(path, 'utf8'))
    return j && typeof j === 'object' && !Array.isArray(j) ? j : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const topCodes = list =>
  (Array.isArray(list) ? list : [])
    .filter(x => x && typeof x === 'object')
    .map(x => ({
      reasonCode: sanitizeCode(x.reasonCode),
      count: num(x.count) ?? num(x.delta) ?? 0,
      ...(x.failedStage ? { failedStage: sanitizeCode(x.failedStage) } : {}),
    }))
    .slice(0, MAX_TOP_REJECTIONS) // kovo-cap: render:lane=verdict-table

/** Count-only rows from `replay-delta.json` (cassette) or `scan/scorecard.json` + `summary.json` (live). */
export function fallbackRows(plan) {
  if (plan.mode === 'cassette') {
    const delta = readJson(plan.forensics.fallback)
    if (!delta) return { source: 'none', rows: [] }
    const rows = (Array.isArray(delta.targets) ? delta.targets : []).map(t => ({
      target: sanitizeCode(t.target),
      kind: sanitizeCode(t.kind),
      status: sanitizeCode(t.status),
      confirmed: num(t.confirmedAfter),
      confirmedDelta: num(t.confirmedDelta),
      rejectedDelta: num(t.rejectedDelta),
      topRejections: topCodes(t.rejectionDeltas),
    }))
    return { source: 'replay-delta.json', verdict: sanitizeCode(delta.verdict), rows }
  }
  const card = readJson(plan.forensics.fallback)
  const summary = readJson(join(plan.outDir, 'scan', 'summary.json'))
  if (!card && !summary) return { source: 'none', rows: [] }
  const confirmed = num(card?.confirmed)
  return {
    source: card ? 'scorecard.json' : 'summary.json',
    rows: [
      {
        target: plan.app,
        kind: plan.kind,
        status: sanitizeCode(card?.status ?? summary?.status ?? 'unknown'),
        confirmed,
        costUsd: num(card?.costUsd) ?? num(summary?.spentUsd),
        turnsUsed: num(card?.turnsUsed),
        durableTranscriptTurns: num(card?.durableTranscriptTurns),
        phase0Completed: typeof card?.phase0_completed === 'boolean' ? card.phase0_completed : null,
        topRejections: topCodes(card?.top_rejected_attempts),
      },
    ],
  }
}

/** Fail-closed verdict: any step failure, a clean twin with confirms (or unknown), or a replay regression. */
export function decideVerdict(plan, failures, table) {
  if (failures.length) return { verdict: 'probe_failed', exitCode: EXIT.FAIL }
  const row = table.rows[0]
  if (!row) return { verdict: 'no_metrics', exitCode: EXIT.FAIL }
  if (plan.kind === 'clean_twin' && row.confirmed !== 0 && plan.mode === 'live')
    return { verdict: 'twin_fp', exitCode: EXIT.FAIL }
  if (plan.mode === 'cassette' && table.verdict !== 'PASS')
    return { verdict: (row.status ?? 'regression').toLowerCase(), exitCode: EXIT.FAIL }
  return { verdict: 'pass', exitCode: EXIT.PASS }
}

const cell = v => (v === null || v === undefined ? '-' : String(v))
export function renderTable(report) {
  const lines = [
    `ROLLING_PROBE: ${report.verdict.toUpperCase()} app=${report.app} mode=${report.mode} host=${report.host} exit=${report.exitCode} out=${cell(report.outDir)}`,
  ]
  if (report.failures?.length)
    lines.push(`- failures: ${report.failures.map(f => `${f.step}:${f.code}`).join(', ')}`)
  const rows = report.table?.rows ?? []
  if (rows.length) {
    lines.push(
      '| target | kind | status | confirmed | Δconfirmed | cost $ | turns | top rejections |',
      '|---|---|---|---|---|---|---|---|',
    )
    for (const r of rows)
      lines.push(
        `| ${[r.target, r.kind, r.status, r.confirmed, r.confirmedDelta, r.costUsd, r.turnsUsed, r.topRejections.map(t => `${t.reasonCode}×${t.count}`).join(', ') || null].map(cell).join(' | ')} |`,
      )
  }
  lines.push(
    `- metrics source: ${report.table?.source ?? 'none'}${report.forensics?.ran ? ` (+ ${FORENSICS_SCRIPT_REL})` : ''}`,
  )
  return lines.join('\n')
}

async function runRemote(plan, opts, exec, env, write) {
  const [cmd, ...args] = plan.steps[0].argv
  const r = await exec(cmd, args, { cwd: REPO_ROOT, env, timeoutMs: plan.steps[0].timeoutMs })
  if (r.code === 255 && !r.timedOut) throw new InfraError(`ssh_unreachable: ${opts.host}`)
  let remote = null
  try {
    remote = JSON.parse(String(r.stdout ?? '').trim())
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  if (!remote || remote.schema !== SCHEMA) {
    const report = {
      schema: SCHEMA,
      app: opts.app,
      mode: opts.mode,
      host: opts.host,
      verdict: 'probe_failed',
      exitCode: r.code === EXIT.USAGE || r.code === EXIT.INFRA ? r.code : EXIT.FAIL,
      failures: [
        {
          step: 'remote',
          code: r.timedOut ? 'timeout' : `exit_${r.code}`,
          stderr: lastStderrLine(r.stderr),
        },
      ],
      table: { source: 'none', rows: [] },
    }
    write(opts.json ? `${JSON.stringify(report)}\n` : `${renderTable(report)}\n`)
    return report.exitCode
  }
  const report = { ...remote, host: opts.host }
  write(opts.json ? `${JSON.stringify(report)}\n` : `${renderTable(report)}\n`)
  return num(remote.exitCode) ?? EXIT.FAIL
}

/**
 * Optional `wave-forensics-summary.mjs` pass. JSON mode embeds its parsed summary; text mode relays its own
 * table. A missing, failing, or unparseable run never changes the verdict (the fallback rows still decide).
 */
async function runForensics(plan, opts, exec, env) {
  const forensics = { script: FORENSICS_SCRIPT_REL, found: plan.forensics.found, ran: false }
  if (!plan.forensics.found) return { forensics, text: '' }
  const [, ...args] = plan.forensics.argv
  const r = await exec(process.execPath, args, {
    cwd: REPO_ROOT,
    env,
    timeoutMs: FORENSICS_TIMEOUT_MS,
  })
  forensics.ran = r.code === 0 && !r.timedOut
  forensics.code = r.timedOut ? 'timeout' : r.code
  if (!forensics.ran) return { forensics, text: '' }
  const out = String(r.stdout ?? '').trim()
  if (!opts.json) return { forensics, text: out }
  try {
    forensics.summary = JSON.parse(out)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    forensics.ran = false
    forensics.code = 'unparseable_json'
  }
  return { forensics, text: '' }
}

export async function runProbe(opts, deps = {}) {
  const write = deps.write ?? (s => process.stdout.write(s))
  const env = ensureKovoTmpEnv(deps.env ?? process.env, opts.dryRun ? { mkdir: () => {} } : {})
  const plan = planProbe(opts, { ...deps, env })
  const exec = deps.exec ?? defaultExec
  if (opts.dryRun) {
    write(
      `${JSON.stringify({ ...redactProbePlan(plan), dryRun: true, exitCode: EXIT.PASS }, null, opts.json ? 0 : 2)}\n`,
    )
    return EXIT.PASS
  }
  // Both lanes need the warm-farm script (live scans with it; replay re-runs it): missing is infra (3).
  if (!opts.host && plan.steps.some(s => s.farmScriptFound === false))
    throw new InfraError(
      'warm_farm_script_missing: pass --foundry-dir <dir> containing scripts/warm-oss-farm.sh',
    )
  const topology = deps.topology ?? loadWarmFarmTopology({ env })
  const waitMs = SCAN_TIMEOUT_MS
  const hold = await holdFarmNodeSlot({ topology, node: opts.host, env, waitMs, ...deps.lease })
  if (!hold.held) throw new InfraError(`warm_farm_slot_unavailable: ${hold.reason}`)
  try {
    if (opts.host) return await runRemote(plan, opts, exec, env, write)
    return await runLocal(plan, opts, exec, env, write, deps)
  } finally {
    hold.release()
  }
}

async function runLocal(plan, opts, exec, env, write, deps) {
  mkdirSync(plan.outDir, { recursive: true, mode: 0o700 })
  const failures = []
  const steps = []
  for (const s of plan.steps) {
    if (s.action === 'copy') {
      mkdirSync(dirname(s.to), { recursive: true, mode: 0o700 })
      ;(deps.copy ?? copyFileSync)(s.from, s.to)
      steps.push({ id: s.id, code: 0 })
      continue
    }
    const [cmd, ...args] = s.argv
    const started = Date.now()
    const r = await exec(cmd === 'node' ? process.execPath : cmd, args, {
      cwd: REPO_ROOT,
      env,
      timeoutMs: s.timeoutMs,
    })
    steps.push({ id: s.id, code: r.code, timedOut: r.timedOut === true, ms: Date.now() - started })
    // Replay exits 1 on a scored regression and still writes its delta JSON; that is a verdict, not a crash.
    if (s.id === 'replay' && r.code === 1 && !r.timedOut && existsSync(plan.forensics.fallback))
      continue
    if (r.timedOut || r.code !== 0) {
      failures.push({
        step: s.id,
        code: r.timedOut ? 'timeout' : `exit_${r.code}`,
        stderr: lastStderrLine(r.stderr),
      })
      break
    }
  }
  const { forensics, text: forensicsText } = await runForensics(plan, opts, exec, env)
  const table = fallbackRows(plan)
  const { verdict, exitCode } = decideVerdict(plan, failures, table)
  const header = redactProbePlan(plan)
  const report = {
    schema: SCHEMA,
    app: plan.app,
    baseApp: plan.baseApp,
    kind: plan.kind,
    mode: plan.mode,
    host: plan.host,
    outDir: header.outDir,
    ...(plan.budgets ? { budgets: plan.budgets } : {}),
    verdict,
    exitCode,
    steps,
    failures,
    table,
    forensics,
  }
  if (opts.json) write(`${JSON.stringify(report)}\n`)
  else write(`${forensicsText ? `${forensicsText}\n` : ''}${renderTable(report)}\n`)
  return exitCode
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const err = deps.stderr ?? (s => process.stderr.write(s))
  try {
    return await runProbe(parseCli(argv, deps.env ?? process.env), deps)
  } catch (error) {
    const msg = String(error?.message ?? error).slice(0, 240) // kovo-cap: render:lane=stderr-diagnostic
    if (error instanceof UsageError || String(error?.code ?? '').startsWith('ERR_PARSE_ARGS')) {
      err(`rolling-app-probe: ${msg}\n${USAGE}\n`)
      return EXIT.USAGE
    }
    if (error instanceof InfraError) {
      err(`rolling-app-probe: ${msg}\n`)
      return EXIT.INFRA
    }
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main().then(code => {
    process.exitCode = code
  })
}
