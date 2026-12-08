#!/usr/bin/env node
/**
 * warm-farm-cassette-replay: `$0`-LLM multi-app warm-farm cassette pack promoter + parallel replay harness.
 *
 *   node scripts/warm-farm-cassette-replay.mjs promote --runs-dir <dir> --pack-dir <dir>
 *        [--targets a,b,...] [--force] [--dry-run]
 *   node scripts/warm-farm-cassette-replay.mjs replay --pack-dir <dir> --farm-dir <dir> [--foundry-dir <dir>]
 *        [--kovo-repo <dir>] [--targets a,b,...] [--concurrency 4] [--out-dir <dir>]
 *        [--out <json>] [--no-reset] [--dry-run]
 *
 * `promote` pins live `--record-cassettes` output from `<runs-dir>/<app>/` into a secret-free pack:
 *   - allowlist: ONLY `*.jsonl` files that parse as Kovo V9 cassettes (`parseCassetteContent` from
 *     `src/server/engine/cassette.ts`: a `kovo-v9-cassette-v1` manifest line or >= 1 turn entry) are
 *     copied, flattened to `<pack-dir>/<app>/<rel__path>.jsonl`. Credentials, cookies, `kovo.sqlite`,
 *     logs, and every non-cassette file are never read into the pack; a cassette failing the
 *     production fail-closed `hasSecretLeak` scan aborts the whole promotion.
 *   - `<pack-dir>/manifest.json`: `schema`, `promotedAt`, `sourceSha`, and per target the cassette
 *     file count, byte size, and the baseline confirmed / top-rejection counts from
 *     `scripts/recall-death-map.mjs` over that target's run dir (read-only).
 *   - fails fast when a requested target has zero cassettes, or when `--pack-dir` is non-empty without
 *     `--force` (`--force` only replaces a dir that already holds a pack manifest).
 *
 * `replay` re-runs every pinned target in parallel (bounded by `--concurrency`) through the warm farm:
 *   `bash <foundry>/scripts/warm-oss-farm.sh scan [--reset] --target <app> [--variant clean]
 *        --farm-dir <dir> [--kovo-repo <dir>] --data-dir <out-dir>/llm/<target> --out-dir <out-dir>/scans/<target>
 *        --env KOVO_ALLOW_LOCAL_MODEL=1`
 *   (`<app>-twin` / `<app>-clean` scan the clean variant of `<app>`; the cassette is one exact file:
 *   `cassettes__<app>.jsonl`, else `<app>.jsonl`, else the target's only file). The cassette is served over
 *   the real `/v1/responses` SSE wire by a per-target Synth-LLM `replayCassettePolicy` listener on
 *   `127.0.0.1:0` (`scripts/lib/warm-farm-llm-replay.ts`): the farm's `scan --dry-run` plan supplies the
 *   `<origin:0>` binding, `--data-dir` is a throwaway `$0` profile source pointing at that listener (no
 *   real key; the retired `KOVO_LLM_CASSETTE_PLAYBACK` is never set), and the listener + data dir are torn
 *   down in `finally`. A scan that served zero cassette turns fails closed (`replay_llm_unserved`). The scan's
 *   `kovo.sqlite` (`WARM_FARM_SCAN` line `db` / `out_dir`, else `<scan-out>/data/kovo.sqlite`) is copied to
 *   `<out-dir>/<app>/`, then `recall-death-map` (`--runs-dir <out-dir>/<app> --json` semantics) is
 *   diffed against the manifest baseline: a Markdown delta table is printed and the structured JSON
 *   written to `--out`. `--dry-run` prints the redacted JSON plan only (no Docker, network or writes).
 *
 * Placement: each step carries its topology home node (scripts/lib/warm-farm-topology.mjs); on a pool node every
 * replay scan holds a renewable `warm-farm` slot lease and runs with KOVO_DOCKER_VERIFY_CONCURRENCY <= 4.
 * Exit: 0 pass, 1 regression (clean-twin FP > 0 or unknown, confirmed drop, scan failure, missing
 * replay DB; the scan's last stderr line is reported per target), 2 usage, 3 infra (warm-farm script
 * missing). Output holds counts, codes and `~`-relative
 * paths only: never bodies, probe strings, credentials, or URLs. Scratch defaults live under the Kovo
 * tmp dir (`resolveKovoTmpDir()`), never `/tmp`.
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync } from 'node:fs'
import { rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { hasSecretLeak, parseCassetteContent } from '../src/server/engine/cassette.ts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { mapBounded, parseFarmPlanOrigin, REPLAY_SCAN_ENV } from './lib/warm-farm-llm-replay.ts'
import { spawnBounded, startReplayLlm } from './lib/warm-farm-llm-replay.ts'
import { buildReport, discoverSqlite, sanitizeCode, SQLITE_NAME } from './recall-death-map.mjs'
import { homeNodeFor, loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'
import { scanEnvPairs, withFarmNodeLease } from './lib/warm-farm-placement.mjs'

export const SELF = fileURLToPath(import.meta.url)
export const REPO_ROOT = resolve(dirname(SELF), '..')
export const PACK_SCHEMA = 'kovo.warm-farm-cassette-pack/v1'
export const REPLAY_SCHEMA = 'kovo.warm-farm-cassette-replay/v1'
export const MANIFEST_NAME = 'manifest.json'
export const EXIT = Object.freeze({ PASS: 0, REGRESSION: 1, USAGE: 2, INFRA: 3 })
export const DEFAULT_CONCURRENCY = 4
export const FARM_SCRIPT_REL = join('scripts', 'warm-oss-farm.sh')
/** Finite ceilings (OOM / DoS guards); exceeding one fails loudly, never silently truncates. */
export const MAX_WALK_DEPTH = 4 // kovo-cap: physical:WARM_FARM_CASSETTE_WALK_DEPTH
export const MAX_CASSETTE_BYTES = 32 * 1024 * 1024 // kovo-cap: physical:WARM_FARM_CASSETTE_FILE_BYTES
export const MAX_CASSETTES_PER_TARGET = 256 // kovo-cap: physical:WARM_FARM_CASSETTES_PER_TARGET
export const MAX_CONCURRENCY = 16 // kovo-cap: physical:WARM_FARM_REPLAY_PARALLELISM
export const SCAN_TIMEOUT_MS = 15 * 60_000 // kovo-cap: physical:WARM_FARM_REPLAY_SCAN_WALL_CLOCK
export const STDOUT_CAP_BYTES = 4 * 1024 * 1024 // kovo-cap: physical:WARM_FARM_REPLAY_STDOUT_BYTES
export const STDERR_TAIL_BYTES = 64 * 1024 // kovo-cap: physical:WARM_FARM_REPLAY_STDERR_TAIL_BYTES

export const USAGE = `usage:
  node scripts/warm-farm-cassette-replay.mjs promote --runs-dir <dir> --pack-dir <dir> [--targets a,b] [--force] [--dry-run]
  node scripts/warm-farm-cassette-replay.mjs replay --pack-dir <dir> --farm-dir <dir> [--foundry-dir <dir>]
       [--kovo-repo <dir>] [--targets a,b] [--concurrency ${DEFAULT_CONCURRENCY}] [--out-dir <dir>]
       [--out <json>] [--no-reset] [--dry-run]`

export class UsageError extends Error {}
export class InfraError extends Error {}

/** Runtime artifact trees beside `cassettes/` (deep session/artifact dirs); never cassette sources. */
const NON_CASSETTE_DIRS = new Set([
  'data',
  'agent-sessions',
  'artifacts',
  'credentials',
  'node_modules',
])
const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const TWIN_SUFFIX_RE = /-(?:twin|clean)$/
const expandHome = p => (p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p)
const absDir = p => resolve(expandHome(p))

/** `~`-relative display path: plans and reports never carry the user's home dir verbatim. */
export function redactPath(p, home = homedir()) {
  if (typeof p !== 'string') return p
  return p === home ? '~' : p.startsWith(`${home}/`) ? `~${p.slice(home.length)}` : p
}

/** Clean twins are scanned as `<app>-twin` (warm farm `--twin`) or `<app>-clean`; any confirm is an FP. */
export const isCleanTwin = target => TWIN_SUFFIX_RE.test(target)
/** Twin polarity for scoring: target suffix, or the pack entry's `kind` / `variant` / `cleanTwin` marker. */
export const isCleanTwinTarget = (target, entry) =>
  isCleanTwin(target) ||
  entry?.kind === 'clean_twin' ||
  entry?.variant === 'clean' ||
  entry?.cleanTwin === true

function parseTargets(raw) {
  if (raw === undefined) return null
  const list = [
    ...new Set(
      String(raw)
        .split(',')
        .map(s => s.trim())
        .filter(Boolean),
    ),
  ]
  if (!list.length) throw new UsageError('--targets needs at least one name')
  for (const t of list)
    if (!TARGET_RE.test(t)) throw new UsageError(`invalid target name: ${sanitizeCode(t)}`)
  return list
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export function parseCli(argv) {
  const [command, ...rest] = argv
  if (command !== 'promote' && command !== 'replay')
    throw new UsageError('first argument must be promote | replay')
  const { values } = parseArgs({
    args: rest,
    strict: true,
    allowPositionals: false,
    allowNegative: true,
    options: {
      'runs-dir': { type: 'string' },
      'pack-dir': { type: 'string' },
      'farm-dir': { type: 'string' },
      'foundry-dir': { type: 'string' },
      'kovo-repo': { type: 'string' },
      'out-dir': { type: 'string' },
      out: { type: 'string' },
      targets: { type: 'string' },
      concurrency: { type: 'string' },
      reset: { type: 'boolean', default: true },
      force: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
    },
  })
  if (!values['pack-dir']) throw new UsageError('--pack-dir <dir> is required')
  const targets = parseTargets(values.targets)
  const dryRun = values['dry-run'] === true
  if (command === 'promote') {
    if (!values['runs-dir']) throw new UsageError('promote: --runs-dir <dir> is required')
    for (const k of ['farm-dir', 'foundry-dir', 'kovo-repo', 'out-dir', 'out', 'concurrency'])
      if (values[k] !== undefined) throw new UsageError(`promote does not accept --${k}`)
    return {
      command,
      runsDir: absDir(values['runs-dir']),
      packDir: absDir(values['pack-dir']),
      targets,
      force: values.force === true,
      dryRun,
    }
  }
  if (!values['farm-dir']) throw new UsageError('replay: --farm-dir <dir> is required')
  if (values['runs-dir'] !== undefined || values.force !== undefined)
    throw new UsageError('replay does not accept --runs-dir / --force')
  const concurrency =
    values.concurrency === undefined ? DEFAULT_CONCURRENCY : Number(values.concurrency)
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > MAX_CONCURRENCY)
    throw new UsageError(`--concurrency must be an integer in [1, ${MAX_CONCURRENCY}]`)
  const opt = k => (values[k] === undefined ? null : absDir(values[k]))
  return {
    command,
    packDir: absDir(values['pack-dir']),
    farmDir: absDir(values['farm-dir']),
    foundryDir: opt('foundry-dir'),
    kovoRepo: opt('kovo-repo'),
    outDir: opt('out-dir'),
    out: values.out === undefined ? null : resolve(expandHome(values.out)),
    targets,
    concurrency,
    reset: values.reset !== false,
    dryRun,
  }
}

// ---------------------------------------------------------------------------------------------
// promote
// ---------------------------------------------------------------------------------------------

const isDir = p => existsSync(p) && statSync(p).isDirectory()
const flatName = rel =>
  rel
    .split(/[\\/]/)
    .map(s => s.replace(/[^A-Za-z0-9_.-]+/g, '-'))
    .join('__')

/**
 * Allowlisted cassette discovery under one target dir: `*.jsonl` that parse as V9 cassettes.
 * Everything else (sqlite, logs, credentials, cookies, json reports) is skipped without being read.
 * `<targetDir>/cassettes/` wins when present; fallback walks skip `NON_CASSETTE_DIRS`.
 */
export function discoverCassettes(targetDir) {
  const found = []
  const skipped = { nonCassetteJsonl: 0, otherFiles: 0 }
  const walk = (dir, depth) => {
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : 1,
    )) {
      if (e.name.startsWith('.')) continue
      const p = join(dir, e.name)
      if (e.isDirectory()) {
        if (NON_CASSETTE_DIRS.has(e.name)) continue
        if (depth >= MAX_WALK_DEPTH)
          throw new UsageError(`cassette_walk_depth_exceeded: ${basename(targetDir)}`)
        walk(p, depth + 1)
        continue
      }
      if (!e.isFile() || !e.name.endsWith('.jsonl')) {
        skipped.otherFiles++
        continue
      }
      const bytes = statSync(p).size
      if (bytes > MAX_CASSETTE_BYTES)
        throw new UsageError(`cassette_too_large: ${basename(targetDir)}/${flatName(e.name)}`)
      const raw = readFileSync(p, 'utf8')
      let parsed
      try {
        parsed = parseCassetteContent(raw)
      } catch (err) {
        if (!(err instanceof SyntaxError)) throw err
        skipped.nonCassetteJsonl++
        continue
      }
      if (!parsed.manifest && parsed.entries.length === 0) {
        skipped.nonCassetteJsonl++
        continue
      }
      const rel = relative(targetDir, p)
      if (hasSecretLeak(raw))
        throw new UsageError(`cassette_secret_leak: ${basename(targetDir)}/${flatName(rel)}`)
      if (found.length >= MAX_CASSETTES_PER_TARGET)
        throw new UsageError(
          `too_many_cassettes: ${basename(targetDir)} > ${MAX_CASSETTES_PER_TARGET}`,
        )
      found.push({ src: p, name: flatName(rel), bytes, turns: parsed.entries.length })
    }
  }
  // Prefer the canonical `--record-cassettes` dir so sibling `data/` trees are never walked.
  const cassetteDir = join(targetDir, 'cassettes')
  if (isDir(cassetteDir)) walk(cassetteDir, 1)
  else walk(targetDir, 0)
  const names = new Set()
  for (const f of found) {
    if (names.has(f.name))
      throw new UsageError(`cassette_name_collision: ${basename(targetDir)}/${f.name}`)
    names.add(f.name)
  }
  return { found, skipped }
}

/** Merge every `recall-death-map` target under `dir` into one secret-free baseline (null if no DB). */
export async function deathMapMetrics(dir) {
  if (!isDir(dir) || discoverSqlite(dir).found.length === 0) return null
  const report = await buildReport({ runsDir: dir })
  const rejections = new Map()
  let confirmed = 0
  for (const t of report.targets) {
    confirmed += t.confirmed
    for (const r of t.top3Rejections)
      rejections.set(r.reasonCode, (rejections.get(r.reasonCode) ?? 0) + r.count)
  }
  const top = [...rejections.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .map(([reasonCode, count]) => ({ reasonCode, count }))
  return {
    confirmed,
    rejectedTop: top.reduce((a, r) => a + r.count, 0),
    rejections: top,
    sqliteCount: report.targets.length,
  }
}

function defaultReadSha() {
  const r = spawnSync('git', ['-C', REPO_ROOT, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && /^[0-9a-f]{40,64}$/.test(sha) ? sha : null
}

export async function planPromote(opts, deps = {}) {
  if (!isDir(opts.runsDir)) throw new UsageError(`runs_dir_not_found: ${basename(opts.runsDir)}`)
  const requested = opts.targets
  const candidates =
    requested ??
    readdirSync(opts.runsDir, { withFileTypes: true })
      .filter(e => e.isDirectory() && !e.name.startsWith('.') && TARGET_RE.test(e.name))
      .map(e => e.name)
      .sort()
  const targets = []
  for (const name of candidates) {
    const dir = join(opts.runsDir, name)
    if (!isDir(dir)) throw new UsageError(`target_dir_not_found: ${name}`)
    const { found, skipped } = discoverCassettes(dir)
    if (!found.length) {
      if (requested) throw new UsageError(`no_cassettes_for_target: ${name}`)
      continue
    }
    const baseline = await (deps.deathMap ?? deathMapMetrics)(dir)
    targets.push({ name, dir, files: found, skipped, baseline })
  }
  if (!targets.length)
    throw new UsageError('no_cassettes_found: no target dir holds a cassette .jsonl')
  if (existsSync(opts.packDir) && readdirSync(opts.packDir).length > 0) {
    if (!opts.force)
      throw new UsageError('pack_dir_not_empty: pass --force to replace an existing pack')
    if (!existsSync(join(opts.packDir, MANIFEST_NAME)))
      throw new UsageError(
        'pack_dir_not_a_pack: refusing --force on a dir without a pack manifest.json',
      )
  }
  const manifest = {
    schema: PACK_SCHEMA,
    promotedAt: (deps.now ?? (() => new Date()))().toISOString(),
    sourceSha: (deps.readSha ?? defaultReadSha)(),
    targets: Object.fromEntries(
      targets.map(t => [
        t.name,
        {
          kind: isCleanTwin(t.name) ? 'clean_twin' : 'vuln',
          cassetteFiles: t.files.length,
          bytes: t.files.reduce((a, f) => a + f.bytes, 0),
          turns: t.files.reduce((a, f) => a + f.turns, 0),
          files: t.files.map(f => f.name),
          baseline: t.baseline,
        },
      ]),
    ),
  }
  return { targets, manifest }
}

export async function runPromote(opts, deps = {}) {
  const write = deps.write ?? (s => process.stdout.write(s))
  const { targets, manifest } = await planPromote(opts, deps)
  if (opts.dryRun) {
    const plan = {
      command: 'promote',
      dryRun: true,
      packDir: redactPath(opts.packDir),
      copies: targets.flatMap(t =>
        t.files.map(f => ({ target: t.name, file: f.name, bytes: f.bytes })),
      ),
      skipped: Object.fromEntries(targets.map(t => [t.name, t.skipped])),
      manifest,
    }
    write(`${JSON.stringify(plan, null, 2)}\n`)
    return EXIT.PASS
  }
  // Stage beside the destination, then swap: a failed copy never leaves a half-written pack.
  const stage = `${opts.packDir}.staging-${process.pid}`
  rmSync(stage, { recursive: true, force: true })
  mkdirSync(stage, { recursive: true, mode: 0o700 })
  try {
    for (const t of targets) {
      mkdirSync(join(stage, t.name), { recursive: true, mode: 0o700 })
      for (const f of t.files) copyFileSync(f.src, join(stage, t.name, f.name))
    }
    writeFileSync(join(stage, MANIFEST_NAME), `${JSON.stringify(manifest, null, 2)}\n`, {
      mode: 0o600,
    })
    rmSync(opts.packDir, { recursive: true, force: true })
    mkdirSync(dirname(opts.packDir), { recursive: true })
    renameSync(stage, opts.packDir)
  } catch (err) {
    rmSync(stage, { recursive: true, force: true })
    throw err
  }
  const n = targets.reduce((a, t) => a + t.files.length, 0)
  write(
    `WARM_FARM_CASSETTE_PACK: promoted ${n} cassette(s) for ${targets.length} target(s) -> ${redactPath(opts.packDir)}\n`,
  )
  return EXIT.PASS
}

// ---------------------------------------------------------------------------------------------
// replay
// ---------------------------------------------------------------------------------------------

export function readManifest(packDir) {
  const p = join(packDir, MANIFEST_NAME)
  if (!existsSync(p)) throw new UsageError('pack_manifest_missing: run promote first')
  const m = JSON.parse(readFileSync(p, 'utf8'))
  if (m?.schema !== PACK_SCHEMA || !m.targets || typeof m.targets !== 'object')
    throw new UsageError(`pack_manifest_schema_mismatch: expected ${PACK_SCHEMA}`)
  return m
}

/** First existing warm-farm script: --foundry-dir, $KOVO_WARM_FARM_SCRIPT, <repo>/foundry, ~/foundry. */
export function resolveFarmScript(opts, env = process.env) {
  const candidates = opts.foundryDir
    ? [join(opts.foundryDir, FARM_SCRIPT_REL)]
    : [
        ...(env.KOVO_WARM_FARM_SCRIPT ? [absDir(env.KOVO_WARM_FARM_SCRIPT)] : []),
        join(REPO_ROOT, 'foundry', FARM_SCRIPT_REL),
        join(homedir(), 'foundry', FARM_SCRIPT_REL),
      ]
  return { script: candidates.find(c => existsSync(c)) ?? null, candidates }
}

/**
 * The one cassette file Synth-LLM replays for a pinned target (`replayCassettePolicy` takes a single
 * file): `cassettes__<app>.jsonl` (promoted `--record-cassettes` output), else `<app>.jsonl`, else the
 * target's only file.
 */
export function resolvePackCassette(packDir, target, files) {
  const app = target.replace(TWIN_SUFFIX_RE, '')
  const list = Array.isArray(files) ? files : []
  const pick =
    [`cassettes__${app}.jsonl`, `${app}.jsonl`].find(f => list.includes(f)) ??
    (list.length === 1 ? list[0] : null)
  if (!pick) throw new UsageError(`pack_cassette_ambiguous: ${target} (${list.length} files)`)
  const file = join(packDir, target, pick)
  if (!existsSync(file)) throw new UsageError(`pack_cassette_missing: ${target}/${flatName(pick)}`)
  return file
}

/**
 * Exact warm-farm scan argv (only flags `warm-oss-farm.sh scan` accepts; `<app>-twin` -> `--variant clean`).
 * `dataDir` is the throwaway Synth-LLM replay profile source; never `--playback-cassettes`.
 */
export function buildScanArgv(step) {
  const { farmScript, farmDir, kovoRepo, dataDir, scanOutDir, target, reset } = step
  const twin = isCleanTwin(target)
  return [
    'bash',
    farmScript,
    'scan',
    ...(reset ? ['--reset'] : []),
    '--target',
    target.replace(TWIN_SUFFIX_RE, ''),
    ...(twin ? ['--variant', 'clean'] : []),
    '--farm-dir',
    farmDir,
    ...(kovoRepo ? ['--kovo-repo', kovoRepo] : []),
    '--data-dir',
    dataDir,
    '--out-dir',
    scanOutDir,
    ...[...REPLAY_SCAN_ENV, ...(step.envPairs ?? [])].flatMap(kv => ['--env', kv]),
  ]
}

export function planReplay(opts, deps = {}) {
  const env = deps.env ?? process.env
  const manifest = readManifest(opts.packDir)
  const pinned = Object.keys(manifest.targets).sort()
  const targets = opts.targets ?? pinned
  for (const t of targets) {
    if (!pinned.includes(t)) throw new UsageError(`target_not_in_pack: ${t}`)
    if (!isDir(join(opts.packDir, t))) throw new UsageError(`pack_target_dir_missing: ${t}`)
  }
  const outDir =
    opts.outDir ??
    join(
      resolveKovoTmpDir(env, opts.dryRun ? { mkdir: () => {} } : {}),
      'warm-farm-cassette-replay',
      (deps.now ?? (() => new Date()))().toISOString().replace(/[:.]/g, '-'),
    )
  const { script, candidates } = resolveFarmScript(opts, env)
  const farmScript = script ?? candidates[0]
  const [topology, envPairs] = [deps.topology ?? loadWarmFarmTopology({ env }), scanEnvPairs(env)]
  const steps = targets.map(target => {
    const scanOutDir = join(outDir, 'scans', target)
    const cassette = resolvePackCassette(opts.packDir, target, manifest.targets[target]?.files)
    const dataDir = join(outDir, 'llm', target)
    const argv = buildScanArgv({ ...opts, farmScript, scanOutDir, dataDir, target, envPairs })
    const kind = isCleanTwin(target) ? 'clean_twin' : 'vuln'
    const runDir = join(outDir, target)
    const fallbackDb = join(scanOutDir, 'data', SQLITE_NAME)
    const node = homeNodeFor(topology, target)
    return { target, kind, node, argv, cassette, dataDir, runDir, fallbackDb }
  })
  return {
    manifest,
    farmScript,
    farmScriptFound: script !== null,
    outDir,
    out: opts.out ?? join(outDir, 'replay-delta.json'),
    cwd: opts.kovoRepo ?? REPO_ROOT,
    concurrency: Math.min(opts.concurrency, steps.length),
    topology,
    steps,
  }
}

const DEATH_MAP_ARGV = Object.freeze(['node', 'scripts/recall-death-map.mjs', '--runs-dir'])
/** Secret-free, `~`-relative JSON view of a replay plan (dry-run output). */
export function redactPlan(plan, opts) {
  const r = p => redactPath(p)
  return {
    command: 'replay',
    dryRun: true,
    packDir: r(opts.packDir),
    farmScript: r(plan.farmScript),
    farmScriptFound: plan.farmScriptFound,
    reset: opts.reset,
    concurrency: plan.concurrency,
    cwd: r(plan.cwd),
    outDir: r(plan.outDir),
    out: r(plan.out),
    deathMap: plan.steps.map(s => [...DEATH_MAP_ARGV, r(s.runDir), '--json']),
    steps: plan.steps.map(s => ({
      target: s.target,
      kind: s.kind,
      node: s.node,
      argv: s.argv.map(r),
      llm: { policy: 'replayCassettePolicy', wire: '/v1/responses SSE', cassette: r(s.cassette) },
      runDir: r(s.runDir),
      fallbackDb: r(s.fallbackDb),
      baselineConfirmed: plan.manifest.targets[s.target]?.baseline?.confirmed ?? null,
    })),
  }
}

/** Bounded detached child runner (group SIGKILL on timeout); the caps above stay authoritative here. */
export const defaultExec = (cmd, args, { cwd, env, timeoutMs } = {}) =>
  spawnBounded(cmd, args, {
    cwd,
    env,
    timeoutMs: timeoutMs ?? SCAN_TIMEOUT_MS,
    stdoutCapBytes: STDOUT_CAP_BYTES,
    stderrTailBytes: STDERR_TAIL_BYTES,
  })

const safeAbs = p =>
  typeof p === 'string' && p && !p.split('/').includes('..') ? expandHome(p) : null

/**
 * Last JSON object line of the farm scan's stdout (bare or `WARM_FARM_SCAN {...}`), whitelisted to the
 * replay DB path only: `db`, else `<out_dir>/data/kovo.sqlite`.
 */
export function parseScanDb(stdout) {
  for (const raw of String(stdout ?? '')
    .trim()
    .split('\n')
    .reverse()) {
    const line = raw.trim().replace(/^WARM_FARM_SCAN\s+/, '')
    if (!line.startsWith('{')) continue
    try {
      const j = JSON.parse(line)
      if (!j || typeof j !== 'object' || Array.isArray(j)) continue
      const out = safeAbs(j.out_dir)
      return safeAbs(j.db) ?? (out ? join(out, 'data', SQLITE_NAME) : null)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
    }
  }
  return null
}

/** Last non-empty stderr line, `~`-redacted; dropped (never echoed) when it trips the secret scanner. */
export function lastStderrLine(stderr) {
  const line = String(stderr ?? '')
    .trim()
    .split('\n')
    .pop()
    ?.trim()
  if (!line || hasSecretLeak(line)) return null
  return line.split(homedir()).join('~').slice(0, 240) // kovo-cap: render:lane=stderr-diagnostic
}

/** Farm dry-run (origin) -> Synth-LLM replay listener + `$0` profile source -> scan; listener torn down in `finally`. */
async function replayOne(step, plan, exec, env, startLlm) {
  const execOpts = { cwd: plan.cwd, env, timeoutMs: SCAN_TIMEOUT_MS }
  const fail = (failure, stderr) => ({
    target: step.target,
    failure,
    stderr: lastStderrLine(stderr),
  })
  const dry = await exec(step.argv[0], [...step.argv.slice(1), '--dry-run'], execOpts)
  const origin = dry.code === 0 && !dry.timedOut ? parseFarmPlanOrigin(dry.stdout) : null
  if (!origin) return fail('scan_origin_unresolved', dry.stderr)
  let llm
  try {
    llm = await startLlm({ cassette: step.cassette, origins: [origin], dataDir: step.dataDir })
  } catch (error) {
    return fail('replay_llm_start_failed', String(error?.message ?? error))
  }
  try {
    const r = await exec(step.argv[0], step.argv.slice(1), execOpts)
    if (r.timedOut) return fail('scan_timeout', r.stderr)
    if (r.code !== 0) return fail(`scan_exit_${Number(r.code) || 1}`, r.stderr)
    const wire = llm.telemetry()
    if (wire.secretLeaksDetected > 0) return fail('replay_llm_secret_leak', null)
    if (wire.served === 0) return fail('replay_llm_unserved', r.stderr)
    const db = [parseScanDb(r.stdout), step.fallbackDb].find(p => p && existsSync(p))
    if (!db) return { target: step.target, failure: 'replay_db_missing', wire }
    mkdirSync(step.runDir, { recursive: true, mode: 0o700 })
    copyFileSync(db, join(step.runDir, SQLITE_NAME))
    return { target: step.target, failure: null, wire }
  } finally {
    await llm.close()
  }
}

/**
 * Pure before/after scorer. Per target: confirmed lift, top-rejection drop, and fail-closed verdicts
 * (`twin_fp` when a clean twin confirms anything or is unknown, `fp_cleared` when a clean twin drops
 * to 0 confirms, `regression` on a vuln-target confirmed drop,
 * `scan_failed` / `replay_missing` when the replay produced no metrics). Exit 1 on any failure.
 */
export function scoreDelta(manifest, after, scanFailures = {}, scanStderr = {}) {
  const rows = []
  for (const target of Object.keys(after).sort()) {
    const base = manifest.targets?.[target]?.baseline ?? null
    const now = after[target]
    const twin = isCleanTwinTarget(target, manifest.targets?.[target])
    const row = {
      target,
      kind: twin ? 'clean_twin' : 'vuln',
      confirmedBefore: base?.confirmed ?? null,
      confirmedAfter: now?.confirmed ?? null,
      confirmedDelta: null,
      rejectedBefore: base?.rejectedTop ?? null,
      rejectedAfter: now?.rejectedTop ?? null,
      rejectedDelta: null,
      rejectionDeltas: [],
      status: 'flat',
    }
    if (row.confirmedBefore !== null && row.confirmedAfter !== null)
      row.confirmedDelta = row.confirmedAfter - row.confirmedBefore
    if (row.rejectedBefore !== null && row.rejectedAfter !== null)
      row.rejectedDelta = row.rejectedAfter - row.rejectedBefore
    const codes = new Map()
    for (const r of base?.rejections ?? []) codes.set(r.reasonCode, [r.count, 0])
    for (const r of now?.rejections ?? [])
      codes.set(r.reasonCode, [codes.get(r.reasonCode)?.[0] ?? 0, r.count])
    row.rejectionDeltas = [...codes.entries()]
      .map(([reasonCode, [before, afterCount]]) => ({
        reasonCode,
        before,
        after: afterCount,
        delta: afterCount - before,
      }))
      .filter(d => d.delta !== 0)
      .sort((a, b) => a.delta - b.delta || (a.reasonCode < b.reasonCode ? -1 : 1))
    if (scanFailures[target]) row.status = 'scan_failed'
    else if (now === null || now === undefined) row.status = 'replay_missing'
    else if (twin && row.confirmedAfter !== 0) row.status = 'twin_fp'
    else if (row.confirmedBefore === null) row.status = 'no_baseline'
    // Inverted polarity: a clean-twin confirm drop (e.g. 1 -> 0) is an FP cleared, never a regression.
    else if (twin) row.status = row.confirmedDelta < 0 ? 'fp_cleared' : 'flat'
    else if (row.confirmedDelta < 0) row.status = 'regression'
    else if (row.confirmedDelta > 0) row.status = 'lift'
    if (scanFailures[target]) row.failure = sanitizeCode(scanFailures[target])
    if (scanFailures[target] && scanStderr[target]) row.stderr = scanStderr[target]
    rows.push(row)
  }
  const failing = new Set(['scan_failed', 'replay_missing', 'twin_fp', 'regression'])
  const sum = key => rows.reduce((a, r) => a + (r[key] ?? 0), 0)
  const vuln = rows.filter(r => r.kind === 'vuln') // twin drops are FP fixes, not lost recall
  const failures = rows.filter(r => failing.has(r.status)).map(r => `${r.target}:${r.status}`)
  return {
    targets: rows,
    totals: {
      confirmedBefore: sum('confirmedBefore'),
      confirmedAfter: sum('confirmedAfter'),
      confirmedLift: vuln.reduce((a, r) => a + (r.confirmedDelta ?? 0), 0),
      rejectedDelta: sum('rejectedDelta'),
      cleanTwinFp: rows.filter(r => r.status === 'twin_fp').length,
      cleanTwinFpCleared: rows.filter(r => r.status === 'fp_cleared').length,
    },
    failures,
    verdict: failures.length ? 'REGRESSION' : 'PASS',
    exitCode: failures.length ? EXIT.REGRESSION : EXIT.PASS,
  }
}

const cell = v => (v === null || v === undefined ? '-' : String(v))
const signed = v => (v === null || v === undefined ? '-' : v > 0 ? `+${v}` : String(v))

export function renderDeltaMarkdown(score) {
  const lines = [
    `### Warm-farm cassette replay delta (${score.targets.length} targets, $0 LLM) — ${score.verdict}`,
    '',
    '| target | kind | confirmed | Δconf | top rejections | Δrej | top Δ reasons | status |',
    '|---|---|---|---|---|---|---|---|',
  ]
  for (const r of score.targets) {
    const reasons =
      r.rejectionDeltas
        .slice(0, 3)
        .map(d => `${d.reasonCode}:${signed(d.delta)}`)
        .join(' ') || '-' // kovo-cap: render:lane=delta-table
    lines.push(
      `| ${r.target} | ${r.kind} | ${cell(r.confirmedBefore)}→${cell(r.confirmedAfter)} | ${signed(r.confirmedDelta)} | ` +
        `${cell(r.rejectedBefore)}→${cell(r.rejectedAfter)} | ${signed(r.rejectedDelta)} | ${reasons} | ${r.status} |`,
    )
  }
  const t = score.totals
  lines.push(
    '',
    `- totals: confirmed ${t.confirmedBefore}→${t.confirmedAfter} (${signed(t.confirmedLift)}), ` +
      `top-rejections Δ ${signed(t.rejectedDelta)}, clean-twin FP targets ${t.cleanTwinFp}`,
  )
  if (score.failures.length) lines.push(`- failures: ${score.failures.join(', ')}`)
  for (const r of score.targets)
    if (r.failure)
      lines.push(`- ${r.target}: ${r.failure}${r.stderr ? ` — stderr: ${r.stderr}` : ''}`)
  return lines.join('\n')
}

export async function runReplay(opts, deps = {}) {
  const write = deps.write ?? (s => process.stdout.write(s))
  const env = deps.env ?? process.env
  const plan = planReplay(opts, deps)
  if (opts.dryRun) {
    write(`${JSON.stringify(redactPlan(plan, opts), null, 2)}\n`)
    return EXIT.PASS
  }
  if (!plan.farmScriptFound)
    throw new InfraError(
      `warm_farm_script_missing: pass --foundry-dir <dir> containing ${FARM_SCRIPT_REL}`,
    )
  mkdirSync(plan.outDir, { recursive: true, mode: 0o700 })
  const exec = deps.exec ?? defaultExec
  const lease = { topology: plan.topology, env, waitMs: SCAN_TIMEOUT_MS, leaseOpts: deps.leaseOpts }
  const results = await mapBounded(plan.steps, plan.concurrency, async step => {
    const run = () => replayOne(step, plan, exec, env, deps.startReplayLlm ?? startReplayLlm)
    const r = await withFarmNodeLease(lease, run)
    return r.placed ? r.value : { target: step.target, failure: `slot_${r.reason}`, stderr: null }
  })
  const llmWire = Object.fromEntries(results.filter(r => r.wire).map(r => [r.target, r.wire]))
  const failed = results.filter(r => r.failure)
  const scanFailures = Object.fromEntries(failed.map(r => [r.target, r.failure]))
  const scanStderr = Object.fromEntries(failed.map(r => [r.target, r.stderr]))
  const after = {}
  for (const step of plan.steps)
    after[step.target] = scanFailures[step.target]
      ? null
      : await (deps.deathMap ?? deathMapMetrics)(step.runDir)
  const score = scoreDelta(plan.manifest, after, scanFailures, scanStderr)
  const report = {
    schema: REPLAY_SCHEMA,
    packSchema: plan.manifest.schema,
    packSourceSha: plan.manifest.sourceSha ?? null,
    replayedAt: (deps.now ?? (() => new Date()))().toISOString(),
    reset: opts.reset,
    concurrency: plan.concurrency,
    llmWire,
    ...score,
  }
  mkdirSync(dirname(plan.out), { recursive: true })
  writeFileSync(plan.out, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
  write(`${renderDeltaMarkdown(score)}\n- json: ${redactPath(plan.out)}\n`)
  return score.exitCode
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const err = deps.stderr ?? (s => process.stderr.write(s))
  try {
    const opts = parseCli(argv)
    return opts.command === 'promote' ? await runPromote(opts, deps) : await runReplay(opts, deps)
  } catch (error) {
    const msg = String(error?.message ?? error).slice(0, 240) // kovo-cap: render:lane=stderr-diagnostic
    if (error instanceof UsageError || String(error?.code ?? '').startsWith('ERR_PARSE_ARGS')) {
      err(`warm-farm-cassette-replay: ${msg}\n${USAGE}\n`)
      return EXIT.USAGE
    }
    if (error instanceof InfraError) {
      err(`warm-farm-cassette-replay: ${msg}\n`)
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
