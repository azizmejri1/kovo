#!/usr/bin/env node
/**
 * Coverage-factory daemon: bounded autonomous coverage-loop / gap-analysis cycles
 * (`scripts/lib/coverage-factory-cycle.mjs`) over an OSS corpus, one atomic JSON report per cycle.
 *
 *   node scripts/coverage-factory-daemon.mjs --corpus <corpus.json> --state-dir <dir> [--once] [--dry-run]
 *        [--max-cycles 1] [--interval-min 60] [--flash-budget-usd 8] [--json]
 *
 * Corpus (`kovo.coverage-factory-corpus/v1`; paths relative to the corpus file, re-read every cycle):
 *   { "schema", "manifest": <oss-corpus-manifest.json>, "groundTruth": <kovo.ground-truth/v2 ledger.jsonl>,
 *     "fingerprintLedger"?: <ledger.json> (default <state-dir>/fingerprint-ledger.json),
 *     "repos": [{ "slug": "owner/name", "sqlite"?: <recorded standalone Flash kovo.sqlite> }],
 *     "fixes"?: [{ "clusterId", "diffFile", "scorecardsFile", "fixBranch"? }] }
 * State dir: `cycles/<cycleId>.json` + `latest-cycle.json` (atomic, mode 600) and a single-writer
 * `daemon.lock`. `--dry-run` runs no scans / GC / audits and writes nothing (report on stdout only).
 * SIGTERM / SIGINT stop gracefully: the running cycle halts at its next step boundary, its report is written
 * with `status: "interrupted"`, and no further cycle starts. The Flash budget defaults to `$8.00/repo`
 * (ceiling `$10.00/repo`; above-ceiling values fail fast).
 * Exit: 0 ok | 1 bad input | 2 unreadable state / leak / lock held.
 */
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, writeSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { defaultCycleDeps, runCoverageFactoryCycle } from './lib/coverage-factory-cycle.mjs'
import { atomicWriteFile, fail, isObj } from './lib/fingerprint-ledger.mjs'
import { loadGroundTruthLedger } from './lib/ground-truth-schema.mjs'
import { loadManifest } from './lib/oss-corpus-manifest.mjs'

export const CORPUS_SCHEMA = 'kovo.coverage-factory-corpus/v1'
/** Daemon pacing (documented tool config): one cycle unless asked, hourly cadence, a week of hourly cycles max. */
export const DAEMON_LIMITS = Object.freeze({
  defaultMaxCycles: 1,
  maxCyclesCeiling: 168,
  defaultIntervalMin: 60,
  maxIntervalMin: 24 * 60,
})
const LOCK_FILE = 'daemon.lock'
const LATEST_FILE = 'latest-cycle.json'

const OPTIONS = {
  corpus: { type: 'string' },
  'state-dir': { type: 'string' },
  once: { type: 'boolean', default: false },
  'dry-run': { type: 'boolean', default: false },
  'max-cycles': { type: 'string' },
  'interval-min': { type: 'string' },
  'flash-budget-usd': { type: 'string' },
  json: { type: 'boolean', default: false },
}

function intFlag(raw, flag, fallback, max) {
  if (raw === undefined) return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > max)
    throw fail(`${flag} must be an integer in [1, ${max}]`)
  return n
}

function readJson(path, label) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    throw fail(`${label}: unreadable (${err.code ?? 'io_error'})`, 2)
  }
  try {
    return JSON.parse(text)
  } catch (err) {
    throw fail(`${label}: invalid JSON (${err.name})`, 2)
  }
}

/** Corpus file -> cycle opts (manifest, ground truth, repos, fix evidence loaded from disk). */
export function loadCorpus(corpusPath, stateDir) {
  const corpus = readJson(corpusPath, '--corpus')
  if (!isObj(corpus) || corpus.schema !== CORPUS_SCHEMA)
    throw fail(`--corpus: expected schema ${CORPUS_SCHEMA}`)
  const base = dirname(corpusPath)
  const at = (v, key) => {
    if (typeof v !== 'string' || !v) throw fail(`--corpus: ${key} must be a path`)
    return resolve(base, v)
  }
  const { records, rejected } = loadGroundTruthLedger(at(corpus.groundTruth, 'groundTruth'))
  if (rejected.length)
    throw fail('--corpus: ground-truth ledger has invalid lines (fix them first)', 2)
  const fixes = (Array.isArray(corpus.fixes) ? corpus.fixes : []).map((f, i) => {
    if (!isObj(f) || typeof f.clusterId !== 'string')
      throw fail(`--corpus: fixes[${i}] needs clusterId`)
    let diffText
    try {
      diffText = readFileSync(at(f.diffFile, `fixes[${i}].diffFile`), 'utf8')
    } catch (err) {
      throw fail(`--corpus: fixes[${i}].diffFile unreadable (${err.code ?? err.message})`, 2)
    }
    const scorecards = readJson(at(f.scorecardsFile, `fixes[${i}].scorecardsFile`), `fixes[${i}]`)
    return { clusterId: f.clusterId, diffText, scorecards, fixBranch: f.fixBranch }
  })
  const ledgerPath = corpus.fingerprintLedger
    ? at(corpus.fingerprintLedger, 'fingerprintLedger')
    : join(stateDir, 'fingerprint-ledger.json')
  return {
    manifest: loadManifest(at(corpus.manifest, 'manifest')),
    groundTruth: records,
    repos: (Array.isArray(corpus.repos) ? corpus.repos : []).map(r =>
      isObj(r) && typeof r.sqlite === 'string' ? { ...r, sqlite: resolve(base, r.sqlite) } : r,
    ),
    fixes,
    ledgerPath,
  }
}

const pidAlive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}

/** Single-writer lock on the state dir (a dead holder's lock is reclaimed). Returns a release fn. */
export function acquireStateLock(stateDir) {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  const path = join(stateDir, LOCK_FILE)
  for (let tries = 0; tries < 2; tries++) {
    try {
      const fd = openSync(path, 'wx', 0o600)
      writeSync(fd, `${process.pid}\n`)
      closeSync(fd)
      return () => rmSync(path, { force: true })
    } catch (err) {
      if (err.code !== 'EEXIST') throw fail(`state lock: ${err.code ?? 'io_error'}`, 2)
      const holder = Number.parseInt(readFileSync(path, 'utf8'), 10)
      if (Number.isInteger(holder) && holder !== process.pid && pidAlive(holder))
        throw fail('state lock held by a live coverage-factory daemon', 2)
      rmSync(path, { force: true })
    }
  }
  throw fail('state lock: could not acquire', 2)
}

export function writeCycleReport(stateDir, report) {
  const text = `${JSON.stringify(report, null, 2)}\n`
  atomicWriteFile(join(stateDir, 'cycles', `${report.cycleId}.json`), text)
  atomicWriteFile(join(stateDir, LATEST_FILE), text)
}

const sleep = (ms, signal) =>
  new Promise(done => {
    if (signal.aborted) return done()
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', () => (clearTimeout(timer), done()), { once: true })
  })

/**
 * Bounded cycle loop. opts: { corpusPath, stateDir, maxCycles, intervalMs, dryRun, flashBudgetUsd, signal,
 * onReport }. deps: cycle deps (merged over production defaults).
 */
export async function runDaemon(opts, deps = {}) {
  const reports = []
  const cycleDeps = { ...defaultCycleDeps(), ...deps }
  for (let i = 0; i < opts.maxCycles && !opts.signal.aborted; i++) {
    if (i > 0) await sleep(opts.intervalMs, opts.signal)
    if (opts.signal.aborted) break
    const cycleOpts = {
      ...loadCorpus(opts.corpusPath, opts.stateDir),
      dryRun: opts.dryRun,
      flashBudgetUsd: opts.flashBudgetUsd,
      signal: opts.signal,
    }
    const report = await runCoverageFactoryCycle(cycleOpts, cycleDeps)
    if (!opts.dryRun) writeCycleReport(opts.stateDir, report)
    reports.push(report)
    opts.onReport?.(report)
  }
  return { reports, stoppedBy: opts.signal.aborted ? 'signal' : 'max_cycles' }
}

function renderText(r) {
  const s = r.summary
  return (
    `coverage-factory ${r.cycleId}: ${r.status} quota=${r.quota?.tier ?? 'n/a'} ` +
    `paired=${s.reposPaired} auditsPaused=${s.auditsPaused} actionable=${s.actionableClusters} ` +
    `quarantined=${s.quarantinedClusters} dispatch=${s.dispatchPlanned}/${s.dispatchPaused} ` +
    `promoted=${s.promoted} rejected=${s.rejected} hardBlocked=${s.hardBlocked} ` +
    `cleanTwinFp=${s.cleanTwinFp ?? 'n/a'}\n`
  )
}

export async function main(
  argv = process.argv.slice(2),
  { out = s => process.stdout.write(s), deps = {}, proc = process } = {},
) {
  const controller = new AbortController()
  const stop = () => controller.abort()
  let release = null
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    if (!v.corpus || !v['state-dir']) throw fail('--corpus and --state-dir are required')
    const L = DAEMON_LIMITS
    const maxCycles = v.once
      ? 1
      : intFlag(v['max-cycles'], '--max-cycles', L.defaultMaxCycles, L.maxCyclesCeiling)
    const intervalMin = intFlag(
      v['interval-min'],
      '--interval-min',
      L.defaultIntervalMin,
      L.maxIntervalMin,
    )
    const usd = v['flash-budget-usd'] === undefined ? undefined : Number(v['flash-budget-usd'])
    if (usd !== undefined && !Number.isFinite(usd))
      throw fail('--flash-budget-usd must be a number')
    const stateDir = resolve(v['state-dir'])
    if (!v['dry-run']) release = acquireStateLock(stateDir)
    proc.on('SIGTERM', stop)
    proc.on('SIGINT', stop)
    const res = await runDaemon(
      {
        corpusPath: resolve(v.corpus),
        stateDir,
        maxCycles,
        intervalMs: intervalMin * 60_000,
        dryRun: v['dry-run'],
        flashBudgetUsd: usd,
        signal: controller.signal,
        onReport: r => out(v.json ? `${JSON.stringify(r)}\n` : renderText(r)),
      },
      deps,
    )
    if (!v.json)
      out(`coverage-factory: stopped (${res.stoppedBy}) after ${res.reports.length} cycle(s)\n`)
    return 0
  } catch (err) {
    process.stderr.write(`coverage-factory-daemon: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  } finally {
    proc.off('SIGTERM', stop)
    proc.off('SIGINT', stop)
    release?.()
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main()
}
