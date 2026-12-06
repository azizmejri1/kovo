#!/usr/bin/env node
/**
 * recall-ladder: 60-second `$0`-LLM 5-stage recall ladder across every warm-farm vuln + clean-twin case.
 *
 *   node scripts/recall-ladder.mjs (--ub-json <path> | --farm-dir <dir> [--repo <dir>])
 *        [--runs-dir <dir>] [--baseline-json <scorecard.json>] [--out <path>] [--json | --markdown]
 *
 * Stage 1-4 come from the `scripts/oracle-upper-bound.ts` scorecard (`--ub-json`, or a fresh
 * `--mode farm --verifier stub` run when only `--farm-dir` is given); Stage 5 (`S5:flash_confirm`) comes
 * from `scripts/recall-death-map.mjs` `buildReport` over `--runs-dir`. Projection lives in
 * `scripts/lib/recall-ladder-helpers.mjs` (shared with the shadow sentinel). Output is secret-free codes only.
 * Exit: 0 clean (cleanTwinFp === 0, no s4Ceiling drop vs baseline), 1 regression, 2 usage, 3 infra.
 */
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import {
  buildLadder,
  ladderRegression,
  renderLadderMarkdown,
} from './lib/recall-ladder-helpers.mjs'
import { buildReport } from './recall-death-map.mjs'
import {
  defaultExec,
  plannedCommands,
  UPPER_BOUND_TIMEOUT_MS,
} from './shadow-warm-farm-sentinel.mjs'

export const EXIT = Object.freeze({ OK: 0, REGRESSION: 1, USAGE: 2, INFRA: 3 })
const USAGE = `usage: node scripts/recall-ladder.mjs (--ub-json <path> | --farm-dir <dir> [--repo <dir>])
       [--runs-dir <dir>] [--baseline-json <path>] [--out <path>] [--json | --markdown]`

export class UsageError extends Error {}

const expandHome = p => (p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p)
const abs = p => (p ? resolve(expandHome(p)) : null)
const isDir = p => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

export function parseCli(argv) {
  const { values } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: false,
    options: {
      'ub-json': { type: 'string' },
      'farm-dir': { type: 'string' },
      repo: { type: 'string' },
      'runs-dir': { type: 'string' },
      'baseline-json': { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
      markdown: { type: 'boolean' },
    },
  })
  if (!values['ub-json'] && !values['farm-dir'])
    throw new UsageError('pass --ub-json <path> or --farm-dir <dir>')
  if (values.json && values.markdown) throw new UsageError('pass only one of --json / --markdown')
  return {
    ubJson: abs(values['ub-json']),
    farmDir: abs(values['farm-dir']),
    repo: abs(values.repo) ?? process.cwd(),
    runsDir: abs(values['runs-dir']),
    baselineJson: abs(values['baseline-json']),
    out: abs(values.out),
    format: values.json ? 'json' : 'markdown',
  }
}

const readJson = (path, what) => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    throw new UsageError(`${what}_unreadable`)
  }
}

/** Fresh `oracle-upper-bound --mode farm --verifier stub` run (scratch under the Kovo tmp dir). */
export async function runUpperBound(opts, deps = {}) {
  const exec = deps.exec ?? defaultExec
  const scratch = mkdtempSync(
    join(deps.tmpRoot ?? resolveKovoTmpDir(process.env), 'recall-ladder-'),
  )
  const env = { ...process.env, TMPDIR: dirname(scratch), KOVO_TMPDIR: dirname(scratch) }
  delete env.KOVO_LLM_CASSETTE_RECORD
  try {
    const tmpJson = join(scratch, 'upper-bound.json')
    const [ub] = plannedCommands({ farmDir: opts.farmDir, runsDir: null }, tmpJson)
    await exec(ub.cmd, ub.args, { cwd: opts.repo, env, timeoutMs: UPPER_BOUND_TIMEOUT_MS })
    try {
      const doc = JSON.parse(readFileSync(tmpJson, 'utf8'))
      return Array.isArray(doc?.cases) ? doc : null
    } catch {
      return null
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const write = deps.write ?? (s => process.stdout.write(s))
  const fail = msg => process.stderr.write(`recall-ladder: ${String(msg).slice(0, 240)}\n`)
  let opts
  try {
    opts = parseCli(argv)
    if (opts.farmDir && !opts.ubJson && !isDir(opts.farmDir))
      throw new UsageError('--farm-dir must be an existing directory')
    if (opts.runsDir && !isDir(opts.runsDir))
      throw new UsageError('--runs-dir must be an existing directory')
  } catch (error) {
    fail(`${error.message}\n${USAGE}`)
    return EXIT.USAGE
  }
  try {
    const ub = opts.ubJson ? readJson(opts.ubJson, 'ub_json') : await runUpperBound(opts, deps)
    if (!ub || !Array.isArray(ub.cases)) {
      fail('upper_bound_no_scorecard')
      return EXIT.INFRA
    }
    const baseline = opts.baselineJson ? readJson(opts.baselineJson, 'baseline_json') : null
    const deathMap = opts.runsDir ? await buildReport({ runsDir: opts.runsDir }) : null
    const ladder = buildLadder(ub, { deathMap, baseline })
    const verdict = ladderRegression(ladder.aggregate)
    const doc = { ...ladder, ...verdict }
    if (opts.out) writeFileSync(opts.out, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 })
    write(opts.format === 'json' ? `${JSON.stringify(doc)}\n` : `${renderLadderMarkdown(ladder)}\n`)
    return verdict.regression ? EXIT.REGRESSION : EXIT.OK
  } catch (error) {
    if (error instanceof UsageError || error?.name === 'UsageError') {
      fail(`${error.message}\n${USAGE}`)
      return EXIT.USAGE
    }
    fail(`infra: ${String(error?.message ?? error).split('\n')[0]}`)
    return EXIT.INFRA
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => {
    process.exitCode = code
  })
}
