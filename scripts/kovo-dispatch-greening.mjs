#!/usr/bin/env node
/**
 * Automated greening fan-out CLI (C29-LATENCY S5): turn a red worker-gate.sh run (+ optional opus-diff-review
 * P0 findings JSON) into a ready-to-run `kovo-dispatch --dag` manifest of disjoint, file-leased <= 10 min
 * micro-repair jobs, a pre-round `main-sync` check, and a final serialized `ratchet` cmd node.
 *
 *   node scripts/kovo-dispatch-greening.mjs --gate-log <path> [--opus-json <path>] --out <dag.json>
 *       [--base-ref main] [--base-sha <sha>] [--prefix <name>] [--model opus|fable]
 *
 * Prompts are written beside <dag.json>; the DAG is validated with the real `--dag` parser (missing refs,
 * cycles, overlapping concurrent leases) before it is written. Exit 0 ok, 1 nothing to green, 2 usage.
 */

import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildGreeningDag, parseGateFailures, parseOpusP0 } from './lib/kovo-dispatch-greening.mjs'
import { parseDagManifest } from './lib/kovo-dispatch-dag.mjs'
import { normalizeJob } from './kovo-dispatch.mjs'

export const USAGE = `Usage: node scripts/kovo-dispatch-greening.mjs --gate-log <path> [--opus-json <path>] --out <dag.json>
    [--base-ref main] [--base-sha <sha>] [--prefix <name>] [--model opus|fable]
`
const FLAGS = new Map([
  ['--gate-log', 'gateLog'],
  ['--opus-json', 'opusJson'],
  ['--out', 'out'],
  ['--base-ref', 'baseRef'],
  ['--base-sha', 'baseSha'],
  ['--prefix', 'prefix'],
  ['--model', 'model'],
])

class UsageError extends Error {}

export function parseGreeningArgs(argv, { now = () => new Date() } = {}) {
  const stamp = now().toISOString().slice(0, 16).replace(/[-:T]/g, '')
  const opts = { baseRef: 'main', baseSha: null, prefix: `green-${stamp}`, model: 'opus' }
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--help' || argv[i] === '-h') return { help: true }
    const key = FLAGS.get(argv[i])
    if (!key) throw new UsageError(`unknown argument ${JSON.stringify(argv[i])}`)
    const v = argv[++i]
    if (v === undefined || v.startsWith('--')) throw new UsageError(`${argv[i - 1]} needs a value`)
    opts[key] = v
  }
  if (!opts.gateLog || !opts.out) throw new UsageError('--gate-log and --out are required')
  if (!['opus', 'fable'].includes(opts.model)) throw new UsageError('--model must be opus or fable')
  return opts
}

/** -> exit code. deps: { cwd, stdout, stderr, readFile, writeFile, now }. */
export function main(argv = process.argv.slice(2), deps = {}) {
  const { cwd = process.cwd(), stdout = process.stdout, stderr = process.stderr } = deps
  const { readFile = readFileSync, writeFile = writeFileSync } = deps
  let opts
  try {
    opts = parseGreeningArgs(argv, deps)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    stderr.write(`kovo-dispatch-greening: ${err.message}\n${USAGE}`)
    return 2
  }
  if (opts.help) return (stdout.write(USAGE), 0)
  let built
  try {
    const failures = parseGateFailures(readFile(resolve(cwd, opts.gateLog), 'utf8'))
    const findings = opts.opusJson
      ? parseOpusP0(JSON.parse(readFile(resolve(cwd, opts.opusJson), 'utf8')))
      : []
    built = buildGreeningDag({ ...opts, failures, findings })
    // Same parser `kovo-dispatch --dag` runs: missing refs, cycles, overlapping concurrent leases fail here.
    parseDagManifest(structuredClone(built.dag), {
      baseDir: dirname(resolve(cwd, opts.out)),
      normalizeJob,
    })
  } catch (err) {
    stderr.write(`kovo-dispatch-greening: ${err.message}\n`)
    return 1
  }
  const out = resolve(cwd, opts.out)
  const dir = dirname(out)
  mkdirSync(dir, { recursive: true })
  for (const p of built.prompts) writeFile(join(dir, p.name), p.text, { mode: 0o600 })
  writeFile(out, `${JSON.stringify(built.dag, null, 2)}\n`)
  const { clusters, jobs, ratchets } = built.summary
  stdout.write(
    `kovo-dispatch-greening: clusters=${clusters} jobs=${jobs} ratchets=${ratchets.join(',') || '-'} ` +
      `dag=${out}\n  next: node scripts/kovo-dispatch.mjs --dag ${out} --auto-merge --dry-run\n`,
  )
  return 0
}

function invokedDirectly() {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (invokedDirectly()) process.exitCode = main()
