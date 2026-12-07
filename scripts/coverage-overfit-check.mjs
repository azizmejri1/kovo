#!/usr/bin/env node
/**
 * Coverage-loop promotion gate CLI: runs the 4-layer anti-overfit guard
 * (`scripts/lib/coverage-overfit-guard.mjs`) over one proposed engine fix and prints structured pass/fail
 * per layer. Secret-free output (rule codes, file:line, manifest tokens, counters only).
 *
 *   node scripts/coverage-overfit-check.mjs --cluster <cluster.json> [--cluster-id <id>]
 *        (--diff-base <sha> | --diff-file <unified.diff>) --scorecards <scorecards.json>
 *        [--manifest <oss-corpus-manifest.json>] [--forbid-token <t>]... [--json]
 *   node scripts/coverage-overfit-check.mjs --plan-work <candidates.json> [--json]
 *
 * `--cluster`: one `kovo.coverage-cluster/v1` cluster, or a full report plus `--cluster-id`.
 * `--diff-base`: `git diff <sha>` (commits + tracked working-tree edits; `git add -N` new files first).
 * `--scorecards`: `{ "before": <standalone Flash scorecard>, "after": <scorecard> }` (`perTarget` rows).
 * `--plan-work`: `[{ id, jobKind, lane? }]` paced against the live usage-quota snapshot.
 * Exit: 0 PROMOTE / plan printed | 1 REJECT | 2 bad input / unreadable evidence.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  evaluateOverfitGuard,
  planQuotaPacedWork,
  selectCluster,
} from './lib/coverage-overfit-guard.mjs'
import { fail } from './lib/fingerprint-ledger.mjs'
import { loadManifest } from './lib/oss-corpus-manifest.mjs'
import { readUsageQuota } from './lib/pool-disk-quota.mjs'

/** I/O ceiling for one proposed fix diff (documented tool config, not a run budget). */
export const MAX_DIFF_BYTES = 64 * 1024 * 1024
const GIT_REV_RE = /^[A-Za-z0-9][A-Za-z0-9_./~^-]{0,199}$/

const OPTIONS = {
  cluster: { type: 'string' },
  'cluster-id': { type: 'string' },
  'diff-base': { type: 'string' },
  'diff-file': { type: 'string' },
  scorecards: { type: 'string' },
  manifest: { type: 'string' },
  'forbid-token': { type: 'string', multiple: true, default: [] },
  'plan-work': { type: 'string' },
  json: { type: 'boolean', default: false },
}

function defaultManifestPath(env) {
  return join(env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo'), 'oss-corpus-manifest.json')
}

function readJsonFile(path, flag) {
  let text
  try {
    text = readFileSync(resolve(path), 'utf8')
  } catch (err) {
    throw fail(`${flag}: unreadable (${err.code ?? 'io_error'})`, 2)
  }
  try {
    return JSON.parse(text)
  } catch (err) {
    throw fail(`${flag}: invalid JSON (${err.name})`, 2)
  }
}

function readDiff(v, cwd) {
  if (v['diff-file']) {
    try {
      return readFileSync(resolve(v['diff-file']), 'utf8')
    } catch (err) {
      throw fail(`--diff-file: unreadable (${err.code ?? 'io_error'})`, 2)
    }
  }
  const base = v['diff-base']
  if (!GIT_REV_RE.test(base)) throw fail('--diff-base must be a git revision (sha / ref)')
  try {
    const args = [
      'diff',
      '--no-color',
      '--no-ext-diff',
      '--src-prefix=a/',
      '--dst-prefix=b/',
      '-U0',
      base,
      '--',
    ]
    return execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: MAX_DIFF_BYTES })
  } catch (err) {
    throw fail(`--diff-base: git diff failed (${err.status ?? err.code ?? 'error'})`, 2)
  }
}

function renderText(report) {
  const lines = [
    `coverage-overfit-check: ${report.verdict} (cluster ${report.clusterId ?? 'unknown'})`,
  ]
  for (const [name, l] of Object.entries(report.layers)) {
    const reasons = l.reasons.length ? ` — ${l.reasons.join(', ')}` : ''
    lines.push(`  ${l.ok ? 'PASS' : 'FAIL'} ${name}${reasons}`)
    for (const h of l.hits ?? []) {
      const extra = h.token
        ? ` token=${h.token}`
        : h.stems?.length
          ? ` stems=${h.stems.join('+')}`
          : ''
      lines.push(`       ${h.rule} ${h.file}:${h.line}${extra}`)
    }
  }
  return `${lines.join('\n')}\n`
}

function renderPlan(plan) {
  const lines = [`coverage-loop quota plan: tier=${plan.tier} (${plan.tierSource})`]
  for (const a of plan.admitted)
    lines.push(`  RUN   ${a.id} ${a.jobKind}${a.gated ? '' : ' (never gated)'}`)
  for (const p of plan.paused) lines.push(`  PAUSE ${p.id} ${p.jobKind ?? 'unknown'} — ${p.reason}`)
  return `${lines.join('\n')}\n`
}

export function main(
  argv = process.argv.slice(2),
  { out = s => process.stdout.write(s), env = process.env, cwd = process.cwd(), quota } = {},
) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    if (v['plan-work']) {
      const candidates = readJsonFile(v['plan-work'], '--plan-work')
      if (!Array.isArray(candidates)) throw fail('--plan-work must hold a JSON array of candidates')
      const plan = planQuotaPacedWork(candidates, quota ?? readUsageQuota({ env }))
      out(v.json ? `${JSON.stringify(plan)}\n` : renderPlan(plan))
      return 0
    }
    if (!v.cluster || !v.scorecards) throw fail('--cluster and --scorecards are required')
    if (!v['diff-base'] === !v['diff-file'])
      throw fail('pass exactly one of --diff-base / --diff-file')
    const cluster = selectCluster(readJsonFile(v.cluster, '--cluster'), v['cluster-id'] ?? null)
    if (!cluster)
      throw fail('--cluster: no cluster selected (a report needs a matching --cluster-id)')
    const manifest = loadManifest(resolve(v.manifest ?? defaultManifestPath(env)))
    const report = evaluateOverfitGuard({
      cluster,
      manifest,
      diffText: readDiff(v, cwd),
      scorecards: readJsonFile(v.scorecards, '--scorecards'),
      extraTokens: v['forbid-token'],
    })
    out(v.json ? `${JSON.stringify(report)}\n` : renderText(report))
    return report.ok ? 0 : 1
  } catch (err) {
    process.stderr.write(`coverage-overfit-check: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
