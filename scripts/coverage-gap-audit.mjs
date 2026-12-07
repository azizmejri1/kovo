#!/usr/bin/env node
/**
 * Coverage-gap audit CLI: offline paired (Fable 5.2 + Opus 5.5) read-only gap-analysis over a pinned
 * OSS mirror, with fail-closed ground-truth promotion (`scripts/lib/coverage-gap-oracle.mjs`).
 *
 *   node scripts/coverage-gap-audit.mjs --target <slug> --mirror <dir> --out <report.json>
 *     [--dry-run] [--flash-budget-usd 8] [--manifest p]
 *     [--candidates <prior-report.json>] [--receipts <receipts.json> --ledger <ground-truth.jsonl>]
 *
 * Phases:
 *   audit    (default) cohort firewall (held-out / unmanaged repos refused) -> paired research
 *            dispatch -> schema-checked, deduplicated, triangulated candidates in `--out`.
 *   promote  `--receipts` (a `{ <candidateKey>: <2x cold-boot receipt> }` map from the patch-diff
 *            harness) gates each candidate; only passing ones are upserted into `--ledger`.
 *            `--candidates` reuses a prior report instead of re-dispatching the auditors.
 * `--dry-run` prints the plan (dispatch argv, budget, cohort) without dispatching or writing a ledger.
 * Flash comparison budget: `$8.00/repo` default, `$10.00/repo` ceiling (above-ceiling fails fast).
 * Exit: 0 ok | 1 bad input / firewall refusal / over budget | 2 corrupt state / dispatch failure.
 */
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { buildAuditPrompt } from './lib/audit-prompt-builder.mjs'
import {
  AUDIT_MODELS,
  COVERAGE_GAP_REPORT_SCHEMA,
  buildCandidateAuditPrompt,
  buildDispatchArgv,
  promoteCandidates,
  runPairedAudit,
  triangulateCandidates,
  validateCandidate,
} from './lib/coverage-gap-oracle.mjs'
import { atomicWriteFile, fail, isObj } from './lib/fingerprint-ledger.mjs'
import { MirrorSpecError, resolveTargetMirror } from './lib/oss-mirror-cache.mjs'
import { loadManifest, normalizeSlug, resolveFlashBudget } from './lib/oss-corpus-manifest.mjs'

const STATE_DIR = process.env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo')
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache', 'kovo', 'tmp')

const OPTIONS = {
  target: { type: 'string' },
  mirror: { type: 'string' },
  out: { type: 'string' },
  'dry-run': { type: 'boolean', default: false },
  'flash-budget-usd': { type: 'string' },
  manifest: { type: 'string', default: join(STATE_DIR, 'oss-corpus-manifest.json') },
  candidates: { type: 'string' },
  receipts: { type: 'string' },
  ledger: { type: 'string' },
}

function readJson(path, flag) {
  let text
  try {
    text = readFileSync(resolve(path), 'utf8')
  } catch (err) {
    throw fail(`${flag}: unreadable (${err.code ?? 'error'})`)
  }
  try {
    return JSON.parse(text)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    throw fail(`${flag}: invalid JSON`)
  }
}

function parseBudgetUsd(raw) {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n)) throw fail('--flash-budget-usd must be a number')
  return n
}

/** Prior report -> triangulated candidates (re-validated; never trust a stale file blindly). */
function loadPriorCandidates(path) {
  const report = readJson(path, '--candidates')
  if (
    !isObj(report) ||
    report.schema !== COVERAGE_GAP_REPORT_SCHEMA ||
    !Array.isArray(report.candidates)
  )
    throw fail(`--candidates: expected a ${COVERAGE_GAP_REPORT_SCHEMA} report`)
  const byModel = Object.fromEntries(Object.keys(AUDIT_MODELS).map(m => [m, []]))
  for (const c of report.candidates) {
    const v = validateCandidate(c)
    if (!v.ok) throw fail(`--candidates: invalid candidate (${v.errors.join(',')})`)
    const sources = Array.isArray(c.sources) ? c.sources.filter(s => s in byModel) : []
    if (!sources.length) throw fail('--candidates: candidate has no known audit source')
    for (const s of sources) byModel[s].push(v.candidate)
  }
  return triangulateCandidates(byModel)
}

/** Firewall-checked prompt frame (held-out / unmanaged repos fail closed inside the builder). */
function auditFrame(manifest, target) {
  const seed = { vulnClass: 'coverage_gap', reasonCode: 'offline_candidate_audit' }
  const { system, cohort } = buildAuditPrompt({
    manifest,
    repo: target,
    stage: 'triage',
    gap: seed,
  })
  return { system, cohort }
}

export function runCoverageGapAudit(values, deps = {}) {
  const v = values
  if (!v.target || !v.out) throw fail('pass --target <slug> and --out <report.json>')
  if (v.receipts !== undefined && v.ledger === undefined && !v['dry-run'])
    throw fail('--receipts needs --ledger <ground-truth.jsonl> (or --dry-run)')
  const budget = resolveFlashBudget({ usd: parseBudgetUsd(v['flash-budget-usd']) })
  const manifest = loadManifest(resolve(v.manifest))
  const frame = auditFrame(manifest, v.target)
  const repo = normalizeSlug(v.target)
  const report = {
    schema: COVERAGE_GAP_REPORT_SCHEMA,
    repo,
    cohort: frame.cohort,
    dryRun: v['dry-run'],
    flashComparisonBudget: {
      usdPerRepo: budget.usdPerRepo,
      ceilingUsdPerRepo: budget.ceiling.usdPerRepo,
    },
    auditors: AUDIT_MODELS,
  }
  let candidates
  if (v.candidates !== undefined) {
    candidates = loadPriorCandidates(v.candidates)
    report.source = 'prior_report'
  } else {
    if (!v.mirror) throw fail('pass --mirror <dir> (or --candidates <prior-report.json>)')
    let mirror
    try {
      mirror = resolveTargetMirror(v.mirror)
    } catch (err) {
      if (!(err instanceof MirrorSpecError)) throw err
      throw fail(err.message)
    }
    mkdirSync(TMP_BASE, { recursive: true })
    const workDir = deps.workDir ?? mkdtempSync(join(TMP_BASE, 'coverage-gap-'))
    const promptFile = join(workDir, 'candidate-audit.prompt.md')
    const streamPrefix = `coverage-gap-${repo.replace(/[^a-z0-9]+/g, '-')}`.slice(0, 48)
    if (v['dry-run']) {
      const plan = Object.keys(AUDIT_MODELS).map(model =>
        buildDispatchArgv({
          model,
          stream: `${streamPrefix}-${model}`,
          promptFile,
          mirror,
          out: join(workDir, `${model}-candidates.txt`),
        }),
      )
      report.plan = plan.map(argv => argv.slice(1))
      report.candidates = []
      atomicWriteFile(resolve(v.out), `${JSON.stringify(report, null, 2)}\n`)
      return report
    }
    writeFileSync(promptFile, `${buildCandidateAuditPrompt(frame)}\n`, { mode: 0o600 })
    const audit = runPairedAudit({
      streamPrefix,
      promptFile,
      mirror,
      workDir,
      runDispatch: deps.runDispatch,
    })
    report.perModel = audit.perModel
    report.source = 'paired_dispatch'
    candidates = audit.candidates
    if (Object.values(audit.perModel).every(m => m.exit !== 0)) {
      atomicWriteFile(resolve(v.out), `${JSON.stringify({ ...report, candidates }, null, 2)}\n`)
      throw fail('both paired auditors failed (see perModel in --out)', 2)
    }
  }
  report.candidates = candidates
  report.counts = {
    total: candidates.length,
    paired: candidates.filter(c => c.agreement === 'paired').length,
    single: candidates.filter(c => c.agreement === 'single').length,
  }
  if (v.receipts !== undefined) {
    const receiptsByKey = readJson(v.receipts, '--receipts')
    if (!isObj(receiptsByKey))
      throw fail('--receipts: expected a { <candidateKey>: <receipt> } object')
    const ledgerPath = v['dry-run'] ? null : resolve(v.ledger)
    report.promotion = promoteCandidates({ repo, candidates, receiptsByKey, ledgerPath })
  }
  atomicWriteFile(resolve(v.out), `${JSON.stringify(report, null, 2)}\n`)
  return report
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s), deps = {}) {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const report = runCoverageGapAudit(values, deps)
    const summary = {
      repo: report.repo,
      cohort: report.cohort,
      dryRun: report.dryRun,
      flashBudgetUsd: report.flashComparisonBudget.usdPerRepo,
      candidates: report.candidates.length,
      promoted: report.promotion?.promoted.length ?? 0,
      rejected: report.promotion?.rejected.length ?? 0,
    }
    out(`${JSON.stringify(summary)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`coverage-gap-audit: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
