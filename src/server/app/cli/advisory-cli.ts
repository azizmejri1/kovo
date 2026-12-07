/**
 * CLI wiring for local human-review advisory bundles (`src/server/app/export/advisory-export.ts`):
 *
 *   - `kovo scan ... --advisory-out <dir> [--known-advisories <osv-or-ghsa.json>]` — after the run settles, every
 *     confirmed CVSS >= 7.0 finding goes through `Execution.autoCertifyHighSeverityPatch` (Gate-6 patch workflow ->
 *     bundle export). When the patch workflow cannot run (no model / no mounted repo) the bundle is still written,
 *     marked uncertified, so the operator never loses a High/Critical finding.
 *   - `kovo advisory export --scan-dir <dir> [--run <id>] --advisory-out <dir> [--known-advisories <file>]` — offline
 *     re-export from a finished scan's SQLite using the latest saved patch proposal (zero LLM, zero network).
 *
 * Nothing here submits anywhere: output is a local directory only (`autoSubmitted: false`).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { isGate6AdvisoryEligible, isGate6CertifiedPatch, type Execution } from '../../execution.ts'
import { redactForExport } from '../../redact.ts'
import { Store } from '../../store.ts'
import {
  exportAdvisoryBundle,
  loadKnownAdvisoriesFile,
  type AdvisoryExportResult,
  type KnownAdvisoryRecord,
} from '../export/advisory-export.ts'

export interface AdvisoryFindingOutcome {
  findingId: string
  status: 'exported' | 'skipped'
  bundleId?: string
  gate6Certified: boolean
  /** Why Gate-6 did not run / the bundle was skipped (redacted; never raw request material). */
  reason?: string
}

export interface AdvisoryRunSummary {
  outDir: string
  eligible: number
  exported: number
  gate6Certified: number
  autoSubmitted: false
  findings: AdvisoryFindingOutcome[]
}

/** Confirmed CVSS >= 7.0 finding ids of a run (`isGate6AdvisoryEligible`, the one authoritative band gate). */
export function selectAdvisoryEligibleFindingIds(storage: Store, runId: string): string[] {
  return storage
    .runDetail(runId)
    .findings.filter(f => isGate6AdvisoryEligible(f))
    .map(f => f.id)
}

const latestPatch = (storage: Store, runId: string, findingId: string) =>
  storage.listPatchProposals(runId, findingId)[0] ?? null

function outcomeOf(
  findingId: string,
  res: AdvisoryExportResult,
  reason?: string,
  certified?: boolean,
): AdvisoryFindingOutcome {
  if (res.status !== 'exported')
    return { findingId, status: 'skipped', gate6Certified: false, reason: res.reason }
  return {
    findingId,
    status: 'exported',
    bundleId: res.bundleId,
    gate6Certified: certified ?? res.summary?.gate6Certified === true,
    ...(reason ? { reason } : {}),
  }
}

function summarize(outDir: string, findings: AdvisoryFindingOutcome[]): AdvisoryRunSummary {
  return {
    outDir,
    eligible: findings.length,
    exported: findings.filter(f => f.status === 'exported').length,
    gate6Certified: findings.filter(f => f.gate6Certified).length,
    autoSubmitted: false,
    findings,
  }
}

/** `--advisory-out` scan hook: Gate-6 auto-certify + export every eligible finding of a settled run. */
export async function autoCertifyAdvisoriesForRun(opts: {
  engine: Pick<Execution, 'autoCertifyHighSeverityPatch'>
  storage: Store
  runId: string
  outDir: string
  knownAdvisories?: readonly KnownAdvisoryRecord[]
}): Promise<AdvisoryRunSummary> {
  const { engine, storage, runId } = opts
  const outDir = resolve(opts.outDir)
  const exportFor = (
    findingId: string,
    patch: Parameters<typeof exportAdvisoryBundle>[0]['patch'],
  ) =>
    exportAdvisoryBundle({
      storage,
      runId,
      findingId,
      patch,
      outDir,
      ...(opts.knownAdvisories ? { knownAdvisories: opts.knownAdvisories } : {}),
    })
  const findings: AdvisoryFindingOutcome[] = []
  for (const findingId of selectAdvisoryEligibleFindingIds(storage, runId)) {
    try {
      const certified = await engine.autoCertifyHighSeverityPatch(runId, findingId, c =>
        exportFor(c.findingId, c.patch),
      )
      if (!certified)
        findings.push({
          findingId,
          status: 'skipped',
          gate6Certified: false,
          reason: 'not_eligible',
        })
      else
        findings.push(
          outcomeOf(findingId, certified.bundle, undefined, isGate6CertifiedPatch(certified.patch)),
        )
    } catch (err) {
      // Gate-6 could not run (no model profile / mounted repo / lab): keep the finding as an uncertified bundle.
      const reason = `gate6_unavailable: ${redactForExport(err instanceof Error ? err.message : String(err))}`
      findings.push(
        outcomeOf(findingId, exportFor(findingId, latestPatch(storage, runId, findingId)), reason),
      )
    }
  }
  return summarize(outDir, findings)
}

/** Offline re-export (zero LLM): eligible findings bundled with their latest saved patch proposal. */
export function exportAdvisoriesFromStore(opts: {
  storage: Store
  runId: string
  outDir: string
  knownAdvisories?: readonly KnownAdvisoryRecord[]
}): AdvisoryRunSummary {
  const outDir = resolve(opts.outDir)
  const findings = selectAdvisoryEligibleFindingIds(opts.storage, opts.runId).map(findingId =>
    outcomeOf(
      findingId,
      exportAdvisoryBundle({
        storage: opts.storage,
        runId: opts.runId,
        findingId,
        patch: latestPatch(opts.storage, opts.runId, findingId),
        outDir,
        ...(opts.knownAdvisories ? { knownAdvisories: opts.knownAdvisories } : {}),
      }),
    ),
  )
  return summarize(outDir, findings)
}

export interface AdvisoryCliOptions {
  scanDir: string
  runId?: string
  advisoryOut: string
  knownAdvisoriesPath?: string
}

export function formatAdvisoryCliHelp(): string {
  return [
    'Usage:',
    '  kovo advisory export --scan-dir <dir> --advisory-out <dir> [--run <id>] [--known-advisories <file>]',
    '',
    'Writes local, secret-redacted GitHub PVR advisory bundles for confirmed CVSS >= 7.0 findings of a finished scan',
    '(reviewStatus PENDING_HUMAN_SIGNOFF, autoSubmitted false). Nothing is submitted anywhere.',
    '  --scan-dir <dir>          A `kovo scan --output-dir` directory (reads <dir>/data and <dir>/summary.json)',
    '  --run <id>                Run id (default: runId from <dir>/summary.json)',
    '  --advisory-out <dir>      Output directory for advisory bundles',
    '  --known-advisories <file> Offline OSV/GHSA JSON records for the duplicate check',
  ].join('\n')
}

export function parseAdvisoryCliArgs(argv: readonly string[]): AdvisoryCliOptions {
  if (argv[0] !== 'export')
    throw new Error('Expected "kovo advisory export". Run "kovo advisory --help".')
  const opts: Partial<AdvisoryCliOptions> = {}
  for (let i = 1; i < argv.length; i += 2) {
    const flag = argv[i]!
    const val = argv[i + 1]
    if (val === undefined || val.startsWith('--')) throw new Error(`Missing value for ${flag}.`)
    if (flag === '--scan-dir') opts.scanDir = resolve(val)
    else if (flag === '--run') opts.runId = val.trim()
    else if (flag === '--advisory-out') opts.advisoryOut = resolve(val)
    else if (flag === '--known-advisories') opts.knownAdvisoriesPath = resolve(val)
    else throw new Error(`Unknown advisory flag: "${flag}".`)
  }
  if (!opts.scanDir || !opts.advisoryOut)
    throw new Error('kovo advisory export requires --scan-dir <dir> and --advisory-out <dir>.')
  return opts as AdvisoryCliOptions
}

/** `kovo advisory ...` entry (dispatched by `scripts/cli.ts`). */
export function runAdvisoryCli(argv: readonly string[]): 0 | 1 {
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    console.log(formatAdvisoryCliHelp())
    return 0
  }
  let storage: Store | null = null
  try {
    const opts = parseAdvisoryCliArgs(argv)
    const summaryPath = join(opts.scanDir, 'summary.json')
    const runId =
      opts.runId ||
      (existsSync(summaryPath)
        ? String(JSON.parse(readFileSync(summaryPath, 'utf8')).runId ?? '')
        : '')
    if (!runId) throw new Error('No --run given and no runId in <scan-dir>/summary.json.')
    const knownAdvisories = opts.knownAdvisoriesPath
      ? loadKnownAdvisoriesFile(opts.knownAdvisoriesPath)
      : undefined
    storage = new Store(join(opts.scanDir, 'data'), { autoRecover: false })
    const summary = exportAdvisoriesFromStore({
      storage,
      runId,
      outDir: opts.advisoryOut,
      ...(knownAdvisories ? { knownAdvisories } : {}),
    })
    console.log(JSON.stringify(summary))
    return 0
  } catch (err) {
    console.error(`[kovo] ${redactForExport(err instanceof Error ? err.message : String(err))}`)
    return 1
  } finally {
    storage?.close()
  }
}
