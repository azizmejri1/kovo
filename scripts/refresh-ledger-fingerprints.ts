#!/usr/bin/env node
/**
 * Safe Auto-Ledger: refresh stale `scripts/path-moves.json` `astFingerprint`s (VELOCITY: c).
 *
 * Merge gates bounce when a branch legitimately edits a ledger move/split target whose declaration
 * fingerprint is pinned in `scripts/path-moves.json`. This tool re-pins ONLY those fingerprints, and only
 * when it is provably safe. It is all-or-nothing and fail-closed:
 *
 *   1. Only-changed: candidates are fingerprinted ledger entries whose `to` path changed in
 *      `merge-base(--base, HEAD)..<working tree>` (untracked files included). Nothing else is touched.
 *   2. Kernel fence: if ANY stale candidate's lineage (`from`, `to`, or any ledger alias) is in the
 *      authoritative confirmation-kernel manifest (`scripts/kernel-manifest.json`, strict loader), the run
 *      is REFUSED and nothing is written. Kernel fingerprints change only through the kernel review lane.
 *   3. Conserved mass: the refreshed ledger must pass `check-function-growth --baseline` growth
 *      accounting (zero un-ticketed growth, every ledger-linked group conserved, zero ledger validation
 *      errors). Otherwise REFUSED and nothing is written.
 *   4. Idempotent: when every candidate fingerprint already matches, it is a no-op (exit 0, no trailer).
 *
 * On success it rewrites only the affected `astFingerprint` values and prints the commit trailer:
 *   Ledger-refresh: <to-path>[, <to-path>...]
 * which `scripts/check-fix-provenance.ts` audits (never exempts kernel/`Fixes:` requirements).
 *
 * Usage:
 *   node scripts/refresh-ledger-fingerprints.ts [--only-changed] [--base main] [--dry-run] [--json] [--root <dir>]
 *     [--kernel-manifest <path>]
 * Exit codes: 0 refreshed / no-op / dry-run, 1 refused or error, 2 usage error.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { listChangedFiles, runFunctionGrowthCheck } from './check-function-growth.ts'
import { loadKernelManifestStrict } from './gen-kernel-manifest.ts'
import {
  computeFingerprintDrift,
  DEFAULT_MOVE_LEDGER_PATH,
  expandPathAliases,
  loadRepoMoveLedger,
  withRefreshedFingerprints,
} from './lib/path-aliases.ts'

export const LEDGER_REFRESH_TRAILER = 'Ledger-refresh'
export const DEFAULT_REFRESH_BASE_REF = 'main'

export interface RefreshLedgerOptions {
  rootDir?: string
  baseRef?: string
  /** Programmatic changed-file list (bypasses git in hermetic tests). */
  changedFiles?: readonly string[]
  /** Explicit kernel manifest path (default: authoritative `scripts/kernel-manifest.json`). */
  kernelManifestPath?: string | null
  /** Programmatic commit messages for the size ratchet's `Split-ticket:` lookup (hermetic tests). */
  commitMessages?: string[]
  dryRun?: boolean
}

export interface RefreshedEntry {
  from: string
  to: string
  previous: string
  actual: string
}

export interface RefreshLedgerResult {
  ok: boolean
  status: 'refreshed' | 'noop' | 'dry-run' | 'refused' | 'error'
  baseRef: string
  changedFiles: string[]
  refreshed: RefreshedEntry[]
  /** Candidate targets whose fingerprint already matches (idempotency). */
  alreadyFresh: string[]
  /** Stale candidates refused because their lineage is in the confirmation-kernel manifest. */
  refusedKernel: string[]
  massCheck: {
    ok: boolean
    unticketedGrowthCount: number
    nonConservedGroups: string[][]
    ledgerErrors: string[]
    error?: string
  } | null
  /** `Ledger-refresh: ...` commit trailer (only when fingerprints were (or would be) rewritten). */
  trailer: string | null
  wrote: boolean
  message: string
}

/** Format the commit trailer for a set of refreshed target paths. */
export function formatLedgerRefreshTrailer(files: readonly string[]): string {
  return `${LEDGER_REFRESH_TRAILER}: ${[...new Set(files)].sort().join(', ')}`
}

function gitChangedFiles(rootDir: string, baseRef: string): string[] {
  const files = listChangedFiles(rootDir, baseRef)
  if (files === null) {
    // Fail closed: never fall back to "all entries" when the range cannot be resolved.
    throw new Error(`cannot resolve changed files for merge-base(${baseRef}, HEAD) in ${rootDir}`)
  }
  return files
}

function readGitCommitMessages(rootDir: string, baseRef: string): string[] {
  try {
    const raw = execFileSync('git', ['-C', rootDir, 'log', '--format=%B%x00', `${baseRef}..HEAD`], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return raw.split('\0').map(s => s.trim()).filter(Boolean)
  } catch {
    return []
  }
}

/** Refresh stale `astFingerprint`s for changed, non-kernel ledger targets (see file header). */
export function refreshLedgerFingerprints(options: RefreshLedgerOptions = {}): RefreshLedgerResult {
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const baseRef = options.baseRef ?? DEFAULT_REFRESH_BASE_REF
  const empty = {
    baseRef,
    changedFiles: [] as string[],
    refreshed: [] as RefreshedEntry[],
    alreadyFresh: [] as string[],
    refusedKernel: [] as string[],
    massCheck: null,
    trailer: null,
    wrote: false,
  }
  const fail = (message: string, extra: Partial<RefreshLedgerResult> = {}): RefreshLedgerResult => ({
    ...empty,
    ...extra,
    ok: false,
    status: extra.status ?? 'error',
    message,
  })

  let changedFiles: string[]
  let ledger
  let kernelFiles: ReadonlySet<string>
  try {
    changedFiles = [...new Set((options.changedFiles ?? gitChangedFiles(rootDir, baseRef)).map(f => f.replace(/\\/g, '/').replace(/^\.\//, '')))].sort()
    ledger = loadRepoMoveLedger(rootDir)
    kernelFiles = loadKernelManifestStrict(rootDir, { manifestPath: options.kernelManifestPath ?? null }).files
  } catch (err) {
    return fail((err as Error).message)
  }
  const changed = new Set(changedFiles)
  const candidates = computeFingerprintDrift(rootDir, ledger).filter(d => changed.has(d.entry.to))
  const base = { ...empty, changedFiles }

  const errored = candidates.filter(d => d.status === 'error' || d.status === 'superseded')
  if (errored.length > 0) {
    return fail(
      `cannot fingerprint ${errored.length} changed ledger target(s): ` +
        errored.map(d => `${d.entry.to} (${d.error ?? d.status})`).join('; '),
      { changedFiles },
    )
  }
  const alreadyFresh = candidates.filter(d => d.status === 'match').map(d => d.entry.to).sort()
  const stale = candidates.filter(d => d.status === 'stale')
  if (stale.length === 0) {
    return {
      ...base,
      alreadyFresh,
      ok: true,
      status: 'noop',
      message: `no stale astFingerprint among ${candidates.length} changed ledger target(s)`,
    }
  }

  const refusedKernel = stale
    .filter(d => [d.entry.from, ...expandPathAliases(d.entry.to, ledger)].some(p => kernelFiles.has(p)))
    .map(d => d.entry.to)
    .sort()
  if (refusedKernel.length > 0) {
    return fail(
      `REFUSED: stale fingerprint(s) on confirmation-kernel lineage (${refusedKernel.join(', ')}); ` +
        'kernel fingerprints are re-pinned only through the independent kernel review lane. Nothing written.',
      { changedFiles, alreadyFresh, refusedKernel, status: 'refused' },
    )
  }

  const updates = new Map<number, string>(stale.map(d => [d.index, d.actual!]))
  const refreshedLedger = withRefreshedFingerprints(ledger, updates)
  const growth = runFunctionGrowthCheck({
    rootDir,
    baseline: true,
    baseRef,
    moveLedger: refreshedLedger,
    commitMessages: options.commitMessages ?? readGitCommitMessages(rootDir, baseRef),
  })
  const ev = growth.baselineEval
  const nonConservedGroups = (ev?.ledgerGroups ?? []).filter(g => !g.conserved).map(g => g.group)
  const ledgerErrors = ev?.ledgerErrors ?? []
  const massCheck = {
    ok:
      ev !== undefined &&
      ev.baselineExists &&
      ev.unticketedGrowthCount === 0 &&
      nonConservedGroups.length === 0 &&
      ledgerErrors.length === 0 &&
      growth.error === undefined,
    unticketedGrowthCount: ev?.unticketedGrowthCount ?? -1,
    nonConservedGroups,
    ledgerErrors,
    ...(growth.error ? { error: growth.error } : {}),
  }
  const refreshed: RefreshedEntry[] = stale
    .map(d => ({ from: d.entry.from, to: d.entry.to, previous: d.entry.astFingerprint!, actual: d.actual! }))
    .sort((a, b) => a.to.localeCompare(b.to) || a.from.localeCompare(b.from))
  if (!massCheck.ok) {
    return fail(
      'REFUSED: check-function-growth conserved-mass/ledger check does not pass with the refreshed fingerprints ' +
        `(unticketedGrowth=${massCheck.unticketedGrowthCount}, nonConservedGroups=${nonConservedGroups.length}, ` +
        `ledgerErrors=${ledgerErrors.length}${growth.error ? `, error=${growth.error}` : ''}). Nothing written.`,
      { changedFiles, alreadyFresh, massCheck, status: 'refused' },
    )
  }

  const trailer = formatLedgerRefreshTrailer(refreshed.map(r => r.to))
  if (options.dryRun) {
    return { ...base, alreadyFresh, refreshed, massCheck, trailer, ok: true, status: 'dry-run', message: `would refresh ${refreshed.length} fingerprint(s)` }
  }

  // Rewrite only the affected `astFingerprint` values in the raw document (key order / formatting kept).
  const ledgerPath = resolve(rootDir, DEFAULT_MOVE_LEDGER_PATH)
  const doc = JSON.parse(readFileSync(ledgerPath, 'utf8')) as { moves: Array<Record<string, unknown>> }
  for (const [index, fp] of updates) {
    const rawEntry = doc.moves[index]
    const parsed = ledger.moves[index]!
    if (!rawEntry || rawEntry.from !== parsed.from || rawEntry.to !== parsed.to) {
      return fail(`ledger changed underneath refresh at moves[${index}]; re-run`, { changedFiles })
    }
    rawEntry.astFingerprint = fp
  }
  const tmp = `${ledgerPath}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, 'utf8')
  renameSync(tmp, ledgerPath)
  return {
    ...base,
    alreadyFresh,
    refreshed,
    massCheck,
    trailer,
    wrote: true,
    ok: true,
    status: 'refreshed',
    message: `refreshed ${refreshed.length} astFingerprint(s) in ${DEFAULT_MOVE_LEDGER_PATH}`,
  }
}

const USAGE =
  'usage: node scripts/refresh-ledger-fingerprints.ts [--only-changed] [--base <ref>] [--dry-run] [--json] [--root <dir>] [--kernel-manifest <path>]\n'

function main(argv: string[]): number {
  const opts: RefreshLedgerOptions = {}
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--only-changed') continue // the only supported mode; accepted for explicitness
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--json') json = true
    else if (arg === '--base' && argv[i + 1]) opts.baseRef = argv[++i]!
    else if (arg === '--root' && argv[i + 1]) opts.rootDir = resolve(argv[++i]!)
    else if (arg === '--kernel-manifest' && argv[i + 1]) opts.kernelManifestPath = argv[++i]!
    else if (arg === '-h' || arg === '--help') {
      process.stdout.write(USAGE)
      return 0
    } else {
      process.stderr.write(`refresh-ledger-fingerprints: unknown or incomplete argument '${arg}'\n${USAGE}`)
      return 2
    }
  }
  const res = refreshLedgerFingerprints(opts)
  if (json) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`)
  } else {
    const tag = res.ok ? 'PASS' : 'FAIL'
    process.stdout.write(`refresh-ledger-fingerprints [${res.status}] ${tag}: ${res.message}\n`)
    for (const r of res.refreshed) process.stdout.write(`  ${res.wrote ? 'REFRESHED' : 'WOULD-REFRESH'}  ${r.from} -> ${r.to} (${r.previous.slice(0, 12)}… -> ${r.actual.slice(0, 12)}…)\n`)
    for (const f of res.refusedKernel) process.stderr.write(`  KERNEL-REFUSED  ${f}\n`)
    for (const e of res.massCheck?.ledgerErrors ?? []) process.stderr.write(`  LEDGER-FAIL  ${e}\n`)
    if (res.trailer) process.stdout.write(`\nAdd this trailer to the commit:\n${res.trailer}\n`)
  }
  return res.ok ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exit(main(process.argv.slice(2)))
}
