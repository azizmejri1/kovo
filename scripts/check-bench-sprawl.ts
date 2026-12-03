#!/usr/bin/env node
/**
 * Benchmark sprawl ratchet (Benchmarks v2 G5). Hermetic, read-only, directory listings only (<50ms):
 *
 *   1. `benchmarks/*` top-level directories — only the canonical suites, the shared support dirs, and the
 *      transitional legacy suites still on disk are allowed. Any new or resurrected directory FAILS.
 *   2. `scripts/benchmark-*` runners — pinned to the legacy set on disk at `a285c12a`. Existing ones may be
 *      deleted (the ratchet only shrinks); any new or resurrected runner FAILS. New benchmark commands live
 *      behind the single front door `scripts/kovo-bench.ts`.
 *
 * Retiring a legacy suite/runner: delete it, remove its legacy entry below, and append it to the matching
 * `RETIRED_*` list so a resurrection fails with an explicit "retired" diagnostic. Never add an entry to the
 * legacy lists — they are a ceiling, not a registry.
 *
 * Missing `benchmarks/` or `scripts/` (synthetic gate mini-repos) is a clean PASS.
 * Exit 0 clean, 1 on any violation.
 *   node scripts/check-bench-sprawl.ts [--json] [--root <dir>]
 */
import { existsSync, readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** Benchmarks v2 canonical suites (the only places new benchmark cases may land). */
export const CANONICAL_BENCH_SUITES: readonly string[] = ['advisory-replay', 'mechanism-kit', 'multihop-v2', 'oss-multihop']

/** Shared non-suite support dirs (gate specs, baselines, append-only ledger). */
export const BENCH_SUPPORT_DIRS: readonly string[] = ['baselines', 'gates', 'results']

/**
 * Transitional legacy suites still on disk, scheduled for retirement (P3: `realistic-bench`). Ceiling
 * only: deleting one passes; never add here. Retired suites live in `RETIRED_BENCH_SUITES` instead.
 */
export const LEGACY_BENCH_SUITES: readonly string[] = ['realistic-bench']

/**
 * Retired `benchmarks/*` suites. Append-only lockout: resurrecting any of these FAILS with an explicit
 * retired diagnostic (never move one back into an allowed list). `multihop-saas` was retired in Benchmarks
 * v2 P2 (its live-target apps survive only as the `tests/fixtures/multihop-compat/` test fixture).
 */
export const RETIRED_BENCH_SUITES: readonly string[] = ['multihop-saas', 'realism-suite', 'reason-bench', 'xben-25']

/** Legacy ad-hoc runners on disk at `a285c12a`. Ceiling only: deleting one passes; never add here. */
export const LEGACY_BENCHMARK_RUNNERS: readonly string[] = [
  'benchmark-agentic-matrix.ts',
  'benchmark-backend.ts',
  'benchmark-env.ts',
  'benchmark-parallel.ts',
  'benchmark-realistic-matrix.ts',
  'benchmark-realistic.ts',
]

/** Retired `scripts/benchmark-*` runners (append-only lockout; Benchmarks v2 P2 retired `benchmark-multihop.ts`). */
export const RETIRED_BENCHMARK_RUNNERS: readonly string[] = ['benchmark-multihop.ts']

/** Any script-like `scripts/benchmark-*` file counts as a runner (a `.mjs` rename must not dodge the ratchet). */
const RUNNER_RE = /^benchmark-.+\.(?:[cm]?ts|[cm]?js|tsx|jsx)$/

export interface SprawlViolation {
  code: 'unapproved_bench_dir' | 'unapproved_benchmark_runner'
  path: string
  detail: string
}

export interface SprawlReport {
  ok: boolean
  benchDirs: string[]
  runners: string[]
  legacyBenchDirsRemaining: number
  legacyRunnersRemaining: number
  violations: SprawlViolation[]
}

function listEntries(dir: string): { name: string; isDir: boolean }[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true }).map(e => ({ name: e.name, isDir: e.isDirectory() || (e.isSymbolicLink() && existsSync(join(dir, e.name, '.'))) }))
}

export function checkBenchSprawl(repoRoot: string = REPO_ROOT): SprawlReport {
  const violations: SprawlViolation[] = []
  const allowedDirs = new Set([...CANONICAL_BENCH_SUITES, ...BENCH_SUPPORT_DIRS, ...LEGACY_BENCH_SUITES])
  const benchDirs = listEntries(join(repoRoot, 'benchmarks')).filter(e => e.isDir).map(e => e.name).sort()
  for (const name of benchDirs) {
    if (!allowedDirs.has(name)) {
      violations.push({
        code: 'unapproved_bench_dir',
        path: `benchmarks/${name}`,
        detail: RETIRED_BENCH_SUITES.includes(name)
          ? `retired benchmark suite must not be resurrected; new cases must land in one of: ${CANONICAL_BENCH_SUITES.join(', ')}`
          : `new benchmark suites must land in one of: ${CANONICAL_BENCH_SUITES.join(', ')}`,
      })
    }
  }

  const allowedRunners = new Set(LEGACY_BENCHMARK_RUNNERS)
  const runners = listEntries(join(repoRoot, 'scripts')).filter(e => !e.isDir && RUNNER_RE.test(e.name)).map(e => e.name).sort()
  for (const name of runners) {
    if (!allowedRunners.has(name)) {
      const stem = name.replace(/\.[^.]+$/, '')
      const retired = RETIRED_BENCHMARK_RUNNERS.some(r => r.replace(/\.[^.]+$/, '') === stem)
      violations.push({
        code: 'unapproved_benchmark_runner',
        path: `scripts/${name}`,
        detail: retired
          ? 'retired benchmark runner must not be resurrected; benchmark commands live behind scripts/kovo-bench.ts'
          : 'new benchmark commands must live behind scripts/kovo-bench.ts',
      })
    }
  }

  return {
    ok: violations.length === 0,
    benchDirs,
    runners,
    legacyBenchDirsRemaining: benchDirs.filter(d => LEGACY_BENCH_SUITES.includes(d)).length,
    legacyRunnersRemaining: runners.filter(r => allowedRunners.has(r)).length,
    violations,
  }
}

export function formatSprawlReport(r: SprawlReport): string {
  return [
    `bench-sprawl ${r.ok ? 'PASS' : 'FAIL'} benchDirs=${r.benchDirs.length} runners=${r.runners.length} ` +
      `legacyDirs=${r.legacyBenchDirsRemaining}/${LEGACY_BENCH_SUITES.length} legacyRunners=${r.legacyRunnersRemaining}/${LEGACY_BENCHMARK_RUNNERS.length} violations=${r.violations.length}`,
    ...r.violations.map(v => `  ${v.code} ${v.path} — ${v.detail}`),
  ].join('\n')
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const rootIdx = argv.indexOf('--root')
  const root = rootIdx >= 0 && argv[rootIdx + 1] ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const report = checkBenchSprawl(root)
  console.log(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatSprawlReport(report))
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  main().then(code => { process.exitCode = code }, (err: unknown) => {
    console.error(`check-bench-sprawl: FAIL — ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
  })
}
