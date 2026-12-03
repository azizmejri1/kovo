#!/usr/bin/env node
/**
 * Unified benchmark contamination guard (Benchmarks v2 P1). Hermetic, read-only, <1s:
 *
 *   1. Cross-suite split leak — no app/repo slug may be `dev`-exposed in one Tier 3 suite and `frozen_heldout`
 *      in another (`benchmarks/advisory-replay/` vs `benchmarks/oss-multihop/` dev + sealed anchors + clean
 *      controls). Clean controls count as `dev` exposure (they run during hill-climbing).
 *   2. Front-door law — `scripts/kovo-bench.ts` and its whole relative import closure have zero `src/server/*`
 *      imports, invoke `kovo scan` through `scripts/cli.ts`, and never synthesize OpenAPI specs from briefings.
 *   3. Polyglot share — every suite × split keeps `nonTsShare >= 0.40` (JavaScript counts as TS-family): Tier 3
 *      `advisory-replay` / `oss-multihop`, and Tier 2 `multihop-v2` + `mechanism-kit` (the kit's manifest apps via the
 *      grader's own per-split discovery, so source-only apps drop out of `frozen_heldout` exactly as they do in runs).
 *
 * Prints structured counts only (no advisory ids, selectors, or file bodies). Exit 0 clean, 1 on any violation.
 *   npx tsx scripts/check-bench-contamination.ts [--json]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

import { loadAdvisoryManifest } from '../benchmarks/advisory-replay/manifest.ts'
import {
  BENCH_SPLITS,
  MIN_BENCH_NON_TS_SHARE,
  REPO_ROOT,
  discoverMechanismKitCases,
  discoverMultihopV2Cases,
  stackFamilyOf,
  type BenchSplit,
} from './lib/kovo-bench-grader.ts'

// ---------------------------------------------------------------------------------------------------------------
// 1. Cross-suite split leak
// ---------------------------------------------------------------------------------------------------------------

export interface SuiteExposure {
  suite: 'advisory-replay' | 'oss-multihop'
  slug: string
  split: BenchSplit
  stack: string
  /** Case / anchor / control id (structural id, never an advisory id). */
  source: string
}

export interface SplitLeak {
  slug: string
  dev: string[]
  frozenHeldout: string[]
}

/** Canonical app slug: lowercase alphanumerics only (`Apache Superset` / `superset` / `super-set` collide on purpose). */
export function appSlug(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '')
}

export const OSS_MULTIHOP_MANIFEST_DIR = 'benchmarks/oss-multihop/manifests'

interface OssAnchorLike {
  anchorId?: unknown
  controlId?: unknown
  project?: unknown
  split?: unknown
  language?: unknown
}

/** Reads committed oss-multihop bundles (`*.example.json` templates are skipped: they name slots, not apps). */
export function ossMultihopExposures(repoRoot: string = REPO_ROOT): SuiteExposure[] {
  const dir = join(repoRoot, OSS_MULTIHOP_MANIFEST_DIR)
  if (!existsSync(dir)) return []
  const out: SuiteExposure[] = []
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.json') || name.endsWith('.example.json')) continue
    const bundle = JSON.parse(readFileSync(join(dir, name), 'utf8')) as { anchors?: OssAnchorLike[]; cleanControls?: OssAnchorLike[] }
    for (const a of bundle.anchors ?? []) {
      if (typeof a.project !== 'string') throw new Error(`${name}: anchor without project`)
      const split: BenchSplit = a.split === 'sealed' ? 'frozen_heldout' : 'dev'
      out.push({ suite: 'oss-multihop', slug: appSlug(a.project), split, stack: String(a.language ?? 'unknown'), source: String(a.anchorId) })
    }
    for (const c of bundle.cleanControls ?? []) {
      if (typeof c.project !== 'string') throw new Error(`${name}: clean control without project`)
      out.push({ suite: 'oss-multihop', slug: appSlug(c.project), split: 'dev', stack: String(c.language ?? 'unknown'), source: String(c.controlId) })
    }
  }
  return out
}

export function advisoryReplayExposures(env: NodeJS.ProcessEnv = process.env): SuiteExposure[] {
  return loadAdvisoryManifest(env).cases.map((c) => ({ suite: 'advisory-replay', slug: appSlug(c.appId), split: c.split, stack: c.stack, source: c.id }))
}

export function findCrossSuiteSplitLeaks(exposures: readonly SuiteExposure[]): SplitLeak[] {
  const bySlug = new Map<string, SuiteExposure[]>()
  for (const e of exposures) {
    if (!bySlug.has(e.slug)) bySlug.set(e.slug, [])
    bySlug.get(e.slug)!.push(e)
  }
  const leaks: SplitLeak[] = []
  for (const [slug, list] of [...bySlug.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const dev = list.filter((e) => e.split === 'dev').map((e) => `${e.suite}:${e.source}`)
    const frozenHeldout = list.filter((e) => e.split === 'frozen_heldout').map((e) => `${e.suite}:${e.source}`)
    if (dev.length > 0 && frozenHeldout.length > 0) leaks.push({ slug, dev, frozenHeldout })
  }
  return leaks
}

// ---------------------------------------------------------------------------------------------------------------
// 2. Front-door law
// ---------------------------------------------------------------------------------------------------------------

export const FRONT_DOOR_ENTRY = 'scripts/kovo-bench.ts'
// Assembled so this checker's own source never trips a naive grep for the forbidden helper name.
const FAKE_OPENAPI_TOKEN = ['briefing', 'To', 'OpenApi'].join('')
const IMPORT_SPEC_RE = /(?:^|[^\w$.])(?:import|export)\s+(?:type\s+)?(?:[\w$*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\)|require\s*\(\s*['"]([^'"]+)['"]\s*\)/g

export interface FrontDoorViolation {
  file: string
  code: 'entry_missing' | 'src_server_import' | 'fake_openapi_synthesis' | 'front_door_not_invoked'
  detail: string
}

export function importSpecifiers(source: string): string[] {
  const out: string[] = []
  for (const m of source.matchAll(IMPORT_SPEC_RE)) out.push(m[1] ?? m[2] ?? m[3])
  return out
}

function isSrcServer(repoRoot: string, absPath: string): boolean {
  const rel = relative(repoRoot, absPath).split('\\').join('/')
  return rel === 'src/server' || rel.startsWith('src/server/')
}

/** Walks the relative-import closure of the entry; any `src/server/*` edge anywhere is a violation. */
export function checkFrontDoorLaw(repoRoot: string = REPO_ROOT, entry: string = FRONT_DOOR_ENTRY): { closure: string[]; violations: FrontDoorViolation[] } {
  const violations: FrontDoorViolation[] = []
  const entryAbs = join(repoRoot, entry)
  if (!existsSync(entryAbs)) return { closure: [], violations: [{ file: entry, code: 'entry_missing', detail: 'front-door CLI not found' }] }
  const entrySrc = readFileSync(entryAbs, 'utf8')
  if (!entrySrc.includes('scripts/cli.ts')) {
    violations.push({ file: entry, code: 'front_door_not_invoked', detail: 'must run `kovo scan` via scripts/cli.ts as a subprocess' })
  }
  const seen = new Set<string>()
  const queue = [entryAbs]
  while (queue.length > 0) {
    const file = queue.shift()!
    if (seen.has(file)) continue
    seen.add(file)
    const src = readFileSync(file, 'utf8')
    const relFile = relative(repoRoot, file)
    if (src.includes(FAKE_OPENAPI_TOKEN)) violations.push({ file: relFile, code: 'fake_openapi_synthesis', detail: 'synthesized OpenAPI specs are forbidden' })
    for (const spec of importSpecifiers(src)) {
      if (spec.startsWith('node:')) continue
      if (spec.startsWith('.')) {
        const target = resolve(dirname(file), spec)
        if (isSrcServer(repoRoot, target)) {
          violations.push({ file: relFile, code: 'src_server_import', detail: relative(repoRoot, target) })
          continue
        }
        if (target.endsWith('.ts') && existsSync(target)) queue.push(target)
      } else if (/(^|\/)src\/server(\/|$)/.test(spec)) {
        violations.push({ file: relFile, code: 'src_server_import', detail: spec })
      }
    }
  }
  return { closure: [...seen].map((f) => relative(repoRoot, f)).sort(), violations }
}

// ---------------------------------------------------------------------------------------------------------------
// 3. Polyglot share
// ---------------------------------------------------------------------------------------------------------------

export interface PolyglotCell {
  suite: string
  split: BenchSplit
  cases: number
  nonTsShare: number
  pass: boolean
}

export function polyglotCells(exposures: readonly SuiteExposure[], repoRoot: string = REPO_ROOT, min: number = MIN_BENCH_NON_TS_SHARE): PolyglotCell[] {
  const cells: PolyglotCell[] = []
  const push = (suite: string, split: BenchSplit, stacks: readonly string[]): void => {
    if (stacks.length === 0) return
    const share = Math.round((stacks.filter((s) => stackFamilyOf(s) === 'non_typescript').length / stacks.length) * 100) / 100
    cells.push({ suite, split, cases: stacks.length, nonTsShare: share, pass: share >= min })
  }
  for (const suite of ['advisory-replay', 'oss-multihop'] as const) {
    for (const split of BENCH_SPLITS) push(suite, split, exposures.filter((e) => e.suite === suite && e.split === split).map((e) => e.stack))
  }
  for (const split of BENCH_SPLITS) push('multihop-v2', split, discoverMultihopV2Cases(split, repoRoot).map((c) => c.stack))
  // Fail-closed: a missing/invalid mechanism-kit manifest throws (the CLI reports FAIL) rather than silently skipping.
  for (const split of BENCH_SPLITS) push('mechanism-kit', split, discoverMechanismKitCases(split, repoRoot).map((c) => c.stack))
  return cells
}

// ---------------------------------------------------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------------------------------------------------

export interface ContaminationReport {
  ok: boolean
  exposures: { advisoryReplay: number; ossMultihop: number }
  splitLeaks: SplitLeak[]
  frontDoor: { closureFiles: number; violations: FrontDoorViolation[] }
  polyglot: PolyglotCell[]
}

export function runBenchContaminationChecks(opts: { repoRoot?: string; env?: NodeJS.ProcessEnv; exposures?: SuiteExposure[] } = {}): ContaminationReport {
  const repoRoot = opts.repoRoot ?? REPO_ROOT
  const exposures = opts.exposures ?? [...advisoryReplayExposures(opts.env), ...ossMultihopExposures(repoRoot)]
  const splitLeaks = findCrossSuiteSplitLeaks(exposures)
  const fd = checkFrontDoorLaw(repoRoot)
  const polyglot = polyglotCells(exposures, repoRoot)
  return {
    ok: splitLeaks.length === 0 && fd.violations.length === 0 && polyglot.every((c) => c.pass),
    exposures: {
      advisoryReplay: exposures.filter((e) => e.suite === 'advisory-replay').length,
      ossMultihop: exposures.filter((e) => e.suite === 'oss-multihop').length,
    },
    splitLeaks,
    frontDoor: { closureFiles: fd.closure.length, violations: fd.violations },
    polyglot,
  }
}

export function formatContaminationReport(r: ContaminationReport): string {
  const lines = [
    `bench-contamination ${r.ok ? 'PASS' : 'FAIL'} exposures advisory-replay=${r.exposures.advisoryReplay} oss-multihop=${r.exposures.ossMultihop}`,
    `split-leak leaks=${r.splitLeaks.length}${r.splitLeaks.length ? ` slugs=${r.splitLeaks.map((l) => l.slug).join(',')}` : ''}`,
    `front-door closureFiles=${r.frontDoor.closureFiles} violations=${r.frontDoor.violations.length}`,
    ...r.frontDoor.violations.map((v) => `  ${v.code} ${v.file} ${v.detail}`),
    ...r.polyglot.map((c) => `polyglot suite=${c.suite} split=${c.split} n=${c.cases} nonTsShare=${c.nonTsShare.toFixed(2)} ${c.pass ? 'ok' : 'LOW'}`),
  ]
  return lines.join('\n')
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const report = runBenchContaminationChecks()
  console.log(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatContaminationReport(report))
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  main().then((code) => { process.exitCode = code }, (err: unknown) => {
    console.error(`check-bench-contamination: FAIL — ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
  })
}
