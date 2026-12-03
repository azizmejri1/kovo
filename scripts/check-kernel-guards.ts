#!/usr/bin/env node
/**
 * Confirmation Micro-Kernel v2 — Cut C0 structural ratchet guards (read-only over the kernel TCB).
 *
 * Scans every file listed in `scripts/kernel-manifest.json` (never written here) and enforces
 * non-regressing ratchets against `scripts/kernel-guards-baseline.json`:
 *   1. Line length (target <= 160 chars): a baselined file's count of >160-char lines and its max line
 *      length may only shrink; a file new to the manifest may carry zero >160-char lines.
 *   2. File bytes (target <= 35 KB): a baselined file already over 35 KB may not grow; any other file
 *      (baselined or new) may not exceed 35 KB; total manifest bytes may never exceed the baseline.
 *   3. Duplicate helper ratchet: local `is2xx` helper definitions and hard-coded `[401, 403]` /
 *      `401 || 403` denied-status checks across the manifest may not exceed the baselined totals.
 *
 * Usage:
 *   node scripts/check-kernel-guards.ts                    # enforce (exit 0 PASS / exit 1 FAIL)
 *   node scripts/check-kernel-guards.ts --json             # machine-readable result
 *   node scripts/check-kernel-guards.ts --write-baseline   # tighten-only rewrite of the baseline
 *   node scripts/check-kernel-guards.ts --write-baseline --allow-loosen   # deliberate, reviewed loosening
 *
 * `runKernelGuards(opts)` is exported so `scripts/worker-gate.sh` / static-check runners can call it in-process.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const MAX_LINE_LENGTH = 160
export const MAX_FILE_BYTES = 35 * 1024
export const DEFAULT_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const DEFAULT_BASELINE_REL = 'scripts/kernel-guards-baseline.json'

const DEFAULT_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** Local `is2xx`-style helper definitions: `const is2xx =`, `function is2xxStatus(`, object-literal `is2xx: (`. */
const IS2XX_DEF_RES: readonly RegExp[] = [
  /\b(?:function|const|let|var)\s+\w*[iI]s2xx\w*\s*[=(<]/g,
  /(?:^|[{,\s])\w*[iI]s2xx\w*\s*:\s*\(/gm,
]
/** Hard-coded denied-status sets: `[401, 403]`, `=== 401 || x === 403` (either order, single line). */
const DENIED_STATUS_RES: readonly RegExp[] = [
  /\[\s*40[13]\s*,\s*40[13]\s*\]/g,
  /\b401\s*\|\|[^\n|;]{0,60}?\b403\b/g,
  /\b403\s*\|\|[^\n|;]{0,60}?\b401\b/g,
]

export interface KernelFileMetrics {
  bytes: number
  longLines: number
  maxLineLength: number
  is2xxCopies: number
  deniedStatusCopies: number
}

export interface KernelGuardTotals {
  manifestFiles: number
  totalBytes: number
  over35KB: number
  over160CharLines: number
  is2xxCopies: number
  deniedStatusCopies: number
}

export interface KernelGuardsBaseline {
  version: 1
  generator: string
  targets: { maxLineLength: number; maxFileBytes: number }
  totals: KernelGuardTotals
  files: Record<string, KernelFileMetrics>
}

export interface KernelGuardsOptions {
  repoRoot?: string
  manifestPath?: string
  baselinePath?: string
  /** In-memory baseline (wins over `baselinePath`); used by unit tests and in-process callers. */
  baseline?: KernelGuardsBaseline
}

export interface KernelGuardsResult {
  ok: boolean
  violations: string[]
  /** Ratchets that could be tightened (informational; `--write-baseline` locks them in). */
  tightenable: string[]
  totals: KernelGuardTotals
  files: Record<string, KernelFileMetrics>
  summary: string
}

function countMatches(text: string, patterns: readonly RegExp[]): number {
  let n = 0
  for (const re of patterns) n += text.match(new RegExp(re.source, re.flags))?.length ?? 0
  return n
}

export function measureKernelSource(text: string): KernelFileMetrics {
  let longLines = 0
  let maxLineLength = 0
  for (const line of text.split('\n')) {
    const len = line.endsWith('\r') ? line.length - 1 : line.length
    if (len > MAX_LINE_LENGTH) longLines += 1
    if (len > maxLineLength) maxLineLength = len
  }
  return {
    bytes: Buffer.byteLength(text, 'utf8'),
    longLines,
    maxLineLength,
    is2xxCopies: countMatches(text, IS2XX_DEF_RES),
    deniedStatusCopies: countMatches(text, DENIED_STATUS_RES),
  }
}

export function readManifestFiles(manifestPath: string): string[] {
  const raw = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
  if (!Array.isArray(raw.files) || raw.files.some(f => typeof f !== 'string')) {
    throw new Error(`kernel manifest ${manifestPath} has no string[] "files" list`)
  }
  return [...new Set(raw.files as string[])].sort()
}

export function measureKernel(repoRoot: string, manifestFiles: readonly string[]): {
  files: Record<string, KernelFileMetrics>
  totals: KernelGuardTotals
  missing: string[]
} {
  const files: Record<string, KernelFileMetrics> = {}
  const missing: string[] = []
  for (const rel of manifestFiles) {
    const abs = join(repoRoot, rel)
    if (!existsSync(abs)) { missing.push(rel); continue }
    files[rel] = measureKernelSource(readFileSync(abs, 'utf8'))
  }
  const all = Object.values(files)
  const totals: KernelGuardTotals = {
    manifestFiles: manifestFiles.length,
    totalBytes: all.reduce((s, m) => s + m.bytes, 0),
    over35KB: all.filter(m => m.bytes > MAX_FILE_BYTES).length,
    over160CharLines: all.reduce((s, m) => s + m.longLines, 0),
    is2xxCopies: all.reduce((s, m) => s + m.is2xxCopies, 0),
    deniedStatusCopies: all.reduce((s, m) => s + m.deniedStatusCopies, 0),
  }
  return { files, totals, missing }
}

export function buildKernelGuardsBaseline(files: Record<string, KernelFileMetrics>, totals: KernelGuardTotals): KernelGuardsBaseline {
  const sorted: Record<string, KernelFileMetrics> = {}
  for (const k of Object.keys(files).sort()) sorted[k] = files[k]!
  return {
    version: 1,
    generator: 'scripts/check-kernel-guards.ts --write-baseline',
    targets: { maxLineLength: MAX_LINE_LENGTH, maxFileBytes: MAX_FILE_BYTES },
    totals,
    files: sorted,
  }
}

/** Pure ratchet comparison of current measurements against a baseline. */
export function compareKernelGuards(
  files: Record<string, KernelFileMetrics>,
  totals: KernelGuardTotals,
  baseline: KernelGuardsBaseline,
): { violations: string[]; tightenable: string[] } {
  const violations: string[] = []
  const tightenable: string[] = []
  for (const [rel, cur] of Object.entries(files)) {
    const base = baseline.files[rel]
    if (!base) {
      if (cur.longLines > 0) {
        violations.push(`${rel}: new manifest file has ${cur.longLines} line(s) > ${MAX_LINE_LENGTH} chars (max ${cur.maxLineLength})`)
      }
      if (cur.bytes > MAX_FILE_BYTES) violations.push(`${rel}: new manifest file is ${cur.bytes} bytes (> ${MAX_FILE_BYTES})`)
      continue
    }
    if (cur.longLines > base.longLines) {
      violations.push(`${rel}: >${MAX_LINE_LENGTH}-char lines grew ${base.longLines} -> ${cur.longLines}`)
    }
    if (cur.maxLineLength > Math.max(MAX_LINE_LENGTH, base.maxLineLength)) {
      violations.push(`${rel}: max line length grew ${base.maxLineLength} -> ${cur.maxLineLength}`)
    }
    if (base.bytes > MAX_FILE_BYTES) {
      if (cur.bytes > base.bytes) violations.push(`${rel}: over-${MAX_FILE_BYTES}-byte file grew ${base.bytes} -> ${cur.bytes} bytes`)
    } else if (cur.bytes > MAX_FILE_BYTES) {
      violations.push(`${rel}: grew past ${MAX_FILE_BYTES} bytes (${base.bytes} -> ${cur.bytes})`)
    }
    if (cur.longLines < base.longLines || cur.bytes < base.bytes) tightenable.push(rel)
  }
  const b = baseline.totals
  if (totals.totalBytes > b.totalBytes) violations.push(`total manifest bytes grew ${b.totalBytes} -> ${totals.totalBytes}`)
  if (totals.over35KB > b.over35KB) violations.push(`files over ${MAX_FILE_BYTES} bytes grew ${b.over35KB} -> ${totals.over35KB}`)
  if (totals.over160CharLines > b.over160CharLines) {
    violations.push(`total >${MAX_LINE_LENGTH}-char lines grew ${b.over160CharLines} -> ${totals.over160CharLines}`)
  }
  if (totals.is2xxCopies > b.is2xxCopies) {
    violations.push(`duplicate is2xx helper definitions grew ${b.is2xxCopies} -> ${totals.is2xxCopies}; import a shared helper instead`)
  }
  if (totals.deniedStatusCopies > b.deniedStatusCopies) {
    violations.push(`hard-coded 401/403 denied-status checks grew ${b.deniedStatusCopies} -> ${totals.deniedStatusCopies}; reuse a shared predicate`)
  }
  return { violations, tightenable }
}

export function formatKernelGuardsSummary(ok: boolean, t: KernelGuardTotals): string {
  return `check-kernel-guards: ${ok ? 'PASS' : 'FAIL'} (manifestFiles=${t.manifestFiles}, totalBytes=${t.totalBytes}, over35KB=${t.over35KB}, `
    + `over160CharLines=${t.over160CharLines}, is2xxCopies=${t.is2xxCopies}, deniedStatusCopies=${t.deniedStatusCopies})`
}

function loadBaseline(path: string): KernelGuardsBaseline {
  if (!existsSync(path)) throw new Error(`kernel guards baseline missing: ${path} (run with --write-baseline)`)
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as KernelGuardsBaseline
  if (parsed.version !== 1 || !parsed.totals || !parsed.files) throw new Error(`kernel guards baseline ${path} is malformed`)
  return parsed
}

export function runKernelGuards(opts: KernelGuardsOptions = {}): KernelGuardsResult {
  const repoRoot = resolve(opts.repoRoot ?? DEFAULT_REPO_ROOT)
  const manifestPath = resolve(repoRoot, opts.manifestPath ?? DEFAULT_MANIFEST_REL)
  const baseline = opts.baseline ?? loadBaseline(resolve(repoRoot, opts.baselinePath ?? DEFAULT_BASELINE_REL))
  const { files, totals, missing } = measureKernel(repoRoot, readManifestFiles(manifestPath))
  const { violations, tightenable } = compareKernelGuards(files, totals, baseline)
  for (const rel of missing) violations.unshift(`${rel}: listed in kernel manifest but missing on disk`)
  const ok = violations.length === 0
  return { ok, violations, tightenable, totals, files, summary: formatKernelGuardsSummary(ok, totals) }
}

/** Returns the ratchets a candidate baseline would loosen relative to the current one (empty = tighten-only). */
export function loosenedRatchets(current: KernelGuardsBaseline, candidate: KernelGuardsBaseline): string[] {
  const out: string[] = []
  const keys: ReadonlyArray<keyof KernelGuardTotals> = ['totalBytes', 'over35KB', 'over160CharLines', 'is2xxCopies', 'deniedStatusCopies']
  for (const k of keys) if (candidate.totals[k] > current.totals[k]) out.push(`totals.${k} ${current.totals[k]} -> ${candidate.totals[k]}`)
  for (const [rel, cand] of Object.entries(candidate.files)) {
    const cur = current.files[rel]
    if (!cur) continue
    if (cand.longLines > cur.longLines) out.push(`${rel}.longLines ${cur.longLines} -> ${cand.longLines}`)
    if (cand.maxLineLength > Math.max(MAX_LINE_LENGTH, cur.maxLineLength)) out.push(`${rel}.maxLineLength ${cur.maxLineLength} -> ${cand.maxLineLength}`)
    if (cand.bytes > Math.max(MAX_FILE_BYTES, cur.bytes)) out.push(`${rel}.bytes ${cur.bytes} -> ${cand.bytes}`)
  }
  return out
}

/** CLI + in-process entry (`scripts/run-static-checks.ts`): returns the exit code, never calls `process.exit()`. */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const json = argv.includes('--json')
  const repoRoot = DEFAULT_REPO_ROOT
  const baselinePath = resolve(repoRoot, DEFAULT_BASELINE_REL)
  if (argv.includes('--write-baseline')) {
    const { files, totals, missing } = measureKernel(repoRoot, readManifestFiles(resolve(repoRoot, DEFAULT_MANIFEST_REL)))
    if (missing.length > 0) {
      console.error(`check-kernel-guards: refusing to write baseline; missing manifest files: ${missing.join(', ')}`)
      return 1
    }
    const candidate = buildKernelGuardsBaseline(files, totals)
    if (existsSync(baselinePath) && !argv.includes('--allow-loosen')) {
      const loosened = loosenedRatchets(loadBaseline(baselinePath), candidate)
      if (loosened.length > 0) {
        console.error(`check-kernel-guards: --write-baseline is tighten-only; pass --allow-loosen to loosen:\n  ${loosened.join('\n  ')}`)
        return 1
      }
    }
    writeFileSync(baselinePath, `${JSON.stringify(candidate, null, 2)}\n`)
    console.log(`${formatKernelGuardsSummary(true, totals)} [baseline written]`)
    return 0
  }
  const res = runKernelGuards({ repoRoot })
  if (json) {
    console.log(JSON.stringify({ ok: res.ok, totals: res.totals, violations: res.violations, tightenable: res.tightenable }, null, 2))
  } else {
    for (const v of res.violations) console.error(`  - ${v}`)
    if (res.ok && res.tightenable.length > 0) {
      console.log(`  (ratchet can tighten for ${res.tightenable.length} file(s); run --write-baseline to lock in)`)
    }
    console.log(res.summary)
  }
  return res.ok ? 0 : 1
}

const isDirectMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isDirectMain) process.exitCode = await main()
