#!/usr/bin/env node
/**
 * Experiment quarantine guard (EXPERIMENT-HARNESS-ARCH b). Parser-only, hermetic, <1s.
 *
 * Hard-fails ONLY on structural invariants of `src/server/experiments/`:
 *   1. manifest        — every experiment subdirectory carries a valid `EXPERIMENT.json` (`id` = folder name,
 *                        `owner`, ISO `createdAt`, `hypothesis`, `winMetric`, `killCriterion`, optional `status`);
 *   2. 1-way fence     — no `src/server/**` file outside `src/server/experiments/**` imports into it
 *                        (mirrored by `scripts/check-layer-boundaries.ts`);
 *   3. no composition  — `experiments/<A>/**` never imports `experiments/<B>/**` (the shared `registry.ts`
 *                        at the experiments root is allowed);
 *   4. kernel boundary — experiments never import private kernel internals (`kernel/oracles/`,
 *                        `kernel/support/`); they go through `core/ports/kovo-scan-runtime` or `kernel/index`.
 *
 * There are deliberately NO count, age/TTL, or size caps: experiment count, `ageDays`, and `loc` are printed as
 * informational inventory telemetry and never fail the gate.
 *
 * Usage: node scripts/check-experiments.ts [--json] [--root <dir>]
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { extractImports } from './lib/ts-imports.ts'

export type ExperimentViolationKind = 'manifest' | 'fence' | 'cross-experiment' | 'kernel-private'

export interface ExperimentViolation {
  readonly kind: ExperimentViolationKind
  readonly file: string
  readonly line?: number
  readonly detail: string
}

export interface ExperimentInventoryRow {
  readonly id: string
  readonly ageDays: number | null
  readonly loc: number
  readonly status: string
}

export interface ExperimentsReport {
  readonly ok: boolean
  readonly errors: ExperimentViolation[]
  readonly inventory: ExperimentInventoryRow[]
}

export interface ValidateExperimentsOptions {
  /** Absolute `src/server/experiments` directory. */
  readonly experimentsDir: string
  /** Absolute `src/server` directory (the fence scan root). */
  readonly srcDir: string
  readonly nowMs: number
}

const SOURCE_RE = /\.(?:ts|tsx|mts|cts|js|mjs)$/
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build'])
const REQUIRED_FIELDS = [
  'id',
  'owner',
  'createdAt',
  'hypothesis',
  'winMetric',
  'killCriterion',
] as const
const STATUSES = new Set(['active', 'graduating', 'retiring'])
const ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?$/
const PRIVATE_KERNEL_DIRS = ['oracles', 'support'] as const
const DAY_MS = 86_400_000

const within = (path: string, dir: string): boolean => path === dir || path.startsWith(dir + sep)

function walkSources(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out
  for (const name of readdirSync(dir).sort()) {
    if (SKIP_DIRS.has(name)) continue
    const abs = join(dir, name)
    const st = statSync(abs)
    if (st.isDirectory()) walkSources(abs, out)
    else if (st.isFile() && SOURCE_RE.test(name)) out.push(abs)
  }
  return out
}

/** Validate one `EXPERIMENT.json`; returns the parsed manifest or pushes `manifest` violations. */
function readManifest(
  dir: string,
  id: string,
  errors: ExperimentViolation[],
): Record<string, unknown> | null {
  const file = join(dir, 'EXPERIMENT.json')
  const fail = (detail: string): null => (errors.push({ kind: 'manifest', file, detail }), null)
  if (!existsSync(file)) return fail(`experiment '${id}' has no EXPERIMENT.json`)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    return fail(`EXPERIMENT.json is not valid JSON (${(err as Error).message})`)
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    return fail('EXPERIMENT.json must be a JSON object')
  const m = raw as Record<string, unknown>
  const missing = REQUIRED_FIELDS.filter(
    k => typeof m[k] !== 'string' || (m[k] as string).trim() === '',
  )
  if (missing.length > 0)
    return fail(`EXPERIMENT.json missing non-empty string field(s): ${missing.join(', ')}`)
  if (m.id !== id)
    return fail(`EXPERIMENT.json id '${String(m.id)}' must match folder name '${id}'`)
  const created = m.createdAt as string
  if (!ISO_DATE_RE.test(created) || !Number.isFinite(Date.parse(created))) {
    return fail(`EXPERIMENT.json createdAt '${created}' is not an ISO-8601 date`)
  }
  if (m.status !== undefined && !(typeof m.status === 'string' && STATUSES.has(m.status))) {
    return fail(`EXPERIMENT.json status must be one of ${[...STATUSES].join(' | ')}`)
  }
  return m
}

function checkImports(
  file: string,
  opts: ValidateExperimentsOptions,
  rel: (p: string) => string,
  errors: ExperimentViolation[],
): void {
  const { experimentsDir, srcDir } = opts
  const inExperiments = within(file, experimentsDir)
  const ownExperiment = inExperiments ? relative(experimentsDir, file).split(sep)[0]! : null
  const isRootFile = ownExperiment !== null && !relative(experimentsDir, file).includes(sep)
  for (const edge of extractImports(readFileSync(file, 'utf8'), file)) {
    if (!edge.specifier.startsWith('.')) continue
    const target = resolve(dirname(file), edge.specifier)
    const at = { file: rel(file), line: edge.line }
    if (!inExperiments) {
      if (within(target, experimentsDir)) {
        errors.push({
          kind: 'fence',
          ...at,
          detail: `main-path module imports quarantined '${rel(target)}'`,
        })
      }
      continue
    }
    if (!isRootFile && within(target, experimentsDir)) {
      const other = relative(experimentsDir, target).split(sep)[0]!
      const otherIsDir = relative(experimentsDir, target).includes(sep)
      if (otherIsDir && other !== ownExperiment) {
        errors.push({
          kind: 'cross-experiment',
          ...at,
          detail: `experiment '${ownExperiment}' imports experiment '${other}'`,
        })
      }
    }
    for (const d of PRIVATE_KERNEL_DIRS) {
      if (within(target, join(srcDir, 'kernel', d))) {
        errors.push({
          kind: 'kernel-private',
          ...at,
          detail: `experiment imports private kernel/${d}/ ('${rel(target)}')`,
        })
      }
    }
  }
}

export function validateExperimentsDir(opts: ValidateExperimentsOptions): ExperimentsReport {
  const { experimentsDir, srcDir, nowMs } = opts
  const root = dirname(dirname(srcDir))
  const rel = (p: string): string => relative(root, p).split(sep).join('/')
  const errors: ExperimentViolation[] = []
  const inventory: ExperimentInventoryRow[] = []
  if (existsSync(experimentsDir)) {
    for (const name of readdirSync(experimentsDir).sort()) {
      const dir = join(experimentsDir, name)
      if (!statSync(dir).isDirectory()) continue
      const m = readManifest(dir, name, errors)
      const loc = walkSources(dir).reduce(
        (n, f) => n + readFileSync(f, 'utf8').split('\n').length,
        0,
      )
      const createdMs = m ? Date.parse(m.createdAt as string) : NaN
      inventory.push({
        id: name,
        ageDays: Number.isFinite(createdMs)
          ? Math.max(0, Math.floor((nowMs - createdMs) / DAY_MS))
          : null,
        loc,
        status: m ? ((m.status as string | undefined) ?? 'active') : 'invalid',
      })
    }
  }
  for (const file of walkSources(srcDir)) checkImports(file, opts, rel, errors)
  return { ok: errors.length === 0, errors, inventory }
}

export function formatExperimentsReport(r: ExperimentsReport): string {
  const lines = [`experiments: count=${r.inventory.length} (informational; no count/age/size caps)`]
  for (const row of r.inventory) {
    lines.push(`  ${row.id}  status=${row.status}  ageDays=${row.ageDays ?? 'n/a'}  loc=${row.loc}`)
  }
  for (const e of r.errors)
    lines.push(`FAIL [${e.kind}] ${e.file}${e.line ? `:${e.line}` : ''}: ${e.detail}`)
  lines.push(
    r.ok
      ? 'check-experiments: PASS'
      : `check-experiments: FAIL (${r.errors.length} structural violation(s))`,
  )
  return lines.join('\n')
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const rootIdx = argv.indexOf('--root')
  const root = resolve(
    rootIdx >= 0 && argv[rootIdx + 1]
      ? argv[rootIdx + 1]!
      : join(fileURLToPath(import.meta.url), '../..'),
  )
  const srcDir = join(root, 'src', 'server')
  const report = validateExperimentsDir({
    experimentsDir: join(srcDir, 'experiments'),
    srcDir,
    nowMs: Date.now(),
  })
  console.log(
    argv.includes('--json') ? JSON.stringify(report, null, 2) : formatExperimentsReport(report),
  )
  process.exitCode = report.ok ? 0 : 1
  return process.exitCode
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
