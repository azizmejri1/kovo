#!/usr/bin/env node
/**
 * Layer Boundary DAG Ratchet (Wave 0 stream W0-C).
 *
 * Reads the single authoritative layer schema `scripts/layer-map.json`, the legacy-debt baseline
 * `scripts/layer-baseline.json`, and the move ledger `scripts/path-moves.json` (via
 * `scripts/lib/path-aliases.ts`), scans every non-test source file under `src/**` and `worker/**`
 * with the parser-only extractor `scripts/lib/ts-imports.ts`, and enforces (fail-closed):
 *
 *   1. complete assignment   — every scanned file resolves to exactly one layer;
 *   2. shared purity         — zero `node:*` / Node builtin imports in `forbidNodeBuiltins` layers;
 *   3. worker isolation      — zero `worker/** -> src/**` imports (never baselineable); imports INTO
 *                              `worker/**` are forbidden edges except the `workerProtocol` allowance
 *                              (type-only `worker/protocol.ts` from `runtime/sandbox` / `worker-backend.ts`);
 *   4. flat-file cap         — `src/server/*.ts` count <= `maxFlatServerFiles` (no new flat files);
 *   5. forbidden edges       — every resolved cross-layer edge must satisfy `allow[from]`
 *                              (`value` implies `typeOnly`); un-baselined forbidden edges fail;
 *   6. inter-layer cycles    — SCCs over the layer graph of ALL cross-layer edges (value + typeOnly;
 *                              the allow matrix itself is a rank-ordered DAG, so any SCC is debt and
 *                              every cycle contains >= 1 forbidden edge). Enforced at EDGE level:
 *                              (a) every cycle edge — a forbidden layer pair `from -> to` whose ends
 *                              share an SCC — must be listed in the shrink-only `cycleEdges` baseline
 *                              (legacy baselines without `cycleEdges` derive it from the layer pairs of
 *                              `forbiddenEdges`), and (b) an SCC that is not a subset of a baselined SCC
 *                              (a layer newly pulled into a cycle) fails. A single all-layer baseline
 *                              SCC therefore no longer blesses arbitrary new back edges;
 *   7. file-size telemetry   — INFORMATIONAL ONLY (`FILE-SIZE-CAP: b`): files under layered `src/server/<layer>/`
 *                              dirs above `fileCaps.default` lines (except `fileCaps.data` globs) are reported in
 *                              `fileSizeAdvisories`; they never become violations or affect the exit code;
 *   8. experiments fence    — `src/server/experiments/**` is a quarantine zone outside the layer DAG: its files
 *                              need no layer (their outbound rules live in `scripts/check-experiments.ts`), and
 *                              ANY import into it from a file outside it fails (never baselineable).
 *
 * Ledger-recorded pure re-export shims (D3 = A) are tolerated: their forwarding edges to their recorded
 * `to` targets are exempt, and edges INTO a shim are followed through to the shim's re-export targets.
 * Baseline keys resolve through ledger aliases, so a recorded move never surfaces as a new violation.
 *
 * Usage:
 *   node scripts/check-layer-boundaries.ts [--json] [--root <dir>] [--layer-map <path>]
 *        [--baseline <path>] [--path-moves <path>]
 *   node scripts/check-layer-boundaries.ts --write-baseline [--allow-add] [--allow-cycle-add]
 *     (removal-only once a baseline exists; `--allow-add` records new forbidden file edges explicitly;
 *     new cycle edges / SCC members additionally need the explicit `--allow-cycle-add` override)
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  EMPTY_MOVE_LEDGER,
  expandPathAliases,
  isKovoRepoRoot,
  loadMoveLedger,
  resolveSplitTargets,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import {
  extractResolvedImports,
  loadResolverConfig,
  reexportShimSpecifiers,
  resolveSpecifier,
} from './lib/ts-imports.ts'
import type { ImportEdgeKind, ResolverConfig } from './lib/ts-imports.ts'
import { DEFAULT_LAYER_MAP, loadLayerMap, matchesAnyGlob, matchesGlob } from './check-extension-footprint.ts'
import type { LayerMap } from './check-extension-footprint.ts'

// Layer-map schema types, glob matching, and structural validation live in the TypeScript-free
// `check-extension-footprint.ts` so its `--self-check` stays well under 100ms.

export interface BaselineEdge {
  readonly from: string
  readonly to: string
  readonly kind: ImportEdgeKind
  readonly fromLayer: string
  readonly toLayer: string
}

/** Layer-level forbidden edge whose endpoints share an inter-layer SCC (it closes a cycle). */
export interface LayerCycleEdge {
  readonly fromLayer: string
  readonly toLayer: string
}

export interface LayerBaseline {
  readonly version: 1
  readonly forbiddenEdges: readonly BaselineEdge[]
  readonly layerCycles: readonly (readonly string[])[]
  /** Shrink-only allowlist of cycle edges; absent in legacy baselines (derived from `forbiddenEdges`). */
  readonly cycleEdges?: readonly LayerCycleEdge[]
}

export const DEFAULT_LAYER_BASELINE = 'scripts/layer-baseline.json'
export const DEFAULT_PATH_MOVES = 'scripts/path-moves.json'
const SOURCE_FILE_RE = /\.(?:ts|tsx|mts|cts)$/
const SKIP_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$/
const SCAN_ROOTS = ['src', 'worker'] as const
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.output', '.vinxi'])
const FLAT_SERVER_RE = /^src\/server\/[^/]+\.(?:ts|tsx|mts|cts)$/
const LAYERED_SERVER_RE = /^src\/server\/([^/]+)\//
const EXPERIMENTS_PREFIX = 'src/server/experiments/'
const isExperimentFile = (f: string): boolean => f.startsWith(EXPERIMENTS_PREFIX)

function isGlobPattern(s: string): boolean {
  return /[*?{]/.test(s)
}

function loadBaseline(path: string): LayerBaseline | null {
  if (!existsSync(path)) return null
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<LayerBaseline>
  if (parsed.version !== 1 || !Array.isArray(parsed.forbiddenEdges) || !Array.isArray(parsed.layerCycles)) {
    throw new Error(`${path}: invalid layer baseline (expected { version: 1, forbiddenEdges: [], layerCycles: [] })`)
  }
  const ce = parsed.cycleEdges
  if (ce !== undefined && (!Array.isArray(ce) || ce.some(e => typeof e?.fromLayer !== 'string' || typeof e?.toLayer !== 'string'))) {
    throw new Error(`${path}: invalid layer baseline cycleEdges (expected [{ fromLayer, toLayer }])`)
  }
  return parsed as LayerBaseline
}

// ---------------------------------------------------------------------------------------------
// Layer resolution
// ---------------------------------------------------------------------------------------------

export interface LayerResolver {
  layerOf(file: string): string | null
  /** Non-fatal schema notes (e.g. legacyAssign entries shadowed by a layer glob). */
  readonly ambiguities: string[]
}

export function createLayerResolver(map: LayerMap): LayerResolver {
  const exact = new Map<string, string>()
  const legacyGlobs: { glob: string; layer: string }[] = []
  for (const [k, v] of Object.entries(map.legacyAssign)) {
    if (isGlobPattern(k)) legacyGlobs.push({ glob: k, layer: v })
    else exact.set(k, v)
  }
  legacyGlobs.sort((a, b) => b.glob.length - a.glob.length)
  const ambiguities: string[] = []
  const cache = new Map<string, string | null>()
  const layerOf = (file: string): string | null => {
    if (cache.has(file)) return cache.get(file)!
    let layer: string | null = exact.get(file) ?? null
    if (layer === null) {
      const hits = Object.entries(map.layers).filter(([, def]) => matchesAnyGlob(file, def.globs)).map(([n]) => n)
      if (hits.length > 1) ambiguities.push(`${file}: matches multiple layer globs (${hits.join(', ')})`)
      layer = hits.length === 1 ? hits[0]! : null
    }
    if (layer === null) layer = legacyGlobs.find(g => matchesGlob(file, g.glob))?.layer ?? null
    cache.set(file, layer)
    return layer
  }
  return { layerOf, ambiguities }
}

// ---------------------------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------------------------

export function collectSourceFiles(rootDir: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    const abs = join(rootDir, rel)
    if (!existsSync(abs)) return
    for (const name of readdirSync(abs).sort()) {
      if (SKIP_DIRS.has(name)) continue
      const childRel = `${rel}/${name}`
      const st = statSync(join(rootDir, childRel))
      if (st.isDirectory()) walk(childRel)
      else if (st.isFile() && SOURCE_FILE_RE.test(name) && !SKIP_FILE_RE.test(name)) out.push(childRel)
    }
  }
  for (const r of SCAN_ROOTS) walk(r)
  return out
}

export type ViolationKind =
  | 'unassigned'
  | 'node-builtin-in-shared'
  | 'worker-imports-src'
  | 'flat-server-cap'
  | 'forbidden-edge'
  | 'layer-cycle'
  | 'layer-cycle-edge'
  | 'schema'
  | 'experiments-fence'

export interface Violation {
  readonly kind: ViolationKind
  readonly file?: string
  readonly line?: number
  readonly detail: string
}

export interface LayerEdge {
  readonly from: string
  readonly to: string
  readonly kind: ImportEdgeKind
  readonly fromLayer: string
  readonly toLayer: string
  readonly line: number
}

export interface CheckLayerBoundariesOptions {
  readonly rootDir?: string
  readonly layerMapPath?: string
  readonly baselinePath?: string
  readonly pathMovesPath?: string
  readonly writeBaseline?: boolean
  readonly allowAdd?: boolean
  /** Explicit override: let `--write-baseline` record NEW cycle edges / SCC members. */
  readonly allowCycleAdd?: boolean
}

/** Informational file-size report row (never a violation). */
export interface FileSizeAdvisory {
  readonly file: string
  readonly lines: number
  readonly threshold: number
  /** Recorded in `scripts/path-moves.json` as a move target (legacy file). */
  readonly ledgerMoved: boolean
}

export interface LayerBoundaryReport {
  readonly ok: boolean
  readonly filesScanned: number
  readonly flatServerFiles: number
  readonly maxFlatServerFiles: number
  readonly layerCounts: Record<string, number>
  readonly shims: string[]
  readonly violations: Violation[]
  readonly forbiddenEdges: LayerEdge[]
  readonly baselinedForbiddenEdges: number
  readonly staleBaselineEdges: BaselineEdge[]
  readonly layerCycles: string[][]
  readonly staleBaselineCycles: string[][]
  /** Current cycle edges (forbidden layer pairs inside an SCC). */
  readonly cycleEdges: LayerCycleEdge[]
  readonly staleBaselineCycleEdges: LayerCycleEdge[]
  /** Where the cycle-edge allowance came from (`forbiddenEdges` = legacy baseline without `cycleEdges`). */
  readonly cycleEdgeSource: 'cycleEdges' | 'forbiddenEdges' | 'none'
  readonly warnings: string[]
  /** Informational file-size telemetry (`> fileCaps.default` lines); never affects `ok`. */
  readonly fileSizeAdvisories: FileSizeAdvisory[]
  readonly wroteBaseline?: string
  readonly durationMs: number
}

interface ShimInfo {
  /** Resolved re-export targets that are ledger-recorded destinations of this shim. */
  readonly targets: readonly string[]
}

function detectShims(
  files: readonly string[],
  texts: ReadonlyMap<string, string>,
  ledger: PathMoveLedger,
  config: ResolverConfig,
): Map<string, ShimInfo> {
  const shims = new Map<string, ShimInfo>()
  if (ledger.moves.length === 0) return shims
  for (const file of files) {
    const destinations = new Set(resolveSplitTargets(file, ledger).filter(t => t !== file))
    for (const m of ledger.moves) if (m.from === file) destinations.add(m.to)
    if (destinations.size === 0) continue
    const specs = reexportShimSpecifiers(texts.get(file)!, file)
    if (!specs) continue
    const targets = specs
      .map(s => resolveSpecifier(s, file, config).resolved)
      .filter((t): t is string => t !== null && destinations.has(t))
    if (targets.length > 0) shims.set(file, { targets })
  }
  return shims
}

/** Follow an import target through ledger-tracked pure shims (bounded depth). */
function followShims(target: string, shims: ReadonlyMap<string, ShimInfo>): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  const stack = [target]
  while (stack.length > 0) {
    const t = stack.pop()!
    if (seen.has(t)) continue
    seen.add(t)
    const shim = shims.get(t)
    if (shim && seen.size < 64) stack.push(...shim.targets)
    else out.push(t)
  }
  return out
}

function isAllowed(map: LayerMap, fromLayer: string, toLayer: string, kind: ImportEdgeKind): boolean {
  if (fromLayer === toLayer) return true
  const allow = map.allow[fromLayer]
  if (!allow) return false
  if (allow.value.includes(toLayer)) return true
  return kind === 'typeOnly' && allow.typeOnly.includes(toLayer)
}

function isWorkerProtocolAllowance(map: LayerMap, from: string, fromLayer: string, to: string, kind: ImportEdgeKind): boolean {
  const wp = map.workerProtocol
  return to === wp.file && kind === 'typeOnly' && fromLayer === 'runtime' && matchesAnyGlob(from, wp.typeOnlyImporters)
}

/** Tarjan SCC over the layer-level graph; returns SCCs with >1 layer (sorted). */
export function layerSccs(edges: Iterable<{ fromLayer: string; toLayer: string }>): string[][] {
  const adj = new Map<string, Set<string>>()
  for (const e of edges) {
    if (e.fromLayer === e.toLayer) continue
    if (!adj.has(e.fromLayer)) adj.set(e.fromLayer, new Set())
    if (!adj.has(e.toLayer)) adj.set(e.toLayer, new Set())
    adj.get(e.fromLayer)!.add(e.toLayer)
  }
  let index = 0
  const idx = new Map<string, number>()
  const low = new Map<string, number>()
  const onStack = new Set<string>()
  const stack: string[] = []
  const out: string[][] = []
  const strong = (v: string): void => {
    idx.set(v, index); low.set(v, index); index += 1
    stack.push(v); onStack.add(v)
    for (const w of [...adj.get(v)!].sort()) {
      if (!idx.has(w)) { strong(w); low.set(v, Math.min(low.get(v)!, low.get(w)!)) }
      else if (onStack.has(w)) low.set(v, Math.min(low.get(v)!, idx.get(w)!))
    }
    if (low.get(v) === idx.get(v)) {
      const comp: string[] = []
      let w: string
      do { w = stack.pop()!; onStack.delete(w); comp.push(w) } while (w !== v)
      if (comp.length > 1) out.push(comp.sort())
    }
  }
  for (const v of [...adj.keys()].sort()) if (!idx.has(v)) strong(v)
  return out.sort((a, b) => a.join(',').localeCompare(b.join(',')))
}

const edgeKey = (from: string, to: string): string => `${from}\u0000${to}`
const layerPairKey = (e: LayerCycleEdge): string => `${e.fromLayer}->${e.toLayer}`

/** Forbidden layer pairs whose endpoints share an SCC — the edges that close inter-layer cycles (sorted, unique). */
export function layerCycleEdges(
  forbidden: Iterable<{ fromLayer: string; toLayer: string }>,
  sccs: readonly (readonly string[])[],
): LayerCycleEdge[] {
  const sccOf = new Map<string, number>()
  sccs.forEach((c, i) => { for (const l of c) sccOf.set(l, i) })
  const out = new Map<string, LayerCycleEdge>()
  for (const e of forbidden) {
    const s = sccOf.get(e.fromLayer)
    if (e.fromLayer === e.toLayer || s === undefined || s !== sccOf.get(e.toLayer)) continue
    const edge = { fromLayer: e.fromLayer, toLayer: e.toLayer }
    out.set(layerPairKey(edge), edge)
  }
  return [...out.values()].sort((a, b) => a.fromLayer.localeCompare(b.fromLayer) || a.toLayer.localeCompare(b.toLayer))
}

function baselineCovers(
  index: ReadonlyMap<string, ImportEdgeKind>,
  edge: { from: string; to: string; kind: ImportEdgeKind },
  ledger: PathMoveLedger,
): string | null {
  const fromAliases = ledger.moves.length === 0 ? [edge.from] : expandPathAliases(edge.from, ledger)
  const toAliases = ledger.moves.length === 0 ? [edge.to] : expandPathAliases(edge.to, ledger)
  for (const f of fromAliases) {
    for (const t of toAliases) {
      const k = edgeKey(f, t)
      const kind = index.get(k)
      if (kind === 'value' || (kind === 'typeOnly' && edge.kind === 'typeOnly')) return k
    }
  }
  return null
}

function countLines(text: string): number {
  if (text.length === 0) return 0
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

interface ScanContext {
  readonly rootDir: string
  readonly map: LayerMap
  readonly ledger: PathMoveLedger
  readonly config: ResolverConfig
  readonly resolver: LayerResolver
}

function scanEdges(
  ctx: ScanContext,
  files: readonly string[],
  texts: ReadonlyMap<string, string>,
  shims: ReadonlyMap<string, ShimInfo>,
  violations: Violation[],
  warnings: string[],
): LayerEdge[] {
  const fileSet = new Set(files)
  const merged = new Map<string, LayerEdge>()
  for (const from of files) {
    const fromLayer = ctx.resolver.layerOf(from)
    const shim = shims.get(from)
    if (!fromLayer) continue // reported as unassigned
    const def = ctx.map.layers[fromLayer]!
    for (const edge of extractResolvedImports(from, ctx.config, texts.get(from))) {
      if (edge.isNodeBuiltin) {
        if (def.forbidNodeBuiltins) {
          violations.push({ kind: 'node-builtin-in-shared', file: from, line: edge.line, detail: `${fromLayer} layer must stay isomorphic: '${edge.specifier}' (${edge.kind}) import is forbidden` })
        }
        continue
      }
      if (!edge.isLocal) continue
      if (edge.resolved === null) { warnings.push(`${from}:${edge.line}: unresolved local import '${edge.specifier}'`); continue }
      if (!SOURCE_FILE_RE.test(edge.resolved)) continue // css/json/md assets carry no layer semantics
      if (shim && shim.targets.includes(edge.resolved)) continue // D3=A forwarding edge of a recorded shim
      for (const to of followShims(edge.resolved, shims)) {
        if (to === from) continue
        if (isExperimentFile(to)) {
          violations.push({ kind: 'experiments-fence', file: from, line: edge.line, detail: `1-way fence: import of quarantined '${to}' is forbidden outside src/server/experiments/**` })
          continue
        }
        let toLayer: string
        if (fileSet.has(to)) toLayer = ctx.resolver.layerOf(to) ?? '(unassigned)'
        else if (/^(?:src|worker)\//.test(to)) toLayer = ctx.resolver.layerOf(to) ?? '(unscanned)'
        else toLayer = '(outside)'
        if (fromLayer === 'worker' && toLayer !== 'worker') {
          violations.push({ kind: 'worker-imports-src', file: from, line: edge.line, detail: `worker/** is isolated: import of '${to}' is forbidden` })
          continue
        }
        if (toLayer === '(unassigned)') continue // the target is itself reported as unassigned
        if (isWorkerProtocolAllowance(ctx.map, from, fromLayer, to, edge.kind)) continue
        if (toLayer === fromLayer) continue
        const k = edgeKey(from, to)
        const prev = merged.get(k)
        if (!prev || (prev.kind === 'typeOnly' && edge.kind === 'value')) {
          merged.set(k, { from, to, kind: edge.kind, fromLayer, toLayer, line: prev?.line ?? edge.line })
        }
      }
    }
  }
  return [...merged.values()].sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to))
}

function fileSizeAdvisories(ctx: ScanContext, files: readonly string[], texts: ReadonlyMap<string, string>): FileSizeAdvisory[] {
  const out: FileSizeAdvisory[] = []
  const serverLayerDirs = new Set<string>()
  for (const def of Object.values(ctx.map.layers)) {
    for (const g of def.globs) { const m = LAYERED_SERVER_RE.exec(g); if (m) serverLayerDirs.add(m[1]!) }
  }
  for (const file of files) {
    const m = LAYERED_SERVER_RE.exec(file)
    if (!m || !serverLayerDirs.has(m[1]!)) continue
    if (matchesAnyGlob(file, ctx.map.fileCaps.data)) continue
    const lines = countLines(texts.get(file)!)
    if (lines <= ctx.map.fileCaps.default) continue
    out.push({ file, lines, threshold: ctx.map.fileCaps.default, ledgerMoved: ctx.ledger.moves.some(mv => mv.to === file) })
  }
  return out
}

function serializeBaseline(edges: readonly BaselineEdge[], cycles: readonly (readonly string[])[], cycleEdges: readonly LayerCycleEdge[]): string {
  const sortedEdges = [...edges].sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to))
  const sortedCycles = cycles.map(c => [...c].sort()).sort((a, b) => a.join(',').localeCompare(b.join(',')))
  const edgeLines = sortedEdges.map(e => `    ${JSON.stringify({ from: e.from, to: e.to, kind: e.kind, fromLayer: e.fromLayer, toLayer: e.toLayer })}`)
  const cycleLines = sortedCycles.map(c => `    ${JSON.stringify(c)}`)
  const cycleEdgeLines = cycleEdges.map(e => `    ${JSON.stringify({ fromLayer: e.fromLayer, toLayer: e.toLayer })}`)
  return [
    '{',
    '  "version": 1,',
    '  "generator": "node scripts/check-layer-boundaries.ts --write-baseline",',
    `  "summary": ${JSON.stringify({ forbiddenEdges: sortedEdges.length, layerCycles: sortedCycles.length, cycleEdges: cycleEdges.length })},`,
    edgeLines.length > 0 ? `  "forbiddenEdges": [\n${edgeLines.join(',\n')}\n  ],` : '  "forbiddenEdges": [],',
    cycleLines.length > 0 ? `  "layerCycles": [\n${cycleLines.join(',\n')}\n  ],` : '  "layerCycles": [],',
    cycleEdgeLines.length > 0 ? `  "cycleEdges": [\n${cycleEdgeLines.join(',\n')}\n  ]` : '  "cycleEdges": []',
    '}',
    '',
  ].join('\n')
}

function loadLedgerFor(rootDir: string, pathMovesPath: string | undefined): PathMoveLedger {
  if (pathMovesPath) return loadMoveLedger(rootDir, pathMovesPath, { allowMissing: false })
  if (!existsSync(join(rootDir, DEFAULT_PATH_MOVES)) && !isKovoRepoRoot(rootDir)) return EMPTY_MOVE_LEDGER
  return loadMoveLedger(rootDir, DEFAULT_PATH_MOVES, { allowMissing: false })
}

/** Run the full layer-boundary ratchet (programmatic entry point). */
export function checkLayerBoundaries(options: CheckLayerBoundariesOptions = {}): LayerBoundaryReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const map = loadLayerMap(resolve(rootDir, options.layerMapPath ?? DEFAULT_LAYER_MAP))
  const baselinePath = resolve(rootDir, options.baselinePath ?? DEFAULT_LAYER_BASELINE)
  const baseline = loadBaseline(baselinePath)
  const ledger = loadLedgerFor(rootDir, options.pathMovesPath)
  const ctx: ScanContext = { rootDir, map, ledger, config: loadResolverConfig(rootDir), resolver: createLayerResolver(map) }
  const violations: Violation[] = []
  const warnings: string[] = []

  // 8. Experiments are a quarantine zone outside the DAG (scripts/check-experiments.ts owns their outbound rules).
  const files = collectSourceFiles(rootDir).filter(f => !isExperimentFile(f))
  const texts = new Map(files.map(f => [f, readFileSync(join(rootDir, f), 'utf8')] as const))
  const shims = detectShims(files, texts, ledger, ctx.config)

  // 1. Complete assignment.
  const layerCounts: Record<string, number> = {}
  for (const f of files) {
    const layer = ctx.resolver.layerOf(f)
    if (layer) layerCounts[layer] = (layerCounts[layer] ?? 0) + 1
    else if (!shims.has(f)) violations.push({ kind: 'unassigned', file: f, detail: 'no layer glob or legacyAssign entry in scripts/layer-map.json' })
  }
  for (const a of ctx.resolver.ambiguities) violations.push({ kind: 'schema', detail: a })

  // 4. Flat-file cap.
  const flatServerFiles = files.filter(f => FLAT_SERVER_RE.test(f)).length
  if (flatServerFiles > map.maxFlatServerFiles) {
    violations.push({ kind: 'flat-server-cap', detail: `${flatServerFiles} flat src/server/*.ts files > maxFlatServerFiles ${map.maxFlatServerFiles} (new code belongs in a layer directory)` })
  }

  // 2, 3, 5. Edge scan.
  const edges = scanEdges(ctx, files, texts, shims, violations, warnings)
  const forbidden = edges.filter(e => !isAllowed(map, e.fromLayer, e.toLayer, e.kind))
  const baseIndex = new Map<string, ImportEdgeKind>()
  for (const b of baseline?.forbiddenEdges ?? []) {
    const k = edgeKey(b.from, b.to)
    if (baseIndex.get(k) !== 'value') baseIndex.set(k, b.kind)
  }
  const usedKeys = new Set<string>()
  let baselinedForbiddenEdges = 0
  const newForbidden: LayerEdge[] = []
  for (const e of forbidden) {
    const hit = baselineCovers(baseIndex, e, ledger)
    if (hit) { usedKeys.add(hit); baselinedForbiddenEdges += 1 } else newForbidden.push(e)
  }
  for (const e of newForbidden) {
    violations.push({ kind: 'forbidden-edge', file: e.from, line: e.line, detail: `${e.fromLayer} -> ${e.toLayer} (${e.kind}) import of '${e.to}' violates allow.${e.fromLayer}` })
  }
  const staleBaselineEdges = (baseline?.forbiddenEdges ?? []).filter(b => !usedKeys.has(edgeKey(b.from, b.to)))

  // 6. Inter-layer cycles over ALL cross-layer edges: (b) SCC membership, (a) edge-level cycle edges.
  const layerCycles = layerSccs(edges)
  const baseCycles = (baseline?.layerCycles ?? []).map(c => new Set(c))
  const newCycles = layerCycles.filter(c => !baseCycles.some(b => c.every(l => b.has(l))))
  for (const c of newCycles) violations.push({ kind: 'layer-cycle', detail: `inter-layer cycle {${c.join(', ')}} is not covered by a baselined SCC` })
  const staleBaselineCycles = (baseline?.layerCycles ?? [])
    .filter(b => !layerCycles.some(c => b.every(l => c.includes(l))))
    .map(b => [...b])
  const cycleEdges = layerCycleEdges(forbidden, layerCycles)
  const cycleEdgeSource = baseline === null ? 'none' : baseline.cycleEdges ? 'cycleEdges' : 'forbiddenEdges'
  const allowedCycleEdges = new Set((baseline?.cycleEdges ?? baseline?.forbiddenEdges ?? []).map(layerPairKey))
  if (cycleEdgeSource === 'forbiddenEdges') {
    warnings.push('layer baseline has no cycleEdges: deriving the cycle-edge allowance from forbiddenEdges layer pairs (pin it via --write-baseline)')
  }
  const newCycleEdges = cycleEdges.filter(e => !allowedCycleEdges.has(layerPairKey(e)))
  for (const e of newCycleEdges) {
    const sample = forbidden.find(f => f.fromLayer === e.fromLayer && f.toLayer === e.toLayer)
    violations.push({
      kind: 'layer-cycle-edge',
      file: sample?.from,
      line: sample?.line,
      detail: `${e.fromLayer} -> ${e.toLayer} closes an inter-layer cycle and is not a baselined cycle edge (import of '${sample?.to ?? '?'}')`,
    })
  }
  const currentCycleKeys = new Set(cycleEdges.map(layerPairKey))
  const staleBaselineCycleEdges = (baseline?.cycleEdges ?? []).filter(e => !currentCycleKeys.has(layerPairKey(e))).map(e => ({ ...e }))

  // 7. Informational file-size telemetry inside layered src/server/<layer>/ dirs (never a violation).
  const sizeAdvisories = fileSizeAdvisories(ctx, files, texts)

  let wroteBaseline: string | undefined
  if (options.writeBaseline) {
    const structural = violations.filter(v => v.kind !== 'forbidden-edge' && v.kind !== 'layer-cycle' && v.kind !== 'layer-cycle-edge')
    const cycleAdditions = newCycles.length + newCycleEdges.length
    const edgeOk = newForbidden.length === 0 || options.allowAdd === true
    const cycleOk = cycleAdditions === 0 || options.allowCycleAdd === true
    if (structural.length === 0 && (baseline === null || (edgeOk && cycleOk))) {
      writeFileSync(baselinePath, serializeBaseline(forbidden, layerCycles, cycleEdges))
      wroteBaseline = baselinePath
      violations.splice(0, violations.length)
    } else if (baseline !== null) {
      if (!edgeOk) warnings.push(`--write-baseline is removal-only: ${newForbidden.length} new forbidden edge(s) need --allow-add`)
      if (!cycleOk) warnings.push(`--write-baseline is shrink-only for cycles: ${cycleAdditions} new cycle edge(s)/SCC(s) need --allow-cycle-add`)
    }
  }

  return {
    ok: violations.length === 0,
    filesScanned: files.length,
    flatServerFiles,
    maxFlatServerFiles: map.maxFlatServerFiles,
    layerCounts,
    shims: [...shims.keys()].sort(),
    violations,
    forbiddenEdges: forbidden,
    baselinedForbiddenEdges,
    staleBaselineEdges: wroteBaseline ? [] : staleBaselineEdges,
    layerCycles,
    staleBaselineCycles: wroteBaseline ? [] : staleBaselineCycles,
    cycleEdges,
    staleBaselineCycleEdges: wroteBaseline ? [] : staleBaselineCycleEdges,
    cycleEdgeSource,
    warnings,
    fileSizeAdvisories: sizeAdvisories,
    wroteBaseline,
    durationMs: Date.now() - t0,
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function parseArgs(argv: readonly string[]): CheckLayerBoundariesOptions & { json: boolean; help: boolean } {
  const opts: { -readonly [K in keyof CheckLayerBoundariesOptions]: CheckLayerBoundariesOptions[K] } & { json: boolean; help: boolean } = { json: false, help: false }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (!v || v.startsWith('--')) throw new Error(`${flag} requires a value`)
    return v
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--json') opts.json = true
    else if (a === '--write-baseline') opts.writeBaseline = true
    else if (a === '--allow-add') opts.allowAdd = true
    else if (a === '--allow-cycle-add') opts.allowCycleAdd = true
    else if (a === '--root') { opts.rootDir = value(i, a); i += 1 }
    else if (a === '--layer-map') { opts.layerMapPath = value(i, a); i += 1 }
    else if (a === '--baseline') { opts.baselinePath = value(i, a); i += 1 }
    else if (a === '--path-moves') { opts.pathMovesPath = value(i, a); i += 1 }
    else if (a === '-h' || a === '--help') opts.help = true
    else throw new Error(`unknown option: ${a}`)
  }
  return opts
}

function printReport(r: LayerBoundaryReport): void {
  const status = r.ok ? 'PASS' : 'FAIL'
  const counts = Object.entries(r.layerCounts).sort().map(([l, n]) => `${l}=${n}`).join(' ')
  console.log(
    `check-layer-boundaries ${status} (${r.durationMs}ms): ${r.filesScanned} files [${counts}]; ` +
      `flat src/server ${r.flatServerFiles}/${r.maxFlatServerFiles}; forbidden edges ${r.forbiddenEdges.length} ` +
      `(${r.baselinedForbiddenEdges} baselined); layer SCCs ${r.layerCycles.length}; cycle edges ${r.cycleEdges.length} ` +
      `(allowance: ${r.cycleEdgeSource}); shims ${r.shims.length}`,
  )
  for (const v of r.violations) console.error(`FAIL [${v.kind}] ${v.file ? `${v.file}${v.line ? `:${v.line}` : ''}: ` : ''}${v.detail}`)
  for (const w of r.warnings) console.log(`WARN ${w}`)
  for (const a of r.fileSizeAdvisories) {
    const legacy = a.ledgerMoved ? '; ledger-moved legacy file' : ''
    console.log(`INFO [file-size] ${a.file}: ${a.lines} lines > ${a.threshold} (informational${legacy})`)
  }
  if (r.staleBaselineEdges.length > 0 || r.staleBaselineCycles.length > 0 || r.staleBaselineCycleEdges.length > 0) {
    console.log(
      `NOTE: ${r.staleBaselineEdges.length} baselined edge(s), ${r.staleBaselineCycles.length} baselined cycle(s) and ` +
        `${r.staleBaselineCycleEdges.length} cycle edge(s) are resolved — ` +
        'prune via: node scripts/check-layer-boundaries.ts --write-baseline',
    )
  }
  if (r.wroteBaseline) console.log(`wrote ${r.wroteBaseline}`)
}

export function main(): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    console.error(`check-layer-boundaries: ${(err as Error).message}`)
    process.exit(2)
  }
  if (opts.help) {
    console.log('Usage: node scripts/check-layer-boundaries.ts [--json] [--write-baseline [--allow-add] [--allow-cycle-add]] [--root <dir>] [--layer-map <p>] [--baseline <p>] [--path-moves <p>]')
    return
  }
  try {
    const report = checkLayerBoundaries(opts)
    if (opts.json) console.log(JSON.stringify(report, null, 2))
    else printReport(report)
    process.exit(report.ok ? 0 : 1)
  } catch (err) {
    console.error(`FAIL [config] check-layer-boundaries: ${(err as Error).message}`)
    process.exit(1)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
