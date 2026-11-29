/**
 * Tool-surface SPI (Wave 2 stream W2-C): one declarative `ToolDefinition` per logical capability,
 * projected onto the three LLM-visible tool surfaces Kovo ships:
 *
 *   - `granular`     : the v5/v8 worker toolset (`buildWorkerTools`, ~45 single-purpose tools whose
 *                      category/settlement policy lives in `AGENT_TOOL_REGISTRY`);
 *   - `consolidated` : the decoupled Exploiter toolset (`buildConsolidatedExploiterToolset`, 11-14
 *                      action/op-grouped tools such as `http({ mode })` or `probe({ kind })`);
 *   - `ptc`          : Code Mode / PTC (`buildPtcExploiterToolset`, `execute_code` plus the shared core
 *                      tools) whose sandboxed `kovo.*` RPC ops bind to the consolidated handlers.
 *
 * Builders keep owning the byte-identical JSON schemas and execution closures (pinned by
 * `tests/golden-tool-schemas.test.ts`); every builder routes its registrations through
 * `projectToolsForSurface`, which is the single authoritative place that decides availability
 * (pack enablement + per-surface predicates such as the E2-B Docker repo-explorer rule) and
 * `executionMode`. An unregistered tool name fails closed at build time so the three surfaces can
 * never drift from the catalog (`runtime/tools/catalog.ts`).
 */
import type { ToolRegistration } from '@earendil-works/pi-durable'
import { AGENT_TOOL_REGISTRY, PARALLEL_READ_ONLY_TOOLS, type AgentToolName } from './agent-tool-registry.ts'
import { KOVO_TOOL_PACKS } from './catalog.ts'
import type { ConsolidatedExploiterHandlers } from './exploiter-tools.ts'

/** The three LLM-visible tool surfaces. */
export type ToolSurface = 'granular' | 'consolidated' | 'ptc'

/** Logical pack ids (see `KOVO_TOOL_PACKS`). */
export type ToolPackId = 'http-browser' | 'repo-sandbox' | 'run-state' | 'skills-board' | 'proof' | 'ptc'

/** Runtime facts the projector needs; derived by each builder from its handlers/options. */
export interface ToolProjectionContext {
  /**
   * E2-B: the Docker worker sandbox explores read-only `/repos/*` itself (`derive_evidence` /
   * `sandbox_exec`), retiring the host repo fallbacks (`read_repo_file`, `search_repo`, `repo`).
   */
  readonly sandboxRepoExplorer: boolean
  /** Staged/mounted repositories are available to this assignment. */
  readonly hasMountedRepos: boolean
  /** Explicit pack allowlist; omitted means every pack is enabled. */
  readonly enabledPacks?: readonly ToolPackId[]
}

export type ToolAvailability = (ctx: ToolProjectionContext) => boolean

/** Action/op grouping of a consolidated tool: the discriminating schema field and its enum values. */
export interface ToolSelector {
  readonly field: string
  readonly values: readonly string[]
}

/** Granular projection: policy flags come from `AGENT_TOOL_REGISTRY` (never duplicated here). */
export interface GranularToolProjection {
  readonly name: AgentToolName
  readonly available?: ToolAvailability
}

/** Consolidated / PTC top-level tool projection. */
export interface GroupedToolProjection {
  readonly name: string
  /** `executionMode: 'parallel'` (read-only tools safe to run concurrently in one round). */
  readonly parallel?: boolean
  /** Allowed while decoupled settlement wrap-up is active (unknown tools fail closed). */
  readonly settlementAllowed?: boolean
  readonly selector?: ToolSelector
  readonly available?: ToolAvailability
}

/** One sandboxed `kovo.*` RPC op bound to a consolidated Exploiter handler (execution binding). */
export interface PtcOpProjection {
  readonly op: string
  readonly handler: keyof ConsolidatedExploiterHandlers
  readonly available?: ToolAvailability
}

/** A single logical capability and its projection onto each surface it exists on. */
export interface ToolDefinition {
  readonly id: string
  readonly summary: string
  readonly granular?: readonly GranularToolProjection[]
  readonly consolidated?: GroupedToolProjection
  readonly ptc?: GroupedToolProjection
  readonly ptcOps?: readonly PtcOpProjection[]
}

/** Logical grouping of definitions with an explicit enablement predicate. */
export interface ToolPack {
  readonly id: ToolPackId
  readonly description: string
  readonly definitions: readonly ToolDefinition[]
  /** Extra pack-level predicate on top of `ToolProjectionContext.enabledPacks`. */
  readonly enabled?: ToolAvailability
}

interface IndexedProjection {
  readonly pack: ToolPack
  readonly available?: ToolAvailability
  readonly parallel: boolean
  readonly settlementAllowed: boolean
}

type SurfaceIndex = Readonly<Record<ToolSurface, ReadonlyMap<string, IndexedProjection>>>

const indexCache = new WeakMap<readonly ToolPack[], SurfaceIndex>()

function addProjection(map: Map<string, IndexedProjection>, surface: ToolSurface, name: string, entry: IndexedProjection): void {
  if (map.has(name)) throw new Error(`Tool catalog defines ${surface} tool "${name}" more than once.`)
  map.set(name, entry)
}

/** Builds (once per packs array) the per-surface name -> projection index; rejects duplicates. */
function surfaceIndex(packs: readonly ToolPack[]): SurfaceIndex {
  const cached = indexCache.get(packs)
  if (cached) return cached
  const granular = new Map<string, IndexedProjection>()
  const consolidated = new Map<string, IndexedProjection>()
  const ptc = new Map<string, IndexedProjection>()
  for (const pack of packs) {
    for (const def of pack.definitions) {
      for (const g of def.granular ?? []) {
        const meta = AGENT_TOOL_REGISTRY[g.name]
        if (!meta) throw new Error(`Granular tool "${g.name}" (${def.id}) is missing from AGENT_TOOL_REGISTRY.`)
        addProjection(granular, 'granular', g.name, { pack, available: g.available, parallel: PARALLEL_READ_ONLY_TOOLS.has(g.name), settlementAllowed: meta.settlementAllowed })
      }
      for (const [surface, map, p] of [['consolidated', consolidated, def.consolidated], ['ptc', ptc, def.ptc]] as const) {
        if (p) addProjection(map, surface, p.name, { pack, available: p.available, parallel: p.parallel === true, settlementAllowed: p.settlementAllowed === true })
      }
    }
  }
  const index: SurfaceIndex = { granular, consolidated, ptc }
  indexCache.set(packs, index)
  return index
}

function packEnabled(pack: ToolPack, ctx: ToolProjectionContext): boolean {
  if (ctx.enabledPacks && !ctx.enabledPacks.includes(pack.id)) return false
  return pack.enabled ? pack.enabled(ctx) : true
}

/**
 * Deterministic declarative projector: keeps builder order, drops registrations whose pack is
 * disabled or whose surface predicate is false, stamps `executionMode`, and throws for any tool
 * name the catalog does not define for `surface` (fail closed — no silent drift).
 */
export function projectToolsForSurface(
  surface: ToolSurface,
  tools: readonly ToolRegistration[],
  ctx: ToolProjectionContext,
  packs: readonly ToolPack[] = KOVO_TOOL_PACKS,
): ToolRegistration[] {
  const index = surfaceIndex(packs)[surface]
  const out: ToolRegistration[] = []
  for (const tool of tools) {
    const entry = index.get(tool.name)
    if (!entry) throw new Error(`Tool "${tool.name}" has no ${surface} ToolDefinition projection; register it in src/server/runtime/tools/catalog.ts.`)
    if (!packEnabled(entry.pack, ctx)) continue
    if (entry.available && !entry.available(ctx)) continue
    out.push({ ...tool, executionMode: entry.parallel ? 'parallel' as const : 'sequential' as const })
  }
  return out
}

/** Tool names allowed during decoupled settlement across the given surfaces (positive allowlist). */
export function settlementAllowedToolNames(
  surfaces: readonly ToolSurface[],
  packs: readonly ToolPack[] = KOVO_TOOL_PACKS,
): ReadonlySet<string> {
  const index = surfaceIndex(packs)
  const names = new Set<string>()
  for (const surface of surfaces) {
    for (const [name, entry] of index[surface]) if (entry.settlementAllowed) names.add(name)
  }
  return names
}

/** Context-free `kovo.*` op -> consolidated handler binding table (catalog order). */
export function ptcOpBindings(packs: readonly ToolPack[] = KOVO_TOOL_PACKS): Readonly<Record<string, keyof ConsolidatedExploiterHandlers>> {
  const out: Record<string, keyof ConsolidatedExploiterHandlers> = {}
  for (const pack of packs) {
    for (const def of pack.definitions) {
      for (const op of def.ptcOps ?? []) {
        if (Object.prototype.hasOwnProperty.call(out, op.op)) throw new Error(`Tool catalog defines PTC op "${op.op}" more than once.`)
        out[op.op] = op.handler
      }
    }
  }
  return Object.freeze(out)
}

/** `kovo.*` ops the PTC RPC server may accept for this context (pack + per-op predicates). */
export function projectPtcOps(ctx: ToolProjectionContext, packs: readonly ToolPack[] = KOVO_TOOL_PACKS): Set<string> {
  const allowed = new Set<string>()
  for (const pack of packs) {
    if (!packEnabled(pack, ctx)) continue
    for (const def of pack.definitions) {
      for (const op of def.ptcOps ?? []) if (!op.available || op.available(ctx)) allowed.add(op.op)
    }
  }
  return allowed
}
