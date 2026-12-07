/**
 * Unresolved-callee non-refutation for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A TS / JS handler that unconditionally calls (statement level) a distinctive helper reached through an import the
 * RouteIR `ImportGraph` cannot resolve to any walked file (an out-of-walk monorepo service package, a broken import, an
 * unbuilt workspace entry) may inherit a role guard the scan never saw. Such a handler is never a cleanly unguarded
 * operation: it stays `op_unbound` (premise gap) and is never refuted as `premise_not_applicable`. Three call shapes:
 *   - bare `helperName(..)` with `helperName` imported by name / default;
 *   - namespace member `ns.helperName(..)` with `ns` a namespace / default import;
 *   - NestJS injected `this.<field>.<method>(..)` whose field type is an imported class.
 * Structural only (import grammar + statement position), no vocabulary.
 */
import type { ImportGraph } from '../route-ir/import-graph.ts'

const TS_LIKE_RE = /\.[cm]?[jt]sx?$/
/** Statement-level call: optional `return` / declaration / `await`, then `<receiver chain>.<name>(`. */
const STATEMENT_CALL_RE =
  /^\s*(?:return\s+)?(?:(?:const|let|var)\s+[^=]+=\s*)?(?:await\s+)?((?:[A-Za-z_$][\w$]*\.)*)([A-Za-z_$][\w$]*)\s*\(/

/** One statement-level call whose callee binds through local identifier `local` (an import candidate). */
export interface ImportedCallSite {
  readonly local: string
  readonly callee: string
}
export interface UnresolvedCallerTools<U> {
  /** Unconditional (statement-level) body lines of a unit. */
  readonly topLines: (u: U) => readonly string[]
  /** Injected field type in a file (`private readonly svc: Service` -> `Service`). */
  readonly fieldTypeOf: (rel: string, field: string) => string | undefined
  /** Distinctive helper name (bare verbs never count). */
  readonly distinctive: (name: string) => boolean
}

/** Statement-level call sites of `lines` whose callee is reached through a local identifier. */
export function importedCallSites(
  lines: readonly string[],
  file: string,
  tools: Pick<UnresolvedCallerTools<unknown>, 'fieldTypeOf' | 'distinctive'>,
): ImportedCallSite[] {
  const out: ImportedCallSite[] = []
  for (const line of lines) {
    const m = STATEMENT_CALL_RE.exec(line)
    if (!m || !tools.distinctive(m[2]!)) continue
    const chain = m[1]!.split('.').filter(Boolean)
    if (chain.length === 0) out.push({ local: m[2]!, callee: m[2]! })
    else if (chain.length === 1 && chain[0] !== 'this')
      out.push({ local: chain[0]!, callee: m[2]! })
    else if (chain.length === 2 && chain[0] === 'this') {
      const cls = tools.fieldTypeOf(file, chain[1]!)
      if (cls) out.push({ local: cls, callee: m[2]! })
    }
  }
  return out
}

/** Handler-like TS / JS units with at least one statement-level call through a local identifier (pure text pass). */
export function unresolvedCallCandidates<
  U extends { readonly file: string; readonly handlerLike: boolean },
>(units: readonly U[], tools: UnresolvedCallerTools<U>): Map<U, ImportedCallSite[]> {
  const out = new Map<U, ImportedCallSite[]>()
  for (const u of units) {
    if (!u.handlerLike || !TS_LIKE_RE.test(u.file)) continue
    const sites = importedCallSites(tools.topLines(u), u.file, tools)
    if (sites.length) out.set(u, sites)
  }
  return out
}

/** Candidates with a call imported from a module the graph resolves to no walked file (the callee's guard is unknown). */
export function unresolvedCallersOf<U extends { readonly file: string }>(
  candidates: ReadonlyMap<U, readonly ImportedCallSite[]>,
  graph: ImportGraph,
): Set<U> {
  const out = new Set<U>()
  for (const [u, sites] of candidates) {
    const unresolved = sites.some(s => {
      const imp = graph.importOf(u.file, s.local)
      return imp !== null && graph.resolveModule(u.file, imp.spec) === null
    })
    if (unresolved) out.add(u)
  }
  return out
}

/**
 * Route hint of a cleanly unguarded handler (`none` / `authn_only` tier), else `undefined`. An opaque deny, an ambiguous
 * binding, an unproven route-bound filter / policy check (`unprovenGuard`, e.g. a Rails halting `before_action` no literal
 * role reduces), an unresolved imported callee, or an unproven named guard (`namesUnprovenGuard`, evaluated last and only when
 * needed) keeps it unbound (fail closed). Dependency-free so `policy-callee-guards.ts` can import this module cycle-free.
 */
export function cleanlyUnguardedOperation<
  U extends {
    readonly routeHint?: string | undefined
    readonly ambiguous?: boolean | undefined
    readonly denySignal: boolean
    readonly unprovenGuard?: boolean | undefined
  },
>(
  u: U,
  tier: string,
  callee: { readonly unresolvedCallers: ReadonlySet<U> },
  namesUnprovenGuard: () => boolean,
): string | undefined {
  if (tier !== 'none' && tier !== 'authn_only') return undefined
  if (u.ambiguous || u.denySignal || u.unprovenGuard || !u.routeHint) return undefined
  return callee.unresolvedCallers.has(u) || namesUnprovenGuard() ? undefined : u.routeHint
}
