/**
 * Bounded multi-hop callee guard resolution for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A handler that calls a helper / service function inherits that helper's OWN role guard (e.g. `loadManageableTeam()`
 * checking `role !== ADMIN` in `lib/team-access.ts`) when the call binds structurally to exactly one definition file:
 *   - same file, or the same Go package (dir) / an imported Go package path;
 *   - TS / JS: the RouteIR `ImportGraph` binding (`tsconfig` / `jsconfig` `paths` aliases such as `@/` / `~/`, `index.ts`
 *     barrel re-exports, `export *`, monorepo workspace packages `@scope/pkg` via their in-repo `package.json`), searched
 *     over the caller's import closure up to {@link MAX_CALLEE_HOPS} levels;
 *   - Python / Ruby / PHP / Java: the module path an import line names (`from app.authz import x`, `require_relative`,
 *     `use App\Authz`), matched on whole path segments;
 *   - NestJS constructor injection: `this.<field>.<method>(..)` with `private readonly <field>: <Class>` binds
 *     `<Class>.<method>` through the import graph.
 * A helper that calls another guarded helper as an unconditional top-level statement inherits it (helper -> helper), up to
 * {@link MAX_CALLEE_HOPS} call edges from the handler. Only distinctive compound helper names resolve by bare name;
 * ambiguous names (several reachable definition files), unresolvable imports, and conditional calls never resolve
 * (0-FP direction). Language grammar only, no target-app identifiers. Hitting the per-handler ceiling is reported
 * (`capped`), never silent. Handlers that unconditionally call a helper imported from a module the graph cannot resolve
 * are reported as `unresolvedCallers` (`policy-unresolved-callers.ts`): never cleanly unguarded.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript'
import { buildImportGraph, type ImportGraph } from '../route-ir/import-graph.ts'
import type { RouteIRSourceFile } from '../route-ir/types.ts'
import { ancestorDirs, readWorkspaceManifests } from '../route-ir/workspace-package-resolver.ts'
import { memberFlagGrants, staticFlagOf, topLevelItems, type FlagGrantIndex, type FlagGrantRoleTools } from './policy-nest-permission-flags.ts'
import { unresolvedCallCandidates, unresolvedCallersOf } from './policy-unresolved-callers.ts'
import { collectGuardBodyVerdicts, collectVacuousGuardNames, isVacuousGuardLabel, type GuardBodyEvidence, type GuardVerdictIndex } from './guard-body-liveness.ts'

/** Per-handler ceiling on resolved callee guards (scan stays linear; hitting it marks the policy model `truncated`). */
export const MAX_CALLEE_GUARDS_PER_UNIT = 8
/** Call edges followed from a handler (handler -> A -> B -> guarded C = 3) and import-closure levels searched per edge. */
export const MAX_CALLEE_HOPS = 3 // kovo-cap: physical:callee-hop-depth (call edges + import-closure levels per edge)
/** `tsconfig.json` / `jsconfig.json` bytes read for alias resolution (larger configs are skipped: no alias, fail closed). */
const MAX_ALIAS_CONFIG_BYTES = 1024 * 1024 // kovo-cap: physical:alias-config-read-bytes
const INDEX_STEMS: ReadonlySet<string> = new Set(['index', '__init__', 'mod', 'main', 'init'])
/** Distinctive helper names only (`assertAdminPermission`, `require_team_role`): bare verbs (`delete`, `update`) never resolve. */
const COMPOUND_NAME_RE = /[a-z0-9][A-Z]|[A-Za-z0-9]_[A-Za-z]/
const TS_LIKE_RE = /\.[cm]?[jt]sx?$/
/** Re-export barrel statement (`export * from`, `export { a } from`, `export * as ns from`). */
const BARREL_RE = /^\s*export\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s*from\s*['"]/m
const DI_CALL_RE = /\bthis\.([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(/g
/** Constructor parameter property / typed field: `private readonly teams: TeamsService`. */
const DI_FIELD_RE = /\b(?:private|protected|public|readonly)\s+(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*:\s*([A-Z][\w$]*)\b/g
const PY_FROM_RE = /^\s*from\s+(\.*)([\w.]*)\s+import\s+\(?([\w\s,]+)/
const PY_IMPORT_RE = /^\s*import\s+([\w.]+(?:\s*,\s*[\w.]+)*)\s*$/
const PATH_IMPORT_RE = /^\s*(?:require(?:_relative)?|require_once|include(?:_once)?)\b\s*\(?\s*['"]([^'"]+)['"]/
const QUALIFIED_IMPORT_RE = /^\s*(?:import\s+(?:static\s+)?|use\s+)([A-Za-z_][\w.\\]*?)(?:\.\*)?\s*(?:\bas\s+\w+\s*)?;/
const GO_IMPORT_RE = /^\s*(?:import\s+)?(?:[\w.]+\s+)?"([\w./-]+)"\s*\)?\s*$/

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`; `start` / `end` are 1-based lines). */
export interface CalleeUnitLike {
  readonly name: string; readonly file: string; readonly lang: string; readonly routeHint?: string | undefined; readonly handlerLike: boolean
  readonly tokens: ReadonlySet<string>; readonly guards: readonly { readonly roles: readonly string[]; readonly text: string }[]
  readonly cls?: string | undefined; readonly start?: number; readonly end?: number
}
/** One inherited guard: the referenced helper name, its privileged roles, and the helper's guard text. */
export interface CalleeGuardHit { readonly ref: string; readonly roles: readonly string[]; readonly text: string }
interface CalleeDef<U> { readonly unit: U; readonly roles: readonly string[]; readonly text: string; readonly hops: number }
export interface CalleeGuardOptions {
  /** Repo root: `tsconfig.json` / `jsconfig.json` alias configs are read from the walked files' ancestor dirs. */
  readonly repoRoot?: string | undefined
}
export interface CalleeGuardResult<U> {
  readonly byUnit: Map<U, CalleeGuardHit[]>
  /**
   * A per-handler ceiling or a workspace-manifest byte budget was hit: the single truncation signal, surfaced as the
   * policy model's `truncated` flag.
   */
  readonly capped: boolean
  /** Handler-like units with an unconditional call imported from an unresolvable module: never cleanly unguarded. */
  readonly unresolvedCallers: ReadonlySet<U>
  /** Privileged roles a bare call `ref(..)` from `file` (TS / JS) inherits through the same resolution (`[]` if unbound). */
  readonly rolesOfCall: (file: string, ref: string) => readonly string[]
}

const dirOf = (rel: string): string => rel.slice(0, Math.max(0, rel.lastIndexOf('/')))
/** Module path a non-TS file is imported by (`app/services/authz`; `__init__` / `index` / `mod` -> its dir), lowercased. */
function modulePathOf(rel: string, lang: string): string {
  const p = rel.toLowerCase().replace(/\.\w+$/, ''), base = p.slice(p.lastIndexOf('/') + 1)
  return lang === 'go' || INDEX_STEMS.has(base) ? dirOf(p) : p
}
const normRel = (p: string): string => posix.normalize(p).replace(/^(?:\.\/)+/, '').replace(/^\/+/, '')
/** Module paths (lowercased, `/`-separated) the import lines of a non-TS caller name; relative paths resolved from `rel`. */
function importedModulePaths(text: string, rel: string): ReadonlySet<string> {
  const out = new Set<string>(), here = dirOf(rel)
  const add = (p: string): void => { const n = normRel(p).toLowerCase(); if (n && !n.startsWith('..')) out.add(n) }
  for (const l of text.split('\n')) {
    let m: RegExpExecArray | null
    if ((m = PY_FROM_RE.exec(l))) {
      const up = m[1]!.length, mod = m[2]!.replace(/\./g, '/')
      const base = up ? posix.join(here, ...Array<string>(up - 1).fill('..'), mod) : mod
      add(base)
      for (const n of m[3]!.split(',').map(s => s.trim().split(/\s+/)[0] ?? '').filter(Boolean)) add(`${base}/${n}`)
    } else if ((m = PY_IMPORT_RE.exec(l))) for (const mod of m[1]!.split(',')) add(mod.trim().replace(/\./g, '/'))
    else if ((m = PATH_IMPORT_RE.exec(l))) add(m[1]!.startsWith('.') ? posix.join(here, m[1]!) : m[1]!)
    else if ((m = QUALIFIED_IMPORT_RE.exec(l))) { const p = m[1]!.replace(/[.\\]/g, '/'); add(p); add(dirOf(p)) }
    else if ((m = GO_IMPORT_RE.exec(l))) add(m[1]!)
  }
  return out
}
/** Whole-segment suffix match of a definition module path against an imported module path. */
const sameModulePath = (mod: string, imp: string): boolean =>
  mod.length > 0 && (mod === imp || imp.endsWith(`/${mod}`) || mod.endsWith(`/${imp}`))

/**
 * Lazily built TS / JS import graph over the files the callee search touches (+ barrels), with alias configs and workspace
 * package manifests from disk. Every walked TS / JS file is a module-existence target (a specifier resolving to a walked
 * file is never "unresolved"), only `rels` are parsed.
 */
function tsImportGraph(
  rels: ReadonlySet<string>, fileText: ReadonlyMap<string, string>, repoRoot: string | undefined,
): { readonly graph: ImportGraph; readonly manifestsTruncated: number } {
  const sources = [...rels].sort().flatMap(rel => {
    const text = fileText.get(rel)
    return text === undefined ? [] : [{ path: rel, sf: ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false) }]
  })
  const configs: RouteIRSourceFile[] = [], dirs = ancestorDirs(rels)
  const moduleFiles = [...fileText.keys()].filter(rel => TS_LIKE_RE.test(rel))
  const ws = repoRoot ? readWorkspaceManifests(repoRoot, ancestorDirs(moduleFiles)) : { manifests: [], truncated: 0 }
  for (const d of repoRoot ? dirs : []) {
    for (const name of ['tsconfig.json', 'jsconfig.json']) {
      const abs = join(repoRoot!, d, name)
      if (!existsSync(abs)) continue
      const st = statSync(abs, { throwIfNoEntry: false })
      if (!st?.isFile() || st.size > MAX_ALIAS_CONFIG_BYTES) continue
      configs.push({ path: d ? `${d}/${name}` : name, content: readFileSync(abs, 'utf8') })
    }
  }
  const graph = buildImportGraph(sources, configs, { packageManifests: ws.manifests, moduleFiles })
  return { graph, manifestsTruncated: ws.truncated }
}

/** Last statement-level line index set of `body` (lines at the body's base indentation: never inside a branch / callback). */
function topLevelLines(body: readonly string[]): readonly string[] {
  const live = body.filter(l => l.trim() && !/^\s*[)}\]]/.test(l) && !/^\s*(?:\/\/|#|\*)/.test(l))
  const base = Math.min(...live.map(indentOf))
  return live.filter(l => indentOf(l) === base)
}
/** Call sites `name(` (identifier not preceded by an identifier char), with the match offset of the name. */
const CALL_SITE_RE = /(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g
const STATEMENT_PREFIX_RE = /^\s*(?:return\s+)?(?:(?:const|let|var)\s+[^=]+=\s*)?(?:await\s+)?(?:[\w$]+\.)*$/
/** Names called at statement level on one line (`await x(..)`, `const r = x(..)`, `return x(..)`). */
export const statementCallees = (line: string): string[] =>
  [...line.matchAll(CALL_SITE_RE)].filter(m => STATEMENT_PREFIX_RE.test(line.slice(0, m.index))).map(m => m[1]!)
/** Unconditional statement-level call of `callee` (`await x(..)`, `const r = await x(..)`, `return x(..)`, `this.f.x(..)`). */
const statementCalls = (lines: readonly string[], callee: string): boolean =>
  lines.some(l => [...l.matchAll(CALL_SITE_RE)].some(m => m[1] === callee && STATEMENT_PREFIX_RE.test(l.slice(0, m.index))))
/** Does `text` call any of `names` (early exit; no per-file allocation of every call site)? */
function callsAny(text: string, names: ReadonlySet<string>): boolean {
  for (const m of text.matchAll(CALL_SITE_RE)) if (names.has(m[1]!)) return true
  return false
}
/** Member call `<ns>.callee(..)` anywhere in `text` (a namespace-imported module member). */
const memberCalls = (text: string, callee: string): boolean =>
  [...text.matchAll(CALL_SITE_RE)].some(m => m[1] === callee && text[m.index - 1] === '.')

/**
 * Resolve callee guards for every handler-like unit. Must run on the units' OWN (unresolved) guards, before the extractor
 * merges class / route / helper guards into them. `privRoles` keeps only privileged roles; `rankRoles` orders.
 */
export function collectCalleeGuards<U extends CalleeUnitLike>(
  units: readonly U[], fileText: ReadonlyMap<string, string>,
  privRoles: (roles: readonly string[]) => string[], rankRoles: (roles: readonly string[]) => string[],
  opts: CalleeGuardOptions = {},
): CalleeGuardResult<U> {
  const byName = new Map<string, CalleeDef<U>[]>(), byMethod = new Map<string, CalleeDef<U>[]>()
  const addDef = (u: U, roles: readonly string[], text: string, hops: number): void => {
    const d: CalleeDef<U> = { unit: u, roles, text: text.slice(0, 160), hops }
    if (u.name.length >= 6 && COMPOUND_NAME_RE.test(u.name)) byName.set(u.name, [...(byName.get(u.name) ?? []), d])
    if (u.cls) byMethod.set(`${u.cls}#${u.name}`, [...(byMethod.get(`${u.cls}#${u.name}`) ?? []), d])
  }
  const isDefCandidate = (u: U): boolean => !u.routeHint && ((u.name.length >= 6 && COMPOUND_NAME_RE.test(u.name)) || !!u.cls)
  for (const u of units) {
    if (!isDefCandidate(u)) continue
    const own = u.guards.filter(g => privRoles(g.roles).length > 0)
    if (own.length) addDef(u, privRoles(own.flatMap(g => g.roles)), own[0]!.text, 1)
  }
  const byUnit = new Map<U, CalleeGuardHit[]>()
  const linesCache = new Map<string, readonly string[]>(), importCache = new Map<string, ReadonlySet<string>>()
  const linesOf = (rel: string): readonly string[] => {
    let ls = linesCache.get(rel)
    if (!ls) { ls = (fileText.get(rel) ?? '').split('\n'); linesCache.set(rel, ls) }
    return ls
  }
  const bodyOf = (u: U): readonly string[] => (u.start && u.end ? linesOf(u.file).slice(u.start, Math.max(u.start, u.end - 1)) : [])
  const importsOf = (rel: string): ReadonlySet<string> => {
    let s = importCache.get(rel)
    if (!s) { s = importedModulePaths(fileText.get(rel) ?? '', rel); importCache.set(rel, s) }
    return s
  }
  // NestJS-style injected field types per file (`private readonly svc: Service`); a field typed twice never resolves.
  const fieldTypes = new Map<string, ReadonlyMap<string, string | null>>()
  const fieldTypeOf = (rel: string, field: string): string | undefined => {
    let m = fieldTypes.get(rel)
    if (!m) {
      const acc = new Map<string, string | null>()
      for (const f of (fileText.get(rel) ?? '').matchAll(DI_FIELD_RE))
        acc.set(f[1]!, acc.has(f[1]!) && acc.get(f[1]!) !== f[2]! ? null : f[2]!)
      fieldTypes.set(rel, (m = acc))
    }
    return m.get(field) ?? undefined
  }
  // Statement-level calls through a local identifier (bare / namespace member / injected field): their files join the
  // graph so an import that resolves to no walked file marks the handler unresolved (never cleanly unguarded).
  const unresolvedCands = unresolvedCallCandidates(units, {
    topLines: u => topLevelLines(bodyOf(u)), fieldTypeOf, distinctive: n => n.length >= 6 && COMPOUND_NAME_RE.test(n),
  })
  let manifestsTruncated = 0
  const buildGraph = (rels: Set<string>): ImportGraph => {
    for (const u of unresolvedCands.keys()) rels.add(u.file)
    for (const [rel, text] of fileText) if (TS_LIKE_RE.test(rel) && BARREL_RE.test(text)) rels.add(rel)
    const built = tsImportGraph(rels, fileText, opts.repoRoot)
    manifestsTruncated = built.manifestsTruncated
    return built.graph
  }
  if (byName.size === 0 && byMethod.size === 0) {
    const unresolvedCallers = unresolvedCands.size ? unresolvedCallersOf(unresolvedCands, buildGraph(new Set())) : new Set<U>()
    return { byUnit, capped: manifestsTruncated > 0, rolesOfCall: () => [], unresolvedCallers }
  }
  const diRefs = (u: U): Array<{ readonly ref: string; readonly cls: string; readonly method: string }> => {
    if (!u.cls || !TS_LIKE_RE.test(u.file)) return []
    const out: Array<{ ref: string; cls: string; method: string }> = []
    for (const m of bodyOf(u).join('\n').matchAll(DI_CALL_RE)) {
      const cls = fieldTypeOf(u.file, m[1]!)
      if (cls && byMethod.has(`${cls}#${m[2]!}`)) out.push({ ref: `${m[1]}.${m[2]}`, cls, method: m[2]! })
    }
    return out
  }
  // TS / JS import graph over every file a candidate edge can touch (callers naming a helper candidate, injected-service
  // callers, definitions) plus re-export barrels; built once, on the first cross-file edge.
  // Name-level hop closure (no graph): guarded helper names (bare compound names; injected-service method names) plus
  // the helpers that call them, MAX_CALLEE_HOPS deep. Only files naming one of them join the import graph.
  const bare = new Set(byName.keys()), di = new Set([...byMethod.keys()].map(k => k.slice(k.indexOf('#') + 1)))
  const callsInto = (u: U, b: ReadonlySet<string>, m: ReadonlySet<string>): boolean =>
    [...u.tokens].some(t => t !== u.name && (b.has(t) || (m.has(t) && !!u.cls && u.tokens.has('this'))))
  for (let hop = 2, fb = new Set(bare), fm = new Set(di); hop <= MAX_CALLEE_HOPS && fb.size + fm.size; hop += 1) {
    const nb = new Set<string>(), nm = new Set<string>()
    for (const u of units) {
      if (!isDefCandidate(u) || !callsInto(u, fb, fm)) continue
      if (COMPOUND_NAME_RE.test(u.name) && !bare.has(u.name)) nb.add(u.name)
      if (u.cls && !di.has(u.name)) nm.add(u.name)
    }
    for (const n of nb) bare.add(n)
    for (const n of nm) di.add(n)
    ;[fb, fm] = [nb, nm]
  }
  const touches = (u: U): boolean => isDef.has(u) || callsInto(u, bare, di)
  let graphState: ImportGraph | undefined
  const graph = (): ImportGraph => {
    if (graphState) return graphState
    return (graphState = buildGraph(new Set(units.filter(u => TS_LIKE_RE.test(u.file) && touches(u)).map(u => u.file))))
  }
  const closures = new Map<string, ReadonlySet<string>>()
  const closureOf = (rel: string): ReadonlySet<string> => {
    let c = closures.get(rel)
    if (c) return c
    const seen = new Set<string>()
    let frontier = [rel]
    for (let level = 0; level < MAX_CALLEE_HOPS && frontier.length; level += 1) {
      frontier = frontier.flatMap(f => graph().importsOf(f)).filter(f => !seen.has(f) && f !== rel)
      for (const f of frontier) seen.add(f)
    }
    closures.set(rel, (c = seen))
    return c
  }
  /** Definitions of bare name `ref` the caller `u` structurally reaches (single-file check by the caller). */
  const reachByName = (u: U, ref: string, cands: readonly CalleeDef<U>[]): CalleeDef<U>[] => {
    const others = cands.filter(d => d.unit !== u), local = others.filter(d => d.unit.file === u.file)
    if (local.length) return local
    if (u.lang === 'go') {
      return others.filter(d => d.unit.lang === 'go'
        && (dirOf(d.unit.file) === dirOf(u.file) || [...importsOf(u.file)].some(p => sameModulePath(modulePathOf(d.unit.file, 'go'), p))))
    }
    if (!TS_LIKE_RE.test(u.file))
      return others.filter(d => [...importsOf(u.file)].some(p => sameModulePath(modulePathOf(d.unit.file, d.unit.lang), p)))
    const b = graph().resolveBinding(u.file, ref)
    if (b === null) return [] // imported from a module the graph cannot resolve: fail closed
    const inClosure = others.filter(d => closureOf(u.file).has(d.unit.file))
    if (b.file !== u.file) return inClosure.some(d => d.unit.file === b.file && d.unit.name === b.name) ? inClosure : []
    // Not imported by name: only a namespace member call (`ns.ref(..)`) of an imported module can reach it.
    return memberCalls(bodyOf(u).join('\n'), ref) ? inClosure : []
  }
  const reachByMethod = (u: U, cls: string, cands: readonly CalleeDef<U>[]): CalleeDef<U>[] => {
    const local = cands.filter(d => d.unit !== u && d.unit.file === u.file)
    if (local.length) return local
    const b = graph().resolveBinding(u.file, cls)
    return b && b.file !== u.file ? cands.filter(d => d.unit.file === b.file && d.unit.cls === b.name) : []
  }
  /** Resolved guarded callees of `u` (`statementOnly`: unconditional top-level calls only, for helper -> helper hops). */
  const edgesOf = (u: U, statementOnly: boolean): Array<{ readonly ref: string; readonly defs: CalleeDef<U>[] }> => {
    const out: Array<{ ref: string; defs: CalleeDef<U>[] }> = [], top = statementOnly ? topLevelLines(bodyOf(u)) : []
    for (const tok of u.tokens) {
      const cands = tok === u.name ? undefined : byName.get(tok)
      if (!cands || (statementOnly && !statementCalls(top, tok))) continue
      const pick = reachByName(u, tok, cands)
      if (pick.length && new Set(pick.map(d => d.unit.file)).size === 1) out.push({ ref: tok, defs: pick })
    }
    for (const di of diRefs(u)) {
      if (statementOnly && !statementCalls(top, di.method)) continue
      const pick = reachByMethod(u, di.cls, byMethod.get(`${di.cls}#${di.method}`) ?? [])
      if (pick.length && new Set(pick.map(d => d.unit.file)).size === 1) out.push({ ref: di.ref, defs: pick })
    }
    return out
  }
  // Helper -> helper hops: a helper with no own guard inherits one it calls unconditionally (bounded rounds).
  const isDef = new Set<U>([...byName.values(), ...byMethod.values()].flat().map(d => d.unit))
  for (let hop = 2; hop <= MAX_CALLEE_HOPS; hop += 1) {
    const derived: Array<[U, string, CalleeDef<U>[]]> = []
    for (const u of units) {
      if (isDef.has(u) || !isDefCandidate(u)) continue
      const e = edgesOf(u, true)[0]
      if (e) derived.push([u, e.ref, e.defs])
    }
    for (const [u, ref, defs] of derived) {
      isDef.add(u)
      addDef(u, rankRoles(defs.flatMap(d => d.roles)), `${ref} -> ${defs[0]!.text}`, Math.max(...defs.map(d => d.hops)) + 1)
    }
    if (!derived.length) break
  }
  let capped = false
  for (const u of units) {
    if (!u.handlerLike) continue
    const hits: CalleeGuardHit[] = []
    for (const { ref, defs } of edgesOf(u, false)) {
      if (hits.length >= MAX_CALLEE_GUARDS_PER_UNIT) { capped = true; break }
      const text = `${ref} -> ${defs[0]!.text}`.slice(0, 160)
      hits.push({ ref: ref.split('.').pop()!, roles: rankRoles(defs.flatMap(d => d.roles)), text })
    }
    if (hits.length) byUnit.set(u, hits)
  }
  const rolesOfCall = (file: string, ref: string): readonly string[] => {
    const caller = { name: '', file, lang: 'typescript', tokens: new Set([ref]), guards: [], handlerLike: false } as CalleeUnitLike as U
    const pick = reachByName(caller, ref, byName.get(ref) ?? [])
    return pick.length && new Set(pick.map(d => d.unit.file)).size === 1 ? rankRoles(pick.flatMap(d => d.roles)) : []
  }
  const unresolvedCallers = unresolvedCands.size ? unresolvedCallersOf(unresolvedCands, graph()) : new Set<U>()
  return { // getters: `rolesOfCall` may build the graph (and read manifests) after this returns
    byUnit, rolesOfCall, unresolvedCallers,
    get capped() { return capped || manifestsTruncated > 0 },
  }
}

/**
 * Parse-set expansion for helper -> helper hops: files the extractor skipped (no guard vocabulary, not a handler path) that
 * call a guarded compound helper (`name(`) are parsed so their helpers can inherit it, for {@link MAX_CALLEE_HOPS} - 1 rounds.
 * `parse` returns the parsed file or `undefined` for unsupported files; its units are demoted to non-handlers here.
 */
export function expandCalleeHelperFiles<
  F extends { readonly rel: string; readonly text: string }, P extends { readonly file: string; readonly units: readonly CalleeUnitLike[] },
>(files: readonly F[], parsed: P[], privRoles: (roles: readonly string[]) => string[], parse: (f: F) => P | undefined): number {
  const done = new Set(parsed.map(p => p.file))
  const named = (u: CalleeUnitLike): boolean => !u.routeHint && u.name.length >= 6 && COMPOUND_NAME_RE.test(u.name)
  const guarded = (u: CalleeUnitLike): boolean => named(u) && u.guards.some(g => privRoles(g.roles).length > 0)
  let names = new Set(parsed.flatMap(p => p.units).filter(guarded).map(u => u.name))
  let added = 0
  for (let hop = 2; hop <= MAX_CALLEE_HOPS && names.size; hop += 1) {
    const next = new Set<string>(), live = names
    for (const f of files) {
      if (done.has(f.rel) || !callsAny(f.text, live)) continue
      const p = parse(f)
      done.add(f.rel)
      if (!p) continue
      for (const u of p.units) (u as { handlerLike: boolean }).handlerLike = false // hop helpers, never handlers
      parsed.push(p)
      added += 1
      for (const u of p.units) if (named(u)) next.add(u.name)
    }
    names = next
  }
  return added
}

/** Innermost still-open `callee({ ...` object-literal argument in the preceding text (`requireTeamRole({`, `.meta({`). */
const OPEN_CALL_ARG_RE = /([A-Za-z_$][\w$]*)\s*\(\s*\{[^(){}]*(?:\{[^(){}]*\}[^(){}]*)*$/
/** Callees whose object argument is a write payload / response body, never a role restriction. */
const NON_GUARD_CALLEE_RE = /^(?:json|send|render|respond|reply|status|ok|created|push|emit|log|info|warn|error|debug|assign|parse|stringify|(?:create|update|upsert|insert|save|set|add|seed|invite|register)\w*)$/i

const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/**
 * Plural `roles:` key is a role restriction when it sits in a query filter (`where`, incl. `buildXWhereQuery({`) or is
 * an object argument to a guard-ish call (`requireTeamRole({ roles })`, `.meta({ roles })`), never a write payload.
 */
function rolesArgCtx(before: string): boolean {
  if (inWhereCtx(before.toLowerCase())) return true
  const m = OPEN_CALL_ARG_RE.exec(before)
  return !!m && !NON_GUARD_CALLEE_RE.test(m[1]!) && !/\b(?:data|values|create|update|set)\s*:/.test(m[0])
}
/** Restriction context of a role-set key: plural `roles` also as a guard-call argument, any other key only in a query filter. */
export const roleKeyContext = (key: string, before: string): boolean => (key === 'roles' ? rolesArgCtx(before) : inWhereCtx(before))
/**
 * Interpret one `role(s):` key match (groups: 1 key, 2 `{ in: [..] }`, 3 `[..]`, 4 value, 5 map key). Singular `role:` counts
 * only inside a query filter; plural `roles:` also as a guard-call argument. A constant-map lookup (`SOME_MAP['MANAGE_X']`) is
 * never read here: the file-aware pass (`policy-call-arg-guards.ts`, `policy-const-role-maps.ts`) resolves its definition and
 * binds roles only when EVERY entry is privileged; an unresolved map never defaults to a role (0-FP direction).
 */
export function roleKeyGuardPart(
  m: RegExpExecArray, before: string, rolesInArgs: (text: string) => string[],
): { readonly roles: string[]; readonly action?: string } | undefined {
  if (m[5] !== undefined || !roleKeyContext(m[1]!, before)) return undefined
  return { roles: rolesInArgs(m[2] ?? m[3] ?? m[4] ?? '') }
}

// ---- restriction-shape & route-anchor hygiene (0-FP direction) --------------------------------------------------
//
// A white-box `admin` premise must come from a guard that DENIES non-privileged callers on THAT route. These
// shared primitives (used by every guard rule, so helpers, 1-hop callees, and handler bodies all pass through them)
// drop four non-restrictive shapes and one unanchored-route shape:
//   - explicit opt-out / delegated guards (`NoPermissionGuard`, `PublicEndpointGuard`, `CustomPermissionGuard`);
//   - dynamic `*PermissionGuard` classes / factories without a static flag (`canActivate` is resolved; see `nestGuardShape`);
//   - privileged fast-paths that only GRANT (`if (role === 'ADMIN') return true`, `return true if user.admin?`, early data
//     returns `if (isAdmin) return svc.all()`) unless the very next statement unconditionally denies,
//     alternatives (`isAdmin || hasPermission(..)`), and data-scoping role reads (`role === 'ADMIN' ? all : own`, `members.filter(m => m.role === 'ADMIN')`);
//   - route hints whose class prefix or path argument is not a string literal, or whose path is all wildcards
//     (`GET /:a/:b`), which would bind the premise to every route of that arity.

/** Guards that declare "no permission here" or delegate the check elsewhere: never a role restriction. */
const OPT_OUT_GUARD_RE = /\b(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard\b/g
export const isOptOutGuard = (name: string): boolean => /^(?:No|Public|Custom|Optional|Skip|Anonymous)(?=[A-Z])\w*Guard\b/.test(name.trim())
/** `@UseGuards(...)` argument list with opt-out / delegated guards removed. */
export const stripOptOutGuards = (inner: string): string => inner.replace(OPT_OUT_GUARD_RE, '')

/** Fixed permission-flag arguments (`Flag.X`, `'scope:verb'`): a factory over them binds a role only by `staticFlagsExclusive`. */
const STATIC_PERM_ARGS_RE = /^\s*\[?\s*(?:[A-Z]\w*(?:\.\w+)+|[A-Z][A-Z0-9_]*|'[\w:. -]+'|"[\w:. -]+")(?:\s*,\s*(?:[A-Z]\w*(?:\.\w+)+|[A-Z][A-Z0-9_]*|'[\w:. -]+'|"[\w:. -]+"))*\s*,?\s*\]?\s*$/
const ROLE_NAMED_GUARD_RE = /^\w*(?:SuperAdmin|Admin|Owner|Staff|Role)\w*Guard$/
/** `*PermissionGuard` / `*PermissionsGuard` class names (one shared matcher; the name only routes to body resolution, it never certifies). */
const PERMISSION_GUARD_SUFFIX_RE = /Permissions?Guard$/
const isPermissionNamedGuard = (name: string): boolean => PERMISSION_GUARD_SUFFIX_RE.test(name)
/**
 * Static factory flags certify a role only when every argument is a static flag and at least one of them is granted by NO
 * non-privileged repo role preset (`memberFlagGrants`, structural AST); no grant predicate on the index fails closed.
 */
const staticFlagsExclusive = (args: string, granted: ((flag: string) => boolean) | undefined): boolean => {
  if (!granted || !STATIC_PERM_ARGS_RE.test(args)) return false
  const flags = topLevelItems(args.replace(/^\s*\[|\]\s*$/g, '')).map(staticFlagOf)
  return flags.length > 0 && flags.every(f => f !== undefined) && flags.some(f => !granted(f!))
}
/** NestJS guard-list shape: does it restrict by role, may it default to `admin`, and which guard classes need `canActivate` resolution? */
export interface NestGuardShape { readonly restricts: boolean; readonly adminDefault: boolean; readonly refs: readonly string[] }

/**
 * Role-restriction shape of a `@UseGuards(...)` argument list (opt-outs already stripped) or a single `*PermissionGuard(...)`
 * factory. Only role-named guards (`AdminGuard`, `RolesGuard`), proven bare guard classes, and a permission factory over STATIC
 * flags (`XPermissionGuard(Flag.X)`) whose `canActivate` body is proven AND one of whose flags no non-privileged repo
 * preset grants (`staticFlagsExclusive`; flag names never decide) may default to `admin`. A dynamic factory
 * (`PermissionGuard(req => req.params.scope)`) never does, and a bare `*PermissionGuard` class is returned in `refs` so the
 * extractor resolves its `canActivate` body instead (a grant-only admin fast-path there is not a restriction). Guard classes in
 * `vacuous` (`collectVacuousGuardNames`: the body grants with no identity / role check) never restrict, whatever their name.
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), ONLY a `proven_enforced` role / privilege body restricts
 * (even under an opaque name); unresolved / unknown / vacuous guards never do. Without verdicts the name shape is provisional:
 * `dropVacuousGuards` body-resolves it before any premise or lead suppression.
 */
export function nestGuardShape(list: string, vacuous?: FlagGrantIndex): NestGuardShape {
  const items: string[] = []
  let depth = 0, cur = ''
  for (const ch of list) {
    if (ch === ',' && depth === 0) { items.push(cur); cur = ''; continue }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1)
    cur += ch
  }
  items.push(cur)
  let restricts = false, adminDefault = false
  const refs: string[] = []
  for (const item of items) {
    const m = /^\s*(?:new\s+)?([\w$.]+)\s*(?:\(([\s\S]*?)\)?\s*)?$/.exec(item)
    const name = m?.[1]?.split('.').pop() ?? ''
    if (!m || !name) continue
    if (vacuous?.has(name)) continue // body-inspected guard that grants unconditionally: a name is not a restriction
    if (/\bWorkspacePermission\./.test(item)) { restricts = adminDefault = true; continue }
    const ev = vacuous?.verdicts?.get(name), proven = ev?.verdict === 'proven_enforced' && ev.admin
    if (isOptOutGuard(name) || (vacuous?.verdicts && !proven)) continue // C6-P1: with body evidence, an unproven body never restricts
    const permNamed = isPermissionNamedGuard(name)
    // A proven body certifies a bare guard class; a generic policy FACTORY (`XPolicyGuard(policy)`) restricts only as its
    // policy argument does (`extractNestPermissionFlagHits`), never by its proven body or a CONST_CASE argument alone.
    if (ROLE_NAMED_GUARD_RE.test(name) || (proven && !permNamed && m[2] === undefined)) { restricts = adminDefault = true; continue }
    if (!permNamed) continue
    restricts = true
    if (m[2] === undefined) refs.push(name)
    // A static-flag factory defaults to `admin` only with a PROVEN `canActivate` body and a flag no member preset grants.
    else if (proven && staticFlagsExclusive(m[2], vacuous?.memberGranted)) adminDefault = true
  }
  return { restricts, adminDefault, refs }
}

const ROLE_WORD_RE = /role|admin|owner|staff|superuser|manager|maintainer|moderator/i
const GRANT_RE = /^(?:return\s+(?:await\s+)?(?:true\b|next\s*\((?!\s*(?:new\b|err))|handler\s*\(|resolve\s*\()|(?:await\s+)?next\s*\(\s*\))/i
/** Halting deny statements (`throw`, `next(new ForbiddenError())`, `next(err)`, Sinatra `halt`, Ruby `return nil`, `res.status(403)`). */
const DENY_NEXT_RE =
  /^(?:halt\b|return\s+nil\b|(?:return\s+)?next\s*\(\s*(?:new\b|err)|throw\b|raise\b|abort\b|deny\b|return\s+(?:false|null|none)\b|(?:return\s+)?(?:res|response|reply|ctx|c)\.(?:status|code|sendStatus)\(\s*40[13])/i
/** Named deny returns / renders, incl. Go writers (`c.JsonApiErr(403, ..)`, `http.Error(w, .., http.StatusForbidden)`, `c.AbortWithStatus(401)`). */
const DENY_STMT_RE =
  /^(?:return\b.*\b(?:40[13]|forbidden|unauthori[sz]ed|permissiondenied|accessdenied)\b|head\s*\(?\s*:forbidden|render\b.*:forbidden|(?:\w+\.)?(?:JsonApiErr|Abort\w*|WriteHeader|(?:http|response)\.Error)\(.*?\b(?:40[13]|Status(?:Forbidden|Unauthorized)))/i
const isDenyStatement = (stmt: string): boolean => DENY_STMT_RE.test(stmt) || DENY_NEXT_RE.test(stmt)
/** Local data-scoping statement (`coreFilter = "1"`, `filter := x`, `scope = scope.where(..)`, `@items <<`): narrows data, never denies. */
const ASSIGN_STMT_RE = /^(?:(?:let|var|const|my|local)\s+)?[@$]{0,2}[A-Za-z_][\w$.@]*(?:\[[^\]]*\])?\s*(?:[-+*|&]?=(?![=~>])|:=|\|\|=|<<)/
const PREFIX_COND_RE = /^\s*(?:\}\s*)?(?:else\s*)?(?:if|elif|elsif|unless)\b/
/**
 * A privileged branch's consequent that GRANTS: `return true` / `next()`, or an early data return (`return this.svc.a(id)`,
 * `return ctx.db.project.findMany()`) that is not itself a deny (`return res.status(403)`, `return null`).
 */
const isGrantStatement = (stmt: string): boolean => GRANT_RE.test(stmt) || (/^return\s+\S/i.test(stmt) && !isDenyStatement(stmt))
/** Role read inside a collection callback / comprehension (`members.filter(m => m.role === 'ADMIN')`): data, not the caller. */
const DATA_SELECT_RE = /\.(?:filter|map|sort|count|reduce|groupBy|partition|reject|select|flatMap)\s*(?:\(\s*(?:\(?\s*[\w$]+\s*\)?\s*=>|lambda\b)|\{\s*\|)[^()]*$|\bfor\s+\w+\s+in\b[^\]]*\bif\b[^\]]*$/
const COND_KW_RE = /\b(?:if|elif|elsif|unless|when|return)\b/g
const stmtLines = (post: string): string[] => post.split('\n').map(l => l.trim()).filter(l => l && !/^[})\]]+;?$/.test(l))

/** Condition of the statement holding the match (balanced `if (...)`, else up to `:` / `;` / `{`) and the text after it. */
function conditionOf(lineBefore: string, rest: string): readonly [string, string] {
  let kwEnd = -1
  for (const k of lineBefore.matchAll(COND_KW_RE)) kwEnd = k.index + k[0].length
  const s = kwEnd < 0 ? rest : `${lineBefore.slice(kwEnd)}${rest}`.trimStart()
  if (kwEnd >= 0 && s.startsWith('(')) {
    for (let k = 0, d = 0; k < s.length; k += 1) {
      if (s[k] === '(') d += 1
      else if (s[k] === ')' && (d -= 1) === 0) return [s.slice(1, k), s.slice(k + 1)]
    }
  }
  const sep = /[:;{]\s*(?=$|return\b|#)/.exec(s)
  return sep ? [s.slice(0, sep.index), s.slice(sep.index + 1)] : [s, '']
}

/**
 * True when a role comparison / role flag match is NOT a restriction on the caller (see section header). `before` is the
 * text preceding the match (incl. up to two earlier lines), `matched` the match, `after` the rest of its line, `post` the
 * next few source lines (may be empty). Multi-line conditions keep today's behavior (restrictive).
 */
export function nonRestrictiveRoleCheck(before: string, matched: string, after: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
  if (DATA_SELECT_RE.test(lineBefore) || /^\s*\)?\s*\?(?![.?])/.test(after)) return true
  const negated = /!==|!=|\bnot\s+in\b/.test(matched) || /!\s*[\w$.?[\]'"()]*$/.test(lineBefore) || /\bnot\s+[\w$.(]*$/.test(lineBefore)
  const [cond, tail] = conditionOf(lineBefore, `${matched}${after}`)
  const parts = cond.split(negated ? /&&|\band\b/ : /\|\||\bor\b/)
  if (parts.length > 1 && parts.some(p => p.trim() && !ROLE_WORD_RE.test(p))) return true
  if (negated || /\bunless\b/.test(lineBefore)) return scopesDataOnMiss(lineBefore, `${matched}${after}`, post)
  const postfix = /\b(return\s+\S[^;]*?|next)\s+if\b[^;]*$/.exec(lineBefore)?.[1]
  if (!postfix && !/\b(?:if|elif|elsif)\b/.test(lineBefore)) return false
  const lines = stmtLines(post), inline = postfix ? '' : tail.replace(/^\s*:?\s*\{?\s*/, '').trim()
  const consequent = (postfix === 'next' ? 'return true' : postfix || inline || lines.shift() || '').replace(/^\{\s*/, '')
  if (!isGrantStatement(consequent)) return false
  return !isDenyStatement(lines[0] ?? '')
}

/**
 * True when the `if` / `unless` statement holding a match denies: its inline consequent (after the balanced condition, or a
 * Python `cond: stmt` tail), else its next statement line, is a deny statement. One deny grammar with {@link nonRestrictiveRoleCheck}.
 */
export function deniesOnMatch(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  return isDenyStatement(consequentStatements(lineBefore, matchedAndAfter, post)[0] ?? '')
}

/**
 * Consequent statements of the `if` / `unless` holding a match: the inline tail after the balanced condition, a one-line
 * brace block (`if !c.HasRole(x) { f = "1" }`), or a Python `cond: stmt` tail (never a Ruby `:symbol`), then the next lines.
 */
function consequentStatements(lineBefore: string, matchedAndAfter: string, post: string): string[] {
  const [cond, tail] = conditionOf(lineBefore, matchedAndAfter)
  const block = /^[^{}]*\{\s*([^{}]*?\S)\s*\}\s*$/.exec(matchedAndAfter)?.[1]
  const inline = (tail || block || /(?<!:):(?![:\w])\s*(\S.*)$/.exec(cond)?.[1] || '').replace(/^\s*:?\s*\{?\s*/, '').trim()
  const lines = stmtLines(post)
  return inline ? [inline, ...lines] : lines
}

/**
 * A NEGATED role check (`if !c.HasRole(ADMIN) {`, `unless user.admin?`, `scope = x unless admin?`) whose consequent only
 * narrows data (assignment) and is not followed by a deny scopes results for non-privileged callers: never a role guard.
 * A denying consequent, an unrecognized one, or a negation outside an `if` / `unless` keeps today's (restrictive) behavior.
 */
function scopesDataOnMiss(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  if (!PREFIX_COND_RE.test(lineBefore)) {
    const postfix = /^\s*(\S.*?)\s+(?:if|unless)\b/.exec(lineBefore)?.[1]
    return postfix !== undefined && ASSIGN_STMT_RE.test(postfix) && !isDenyStatement(postfix)
  }
  const [first = '', next = ''] = consequentStatements(lineBefore, matchedAndAfter, post)
  return ASSIGN_STMT_RE.test(first) && !isDenyStatement(first) && !isDenyStatement(next)
}

/** Sentinel class prefix for `@Controller(SOME_CONST)` / multi-line / template prefixes the extractor cannot resolve. */
export const UNRESOLVED_ROUTE_PREFIX = '\u0000unresolved'
const CLASS_ROUTE_DECO_RE = /@(?:Controller|RequestMapping|RestController)\(([^)]*)(\)?)/
/**
 * Literal class route prefix (`@Controller('x')`, `@Controller({ path: 'x' })`, `@Controller(['x'])`, `@RequestMapping(value = "x")`),
 * else sentinel. Only a single-element array literal resolves; a multi-element array mounts several prefixes (fail closed).
 */
export function classRoutePrefix(line: string): string | undefined {
  const m = CLASS_ROUTE_DECO_RE.exec(line)
  if (!m) return undefined
  const raw = m[1]!.trim(), arg = /^\[\s*((['"])[^'"`$]*\2)\s*,?\s*\]/.exec(raw)?.[1] ?? raw
  if (!arg && m[2]) return undefined
  const lit = /^(?:\{\s*)?(?:(?:value|path)\s*[=:]\s*)?(['"])([^'"`$]*)\1/.exec(arg)
  return lit ? lit[2] : UNRESOLVED_ROUTE_PREFIX
}
const ROUTE_ARG_RE = /@(?:(?:Get|Post|Put|Patch|Delete|All)(?:Mapping)?|\w+\.(?:get|post|put|patch|delete|route))\(\s*(?:(?:value|path)\s*=\s*)?(?:(['"])([^'"`$]*)\1|(?=[),]))/
/** Route path of a method route decorator under `prefix`: literal (or empty) path arguments only, else `undefined`. */
export function decoratorRoutePath(line: string, prefix: string | undefined): string | undefined {
  const m = ROUTE_ARG_RE.exec(line)
  if (!m || prefix === UNRESOLVED_ROUTE_PREFIX) return undefined
  return `/${[prefix ?? '', m[2] ?? ''].map(s => s.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/')}`
}
const WILDCARD_SEG_RE = /^(?::\w+\??|\{[^}]*\}|\[\[?(?:\.\.\.)?[^\]]+\]\]?|\*\w*|<[^>]*>)$/
/** `METHOD /path` hint with no static path segment (`GET /:a/:b`, `GET /{id}`): it would bind to every route of that arity. */
export function unanchoredRouteHint(hint: string | undefined): boolean {
  const m = /^[A-Z]+\s+(\/[^\s#?]*)$/.exec(hint?.trim() ?? '')
  const segs = m ? m[1]!.split('/').filter(Boolean) : []
  return segs.length > 0 && segs.every(s => WILDCARD_SEG_RE.test(s))
}

/** Guard-class identifiers whose NAME alone made a NestJS guard list restrictive (`*AdminGuard`, `*RoleGuard`, `*PermissionGuard`). */
const nameTrustedGuardIds = (label: string): string[] =>
  [...label.matchAll(/[A-Za-z_$][\w$]*/g)].map(m => m[0]).filter(id => (ROLE_NAMED_GUARD_RE.test(id) || isPermissionNamedGuard(id)) && !isOptOutGuard(id))

/** Does `text` name a restricting guard class / factory (`*AdminGuard`, `*PermissionGuard(..)`) whose body is not proven vacuous? */
export const namesNonVacuousGuard = (text: string, index: GuardVerdictIndex): boolean =>
  nameTrustedGuardIds(text).some(id => !index.has(id))

/**
 * Drop guards whose every guard-like identifier names a vacuous guard class / middleware (body-inspected, not name-trusted).
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), also drop guards restrictive only by a guard-class NAME
 * (`@UseGuards(AdminGuard)`, `XPermissionGuard(FLAG)`) unless one of those classes / factories has a
 * `proven_enforced` role / privilege body: an unresolved or unknown guard never certifies a route nor suppresses a lead.
 */
export function dropVacuousGuards<G extends { readonly text: string }>(guards: readonly G[], vacuous: GuardVerdictIndex): G[] {
  const verdicts = vacuous.verdicts
  if (vacuous.size === 0 && !verdicts) return [...guards]
  return guards.filter(g => {
    if (isVacuousGuardLabel(g.text, vacuous)) return false
    const named = verdicts ? nameTrustedGuardIds(g.text) : []
    return named.length === 0 || named.some(id => { const ev = verdicts!.get(id); return ev?.verdict === 'proven_enforced' && ev.admin })
  })
}

// ---- NestJS `mixin(...)` guard factories ------------------------------------------------------------------------

/** Concise-arrow guard factory returning an inline mixin class: `export const XGuard = (flag): Type<CanActivate> => mixin(class .. {`. */
const CONCISE_MIXIN_FACTORY_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:<[^>()]*>\s*)?\([^)]*\)\s*(?::\s*[^=;{]+?)?=>\s*mixin\s*\(\s*(class\b[^{]*)\{/g
/** Index of the `}` closing `text[open]`, skipping string / template literals and comments; -1 when unbalanced. */
function closeBraceAt(text: string, open: number): number {
  for (let k = open, d = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"' || ch === "'" || ch === '`') { for (k += 1; k < text.length && text[k] !== ch; k += text[k] === '\\' ? 2 : 1); continue }
    if (ch === '/' && text[k + 1] === '/') { k = text.indexOf('\n', k); if (k < 0) return -1; continue }
    if (ch === '/' && text[k + 1] === '*') { k = text.indexOf('*/', k + 2) + 1; if (k <= 0) return -1; continue }
    if (ch === '{') d += 1
    else if (ch === '}' && (d -= 1) === 0) return k
  }
  return -1
}
/**
 * Body verdicts of concise-arrow NestJS `mixin(class ..)` guard factories, recorded under the FACTORY name the call sites use
 * (`@UseGuards(SettingsPermissionsGuard(FLAG))`). Each inline class is classified by the same `canActivate` body classifier
 * as block-bodied factories (`collectGuardBodyVerdicts`), so a factory is never "unresolved" merely for its arrow shape.
 */
export function collectMixinFactoryVerdicts(files: Iterable<{ readonly text: string }>): Map<string, GuardBodyEvidence> {
  const shims: Array<{ readonly text: string }> = [], names = new Set<string>(), all = [...files]
  for (const f of all) {
    if (!f.text.includes('mixin') || !f.text.includes('canActivate')) continue
    for (const m of f.text.matchAll(CONCISE_MIXIN_FACTORY_RE)) {
      const open = m.index + m[0].length - 1, close = closeBraceAt(f.text, open)
      if (close > open) { shims.push({ text: `const ${m[1]} = () => {\n${m[2]}${f.text.slice(open, close + 1)}\n}` }); names.add(m[1]!) }
    }
  }
  // Factory names only; a delegating `canActivate` resolves its 1-hop callee across the whole source index.
  return new Map(shims.length ? [...collectGuardBodyVerdicts(shims, all)].filter(([n]) => names.has(n)) : [])
}
/**
 * The extractor's ONE guard index: `canActivate` / middleware body verdicts, concise mixin-factory verdicts, and the repo's
 * structural member grants of static permission flags (`memberFlagGrants`, role vocabulary injected via `tools`).
 */
export function buildPolicyGuardIndex(
  files: readonly { readonly rel: string; readonly text: string }[], tools: FlagGrantRoleTools,
): FlagGrantIndex {
  const index = withMixinFactoryVerdicts(collectVacuousGuardNames(files), collectMixinFactoryVerdicts(files))
  const verdicts = index.verdicts ? { verdicts: index.verdicts } : {}
  return Object.assign(new Set(index), { ...verdicts, memberGranted: memberFlagGrants(files, tools) })
}
/** `index` plus mixin-factory verdicts; a name resolved both ways keeps a verdict only when both agree (ambiguity never certifies). */
export function withMixinFactoryVerdicts(index: GuardVerdictIndex, mixins: ReadonlyMap<string, GuardBodyEvidence>): GuardVerdictIndex {
  if (mixins.size === 0) return index
  const verdicts = new Map(index.verdicts ?? [])
  for (const [name, ev] of mixins) {
    const prev = verdicts.get(name)
    const agreed = prev?.verdict === ev.verdict
      ? { verdict: ev.verdict, admin: prev.admin && ev.admin, tenant: prev.tenant && ev.tenant } : undefined
    verdicts.set(name, !prev ? ev : agreed ?? { verdict: 'unknown', admin: false, tenant: false })
  }
  return Object.assign(new Set([...verdicts].filter(([, e]) => e.verdict === 'vacuous').map(([n]) => n)), { verdicts })
}

// ---- source block grammar (shared by the extractor and its schema parser) ----------------------------------------

export const stripStrings = (l: string): string => l.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""').replace(/\/\/.*$/, '')
export const indentOf = (l: string): number => l.length - l.trimStart().length
/** Last line (0-based) of the block opened at `start`: brace balance, or indentation for Python / Ruby. */
export function blockEnd(lines: readonly string[], start: number, brace: boolean): number {
  if (!brace) {
    const ind = indentOf(lines[start] ?? '')
    for (let i = start + 1; i < lines.length; i += 1) {
      const t = (lines[i] ?? '').trim()
      if (t && !t.startsWith('#') && indentOf(lines[i] ?? '') <= ind) return t === 'end' ? i : i - 1
    }
    return lines.length - 1
  }
  let depth = 0, opened = false
  for (let i = start; i < lines.length && i - start < 4_000; i += 1) {
    const s = stripStrings(lines[i] ?? ''), t = s.trim()
    for (const ch of s) { if (ch === '{') { depth += 1; opened = true } else if (ch === '}') depth -= 1 }
    if (depth < 0) return i
    if (opened && depth === 0 && (i === start ? t.endsWith('}') : t.startsWith('}') || t.endsWith('}'))) return i
    if (!opened && (t.endsWith(';') || i - start >= 12)) return i
  }
  return Math.min(lines.length - 1, start + 4_000)
}

/** End line of a tRPC procedure chain (`prop: authenticatedProcedure.meta({...}).input(...).mutation(...)`). */
export function trpcProcedureEnd(lines: readonly string[], start: number): number {
  let braces = 0, parens = 0, seenCall = false
  for (let i = start; i < lines.length && i - start < 4_000; i += 1) {
    const s = stripStrings(lines[i] ?? '')
    for (const ch of s) {
      if (ch === '{') braces += 1
      else if (ch === '}') braces -= 1
      else if (ch === '(') { parens += 1; seenCall = true }
      else if (ch === ')') parens -= 1
    }
    if (braces < 0 || parens < 0) return Math.max(start, i - 1)
    if (braces === 0 && parens === 0) {
      let next = i + 1
      while (next < lines.length && !(lines[next] ?? '').trim()) next += 1
      if ((lines[next] ?? '').trim().startsWith('.')) continue
      if (seenCall || s.trim().endsWith(',') || s.trim().endsWith(';')) return i
    }
  }
  return Math.min(lines.length - 1, start + 4_000)
}
