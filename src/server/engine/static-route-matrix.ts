/**
 * Full-codebase static Route x Middleware x Auth x Sink matrix (WB-1). Walks EVERY non-vendor source file of one
 * {@link WorkspaceAppUnit} (bounded only by a generous per-app OOM / wall-clock ceiling with structured
 * truncation telemetry - no org-wide file cap) and extracts structured {@link StaticRouteEntry} records:
 * Express / Hono / Fastify / Koa / NestJS routes (with router-level, mount-level and route-level guards resolved
 * across files), Next.js App Router route handlers, Pages API routes, `"use server"` Server Actions, Payload-style
 * CMS collections, GraphQL endpoints, webhook handlers, FastAPI / Flask and Go `net/http`-family routes, and
 * agent skill configs. Each entry cites exact `file:line` sinks and auth calls (following up to two local import
 * hops so helper-hidden paid-API / DB / signed-URL sinks are attributed) and lists the 1-hop related files a
 * downstream white-box auditor needs to pack the complete multi-file chain. JS/TS is parsed with the TypeScript
 * compiler API (`ts.createSourceFile`, no typechecker); Python / Go / SQL / Markdown skills use structural line
 * scanning with static patterns only. No network; no code execution; no hardcoded app or domain names.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { diffSiblingGuards } from './sibling-guard-diff.ts'
import { parseJsFile, type ParsedJsFacts, type TrpcNode, type TrpcObjectEntry } from './static-route-js.ts'
import { parseGoFile, parsePyFile, parseSkill, parseSqlSignals } from './static-route-polyglot.ts'
import type {
  FileLang, FnSummary, GuardRole, GuardScope, GuardStrength, JsFacts, MwRef, RawRoute, StaticAuthCall, StaticConfigSignal, StaticGuardRef,
  StaticRouteEntry, StaticRouteKind, StaticRouteMatrix, StaticSinkHit, WalkedFile,
} from './static-route-types.ts'
import { dedupeBy, guardRoleOfName, isAuthFamily, joinPath, JS_EXT, MAX_SINKS_PER_ROUTE, roleFromModule, rootName, sinkTagOf } from './static-route-vocab.ts'
import type { WorkspaceAppUnit } from './workspace-apps.ts'

export type {
  GuardRole, GuardScope, GuardStrength, StaticAuthCall, StaticConfigSignal, StaticConfigSignalCode, StaticGuardRef, StaticMatrixTelemetry,
  StaticRouteEntry, StaticRouteKind, StaticRouteMatrix, StaticSinkHit, StaticSinkTag,
} from './static-route-types.ts'

export interface StaticRouteMatrixOptions {
  /** Posix prefix prepended to every cited path (workspace-relative app root). Defaults to `app.relRoot`. */
  readonly pathPrefix?: string
  /** Absolute dirs never walked (nested workspace units owned by another app). */
  readonly skipAbsDirs?: readonly string[]
  readonly maxFiles?: number
  readonly maxBytes?: number
}

// Generous per-app ceilings (OOM / wall-clock bound, not a recall cap); hits surface as `telemetry.truncated`.
// The default file ceiling is the candidate-walk ceiling itself: a walk never yields more files than it stats.
// kovo-cap: physical:STATIC_ROUTE_MATRIX_OOM_GUARD
const MAX_WALK_ENTRIES = 50_000
const DEFAULT_MAX_FILES_PER_APP = MAX_WALK_ENTRIES, DEFAULT_MAX_BYTES_PER_APP = 15 * 1024 * 1024
const MAX_FILE_BYTES = 512 * 1024, MAX_WALK_DEPTH = 24, MAX_RELATED_FILES = 12
const MAX_MOUNT_DEPTH = 4, MAX_RESOLVE_HOPS = 2

const SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.turbo', '.vercel', '.output', '.svelte-kit', '.nuxt', '.cache', 'coverage',
  'vendor', '__pycache__', 'venv', '.venv', 'target', 'tests', 'test', '__tests__', '__mocks__', 'e2e', 'cypress', 'playwright',
  '.storybook', 'storybook-static', 'public', 'static', 'assets',
])
const ALLOWED_DOT_DIRS: ReadonlySet<string> = new Set(['.claude', '.cursor', '.agents', '.codex', '.gemini', '.github'])
const LOCK_FILES: ReadonlySet<string> = new Set([
  'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock', 'poetry.lock', 'Pipfile.lock', 'go.sum', 'Cargo.lock', 'composer.lock', 'Gemfile.lock',
])
const SKILL_FILE_NAMES: ReadonlySet<string> = new Set(['skill.md', 'agents.md', 'claude.md', 'gemini.md'])
const SKILL_DIR_NAMES: ReadonlySet<string> = new Set(['skills', '.claude', '.cursor', '.agents', '.codex', '.gemini', 'prompts', 'agents'])

// ---- walk ---------------------------------------------------------------------------------------------------

function langOf(appRel: string): FileLang | undefined {
  const lower = appRel.toLowerCase(), base = lower.slice(lower.lastIndexOf('/') + 1)
  if (base.endsWith('.d.ts') || base.includes('.test.') || base.includes('.spec.') || base.includes('.min.') || base.endsWith('_test.go') || base.startsWith('test_')) return undefined
  if (JS_EXT.some(e => base.endsWith(e))) return 'js'
  if (base.endsWith('.py')) return 'py'
  if (base.endsWith('.go')) return 'go'
  if (base.endsWith('.sql')) return 'sql'
  if (base.endsWith('.md') || base.endsWith('.mdc')) {
    const dirs = lower.split('/').slice(0, -1)
    if (SKILL_FILE_NAMES.has(base) || dirs.some(d => SKILL_DIR_NAMES.has(d)) || base.endsWith('.prompt.md')) return 'skill'
  }
  return undefined
}

interface WalkResult { files: WalkedFile[]; bytesRead: number; skippedLargeFiles: number; truncated: boolean; truncatedReason?: 'max_files' | 'max_bytes' | 'max_entries' }

/** Directory segments read first / last when the per-app ceiling forces a choice (never excluded outright). */
const HIGH_SIGNAL_SEGMENTS: ReadonlySet<string> = new Set([
  'src', 'app', 'api', 'pages', 'routes', 'router', 'routers', 'server', 'lib', 'collections', 'controllers', 'handlers', 'middleware',
  'middlewares', 'actions', 'services', 'skills', 'functions', 'worker', 'workers', 'auth', 'webhooks', 'endpoints', 'migrations',
])
const LOW_SIGNAL_SEGMENTS: ReadonlySet<string> = new Set([
  'examples', 'example', 'scripts', 'benchmarks', 'bench', 'docs', 'doc', 'fixtures', 'samples', 'sample', 'demo', 'demos', 'templates',
  'stories', 'seed', 'seeds', 'generated', '__generated__', 'mocks', 'stubs', 'i18n', 'locales', 'local-lab',
])

function walkTier(appRel: string): number {
  const dirs = appRel.split('/').slice(0, -1).map(d => d.toLowerCase())
  if (dirs.some(d => LOW_SIGNAL_SEGMENTS.has(d))) return 2
  return dirs.length === 0 || dirs.some(d => HIGH_SIGNAL_SEGMENTS.has(d)) ? 0 : 1
}

/**
 * Two-phase bounded walk: stat every candidate (up to {@link MAX_WALK_ENTRIES}), rank by directory signal
 * tier then depth then path, and read in that order until the file / byte ceiling. A truncated app keeps its
 * route / middleware / auth sources and sheds examples, scripts and fixtures first.
 */
function walkApp(absRoot: string, skipAbs: ReadonlySet<string>, maxFiles: number, maxBytes: number): WalkResult {
  const res: WalkResult = { files: [], bytesRead: 0, skippedLargeFiles: 0, truncated: false }
  const candidates: Array<{ appRel: string; abs: string; lang: FileLang; size: number; tier: number; depth: number }> = []
  const queue: Array<{ abs: string; rel: string; depth: number }> = [{ abs: absRoot, rel: '', depth: 0 }]
  while (queue.length > 0) {
    const { abs, rel, depth } = queue.shift()!
    let names: string[]
    try { names = readdirSync(abs).sort() } catch { continue }
    for (const name of names) {
      const childAbs = join(abs, name), childRel = rel ? `${rel}/${name}` : name
      const st = lstatSync(childAbs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(name) || (name.startsWith('.') && !ALLOWED_DOT_DIRS.has(name)) || skipAbs.has(childAbs) || depth >= MAX_WALK_DEPTH) continue
        queue.push({ abs: childAbs, rel: childRel, depth: depth + 1 })
        continue
      }
      if (!st.isFile() || LOCK_FILES.has(name)) continue
      const lang = langOf(childRel)
      if (!lang) continue
      if (st.size > MAX_FILE_BYTES) { res.skippedLargeFiles += 1; continue }
      if (candidates.length >= MAX_WALK_ENTRIES) { res.truncated = true; res.truncatedReason = 'max_entries'; queue.length = 0; break }
      candidates.push({ appRel: childRel, abs: childAbs, lang, size: st.size, tier: walkTier(childRel), depth })
    }
  }
  candidates.sort((a, b) => a.tier - b.tier || a.depth - b.depth || (a.appRel < b.appRel ? -1 : a.appRel > b.appRel ? 1 : 0))
  for (const c of candidates) {
    if (res.files.length >= maxFiles) { res.truncated = true; res.truncatedReason ??= 'max_files'; break }
    if (res.bytesRead + c.size > maxBytes) { res.truncated = true; res.truncatedReason ??= 'max_bytes'; break }
    let text: string
    try { text = readFileSync(c.abs, 'utf8') } catch { continue }
    res.bytesRead += c.size
    res.files.push({ appRel: c.appRel, abs: c.abs, lang: c.lang, text })
  }
  return res
}

// ---- cross-file assembly ------------------------------------------------------------------------------------

interface FileIndex {
  readonly js: Map<string, ParsedJsFacts>
  readonly fns: Map<string, Map<string, FnSummary>>
}

const MAX_TRPC_DEPTH = 16

function followTrpcRest(
  idx: FileIndex, file: string, node: TrpcNode, rest: readonly string[], visited: Set<string>, depth: number,
): { file: string; node: TrpcNode } | undefined {
  if (depth > MAX_TRPC_DEPTH) return undefined
  if (node.kind === 'ref') return resolveTrpcNode(idx, file, [...node.chain, ...rest], visited, depth + 1)
  if (rest.length === 0) return { file, node }
  if (node.kind === 'object') {
    const targetKey = rest[0]!
    for (const entry of node.entries) {
      if (entry.kind === 'prop' && entry.key === targetKey) {
        return followTrpcRest(idx, file, entry.value, rest.slice(1), visited, depth + 1)
      }
      if (entry.kind === 'spread') {
        const sp = followTrpcRest(idx, file, entry.value, [], new Set(visited), depth + 1)
        if (sp) {
          const hit = followTrpcRest(idx, sp.file, sp.node, rest, new Set(visited), depth + 1)
          if (hit) return hit
        }
      }
    }
  }
  return undefined
}

function resolveTrpcExport(
  idx: FileIndex, file: string, exported: string, rest: readonly string[], visited: Set<string>, depth: number,
): { file: string; node: TrpcNode } | undefined {
  if (depth > MAX_TRPC_DEPTH) return undefined
  const facts = idx.js.get(file)
  if (!facts) return undefined
  const visitKey = `exp:${file}#${exported}.${rest.join('.')}`
  if (visited.has(visitKey)) return undefined
  visited.add(visitKey)
  if (exported === '*') {
    if (rest.length > 0) return resolveTrpcExport(idx, file, rest[0]!, rest.slice(1), visited, depth + 1)
    const entries: TrpcObjectEntry[] = []
    for (const [k, v] of facts.trpc.defs) if (k !== 'default') entries.push({ kind: 'prop', key: k, value: v })
    for (const [k, re] of facts.reexports) if (re.file && !facts.trpc.defs.has(k)) entries.push({ kind: 'prop', key: k, value: { kind: 'ref', chain: [k], line: 1 } })
    return entries.length > 0 ? { file, node: { kind: 'object', entries, explicitRouter: false } } : undefined
  }
  const name = exported === 'default' ? (facts.trpc.defs.has('default') ? 'default' : facts.defaultExport ?? 'default') : exported
  const direct = facts.trpc.defs.get(name)
  if (direct) return followTrpcRest(idx, file, direct, rest, visited, depth + 1)
  const re = facts.reexports.get(name)
  if (re?.file) return resolveTrpcExport(idx, re.file, re.imported, rest, visited, depth + 1)
  for (const star of facts.starReexports) {
    const r = resolveTrpcExport(idx, star, name, rest, visited, depth + 1)
    if (r) return r
  }
  return undefined
}

function resolveTrpcNode(
  idx: FileIndex, file: string, chain: readonly string[], visited: Set<string>, depth = 0,
): { file: string; node: TrpcNode } | undefined {
  if (depth > MAX_TRPC_DEPTH || chain.length === 0) return undefined
  const facts = idx.js.get(file)
  if (!facts) return undefined
  const visitKey = `${file}#${chain.join('.')}`
  if (visited.has(visitKey)) return undefined
  visited.add(visitKey)
  const root = rootName(chain), rest = chain.slice(1)
  const local = facts.trpc.defs.get(root)
  if (local) return followTrpcRest(idx, file, local, rest, visited, depth + 1)
  const imp = facts.imports.get(root)
  if (imp?.resolved) return resolveTrpcExport(idx, imp.resolved, imp.imported, rest, visited, depth + 1)
  const re = facts.reexports.get(root)
  if (re?.file) return resolveTrpcExport(idx, re.file, re.imported, rest, visited, depth + 1)
  return undefined
}

/** Resolve modular tRPC routers, plain nested sub-routers, and cross-file imported procedures into full `trpc:<prefix>.<op>` routes. */
function collectTrpcRoutes(idx: FileIndex): Array<{ appRel: string; route: RawRoute; extraFiles: readonly string[] }> {
  const mounted = new Set<string>()
  const markMounted = (originKey: string, file: string, node: TrpcNode, seen: Set<string>, depth: number): void => {
    if (depth > MAX_TRPC_DEPTH) return
    if (node.kind === 'object') {
      if (node.routerNodeId) {
        const rk = `${file}#${node.routerNodeId}`
        if (rk !== originKey) mounted.add(rk)
      }
      for (const e of node.entries) markMounted(originKey, file, e.value, seen, depth + 1)
    } else if (node.kind === 'merge') {
      if (node.routerNodeId) {
        const rk = `${file}#${node.routerNodeId}`
        if (rk !== originKey) mounted.add(rk)
      }
      for (const r of node.refs) markMounted(originKey, file, r, seen, depth + 1)
    } else if (node.kind === 'ref') {
      const sk = `${file}#${node.chain.join('.')}`
      if (seen.has(sk)) return
      const nextSeen = new Set(seen); nextSeen.add(sk)
      const target = resolveTrpcNode(idx, file, node.chain, new Set())
      if (target) markMounted(originKey, target.file, target.node, nextSeen, depth + 1)
    }
  }
  for (const [file, facts] of idx.js) {
    for (const r of facts.trpc.explicitRouters) markMounted(`${file}#${r.id}`, file, r.node, new Set(), 0)
  }
  const out: Array<{ appRel: string; route: RawRoute; extraFiles: readonly string[] }> = []
  const emit = (file: string, node: TrpcNode, prefix: string, trail: readonly string[], seen: Set<string>, depth: number): void => {
    if (depth > MAX_TRPC_DEPTH) return
    if (node.kind === 'procedure') {
      if (!prefix) return
      const p = node.proc
      out.push({
        appRel: p.file,
        extraFiles: [...new Set(trail.filter(f => f !== p.file))],
        route: {
          kind: 'http_route', method: p.method, path: `trpc:${prefix}`, line: p.line, endLine: p.endLine, pos: p.pos,
          receiver: 'trpc', mws: [...p.mws], routerGroup: 'trpc', signals: [], scopeOf: () => 'route',
          ...(p.handler ? { handler: p.handler } : {}), ...(p.handlerRef ? { handlerRef: p.handlerRef } : {}),
        },
      })
      return
    }
    if (node.kind === 'object') {
      for (const e of node.entries) {
        if (e.kind === 'spread') emit(file, e.value, prefix, trail, seen, depth + 1)
        else emit(file, e.value, prefix ? `${prefix}.${e.key}` : e.key, trail, seen, depth + 1)
      }
      return
    }
    if (node.kind === 'merge') {
      for (const r of node.refs) emit(file, r, prefix, trail, seen, depth + 1)
      return
    }
    const sk = `${file}#${node.chain.join('.')}@${prefix}`
    if (seen.has(sk)) return
    const nextSeen = new Set(seen); nextSeen.add(sk)
    const target = resolveTrpcNode(idx, file, node.chain, new Set())
    if (target) emit(target.file, target.node, prefix, trail.includes(target.file) ? trail : [...trail, target.file], nextSeen, depth + 1)
  }
  for (const [file, facts] of idx.js) {
    for (const r of facts.trpc.explicitRouters) {
      if (mounted.has(`${file}#${r.id}`)) continue
      emit(file, r.node, '', [file], new Set(), 0)
    }
  }
  return out
}

/** Resolve a call chain from `file` to a (file, function) through local fns / imports / re-exports. */
function resolveFn(idx: FileIndex, file: string, chain: readonly string[], depth = 0): { file: string; fn: FnSummary } | undefined {
  if (depth > 3) return undefined
  const fns = idx.fns.get(file), facts = idx.js.get(file)
  const root = rootName(chain), rest = chain.slice(1)
  if (rest.length === 0 && fns?.get(root)) return { file, fn: fns.get(root)! }
  if (rest.length === 1 && fns?.get(`${root}.${rest[0]}`)) return { file, fn: fns.get(`${root}.${rest[0]}`)! }
  const imp = facts?.imports.get(root)
  if (!imp?.resolved) return undefined
  return resolveExport(idx, imp.resolved, imp.imported, rest, depth + 1)
}

function resolveExport(idx: FileIndex, file: string, exported: string, rest: readonly string[], depth: number): { file: string; fn: FnSummary } | undefined {
  if (depth > 4) return undefined
  const fns = idx.fns.get(file), facts = idx.js.get(file)
  if (!fns) return undefined
  const name = exported === 'default' ? facts?.defaultExport ?? 'default' : exported
  if (exported === '*' && rest.length > 0) return resolveExport(idx, file, rest[0]!, rest.slice(1), depth + 1)
  const direct = rest.length > 0 ? fns.get(`${name}.${rest[0]}`) ?? fns.get(rest[0]!) : fns.get(name)
  if (direct) return { file, fn: direct }
  const re = facts?.reexports.get(name)
  if (re?.file) return resolveExport(idx, re.file, re.imported, rest, depth + 1)
  for (const star of facts?.starReexports ?? []) { const r = resolveExport(idx, star, name, rest, depth + 1); if (r) return r }
  return undefined
}

/** Imported module-level SDK client (`import { openai } from '../lib/ai'`) -> its package spec + defining file. */
function resolveClient(idx: FileIndex, file: string, chain: readonly string[]): { spec: string; file: string } | undefined {
  const imp = idx.js.get(file)?.imports.get(rootName(chain))
  if (!imp?.resolved) return undefined
  const target = idx.js.get(imp.resolved)
  const name = imp.imported === 'default' ? target?.defaultExport ?? 'default' : imp.imported
  const spec = target?.clientVars.get(name)
  if (spec) return { spec, file: imp.resolved }
  const re = target?.reexports.get(name)
  const reSpec = re?.file ? idx.js.get(re.file)?.clientVars.get(re.imported) : undefined
  return reSpec && re ? { spec: reSpec, file: re.file } : undefined
}

interface Expanded { sinks: StaticSinkHit[]; authCalls: StaticAuthCall[]; signals: StaticConfigSignal[]; validates: boolean; readsHeaders: boolean; files: Set<string> }

function expandFn(idx: FileIndex, file: string, fn: FnSummary, hops: number, seen: Set<FnSummary> = new Set()): Expanded {
  const out: Expanded = { sinks: [...fn.sinks], authCalls: [...fn.authCalls], signals: [...fn.signals], validates: fn.validates, readsHeaders: fn.readsHeaders, files: new Set() }
  seen.add(fn)
  if (hops <= 0) return out
  for (const ref of fn.refs) {
    const r = resolveFn(idx, file, ref.chain)
    if (!r) {
      const client = resolveClient(idx, file, ref.chain)
      if (client) {
        const tag = sinkTagOf({ chain: ref.chain, moduleOfRoot: client.spec, isNew: false, firstNonNumericArgDynamic: false })
        if (tag) { out.sinks.push({ tag, callee: ref.chain.join('.'), file: idx.js.get(file)?.cite ?? file, line: ref.line }); out.files.add(client.file) }
      }
      continue
    }
    if (seen.has(r.fn)) continue
    const child = expandFn(idx, r.file, r.fn, hops - 1, seen)
    const contributes = child.sinks.length > 0 || child.authCalls.length > 0 || child.validates || child.signals.length > 0
    if (!contributes) continue
    out.sinks.push(...child.sinks); out.authCalls.push(...child.authCalls); out.signals.push(...child.signals)
    out.validates ||= child.validates
    if (r.file !== file) out.files.add(r.file)
    for (const f of child.files) out.files.add(f)
  }
  return out
}

interface GuardCtx { prefix: string; guards: StaticGuardRef[]; files: Set<string> }


function makeGuard(idx: FileIndex, file: string, cite: (f: string) => string, mw: MwRef, scope: GuardScope, files: Set<string>): StaticGuardRef {
  const r = resolveFn(idx, file, mw.chain)
  let strength: GuardStrength = 'opaque', definedIn: string | undefined, bodyRole: GuardRole | undefined
  if (r) {
    const ex = expandFn(idx, r.file, r.fn, MAX_RESOLVE_HOPS)
    strength = ex.validates || ex.authCalls.some(a => a.validates) ? 'validated' : ex.readsHeaders ? 'header_presence_only' : 'opaque'
    bodyRole = ex.authCalls.find(a => isAuthFamily(a.role) || a.role === 'rate_limit' || a.role === 'webhook_signature')?.role
    if (r.file !== file) { definedIn = cite(r.file); files.add(r.file) }
    for (const f of ex.files) files.add(f)
  }
  const facts = idx.js.get(file), root = rootName(mw.chain)
  const role = guardRoleOfName(mw.name) ?? roleFromModule(facts?.imports.get(root)?.spec ?? facts?.clientVars.get(root)) ?? bodyRole
  return {
    name: mw.name, ...(role ? { role } : {}), strength, scope, file: cite(file), line: mw.line, ...(definedIn ? { definedIn } : {}),
  }
}

const prefixMatches = (prefix: string | undefined, path: string): boolean =>
  prefix === undefined || prefix === '' || prefix === '/' || path === prefix || path.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`)

/** Mount-chain context (prefix + inherited guards) for routes on `receiver` in `file`. */
function mountContext(idx: FileIndex, file: string, receiver: string, cite: (f: string) => string, depth: number, memo: Map<string, GuardCtx>): GuardCtx {
  const key = `${file}#${receiver}`
  const hit = memo.get(key)
  if (hit) return hit
  const empty: GuardCtx = { prefix: '', guards: [], files: new Set() }
  memo.set(key, empty)
  if (depth > MAX_MOUNT_DEPTH) return empty
  const facts = idx.js.get(file)
  const localChild = facts?.uses.some(u => u.args.some(a => a.localRouter === receiver)) ?? false
  for (const [pf, pfacts] of idx.js) {
    for (const u of pfacts.uses) {
      const ai = u.args.findIndex(a => (pf === file && a.localRouter === receiver) || (a.importFile === file && !localChild && idx.js.get(file)?.hasRoutes))
      if (ai < 0) continue
      const parent = mountContext(idx, pf, u.receiver, cite, depth + 1, memo)
      const files = new Set(parent.files)
      if (pf !== file) files.add(pf)
      const mountPath = joinPath(parent.prefix, u.prefix ?? '')
      const routerLevel = pfacts.uses.filter(x => x.receiver === u.receiver && x.pos < u.pos && prefixMatches(x.prefix, u.prefix ?? '/'))
        .flatMap(x => x.args.filter(a => !a.localRouter && !(a.importFile && idx.js.get(a.importFile)?.hasRoutes)).map(a => makeGuard(idx, pf, cite, a.mw, 'mount', files)))
      const own = u.args.slice(0, ai).filter(a => !a.localRouter && !(a.importFile && idx.js.get(a.importFile)?.hasRoutes)).map(a => makeGuard(idx, pf, cite, a.mw, 'mount', files))
      const ctx: GuardCtx = { prefix: mountPath, guards: [...parent.guards, ...routerLevel, ...own], files }
      memo.set(key, ctx)
      return ctx
    }
  }
  return empty
}

/** Does a Next.js `middleware.ts` matcher list cover `path`? (Negative-lookahead catch-alls, `:path*`, `(.*)`, exact.) */
function nextMatcherCovers(matchers: readonly string[] | undefined, path: string): boolean {
  if (!matchers || matchers.length === 0) return true
  return matchers.some(m => {
    if (m.startsWith('/((?!')) {
      const inner = m.slice(5, m.indexOf(')'))
      return !inner.split('|').some(alt => alt && (path.slice(1).startsWith(alt.split('\\').join(''))))
    }
    const cut = Math.min(...[m.indexOf('/:'), m.indexOf('('), m.indexOf('*')].filter(x => x >= 0), m.length)
    const alts = m.startsWith('/(') && m.includes('|') ? m.slice(2, m.indexOf(')')).split('|').map(a => `/${a}`) : [m.slice(0, cut) || '/']
    return alts.some(a => a === '/' || path === a || path.startsWith(a.endsWith('/') ? a : `${a}/`) || (cut < m.length && path.startsWith(a)))
  })
}

function routerGroupOf(r: RawRoute, cite: string, appId: string): string {
  if (r.routerGroup) return `${appId}:${r.routerGroup}`
  if (r.kind === 'nextjs_server_action') return `${appId}:actions`
  if (r.kind === 'nextjs_route_handler' || r.kind === 'graphql_endpoint') {
    const segs = r.path.split('/').filter(Boolean)
    return `${appId}:${segs[0] === 'api' ? `/${segs.slice(0, 2).join('/')}` : `/${segs[0] ?? ''}`}`
  }
  return `${cite}#${r.receiver ?? 'module'}`
}

function isWebhookRoute(path: string, ex: Expanded, guards: readonly StaticGuardRef[]): boolean {
  const l = path.toLowerCase()
  return l.split('/').some(s => s.includes('webhook') || s === 'hooks' || s === 'hook') || ex.authCalls.some(a => a.role === 'webhook_signature') || guards.some(g => g.role === 'webhook_signature')
}

function assembleRoute(
  idx: FileIndex, appRel: string, r: RawRoute, appId: string, cite: (f: string) => string, memo: Map<string, GuardCtx>,
  nextMw: { file: string; info: NonNullable<JsFacts['nextMiddleware']> } | undefined, globalGuards: readonly StaticGuardRef[],
  extraFiles?: readonly string[],
): StaticRouteEntry {
  const files = new Set<string>(extraFiles)
  const guards: StaticGuardRef[] = []
  let path = r.path
  const facts = idx.js.get(appRel)
  if (facts && r.receiver && r.receiver !== 'trpc' && r.kind === 'http_route') {
    const m = mountContext(idx, appRel, r.receiver, cite, 0, memo)
    guards.push(...m.guards); for (const f of m.files) files.add(f)
    path = joinPath(m.prefix, r.path)
    const routerLevel = facts.uses.filter(u => u.receiver === r.receiver && u.pos < r.pos && prefixMatches(u.prefix, r.path))
    for (const u of routerLevel) for (const a of u.args) {
      if (a.localRouter || (a.importFile && idx.js.get(a.importFile)?.hasRoutes)) continue
      guards.push(makeGuard(idx, appRel, cite, a.mw, 'router', files))
    }
  }
  if (nextMw && (r.kind === 'nextjs_route_handler' || r.kind === 'nextjs_server_action' || (r.kind === 'http_route' && path.startsWith('/api')))) {
    const covers = r.kind === 'nextjs_server_action' ? nextMatcherCovers(nextMw.info.matchers, '/') : nextMatcherCovers(nextMw.info.matchers, path)
    if (covers) for (const n of nextMw.info.authNames.slice(0, 2)) {
      guards.push({ name: `middleware:${n}`, role: guardRoleOfName(n) ?? 'auth', strength: 'opaque', scope: 'next_middleware', file: cite(nextMw.file), line: nextMw.info.line })
      files.add(nextMw.file)
    }
  }
  if (r.kind === 'http_route') guards.push(...globalGuards)
  for (const mw of r.mws) guards.push(makeGuard(idx, appRel, cite, mw, r.scopeOf(mw), files))
  let handler = r.handler
  if (!handler && r.handlerRef) {
    const res = resolveFn(idx, appRel, r.handlerRef)
    if (res) { handler = res.fn; if (res.file !== appRel) files.add(res.file) }
  }
  const handlerFile = handler && r.handlerRef ? resolveFn(idx, appRel, r.handlerRef)?.file ?? appRel : appRel
  const ex: Expanded = handler ? expandFn(idx, handlerFile, handler, MAX_RESOLVE_HOPS) : { sinks: [], authCalls: [], signals: [], validates: false, readsHeaders: false, files: new Set() }
  for (const f of ex.files) files.add(f)
  for (const mw of r.mws) if (mw.uploadLimits === false) ex.signals.push({ code: 'upload_without_limits', file: cite(appRel), line: mw.line, detail: mw.name })
  const authCalls = dedupeBy(ex.authCalls, a => `${a.name}:${a.file}:${a.line}`)
  const sinks = dedupeBy(ex.sinks, s => `${s.tag}:${s.file}:${s.line}`).slice(0, MAX_SINKS_PER_ROUTE)
  const signals = dedupeBy([...r.signals, ...ex.signals], s => `${s.code}:${s.file}:${s.line}`)
  const authFamilyGuards = guards.filter(g => isAuthFamily(g.role))
  const authFamilyCalls = authCalls.filter(a => isAuthFamily(a.role))
  let kind = r.kind
  if ((kind === 'http_route' || kind === 'nextjs_route_handler') && isWebhookRoute(path, ex, guards)) kind = 'webhook_handler'
  if (kind === 'webhook_handler' && (authCalls.some(a => a.role === 'webhook_signature') || guards.some(g => g.role === 'webhook_signature') || ex.validates)) {
    signals.push({ code: 'webhook_signature_verified', file: cite(appRel), line: r.line })
  }
  if (kind === 'nextjs_server_action' && authFamilyGuards.length === 0 && authFamilyCalls.length === 0 && sinks.length > 0) {
    signals.push({ code: 'server_action_missing_auth', file: cite(appRel), line: r.line })
  }
  const authStrength: StaticRouteEntry['authStrength'] = authFamilyCalls.some(a => a.validates) || authFamilyGuards.some(g => g.strength === 'validated') ? 'validated'
    : authFamilyGuards.some(g => g.strength === 'opaque') || authFamilyCalls.length > 0 ? 'opaque'
      : authFamilyGuards.length > 0 ? 'header_presence_only' : 'none'
  files.delete(appRel)
  return {
    appId, file: cite(appRel), line: r.line, endLine: Math.max(r.endLine, r.line), method: r.method, path: path || '/', kind,
    routerGroup: routerGroupOf(r, cite(appRel), appId), middlewares: [...new Set(guards.map(g => g.name))], guards, authCalls, authStrength,
    sinks, configSignals: signals, relatedFiles: [...files].sort().slice(0, MAX_RELATED_FILES).map(cite),
    ...(r.declaredPublic ? { declaredPublic: true } : {}),
  }
}


const SERVER_FRAMEWORKS: ReadonlySet<string> = new Set(['express', 'hono', 'fastify', 'koa', 'nestjs', 'cloudflare-worker'])

/**
 * Build the full static route matrix for one workspace app unit and run the deterministic sibling-guard diff
 * over it. Every non-vendor source file is walked up to the per-app safety ceiling.
 */
export function buildStaticRouteMatrix(app: WorkspaceAppUnit, opts: StaticRouteMatrixOptions = {}): StaticRouteMatrix {
  const started = performance.now()
  const maxFiles = Math.max(1, Math.floor(opts.maxFiles ?? DEFAULT_MAX_FILES_PER_APP)), maxBytes = Math.max(1, Math.floor(opts.maxBytes ?? DEFAULT_MAX_BYTES_PER_APP))
  const walk = walkApp(app.absRoot, new Set(opts.skipAbsDirs ?? []), maxFiles, maxBytes)
  const prefix = opts.pathPrefix ?? app.relRoot
  const cite = (appRel: string): string => (prefix ? `${prefix}/${appRel}` : appRel)
  const fileSet = new Set(walk.files.filter(f => f.lang === 'js').map(f => f.appRel))
  const serverApp = app.frameworks.some(f => SERVER_FRAMEWORKS.has(f))
  const idx: FileIndex = { js: new Map(), fns: new Map() }
  const raw: Array<{ appRel: string; route: RawRoute; extraFiles?: readonly string[] }> = []
  const appSignals: StaticConfigSignal[] = []
  let parseErrors = 0
  for (const f of walk.files) {
    try {
      if (f.lang === 'js') {
        const facts = parseJsFile(f, cite(f.appRel), fileSet, serverApp)
        idx.js.set(f.appRel, facts); idx.fns.set(f.appRel, facts.functions)
        appSignals.push(...facts.signals)
        for (const r of facts.routes) raw.push({ appRel: f.appRel, route: r })
      } else if (f.lang === 'py' || f.lang === 'go') {
        const res = f.lang === 'py' ? parsePyFile(f, cite(f.appRel)) : parseGoFile(f, cite(f.appRel))
        idx.fns.set(f.appRel, res.functions)
        for (const r of res.routes) raw.push({ appRel: f.appRel, route: r })
      } else if (f.lang === 'sql') appSignals.push(...parseSqlSignals(f, cite(f.appRel)))
      else raw.push({ appRel: f.appRel, route: parseSkill(f, cite(f.appRel)) })
    } catch { parseErrors += 1 }
  }
  raw.push(...collectTrpcRoutes(idx))
  const memo = new Map<string, GuardCtx>()
  let nextMw: { file: string; info: NonNullable<JsFacts['nextMiddleware']> } | undefined
  for (const [file, facts] of idx.js) if (facts.nextMiddleware && facts.nextMiddleware.authNames.length > 0) { nextMw = { file, info: facts.nextMiddleware }; break }
  if (nextMw) appSignals.push({ code: 'next_middleware_auth', file: cite(nextMw.file), line: 1, detail: nextMw.info.matchers ? `matchers:${nextMw.info.matchers.length}` : 'all' })
  const globalGuards: StaticGuardRef[] = []
  for (const [file, facts] of idx.js) for (const g of facts.globalGuards) {
    globalGuards.push(makeGuard(idx, file, cite, g, 'global', new Set()))
    appSignals.push({ code: 'global_guard', file: cite(file), line: g.line, detail: g.name })
  }
  const routes = dedupeBy(
    raw.map(({ appRel, route, extraFiles }) => assembleRoute(idx, appRel, route, app.appId, cite, memo, nextMw, globalGuards, extraFiles)),
    r => `${r.kind}:${r.method}:${r.path}:${r.file}:${r.line}`,
  ).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))
  const routesByKind: Partial<Record<StaticRouteKind, number>> = {}
  for (const r of routes) routesByKind[r.kind] = (routesByKind[r.kind] ?? 0) + 1
  const dedupedSignals = dedupeBy(appSignals, s => `${s.code}:${s.file}:${s.line}`)
  return {
    appId: app.appId, routes, appSignals: dedupedSignals, anomalies: diffSiblingGuards(routes, dedupedSignals),
    telemetry: {
      filesScanned: walk.files.length, bytesRead: walk.bytesRead, parseErrors, skippedLargeFiles: walk.skippedLargeFiles, truncated: walk.truncated,
      ...(walk.truncatedReason ? { truncatedReason: walk.truncatedReason } : {}), maxFiles, maxBytes,
      durationMs: Math.round((performance.now() - started) * 10) / 10, routesByKind,
    },
  }
}
