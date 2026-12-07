/**
 * C21 single-pass 2-hop `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM). From every `RouteGuardIR`
 * entrypoint (HTTP route, `'use server'` action incl. multiline builder chains, tRPC procedure, GraphQL resolver,
 * polyglot controller) it walks 0-2 import / call hops (`sink-callgraph-binder.ts`) and emits typed, route-bound
 * hypotheses across STRUCTURAL sink families (framework grammar only, no app nouns): 1. `unscoped_orm_access` /
 * `secondary_fk_binding`; 2. `weak_or_missing_role_guard` (guard-tier divergence vs sibling mutations);
 * 3. `unchecked_tenant_header`; 4. `outbound_ssrf_sink`; 5. `step_up_factor_omission`; 6. `unverified_identity_merge`;
 * 7. `missing_authentication` ({@link authFamily}); 8. `dynamic_sql_query` / `template_expression_eval` (polyglot +
 * template documents); 9. `high_impact` (6-stack x 5-class + SQL grammar of `sink-high-impact-families.ts`, whose
 * repo-wide {@link compileSinkSites} pass is the single sink-site authority the Code Auditor map projects from).
 * Every suppression is PARAMETER-BOUND: a check only dominates a sink when it consumes the same caller value (or an
 * object fetched by it). Hypotheses are kernel leads, never findings.
 */
import ts from 'typescript'
import { APP_KNOWLEDGE_BRIEFING_MAX_CHARS } from '../../run-safety-budgets.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import { ROLE_LADDER, type NextServerActionBinding } from './policy-model-extractor.ts'
import * as cg from './sink-callgraph-binder.ts'
import { authFamily, type AuthHypothesisExtra } from './sink-auth-family.ts'
import * as hi from './sink-high-impact-families.ts'
import * as sei from './sink-entry-index.ts'
import { goHelperHopTruncatedEntries } from './sink-go-helper-hops.ts'
import { guardLabelClipCount } from '../../core/budgets/run-safety-budgets-sink-scan.ts'
import * as pf from './sink-polyglot-families.ts'
import * as ps from './sink-polyglot-scope.ts'
import * as py from './sink-python-helper-hops.ts'
import {
  allocateCodeSlices,
  isLiveBoundOperation,
  renderHypothesisCodeSlice,
} from './sink-hypothesis-slices.ts'
import { compileTemplateSites, type RouteMatchTier } from './sink-template-compile.ts'
import * as er from './sink-entry-records.ts'
import * as az from './sink-authz-families.ts'
import {
  sitesOf,
  propOf,
  objArg,
  keyOf,
  keysOf,
  taintedNames,
  lineOf,
  gateCall,
  callsIn,
  calleeOf,
  EQ_OPS,
} from './sink-authz-families.ts'
import type { Emit, Entry } from './sink-authz-families.ts'

export type SinkFamily =
  | 'orm_tenant_scope'
  | 'role_guard_tier'
  | 'tenant_header'
  | 'outbound_ssrf'
  | 'step_up_factor'
  | 'identity_merge'
  | 'authentication'
  | 'query_injection'
  | 'expression_eval'
  | 'high_impact'
export type SinkHypothesisKind =
  | 'unscoped_orm_access'
  | 'secondary_fk_binding'
  | 'weak_or_missing_role_guard'
  | 'unchecked_tenant_header'
  | 'outbound_ssrf_sink'
  | 'step_up_factor_omission'
  | 'unverified_identity_merge'
  | 'missing_authentication'
  | pf.PolyglotSinkKind
export type SinkEntrypointKind =
  | 'http'
  | 'server_action'
  | 'trpc'
  | 'graphql'
  | 'polyglot_controller'
  | 'template'

export interface CompiledSinkHypothesis {
  readonly id: string
  readonly family: SinkFamily
  readonly kind: SinkHypothesisKind
  /** Sink location (`file:line`) and the entrypoint that reaches it. */
  readonly file: string
  readonly line: number
  readonly entrypointFile: string
  readonly entrypointLine: number
  readonly entrypointKind: SinkEntrypointKind
  readonly operationKey: string
  /** Import / call hops from the entrypoint to the sink (0 = in the handler). */
  readonly hops: number
  /** Caller-controlled names the sink consumes without a dominating, parameter-bound check. */
  readonly unboundParams: readonly string[]
  /** <= 30 source lines around the sink. */
  readonly codeSlice: string
  readonly suggestedOracle: string
  readonly summary: string
  /** `missing_authentication`: request framing to reproduce (content type, file / schema fields, CSRF `Origin`). */
  readonly requestShapeHint?: string
  /** `missing_authentication`: identity-guarded sibling (`METHOD /path`) whose anonymous 401/403 is the premise. */
  readonly guardedSibling?: string
  /** `template`: live-route evidence tier of `operationKey` (ranks slices and `sinkHypothesisRisk`). */
  readonly routeMatchTier?: RouteMatchTier
  readonly cvssPotentialTier?: hi.CvssPotentialTier // `high_impact`: critical = code / command / query execution
}
export { compileSinkSites } from './sink-high-impact-families.ts'
/** Phase-0 Server Action binding: the policy extractor's shape (one authoritative binding type for both consumers). */
export type SinkServerActionBinding = NextServerActionBinding
export interface CompileSinkHypothesesInput {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[]
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly runtimeServerActions?: readonly SinkServerActionBinding[]
  readonly sdlOperations?: readonly dao.GraphqlSdlOperation[]
  /** Extra tenant-context header names beyond the structural `x-<tenant stem>[-id]` grammar. */
  readonly tenantHeaders?: readonly string[]
  /** Phase-0 live route paths: template entry documents bind to the live route serving them (structural suffix). */
  readonly livePaths?: readonly string[]
}
export interface CompiledSinkReport {
  readonly hypotheses: readonly CompiledSinkHypothesis[]
  readonly entrypoints: number
  /** Template documents (Velocity / FreeMarker / JSP / wiki pages) whose request reads bound >= 1 hypothesis. */
  readonly templateEntrypoints: number
  readonly unresolvedEntrypoints: number
  /** Route-IR records whose value is pure data (generated client type maps), not a handler (never unresolved). */
  readonly nonHandlerRecords: number
  readonly byKind: Readonly<Partial<Record<SinkHypothesisKind, number>>>
  /** Any per-cause ceiling below was hit (structured truncation telemetry). */
  readonly truncated: boolean
  /** Source walk hit its file / byte ceiling. */
  readonly walkTruncated: boolean
  /** Template walk hit its file / byte ceiling. */
  readonly templateWalkTruncated: boolean
  /** Template include-hop / fan-out / macro-closure / live-route fan-out ceiling was hit while binding. */
  readonly templateBindTruncated: boolean
  /** Template documents skipped for exceeding the per-file byte ceiling. */
  readonly oversizeSkipped: number
  /** Template sites bound to a Phase-0 live route vs offline `template:<file>` leads. */
  readonly templateSitesRouted: number
  readonly templateSitesUnrouted: number
  /** Hypotheses whose code slice did not fit the ranked briefing budget. */
  readonly slicesDropped: number
  /** Entrypoints whose call reach hit `SINK_REACH_FANOUT_MAX` (deeper callees were not inspected). */
  readonly reachFanoutTruncated: number
  /** Go entrypoints whose helper-hop walk hit `GO_HELPER_HOP_BUDGETS.maxDepth` (deeper tainted calls not followed). */
  readonly goHelperHopTruncated: number
  /** Kept template code slices whose declared header was clipped by `TEMPLATE_SLICE_HEADER_BUDGETS`. */
  readonly sliceHeadersTruncated: number
  /** Process-monotonic route-IR guard labels clipped at `ROUTE_IR_GUARD_LABEL_BUDGETS` (diff successive reports). */
  readonly guardLabelClips: number
}

/** kind -> [family, suggested kernel oracle]. */
const KIND_META: Readonly<Record<SinkHypothesisKind, readonly [SinkFamily, string]>> = {
  unscoped_orm_access: ['orm_tenant_scope', 'tenancy-visibility'],
  secondary_fk_binding: ['orm_tenant_scope', 'tenancy-secondary-fk'],
  weak_or_missing_role_guard: ['role_guard_tier', 'intra-tenant-rbac'],
  unchecked_tenant_header: ['tenant_header', 'tenancy-canary'],
  outbound_ssrf_sink: ['outbound_ssrf', 'ssrf'],
  step_up_factor_omission: ['step_up_factor', 'protocol-state'],
  unverified_identity_merge: ['identity_merge', 'identity-binding'],
  missing_authentication: ['authentication', 'missing_authentication'],
  dynamic_sql_query: ['query_injection', 'sqli_boolean'],
  template_expression_eval: ['expression_eval', 'compute_expr'],
  ...hi.HIGH_IMPACT_KIND_META,
}
const OUTBOUND = new Set(
  'fetch axios axios.get axios.post axios.put axios.patch axios.request got got.get got.post'
    .split(' ')
    .concat(
      'http.request http.get https.request https.get ky ky.get undici.request request needle'.split(
        ' ',
      ),
    ),
)
// kovo-cap: render:per-hypothesis code slice (lines before / total lines / chars per line) and summary chars in the briefing
const RENDER = { before: 6, lines: 30, lineChars: 200, summaryChars: 240 } as const
const { norm, has, hostGuardIn, STEP_UP_CALL, isTenantHeader } = pf
const fnv = (s: string): string => {
  let h = 0x811c9dc5
  for (const ch of s) h = Math.imul(h ^ ch.charCodeAt(0), 0x01000193) >>> 0
  return h.toString(16).padStart(8, '0')
}

function headerFamily(e: Entry, g: cg.SinkCallGraph, extra: ReadonlySet<string>, emit: Emit): void {
  const sites = sitesOf(e, g)
  const membership = (names: ReadonlySet<string>): boolean =>
    sites.some(s => {
      const hit = s.c.arguments.some(a =>
        dao.identifiersIn(a.getText(s.sf)).some(id => names.has(id)),
      )
      const where = propOf(objArg(s.c), 'where', s.sf)
      // A second tenant-ownership key (canonical DAO stems) bound to a value NOT derived from the header.
      const ownerKey = (p: ts.ObjectLiteralElementLike): boolean => {
        const v = propOf(where, keyOf(p, s.sf), s.sf)
        const ids = v ? dao.identifiersIn(v.getText(s.sf)) : []
        return (
          Boolean(dao.tenantStemOf(keyOf(p, s.sf))) &&
          ids.length > 0 &&
          !ids.some(id => names.has(id))
        )
      }
      const userScoped = Boolean(
        where && ts.isObjectLiteralExpression(where) && where.properties.some(ownerKey),
      )
      return hit && (gateCall(s.c, s.op) !== undefined || userScoped)
    })
  for (const r of e.reached) {
    const sf = g.sourceFile(r.file)!
    const visit = (n: ts.Node): void => {
      ts.forEachChild(n, visit)
      if (!ts.isStringLiteralLike(n) || !isTenantHeader(n.text, extra)) return
      const owner = ts.findAncestor(
        n,
        x => ts.isCallExpression(x) || ts.isElementAccessExpression(x),
      )
      const reader =
        owner && (ts.isCallExpression(owner) || ts.isElementAccessExpression(owner))
          ? owner.expression
          : undefined
      if (!owner || !reader || !/header/i.test(reader.getText(sf))) return
      const decl = ts.findAncestor(owner, ts.isVariableDeclaration)
      const names = new Set(decl ? dao.identifiersIn(decl.name.getText(sf)) : [])
      const h = n.text.toLowerCase()
      const why = `${r.name} reads tenant-context header ${h} without a membership predicate`
      if (!membership(names)) emit('unchecked_tenant_header', r, lineOf(sf, n), [h], why)
    }
    if (r.node.body) visit(r.node.body)
  }
}

function ssrfFamily(e: Entry, g: cg.SinkCallGraph, emit: Emit): void {
  if (e.reached.some(r => hostGuardIn(r.node.getText(g.sourceFile(r.file)!)))) return
  for (const { r, sf, c, callee } of sitesOf(e, g)) {
    const a = c.arguments[0]
    if (!OUTBOUND.has(callee) || !a) continue
    // A constant origin prefix (`${BASE}/x/${id}`, 'https://h/' + id) pins the host: out of family.
    if (ts.isTemplateExpression(a) && a.head.text) continue
    if (ts.isBinaryExpression(a) && ts.isStringLiteralLike(a.left)) continue
    const bound = taintedNames(
      ts.isObjectLiteralExpression(a) ? (propOf(a, 'url', sf) ?? a) : a,
      r.tainted,
    )
    const why = `${callee} in ${r.name} fetches caller-supplied ${bound.join(', ')} without a host allowlist`
    if (bound.length) emit('outbound_ssrf_sink', r, lineOf(sf, c), bound, why)
  }
}

/** Single-word string literals (incl. array elements): role-literal candidates ranked ONLY by the canonical ladder. */
const roleLits = (ns: readonly ts.Node[]): cg.GuardEvidence[] =>
  ns
    .flatMap(n => (ts.isArrayLiteralExpression(n) ? [...n.elements] : [n]))
    .filter(ts.isStringLiteralLike)
    .filter(x => /^\w+$/.test(x.text))
    .map(x => ({ kind: 'role', token: x.text }))

/** Entry tier evidence (structural): IR guard chain (a route-level gate), guard-call shapes + their role literals, and
 * role literals compared / membership-tested in the handler and 1st hop. Second-factor callees reuse {@link STEP_UP_CALL}. */
function entryTier(
  e: Entry,
  g: cg.SinkCallGraph,
  chain: readonly string[] = e.rec.guardChain,
): cg.PrivilegeTier {
  const ev = cg.guardChainEvidence(chain)
  if (chain.some(n => has(norm(n), STEP_UP_CALL))) ev.push({ kind: 'step_up' })
  for (const s of sitesOf(e, g)) {
    if (s.r.depth > 1 || !gateCall(s.c, s.op)) continue
    if (has(norm(s.callee), STEP_UP_CALL)) ev.push({ kind: 'step_up' })
    ev.push(
      { kind: 'role', token: s.callee },
      ...roleLits(s.c.arguments),
      ...cg.lookupCallEvidence(s.c),
    )
  }
  // A first-hop callee that denies on its own (`const { user } = await getSession(c)` throwing / 401): structural only.
  if (sei.firstHopDenies(e.reached)) ev.push({ kind: 'identity_gate' })
  for (const r of e.reached.filter(x => x.depth <= 1)) {
    const visit = (n: ts.Node): void => {
      if (ts.isBinaryExpression(n) && EQ_OPS.has(n.operatorToken.kind))
        ev.push(...roleLits([n.left, n.right]))
      const recv = n.parent
      if (
        ts.isArrayLiteralExpression(n) &&
        ts.isPropertyAccessExpression(recv) &&
        ts.isCallExpression(recv.parent)
      )
        ev.push(...roleLits([n]))
      ts.forEachChild(n, visit)
    }
    if (r.node.body) visit(r.node.body)
  }
  return cg.privilegeTierOf(ev, ROLE_LADDER)
}

const MUTATING = (method: string): boolean =>
  !'GET HEAD OPTIONS QUERY SUBSCRIPTION'.split(' ').includes(method.toUpperCase())

/** Compile route-bound sink hypotheses from the unified route IR over one repo (bounded, total). */
const ACTION_MARK = '#action:'
export function compileSinkHypotheses(input: CompileSinkHypothesesInput): CompiledSinkReport {
  const index = sei.buildSinkEntryIndex(input)
  const routeIr = index.routeIr
  const g = cg.buildSinkCallGraph(input.repoDir, index.files)
  const extra = new Set((input.tenantHeaders ?? []).map(h => h.toLowerCase()))
  const actions = new Map<string, SinkServerActionBinding>()
  for (const a of input.runtimeServerActions ?? []) {
    for (const n of [a.exportName, a.actionName]) if (n) actions.set(n.toLowerCase(), a)
  }
  const out = new Map<string, CompiledSinkHypothesis>()
  const claim = hi.sinkSiteClaims() // a `high_impact` lead never repeats a `file:line` another hypothesis bound
  let unresolved = 0,
    nonHandler = 0
  let templateFiles: ReadonlyMap<string, string> = new Map()
  const mk =
    (
      entry: Pick<Entry, 'kind' | 'operationKey'> & {
        readonly rec: Pick<RouteGuardIRRecord, 'sourceFile' | 'line'>
      },
    ): Emit =>
    (kind, at, line, unbound, summary, extra) => {
      const key = `${kind}|${at.file}|${line}|${entry.rec.sourceFile}|${entry.rec.line}`
      if (out.has(key) || !claim(kind, at.file, line)) return
      const [family, suggestedOracle] = KIND_META[kind]
      const entrypoint = {
        entrypointFile: entry.rec.sourceFile,
        entrypointLine: entry.rec.line,
        entrypointKind: entry.kind,
      }
      const sink = {
        file: at.file,
        line,
        operationKey: entry.operationKey,
        hops: at.depth,
        unboundParams: [...new Set(unbound)],
      }
      out.set(key, {
        id: `sink_${fnv(key)}`,
        family,
        kind,
        ...sink,
        ...entrypoint,
        codeSlice: '', // allocated after every family emitted (rank-then-allocate)
        suggestedOracle,
        summary: summary.slice(0, RENDER.summaryChars),
        ...hi.tierOfKind(kind),
        ...extra,
      })
    }
  const entries: Entry[] = []
  // Python / Go route-table records bind to their handler bodies (one record per class-based-view verb).
  const records = routeIr.flatMap(r => er.expandPolyglotRecord(r, g.files))
  for (const rec of [...records, ...er.sdlRecords(input.sdlOperations ?? [], routeIr, g)]) {
    if (!g.files.has(rec.sourceFile)) {
      unresolved += cg.underRelRoots(rec.sourceFile, index.roots) ? 1 : 0
      continue
    }
    const poly = /\.(?:py|go|rb|java|kt|php|rs)$/.test(rec.sourceFile)
    const mark = rec.opKey.indexOf(ACTION_MARK)
    const actionName = mark >= 0 ? rec.opKey.slice(mark + ACTION_MARK.length) : undefined
    const bound = actionName ? actions.get(actionName.toLowerCase()) : undefined
    const page = bound ? `POST ${bound.pageRoute ?? bound.pagePath ?? rec.pathTemplate}` : ''
    const base = {
      rec,
      kind: poly ? ('polyglot_controller' as const) : rec.protocol,
      operationKey: bound ? `${page}#next-action:${bound.actionId.toLowerCase()}` : rec.opKey,
      mutation: MUTATING(rec.method),
      tier: 'public' as cg.PrivilegeTier,
    }
    if (poly) {
      const e: Entry = { ...base, name: rec.pathTemplate, inputKeys: [], reached: [] }
      if (!pf.polyglotEntry(rec, e.name, g.files, extra, mk(e))) unresolved += 1
      else {
        e.tier = entryTier(e, g) // route / mount / class guard chain only (no TS reach)
        entries.push(e)
        ps.polyglotScopeFamily(rec, e.name, g.files, mk(e))
        py.pythonHelperSsrf(rec, e.name, g.files, mk(e))
      }
      continue
    }
    const fn = sei.resolveEntryHandler(g, rec.sourceFile, rec.line)
    if (fn.kind !== 'handler') {
      if (fn.kind === 'non_handler') nonHandler += 1
      else unresolved += 1
      continue
    }
    const sf = g.sourceFile(fn.file)!
    const isDecl = (n: ts.Node): boolean =>
      ts.isVariableStatement(n) || ts.isPropertyAssignment(n) || ts.isExpressionStatement(n)
    const zod = callsIn(ts.findAncestor(fn.node, isDecl) ?? fn.node).find(
      c => /\.(?:object|strictObject|looseObject)$/.test(calleeOf(c, sf)) && objArg(c),
    )
    const schemaKeys = zod ? keysOf(objArg(zod)!, sf) : []
    const dtoKeys = g.inputDtoKeys(fn.file, fn.node)
    // Validator middleware schemas (`sValidator('form', Schema)`) bind the request body like an inline schema.
    const shape = rec.protocol === 'http' ? sei.extractRequestShapeHints(g, rec) : undefined
    const keys = [
      ...rec.paramSlots.map(p => p.name),
      ...schemaKeys,
      ...dtoKeys,
      ...(shape?.fields ?? []),
    ]
    const inputKeys = [...new Set(keys)]
    const name = actionName ?? fn.name
    const reached = g.reach(fn.file, fn.node, name)
    const e: Entry = { ...base, name, inputKeys, reached, ...(shape ? { shape } : {}) }
    e.tier = entryTier(e, g)
    entries.push(e)
    const emit = mk(e)
    az.ormFamily(e, g, emit)
    headerFamily(e, g, extra, emit)
    ssrfFamily(e, g, emit)
    az.stepUpFamily(e, g, emit)
    az.identityFamily(e, g, emit)
    hi.reachHighImpact(reached, g, emit)
  }
  // Ruby / Java / PHP / Rust tiers are not modeled from their guard chains yet (no evidence either way).
  az.roleTierFamily(
    entries.filter(e => e.kind !== 'polyglot_controller' || /\.(?:py|go)$/.test(e.rec.sourceFile)),
    g.files,
    mk,
  )
  authFamily(entries, g, (e, labels) => entryTier(e, g, labels), mk)
  const templates = compileTemplateSites(input)
  templateFiles = templates.files
  const templateDocs = new Set<string>()
  for (const t of templates.sites) {
    templateDocs.add(t.entrypointFile)
    const ref = {
      rec: { sourceFile: t.entrypointFile, line: t.entrypointLine },
      kind: 'template' as const,
      operationKey: t.operationKey,
    }
    const shape = t.requestShapeHint ? { requestShapeHint: t.requestShapeHint } : {}
    const extra = { ...shape, routeMatchTier: t.routeMatchTier }
    mk(ref)(t.kind, { file: t.file, depth: t.hops }, t.line, t.unbound, t.why, extra)
  }
  const headerClipped = new Set<string>()
  const sliceOf = (h: CompiledSinkHypothesis): string =>
    renderHypothesisCodeSlice(
      h,
      g.files.get(h.file) ?? templateFiles.get(h.file) ?? '',
      templateFiles.get(h.entrypointFile),
      RENDER,
      () => headerClipped.add(h.id),
    )
  const alloc = allocateCodeSlices([...out.values()], sliceOf, APP_KNOWLEDGE_BRIEFING_MAX_CHARS)
  const slicesDropped = alloc.slicesDropped
  // Dropped slices are already counted under `slicesDropped`; count header clips on kept slices only.
  const sliceHeadersTruncated = [...headerClipped].filter(id => alloc.slices.has(id)).length
  const order = (a: CompiledSinkHypothesis, b: CompiledSinkHypothesis): number =>
    a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || (a.kind < b.kind ? -1 : 1)
  const hypotheses = [...out.values()]
    .map(h => ({ ...h, codeSlice: alloc.slices.get(h.id) ?? '' }))
    .sort(order)
  const byKind: Partial<Record<SinkHypothesisKind, number>> = {}
  for (const h of hypotheses) byKind[h.kind] = (byKind[h.kind] ?? 0) + 1
  const reachFanoutTruncated = g.fanoutTruncatedEntries()
  const goHelperHopTruncated = goHelperHopTruncatedEntries(g.files)
  const routed = templates.sites.filter(t => isLiveBoundOperation(t.operationKey)).length
  const truncated =
    index.truncated ||
    templates.truncated ||
    templates.oversizeSkipped > 0 ||
    slicesDropped > 0 ||
    reachFanoutTruncated > 0 ||
    goHelperHopTruncated > 0 ||
    sliceHeadersTruncated > 0
  return {
    hypotheses,
    entrypoints: entries.length,
    templateEntrypoints: templateDocs.size,
    unresolvedEntrypoints: unresolved,
    nonHandlerRecords: nonHandler,
    byKind,
    truncated,
    walkTruncated: index.truncated,
    templateWalkTruncated: templates.walkTruncated,
    templateBindTruncated: templates.bindTruncated,
    oversizeSkipped: templates.oversizeSkipped,
    templateSitesRouted: routed,
    templateSitesUnrouted: templates.sites.length - routed,
    slicesDropped,
    reachFanoutTruncated,
    goHelperHopTruncated,
    sliceHeadersTruncated,
    guardLabelClips: guardLabelClipCount(),
  }
}
