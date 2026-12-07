/**
 * v10 Polyglot Data-Access Obligation Graph.
 *
 * A language-neutral defensive-QA pass over the WHOLE repo root (monorepo packages included) that turns ORM / data-access
 * code into typed, unsatisfied verification obligations the white-box auditor must trace before it may finalize:
 *
 *   1. `unscoped_entity_lookup`            PK read / update / delete on a tenant-scoped model with no tenant predicate in
 *                                          the query filter (and no post-fetch tenant comparison in the enclosing symbol);
 *   2. `unverified_secondary_fk_binding`   a write binds a caller-supplied secondary tenant-owned FK (`environmentId`,
 *                                          `segmentId`, `projectId`, ...) without first loading that object under the
 *                                          caller's tenant;
 *   3. `permissive_schema_mass_assignment` loose / unstripped request validation (or the raw request body) flows into an
 *                                          ORM write.
 *
 * Each language plugs in through one {@link OrmObligationAdapter} (`inferSchemaTenantKeys` -> `collectObligations`);
 * the composition root (`whitebox-pipeline.ts`) owns the adapter list. A generalized ORM query-scoping sibling diff
 * (`diffOrmQueryScoping`) upgrades / adds `unscoped_entity_lookup` obligations where sibling sites on the same model are
 * tenant-scoped. Bounded by `resolveDataAccessObligationScanBudgets` (truncation is reported, never silent); counts-only
 * telemetry; never reads secret files; no network; no code execution.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { resolveDataAccessObligationScanBudgets, type DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { maskDeadCodeLines } from './guard-body-liveness.ts'
import ts from 'typescript'
import { unwrapHandler } from './sink-callgraph-binder.ts'

/** One ORM data-access site (input to the query-scoping sibling diff, `engine/sibling-guard-diff.ts#diffOrmQueryScoping`). */
export interface OrmAccessSite {
  readonly model: string; readonly file: string; readonly line: number; readonly enclosingSymbol: string
  readonly op: 'read' | 'write' | 'delete'; readonly language: string
  /** Tenant / owner stems (`organization`, `team`, `workspace`, ...) present in the site's query filter. */
  readonly tenantPredicates: readonly string[]
}

/** A site with no tenant predicate whose sibling sites on the same model mostly scope by a tenant / owner key. */
export interface OrmScopingFinding {
  readonly model: string; readonly file: string; readonly line: number; readonly enclosingSymbol: string; readonly op: OrmAccessSite['op']; readonly language: string
  /** Tenant stems the scoped sibling sites constrain on that this site omits (most common first). */
  readonly missingPredicates: readonly string[]
  readonly cohort: { readonly withScope: number; readonly total: number }
  readonly siblingExamples: ReadonlyArray<{ readonly file: string; readonly line: number; readonly tenantPredicates: readonly string[] }>
}
export type ObligationLanguage = 'typescript' | 'python' | 'ruby' | 'go' | 'java' | 'php'
export type DataAccessObligationKind = 'unscoped_entity_lookup' | 'unverified_secondary_fk_binding' | 'permissive_schema_mass_assignment'
export type ObligationSeverity = 'high' | 'medium' | 'low'

export interface DataAccessObligation {
  readonly id: string; readonly language: ObligationLanguage; readonly kind: DataAccessObligationKind
  readonly model: string; readonly file: string; readonly line: number; readonly enclosingSymbol: string
  /** Tenant / owner predicates the access should (but does not) constrain on, e.g. `organizationId`. */
  readonly missingPredicates: readonly string[]
  /** Caller-bindable secondary tenant-owned FK fields involved in the write (secondary-FK / mass-assignment kinds). */
  readonly secondaryFkFields: readonly string[]
  readonly severityHint: ObligationSeverity
  readonly summary: string
  /** Set when the ORM query-scoping sibling diff corroborated the obligation. */
  readonly siblingEvidence?: { readonly withScope: number; readonly total: number; readonly examples: readonly string[] }
}

/** One schema model with its tenant / owner keys and FK fields (normalized stems, see {@link tenantStemOf}). */
export interface TenantModelInfo {
  readonly model: string; readonly language: ObligationLanguage; readonly file: string; readonly line: number
  readonly tenantKeys: readonly string[]; readonly fkFields: readonly string[]
}

export interface SchemaTenantKeys {
  /** Lower-cased model / table name (and simple plural / snake variants) -> model info. */
  readonly models: ReadonlyMap<string, TenantModelInfo>
  /** Tenant stems seen anywhere in the schema (`organization`, `team`, ...). */
  readonly tenantStems: ReadonlySet<string>
}

export interface RepoSourceFile { readonly rel: string; readonly ext: string; readonly text: string }
export interface RepoSourceIndex {
  readonly files: readonly RepoSourceFile[]; readonly truncated: boolean; readonly bytesRead: number
  /** Files skipped for exceeding `maxFileBytes` (never read; structured truncation telemetry). */
  readonly oversizeSkipped?: number
}

export interface AdapterObligationResult { readonly obligations: readonly DataAccessObligation[]; readonly sites: readonly OrmAccessSite[] }

/** Language-neutral ORM adapter: schema tenant-key inference, then obligation + access-site collection. */
export interface OrmObligationAdapter {
  readonly id: string
  readonly language: ObligationLanguage
  inferSchemaTenantKeys(repoRoot: string, index: RepoSourceIndex): readonly TenantModelInfo[]
  collectObligations(repoRoot: string, tenantKeys: SchemaTenantKeys, index: RepoSourceIndex, budgets: DataAccessObligationScanBudgets): AdapterObligationResult
}

export type LogicalRouterKind = 'trpc' | 'graphql' | 'server_action' | 'django' | 'rails' | 'spring'
export interface LogicalRouterMarker { readonly kind: LogicalRouterKind; readonly file: string; readonly line: number }
export interface GraphqlSdlOperation { readonly type: 'Query' | 'Mutation' | 'Subscription'; readonly field: string; readonly file: string; readonly line: number }

export interface DataAccessObligationReport {
  readonly obligations: readonly DataAccessObligation[]
  readonly tenantModels: number; readonly accessSites: number; readonly siblingScopingAnomalies: number
  readonly byKind: Readonly<Partial<Record<DataAccessObligationKind, number>>>
  readonly byLanguage: Readonly<Partial<Record<ObligationLanguage, number>>>
  readonly routerMarkers: readonly LogicalRouterMarker[]
  readonly sdlOperations: readonly GraphqlSdlOperation[]
  readonly filesScanned: number; readonly bytesRead: number
  /** Walk ceiling or the obligation cap was hit (structured truncation telemetry). */
  readonly truncated: boolean; readonly obligationsDropped: number
  /** Adapter faults (adapter id + short reason); a failing adapter never hides the others' obligations. */
  readonly adapterErrors: readonly string[]
  readonly elapsedMs: number
}

// ---- tenant vocabulary ----------------------------------------------------------------------------------------

/** Tenant / owner stems (normalized: lower-case, no `_`, no trailing `id`). */
export const TENANT_STEMS: ReadonlySet<string> = new Set([
  'organization', 'organisation', 'org', 'team', 'workspace', 'environment', 'tenant', 'account', 'user', 'owner', 'project', 'company',
  'customer', 'member', 'membership', 'creator', 'author',
])
/** Secondary tenant-owned objects whose FK a caller must not be able to bind across tenants. */
export const SECONDARY_FK_STEMS: ReadonlySet<string> = new Set([
  'environment', 'segment', 'survey', 'project', 'team', 'workspace', 'account', 'organization', 'org', 'folder', 'board', 'channel',
  'document', 'integration', 'webhook', 'apikey', 'contact', 'form', 'dataset', 'collection', 'space',
])
const RAW_BODY_MARKERS: readonly string[] = [
  'req.body', 'request.body', 'ctx.request.body', 'await req.json()', 'await request.json()', 'request.data', 'request.POST', 'request.json',
  'params.permit!', 'c.Bind(', 'ShouldBind', 'Decode(&', '@RequestBody',
]
const AUTH_CHECK_TOKENS: readonly string[] = ['access', 'permission', 'authoriz', 'assertowner', 'ismember', 'canaccess', 'checkowner', 'ensureowner', 'verifyowner', 'policy', 'ability', 'authorize']

/** `organization_id` / `organizationId` / `OrganizationID` / `organization` -> `organization`; undefined when not a tenant key. */
export function tenantStemOf(name: string): string | undefined {
  const stem = fieldStem(name)
  return TENANT_STEMS.has(stem) ? stem : undefined
}

/** Normalized field stem: lower-case, `_`/`-` removed, one trailing `id` / `ids` / `pk` stripped (`team_id` -> `team`). */
export function fieldStem(name: string): string {
  let n = name.toLowerCase().split('_').join('').split('-').join('')
  for (const suf of ['ids', 'id', 'pk']) if (n.length > suf.length + 1 && n.endsWith(suf)) { n = n.slice(0, -suf.length); break }
  return n
}

export const isFkLikeField = (name: string): boolean => {
  const n = name.toLowerCase()
  return (n.endsWith('id') || n.endsWith('_id') || n.endsWith('ids')) && n !== 'id' && n !== 'uuid' && n !== 'guid'
}
/** Trailing name tokens that make a predicate key a row identifier (`universalIdentifier`, `public_uuid`, `pageSlug`). */
const ROW_IDENTIFIER_TOKENS: ReadonlySet<string> = new Set(['id', 'ids', 'uuid', 'guid', 'slug', 'identifier'])
/** Row-identifier predicate key: an FK-like `*Id`, or any key whose last camelCase / snake_case token names an identifier. */
export function isRowIdentifierKey(name: string): boolean {
  return isFkLikeField(name) || ROW_IDENTIFIER_TOKENS.has(walkTokensOf(name).at(-1) ?? '')
}
/** Schema-declared unique natural key ({@link schemaUniqueFields}): a mutating lookup by one needs a tenant predicate. */
export const isSchemaUniqueKey = (name: string, uniques: ReadonlySet<string>): boolean => uniques.has(name.toLowerCase())
const UNIQUE_FIELD_RES: readonly RegExp[] = [/^[ \t]*(\w+)[ \t]+\w+[?[\]]*[ \t][^\n]*@unique\b/gm,
  /@@unique\(\s*(?:fields:\s*)?\[\s*(\w+)\s*\]/g, /^[ \t]*(\w+)[ \t]*=[^\n]*\bunique[ \t]*=[ \t]*True\b/gm,
  /^[ \t]*(\w+)\s*:\s*\w+\([^)\n]*\)(?:\.\w+\([^)\n]*\))*\.unique\(\)/gm,
  /@(?:Column|Index)\(\s*\{[^}]*\bunique\s*:\s*true[^}]*\}\s*\)\s*(?:@\w+\([^)]*\)\s*)*(?:readonly\s+)?(\w+)/g]
const SQL_UNIQUE_RES: readonly RegExp[] = [/^[ \t]*"?(\w+)"?[ \t]+\w+(?:\([^)\n]*\))?[^,\n(]*\bUNIQUE\b(?![ \t]*\()/gim,
  /\bUNIQUE\s*(?:INDEX\s+\S+\s+ON\s+\S+\s*)?\(\s*"?(\w+)"?\s*\)/gi]
/** Fields a schema declares unique: Prisma `@unique` / single-field `@@unique`, SQLAlchemy / Django `unique=True`, TypeORM
 * `@Column` / `@Index({ unique: true })`, Drizzle `.unique()`, SQL `UNIQUE` columns / single-column constraints. */
export function schemaUniqueFields(files: Iterable<readonly [string, string]>): ReadonlySet<string> {
  const out = new Set<string>()
  for (const [rel, text] of files) {
    const res = !/unique/i.test(text) ? [] : rel.endsWith('.sql') ? SQL_UNIQUE_RES : UNIQUE_FIELD_RES
    for (const re of res) for (const m of text.matchAll(re)) out.add(m[1]!.toLowerCase())
  }
  return out
}
/** Strict tenant stems over predicate NAMES (keys / kwargs / columns), splitting `__` lookups and compound `_` keys. */
export function tenantStemsOfNames(names: readonly string[]): string[] {
  const out = new Set<string>()
  for (const n of names) for (const cand of new Set([n, ...n.split('__'), ...n.split('_')])) {
    const s = tenantStemOf(cand)
    if (s && (isFkLikeField(cand) || fieldStem(cand) === cand.toLowerCase())) out.add(s)
  }
  return [...out]
}
/** A filter that pins one row: `id` / `pk` / `uuid` / `slug` or a non-tenant FK-like key. */
export const hasIdPredicate = (names: readonly string[]): boolean =>
  names.some(n => { const l = n.toLowerCase(); return l === 'id' || l === 'uuid' || l === 'slug' || l === 'pk' || (isFkLikeField(n) && !tenantStemOf(n)) })
/** Concrete tenant field names of a model (`environmentId`, `organization_id`), falling back to bare stems. */
export function tenantFieldNames(info: TenantModelInfo): string[] {
  const named = info.fkFields.filter(f => tenantStemOf(f) !== undefined)
  return (named.length > 0 ? named : [...info.tenantKeys]).slice(0, 4)
}

/** True when `stem` names a secondary tenant-owned object (known stem or a tenant-scoped schema model). */
export function isSecondaryFkStem(stem: string, keys: SchemaTenantKeys): boolean {
  if (TENANT_STEMS.has(stem) && !SECONDARY_FK_STEMS.has(stem)) return false
  return SECONDARY_FK_STEMS.has(stem) || (keys.models.get(stem)?.tenantKeys.length ?? 0) > 0
}

/** Register a model under its lower-case name plus naive plural / snake variants (`Survey` -> `survey`, `surveys`). */
export function modelKeysOf(name: string): string[] {
  const lower = name.toLowerCase(), snake = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase(), out = new Set([lower, snake])
  for (const b of [lower, snake]) { out.add(b.endsWith('y') ? `${b.slice(0, -1)}ies` : `${b}s`); if (b.endsWith('ies')) out.add(`${b.slice(0, -3)}y`); else if (b.endsWith('s')) out.add(b.slice(0, -1)) }
  return [...out]
}

export function mergeTenantModels(models: readonly TenantModelInfo[]): SchemaTenantKeys {
  const map = new Map<string, TenantModelInfo>(), stems = new Set<string>()
  for (const m of models) {
    for (const k of m.tenantKeys) stems.add(k)
    for (const key of modelKeysOf(m.model)) {
      const prev = map.get(key)
      map.set(key, prev ? { ...prev, tenantKeys: [...new Set([...prev.tenantKeys, ...m.tenantKeys])], fkFields: [...new Set([...prev.fkFields, ...m.fkFields])] } : m)
    }
  }
  return { models: map, tenantStems: stems }
}

// ---- shared lexical helpers (adapters) ---------------------------------------------------------------------------
/** 1-based line number of `index` in `text`. */
export function lineAt(text: string, index: number): number {
  let line = 1
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) line += 1
  return line
}
/** Precomputed line starts for fast repeated `index -> line` lookups on one file. */
export function lineIndexer(text: string): (index: number) => number {
  const starts = [0]
  for (let i = 0; i < text.length; i += 1) if (text.charCodeAt(i) === 10) starts.push(i + 1)
  return (index: number): number => {
    let lo = 0, hi = starts.length - 1
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid]! <= index) lo = mid; else hi = mid - 1 }
    return lo + 1
  }
}
const CLOSERS: Readonly<Record<string, string>> = { '(': ')', '{': '}', '[': ']' }
/** Balanced bracket slice starting at the opener at `open` (string-literal aware, bounded); `''` when unbalanced. */
export function balancedSlice(text: string, open: number, maxChars = 6_000): string {
  const opener = text[open], closer = opener ? CLOSERS[opener] : undefined
  if (!opener || !closer) return ''
  let depth = 0, quote: string | undefined
  for (let i = open; i < text.length && i - open <= maxChars; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue }
    if (ch === '(' || ch === '{' || ch === '[') depth += 1
    else if (ch === ')' || ch === '}' || ch === ']') { depth -= 1; if (depth === 0) return text.slice(open + 1, i) }
  }
  return ''
}

/** Identifier tokens (`[A-Za-z_$][\w$]*`) in `text`, in order. */
const isIdentStart = (ch: string | undefined): boolean => !!ch && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$')
const isIdentChar = (ch: string | undefined): boolean => isIdentStart(ch) || (!!ch && ch >= '0' && ch <= '9')

/** Identifier starting at `i` (empty when `text[i]` cannot start one). */
export function identifierAt(text: string, i: number): string {
  if (!isIdentStart(text[i])) return ''
  let j = i + 1
  while (j < text.length && isIdentChar(text[j])) j += 1
  return text.slice(i, j)
}

/** Start offsets of whole-word occurrences of `word` (no identifier char / `.` immediately before, no identifier char after). */
export function wordOccurrences(text: string, word: string, opts: { readonly allowDotBefore?: boolean } = {}): number[] {
  const out: number[] = []
  if (!word) return out
  for (let i = text.indexOf(word); i >= 0; i = text.indexOf(word, i + word.length)) {
    const before = text[i - 1]
    if (isIdentChar(before) || (!opts.allowDotBefore && before === '.') || isIdentChar(text[i + word.length])) continue
    out.push(i)
  }
  return out
}

/** Member names accessed on `receiver` (`receiver.member`), whole-word receiver only (literal string scan, no dynamic RegExp). */
export function memberNamesOf(text: string, receiver: string): string[] {
  const out: string[] = []
  for (const i of wordOccurrences(text, receiver)) if (text[i + receiver.length] === '.') { const id = identifierAt(text, i + receiver.length + 1); if (id) out.push(id) }
  return out
}

export function identifiersIn(text: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of text) {
    const word = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$' || (cur.length > 0 && ch >= '0' && ch <= '9')
    if (word) cur += ch
    else { if (cur) out.push(cur); cur = '' }
  }
  if (cur) out.push(cur)
  return out
}

/** Tenant stems referenced by any identifier (or quoted column name) in a query filter / call text. */
export function tenantStemsIn(text: string): string[] {
  const out = new Set<string>()
  for (const id of identifiersIn(text)) {
    for (const part of id.split('__')) { const s = tenantStemOf(part); if (s && (isFkLikeField(part) || s === part.toLowerCase())) out.add(s) }
  }
  return [...out]
}

export type SymbolStyle = 'js' | 'py' | 'rb' | 'go' | 'java' | 'php'
const JS_DECL_PREFIXES = ['function ', 'async function ', 'export function ', 'export async function ', 'export default async function ', 'export default function ']

/** One JS/TS declaration whose value is (or builds) a function: true exported symbol, full body span, Zod input keys. */
export interface JsDeclaration {
  readonly name: string; readonly line: number; readonly endLine: number; readonly inputKeys: readonly string[]
  /** Line of the declared name: below `line` for a decorated method (`line` starts at its first decorator). */
  readonly nameLine?: number
}
const jsDeclCache = new WeakMap<readonly string[], readonly JsDeclaration[]>()

/**
 * AST declaration index of one JS/TS file (memoized per `lines` array): function / method declarations plus
 * `const x = <fn>` / `key: <fn>` whose initializer is a function or a builder chain ending in one, so a multiline
 * `export const x = client\n  .schema(z.object({...}))\n  .action(async () => ...)` resolves to `x` with its schema keys.
 */
export function jsDeclarations(lines: readonly string[]): readonly JsDeclaration[] {
  const hit = jsDeclCache.get(lines)
  if (hit) return hit
  const out: JsDeclaration[] = []
  const sf = ts.createSourceFile('decl.tsx', lines.join('\n'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const lineOf = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1
  const schemaKeys = (init: ts.Node): string[] => {
    const keys: string[] = []
    const visit = (n: ts.Node): void => {
      const callee = ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) ? n.expression.name.text : ''
      if (keys.length === 0 && ts.isCallExpression(n) && callee.endsWith('bject')) {
        const arg = n.arguments[0]
        const props = arg && ts.isObjectLiteralExpression(arg) ? arg.properties : []
        for (const p of props) if (p.name) keys.push(p.name.getText(sf).replace(/['"]/g, ''))
      }
      if (!ts.isArrowFunction(n) && !ts.isFunctionExpression(n)) ts.forEachChild(n, visit)
    }
    visit(init)
    return keys
  }
  const visit = (n: ts.Node): void => {
    let name: string | undefined, init: ts.Node | undefined
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && n.body) name = n.name.getText(sf)
    else if ((ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)) && n.initializer && unwrapHandler(n.initializer)) {
      name = n.name.getText(sf); init = n.initializer
    }
    if (name) {
      const nameNode = (n as ts.NamedDeclaration).name, nameLine = nameNode ? lineOf(nameNode.getStart(sf)) : undefined
      out.push({ name, line: lineOf(n.getStart(sf)), endLine: lineOf(n.getEnd()), inputKeys: init ? schemaKeys(init) : [],
        ...(nameLine !== undefined ? { nameLine } : {}) })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  jsDeclCache.set(lines, out)
  return out
}

/** Innermost JS/TS declaration whose span contains `line` (AST), or undefined (module-level code). */
export function enclosingJsDeclaration(lines: readonly string[], line: number): JsDeclaration | undefined {
  let best: JsDeclaration | undefined
  for (const d of jsDeclarations(lines)) {
    if (d.line <= line && line <= d.endLine && (!best || d.endLine - d.line < best.endLine - best.line)) best = d
  }
  return best
}

/** Nearest enclosing function / method / procedure symbol at or above `line` (1-based); `'(module)'` when none. */
export function enclosingSymbolAt(lines: readonly string[], line: number, style: SymbolStyle): { name: string; line: number } {
  if (style === 'js') { const d = enclosingJsDeclaration(lines, line); if (d) return { name: d.name, line: d.line } }
  for (let i = Math.min(lines.length, line) - 1; i >= 0 && line - i <= 400; i -= 1) {
    const raw = lines[i] ?? '', t = raw.trim()
    const name = symbolNameOf(t, style)
    if (name) return { name, line: i + 1 }
  }
  return { name: '(module)', line: 1 }
}

function symbolNameOf(t: string, style: SymbolStyle): string | undefined {
  const firstIdent = (s: string): string | undefined => identifiersIn(s)[0]
  if (style === 'php') {
    // `public function show(Request $request)` / `function &ref()`; closures (`function (Blueprint $t)`) are not symbols.
    const at = t.startsWith('function ') ? 0 : t.indexOf(' function ') + 1
    if (at < 0 || (at === 0 && !t.startsWith('function '))) return undefined
    let j = at + 9
    while (t[j] === ' ' || t[j] === '&') j += 1
    return identifierAt(t, j) || undefined
  }
  if (style === 'py') return t.startsWith('def ') || t.startsWith('async def ') ? firstIdent(t.slice(t.indexOf('def ') + 4)) : undefined
  if (style === 'rb') return t.startsWith('def ') ? identifiersIn(t.slice(4)).filter(x => x !== 'self')[0] : undefined
  if (style === 'go') {
    if (!t.startsWith('func ')) return undefined
    const rest = t.slice(5)
    return rest.startsWith('(') ? firstIdent(rest.slice(rest.indexOf(')') + 1)) : firstIdent(rest)
  }
  if (style === 'java') {
    if (!t.endsWith('{') || !t.includes('(') || t.startsWith('if') || t.startsWith('for') || t.startsWith('while') || t.startsWith('switch') || t.startsWith('catch') || t.includes(' new ') || t.includes('=')) return undefined
    const ids = identifiersIn(t.slice(0, t.indexOf('(')))
    return ids.length >= 2 ? ids[ids.length - 1] : undefined
  }
  for (const p of JS_DECL_PREFIXES) if (t.startsWith(p)) return firstIdent(t.slice(p.length))
  const head = t.startsWith('export ') ? t.slice(7) : t
  if ((head.startsWith('const ') || head.startsWith('let ')) && (head.includes('=>') || head.includes('function') || head.includes('Procedure') || head.includes('procedure'))) return firstIdent(head.slice(head.indexOf(' ') + 1))
  const colon = t.indexOf(':'), ids = identifiersIn(t)
  if (colon > 0 && ids.length > 0 && t.slice(0, colon).trim() === ids[0] && (t.includes('Procedure') || t.includes('procedure') || t.includes('=>'))) return ids[0]
  const paren = t.indexOf('(')
  if (paren > 0 && t.endsWith('{') && !t.startsWith('if') && !t.startsWith('for') && !t.startsWith('while') && !t.startsWith('switch') && !t.startsWith('catch') && !t.startsWith('}')) {
    const before = identifiersIn(t.slice(0, paren)).filter(x => x !== 'async' && x !== 'public' && x !== 'private' && x !== 'protected' && x !== 'static')
    if (before.length === 1) return before[0]
  }
  return undefined
}

const TRIVIAL_COMPARISON_LITERALS: ReadonlySet<string> = new Set(['null', 'undefined', 'none', 'nil', 'true', 'false', 'void 0', '[]', '{}'])
const COMPARISON_OP_RE = /===|!==|==|!=/g
const LEADING_CONTROL_KW_RE = /^(?:(?:else|if|elif|elsif|unless|while|return|throw|raise|assert|and|or)\b\s*)+/
const TRAILING_CONTROL_KW_RE = /\b(?:and|or|then|return|throw|raise)\b/

function stripOuterParens(raw: string): string {
  let s = raw.trim()
  while (s.startsWith('(') && s.endsWith(')') && balancedSlice(s, 0).length === s.length - 2) s = s.slice(1, -1).trim()
  return s
}

function isTrivialComparisonOperand(raw: string): boolean {
  const s = stripOuterParens(raw).replace(/^(?:!+\s*|not\s+)/i, '').trim()
  if (!s) return true
  const lower = s.toLowerCase().replace(/\s+/g, ' ')
  if (TRIVIAL_COMPARISON_LITERALS.has(lower)) return true
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return true
  const q = s[0]
  if ((q === '"' || q === "'" || q === '`') && s.length >= 2 && s[s.length - 1] === q) {
    let escaped = false
    for (let k = 1; k < s.length - 1; k += 1) {
      if (escaped) { escaped = false; continue }
      if (s[k] === '\\') { escaped = true; continue }
      if (s[k] === q) return false
    }
    return true
  }
  return false
}

function extractComparisonLeft(line: string, opIdx: number): string {
  let depth = 0, start = 0
  for (let k = opIdx - 1; k >= 0; k -= 1) {
    const ch = line[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      k -= 1
      while (k >= 0 && (line[k] !== ch || line[k - 1] === '\\')) k -= 1
      continue
    }
    if (ch === ')' || ch === ']') { depth += 1; continue }
    if (ch === '(' || ch === '[') { if (depth === 0) { start = k + 1; break }; depth -= 1; continue }
    if (depth === 0) {
      if (ch === ';' || ch === '{' || ch === '}' || ch === '?' || ch === ',') { start = k + 1; break }
      if (ch === ':' && line[k - 1] !== ':' && line[k + 1] !== ':') { start = k + 1; break }
      if ((ch === '&' && line[k - 1] === '&') || (ch === '|' && line[k - 1] === '|')) { start = k + 1; break }
    }
  }
  return line.slice(start, opIdx).trim().replace(LEADING_CONTROL_KW_RE, '').trim()
}

function extractComparisonRight(line: string, opEnd: number): string {
  let depth = 0, end = line.length
  for (let k = opEnd; k < line.length; k += 1) {
    const ch = line[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      k += 1
      while (k < line.length) {
        if (line[k] === '\\') { k += 2; continue }
        if (line[k] === ch) break
        k += 1
      }
      continue
    }
    if (ch === '(' || ch === '[') { depth += 1; continue }
    if (ch === ')' || ch === ']') { if (depth === 0) { end = k; break }; depth -= 1; continue }
    if (depth === 0) {
      if (ch === ';' || ch === '{' || ch === '}' || ch === '?' || ch === ',') { end = k; break }
      if (ch === ':' && line[k - 1] !== ':' && line[k + 1] !== ':') { end = k; break }
      if ((ch === '&' && line[k + 1] === '&') || (ch === '|' && line[k + 1] === '|')) { end = k; break }
    }
  }
  let rhs = line.slice(opEnd, end).trim()
  const kw = TRAILING_CONTROL_KW_RE.exec(rhs)
  if (kw) rhs = rhs.slice(0, kw.index).trim()
  return rhs
}

function splitTopLevelComma(text: string): [string, string] | null {
  let depth = 0, quote: string | undefined
  for (let k = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (quote) { if (ch === '\\') k += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if (depth === 0 && ch === ',') return [text.slice(0, k).trim(), text.slice(k + 1).trim()]
  }
  return null
}

function hasLiveTenantComparison(l: string): boolean {
  COMPARISON_OP_RE.lastIndex = 0
  for (let m = COMPARISON_OP_RE.exec(l); m !== null; m = COMPARISON_OP_RE.exec(l)) {
    const lhs = extractComparisonLeft(l, m.index), rhs = extractComparisonRight(l, m.index + m[0].length)
    if (!isTrivialComparisonOperand(lhs) && !isTrivialComparisonOperand(rhs) && (tenantStemsIn(lhs).length > 0 || tenantStemsIn(rhs).length > 0)) return true
  }
  for (let idx = l.indexOf('.equals('); idx >= 0; idx = l.indexOf('.equals(', idx + 8)) {
    const args = balancedSlice(l, idx + 7)
    if (!args) continue
    const pair = splitTopLevelComma(args)
    const [lhs, rhs] = pair ?? [extractComparisonLeft(l, idx), args.trim()]
    if (!isTrivialComparisonOperand(lhs) && !isTrivialComparisonOperand(rhs) && (tenantStemsIn(lhs).length > 0 || tenantStemsIn(rhs).length > 0)) return true
  }
  return false
}

// kovo-cap: physical:POST_FETCH_LEXICAL_WINDOW (lines scanned after the call when no AST / next-symbol bound exists)
const POST_FETCH_LEXICAL_WINDOW_LINES = 25

/**
 * True when the enclosing symbol (strictly AFTER `callLine` up to `nextSymbolLine` or the JS/TS AST handler end, else
 * `callLine + POST_FETCH_LEXICAL_WINDOW_LINES`) compares a
 * tenant key against a non-literal expression or calls an access / permission check after the fetch (a post-fetch
 * authorization satisfies the obligation). Only LIVE code counts: checks inside constant-false branches or after an
 * unconditional `return` / `throw` are dead (`maskDeadCode`).
 */
export function hasPostFetchTenantCheck(
  lines: readonly string[], symbolLine: number, callLine: number, nextSymbolLine?: number, boundNames?: readonly string[],
): boolean {
  // JS/TS: the AST handler span bounds the window (no fixed 25-line guess); other styles keep the lexical window.
  const declEnd = nextSymbolLine === undefined ? jsDeclCache.get(lines)?.find(d => d.line === symbolLine)?.endLine : undefined
  const lexicalEnd = declEnd ?? callLine + POST_FETCH_LEXICAL_WINDOW_LINES
  const end = Math.min(lines.length, nextSymbolLine !== undefined ? nextSymbolLine - 1 : lexicalEnd)
  const start = Math.max(0, symbolLine - 1), live = maskDeadCodeLines(lines.slice(start, end))
  // Parameter-bound dominance: with `boundNames`, a check only counts when it consumes the looked-up id or the fetched row.
  const bound = boundNames && boundNames.length > 0 ? new Set(boundNames) : undefined
  for (let i = start; i < end; i += 1) {
    if (i + 1 <= callLine) continue
    const l = live[i - start] ?? '', lower = l.toLowerCase().split('_').join('')
    if (bound && !identifiersIn(l).some(id => bound.has(id))) continue
    if (hasLiveTenantComparison(l)) return true
    if (AUTH_CHECK_TOKENS.some(tok => lower.includes(tok)) && l.includes('(')) return true
  }
  return false
}

/** True when an expression text names a raw / caller-controlled request payload. */
export const isRawRequestPayload = (expr: string): boolean => RAW_BODY_MARKERS.some(m => expr.includes(m))

/** Did the enclosing symbol load / verify the referenced secondary object before binding it? */
export function verifiedSecondaryReference(windowText: string, stem: string, fkName: string): boolean {
  const lower = windowText.toLowerCase().split('_').join('')
  const fkLower = fkName.toLowerCase().split('_').join('')
  // Parameter-bound: a lookup only verifies when it consumes the FK AND is tenant-scoped (or its row flows into a check).
  for (const probe of [`.${stem}.find`, `.${stem}s.find`, `${stem}.objects.get`, `${stem}.objects.filter`, `${stem}.find(`, `${stem}.findby`, `${stem}repository.findby`, `get${stem}`, `load${stem}`]) {
    for (let at = lower.indexOf(probe); at >= 0; at = lower.indexOf(probe, at + probe.length)) {
      // The call's `(` must directly follow the probed identifier (`.user.findFirst(`), never a later unrelated call.
      let open = at + probe.length - (probe.endsWith('(') ? 1 : 0)
      while (isIdentChar(lower[open])) open += 1
      const args = lower[open] === '(' ? balancedSlice(lower, open) : ''
      if (!args.includes(fkLower) && !identifiersIn(args).some(id => fieldStem(id) === stem)) continue
      if (tenantStemsIn(args).some(s => s !== stem)) return true
      const row = /(?:const|let|var)\s+([a-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]*$/.exec(lower.slice(Math.max(0, lower.lastIndexOf('\n', at)), at))?.[1]
      const rowChecked = (l: string): boolean =>
        identifiersIn(l).includes(row ?? '') && (AUTH_CHECK_TOKENS.some(t => l.includes(t)) || hasLiveTenantComparison(l))
      if (row && lower.slice(at).split('\n').slice(1).some(rowChecked)) return true
    }
  }
  for (const line of lower.split('\n')) if (line.includes(fkLower) && AUTH_CHECK_TOKENS.some(t => line.includes(t))) return true
  return false
}

/** Stable FNV-1a obligation id over `kind|file|line|model`. */
export function obligationId(kind: DataAccessObligationKind, file: string, line: number, model: string): string {
  let h = 0x811c9dc5
  for (const ch of `${kind}|${file}|${line}|${model}`) { h ^= ch.charCodeAt(0); h = Math.imul(h, 0x01000193) >>> 0 }
  return `dao_${h.toString(16).padStart(8, '0')}`
}

// ---- bounded repo-root walk ----------------------------------------------------------------------------------

const SOURCE_EXTS: ReadonlySet<string> = new Set([
  '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.py', '.rb', '.go', '.java', '.kt', '.php', '.prisma', '.graphql', '.gql',
])
const WALK_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit', '.turbo', 'coverage', 'vendor', '__pycache__', 'venv', '.venv',
  'target', 'tmp', 'log', 'logs', 'public', 'static', 'assets', 'test', 'tests', '__tests__', 'spec', 'specs', 'e2e', 'fixtures', '__mocks__',
  'storybook-static', '.cache', 'bin', 'obj', 'docs', 'examples',
  // Non-production noise that would otherwise burn the file budget on large monorepos (never request handlers).
  '__fixtures__', '__snapshots__', 'cypress', 'storybook', '.storybook', 'locales', 'translations',
])
const isTestFile = (name: string): boolean => {
  const n = name.toLowerCase()
  return n.includes('.test.') || n.includes('.spec.') || n.endsWith('_test.go') || n.startsWith('test_') || n.endsWith('_test.py') || n.endsWith('_spec.rb')
    || n.endsWith('test.java') || n.endsWith('test.php') || n.endsWith('.d.ts') || n.includes('.stories.') || n.includes('.story.')
    || n.includes('.cy.') || n.endsWith('.min.js')
}
const extOf = (name: string): string => { const dot = name.lastIndexOf('.'); return dot > 0 ? name.slice(dot).toLowerCase() : '' }

/** Directory-name tokens walked first (server tier) / last (client tier); everything else sits in between. */
const SERVER_WALK_TOKENS: ReadonlySet<string> = new Set([
  'server', 'servers', 'backend', 'backends', 'api', 'apis', 'prisma', 'orm', 'graphql', 'trpc', 'resolver', 'resolvers',
  'controller', 'controllers', 'model', 'models', 'handler', 'handlers', 'route', 'routes', 'action', 'actions',
])
const CLIENT_WALK_TOKENS: ReadonlySet<string> = new Set([
  'front', 'frontend', 'frontends', 'ui', 'web', 'webapp', 'website', 'client', 'clients', 'mobile', 'doc', 'docs',
  'storybook', 'stories', 'test', 'tests', 'e2e',
])
/** Name tokens: split on non-alphanumerics and camelCase boundaries (`twenty-server`, `appServer` -> `server`). */
const walkTokensOf = (name: string): string[] =>
  name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
/** Walk tier: 0 = server/backend/data-access, 1 = neutral, 2 = frontend/docs/test. A server token always wins. */
export function repoWalkPriority(name: string): 0 | 1 | 2 {
  const tokens = walkTokensOf(name)
  if (tokens.some(t => SERVER_WALK_TOKENS.has(t))) return 0
  return tokens.some(t => CLIENT_WALK_TOKENS.has(t)) ? 2 : 1
}
/**
 * Deterministic server-first sibling order: under a tight `maxFiles` budget a monorepo's backend
 * (`packages/app-server`) is indexed before its frontend (`packages/app-front`); ties stay code-unit lexicographic.
 */
export function orderRepoWalkEntries(names: readonly string[]): string[] {
  return names
    .map(name => ({ name, tier: repoWalkPriority(name) }))
    .sort((a, b) => a.tier - b.tier || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map(e => e.name)
}

/**
 * Bounded, symlink-free, secret-free repo-root source walk shared by every adapter (one read per file). `extraSkipDirs`
 * lets a caller skip more non-source trees (e.g. generated artifacts) BEFORE they count against `maxFiles`; `exts`
 * selects another source family over the same walk (skip dirs, test / secret files, budgets).
 */
export function buildRepoSourceIndex(
  repoRoot: string,
  budgets: DataAccessObligationScanBudgets,
  opts: {
    readonly extraSkipDirs?: ReadonlySet<string>; readonly exts?: ReadonlySet<string>
    /** Exact file names skipped before read / budget count; `preserveLexOrder` keeps UI / web modules un-demoted. */
    readonly skipFileNames?: ReadonlySet<string>; readonly preserveLexOrder?: boolean
  } = {},
): RepoSourceIndex & { readonly oversizeSkipped: number } {
  const skipDir = (name: string): boolean => WALK_SKIP_DIRS.has(name) || opts.extraSkipDirs?.has(name) === true
  const exts = opts.exts ?? SOURCE_EXTS
  let root: string
  try { root = realpathSync(repoRoot) } catch { return { files: [], truncated: false, bytesRead: 0, oversizeSkipped: 0 } }
  const files: RepoSourceFile[] = []
  let bytesRead = 0, truncated = false, oversizeSkipped = 0
  const visit = (abs: string, rel: string, depth: number): void => {
    if (truncated) return
    let names: string[]
    try { names = opts.preserveLexOrder ? [...readdirSync(abs)].sort() : orderRepoWalkEntries(readdirSync(abs)) } catch { return }
    for (const name of names) {
      if (files.length >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) { truncated = true; return }
      if ((name.startsWith('.') && name !== '.') || opts.skipFileNames?.has(name)) continue
      const childAbs = join(abs, name), childRel = rel ? `${rel}/${name}` : name
      const st = lstatSync(childAbs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) { if (depth < budgets.maxDepth && !skipDir(name)) visit(childAbs, childRel, depth + 1); continue }
      const ext = extOf(name)
      if (!st.isFile() || !exts.has(ext) || isTestFile(name) || isSecretWorkspacePath(childRel)) continue
      if (st.size > budgets.maxFileBytes) { oversizeSkipped += 1; continue }
      let text: string
      try { text = readFileSync(childAbs, 'utf8') } catch { continue }
      if (text.includes('\u0000')) continue
      bytesRead += text.length
      files.push({ rel: childRel, ext, text })
    }
  }
  visit(root, '', 0)
  return { files, truncated, bytesRead, oversizeSkipped }
}

/** Keep only files under one of `roots` (repo-relative, `./` / trailing `/` tolerated); identity when no roots are given. */
export function restrictToRelRoots(index: RepoSourceIndex, roots: readonly string[] | undefined): RepoSourceIndex {
  const norm = (roots ?? []).map(r => r.replace(/^\.?\/+|\/+$/g, '')).filter(Boolean)
  if (norm.length === 0) return index
  return { ...index, files: index.files.filter(f => norm.some(r => f.rel === r || f.rel.startsWith(`${r}/`))) }
}

// ---- logical router markers + GraphQL SDL ---------------------------------------------------------------------

const MARKERS: ReadonlyArray<readonly [LogicalRouterKind, readonly string[], readonly string[]]> = [
  ['trpc', ['createTRPCRouter(', 't.router(', 'router({', 'initTRPC'], ['.ts', '.tsx', '.js', '.mjs']],
  ['graphql', ['@Resolver(', 'typeDefs', 'gql`', 'makeExecutableSchema', 'builder.queryField', 'objectType({'], ['.ts', '.tsx', '.js', '.mjs', '.py', '.java', '.go', '.rb']],
  ['server_action', ["'use server'", '"use server"'], ['.ts', '.tsx', '.js', '.jsx']],
  ['django', ['urlpatterns', 'path(', 'DefaultRouter('], ['.py']],
  ['rails', ['Rails.application.routes.draw', 'resources :'], ['.rb']],
  ['spring', ['@RestController', '@RequestMapping', '@GetMapping', '@PostMapping'], ['.java', '.kt']],
]

/** Files declaring logical (non-REST-literal) routers: tRPC, GraphQL resolvers / SDL, server actions, Django, Rails, Spring. */
export function detectLogicalRouterMarkers(index: RepoSourceIndex): LogicalRouterMarker[] {
  const out: LogicalRouterMarker[] = []
  for (const f of index.files) {
    if (f.ext === '.graphql' || f.ext === '.gql') { if (f.text.includes('type Query') || f.text.includes('type Mutation')) out.push({ kind: 'graphql', file: f.rel, line: 1 }); continue }
    for (const [kind, needles, exts] of MARKERS) {
      if (!exts.includes(f.ext)) continue
      if (kind === 'trpc' && !f.text.includes('trpc') && !f.text.includes('Procedure')) continue
      if (kind === 'django' && !f.text.includes('urlpatterns')) continue
      const hit = needles.map(n => f.text.indexOf(n)).filter(i => i >= 0).sort((a, b) => a - b)[0]
      if (hit !== undefined) out.push({ kind, file: f.rel, line: lineAt(f.text, hit) })
    }
  }
  return out
}

/** `type Query { users: [User] }` / `extend type Mutation { ... }` -> one logical operation per root field. */
export function parseGraphqlSdlOperations(text: string, file: string): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [], at = lineIndexer(text)
  for (const type of ['Query', 'Mutation', 'Subscription'] as const) {
    let from = 0
    for (;;) {
      const idx = text.indexOf(`type ${type}`, from)
      if (idx < 0) break
      from = idx + 5
      const after = text[idx + 5 + type.length]
      if (after !== undefined && after !== ' ' && after !== '{' && after !== '\n' && after !== '\r' && after !== '@') continue
      const open = text.indexOf('{', idx)
      if (open < 0) break
      const body = balancedSlice(text, open, 40_000)
      let depth = 0, offset = open + 1
      for (const rawLine of body.split('\n')) {
        const t = rawLine.trim()
        if (depth === 0 && t && !t.startsWith('#') && !t.startsWith('"')) {
          const name = identifiersIn(t)[0]
          if (name && (t.startsWith(name) && (t[name.length] === '(' || t[name.length] === ':' || t.slice(name.length).trimStart().startsWith(':') || t.slice(name.length).trimStart().startsWith('(')))) out.push({ type, field: name, file, line: at(offset) })
        }
        for (const ch of rawLine) { if (ch === '(') depth += 1; else if (ch === ')') depth -= 1 }
        offset += rawLine.length + 1
      }
    }
  }
  return out
}

// ---- orchestration ----------------------------------------------------------------------------------------------

const SEVERITY_ORDER: Readonly<Record<ObligationSeverity, number>> = { high: 0, medium: 1, low: 2 }

function siblingObligation(a: OrmScopingFinding): DataAccessObligation {
  const lang = (['typescript', 'python', 'ruby', 'go', 'java', 'php'] as const).find(l => l === a.language) ?? 'typescript'
  return {
    id: obligationId('unscoped_entity_lookup', a.file, a.line, a.model), language: lang, kind: 'unscoped_entity_lookup', model: a.model, file: a.file, line: a.line,
    enclosingSymbol: a.enclosingSymbol, missingPredicates: a.missingPredicates, secondaryFkFields: [], severityHint: 'high',
    summary: `${a.op} on ${a.model} in ${a.enclosingSymbol} omits the ${a.missingPredicates.join('/')} scope its ${a.cohort.withScope}/${a.cohort.total} sibling site(s) apply`.slice(0, 220),
    siblingEvidence: { withScope: a.cohort.withScope, total: a.cohort.total, examples: a.siblingExamples.map(e => `${e.file}:${e.line}`) },
  }
}

/**
 * Run every adapter over one bounded repo-root index, apply the ORM query-scoping sibling diff, and return capped,
 * severity-ordered obligations plus logical router markers and GraphQL SDL operations. Never throws.
 */
export function collectDataAccessObligations(repoRoot: string, opts: {
  readonly adapters: readonly OrmObligationAdapter[]; readonly budgets?: DataAccessObligationScanBudgets
  readonly env?: Readonly<Record<string, string | undefined>>; readonly signal?: AbortSignal
  /** ORM query-scoping sibling diff (`engine/sibling-guard-diff.ts#diffOrmQueryScoping`), injected by the composition root. */
  readonly scopingDiff?: (sites: readonly OrmAccessSite[]) => readonly OrmScopingFinding[]
  /** Prebuilt walk under `budgets` (the deployed-scope walk: allowed roots only, repo-relative paths); else the whole repo. */
  readonly index?: RepoSourceIndex
}): DataAccessObligationReport {
  const startedAt = Date.now(), budgets = opts.budgets ?? resolveDataAccessObligationScanBudgets({ env: opts.env })
  const index = opts.index ?? buildRepoSourceIndex(repoRoot, budgets)
  const adapterErrors: string[] = [], models: TenantModelInfo[] = []
  for (const a of opts.adapters) {
    try { models.push(...a.inferSchemaTenantKeys(repoRoot, index)) } catch (err) { adapterErrors.push(`${a.id}.schema: ${(err instanceof Error ? err.message : String(err)).slice(0, 120)}`) }
  }
  const keys = mergeTenantModels(models)
  const raw: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
  for (const a of opts.adapters) {
    if (opts.signal?.aborted) break
    try { const r = a.collectObligations(repoRoot, keys, index, budgets); raw.push(...r.obligations); sites.push(...r.sites) } catch (err) {
      adapterErrors.push(`${a.id}.collect: ${(err instanceof Error ? err.message : String(err)).slice(0, 120)}`)
    }
  }
  const anomalies = opts.scopingDiff ? opts.scopingDiff(sites) : []
  const byLoc = new Map<string, number>(), merged: DataAccessObligation[] = []
  for (const o of raw) {
    const key = `${o.kind}|${o.file}|${o.line}|${o.model.toLowerCase()}`
    if (byLoc.has(key)) continue
    byLoc.set(key, merged.length); merged.push(o)
  }
  for (const a of anomalies) {
    const idx = byLoc.get(`unscoped_entity_lookup|${a.file}|${a.line}|${a.model.toLowerCase()}`)
    const sib = siblingObligation(a)
    if (idx === undefined) { byLoc.set(`unscoped_entity_lookup|${a.file}|${a.line}|${a.model.toLowerCase()}`, merged.length); merged.push(sib); continue }
    const prev = merged[idx]!
    merged[idx] = { ...prev, severityHint: 'high', missingPredicates: prev.missingPredicates.length > 0 ? prev.missingPredicates : a.missingPredicates, ...(sib.siblingEvidence ? { siblingEvidence: sib.siblingEvidence } : {}) }
  }
  const ordered = merged.sort((a, b) => SEVERITY_ORDER[a.severityHint] - SEVERITY_ORDER[b.severityHint] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))
  const obligations = ordered.slice(0, budgets.maxObligations)
  const byKind: Partial<Record<DataAccessObligationKind, number>> = {}, byLanguage: Partial<Record<ObligationLanguage, number>> = {}
  for (const o of obligations) { byKind[o.kind] = (byKind[o.kind] ?? 0) + 1; byLanguage[o.language] = (byLanguage[o.language] ?? 0) + 1 }
  // SDL files plus code-first schemas embedded in `gql` / `graphql` tagged templates or `typeDefs` strings.
  const hasSdl = (f: RepoSourceFile): boolean => f.ext === '.graphql' || f.ext === '.gql'
    || ((f.text.includes('gql`') || f.text.includes('graphql`') || f.text.includes('typeDefs')) && (f.text.includes('type Query') || f.text.includes('type Mutation')))
  const sdlOperations = index.files.filter(hasSdl).flatMap(f => parseGraphqlSdlOperations(f.text, f.rel)).slice(0, budgets.maxObligations)
  return {
    obligations, tenantModels: models.filter(m => m.tenantKeys.length > 0).length, accessSites: sites.length, siblingScopingAnomalies: anomalies.length,
    byKind, byLanguage, routerMarkers: detectLogicalRouterMarkers(index), sdlOperations, filesScanned: index.files.length, bytesRead: index.bytesRead,
    truncated: index.truncated || ordered.length > obligations.length, obligationsDropped: ordered.length - obligations.length, adapterErrors, elapsedMs: Date.now() - startedAt,
  }
}
