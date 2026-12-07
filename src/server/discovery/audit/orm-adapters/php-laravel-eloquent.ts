/**
 * v10 PHP ORM obligation adapter (Laravel Eloquent, with Symfony / Doctrine lookups). Schema: Laravel migrations, Eloquent
 *   `belongsTo` / `$fillable`, Doctrine `#[ORM\Entity]` properties. Obligations:
 *   - `unscoped_entity_lookup`: `Model::find($id)` / `findOrFail` / `where('id', $id)->first()` / `destroy`, Doctrine
 *     `getRepository(X::class)->find` / `$em->find(X::class, $id)` with no tenant predicate, no tenant local scope, no
 *     tenant global scope on the model, and no post-fetch tenant compare / `authorize` / `Gate` / `->can(` check;
 *   - `permissive_schema_mass_assignment`: raw request payloads (`$request->all()`, bare `->input()`, `->except(...)`,
 *     tainted locals) flowing into `create` / `fill` / `update` / `new Model(...)`, plus `$guarded = []` / `unguard()`;
 *   - `unverified_secondary_fk_binding`: caller-supplied tenant-owned FKs (`$m->inbox_id = $request->input(...)`,
 *     `'team_id' => $request->...`, `only([...])` / `validate([...])` keys, `->teams()->attach($request->...)`) with no
 *     tenant-scoped load of the referenced object in the enclosing method. Comment-masked lexical analysis only; no execution.
 */
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  balancedSlice, enclosingSymbolAt, fieldStem, hasIdPredicate, hasPostFetchTenantCheck, isFkLikeField, isSecondaryFkStem, lineIndexer,
  obligationId, tenantFieldNames, tenantStemOf, tenantStemsIn, tenantStemsOfNames, verifiedSecondaryReference, type AdapterObligationResult,
  type DataAccessObligation, type OrmAccessSite, type OrmObligationAdapter, type RepoSourceFile, type SchemaTenantKeys, type TenantModelInfo
} from '../data-access-obligations.ts'
import { declarationBody, type FieldAuthorityFact, type FieldAuthorityTruncationSink } from '../restricted-field-premises.ts'

type Op = OrmAccessSite['op']

const studly = (snake: string): string => snake.split('_').filter(Boolean).map(s => s[0]!.toUpperCase() + s.slice(1)).join('')
const snakeOf = (name: string): string => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
const singular = (s: string): string => (s.endsWith('ies') ? `${s.slice(0, -3)}y` : /(?:x|ch|sh|ss|z)es$/.test(s) ? s.slice(0, -2) : s.endsWith('s') && !s.endsWith('ss') ? s.slice(0, -1) : s)

function modelInfo(model: string, file: string, line: number, fields: readonly string[]): TenantModelInfo {
  const uniq = [...new Set(fields)]
  const tenantKeys = [...new Set(uniq.map(f => (isFkLikeField(f) || fieldStem(f) === f.toLowerCase() ? tenantStemOf(f) : undefined)).filter((s): s is string => !!s))]
  return { model, language: 'php', file, line, tenantKeys, fkFields: uniq.filter(isFkLikeField) }
}

/** Replace `//`, `#` (not `#[`), and block comments with spaces, preserving offsets and newlines (string-literal aware). */
function maskComments(text: string): string {
  const out = text.split('')
  let quote: string | undefined
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    const block = ch === '/' && text[i + 1] === '*', line = (ch === '/' && text[i + 1] === '/') || (ch === '#' && text[i + 1] !== '[')
    if (!block && !line) continue
    const end = block ? text.indexOf('*/', i + 2) : text.indexOf('\n', i), stop = end < 0 ? text.length : block ? end + 2 : end
    for (let j = i; j < stop; j += 1) if (out[j] !== '\n') out[j] = ' '
    i = stop - 1
  }
  return out.join('')
}

const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length

function phpModels(f: RepoSourceFile): TenantModelInfo[] {
  const text = maskComments(f.text), out: TenantModelInfo[] = []
  for (const m of text.matchAll(/Schema::(?:create|table)\(\s*['"](\w+)['"]/g)) {
    const body = balancedSlice(text, text.indexOf('{', m.index ?? 0), 40_000)
    const fields = [...body.matchAll(/\$table->\w+\(\s*['"](\w+)['"]/g)].map(c => c[1]!)
    for (const c of body.matchAll(/\$table->foreignIdFor\(\s*\\?(?:\w+\\)*(\w+)::class/g)) fields.push(`${snakeOf(c[1]!)}_id`)
    out.push(modelInfo(studly(singular(m[1]!)), f.rel, lineOf(text, m.index ?? 0), fields))
  }
  for (const m of text.matchAll(/class\s+([A-Z]\w*)\s+extends\s+\\?(?:\w+\\)*(?:Model|Authenticatable|Pivot)\b/g)) {
    const body = balancedSlice(text, text.indexOf('{', m.index ?? 0), 60_000), fields: string[] = []
    for (const r of body.matchAll(/belongsTo\(\s*\\?(?:\w+\\)*(\w+)::class\s*(?:,\s*['"](\w+)['"])?/g)) fields.push(r[2] ?? `${snakeOf(r[1]!)}_id`)
    const fillable = /\$fillable\s*=\s*\[([^\]]*)\]/.exec(body)
    if (fillable) for (const q of fillable[1]!.matchAll(/['"](\w+)['"]/g)) fields.push(q[1]!)
    out.push(modelInfo(m[1]!, f.rel, lineOf(text, m.index ?? 0), fields))
  }
  for (const m of text.matchAll(/(?:#\[ORM\\Entity|@ORM\\Entity)[^]*?class\s+([A-Z]\w*)/g)) {
    const body = balancedSlice(text, text.indexOf('{', (m.index ?? 0) + m[0].length), 60_000), fields: string[] = []
    let relation = false
    for (const l of body.split('\n')) {
      if (/ORM\\(?:ManyToOne|OneToOne|JoinColumn)/.test(l)) relation = true
      const prop = /(?:private|protected|public)\s+(?:readonly\s+)?\??[\w\\]*\s*\$(\w+)/.exec(l)
      if (prop) { fields.push(relation ? `${snakeOf(prop[1]!)}_id` : snakeOf(prop[1]!)); relation = false }
    }
    out.push(modelInfo(m[1]!, f.rel, lineOf(text, m.index ?? 0), fields))
  }
  return out
}

/** Per-model facts gathered from model classes: tenant global scope (all lookups scoped) and unguarded mass assignment. */
interface ModelFacts { readonly globallyScoped: ReadonlySet<string>; readonly unguarded: ReadonlySet<string> }

function modelFacts(files: readonly RepoSourceFile[]): ModelFacts {
  const globallyScoped = new Set<string>(), unguarded = new Set<string>()
  for (const f of files) {
    const text = maskComments(f.text)
    for (const m of text.matchAll(/class\s+([A-Z]\w*)\s+extends[^{]*\{/g)) {
      const body = balancedSlice(text, (m.index ?? 0) + m[0].length - 1, 60_000), name = m[1]!.toLowerCase()
      if (/addGlobalScope\(|use\s+[\w\\, ]*\b(?:BelongsTo(?:Tenant|Organi[sz]ation|Team|Workspace|Account)|\w*Tenant\w*)\b/.test(body)) globallyScoped.add(name)
      if (/\$guarded\s*=\s*(?:\[\s*\]|array\(\s*\))/.test(body)) unguarded.add(name)
    }
  }
  return { globallyScoped, unguarded }
}

interface Ctx {
  readonly f: RepoSourceFile; readonly text: string; readonly lines: readonly string[]; readonly at: (i: number) => number; readonly keys: SchemaTenantKeys
  readonly facts: ModelFacts; readonly symLines: readonly number[]; readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]
}

/** Enclosing method symbol + the 1-based line where the next method starts (bounds post-fetch / verification windows). */
function scope(ctx: Ctx, line: number): { name: string; line: number; next: number | undefined; window: string } {
  const sym = enclosingSymbolAt(ctx.lines, line, 'php'), next = ctx.symLines.find(l => l > line)
  return { ...sym, next, window: ctx.lines.slice(Math.max(0, sym.line - 1), next !== undefined ? next - 1 : line + 40).join('\n') }
}

/** Statement text from `from` to the first depth-0 `;` (string-literal aware, bounded). */
function statementAt(text: string, from: number, maxChars = 3_000): string {
  let depth = 0, quote: string | undefined
  for (let i = from; i < text.length && i - from <= maxChars; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'") quote = ch
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') { depth -= 1; if (depth < 0) return text.slice(from, i) }
    else if (ch === ';' && depth === 0) return text.slice(from, i)
  }
  return text.slice(from, from + maxChars)
}

/** Filter column names in a query chain: `where('col', ...)`, `['col' => ...]` keys, dynamic `whereOrganizationId`, local scopes. */
function filterNames(stmt: string): string[] {
  const names: string[] = []
  for (const w of stmt.matchAll(/(?:->|::)(where\w*|firstWhere|findOneBy|findBy)\s*\(/g)) {
    const args = balancedSlice(stmt, (w.index ?? 0) + w[0].length - 1), dyn = /^where([A-Z]\w+)$/.exec(w[1]!)
    if (dyn && !/^(?:In|Not|Null|Key|Has|Belongs|Relation|Raw|Column|Between|Date|Exists)/.test(dyn[1]!)) names.push(snakeOf(dyn[1]!))
    const first = /^\s*['"](\w+)['"]/.exec(args)
    if (first) names.push(first[1]!)
    for (const k of args.matchAll(/['"](\w+)['"]\s*=>/g)) names.push(k[1]!)
    if (w[1] === 'whereBelongsTo' || w[1] === 'whereRelation') names.push(...tenantStemsIn(args))
  }
  for (const s of stmt.matchAll(/->(?:for|of|in|by|scope)([A-Z]\w*)\s*\(/g)) names.push(...snakeOf(s[1]!).split('_'))
  return names
}

function access(ctx: Ctx, model: string, op: string, opKind: Op, idx: number, names: readonly string[], pkOnly: boolean): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  if (!info) return
  const line = ctx.at(idx), sym = scope(ctx, line), scoped = ctx.facts.globallyScoped.has(info.model.toLowerCase())
  const stems = scoped ? [...info.tenantKeys] : tenantStemsOfNames(names)
  ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: 'php', tenantPredicates: stems })
  if (info.tenantKeys.length === 0 || stems.length > 0 || !(pkOnly || hasIdPredicate(names))) return
  if (hasPostFetchTenantCheck(ctx.lines, sym.line, line, sym.next) || /->can\(|->cannot\(|Gate::|->denies\(/.test(sym.window.slice(sym.window.indexOf(op)))) return
  ctx.obligations.push({
    id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'php', kind: 'unscoped_entity_lookup', model: info.model, file: ctx.f.rel, line,
    enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
    summary: `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} predicate`.slice(0, 220),
  })
}

function emit(ctx: Ctx, kind: DataAccessObligation['kind'], model: string, idx: number, severity: DataAccessObligation['severityHint'], fks: readonly string[], what: string): void {
  const line = ctx.at(idx), sym = scope(ctx, line), label = ctx.keys.models.get(model.toLowerCase())?.model ?? model
  ctx.obligations.push({
    id: obligationId(kind, ctx.f.rel, line, label), language: 'php', kind, model: label, file: ctx.f.rel, line, enclosingSymbol: sym.name,
    missingPredicates: [], secondaryFkFields: fks.slice(0, 6), severityHint: severity, summary: `${what} (${label}) in ${sym.name}`.slice(0, 220),
  })
}

const PK_METHODS = /(?:->|::)(?:find|findOrFail|findMany|findOrNew|whereKey|destroy)\s*\(\s*[^)\s]/
const RAW_PAYLOAD = /(?:\$request|request\(\)|Request|->request|->query)\s*(?:->|::)\s*(?:all\(\s*\)|input\(\s*\)|post\(\s*\)|collect\(\s*\)|except\(|json\(\s*\)\s*->\s*all\(\s*\))/
const REQUEST_VALUE = /\$request\b|\brequest\(|Request::|\$_(?:POST|GET|REQUEST)\b/
const RECEIVER_SKIP: ReadonlySet<string> = new Set(['request', 'this', 'validator', 'cache', 'session', 'response', 'query', 'builder', 'db'])

/** Did the enclosing method load the referenced secondary object under a tenant / relation scope (or authorize it)? */
function verified(window: string, stem: string, fk: string): boolean {
  const model = studly(stem), plural = /(?:x|ch|sh|s|z)$/.test(stem) ? `${stem}es` : stem.endsWith('y') ? `${stem.slice(0, -1)}ies` : `${stem}s`
  for (const l of window.split('\n')) {
    if ((l.includes(`${model}::`) || l.includes(`getRepository(${model}::class)`)) && tenantStemsIn(l).some(s => s !== stem)) return true
    const ll = l.toLowerCase().split('_').join(''), rel = ll.indexOf(`->${plural}()->`) // lookup THROUGH the relation, not `->teams()->attach(`
    if ((rel >= 0 && /^(?:find|where|first|pluck)/.test(ll.slice(rel + plural.length + 6))) || (l.includes('Rule::exists(') && l.includes('->where'))) return true
  }
  return verifiedSecondaryReference(window, stem, fk)
}

function writeModel(ctx: Ctx, receiverChain: string): string {
  const ids = receiverChain.match(/\w+/g) ?? []
  const last = [...ids].reverse().find(id => !RECEIVER_SKIP.has(id.toLowerCase())) ?? 'Model'
  return ctx.keys.models.get(last.toLowerCase())?.model ?? ctx.keys.models.get(singular(snakeOf(last)))?.model ?? studly(singular(snakeOf(last)))
}

function scanPhp(ctx: Ctx): void {
  const { text } = ctx
  for (const m of text.matchAll(/(?<![\w$\\>])\\?(?:\w+\\)*([A-Z]\w*)::(find|findOrFail|findMany|findOrNew|firstWhere|where\w*|query|destroy)\s*\(/g)) {
    const stmt = statementAt(text, m.index ?? 0), op = /->(?:delete|forceDelete)\(/.test(stmt) || m[2] === 'destroy' ? 'delete' : /->update\(/.test(stmt) ? 'write' : 'read'
    access(ctx, m[1]!, m[2]!, op, m.index ?? 0, filterNames(stmt), PK_METHODS.test(stmt))
  }
  for (const m of text.matchAll(/getRepository\(\s*([A-Z]\w*)::class\s*\)\s*->\s*(find|findOneBy)\s*\(|->find\(\s*([A-Z]\w*)::class\s*,/g)) {
    const stmt = statementAt(text, m.index ?? 0)
    access(ctx, m[1] ?? m[3]!, m[2] ?? 'find', 'read', m.index ?? 0, filterNames(stmt), m[2] !== 'findOneBy')
  }
  const tainted = (window: string): string[] => [...window.matchAll(/\$(\w+)\s*=\s*([^;]+);/g)].filter(t => RAW_PAYLOAD.test(t[2]!)).map(t => t[1]!)
  const sinks = [
    ...[...text.matchAll(/(?<![\w\\])([A-Z]\w*)::(create|forceCreate|insert|upsert|updateOrCreate|firstOrCreate|firstOrNew|make)\s*\(|new\s+([A-Z]\w*)\s*\(/g)].map(m => ({ m, model: m[1] ?? m[3]! })),
    ...[...text.matchAll(/(\$\w+(?:\s*->\s*\w+(?:\(\s*\))?)*)\s*->\s*(fill|forceFill|update|create|updateOrCreate|firstOrCreate)\s*\(/g)].filter(m => !/^\$(?:request|this|validator)$/.test(m[1]!.trim())).map(m => ({ m, model: writeModel(ctx, m[1]!) })),
  ]
  for (const { m, model } of sinks) {
    const open = (m.index ?? 0) + m[0].length - 1, args = balancedSlice(text, open), sym = scope(ctx, ctx.at(m.index ?? 0))
    if (!ctx.keys.models.has(model.toLowerCase())) continue // only schema models are ORM sinks (`Validator::make(...)` is not)
    const raw = RAW_PAYLOAD.test(args) || tainted(sym.window).some(v => new Set<string>(args.match(/\$\w+/g) ?? []).has(`$${v}`))
    if (raw) {
      const fks = (ctx.keys.models.get(model.toLowerCase())?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
      const unguarded = ctx.facts.unguarded.has(model.toLowerCase())
      emit(ctx, 'permissive_schema_mass_assignment', model, m.index ?? 0, unguarded ? 'high' : 'medium', fks, `raw request payload mass-assigned into an Eloquent ${m[2] ?? 'constructor'}${unguarded ? ' on an unguarded model' : ''}`)
      continue
    }
    for (const k of args.matchAll(/['"](\w+_ids?)['"]\s*=>\s*([^,\]\n]+)/g)) bindFk(ctx, model, m.index ?? 0, k[1]!, REQUEST_VALUE.test(k[2]!), sym.window)
  }
  // Allow-listed request keys (`only([...])` / `validate([...])`) that carry a secondary FK into a write in the same method.
  for (const m of text.matchAll(/->\s*(only|validate)\(\s*\[/g)) {
    const list = balancedSlice(text, (m.index ?? 0) + m[0].length - 1), sym = scope(ctx, ctx.at(m.index ?? 0))
    const sink = /([A-Z]\w*)::(?:create|forceCreate|updateOrCreate|firstOrCreate)\s*\(|(\$\w+(?:\s*->\s*\w+(?:\(\s*\))?)*)\s*->\s*(?:fill|update|create)\s*\(/.exec(sym.window)
    if (!sink || /^\$(?:request|this)$/.test(sink[2] ?? '')) continue
    const model = sink[1] ?? writeModel(ctx, sink[2]!)
    for (const k of list.matchAll(/['"](\w+_ids?)['"]/g)) bindFk(ctx, model, m.index ?? 0, k[1]!, true, sym.window, m[1])
  }
  for (const m of text.matchAll(/(\$\w+)\s*->\s*(\w+_ids?)\s*=(?!=)\s*([^;]+);/g)) bindFk(ctx, writeModel(ctx, m[1]!), m.index ?? 0, m[2]!, REQUEST_VALUE.test(m[3]!), scope(ctx, ctx.at(m.index ?? 0)).window)
  for (const m of text.matchAll(/(\$\w+)\s*->\s*(\w+)\(\s*\)\s*->\s*(attach|sync|syncWithoutDetaching|toggle|associate)\s*\(/g)) {
    const args = balancedSlice(text, (m.index ?? 0) + m[0].length - 1)
    bindFk(ctx, writeModel(ctx, m[1]!), m.index ?? 0, `${singular(snakeOf(m[2]!))}_id`, REQUEST_VALUE.test(args), scope(ctx, ctx.at(m.index ?? 0)).window, `${m[2]}()->${m[3]}`)
  }
  for (const m of text.matchAll(/class\s+([A-Z]\w*)\s+extends[^{]*\{/g)) {
    const g = /(?:protected|public)\s+\$guarded\s*=\s*(?:\[\s*\]|array\(\s*\))/.exec(balancedSlice(text, (m.index ?? 0) + m[0].length - 1, 60_000))
    if (g) emit(ctx, 'permissive_schema_mass_assignment', m[1]!, text.indexOf(g[0], m.index ?? 0), 'medium', [], 'empty $guarded leaves every column mass-assignable')
  }
  for (const m of text.matchAll(/(?<![\w\\])([A-Z]\w*)::unguard\(\s*\)/g)) emit(ctx, 'permissive_schema_mass_assignment', m[1]!, m.index ?? 0, 'high', [], 'unguard() disables mass-assignment protection')
}

function bindFk(ctx: Ctx, model: string, idx: number, fk: string, fromRequest: boolean, window: string, via?: string): void {
  const stem = fieldStem(fk)
  if (!fromRequest || !isSecondaryFkStem(stem, ctx.keys) || verified(window, stem, fk)) return
  const line = ctx.at(idx) // one obligation per (line, fk), whichever pattern saw it first
  if (ctx.obligations.some(o => o.kind === 'unverified_secondary_fk_binding' && o.file === ctx.f.rel && o.line === line && o.secondaryFkFields.includes(fk))) return
  emit(ctx, 'unverified_secondary_fk_binding', model, idx, 'high', [fk], `caller-supplied ${fk}${via ? ` via ${via}` : ''} bound without a tenant-scoped load`)
}

export const phpLaravelEloquentAdapter: OrmObligationAdapter = {
  id: 'php-laravel-eloquent', language: 'php',
  inferSchemaTenantKeys: (_repoRoot, index) => index.files.filter(f => f.ext === '.php').flatMap(phpModels),
  collectObligations: (_repoRoot, keys, index, budgets: DataAccessObligationScanBudgets): AdapterObligationResult => {
    const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = [], php = index.files.filter(f => f.ext === '.php')
    if (keys.models.size === 0 || php.length === 0) return { obligations, sites }
    const facts = modelFacts(php)
    for (const f of php) {
      const text = maskComments(f.text), lines = text.split('\n'), before = obligations.length
      const symLines = lines.flatMap((l, i) => (/(?:^|\s)function\s+&?\w+\s*\(/.test(l) ? [i + 1] : []))
      scanPhp({ f, text, lines, at: lineIndexer(text), keys, facts, symLines, obligations, sites })
      if (obligations.length - before > budgets.maxSitesPerFile) obligations.splice(before + budgets.maxSitesPerFile)
    }
    return { obligations, sites }
  },
}

// ---- field-authority facts (restricted-field premises; framework grammar only) --------------------------------------

/**
 * Eloquent declared mass-assignment lists: `$guarded = ['f']` (denylist; `'*'` / `[]` yield nothing) and `$fillable`
 * (allowlist; restricted = migration / `$casts` columns of the same model absent from it).
 */
export function collectPhpFieldAuthorityFacts(
  files: readonly RepoSourceFile[], onTruncated?: FieldAuthorityTruncationSink,
): FieldAuthorityFact[] {
  const out: FieldAuthorityFact[] = [], columns = new Map<string, Set<string>>()
  const lists: Array<{ model: string; kind: 'guarded' | 'fillable'; names: string[]; file: string; line: number }> = []
  const addCols = (model: string, names: readonly string[]): void => {
    const set = columns.get(model) ?? new Set<string>()
    for (const n of names) set.add(n)
    columns.set(model, set)
  }
  for (const f of files) {
    if (f.ext !== '.php') continue
    const text = maskComments(f.text)
    for (const m of text.matchAll(/Schema::create\(\s*['"](\w+)['"]/g)) {
      const body = declarationBody(text, text.indexOf('{', m.index ?? 0), onTruncated)
      addCols(studly(singular(m[1]!)), [...body.matchAll(/\$table->\w+\(\s*['"](\w+)['"]/g)].map(c => c[1]!))
    }
    for (const m of text.matchAll(/class\s+([A-Z]\w*)\s+extends\s+\\?(?:\w+\\)*(?:Model|Authenticatable|Pivot)\b/g)) {
      const open = text.indexOf('{', m.index ?? 0), body = declarationBody(text, open, onTruncated)
      const casts = /\$casts\s*=\s*\[([^\]]*)\]/.exec(body)
      if (casts) addCols(m[1]!, [...casts[1]!.matchAll(/['"](\w+)['"]\s*=>/g)].map(c => c[1]!))
      for (const l of body.matchAll(/\$(guarded|fillable)\s*=\s*(?:\[([^\]]*)\]|array\(([^)]*)\))/g)) {
        const names = [...(l[2] ?? l[3] ?? '').matchAll(/['"](\w+)['"]/g)].map(q => q[1]!)
        const line = lineOf(text, open + 1 + (l.index ?? 0))
        lists.push({ model: m[1]!, kind: l[1] === 'guarded' ? 'guarded' : 'fillable', names, file: f.rel, line })
      }
    }
  }
  for (const l of lists) {
    const restricted = l.kind === 'guarded' ? l.names : [...(columns.get(l.model) ?? [])].filter(c => !l.names.includes(c))
    const marker = l.kind === 'guarded' ? 'declared_denylist' : 'declared_allowlist_exclusion'
    for (const field of restricted) out.push({ model: l.model, field, marker, file: l.file, line: l.line, grammar: `$${l.kind}` })
  }
  return out
}
