/**
 * v10 polyglot ORM obligation adapters (Day-1 parity beyond TS / Python):
 *   - Ruby / ActiveRecord: `db/schema.rb` + `belongs_to`, bare-constant `Model.find` / `find_by` / `where` lookups,
 *     strong-params `permit!` and permitted secondary FK attributes;
 *   - Go / GORM: model structs, `db.First(&x, id)` / `Where(...).First` / `Delete` / `Updates`, request binding
 *     (`ShouldBindJSON` / `Decode`) straight into a persisted model;
 *   - Java / JPA (Spring Data): `@Entity` classes, `Repository<T, ID>` interfaces, `findById` / `deleteById` and derived
 *     `findBy...And...` queries, `@RequestBody <Entity>` binding.
 * Lexical / balanced-bracket analysis only; no execution.
 */
import { FIELD_AUTHORITY_SCAN_BUDGETS, type DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  balancedSlice, enclosingSymbolAt, fieldStem, hasIdPredicate, hasPostFetchTenantCheck, identifierAt, isFkLikeField,
  isSecondaryFkStem, lineIndexer, obligationId, tenantFieldNames, tenantStemOf, tenantStemsOfNames, type AdapterObligationResult,
  type DataAccessObligation, type ObligationLanguage, type OrmAccessSite, type OrmObligationAdapter, type RepoSourceFile,
  type RepoSourceIndex, type SchemaTenantKeys, type SymbolStyle, type TenantModelInfo
} from '../data-access-obligations.ts'
import { declarationBody, type FieldAuthorityFact, type FieldAuthorityTruncationSink } from '../restricted-field-premises.ts'
import { phpLaravelEloquentAdapter } from './php-laravel-eloquent.ts'

type Op = OrmAccessSite['op']

function modelInfo(model: string, language: ObligationLanguage, file: string, line: number, fields: readonly string[]): TenantModelInfo {
  const tenantKeys = [...new Set(fields.map(f => (isFkLikeField(f) || fieldStem(f) === f.toLowerCase() ? tenantStemOf(f) : undefined)).filter((s): s is string => !!s))]
  return { model, language, file, line, tenantKeys, fkFields: fields.filter(isFkLikeField) }
}

interface ScanCtx {
  readonly f: RepoSourceFile; readonly lines: readonly string[]; readonly at: (i: number) => number; readonly keys: SchemaTenantKeys
  readonly language: ObligationLanguage; readonly style: SymbolStyle
  readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]
}

function newCtx(f: RepoSourceFile, keys: SchemaTenantKeys, language: ObligationLanguage, style: SymbolStyle, obligations: DataAccessObligation[], sites: OrmAccessSite[]): ScanCtx {
  return { f, lines: f.text.split('\n'), at: lineIndexer(f.text), keys, language, style, obligations, sites }
}

/** Record one access site and, when a tenant-scoped model is pinned by id with no tenant predicate, an obligation. */
function access(ctx: ScanCtx, model: string, op: string, opKind: Op, idx: number, names: readonly string[], pkOnly: boolean): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  if (!info) return
  const line = ctx.at(idx), sym = enclosingSymbolAt(ctx.lines, line, ctx.style), stems = tenantStemsOfNames(names)
  ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: ctx.language, tenantPredicates: stems })
  if (info.tenantKeys.length === 0 || stems.length > 0 || !(pkOnly || hasIdPredicate(names)) || hasPostFetchTenantCheck(ctx.lines, sym.line, line)) return
  ctx.obligations.push({
    id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: ctx.language, kind: 'unscoped_entity_lookup', model: info.model, file: ctx.f.rel, line,
    enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
    summary: `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} predicate`.slice(0, 220),
  })
}

function emit(ctx: ScanCtx, kind: DataAccessObligation['kind'], model: string, idx: number, severity: DataAccessObligation['severityHint'], fks: readonly string[], what: string): void {
  const line = ctx.at(idx), sym = enclosingSymbolAt(ctx.lines, line, ctx.style), label = ctx.keys.models.get(model.toLowerCase())?.model ?? model
  ctx.obligations.push({
    id: obligationId(kind, ctx.f.rel, line, label), language: ctx.language, kind, model: label, file: ctx.f.rel, line, enclosingSymbol: sym.name,
    missingPredicates: [], secondaryFkFields: fks.slice(0, 6), severityHint: severity, summary: `${what} (${label}) in ${sym.name}`.slice(0, 220),
  })
}

const capitalize = (s: string): string => (s ? s[0]!.toUpperCase() + s.slice(1) : s)
const singular = (s: string): string => (s.endsWith('ies') ? `${s.slice(0, -3)}y` : s.endsWith('ses') ? s.slice(0, -2) : s.endsWith('s') ? s.slice(0, -1) : s)
const camelModel = (snake: string): string => snake.split('_').map(capitalize).join('')

// ---- Ruby / ActiveRecord ---------------------------------------------------------------------------------------------

function rubyModels(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = [], lines = f.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i]!.trim()
    const table = /^create_table\s+["':]([\w]+)["']?/.exec(t), cls = /^class\s+([A-Z]\w*)\s*<\s*(?:ApplicationRecord|ActiveRecord::Base)/.exec(t)
    if (!table && !cls) continue
    const fields: string[] = []
    for (let j = i + 1; j < lines.length && j - i < 400; j += 1) {
      const l = lines[j]!.trim()
      if (l === 'end' && (table || lines[j]!.length - lines[j]!.trimStart().length <= lines[i]!.length - lines[i]!.trimStart().length)) break
      const col = /^t\.(?:references|belongs_to)\s+["':]([\w]+)/.exec(l) ?? /^belongs_to\s+:([\w]+)/.exec(l)
      if (col) { fields.push(`${col[1]}_id`); continue }
      const typed = /^t\.\w+\s+["':]([\w]+)/.exec(l)
      if (typed) fields.push(typed[1]!)
    }
    out.push(modelInfo(table ? camelModel(singular(table[1]!)) : cls![1]!, 'ruby', f.rel, i + 1, fields))
  }
  return out
}

const RUBY_FINDERS: Readonly<Record<string, Op>> = { find: 'read', find_by: 'read', 'find_by!': 'read', find_sole_by: 'read', where: 'read', destroy: 'delete', delete: 'delete', update: 'write' }

function scanRuby(ctx: ScanCtx): void {
  const text = ctx.f.text
  for (const m of text.matchAll(/(?<![\w.:@])([A-Z]\w*)\.(find_by!|find_by|find_sole_by|find|where|destroy|delete|update)(?![\w!?])/g)) {
    const after = (m.index ?? 0) + m[0].length
    const args = text[after] === '(' ? balancedSlice(text, after) : text.slice(after, text.indexOf('\n', after) < 0 ? undefined : text.indexOf('\n', after))
    const names = [...args.matchAll(/([A-Za-z_]\w*):(?!:)/g), ...args.matchAll(/:([A-Za-z_]\w*)\s*=>/g)].map(x => x[1]!)
    access(ctx, m[1]!, m[2]!, RUBY_FINDERS[m[2]!] ?? 'read', m.index ?? 0, names, m[2] === 'find' || m[2] === 'destroy' || m[2] === 'delete' || m[2] === 'update')
  }
  for (const m of text.matchAll(/params\.require\(\s*:(\w+)\s*\)\s*\.permit(!|\()/g)) {
    const model = camelModel(m[1]!)
    if (m[2] === '!') { emit(ctx, 'permissive_schema_mass_assignment', model, m.index ?? 0, 'high', [], 'strong params permit! accepts every request attribute'); continue }
    const permitted = [...balancedSlice(text, (m.index ?? 0) + m[0].length - 1).matchAll(/:(\w+)/g)].map(x => x[1]!)
    const fks = permitted.filter(p => isFkLikeField(p) && isSecondaryFkStem(fieldStem(p), ctx.keys))
    if (fks.length > 0) emit(ctx, 'unverified_secondary_fk_binding', model, m.index ?? 0, 'medium', fks, `strong params permit caller-supplied ${fks.join(', ')} without a tenant ownership check`)
  }
  for (const m of text.matchAll(/params\.permit!/g)) emit(ctx, 'permissive_schema_mass_assignment', 'Model', m.index ?? 0, 'high', [], 'params.permit! accepts every request attribute')
}

// ---- Go / GORM -------------------------------------------------------------------------------------------------------

function goModels(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const m of f.text.matchAll(/type\s+([A-Z]\w*)\s+struct\s*\{/g)) {
    const body = balancedSlice(f.text, (m.index ?? 0) + m[0].length - 1, 20_000)
    const fields = body.split('\n').map(l => /^\s*([A-Z]\w*)\s+[\w.*[\]]+/.exec(l)?.[1]).filter((x): x is string => !!x)
    if (!body.includes('gorm') && !fields.some(isFkLikeField)) continue
    out.push(modelInfo(m[1]!, 'go', f.rel, f.text.slice(0, m.index ?? 0).split('\n').length, fields))
  }
  return out
}

const GO_OPS: Readonly<Record<string, Op>> = { First: 'read', Take: 'read', Last: 'read', Find: 'read', Delete: 'delete', Updates: 'write', Update: 'write', Save: 'write' }

function goVarTypes(text: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const m of text.matchAll(/var\s+(\w+)\s+\*?(?:\w+\.)?([A-Z]\w*)\b/g)) out.set(m[1]!, m[2]!)
  for (const m of text.matchAll(/(\w+)\s*:?=\s*&?(?:\w+\.)?([A-Z]\w*)\{/g)) out.set(m[1]!, m[2]!)
  for (const m of text.matchAll(/(\w+)\s*:?=\s*new\((?:\w+\.)?([A-Z]\w*)\)/g)) out.set(m[1]!, m[2]!)
  return out
}

function scanGo(ctx: ScanCtx): void {
  const text = ctx.f.text, vars = goVarTypes(text)
  const modelOf = (arg: string): string | undefined => {
    const a = arg.trim().replace(/^&/, '')
    const lit = /^(?:\w+\.)?([A-Z]\w*)\{/.exec(a)
    return lit ? lit[1] : vars.get(a.split('.')[0]!.trim())
  }
  for (const m of text.matchAll(/\.(First|Take|Last|Find|Delete|Updates|Update|Save)\(/g)) {
    const open = (m.index ?? 0) + m[0].length - 1, args = balancedSlice(text, open)
    const parts = args.split(','), line = ctx.at(m.index ?? 0)
    let model = modelOf(parts[0] ?? '')
    // Statement = this line plus preceding `db.\n  Where(...).` continuation lines.
    let stmt = ctx.lines[line - 1] ?? ''
    for (let i = line - 2; i >= 0 && i >= line - 5 && (ctx.lines[i] ?? '').trimEnd().endsWith('.'); i -= 1) stmt = `${ctx.lines[i]}\n${stmt}`
    if (!model) { const mm = /Model\(\s*&?(?:\w+\.)?([A-Z]\w*)\{/.exec(stmt) ?? /Model\(\s*&?(\w+)\s*\)/.exec(stmt); model = mm ? (modelOf(mm[1]!) ?? mm[1]) : undefined }
    if (!model) continue
    const cols = [...stmt.matchAll(/"([^"]{1,200})"/g)].flatMap(x => x[1]!.split(/[^A-Za-z0-9_]+/)).filter(Boolean)
    const keysLit = [...stmt.matchAll(/([A-Z]\w*):/g)].map(x => x[1]!)
    const pkArg = (m[1] === 'First' || m[1] === 'Take' || m[1] === 'Last' || m[1] === 'Delete' || m[1] === 'Find') && parts.length >= 2
    access(ctx, model, m[1]!, GO_OPS[m[1]!]!, m.index ?? 0, [...cols, ...keysLit], pkArg)
  }
  for (const m of text.matchAll(/(?:ShouldBindJSON|ShouldBind|BindJSON|Bind|Decode)\(\s*&?(\w+)\s*\)/g)) {
    const model = vars.get(m[1]!)
    if (!model || !ctx.keys.models.has(model.toLowerCase())) continue
    const rest = text.slice(m.index ?? 0, (m.index ?? 0) + 4_000)
    if (!persistsVar(rest, m[1]!)) continue
    const fks = (ctx.keys.models.get(model.toLowerCase())?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
    emit(ctx, 'permissive_schema_mass_assignment', model, m.index ?? 0, 'high', fks, 'request body bound directly into a persisted GORM model')
  }
}

// ---- Java / JPA -------------------------------------------------------------------------------------------------------

/** `.Save(&v)` / `.Create(v)` / `.Updates(&v)` persisting variable `v` (literal scan, no dynamic RegExp). */
function persistsVar(text: string, v: string): boolean {
  for (const call of ['.Save(', '.Create(', '.Updates(']) {
    for (let i = text.indexOf(call); i >= 0; i = text.indexOf(call, i + call.length)) {
      let j = i + call.length
      while (text[j] === ' ' || text[j] === '\t') j += 1
      if (text[j] === '&') j += 1
      if (identifierAt(text, j) === v) return true
    }
  }
  return false
}

const JAVA_STATEMENT_WORDS: ReadonlySet<string> = new Set(['return', 'throw', 'else', 'case', 'new', 'yield', 'assert', 'import', 'package'])

function javaEntities(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  let from = 0
  for (;;) {
    const idx = f.text.indexOf('@Entity', from)
    if (idx < 0) break
    from = idx + 7
    const cls = /class\s+([A-Z]\w*)[^{]*\{/.exec(f.text.slice(idx, idx + 2_000))
    if (!cls) continue
    const open = idx + (cls.index ?? 0) + cls[0].length - 1, body = balancedSlice(f.text, open, 60_000)
    const fields: string[] = []
    let pendingJoin: string | undefined
    for (const raw of body.split('\n')) {
      const l = raw.trim()
      if (l.length > 400) continue // bounded per-line regex work (no pathological backtracking on minified sources)
      const join = /@JoinColumn\(\s*name\s*=\s*"(\w+)"/.exec(l)
      if (join) pendingJoin = join[1]
      // Field declarations with or without an access modifier (package-private JPA fields are common).
      const decl = /^(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:private|protected|public)\s+)?(?:final\s+)?([\w<>, ?]+?)\s+(\w+)\s*(?:=[^;]*)?;/.exec(l)
      if (decl && !JAVA_STATEMENT_WORDS.has(decl[1]!.trim().split(/\s+/)[0]!)) { fields.push(decl[2]!); if (pendingJoin) fields.push(pendingJoin); pendingJoin = undefined }
    }
    out.push(modelInfo(cls[1]!, 'java', f.rel, f.text.slice(0, idx).split('\n').length, fields))
  }
  return out
}

function scanJava(ctx: ScanCtx, repoEntity: ReadonlyMap<string, string>): void {
  const text = ctx.f.text, vars = new Map<string, string>()
  for (const m of text.matchAll(/(\w+(?:Repository|Repo))\s+(\w+)\s*[;=,)]/g)) vars.set(m[2]!, repoEntity.get(m[1]!) ?? m[1]!.replace(/Repository$|Repo$/, ''))
  for (const m of text.matchAll(/(\w+)\.(findById|getById|getReferenceById|getOne|deleteById|existsById|findBy\w+|deleteBy\w+)\(/g)) {
    const entity = vars.get(m[1]!) ?? (m[1]!.endsWith('Repository') ? capitalize(m[1]!.replace(/Repository$/, '')) : undefined)
    if (!entity) continue
    const method = m[2]!, derived = method.startsWith('findBy') || method.startsWith('deleteBy')
    const names = derived ? method.replace(/^(?:find|delete)By/, '').split(/And|Or/).map(x => x.replace(/(?:IgnoreCase|In|Equals)$/, '')) : ['id']
    access(ctx, entity, method, method.startsWith('delete') ? 'delete' : 'read', m.index ?? 0, names, !derived)
  }
  for (const m of text.matchAll(/@RequestBody\s+(?:@Valid\s+|@Validated\s+)?(?:final\s+)?([A-Z]\w*)\s+\w+/g)) {
    const info = ctx.keys.models.get(m[1]!.toLowerCase())
    if (!info || info.language !== 'java') continue
    emit(ctx, 'permissive_schema_mass_assignment', info.model, m.index ?? 0, 'high', info.fkFields.filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys)), 'JPA @Entity bound directly from @RequestBody')
  }
}

// ---- adapters ---------------------------------------------------------------------------------------------------------

function collectFor(index: RepoSourceIndex, keys: SchemaTenantKeys, budgets: DataAccessObligationScanBudgets, exts: readonly string[], scan: (ctx: ScanCtx) => void, language: ObligationLanguage, style: SymbolStyle): AdapterObligationResult {
  const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
  if (keys.models.size === 0) return { obligations, sites }
  for (const f of index.files) {
    if (!exts.includes(f.ext)) continue
    const before = obligations.length
    scan(newCtx(f, keys, language, style, obligations, sites))
    if (obligations.length - before > budgets.maxSitesPerFile) obligations.splice(before + budgets.maxSitesPerFile)
  }
  return { obligations, sites }
}

export const rubyActiveRecordAdapter: OrmObligationAdapter = {
  id: 'ruby-activerecord', language: 'ruby',
  inferSchemaTenantKeys: (_repoRoot, index) => index.files.filter(f => f.ext === '.rb').flatMap(rubyModels),
  collectObligations: (_repoRoot, keys, index, budgets) => collectFor(index, keys, budgets, ['.rb'], scanRuby, 'ruby', 'rb'),
}

export const goGormAdapter: OrmObligationAdapter = {
  id: 'go-gorm', language: 'go',
  inferSchemaTenantKeys: (_repoRoot, index) => index.files.filter(f => f.ext === '.go' && f.text.includes('struct')).flatMap(goModels),
  collectObligations: (_repoRoot, keys, index, budgets) => collectFor(index, keys, budgets, ['.go'], scanGo, 'go', 'go'),
}

export const javaJpaAdapter: OrmObligationAdapter = {
  id: 'java-jpa', language: 'java',
  inferSchemaTenantKeys: (_repoRoot, index) => index.files.filter(f => (f.ext === '.java' || f.ext === '.kt') && f.text.includes('@Entity')).flatMap(javaEntities),
  collectObligations: (_repoRoot, keys, index, budgets) => {
    const repoEntity = new Map<string, string>()
    for (const f of index.files) {
      if (f.ext !== '.java' && f.ext !== '.kt') continue
      for (const m of f.text.matchAll(/interface\s+(\w+)\s+extends\s+(?:Jpa|Crud|PagingAndSorting|Mongo|ReactiveCrud|ListCrud)Repository<\s*(\w+)/g)) repoEntity.set(m[1]!, m[2]!)
    }
    return collectFor(index, keys, budgets, ['.java', '.kt'], ctx => scanJava(ctx, repoEntity), 'java', 'java')
  },
}

/** Every non-TS / non-Python polyglot adapter (Ruby, Go, Java, plus PHP / Laravel Eloquent from its own module), in registration order. */
export const POLYGLOT_ORM_ADAPTERS: readonly OrmObligationAdapter[] = [rubyActiveRecordAdapter, goGormAdapter, javaJpaAdapter, phpLaravelEloquentAdapter]

// ---- field-authority facts (restricted-field premises; framework grammar only) --------------------------------------

type Fact = FieldAuthorityFact
const fact = (model: string, field: string, marker: Fact['marker'], file: string, line: number, grammar: string): Fact =>
  ({ model, field, marker, file, line, grammar })

/** Rails `attr_readonly :a, :b`, and strong-params `permit(...)` allowlists against `db/schema.rb` columns. */
export function collectRubyFieldAuthorityFacts(files: readonly RepoSourceFile[]): Fact[] {
  const out: Fact[] = [], columns = new Map<string, string[]>()
  const permits: Array<{ model: string; names: string[]; f: string; line: number }> = []
  for (const f of files) {
    if (f.ext !== '.rb') continue
    const at = lineIndexer(f.text)
    for (const m of f.text.matchAll(/^\s*create_table\s+["':](\w+)["']?[^\n]*\n/gm)) {
      const end = f.text.indexOf('\n  end', m.index ?? 0)
      const body = f.text.slice((m.index ?? 0) + m[0].length, end < 0 ? undefined : end)
      columns.set(camelModel(singular(m[1]!)), [...body.matchAll(/^\s*t\.\w+\s+["':](\w+)/gm)].map(c => c[1]!))
    }
    for (const m of f.text.matchAll(/^\s*attr_readonly\s+([^\n]+)/gm)) {
      const cls = [...f.text.slice(0, m.index ?? 0).matchAll(/^\s*class\s+([A-Z]\w*)\s*</gm)].at(-1)?.[1]
      if (!cls) continue
      const line = at(m.index ?? 0)
      for (const s of m[1]!.matchAll(/:(\w+)/g)) out.push(fact(cls, s[1]!, 'declarative_non_editable', f.rel, line, 'attr_readonly'))
    }
    for (const m of f.text.matchAll(/params\.require\(\s*:(\w+)\s*\)\s*\.permit\(/g)) {
      const args = balancedSlice(f.text, (m.index ?? 0) + m[0].length - 1)
      const names = [...args.matchAll(/:(\w+)|(\w+):(?!:)/g)].map(x => x[1] ?? x[2]!)
      permits.push({ model: camelModel(m[1]!), names, f: f.rel, line: at(m.index ?? 0) })
    }
  }
  for (const p of permits) {
    for (const col of columns.get(p.model) ?? []) {
      if (!p.names.includes(col)) out.push(fact(p.model, col, 'declared_allowlist_exclusion', p.f, p.line, 'permit'))
    }
  }
  return out
}

/** GORM field permission / auto-time tags: `<-:create`, `<-:false`, read-only `->`, `autoCreateTime`, `autoUpdateTime`. */
export function collectGoFieldAuthorityFacts(files: readonly RepoSourceFile[], onTruncated?: FieldAuthorityTruncationSink): Fact[] {
  const out: Fact[] = []
  for (const f of files) {
    if (f.ext !== '.go' || !f.text.includes('gorm:')) continue
    const at = lineIndexer(f.text)
    for (const m of f.text.matchAll(/type\s+([A-Z]\w*)\s+struct\s*\{/g)) {
      const open = (m.index ?? 0) + m[0].length - 1, body = declarationBody(f.text, open, onTruncated)
      for (const fm of body.matchAll(/^\s*([A-Z]\w*)\s+[^\n`]*`[^`\n]*gorm:"([^"]*)"/gm)) {
        const parts = fm[2]!.split(';').map(x => x.trim())
        const readOnly = parts.includes('->') && !parts.some(x => x === '<-' || x.startsWith('<-:'))
        const tag = parts.find(x => x === '<-:create' || x === '<-:false' || x.startsWith('autoCreateTime')
          || x.startsWith('autoUpdateTime'))
        const grammar = tag ?? (readOnly ? '->' : undefined)
        if (grammar) out.push(fact(m[1]!, fm[1]!, 'declarative_non_editable', f.rel, at(open + 1 + (fm.index ?? 0)), grammar))
      }
    }
  }
  return out
}

/** JPA / Hibernate non-updatable columns: `@Column(updatable = false)`, `@Generated`, `@CreationTimestamp`, `@Version`. */
const JPA_MANAGED_RE = /@(?:Column\([^)]*\bupdatable\s*=\s*false|Generated\b|CreationTimestamp\b|UpdateTimestamp\b|Version\b)/
export function collectJavaFieldAuthorityFacts(files: readonly RepoSourceFile[], onTruncated?: FieldAuthorityTruncationSink): Fact[] {
  const out: Fact[] = []
  for (const f of files) {
    if ((f.ext !== '.java' && f.ext !== '.kt') || !f.text.includes('@Entity')) continue
    const lines = f.text.split('\n')
    let model: string | undefined, pending: string | undefined
    for (let i = 0; i < lines.length; i += 1) {
      const l = lines[i]!.trim()
      if (l.length > FIELD_AUTHORITY_SCAN_BUDGETS.maxEntityLineChars) {
        onTruncated?.('entity_line_chars') // the line's field / marker are unread (fail closed)
        continue
      }
      const cls = /\bclass\s+([A-Z]\w*)/.exec(l)
      if (cls) { model = cls[1]; pending = undefined; continue }
      const marker = JPA_MANAGED_RE.exec(l)?.[0]
      if (marker) pending = marker.startsWith('@Column') ? 'updatable = false' : marker
      const decl = /(?:(?:private|protected|public)\s+)?(?:final\s+)?([\w<>, ?]+?)\s+(\w+)\s*(?:=[^;]*)?;\s*$/.exec(l)
        ?? /^(?:val|var)\s+(\w+)\s*:/.exec(l)
      if (!decl || !pending || !model) continue
      out.push(fact(model, decl[2] ?? decl[1]!, 'declarative_non_editable', f.rel, i + 1, pending))
      pending = undefined
    }
  }
  return out
}
