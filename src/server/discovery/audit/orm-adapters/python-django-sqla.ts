/**
 * v10 Python ORM obligation adapter: Django (`models.Model`, `Model.objects.get/filter/...`, `get_object_or_404`,
 * DRF / ModelForm `fields = "__all__"`), SQLAlchemy / SQLModel / Flask-SQLAlchemy (`Column` / `mapped_column` /
 * `ForeignKey`, `session.get`, `query(...).filter_by/filter`, `select(...).where`), and Pydantic permissive models
 * (`extra="allow"`) spread into ORM writes. Line / balanced-bracket lexical analysis only (no import, no eval).
 */
import { FIELD_AUTHORITY_SCAN_BUDGETS, type DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  balancedSlice, enclosingSymbolAt, fieldStem, hasIdPredicate, hasPostFetchTenantCheck, identifierAt, isFkLikeField,
  isRawRequestPayload, isSecondaryFkStem, lineIndexer, memberNamesOf, obligationId, tenantFieldNames, tenantStemOf,
  tenantStemsOfNames, verifiedSecondaryReference, wordOccurrences, type AdapterObligationResult, type DataAccessObligation,
  type OrmAccessSite, type OrmObligationAdapter, type RepoSourceFile, type RepoSourceIndex, type SchemaTenantKeys,
  type TenantModelInfo
} from '../data-access-obligations.ts'
import type { FieldAuthorityFact, FieldAuthorityTruncationSink } from '../restricted-field-premises.ts'

type Op = OrmAccessSite['op']
const MODEL_PARENT_TOKENS: readonly string[] = ['models.Model', 'Model', 'Base', 'DeclarativeBase', 'SQLModel', 'db.Model', 'TimeStampedModel', 'AbstractBaseUser']
const FK_CALLS: readonly string[] = ['ForeignKey(', 'OneToOneField(', 'ParentalKey(']
const FIELD_CALL_PREFIXES: readonly string[] = ['models.', 'Column(', 'db.Column(', 'mapped_column(', 'Field(', 'relationship(', 'db.relationship(', 'ForeignKey(', 'OneToOneField(', 'ManyToManyField(']
const DJANGO_OPS: Readonly<Record<string, Op>> = {
  get: 'read', filter: 'read', exclude: 'read', first: 'read', update: 'write', delete: 'delete', get_or_create: 'write', update_or_create: 'write', create: 'write',
}
const CALLER_PY_TOKENS: readonly string[] = ['request.data', 'request.POST', 'request.json', 'request.get_json', 'request.form', 'payload.', 'body.', 'data[', 'data.get(', 'validated_data', 'params[', 'params.get(', 'kwargs[', 'dto.', 'schema.']
const SESSION_PY_TOKENS: readonly string[] = ['request.user', 'current_user', 'g.user', 'self.request.user', 'user.organization', 'request.tenant', 'request.org', 'auth.']

/** `name=` keyword arguments (never `==`) in a call-argument text, any depth. */
function kwargNames(args: string): string[] {
  const out: string[] = []
  for (const m of args.matchAll(/(?<![\w.=!<>])([A-Za-z_]\w*)\s*=(?!=)/g)) out.push(m[1]!)
  return out
}

function kwargValue(args: string, name: string): string | undefined {
  for (const i of wordOccurrences(args, name)) {
    let j = i + name.length
    while (args[j] === ' ' || args[j] === '\t') j += 1
    if (args[j] !== '=' || args[j + 1] === '=') continue
    j += 1
    let end = j
    while (end < args.length && args[end] !== ',' && args[end] !== ')' && args[end] !== '\n') end += 1
    const v = args.slice(j, end).trim()
    return v || undefined
  }
  return undefined
}

/** Parameter / attribute names annotated with `typeName` (`payload: SurveyPatch`), literal scan. */
function annotatedNames(text: string, typeName: string): string[] {
  const out: string[] = []
  for (const i of wordOccurrences(text, typeName)) {
    let j = i - 1
    while (j >= 0 && (text[j] === ' ' || text[j] === '\t')) j -= 1
    if (text[j] !== ':') continue
    j -= 1
    while (j >= 0 && (text[j] === ' ' || text[j] === '\t')) j -= 1
    let k = j
    while (k >= 0 && /[\w]/.test(text[k]!)) k -= 1
    const id = identifierAt(text, k + 1)
    if (id && k + 1 + id.length === j + 1) out.push(id)
  }
  return out
}

const pyIndent = (line: string): number => line.length - line.trimStart().length

/** Indented body lines of the block opened at `start` (0-based), stopping at the first dedent (`onCap`: `max` hit first). */
function blockLines(lines: readonly string[], start: number, max = 400, onCap?: () => void): Array<{ text: string; index: number }> {
  const base = pyIndent(lines[start] ?? ''), out: Array<{ text: string; index: number }> = []
  for (let i = start + 1; i < lines.length; i += 1) {
    if (i - start > max) { onCap?.(); break }
    const l = lines[i]!
    if (l.trim() === '' || l.trim().startsWith('#')) continue
    if (pyIndent(l) <= base) break
    out.push({ text: l, index: i })
  }
  return out
}

function pythonModels(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = [], lines = f.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i]!.trim()
    if (!t.startsWith('class ') || !t.endsWith(':')) continue
    const paren = t.indexOf('(')
    if (paren < 0) continue
    const parents = t.slice(paren + 1, t.lastIndexOf(')'))
    if (!MODEL_PARENT_TOKENS.some(p => parents.split(',').map(x => x.trim().split('[')[0]).includes(p)) || parents.includes('BaseModel')) continue
    const name = t.slice(6, paren).trim(), fields: string[] = []
    for (const { text } of blockLines(lines, i)) {
      const m = /^\s+([A-Za-z_]\w*)\s*(?::\s*[^=]+)?=\s*(.+)$/.exec(text)
      if (!m || !FIELD_CALL_PREFIXES.some(p => m[2]!.startsWith(p) || m[2]!.includes(`(${p}`) || m[2]!.includes(` ${p}`))) continue
      const isFk = FK_CALLS.some(c => m[2]!.includes(c)) || m[2]!.includes('foreign_key=')
      fields.push(isFk && !isFkLikeField(m[1]!) ? `${m[1]}_id` : m[1]!)
    }
    const tenantKeys = [...new Set(fields.map(x => (isFkLikeField(x) ? tenantStemOf(x) : undefined)).filter((s): s is string => !!s))]
    out.push({ model: name, language: 'python', file: f.rel, line: i + 1, tenantKeys, fkFields: fields.filter(isFkLikeField) })
  }
  return out
}

interface PyCtx {
  readonly f: RepoSourceFile; readonly lines: readonly string[]; readonly at: (i: number) => number; readonly keys: SchemaTenantKeys
  readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]
}

function lookupObligation(ctx: PyCtx, model: string, op: string, opKind: Op, idx: number, names: readonly string[], pkOnly: boolean): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  if (!info) return
  const line = ctx.at(idx), sym = enclosingSymbolAt(ctx.lines, line, 'py'), stems = tenantStemsOfNames(names)
  ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: 'python', tenantPredicates: stems })
  const pinned = pkOnly || hasIdPredicate(names)
  if (info.tenantKeys.length === 0 || stems.length > 0 || !pinned || (opKind === 'read' && op !== 'get' && op !== 'first' && !pkOnly)) return
  if (hasPostFetchTenantCheck(ctx.lines, sym.line, line)) return
  ctx.obligations.push({
    id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'python', kind: 'unscoped_entity_lookup', model: info.model, file: ctx.f.rel, line,
    enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
    summary: `${op} on tenant-scoped ${info.model} by primary key in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} filter`.slice(0, 220),
  })
}

/** `Model.objects.<op>(...)[.<op>(...)]*` chains + `get_object_or_404(Model, ...)`. */
function scanDjango(ctx: PyCtx): void {
  const text = ctx.f.text
  for (const m of text.matchAll(/(?<![\w.])([A-Z]\w*)\.objects(?=\.)/g)) {
    // Walk the `.op(args)` chain with balanced slices (bounded hops; no backtracking regex over call bodies).
    let pos = (m.index ?? 0) + m[1]!.length + '.objects'.length, names: string[] = [], lastOp = 'filter', firstArgs = ''
    for (let hops = 0; hops < 8 && text[pos] === '.'; hops += 1) {
      const op = /^\.(\w+)\(/.exec(text.slice(pos, pos + 40))
      if (!op) break
      const open = pos + op[0].length - 1, args = balancedSlice(text, open)
      names = [...names, ...kwargNames(args)]; lastOp = op[1]!; if (hops === 0) firstArgs = args
      pos = open + args.length + 2
    }
    const opKind = DJANGO_OPS[lastOp] ?? 'read'
    if (lastOp === 'create' || lastOp === 'get_or_create' || lastOp === 'update_or_create') writeBindings(ctx, m[1]!, lastOp, m.index ?? 0, firstArgs)
    else lookupObligation(ctx, m[1]!, lastOp, opKind, m.index ?? 0, names, false)
  }
  for (const m of text.matchAll(/get_object_or_404\(\s*([A-Z]\w*)\s*,/g)) {
    const args = balancedSlice(text, (m.index ?? 0) + 'get_object_or_404'.length)
    lookupObligation(ctx, m[1]!, 'get', 'read', m.index ?? 0, kwargNames(args), false)
  }
}

/** SQLAlchemy `session.get(Model, id)`, `query(Model)...filter_by/filter`, `select(Model).where(...)`. */
function scanSqlAlchemy(ctx: PyCtx): void {
  const text = ctx.f.text
  for (const m of text.matchAll(/\.get\(\s*([A-Z]\w*)\s*,/g)) lookupObligation(ctx, m[1]!, 'session.get', 'read', m.index ?? 0, [], true)
  for (const m of text.matchAll(/(?:query|select|update|delete)\(\s*([A-Z]\w*)\s*\)/g)) {
    const start = m.index ?? 0, model = m[1]!
    let end = text.indexOf('\n', start)
    for (let hops = 0; hops < 12 && end > 0 && (text[end - 1] === '\\' || text[end - 1] === '(' || text[end - 1] === ',' || text.slice(end + 1, end + 160).trimStart().startsWith('.')); hops += 1) end = text.indexOf('\n', end + 1)
    const stmt = text.slice(start, end < 0 ? undefined : end)
    const attrs = memberNamesOf(stmt, model)
    const names = [...kwargNames(stmt), ...attrs], verb = stmt.slice(0, stmt.indexOf('('))
    const opKind: Op = verb.endsWith('delete') || stmt.includes('.delete(') ? 'delete' : verb.endsWith('update') || stmt.includes('.update(') ? 'write' : 'read'
    if (names.length === 0 && !stmt.includes('.get(')) continue
    lookupObligation(ctx, model, stmt.includes('.get(') ? 'query.get' : opKind === 'read' ? 'first' : opKind, opKind, start, names, stmt.includes('.get('))
  }
}

function writeBindings(ctx: PyCtx, model: string, op: string, idx: number, args: string): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  const line = ctx.at(idx), sym = enclosingSymbolAt(ctx.lines, line, 'py')
  const windowText = ctx.lines.slice(Math.max(0, sym.line - 1), line).join('\n')
  const flagged: string[] = []
  for (const name of kwargNames(args)) {
    const stem = fieldStem(name), value = kwargValue(args, name) ?? ''
    if (!isSecondaryFkStem(stem, ctx.keys) || SESSION_PY_TOKENS.some(t => value.includes(t))) continue
    if (CALLER_PY_TOKENS.some(t => value.includes(t)) && !verifiedSecondaryReference(windowText, stem, name)) flagged.push(name)
  }
  const label = info?.model ?? model
  if (flagged.length > 0) {
    ctx.obligations.push({
      id: obligationId('unverified_secondary_fk_binding', ctx.f.rel, line, label), language: 'python', kind: 'unverified_secondary_fk_binding', model: label, file: ctx.f.rel, line,
      enclosingSymbol: sym.name, missingPredicates: [], secondaryFkFields: flagged.slice(0, 6), severityHint: 'high',
      summary: `${label}.${op} in ${sym.name} binds caller-supplied ${flagged.slice(0, 3).join(', ')} without verifying tenant ownership`.slice(0, 220),
    })
  }
  const spread = /\*\*\s*([\w.]+(?:\(\))?)/.exec(args)?.[1]
  if (spread && (isRawRequestPayload(spread) || spread.startsWith('request.'))) massAssignment(ctx, label, line, sym.name, 'raw request payload', 'high', info)
}

function massAssignment(ctx: PyCtx, model: string, line: number, symbol: string, what: string, severity: DataAccessObligation['severityHint'], info?: TenantModelInfo): void {
  const secondary = (info?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
  ctx.obligations.push({
    id: obligationId('permissive_schema_mass_assignment', ctx.f.rel, line, model), language: 'python', kind: 'permissive_schema_mass_assignment', model, file: ctx.f.rel, line,
    enclosingSymbol: symbol, missingPredicates: [], secondaryFkFields: secondary.slice(0, 6), severityHint: severity,
    summary: `${what} flows into a ${model} write in ${symbol}${secondary.length ? ` (bindable FKs: ${secondary.slice(0, 3).join(', ')})` : ''}`.slice(0, 220),
  })
}

/** Pydantic `extra="allow"` payloads spread into ORM writes, DRF / ModelForm `fields = "__all__"`, model constructors. */
function scanPermissive(ctx: PyCtx): void {
  const { lines } = ctx, loose = new Set<string>()
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i]!.trim()
    if (t.startsWith('class ') && (t.includes('BaseModel') || t.includes('Schema)'))) {
      const body = blockLines(lines, i, 120).map(b => b.text).join('\n')
      if (/extra\s*=\s*(?:["']allow["']|Extra\.allow)/.test(body) || t.includes('extra="allow"') || t.includes("extra='allow'")) loose.add(t.slice(6, t.indexOf('(')).trim())
    }
    if ((t.startsWith('fields = "__all__"') || t.startsWith("fields = '__all__'") || t.startsWith('fields="__all__"')) && i > 0) {
      const meta = lines.slice(Math.max(0, i - 8), i + 8).join('\n'), model = /model\s*=\s*([A-Z]\w*)/.exec(meta)?.[1] ?? 'Model'
      massAssignment(ctx, model, i + 1, enclosingSymbolAt(lines, i + 1, 'py').name === '(module)' ? 'Meta' : enclosingSymbolAt(lines, i + 1, 'py').name, 'serializer / form exposing fields="__all__"', 'medium', ctx.keys.models.get(model.toLowerCase()))
    }
  }
  const tainted = new Set<string>()
  for (const name of loose) for (const id of annotatedNames(ctx.f.text, name)) tainted.add(id)
  if (tainted.size === 0) return
  for (const m of ctx.f.text.matchAll(/\*\*\s*([A-Za-z_]\w*)\.(?:dict|model_dump)\(\)/g)) {
    if (!tainted.has(m[1]!)) continue
    const line = ctx.at(m.index ?? 0), stmt = lines[line - 1] ?? '', model = /([A-Z]\w*)(?:\.objects\.\w+)?\(/.exec(stmt)?.[1] ?? 'Model'
    massAssignment(ctx, ctx.keys.models.get(model.toLowerCase())?.model ?? model, line, enclosingSymbolAt(lines, line, 'py').name, 'extra="allow" Pydantic payload', 'medium', ctx.keys.models.get(model.toLowerCase()))
  }
  for (const m of ctx.f.text.matchAll(/for\s+\w+\s*,\s*\w+\s+in\s+([A-Za-z_]\w*)\.(?:dict|model_dump)\(\)\.items\(\)\s*:\s*\n?\s*setattr\(\s*([A-Za-z_]\w*)/g)) {
    if (!tainted.has(m[1]!)) continue
    const line = ctx.at(m.index ?? 0)
    massAssignment(ctx, m[2]!, line, enclosingSymbolAt(lines, line, 'py').name, 'extra="allow" Pydantic payload (setattr loop)', 'medium')
  }
}

export const pythonDjangoSqlaAdapter: OrmObligationAdapter = {
  id: 'python-django-sqlalchemy',
  language: 'python',
  inferSchemaTenantKeys(_repoRoot: string, index: RepoSourceIndex): readonly TenantModelInfo[] {
    return index.files.filter(f => f.ext === '.py' && f.text.includes('class ')).flatMap(pythonModels)
  },
  collectObligations(_repoRoot: string, keys: SchemaTenantKeys, index: RepoSourceIndex, budgets: DataAccessObligationScanBudgets): AdapterObligationResult {
    const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
    for (const f of index.files) {
      if (f.ext !== '.py') continue
      const before = obligations.length, ctx: PyCtx = { f, lines: f.text.split('\n'), at: lineIndexer(f.text), keys, obligations, sites }
      if (keys.models.size > 0 && (f.text.includes('.objects') || f.text.includes('get_object_or_404'))) scanDjango(ctx)
      if (keys.models.size > 0 && (f.text.includes('session') || f.text.includes('query(') || f.text.includes('select('))) scanSqlAlchemy(ctx)
      for (const m of f.text.matchAll(/(?<![\w.])([A-Z]\w*)\((?=[^)]*\*\*)/g)) {
        if (keys.models.has(m[1]!.toLowerCase())) writeBindings(ctx, m[1]!, 'construct', m.index ?? 0, balancedSlice(f.text, (m.index ?? 0) + m[1]!.length))
      }
      if (f.text.includes('extra') || f.text.includes('__all__')) scanPermissive(ctx)
      if (obligations.length - before > budgets.maxSitesPerFile) obligations.splice(before + budgets.maxSitesPerFile)
    }
    return { obligations, sites }
  },
}

// ---- field-authority facts (restricted-field premises; framework grammar only) --------------------------------------

/** Declarative non-editable Django model / DRF serializer field kwargs. */
const PY_NON_EDITABLE_RE = /\b(?:editable\s*=\s*False|auto_now(?:_add)?\s*=\s*True|read_only\s*=\s*True)\b/
const PY_FIELD_DEF_RE = /^([ \t]+)([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*[\w.]*(?:Field|Column|column|Key)\(/gm
const PY_META_LIST_RE = /^[ \t]+(read_only_fields|exclude|fields)\s*=\s*[[(]/gm
/** Django ORM aggregate / expression calls whose `.update(field=...)` value is recomputed from persisted state. */
const PY_AGGREGATE_CALLS: ReadonlySet<string> = new Set(['F', 'Count', 'Sum', 'Avg', 'Max', 'Min', 'Subquery', 'Coalesce'])

interface PyClass { readonly name: string; readonly parents: string; readonly line: number; readonly indent: number }
/** Enclosing class header of `line` (through a `Meta` block; through `def` bodies only when `throughDefs`). */
function pyClassAt(lines: readonly string[], line: number, throughDefs = false): PyClass | undefined {
  let threshold = pyIndent(lines[line - 1] ?? '')
  for (let i = line - 2; i >= 0; i -= 1) {
    const l = lines[i]!, t = l.trim(), ind = pyIndent(l)
    if (!t || t.startsWith('#') || ind >= threshold) continue
    const m = /^class\s+([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?\s*:/.exec(t)
    if (m && m[1] !== 'Meta') return { name: m[1]!, parents: m[2] ?? '', line: i + 1, indent: ind }
    if (!m && !(throughDefs && /^(?:async\s+)?def\s/.test(t))) return undefined
    threshold = ind
  }
  return undefined
}
const isPyModelClass = (c: PyClass): boolean =>
  MODEL_PARENT_TOKENS.some(p => c.parents.split(',').map(x => x.trim()).includes(p)) && !c.parents.includes('BaseModel')
const quotedNames = (s: string): string[] => [...s.matchAll(/["']([A-Za-z_]\w*)["']/g)].map(m => m[1]!)

/** `model = X` inside the serializer / form class body opened at `cls` (unbound past the block-line cap: reported). */
function serializerModel(lines: readonly string[], cls: PyClass, onTruncated?: FieldAuthorityTruncationSink): string | undefined {
  let capped = false
  const block = blockLines(lines, cls.line - 1, FIELD_AUTHORITY_SCAN_BUDGETS.maxSerializerBlockLines, () => { capped = true })
  for (const { text } of block) {
    const m = /^\s+model\s*=\s*([A-Z]\w*)\s*$/.exec(text)
    if (m) return m[1]
  }
  if (capped) onTruncated?.('serializer_block_lines')
  return undefined
}

/** Django / DRF field-authority facts: declarative non-editable markers, Meta allow / deny lists, aggregate recomputes. */
export function collectDjangoFieldAuthorityFacts(
  files: readonly RepoSourceFile[], onTruncated?: FieldAuthorityTruncationSink,
): FieldAuthorityFact[] {
  const out: FieldAuthorityFact[] = [], modelFields = new Map<string, Set<string>>()
  const metaLists: Array<{ kind: string; model: string; names: string[]; file: string; line: number }> = []
  for (const f of files) {
    if (f.ext !== '.py') continue
    const lines = f.text.split('\n'), at = lineIndexer(f.text)
    for (const m of f.text.matchAll(PY_FIELD_DEF_RE)) {
      const line = at(m.index ?? 0), cls = pyClassAt(lines, line)
      if (!cls) continue
      const args = balancedSlice(f.text, (m.index ?? 0) + m[0].length - 1)
      const model = isPyModelClass(cls) ? cls.name : serializerModel(lines, cls, onTruncated)
      if (isPyModelClass(cls)) modelFields.set(cls.name, (modelFields.get(cls.name) ?? new Set()).add(m[2]!))
      const marker = PY_NON_EDITABLE_RE.exec(args)?.[0]
      if (!model || !marker) continue
      out.push({ model, field: m[2]!, marker: 'declarative_non_editable', file: f.rel, line, grammar: marker })
    }
    for (const m of f.text.matchAll(PY_META_LIST_RE)) {
      const line = at(m.index ?? 0), cls = pyClassAt(lines, line), model = cls ? serializerModel(lines, cls, onTruncated) : undefined
      if (!model) continue
      const names = quotedNames(balancedSlice(f.text, (m.index ?? 0) + m[0].length - 1))
      metaLists.push({ kind: m[1]!, model, names, file: f.rel, line })
    }
    for (const m of f.text.matchAll(/(?<![\w.])([A-Z]\w*)\.objects\.[^\n]*?\.update\(/g)) {
      const args = balancedSlice(f.text, (m.index ?? 0) + m[0].length - 1), line = at(m.index ?? 0)
      for (const kw of kwargNames(args)) {
        const call = /^([A-Za-z_]\w*)\(/.exec(kwargValue(args, kw) ?? '')?.[1]
        if (!call || !PY_AGGREGATE_CALLS.has(call)) continue
        out.push({ model: m[1]!, field: kw, marker: 'derived_recompute', file: f.rel, line, grammar: `${call}()` })
      }
    }
    for (const m of f.text.matchAll(/^[ \t]+self\.([A-Za-z_]\w*)\s*=\s*([^\n]+)$/gm)) {
      const line = at(m.index ?? 0), cls = pyClassAt(lines, line, true), rhs = m[2]!
      const derived = rhs.includes('.aggregate(') || rhs.endsWith('.count()') || /\b(?:Count|Sum)\(/.test(rhs)
      if (!cls || !isPyModelClass(cls) || !derived) continue
      out.push({ model: cls.name, field: m[1]!, marker: 'derived_recompute', file: f.rel, line, grammar: 'aggregate' })
    }
  }
  for (const l of metaLists) {
    const fact = (field: string, marker: FieldAuthorityFact['marker']): FieldAuthorityFact =>
      ({ model: l.model, field, marker, file: l.file, line: l.line, grammar: l.kind })
    if (l.kind === 'read_only_fields') out.push(...l.names.map(n => fact(n, 'declarative_non_editable')))
    else if (l.kind === 'exclude') out.push(...l.names.map(n => fact(n, 'declared_denylist')))
    else if (l.names.length > 0) {
      const declared = [...(modelFields.get(l.model) ?? [])]
      out.push(...declared.filter(n => !l.names.includes(n)).map(n => fact(n, 'declared_allowlist_exclusion')))
    }
  }
  return out
}
