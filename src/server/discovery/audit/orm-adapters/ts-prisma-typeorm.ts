/**
 * v10 TypeScript / JavaScript ORM obligation adapter: Prisma (`schema.prisma` + `prisma.<model>.<op>()`), TypeORM
 * (`@Entity` classes + `Repository<T>` / `getRepository(T)` calls), and Drizzle (`pgTable` / `mysqlTable` /
 * `sqliteTable` + `.where()` chains), plus Zod loose-schema (`z.looseObject`, `.passthrough()`, `.catchall()`) and
 * raw request-body mass-assignment into ORM writes. Lexical + balanced-bracket analysis only (no eval, no typechecker).
 */
import ts from 'typescript'
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  balancedSlice, enclosingJsDeclaration, enclosingSymbolAt, fieldStem, identifiersIn,
  hasIdPredicate, hasPostFetchTenantCheck, isFkLikeField, isRawRequestPayload,
  isSecondaryFkStem, lineIndexer, memberNamesOf, obligationId, tenantFieldNames, tenantStemOf, tenantStemsOfNames,
  verifiedSecondaryReference, type AdapterObligationResult, type DataAccessObligation, type OrmAccessSite,
  type OrmObligationAdapter, type RepoSourceFile, type RepoSourceIndex, type SchemaTenantKeys, type TenantModelInfo
} from '../data-access-obligations.ts'
import { declarationBody, type FieldAuthorityFact, type FieldAuthorityTruncationSink } from '../restricted-field-premises.ts'

const JS_EXTS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'])
const PRISMA_SCALARS: ReadonlySet<string> = new Set(['String', 'Int', 'BigInt', 'Float', 'Decimal', 'Boolean', 'DateTime', 'Json', 'Bytes', 'Unsupported'])
type Op = OrmAccessSite['op']
const PRISMA_OPS: Readonly<Record<string, Op>> = {
  findUnique: 'read', findUniqueOrThrow: 'read', findFirst: 'read', findFirstOrThrow: 'read', findMany: 'read', count: 'read', aggregate: 'read',
  update: 'write', updateMany: 'write', upsert: 'write', create: 'write', createMany: 'write', delete: 'delete', deleteMany: 'delete',
}
const PK_OPS: ReadonlySet<string> = new Set(['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow', 'update', 'upsert', 'delete', 'findOne', 'findOneBy', 'findOneOrFail', 'findOneByOrFail', 'softDelete', 'remove'])
const WRITE_OPS: ReadonlySet<string> = new Set(['create', 'createMany', 'update', 'updateMany', 'upsert'])
const TYPEORM_OPS: Readonly<Record<string, Op>> = {
  findOne: 'read', findOneBy: 'read', findOneOrFail: 'read', findOneByOrFail: 'read', findBy: 'read', find: 'read',
  update: 'write', save: 'write', delete: 'delete', softDelete: 'delete', remove: 'delete',
}
const SESSION_VALUE_TOKENS: readonly string[] = ['session', 'ctx.user', 'ctx.auth', 'auth.', 'currentuser', 'req.user', 'request.user', 'locals.user', 'principal', 'claims', 'viewer']
const CALLER_VALUE_TOKENS: readonly string[] = ['input', 'body', 'args', 'params', 'payload', 'dto', 'data', 'values', 'form', 'query', 'variables']

const isIdentChar = (c: string | undefined): boolean => !!c && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '$')

/** Identifier immediately before `end` (exclusive) in `text`. */
function identBefore(text: string, end: number): { name: string; start: number } | undefined {
  let i = end
  while (i > 0 && isIdentChar(text[i - 1])) i -= 1
  return i < end ? { name: text.slice(i, end), start: i } : undefined
}

/** Object-literal keys at any depth (`{ id, organizationId: x, env: { projectId } }` -> id, organizationId, env, projectId); values excluded. */
export function objectLiteralKeys(text: string): string[] {
  const out: string[] = []
  // Slice edges behave like the braces `balancedSlice` stripped (`' id, orgId '` keeps both shorthand keys).
  const prevSig = (i: number): string => { for (let j = i - 1; j >= 0; j -= 1) { const c = text[j]!; if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') return c } return '{' }
  const nextSig = (i: number): string => { for (let j = i; j < text.length; j += 1) { const c = text[j]!; if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') return c } return '}' }
  let quote: string | undefined
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue }
    if (!isIdentChar(ch) || isIdentChar(text[i - 1]) || (ch >= '0' && ch <= '9')) continue
    let j = i
    while (isIdentChar(text[j])) j += 1
    const name = text.slice(i, j), before = prevSig(i), after = nextSig(j)
    const rest = text.slice(j).trimStart()
    if (before !== '.' && before !== '?' && after === ':' && !rest.startsWith('::')) out.push(name)
    else if ((before === '{' || before === ',') && (after === ',' || after === '}')) out.push(name)
    i = j - 1
  }
  return out
}

/** Value of a top-level `key:` inside an object-literal text (`{` slice or bare expression up to `,`/`}`). */
function propValue(objText: string, key: string): { kind: 'object'; text: string } | { kind: 'expr'; text: string } | undefined {
  let from = 0
  for (;;) {
    const idx = objText.indexOf(key, from)
    if (idx < 0) return undefined
    from = idx + key.length
    if (isIdentChar(objText[idx - 1]) || isIdentChar(objText[idx + key.length])) continue
    const rest = objText.slice(idx + key.length).trimStart()
    if (!rest.startsWith(':')) {
      if (rest.startsWith(',') || rest.startsWith('}') || rest === '') return { kind: 'expr', text: key }
      continue
    }
    const valStart = objText.indexOf(':', idx + key.length) + 1
    let s = valStart
    while (s < objText.length && /\s/.test(objText[s]!)) s += 1
    if (objText[s] === '{') return { kind: 'object', text: balancedSlice(objText, s) }
    let depth = 0, e = s
    for (; e < objText.length; e += 1) { const c = objText[e]!; if (c === '(' || c === '[' || c === '{') depth += 1; else if (c === ')' || c === ']' || c === '}') { if (depth === 0) break; depth -= 1 } else if (c === ',' && depth === 0) break }
    return { kind: 'expr', text: objText.slice(s, e).trim() }
  }
}

// ---- schema inference ----------------------------------------------------------------------------------------------

function tenantModel(model: string, file: string, line: number, fields: readonly string[]): TenantModelInfo {
  const tenantKeys = [...new Set(fields.map(f => (isFkLikeField(f) || TENANT_RELATION(f)) ? tenantStemOf(f) : undefined).filter((s): s is string => !!s))]
  return { model, language: 'typescript', file, line, tenantKeys, fkFields: fields.filter(isFkLikeField) }
}
const TENANT_RELATION = (f: string): boolean => tenantStemOf(f) === f.toLowerCase()

function prismaModels(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = [], lines = f.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i]!.trim()
    if (!t.startsWith('model ') || !t.endsWith('{')) continue
    const name = t.slice(6, -1).trim(), fields: string[] = []
    for (let j = i + 1; j < lines.length && !lines[j]!.trim().startsWith('}'); j += 1) {
      const parts = lines[j]!.trim().split(/\s+/)
      if (parts.length < 2 || parts[0]!.startsWith('@@') || parts[0]!.startsWith('//')) continue
      const type = parts[1]!.replace('?', '').replace('[]', '')
      // Relation fields (`organization Organization @relation(...)`) count as tenant relations; scalars by name.
      if (PRISMA_SCALARS.has(type) || TENANT_RELATION(parts[0]!)) fields.push(parts[0]!)
    }
    out.push(tenantModel(name, f.rel, i + 1, fields))
  }
  return out
}

function typeormEntities(f: RepoSourceFile, at: (i: number) => number): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  let from = 0
  for (;;) {
    const idx = f.text.indexOf('@Entity(', from)
    if (idx < 0) break
    from = idx + 8
    const cls = f.text.indexOf('class ', idx), open = cls >= 0 ? f.text.indexOf('{', cls) : -1
    if (cls < 0 || open < 0) continue
    const name = f.text.slice(cls + 6).trim().split(/[\s{<]/)[0] ?? ''
    const fields: string[] = []
    for (const raw of balancedSlice(f.text, open, 40_000).split('\n')) {
      let t = raw.trim()
      while (t.startsWith('@')) { const p = t.indexOf('('); if (p < 0) { t = ''; break } const body = balancedSlice(t, p); t = t.slice(p + body.length + 2).trim() }
      const m = /^(?:public\s+|private\s+|readonly\s+)*([A-Za-z_$][\w$]*)[!?]?\s*:/.exec(t)
      if (m) fields.push(m[1]!)
    }
    if (name) out.push(tenantModel(name, f.rel, at(cls), fields))
  }
  return out
}

const DRIZZLE_TABLE_RE = /(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:pgTable|mysqlTable|sqliteTable)\(\s*['"`]([\w.]+)['"`]\s*,\s*\{/g

function drizzleTables(f: RepoSourceFile, at: (i: number) => number): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const m of f.text.matchAll(DRIZZLE_TABLE_RE)) {
    const open = (m.index ?? 0) + m[0].length - 1
    const keys = objectLiteralKeys(balancedSlice(f.text, open, 20_000)).filter(k => k !== k.toUpperCase())
    out.push(tenantModel(m[1]!, f.rel, at(m.index ?? 0), keys))
    if (m[2] !== m[1]) out.push(tenantModel(m[2]!, f.rel, at(m.index ?? 0), keys))
  }
  return out
}

// ---- usage scanning ------------------------------------------------------------------------------------------------

interface FileCtx {
  readonly f: RepoSourceFile; readonly lines: readonly string[]; readonly at: (i: number) => number; readonly keys: SchemaTenantKeys
  readonly looseNames: ReadonlySet<string>; readonly tainted: ReadonlySet<string>
  readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]; readonly budgets: DataAccessObligationScanBudgets
}

function looseSchemaFacts(text: string): { looseNames: Set<string>; tainted: Set<string> } {
  const looseNames = new Set<string>(), tainted = new Set<string>()
  for (const m of text.matchAll(/(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*z\.(looseObject|object|strictObject)\(/g)) {
    const open = (m.index ?? 0) + m[0].length - 1, body = balancedSlice(text, open, 20_000), tail = text.slice(open + body.length + 2, open + body.length + 40)
    if (m[2] === 'looseObject' || tail.startsWith('.passthrough(') || tail.startsWith('.catchall(')) looseNames.add(m[1]!)
  }
  for (const m of text.matchAll(/(?:const|let)\s+(?:\{\s*data\s*:\s*)?([A-Za-z_$][\w$]*)\s*\}?\s*=\s*(?:await\s+)?([A-Za-z_$][\w$]*)\.(?:parse|parseAsync|safeParse|safeParseAsync)\(/g)) {
    if (looseNames.has(m[2]!)) tainted.add(m[1]!)
  }
  const inlineLoose = text.includes('.input(z.looseObject(') || /\.input\(z\.object\([\s\S]{0,2000}?\)\.passthrough\(\)\)/.test(text)
  if (inlineLoose || [...looseNames].some(n => text.includes(`.input(${n})`))) tainted.add('input')
  return { looseNames, tainted }
}

function emitAccess(ctx: FileCtx, model: string, op: string, opKind: Op, callIdx: number, argText: string, whereText: string | undefined): void {
  if (ctx.sites.length >= ctx.budgets.maxSitesPerFile * 50) return
  const info = ctx.keys.models.get(model.toLowerCase()), line = ctx.at(callIdx), sym = enclosingSymbolAt(ctx.lines, line, 'js')
  if (whereText !== undefined) {
    const names = objectLiteralKeys(whereText), stems = tenantStemsOfNames(names)
    ctx.sites.push({ model: info?.model ?? model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: 'typescript', tenantPredicates: stems })
    // Parameter-bound dominance: only a check consuming the looked-up id value(s) or the fetched row satisfies the access.
    const lineHead = ctx.f.text.slice(Math.max(0, ctx.f.text.lastIndexOf('\n', callIdx)), callIdx)
    const rowVar = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]*$/.exec(lineHead)?.[1]
    const bound = [...identifiersIn(whereText.replace(/[A-Za-z_$][\w$]*\s*:(?!:)/g, ' ')), ...(rowVar ? [rowVar] : [])]
    if (info && info.tenantKeys.length > 0 && PK_OPS.has(op) && stems.length === 0 && hasIdPredicate(names)
      && !hasPostFetchTenantCheck(ctx.lines, sym.line, line, undefined, bound)) {
      ctx.obligations.push({
        id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'typescript', kind: 'unscoped_entity_lookup', model: info.model,
        file: ctx.f.rel, line, enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
        summary: `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${info.tenantKeys.slice(0, 2).join('/')} predicate`.slice(0, 220),
      })
    }
  }
  if (!WRITE_OPS.has(op) && op !== 'save') return
  const data = propValue(argText, 'data') ?? (op === 'save' || op === 'update' ? { kind: 'expr' as const, text: argText } : undefined)
  if (!data) return
  const windowText = ctx.lines.slice(Math.max(0, sym.line - 1), line).join('\n')
  const spread = data.kind === 'object' ? [...data.text.matchAll(/\.\.\.\s*([A-Za-z_$][\w$.]*)/g)].map(m => m[1]!) : [data.text.trim()]
  // Variable-held DTOs (`...parsedInput`, `data: updatedObj`) carry every caller key of the handler's input schema.
  const dtoKeys = spread.some(s => callerDerived(s, windowText)) ? (enclosingJsDeclaration(ctx.lines, line)?.inputKeys ?? []) : []
  secondaryFkBindings(ctx, info?.model ?? model, data.kind === 'object' ? data.text : '', line, sym.name, windowText, dtoKeys)
  const raw = data.kind === 'expr' ? isRawRequestPayload(data.text) : spread.some(isRawRequestPayload) || data.text.includes('...req.body')
  const loose = spread.some(s => ctx.tainted.has(s.split('.')[0]!))
  if (!raw && !loose) return
  const secondary = (info?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
  ctx.obligations.push({
    id: obligationId('permissive_schema_mass_assignment', ctx.f.rel, line, info?.model ?? model), language: 'typescript', kind: 'permissive_schema_mass_assignment',
    model: info?.model ?? model, file: ctx.f.rel, line, enclosingSymbol: sym.name, missingPredicates: [], secondaryFkFields: secondary.slice(0, 6), severityHint: raw ? 'high' : 'medium',
    summary: `${raw ? 'raw request body' : 'loose (unstripped) schema payload'} flows into ${op} on ${info?.model ?? model} in ${sym.name}${secondary.length ? ` (bindable FKs: ${secondary.slice(0, 3).join(', ')})` : ''}`.slice(0, 220),
  })
}

/** Every binding name a pattern introduces (`x`, `{ a, b: { c } }`, `[d, ...e]`). */
function bindingNames(n: ts.BindingName, out: Set<string>): void {
  if (ts.isIdentifier(n)) out.add(n.text)
  else for (const el of n.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
}
/**
 * Caller-derived (AST, no name vocabulary): the expression root is a parameter binding of a function in the handler
 * window (`async ({ parsedInput }) =>`, `(dto: Dto)`), or a local whose initializer references one or a raw request
 * payload (`const obj = { ...parsedInput }`), transitively in declaration order.
 */
function callerDerived(expr: string, windowText: string): boolean {
  const root = (expr.split('.')[0] ?? '').trim()
  if (!root) return false
  const sf = ts.createSourceFile('window.tsx', windowText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const callers = new Set<string>()
  const refsCaller = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && callers.has(n.text)) || ts.forEachChild(n, refsCaller) === true
  const visit = (n: ts.Node): void => {
    if (ts.isParameter(n)) bindingNames(n.name, callers)
    else if (ts.isVariableDeclaration(n) && n.initializer
      && (refsCaller(n.initializer) || isRawRequestPayload(n.initializer.getText(sf)))) bindingNames(n.name, callers)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return callers.has(root)
}

function secondaryFkBindings(
  ctx: FileCtx, model: string, dataText: string, line: number, symbol: string, windowText: string, dtoKeys: readonly string[] = [],
): void {
  const flagged: string[] = []
  for (const key of dtoKeys) {
    const stem = fieldStem(key)
    if (isFkLikeField(key) && isSecondaryFkStem(stem, ctx.keys) && !verifiedSecondaryReference(windowText, stem, key)) flagged.push(key)
  }
  // Nested relation writes: `rel: { connect: { id } }` plus `connect: [{ id }]`, `set: [...]`, `connectOrCreate: {...}`.
  const nested = [
    ...dataText.matchAll(/([A-Za-z_$][\w$]*)\s*:\s*\{\s*connect\s*:\s*\{([^}]*)\}/g),
    ...dataText.matchAll(/([A-Za-z_$][\w$]*)\s*:\s*\{\s*(?:connect\s*:\s*\[|set\s*:\s*\[?|connectOrCreate\s*:)\s*\{([^}]*)\}/g),
  ]
  for (const m of nested) {
    const stem = fieldStem(m[1]!), value = m[2]!.toLowerCase()
    if (!isSecondaryFkStem(stem, ctx.keys) || SESSION_VALUE_TOKENS.some(t => value.includes(t))) continue
    if (!flagged.includes(m[1]!) && !verifiedSecondaryReference(windowText, stem, `${m[1]}Id`)) flagged.push(m[1]!)
  }
  for (const key of objectLiteralKeys(dataText)) {
    if (!isFkLikeField(key) || flagged.includes(key)) continue
    const stem = fieldStem(key), v = propValue(dataText, key)
    if (!v || v.kind !== 'expr' || !isSecondaryFkStem(stem, ctx.keys)) continue
    const value = v.text.toLowerCase()
    if (SESSION_VALUE_TOKENS.some(t => value.includes(t))) continue
    const callerSupplied = value === key.toLowerCase() || CALLER_VALUE_TOKENS.some(t => value.startsWith(`${t}.`) || value.includes(`.${t}.`)) || isRawRequestPayload(v.text)
    if (callerSupplied && !verifiedSecondaryReference(windowText, stem, key)) flagged.push(key)
  }
  if (flagged.length === 0) return
  ctx.obligations.push({
    id: obligationId('unverified_secondary_fk_binding', ctx.f.rel, line, model), language: 'typescript', kind: 'unverified_secondary_fk_binding', model,
    file: ctx.f.rel, line, enclosingSymbol: symbol, missingPredicates: [], secondaryFkFields: flagged.slice(0, 6), severityHint: 'high',
    summary: `${model} write in ${symbol} binds caller-supplied ${flagged.slice(0, 3).join(', ')} without verifying the referenced object belongs to the caller's tenant`.slice(0, 220),
  })
}

function scanPrisma(ctx: FileCtx): void {
  const text = ctx.f.text
  for (const op of Object.keys(PRISMA_OPS)) {
    const needle = `.${op}(`
    let from = 0
    for (;;) {
      const idx = text.indexOf(needle, from)
      if (idx < 0) break
      from = idx + needle.length
      const model = identBefore(text, idx)
      if (!model || text[model.start - 1] !== '.' || !ctx.keys.models.has(model.name.toLowerCase())) continue
      const argText = balancedSlice(text, idx + needle.length - 1)
      const where = propValue(argText, 'where')
      emitAccess(ctx, model.name, op, PRISMA_OPS[op]!, idx, argText, where?.kind === 'object' ? where.text : undefined)
    }
  }
}

function scanTypeorm(ctx: FileCtx): void {
  const text = ctx.f.text, repos = new Map<string, string>()
  for (const m of text.matchAll(/([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*Repository<\s*([A-Za-z_$][\w$]*)\s*>/g)) repos.set(m[1]!, m[2]!)
  for (const m of text.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*(?:[\w$.]+\.)?getRepository\(\s*([A-Za-z_$][\w$]*)\s*\)/g)) repos.set(m[1]!, m[2]!)
  // Multiline `@InjectRepository(Entity)\n  private readonly repo: CustomRepo` binds the variable to the entity.
  for (const m of text.matchAll(/@InjectRepository\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*(?:(?:private|public|protected|readonly)\s+)*([A-Za-z_$][\w$]*)/g)) repos.set(m[2]!, m[1]!)
  // Custom ORM-manager wrappers: `repo = await mgr.getRepository[ForWorkspace](workspaceId, 'entity' | Entity)` are scoped by
  // their tenant argument at the source (the scope key joins the filter), unscoped when no tenant argument is passed.
  const scopeOf = new Map<string, string>()
  for (const m of text.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]+\.getRepository\w*\(\s*([^,()]+?)\s*,\s*['"]?([A-Za-z_$][\w$]*)['"]?\s*\)/g)) {
    repos.set(m[1]!, m[3]!)
    const scopeKey = identifiersIn(m[2]!).reverse().find(id => tenantStemOf(id) !== undefined)
    if (scopeKey) scopeOf.set(m[1]!, scopeKey)
  }
  for (const [repoVar, entity] of repos) {
    queryBuilderAccess(ctx, repoVar, entity, scopeOf.get(repoVar))
    for (const op of Object.keys(TYPEORM_OPS)) {
      const needle = `${repoVar}.${op}(`
      let from = 0
      for (;;) {
        const idx = text.indexOf(needle, from)
        if (idx < 0) break
        from = idx + needle.length
        if (isIdentChar(text[idx - 1])) continue
        const argText = balancedSlice(text, idx + needle.length - 1), first = argText.trimStart()
        // `findOneBy({...})` / `update({...}, patch)` take the filter directly; `findOne({ where })`; `delete(id)` is id-only.
        const where = op === 'findOne' || op === 'findOneOrFail' || op === 'find' ? propValue(argText, 'where')
          : first.startsWith('{') ? { kind: 'object' as const, text: balancedSlice(first, 0) } : op === 'save' ? undefined : { kind: 'object' as const, text: 'id' }
        const patch = op === 'update' ? argText.slice(argText.indexOf(',') + 1) : argText
        const scope = scopeOf.get(repoVar)
        const whereText = where?.kind === 'object' ? (scope ? `${where.text}, ${scope}` : where.text) : undefined
        const accessArg = op === 'update' ? `data: ${patch.trim()}` : argText
        emitAccess(ctx, entity, op === 'save' ? 'save' : op, TYPEORM_OPS[op]!, idx, accessArg, whereText)
      }
    }
  }
}

/** End of the statement starting at `from`: a `;` or a newline at bracket depth 0 not followed by a `.` continuation line. */
function statementEnd(text: string, from: number): number {
  let depth = 0
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i]!
    if (ch === '(' || ch === '{' || ch === '[') depth += 1
    else if (ch === ')' || ch === '}' || ch === ']') depth -= 1
    else if (depth <= 0 && (ch === ';' || (ch === '\n' && !/^[ \t]*\./.test(text.slice(i + 1, text.indexOf('\n', i + 1) >>> 0))))) return i
  }
  return text.length
}

/** `repo.createQueryBuilder('a').where('a.id = :id', { id }).andWhere(...)` -> one PK-read site over the filtered columns. */
function queryBuilderAccess(ctx: FileCtx, repoVar: string, entity: string, scope: string | undefined): void {
  const text = ctx.f.text, needle = `${repoVar}.createQueryBuilder(`
  for (let idx = text.indexOf(needle); idx >= 0; idx = text.indexOf(needle, idx + needle.length)) {
    if (isIdentChar(text[idx - 1])) continue
    const chain = text.slice(idx, statementEnd(text, idx))
    const cols: string[] = []
    for (const m of chain.matchAll(/\.(?:where|andWhere)\(\s*['"`]([^'"`]*)['"`]/g)) for (const c of m[1]!.matchAll(/\.([A-Za-z_$][\w$]*)/g)) cols.push(c[1]!)
    if (cols.length === 0) continue
    const op = chain.includes('.delete()') ? 'delete' : chain.includes('.update(') ? 'update' : 'findOne'
    emitAccess(ctx, entity, op, TYPEORM_OPS[op]!, idx, '', [...cols, ...(scope ? [scope] : [])].join(', '))
  }
}

function scanDrizzle(ctx: FileCtx): void {
  const text = ctx.f.text
  let from = 0
  for (;;) {
    const idx = text.indexOf('.where(', from)
    if (idx < 0) break
    from = idx + 7
    const stmtStart = Math.max(text.lastIndexOf(';', idx), text.lastIndexOf('\n\n', idx), idx - 400)
    const head = text.slice(stmtStart, idx)
    const m = /(?:\.from|update|delete)\(\s*([A-Za-z_$][\w$]*)\s*\)/.exec(head)
    if (!m || !ctx.keys.models.has(m[1]!.toLowerCase())) continue
    const table = m[1]!, whereText = balancedSlice(text, idx + 6)
    const cols = memberNamesOf(whereText, table)
    const op: Op = head.includes('delete(') ? 'delete' : head.includes('update(') ? 'write' : 'read'
    const info = ctx.keys.models.get(table.toLowerCase())!, line = ctx.at(idx), sym = enclosingSymbolAt(ctx.lines, line, 'js'), stems = tenantStemsOfNames(cols)
    ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op, language: 'typescript', tenantPredicates: stems })
    if (info.tenantKeys.length > 0 && stems.length === 0 && hasIdPredicate(cols) && !hasPostFetchTenantCheck(ctx.lines, sym.line, line)) {
      ctx.obligations.push({
        id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'typescript', kind: 'unscoped_entity_lookup', model: info.model, file: ctx.f.rel, line,
        enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: op === 'read' ? 'medium' : 'high',
        summary: `drizzle ${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${info.tenantKeys.slice(0, 2).join('/')} predicate`.slice(0, 220),
      })
    }
  }
}

export const tsPrismaTypeormAdapter: OrmObligationAdapter = {
  id: 'ts-prisma-typeorm-drizzle',
  language: 'typescript',
  inferSchemaTenantKeys(_repoRoot: string, index: RepoSourceIndex): readonly TenantModelInfo[] {
    const out: TenantModelInfo[] = []
    for (const f of index.files) {
      if (f.ext === '.prisma') { out.push(...prismaModels(f)); continue }
      if (!JS_EXTS.has(f.ext)) continue
      const hasEntity = f.text.includes('@Entity('), hasDrizzle = f.text.includes('Table(')
      if (!hasEntity && !hasDrizzle) continue
      const at = lineIndexer(f.text)
      if (hasEntity) out.push(...typeormEntities(f, at))
      if (hasDrizzle) out.push(...drizzleTables(f, at))
    }
    return out
  },
  collectObligations(_repoRoot: string, keys: SchemaTenantKeys, index: RepoSourceIndex, budgets: DataAccessObligationScanBudgets): AdapterObligationResult {
    const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
    if (keys.models.size === 0) return { obligations, sites }
    for (const f of index.files) {
      if (!JS_EXTS.has(f.ext)) continue
      const before = obligations.length
      const { looseNames, tainted } = looseSchemaFacts(f.text)
      const ctx: FileCtx = { f, lines: f.text.split('\n'), at: lineIndexer(f.text), keys, looseNames, tainted, obligations, sites, budgets }
      scanPrisma(ctx)
      if (f.text.includes('Repository<') || f.text.includes('getRepository') || f.text.includes('@InjectRepository(')) scanTypeorm(ctx)
      if (f.text.includes('.where(')) scanDrizzle(ctx)
      if (obligations.length - before > budgets.maxSitesPerFile) obligations.splice(before + budgets.maxSitesPerFile)
    }
    return { obligations, sites }
  },
}

// ---- field-authority facts (restricted-field premises; framework grammar only) --------------------------------------

/** Prisma server-managed attributes. */
const PRISMA_MANAGED_RE = /@updatedAt\b|@default\(\s*autoincrement\(\s*\)\s*\)/
/** TypeORM server-managed column decorators. */
const TYPEORM_MANAGED_DECORATORS: ReadonlySet<string> = new Set(['CreateDateColumn', 'UpdateDateColumn', 'VersionColumn', 'Generated'])

/** Prisma `@updatedAt` / `@default(autoincrement())` and TypeORM managed / `{ update: false }` columns. */
export function collectTsFieldAuthorityFacts(
  files: readonly RepoSourceFile[], onTruncated?: FieldAuthorityTruncationSink,
): FieldAuthorityFact[] {
  const out: FieldAuthorityFact[] = []
  for (const f of files) {
    if (f.ext === '.prisma') {
      const lines = f.text.split('\n')
      let model: string | undefined
      for (let i = 0; i < lines.length; i += 1) {
        const t = lines[i]!.trim()
        if (t.startsWith('model ') && t.endsWith('{')) { model = t.slice(6, -1).trim(); continue }
        if (t.startsWith('}')) { model = undefined; continue }
        const marker = model && !t.startsWith('//') ? PRISMA_MANAGED_RE.exec(t)?.[0] : undefined
        const field = t.split(/\s+/)[0]
        if (!model || !marker || !field) continue
        out.push({ model, field, marker: 'declarative_non_editable', file: f.rel, line: i + 1, grammar: marker })
      }
      continue
    }
    if (!JS_EXTS.has(f.ext) || !f.text.includes('@Entity(')) continue
    const at = lineIndexer(f.text)
    for (const m of f.text.matchAll(/@Entity\(/g)) {
      const cls = f.text.indexOf('class ', m.index ?? 0), open = cls >= 0 ? f.text.indexOf('{', cls) : -1
      const model = cls >= 0 ? f.text.slice(cls + 6).trim().split(/[\s{<]/)[0] : undefined
      if (!model || open < 0) continue
      const body = declarationBody(f.text, open, onTruncated)
      let pending: string | undefined, skipUntil = 0
      for (const dm of body.matchAll(/@([A-Za-z_]\w*)\(|([A-Za-z_$][\w$]*)[!?]?\s*:/g)) {
        if ((dm.index ?? 0) < skipUntil) continue // keys inside a decorator's own arguments
        if (dm[1]) {
          const args = balancedSlice(body, (dm.index ?? 0) + dm[0].length - 1)
          skipUntil = (dm.index ?? 0) + dm[0].length + args.length
          const closed = dm[1] === 'Column' && /\bupdate\s*:\s*false\b/.test(args)
          if (TYPEORM_MANAGED_DECORATORS.has(dm[1]) || closed) pending = closed ? 'update: false' : `@${dm[1]}`
          continue
        }
        if (!pending) continue
        const line = at(open + 1 + (dm.index ?? 0))
        out.push({ model, field: dm[2]!, marker: 'declarative_non_editable', file: f.rel, line, grammar: pending })
        pending = undefined
      }
    }
  }
  return out
}
