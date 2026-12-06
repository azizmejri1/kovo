/**
 * Python / Go tenant-scope and authentication evidence for the `SinkHypothesisCompiler` (defensive white-box QA,
 * `$0` LLM), lexical over a handler body the route IR or `sink-entry-records.ts` resolved:
 *   - `unscoped_orm_access`: a Django model-manager lookup (`Model.objects.get(pk=..)`, `get_object_or_404(Model,
 *     id=..)`) or a Go SQL / ORM lookup (`db.QueryRow("... WHERE id = ?", id)`, `sess.ID(id).Get(..)`,
 *     `db.First(&x, id)`) keyed by a caller-supplied row id with no tenant predicate. The same shared DAO
 *     predicates as the TS family decide "row id" and "tenant key"; a related manager (`request.user.projects`,
 *     `self.get_queryset()`) is already scoped, and any later check consuming the id or the fetched row with a
 *     tenant key / Django-DRF object-permission call dominates the sink (parameter-bound suppression);
 *   - explicit authentication opt-out (`permission_classes = []`, `AllowAny`, `authentication_classes = []`) that
 *     makes a DRF view's whole guard chain visible to `missing_authentication`.
 * Tables are framework API names only (request accessors, query / ORM methods), never application nouns.
 */
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import { handlerBody, has } from './sink-polyglot-families.ts'

export type ScopeEmit = (
  k: 'unscoped_orm_access',
  at: { readonly file: string; readonly depth: number },
  line: number,
  unbound: readonly string[],
  why: string,
) => void

/** Caller-controlled request accessors (Django / DRF, Gin / Echo / Chi / net/http / macaron-style `web.Params`). */
const PY_SOURCES =
  'request.data request.POST request.GET request.query_params request.FILES request.body'
    .split(' ')
    .concat(
      'request.json request.args request.form request.values self.kwargs kwargs[ kwargs.get('.split(
        ' ',
      ),
    )
const GO_SOURCES =
  'c.Param( c.Params( c.ParamsInt64( c.ParamsInt( c.Query( c.QueryParam( c.PostForm( c.FormValue('
    .split(' ')
    .concat(
      'web.Params( chi.URLParam( mux.Vars( r.URL.Query r.PathValue( r.FormValue( ctx.Param('.split(
        ' ',
      ),
    )
/** Go query / ORM calls whose arguments carry the lookup predicate or key. */
const GO_LOOKUP =
  '.QueryRow( .QueryRowContext( .Query( .QueryContext( .Exec( .ExecContext( .Get( .Select('
    .split(' ')
    .concat('.SQL( .Where( .ID( .First( .Find( .Take( .Delete( .Raw('.split(' '))
/** Python parameters the framework injects (never caller data). */
const PY_INJECTED = new Set(['self', 'cls', 'request', 'args', 'format'])
/**
 * Django / DRF object-permission APIs, matched as exact member calls on the raw line (`self.check_object_permissions(`,
 * `request.user.has_perm(`). No English substrings: `log_access_event(` / `member_count` never read as a check.
 */
const PY_PERMISSION_CALL =
  /\.(?:check_object_permissions|check_permissions|has_object_permission|has_permission|has_perms?)\s*\(/

/** Python `def` / Go `func` (method) declaration name. */
const DEF_NAME = /^\s*(?:async\s+)?(?:def|func)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/
/** A conditional / assertion line: where a tenant comparison can deny. */
const CHECK_SHAPE = /^\s*(?:if|elif|assert|unless|raise)\b|[!=]=/
const lhsNames = (l: string): string[] => {
  const m = /^\s*(?:var\s+)?([A-Za-z_][\w, ]*?)\s*(?::=|=)(?!=)/.exec(l)
  return m
    ? m[1]!
        .split(',')
        .map(x => x.trim())
        .filter(x => x && x !== '_' && x !== 'err')
    : []
}

/** Caller-bound names of a handler body: Python signature params + request-derived assignments (propagated). */
function callerNames(body: readonly string[], py: boolean): Set<string> {
  const out = new Set<string>()
  if (py) {
    const sig = /def\s+\w+\s*\(([^)]*)\)/.exec(body.join(' '))?.[1] ?? ''
    for (const p of sig.split(',')) {
      const n = dao.identifiersIn(p.replace(/[:=].*$/, ''))[0]
      if (n && !PY_INJECTED.has(n)) out.add(n)
    }
    out.add('kwargs')
  }
  for (const l of body) {
    const names = lhsNames(l)
    if (!names.length) continue
    const rhs = l.slice(l.search(/:?=/))
    const fromCaller =
      has(rhs, py ? PY_SOURCES : GO_SOURCES) || dao.identifiersIn(rhs).some(id => out.has(id))
    if (fromCaller) for (const n of names) out.add(n)
  }
  return out
}

/** Statement text from line `k` through continuation lines (a Go `.Where(..)` chain, an open paren). */
function statementAt(body: readonly string[], k: number): string {
  let text = body[k]!
  let depth = (text.match(/[([{]/g)?.length ?? 0) - (text.match(/[)\]}]/g)?.length ?? 0)
  for (let j = k + 1; j < body.length && (depth > 0 || /^\s*\./.test(body[j]!)); j += 1) {
    text += ` ${body[j]!.trim()}`
    depth += (body[j]!.match(/[([{]/g)?.length ?? 0) - (body[j]!.match(/[)\]}]/g)?.length ?? 0)
  }
  return text
}

interface Lookup {
  readonly keys: readonly string[]
  readonly bound: readonly string[]
  /** Predicate text beyond the keys; caller-bound names are excluded before tenant evidence is read from it. */
  readonly predicate: string
}
/** Tenant-key evidence in `text` other than through `except` (caller values / the fetched row cannot scope a query). */
const stemsBeyond = (text: string, except: ReadonlySet<string>): number =>
  dao.tenantStemsIn(
    dao
      .identifiersIn(text.replace(/"[^"]*"|'[^']*'|`[^`]*`/g, '""'))
      .filter(id => !except.has(id))
      .join(' '),
  ).length

/** Django manager lookup on a model root (`Model.objects...get(k=v)` / `get_object_or_404(Model, k=v)`). */
function pyLookup(stmt: string, caller: ReadonlySet<string>): Lookup | undefined {
  const m =
    /\b[A-Z]\w*\.objects(?:\.\w+\([^()]*\))*?\.(?:get|filter|exclude|delete|update)\s*\(/.exec(
      stmt,
    ) ?? /\bget_(?:object|list)_or_404\s*\(\s*[A-Z]\w*\s*,/.exec(stmt)
  if (!m) return undefined
  const open = stmt.indexOf('(', m[0].startsWith('get_') ? m.index : m.index + m[0].length - 1)
  const args = dao.balancedSlice(stmt, open)
  const kwargs = [...args.matchAll(/\b([A-Za-z_]\w*)\s*=(?!=)\s*([^,]+)/g)]
  // Django's `pk` aliases the primary key; `__in` / `__exact` lookups keep the column.
  const keys = kwargs.map(k => k[1]!.replace(/__(?:in|exact)$/, '').replace(/^pk$/, 'id'))
  const bound = kwargs.flatMap(k => dao.identifiersIn(k[2]!).filter(id => caller.has(id)))
  return { keys, bound, predicate: kwargs.map(k => k[2]!).join(' ') }
}

/** Go query / ORM lookup: SQL predicate columns from string literals, keys from `.ID(..)`, caller ids in the args. */
function goLookup(stmt: string, caller: ReadonlySet<string>): Lookup | undefined {
  if (!GO_LOOKUP.some(c => stmt.includes(c))) return undefined
  const lits = [...stmt.matchAll(/"([^"]*)"|`([^`]*)`/g)].map(m => m[1] ?? m[2] ?? '')
  const cols = [
    ...lits.join(' ').matchAll(/([A-Za-z_][\w.]*)\s*(?:=|\bIN\b)\s*(?:\?|\$\d+|@\w+|:\w+)/gi),
  ].map(m => m[1]!.split('.').pop()!)
  const byId = /\.ID\(|\.First\(|\.Take\(|\.Delete\(/.test(stmt) && !cols.length ? ['id'] : []
  // Scan / load destinations (`.Scan(&t.ID)`, `.Get(&team)`) are outputs, never predicate evidence.
  const code = stmt.replace(/"[^"]*"|`[^`]*`/g, '""').replace(/&[A-Za-z_][\w.]*/g, '')
  const bound = dao.identifiersIn(code).filter(id => caller.has(id))
  // SQL tenant evidence is a bound predicate column (`org_id = ?`); table names (`FROM team`) never scope a row.
  return { keys: [...cols, ...byId], bound, predicate: code }
}

/**
 * One lexical hop: the id / row handed to a same-file function (`self.handle(request, task)`) whose body runs an
 * object-permission / tenant check. The helper renames its parameter, so any check in it dominates (conservative, 0 FP).
 */
function helperChecks(
  line: string,
  names: ReadonlySet<string>,
  text: string,
  checks: (x: string, bound: ReadonlySet<string>) => boolean,
): boolean {
  const lines = text.split('\n')
  for (const m of line.matchAll(/\b([A-Za-z_]\w*)\s*\(([^()]*)\)/g)) {
    if (!dao.identifiersIn(m[2]!).some(id => names.has(id))) continue
    const def = lines.findIndex(l => DEF_NAME.exec(l)?.[1] === m[1])
    if (
      def >= 0 &&
      handlerBody(lines, def)
        .slice(1)
        .some(x => checks(x, new Set()))
    )
      return true
  }
  return false
}

/**
 * `unscoped_orm_access` over a Python / Go handler body: a caller-id lookup with no tenant key in its predicate and no
 * later check consuming the id or the fetched row together with a tenant key or an object-permission call.
 */
export function polyglotScopeFamily(
  rec: RouteGuardIRRecord,
  name: string,
  files: ReadonlyMap<string, string>,
  emit: ScopeEmit,
): void {
  const file = rec.handler?.file ?? rec.sourceFile
  const py = file.endsWith('.py')
  if (!py && !file.endsWith('.go')) return
  const start = (rec.handler?.line ?? rec.line) - 1
  const text = files.get(file) ?? ''
  const body = handlerBody(text.split('\n'), start)
  const caller = callerNames(body, py)
  body.forEach((l, k) => {
    if (/^\s*(?:#|\/\/)/.test(l)) return
    const stmt = statementAt(body, k)
    const hit = py ? pyLookup(stmt, caller) : goLookup(stmt, caller)
    if (!hit || !hit.bound.length) return
    const idKey = hit.keys.some(key => dao.isRowIdentifierKey(key) && !dao.tenantStemOf(key))
    const scoped =
      dao.tenantStemsOfNames(hit.keys).length > 0 || stemsBeyond(hit.predicate, caller) > 0
    if (!idKey || scoped) return
    const dest = [...stmt.matchAll(/&([A-Za-z_]\w*)/g)].map(m => m[1]!)
    // The id, the fetched row and anything later derived from them (`project = task.project`).
    const names = new Set([...hit.bound, ...lhsNames(l), ...dest])
    for (const x of body.slice(k + 1)) {
      const rhs = x.slice(Math.max(0, x.search(/:?=/)))
      if (dao.identifiersIn(rhs).some(id => names.has(id)))
        for (const n of lhsNames(x)) names.add(n)
    }
    const checks = (x: string, bound: ReadonlySet<string>): boolean =>
      (py && PY_PERMISSION_CALL.test(x)) || (CHECK_SHAPE.test(x) && stemsBeyond(x, bound) > 0)
    const dominated = body.some(
      (x, j) =>
        j !== k &&
        dao.identifiersIn(x).some(id => names.has(id)) &&
        (checks(x, names) || helperChecks(x, names, text, checks)),
    )
    if (dominated) return
    const why = `lookup in ${name} by caller id (${[...new Set(hit.bound)].join(', ')}) without a tenant predicate`
    emit('unscoped_orm_access', { file, depth: 0 }, start + k + 1, [...new Set(hit.bound)], why)
  })
}

/** Guard labels that grant access to anyone (DRF `AllowAny`): no identity evidence. */
export const isOpenGuard = (label: string): boolean => /\bAllowAny\b/.test(label)

/**
 * A DRF view / function view that explicitly opts out of authentication (`permission_classes = []`, `AllowAny`,
 * `authentication_classes = []`, or the decorator forms): its whole guard chain is visible, so a mutating endpoint
 * binds `missing_authentication` without sibling divergence.
 */
export function optsOutOfAuth(
  rec: RouteGuardIRRecord,
  files: ReadonlyMap<string, string>,
): boolean {
  if (!rec.handler || !rec.handler.file.endsWith('.py')) return false
  const lines = (files.get(rec.handler.file) ?? '').split('\n')
  let k = rec.handler.line - 1
  const indent = (l: string): number => l.length - l.trimStart().length
  // A verb method reads its class's policy attributes: step out to the enclosing `class` line.
  if (indent(lines[k] ?? '') > 0) {
    const own = indent(lines[k]!)
    while (k > 0 && !(indent(lines[k]!) < own && /^\s*class\s/.test(lines[k]!))) k -= 1
  }
  let top = k
  while (top > 0 && /^\s*@/.test(lines[top - 1]!)) top -= 1
  const scope = [...lines.slice(top, k), ...handlerBody(lines, k)].join('\n')
  return /\b(?:permission|authentication)_classes\s*(?:=\s*|\(\s*)[[(]\s*(?:AllowAny\s*,?\s*)?[\])]/.test(
    scope,
  )
}

const authDefaults = new WeakMap<ReadonlyMap<string, string>, boolean>()
/**
 * DRF settings declare a non-`AllowAny` `DEFAULT_PERMISSION_CLASSES`: every view without its own policy inherits an
 * identity gate the route IR cannot see, so only an explicit opt-out ({@link optsOutOfAuth}) is missing authentication.
 */
export function drfDefaultAuth(files: ReadonlyMap<string, string>): boolean {
  const hit = authDefaults.get(files)
  if (hit !== undefined) return hit
  let found = false
  for (const [file, text] of files) {
    const at = file.endsWith('.py') ? text.indexOf('DEFAULT_PERMISSION_CLASSES') : -1
    const open = at < 0 ? -1 : text.slice(at).search(/[[(]/)
    const list = open < 0 ? '' : dao.balancedSlice(text, at + open)
    if (list.trim() && !/AllowAny/.test(list)) found = true
    if (found) break
  }
  authDefaults.set(files, found)
  return found
}
