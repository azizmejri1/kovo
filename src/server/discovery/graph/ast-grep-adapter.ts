/**
 * External structural `CodeGraphPort`: `ast-grep` tree-sitter rules (`scan --inline-rules --json`) + a dependency-free SCIP index reader.
 * Definitions (with containers), callers (with enclosing fn), call/decorator routes and decorator middleware for TS/JS, Py, Ruby, Go, PHP, Java.
 * Safety: `execFileSync` with a strict argv array (never a shell), finite timeout, capped output + spawn budget; symbols are regex-escaped and
 * JSON-encoded in one argv element. Failures throw sanitized errors (counted by `CompositeCodeGraph`); missing binary / repeated failures open
 * a circuit breaker. Route paths are registration-local (only Nest/Spring class prefixes are joined; the built-in provider composes mounts).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type {
  CodeCallSite, CodeGraphPort, CodeGraphStats, CodeLanguage, CodeSymbolDef, DefinitionQuery, MiddlewareStep, RouteHandlerBinding,
} from './code-graph-port.ts'

export type AstGrepExecFn = (file: string, args: readonly string[], opts: { cwd?: string; input?: string; timeout: number; maxBuffer: number }) => string
/** Handler/path/step semantics shared with the built-in provider (injected so this module has no runtime import of it). */
export interface CodeGraphHelpers {
  splitHandler(handler: string): { sym: string; container?: string }; normalizePath(path: string): string
  pathMatches(pattern: string, concrete: string): boolean; classify(name: string): MiddlewareStep['kind']; isPlainDecorator(name: string): boolean
}
/** `files`: in-memory sources scanned per file via `--stdin`; `astGrep: false` = SCIP only; `scipIndex` defaults to `<rootDir>/index.scip`. */
export interface AstGrepAdapterOptions {
  binary?: string; timeoutMs?: number; maxResults?: number; execFn?: AstGrepExecFn; maxSpawns?: number; maxFilesPerQuery?: number
  files?: ReadonlyArray<{ path: string; content: string }>; astGrep?: boolean; scipIndex?: string | false; helpers?: Partial<CodeGraphHelpers>
}
const DEFAULT_TIMEOUT_MS = 3000; const MAX_BUFFER = 16 * 1024 * 1024; const DEFAULT_MAX_RESULTS = 500; const DEFAULT_MAX_SPAWNS = 256
const MAX_FILES_PER_QUERY = 32; const MAX_QUERY_CHARS = 256; const MAX_SCIP_BYTES = 64 * 1024 * 1024; const MAX_SCIP_RECORDS = 200_000
const FAILURES_BEFORE_OPEN = 3; const DEFAULT_LIMIT = 200; const MAX_UNBOUND_HANDLERS = 32; const MAX_MEMO = 512; const MAX_HITS = 10_000
const GLOBS = ['node_modules', 'vendor', 'dist', 'build', 'target', '__pycache__', '.venv'].map(d => `--globs=!**/${d}/**`)
const VERB_RE = /^(?:get|post|put|patch|delete|head|options|all|any|match|handle|handlefunc)$/i
const ROUTE_DECO = /^@(?:[\w.]+\.)?((?:Get|Post|Put|Patch|Delete|Request)Mapping|[gG]et|[pP]ost|[pP]ut|[pP]atch|[dD]elete|route|api_route|All)\s*\(/
const PREFIX_DECO = /^@(?:Controller|RequestMapping)\s*\(/; const DECO_PATH = /^\s*(?:\{\s*)?(?:(?:value|path)\s*=\s*)?(['"])(.*?)\1/
interface LangSpec {
  ext: string[]; fn: string[]; method: string[]; cls: string[]; nested?: boolean; recv?: boolean; arrow?: boolean
  calls: Array<[kind: string, field: string]>; route?: 'call' | 'laravel' | 'rails'; str?: string; deco?: 'ts' | 'py' | 'java'
}
const TS: Omit<LangSpec, 'ext'> = { fn: ['function_declaration', 'generator_function_declaration'], method: ['method_definition'],
  cls: ['class_declaration', 'abstract_class_declaration'], arrow: true, calls: [['call_expression', 'function']], route: 'call', str: 'string', deco: 'ts' }
const SPECS: Record<string, LangSpec> = {
  TypeScript: { ...TS, ext: ['ts', 'mts', 'cts'] }, Tsx: { ...TS, ext: ['tsx'] },
  JavaScript: { ...TS, ext: ['js', 'jsx', 'mjs', 'cjs'], cls: ['class_declaration'], deco: undefined },
  Python: { ext: ['py'], fn: ['function_definition'], method: [], cls: ['class_definition'], nested: true, calls: [['call', 'function']], deco: 'py' },
  Ruby: { ext: ['rb'], fn: ['method'], method: ['singleton_method'], cls: ['class', 'module'], nested: true, calls: [['call', 'method']], route: 'rails' },
  Go: { ext: ['go'], fn: ['function_declaration'], method: ['method_declaration'], cls: ['type_spec'], recv: true,
    calls: [['call_expression', 'function']], route: 'call', str: 'interpreted_string_literal' },
  Php: { ext: ['php'], fn: ['function_definition'], method: ['method_declaration'], route: 'laravel',
    cls: ['class_declaration', 'trait_declaration', 'interface_declaration'],
    calls: [['function_call_expression', 'function'], ['member_call_expression', 'name'], ['scoped_call_expression', 'name']] },
  Java: { ext: ['java'], fn: [], method: ['method_declaration', 'constructor_declaration'], calls: [['method_invocation', 'name']],
    cls: ['class_declaration', 'interface_declaration', 'record_declaration', 'enum_declaration'], deco: 'java' },
}
const SG_LANG_BY_EXT = new Map(Object.entries(SPECS).flatMap(([sg, s]) => s.ext.map(e => [e, sg] as const)))
const langOf = (sg: string) => (SPECS[sg] ? (/^(?:TypeScript|Tsx|JavaScript)$/.test(sg) ? 'typescript' : sg.toLowerCase() as CodeLanguage) : undefined)
type Rule = Record<string, unknown>
interface Doc { id: string; language: string; rule: Rule; constraints?: Rule }
interface Hit { id: string; lang: CodeLanguage; file: string; line: number; text: string; v: Record<string, { text: string; line: number }>
  multi: Record<string, string[]> }
type Step = MiddlewareStep; type RouteRow = RouteHandlerBinding & { sym: string; steps: Step[]; cls?: string }
interface SgN { text?: unknown; range?: { start?: { line?: number } } }
type SgMatch = SgN & { file?: unknown; ruleId?: unknown; language?: unknown; metaVariables?: { single?: Record<string, SgN>; multi?: Record<string, SgN[]> } }
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const anyKind = (kinds: string[]): Rule => ({ any: kinds.map(kind => ({ kind })) })
const named = (v = 'NAME'): Rule => ({ has: { field: 'name', pattern: `$${v}` } })
const unquote = (s = '') => s.replace(/^['"`]|['"`]$/g, '')
const clip = (s: string) => s.replace(/\s+/g, ' ').trim().slice(0, 96)
const extOf = (path: string) => SG_LANG_BY_EXT.get(path.slice(path.lastIndexOf('.') + 1).toLowerCase())
const cmpLoc = (a: { file: string; line: number }, b: { file: string; line: number }) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line)
const dedup = <T>(xs: T[], key: (x: T) => string): T[] => { const seen = new Set<string>(); return xs.filter(x => !seen.has(key(x)) && !!seen.add(key(x))) }
const doc = (id: string, language: string, rule: Rule, constraints?: Rule): Doc => ({ id, language, rule, ...(constraints ? { constraints } : {}) })
const DEFAULT_HELPERS: CodeGraphHelpers = { // standalone fallbacks; `createBestEffortCodeGraph` injects the built-in provider's semantics
  splitHandler: h => { const m = /^(?:(.*?)(?:#|@|::|\.))?([\w$]+[!?]?)$/.exec(h); return { sym: m?.[2] ?? h, ...(m?.[1] ? { container: m[1] } : {}) } },
  normalizePath: p => `/${p}`.replace(/\{(\w+)[^}]*\}|<(?:\w+:)?(\w+)>/g, ':$1$2').replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1'),
  pathMatches: (p, c) => { const [a, b] = [p.split('/'), c.split('/')]
    return a.length === b.length && a.every((s, i) => s === b[i] || (s[0] === ':' && !!b[i])) },
  classify: () => 'middleware', isPlainDecorator: () => true,
}
/** Definition rules (`$NAME`, container `$CLS`); rule id `def|<kind>|<n>`. `re` constrains `$NAME`. */
function defDocs(sg: string, s: LangSpec, re: string): Doc[] {
  const inCls = { inside: { stopBy: 'end', ...anyKind(s.cls), ...named('CLS') } }
  const recv = { has: { field: 'receiver', has: { stopBy: 'end', kind: 'type_identifier', pattern: '$CLS' } } }
  const rules: Array<[CodeSymbolDef['kind'], Rule]> = [['class', { ...anyKind(s.cls), ...named() }]]
  if (s.method.length) rules.push(['method', s.recv ? { ...anyKind(s.method), all: [named(), recv] } : { ...anyKind(s.method), ...named(), ...inCls }])
  if (s.fn.length && s.nested) {
    const topLevel = { not: { inside: { stopBy: 'end', ...anyKind(s.cls) } } }
    rules.push(['method', { ...anyKind(s.fn), ...named(), ...inCls }], ['function', { ...anyKind(s.fn), ...named(), ...topLevel }])
  } else if (s.fn.length) rules.push(['function', { ...anyKind(s.fn), ...named() }])
  const fnValue = { has: { field: 'value', ...anyKind(['arrow_function', 'function_expression']) } }
  if (s.arrow) rules.push(['function', { kind: 'variable_declarator', all: [named(), fnValue] }])
  return rules.map(([kind, rule], i) => doc(`def|${kind}|${i}`, sg, rule, { NAME: { regex: re } }))
}
/** Call sites of `sym` (qualified receivers allowed); `call|in` additionally captures the enclosing function as `$CALLER`. */
function callDocs(sg: string, s: LangSpec, sym: string): Doc[] {
  const call: Rule = { any: s.calls.map(([kind, field]) => ({ kind, has: { field, regex: `(?:^|[.:>\\\\])${escapeRe(sym)}$` } })) }
  const enclosing = { inside: { stopBy: 'end', ...anyKind([...s.fn, ...s.method]), ...named('CALLER') } }
  return [doc('call|plain', sg, call), doc('call|in', sg, { ...call, ...enclosing })]
}
/** Route registrations (`$V` verb, `$P` path, `$$$A` args / `$H` target) and method (`deco|m`) / class (`deco|c`) decorators. */
function routeDocs(sg: string, s: LangSpec): Doc[] {
  const out: Doc[] = []; const verb = { V: { regex: `(?i)${VERB_RE.source}` } }; const clsName = { has: { field: 'name', pattern: '$CLS' } }
  if (s.route === 'call') out.push(doc('route|call', sg, { pattern: '$R.$V($P, $$$A)' }, { ...verb, P: { kind: s.str, regex: '^.?/' } }))
  if (s.route === 'laravel') out.push(doc('route|laravel', sg, { pattern: 'Route::$V($P, $$$A)' }, verb))
  if (s.route === 'rails') out.push(doc('route|rails', sg, { pattern: '$V $P, to: $H' }, verb))
  if (s.deco === 'py') out.push(doc('deco|m', sg, { kind: 'decorator', inside: { kind: 'decorated_definition', has: { field: 'definition', ...named() } } }))
  if (s.deco === 'ts') {
    const method = { stopBy: { kind: 'method_definition' }, kind: 'method_definition', ...named() }; const cls = { kind: s.cls[0], ...clsName }
    out.push(doc('deco|m', sg, { kind: 'decorator', precedes: method, inside: { kind: 'class_body', inside: cls } }),
      doc('deco|c', sg, { kind: 'decorator', inside: { any: [cls, { kind: 'export_statement', has: { field: 'declaration', ...clsName } }] } }))
  }
  if (s.deco === 'java') {
    const ann = anyKind(['annotation', 'marker_annotation']); const owner = { stopBy: 'end', kind: 'class_declaration', ...clsName }
    out.push(doc('deco|m', sg, { ...ann, inside: { kind: 'modifiers', inside: { kind: 'method_declaration', ...named(), inside: owner } } }),
      doc('deco|c', sg, { ...ann, inside: { kind: 'modifiers', inside: { kind: 'class_declaration', ...clsName } } }))
  }
  return out
}
/** Minimal `scip.proto` reader: Index.documents(2) → Document{relative_path(1), occurrences(2)} → Occurrence{range(1), symbol(2), roles(3)}. */
interface ScipIndex { defs: CodeSymbolDef[]; refs: CodeCallSite[]; files: number; truncated: boolean }
interface PbField { f: number; w: number; v: number; s: number; e: number }
const readVarint = (b: Uint8Array, p: number, e: number): [number, number] => {
  let x = 0; let mul = 1; let c: number; do { if (p >= e) throw new Error('scip: truncated'); c = b[p++]!; x += (c & 0x7f) * mul; mul *= 128 } while (c & 0x80)
  return [x, p]
}
function pbFields(b: Uint8Array, s: number, e: number): PbField[] {
  const out: PbField[] = []; let p = s; const varint = () => { const [x, q] = readVarint(b, p, e); p = q; return x }
  while (p < e) {
    const key = varint(); const f = Math.floor(key / 8); const w = key & 7
    if (w === 0) out.push({ f, w, v: varint(), s: 0, e: 0 })
    else if (w === 2) { const len = varint(); if (p + len > e) throw new Error('scip: truncated'); out.push({ f, w, v: len, s: p, e: p + len }); p += len }
    else if (w === 1 || w === 5) p += w === 1 ? 8 : 4; else throw new Error('scip: bad wire type')
  }
  return out
}
function readScip(path: string): ScipIndex {
  const idx: ScipIndex = { defs: [], refs: [], files: 0, truncated: false }
  if (statSync(path).size > MAX_SCIP_BYTES) return { ...idx, truncated: true }
  const b = readFileSync(path); const utf8 = new TextDecoder(); const str = (x?: PbField) => (x ? utf8.decode(b.subarray(x.s, x.e)) : '')
  for (const doc of pbFields(b, 0, b.length).filter(x => x.f === 2 && x.w === 2)) {
    const fields = pbFields(b, doc.s, doc.e); const file = str(fields.find(x => x.f === 1 && x.w === 2)); const sg = extOf(file)
    if (!sg) continue; idx.files++
    for (const occ of fields.filter(x => x.f === 2 && x.w === 2)) {
      if (idx.defs.length + idx.refs.length >= MAX_SCIP_RECORDS) return { ...idx, truncated: true }
      const o = pbFields(b, occ.s, occ.e); const symbol = str(o.find(x => x.f === 2 && x.w === 2)); const rng = o.find(x => x.f === 1)
      const m = /(?:([^\s/#.:!()[\]`]+)#)?(?:`([^`]+)`|([^\s/#.:!()[\]`]+))(\([^)]*\))?([#.])$/.exec(symbol)
      if (!m || symbol.startsWith('local ') || (m[5] === '.' && !m[4])) continue
      const line = (rng ? (rng.w === 2 ? readVarint(b, rng.s, rng.e)[0] : rng.v) : 0) + 1; const language = langOf(sg)!
      const name = (m[2] ?? m[3])!; const kind = m[5] === '#' ? 'class' : m[1] ? 'method' : 'function'
      if ((o.find(x => x.f === 3 && x.w === 0)?.v ?? 0) & 1) idx.defs.push({ symbol: name, kind, language, file, line, ...(m[1] ? { container: m[1] } : {}) })
      else if (m[4]) idx.refs.push({ callee: name, language, file, line })
    }
  }
  return idx
}
const defaultBinary = () => process.env.KOVO_AST_GREP_BIN || 'ast-grep'
const defaultExec: AstGrepExecFn = (file, args, o) =>
  execFileSync(file, [...args], { ...o, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, shell: false, killSignal: 'SIGKILL' })
const detected = new Map<string, boolean>()
/** True when `binary --version` identifies ast-grep (cached per binary for the default exec; bare `sg` may be shadow-utils on Linux). */
export function detectAstGrep(binary = defaultBinary(), execFn?: AstGrepExecFn): boolean {
  if (!execFn && detected.has(binary)) return detected.get(binary)!
  let ok: boolean
  try { ok = /^ast-grep\b/i.test((execFn ?? defaultExec)(binary, ['--version'], { timeout: 2000, maxBuffer: 4096 }).trim()) } catch { ok = false }
  if (!execFn) detected.set(binary, ok); return ok
}
class AstGrepCodeGraph implements CodeGraphPort {
  private readonly cwd?: string; private readonly o: AstGrepAdapterOptions; private readonly h: CodeGraphHelpers; private readonly max: number
  private readonly langs = new Set<CodeLanguage>(); private spawns = 0; private failures = 0; private open = false; private truncated = false
  private scip?: ScipIndex; private readonly memo = new Map<string, Hit[]>()
  constructor(rootDir: string, o: AstGrepAdapterOptions) {
    this.cwd = o.files || !rootDir ? undefined : rootDir; this.o = o; this.h = { ...DEFAULT_HELPERS, ...o.helpers }
    this.max = Math.min(o.maxResults ?? (o.files ? MAX_HITS : DEFAULT_MAX_RESULTS), MAX_HITS)
    const scipPath = o.scipIndex === false || o.files ? undefined : o.scipIndex ?? (rootDir ? join(rootDir, 'index.scip') : undefined)
    if (scipPath && existsSync(scipPath)) try { this.scip = readScip(scipPath) } catch { this.failures++ }
  }
  /** One `ast-grep scan` over the root, or one memoized `--stdin` scan per in-memory file containing a needle (that language's rules only). */
  private scan(build: (sg: string, s: LangSpec) => Doc[], needles: readonly string[]): Hit[] {
    if (this.o.astGrep === false || this.open) return []
    const all = Object.entries(SPECS).flatMap(([sg, s]) => build(sg, s)); const hits: Hit[] = []
    const jobs: Array<{ docs: Doc[]; file?: { path: string; content: string } }> = !this.o.files ? [{ docs: all }] : this.o.files
      .filter(f => needles.some(n => f.content.includes(n))).slice(0, this.o.maxFilesPerQuery ?? MAX_FILES_PER_QUERY)
      .map(file => ({ docs: all.filter(d => d.language === extOf(file.path)), file })).filter(j => j.docs.length)
    for (const job of jobs) {
      if (hits.length >= this.max) { this.truncated = true; break }
      const rules = job.docs.map(d => JSON.stringify({ ...d, severity: 'hint' })).join('\n---\n')
      const args = ['scan', '--json=compact', '--inline-rules', rules, ...(job.file ? ['--stdin'] : [...GLOBS, '.'])]
      const key = job.file && `${job.file.path}\n${rules}`; const cached = key ? this.memo.get(key) : undefined; const from = hits.length
      if (cached) { hits.push(...cached); continue }
      for (const m of this.run(args, job.file?.content)) {
        const lang = langOf(String(m?.language ?? '')); const start = m?.range?.start?.line
        if (!lang || typeof m.file !== 'string' || typeof start !== 'number' || typeof m.ruleId !== 'string') continue
        if (hits.length >= this.max) { this.truncated = true; break }
        const v: Hit['v'] = Object.fromEntries(Object.entries(m.metaVariables?.single ?? {}).filter(([, x]) => typeof x?.text === 'string')
          .map(([k, x]) => [k, { text: String(x.text), line: (x.range?.start?.line ?? start) + 1 }]))
        const multi = Object.fromEntries(Object.entries(m.metaVariables?.multi ?? {})
          .map(([k, xs]) => [k, (Array.isArray(xs) ? xs : []).map(x => String(x?.text ?? '')).filter(t => t && t !== ',')]))
        const file = job.file ? job.file.path : m.file.replace(/\\/g, '/').replace(/^\.\//, ''); this.langs.add(lang)
        hits.push({ id: m.ruleId, lang, file, line: start + 1, text: String(m.text ?? ''), v, multi })
      }
      if (key) { if (this.memo.size >= MAX_MEMO) this.memo.clear(); this.memo.set(key, hits.slice(from)) }
    }
    return hits
  }
  private run(args: string[], input?: string): SgMatch[] {
    if (++this.spawns > (this.o.maxSpawns ?? DEFAULT_MAX_SPAWNS)) { this.open = true; throw new Error('ast-grep adapter: spawn budget exhausted') }
    const timeout = Math.min(Math.max(this.o.timeoutMs ?? DEFAULT_TIMEOUT_MS, 100), 60_000); let out: string
    try { out = (this.o.execFn ?? defaultExec)(this.o.binary ?? defaultBinary(), args, { cwd: this.cwd, input, timeout, maxBuffer: MAX_BUFFER }) } catch (err) {
      const e = err as { code?: string; status?: number; stdout?: unknown }
      if (e.status === 1 && typeof e.stdout === 'string' && e.stdout.trimStart().startsWith('[')) out = e.stdout
      else {
        if (++this.failures >= FAILURES_BEFORE_OPEN || e.code === 'ENOENT') this.open = true
        throw new Error(`ast-grep adapter: ${e.code === 'ENOENT' ? 'binary not found' : e.code === 'ETIMEDOUT' ? 'scan timed out' : 'scan failed'}`)
      }
    }
    let parsed: unknown; try { parsed = JSON.parse(out || '[]') } catch { parsed = undefined }
    if (!Array.isArray(parsed)) { this.failures++; throw new Error('ast-grep adapter: malformed JSON output') }
    return parsed as SgMatch[]
  }
  private defs(syms: string[], lang?: CodeLanguage): CodeSymbolDef[] {
    const re = this.o.files ? '.' : `^(?:${syms.map(escapeRe).join('|')})$` // in-memory: name-agnostic so the per-file memo serves every symbol
    const fromSg = this.scan((sg, s) => (lang && langOf(sg) !== lang ? [] : defDocs(sg, s, re)), syms).flatMap(x => {
      const name = x.v.NAME; const kind = x.id.split('|')[1] as CodeSymbolDef['kind']; if (!name || !syms.includes(name.text)) return []
      return [{ symbol: name.text, kind, language: x.lang, file: x.file, line: name.line, ...(x.v.CLS && kind !== 'class' ? { container: x.v.CLS.text } : {}) }]
    })
    const fromScip = (this.scip?.defs ?? []).filter(d => syms.includes(d.symbol) && (!lang || d.language === lang))
    return dedup([...fromScip, ...fromSg], d => `${d.file}:${d.line}:${d.symbol}`)
  }
  private split(q: string) { return !q || q.length > MAX_QUERY_CHARS ? undefined : this.h.splitHandler(q) }
  findDefinitions(symbol: string, opts: DefinitionQuery = {}): readonly CodeSymbolDef[] {
    const q = this.split(symbol); if (!q) return []
    return this.defs([q.sym], opts.language).filter(d => !q.container || d.container === q.container).sort(cmpLoc).slice(0, opts.limit ?? DEFAULT_LIMIT)
  }
  findCallers(symbol: string, opts: { limit?: number } = {}): readonly CodeCallSite[] {
    const sym = this.split(symbol)?.sym; const byLoc = new Map<string, CodeCallSite>(); if (!sym) return []
    for (const x of this.scan((sg, s) => callDocs(sg, s, sym), [sym])) {
      const key = `${x.file}:${x.line}:${x.text}`; const prev = byLoc.get(key); const caller = x.v.CALLER ? { caller: x.v.CALLER.text } : {}
      if (!prev || (!prev.caller && x.v.CALLER)) byLoc.set(key, { callee: sym, language: x.lang, file: x.file, line: x.line, ...caller })
    }
    const fromScip = (this.scip?.refs ?? []).filter(r => r.callee === sym)
    return dedup([...fromScip, ...byLoc.values()], c => `${c.file}:${c.line}`).sort(cmpLoc).slice(0, opts.limit ?? DEFAULT_LIMIT)
  }
  /** Routes (handler definitions bound) + decorator steps keyed `file|Class` (class) and `file|Class#method` / `file|fn` (method). */
  private collect(needles: string[]): { routes: RouteRow[]; classSteps: Map<string, Step[]>; methodSteps: Map<string, Step[]> } {
    const hits = this.scan(routeDocs, needles); const out: RouteRow[] = []; const prefix = new Map<string, string>()
    const classSteps = new Map<string, Step[]>(); const methodSteps = new Map<string, Step[]>()
    const step = (name: string, scope: Step['scope'], x: Hit): Step => ({ name: clip(name), kind: this.h.classify(name), scope, file: x.file, line: x.line })
    const push = (m: Map<string, Step[]>, k: string, s: Step[]) => s.length && m.set(k, [...(m.get(k) ?? []), ...s])
    const decoPath = (x: Hit, at: number) => DECO_PATH.exec(x.text.slice(at))?.[2] ?? ''
    const decoSteps = (x: Hit, scope: 'class' | 'method'): Step[] => {
      const [, name = '', args = ''] = /^@([\w.]+)\s*(?:\(([\s\S]*)\))?/.exec(x.text) ?? []
      if (/^Use(?:Guards|Interceptors)$/.test(name)) return args.split(',').map(a => a.trim()).filter(Boolean).map(a => step(a, scope, x))
      const keep = this.h.classify(name) !== 'middleware' || (x.lang === 'python' && !this.h.isPlainDecorator(name))
      return keep ? [step(args ? `${name}(${args})` : name, scope, x)] : []
    }
    for (const x of hits.filter(h => h.id === 'deco|c')) {
      const p = PREFIX_DECO.exec(x.text)
      if (p) prefix.set(`${x.file}|${x.v.CLS?.text}`, decoPath(x, p[0].length)); else push(classSteps, `${x.file}|${x.v.CLS?.text}`, decoSteps(x, 'class'))
    }
    for (const x of hits) {
      const add = (framework: string, method: string, path: string, handler: string, mw: string[]) => out.push({ framework, method, handler,
        path: this.h.normalizePath(path), file: x.file, line: x.line, language: x.lang, middleware: [], sym: this.h.splitHandler(handler).sym,
        steps: mw.map(n => step(n, 'route', x)) })
      const verb = (x.v.V?.text ?? 'ANY').toUpperCase().replace(/^HANDLE(?:FUNC)?$/, 'ANY')
      if (x.id === 'route|call' || x.id === 'route|laravel') {
        const args = x.multi.A ?? []; const last = args.at(-1) ?? ''; const pair = /^\[\s*\\?([\w\\]+)::class\s*,\s*['"](\w+)['"]\s*\]$/.exec(last)
        const handler = /=>|^(?:async\b|function\b|func\s*\()/.test(last) ? '<inline>' : pair ? `${pair[1]!.split('\\').at(-1)}@${pair[2]}` : unquote(last)
        const go = /^"([A-Z]+)\s+(\/.*)"$/.exec(x.v.P?.text ?? '')
        const framework = x.id === 'route|laravel' ? 'laravel' : x.lang === 'go' ? 'go-http' : 'express'
        add(framework, go?.[1] ?? verb, go?.[2] ?? unquote(x.v.P?.text), handler, args.slice(0, -1))
      } else if (x.id === 'route|rails') add('rails', verb, unquote(x.v.P?.text), unquote(x.v.H?.text), [])
      else if (x.id === 'deco|m' && x.v.NAME) {
        const r = ROUTE_DECO.exec(x.text); const cls = x.v.CLS?.text; const handler = cls ? `${cls}#${x.v.NAME.text}` : x.v.NAME.text
        if (!r) { push(methodSteps, `${x.file}|${handler}`, decoSteps(x, 'method')); continue }
        const explicit = /methods\s*=\s*\[\s*['"](\w+)|RequestMethod\.(\w+)/.exec(x.text)
        const m = explicit ? (explicit[1] ?? explicit[2])! : /route$/.test(r[1]!) ? 'GET' : r[1] === 'RequestMapping' ? 'ANY' : r[1]!.replace(/Mapping$/, '')
        const framework = x.lang === 'python' ? (r[1] === 'route' ? 'flask' : 'fastapi') : x.lang === 'java' ? 'spring' : 'nestjs'
        add(framework, m.toUpperCase(), `${prefix.get(`${x.file}|${cls}`) ?? ''}/${decoPath(x, r[0].length)}`, handler, [])
        Object.assign(out.at(-1)!, { handlerFile: x.file, handlerLine: x.v.NAME.line, cls })
      }
    }
    const unbound = [...new Set(out.filter(r => !r.handlerFile && r.handler !== '<inline>').map(r => r.sym))].slice(0, MAX_UNBOUND_HANDLERS)
    const defs = unbound.length ? this.defs(unbound).filter(d => d.kind !== 'class') : []
    for (const r of out) {
      const want = this.h.splitHandler(r.handler).container; const cands = defs.filter(d => d.symbol === r.sym && (!want || d.container === want))
      const def = r.handlerFile ? undefined : cands.find(d => d.file === r.file) ?? cands[0]
      if (def) Object.assign(r, { handlerFile: def.file, handlerLine: def.line, cls: def.container })
      const at = `${r.handlerFile}|`
      r.steps.push(...(classSteps.get(at + r.cls) ?? []), ...(methodSteps.get(at + (r.cls ? `${r.cls}#${r.sym}` : r.sym)) ?? []))
      r.middleware = [...new Set(r.steps.map(s => s.name))]
    }
    return { routes: dedup(out, r => `${r.method} ${r.path} ${r.file}:${r.line}`), classSteps, methodSteps }
  }
  resolveRouteHandler(routeHint: string): readonly RouteHandlerBinding[] {
    const hint = routeHint.trim(); if (!hint || hint.length > MAX_QUERY_CHARS) return []
    const m = /^([A-Za-z]+)\s+(\S+)$/.exec(hint); const method = m && VERB_RE.test(m[1]!) ? m[1]!.toUpperCase() : undefined
    const target = method ? m![2]! : hint; const want = this.h.splitHandler(target); const isPath = target.startsWith('/')
    const needle = isPath ? (target.split(/[/?]/).find(seg => seg && !/^\d+$/.test(seg)) ?? '/') : want.sym
    return this.collect([needle]).routes.filter(r => (isPath ? r.path === target || this.h.pathMatches(r.path, target.split('?')[0]!)
      : r.handler === target || (r.sym === want.sym && (!want.container || this.h.splitHandler(r.handler).container === want.container)))
      && (!method || r.method === method || r.method === 'ANY' || r.method === 'ALL')).sort(cmpLoc).map(({ sym: _s, steps: _t, cls: _c, ...r }) => r)
  }
  /** Ordered chain for `symbol` defined in `file`: route-inline middleware → class decorators/annotations → method decorators. */
  traceMiddlewareChain(file: string, symbol: string): readonly MiddlewareStep[] {
    const q = this.split(symbol); if (!q) return []
    const { sym, container } = q; const { routes, classSteps, methodSteps } = this.collect([sym])
    const mine = routes.filter(r => r.sym === sym && r.handlerFile === file && (!container || !r.cls || r.cls === container))
    const owners = new Set([container, ...mine.map(r => r.cls)].filter((c): c is string => !!c))
    const keyed = [...methodSteps.keys()].map(k => k.split('|') as [string, string]).filter(([f, h]) => !container && f === file && h.endsWith(`#${sym}`))
    for (const [, h] of keyed) owners.add(h.slice(0, -sym.length - 1))
    if (!owners.size) for (const d of this.defs([sym])) if (d.file === file && d.container) owners.add(d.container)
    const steps = [...mine.flatMap(r => r.steps.filter(s => s.scope === 'route')), ...[...owners].flatMap(c => classSteps.get(`${file}|${c}`) ?? []),
      ...[...[...owners].map(c => `${c}#${sym}`), sym].flatMap(k => methodSteps.get(`${file}|${k}`) ?? [])]
    return dedup(steps, s => `${s.scope}:${s.name}`)
  }
  stats(): CodeGraphStats {
    const languages = [...new Set([...this.langs, ...(this.scip?.defs ?? []).map(d => d.language)])].sort()
    const truncated = this.truncated || !!this.scip?.truncated
    return { filesIndexed: this.scip?.files ?? 0, symbolsIndexed: this.scip?.defs.length ?? 0, languages, truncated, adapterErrors: this.failures }
  }
}
/** Structural `CodeGraphPort` over `rootDir` (or `opts.files` via `--stdin`) backed by `ast-grep` and/or a SCIP index. */
export function createAstGrepCodeGraphAdapter(rootDir: string, opts: AstGrepAdapterOptions = {}): CodeGraphPort { return new AstGrepCodeGraph(rootDir, opts) }
