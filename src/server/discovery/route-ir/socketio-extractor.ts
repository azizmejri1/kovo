/**
 * Socket.IO event-handler extractor for the unified route + guard IR (syntax-only, `ts.createSourceFile` ASTs).
 *
 * Roles are tracked structurally, never by identifier vocabulary:
 *   - `factory` — a binding imported / required from the `socket.io` SERVER package (`socket.io-client` never seeds);
 *   - `server`  — `new Server(...)`, `factory(...)`, `factory.listen(...)`, identified by its instantiation site;
 *   - `nsp`     — `server.of('/ns')`, `server.sockets` (namespace `/`);
 *   - `socket`  — the first parameter of a `server|nsp.on('connection' | 'connect', cb)` callback.
 * Namespace middleware is keyed per server instance (`nsKey`): two servers in one repository never share guards, and
 * a dynamic `server.of(<expr>)` namespace is identified by its own `of(...)` call site, so its middleware only reaches
 * handlers registered through that same namespace binding.
 * Roles flow through lexical scopes, same-file / cross-file bindings (`ImportGraph`), and helper delegation
 * (`registerHandlers(socket)` binds the callee's parameter to the argument's role, bounded by `MAX_MOUNT_DEPTH`).
 * Every `socket.on('<event>', handler)` (lifecycle built-ins excluded) becomes one record whose guard chain is the
 * namespace middleware (`server.use` / `nsp.use`), then `socket.use` middleware, then structural early-exit
 * branches at the head of the handler body. A repository that never imports the server package yields nothing.
 */
import ts from 'typescript'
import { MAX_MOUNT_DEPTH } from './import-graph.ts'
import type { ImportGraph, ParsedSource } from './import-graph.ts'
import { isPassthroughMiddlewareFn } from './ts-extractors.ts'
import type { RouteIRGuardOrigin, RouteIRParamSlot } from './types.ts'

/** The Socket.IO server package specifier (exact; client / adapter packages never seed roles). */
const SERVER_PACKAGE = 'socket.io'
const CONNECTION_EVENTS: ReadonlySet<string> = new Set(['connection', 'connect'])
/** Socket.IO reserved lifecycle events: never standalone app operations. */
const LIFECYCLE_EVENTS: ReadonlySet<string> = new Set([
  'connection',
  'connect',
  'disconnect',
  'disconnecting',
  'error',
  'newListener',
  'removeListener',
])
const LISTEN_METHODS: ReadonlySet<string> = new Set([
  'on',
  'once',
  'addListener',
  'prependListener',
  'prependOnceListener',
])
const GUARD_LABEL_MAX = 96

type FnLike =
  | ts.FunctionDeclaration
  | ts.FunctionExpression
  | ts.ArrowFunction
  | ts.MethodDeclaration
/** `serverId` is the server's instantiation site; `nsKey` scopes namespace middleware to one server + namespace. */
type Role =
  | { readonly k: 'factory' }
  | { readonly k: 'server'; readonly serverId: string }
  | {
      readonly k: 'nsp'
      readonly serverId: string
      readonly nsKey: string
      readonly ns: string
      readonly proven: boolean
    }
  | {
      readonly k: 'socket'
      readonly serverId: string
      readonly nsKey: string
      readonly ns: string
      readonly proven: boolean
      readonly guards: RouteIRGuardOrigin[]
    }

/** One Socket.IO event operation (namespace middleware is resolved at the end of the walk). */
export interface SocketIoRoute {
  readonly ns: string
  readonly event: string
  /** `/socket.io/#ns:<ns>#event:<event>`. */
  readonly path: string
  readonly file: string
  readonly line: number
  readonly guardChain: readonly string[]
  readonly guardOrigins: readonly RouteIRGuardOrigin[]
  readonly slots: readonly RouteIRParamSlot[]
  readonly proven: boolean
  /** Handler body location when it is a named function declared apart from the registration. */
  readonly handler?: { readonly file: string; readonly line: number }
}

export interface SocketIoExtraction {
  readonly routes: readonly SocketIoRoute[]
  /** Helper delegations left unfollowed at the `MAX_MOUNT_DEPTH` ceiling (lower bound). */
  readonly depthDropped: number
}

const isFnLike = (n: ts.Node | undefined): n is FnLike =>
  !!n &&
  (ts.isFunctionDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n))

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAwaitExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isNonNullExpression(cur) ||
    ts.isTypeAssertionExpression(cur) ||
    ts.isSatisfiesExpression(cur)
  )
    cur = cur.expression
  return cur
}

/** Access-path key (`io`, `this.io`, `app.locals.io`); `null` for anything computed. */
function keyOf(e: ts.Expression): string | null {
  const x = unwrap(e)
  if (ts.isIdentifier(x)) return x.text
  if (x.kind === ts.SyntaxKind.ThisKeyword) return 'this'
  if (ts.isPropertyAccessExpression(x)) {
    const base = keyOf(x.expression)
    return base === null ? null : `${base}.${x.name.text}`
  }
  return null
}

const literal = (e: ts.Expression | undefined): string | null => {
  const x = e ? unwrap(e) : undefined
  return x && ts.isStringLiteralLike(x) ? x.text : null
}

/** Walk-wide binding generation: bumped on every scope write, so a memoized role is reused only while still current. */
interface Epoch {
  n: number
}

/** Lexical scope chain; `null` shadows an outer binding (a parameter or local without a role). */
class Scope {
  readonly vars = new Map<string, Role | null>()
  /** `role()` memo per expression node, valid while `epoch` (shared by every scope of the walk) is unchanged. */
  readonly memo = new WeakMap<ts.Node, { readonly at: number; readonly role: Role | null }>()
  readonly parent: Scope | null
  readonly epoch: Epoch
  constructor(parent: Scope | null, epoch?: Epoch) {
    this.parent = parent
    const shared = parent?.epoch ?? epoch
    if (!shared)
      throw new Error('socketio-extractor: a root Scope needs the walk-wide binding epoch')
    this.epoch = shared
  }
  get(key: string): Role | null | undefined {
    for (let s: Scope | null = this; s; s = s.parent) if (s.vars.has(key)) return s.vars.get(key)
    return undefined
  }
  set(key: string, r: Role | null): void {
    this.vars.set(key, r)
    this.epoch.n++
  }
  root(): Scope {
    let s: Scope = this
    while (s.parent) s = s.parent
    return s
  }
}

interface FileIndex {
  readonly path: string
  readonly sf: ts.SourceFile
  /**
   * Function-valued bindings by name / dotted member path (`connection`, `default.connection`, `realtime.connection`);
   * a string value aliases another key (resolved lazily, so hoisted declarations bind regardless of order).
   */
  readonly fns: Map<string, FnLike | string>
  /** `module.exports = <ident>` alias, so `default.x` also resolves as `<ident>.x`. */
  defaultAlias: string | null
  readonly scope: Scope
  serverImport: boolean
}

/** Function bound to `key` in `f`, following lazy aliases (cycle-safe) and the `module.exports = <ident>` alias. */
function lookupFn(f: FileIndex, key: string): FnLike | undefined {
  const seen = new Set<string>()
  let cur: string | undefined = key
  while (cur !== undefined && !seen.has(cur)) {
    seen.add(cur)
    const hit = f.fns.get(cur)
    if (hit !== undefined && typeof hit !== 'string') return hit
    const viaDefault =
      hit === undefined &&
      f.defaultAlias !== null &&
      (cur === 'default' || cur.startsWith('default.'))
    if (viaDefault) cur = `${f.defaultAlias}${cur.slice('default'.length)}`
    else cur = hit
  }
  return undefined
}

function indexFile(p: ParsedSource, epoch: Epoch): FileIndex {
  const idx: FileIndex = {
    path: p.path,
    sf: p.sf,
    fns: new Map(),
    defaultAlias: null,
    scope: new Scope(null, epoch),
    serverImport: false,
  }
  const setFn = (key: string, v: ts.Node | undefined): void => {
    const x = v && ts.isExpression(v) ? unwrap(v) : v
    if (isFnLike(x)) idx.fns.set(key, x)
    else if (x && ts.isIdentifier(x) && x.text !== key) idx.fns.set(key, x.text)
  }
  const exportKey = (e: ts.Expression): string | null => {
    const k = keyOf(e)
    if (k === null) return null
    if (k.startsWith('module.exports.')) return `default.${k.slice('module.exports.'.length)}`
    if (k.startsWith('exports.')) return `default.${k.slice('exports.'.length)}`
    return k === 'module.exports' ? 'default' : k
  }
  const objectMembers = (prefix: string, obj: ts.ObjectLiteralExpression): void => {
    for (const m of obj.properties) {
      if (ts.isShorthandPropertyAssignment(m)) setFn(`${prefix}.${m.name.text}`, m.name)
      else if (
        ts.isPropertyAssignment(m) &&
        (ts.isIdentifier(m.name) || ts.isStringLiteral(m.name))
      ) {
        setFn(`${prefix}.${m.name.text}`, m.initializer)
      } else if (ts.isMethodDeclaration(m) && m.name && ts.isIdentifier(m.name))
        idx.fns.set(`${prefix}.${m.name.text}`, m)
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name) {
      idx.fns.set(n.name.text, n)
      const mods = ts.getModifiers(n) ?? []
      if (mods.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) idx.fns.set('default', n)
    } else if (ts.isMethodDeclaration(n) && ts.isIdentifier(n.name) && ts.isClassLike(n.parent))
      idx.fns.set(`this.${n.name.text}`, n)
    else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      setFn(n.name.text, n.initializer)
      const init = unwrap(n.initializer)
      if (ts.isObjectLiteralExpression(init)) objectMembers(n.name.text, init)
    } else if (ts.isExportAssignment(n)) setFn('default', n.expression)
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const key = exportKey(n.left)
      const right = unwrap(n.right)
      if (key !== null) {
        setFn(key, right)
        if (ts.isObjectLiteralExpression(right)) objectMembers(key, right)
        if (key === 'default' && ts.isIdentifier(right)) idx.defaultAlias = right.text
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(p.sf)
  return idx
}

const isServerRequire = (e: ts.Node | undefined): boolean =>
  !!e &&
  ts.isCallExpression(e) &&
  ts.isIdentifier(e.expression) &&
  e.expression.text === 'require' &&
  literal(e.arguments[0]) === SERVER_PACKAGE

/**
 * Bind top-level names imported from the `socket.io` server package (ESM imports, destructured CommonJS requires) as
 * factories and flag the file as a seed; plain `require('socket.io')` expressions are resolved by `role()` itself.
 */
function seedFactories(idx: FileIndex): void {
  const bind = (name: string): void => {
    idx.scope.set(name, { k: 'factory' })
  }
  for (const st of idx.sf.statements) {
    if (
      ts.isImportDeclaration(st) &&
      ts.isStringLiteral(st.moduleSpecifier) &&
      st.moduleSpecifier.text === SERVER_PACKAGE
    ) {
      idx.serverImport = true
      const c = st.importClause
      if (c?.name) bind(c.name.text)
      const nb = c?.namedBindings
      if (nb && ts.isNamespaceImport(nb)) bind(nb.name.text)
      else if (nb) for (const el of nb.elements) bind(el.name.text)
    } else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (
          !ts.isObjectBindingPattern(d.name) ||
          !d.initializer ||
          !isServerRequire(unwrap(d.initializer))
        )
          continue
        for (const el of d.name.elements) if (ts.isIdentifier(el.name)) bind(el.name.text)
      }
    }
  }
  const scan = (n: ts.Node): void => {
    if (isServerRequire(n)) idx.serverImport = true
    else if (!idx.serverImport) ts.forEachChild(n, scan)
  }
  if (!idx.serverImport) scan(idx.sf)
}

interface PendingRoute extends Omit<SocketIoRoute, 'guardChain' | 'guardOrigins' | 'path'> {
  readonly nsKey: string
  readonly socketGuards: RouteIRGuardOrigin[]
  readonly inline: readonly RouteIRGuardOrigin[]
}

class SocketIoWalker {
  readonly files = new Map<string, FileIndex>()
  readonly pending: PendingRoute[] = []
  /** Namespace middleware by `nsKey` (`server.use` -> `/`, `server.of(ns).use`) in registration order. */
  readonly nsGuards = new Map<string, RouteIRGuardOrigin[]>()
  readonly visited = new Set<string>()
  depthDropped = 0

  readonly graph: ImportGraph
  constructor(graph: ImportGraph) {
    this.graph = graph
  }

  line(idx: FileIndex, n: ts.Node): number {
    return idx.sf.getLineAndCharacterOfPosition(n.getStart(idx.sf)).line + 1
  }

  label(idx: FileIndex, e: ts.Expression): string {
    const x = unwrap(e)
    if (ts.isCallExpression(x)) return this.label(idx, x.expression)
    if (isFnLike(x)) return `inline@L${this.line(idx, x)}`
    const text = x.getText(idx.sf).replace(/\s+/g, '')
    return text.length <= GUARD_LABEL_MAX ? text : `expr@L${this.line(idx, x)}`
  }

  origin(idx: FileIndex, e: ts.Expression): RouteIRGuardOrigin {
    const x = unwrap(e)
    const passthrough = isFnLike(x) && isPassthroughMiddlewareFn(x)
    return {
      label: this.label(idx, x),
      file: idx.path,
      line: this.line(idx, x),
      ...(passthrough ? { inlinePassthrough: true } : {}),
    }
  }

  /**
   * Role of an expression: scope chain, then the exporting file's top-level binding (cross-file). Memoized per
   * (scope, node) and each receiver is resolved once, so fluent chains cost O(chain length), not O(2^length).
   */
  role(idx: FileIndex, scope: Scope, e: ts.Expression): Role | null {
    const x = unwrap(e)
    const hit = scope.memo.get(x)
    if (hit && hit.at === scope.epoch.n) return hit.role
    const r = this.computeRole(idx, scope, x)
    scope.memo.set(x, { at: scope.epoch.n, role: r })
    return r
  }

  /** Role bound to the access path of `x`; `undefined` when no binding decides it. */
  keyedRole(idx: FileIndex, scope: Scope, x: ts.Expression): Role | null | undefined {
    const key = keyOf(x)
    if (key === null) return undefined
    const hit = scope.get(key)
    if (hit !== undefined) return hit
    return ts.isIdentifier(x) ? this.importedRole(idx, x.text) : undefined
  }

  /** Structural role of `<recv>.<name>` given the receiver's already-resolved role (never re-resolves it). */
  memberRole(idx: FileIndex, pa: ts.PropertyAccessExpression, recv: Role | null): Role | null {
    if (recv?.k === 'factory' && pa.name.text !== 'listen') return { k: 'factory' }
    if (recv?.k === 'server' && pa.name.text === 'sockets')
      return this.nsp(idx, recv.serverId, '/', pa)
    return null
  }

  /** Namespace role; a dynamic (`null`) namespace is keyed by its own `of(...)` site so its middleware never spreads. */
  nsp(idx: FileIndex, serverId: string, ns: string | null, at: ts.Node): Role {
    if (ns !== null) return { k: 'nsp', serverId, nsKey: `${serverId}#${ns}`, ns, proven: true }
    return {
      k: 'nsp',
      serverId,
      nsKey: `${serverId}#*@${idx.path}:${at.pos}-${at.end}`,
      ns: '*',
      proven: false,
    }
  }

  computeRole(idx: FileIndex, scope: Scope, x: ts.Expression): Role | null {
    const keyed = this.keyedRole(idx, scope, x)
    if (keyed !== undefined) return keyed
    if (isServerRequire(x)) return { k: 'factory' }
    if (ts.isPropertyAccessExpression(x))
      return this.memberRole(idx, x, this.role(idx, scope, x.expression))
    if (!ts.isNewExpression(x) && !ts.isCallExpression(x)) return null
    const pa =
      ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) ? x.expression : null
    // Resolve the receiver once and derive the callee's role from it (no second walk down the chain).
    const recv = pa ? this.role(idx, scope, pa.expression) : null
    const calleeKeyed = pa ? this.keyedRole(idx, scope, pa) : undefined
    const callee = !pa
      ? this.role(idx, scope, x.expression)
      : calleeKeyed !== undefined
        ? calleeKeyed
        : this.memberRole(idx, pa, recv)
    const opensServer =
      callee?.k === 'factory' || (recv?.k === 'factory' && pa?.name.text === 'listen')
    if (opensServer) return { k: 'server', serverId: `${idx.path}:${x.pos}-${x.end}` }
    if (!pa || !ts.isCallExpression(x)) return null
    if (recv?.k === 'server' && pa.name.text === 'of')
      return this.nsp(idx, recv.serverId, literal(x.arguments[0]), x)
    return null
  }

  importedRole(idx: FileIndex, name: string): Role | null {
    const b = this.graph.resolveBinding(idx.path, name)
    if (!b || b.file === idx.path) return null
    const target = this.files.get(b.file)
    const key = b.name === 'default' ? (target?.defaultAlias ?? null) : b.name
    return target && key !== null ? (target.scope.vars.get(key) ?? null) : null
  }

  /** Resolve a callee / handler reference to its function body (inline, same-file, or imported). */
  fnOf(idx: FileIndex, e: ts.Expression): { fn: FnLike; file: FileIndex } | null {
    const x = unwrap(e)
    if (isFnLike(x)) return { fn: x, file: idx }
    const key = keyOf(x)
    if (key === null) return null
    const local = lookupFn(idx, key)
    if (local) return { fn: local, file: idx }
    const dot = key.indexOf('.')
    const imp = this.graph.importOf(idx.path, dot < 0 ? key : key.slice(0, dot))
    const targetPath = imp ? this.graph.resolveModule(idx.path, imp.spec) : null
    const target = targetPath !== null ? this.files.get(targetPath) : undefined
    if (!imp || !target) return null
    const member = dot < 0 ? '' : key.slice(dot + 1)
    if (imp.imported === '*' && !member) return null
    const seg = member.indexOf('.')
    const name = imp.imported !== '*' ? imp.imported : seg < 0 ? member : member.slice(0, seg)
    const rest =
      imp.imported !== '*' ? (member ? `.${member}` : '') : seg < 0 ? '' : member.slice(seg)
    const b = this.graph.resolveExport(target.path, name)
    const decl = b ? this.files.get(b.file) : undefined
    const viaExport = decl && b ? lookupFn(decl, `${b.name}${rest}`) : undefined
    if (decl && viaExport) return { fn: viaExport, file: decl }
    // CommonJS `exports.x = fn` members are indexed under `default.x` (the import graph only tracks `module.exports = x`).
    const direct =
      lookupFn(target, `${name}${rest}`) ??
      (name !== 'default' ? lookupFn(target, `default.${name}${rest}`) : undefined)
    return direct ? { fn: direct, file: target } : null
  }

  /** Analyze a function body with parameter roles; inline callbacks keep the caller's scope, named ones their file's. */
  enter(
    target: { fn: FnLike; file: FileIndex },
    scope: Scope,
    inline: boolean,
    roles: ReadonlyArray<Role | null>,
    depth: number,
  ): void {
    if (depth >= MAX_MOUNT_DEPTH) {
      this.depthDropped++
      return
    }
    const sig = roles
      .map(r => (r ? `${r.k}:${'nsKey' in r ? r.nsKey : 'serverId' in r ? r.serverId : ''}` : '-'))
      .join(',')
    const key = `${target.file.path}:${target.fn.pos}:${sig}`
    if (this.visited.has(key)) return
    this.visited.add(key)
    const inner = new Scope(inline ? scope : target.file.scope)
    target.fn.parameters.forEach((p, i) => {
      if (ts.isIdentifier(p.name)) inner.set(p.name.text, roles[i] ?? null)
    })
    if (target.fn.body) this.walk(target.file, inner, target.fn.body, depth)
  }

  walk(idx: FileIndex, scope: Scope, node: ts.Node, depth: number): void {
    const visit = (n: ts.Node, s: Scope): void => {
      if (isFnLike(n)) {
        // Uncalled nested functions: parameters shadow outer roles; their bodies may still bind and register.
        const inner = new Scope(s)
        for (const p of n.parameters) if (ts.isIdentifier(p.name)) inner.set(p.name.text, null)
        if (n.body) visit(n.body, inner)
        return
      }
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
        visit(n.initializer, s)
        const r = this.role(idx, s, n.initializer)
        if (r || !s.vars.has(n.name.text)) s.set(n.name.text, r)
        return
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        visit(n.right, s)
        const key = keyOf(n.left)
        const r = this.role(idx, s, n.right)
        if (key !== null && r) (key.startsWith('this.') ? s.root() : s).set(key, r)
        return
      }
      if (ts.isCallExpression(n) && this.call(idx, s, n, depth)) return
      ts.forEachChild(n, c => visit(c, s))
    }
    visit(node, scope)
  }

  /** Socket.IO registrations and role-carrying delegations; `true` when the call was fully handled. */
  call(idx: FileIndex, scope: Scope, call: ts.CallExpression, depth: number): boolean {
    const args = call.arguments
    if (ts.isPropertyAccessExpression(call.expression)) {
      const recv = this.role(idx, scope, call.expression.expression)
      const m = call.expression.name.text
      if (recv && recv.k !== 'factory') {
        const ns =
          recv.k === 'server'
            ? { serverId: recv.serverId, nsKey: `${recv.serverId}#/`, ns: '/', proven: true }
            : recv
        if (m === 'use' && args[0]) {
          const at = this.origin(idx, args[0])
          if (recv.k === 'socket') recv.guards.push(at)
          else this.nsGuards.set(ns.nsKey, [...(this.nsGuards.get(ns.nsKey) ?? []), at])
          this.walk(idx, scope, args[0], depth)
          return true
        }
        const event = LISTEN_METHODS.has(m) ? literal(args[0]) : null
        const handler = args[1]
        if (event !== null && handler) {
          if (recv.k !== 'socket' && CONNECTION_EVENTS.has(event)) {
            const fn = this.fnOf(idx, handler)
            const { serverId, nsKey, proven } = ns
            const socket: Role = { k: 'socket', serverId, nsKey, ns: ns.ns, proven, guards: [] }
            if (fn) this.enter(fn, scope, isFnLike(unwrap(handler)), [socket], depth + 1)
            return true
          }
          if (recv.k === 'socket') {
            if (!LIFECYCLE_EVENTS.has(event)) this.emit(idx, call, recv, event, handler)
            this.walk(idx, scope, handler, depth)
            return true
          }
        }
      }
    }
    const roles = args.map(a => this.role(idx, scope, a))
    if (!roles.some(r => r !== null && r.k !== 'factory')) return false
    const callee = this.fnOf(idx, call.expression)
    if (callee) this.enter(callee, scope, isFnLike(unwrap(call.expression)), roles, depth + 1)
    for (const a of args) this.walk(idx, scope, a, depth)
    return true
  }

  emit(
    idx: FileIndex,
    call: ts.CallExpression,
    socket: Extract<Role, { k: 'socket' }>,
    event: string,
    handler: ts.Expression,
  ): void {
    const resolved = this.fnOf(idx, handler)
    const fn = resolved?.fn
    const external =
      resolved && !isFnLike(unwrap(handler))
        ? { handler: { file: resolved.file.path, line: this.line(resolved.file, resolved.fn) } }
        : {}
    this.pending.push({
      nsKey: socket.nsKey,
      ns: socket.ns,
      event,
      file: idx.path,
      line: this.line(idx, call),
      proven: socket.proven,
      socketGuards: socket.guards,
      inline:
        fn && resolved
          ? earlyExits(resolved.file, fn, (n: ts.Node) => this.line(resolved.file, n))
          : [],
      slots: fn ? payloadSlots(fn) : [],
      ...external,
    })
  }
}

/** Head-of-body `if (<cond>) { ...; return | throw }` branches (structural early exits; labels are the condition as written). */
function earlyExits(
  idx: FileIndex,
  fn: FnLike,
  line: (n: ts.Node) => number,
): RouteIRGuardOrigin[] {
  if (!fn.body || !ts.isBlock(fn.body)) return []
  const exits = (st: ts.Statement): boolean => {
    if (ts.isReturnStatement(st) || ts.isThrowStatement(st)) return true
    const last = ts.isBlock(st) ? st.statements[st.statements.length - 1] : undefined
    return !!last && (ts.isReturnStatement(last) || ts.isThrowStatement(last))
  }
  const out: RouteIRGuardOrigin[] = []
  for (const st of fn.body.statements) {
    if (!ts.isIfStatement(st)) {
      if (ts.isVariableStatement(st)) continue
      break
    }
    if (!exits(st.thenStatement)) break
    const text = st.expression.getText(idx.sf).replace(/\s+/g, '')
    out.push({
      label: text.length <= GUARD_LABEL_MAX ? `if:${text}` : `if@L${line(st)}`,
      file: idx.path,
      line: line(st),
    })
  }
  return out
}

/** Payload slots: destructured parameter properties and `<firstParam>.<prop>` reads in the handler body. */
function payloadSlots(fn: FnLike): RouteIRParamSlot[] {
  const names = new Set<string>()
  for (const p of fn.parameters) {
    if (ts.isObjectBindingPattern(p.name)) {
      for (const el of p.name.elements) {
        const prop =
          el.propertyName && ts.isIdentifier(el.propertyName)
            ? el.propertyName.text
            : ts.isIdentifier(el.name)
              ? el.name.text
              : null
        if (prop) names.add(prop)
      }
    }
  }
  const first = fn.parameters[0]
  if (first && ts.isIdentifier(first.name) && fn.body) {
    const base = first.name.text
    const visit = (n: ts.Node): void => {
      if (
        ts.isPropertyAccessExpression(n) &&
        ts.isIdentifier(n.expression) &&
        n.expression.text === base
      )
        names.add(n.name.text)
      ts.forEachChild(n, visit)
    }
    visit(fn.body)
  }
  return [...names].sort().map(name => ({ name, location: 'body' as const }))
}

/** Socket.IO event operations of a parsed TS/JS source set (empty unless some file imports the server package). */
export function extractSocketIoRoutes(
  parsed: readonly ParsedSource[],
  graph: ImportGraph,
): SocketIoExtraction {
  const w = new SocketIoWalker(graph)
  const epoch: Epoch = { n: 0 }
  for (const p of parsed) {
    const idx = indexFile(p, epoch)
    seedFactories(idx)
    w.files.set(p.path, idx)
  }
  const all = [...w.files.values()]
  if (!all.some(f => f.serverImport)) return { routes: [], depthDropped: 0 }
  // Seed files first so their top-level server / namespace bindings are visible to importing files.
  for (const idx of [...all.filter(f => f.serverImport), ...all.filter(f => !f.serverImport)])
    w.walk(idx, idx.scope, idx.sf, 0)
  const routes = w.pending.map(p => {
    const origins = [...(w.nsGuards.get(p.nsKey) ?? []), ...p.socketGuards, ...p.inline]
    const { socketGuards: _s, inline: _i, nsKey: _k, ...rest } = p
    return {
      ...rest,
      path: `/socket.io/#ns:${p.ns}#event:${p.event}`,
      guardChain: origins.map(o => o.label),
      guardOrigins: origins,
    }
  })
  return { routes, depthDropped: w.depthDropped }
}
