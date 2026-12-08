/**
 * Multi-line role-set call-argument guards for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * Next.js App Router route handlers, `'use server'` Server Actions and tRPC `.use(...)` chains often hand the allowed
 * role set to an authorization helper as an object or positional argument that spans several lines:
 *
 *   await assertAccess({ userId, access: [{ type: 'org', roles: ['owner', 'manager'] }] })
 *   if (!isRoleIn(membership.role, ['owner', 'manager'])) return forbidden()
 *   .use(requireRoleIn({ allowedRoles: ['OWNER', 'ADMIN'] }))
 *
 * The line-local guard grammar cannot see the call that encloses a multi-line argument. This pass balances brackets
 * backwards from each role-set literal to its enclosing call, and emits a guard ONLY when (0-FP direction):
 *   - the literal is an explicit role set whose every token is a privileged role (an allow set naming `member`,
 *     `viewer` or an unknown token does not restrict ordinary members);
 *   - it is a role-set key (`roles:`, or a qualified `allowedRoles:` / `minRole:`; a bare singular `role:` is a
 *     write payload) reached only through object / array literals, never through a `data:` / `where:` / write key;
 *     or a positional array argument of the call itself;
 *   - the call is the condition of a negated `if (!call(..))` whose consequent is an authorization deny (a validation
 *     error is input checking), or its result is discarded (`await call(..);`) / passed to `.use(..)` / returned
 *     (`return call(..)`, a concise arrow body `=> call(..)`) AND every same-named in-repo definition carries a live
 *     deny signal (the helper throws / rejects; an unresolved helper never counts). A definition with no deny exit of
 *     its own still denies when it discards / returns a call to a denying helper whose argument list forwards the very
 *     declared parameter (positional slot, or destructured property key) that receives the role-set literal at the
 *     guarded call site: at most `MAX_FORWARD_DEPTH` (2) levels of purely structural parameter forwarding (wrapper ->
 *     wrapper -> directly denying helper), where an inner wrapper counts only through the argument occupying one of ITS
 *     forwarded slots; bounded per level, so acyclic by construction. A boolean predicate has no deny exit, so returning
 *     it never guards. Assigned and property values are data, never a guard;
 *   - a role-keyed object inside an array has no sibling element without a role-set key (`access: [{ roles }, { team }]`
 *     is an OR of grant paths, so the roles alone restrict nobody).
 * Language grammar only, zero target-app identifiers; every scan is bounded by the enclosing statement / file.
 */
import { maskDeadCode } from './guard-body-liveness.ts'
import { deniesOnMatch } from './policy-callee-guards.ts'
import { buildConstRoleMapIndex, type ConstRoleMapIndex } from './policy-const-role-maps.ts'
import { allowSetRoles } from './policy-role-sets.ts' // every token privileged, else no role

/** Role / deny vocabulary of the extractor (injected so this module carries no word list of its own). */
export interface CallArgRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  /** True when a deny-exit statement carries authorization-deny grammar (`throw new ForbiddenError(..)`). */
  readonly deniesAuthz: (statement: string) => boolean
}
/** Structural shape of an extractor handler / helper unit (1-based inclusive line span). */
export interface CallArgUnitLike {
  readonly name: string
  readonly file: string
  readonly deco: number
  readonly start: number
  readonly end: number
}
export interface CallArgSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
export interface CallArgRoleGuard {
  readonly line: number
  readonly roles: readonly string[]
  readonly text: string
}

const TS_EXT_RE = /^\.[cm]?[jt]sx?$/
/** Role-set key + its literal value (group 1 array body, group 2 scalar). */
const ROLE_SET_KEY_RE =
  /\b(?:roles|[a-z]\w*Roles?)\s*:\s*(?:\[([^\]]*)\]|('[\w-]+'|"[\w-]+"|[A-Z]\w*(?:\.\w+)+))/g
const ROLE_SET_KEY_TEST_RE = /\b(?:roles|[a-z]\w*Roles?)\s*:/
/** Positional array literal of role tokens (group 1 body). */
const ROLE_ARRAY_RE =
  /\[\s*((?:'[\w-]+'|"[\w-]+"|[A-Z]\w*(?:\.\w+)+)(?:\s*,\s*(?:'[\w-]+'|"[\w-]+"|[A-Z]\w*(?:\.\w+)+))*)\s*,?\s*\]/g
const ROLE_ARRAY_TEST_RE = /\[\s*['"A-Z]/
/**
 * Filter key over a constant lookup (group 1 key, 2 `{ in:` wrapper, 3 constant, 5 bracket key, 6 dot key): `roles: MAP['K']`,
 * `teamRole: { in: MAP.K }`, `orgRole: { in: PRIVILEGED }`. The key NAME never decides: only a constant that resolves
 * (`policy-const-role-maps.ts`) to an all-privileged role set binds.
 */
const CONST_KEY_RE =
  /\b([a-z][\w$]*)\s*:\s*(\{\s*in\s*:\s*)?([A-Z][\w$]*)(?:\s*\[\s*(['"])([\w-]+)\4\s*\]|\.([A-Z][\w$]*))?(?![\w$.[(])/g
/**
 * Negated membership test over a constant lookup: `if (!MAP['K'].includes(x))` / `if (!SET.has(x))` (group 1 constant,
 * 3 / 4 key). The tested expression's NAME never decides: the constant must resolve to an all-privileged role set.
 */
const CONST_INCLUDES_RE =
  /\bif\s*\(\s*!\s*([A-Z][\w$]*)(?:\s*\[\s*(['"])([\w-]+)\2\s*\]|\.([A-Z][\w$]*))?\s*\.(?:includes|has)\(\s*[\w$?.]+\s*\)\s*\)/g
const PAYLOAD_KEY_RE = /^(?:data|values|create|update|set|where)$/
const CONTROL_RE = /^(?:if|for|while|switch|catch|return)$/
const IDENT_CHAR_RE = /[\w$]/
const NEG_IF_LEAD_RE = /(?:^|\belse)\s*\bif\s*(\()\s*!\s*\(?\s*(?:await\s+)?$/d
const DISCARDED_LEAD_RE = /^\s*(?:await\s+)?$/
const USE_ARG_LEAD_RE = /\.\s*use\s*\(\s*$/
/** Returned call: explicit `return` or a concise arrow body (guards only through a denying callee). */
const RETURNED_LEAD_RE = /(?:=>|\breturn)\s*(?:await\s+)?$/
/** Callee identifier immediately followed by its argument list. */
const CALL_SITE_RE = /([A-Za-z_$][\w$]*)\s*\(/g
const IDENT_TOKEN_RE = /[A-Za-z_$][\w$]*/g
const IDENT_ONLY_RE = /^[A-Za-z_$][\w$]*$/
/** Exit statement of a helper body: `throw`, promise `reject(..)`, or a 401 / 403 status response. */
const DENY_EXIT_RE = /\bthrow\b|\breject\s*\(|\bstatus\s*[:(]\s*40[13]\b/
/** Bounded acyclic wrapper-forwarding depth (structural parameter forwarding; 2 = wrapper -> wrapper -> denying helper). */
const MAX_FORWARD_DEPTH = 2

/** Same-length masking of string / comment contents so bracket balancing never counts quoted or commented text. */
function maskSource(text: string): string {
  const blank = (s: string): string => s.replace(/[^\n]/g, ' ')
  return text
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .split('\n')
    .map(l =>
      l
        .replace(/(["'`])(?:\\.|(?!\1).)*\1/g, s => `${s[0]}${blank(s.slice(1, -1))}${s[0]}`)
        .replace(/\/\/.*$/, blank),
    )
    .join('\n')
}

const prevNonSpace = (mk: string, k: number): number => {
  let i = k - 1
  while (i >= 0 && /\s/.test(mk[i]!)) i -= 1
  return i
}
const nextNonSpace = (mk: string, k: number): number => {
  let i = k
  while (i < mk.length && /\s/.test(mk[i]!)) i += 1
  return i
}
/** Identifier ending right before index `k` (whitespace skipped). */
function identBefore(
  mk: string,
  k: number,
): { readonly name: string; readonly start: number } | undefined {
  const end = prevNonSpace(mk, k) + 1
  let start = end
  while (start > 0 && IDENT_CHAR_RE.test(mk[start - 1]!)) start -= 1
  return start < end && !/^\d/.test(mk.slice(start, end))
    ? { name: mk.slice(start, end), start }
    : undefined
}

interface EnclosingCall {
  readonly callee: string
  readonly calleeStart: number
  readonly open: number
  /** Unmatched `{` / `[` literal openers between the anchor and the call, innermost first. */
  readonly path: readonly number[]
}
/** Innermost call whose argument list holds index `p`, reached only through object / array literals. */
function enclosingCall(mk: string, p: number): EnclosingCall | undefined {
  const path: number[] = []
  let pending = 0
  for (let k = p - 1; k >= 0; k -= 1) {
    const c = mk[k]
    if (c === ')' || c === ']' || c === '}') pending += 1
    else if (c === '(' || c === '[' || c === '{') {
      if (pending > 0) {
        pending -= 1
        continue
      }
      if (c === '(') {
        const id = identBefore(mk, k)
        return id && !CONTROL_RE.test(id.name)
          ? { callee: id.name, calleeStart: id.start, open: k, path }
          : undefined
      }
      const prev = mk[prevNonSpace(mk, k)]
      if (prev !== '(' && prev !== ',' && prev !== ':' && prev !== '[') return undefined // block body / index access
      if (prev === ':') {
        const key = identBefore(mk, prevNonSpace(mk, k))
        if (key && PAYLOAD_KEY_RE.test(key.name)) return undefined
      }
      path.push(k)
    }
  }
  return undefined
}

/** Index of the bracket closing the opener at `open` (or -1). */
function closeOf(mk: string, open: number): number {
  for (let k = open, depth = 0; k < mk.length; k += 1) {
    const c = mk[k]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if ((c === ')' || c === ']' || c === '}') && (depth -= 1) === 0) return k
  }
  return -1
}

/** Top-level elements of the array literal opened at `open` (source text, same offsets as the mask). */
function arrayElements(src: string, mk: string, open: number): string[] {
  const close = closeOf(mk, open),
    out: string[] = []
  if (close < 0) return out
  let from = open + 1
  for (let k = from, depth = 0; k <= close; k += 1) {
    const c = mk[k]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') depth -= 1
    if ((c === ',' && depth === 0) || k === close) {
      if (src.slice(from, k).trim()) out.push(src.slice(from, k))
      from = k + 1
    }
  }
  return out
}

/** Start of the statement holding `k`: after the previous `;` / `{` / `}`, or an ASI newline outside any bracket. */
function statementStart(mk: string, k: number): number {
  let i = k - 1
  while (i >= 0 && mk[i] !== ';' && mk[i] !== '{' && mk[i] !== '}') i -= 1
  let start = i + 1
  for (let j = start, depth = 0; j < k; j += 1) {
    const c = mk[j]
    if (c === '(' || c === '[') depth += 1
    else if (c === ')' || c === ']') depth -= 1
    else if (c === '\n' && depth <= 0) start = j + 1
  }
  return start
}

/** Start of the member chain ending at the callee (`this.authz.check` -> `this`). */
function chainStart(mk: string, calleeStart: number): number {
  let start = calleeStart
  for (;;) {
    let dot = prevNonSpace(mk, start)
    if (mk[dot] !== '.') return start
    if (mk[dot - 1] === '?') dot -= 1
    const id = identBefore(mk, dot)
    if (!id) return start
    start = id.start
  }
}

/**
 * True when the negated `if (!call(..))` opened by the lead's `(` has a deny consequent carrying authorization-deny
 * grammar (`throw new ForbiddenError(..)`, a 403 response); a validation error is input checking, not a role gate.
 */
function negatedIfDenies(
  src: string,
  mk: string,
  lines: readonly string[],
  ifOpen: number,
  tools: CallArgRoleTools,
): boolean {
  const close = closeOf(mk, ifOpen)
  if (close < 0) return false
  const lineEnd = src.indexOf('\n', close),
    stop = lineEnd < 0 ? src.length : lineEnd
  const closeLine = src.slice(0, close).split('\n').length
  const cond = mk.slice(ifOpen, close + 1).replace(/\s+/g, ' '),
    tail = src.slice(close + 1, stop)
  const post = lines.slice(closeLine, closeLine + 3).join('\n')
  const consequent = `${tail} ${post.replace(/^\s*[{}]?\s*/, '')}`.trim()
  return deniesOnMatch('if ', `${cond}${tail}`, post) && tools.deniesAuthz(consequent)
}

/** Top-level comma-separated parts of `t` between `from` and `to` (bracket-balanced). */
function topLevelParts(t: string, from: number, to: number): string[] {
  const out: string[] = []
  let s = from
  for (let k = from, depth = 0; k <= to; k += 1) {
    const c = t[k]
    if (k < to && (c === '(' || c === '[' || c === '{')) depth += 1
    else if (k < to && (c === ')' || c === ']' || c === '}')) depth -= 1
    if (k === to || (c === ',' && depth === 0)) {
      out.push(t.slice(s, k).trim())
      s = k + 1
    }
  }
  return out
}

/** Offset of the first top-level type annotation / optional mark / default of a declaration (or its length). */
function bindingCut(t: string): number {
  for (let k = 0, depth = 0; k < t.length; k += 1) {
    const c = t[k]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') depth -= 1
    else if (depth === 0 && (c === ':' || c === '=' || c === '?')) return k
  }
  return t.length
}
const bindingHead = (t: string): string => t.slice(0, bindingCut(t)).trim()

/**
 * Forwardable slots of the declared parameter `t` at position `i`: `#i` binds the whole positional parameter, `.key`
 * one destructured object property. Rest elements and nested patterns bind no slot; any other shape is unresolvable
 * (`undefined`, fail-closed for the whole parameter list).
 */
function paramSlots(t: string, i: number): Array<readonly [string, string]> | undefined {
  const head = bindingHead(t.replace(/^\.\.\./, ''))
  if (IDENT_ONLY_RE.test(head)) return [[`#${i}`, head]]
  if (!head.startsWith('{') || !head.endsWith('}')) return undefined
  const out: Array<readonly [string, string]> = []
  for (const prop of topLevelParts(head, 1, head.length - 1)) {
    if (!prop || prop.startsWith('...')) continue
    const cut = bindingCut(prop),
      key = prop.slice(0, cut).trim()
    const value = prop[cut] === ':' ? bindingHead(prop.slice(cut + 1)) : key
    if (IDENT_ONLY_RE.test(key) && IDENT_ONLY_RE.test(value)) out.push([`.${key}`, value])
  }
  return out
}

/** Identifiers referenced as values inside `mk[from, to)`: property names (`a.b`, `a?.b`) and object keys excluded. */
function valueIdents(mk: string, from: number, to: number): Set<string> {
  const refs = new Set<string>()
  for (const m of mk.slice(from, to).matchAll(IDENT_TOKEN_RE)) {
    const at = from + m.index,
      prev = prevNonSpace(mk, at)
    if (IDENT_CHAR_RE.test(mk[at - 1] ?? '')) continue
    if (mk[prev] === '.' && mk.slice(prev - 2, prev + 1) !== '...') continue
    if (mk[nextNonSpace(mk, at + m[0].length)] === ':') continue
    refs.add(m[0])
  }
  return refs
}

/**
 * Identifiers referenced as values inside the arguments of the call opened at `open` that occupy a forwarded slot of
 * `slots`: positional argument `i` for `#i`, or property `k` of an object-literal argument for `.k` (shorthand `{ k }`).
 */
function slotArgIdents(
  mk: string,
  open: number,
  close: number,
  slots: ReadonlySet<string>,
): Set<string> {
  const refs = new Set<string>()
  const add = (t: string): void => {
    for (const r of valueIdents(t, 0, t.length)) refs.add(r)
  }
  for (const [i, arg] of topLevelParts(mk, open + 1, close).entries()) {
    if (slots.has(`#${i}`)) add(arg)
    else if (arg.startsWith('{') && arg.endsWith('}')) {
      for (const prop of topLevelParts(arg, 1, arg.length - 1)) {
        const cut = bindingCut(prop),
          key = prop.slice(0, cut).trim()
        if (IDENT_ONLY_RE.test(key) && slots.has(`.${key}`))
          add(prop[cut] === ':' ? prop.slice(cut + 1) : key)
      }
    }
  }
  return refs
}

/**
 * Parameter slots unit `u` (live lines `ls`) forwards into a discarded / returned call to a directly denying in-repo
 * helper (`direct`: a slot counts when its declared binding is referenced as a value anywhere in that call's argument
 * list) or to a delegating helper of a previous hop level (`via`: only through the argument occupying one of ITS
 * forwarded slots, `slotArgIdents`). Fail-closed: a unit whose first parameter list is not immediately followed by its
 * body (`=>` / `{` / return type), or holds an unresolvable parameter shape, forwards nothing.
 */
function forwardedSlots(
  ls: readonly string[],
  u: CallArgUnitLike,
  direct: ReadonlyMap<string, boolean>,
  via: ReadonlyMap<string, ReadonlySet<string>>,
): Set<string> {
  const out = new Set<string>()
  const mk = maskSource(ls.slice(u.start - 1, u.end).join('\n'))
  const p0 = mk.indexOf('('),
    p1 = p0 < 0 ? -1 : closeOf(mk, p0)
  if (p1 < 0 || !/^\s*(?:=>|\{|:)/.test(mk.slice(p1 + 1))) return out
  const bindings: Array<readonly [string, string]> = []
  for (const [i, part] of topLevelParts(mk, p0 + 1, p1).entries()) {
    const slots = part ? paramSlots(part, i) : []
    if (!slots) return out
    bindings.push(...slots)
  }
  for (const m of mk.slice(p1 + 1).matchAll(CALL_SITE_RE)) {
    const at = p1 + 1 + m.index,
      open = at + m[0].length - 1
    const viaSlots = direct.get(m[1]!) === true ? undefined : via.get(m[1]!)
    if (m[1] === u.name || (direct.get(m[1]!) !== true && !viaSlots?.size)) continue
    const head = chainStart(mk, at),
      lead = mk.slice(statementStart(mk, head), head)
    if (!DISCARDED_LEAD_RE.test(lead) && !RETURNED_LEAD_RE.test(lead)) continue
    const close = closeOf(mk, open)
    if (close < 0) continue
    const refs = viaSlots
      ? slotArgIdents(mk, open, close, viaSlots)
      : valueIdents(mk, open + 1, close)
    for (const [slot, name] of bindings) if (refs.has(name)) out.add(slot)
  }
  return out
}

/** Index of the top-level argument of the call opened at `open` that holds offset `at`. */
function argIndexAt(mk: string, open: number, at: number): number {
  let n = 0
  for (let k = open + 1, depth = 0; k < at; k += 1) {
    const c = mk[k]
    if (c === '(' || c === '[' || c === '{') depth += 1
    else if (c === ')' || c === ']' || c === '}') depth -= 1
    else if (c === ',' && depth === 0) n += 1
  }
  return n
}

/**
 * Role-set call-argument guards per unit. `units` resolve both the guarded unit (innermost span holding the anchor line)
 * and the callee deny evidence: every same-named unit has a live deny-exit statement with authorization-deny grammar
 * (a helper that only throws validation errors, or never exits, is not a guard).
 */
export function collectCallArgRoleGuards<U extends CallArgUnitLike>(
  files: readonly CallArgSourceFile[],
  units: readonly U[],
  tools: CallArgRoleTools,
): Map<U, CallArgRoleGuard[]> {
  const denies = new Map<string, boolean>(),
    byFile = new Map<string, U[]>(),
    out = new Map<U, CallArgRoleGuard[]>()
  const textOf = new Map(files.map(f => [f.rel, f.text])),
    live = new Map<string, readonly string[]>()
  const liveLines = (rel: string): readonly string[] => {
    let ls = live.get(rel)
    if (!ls) live.set(rel, (ls = maskDeadCode(textOf.get(rel) ?? '').split('\n')))
    return ls
  }
  const denyExit = (u: U): boolean => {
    const ls = liveLines(u.file)
    for (let k = u.start - 1; k < u.end && k < ls.length; k += 1) {
      if (DENY_EXIT_RE.test(ls[k]!) && tools.deniesAuthz(`${ls[k]} ${ls[k + 1] ?? ''}`)) return true
    }
    return false
  }
  for (const u of units) {
    denies.set(u.name, (denies.get(u.name) ?? true) && denyExit(u))
    const list = byFile.get(u.file)
    if (list) list.push(u)
    else byFile.set(u.file, [u])
  }
  // Bounded acyclic forwarding over the DIRECT deny map, MAX_FORWARD_DEPTH levels: a delegating definition (no deny exit
  // of its own) denies only through the parameter slots it forwards into a discarded / returned call to a directly
  // denying helper, or (level >= 2) into a forwarded slot of a helper resolved at an EARLIER level (snapshot per level,
  // so a level never feeds itself). Per level the slots of every same-named delegating definition intersect (a directly
  // denying definition admits every slot); a name already resolved with a non-empty slot set is never recomputed.
  const hop = new Map<string, ReadonlySet<string>>()
  for (let level = 1; level <= MAX_FORWARD_DEPTH; level += 1) {
    const next = new Map<string, ReadonlySet<string>>()
    for (const u of units) {
      if (denies.get(u.name) === true || hop.get(u.name)?.size || denyExit(u)) continue
      const slots = forwardedSlots(liveLines(u.file), u, denies, hop),
        prev = next.get(u.name)
      next.set(u.name, prev ? new Set([...prev].filter(x => slots.has(x))) : slots)
    }
    for (const [name, slots] of next) hop.set(name, slots)
  }
  /** The call-site role set reaches a forwarded slot of a delegating callee (positional or direct object key). */
  const viaHop = (
    mk: string,
    call: EnclosingCall,
    at: number,
    key: string | undefined,
  ): boolean => {
    const slots = hop.get(call.callee)
    if (!slots?.size) return false
    if (slots.has(`#${argIndexAt(mk, call.open, call.path.at(-1) ?? at)}`)) return true
    return call.path.length === 1 && mk[call.path[0]!] === '{' && slots.has(`.${key}`)
  }
  for (const f of files) {
    const owners = byFile.get(f.rel)
    if (!owners || !TS_EXT_RE.test(f.ext)) continue
    if (!ROLE_SET_KEY_TEST_RE.test(f.text) && !ROLE_ARRAY_TEST_RE.test(f.text)) continue
    const lines = liveLines(f.rel),
      src = lines.join('\n'),
      mk = maskSource(src)
    const anchors: Array<{
      readonly at: number
      readonly roles: string[]
      readonly keyed: boolean
      readonly key?: string
    }> = []
    for (const m of src.matchAll(ROLE_SET_KEY_RE)) {
      if (mk[m.index] !== src[m.index]) continue
      const roles = allowSetRoles(m[1] ?? m[2] ?? '', tools)
      anchors.push({
        at: m.index,
        roles,
        keyed: true,
        key: m[0].slice(0, m[0].indexOf(':')).trim(),
      })
    }
    for (const m of src.matchAll(ROLE_ARRAY_RE)) {
      const prev = mk[prevNonSpace(mk, m.index)],
        next = mk[nextNonSpace(mk, m.index + m[0].length)]
      if (mk[m.index] === '[' && (prev === '(' || prev === ',') && (next === ',' || next === ')')) {
        anchors.push({ at: m.index, roles: allowSetRoles(m[1] ?? '', tools), keyed: false })
      }
    }
    for (const a of anchors) {
      if (a.roles.length === 0) continue
      const call = enclosingCall(mk, a.at)
      if (!call || (a.keyed ? call.path.length === 0 : call.path.length > 0)) continue
      const holder = call.path[0],
        arr = call.path[1]
      if (holder !== undefined && arr !== undefined && mk[arr] === '[' && mk[holder] === '{') {
        if (!arrayElements(src, mk, arr).every(el => ROLE_SET_KEY_TEST_RE.test(el))) continue // OR of grant paths
      }
      const head = chainStart(mk, call.calleeStart),
        lead = mk.slice(statementStart(mk, head), head)
      const negIf = NEG_IF_LEAD_RE.exec(lead)
      const guarded = negIf
        ? negatedIfDenies(src, mk, lines, head - lead.length + negIf.indices![1]![0], tools)
        : (DISCARDED_LEAD_RE.test(lead) ||
            USE_ARG_LEAD_RE.test(lead) ||
            RETURNED_LEAD_RE.test(lead)) &&
          (denies.get(call.callee) === true || viaHop(mk, call, a.at, a.key))
      if (!guarded) continue
      const line = src.slice(0, a.at).split('\n').length
      const unit = owners
        .filter(u => u.deco <= line && line <= u.end)
        .sort((x, y) => y.deco - x.deco)[0]
      if (!unit) continue
      out.set(unit, [
        ...(out.get(unit) ?? []),
        { line, roles: a.roles, text: `${call.callee}(..)` },
      ])
    }
  }
  constRoleSetGuards(files, byFile, liveLines, buildConstRoleMapIndex(files, tools), tools, out)
  return out
}

/**
 * Innermost unclosed `(` / `[` / `{` before every offset of the masked source (`-1` at top level), from ONE forward pass:
 * `enclosing[k]` of an opener at `k` is its parent opener, so ancestor chains are walked structurally, never by a char window.
 */
function bracketParents(mk: string): Int32Array {
  const enclosing = new Int32Array(mk.length + 1),
    stack: number[] = []
  for (let k = 0; k < mk.length; k += 1) {
    enclosing[k] = stack.at(-1) ?? -1
    const c = mk[k]
    if (c === '(' || c === '[' || c === '{') stack.push(k)
    else if (c === ')' || c === ']' || c === '}') stack.pop()
  }
  enclosing[mk.length] = stack.at(-1) ?? -1
  return enclosing
}

/**
 * True when offset `at` sits inside a query-filter object (`where: { .. }`, `where: buildX({ .. })`), reached only through
 * object / array literals: the ancestor bracket chain (`bracketParents`) is climbed to the first call or block opener, so a
 * filter of any size binds; a write-payload key (`data:`) or any other call / block opener on the way out is not a filter.
 */
function inWhereFilter(mk: string, enclosing: Int32Array, at: number): boolean {
  for (let k = enclosing[at]!; k >= 0; k = enclosing[k]!) {
    const c = mk[k]
    if (c === '[') continue
    const prev = prevNonSpace(mk, k)
    if (c === '(') {
      const id = identBefore(mk, k),
        lead = id ? prevNonSpace(mk, chainStart(mk, id.start)) : -1
      return mk[lead] === ':' && identBefore(mk, lead)?.name === 'where'
    }
    if (mk[prev] === ':') {
      const key = identBefore(mk, prev)?.name ?? ''
      if (key === 'where') return true
      if (PAYLOAD_KEY_RE.test(key)) return false
    } else if (mk[prev] !== '(' && mk[prev] !== ',' && mk[prev] !== '[') return false
  }
  return false
}

/**
 * Names the function scopes enclosing offset `at` bind as parameters (`(req, res) => {`, `function h({ ctx, input }) {`,
 * `res => {`): each enclosing block opener after `=>` / a closed parameter list contributes its declared bindings.
 */
function enclosingParamNames(mk: string, enclosing: Int32Array, at: number): Set<string> {
  const out = new Set<string>()
  for (let k = enclosing[at]!; k >= 0; k = enclosing[k]!) {
    if (mk[k] !== '{') continue
    let end = prevNonSpace(mk, k)
    const arrow = mk.slice(end - 1, end + 1) === '=>'
    if (arrow) end = prevNonSpace(mk, end - 1)
    if (mk[end] === ')') {
      const open = enclosing[end]!
      for (const [i, part] of topLevelParts(mk, open + 1, end).entries())
        for (const [, name] of paramSlots(part, i) ?? []) out.add(name)
    } else if (arrow) {
      const id = identBefore(mk, end + 1)
      if (id) out.add(id.name)
    }
  }
  return out
}

/**
 * Object-literal argument of a discarded guard call (`await checkAccess({ .., roles: MAP['K'] })`): the call's result is
 * dropped, so it can only act by throwing — an assertion over the argument. By binding provenance only: a call rooted at
 * a parameter of an enclosing function (a request / response argument: `res.json({ .. })`) is never one, whatever the
 * parameter is named. Key, callee and parameter NAMES never decide.
 */
function discardedGuardArg(mk: string, enclosing: Int32Array, at: number): boolean {
  const call = enclosingCall(mk, at)
  if (!call || call.path.length !== 1 || mk[call.path[0]!] !== '{') return false
  const head = chainStart(mk, call.calleeStart)
  const root =
    /^[A-Za-z_$][\w$]*/.exec(mk.slice(head, call.calleeStart + call.callee.length))?.[0] ?? ''
  return (
    !enclosingParamNames(mk, enclosing, call.open).has(root) &&
    DISCARDED_LEAD_RE.test(mk.slice(statementStart(mk, head), head))
  )
}

/**
 * Fail-closed constant role-set guards (`policy-const-role-maps.ts`): any key whose value is a constant-map lookup or a
 * constant array that resolves to an all-privileged role set (single repo-wide definition; any member-tier entry, spread or
 * ambiguous definition resolves to nothing), sitting inside a `where:` filter object (`inWhereFilter`) or in the object
 * argument of a discarded guard call (`discardedGuardArg`). Also a negated `if (!MAP['K'].includes(x))` /
 * `if (!SET.has(x))` with an authorization-deny consequent. Key, callee and tested-expression names never decide.
 */
function constRoleSetGuards<U extends CallArgUnitLike>(
  files: readonly CallArgSourceFile[],
  byFile: ReadonlyMap<string, U[]>,
  liveLines: (rel: string) => readonly string[],
  maps: ConstRoleMapIndex,
  tools: CallArgRoleTools,
  out: Map<U, CallArgRoleGuard[]>,
): void {
  for (const f of files) {
    const owners = byFile.get(f.rel)
    if (
      !owners ||
      !TS_EXT_RE.test(f.ext) ||
      !/:\s*(?:\{\s*in\s*:\s*)?[A-Z]|\.(?:includes|has)\(/.test(f.text)
    )
      continue
    const lines = liveLines(f.rel),
      src = lines.join('\n'),
      mk = maskSource(src)
    let enclosing: Int32Array | undefined
    const push = (at: number, roles: readonly string[], text: string): void => {
      const line = src.slice(0, at).split('\n').length
      const unit = owners
        .filter(u => u.deco <= line && line <= u.end)
        .sort((x, y) => y.deco - x.deco)[0]
      if (unit) out.set(unit, [...(out.get(unit) ?? []), { line, roles, text }])
    }
    for (const m of src.matchAll(CONST_KEY_RE)) {
      const key = m[1]!,
        lookup = m[5] ?? m[6]
      if (mk[m.index] !== src[m.index]) continue
      const roles = maps.lookup(m[3]!, lookup)?.roles ?? []
      if (roles.length === 0) continue
      enclosing ??= bracketParents(mk)
      const ctx = inWhereFilter(mk, enclosing, m.index) || discardedGuardArg(mk, enclosing, m.index)
      if (!ctx) continue
      push(m.index, roles, `${key}: ${m[3]}${lookup ? `[${lookup}]` : ''}`)
    }
    for (const m of src.matchAll(CONST_INCLUDES_RE)) {
      const lookup = m[3] ?? m[4],
        ifOpen = m.index + m[0].indexOf('(')
      if (mk[m.index] !== src[m.index]) continue
      const hit = maps.lookup(m[1]!, lookup)
      if (hit && negatedIfDenies(src, mk, lines, ifOpen, tools))
        push(
          m.index,
          hit.roles,
          `${m[1]}${lookup ? `[${lookup}]` : ''}.${m[0].includes('.has(') ? 'has' : 'includes'}(..)`,
        )
    }
  }
}
