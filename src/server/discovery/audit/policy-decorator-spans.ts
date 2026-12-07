/**
 * Bracket-balanced decorator spans for the polyglot policy-model extractor (`policy-model-extractor.ts`). Language grammar only.
 *
 * A multi-line decorator argument (`@UseGuards(\n  AccessPolicyGuard({\n    flags: [..],\n  }),\n)`) carries `{` / `}` / `(`
 * lines that a line-shape lookback mistakes for statement ends, truncating the decorator group above a handler (its
 * `@Mutation` / `@Get` route decorator is lost) and its nested properties for handlers. These helpers scan by bracket balance
 * instead (strings and `//` comments stripped), bounded by `MAX_DECORATOR_SPAN_LINES`.
 */
import {
  balancedSlice,
  enclosingSymbolAt,
  identifiersIn,
  type SymbolStyle,
} from './data-access-obligations.ts'
import { classRoutePrefix, namesNonVacuousGuard, stripStrings } from './policy-callee-guards.ts'
import type { GuardVerdictIndex } from './guard-body-liveness.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import { POLICY_ENTITY_KEY_SCAN_LINES } from '../../core/budgets/run-safety-budgets-workload.ts'

// kovo-cap: physical:decorator-span-scan (one decorator argument list; a longer span is not a decorator, fail closed)
const MAX_DECORATOR_SPAN_LINES = 64
const DECORATOR_LINE_RE = /^\s*@[A-Za-z_$]/
const USE_GUARDS_LINE_RE = /^\s*@UseGuards\s*\(/

/** Closers minus openers on one line (strings / `//` comments stripped): > 0 closes a span opened above. */
function bracketNet(line: string): number {
  let net = 0
  for (const ch of stripStrings(line)) {
    if (ch === ')' || ch === '}' || ch === ']') net += 1
    else if (ch === '(' || ch === '{' || ch === '[') net -= 1
  }
  return net
}

/** Line (0-based) closing the multi-line decorator argument span opened on `open`, or -1 when balanced / unbalanced. */
function spanClose(lines: readonly string[], open: number): number {
  let depth = bracketNet(lines[open] ?? '')
  if (depth >= 0) return -1
  for (let j = open + 1; j < lines.length && j - open <= MAX_DECORATOR_SPAN_LINES; j += 1) {
    depth += bracketNet(lines[j] ?? '')
    if (depth >= 0) return depth === 0 ? j : -1
  }
  return -1
}

/** Lines (0-based) strictly inside a multi-line `@Decorator(...)` argument span: after its opener line, through its closer. */
export function decoratorArgSpanLines(lines: readonly string[]): Uint8Array {
  const out = new Uint8Array(lines.length)
  for (let k = 0; k < lines.length; k += 1) {
    if (!DECORATOR_LINE_RE.test(lines[k] ?? '')) continue
    const close = spanClose(lines, k)
    for (let j = k + 1; j <= close; j += 1) out[j] = 1
    if (close > k) k = close
  }
  return out
}

/**
 * First line (0-based) of the decorator group above the declaration line `from`. When `balanced`, a line closing brackets opened above
 * (`}),` / `)`) joins the group only when its balanced span opens on a decorator line (`@UseGuards(`) below `floor`; any other
 * line is accepted by `plain` (the caller's line-shape rule) within `window` lines of `from` (span lines not counted).
 */
export function decoratorGroupStart(
  lines: readonly string[],
  from: number,
  floor: number,
  window: number,
  balanced: boolean,
  plain: (trimmed: string, line: number) => boolean,
): number {
  let deco = from,
    spanned = 0 // decorator span lines never count against the line-shape window
  while (deco > 0 && from - deco - spanned < window && deco - 1 > floor) {
    const t = (lines[deco - 1] ?? '').trim()
    if (balanced && bracketNet(t) > 0) {
      let depth = 0,
        k = deco - 1
      for (; k > floor && deco - 1 - k < MAX_DECORATOR_SPAN_LINES; k -= 1) {
        depth += bracketNet(lines[k] ?? '')
        if (depth <= 0) break
      }
      if (depth !== 0 || k <= floor || !DECORATOR_LINE_RE.test(lines[k] ?? '')) break
      spanned += deco - 1 - k
      deco = k
      continue
    }
    if (!plain(t, deco - 1)) break
    deco -= 1
  }
  return deco
}

/** One decorator span `lines[open..close]` joined onto one line (block and `//` comments stripped). */
const joinSpan = (lines: readonly string[], open: number, close: number): string =>
  lines
    .slice(open, close + 1)
    .map(l =>
      l
        .replace(/\/\*.*?\*\//g, ' ')
        .replace(/(?:^|\s)\/\/.*$/, '')
        .trim(),
    )
    .join(' ')

/** Complete multi-line `@UseGuards(...)` spans in `lines[from, to)`, each joined onto one line, keyed by its opener line. */
export function multiLineUseGuardsSpans(
  lines: readonly string[],
  from: number,
  to: number,
): { readonly line: number; readonly text: string }[] {
  const out: { line: number; text: string }[] = []
  for (let k = from; k < to; k += 1) {
    if (!USE_GUARDS_LINE_RE.test(lines[k] ?? '')) continue
    const close = spanClose(lines, k)
    if (close < 0) continue
    out.push({ line: k, text: joinSpan(lines, k, close) })
    k = close
  }
  return out
}

/**
 * Every line of `lines[from, to)` as decorator text: a complete multi-line `@Decorator(\n ..\n)` span is joined onto its opener
 * line (its inner lines are never yielded again); any other line is yielded as-is.
 */
export function decoratorTexts(
  lines: readonly string[],
  from: number,
  to: number,
): { readonly line: number; readonly text: string }[] {
  const out: { line: number; text: string }[] = []
  for (let k = Math.max(0, from); k < to; k += 1) {
    const close = DECORATOR_LINE_RE.test(lines[k] ?? '') ? spanClose(lines, k) : -1
    out.push({ line: k, text: close > k ? joinSpan(lines, k, close) : (lines[k] ?? '') })
    if (close > k) k = close
  }
  return out
}

/**
 * Line-shape rule of a decorator group (method or class): decorator / attribute / blank lines, and for brace languages comment
 * lines plus continuation lines of a decorator argument list opened above (no statement end, no declaration).
 */
export function decoratorLineShape(
  lines: readonly string[],
  style: SymbolStyle,
  brace: boolean,
): (trimmed: string, line: number) => boolean {
  return (t, k) => {
    const decoAbove = lines.slice(Math.max(0, k - 11), k).some(x => /^\s*@/.test(x))
    const continuation =
      decoAbove && !/[;{}]$/.test(t) && enclosingSymbolAt([t], 1, style).name === '(module)'
    return /^(?:@|#)/.test(t) || t === '' || (brace && (/^(?:\*|\/)/.test(t) || continuation))
  }
}

/** First line (0-based) of the bracket-balanced decorator group above the class declaration on `classLine`. */
export function classDecoratorGroupStart(
  lines: readonly string[],
  classLine: number,
  brace: boolean,
  style: SymbolStyle = 'js',
): number {
  return decoratorGroupStart(
    lines,
    classLine,
    -1,
    24,
    brace,
    decoratorLineShape(lines, style, brace),
  )
}

/** Class route prefix (`@Controller(..)`, multi-line spans joined) of the class decorator group `lines[from, to)`. */
export function classDecoratorRoutePrefix(
  lines: readonly string[],
  from: number,
  to: number,
): string | undefined {
  for (const d of decoratorTexts(lines, from, to)) {
    const prefix = classRoutePrefix(d.text)
    if (prefix !== undefined) return prefix
  }
  return undefined
}

/**
 * Does a handler's own decorator group or its enclosing class's decorator group name a restricting guard whose body is not proven
 * vacuous (unresolved / unknown / non-admin)? Its restriction is unknown, so it is never a cleanly unguarded operation (fail closed).
 * `deco` / `start` are 1-based (first decorator line, declaration line).
 */
export function namesUnprovenGuard(
  lines: readonly string[],
  u: { readonly deco: number; readonly start: number; readonly cls?: string | undefined },
  index: GuardVerdictIndex,
): boolean {
  if (namesNonVacuousGuard(lines.slice(Math.max(0, u.deco - 1), u.start).join('\n'), index))
    return true
  const head = u.cls ? `class ${u.cls}` : ''
  const classIdx = head
    ? lines.findIndex(l => l.includes(head) && !/^\w/.test(l.slice(l.indexOf(head) + head.length)))
    : -1
  if (classIdx < 0) return false
  return namesNonVacuousGuard(
    lines.slice(classDecoratorGroupStart(lines, classIdx, true), classIdx).join('\n'),
    index,
  )
}

interface SchemaPremiseLike {
  readonly kind: string
  readonly file: string
  readonly line: number
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
}
/**
 * Does a handler unit carry its OWN privileged `schema_role_annotation` premise (a declarative NestJS access policy bound at
 * its declaration line, or a schema directive on its operation key)? Such a unit is role-guarded, never a weak-guard lead.
 */
export function ownSchemaPremiseMatcher(
  premises: readonly SchemaPremiseLike[],
  privRoles: (roles: readonly string[]) => string[],
): (u: {
  readonly file: string
  readonly start: number
  readonly routeHint?: string | undefined
}) => boolean {
  const own = premises.filter(
    p => p.kind === 'schema_role_annotation' && privRoles(p.requiredRoles).length > 0,
  )
  const at = new Set(own.map(p => `${p.file}:${p.line}`)),
    ops = new Set(own.map(p => p.operationHint))
  return u =>
    at.has(`${u.file}:${u.start}`) ||
    (u.routeHint !== undefined && ops.has(canonicalRoleOperationKey(u.routeHint)))
}

/** Entity-key identifier by naming shape (`id`, `userId`, `team_id`, `orgID`, plurals): a convention, not a vocabulary. */
function isEntityKey(name: string): boolean {
  const n = name.endsWith('s') ? name.slice(0, -1) : name
  return n === 'id' || n.endsWith('_id') || n.endsWith('ID') || (n.length > 2 && n.endsWith('Id'))
}

/**
 * A parameter (optionally decorated WITH arguments, so never an argument-less injected `@X()` value) annotated with a
 * declared PascalCase type: an opaque client input object whose fields (possibly an entity key) are not visible here.
 */
const OPAQUE_INPUT_PARAM_RE = /(?:^|,)\s*(?:@[\w$]+\(\s*[^)\s][^)]*\)\s*)?[\w$]+\??\s*:\s*[A-Z]/

/**
 * Can the 1-based `[start, end]` handler's client select WHICH record it writes? Structural: the first parenthesised
 * group that is not a decorator argument list (its parameter list, or a tRPC `.input(..)` schema; an inline callback
 * group descends to the callback's own parameters) names an entity-key identifier or takes an opaque typed input object.
 * A handler whose visible input proves no entity key writes an implicit record (caller-bound or global) and is never the
 * over-permissive target of a privileged sibling group (fail closed).
 */
export function acceptsTargetInput(
  lines: readonly string[],
  start: number,
  end: number,
  onScanCut?: () => void,
): boolean {
  const from = Math.max(0, start - 1),
    stop = Math.min(lines.length, end)
  // A header longer than the cap whose parameter group never closes inside the window is a truncated scan: fail
  // closed (no target input) and report it via `onScanCut` (policy-model truncation), never silently.
  const cut = stop - from > POLICY_ENTITY_KEY_SCAN_LINES
  const text = lines.slice(from, Math.min(stop, from + POLICY_ENTITY_KEY_SCAN_LINES)).join('\n')
  const unclosed = (i: number): boolean => balancedSlice(text, i) === '' && text[i + 1] !== ')'
  for (let i = text.indexOf('('); i >= 0; i = text.indexOf('(', i + 1)) {
    if (cut && unclosed(i)) break
    let j = i
    while (j > 0 && /[\w$]/.test(text[j - 1]!)) j -= 1
    if (text[j - 1] === '@') {
      i += balancedSlice(text, i).length + 1 // skip the whole decorator argument list
      continue
    }
    const group = balancedSlice(text, i),
      inner = group.trimStart().replace(/^async\s*/, '')
    const params = inner.startsWith('(') ? balancedSlice(inner, 0) : group
    return identifiersIn(params).some(isEntityKey) || OPAQUE_INPUT_PARAM_RE.test(params)
  }
  if (cut) onScanCut?.()
  return false
}
