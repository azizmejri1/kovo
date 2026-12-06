/**
 * Bracket-balanced decorator spans for the polyglot policy-model extractor (`policy-model-extractor.ts`). Language grammar only.
 *
 * A multi-line decorator argument (`@UseGuards(\n  AccessPolicyGuard({\n    flags: [..],\n  }),\n)`) carries `{` / `}` / `(`
 * lines that a line-shape lookback mistakes for statement ends, truncating the decorator group above a handler (its
 * `@Mutation` / `@Get` route decorator is lost) and its nested properties for handlers. These helpers scan by bracket balance
 * instead (strings and `//` comments stripped), bounded by `MAX_DECORATOR_SPAN_LINES`.
 */
import { stripStrings } from './policy-callee-guards.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'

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
    out.push({
      line: k,
      text: lines
        .slice(k, close + 1)
        .map(l =>
          l
            .replace(/\/\*.*?\*\//g, ' ')
            .replace(/(?:^|\s)\/\/.*$/, '')
            .trim(),
        )
        .join(' '),
    })
    k = close
  }
  return out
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
