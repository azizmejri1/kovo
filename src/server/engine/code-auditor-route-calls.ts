/**
 * Express / Hono-style route-registration call parsing for the Code Auditor sibling guard-asymmetry scan
 * (`code-auditor-sinks.ts`). Purely structural: a route call's wrappers are the middleware arguments between its path
 * literal and its handler. Receiver-prefixed calls (`router.post(`, `uploadRoutes.post(`) and, in files that reference
 * a `Hono` / `Router` instance, chained registrations (`new Hono().post(..).post(..)` or a line starting `.post(`)
 * are recognized. Request-schema validator middleware (`zValidator('form', S)`) shapes input, never gates access, so it
 * is never a wrapper.
 */

export const parenDepth = (text: string): number =>
  (text.match(/\(/g) ?? []).length - (text.match(/\)/g) ?? []).length

/** Split a call's argument text at top-level commas (string literals and nested brackets are respected). */
export function topLevelArgs(text: string): string[] {
  const args: string[] = []
  let depth = 0,
    quote: string | null = null,
    cur = ''
  for (const ch of text) {
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break
      depth -= 1
    } else if (ch === ',' && depth === 0) {
      args.push(cur.trim())
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur.trim()) args.push(cur.trim())
  return args
}

/** Leading identifier chain of a middleware argument (`passport.authenticate('jwt')` -> `passport.authenticate`). */
export const calleeOf = (arg: string): string | null =>
  /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)/.exec(arg)?.[1] ?? null

const JS_ROUTE_CALL =
  /\b(app|router|api|routes?|server|[a-z]\w*(?:Router|Routes?))\.(get|post|put|patch|delete|all)\s*\(/g
/** A chained registration: `.post(` opening a line, or directly after a closing paren (`new Hono().post(`). */
const CHAINED_ROUTE_CALL = /(?:^\s*|\)\s*)\.(get|post|put|patch|delete|all)\s*\(/g
/** Files whose chained `.verb(` calls are route registrations (an app / router instance is referenced). */
const CHAINED_ROUTER_FILE = /\b(?:Hono|Router)\b/

/** Request-schema validator middleware (Hono / Zod / Valibot / ArkType / TypeBox): input shaping, never a guard. */
const SCHEMA_VALIDATOR_CALLEES: ReadonlySet<string> = new Set([
  'sValidator',
  'zValidator',
  'validator',
  'vValidator',
  'arktypeValidator',
  'typeboxValidator',
])

const isSchemaValidator = (callee: string): boolean =>
  SCHEMA_VALIDATOR_CALLEES.has(callee) ||
  SCHEMA_VALIDATOR_CALLEES.has(callee.split('.').pop() ?? callee)

/** One route registration: its 1-based line, path argument text, and structural middleware wrappers. */
export interface JsRouteCall {
  readonly line: number
  readonly pathArg: string
  readonly wrappers: ReadonlySet<string>
}

/** True when chained `.verb(` calls in this file text register routes (`new Hono()`, `Router()`). */
export const chainsRouteCalls = (fileText: string): boolean => CHAINED_ROUTER_FILE.test(fileText)

function routeCallAt(lines: readonly string[], i: number, argStart: number): [JsRouteCall, number] {
  // Middleware may wrap onto the next lines: read until the call's argument list closes (bounded lookahead).
  let span = lines[i]!.slice(argStart)
  for (let k = i + 1; k < lines.length && k - i <= 2 && parenDepth(`(${span}`) > 0; k += 1)
    span += ` ${lines[k]!}`
  const args = topLevelArgs(span)
  const wrappers = new Set<string>()
  for (const arg of args.slice(1, -1)) {
    const callee = calleeOf(arg)
    if (callee && callee !== 'async' && callee !== 'function' && !isSchemaValidator(callee))
      wrappers.add(callee)
  }
  return [{ line: i + 1, pathArg: args[0] ?? '', wrappers }, args.length]
}

/**
 * Route registrations on line `i` whose first argument is a string literal, in source order. Chained matches count
 * only when `chained` (the file references a router instance) and the call carries a path plus a handler.
 */
export function jsRouteCallsAt(
  lines: readonly string[],
  i: number,
  chained: boolean,
): JsRouteCall[] {
  const line = lines[i]!
  const starts = new Map<number, boolean>()
  for (const m of line.matchAll(JS_ROUTE_CALL)) starts.set(m.index + m[0].length, false)
  if (chained)
    for (const m of line.matchAll(CHAINED_ROUTE_CALL))
      if (!starts.has(m.index + m[0].length)) starts.set(m.index + m[0].length, true)
  const out: JsRouteCall[] = []
  for (const [argStart, isChained] of [...starts].sort((a, b) => a[0] - b[0])) {
    if (!/^\s*["'`]/.test(line.slice(argStart))) continue
    const [call, argCount] = routeCallAt(lines, i, argStart)
    if (!isChained || argCount >= 2) out.push(call)
  }
  return out
}
