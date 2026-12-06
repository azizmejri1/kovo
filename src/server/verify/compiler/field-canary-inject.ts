/**
 * Field-scope canary injection into a recorded write's own wire body (`field_scope_rls` privileged mint arm).
 *
 * Slots: the plain JSON root; GraphQL `variables` (root, the object member already carrying the field, an `input` /
 * `data` envelope, or the sole object member); inline GraphQL mutation arguments (`mutation { createX(input: {...}) }`),
 * replacing an existing scalar literal or appending the field to the sole object-literal argument. A field the request
 * already carries deeper (`input.update.label`, `filter.id.eq`) binds at its unique nested position, and `fieldPath`
 * may be given in slot-path form (`body.variables.input.name`, `body.query.arg.input.name`). The canary must land
 * exactly once; anything unshapeable is `null`.
 */
import { parseJsonSafe } from '../adjudicator/v11-claim-adjudicator.ts'
import { mutateJsonPath } from './trace-to-kernel.ts'

type JsonObj = Record<string, unknown>
const isObj = (v: unknown): v is JsonObj => v !== null && typeof v === 'object' && !Array.isArray(v)
const ENVELOPE_KEYS: readonly string[] = ['input', 'data']
const NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*/
const FULL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/
const SCALAR_RE = /^[-+.\w]+/
const IGNORED_RE = /[\s,]/
// kovo-cap: render:deepest nested object a carried field is searched under (GraphQL input envelopes nest 2-4 deep)
const MAX_NEST_DEPTH = 6
const OPEN = '({['
const CLOSE = ')}]'

function hasPath(root: JsonObj, segs: readonly string[]): boolean {
  let cur: unknown = root
  for (const s of segs) {
    if (!isObj(cur) || !Object.hasOwn(cur, s)) return false
    cur = cur[s]
  }
  return true
}

/** Object paths under `root` (depth-bounded) at which `segs` already exists; `[]` itself is never returned. */
function nestedCarriers(root: JsonObj, segs: readonly string[], depth = 0): string[][] {
  if (depth >= MAX_NEST_DEPTH) return []
  return Object.keys(root).flatMap(k => {
    const child = root[k]
    if (!isObj(child)) return []
    const here = hasPath(child, segs) ? [[k]] : []
    return [...here, ...nestedCarriers(child, segs, depth + 1).map(p => [k, ...p])]
  })
}

/** JSON prefix of the GraphQL `variables` member that should carry the field at `segs`. */
function variablesPrefix(vars: JsonObj, segs: readonly string[]): string[] {
  const head = segs[0]!
  if (Object.hasOwn(vars, head)) return ['variables']
  const deep = nestedCarriers(vars, segs)
  if (deep.length === 1) return ['variables', ...deep[0]!]
  const members = Object.keys(vars)
    .filter(k => isObj(vars[k]))
    .sort((a, b) => Number(ENVELOPE_KEYS.includes(b)) - Number(ENVELOPE_KEYS.includes(a)))
  const pick =
    members.find(k => Object.hasOwn(vars[k] as JsonObj, head)) ??
    ENVELOPE_KEYS.find(k => members.includes(k)) ??
    (members.length === 1 ? members[0] : undefined)
  return pick ? ['variables', pick] : ['variables']
}

/** Index after GraphQL ignored tokens (whitespace, commas, `#` comments) starting at `i`. */
function skipIgnored(q: string, i: number): number {
  let j = i
  while (j < q.length) {
    if (q[j] === '#') {
      const nl = q.indexOf('\n', j)
      j = nl < 0 ? q.length : nl + 1
    } else if (IGNORED_RE.test(q[j]!)) j++
    else break
  }
  return j
}

/** End (exclusive) of the string literal opening at `i`; `-1` for block strings or an unterminated literal. */
function stringEnd(q: string, i: number): number {
  if (q.startsWith('"""', i)) return -1
  for (let j = i + 1; j < q.length; j++) {
    if (q[j] === '\\') j++
    else if (q[j] === '"') return j + 1
    else if (q[j] === '\n') return -1
  }
  return -1
}

/** Index of the bracket closing the one at `i` (strings and comments skipped); `-1` when unbalanced. */
function closeOf(q: string, i: number): number {
  const stack: string[] = []
  for (let j = i; j < q.length; j++) {
    const ch = q[j]!
    if (ch === '"') {
      const e = stringEnd(q, j)
      if (e < 0) return -1
      j = e - 1
    } else if (ch === '#') {
      const nl = q.indexOf('\n', j)
      if (nl < 0) return -1
      j = nl
    } else if (OPEN.includes(ch)) stack.push(CLOSE[OPEN.indexOf(ch)]!)
    else if (CLOSE.includes(ch)) {
      if (stack.pop() !== ch) return -1
      if (stack.length === 0) return j
    }
  }
  return -1
}

/** End (exclusive) of the value literal starting at `i` (`$var`, scalar, string, object, or list). */
function valueEnd(q: string, i: number): number {
  const ch = q[i] ?? ''
  if (ch === '"') return stringEnd(q, i)
  if (ch && OPEN.includes(ch)) {
    const c = closeOf(q, i)
    return c < 0 ? -1 : c + 1
  }
  const m = SCALAR_RE.exec(q.slice(ch === '$' ? i + 1 : i))
  return m ? i + (ch === '$' ? 1 : 0) + m[0].length : -1
}

interface Entry {
  readonly key: string
  readonly start: number
  readonly end: number
}

/** `name: value` entries strictly between the bracket at `open` and its `close` (`null` on any unexpected token). */
function entriesOf(q: string, open: number, close: number): Entry[] | null {
  const out: Entry[] = []
  for (let i = skipIgnored(q, open + 1); i < close; i = skipIgnored(q, i)) {
    const key = NAME_RE.exec(q.slice(i))?.[0]
    if (!key) return null
    let j = skipIgnored(q, i + key.length)
    if (q[j] !== ':') return null
    j = skipIgnored(q, j + 1)
    const end = valueEnd(q, j)
    if (end < 0 || end > close) return null
    out.push({ key, start: j, end })
    i = end
  }
  return out
}

/** Bracket span of the first root field's argument list in a `mutation` document (`null` when it has none). */
function rootArgsSpan(q: string): { open: number; close: number } | null {
  let i = skipIgnored(q, 0)
  const kw = NAME_RE.exec(q.slice(i))?.[0]
  if (kw !== 'mutation') return null
  i = skipIgnored(q, i + kw.length)
  const opName = NAME_RE.exec(q.slice(i))?.[0]
  if (opName) i = skipIgnored(q, i + opName.length)
  if (q[i] === '(') {
    const c = closeOf(q, i)
    if (c < 0) return null
    i = skipIgnored(q, c + 1)
  }
  if (q[i] !== '{') return null
  i = skipIgnored(q, i + 1)
  // Root field, optionally behind an alias (`alias: field(...)`).
  const head = NAME_RE.exec(q.slice(i))?.[0]
  if (!head) return null
  i = skipIgnored(q, i + head.length)
  if (q[i] === ':') {
    i = skipIgnored(q, i + 1)
    const field = NAME_RE.exec(q.slice(i))?.[0]
    if (!field) return null
    i = skipIgnored(q, i + field.length)
  }
  if (q[i] !== '(') return null
  const close = closeOf(q, i)
  return close < 0 ? null : { open: i, close }
}

/** True when the object literal spanning `[open, close]` already carries the full path `segs`. */
function inlineHasPath(q: string, open: number, close: number, segs: readonly string[]): boolean {
  let [o, c] = [open, close]
  for (const [d, seg] of segs.entries()) {
    const hit = entriesOf(q, o, c)?.find(e => e.key === seg)
    if (!hit) return false
    if (d === segs.length - 1) return true
    if (q[hit.start] !== '{') return false
    ;[o, c] = [hit.start, hit.end - 1]
  }
  return false
}

/** Nested object-literal spans (depth-bounded, below the argument list) that already carry the full path `segs`. */
function inlineCarriers(
  q: string,
  open: number,
  close: number,
  segs: readonly string[],
  depth = 0,
): [number, number][] {
  if (depth >= MAX_NEST_DEPTH) return []
  return (entriesOf(q, open, close) ?? [])
    .filter(e => q[e.start] === '{')
    .flatMap(e => {
      const span: [number, number] = [e.start, e.end - 1]
      const here = inlineHasPath(q, span[0], span[1], segs) ? [span] : []
      return [...here, ...inlineCarriers(q, span[0], span[1], segs, depth + 1)]
    })
}

/** Inline-argument injection of the literal `lit` at `segs`; `replaced` = an existing scalar slot was overwritten. */
function injectInline(
  q: string,
  segs: readonly string[],
  lit: string,
): { query: string; replaced: boolean; varRef?: string } | null {
  const span = rootArgsSpan(q)
  if (!span || !segs.every(s => FULL_NAME_RE.test(s))) return null
  let [open, close] = [span.open, span.close]
  const top = entriesOf(q, open, close)
  if (!top) return null
  const objs = top.filter(e => q[e.start] === '{')
  const deep = top.some(e => e.key === segs[0]) ? [] : inlineCarriers(q, open, close, segs)
  if (deep.length === 1) [open, close] = deep[0]!
  else if (!top.some(e => e.key === segs[0]) && objs.length === 1)
    [open, close] = [objs[0]!.start, objs[0]!.end - 1]
  for (const [d, seg] of segs.entries()) {
    const es = entriesOf(q, open, close)
    if (!es) return null
    const hit = es.find(e => e.key === seg)
    if (d === segs.length - 1) {
      if (!hit) {
        const at = es.length > 0 ? es.at(-1)!.end : open + 1
        const sep = es.length > 0 ? ', ' : ''
        return { query: `${q.slice(0, at)}${sep}${seg}: ${lit}${q.slice(at)}`, replaced: false }
      }
      const lead = q[hit.start]
      // A variable-bound slot (`salary: $s`) is carried by `variables.s`, never by the document text.
      if (lead === '$')
        return { query: q, replaced: false, varRef: q.slice(hit.start + 1, hit.end) }
      if (lead === '{' || lead === '[') return null
      return { query: q.slice(0, hit.start) + lit + q.slice(hit.end), replaced: true }
    }
    if (!hit || q[hit.start] !== '{') return null
    ;[open, close] = [hit.start, hit.end - 1]
  }
  return null
}

/**
 * Strip a slot-path prefix from `fieldPath` segments: `body.` always; `variables.` when the wire carries a GraphQL
 * variables object (then the path is variables-rooted, never re-enveloped); `query.arg.` for inline GraphQL arguments.
 */
function slotFormSegments(
  segs: readonly string[],
  hasVars: boolean,
  isGraphql: boolean,
): { segs: readonly string[]; root: 'variables' | null } {
  const rest = segs[0] === 'body' ? segs.slice(1) : segs
  if (hasVars && rest[0] === 'variables') return { segs: rest.slice(1), root: 'variables' }
  if (isGraphql && rest[0] === 'query' && rest[1] === 'arg')
    return { segs: rest.slice(2), root: null }
  return { segs: rest, root: null }
}

/** The recorded write body with canary `c` injected at `segs` (exactly once), or `null` when unshapeable. */
export function injectFieldCanary(
  raw: string | null,
  fieldSegs: readonly string[],
  c: string,
): string | null {
  const parsed = parseJsonSafe(raw)
  if (!isObj(parsed) || fieldSegs.length === 0) return null
  const query = typeof parsed.query === 'string' ? parsed.query : null
  const vars = query !== null && isObj(parsed.variables) ? parsed.variables : null
  const slot = slotFormSegments(fieldSegs, vars !== null, query !== null)
  const segs = slot.segs
  if (segs.length === 0) return null
  const varsPath =
    slot.root === 'variables'
      ? ['variables', ...segs]
      : vars
        ? [...variablesPrefix(vars, segs), ...segs]
        : [...segs]
  const inline =
    query !== null && slot.root !== 'variables'
      ? injectInline(query, segs, JSON.stringify(c))
      : null
  const viaInline = inline && !inline.varRef ? { ...parsed, query: inline.query } : null
  const varsCarry = vars !== null && hasPath(parsed, varsPath)
  const varsEnvelope = vars !== null && varsPath.length > segs.length + 1
  // Precedence: a slot the request already carries (variables, then inline literal), then an object envelope inside
  // `variables` (`input` / `data`), then an appended inline argument, then the plain root / `variables` placement (a
  // GraphQL document with neither a variables object nor an inline slot is unshapeable).
  const bound =
    inline?.varRef && vars ? mutateJsonPath(parsed, ['variables', inline.varRef], 'set', c) : null
  const out =
    bound ??
    (varsCarry ? mutateJsonPath(parsed, varsPath, 'set', c) : null) ??
    (inline?.replaced ? viaInline : null) ??
    (varsEnvelope ? mutateJsonPath(parsed, varsPath, 'set', c) : null) ??
    viaInline ??
    (query === null || vars ? mutateJsonPath(parsed, varsPath, 'set', c) : null)
  const text = out ? JSON.stringify(out) : ''
  return text.includes(c) && text.indexOf(c) === text.lastIndexOf(c) ? text : null
}
