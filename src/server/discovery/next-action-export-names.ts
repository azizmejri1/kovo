/**
 * C21 Unlock-1 / Council 25 W0-B: recover the `'use server'` export name of a minified Next.js `createServerReference`
 * call.
 *
 * Production client chunks often carry neither the Next 15 trailing name literal nor a readable binding
 * (`let s=(0,r.createServerReference)("<id>")`). The export name still survives in two structural places:
 *
 *   1. the bundler's export map of the same module, emitted BEFORE or AFTER the reference:
 *      - webpack / SWC Harmony getters `n.d(t,{updateFoo:()=>s})` / `n.d(t,{updateFoo:function(){return s}})`;
 *      - Turbopack object getters `e.s({"updateFoo":()=>s})`;
 *      - Next.js 15/16 Turbopack export arrays at the module foot `e.s(["updateFoo",()=>s,"deleteFoo",0,c])`;
 *      reached directly, or through a same-module wrapper chain `u=(0,i.withMiddleware)(s)` whose binding is exported;
 *   2. the SWC action-entry annotation `/* __next_internal_action_entry_do_not_use__ {"<id>":"updateFoo"} *\/`
 *      (kept in unminified / dev builds).
 *
 * Bounded structural scans only (no dynamic RegExp, no AST): backwards, a brace-depth check proves the getter belongs to
 * the SAME bundler module (a neighbouring module's getter for a same-named minified binding is rejected); forwards, the
 * scan stops at the brace that closes the reference's module factory. Mangled 1-2 char export keys are refused.
 */

const IDENT_START_RE = /[A-Za-z_$]/
const IDENT_CHAR_RE = /[A-Za-z0-9_$]/
const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/
const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const SERVER_REFERENCE_MARKER = 'createServerReference'
/** Any-length binding immediately before the marker: `s=`, `s=(0,r.`, `s=r.` (bounded lookbehind slice). */
const LOCAL_BINDING_BEFORE_RE =
  /([A-Za-z_$][A-Za-z0-9_$]{0,127})\s{0,4}=\s{0,4}(?:\(\s{0,4}0\s{0,4},\s{0,4})?(?:[A-Za-z_$][A-Za-z0-9_$]{0,63}\s{0,4}\.\s{0,4})?$/
/** Object getter `key:()=>` / `"key":()=>` / `key:function(){return ` ending exactly where the binding starts. */
const OBJECT_GETTER_BEFORE_RE =
  /(?:^|[{,\s])(?:([A-Za-z_$][A-Za-z0-9_$]{0,127})|"([A-Za-z_$][A-Za-z0-9_$]{0,127})"|'([A-Za-z_$][A-Za-z0-9_$]{0,127})')\s{0,4}:\s{0,4}(?:(\(\s{0,4}\)\s{0,4}=>)|function\s{0,4}\(\s{0,4}\)\s{0,4}\{\s{0,4}return\s{1,4})\s{0,4}$/
/** Turbopack export-array entry `["key",()=>` / `,"key",function(){return ` / `,"key",0,` ending at the binding. */
const ARRAY_GETTER_BEFORE_RE =
  /[[,]\s{0,4}(?:"([A-Za-z_$][A-Za-z0-9_$]{0,127})"|'([A-Za-z_$][A-Za-z0-9_$]{0,127})')\s{0,4},\s{0,4}(?:(\(\s{0,4}\)\s{0,4}=>|0\s{0,4},)|function\s{0,4}\(\s{0,4}\)\s{0,4}\{\s{0,4}return\s{1,4})\s{0,4}$/
/** Wrapper call whose FIRST argument is the binding: `u=(0,i.withAuth)(` / `u=withAuth(` / `u=i.withAuth(`. */
const WRAPPER_CALL_BEFORE_RE =
  /(?:^|[^A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]{0,127})\s{0,4}=\s{0,4}(?:\(\s{0,4}0\s{0,4},\s{0,4}[A-Za-z_$][A-Za-z0-9_$.]{0,127}\s{0,4}\)|[A-Za-z_$][A-Za-z0-9_$.]{0,127})\s{0,4}\(\s{0,4}$/
/** Alias of the reference factory: `{createServerReference:o}` destructure (the alias follows the marker). */
const ALIAS_AFTER_MARKER_RE = /^\s{0,4}:\s{0,4}([A-Za-z_$][A-Za-z0-9_$]{0,127})\s{0,4}[,}]/
const ACTION_ENTRY_MARKER = '__next_internal_action_entry_do_not_use__'
/**
 * Lookbehind slice matched against the end-anchored getter / wrapper grammar above. Not a scan cap: it is the grammar's
 * own maximum match width (the widest, `WRAPPER_CALL_BEFORE_RE`, is two 128-char identifiers plus <= 34 punctuation /
 * whitespace chars = 290), so no match the regexes can produce is ever truncated.
 */
const GETTER_PREFIX_WINDOW_CHARS = 320
/** Webpack `mangleExports` keys are 1-2 chars (`$`, `A`, `Ab`); never trust them as `'use server'` names. */
const MIN_EXPORT_KEY_LEN = 3
const JS_KEYWORDS: ReadonlySet<string> = new Set([
  'function',
  'return',
  'void',
  'typeof',
  'new',
  'async',
  'await',
])

/** Minified local binding the `createServerReference(...)` result is assigned to (any length). */
export function localBindingBefore(code: string, markerIdx: number): string | undefined {
  return LOCAL_BINDING_BEFORE_RE.exec(code.slice(Math.max(0, markerIdx - 160), markerIdx))?.[1]
}

/**
 * Brace walk over `[from, to)` with quoted strings skipped. `min`: the lowest depth reached (relative to `from`);
 * `closeAt`: the first `}` dropping below depth 0 (`-1` when none) — the enclosing module factory's closing brace.
 * With `stopAtClose` the walk ends at `closeAt` (forward module bound) instead of measuring the whole range.
 */
function braceWalk(
  code: string,
  from: number,
  to: number,
  stopAtClose: boolean,
): { min: number; closeAt: number } {
  let depth = 0,
    min = 0,
    closeAt = -1,
    quote = ''
  for (let i = from; i < to; i += 1) {
    const c = code[i]!
    if (quote) {
      if (c === '\\') i += 1
      else if (c === quote) quote = ''
      continue
    }
    if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '{') depth += 1
    else if (c === '}') {
      depth -= 1
      if (depth >= min) continue
      min = depth
      if (closeAt < 0) closeAt = i
      if (stopAtClose) break
    }
  }
  return { min, closeAt }
}

/** Every identifier-bounded occurrence of `binding` in `[lo, hi)`, nearest to the marker first. */
function bindingOccurrences(
  code: string,
  binding: string,
  lo: number,
  hi: number,
  backward: boolean,
): number[] {
  const out: number[] = []
  const bounded = (at: number): boolean => {
    const before = at > 0 ? code[at - 1]! : ''
    const after = code[at + binding.length] ?? ''
    return !(
      (before && IDENT_CHAR_RE.test(before)) ||
      before === '.' ||
      (after && IDENT_CHAR_RE.test(after))
    )
  }
  if (backward) {
    for (
      let at = code.lastIndexOf(binding, hi - 1);
      at >= lo;
      at = at > 0 ? code.lastIndexOf(binding, at - 1) : -1
    )
      if (bounded(at)) out.push(at)
  } else {
    for (
      let at = code.indexOf(binding, lo);
      at >= 0 && at + binding.length <= hi;
      at = code.indexOf(binding, at + 1)
    )
      if (bounded(at)) out.push(at)
  }
  return out
}

/** Export key + the brace closes it implies (object getter 1 / 2, array entry 0 / 1) for the getter ending at `at`. */
function getterKeyBefore(
  code: string,
  at: number,
  lo: number,
): { key: string; closes: number } | undefined {
  const prefix = code.slice(Math.max(lo, at - GETTER_PREFIX_WINDOW_CHARS), at)
  const obj = OBJECT_GETTER_BEFORE_RE.exec(prefix)
  if (obj) return { key: obj[1] ?? obj[2] ?? obj[3] ?? '', closes: obj[4] ? 1 : 2 }
  const arr = ARRAY_GETTER_BEFORE_RE.exec(prefix)
  return arr ? { key: arr[1] ?? arr[2] ?? '', closes: arr[3] ? 0 : 1 } : undefined
}

const trustedKey = (key: string): string | undefined =>
  key.length >= MIN_EXPORT_KEY_LEN && IDENT_START_RE.test(key) ? key : undefined

/** `true` when the char at `i` is escaped by an odd run of backslashes. */
function escapedAt(code: string, i: number): boolean {
  let n = 0
  for (let j = i - 1; j >= 0 && code[j] === '\\'; j -= 1) n += 1
  return n % 2 === 1
}

/**
 * Opening brace of the block enclosing `markerIdx` (the module factory body), found by a reverse brace walk with quoted
 * strings skipped; `0` when the marker sits at chunk top level. Mirrors the forward `braceWalk` close.
 */
function moduleStartBefore(code: string, markerIdx: number): number {
  let depth = 0
  for (let i = markerIdx - 1; i >= 0; i -= 1) {
    const c = code[i]!
    if (c === '"' || c === "'" || c === '`') {
      if (escapedAt(code, i)) continue
      let j = i - 1
      while (j >= 0 && (code[j] !== c || escapedAt(code, j))) j -= 1
      if (j < 0) return 0
      i = j
    } else if (c === '}') depth += 1
    else if (c === '{') {
      if (depth === 0) return i
      depth -= 1
    }
  }
  return 0
}

/**
 * Structural module window around the marker: `[lo, hi)` spans exactly the enclosing module factory body — `lo` its
 * opening brace, `hi` its closing brace — or the whole chunk side when no enclosing brace exists. No char-count cap:
 * the work is linear in the module body, which is bounded by the fetched chunk itself.
 */
function moduleWindow(code: string, markerIdx: number): { lo: number; hi: number } {
  const close = braceWalk(code, markerIdx, code.length, true).closeAt
  return { lo: moduleStartBefore(code, markerIdx), hi: close >= 0 ? close : code.length }
}

/** Getter for `binding` in the same module: backwards (brace-depth proven) first, then forwards up to the module end. */
function directGetter(
  code: string,
  binding: string,
  markerIdx: number,
  win: { lo: number; hi: number },
): string | undefined | null {
  for (const at of bindingOccurrences(code, binding, win.lo, markerIdx, true)) {
    const g = getterKeyBefore(code, at, win.lo)
    if (!g) continue
    // From the getter's binding reference to the marker, braces may close at most the getter itself; more = new module.
    if (braceWalk(code, at + binding.length, markerIdx, false).min < -g.closes) return null
    return trustedKey(g.key) ?? null
  }
  for (const at of bindingOccurrences(code, binding, markerIdx, win.hi, false)) {
    const g = getterKeyBefore(code, at, markerIdx)
    if (g) return trustedKey(g.key) ?? null
  }
  return undefined
}

/** Same-module wrapper binding `u` of `u=(0,i.wrap)(binding, ...)` after the marker, if any. */
function wrapperBinding(
  code: string,
  binding: string,
  markerIdx: number,
  hi: number,
): string | undefined {
  for (const at of bindingOccurrences(code, binding, markerIdx, hi, false)) {
    const next = code.slice(at + binding.length, at + binding.length + 8).trimStart()[0]
    if (next !== ',' && next !== ')') continue
    const w = WRAPPER_CALL_BEFORE_RE.exec(
      code.slice(Math.max(markerIdx, at - GETTER_PREFIX_WINDOW_CHARS), at),
    )?.[1]
    if (w && w !== binding && !JS_KEYWORDS.has(w)) return w
  }
  return undefined
}

/**
 * Export name bound to `binding` by an export getter / export-array entry of the same bundler module (before or after
 * the marker), following same-module wrapper hops (`s` -> `u=wrap(s)` -> `v=wrap2(u)`) to an acyclic fixed point (a `seen` set stops
 * cycles; each hop is bounded by the structural module window); `undefined` when none is trusted.
 * A getter that names the binding with a mangled key, or that sits in a neighbouring module, stops the search.
 */
export function exportNameFromGetter(
  code: string,
  binding: string,
  markerIdx: number,
): string | undefined {
  if (!JS_IDENT_RE.test(binding)) return undefined
  const win = moduleWindow(code, markerIdx)
  const seen = new Set<string>()
  for (let current: string | undefined = binding; current && !seen.has(current);) {
    seen.add(current)
    const key = directGetter(code, current, markerIdx, win)
    if (key !== undefined) return key ?? undefined
    current = wrapperBinding(code, current, markerIdx, win.hi)
  }
  return undefined
}

function skipWs(code: string, i: number): number {
  while (
    i < code.length &&
    (code[i] === ' ' || code[i] === '\n' || code[i] === '\t' || code[i] === '\r')
  )
    i += 1
  return i
}

/**
 * Distinct aliases of the reference factory: `{createServerReference:o}` or an uncalled `o=(0,r.createServerReference)` /
 * `o=r.createServerReference`. Every marker occurrence is visited once (natural fixed point over the chunk); duplicates
 * collapse in a `seen` set.
 */
function serverReferenceAliases(code: string): string[] {
  const seen = new Set<string>()
  for (
    let at = code.indexOf(SERVER_REFERENCE_MARKER);
    at >= 0;
    at = code.indexOf(SERVER_REFERENCE_MARKER, at + SERVER_REFERENCE_MARKER.length)
  ) {
    const end = at + SERVER_REFERENCE_MARKER.length
    const before = at > 0 ? code[at - 1]! : ''
    let alias: string | undefined
    if (before === '{' || before === ',' || /\s/.test(before))
      alias = ALIAS_AFTER_MARKER_RE.exec(code.slice(end, end + 140))?.[1]
    if (!alias && before === '.') {
      let i = skipWs(code, end)
      if (code[i] === ')') i = skipWs(code, i + 1)
      if (code[i] === ',' || code[i] === ';' || code[i] === '}' || i >= code.length)
        alias = localBindingBefore(code, at)
    }
    if (alias && alias !== SERVER_REFERENCE_MARKER && !JS_KEYWORDS.has(alias)) seen.add(alias)
  }
  return [...seen]
}

/**
 * Call sites of `createServerReference` in one chunk, direct (`(0,r.createServerReference)(`) or through an alias
 * (`o(` after `o=r.createServerReference` / `{createServerReference:o}`) whose first argument is a quoted 40/42-hex
 * action id. `markerIdx` is where the callee starts (binding lookups read the text before it); `open` is the `(`.
 * Sorted by position.
 */
export function serverReferenceCallSites(code: string): Array<{ markerIdx: number; open: number }> {
  const sites: Array<{ markerIdx: number; open: number }> = []
  for (
    let idx = code.indexOf(SERVER_REFERENCE_MARKER);
    idx >= 0;
    idx = code.indexOf(SERVER_REFERENCE_MARKER, idx + SERVER_REFERENCE_MARKER.length)
  ) {
    let i = skipWs(code, idx + SERVER_REFERENCE_MARKER.length)
    if (code[i] === ')') i = skipWs(code, i + 1)
    if (code[i] === '(') sites.push({ markerIdx: idx, open: i })
  }
  const aliases = serverReferenceAliases(code)
  for (const alias of aliases) {
    for (const at of bindingOccurrences(code, alias, 0, code.length, false)) {
      const open = skipWs(code, at + alias.length)
      if (code[open] !== '(') continue
      const q = code[skipWs(code, open + 1)]
      if (q !== '"' && q !== "'") continue
      const idStart = skipWs(code, open + 1) + 1
      const idEnd = code.indexOf(q, idStart)
      if (idEnd > idStart && ACTION_ID_RE.test(code.slice(idStart, idEnd)))
        sites.push({ markerIdx: at, open })
    }
  }
  return aliases.length > 0 ? sites.sort((a, b) => a.markerIdx - b.markerIdx) : sites
}

/** `{"<actionId>":"<exportName>"}` maps from SWC action-entry annotations in one chunk (lower-cased ids). */
export function actionEntryNames(code: string): Map<string, string> {
  const out = new Map<string, string>()
  for (
    let at = code.indexOf(ACTION_ENTRY_MARKER);
    at >= 0;
    at = code.indexOf(ACTION_ENTRY_MARKER, at + ACTION_ENTRY_MARKER.length)
  ) {
    const open = code.indexOf('{', at + ACTION_ENTRY_MARKER.length)
    const commentEnd = code.indexOf('*/', at)
    if (open < 0 || (commentEnd >= 0 && open > commentEnd)) continue
    // The annotation JSON ends inside its own comment: the `*/` is the structural bound (no char cap).
    const close = code.indexOf('}', open)
    if (close < 0 || commentEnd < 0 || close > commentEnd) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(code.slice(open, close + 1))
    } catch {
      continue // not a JSON annotation (e.g. the marker inside unrelated code)
    }
    if (!parsed || typeof parsed !== 'object') continue
    for (const [id, name] of Object.entries(parsed as Record<string, unknown>)) {
      if (
        ACTION_ID_RE.test(id) &&
        typeof name === 'string' &&
        JS_IDENT_RE.test(name) &&
        !out.has(id.toLowerCase())
      )
        out.set(id.toLowerCase(), name)
    }
  }
  return out
}
