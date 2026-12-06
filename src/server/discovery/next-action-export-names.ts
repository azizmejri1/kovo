/**
 * C21 Unlock-1: recover the `'use server'` export name of a minified Next.js `createServerReference` call.
 *
 * Production client chunks often carry neither the Next 15 trailing name literal nor a readable binding
 * (`let s=(0,r.createServerReference)("<id>")`). The export name still survives in two structural places:
 *
 *   1. the bundler's export-getter map of the same module — webpack `n.d(t,{updateFoo:()=>s})` /
 *      `n.d(t,{updateFoo:function(){return s}})`, Turbopack `e.s({"updateFoo":()=>s})`;
 *   2. the SWC action-entry annotation `/* __next_internal_action_entry_do_not_use__ {"<id>":"updateFoo"} *\/`
 *      (kept in unminified / dev builds).
 *
 * Bounded structural scans only (no dynamic RegExp, no AST): a backward search for the binding inside a fixed
 * lookbehind window, a brace-depth check that the getter belongs to the SAME bundler module (a neighbouring module's
 * getter for a same-named minified binding is rejected), and mangled 1-2 char export keys are refused.
 */

const IDENT_START_RE = /[A-Za-z_$]/
const IDENT_CHAR_RE = /[A-Za-z0-9_$]/
const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/
const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
/** Any-length binding immediately before the marker: `s=`, `s=(0,r.`, `s=r.` (bounded lookbehind slice). */
const LOCAL_BINDING_BEFORE_RE =
  /([A-Za-z_$][A-Za-z0-9_$]{0,127})\s{0,4}=\s{0,4}(?:\(\s{0,4}0\s{0,4},\s{0,4})?(?:[A-Za-z_$][A-Za-z0-9_$]{0,63}\s{0,4}\.\s{0,4})?$/
/** `key:()=>` / `"key":()=>` / `key:function(){return ` ending exactly where the binding starts. */
const GETTER_BEFORE_RE =
  /(?:^|[{,\s])(?:([A-Za-z_$][A-Za-z0-9_$]{0,127})|"([A-Za-z_$][A-Za-z0-9_$]{0,127})"|'([A-Za-z_$][A-Za-z0-9_$]{0,127})')\s{0,4}:\s{0,4}(?:(\(\s{0,4}\)\s{0,4}=>)|function\s{0,4}\(\s{0,4}\)\s{0,4}\{\s{0,4}return\s{1,4})\s{0,4}$/
const ACTION_ENTRY_MARKER = '__next_internal_action_entry_do_not_use__'
/** Chars searched backwards from a marker for the module's export getter (one bundler module body). */
const EXPORT_GETTER_LOOKBEHIND_CHARS = 16_384
/** Chars before a binding occurrence matched against the getter grammar. */
const GETTER_PREFIX_WINDOW_CHARS = 320
/** Chars of one action-entry annotation JSON object parsed (`{"<id>":"<name>", ...}`). */
const ACTION_ENTRY_JSON_CHARS = 65_536
/** Webpack `mangleExports` keys are 1-2 chars (`$`, `A`, `Ab`); never trust them as `'use server'` names. */
const MIN_EXPORT_KEY_LEN = 3

/** Minified local binding the `createServerReference(...)` result is assigned to (any length). */
export function localBindingBefore(code: string, markerIdx: number): string | undefined {
  return LOCAL_BINDING_BEFORE_RE.exec(code.slice(Math.max(0, markerIdx - 160), markerIdx))?.[1]
}

/** Lowest brace depth (relative to `from`) reached while scanning `[from, to)`; quoted strings are skipped. */
function minBraceDepth(code: string, from: number, to: number): number {
  let depth = 0,
    min = 0,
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
      if (depth < min) min = depth
    }
  }
  return min
}

/**
 * Export name bound to `binding` by the nearest preceding export getter of the same bundler module, or `undefined`.
 * Same-module check: from the getter's binding reference to the marker, braces may close at most the getter object
 * (arrow form) or the getter function body + object (function form); one more close means a module boundary.
 */
export function exportNameFromGetter(
  code: string,
  binding: string,
  markerIdx: number,
): string | undefined {
  if (!JS_IDENT_RE.test(binding)) return undefined
  const lo = Math.max(0, markerIdx - EXPORT_GETTER_LOOKBEHIND_CHARS)
  for (
    let at = code.lastIndexOf(binding, markerIdx - 1);
    at >= lo;
    at = at > 0 ? code.lastIndexOf(binding, at - 1) : -1
  ) {
    const before = at > 0 ? code[at - 1]! : ''
    const after = code[at + binding.length] ?? ''
    if (
      (before && IDENT_CHAR_RE.test(before)) ||
      before === '.' ||
      (after && IDENT_CHAR_RE.test(after))
    )
      continue
    const m = GETTER_BEFORE_RE.exec(code.slice(Math.max(lo, at - GETTER_PREFIX_WINDOW_CHARS), at))
    if (!m) continue
    const allowedCloses = m[4] ? 1 : 2
    if (minBraceDepth(code, at + binding.length, markerIdx) < -allowedCloses) return undefined
    const key = m[1] ?? m[2] ?? m[3]
    return key && key.length >= MIN_EXPORT_KEY_LEN && IDENT_START_RE.test(key) ? key : undefined
  }
  return undefined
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
    const close = code.indexOf('}', open)
    if (close < 0 || close - open > ACTION_ENTRY_JSON_CHARS) continue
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
