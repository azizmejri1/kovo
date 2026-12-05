/**
 * GraphQL validation repair for matrix-sweep SDL slots.
 *
 * SDL operations only carry `type`/`field`, so planned documents guess the selection set (`{ id }`) and the
 * argument shape (`(id: $id)`). A guessed document that fails schema validation fails identically for every
 * persona, so the sweep learns from the standard graphql-js validation messages (spec-level wire grammar, never
 * app vocabulary) once per document:
 *   - scalar return type (`must not have a selection`) -> drop the selection set;
 *   - object return type without selection -> select `__typename`;
 *   - Relay connection type (`Cannot query field "x" on type "<T>Connection"`) -> `edges { node { ... } }`;
 *   - unknown selected scalar field -> drop it (empty set -> `__typename`);
 *   - variable type mismatch -> retype the variable definition.
 * Anything else (required argument the planner cannot satisfy, unknown argument, unknown type, ...) marks the
 * document unsatisfiable so later slots skip it before sending (no repeated guaranteed-invalid requests).
 */

import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

type GqlEdit =
  | { readonly k: 'noSel' | 'needSel' | 'conn' | 'dropField'; readonly f: string }
  | { readonly k: 'retype'; readonly f: string; readonly t: string }

const IDENT_CH = /[A-Za-z0-9_]/
const TYPE_CH = /[A-Za-z0-9_[\]!]/
const SCALAR_SEL_RE =
  /^Field "([A-Za-z_]\w*)" must not have a selection since type "[^"]+" has no subfields/
const NEED_SEL_RE = /^Field "([A-Za-z_]\w*)" of type "[^"]+" must have a selection of subfields/
const UNKNOWN_FIELD_RE = /^Cannot query field "([A-Za-z_]\w*)" on type "([A-Za-z_]\w*)"/
const VAR_TYPE_RE =
  /^Variable "\$([A-Za-z_]\w*)" of type "([^"]+)" used in position expecting type "([^"]+)"/
// @syntactic-regex: wire-grammar — graphql-js validation rule message prefixes (spec-level, persona-agnostic).
const VALIDATION_MSG_RE =
  /^(?:Unknown argument|Unknown type|Unknown fragment|Field "[^"]+" argument "[^"]+" of type "[^"]+" is required|Argument "[^"]+" has invalid value|Variable "\$[^"]+" (?:is never used|is not defined))/
const CONNECTION_TYPE_RE = /Connection$/
const GQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const OP_NAME_RE = /^(\s*(?:query|mutation|subscription))\s+[A-Za-z_]\w*/

/** Index of `name` as a selected field (word-bounded, not a `$variable`, not inside an argument list). */
function fieldIndex(q: string, name: string): number {
  for (let i = q.indexOf(name); i >= 0; i = q.indexOf(name, i + name.length)) {
    const before = q[i - 1] ?? ' ',
      after = q[i + name.length] ?? ' '
    if (IDENT_CH.test(before) || before === '$' || IDENT_CH.test(after)) continue
    if (enclosingBrace(q, i) >= 0) return i
  }
  return -1
}

/** Opening `{` of the selection set directly containing `idx`, or -1 when `idx` sits inside `( ... )`. */
function enclosingBrace(q: string, idx: number): number {
  let braces = 0,
    parens = 0
  for (let i = idx - 1; i >= 0; i -= 1) {
    const ch = q[i]
    if (ch === '}') braces += 1
    else if (ch === ')') parens += 1
    else if (ch === '(') {
      if (parens === 0) return -1
      parens -= 1
    } else if (ch === '{') {
      if (braces === 0) return parens === 0 ? i : -1
      braces -= 1
    }
  }
  return -1
}

const matchingBrace = (q: string, open: number): number => {
  for (let d = 0, i = open; i < q.length; i += 1) {
    if (q[i] === '{') d += 1
    else if (q[i] === '}' && --d === 0) return i
  }
  return -1
}

/** Position right after `name(args)` and the `{`-range of its selection set (`open = -1` when absent). */
function fieldTail(
  q: string,
  idx: number,
  name: string,
): { end: number; open: number; close: number } {
  let p = idx + name.length
  let end = p
  const skipWs = () => {
    while (p < q.length && /\s/.test(q[p]!)) p += 1
  }
  skipWs()
  if (q[p] === '(') {
    for (let d = 0; p < q.length; p += 1) {
      if (q[p] === '(') d += 1
      else if (q[p] === ')' && --d === 0) break
    }
    end = p += 1
  }
  skipWs()
  if (q[p] !== '{') return { end, open: -1, close: -1 }
  return { end, open: p, close: matchingBrace(q, p) }
}

/** Index of the first `$name` variable reference (word-bounded), or -1. */
function varRefIndex(q: string, name: string): number {
  const ref = `$${name}`
  for (let i = q.indexOf(ref); i >= 0; i = q.indexOf(ref, i + ref.length))
    if (!IDENT_CH.test(q[i + ref.length] ?? ' ')) return i
  return -1
}

function applyEdit(q: string, e: GqlEdit): string | null {
  if (e.k === 'retype') {
    const at = varRefIndex(q, e.f)
    if (at < 0) return null
    let p = at + e.f.length + 1
    while (p < q.length && /\s/.test(q[p]!)) p += 1
    if (q[p] !== ':') return null
    p += 1
    while (p < q.length && /\s/.test(q[p]!)) p += 1
    let typeEnd = p
    while (typeEnd < q.length && TYPE_CH.test(q[typeEnd]!)) typeEnd += 1
    return typeEnd > p ? `${q.slice(0, at)}$${e.f}: ${e.t}${q.slice(typeEnd)}` : null
  }
  const idx = fieldIndex(q, e.f)
  if (idx < 0) return null
  if (e.k === 'noSel' || e.k === 'needSel') {
    const t = fieldTail(q, idx, e.f)
    if (e.k === 'needSel')
      return t.open >= 0 ? null : `${q.slice(0, t.end)} { __typename }${q.slice(t.end)}`
    return t.open < 0 || t.close < 0 ? null : `${q.slice(0, t.end)}${q.slice(t.close + 1)}`
  }
  const open = enclosingBrace(q, idx),
    close = matchingBrace(q, open)
  if (close < 0) return null
  const inner = q.slice(open + 1, close).trim()
  if (e.k === 'conn')
    return `${q.slice(0, open)}{ edges { node { ${inner} } } }${q.slice(close + 1)}`
  const t = fieldTail(q, idx, e.f)
  if (t.open >= 0 || t.end !== idx + e.f.length) return null
  const rest = `${q.slice(open + 1, idx)}${q.slice(t.end, close)}`.trim()
  return `${q.slice(0, open)}{ ${rest || '__typename'} }${q.slice(close + 1)}`
}

const editKey = (e: GqlEdit): string => `${e.k}:${e.f}`

/** Map one validation message to an edit; `null` = validation failure the planner cannot repair; `undefined` = not validation. */
function editFor(message: string, code: unknown): GqlEdit | null | undefined {
  let m = SCALAR_SEL_RE.exec(message)
  if (m) return { k: 'noSel', f: m[1]! }
  if ((m = NEED_SEL_RE.exec(message))) return { k: 'needSel', f: m[1]! }
  if ((m = UNKNOWN_FIELD_RE.exec(message)))
    return CONNECTION_TYPE_RE.test(m[2]!) ? { k: 'conn', f: m[1]! } : { k: 'dropField', f: m[1]! }
  if ((m = VAR_TYPE_RE.exec(message))) return { k: 'retype', f: m[1]!, t: m[3]! }
  return VALIDATION_MSG_RE.test(message) || code === 'GRAPHQL_VALIDATION_FAILED' ? null : undefined
}

function validationErrors(responseText: string): { message: string; code: unknown }[] {
  try {
    const parsed = JSON.parse(responseText) as unknown
    const list = (Array.isArray(parsed) ? parsed : [parsed]).flatMap(p =>
      p && typeof p === 'object' && Array.isArray((p as { errors?: unknown }).errors)
        ? (p as { errors: unknown[] }).errors
        : [],
    )
    return list.flatMap(e => {
      if (!e || typeof e !== 'object') return []
      const { message, extensions } = e as { message?: unknown; extensions?: { code?: unknown } }
      return typeof message === 'string' ? [{ message, code: extensions?.code }] : []
    })
  } catch {
    return []
  }
}

interface ParsedGqlBody {
  readonly obj: Record<string, unknown>
  readonly query: string
  readonly key: string
}
function parseBody(body: string, scope: string): ParsedGqlBody | null {
  try {
    const obj = JSON.parse(body) as unknown
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null
    const query = (obj as { query?: unknown }).query
    if (typeof query !== 'string') return null
    return {
      obj: obj as Record<string, unknown>,
      query,
      key: `${scope}\u0001${query.replace(OP_NAME_RE, '$1')}`,
    }
  } catch {
    return null
  }
}

export interface GqlRepairCache {
  /** Before sending: `null` = document known unsatisfiable (skip the slot); otherwise the (repaired) body. */
  prepare(body: string | undefined, scope: string): string | null | undefined
  /**
   * After a non-ok response to `originalBody` (the planner's body, pre-`prepare`): the next repaired body to
   * retry, or `null` when the response is not a validation failure, no new repair applies, or it is unrepairable
   * (the document is then marked unsatisfiable).
   */
  repair(originalBody: string, scope: string, responseText: string): string | null
  readonly stats: GqlRepairStats
}
/** Structured truncation telemetry: documents repaired, slots skipped as unsatisfiable, documents marked unsatisfiable. */
export interface GqlRepairStats {
  repaired: number
  skipped: number
  unsatisfiable: number
}

export function createGqlRepairCache(): GqlRepairCache {
  const learned = new Map<string, { edits: GqlEdit[]; dead: boolean }>()
  const stats = { repaired: 0, skipped: 0, unsatisfiable: 0 }
  const rewrite = (p: ParsedGqlBody, edits: readonly GqlEdit[]): string | null => {
    let q: string | null = p.query
    for (const e of edits) if (q !== null) q = applyEdit(q, e)
    if (q === null || q === p.query) return null
    const vars = p.obj.variables
    const used = (v: string) => varRefIndex(q!, v) >= 0
    const nextVars =
      vars && typeof vars === 'object' && !Array.isArray(vars)
        ? Object.fromEntries(Object.entries(vars).filter(([v]) => used(v)))
        : vars
    return JSON.stringify({
      ...p.obj,
      query: q,
      ...(vars !== undefined ? { variables: nextVars } : {}),
    })
  }
  const kill = (key: string, edits: GqlEdit[]): null => {
    learned.set(key, { edits, dead: true })
    stats.unsatisfiable += 1
    return null
  }
  return {
    stats,
    prepare(body, scope) {
      const p = body === undefined ? null : parseBody(body, scope)
      const st = p ? learned.get(p.key) : undefined
      if (!p || !st) return body
      if (st.dead) {
        stats.skipped += 1
        return null
      }
      return rewrite(p, st.edits) ?? body
    },
    repair(originalBody, scope, responseText) {
      const p = parseBody(originalBody, scope)
      const errs = validationErrors(responseText)
      if (!p || errs.length === 0) return null
      const st = learned.get(p.key) ?? { edits: [], dead: false }
      if (st.dead) return null
      const mapped = errs.map(e => editFor(e.message, e.code))
      if (mapped.every(e => e === undefined)) return null
      if (mapped.some(e => e === null)) return kill(p.key, st.edits)
      const known = new Set(st.edits.map(editKey))
      const fresh: GqlEdit[] = []
      for (const e of mapped) {
        if (!e || known.has(editKey(e))) continue
        known.add(editKey(e))
        fresh.push(e)
      }
      if (fresh.length === 0) return kill(p.key, st.edits)
      const edits = [...st.edits, ...fresh]
      const next = rewrite(p, edits)
      if (next === null) return kill(p.key, edits)
      learned.set(p.key, { edits, dead: false })
      stats.repaired += 1
      return next
    },
  }
}

/** Planner selection from SDL metadata or a captured exemplar document; `null` = no evidence (caller picks a default). */
export function exemplarGqlScalarSelection(
  field: string,
  exemplars: readonly WireExemplar[],
  op?: GraphqlSdlOperation,
): string | null {
  const extra = op as
    | (GraphqlSdlOperation & {
        readonly scalarFields?: readonly string[]
        readonly selectionSet?: readonly string[]
      })
    | undefined
  const meta = (extra?.scalarFields ?? extra?.selectionSet ?? []).filter(f => GQL_IDENT_RE.test(f))
  if (meta.length > 0) return [...new Set(meta)].join(' ')
  for (const ex of exemplars) {
    const q =
      ex.redactedBodySkeleton?.kind === 'graphql' ? ex.redactedBodySkeleton.graphqlQuery : undefined
    if (!q || !q.includes(field)) continue
    for (let idx = q.indexOf(field); idx >= 0; idx = q.indexOf(field, idx + field.length)) {
      if (
        (idx > 0 && /[A-Za-z0-9_]/.test(q[idx - 1]!)) ||
        /[A-Za-z0-9_]/.test(q[idx + field.length] ?? ' ')
      )
        continue
      let p = idx + field.length
      while (p < q.length && /\s/.test(q[p]!)) p += 1
      if (q[p] === '(')
        for (let d = 1, i = p + 1; i < q.length && d > 0; i += 1) {
          if (q[i] === '(') d += 1
          else if (q[i] === ')') d -= 1
          p = i + 1
        }
      while (p < q.length && /\s/.test(q[p]!)) p += 1
      if (q[p] !== '{') continue
      const scalars: string[] = []
      for (let d = 1, cur = '', i = p + 1; i < q.length && d > 0; i += 1) {
        const ch = q[i]!
        if (ch === '{') {
          if (d === 1) scalars.pop()
          d += 1
          cur = ''
        } else if (ch === '}') {
          if (d === 1 && GQL_IDENT_RE.test(cur) && cur !== '__typename') scalars.push(cur)
          d -= 1
          cur = ''
        } else if (d === 1) {
          if (/[A-Za-z0-9_]/.test(ch)) cur += ch
          else {
            if (GQL_IDENT_RE.test(cur) && cur !== '__typename') scalars.push(cur)
            cur = ''
          }
        }
      }
      // kovo-cap: render:selection-set width of the planner probe document (moved verbatim from matrix-sweep.ts)
      if (scalars.length > 0) return [...new Set(scalars)].slice(0, 12).join(' ')
    }
  }
  return null
}
