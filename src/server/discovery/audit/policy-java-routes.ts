/**
 * Java JAX-RS resource grammar for the policy model extractor (framework grammar only, no target-app identifiers).
 *
 *   - Resource types: `@Path` on a class or interface (string literals and `Type.CONST` / `CONST` String constants
 *     concatenated), resource methods carrying `@GET` / `@PUT` / `@POST` / `@DELETE` / `@PATCH` / `@HEAD` / `@OPTIONS`
 *     plus an optional method-level `@Path`, resolve to one canonical `METHOD /joined/path` template.
 *   - Interface-declared resources bind to the same-named method body of every class that `implements` the interface
 *     (one body per class; overloads never bind). Brace-on-next-line (Allman) bodies are first-class.
 *   - Body guards: only statement-level checks of a `Right.X`-style constant count: `if (!<chain>.hasAccess(Right.X, ..))`
 *     whose consequent starts with `throw`, or a bare `<chain>.checkAccess(Right.X, ..);` (throws by contract). A check in
 *     a nested block, a compound condition, or a non-throwing branch proves nothing (0-FP direction).
 *   - A right's roles come from the caller-supplied `rolesOf` on its name, else (one hop at a time, cycle-safe) on the
 *     same-type constants referenced in its own `X = new Right(...)` initializer (implied rights such as programming
 *     implying admin). Only the least privileged such role is claimed (lower bound).
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import { maskGoSource as maskSource, matchClose } from './policy-go-routes.ts' // C-family masker + bracket matcher

/** Ranked privileged roles implied by one identifier / text (the extractor's role vocabulary). */
export type JavaRolesOf = (text: string) => readonly string[]
/** One statement-level right check in a resource method body. */
export interface JavaRightCheck {
  readonly roles: readonly string[]
  readonly line: number
  readonly text: string
}
/** One JAX-RS resource method bound to its implementing body. */
export interface JaxRsMethodBinding {
  readonly method: string
  readonly path: string
  readonly symbol: string
  readonly cls: string
  readonly file: string
  /** 1-based line of the implementing `class` declaration (class-level guards sit above it). */
  readonly classLine: number
  /** 1-based lines in `file`: first annotation / modifier, signature, closing brace. */
  readonly deco: number
  readonly start: number
  readonly end: number
  readonly rightChecks: readonly JavaRightCheck[]
}

type Span = readonly [number, number]
/** Rights a right constant `Type.X` directly implies (`Type.Y` keys). */
type Implications = (key: string) => readonly string[]
interface JavaMethod {
  readonly name: string
  readonly head: Span
  readonly nameIdx: number
  readonly body?: Span
}
interface JavaType {
  readonly kind: string
  readonly name: string
  readonly line: number
  readonly file: RepoSourceFile
  readonly masked: string
  readonly header: string
  readonly annotations: string
  readonly methods: readonly JavaMethod[]
}

const TYPE_RE = /\b(class|interface)\s+([A-Za-z_$][\w$]*)([^{;]*)\{/g
const CALL_RE = /(@?)([A-Za-z_$][\w$]*)\s*\(/g
const VERB_RE = /@(GET|PUT|POST|DELETE|PATCH|HEAD|OPTIONS)\b/
const PATH_ANNOTATION_RE = /@(?:javax\.ws\.rs\.|jakarta\.ws\.rs\.)?Path\s*\(/
const STRING_CONST_RE = /\bString\s+([A-Za-z_$][\w$]*)\s*=\s*"([^"\n]*)"\s*;/g
const HAS_CHECK_RE =
  /\bif\s*\(\s*!\s*(?:[\w$]+\s*\.\s*)*hasAccess\s*\(\s*(?:[\w$]+\.)*([A-Z]\w*)\.([A-Z]\w*)\b/g
const CHECK_STMT_RE = /(?:[\w$]+\s*\.\s*)*checkAccess\s*\(\s*(?:[\w$]+\.)*([A-Z]\w*)\.([A-Z]\w*)\b/g
const IMPLEMENTS_RE = /\bimplements\s+([^{;]+)\{/g
const CONST_INIT_RE = /\b([A-Z][A-Z0-9_]*)\s*=\s*new\s+([A-Z]\w*)\s*\(/g

const stripComments = (s: string): string =>
  s.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ')
const lineAt = (text: string, idx: number): number => text.slice(0, idx).split('\n').length
/** Trimmed source line starting at `idx` (through end of file when it is the last line). */
const lineTextAt = (text: string, idx: number): string => {
  const eol = text.indexOf('\n', idx)
  return (eol < 0 ? text.slice(idx) : text.slice(idx, eol)).trim()
}
const idents = (s: string): string[] => s.match(/[A-Za-z_$][\w$]*/g) ?? []
const joinPath = (...parts: readonly string[]): string =>
  `/${parts
    .flatMap(p => p.split('/'))
    .filter(Boolean)
    .join('/')}`
/** JAX-RS template params with a regex (`{id: [0-9]+}`) keep only their name. */
const normTemplate = (p: string): string => p.replace(/\{\s*(\w+)\s*:[^}]*\}/g, '{$1}')

/** Start of the member / declaration ending at `idx`: just past the previous `;`, `{` or `}` (masked). */
function memberStart(masked: string, idx: number, floor: number): number {
  for (let i = idx - 1; i > floor; i -= 1) if (';{}'.includes(masked[i]!)) return i + 1
  return floor + 1
}

/** Methods declared directly in a type body (depth 1): name, head span (annotations .. name), optional body span. */
function typeMethods(masked: string, open: number, close: number): JavaMethod[] {
  const out: JavaMethod[] = []
  for (let i = open + 1; i < close;) {
    const end = (() => {
      for (let k = i; k < close; k += 1) if (';{'.includes(masked[k]!)) return k
      return close
    })()
    const seg = masked.slice(i, end)
    let name: string | undefined
    let nameIdx = -1
    let after = -1
    for (const m of seg.matchAll(CALL_RE)) {
      const at = i + m.index
      if (at < after) continue
      const paren = at + m[0].length - 1
      if (m[1]) {
        after = matchClose(masked, paren) + 1
        continue
      }
      if (/=/.test(masked.slice(i, at)) || m[2] === 'new') break
      ;[name, nameIdx, after] = [m[2], at + m[1]!.length, matchClose(masked, paren) + 1]
      break
    }
    // Annotation argument lists may hold `{...}` arrays; re-find the terminator past the parameter list.
    const term = name
      ? (() => {
          for (let k = after; k < close; k += 1) if (';{'.includes(masked[k]!)) return k
          return close
        })()
      : end
    if (masked[term] === '{') {
      const bodyClose = matchClose(masked, term)
      if (name) out.push({ name, head: [i, nameIdx], nameIdx, body: [term, bodyClose] })
      i = bodyClose + 1
    } else {
      if (name) out.push({ name, head: [i, nameIdx], nameIdx })
      i = term + 1
    }
  }
  return out
}

function fileTypes(f: RepoSourceFile): JavaType[] {
  const masked = maskSource(f.text)
  const out: JavaType[] = []
  for (const m of masked.matchAll(TYPE_RE)) {
    const open = m.index + m[0].length - 1
    const start = memberStart(masked, m.index, -1)
    out.push({
      kind: m[1]!,
      name: m[2]!,
      line: lineAt(f.text, m.index),
      file: f,
      masked,
      header: m[3] ?? '',
      annotations: stripComments(f.text.slice(start, m.index)),
      methods: typeMethods(masked, open, matchClose(masked, open)),
    })
  }
  return out
}

/** Value of a `@Path(...)` annotation in `text`, resolving `"a" + Type.CONST + "b"` through String constants. */
function pathValue(text: string, consts: ReadonlyMap<string, string>): string | undefined {
  const m = PATH_ANNOTATION_RE.exec(text)
  if (!m) return undefined
  const open = m.index + m[0].length - 1
  const inner = text
    .slice(open + 1, matchClose(maskSource(text), open))
    .replace(/^\s*value\s*=\s*/, '')
  const maskedInner = maskSource(inner)
  let out = ''
  for (let from = 0; from <= inner.length;) {
    const plus = maskedInner.indexOf('+', from) // `+` inside a literal (`{id: [0-9]+}`) is masked out
    const to = plus < 0 ? inner.length : plus
    const t = inner.slice(from, to).trim()
    from = to + 1
    const lit = /^"([^"]*)"$/.exec(t)?.[1] ?? consts.get(t)
    if (lit === undefined) return undefined // unresolvable path segment: never guess a route
    out += lit
  }
  return out
}

/** Same-type constant references in each `X = new Type(...)` initializer of the files declaring `Type`, keyed `Type.X`. */
function typeImplications(type: string, files: readonly RepoSourceFile[]): Map<string, string[]> {
  const raw = new Map<string, string[]>()
  for (const f of files) {
    if (!f.text.includes(`class ${type}`) && !f.text.includes(`enum ${type}`)) continue
    const masked = maskSource(f.text)
    for (const m of masked.matchAll(CONST_INIT_RE)) {
      if (m[2] !== type) continue
      const open = m.index + m[0].length - 1
      raw.set(m[1]!, idents(masked.slice(open + 1, matchClose(masked, open))))
    }
  }
  return new Map(
    [...raw].map(([k, refs]) => [
      `${type}.${k}`,
      refs.filter(r => raw.has(r)).map(r => `${type}.${r}`),
    ]),
  )
}

/** Least privileged role a right constant `Type.X` implies (by name, else through the rights it implies). */
function rightRoles(
  key: string,
  implied: Implications,
  rolesOf: JavaRolesOf,
  seen = new Set<string>(),
): string[] {
  const own = rolesOf(key.split('.').pop()!)
  if (own.length) return [own.at(-1)!]
  seen.add(key)
  const via = implied(key)
    .filter(r => !seen.has(r))
    .flatMap(r => rightRoles(r, implied, rolesOf, seen))
  return via.length ? [rolesOf(via.join(' ')).at(-1)!] : []
}

/** Statement-level right checks directly in a method body (depth 1). */
function bodyRightChecks(
  t: JavaType,
  body: Span,
  implied: Implications,
  rolesOf: JavaRolesOf,
): JavaRightCheck[] {
  const { masked } = t
  const text = t.file.text
  const depthAt = (idx: number): number => {
    let d = 0
    for (let i = body[0]; i < idx; i += 1)
      d += '({['.includes(masked[i]!) ? 1 : ')}]'.includes(masked[i]!) ? -1 : 0
    return d
  }
  const seg = masked.slice(body[0], body[1])
  const out: JavaRightCheck[] = []
  const push = (idx: number, type: string, name: string): void => {
    const roles = rightRoles(`${type}.${name}`, implied, rolesOf)
    if (roles.length)
      out.push({
        roles,
        line: lineAt(text, idx),
        text: lineTextAt(text, idx),
      })
  }
  for (const m of seg.matchAll(HAS_CHECK_RE)) {
    const at = body[0] + m.index
    if (depthAt(at) !== 1) continue
    const cOpen = masked.indexOf('(', at)
    const cClose = matchClose(masked, cOpen)
    if (/&&|\|\||\?/.test(masked.slice(cOpen, cClose))) continue // compound condition: no single proof
    const rest = masked.slice(cClose + 1).trimStart()
    if (/^\{?\s*throw\b/.test(rest)) push(at, m[1]!, m[2]!)
  }
  for (const m of seg.matchAll(CHECK_STMT_RE)) {
    const at = body[0] + m.index
    const prev = masked.slice(body[0], at).trimEnd().at(-1)
    if (depthAt(at) === 1 && (prev === '{' || prev === ';' || prev === '}')) push(at, m[1]!, m[2]!)
  }
  return out
}

/** Every JAX-RS resource method in the index bound to its implementing body (interface methods via `implements`). */
export function collectJaxRsRoutes(
  files: readonly RepoSourceFile[],
  rolesOf: JavaRolesOf,
): JaxRsMethodBinding[] {
  const javaFiles = files.filter(f => f.ext === '.java')
  const resourceFiles = javaFiles.filter(f => PATH_ANNOTATION_RE.test(f.text))
  if (!resourceFiles.length) return []
  const types = resourceFiles.flatMap(fileTypes)
  const ifaces = new Set(types.filter(t => t.kind === 'interface').map(t => t.name))
  const implFiles = javaFiles.filter(
    f =>
      !resourceFiles.includes(f) &&
      [...f.text.matchAll(IMPLEMENTS_RE)].some(m => idents(m[1]!).some(i => ifaces.has(i))),
  )
  types.push(...implFiles.flatMap(fileTypes))
  const consts = new Map<string, string>()
  for (const t of types) {
    for (const m of t.file.text.matchAll(STRING_CONST_RE)) consts.set(`${t.name}.${m[1]}`, m[2]!)
  }
  const byType = new Map<string, Map<string, string[]>>()
  const implied: Implications = key => {
    const type = key.split('.')[0]!
    if (!byType.has(type)) byType.set(type, typeImplications(type, javaFiles))
    return byType.get(type)!.get(key) ?? []
  }
  const implementors = new Map<string, JavaType[]>()
  for (const t of types) {
    if (t.kind !== 'class') continue
    for (const i of idents(/\bimplements\b([^{]*)/.exec(t.header)?.[1] ?? ''))
      implementors.set(i, [...(implementors.get(i) ?? []), t])
  }
  const out: JaxRsMethodBinding[] = []
  for (const t of types) {
    const local = new Map(
      [...consts]
        .filter(([k]) => k.startsWith(`${t.name}.`))
        .map(([k, v]) => [k.slice(t.name.length + 1), v]),
    )
    const scope = new Map([...consts, ...local])
    const base = pathValue(t.annotations, scope)
    for (const m of t.methods) {
      const head = stripComments(t.file.text.slice(m.head[0], m.head[1]))
      const verb = VERB_RE.exec(head)?.[1]
      if (!verb || (base === undefined && !PATH_ANNOTATION_RE.test(head))) continue
      const own = PATH_ANNOTATION_RE.test(head) ? pathValue(head, scope) : ''
      if (own === undefined) continue
      const path = normTemplate(joinPath(base ?? '', own))
      const impls = m.body
        ? [{ t, m }]
        : (implementors.get(t.name) ?? []).flatMap(c => {
            const same = c.methods.filter(x => x.name === m.name && x.body)
            return same.length === 1 ? [{ t: c, m: same[0]! }] : []
          })
      for (const { t: it, m: im } of impls) {
        const decoIdx = it.file.text.slice(im.head[0], im.head[1]).search(/\S/)
        out.push({
          method: verb,
          path,
          symbol: im.name,
          cls: it.name,
          file: it.file.rel,
          classLine: it.line,
          deco: lineAt(it.file.text, im.head[0] + Math.max(0, decoIdx)),
          start: lineAt(it.file.text, im.nameIdx),
          end: lineAt(it.file.text, im.body![1]),
          rightChecks: bodyRightChecks(it, im.body!, implied, rolesOf),
        })
      }
    }
  }
  return out
}
