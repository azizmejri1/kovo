/**
 * Structural middleware-builder guards for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A tRPC procedure builder (`t.procedure.use(mw)`) or next-safe-action client (`createSafeActionClient().use(mw)`) is
 * a guard only when its OWN definition chains `.use(...)` / `.middleware(...)` and that chain carries an explicit role
 * guard expression: inline in the middleware body, in a referenced middleware / guard helper (`.use(mw)`), or inherited
 * from the builder it is chained on (`<base>.use(...)`). Identifier names never imply roles (a builder whose definition
 * has no role guard is not a role guard, however it is named), and a builder name defined more than once never
 * resolves (0-FP direction). Language grammar only, zero target-app identifiers. Each definition window is bounded by
 * {@link DISCOVERY_PARSE_CEILINGS} `policyBuilderDefinitionLines`; a clipped window is counted (`truncatedDefinitions`)
 * and marks the policy model `truncated`.
 */
import { DISCOVERY_PARSE_CEILINGS } from '../../run-safety-budgets.ts'
import { maskDeadCode } from './guard-body-liveness.ts'

const TS_EXT_RE = /^\.[cm]?[jt]sx?$/
/** A file that defines any middleware chain at all (cheap gate before line splitting). */
const CHAIN_FILE_RE = /\.\s*(?:use|middleware)\s*\(/
const CONST_DEF_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?![=>])\s*(?:await\s+)?([A-Za-z_$][\w$]*)?/
const USE_REF_RE = /\.\s*(?:use|middleware)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]/g
const CHAIN_CONTINUATION_RE = /^\s*\??\./

/** Minimal source-file shape (structurally satisfied by `RepoSourceFile`). */
export interface BuilderSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
interface BuilderDef {
  readonly ownRoles: readonly string[]
  readonly useRefs: readonly string[]
  readonly base?: string
  readonly chained: boolean
}

/** Last line index of the statement starting at `start` (balanced delimiters + leading-dot chain continuation). */
function statementEnd(
  lines: readonly string[],
  start: number,
  maxLines: number,
): { readonly end: number; readonly clipped: boolean } {
  let depth = 0
  for (let i = start; i < lines.length; i += 1) {
    if (i - start >= maxLines) return { end: i - 1, clipped: true }
    for (const c of lines[i] ?? '') {
      if (c === '(' || c === '{' || c === '[') depth += 1
      else if ((c === ')' || c === '}' || c === ']') && depth > 0) depth -= 1
    }
    if (depth === 0 && !CHAIN_CONTINUATION_RE.test(lines[i + 1] ?? ''))
      return { end: i, clipped: false }
  }
  return { end: lines.length - 1, clipped: false }
}

/**
 * Privileged roles enforced by every structurally guarded builder / middleware definition, keyed by identifier.
 * `guardRolesAt(text, line, pre, post)` returns the privileged roles of the guard expressions on one live line (with the
 * extractor's 2-line lead-in / 4-line lookahead context); `helperRoles(name)` resolves an indexed guard helper function.
 */
export function collectBuilderGuardRoles(
  files: readonly BuilderSourceFile[],
  guardRolesAt: (text: string, line: number, pre: string, post: () => string) => readonly string[],
  helperRoles: (name: string) => readonly string[] | undefined,
  rankRoles: (roles: readonly string[]) => string[],
): {
  readonly roles: ReadonlyMap<string, readonly string[]>
  readonly truncatedDefinitions: number
} {
  const maxLines = DISCOVERY_PARSE_CEILINGS.policyBuilderDefinitionLines,
    defs = new Map<string, BuilderDef[]>()
  let truncatedDefinitions = 0
  for (const f of files) {
    if (!TS_EXT_RE.test(f.ext) || !CHAIN_FILE_RE.test(f.text)) continue
    const lines = maskDeadCode(f.text).split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      const m = CONST_DEF_RE.exec(lines[i] ?? '')
      if (!m) continue
      const { end, clipped } = statementEnd(lines, i, maxLines)
      if (clipped) truncatedDefinitions += 1
      const body = lines.slice(i, end + 1).join('\n'),
        ownRoles: string[] = []
      for (let k = i; k <= end; k += 1) {
        ownRoles.push(
          ...guardRolesAt(
            lines[k] ?? '',
            k + 1,
            `${lines[k - 2] ?? ''}\n${lines[k - 1] ?? ''}\n`,
            () => lines.slice(k + 1, k + 5).join('\n'),
          ),
        )
      }
      const useRefs = [...body.matchAll(USE_REF_RE)].map(u => u[1]!)
      const def: BuilderDef = {
        ownRoles,
        useRefs,
        chained: CHAIN_FILE_RE.test(body),
        ...(m[2] ? { base: m[2] } : {}),
      }
      defs.set(m[1]!, [...(defs.get(m[1]!) ?? []), def])
    }
  }
  const memo = new Map<string, readonly string[]>()
  const rolesOf = (name: string, seen: ReadonlySet<string>): readonly string[] => {
    const hit = memo.get(name)
    if (hit) return hit
    const all = defs.get(name)
    if (!all) return helperRoles(name) ?? []
    if (all.length !== 1 || seen.has(name)) return []
    const d = all[0]!,
      next = new Set([...seen, name])
    const inherited = d.chained
      ? [...d.useRefs, ...(d.base ? [d.base] : [])].flatMap(r => rolesOf(r, next))
      : []
    const roles = rankRoles([...d.ownRoles, ...inherited])
    memo.set(name, roles)
    return roles
  }
  const roles = new Map<string, readonly string[]>()
  for (const [name, all] of defs) {
    if (all.length !== 1 || !all[0]!.chained) continue
    const r = rolesOf(name, new Set())
    if (r.length) roles.set(name, r)
  }
  return { roles, truncatedDefinitions }
}

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`; `start` / `end` are 1-based lines). */
export interface BuilderUnitLike {
  readonly name: string
  readonly file: string
  readonly start: number
  readonly end: number
  readonly tokens: ReadonlySet<string>
}
/** One builder a unit is built on: the builder's enforced roles and the 1-based line of the `<builder>.` chain. */
export interface BuilderGuardHit {
  readonly ref: string
  readonly roles: readonly string[]
  readonly line: number
  readonly text: string
}

/**
 * Units whose own body chains on a structurally guarded builder (`<builder>.input(..).mutation(..)`). `receivers` are
 * the guarded builders some other unit chains on: their own definition units are builders, not operations.
 */
export function builderGuardHits<U extends BuilderUnitLike>(
  units: readonly U[],
  fileText: ReadonlyMap<string, string>,
  roles: ReadonlyMap<string, readonly string[]>,
): { readonly byUnit: Map<U, BuilderGuardHit[]>; readonly receivers: ReadonlySet<string> } {
  const out = new Map<U, BuilderGuardHit[]>(),
    linesCache = new Map<string, readonly string[]>(),
    receivers = new Set<string>()
  if (roles.size === 0) return { byUnit: out, receivers }
  for (const u of units) {
    for (const [ref, r] of roles) {
      if (ref === u.name || !u.tokens.has(ref)) continue
      let lines = linesCache.get(u.file)
      if (!lines) {
        lines = (fileText.get(u.file) ?? '').split('\n')
        linesCache.set(u.file, lines)
      }
      for (let i = u.start - 1; i < u.end && i < lines.length; i += 1) {
        const l = lines[i] ?? ''
        if (!isChainReceiver(l, ref)) continue
        out.set(u, [...(out.get(u) ?? []), { ref, roles: r, line: i + 1, text: l.trim() }])
        receivers.add(ref)
        break
      }
    }
  }
  return { byUnit: out, receivers }
}
/** `ref` used as a chain receiver on `line` (`ref.`, `ref?.`, or `ref` ending the line before a `.` chain). */
function isChainReceiver(line: string, ref: string): boolean {
  for (let at = line.indexOf(ref); at >= 0; at = line.indexOf(ref, at + 1)) {
    const rest = line.slice(at + ref.length)
    if (!/[\w$]/.test(line[at - 1] ?? '') && /^\s*(?:\??\.|$)/.test(rest)) return true
  }
  return false
}
