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
import { deniesOnMatch, indentOf, statementCallees } from './policy-callee-guards.ts'

const TS_EXT_RE = /^\.[cm]?[jt]sx?$/
/** A file that defines any middleware chain at all (cheap gate before line splitting). */
const CHAIN_FILE_RE = /\.\s*(?:use|middleware)\s*\(/
const CONST_DEF_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?![=>])\s*(?:await\s+)?([A-Za-z_$][\w$]*)?/
const USE_REF_RE = /\.\s*(?:use|middleware)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]/g
const CHAIN_CONTINUATION_RE = /^\s*\??\./
/** `const name = (param: T) => <chain>`: a role-parameterized procedure factory (group 1 name, group 2 parameter). */
const FACTORY_DEF_RE =
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=\s*(?:async\s+)?\(\s*([A-Za-z_$][\w$]*)\s*(?::[^)]*)?\)\s*(?::[^=]*)?=>/
/** Negated membership test against a list (`!allowed.includes(ctx.x.y)`): group 1 the list identifier (syntax only). */
const LIST_MEMBERSHIP_CHECK_RE =
  /!\s*([A-Za-z_$][\w$]*)\.includes\(\s*[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*\s*\)/
/** The `return next()` / `return opts.next()` line closing a middleware body (its indentation is the body's statement level). */
const NEXT_RETURN_RE = /^\s*return\s+(?:await\s+)?(?:[\w$]+\.)?next\s*\(/

/** Minimal source-file shape (structurally satisfied by `RepoSourceFile`). */
export interface BuilderSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
interface BuilderDef {
  readonly ownRoles: readonly string[]
  /** Role-parameterized factory: the deny-backed allow list is the factory's parameter (call-site args decide roles). */
  readonly paramGuarded: boolean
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
  callRoles: (file: string, name: string) => readonly string[] = () => [],
): {
  readonly roles: ReadonlyMap<string, readonly string[]>
  readonly truncatedDefinitions: number
  /** Role-parameterized factories (`roleProcedure(['ADMIN'])`): each call site's allow set decides its roles. */
  readonly factories: ReadonlySet<string>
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
      // Inline middleware statements (`await helper(ctx)` at the `return next()` level) inherit the helper's resolved guard.
      const base = lines.slice(i, end + 1).find(l => NEXT_RETURN_RE.test(l))
      for (let k = i + 1; base !== undefined && k <= end; k += 1) {
        const l = lines[k] ?? ''
        if (indentOf(l) === indentOf(base))
          for (const c of statementCallees(l)) ownRoles.push(...callRoles(f.rel, c))
      }
      const useRefs = [...body.matchAll(USE_REF_RE)].map(u => u[1]!)
      const def: BuilderDef = {
        ownRoles,
        paramGuarded: paramGuardedFactory(lines, i, end),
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
  const roles = new Map<string, readonly string[]>(),
    factories = new Set<string>()
  for (const [name, all] of defs) {
    if (all.length !== 1 || !all[0]!.chained) continue
    const r = rolesOf(name, new Set())
    if (r.length) roles.set(name, r)
    else if (all[0]!.paramGuarded) factories.add(name)
  }
  return { roles, truncatedDefinitions, factories }
}

/** `const f = (allowed) => p.use(..)` whose body denies when a context read is NOT in the `allowed` parameter (deny-backed parameter list). */
function paramGuardedFactory(lines: readonly string[], start: number, end: number): boolean {
  const param = FACTORY_DEF_RE.exec(lines[start] ?? '')?.[2]
  for (let k = start; param && k <= end; k += 1) {
    const l = lines[k] ?? '',
      m = LIST_MEMBERSHIP_CHECK_RE.exec(l)
    if (
      m?.[1] === param &&
      deniesOnMatch(l.slice(0, m.index), l.slice(m.index), lines.slice(k + 1, k + 5).join('\n'))
    )
      return true
  }
  return false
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
  factories: ReadonlySet<string> = new Set(),
  allowSet: (argsText: string) => readonly string[] = () => [],
): { readonly byUnit: Map<U, BuilderGuardHit[]>; readonly receivers: ReadonlySet<string> } {
  const out = new Map<U, BuilderGuardHit[]>(),
    linesCache = new Map<string, readonly string[]>(),
    receivers = new Set<string>()
  for (const u of units) {
    for (const ref of factories) {
      if (ref === u.name || !u.tokens.has(ref)) continue
      const lines = (fileText.get(u.file) ?? '').split('\n')
      for (let i = u.start - 1; i < u.end && i < lines.length; i += 1) {
        const args = factoryCallArgs(lines[i] ?? '', ref),
          r = args === undefined ? [] : allowSet(args)
        if (!r.length) continue
        out.set(u, [
          ...(out.get(u) ?? []),
          { ref, roles: r, line: i + 1, text: (lines[i] ?? '').trim() },
        ])
        receivers.add(ref)
        break
      }
    }
  }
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
/** Argument text of a one-line factory call used as a chain receiver (`ref([..]).input(..)`), else `undefined`. */
function factoryCallArgs(line: string, ref: string): string | undefined {
  for (let at = line.indexOf(`${ref}(`); at >= 0; at = line.indexOf(`${ref}(`, at + 1)) {
    if (/[\w$.]/.test(line[at - 1] ?? '')) continue
    const open = at + ref.length
    for (let k = open, d = 0; k < line.length; k += 1) {
      if (line[k] === '(') d += 1
      else if (line[k] === ')' && (d -= 1) === 0)
        return /^\s*\??\./.test(line.slice(k + 1)) ? line.slice(open + 1, k) : undefined
    }
  }
  return undefined
}
/** `ref` used as a chain receiver on `line` (`ref.`, `ref?.`, or `ref` ending the line before a `.` chain). */
function isChainReceiver(line: string, ref: string): boolean {
  for (let at = line.indexOf(ref); at >= 0; at = line.indexOf(ref, at + 1)) {
    const rest = line.slice(at + ref.length)
    if (!/[\w$]/.test(line[at - 1] ?? '') && /^\s*(?:\??\.|$)/.test(rest)) return true
  }
  return false
}
