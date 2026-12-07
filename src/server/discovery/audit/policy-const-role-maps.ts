/**
 * Fail-closed static resolution of repo-wide constant role maps and role arrays for the policy-model extractor.
 *
 *   const TEAM_PERMISSIONS = { MANAGE_TEAM: [TeamRole.ADMIN, TeamRole.OWNER], VIEW_TEAM: [TeamRole.ADMIN, TeamRole.MEMBER] }
 *   const PRIVILEGED = [TeamRole.ADMIN, TeamRole.OWNER] as const
 *
 * A lookup (`TEAM_PERMISSIONS['MANAGE_TEAM']`, `TEAM_PERMISSIONS.MANAGE_TEAM`, a bare `PRIVILEGED`) yields privileged roles
 * IF AND ONLY IF the name has exactly ONE definition across the walked files, the key is a plain top-level property of that
 * object literal, its value is a static array (inline, or one hop to another uniquely defined constant array), and the
 * injected allow-set grammar (`allowSetRoles`) proves EVERY entry privileged. A member-tier or unresolved entry, a spread,
 * a computed value, a missing key, or a second definition anywhere resolves to `null`: no premise (0-FP direction).
 * Key and constant NAMES never decide (a `VIEW_*` key whose entries are all privileged restricts like any other).
 * Grammar only: the role vocabulary is injected, and object parsing reuses the shared `policy-nest-permission-flags.ts` helpers.
 */
import { constObjects, jsClose, objectProp, topLevelItems } from './policy-nest-permission-flags.ts'
import { allowSetRoles, type RoleSetTools } from './policy-role-sets.ts'

export interface ConstMapSourceFile {
  readonly rel: string
  readonly text: string
}

/** One resolved lookup: the privileged allow set and the defining file (for evidence), or `null` (fail closed). */
export interface ConstRoleMapHit {
  readonly roles: readonly string[]
  readonly file: string
}

export interface ConstRoleMapIndex {
  /** `MAP[KEY]` (key given) or the bare constant array `MAP` (key omitted). */
  readonly lookup: (name: string, key?: string) => ConstRoleMapHit | null
}

/** `const NAME = [` / `const NAME: T[] = [` (exported or not); the match ends at the literal's `[`. */
const CONST_ARRAY_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*\[/g
const IDENT_RE = /^[A-Za-z_$][\w$]*$/
/** Trailing TypeScript-only suffixes on a literal value (`as const`, `satisfies T`). */
const TS_SUFFIX_RE =
  /\s+(?:as\s+const|as\s+[A-Za-z_$][\w$.<>[\], ]*|satisfies\s+[A-Za-z_$][\w$.<>[\], ]*)\s*$/
/** True when `name` occurs in `text` as a whole identifier (not a substring of a longer one). */
const identifierAt = (text: string, name: string): boolean => {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length)) {
    if (!/[\w$]/.test(text[at - 1] ?? '') && !/[\w$]/.test(text[at + name.length] ?? ''))
      return true
  }
  return false
}

/** Array-literal texts of every `const NAME = [ .. ]` declaration in `text`, keyed by name. */
function constArrays(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const m of text.matchAll(CONST_ARRAY_RE)) {
    const open = m.index + m[0].length - 1,
      close = jsClose(text, open)
    if (close > 0) out.set(m[1]!, [...(out.get(m[1]!) ?? []), text.slice(open, close + 1)])
  }
  return out
}

interface Definition {
  readonly file: string
  readonly literal: string
}

/** Privileged roles of one array literal (every item static and privileged), else `null`. */
function arrayRoles(literal: string, tools: RoleSetTools): string[] | null {
  const v = literal.trim()
  if (!v.startsWith('[') || jsClose(v, 0) !== v.length - 1) return null
  const items = topLevelItems(v.slice(1, -1))
  if (items.length === 0 || items.some(i => i.startsWith('...') || /[()?:]/.test(i))) return null
  const roles = allowSetRoles(items.join(','), tools)
  return roles.length > 0 ? roles : null
}

/**
 * Lazily built repo-wide index over `files` (definitions are collected per looked-up name, memoized). `tools` injects the
 * extractor's role vocabulary so this module carries no word list of its own.
 */
export function buildConstRoleMapIndex(
  files: readonly ConstMapSourceFile[],
  tools: RoleSetTools,
): ConstRoleMapIndex {
  const defs = new Map<string, readonly Definition[]>()
  const definitionsOf = (name: string): readonly Definition[] => {
    let found = defs.get(name)
    if (found) return found
    const acc: Definition[] = []
    for (const f of files) {
      if (!f.text.includes(name) || !identifierAt(f.text, name)) continue
      for (const literal of constObjects(f.text).get(name) ?? []) acc.push({ file: f.rel, literal })
      for (const literal of constArrays(f.text).get(name) ?? []) acc.push({ file: f.rel, literal })
    }
    defs.set(name, (found = acc))
    return found
  }
  const unique = (name: string): Definition | null => {
    const found = definitionsOf(name)
    return found.length === 1 ? found[0]! : null
  }
  const valueRoles = (value: string, file: string, hops: number): ConstRoleMapHit | null => {
    const v = value.replace(TS_SUFFIX_RE, '').trim()
    if (v.startsWith('[')) {
      const roles = arrayRoles(v, tools)
      return roles ? { roles, file } : null
    }
    if (hops > 0 || !IDENT_RE.test(v)) return null // one hop to another constant array, never further
    const ref = unique(v)
    return ref && ref.literal.trimStart().startsWith('[')
      ? valueRoles(ref.literal, ref.file, hops + 1)
      : null
  }
  const memo = new Map<string, ConstRoleMapHit | null>()
  const lookup = (name: string, key?: string): ConstRoleMapHit | null => {
    const memoKey = `${name}\0${key ?? ''}`
    if (memo.has(memoKey)) return memo.get(memoKey)!
    let hit: ConstRoleMapHit | null = null
    const def = IDENT_RE.test(name) ? unique(name) : null
    if (def && key === undefined) hit = valueRoles(def.literal, def.file, 0)
    else if (def && def.literal.trimStart().startsWith('{')) {
      const value = objectProp(def.literal, key!)
      hit = value === undefined ? null : valueRoles(value, def.file, 0)
    }
    memo.set(memoKey, hit)
    return hit
  }
  return { lookup }
}
