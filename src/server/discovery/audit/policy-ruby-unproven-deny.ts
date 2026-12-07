/**
 * Unproven halting-deny detection for Rails `before_action` filter bodies (framework grammar only, no vocabulary).
 *
 * A filter that halts the chain (the caller's halting test) is a restriction unless every condition in its body is a
 * bare value-existence test (`unless current_user`, `unless @record`), which only establishes an identity or a loaded
 * record. Any other halting shape (an opaque helper predicate, a comparison, a block-form deny, a `return if <c>` admit
 * before an unconditional halt) restricts the request in a way the role grammar may not reduce to a literal role: an
 * unproven guard, so the action is never published as cleanly unguarded (fail closed).
 */

/** Statement grammar supplied by the Rails route binder (kept there so this module stays dependency-free). */
export interface RubyStatementGrammar {
  /** Does a statement head (the text before an `if` / `unless` modifier) halt the filter chain? */
  readonly halts: (head: string) => boolean
  /** `[head, keyword, condition]` of a statement with a trailing `if` / `unless` modifier, else `[s, '', '']`. */
  readonly splitMod: (s: string) => readonly string[]
  /** Block opens / closes contributed by one statement. */
  readonly delta: (s: string) => { readonly opens: number; readonly closes: number }
}

/** Nesting depth of each body statement (0 = top level of the method body). */
export function statementDepths(body: readonly string[], g: RubyStatementGrammar): number[] {
  const out: number[] = []
  body.reduce((d, s) => {
    out.push(d)
    const { opens, closes } = g.delta(s)
    return d + opens - closes
  }, 0)
  return out
}

const BLOCK_COND_RE = /^(?:if|unless|elsif|while|until|case|when)\s+(.+)$/
/** Optionally negated local / `@ivar` / zero-arg value read: no call arguments, predicate suffix, receiver, or operator. */
const EXISTENCE_RE = /^(?:!\s*|not\s+)?@{0,2}[a-z_]\w*$/
const PARENS_RE = /^\((.*)\)$/

function unwrapParens(cond: string): string {
  let s = cond.trim()
  for (let m = PARENS_RE.exec(s); m; m = PARENS_RE.exec(s)) s = m[1]!.trim()
  return s
}

/** Does a filter body halt the chain under anything other than bare value-existence conditions? */
export function unprovenHaltingDeny(body: readonly string[], g: RubyStatementGrammar): boolean {
  if (!body.some(s => g.halts(g.splitMod(s)[0] ?? s))) return false
  const conds = body.flatMap(s => {
    const block = BLOCK_COND_RE.exec(s)
    if (block) return [block[1]!]
    const [, kw, cond] = g.splitMod(s)
    return kw ? [cond ?? ''] : []
  })
  // No condition at all: an unconditional halt (deny-all / rescue path) is still a restriction.
  return conds.length === 0 || !conds.every(c => EXISTENCE_RE.test(unwrapParens(c)))
}

const LEADING_CALL_RE = /^(?:return\s+)?([a-z_]\w*[?!]?)(?![\w.:=[])/

/** Method names called first in each statement (`helper`, `helper!(x)`, `return helper?`): candidates for an in-chain hop. */
export function leadingCalls(body: readonly string[]): string[] {
  return [...new Set(body.flatMap(s => LEADING_CALL_RE.exec(s)?.[1] ?? []))]
}
