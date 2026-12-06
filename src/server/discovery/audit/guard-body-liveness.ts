/**
 * Control-flow liveness for static guard / deny-signal analysis (language grammar only, zero target-app identifiers).
 *
 * Name-trust and CFG-blind text scans certify broken authorization as "protected":
 *   - a guard class named `*AdminGuard` whose `canActivate` unconditionally returns `true` (vacuous guard);
 *   - a deny / tenant check inside a constant-false branch (`if (false) { throw new ForbiddenException() }`);
 *   - a check placed after an unconditional `return` / `throw` in the same block (unreachable).
 * `maskDeadCode` blanks such dead code (line-preserving, so callers keep their line numbers) before a deny / tenant
 * signal scan. `classifyGuardBody` returns a tri-state verdict (`proven_enforced` | `vacuous` | `unknown`) and
 * `collectVacuousGuardNames` / `collectGuardBodyVerdicts` index it per guard class / factory / middleware. Only a body
 * with a live deny exit behind an identity check is `proven_enforced`; anything not understood is `unknown`, which
 * neither certifies a guard nor suppresses a lead (C6-P1: a guard's name never certifies it).
 */

const BLOCK_OPEN = '{', BLOCK_CLOSE = '}'
/** Constant-false branch headers: C-family `if (false)`, Go / Python / Ruby `if false {` / `if False:` / `if 0`. */
const FALSY_IF_PAREN_RE = /\bif\s*\(\s*(?:false|0|null|undefined|nil|None|False|!\s*true|!\s*1)\s*\)/g
const FALSY_IF_BARE_RE = /\bif\s+(?:false|False|0|None|nil)\s*(?=[{:]|$)/gm
/** Constant-true branch prefix (`if (true) return true`): its consequent is unconditional. */
const TRUTHY_IF_PREFIX_RE = /^(?:if\s*\(\s*(?:true|1|!\s*0|!\s*false)\s*\)|if\s+(?:true|True|1)\s*[:{]?)\s*/
const EXIT_STMT_RE = /^(?:return|throw|raise)\b/
/** Unbraced conditional / loop headers whose next statement is not unconditional. */
const COND_HEADER_WORD_RE = /\b(?:if|for|while|with|elif|foreach|catch)\s*$/
const POSTFIX_COND_RE = /\s(?:if|unless)\s/
/** A line ending in an operator / opener, or a next line starting with one, continues the statement. */
const CONTINUES_LINE_RE = /[([{,=+\-*/&|?:.]/
const CONTINUATION_START_RE = /^(?:\.|\?|:|&&|\|\||\+)/
const HOISTED_FN_RE = /^\s*(?:export\s+)?(?:async\s+)?function\b/m

function maskRange(chars: string[], from: number, to: number): void {
  for (let k = Math.max(0, from); k < Math.min(chars.length, to); k += 1) if (chars[k] !== '\n') chars[k] = ' '
}

/** Index just past a string literal starting at `i` (quote at `i`), or `i + 1` when unterminated on the line. */
function skipString(text: string, i: number): number {
  const q = text[i]!
  for (let k = i + 1; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '\\') { k += 1; continue }
    if (c === q) return k + 1
    if (c === '\n' && q !== '`') return k
  }
  return text.length
}

/** Index of the `}` matching the `{` at `open` (strings skipped), or -1. */
function matchBrace(text: string, open: number): number {
  let depth = 0
  for (let k = open; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') { k = skipString(text, k) - 1; continue }
    if (c === BLOCK_OPEN) depth += 1
    else if (c === BLOCK_CLOSE && (depth -= 1) === 0) return k
  }
  return -1
}

/** End (exclusive) of the statement starting at `start`: `;` or a line break at nesting 0 not continued by an operator. */
function statementEnd(text: string, start: number): number {
  let depth = 0
  for (let k = start; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') { k = skipString(text, k) - 1; continue }
    if (c === '(' || c === '[' || c === BLOCK_OPEN) depth += 1
    else if (c === ')' || c === ']' || c === BLOCK_CLOSE) { if ((depth -= 1) < 0) return k }
    else if (depth === 0 && c === ';') return k + 1
    else if (depth === 0 && c === '\n') {
      let b = k - 1, a = k + 1
      while (b > start && /\s/.test(text[b]!)) b -= 1
      while (a < text.length && /\s/.test(text[a]!)) a += 1
      if (!CONTINUES_LINE_RE.test(text[b] ?? '') && !CONTINUATION_START_RE.test(text.slice(a, a + 2))) return k
    }
  }
  return text.length
}

const lineStartOf = (text: string, i: number): number => text.lastIndexOf('\n', i - 1) + 1
const indentOf = (text: string, lineStart: number): number => { let k = lineStart; while (text[k] === ' ' || text[k] === '\t') k += 1; return k - lineStart }

/** First line start after `from` whose indentation is <= `indent` (non-blank), else text length. */
function dedentAfter(text: string, from: number, indent: number): number {
  let ls = text.indexOf('\n', from)
  while (ls >= 0) {
    const start = ls + 1, eol = text.indexOf('\n', start), line = text.slice(start, eol < 0 ? text.length : eol)
    if (line.trim() && indentOf(text, start) <= indent) return start
    ls = eol
  }
  return text.length
}

/** True when the statement at `pos` is the body of an unbraced conditional / loop / `else` / `case:` / arrow. */
function isGuardedStatement(text: string, pos: number): boolean {
  let k = pos - 1
  while (k >= 0 && /\s/.test(text[k]!)) k -= 1
  if (k < 0) return false
  const c = text[k]!
  if (c === ':') return !/^\s*(?:async\s+)?(?:def|class)\b/.test(text.slice(lineStartOf(text, k), k)) // `def f():` opens a body
  if (text.slice(Math.max(0, k - 1), k + 1) === '=>') return true
  if (/\b(?:else|do)$/.test(text.slice(Math.max(0, k - 4), k + 1))) return true
  if (c !== ')') return false
  for (let depth = 0; k >= 0; k -= 1) {
    if (text[k] === ')') depth += 1
    else if (text[k] === '(' && (depth -= 1) === 0) return COND_HEADER_WORD_RE.test(text.slice(Math.max(0, k - 12), k))
  }
  return false
}

/** Mask full-line comments (`//`, `/* … *\/`, `# `) so commented-out checks never read as live code. */
function maskComments(text: string, chars: string[]): void {
  let pos = 0
  for (const line of text.split('\n')) {
    const t = line.trimStart(), at = pos + (line.length - t.length)
    if (t.startsWith('//') || t.startsWith('# ') || t === '#') maskRange(chars, at, pos + line.length)
    else if (t.startsWith('/*')) { const close = text.indexOf('*/', at + 2); maskRange(chars, at, close < 0 ? text.length : close + 2) }
    pos += line.length + 1
  }
}

/** Mask constant-false branches; an attached `else` keyword is masked too so the else body stays live as a bare block. */
function maskFalsyBranches(text: string, chars: string[]): void {
  const live = chars.join('')
  for (const re of [FALSY_IF_PAREN_RE, FALSY_IF_BARE_RE]) {
    for (const m of live.matchAll(re)) {
      const start = m.index, headEnd = start + m[0].length
      if (chars[start] === ' ') continue
      let k = headEnd
      while (k < text.length && (text[k] === ' ' || text[k] === '\t')) k += 1
      if (text[k] === BLOCK_OPEN) {
        const close = matchBrace(text, k)
        if (close < 0) continue
        maskRange(chars, start, close + 1)
        const elseM = /^\s*else\b/.exec(text.slice(close + 1, close + 64))
        if (elseM) maskRange(chars, close + 1, close + 1 + elseM[0].length)
      } else if (text[k] === ':') {
        const ls = lineStartOf(text, start)
        maskRange(chars, start, dedentAfter(text, k, indentOf(text, ls)))
      } else {
        const rest = text.slice(k, text.indexOf('\n', k) < 0 ? text.length : text.indexOf('\n', k)).trim()
        const stmtStart = rest ? k : k + (/^\s*/.exec(text.slice(k))?.[0].length ?? 0)
        if (!rest && stmtStart >= text.length) continue
        maskRange(chars, start, statementEnd(text, stmtStart))
      }
    }
  }
}

/** Mask statements after an unconditional `return` / `throw` / `raise` up to the end of its block (brace or dedent). */
function maskUnreachable(text: string, chars: string[]): void {
  const live = chars.join('')
  let pos = 0
  for (const line of live.split('\n')) {
    const trimmed = line.trimStart(), lineAt = pos + (line.length - trimmed.length)
    pos += line.length + 1
    // `if (true) return x` exits unconditionally too: its consequent starts after the constant-true header.
    const truthy = TRUTHY_IF_PREFIX_RE.exec(trimmed)?.[0] ?? '', stmt = trimmed.slice(truthy.length), at = lineAt + truthy.length
    if (!EXIT_STMT_RE.test(stmt) || POSTFIX_COND_RE.test(stmt) || (!truthy && isGuardedStatement(live, at))) continue
    const end = statementEnd(live, at)
    if (end >= live.length) continue
    const blockEnd = Math.min(dedentAfter(live, end, indentOf(live, lineStartOf(live, lineAt)) - 1), closingBraceAfter(live, end))
    // Hoisted JS function declarations after the exit stay callable: never mask a range that declares one.
    if (blockEnd > end && !HOISTED_FN_RE.test(live.slice(end, blockEnd))) maskRange(chars, end, blockEnd)
  }
}

/** Position of the `}` closing the block that contains `from` (strings skipped), else text length. */
function closingBraceAfter(text: string, from: number): number {
  let depth = 0
  for (let k = from; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') { k = skipString(text, k) - 1; continue }
    if (c === BLOCK_OPEN) depth += 1
    else if (c === BLOCK_CLOSE && (depth -= 1) < 0) return k
  }
  return text.length
}

/**
 * Line-preserving copy of `text` with dead code blanked: full-line comments, constant-false branches, and statements
 * after an unconditional exit in the same block. Line count and every live character's offset are unchanged.
 */
export function maskDeadCode(text: string): string {
  if (!text) return text
  const chars = [...text]
  if (chars.length !== text.length) return text // astral code points: offsets would drift; leave untouched (live)
  maskComments(text, chars)
  maskFalsyBranches(text, chars)
  maskUnreachable(text, chars)
  return chars.join('')
}

/** Line-array convenience over `maskDeadCode` (same length, same indexes). */
export const maskDeadCodeLines = (lines: readonly string[]): string[] => maskDeadCode(lines.join('\n')).split('\n')

// ----------------------------------------------------------------------------------------------------------------
// Guard body verdicts (tri-state, C6-P1 "defang before delete")
// ----------------------------------------------------------------------------------------------------------------
//
// A guard is certified `proven_enforced` ONLY by its resolved live body: a reachable deny exit (`throw` / `raise`,
// `return false|null`, a 401/403 response, `next(err)`, or a falsifiable identity check returned as the verdict) behind an
// identity / role / tenant signal. Its class / symbol name never certifies anything. A body that grants on every path
// (`return true`, `x || true`, `true && …`) is `vacuous`; anything else — an unknown call, no deny exit, an unresolved or
// ambiguous definition — is `unknown`. Only `proven_enforced` may restrict a route or suppress a lead.

const IDENTITY_WORD_RE = /\b(?:users?|roles?|perms?|permissions?|scopes?|claims?|principal|identity|sessions?|tokens?|jwt|auth\w*|tenants?\w*|owners?\w*|admins?\w*|accounts?|members?\w*|workspaces?\w*|organi[sz]ations?\w*|apikey|api_key|ability|abilities|polic(?:y|ies)|grants?|acl|rbac|privileges?|credentials?|signature|verify\w*|validate\w*|ips?)\b/i
const IDENTITY_CAMEL_RE = /[a-z0-9](?:User|Role|Perm|Permission|Scope|Claim|Principal|Session|Token|Jwt|Auth|Tenant|Owner|Admin|Member|Account|Workspace|Organi[sz]ation|Policy|Grant|Privilege|Credential)/
const hasIdentitySignal = (s: string): boolean => IDENTITY_WORD_RE.test(s) || IDENTITY_CAMEL_RE.test(s)
// What a proven deny is ABOUT is read from the shape of its checks, never from vocabulary (C6-P1 / no-semantic-regex):
//   - privilege (`admin`): an identity-bearing check that partitions principals by a fixed value: a comparison or
//     membership test against a static constant (`x.role === "a"`, `roles.includes(Enum.X)`), a predicate call with a
//     static / bound argument or over the request's principal (`ability.can("a", "b")`, `svc.userHasX(ctx, flag)`,
//     `userIsX(request.user)`), or a predicate flag read off an identity value (`ctx.user?.isX`). A bare presence /
//     credential check (`!req.user`, `isValid(token)`, `req.isAuthenticated()`) is authentication only.
//   - tenant (`tenant`): an identity-bearing check bound to a caller-supplied resource selector (`req.params.x`,
//     `query` / `body`, or a local destructured from one) with identity outside that selector (`user.t !== req.params.t`).
/** Static operand: string literal (strings are pre-stripped to `""`), number >= 2, `Enum.MEMBER`, `CONST_CASE`. */
const STATIC_OPERAND_RE = /^(?:""|-?(?:[2-9]|[1-9]\d+)(?:\.\d+)?|[A-Z][\w$]*(?:\.[A-Z_$][\w$]*)+|[A-Z][A-Z0-9_]+)$/
/** Comparison operator (`==`, `===`, `!=`, `!==`, `<`, `<=`, `>`, `>=`; never the `=>` arrow) and the operand after it. */
const COMPARE_RHS_RE = /(?:[!=]==?|(?<!=)[<>]=?)\s*([^\s&|)]+)/g
/** Comparison operand before the operator. */
const COMPARE_LHS_RE = /([^\s&|(!]+)\s*(?:[!=]==?|(?<![=-])[<>]=?)(?!>)/g
/** Membership probe on a collection (`.includes(x)`, `.has(x)`, `.indexOf(x)`) or a Python-style `x in coll`. */
const MEMBERSHIP_CALL_RE = /\.\s*(?:includes|has|indexOf|contains)\s*\(/g
/** Membership probe whose receiver is the static set (`["a", "b"].includes(x)`, `ALLOWED.includes(x)`); group 1 = receiver. */
const STATIC_SET_RECEIVER_RE = /(\[[^[\]]*\]|(?<![\w$.])[A-Z][A-Z0-9_]+)\s*\.\s*(?:includes|has|indexOf|contains)\s*\(/g
const IN_OPERAND_RE = /([^\s&|(!]+)\s+(?:not\s+)?in\s/g
/** Predicate-named call (`is*`, `has*`, `can*`, or `*Is*` / `*Has*` / `*Can*` camel segments) up to its `(`. */
const PREDICATE_CALL_RE = /(?<![\w$])(?:(?:is|has|can)(?:[A-Z_][\w$]*)?|[\w$]*[a-z0-9](?:Is|Has|Can)[A-Z_][\w$]*)\s*\(/g
/** Predicate flag property (`base.isX`, `base?.has_x`) that is read, not called; group 1 is the base chain. */
const PREDICATE_FLAG_RE = /([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*\??\.\s*(?:is|has|can)[A-Z_][\w$]*(?![\w$]|\s*\??\.?\s*\()/g
/** Caller-supplied resource selector chain (`req.params.id`, `request.query["x"]`, `body.x`, Rails `params[:id]`). */
const SELECTOR_CHAIN_RE = /(?:[\w$]+\s*\??\.\s*)*(?<![\w$])(?:params|query|body)(?![\w$])(?:\s*\??\.\s*[\w$]+|\s*\[[^\]]*\])*/g
const IDENT_TOKEN_RE = /(?<![\w$.])[A-Za-z_$][\w$]*/g
/** A plain member chain of >= 2 segments (`request.user`, `ctx.state?.user`): a value read off an object, not a local. */
const MEMBER_CHAIN_RE = /^[\w$]+(?:\s*\??\.\s*[\w$]+)+$/
/** Request / execution-context plumbing that reads but never checks (`ctx.switchToHttp().getRequest()`, `reflector.get(...)`). */
const PLUMBING_DECL_RE = /^(?:const|let|var|final|val)\s+[^=]+=\s*(?:await\s+)?(?:GqlExecutionContext\.create\b|(?:[\w$.]+\.)?(?:switchToHttp\(\)\s*\.\s*getRequest|switchToHttp\(\)\s*\.\s*getResponse|getContext|getRequest|getArgs|getArgByIndex|getHandler|getClass|getType|reflector\.get(?:AllAndOverride|AllAndMerge)?)\b)[^;]*;?$/
/** Declaration that is a pure property read (no call): `const { user } = request`. */
const PURE_READ_DECL_RE = /^(?:const|let|var|final|val)\s+[^=()]+=\s*[^()]*;?$/
const LOG_STMT_RE = /^(?:console|this\.logger|logger|log)\s*\.\s*\w+\s*\(/
const TRUTHY_LITERAL_RE = /^(?:await\s+)?(?:true|!\s*0|!\s*false|1|Promise\.resolve\(\s*true\s*\)|of\(\s*true\s*\))$/
const FALSY_LITERAL_RE = /^(?:await\s+)?(?:false|null|undefined|None|nil|0|!\s*1|!\s*true|Promise\.resolve\(\s*false\s*\)|of\(\s*false\s*\))$/
const NEXT_CALL_RE = /^(?:return\s+)?(?:await\s+)?next\s*\(\s*\)$/
const NEXT_ERR_RE = /^(?:return\s+)?(?:await\s+)?next\s*\(\s*\S/
const THROW_RE = /^(?:throw|raise)\b/
/** 401 / 403 response exits (`res.status(403)`, `return reply.code(401).send()`, `res.sendStatus(403)`). A symbolic status
 * (`HttpStatus.X`) is not resolved: the exit stays `unknown` (never proven by a name). */
const DENY_RESPONSE_RE = /^(?:return\s+)?(?:await\s+)?[\w$]+(?:\.[\w$]+)*\.(?:status|code|sendStatus|writeHead)\(\s*40[13]\b/
/** Paren-headed control statements whose condition is recorded and whose body is walked as ordinary statements. */
const PAREN_HEADER_RE = /^(?:if|while|for|switch|catch|with)\s*\(/
const BARE_KEYWORD_RE = /^(?:else|try|catch|finally|do)\b/
const CALL_RE = /[\w$\])]\s*\(/
const stripStrings = (s: string): string => s.replace(/(['"`])(?:\\.|(?!\1)[^\\\n])*\1/g, '""')

/** Index of the `)` matching the `(` at `open` (strings skipped), or -1. */
function matchParen(text: string, open: number): number {
  let depth = 0
  for (let k = open; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') { k = skipString(text, k) - 1; continue }
    if (c === '(') depth += 1
    else if (c === ')' && (depth -= 1) === 0) return k
  }
  return -1
}

/** Split `expr` on a top-level binary operator (`||` / `&&`) or argument comma, parens / brackets / strings respected. */
function splitTop(expr: string, op: '||' | '&&' | ','): string[] {
  const out: string[] = []
  let depth = 0, from = 0
  for (let k = 0; k < expr.length; k += 1) {
    const c = expr[k]!
    if (c === '"' || c === "'" || c === '`') { k = skipString(expr, k) - 1; continue }
    if (c === '(' || c === '[' || c === BLOCK_OPEN) depth += 1
    else if (c === ')' || c === ']' || c === BLOCK_CLOSE) depth -= 1
    else if (depth === 0 && expr.startsWith(op, k)) { out.push(expr.slice(from, k)); from = k + op.length; k += op.length - 1 }
  }
  out.push(expr.slice(from))
  return out.map(unwrap)
}

/** Strip `await`, a trailing `;`, and redundant wrapping parens: `(  (a && b) )` -> `a && b`. */
function unwrap(expr: string): string {
  let e = expr.trim().replace(/;\s*$/, '').trim()
  for (;;) {
    if (e.startsWith('await ')) { e = e.slice(6).trim(); continue }
    if (e.startsWith('(') && matchParen(e, 0) === e.length - 1) { e = e.slice(1, -1).trim(); continue }
    return e
  }
}

type ReturnClass = 'grant' | 'deny' | 'check' | 'other'
/**
 * Classify the expression of one `return <expr>` by constant folding over top-level `||` / `&&`: any always-truthy
 * disjunct (`user || true`, `true || x`) grants; a falsy literal or a 401/403 response denies; a falsifiable residual with
 * an identity signal is a `check` (it can return false = a deny exit); a residual with no identity signal and no call is a
 * benign read (`true && this.enabled` grants); anything else is `other` (an unknown call decides).
 */
function classifyReturn(expr: string): ReturnClass {
  const e = unwrap(expr)
  if (!e || TRUTHY_LITERAL_RE.test(e)) return 'grant'
  if (FALSY_LITERAL_RE.test(e) || DENY_RESPONSE_RE.test(e) || NEXT_ERR_RE.test(e)) return 'deny'
  if (NEXT_CALL_RE.test(e)) return 'grant'
  const disjuncts = splitTop(e, '||')
  if (disjuncts.some(d => TRUTHY_LITERAL_RE.test(d))) return 'grant' // `x || true` is always true
  const residual = disjuncts.flatMap(d => splitTop(d, '&&').filter(c => !TRUTHY_LITERAL_RE.test(c))).join(' && ')
  if (!residual) return 'grant'
  if (hasIdentitySignal(stripStrings(residual))) return 'check'
  return CALL_RE.test(residual) ? 'other' : 'grant'
}

/** Live statements of a body: `{ cond }` for each control header, `{ stmt }` for every other statement (braces skipped). */
function liveStatements(live: string): Array<{ readonly cond: string } | { readonly stmt: string }> {
  const out: Array<{ readonly cond: string } | { readonly stmt: string }> = []
  for (let k = 0; k < live.length;) {
    const c = live[k]!
    if (/\s/.test(c) || c === BLOCK_OPEN || c === BLOCK_CLOSE || c === ';') { k += 1; continue }
    const head = live.slice(k, k + 16)
    const paren = PAREN_HEADER_RE.exec(head)
    if (paren) {
      const open = k + paren[0].length - 1, close = matchParen(live, open)
      if (close > open) { out.push({ cond: live.slice(open + 1, close) }); k = close + 1; continue }
    }
    const bare = BARE_KEYWORD_RE.exec(head)
    if (bare) { k += bare[0].length; continue }
    const end = Math.max(k + 1, statementEnd(live, k))
    const stmt = live.slice(k, end).trim().replace(/;\s*$/, '').trim()
    if (stmt) out.push({ stmt })
    k = end
  }
  return out
}

/** A static operand, or a non-empty array literal of static operands (`["a", Enum.B]`). */
function isStaticOperand(operand: string): boolean {
  const e = unwrap(operand)
  if (!e.startsWith('[') || !e.endsWith(']')) return STATIC_OPERAND_RE.test(e)
  const items = splitTop(e.slice(1, -1), ',').filter(Boolean)
  return items.length > 0 && items.every(i => STATIC_OPERAND_RE.test(i))
}

/** Top-level arguments of the call whose `(` is at `open` (empty when the parens do not close). */
function callArgs(text: string, open: number): string[] {
  const close = matchParen(text, open)
  return close > open ? splitTop(text.slice(open + 1, close), ',').filter(Boolean) : []
}

/**
 * Arguments of a predicate call, with ONE object-literal argument (`fn({ userId, setting: flag })`) read as its property
 * values (shorthand `userId` -> `userId`, `key: value` -> `value`), so a named-options helper is judged like its positional
 * twin. A spread / computed / method property (`{ ...ctx }`) hides what is passed: `undefined` (never a privilege check).
 */
function objectArgValues(args: readonly string[]): readonly string[] | undefined {
  const only = args.length === 1 ? unwrap(args[0]!) : ''
  if (!only.startsWith(BLOCK_OPEN) || matchBrace(only, 0) !== only.length - 1) return args
  const values: string[] = []
  for (const prop of splitTop(only.slice(1, -1), ',').filter(Boolean)) {
    if (/^[\w$]+$/.test(prop)) { values.push(prop); continue }
    const kv = /^([\w$]+|"")\s*:\s*([\s\S]+)$/.exec(prop)
    if (!kv) return undefined
    values.push(unwrap(kv[2]!))
  }
  return values
}

/** Privilege shape of one identity-bearing check segment (strings already stripped); see the section notes. */
function isPrivilegeCheck(seg: string): boolean {
  if ([...seg.matchAll(COMPARE_RHS_RE)].some(m => isStaticOperand(m[1]!))) return true
  if ([...seg.matchAll(COMPARE_LHS_RE)].some(m => isStaticOperand(m[1]!))) return true
  if ([...seg.matchAll(MEMBERSHIP_CALL_RE)].some(m => callArgs(seg, m.index + m[0].length - 1).some(isStaticOperand))) return true
  if ([...seg.matchAll(STATIC_SET_RECEIVER_RE)].some(m => isStaticOperand(m[1]!))) return true
  if ([...seg.matchAll(IN_OPERAND_RE)].some(m => isStaticOperand(m[1]!))) return true
  for (const m of seg.matchAll(PREDICATE_CALL_RE)) {
    const args = objectArgValues(callArgs(seg, m.index + m[0].length - 1))
    if (!args) continue
    // A bound privilege argument, or the principal read off the request / context (`fn(request.user)`); a lone local
    // credential (`isValid(token)`) or a no-arg probe (`req.isAuthenticated()`) is authentication only.
    if (args.length >= 2 || args.some(a => isStaticOperand(a) || (MEMBER_CHAIN_RE.test(a) && hasIdentitySignal(a)))) return true
  }
  return [...seg.matchAll(PREDICATE_FLAG_RE)].some(m => hasIdentitySignal(m[1]!))
}

/** Locals bound (in order) from a caller-supplied selector by a pure read (`const { orgId } = req.params`). */
function selectorLocals(reads: readonly string[]): Set<string> {
  const tainted = new Set<string>()
  for (const read of reads) {
    const eq = read.indexOf('=')
    const rhs = read.slice(eq + 1)
    const fromSelector = rhs.replace(SELECTOR_CHAIN_RE, '') !== rhs || [...rhs.matchAll(IDENT_TOKEN_RE)].some(t => tainted.has(t[0]))
    if (eq > 0 && fromSelector) for (const t of read.slice(0, eq).matchAll(IDENT_TOKEN_RE)) tainted.add(t[0])
  }
  for (const kw of ['const', 'let', 'var', 'final', 'val']) tainted.delete(kw)
  return tainted
}

/** Tenant shape: the segment binds a caller-supplied selector AND carries identity outside that selector. */
function isTenantCheck(seg: string, tainted: ReadonlySet<string>): boolean {
  const rest = seg.replace(SELECTOR_CHAIN_RE, ' ').replace(IDENT_TOKEN_RE, t => (tainted.has(t) ? ' ' : t))
  return rest !== seg && hasIdentitySignal(rest)
}

/** What the checks of a proven body are about, from their structure: `admin` (privilege) / `tenant` (selector binding). */
function checkSubjects(checks: readonly string[], reads: readonly string[]): { admin: boolean; tenant: boolean } {
  const tainted = selectorLocals(reads.map(stripStrings))
  const segs = checks.map(stripStrings).flatMap(c => splitTop(c, '||')).flatMap(d => splitTop(d, '&&')).filter(hasIdentitySignal)
  return { admin: segs.some(isPrivilegeCheck), tenant: segs.some(seg => isTenantCheck(seg, tainted)) }
}

export type GuardBodyVerdict = 'proven_enforced' | 'vacuous' | 'unknown'
/** Body verdict plus what a proven deny is about (`admin`: role / privilege, `tenant`: tenant / ownership), read from the body. */
export interface GuardBodyEvidence { readonly verdict: GuardBodyVerdict; readonly admin: boolean; readonly tenant: boolean }
const UNKNOWN_EVIDENCE: GuardBodyEvidence = { verdict: 'unknown', admin: false, tenant: false }

/**
 * Tri-state verdict of one guard / middleware body (see section header). Dead branches and post-exit statements are
 * ignored (`maskDeadCode`); string literals never count as identity signals (a deny message is not a check).
 */
export function classifyGuardBody(body: string): GuardBodyEvidence {
  return classifyGuardBodyDetailed(body).ev
}

/** Delegate call expression (`await this.svc.assertX(..)`, `helperX(..)`): group 1 = the called method / function name. */
const DELEGATE_CALL_RE = /^(?:await\s+)?(?:this\s*\.\s*(?:[\w$]+\s*\.\s*)?)?([A-Za-z_$][\w$]*)\s*\(/
/** Call result bound to one local (`const ok = await this.svc.canX(..)`): group 1 = the local; the call follows the match. */
const BOUND_CALL_RE = /^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=()]+)?=\s*/
/** Distinctive callee names only (`assertAccessPolicy`, `require_team_role`): bare verbs (`check`, `validate`) never resolve. */
const COMPOUND_CALLEE_RE = /[a-z0-9][A-Z]|[A-Za-z0-9]_[A-Za-z]/
const isResolvableCallee = (name: string): boolean => name.length >= 6 && COMPOUND_CALLEE_RE.test(name)
/** Callee name of `expr` when the WHOLE expression is one resolvable delegate call, else undefined. */
function delegateCallee(expr: string): string | undefined {
  const call = DELEGATE_CALL_RE.exec(expr)
  return call && matchParen(expr, call[0].length - 1) === expr.length - 1 && isResolvableCallee(call[1]!) ? call[1] : undefined
}
/**
 * A 1-hop delegate candidate. `verdict`: the caller returns the callee's result, or denies on the local it is bound to, so ANY
 * proven deny exit of the callee (a `return false` included) restricts. `throw`: the result is discarded (or bound and never
 * checked), so only a callee that denies by throwing / a 401-403 response restricts.
 */
interface DelegateCall { readonly name: string; readonly mode: 'verdict' | 'throw' }
/** What a resolved callee body proves: its verdict and whether it denies by throwing. */
interface CalleeEvidence { readonly ev: GuardBodyEvidence; readonly throws: boolean }
const UNRESOLVED_CALLEE: CalleeEvidence = { ev: UNKNOWN_EVIDENCE, throws: false }
interface DetailedEvidence {
  readonly ev: GuardBodyEvidence
  readonly checks: readonly string[]
  readonly reads: readonly string[]
  readonly calls: readonly DelegateCall[]
}
const isThrowingDeny = (st: string): boolean => THROW_RE.test(st) || NEXT_ERR_RE.test(st) || DENY_RESPONSE_RE.test(st)
/** The body has a live throw / `next(err)` / 401-403 response statement (a deny that survives a discarded result). */
const deniesByThrowing = (body: string): boolean =>
  liveStatements(maskDeadCode(body)).some(s => 'stmt' in s && isThrowingDeny(s.stmt))

function classifyGuardBodyDetailed(body: string): DetailedEvidence {
  const live = maskDeadCode(body)
  let grant = false, deny = false, unknown = false
  const checks: string[] = [], reads: string[] = [], conds: string[] = [], calls: DelegateCall[] = []
  const bound: Array<{ readonly name: string; readonly local: string }> = []
  for (const s of liveStatements(live)) {
    if ('cond' in s) { checks.push(s.cond); conds.push(s.cond); if (CALL_RE.test(s.cond)) unknown = true; continue }
    const st = s.stmt
    if (NEXT_CALL_RE.test(st)) { grant = true; continue }
    if (isThrowingDeny(st)) { deny = true; continue }
    if (/^return\b/.test(st)) {
      const kind = classifyReturn(st.slice(6))
      if (kind === 'grant') grant = true
      else if (kind === 'deny') deny = true
      else { checks.push(st.slice(6)); if (kind === 'check') deny = true; else unknown = true }
      const name = kind === 'grant' || kind === 'deny' ? undefined : delegateCallee(st.slice(6).trim())
      if (name) calls.push({ name, mode: 'verdict' })
      continue
    }
    if (PURE_READ_DECL_RE.test(st)) { reads.push(st); continue }
    if (PLUMBING_DECL_RE.test(st) || LOG_STMT_RE.test(st)) continue
    checks.push(st)
    unknown = true // any other live statement (call, assignment, loop) may decide: never vacuous, never proven by itself
    const decl = BOUND_CALL_RE.exec(st)
    const name = delegateCallee(decl ? st.slice(decl[0].length) : st)
    if (name && decl) bound.push({ name, local: decl[1]! })
    else if (name) calls.push({ name, mode: 'throw' })
  }
  // A bound result decides only when the caller has a deny exit and some live condition reads the local back.
  const condIdents = new Set(conds.flatMap(c => [...stripStrings(c).matchAll(IDENT_TOKEN_RE)].map(t => t[0])))
  for (const b of bound) calls.push({ name: b.name, mode: deny && condIdents.has(b.local) ? 'verdict' : 'throw' })
  const ev: GuardBodyEvidence = deny && hasIdentitySignal(stripStrings(checks.join('\n')))
    ? { verdict: 'proven_enforced', ...checkSubjects(checks, reads) }
    : grant && !deny && !unknown ? { verdict: 'vacuous', admin: false, tenant: false } : UNKNOWN_EVIDENCE
  return { ev, checks, reads, calls }
}

/** Parameter-list opener after a definition name: `(`, `<T>(`, `= async (`, `= function <T>(`. */
const DEFINITION_HEAD_RE = /^\s*(?:<[^>()]*>\s*)?\(|^\s*=\s*(?:async\s+)?(?:function\s*)?(?:<[^>()]*>\s*)?\(/
/** Definition head of `name` at `at` (`name(`, `name<T>(`, `name = async (`, `function name(`); offset of its `(` or -1. */
function definitionParenAt(text: string, at: number, name: string): number {
  if (/[\w$.]/.test(text[at - 1] ?? '')) return -1 // a member call (`this.x(`, `svc.x(`) or a longer identifier
  const m = DEFINITION_HEAD_RE.exec(text.slice(at + name.length, at + name.length + 160))
  return m ? at + name.length + m[0].length - 1 : -1
}

/**
 * Bounded 1-hop callee bodies: every in-repo definition of each name in `names` (a method `name(..) {`, an arrow / function
 * `name = (..) => {`), classified like a guard body. Calls and declarations without a `{ .. }` body after the parameter list
 * (`: Ret` annotations allowed) are not definitions.
 */
function collectCalleeEvidence(
  files: readonly string[], names: ReadonlySet<string>,
): Map<string, CalleeEvidence[]> {
  const out = new Map<string, CalleeEvidence[]>()
  for (const text of files) {
    for (const name of names) {
      for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length)) {
        if (/[\w$]/.test(text[at + name.length] ?? '')) continue
        const open = definitionParenAt(text, at, name), close = open < 0 ? -1 : matchParen(text, open)
        if (close < 0) continue
        const head = /^\s*(?::\s*[^{;=()]+?)?\s*(?:=>\s*)?\{/.exec(text.slice(close + 1, close + 161))
        if (!head) continue
        const bodyOpen = close + head[0].length, bodyClose = matchBrace(text, bodyOpen)
        if (bodyClose < 0) continue
        const body = text.slice(bodyOpen + 1, bodyClose)
        const ev = body.length > MAX_GUARD_BODY_CHARS ? UNRESOLVED_CALLEE : { ev: classifyGuardBody(body), throws: deniesByThrowing(body) }
        out.set(name, [...(out.get(name) ?? []), ev])
      }
    }
  }
  return out
}

/**
 * A guard body that is `unknown` (pure delegation, no inline deny) or `proven_enforced` without a privilege subject, upgraded
 * by ONE hop into a delegate call (`await this.policies.assertX(..)`, `return helperX(..)`): only when every in-repo definition
 * of the callee is `proven_enforced` by its OWN structure (`classifyGuardBody`: a real deny exit over identity checks; its
 * privilege subject comes from structural role / permission comparisons in the callee body), and, for a discarded result, the
 * callee denies by throwing. Names never decide: missing, ambiguous, vacuous, unknown, or return-only callees of a discarded
 * call leave the caller as it was (C6-P1 fail closed).
 */
function withCalleeEvidence(d: DetailedEvidence, callees: ReadonlyMap<string, readonly CalleeEvidence[]>): GuardBodyEvidence {
  for (const call of d.calls) {
    const evs = callees.get(call.name) ?? []
    if (evs.length === 0 || !evs.every(e => e.ev.verdict === 'proven_enforced' && (call.mode === 'verdict' || e.throws))) continue
    return {
      verdict: 'proven_enforced',
      admin: d.ev.admin || evs.every(e => e.ev.admin),
      tenant: d.ev.tenant || evs.every(e => e.ev.tenant),
    }
  }
  return d.ev
}
const needsCallee = (d: DetailedEvidence): boolean =>
  d.calls.length > 0 && (d.ev.verdict === 'unknown' || (d.ev.verdict === 'proven_enforced' && !d.ev.admin))

/** `{ … }` body following the header match ending at `from` (first `{` before any `;`), or null. */
function bodyAfter(text: string, from: number): string | null {
  for (let k = from; k < text.length; k += 1) {
    const c = text[k]!
    if (c === ';') return null
    if (c === BLOCK_OPEN) { const close = matchBrace(text, k); return close < 0 ? null : text.slice(k + 1, close) }
  }
  return null
}

const GUARD_CLASS_RE = /\bclass\s+([A-Za-z_$][\w$]*)\b[^{]*\{/g
const CAN_ACTIVATE_DEF_RE = /(?:^|[\s;{}])(?:public\s+|async\s+|override\s+)*canActivate\s*\([^)]*\)\s*(?::\s*[^{;]+)?(?=\{)/g
/** Named middleware / guard functions: `function requireAdmin(req, res, next) {`, `const adminGuard = async (req, res, next) => {`. */
const MIDDLEWARE_FN_RE = /\b(?:function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\s*)?\(([^)]*)\)\s*(?:=>\s*)?\{)/g
/** Guard factories wrapping a `canActivate` class (`export const XGuard = (flag): Type<CanActivate> => { class M … return mixin(M) }`). */
const GUARD_FACTORY_RE = /\b(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\s*)?(?:<[^>()]*>\s*)?\([^)]*\)\s*(?::\s*[^={;]+)?(?:=>\s*)?\{|function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>\s*)?\([^)]*\)\s*(?::\s*[^{;]+)?\{)/g
const GUARD_NAME_RE = /(?:Guard|Middleware|Interceptor)$|^(?:require|ensure|check|authorize|verify|must|only)[A-Z_]|^(?:is|has)[A-Z]\w*(?:Admin|Owner|Role|Staff)/
const NEXT_PARAM_RE = /\bnext\b/
/** Bound on files/bodies inspected so a hostile tree cannot make the scan unbounded. */
export const MAX_VACUOUS_GUARD_FILES = 20_000
export const MAX_GUARD_BODY_CHARS = 8_000

/**
 * Vacuous guard names (a `ReadonlySet`, unchanged for name-filter callers) carrying the full body-verdict map of every
 * resolved guard class / factory / next-style middleware in `verdicts`. A name absent from `verdicts` is unresolved
 * (`unknown`): it never restricts and never suppresses a lead.
 */
export type GuardVerdictIndex = ReadonlySet<string> & { readonly verdicts?: ReadonlyMap<string, GuardBodyEvidence> }

/**
 * Body verdicts of guard classes (`canActivate`, incl. classes built inside a named guard factory, recorded under the
 * factory name too) and next-style middleware. A name defined more than once resolves to `proven_enforced` / `vacuous`
 * only when every definition agrees; otherwise it is `unknown` (ambiguous names never certify).
 */
export function collectGuardBodyVerdicts(
  files: Iterable<{ readonly content?: string; readonly text?: string }>,
  calleeFiles?: Iterable<{ readonly content?: string; readonly text?: string }>,
): Map<string, GuardBodyEvidence> {
  const defs = new Map<string, DetailedEvidence[]>()
  const unresolved: DetailedEvidence = { ev: UNKNOWN_EVIDENCE, checks: [], reads: [], calls: [] }
  let seen = 0
  const note = (name: string, body: string | null): void => {
    if (!name) return
    const d = body === null || body.length > MAX_GUARD_BODY_CHARS ? unresolved : classifyGuardBodyDetailed(body)
    defs.set(name, [...(defs.get(name) ?? []), d])
  }
  const texts: string[] = []
  for (const file of files) {
    if ((seen += 1) > MAX_VACUOUS_GUARD_FILES) break
    const text = file.content ?? file.text ?? ''
    texts.push(text)
    if (text.includes('canActivate')) {
      const factories = [...text.matchAll(GUARD_FACTORY_RE)].map(f => {
        const open = f.index + f[0].length - 1
        return { name: f[1] ?? f[2] ?? '', open, close: matchBrace(text, open) }
      }).filter(f => f.name && f.close > f.open)
      for (const cls of text.matchAll(GUARD_CLASS_RE)) {
        const open = cls.index + cls[0].length - 1, close = matchBrace(text, open)
        if (close < 0) continue
        const classBody = text.slice(open + 1, close), owners = factories.filter(f => f.open < cls.index && cls.index < f.close)
        for (const m of classBody.matchAll(CAN_ACTIVATE_DEF_RE)) {
          const body = bodyAfter(classBody, m.index + m[0].length)
          note(cls[1]!, body)
          for (const f of owners) note(f.name, body)
        }
      }
    }
    if (!text.includes('next')) continue
    for (const m of text.matchAll(MIDDLEWARE_FN_RE)) {
      const name = m[1] ?? m[3] ?? '', params = m[2] ?? m[4] ?? ''
      if (GUARD_NAME_RE.test(name) && NEXT_PARAM_RE.test(params)) note(name, bodyAfter(text, m.index + m[0].length - 1))
    }
  }
  // 1-hop delegate resolution, only for the callee names some unresolved / subject-less guard body actually discards.
  const calleeNames = new Set([...defs.values()].flat().filter(needsCallee).flatMap(d => d.calls.map(c => c.name)))
  const calleeTexts = (): string[] => {
    if (!calleeFiles) return texts
    const acc: string[] = []
    for (const f of calleeFiles) { if (acc.length >= MAX_VACUOUS_GUARD_FILES) break; acc.push(f.content ?? f.text ?? '') }
    return acc
  }
  const callees = calleeNames.size ? collectCalleeEvidence(calleeTexts(), calleeNames) : new Map<string, CalleeEvidence[]>()
  const out = new Map<string, GuardBodyEvidence>()
  for (const [name, ds] of defs) {
    const evs = ds.map(d => (needsCallee(d) ? withCalleeEvidence(d, callees) : d.ev))
    const v = evs[0]!.verdict
    out.set(name, evs.every(e => e.verdict === v)
      ? { verdict: v, admin: evs.every(e => e.admin), tenant: evs.every(e => e.tenant) } : UNKNOWN_EVIDENCE)
  }
  return out
}

/**
 * Names of guard classes and next-style middleware whose live body is vacuous, carrying every resolved body verdict in
 * `.verdicts` (`GuardVerdictIndex`). Ambiguous names (differing verdicts) are never vacuous.
 */
export function collectVacuousGuardNames(files: Iterable<{ readonly content?: string; readonly text?: string }>): Set<string> & { readonly verdicts: ReadonlyMap<string, GuardBodyEvidence> } {
  const verdicts = collectGuardBodyVerdicts(files)
  return Object.assign(new Set([...verdicts].filter(([, e]) => e.verdict === 'vacuous').map(([n]) => n)), { verdicts })
}

/** True when every guard-like identifier in a guard label (`UseGuards(AdminGuard)`, `requireAdmin`) is a known vacuous guard. */
export function isVacuousGuardLabel(label: string, vacuous: ReadonlySet<string> | undefined): boolean {
  if (!vacuous || vacuous.size === 0) return false
  const ids = [...label.matchAll(/[A-Za-z_$][\w$]*/g)].map(m => m[0])
  const hits = ids.filter(id => vacuous.has(id))
  return hits.length > 0 && ids.every(id => vacuous.has(id) || !GUARD_NAME_RE.test(id))
}

/**
 * True when some identifier in a guard label resolves (via `index.verdicts`) to a `proven_enforced` body whose deny is about
 * `kind` (`admin`: role / privilege; `tenant`: tenant / ownership). Name matches never count: an unresolved, ambiguous, or
 * vacuous guard — or no index at all — is `unknown` and returns false (it must never suppress a lead).
 */
export function guardLabelEnforces(label: string, index: GuardVerdictIndex | undefined, kind: 'admin' | 'tenant'): boolean {
  const verdicts = index?.verdicts
  if (!verdicts || verdicts.size === 0) return false
  for (const m of label.matchAll(/[A-Za-z_$][\w$]*/g)) {
    const ev = verdicts.get(m[0])
    if (ev?.verdict === 'proven_enforced' && ev[kind]) return true
  }
  return false
}
