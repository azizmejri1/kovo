/**
 * C13-S1 `compute-expr` oracle (pure, sync, fail-closed) for `ssti` / `cmdi` / `code_eval`: two independent
 * host-minted products (>= 6 digits) answered in their own 2xx responses after a clean prior benign control.
 * C27-W1-K1 `mode: 'stored'`: each challenge is persisted by a store exchange and evaluated on a later render.
 */
import { foldOutcome, outcomeIsOk, type OutcomeExchange } from '../support/typed-outcome.ts'

export type ComputeExprVulnClass = 'ssti' | 'cmdi' | 'code_eval'

/** One brokered exchange (raw wire fields; the outcome is always re-folded). */
export interface ComputeExprExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
}

/** Host-minted challenge: `expr` embeds both decimal `factors`; `expected` is their product. */
export interface ComputeExprChallenge {
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  readonly exchange: ComputeExprExchange
}

/** Benign literal carried in the same slot BEFORE the challenges (no expression syntax). */
export interface ComputeExprControl {
  readonly literal: string
  readonly exchange: ComputeExprExchange
}

export interface ComputeExprInput {
  readonly mode?: 'same_exchange'
  readonly vulnClass: ComputeExprVulnClass
  readonly challengeA: ComputeExprChallenge
  readonly challengeB: ComputeExprChallenge
  readonly benignControl: ComputeExprControl
}

/** Stored/workflow challenge: `storeExchange` persists `expr`; a later same-origin `evalExchange` renders it. */
export interface ComputeExprStoredChallenge {
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
}

/** Inert literal stored then rendered on the same workflow BEFORE any challenge store (round-trips verbatim). */
export interface ComputeExprStoredControl {
  readonly literal: string
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
}

export interface ComputeExprStoredInput {
  readonly mode: 'stored'
  readonly vulnClass: ComputeExprVulnClass
  readonly challengeA: ComputeExprStoredChallenge
  readonly challengeB?: ComputeExprStoredChallenge
  readonly inertControl?: ComputeExprStoredControl
  /** Eval-route render captured before any challenge store (must carry neither answer). */
  readonly baselineRender: ComputeExprExchange
}

/** Reason code (machine contract) -> fixed human-facing reason. */
const REASONS = {
  confirmed: 'both independent challenges evaluated server-side; benign control clean',
  malformed_input: 'vulnClass, both challenges, the benign control and exchange ids are required',
  input_over_cap: 'challenge or exchange exceeds the size cap',
  duplicate_exchange: 'control and challenges must be distinct exchanges',
  challenge_trivial:
    'challenge factors/product are trivial (< 6 digits, leading zero, factor inside product)',
  challenge_product_mismatch: 'expected is not the product of the factors embedded in expr',
  challenge_not_distinct: 'challenges must be independent (distinct expr, factors, answers)',
  route_mismatch: 'control and challenges must share method and path',
  control_not_prior: 'benign control must precede both challenges',
  answer_in_request: 'request bytes carry a challenge answer',
  challenge_not_sent: 'challenge request does not carry its expression',
  control_lacks_literal: 'control must carry its benign literal (and no answer)',
  control_not_ok: 'benign control outcome is not ok',
  probe_not_ok: 'challenge outcome is error / non-2xx / error envelope',
  answer_in_benign_control: 'answer already present before any challenge (static/coincidental)',
  raw_expression_echoed: 'response echoes the raw expression (reflection, not evaluation)',
  stale_answer_cross_talk: 'earlier response already carries the later answer',
  challenge_unsolved: 'no challenge answer evaluated',
  single_challenge_only: 'only one independent challenge evaluated',
  origin_mismatch: 'stored mode: every exchange needs one shared http(s) origin',
  order_violation:
    'stored mode: baseline + inert control precede challenge stores; store precedes eval',
  inert_control_missing:
    'stored mode: inert literal must be stored and rendered verbatim (not reflected)',
  inert_control_evaluated: 'stored mode: inert control render already carries a challenge answer',
  answer_in_baseline: 'stored mode: baseline render already carries a challenge answer',
  eval_request_carries_expr:
    'stored mode: eval request carries the expression (reflection, not stored)',
  operand_outside_expr:
    'stored mode: a request carries a challenge operand outside its expression (app arithmetic)',
} as const

export type ComputeExprReasonCode = keyof typeof REASONS

export interface ComputeExprVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'compute_expr'
  readonly vulnClass: ComputeExprVulnClass | null
  readonly reasonCode: ComputeExprReasonCode
  readonly rejectedBy: ComputeExprReasonCode | null
  readonly reason: string
  /** Offending exchange on reject; challenge B exchange on confirm. */
  readonly witnessExchangeId: string | null
}

const VULN_CLASSES: ReadonlySet<string> = new Set(['ssti', 'cmdi', 'code_eval'])
const MIN_FACTOR_DIGITS = 3
const MAX_FACTOR_DIGITS = 9
const MIN_PRODUCT = 100_000n
const MAX_EXPR_CHARS = 256
const MAX_BODY_CHARS = 4 * 1024 * 1024
const ZERO = 48
const NINE = 57

const isDigitCode = (c: number): boolean => c >= ZERO && c <= NINE
const isDigits = (s: string): boolean =>
  s.length > 0 && [...s].every(ch => isDigitCode(ch.charCodeAt(0)))
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

function verdict(
  reasonCode: ComputeExprReasonCode,
  witnessExchangeId: string | null,
  vulnClass: ComputeExprVulnClass | null = null,
): ComputeExprVerdict {
  const confirmed = reasonCode === 'confirmed'
  const rejectedBy = confirmed ? null : reasonCode
  const reason: string = REASONS[reasonCode]
  const oracleId = 'compute_expr' as const
  return Object.freeze({
    confirmed,
    oracleId,
    vulnClass,
    reasonCode,
    rejectedBy,
    reason,
    witnessExchangeId,
  })
}

function safeJson(v: unknown): string {
  try {
    return JSON.stringify(v) ?? ''
  } catch {
    return ''
  }
}

/** Raw response text: body bytes plus the serialized JSON view (when distinct). */
function responseText(ex: ComputeExprExchange): string {
  const body = typeof ex.responseBody === 'string' ? ex.responseBody : ''
  const json = ex.responseJson !== undefined ? safeJson(ex.responseJson) : ''
  return json && json !== body ? `${body}\n${json}` : body
}

/** Request plane: target, body, JSON body AND headers (a reflected header answer is not evaluation). */
function requestText(ex: ComputeExprExchange): string {
  const body = typeof ex.requestBody === 'string' ? ex.requestBody : ''
  const json = ex.requestJson !== undefined ? safeJson(ex.requestJson) : ''
  return `${ex.pathAndQuery}\n${body}\n${json}\n${safeJson(ex.requestHeaders ?? '')}`
}

const HEX_DIGITS = '0123456789abcdefABCDEF'
const NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
  lcub: '{',
  rcub: '}',
  dollar: '$',
  ast: '*',
})

/** Single-pass form `+` / percent / HTML-entity / `\\` / `\uXXXX` decode (char scanner, no regex). */
function decodeOnce(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!
    if (ch === '+') out += ' '
    else if (ch === '\\' && s[i + 1] === '\\') out += s[i++] // JSON-escaped `\\uXXXX` (serialized planes)
    else if (
      ch === '%' &&
      i + 2 < s.length &&
      HEX_DIGITS.includes(s[i + 1] ?? 'x') &&
      HEX_DIGITS.includes(s[i + 2] ?? 'x')
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 1, i + 3), 16))
      i += 2
    } else if (
      ch === '\\' &&
      s[i + 1] === 'u' &&
      [...s.slice(i + 2, i + 6)].filter(c => HEX_DIGITS.includes(c)).length === 4
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16))
      i += 5
    } else if (ch === '&') {
      const end = s.indexOf(';', i + 1)
      const name = end > i && end - i <= 10 ? s.slice(i + 1, end) : ''
      const hex = name.startsWith('#x') || name.startsWith('#X')
      const code = hex
        ? parseInt(name.slice(2), 16)
        : name.startsWith('#')
          ? parseInt(name.slice(1), 10)
          : NaN
      const named = Object.hasOwn(NAMED_ENTITIES, name.toLowerCase())
        ? NAMED_ENTITIES[name.toLowerCase()]
        : undefined
      if (Number.isInteger(code) && code >= 0 && code <= 0x10ffff) out += String.fromCodePoint(code)
      else if (named !== undefined) out += named
      else out += ch
      if (Number.isInteger(code) || named !== undefined) i = end
    } else out += ch
  }
  return out
}

/** Raw plus up to 3 decode rounds (encoded echo). */
function echoViews(s: string): string[] {
  const views = [s]
  for (let i = 0; i < 3; i++) {
    const next = decodeOnce(views[views.length - 1]!)
    if (next === views[views.length - 1]) break
    views.push(next)
  }
  return views
}

/** Digit-bounded `needle` inside `hay`. */
function containsBoundedNumber(hay: string, needle: string): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const before = i > 0 ? hay.charCodeAt(i - 1) : -1
    const after = i + needle.length < hay.length ? hay.charCodeAt(i + needle.length) : -1
    if (!isDigitCode(before) && !isDigitCode(after)) return true
  }
  return false
}

const ECHO_GAP_RE = /[<>\n\r"{}[\]]/

function echoExplainsOutputIn(v: string, expr: string, out: string): boolean {
  const ech: number[] = []
  for (let i = v.indexOf(expr); i >= 0; i = v.indexOf(expr, i + 1))
    if (ech.push(i) > 4096) return true
  const far = (lo: number, hi: number): boolean => hi - lo > 64 && ECHO_GAP_RE.test(v.slice(lo, hi))
  for (
    let o = v.indexOf(out), k = 0, n = 0;
    ech.length && o >= 0 && n < 32;
    o = v.indexOf(out, o + 1)
  ) {
    const end = o + out.length
    if (isDigitCode(v.charCodeAt(o - 1)) || isDigitCode(v.charCodeAt(end))) continue
    n += 1
    while (k < ech.length && ech[k]! < end) k += 1
    if ((!k || far(ech[k - 1]! + expr.length, o)) && (k === ech.length || far(end, ech[k]!)))
      return false
  }
  return ech.length > 0
}

/** Shared echo veto (compute_expr, R4-C-2): true if a raw/decoded `body` view echoes `expr` and no digit-bounded
 * `out` is > 64 chars and a markup/JSON boundary away from every echo. Echo-free => false. */
export function rawExpressionEchoExplainsOutput(body: string, expr: string, out: string): boolean {
  return !expr || !out || echoViews(body).some(v => echoExplainsOutputIn(v, expr, out))
}

const routeKey = (ex: ComputeExprExchange): string => {
  const q = ex.pathAndQuery.indexOf('?')
  return `${ex.method.trim().toUpperCase()} ${q >= 0 ? ex.pathAndQuery.slice(0, q) : ex.pathAndQuery}`
}

function wellFormedExchange(ex: unknown): ex is ComputeExprExchange {
  if (!ex || typeof ex !== 'object') return false
  const e = ex as ComputeExprExchange
  return (
    nonEmpty(e.exchangeId) &&
    Number.isSafeInteger(e.seq) &&
    nonEmpty(e.method) &&
    nonEmpty(e.pathAndQuery)
  )
}

/** Structural challenge check; returns a reject code or `null`. */
function challengeDefect(
  c: Pick<ComputeExprChallenge, 'expr' | 'factors' | 'expected'>,
): ComputeExprReasonCode | null {
  const [a, b] = Array.isArray(c.factors) ? c.factors : []
  if (!nonEmpty(c.expr) || !isDigits(c.expected) || typeof a !== 'string' || typeof b !== 'string')
    return 'malformed_input'
  if (c.expr.length > MAX_EXPR_CHARS || c.expected.length > MAX_FACTOR_DIGITS * 2)
    return 'input_over_cap'
  for (const f of [a, b]) {
    if (
      !isDigits(f) ||
      f.length < MIN_FACTOR_DIGITS ||
      f.length > MAX_FACTOR_DIGITS ||
      f[0] === '0'
    )
      return 'challenge_trivial'
  }
  if (c.expected[0] === '0' || BigInt(c.expected) < MIN_PRODUCT) return 'challenge_trivial'
  if (BigInt(a) * BigInt(b) !== BigInt(c.expected)) return 'challenge_product_mismatch'
  // Factor in product / product in expr: plain reflection could fake a solve.
  if (c.expected.includes(a) || c.expected.includes(b) || c.expr.includes(c.expected))
    return 'challenge_trivial'
  if (!c.expr.includes(a) || !c.expr.includes(b)) return 'challenge_product_mismatch'
  return null
}

/** Evaluate the `compute_expr` custody differential (first defect wins). */
export function evaluateComputeExprOracle(
  input: ComputeExprInput | ComputeExprStoredInput,
): ComputeExprVerdict {
  if (!input || typeof input !== 'object') return verdict('malformed_input', null)
  if (input.mode === 'stored') return evaluateStoredComputeExpr(input)
  if (input.mode !== undefined && input.mode !== 'same_exchange')
    return verdict('malformed_input', null)
  const { challengeA: A, challengeB: B, benignControl: C } = input
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const no = (code: ComputeExprReasonCode, ex: ComputeExprExchange): ComputeExprVerdict =>
    verdict(code, ex.exchangeId, vc)
  if (!vc || !A || !B || !C || !nonEmpty(C.literal)) return verdict('malformed_input', null)
  const exs = [C.exchange, A.exchange, B.exchange]
  if (!exs.every(wellFormedExchange)) return verdict('malformed_input', null, vc)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.exchange)
  const oversize = exs.find(
    e => Math.max(responseText(e).length, requestText(e).length) > MAX_BODY_CHARS,
  )
  if (oversize) return no('input_over_cap', oversize)
  for (const c of [A, B]) {
    const d = challengeDefect(c)
    if (d) return no(d, c.exchange)
  }
  const factorKey = (c: ComputeExprChallenge): string => [...c.factors].sort().join('*')
  const [eA, eB] = [A.expected, B.expected]
  if (A.expr === B.expr || factorKey(A) === factorKey(B) || eA.includes(eB) || eB.includes(eA))
    return no('challenge_not_distinct', B.exchange)
  const offRoute = exs.find(e => routeKey(e) !== routeKey(C.exchange))
  if (offRoute) return no('route_mismatch', offRoute)
  if (!(C.exchange.seq < A.exchange.seq && C.exchange.seq < B.exchange.seq))
    return no('control_not_prior', C.exchange)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  // Decoded views too: an encoded answer smuggled into the request is reflection.
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.exchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.exchange)
  if (answers.some(n => C.literal.includes(n)) || !carries(C.exchange, C.literal))
    return no('control_lacks_literal', C.exchange)
  if (!outcomeIsOk(foldOutcome(C.exchange))) return no('control_not_ok', C.exchange)
  if (answers.some(n => responseText(C.exchange).includes(n)))
    return no('answer_in_benign_control', C.exchange)
  const failed = [A, B].find(c => !outcomeIsOk(foldOutcome(c.exchange)))
  if (failed) return no('probe_not_ok', failed.exchange)
  const echoed = [A, B].find(c =>
    rawExpressionEchoExplainsOutput(responseText(c.exchange), c.expr, c.expected),
  )
  if (echoed) return no('raw_expression_echoed', echoed.exchange)
  const [first, later] = A.exchange.seq < B.exchange.seq ? [A, B] : [B, A]
  if (responseText(first.exchange).includes(later.expected))
    return no('stale_answer_cross_talk', first.exchange)
  const solved = [A, B].filter(c => containsBoundedNumber(responseText(c.exchange), c.expected))
  if (solved.length === 0) return no('challenge_unsolved', A.exchange)
  if (solved.length === 1) return no('single_challenge_only', (solved[0] === A ? B : A).exchange)
  return verdict('confirmed', B.exchange.exchangeId, vc)
}

const ORIGIN_RE = /^https?:\/\/[^/?#\s@]+$/

/** Lowercased `scheme://host[:port]` or `null` (missing / not a bare http(s) origin). */
function normOrigin(ex: ComputeExprExchange): string | null {
  const o = typeof ex.origin === 'string' ? ex.origin.trim().toLowerCase() : ''
  return ORIGIN_RE.test(o) ? o : null
}

/** Route shape: method + path segments, digit-bearing (id) segments collapsed so per-object renders match. */
const routeShape = (ex: ComputeExprExchange): string =>
  routeKey(ex)
    .split('/')
    .map(seg => ([...seg].some(ch => isDigitCode(ch.charCodeAt(0))) ? ':id' : seg))
    .join('/')

/** Two-step stored/workflow custody differential (first defect wins); witness on confirm is B's eval. */
function evaluateStoredComputeExpr(input: ComputeExprStoredInput): ComputeExprVerdict {
  const { challengeA: A, challengeB: B, inertControl: C, baselineRender: base } = input
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const no = (code: ComputeExprReasonCode, ex: ComputeExprExchange | null): ComputeExprVerdict =>
    verdict(code, ex?.exchangeId ?? null, vc)
  if (!vc || !A || !wellFormedExchange(A.storeExchange) || !wellFormedExchange(A.evalExchange))
    return no('malformed_input', null)
  if (!wellFormedExchange(base)) return no('malformed_input', null)
  if (!B) return no('single_challenge_only', A.evalExchange)
  if (!C || !nonEmpty(C.literal)) return no('inert_control_missing', null)
  const steps = [C, A, B]
  const exs = [base, ...steps.flatMap(s => [s.storeExchange, s.evalExchange])]
  if (!exs.every(wellFormedExchange)) return no('malformed_input', null)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.evalExchange)
  const oversize = exs.find(
    e => Math.max(responseText(e).length, requestText(e).length) > MAX_BODY_CHARS,
  )
  if (oversize) return no('input_over_cap', oversize)
  for (const c of [A, B]) {
    const d = challengeDefect(c)
    if (d) return no(d, c.evalExchange)
  }
  const [eA, eB] = [A.expected, B.expected]
  const operands = new Set([...A.factors, ...B.factors])
  if (A.expr === B.expr || operands.size !== 4 || eA.includes(eB) || eB.includes(eA))
    return no('challenge_not_distinct', B.evalExchange)
  const origin = normOrigin(base)
  const offOrigin = exs.find(e => origin === null || normOrigin(e) !== origin)
  if (offOrigin) return no('origin_mismatch', offOrigin)
  const offRoute =
    steps.find(s => routeShape(s.storeExchange) !== routeShape(C.storeExchange))?.storeExchange ??
    exs.find(e => !steps.some(s => s.storeExchange === e) && routeShape(e) !== routeShape(base))
  if (offRoute) return no('route_mismatch', offRoute)
  const firstStore = Math.min(A.storeExchange.seq, B.storeExchange.seq)
  const misordered =
    steps.find(s => !(s.storeExchange.seq < s.evalExchange.seq))?.evalExchange ??
    (base.seq < firstStore ? null : base) ??
    (C.evalExchange.seq < firstStore ? null : C.evalExchange)
  if (misordered) return no('order_violation', misordered)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.storeExchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.storeExchange)
  const replayed = [A, B].find(c => carries(c.evalExchange, c.expr))
  if (replayed) return no('eval_request_carries_expr', replayed.evalExchange)
  // Operands may reach the server only inside a stored expression: bare operands (eval query/headers or a field
  // beside the expression) let a clean app compute the product without evaluating anything (R3-05 C27-W1-K1).
  const exprViews = [A, B].flatMap(c => echoViews(c.expr))
  const bare = exs.find(e => {
    const v = exprViews.reduce((t, x) => t.split(x).join(' '), echoViews(requestText(e)).at(-1)!)
    return [...A.factors, ...B.factors].some(f => containsBoundedNumber(v, f))
  })
  if (bare) return no('operand_outside_expr', bare)
  if (
    answers.some(n => C.literal.includes(n)) ||
    !carries(C.storeExchange, C.literal) ||
    carries(C.evalExchange, C.literal) ||
    !responseText(C.evalExchange).includes(C.literal)
  )
    return no('inert_control_missing', C.evalExchange)
  const notOk = (ex: ComputeExprExchange): boolean => !outcomeIsOk(foldOutcome(ex))
  const badCtl = [base, C.storeExchange, C.evalExchange].find(notOk)
  if (badCtl) return no('control_not_ok', badCtl)
  if (answers.some(n => responseText(base).includes(n))) return no('answer_in_baseline', base)
  const ctlHit = [C.storeExchange, C.evalExchange].find(e =>
    answers.some(n => responseText(e).includes(n)),
  )
  if (ctlHit) return no('inert_control_evaluated', ctlHit)
  const failed = [A, B].flatMap(c => [c.storeExchange, c.evalExchange]).find(notOk)
  if (failed) return no('probe_not_ok', failed)
  const echoed = [A, B].find(c =>
    rawExpressionEchoExplainsOutput(responseText(c.evalExchange), c.expr, c.expected),
  )
  if (echoed) return no('raw_expression_echoed', echoed.evalExchange)
  // An answer visible before its own challenge was stored is static/coincidental, not evaluation.
  const stale = exs.find(e =>
    [A, B].some(c => e.seq < c.storeExchange.seq && responseText(e).includes(c.expected)),
  )
  if (stale) return no('stale_answer_cross_talk', stale)
  const solved = [A, B].filter(c => containsBoundedNumber(responseText(c.evalExchange), c.expected))
  if (solved.length === 0) return no('challenge_unsolved', A.evalExchange)
  if (solved.length === 1)
    return no('single_challenge_only', (solved[0] === A ? B : A).evalExchange)
  return verdict('confirmed', B.evalExchange.exchangeId, vc)
}
