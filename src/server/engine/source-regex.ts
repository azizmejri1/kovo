/**
 * Linear-time regex for `grep_source({ regex: true })`: a parsed pattern compiles to a Pike VM (Thompson NFA) program and
 * every line is simulated with a de-duplicated thread list, so cost is O(line length x program size) — immune to ReDoS
 * by construction. Case-insensitive (Unicode); supports literals, `.`, `[...]` classes with ranges / negation, `\d\w\s`
 * (and negations), `^ $ \b \B`, groups `(...)` / `(?:...)`, `|`, and `* + ? {m} {m,} {m,n}` (lazy `?` accepted).
 * Backreferences, lookaround, unknown letter escapes, and quantified empty groups are rejected (fail closed).
 * ZERO regex literals and ZERO dynamic `RegExp`: the backtracking engine never sees a model-supplied pattern.
 */
type CharPred = (c: number) => boolean
type RxNode =
  | { readonly k: 'char'; readonly p: CharPred }
  | { readonly k: 'bol' | 'eol' | 'wb' | 'nwb' }
  | { readonly k: 'cat'; readonly xs: readonly RxNode[] }
  | { readonly k: 'alt'; readonly xs: readonly RxNode[] }
  | { readonly k: 'rep'; readonly x: RxNode; readonly min: number; readonly max: number }
type RxInst =
  | { op: 'char'; p: CharPred }
  | { op: 'split'; x: number; y: number }
  | { op: 'jmp'; x: number }
  | { op: 'bol' | 'eol' | 'wb' | 'nwb' | 'match' }
// kovo-cap: physical:REGEX_VM_PROGRAM_GUARD — compiled instructions after `{m,n}` expansion (per-character work bound)
const MAX_REGEX_PROGRAM_INSTRUCTIONS = 2048
// kovo-cap: physical:REGEX_VM_STEP_GUARD — VM thread steps per grep_source call (CPU bound; reported as regexBudgetExhausted)
export const MAX_REGEX_VM_STEPS = 50_000_000

const upper = (c: number): number =>
  c < 128 ? (c >= 97 && c <= 122 ? c - 32 : c) : String.fromCharCode(c).toUpperCase().charCodeAt(0)
const lower = (ch: string): number => ch.toLowerCase().charCodeAt(0) // lines are lowercased before matching
const isDigit: CharPred = c => c >= 48 && c <= 57
const isWord: CharPred = c =>
  isDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
const isSpace: CharPred = c => c === 32 || (c >= 9 && c <= 13)
const ci =
  (p: CharPred): CharPred =>
  c =>
    p(c) || p(upper(c))

class RxParser {
  i = 0
  readonly src: string
  constructor(src: string) {
    this.src = src
  }
  fail(msg: string): never {
    throw new Error(`${msg} at offset ${this.i}`)
  }
  peek(): string {
    return this.src[this.i] ?? ''
  }
  alt(): RxNode {
    const xs = [this.cat()]
    while (this.peek() === '|') {
      this.i += 1
      xs.push(this.cat())
    }
    return xs.length === 1 ? xs[0]! : { k: 'alt', xs }
  }
  cat(): RxNode {
    const xs: RxNode[] = []
    while (this.i < this.src.length && this.peek() !== '|' && this.peek() !== ')')
      xs.push(this.repeat(this.atom()))
    return { k: 'cat', xs }
  }
  repeat(x: RxNode): RxNode {
    for (;;) {
      const ch = this.peek()
      let min: number, max: number
      if (ch === '*') [min, max] = [0, Infinity]
      else if (ch === '+') [min, max] = [1, Infinity]
      else if (ch === '?') [min, max] = [0, 1]
      else if (ch === '{' && isDigit(this.src.charCodeAt(this.i + 1))) [min, max] = this.braces()
      else return x
      if (ch !== '{') this.i += 1
      if (this.peek() === '?') this.i += 1 // lazy: same boolean match result
      if (max < min) this.fail('invalid repetition range')
      x = { k: 'rep', x, min, max }
    }
  }
  braces(): [number, number] {
    const close = this.src.indexOf('}', this.i)
    if (close < 0) this.fail('unterminated {m,n}')
    const [a = '', b] = this.src.slice(this.i + 1, close).split(',')
    this.i = close + 1
    const min = Number(a),
      max = b === undefined ? min : b === '' ? Infinity : Number(b)
    if (!Number.isInteger(min) || !(Number.isInteger(max) || max === Infinity))
      this.fail('invalid {m,n}')
    // A zero-width group repeated {m} emits nothing, so the instruction cap alone cannot bound the compile-time loop.
    const bound = Math.max(min, max === Infinity ? 0 : max)
    if (bound > MAX_REGEX_PROGRAM_INSTRUCTIONS)
      this.fail(`{m,n} bound above ${MAX_REGEX_PROGRAM_INSTRUCTIONS}`)
    return [min, max]
  }
  atom(): RxNode {
    const ch = this.src[this.i++] ?? ''
    if (ch === '(') {
      if (this.peek() === '?') {
        if (this.src[this.i + 1] !== ':') this.fail('lookaround / named groups are not supported')
        this.i += 2
      }
      const inner = this.alt()
      if (this.src[this.i++] !== ')') this.fail('unbalanced (')
      return inner
    }
    if (ch === '^' || ch === '$') return { k: ch === '^' ? 'bol' : 'eol' }
    if (ch === '.') return { k: 'char', p: () => true }
    if (ch === '[') return { k: 'char', p: this.charClass() }
    if (ch === '\\' && (this.peek() === 'b' || this.peek() === 'B'))
      return { k: this.src[this.i++] === 'b' ? 'wb' : 'nwb' }
    if (ch === '\\') return { k: 'char', p: this.escape() }
    if (ch === '*' || ch === '+' || ch === '?' || ch === ')') this.fail(`unexpected '${ch}'`)
    const code = lower(ch)
    return { k: 'char', p: ci(c => c === code) }
  }
  escape(): CharPred {
    const ch = this.src[this.i++] ?? ''
    if (!ch) this.fail('trailing backslash')
    if (isDigit(ch.charCodeAt(0))) this.fail('backreferences are not supported')
    const classes: Record<string, CharPred> = {
      d: isDigit,
      w: isWord,
      s: isSpace,
      D: c => !isDigit(c),
      W: c => !isWord(c),
      S: c => !isSpace(c),
    }
    const named: Record<string, number> = { n: 10, r: 13, t: 9 }
    if (classes[ch]) return classes[ch]!
    if (named[ch] === undefined && upper(ch.charCodeAt(0)) >= 65 && upper(ch.charCodeAt(0)) <= 90)
      this.fail(`unsupported escape \\${ch}`)
    const code = named[ch] ?? lower(ch)
    return ci(c => c === code)
  }
  charClass(): CharPred {
    const negate = this.peek() === '^' && ++this.i > 0
    const parts: CharPred[] = []
    let first = true
    while (this.i < this.src.length && (this.peek() !== ']' || first)) {
      first = false
      const ch = this.src[this.i++] ?? ''
      if (ch === '\\') {
        parts.push(this.escape())
        continue
      }
      const lo = ch.charCodeAt(0)
      if (
        this.peek() === '-' &&
        this.src[this.i + 1] !== undefined &&
        this.src[this.i + 1] !== ']'
      ) {
        const hi = this.src.charCodeAt(this.i + 1)
        this.i += 2
        if (hi < lo) this.fail('invalid class range')
        parts.push(c => c >= lo && c <= hi)
      } else {
        const one = lower(ch)
        parts.push(c => c === one)
      }
    }
    if (this.peek() !== ']') this.fail('unterminated [')
    this.i += 1
    const any = ci(c => parts.some(p => p(c)))
    return negate ? c => !any(c) : any
  }
}

/**
 * Emits Pike VM instructions. `budget.visits` bounds the compile-time recursion itself (structural cat/alt/rep visits emit
 * nothing, so the instruction cap alone cannot stop nested `{m}` repeats of zero-width groups — BH6-03); a quantified
 * group that emits zero instructions fails closed immediately.
 */
function emitRx(n: RxNode, prog: RxInst[], budget: { visits: number }): void {
  if (prog.length > MAX_REGEX_PROGRAM_INSTRUCTIONS)
    throw new Error(`pattern expands past ${MAX_REGEX_PROGRAM_INSTRUCTIONS} instructions`)
  budget.visits += 1 // 4x headroom: structural visits per emitted instruction (e.g. `(ab){1000}` = 3001 visits / 2000 insts)
  if (budget.visits > 4 * MAX_REGEX_PROGRAM_INSTRUCTIONS)
    throw new Error(`pattern compile exceeds ${4 * MAX_REGEX_PROGRAM_INSTRUCTIONS} steps`)
  if (n.k === 'char') {
    prog.push({ op: 'char', p: n.p })
    return
  }
  if (n.k === 'cat') {
    for (const x of n.xs) emitRx(x, prog, budget)
    return
  }
  if (n.k === 'alt') {
    const jumps: Array<{ op: 'jmp'; x: number }> = []
    n.xs.forEach((x, i) => {
      const split = i < n.xs.length - 1 ? { op: 'split' as const, x: prog.length + 1, y: 0 } : null
      if (split) prog.push(split)
      emitRx(x, prog, budget)
      if (split) {
        const j = { op: 'jmp' as const, x: 0 }
        prog.push(j)
        jumps.push(j)
        split.y = prog.length
      }
    })
    for (const j of jumps) j.x = prog.length
    return
  }
  if (n.k !== 'rep') {
    prog.push({ op: n.k })
    return
  }
  const body = (): void => {
    // first copy short-circuits: a zero-instruction group never reaches the next repeat
    const from = prog.length
    emitRx(n.x, prog, budget)
    if (prog.length === from) throw new Error('quantified empty group is not supported')
  }
  for (let r = 0; r < n.min; r += 1) body()
  if (n.max === Infinity) {
    const at = prog.length,
      split = { op: 'split' as const, x: at + 1, y: 0 }
    prog.push(split)
    body()
    prog.push({ op: 'jmp', x: at })
    split.y = prog.length
    return
  }
  const splits: Array<{ op: 'split'; x: number; y: number }> = []
  for (let r = n.min; r < n.max; r += 1) {
    const split = { op: 'split' as const, x: prog.length + 1, y: 0 }
    prog.push(split)
    splits.push(split)
    body()
  }
  for (const s of splits) s.y = prog.length
}

/** Compile a pattern into a case-insensitive line matcher sharing one step budget; throws on unsupported syntax. */
export function compileLinearRegex(
  pattern: string,
  budget: { steps: number },
): (line: string) => boolean {
  const parser = new RxParser(pattern),
    ast = parser.alt()
  if (parser.i < pattern.length) parser.fail('unbalanced )')
  const prog: RxInst[] = []
  emitRx(ast, prog, { visits: 0 })
  prog.push({ op: 'match' })
  let gen = 0,
    mark = new Int32Array(prog.length).fill(-1)
  return (raw: string): boolean => {
    const line = raw.toLowerCase()
    let clist: number[] = [],
      nlist: number[] = []
    const add = (list: number[], pc0: number, pos: number): boolean => {
      const stack = [pc0]
      while (stack.length > 0) {
        const pc = stack.pop()!
        if (mark[pc] === gen) continue
        mark[pc] = gen
        budget.steps += 1
        const inst = prog[pc]!
        if (inst.op === 'match') return true
        if (inst.op === 'jmp') stack.push(inst.x)
        else if (inst.op === 'split') stack.push(inst.y, inst.x)
        else if (inst.op === 'bol') {
          if (pos === 0) stack.push(pc + 1)
        } else if (inst.op === 'eol') {
          if (pos === line.length) stack.push(pc + 1)
        } else if (inst.op === 'wb' || inst.op === 'nwb') {
          if (
            (isWord(line.charCodeAt(pos - 1)) !== isWord(line.charCodeAt(pos))) ===
            (inst.op === 'wb')
          )
            stack.push(pc + 1)
        } else list.push(pc)
      }
      return false
    }
    gen += 1
    if (add(clist, 0, 0)) return true
    for (let pos = 0; pos < line.length; pos += 1) {
      if (budget.steps > MAX_REGEX_VM_STEPS) return false
      gen += 1
      const c = line.charCodeAt(pos)
      for (const pc of clist)
        if ((prog[pc] as { op: 'char'; p: CharPred }).p(c) && add(nlist, pc + 1, pos + 1))
          return true
      if (add(nlist, 0, pos + 1)) return true // unanchored: a fresh thread starts at every position
      ;[clist, nlist] = [nlist, []]
    }
    return false
  }
}
