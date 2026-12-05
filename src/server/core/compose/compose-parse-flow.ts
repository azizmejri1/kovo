/** Flow-collection (`[a, b]` / `{a: b}`) parser for the Compose YAML subset parser. */
import { MAX_ANCHORS, MAX_FLOW_ITEMS } from './compose-parse-limits.ts'
import {
  ExpansionBudget,
  cloneValueBounded,
  coercePlainScalar,
  readQuotedScalar,
} from './compose-parse-lines.ts'
import { ComposeParseError } from './compose-parse-types.ts'

export class FlowParser {
  private i = 0
  private readonly text: string
  private readonly lineNumber: number
  private readonly anchors: Map<string, unknown>
  private readonly budget: ExpansionBudget
  private depth: number

  constructor(
    text: string,
    lineNumber: number,
    anchors: Map<string, unknown>,
    budget: ExpansionBudget,
    initialDepth: number,
  ) {
    this.text = text
    this.lineNumber = lineNumber
    this.anchors = anchors
    this.budget = budget
    this.depth = initialDepth
  }

  parseComplete(): unknown {
    const value = this.parseValue()
    this.skipWhitespace()
    if (this.i !== this.text.length) {
      throw new ComposeParseError('unexpected characters after flow collection', this.lineNumber)
    }
    return value
  }

  private enter(): void {
    this.depth += 1
    if (this.depth > this.budget.maxDepth) {
      throw new ComposeParseError(
        `nesting depth exceeds ${this.budget.maxDepth} levels`,
        this.lineNumber,
      )
    }
  }

  private leave(): void {
    this.depth -= 1
  }

  private skipWhitespace(): void {
    while (this.i < this.text.length && /\s/.test(this.text[this.i])) this.i += 1
  }

  private parseValue(): unknown {
    this.skipWhitespace()
    const ch = this.text[this.i]
    if (ch === '[') return this.parseSequence()
    if (ch === '{') return this.parseMapping()
    if (ch === '"' || ch === "'") {
      this.budget.consume(1, this.lineNumber)
      const quoted = readQuotedScalar(this.text, this.i, this.lineNumber)
      this.i = quoted.next
      return quoted.value
    }
    if (ch === '*') {
      const match = /^\*([A-Za-z0-9_.-]{1,64})/.exec(this.text.slice(this.i))
      if (!match) throw new ComposeParseError('invalid alias reference', this.lineNumber)
      this.i += match[0].length
      if (!this.anchors.has(match[1])) {
        throw new ComposeParseError(`alias "*${match[1]}" was never defined`, this.lineNumber)
      }
      return cloneValueBounded(this.anchors.get(match[1]), this.budget, this.depth, this.lineNumber)
    }
    if (ch === '&') {
      const match = /^&([A-Za-z0-9_.-]{1,64})\s*/.exec(this.text.slice(this.i))
      if (!match) throw new ComposeParseError('invalid anchor name', this.lineNumber)
      this.i += match[0].length
      const value = this.parseValue()
      if (this.anchors.size >= MAX_ANCHORS)
        throw new ComposeParseError('too many anchors', this.lineNumber)
      this.anchors.set(match[1], cloneValueBounded(value, this.budget, 0, this.lineNumber))
      return value
    }
    if (ch === '!') throw new ComposeParseError('YAML tags are not supported', this.lineNumber)
    this.budget.consume(1, this.lineNumber)
    return coercePlainScalar(this.readPlain())
  }

  private readPlain(): string {
    const start = this.i
    while (this.i < this.text.length) {
      const ch = this.text[this.i]
      if (ch === ',' || ch === ']' || ch === '}') break
      if (ch === ':' && /[\s,\]}]/.test(this.text[this.i + 1] ?? ' ')) break
      this.i += 1
    }
    return this.text.slice(start, this.i).trim()
  }

  private parseSequence(): unknown[] {
    this.enter()
    this.budget.consume(1, this.lineNumber)
    this.i += 1
    const out: unknown[] = []
    try {
      for (;;) {
        this.skipWhitespace()
        if (this.text[this.i] === ']') {
          this.i += 1
          return out
        }
        out.push(this.parseValue())
        if (out.length > MAX_FLOW_ITEMS) {
          throw new ComposeParseError('flow sequence exceeds 256 items', this.lineNumber)
        }
        this.skipWhitespace()
        if (this.text[this.i] === ',') {
          this.i += 1
          continue
        }
        if (this.text[this.i] === ']') {
          this.i += 1
          return out
        }
        throw new ComposeParseError('expected "," or "]" in flow sequence', this.lineNumber)
      }
    } finally {
      this.leave()
    }
  }

  private parseMapping(): Record<string, unknown> {
    this.enter()
    this.budget.consume(1, this.lineNumber)
    this.i += 1
    const out: Record<string, unknown> = {}
    try {
      for (;;) {
        this.skipWhitespace()
        if (this.text[this.i] === '}') {
          this.i += 1
          return out
        }
        const key = this.parseKey()
        this.skipWhitespace()
        if (this.text[this.i] !== ':') {
          throw new ComposeParseError('expected ":" in flow mapping', this.lineNumber)
        }
        this.i += 1
        const value = this.parseValue()
        if (Object.prototype.hasOwnProperty.call(out, key)) {
          throw new ComposeParseError(`duplicate mapping key "${key}"`, this.lineNumber)
        }
        out[key] = value
        this.skipWhitespace()
        if (this.text[this.i] === ',') {
          this.i += 1
          continue
        }
        if (this.text[this.i] === '}') {
          this.i += 1
          return out
        }
        throw new ComposeParseError('expected "," or "}" in flow mapping', this.lineNumber)
      }
    } finally {
      this.leave()
    }
  }

  private parseKey(): string {
    this.skipWhitespace()
    const ch = this.text[this.i]
    if (ch === '"' || ch === "'") {
      const quoted = readQuotedScalar(this.text, this.i, this.lineNumber)
      this.i = quoted.next
      return quoted.value
    }
    const start = this.i
    while (this.i < this.text.length) {
      const current = this.text[this.i]
      if (current === ':' && /[\s,\]}]/.test(this.text[this.i + 1] ?? ' ')) break
      if (current === ',' || current === '}') break
      this.i += 1
    }
    const key = this.text.slice(start, this.i).trim()
    if (!key) throw new ComposeParseError('empty flow mapping key', this.lineNumber)
    return key
  }
}
