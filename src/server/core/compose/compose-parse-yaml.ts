/** Block-structure parser for the bounded Compose YAML subset. */
import { FlowParser } from './compose-parse-flow.ts'
import {
  MAX_ANCHORS,
  MAX_FLOW_ITEMS,
  MAX_SCALAR_LENGTH,
  MAX_YAML_DEPTH,
} from './compose-parse-limits.ts'
import {
  ExpansionBudget,
  LineCursor,
  cloneValueBounded,
  coercePlainScalar,
  findMappingColon,
  isPlainMapping,
  isSequenceLine,
  readQuotedScalar,
  splitMappingEntry,
} from './compose-parse-lines.ts'
import type { SourceLine } from './compose-parse-lines.ts'
import { ComposeParseError } from './compose-parse-types.ts'

// ---------------------------------------------------------------------------
// Block parser
// ---------------------------------------------------------------------------

export class YamlSubsetParser {
  private readonly cursor: LineCursor
  private readonly anchors = new Map<string, unknown>()
  private readonly budget = new ExpansionBudget()
  private depth = 0

  constructor(lines: SourceLine[]) {
    this.cursor = new LineCursor(lines)
  }

  parseRoot(): unknown {
    const first = this.cursor.peek()
    if (!first) throw new ComposeParseError('document is empty')
    if (first.indent !== 0)
      throw new ComposeParseError('document root must not be indented', first.number)
    const value = this.parseBlock(0)
    const leftover = this.cursor.peek()
    if (leftover) throw new ComposeParseError('unexpected trailing content', leftover.number)
    return value
  }

  private enter(): void {
    this.depth += 1
    if (this.depth > MAX_YAML_DEPTH) throw new ComposeParseError('nesting depth exceeds 16 levels')
  }

  private leave(): void {
    this.depth -= 1
  }

  private parseBlock(indent: number): unknown {
    const next = this.cursor.peek()
    if (!next) return null
    if (next.indent < indent) return null
    if (next.indent > indent) {
      throw new ComposeParseError('unexpected indentation', next.number)
    }
    this.enter()
    this.budget.consume(1, next.number)
    const value = isSequenceLine(next.text) ? this.parseSequence(indent) : this.parseMapping(indent)
    this.leave()
    return value
  }

  private parseMapping(indent: number, seed?: Record<string, unknown>): Record<string, unknown> {
    const out = seed ?? {}
    const merges: Array<{ contribution: Record<string, unknown>; lineNumber: number }> = []
    for (;;) {
      const line = this.cursor.peek()
      if (!line || line.indent < indent) break
      if (line.indent > indent) throw new ComposeParseError('unexpected indentation', line.number)
      if (isSequenceLine(line.text)) break

      const { key, rest } = splitMappingEntry(line.text, line.number)
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        throw new ComposeParseError(`duplicate mapping key "${key}"`, line.number)
      }
      this.cursor.next()
      const value = this.parseValue(indent, line.number, rest)

      if (key === '<<') {
        const contributions = Array.isArray(value) ? value : [value]
        for (const contribution of contributions) {
          if (!isPlainMapping(contribution)) {
            throw new ComposeParseError(
              'merge key "<<" requires a mapping or a list of mappings',
              line.number,
            )
          }
          if (merges.length >= MAX_ANCHORS)
            throw new ComposeParseError('too many merge keys', line.number)
          merges.push({ contribution, lineNumber: line.number })
        }
        continue
      }
      out[key] = value
    }

    // YAML merge semantics: explicit keys win, and earlier merge sources win over later ones.
    for (const { contribution, lineNumber } of [...merges].reverse()) {
      for (const [key, value] of Object.entries(contribution)) {
        if (!Object.prototype.hasOwnProperty.call(out, key)) {
          out[key] = cloneValueBounded(value, this.budget, this.depth, lineNumber)
        }
      }
    }
    return out
  }

  private parseSequence(indent: number): unknown[] {
    const out: unknown[] = []
    for (;;) {
      const line = this.cursor.peek()
      if (!line || line.indent < indent) break
      if (line.indent > indent) throw new ComposeParseError('unexpected indentation', line.number)
      if (!isSequenceLine(line.text)) break

      const restRaw = line.text.slice(1)
      const rest = restRaw.trim()
      this.cursor.next()

      if (rest === '') {
        const next = this.cursor.peek()
        out.push(next && next.indent > indent ? this.parseBlock(next.indent) : null)
        continue
      }

      const itemIndent = indent + 1 + (restRaw.length - restRaw.trimStart().length)
      if (findMappingColon(rest) >= 0) {
        const { key, rest: valueText } = splitMappingEntry(rest, line.number)
        if (key === '<<') {
          throw new ComposeParseError(
            'merge keys inside sequence items are not supported',
            line.number,
          )
        }
        const obj: Record<string, unknown> = {}
        obj[key] = this.parseValue(itemIndent, line.number, valueText)
        out.push(this.parseMapping(itemIndent, obj))
      } else {
        out.push(this.parseValue(indent, line.number, rest))
      }
      if (out.length > MAX_FLOW_ITEMS) {
        throw new ComposeParseError('sequence exceeds 256 items', line.number)
      }
    }
    return out
  }

  private parseValue(parentIndent: number, lineNumber: number, rawRest: string): unknown {
    const text = rawRest.trim()
    if (text === '') {
      const next = this.cursor.peek()
      if (!next || next.indent <= parentIndent) return null
      return this.parseBlock(next.indent)
    }

    if (text.startsWith('&')) {
      const match = /^&([A-Za-z0-9_.-]{1,64})(?:\s+([\s\S]*))?$/.exec(text)
      if (!match) throw new ComposeParseError('invalid anchor declaration', lineNumber)
      const name = match[1]
      if (this.anchors.has(name))
        throw new ComposeParseError(`anchor "&${name}" is defined twice`, lineNumber)
      if (this.anchors.size >= MAX_ANCHORS)
        throw new ComposeParseError('too many anchors', lineNumber)
      const inner = (match[2] ?? '').trim()
      let value: unknown
      if (inner === '') {
        const next = this.cursor.peek()
        value = next && next.indent > parentIndent ? this.parseBlock(next.indent) : null
      } else {
        value = this.parseValue(parentIndent, lineNumber, inner)
      }
      this.anchors.set(name, cloneValueBounded(value, this.budget, 0, lineNumber))
      return value
    }

    if (text.startsWith('*')) {
      const name = text.slice(1).trim()
      if (!/^[A-Za-z0-9_.-]{1,64}$/.test(name)) {
        throw new ComposeParseError('invalid alias reference', lineNumber)
      }
      if (!this.anchors.has(name)) {
        throw new ComposeParseError(`alias "*${name}" was never defined`, lineNumber)
      }
      return cloneValueBounded(this.anchors.get(name), this.budget, this.depth, lineNumber)
    }

    if (text.startsWith('!')) throw new ComposeParseError('YAML tags are not supported', lineNumber)
    if (text.startsWith('?'))
      throw new ComposeParseError('complex keys ("?") are not supported', lineNumber)
    if (text === '-' || text.startsWith('- ')) {
      throw new ComposeParseError('unexpected sequence item inside a mapping value', lineNumber)
    }

    if (text.startsWith('|') || text.startsWith('>')) {
      this.budget.consume(1, lineNumber)
      return this.readBlockScalar(text, parentIndent, lineNumber)
    }

    if (text.startsWith('[') || text.startsWith('{')) {
      return new FlowParser(text, lineNumber, this.anchors, this.budget, this.depth).parseComplete()
    }

    if (text.startsWith('"') || text.startsWith("'")) {
      this.budget.consume(1, lineNumber)
      const quoted = readQuotedScalar(text, 0, lineNumber)
      if (text.slice(quoted.next).trim() !== '') {
        throw new ComposeParseError('unexpected characters after quoted scalar', lineNumber)
      }
      if (quoted.value.length > MAX_SCALAR_LENGTH) {
        throw new ComposeParseError(`scalar exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
      }
      return quoted.value
    }

    if (text.length > MAX_SCALAR_LENGTH) {
      throw new ComposeParseError(`scalar exceeds ${MAX_SCALAR_LENGTH} characters`, lineNumber)
    }
    this.budget.consume(1, lineNumber)
    return coercePlainScalar(text)
  }

  private readBlockScalar(header: string, parentIndent: number, lineNumber: number): string {
    const style = header[0]
    const modifier = header.slice(1).trim()
    if (modifier !== '' && modifier !== '-' && modifier !== '+') {
      throw new ComposeParseError('unsupported block scalar header', lineNumber)
    }
    const { lines, trailingBlanks } = this.cursor.consumeBlockBody(parentIndent)
    let body: string
    if (style === '|') {
      body = lines.join('\n')
    } else {
      let folded = ''
      for (const line of lines) {
        if (line === '') {
          folded += '\n'
          continue
        }
        if (folded !== '' && !folded.endsWith('\n')) folded += ' '
        folded += line
      }
      body = folded
    }

    if (modifier === '-') {
      body = body.replace(/\n+$/, '')
    } else if (modifier === '+') {
      body = body.replace(/\n+$/, '') + '\n'.repeat(Math.max(1, trailingBlanks + 1))
    } else if (body.length > 0) {
      body = body.replace(/\n+$/, '') + '\n'
    }
    if (body.length > MAX_SCALAR_LENGTH * 4) {
      throw new ComposeParseError('block scalar exceeds the supported size', lineNumber)
    }
    return body
  }
}
