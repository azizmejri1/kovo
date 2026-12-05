/** Line tokenizer, scalar helpers, expansion budget and document pre-processing for the Compose YAML subset parser. */
import { MAX_COMPOSE_LINES, MAX_EXPANDED_NODES, MAX_YAML_DEPTH } from './compose-parse-limits.ts'
import { ComposeParseError } from './compose-parse-types.ts'

// ---------------------------------------------------------------------------
// Line tokenizer
// ---------------------------------------------------------------------------

export interface SourceLine {
  number: number
  raw: string
}

interface ContentLine {
  number: number
  indent: number
  text: string
}

function leadingSpaces(raw: string): number {
  let i = 0
  while (i < raw.length && raw[i] === ' ') i += 1
  return i
}

function stripInlineComment(raw: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]
    if (quote === '"') {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (ch === '"') quote = null
      continue
    }
    if (quote === "'") {
      if (ch === "'") {
        if (raw[i + 1] === "'") {
          i += 1
          continue
        }
        quote = null
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i)
    }
  }
  return raw
}

export class LineCursor {
  index = 0
  private readonly lines: SourceLine[]

  constructor(lines: SourceLine[]) {
    this.lines = lines
  }

  private analyse(line: SourceLine): ContentLine | null {
    const raw = line.raw.replace(/\r$/, '')
    const indent = leadingSpaces(raw)
    if (raw[indent] === '\t') {
      throw new ComposeParseError('tab characters are not allowed for indentation', line.number)
    }
    const withoutComment = stripInlineComment(raw)
    const text = withoutComment.slice(indent).replace(/[ \t]+$/, '')
    if (text.trim() === '' || text.trimStart().startsWith('#')) return null
    return { number: line.number, indent, text }
  }

  peek(): ContentLine | null {
    for (let i = this.index; i < this.lines.length; i += 1) {
      const analysed = this.analyse(this.lines[i])
      if (analysed) return analysed
    }
    return null
  }

  next(): ContentLine | null {
    for (let i = this.index; i < this.lines.length; i += 1) {
      const analysed = this.analyse(this.lines[i])
      if (analysed) {
        this.index = i + 1
        return analysed
      }
    }
    this.index = this.lines.length
    return null
  }

  /**
   * Consume a block scalar body starting at the current cursor position. Stops at the first
   * non-blank line whose indentation is <= the parent key indentation.
   */
  consumeBlockBody(parentIndent: number): { lines: string[]; trailingBlanks: number } {
    const collected: string[] = []
    let contentIndent = Number.POSITIVE_INFINITY
    let trailingBlanks = 0
    let i = this.index
    for (; i < this.lines.length; i += 1) {
      const raw = this.lines[i].raw.replace(/\r$/, '')
      if (raw.trim() === '') {
        collected.push('')
        trailingBlanks += 1
        continue
      }
      const indent = leadingSpaces(raw)
      if (indent <= parentIndent) break
      if (contentIndent === Number.POSITIVE_INFINITY) contentIndent = indent
      collected.push(raw)
      trailingBlanks = 0
    }
    this.index = i
    const indent = contentIndent === Number.POSITIVE_INFINITY ? parentIndent + 1 : contentIndent
    const lines = collected.map(line => (line.trim() === '' ? '' : line.slice(indent)))
    return { lines, trailingBlanks }
  }
}

// ---------------------------------------------------------------------------
// Scalar / flow helpers
// ---------------------------------------------------------------------------

export function readQuotedScalar(
  text: string,
  start: number,
  lineNumber?: number,
): { value: string; next: number } {
  const quote = text[start]
  let out = ''
  let i = start + 1
  while (i < text.length) {
    const ch = text[i]
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") {
          out += "'"
          i += 2
          continue
        }
        return { value: out, next: i + 1 }
      }
      out += ch
      i += 1
      continue
    }
    if (ch === '"') return { value: out, next: i + 1 }
    if (ch === '\\') {
      const esc = text[i + 1]
      if (esc === 'u') {
        const hex = text.slice(i + 2, i + 6)
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new ComposeParseError('invalid \\u escape in double-quoted scalar', lineNumber)
        }
        out += String.fromCharCode(Number.parseInt(hex, 16))
        i += 6
        continue
      }
      const escapes: Record<string, string> = {
        n: '\n',
        t: '\t',
        r: '\r',
        '"': '"',
        '\\': '\\',
        '/': '/',
        '0': '\0',
        b: '\b',
        f: '\f',
      }
      if (esc !== undefined && Object.prototype.hasOwnProperty.call(escapes, esc)) {
        out += escapes[esc]
        i += 2
        continue
      }
      throw new ComposeParseError(`unsupported escape sequence "\\${esc ?? ''}"`, lineNumber)
    }
    out += ch
    i += 1
  }
  throw new ComposeParseError('unterminated quoted scalar', lineNumber)
}

export function coercePlainScalar(raw: string): unknown {
  const text = raw.trim()
  if (text === '' || text === '~' || /^(?:null|Null|NULL)$/.test(text)) return null
  if (/^(?:true|True|TRUE)$/.test(text)) return true
  if (/^(?:false|False|FALSE)$/.test(text)) return false
  if (/^-?(?:0|[1-9][0-9]{0,14})$/.test(text)) return Number(text)
  if (/^-?(?:0|[1-9][0-9]{0,14})\.[0-9]{1,12}$/.test(text)) return Number(text)
  return text
}

export class ExpansionBudget {
  nodes = 0
  readonly maxNodes: number
  readonly maxDepth: number

  constructor(maxNodes = MAX_EXPANDED_NODES, maxDepth = MAX_YAML_DEPTH) {
    this.maxNodes = maxNodes
    this.maxDepth = maxDepth
  }

  consume(count: number, lineNumber?: number): void {
    this.nodes += count
    if (this.nodes > this.maxNodes) {
      throw new ComposeParseError(
        `YAML alias/node expansion exceeds maximum budget of ${this.maxNodes} nodes`,
        lineNumber,
      )
    }
  }
}

export function cloneValueBounded<T>(
  value: T,
  budget: ExpansionBudget,
  depth: number,
  lineNumber?: number,
): T {
  budget.consume(1, lineNumber)
  if (value === null || typeof value !== 'object') return value
  if (depth >= budget.maxDepth) {
    throw new ComposeParseError(
      `YAML alias expansion exceeds maximum nesting depth of ${budget.maxDepth} levels`,
      lineNumber,
    )
  }
  if (Array.isArray(value)) {
    const out = new Array<unknown>(value.length)
    for (let i = 0; i < value.length; i += 1) {
      out[i] = cloneValueBounded(value[i], budget, depth + 1, lineNumber)
    }
    return out as unknown as T
  }
  const out: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    out[key] = cloneValueBounded(entry, budget, depth + 1, lineNumber)
  }
  return out as unknown as T
}

export function isPlainMapping(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

export function isSequenceLine(text: string): boolean {
  return text === '-' || text.startsWith('- ')
}

export function findMappingColon(text: string): number {
  if (text.startsWith('"') || text.startsWith("'")) {
    try {
      const quoted = readQuotedScalar(text, 0)
      let i = quoted.next
      while (text[i] === ' ') i += 1
      return text[i] === ':' ? i : -1
    } catch {
      return -1
    }
  }
  if (text.startsWith('[') || text.startsWith('{') || text.startsWith('|') || text.startsWith('>'))
    return -1
  if (text.startsWith('&') || text.startsWith('*') || text.startsWith('!') || text.startsWith('?'))
    return -1
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === ':' && (i + 1 === text.length || /\s/.test(text[i + 1]))) return i
  }
  return -1
}

export function splitMappingEntry(
  text: string,
  lineNumber?: number,
): { key: string; rest: string } {
  if (text.startsWith('?')) {
    throw new ComposeParseError('complex mapping keys ("?") are not supported', lineNumber)
  }
  if (text.startsWith('"') || text.startsWith("'")) {
    const quoted = readQuotedScalar(text, 0, lineNumber)
    let i = quoted.next
    while (text[i] === ' ') i += 1
    if (text[i] !== ':')
      throw new ComposeParseError('expected ":" after quoted mapping key', lineNumber)
    return { key: quoted.value, rest: text.slice(i + 1) }
  }
  const colon = findMappingColon(text)
  if (colon < 0) throw new ComposeParseError('expected a "key: value" mapping entry', lineNumber)
  const key = text.slice(0, colon).trim()
  if (!key) throw new ComposeParseError('empty mapping key', lineNumber)
  if (key.length > 128)
    throw new ComposeParseError('mapping key exceeds 128 characters', lineNumber)
  return { key, rest: text.slice(colon + 1) }
}

// ---------------------------------------------------------------------------
// Document pre-processing
// ---------------------------------------------------------------------------

export function prepareLines(yamlText: string, maxBytes: number): SourceLine[] {
  if (typeof yamlText !== 'string' || yamlText.trim() === '') {
    throw new ComposeParseError('document is empty')
  }
  const bytes = Buffer.byteLength(yamlText, 'utf8')
  if (bytes > maxBytes) {
    throw new ComposeParseError(`document exceeds ${maxBytes} bytes`)
  }
  const normalized = yamlText.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
  const rawLines = normalized.split('\n')
  if (rawLines.length > MAX_COMPOSE_LINES) {
    throw new ComposeParseError(`document exceeds ${MAX_COMPOSE_LINES} lines`)
  }

  const lines: SourceLine[] = []
  let sawContent = false
  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i]
    const trimmed = raw.trim()
    if (trimmed === '---') {
      if (sawContent)
        throw new ComposeParseError('multiple YAML documents are not supported', i + 1)
      continue
    }
    if (trimmed === '...') {
      if (rawLines.slice(i + 1).some(rest => rest.trim() !== '' && !rest.trim().startsWith('#'))) {
        throw new ComposeParseError('multiple YAML documents are not supported', i + 1)
      }
      break
    }
    if (trimmed !== '' && !trimmed.startsWith('#')) sawContent = true
    lines.push({ number: i + 1, raw })
  }
  return lines
}
