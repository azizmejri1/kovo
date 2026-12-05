/**
 * Program Graph — per-language function extraction (JS/TS, Python, Java/Go brace languages, Ruby) and the
 * linear-time JS/Java identifier + method-header scanners it shares with the Spring route extractor.
 */
import {
  AUTH_GUARD_RE,
  CALL_KEYWORDS,
  MAX_FUNCTIONS_PER_FILE,
  MAX_FUNCTION_BODY_SCAN_BYTES,
  MAX_SCAN_LINE_LENGTH,
  TENANT_GUARD_RE,
  buildDelimiterIndex,
  buildNewlineOffsets,
  collectCalls,
  isJavaIdentPart,
  isJavaIdentStart,
  lineAtFromOffsets,
  maskCode,
  nextBraceOpen,
} from './program-graph-helpers.ts'
import type { DelimiterIndex, ProgramFunction } from './program-graph-types.ts'

const JS_METHOD_MODIFIERS = new Set([
  'public',
  'private',
  'protected',
  'static',
  'async',
  'readonly',
])
const JAVA_VISIBILITY_MODIFIERS = new Set(['public', 'protected', 'private'])

function isJsIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36
}

function isJsIdentPart(code: number): boolean {
  return isJsIdentStart(code) || (code >= 48 && code <= 57)
}

function isJavaTypePrefixChar(code: number): boolean {
  return (
    isJavaIdentPart(code) ||
    code === 32 ||
    code === 9 || // space, tab
    code === 60 ||
    code === 62 || // < >
    code === 91 ||
    code === 93 || // [ ]
    code === 44 ||
    code === 46 ||
    code === 63
  ) // , . ?
}

function isWsChar(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11
}

/** Linear-time O(n) Java/Kotlin method header scanner (no backtracking regexes). */
export function scanJavaMethodHeaders(
  content: string,
  requireVisibility = false,
): Array<{ name: string; index: number; openParen: number }> {
  const matches: Array<{ name: string; index: number; openParen: number }> = []
  const len = content.length
  let lineStart = 0
  while (lineStart < len) {
    const nl = content.indexOf('\n', lineStart)
    const lineEnd = nl < 0 ? len : nl
    let p = lineStart
    while (
      p < lineEnd &&
      (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9 || content.charCodeAt(p) === 13)
    )
      p += 1
    const nextLineStart = nl < 0 ? len : nl + 1

    if (p < lineEnd) {
      const c0 = content.charCodeAt(p)
      const c1 = p + 1 < lineEnd ? content.charCodeAt(p + 1) : 0
      const isCommentOrAnnotation =
        c0 === 64 || c0 === 42 || (c0 === 47 && (c1 === 47 || c1 === 42))
      if (!isCommentOrAnnotation) {
        const openParen = content.indexOf('(', p)
        if (openParen > p && openParen < lineEnd) {
          let nameEnd = openParen - 1
          while (
            nameEnd >= p &&
            (content.charCodeAt(nameEnd) === 32 || content.charCodeAt(nameEnd) === 9)
          )
            nameEnd -= 1
          nameEnd += 1
          let nameStart = nameEnd
          while (nameStart > p && isJavaIdentPart(content.charCodeAt(nameStart - 1))) nameStart -= 1
          if (nameStart < nameEnd && isJavaIdentStart(content.charCodeAt(nameStart))) {
            let prefixEnd = nameStart
            while (
              prefixEnd > p &&
              (content.charCodeAt(prefixEnd - 1) === 32 || content.charCodeAt(prefixEnd - 1) === 9)
            )
              prefixEnd -= 1
            if (prefixEnd < nameStart && prefixEnd > p) {
              let validPrefix = true
              let hasWord = false
              for (let k = p; k < prefixEnd; k += 1) {
                const ck = content.charCodeAt(k)
                if (!isJavaTypePrefixChar(ck)) {
                  validPrefix = false
                  break
                }
                if (isJavaIdentPart(ck)) hasWord = true
              }
              if (validPrefix && hasWord) {
                let visOk = true
                if (requireVisibility) {
                  let wEnd = p
                  while (wEnd < prefixEnd && isJavaIdentPart(content.charCodeAt(wEnd))) wEnd += 1
                  visOk = JAVA_VISIBILITY_MODIFIERS.has(content.slice(p, wEnd))
                }
                if (visOk) {
                  const name = content.slice(nameStart, nameEnd)
                  if (!CALL_KEYWORDS.has(name)) {
                    matches.push({ name, index: p, openParen })
                  }
                }
              }
            }
          }
        }
      }
    }
    lineStart = nextLineStart
  }
  return matches
}

function extractJsFunctions(
  file: string,
  content: string,
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const seen = new Set<number>()
  const newlineOffsets = sharedNewlineOffsets ?? buildNewlineOffsets(content)
  const { braceOpens, braceClose, parenClose } = sharedDelimiters ?? buildDelimiterIndex(content)

  const push = (
    name: string | undefined,
    startIndex: number,
    bodyOpen: number,
    bodyClose: number,
  ) => {
    if (
      out.length >= MAX_FUNCTIONS_PER_FILE ||
      !name ||
      bodyOpen < 0 ||
      bodyClose < 0 ||
      seen.has(startIndex)
    )
      return
    seen.add(startIndex)
    const bodyEnd = Math.min(bodyClose + 1, bodyOpen + MAX_FUNCTION_BODY_SCAN_BYTES)
    const body = content.slice(bodyOpen, bodyEnd)
    out.push({
      name,
      file,
      line: lineAtFromOffsets(newlineOffsets, startIndex, content.length),
      endLine: lineAtFromOffsets(newlineOffsets, bodyClose, content.length),
      startIndex,
      endIndex: bodyClose,
      calls: collectCalls(maskCode(body, false)),
      guardNames: guardIdentifiers(body),
    })
  }

  for (const match of content.matchAll(
    /(?<![\w$])(?:export[ \t]{1,16})?(?:async[ \t]{1,16})?function[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}\(/g,
  )) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    const name = match[1]
    const openParen = match.index + match[0].length - 1
    const closeParen = parenClose.get(openParen)
    const open = nextBraceOpen(
      braceOpens,
      closeParen !== undefined ? closeParen + 1 : openParen + 1,
    )
    const close = open >= 0 ? (braceClose.get(open) ?? -1) : -1
    push(name, match.index, open, close)
  }
  for (const match of content.matchAll(
    /(?<![\w$])(?:export[ \t]{1,16})?(?:const|let|var)[ \t]{1,16}([A-Za-z_$][\w$]{0,127})[ \t]{0,16}=[ \t]{0,16}(?:async[ \t]{0,16})?/g,
  )) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    const name = match[1]
    let pos = match.index + match[0].length
    if (pos >= content.length) continue
    const ch = content.charCodeAt(pos)
    if (ch === 40) {
      // '('
      const cp = parenClose.get(pos)
      if (cp === undefined) continue
      pos = cp + 1
    } else if (isJsIdentStart(ch)) {
      pos += 1
      while (pos < content.length && isJsIdentPart(content.charCodeAt(pos))) pos += 1
    } else {
      continue
    }
    while (pos < content.length && isWsChar(content.charCodeAt(pos))) pos += 1
    if (!content.startsWith('=>', pos)) continue
    const afterArrow = pos + 2
    const open = nextBraceOpen(braceOpens, afterArrow)
    if (open >= 0 && open - afterArrow < 200) {
      const close = braceClose.get(open) ?? -1
      push(name, match.index, open, close)
    }
  }

  // Linear-time line scanner for class/object method declarations (replaces backtracking regex).
  let noReturnBraceUntil = -1
  let lineStart = 0
  const len = content.length
  while (lineStart < len) {
    const nl = content.indexOf('\n', lineStart)
    const lineEnd = nl < 0 ? len : nl
    const nextLineStart = nl < 0 ? len : nl + 1

    let p = lineStart
    while (
      p < lineEnd &&
      (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9 || content.charCodeAt(p) === 13)
    )
      p += 1
    const declStart = p

    let name: string | undefined
    while (p < lineEnd && isJsIdentStart(content.charCodeAt(p))) {
      const tokStart = p
      p += 1
      while (p < lineEnd && isJsIdentPart(content.charCodeAt(p))) p += 1
      const tok = content.slice(tokStart, p)
      const wsStart = p
      while (p < lineEnd && (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9)) p += 1
      if (p < lineEnd && content.charCodeAt(p) === 40) {
        // '('
        name = tok
        break
      }
      if (p > wsStart && JS_METHOD_MODIFIERS.has(tok)) continue
      break
    }

    if (name && !CALL_KEYWORDS.has(name) && p < lineEnd && content.charCodeAt(p) === 40) {
      const openParen = p
      const closeParen = parenClose.get(openParen)
      if (closeParen !== undefined && closeParen > openParen && closeParen - openParen <= 4096) {
        let k = closeParen + 1
        while (k < len && isWsChar(content.charCodeAt(k))) k += 1
        let ok = true
        if (k < len && content.charCodeAt(k) === 58) {
          // ':' return type annotation
          k += 1
          while (k < len && isWsChar(content.charCodeAt(k))) k += 1
          if (k < noReturnBraceUntil) {
            ok = false
          } else {
            const rtStart = k
            while (k < len) {
              const ck = content.charCodeAt(k)
              if (ck === 123) break // '{'
              if (ck === 125 || ck === 59) {
                // '}' or ';'
                noReturnBraceUntil = k
                ok = false
                break
              }
              k += 1
            }
            if (k >= len) {
              noReturnBraceUntil = len
              ok = false
            } else if (k === rtStart) {
              ok = false
            }
          }
        }
        if (ok && k < len && content.charCodeAt(k) === 123) {
          // '{'
          const paramSlice = content.slice(openParen + 1, closeParen)
          if (!paramSlice.includes(';')) {
            const close = braceClose.get(k) ?? -1
            push(name, declStart, k, close)
          }
        }
      }
    }

    lineStart = nextLineStart
  }
  return out
}

export function guardIdentifiers(body: string): string[] {
  const bounded =
    body.length > MAX_FUNCTION_BODY_SCAN_BYTES ? body.slice(0, MAX_FUNCTION_BODY_SCAN_BYTES) : body
  const found: string[] = []
  const seen = new Set<string>()
  for (const match of bounded.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]{2,127})[ \t\r\n]{0,16}(?:\(|\.)/g,
  )) {
    const name = match[1]
    if (!seen.has(name) && (AUTH_GUARD_RE.test(name) || TENANT_GUARD_RE.test(name))) {
      seen.add(name)
      found.push(name)
      if (found.length >= 12) break
    }
  }
  return found
}

function buildLineStartOffsets(lines: readonly string[]): number[] {
  const starts: number[] = new Array(lines.length + 1)
  let offset = 0
  for (let i = 0; i < lines.length; i += 1) {
    starts[i] = offset
    offset += lines[i].length + 1
  }
  starts[lines.length] = offset
  return starts
}

function extractPythonFunctions(file: string, content: string): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const lines = content.split('\n')
  const lineStarts = buildLineStartOffsets(lines)
  for (let i = 0; i < lines.length && out.length < MAX_FUNCTIONS_PER_FILE; i += 1) {
    const lineText = lines[i]
    if (lineText.length > MAX_SCAN_LINE_LENGTH) continue
    const match =
      /^([ \t]{0,128})(?:async[ \t]{1,16})?def[ \t]{1,16}([A-Za-z_]\w{0,63})[ \t]{0,16}\(/.exec(
        lineText,
      )
    if (!match) continue
    const indent = match[1].length
    let endLine = i
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j]
      if (!line.trim()) continue
      const lineIndent = line.length - line.trimStart().length
      if (lineIndent <= indent) break
      endLine = j
    }
    const startIndex = lineStarts[i]
    const endIndex = Math.min(content.length, lineStarts[endLine + 1] - 1)
    const body = content.slice(
      startIndex,
      Math.min(endIndex, startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    out.push({
      name: match[2],
      file,
      line: i + 1,
      endLine: endLine + 1,
      startIndex,
      endIndex,
      calls: collectCalls(maskCode(body, true)),
      guardNames: guardIdentifiers(body),
    })
  }
  return out
}

function extractBraceFunctions(
  file: string,
  content: string,
  language: 'java' | 'go',
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const newlineOffsets = sharedNewlineOffsets ?? buildNewlineOffsets(content)
  const { braceOpens, braceClose, parenClose } = sharedDelimiters ?? buildDelimiterIndex(content)

  const emit = (name: string, startIndex: number, openParen: number) => {
    if (out.length >= MAX_FUNCTIONS_PER_FILE || !name || CALL_KEYWORDS.has(name)) return
    const closeParen = parenClose.get(openParen)
    const open = nextBraceOpen(
      braceOpens,
      closeParen !== undefined ? closeParen + 1 : openParen + 1,
    )
    if (open < 0) return
    const close = braceClose.get(open) ?? -1
    if (close < 0) return
    const body = content.slice(open, Math.min(close + 1, open + MAX_FUNCTION_BODY_SCAN_BYTES))
    out.push({
      name,
      file,
      line: lineAtFromOffsets(newlineOffsets, startIndex, content.length),
      endLine: lineAtFromOffsets(newlineOffsets, close, content.length),
      startIndex,
      endIndex: close,
      calls: collectCalls(maskCode(body, false)),
      guardNames: guardIdentifiers(body),
    })
  }

  if (language === 'go') {
    for (const match of content.matchAll(
      /(?<![\w$])func[ \t]{1,16}(?:\([^)\n]{0,200}\)[ \t]{0,16})?([A-Za-z_]\w{0,63})[ \t]{0,16}\(/g,
    )) {
      if (out.length >= MAX_FUNCTIONS_PER_FILE) break
      emit(match[1], match.index, match.index + match[0].length - 1)
    }
    return out
  }

  for (const header of scanJavaMethodHeaders(content, false)) {
    if (out.length >= MAX_FUNCTIONS_PER_FILE) break
    emit(header.name, header.index, header.openParen)
  }
  return out
}

function extractRubyFunctions(file: string, content: string): ProgramFunction[] {
  const out: ProgramFunction[] = []
  const lines = content.split('\n')
  const lineStarts = buildLineStartOffsets(lines)
  for (let i = 0; i < lines.length && out.length < MAX_FUNCTIONS_PER_FILE; i += 1) {
    const lineText = lines[i]
    if (lineText.length > MAX_SCAN_LINE_LENGTH) continue
    const match = /^([ \t]{0,128})def[ \t]{1,16}([A-Za-z_]\w{0,63}[?!=]?)/.exec(lineText)
    if (!match) continue
    const indent = match[1].length
    let endLine = i
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j]
      if (/^[ \t]{0,128}end\b/.test(line) && line.length - line.trimStart().length <= indent) break
      endLine = j
    }
    const startIndex = lineStarts[i]
    const endIndex = Math.min(content.length, lineStarts[endLine + 1] - 1)
    const body = content.slice(
      startIndex,
      Math.min(endIndex, startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    out.push({
      name: match[2],
      file,
      line: i + 1,
      endLine: endLine + 1,
      startIndex,
      endIndex,
      calls: collectCalls(maskCode(body, true)),
      guardNames: guardIdentifiers(body),
    })
  }
  return out
}

export function languageOfFile(file: string): 'js' | 'python' | 'java' | 'go' | 'ruby' | 'unknown' {
  const lower = file.toLowerCase()
  if (/\.(?:[cm]?[jt]sx?)$/.test(lower)) return 'js'
  if (lower.endsWith('.py')) return 'python'
  if (lower.endsWith('.java') || lower.endsWith('.kt')) return 'java'
  if (lower.endsWith('.go')) return 'go'
  if (lower.endsWith('.rb')) return 'ruby'
  return 'unknown'
}

export function extractFunctions(
  file: string,
  content: string,
  sharedDelimiters?: DelimiterIndex,
  sharedNewlineOffsets?: readonly number[],
): ProgramFunction[] {
  switch (languageOfFile(file)) {
    case 'js':
      return extractJsFunctions(file, content, sharedDelimiters, sharedNewlineOffsets)
    case 'python':
      return extractPythonFunctions(file, content)
    case 'java':
      return extractBraceFunctions(file, content, 'java', sharedDelimiters, sharedNewlineOffsets)
    case 'go':
      return extractBraceFunctions(file, content, 'go', sharedDelimiters, sharedNewlineOffsets)
    case 'ruby':
      return extractRubyFunctions(file, content)
    default:
      return []
  }
}
