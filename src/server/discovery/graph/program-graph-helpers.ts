/**
 * Program Graph — dependency-free structural scanning helpers: line indexes, delimiter-balanced matching,
 * call-argument splitting, extraction budgets, path joining, guard/middleware heuristics, code masking,
 * sink detection, and JS/Java identifier scanning shared by the function and route extractors.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { transportPathOf } from './nest-graphql-resolvers.ts'
import type {
  DelimiterIndex,
  LineIndex,
  ProgramRouteInput,
  ProgramSinkKind,
  SinkPattern,
} from './program-graph-types.ts'

// ============================================================================
// Structural scanner helpers
// ============================================================================

function lineNumberAt(text: string, index: number): number {
  let line = 1
  const end = Math.min(Math.max(0, index), text.length)
  for (let i = 0; i < end; i += 1) if (text.charCodeAt(i) === 10) line += 1
  return line
}

/** Single-pass O(n) newline-offset index for O(log L) offset-to-line lookup and O(window) slicing. */
export function buildLineIndex(text: string): LineIndex {
  const newlineOffsets: number[] = []
  let idx = text.indexOf('\n')
  while (idx !== -1) {
    newlineOffsets.push(idx)
    idx = text.indexOf('\n', idx + 1)
  }
  return { newlineOffsets, length: text.length }
}

/** O(log L) binary-search 1-based line number lookup for a character offset using a prebuilt `LineIndex`. */
export function lineAtOffset(index: LineIndex, offset: number): number {
  const end = Math.min(Math.max(0, offset), index.length)
  const offsets = index.newlineOffsets
  let lo = 0
  let hi = offsets.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (offsets[mid]! < end) lo = mid + 1
    else hi = mid
  }
  return lo + 1
}

/**
 * O(window) slice of 1-based lines `[startLine, endLineExclusive)` using a prebuilt `LineIndex`,
 * bounded to `maxChars` so adversarial single-line/minified files cannot trigger quadratic slicing.
 */
export function extractLineRange(
  text: string,
  index: LineIndex,
  startLine: number,
  endLineExclusive: number,
  maxChars = 4_096,
  anchorOffset?: number,
): string {
  const totalLines = index.newlineOffsets.length + 1
  const clampedStart = Math.max(1, Math.min(Math.trunc(startLine), totalLines + 1))
  const clampedEnd = Math.max(clampedStart, Math.min(Math.trunc(endLineExclusive), totalLines + 1))
  if (clampedStart >= clampedEnd || text.length === 0) return ''
  const startChar = clampedStart <= 1 ? 0 : index.newlineOffsets[clampedStart - 2]! + 1
  const endChar = clampedEnd > totalLines ? text.length : index.newlineOffsets[clampedEnd - 2]!
  if (endChar <= startChar) return ''
  const safeMax = Math.max(64, Math.trunc(maxChars))
  if (endChar - startChar <= safeMax) return text.slice(startChar, endChar)
  if (anchorOffset !== undefined && anchorOffset >= startChar && anchorOffset <= endChar) {
    const halfBefore = Math.floor(safeMax / 4)
    const winStart = Math.max(startChar, Math.min(anchorOffset - halfBefore, endChar - safeMax))
    return text.slice(winStart, Math.min(endChar, winStart + safeMax))
  }
  return text.slice(startChar, startChar + safeMax)
}

export function buildNewlineOffsets(text: string): number[] {
  return buildLineIndex(text).newlineOffsets as number[]
}

export function lineAtFromOffsets(
  offsets: readonly number[],
  index: number,
  textLength: number,
): number {
  return lineAtOffset({ newlineOffsets: offsets, length: textLength }, index)
}

/** Single-pass O(n) delimiter matcher for `{}`, `()`, and `[]`, skipping strings and comments. */
export function buildDelimiterIndex(
  text: string,
  options: { hashComments?: boolean; cComments?: boolean } = {},
): DelimiterIndex {
  const braceOpens: number[] = []
  const braceClose = new Map<number, number>()
  const parenClose = new Map<number, number>()
  const bracketClose = new Map<number, number>()
  const braceStack: number[] = []
  const parenStack: number[] = []
  const bracketStack: number[] = []
  const cComments = options.cComments !== false
  const hashComments = options.hashComments === true
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (ch === '"' || ch === "'" || (ch === '`' && !hashComments)) {
      i = skipQuoted(text, i) - 1
      continue
    }
    if (cComments && ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i)
      i = nl < 0 ? text.length : nl
      continue
    }
    if (cComments && ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2)
      i = end < 0 ? text.length : end + 1
      continue
    }
    if (hashComments && ch === '#') {
      const nl = text.indexOf('\n', i)
      i = nl < 0 ? text.length : nl
      continue
    }
    if (ch === '{') {
      braceOpens.push(i)
      braceStack.push(i)
    } else if (ch === '}') {
      const open = braceStack.pop()
      if (open !== undefined) braceClose.set(open, i)
    } else if (ch === '(') {
      parenStack.push(i)
    } else if (ch === ')') {
      const open = parenStack.pop()
      if (open !== undefined) parenClose.set(open, i)
    } else if (ch === '[') {
      bracketStack.push(i)
    } else if (ch === ']') {
      const open = bracketStack.pop()
      if (open !== undefined) bracketClose.set(open, i)
    }
  }
  return { braceOpens, braceClose, parenClose, bracketClose }
}

/** First `{` index at or after `fromIndex` in O(log n). */
export function nextBraceOpen(braceOpens: readonly number[], fromIndex: number): number {
  let lo = 0
  let hi = braceOpens.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (braceOpens[mid] < fromIndex) lo = mid + 1
    else hi = mid
  }
  return lo < braceOpens.length ? braceOpens[lo] : -1
}

function skipQuoted(text: string, start: number, limit = text.length): number {
  const quote = text[start]
  const end = Math.min(limit, text.length)
  let i = start + 1
  while (i < end) {
    if (text[i] === '\\') {
      i += 2
      continue
    }
    if (text[i] === quote) return i + 1
    i += 1
  }
  return end
}

/**
 * Find the matching close delimiter, skipping strings and comments.
 * Uses O(1) lookup when a precomputed `DelimiterIndex` is provided, and caps fallback lookahead
 * at `maxScan` (default `MAX_FIND_MATCHING_SCAN_BYTES` = 4 KiB) so unclosed openers never cause
 * O(matches × fileSize) EOF scans (`R3-H-12`).
 */
export function findMatching(
  text: string,
  openIndex: number,
  options: {
    open?: string
    close?: string
    hashComments?: boolean
    comments?: boolean
    maxScan?: number
    delimiters?: DelimiterIndex
  } = {},
): number {
  const open = options.open ?? '{'
  const close = options.close ?? '}'
  if (options.delimiters) {
    if (open === '(' && close === ')') return options.delimiters.parenClose.get(openIndex) ?? -1
    if (open === '{' && close === '}') return options.delimiters.braceClose.get(openIndex) ?? -1
    if (open === '[' && close === ']') return options.delimiters.bracketClose.get(openIndex) ?? -1
  }
  const comments = options.comments !== false
  const maxScan = Math.max(1, options.maxScan ?? MAX_FIND_MATCHING_SCAN_BYTES)
  const scanEnd = Math.min(text.length, openIndex + maxScan)
  let depth = 0
  for (let i = openIndex; i < scanEnd; i += 1) {
    const ch = text[i]
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipQuoted(text, i, scanEnd) - 1
      continue
    }
    if (comments && ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i)
      i = nl < 0 || nl >= scanEnd ? scanEnd : nl
      continue
    }
    if (comments && ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2)
      i = end < 0 || end + 1 >= scanEnd ? scanEnd : end + 1
      continue
    }
    if (options.hashComments && ch === '#') {
      const nl = text.indexOf('\n', i)
      i = nl < 0 || nl >= scanEnd ? scanEnd : nl
      continue
    }
    if (ch === open) depth += 1
    else if (ch === close) {
      depth -= 1
      if (depth === 0) return i
    }
  }
  return -1
}

/** Split a comma-separated argument list at top-level depth (bounded args & quote window). */
export function splitTopLevel(text: string, start: number, end: number, separator = ','): string[] {
  const out: string[] = []
  const clampedEnd = Math.min(end, text.length)
  let depth = 0
  let last = start
  for (let i = start; i < clampedEnd; i += 1) {
    const ch = text[i]
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipQuoted(text, i, clampedEnd) - 1
      continue
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if (ch === separator && depth === 0) {
      out.push(text.slice(last, i).trim())
      last = i + 1
      if (out.length >= MAX_CALL_ARGS) return out
    }
  }
  if (out.length < MAX_CALL_ARGS) {
    const tail = text.slice(last, clampedEnd).trim()
    if (tail) out.push(tail)
  }
  return out
}

export function argsAtCall(
  text: string,
  openParenIndex: number,
  options: {
    delimiters?: DelimiterIndex
    maxSpan?: number
    consumeScanBytes?: (bytes: number) => boolean
  } = {},
): { args: string[]; closeIndex: number } {
  const maxSpan = Math.max(64, options.maxSpan ?? MAX_CALL_ARGS_SCAN_BYTES)
  const close = findMatching(text, openParenIndex, {
    open: '(',
    close: ')',
    delimiters: options.delimiters,
    maxScan: maxSpan,
  })
  if (close < 0) return { args: [], closeIndex: -1 }
  const span = close - openParenIndex
  if (span > maxSpan) return { args: [], closeIndex: close }
  if (options.consumeScanBytes && !options.consumeScanBytes(span)) {
    return { args: [], closeIndex: close }
  }
  return { args: splitTopLevel(text, openParenIndex + 1, close), closeIndex: close }
}

export function stringLiteralValue(token: string | undefined): string | null {
  if (!token) return null
  const trimmed = token.trim()
  if (trimmed.length < 2) return null
  const quote = trimmed[0]
  if (quote !== "'" && quote !== '"' && quote !== '`') return null
  const end = trimmed.length - 1
  if (trimmed[end] !== quote) return null
  for (let i = 1; i < end; i += 1) {
    const ch = trimmed[i]
    if (ch === '\\') {
      if (i + 1 >= end) return null
      i += 1
      continue
    }
    if (ch === quote) return null
  }
  const raw = trimmed.slice(1, end)
  if (quote === '`' && raw.includes('${')) return null
  return raw.replace(/\\(['"`\\])/g, '$1')
}

export function stringListValue(token: string | undefined): string[] {
  if (!token) return []
  const trimmed = token.trim()
  const single = stringLiteralValue(trimmed)
  if (single !== null) return [single]
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return splitTopLevel(trimmed, 1, trimmed.length - 1)
      .map(part => stringLiteralValue(part))
      .filter((value): value is string => value !== null)
  }
  return []
}

export const MAX_ROUTER_MOUNT_DEPTH = 12
export const MAX_ROUTER_MOUNT_STEPS = 10_000
export const MAX_MOUNTS_PER_ROUTER = 64
export const MAX_MOUNT_PATH_LENGTH = 2048
export const MAX_MOUNTED_ROUTES = 5000
export const MAX_CROSS_SERVICE_EDGES = 2000
export const MAX_RAW_ROUTES_PER_FILE = 1000
export const MAX_ROUTE_MATCH_ATTEMPTS_PER_FILE = MAX_RAW_ROUTES_PER_FILE * 4
const MAX_FIND_MATCHING_SCAN_BYTES = 4096
export const MAX_CALL_ARGS_SCAN_BYTES = 4096
export const MAX_CALL_ARG_SCAN_BYTES_PER_FILE = 256 * 1024
const MAX_CALL_ARGS = 128
export const MAX_RAW_ROUTE_BYTES_PER_FILE = 512 * 1024
export const MAX_MOUNTS_PER_FILE = 500
export const MAX_FUNCTIONS_PER_FILE = 1000
export const MAX_FUNCTION_BODY_SCAN_BYTES = 64 * 1024
export const MAX_MIDDLEWARE_PER_ROUTER = 64
export const MAX_MIDDLEWARE_PER_ROUTE = 64
const MAX_MIDDLEWARE_TOKEN_LENGTH = 128
export const MAX_SCAN_LINE_LENGTH = 4096
export const MAX_RAILS_LINES = 20_000
export const MAX_COMPOSE_LINES = 8_000
export const MAX_COMPOSE_SERVICES = 256
export const MAX_COMPOSE_HOSTS_PER_SERVICE = 32
export const MAX_COMPOSE_PREFIXES_PER_SERVICE = 32
export const MAX_COMPOSE_PORTS_PER_SERVICE = 32
export const MAX_INGRESS_RULES = 512
export const MAX_FILE_WARNINGS = 64
export const MAX_TOTAL_WARNINGS = 200
export const EMPTY_STRINGS: string[] = []

function joinPaths(prefix: string, path: string): string {
  if (
    prefix.length > MAX_MOUNT_PATH_LENGTH * 2 ||
    path.length > MAX_MOUNT_PATH_LENGTH * 2 ||
    prefix.length + path.length > MAX_MOUNT_PATH_LENGTH * 2
  ) {
    const bounded = `${prefix.slice(0, MAX_MOUNT_PATH_LENGTH)}/${path.slice(0, MAX_MOUNT_PATH_LENGTH)}`
    return normalizeRouteTemplate(bounded, {
      preserveParamNames: true,
      collapseConcreteIds: false,
    }).slice(0, MAX_MOUNT_PATH_LENGTH)
  }
  const joined = normalizeRouteTemplate(`${prefix}/${path}`, {
    preserveParamNames: true,
    collapseConcreteIds: false,
  })
  return joined.length > MAX_MOUNT_PATH_LENGTH ? joined.slice(0, MAX_MOUNT_PATH_LENGTH) : joined
}

export function joinPathsBounded(
  prefix: string,
  path: string,
  warnings?: string[],
  context?: string,
): string | null {
  if (
    prefix.length > MAX_MOUNT_PATH_LENGTH ||
    path.length > MAX_MOUNT_PATH_LENGTH ||
    prefix.length + path.length + 1 > MAX_MOUNT_PATH_LENGTH * 2
  ) {
    if (warnings && warnings.length < MAX_FILE_WARNINGS) {
      warnings.push(
        `Skipped route path exceeding ${MAX_MOUNT_PATH_LENGTH} chars${context ? ` (${context})` : ''}`,
      )
    }
    return null
  }
  const joined = normalizeRouteTemplate(`${prefix}/${path}`, {
    preserveParamNames: true,
    collapseConcreteIds: false,
  })
  if (joined.length > MAX_MOUNT_PATH_LENGTH) {
    if (warnings && warnings.length < MAX_FILE_WARNINGS) {
      warnings.push(
        `Skipped route path exceeding ${MAX_MOUNT_PATH_LENGTH} chars${context ? ` (${context})` : ''}`,
      )
    }
    return null
  }
  return joined
}

export function routeParamNames(path: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  for (const match of transportPathOf(path).matchAll(/:([A-Za-z_][A-Za-z0-9_]{0,63})/g)) {
    const param = match[1]
    if (param && !seen.has(param)) {
      seen.add(param)
      names.push(param)
      if (names.length >= 32) break
    }
  }
  return names
}

export const AUTH_GUARD_RE =
  /\b(?:auth\w*|require\w*(?:Auth|User|Login|Token|Session|Admin|Role|Permission|Tenant|Org|Scope)\w*|isAuthenticated|ensure(?:Auth|LoggedIn)\w*|verify(?:Token|Jwt|Session)\w*|passport\w*|jwt\w*|session\w*|csrf\w*|xsrf\w*|rbac|acl|permission\w*|privilege\w*|guard\w*|currentUser|getCurrentUser|get_user|getUser|principal|identity|loginRequired)\b/i
export const ADMIN_GUARD_RE =
  /\b(?:admin\w*|isAdmin|requireAdmin\w*|superuser\w*|staff\w*|role\w*|rbac|permission\w*|privilege\w*|policy\w*|hasRole|hasAuthority)/i
export const TENANT_GUARD_RE =
  /(?:tenant|organization|organisation|orgId|org_id|account|workspace|membership|ownership|ownerId|owner_id|scopeCheck|belongsTo)/i

function looksLikeGuard(name: string): boolean {
  return AUTH_GUARD_RE.test(name) || ADMIN_GUARD_RE.test(name) || TENANT_GUARD_RE.test(name)
}

export function flattenMiddlewareTokens(
  tokens: readonly string[],
  maxCount = MAX_MIDDLEWARE_PER_ROUTE,
  depth = 0,
  seen = new Set<string>(),
  out: string[] = [],
): string[] {
  if (depth > 4 || out.length >= maxCount) return out
  for (const token of tokens) {
    if (out.length >= maxCount) break
    const trimmed = token.trim()
    if (!trimmed) continue
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      if (depth < 4) {
        flattenMiddlewareTokens(
          splitTopLevel(trimmed, 1, trimmed.length - 1),
          maxCount,
          depth + 1,
          seen,
          out,
        )
      }
      continue
    }
    const probe = trimmed.slice(0, 96)
    if (/^(?:async[ \t]+)?(?:function\b|\(|[\w$, \t]{0,64}(?:\)[ \t]*)?=>)/.test(probe)) continue
    const normalized = trimmed.slice(0, MAX_MIDDLEWARE_TOKEN_LENGTH).replace(/\s+/g, ' ')
    if (!seen.has(normalized)) {
      seen.add(normalized)
      out.push(normalized)
    }
  }
  return out
}

export function guardsFromMiddleware(middleware: readonly string[]): string[] {
  if (middleware.length === 0) return EMPTY_STRINGS
  const out: string[] = []
  for (const mw of middleware) {
    if (looksLikeGuard(mw)) out.push(mw)
  }
  return out.length > 0 ? out : EMPTY_STRINGS
}

export function handlerNameFromToken(token: string): string {
  const trimmed = token.trim()
  if (/=>|\bfunction\b/.test(trimmed)) return 'anonymous'
  const direct = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)$/.exec(trimmed)
  if (direct) return direct[1]
  const identifiers = [...trimmed.matchAll(/[A-Za-z_$][\w$]*/g)].map(m => m[0])
  const keywords = new Set([
    'async',
    'await',
    'function',
    'return',
    'new',
    'const',
    'let',
    'var',
    'this',
  ])
  const filtered = identifiers.filter(name => !keywords.has(name))
  return filtered[filtered.length - 1] ?? 'anonymous'
}

export function resolveImportTarget(fromFile: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return undefined
  const base = fromFile.replaceAll('\\', '/').split('/').slice(0, -1)
  for (const segment of specifier.split('/')) {
    if (segment === '..') base.pop()
    else if (segment !== '.') base.push(segment)
  }
  return base.join('/').replace(/\.(?:[cm]?[jt]sx?|py|go|java|rb)$/, '')
}

export function inputFromSignature(signature: string): ProgramRouteInput {
  const input: ProgramRouteInput = { params: [], query: [], body: [], schemas: [] }
  const parts = splitTopLevel(signature, 0, signature.length)
  for (const part of parts) {
    const nameMatch = /(?:^|[,(\s])(?:\.\.\.)?([A-Za-z_$][\w$]*)\s*(?::|$|=)/.exec(part.trim())
    if (nameMatch) {
      if (/\bQuery\s*\(/.test(part) || /=\s*(?:None|null|undefined)/.test(part) || /=/.test(part))
        input.query.push(nameMatch[1])
      else if (
        /\bBody\s*\(/.test(part) ||
        /\b(?:dto|payload|body|input|request)\b/i.test(nameMatch[1])
      )
        input.body.push(nameMatch[1])
      else input.params.push(nameMatch[1])
    }
    const typeMatch = /:\s*([A-Z][A-Za-z0-9_]*)/.exec(part)
    if (typeMatch && !input.schemas.includes(typeMatch[1])) input.schemas.push(typeMatch[1])
    const annotationBody = /@RequestBody\s+(?:[\w<>[\],.]+\s+)?([A-Za-z_$][\w$]*)/.exec(part)
    if (annotationBody) input.body.push(annotationBody[1])
    const annotationParam =
      /@(?:PathVariable|RequestParam)\s*(?:\([^)]*\))?\s*(?:[\w<>[\],.]+\s+)?([A-Za-z_$][\w$]*)/.exec(
        part,
      )
    if (annotationParam) input.params.push(annotationParam[1])
  }
  input.params = [...new Set(input.params)]
  input.query = [...new Set(input.query.filter(x => !input.params.includes(x)))]
  input.body = [...new Set(input.body.filter(x => !input.params.includes(x)))]
  return input
}

export const CALL_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'function',
  'typeof',
  'new',
  'await',
  'async',
  'with',
  'match',
  'else',
  'do',
  'try',
  'case',
  'throw',
  'delete',
  'void',
  'in',
  'of',
  'yield',
  'print',
  'super',
  'this',
  'self',
  'lambda',
  'def',
  'end',
  'begin',
  'rescue',
  'ensure',
])

export function maskCode(body: string, hashComments: boolean): string {
  let out = ''
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = skipQuoted(body, i)
      out +=
        ch + ' '.repeat(Math.max(0, end - i - 2)) + (end - 1 < body.length ? body[end - 1] : ch)
      i = end - 1
      continue
    }
    if (ch === '/' && body[i + 1] === '/') {
      const nl = body.indexOf('\n', i)
      const end = nl < 0 ? body.length : nl
      out += ' '.repeat(end - i)
      i = end - 1
      continue
    }
    if (ch === '/' && body[i + 1] === '*') {
      const end = body.indexOf('*/', i + 2)
      const stop = end < 0 ? body.length : end + 2
      out += body.slice(i, stop).replace(/[^\n]/g, ' ')
      i = stop - 1
      continue
    }
    if (hashComments && ch === '#') {
      const nl = body.indexOf('\n', i)
      const end = nl < 0 ? body.length : nl
      out += ' '.repeat(end - i)
      i = end - 1
      continue
    }
    out += ch
  }
  return out
}

export function collectCalls(maskedBody: string): string[] {
  const bounded =
    maskedBody.length > MAX_FUNCTION_BODY_SCAN_BYTES
      ? maskedBody.slice(0, MAX_FUNCTION_BODY_SCAN_BYTES)
      : maskedBody
  const calls: string[] = []
  const seen = new Set<string>()
  for (const match of bounded.matchAll(/(?<![\w$])([A-Za-z_$][\w$]{0,127})[ \t\r\n]{0,16}\(/g)) {
    const name = match[1]
    if (!name || CALL_KEYWORDS.has(name) || seen.has(name)) continue
    seen.add(name)
    calls.push(name)
    if (calls.length >= 256) break
  }
  return calls
}

const SINK_PATTERNS: readonly SinkPattern[] = [
  {
    kind: 'db_query',
    re: /(?:\.[ \t]{0,8}(?:query|execute|raw|exec|prepare)|queryRaw|executeRaw|createQuery|createNativeQuery|findBySql|whereRaw|sequelize\.query|knex\.raw)[ \t]{0,8}\(/i,
  },
  {
    kind: 'db_query',
    re: /\b(?:select[ \t]+[^\r\n]{1,200}?[ \t]+from[ \t]+|insert[ \t]+into[ \t]+|update[ \t]+\w{1,64}[ \t]+set[ \t]+|delete[ \t]+from[ \t]+)/i,
  },
  {
    kind: 'outbound_fetch',
    re: /\b(?:fetch|axios(?:\.[A-Za-z]{1,16})?|got|superagent|http\.(?:get|request)|https\.(?:get|request)|requests\.(?:get|post|put|delete|request)|urllib\.request|session\.(?:get|post)|RestTemplate|WebClient|http\.(?:Get|Post)|NewRequest)[ \t]{0,8}\(/,
  },
  {
    kind: 'template',
    re: /\b(?:render|render_template|renderTemplate|renderToString|ejs\.render|pug\.render|TemplateEngine|processTemplate|res\.render|sendFile)[ \t]{0,8}\(/,
  },
  {
    kind: 'file',
    re: /\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|FileInputStream|Files\.(?:read|write|newInputStream)|os\.(?:Open|ReadFile|WriteFile)|fs\.(?:read|write))\b/,
  },
  {
    kind: 'command',
    re: /\b(?:exec|execSync|spawn|spawnSync|execFile|child_process|Runtime\.getRuntime|ProcessBuilder|os\.system|subprocess\.(?:run|call|Popen)|Open3|system)[ \t]{0,8}\(/,
  },
  {
    kind: 'redirect',
    re: /\b(?:redirect|res\.redirect|location\.href|sendRedirect|Redirect)[ \t]{0,8}\(/,
  },
]

export function detectSinks(body: string): Array<{ kind: ProgramSinkKind; index: number }> {
  const hits: Array<{ kind: ProgramSinkKind; index: number }> = []
  const seenKinds = new Set<ProgramSinkKind>()
  for (const pattern of SINK_PATTERNS) {
    const match = pattern.re.exec(body)
    if (!match || seenKinds.has(pattern.kind)) continue
    seenKinds.add(pattern.kind)
    hits.push({ kind: pattern.kind, index: match.index })
  }
  return hits
}

export const JS_METHOD_MODIFIERS = new Set([
  'public',
  'private',
  'protected',
  'static',
  'async',
  'readonly',
])
const JAVA_VISIBILITY_MODIFIERS = new Set(['public', 'protected', 'private'])

export function isJsIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36
}

export function isJsIdentPart(code: number): boolean {
  return isJsIdentStart(code) || (code >= 48 && code <= 57)
}

function isJavaIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95
}

function isJavaIdentPart(code: number): boolean {
  return isJavaIdentStart(code) || (code >= 48 && code <= 57)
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

export function isWsChar(code: number): boolean {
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

export function valueOrFallback(value: string): ProgramRouteInput {
  return {
    params: routeParamNames(value),
    query: EMPTY_STRINGS,
    body: EMPTY_STRINGS,
    schemas: EMPTY_STRINGS,
  }
}

const DECORATOR_GUARD_NAMES = new Set([
  'UseGuards',
  'Roles',
  'Permissions',
  'PreAuthorize',
  'Secured',
  'RolesAllowed',
  'Authorize',
])

/** Strictly linear O(n) decorator guard extractor (replaces nested-quantifier regex). */
export function decoratorGuards(text: string): string[] {
  const guards: string[] = []
  const seen = new Set<string>()
  const len = Math.min(text.length, 8192)
  let pos = 0
  while (pos < len && guards.length < MAX_MIDDLEWARE_PER_ROUTE) {
    const at = text.indexOf('@', pos)
    if (at < 0 || at >= len) break
    let nameEnd = at + 1
    while (nameEnd < len && isJavaIdentPart(text.charCodeAt(nameEnd))) nameEnd += 1
    const name = text.slice(at + 1, nameEnd)
    pos = nameEnd
    if (!DECORATOR_GUARD_NAMES.has(name)) continue
    let p = nameEnd
    while (p < len && (text.charCodeAt(p) === 32 || text.charCodeAt(p) === 9)) p += 1
    if (p >= len || text.charCodeAt(p) !== 40) continue
    const close = findMatching(text, p, { open: '(', close: ')', maxScan: 512 })
    if (close < 0 || close - p > 512) {
      pos = p + 1
      continue
    }
    const inner = text
      .slice(p + 1, close)
      .replace(/\s+/g, '')
      .slice(0, MAX_MIDDLEWARE_TOKEN_LENGTH)
    const formatted = `${name}(${inner})`
    if (!seen.has(formatted)) {
      seen.add(formatted)
      guards.push(formatted)
    }
    pos = close + 1
  }
  return guards
}

// ============================================================================
// Mount resolution + graph assembly
// ============================================================================

export function mergeBoundedUnique(
  base: readonly string[],
  extra: readonly string[],
  max = MAX_MIDDLEWARE_PER_ROUTE,
): string[] {
  if (extra.length === 0) return base as string[]
  if (base.length === 0) {
    if (extra.length <= max) return extra as string[]
    return extra.slice(0, max)
  }
  const seen = new Set<string>(base)
  const out: string[] = [...base]
  for (const item of extra) {
    if (out.length >= max) break
    if (!seen.has(item)) {
      seen.add(item)
      out.push(item)
    }
  }
  return out
}
