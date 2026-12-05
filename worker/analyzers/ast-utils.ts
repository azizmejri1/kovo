/**
 * Shared parser plumbing for the offline analyzers: secret masking, bounded SWC/Acorn JS/TS parsing,
 * iterative AST walking, and literal/line-offset helpers.
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)

// ============================================================================
// Secret Masking Helper (self-contained so host & worker share protection)
// ============================================================================

function maskToken(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return '[masked]'
  if (trimmed.length <= 10) return `[masked:${trimmed.length}]`
  return `${trimmed.slice(0, 4)}…[masked:${trimmed.length}]…${trimmed.slice(-4)}`
}

const MAX_JS_AST_NESTING_DEPTH = 512
const MAX_JS_AST_WALK_NODES = 120_000
export const MAX_JS_HARVEST_REGEX_BYTES = 512 * 1024

const ANALYZER_SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[^\n]{0,256}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,256}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,256}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,256}\b/g,
  /(?<![A-Za-z0-9_-])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,256}(?![A-Za-z0-9-])/g,
  /(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{16,128}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{8,1024}(?![A-Za-z0-9_-])/g,
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{10,128}/g,
]

export function maskSecretsInText(input: string): string {
  if (!input) return input
  let out = input
  for (const re of ANALYZER_SECRET_PATTERNS) {
    out = out.replace(re, match =>
      match.startsWith('-----BEGIN') ? '[masked:private-key]' : maskToken(match),
    )
  }
  out = out.replace(
    /(\b(?:SERVICE_ROLE_KEY|SUPABASE_SERVICE_ROLE|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL|POSTGRES_URL|JWT_SECRET|NEXTAUTH_SECRET|API_KEY|API_SECRET|SECRET_KEY|PRIVATE_KEY|STRIPE_SECRET|WEBHOOK_SECRET)[ \t]{0,16}[:=][ \t]{0,16}["'`])([^"'`\r\n]{6,256})(["'`])/gi,
    (_m, pre: string, val: string, q: string) => `${pre}${maskToken(val)}${q}`,
  )
  return out
}

export function uniq(items: string[], limit = 200): string[] {
  return [...new Set(items.filter(Boolean))].slice(0, limit)
}

// ============================================================================
// Optional Synchronous AST Parsers (@swc/core -> acorn -> typescript -> null)
// ============================================================================

export interface SwcSpan {
  start?: number
  end?: number
}
interface SwcModule {
  type: string
  body?: unknown[]
  span?: SwcSpan
}

interface SwcModuleApi {
  parseSync: (code: string, opts: Record<string, unknown>) => SwcModule
}

interface AcornApi {
  parse: (code: string, opts: Record<string, unknown>) => unknown
}

let cachedSwc: SwcModuleApi | null | undefined
let cachedAcorn: AcornApi | null | undefined

function loadSwc(): SwcModuleApi | null {
  if (cachedSwc !== undefined) return cachedSwc
  try {
    const mod = require('@swc/core') as SwcModuleApi
    cachedSwc = typeof mod?.parseSync === 'function' ? mod : null
  } catch {
    cachedSwc = null
  }
  return cachedSwc
}

function loadAcorn(): AcornApi | null {
  if (cachedAcorn !== undefined) return cachedAcorn
  try {
    const mod = require('acorn') as AcornApi
    cachedAcorn = typeof mod?.parse === 'function' ? mod : null
  } catch {
    cachedAcorn = null
  }
  return cachedAcorn
}

export type AstParserKind = 'swc' | 'acorn' | 'regex'

/**
 * Strictly O(n) single-pass nesting-depth pre-scan guarding native `@swc/core` `parseSync`
 * and Acorn against stack-overflow SIGSEGV / RangeError on deeply nested untrusted JS.
 * Tracks delimiter nesting both outside strings and inside any single unclosed quote so
 * regex literals containing quotes (e.g. `/'/`) cannot blind the guard.
 */
export function exceedsJsAstNestingDepth(
  content: string,
  maxDepth = MAX_JS_AST_NESTING_DEPTH,
): boolean {
  let depth = 0
  let angleDepth = 0
  let jsxDepth = 0
  let unaryRun = 0
  let exprOpChain = 0
  let inQuoteDepth = 0
  let quote = 0
  const len = content.length
  const isIdentLike = (c: number): boolean =>
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 36
  const isTagStart = (c: number): boolean =>
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c === 62

  for (let i = 0; i < len; i += 1) {
    const ch = content.charCodeAt(i)
    if (quote !== 0) {
      if (ch === 92) {
        // '\\'
        i += 1
        continue
      }
      if (ch === quote || (quote !== 96 && (ch === 10 || ch === 13))) {
        quote = 0
        inQuoteDepth = 0
        continue
      }
      if (ch === 40 || ch === 91 || ch === 123) {
        // ( [ {
        inQuoteDepth += 1
        if (depth + inQuoteDepth > maxDepth) return true
      } else if (ch === 41 || ch === 93 || ch === 125) {
        // ) ] }
        if (inQuoteDepth > 0) inQuoteDepth -= 1
      }
      continue
    }
    if (ch === 47) {
      // '/'
      const next = i + 1 < len ? content.charCodeAt(i + 1) : 0
      if (next === 47) {
        // '//'
        const nl = content.indexOf('\n', i + 2)
        if (nl < 0) break
        i = nl
        continue
      }
      if (next === 42) {
        // '/*'
        const end = content.indexOf('*/', i + 2)
        if (end < 0) break
        i = end + 1
        continue
      }
      if (next === 62) {
        // '/>' self-closing JSX
        if (jsxDepth > 0) jsxDepth -= 1
        if (angleDepth > 0) angleDepth -= 1
        i += 1
        unaryRun = 0
        continue
      }
    }
    if (ch === 34 || ch === 39 || ch === 96) {
      // " ' `
      quote = ch
      inQuoteDepth = 0
      unaryRun = 0
      continue
    }
    if (ch === 59 || ch === 44) {
      // ';' or ','
      unaryRun = 0
      exprOpChain = 0
      continue
    }
    if (ch === 33 || ch === 126 || ch === 43 || ch === 45) {
      // ! ~ + -
      unaryRun += 1
      exprOpChain += 1
      if (unaryRun > maxDepth || exprOpChain > maxDepth) return true
      continue
    }
    if (
      ch === 42 ||
      ch === 37 ||
      ch === 38 ||
      ch === 124 ||
      ch === 94 ||
      ch === 63 ||
      ch === 61 ||
      ch === 46
    ) {
      // * % & | ^ ? = . (recursive binary/ternary/assignment/member chains in SWC)
      unaryRun = 0
      exprOpChain += 1
      if (exprOpChain > maxDepth) return true
      continue
    }
    if (ch !== 32 && ch !== 9 && ch !== 10 && ch !== 13) {
      unaryRun = 0
    }
    if (ch === 40 || ch === 91 || ch === 123) {
      // ( [ {
      if (ch === 123) exprOpChain = 0
      depth += 1
      if (depth > maxDepth) return true
    } else if (ch === 41 || ch === 93 || ch === 125) {
      // ) ] }
      if (ch === 125) exprOpChain = 0
      if (depth > 0) depth -= 1
    } else if (ch === 60) {
      // '<'
      const next = i + 1 < len ? content.charCodeAt(i + 1) : 0
      if (next === 47) {
        // '</' closing JSX tag
        if (jsxDepth > 0) jsxDepth -= 1
        i += 1
      } else if (isTagStart(next)) {
        angleDepth += 1
        if (angleDepth > maxDepth) return true
        const prev = i > 0 ? content.charCodeAt(i - 1) : 0
        if (!isIdentLike(prev)) {
          jsxDepth += 1
          if (jsxDepth > maxDepth) return true
        }
      }
    } else if (ch === 62) {
      // '>'
      if (angleDepth > 0) angleDepth -= 1
    }
  }
  return false
}

export function parseJsTsAst(content: string): { ast: unknown; kind: AstParserKind } {
  // Skip AST parsing on massive (> 2 MiB), HTML-only, or deeply nested (> 512) documents
  if (
    content.length > 2 * 1024 * 1024 ||
    /^\s*<!doctype\s+html|^\s*<html/i.test(content.slice(0, 256)) ||
    exceedsJsAstNestingDepth(content, MAX_JS_AST_NESTING_DEPTH)
  ) {
    return { ast: null, kind: 'regex' }
  }
  const swc = loadSwc()
  if (swc) {
    try {
      const ast = swc.parseSync(content, {
        syntax: 'typescript',
        tsx: true,
        decorators: true,
        dynamicImport: true,
        target: 'es2022',
      })
      return { ast, kind: 'swc' }
    } catch {
      try {
        const ast = swc.parseSync(content, {
          syntax: 'ecmascript',
          jsx: true,
          dynamicImport: true,
          target: 'es2022',
        })
        return { ast, kind: 'swc' }
      } catch {
        // try acorn next
      }
    }
  }
  const acorn = loadAcorn()
  if (acorn) {
    try {
      const ast = acorn.parse(content, {
        ecmaVersion: 'latest',
        sourceType: 'module',
        allowReturnOutsideFunction: true,
        allowImportExportEverywhere: true,
        locations: true,
      })
      return { ast, kind: 'acorn' }
    } catch {
      try {
        const ast = acorn.parse(content, {
          ecmaVersion: 'latest',
          sourceType: 'script',
          allowReturnOutsideFunction: true,
          locations: true,
        })
        return { ast, kind: 'acorn' }
      } catch {
        // malformed JS -> regex fallback
      }
    }
  }
  return { ast: null, kind: 'regex' }
}

// ============================================================================
// Generic AST Walking & Expression Resolution Utilities (handles SWC & Acorn)
// ============================================================================

export type AstNode = Record<string, unknown>

export function isAstNode(v: unknown): v is AstNode {
  return Boolean(
    v && typeof v === 'object' && !Array.isArray(v) && typeof (v as AstNode).type === 'string',
  )
}

const AST_EXIT_SENTINEL = Symbol('ast_exit')

/**
 * Iterative pre-order AST walker with explicit node-budget cap (`R2-H-23`).
 * Maintains exact `ancestors` semantics without call-stack recursion.
 */
export function walkAst(
  root: unknown,
  visit: (n: AstNode, ancestors: AstNode[]) => void,
  initialAncestors: AstNode[] = [],
  maxNodes = MAX_JS_AST_WALK_NODES,
): void {
  if (!root || typeof root !== 'object') return
  const ancestors = initialAncestors.slice()
  const stack: unknown[] = [root]
  let visited = 0

  while (stack.length > 0) {
    const item = stack.pop()
    if (item === AST_EXIT_SENTINEL) {
      ancestors.pop()
      continue
    }
    if (!item || typeof item !== 'object') continue
    if (Array.isArray(item)) {
      for (let i = item.length - 1; i >= 0; i -= 1) {
        const el = item[i]
        if (el && typeof el === 'object') stack.push(el)
      }
      continue
    }
    visited += 1
    if (visited > maxNodes) break
    const rec = item as AstNode
    if (typeof rec.type === 'string') {
      visit(rec, ancestors)
      ancestors.push(rec)
      stack.push(AST_EXIT_SENTINEL)
      const keys = Object.keys(rec)
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const k = keys[i]
        if (k === 'span' || k === 'loc' || k === 'type') continue
        const v = rec[k]
        if (v && typeof v === 'object') stack.push(v)
      }
    } else {
      const keys = Object.keys(rec)
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const v = rec[keys[i]]
        if (v && typeof v === 'object') stack.push(v)
      }
    }
  }
}

export function getPropName(node: unknown): string | null {
  if (!isAstNode(node)) return null
  if (node.type === 'Identifier' && typeof node.value === 'string') return node.value // SWC
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name // Acorn
  if (node.type === 'StringLiteral' && typeof node.value === 'string') return node.value
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value
  return null
}

export function getCalleeParts(callee: unknown): string[] {
  const reversed: string[] = []
  let cur: unknown = callee
  let steps = 0
  while (isAstNode(cur) && steps < 64) {
    steps += 1
    if (cur.type === 'Identifier') {
      const n = getPropName(cur)
      if (n) reversed.push(n)
      break
    }
    if (cur.type === 'MemberExpression') {
      const prop = getPropName(cur.property)
      if (prop) reversed.push(prop)
      cur = cur.object
      continue
    }
    if (cur.type === 'ChainExpression' && cur.expression) {
      cur = cur.expression
      continue
    }
    break
  }
  return reversed.reverse()
}

function unwrapExpr(node: unknown): unknown {
  let cur: unknown = node
  let steps = 0
  while (isAstNode(cur) && steps < 64) {
    steps += 1
    if (
      cur.type === 'ParenthesisExpression' ||
      cur.type === 'ChainExpression' ||
      cur.type === 'TsAsExpression' ||
      cur.type === 'TsTypeAssertion' ||
      cur.type === 'TsNonNullExpression'
    ) {
      cur = cur.expression
      continue
    }
    break
  }
  return cur
}

export function resolveStringValue(
  rawNode: unknown,
  envConsts?: Map<string, string>,
  depth = 0,
): string | null {
  if (depth > 6) return null
  const node = unwrapExpr(rawNode)
  if (!isAstNode(node)) return null
  if (node.type === 'StringLiteral' && typeof node.value === 'string') return node.value
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value
  if (node.type === 'Identifier') {
    const name = getPropName(node)
    if (name && envConsts?.has(name)) return envConsts.get(name)!
    return null
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = resolveStringValue(node.left, envConsts, depth + 1)
    const right = resolveStringValue(node.right, envConsts, depth + 1)
    if (left !== null && right !== null) return left + right
    if (left !== null && isAstNode(node.right)) return left + ':param'
    return null
  }
  if (node.type === 'TemplateLiteral' && Array.isArray(node.quasis)) {
    const quasis = node.quasis as AstNode[]
    const exprs = Array.isArray(node.expressions) ? node.expressions : []
    let out = ''
    for (let i = 0; i < quasis.length; i += 1) {
      const q = quasis[i]
      const raw =
        typeof q.cooked === 'string'
          ? q.cooked
          : typeof q.raw === 'string'
            ? q.raw
            : isAstNode(q.value) && typeof q.value.cooked === 'string'
              ? q.value.cooked
              : isAstNode(q.value) && typeof q.value.raw === 'string'
                ? q.value.raw
                : ''
      out += raw
      if (i < exprs.length) {
        const resolved = resolveStringValue(exprs[i], envConsts, depth + 1)
        out += resolved !== null ? resolved : ':param'
      }
    }
    return out
  }
  return null
}

export function getCallArgs(node: AstNode): unknown[] {
  if (!Array.isArray(node.arguments)) return []
  return node.arguments.map(a =>
    a && typeof a === 'object' && (a as AstNode).expression !== undefined
      ? (a as AstNode).expression
      : a,
  )
}

export function getObjectProps(objNode: unknown): Array<{ key: string; value: unknown }> {
  const unwrapped = unwrapExpr(objNode)
  if (
    !isAstNode(unwrapped) ||
    unwrapped.type !== 'ObjectExpression' ||
    !Array.isArray(unwrapped.properties)
  ) {
    return []
  }
  const out: Array<{ key: string; value: unknown }> = []
  for (const prop of unwrapped.properties) {
    if (!isAstNode(prop)) continue
    if (prop.type === 'KeyValueProperty' || prop.type === 'Property') {
      const key = getPropName(prop.key)
      if (key) out.push({ key, value: prop.value })
    } else if (prop.type === 'Identifier') {
      const key = getPropName(prop)
      if (key) out.push({ key, value: prop })
    }
  }
  return out
}

export function extractBodyKeysFromExpr(expr: unknown, depth = 0): string[] {
  if (depth > 6) return []
  const unwrapped = unwrapExpr(expr)
  if (!isAstNode(unwrapped)) return []
  if (unwrapped.type === 'ObjectExpression') {
    return getObjectProps(unwrapped)
      .map(p => p.key)
      .slice(0, 30)
  }
  if (unwrapped.type === 'CallExpression') {
    const parts = getCalleeParts(unwrapped.callee)
    if (parts.join('.') === 'JSON.stringify') {
      const first = getCallArgs(unwrapped)[0]
      return extractBodyKeysFromExpr(first, depth + 1)
    }
  }
  if (unwrapped.type === 'NewExpression') {
    const parts = getCalleeParts(unwrapped.callee)
    if (parts[0] === 'URLSearchParams' || parts[0] === 'FormData') {
      const first = getCallArgs(unwrapped)[0]
      return extractBodyKeysFromExpr(first, depth + 1)
    }
  }
  return []
}

export function extractJsxStringAttr(attr: unknown): string | null {
  if (!isAstNode(attr)) return null
  if (attr.type === 'StringLiteral' && typeof attr.value === 'string') return attr.value
  if (attr.type === 'Literal' && typeof attr.value === 'string') return attr.value
  if (attr.type === 'JSXExpressionContainer' && attr.expression) {
    return resolveStringValue(attr.expression)
  }
  return null
}

export function buildLineOffsets(content: string): number[] {
  const offsets: number[] = []
  let idx = content.indexOf('\n')
  while (idx !== -1) {
    offsets.push(idx)
    idx = content.indexOf('\n', idx + 1)
  }
  return offsets
}

export function lineNumberAtOffset(
  content: string,
  offset?: number,
  lineOffsets?: readonly number[],
): number | undefined {
  if (typeof offset !== 'number' || offset < 0) return undefined
  const end = Math.min(offset, content.length)
  if (lineOffsets) {
    let lo = 0
    let hi = lineOffsets.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (lineOffsets[mid] < end) lo = mid + 1
      else hi = mid
    }
    return lo + 1
  }
  let line = 1
  for (let i = 0; i < end; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1
  }
  return line
}

export function nodeLine(
  node: AstNode,
  content: string,
  lineOffsets?: readonly number[],
): number | undefined {
  const loc = node.loc as { start?: { line?: number } } | undefined
  if (typeof loc?.start?.line === 'number') return loc.start.line
  const span = node.span as SwcSpan | undefined
  if (typeof span?.start === 'number') return lineNumberAtOffset(content, span.start, lineOffsets)
  return undefined
}

export function subtreeHasOriginCheck(fnNode: unknown): boolean {
  let hasOriginAccess = false
  walkAst(fnNode, n => {
    if (hasOriginAccess) return
    if (n.type === 'MemberExpression') {
      const prop = getPropName(n.property)
      if (prop === 'origin') hasOriginAccess = true
    } else if (n.type === 'Identifier') {
      const name = getPropName(n)
      if (name === 'allowedOrigins' || name === 'trustedOrigin') hasOriginAccess = true
    }
  })
  return hasOriginAccess
}

export function parseGraphqlDocText(raw: string): {
  kind: 'query' | 'mutation' | 'subscription' | 'fragment'
  name: string
  fields: string[]
  preview: string
} | null {
  const m = raw.match(/\b(query|mutation|subscription|fragment)\s+([A-Za-z0-9_]{1,64})/)
  if (!m) return null
  const kind = m[1] as 'query' | 'mutation' | 'subscription' | 'fragment'
  const name = m[2]
  const bodyStart = raw.indexOf('{', m.index ?? 0)
  const fields: string[] = []
  if (bodyStart >= 0) {
    const snippet = raw.slice(bodyStart + 1, bodyStart + 400)
    for (const fm of snippet.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]{1,40})\s*(?:\(|\{|$)/g)) {
      if (!fields.includes(fm[1]) && fields.length < 12) fields.push(fm[1])
    }
  }
  return {
    kind,
    name,
    fields,
    preview: maskSecretsInText(raw.replace(/\s+/g, ' ').trim().slice(0, 180)),
  }
}

/** Linear-time `<script id="__NEXT_DATA__">...</script>` body extraction (zero regex backtracking). */
export function extractNextDataScriptBody(content: string): string | null {
  let searchFrom = 0
  while (searchFrom < content.length) {
    const markerIdx = content.indexOf('__NEXT_DATA__', searchFrom)
    if (markerIdx < 0) return null
    searchFrom = markerIdx + 13
    const lookbackStart = Math.max(0, markerIdx - 256)
    const before = content.slice(lookbackStart, markerIdx)
    const lowerBefore = before.toLowerCase()
    const scriptRel = lowerBefore.lastIndexOf('<script')
    if (scriptRel < 0) continue
    // Ensure there is no closing '>' between '<script' and '__NEXT_DATA__'.
    if (before.indexOf('>', scriptRel) >= 0) continue
    const attrStart = lookbackStart + scriptRel
    const openEnd = content.indexOf('>', markerIdx)
    if (openEnd < 0 || openEnd - attrStart > 512) continue
    const openTag = content.slice(attrStart, openEnd + 1)
    if (!/\bid[ \t]{0,8}=[ \t]{0,8}["']__NEXT_DATA__["']/i.test(openTag)) continue
    const bodyStart = openEnd + 1
    const bodyLimit = Math.min(content.length, bodyStart + MAX_JS_HARVEST_REGEX_BYTES)
    const bodyWindow = content.slice(bodyStart, bodyLimit)
    const closeRel = bodyWindow.toLowerCase().indexOf('</script>')
    if (closeRel < 0) return null
    return bodyWindow.slice(0, closeRel)
  }
  return null
}
