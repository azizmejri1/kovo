/**
 * GraphQL endpoint matching, document tokenizer and strict read-only operation classifier, plus APQ extension helpers.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import { createHash } from 'node:crypto'
import { ABSOLUTE_URL_RE, canonicalPathAndQuery, normalizeScopeOrigin } from './policy-origins.ts'
import { scanJsonNumberEnd } from './policy-text-scan.ts'

// kovo-cap: physical:GRAPHQL_BODY_PARSE_DOS_GUARD — attacker-controlled GraphQL body length tokenized per request.
export const MAX_GRAPHQL_READONLY_BODY_CHARS = 64 * 1024
const MAX_GRAPHQL_NESTING_DEPTH = 24
export const graphqlEnvelopeKeys = new Set(['query', 'operationName', 'variables', 'extensions'])

/**
 * Legacy fallback GraphQL mount paths when a caller has not configured `confirmedGraphqlEndpoints`:
 * ONLY top-level or standard API versioned GraphQL mounts (`/graphql`, `/api/graphql`,
 * `/v1/graphql`, `/api/v1/graphql`), NEVER arbitrary REST resource routes whose parameter happens
 * to equal `"graphql"` (e.g. `/api/users/graphql` or `/items/graphql`).
 */
const CANONICAL_GRAPHQL_MOUNT_RE = /^\/(?:(?:api\/)?(?:v\d+\/)?)?graphql$/i

export function isGraphqlEndpointPath(pathAndQuery: string): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return false
  const pathname = canonical.split('?', 1)[0]!
  const segments = pathname.split('/').filter(Boolean)
  if (segments.length === 0) return false
  if (segments.some(seg => seg === '.' || seg === '..')) return false
  return CANONICAL_GRAPHQL_MOUNT_RE.test(pathname)
}

/**
 * Exact match against host-confirmed GraphQL endpoints (`H-3`).
 * Entries may be canonical pathnames (`/graphql`, `/api/v2/gql`) or full URLs
 * (`https://app.example/graphql`, which additionally bind the origin).
 */
export function matchesConfirmedGraphqlEndpoint(
  pathAndQuery: string,
  confirmedEndpoints: readonly string[],
  origin?: string,
): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return false
  const reqPathname = canonical.split('?', 1)[0]!.toLowerCase().replace(/\/+$/, '') || '/'
  const reqOrigin = origin ? normalizeScopeOrigin(origin) : null

  for (const rawEntry of confirmedEndpoints) {
    const entry = (rawEntry ?? '').trim()
    if (!entry) continue
    if (ABSOLUTE_URL_RE.test(entry)) {
      try {
        const parsed = new URL(entry)
        const entryOrigin = normalizeScopeOrigin(parsed.origin)
        const entryCanon = canonicalPathAndQuery(`${parsed.pathname}${parsed.search}`)
        if (!entryOrigin || entryCanon === null) continue
        if (reqOrigin && entryOrigin !== reqOrigin) continue
        const entryPathname = entryCanon.split('?', 1)[0]!.toLowerCase().replace(/\/+$/, '') || '/'
        if (entryPathname === reqPathname) return true
      } catch {
        continue
      }
    } else {
      const entryCanon = canonicalPathAndQuery(entry)
      if (entryCanon === null) continue
      const entryPathname = entryCanon.split('?', 1)[0]!.toLowerCase().replace(/\/+$/, '') || '/'
      if (entryPathname === reqPathname) return true
    }
  }
  return false
}

type GraphqlTokenKind = 'name' | 'punct' | 'spread' | 'string' | 'number'
interface GraphqlToken {
  kind: GraphqlTokenKind
  value: string
}

function tokenizeGraphqlDocument(source: string): GraphqlToken[] | undefined {
  const tokens: GraphqlToken[] = []
  let i = 0
  const n = source.length
  while (i < n) {
    const ch = source[i]!
    const code = source.charCodeAt(i)
    // Whitespace, BOM, and insignificant commas
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ',' || code === 0xfeff) {
      i += 1
      continue
    }
    // Line comment
    if (ch === '#') {
      while (i < n && source[i] !== '\n' && source[i] !== '\r') i += 1
      continue
    }
    // Spread `...`
    if (ch === '.') {
      if (source.startsWith('...', i)) {
        tokens.push({ kind: 'spread', value: '...' })
        i += 3
        continue
      }
      return undefined
    }
    // Punctuators
    if ('!$&():=@[]{|}'.includes(ch)) {
      tokens.push({ kind: 'punct', value: ch })
      i += 1
      continue
    }
    // Block string `"""..."""` or single-line string `"..."`
    if (ch === '"') {
      if (source.startsWith('"""', i)) {
        i += 3
        let closed = false
        while (i < n) {
          if (source.startsWith('\\"""', i)) {
            i += 4
            continue
          }
          if (source.startsWith('"""', i)) {
            i += 3
            closed = true
            break
          }
          i += 1
        }
        if (!closed) return undefined
        tokens.push({ kind: 'string', value: '' })
        continue
      }
      i += 1
      let closed = false
      while (i < n) {
        const c = source[i]!
        const cc = source.charCodeAt(i)
        if (c === '\n' || c === '\r' || cc < 0x20) return undefined
        if (c === '\\') {
          i += 1
          if (i >= n) return undefined
          const esc = source[i]!
          if (esc === 'u') {
            if (i + 4 >= n) return undefined
            for (let k = 1; k <= 4; k += 1) {
              if (!/[0-9a-fA-F]/.test(source[i + k]!)) return undefined
            }
            i += 5
          } else if ('"\\/bfnrt'.includes(esc)) {
            i += 1
          } else {
            return undefined
          }
          continue
        }
        if (c === '"') {
          i += 1
          closed = true
          break
        }
        i += 1
      }
      if (!closed) return undefined
      tokens.push({ kind: 'string', value: '' })
      continue
    }
    // IntValue / FloatValue
    if (ch === '-' || (code >= 0x30 && code <= 0x39)) {
      const numEnd = scanJsonNumberEnd(source, i)
      if (numEnd < 0) return undefined
      const rawNum = source.slice(i, numEnd)
      i = numEnd
      // Reject numbers immediately followed by a NameStart character (GraphQL spec)
      if (i < n && /[_A-Za-z.]/.test(source[i]!)) return undefined
      tokens.push({ kind: 'number', value: rawNum })
      continue
    }
    // Name
    if (/[_A-Za-z]/.test(ch)) {
      let j = i + 1
      while (j < n && /[_0-9A-Za-z]/.test(source[j]!)) j += 1
      tokens.push({ kind: 'name', value: source.slice(i, j) })
      i = j
      continue
    }
    return undefined
  }
  return tokens
}

/**
 * Strict GraphQL executable document parser for read-only verification:
 *  - Accepts ONLY a single read-only `query` operation (explicit `query` or shorthand `{ ... }`)
 *    plus zero or more `fragment` definitions.
 *  - Rejects `mutation`, `subscription`, SDL definitions, multi-operation documents, field aliases
 *    (`alias: field`), malformed syntax, and mismatched `operationName`.
 */
export function isStrictReadOnlyGraphqlDocument(
  source: string,
  expectedOperationName?: string | null,
): boolean {
  const trimmed = source.trim()
  if (!trimmed || trimmed.length > MAX_GRAPHQL_READONLY_BODY_CHARS) return false
  const tokens = tokenizeGraphqlDocument(trimmed)
  if (!tokens || tokens.length === 0) return false

  let pos = 0
  const peek = (offset = 0): GraphqlToken | undefined => tokens[pos + offset]
  const eatPunct = (value: string): boolean => {
    const tok = peek()
    if (tok?.kind === 'punct' && tok.value === value) {
      pos += 1
      return true
    }
    return false
  }
  const eatName = (): string | undefined => {
    const tok = peek()
    if (tok?.kind === 'name') {
      pos += 1
      return tok.value
    }
    return undefined
  }

  const definedFragments = new Set<string>()
  const usedFragments = new Set<string>()

  const parseType = (depth: number): boolean => {
    if (depth > MAX_GRAPHQL_NESTING_DEPTH) return false
    if (eatPunct('[')) {
      if (!parseType(depth + 1)) return false
      if (!eatPunct(']')) return false
    } else if (!eatName()) {
      return false
    }
    eatPunct('!')
    return true
  }

  const parseValue = (depth: number, isConst: boolean): boolean => {
    if (depth > MAX_GRAPHQL_NESTING_DEPTH) return false
    const tok = peek()
    if (!tok) return false
    if (tok.kind === 'punct' && tok.value === '$') {
      if (isConst) return false
      pos += 1
      return eatName() !== undefined
    }
    if (tok.kind === 'number' || tok.kind === 'string') {
      pos += 1
      return true
    }
    if (tok.kind === 'name') {
      pos += 1
      return true
    }
    if (eatPunct('[')) {
      while (peek() && !(peek()!.kind === 'punct' && peek()!.value === ']')) {
        if (!parseValue(depth + 1, isConst)) return false
      }
      return eatPunct(']')
    }
    if (eatPunct('{')) {
      const seenKeys = new Set<string>()
      while (peek() && !(peek()!.kind === 'punct' && peek()!.value === '}')) {
        const key = eatName()
        if (!key || seenKeys.has(key)) return false
        seenKeys.add(key)
        if (!eatPunct(':')) return false
        if (!parseValue(depth + 1, isConst)) return false
      }
      return eatPunct('}')
    }
    return false
  }

  const parseArguments = (depth: number, isConst: boolean): boolean => {
    if (!eatPunct('(')) return true
    let count = 0
    const seenArgs = new Set<string>()
    while (peek() && !(peek()!.kind === 'punct' && peek()!.value === ')')) {
      const argName = eatName()
      if (!argName || seenArgs.has(argName)) return false
      seenArgs.add(argName)
      if (!eatPunct(':')) return false
      if (!parseValue(depth + 1, isConst)) return false
      count += 1
    }
    return count > 0 && eatPunct(')')
  }

  const parseDirectives = (depth: number, isConst: boolean): boolean => {
    while (eatPunct('@')) {
      const name = eatName()
      if (!name) return false
      const lower = name.toLowerCase()
      if (lower === 'mutation' || lower === 'subscription') return false
      if (!parseArguments(depth + 1, isConst)) return false
    }
    return true
  }

  const parseVariableDefinitions = (depth: number): boolean => {
    if (!eatPunct('(')) return true
    let count = 0
    const seenVars = new Set<string>()
    while (peek() && !(peek()!.kind === 'punct' && peek()!.value === ')')) {
      if (!eatPunct('$')) return false
      const varName = eatName()
      if (!varName || seenVars.has(varName)) return false
      seenVars.add(varName)
      if (!eatPunct(':')) return false
      if (!parseType(depth + 1)) return false
      if (eatPunct('=')) {
        if (!parseValue(depth + 1, true)) return false
      }
      if (!parseDirectives(depth + 1, true)) return false
      count += 1
    }
    return count > 0 && eatPunct(')')
  }

  const parseSelectionSet = (depth: number): boolean => {
    if (depth > MAX_GRAPHQL_NESTING_DEPTH) return false
    if (!eatPunct('{')) return false
    let count = 0
    while (peek() && !(peek()!.kind === 'punct' && peek()!.value === '}')) {
      const tok = peek()!
      if (tok.kind === 'spread') {
        pos += 1
        const next = peek()
        if (next?.kind === 'name' && next.value === 'on') {
          // InlineFragment: `... on TypeName Directives? SelectionSet`
          pos += 1
          if (!eatName()) return false
          if (!parseDirectives(depth + 1, false)) return false
          if (!parseSelectionSet(depth + 1)) return false
        } else if (next?.kind === 'punct' && (next.value === '{' || next.value === '@')) {
          // InlineFragment without type condition: `... Directives? SelectionSet`
          if (!parseDirectives(depth + 1, false)) return false
          if (!parseSelectionSet(depth + 1)) return false
        } else {
          // FragmentSpread: `... FragmentName Directives?`
          const fragName = eatName()
          if (!fragName || fragName === 'on') return false
          usedFragments.add(fragName)
          if (!parseDirectives(depth + 1, false)) return false
        }
      } else if (tok.kind === 'name') {
        // Field — reject field aliases (`alias: field`) to prevent alias batching / smuggling tricks
        const fieldName = eatName()!
        if (peek()?.kind === 'punct' && peek()!.value === ':') return false
        const lower = fieldName.toLowerCase()
        if (lower === 'mutation' || lower === 'subscription') return false
        if (!parseArguments(depth + 1, false)) return false
        if (!parseDirectives(depth + 1, false)) return false
        if (peek()?.kind === 'punct' && peek()!.value === '{') {
          if (!parseSelectionSet(depth + 1)) return false
        }
      } else {
        return false
      }
      count += 1
    }
    return count > 0 && eatPunct('}')
  }

  let operationCount = 0
  let parsedOperationName: string | null = null
  let isShorthand = false

  while (pos < tokens.length) {
    const tok = peek()!
    if (tok.kind === 'punct' && tok.value === '{') {
      operationCount += 1
      if (operationCount > 1) return false
      isShorthand = true
      if (!parseSelectionSet(0)) return false
      continue
    }
    if (tok.kind === 'name' && tok.value === 'query') {
      pos += 1
      operationCount += 1
      if (operationCount > 1) return false
      // Reject `query: ...` alias/syntax confusion at definition boundary
      if (peek()?.kind === 'punct' && peek()!.value === ':') return false
      if (peek()?.kind === 'name') {
        const opName = eatName()!
        const lower = opName.toLowerCase()
        if (lower === 'mutation' || lower === 'subscription') return false
        if (peek()?.kind === 'punct' && peek()!.value === ':') return false
        parsedOperationName = opName
      }
      if (!parseVariableDefinitions(0)) return false
      if (!parseDirectives(0, false)) return false
      if (!parseSelectionSet(0)) return false
      continue
    }
    if (tok.kind === 'name' && tok.value === 'fragment') {
      pos += 1
      const fragName = eatName()
      if (!fragName || fragName === 'on') return false
      const lower = fragName.toLowerCase()
      if (lower === 'mutation' || lower === 'subscription') return false
      if (definedFragments.has(fragName)) return false
      definedFragments.add(fragName)
      const onKw = eatName()
      if (onKw !== 'on') return false
      if (!eatName()) return false
      if (!parseDirectives(0, false)) return false
      if (!parseSelectionSet(0)) return false
      continue
    }
    // Reject `mutation`, `subscription`, SDL keywords, or any unknown top-level definition.
    return false
  }

  if (operationCount !== 1) return false
  for (const frag of usedFragments) {
    if (!definedFragments.has(frag)) return false
  }
  const expectedOp = (expectedOperationName ?? '').trim()
  if (expectedOp) {
    if (isShorthand || parsedOperationName !== expectedOp) return false
  }
  return true
}

export interface VerifiedGraphqlOptions {
  /**
   * Host-confirmed GraphQL endpoints (`H-3`). When supplied (including `[]`), ONLY these
   * exact endpoints qualify — path-suffix inference is disabled.
   */
  confirmedEndpoints?: readonly string[]
  /** When true, require explicit `confirmedEndpoints` (deny if omitted or empty). */
  requireConfirmedEndpoint?: boolean
  /** Request origin (used when `confirmedEndpoints` includes full URLs). */
  origin?: string
  /** Request HTTP method (defaults to `POST`). */
  method?: string
}

// C14: Apollo APQ (automatic persisted queries) Tier-1 negotiation + read-only privileged exploration guard.
const APQ_HASH_RE = /^[0-9a-f]{64}$/i
export function apqPersistedQuery(ext: unknown): Record<string, unknown> | null {
  if (!ext || typeof ext !== 'object' || Array.isArray(ext)) return null
  const keys = Object.keys(ext),
    pq = (ext as Record<string, unknown>).persistedQuery
  if (
    keys.length !== 1 ||
    keys[0] !== 'persistedQuery' ||
    !pq ||
    typeof pq !== 'object' ||
    Array.isArray(pq)
  )
    return null
  const rec = pq as Record<string, unknown>
  const ok = Object.keys(rec).every(k => k === 'version' || k === 'sha256Hash') && rec.version === 1
  return ok && typeof rec.sha256Hash === 'string' && APQ_HASH_RE.test(rec.sha256Hash) ? rec : null
}
export function isDocumentBoundApqExtension(ext: unknown, document: string): boolean {
  const pq = apqPersistedQuery(ext)
  return (
    pq !== null &&
    String(pq.sha256Hash).toLowerCase() === createHash('sha256').update(document).digest('hex')
  )
}

export type ApqTier1Negotiation =
  | { readonly kind: 'not_apq' }
  | { readonly kind: 'negotiate' | 'pass'; readonly sha256Hash: string }
