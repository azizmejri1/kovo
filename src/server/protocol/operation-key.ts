/**
 * C8-S4 Canonical operation identity for dedup / fingerprint / trace-proof control + race matching.
 *
 * `CanonicalOperationKey` is the ONE authoritative serialized identity of a logical operation:
 *
 *   rest         `METHOD /path`                            (byte-identical to the legacy `${method} ${path}` keys)
 *   graphql      `POST /graphql#gql:mutation:deleteUser`
 *   next-action  `POST /settings#next-action:<actionId>`
 *   jsonrpc      `POST /rpc#jsonrpc:<method>`
 *   trpc / ws    `METHOD /path#trpc:<proc>` / `WS /ws#msg:<type>` when the route template carries the suffix
 *
 * The protocol opId (`#gql:` / `#trpc:` / `#next-action:` / `#jsonrpc:` / `#msg:`) is part of the identity, so
 * multiplexed transports (one `/graphql` endpoint, one page receiving several Server Actions) never collapse
 * distinct operations into one fingerprint, dedup bucket, control target, or race group. Plain REST keys never
 * carry a suffix, so persisted REST fingerprints do not churn.
 *
 * Pure leaf: type-only import of the Operation IR, zero runtime `src/server/*` dependencies, so the dedup
 * leaf (`finding-fingerprint.ts`) can consume it without import cycles. Raw `${method} ${path}` identity keys
 * in dedup / fingerprint / trace-proof code are banned by `scripts/check-operation-identity.ts`.
 */
import type { DecodedRequest, OperationKey, ProtocolTransport } from './operation-ir.ts'

declare const CANONICAL_OPERATION_KEY_BRAND: unique symbol
/** Branded canonical operation identity; mint ONLY through {@link mintOperationKey}. */
export type CanonicalOperationKey = string & { readonly [CANONICAL_OPERATION_KEY_BRAND]: true }

// Protocol opId prefixes carried as a `#<opId>` route suffix (Operation IR opId shapes; REST opIds never match).
const PROTOCOL_OP_ID_RE = /^(?:gql|trpc|next-action|jsonrpc|msg):[^\s#?]+$/
const PROTOCOL_OP_ID_SUFFIX_RE = /#((?:gql|trpc|next-action|jsonrpc|msg):[^\s#?]+)/
/** Transports whose Operation IR route template already encodes the operation (tRPC: `/api/trpc/<proc>`). */
const PATH_ENCODED_TRANSPORTS: ReadonlySet<ProtocolTransport> = new Set(['rest', 'trpc'])

/** Raw parts: a method, an endpoint/route template (may carry a `#<opId>` suffix), and/or an explicit protocol opId. */
export interface OperationKeyParts {
  readonly method?: string | null
  readonly endpoint?: string | null
  readonly opId?: string | null
}

/** Anything a key can be minted from: raw parts, a decoded Operation IR request, or its {@link OperationKey}. */
export type OperationKeySource = OperationKeyParts | Pick<DecodedRequest, 'key'> | OperationKey

export interface MintOperationKeyOptions {
  /** Path normalizer applied to the suffix-free endpoint (default: verbatim, `'/'` when empty). */
  readonly normalizePath?: (path: string) => string
  /** Token used when no method is known (default `'*'`, matching the legacy composite dedup keys). */
  readonly anyMethod?: string
}

/** The protocol opId when `opId` is multiplexed-protocol shaped (`gql:…`, `next-action:…`), else `''` (REST opIds). */
export function protocolOpIdOf(opId: string | null | undefined): string {
  const trimmed = typeof opId === 'string' ? opId.trim() : ''
  return PROTOCOL_OP_ID_RE.test(trimmed) ? trimmed : ''
}

/**
 * Split a route template into its path and protocol opId suffix. Only recognized protocol suffixes are kept; any
 * other `#fragment` is dropped (browser fragments never reach the server, and REST keys must stay byte-identical).
 */
export function splitOperationSuffix(endpoint: string | null | undefined): { path: string; opId: string } {
  const raw = typeof endpoint === 'string' ? endpoint : ''
  const match = PROTOCOL_OP_ID_SUFFIX_RE.exec(raw)
  if (match) return { path: raw.slice(0, match.index), opId: match[1]! }
  const hIdx = raw.indexOf('#')
  return { path: hIdx >= 0 ? raw.slice(0, hIdx) : raw, opId: '' }
}

/**
 * Attach a decoded protocol opId to a route template as its `#<opId>` suffix, unless the template already carries a
 * suffix, the opId is not protocol shaped (REST), or the path already encodes the operation (tRPC `/api/trpc/<proc>`).
 */
export function withOperationSuffix(endpoint: string, opId: string | null | undefined): string {
  const protocolOpId = protocolOpIdOf(opId)
  const split = splitOperationSuffix(endpoint)
  if (!protocolOpId || split.opId) return endpoint
  if (protocolOpId.startsWith('trpc:')) {
    const procs = protocolOpId.replace(/^trpc:(?:batch:)?/, '').toLowerCase()
    const lastSegment = (split.path.split('?')[0] ?? '').split('/').filter(Boolean).pop() ?? ''
    if (lastSegment.toLowerCase() === procs) return endpoint
  }
  return `${endpoint}#${protocolOpId}`
}

function isOperationKey(source: OperationKeySource): source is OperationKey {
  const s = source as Partial<OperationKey>
  return typeof s.transport === 'string' && typeof s.pathTemplate === 'string' && typeof s.opId === 'string'
}

function partsOf(source: OperationKeySource): OperationKeyParts {
  const key = isOperationKey(source) ? source : ('key' in source && source.key && isOperationKey(source.key) ? source.key : null)
  if (!key) return source as OperationKeyParts
  return { method: key.method, endpoint: key.pathTemplate, opId: PATH_ENCODED_TRANSPORTS.has(key.transport) ? '' : key.opId }
}

/**
 * Mint the canonical operation identity. REST: exactly `METHOD path` (legacy byte form). Multiplexed protocols:
 * `METHOD path#<opId>`; an explicit protocol `opId` wins over a suffix already carried by `endpoint`. Minting from a
 * decoded request reproduces the Operation IR `formatOperationKey` string (under the identity path normalizer).
 */
export function mintOperationKey(source: OperationKeySource, options: MintOperationKeyOptions = {}): CanonicalOperationKey {
  const parts = partsOf(source)
  const method = (typeof parts.method === 'string' ? parts.method.trim().toUpperCase() : '') || options.anyMethod || '*'
  const split = splitOperationSuffix(parts.endpoint)
  const opId = protocolOpIdOf(parts.opId) || split.opId
  const path = options.normalizePath ? options.normalizePath(split.path) : (split.path || '/')
  return (opId ? `${method} ${path}#${opId}` : `${method} ${path}`) as CanonicalOperationKey
}
