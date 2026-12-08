/**
 * Single authoritative minting module for the custody identifier brands (`ExchangeId`, `RunId`, `SessionId`,
 * `ArtifactId`, `BlobRef`) declared in `src/shared/brands.ts` (owner registry: `scripts/brand-registry.json`).
 *
 * Parsing is fail-closed: a raw value becomes a brand only when it is a single printable token from the custody
 * id alphabet. Empty / whitespace / control characters, path separators or traversal segments, and
 * `METHOD /path`-shaped operation strings are all rejected (`null`), so an id can never double as a filesystem
 * path fragment or an operation key.
 */
import { randomUUID } from 'node:crypto'

import type { ArtifactId, BlobRef, ExchangeId, RunId, SessionId } from '../../../shared/brands.ts'

/** One token of the custody alphabet, 1..256 chars, starting with an alphanumeric (never `.`/`..`). */
const CUSTODY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+=-]{0,255}$/
/** Content-addressed blob reference (`sha256:<64 hex>`), the only accepted `BlobRef` shape. */
const BLOB_REF_RE = /^sha256:[0-9a-f]{64}$/

/**
 * Validates one custody id token. Rejects non-strings, surrounding whitespace (never silently trimmed: a
 * padded id is a different id), any `..` run (traversal-shaped even without a separator), and anything outside
 * the custody alphabet (which excludes `/`, `\`, spaces, NUL and every other control character).
 */
function validCustodyToken(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  if (!CUSTODY_ID_RE.test(raw)) return null
  if (raw.includes('..')) return null
  return raw
}

/** Mints a fresh host-side exchange id (`gx-<uuid>`, the format the verify-claims ledger already uses). */
export function mintExchangeId(): ExchangeId {
  const minted = validCustodyToken(`gx-${randomUUID()}`)
  if (minted === null) throw new Error('custody-ids: minted exchange id failed validation')
  return minted as ExchangeId
}

export function parseExchangeId(raw: unknown): ExchangeId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as ExchangeId)
}

export function parseRunId(raw: unknown): RunId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as RunId)
}

export function parseSessionId(raw: unknown): SessionId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as SessionId)
}

export function parseArtifactId(raw: unknown): ArtifactId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as ArtifactId)
}

/** Accepts only a content-addressed `sha256:<64 lowercase hex>` reference. */
export function parseBlobRef(raw: unknown): BlobRef | null {
  if (typeof raw !== 'string' || !BLOB_REF_RE.test(raw)) return null
  return raw as BlobRef
}
