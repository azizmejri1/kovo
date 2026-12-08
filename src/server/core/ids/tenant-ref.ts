/**
 * Single authoritative `TenantRef` minting module (brand declared in `src/shared/brands.ts`, owner registry
 * `scripts/brand-registry.json`).
 *
 * A `TenantRef` is a trimmed, lowercased, non-empty tenant identity that is never one of the public / anonymous
 * sentinels below, so callers carry `TenantRef | null` instead of `""` / `'anon'` sentinel strings.
 *
 * `PUBLIC_TENANTS` mirrors the confirmation kernel's tenancy sentinel set value-for-value; the kernel migrates
 * onto this module in the Council #31 cutover wave (kernel files are out of the Wave 0 lease).
 */
import type { TenantRef } from '../../../shared/brands.ts'

/** Normalized (lowercase) sentinel identities that denote "no tenant" rather than a named tenant. */
export const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '',
  'anon',
  'anonymous',
  'public',
  'unauthenticated',
  'unresolved',
  'unknown',
  'none',
  'null',
])

/** Control characters (C0, DEL) never appear in a tenant identity. */
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/

/** Parses a raw tenant label into a `TenantRef`, or `null` for missing / sentinel / malformed values. */
export function parseTenantRef(raw: string | null | undefined): TenantRef | null {
  if (typeof raw !== 'string') return null
  const normalized = raw.trim().toLowerCase()
  if (normalized.length === 0 || PUBLIC_TENANTS.has(normalized)) return null
  if (CONTROL_CHAR_RE.test(normalized)) return null
  return normalized as TenantRef
}
