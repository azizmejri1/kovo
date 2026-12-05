/**
 * Signed scope manifests (v7 M4): payload shapes, canonical JSON and HMAC-SHA256 / Ed25519 verification.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import { createHmac, timingSafeEqual, verify as cryptoVerify } from 'node:crypto'
import type { KeyLike } from 'node:crypto'
import { environmentModes } from './policy-origins.ts'
import type { ScopePolicy } from './policy-origins.ts'

// ============================================================================
// v7 M4: Cryptographically Signed Scope Manifests (HMAC-SHA256 & Ed25519)
// ============================================================================

export type ScopeManifestAlgorithm = 'hmac-sha256' | 'ed25519'

export interface ScopeManifestPayload {
  version: 1
  manifestId: string
  tenantId: string
  issuedAt: string
  expiresAt: string
  policy: ScopePolicy
}

export interface SignedScopeManifest {
  payload: ScopeManifestPayload
  algorithm: ScopeManifestAlgorithm
  keyId?: string
  signature: string
}

export type ScopeManifestSignOptions =
  | { algorithm: 'hmac-sha256'; secret: string | Buffer; keyId?: string }
  | { algorithm: 'ed25519'; privateKey: KeyLike | string | Buffer; keyId?: string }

export interface ScopeManifestVerifyOptions {
  algorithm?: ScopeManifestAlgorithm
  secret?: string | Buffer
  publicKey?: KeyLike | string | Buffer
  now?: number
  expectedTenantId?: string
}

export type ScopeManifestVerifyFailureCode =
  | 'malformed'
  | 'algorithm_mismatch'
  | 'missing_key'
  | 'invalid_signature'
  | 'expired'
  | 'not_yet_valid'
  | 'tenant_mismatch'

export type ScopeManifestVerification =
  | { valid: true; payload: ScopeManifestPayload }
  | { valid: false; code: ScopeManifestVerifyFailureCode; reason: string }

/** Deterministic canonical JSON serialization (recursively sorted keys, undefined omitted). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) {
    return (
      '[' + value.map(item => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']'
    )
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return '{' + entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',') + '}'
}

export function manifestSigningBytes(payload: ScopeManifestPayload): Buffer {
  return Buffer.from(`kovo.scope-manifest.v1\n${canonicalJson(payload)}`, 'utf8')
}

export function verifyScopeManifest(
  manifest: unknown,
  options: ScopeManifestVerifyOptions,
): ScopeManifestVerification {
  if (!manifest || typeof manifest !== 'object') {
    return { valid: false, code: 'malformed', reason: 'Scope manifest must be a JSON object.' }
  }
  const candidate = manifest as Partial<SignedScopeManifest>
  const payload = candidate.payload
  if (
    !payload ||
    typeof payload !== 'object' ||
    payload.version !== 1 ||
    typeof payload.manifestId !== 'string' ||
    !payload.manifestId.trim() ||
    typeof payload.tenantId !== 'string' ||
    !payload.tenantId.trim() ||
    typeof payload.issuedAt !== 'string' ||
    typeof payload.expiresAt !== 'string' ||
    !payload.policy ||
    typeof payload.policy !== 'object' ||
    !Array.isArray(payload.policy.targetOrigins) ||
    !environmentModes.includes(payload.policy.mode) ||
    typeof candidate.signature !== 'string' ||
    !candidate.signature.trim() ||
    (candidate.algorithm !== 'hmac-sha256' && candidate.algorithm !== 'ed25519')
  ) {
    return { valid: false, code: 'malformed', reason: 'Scope manifest is missing required fields.' }
  }

  if (options.algorithm && candidate.algorithm !== options.algorithm) {
    return {
      valid: false,
      code: 'algorithm_mismatch',
      reason: `Scope manifest algorithm "${candidate.algorithm}" does not match expected "${options.algorithm}".`,
    }
  }

  const bytes = manifestSigningBytes(payload)
  const providedSig = Buffer.from(candidate.signature, 'base64url')
  if (providedSig.length === 0) {
    return { valid: false, code: 'invalid_signature', reason: 'Scope manifest signature is empty.' }
  }

  if (candidate.algorithm === 'hmac-sha256') {
    if (!options.secret) {
      return {
        valid: false,
        code: 'missing_key',
        reason: 'HMAC secret is required to verify scope manifest.',
      }
    }
    const expected = createHmac('sha256', options.secret).update(bytes).digest()
    if (expected.length !== providedSig.length || !timingSafeEqual(expected, providedSig)) {
      return {
        valid: false,
        code: 'invalid_signature',
        reason: 'Scope manifest HMAC signature verification failed.',
      }
    }
  } else {
    if (!options.publicKey) {
      return {
        valid: false,
        code: 'missing_key',
        reason: 'Ed25519 public key is required to verify scope manifest.',
      }
    }
    let ok = false
    try {
      ok = cryptoVerify(null, bytes, options.publicKey, providedSig)
    } catch {
      ok = false
    }
    if (!ok) {
      return {
        valid: false,
        code: 'invalid_signature',
        reason: 'Scope manifest Ed25519 signature verification failed.',
      }
    }
  }

  const now = options.now ?? Date.now()
  const issuedMs = Date.parse(payload.issuedAt)
  const expiresMs = Date.parse(payload.expiresAt)
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    return {
      valid: false,
      code: 'malformed',
      reason: 'Scope manifest timestamps must be valid ISO-8601 strings.',
    }
  }
  if (now < issuedMs - 60_000) {
    return {
      valid: false,
      code: 'not_yet_valid',
      reason: 'Scope manifest issuedAt is in the future.',
    }
  }
  if (now >= expiresMs) {
    return {
      valid: false,
      code: 'expired',
      reason: `Scope manifest expired at ${payload.expiresAt}.`,
    }
  }
  if (options.expectedTenantId && payload.tenantId !== options.expectedTenantId) {
    return {
      valid: false,
      code: 'tenant_mismatch',
      reason: `Scope manifest tenant "${payload.tenantId}" does not match "${options.expectedTenantId}".`,
    }
  }

  return { valid: true, payload }
}
