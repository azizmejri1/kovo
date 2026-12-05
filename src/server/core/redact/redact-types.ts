/** Shared redaction / secret-scan types (split from `src/server/redact.ts`; the facade re-exports the public ones). */

export interface NamedSecret {
  value: string
  placeholder: string
}

export const secretMatchKinds = [
  'named_secret',
  'credential',
  'jwt',
  'private_key',
  'credential_header',
  'bearer',
  'key_value',
] as const

export type SecretMatchKind = (typeof secretMatchKinds)[number]

/**
 * Redacted structural evidence that a secret-shaped value appeared in a broker exchange.
 *
 * Safety contract: this shape never contains the raw secret, not even a substring. Only a
 * truncated SHA-256 fingerprint is kept so a verifier that already holds the secret (e.g. from
 * the persona vault) can prove the disclosed bytes match without the value ever leaving the
 * broker, entering logs, the DB body artifact, or an LLM prompt.
 */
export interface SecretMatch {
  kind: SecretMatchKind
  /** First 12 hex chars of SHA-256(rawSecretValue). Enough for correlation, not reversal. */
  sha256Prefix: string
  /** Where the match was observed: `headers.<name>` or a bounded JSON path such as `body.items[0].key`. */
  fieldPath?: string
  /** Bounded occurrence count within that field path. */
  count: number
}

export interface SecretScanOptions {
  secrets?: readonly NamedSecret[]
  /** Walk JSON bodies to attribute matches to key paths. Defaults to true. */
  jsonPaths?: boolean
  /** Maximum number of returned match entries. Defaults to 64. */
  maxMatches?: number
  /** Maximum occurrence count per entry. Defaults to 1000. */
  maxCountPerMatch?: number
}

export interface CredentialDescriptor {
  kind: SecretMatchKind
  pattern: RegExp
  extract?: (match: string) => string | null
  minValueLength: number
  maskCapabilityTags?: boolean
}
