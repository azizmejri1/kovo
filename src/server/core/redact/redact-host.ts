import type { CredentialDescriptor, NamedSecret } from './redact-types.ts'

/**
 * Host port for the `core/redact/*` sub-modules. `src/server/redact.ts` owns the ratchet-pinned redaction
 * primitives (semantic credential regexes, structured capability-tag mask, exact-secret bounds, RegExp
 * construction) and binds them here exactly once at module load; sub-modules read them through
 * `redactHost()` so they never import the facade (no runtime cycle).
 */
export interface RedactHost {
  readonly credentialPatterns: readonly RegExp[]
  readonly credentialDescriptors: readonly CredentialDescriptor[]
  readonly sensitiveCredentialKeyPattern: RegExp
  readonly maskStructuredCapabilityTags: (text: string) => string
  readonly redactHeaderLineMatch: (match: string) => string
  readonly sameSecretEntries: (a: readonly NamedSecret[], b: readonly NamedSecret[]) => boolean
  /** Clones a trusted static pattern (fresh `lastIndex`); RegExp construction stays in the allowlisted facade. */
  readonly cloneRegExp: (pattern: RegExp) => RegExp
  readonly MAX_VARIANT_CACHE_ENTRIES: number
  readonly MAX_VARIANT_CACHE_VALUE_LENGTH: number
  readonly DEFAULT_MAX_EXACT_SECRETS: number
  readonly MAX_SECRET_VARIANT_INPUT_CHARS: number
  readonly MAX_EXACT_SECRET_CHARS: number
  readonly MAX_MATCHER_LRU_ENTRIES: number
}

let boundHost: RedactHost | undefined

export function bindRedactHost(host: RedactHost): void {
  if (boundHost && boundHost !== host) throw new Error('redact host already bound')
  boundHost = host
}

export function redactHost(): RedactHost {
  if (!boundHost)
    throw new Error(
      'redact host not bound: import src/server/redact.ts before core/redact sub-modules',
    )
  return boundHost
}
