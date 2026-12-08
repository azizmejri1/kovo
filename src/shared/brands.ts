/**
 * Zero-runtime nominal brand leaf (Council #31 Wave 0, `layer: shared`, rank 0).
 *
 * Every brand is a structural intersection with an UNEXPORTED `unique symbol` tag, so no other module can
 * forge one structurally (`{ [tag]: true }` is unwritable without the tag) and there is deliberately NO generic
 * `Brand<T, K>` escape hatch. A value of a brand type can only come from its single authoritative minting module
 * registered in `scripts/brand-registry.json`; `scripts/check-brand-casts.ts` fails closed on every cast escape
 * (`as`, angle-bracket, type predicates, explicit call type args, bare-cast minters, re-declarations, ts-ignore).
 *
 * This module emits ZERO runtime code except the pure `definedProps` helper and imports nothing.
 */

declare const canonicalOperationKeyTag: unique symbol
declare const operationTemplateKeyTag: unique symbol
declare const exchangeIdTag: unique symbol
declare const runIdTag: unique symbol
declare const sessionIdTag: unique symbol
declare const artifactIdTag: unique symbol
declare const blobRefTag: unique symbol
declare const tenantRefTag: unique symbol
declare const redactedWireBodyTag: unique symbol
declare const redactedHeaderMapTag: unique symbol
declare const sealedCanaryTag: unique symbol
declare const scopedPathTag: unique symbol
declare const scopedRepoPathTag: unique symbol
declare const scopedScratchPathTag: unique symbol
declare const scopedArtifactPathTag: unique symbol
declare const kernelConfirmedVerdictTag: unique symbol

/** The ONE serialized identity of a logical operation (`METHOD /path[#opId]`). */
export type CanonicalOperationKey = string & { readonly [canonicalOperationKeyTag]: true }
/** Parameter-folded operation key: a `CanonicalOperationKey` whose path segments are template slots. */
export type OperationTemplateKey = CanonicalOperationKey & {
  readonly [operationTemplateKeyTag]: true
}

/** Custody identifiers: pairwise non-assignable string brands. */
export type ExchangeId = string & { readonly [exchangeIdTag]: true }
export type RunId = string & { readonly [runIdTag]: true }
export type SessionId = string & { readonly [sessionIdTag]: true }
export type ArtifactId = string & { readonly [artifactIdTag]: true }
export type BlobRef = string & { readonly [blobRefTag]: true }

/** Non-empty, trimmed, lowercased tenant identity that is never a public/anonymous sentinel. */
export type TenantRef = string & { readonly [tenantRefTag]: true }

/** Wire bodies / header maps that already passed redaction (display/persist only, never re-sent). */
export type RedactedWireBody = string & { readonly [redactedWireBodyTag]: true }
export type RedactedHeaderMap = Readonly<Record<string, string>> & {
  readonly [redactedHeaderMapTag]: true
}
/** Resolves to `never` for redacted bodies so send/replay sinks reject them at compile time. */
export type ForbidRedacted<T> = T extends RedactedWireBody ? never : T

/** HMAC-sealed host tenancy canary (minted only by the host sealing primitive). */
export type SealedCanary = string & { readonly [sealedCanaryTag]: true }

/** Filesystem paths proven to resolve inside a verified jail root (no NUL, `..`, or symlink escape). */
type ScopedPath = string & { readonly [scopedPathTag]: true }
export type ScopedRepoPath = ScopedPath & { readonly [scopedRepoPathTag]: true }
export type ScopedScratchPath = ScopedPath & { readonly [scopedScratchPathTag]: true }
export type ScopedArtifactPath = ScopedPath & { readonly [scopedArtifactPathTag]: true }

/** Capability witness that the confirmation kernel confirmed `T`; minted ONLY in `src/server/kernel/spi.ts`. */
export type KernelConfirmedVerdict<T = unknown> = Readonly<{ verdict: T }> & {
  readonly [kernelConfirmedVerdictTag]: true
}

/** `T` with every `undefined`-valued key removed (`exactOptionalPropertyTypes`-safe object spreads). */
export type DefinedProps<T extends Record<string, unknown>> = {
  [K in keyof T as undefined extends T[K] ? never : K]: T[K]
} & { [K in keyof T as undefined extends T[K] ? K : never]?: Exclude<T[K], undefined> }

/** Returns a shallow copy of `obj` without the keys whose value is `undefined`. */
export function definedProps<T extends Record<string, unknown>>(obj: T): DefinedProps<T> {
  const out: Record<string, unknown> = {}
  for (const key of Object.keys(obj)) {
    const value = obj[key]
    if (value !== undefined) out[key] = value
  }
  return out as DefinedProps<T>
}
