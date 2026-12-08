/**
 * Zero-runtime nominal brand leaf (Council #31 Wave 0, `layer: shared`, rank 0).
 *
 * Every brand is a structural intersection with an UNEXPORTED `unique symbol` tag, so no other module can
 * forge one structurally (`{ [tag]: true }` is unwritable without the tag) and there is deliberately NO generic
 * `Brand<T, K>` escape hatch. A value of a brand type can only come from its single authoritative minting module
 * registered in `scripts/brand-registry.json`; `scripts/check-brand-casts.ts` fails closed on every cast escape
 * (`as`, angle-bracket, type predicates, explicit call type args, bare-cast minters, re-declarations, ts-ignore).
 *
 * A brand lands here only together with a minter that has a live production caller; this module emits ZERO
 * runtime code and imports nothing.
 */

declare const runIdTag: unique symbol
declare const sessionIdTag: unique symbol
declare const artifactIdTag: unique symbol
declare const blobRefTag: unique symbol
declare const scopedPathTag: unique symbol
declare const scopedRepoPathTag: unique symbol
declare const scopedScratchPathTag: unique symbol
declare const scopedArtifactPathTag: unique symbol
declare const exchangeIdTag: unique symbol
declare const kernelConfirmedVerdictTag: unique symbol
declare const redactedWireBodyTag: unique symbol

/** Custody identifiers that become filesystem segments: pairwise non-assignable string brands. */
export type RunId = string & { readonly [runIdTag]: true }
export type SessionId = string & { readonly [sessionIdTag]: true }
export type ArtifactId = string & { readonly [artifactIdTag]: true }
/** Content-addressed artifact blob id (`blob-<64 lowercase hex>`). */
export type BlobRef = string & { readonly [blobRefTag]: true }

/** Host exchange id: the single custody key of `HostFactLog` exchanges / signed entries (never a route tuple). */
export type ExchangeId = string & { readonly [exchangeIdTag]: true }

/**
 * Frozen witness that the R3-05 confirmation kernel synchronously evaluated a verdict to `confirmed: true`.
 * Minted only by `mintKernelConfirmedVerdict` (`src/server/kernel/spi.ts`), callable only from kernel files.
 */
export type KernelConfirmedVerdict<T extends { readonly confirmed: boolean }> = Readonly<T> & {
  readonly confirmed: true
  readonly [kernelConfirmedVerdictTag]: true
}

/** Filesystem paths proven to resolve inside a verified jail root (no NUL, `..`, or symlink escape). */
type ScopedPath = string & { readonly [scopedPathTag]: true }
export type ScopedRepoPath = ScopedPath & { readonly [scopedRepoPathTag]: true }
export type ScopedScratchPath = ScopedPath & { readonly [scopedScratchPathTag]: true }
export type ScopedArtifactPath = ScopedPath & { readonly [scopedArtifactPathTag]: true }

/**
 * Plane-2 text: a body/value that already passed heuristic credential redaction (`redactWithMatcher` and the
 * `EgressSanitizer` wire channels), so it may cross into LLM context, logs, UI, or exports. Plane-1 raw bytes stay
 * plain `string`; only `src/server/core/redact/redact-heuristic.ts` mints this brand.
 */
export type RedactedWireBody = string & { readonly [redactedWireBodyTag]: true }
