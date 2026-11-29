/**
 * Pure `core/dedup` primitives barrel (W2-D): the dedup SPI, the D2=B origin policy (plus the demoted
 * legacy agent-proof origin predicate), composite-chain DAG dedup, and finding fingerprints.
 *
 * Deliberately excludes `./dedupe.ts` (LLM semantic judge) and `./finding-codec.ts` (SQLite row codec):
 * import those modules directly so confirmation-kernel importers of this barrel stay I/O-free.
 */
export * from './spi.ts'
export { isLoopbackOrigin, originsEquivalentForAgentProofDedupe } from './origin-policy.ts'
export * from './composite-chain-dedup.ts'
export * from './finding-fingerprint.ts'
