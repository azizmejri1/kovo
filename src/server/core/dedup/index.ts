/**
 * Pure `core/dedup` primitives barrel (W2-D / W2-P2): the dedup SPI (incl. the `root_violation_quotient`
 * rule), the D2=B origin policy and agent-proof origin predicate, composite-chain DAG dedup, the
 * `RootViolationEdge` quotient + blast-radius rollup, and finding fingerprints.
 *
 * Deliberately excludes `./dedupe.ts` (LLM semantic judge) and `./finding-codec.ts` (SQLite row codec):
 * import those modules directly so confirmation-kernel importers of this barrel stay I/O-free.
 */
export * from './spi.ts'
export { originsEquivalentForAgentProofDedupe } from './origin-policy.ts'
export * from './composite-chain-dedup.ts'
export * from './root-violation-edge.ts'
export * from './finding-fingerprint.ts'
