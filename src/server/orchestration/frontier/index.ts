/**
 * W3-B — `orchestration/frontier` public barrel: the `FrontierPort` implementation with Universal
 * Precision Primitive 2 (root-violation edge closure), and the moved board manager / probe plans.
 */
export { createFrontierPort, DefaultFrontierPort, normalizeRootViolationEdgeKey } from './frontier-port.ts'
export type { FrontierPortOptions, FrontierRootEdgeClosureRecord } from './frontier-port.ts'
export { ExecBoardManager } from './exec-board.ts'
export type { ExecBoardHost } from './exec-board.ts'
export { ProbePlanRegistry, selectRankedProbeTargets } from './probe-plan.ts'
export type { Phase0GraphwireExtras, Phase0ProbePlanSummary } from './probe-plan.ts'
