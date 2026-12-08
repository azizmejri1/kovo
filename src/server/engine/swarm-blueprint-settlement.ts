/**
 * C34 W1-D: `bp/*` blueprint settlement evidence + Turn-0 repair handoff.
 *
 * A blueprint hunter settles `refuted` (damping the `BlueprintGateLedger` root cause) ONLY on a genuine
 * target-behavior denial: the Turn-0 recipe probe was denied (HTTP 401 / 403, GraphQL `FORBIDDEN`) or carried a
 * refuted-class kernel reject code, or a hunter `verify_finding` was rejected with a refuted-class code
 * (`REFUTED_KERNEL_REJECT_CODES`, matched by exact membership: an unclassified code is NOT refutation here). A hunter
 * stall, a turn ceiling, or an unexercised schema / ceremony error (`claims_missing`, HTTP 400, `preflight_*`) is no
 * evidence of safety and settles `inconclusive`.
 *
 * A `bp/*` unit carrying a structured Turn-0 failure receipt (`BlueprintTurn0Diagnostic`, codes + statuses only, never
 * raw bodies or probe strings) launches a repair hunter: the receipt leads its Turn-1 kickoff and its loop is clamped to
 * `BLUEPRINT_REPAIR_TURN_CEILING` turns.
 */
import { REFUTED_KERNEL_REJECT_CODES } from '../verify/leads/refuted-reject-codes.ts'
import { SWARM_BLUEPRINT_UNIT_PREFIX, type SwarmWorkUnit } from './swarm-blackboard.ts'
import { blueprintVerificationOutcome } from './swarm-wind-down.ts'
import type { SwarmWorkerSummary } from './swarm-worker.ts'
import { parseToolSummary } from './tools/registry.ts'

/** Structured Turn-0 recipe execution receipt of a `bp/*` unit (secret-free: codes, statuses, route template). */
export interface BlueprintTurn0Diagnostic {
  /** Turn-0 stage that failed (`compile`, `prereq`, `probe`, `verify`, ...). */
  readonly failedStage: string
  /** Structured host / kernel reason code of the failure. */
  readonly reasonCode: string
  /** HTTP status of the Turn-0 attacker probe, when Turn-0 reached it. */
  readonly probeStatus?: number
  /** GraphQL `errors[].extensions.code` of the Turn-0 attacker probe (GraphQL transports only). */
  readonly graphqlErrorCode?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly oracle?: string
}

/** A work unit that may carry a Turn-0 receipt (`bp/*` units, forwarded to the hunter focus by `swarmUnitFocus`). */
export type BlueprintTurn0Unit = SwarmWorkUnit & {
  readonly turn0Diagnostic?: BlueprintTurn0Diagnostic
}

/** The `bp/*` hunter's focus as the settlement helpers read it. */
type BlueprintFocus = {
  readonly module: string
  readonly turn0Diagnostic?: BlueprintTurn0Diagnostic
}

const blueprintDiagnostic = (
  focus: BlueprintFocus | undefined,
): BlueprintTurn0Diagnostic | undefined =>
  focus?.module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX) ? focus.turn0Diagnostic : undefined

export type BlueprintRefutationKind = 'http_denial' | 'graphql_forbidden' | 'kernel_refuted'

/** The first genuine target-behavior denial a `bp/*` unit recorded (settles the unit `refuted`). */
export interface BlueprintRefutationEvidence {
  readonly source: 'turn0' | 'hunter'
  readonly kind: BlueprintRefutationKind
  readonly code: string
}

/** Settlement event of every `bp/*` hunter (outcome + the evidence that decided it). */
export const BLUEPRINT_OUTCOME_SETTLED_EVENT = 'swarm.blueprint_recipe.outcome_settled'
/** A `bp/*` hunter launched to repair a failed Turn-0 recipe (its receipt leads the kickoff). */
export const BLUEPRINT_HUNTER_REPAIR_EVENT = 'swarm.blueprint.hunter_repair_launched'

// kovo-cap: physical:BLUEPRINT_REPAIR_TURNS repair hunters fix one failing recipe stage, never re-explore the unit
export const BLUEPRINT_REPAIR_TURN_CEILING = 8

/** Probe statuses that are the target's own authorization denial (a 400 / 404 / 5xx is no refutation). */
const DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403])
const GRAPHQL_FORBIDDEN = 'FORBIDDEN'

const isRefutedCode = (code: unknown): code is string =>
  typeof code === 'string' &&
  Object.prototype.hasOwnProperty.call(REFUTED_KERNEL_REJECT_CODES, code.trim().toLowerCase())

/** Pure: the genuine denial a Turn-0 receipt recorded, `null` for a ceremony / schema / transport failure. */
export function turn0RefutationEvidence(
  diag: BlueprintTurn0Diagnostic | undefined,
): BlueprintRefutationEvidence | null {
  if (!diag) return null
  if (typeof diag.probeStatus === 'number' && DENIAL_STATUSES.has(diag.probeStatus))
    return { source: 'turn0', kind: 'http_denial', code: `http_${diag.probeStatus}` }
  if (diag.graphqlErrorCode?.trim().toUpperCase() === GRAPHQL_FORBIDDEN)
    return { source: 'turn0', kind: 'graphql_forbidden', code: GRAPHQL_FORBIDDEN }
  if (isRefutedCode(diag.reasonCode))
    return { source: 'turn0', kind: 'kernel_refuted', code: diag.reasonCode.trim().toLowerCase() }
  return null
}

/** Pure: a rejected hunter `verify_finding` whose structured code is refuted-class, else `null`. */
export function hunterRefutationEvidence(
  tool: string,
  result: string,
): BlueprintRefutationEvidence | null {
  if (tool !== 'verify_finding') return null
  const out = parseToolSummary(result)
  if (!out || out.verified === true || out.confirmed === true) return null
  const code = [out.failureCode, out.rejectedBy].find(isRefutedCode)
  return code ? { source: 'hunter', kind: 'kernel_refuted', code: code.trim().toLowerCase() } : null
}

/**
 * The hunter's refutation seed: `undefined` for a non-blueprint worker (never tracked), the Turn-0 denial of a `bp/*`
 * unit, or `null` (a `bp/*` unit with no denial yet: its hunter's verify verdicts are tracked).
 */
export function blueprintRefutationSeed(
  focus: BlueprintFocus | undefined,
): BlueprintRefutationEvidence | null | undefined {
  if (!focus?.module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)) return undefined
  return turn0RefutationEvidence(focus.turn0Diagnostic)
}

/** Turn-1 kickoff block of a repair hunter: the structured Turn-0 receipt + the repair turn ceiling ('' otherwise). */
export function renderTurn0RepairKickoff(focus: BlueprintFocus | undefined): string {
  const diag = blueprintDiagnostic(focus)
  if (!diag) return ''
  const facts = [
    `stage ${diag.failedStage} failed with ${diag.reasonCode}`,
    typeof diag.probeStatus === 'number' ? `probe HTTP ${diag.probeStatus}` : '',
    diag.graphqlErrorCode ? `GraphQL ${diag.graphqlErrorCode}` : '',
    diag.method && diag.pathTemplate ? `at ${diag.method.toUpperCase()} ${diag.pathTemplate}` : '',
    diag.oracle ? `oracle ${diag.oracle}` : '',
  ].filter(Boolean)
  return (
    `Turn-0 recipe receipt (the host already ran this blueprint's recipe): ${facts.join('; ')}. ` +
    'Repair the failing stage (request shape, prerequisite step or persona binding) and re-submit verify_finding; ' +
    `do not restart exploration. You have at most ${BLUEPRINT_REPAIR_TURN_CEILING} repair turns.`
  )
}

/** Repair-hunter launch: clamps the loop to the repair ceiling and emits the launch event (no-op without a receipt). */
export function launchBlueprintRepair(
  focus: BlueprintFocus | undefined,
  maxTurns: number,
  seam: (kind: string, detail: Readonly<Record<string, unknown>>) => void,
): number {
  const diag = blueprintDiagnostic(focus)
  if (!diag) return maxTurns
  const repairTurns = Math.min(maxTurns, BLUEPRINT_REPAIR_TURN_CEILING)
  seam(BLUEPRINT_HUNTER_REPAIR_EVENT, {
    module: focus!.module,
    failedStage: diag.failedStage,
    reasonCode: diag.reasonCode,
    repairTurns,
  })
  return repairTurns
}

/** Emit the `bp/*` settlement event of a finished hunter summary (no-op for non-blueprint workers). */
export function settleBlueprintSummary<S extends SwarmWorkerSummary>(
  summary: S,
  module: string | undefined,
  seam: (kind: string, detail: Readonly<Record<string, unknown>>) => void,
): S {
  if (!module?.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)) return summary
  const evidence = summary.blueprintRefutation
  seam(BLUEPRINT_OUTCOME_SETTLED_EVENT, {
    module,
    outcome: blueprintVerificationOutcome(summary),
    stopReason: summary.stopReason,
    confirmedFindings: summary.confirmedFindings,
    refutationSource: evidence?.source ?? null,
    refutationKind: evidence?.kind ?? null,
    refutationCode: evidence?.code ?? null,
  })
  return summary
}
