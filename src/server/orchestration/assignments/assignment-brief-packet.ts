/**
 * Assignment brief packet rendering, multi-hop mission predicates, and the deterministic byte-cap reduction ladder.
 */

import { renderCodeDataflowSlice } from '../../discovery/graph/program-graph.ts'
import { cleanText, truncateUtf8Head } from './assignment-brief-sanitize.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  type AssignmentBriefHopCheckpoint,
  type AssignmentBriefInput,
  type AssignmentBriefMultiHopContract,
  type AssignmentBriefResult,
  type FittedHopCheckpointResult,
  type WorkingState,
} from './assignment-brief-types.ts'

export function isExplicitMultiHopMission(
  input: Pick<AssignmentBriefInput, 'missionKind' | 'hopCheckpoint'>,
): boolean {
  return (
    Boolean(input.hopCheckpoint) ||
    input.missionKind === 'chain_step_2' ||
    input.missionKind === 'multihop_chain' ||
    input.missionKind === 'second_order'
  )
}

export function isMultiHopBriefInput(
  input: Pick<
    AssignmentBriefInput,
    'missionKind' | 'hopCheckpoint' | 'codeSlice' | 'publicOrigins' | 'sealedCapabilityCount'
  >,
): boolean {
  return (
    isExplicitMultiHopMission(input) ||
    (input.codeSlice?.hops?.length ?? 0) >= 2 ||
    (input.codeSlice?.mounts?.length ?? 0) >= 2 ||
    (input.sealedCapabilityCount ?? 0) > 0
  )
}

function resolveBriefDefaultCap(input: AssignmentBriefInput): number {
  return input.codeExpansion === 'full' ||
    isExplicitMultiHopMission(input) ||
    (input.sealedCapabilityCount ?? 0) > 0
    ? ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE
    : ASSIGNMENT_BRIEF_MAX_BYTES
}

function renderPacket(input: AssignmentBriefInput, state: WorkingState): Record<string, unknown> {
  return {
    mission: input.missionKind,
    origin: cleanText(input.origin.split(/[?#]/, 1)[0], 180),
    ...(state.publicOrigins.length > 1 ? { publicOrigins: state.publicOrigins } : {}),
    ...(state.detLead ? { detLead: state.detLead } : {}),
    ...(state.hopCheckpoint ? { hopCheckpoint: state.hopCheckpoint } : {}),
    ...(state.multiHopProofContract ? { multiHopProofContract: state.multiHopProofContract } : {}),
    ...(state.proofObligation ? { proofObligation: state.proofObligation } : {}),
    ...(state.coverageContract ? { coverageContract: state.coverageContract } : {}),
    routes: state.routes,
    ...(state.code ? { code: state.code } : {}),
    ...(state.linked.length ? { linkedRoutes: state.linked } : {}),
    ...(state.personas.length
      ? {
          personas: state.personas.map(p => ({
            handle: p.handle,
            ...(p.role ? { role: p.role } : {}),
            roleTier: p.roleTier,
            ...(p.multiTenant ? { multiTenant: true } : {}),
            ...(p.revokedStale ? { revokedStale: true } : {}),
            ...(p.elevated ? { elevated: true } : {}),
            ...(p.harvestedIds.length ? { harvestedIds: p.harvestedIds } : {}),
          })),
        }
      : {}),
    ...(state.baseline
      ? {
          baseline: {
            ...(state.baseline.status !== undefined ? { status: state.baseline.status } : {}),
            ...(state.baseline.keys.length ? { topLevelKeys: state.baseline.keys } : {}),
            ...(state.baseline.sample.length
              ? { sampleNumericOrStateFields: Object.fromEntries(state.baseline.sample) }
              : {}),
          },
        }
      : {}),
    ...(state.confirmed.length
      ? {
          alreadyConfirmedDirective:
            'ALREADY CONFIRMED BY FLOOR — DO NOT RE-PROVE; investigate unconfirmed routes/classes instead.',
          alreadyConfirmedOnOrigin: state.confirmed,
        }
      : {}),
    targetCount: Math.max(1, Math.min(3, Math.floor(input.targetCount ?? 1))),
    ...(input.turnBudget
      ? { turnBudget: Math.max(1, Math.min(30, Math.floor(input.turnBudget))) }
      : {}),
  }
}

/**
 * Facade-owned builders the reduction ladder calls back into. They stay in `assignment-brief.ts` next to the
 * secret-key filters and budgeted list windows they read, and are handed over as one frozen host object.
 */
export interface AssignmentBriefPacketHost {
  readonly buildWorkingState: (input: AssignmentBriefInput) => WorkingState
  readonly fitHopCheckpointForBrief: (
    input: AssignmentBriefHopCheckpoint,
    maxBytes?: number,
  ) => FittedHopCheckpointResult
  readonly buildMultiHopProofContract: (
    compact?: boolean,
    _input?: AssignmentBriefInput,
  ) => AssignmentBriefMultiHopContract
}

/**
 * Render the brief plus deterministic reduction metadata.
 *
 * The reduction ladder keeps the highest-signal material longest: det_lead, hopCheckpoint,
 * multiHopProofContract, then the top route(s), then personas/confirmed refs, then baseline
 * keys/samples, then linked routes.
 */
export function buildAssignmentBriefPacketWith(
  host: AssignmentBriefPacketHost,
  input: AssignmentBriefInput,
  maxBytes?: number,
): AssignmentBriefResult {
  const { buildWorkingState, fitHopCheckpointForBrief, buildMultiHopProofContract } = host
  const defaultCap = resolveBriefDefaultCap(input)
  const cap = Math.max(
    128,
    Math.min(Math.floor(maxBytes ?? defaultCap), ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE),
  )
  const state = buildWorkingState(input)
  let truncated = Boolean(
    input.hopCheckpoint &&
    fitHopCheckpointForBrief(input.hopCheckpoint, state.hopCheckpointBudget).truncated,
  )

  const render = () => JSON.stringify(renderPacket(input, state))
  const fits = (text: string) => Buffer.byteLength(text, 'utf8') <= cap

  for (let guard = 0; guard < 500; guard += 1) {
    const text = render()
    if (fits(text)) {
      const bytes = assertAssignmentBriefSize(text, cap)
      return { text, bytes, truncated }
    }
    truncated = true

    if (state.coverageContract) {
      state.coverageContract = undefined
      continue
    }
    // Compact the Mode-A multi-hop proof contract before dropping linkedRoutes or shrinking
    // secondary material so follow-on hop endpoints and chain lineage coexist inside the 4 KB budget.
    if (state.multiHopProofContract && !state.multiHopContractCompacted) {
      state.multiHopProofContract = buildMultiHopProofContract(true, input)
      state.multiHopContractCompacted = true
      continue
    }

    // Secondary material first: preserve up to 2 linked routes & 2 distinct personas before shedding bulk.
    if (state.linked.length > 2) {
      state.linked.pop()
      continue
    }
    const minRoutes =
      state.publicOrigins.length > 1 ? Math.min(state.routes.length, state.publicOrigins.length) : 1
    if (state.routes.length > minRoutes) {
      state.routes.pop()
      continue
    }
    if (state.personas.length > 2) {
      state.personas.pop()
      continue
    }
    if (state.baseline?.keys.length) {
      state.baseline.keys.pop()
      continue
    }
    if (state.baseline?.sample.length) {
      state.baseline.sample.pop()
      continue
    }
    if (state.confirmed.length > 1) {
      state.confirmed.pop()
      continue
    }
    const personaWithIds = [...state.personas].reverse().find(p => p.harvestedIds.length)
    if (personaWithIds) {
      personaWithIds.harvestedIds.pop()
      continue
    }
    if (state.routes[0]?.params?.length) {
      state.routes[0] = { ...state.routes[0], params: state.routes[0].params.slice(0, -1) }
      if (!state.routes[0].params?.length) delete state.routes[0].params
      continue
    }
    // The obligation is a convenience wrapper over the code slice; drop it before any byte of the
    // file:line evidence or hopCheckpoint so a tight render can never lose chain continuity.
    if (state.proofObligation) {
      state.proofObligation = undefined
      continue
    }
    // Under tight caps, drop heuristic (non-explicit) multi-hop contract before shrinking code evidence.
    if (state.multiHopProofContract && !isExplicitMultiHopMission(input)) {
      state.multiHopProofContract = undefined
      continue
    }
    if (state.code && state.codeBudget > 240) {
      const nextBudget = Math.max(240, Math.floor(state.codeBudget * 0.6))
      state.code = renderCodeDataflowSlice(state.code, nextBudget).slice
      state.codeBudget = nextBudget
      continue
    }
    if (state.hopCheckpoint && input.hopCheckpoint && state.hopCheckpointBudget > 384) {
      const nextHopBudget = Math.max(384, Math.floor(state.hopCheckpointBudget * 0.65))
      state.hopCheckpoint = fitHopCheckpointForBrief(input.hopCheckpoint, nextHopBudget).checkpoint
      state.hopCheckpointBudget = nextHopBudget
      continue
    }
    // Last-resort drop of remaining linked routes / second persona only if still over cap.
    if (state.linked.length) {
      state.linked.pop()
      continue
    }
    if (state.personas.length > 1) {
      state.personas.pop()
      continue
    }
    if (state.code) {
      state.code = undefined
      continue
    }
    if (state.hopCheckpoint && input.hopCheckpoint && state.hopCheckpointBudget > 256) {
      state.hopCheckpoint = fitHopCheckpointForBrief(input.hopCheckpoint, 256).checkpoint
      state.hopCheckpointBudget = 256
      continue
    }
    if (state.multiHopProofContract) {
      state.multiHopProofContract = undefined
      continue
    }
    if (
      state.detLead &&
      typeof state.detLead.signalSummary === 'string' &&
      state.detLead.signalSummary.length > 60
    ) {
      state.detLead = {
        ...state.detLead,
        signalSummary: truncateUtf8Head(
          state.detLead.signalSummary,
          Math.max(60, Math.floor(state.detLead.signalSummary.length * 0.6)),
        ),
      }
      continue
    }
    if (state.detLead?.verifyFailureReason) {
      const { verifyFailureReason: _drop, ...rest } = state.detLead
      state.detLead = rest
      continue
    }
    if (state.baseline) {
      if (state.baseline.sample.length) {
        state.baseline.sample.pop()
      } else if (state.baseline.keys.length) {
        state.baseline.keys.pop()
      } else {
        state.baseline = undefined
      }
      continue
    }
    if (state.confirmed.length) {
      state.confirmed.pop()
      continue
    }
    if (state.personas.length) {
      state.personas.pop()
      continue
    }
    if (state.detLead) {
      state.detLead = undefined
      continue
    }
    if (state.routes.length) {
      state.routes.pop()
      continue
    }
    if (state.hopCheckpoint) {
      state.hopCheckpoint = undefined
      continue
    }
    if (state.publicOrigins.length) {
      state.publicOrigins = []
      continue
    }

    // Guaranteed-under-cap fallback (mission + bounded origin only).
    const minimal = JSON.stringify({
      mission: input.missionKind,
      origin: cleanText(input.origin.split(/[?#]/, 1)[0], 120),
      targetCount: Math.max(1, Math.min(3, Math.floor(input.targetCount ?? 1))),
    })
    assertAssignmentBriefSize(minimal, cap)
    return { text: minimal, bytes: Buffer.byteLength(minimal, 'utf8'), truncated: true }
  }

  const minimal = JSON.stringify({
    mission: input.missionKind,
    origin: cleanText(input.origin.split(/[?#]/, 1)[0], 120),
  })
  assertAssignmentBriefSize(minimal, cap)
  return { text: minimal, bytes: Buffer.byteLength(minimal, 'utf8'), truncated: true }
}

/** Measure a rendered brief in UTF-8 bytes. */
export function measureAssignmentBriefBytes(text: string): number {
  return Buffer.byteLength(text, 'utf8')
}

/**
 * Assert a rendered brief stays inside its byte cap. The reduction ladder already guarantees this;
 * the assertion turns a future rendering regression into a loud failure instead of silent bloat.
 */
export function assertAssignmentBriefSize(
  text: string,
  maxBytes = ASSIGNMENT_BRIEF_MAX_BYTES,
): number {
  const bytes = measureAssignmentBriefBytes(text)
  if (bytes > maxBytes) {
    throw new RangeError(`assignment brief exceeds ${maxBytes} bytes (rendered ${bytes} bytes)`)
  }
  return bytes
}
