/**
 * Kernel-confirmed v9 finding outcome builder (`verify_chain` adjudication and the C11 `prove_hypothesis` Proof Compiler
 * both persist through `persistConfirmedKernelFinding`).
 *
 * Canonical endpoint attribution (endpoint-inventory row, parameterized template, `endpointId`, `method`, deterministic
 * `fingerprintHash`, clean repo-relative `codeLocations`) is owned by the shared `FindingSink`, so kernel, script-proof,
 * matrix and corroborated findings bind the SAME way. Without it SARIF fell back to `endpoint: "/"` and every kernel
 * finding on one origin collided on a single logical location.
 */
import { createHash } from 'node:crypto'
import { preserveAnonSentinelOnProbeSteps } from '../../replay-spec.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { Assignment, Run, Store } from '../store.ts'
import { recordWireExchange } from '../verify/exchange-recorder.ts'
import { createFindingSink, type FindingSink } from '../verify/finding-sink.ts'
import { agentProofAttribution } from '../verify/inline/exec-verify.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds, type ReplayTranscriptExchange } from './finding-narrative.ts'
import type { V9CoverageLedger } from './live-seam-helpers.ts'

export { toRepoRelativeCodeLocation } from '../verify/finding-sink.ts'

/** Persist one kernel-confirmed v9 finding (replay spec + proof receipt + artifact) through the run `FindingSink`; returns the PERSISTED id. */
export function persistConfirmedKernelFinding(input: {
  storage: Store; run: Run; assignment: Assignment; draft: CompiledReplayDraft; vulnClass: string
  reason: string; script: string; receiptRow: ReplayProofReceiptRow; exchangeIds: string[]; secrets: readonly NamedSecret[]
  /** Coverage ledger for the one-shot sink; a run-bound `sink` already carries the run ledger. */
  coverage?: V9CoverageLedger
  /** D4: host-recorded request headers of the terminal probe hop (restores the exact anon sentinel on the persisted probe step). */
  terminalSentHeaders?: Readonly<Record<string, string>>
  /** Kernel replay transcript: cited `gx-*` exchanges are persisted to `broker_exchanges` and the receipt display IDs remapped. */
  transcript?: readonly ReplayTranscriptExchange[]
  /** Run-bound sink (live seam); a one-shot sink otherwise. */
  sink?: FindingSink
}): string {
  const { storage, run, assignment, draft, script, secrets } = input
  const origin = draft.terminal.origin, shape = kernelReceiptShape(input.receiptRow, draft.hops.map(h => h.personaId)) // all-anonymous proof → missing_authentication (CWE-306), never BOLA
  const vulnClass = kernelFindingVulnClass({ vulnClass: input.vulnClass, hopActors: shape.hopActors, method: draft.terminal.method, path: draft.terminal.path, exchanges: input.transcript ?? [] })
  const attribution = agentProofAttribution(vulnClass)
  const linked = linkReceiptExchangeIds(input.receiptRow, input.transcript ?? [], ex =>
    recordWireExchange(storage, { run, assignmentId: assignment.id, exchange: brokerExchangeRowInput(ex), secrets }).id)
  const receiptRow = linked.row, exchangeIds = [...new Set([...receiptRow.receipt.exchangeIds.filter(id => linked.persistedIds.includes(id)), ...input.exchangeIds])] // replay pair (control first), then exploration
  const story = composeKernelFindingNarrative({ vulnClass, attribution, method: draft.terminal.method, path: draft.terminal.path, ...shape, exchanges: input.transcript ?? [] })
  const terminalStepId = draft.hops[draft.hops.length - 1]?.hopId
  const replaySpec = terminalStepId && input.terminalSentHeaders
    ? preserveAnonSentinelOnProbeSteps(draft.replaySpec, new Map([[terminalStepId, input.terminalSentHeaders]]))
    : draft.replaySpec
  const sink = input.sink ?? createFindingSink(input)
  return sink.confirm({
    kind: 'kernel', origin, method: draft.terminal.method, path: draft.terminal.path, vulnClass,
    sourceOrigins: [origin, ...draft.hops.map(h => h.origin)], receipt: receiptRow, replaySpec,
    scriptSha256: createHash('sha256').update(script).digest('hex'),
    artifact: {
      title: `v9 kernel-verified · ${draft.terminal.method} ${draft.terminal.path}`,
      payload: {
        vulnClass, terminal: draft.terminal, causalEdges: draft.causalEdges, receipt: receiptRow, exchangeIds, kernelReason: input.reason,
      },
    },
    finding: {
      title: story.title, status: 'confirmed', severity: draft.terminal.impactTier === 'privileged_state_mutation' ? 'high' : 'medium',
      reason: redact(story.reason, secrets), remediation: redact(story.remediation, secrets), impact: redact(story.impact, secrets), recheck: redact(story.recheck, secrets),
      category: attribution.category, cwe: attribution.cwe, confidence: 'high', verification: story.verification,
      verificationTier: 'runtime_confirmed', findingKind: draft.hops.length >= 2 ? 'multi_step_chain' : undefined,
      exchangeIds: exchangeIds.slice(0, 16), // kovo-cap: render:finding evidence list (full set on the receipt artifact)
    },
  }).findingId
}
