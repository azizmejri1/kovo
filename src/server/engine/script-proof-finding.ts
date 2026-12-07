/**
 * Persistence of a kernel-confirmed `submit_verify_script` proof or host-adjudicated `verify_claim` / `run_experiment`
 * verdict: links receipt-cited broker exchanges, composes the finding narrative, and writes the finding + declarative
 * replay spec through the run-bound `FindingSink`. Kernel confirms persist as `confirmed`, with no post-kernel demotion.
 * Extracted from `oracle-tool-handlers.ts` to keep that dispatcher under the file-size cap.
 */
import { createHash, randomUUID } from 'node:crypto'
import { httpMethods, type Finding } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { Assignment, Run } from '../store.ts'
import { recordWireExchange } from '../verify/exchange-recorder.ts'
import { calibratedConfirmedSeverity } from '../verify/confirmed-finding-copy.ts'
import type { FindingSink } from '../verify/finding-sink.ts'
import {
  agentProofAttribution,
  serializeCompositeProofReceiptRow,
} from '../verify/inline/exec-verify.ts'
import type { AgentScriptProofResult } from '../verify/script/agent-script-proof.ts'
import {
  brokerExchangeRowInput,
  composeKernelFindingNarrative,
  kernelFindingVulnClass,
  kernelReceiptShape,
  linkReceiptExchangeIds,
  replayStepRoles,
  replayTranscriptExchangesOf,
  type ReplayTranscriptExchange,
} from './finding-narrative.ts'
import type { LiveRunGraph } from './live-adapters.ts'

const VALID_PERSONA_HANDLE_RE = /^[a-zA-Z0-9._:-]{1,64}$/

const toSingleScriptReceiptRow = (
  single: NonNullable<AgentScriptProofResult['receipt']>,
): ReplayProofReceiptRow => ({
  receipt: {
    vulnClass: single.receipt.vulnClass,
    target: single.receipt.target,
    exchangeIds: single.receipt.exchangeIds,
    oobEventIds: single.receipt.oobEventIds,
    browserTraceIds: single.receipt.browserTraceIds,
    claimedDelta: single.receipt.claimedDelta,
  },
  verification: {
    confirmed: single.verification.confirmed,
    vulnClass: single.verification.vulnClass,
    rule: single.verification.rule,
    reason: single.verification.reason,
    observed: single.verification.observed,
    expected: single.verification.expected,
  },
})

function buildScriptProofReplaySpec(input: {
  readonly origin: string
  readonly title: string
  readonly vulnClass: string
  readonly severity: Finding['severity']
  readonly attribution: ReturnType<typeof agentProofAttribution>
  readonly story: ReturnType<typeof composeKernelFindingNarrative>
  readonly method: string
  readonly pathAndQuery: string
  readonly script: string | null
  readonly scriptSha256: string
  readonly exchangeIds: readonly string[]
  readonly transcriptDigests: readonly string[]
  readonly artifactId: string
  readonly transcript: ReturnType<typeof replayTranscriptExchangesOf>
  readonly secrets: readonly NamedSecret[]
}): DeclarativeReplaySpec {
  const normMethod = (raw: string): (typeof httpMethods)[number] => {
    const up = raw.trim().toUpperCase()
    return (httpMethods as readonly string[]).includes(up)
      ? (up as (typeof httpMethods)[number])
      : 'GET'
  }
  const normPath = (raw: string): string => {
    const cleaned = raw.trim()
    if (!cleaned || cleaned.startsWith('//')) return '/'
    return cleaned.startsWith('/') ? cleaned.slice(0, 2048) : `/${cleaned}`.slice(0, 2048)
  }
  const baseList =
    input.transcript.length > 0
      ? input.transcript.slice(0, 8)
      : [
          {
            origin: input.origin,
            method: input.method,
            pathAndQuery: input.pathAndQuery,
            status: 200,
            personaHandle: null,
            sessionRole: null,
          },
        ]
  const paired = baseList.length >= 2 ? baseList : [baseList[0]!, baseList[0]!]
  const roles = replayStepRoles(paired)
  const steps = paired.map((ex, idx) => {
    const role = roles[idx]!
    const pHandle = typeof ex.personaHandle === 'string' ? ex.personaHandle.trim() : ''
    const validPersona =
      pHandle &&
      pHandle.toLowerCase() !== 'anon' &&
      pHandle.toLowerCase() !== 'anonymous' &&
      VALID_PERSONA_HANDLE_RE.test(pHandle)
        ? pHandle
        : undefined
    return {
      id: `proof_${idx + 1}`,
      role,
      description:
        `${normMethod(ex.method)} ${normPath(ex.pathAndQuery)} (agent script proof)`.slice(0, 400),
      ...(typeof ex.status === 'number' && ex.status >= 100 && ex.status <= 599
        ? { expectedStatus: ex.status }
        : {}),
      request: {
        origin: ex.origin || input.origin,
        method: normMethod(ex.method),
        pathAndQuery: normPath(ex.pathAndQuery),
        followRedirects: false,
        ...(validPersona ? { persona: validPersona } : {}),
      },
    }
  })
  return {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin: input.origin,
    title: redact(input.title, input.secrets).slice(0, 200),
    category: input.attribution.category,
    cwe: input.attribution.cwe,
    severity: input.severity,
    severityRationale:
      `Confirmed by a Layer-3 kovo_verify script evaluated fail-closed by the confirmation kernel (${input.attribution.label}).`.slice(
        0,
        800,
      ),
    impact: redact(input.story.impact, input.secrets).slice(0, 1200),
    remediation: redact(input.story.remediation, input.secrets).slice(0, 1500),
    recheckInstructions: redact(input.story.recheck, input.secrets).slice(0, 1000),
    ...(input.script !== null
      ? {
          agentScript: {
            // host-adjudicated claims/experiments have no reproducer: their steps replay the cited host exchanges
            kind: 'agent_script' as const,
            runtime: 'ts' as const,
            script: redact(input.script, input.secrets).slice(0, 64 * 1024),
            scriptSha256: input.scriptSha256,
            verdict: 'confirmed' as const,
            vulnClass: input.vulnClass.slice(0, 64),
            exchangeIds: [...input.exchangeIds].slice(0, 64),
            transcriptDigests: input.transcriptDigests.slice(0, 4),
            receiptArtifactId: input.artifactId,
            confirmedAt: Date.now(),
          },
        }
      : {}),
    steps,
  }
}

/**
 * Transcript records cited by the confirmed receipt (single receipt IDs plus, for composites, every hop / pre-chain
 * control / post-chain readback ID), in transcript order. Falls back to the full transcript only when nothing matches.
 */
export function citedTranscriptOf(
  transcript: readonly ReplayTranscriptExchange[],
  row: ReplayProofReceiptRow,
  comp: NonNullable<AgentScriptProofResult['compositeReceipt']> | null,
): ReplayTranscriptExchange[] {
  const ids = new Set<string>([
    ...row.receipt.exchangeIds,
    ...(comp
      ? [
          ...comp.receipt.hops.flatMap(h => h.exchangeIds),
          ...comp.receipt.terminalImpact.preChainControlExchangeIds,
          ...comp.receipt.terminalImpact.postChainReadbackExchangeIds,
        ]
      : []),
  ])
  const cited = transcript.filter(ex => ids.has(ex.exchangeId))
  return cited.length > 0 ? cited : [...transcript]
}

export async function persistConfirmedScriptProofFinding(input: {
  readonly host: LiveRunGraph
  readonly run: Run
  readonly assignment: Assignment
  /** Absent for host-adjudicated `verify_claim` / `run_experiment` verdicts: `adjudicatedReceiptRow` cites already-persisted broker exchanges described by `hostSteps`. */
  readonly proof?: AgentScriptProofResult
  readonly script: string | null
  readonly vulnClassHint?: string
  readonly hostSteps?: readonly ReplayTranscriptExchange[]
  readonly reason: string
  readonly approvedOrigins: readonly string[]
  readonly secrets: readonly NamedSecret[]
  readonly adjudicatedReceiptRow?: ReplayProofReceiptRow
  readonly sink: FindingSink
}): Promise<{
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
}> {
  const { host, run, assignment, proof, script, approvedOrigins, secrets } = input
  const comp =
    proof?.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
  const single = proof?.receipt?.verification.confirmed === true ? proof.receipt : null
  const rawReceiptRow = comp
    ? serializeCompositeProofReceiptRow(comp, single)
    : single
      ? toSingleScriptReceiptRow(single)
      : input.adjudicatedReceiptRow!
  const transcript = proof ? replayTranscriptExchangesOf(proof) : [...(input.hostSteps ?? [])]
  // Narrative, actor attribution, class selection and the replay spec describe ONLY the receipt-cited exchanges: uncited
  // exploration requests (possibly by other personas) must never hijack the victim or crowd the proof out of the spec.
  // The full transcript is kept solely for `linkReceiptExchangeIds` so every cited ID resolves.
  const cited = citedTranscriptOf(transcript, rawReceiptRow, comp)
  const termHop = comp
    ? (comp.receipt.hops.find(h => h.hopId === comp.receipt.terminalImpact.terminalHopId) ??
      comp.receipt.hops[comp.receipt.hops.length - 1])
    : null
  const termOrigin =
    termHop?.target.origin ??
    single?.receipt.target.origin ??
    input.adjudicatedReceiptRow?.receipt.target.origin ??
    cited.at(-1)?.origin ??
    approvedOrigins[0] ??
    run.candidates?.[0]?.origin ??
    'http://127.0.0.1'
  const termMethod =
    termHop?.target.method ??
    single?.receipt.target.method ??
    input.adjudicatedReceiptRow?.receipt.target.method ??
    cited.at(-1)?.method ??
    'POST'
  const termPath =
    comp?.verification.terminalEndpoint ??
    termHop?.target.pathAndQuery ??
    single?.receipt.target.pathAndQuery ??
    input.adjudicatedReceiptRow?.receipt.target.pathAndQuery ??
    cited.at(-1)?.pathAndQuery ??
    '/'
  const rawVulnClass =
    comp?.receipt.terminalVulnClass ??
    single?.receipt.vulnClass ??
    input.adjudicatedReceiptRow?.receipt.vulnClass ??
    input.vulnClassHint?.trim() ??
    proof?.vulnClass ??
    'broken_access_control'
  const shape = kernelReceiptShape(
    rawReceiptRow,
    cited.map(ex => ex.personaHandle),
  )
  const vulnClass = kernelFindingVulnClass({
    vulnClass: rawVulnClass,
    hopActors: shape.hopActors,
    method: termMethod,
    path: termPath,
    exchanges: cited,
  })
  const attribution = agentProofAttribution(vulnClass)
  const findingId = randomUUID()
  const linked = linkReceiptExchangeIds(
    rawReceiptRow,
    proof ? transcript : [],
    ex =>
      recordWireExchange(host.storage, {
        run,
        assignmentId: assignment.id,
        exchange: brokerExchangeRowInput(ex),
        secrets,
      }).id,
  )
  const receiptRow = linked.row
  const exchangeIds = [
    ...new Set([
      ...receiptRow.receipt.exchangeIds.filter(id => !proof || linked.persistedIds.includes(id)),
      ...linked.persistedIds,
    ]),
  ].slice(0, 16)
  const story = composeKernelFindingNarrative({
    vulnClass,
    attribution,
    method: termMethod,
    path: termPath,
    ...shape,
    exchanges: cited,
  })
  const scriptSha256 = createHash('sha256')
    .update(script ?? `// host adjudicator: ${receiptRow.verification.rule}`)
    .digest('hex')
  // Never the worker-declared band: the same CVSS engine `FindingSink.confirm` calibrates with (worker receipt).
  const severity = calibratedConfirmedSeverity({
    vulnClass,
    method: termMethod,
    receipt: receiptRow,
    hostCustody: false,
  })
  const persisted = input.sink.confirm({
    kind: 'script_proof',
    findingId,
    origin: termOrigin,
    method: termMethod,
    path: termPath,
    vulnClass,
    receipt: receiptRow,
    scriptSha256,
    sourceOrigins: [
      termOrigin,
      ...(comp?.receipt.hops.map(h => h.target.origin).filter(Boolean) ?? []),
    ],
    artifact: {
      title: `v10 script-verified · ${termMethod.toUpperCase()} ${termPath}`,
      payload: {
        vulnClass,
        origin: termOrigin,
        method: termMethod,
        path: termPath,
        receipt: receiptRow,
        exchangeIds,
        kernelReason: input.reason,
      },
    },
    replaySpec: ({ artifactId }) =>
      buildScriptProofReplaySpec({
        origin: termOrigin,
        title: story.title,
        vulnClass,
        severity,
        attribution,
        story,
        method: termMethod,
        pathAndQuery: termPath,
        script,
        scriptSha256,
        exchangeIds,
        transcriptDigests: proof?.transcriptDigests ?? [],
        artifactId,
        transcript: cited,
        secrets,
      }),
    finding: {
      title: story.title,
      status: 'confirmed',
      severity,
      reason: redact(story.reason, secrets),
      remediation: redact(story.remediation, secrets),
      impact: redact(story.impact, secrets),
      recheck: redact(story.recheck, secrets),
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verification: story.verification,
      verificationTier: 'runtime_confirmed',
      findingKind: comp && comp.receipt.hops.length >= 2 ? 'multi_step_chain' : undefined,
      exchangeIds,
    },
  })
  return {
    findingId: persisted.findingId,
    origin: termOrigin,
    method: termMethod.toUpperCase(),
    path: termPath,
    vulnClass,
  }
}

/** One host-settled universal `ctx.prove.*` confirmation the VerifyRpcServer persisted during a script submission. */
interface UniversalProveSinkHit {
  /** The persisted kernel receipt's own verdict (the tap never mints one). */
  readonly confirmed: boolean
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
  readonly reason: string
}

/** `submit_verify_script` outcome for a host-settled universal `ctx.prove.*` confirmation (already persisted). */
export interface UniversalProveOutcome {
  readonly confirmed: boolean
  readonly reason: string
  readonly composite: false
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
}

/** Universal outcome plus every finding persisted by the same script submission (universal first). */
export type UniversalWithReceiptOutcome = Omit<UniversalProveOutcome, 'composite'> & {
  readonly composite: boolean
  readonly findingIds: readonly string[]
}

/**
 * A script whose host-settled universal `ctx.prove.*` confirmation is already persisted may ALSO carry a kernel-confirmed
 * single-hop or composite receipt. That receipt is a distinct verdict: persist it too (never re-adjudicate the settled
 * universal exchanges) so neither finding is silently dropped. Returns the universal outcome unchanged when no
 * script receipt confirmed.
 */
export async function settleUniversalWithScriptReceipt(
  universal: UniversalProveOutcome,
  proof: Pick<AgentScriptProofResult, 'verdict' | 'receipt' | 'compositeReceipt'>,
  secrets: readonly NamedSecret[],
  persist: (reason: string, composite: boolean) => Promise<{ readonly findingId: string }>,
): Promise<UniversalWithReceiptOutcome> {
  const comp = proof.compositeReceipt?.verification.confirmed === true
  const single = proof.receipt?.verification.confirmed === true
  if (!proof.verdict.confirmed || (!comp && !single)) {
    return { ...universal, findingIds: [universal.findingId] }
  }
  const rawReason =
    (comp ? proof.compositeReceipt?.verification.reason : proof.receipt?.verification.reason) ||
    universal.reason
  // kovo-cap: render:model-facing — same 240-char redacted reason contract as every submit_verify_script outcome.
  const persisted = await persist(redact(rawReason, secrets).slice(0, 240), comp)
  return {
    ...universal,
    composite: comp,
    findingIds: [...new Set([universal.findingId, persisted.findingId])],
  }
}

/**
 * Per-submission `FindingSink` tap for the script's VerifyRpcServer: universal `ctx.prove.*` verdicts are kernel-settled
 * twice on the host and persisted HERE (exactly once, through the run sink); `settle()` lets `submit_verify_script`
 * report that finding instead of re-adjudicating / re-persisting the same transcript (no double count, no silent drop).
 */
export function createUniversalProveSinkTap(
  sink: FindingSink,
  secrets: readonly NamedSecret[],
  onSettled?: (
    outcome: UniversalProveOutcome,
    eventDetail: { readonly universalProve: true; readonly universalConfirmations: number },
  ) => void,
): {
  readonly sink: FindingSink
  readonly settle: () => UniversalProveOutcome | null
} {
  const hits: UniversalProveSinkHit[] = []
  const settle = (): UniversalProveOutcome | null => {
    const hit = hits.findLast(h => h.confirmed)
    if (!hit) return null
    const { confirmed, findingId, origin, method, path, vulnClass } = hit
    // kovo-cap: render:model-facing — same 240-char redacted reason contract as every submit_verify_script outcome.
    const reason = redact(hit.reason, secrets).slice(0, 240)
    const outcome: UniversalProveOutcome = {
      confirmed,
      reason,
      composite: false,
      findingId,
      origin,
      method,
      path,
      vulnClass,
    }
    onSettled?.(outcome, { universalProve: true, universalConfirmations: hits.length })
    return outcome
  }
  return {
    settle,
    sink: {
      confirm: outcome => {
        const ref = sink.confirm(outcome)
        hits.push({
          confirmed: outcome.receipt.verification.confirmed,
          findingId: ref.findingId,
          origin: outcome.origin,
          method: outcome.method,
          path: outcome.path,
          vulnClass: outcome.vulnClass,
          reason: outcome.finding.reason ?? outcome.vulnClass,
        })
        return ref
      },
      adoptPersisted: ref => sink.adoptPersisted(ref),
      get confirmedPersisted() {
        return sink.confirmedPersisted
      },
    },
  }
}
