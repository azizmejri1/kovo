/**
 * Unified agent-script proof execution and retest (v7 M5 + v8 CompositeProofReceipt).
 *
 * One place that runs a Layer-3 `kovo_verify` script for both live execution and patch retest:
 * every attempt opens a real worker session with the attempt's RPC directory mounted, shares an
 * optional run-scoped `DerivedCapabilityVault`, and captures both single-hop `ProofReceipt`s and
 * multi-hop `CompositeProofReceipt`s without monkey-patching `VerifyRpcServer`.
 */
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { AgentScriptProofEnvelope } from '../../../replay-spec.ts'
import type { CompositeVerifyOptions } from '../../composite-receipt.ts'
import { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import { evaluateCompositeScriptVerdict } from '../../kernel/receipts/composite-script.ts'
import { createEgressSanitizer } from '../../boundary/egress/sanitizer.ts'
/** Re-exported for retest replay: the host `'unauthenticated'` hop actor replays credentialless (never a default persona). */
export { personaForHopActor } from '../../core/dedup/root-violation-edge.ts'
import { verifyScript } from '../rpc/verify-rpc.ts'
import { peekSharedLabRunner } from '../../lab-runner.ts'
import { prepareSessionScratchDir, resolveDoodScratchConfig } from '../../runtime/sandbox/worker-backend.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../replay/composite-grant-helpers.ts'
import type { RetestReplayResult, VerifyReplaySpecParams } from '../replay/replay-verifier.ts'
import { createAgentScriptAttemptOpener } from './agent-script-proof-attempt.ts'
import { buildAgentScriptProofOutcome } from './agent-script-proof-outcome.ts'
import {
  buildAgentScriptRetestResult,
  integrityMismatchRetestResult,
  legacyPythonRetestResult,
  verifyPersistedScriptIntegrity,
} from './agent-script-proof-retest.ts'
import type { AgentScriptAttemptCapture, AgentScriptProofParams, AgentScriptProofResult } from './agent-script-proof-types.ts'
import { factLogToScriptExchanges } from './agent-script-proof-transcript.ts'
import { guardVaultAgainstPlaceholderReseal, safeVaultRunId } from './agent-script-proof-vault.ts'

export {
  LEGACY_PYTHON_PROOF_REASON,
  PERSISTED_SCRIPT_INTEGRITY_ERROR,
  persistedAgentScriptOf,
  verifyPersistedScriptIntegrity,
} from './agent-script-proof-retest.ts'
export type {
  AgentScriptProofParams,
  AgentScriptProofResult,
  AgentScriptVerifyReason,
  AgentScriptVerifyVerdict,
} from './agent-script-proof-types.ts'
export { extractHopActors } from './agent-script-proof-transcript.ts'
export { guardVaultAgainstPlaceholderReseal, safeVaultRunId } from './agent-script-proof-vault.ts'
export type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
export { selectDeepestConfirmedComposite } from '../../kernel/receipts/composite-script.ts'

export function resolveVerifyRpcHostDir(
  assignmentId: string,
  attempt: 1 | 2,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const dood = resolveDoodScratchConfig(env)
  if (dood) {
    const safeAssignment = assignmentId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 48) || 'verify'
    const sid = `${safeAssignment}-verify-${attempt}-${randomUUID().slice(0, 8)}`
    return prepareSessionScratchDir(sid, 'rpc', env)
  }
  const containerRaw = env.KOVO_CONTAINER_SCRATCH_DIR?.trim()
  if (!containerRaw) return undefined
  if (/[\0,\r\n]/.test(containerRaw) || !containerRaw.startsWith('/') || containerRaw.split(/[\\/]+/).includes('..')) {
    throw new Error('Invalid KOVO_CONTAINER_SCRATCH_DIR path.')
  }
  const resolvedBase = posix.resolve(containerRaw)
  if (resolvedBase === '/') {
    throw new Error('KOVO_CONTAINER_SCRATCH_DIR must not be root "/".')
  }
  mkdirSync(resolvedBase, { recursive: true, mode: 0o755 })
  return mkdtempSync(join(resolvedBase, 'kovo-verify-rpc-'))
}

export {
  buildCompositeVerifyOptionsFromGrant,
  extractTargetTenantFromExchange,
  isCrossTenantOwnerAuthzClass,
  isCrossTenantOwnerEligible,
  isCrossTenantOwnerPair,
  resolvePersonaCrossTenant,
  resolveSingleTenantOwner,
} from '../replay/composite-grant-helpers.ts'
export type { CrossTenantOwnerCandidate } from '../replay/composite-grant-helpers.ts'

export async function runAgentScriptProof(params: AgentScriptProofParams): Promise<AgentScriptProofResult> {
  if (params.runtime !== 'ts') {
    throw new Error(`Unsupported kovo_verify runtime: ${String(params.runtime)}. kovo_verify supports TypeScript only (runtime='ts').`)
  }
  const code = params.script.trim()
  if (!code) throw new Error('An agent proof script is required.')
  if (Buffer.byteLength(code) > 64 * 1024) throw new Error('The agent proof script exceeds the 64 KiB limit.')

  const vault = guardVaultAgainstPlaceholderReseal(
    params.capabilityVault ?? params.v8Vault ?? new DerivedCapabilityVault({ runId: safeVaultRunId(params.runId) }),
  )
  const workerSanitizer = createEgressSanitizer({ capabilityVaults: [vault] })
  const handlesBefore = new Set(vault.list().map(meta => meta.handle))
  const attempts = new Map<1 | 2, AgentScriptAttemptCapture>()
  const openAttempt = createAgentScriptAttemptOpener({
    params,
    vault,
    workerSanitizer,
    attempts,
    resolveRpcHostDir: attempt => resolveVerifyRpcHostDir(params.assignmentId, attempt),
    resolveCompositeVerifyOptions: () => params.compositeVerifyOptions ?? buildCompositeVerifyOptionsFromGrant(params.grant),
    resolveFsSentinel: () => params.fsSentinel ?? peekSharedLabRunner()?.fsSentinelFor(params.runId),
  })

  const useDoubleReplay = params.doubleReplay === true
  const verdict = await verifyScript({
    candidate: { name: `agent-proof-${params.runId}.ts`, runtime: 'ts', code },
    openAttempt,
    ...(params.runId ? { runId: params.runId } : {}),
    signal: params.signal,
    fastFailOnAttempt1: true,
    ...(useDoubleReplay ? { doubleReplay: true } : {}),
    ...(params.usageHint ? { usageHint: params.usageHint } : {}),
  })
  const transcriptDigests = verdict.attempts.map(attempt => attempt.transcriptDigest).filter(Boolean)

  const latestCapture = attempts.get(2) ?? attempts.get(1) ?? null
  const transcriptRecords = latestCapture?.transcript.list() ?? []
  const hostTranscript = latestCapture?.hostTranscript ?? null
  const touchedHandles = new Set<string>()
  for (const cap of attempts.values()) {
    for (const rec of cap.transcript.list()) {
      if (rec.artifact?.capabilityHandle) touchedHandles.add(rec.artifact.capabilityHandle)
      if (rec.artifact?.derivedCapabilityId) touchedHandles.add(rec.artifact.derivedCapabilityId)
    }
  }
  const sealedCapabilities = vault.list().filter(
    meta => !handlesBefore.has(meta.handle) || touchedHandles.has(meta.handle),
  )

  // Multi-hop CompositeProofReceipt path: confirms from Attempt 1's clean host-signed receipt by default,
  // or requires both fresh sessions to verify and agree when `doubleReplay: true`. The decision is the pure
  // R3-05 kernel `evaluateCompositeScriptVerdict` (`src/server/kernel/receipts/composite-script.ts`); this
  // shell only relays it with the chosen attempt's host-recorded exchanges and script attribution.
  const a1 = attempts.get(1), a2 = attempts.get(2)
  const chosenCapture = (useDoubleReplay ? a2 : a1) ?? a1
  const compositeDecision = evaluateCompositeScriptVerdict({
    verdict,
    doubleReplay: useDoubleReplay,
    firstComposites: a1?.composites,
    secondComposites: a2?.composites,
    claimTitle: chosenCapture?.title ?? verdict.claimTitle ?? params.title?.trim(),
  })
  if (compositeDecision && chosenCapture) {
    const exchanges = factLogToScriptExchanges(chosenCapture.factLog, workerSanitizer)
    return {
      verdict: compositeDecision.verdict, exchanges, receipt: null, compositeReceipt: compositeDecision.composite,
      vulnClass: compositeDecision.kind === 'confirmed' ? compositeDecision.composite.receipt.terminalVulnClass : null,
      transcriptDigests, sealedCapabilities, transcriptRecords, hostTranscript,
      claimTitle: compositeDecision.claimTitle, severity: chosenCapture.severity, description: chosenCapture.description,
    }
  }
  return buildAgentScriptProofOutcome({
    params, verdict, attempts, a1, a2, latestCapture, workerSanitizer,
    transcriptDigests, sealedCapabilities, transcriptRecords, hostTranscript,
  })
}

export async function retestPersistedAgentScript(
  envelope: AgentScriptProofEnvelope,
  params: VerifyReplaySpecParams & {
    origin?: string
    capabilityVault?: DerivedCapabilityVault
    compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  },
): Promise<RetestReplayResult> {
  if (envelope.runtime !== 'ts') return legacyPythonRetestResult(envelope)
  const integrity = verifyPersistedScriptIntegrity(envelope)
  if (!integrity.ok) return integrityMismatchRetestResult(envelope, integrity)
  const origin = params.origin?.trim() ?? ''
  const result = await runAgentScriptProof({
    script: envelope.script,
    runtime: envelope.runtime,
    ...(envelope.vulnClass ? { title: `${envelope.vulnClass} agent proof retest` } : {}),
    broker: params.broker,
    grant: params.grant,
    backend: params.backend,
    runId: params.runId ?? 'retest',
    assignmentId: params.assignmentId ?? 'retest',
    targetOrigins: origin ? [origin] : [],
    signal: params.signal,
    ...(params.canaryBroker ? { canaryBroker: params.canaryBroker } : {}),
    ...(params.capabilityVault ? { capabilityVault: params.capabilityVault } : {}),
    ...(params.compositeVerifyOptions ? { compositeVerifyOptions: params.compositeVerifyOptions } : {}),
  })
  return buildAgentScriptRetestResult(envelope, result, params)
}
