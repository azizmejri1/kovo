/**
 * Pure R3-05 confirmation-kernel verdict for multi-hop `CompositeProofReceipt` agent proof scripts (W4-A3).
 *
 * `runAgentScriptProof` (the demoted I/O shell `src/server/verify/script/agent-script-proof.ts`, layer
 * `verify`) runs the script attempts and collects each attempt's host-verified composites; the decision
 * whether those composites CONFIRM the finding lives here:
 *   - the relayed `kovo_verify` script-replay attempts must be clean (nonce bound, exit 0, valid
 *     signatures, no unhandled 5xx) — both fresh sessions with distinct nonces under `doubleReplay`;
 *   - attempt 1 must carry a host-confirmed composite (and attempt 2 too under `doubleReplay`), the
 *     deepest confirmed composite per attempt is chosen, and under `doubleReplay` both chosen composites
 *     must agree on chain identity (chain id, terminal class, hop count, terminal endpoint, oracle family)
 *     or the verdict fails closed with `transcript_mismatch`.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { normalizeCompositeTerminalEndpoint } from '../../causal-proof-compiler.ts'
import type { CompositeProofReceipt, CompositeReceiptVerification } from '../../composite-receipt.ts'
import type { VerifyVerdict } from './script-replay.ts'

export interface V8CompositeProofBundle {
  receipt: CompositeProofReceipt
  verification: CompositeReceiptVerification
  hopActors: Record<string, string | null>
}

export function compositeProofsAgreeAcrossAttempts(
  c1: V8CompositeProofBundle,
  c2: V8CompositeProofBundle,
): boolean {
  const chainId1 = typeof c1?.receipt?.chainId === 'string' ? c1.receipt.chainId.trim() : ''
  const chainId2 = typeof c2?.receipt?.chainId === 'string' ? c2.receipt.chainId.trim() : ''
  const class1 = typeof c1?.receipt?.terminalVulnClass === 'string' ? c1.receipt.terminalVulnClass.trim() : ''
  const class2 = typeof c2?.receipt?.terminalVulnClass === 'string' ? c2.receipt.terminalVulnClass.trim() : ''
  if (!chainId1 || !chainId2 || !class1 || !class2) return false
  if (!Array.isArray(c1.receipt.hops) || !Array.isArray(c2.receipt.hops) || c1.receipt.hops.length === 0) return false
  const termEntity1 = c1.receipt.hops.find(h => h.hopId === c1.receipt.terminalImpact.terminalHopId)?.entityId
  const termEntity2 = c2.receipt.hops.find(h => h.hopId === c2.receipt.terminalImpact.terminalHopId)?.entityId
  const endpoint1 = normalizeCompositeTerminalEndpoint(c1.verification.terminalEndpoint, termEntity1)
  const endpoint2 = normalizeCompositeTerminalEndpoint(c2.verification.terminalEndpoint, termEntity2)
  const family1 = (c1.verification.terminalOracleFamily ?? c1.receipt.terminalImpact.oracleFamily ?? '').trim()
  const family2 = (c2.verification.terminalOracleFamily ?? c2.receipt.terminalImpact.oracleFamily ?? '').trim()
  return chainId1 === chainId2
    && class1 === class2
    && c1.receipt.hops.length === c2.receipt.hops.length
    && endpoint1 === endpoint2
    && family1 === family2
}

/**
 * Deepest confirmed composite of one script attempt: most hops wins, later wins ties, so a full chain
 * confirmed after an earlier shorter prefix is never discarded for that prefix.
 */
export function selectDeepestConfirmedComposite(composites: readonly V8CompositeProofBundle[] | undefined): V8CompositeProofBundle | null {
  let best: V8CompositeProofBundle | null = null
  const depth = (c: V8CompositeProofBundle): number => {
    const hc = c.verification.hopCount
    return typeof hc === 'number' && Number.isFinite(hc) && hc > 0 ? hc : c.receipt.hops.length
  }
  for (const c of composites ?? []) {
    if (!c?.verification || !c.receipt) continue
    if (c.verification.confirmed !== true) continue
    if (c.verification.verdict !== undefined && c.verification.verdict !== 'confirmed') continue
    if (c.verification.failedStage) continue
    if (!Array.isArray(c.receipt.hops) || c.receipt.hops.length === 0) continue
    if (typeof c.receipt.chainId !== 'string' || !c.receipt.chainId.trim()) continue
    if (typeof c.receipt.terminalVulnClass !== 'string' || !c.receipt.terminalVulnClass.trim()) continue
    if (!best || depth(c) >= depth(best)) best = c
  }
  return best
}

export interface CompositeScriptVerdictInput {
  /** The relayed `kovo_verify` script-replay verdict (`evaluateScriptReplayVerdict`). */
  readonly verdict: VerifyVerdict
  /** Explicit opt-in: require BOTH fresh sessions to verify and agree. */
  readonly doubleReplay: boolean
  /** Host-verified composites collected during attempt 1 / attempt 2. */
  readonly firstComposites: readonly V8CompositeProofBundle[] | undefined
  readonly secondComposites: readonly V8CompositeProofBundle[] | undefined
  /** Script-declared attribution title (never evidence); defaults to `<terminalVulnClass> multi-hop chain`. */
  readonly claimTitle: string | null | undefined
}

export interface CompositeScriptVerdict {
  /** `confirmed`: the chosen composite confirms; `chain_disagreement`: double replay disagreed (fail closed). */
  readonly kind: 'confirmed' | 'chain_disagreement'
  readonly verdict: VerifyVerdict
  /** Chosen composite (attempt 2's under `doubleReplay`, else attempt 1's). */
  readonly composite: V8CompositeProofBundle
  readonly claimTitle: string
}

/**
 * Decide the multi-hop composite verdict of an agent proof script. Returns `null` when the composite
 * path does not apply (unclean sessions or no host-confirmed composite), so the caller falls through
 * to the rejected-composite / single-hop receipt paths.
 */
export function evaluateCompositeScriptVerdict(input: CompositeScriptVerdictInput): CompositeScriptVerdict | null {
  const { verdict, doubleReplay } = input
  if (!verdict || !Array.isArray(verdict.attempts)) return null
  const r1 = verdict.attempts[0], r2 = verdict.attempts[1]
  const confirmedComp1 = selectDeepestConfirmedComposite(input.firstComposites)
  const confirmedComp2 = selectDeepestConfirmedComposite(input.secondComposites)
  const isClean = (r: VerifyVerdict['attempts'][number] | undefined): boolean =>
    Boolean(
      r
      && typeof r.nonce === 'string'
      && r.nonce.trim().length > 0
      && !r.nonceMismatch
      && r.exitCode === 0
      && r.signaturesValid === true
      && r.rejectedBy !== 'server_error'
      && r.rejectedBy !== 'execution'
      && r.rejectedBy !== 'nonce',
    )
  const sessionsClean = doubleReplay
    ? (isClean(r1) && isClean(r2) && r1!.nonce.trim() !== r2!.nonce.trim())
    : isClean(r1)
  if (!sessionsClean || !confirmedComp1 || (doubleReplay && !confirmedComp2)) return null

  const chosenComposite = (doubleReplay ? confirmedComp2 : confirmedComp1)!
  const claimTitle = input.claimTitle ?? `${chosenComposite.receipt.terminalVulnClass} multi-hop chain`
  if (doubleReplay && confirmedComp2 && !compositeProofsAgreeAcrossAttempts(confirmedComp1, confirmedComp2)) {
    return {
      kind: 'chain_disagreement',
      composite: chosenComposite,
      claimTitle,
      verdict: {
        ...verdict, confirmed: false, reason: 'transcript_mismatch', rejectedBy: 'composite_receipt',
        detail: `Both fresh runs verified CompositeProofReceipt, but they disagreed on chain identity (${confirmedComp1.receipt.chainId}/${confirmedComp1.receipt.terminalVulnClass} vs ${confirmedComp2.receipt.chainId}/${confirmedComp2.receipt.terminalVulnClass}).`,
      },
    }
  }
  return {
    kind: 'confirmed',
    composite: chosenComposite,
    claimTitle,
    verdict: {
      ...verdict, confirmed: true, reason: 'confirmed', rejectedBy: null, missingEvidence: [], disagreements: [],
      claimTitle,
      detail: `${doubleReplay ? 'Both fresh runs' : 'Fresh 1x clean host-signed run'} confirmed ${chosenComposite.receipt.hops.length}-hop CompositeProofReceipt (${chosenComposite.receipt.chainId}, ${chosenComposite.receipt.terminalVulnClass}, ${chosenComposite.verification.verifiedEdges.length} verified edge(s)).`,
      attempts: verdict.attempts.map(att => ({ ...att, oraclePassed: true, failures: [], rejectedBy: null, missingEvidence: [] })),
    },
  }
}
