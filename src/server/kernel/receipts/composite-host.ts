/**
 * Pure host-origin / terminal-exchange judgment for agent-script proofs (W4-A2, `D1=A`, R3-05 kernel).
 *
 * Extracted verbatim from the inline verification shell (`src/server/verify/inline/exec-verify.ts`) so
 * the verdict-relevant decisions stay inside the independently reviewed confirmation kernel while the
 * shell (store writes, broker replays, worker re-runs) leaves it:
 *   - `resolveCompositeTerminalExchange` / `inspectCompositeHostOrigin`: a composite receipt's
 *     authoritative origin comes strictly from the host-signed terminal exchange (R3-H-15), and every
 *     hop's declared origin must agree with its cited host-signed exchanges (R3-H-13);
 *   - `selectCitedReceiptExchange` / `resolveVerifiedProofTerminal`: the verified terminal is derived
 *     only from cited host-recorded exchanges, never from worker-declared targets (E1);
 *   - `resolveAgentProofPersistenceGate`: the D2 + E1 + A4 promotion gate shared by first persistence
 *     and re-verification.
 *
 * Synchronous and side-effect free: value imports are limited to other confirmation-kernel modules.
 */
import type { CompositeProofReceipt, CompositeReceiptVerification } from '../../composite-receipt.ts'
import { resolveCompositeTerminalExchange as resolveCanonicalCompositeTerminalExchange } from '../../composite-terminal.ts'
import { evaluateProofPromotion, resolveProofChainShape, type VerifiedProofTerminal } from '../../oracle-spec.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import { normalizeExchangeOrigin } from '../../v8-oracle-families.ts'

/** Host-recorded exchange view derived strictly from signed host transcripts / broker exchanges. */
export interface HostRecordedExchangeView {
  exchangeId: string
  origin: string
  method: string | null
  pathAndQuery: string
  status: number | null
  sessionRole: string | null
}

/** Composite bundle fields the persistence gate reads (structural, so the kernel never imports the I/O shell). */
export interface CompositeProofBundleView {
  receipt: CompositeProofReceipt
  verification: Pick<CompositeReceiptVerification, 'confirmed'>
}

/** Uppercase HTTP method token; empty and wildcard `ANY` normalize to null. */
export function normalizeMethodToken(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const upper = raw.trim().toUpperCase()
  if (!upper || upper === 'ANY') return null
  return upper
}

/**
 * Origin comparison key (scheme + host + non-default port, lowercase) via the shared confirmation-kernel
 * origin-parity primitive; an unparseable origin keys to `''` (never equal to a valid origin).
 */
function signedOriginKey(origin: string): string {
  return normalizeExchangeOrigin({ origin }) ?? ''
}

export function resolveCompositeTerminalExchange(
  receipt: CompositeProofReceipt,
  exchangeById: ReadonlyMap<string, HostRecordedExchangeView>,
): HostRecordedExchangeView | undefined {
  return resolveCanonicalCompositeTerminalExchange(receipt, exchangeById)
}

/**
 * R3-H-15: Derive a composite receipt's authoritative origin strictly from the terminal exchange's
 * host-signed `origin` in the transcript, rejecting any hop whose declared origin disagrees with
 * its cited host-signed exchanges. D2=B: EVERY cited exchange on a non-terminal hop (controls included)
 * must agree with the hop's declared origin — a mixed-origin hop such as a cross-origin denied control
 * beside a succeeding probe never passes via a single matching exchange. Terminal-hop control-vs-probe
 * origin parity is enforced on the verdict path (`verifyHopTargetsAgainstExchanges` and terminal-control
 * selection in `composite-receipt.ts`) before any composite reaches this persistence gate.
 */
export function inspectCompositeHostOrigin(
  receipt: CompositeProofReceipt,
  exchangeById: ReadonlyMap<string, HostRecordedExchangeView>,
): { ok: true; origin: string; terminalExchange: HostRecordedExchangeView } | { ok: false; reason: string } {
  const terminalHop = receipt.hops.find(h => h.hopId === receipt.terminalImpact?.terminalHopId)
    ?? receipt.hops[receipt.hops.length - 1]
  const terminalExchange = resolveCompositeTerminalExchange(receipt, exchangeById)
  const signedOrigin = terminalExchange?.origin?.trim() ?? ''
  const normalizedSigned = signedOrigin ? signedOriginKey(signedOrigin) : ''
  if (!terminalExchange || !normalizedSigned) {
    return {
      ok: false,
      reason: 'CompositeProofReceipt is missing a host-signed terminal exchange with a valid origin.',
    }
  }
  const declaredTerminalOrigin = terminalHop?.target?.origin?.trim() ?? ''
  if (declaredTerminalOrigin && signedOriginKey(declaredTerminalOrigin) !== normalizedSigned) {
    return {
      ok: false,
      reason: `CompositeProofReceipt terminal hop "${terminalHop?.hopId ?? 'terminal'}" declared origin "${declaredTerminalOrigin}" disagrees with host-signed terminal exchange "${terminalExchange.exchangeId}" origin "${signedOrigin}".`,
    }
  }
  if (terminalHop && receipt.terminalImpact?.terminalExchangeId && terminalHop.exchangeIds.length > 1) {
    const citedTerm = terminalHop.exchangeIds.map(id => exchangeById.get(id)).filter((ex): ex is HostRecordedExchangeView => Boolean(ex))
    const termWithOrigin = citedTerm.filter(ex => ex.origin.trim())
    if (citedTerm.length > 0 && (termWithOrigin.length !== citedTerm.length || !termWithOrigin.every(ex => signedOriginKey(ex.origin) === normalizedSigned))) {
      return {
        ok: false,
        reason: `CompositeProofReceipt terminal hop "${terminalHop.hopId}" cites mixed-origin or missing-origin exchanges against host-signed terminal exchange "${terminalExchange.exchangeId}" origin "${signedOrigin}".`,
      }
    }
  }
  for (const hop of receipt.hops) {
    if (hop === terminalHop) continue
    const declaredHopOrigin = hop.target?.origin?.trim() ?? ''
    if (!declaredHopOrigin || !hop.exchangeIds.length) continue
    const cited = hop.exchangeIds
      .map(id => exchangeById.get(id))
      .filter((ex): ex is HostRecordedExchangeView => Boolean(ex))
    const withOrigin = cited.filter(ex => ex.origin.trim())
    const normalizedDeclared = signedOriginKey(declaredHopOrigin)
    if (cited.length > 0 && (!normalizedDeclared || withOrigin.length !== cited.length || !withOrigin.every(ex => signedOriginKey(ex.origin) === normalizedDeclared))) {
      return {
        ok: false,
        reason: `CompositeProofReceipt hop "${hop.hopId}" declared origin "${declaredHopOrigin}" disagrees with its cited host-signed exchanges.`,
      }
    }
  }
  return { ok: true, origin: signedOrigin, terminalExchange }
}

/** Single-hop receipt's cited host exchange naming the proven target (first cited probe, else first cited). */
export function selectCitedReceiptExchange(receipt: Pick<ProofReceipt, 'exchangeIds'> | null, exchangeById: ReadonlyMap<string, HostRecordedExchangeView>, requireOrigin = false): HostRecordedExchangeView | undefined {
  const matched = (receipt?.exchangeIds ?? []).map(id => exchangeById.get(id)).filter((ex): ex is HostRecordedExchangeView => Boolean(ex && (!requireOrigin || ex.origin)))
  return matched.find(ex => ex.sessionRole === 'probe') ?? matched[0]
}

/**
 * E1: verified terminal `{ method, endpoint, terminalExchangeId }` from the canonical host-signed
 * composite terminal or the cited single-hop exchange — never worker-declared targets or uncited
 * traffic. Null when no cited host-recorded exchange carries both a method and an endpoint.
 */
export function resolveVerifiedProofTerminal(input: { compositeReceipt: CompositeProofReceipt | null; receipt: Pick<ProofReceipt, 'exchangeIds'> | null; exchangeById: ReadonlyMap<string, HostRecordedExchangeView> }): VerifiedProofTerminal | null {
  const ex = input.compositeReceipt ? resolveCompositeTerminalExchange(input.compositeReceipt, input.exchangeById) : selectCitedReceiptExchange(input.receipt, input.exchangeById)
  const method = normalizeMethodToken(ex?.method), endpoint = ex?.pathAndQuery.trim()
  return ex && method && endpoint ? { method, endpoint: endpoint.startsWith('/') ? endpoint : `/${endpoint}`, terminalExchangeId: ex.exchangeId } : null
}

/** D2 + E1 + A4 persistence gate shared by first persistence and re-verification of script proofs. */
export function resolveAgentProofPersistenceGate(composite: CompositeProofBundleView | null, receipt: Pick<ProofReceipt, 'exchangeIds'> | null, receiptClass: string, exchangeById: ReadonlyMap<string, HostRecordedExchangeView>) {
  const confirmedCompositeReceipt = composite?.verification.confirmed === true ? composite.receipt : null
  const verifiedTerminal = resolveVerifiedProofTerminal({ compositeReceipt: confirmedCompositeReceipt, receipt, exchangeById })
  const promotion = evaluateProofPromotion({ receiptClass, verifiedTerminal })
  const note = promotion.status === 'needs_review' ? promotion.note : null
  const promoted = promotion.status === 'confirmed'
  return { verifiedTerminal, chainShape: resolveProofChainShape(composite), promotion, promoted, note }
}
