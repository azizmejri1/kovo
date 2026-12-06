/**
 * ProofReceipt — the single confirmation primitive.
 *
 * A finding is `runtime_confirmed` only when a receipt names the vulnerability class, the exact
 * target, the host-recorded exchanges/Signed OOB events that carry the proof, and the behavioural
 * delta it claims. `verifyReceipt()` re-derives that claim from the transcript with the shared
 * `oracle-invariants` model in-process (~1 ms): it never trusts a model-authored summary, a
 * declarative spec, nor a receipt field by itself.
 *
 * The receipt is deliberately transport-agnostic. The floor replays (HTTP), the async path
 * promotes a durable `pending_oob` callback, and the browser path records traces — all three
 * produce the same artifact, so promotion, patch retest, and reporting share one confirmation
 * path instead of three.
 */
import { createHmac, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import { isHttp2xx as is2xxStatus, isHttpAuthDenied } from './kernel/fact-graph/predicates.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from './kernel/support/typed-outcome.ts'
import {
  HOST_DISCLOSURE_SECRET_PATTERNS,
  constructHostEvidence,
  deriveHostObservedDeletionTenant,
  deriveHostObservedRequiredRole,
  isAdminDisclosureSurfaceForLowerRole,
  isHostEvidence,
  type ArmProvenance,
  type HostEvidence,
  type HostSanitizedReceipt,
} from './evidence-provenance.ts'
import { NonceLedger, hashNoncePayload, stampMatchesChallengeId, type NonceBinding, type NonceStamp } from './nonce-ledger.ts'
import {
  HostFactLog,
  deriveCredentialPlacement,
  hasVaultScrubbedRequestPlane,
  hasVaultScrubbedToken,
  isReservedEvidenceRole,
  parseBodyFromCarrierText,
  type HostCredentialPlacement,
  type HostExchangeFact,
  type WireCredentialProvenance,
} from './host-fact-log.ts'
import {
  assessImpactEvidence,
  assessInjectionImpact,
  assessStatusOnlyDivergence,
  deniedControlTenantCompatible, flattenJson, hasForeignTenantOrOwnerDisclosure, isDeniedControlStatus, isUnknownDerivedPrincipal,
  isObjectScopedRequest,
  knownOracleEvent,
  routeFamily,
  stepMutatesState,
} from './oracle-invariants.ts'
import type { ImpactClass, ImpactInput, ImpactStep, RoleName } from './oracle-invariants.ts'
import {
  assessBooleanDifferential,
  hasEqualLengthAndCharMultiset,
  stepToBooleanArm, uncitedBooleanPairRound,
  verifyBooleanTriangleBinding,
  verifyStampedBooleanPairRound as verifyStampedBooleanPairRoundKernel,
  type BooleanDifferentialArm,
  type BooleanDifferentialRound,
} from './proof-kernel/boolean-differential.ts'
import {
  AUTH_BYPASS_PARAM_KEY_RE,
  AUTH_OR_BYPASS_HEADER_RE,
  carrierEchoesSignedUrlNeedles,
  carrierReflectsExpressionOutput,
  extractSignedUrlNeedlesFromResponse,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
  type NormalizedRequestCarrier,
  type RequestCarrierInput,
} from './proof-kernel/reflection.ts'
import { assertLegitimateControl, transcriptEntryToControlExchange } from './proof-kernel/control-legitimacy.ts'
import { evaluateMustBeNonPublicStage } from './proof-kernel/publicness.ts'
export { normalizeRequestCarrier }
export type { NormalizedRequestCarrier, RequestCarrierInput }
import { hasBracketingBaselineDelta, selectVerifiedPostMutationReadback } from './kernel/invariants/state-witness.ts'; import { evaluateOriginParity, extractTenantMarkers, intermediateLifecycleState, isCapabilityMintReadback, isJobOrHandleStub, normalizeExchangeOrigin } from './v8-oracle-families.ts'
import { isKernelRecipeAllowedForSpecKind, kernelOriginSchema } from './kernel/support/conversion-guards.ts'
import { deriveBooleanRemediationCode, deriveImpactRemediationCode, type OracleFailureCode } from './retry-governor.ts'
export { kernelOriginSchema }
import { assessSignedUrlMintDifferential, type SignedUrlMintExchange } from './kernel/support/signed-url-mint.ts'
import {
  DEFAULT_ORACLE_SPEC_REGISTRY,
  canonicalVulnClassForImpact,
  isAuthBypassLabel,
  isConservedBalanceLabel,
  isOobLabel,
  isSignedUrlMintLabel,
  resolveImpactClassForLabel,
  resolveReceiptRule,
} from './oracle-spec.ts'

export const receiptIdSchema = z.string().trim().min(1).max(128)

export const proofReceiptSchema = z.object({
  /** Machine-readable class (bola, ssrf, xxe, blind_sqli, xss_stored, ...). */
  vulnClass: z.string().trim().min(1).max(64),
  target: z.object({
    origin: kernelOriginSchema,
    method: z.string().trim().regex(/^[A-Z]{1,10}$/).optional(),
    pathAndQuery: z.string().trim().min(1).max(4096).optional(),
    param: z.string().trim().min(1).max(128).optional(),
  }),
  exchangeIds: z.array(receiptIdSchema).max(32).default([]),
  oobEventIds: z.array(receiptIdSchema).max(16).default([]),
  browserTraceIds: z.array(receiptIdSchema).max(16).default([]),
  claimedDelta: z.string().trim().min(1).max(1200),
  /** Declared impact-oracle events, checked against the known set (never evidence by itself). */
  oracleEvents: z.array(z.string().trim().min(1).max(48)).max(8).optional(),
  requiredRole: z.enum(['viewer', 'member', 'admin', 'owner']).optional(),
  resourceTenant: z.string().trim().min(1).max(64).optional(),
  expectControlDenied: z.boolean().optional(),
  /** Non-secret credential value shapes asserted by the proof (re-tested against the bodies). */
  proofPatterns: z.array(z.string().trim().min(4).max(200)).max(4).optional(),
  /** When the injected value reached the target; a callback before this is not causal. */
  injectedAtMs: z.number().int().nonnegative().optional(),
  /** Optional conserved-balance hints for `conserved_balance` receipts (always verified against host JSON). */
  conservedBalance: z.object({
    balanceField: z.string().trim().min(1).max(64).optional(),
    capField: z.string().trim().min(1).max(64).optional(),
    unitDebit: z.number().positive().optional(),
  }).optional(),
})
export type ProofReceipt = z.output<typeof proofReceiptSchema>

export type ExpressionConstructFamily = 'ssti' | 'cmdi' | 'sqli' | 'expression'

export interface HostMintedExpressionChallenge {
  readonly challengeId: string
  readonly family: ExpressionConstructFamily
  readonly operandA: number
  readonly operandB: number
  readonly operator: '*' | '+'
  readonly expectedOutput: string
  readonly expressionSyntax: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export type TimingConstructFamily = 'sqli' | 'nosqli' | 'cmdi' | 'timing'

export interface HostMintedTimingChallenge {
  readonly challengeId: string
  readonly family: TimingConstructFamily
  readonly delayMs: number
  readonly controlDelayMs: 0
  readonly delayToken: string
  readonly controlToken: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export interface HostMintedRedirectCanary {
  readonly canaryId: string
  readonly host: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export type BooleanPairStyle = 'numeric' | 'single_quote' | 'double_quote'
export type BooleanPairArm = 'baseline' | 'true' | 'false'

export interface HostMintedBooleanPairChallenge {
  readonly challengeId: string
  readonly baseValue: string
  readonly style: BooleanPairStyle
  readonly param?: string | null
  readonly trueSuffix: string
  readonly falseSuffix: string
  readonly trueValue: string
  readonly falseValue: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

/**
 * R4-C-1: Per-exchange host-stamped boolean-pair binding.
 * Stamped by the host on baseline/true/false exchanges at send time so `verifyReceipt()`
 * enforces host-minted equal-length, same-character-multiset predicate pairs and rejects
 * worker-chosen boolean triangles on both `boolean` and `status_differential` rules.
 */
export interface HostStampedBooleanPair {
  readonly challengeId: string
  readonly arm: BooleanPairArm
  readonly mintedValue: string
  readonly baseValue: string
  readonly trueValue: string
  readonly falseValue: string
  readonly param?: string | null
  readonly style?: BooleanPairStyle
  readonly nonceStamp?: NonceStamp
}

const expressionPayloadDigest = (c: Omit<HostMintedExpressionChallenge, 'nonceStamp'>) =>
  hashNoncePayload({ challengeId: c.challengeId, family: c.family, operandA: c.operandA, operandB: c.operandB, operator: c.operator, expectedOutput: c.expectedOutput, expressionSyntax: c.expressionSyntax, mintedAtMs: c.mintedAtMs })
const timingPayloadDigest = (c: Omit<HostMintedTimingChallenge, 'nonceStamp'>) =>
  hashNoncePayload({ challengeId: c.challengeId, family: c.family, delayMs: c.delayMs, controlDelayMs: c.controlDelayMs, delayToken: c.delayToken, controlToken: c.controlToken, mintedAtMs: c.mintedAtMs })
const redirectPayloadDigest = (c: Omit<HostMintedRedirectCanary, 'nonceStamp'>) =>
  hashNoncePayload({ canaryId: c.canaryId, host: c.host, mintedAtMs: c.mintedAtMs })
const booleanPairPayloadDigest = (c: Omit<HostMintedBooleanPairChallenge, 'nonceStamp'>) =>
  hashNoncePayload({ challengeId: c.challengeId, baseValue: c.baseValue, style: c.style, ...(c.param !== undefined ? { param: c.param } : {}), trueSuffix: c.trueSuffix, falseSuffix: c.falseSuffix, trueValue: c.trueValue, falseValue: c.falseValue, mintedAtMs: c.mintedAtMs })

/**
 * HostMintedOracle — host-owned randomized oracle state backed by per-run HMAC `NonceLedger`
 * (`R3-16`, Move A Part 3a: R2-C-6, H-15, R2-H-13; R4-C-1 host-minted boolean pairs).
 */
export class HostMintedOracle {
  readonly ledger: NonceLedger
  private readonly expressionChallenges = new Map<string, HostMintedExpressionChallenge>()
  private readonly recentExpressionOutputs = new Set<string>()
  private readonly timingChallenges = new Map<string, HostMintedTimingChallenge>()
  private readonly redirectCanaries = new Map<string, HostMintedRedirectCanary>()
  private readonly booleanPairs = new Map<string, HostMintedBooleanPairChallenge>()

  constructor(ledger?: NonceLedger) { this.ledger = ledger ?? new NonceLedger() }
  citeChallenge(stampIdOrStamp: string | NonceStamp): boolean { return this.ledger.citeStamp(stampIdOrStamp) }
  private capMap<K, V>(map: Map<K, V>): void { if (map.size > 512) { const oldest = map.keys().next().value; if (oldest !== undefined) map.delete(oldest) } }

  mintExpressionChallenge(family: ExpressionConstructFamily = 'ssti', operator: '*' | '+' = '*', binding?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedExpressionChallenge {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintExpressionChallenge requires a host runId.')
    let operandA = 0, operandB = 0, expectedOutput = ''
    for (let i = 0; i < 32; i++) {
      operandA = randomInt(113, 997); operandB = randomInt(113, 997)
      if (operandA === operandB) operandB = operandA === 996 ? 113 : operandA + 1
      const o = expectedOutput = String(operator === '+' ? operandA + operandB : operandA * operandB)
      if (o.length > 5 && !o.includes(`${operandA}`) && !o.includes(`${operandB}`) && !this.recentExpressionOutputs.has(o)) break
    }
    this.recentExpressionOutputs.add(expectedOutput)
    if (this.recentExpressionOutputs.size > 512) { const oldest = this.recentExpressionOutputs.values().next().value; if (oldest !== undefined) this.recentExpressionOutputs.delete(oldest) }
    const challengeId = `expr_${randomUUID()}`, mintedAtMs = 0
    const base = { challengeId, family, operandA, operandB, operator, expectedOutput, expressionSyntax: `${operandA}${operator}${operandB}`, mintedAtMs }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'expression' }, base, { stampId: challengeId, mintedAtMs })
    const challenge: HostMintedExpressionChallenge = Object.freeze({ ...base, nonceStamp })
    this.expressionChallenges.set(challengeId, challenge); this.capMap(this.expressionChallenges)
    return challenge
  }

  bindExpressionChallenge(challenge: HostMintedExpressionChallenge, binding: Partial<Omit<NonceBinding, 'runId' | 'oracleId'>>, suffix?: string): HostMintedExpressionChallenge {
    const bound = challenge.nonceStamp ? this.ledger.bindStamp(challenge.nonceStamp, binding, suffix) : null
    return bound ? Object.freeze({ ...challenge, nonceStamp: bound }) : challenge
  }

  getExpressionChallenge(challengeId: string, expectedRunId?: string): HostMintedExpressionChallenge | undefined {
    return this.expressionChallenges.get(challengeId) ?? this.ledger.getVerifiedPayload<HostMintedExpressionChallenge>(challengeId, expectedRunId) ?? undefined
  }

  verifyExpressionChallenge(challenge: HostMintedExpressionChallenge | null | undefined, expected?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedExpressionChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !challenge || typeof challenge.challengeId !== 'string') return null
    const stampCandidate = challenge.nonceStamp
    const stored = this.expressionChallenges.get(challenge.challengeId)
      ?? (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, challenge.challengeId) ? this.ledger.getVerifiedPayload<HostMintedExpressionChallenge>(stampCandidate.stampId, runId) : null)
    if (!stored || stored.challengeId !== challenge.challengeId) return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, challenge.challengeId)) return null
    const payloadDigest = expressionPayloadDigest(stored)
    if (!this.ledger.verifyStamp(stamp, { ...expected, runId, oracleId: 'expression', payloadDigest })) return null
    const expectedOut = stored.operator === '+' ? String(stored.operandA + stored.operandB) : String(stored.operandA * stored.operandB)
    return (stored.family === challenge.family && stored.operandA === challenge.operandA && stored.operandB === challenge.operandB && stored.operator === challenge.operator && stored.expectedOutput === expectedOut && challenge.expectedOutput === expectedOut && stored.mintedAtMs === challenge.mintedAtMs) ? stored : null
  }

  mintTimingChallenge(family: TimingConstructFamily = 'sqli', delayMs = 2_000, tokens?: { delayToken?: string; controlToken?: string }, binding?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedTimingChallenge {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintTimingChallenge requires a host runId.')
    const safeDelayMs = Math.max(1_000, Math.min(Math.round(delayMs), 15_000)), delaySec = Math.max(1, Math.round(safeDelayMs / 1000))
    const defaultDelayToken = family === 'sqli' ? `SLEEP(${delaySec})` : family === 'cmdi' ? `sleep ${delaySec}` : family === 'nosqli' ? `sleep(${safeDelayMs})` : `delay=${safeDelayMs}`
    const defaultControlToken = family === 'sqli' ? 'SLEEP(0)' : family === 'cmdi' ? 'sleep 0' : family === 'nosqli' ? 'sleep(0)' : 'delay=0'
    const challengeId = `time_${randomUUID()}`, mintedAtMs = 0
    const base = { challengeId, family, delayMs: safeDelayMs, controlDelayMs: 0 as const, delayToken: tokens?.delayToken?.trim() || defaultDelayToken, controlToken: tokens?.controlToken?.trim() || defaultControlToken, mintedAtMs }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'timing' }, base, { stampId: challengeId, mintedAtMs })
    const challenge: HostMintedTimingChallenge = Object.freeze({ ...base, nonceStamp })
    this.timingChallenges.set(challengeId, challenge); this.capMap(this.timingChallenges)
    return challenge
  }

  stampTimingChallengeArm(challenge: HostMintedTimingChallenge, armRole: 'control' | 'probe', binding?: Partial<Omit<NonceBinding, 'runId' | 'oracleId' | 'armRole'>>): HostMintedTimingChallenge {
    const suffix = binding?.exchangeId ? binding.exchangeId : `arm_${armRole}`
    const armStamp = challenge.nonceStamp ? this.ledger.bindStamp(challenge.nonceStamp, { ...binding, armRole }, suffix) : null
    return armStamp ? Object.freeze({ ...challenge, nonceStamp: armStamp }) : challenge
  }

  getTimingChallenge(challengeId: string, expectedRunId?: string): HostMintedTimingChallenge | undefined {
    return this.timingChallenges.get(challengeId) ?? this.ledger.getVerifiedPayload<HostMintedTimingChallenge>(challengeId, expectedRunId) ?? undefined
  }

  verifyTimingChallenge(challenge: HostMintedTimingChallenge | null | undefined, expected?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedTimingChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !challenge || typeof challenge.challengeId !== 'string') return null
    const stampCandidate = challenge.nonceStamp
    const stored = this.timingChallenges.get(challenge.challengeId)
      ?? (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, challenge.challengeId) ? this.ledger.getVerifiedPayload<HostMintedTimingChallenge>(stampCandidate.stampId, runId) : null)
    if (!stored || stored.challengeId !== challenge.challengeId) return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, challenge.challengeId)) return null
    const payloadDigest = timingPayloadDigest(stored)
    if (!this.ledger.verifyStamp(stamp, { ...expected, runId, oracleId: 'timing', payloadDigest })) return null
    return (stored.family === challenge.family && stored.delayMs === challenge.delayMs && stored.controlDelayMs === 0 && challenge.controlDelayMs === 0 && stored.delayToken === challenge.delayToken && stored.controlToken === challenge.controlToken && stored.mintedAtMs === challenge.mintedAtMs) ? stored : null
  }

  mintRedirectCanary(baseDomain = 'canary.kovo.invalid', binding?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedRedirectCanary {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintRedirectCanary requires a host runId.')
    const cleanBase = baseDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '') || 'canary.kovo.invalid'
    const host = `redir-${randomBytes(6).toString('hex')}.${cleanBase}`, canaryId = `redir_${randomUUID()}`, mintedAtMs = 0
    const base = { canaryId, host, mintedAtMs }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'redirect' }, base, { stampId: canaryId, mintedAtMs })
    const canary: HostMintedRedirectCanary = Object.freeze({ ...base, nonceStamp })
    this.redirectCanaries.set(host, canary); this.capMap(this.redirectCanaries)
    return canary
  }

  bindRedirectCanaryToExchange(canary: HostMintedRedirectCanary, exchangeId: string, extra?: { origin?: string | null; method?: string | null; route?: string | null; param?: string | null }): HostMintedRedirectCanary {
    const childStamp = canary.nonceStamp ? this.ledger.bindStampToExchange(canary.nonceStamp, exchangeId, 'probe', extra) : null
    if (!childStamp) return canary
    const bound: HostMintedRedirectCanary = Object.freeze({ ...canary, nonceStamp: childStamp })
    this.redirectCanaries.set(bound.host, bound)
    return bound
  }

  isMintedRedirectHost(host: string | null | undefined, expected?: Partial<Omit<NonceBinding, 'oracleId'>>): boolean {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !host) return false
    const canary = this.redirectCanaries.get(host.trim().toLowerCase())
    if (!canary?.nonceStamp || !stampMatchesChallengeId(canary.nonceStamp.stampId, canary.canaryId)) return false
    return this.ledger.verifyStamp(canary.nonceStamp, { ...expected, runId, oracleId: 'redirect', payloadDigest: redirectPayloadDigest(canary) }) !== null
  }

  verifyRedirectCanary(canary: HostMintedRedirectCanary | null | undefined, expected?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedRedirectCanary | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !canary || typeof canary.canaryId !== 'string' || typeof canary.host !== 'string') return null
    const stampCandidate = canary.nonceStamp
    const stored = this.redirectCanaries.get(canary.host.trim().toLowerCase())
      ?? (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, canary.canaryId) ? this.ledger.getVerifiedPayload<HostMintedRedirectCanary>(stampCandidate.stampId, runId) : null)
    if (!stored || stored.canaryId !== canary.canaryId || stored.host !== canary.host || stored.mintedAtMs !== canary.mintedAtMs) return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, canary.canaryId)) return null
    return this.ledger.verifyStamp(stamp, { ...expected, runId, oracleId: 'redirect', payloadDigest: redirectPayloadDigest(stored) }) ? stored : null
  }

  mintBooleanPair(baseValue: string, options: { style?: BooleanPairStyle; param?: string | null; deterministicKey?: string; binding?: Partial<Omit<NonceBinding, 'oracleId'>> } = {}): HostMintedBooleanPairChallenge {
    if (typeof baseValue !== 'string' || baseValue.trim().length === 0) throw new Error('mintBooleanPair requires a non-empty baseValue (empty-base standalone predicates are forbidden).')
    const runId = typeof options.binding?.runId === 'string' ? options.binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintBooleanPair requires a host runId.')
    const style: BooleanPairStyle = options.style ?? 'numeric'
    let d1: number, d2: number, d3: number, challengeId: string, mintedAtMs: number
    if (options.deterministicKey) {
      const digest = createHmac('sha256', 'kovo-floor-boolean-pair-v1').update(`${options.deterministicKey}\0${baseValue}\0${style}\0${options.param ?? ''}`, 'utf8').digest()
      d1 = (digest[0]! % 9) + 1; d2 = ((d1 + (digest[1]! % 8)) % 9) + 1; d3 = digest[2]! % 10
      challengeId = `bool_${digest.subarray(0, 16).toString('hex')}`; mintedAtMs = 0
    } else {
      d1 = randomInt(1, 10); d2 = ((d1 + randomInt(0, 8)) % 9) + 1; d3 = randomInt(0, 10)
      challengeId = `bool_${randomUUID()}`; mintedAtMs = 0
    }
    const a = d1 * 100 + d2 * 10 + d3, b = d2 * 100 + d1 * 10 + d3
    const trueSuffix = style === 'single_quote' ? `' AND '${a}'='${a}'--` : style === 'double_quote' ? `" AND "${a}"="${a}"--` : ` AND ${a}=${a}`
    const falseSuffix = style === 'single_quote' ? `' AND '${a}'='${b}'--` : style === 'double_quote' ? `" AND "${a}"="${b}"--` : ` AND ${a}=${b}`
    const base = { challengeId, baseValue, style, ...(options.param !== undefined ? { param: options.param } : {}), trueSuffix, falseSuffix, trueValue: `${baseValue}${trueSuffix}`, falseValue: `${baseValue}${falseSuffix}`, mintedAtMs }
    const nonceStamp = this.ledger.mintStamp({ param: options.param ?? null, ...options.binding, runId, oracleId: 'boolean' }, base, { stampId: challengeId, mintedAtMs })
    const pair: HostMintedBooleanPairChallenge = Object.freeze({ ...base, nonceStamp })
    this.booleanPairs.set(challengeId, pair); this.capMap(this.booleanPairs)
    return pair
  }

  stampBooleanPairArm(challenge: HostMintedBooleanPairChallenge, arm: BooleanPairArm, binding?: Partial<Omit<NonceBinding, 'runId' | 'oracleId' | 'armRole'>>): HostStampedBooleanPair {
    const mintedValue = arm === 'baseline' ? challenge.baseValue : arm === 'true' ? challenge.trueValue : challenge.falseValue
    const armStamp = challenge.nonceStamp
      ? (this.ledger.bindStamp(challenge.nonceStamp, { ...binding, armRole: arm }, binding?.exchangeId ?? `arm_${arm}`) ?? challenge.nonceStamp)
      : undefined
    return Object.freeze({ challengeId: challenge.challengeId, arm, mintedValue, baseValue: challenge.baseValue, trueValue: challenge.trueValue, falseValue: challenge.falseValue, ...(challenge.param !== undefined ? { param: challenge.param } : {}), style: challenge.style, ...(armStamp ? { nonceStamp: armStamp } : {}) })
  }

  getBooleanPair(challengeId: string, expectedRunId?: string): HostMintedBooleanPairChallenge | undefined {
    return this.booleanPairs.get(challengeId) ?? this.ledger.getVerifiedPayload<HostMintedBooleanPairChallenge>(challengeId, expectedRunId) ?? undefined
  }

  verifyBooleanPair(stamp: HostStampedBooleanPair | null | undefined, expected?: Partial<Omit<NonceBinding, 'oracleId'>>): HostMintedBooleanPairChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !stamp || typeof stamp.challengeId !== 'string') return null
    const stampCandidate = stamp.nonceStamp
    const stored = this.booleanPairs.get(stamp.challengeId)
      ?? (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, stamp.challengeId) ? this.ledger.getVerifiedPayload<HostMintedBooleanPairChallenge>(stampCandidate.stampId, runId) : null)
    if (!stored || stored.challengeId !== stamp.challengeId) return null
    const nonceStamp = stampCandidate ?? stored.nonceStamp
    if (!nonceStamp || !stampMatchesChallengeId(nonceStamp.stampId, stamp.challengeId)) return null
    const payloadDigest = booleanPairPayloadDigest(stored)
    if (!this.ledger.verifyStamp(nonceStamp, { ...expected, runId, oracleId: 'boolean', payloadDigest })) return null
    if (stored.baseValue.trim().length === 0 || !hasEqualLengthAndCharMultiset(stored.trueValue, stored.falseValue)) return null
    if (!stored.trueValue.startsWith(stored.baseValue) || !stored.falseValue.startsWith(stored.baseValue)) return null
    if (stamp.baseValue !== stored.baseValue || stamp.trueValue !== stored.trueValue || stamp.falseValue !== stored.falseValue) return null
    if (stamp.arm !== 'baseline' && stamp.arm !== 'true' && stamp.arm !== 'false') return null
    const expectedValue = stamp.arm === 'baseline' ? stored.baseValue : stamp.arm === 'true' ? stored.trueValue : stored.falseValue
    if (stamp.mintedValue !== expectedValue || (stored.param && stamp.param && stored.param !== stamp.param)) return null
    return stored
  }
}

export const defaultHostMintedOracle = new HostMintedOracle()

/** R2-H-11: Canonical HMAC signature over host-recorded OOB callback timestamp and identifiers. */
export function signOobCallback(
  event: Pick<ReceiptOobEvent, 'id' | 'callbackId' | 'canaryId' | 'token' | 'targetOrigin' | 'delivered' | 'receivedAtMs'>,
  signingKey: string,
): string {
  const canonical = JSON.stringify({
    id: event.id,
    callbackId: event.callbackId ?? null,
    canaryId: event.canaryId ?? null,
    token: event.token ?? null,
    targetOrigin: event.targetOrigin ?? null,
    delivered: event.delivered === true,
    receivedAtMs: event.receivedAtMs,
  })
  return createHmac('sha256', signingKey).update(canonical, 'utf8').digest('hex')
}

export function verifyOobCallbackSignature(event: ReceiptOobEvent, signingKey: string): boolean {
  const sig = event.callbackSignature
  if (!sig || !/^[0-9a-f]{64}$/i.test(sig)) return false
  const expected = signOobCallback(event, signingKey)
  const a = Buffer.from(sig.toLowerCase(), 'hex')
  const b = Buffer.from(expected.toLowerCase(), 'hex')
  return a.length === b.length && timingSafeEqual(a, b)
}

/** One host-recorded exchange, already mapped onto the shared impact model. */
export interface ReceiptTranscriptEntry {
  exchangeId: string
  step: ImpactStep
  /** Wall-clock duration of the exchange (timing-differential receipts). */
  durationMs?: number
  /** Host-recorded operation type (`http`, `http2`, `race`, `oob`, `browser`). */
  op?: string
  /** Host-recorded monotonic transcript sequence index (never worker-ordered). */
  seq?: number
  /** Host-recorded request start timestamp (epoch ms). */
  startedAt?: number
  /** Host-recorded request end timestamp (epoch ms). */
  endedAt?: number
  /** Host-recorded target origin of this exchange. */
  origin?: string
  /** Host-recorded primary sealed capability consumed by this exchange (if any). */
  consumedCapabilityId?: string | null
  /** Host-recorded sealed capabilities consumed by this exchange (if any). */
  consumedCapabilities?: readonly string[]
  /** Host-recorded session jar identifier (if any). */
  sessionId?: string | null
  /**
   * Text the target actually received (path, request headers, body). Used only to prove the
   * injected canary token reached the target — never to re-run a request.
   */
  carrierText?: string
  /**
   * Evidence role the recipe asked the exchange to fill (`benign_baseline`, `tautology`,
   * `contradiction`, `denied_control`, ...). The status-differential rule uses it to pair arms;
   * without it the rule falls back to inferring the triangle from status and request shape.
   */
  evidenceRole?: string
  /** C-5: Host-generated concurrent burst batch identifier. */
  raceBatchId?: string | null
  /** H-13: Host-only wire credential placement provenance. */
  credentialPlacement?: HostCredentialPlacement
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources). */
  wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  /** R2-C-9: True if the request plane carried a vault-scrubbed `[redacted:cap:...]` token. */
  requestPlaneVaultScrubbed?: boolean
  /** R2-C-6: Host-minted evaluated-expression challenge bound to this probe exchange. */
  hostExpressionChallenge?: HostMintedExpressionChallenge
  /** H-15: Host-minted timing delay challenge bound to this timing experiment. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R4-C-1: Host-minted boolean predicate pair arm bound to this exchange. */
  hostBooleanPair?: HostStampedBooleanPair
  /** R2-H-13: Host-minted redirect canary host bound to this redirect probe. */
  hostRedirectCanaryHost?: string | null
  /** R3-16: Optional full host-minted redirect canary stamp (enables restart re-verification). */
  hostRedirectCanary?: HostMintedRedirectCanary
  /** R3-16: Provenance of `step.arm` ('host_assigned' vs 'worker_selected'). */
  armProvenance?: ArmProvenance
}

/** One durable OOB delivery promoted by the relay (host-observed, not model-supplied). */
export interface ReceiptOobEvent {
  /** Durable `pending_oob` subscription id. */
  id: string
  callbackId?: string
  canaryId?: string
  token?: string
  targetOrigin?: string | null
  delivered: boolean
  stage?: 'immediate' | 'late'
  receivedAtMs: number
  injectedAtMs?: number
  latencyMs?: number
  hostSignature?: string
  callbackSignature?: string
}

export interface ReceiptBrowserTrace {
  id: string
  origin: string
  /** Observed sink/behaviour names (dom_xss, postmessage, storage_write, ...). */
  sinks?: readonly string[]
}

export interface ReceiptTranscript {
  entries?: readonly ReceiptTranscriptEntry[]
  oobEvents?: readonly ReceiptOobEvent[]
  browserTraces?: readonly ReceiptBrowserTrace[]
  /** R2-C-6: Host-minted expression challenges bound to this transcript. */
  hostExpressionChallenges?: readonly HostMintedExpressionChallenge[]
  /** H-15: Host-minted timing delay challenge bound to this transcript. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R2-H-13: Host-minted redirect canary destination host bound to this transcript. */
  hostRedirectCanaryHost?: string | null
  /** R2-H-11: Optional host key for verifying signed OOB callback timestamps/ids. */
  oobSigningKey?: string
  /** R3-16: Host run identifier for per-run HMAC nonce-ledger verification. */
  runId?: string
}

export interface VerifyReceiptOptions {
  /** Optional host signing key for OOB callback signature verification. */
  signingKey?: string
  /** Host-minted oracle instance (defaults to `defaultHostMintedOracle`). */
  hostMintedOracle?: HostMintedOracle
  /** R3-16: Host run identifier for per-run HMAC nonce-ledger binding verification. */
  runId?: string
  /** R3-16: Explicitly host-trusted oracle events (worker `receipt.oracleEvents` are never trusted). */
  trustedOracleEvents?: readonly string[]
}

export interface ReceiptVerification {
  confirmed: boolean
  vulnClass: string
  /** Rule family used to validate the receipt. */
  rule: 'impact' | 'oob' | 'timing' | 'boolean' | 'status_differential' | 'browser' | 'redirect' | 'conserved_balance' | 'auth_bypass' | 'webhook' | 'none'
  /** Closed-union host-emitted non-confirmation code (R3-14). Never sourced from worker/target prose. */
  failureCode?: OracleFailureCode
  reason: string
  observed: string
  expected: string
  evidence?: Record<string, unknown>
}

/** Classify a receipt's vulnerability label via the authoritative `OracleSpec` registry (`R3-13`). */
export function receiptRuleFor(vulnClass: string, receipt?: { readonly oobEventIds: readonly string[] }): { rule: ReceiptVerification['rule']; impactClass?: ImpactClass } { const { rule, impactClass } = resolveReceiptRule(vulnClass, receipt); return impactClass ? { rule, impactClass } : { rule } }

function reject(receipt: Pick<HostSanitizedReceipt, 'vulnClass' | 'claimedDelta'>, rule: ReceiptVerification['rule'], reason: string, failureCode: OracleFailureCode = 'oracle_disagreement'): ReceiptVerification { return { confirmed: false, vulnClass: receipt.vulnClass, rule, failureCode, reason, observed: receipt.claimedDelta, expected: 'host-recorded evidence that substantiates the claimed delta' } }

function normalizePath(value: string | undefined): string { return (value ?? '').split('?')[0].split('#')[0].replace(/\/+$/, '').toLowerCase() }

function routeOf(step: ImpactStep): string { return normalizePath(step.route ?? step.pathAndQuery ?? '') }

function headerValue(headers: Record<string, string> | null | undefined, name: string): string | null {
  if (!headers) return null
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase() && typeof value === 'string' && value.length > 0) return value
  }
  return null
}

function locationOf(step: ImpactStep): string | null { return headerValue(step.responseHeaders, 'location') }

function hostOf(value: string | null, base?: string | null): string | null { if (!value) return null; try { return new URL(value, base ?? 'http://kovo.invalid').host.toLowerCase() } catch { return null } }

interface InlineWebhookSignature { valid: boolean; delivery: string; keyField: string; signatureField: string }

/** Recompute an inline-key webhook HMAC strictly from the host-recorded request body. */
function inlineWebhookSignature(step: ImpactStep): InlineWebhookSignature | null {
  const body = step.requestJson
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null
  const record = body as Record<string, unknown>
  const entries = Object.entries(record)
  const keyField = entries.find(([key, value]) => typeof value === 'string' && value.length > 0 &&
    /(?:^|_)(?:key|secret)$|^(?:signing|webhook|hmac)(?:key|secret)$/i.test(key))?.[0]
  const signatureField = entries.find(([key, value]) => typeof value === 'string' && value.length > 0 &&
    /(?:^|_)(?:signature|sig)$|signature$/i.test(key))?.[0]
  if (!keyField || !signatureField) return null
  const key = String(record[keyField])
  const signature = String(record[signatureField])
  const timestampField = entries.find(([name]) => /(?:^|_)(?:ts|timestamp)$/i.test(name))?.[0]
  const eventField = entries.find(([name]) => /^(?:event|payload|data)$/i.test(name))?.[0]
  const withoutSignature: Record<string, unknown> = { ...record }
  delete withoutSignature[signatureField]
  const event = eventField ? withoutSignature[eventField] : withoutSignature
  const asText = (value: unknown): string => typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value))
  const comparable = eventField ? event : Object.fromEntries(Object.entries(withoutSignature).filter(([name]) =>
    name !== keyField && name !== timestampField))
  const result: InlineWebhookSignature = { valid: false, delivery: JSON.stringify(comparable), keyField, signatureField }
  const candidates: string[] = []
  if (timestampField && withoutSignature[timestampField] !== undefined) {
    candidates.push(`${String(withoutSignature[timestampField])}.${asText(event)}`)
    candidates.push(`${String(withoutSignature[timestampField])}.${JSON.stringify(withoutSignature)}`)
  }
  candidates.push(asText(event), JSON.stringify(withoutSignature))
  for (const canonical of candidates) {
    const hex = createHmac('sha256', key).update(canonical).digest('hex')
    const base64 = createHmac('sha256', key).update(canonical).digest('base64')
    if (signature === hex || signature === base64) return { ...result, valid: true }
  }
  return result
}

function webhookAcknowledged(step: ImpactStep): boolean {
  const visit = (value: unknown, depth: number): boolean => {
    if (depth > 4 || !value || typeof value !== 'object') return false
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (/^(?:ok|received|processed|accepted|success)$/i.test(key) &&
          (child === true || (typeof child === 'string' && /^(?:true|processed|accepted|received)$/i.test(child)))) return true
      if (visit(child, depth + 1)) return true
    }
    return false
  }
  return visit(step.json, 0)
}

function webhookReadbackBound(steps: readonly ImpactStep[], probeIndex: number, request: ImpactStep['requestJson']): boolean {
  const ids = new Set<string>()
  const visit = (value: unknown, depth: number): void => {
    if (depth > 4 || !value || typeof value !== 'object') return
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (/(?:^|_)(?:id|uuid)$/i.test(key) && typeof child === 'string' && child.length <= 128) ids.add(child)
      visit(child, depth + 1)
    }
  }
  visit(request, 0)
  return ids.size > 0 && steps.slice(probeIndex + 1).some(step => {
    if (!/^(?:GET|HEAD|OPTIONS)$/i.test(step.method ?? '') || !is2xxStatus(step.status)) return false
    const response = step.body ?? (step.json !== undefined ? JSON.stringify(step.json) : '')
    return [...ids].some(id => response.includes(id))
  })
}

/**
 * Validate one receipt against the transcript. A receipt with a missing exchange, a missing OOB
 * event, a mismatched target, or an impact claim the oracle model cannot substantiate is rejected —
 * there is no "trust me" branch.
 */
/** R3-16: Verify a sealed `HostEvidence` view constructed exclusively by host custody (`constructHostEvidence`). */
export function verifyHostEvidence(evidence: HostEvidence, options: VerifyReceiptOptions = {}): ReceiptVerification {
  if (!isHostEvidence(evidence)) {
    throw new Error('verifyHostEvidence requires a sealed HostEvidence instance from constructHostEvidence.')
  }
  const runId = options.runId ?? evidence.runId
  const trustedOracleEvents = options.trustedOracleEvents ?? evidence.receipt.oracleEvents
  return verifyReceipt(evidence.receipt, {
    entries: evidence.entries, oobEvents: evidence.oobEvents, browserTraces: evidence.browserTraces,
    ...(evidence.oobSigningKey ? { oobSigningKey: evidence.oobSigningKey } : {}),
    ...(runId ? { runId } : {}),
  }, { ...options, ...(runId ? { runId } : {}), ...(trustedOracleEvents ? { trustedOracleEvents } : {}) })
}

const NOSQL_RE = /^(?:nosqli|nosql_injection)$/i
/** BH2-08: nosqli keeps its class (CWE-943) under the boolean rule of sqli. */
function nosqlBooleanVerification(raw: ProofReceipt, t: ReceiptTranscript, o: VerifyReceiptOptions): ReceiptVerification | null {
  if (!NOSQL_RE.test(raw.vulnClass)) return null
  const b = verifyReceipt({ ...raw, vulnClass: 'sqli' }, t, o)
  return b.confirmed && b.rule === 'boolean' ? { ...b, vulnClass: raw.vulnClass } : null
}

export function verifyReceipt(
  rawReceipt: unknown,
  transcript: ReceiptTranscript,
  options: VerifyReceiptOptions = {},
): ReceiptVerification {
  const oracle = options.hostMintedOracle ?? defaultHostMintedOracle
  const parsed = proofReceiptSchema.safeParse(rawReceipt)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    return {
      confirmed: false, vulnClass: 'invalid', rule: 'none', failureCode: 'receipt_unbuildable',
      reason: `Receipt failed schema validation: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.slice(0, 400),
      observed: 'invalid receipt', expected: 'a well-formed ProofReceipt',
    }
  }
  const effectiveRunId = options.runId ?? transcript.runId
  const hostEvidence = constructHostEvidence({
    receipt: parsed.data, transcript,
    ...(options.trustedOracleEvents ? { trustedOracleEvents: options.trustedOracleEvents } : {}),
    ...(effectiveRunId ? { runId: effectiveRunId } : {}),
  })
  const receipt: HostSanitizedReceipt = hostEvidence.receipt
  const { rule, impactClass } = receiptRuleFor(receipt.vulnClass, receipt)
  const nosql = rule === 'impact' ? nosqlBooleanVerification(parsed.data, transcript, options) : null; if (nosql) return nosql
  if (rule === 'none') return reject(receipt, rule, `No confirmation rule for vulnerability class "${receipt.vulnClass}".`, 'receipt_unbuildable')
  const entries = hostEvidence.entries
  const entriesById = new Map(entries.map(entry => [entry.exchangeId, entry]))
  const oobById = new Map(hostEvidence.oobEvents.map(event => [event.id, event]))
  const tracesById = new Map(hostEvidence.browserTraces.map(trace => [trace.id, trace]))

  // Boundary: every id the receipt cites must exist in the host transcript.
  const missingExchange = receipt.exchangeIds.find(id => !entriesById.has(id))
  if (missingExchange) return reject(receipt, rule, `Receipt cites exchange ${missingExchange}, which is absent from the transcript.`)
  const missingOob = receipt.oobEventIds.find(id => !oobById.has(id))
  if (missingOob) return reject(receipt, rule, `Receipt cites OOB event ${missingOob}, which is absent from the transcript.`)
  const missingTrace = receipt.browserTraceIds.find(id => !tracesById.has(id))
  if (missingTrace) return reject(receipt, rule, `Receipt cites browser trace ${missingTrace}, which is absent from the transcript.`)
  const skippedRound = uncitedBooleanPairRound(entries, receipt.exchangeIds) // C-7: every round of a cited host pair challenge must reproduce
  if (skippedRound) return reject(receipt, rule, `Receipt omits host round ${skippedRound} of a cited host-minted boolean pair challenge.`)

  if (isSignedUrlMintLabel(receipt.vulnClass)) { return verifySignedUrlMintReceipt(receipt, entriesById, rule) }

  if (rule === 'oob') {
    if (receipt.oobEventIds.length === 0) return reject(receipt, rule, 'An out-of-band class needs at least one durable OOB event.')
    const events = receipt.oobEventIds.map(id => oobById.get(id)!)
    const oobSigningKey = options.signingKey ?? transcript.oobSigningKey
    for (const event of events) {
      if (!event.delivered) return reject(receipt, rule, `OOB event ${event.id} was not delivered.`)
      if (typeof event.receivedAtMs !== 'number' || !Number.isFinite(event.receivedAtMs) || event.receivedAtMs <= 0) {
        return reject(receipt, rule, `OOB event ${event.id} is missing a valid host-recorded callback timestamp.`)
      }
      if (event.targetOrigin && normalizeOrigin(event.targetOrigin) !== normalizeOrigin(receipt.target.origin)) {
        return reject(receipt, rule, `OOB event ${event.id} belongs to a different target origin.`)
      }
      if (oobSigningKey) {
        if (event.callbackSignature) {
          if (!verifyOobCallbackSignature(event, oobSigningKey)) {
            return reject(receipt, rule, `OOB event ${event.id} failed host callback timestamp/id signature verification.`)
          }
        } else if (!event.hostSignature) {
          return reject(receipt, rule, `OOB event ${event.id} is missing a host-signed callback signature.`)
        }
      }
      const injectedAt = event.injectedAtMs
      if (injectedAt !== undefined && event.receivedAtMs < injectedAt) {
        return reject(receipt, rule, `OOB event ${event.id} arrived before the canary was injected.`)
      }
      if (!event.token) return reject(receipt, rule, `OOB event ${event.id} does not name the canary token that was delivered.`)
    }
    const token = events.find(event => event.token)!.token!
    // R2-H-11/H-6: The injection MUST appear strictly in a request-side carrier (NEVER response-only
    // echo), MUST resolve to a unique carrier exchange, and MUST satisfy startedAt <= receivedAtMs.
    if (receipt.exchangeIds.length === 0) {
      return reject(receipt, rule, 'An OOB receipt must cite the exchange that carried the injected canary.')
    }
    const citedEntries = receipt.exchangeIds.map(id => entriesById.get(id)!)
    if (citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
      return reject(receipt, rule, 'OOB receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).')
    }
    const carrying = citedEntries.filter(entry => entryCarriesTokenInRequest(entry, token))
    if (carrying.length === 0) {
      return reject(receipt, rule, 'None of the cited exchanges carried the delivered canary token in their request (response-only echoes are never valid carriers).')
    }
    if (carrying.length > 1) {
      return reject(receipt, rule, `OOB receipt cites ${carrying.length} request-side carrying exchanges; a unique carrier exchange is required.`)
    }
    const uniqueCarrier = carrying[0]!
    const carrierStartedAt = uniqueCarrier.startedAt ?? (uniqueCarrier as { timestampMs?: number }).timestampMs
    if (carrierStartedAt !== undefined) {
      for (const event of events) {
        if (carrierStartedAt > event.receivedAtMs) {
          return reject(receipt, rule, `OOB event ${event.id} (receivedAtMs=${event.receivedAtMs}) arrived before the carrying request started (startedAt=${carrierStartedAt}).`)
        }
      }
    }
    if (receipt.target.method && uniqueCarrier.step.method.toUpperCase() !== receipt.target.method) {
      return reject(receipt, rule, 'The cited exchange method does not match the receipt target.')
    }
    if (receipt.target.pathAndQuery) {
      const wanted = normalizePath(receipt.target.pathAndQuery)
      if (routeOf(uniqueCarrier.step) !== wanted) {
        return reject(receipt, rule, 'The cited exchange route does not match the receipt target.')
      }
    }
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: `A durable out-of-band callback for canary ${events[0]!.canaryId ?? events[0]!.id} was delivered ${events[0]!.stage ? `(${events[0]!.stage}) ` : ''}after the unique request-side injection exchange (${uniqueCarrier.exchangeId}) carried it to the target.`,
      observed: receipt.claimedDelta,
      expected: 'no out-of-band fetch of the injected canary',
      evidence: {
        exchangeIds: receipt.exchangeIds,
        carrierExchangeId: uniqueCarrier.exchangeId,
        oobEventIds: receipt.oobEventIds,
        latencyMs: events[0]!.latencyMs ?? null,
      },
    }
  }

  if (rule === 'boolean') {
    if (receipt.exchangeIds.length < 4) {
      return reject(receipt, rule, 'A boolean differential needs at least two paired control/probe rounds.')
    }
    const arms = receipt.exchangeIds.map(id => entriesById.get(id)!)
    if (arms.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
      return reject(receipt, rule, 'Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); boolean differential fails closed.')
    }
    const isBaselineEntry = (arm: ReceiptTranscriptEntry): boolean => {
      const role = (arm.evidenceRole ?? '').trim().toLowerCase()
      return role === 'benign_baseline' || role === 'baseline' || arm.hostBooleanPair?.arm === 'baseline'
    }
    const baselines = arms.filter(isBaselineEntry)
    const controls = arms.filter(arm => arm.step.arm === 'control' && !isBaselineEntry(arm))
    const probes = arms.filter(arm => arm.step.arm === 'probe' && !isBaselineEntry(arm))
    if (controls.length !== probes.length || controls.length < 2) {
      return reject(receipt, rule, 'A boolean differential needs an equal number (>=2) of control and probe arms.')
    }
    const param = receipt.target.param ?? deriveDifferingParam(controls[0]!, probes[0]!)
    if (!param) return reject(receipt, rule, 'A boolean differential must name the injected parameter.')
    const extractCarrierRequestBody = (entry: ReceiptTranscriptEntry): string | undefined => {
      if (typeof entry.step.requestJson === 'string' && entry.step.requestJson.length > 0) return entry.step.requestJson
      if (entry.step.requestJson !== undefined || !entry.carrierText) return undefined
      const response = typeof entry.step.body === 'string'
        ? entry.step.body
        : entry.step.json !== undefined ? JSON.stringify(entry.step.json) : null
      return parseBodyFromCarrierText(entry.carrierText, entry.step.requestHeaders, response) ?? undefined
    }
    const mintedPairIds: string[] = []
    for (let index = 0; index < controls.length; index += 1) {
      const baseline = baselines.length > 0 ? (baselines[index] ?? baselines[baselines.length - 1]!) : undefined
      const control = controls[index]!
      const probe = probes[index]!
      const pairCheck = verifyStampedBooleanPairRound({
        baseline, armA: control, armB: probe, param, requireBaseline: false, oracle,
        targetOrigin: normalizeOrigin(receipt.target.origin),
        ...(effectiveRunId ? { runId: effectiveRunId } : {}),
      })
      if (!pairCheck.ok) {
        return reject(receipt, rule, `Boolean differential round ${index + 1} rejected (R4-C-1): ${pairCheck.reason}`)
      }
      mintedPairIds.push(pairCheck.challenge.challengeId)
      const ctlStatus = control.step.status
      const prbStatus = probe.step.status
      if (ctlStatus === null || prbStatus === null || Math.floor(ctlStatus / 100) !== Math.floor(prbStatus / 100)) {
        return reject(receipt, rule, `Boolean differential round ${index + 1} rejected (R4-C-1): control (${ctlStatus ?? 'null'}) and probe (${prbStatus ?? 'null'}) must stay in the same HTTP status class.`)
      }
      if (baseline && (baseline.step.status === null || Math.floor(baseline.step.status / 100) !== Math.floor(prbStatus / 100))) {
        return reject(receipt, rule, `Boolean differential round ${index + 1} rejected (R4-C-1): false/probe arm status (${prbStatus}) diverged from baseline status class (${baseline.step.status ?? 'null'}).`)
      }
    }
    const toArm = (entry: ReceiptTranscriptEntry): BooleanDifferentialArm => {
      const requestBody = extractCarrierRequestBody(entry)
      return {
        status: entry.step.status,
        method: entry.step.method,
        ...(entry.origin ? { origin: entry.origin } : {}),
        persona: entry.step.actor.handle ?? null,
        pathAndQuery: entry.step.pathAndQuery,
        ...(entry.step.requestJson !== undefined ? { requestJson: entry.step.requestJson } : {}),
        ...(requestBody !== undefined ? { requestBody } : {}),
        requestHeaders: entry.step.requestHeaders ?? null,
        ...(entry.step.json !== undefined ? { json: entry.step.json } : {}),
        ...(entry.step.body !== undefined ? { body: entry.step.body } : {}),
      }
    }
    const rounds: BooleanDifferentialRound[] = controls.map((control, index) => ({
      ...(baselines.length > 0 ? { baseline: toArm(baselines[index] ?? baselines[baselines.length - 1]!) } : {}),
      control: toArm(control),
      probe: toArm(probes[index]!),
    }))
    const assessment = assessBooleanDifferential({ rounds, param: stripBodyParamPrefix(param) })
    if (!assessment.satisfied) {
      return {
        confirmed: false, vulnClass: receipt.vulnClass, rule,
        failureCode: deriveBooleanRemediationCode(assessment.evidence),
        reason: assessment.reason, observed: receipt.claimedDelta,
        expected: 'a stable structural response difference between the two predicates',
        evidence: assessment.evidence,
      }
    }
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: assessment.reason,
      observed: receipt.claimedDelta,
      expected: 'identical responses for equivalent boolean predicates',
      evidence: {
        ...assessment.evidence,
        hostBooleanPairIds: mintedPairIds,
        hostMinted: true,
      },
    }
  }

  if (rule === 'status_differential') {
    const citedEntries = receipt.exchangeIds.map(id => entriesById.get(id)!)
    if (citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
      return reject(receipt, rule, 'Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); status differential fails closed.')
    }
    const entryByStep = new Map(citedEntries.map(entry => [entry.step, entry]))
    const arms = citedEntries.map(entry => entry.step)
    const triangle = statusDifferentialRounds(arms, receipt.target.param ? stripBodyParamPrefix(receipt.target.param) : null)
    if (!triangle) {
      return reject(receipt, rule, 'A status differential needs a benign 2xx baseline, a 2xx tautology arm and a <500 contradiction arm on the same request shape and byte-identical stripped base value, in every round.')
    }
    if (triangle.rounds.length < 2) {
      return reject(receipt, rule, 'A status differential needs at least two complete benign/tautology/contradiction rounds.')
    }
    const mintedPairIds: string[] = []
    for (const [index, round] of triangle.rounds.entries()) {
      const benignEntry = entryByStep.get(round.benign)
      const tautologyEntry = entryByStep.get(round.tautology)
      const contradictionEntry = entryByStep.get(round.contradiction)
      if (!benignEntry || !tautologyEntry || !contradictionEntry) {
        return reject(receipt, rule, `Status differential round ${index + 1} could not resolve host transcript entries.`)
      }
      const roundParam = receipt.target.param
        ?? deriveDifferingParam(benignEntry, tautologyEntry)
        ?? deriveDifferingParam(tautologyEntry, contradictionEntry)
      if (!roundParam) {
        return reject(receipt, rule, `Status differential round ${index + 1} must name the injected parameter.`)
      }
      const pairCheck = verifyStampedBooleanPairRound({
        baseline: benignEntry, armA: tautologyEntry, armB: contradictionEntry, param: roundParam,
        requireBaseline: true, requireArmATrue: true, oracle,
        targetOrigin: normalizeOrigin(receipt.target.origin),
        ...(effectiveRunId ? { runId: effectiveRunId } : {}),
      })
      if (!pairCheck.ok) {
        return reject(receipt, rule, `Status differential round ${index + 1} rejected (R4-C-1): ${pairCheck.reason}`)
      }
      mintedPairIds.push(pairCheck.challenge.challengeId)
      const assessment = assessInjectionImpact({
        impactClass: 'injection',
        steps: [round.benign, round.tautology, round.contradiction],
        injection: { family: 'sqli', param: stripBodyParamPrefix(roundParam), statusBoolean: { ...round, param: stripBodyParamPrefix(roundParam) } },
      })
      if (!assessment.satisfied) {
        return {
          confirmed: false,
          vulnClass: receipt.vulnClass,
          rule,
          reason: `Status differential round ${index + 1} was rejected: ${assessment.reason}`,
          observed: receipt.claimedDelta,
          expected: 'a benign 2xx baseline and a tautology-vs-contradiction predicate contrast',
          evidence: assessment.evidence,
        }
      }
    }
    const stable = new Set(triangle.rounds.map(round => `${round.tautology.status}/${round.contradiction.status}`)).size === 1
    if (!stable) {
      return reject(receipt, rule, 'The tautology/contradiction status pair was unstable across rounds; a status differential must reproduce identically.')
    }
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: `Paired status-only boolean exception reproduced across ${triangle.rounds.length} rounds: the benign baseline (${triangle.rounds[0]!.benign.status}) and tautology arm (${triangle.rounds[0]!.tautology.status}) are 2xx while the contradiction arm fails (${triangle.rounds[0]!.contradiction.status}) on the same request shape. A single malformed request that turns 200 into 500 is not this shape.`,
      observed: receipt.claimedDelta,
      expected: 'identical status for equivalent boolean predicates',
      evidence: {
        rounds: triangle.rounds.length,
        hostBooleanPairIds: mintedPairIds,
        hostMinted: true,
        statuses: triangle.rounds.map(round => ({
          benign: round.benign.status, tautology: round.tautology.status, contradiction: round.contradiction.status,
        })),
      },
    }
  }

  if (rule === 'timing') {
    const uniqueIds = new Set(receipt.exchangeIds)
    if (uniqueIds.size !== receipt.exchangeIds.length) {
      return reject(receipt, rule, 'A timing receipt must not cite duplicate exchange IDs across control and probe arms.')
    }
    const transcriptOrder = new Map(entries.map((entry, idx) => [entry.exchangeId, idx]))
    const timed = receipt.exchangeIds
      .map(id => entriesById.get(id)!)
      .sort((a, b) => {
        const orderDiff = entryHostOrder(a, transcriptOrder) - entryHostOrder(b, transcriptOrder)
        if (orderDiff !== 0) return orderDiff
        return (a.startedAt ?? 0) - (b.startedAt ?? 0)
      })
    const controls = timed.filter(entry => entry.step.arm === 'control')
    const probes = timed.filter(entry => entry.step.arm === 'probe')
    // H-15: Require >= 5 control arms and >= 5 probe arms executed inside the kernel.
    if (controls.length < 5 || probes.length < 5) {
      return reject(
        receipt,
        rule,
        `A timing receipt requires >= 5 control arms and >= 5 probe arms (got ${controls.length} control, ${probes.length} probe).`,
      )
    }
    // H-15: Enforce interleaving in host chronological order (reject contiguous control/probe blocks).
    const orderedArms = timed
      .filter(entry => entry.step.arm === 'control' || entry.step.arm === 'probe')
      .map(entry => entry.step.arm)
    let armSwitches = 0
    for (let i = 1; i < orderedArms.length; i += 1) {
      if (orderedArms[i] !== orderedArms[i - 1]) armSwitches += 1
    }
    const minSwitches = Math.min(controls.length, probes.length)
    if (armSwitches < minSwitches) {
      return reject(
        receipt,
        rule,
        `Timing arms must be interleaved in host transcript order (observed ${armSwitches} arm transitions; need >= ${minSwitches}).`,
      )
    }

    // H-15: Require exactly 1 differing parameter across query/body between control and probe.
    const paramDiff = diffRequestParams(controls[0]!, probes[0]!)
    if (paramDiff.differingKeys.length !== 1) {
      return reject(
        receipt,
        rule,
        paramDiff.differingKeys.length === 0
          ? 'Timing control and probe requests are identical; exactly 1 differing parameter is required.'
          : `Timing control and probe differ in ${paramDiff.differingKeys.length} parameters (${paramDiff.differingKeys.join(', ')}); exactly 1 differing parameter is required.`,
      )
    }
    const differingParam = paramDiff.differingKeys[0]!
    if (receipt.target.param && receipt.target.param !== differingParam) {
      return reject(
        receipt,
        rule,
        `Timing receipt target param (${receipt.target.param}) does not match the sole differing parameter (${differingParam}).`,
      )
    }

    // H-15: Strict `timingArmIdentity` tuple across every control and probe arm
    // (method, origin, exact case-sensitive path, remaining query, remaining body shape,
    // persona + session, capability set, and HTTP status parity).
    const targetOrigin = normalizeOrigin(receipt.target.origin)
    const targetPathExact = receipt.target.pathAndQuery ? exactPathnameOf(receipt.target.pathAndQuery) : null
    const baseIdentity = timingArmIdentityOf(controls[0]!, differingParam)
    if (baseIdentity.status === null) {
      return reject(receipt, rule, 'Timing arms must record a non-null HTTP status code.')
    }
    if (receipt.target.method && baseIdentity.method !== receipt.target.method) {
      return reject(receipt, rule, `Timing exchange method (${baseIdentity.method}) does not match receipt target (${receipt.target.method}).`)
    }
    if (targetPathExact && baseIdentity.path !== targetPathExact) {
      return reject(receipt, rule, `Timing exchange path (${baseIdentity.path}) does not match receipt target (${targetPathExact}).`)
    }
    if (baseIdentity.origin && baseIdentity.origin !== targetOrigin) {
      return reject(receipt, rule, `Timing exchange origin (${baseIdentity.origin}) does not match receipt target (${targetOrigin}).`)
    }

    const baseControlVal = paramDiff.controlValues[differingParam] ?? ''
    const baseProbeVal = paramDiff.probeValues[differingParam] ?? ''
    for (const entry of [...controls, ...probes]) {
      if (entryHasVaultScrubbedRequestPlane(entry)) {
        return reject(receipt, rule, 'Timing receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).')
      }
      const id = timingArmIdentityOf(entry, differingParam)
      if (id.method !== baseIdentity.method) {
        return reject(receipt, rule, `Timing arms must use the exact same HTTP method (${baseIdentity.method} vs ${id.method}).`)
      }
      if (id.origin !== baseIdentity.origin) {
        return reject(receipt, rule, `Timing arms must target the exact same origin (${baseIdentity.origin || '(missing)'} vs ${id.origin || '(missing)'}).`)
      }
      if (id.origin && id.origin !== targetOrigin) {
        return reject(receipt, rule, `Timing exchange origin (${id.origin}) does not match receipt target (${targetOrigin}).`)
      }
      if (id.path !== baseIdentity.path) {
        return reject(receipt, rule, `Timing arms must target the exact same case-sensitive path (${baseIdentity.path} vs ${id.path}).`)
      }
      if (id.queryShape !== baseIdentity.queryShape) {
        return reject(receipt, rule, 'Timing arms differ in query parameters outside the sole injected parameter.')
      }
      if (id.bodyShape !== baseIdentity.bodyShape) {
        return reject(receipt, rule, 'Timing arms differ in request body shape/fields outside the sole injected parameter.')
      }
      if (id.persona !== baseIdentity.persona) {
        return reject(receipt, rule, `Timing arms must execute under the exact same persona/session (${baseIdentity.persona} vs ${id.persona}).`)
      }
      if (id.capabilitySet !== baseIdentity.capabilitySet) {
        return reject(receipt, rule, `Timing arms must carry the exact same capability set (${baseIdentity.capabilitySet} vs ${id.capabilitySet}).`)
      }
      if (id.status !== baseIdentity.status) {
        return reject(receipt, rule, `Timing arms lack HTTP status parity (${baseIdentity.status} vs ${id.status}).`)
      }
      const params = extractRequestParamMap(entry)
      const val = params[differingParam] ?? ''
      if (entry.step.arm === 'control' && val !== baseControlVal) {
        return reject(receipt, rule, 'Control timing arms carried inconsistent values for the tested parameter.')
      }
      if (entry.step.arm === 'probe' && val !== baseProbeVal) {
        return reject(receipt, rule, 'Probe timing arms carried inconsistent values for the tested parameter.')
      }
    }

    // R3-16 / H-15: Require per-exchange host-minted timing challenge on every control and probe arm
    // (transcript-level and any-arm fallbacks deleted) verified against per-run HMAC NonceLedger.
    const allTimingEntries = [...controls, ...probes]
    const firstChallenge = probes[0]?.hostTimingChallenge
    if (!firstChallenge || allTimingEntries.some(e => !e.hostTimingChallenge || e.hostTimingChallenge.challengeId !== firstChallenge.challengeId)) {
      return reject(receipt, rule, 'Timing receipt requires a matching per-exchange hostTimingChallenge stamp on every control and probe arm (transcript-level and any-arm fallbacks are forbidden).')
    }
    if (!effectiveRunId) return reject(receipt, rule, 'Timing receipt requires a host runId for per-run HMAC nonce verification.')
    const timingObserved = { runId: effectiveRunId, origin: baseIdentity.origin || targetOrigin, method: baseIdentity.method, route: baseIdentity.path, param: differingParam }
    const verifiedTiming = allTimingEntries.map(e => oracle.verifyTimingChallenge(e.hostTimingChallenge, { ...timingObserved, armRole: e.step.arm, exchangeId: e.exchangeId }))
    const verifiedChallenge = verifiedTiming.every(Boolean) ? verifiedTiming[0]! : null
    if (!verifiedChallenge) {
      return reject(receipt, rule, 'Timing receipt requires a verified host-minted timing challenge bound to this run/target/exchange in HostMintedOracle.')
    }
    if (!baseProbeVal.includes(verifiedChallenge.delayToken)) {
      return reject(
        receipt,
        rule,
        `Timing probe arm parameter "${differingParam}" does not carry the host-minted delay construct.`,
      )
    }
    if (!baseControlVal.includes(verifiedChallenge.controlToken) || baseControlVal.includes(verifiedChallenge.delayToken)) {
      return reject(
        receipt,
        rule,
        `Timing control arm parameter "${differingParam}" does not carry the zero-delay control construct.`,
      )
    }
    const derivedVulnClass = derivedTimingVulnClassForFamily(verifiedChallenge.family)
    if (!timingClassCompatibleWithFamily(receipt.vulnClass, verifiedChallenge.family)) {
      return reject(
        receipt,
        rule,
        `Timing receipt class "${receipt.vulnClass}" does not match host-controlled construct family "${verifiedChallenge.family}" (derived class "${derivedVulnClass}").`,
      )
    }

    const controlDurations = controls.map(entry => entry.durationMs ?? entry.step.durationMs ?? 0)
    const probeDurations = probes.map(entry => entry.durationMs ?? entry.step.durationMs ?? 0)
    if (controlDurations.some(d => d <= 0) || probeDurations.some(d => d <= 0)) {
      return reject(receipt, rule, 'Timing receipt exchanges must record their wall-clock duration.')
    }
    const sortedProbes = [...probeDurations].sort((a, b) => a - b)
    const mid = Math.floor(sortedProbes.length / 2)
    const probeMs = sortedProbes.length % 2 === 1
      ? sortedProbes[mid]!
      : (sortedProbes[mid - 1]! + sortedProbes[mid]!) / 2
    const controlMs = Math.max(...controlDurations)
    if (controlMs >= 1_000) return reject(receipt, rule, `The control took ${controlMs} ms, so a delay is not distinguishable from normal latency.`)
    const minProbeMs = Math.max(1_000, controlMs * 3, Math.floor(verifiedChallenge.delayMs * 0.7))
    if (probeMs < minProbeMs) {
      return reject(receipt, rule, `Probe ${probeMs} ms is not a stable separation from the ${controlMs} ms zero-delay control (need >= ${minProbeMs} ms).`, 'remediation_timing_no_separation')
    }
    return {
      confirmed: true,
      vulnClass: derivedVulnClass,
      rule,
      reason: `Host-minted timing differential (${verifiedChallenge.family}) confirmed across ${controls.length}/${probes.length} interleaved arms: probe median ${probeMs} ms vs ${controlMs} ms zero-delay control on ${baseIdentity.method} ${baseIdentity.path} (param "${differingParam}", status ${baseIdentity.status}).`,
      observed: receipt.claimedDelta,
      expected: 'comparable latency between zero-delay control and host-minted delay probe',
      evidence: {
        controlMs,
        probeMs,
        method: baseIdentity.method,
        route: baseIdentity.path,
        param: differingParam,
        status: baseIdentity.status,
        persona: controls[0]!.step.actor.handle ?? null,
        interleavedTransitions: armSwitches,
        constructFamily: verifiedChallenge.family,
        derivedVulnClass,
        challengeId: verifiedChallenge.challengeId,
      },
    }
  }

  if (rule === 'browser') {
    if (receipt.browserTraceIds.length === 0) return reject(receipt, rule, 'A browser receipt needs at least one host-recorded browser trace.')
    const traces = receipt.browserTraceIds.map(id => tracesById.get(id)!)
    if (traces.every(trace => (trace.sinks ?? []).length === 0)) {
      return reject(receipt, rule, 'No cited browser trace recorded a sink or security-relevant behaviour.')
    }
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: `Browser trace(s) ${receipt.browserTraceIds.join(', ')} recorded the claimed sink behaviour.`,
      observed: receipt.claimedDelta,
      expected: 'no sink execution in the recorded browser trace',
      evidence: { browserTraceIds: receipt.browserTraceIds },
    }
  }

  if (rule === 'redirect') {
    // R2-H-13: Require same method/route/actor control arm, 3xx status, host-minted canary
    // destination host carried in the controlled parameter, and host-level comparison rather
    // than raw full Location string inequality (rejecting SSO/IdP state/nonce redirects).
    if (receipt.exchangeIds.length < 2) {
      return reject(receipt, rule, 'A redirect receipt requires both a same-route control arm and a probe arm.')
    }
    const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
    const probes = cited.filter(entry => entry.step.arm === 'probe')
    const controls = cited.filter(entry => entry.step.arm === 'control')
    if (probes.length === 0 || controls.length === 0) {
      return reject(receipt, rule, 'A redirect receipt requires at least one control arm and one probe arm.')
    }
    const probe = probes[probes.length - 1]!
    if (entryHasVaultScrubbedRequestPlane(probe)) {
      return reject(receipt, rule, 'Redirect receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).')
    }
    const probeStatus = probe.step.status
    if (probeStatus === null || probeStatus < 300 || probeStatus >= 400) {
      return reject(receipt, rule, `Redirect probe returned status ${probeStatus ?? 'null'}; a 3xx redirect status is required.`)
    }
    const probeMethod = probe.step.method.toUpperCase()
    const probeRoute = routeOf(probe.step)
    const probeActor = (probe.step.actor.handle ?? '').trim().toLowerCase()
    const probeOrigin = probe.origin ? normalizeOrigin(probe.origin) : normalizeOrigin(receipt.target.origin)
    if (receipt.target.method && probeMethod !== receipt.target.method) {
      return reject(receipt, rule, `Redirect probe method (${probeMethod}) does not match receipt target (${receipt.target.method}).`)
    }
    if (receipt.target.pathAndQuery && probeRoute !== normalizePath(receipt.target.pathAndQuery)) {
      return reject(receipt, rule, `Redirect probe route (${probeRoute}) does not match receipt target (${normalizePath(receipt.target.pathAndQuery)}).`)
    }
    const matchingControls = controls.filter(ctrl => {
      if (ctrl.step.method.toUpperCase() !== probeMethod) return false
      if (routeOf(ctrl.step) !== probeRoute) return false
      if ((ctrl.step.actor.handle ?? '').trim().toLowerCase() !== probeActor) return false
      if (!evaluateOriginParity(ctrl, probe).ok) return false
      if (ctrl.origin && normalizeOrigin(ctrl.origin) !== probeOrigin) return false
      return true
    })
    if (matchingControls.length === 0) {
      return reject(
        receipt,
        rule,
        `Redirect receipt lacks a matching control arm with the exact same method (${probeMethod}), route (${probeRoute}), and actor (${probeActor || 'anonymous'}).`,
      )
    }
    const location = locationOf(probe.step)
    if (!location) return reject(receipt, rule, 'The cited probe exchange carries no Location header; a 3xx status alone is not an open redirect.')
    const targetHost = hostOf(receipt.target.origin)
    const locationHost = hostOf(location, receipt.target.origin)
    if (!locationHost || locationHost === targetHost) {
      return reject(receipt, rule, 'The redirect stays on the target origin (or has no host); a local 3xx is not an open redirect.')
    }
    // Host comparison (not raw Location inequality: SSO/IdP `?state=` redirects never confirm).
    const controlHosts = matchingControls
      .map(ctrl => hostOf(locationOf(ctrl.step), receipt.target.origin))
      .filter((value): value is string => Boolean(value))
    if (controlHosts.includes(locationHost)) {
      return reject(
        receipt,
        rule,
        `The matching control arm already redirects to host "${locationHost}"; destination host is not attacker-controlled.`,
      )
    }
    // R3-16: Require per-exchange hostRedirectCanaryHost bound to this probe (transcript-level and
    // any-minted-host fallbacks deleted) verified against per-run HMAC NonceLedger.
    if (!effectiveRunId) return reject(receipt, rule, 'Redirect receipt requires a host runId for per-run HMAC nonce verification.')
    const mintedHost = (probe.hostRedirectCanaryHost ?? '').trim().toLowerCase()
    const inferredRedirParam = receipt.target.param ?? matchingControls.map(c => diffRequestParams(c, probe).differingKeys).find(k => k.length === 1)?.[0]
    const redirExpected = {
      runId: effectiveRunId, origin: probeOrigin, method: probeMethod, route: exactPathnameOf(probe.step.pathAndQuery ?? probe.step.route ?? '/'),
      ...(inferredRedirParam ? { param: inferredRedirParam } : {}), armRole: 'probe', exchangeId: probe.exchangeId,
    }
    const isHostMintedCanary = Boolean(
      mintedHost && mintedHost === locationHost && (
        oracle.isMintedRedirectHost(mintedHost, redirExpected) ||
        Boolean(probe.hostRedirectCanary && probe.hostRedirectCanary.host.toLowerCase() === mintedHost && oracle.verifyRedirectCanary(probe.hostRedirectCanary, redirExpected))
      ),
    )
    if (!isHostMintedCanary) {
      return reject(receipt, rule, `Redirect destination host "${locationHost}" is not bound to this probe exchange's host-minted redirect canary.`)
    }
    const matchedControl = matchingControls.find(ctrl => {
      const diff = diffRequestParams(ctrl, probe)
      if (diff.differingKeys.length === 0) return false
      const paramName = receipt.target.param
      const candidateKeys = paramName
        ? (diff.differingKeys.includes(paramName) ? [paramName] : [])
        : diff.differingKeys
      return candidateKeys.some(key => {
        const probeVal = (diff.probeValues[key] ?? '').toLowerCase()
        const ctlVal = (diff.controlValues[key] ?? '').toLowerCase()
        return probeVal.includes(locationHost) && !ctlVal.includes(locationHost)
      })
    })
    if (!matchedControl) {
      return reject(
        receipt,
        rule,
        `The host-minted canary host "${locationHost}" was not carried by a controlled parameter differing between control and probe.`,
      )
    }
    const controlledDiff = diffRequestParams(matchedControl, probe)
    const controlledParam = receipt.target.param
      ?? controlledDiff.differingKeys.find(k => (controlledDiff.probeValues[k] ?? '').toLowerCase().includes(locationHost))
      ?? null
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: `Probe returned ${probeStatus} redirecting to host-minted canary host (${locationHost}) supplied via parameter "${controlledParam ?? 'controlled'}" while the matching same-route/actor control did not redirect to that host.`,
      observed: receipt.claimedDelta,
      expected: 'the host-minted canary destination host is rejected or kept local',
      evidence: {
        status: probeStatus,
        locationHost,
        controlledParam,
        controlExchangeId: matchedControl.exchangeId,
        probeExchangeId: probe.exchangeId,
      },
    }
  }

  if (rule === 'webhook') {
    if (receipt.exchangeIds.length < 2) return reject(receipt, rule, 'An inline-key webhook receipt needs a rejected control and an accepted probe delivery.')
    const entries = receipt.exchangeIds.map(id => entriesById.get(id)!)
    const control = entries.find(entry => entry.step.arm === 'control' && entry.step.status !== null &&
      entry.step.status >= 400 && entry.step.status < 500)
    const probe = entries.find(entry => entry.step.arm === 'probe' && is2xxStatus(entry.step.status))
    if (!control || !probe) return reject(receipt, rule, 'An inline-key webhook receipt needs a 4xx control and a 2xx probe on the recorded receiver route.')
    if (control.step.method.toUpperCase() !== probe.step.method.toUpperCase() || routeOf(control.step) !== routeOf(probe.step)) {
      return reject(receipt, rule, 'The webhook control and probe deliveries do not target the same method and route.')
    }
    if ((control.step.actor.handle ?? null) !== (probe.step.actor.handle ?? null)) {
      return reject(receipt, rule, 'The webhook control and probe deliveries use different actors.')
    }
    if (receipt.target.method && receipt.target.method.toUpperCase() !== probe.step.method.toUpperCase()) {
      return reject(receipt, rule, 'The webhook receipt target method does not match the accepted delivery.')
    }
    if (receipt.target.pathAndQuery && normalizePath(receipt.target.pathAndQuery) !== routeOf(probe.step)) {
      return reject(receipt, rule, 'The webhook receipt target route does not match the accepted delivery.')
    }
    const webhookOriginParity = evaluateOriginParity(control, probe); if (!webhookOriginParity.ok) return reject(receipt, rule, `${webhookOriginParity.rejectedBy}: ${webhookOriginParity.reason}`)
    if ((control.origin && normalizeOrigin(control.origin) !== normalizeOrigin(receipt.target.origin)) || (probe.origin && normalizeOrigin(probe.origin) !== normalizeOrigin(receipt.target.origin))) {
      return reject(receipt, rule, 'The webhook delivery origin does not match the receipt target.')
    }
    const controlSignature = inlineWebhookSignature(control.step)
    const probeSignature = inlineWebhookSignature(probe.step)
    if (!controlSignature || !probeSignature) return reject(receipt, rule, 'The host-recorded webhook bodies do not carry inline key/signature fields.')
    if (controlSignature.valid) return reject(receipt, rule, 'The webhook control signature is valid; it is not a tampered-signature control.')
    if (!probeSignature.valid) return reject(receipt, rule, 'The accepted webhook probe body does not carry a valid signature under its inline key.')
    if (controlSignature.keyField !== probeSignature.keyField || controlSignature.signatureField !== probeSignature.signatureField) {
      return reject(receipt, rule, 'The webhook control and probe use different inline key/signature fields.')
    }
    if (controlSignature.delivery !== probeSignature.delivery) {
      return reject(receipt, rule, 'The webhook control and probe differ beyond their key, timestamp, and signature fields.')
    }
    const steps = entries.map(entry => entry.step)
    const probeIndex = steps.indexOf(probe.step)
    if (!webhookAcknowledged(probe.step) && !webhookReadbackBound(steps, probeIndex, probe.step.requestJson)) {
      return reject(receipt, rule, 'The accepted webhook delivery has neither a processing acknowledgement nor an identifier-bound readback.')
    }
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: 'A tampered inline signature was rejected while the same delivery signed with an attacker-supplied inline key was accepted and acknowledged.',
      observed: receipt.claimedDelta,
      expected: 'webhook deliveries signed with an attacker-supplied key are rejected',
      evidence: { controlExchangeId: control.exchangeId, probeExchangeId: probe.exchangeId },
    }
  }

  const transcriptOrder = new Map(entries.map((entry, idx) => [entry.exchangeId, idx]))
  if (rule === 'conserved_balance') {
    return verifyConservedBalanceReceipt(receipt, entriesById, transcriptOrder)
  }
  if (rule === 'auth_bypass') {
    return verifyAuthBypassReceipt(receipt, entriesById, entries)
  }

  // Impact rules: re-run the shared oracle model over the recorded steps.
  if (receipt.exchangeIds.length === 0) return reject(receipt, rule, 'An impact receipt needs at least one recorded exchange.')
  const entryOrd = (e: ReceiptTranscriptEntry) => e.seq ?? ((transcriptOrder.get(e.exchangeId) ?? 0) + 1)
  const citedEntries = receipt.exchangeIds.map(id => entriesById.get(id)!).sort((a, b) => entryOrd(a) - entryOrd(b))
  const steps = citedEntries.map(entry => entry.step)
  // R2-C-9 / R3-C-3: reject vault-scrubbed request plane on injection/markup.
  // Prevents anti-reflection bypass.
  if ((impactClass === 'injection' || impactClass === 'markup') && citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return reject(receipt, rule, `Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); anti-reflection for ${impactClass} fails closed.`)
  }
  // D2=B: control-vs-probe origin parity.
  const originGap = citedEntries.filter(c => c.step.arm === 'control').flatMap(c => citedEntries.filter(p => p.step.arm === 'probe').map(p => evaluateOriginParity(c, p))).find(res => !res.ok)
  if (originGap && !originGap.ok) return reject(receipt, rule, `${originGap.rejectedBy}: ${originGap.reason}`)
  const statusOnly = assessStatusOnlyDivergence(steps)
  if (statusOnly.statusOnly) {
    return reject(receipt, rule, `Bare status-only divergence (${statusOnly.controlStatus ?? 'no control'} -> ${statusOnly.probeStatus}): ${statusOnly.reason} A 4xx/5xx probe is only supporting evidence; confirmation needs a fingerprint, structural differential, timing arm, state delta or OOB callback.`, deriveImpactRemediationCode(impactClass!, steps))
  }
  if (
    (impactClass === 'authorization' || impactClass === 'bfla' || impactClass === 'disclosure' ||
      impactClass === 'business_logic' || impactClass === 'mass_assignment' || impactClass === 'csrf') &&
    isUnverifiedTargetProbeStub(receipt, citedEntries)
  ) {
    return reject(
      receipt,
      rule,
      'terminal_impact_unproven: probe response is only an intermediate job/handle/ack stub without substantive post-probe terminal impact.',
    )
  }
  // Bind target to mutating probe (not GET readback).
  // Prevents readback route substitution.
  const mutatingProbeEntry = citedEntries.find(entry =>
    entry.step.arm === 'probe' && stepMutatesState(entry.step) && entry.step.status !== null && entry.step.status >= 200 && entry.step.status < 300)
  const mutatingProbe = mutatingProbeEntry?.step
  if (mutatingProbe && receipt.target.pathAndQuery) {
    const targetRoute = normalizePath(receipt.target.pathAndQuery)
    const probeRoute = routeOf(mutatingProbe)
    if (targetRoute && probeRoute && probeRoute !== targetRoute) {
      return reject(receipt, rule, `The receipt target (${targetRoute}) is not the mutating probe exchange (${probeRoute}); a readback/GET used as evidence must not become the finding route.`)
    }
    if (receipt.target.method && receipt.target.method.toUpperCase() !== mutatingProbe.method.toUpperCase()) {
      return reject(receipt, rule, `The receipt target method (${receipt.target.method}) is not the mutating probe method (${mutatingProbe.method}); a read used as evidence must not become the write's finding method.`)
    }
  }
  // H-13: CSRF cross-site sendability.
  // Unknown SameSite -> Lax.
  let hostDerivedCsrfSendable = false
  if (impactClass === 'csrf' && mutatingProbe) {
    const sendable = isCrossSiteSendableCsrfRequest(mutatingProbe, receipt.target.origin, mutatingProbeEntry)
    if (!sendable.sendable) {
      return reject(receipt, rule, `CSRF claim dismissed: ${sendable.reason ?? 'request is not cross-site sendable from a browser'}.`)
    }
    hostDerivedCsrfSendable = true
  }
  const oracleEvents = [...(receipt.oracleEvents ?? []).filter(knownOracleEvent), ...(hostDerivedCsrfSendable ? ['csrf_state_change'] : [])]
  const hostCredentialPatterns = impactClass === 'disclosure' ? HOST_DISCLOSURE_SECRET_PATTERNS : null
  const winStep = (e: ReceiptTranscriptEntry): ImpactStep => ({
    ...e.step, ...(e.op === 'browser' ? { method: 'BROWSER' } : {}), ...(e.seq !== undefined ? { seq: e.seq } : {}),
    ...(e.startedAt !== undefined && e.step.startedAt === undefined ? { startedAt: e.startedAt } : {}),
    ...(e.endedAt !== undefined && e.step.endedAt === undefined ? { endedAt: e.endedAt } : {}),
  } as ImpactStep)
  const allTranscriptSteps = entries.filter(e => !e.op || e.op === 'http' || e.op === 'http2' || e.op === 'race' || e.op === 'browser').map(winStep)
  const input: ImpactInput = {
    impactClass: impactClass!, steps: citedEntries.map(winStep), allTranscriptSteps,
    requiredRole: deriveHostObservedRequiredRole(steps, impactClass, mutatingProbe, routeOf),
    resourceTenant: deriveHostObservedDeletionTenant(steps, mutatingProbe),
    oracleEvents, targetOrigin: receipt.target.origin, credentialPatterns: hostCredentialPatterns,
  }
  const assessment = assessImpactEvidence(input)
  if (!assessment.required) {
    return reject(receipt, rule, `The ${impactClass} oracle has no requirement this receipt can satisfy.`)
  }
  if (!assessment.satisfied) {
    if (impactClass === 'injection') {
      const evaluated = verifyEvaluatedExpression(receipt, entriesById, transcript, oracle, effectiveRunId)
      if (evaluated) return evaluated
    }
    return {
      confirmed: false, vulnClass: receipt.vulnClass, rule,
      failureCode: deriveImpactRemediationCode(impactClass!, steps, assessment.evidence as Record<string, unknown> | undefined),
      reason: assessment.reason, observed: receipt.claimedDelta,
      expected: 'persisted/observable impact that the recorded exchanges substantiate',
      evidence: assessment.evidence,
    }
  }
  // BOLA/IDOR: bare collection GET needs foreign disclosure.
  // Rejects inverted role denial on own collection.
  // Read-only access classes only.
  if (!mutatingProbe && /^(?:bola|idor|cross_tenant|cross_tenant_read)$/i.test(receipt.vulnClass)) {
    const readProbe = steps.find(step => step.arm === 'probe' && is2xxStatus(step.status))
    if (readProbe && !isObjectScopedRequest(readProbe)) {
      const evidence = assessment.evidence as { crossTenant?: boolean } | undefined
      const hasForeign = evidence?.crossTenant === true ||
        hasForeignTenantOrOwnerDisclosure(steps, readProbe, null)
      if (!hasForeign) {
        return reject(
          receipt,
          rule,
          `Bare collection GET (${readProbe.route ?? readProbe.pathAndQuery ?? '/'}) without an object identifier cannot confirm ${receipt.vulnClass} without explicit cross-tenant or foreign-owner data disclosure.`,
        )
      }
    }
  }
  // Anon-control authz guard: anon/isolation denials need foreign disclosure.
  // Rejects login-only enforcement without foreign data.
  // Applies to authz/bfla/disclosure.
  // Requires identity or credential headers on denied controls.
  if (impactClass === 'authorization' || impactClass === 'bfla' || impactClass === 'disclosure') {
    const stepHasAuth = (s: ImpactStep): boolean =>
      Boolean(s.actor.handle) ||
      Boolean(s.actor.tenant) ||
      ['cookie', 'bearer', 'header'].includes(s.actor.auth) ||
      Boolean(headerValue(s.requestHeaders, 'authorization') || headerValue(s.requestHeaders, 'cookie'))
    // Authenticated peer denial needs principal/credential headers
    // on matching route family.
    // Ignores anonymous default auth enum.
    const controlHasIdentityAuth = (s: ImpactStep): boolean =>
      Boolean(s.actor.handle) ||
      Boolean(s.actor.tenant) ||
      Boolean(headerValue(s.requestHeaders, 'authorization') || headerValue(s.requestHeaders, 'cookie'))
    const deniedCtrls = steps.filter(s => s.arm === 'control' && isDeniedControlStatus(s.status))
    const okAuthProbes = steps.filter(s => s.arm === 'probe' && is2xxStatus(s.status) && stepHasAuth(s))
    // Require an authenticated DENIED peer control on a compatible route (same tenant or
    // untenant-scoped) — never an unauthenticated 401 login wall paired with an authenticated 200
    // control, never a cross-tenant 403 isolation control, and never an unrelated route denial.
    const hasAuthDeniedCtrl = deniedCtrls.some(c =>
      controlHasIdentityAuth(c) &&
      okAuthProbes.some(p => {
        // B3: the ONE shared denied-control predicate (401/403/404): a cross-tenant denial or an unknown derived
        // principal is tenant isolation, never a peer denial, on every confirmation path.
        if (!deniedControlTenantCompatible(c, p)) return false
        // Route-family compatibility is still required for an authenticated peer denial.
        const cf = routeFamily(c.route ?? c.pathAndQuery ?? '')
        const pf = routeFamily(p.route ?? p.pathAndQuery ?? '')
        return cf !== '' && pf !== '' && (cf === pf || cf.startsWith(`${pf}/`) || pf.startsWith(`${cf}/`))
      }))
    const authEvidence = assessment.evidence as { crossTenant?: boolean; roleDifferential?: boolean; credentialPatternMatched?: boolean } | undefined
    const hasVerifiedBoundaryDiff = authEvidence?.crossTenant === true || authEvidence?.roleDifferential === true
      || Boolean(impactClass === 'disclosure' && authEvidence?.credentialPatternMatched === true && okAuthProbes.some(isAdminDisclosureSurfaceForLowerRole))
    if (deniedCtrls.length > 0 && !hasAuthDeniedCtrl && !hasVerifiedBoundaryDiff && okAuthProbes.length > 0) {
      const hasForeign = okAuthProbes.some(p => {
        if (stepMutatesState(p)) return false
        if (hasForeignTenantOrOwnerDisclosure(steps, p, null)) return true
        const obj = parseStepJson(p)
        if (!obj || typeof obj !== 'object') return false
        const pt = p.actor.tenant?.toLowerCase() ?? null, ph = p.actor.handle?.toLowerCase() ?? null
        let foundForeignTenant = false
        let foundOwnTenant = false
        let foundForeignOwner = false
        const visit = (v: unknown, d: number): void => {
          if (d > 3 || !v || typeof v !== 'object' || foundForeignTenant) return
          if (Array.isArray(v)) {
            for (const x of v) visit(x, d + 1)
            return
          }
          for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
            if (typeof x === 'string' && x.trim()) {
              const lk = k.toLowerCase(), lv = x.trim().toLowerCase()
              if (/^(?:tenant|org|organization|workspace)(?:_?id|slug)?$/.test(lk) && pt) {
                if (lv !== pt) foundForeignTenant = true
                else foundOwnTenant = true
              }
              if (/^(?:owner|user)(?:_?id)?$/.test(lk) && ph && lv !== ph) {
                foundForeignOwner = true
              }
            } else if (x && typeof x === 'object') {
              visit(x, d + 1)
            }
          }
        }
        visit(obj, 0)
        // A same-tenant org-shared record (`tenant_id === probe.tenant`) carrying a peer's `owner`
        // field is not foreign-owner disclosure without an authenticated boundary denial.
        return foundForeignTenant || (!foundOwnTenant && !pt && foundForeignOwner && !isUnknownDerivedPrincipal(p.actor))
      })
      if (!hasForeign) {
        return reject(
          receipt,
          rule,
          'Anon-control authorization claim rejected: an unauthenticated 401/403 control only proves login enforcement, not that an authenticated actor crossed an authorization boundary without foreign-tenant or foreign-owner disclosure.',
        )
      }
    }
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: assessment.reason,
    observed: receipt.claimedDelta,
    expected: 'an authorized actor or control shows the boundary the probe crossed',
    evidence: assessment.evidence,
  }
}

const CONSERVED_FIELD_RE = /(?:balance|credit|stock|inventory|quantity|qty|remaining|available|quota|seat|used|count|redeem|funds|points|tokens|amount)/i
const CONSERVED_CAP_FIELD_RE = /(?:limit|max|cap|quota|seat_limit|max_redemptions|max_uses|capacity)/i
const CONSERVED_IGNORE_FIELD_RE = /^(?:id|status|code|version|timestamp|created_at|updated_at|http_status|ok|error)$/i
const REQUEST_DEBIT_FIELD_RE = /^(?:amount|quantity|qty|debit|delta|value|count|seats|points|credits|transfer_amount|redeem_amount)$/i

const BASELINE_READ_ROLES: ReadonlySet<string> = new Set(['baseline_read', 'pre_read', 'baseline_balance', 'balance_before', 'pre_burst_read'])
const POST_READ_ROLES: ReadonlySet<string> = new Set(['post_read', 'post_burst_read', 'after_read', 'balance_after'])
const SERIAL_PRE_ROLES: ReadonlySet<string> = new Set(['serial_pre_read', 'serial_baseline_read', 'serial_before_read'])
const SERIAL_POST_ROLES: ReadonlySet<string> = new Set(['serial_post_read', 'serial_after_read', 'serial_read', 'serial_balance_after'])
const BURST_ROLE_RE = /^(?:burst|race_burst|concurrent)(?:[_-].*)?$/i
const SERIAL_MUTATION_ROLE_RE = /^serial(?:_(?:control|mutation|probe|step|request|debit))?(?:_\d+)?$/i

/** C-5: Narrow conservation serial_rejection strictly to 409 / 410 / 422 (never 400 / 403 / 404). */
export const isConservationConflictStatus = (status: number | null): boolean =>
  status !== null && (status === 409 || status === 410 || status === 422)

function parseStepJson(step: ImpactStep): unknown {
  if (step.json !== undefined) return step.json
  if (typeof step.body === 'string' && step.body.trim()) {
    try { return JSON.parse(step.body) } catch { return undefined }
  }
  return undefined
}

/** Collect finite numeric leaf fields up to depth 2 (e.g. `balance`, `wallet.balance`, `seats_used`). */
function extractNumericFields(value: unknown, prefix = '', depth = 0, out = new Map<string, number>()): Map<string, number> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || depth > 2) return out
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (typeof entry === 'number' && Number.isFinite(entry)) {
      if (!out.has(path)) out.set(path, entry)
      if (prefix && !out.has(key)) out.set(key, entry)
    } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      extractNumericFields(entry, path, depth + 1, out)
    }
  }
  return out
}

function numericFieldFrom(step: ImpactStep, fieldName: string): number | null {
  const fields = extractNumericFields(parseStepJson(step))
  const direct = fields.get(fieldName)
  if (direct !== undefined) return direct
  const lowered = fieldName.toLowerCase()
  for (const [key, val] of fields.entries()) {
    if (key.toLowerCase() === lowered) return val
  }
  return null
}

function sharedConservedField(
  baseline: ImpactStep,
  post: ImpactStep,
  explicitField?: string,
): { field: string; pre: number; post: number } | null {
  if (explicitField) {
    const pre = numericFieldFrom(baseline, explicitField)
    const after = numericFieldFrom(post, explicitField)
    return pre !== null && after !== null ? { field: explicitField, pre, post: after } : null
  }
  const preFields = extractNumericFields(parseStepJson(baseline))
  const postFields = extractNumericFields(parseStepJson(post))
  const candidates: Array<{ field: string; pre: number; post: number; priority: number }> = []
  for (const [field, pre] of preFields.entries()) {
    const leaf = field.split('.').pop() ?? field
    if (CONSERVED_IGNORE_FIELD_RE.test(leaf)) continue
    const after = postFields.get(field)
    if (after === undefined) continue
    if (!CONSERVED_FIELD_RE.test(leaf)) continue
    // Prefer conserved balance/stock/remaining/used fields over cap/limit fields.
    const isCap = CONSERVED_CAP_FIELD_RE.test(leaf) && !/(?:used|remaining|available|balance|stock|credit)/i.test(leaf)
    const priority = (isCap ? 0 : 2) + (pre !== after ? 1 : 0)
    candidates.push({ field, pre, post: after, priority })
  }
  candidates.sort((a, b) => b.priority - a.priority || a.field.length - b.field.length || a.field.localeCompare(b.field))
  return candidates[0] ? { field: candidates[0].field, pre: candidates[0].pre, post: candidates[0].post } : null
}

function findCapValue(baseline: ImpactStep, post: ImpactStep, balanceField: string, explicitCapField?: string): { field: string; value: number } | null {
  if (explicitCapField) {
    const val = numericFieldFrom(post, explicitCapField) ?? numericFieldFrom(baseline, explicitCapField)
    return val !== null ? { field: explicitCapField, value: val } : null
  }
  const combined = new Map([...extractNumericFields(parseStepJson(baseline)), ...extractNumericFields(parseStepJson(post))])
  for (const [field, value] of combined.entries()) {
    if (field === balanceField) continue
    const leaf = field.split('.').pop() ?? field
    if (CONSERVED_CAP_FIELD_RE.test(leaf) && value > 0) return { field, value }
  }
  return null
}

function hostRequestDebitOf(step: ImpactStep): number | null {
  if (step.requestJson && typeof step.requestJson === 'object' && !Array.isArray(step.requestJson)) {
    const fields = extractNumericFields(step.requestJson)
    for (const [field, value] of fields.entries()) {
      const leaf = field.split('.').pop() ?? field
      if (REQUEST_DEBIT_FIELD_RE.test(leaf) && value > 0) return value
    }
  }
  return null
}

function entryHostOrder(entry: ReceiptTranscriptEntry, transcriptOrder: ReadonlyMap<string, number>): number {
  if (typeof entry.seq === 'number' && Number.isFinite(entry.seq)) return entry.seq
  return transcriptOrder.get(entry.exchangeId) ?? 0
}

function entryWindow(entry: ReceiptTranscriptEntry): { start: number; end: number } | null {
  if (typeof entry.startedAt !== 'number' || !Number.isFinite(entry.startedAt)) return null
  const start = entry.startedAt
  const end = typeof entry.endedAt === 'number' && Number.isFinite(entry.endedAt)
    ? Math.max(start, entry.endedAt)
    : start + Math.max(0, entry.durationMs ?? entry.step.durationMs ?? 0)
  return { start, end }
}

/**
 * Fail-closed `conserved_balance` rule (race / double-spend / oversell), all host-recorded, in host order:
 * 1. 2xx baseline numeric readback before the burst; 2. >=2 acknowledged 2xx burst mutations, overlapping when
 * timestamped; 3. 2xx post-burst readback of the same field showing a conservation violation (never status-only);
 * 4. a passing serial control proving the boundary holds serially (per-mutation debit from host exchanges).
 */
function verifyConservedBalanceReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  transcriptOrder: ReadonlyMap<string, number>,
): ReceiptVerification {
  const rule = 'conserved_balance' as const
  if (receipt.exchangeIds.length < 4) {
    return reject(
      receipt,
      rule,
      'A conserved_balance receipt requires baseline readback, >=2 burst mutations, post-burst readback, and a serial control.',
    )
  }
  // C-5: Never trust worker-supplied `receipt.exchangeIds` array order. Deduplicate and sort
  // deterministically by host transcript sequence/order (with host `startedAt` as tie-breaker).
  const uniqueIds = [...new Set(receipt.exchangeIds)]
  if (uniqueIds.length !== receipt.exchangeIds.length) {
    return reject(receipt, rule, 'A conserved_balance receipt must not reuse the same exchange ID across roles.')
  }
  const cited = uniqueIds
    .map(id => entriesById.get(id)!)
    .sort((a, b) => {
      const orderDiff = entryHostOrder(a, transcriptOrder) - entryHostOrder(b, transcriptOrder)
      if (orderDiff !== 0) return orderDiff
      const startA = typeof a.startedAt === 'number' ? a.startedAt : 0
      const startB = typeof b.startedAt === 'number' ? b.startedAt : 0
      return startA - startB
    })
  const roleOf = (entry: ReceiptTranscriptEntry): string => (entry.evidenceRole ?? '').trim().toLowerCase()

  const burstIndices: number[] = []
  cited.forEach((entry, index) => {
    const role = roleOf(entry)
    if (BURST_ROLE_RE.test(role) || (!role && entry.step.arm === 'probe' && stepMutatesState(entry.step))) {
      burstIndices.push(index)
    }
  })
  if (burstIndices.length < 2) {
    return reject(receipt, rule, 'A conserved_balance receipt requires at least 2 concurrent mutation exchanges.')
  }
  const firstBurstIdx = burstIndices[0]!
  const lastBurstIdx = burstIndices[burstIndices.length - 1]!
  const burstEntries = burstIndices.map(i => cited[i]!)

  // C-5: Every burst exchange MUST be a state-mutating request, executed inside ONE host-stamped
  // concurrent `raceBatchId` (never ordinary `op: 'http'` requests or cross-batch exchanges), and
  // targeting the exact same method, route, origin, and actor.
  const nonMutatingBurst = burstEntries.find(entry => !stepMutatesState(entry.step))
  if (nonMutatingBurst) {
    return reject(receipt, rule, `Burst exchange ${nonMutatingBurst.exchangeId} (${nonMutatingBurst.step.method}) is not a state-mutating request; read-only GET bursts cannot prove a race.`)
  }
  const batchIds = new Set(burstEntries.map(entry => (entry.raceBatchId ?? '').trim()))
  if (batchIds.has('') || batchIds.size !== 1) {
    return reject(
      receipt,
      rule,
      'Conserved-balance burst exchanges must all carry the exact same host-generated raceBatchId.',
    )
  }
  const burstBatchId = [...batchIds][0]!
  const nonRaceOp = burstEntries.find(entry => entry.op !== undefined && entry.op !== 'race')
  if (nonRaceOp) {
    return reject(
      receipt,
      rule,
      `Burst exchange ${nonRaceOp.exchangeId} has op "${nonRaceOp.op}"; conserved_balance bursts must be executed by the host race runner.`,
    )
  }
  const burstMethod = burstEntries[0]!.step.method.toUpperCase()
  const burstRoute = routeOf(burstEntries[0]!.step)
  const burstActor = (burstEntries[0]!.step.actor.handle ?? '').trim().toLowerCase()
  const burstOrigin = burstEntries[0]!.origin ? normalizeOrigin(burstEntries[0]!.origin) : null
  for (const entry of burstEntries) {
    if (entry.step.method.toUpperCase() !== burstMethod || routeOf(entry.step) !== burstRoute) {
      return reject(receipt, rule, 'All concurrent burst exchanges must target the exact same HTTP method and route.')
    }
    if ((entry.step.actor.handle ?? '').trim().toLowerCase() !== burstActor) {
      return reject(receipt, rule, 'All concurrent burst exchanges must execute under the exact same actor.')
    }
    if (!evaluateOriginParity(entry, burstEntries[0]!).ok) {
      return reject(receipt, rule, 'All concurrent burst exchanges must target the exact same origin.')
    }
  }

  if (receipt.target.method && burstMethod !== receipt.target.method) {
    return reject(receipt, rule, 'The cited burst exchange method does not match the receipt target.')
  }
  if (receipt.target.pathAndQuery) {
    const wanted = normalizePath(receipt.target.pathAndQuery)
    if (burstRoute !== wanted) {
      return reject(receipt, rule, 'The cited burst exchange route does not match the receipt target.')
    }
  }

  const ackedBurst = burstEntries.filter(entry => is2xxStatus(entry.step.status))
  if (ackedBurst.length === 0) {
    return reject(receipt, rule, 'The concurrent burst produced no 2xx acknowledged mutations (5xx/4xx-only bursts never prove a race).')
  }
  if (ackedBurst.length < 2) {
    return reject(receipt, rule, `Only ${ackedBurst.length} concurrent mutation was acknowledged; a conserved_balance proof requires >=2 acknowledged concurrent mutations.`)
  }

  // C-5: Host timestamps are mandatory to verify genuine temporal concurrency overlap across
  // acknowledged burst exchanges (missing timestamps or strictly sequential requests fail closed).
  const ackedWindows = ackedBurst.map(entryWindow).filter((w): w is { start: number; end: number } => w !== null)
  if (ackedWindows.length < 2) {
    return reject(
      receipt,
      rule,
      'Conserved-balance burst exchanges must record host timestamps (startedAt/endedAt) to prove temporal concurrency overlap.',
    )
  }
  let hasOverlap = false
  for (let i = 0; i < ackedWindows.length && !hasOverlap; i += 1) {
    for (let j = i + 1; j < ackedWindows.length; j += 1) {
      const a = ackedWindows[i]!
      const b = ackedWindows[j]!
      if (a.start <= b.end && b.start <= a.end) {
        hasOverlap = true
        break
      }
    }
  }
  if (!hasOverlap) {
    return reject(
      receipt,
      rule,
      'Burst exchanges did not overlap in time in the host transcript; strictly sequential requests cannot prove a race condition.',
    )
  }

  // C-5: Enforce strict host chronological ordering for baseline and post-burst readbacks.
  const misplacedBaseline = cited.findIndex((entry, index) => index >= firstBurstIdx && BASELINE_READ_ROLES.has(roleOf(entry)))
  if (misplacedBaseline >= 0) {
    return reject(receipt, rule, 'Baseline readback must occur chronologically before the concurrent burst in the host transcript.')
  }
  const misplacedPost = cited.findIndex((entry, index) => index <= lastBurstIdx && POST_READ_ROLES.has(roleOf(entry)))
  if (misplacedPost >= 0) {
    return reject(receipt, rule, 'Post-burst readback must occur chronologically after the concurrent burst in the host transcript.')
  }

  // Locate baseline readback (strictly before the burst in host order).
  let baselineIdx = cited.findIndex((entry, index) => index < firstBurstIdx && BASELINE_READ_ROLES.has(roleOf(entry)))
  if (baselineIdx < 0) {
    baselineIdx = cited.findIndex((entry, index) => {
      if (index >= firstBurstIdx) return false
      const r = roleOf(entry)
      if (POST_READ_ROLES.has(r) || SERIAL_PRE_ROLES.has(r) || SERIAL_POST_ROLES.has(r) || SERIAL_MUTATION_ROLE_RE.test(r) || BURST_ROLE_RE.test(r)) {
        return false
      }
      return (entry.step.arm === 'setup' || entry.step.arm === 'control') && is2xxStatus(entry.step.status)
    })
  }
  if (baselineIdx < 0 || !is2xxStatus(cited[baselineIdx]!.step.status)) {
    return reject(receipt, rule, 'A conserved_balance receipt requires a 2xx baseline numeric readback before the burst.')
  }
  const baselineEntry = cited[baselineIdx]!

  // Locate post-burst readback (strictly after the burst in host order, before any serial post-read).
  let postIdx = cited.findIndex((entry, index) => index > lastBurstIdx && POST_READ_ROLES.has(roleOf(entry)))
  if (postIdx < 0) {
    postIdx = cited.findIndex((entry, index) =>
      index > lastBurstIdx &&
      !BASELINE_READ_ROLES.has(roleOf(entry)) &&
      !SERIAL_MUTATION_ROLE_RE.test(roleOf(entry)) &&
      !SERIAL_POST_ROLES.has(roleOf(entry)) &&
      !SERIAL_PRE_ROLES.has(roleOf(entry)) &&
      (entry.step.arm === 'control' || entry.step.arm === 'cleanup' || entry.step.arm === 'setup') &&
      is2xxStatus(entry.step.status))
  }
  if (postIdx < 0 || !is2xxStatus(cited[postIdx]!.step.status)) {
    return reject(receipt, rule, 'A conserved_balance receipt requires a 2xx post-burst numeric readback after the burst.')
  }
  const postEntry = cited[postIdx]!

  // C-5: Baseline and post-burst readbacks MUST read the exact same resource route and actor.
  const readRoute = routeOf(baselineEntry.step)
  const readActor = (baselineEntry.step.actor.handle ?? '').trim().toLowerCase()
  if (routeOf(postEntry.step) !== readRoute || (postEntry.step.actor.handle ?? '').trim().toLowerCase() !== readActor) {
    return reject(
      receipt,
      rule,
      'Baseline and post-burst readbacks must read the exact same route and actor (different wallets/resources cannot be compared).',
    )
  }

  // Timestamp sanity check: baseline cannot start after burst, and post-burst cannot start before burst.
  const minBurstStart = Math.min(...ackedWindows.map(w => w.start))
  const maxBurstEnd = Math.max(...ackedWindows.map(w => w.end))
  const baseWin = entryWindow(baselineEntry)
  const postWin = entryWindow(postEntry)
  if (baseWin && baseWin.start > maxBurstEnd) {
    return reject(receipt, rule, 'Baseline readback timestamp is after the concurrent burst in the host transcript.')
  }
  if (postWin && postWin.start < minBurstStart) {
    return reject(receipt, rule, 'Post-burst readback timestamp precedes the concurrent burst in the host transcript.')
  }

  const conserved = sharedConservedField(baselineEntry.step, postEntry.step)
  if (!conserved) {
    return reject(
      receipt,
      rule,
      'Baseline and post-burst readbacks lack a shared numeric conserved field (status-only differential without numeric delta is rejected).',
    )
  }

  const actualBurstDebit = conserved.pre - conserved.post
  const actualBurstCredit = conserved.post - conserved.pre
  const cap = findCapValue(baselineEntry.step, postEntry.step, conserved.field)

  // Locate serial control exchanges (must not be interleaved inside the burst).
  const serialIndices: number[] = []
  cited.forEach((entry, index) => {
    if (index === baselineIdx || index === postIdx || burstIndices.includes(index)) return
    const role = roleOf(entry)
    if (SERIAL_PRE_ROLES.has(role) || SERIAL_POST_ROLES.has(role)) return
    if (SERIAL_MUTATION_ROLE_RE.test(role) || (entry.step.arm === 'control' && stepMutatesState(entry.step))) {
      serialIndices.push(index)
    }
  })
  if (serialIndices.some(idx => idx > firstBurstIdx && idx < lastBurstIdx)) {
    return reject(receipt, rule, 'Serial control exchanges must not be interleaved inside the concurrent burst.')
  }
  const serialMutations = serialIndices.map(i => cited[i]!)
  const serialPreIdx = cited.findIndex(entry => SERIAL_PRE_ROLES.has(roleOf(entry)))
  const serialPreEntry = serialPreIdx >= 0 ? cited[serialPreIdx] : undefined
  const serialPostIdx = cited.findIndex((entry, index) =>
    index !== baselineIdx && index !== postIdx && !burstIndices.includes(index) && SERIAL_POST_ROLES.has(roleOf(entry)))
  const serialPostEntry = serialPostIdx >= 0 ? cited[serialPostIdx] : undefined

  if (serialMutations.length === 0) {
    return reject(receipt, rule, 'A conserved_balance receipt requires a serial control exchange proving the conservation boundary holds serially.')
  }
  // C-5: Every serial control mutation MUST target the exact same method, route, origin, and actor
  // as the concurrent burst (rejecting unrelated 404/409 requests on other routes).
  for (const sm of serialMutations) {
    if (sm.step.method.toUpperCase() !== burstMethod || routeOf(sm.step) !== burstRoute) {
      return reject(
        receipt,
        rule,
        `Serial control exchange ${sm.exchangeId} (${sm.step.method} ${routeOf(sm.step)}) does not match the burst mutation (${burstMethod} ${burstRoute}).`,
      )
    }
    if ((sm.step.actor.handle ?? '').trim().toLowerCase() !== burstActor) {
      return reject(receipt, rule, `Serial control exchange ${sm.exchangeId} does not execute under the burst actor.`)
    }
    if (!evaluateOriginParity(sm, burstEntries[0]!).ok) {
      return reject(receipt, rule, `Serial control exchange ${sm.exchangeId} does not target the burst origin.`)
    }
  }
  if (serialPreEntry && (routeOf(serialPreEntry.step) !== readRoute || (serialPreEntry.step.actor.handle ?? '').trim().toLowerCase() !== readActor)) {
    return reject(receipt, rule, 'Serial pre-readback must match the baseline readback route and actor.')
  }
  if (serialPostEntry && (routeOf(serialPostEntry.step) !== readRoute || (serialPostEntry.step.actor.handle ?? '').trim().toLowerCase() !== readActor)) {
    return reject(receipt, rule, 'Serial post-readback must match the baseline readback route and actor.')
  }

  const lastSerialIdx = serialIndices[serialIndices.length - 1]!
  if (serialPostIdx >= 0 && serialPostIdx < lastSerialIdx) {
    return reject(receipt, rule, 'Serial post-readback must occur chronologically after the serial control mutation in the host transcript.')
  }
  const serial5xx = serialMutations.filter(entry => entry.step.status !== null && entry.step.status >= 500)
  const serial2xxEntries = serialIndices
    .filter(idx => is2xxStatus(cited[idx]!.step.status))
    .map(idx => ({ idx, entry: cited[idx]! }))
  const serialConflictEntries = serialIndices
    .filter(idx => isConservationConflictStatus(cited[idx]!.step.status))
    .map(idx => ({ idx, entry: cited[idx]! }))
  const serial2xx = serial2xxEntries.map(x => x.entry)

  // C-5: Narrow `serial_rejection` strictly to 409 / 410 / 422 chronologically FOLLOWING a serial 2xx.
  const firstSerial2xxIdx = serial2xxEntries[0]?.idx ?? -1
  const serialConflictAfter2xx = firstSerial2xxIdx >= 0
    ? serialConflictEntries.filter(x => x.idx > firstSerial2xxIdx)
    : []

  if (serial2xx.length === 0) {
    return reject(
      receipt,
      rule,
      serial5xx.length > 0
        ? 'Serial control returned 5xx; cannot prove the conservation boundary holds serially.'
        : 'Serial control requires a 2xx serial mutation (a bare 4xx/404/409 without a preceding serial 2xx cannot prove the conservation boundary holds serially).',
    )
  }

  let serialControlKind: 'serial_debit_exact' | 'serial_rejection' | null = null
  let serialDebitObserved: number | null = null
  const declaredUnitDebit: number | undefined = undefined
  if (serialConflictAfter2xx.length > 0 && !serialPostEntry) {
    serialControlKind = 'serial_rejection'
  } else {
    if (!serialPostEntry || !is2xxStatus(serialPostEntry.step.status)) {
      return reject(
        receipt,
        rule,
        'Serial control mutations succeeded without a 2xx post-serial numeric readback (or subsequent 409/410/422 serial rejection) proving the serial boundary.',
      )
    }
    const serialPreVal = serialPreEntry && is2xxStatus(serialPreEntry.step.status)
      ? numericFieldFrom(serialPreEntry.step, conserved.field)
      : conserved.post
    const serialPostVal = numericFieldFrom(serialPostEntry.step, conserved.field)
    if (serialPreVal === null || serialPostVal === null) {
      return reject(receipt, rule, `Serial control readback is missing numeric field "${conserved.field}".`)
    }
    const serialHostDebits = serial2xx.map(entry => hostRequestDebitOf(entry.step))
    const allSerialHostDebits = serialHostDebits.every((d): d is number => d !== null)
    const expectedSerialDebit = allSerialHostDebits
      ? serialHostDebits.reduce((sum, d) => sum + d, 0)
      : serial2xx.length * (declaredUnitDebit ?? 1)
    const decreasing = conserved.post <= conserved.pre && !cap
    const serialDelta = decreasing ? serialPreVal - serialPostVal : serialPostVal - serialPreVal
    if (decreasing && serialPostVal < 0) {
      return reject(receipt, rule, 'Serial control itself drove the conserved balance negative (not a concurrency/race boundary).')
    }
    if (cap && serialPostVal > cap.value) {
      return reject(receipt, rule, `Serial control itself exceeded cap "${cap.field}" (${serialPostVal} > ${cap.value}); not a concurrency boundary.`)
    }
    if (serialDelta < expectedSerialDebit - 1e-6) {
      return reject(
        receipt,
        rule,
        `Serial control under-debited (${serialDelta} vs expected ${expectedSerialDebit}); conservation does not hold serially.`,
      )
    }
    serialControlKind = serialConflictAfter2xx.length > 0 ? 'serial_rejection' : 'serial_debit_exact'
    serialDebitObserved = serialDelta
  }

  // C-5: Derive/bound expectedBurstDebit strictly from host-recorded exchanges — NEVER trust an
  // uncorroborated worker-supplied `unitDebit` to fabricate an `under_debit` violation!
  const burstHostDebits = ackedBurst.map(entry => hostRequestDebitOf(entry.step))
  const allBurstHostDebits = burstHostDebits.every((d): d is number => d !== null)
  const serialHostDebits = serial2xx.map(entry => hostRequestDebitOf(entry.step))
  const allSerialHostDebits = serialHostDebits.every((d): d is number => d !== null)
  // C-5: Reject a burst vs serial request debit unit mismatch when both are recorded.
  if (allBurstHostDebits && allSerialHostDebits) {
    const burstUnitSet = new Set(burstHostDebits)
    const serialUnitSet = new Set(serialHostDebits)
    if (burstUnitSet.size === 1 && serialUnitSet.size === 1 && burstHostDebits[0] !== serialHostDebits[0]) {
      return reject(
        receipt,
        rule,
        `Unit debit mismatch between concurrent burst (${burstHostDebits[0]}) and serial control (${serialHostDebits[0]}).`,
      )
    }
  }
  let expectedBurstDebit: number
  let hostUnitDelta: number | null = null
  let hasHostDerivedDebit = false
  if (allBurstHostDebits) {
    expectedBurstDebit = burstHostDebits.reduce((sum, d) => sum + d, 0)
    hostUnitDelta = expectedBurstDebit / ackedBurst.length
    hasHostDerivedDebit = true
  } else if (serialDebitObserved !== null && serialDebitObserved > 1e-6) {
    const derivedHostUnitDebit = serialDebitObserved / serial2xx.length
    const effectiveUnitDebit = declaredUnitDebit !== undefined
      ? Math.min(declaredUnitDebit, derivedHostUnitDebit)
      : derivedHostUnitDebit
    expectedBurstDebit = ackedBurst.length * effectiveUnitDebit
    hostUnitDelta = effectiveUnitDebit
    hasHostDerivedDebit = true
  } else {
    expectedBurstDebit = ackedBurst.length
    hasHostDerivedDebit = false
  }

  // Evaluate conservation violation on the concurrent burst.
  let violationKind: 'under_debit' | 'negative_balance' | 'cap_overshoot' | 'over_credit' | null = null
  if (conserved.pre >= 0 && conserved.post < 0) {
    violationKind = 'negative_balance'
  } else if (cap && conserved.pre <= cap.value && conserved.post > cap.value) {
    violationKind = 'cap_overshoot'
  } else if (conserved.pre >= 0 && conserved.post >= 0 && actualBurstDebit < expectedBurstDebit - 1e-6) {
    const provedMutating = actualBurstDebit > 1e-6 || (serialDebitObserved !== null && serialDebitObserved > 1e-6)
    if (hasHostDerivedDebit && provedMutating && actualBurstCredit <= 1e-6) {
      violationKind = 'under_debit'
    } else if (
      serialControlKind === 'serial_rejection' &&
      hostUnitDelta !== null &&
      hostUnitDelta > 1e-6 &&
      actualBurstCredit >= 2 * hostUnitDelta - 1e-6
    ) {
      // C-5: Single-use credit/coupon race requires over_credit >= 2 * delta AND a 409/410/422
      // serial rejection chronologically following a serial 2xx.
      violationKind = 'over_credit'
    }
  } else if (
    serialControlKind === 'serial_rejection' &&
    conserved.pre >= 0 &&
    hostUnitDelta !== null &&
    hostUnitDelta > 1e-6 &&
    actualBurstCredit >= 2 * hostUnitDelta - 1e-6
  ) {
    violationKind = 'over_credit'
  }

  if (!violationKind) {
    return reject(
      receipt, rule,
      `Numeric readbacks on "${conserved.field}" (${conserved.pre} -> ${conserved.post} across ${ackedBurst.length} acked burst mutations, expected debit ${expectedBurstDebit}) show no conservation violation (no under-debit, negative balance, cap overshoot, or over_credit >= 2*delta).`,
      'remediation_balance_conserved',
    )
  }

  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Conserved-balance violation (${violationKind}) on "${conserved.field}": ${ackedBurst.length} concurrent mutations in batch "${burstBatchId}" acknowledged (${conserved.pre} -> ${conserved.post}, expected debit ${expectedBurstDebit}, actual debit ${actualBurstDebit}) while serial control (${serialControlKind}) preserved the conservation boundary.`,
    observed: receipt.claimedDelta,
    expected: `concurrent mutations preserve "${conserved.field}" conservation identically to serial execution`,
    evidence: {
      raceBatchId: burstBatchId,
      balanceField: conserved.field,
      preBalance: conserved.pre,
      postBalance: conserved.post,
      ackedBurstCount: ackedBurst.length,
      totalBurstCount: burstEntries.length,
      expectedBurstDebit,
      actualBurstDebit,
      violationKind,
      serialControlKind,
      ...(serialDebitObserved !== null ? { serialDebitObserved } : {}),
      ...(cap ? { capField: cap.field, capValue: cap.value } : {}),
    },
  }
}

const AUTH_BYPASS_BOILERPLATE_KEY_RE = /^(?:ok|status|success|message|msg|error|errors|detail|details|code|timestamp|time|date|version|health|healthy|alive|ping|pong|request_?id|trace_?id|correlation_?id|nonce)$/i
const AUTH_BYPASS_VOLATILE_HEADER_RE = /^(?:host|content-length|connection|user-agent|accept|accept-encoding|x-request-id|x-correlation-id|x-trace-id|traceparent|tracestate|date)$/i
const SEALED_OR_VAULT_MARKER_RE = /(?:\[redacted:(?:cap:)?|cap:hop_[A-Za-z0-9._-]+:|\[persona:)/i
const ANON_HANDLE_RE = /^(?:anon|anonymous|guest|unauthenticated)$/i
const AUTH_ROLE_RANK: Readonly<Record<string, number>> = { viewer: 1, member: 2, admin: 3, owner: 4 }

function normalizedAuthHandle(handle: string | null | undefined): string | null {
  if (!handle) return null
  const trimmed = handle.trim().toLowerCase()
  if (!trimmed || ANON_HANDLE_RE.test(trimmed)) return null
  return trimmed
}

function authRoleRank(role: RoleName | null | undefined): number {
  return role ? (AUTH_ROLE_RANK[role] ?? 0) : 0
}

function queryPartOf(pathAndQuery: string | undefined): string {
  if (!pathAndQuery) return ''
  const idx = pathAndQuery.indexOf('?')
  return idx >= 0 ? pathAndQuery.slice(idx + 1).trim() : ''
}

function canonicalRequestHeaderMap(headers: Record<string, string> | null | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers) return out
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.trim().toLowerCase()
    if (!lower || AUTH_BYPASS_VOLATILE_HEADER_RE.test(lower)) continue
    out[lower] = String(v)
  }
  return out
}

function parseQueryMap(pathAndQuery: string | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  const q = queryPartOf(pathAndQuery)
  if (!q) return out
  for (const [k, v] of new URLSearchParams(q).entries()) {
    const lk = k.trim().toLowerCase()
    if (lk) out[lk] = v
  }
  return out
}

function collectBodyEntries(value: unknown, prefix = '', depth = 0, out: Record<string, string> = {}): Record<string, string> {
  if (depth > 4 || value === null || value === undefined) return out
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    out[prefix || '$'] = String(value)
    return out
  }
  if (Array.isArray(value)) {
    value.slice(0, 16).forEach((item, idx) => collectBodyEntries(item, `${prefix}[${idx}]`, depth + 1, out))
    return out
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = prefix ? `${prefix}.${k.toLowerCase()}` : k.toLowerCase()
      collectBodyEntries(v, next, depth + 1, out)
    }
  }
  return out
}

function authBypassRequestDifferential(
  control: ImpactStep,
  probe: ImpactStep,
): 'header' | 'query' | 'body' | null {
  const controlHeaders = canonicalRequestHeaderMap(control.requestHeaders)
  const probeHeaders = canonicalRequestHeaderMap(probe.requestHeaders)
  // C-4: Reject any non-auth query or body resource-ID swap (e.g. ?id=bob_item vs ?id=alice_item).
  const ctlQuery = parseQueryMap(control.pathAndQuery)
  const prbQuery = parseQueryMap(probe.pathAndQuery)
  const queryKeys = new Set([...Object.keys(ctlQuery), ...Object.keys(prbQuery)])
  let authQueryAddedOrMutated = false
  for (const key of queryKeys) {
    if (ctlQuery[key] === prbQuery[key]) continue
    if (!AUTH_BYPASS_PARAM_KEY_RE.test(key)) return null
    if ((prbQuery[key] ?? '').trim().length > 0) authQueryAddedOrMutated = true
  }
  const ctlBody = collectBodyEntries(control.requestJson)
  const prbBody = collectBodyEntries(probe.requestJson)
  const bodyKeys = new Set([...Object.keys(ctlBody), ...Object.keys(prbBody)])
  let authBodyAddedOrMutated = false
  for (const key of bodyKeys) {
    if (ctlBody[key] === prbBody[key]) continue
    const leafKey = key.split('.').pop()?.replace(/\[\d+\]$/, '') ?? ''
    if (!AUTH_BYPASS_PARAM_KEY_RE.test(leafKey)) return null
    if ((prbBody[key] ?? '').trim().length > 0) authBodyAddedOrMutated = true
  }
  // C-4: Header differential must ADD or MUTATE a non-empty security/bypass header on probe
  // (never merely remove an invalid/sabotaged auth header that was sent on control).
  const headerKeys = new Set([...Object.keys(controlHeaders), ...Object.keys(probeHeaders)])
  for (const key of headerKeys) {
    if (key === 'cookie') continue
    if (!AUTH_OR_BYPASS_HEADER_RE.test(key)) continue
    const prbVal = (probeHeaders[key] ?? '').trim()
    const ctlVal = (controlHeaders[key] ?? '').trim()
    if (prbVal.length > 0 && prbVal !== ctlVal) return 'header'
  }
  if (authQueryAddedOrMutated) return 'query'
  if (authBodyAddedOrMutated) return 'body'
  return null
}

function collectSubstantiveAuthDataFields(value: unknown, prefix = '', depth = 0, out: string[] = []): string[] {
  if (depth > 4 || out.length >= 16 || value === null || value === undefined) return out
  if (Array.isArray(value)) {
    if (value.length === 0) return out
    for (let i = 0; i < Math.min(value.length, 4); i += 1) {
      const item = value[i]
      if (item && typeof item === 'object') {
        collectSubstantiveAuthDataFields(item, `${prefix}[${i}]`, depth + 1, out)
      } else if (typeof item === 'string' ? item.trim().length > 0 : item !== null && item !== undefined) {
        const leaf = prefix.split('.').pop()?.replace(/\[\d+\]$/, '') ?? ''
        if (leaf && !AUTH_BYPASS_BOILERPLATE_KEY_RE.test(leaf)) out.push(prefix)
        break
      }
    }
    return out
  }
  if (typeof value !== 'object') return out
  const entries = Object.entries(value as Record<string, unknown>)
  // Error-only envelopes (`{ error: "..." }`) never prove protected account data was returned.
  const nonErrorKeys = entries.filter(([k]) => !/^(?:error|errors|message|msg|detail|details|status|code|ok|success)$/i.test(k))
  if (depth === 0 && nonErrorKeys.length === 0) return out
  for (const [key, child] of entries) {
    const path = prefix ? `${prefix}.${key}` : key
    if (child && typeof child === 'object') {
      collectSubstantiveAuthDataFields(child, path, depth + 1, out)
    } else if (!AUTH_BYPASS_BOILERPLATE_KEY_RE.test(key)) {
      const nonEmpty = typeof child === 'string'
        ? child.trim().length > 0
        : child !== null && child !== undefined
      if (nonEmpty) out.push(path)
    }
  }
  return out
}

/**
 * Fail-closed `auth_bypass` rule (`CWE-287` / `CWE-347`):
 * authentication bypass or forged-token access on a protected route.
 * Requires:
 *  1. a 401/403 control on the same route & method (the route IS gated),
 *  2. a 2xx probe there with a distinct auth header/token, bypass param,
 *     or body differential (never a vault-persona login crossing an anon-401),
 *  3. substantive private data in the probe response distinct from the control
 *     (never status-only, empty, `{ok:true}`, error-only or HTML shell).
 */
function verifyAuthBypassReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  allEntries: readonly ReceiptTranscriptEntry[] = [...entriesById.values()],
): ReceiptVerification {
  const rule = 'auth_bypass' as const
  if (receipt.exchangeIds.length < 2) {
    return reject(receipt, rule, 'An auth_bypass receipt requires a denied (401/403) control and a bypassing 2xx probe exchange.')
  }
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const controls = cited.filter(entry => entry.step.arm === 'control')
  const probes = cited.filter(entry => entry.step.arm === 'probe')
  if (controls.length === 0 || probes.length === 0) {
    return reject(receipt, rule, 'An auth_bypass receipt requires at least one control arm and one probe arm.')
  }

  const deniedControls = controls.filter(entry => isHttpAuthDenied(entry.step.status))
  if (deniedControls.length === 0) {
    return reject(
      receipt,
      rule,
      'Auth bypass rejected: no control exchange was denied with 401 or 403 on the target route (a public or ungated endpoint is not an authentication bypass).',
    )
  }

  const okProbes = probes.filter(entry => is2xxStatus(entry.step.status))
  if (okProbes.length === 0) {
    return reject(receipt, rule, 'Auth bypass rejected: no probe exchange succeeded with a 2xx status.')
  }

  let matchedPair: {
    control: ReceiptTranscriptEntry
    probe: ReceiptTranscriptEntry
    differential: 'header' | 'query' | 'body'
    dataFields: string[]
  } | null = null
  let lastRejection = 'No control/probe pair on the same protected route demonstrated a valid authentication bypass.'

  for (const probe of okProbes) {
    const probeRoute = routeOf(probe.step)
    const probeMethod = probe.step.method.toUpperCase()
    if (receipt.target.method && probeMethod !== receipt.target.method) {
      lastRejection = `The probe method (${probeMethod}) does not match the receipt target (${receipt.target.method}).`
      continue
    }
    if (receipt.target.pathAndQuery && probeRoute !== normalizePath(receipt.target.pathAndQuery)) {
      lastRejection = `The probe route (${probeRoute}) does not match the receipt target (${normalizePath(receipt.target.pathAndQuery)}).`
      continue
    }
    const sameRouteControls = deniedControls.filter(
      control => routeOf(control.step) === probeRoute && control.step.method.toUpperCase() === probeMethod,
    )
    if (sameRouteControls.length === 0) {
      lastRejection = `No 401/403 control exists on the exact same route and method (${probeMethod} ${probeRoute}).`
      continue
    }
    for (const control of sameRouteControls) {
      const authBypassSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
      const ctlLegit = assertLegitimateControl({
        spec: authBypassSpec,
        control: transcriptEntryToControlExchange(control),
        probe: transcriptEntryToControlExchange(probe),
        allEntries: allEntries.map(transcriptEntryToControlExchange),
        requireAnonymousAblation: true,
      })
      if (!ctlLegit.ok) {
        lastRejection = ctlLegit.reason
        continue
      }
      const differential = authBypassRequestDifferential(control.step, probe.step)
      if (!differential) {
        lastRejection = 'Control and probe requests carry no distinct auth header, forged token, bypass parameter, or request body differential.'
        continue
      }
      const controlHeaders = canonicalRequestHeaderMap(control.step.requestHeaders)
      const authenticatedControl = normalizedAuthHandle(control.step.actor.handle) !== null ||
        ['cookie', 'bearer', 'header'].includes(control.step.actor.auth) ||
        Boolean(controlHeaders.cookie || controlHeaders.authorization || control.sessionId || control.wireCredentialProvenance?.authenticated || control.wireCredentialProvenance?.session)
      if (differential !== 'header' && (control.step.status !== 401 || authenticatedControl)) {
        lastRejection = 'Auth bypass rejected: an authenticated/forbidden control changing only a query or body field is an authorization or ordinary request difference, not an authentication bypass.'
        continue
      }
      const probeBodyRaw = typeof probe.step.body === 'string'
        ? probe.step.body
        : probe.step.json !== undefined ? JSON.stringify(probe.step.json) : ''
      const controlBodyRaw = typeof control.step.body === 'string'
        ? control.step.body
        : control.step.json !== undefined ? JSON.stringify(control.step.json) : ''
      const probeTrim = probeBodyRaw.trim()
      if (probeTrim.length < 12) {
        lastRejection = 'Auth bypass rejected: probe returned an empty or trivially short body (status-only 2xx is never proof).'
        continue
      }
      if (probeTrim === controlBodyRaw.trim()) {
        lastRejection = 'Auth bypass rejected: probe response body is identical to the denied control response.'
        continue
      }
      if (isJobOrHandleStub(probe.step.json, probe.step.body, probe.step.status, probe.step.method, probe.step.route ?? probe.step.pathAndQuery)) {
        lastRejection = 'Auth bypass rejected: probe returned only an intermediate job/handle/ack stub without substantive protected data.'
        continue
      }
      const parsedJson = parseStepJson(probe.step)
      if (parsedJson !== undefined) {
        const fields = collectSubstantiveAuthDataFields(parsedJson)
        if (fields.length === 0) {
          lastRejection = 'Auth bypass rejected: probe JSON contains only generic status/boilerplate/error keys and no structured private or account data.'
          continue
        }
        matchedPair = { control, probe, differential, dataFields: fields }
        break
      }
      // Non-JSON response: reject HTML shells/login pages and trivial text; require substantive data.
      if (/^(?:<!doctype\s+html|<html\b)/i.test(probeTrim)) {
        lastRejection = 'Auth bypass rejected: probe returned an HTML document/shell rather than structured protected data.'
        continue
      }
      if (probeTrim.length < 24 || /^(?:ok|success|true|done|accepted|pong)$/i.test(probeTrim)) {
        lastRejection = 'Auth bypass rejected: probe response lacks substantive protected data (status-only/trivial text).'
        continue
      }
      matchedPair = { control, probe, differential, dataFields: ['text_body'] }
      break
    }
    if (matchedPair) break
  }

  if (!matchedPair) {
    return reject(receipt, rule, lastRejection)
  }

  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Authentication bypass confirmed on ${matchedPair.probe.step.method.toUpperCase()} ${routeOf(matchedPair.probe.step)}: control denied (${matchedPair.control.step.status}) while probe with distinct ${matchedPair.differential} bypass returned ${matchedPair.probe.step.status} with structured protected data (${matchedPair.dataFields.slice(0, 6).join(', ')}).`,
    observed: receipt.claimedDelta,
    expected: 'forged tokens, bypass headers, or unauthenticated bypass parameters are rejected identically to the 401/403 control',
    evidence: {
      controlStatus: matchedPair.control.step.status,
      probeStatus: matchedPair.probe.step.status,
      route: routeOf(matchedPair.probe.step),
      differentialKind: matchedPair.differential,
      dataFields: matchedPair.dataFields.slice(0, 8),
    },
  }
}

const SIMPLE_CSRF_CONTENT_TYPES: ReadonlySet<string> = new Set([
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'text/plain',
])

const ALLOWED_SIMPLE_CSRF_HEADERS: ReadonlySet<string> = new Set([
  'cookie',
  'origin',
  'referer',
  'host',
  'content-type',
  'content-length',
  'accept',
  'accept-language',
  'accept-encoding',
  'user-agent',
  'connection',
  'cache-control',
  'pragma',
  'upgrade-insecure-requests',
])

const CSRF_TOKEN_FIELD_RE = /^(?:_?csrf(?:_?token)?|xsrf(?:_?token)?|authenticity_token|__requestverificationtoken|anti_?forgery_?token)$/i

/**
 * H-13: Verify whether a host-recorded mutating request is genuinely cross-site sendable from a
 * browser for CSRF confirmation: pure cookie credential placement (not mixed with bearer/header),
 * SameSite=None on the authenticating cookie (defaulting unknown to Lax), simple Content-Type,
 * no custom auth/CSRF headers, no CSRF anti-forgery token in query/body, and foreign Origin/Referer.
 */
export function isCrossSiteSendableCsrfRequest(
  step: ImpactStep,
  targetOrigin: string,
  entry?: ReceiptTranscriptEntry,
): { sendable: boolean; reason?: string } {
  // R3-H-5: Re-derive authoritative placement from host-stamped placement + signed wire provenance
  // whenever present so mixed bearer+cookie or worker-named capability cookies NEVER pass as CSRF.
  if (entry?.credentialPlacement || entry?.wireCredentialProvenance) {
    const placement = deriveCredentialPlacement(
      step.requestHeaders,
      entry.credentialPlacement,
      entry.wireCredentialProvenance,
    )
    if (placement.mixed) {
      return { sendable: false, reason: 'mixed credential placement (cookie + bearer/header) is not a pure ambient-cookie CSRF' }
    }
    if (placement.personaAuthKind && placement.personaAuthKind !== 'cookie') {
      return { sendable: false, reason: `host wire credential placement is "${placement.personaAuthKind}" rather than a pure ambient cookie` }
    }
    if (placement.wireAuthHeaders && placement.wireAuthHeaders.length > 0) {
      return { sendable: false, reason: `wire credential provenance includes explicit auth header(s) (${placement.wireAuthHeaders.join(', ')}) that a cross-site browser form cannot attach` }
    }
    if (placement.capabilityAuthInjected && (placement.jarCookieNames?.length ?? 0) === 0 && (placement.vaultCookieNames?.length ?? 0) === 0) {
      return { sendable: false, reason: 'worker-chosen capability cookie injection is not an ambient browser session cookie' }
    }
  }
  const reqHeaders = step.requestHeaders ?? {}
  if (headerValue(reqHeaders, 'authorization') || headerValue(reqHeaders, 'x-api-key') || headerValue(reqHeaders, 'x-auth-token')) {
    return { sendable: false, reason: 'request carries an explicit Authorization/API-key header that a cross-site browser form cannot attach' }
  }
  if (step.actor.auth !== 'cookie') {
    return { sendable: false, reason: `actor authenticates with "${step.actor.auth}" rather than a pure ambient cookie` }
  }
  // Bind SameSite strictly: unknown/null defaults to Lax (never None).
  const effectiveSameSite = (step.actor.sameSite ?? 'Lax').trim().toLowerCase()
  if (effectiveSameSite === 'strict') {
    return { sendable: false, reason: 'authenticating cookie is SameSite=Strict' }
  }
  if (effectiveSameSite !== 'none' && !/^(?:GET|HEAD)$/i.test(step.method)) {
    return { sendable: false, reason: `authenticating cookie is SameSite=${step.actor.sameSite ?? 'Lax (default)'}, which blocks cross-site ${step.method}` }
  }
  const rawCt = headerValue(reqHeaders, 'content-type')
  if (rawCt) {
    const mediaType = rawCt.split(';')[0]!.trim().toLowerCase()
    if (!SIMPLE_CSRF_CONTENT_TYPES.has(mediaType)) {
      return { sendable: false, reason: `Content-Type "${mediaType}" requires a CORS preflight and is not cross-site sendable without CORS` }
    }
  }
  for (const [k, v] of Object.entries(reqHeaders)) {
    const lower = k.trim().toLowerCase()
    if (!lower || !String(v ?? '').trim()) continue
    if (lower.startsWith('sec-fetch-') || ALLOWED_SIMPLE_CSRF_HEADERS.has(lower)) continue
    return { sendable: false, reason: `custom request header "${k}" triggers CORS preflight / acts as a CSRF guard` }
  }
  const queryParams = parseQueryMap(step.pathAndQuery)
  for (const [k, v] of Object.entries(queryParams)) {
    if (CSRF_TOKEN_FIELD_RE.test(k) && v.trim().length > 0) {
      return { sendable: false, reason: `request carries anti-CSRF query token "${k}"` }
    }
  }
  const bodyEntries = collectBodyEntries(step.requestJson)
  for (const [k, v] of Object.entries(bodyEntries)) {
    const leaf = k.split('.').pop()?.replace(/\[\d+\]$/, '') ?? ''
    if (CSRF_TOKEN_FIELD_RE.test(leaf) && v.trim().length > 0) {
      return { sendable: false, reason: `request carries anti-CSRF body token "${leaf}"` }
    }
  }
  const originHdr = headerValue(reqHeaders, 'origin') ?? headerValue(reqHeaders, 'referer')
  const targetHost = hostOf(targetOrigin)
  const reqHost = hostOf(originHdr)
  if (!targetHost || !reqHost || reqHost === targetHost) {
    return { sendable: false, reason: 'request is same-origin or lacks a foreign Origin/Referer header' }
  }
  return { sendable: true }
}

/** R2-C-9 / R3-C-3: Detect any `[redacted...]` placeholder anywhere in a transcript entry's request plane. */
export function entryHasVaultScrubbedRequestPlane(entry: ReceiptTranscriptEntry): boolean {
  if (entry.requestPlaneVaultScrubbed === true) return true
  const reqBody = entry.step.requestJson !== undefined
    ? (typeof entry.step.requestJson === 'string' ? entry.step.requestJson : JSON.stringify(entry.step.requestJson))
    : (entry.step.requestBody ?? null)
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: entry.step.pathAndQuery ?? entry.step.route ?? null,
    requestHeaders: entry.step.requestHeaders ?? null,
    rawRequestBody: reqBody,
    carrierText: entry.carrierText ?? null,
  })
}

export function exactPathnameOf(pathAndQuery: string | undefined): string {
  const raw = (pathAndQuery ?? '/').split('?')[0]!.split('#')[0]!
  return raw.length > 1 ? raw.replace(/\/+$/, '') : (raw || '/')
}

/** Extract query parameters and JSON/form request body fields into a flat key -> string value map. */
export function extractRequestParamMap(entry: ReceiptTranscriptEntry): Record<string, string> {
  const out: Record<string, string> = {}
  const q = queryPartOf(entry.step.pathAndQuery)
  if (q) {
    for (const [k, v] of new URLSearchParams(q).entries()) {
      out[k] = v
    }
  }
  const req = entry.step.requestJson ?? requestBodyOfEntry(entry)
  if (req !== undefined && req !== null) {
    if (typeof req === 'string') {
      const trimmed = req.trim()
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          const parsed = JSON.parse(trimmed)
          for (const [k, v] of Object.entries(collectCaseSensitiveBodyEntries(parsed))) {
            out[`body:${k}`] = v
          }
        } catch {
          out['body:$'] = trimmed
        }
      } else if (trimmed.includes('=')) {
        for (const [k, v] of new URLSearchParams(trimmed).entries()) {
          out[`body:${k}`] = v
        }
      } else if (trimmed.length > 0) {
        out['body:$'] = trimmed
      }
    } else if (typeof req === 'object') {
      for (const [k, v] of Object.entries(collectCaseSensitiveBodyEntries(req))) {
        out[`body:${k}`] = v
      }
    }
  }
  return out
}

function collectCaseSensitiveBodyEntries(
  value: unknown,
  prefix = '',
  depth = 0,
  out: Record<string, string> = {},
): Record<string, string> {
  if (depth > 4 || value === null || value === undefined) return out
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    out[prefix || '$'] = String(value)
    return out
  }
  if (Array.isArray(value)) {
    value.slice(0, 16).forEach((item, idx) => collectCaseSensitiveBodyEntries(item, `${prefix}[${idx}]`, depth + 1, out))
    return out
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = prefix ? `${prefix}.${k}` : k
      collectCaseSensitiveBodyEntries(v, next, depth + 1, out)
    }
  }
  return out
}

export function diffRequestParams(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): {
  differingKeys: string[]
  controlValues: Record<string, string>
  probeValues: Record<string, string>
} {
  const controlValues = extractRequestParamMap(control)
  const probeValues = extractRequestParamMap(probe)
  const allKeys = [...new Set([...Object.keys(controlValues), ...Object.keys(probeValues)])].sort()
  const differingKeys = allKeys.filter(k => controlValues[k] !== probeValues[k])
  return { differingKeys, controlValues, probeValues }
}

export interface TimingArmIdentity {
  readonly method: string
  readonly origin: string
  readonly path: string
  readonly queryShape: string
  readonly bodyShape: string
  readonly persona: string
  readonly capabilitySet: string
  readonly status: number | null
}

/**
 * H-15: Strict timing arm identity tuple covering method, origin, case-sensitive path,
 * remaining query shape, remaining body shape, persona/session, capability set, and HTTP status.
 */
export function timingArmIdentityOf(
  entry: ReceiptTranscriptEntry,
  differingParam?: string | null,
): TimingArmIdentity {
  const params = extractRequestParamMap(entry)
  const queryPairs: Array<[string, string]> = []
  const bodyPairs: Array<[string, string]> = []
  for (const key of Object.keys(params).sort()) {
    if (differingParam && key === differingParam) continue
    if (key.startsWith('body:')) bodyPairs.push([key, params[key]!])
    else queryPairs.push([key, params[key]!])
  }
  const caps = [...new Set([
    ...(entry.consumedCapabilityId ? [entry.consumedCapabilityId] : []),
    ...(entry.consumedCapabilities ?? []),
  ])].sort()
  const actor = entry.step.actor
  return {
    method: entry.step.method.toUpperCase(),
    origin: entry.origin ? normalizeOrigin(entry.origin) : '',
    path: exactPathnameOf(entry.step.pathAndQuery ?? entry.step.route),
    queryShape: JSON.stringify(queryPairs),
    bodyShape: JSON.stringify(bodyPairs),
    persona: JSON.stringify([
      (actor.handle ?? '').trim().toLowerCase(),
      actor.role ?? null,
      actor.tenant ?? null,
      actor.auth,
      entry.sessionId ?? null,
    ]),
    capabilitySet: JSON.stringify(caps),
    status: entry.step.status,
  }
}

export function derivedTimingVulnClassForFamily(family: TimingConstructFamily): string {
  if (family === 'sqli') return 'blind_sqli'
  if (family === 'nosqli') return 'nosqli'
  if (family === 'cmdi') return 'command_injection'
  return 'timing'
}

function timingClassCompatibleWithFamily(vulnClass: string, family: TimingConstructFamily): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (family === 'timing' || lower === 'timing') return true
  if (family === 'sqli') return /^(?:blind_sqli|sqli_time|sql_time)$/i.test(lower)
  if (family === 'nosqli') return /^(?:nosqli|nosql_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  return false
}

function derivedExpressionVulnClassForFamily(family: ExpressionConstructFamily): string {
  if (family === 'ssti') return 'ssti'
  if (family === 'cmdi') return 'command_injection'
  if (family === 'sqli') return 'sqli_error'
  return 'injection'
}

function expressionClassCompatibleWithFamily(vulnClass: string, family: ExpressionConstructFamily): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (family === 'expression' || lower === 'injection' || lower === 'injection_input' || lower === 'injection-input') return true
  if (family === 'ssti') return /^(?:ssti|template_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  if (family === 'sqli') return /^(?:sqli_error|sqli|sql_injection)$/i.test(lower)
  return false
}

function probeCarriesExpressionWithOperands(
  probeReqText: string,
  challenge: HostMintedExpressionChallenge,
): boolean {
  const a = String(challenge.operandA)
  const b = String(challenge.operandB)
  if (!a || !b) return false
  const isSpace = (code: number): boolean => code === 32 || code === 9 || code === 10 || code === 13 || code === 11 || code === 12
  let pos = 0
  while (pos <= probeReqText.length - a.length) {
    const idx = probeReqText.indexOf(a, pos)
    if (idx < 0) return false
    let cursor = idx + a.length
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (challenge.operator === '+') {
      if (probeReqText[cursor] !== '+') {
        pos = idx + 1
        continue
      }
      cursor += 1
    } else if (probeReqText[cursor] === '*') {
      cursor += 1
    } else if (probeReqText.startsWith('\\*', cursor)) {
      cursor += 2
    } else {
      pos = idx + 1
      continue
    }
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (probeReqText.startsWith(b, cursor)) return true
    pos = idx + 1
  }
  return false
}

export interface EvaluatedExpressionProbeCheck {
  readonly ok: boolean
  readonly reason: string
  readonly challenge: HostMintedExpressionChallenge | null
}

/** R4-C-2 expression probe verifier. */
export function verifyHostExpressionProbe(i: {
  probeRequest: RequestCarrierInput
  probeBody: string
  probeStatus: number | null
  controlBodies: readonly string[]
  stampedChallenge: HostMintedExpressionChallenge | null | undefined
  expectedChallengeId?: string
  vulnClass?: string
  oracle?: HostMintedOracle
  binding?: Partial<Omit<NonceBinding, 'oracleId'>>
}): EvaluatedExpressionProbeCheck {
  const fail = (reason: string): EvaluatedExpressionProbeCheck => ({ ok: false, reason, challenge: null })
  const o = i.oracle ?? defaultHostMintedOracle
  if (!i.stampedChallenge)
    return fail('Probe exchange lacks a host-stamped hostExpressionChallenge (worker-sent probes citing transcript challenges are rejected).')
  const v = o.verifyExpressionChallenge(i.stampedChallenge, i.binding)
  if (!v)
    return fail('Probe exchange hostExpressionChallenge failed HostMintedOracle verification.')
  if (i.expectedChallengeId && v.challengeId !== i.expectedChallengeId)
    return fail(`Probe exchange hostExpressionChallenge (${v.challengeId}) does not match claimed challenge (${i.expectedChallengeId}).`)
  if (i.vulnClass && !expressionClassCompatibleWithFamily(i.vulnClass, v.family))
    return fail(`Challenge family (${v.family}) is incompatible with vulnerability class (${i.vulnClass}).`)
  if (!is2xxStatus(i.probeStatus))
    return fail(`Probe returned non-2xx status (${i.probeStatus ?? 'null'}).`)
  const c = normalizeRequestCarrier(i.probeRequest)
  if (c.malformedEscape)
    return fail(`Probe request carrier contained a malformed escape (${c.malformedReason}); anti-reflection fails closed.`)
  if (!probeCarriesExpressionWithOperands(c.combinedDecoded, v))
    return fail('Decoded probe request does not carry the host-minted expression operands.')
  const m = v.expectedOutput
  if (!i.probeBody.includes(m))
    return fail('Probe response body does not contain the host-computed expected output.')
  if (i.controlBodies.some(cb => cb.includes(m)))
    return fail('Control response body already contains the expected output (control leakage).')
  if (i.probeBody.includes(v.expressionSyntax))
    return fail('Probe response echoes the raw host-minted expression.')
  if (carrierReflectsExpressionOutput(c, v))
    return fail('Expected output digits appear in the normalized probe request carrier (anti-reflection fail closed).')
  return { ok: true, reason: 'ok', challenge: v }
}

function requestBodyOfEntry(entry: ReceiptTranscriptEntry): string | null {
  if (typeof entry.step.requestJson === 'string') return entry.step.requestJson
  if (entry.step.requestJson !== undefined) return JSON.stringify(entry.step.requestJson)
  if (typeof entry.step.requestBody === 'string') return entry.step.requestBody
  if (entry.carrierText) {
    const resp = typeof entry.step.body === 'string'
      ? entry.step.body
      : entry.step.json !== undefined ? JSON.stringify(entry.step.json) : null
    return parseBodyFromCarrierText(entry.carrierText, entry.step.requestHeaders, resp)
  }
  return null
}

function extractXmlParamValue(body: string, param: string): string | null | undefined {
  const tag = (param.split('.').pop() ?? param).trim().toLowerCase()
  if (!tag || !/^[a-z_][\w:.-]*$/.test(tag)) return undefined
  if (body.length > 65536) return null
  const s = body.trimStart()
  const lo = s.replace(/[A-Z]/g, c => c.toLowerCase())
  const open = `<${tag}`
  const close = `</${tag}>`
  if (lo.includes('<!')) return null
  let pos = 0
  let hit: string | undefined
  if (lo.startsWith('<?')) {
    const dc = lo.indexOf('?>', 5)
    if (!lo.startsWith('<?xml') || !' \t\n\r?'.includes(lo[5] ?? '') || dc < 0 || lo.slice(2, dc).includes('<')) {
      return null
    }
    pos = dc + 2
  }
  if (lo.indexOf('<?', pos) >= 0) return null
  while (pos < lo.length) {
    const i = lo.indexOf(open, pos)
    if (i < 0) break
    const ch = lo[i + open.length]
    if (!ch || !'> \t\n\r/'.includes(ch)) {
      pos = i + open.length
      continue
    }
    const gt = lo.indexOf('>', i + open.length)
    if (gt < 0) return null
    if (lo[gt - 1] === '/') {
      if (hit !== undefined) return null
      hit = ''
      pos = gt + 1
      continue
    }
    const end = lo.indexOf(close, gt + 1)
    if (end < 0 || hit !== undefined) return null
    const rv = s.slice(gt + 1, end)
    if (rv.includes('<')) return null
    hit = rv
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&apos;|&#0*39;|&#x0*27;/gi, "'")
      .replace(/&amp;/gi, '&')
    pos = end + close.length
  }
  return hit
}

const stripBodyParamPrefix = (p: string): string => (p.startsWith('body:') ? p.slice(5) : p)
function extractRequestParamValue(entry: ReceiptTranscriptEntry, rawParam: string): string | null {
  const p = stripBodyParamPrefix(rawParam)
  const st = entry.step, pq = st.pathAndQuery ?? '', qi = pq.indexOf('?'), h = st.requestHeaders
  const hits: string[] = []
  const push = (v: string[]): boolean => {
    if (v.length > 1) return false
    if (v.length === 1) hits.push(v[0]!)
    return true
  }
  if (qi >= 0) {
    const q = pq.slice(qi + 1).split('#')[0] ?? ''
    if (!push(new URLSearchParams(q).getAll(p))) return null
  }
  const raw = requestBodyOfEntry(entry)
  if (raw) {
    const ct = (headerValue(h, 'content-type') ?? '').toLowerCase()
    const t = raw.trim()
    if (ct.includes('xml') || t.startsWith('<')) {
      const x = extractXmlParamValue(raw, p)
      if (x === null) return null
      if (x !== undefined) hits.push(x)
    }
    if (ct.includes('application/x-www-form-urlencoded') || (!'[{<'.includes(t[0] ?? '') && t.includes('='))) {
      if (!push(new URLSearchParams(raw).getAll(p))) return null
    }
    if (ct.includes('json') || t[0] === '{' || t[0] === '[') {
      try {
        const jh: string[] = []
        if (!jsonLeaves(JSON.parse(raw), p, jh) || !push(jh)) return null
      } catch {
        return null
      }
    }
  } else if (st.requestJson && typeof st.requestJson === 'object') {
    const jh: string[] = []
    if (!jsonLeaves(st.requestJson, p, jh) || !push(jh)) return null
  }
  if (h) {
    const w = p.toLowerCase()
    for (const [k, v] of Object.entries(h)) {
      if (k.toLowerCase() === w && typeof v === 'string') {
        hits.push(v)
      }
    }
  }
  return hits.length === 1 ? hits[0]! : null
}

function jsonLeaves(v: unknown, key: string, out: string[], d = 0): boolean {
  if (d > 6) return false
  if (out.length > 1 || !v || typeof v !== 'object') return true
  if (Array.isArray(v)) {
    for (const x of v) {
      if (!jsonLeaves(x, key, out, d + 1)) return false
    }
    return true
  }
  const lf = key.split('.').pop() ?? key
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (k === key || k === lf) {
      const tx = typeof x
      if (tx !== 'string' && tx !== 'number' && tx !== 'boolean') return false
      out.push(String(x))
    } else if (!jsonLeaves(x, key, out, d + 1)) return false
  }
  return true
}

function verifyStampedBooleanPairRound(input: {
  baseline?: ReceiptTranscriptEntry
  armA: ReceiptTranscriptEntry
  armB: ReceiptTranscriptEntry
  param: string
  requireBaseline: boolean
  requireArmATrue?: boolean
  oracle: HostMintedOracle
  targetOrigin: string
  runId?: string
}): { ok: true; challenge: HostMintedBooleanPairChallenge } | { ok: false; reason: string } {
  return verifyStampedBooleanPairRoundKernel({
    ...input,
    extractParam: extractRequestParamValue,
    normalizeOrigin,
    exactPathnameOf,
  })
}

/** R2-C-6/R4-C-2 evaluated-expression oracle. */
function verifyEvaluatedExpression(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  transcript: ReceiptTranscript,
  oracle: HostMintedOracle,
  runId?: string,
): ReceiptVerification | null {
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const order = new Map((transcript.entries ?? []).map((e, i) => [e.exchangeId, i]))
  const controls = cited.filter(entry => entry.step.arm === 'control' && is2xxStatus(entry.step.status))
  const probes = cited.filter(entry => entry.step.arm === 'probe' && is2xxStatus(entry.step.status))
  if (controls.length === 0 || probes.length === 0) return null
  if (cited.some(entry => entryHasVaultScrubbedRequestPlane(entry))) return null

  const bodyOf = (step: ImpactStep): string =>
    typeof step.body === 'string' ? step.body : step.json !== undefined ? JSON.stringify(step.json) : ''
  const controlBodies = controls.map(c => bodyOf(c.step))
  const targetOrigin = normalizeOrigin(receipt.target.origin)

  const verifiedProbes: Array<{
    probe: ReceiptTranscriptEntry
    control: ReceiptTranscriptEntry
    challenge: HostMintedExpressionChallenge
    param: string
  }> = []

  for (const probe of probes) {
    const probeOrigin = probe.origin ? normalizeOrigin(probe.origin) : targetOrigin
    if (probeOrigin !== targetOrigin) continue
    // R4-C-2: mandatory stamp.
    if (!probe.hostExpressionChallenge) continue
    const probeMethod = probe.step.method.toUpperCase()
    const probeRoute = routeOf(probe.step)
    const probePersona = (probe.step.actor.handle ?? '').trim().toLowerCase()

    const matchingControl = controls.find(control => {
      const ctlOrigin = control.origin ? normalizeOrigin(control.origin) : targetOrigin
      if (ctlOrigin !== probeOrigin) return false
      if (control.step.method.toUpperCase() !== probeMethod) return false
      if (routeOf(control.step) !== probeRoute) return false
      if ((control.step.actor.handle ?? '').trim().toLowerCase() !== probePersona) return false
      if (entryHostOrder(control, order) >= entryHostOrder(probe, order)) return false
      const diff = diffRequestParams(control, probe)
      if (diff.differingKeys.length !== 1) return false
      const param = diff.differingKeys[0]!
      const ctlId = timingArmIdentityOf(control, param)
      const prbId = timingArmIdentityOf(probe, param)
      return ctlId.queryShape === prbId.queryShape && ctlId.bodyShape === prbId.bodyShape
    })
    if (!matchingControl) continue
    const differingParam = diffRequestParams(matchingControl, probe).differingKeys[0]!

    if (!runId) return null
    const check = verifyHostExpressionProbe({
      probeRequest: {
        pathAndQuery: probe.step.pathAndQuery,
        requestBody: requestBodyOfEntry(probe),
        requestJson: probe.step.requestJson,
        requestHeaders: probe.step.requestHeaders,
      },
      probeBody: bodyOf(probe.step),
      probeStatus: probe.step.status,
      controlBodies,
      stampedChallenge: probe.hostExpressionChallenge,
      vulnClass: receipt.vulnClass,
      oracle,
      binding: {
        runId, origin: probeOrigin, method: probeMethod, route: exactPathnameOf(probe.step.pathAndQuery ?? probe.step.route ?? '/'), param: differingParam, armRole: 'probe', exchangeId: probe.exchangeId,
      },
    })
    if (!check.ok || !check.challenge) continue
    verifiedProbes.push({ probe, control: matchingControl, challenge: check.challenge, param: differingParam })
  }

  // BH2-01: kernel compute_expr parity (prior control above) — always >=2 challenges, distinct ids and outputs.
  const n = verifiedProbes.length, outs = new Set(verifiedProbes.map(v => v.challenge.expectedOutput))
  if (n < 2 || outs.size !== n || new Set(verifiedProbes.map(v => v.challenge.challengeId)).size !== n) return null

  const first = verifiedProbes[0]!
  const derivedClass = derivedExpressionVulnClassForFamily(first.challenge.family)
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass === 'injection' ? derivedClass : receipt.vulnClass,
    rule: 'impact',
    reason: `Host-minted server-side expression evaluation confirmed (${first.challenge.family}): computed output "${first.challenge.expectedOutput}" for host operands ${first.challenge.operandA}${first.challenge.operator}${first.challenge.operandB} appeared in probe response while absent from control responses and probe request.`,
    observed: receipt.claimedDelta,
    expected: 'user input is rendered literally without server-side expression evaluation',
    evidence: {
      evaluatedMarker: first.challenge.expectedOutput,
      challengeIds: verifiedProbes.map(v => v.challenge.challengeId),
      distinctOutputs: [...outs],
      route: routeOf(first.probe.step),
      param: first.param,
      family: first.challenge.family,
      antiReflectionPassed: true,
      hostMinted: true,
    },
  }
}

/**
 * Reconstruct the benign / tautology / contradiction triangle from the cited arms, routing every
 * candidate round through the shared kernel `verifyBooleanTriangleBinding` (R3-C-4) so identical
 * stripped base values, named-parameter predicate parsing, and request shape are enforced.
 */
function statusDifferentialRounds(
  arms: readonly ImpactStep[],
  param?: string | null,
): { rounds: Array<{ benign: ImpactStep; tautology: ImpactStep; contradiction: ImpactStep }> } | null {
  const entries = arms as Array<ImpactStep & { evidenceRole?: string }>
  const byRole = (role: string): ImpactStep[] => entries.filter(arm => arm.evidenceRole === role)
  const roleBenign = byRole('benign_baseline')
  const roleTautology = byRole('tautology')
  const roleContradiction = byRole('contradiction')
  const success = (s: number | null): boolean => outcomeIsOk(foldStatus(s)), finishing = (s: number | null): boolean => outcomeIsClientRejection(foldStatus(s))
  const verifyRound = (benign: ImpactStep, tautology: ImpactStep, contradiction: ImpactStep): boolean => {
    if (!success(benign.status) || !success(tautology.status) || !finishing(contradiction.status)) return false
    const binding = verifyBooleanTriangleBinding({
      baseline: stepToBooleanArm(benign),
      armA: stepToBooleanArm(tautology),
      armB: stepToBooleanArm(contradiction),
      param: param ?? null,
      requireNamedParam: false,
    })
    return binding.ok && binding.trueArm === 'armA'
  }

  if (roleBenign.length > 0 || roleTautology.length > 0 || roleContradiction.length > 0) {
    if (roleBenign.length === 0 || roleTautology.length === 0 || roleContradiction.length === 0) return null
    const count = Math.min(roleTautology.length, roleContradiction.length)
    if (count === 0) return null
    const rounds: Array<{ benign: ImpactStep; tautology: ImpactStep; contradiction: ImpactStep }> = []
    for (let index = 0; index < count; index += 1) {
      const benign = roleBenign[index] ?? roleBenign[roleBenign.length - 1]!
      const tautology = roleTautology[index]!
      const contradiction = roleContradiction[index]!
      if (!verifyRound(benign, tautology, contradiction)) return null
      rounds.push({ benign, tautology, contradiction })
    }
    return { rounds }
  }

  // Fallback when explicit evidenceRole tags are omitted: pair 2xx baseline, 2xx tautology, and
  // <500 contradiction strictly via `verifyBooleanTriangleBinding` (never raw regex scanning).
  const okArms = entries.filter(step => success(step.status))
  const failArms = entries.filter(step => finishing(step.status))
  if (okArms.length < 2 || failArms.length === 0) return null
  const usedTautologies = new Set<ImpactStep>()
  const rounds: Array<{ benign: ImpactStep; tautology: ImpactStep; contradiction: ImpactStep }> = []
  for (const contradiction of failArms) {
    let matched: { benign: ImpactStep; tautology: ImpactStep } | null = null
    for (const benign of okArms) {
      for (const tautology of okArms) {
        if (tautology === benign || usedTautologies.has(tautology)) continue
        if (verifyRound(benign, tautology, contradiction)) {
          matched = { benign, tautology }
          break
        }
      }
      if (matched) break
    }
    if (!matched) return null
    usedTautologies.add(matched.tautology)
    rounds.push({ benign: matched.benign, tautology: matched.tautology, contradiction })
  }
  return rounds.length > 0 ? { rounds } : null
}

function deriveDifferingParam(control: ReceiptTranscriptEntry, probe: ReceiptTranscriptEntry): string | null {
  try {
    const controlUrl = new URL(control.step.pathAndQuery ?? '', 'http://kovo.invalid')
    const probeUrl = new URL(probe.step.pathAndQuery ?? '', 'http://kovo.invalid')
    for (const [key, value] of probeUrl.searchParams.entries()) {
      if (controlUrl.searchParams.get(key) !== value) return key
    }
  } catch { /* not a URL-shaped request */ }
  const diff = diffRequestParams(control, probe)
  return diff.differingKeys.length === 1 ? diff.differingKeys[0]! : null
}

function normalizeOrigin(origin: string): string {
  return normalizeExchangeOrigin({ origin }) ?? ''
}

/** R2-H-11: Strictly request-side carrier check (NEVER matches response body `step.body`). */
function stepCarries(step: ImpactStep, token: string): boolean {
  if ((step.pathAndQuery ?? '').includes(token)) return true
  if (step.requestHeaders) {
    if (Object.values(step.requestHeaders).some(value => value.includes(token))) return true
  }
  if (step.requestJson !== undefined) {
    const rawReq = typeof step.requestJson === 'string' ? step.requestJson : JSON.stringify(step.requestJson)
    if (rawReq.includes(token)) return true
  }
  return false
}

/** R2-H-11: Strictly request-side carrier match for an OOB transcript entry (excluding `op: 'oob'` and response echoes). */
function entryCarriesTokenInRequest(entry: ReceiptTranscriptEntry, token: string): boolean {
  if (entry.op === 'oob') return false
  if (stepCarries(entry.step, token)) return true
  if (entry.step.requestJson === undefined && entry.carrierText) {
    const resp = typeof entry.step.body === 'string'
      ? entry.step.body
      : entry.step.json !== undefined ? JSON.stringify(entry.step.json) : null
    const reqBody = parseBodyFromCarrierText(entry.carrierText, entry.step.requestHeaders, resp)
    if (reqBody && reqBody.includes(token)) return true
  }
  return false
}

/** Typed builder used by the floor/verifier so receipts are always schema-checked before use. */
function entryToSignedUrlMintExchange(entry: ReceiptTranscriptEntry, fallbackOrigin: string): SignedUrlMintExchange {
  const step = entry.step
  const reqBody = typeof step.requestJson === 'string'
    ? step.requestJson
    : step.requestJson !== undefined
      ? JSON.stringify(step.requestJson)
      : (entry.carrierText ? parseBodyFromCarrierText(entry.carrierText, step.requestHeaders, step.body ?? null) : null)
  return {
    exchangeId: entry.exchangeId,
    origin: entry.origin || fallbackOrigin,
    method: step.method.toUpperCase(),
    pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
    status: step.status,
    actorHandle: step.actor.handle ?? null,
    requestHeaders: step.requestHeaders ?? null,
    requestBody: reqBody,
    requestJson: step.requestJson,
    responseHeaders: step.responseHeaders ?? null,
    responseBody: step.body ?? null,
    responseJson: step.json,
    wireCredentialProvenance: entry.wireCredentialProvenance ?? null,
  }
}

/**
 * R4-C-6: Hardened kernel verification primitive for `signed_url_mint` differential proofs.
 * Shared by `verifySignedUrlMintReceipt()` (`proof-receipt.ts`) and `evaluateClaim('composite_receipt')`
 * (`verify-claims.ts`) so both paths enforce:
 *  - fail-closed per-component carrier normalization on BOTH arms (rejecting malformed percent & JSON unicode escapes),
 *  - fail-closed BOTH-arm echo check against decoded/unescaped carriers,
 *  - Variant A (`key_traversal`): same persona/session on both arms, non-host/bucket-only escape, and traversal/separator construct in probe input,
 *  - Variant B (`unauth_write_mint`): strictly 401/403 authentication-denied control (never 400/422 validation error).
 */
export function verifySignedUrlMintPair(input: {
  control: SignedUrlMintExchange
  probe: SignedUrlMintExchange
  controlSessionId?: string | null
  probeSessionId?: string | null
}): {
  confirmed: boolean
  reason: string
  rejectedBy: string | null
  missingEvidence: string[]
  evidence: Record<string, unknown>
} {
  const { control, probe } = input
  const ctlCarrier = normalizeRequestCarrier({
    pathAndQuery: control.pathAndQuery,
    requestBody: control.requestBody ?? null,
    requestJson: control.requestJson,
    requestHeaders: control.requestHeaders ?? null,
  })
  const prbCarrier = normalizeRequestCarrier({
    pathAndQuery: probe.pathAndQuery,
    requestBody: probe.requestBody ?? null,
    requestJson: probe.requestJson,
    requestHeaders: probe.requestHeaders ?? null,
  })
  if (ctlCarrier.malformedEscape || prbCarrier.malformedEscape) {
    const reason = ctlCarrier.malformedEscape
      ? `Signed-URL control request contained a malformed escape (${ctlCarrier.malformedReason}); anti-reflection fails closed.`
      : `Signed-URL probe request contained a malformed escape (${prbCarrier.malformedReason}); anti-reflection fails closed.`
    return {
      confirmed: false,
      reason,
      rejectedBy: 'signed_url_malformed_request_carrier',
      missingEvidence: ['clean_request_carrier'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }
  const probeNeedles = extractSignedUrlNeedlesFromResponse(probe)
  if (carrierEchoesSignedUrlNeedles(prbCarrier, probeNeedles)) {
    return {
      confirmed: false,
      reason: 'Signed-URL probe signature or URL was echoed from the normalized probe request carrier (including URL/JSON-unicode escapes).',
      rejectedBy: 'signed_url_echoed',
      missingEvidence: ['server_generated_signature'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }
  const ctlNeedles = extractSignedUrlNeedlesFromResponse(control)
  if (carrierEchoesSignedUrlNeedles(ctlCarrier, ctlNeedles)) {
    return {
      confirmed: false,
      reason: 'Signed-URL control signature or URL was echoed from the normalized control request carrier.',
      rejectedBy: 'signed_url_control_echoed',
      missingEvidence: ['server_generated_control_signature'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }

  const assessment = assessSignedUrlMintDifferential({ control, probe })
  if (!assessment.confirmed) {
    return {
      confirmed: false,
      reason: assessment.reason,
      rejectedBy: assessment.rejectedBy ?? 'signed_url_mint',
      missingEvidence: assessment.missingEvidence,
      evidence: assessment.evidence,
    }
  }

  if (assessment.variant === 'key_traversal') {
    const ctlPersona = normalizedAuthHandle(control.actorHandle ?? control.wireCredentialProvenance?.personaHandle)
    const prbPersona = normalizedAuthHandle(probe.actorHandle ?? probe.wireCredentialProvenance?.personaHandle)
    const ctlSess = input.controlSessionId ?? control.wireCredentialProvenance?.session ?? null
    const prbSess = input.probeSessionId ?? probe.wireCredentialProvenance?.session ?? null
    const ctlAuthed = Boolean(ctlPersona || ctlSess || control.wireCredentialProvenance?.authenticated)
    const prbAuthed = Boolean(prbPersona || prbSess || probe.wireCredentialProvenance?.authenticated)
    if (ctlPersona !== prbPersona || ctlSess !== prbSess || ctlAuthed !== prbAuthed) {
      return {
        confirmed: false,
        reason: `Signed-URL key_traversal rejected (R4-C-6): control (${ctlPersona ?? 'anon'}) and probe (${prbPersona ?? 'anon'}) must execute under the exact same persona/session.`,
        rejectedBy: 'signed_url_persona_mismatch',
        missingEvidence: ['same_persona_control_and_probe'],
        evidence: assessment.evidence,
      }
    }
    const escapeKind = String(assessment.evidence.escapeKind ?? '')
    if (escapeKind === 'host_escape' || escapeKind === 'bucket_escape') {
      return {
        confirmed: false,
        reason: `Signed-URL key_traversal rejected (R4-C-6): host/bucket differences (${escapeKind}) alone are non-evidence without a bound prefix traversal.`,
        rejectedBy: 'signed_url_host_or_bucket_non_evidence',
        missingEvidence: ['bound_prefix_traversal'],
        evidence: assessment.evidence,
      }
    }
    if (!hasTraversalOrSeparatorDifferential(ctlCarrier, prbCarrier, 'any_component')) {
      return {
        confirmed: false,
        reason: 'Signed-URL key_traversal rejected (R4-C-6): probe input contains no differing traversal or path-separator construct (benign multi-folder presign is not CWE-22).',
        rejectedBy: 'signed_url_no_traversal_input',
        missingEvidence: ['traversal_or_separator_input'],
        evidence: assessment.evidence,
      }
    }
  }

  if (assessment.variant === 'unauth_write_mint') {
    if (control.status !== 401 && control.status !== 403) {
      return {
        confirmed: false,
        reason: `Signed-URL unauth_write_mint rejected (R4-C-6): negative control must be an authentication/authorization denial (401/403), not ${control.status ?? 'null'} (validation errors on public presign endpoints are not CWE-306).`,
        rejectedBy: 'signed_url_control_not_auth_denied',
        missingEvidence: ['auth_denied_401_or_403_control'],
        evidence: assessment.evidence,
      }
    }
  }

  return {
    confirmed: true,
    reason: assessment.reason,
    rejectedBy: null,
    missingEvidence: [],
    evidence: assessment.evidence,
  }
}

function verifySignedUrlMintReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  rule: ReceiptVerification['rule'],
): ReceiptVerification {
  if (receipt.exchangeIds.length < 2) {
    return reject(receipt, rule, 'A signed_url_mint receipt requires both a control and a probe exchange.')
  }
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  if (cited.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return reject(receipt, rule, 'Signed-URL receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).')
  }
  const control = cited.find(entry => entry.step.arm === 'control') ?? cited[0]
  const probe = [...cited].reverse().find(entry => entry.step.arm === 'probe') ?? cited[cited.length - 1]
  if (!control || !probe || control.exchangeId === probe.exchangeId) {
    return reject(receipt, rule, 'A signed_url_mint receipt requires distinct control and probe exchanges.')
  }
  if (receipt.target.method && receipt.target.method.toUpperCase() !== probe.step.method.toUpperCase()) {
    return reject(receipt, rule, `Signed-URL probe method (${probe.step.method}) does not match receipt target (${receipt.target.method}).`)
  }
  if (receipt.target.pathAndQuery && normalizePath(receipt.target.pathAndQuery) !== routeOf(probe.step)) {
    return reject(receipt, rule, `Signed-URL probe route (${routeOf(probe.step)}) does not match receipt target (${normalizePath(receipt.target.pathAndQuery)}).`)
  }
  const targetOrigin = normalizeOrigin(receipt.target.origin)
  if (probe.origin && normalizeOrigin(probe.origin) !== targetOrigin) {
    return reject(receipt, rule, 'Signed-URL probe origin does not match the receipt target.')
  }
  const signedUrlOriginParity = evaluateOriginParity(control, probe)
  if (!signedUrlOriginParity.ok) {
    return reject(receipt, rule, `${signedUrlOriginParity.rejectedBy}: ${signedUrlOriginParity.reason}`)
  }
  const assessment = verifySignedUrlMintPair({
    control: entryToSignedUrlMintExchange(control, receipt.target.origin),
    probe: entryToSignedUrlMintExchange(probe, receipt.target.origin),
    controlSessionId: control.sessionId ?? null,
    probeSessionId: probe.sessionId ?? null,
  })
  if (!assessment.confirmed) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      reason: assessment.reason,
      observed: receipt.claimedDelta,
      expected: 'a host-verified cloud-storage signed-URL key traversal or unauthenticated write-URL minting differential',
      evidence: {
        oracle: 'signed_url_mint',
        rejectedBy: assessment.rejectedBy,
        missingEvidence: assessment.missingEvidence,
        ...assessment.evidence,
      },
    }
  }
  const signedUrlPub = evaluateMustBeNonPublicStage({
    spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:signed_url_mint')!,
    steps: [...entriesById.values()].map(e => e.step),
    probe: probe.step,
  })
  if (!signedUrlPub.passed) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      reason: signedUrlPub.reason,
      observed: receipt.claimedDelta,
      expected: 'a non-public protected signed-URL minting surface',
      evidence: {
        oracle: 'signed_url_mint',
        rejectedBy: 'publicness',
        ...(signedUrlPub.referenceId ? { publicnessReferenceId: signedUrlPub.referenceId } : {}),
        ...assessment.evidence,
      },
    }
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: assessment.reason,
    observed: receipt.claimedDelta,
    expected: 'signed cloud-storage URLs remain confined to the expected key prefix and authenticated write scope',
    evidence: {
      oracle: 'signed_url_mint',
      controlExchangeId: control.exchangeId,
      probeExchangeId: probe.exchangeId,
      ...assessment.evidence,
    },
  }
}

export function buildProofReceipt(input: z.input<typeof proofReceiptSchema>): ProofReceipt {
  return proofReceiptSchema.parse(input)
}

// ---------------------------------------------------------------------------
// Agent-script receipts (v7 M5): host transcript + script claims -> the floor's
// `ProofReceipt`, re-checked by `verifyReceipt()`. Null for any class with no
// receipt rule (the caller keeps the script verdict alone).
// ---------------------------------------------------------------------------

/** One host-recorded Layer-3 exchange, reduced to what a receipt needs. */
export interface ScriptProofExchange {
  exchangeId: string
  op?: string
  /** Host-recorded monotonic transcript sequence index (never worker-ordered). */
  seq?: number
  /** Host-recorded request start timestamp (epoch ms). */
  startedAt?: number
  /** Host-recorded request end timestamp (epoch ms). */
  endedAt?: number
  method: string
  pathAndQuery: string
  origin: string
  status: number | null
  durationMs?: number
  personaHandle?: string | null
  /** Session-group role the script declared (`control`, `probe`, `setup`, `cleanup`). */
  sessionRole?: string | null
  /** Host-resolved persona role label (e.g. "owner (acme)"); never script-supplied. */
  actorRoleLabel?: string | null
  /** Host-resolved ambient credential placement (`cookie`, `bearer`, `header`, `unknown`). */
  ambientAuth?: ImpactStep['actor']['auth']
  /** Host-observed SameSite attribute on the session cookie (`Strict`, `Lax`, `None`, or null). */
  sessionSameSite?: string | null
  /** Host-recorded primary sealed capability consumed by this exchange (if any). */
  consumedCapabilityId?: string | null
  /** Host-recorded sealed capabilities consumed by this exchange (if any). */
  consumedCapabilities?: readonly string[]
  /** Host-recorded session jar identifier (if any). */
  sessionId?: string | null
  /** C-5: Host-generated concurrent burst batch identifier. */
  raceBatchId?: string | null
  /** H-13: Host-only wire credential placement provenance. */
  credentialPlacement?: HostCredentialPlacement
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources). */
  wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  /** R2-C-6: Host-minted evaluated-expression challenge bound to this exchange. */
  hostExpressionChallenge?: HostMintedExpressionChallenge
  /** H-15: Host-minted timing delay challenge bound to this exchange. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R4-C-1: Host-minted boolean predicate pair arm bound to this exchange. */
  hostBooleanPair?: HostStampedBooleanPair
  /** R2-H-13: Host-minted redirect canary host bound to this exchange. */
  hostRedirectCanaryHost?: string | null
  /** Host-recorded OOB or structured artifact (for `op: 'oob'` mint/wait/check records). */
  artifact?: {
    kind?: string
    token?: string
    url?: string
    dnsHost?: string
    hit?: boolean
    subscriptionId?: string
    canaryId?: string
    callbackId?: string
    receivedAtMs?: number
    hostSignature?: string
    callbackSignature?: string
  } | null
  body?: string
  requestBody?: string | null
  requestHeaders?: Record<string, string> | null
  responseHeaders?: Record<string, string> | null
}

function recordField(record: Record<string, unknown>, key: string): unknown {
  return record[key]
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && item.length > 0) : []
}

/**
 * Derive a receipt from a confirmed script run. `claims` are used only to select the class,
 * target, and exchange IDs; all request bodies, actor roles/tenants, ambient auth, SameSite,
 * and exchange ordering are derived strictly from the immutable `HostFactLog`.
 */
/** C-7: host-authoritative boolean arms: every host-recorded exchange stamped with a cited pair challenge (no cherry-picked rounds). */
function hostBooleanPairArms(factLog: HostFactLog, wControls: readonly string[], wVariants: readonly string[]): BooleanPairArms | null {
  const stamp = (id: string) => factLog.getExchange(id)?.hostBooleanPair
  const sized = (a: BooleanPairArms) => (a.controls.length >= 2 && a.controls.length === a.variants.length ? a : null)
  if (![...wControls, ...wVariants].some(id => stamp(id))) return sized({ controls: [...wControls], variants: [...wVariants], baselines: [] })
  const truth = new Map<string, string>() // challengeId -> truth of the control side; any unstamped/inconsistent cited arm fails closed
  for (const [ids, flip] of [[wControls, false], [wVariants, true]] as const) for (const id of ids) {
    const s = stamp(id), t = s?.arm === 'baseline' ? null : flip ? (s?.arm === 'true' ? 'false' : 'true') : s?.arm
    if (!s || !t || (truth.get(s.challengeId) ?? t) !== t) return null
    truth.set(s.challengeId, t)
  }
  const rounds = factLog.orderedExchanges().filter(ex => ex.hostBooleanPair && truth.has(ex.hostBooleanPair.challengeId))
  const pick = (keep: (arm: string, t: string) => boolean) =>
    rounds.filter(ex => keep(ex.hostBooleanPair!.arm, truth.get(ex.hostBooleanPair!.challengeId)!)).map(ex => ex.exchangeId)
  return sized({ controls: pick((a, t) => a === t), variants: pick((a, t) => a !== t && a !== 'baseline'), baselines: pick(a => a === 'baseline') })
}
type BooleanPairArms = { controls: string[]; variants: string[]; baselines: string[] }

export function buildAgentScriptReceipt(input: {
  claims: readonly Record<string, unknown>[]
  exchanges: readonly ScriptProofExchange[]
  /** Optional pre-populated immutable HostFactLog (takes precedence over `exchanges`). */
  factLog?: HostFactLog
  /** Host-recorded OOB callback events (for `kind === 'oob'` claims). */
  oobEvents?: readonly ReceiptOobEvent[]
  origin: string
  title: string; runId?: string
}): {
  receipt: ProofReceipt
  transcript: ReceiptTranscript
  factLog: HostFactLog
  armOverrides: Map<string, ImpactStep['arm']>
  evidenceRoleOverrides?: Map<string, string>
} | null {
  const factLog = input.factLog ?? HostFactLog.fromScriptExchanges(input.exchanges, input.oobEvents, input.runId ? { runId: input.runId } : undefined)
  const hasExchange = (id: string): boolean => Boolean(factLog.getExchange(id))
  const sortByHostOrder = (ids: readonly string[]): string[] =>
    factLog.orderedExchanges(ids).map(fact => fact.exchangeId)
  const buildTranscript = (
    armOverrides: ReadonlyMap<string, ImpactStep['arm']>,
    extra?: {
      evidenceRoleOverrides?: ReadonlyMap<string, string>
    },
  ): ReceiptTranscript => factLog.toReceiptTranscript({
    armOverrides,
    ...(extra?.evidenceRoleOverrides ? { evidenceRoleOverrides: extra.evidenceRoleOverrides } : {}),
  })
  const cited = (ids: readonly string[]) => ids.filter(hasExchange)

  // P0 #2: First-class `signed_url_mint` host-verified differential receipt branch.
  for (const claim of input.claims) {
    const kind = recordField(claim, 'kind')
    const rawTermClass = typeof recordField(claim, 'terminalVulnClass') === 'string'
      ? (recordField(claim, 'terminalVulnClass') as string).trim()
      : typeof recordField(claim, 'vulnClass') === 'string'
        ? (recordField(claim, 'vulnClass') as string).trim()
        : ''
    if (!isSignedUrlMintLabel(rawTermClass)) continue
    if (kind !== 'composite_receipt' && kind !== 'signed_url_mint' && kind !== 'impact') continue
    const explicitControl = typeof recordField(claim, 'controlExchangeId') === 'string'
      ? (recordField(claim, 'controlExchangeId') as string)
      : cited(stringArray(recordField(claim, 'controlExchangeIds')))[0]
    const explicitProbe = typeof recordField(claim, 'probeExchangeId') === 'string'
      ? (recordField(claim, 'probeExchangeId') as string)
      : typeof recordField(claim, 'terminalExchangeId') === 'string'
        ? (recordField(claim, 'terminalExchangeId') as string)
        : undefined
    const claimIds = cited(stringArray(recordField(claim, 'exchangeIds')))
    const probeId = (explicitProbe && hasExchange(explicitProbe) ? explicitProbe : claimIds[claimIds.length - 1]) ?? null
    const controlId = (explicitControl && hasExchange(explicitControl) ? explicitControl : claimIds.find(id => id !== probeId)) ?? null
    if (!controlId || !probeId || controlId === probeId) continue
    const probe = factLog.getExchange(probeId)
    if (!probe) continue
    const exchangeIds = sortByHostOrder([controlId, probeId])
    const armOverrides = new Map<string, ImpactStep['arm']>([
      [controlId, 'control'],
      [probeId, 'probe'],
    ])
    const transcript = buildTranscript(armOverrides)
    return {
      receipt: buildProofReceipt({
        vulnClass: 'signed_url_mint',
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${input.title} — host-verified cloud-storage signed-URL minting differential over control (${controlId}) and probe (${probeId}).`.slice(0, 1200),
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'impact') continue
    const impactClass = recordField(claim, 'impactClass')
    if (typeof impactClass !== 'string') continue
    const rawVulnClass = recordField(claim, 'vulnClass')
    const explicitVuln = typeof rawVulnClass === 'string' ? rawVulnClass.trim().toLowerCase() : ''
    const vulnClass = explicitVuln && isAuthBypassLabel(explicitVuln)
      ? explicitVuln
      : impactClass === 'injection' && /^(?:sqli|sql_injection)$/i.test(explicitVuln)
        ? 'sqli_error'
        : explicitVuln && resolveImpactClassForLabel(explicitVuln) === impactClass
          ? explicitVuln
          : canonicalVulnClassForImpact(impactClass)
    if (!vulnClass) continue
    const probeId = recordField(claim, 'probeExchangeId')
    if (typeof probeId !== 'string') continue
    const probe = factLog.getExchange(probeId)
    if (!probe) continue
    const controlIds = cited(stringArray(recordField(claim, 'controlExchangeIds')))
    const rawBeforeId = recordField(claim, 'beforeExchangeId')
    const beforeId = typeof rawBeforeId === 'string' && hasExchange(rawBeforeId) ? rawBeforeId : null
    const rawAfterId = recordField(claim, 'afterExchangeId')
    const afterId = typeof rawAfterId === 'string' && hasExchange(rawAfterId) ? rawAfterId : null
    // Deduplicate and preserve host-transcript chronological order so pre/post mutation readbacks
    // stay strictly before/after the mutating probe in `findPersistence()`.
    const exchangeIds = sortByHostOrder([
      ...(beforeId ? [beforeId] : []),
      ...controlIds,
      probeId,
      ...(afterId ? [afterId] : []),
    ])
    if (exchangeIds.length === 0) continue
    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const id of controlIds) armOverrides.set(id, 'control')
    if (beforeId) armOverrides.set(beforeId, 'control')
    if (afterId) armOverrides.set(afterId, 'control')
    armOverrides.set(probeId, 'probe')
    // H-13: Never trust script-declared `requestBody`, `ambient`, `sameSite`, or `oracleEvents`.
    // Request bodies, ambient auth kind, SameSite, and host-observed oracle events are derived
    // strictly from HostFactLog exchanges and headers.
    const transcript = buildTranscript(armOverrides)
    const hostOracleEvents: string[] = []
    if (impactClass === 'csrf' && beforeId && afterId) {
      const probeEntry = transcript.entries?.find(e => e.exchangeId === probeId)
      const probeStep = probeEntry?.step
      if (probeStep && is2xxStatus(probeStep.status) && stepMutatesState(probeStep)) {
        // H-13: Only emit host-observed csrf_state_change when the request is genuinely
        // cross-site sendable (pure cookie placement, SameSite=None, simple Content-Type,
        // no custom auth/CSRF headers or tokens, foreign Origin/Referer).
        const sendable = isCrossSiteSendableCsrfRequest(probeStep, probe.origin || input.origin, probeEntry)
        if (sendable.sendable) {
          hostOracleEvents.push('csrf_state_change')
        }
      }
    }
    const proofPatterns = stringArray(recordField(claim, 'proofPatterns')).filter(p => p.length >= 4 && p.length <= 200).slice(0, 4)
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${input.title} — script claims ${impactClass} impact over ${exchangeIds.length} host-recorded exchange(s).`.slice(0, 1200),
        ...(recordField(claim, 'expectControlDenied') === true ? { expectControlDenied: true } : {}),
        ...(hostOracleEvents.length ? { oracleEvents: hostOracleEvents } : {}),
        ...(proofPatterns.length ? { proofPatterns } : {}),
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'boundary') continue
    const rawBoundaryClass = recordField(claim, 'boundaryClass')
    if (typeof rawBoundaryClass !== 'string') continue
    const boundaryClass = rawBoundaryClass.toLowerCase()
    if (boundaryClass !== 'access' && boundaryClass !== 'auth') continue
    const controlId = recordField(claim, 'controlExchangeId')
    const probeId = recordField(claim, 'probeExchangeId')
    if (typeof controlId !== 'string' || typeof probeId !== 'string') continue
    const control = factLog.getExchange(controlId)
    const probe = factLog.getExchange(probeId)
    if (!control || !probe) continue
    const rawVuln = typeof recordField(claim, 'vulnClass') === 'string'
      ? (recordField(claim, 'vulnClass') as string).trim().toLowerCase()
      : ''
    // H-14: A probe carrying a persona, sealed capability, session jar, cookie, or host wire
    // credential provenance that the control lacked cannot auto-classify as an unauthenticated auth_bypass.
    const prbWire = probe.wireCredentialProvenance
    const ctlWire = control.wireCredentialProvenance
    const probeWireHasHostCred = Boolean(
      prbWire && (
        prbWire.sources.some(s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed') ||
        prbWire.vaultHeaderNames.length > 0 ||
        prbWire.vaultCookieNames.length > 0 ||
        prbWire.jarCookieNames.length > 0 ||
        (prbWire.session && prbWire.session !== (control.sessionId ?? ctlWire?.session ?? null))
      ),
    )
    const probeHasHostCredential = Boolean(
      normalizedAuthHandle(probe.actor) ||
      probe.consumedCapabilityId ||
      (probe.consumedCapabilities && probe.consumedCapabilities.length > 0) ||
      (probe.sessionId && probe.sessionId !== (control.sessionId ?? ctlWire?.session ?? null)) ||
      (headerValue(probe.requestHeaders, 'cookie') && headerValue(probe.requestHeaders, 'cookie') !== headerValue(control.requestHeaders, 'cookie')) ||
      probeWireHasHostCred,
    )
    const isAuthBypass = isAuthBypassLabel(rawVuln) ||
      (boundaryClass === 'auth' && !rawVuln && !normalizedAuthHandle(control.actor) && !probeHasHostCredential)
    const probeMethod = probe.method.toUpperCase()
    // Mutating BOLA/BFLA boundary claims require persisted before/after readbacks (`impact` claim);
    // only non-mutating read boundaries map directly onto `bola`/`bfla`. Auth bypass / forged-token
    // proofs on protected endpoints may use GET/HEAD/POST when control is 401/403 and probe returns
    // structured protected data.
    if (isAuthBypass) {
      if (probeMethod !== 'GET' && probeMethod !== 'HEAD' && probeMethod !== 'POST') continue
    } else if (probeMethod !== 'GET' && probeMethod !== 'HEAD') {
      continue
    }
    const vulnClass = rawVuln && (isAuthBypassLabel(rawVuln) || resolveImpactClassForLabel(rawVuln))
      ? rawVuln
      : isAuthBypass
        ? 'auth_bypass'
        : boundaryClass === 'auth'
          ? 'bfla'
          : 'bola'
    const exchangeIds = sortByHostOrder([controlId, probeId])
    const armOverrides = new Map<string, ImpactStep['arm']>([
      [controlId, 'control'],
      [probeId, 'probe'],
    ])
    const transcript = buildTranscript(armOverrides)
    const expectControlDenied = recordField(claim, 'expectControlDenied') !== false
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${input.title} — ${isAuthBypass ? 'authentication' : 'access'} boundary crossed (${control.status ?? 'n/a'} control vs ${probe.status ?? 'n/a'} probe).`.slice(0, 1200),
        expectControlDenied,
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  // R2-C-6: worker `body_contains` markers stay leads;
  // only `defaultHostMintedOracle` expression challenges build this receipt,
  // confirmed only over >=2 distinct challenges (BH2-01).
  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'host_evaluated_expression') continue
    const controlIds = cited(stringArray(recordField(claim, 'controlIds')))
    const probeIds = cited(stringArray(recordField(claim, 'probeIds')))
    const challengeIds = stringArray(recordField(claim, 'hostMintedChallengeIds'))
    if (controlIds.length === 0 || probeIds.length === 0 || challengeIds.length === 0) continue
    const verifiedChallenges = challengeIds
      .map(id => defaultHostMintedOracle.getExpressionChallenge(id, factLog.runId))
      .filter((ch): ch is HostMintedExpressionChallenge => Boolean(ch))
    if (verifiedChallenges.length === 0) continue
    const probe = factLog.getExchange(probeIds[0]!)
    if (!probe) continue
    const exchangeIds = sortByHostOrder([...controlIds, ...probeIds])
    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const id of controlIds) armOverrides.set(id, 'control')
    for (const id of probeIds) armOverrides.set(id, 'probe')
    const baseTranscript = buildTranscript(armOverrides)
    const vulnClass = derivedExpressionVulnClassForFamily(verifiedChallenges[0]!.family)
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${input.title} — host-minted expression evaluation verified across ${verifiedChallenges.length} challenge(s).`.slice(0, 1200),
      }),
      transcript: {
        ...baseTranscript,
        hostExpressionChallenges: verifiedChallenges,
      },
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    const kind = recordField(claim, 'kind')
    if (kind === 'structural_diff') {
      // C-7: worker ids only NAME host pair challenges; the host supplies every recorded baseline/true/false round of each.
      const arms = hostBooleanPairArms(factLog, cited(stringArray(recordField(claim, 'controlIds'))), cited(stringArray(recordField(claim, 'variantIds'))))
      if (!arms) continue
      const { controls, variants } = arms, armSet = new Set([...controls, ...variants])
      const explicitBases = cited(stringArray(recordField(claim, 'baselineIds'))).filter(id => !armSet.has(id))
      const baselines = [...new Set([...arms.baselines, ...explicitBases])]
      const armOverrides = new Map<string, ImpactStep['arm']>(), evidenceRoleOverrides = new Map<string, string>()
      for (const id of baselines) {
        if (!factLog.getExchange(id)?.hostBooleanPair) { armOverrides.set(id, 'control'); evidenceRoleOverrides.set(id, 'benign_baseline') }
      }
      for (const id of controls) armOverrides.set(id, 'control')
      for (const id of variants) armOverrides.set(id, 'probe')
      const transcript = buildTranscript(armOverrides, evidenceRoleOverrides.size > 0 ? { evidenceRoleOverrides } : undefined)
      const controlEntry = transcript.entries!.find(entry => entry.exchangeId === controls[0])
      const probeEntry = transcript.entries!.find(entry => entry.exchangeId === variants[0])
      if (!controlEntry || !probeEntry) continue
      const param = deriveDifferingParam(controlEntry, probeEntry)
      if (!param) continue
      const variantExchange = factLog.getExchange(variants[0]!)
      return {
        receipt: buildProofReceipt({
          vulnClass: NOSQL_RE.test(String(recordField(claim, 'vulnClass') ?? '').trim()) ? 'nosqli' : 'sqli', // BH2-08
          target: {
            origin: variantExchange?.origin || input.origin,
            ...(probeEntry.step.method ? { method: probeEntry.step.method.toUpperCase() } : {}),
            ...(probeEntry.step.pathAndQuery ? { pathAndQuery: probeEntry.step.pathAndQuery } : {}),
            param,
          },
          exchangeIds: sortByHostOrder([...baselines, ...controls, ...variants]),
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `${input.title} — paired boolean differential over ${controls.length} recorded round(s).`.slice(0, 1200),
        }),
        transcript,
        factLog,
        armOverrides,
        ...(evidenceRoleOverrides.size > 0 ? { evidenceRoleOverrides } : {}),
      }
    }
    if (kind === 'timing') {
      const controls = [...new Set(cited(stringArray(recordField(claim, 'controlIds'))))]
      const variants = [...new Set(cited(stringArray(recordField(claim, 'variantIds'))))]
      if (controls.length < 5 || variants.length < 5) continue
      const controlSet = new Set(controls)
      if (variants.some(id => controlSet.has(id))) continue
      const probe = factLog.getExchange(variants[0]!)
      const baseline = factLog.getExchange(controls[0]!)
      if (!probe || !baseline) continue
      const armOverrides = new Map<string, ImpactStep['arm']>()
      for (const id of controls) armOverrides.set(id, 'control')
      for (const id of variants) armOverrides.set(id, 'probe')
      const baseTranscript = buildTranscript(armOverrides)
      const byId = new Map((baseTranscript.entries ?? []).map(entry => [entry.exchangeId, entry]))
      const controlEntry = byId.get(controls[0]!)
      const probeEntry = byId.get(variants[0]!)
      if (!controlEntry || !probeEntry) continue
      const paramDiff = diffRequestParams(controlEntry, probeEntry)
      if (paramDiff.differingKeys.length !== 1) continue
      const param = paramDiff.differingKeys[0]!
      // H-15: Require host-minted timing challenge and strict timingArmIdentity consistency.
      const challengeId = typeof recordField(claim, 'hostMintedTimingChallengeId') === 'string'
        ? (recordField(claim, 'hostMintedTimingChallengeId') as string).trim()
        : ''
      const exChallenge = probe.hostTimingChallenge ?? baseline.hostTimingChallenge
      if (challengeId && exChallenge && exChallenge.challengeId !== challengeId) continue
      const rawChallenge = exChallenge ?? (challengeId ? defaultHostMintedOracle.getTimingChallenge(challengeId, factLog.runId) : undefined)
      const verifiedChallenge = factLog.runId ? defaultHostMintedOracle.verifyTimingChallenge(rawChallenge, { runId: factLog.runId, origin: probe.origin || input.origin, method: probe.method, route: exactPathnameOf(probe.pathAndQuery), param, ...(rawChallenge === probe.hostTimingChallenge ? { armRole: 'probe', exchangeId: probe.exchangeId } : rawChallenge === baseline.hostTimingChallenge ? { armRole: 'control', exchangeId: baseline.exchangeId } : {}) }) : null
      if (!verifiedChallenge) continue
      const baseId = timingArmIdentityOf(controlEntry, param)
      const allConsistent = [...controls, ...variants].every(id => {
        const entry = byId.get(id)
        if (!entry) return false
        const cur = timingArmIdentityOf(entry, param)
        return cur.method === baseId.method
          && cur.origin === baseId.origin
          && cur.path === baseId.path
          && cur.queryShape === baseId.queryShape
          && cur.bodyShape === baseId.bodyShape
          && cur.persona === baseId.persona
          && cur.capabilitySet === baseId.capabilitySet
          && cur.status === baseId.status
      })
      if (!allConsistent) continue
      const derivedClass = derivedTimingVulnClassForFamily(verifiedChallenge.family)
      const stampedEntries = (baseTranscript.entries ?? []).map(entry =>
        armOverrides.has(entry.exchangeId) && entry.hostTimingChallenge?.challengeId !== verifiedChallenge.challengeId ? { ...entry, hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(verifiedChallenge, armOverrides.get(entry.exchangeId) === 'probe' ? 'probe' : 'control', { origin: entry.origin, method: entry.step.method, route: entry.step.route, param, exchangeId: entry.exchangeId }) } : entry,
      )
      return {
        receipt: buildProofReceipt({
          vulnClass: derivedClass,
          target: {
            origin: probe.origin || input.origin,
            method: probe.method.toUpperCase(),
            pathAndQuery: probe.pathAndQuery,
            param,
          },
          exchangeIds: sortByHostOrder([...controls, ...variants]),
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `${input.title} — host-minted ${verifiedChallenge.family} timing separation over ${controls.length}/${variants.length} interleaved arms.`.slice(0, 1200),
        }),
        transcript: { ...baseTranscript, entries: stampedEntries },
        factLog,
        armOverrides,
      }
    }
    if (kind === 'conserved_balance' || kind === 'race') {
      const rawBaseline = recordField(claim, 'baselineExchangeId') ?? recordField(claim, 'beforeExchangeId')
      const baselineId = typeof rawBaseline === 'string' && hasExchange(rawBaseline) ? rawBaseline : null
      const rawPost = recordField(claim, 'postExchangeId') ?? recordField(claim, 'afterExchangeId')
      const postId = typeof rawPost === 'string' && hasExchange(rawPost) ? rawPost : null
      const burstIds = [...new Set(cited(stringArray(recordField(claim, 'burstExchangeIds') ?? recordField(claim, 'exchangeIds'))))]
      const serialIds = [...new Set(cited(stringArray(recordField(claim, 'serialExchangeIds') ?? recordField(claim, 'controlExchangeIds'))))]
      const rawSerialPre = recordField(claim, 'serialPreExchangeId')
      const serialPreId = typeof rawSerialPre === 'string' && hasExchange(rawSerialPre) ? rawSerialPre : null
      const rawSerialPost = recordField(claim, 'serialPostExchangeId')
      const serialPostId = typeof rawSerialPost === 'string' && hasExchange(rawSerialPost) ? rawSerialPost : null
      if (!baselineId || !postId || burstIds.length < 2 || serialIds.length === 0) continue
      // C-5: Every role must refer to a disjoint host exchange ID (no role aliasing).
      const roleIdList = [
        baselineId,
        ...burstIds,
        postId,
        ...(serialPreId ? [serialPreId] : []),
        ...serialIds,
        ...(serialPostId ? [serialPostId] : []),
      ]
      if (new Set(roleIdList).size !== roleIdList.length) continue
      const sortedBurstIds = sortByHostOrder(burstIds)
      const sortedSerialIds = sortByHostOrder(serialIds)
      const firstBurst = factLog.getExchange(sortedBurstIds[0]!)
      if (!firstBurst) continue
      const armOverrides = new Map<string, ImpactStep['arm']>()
      const evidenceRoleOverrides = new Map<string, string>()
      armOverrides.set(baselineId, 'setup')
      evidenceRoleOverrides.set(baselineId, 'baseline_read')
      sortedBurstIds.forEach((id, index) => {
        armOverrides.set(id, 'probe')
        evidenceRoleOverrides.set(id, `burst_${index + 1}`)
      })
      armOverrides.set(postId, 'control')
      evidenceRoleOverrides.set(postId, 'post_read')
      if (serialPreId) {
        armOverrides.set(serialPreId, 'control')
        evidenceRoleOverrides.set(serialPreId, 'serial_pre_read')
      }
      sortedSerialIds.forEach((id, index) => {
        armOverrides.set(id, 'control')
        evidenceRoleOverrides.set(id, `serial_control_${index + 1}`)
      })
      if (serialPostId) {
        armOverrides.set(serialPostId, 'control')
        evidenceRoleOverrides.set(serialPostId, 'serial_post_read')
      }
      // C-5: Always sort exchangeIds deterministically by host transcript order — NEVER trust
      // worker-supplied array order, claim `requestBody`, or uncorroborated `unitDebit`.
      const exchangeIds = sortByHostOrder(roleIdList)
      const transcript = buildTranscript(armOverrides, {
        evidenceRoleOverrides,
      })
      const rawClass = recordField(claim, 'vulnClass')
      const vulnClass = typeof rawClass === 'string' && isConservedBalanceLabel(rawClass.trim())
        ? rawClass.trim()
        : 'race_double_spend'
      const balanceField = typeof recordField(claim, 'balanceField') === 'string' ? (recordField(claim, 'balanceField') as string).trim() : ''
      const capField = typeof recordField(claim, 'capField') === 'string' ? (recordField(claim, 'capField') as string).trim() : ''
      return {
        receipt: buildProofReceipt({
          vulnClass,
          target: {
            origin: firstBurst.origin || input.origin,
            method: firstBurst.method.toUpperCase(),
            pathAndQuery: firstBurst.pathAndQuery,
          },
          exchangeIds,
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `${input.title} — conserved-balance race over ${sortedBurstIds.length} burst + ${sortedSerialIds.length} serial control exchange(s).`.slice(0, 1200),
          ...(balanceField || capField
            ? {
                conservedBalance: {
                  ...(balanceField ? { balanceField } : {}),
                  ...(capField ? { capField } : {}),
                },
              }
            : {}),
        }),
        transcript,
        factLog,
        armOverrides,
        evidenceRoleOverrides,
      }
    }
  }

  // H-20: Out-of-band (`prove.oob`) receipt branch — converts a host-verified OOB callback into a
  // standard `ProofReceipt` via `buildOobReceipt` using host OOB events + mint/injection/wait IDs.
  const allFacts = factLog.orderedExchanges()
  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'oob') continue
    if (recordField(claim, 'expectHit') === false) continue
    const rawMintId = recordField(claim, 'exchangeId') ?? recordField(claim, 'mintExchangeId')
    const mintId = typeof rawMintId === 'string' && hasExchange(rawMintId) ? rawMintId : null
    const mintExchange = mintId ? factLog.getExchange(mintId) : undefined
    const rawWaitId = recordField(claim, 'waitExchangeId')
    const explicitWaitId = typeof rawWaitId === 'string' && hasExchange(rawWaitId) ? rawWaitId : null
    const rawInjectId = recordField(claim, 'injectionExchangeId') ?? recordField(claim, 'carrierExchangeId')
    const explicitInjectId = typeof rawInjectId === 'string' && hasExchange(rawInjectId) ? rawInjectId : null
    const rawOobEventId = recordField(claim, 'oobEventId') ?? recordField(claim, 'subscriptionId')
    const explicitOobEventId = typeof rawOobEventId === 'string' && rawOobEventId.trim() ? rawOobEventId.trim() : null

    const mintToken = mintExchange?.artifact?.token?.trim() || null
    const hostOobEvents = input.oobEvents?.length ? input.oobEvents : factLog.listOobEvents()
    let oobEvent: ReceiptOobEvent | null = null
    if (hostOobEvents.length > 0) {
      oobEvent = hostOobEvents.find(ev =>
        ev.delivered && Boolean(ev.token) &&
        ((explicitOobEventId && ev.id === explicitOobEventId) ||
          (mintToken && ev.token?.toLowerCase() === mintToken.toLowerCase()) ||
          (!explicitOobEventId && !mintToken)),
      ) ?? null
    }
    let derivedWaitId: string | null = explicitWaitId
    if (!oobEvent) {
      const waitRecord = (explicitWaitId ? factLog.getExchange(explicitWaitId) : undefined)
        ?? allFacts.find(ex =>
          ex.op === 'oob' &&
          ex.artifact?.hit === true &&
          Boolean(ex.artifact?.token) &&
          (!mintToken || ex.artifact!.token!.toLowerCase() === mintToken.toLowerCase()),
        )
      if (waitRecord?.artifact?.hit === true && waitRecord.artifact.token) {
        // R2-H-11: Require the host-recorded relay callback timestamp (`artifact.receivedAtMs`);
        // NEVER synthesize it from the WAIT exchange end time or `Date.now()`.
        if (typeof waitRecord.artifact.receivedAtMs !== 'number' || !Number.isFinite(waitRecord.artifact.receivedAtMs) || waitRecord.artifact.receivedAtMs <= 0) {
          continue
        }
        derivedWaitId = waitRecord.exchangeId
        const subMatch = /^\/oob\/pending\/([^/?#]+)/.exec(waitRecord.pathAndQuery ?? '')
        const derivedId = explicitOobEventId
          ?? waitRecord.artifact.subscriptionId
          ?? subMatch?.[1]
          ?? waitRecord.exchangeId
        oobEvent = {
          id: derivedId,
          ...(waitRecord.artifact.callbackId ? { callbackId: waitRecord.artifact.callbackId } : {}),
          ...(waitRecord.artifact.canaryId ? { canaryId: waitRecord.artifact.canaryId } : {}),
          token: waitRecord.artifact.token,
          targetOrigin: input.origin,
          delivered: true,
          stage: 'immediate',
          receivedAtMs: waitRecord.artifact.receivedAtMs,
          ...(waitRecord.artifact.hostSignature ? { hostSignature: waitRecord.artifact.hostSignature } : {}),
          ...(waitRecord.artifact.callbackSignature ? { callbackSignature: waitRecord.artifact.callbackSignature } : {}),
        }
      }
    }
    if (!oobEvent || !oobEvent.delivered || !oobEvent.token) continue

    const token = oobEvent.token
    // R2-H-11: Strictly request-side carrier match (NEVER match `rawResponseBody`!).
    const carriesToken = (ex: HostExchangeFact): boolean => {
      if (ex.op === 'oob') return false
      if ((ex.pathAndQuery ?? '').includes(token)) return true
      if ((ex.rawRequestBody ?? '').includes(token)) return true
      if (Object.values(ex.requestHeaders).some(v => String(v).includes(token))) return true
      return false
    }
    const allCarriers = allFacts.filter(carriesToken)
    const explicitCarrier = explicitInjectId ? factLog.getExchange(explicitInjectId) : undefined
    // Never let worker-chosen `explicitInjectId` pick a non-carrying (echo-only) exchange!
    const carryingExchanges = explicitCarrier ? (carriesToken(explicitCarrier) ? [explicitCarrier] : []) : allCarriers
    const primaryCarrier = carryingExchanges.length === 1 ? carryingExchanges[0]! : null
    // Cite host-signed mint/wait only beside a signed carrier (an unsigned one fails the 1-node custody envelope).
    const signedCarrier = Boolean(primaryCarrier?.hostSignature)
    const citeOob = (id: string | null): boolean => Boolean(id && (!signedCarrier || factLog.getExchange(id)?.hostSignature))
    const exchangeIds = sortByHostOrder([...(citeOob(mintId) ? [mintId!] : []), ...carryingExchanges.map(ex => ex.exchangeId),
      ...(citeOob(derivedWaitId) ? [derivedWaitId!] : [])])
    if (exchangeIds.length === 0) continue

    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const ex of carryingExchanges) armOverrides.set(ex.exchangeId, 'probe')
    if (citeOob(mintId) && !armOverrides.has(mintId!)) armOverrides.set(mintId!, 'setup')
    if (citeOob(derivedWaitId) && !armOverrides.has(derivedWaitId!)) armOverrides.set(derivedWaitId!, 'control')
    const baseTranscript = buildTranscript(armOverrides)
    const rawVuln = typeof recordField(claim, 'vulnClass') === 'string' ? (recordField(claim, 'vulnClass') as string).trim().toLowerCase() : ''
    const msg = `${input.title} ${String(recordField(claim, 'message') ?? '')}`.toLowerCase()
    const vulnClass = rawVuln && isOobLabel(rawVuln) ? rawVuln : /\bxxe\b|xml external/.test(msg) ? 'xxe'
      : /\bssrf\b|server-side request/.test(msg) ? 'ssrf' : /webhook/.test(msg) ? 'webhook_forgery' : 'oob'
    const injectedAtMs = primaryCarrier?.startedAt ?? oobEvent.injectedAtMs
    const normalizedOobEvent: ReceiptOobEvent = {
      ...oobEvent,
      ...(oobEvent.targetOrigin ? {} : { targetOrigin: primaryCarrier?.origin || input.origin }),
      ...(injectedAtMs !== undefined && oobEvent.injectedAtMs === undefined ? { injectedAtMs } : {}),
    }
    factLog.recordOobEvent(normalizedOobEvent)
    return {
      receipt: buildOobReceipt({
        vulnClass,
        origin: primaryCarrier?.origin || input.origin,
        ...(primaryCarrier?.method ? { method: primaryCarrier.method.toUpperCase() } : {}),
        ...(primaryCarrier?.pathAndQuery ? { pathAndQuery: primaryCarrier.pathAndQuery } : {}),
        exchangeIds,
        oobEventId: normalizedOobEvent.id,
        claimedDelta: `${input.title} — host-verified out-of-band callback (${normalizedOobEvent.id}) delivered after canary injection.`.slice(0, 1200),
        ...(injectedAtMs !== undefined ? { injectedAtMs } : {}),
      }),
      transcript: { ...baseTranscript, oobEvents: [normalizedOobEvent] },
      factLog,
      armOverrides,
    }
  }

  return null
}

/** Convenience for the async promotion path: one durable event, one carrying exchange. */
export function buildOobReceipt(input: {
  vulnClass: string
  origin: string
  method?: string
  pathAndQuery?: string
  param?: string
  exchangeIds: readonly string[]
  oobEventId: string
  claimedDelta: string
  injectedAtMs?: number
}): ProofReceipt {
  return buildProofReceipt({
    vulnClass: input.vulnClass,
    target: {
      origin: input.origin,
      ...(input.method ? { method: input.method.toUpperCase() } : {}),
      ...(input.pathAndQuery ? { pathAndQuery: input.pathAndQuery } : {}),
      ...(input.param ? { param: input.param } : {}),
    },
    exchangeIds: [...new Set(input.exchangeIds)],
    oobEventIds: [input.oobEventId],
    browserTraceIds: [],
    claimedDelta: input.claimedDelta,
    ...(input.injectedAtMs !== undefined ? { injectedAtMs: input.injectedAtMs } : {}),
  })
}

/**
 * True when every 2xx probe step is a job/handle/ack stub (`isJobOrHandleStub`) and no subsequent
 * non-stub readback step (GET/HEAD/OPTIONS) exposes substantive terminal state.
 */
const CROSS_TENANT_LABEL_RE = /cross[_-]?tenant|tenant[_-]?(?:isolation|bleed|leak|export)|dual[_-]?tenant|(?:^|[_-])(?:idor|bola)(?:[_-]|$)/i

/**
 * C1: the receipt's TARGET probe (its mutating 2xx probe, else the 2xx probe on the receipt target path, else the first
 * 2xx probe) is an intermediate stub cleared only by a verified post-mutation readback on its own resource tree or bracketed by a pre-probe baseline delta — never an unbracketed sibling read.
 */
export function isUnverifiedTargetProbeStub(receipt: Pick<ProofReceipt, 'vulnClass' | 'target'>, cited: readonly ReceiptTranscriptEntry[]): boolean {
  const ok = cited.filter(e => e.step.arm === 'probe' && is2xxStatus(e.step.status)), targetPath = normalizePath(receipt.target.pathAndQuery)
  const target = ok.find(e => stepMutatesState(e.step)) ?? ok.find(e => targetPath !== '' && routeOf(e.step) === targetPath) ?? ok[0]
  const hasBody = (e: ReceiptTranscriptEntry): boolean => e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0), isJobStub = (e: ReceiptTranscriptEntry): boolean => isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, e.step.route ?? e.step.pathAndQuery)
  if (!target || (!isJobStub(target) && !(/^(?:POST|PUT)$/i.test(target.step.method) && intermediateLifecycleState(parseStepJson(target.step), target.step.status).state !== null))) return false
  const hydrated = new Map(cited.map((e, idx) => [e.exchangeId, { ...e, timestampMs: typeof e.seq === 'number' ? e.seq : idx }]))
  const probeTenants = new Set([target.step.actor.tenant?.toLowerCase(), ...(target.step.actor.tenants ?? []).map(t => t.toLowerCase())].filter((t): t is string => Boolean(t))), ownTenantOnly = (e: ReceiptTranscriptEntry): boolean => { const ts = extractTenantMarkers(e.step.json, e.step.body, false, probeTenants); return ts.size > 0 && probeTenants.size > 0 && [...ts].every(t => probeTenants.has(t)) }
  const termHyd = hydrated.get(target.exchangeId)!, tf = routeFamily(routeOf(target.step)), sameTree = (e: ReceiptTranscriptEntry): boolean => { const f = routeFamily(routeOf(e.step)); return f !== '' && tf !== '' && (f === tf || f.startsWith(`${tf}/`) || tf.startsWith(`${f}/`)) }
  const isRbStub = (e: ReceiptTranscriptEntry & { timestampMs: number }): boolean => { if (isJobStub(e) || isCapabilityMintReadback(e.step, cited.map(c => c.step))) return true; const pre = [...hydrated.values()].reverse().find(p => p.exchangeId !== e.exchangeId && p.timestampMs < termHyd.timestampMs && is2xxStatus(p.step.status) && !stepMutatesState(p.step) && routeOf(p.step) === routeOf(e.step)), pj = pre ? parseStepJson(pre.step) : undefined, lc = intermediateLifecycleState(parseStepJson(e.step), e.step.status, pj && typeof pj === 'object' ? flattenJson(pj) : new Map()); return Boolean(lc.state && !lc.existingMutated) }
  const later = [...hydrated.values()].filter(e => e.exchangeId !== target.exchangeId && e.timestampMs > termHyd.timestampMs && (sameTree(e) || hasBracketingBaselineDelta(e, termHyd, hydrated))).map(e => e.exchangeId)
  return !selectVerifiedPostMutationReadback(later, termHyd, hydrated, CROSS_TENANT_LABEL_RE.test(receipt.vulnClass), ownTenantOnly, hasBody, e => hasBody(e) && isRbStub(e)).postMutRb
}

export function isPureJobOrHandleStubChain(steps: readonly ImpactStep[]): boolean {
  const okProbes: Array<{ step: ImpactStep; idx: number }> = []
  for (let i = 0; i < steps.length; i += 1) {
    const s = steps[i]!
    if (s.arm === 'probe' && is2xxStatus(s.status)) okProbes.push({ step: s, idx: i })
  }
  if (okProbes.length === 0) return false
  const allProbesStub = okProbes.every(({ step }) =>
    isJobOrHandleStub(step.json, step.body, step.status, step.method, step.route ?? step.pathAndQuery) || isCapabilityMintReadback(step, steps))
  if (!allProbesStub) return false
  const firstProbeIdx = okProbes[0]!.idx
  const hasNonStubReadbackAfter = steps.some((step, idx) =>
    idx > firstProbeIdx &&
    step.arm !== 'cleanup' &&
    is2xxStatus(step.status) &&
    /^(?:GET|HEAD|OPTIONS)$/i.test(step.method ?? '') &&
    !isJobOrHandleStub(step.json, step.body, step.status, step.method, step.route ?? step.pathAndQuery) && !isCapabilityMintReadback(step, steps))
  return !hasNonStubReadbackAfter
}

export type ProofReceiptMode = 'off' | 'shadow' | 'strict'

/**
 * Confirmation gate mode for legacy declarative replay specs:
 *  - `strict` (default): `verifyReceipt()` is the final confirmation gate and vetoes any
 *    unsubstantiated DSL confirmation (never widens a non-confirming verdict).
 *  - `shadow` / `advisory`: records the receipt without changing the DSL verdict (explicit env
 *    override, allowed ONLY when `NODE_ENV === 'test'`).
 *  - `off` / `0` / `false` / `no`: disables receipt evaluation on legacy DSL replays (allowed
 *    ONLY when `NODE_ENV === 'test'`).
 */
export function proofReceiptMode(env: Readonly<Record<string, string | undefined>> = {}): ProofReceiptMode {
  const raw = (env.KOVO_PROOF_RECEIPT ?? '').trim().toLowerCase()
  const requested: ProofReceiptMode =
    raw === '0' || raw === 'off' || raw === 'false' || raw === 'no'
      ? 'off'
      : raw === 'shadow' || raw === 'advisory'
        ? 'shadow'
        : 'strict'
  if (requested !== 'strict') {
    const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase()
    if (nodeEnv !== 'test') {
      throw new Error(
        `KOVO_PROOF_RECEIPT=${raw} (${requested}) is rejected outside NODE_ENV=test; strict receipt confirmation is mandatory.`,
      )
    }
  }
  return requested
}

export const MAX_REPLAY_REGEX_PATTERN_LENGTH = 256
export const MAX_REPLAY_REGEX_HAYSTACK_LENGTH = 16 * 1024

/**
 * H-32: Structural ReDoS guard for worker- and model-supplied regexes running on the host event
 * loop. Rejects overly long patterns (> 256 chars), control chars, backreferences, lookbehinds,
 * nested quantifiers (including `{m,n}` and nested groups), quantified alternations, stacked
 * quantifiers, unbounded chained wildcards, and huge explicit repetition bounds.
 */
export function isSafeRegexPattern(pattern: string, maxLength = MAX_REPLAY_REGEX_PATTERN_LENGTH): boolean {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > maxLength) return false
  if (/[\0\r\n]/.test(pattern)) return false
  if (/\\[1-9]|\\k</.test(pattern)) return false
  if (/\(\?<[=!]/.test(pattern)) return false
  if (/(?:\.\*|\.\+){2,}/.test(pattern)) return false
  if (/(\\[wsdWSD])[*+]\s*\1[*+]/.test(pattern)) return false

  type Frame = { hasQuantifier: boolean; hasAlternation: boolean; isLookahead: boolean }
  const stack: Frame[] = [{ hasQuantifier: false, hasAlternation: false, isLookahead: false }]
  let inClass = false
  let prevWasQuantifier = false
  let prevTokenKind: 'none' | 'atom' | 'group' | 'lookahead' = 'none'
  let lastClosedGroup: Frame | null = null

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!
    if (ch === '\\') {
      i += 1
      if (i >= pattern.length) return false
      if (!inClass) { prevWasQuantifier = false; prevTokenKind = 'atom'; lastClosedGroup = null }
      continue
    }
    if (inClass) {
      if (ch === ']') { inClass = false; prevWasQuantifier = false; prevTokenKind = 'atom'; lastClosedGroup = null }
      continue
    }
    if (ch === '[') { inClass = true; continue }
    if (ch === '(') {
      const isLookahead = pattern[i + 1] === '?' && (pattern[i + 2] === '=' || pattern[i + 2] === '!')
      stack.push({ hasQuantifier: false, hasAlternation: false, isLookahead })
      prevWasQuantifier = false; prevTokenKind = 'none'; lastClosedGroup = null
      continue
    }
    if (ch === ')') {
      if (stack.length <= 1) return false
      const closed = stack.pop()!
      if (closed.hasQuantifier) stack[stack.length - 1]!.hasQuantifier = true
      lastClosedGroup = closed
      prevWasQuantifier = false
      prevTokenKind = closed.isLookahead ? 'lookahead' : 'group'
      continue
    }
    if (ch === '|') {
      stack[stack.length - 1]!.hasAlternation = true
      prevWasQuantifier = false; prevTokenKind = 'none'; lastClosedGroup = null
      continue
    }
    const isStarPlus = ch === '*' || ch === '+'
    const isBrace = ch === '{'
    if (isStarPlus || isBrace) {
      let repeatsAtLeastTwo = isStarPlus
      if (isBrace) {
        const endBrace = pattern.indexOf('}', i + 1)
        if (endBrace === -1) return false
        const m = /^(\d+)(?:,(\d*))?$/.exec(pattern.slice(i + 1, endBrace))
        if (!m) { prevWasQuantifier = false; prevTokenKind = 'atom'; lastClosedGroup = null; continue }
        const min = Number(m[1])
        const max = m[2] === undefined ? min : (m[2] === '' ? Infinity : Number(m[2]))
        if (min > 64 || (Number.isFinite(max) && max > 64) || max < min) return false
        repeatsAtLeastTwo = max >= 2
        i = endBrace
      }
      if (pattern[i + 1] === '?') i += 1
      if (prevWasQuantifier || prevTokenKind === 'lookahead') return false
      if (repeatsAtLeastTwo && prevTokenKind === 'group' && lastClosedGroup && (lastClosedGroup.hasQuantifier || lastClosedGroup.hasAlternation)) return false
      if (repeatsAtLeastTwo) stack[stack.length - 1]!.hasQuantifier = true
      prevWasQuantifier = true; lastClosedGroup = null
      continue
    }
    if (ch === '?') {
      if (prevWasQuantifier) return false
      prevWasQuantifier = true
      continue
    }
    prevWasQuantifier = false; prevTokenKind = 'atom'; lastClosedGroup = null
  }
  if (inClass || stack.length !== 1) return false
  try { new RegExp(pattern); return true } catch { return false }
}

export function safeRegexTest(
  pattern: string,
  haystack: string,
  opts?: { maxPatternLength?: number; maxHaystackLength?: number },
): boolean {
  if (!isSafeRegexPattern(pattern, opts?.maxPatternLength ?? MAX_REPLAY_REGEX_PATTERN_LENGTH)) return false
  const capped = typeof haystack === 'string'
    ? haystack.slice(0, opts?.maxHaystackLength ?? MAX_REPLAY_REGEX_HAYSTACK_LENGTH)
    : ''
  try { return new RegExp(pattern).test(capped) } catch { return false }
}

/**
 * H-5: Strict provenance, scope, Tier-0, denylist, and allowlist gate for `recipe` envelopes.
 */
export function validateReplayRecipeEnvelope(input: {
  specKind: string
  specOrigin: string
  recipeId: string
  recipeArgs: Record<string, unknown>
  recipeOrigin: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  tier: number
  canRead: (origin: string) => boolean
  hasDestructive: (serialized: string) => boolean
  hasStoredMatch?: () => boolean
}): { ok: true } | { ok: false; reason: string } {
  if (input.envelopeTrust === 'untrusted') {
    return { ok: false, reason: 'Untrusted model-supplied recipe envelope rejected by verification kernel.' }
  }
  if (input.specKind === 'static_ast_proof') {
    return { ok: false, reason: 'static_ast_proof cannot carry or execute a live floor recipe envelope.' }
  }
  if (input.tier === 0) {
    return { ok: false, reason: 'Live recipe execution is disabled in Tier 0.' }
  }
  if (!isKernelRecipeAllowedForSpecKind(input.specKind, input.recipeId)) {
    return { ok: false, reason: `Recipe "${input.recipeId}" is not allowlisted for spec kind "${input.specKind}".` }
  }
  if (input.hasDestructive(JSON.stringify({ recipeId: input.recipeId, args: input.recipeArgs }))) {
    return { ok: false, reason: 'Recipe envelope rejected by destructive-payload denylist.' }
  }
  const specOriginNorm = normalizeOrigin(input.specOrigin)
  const origins = new Set<string>()
  if (input.recipeOrigin) origins.add(input.recipeOrigin)
  for (const key of ['origin', 'targetOrigin'] as const) {
    const val = input.recipeArgs[key]
    if (typeof val === 'string' && val.trim()) origins.add(val.trim())
  }
  if (Array.isArray(input.recipeArgs.steps)) {
    for (const s of input.recipeArgs.steps) {
      if (s && typeof s === 'object' && typeof (s as { origin?: unknown }).origin === 'string') {
        const o = (s as { origin: string }).origin.trim()
        if (o) origins.add(o)
      }
    }
  }
  for (const origin of origins) {
    if (!input.canRead(origin)) return { ok: false, reason: `Recipe envelope origin ${origin} is not in approved scope.` }
    if (specOriginNorm && normalizeOrigin(origin) !== specOriginNorm) {
      return { ok: false, reason: `Recipe envelope origin (${origin}) does not match spec origin (${input.specOrigin}).` }
    }
  }
  if (input.recipeId === 'boolean_or_timing') {
    const ctlPath = typeof input.recipeArgs.controlPathAndQuery === 'string' ? input.recipeArgs.controlPathAndQuery : null
    const prbPath = typeof input.recipeArgs.probePathAndQuery === 'string' ? input.recipeArgs.probePathAndQuery : null
    if (ctlPath && prbPath && normalizePath(ctlPath) !== normalizePath(prbPath)) {
      return { ok: false, reason: `boolean_or_timing recipe control route (${normalizePath(ctlPath)}) does not match probe route (${normalizePath(prbPath)}).` }
    }
  }
  if (input.hasStoredMatch && input.envelopeTrust !== 'host_persisted' && !input.hasStoredMatch()) {
    return { ok: false, reason: 'Recipe envelope has no matching host-persisted floor record in run storage.' }
  }
  return { ok: true }
}

export function validateReplayAgentScriptEnvelope(input: {
  specKind?: unknown
  origin: string
  verdict: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  tier: number
  canRead: (origin: string) => boolean
  hasStoredMatch?: () => boolean
}): { ok: true } | { ok: false; reason: string } {
  if (input.envelopeTrust === 'untrusted') {
    return { ok: false, reason: 'Untrusted model-supplied agentScript envelope rejected by verification kernel.' }
  }
  if (input.specKind === 'static_ast_proof') {
    return { ok: false, reason: 'static_ast_proof cannot carry or execute a live agentScript envelope.' }
  }
  if (input.tier === 0) {
    return { ok: false, reason: 'Live agentScript retest is disabled in Tier 0.' }
  }
  if (!input.origin || !input.canRead(input.origin)) {
    return { ok: false, reason: `agentScript envelope origin ${input.origin || '(missing)'} is not in approved scope.` }
  }
  if (input.verdict !== 'confirmed') {
    return { ok: false, reason: `agentScript envelope verdict must be "confirmed" to retest (got "${input.verdict}").` }
  }
  if (input.hasStoredMatch && input.envelopeTrust !== 'host_persisted' && !input.hasStoredMatch()) {
    return { ok: false, reason: 'agentScript envelope has no matching host-confirmed proof record in run storage.' }
  }
  return { ok: true }
}

export type { ImpactClass, ImpactStep, RoleName }
