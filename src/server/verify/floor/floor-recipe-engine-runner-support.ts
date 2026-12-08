/**
 * Floor recipe engine — shared support for the Cut 3e typed legacy-spec runners (exchange recorder,
 * nonce minting, OOB receipt evaluation, error projection, exchange summaries) plus the
 * `static_ast_proof` runner.
 * Split out of `floor-recipe-engine.ts`, which re-exports the public surface.
 */
import { createHash, randomBytes, randomInt } from 'node:crypto'
import { HostFactLog } from '../../host-fact-log.ts'
import type { ProofReceipt, ReceiptTranscript } from '../../proof-receipt.ts'
import { defaultTerminalOracleRegistry } from '../../terminal-oracle-registry.ts'
import type {
  ReplayReceiptCheck,
  ReplayVerdict,
  ReplayVerificationResult,
} from '../replay/replay-verifier.ts'
import { staticAstProofDecision } from '../../kernel/floor/engine-verdicts.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
} from '../../boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { personaSecrets } from '../../boundary/custody/vault.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type { Store } from '../../store.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import { inconclusiveResult } from './floor-recipe-engine-replay-steps.ts'

// ---------------------------------------------------------------------------------------------
// Cut 3e: Typed runners retiring legacy VM branches from replay-verifier.ts
// ---------------------------------------------------------------------------------------------

export interface LegacySpecRunnerContext {
  broker: RequestBroker
  canaryBroker?: CanaryBroker
  backend: WorkerBackend
  reposDir?: string
  grant: Grant
  signal: AbortSignal
  storage?: Store
  runId?: string
  assignmentId: string
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export function runnerSecrets(grant: Grant, broker: RequestBroker): NamedSecret[] {
  return [
    ...(grant.secrets ?? []),
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(broker.getRegisteredSecrets?.() ?? []),
  ]
}

export function makeRunnerRecorder(ctx: LegacySpecRunnerContext, fallbackPrefix: string) {
  const exchanges: BrokerExchangeResult[] = []
  const exchangeIds: string[] = []
  const recordExchange = (ex: BrokerExchangeResult): string => {
    exchanges.push(ex)
    const id = ctx.onExchange?.(ex)
    if (typeof id === 'string' && id) {
      exchangeIds.push(id)
      return id
    }
    return `${fallbackPrefix}-${exchanges.length}`
  }
  return { exchanges, exchangeIds, recordExchange }
}

function runnerIsPrime(n: number): boolean {
  if (n < 2) return false
  if (n % 2 === 0) return n === 2
  const limit = Math.floor(Math.sqrt(n))
  for (let i = 3; i <= limit; i += 2) {
    if (n % i === 0) return false
  }
  return true
}

export function runnerFiveDigitPrime(exclude?: number): number {
  for (;;) {
    const candidate = randomInt(10_007, 99_991) | 1
    if (candidate !== exclude && runnerIsPrime(candidate)) return candidate
  }
}

export function runnerAlphaToken(len = 7): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'
  const bytes = randomBytes(len)
  let out = ''
  for (const byte of bytes) out += alphabet[byte % alphabet.length]
  return out
}

export function runnerBase64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')
}

export function evaluateRunnerOobReceipt(input: {
  origin: string
  stepId: string
  exchange: BrokerExchangeResult
  exchangeId: string
  request: BrokerHttpRequest
  oobEventId: string
  callbackPrefix: string
  token: string
  probeWait: { triggered: boolean; stage?: string; subscriptionId?: string | null }
  controlTriggered: boolean
  claimedDelta: string
  injectedAtMs: number
  carrierExtra?: string
}): ReplayReceiptCheck {
  const receipt: ProofReceipt = {
    vulnClass: 'oob',
    target: {
      origin: input.origin,
      method: input.exchange.method.toUpperCase(),
      pathAndQuery: input.exchange.pathAndQuery,
    },
    exchangeIds: [input.exchangeId],
    oobEventIds: [input.oobEventId],
    browserTraceIds: [],
    claimedDelta: input.claimedDelta,
    injectedAtMs: input.injectedAtMs,
  }
  const carrierBase = `${input.request.pathAndQuery}\n${JSON.stringify(input.request.headers ?? {})}\n${input.request.body ?? ''}`
  const transcript: ReceiptTranscript = {
    entries: [
      {
        exchangeId: input.exchangeId,
        step: {
          id: input.stepId,
          arm: 'probe',
          method: input.exchange.method.toUpperCase(),
          route: input.exchange.pathAndQuery.split('?')[0] || '/',
          pathAndQuery: input.exchange.pathAndQuery,
          status: input.exchange.status,
          actor: {
            handle: input.exchange.personaHandle,
            role: null,
            tenant: null,
            auth: 'unknown',
            sameSite: null,
          },
          json: null,
          body: input.exchange.body,
        },
        carrierText: input.carrierExtra ? `${carrierBase}\n${input.carrierExtra}` : carrierBase,
      },
    ],
    oobEvents: [
      {
        id: input.oobEventId,
        callbackId: input.probeWait.subscriptionId ?? `${input.callbackPrefix}:${input.exchangeId}`,
        token: input.token,
        targetOrigin: input.origin,
        delivered: input.probeWait.triggered && !input.controlTriggered,
        stage: input.probeWait.stage === 'late' ? 'late' : 'immediate',
        receivedAtMs: Date.now(),
        injectedAtMs: input.injectedAtMs,
      },
    ],
  }
  const verification = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript(transcript),
    { kind: 'single_hop', receipt },
    { strictHostDerivation: true },
  ).singleHop!
  return { receipt, verification, mode: 'strict' }
}

export function runnerHandleError(
  err: unknown,
  ctx: LegacySpecRunnerContext,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
  evidencePayload: Record<string, unknown>,
): ReplayVerificationResult {
  const secrets = runnerSecrets(ctx.grant, ctx.broker)
  const safePayload = redactJsonValue(evidencePayload, secrets)
  if (
    err instanceof BrokerDenied ||
    err instanceof BrokerCircuitOpen ||
    err instanceof BrokerApprovalRequired
  ) {
    return inconclusiveResult(redact(err.message, secrets), exchanges, exchangeIds, safePayload)
  }
  const message = redact(err instanceof Error ? err.message : String(err), secrets)
  return inconclusiveResult(
    `Replay execution failed: ${message}`,
    exchanges,
    exchangeIds,
    safePayload,
  )
}

/**
 * Cut 3e typed runner for `static_ast_proof` (zero-jq).
 * Enforces strict tier separation: can only ever emit `static_verified`, `dismissed`, or `inconclusive`.
 */
export async function runStaticAstProofRecipe(
  spec: Extract<DeclarativeReplaySpec, { kind: 'static_ast_proof' }>,
  ctx: LegacySpecRunnerContext,
): Promise<ReplayVerificationResult> {
  if (!ctx.reposDir) {
    return inconclusiveResult(
      'static_ast_proof requires the read-only /repos mount (reposDir).',
      [],
      [],
      { kind: spec.kind },
    )
  }
  const basePayload: Record<string, unknown> = {
    kind: spec.kind,
    origin: spec.origin,
    replayedAt: new Date().toISOString(),
  }
  try {
    const astResult = await ctx.backend.verifyStaticAst(
      ctx.assignmentId,
      {
        repo: spec.repo,
        file: spec.file,
        startLine: spec.startLine,
        endLine: spec.endLine,
        engine: spec.engine,
        ruleOrPattern: spec.ruleOrPattern,
      },
      ctx.signal,
      { reposDir: ctx.reposDir, ...(ctx.runId ? { runId: ctx.runId } : {}) },
    )
    const evidencePayload = redactJsonValue(
      {
        ...basePayload,
        repo: spec.repo,
        file: spec.file,
        startLine: spec.startLine,
        endLine: spec.endLine,
        engine: spec.engine,
        ruleOrPattern: spec.ruleOrPattern,
        sourceToSinkTrace: spec.sourceToSinkTrace ?? null,
        runtimeProofGap: spec.runtimeProofGap,
        verificationTier: 'static_verified',
        astVerify: astResult,
        static: {
          verified: astResult.verified,
          matchCount: astResult.matchCount,
          matchedLines: astResult.matchedLines,
          controlPassed: astResult.verified,
        },
      },
      runnerSecrets(ctx.grant, ctx.broker),
    )
    const evidenceSha256 = createHash('sha256')
      .update(JSON.stringify(evidencePayload))
      .digest('hex')
    // Kernel verdict (strict static tier separation); the runner only relays it.
    const decision = staticAstProofDecision({
      verified: astResult.verified,
      matchCount: astResult.matchCount,
      repo: spec.repo,
      file: spec.file,
      startLine: spec.startLine,
      endLine: spec.endLine,
      ruleOrPattern: spec.ruleOrPattern,
      ...(astResult.reason !== undefined ? { failureReason: astResult.reason } : {}),
    })
    return { ...decision, exchangeIds: [], exchanges: [], evidencePayload, evidenceSha256 }
  } catch (err) {
    return runnerHandleError(err, ctx, [], [], basePayload)
  }
}

/** Shared runner verdict projection (confirmed results carry the runtime tier). */
export function runnerResult(
  verdict: ReplayVerdict,
  outcome: ReplayVerificationResult['outcome'],
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
  evidencePayload: Record<string, unknown>,
  evidenceSha256: string,
  extra: Partial<ReplayVerificationResult> = {},
): ReplayVerificationResult {
  return {
    verdict,
    ...(verdict === 'confirmed' ? { verificationTier: 'runtime_confirmed' as const } : {}),
    outcome,
    exchangeIds,
    exchanges,
    evidencePayload,
    evidenceSha256,
    ...extra,
  }
}

/** Evidence summary of one brokered exchange (body preview window + secret-match fingerprints). */
export function summarizeExchange(ex: BrokerExchangeResult) {
  let json: unknown = null
  if (ex.mediaType.includes('json')) {
    try {
      json = JSON.parse(ex.body)
    } catch {
      json = null
    }
  }
  return {
    origin: ex.origin,
    finalOrigin: ex.finalOrigin,
    redirectOrigins: ex.redirectOrigins,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    personaHandle: ex.personaHandle,
    status: ex.status,
    mediaType: ex.mediaType,
    headers: ex.respHeaders,
    setCookies: ex.setCookies,
    // kovo-cap: render:evidence body preview window; the full exchange is persisted via recordExchange (bodyBytes/bodySha256 kept)
    body: ex.body.slice(0, 64 * 1024),
    bodyPreview: ex.bodyPreview,
    bodyBytes: ex.bodyBytes,
    bodySha256: ex.bodySha256,
    durationMs: ex.durationMs,
    // Pre-redaction structural proof: fingerprints only (never the raw value), so an assertion can
    // prove a disclosed secret matched the entitled view even after the body was scrubbed.
    ...(ex.secretMatches?.length
      ? {
          // kovo-cap: render:evidence secret-match fingerprint window (summary only; the exchange keeps every match)
          secretMatches: ex.secretMatches.slice(0, 16).map(m => ({
            kind: m.kind,
            sha256Prefix: m.sha256Prefix,
            ...(m.fieldPath ? { fieldPath: m.fieldPath } : {}),
            count: m.count,
          })),
        }
      : {}),
    ...(json !== null ? { json } : {}),
  }
}

/** SPA catch-all control (owned by the facade, which holds the worker diff edge); injected into runners. */
export type RunnerSpaCatchall = (input: {
  origin: string
  ctx: LegacySpecRunnerContext
  recordExchange: (ex: BrokerExchangeResult) => string
  targets: readonly { id: string; exchange: BrokerExchangeResult }[]
}) => Promise<{ summary: Record<string, unknown>; allProbesMatchedCatchall: boolean }>
