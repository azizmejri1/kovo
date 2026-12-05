/**
 * C13 S5: the single authoritative non-authz custody dispatcher (defensive QA differential verification).
 *
 * Every live non-authz verification seam (`prove.injection`, `prove.boolean_or_timing_diff`, `prove.oob`,
 * `prove.race`, ...) builds a typed custody request from HOST-recorded exchanges and relays the pure
 * synchronous kernel verdict unchanged. This module never decides a verdict itself: it only shapes inputs
 * (transcript record -> oracle exchange) and normalizes the six oracle verdict shapes into one outcome record.
 *
 *   compute_expr        ssti / cmdi / code_eval           (2 host-minted math challenges + benign literal control)
 *   query_differential  sqli_boolean / sqli_error / nosqli (baseline ~ true != false over 2 independent pairs)
 *   oob_custody         ssrf / xxe / blind_oob            (HTTP-only HMAC token + inert-carrier control twin)
 *   browser_exec        xss_stored / xss_reflected / xss_dom (isolated sink binding + clean-twin navigation)
 *   protocol_state      jwt_oauth / csrf / race_condition / mass_assignment / prototype_pollution / step_up_bypass
 *   timing_dose         blind_time_sqli / blind_time_cmdi (interleaved multi-dose trials, linear sleeps only)
 *   signed_url_policy   signed_url_upload_policy          (host-claim only: AST handler witness + 2xx JSON mint)
 */
import { randomBytes } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'
import { BROKER_OWNED_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { evaluateBrowserExec, type BrowserExecInput } from '../../kernel/oracles/browser-exec.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprVulnClass,
} from '../../kernel/oracles/compute-expr.ts'
import { evaluateOobCustody, type OobCustodyInput } from '../../kernel/oracles/oob-custody.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffInput,
  type QueryDiffVulnClass,
} from '../../kernel/oracles/query-differential.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  isSafeRepoRelativePath,
} from '../../kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlHandlerWitness,
  type SignedUrlPersonaPrivilege,
  type SignedUrlUploadPolicyInput,
} from '../../kernel/oracles/signed-url-upload-policy.ts'
import { evaluateTimingDose, type TimingDoseInput } from '../../kernel/oracles/timing-dose.ts'
import type { TranscriptStore } from '../../verify-claims.ts'
import { parseJsonSafe } from './verify-prove-handlers-shared.ts'

export type NonAuthzOracleFamily =
  | 'compute_expr'
  | 'query_differential'
  | 'oob_custody'
  | 'browser_exec'
  | 'protocol_state'
  | 'timing_dose'

export type NonAuthzCustodyRequest =
  | { readonly family: 'compute_expr'; readonly input: ComputeExprInput }
  | { readonly family: 'query_differential'; readonly input: QueryDiffInput }
  | { readonly family: 'oob_custody'; readonly input: OobCustodyInput }
  | { readonly family: 'browser_exec'; readonly input: BrowserExecInput }
  | { readonly family: 'protocol_state'; readonly input: ProtocolStateOracleRequest }
  | { readonly family: 'timing_dose'; readonly input: TimingDoseInput }

/** Normalized relay of one pure kernel verdict (the kernel's `confirmed` / reason code pass through verbatim). */
export interface NonAuthzCustodyOutcome {
  readonly family: NonAuthzOracleFamily | 'signed_url_policy'
  /** Sub-oracle id (`jwt_oauth_bypass`, `serial_twin_race`, ...) or the family id itself. */
  readonly oracle: string
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
  /** Offending / confirming exchange or navigation id when the oracle names one. */
  readonly witnessId: string | null
  /** Evidence the oracle still needs (empty on confirm). */
  readonly missingEvidence: readonly string[]
}

/** Relay one kernel verdict (`confirmed` / `reason` pass through verbatim) into the normalized outcome. */
const outcome = (
  family: NonAuthzCustodyOutcome['family'],
  oracle: string,
  v: { readonly confirmed: boolean; readonly reason: string },
  reasonCode: string,
  witnessId: string | null,
  missingEvidence: readonly string[] = [reasonCode],
): NonAuthzCustodyOutcome =>
  Object.freeze({
    family,
    oracle,
    confirmed: v.confirmed,
    reasonCode,
    reason: v.reason,
    witnessId,
    missingEvidence: Object.freeze(v.confirmed ? [] : [...missingEvidence]),
  })

/** Route one host-built custody request to its pure kernel oracle and relay the verdict. */
export function dispatchNonAuthzCustody(req: NonAuthzCustodyRequest): NonAuthzCustodyOutcome {
  const f = req.family
  switch (req.family) {
    case 'compute_expr': {
      const v = evaluateComputeExprOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'query_differential': {
      const v = evaluateQueryDifferentialOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'oob_custody': {
      const v = evaluateOobCustody(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, v.probeExchangeId)
    }
    case 'browser_exec': {
      const v = evaluateBrowserExec(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, v.navigationId)
    }
    case 'protocol_state': {
      const v = evaluateProtocolStateOracle(req.input)
      return outcome(f, v.oracleId, v, v.rejectedBy ?? 'confirmed', null, v.missingEvidence)
    }
    case 'timing_dose': {
      const v = evaluateTimingDose(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, null, v.needs)
    }
    default: {
      const unknown = { confirmed: false, reason: 'Unknown custody family.' }
      return outcome(f, 'unknown', unknown, 'unknown_family', null, ['declared_custody_family'])
    }
  }
}

/** Host-claim custody: every non-authz family plus the AST + live signed-URL upload policy oracle. */
export type HostClaimCustodyRequest =
  | NonAuthzCustodyRequest
  | { readonly family: 'signed_url_policy'; readonly input: SignedUrlUploadPolicyInput }

/** Route one host-claim custody request (signed-URL policy, else the non-authz dispatcher) and relay the verdict. */
export function dispatchHostClaimCustody(req: HostClaimCustodyRequest): NonAuthzCustodyOutcome {
  if (req.family !== 'signed_url_policy') return dispatchNonAuthzCustody(req)
  const v = evaluateSignedUrlUploadPolicy(req.input)
  const witness = req.input.exchange.hostWitness?.signedExchangeId ?? null
  return outcome(req.family, v.oracleId, v, v.rejectedBy ?? 'confirmed', witness, v.missingEvidence)
}

/** Flat `family:reasonCode` label of a custody outcome (scalar evidence slots). */
export const custodyLabel = (o: NonAuthzCustodyOutcome): string => `${o.family}:${o.reasonCode}`

/** Missing-evidence label surfaced by a live seam when the kernel custody verdict rejects. */
export const custodyMissingEvidence = (o: NonAuthzCustodyOutcome): string =>
  `kernel_custody:${custodyLabel(o)}`

// ===== Host transcript -> oracle exchange adapters =====

/** Minimal host exchange view (the `ProveHttpExchangeResult` subset the adapters read). */
export interface CustodyExchangeView {
  readonly exchangeId: string
  readonly status: number
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

/** Host-recorded oracle exchange: transcript seq + request/response bytes (raw, never worker-supplied). */
export interface CustodyExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string | null
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly requestHeaders: Readonly<Record<string, string>> | null
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
}

/** Build the oracle exchange for `view` from the host transcript (seq / request bytes come from the host). */
export function custodyExchangeOf(
  transcript: TranscriptStore,
  view: CustodyExchangeView,
): CustodyExchange {
  const rec = transcript.get(view.exchangeId)
  return Object.freeze({
    exchangeId: view.exchangeId,
    seq: rec?.seq ?? Number.NaN,
    origin: rec?.request?.origin ?? null,
    method: rec?.request?.method ?? view.method,
    pathAndQuery: rec?.request?.pathAndQuery ?? view.pathAndQuery,
    status: view.status,
    requestHeaders: rec?.request?.headers ?? null,
    requestBody: transcript.requestBody(view.exchangeId) ?? null,
    responseHeaders: view.headers,
    responseBody: transcript.body(view.exchangeId) ?? view.body,
  })
}

/** One host-minted arithmetic challenge as recorded by the live expression seam. */
export interface ComputeExprChallengeArm {
  readonly operandA: number
  readonly operandB: number
  readonly expressionSyntax: string
  readonly expectedOutput: string
  readonly exchange: CustodyExchange
  /** Rendered expression carrier actually sent (custom-dialect templates); defaults to `expressionSyntax`. */
  readonly expressionCarrier?: string
}

const EXPR_PLACEHOLDERS: readonly string[] = ['{{expr}}', '{{operandA}}', '{{operandB}}']

function templateLeaves(v: unknown, into: string[]): string[] {
  if (typeof v === 'string') into.push(v)
  else if (Array.isArray(v)) for (const x of v) templateLeaves(x, into)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) templateLeaves(x, into)
  return into
}

/**
 * The expression carrier a probe template actually sends: the span of the first template string from its first to its
 * last expression placeholder, rendered with the challenge (`{{expr}}` / `{{operandA}}` / `{{operandB}}`). Falls back
 * to `expressionSyntax` when no single span carries both operands (an oversize span fails closed in the kernel).
 */
export function renderedExpressionCarrier(
  probeTemplate: unknown,
  ch: { readonly operandA: number; readonly operandB: number; readonly expressionSyntax: string },
): string {
  const [a, b] = [String(ch.operandA), String(ch.operandB)]
  const values: Readonly<Record<string, string>> = {
    '{{expr}}': ch.expressionSyntax,
    '{{operandA}}': a,
    '{{operandB}}': b,
  }
  for (const leaf of templateLeaves(probeTemplate, [])) {
    const hits = EXPR_PLACEHOLDERS.flatMap(p => {
      const at = leaf.indexOf(p)
      return at < 0 ? [] : [[at, leaf.lastIndexOf(p) + p.length] as const]
    })
    if (hits.length === 0) continue
    const start = Math.min(...hits.map(h => h[0]))
    const end = Math.max(...hits.map(h => h[1]))
    let span = leaf.slice(start, end)
    for (const [needle, value] of Object.entries(values)) span = span.split(needle).join(value)
    if (span.includes(a) && span.includes(b)) return span
  }
  return ch.expressionSyntax
}

/** Expression construct family (`prove.injection`) -> compute-expr vuln class (`expression` / `sqli` evaluate code). */
export function computeExprVulnClassOf(family: string): ComputeExprVulnClass {
  return family === 'cmdi' ? 'cmdi' : family === 'ssti' ? 'ssti' : 'code_eval'
}

/** Shape the compute-expr custody request from the benign-literal control and two independent challenges. */
export function computeExprCustodyRequest(args: {
  readonly vulnClass: ComputeExprVulnClass
  readonly benignLiteral: string
  readonly control: CustodyExchange
  readonly challenges: readonly [ComputeExprChallengeArm, ComputeExprChallengeArm]
}): NonAuthzCustodyRequest {
  const arm = (c: ComputeExprChallengeArm) => ({
    expr: c.expressionCarrier ?? c.expressionSyntax,
    factors: [String(c.operandA), String(c.operandB)] as const,
    expected: c.expectedOutput,
    exchange: c.exchange,
  })
  return {
    family: 'compute_expr',
    input: {
      vulnClass: args.vulnClass,
      challengeA: arm(args.challenges[0]),
      challengeB: arm(args.challenges[1]),
      benignControl: { literal: args.benignLiteral, exchange: args.control },
    },
  }
}

/** Shape the query-differential custody request: baseline plus the first two (true, false) rounds. */
export function queryDiffCustodyRequest(args: {
  readonly vulnClass: QueryDiffVulnClass
  readonly baseline: CustodyExchange
  readonly trueArms: readonly CustodyExchange[]
  readonly falseArms: readonly CustodyExchange[]
}): NonAuthzCustodyRequest | null {
  const [t1, t2] = args.trueArms
  const [f1, f2] = args.falseArms
  if (!t1 || !t2 || !f1 || !f2) return null
  return {
    family: 'query_differential',
    input: {
      vulnClass: args.vulnClass,
      baseline: args.baseline,
      pair1: { trueStep: t1, falseStep: f1 },
      pair2: { trueStep: t2, falseStep: f2 },
    },
  }
}

/**
 * Boolean-differential vuln class hint -> query-differential vuln class. `sqli_error` stays error-class (its false arm
 * must surface an error outcome); NoSQL names map to `nosqli`; everything else is SQL boolean.
 */
export function queryDiffVulnClassOf(hint: string | undefined): QueryDiffVulnClass {
  const h = (hint ?? '').trim().toLowerCase()
  if (h === 'sqli_error') return 'sqli_error'
  return h === 'nosqli' || h === 'nosql_injection' ? 'nosqli' : 'sqli_boolean'
}

// ===== Shadow custody adapters (live seams whose host evidence is still incomplete) =====
// These seams relay the kernel verdict as non-gating `kernelCustody` evidence: every field is the host-observed
// fact or explicitly absent (never synthesized), so the verdict names the first custody fact the seam still lacks.

/** Host timing construct family -> linear sleep mechanism id (unregistered families stay as-is -> kernel rejects). */
export function timingDoseMechanismOf(family: string): string {
  return family === 'sqli'
    ? 'mysql_sleep'
    : family === 'cmdi'
      ? 'shell_sleep'
      : family === 'nosqli'
        ? 'server_js_sleep'
        : family
}

/** Shape the timing-dose request from host-timed arms (seq = host transcript order, latency = host duration). */
export function timingDoseCustodyRequest(
  transcript: TranscriptStore,
  family: string,
  arms: readonly {
    readonly doseSeconds: number
    readonly exchangeId: string
    readonly durationMs: number
  }[],
): NonAuthzCustodyRequest {
  const trials = arms
    .map(a => ({
      seq: transcript.get(a.exchangeId)?.seq ?? Number.NaN,
      doseSeconds: a.doseSeconds,
      latencyMs: a.durationMs,
    }))
    .sort((a, b) => a.seq - b.seq)
  return { family: 'timing_dose', input: { mechanism: timingDoseMechanismOf(family), trials } }
}

/** Host-recorded collector callback (`VerifyCanaryCheck.hits`). */
export interface CustodyCollectorHit {
  readonly protocol: string
  readonly token: string
  readonly timestamp?: number
}

const pathOnly = (pathAndQuery: string): string => {
  const q = pathAndQuery.indexOf('?')
  return q >= 0 ? pathAndQuery.slice(0, q) : pathAndQuery
}

/**
 * Shape the oob-custody request for a broker canary carried by one injection exchange. The broker canary is not a
 * kernel-signed custody token and the seam sends no inert-carrier twin, so neither is claimed here.
 */
export function oobCustodyRequest(args: {
  readonly transcript: TranscriptStore
  readonly runId: string
  readonly vulnClass: string
  readonly injection: CustodyExchangeView
  readonly token: string
  readonly hits: readonly CustodyCollectorHit[]
  readonly observedUntilMs: number
}): NonAuthzCustodyRequest {
  const rec = args.transcript.get(args.injection.exchangeId)
  const startedAtMs = rec?.startedAt ?? Number.NaN
  return {
    family: 'oob_custody',
    input: {
      vulnClass: args.vulnClass,
      runId: args.runId,
      hmacKey: '',
      probe: {
        exchangeId: args.injection.exchangeId,
        carrierRole: 'live',
        origin: rec?.request?.origin ?? '',
        method: args.injection.method,
        pathTemplate: pathOnly(args.injection.pathAndQuery),
        carrierSlot: 'inject',
        token: args.token,
        startedAtMs,
        endedAtMs: startedAtMs + (rec?.durationMs ?? 0),
        observedUntilMs: args.observedUntilMs,
        oobHits: args.hits.map(h => ({
          token: h.token,
          tokenRunId: args.runId,
          protocol: h.protocol,
          hmacVerified: false,
          receivedAtMs: h.timestamp ?? Number.NaN,
        })),
      },
      inertControl: null,
    },
  }
}

/** Host-observed race arm (`prove.race` burst result / serial exchange): id + status, the rest comes from the host. */
export interface CustodyRaceArm {
  readonly exchangeId: string
  readonly status: number
}

/** Protocol-state exchange from the host transcript (monotonic window = record start + host duration). */
function protocolExchangeOf(transcript: TranscriptStore, arm: CustodyRaceArm) {
  const rec = transcript.get(arm.exchangeId)
  return {
    exchangeId: arm.exchangeId,
    seq: rec?.seq ?? Number.NaN,
    origin: rec?.request?.origin ?? '',
    method: rec?.request?.method ?? '',
    pathAndQuery: rec?.request?.pathAndQuery ?? '',
    status: arm.status,
    responseJson: parseJsonSafe(transcript.body(arm.exchangeId)),
    principalId: rec?.request?.personaHandle ?? null,
    startedAtMs: rec?.startedAt ?? null,
    endedAtMs: rec ? rec.startedAt + rec.durationMs : null,
  }
}

/**
 * Shape the serial-twin race request. The live seam replays ONE serial request against the SAME state the burst
 * mutated (no fresh-state reset, no numeric conserved-state readback), so both batches carry one shared state id.
 */
export function serialTwinRaceCustodyRequest(args: {
  readonly transcript: TranscriptStore
  readonly batchId: string
  readonly burst: readonly CustodyRaceArm[]
  readonly serial: readonly CustodyRaceArm[]
}): NonAuthzCustodyRequest {
  const sharedState = `${args.batchId}:shared`
  const batch = (id: string, views: readonly CustodyRaceArm[]) => ({
    batchId: id,
    freshStateId: sharedState,
    stateBefore: null,
    stateAfter: null,
    exchanges: views.map(v => protocolExchangeOf(args.transcript, v)),
  })
  return {
    family: 'protocol_state',
    input: {
      oracle: 'serial_twin_race',
      input: {
        allowedLimit: 1,
        parallelBatch: batch(args.batchId, args.burst),
        serialControlTwin: batch(`${args.batchId}:serial`, args.serial),
      },
    },
  }
}

const BROWSER_EXEC_CLASSES: ReadonlySet<string> = new Set([
  'xss_stored',
  'xss_reflected',
  'xss_dom',
])

/** Host browser trace (`HostBrowserTrace` subset) cited by the transcript adjudicator. */
export interface CustodyBrowserTrace {
  readonly id: string
  readonly origin: string
  readonly timestampMs?: number
  readonly actorPersona?: string | null
}

/**
 * Shape the browser-exec request for one adjudicated trace. The trace records sink names only: no isolated
 * binding install, no per-run sink nonce, no witness record and no clean-twin navigation, so none is claimed.
 */
export function browserExecCustodyRequest(args: {
  readonly runId: string
  readonly vulnClass: string
  readonly targetOrigin: string
  readonly pathAndQuery: string
  readonly trace: CustodyBrowserTrace
}): NonAuthzCustodyRequest {
  const at = args.trace.timestampMs ?? Number.NaN
  const vulnClass = BROWSER_EXEC_CLASSES.has(args.vulnClass) ? args.vulnClass : 'xss_dom'
  return {
    family: 'browser_exec',
    input: {
      vulnClass,
      runId: args.runId,
      targetOrigin: args.targetOrigin,
      sinkNonce: { runId: args.runId, nonce: '' },
      probe: {
        navigationId: args.trace.id,
        browserContextId: '',
        persona: args.trace.actorPersona ?? null,
        origin: args.trace.origin,
        pathTemplate: pathOnly(args.pathAndQuery),
        startedAtMs: at,
        endedAtMs: at,
        bindingInstalled: false,
        bindingInvoked: false,
        carriesNonce: false,
        witnesses: [],
      },
      cleanTwin: null,
    },
  }
}

// ===== C21 host-claim custody: step-up factor bypass + signed-URL upload policy =====

/** Host-chosen step-up arm roles; the factor tag is host-known because the host built each request itself. */
export interface StepUpCustodyArms {
  readonly effect: 'factor_removal' | 'resource_deletion'
  readonly statePath: readonly string[]
  readonly wrongFactorControl: Readonly<HostExchangeFact>
  readonly unauthControl: Readonly<HostExchangeFact>
  readonly beforeStateReadback: Readonly<HostExchangeFact>
  readonly factorlessProbe: Readonly<HostExchangeFact>
  readonly afterStateReadback: Readonly<HostExchangeFact>
  /** Every host-recorded exchange of the choreography window (zero-intervening-mutation veto input). */
  readonly transcript: readonly Readonly<HostExchangeFact>[]
  /** Host digest of the credential the broker presented for a persona (`null` = anonymous). */
  readonly credentialFingerprintOf: (persona: string | null) => string | null
}

function stepUpArmOf(
  f: Readonly<HostExchangeFact>,
  fingerprintOf: (persona: string | null) => string | null,
  stepUpFactor?: 'invalid' | 'omitted',
) {
  const requestJson = parseJsonSafe(f.rawRequestBody),
    responseJson = parseJsonSafe(f.rawResponseBody)
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    status: f.status,
    ...(requestJson !== undefined ? { requestJson } : {}),
    ...(responseJson !== undefined ? { responseJson } : {}),
    principalId: f.actor,
    credentialFingerprint: fingerprintOf(f.actor),
    requestHeaders: f.requestHeaders,
    responseHeaders: f.responseHeaders,
    responseBody: f.rawResponseBody ?? '',
    ...(stepUpFactor ? { stepUpFactor } : {}),
  }
}

/** Shape wrong-factor and factor-less request variants for `step_up_bypass` choreography. */
export function shapeStepUpProbeVariants(
  probe: Readonly<HostExchangeFact>,
  factorField: string,
  mutate: (
    r: Record<string, unknown>,
    s: readonly string[],
    op: 'set' | 'delete',
    v?: unknown,
  ) => Record<string, unknown> | null,
) {
  const base = Object.fromEntries(
    Object.entries(probe.requestHeaders).filter(
      ([k]) => !BROKER_OWNED_HEADERS.has(k.trim().toLowerCase()),
    ),
  )
  const raw = factorField.trim(),
    forcedHdr = raw.toLowerCase().startsWith('header:')
  const hdrTarget = (forcedHdr ? raw.slice(7) : raw).trim()
  const existingHdr = Object.keys(base).find(k => k.toLowerCase() === hdrTarget.toLowerCase())
  const wrongTok = `invalid-factor-${randomBytes(6).toString('hex')}`
  if (forcedHdr || existingHdr) {
    const name = existingHdr ?? hdrTarget
    if (!name || BROKER_OWNED_HEADERS.has(name.toLowerCase())) return null
    const factorlessHeaders = { ...base }
    delete factorlessHeaders[name]
    const b = probe.rawRequestBody ?? undefined
    return {
      wrongHeaders: { ...base, [name]: wrongTok },
      factorlessHeaders,
      ...(b !== undefined ? { wrongBody: b, factorlessBody: b } : {}),
    }
  }
  const ct = Object.entries(base).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  if (ct.toLowerCase().includes('application/x-www-form-urlencoded')) {
    const [w, c] = [
      new URLSearchParams(probe.rawRequestBody ?? ''),
      new URLSearchParams(probe.rawRequestBody ?? ''),
    ]
    w.set(raw, wrongTok)
    c.delete(raw)
    return {
      wrongHeaders: base,
      wrongBody: w.toString(),
      factorlessHeaders: base,
      factorlessBody: c.toString(),
    }
  }
  const parsed = probe.rawRequestBody?.trim() ? asObj(parseJsonSafe(probe.rawRequestBody)) : {}
  if (!parsed) return null
  const segs = raw.split('.').filter(Boolean)
  const [w, c] = [mutate(parsed, segs, 'set', wrongTok), mutate(parsed, segs, 'delete')]
  if (!w || !c) return null
  const h = ct ? base : { ...base, 'content-type': 'application/json' }
  return {
    wrongHeaders: h,
    wrongBody: JSON.stringify(w),
    factorlessHeaders: h,
    factorlessBody: JSON.stringify(c),
  }
}

/** Shape the 5-arm `step_up_bypass` request (protocol-state family) from host-choreographed exchanges. */
export function stepUpBypassCustodyRequest(a: StepUpCustodyArms): NonAuthzCustodyRequest {
  const fp = a.credentialFingerprintOf
  return {
    family: 'protocol_state',
    input: {
      oracle: 'step_up_bypass',
      input: {
        effect: a.effect,
        statePath: [...a.statePath],
        beforeStateReadback: stepUpArmOf(a.beforeStateReadback, fp),
        wrongFactorControl: stepUpArmOf(a.wrongFactorControl, fp, 'invalid'),
        unauthControl: stepUpArmOf(a.unauthControl, fp),
        factorlessProbe: stepUpArmOf(a.factorlessProbe, fp, 'omitted'),
        afterStateReadback: stepUpArmOf(a.afterStateReadback, fp),
        transcript: a.transcript.map(f => stepUpArmOf(f, fp)),
      },
    },
  }
}

const MINTED_URL_KEYS = ['uploadUrl', 'signedUrl', 'presignedUrl', 'url'] as const
const asObj = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
const strField = (o: Record<string, unknown>, k: string): string | null =>
  typeof o[k] === 'string' ? (o[k] as string).trim() : null

/** Shape the signed-URL policy request from a host-attested handler witness and one host-recorded mint exchange. */
export function signedUrlUploadPolicyCustodyRequest(args: {
  readonly handler: SignedUrlHandlerWitness
  readonly mint: Readonly<HostExchangeFact>
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly nowMs: number
}): HostClaimCustodyRequest {
  const m = args.mint
  const json = asObj(parseJsonSafe(m.rawResponseBody)) ?? {}
  const headers = asObj(json.headers)
  const policy = typeof json.policy === 'string' ? json.policy : asObj(json.policy)
  const contentType =
    Object.entries(m.responseHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? null
  return {
    family: 'signed_url_policy',
    input: {
      handler: args.handler,
      nowMs: args.nowMs,
      exchange: {
        hostWitness: createHostVerifiedExchangeWitness(
          m.exchangeId,
          'broker_transcript',
          computeHostExchangeContentDigest(m),
        ),
        signedExchangeId: m.exchangeId,
        status: m.status,
        persona: m.actor ?? 'anon',
        personaPrivilege: args.personaPrivilege,
        wireCredentialProvenance: m.wireCredentialProvenance ?? null,
        requestBody: m.rawRequestBody,
        requestHeaders: m.requestHeaders,
        pathAndQuery: m.pathAndQuery,
        contentType,
        responseHeaders: m.responseHeaders,
        responseJson: json,
        mintedUrl: MINTED_URL_KEYS.map(k => strField(json, k)).find(Boolean) ?? '',
        mintedMethod: strField(json, 'method')?.toUpperCase() ?? null,
        mintedHeaders: headers
          ? Object.fromEntries(
              Object.entries(headers).filter(
                (e): e is [string, string] => typeof e[1] === 'string',
              ),
            )
          : null,
        fields: asObj(json.fields),
        policy: policy ?? null,
      },
    },
  }
}

// kovo-cap: physical:SIGNED_URL_HANDLER_READ_OOM_GUARD — largest handler source file parsed for the AST witness.
const MAX_HANDLER_SOURCE_BYTES = 512 * 1024
/** Presigned-upload mint calls (AWS SDK v2/v3, GCS, MinIO, Supabase, Azure SAS helpers). */
const PRESIGN_CALLEES: ReadonlySet<string> = new Set(
  'getSignedUrl getSignedUrlPromise createPresignedPost presignedPutObject presignedPostPolicy createSignedUploadUrl generateSignedUrl generatePresignedUrl generateBlobSASQueryParameters'.split(
    ' ',
  ),
)
/** Any size-bound vocabulary (lower-cased identifier / property / string literal) => the handler is bounded. */
const SIZE_BOUND_NAMES: ReadonlySet<string> = new Set(
  'contentlength content-length content-length-range contentlengthrange x-goog-content-length-range x-amz-content-length-range maxsize maxfilesize maxbytes maxcontentlength sizelimit'.split(
    ' ',
  ),
)
const BUCKET_PROPS: ReadonlySet<string> = new Set(['bucket', 'bucketname'])
const BUCKET_CALLS: ReadonlySet<string> = new Set(['bucket', 'from'])

export type SignedUrlHandlerAttestation =
  | { readonly attested: true; readonly witness: SignedUrlHandlerWitness }
  | { readonly attested: false; readonly reason: string }

const nameOf = (n: ts.Node | undefined): string =>
  n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n) || ts.isPrivateIdentifier(n)) ? n.text : ''

function findHandlerNode(sf: ts.SourceFile, symbol: string): ts.Node | undefined {
  let hit: ts.Node | undefined
  const visit = (n: ts.Node): void => {
    if (hit) return
    const ok =
      ts.isFunctionDeclaration(n) ||
      ts.isMethodDeclaration(n) ||
      ts.isVariableDeclaration(n) ||
      ts.isPropertyAssignment(n)
    if (ok && nameOf(n.name) === symbol) hit = n
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return hit
}

/** Host AST witness for `signed_url_upload_policy`: verifies presign call, size-bound absence, and literal buckets. */
export function attestSignedUrlHandler(
  repoRoot: string,
  handlerRef: string,
): SignedUrlHandlerAttestation {
  const ref = handlerRef.trim(),
    cut = Math.max(ref.lastIndexOf('#'), ref.lastIndexOf(':'))
  const file = cut > 0 ? ref.slice(0, cut) : '',
    symbol = cut > 0 ? ref.slice(cut + 1).trim() : ''
  if (!isSafeRepoRelativePath(file) || !symbol)
    return { attested: false, reason: 'handler_ref_invalid' }
  let text: string
  try {
    const abs = join(repoRoot, file)
    if (statSync(abs).size > MAX_HANDLER_SOURCE_BYTES)
      return { attested: false, reason: 'handler_source_too_large' }
    text = readFileSync(abs, 'utf8')
  } catch {
    return { attested: false, reason: 'handler_file_unreadable' }
  }
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const consts = new Map<string, string>()
  for (const st of sf.statements)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (d.initializer && ts.isStringLiteralLike(d.initializer))
          consts.set(nameOf(d.name), d.initializer.text)
  const handler = findHandlerNode(sf, symbol)
  if (!handler) return { attested: false, reason: 'handler_symbol_not_found' }
  const str = (n: ts.Node | undefined) => (n && ts.isStringLiteralLike(n) ? n.text : null)
  const lit = (n: ts.Node | undefined) =>
    str(n) ?? (n && ts.isIdentifier(n) ? (consts.get(n.text) ?? null) : null)
  let presign = false,
    bounded = false
  const buckets = new Set<string>()
  const walk = (n: ts.Node): void => {
    const word = nameOf(n).toLowerCase()
    if (word && SIZE_BOUND_NAMES.has(word)) bounded = true
    if (ts.isCallExpression(n)) {
      const callee = ts.isPropertyAccessExpression(n.expression)
        ? n.expression.name.text
        : nameOf(n.expression)
      if (PRESIGN_CALLEES.has(callee)) presign = true
      const b = BUCKET_CALLS.has(callee.toLowerCase()) ? lit(n.arguments[0]) : null
      if (b) buckets.add(b)
    }
    if (ts.isPropertyAssignment(n) && BUCKET_PROPS.has(nameOf(n.name).toLowerCase())) {
      const b = lit(n.initializer)
      if (b) buckets.add(b)
    }
    ts.forEachChild(n, walk)
  }
  walk(handler)
  if (!presign) return { attested: false, reason: 'handler_presign_call_not_found' }
  const witness = {
    handlerFile: file,
    handlerSymbol: symbol,
    missingSizeBoundInSource: !bounded,
    allowedBuckets: [...buckets],
  }
  return { attested: true, witness }
}
