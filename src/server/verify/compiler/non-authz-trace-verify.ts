/**
 * C17 Phase 2B — Non-AuthZ custody bridge behind the unified `verify_finding` tool.
 *
 * Routes ALL 10 Wave 3 non-AuthZ vulnerability classes across the 6 pure synchronous kernel custody families
 * (`src/server/verify/inline/non-authz-dispatch.ts`) WITHOUT modifying `src/server/kernel/**`:
 *
 *   compute_expr        ssti | cmdi | code_eval
 *   query_differential  sqli_boolean | sqli_error | nosqli
 *   oob_custody         ssrf | xxe | blind_oob
 *   browser_exec        xss_stored | xss_reflected | xss_dom
 *   protocol_state      jwt_oauth | csrf | race_condition | mass_assignment | prototype_pollution
 *   timing_dose         blind_time_sqli | blind_time_cmdi
 *
 * Two host-enforced execution paths:
 *   1. Direct host-custody dispatch: builds a typed `NonAuthzCustodyRequest` strictly from host-recorded
 *      `HostFactLog` exchanges (+ optional host-provided `NonAuthzCustodyRequest` / OOB / browser custody),
 *      calls `dispatchNonAuthzCustody`, relays the pure kernel verdict unchanged, and persists via `FindingSink`.
 *   2. Script reproducer path: when the caller passes a `script` for a non-AuthZ oracle (e.g. using host-minted
 *      `ctx.prove.*`, `ctx.http`, `ctx.browser`, `ctx.race`, `ctx.oast`), delegates to the host `runScriptProof`
 *      seam (`runAgentScriptProof` + `VerifyRpcServer` `prove.*` handlers).
 *
 * C20-W1: protocol-state arms carry a host-computed `credentialFingerprint` (digest of the presented credential
 * headers, else of the broker-injected persona binding) and the JWT tamper kind is witnessed fail-closed from the
 * probe's presented token relative to the baseline (`observeJwtTamper`; no forged JWT => rejected before the kernel),
 * so `evaluateJwtOauthBypass` is reachable end-to-end; `evaluateAuthorityTwinMassAssign` gets leaf-level
 * write / benign paths and a restricted READ path located in the after-readback (nested / prototype writes).
 */
import type { HttpMethod } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { FindingSink } from '../finding-sink.ts'
import { agentProofAttribution } from '../inline/exec-verify.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
  type NonAuthzCustodyRequest,
  type NonAuthzOracleFamily,
} from '../inline/non-authz-dispatch.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import {
  CREDENTIAL_HEADERS,
  isProtoSeg,
  MUTATING_METHODS,
  NonAuthzLeafDepthExceededError,
  readJsonPath,
  samePath,
  scalarLeaves,
  toProtocolArm,
} from './non-authz-choreo-primitives.ts'
import {
  choreographCsrf,
  choreographMassAssignment,
  choreographPrototypePollution,
  needsMassAssignChoreography,
  type WriterPersona,
  type ChoreoOutcome,
} from './non-authz-protocol-choreo.ts'
import {
  assembleOobCustodyFromTrace,
  oobCustodyUnassembled,
  type HostOobCollectorCustody,
} from './oob-custody-trace-assembly.ts'
import {
  decodeResponseJson,
  extractProtocolInputScope,
  protocolArmOf,
} from './protocol-input-scope.ts'
import type { KernelEvaluationsEvent, KernelVerdictSettlement } from './trace-to-kernel.ts'

// kovo-cap: render:investigator-facing rejection preview
const RESPONSE_PREVIEW_CHARS = 240
// kovo-cap: render:exchange ids listed on the persisted finding row
const MAX_FINDING_EXCHANGE_IDS = 16
const COMPACT_JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/
const VALID_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])

/** Map every Wave 3 non-AuthZ oracle id to its authoritative custody family in `non-authz-dispatch.ts`. */
export const NON_AUTHZ_ORACLE_FAMILY: Readonly<Record<string, NonAuthzOracleFamily>> =
  Object.freeze({
    ssti: 'compute_expr',
    cmdi: 'compute_expr',
    code_eval: 'compute_expr',
    sqli_boolean: 'query_differential',
    sqli_error: 'query_differential',
    nosqli: 'query_differential',
    ssrf: 'oob_custody',
    xxe: 'oob_custody',
    blind_oob: 'oob_custody',
    xss_stored: 'browser_exec',
    xss_reflected: 'browser_exec',
    xss_dom: 'browser_exec',
    jwt_oauth: 'protocol_state',
    csrf: 'protocol_state',
    race_condition: 'protocol_state',
    mass_assignment: 'protocol_state',
    prototype_pollution: 'protocol_state',
    blind_time_sqli: 'timing_dose',
    blind_time_cmdi: 'timing_dose',
  })

export type NonAuthzOracleId = keyof typeof NON_AUTHZ_ORACLE_FAMILY
export const NON_AUTHZ_ORACLE_IDS: readonly string[] = Object.freeze(
  Object.keys(NON_AUTHZ_ORACLE_FAMILY),
)

export const isNonAuthzOracle = (oracle: string): oracle is NonAuthzOracleId =>
  Object.prototype.hasOwnProperty.call(NON_AUTHZ_ORACLE_FAMILY, oracle)

/** Host-side script-proof seam (wired to `runAgentScriptProof` + `VerifyRpcServer` `prove.*` in production). */
export interface NonAuthzScriptProofResult {
  readonly confirmed: boolean
  readonly reason: string
  readonly vulnClass?: string
  readonly findingId?: string
  readonly failedStage?: string
  readonly rejectedBy?: string
  readonly stderrPreview?: string
  readonly usageHint?: string
  readonly exchangeIds?: readonly string[]
}

export type NonAuthzScriptProofRunner = (args: {
  readonly script: string
  readonly vulnClass: string
  readonly title?: string
  readonly timeoutMs?: number
}) => Promise<NonAuthzScriptProofResult>

export interface VerifyNonAuthzInput {
  readonly oracle: NonAuthzOracleId
  readonly factLog: HostFactLog
  readonly exchangeIds: readonly string[]
  readonly script?: string
  readonly title?: string
  readonly timeoutMs?: number
  readonly runId?: string
  /** Optional host-constructed custody request (never worker prose); overrides factLog projection when present. */
  readonly custodyRequest?: NonAuthzCustodyRequest
  /** Optional broker transport for host differential-probe choreography (`mass_assignment`, `csrf`, `prototype_pollution`). */
  readonly transport?: LiveChoreographTransport
  /** Low-privilege authenticated personas (lowest first) an anonymous cited authority-twin write is re-issued under. */
  readonly writerPersonas?: readonly WriterPersona[]
  /** Host OOB collector custody (HMAC key + receipts) for Mode A/B `oob_custody` settlement. */
  readonly oobCollector?: HostOobCollectorCustody
  readonly runScriptProof?: NonAuthzScriptProofRunner
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  readonly emitKernelEval?: (event: KernelEvaluationsEvent) => void
}

const pathOnly = (pathAndQuery: string): string => {
  const q = pathAndQuery.indexOf('?')
  return q >= 0 ? pathAndQuery.slice(0, q) : pathAndQuery
}

const normMethod = (m: string): HttpMethod => {
  const up = m.trim().toUpperCase()
  return (VALID_METHODS.has(up) ? up : 'GET') as HttpMethod
}

function toOutcomeExchange(fact: Readonly<HostExchangeFact>) {
  return {
    exchangeId: fact.exchangeId,
    seq: fact.seq,
    method: fact.method,
    pathAndQuery: fact.pathAndQuery,
    status: fact.status ?? 0,
    requestHeaders: fact.requestHeaders,
    requestBody: fact.rawRequestBody ?? undefined,
    responseHeaders: fact.responseHeaders,
    responseBody: fact.rawResponseBody ?? '',
  }
}

type JwtTamperKind = 'alg_none' | 'unverified_signature' | 'tampered_claim'
export type JwtTamperObservation =
  | { readonly ok: true; readonly kind: JwtTamperKind }
  | { readonly ok: false; readonly code: 'missing_tampered_jwt' | 'jwt_tamper_not_observed' }

/** Compact JWTs (`header.payload.signature`, incl. unsigned `header.payload.`) presented in credential headers. */
function presentedJwts(fact: Readonly<HostExchangeFact> | undefined): string[][] {
  const out: string[][] = []
  for (const [k, v] of Object.entries(fact?.requestHeaders ?? {})) {
    if (!CREDENTIAL_HEADERS.has(k.toLowerCase())) continue
    for (const part of v.split(/[\s;,=]+/)) if (COMPACT_JWT_RE.test(part)) out.push(part.split('.'))
  }
  return out
}

const jwtAlg = (headerSeg: string): string | null => {
  try {
    const header: unknown = JSON.parse(Buffer.from(headerSeg, 'base64url').toString('utf8'))
    if (!header || typeof header !== 'object') return null
    return String((header as { alg?: unknown }).alg ?? '').toLowerCase()
  } catch {
    return null
  }
}

const isAnonymousActor = (actor: string | null | undefined): boolean =>
  !actor || actor === 'anon' || actor === 'anonymous'

/** Exact compact JWTs presented by persona-bound exchanges other than the probe: genuine, never forgeries. */
export function genuinePersonaJwts(
  facts: readonly Readonly<HostExchangeFact>[],
  probe: Readonly<HostExchangeFact> | undefined,
): Set<string> {
  const out = new Set<string>()
  for (const f of facts) {
    if (f.exchangeId !== probe?.exchangeId && !isAnonymousActor(f.actor))
      for (const t of presentedJwts(f)) out.add(t.join('.'))
  }
  return out
}

/**
 * Fail-closed tamper witness. The probe must present a compact JWT that is a forgery: unsigned `alg: none`, a
 * stripped signature, the baseline header/payload with altered signature bytes, altered header/claims carrying the
 * baseline's original signature, or (anonymous probe only) a caller-supplied token that is no persona's genuine
 * credential. No JWT at all, an untampered replay, or a persona-bound probe presenting its own vault token (a
 * different persona's legitimate credential) is never a forged-credential attempt.
 */
export function observeJwtTamper(
  baseline: Readonly<HostExchangeFact> | undefined,
  probe: Readonly<HostExchangeFact> | undefined,
  genuine: ReadonlySet<string> = new Set(),
): JwtTamperObservation {
  const probeTokens = presentedJwts(probe)
  if (probeTokens.length === 0) return { ok: false, code: 'missing_tampered_jwt' }
  const baseTokens = presentedJwts(baseline)
  const known = new Set([...genuine, ...baseTokens.map(t => t.join('.'))])
  for (const [h = '', p = '', sig = ''] of probeTokens) {
    const alg = jwtAlg(h)
    if (alg === null || known.has(`${h}.${p}.${sig}`)) continue
    if (alg === 'none') return { ok: true, kind: 'alg_none' }
    if (sig === '') return { ok: true, kind: 'unverified_signature' }
    for (const [bh = '', bp = '', bsig = ''] of baseTokens) {
      if (h === bh && p === bp) return { ok: true, kind: 'unverified_signature' }
      if (sig === bsig)
        return { ok: true, kind: h === bh ? 'tampered_claim' : 'unverified_signature' }
    }
    if (isAnonymousActor(probe?.actor)) return { ok: true, kind: 'unverified_signature' }
  }
  return { ok: false, code: 'jwt_tamper_not_observed' }
}

/**
 * Project host-recorded `HostFactLog` exchanges into a typed `NonAuthzCustodyRequest` without synthesizing
 * any missing host custody facts (the pure kernel oracle rejects fail-closed and names `missingEvidence`).
 */
export function buildNonAuthzCustodyFromFactLog(
  oracle: NonAuthzOracleId,
  facts: readonly Readonly<HostExchangeFact>[],
  runId = 'verify_finding',
): NonAuthzCustodyRequest {
  const family = NON_AUTHZ_ORACLE_FAMILY[oracle]!
  const last = facts.at(-1)
  switch (family) {
    case 'query_differential': {
      const [b, t1, f1, t2, f2] = facts
      const empty = {
        exchangeId: '',
        method: 'GET',
        pathAndQuery: '/',
        status: 0,
        responseBody: '',
      }
      return {
        family: 'query_differential',
        input: {
          vulnClass: oracle as 'sqli_boolean' | 'sqli_error' | 'nosqli',
          baseline: b ? toOutcomeExchange(b) : empty,
          pair1: {
            trueStep: t1 ? toOutcomeExchange(t1) : empty,
            falseStep: f1 ? toOutcomeExchange(f1) : empty,
          },
          pair2: {
            trueStep: t2 ? toOutcomeExchange(t2) : empty,
            falseStep: f2 ? toOutcomeExchange(f2) : empty,
          },
        },
      }
    }
    case 'compute_expr': {
      const [ctrl, a, b] = facts
      const empty = {
        exchangeId: '',
        seq: Number.NaN,
        method: 'GET',
        pathAndQuery: '/',
        status: 0,
        responseBody: '',
      }
      return {
        family: 'compute_expr',
        input: {
          vulnClass: oracle as 'ssti' | 'cmdi' | 'code_eval',
          benignControl: { literal: '', exchange: ctrl ? toOutcomeExchange(ctrl) : empty },
          challengeA: {
            expr: '',
            factors: ['', ''] as const,
            expected: '',
            exchange: a ? toOutcomeExchange(a) : empty,
          },
          challengeB: {
            expr: '',
            factors: ['', ''] as const,
            expected: '',
            exchange: b ? toOutcomeExchange(b) : empty,
          },
        },
      }
    }
    case 'timing_dose': {
      const mechanism = oracle === 'blind_time_cmdi' ? 'shell_sleep' : 'mysql_sleep'
      const trials = facts.map(f => ({
        seq: f.seq,
        doseSeconds: 0,
        latencyMs: f.durationMs ?? Number.NaN,
      }))
      return { family: 'timing_dose', input: { mechanism, trials } }
    }
    case 'oob_custody': {
      const started = last?.startedAt ?? last?.timestampMs ?? Number.NaN
      return {
        family: 'oob_custody',
        input: {
          vulnClass: oracle,
          runId,
          hmacKey: '',
          probe: {
            exchangeId: last?.exchangeId ?? '',
            carrierRole: 'live',
            origin: last?.origin ?? '',
            method: last?.method ?? 'GET',
            pathTemplate: pathOnly(last?.pathAndQuery ?? '/'),
            carrierSlot: 'inject',
            token: '',
            startedAtMs: started,
            endedAtMs: started + (last?.durationMs ?? 0),
            observedUntilMs: started + (last?.durationMs ?? 0),
            oobHits: [],
          },
          inertControl: null,
        },
      }
    }
    case 'browser_exec': {
      const at = last?.timestampMs ?? Number.NaN
      return {
        family: 'browser_exec',
        input: {
          vulnClass: oracle as 'xss_stored' | 'xss_reflected' | 'xss_dom',
          runId,
          targetOrigin: last?.origin ?? '',
          sinkNonce: { runId, nonce: '' },
          probe: {
            navigationId: last?.exchangeId ?? '',
            browserContextId: '',
            persona: last?.actor ?? null,
            origin: last?.origin ?? '',
            pathTemplate: pathOnly(last?.pathAndQuery ?? '/'),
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
    case 'protocol_state': {
      if (oracle === 'jwt_oauth') {
        const [valid, invalid, probe] = facts
        const tamper = observeJwtTamper(valid, probe, genuinePersonaJwts(facts, probe))
        return {
          family: 'protocol_state',
          input: {
            oracle: 'jwt_oauth_bypass',
            input: {
              // No witnessed forgery => missing tamper kind => kernel `unknown_tamper_kind` (fail closed).
              tamperKind: (tamper.ok ? tamper.kind : null) as JwtTamperKind,
              validBaseline: valid
                ? toProtocolArm(valid)
                : ({} as ReturnType<typeof toProtocolArm>),
              invalidControl: invalid
                ? toProtocolArm(invalid)
                : ({} as ReturnType<typeof toProtocolArm>),
              tamperedProbe: probe
                ? toProtocolArm(probe)
                : ({} as ReturnType<typeof toProtocolArm>),
            },
          },
        }
      }
      if (oracle === 'race_condition') {
        const arms = facts.map(toProtocolArm)
        const mid = Math.max(1, Math.floor(arms.length / 2))
        return {
          family: 'protocol_state',
          input: {
            oracle: 'serial_twin_race',
            input: {
              allowedLimit: 1,
              parallelBatch: {
                batchId: 'parallel',
                freshStateId: 'shared',
                stateBefore: null,
                stateAfter: null,
                exchanges: arms.slice(0, mid),
              },
              serialControlTwin: {
                batchId: 'serial',
                freshStateId: 'shared',
                stateBefore: null,
                stateAfter: null,
                exchanges: arms.slice(mid),
              },
            },
          },
        }
      }
      const [before, benign, clean, restricted, after] = facts
      // DTO-relative leaves of any envelope (object, GraphQL, tRPC `{ json }`, root JSON array frames).
      const probeInput = extractProtocolInputScope(restricted?.rawRequestBody)
      const rpc = probeInput?.kind === 'trpc'
      const arm = (f?: Readonly<HostExchangeFact>) =>
        f ? protocolArmOf(f, rpc) : ({} as ReturnType<typeof protocolArmOf>)
      const dtoLeaves = (f?: Readonly<HostExchangeFact>) => {
        const input = extractProtocolInputScope(f?.rawRequestBody)
        const framed = input && input.frame.length > 0
        return scalarLeaves(framed ? readJsonPath(input.root, input.frame).value : input?.root)
      }
      const benignLeaves = dtoLeaves(benign)
      const probeLeaves = dtoLeaves(restricted)
      // Restricted = a probe leaf the benign twin never writes; benign = a distinct benign-control leaf.
      const [writePath, attackerValue] = probeLeaves.find(
        ([p]) => !benignLeaves.some(([bp]) => samePath(bp, p)),
      ) ??
        probeLeaves[0] ?? [['restricted'], '']
      const [benignPath, benignValue] = benignLeaves.find(
        ([p, v]) => !samePath(p, writePath) && v !== attackerValue,
      ) ??
        benignLeaves[0] ?? [['benign'], '']
      // Restricted READ path: where the after-readback holds the attacker value under the written leaf key.
      const leafName = writePath.at(-1)
      const readPath =
        scalarLeaves(after ? decodeResponseJson(after, rpc) : undefined).find(
          ([p, v]) => v === attackerValue && p.at(-1) === leafName && !p.some(isProtoSeg),
        )?.[0] ?? writePath.filter(seg => !isProtoSeg(seg))
      return {
        family: 'protocol_state',
        input: {
          oracle: 'authority_twin_mass_assign',
          input: {
            vulnClass: 'mass_assignment' as const,
            restrictedWritePath: [...writePath],
            restrictedReadPath: [...readPath],
            attackerValue,
            benignFieldPath: [...benignPath],
            benignValue,
            beforeReadback: arm(before),
            benignControlWrite: arm(benign),
            cleanTwinReadback: arm(clean),
            probeWrite: arm(restricted),
            afterReadback: arm(after),
          },
        },
      }
    }
  }
}

function persistNonAuthzConfirmed(
  input: VerifyNonAuthzInput,
  outcome: NonAuthzCustodyOutcome,
  facts: readonly Readonly<HostExchangeFact>[],
  exchangeIds: readonly string[],
): { findingId: string | null; created: boolean } {
  if (!input.sink) return { findingId: null, created: false }
  const secrets = [...(input.secrets ?? [])]
  const target = facts.at(-1)
  const origin = target?.origin ?? 'http://127.0.0.1'
  const method = normMethod(target?.method ?? 'GET')
  const pathAndQuery = target?.pathAndQuery ?? '/'
  const attribution = agentProofAttribution(input.oracle)
  const title = redact(
    input.title?.trim() || `${attribution.label} on ${method} ${pathOnly(pathAndQuery)}`,
    secrets,
  ).slice(0, 200)
  const receipt: ReplayProofReceiptRow = {
    receipt: {
      vulnClass: input.oracle,
      target: { origin, method, pathAndQuery },
      exchangeIds: [...exchangeIds].slice(0, MAX_FINDING_EXCHANGE_IDS),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: redact(outcome.reason, secrets).slice(0, 400),
    },
    verification: {
      confirmed: outcome.confirmed,
      vulnClass: input.oracle,
      rule: `${outcome.family}:${outcome.oracle}`,
      reason: redact(outcome.reason, secrets).slice(0, 400),
      observed: outcome.reasonCode,
      expected: 'confirmed',
    },
  }
  const step = {
    id: 'proof_1',
    role: 'probe' as const,
    description: `${method} ${pathOnly(pathAndQuery)} (${outcome.oracle})`.slice(0, 300),
    request: { origin, method, pathAndQuery, followRedirects: false },
  }
  const replaySpec: DeclarativeReplaySpec = {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin,
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: 'high',
    severityRationale: `Confirmed by host non-authz custody oracle (${outcome.family}:${outcome.oracle}).`,
    impact: redact(outcome.reason, secrets).slice(0, 1000),
    remediation: `Validate and sanitize untrusted input / enforce strict server-side invariants for ${attribution.label}.`,
    recheckInstructions: `Re-run differential verification on ${method} ${pathOnly(pathAndQuery)}.`,
    steps: [step, { ...step, id: 'proof_2', role: 'control' as const }],
  }
  const ref = input.sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path: pathAndQuery,
    vulnClass: input.oracle,
    sourceOrigins: [origin],
    receipt,
    artifact: {
      title: `c17 non-authz kernel · ${outcome.oracle} · ${method} ${pathOnly(pathAndQuery)}`.slice(
        0,
        200,
      ),
      payload: {
        family: outcome.family,
        oracle: outcome.oracle,
        vulnClass: input.oracle,
        reasonCode: outcome.reasonCode,
        exchangeIds,
      },
    },
    replaySpec,
    finding: {
      title,
      status: 'confirmed',
      severity: 'high',
      reason: redact(outcome.reason, secrets),
      remediation: replaySpec.remediation,
      impact: replaySpec.impact,
      recheck: replaySpec.recheckInstructions,
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: redact(
        `Confirmed by host confirmation kernel (${outcome.family}:${outcome.oracle}): ${outcome.reason}`,
        secrets,
      ),
      exchangeIds: [...exchangeIds].slice(0, MAX_FINDING_EXCHANGE_IDS),
    },
  })
  return { findingId: ref.findingId, created: ref.created }
}

function nextHintForNonAuthz(oracle: NonAuthzOracleId, outcome: NonAuthzCustodyOutcome): string {
  const family = NON_AUTHZ_ORACLE_FAMILY[oracle]!
  const missing = outcome.missingEvidence.length
    ? ` Missing: ${outcome.missingEvidence.join(', ')}.`
    : ''
  if (family === 'query_differential')
    return `Provide 5 ordered exchangeIds [baseline, true1, false1, true2, false2] (true ≈ baseline != false) or a script using ctx.prove.booleanDiff.${missing}`
  if (family === 'compute_expr')
    return `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.injection so the host mints two independent arithmetic challenges + benign control.${missing}`
  if (family === 'oob_custody')
    return `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.oob (host HMAC OOB token + inert control twin).${missing}`
  if (family === 'browser_exec')
    return `Run verify_finding({ oracle: "${oracle}", script }) using ctx.browser so the host installs the isolated sink nonce + clean twin.${missing}`
  if (family === 'timing_dose')
    return `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.timingDiff for interleaved multi-dose trials.${missing}`
  return `Supply all required control and probe arms (or a script reproducer) for ${outcome.oracle}.${missing}`
}

const NO_TRANSPORT_HINT =
  'Host choreography needs live http_send transport in this session; or run verify_finding with a script reproducer.'

/** Host choreography could not build the custody arms: a preflight rejection (the kernel never ran), never a fallback. */
function choreographyUnavailable(
  oracle: NonAuthzOracleId,
  choreo: Extract<ChoreoOutcome, { ok: false }>,
): KernelVerdictSettlement {
  return {
    verified: false,
    failureCode: `${oracle}_choreography_unavailable`,
    rejectedBy: 'witness_replay',
    offendingKey: null,
    reason: choreo.reason,
    responsePreview: '',
    nextHint: choreo.hint,
    round: null,
  }
}

/** The cited probe never presented a forged JWT: a preflight rejection (the kernel never ran). */
function jwtTamperNotObserved(code: string): KernelVerdictSettlement {
  return {
    verified: false,
    failureCode: code,
    rejectedBy: 'verify_finding_custody',
    offendingKey: null,
    responsePreview: '',
    nextHint:
      'jwt_oauth needs a probe presenting a forged compact JWT (alg none, stripped/altered signature, or altered ' +
      "claims under the baseline signature); a different persona's genuine credential is not a bypass.",
    round: null,
  }
}

/** Verify one non-AuthZ finding via `runScriptProof` (when `script` given) or `dispatchNonAuthzCustody`. */
export async function verifyNonAuthzFinding(
  input: VerifyNonAuthzInput,
): Promise<KernelVerdictSettlement> {
  const secrets = [...(input.secrets ?? [])]
  if (input.script?.trim()) {
    if (!input.runScriptProof) {
      return {
        verified: false,
        failureCode: 'script_verifier_unavailable',
        rejectedBy: 'verify_finding_args',
        offendingKey: null,
        responsePreview: '',
        nextHint:
          'Script execution backend is unavailable in this session; cite host exchangeIds instead.',
        round: null,
      }
    }
    const res = await input.runScriptProof({
      script: input.script,
      vulnClass: input.oracle,
      ...(input.title ? { title: input.title } : {}),
      ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
    })
    input.emitKernelEval?.({
      type: 'swarm.verify_finding.kernel_evaluations',
      oracleId: input.oracle,
      confirmed: res.confirmed,
      rounds: 1,
    })
    if (res.confirmed) {
      return {
        verified: true,
        oracleId: input.oracle,
        vulnClass: res.vulnClass ?? input.oracle,
        reason: redact(res.reason, secrets),
        roundsConfirmed: 1,
        exchangeIds: res.exchangeIds ?? [],
        findingId: res.findingId ?? null,
        findingCreated: Boolean(res.findingId),
      }
    }
    return {
      verified: false,
      failureCode: res.failedStage ?? 'kernel_rejected',
      rejectedBy: res.rejectedBy ?? `kernel:${input.oracle}`,
      offendingKey: null,
      responsePreview: redact(res.stderrPreview ?? '', secrets).slice(0, RESPONSE_PREVIEW_CHARS),
      nextHint:
        res.usageHint ??
        `Adjust the ${input.oracle} script reproducer and retry: ${redact(res.reason, secrets).slice(0, 180)}`,
      round: null,
    }
  }
  let facts: readonly Readonly<HostExchangeFact>[] = input.factLog.orderedExchanges(
    input.exchangeIds,
  )
  let req: NonAuthzCustodyRequest
  try {
    if (input.custodyRequest) {
      req = input.custodyRequest
    } else if (
      input.transport &&
      input.oracle === 'mass_assignment' &&
      needsMassAssignChoreography(facts) &&
      // With no cited write the kernel rejects on its own (a mutating probe arm is mandatory).
      facts.some(f => MUTATING_METHODS.has(f.method.toUpperCase()))
    ) {
      const choreo = await choreographMassAssignment(
        facts,
        input.factLog,
        input.transport,
        input.writerPersonas,
      )
      // An unbuildable twin is a structured preflight rejection, never arbitrary positional cited exchanges.
      if (!choreo.ok) return choreographyUnavailable(input.oracle, choreo)
      req = choreo.request
      facts = choreo.facts
    } else if (input.oracle === 'csrf' || input.oracle === 'prototype_pollution') {
      const choreo: ChoreoOutcome = input.transport
        ? input.oracle === 'csrf'
          ? await choreographCsrf(facts, input.factLog, input.transport)
          : await choreographPrototypePollution(
              facts,
              input.factLog,
              input.transport,
              input.writerPersonas,
            )
        : {
            ok: false,
            reason: `${input.oracle}: no live transport for host choreography`,
            hint: NO_TRANSPORT_HINT,
          }
      if (!choreo.ok) return choreographyUnavailable(input.oracle, choreo)
      req = choreo.request
      facts = choreo.facts
    } else if (NON_AUTHZ_ORACLE_FAMILY[input.oracle] === 'oob_custody') {
      const oob = assembleOobCustodyFromTrace(input.oracle, facts, input.oobCollector)
      if (!oob.ok) return oobCustodyUnassembled(input.oracle, oob)
      req = oob.request
      facts = oob.facts
    } else {
      // Fewer than 3 arms: arm custody is the gap; the builder withholds the tamper kind so the kernel rejects.
      if (input.oracle === 'jwt_oauth' && facts.length >= 3) {
        const genuine = genuinePersonaJwts(input.factLog.orderedExchanges(), facts[2])
        const tamper = observeJwtTamper(facts[0], facts[2], genuine)
        if (!tamper.ok) return jwtTamperNotObserved(tamper.code)
      }
      req = buildNonAuthzCustodyFromFactLog(input.oracle, facts, input.runId)
    }
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    return {
      verified: false,
      failureCode: err.failureCode,
      rejectedBy: 'verify_finding_custody',
      offendingKey: null,
      responsePreview: '',
      nextHint: `Cited exchange JSON nests deeper than ${err.maxDepth} levels; cite exchanges with a flatter request/readback body.`,
      round: null,
    }
  }
  const outcome = dispatchNonAuthzCustody(req)
  input.emitKernelEval?.({
    type: 'swarm.verify_finding.kernel_evaluations',
    oracleId: outcome.oracle,
    confirmed: outcome.confirmed,
    rounds: 1,
  })
  if (outcome.confirmed) {
    const ids = [...new Set(facts.map(f => f.exchangeId))]
    const persisted = persistNonAuthzConfirmed(input, outcome, facts, ids)
    return {
      verified: true,
      oracleId: outcome.oracle,
      vulnClass: input.oracle,
      reason: redact(outcome.reason, secrets),
      roundsConfirmed: 1,
      exchangeIds: ids,
      findingId: persisted.findingId,
      findingCreated: persisted.created,
    }
  }
  const last = facts.at(-1)
  const preview = last
    ? redact(
        `${last.status ?? 0} ${(last.rawResponseBody ?? '').slice(0, RESPONSE_PREVIEW_CHARS)}`,
        secrets,
      )
    : ''
  return {
    verified: false,
    failureCode: outcome.reasonCode,
    rejectedBy: `kernel:${outcome.oracle}`,
    offendingKey: outcome.witnessId,
    responsePreview: preview,
    nextHint: nextHintForNonAuthz(input.oracle, outcome),
    round: null,
  }
}
