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
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  kernelCustodyReceiptRow,
  restrictedFieldSinkSites,
  staticSiteCodeLocations,
} from '../confirmed-finding-copy.ts'
import type { FindingSink } from '../finding-sink.ts'
import { agentProofAttribution } from '../inline/exec-verify.ts'
import {
  dispatchNonAuthzCustody,
  uploadBrowserExecCustodyRequest,
  type NonAuthzCustodyOutcome,
  type NonAuthzCustodyRequest,
  type NonAuthzOracleFamily,
} from '../inline/non-authz-dispatch.ts'
import type { RunUploadBrowserChoreoArgs } from '../inline/upload-browser-choreo.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import {
  CREDENTIAL_HEADERS,
  NonAuthzLeafDepthExceededError,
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
  type HostOobCollectorCustody,
} from './oob-custody-trace-assembly.ts'
import {
  hostCustodyRequestFromFacts,
  NonAuthzHostCustodyMissingError,
} from './non-authz-host-custody.ts'
import {
  queryDifferentialCustodyFromFacts,
  queryDifferentialCustodyHint,
  type QueryDifferentialOracle,
} from './query-differential-host-custody.ts'
import { requireQueryDifferentialCustody } from './query-differential-script-gate.ts'
import { buildMassAssignTraceCustody } from './non-authz-mass-assign-trace.ts'
import {
  rederiveMassPremise,
  writerAuthorityFromPersonas,
  type MassPremiseSources,
} from './non-authz-mass-assign-premise.ts'
import type {
  RestrictedFieldPremise,
  WriterAuthority,
} from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { HostCanaryMintRecord } from '../../kernel/oracles/tenancy-canary.ts'
import {
  fileBoundaryAliasHint,
  nonAuthzFamilyScriptHint,
  nonAuthzOracleOverrideHint,
  normalizeComputeExprAlias,
  normalizeQueryDiffAlias,
} from './non-authz-script-hints.ts'
import { resolveReceiptRule } from '../../oracle-spec.ts'
import { isDecodedWrite } from './non-authz-decoded-op.ts'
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
  /** Host adjudicator path that settled a confirmation (`query_differential` requires its custody kernel). */
  readonly adjudicatorPath?: string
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
  /** Host-verified restricted-field premises (static extractor facts) for the `mass_assignment` premise gate. */
  readonly restrictedFieldPremises?: readonly RestrictedFieldPremise[]
  /** Run tenancy-canary mint ledger (foreign-tenant reference premises). */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** Vault-backed writer authority (defaults to the `writerPersonas` low-privilege classification). */
  readonly writerAuthorityOf?: (principalId: string) => WriterAuthority | null
  /** Live host OOB collector custody (`hostOobCollectorFromBroker`) for Mode A/B `oob_custody` settlement. */
  readonly oobCollector?: HostOobCollectorCustody
  /**
   * Live Playwright upload→render driver (`browser_exec` only): when bound, the host runs the real upload
   * choreography (per-run sink nonce, isolated binding, clean twin) instead of reporting missing custody.
   */
  readonly uploadBrowser?: Omit<RunUploadBrowserChoreoArgs, 'runId' | 'vulnClass'>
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

const ISSUED_JWT_RE = /eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g

/** Signed compact JWTs the server issued in a response body or `Set-Cookie` header (e.g. a login/signup reply). */
function issuedJwts(fact: Readonly<HostExchangeFact>): string[] {
  const cookies = Object.entries(fact.responseHeaders ?? {})
    .filter(([k]) => k.toLowerCase() === 'set-cookie')
    .map(([, v]) => v)
  const text = [fact.rawResponseBody ?? '', ...cookies].join('\n') // bodies are bounded at record time
  return text.match(ISSUED_JWT_RE) ?? []
}

/**
 * Exact compact JWTs that are genuine, never forgeries: presented by persona-bound exchanges other than the probe,
 * or issued by the server in any non-probe exchange's response body / `Set-Cookie` header (login/signup tokens).
 */
export function genuinePersonaJwts(
  facts: readonly Readonly<HostExchangeFact>[],
  probe: Readonly<HostExchangeFact> | undefined,
): Set<string> {
  const out = new Set<string>()
  for (const f of facts) {
    if (f.exchangeId === probe?.exchangeId) continue
    if (!isAnonymousActor(f.actor)) for (const t of presentedJwts(f)) out.add(t.join('.'))
    for (const t of issuedJwts(f)) out.add(t)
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
  factLog?: HostFactLog,
  massSources?: MassPremiseSources,
): NonAuthzCustodyRequest {
  const family = NON_AUTHZ_ORACLE_FAMILY[oracle]!
  switch (family) {
    case 'query_differential':
      // BH14-02: host-minted boolean custody only (never positional worker-cited arms).
      return queryDifferentialCustodyFromFacts(
        oracle as QueryDifferentialOracle,
        facts,
        factLog,
        runId,
      )
    case 'compute_expr':
    case 'timing_dose':
      return hostCustodyRequestFromFacts(family, oracle, facts, runId)
    case 'oob_custody':
      return assembleOobCustodyFromTrace(oracle, facts, undefined, runId).request
    case 'browser_exec':
      return hostCustodyRequestFromFacts(family, oracle, facts, runId)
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
      return buildMassAssignTraceCustody(facts, massSources ?? {})
    }
  }
}

function persistNonAuthzConfirmed(
  input: VerifyNonAuthzInput,
  req: NonAuthzCustodyRequest,
  outcome: NonAuthzCustodyOutcome,
  facts: readonly Readonly<HostExchangeFact>[],
  exchangeIds: readonly string[],
  mutatingTarget?: Readonly<HostExchangeFact>,
): { findingId: string | null; created: boolean } {
  if (!input.sink) return { findingId: null, created: false }
  const secrets = [...(input.secrets ?? [])]
  // Choreographies end on the readback GET; the finding binds to the mutating arm they name explicitly.
  const target = mutatingTarget ?? facts.at(-1)
  const origin = target?.origin ?? 'http://127.0.0.1'
  const method = normMethod(target?.method ?? 'GET')
  const pathAndQuery = target?.pathAndQuery ?? '/'
  const attribution = agentProofAttribution(input.oracle)
  // Mass assignment copy is host-derived (kernel premise kind + writer privilege), never the investigator title.
  const llmTitle = input.oracle === 'mass_assignment' ? '' : input.title?.trim()
  const title = redact(
    llmTitle || `${attribution.label} on ${method} ${pathOnly(pathAndQuery)}`,
    secrets,
  ).slice(0, 200)
  const receipt = kernelCustodyReceiptRow({
    vulnClass: input.oracle,
    target: { origin, method, pathAndQuery },
    exchangeIds: exchangeIds.slice(0, MAX_FINDING_EXCHANGE_IDS),
    confirmed: outcome.confirmed,
    rule: `${outcome.family}:${outcome.oracle}`,
    reason: redact(outcome.reason, secrets).slice(0, 400),
    observed: outcome.reasonCode,
  })
  const replaySpec = buildConfirmedProbeReplaySpec({
    origin,
    method,
    pathAndQuery,
    stepDescription: `${method} ${pathOnly(pathAndQuery)} (${outcome.oracle})`.slice(0, 300),
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: calibratedConfirmedSeverity({ vulnClass: input.oracle, receipt, hostCustody: true }),
    severityRationale: `Confirmed by host non-authz custody oracle (${outcome.family}:${outcome.oracle}).`,
    impact: redact(outcome.reason, secrets).slice(0, 1000),
    remediation: `Validate and sanitize untrusted input / enforce strict server-side invariants for ${attribution.label}.`,
    recheckInstructions: `Re-run differential verification on ${method} ${pathOnly(pathAndQuery)}.`,
  })
  const codeLocations = staticSiteCodeLocations(restrictedFieldSinkSites(req))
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
      severity: replaySpec.severity,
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
      ...(codeLocations.length > 0 ? { codeLocations } : {}),
    },
  })
  return { findingId: ref.findingId, created: ref.created }
}

function nextHintForNonAuthz(oracle: NonAuthzOracleId, outcome: NonAuthzCustodyOutcome): string {
  const missing = outcome.missingEvidence.length
    ? ` Missing: ${outcome.missingEvidence.join(', ')}.`
    : ''
  const base =
    oracle === 'sqli_error'
      ? queryDifferentialCustodyHint('sqli_error', outcome.reasonCode)
      : nonAuthzFamilyScriptHint(NON_AUTHZ_ORACLE_FAMILY[oracle]!, oracle)
  return `${base}${missing}`
}

/** Single-hop label rule (`oracle-spec`) -> non-AuthZ family + the oracle id its hint names (AuthZ rules map to none). */
const RULE_FAMILY: Readonly<Record<string, readonly [NonAuthzOracleFamily, NonAuthzOracleId]>> =
  Object.freeze({
    boolean: ['query_differential', 'sqli_boolean'],
    status_differential: ['query_differential', 'sqli_boolean'],
    timing: ['timing_dose', 'blind_time_sqli'],
    oob: ['oob_custody', 'blind_oob'],
  })

/**
 * Class-aware script usage hint for a non-AuthZ `vulnClass` (exact oracle id, else its registered single-hop label
 * rule). `null` = AuthZ / unknown class: the caller keeps its AuthZ `ctx.prove.*` hint.
 */
export function nonAuthzScriptUsageHint(vulnClass: string | null | undefined): string | null {
  const raw = (vulnClass ?? '').trim().toLowerCase().replaceAll('-', '_').replaceAll(' ', '_')
  const key = normalizeComputeExprAlias(raw) ?? normalizeQueryDiffAlias(raw) ?? raw
  if (!key) return null
  const fileHint = fileBoundaryAliasHint(key)
  if (fileHint) return fileHint
  if (isNonAuthzOracle(key)) return nonAuthzFamilyScriptHint(NON_AUTHZ_ORACLE_FAMILY[key]!, key)
  const { rule } = resolveReceiptRule(key)
  const byRule = Object.hasOwn(RULE_FAMILY, rule) ? RULE_FAMILY[rule] : undefined
  return byRule ? nonAuthzFamilyScriptHint(byRule[0], byRule[1]) : null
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

/**
 * The host recorded no verifiable custody for the cited exchanges: a preflight rejection (the kernel never ran).
 * `query_differential` errors already carry oracle-specific hints (`queryDifferentialCustodyHint`, never auto-relabeling
 * `sqli_error` and never telling Mode A `sqli_boolean` to cite more raw `http_send` rounds).
 */
function hostCustodyMissing(
  oracle: NonAuthzOracleId,
  err: NonAuthzHostCustodyMissingError,
): KernelVerdictSettlement {
  const nextHint =
    NON_AUTHZ_ORACLE_FAMILY[oracle] === 'query_differential'
      ? err.hint
      : (nonAuthzOracleOverrideHint(oracle) ?? err.hint)
  return {
    verified: false,
    failureCode: err.failureCode,
    rejectedBy: 'verify_finding_custody',
    offendingKey: null,
    reason: `${err.message} Missing: ${err.missingEvidence.join(', ')}.`,
    responsePreview: '',
    nextHint,
    round: null,
  }
}

/**
 * Label integrity: a confirmed script proof reports the vulnClass the HOST receipt / persisted finding carries,
 * verbatim (trimmed, lower-cased). The worker-chosen oracle id / vulnClass hint is never a label source, so a
 * generic receipt class (e.g. `oob`) stays generic. `null` (host returned no class) must settle fail-closed.
 */
export function hostScriptProofVulnClass(
  res: Pick<NonAuthzScriptProofResult, 'vulnClass'>,
): string | null {
  const clean = typeof res.vulnClass === 'string' ? res.vulnClass.trim().toLowerCase() : ''
  return clean || null
}

/** Settlement for a script proof the host confirmed without a receipt vulnClass (fail closed, never relabelled). */
export function unlabelledScriptProofRejection(rejectedBy: string): KernelVerdictSettlement {
  return {
    verified: false,
    failureCode: 'receipt_vuln_class_missing',
    rejectedBy,
    offendingKey: null,
    reason:
      'The host confirmed the script proof without a receipt vulnClass; the worker-chosen oracle is never a label source.',
    responsePreview: '',
    nextHint:
      'The host receipt carried no vulnerability class; re-run the script proof so the host receipt labels it.',
    round: null,
  }
}

const massPremiseSourcesOf = (input: VerifyNonAuthzInput): MassPremiseSources => ({
  ...(input.restrictedFieldPremises ? { premises: input.restrictedFieldPremises } : {}),
  ...(input.hostMintLedger ? { mintLedger: input.hostMintLedger } : {}),
  writerAuthorityOf:
    input.writerAuthorityOf ?? writerAuthorityFromPersonas(input.writerPersonas ?? []),
})

/** Caller-supplied mass-assignment premise / authority are stripped and re-derived on the host (R3-05). */
function withHostMassPremise(
  req: NonAuthzCustodyRequest,
  sources: MassPremiseSources,
): NonAuthzCustodyRequest {
  if (req.family !== 'protocol_state' || req.input.oracle !== 'authority_twin_mass_assign')
    return req
  return { ...req, input: { ...req.input, input: rederiveMassPremise(req.input.input, sources) } }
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
    const res = requireQueryDifferentialCustody(
      await input.runScriptProof({
        script: input.script,
        vulnClass: input.oracle,
        ...(input.title ? { title: input.title } : {}),
        ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
      }),
      [NON_AUTHZ_ORACLE_FAMILY[input.oracle]],
    )
    input.emitKernelEval?.({
      type: 'swarm.verify_finding.kernel_evaluations',
      oracleId: input.oracle,
      confirmed: res.confirmed,
      rounds: 1,
    })
    const hostVulnClass = res.confirmed ? hostScriptProofVulnClass(res) : null
    if (res.confirmed && !hostVulnClass)
      return unlabelledScriptProofRejection(`kernel:${input.oracle}`)
    if (res.confirmed && hostVulnClass) {
      return {
        verified: true,
        oracleId: input.oracle,
        vulnClass: hostVulnClass,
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
      reason: redact(res.reason, secrets).slice(0, RESPONSE_PREVIEW_CHARS),
      responsePreview: redact(res.stderrPreview ?? '', secrets).slice(0, RESPONSE_PREVIEW_CHARS),
      nextHint:
        res.usageHint?.trim() ||
        nonAuthzFamilyScriptHint(NON_AUTHZ_ORACLE_FAMILY[input.oracle]!, input.oracle),
      round: null,
    }
  }
  let facts: readonly Readonly<HostExchangeFact>[] = input.factLog.orderedExchanges(
    input.exchangeIds,
  )
  let req: NonAuthzCustodyRequest
  let target: Readonly<HostExchangeFact> | undefined
  const massSources = massPremiseSourcesOf(input)
  try {
    if (input.custodyRequest) {
      req = withHostMassPremise(input.custodyRequest, massSources)
    } else if (
      input.transport &&
      input.oracle === 'mass_assignment' &&
      needsMassAssignChoreography(facts) &&
      // With no cited write the kernel rejects on its own (a mutating probe arm is mandatory).
      facts.some(isDecodedWrite)
    ) {
      const choreo = await choreographMassAssignment(
        facts,
        input.factLog,
        input.transport,
        input.writerPersonas,
        massSources,
      )
      // An unbuildable twin is a structured preflight rejection, never arbitrary positional cited exchanges.
      if (!choreo.ok) return choreographyUnavailable(input.oracle, choreo)
      req = choreo.request
      facts = choreo.facts
      target = choreo.target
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
      target = choreo.target
    } else if (input.oracle.startsWith('xss_') && input.uploadBrowser) {
      // C27 W0D: real upload→render custody replaces the always-missing browser_exec host recorder.
      const choreo = await uploadBrowserExecCustodyRequest({
        ...input.uploadBrowser,
        runId: input.runId ?? input.factLog.runId ?? 'verify_finding',
        vulnClass: input.oracle,
      })
      req = choreo.request
    } else if (NON_AUTHZ_ORACLE_FAMILY[input.oracle] === 'oob_custody') {
      const oob = assembleOobCustodyFromTrace(input.oracle, facts, input.oobCollector, input.runId)
      req = oob.request
      facts = oob.facts
    } else {
      // Fewer than 3 arms: arm custody is the gap; the builder withholds the tamper kind so the kernel rejects.
      if (input.oracle === 'jwt_oauth' && facts.length >= 3) {
        const genuine = genuinePersonaJwts(input.factLog.orderedExchanges(), facts[2])
        const tamper = observeJwtTamper(facts[0], facts[2], genuine)
        if (!tamper.ok) return jwtTamperNotObserved(tamper.code)
      }
      const runId = input.runId ?? input.factLog.runId
      req = buildNonAuthzCustodyFromFactLog(input.oracle, facts, runId, input.factLog, massSources)
    }
  } catch (err) {
    if (err instanceof NonAuthzHostCustodyMissingError) return hostCustodyMissing(input.oracle, err)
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
    const persisted = persistNonAuthzConfirmed(input, req, outcome, facts, ids, target)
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
