/**
 * C17 Phase 2B — THE single unified `verify_finding` verdict tool (AuthZ + all 10 Wave 3 Non-AuthZ oracles). The
 * investigator cites WHAT it observed; the host owns every verification ceremony (canaries, controls, readbacks, fresh
 * entities, AST sibling-guard attestation, non-authz custody dispatch) and the UNTOUCHED kernel (`src/server/kernel/**`) decides:
 *   - AuthZ (`tenancy_canary`, `intra_tenant_rbac_bfla` — default when `oracle` omitted — plus `tenancy_secondary_fk`,
 *     `flow_canary`, `identity_binding`): 2x isolated `replayTraceWithHostCanaries` -> `settleKernelVerdict`, plus
 *     optional on-demand AST `attestSiblingRolePremise`. Multi-step chains cite ordered `attackerSteps` (+ optional
 *     `seals` jsonPaths, e.g. from the REPL's `ctx.seal`); `allowHeaderNames` forwards attested tenant-context
 *     headers; `entitySlot` pins the victim entity when fresh setup slots compete.
 *   - Non-AuthZ (`ssti`, `cmdi`, `code_eval`, `sqli_boolean`, `sqli_error`, `nosqli`, `ssrf`, `xxe`, `blind_oob`, `xss_stored`,
 *     `xss_reflected`, `xss_dom`, `jwt_oauth`, `csrf`, `race_condition`, `mass_assignment`, `prototype_pollution`, `blind_time_sqli`,
 *     `blind_time_cmdi`): `verifyNonAuthzFinding` -> `dispatchNonAuthzCustody` (`non-authz-dispatch.ts`; Mode A/B OOB over
 *     the live host `oobCollector`) or the host `runScriptProof` seam (`prove.*`).
 *   - Host-claim (`step_up_bypass`, `field_scope_rls`, `signed_url_upload_policy`, `anti_abuse_parity`): the host
 *     choreographs (step-up 5-arm factor controls; field-scope canary mint + bracketing masked reads) or attests (AST
 *     signed-URL handler witness; anti-abuse burst completeness) the custody, then `settleHostClaimVerdict`.
 * Four trace modes (a multi-handle citation settles deterministically: B > A > C > D): Mode A `exchangeIds` (verbatim broker-recorded `hostExchangeId`s from this
 * session's `http_send` calls); Mode B `scriptRunId` (the exchanges of a `run_sandbox_script` run in this session);
 * Mode C `reproducer` (a self-contained step list; 0-indexed `{{step0.data[0].id}}` reads the first step's JSON / Flight
 * response); Mode D `script`
 * (a self-contained TS reproducer for `ctx.prove.*` verification; an omitted `oracle` follows the script's own
 * `ctx.prove.*({ vulnClass })` before defaulting to `tenancy_canary`). Rejections are structured and non-fatal
 * (`failureCode`, `rejectedBy`, `offendingKey`, `responsePreview`, `nextHint`).
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, type Static } from '@earendil-works/pi-schema'
import { REPRODUCER_SCHEMA, type ReproducerStep } from '../captured-fork-source.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import {
  operationBoundPremises,
  type HostRestrictedFieldPremise,
} from '../../verify/compiler/non-authz-mass-assign-premise.ts'
import {
  hostScriptProofVulnClass,
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_FAMILY,
  NON_AUTHZ_ORACLE_IDS,
  nonAuthzScriptUsageHint,
  unlabelledScriptProofRejection,
  verifyNonAuthzFinding,
  type NonAuthzScriptProofResult,
} from '../../verify/compiler/non-authz-trace-verify.ts'
import { normalizeQueryDiffAlias } from '../../verify/compiler/non-authz-script-hints.ts'
import { requireQueryDifferentialCustody } from '../../verify/compiler/query-differential-script-gate.ts'
import {
  HOST_CLAIM_ORACLES,
  isHostClaimOracle,
  nextHintFor,
  rejectionReason,
  settleKernelVerdict,
  WITNESS_KERNEL_ORACLES,
  type KernelEvaluationsEvent,
  type VerifyTelemetryCounterEvent,
  type KernelVerdictSettlement,
  type WitnessKernelOracleId,
} from '../../verify/compiler/trace-to-kernel.ts'
import type { ReplayTraceInput } from '../../verify/compiler/trace-witness-plan.ts'
import {
  ANON_PRINCIPAL,
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../../verify/compiler/trace-witness-replayer.ts'
import { bugClassFromVulnClassHint } from '../../verify/adjudicator/transcript-adjudicator.ts'
import type { V11KisSink } from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import type { NonAuthzCustodyRequest } from '../../verify/inline/non-authz-dispatch.ts'
import { personaMetaOf } from './verify-finding-arms.ts'
import {
  ANON_WIRE_PROVENANCE,
  reject,
  verifyHostClaim,
  type VerifyFindingHostClaimDeps,
} from './verify-finding-host-claim.ts'
import {
  resolveHostRolePremises,
  type HostPremisesAttestedEvent,
  type HostPremisesResolvedEvent,
  type VerifyFindingPremiseDeps,
} from './verify-finding-premises.ts'
import type { CamGuardAnchorRejectedEvent } from './verify-finding-cam-anchors.ts'
import { scriptProveVulnClass } from './verify-finding-script-hint.ts'
import { scriptOnlyOracleRoute } from './verify-finding-script-only.ts'
import {
  MISSING_AUTHENTICATION_ORACLE,
  missingAuthHintFromReason,
} from '../../verify/compiler/missing-auth-hints.ts'
import {
  SCRIPT_MODE_D_PROVE_IDIOM,
  type ScriptWitnessFallback,
} from '../../verify/adjudicator/script-proof-adjudication.ts'
import {
  RAW_WIRE_REPLAY_HINT,
  RAW_WIRE_REPLAY_UNSUPPORTED,
  rawWireExchangeCount,
  reproducerTransportFailure,
  type ReproducerFailure,
  witnessFallbackIds,
} from './verify-finding-replay-guards.ts'
import {
  UNIVERSAL_PROVE_SDK_METHODS,
  VERIFY_FINDING_MODE_D_PROVE_GUIDE,
} from '../../verify/script/plain-reproducer-shim.ts'

// kovo-cap: physical:VERIFY_FINDING_REPRODUCER_EGRESS_GUARD — reproducer requests executed per call.
const MAX_REPRODUCER_STEPS = 12
// 0-indexed step refs: `{{step0.id}}`, `{{step_0.data.id}}`, `{{step0.data[0].id}}`, `{{step0[0].id}}`.
const STEP_REF_RE = /\{\{step_?(\d+)((?:\.[A-Za-z0-9_$-]+|\[\d+\])+)\}\}/g
const STEP_REF_SEG_RE = /\.([A-Za-z0-9_$-]+)|\[(\d+)\]/g
/** Any `{{step...}}`-shaped placeholder left after interpolation is malformed (never sent literally). */
const LEFTOVER_STEP_REF_RE = /\{\{\s*steps?[^{}]{0,80}\}\}/i
const FORBIDDEN_REF_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
// kovo-cap: physical:VERIFY_FINDING_REPRODUCER_DIAGNOSTIC — key paths named in one unresolved-ref diagnostic.
const MAX_REF_KEY_PATHS = 12
const SAFE_REF_KEY_RE = /^[A-Za-z0-9_$-]{1,64}$/
const AUTHZ_ORACLE_IDS: ReadonlySet<string> = new Set<string>(WITNESS_KERNEL_ORACLES)
export const ALL_VERIFY_FINDING_ORACLES: readonly string[] = Object.freeze([
  ...AUTHZ_ORACLE_IDS,
  ...HOST_CLAIM_ORACLES,
  ...NON_AUTHZ_ORACLE_IDS,
])
const ALL_ORACLE_SET: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)
/** Witness-replayed AuthZ oracle: the kernel verdict covers the `broken-access-control` cell. */
export const isAuthzVerifyFindingOracle = (oracle: string): boolean => AUTHZ_ORACLE_IDS.has(oracle)

/** Host-minted non-AuthZ oracles settle only from the Mode D script that mints their pair / dose / challenge. */
const HOST_MINTED_SCRIPT_ONLY_NOTE =
  'sqli_boolean, sqli_error, nosqli, blind_time_*, ssti, cmdi, code_eval: Mode D script only via ctx.prove.booleanDiff / ' +
  'timingDiff / injection (omit exchangeIds/scriptRunId/reproducer: any of them beside script drops it).'
/** Byte-stable operating rule rendered in system prompts (`check-seam-reachability.ts` C3a contract). */
export const VERIFY_FINDING_PROMPT_RULE =
  '- Single verdict tool: verify_finding({"exchangeIds":[...]} | {"scriptRunId":"..."} | {"reproducer":[...]} | {"oracle":"...","script":"..."}). ' +
  "Reproducer steps are 0-indexed ({{step0.id}} / {{step0.data[0].id}} read the FIRST step's JSON or Next.js Flight response); prefer exchangeIds for requests already sent via http_send. " +
  'Cite ONE trace mode (several handles settle by precedence scriptRunId > exchangeIds > reproducer > script; AuthZ: tenancy_canary, intra_tenant_rbac_bfla — omit oracle to auto-select; the host auto-resolves verified role premises, ' +
  'handlerRef + siblingRef add AST sibling attestation; also tenancy_secondary_fk, flow_canary, identity_binding. ' +
  'Multi-step chains: attackerSteps (ordered attacker exchange ids, <=4, last = terminal) + optional seals [{exchangeId,jsonPath}] from ctx.seal; allowHeaderNames forwards recorded tenant-context headers; entitySlot pins the victim id slot when ambiguous. ' +
  'Host-claim: step_up_bypass (exchangeIds [stateReadback?, factorCheckedProbe] + factorField + statePath; readback auto-resolved from your earlier reads), ' +
  'field_scope_rls (exchangeIds [privilegedWrite, canonicalRead, alternateRead] + fieldPath), ' +
  'signed_url_upload_policy (exchangeIds [mint] + handlerRef file#symbol), ' +
  'anti_abuse_parity (exchangeIds [...invalidBurst, validControl]). ' +
  'Non-AuthZ: ssti, cmdi, code_eval, sqli_boolean, sqli_error, nosqli, ssrf, xxe, blind_oob, xss_stored, xss_reflected, xss_dom, jwt_oauth, csrf, race_condition, mass_assignment, prototype_pollution, blind_time_sqli, blind_time_cmdi). ' +
  'missing_authentication (CWE-306): script only, omit oracle (Mode D recipe below). ' +
  'Auth takeover / session fixation / invite / reset transitions: script only via ctx.prove.authTakeover; path traversal ' +
  '/ LFI / zip-slip: script only via ctx.prove.fileBoundary. ' +
  `${HOST_MINTED_SCRIPT_ONLY_NOTE} ` +
  'Send plain realistic data: the host mints canaries, controls, readbacks and 2x witness replays itself. A rejection is non-fatal: read failureCode + nextHint.\n' +
  SCRIPT_MODE_D_PROVE_IDIOM +
  VERIFY_FINDING_MODE_D_PROVE_GUIDE

export const VERIFY_FINDING_PI_TOOL = {
  name: 'verify_finding' as const,
  description:
    'Submit an observed AuthZ or non-AuthZ finding for host kernel verification. Cite ONE trace (precedence scriptRunId > exchangeIds > reproducer > script): ' +
    'exchangeIds (verbatim hostExchangeIds from http_send, victim setup first and attacker probe last), scriptRunId ' +
    '(from run_sandbox_script), reproducer (self-contained steps, 0-indexed: {{step0.id}} / {{step0.data[0].id}} reads the FIRST ' +
    "step's JSON or Next.js Flight response; a step {principalId, origin, captureId, patch?, swapEntityId?} forks a " +
    'ctx.captured() frame; prefer exchangeIds for requests already sent via http_send), or script ' +
    `(TS reproducer: host-settled ctx.prove.{${UNIVERSAL_PROVE_SDK_METHODS.join(',')}} + ctx.promoteCapability, ` +
    'every ctx.prove.* arm spec also accepts {captureId, patch?, swapEntityId?}, ' +
    'or ctx.browser / ctx.oast / ctx.race). Oracles: tenancy_canary, ' +
    'intra_tenant_rbac_bfla (auto-selected if omitted; verified role premises auto-resolved; handlerRef + siblingRef add AST sibling attestation), ' +
    'tenancy_secondary_fk, flow_canary, identity_binding (multi-step: attackerSteps ordered ids <=4 + optional seals ' +
    '[{exchangeId,jsonPath}] from ctx.seal; allowHeaderNames for recorded tenant headers; entitySlot pins the victim id), ' +
    'step_up_bypass (factorField + statePath), field_scope_rls (fieldPath), signed_url_upload_policy (handlerRef), anti_abuse_parity, ssti, ' +
    'cmdi, code_eval, sqli_boolean, sqli_error, nosqli, ssrf, xxe, blind_oob, xss_stored, xss_reflected, xss_dom, ' +
    'jwt_oauth, csrf, race_condition, mass_assignment, prototype_pollution, blind_time_sqli, blind_time_cmdi. ' +
    'missing_authentication (CWE-306): script only, omit oracle (anonymous sibling 401/403 guard + ctx.prove.isolation with probePersona: null). ' +
    `${HOST_MINTED_SCRIPT_ONLY_NOTE} ` +
    'Rejections are non-fatal: read failureCode + nextHint.',
  parameters: obj({
    exchangeIds: opt(arr(str())),
    scriptRunId: opt(str()),
    reproducer: opt(REPRODUCER_SCHEMA),
    script: opt(str()),
    terminalExchangeId: opt(str()),
    attackerSteps: opt(arr(str())),
    seals: opt(arr(obj({ exchangeId: str(), jsonPath: str() }))),
    allowHeaderNames: opt(arr(str())),
    entitySlot: opt(str()),
    factorField: opt(str()),
    statePath: opt(str()),
    fieldPath: opt(str()),
    oracle: opt(str()),
    title: opt(str()),
    handlerRef: opt(str()),
    siblingRef: opt(str()),
    timeoutMs: opt(num()),
  }),
} satisfies Tool

/** Tool-call args (reproducer steps may name a `captureId`); `verify_finding` executes capture-resolved args. */
export type VerifyFindingToolArgs = Static<typeof VERIFY_FINDING_PI_TOOL.parameters>
export type VerifyFindingArgs = Omit<VerifyFindingToolArgs, 'reproducer'> & {
  readonly reproducer?: ReproducerStep[]
}

export type { HostPremisesAttestedEvent, HostPremisesResolvedEvent }

/** C25: which handle settled a multi-handle citation (deterministic `scriptRunId` > `exchangeIds` > `reproducer` > `script`). */
export interface TraceModeResolvedEvent {
  readonly type: 'swarm.verify_finding.trace_mode_resolved'
  readonly mode: 'A' | 'B' | 'C' | 'D'
  readonly ignoredModes: readonly ('A' | 'B' | 'C' | 'D')[]
}

export type VerifyFindingSeamEvent =
  | WitnessReplaysExecutedEvent
  | HostPremisesAttestedEvent
  | HostPremisesResolvedEvent
  | CamGuardAnchorRejectedEvent
  | TraceModeResolvedEvent
  | KernelEvaluationsEvent
  | VerifyTelemetryCounterEvent

/** Script proof outcome; a claim-less AuthZ transcript missing only a seed / control carries its signed fact log. */
export type VerifyFindingScriptProofResult = NonAuthzScriptProofResult & {
  readonly witnessFallback?: ScriptWitnessFallback
}
export type VerifyFindingScriptProofRunner = (args: {
  readonly script: string
  /** Explicit routing hint only (`oracle` arg or the script's own `ctx.prove.*({ vulnClass })`); omitted = transcript inference. */
  readonly vulnClass?: string
  readonly title?: string
  readonly timeoutMs?: number
}) => Promise<VerifyFindingScriptProofResult>

export interface VerifyFindingDeps extends VerifyFindingHostClaimDeps {
  /** The session's broker-recorded working log (Mode C reproducer exchanges are recorded here too). */
  readonly factLog: HostFactLog
  readonly runId?: string
  readonly resolveScriptRun?: (scriptRunId: string) => readonly string[] | undefined
  readonly runScriptProof?: VerifyFindingScriptProofRunner
  /** Optional host-constructed non-AuthZ custody request override (never investigator prose). */
  readonly nonAuthzCustodyRequest?: NonAuthzCustodyRequest
  readonly oobCollector?: Parameters<typeof verifyNonAuthzFinding>[0]['oobCollector'] // live host OOB collector custody
  /** Approved target origins (Mode D witness fallback replays only these). */
  readonly allowedOrigins?: readonly string[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Host-verified restricted-field premises for the `mass_assignment` premise gate (static extractor facts). */
  readonly restrictedFieldPremises?: readonly HostRestrictedFieldPremise[] // unbound / unverified ones never bind
  /** Phase-0 live Server Actions threaded into the on-demand policy model (`autoResolvedRolePremises`). */
  readonly runtimeServerActions?: VerifyFindingPremiseDeps['runtimeServerActions']
  /** C32: dynamic RBAC premise ledger, session CAM guard anchors and the run trace counter sink (premise fallback). */
  readonly liveRoleDenialLedger?: VerifyFindingPremiseDeps['liveRoleDenialLedger']
  readonly camGuardAnchors?: VerifyFindingPremiseDeps['camGuardAnchors']
  readonly count?: (metric: string, n?: number) => void
  readonly privilegedPersona?: string
  /** Run persona ledger (observed tenant headers, back-resolved victim tenants) forwarded to witness replay. */
  readonly personaLedger?: ReplayTraceInput['personaLedger']
  /** Observed tenant-context header names forwarded on every witness arm. */
  readonly observedTenantHeaders?: readonly string[]
  /** Plane-1 captured working reads forwarded to witness replay as readback templates (re-executed live). */
  readonly capturedReadTemplates?: ReplayTraceInput['capturedReadTemplates']
  readonly emit?: (event: VerifyFindingSeamEvent) => void
  /** Fresh diagnostic KIS sink per RBAC kernel evaluation (C19 review-lead tap input); never alters a verdict. */
  readonly kisSink?: () => V11KisSink | undefined
}

/**
 * Production (live seam) deps: the run's entity factory, persona ledger, observed tenant headers, captured read
 * templates, personas and allowed origins are REQUIRED (explicit `null` / `[]` when absent) so no live caller can silently drop them.
 */
export type LiveVerifyFindingDeps = VerifyFindingDeps & {
  readonly entityFactory: NonNullable<VerifyFindingDeps['entityFactory']> | null
  readonly personaLedger: NonNullable<VerifyFindingDeps['personaLedger']> | null
  readonly observedTenantHeaders: readonly string[]
  readonly capturedReadTemplates: NonNullable<VerifyFindingDeps['capturedReadTemplates']>
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly allowedOrigins: readonly string[]
  readonly liveRoleDenialLedger: NonNullable<VerifyFindingDeps['liveRoleDenialLedger']>
  readonly camGuardAnchors: NonNullable<VerifyFindingDeps['camGuardAnchors']>
  readonly count: NonNullable<VerifyFindingDeps['count']>
}

export type VerifyFindingOutcome = KernelVerdictSettlement & {
  readonly mode: 'A' | 'B' | 'C' | 'D' | null
}

type RefSegment = string | number
type StepMedia = 'json' | 'flight' | 'non-json' | 'empty'
interface ExecutedStep {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText: string | null
}

/** `.data[0].id` -> `['data', 0, 'id']`; prototype keys fail closed (`null`). */
function refSegments(path: string): RefSegment[] | null {
  const segs: RefSegment[] = []
  for (const m of path.matchAll(STEP_REF_SEG_RE)) {
    if (m[2] !== undefined) segs.push(Number(m[2]))
    else if (FORBIDDEN_REF_KEYS.has(m[1]!)) return null
    else segs.push(m[1]!)
  }
  return segs
}

/** Decode a step response as JSON, else a Next.js Flight (`text/x-component`) Server Action payload. */
function decodeStepBody(step: ExecutedStep | undefined): { media: StepMedia; value: unknown } {
  const raw = step?.bodyText ?? ''
  if (!raw.trim()) return { media: 'empty', value: undefined }
  try {
    return { media: 'json', value: JSON.parse(raw) as unknown }
  } catch {
    const flight = extractNextActionFlightData(step?.headers, raw)
    return flight === undefined
      ? { media: 'non-json', value: undefined }
      : { media: 'flight', value: flight }
  }
}

function walkRef(value: unknown, segs: readonly RefSegment[]): string | undefined {
  let cur = value
  for (const seg of segs) {
    if (cur === null || typeof cur !== 'object') return undefined
    if (typeof seg === 'number' && !Array.isArray(cur)) return undefined
    if (!Object.hasOwn(cur, seg)) return undefined
    cur = (cur as Record<string | number, unknown>)[seg]
  }
  return typeof cur === 'string' || typeof cur === 'number' ? String(cur) : undefined
}

/** Resolve one ref against a step's JSON or Next.js Flight response. */
function jsonField(
  raw: string | null | undefined,
  headers: Readonly<Record<string, string>> | null | undefined,
  segs: readonly RefSegment[],
): string | undefined {
  return walkRef(
    decodeStepBody({ status: 0, headers: headers ?? {}, bodyText: raw ?? null }).value,
    segs,
  )
}

/** Up to {@link MAX_REF_KEY_PATHS} key paths (`data.items[0].id`) — keys only, never response values. */
function keyPathsOf(value: unknown): string[] {
  const out: string[] = []
  const queue: Array<[unknown, string, number]> = [[value, '', 0]]
  while (queue.length > 0 && out.length < MAX_REF_KEY_PATHS) {
    const [node, prefix, depth] = queue.shift()!
    if (node === null || typeof node !== 'object' || depth > 4) continue
    if (Array.isArray(node)) {
      if (node.length > 0) {
        out.push(`${prefix}[0]`)
        queue.push([node[0], `${prefix}[0]`, depth + 1])
      }
      continue
    }
    for (const key of Object.keys(node)) {
      if (!SAFE_REF_KEY_RE.test(key) || FORBIDDEN_REF_KEYS.has(key)) continue
      const p = prefix ? `${prefix}.${key}` : key
      out.push(p)
      queue.push([(node as Record<string, unknown>)[key], p, depth + 1])
      if (out.length >= MAX_REF_KEY_PATHS) break
    }
  }
  return out.slice(0, MAX_REF_KEY_PATHS)
}

const STEP_REF_SYNTAX_HINT =
  'Steps are 0-indexed: {{step0.id}} reads the FIRST step response (JSON or Next.js Flight); index arrays with ' +
  '{{step0.data[0].id}}. Prefer exchangeIds when the requests were already sent via http_send.'

function unresolvedRef(stepIndex: number, token: string, why: string): ReproducerFailure {
  return {
    ok: false,
    failureCode: 'reproducer_step_ref_unresolved',
    detail: `step ${stepIndex}: ${token} unresolved: ${why}`,
    nextHint: `${why} ${STEP_REF_SYNTAX_HINT}`,
  }
}

/** Why a well-formed `{{stepN...}}` ref failed at step `stepIndex` (secret-free: keys, status, media only). */
function explainRef(
  stepIndex: number,
  idx: number,
  segs: RefSegment[] | null,
  executed: readonly ExecutedStep[],
): string {
  if (segs === null) return 'prototype keys (__proto__, constructor, prototype) are refused.'
  if (idx >= stepIndex)
    return stepIndex === 0
      ? 'step 0 cannot reference a step response (no earlier step has run).'
      : `steps are 0-indexed: valid refs here are step0..step${stepIndex - 1}.`
  const { media, value } = decodeStepBody(executed[idx])
  const keys = keyPathsOf(value)
  return (
    `step${idx} (HTTP ${executed[idx]!.status}, ${media}) has no string/number value at that path` +
    (keys.length > 0 ? `; available key paths: ${keys.join(', ')}.` : '.')
  )
}

/** Mode C: execute the reproducer once through the broker transport, recording each step as a working exchange. */
async function recordReproducer(
  steps: readonly ReproducerStep[],
  deps: VerifyFindingDeps,
): Promise<string[] | ReproducerFailure> {
  const ids: string[] = [],
    executed: ExecutedStep[] = []
  for (const [stepIndex, step] of steps.slice(0, MAX_REPRODUCER_STEPS).entries()) {
    const state: { failure: ReproducerFailure | null } = { failure: null }
    const fill = (text: string): string => {
      const out = text.replace(STEP_REF_RE, (token: string, rawIdx: string, path: string) => {
        if (state.failure) return ''
        const idx = Number(rawIdx),
          segs = refSegments(path)
        const prior = executed[idx]
        const v =
          segs && prior && idx < stepIndex
            ? jsonField(prior.bodyText, prior.headers, segs)
            : undefined
        if (v === undefined)
          state.failure = unresolvedRef(
            stepIndex,
            token,
            explainRef(stepIndex, idx, segs, executed),
          )
        return v ?? ''
      })
      const leftover = state.failure ? null : LEFTOVER_STEP_REF_RE.exec(out)
      if (leftover)
        state.failure = unresolvedRef(stepIndex, leftover[0], 'malformed step reference.')
      return out
    }
    const path = fill(step.path),
      body = step.body === undefined ? undefined : fill(step.body)
    // Credential headers are forwarded verbatim (never interpolated from response data).
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(step.headers ?? {}))
      headers[k] = CREDENTIAL_HEADERS.has(k.toLowerCase()) ? v : fill(v)
    if (state.failure) return state.failure
    const principal = step.principalId.trim()
    const persona =
      principal && principal !== ANON_PRINCIPAL && deps.personas.has(principal) ? principal : null
    try {
      const res = await deps.transport({
        origin: step.origin,
        method: step.method.toUpperCase(),
        path,
        headers,
        ...(body !== undefined ? { body } : {}),
        principalId: persona ?? ANON_PRINCIPAL,
      })
      const hasCredHdr = Object.keys(headers).some(k => CREDENTIAL_HEADERS.has(k.toLowerCase()))
      deps.factLog.recordExchange({
        exchangeId: res.exchangeId,
        origin: step.origin,
        method: step.method,
        pathAndQuery: path,
        status: res.status,
        requestHeaders: headers,
        rawRequestBody: body ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor: persona,
        ...(!persona && !hasCredHdr ? { wireCredentialProvenance: ANON_WIRE_PROVENANCE } : {}),
      })
      ids.push(res.exchangeId)
      executed.push({
        status: res.status,
        headers: res.headers ?? {},
        bodyText: res.bodyText ?? null,
      })
    } catch (err) {
      return reproducerTransportFailure(err, stepIndex)
    }
  }
  return ids
}

type TraceMode = 'A' | 'B' | 'C' | 'D'

/** A title / oracle alone is never evidence: name the exact trace handles the caller must add on the retry. */
const MISSING_TRACE_HINT =
  'No trace cited: a title / oracle alone is not evidence. Retry with ONE of: ' +
  'exchangeIds: ["<id1>", "<id2>"] (verbatim hostExchangeIds returned by your prior http_send calls, setup first, probe last), ' +
  'scriptRunId: "<id>" (returned by run_sandbox_script), reproducer: [steps], ' +
  'or script: a TS reproducer that calls the host-settled ctx.prove.* SDK.'

/**
 * C25: deterministic handle precedence `scriptRunId` (B) > `exchangeIds` (A) > `reproducer` (C) > `script` (D). A
 * multi-handle citation settles on the highest-precedence handle (the others are reported in telemetry, never merged);
 * it is never rejected as ambiguous.
 */
async function resolveTrace(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<{ mode: TraceMode; ids: readonly string[]; script?: string } | VerifyFindingOutcome> {
  const cited: TraceMode[] = [
    ...(args.scriptRunId?.trim() ? (['B'] as const) : []),
    ...(args.exchangeIds?.length ? (['A'] as const) : []),
    ...(args.reproducer?.length ? (['C'] as const) : []),
    ...(args.script?.trim() ? (['D'] as const) : []),
  ]
  const mode = cited[0]
  if (!mode) return reject('missing_trace', MISSING_TRACE_HINT)
  if (cited.length > 1)
    deps.emit?.({
      type: 'swarm.verify_finding.trace_mode_resolved',
      mode,
      ignoredModes: cited.slice(1),
    })
  if (mode === 'B') {
    const ids = deps.resolveScriptRun?.(args.scriptRunId!.trim())
    return ids && ids.length > 0
      ? { mode: 'B', ids }
      : reject('trace_not_found', 'Unknown scriptRunId: cite one returned by this session.', 'B')
  }
  if (mode === 'A') return { mode: 'A', ids: args.exchangeIds! }
  if (mode === 'D') return { mode: 'D', ids: [], script: args.script!.trim() }
  const recorded = await recordReproducer(args.reproducer ?? [], deps)
  return Array.isArray(recorded)
    ? { mode: 'C', ids: recorded }
    : {
        ...reject(recorded.failureCode, recorded.nextHint, 'C'),
        reason: rejectionReason(recorded.failureCode, recorded.detail),
      }
}

/** Low-privilege authenticated personas (lowest first) an anonymous authority-twin write may be re-issued under. */
function lowPrivWriterPersonas(
  personas: ReadonlyMap<string, ResolvedPersona>,
): { id: string; originAllowlist: readonly string[]; tenant: string | null }[] {
  return rankPersonasLowestPrivFirst([...personas.entries()], personaMetaOf)
    .filter(r => isDefaultLowPrivPersona(r.cls) && r.item[0] !== ANON_PRINCIPAL)
    .map(({ item: [id, p], cls }) => ({
      id,
      originAllowlist: p.originAllowlist,
      tenant: soleTenant(cls.tenants),
    }))
}

const soleTenant = (tenants: readonly string[]): string | null =>
  tenants.length === 1 ? tenants[0]! : null

/** Vault-classified writer authority for the `mass_assignment` premise gate (never LLM-supplied privilege). */
function vaultWriterAuthority(personas: ReadonlyMap<string, ResolvedPersona>) {
  const ranked = rankPersonasLowestPrivFirst([...personas.entries()], personaMetaOf)
  return (principalId: string) => {
    const hit = ranked.find(r => r.item[0] === principalId && principalId !== ANON_PRINCIPAL)
    if (!hit) return null
    const privilege = isDefaultLowPrivPersona(hit.cls)
      ? ('low_priv' as const)
      : ('elevated' as const)
    return { hostVerified: true, principalId, privilege, tenant: soleTenant(hit.cls.tenants) }
  }
}

/** Every rejection leaves the tool with a non-empty `reason` (exact detail) and an actionable `nextHint`. */
function withRejectionDetail(out: VerifyFindingOutcome): VerifyFindingOutcome {
  if (out.verified) return out
  const nextHint = out.nextHint?.trim() || nextHintFor(out.failureCode)
  const reason = rejectionReason(out.failureCode, out.reason ?? '')
  return { ...out, reason, nextHint }
}

/** Execute one `verify_finding` call: route AuthZ to 2x witness replay or Non-AuthZ to `dispatchNonAuthzCustody`. */
export async function executeVerifyFinding(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<VerifyFindingOutcome> {
  return withRejectionDetail(await dispatchVerifyFinding(args, deps))
}

async function dispatchVerifyFinding(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<VerifyFindingOutcome> {
  const given = args.oracle?.trim()
  const oracle =
    given && !ALL_ORACLE_SET.has(given) ? (normalizeQueryDiffAlias(given) ?? given) : given
  const scriptOnly = oracle ? scriptOnlyOracleRoute(oracle, ALL_ORACLE_SET) : null
  if (scriptOnly) {
    // CWE-306 (anon sibling guard + control/probe pair) and account takeover (host B, N, T, R) settle only via script.
    const trace = await resolveTrace(args, deps)
    if ('verified' in trace) return trace
    if (trace.mode !== 'D') return reject(scriptOnly.failureCode, scriptOnly.recipe, trace.mode)
    return verifyScriptTrace(args, deps, trace.script!, scriptOnly.scriptOracle)
  }
  if (oracle && !ALL_ORACLE_SET.has(oracle))
    return reject(
      'unknown_oracle',
      `oracle must be one of ${ALL_VERIFY_FINDING_ORACLES.join(', ')}, ${MISSING_AUTHENTICATION_ORACLE} (script only) (or omitted).`,
    )
  const trace = await resolveTrace(args, deps)
  if ('verified' in trace) return trace
  if (oracle && isHostClaimOracle(oracle)) {
    if (trace.mode === 'D')
      return reject(
        'host_claim_needs_exchange_trace',
        `${oracle} settles host-recorded exchanges: cite exchangeIds, scriptRunId, or reproducer.`,
        'D',
      )
    return { ...(await verifyHostClaim(oracle, args, deps, trace.ids)), mode: trace.mode }
  }
  if (oracle && isNonAuthzOracle(oracle)) {
    if (trace.mode !== 'D' && !deps.nonAuthzCustodyRequest) {
      if (deps.factLog.orderedExchanges(trace.ids).length === 0)
        return reject(
          'trace_not_found',
          'None of the cited exchanges exist in this session.',
          trace.mode,
        )
    }
    const verdict = await verifyNonAuthzFinding({
      oracle,
      factLog: deps.factLog,
      exchangeIds: trace.ids,
      ...(trace.script ? { script: trace.script } : {}),
      ...(args.title ? { title: args.title } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
      ...(deps.runId ? { runId: deps.runId } : {}),
      ...(deps.nonAuthzCustodyRequest ? { custodyRequest: deps.nonAuthzCustodyRequest } : {}),
      ...(deps.oobCollector ? { oobCollector: deps.oobCollector } : {}),
      transport: deps.transport,
      writerPersonas: lowPrivWriterPersonas(deps.personas),
      writerAuthorityOf: vaultWriterAuthority(deps.personas),
      restrictedFieldPremises: operationBoundPremises(deps.restrictedFieldPremises),
      ...(deps.runScriptProof ? { runScriptProof: deps.runScriptProof } : {}),
      ...(deps.sink ? { sink: deps.sink } : {}),
      ...(deps.secrets ? { secrets: deps.secrets } : {}),
      ...(deps.emit ? { emitKernelEval: ev => deps.emit?.(ev) } : {}),
    })
    return { ...verdict, mode: trace.mode }
  }
  if (trace.mode === 'D') return verifyScriptTrace(args, deps, trace.script!, oracle)
  if (deps.factLog.orderedExchanges(trace.ids).length === 0)
    return reject(
      'trace_not_found',
      'None of the cited exchanges exist in this session.',
      trace.mode,
    )
  // Raw-wire (prove.fileBoundary) exchanges cannot be re-sent through ordinary transport: fail closed, never replay.
  if (rawWireExchangeCount(deps.factLog, trace.ids) > 0)
    return reject(RAW_WIRE_REPLAY_UNSUPPORTED, RAW_WIRE_REPLAY_HINT, trace.mode)
  return settleWitnessReplay(args, deps, deps.factLog, trace.ids, trace.mode, oracle)
}

/** AuthZ witness replay (2x isolated rounds, factory-seeded victims) settled by the untouched kernel. */
async function settleWitnessReplay(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  sourceLog: HostFactLog,
  ids: readonly string[],
  mode: TraceMode,
  oracle: string | undefined,
  taintLogs: readonly HostFactLog[] = [],
): Promise<VerifyFindingOutcome> {
  const replay = await replayTraceWithHostCanaries({
    sourceLog,
    ...(taintLogs.length > 0 ? { taintLogs } : {}),
    exchangeIds: ids,
    personas: deps.personas,
    transport: deps.transport,
    ...(args.terminalExchangeId ? { terminalExchangeId: args.terminalExchangeId } : {}),
    ...(args.attackerSteps?.length ? { attackerSteps: args.attackerSteps } : {}),
    ...(args.seals?.length ? { seals: args.seals } : {}),
    ...(args.allowHeaderNames?.length ? { allowHeaderNames: args.allowHeaderNames } : {}),
    ...(deps.observedTenantHeaders?.length
      ? { observedTenantHeaders: deps.observedTenantHeaders }
      : {}),
    ...(deps.personaLedger ? { personaLedger: deps.personaLedger } : {}),
    ...(deps.entityFactory ? { entityFactory: deps.entityFactory } : {}),
    ...(deps.capturedReadTemplates ? { capturedReadTemplates: deps.capturedReadTemplates } : {}),
    ...(args.entitySlot?.trim() ? { entitySlot: args.entitySlot.trim() } : {}),
    ...(deps.privilegedPersona ? { privilegedPersona: deps.privilegedPersona } : {}),
    ...(oracle ? { oracle } : {}),
    ...(deps.emit
      ? { emit: ev => deps.emit?.(ev), emitTelemetryCounter: ev => deps.emit?.(ev) }
      : {}),
  })
  const resolved = replay.ok
    ? resolveHostRolePremises(args, deps, replay, oracle)
    : { premises: deps.hostRolePremises ?? [] }
  const hostRolePremises = resolved.premises
  const verdict = settleKernelVerdict({
    replay,
    personas: deps.personas,
    ...(oracle ? { oracle: oracle as WitnessKernelOracleId } : {}),
    ...(hostRolePremises.length > 0 ? { hostRolePremises } : {}),
    ...(resolved.routerSiblingGuard ? { routerSiblingGuard: resolved.routerSiblingGuard } : {}),
    ...(deps.sink ? { sink: deps.sink } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ...(deps.emit ? { emit: ev => deps.emit?.(ev) } : {}),
    ...(deps.kisSink ? { kisSink: deps.kisSink } : {}),
  })
  return { ...verdict, mode }
}

/**
 * Mode D AuthZ script: the host `runScriptProof` seam settles `ctx.prove.*`. A claim-less transcript rejected ONLY for a
 * missing seed / control exchange is not returned as `claims_missing`: its HMAC-signed host fact log is handed to the
 * same 2x witness replay (factory-seeded victims, host controls) and the untouched kernel decides.
 */
async function verifyScriptTrace(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  script: string,
  oracle: string | undefined,
): Promise<VerifyFindingOutcome> {
  if (!deps.runScriptProof)
    return reject(
      'script_verifier_unavailable',
      'Cite exchangeIds, scriptRunId, or reproducer for AuthZ verification (or pass a non-AuthZ oracle with script).',
      'D',
    )
  // Never fabricate a class: an unlabelled script reaches the adjudicator hint-less so transcript inference (anon / OOB /
  // race / tenancy) picks the oracle; `'script'` is the telemetry label only.
  const explicitHint = oracle ?? scriptProveVulnClass(script)
  const hint = explicitHint ?? 'script'
  const raw = await deps.runScriptProof({
    script,
    ...(explicitHint ? { vulnClass: explicitHint } : {}),
    ...(args.title ? { title: args.title } : {}),
    ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
  })
  // A query_differential class (routing hint or host-confirmed class) confirms only from its host custody kernel.
  const familyOf = (c: string | undefined): string | undefined => {
    const key = c?.trim().toLowerCase() ?? ''
    return isNonAuthzOracle(key) ? NON_AUTHZ_ORACLE_FAMILY[key] : undefined
  }
  const families = [familyOf(explicitHint), familyOf(raw.vulnClass)]
  const res = requireQueryDifferentialCustody(raw, families)
  deps.emit?.({
    type: 'swarm.verify_finding.kernel_evaluations',
    oracleId: hint,
    confirmed: res.confirmed,
    rounds: 1,
  })
  const fallback = res.confirmed
    ? undefined
    : witnessFallbackIds(res.witnessFallback, {
        allowedOrigins: deps.allowedOrigins,
        script,
        oracleArg: args.oracle?.trim(),
        nonAuthzFamily: families.find(Boolean),
      })
  if (fallback) {
    const authzOracle = oracle && isAuthzVerifyFindingOracle(oracle) ? oracle : undefined
    // The fresh transcript log misses invites the session sent earlier: scan the run log for tenant poisoning too.
    const taint = fallback.factLog === deps.factLog ? [] : [deps.factLog]
    return settleWitnessReplay(args, deps, fallback.factLog, fallback.ids, 'D', authzOracle, taint)
  }
  const hostVulnClass = res.confirmed ? hostScriptProofVulnClass(res) : null
  if (res.confirmed && !hostVulnClass)
    return { ...unlabelledScriptProofRejection('kernel:script'), mode: 'D' }
  return res.confirmed && hostVulnClass
    ? {
        verified: true,
        oracleId: explicitHint ?? hostScriptOracleLabel(hostVulnClass),
        vulnClass: hostVulnClass,
        reason: res.reason,
        roundsConfirmed: 1,
        exchangeIds: res.exchangeIds ?? [],
        findingId: res.findingId ?? null,
        findingCreated: Boolean(res.findingId),
        mode: 'D',
      }
    : {
        verified: false,
        failureCode: res.failedStage ?? 'kernel_rejected',
        rejectedBy: res.rejectedBy ?? 'kernel:script',
        offendingKey: null,
        reason: rejectionReason(res.failedStage ?? 'kernel_rejected', res.reason),
        responsePreview: res.stderrPreview ?? '',
        nextHint:
          missingAuthHintFromReason(res.reason) ??
          (res.usageHint?.trim() ||
            nonAuthzScriptUsageHint(explicitHint) ||
            nextHintFor(res.failedStage ?? 'kernel_rejected')),
        round: null,
        mode: 'D',
      }
}

/** Unlabelled Mode D confirmation: oracle label from the HOST-stamped vulnClass (tenancy / RBAC keep their kernel ids). */
function hostScriptOracleLabel(hostVulnClass: string): string {
  const bugClass = bugClassFromVulnClassHint(hostVulnClass)
  return bugClass === 'authz_tenancy'
    ? 'tenancy_canary'
    : bugClass === 'authz_rbac'
      ? 'intra_tenant_rbac_bfla'
      : hostVulnClass
}
