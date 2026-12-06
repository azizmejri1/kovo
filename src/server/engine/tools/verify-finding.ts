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
 * Four mutually exclusive trace modes: Mode A `exchangeIds` (verbatim broker-recorded `hostExchangeId`s from this
 * session's `http_send` calls); Mode B `scriptRunId` (the exchanges of a `run_sandbox_script` run in this session);
 * Mode C `reproducer` (a self-contained step list; `{{stepN.field}}` reads step N's JSON response); Mode D `script`
 * (a self-contained TS reproducer for `ctx.prove.*` verification; an omitted `oracle` follows the script's own
 * `ctx.prove.*({ vulnClass })` before defaulting to `tenancy_canary`). Rejections are structured and non-fatal
 * (`failureCode`, `rejectedBy`, `offendingKey`, `responsePreview`, `nextHint`).
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, type Static } from '@earendil-works/pi-schema'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { attestSiblingRolePremise } from '../../discovery/audit/sibling-role-attestation.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import {
  classifyPersonaMetadata,
  isDefaultLowPrivPersona,
  rankPersonasLowestPrivFirst,
} from '../../persona-privilege.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_IDS,
  verifyNonAuthzFinding,
  type NonAuthzScriptProofRunner,
} from '../../verify/compiler/non-authz-trace-verify.ts'
import {
  createHostFactLog,
  extractPrimaryId,
  HOST_CLAIM_ORACLES,
  injectFieldCanary,
  isHostClaimOracle,
  mutateJsonPath,
  nextHintFor,
  rejectionReason,
  settleHostClaimVerdict,
  settleKernelVerdict,
  WITNESS_KERNEL_ORACLES,
  type HostClaimCustody,
  type HostClaimOracleId,
  type KernelEvaluationsEvent,
  type RouterSiblingGuard,
  type VerifyTelemetryCounterEvent,
  type KernelVerdictRejected,
  type KernelVerdictSettlement,
  type WitnessKernelOracleId,
} from '../../verify/compiler/trace-to-kernel.ts'
import {
  ANON_PRINCIPAL,
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../../verify/compiler/trace-witness-replayer.ts'
import type { V11KisSink } from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import type { FindingSink } from '../../verify/finding-sink.ts'
import { mintTenancyCanaryIntoLedger } from '../../verify/inline/live-tenancy-verifier.ts'
import {
  attestSignedUrlHandler,
  signedUrlUploadPolicyCustodyRequest,
  stepUpBypassCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../../verify/inline/non-authz-dispatch.ts'
import { shapeStepUpProbeVariants } from '../../verify/inline/step-up-shaping.ts'
import {
  credentialFingerprint,
  decodedStateValue,
  personaMetaOf,
  pickFieldScopePersonas,
} from './verify-finding-arms.ts'
import { scriptProveVulnClass } from './verify-finding-script-hint.ts'
import { SCRIPT_MODE_D_PROVE_IDIOM } from '../../verify/adjudicator/script-proof-adjudication.ts'
import type { LiveChoreographTransport } from '../../verify/inline/verify-auto-choreograph.ts'
import {
  UNIVERSAL_PROVE_SDK_METHODS,
  VERIFY_FINDING_MODE_D_PROVE_GUIDE,
} from '../../verify/script/plain-reproducer-shim.ts'

// kovo-cap: physical:VERIFY_FINDING_REPRODUCER_EGRESS_GUARD — reproducer requests executed per call.
const MAX_REPRODUCER_STEPS = 12
const STEP_REF_RE = /\{\{step(\d+)\.([A-Za-z0-9_.]+)\}\}/g
const AUTHZ_ORACLE_IDS: ReadonlySet<string> = new Set<string>(WITNESS_KERNEL_ORACLES)
export const ALL_VERIFY_FINDING_ORACLES: readonly string[] = Object.freeze([
  ...AUTHZ_ORACLE_IDS,
  ...HOST_CLAIM_ORACLES,
  ...NON_AUTHZ_ORACLE_IDS,
])
const ALL_ORACLE_SET: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)
/** Witness-replayed AuthZ oracle: the kernel verdict covers the `broken-access-control` cell. */
export const isAuthzVerifyFindingOracle = (oracle: string): boolean => AUTHZ_ORACLE_IDS.has(oracle)

/** Byte-stable operating rule rendered in system prompts (`check-seam-reachability.ts` C3a contract). */
export const VERIFY_FINDING_PROMPT_RULE =
  '- Single verdict tool: verify_finding({"exchangeIds":[...]} | {"scriptRunId":"..."} | {"reproducer":[...]} | {"oracle":"...","script":"..."}). ' +
  'Cite EXACTLY ONE trace mode (AuthZ: tenancy_canary, intra_tenant_rbac_bfla — omit oracle to auto-select; pass handlerRef + siblingRef for AST role-guard attestation; also tenancy_secondary_fk, flow_canary, identity_binding. ' +
  'Multi-step chains: attackerSteps (ordered attacker exchange ids, <=4, last = terminal) + optional seals [{exchangeId,jsonPath}] from ctx.seal; allowHeaderNames forwards recorded tenant-context headers; entitySlot pins the victim id slot when ambiguous. ' +
  'Host-claim: step_up_bypass (exchangeIds [stateReadback, factorCheckedProbe] + factorField + statePath), ' +
  'field_scope_rls (exchangeIds [privilegedWrite, canonicalRead, alternateRead] + fieldPath), ' +
  'signed_url_upload_policy (exchangeIds [mint] + handlerRef file#symbol), ' +
  'anti_abuse_parity (exchangeIds [...invalidBurst, validControl]). ' +
  'Non-AuthZ: ssti, cmdi, code_eval, sqli_boolean, sqli_error, nosqli, ssrf, xxe, blind_oob, xss_stored, xss_reflected, xss_dom, jwt_oauth, csrf, race_condition, mass_assignment, prototype_pollution, blind_time_sqli, blind_time_cmdi). ' +
  'Send plain realistic data: the host mints canaries, controls, readbacks and 2x witness replays itself. A rejection is non-fatal: read failureCode + nextHint.\n' +
  SCRIPT_MODE_D_PROVE_IDIOM +
  VERIFY_FINDING_MODE_D_PROVE_GUIDE

export const VERIFY_FINDING_PI_TOOL = {
  name: 'verify_finding' as const,
  description:
    'Submit an observed AuthZ or non-AuthZ finding for host kernel verification. Cite EXACTLY ONE trace: ' +
    'exchangeIds (verbatim hostExchangeIds from http_send, victim setup first and attacker probe last), scriptRunId ' +
    '(from run_sandbox_script), reproducer (self-contained steps; {{stepN.field}} reads step N JSON), or script ' +
    `(TS reproducer: host-settled ctx.prove.{${UNIVERSAL_PROVE_SDK_METHODS.join(',')}} + ctx.promoteCapability, ` +
    'or ctx.browser / ctx.oast / ctx.race). Oracles: tenancy_canary, ' +
    'intra_tenant_rbac_bfla (auto-selected if omitted; pass handlerRef + siblingRef for AST role attestation), ' +
    'tenancy_secondary_fk, flow_canary, identity_binding (multi-step: attackerSteps ordered ids <=4 + optional seals ' +
    '[{exchangeId,jsonPath}] from ctx.seal; allowHeaderNames for recorded tenant headers; entitySlot pins the victim id), ' +
    'step_up_bypass (factorField + statePath), field_scope_rls (fieldPath), signed_url_upload_policy (handlerRef), anti_abuse_parity, ssti, ' +
    'cmdi, code_eval, sqli_boolean, sqli_error, nosqli, ssrf, xxe, blind_oob, xss_stored, xss_reflected, xss_dom, ' +
    'jwt_oauth, csrf, race_condition, mass_assignment, prototype_pollution, blind_time_sqli, blind_time_cmdi. ' +
    'Rejections are non-fatal: read failureCode + nextHint.',
  parameters: obj({
    exchangeIds: opt(arr(str())),
    scriptRunId: opt(str()),
    reproducer: opt(
      arr(
        obj({
          principalId: str(),
          origin: str(),
          method: str(),
          path: str(),
          headers: opt(map(str())),
          body: opt(str()),
        }),
      ),
    ),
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

export type VerifyFindingArgs = Static<typeof VERIFY_FINDING_PI_TOOL.parameters>
type ReproducerStep = NonNullable<VerifyFindingArgs['reproducer']>[number]

export interface HostPremisesAttestedEvent {
  readonly type: 'swarm.verify_finding.host_premises_attested'
  readonly handlerRef: string
  readonly siblingRef: string
  readonly attested: boolean
  readonly kernelBindable: boolean
}

export type VerifyFindingSeamEvent =
  | WitnessReplaysExecutedEvent
  | HostPremisesAttestedEvent
  | KernelEvaluationsEvent
  | VerifyTelemetryCounterEvent

export interface VerifyFindingDeps {
  /** The session's broker-recorded working log (Mode C reproducer exchanges are recorded here too). */
  readonly factLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly transport: LiveChoreographTransport
  readonly runId?: string
  readonly repoRoot?: string | null
  readonly resolveScriptRun?: (scriptRunId: string) => readonly string[] | undefined
  readonly runScriptProof?: NonAuthzScriptProofRunner
  /** Optional host-constructed non-AuthZ custody request override (never investigator prose). */
  readonly nonAuthzCustodyRequest?: NonAuthzCustodyRequest
  readonly oobCollector?: Parameters<typeof verifyNonAuthzFinding>[0]['oobCollector'] // live host OOB collector custody
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly privilegedPersona?: string
  readonly emit?: (event: VerifyFindingSeamEvent) => void
  /** Fresh diagnostic KIS sink per RBAC kernel evaluation (C19 review-lead tap input); never alters a verdict. */
  readonly kisSink?: () => V11KisSink | undefined
}

export type VerifyFindingOutcome = KernelVerdictSettlement & {
  readonly mode: 'A' | 'B' | 'C' | 'D' | null
}

const reject = (
  failureCode: string,
  nextHint: string,
  mode: VerifyFindingOutcome['mode'] = null,
): KernelVerdictRejected & { mode: VerifyFindingOutcome['mode'] } => ({
  verified: false,
  failureCode,
  rejectedBy: 'verify_finding_args',
  offendingKey: null,
  reason: rejectionReason(failureCode, nextHint),
  responsePreview: '',
  nextHint,
  round: null,
  mode,
})

function jsonField(raw: string | null | undefined, dotted: string): string | undefined {
  let cur: unknown
  try {
    cur = JSON.parse(raw ?? '')
  } catch {
    return undefined
  }
  for (const key of dotted.split('.')) {
    if (cur === null || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[key]
  }
  return typeof cur === 'string' || typeof cur === 'number' ? String(cur) : undefined
}

/** Mode C: execute the reproducer once through the broker transport, recording each step as a working exchange. */
async function recordReproducer(
  steps: readonly ReproducerStep[],
  deps: VerifyFindingDeps,
): Promise<string[] | string> {
  const ids: string[] = [],
    bodies: Array<string | null> = []
  const fill = (text: string): string | null => {
    let missing = false
    const out = text.replace(STEP_REF_RE, (_m, idx: string, path: string) => {
      const v = jsonField(bodies[Number(idx)], path)
      if (v === undefined) missing = true
      return v ?? ''
    })
    return missing ? null : out
  }
  for (const step of steps.slice(0, MAX_REPRODUCER_STEPS)) {
    const path = fill(step.path),
      body = step.body === undefined ? undefined : fill(step.body)
    if (path === null || body === null) return 'reproducer_step_ref_unresolved'
    const principal = step.principalId.trim()
    const persona =
      principal && principal !== ANON_PRINCIPAL && deps.personas.has(principal) ? principal : null
    const headers = { ...(step.headers ?? {}) }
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
      bodies.push(res.bodyText ?? null)
    } catch {
      return 'transport_error'
    }
  }
  return ids
}

async function resolveTrace(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<
  { mode: 'A' | 'B' | 'C' | 'D'; ids: readonly string[]; script?: string } | VerifyFindingOutcome
> {
  const modes = [
    args.exchangeIds?.length ? 'A' : null,
    args.scriptRunId?.trim() ? 'B' : null,
    args.reproducer?.length ? 'C' : null,
    args.script?.trim() ? 'D' : null,
  ].filter(Boolean)
  if (modes.length === 0)
    return reject('missing_trace', 'Cite exchangeIds, scriptRunId, reproducer, or script.')
  if (modes.length > 1)
    return reject(
      'ambiguous_trace_mode',
      'Cite exactly ONE of exchangeIds, scriptRunId, reproducer, or script.',
    )
  if (args.exchangeIds?.length) return { mode: 'A', ids: args.exchangeIds }
  if (args.scriptRunId?.trim()) {
    const ids = deps.resolveScriptRun?.(args.scriptRunId.trim())
    return ids && ids.length > 0
      ? { mode: 'B', ids }
      : reject('trace_not_found', 'Unknown scriptRunId: cite one returned by this session.', 'B')
  }
  if (args.script?.trim()) return { mode: 'D', ids: [], script: args.script.trim() }
  const recorded = await recordReproducer(args.reproducer ?? [], deps)
  return typeof recorded === 'string'
    ? reject(
        recorded,
        'Fix the reproducer: every {{stepN.field}} must name a JSON field of an earlier step response.',
        'C',
      )
    : { mode: 'C', ids: recorded }
}

/** C17-E7: on-demand host AST sibling-guard attestation (adds ONLY kernel-bindable premises). */
function resolveHostRolePremises(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  operationKey: string,
): { premises: readonly IntraTenantRolePremise[]; routerSiblingGuard?: RouterSiblingGuard } {
  const base = [...(deps.hostRolePremises ?? [])]
  const handlerRef = args.handlerRef?.trim(),
    siblingRef = args.siblingRef?.trim()
  if (!deps.repoRoot || !handlerRef || !siblingRef) return { premises: base }
  const res = attestSiblingRolePremise(deps.repoRoot, handlerRef, siblingRef, { operationKey })
  // C21: an attested same-file / router-directory admin sibling guard binds per round as a `tenant_resource_admin`
  // lattice premise (the kernel re-validates rank, non-self subject and router prefix on every replayed probe).
  const p = res.attested ? res.premise : null
  const routerSiblingGuard: RouterSiblingGuard | undefined =
    p?.kind === 'whitebox_guard'
      ? {
          file: p.file,
          line: p.line,
          symbol: p.symbol,
          guardPattern: p.guardPattern,
          requiredRole: p.requiredRole,
        }
      : undefined
  deps.emit?.({
    type: 'swarm.verify_finding.host_premises_attested',
    handlerRef,
    siblingRef,
    attested: res.attested,
    kernelBindable: res.attested ? res.kernelBindable || routerSiblingGuard !== undefined : false,
  })
  if (res.attested && res.kernelBindable) base.push(res.premise as IntraTenantRolePremise)
  return { premises: base, ...(routerSiblingGuard ? { routerSiblingGuard } : {}) }
}

/** Low-privilege authenticated personas (lowest first) an anonymous authority-twin write may be re-issued under. */
function lowPrivWriterPersonas(
  personas: ReadonlyMap<string, ResolvedPersona>,
): { id: string; originAllowlist: readonly string[] }[] {
  return rankPersonasLowestPrivFirst([...personas.entries()], personaMetaOf)
    .filter(r => isDefaultLowPrivPersona(r.cls) && r.item[0] !== ANON_PRINCIPAL)
    .map(({ item: [id, p] }) => ({ id, originAllowlist: p.originAllowlist }))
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
  const oracle = args.oracle?.trim()
  if (oracle && !ALL_ORACLE_SET.has(oracle))
    return reject(
      'unknown_oracle',
      `oracle must be one of ${ALL_VERIFY_FINDING_ORACLES.join(', ')} (or omitted).`,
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
      ...(deps.runScriptProof ? { runScriptProof: deps.runScriptProof } : {}),
      ...(deps.sink ? { sink: deps.sink } : {}),
      ...(deps.secrets ? { secrets: deps.secrets } : {}),
      ...(deps.emit ? { emitKernelEval: ev => deps.emit?.(ev) } : {}),
    })
    return { ...verdict, mode: trace.mode }
  }
  if (trace.mode === 'D') {
    if (!deps.runScriptProof)
      return reject(
        'script_verifier_unavailable',
        'Cite exchangeIds, scriptRunId, or reproducer for AuthZ verification (or pass a non-AuthZ oracle with script).',
        'D',
      )
    const hint = oracle ?? scriptProveVulnClass(trace.script!) ?? 'tenancy_canary'
    const res = await deps.runScriptProof({
      script: trace.script!,
      vulnClass: hint,
      ...(args.title ? { title: args.title } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
    })
    deps.emit?.({
      type: 'swarm.verify_finding.kernel_evaluations',
      oracleId: hint,
      confirmed: res.confirmed,
      rounds: 1,
    })
    return res.confirmed
      ? {
          verified: true,
          oracleId: hint,
          vulnClass: res.vulnClass ?? hint,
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
          nextHint: res.usageHint?.trim() || nextHintFor(res.failedStage ?? 'kernel_rejected'),
          round: null,
          mode: 'D',
        }
  }
  if (deps.factLog.orderedExchanges(trace.ids).length === 0)
    return reject(
      'trace_not_found',
      'None of the cited exchanges exist in this session.',
      trace.mode,
    )
  const replay = await replayTraceWithHostCanaries({
    sourceLog: deps.factLog,
    exchangeIds: trace.ids,
    personas: deps.personas,
    transport: deps.transport,
    ...(args.terminalExchangeId ? { terminalExchangeId: args.terminalExchangeId } : {}),
    ...(args.attackerSteps?.length ? { attackerSteps: args.attackerSteps } : {}),
    ...(args.seals?.length ? { seals: args.seals } : {}),
    ...(args.allowHeaderNames?.length ? { allowHeaderNames: args.allowHeaderNames } : {}),
    ...(args.entitySlot?.trim() ? { entitySlot: args.entitySlot.trim() } : {}),
    ...(deps.privilegedPersona ? { privilegedPersona: deps.privilegedPersona } : {}),
    ...(oracle ? { oracle } : {}),
    ...(deps.emit ? { emit: ev => deps.emit?.(ev) } : {}),
  })
  const resolved = replay.ok
    ? resolveHostRolePremises(args, deps, replay.operationKey)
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
  return { ...verdict, mode: trace.mode }
}

// ===== C21 host-claim choreography (`step_up_bypass`, `field_scope_rls`, `signed_url_upload_policy`, `anti_abuse_parity`) =====

const SAFE_HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const ANON_WIRE_PROVENANCE = {
  authenticated: false,
  source: 'none' as const,
  sources: [] as [],
  personaHandle: null,
  session: null,
  headerNames: [] as string[],
  cookieNames: [] as string[],
  vaultCookieNames: [] as string[],
  jarCookieNames: [] as string[],
  vaultHeaderNames: [] as string[],
  callerAuthHeaderNames: [] as string[],
  authMutated: false,
}

const stripHdrs = (h: Readonly<Record<string, string>>, credsOnly = false) =>
  Object.fromEntries(
    Object.entries(h).filter(
      ([k]) => !(credsOnly ? CREDENTIAL_HEADERS : BROKER_OWNED_HEADERS).has(k.trim().toLowerCase()),
    ),
  )

const rebindId = (s: string | null, a: string | null, b: string | null) =>
  s && a && b && a !== b ? s.split(a).join(b) : s

async function sendArm(
  log: HostFactLog,
  deps: VerifyFindingDeps,
  fact: Readonly<HostExchangeFact>,
  persona: string | null,
  o?: { path?: string; headers?: Record<string, string>; body?: string; credsOnly?: boolean },
): Promise<Readonly<HostExchangeFact> | null> {
  const method = fact.method.toUpperCase(),
    path = o?.path ?? fact.pathAndQuery
  const headers = o?.headers ?? stripHdrs(fact.requestHeaders, o?.credsOnly)
  const body = o && 'body' in o ? o.body : (fact.rawRequestBody ?? undefined)
  const p = persona ? deps.personas.get(persona) : undefined
  try {
    const res = await deps.transport({
      origin: fact.origin,
      method,
      path,
      headers,
      ...(body !== undefined ? { body } : {}),
      principalId: persona ?? ANON_PRINCIPAL,
    })
    const fp = credentialFingerprint(persona, deps.personas)
    return log.recordExchange({
      exchangeId: res.exchangeId,
      origin: fact.origin,
      method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: fp ? { ...headers, authorization: `Bearer host-fp-${fp}` } : { ...headers },
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: persona,
      actorTenant: p?.tenantRef ?? null,
      actorPrivilege: p?.privilege ?? null,
    })
  } catch {
    return null
  }
}

const settleHost = (
  deps: VerifyFindingDeps,
  args: VerifyFindingArgs,
  custody: HostClaimCustody,
  factLog: HostFactLog,
  targetExchangeId: string,
  exchangeIds = factLog.orderedExchanges().map(f => f.exchangeId),
) =>
  settleHostClaimVerdict({
    custody,
    factLog,
    targetExchangeId,
    exchangeIds,
    personas: deps.personas,
    ...(args.title ? { title: args.title } : {}),
    ...(deps.sink ? { sink: deps.sink } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ...(deps.emit ? { emit: ev => deps.emit?.(ev) } : {}),
  })

async function verifyStepUpClaim(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  ids: readonly string[],
) {
  const factorField = args.factorField?.trim() ?? ''
  const segs = (args.statePath?.trim() ?? '').split('.').filter(Boolean)
  if (!factorField) return reject('factor_field_missing', 'Pass factorField + statePath.')
  if (segs.length === 0) return reject('state_path_missing', 'Pass statePath.')
  const facts = deps.factLog.orderedExchanges(ids)
  if (facts.length < 2) return reject('step_up_trace_incomplete', 'Cite [stateReadback, probe].')
  const probeFact =
    (args.terminalExchangeId ? deps.factLog.getExchange(args.terminalExchangeId) : undefined) ??
    [...facts].reverse().find(f => !SAFE_HTTP_METHODS.has(f.method.toUpperCase())) ??
    facts.at(-1)!
  const rbFact =
    facts.find(f => f !== probeFact && SAFE_HTTP_METHODS.has(f.method.toUpperCase())) ??
    facts.find(f => f !== probeFact)
  const actor = probeFact.actor
  if (!rbFact || !actor || actor === ANON_PRINCIPAL || !deps.personas.has(actor))
    return reject('terminal_actor_unapproved', 'Need approved authenticated actor.')
  if (rbFact.actor !== actor)
    return reject('step_up_bypass_session_custody', 'Readback and probe must share persona.')
  const cited = decodedStateValue(rbFact, segs)
  if (typeof cited === 'boolean' && cited !== true)
    return reject('step_up_factor_inactive', 'Cited readback shows the factor flag is not active.')
  const v = shapeStepUpProbeVariants(probeFact, factorField, mutateJsonPath)
  if (!v) return reject('step_up_factor_unshapeable', 'Could not shape factor variants.')
  const log = createHostFactLog()
  const wOpt = {
    headers: v.wrongHeaders,
    ...(v.wrongBody !== undefined ? { body: v.wrongBody } : {}),
  }
  const fOpt = {
    headers: v.factorlessHeaders,
    ...(v.factorlessBody !== undefined ? { body: v.factorlessBody } : {}),
  }
  const wrong = await sendArm(log, deps, probeFact, actor, wOpt)
  const unauth = await sendArm(log, deps, probeFact, null, {
    ...fOpt,
    headers: stripHdrs(v.factorlessHeaders, true),
  })
  const before = await sendArm(log, deps, rbFact, actor)
  const probe = await sendArm(log, deps, probeFact, actor, fOpt)
  const after = await sendArm(log, deps, rbFact, actor)
  if (!wrong || !unauth || !before || !probe || !after)
    return reject('transport_error', 'Target unreachable.')
  const [bVal, aVal] = [decodedStateValue(before, segs), decodedStateValue(after, segs)]
  if (typeof bVal === 'boolean' && bVal !== true)
    return reject('step_up_factor_inactive', 'Before readback shows the factor flag is not active.')
  const gone = after.status === 404 || after.status === 410 || after.status === 401 || aVal === null
  const effect = bVal === true && (aVal === false || !gone) ? 'factor_removal' : 'resource_deletion'
  const request = stepUpBypassCustodyRequest({
    effect,
    statePath: segs,
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: log.orderedExchanges(),
    credentialFingerprintOf: p => credentialFingerprint(p, deps.personas),
  })
  return settleHost(deps, args, { oracle: 'step_up_bypass', request }, log, probe.exchangeId)
}

async function verifyFieldScopeClaim(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  ids: readonly string[],
) {
  const fieldPath = args.fieldPath?.trim() ?? ''
  const segs = fieldPath.split('.').filter(Boolean)
  if (segs.length === 0) return reject('field_path_missing', 'Pass fieldPath.')
  const cited = ids.map(id => deps.factLog.getExchange(id)).filter(f => f !== undefined)
  if (cited.length < 3)
    return reject('field_scope_trace_incomplete', 'Cite [write, canonicalRead, alternateRead].')
  const [writeFact, canonFact, altFact] = [cited[0]!, cited[1]!, cited[2]!]
  const { privActor, lowActor } = pickFieldScopePersonas(
    writeFact.actor,
    altFact.actor,
    deps.personas,
  )
  if (!privActor || !lowActor || privActor === lowActor)
    return reject('principal_not_distinct', 'Need distinct actors.')
  if (!deps.personas.has(privActor) || !deps.personas.has(lowActor))
    return reject('terminal_actor_unapproved', 'Need approved personas.')
  const mintLedger: HostCanaryMintRecord[] = []
  const minted = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', principalId: privActor },
    deps.personas,
    mintLedger,
  )
  const mintBody = minted ? injectFieldCanary(writeFact.rawRequestBody, segs, minted.token) : null
  if (!minted || !mintBody)
    return reject('field_scope_mint_slot_missing', 'privilegedWrite JSON must accept canary.')
  const wHdrs = stripHdrs(writeFact.requestHeaders)
  if (!Object.keys(wHdrs).some(k => k.toLowerCase() === 'content-type'))
    wHdrs['content-type'] = 'application/json'
  const log = createHostFactLog()
  const mintEx = await sendArm(log, deps, writeFact, privActor, { headers: wHdrs, body: mintBody })
  if (!mintEx) return reject('transport_error', 'Target unreachable.')
  mintLedger[0] = {
    ...mintLedger[0]!,
    mintedInExchangeId: mintEx.exchangeId,
    mintedSeq: mintEx.seq,
  }
  const oldId = extractPrimaryId(writeFact.rawResponseBody)
  const newId = extractPrimaryId(mintEx.rawResponseBody, minted.token)
  const rb = (f: Readonly<HostExchangeFact>, credsOnly = false) => {
    const body = rebindId(f.rawRequestBody, oldId, newId) ?? undefined
    return {
      path: rebindId(f.pathAndQuery, oldId, newId) ?? f.pathAndQuery,
      ...(body !== undefined ? { body } : {}),
      credsOnly,
    }
  }
  const privRead = await sendArm(log, deps, canonFact, privActor, rb(canonFact))
  const anonCtrl = await sendArm(log, deps, altFact, null, rb(altFact, true))
  const lowBefore = await sendArm(log, deps, canonFact, lowActor, rb(canonFact))
  const lowBypass = await sendArm(log, deps, altFact, lowActor, rb(altFact))
  const lowAfter = await sendArm(log, deps, canonFact, lowActor, rb(canonFact))
  if (!privRead || !anonCtrl || !lowBefore || !lowBypass || !lowAfter)
    return reject('transport_error', 'Target unreachable.')
  const claim = {
    oracle: 'field_scope_rls' as const,
    canary: minted.token,
    objectId: newId ?? '',
    fieldPath,
    privilegedExchangeId: privRead.exchangeId,
    witnessExchangeId: lowBypass.exchangeId,
  }
  return settleHost(
    deps,
    args,
    { oracle: 'field_scope_rls', claim, mintLedger },
    log,
    lowBypass.exchangeId,
  )
}

async function verifyHostClaim(
  oracle: HostClaimOracleId,
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  ids: readonly string[],
): Promise<KernelVerdictSettlement> {
  if (oracle === 'step_up_bypass') return verifyStepUpClaim(args, deps, ids)
  if (oracle === 'field_scope_rls') return verifyFieldScopeClaim(args, deps, ids)
  const facts = deps.factLog.orderedExchanges(ids)
  if (facts.length === 0) return reject('trace_not_found', 'No cited exchanges exist in session.')
  if (oracle === 'anti_abuse_parity') {
    const controlId = args.terminalExchangeId?.trim() || facts.at(-1)!.exchangeId
    const burstIds = facts.filter(f => f.exchangeId !== controlId).map(f => f.exchangeId)
    const claim = { oracle, invalidBurstExchangeIds: burstIds, validControlExchangeId: controlId }
    return settleHost(deps, args, { oracle, claim }, deps.factLog, controlId, [
      ...burstIds,
      controlId,
    ])
  }
  const handlerRef = args.handlerRef?.trim() ?? ''
  if (!deps.repoRoot || !handlerRef) return reject('handler_ref_missing', 'Pass handlerRef.')
  const att = attestSignedUrlHandler(deps.repoRoot, handlerRef)
  if (!att.attested) return reject(att.reason, 'Pass a valid repo-relative handlerRef.')
  const mint =
    (args.terminalExchangeId ? deps.factLog.getExchange(args.terminalExchangeId) : undefined) ??
    facts.at(-1)!
  const p = mint.actor ? deps.personas.get(mint.actor) : undefined
  const isPriv =
    mint.actor &&
    mint.actor !== ANON_PRINCIPAL &&
    classifyPersonaMetadata({
      handle: p?.handle ?? mint.actor,
      roleLabel: p?.roleLabel ?? null,
      privilege: p?.privilege ?? mint.actorPrivilege ?? mint.actorRole ?? null,
      tenantRef: p?.tenantRef ?? null,
    }).elevated
  const personaPrivilege =
    !mint.actor || mint.actor === ANON_PRINCIPAL ? 'anon' : isPriv ? 'privileged' : 'unprivileged'
  const request = signedUrlUploadPolicyCustodyRequest({
    handler: att.witness,
    mint,
    personaPrivilege,
    nowMs: Date.now(),
  })
  return settleHost(deps, args, { oracle, request }, deps.factLog, mint.exchangeId, [
    mint.exchangeId,
  ])
}
