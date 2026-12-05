/**
 * C17 Phase 2B — THE single unified `verify_finding` verdict tool (AuthZ + all 10 Wave 3 Non-AuthZ oracles).
 *
 * The investigator cites WHAT it observed; the host owns every verification ceremony (canaries, controls,
 * readbacks, fresh entities, AST sibling-guard attestation, non-authz custody dispatch) and the UNTOUCHED
 * confirmation kernel (`src/server/kernel/**`) decides every verdict:
 *   - AuthZ (`tenancy_canary`, `intra_tenant_rbac_bfla` — default when `oracle` omitted — plus
 *     `tenancy_secondary_fk`, `flow_canary`, `identity_binding`): 2x isolated `replayTraceWithHostCanaries` ->
 *     `settleKernelVerdict`, plus optional on-demand AST `attestSiblingRolePremise`. Multi-step chains cite ordered
 *     `attackerSteps` (+ optional `seals` jsonPaths, e.g. from the REPL's `ctx.seal`); `allowHeaderNames` forwards
 *     attested tenant-context headers; `entitySlot` pins the victim entity when fresh setup slots compete.
 *   - Non-AuthZ (`ssti`, `cmdi`, `code_eval`, `sqli_boolean`, `sqli_error`, `nosqli`, `ssrf`, `xxe`, `blind_oob`,
 *     `xss_stored`, `xss_reflected`, `xss_dom`, `jwt_oauth`, `csrf`, `race_condition`, `mass_assignment`,
 *     `prototype_pollution`, `blind_time_sqli`, `blind_time_cmdi`): routed through `verifyNonAuthzFinding` ->
 *     `dispatchNonAuthzCustody` (`non-authz-dispatch.ts`) or the host `runScriptProof` seam (`prove.*`).
 *
 * Four mutually exclusive trace modes:
 *   - Mode A `exchangeIds`: verbatim broker-recorded `hostExchangeId`s from this session's `http_send` calls;
 *   - Mode B `scriptRunId`: the exchanges recorded by a `run_sandbox_script` run in this session;
 *   - Mode C `reproducer`: a self-contained step list (`{{stepN.field}}` reads step N's JSON response);
 *   - Mode D `script`: a self-contained TS reproducer for non-authz / multi-primitive `ctx.prove.*` verification.
 * Rejections are structured and non-fatal (`failureCode`, `rejectedBy`, `offendingKey`, `responsePreview`, `nextHint`).
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, type Static } from '@earendil-works/pi-schema'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { attestSiblingRolePremise } from '../../discovery/audit/sibling-role-attestation.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_IDS,
  verifyNonAuthzFinding,
  type NonAuthzScriptProofRunner,
} from '../../verify/compiler/non-authz-trace-verify.ts'
import {
  nextHintFor,
  rejectionReason,
  settleKernelVerdict,
  WITNESS_KERNEL_ORACLES,
  type KernelEvaluationsEvent,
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
import type { NonAuthzCustodyRequest } from '../../verify/inline/non-authz-dispatch.ts'
import type { LiveChoreographTransport } from '../../verify/inline/verify-auto-choreograph.ts'

// kovo-cap: physical:VERIFY_FINDING_REPRODUCER_EGRESS_GUARD — reproducer requests executed per call.
const MAX_REPRODUCER_STEPS = 12
const STEP_REF_RE = /\{\{step(\d+)\.([A-Za-z0-9_.]+)\}\}/g
const AUTHZ_ORACLE_IDS: ReadonlySet<string> = new Set<string>(WITNESS_KERNEL_ORACLES)
export const ALL_VERIFY_FINDING_ORACLES: readonly string[] = Object.freeze([
  ...AUTHZ_ORACLE_IDS,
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
  'Non-AuthZ: ssti, cmdi, code_eval, sqli_boolean, sqli_error, nosqli, ssrf, xxe, blind_oob, xss_stored, xss_reflected, xss_dom, jwt_oauth, csrf, race_condition, mass_assignment, prototype_pollution, blind_time_sqli, blind_time_cmdi). ' +
  'Send plain realistic data: the host mints canaries, controls, readbacks and 2x witness replays itself. A rejection is non-fatal: read failureCode + nextHint.'

export const VERIFY_FINDING_PI_TOOL = {
  name: 'verify_finding' as const,
  description:
    'Submit an observed AuthZ or non-AuthZ finding for host kernel verification. Cite EXACTLY ONE trace: ' +
    'exchangeIds (verbatim hostExchangeIds from http_send, victim setup first and attacker probe last), scriptRunId ' +
    '(from run_sandbox_script), reproducer (self-contained steps; {{stepN.field}} reads step N JSON), or script ' +
    '(TS reproducer for non-AuthZ ctx.prove.* / ctx.browser / ctx.oast / ctx.race). Oracles: tenancy_canary, ' +
    'intra_tenant_rbac_bfla (auto-selected if omitted; pass handlerRef + siblingRef for AST role attestation), ' +
    'tenancy_secondary_fk, flow_canary, identity_binding (multi-step: attackerSteps ordered ids <=4 + optional seals ' +
    '[{exchangeId,jsonPath}] from ctx.seal; allowHeaderNames for recorded tenant headers; entitySlot pins the victim id), ssti, ' +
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
): readonly IntraTenantRolePremise[] {
  const base = [...(deps.hostRolePremises ?? [])]
  const handlerRef = args.handlerRef?.trim(),
    siblingRef = args.siblingRef?.trim()
  if (!deps.repoRoot || !handlerRef || !siblingRef) return base
  const res = attestSiblingRolePremise(deps.repoRoot, handlerRef, siblingRef, { operationKey })
  deps.emit?.({
    type: 'swarm.verify_finding.host_premises_attested',
    handlerRef,
    siblingRef,
    attested: res.attested,
    kernelBindable: res.attested ? res.kernelBindable : false,
  })
  if (res.attested && res.kernelBindable) base.push(res.premise as IntraTenantRolePremise)
  return base
}

/** Low-privilege authenticated personas (lowest first) an anonymous authority-twin write may be re-issued under. */
function lowPrivWriterPersonas(
  personas: ReadonlyMap<string, ResolvedPersona>,
): { id: string; originAllowlist: readonly string[] }[] {
  return rankPersonasLowestPrivFirst([...personas.entries()], ([handle, p]) => ({
    handle,
    roleLabel: p.roleLabel,
    privilege: p.privilege ?? null,
    tenantRef: p.tenantRef ?? null,
  }))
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
    const res = await deps.runScriptProof({
      script: trace.script!,
      vulnClass: oracle ?? 'tenancy_canary',
      ...(args.title ? { title: args.title } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
    })
    deps.emit?.({
      type: 'swarm.verify_finding.kernel_evaluations',
      oracleId: oracle ?? 'tenancy_canary',
      confirmed: res.confirmed,
      rounds: 1,
    })
    return res.confirmed
      ? {
          verified: true,
          oracleId: oracle ?? 'tenancy_canary',
          vulnClass: res.vulnClass ?? oracle ?? 'tenancy_canary',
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
  const hostRolePremises = replay.ok
    ? resolveHostRolePremises(args, deps, replay.operationKey)
    : deps.hostRolePremises
  const verdict = settleKernelVerdict({
    replay,
    personas: deps.personas,
    ...(oracle ? { oracle: oracle as WitnessKernelOracleId } : {}),
    ...(hostRolePremises && hostRolePremises.length > 0 ? { hostRolePremises } : {}),
    ...(deps.sink ? { sink: deps.sink } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ...(deps.emit ? { emit: ev => deps.emit?.(ev) } : {}),
    ...(deps.kisSink ? { kisSink: deps.kisSink } : {}),
  })
  return { ...verdict, mode: trace.mode }
}
