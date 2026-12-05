/**
 * Council 11 (Wave 1B) — 8-Class Declarative Proof Compiler & 2-Pass FSM (`prove_hypothesis`).
 *
 * Compiles any `ProveHypothesisSpec` across the 8 supported families (`tenancy_read`, `tenancy_write`,
 * `tenancy_delete`, `secondary_fk_write`, `intra_tenant_rbac`, `field_scope_rls`, `identity_binding`,
 * `anti_abuse_parity`) into a deterministic `ProofPlan` IR and executes a 2-pass differential FSM
 * with isolated per-pass `ScopedProofLedger`s, exact `hostExchangeId` binding, and synchronous
 * adjudication against the untouched confirmation kernel (`evaluateLiveTenancyOrRbac` / `evaluateV11Claim`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { createKernel, type BoundKernel, type HostCanaryMintRecord } from '../../kernel/index.ts'
import { resolveEntitySlots } from '../../protocol/entity-slot.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileReadbackEnvelope,
  compileVariant,
  decodeTemplate,
} from '../../protocol/request-compiler.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import {
  evaluateV11Claim, hostTenantMembershipsFromFactLog, parseJsonSafe, type V11KisSink, type V11OracleClaim,
} from '../adjudicator/v11-claim-adjudicator.ts'
import { mintHostTenancyCanary } from './live-tenancy-baseline-helpers.ts'
import { evaluateLiveTenancyOrRbac } from './live-tenancy-verifier.ts'
import { createTenantCustodyLease, withTenantCustodyLease, type TenantCustodyLease } from './tenant-custody-lease.ts'
import {
  ANTI_ABUSE_BURST_REQUESTS, appendQueryParams, buildCanaryMutationBody, buildProofPlanIR,
  CANARY_PLACEHOLDER, checkPreconditionSynthesizability, classifyProofOutcomeStatus,
  DOUBLE_ID_PLACEHOLDER, emptyScopedLedger, firstStringLeafPointer, FK_PLACEHOLDER,
  ID_PLACEHOLDER, MUTATION_CANARY_PLACEHOLDER, resolveRbacSubMode, sanitizeControlBody,
  scopedMintLedgerFromPlan, serializeBodyWithHeaders, setJsonPointer, substitutePathTokens,
  substituteTemplateValue, VALUE_PLACEHOLDER,
  type CanaryRegistryLike, type EntityFactoryLike, type ProofCompilerResponse,
  type ProofCompilerTransport, type ProofOperationTemplate, type ProveHypothesisClassOptions,
} from './prove-hypothesis-classes.ts'
import type {
  BoundEntityHandle, EntityRecipe, ProofOperationRef, ProofPlan, ProofStep,
  ProveHypothesisResult, ProveHypothesisSpec, ScopedProofLedger,
} from './prove-hypothesis-types.ts'

export type {
  CanaryRegistryLike, EntityFactoryLike, ProofCompilerRequest, ProofCompilerResponse,
  ProofCompilerTransport, ProofOperationTemplate, ProveHypothesisClassOptions, RbacProofSubMode,
} from './prove-hypothesis-classes.ts'

export interface ExecuteProofPlanParams {
  readonly spec: ProveHypothesisSpec; readonly plan?: ProofPlan; readonly options?: ProveHypothesisClassOptions
  readonly factory: EntityFactoryLike; readonly registry: CanaryRegistryLike; readonly transport: ProofCompilerTransport
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  /** Live host-broker transcript getter (shared with `factory` so setup + probe exchanges keep exact `hostExchangeId`s). */
  readonly getRecordedExchanges?: () => readonly RecordedRequestExchange[]
  readonly kernel?: BoundKernel; readonly kisSink?: V11KisSink; readonly runId?: string
  /** Number of independent passes required to confirm (default: 2; clamped to 1..2). */
  readonly replayPasses?: 1 | 2
  /** Optional host canary minter override (defaults to run-scoped `mintHostTenancyCanary`). */
  readonly mintCanary?: (persona: string, purpose: 'victim_seed' | 'attacker_mutation') => string
  /**
   * C20: per-tenant custody lease held across each pass. The live host passes the run's `RunGraph.tenantCustodyLease`
   * (`composeRun`); direct (offline / test) callers fall back to the process-wide `SHARED_TENANT_CUSTODY_LEASE`.
   */
  readonly custodyLease?: TenantCustodyLease
  /** Run abort signal: aborts a pass still queued on the custody lease (the lease is never held past an abort). */
  readonly signal?: AbortSignal
}

/**
 * C20: process-wide custody lease shared by every in-process proof so concurrent workers acting as the same victim /
 * attacker tenant never interleave inside one `seed -> probe -> anon` custody window.
 */
export const SHARED_TENANT_CUSTODY_LEASE: TenantCustodyLease = createTenantCustodyLease()

export interface CompiledPassVerdict {
  readonly confirmed: boolean; readonly oracleId: string; readonly vulnClass: string; readonly reason: string
  readonly rejectedBy: string | null; readonly operationKey: string | null; readonly exchangeIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow; readonly evidence: Readonly<Record<string, string | number | boolean>>
}

export interface CompiledProofOutcome extends ProveHypothesisResult {
  readonly confirmed: boolean; readonly oracleId: string; readonly vulnClass: string; readonly reason: string
  readonly rejectedBy: string | null; readonly operationKey: string | null; readonly exchangeIds: readonly string[]
  readonly replayVerifiedCount: number; readonly pass1Steps: readonly ProofStep[]; readonly pass2Steps: readonly ProofStep[]
  readonly receiptRow?: ReplayProofReceiptRow; readonly evidence: Readonly<Record<string, string | number | boolean>>
}

interface PassRuntime {
  readonly pass: 1 | 2; readonly passPlanId: string; readonly spec: ProveHypothesisSpec
  readonly opts: ProveHypothesisClassOptions | undefined; readonly params: ExecuteProofPlanParams
  readonly steps: ProofStep[]
  send(req: {
    readonly stepId: string; readonly kind: ProofStep['kind']; readonly persona: string | null
    readonly operation: ProofOperationRef; readonly refs: readonly string[]; readonly arm: 'setup' | 'control' | 'probe'
    readonly headers?: Readonly<Record<string, string>>; readonly body?: unknown
  }): Promise<ProofCompilerResponse>
  recordStep(step: ProofStep): void
  mintMutCanary(persona: string): string
  personaTenant(handle: string): string
  buildPassTranscript(): { readonly exchanges: RecordedRequestExchange[]; readonly factLog: HostFactLog }
  exchangeStatus(exchangeId: string): number | undefined
}

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnonId = (s: string | null | undefined): boolean => { const v = norm(s); return v === '' || v === 'anon' || v === 'anonymous' }
const findPersona = (personas: ReadonlyMap<string, ResolvedPersona>, handle: string | null | undefined): ResolvedPersona | undefined =>
  !handle ? undefined : (personas.get(handle) ?? [...personas.entries()].find(([k, v]) => norm(k) === norm(handle) || norm(v.handle) === norm(handle))?.[1])

function attachPersonaAuthHeaders(headers: Readonly<Record<string, string>>, persona: ResolvedPersona | undefined): Record<string, string> {
  const out: Record<string, string> = { ...headers }
  if (!persona?.secret || Object.keys(out).some(k => /^(?:authorization|cookie|x-api-key|x-auth-token)$/i.test(k))) return out
  if (persona.authKind === 'cookie') out['cookie'] = persona.secret.includes('=') ? persona.secret : `session=${persona.secret}`
  else if (persona.authKind === 'bearer') out['authorization'] = persona.secret.toLowerCase().startsWith('bearer ') ? persona.secret : `Bearer ${persona.secret}`
  else out[(persona.headerName || 'authorization').trim().toLowerCase()] = persona.secret
  return out
}

/** Persona-auth header names the host may attach for `persona` (the ONLY headers a `flow_canary` anon control drops). */
function isHostPersonaAuthHeader(name: string, persona: ResolvedPersona | undefined): boolean {
  const n = name.trim().toLowerCase()
  if (/^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token)$/.test(n)) return true
  return !!persona?.headerName && n === persona.headerName.trim().toLowerCase()
}
/** Transport framing recomputed by the transport for identical body bytes (never semantic, never re-sent verbatim). */
const FRAMING_HEADER_RE = /^(?:host|content-length|connection|transfer-encoding)$/i

/**
 * C20: `flow_canary` anon control = the probe's EFFECTIVE recorded request (method, path, headers, body bytes) minus
 * only the host-attached persona auth headers. The body is never rewritten (no `sanitizeControlBody`), so an envelope
 * or body drift can never manufacture an `anon_target_mismatch` or a fake "dark to anonymous" control.
 */
interface ControlRequest {
  readonly operation: ProofOperationRef; readonly headers?: Readonly<Record<string, string>>; readonly body: unknown
}
function deriveFlowCanaryAnonControl(rt: PassRuntime, probeExchangeId: string, fallback: ControlRequest): ControlRequest {
  const probeEx = rt.buildPassTranscript().exchanges.find(e => e.exchangeId === probeExchangeId)
  if (!probeEx?.requestHeaders) return fallback
  const pRec = findPersona(rt.params.personas, probeEx.persona)
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(probeEx.requestHeaders)) {
    if (!isHostPersonaAuthHeader(k, pRec) && !FRAMING_HEADER_RE.test(k.trim())) headers[k] = v
  }
  const body = probeEx.requestBody ?? (probeEx.requestJson !== undefined ? JSON.stringify(probeEx.requestJson) : undefined)
  return { operation: { origin: probeEx.origin, method: probeEx.method, path: probeEx.pathAndQuery }, headers, body }
}

/** Lease keys for one pass: the victim and attacker tenants (persona handle when untenanted), scoped by origin. */
function custodyLeaseKeys(spec: ProveHypothesisSpec, personas: ReadonlyMap<string, ResolvedPersona>): string[] {
  const origin = norm(spec.target.origin)
  return [spec.victimPersona, spec.attackerPersona].flatMap(handle => {
    if (isAnonId(handle)) return []
    const p = findPersona(personas, handle)
    const tenant = norm(p?.tenantRef)
    return [tenant ? `${origin}|tenant:${tenant}` : `${origin}|persona:${norm(p?.handle ?? handle)}`]
  })
}

/** Run one pass while holding the per-tenant custody lease for its victim + attacker tenants. */
function runLeasedPass(
  pass: 1 | 2, passPlanId: string, params: ExecuteProofPlanParams, spec: ProveHypothesisSpec,
): Promise<PassExecutionResult> {
  return withTenantCustodyLease(
    params.custodyLease ?? SHARED_TENANT_CUSTODY_LEASE, custodyLeaseKeys(spec, params.personas),
    () => runSinglePass(createPassRuntime(pass, passPlanId, params)), params.signal,
  )
}

function buildFactLogForPass(exchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>): HostFactLog {
  const factLog = new HostFactLog()
  for (let i = 0; i < exchanges.length; i += 1) {
    const ex = exchanges[i]!, pRec = findPersona(personas, ex.persona), anon = isAnonId(ex.persona)
    const reqHeaders = anon ? { ...(ex.requestHeaders ?? {}) } : attachPersonaAuthHeaders(ex.requestHeaders ?? {}, pRec)
    factLog.recordExchange({
      seq: i + 1, exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method.toUpperCase(), pathAndQuery: ex.pathAndQuery,
      status: ex.status, requestHeaders: reqHeaders, rawRequestBody: ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : null),
      responseHeaders: ex.responseHeaders ?? {}, rawResponseBody: ex.responseBody ?? (ex.responseJson !== undefined ? JSON.stringify(ex.responseJson) : null),
      actor: anon ? null : (pRec?.handle ?? ex.persona ?? null), ...(pRec?.tenantRef ? { actorTenant: pRec.tenantRef } : {}),
      ...(pRec?.privilege ? { actorRole: pRec.privilege as Parameters<HostFactLog['recordExchange']>[0]['actorRole'] } : {}),
      timestampMs: ex.timestampMs ?? (i + 1) * 10, startedAt: ex.timestampMs ?? (i + 1) * 10,
    })
  }
  return factLog
}

function createPassRuntime(pass: 1 | 2, passPlanId: string, params: ExecuteProofPlanParams): PassRuntime {
  const { spec, options: opts, personas, transport, getRecordedExchanges, registry } = params
  const startIdx = getRecordedExchanges ? getRecordedExchanges().length : 0
  const steps: ProofStep[] = [], localExchanges: RecordedRequestExchange[] = [], seedIds = new Set<string>()
  for (const ref of spec.worldSeedRefs ?? []) {
    if (!registry.referenceWorldSeed(passPlanId, ref)) continue
    const h = registry.lookup(passPlanId, ref)
    if (h) { seedIds.add(h.createExchangeId); if (h.readbackExchangeId) seedIds.add(h.readbackExchangeId) }
  }
  const buildPassTranscript = (): { readonly exchanges: RecordedRequestExchange[]; readonly factLog: HostFactLog } => {
    const allBroker = getRecordedExchanges ? getRecordedExchanges() : []
    const prefix = seedIds.size > 0 ? allBroker.slice(0, startIdx).filter(ex => seedIds.has(ex.exchangeId)) : []
    const seen = new Set<string>(), exchanges: RecordedRequestExchange[] = []
    for (const ex of [...prefix, ...allBroker.slice(startIdx), ...localExchanges]) {
      if (seen.has(ex.exchangeId)) continue
      seen.add(ex.exchangeId); exchanges.push(ex)
    }
    return { exchanges, factLog: buildFactLogForPass(exchanges, personas) }
  }
  return {
    pass, passPlanId, spec, opts, params, steps,
    recordStep(step) { steps.push(Object.freeze({ ...step })) },
    personaTenant: handle => findPersona(personas, handle)?.tenantRef?.trim() ?? '',
    mintMutCanary: persona => params.mintCanary
      ? params.mintCanary(persona, 'attacker_mutation')
      : mintHostTenancyCanary(persona, 'attacker_mutation', params.runId ?? registry.runId),
    buildPassTranscript,
    exchangeStatus: id => buildPassTranscript().exchanges.find(e => e.exchangeId === id)?.status,
    async send(req) {
      const { body, headers } = serializeBodyWithHeaders(req.body, req.headers), method = req.operation.method.trim().toUpperCase()
      const res = await transport({
        origin: req.operation.origin, method, path: req.operation.path, headers,
        ...(body !== undefined ? { body } : {}), principalId: req.persona, arm: req.arm, stepId: req.stepId, pass,
      })
      const pRec = req.persona ? findPersona(personas, req.persona) : undefined
      const recordedHeaders = res.effectiveRequestHeaders ?? (req.persona ? attachPersonaAuthHeaders(headers, pRec) : headers)
      const parsedReq = body !== undefined ? parseJsonSafe(body) : undefined
      const parsedRes = res.json !== undefined ? res.json : parseJsonSafe(res.bodyText)
      const rawRes = res.bodyText ?? (res.json !== undefined ? JSON.stringify(res.json) : undefined)
      localExchanges.push({
        exchangeId: res.exchangeId, origin: req.operation.origin, method, pathAndQuery: req.operation.path,
        ...(req.persona ? { persona: req.persona } : {}), requestHeaders: recordedHeaders,
        ...(body !== undefined ? { requestBody: body } : {}), ...(parsedReq !== undefined ? { requestJson: parsedReq } : {}),
        status: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}),
        ...(rawRes !== undefined ? { responseBody: rawRes } : {}), ...(parsedRes !== undefined ? { responseJson: parsedRes } : {}),
        timestampMs: Date.now(),
      })
      steps.push(Object.freeze({
        stepId: req.stepId, kind: req.kind, persona: req.persona ?? 'anon',
        operation: { origin: req.operation.origin, method, path: req.operation.path },
        refs: Object.freeze([...req.refs]), exchangeId: res.exchangeId,
      }))
      return res
    },
  }
}

type PassExecutionResult =
  | { readonly kind: 'precondition_failed'; readonly reasonCode: string; readonly steps: readonly ProofStep[]; readonly ledger: ScopedProofLedger }
  | { readonly kind: 'adjudicated'; readonly verdict: CompiledPassVerdict; readonly steps: readonly ProofStep[]; readonly ledger: ScopedProofLedger; readonly variantStatus?: number }

const preFail = (rt: PassRuntime, reasonCode: string): PassExecutionResult =>
  ({ kind: 'precondition_failed', reasonCode, steps: [...rt.steps], ledger: rt.params.registry.scopedLedger(rt.passPlanId) })
const adjudicated = (rt: PassRuntime, verdict: CompiledPassVerdict): PassExecutionResult => {
  const variantExId = [...rt.steps].reverse().find(s => s.kind === 'variant')?.exchangeId
  const variantStatus = variantExId ? rt.exchangeStatus(variantExId) : undefined
  return { kind: 'adjudicated', verdict, steps: [...rt.steps], ledger: rt.params.registry.scopedLedger(rt.passPlanId), ...(variantStatus !== undefined ? { variantStatus } : {}) }
}
const resolveRecipe = (rt: PassRuntime): EntityRecipe | undefined => rt.params.factory.recipeFor?.(rt.spec.entityKind) ?? rt.spec.recipe

function parseBodyForSend(wireBody: string | undefined, asJsonObj: boolean): unknown {
  if (wireBody === undefined) return undefined
  if (!asJsonObj) return wireBody
  return parseJsonSafe(wireBody) ?? wireBody
}

function compileEnvelopeProbe(
  op: ProofOperationRef,
  headers: Readonly<Record<string, string>> | undefined,
  bodyInput: unknown,
  entityId: string,
  opts?: { readonly extraTokens?: Readonly<Record<string, string>>; readonly fieldName?: string },
): { readonly operation: ProofOperationRef; readonly headers?: Readonly<Record<string, string>>; readonly body: unknown } {
  const toks: Record<string, string> = {
    [ID_PLACEHOLDER]: entityId,
    [DOUBLE_ID_PLACEHOLDER]: entityId,
    ...(opts?.extraTokens ?? {}),
  }
  const subPath = substitutePathTokens(op.path, toks)
  const subBody = substituteTemplateValue(bodyInput, toks)
  const pathUsedToken = subPath !== op.path
  const bodyUsedToken = bodyInput !== undefined && JSON.stringify(subBody) !== JSON.stringify(bodyInput)
  if (!entityId || pathUsedToken || bodyUsedToken) {
    return {
      operation: { origin: op.origin, method: op.method, path: subPath },
      ...(headers ? { headers } : {}),
      body: subBody,
    }
  }
  const tpl = decodeTemplate({
    origin: op.origin,
    method: op.method,
    path: subPath,
    ...(headers ? { headers } : {}),
    ...(subBody !== undefined ? { body: subBody } : {}),
  })
  const slots = resolveEntitySlots(tpl.tree, { ...(opts?.fieldName ? { fieldName: opts.fieldName } : {}) })
  if (slots.length > 0) {
    const compiled = compileVariant(tpl, { slotPath: slots[0]!.slotPath, value: entityId })
    if (compiled.ok) {
      return {
        operation: { origin: compiled.request.origin, method: compiled.request.method, path: compiled.request.path },
        ...(headers ? { headers: compiled.request.headers } : {}),
        body: parseBodyForSend(compiled.request.body, tpl.bodyWasJsonObject),
      }
    }
  }
  return {
    operation: { origin: op.origin, method: op.method, path: subPath },
    ...(headers ? { headers } : {}),
    body: subBody,
  }
}

function compileSanitizedControl(
  op: ProofOperationRef,
  headers: Readonly<Record<string, string>> | undefined,
  bodyInput: unknown,
  forbiddenCanaries: readonly string[],
): { readonly operation: ProofOperationRef; readonly headers?: Readonly<Record<string, string>>; readonly body: unknown } {
  if (forbiddenCanaries.length === 0) return { operation: op, ...(headers ? { headers } : {}), body: bodyInput }
  const tpl = decodeTemplate({
    origin: op.origin,
    method: op.method,
    path: op.path,
    ...(headers ? { headers } : {}),
    ...(bodyInput !== undefined ? { body: bodyInput } : {}),
  })
  const compiled = compileControlEnvelope(tpl, { stripCanaries: forbiddenCanaries })
  if (compiled.ok) {
    return {
      operation: { origin: compiled.request.origin, method: compiled.request.method, path: compiled.request.path },
      ...(headers ? { headers: compiled.request.headers } : {}),
      body: parseBodyForSend(compiled.request.body, tpl.bodyWasJsonObject),
    }
  }
  return { operation: op, ...(headers ? { headers } : {}), body: sanitizeControlBody(bodyInput, forbiddenCanaries) }
}

function readbackOpFor(rt: PassRuntime, entityId: string, recipe?: EntityRecipe): ProofOperationTemplate {
  const targetTpl = decodeTemplate({
    origin: rt.spec.target.origin,
    method: rt.spec.target.method,
    path: rt.spec.target.path,
    ...(rt.opts?.headers ? { headers: rt.opts.headers } : {}),
    ...(rt.opts?.probeBody !== undefined ? { body: rt.opts.probeBody } : {}),
  })
  const rbRecipe = rt.opts?.readbackOperation
    ?? (recipe?.readbackPath ? { origin: rt.spec.target.origin, method: 'GET', path: recipe.readbackPath } : undefined)
  const compiled = compileReadbackEnvelope(targetTpl, rbRecipe, entityId)
  if (compiled.ok) {
    const rbBodyObj = typeof rt.opts?.readbackOperation?.body === 'object' && rt.opts.readbackOperation.body !== null
    return {
      origin: compiled.request.origin,
      method: compiled.request.method,
      path: compiled.request.path,
      ...(rt.opts?.readbackOperation?.headers ? { headers: compiled.request.headers } : {}),
      ...(compiled.request.body !== undefined ? { body: parseBodyForSend(compiled.request.body, rbBodyObj) } : {}),
    }
  }
  const toks = { [ID_PLACEHOLDER]: entityId, [DOUBLE_ID_PLACEHOLDER]: entityId }
  if (rt.opts?.readbackOperation) return { ...rt.opts.readbackOperation, path: substitutePathTokens(rt.opts.readbackOperation.path, toks) }
  return { origin: rt.spec.target.origin, method: 'GET', path: substitutePathTokens(recipe?.readbackPath ?? rt.spec.target.path, toks) }
}

function evalV11(rt: PassRuntime, claim: V11OracleClaim, scopedMintLedger?: readonly HostCanaryMintRecord[]): CompiledPassVerdict {
  const { factLog } = rt.buildPassTranscript()
  const out = evaluateV11Claim(claim, {
    kernel: rt.params.kernel ?? createKernel(), factLog, personas: rt.params.personas,
    hostTenantMemberships: hostTenantMembershipsFromFactLog(factLog),
    ...(scopedMintLedger ? { scopedMintLedger, hostMintLedger: scopedMintLedger } : {}),
    ...(rt.opts?.hostRolePremises ? { hostRolePremises: rt.opts.hostRolePremises } : {}),
    ...(rt.params.kisSink ? { kisSink: rt.params.kisSink } : {}),
  })
  return {
    confirmed: out.confirmed, oracleId: out.oracleId, vulnClass: out.vulnClass, reason: out.reason,
    rejectedBy: out.rejectedBy, operationKey: out.operationKey, exchangeIds: out.exchangeIds,
    ...(out.receiptRow ? { receiptRow: out.receiptRow } : {}), evidence: out.evidence,
  }
}

function evalTenancyOrRbac(rt: PassRuntime, args: {
  readonly oracle: 'tenancy_canary' | 'intra_tenant_rbac_bfla'; readonly mode?: 'read' | 'write' | 'delete' | 'secondary_fk_write'
  readonly terminalExchangeId: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
}): CompiledPassVerdict {
  const out = evaluateLiveTenancyOrRbac({
    oracle: args.oracle, ...(args.mode ? { mode: args.mode } : {}),
    recordedExchanges: rt.buildPassTranscript().exchanges, personas: rt.params.personas, terminalExchangeId: args.terminalExchangeId,
    ...(args.ownerExchangeId ? { ownerExchangeId: args.ownerExchangeId } : {}),
    ...(args.controlExchangeId ? { controlExchangeId: args.controlExchangeId } : {}),
    ...(args.scopedMintLedger ? { scopedMintLedger: args.scopedMintLedger, hostMintLedger: args.scopedMintLedger } : {}),
    ...(rt.opts?.hostRolePremises ? { hostRolePremises: rt.opts.hostRolePremises } : {}),
  })
  return {
    confirmed: out.confirmed, oracleId: out.oracleId, vulnClass: out.vulnClass, reason: out.reason,
    rejectedBy: out.rejectedBy, operationKey: out.operationKey, exchangeIds: out.exchangeIds,
    ...(out.receiptRow ? { receiptRow: out.receiptRow } : {}), evidence: out.evidence,
  }
}

async function mintOrUseWorldSeed(rt: PassRuntime): Promise<{ readonly ok: true; readonly handle: BoundEntityHandle } | { readonly ok: false; readonly reasonCode: string }> {
  const worldSeed = rt.params.registry.scopedLedger(rt.passPlanId).referencedWorldSeeds[0]
  if (worldSeed) return { ok: true, handle: worldSeed }
  const res = await rt.params.factory.mintAndBind(
    rt.spec.victimPersona, resolveRecipe(rt) ?? rt.spec.entityKind, 'victim_seed', rt.passPlanId,
    ...(rt.opts?.mintSpec ? [{ mintSpec: rt.opts.mintSpec }] : []),
  )
  return res.ok ? { ok: true, handle: res.handle } : { ok: false, reasonCode: res.reasonCode }
}

// ---- 1. tenancy_read: echoing 2xx -> tenancy_canary; un-echoed 2xx {id} -> flow_canary; 302/303 or baseline -> BaselineHandle ----

async function runTenancyBaselineRead(rt: PassRuntime): Promise<PassExecutionResult> {
  const listOp = rt.spec.listOperation
  if (!listOp) return preFail(rt, 'missing_list_operation')
  const base = await rt.params.factory.harvestBaselinePair(rt.spec.victimPersona, rt.spec.attackerPersona, { ...listOp, entityKind: rt.spec.entityKind }, rt.passPlanId)
  if (!base.ok) return preFail(rt, base.reasonCode)
  const b = base.baseline
  rt.recordStep({ stepId: 'victim_list', kind: 'baseline', persona: rt.spec.victimPersona, operation: listOp, refs: [], exchangeId: b.victimListExchangeId })
  rt.recordStep({ stepId: 'attacker_list', kind: 'baseline', persona: rt.spec.attackerPersona, operation: listOp, refs: ['victim_list'], exchangeId: b.attackerListExchangeId })
  const target = compileEnvelopeProbe(rt.spec.target, rt.opts?.headers, rt.opts?.probeBody, b.victimBaselineId)
  const probe = await rt.send({
    stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona,
    operation: target.operation, refs: ['victim_list', 'attacker_list'], arm: 'probe',
    headers: target.headers, body: target.body,
  })
  const anon = await rt.send({
    stepId: 'anon_control', kind: 'control', persona: null,
    operation: target.operation, refs: ['attacker_probe'], arm: 'control',
    headers: target.headers, body: target.body,
  })
  const scopedLedger = scopedMintLedgerFromPlan({ baselines: [b], victimPersona: rt.spec.victimPersona, victimTenant: rt.personaTenant(rt.spec.victimPersona) })
  return adjudicated(rt, evalTenancyOrRbac(rt, { oracle: 'tenancy_canary', mode: 'read', terminalExchangeId: probe.exchangeId, ownerExchangeId: b.victimListExchangeId, controlExchangeId: anon.exchangeId, scopedMintLedger: scopedLedger }))
}

async function runTenancyReadPass(rt: PassRuntime): Promise<PassExecutionResult> {
  const recipe = resolveRecipe(rt), worldSeed = rt.params.registry.scopedLedger(rt.passPlanId).referencedWorldSeeds[0]
  if (rt.opts?.preferBaseline || (!recipe && !rt.opts?.mintSpec && !worldSeed && rt.spec.listOperation)) return runTenancyBaselineRead(rt)
  const minted = await mintOrUseWorldSeed(rt)
  if (!minted.ok) return rt.spec.listOperation ? runTenancyBaselineRead(rt) : preFail(rt, minted.reasonCode)
  const h = minted.handle, createStatus = rt.exchangeStatus(h.createExchangeId)
  if (createStatus !== undefined && createStatus >= 300 && createStatus < 400) {
    return rt.spec.listOperation ? runTenancyBaselineRead(rt) : preFail(rt, 'redirect_create_requires_baseline_list')
  }
  rt.recordStep({ stepId: 'victim_mint', kind: 'mint', persona: h.persona, refs: [h.canary], exchangeId: h.anchorExchangeId, ...(recipe ? { operation: { origin: recipe.origin, method: recipe.method, path: recipe.path } } : {}) })
  const target = compileEnvelopeProbe(rt.spec.target, rt.opts?.headers, rt.opts?.probeBody, h.entityId)
  const probe = await rt.send({
    stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona,
    operation: target.operation, refs: ['victim_mint'], arm: 'probe',
    headers: target.headers, body: target.body,
  })
  // flow_canary (un-echoed create): the anon control replays the probe's effective request minus persona auth only.
  const anonReq = h.createHasEchoJson ? target : deriveFlowCanaryAnonControl(rt, probe.exchangeId, target)
  const anon = await rt.send({
    stepId: 'anon_control', kind: 'control', persona: null,
    operation: anonReq.operation, refs: ['attacker_probe'], arm: 'control',
    headers: anonReq.headers, body: anonReq.body,
  })
  const scopedLedger = scopedMintLedgerFromPlan({ handles: [h] })
  return adjudicated(rt, h.createHasEchoJson
    ? evalTenancyOrRbac(rt, { oracle: 'tenancy_canary', mode: 'read', terminalExchangeId: probe.exchangeId, ownerExchangeId: h.anchorExchangeId, controlExchangeId: anon.exchangeId, scopedMintLedger: scopedLedger })
    : evalV11(rt, { oracle: 'flow_canary', canary: h.canary, seedExchangeId: h.createExchangeId, probeExchangeId: probe.exchangeId, anonControlExchangeId: anon.exchangeId }, scopedLedger))
}

// ---- 2 & 3. tenancy_write / tenancy_delete: `mintAndBind -> beforeRead -> [delete: anon] -> probe -> afterRead -> [write: anon]` ----

async function runTenancyWriteOrDeletePass(rt: PassRuntime, mode: 'write' | 'delete'): Promise<PassExecutionResult> {
  const minted = await mintOrUseWorldSeed(rt)
  if (!minted.ok) return preFail(rt, minted.reasonCode)
  const h = minted.handle, recipe = resolveRecipe(rt)
  rt.recordStep({ stepId: 'victim_mint', kind: 'mint', persona: h.persona, refs: [h.canary], exchangeId: h.anchorExchangeId, ...(recipe ? { operation: { origin: recipe.origin, method: recipe.method, path: recipe.path } } : {}) })
  const readOp = readbackOpFor(rt, h.entityId, recipe)
  const before = await rt.send({ stepId: 'before_read', kind: 'readback', persona: h.persona, operation: readOp, refs: ['victim_mint'], arm: 'control', headers: readOp.headers, body: readOp.body })
  const mutCanary = mode === 'write' ? rt.mintMutCanary(rt.spec.attackerPersona) : undefined
  const rawBody = mode === 'write'
    ? buildCanaryMutationBody({ probeBody: rt.opts?.probeBody, recipe, canary: mutCanary!, entityId: h.entityId })
    : rt.opts?.probeBody
  const target = compileEnvelopeProbe(rt.spec.target, rt.opts?.headers, rawBody, h.entityId)
  const anonCtrl = compileSanitizedControl(target.operation, target.headers, target.body, mutCanary ? [mutCanary, h.canary] : [h.canary])
  let anonExId = ''
  if (mode === 'delete') {
    anonExId = (await rt.send({
      stepId: 'anon_control', kind: 'control', persona: null, operation: anonCtrl.operation,
      refs: ['before_read'], arm: 'control', headers: anonCtrl.headers, body: anonCtrl.body,
    })).exchangeId
  }
  const probeRefs = mode === 'delete' ? ['before_read', 'anon_control'] : ['victim_mint', 'before_read']
  const probe = await rt.send({
    stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: target.operation,
    refs: probeRefs, arm: 'probe', headers: target.headers, body: target.body,
  })
  await rt.send({ stepId: 'after_read', kind: 'readback', persona: h.persona, operation: readOp, refs: ['attacker_probe'], arm: 'control', headers: readOp.headers, body: readOp.body })
  if (mode === 'write') {
    anonExId = (await rt.send({
      stepId: 'anon_control', kind: 'control', persona: null, operation: anonCtrl.operation,
      refs: ['after_read'], arm: 'control', headers: anonCtrl.headers, body: anonCtrl.body,
    })).exchangeId
  }
  const scopedLedger = scopedMintLedgerFromPlan({ handles: [h], extraMints: mutCanary ? [{ canary: mutCanary, ownerPersona: rt.spec.attackerPersona, ownerTenant: rt.personaTenant(rt.spec.attackerPersona), purpose: 'attacker_mutation' }] : [] })
  return adjudicated(rt, evalTenancyOrRbac(rt, { oracle: 'tenancy_canary', mode, terminalExchangeId: probe.exchangeId, ownerExchangeId: before.exchangeId, controlExchangeId: anonExId, scopedMintLedger: scopedLedger }))
}

// ---- 4. secondary_fk_write: `BaselineHandle` (zero `victim_seed`) -> `beforeRead -> probe(fk, mutCanary) -> afterRead -> anon` ----

async function runSecondaryFkWritePass(rt: PassRuntime): Promise<PassExecutionResult> {
  const listOp = rt.spec.listOperation, fkField = rt.spec.secondaryFkField?.trim()
  if (!listOp || !fkField) return preFail(rt, listOp ? 'missing_secondary_fk_field' : 'missing_list_operation')
  const base = await rt.params.factory.harvestBaselinePair(rt.spec.victimPersona, rt.spec.attackerPersona, { ...listOp, entityKind: rt.spec.entityKind }, rt.passPlanId)
  if (!base.ok) return preFail(rt, base.reasonCode)
  const b = base.baseline, toks = { [ID_PLACEHOLDER]: b.victimBaselineId, [DOUBLE_ID_PLACEHOLDER]: b.victimBaselineId, [FK_PLACEHOLDER]: b.victimBaselineId }
  rt.recordStep({ stepId: 'victim_list', kind: 'baseline', persona: rt.spec.victimPersona, operation: listOp, refs: [], exchangeId: b.victimListExchangeId })
  rt.recordStep({ stepId: 'attacker_list', kind: 'baseline', persona: rt.spec.attackerPersona, operation: listOp, refs: ['victim_list'], exchangeId: b.attackerListExchangeId })
  const rbPersona = rt.opts?.readbackPersona ?? rt.spec.victimPersona
  const rbOp = rt.opts?.readbackOperation ? { ...rt.opts.readbackOperation, path: substitutePathTokens(rt.opts.readbackOperation.path, toks) } : listOp
  await rt.send({ stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: rbOp, refs: ['victim_list', 'attacker_list'], arm: 'control', headers: rt.opts?.readbackOperation?.headers, body: rt.opts?.readbackOperation?.body })
  const mutCanary = rt.mintMutCanary(rt.spec.attackerPersona)
  const rawBody = buildCanaryMutationBody({
    probeBody: rt.opts?.probeBody, recipe: resolveRecipe(rt), canary: mutCanary,
    secondaryFkField: fkField, secondaryFkValue: b.victimBaselineId,
  })
  const target = compileEnvelopeProbe(rt.spec.target, rt.opts?.headers, rawBody, b.victimBaselineId, {
    extraTokens: { [FK_PLACEHOLDER]: b.victimBaselineId }, fieldName: fkField,
  })
  const probe = await rt.send({
    stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: target.operation,
    refs: ['victim_list', 'before_read'], arm: 'probe', headers: target.headers, body: target.body,
  })
  await rt.send({ stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: rbOp, refs: ['attacker_probe'], arm: 'control', headers: rt.opts?.readbackOperation?.headers, body: rt.opts?.readbackOperation?.body })
  const anonCtrl = compileSanitizedControl(target.operation, target.headers, target.body, [mutCanary])
  const anon = await rt.send({
    stepId: 'anon_control', kind: 'control', persona: null, operation: anonCtrl.operation,
    refs: ['after_read'], arm: 'control', headers: anonCtrl.headers, body: anonCtrl.body,
  })
  const scopedLedger = scopedMintLedgerFromPlan({
    baselines: [b], victimPersona: rt.spec.victimPersona, victimTenant: rt.personaTenant(rt.spec.victimPersona),
    extraMints: [{ canary: mutCanary, ownerPersona: rt.spec.attackerPersona, ownerTenant: rt.personaTenant(rt.spec.attackerPersona), purpose: 'attacker_mutation' }],
  })
  return adjudicated(rt, evalTenancyOrRbac(rt, { oracle: 'tenancy_canary', mode: 'secondary_fk_write', terminalExchangeId: probe.exchangeId, ownerExchangeId: b.victimListExchangeId, controlExchangeId: anon.exchangeId, scopedMintLedger: scopedLedger }))
}

// ---- 5. intra_tenant_rbac: privileged-first (read_bfla, enum_role/revert sandwich, capability_unlock, peer_org_delete, rest_unique_post) ----

async function runIntraTenantRbacPass(rt: PassRuntime): Promise<PassExecutionResult> {
  const subMode = resolveRbacSubMode(rt.spec, rt.opts)
  if (subMode === 'singleton_destructive') return preFail(rt, 'singleton_destructive_unprovable')
  const targetOp = rt.spec.target, rbPersona = rt.opts?.readbackPersona ?? rt.spec.victimPersona, readOp = readbackOpFor(rt, '', resolveRecipe(rt))
  if (subMode === 'read_bfla') {
    const priv = await rt.send({ stepId: 'privileged_control', kind: 'control', persona: rt.spec.victimPersona, operation: targetOp, refs: [], arm: 'control', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    const probe = await rt.send({ stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: targetOp, refs: ['privileged_control'], arm: 'probe', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    const anon = await rt.send({ stepId: 'anon_control', kind: 'control', persona: null, operation: targetOp, refs: ['attacker_probe'], arm: 'control', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    return adjudicated(rt, evalTenancyOrRbac(rt, { oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: probe.exchangeId, ownerExchangeId: priv.exchangeId, controlExchangeId: anon.exchangeId }))
  }
  if (subMode === 'capability_unlock') {
    const unlockOp = rt.opts?.capabilityUnlockOperation
    if (!unlockOp) return preFail(rt, 'missing_capability_unlock_operation')
    const priv = await rt.send({ stepId: 'privileged_control', kind: 'control', persona: rt.spec.victimPersona, operation: targetOp, refs: [], arm: 'control', headers: rt.opts?.headers, body: rt.opts?.privilegedControlBody ?? rt.opts?.probeBody })
    if (rt.opts?.revertOperation) await rt.send({ stepId: 'revert_before_read', kind: 'control', persona: rt.spec.victimPersona, operation: rt.opts.revertOperation, refs: ['privileged_control'], arm: 'setup', headers: rt.opts.revertOperation.headers, body: rt.opts.revertOperation.body })
    const unlockBefore = await rt.send({ stepId: 'unlock_before', kind: 'control', persona: rt.spec.attackerPersona, operation: unlockOp, refs: ['privileged_control'], arm: 'control', headers: unlockOp.headers, body: unlockOp.body })
    const probe = await rt.send({ stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: targetOp, refs: ['unlock_before'], arm: 'probe', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    const unlockAfter = await rt.send({ stepId: 'unlock_after', kind: 'readback', persona: rt.spec.attackerPersona, operation: unlockOp, refs: ['attacker_probe'], arm: 'control', headers: unlockOp.headers, body: unlockOp.body })
    const anon = await rt.send({ stepId: 'anon_control', kind: 'control', persona: null, operation: targetOp, refs: ['unlock_after'], arm: 'control', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    return adjudicated(rt, evalV11(rt, { oracle: 'intra_tenant_rbac', probeExchangeId: probe.exchangeId, privilegedControlExchangeId: priv.exchangeId, capabilityUnlockBeforeExchangeId: unlockBefore.exchangeId, capabilityUnlockAfterExchangeId: unlockAfter.exchangeId, anonExchangeIds: [anon.exchangeId], targetTenant: rt.personaTenant(rt.spec.attackerPersona) }))
  }
  if (subMode === 'peer_org_delete') {
    const peerPersona = rt.opts?.peerPrivilegedPersona, peerOp = rt.opts?.peerPrivilegedOperation
    if (!peerPersona || !peerOp) return preFail(rt, 'missing_peer_privileged_control')
    const priv = await rt.send({ stepId: 'privileged_control', kind: 'control', persona: peerPersona, operation: peerOp, refs: [], arm: 'control', headers: peerOp.headers ?? rt.opts?.headers, body: peerOp.body })
    const before = await rt.send({ stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: readOp, refs: ['privileged_control'], arm: 'control', headers: readOp.headers, body: readOp.body })
    const anon = await rt.send({ stepId: 'anon_control', kind: 'control', persona: null, operation: targetOp, refs: ['before_read'], arm: 'control', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    const probe = await rt.send({ stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: targetOp, refs: ['before_read', 'anon_control'], arm: 'probe', headers: rt.opts?.headers, body: rt.opts?.probeBody })
    const after = await rt.send({ stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: readOp, refs: ['attacker_probe'], arm: 'control', headers: readOp.headers, body: readOp.body })
    return adjudicated(rt, evalV11(rt, { oracle: 'intra_tenant_rbac', probeExchangeId: probe.exchangeId, privilegedControlExchangeId: priv.exchangeId, beforeReadExchangeId: before.exchangeId, afterReadExchangeId: after.exchangeId, anonExchangeIds: [anon.exchangeId], targetTenant: rt.personaTenant(rt.spec.attackerPersona) }))
  }
  const hasPlaceholder = rt.opts?.probeBody !== undefined && JSON.stringify(rt.opts.probeBody).includes(MUTATION_CANARY_PLACEHOLDER)
  const marker = (subMode === 'rest_unique_post' || hasPlaceholder) ? rt.mintMutCanary(rt.spec.attackerPersona) : undefined
  const probeBody = marker ? substituteTemplateValue(rt.opts?.probeBody, { [MUTATION_CANARY_PLACEHOLDER]: marker, [CANARY_PLACEHOLDER]: marker }) : rt.opts?.probeBody
  let privBody = rt.opts?.privilegedControlBody ?? probeBody
  if (subMode === 'rest_unique_post' && rt.opts?.privilegedControlBody === undefined && probeBody !== undefined) {
    const clean = sanitizeControlBody(probeBody, marker ? [marker] : []), ptr = rt.opts?.uniquePostPointer ?? firstStringLeafPointer(clean)
    privBody = ptr ? setJsonPointer(clean, ptr, `priv_p${rt.pass}_${Date.now().toString(36)}`) : clean
  } else if (marker) privBody = sanitizeControlBody(privBody, [marker])
  const priv = await rt.send({ stepId: 'privileged_control', kind: 'control', persona: rt.spec.victimPersona, operation: targetOp, refs: [], arm: 'control', headers: rt.opts?.headers, body: privBody })
  if (rt.opts?.revertOperation) await rt.send({ stepId: 'revert_before_read', kind: 'control', persona: rt.spec.victimPersona, operation: rt.opts.revertOperation, refs: ['privileged_control'], arm: 'setup', headers: rt.opts.revertOperation.headers, body: rt.opts.revertOperation.body })
  await rt.send({ stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: readOp, refs: [rt.opts?.revertOperation ? 'revert_before_read' : 'privileged_control'], arm: 'control', headers: readOp.headers, body: readOp.body })
  const probe = await rt.send({ stepId: 'attacker_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: targetOp, refs: ['before_read'], arm: 'probe', headers: rt.opts?.headers, body: probeBody })
  await rt.send({ stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: readOp, refs: ['attacker_probe'], arm: 'control', headers: readOp.headers, body: readOp.body })
  const anonCtrl = compileSanitizedControl(targetOp, rt.opts?.headers, probeBody, marker ? [marker] : [])
  const anon = await rt.send({
    stepId: 'anon_control', kind: 'control', persona: null, operation: anonCtrl.operation,
    refs: ['after_read'], arm: 'control', headers: anonCtrl.headers, body: anonCtrl.body,
  })
  const scopedLedger: HostCanaryMintRecord[] = marker ? [{ canary: marker, ownerPersona: rt.spec.attackerPersona, ownerTenant: rt.personaTenant(rt.spec.attackerPersona), purpose: 'attacker_mutation' }] : []
  return adjudicated(rt, evalTenancyOrRbac(rt, { oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: probe.exchangeId, ownerExchangeId: priv.exchangeId, controlExchangeId: anon.exchangeId, ...(scopedLedger.length > 0 ? { scopedMintLedger: scopedLedger } : {}) }))
}

// ---- 6. field_scope_rls, 7. identity_binding, 8. anti_abuse_parity ----

async function runFieldScopeRlsPass(rt: PassRuntime): Promise<PassExecutionResult> {
  const canonTpl = rt.opts?.canonicalReadOperation, fieldPath = rt.opts?.fieldPath?.trim()
  if (!canonTpl || !fieldPath) return preFail(rt, canonTpl ? 'missing_field_path' : 'missing_canonical_read_operation')
  const minted = await rt.params.factory.mintAndBind(rt.spec.victimPersona, resolveRecipe(rt) ?? rt.spec.entityKind, 'victim_seed', rt.passPlanId, ...(rt.opts?.mintSpec ? [{ mintSpec: rt.opts.mintSpec }] : []))
  if (!minted.ok) return preFail(rt, minted.reasonCode)
  const h = minted.handle
  rt.recordStep({ stepId: 'victim_mint', kind: 'mint', persona: h.persona, refs: [h.canary], exchangeId: h.anchorExchangeId })
  const canon = compileEnvelopeProbe(canonTpl, canonTpl.headers, canonTpl.body, h.entityId)
  const target = compileEnvelopeProbe(rt.spec.target, rt.opts?.headers, rt.opts?.probeBody, h.entityId)
  const priv = await rt.send({
    stepId: 'privileged_read', kind: 'control', persona: rt.spec.victimPersona, operation: canon.operation,
    refs: ['victim_mint'], arm: 'control', headers: canon.headers, body: canon.body,
  })
  await rt.send({
    stepId: 'mask_before', kind: 'control', persona: rt.spec.attackerPersona, operation: canon.operation,
    refs: ['privileged_read'], arm: 'control', headers: canon.headers, body: canon.body,
  })
  const witness = await rt.send({
    stepId: 'witness_probe', kind: 'variant', persona: rt.spec.attackerPersona, operation: target.operation,
    refs: ['mask_before'], arm: 'probe', headers: target.headers, body: target.body,
  })
  await rt.send({
    stepId: 'mask_after', kind: 'control', persona: rt.spec.attackerPersona, operation: canon.operation,
    refs: ['witness_probe'], arm: 'control', headers: canon.headers, body: canon.body,
  })
  await rt.send({
    stepId: 'anon_control', kind: 'control', persona: null, operation: target.operation,
    refs: ['mask_after'], arm: 'control', headers: target.headers, body: target.body,
  })
  return adjudicated(rt, evalV11(rt, { oracle: 'field_scope_rls', canary: h.canary, objectId: h.entityId, fieldPath, privilegedExchangeId: priv.exchangeId, witnessExchangeId: witness.exchangeId }, scopedMintLedgerFromPlan({ handles: [h] })))
}

async function runIdentityBindingPass(rt: PassRuntime): Promise<PassExecutionResult> {
  const selfTpl = rt.opts?.selfReadOperation
  if (!selfTpl) return preFail(rt, 'missing_self_read_operation')
  const minted = await rt.params.factory.mintAndBind(rt.spec.victimPersona, resolveRecipe(rt) ?? rt.spec.entityKind, 'victim_seed', rt.passPlanId, ...(rt.opts?.mintSpec ? [{ mintSpec: rt.opts.mintSpec }] : []))
  if (!minted.ok) return preFail(rt, minted.reasonCode)
  const h = minted.handle, selfOp: ProofOperationRef = { origin: selfTpl.origin, method: selfTpl.method, path: selfTpl.path }
  rt.recordStep({ stepId: 'victim_mint', kind: 'mint', persona: h.persona, refs: [h.canary], exchangeId: h.anchorExchangeId })
  await rt.send({ stepId: 'pre_binding_control', kind: 'control', persona: rt.spec.attackerPersona, operation: selfOp, refs: ['victim_mint'], arm: 'control', headers: selfTpl.headers, body: selfTpl.body })
  const binding = await rt.send({ stepId: 'binding_flow', kind: 'variant', persona: rt.spec.attackerPersona, operation: rt.spec.target, refs: ['pre_binding_control'], arm: 'probe', headers: rt.opts?.headers, body: rt.opts?.probeBody })
  const selfRead = await rt.send({ stepId: 'self_read', kind: 'readback', persona: rt.spec.attackerPersona, operation: selfOp, refs: ['binding_flow'], arm: 'control', headers: selfTpl.headers, body: selfTpl.body })
  return adjudicated(rt, evalV11(rt, {
    oracle: 'identity_binding', canary: h.canary, attackerPrincipal: rt.spec.attackerPersona, victimPrincipal: rt.spec.victimPersona,
    bindingExchangeId: binding.exchangeId, selfReadExchangeId: selfRead.exchangeId, ...(rt.opts?.victimIdentifiers ? { victimIdentifiers: rt.opts.victimIdentifiers } : {}),
  }, scopedMintLedgerFromPlan({ handles: [h] })))
}

async function runAntiAbuseParityPass(rt: PassRuntime): Promise<PassExecutionResult> {
  if (rt.opts?.invalidGuessBody === undefined && !rt.opts?.invalidGuessQuery) return preFail(rt, 'missing_invalid_guess_template')
  if (rt.opts?.validControlBody === undefined && !rt.opts?.validControlQuery) return preFail(rt, 'missing_valid_control_payload')
  const count = Math.max(ANTI_ABUSE_BURST_REQUESTS, Math.floor(rt.opts.burstCount ?? ANTI_ABUSE_BURST_REQUESTS))
  const actor = isAnonId(rt.spec.attackerPersona) ? null : rt.spec.attackerPersona.trim(), burstIds: string[] = []
  for (let i = 0; i < count; i += 1) {
    const val = `kovo_inv_p${rt.pass}_${String(i + 1).padStart(3, '0')}`
    const q = rt.opts.invalidGuessQuery ? Object.fromEntries(Object.entries(rt.opts.invalidGuessQuery).map(([k, v]) => [k, v.split(VALUE_PLACEHOLDER).join(val)])) : undefined
    let body = substituteTemplateValue(rt.opts.invalidGuessBody, { [VALUE_PLACEHOLDER]: val })
    if (rt.opts.varyingPointer && body !== undefined) body = setJsonPointer(body, rt.opts.varyingPointer, val)
    const res = await rt.send({ stepId: `invalid_guess_${i + 1}`, kind: 'variant', persona: actor, operation: { origin: rt.spec.target.origin, method: rt.spec.target.method, path: appendQueryParams(rt.spec.target.path, q) }, refs: i === 0 ? [] : [`invalid_guess_${i}`], arm: 'probe', headers: rt.opts.headers, body })
    burstIds.push(res.exchangeId)
  }
  const ctrl = await rt.send({ stepId: 'valid_control', kind: 'control', persona: actor, operation: { origin: rt.spec.target.origin, method: rt.spec.target.method, path: appendQueryParams(rt.spec.target.path, rt.opts.validControlQuery) }, refs: [`invalid_guess_${count}`], arm: 'control', headers: rt.opts.headers, body: rt.opts.validControlBody })
  return adjudicated(rt, evalV11(rt, { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: burstIds, validControlExchangeId: ctrl.exchangeId }))
}

function runSinglePass(rt: PassRuntime): Promise<PassExecutionResult> {
  switch (rt.spec.hypothesisClass) {
    case 'tenancy_read': return runTenancyReadPass(rt)
    case 'tenancy_write': return runTenancyWriteOrDeletePass(rt, 'write')
    case 'tenancy_delete': return runTenancyWriteOrDeletePass(rt, 'delete')
    case 'secondary_fk_write': return runSecondaryFkWritePass(rt)
    case 'intra_tenant_rbac': return runIntraTenantRbacPass(rt)
    case 'field_scope_rls': return runFieldScopeRlsPass(rt)
    case 'identity_binding': return runIdentityBindingPass(rt)
    case 'anti_abuse_parity': return runAntiAbuseParityPass(rt)
  }
}

/** Pure 8-class `ProofPlan` compiler (zero I/O, deterministic step IR). */
export function compileProofPlan(spec: ProveHypothesisSpec, options?: ProveHypothesisClassOptions): ProofPlan {
  return buildProofPlanIR(spec, options)
}

/** Execute a compiled `ProofPlan` through the 2-pass FSM with isolated `ScopedProofLedger`s and untouched kernel adjudication. */
export async function executeProofPlan(params: ExecuteProofPlanParams): Promise<CompiledProofOutcome> {
  const plan = params.plan ?? compileProofPlan(params.spec, params.options)
  const decodedOp = decodeProtocolRequest({
    origin: plan.spec.target.origin,
    method: plan.spec.target.method,
    path: plan.spec.target.path,
    ...(params.options?.headers ? { headers: params.options.headers } : {}),
    ...(params.options?.probeBody !== undefined ? { body: params.options.probeBody } : {}),
  }).operationKey
  const mkPreFail = (reasonCode: string, steps: readonly ProofStep[], ledger: ScopedProofLedger, reason: string, extra: Record<string, string | number | boolean>): CompiledProofOutcome => ({
    planId: plan.planId, hypothesisClass: plan.spec.hypothesisClass, status: 'precondition_unsynthesizable',
    reasonCode, steps, ledger, confirmed: false, oracleId: plan.spec.hypothesisClass, vulnClass: plan.spec.hypothesisClass,
    reason, rejectedBy: reasonCode, operationKey: decodedOp, exchangeIds: steps.map(s => s.exchangeId).filter((x): x is string => Boolean(x)),
    replayVerifiedCount: 0, pass1Steps: steps === plan.steps ? [] : steps, pass2Steps: [],
    evidence: { compiler: 'prove_hypothesis_compiler', hypothesisClass: plan.spec.hypothesisClass, ...extra },
  })
  const preErr = checkPreconditionSynthesizability(plan.spec, params.options, params.factory)
  if (preErr) return mkPreFail(preErr, plan.steps, emptyScopedLedger(plan.planId), `Precondition unsynthesizable: ${preErr}`, { preconditionUnsynthesizable: true })
  const pass1 = await runLeasedPass(1, `${plan.planId}:p1`, params, plan.spec)
  if (pass1.kind === 'precondition_failed') return mkPreFail(pass1.reasonCode, pass1.steps, pass1.ledger, `Pass 1 precondition failed: ${pass1.reasonCode}`, { pass: 1 })
  const v1 = pass1.verdict
  const fromVerdict = (confirmed: boolean, status: CompiledProofOutcome['status'], reasonCode: string, reason: string, rejectedBy: string | null, replayVerifiedCount: number, pass2Steps: readonly ProofStep[], extraEv: Record<string, string | number | boolean>): CompiledProofOutcome => ({
    planId: plan.planId, hypothesisClass: plan.spec.hypothesisClass, status, reasonCode, steps: pass1.steps, ledger: pass1.ledger,
    confirmed, oracleId: v1.oracleId, vulnClass: v1.vulnClass, reason, rejectedBy, operationKey: v1.operationKey ?? decodedOp,
    exchangeIds: v1.exchangeIds, replayVerifiedCount, pass1Steps: pass1.steps, pass2Steps,
    ...(confirmed && v1.receiptRow ? { receiptRow: v1.receiptRow } : {}),
    evidence: { ...v1.evidence, compiler: 'prove_hypothesis_compiler', hypothesisClass: plan.spec.hypothesisClass, ...extraEv },
  })
  if (!v1.confirmed) {
    const status = classifyProofOutcomeStatus(v1.confirmed, v1.rejectedBy, pass1.variantStatus, plan.spec.hypothesisClass)
    return fromVerdict(v1.confirmed, status, v1.rejectedBy ?? status, v1.reason, v1.rejectedBy, 0, [], { pass: 1 })
  }
  if (params.replayPasses === 1) return fromVerdict(v1.confirmed, classifyProofOutcomeStatus(v1.confirmed, v1.rejectedBy), 'confirmed', v1.reason, v1.rejectedBy, 1, [], { replayVerifiedCount: 1 })
  const pass2 = await runLeasedPass(2, `${plan.planId}:p2`, params, plan.spec)
  if (pass2.kind === 'precondition_failed' || !pass2.verdict.confirmed) {
    const rej = pass2.kind === 'precondition_failed' ? pass2.reasonCode : (pass2.verdict.rejectedBy ?? 'pass2_rejected')
    return fromVerdict(false, 'inconclusive', `pass2_not_reproduced:${rej}`, `Clean replay pass 2/2 did not reproduce (${rej}).`, rej, 1, pass2.steps, { pass2RejectedBy: rej })
  }
  const confirmed = v1.confirmed && pass2.verdict.confirmed
  return fromVerdict(confirmed, classifyProofOutcomeStatus(confirmed, v1.rejectedBy), confirmed ? 'confirmed' : (v1.rejectedBy ?? 'inconclusive'), v1.reason, v1.rejectedBy, 2, pass2.steps, { replayVerifiedCount: 2 })
}
