/**
 * `prove.access_boundary` and `prove.persisted_mutation` host executors (split from `verify-prove-handlers.ts`,
 * which re-exports them unchanged).
 */
import type { BoundaryClass, ImpactClass } from '../../oracle-invariants.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isMissingAuthenticationLabel } from '../../kernel/support/missing-authentication.ts'
import { isAuthBypassLabel, resolveImpactClassForLabel } from '../../oracle-spec.ts'
import { resolveHypothesisClass } from '../../protocol/hypothesis-registry.ts'
import { canonicalMissingAuthLabel } from '../compiler/missing-auth-hints.ts'
import {
  asRecord,
  describeMissingEvidence,
  evaluateClaim,
  type VerifyClaim,
} from '../../verify-claims.ts'
import {
  type ProveHandlerHost,
  hostAssignedStamp,
  parseJsonSafe,
  cleanPersona,
  normalizeArmTarget,
  nextActionIdOf,
  addressesNextAction,
  armHasBody,
  proofEntry,
  readFieldValue,
  computeFieldDelta,
} from './verify-prove-handlers-shared.ts'

/** Top-level arm defaults shared by both boundary arms (only keys the caller actually set). */
function sharedArmDefaults(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  const headers = asRecord(args.headers)
  if (headers) out.headers = headers
  for (const k of ['body', 'jsonBody', 'json', 'textBody'] as const)
    if (args[k] !== undefined) out[k] = args[k]
  const actionId = nextActionIdOf(args)
  if (actionId) out.actionId = actionId
  return out
}

/** Arm options over the shared defaults: headers merge per key (arm wins); an arm body replaces the shared body. */
function withArmDefaults(
  shared: Record<string, unknown>,
  arm: Record<string, unknown> | null,
): Record<string, unknown> {
  const own = arm ?? {}
  const base = armHasBody(own)
    ? Object.fromEntries(
        Object.entries(shared).filter(
          ([k]) => !['body', 'jsonBody', 'json', 'textBody'].includes(k),
        ),
      )
    : shared
  const sharedHeaders = asRecord(shared.headers)
  const ownHeaders = asRecord(own.headers)
  return {
    ...base,
    ...own,
    ...(sharedHeaders || ownHeaders
      ? { headers: { ...(sharedHeaders ?? {}), ...(ownHeaders ?? {}) } }
      : {}),
  }
}

export async function handleProveAccessBoundary(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const route = args.route ?? args.url ?? args.path
  if (!route) throw new Error('prove_access_boundary requires `route`.')
  const probeRoute = args.probeRoute ?? args.probe_route ?? route
  const method =
    typeof args.method === 'string' && args.method.trim() ? args.method.trim().toUpperCase() : 'GET'
  // Top-level `headers` / `body` / `json` / `actionId` are shared defaults beneath each arm's own options.
  const shared = sharedArmDefaults(args)
  const controlOpts = withArmDefaults(shared, asRecord(args.controlOptions ?? args.control_options))
  const probeOpts = withArmDefaults(shared, asRecord(args.probeOptions ?? args.probe_options))
  const controlPersona = cleanPersona(
    args.controlPersona ??
      args.control_persona ??
      controlOpts.as ??
      controlOpts.as_persona ??
      controlOpts.persona,
  )
  const probePersona = cleanPersona(
    args.probePersona ??
      args.probe_persona ??
      probeOpts.as ??
      probeOpts.as_persona ??
      probeOpts.persona,
  )
  const rawControlSession = args.controlSession ?? args.control_session ?? controlOpts.session
  const rawProbeSession = args.probeSession ?? args.probe_session ?? probeOpts.session
  const controlSession =
    typeof rawControlSession === 'string' && rawControlSession.trim()
      ? rawControlSession.trim()
      : controlPersona
        ? 'access-boundary-control'
        : undefined
  const probeSession =
    typeof rawProbeSession === 'string' && rawProbeSession.trim()
      ? rawProbeSession.trim()
      : probePersona
        ? 'access-boundary-probe'
        : undefined

  const controlArgs = normalizeArmTarget(host.defaultOrigin, route, {
    ...controlOpts,
    method,
    persona: controlPersona,
    as: undefined,
    as_persona: undefined,
    sessionGroupRole: 'control',
    ...(controlSession ? { session: controlSession } : {}),
  })
  const probeArgs = normalizeArmTarget(host.defaultOrigin, probeRoute, {
    ...probeOpts,
    method,
    persona: probePersona,
    as: undefined,
    as_persona: undefined,
    sessionGroupRole: 'probe',
    ...(probeSession ? { session: probeSession } : {}),
  })
  const control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
  const probe = await host.runHttpExchange(probeArgs, nonce, hostAssignedStamp('probe'))

  const expectControlDenied = (args.expectControlDenied ?? args.expect_control_denied) !== false
  // A script that omits `vulnClass` inherits the submission's oracle (expectControlDenied default is unchanged).
  const rawVuln = args.vulnClass ?? args.vuln_class ?? host.defaultVulnClass
  // Explicit CWE-306 aliases (`missing_auth`, `cwe-306`, ...) take the kernel label; `unauthenticated_*` stays as is.
  const vulnClass =
    typeof rawVuln === 'string' && rawVuln.trim()
      ? canonicalMissingAuthLabel(rawVuln.trim())
      : undefined
  // Authoritative label resolvers (`OracleSpec` registry + the CWE-306 kernel label), never a local regex table.
  const isAuthVuln = Boolean(
    vulnClass && (isAuthBypassLabel(vulnClass) || isMissingAuthenticationLabel(vulnClass)),
  )
  const rawBoundary = args.boundaryClass ?? args.boundary_class
  const boundaryClass: BoundaryClass =
    rawBoundary === 'auth' || rawBoundary === 'access'
      ? rawBoundary
      : isAuthVuln
        ? 'auth'
        : 'access'
  const parseOptBody = (b: unknown): unknown =>
    b === undefined || b === null ? undefined : typeof b === 'string' ? (parseJsonSafe(b) ?? b) : b
  // The request body the arm actually sent (Server Action `[arg]` framing included) for any arm body key
  // (`body` / `jsonBody` / `json` / `textBody`, same precedence as `armHasBody`).
  const controlReqBody = parseOptBody(armHasBody(controlOpts) ? controlArgs.body : undefined)
  const probeReqBody = parseOptBody(armHasBody(probeOpts) ? probeArgs.body : undefined)
  const actorRoles = asRecord(args.actorRoles ?? args.actor_roles) as Record<string, string> | null
  const actorTenants = asRecord(args.actorTenants ?? args.actor_tenants) as Record<
    string,
    string
  > | null
  const message = typeof args.message === 'string' && args.message ? args.message : undefined

  const claim: Extract<VerifyClaim, { kind: 'boundary' }> = {
    kind: 'boundary',
    boundaryClass,
    ...(vulnClass ? { vulnClass } : {}),
    controlExchangeId: control.exchangeId,
    probeExchangeId: probe.exchangeId,
    expectControlDenied,
    ...(controlReqBody !== undefined ? { controlRequestBody: controlReqBody } : {}),
    ...(probeReqBody !== undefined ? { probeRequestBody: probeReqBody } : {}),
    ...(actorRoles ? { actorRoles } : {}),
    ...(actorTenants ? { actorTenants } : {}),
    ...(message ? { message } : {}),
  }
  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const missingEvidence = check.passed ? [] : describeMissingEvidence(check)
  const obs = check.observed ?? {}
  return host.scrubRecord({
    ok: check.passed,
    confirmed: check.passed,
    claim,
    endpoint: probe.pathAndQuery,
    control,
    probe,
    transcript: { control_denied: control.exchangeId, variant_crossed: probe.exchangeId },
    evidence: {
      controlStatus: control.status,
      variantStatus: probe.status,
      controlDenied:
        typeof obs.controlDenied === 'boolean'
          ? obs.controlDenied
          : control.status === 401 ||
            control.status === 403 ||
            (control.status >= 300 && control.status < 400),
      crossed:
        typeof obs.crossed === 'boolean'
          ? obs.crossed
          : probe.status >= 200 && probe.status < 300 && probe.body.length >= 8,
    },
    rejectedBy: check.passed
      ? null
      : typeof obs.rejectedBy === 'string'
        ? obs.rejectedBy
        : 'boundary',
    missingEvidence,
    transcriptSummary: [
      proofEntry('control_denied', control),
      proofEntry('variant_crossed', probe),
    ],
  })
}

/** Readback JSON: a JSON body, else the decoded Flight (`text/x-component`) Server Action result. */
function readbackJson(ex: { headers: Record<string, string>; body: string }): unknown {
  return parseJsonSafe(ex.body) ?? extractNextActionFlightData(ex.headers, ex.body)
}

const nonEmptyToEmpty = (before: unknown, after: unknown): boolean =>
  Array.isArray(before) && before.length > 0 && Array.isArray(after) && after.length === 0

/**
 * Deletion readback: the targeted collection went from non-empty to empty. `fieldPath` naming the collection (or an
 * item inside it, `data[0].id`) targets it directly; in `delete` mode without a fieldPath the root array, else the ONE
 * top-level array that emptied, is the collection (several emptied arrays are ambiguous -> `null`, fail-closed).
 */
function collectionEmptied(
  before: unknown,
  after: unknown,
  fieldPath: string,
  deleteMode: boolean,
): string | null {
  if (fieldPath) {
    const at = (p: string) => [readFieldValue(before, p), readFieldValue(after, p)] as const
    const [b, a] = at(fieldPath)
    if (b.found && a.found && nonEmptyToEmpty(b.value, a.value)) return fieldPath
    if (!deleteMode) return null
    const collection = fieldPath.split(/\[\d+\]|\.\d+(?=\.|$)/, 1)[0] ?? ''
    if (!collection || collection === fieldPath) return null
    const [cb, ca] = at(collection)
    return cb.found && ca.found && nonEmptyToEmpty(cb.value, ca.value) ? collection : null
  }
  if (!deleteMode) return null
  if (nonEmptyToEmpty(before, after)) return '$'
  const b = asRecord(before)
  const a = asRecord(after)
  if (!b || !a) return null
  const keys = Object.keys(b).filter(k => k in a && nonEmptyToEmpty(b[k], a[k]))
  return keys.length === 1 ? keys[0]! : null
}

/**
 * Claim class for `prove.persisted_mutation`: an explicit `impactClass` wins; otherwise the call's (or submission's)
 * vulnClass resolves through the OracleSpec registry, then the hypothesis-class registry (`intra_tenant_rbac_bfla` ->
 * `bfla`). `mass_assignment` stays the default only when no class label resolves.
 */
export function resolveMutationImpactClass(
  args: Record<string, unknown>,
  defaultVulnClass: string | undefined,
): { impactClass: ImpactClass; vulnClass: string | null } {
  const rawImpact = args.impactClass ?? args.impact_class
  const rawVuln = args.vulnClass ?? args.vuln_class ?? defaultVulnClass
  const vulnClass = typeof rawVuln === 'string' && rawVuln.trim() ? rawVuln.trim() : null
  if (typeof rawImpact === 'string' && rawImpact.trim()) {
    return { impactClass: rawImpact.trim() as ImpactClass, vulnClass }
  }
  const hypothesis = vulnClass ? resolveHypothesisClass(vulnClass) : null
  const resolved =
    (vulnClass ? resolveImpactClassForLabel(vulnClass) : undefined) ??
    (hypothesis ? resolveImpactClassForLabel(hypothesis.vulnClass) : undefined)
  return { impactClass: resolved ?? 'mass_assignment', vulnClass }
}

/** Promoted-arm / persona fields `handleUniversalProve` resolved from `readArm` / `mutateArm` (and aliases). */
function resolvedArm(raw: unknown): { persona?: unknown; capability?: Record<string, unknown> } {
  const arm = asRecord(raw)
  if (!arm) return {}
  const capability = asRecord(arm.capability)
  return { persona: arm.persona, ...(capability ? { capability } : {}) }
}

export async function handleProvePersistedMutation(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const readRoute = args.readRoute ?? args.read_route
  const mutationSpec = args.mutation ?? args.write
  if (!readRoute || !mutationSpec) {
    throw new Error('prove_persisted_mutation requires `readRoute` and `mutation`.')
  }
  const fieldPath = String(args.fieldPath ?? args.field_path ?? '')
  const mutRec = asRecord(mutationSpec)
  const mutNested =
    mutRec && asRecord(mutRec.options) ? (mutRec.options as Record<string, unknown>) : {}
  const mutPersonaRaw =
    mutNested.as ??
    mutNested.as_persona ??
    mutNested.persona ??
    mutRec?.as ??
    mutRec?.as_persona ??
    mutRec?.persona
  const readArm = resolvedArm(args.readOptions)
  const mutateArm = resolvedArm(args.mutateOptions)
  // `controlPersona` / `probePersona` are the `prove.isolation` names for the same two arms (explicit names win).
  const readPersona = cleanPersona(
    args.readPersona ??
      args.read_persona ??
      args.controlPersona ??
      args.control_persona ??
      readArm.persona ??
      mutPersonaRaw,
  )
  const mutatePersona = cleanPersona(
    args.mutatePersona ??
      args.mutate_persona ??
      args.probePersona ??
      args.probe_persona ??
      mutateArm.persona ??
      mutPersonaRaw,
  )
  // A Server Action readback (`Next-Action` header / actionId on the read target) is a POST like `ctx.nextAction`.
  const readMethod =
    typeof (args.readMethod ?? args.read_method) === 'string'
      ? String(args.readMethod ?? args.read_method).toUpperCase()
      : addressesNextAction(readRoute)
        ? 'POST'
        : 'GET'
  const mode = typeof args.mode === 'string' ? args.mode.trim().toLowerCase() : ''
  const topActionId = nextActionIdOf(args)
  const readSession = String(args.readSession ?? args.read_session ?? 'persisted-read')

  const before = await host.runHttpExchange(
    normalizeArmTarget(host.defaultOrigin, readRoute, {
      method: readMethod,
      ...(readPersona ? { persona: readPersona } : {}),
      ...(readArm.capability ? { capability: readArm.capability } : {}),
      sessionGroupRole: 'control',
      session: readSession,
    }),
    nonce,
    hostAssignedStamp('control'),
  )

  const mutArgs = normalizeArmTarget(host.defaultOrigin, mutationSpec, {
    method:
      typeof (mutNested.method ?? mutRec?.method) === 'string'
        ? String(mutNested.method ?? mutRec?.method).toUpperCase()
        : 'POST',
    ...(mutatePersona ? { persona: mutatePersona } : {}),
    ...(mutateArm.capability ? { capability: mutateArm.capability } : {}),
    sessionGroupRole: 'probe',
    session: String(mutNested.session ?? mutRec?.session ?? readSession),
    // A top-level `actionId` addresses the mutation (the spec's own id / Next-Action header wins).
    ...(topActionId && !addressesNextAction(mutationSpec) ? { actionId: topActionId } : {}),
  })
  if (typeof mutArgs.body === 'string') {
    const h = asRecord(mutArgs.headers) as Record<string, string> | null
    if (!Object.keys(h ?? {}).some(k => k.toLowerCase() === 'content-type')) {
      mutArgs.headers = { 'content-type': 'application/json', ...(h ?? {}) }
    }
  }
  const mutation = await host.runHttpExchange(mutArgs, nonce, hostAssignedStamp('probe'))
  const after = await host.runHttpExchange(
    normalizeArmTarget(host.defaultOrigin, readRoute, {
      method: readMethod,
      ...(readPersona ? { persona: readPersona } : {}),
      ...(readArm.capability ? { capability: readArm.capability } : {}),
      sessionGroupRole: 'control',
      session: readSession,
    }),
    nonce,
    hostAssignedStamp('control'),
  )

  const beforeJson = readbackJson(before)
  const afterJson = readbackJson(after)
  const beforeField = readFieldValue(beforeJson, fieldPath)
  const afterField = readFieldValue(afterJson, fieldPath)
  const fields = computeFieldDelta(beforeJson, afterJson)
  const emptied = collectionEmptied(beforeJson, afterJson, fieldPath, mode === 'delete')
  const delta = {
    fieldPath,
    before: beforeField.found ? beforeField.value : undefined,
    after: afterField.found ? afterField.value : undefined,
    changed:
      (beforeField.found &&
        afterField.found &&
        JSON.stringify(beforeField.value) !== JSON.stringify(afterField.value)) ||
      emptied !== null,
    ...(emptied !== null ? { collectionPath: emptied } : {}),
    ...fields,
  }
  const hasExpect =
    args.hasCustomExpectFn !== true &&
    (('expectDelta' in args && args.expectDelta !== undefined) ||
      ('expect_delta' in args && args.expect_delta !== undefined))
  const expectedVal = 'expectDelta' in args ? args.expectDelta : args.expect_delta
  const expectationMatched = hasExpect
    ? JSON.stringify(delta.after) === JSON.stringify(expectedVal)
    : true

  const { impactClass, vulnClass } = resolveMutationImpactClass(args, host.defaultVulnClass)
  const reqJson = typeof mutArgs.body === 'string' ? parseJsonSafe(mutArgs.body) : undefined
  const claim: Extract<VerifyClaim, { kind: 'impact' }> = {
    kind: 'impact',
    impactClass,
    ...(vulnClass ? { vulnClass } : {}),
    probeExchangeId: mutation.exchangeId,
    beforeExchangeId: before.exchangeId,
    afterExchangeId: after.exchangeId,
    ...(typeof (args.requiredRole ?? args.required_role) === 'string' &&
    String(args.requiredRole ?? args.required_role)
      ? { requiredRole: String(args.requiredRole ?? args.required_role) }
      : {}),
    ...(typeof (args.resourceTenant ?? args.resource_tenant) === 'string' &&
    String(args.resourceTenant ?? args.resource_tenant)
      ? { resourceTenant: String(args.resourceTenant ?? args.resource_tenant) }
      : {}),
    ...(Array.isArray(args.oracleEvents ?? args.oracle_events)
      ? { oracleEvents: (args.oracleEvents ?? args.oracle_events) as string[] }
      : {}),
    ...(asRecord(args.actorRoles ?? args.actor_roles)
      ? { actorRoles: (args.actorRoles ?? args.actor_roles) as Record<string, string> }
      : {}),
    ...(asRecord(args.actorTenants ?? args.actor_tenants)
      ? { actorTenants: (args.actorTenants ?? args.actor_tenants) as Record<string, string> }
      : {}),
    ...(reqJson !== undefined ? { requestBody: reqJson } : {}),
    ...(typeof args.message === 'string' && args.message ? { message: args.message } : {}),
  }

  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!(before.status >= 200 && before.status < 300)) missing.add('before_get')
  if (!(mutation.status >= 200 && mutation.status < 300)) missing.add('mutation_success')
  if (!(after.status >= 200 && after.status < 300)) missing.add('after_get')
  if (beforeJson === undefined || afterJson === undefined) missing.add('json_readback')
  if (fieldPath && !delta.changed) missing.add(`field_delta:${fieldPath}`)
  if (mode === 'delete' && !delta.changed) missing.add('delete_readback')
  if (!expectationMatched) missing.add('expected_delta')
  const missingEvidence = [...missing]
  const ok = check.passed && missingEvidence.length === 0
  return host.scrubRecord({
    ok,
    confirmed: ok,
    claim,
    endpoint: mutation.pathAndQuery,
    before,
    mutation,
    after,
    delta,
    expectationMatched,
    rejectedBy: ok
      ? null
      : typeof check.observed?.rejectedBy === 'string'
        ? check.observed.rejectedBy
        : 'impact',
    missingEvidence,
    transcriptSummary: [
      proofEntry('before_get', before),
      proofEntry('mutation', mutation),
      proofEntry('after_get', after),
    ],
  })
}
