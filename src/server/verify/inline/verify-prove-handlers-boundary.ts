/**
 * `prove.access_boundary` and `prove.persisted_mutation` host executors (split from `verify-prove-handlers.ts`,
 * which re-exports them unchanged).
 */
import type { BoundaryClass, ImpactClass } from '../../oracle-invariants.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isMissingAuthenticationLabel } from '../../kernel/support/missing-authentication.ts'
import { isAuthBypassLabel } from '../../oracle-spec.ts'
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
  proofEntry,
  readFieldValue,
  computeFieldDelta,
} from './verify-prove-handlers-shared.ts'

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
  const controlOpts = asRecord(args.controlOptions ?? args.control_options) ?? {}
  const probeOpts = asRecord(args.probeOptions ?? args.probe_options) ?? {}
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
  const rawVuln = args.vulnClass ?? args.vuln_class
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
  const controlReqBody = parseOptBody(controlOpts.body)
  const probeReqBody = parseOptBody(probeOpts.body)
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
  const readPersona = cleanPersona(args.readPersona ?? args.read_persona ?? mutPersonaRaw)
  const mutatePersona = cleanPersona(args.mutatePersona ?? args.mutate_persona ?? mutPersonaRaw)
  const readMethod =
    typeof (args.readMethod ?? args.read_method) === 'string'
      ? String(args.readMethod ?? args.read_method).toUpperCase()
      : 'GET'
  const readSession = String(args.readSession ?? args.read_session ?? 'persisted-read')

  const before = await host.runHttpExchange(
    normalizeArmTarget(host.defaultOrigin, readRoute, {
      method: readMethod,
      ...(readPersona ? { persona: readPersona } : {}),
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
    sessionGroupRole: 'probe',
    session: String(mutNested.session ?? mutRec?.session ?? readSession),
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
      sessionGroupRole: 'control',
      session: readSession,
    }),
    nonce,
    hostAssignedStamp('control'),
  )

  const beforeJson = parseJsonSafe(before.body)
  const afterJson = parseJsonSafe(after.body)
  const beforeField = readFieldValue(beforeJson, fieldPath)
  const afterField = readFieldValue(afterJson, fieldPath)
  const fields = computeFieldDelta(beforeJson, afterJson)
  const delta = {
    fieldPath,
    before: beforeField.found ? beforeField.value : undefined,
    after: afterField.found ? afterField.value : undefined,
    changed:
      beforeField.found &&
      afterField.found &&
      JSON.stringify(beforeField.value) !== JSON.stringify(afterField.value),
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

  const rawImpact = args.impactClass ?? args.impact_class
  const impactClass: ImpactClass = (
    typeof rawImpact === 'string' && rawImpact.trim() ? rawImpact.trim() : 'mass_assignment'
  ) as ImpactClass
  const reqJson = typeof mutArgs.body === 'string' ? parseJsonSafe(mutArgs.body) : undefined
  const claim: Extract<VerifyClaim, { kind: 'impact' }> = {
    kind: 'impact',
    impactClass,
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
