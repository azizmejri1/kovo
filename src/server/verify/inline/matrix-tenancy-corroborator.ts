/**
 * Trusted Host Corroborator for V10 Matrix-Sweep Tenancy & Intra-Tenant RBAC Confirmation (layer `verify`).
 *
 * Bridges `src/server/engine/matrix-sweep-confirm.ts` (layer `v9`, which cannot value-import `kernel`) to the
 * ONE authoritative confirmation kernel (`createKernel().evaluateTenancyCanary` / `evaluateIntraTenantRbac`)
 * and persists kernel-confirmed verdicts strictly through `Store.createReplaySpec` + `Store.upsertChainFinding`
 * (zero direct DB writes, zero kernel bypasses). Every exchange cited in a receipt must come from real
 * host-brokered traffic.
 */
import { createHash } from 'node:crypto'
import { personaHandle, type CodeLocation, type Finding, type HttpMethod } from '../../../domain.ts'
import { httpChainReplaySpecSchema, type DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { resolveVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { normalizeEndpointTemplate, normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import {
  createKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../../store.ts'

export type MatrixTenancyOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'

export type MatrixTenancyCorroborationRequest =
  | {
      readonly kind: 'tenancy_canary'
      readonly input: TenancyCanaryInput
      readonly vulnClass?: 'cross_tenant_data_access' | 'cross_tenant_write'
      readonly titleHint?: string
    }
  | {
      readonly kind: 'intra_tenant_rbac_bfla'
      readonly input: IntraTenantRbacInput
      readonly vulnClass?: 'bfla' | 'mass_assignment'
      readonly titleHint?: string
    }

export interface MatrixTenancyCorroborationOutcome {
  readonly confirmed: boolean
  readonly oracleId: MatrixTenancyOracleId
  readonly reason: string
  readonly rejectedBy: string | null
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
  readonly category: string
  readonly cwe: string
  readonly severity: 'high' | 'medium'
  readonly title: string
  readonly exchangeIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow
  readonly probeExchangeId: string
  readonly replayExchanges?: readonly (TenancyCanaryExchange | IntraTenantRbacExchange)[]
  readonly verdict: TenancyCanaryVerdict | IntraTenantRbacVerdict
}

const VALID_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const SENSITIVE_HDR_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i
const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

function safeMethod(raw: string): HttpMethod {
  const u = raw.trim().toUpperCase()
  return (VALID_METHODS.has(u) ? u : 'GET') as HttpMethod
}

function sanitizeHeaders(
  headers: Readonly<Record<string, string>> | undefined,
  secrets: readonly NamedSecret[],
): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers) return out
  for (const [k, v] of Object.entries(headers)) {
    if (SENSITIVE_HDR_RE.test(k)) continue
    out[k] = redact(String(v), secrets).slice(0, 500)
  }
  return out
}

function safePersona(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined
  const t = raw.trim()
  if (!t || /^(?:anon|anonymous)$/i.test(t)) return undefined
  const parsed = personaHandle.safeParse(t)
  return parsed.success ? parsed.data : undefined
}

function canonicalBody(body: unknown, secrets: readonly NamedSecret[]): string | undefined {
  if (body === undefined || body === null) return undefined
  const raw = typeof body === 'string' ? body : JSON.stringify(body)
  return raw ? redact(raw, secrets).slice(0, 4096) : undefined
}

function toReplayStep(
  id: string,
  role: 'setup' | 'control' | 'probe' | 'cleanup',
  description: string,
  ex: TenancyCanaryExchange | IntraTenantRbacExchange,
  secrets: readonly NamedSecret[],
) {
  const persona = safePersona(ex.actorPersona)
  const headers = sanitizeHeaders(ex.requestHeaders, secrets)
  const body = canonicalBody(ex.requestBody, secrets)
  const path = ex.path.startsWith('/') ? ex.path : `/${ex.path}`
  return {
    id,
    role,
    description: description.slice(0, 240),
    request: {
      origin: ex.origin,
      method: safeMethod(ex.method),
      pathAndQuery: path.slice(0, 1024),
      headers,
      ...(body !== undefined ? { body } : {}),
      ...(persona ? { persona } : {}),
    },
  }
}

function uniqueExchanges<T extends { readonly exchangeId: string }>(list: ReadonlyArray<T | undefined>): T[] {
  const seen = new Set<string>()
  const out: T[] = []
  for (const ex of list) {
    if (!ex || !ex.exchangeId || seen.has(ex.exchangeId)) continue
    seen.add(ex.exchangeId)
    out.push(ex)
  }
  return out
}

function taxonomyFor(vulnClass: string): { readonly category: string; readonly cwe: string } {
  const tax = resolveVulnTaxonomy(vulnClass)
  if (tax) return { category: vulnClass, cwe: tax.cwe }
  return { category: 'broken_access_control', cwe: 'CWE-862' }
}

/**
 * Evaluate a deterministic matrix-sweep candidate synchronously through `createKernel()`'s
 * authoritative `evaluateTenancyCanary` or `evaluateIntraTenantRbac` oracle. Fail-closed.
 */
export function evaluateMatrixTenancyCorroboration(
  req: MatrixTenancyCorroborationRequest,
): MatrixTenancyCorroborationOutcome {
  const kernel = createKernel()

  if (req.kind === 'tenancy_canary') {
    const verdict = kernel.evaluateTenancyCanary(req.input)
    const probe = req.input.probeExchange
    const vulnClass = req.vulnClass ?? (req.input.mode === 'read' ? 'cross_tenant_data_access' : 'cross_tenant_write')
    const { category, cwe } = taxonomyFor(vulnClass)
    const cleanPath = (probe.path.split('?')[0] ?? probe.path) || '/'
    const title = (req.titleHint ?? `Cross-tenant ${req.input.mode} isolation bypass on ${probe.method.toUpperCase()} ${cleanPath}`).slice(0, 200)
    const anonHit = verdict.evidence.controlExchangeId
      ? [...(req.input.anonExchanges ?? []), ...(req.input.controlExchanges ?? []), ...(req.input.transcript ?? [])]
        .find(e => e.exchangeId === verdict.evidence.controlExchangeId)
      : req.input.anonExchanges?.[0]
    const replayExchanges = uniqueExchanges([
      req.input.victimSetupExchange,
      req.input.attackerBaselineExchange,
      req.input.beforeReadExchange,
      probe,
      req.input.afterReadExchange,
      anonHit,
    ])
    const exchangeIds = replayExchanges.map(e => e.exchangeId)
    const receiptRow: ReplayProofReceiptRow | undefined = verdict.confirmed
      ? {
          receipt: {
            vulnClass,
            target: { origin: probe.origin, method: probe.method.toUpperCase(), pathAndQuery: cleanPath },
            exchangeIds,
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: `tenancy_canary:${req.input.mode} (${verdict.evidence.attackerTenant ?? 'attacker'} -> ${verdict.evidence.victimTenant ?? 'victim'})`,
          },
          verification: {
            confirmed: verdict.confirmed,
            vulnClass,
            rule: 'tenancy_canary',
            reason: verdict.reason,
            observed: `Host-minted 128-bit canary crossed tenant boundary (${verdict.evidence.attackerTenant} -> ${verdict.evidence.victimTenant}${req.input.mode === 'secondary_fk_write' && req.input.secondaryFkField ? `, fk=${req.input.secondaryFkField}` : ''}) on ${verdict.operationKey ?? cleanPath}.`,
            expected: `Cross-tenant ${req.input.mode} must be denied with zero canary leakage or mutation.`,
          },
        }
      : undefined
    return {
      confirmed: verdict.confirmed,
      oracleId: 'tenancy_canary',
      reason: verdict.reason,
      rejectedBy: verdict.rejectedBy,
      origin: probe.origin,
      method: probe.method.toUpperCase(),
      path: cleanPath,
      vulnClass,
      category,
      cwe,
      severity: 'high',
      title,
      exchangeIds,
      ...(receiptRow ? { receiptRow } : {}),
      probeExchangeId: probe.exchangeId,
      replayExchanges,
      verdict,
    }
  }

  const verdict = kernel.evaluateIntraTenantRbac(req.input)
  const probe = req.input.probeExchange
  const vulnClass = req.vulnClass ?? (req.input.premise?.kind === 'role_defining_mutation' && req.input.premise.effectKind === 'role_change'
    ? 'mass_assignment' : 'bfla')
  const { category, cwe } = taxonomyFor(vulnClass)
  const cleanPath = (probe.path.split('?')[0] ?? probe.path) || '/'
  const title = (req.titleHint ?? `Intra-tenant authorization bypass (${verdict.evidence.actorRole ?? 'member'} < ${verdict.evidence.requiredRole ?? 'owner'}) on ${probe.method.toUpperCase()} ${cleanPath}`).slice(0, 200)
  const anonHit = verdict.evidence.anonControlId
    ? [...(req.input.anonExchanges ?? []), ...(req.input.controlExchanges ?? []), ...(req.input.transcript ?? [])]
      .find(e => e.exchangeId === verdict.evidence.anonControlId)
    : req.input.anonExchanges?.[0]
  const replayExchanges = uniqueExchanges([
    req.input.privilegedControlExchange,
    req.input.capabilityUnlockBeforeExchange,
    req.input.beforeReadExchange,
    probe,
    req.input.capabilityUnlockAfterExchange,
    req.input.afterReadExchange,
    anonHit,
  ])
  const exchangeIds = replayExchanges.map(e => e.exchangeId)
  const receiptRow: ReplayProofReceiptRow | undefined = verdict.confirmed
    ? {
        receipt: {
          vulnClass,
          target: { origin: probe.origin, method: probe.method.toUpperCase(), pathAndQuery: cleanPath },
          exchangeIds,
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `intra_tenant_rbac_bfla (${verdict.evidence.actorRole ?? 'member'} -> ${verdict.evidence.requiredRole ?? 'owner'})`,
        },
        verification: {
          confirmed: verdict.confirmed,
          vulnClass,
          rule: 'intra_tenant_rbac_bfla',
          reason: verdict.reason,
          observed: `${verdict.evidence.actorRole ?? 'member'} performed ${verdict.evidence.requiredRole ?? 'owner'}-restricted operation on ${verdict.operationKey ?? cleanPath} (readbackVerified=${verdict.evidence.readbackVerified}).`,
          expected: `Non-${verdict.evidence.requiredRole ?? 'owner'} tenant member must be denied.`,
        },
      }
    : undefined
  return {
    confirmed: verdict.confirmed,
    oracleId: 'intra_tenant_rbac_bfla',
    reason: verdict.reason,
    rejectedBy: verdict.rejectedBy,
    origin: probe.origin,
    method: probe.method.toUpperCase(),
    path: cleanPath,
    vulnClass,
    category,
    cwe,
    severity: 'high',
    title,
    exchangeIds,
    ...(receiptRow ? { receiptRow } : {}),
    probeExchangeId: probe.exchangeId,
    replayExchanges,
    verdict,
  }
}

/** Deterministic finding ID: one confirmed finding per (run, oracle, origin, method, cleanPath). */
export function matrixTenancyFindingId(
  runId: string,
  outcome: Pick<MatrixTenancyCorroborationOutcome, 'oracleId' | 'origin' | 'method' | 'path'>,
): string {
  const cleanPath = (outcome.path.split('?')[0] ?? outcome.path) || '/'
  return `mxs-${sha256Hex(`${runId}|${outcome.oracleId}|${outcome.origin.toLowerCase()}|${outcome.method.toUpperCase()}|${cleanPath}`).slice(0, 24)}`
}

/** Page size for the run endpoint-inventory scan; the scan pages until exhausted (no silent truncation). */
const ENDPOINT_SCAN_PAGE = 500

/**
 * Resolve the run's endpoint-inventory row for a confirmed matrix finding: an exact `(origin, method, pathTemplate)`
 * row first, then any row whose template shape matches the concrete path (`/surveys/:surveyId` ≡ `/surveys/<cuid>`),
 * else register a `surface_probe` row under the normalized template. Never returns without an endpoint id.
 * Returns the row's canonical `pathTemplate` and static `codeLocation` (when recon recorded one) next to the concrete path.
 */
export function resolveMatrixTenancyEndpoint(
  storage: Pick<Store, 'listEndpoints' | 'upsertEndpoint'>,
  run: Pick<Run, 'id' | 'scopeRevision'>,
  outcome: Pick<MatrixTenancyCorroborationOutcome, 'origin' | 'method' | 'path' | 'vulnClass'>,
): { readonly endpointId: string; readonly method: HttpMethod; readonly path: string; readonly pathTemplate: string; readonly codeLocation: CodeLocation | null } {
  const method = safeMethod(outcome.method)
  const rawPath = (outcome.path.split(/[?#]/, 1)[0] ?? '') || '/'
  const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  const origin = normalizeOrigin(outcome.origin)
  const shape = normalizeEndpointTemplate(path)
  let shapeMatch: { readonly id: string; readonly pathTemplate: string; readonly codeLocation: CodeLocation | null } | undefined
  for (let offset = 0; ; offset += ENDPOINT_SCAN_PAGE) {
    const page = storage.listEndpoints(run.id, { method, orderBy: 'updated', limit: ENDPOINT_SCAN_PAGE, offset })
    for (const ep of page) {
      if (normalizeOrigin(ep.origin) !== origin) continue
      if (ep.pathTemplate === path) return { endpointId: ep.id, method, path, pathTemplate: ep.pathTemplate, codeLocation: ep.codeLocation ?? null }
      if (!shapeMatch && normalizeEndpointTemplate(ep.pathTemplate) === shape) shapeMatch = ep
    }
    if (page.length < ENDPOINT_SCAN_PAGE) break
  }
  if (shapeMatch) return { endpointId: shapeMatch.id, method, path, pathTemplate: shapeMatch.pathTemplate, codeLocation: shapeMatch.codeLocation ?? null }
  const row = storage.upsertEndpoint({
    runId: run.id, scopeRevision: run.scopeRevision, origin: outcome.origin, method,
    pathTemplate: normalizeEndpointTemplate(path, { preserveCase: true }), source: 'surface_probe',
    testedClasses: [outcome.vulnClass],
  })
  return { endpointId: row.id, method, path, pathTemplate: row.pathTemplate, codeLocation: row.codeLocation ?? null }
}

function buildMatrixTenancyReplaySpec(
  outcome: MatrixTenancyCorroborationOutcome,
  secrets: readonly NamedSecret[],
): DeclarativeReplaySpec {
  const exList = outcome.replayExchanges ?? []
  const steps = exList.slice(0, 6).map((ex, idx) => {
    const isAnon = !safePersona(ex.actorPersona)
    const role: 'setup' | 'control' | 'probe' | 'cleanup' = ex.exchangeId === outcome.probeExchangeId
      ? 'probe'
      : isAnon ? 'control' : 'setup'
    return toReplayStep(`mxs_step_${idx + 1}`, role, `Host-recorded ${outcome.oracleId} ${role}: ${ex.method.toUpperCase()} ${ex.path.split('?')[0]}`, ex, secrets)
  })
  const fallbackSteps = steps.length > 0 ? steps : [{
    id: 'mxs_probe_1', role: 'probe' as const, description: outcome.title.slice(0, 240),
    request: { origin: outcome.origin, method: safeMethod(outcome.method), pathAndQuery: outcome.path.startsWith('/') ? outcome.path : `/${outcome.path}`, headers: {} },
  }]
  const spec = {
    version: 1 as const,
    kind: 'http_chain' as const,
    origin: outcome.origin,
    title: outcome.title.slice(0, 200),
    category: outcome.category,
    cwe: outcome.cwe,
    severity: outcome.severity,
    severityRationale: `Confirmed by confirmation-kernel oracle ${outcome.oracleId}: ${outcome.reason}`.slice(0, 800),
    impact: (outcome.oracleId === 'tenancy_canary'
      ? `Cross-tenant isolation boundary violated on ${outcome.method} ${outcome.path}; a foreign tenant accessed or modified victim-tenant data proven via host-minted 128-bit canary.`
      : `Intra-tenant authorization boundary violated on ${outcome.method} ${outcome.path}; a lower-privilege tenant member executed a role-restricted operation verified via host readback.`).slice(0, 1200),
    remediation: (outcome.oracleId === 'tenancy_canary'
      ? 'Scope every lookup and foreign-key binding to the authenticated caller tenant/organization derived from the verified server session.'
      : 'Enforce explicit server-side role checks and strict allowlisted input schemas on privileged tenant mutations.').slice(0, 1500),
    recheckInstructions: `Re-run the differential ${outcome.oracleId} verification on ${outcome.method} ${outcome.path} and confirm unauthorized personas receive denial with zero state delta.`.slice(0, 1000),
    steps: fallbackSteps,
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) {
    throw new Error(`buildMatrixTenancyReplaySpec: schema validation failed (${parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 320)})`)
  }
  return parsed.data
}

/**
 * Persist a kernel-confirmed matrix-sweep finding + durable receipt artifact through the standard
 * `Store.createReplaySpec` + `Store.upsertChainFinding` pipeline. Fails closed on unconfirmed verdicts.
 */
export function persistMatrixTenancyFinding(opts: {
  readonly storage: Store
  readonly run: Run
  readonly assignment: Assignment
  readonly outcome: MatrixTenancyCorroborationOutcome
  readonly secrets: readonly NamedSecret[]
  readonly coverage?: {
    report(entry: {
      origin: string; category: string; status: 'reported'; summary: string
      linkedFindingId: string; route: string; exchangeIds: string[]
    }): void
  }
}): { readonly findingId: string; readonly created: boolean } {
  const { storage, run, assignment, outcome, secrets } = opts
  if (!outcome.confirmed || !outcome.receiptRow) {
    throw new Error('persistMatrixTenancyFinding: cannot persist unconfirmed kernel outcome.')
  }
  const asset = run.candidates.find(c => c.origin.toLowerCase() === outcome.origin.toLowerCase())
    ?? run.candidates.find(c => run.approved.includes(c.id))
    ?? run.candidates[0]
  const assetId = asset?.id ?? outcome.origin
  const findingId = matrixTenancyFindingId(run.id, outcome)
  const existing = storage.queryFindings(run.id).find(f => f.id === findingId)
  if (existing) return { findingId: existing.id, created: false }

  const endpoint = `${outcome.method.toUpperCase()} ${outcome.path}`
  const artifact = storage.addArtifact(
    run, assignment, 'replay', `v10 matrix kernel · ${outcome.oracleId} · ${endpoint}`,
    JSON.stringify({ oracleId: outcome.oracleId, verdict: outcome.verdict, receipt: outcome.receiptRow, exchangeIds: outcome.exchangeIds }, null, 2),
    `v10-matrix:${findingId}`, secrets,
  )
  const receiptSha256 = sha256Hex(JSON.stringify(outcome.receiptRow))
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: receiptSha256, artifactId: artifact.id, receipt: outcome.receiptRow, createdAt: Date.now(),
  }
  const spec = buildMatrixTenancyReplaySpec(outcome, secrets)
  const specRow = storage.createReplaySpec(
    run, assignment, findingId, spec, [outcome.origin],
    { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord },
  )
  // Bind the confirmed finding to its endpoint-inventory row so exports never serialize `endpoint: null`: `endpoint` is the
  // canonical template (not a minted object id), the concrete probed path stays in the artifact title + verification text.
  const resolved = resolveMatrixTenancyEndpoint(storage, run, outcome)
  const finding: Finding & { readonly endpointId: string; readonly endpoint: string; readonly method: HttpMethod } = {
    id: findingId,
    origin: outcome.origin,
    endpointId: resolved.endpointId,
    endpoint: redact(resolved.pathTemplate, secrets),
    method: resolved.method,
    title: outcome.title.slice(0, 200),
    status: 'confirmed',
    severity: outcome.severity,
    reason: redact(outcome.reason, secrets),
    remediation: redact(spec.remediation, secrets),
    impact: redact(spec.impact, secrets),
    recheck: redact(spec.recheckInstructions, secrets),
    category: outcome.category,
    cwe: outcome.cwe,
    confidence: 'high',
    verification: redact(`Confirmed by host confirmation kernel (${outcome.oracleId}) on ${endpoint}: ${outcome.reason}`, secrets),
    verificationTier: 'runtime_confirmed',
    replaySpecId: specRow.id,
    exchangeIds: [...new Set(outcome.exchangeIds)].slice(0, 16),
    evidenceIds: [artifact.id],
    scopeRevision: run.scopeRevision,
    ...(resolved.codeLocation ? { codeLocations: [resolved.codeLocation] } : {}),
  }
  storage.upsertChainFinding(run, assetId, finding, specRow.id, [outcome.origin])
  opts.coverage?.report({
    origin: outcome.origin, category: outcome.category, status: 'reported',
    summary: outcome.title, linkedFindingId: findingId, route: endpoint,
    exchangeIds: finding.exchangeIds ?? [],
  })
  return { findingId, created: true }
}
