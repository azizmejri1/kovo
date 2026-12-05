/**
 * Semantic-audit suspect scoring: sink-kind inference, host-tier-aware priority scores, fingerprinted
 * suspect construction, and the Stage 1/2 (+ ProgramGraph policy-diff / static-lead) suspect builder.
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import { randomUUID } from 'node:crypto'
import type { SemanticAuditSastFinding } from '../../core/ports/semantic-audit-runtime.ts'
import { diffMiddlewarePolicies } from '../graph/program-graph.ts'
import type { ProgramGraph, StaticCodeLead } from '../graph/program-graph.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'
import { resolveSuspectEntrypoint } from './semantic-audit-callgraph.ts'
import {
  makeSuspectFingerprint,
  mapSinkToSpecialist,
  pickApprovedOrigin,
  reconcileSuspectWithEndpoints,
  routeTemplateParamNames,
} from './semantic-audit-helpers.ts'
import { semanticAuditHost } from './semantic-audit-host.ts'
import type {
  AuditSinkKind,
  CallGraphIndex,
  CodeAuditSuspectData,
  HostTier,
  SemanticAuditSuspect,
  SinkBackwardPath,
} from './semantic-audit-types.ts'

export function inferSinkKindFromFinding(f: SemanticAuditSastFinding): AuditSinkKind {
  const hay = `${f.ruleId} ${f.message} ${f.cwe ?? ''}`.toLowerCase()
  if (hay.includes('sql') || hay.includes('cwe-89') || hay.includes('query')) return 'db_query'
  if (hay.includes('ssrf') || hay.includes('cwe-918') || hay.includes('fetch'))
    return 'outbound_fetch'
  if (hay.includes('redirect') || hay.includes('cwe-601')) return 'redirect'
  if (hay.includes('xss') || hay.includes('innerhtml') || hay.includes('postmessage'))
    return 'postmessage_iframe'
  if (hay.includes('traversal') || hay.includes('upload') || hay.includes('cwe-22'))
    return 'upload_storage'
  if (hay.includes('jwt') || hay.includes('auth') || hay.includes('cors')) return 'auth_config'
  if (hay.includes('webhook')) return 'webhook'
  return 'api_route'
}

export function computePriorityScore(params: {
  severity: 'critical' | 'high' | 'medium' | 'low'
  isUnguarded: boolean
  hasPartialGuards: boolean
  sinkKind: AuditSinkKind
  origin: string
  hostTiers?: Record<string, HostTier>
  corroborated?: boolean
}): number {
  const base =
    params.severity === 'critical'
      ? 35
      : params.severity === 'high'
        ? 26
        : params.severity === 'medium'
          ? 16
          : 8
  let score = base
  if (params.isUnguarded) score += 28
  if (params.hasPartialGuards) score += 15
  if (
    ['db_query', 'server_action', 'webhook', 'outbound_fetch', 'auth_config'].includes(
      params.sinkKind,
    )
  )
    score += 12
  const tier = params.hostTiers?.[params.origin] ?? 'standard'
  if (tier === 'crown_jewel') score += 10
  else if (tier === 'low_value_static') score -= 20
  if (params.corroborated) score += 8
  return Math.max(0, Math.min(100, score))
}

export function buildSuspect(
  input: Omit<SemanticAuditSuspect, 'id' | 'fingerprint' | 'data'> & { fingerprintKind?: string },
): SemanticAuditSuspect {
  const { fingerprintKind, ...fields } = input
  const line = Math.max(1, fields.line)
  const data: CodeAuditSuspectData = {
    subkind: 'code_audit_suspect',
    repo: fields.repo,
    file: fields.file,
    line,
    routeOrAction: fields.routeOrAction,
    authCheck: fields.authCheck,
    ownershipCheck: fields.ownershipCheck,
    sinkKind: fields.sinkKind,
    hypothesis: fields.hypothesis,
    recommendedTier: fields.recommendedTier,
  }
  const optional = Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined))
  return {
    ...(optional as Omit<SemanticAuditSuspect, 'id' | 'fingerprint' | 'data'>),
    id: randomUUID(),
    fingerprint: makeSuspectFingerprint(
      fields.origin,
      fields.repo,
      fields.file,
      line,
      fingerprintKind ?? fields.sinkKind,
      fields.routeOrAction,
    ),
    line,
    data,
  }
}

export function scoreAndBuildSuspects(params: {
  repo: string
  approvedOrigins: readonly string[]
  spec: ProjectSecuritySpec
  dynamicFindings: readonly SemanticAuditSastFinding[]
  backwardPaths: readonly SinkBackwardPath[]
  hostTiers?: Record<string, HostTier>
  callGraph?: CallGraphIndex
  /** Mounted Program Graph used to extend reverse route binding, RBAC policy diffing, and static leads. */
  programGraph?: ProgramGraph
  /** Optional explicit static secrets/IaC leads (falls back to `programGraph.staticLeads`). */
  staticLeads?: readonly StaticCodeLead[]
  liveEndpoints?: ReadonlyArray<{ method: string; path: string }>
}): SemanticAuditSuspect[] {
  const { boundedStaticLeads, isTenantScopedGuard } = semanticAuditHost()
  const suspects: SemanticAuditSuspect[] = []
  if (params.approvedOrigins.length === 0) return suspects

  const backwardByFile = new Set(
    params.backwardPaths
      .filter(bp => bp.taintQualified !== false)
      .map(bp => `${bp.sinkFile}:${bp.sinkLine}`),
  )

  for (const f of params.dynamicFindings) {
    const origin = pickApprovedOrigin(params.approvedOrigins, `${params.repo} ${f.file}`)
    if (!origin) continue
    const sinkKind = inferSinkKindFromFinding(f)
    const severity: SemanticAuditSuspect['severity'] = f.severity === 'info' ? 'low' : f.severity
    const resolved = resolveSuspectEntrypoint(
      params.callGraph,
      { file: f.file, line: f.line },
      params.liveEndpoints,
      {
        ...(params.programGraph ? { programGraph: params.programGraph } : {}),
      },
    )
    suspects.push(
      buildSuspect({
        stage: 'stage1_dynamic_rule',
        origin,
        repo: params.repo,
        file: f.file,
        line: f.line,
        endLine: f.endLine,
        routeOrAction: resolved?.routePath ?? f.file,
        httpMethod: resolved?.httpMethod,
        paramNames: resolved?.paramNames,
        entrypointSymbol: resolved?.symbol,
        reconciledEndpoint: resolved?.reconciledEndpoint,
        authCheck: 'unknown',
        ownershipCheck: 'unknown',
        sinkKind,
        cwe: f.cwe,
        severity,
        ruleId: f.ruleId,
        priorityScore: computePriorityScore({
          severity,
          isUnguarded: true,
          hasPartialGuards: false,
          sinkKind,
          origin,
          hostTiers: params.hostTiers,
          corroborated: backwardByFile.has(`${f.file}:${f.line}`),
        }),
        recommendedTier: sinkKind === 'db_query' || sinkKind === 'outbound_fetch' ? 1 : 2,
        specialistProfile: mapSinkToSpecialist(sinkKind, f.cwe),
        hypothesis: `${f.message}${f.maskedPreview ? ` (${f.maskedPreview})` : ''}${resolved && resolved.matchedBy !== 'none' ? ` [entrypoint ${resolved.httpMethod ?? 'ANY'} ${resolved.routePath}${resolved.paramNames.length ? ` params: ${resolved.paramNames.join(', ')}` : ''}]` : ''}`,
      }),
    )
  }

  for (const bp of params.backwardPaths) {
    // Gate stage2_backward_taint emission on taint-qualified sinks (never bare safe/constant/parameterized sinks).
    if (bp.taintQualified === false || (!bp.isUnguardedPath && bp.partialGuards.length === 0))
      continue
    const origin = pickApprovedOrigin(params.approvedOrigins, `${params.repo} ${bp.routeOrAction}`)
    if (!origin) continue
    const severity: SemanticAuditSuspect['severity'] = bp.isUnguardedPath
      ? bp.sinkKind === 'db_query' || bp.sinkKind === 'other'
        ? 'critical'
        : 'high'
      : 'medium'
    const authCheck = bp.dominatingGuards.length
      ? `present (${bp.dominatingGuards.join(', ')})`
      : bp.partialGuards.length
        ? `partial (${bp.partialGuards.join(', ')})`
        : 'missing'
    const ownershipCheck = bp.dominatingGuards.some(g => isTenantScopedGuard(g))
      ? 'present'
      : 'missing'
    const trace = bp.callChain.join(' -> ')
    const missingControls = [
      bp.isAuthUnguarded ? 'auth/tenant guard' : null,
      bp.isInjectionUnsanitized ? 'input sanitizer' : null,
    ].filter((v): v is string => v !== null)
    suspects.push(
      buildSuspect({
        stage: 'stage2_backward_taint',
        origin,
        repo: params.repo,
        file: bp.sinkFile,
        line: bp.sinkLine,
        routeOrAction: bp.routeOrAction,
        httpMethod: bp.httpMethod,
        paramNames: routeTemplateParamNames(bp.routeOrAction),
        entrypointSymbol: bp.entrypointSymbol,
        reconciledEndpoint: reconcileSuspectWithEndpoints(
          bp.httpMethod,
          bp.routeOrAction,
          params.liveEndpoints,
        ),
        authCheck,
        ownershipCheck,
        sinkKind: bp.sinkKind,
        severity,
        sourceToSinkTrace: trace,
        priorityScore: computePriorityScore({
          severity,
          isUnguarded: bp.isUnguardedPath,
          hasPartialGuards: bp.partialGuards.length > 0,
          sinkKind: bp.sinkKind,
          origin,
          hostTiers: params.hostTiers,
          corroborated: bp.taintQualified === true,
        }),
        recommendedTier: ownershipCheck === 'missing' ? 2 : 1,
        specialistProfile: mapSinkToSpecialist(bp.sinkKind),
        hypothesis: `Backward taint path ${trace} reaches ${bp.sinkKind} sink${bp.taintReason ? ` (${bp.taintReason})` : ''} without dominating ${missingControls.join(' or ') || 'control'}.`,
      }),
    )
  }

  // v7 M2: Middleware / RBAC policy diffs from mounted Program Graph.
  if (params.programGraph) {
    for (const diff of diffMiddlewarePolicies(params.programGraph)) {
      const origin = pickApprovedOrigin(params.approvedOrigins, `${params.repo} ${diff.path}`)
      if (!origin) continue
      const sinkKind: AuditSinkKind = 'api_route'
      suspects.push(
        buildSuspect({
          stage: 'stage2_backward_taint',
          origin,
          repo: params.repo,
          file: diff.file,
          line: diff.line,
          routeOrAction: diff.path,
          httpMethod: diff.method,
          paramNames: routeTemplateParamNames(diff.path),
          reconciledEndpoint: reconcileSuspectWithEndpoints(
            diff.method,
            diff.path,
            params.liveEndpoints,
          ),
          authCheck:
            diff.missingFamily === 'tenant'
              ? 'partial (missing tenant guard)'
              : `missing (${diff.siblingGuard} on ${diff.guardedSiblings}/${diff.totalSiblings} siblings)`,
          ownershipCheck:
            diff.missingFamily === 'tenant'
              ? `missing (${diff.siblingGuard} on sibling ${diff.siblingRoute})`
              : 'unknown',
          sinkKind,
          fingerprintKind: `${sinkKind}:${diff.missingFamily}`,
          cwe: diff.missingFamily === 'tenant' ? 'CWE-639' : 'CWE-862',
          severity: diff.severity,
          priorityScore: computePriorityScore({
            severity: diff.severity,
            isUnguarded: true,
            hasPartialGuards: false,
            sinkKind,
            origin,
            hostTiers: params.hostTiers,
            corroborated: diff.guardedSiblings >= 2,
          }),
          recommendedTier: 2,
          specialistProfile: 'bola-bfla-specialist',
          hypothesis: `RBAC/middleware policy diff on ${diff.method} ${diff.path} (${diff.file}:${diff.line}): lacks ${diff.missingFamily} guard "${diff.siblingGuard}" enforced by ${diff.guardedSiblings}/${diff.totalSiblings} sibling route(s) (e.g. ${diff.siblingRoute} @ ${diff.siblingAt}).`,
        }),
      )
    }
  }

  // v7 M2: Value-free static secrets & IaC leads (never echoing literal credential values).
  for (const lead of boundedStaticLeads(
    params.staticLeads ?? params.programGraph?.staticLeads ?? [],
  )) {
    const origin = pickApprovedOrigin(
      params.approvedOrigins,
      `${params.repo} ${lead.file} ${lead.path ?? ''}`,
    )
    if (!origin) continue
    const sinkKind: AuditSinkKind = 'auth_config'
    suspects.push(
      buildSuspect({
        stage: 'stage1_dynamic_rule',
        origin,
        repo: params.repo,
        file: lead.file,
        line: lead.line,
        routeOrAction: lead.path ?? lead.file,
        httpMethod: lead.method,
        authCheck:
          lead.kind === 'secret'
            ? 'weak (hardcoded secret indicator)'
            : 'misconfigured (IaC exposure)',
        ownershipCheck: 'unknown',
        sinkKind,
        fingerprintKind: `static_${lead.kind}`,
        cwe: lead.kind === 'secret' ? 'CWE-798' : 'CWE-250',
        severity: lead.severity,
        priorityScore: computePriorityScore({
          severity: lead.severity,
          isUnguarded: true,
          hasPartialGuards: false,
          sinkKind,
          origin,
          hostTiers: params.hostTiers,
        }),
        recommendedTier: 1,
        specialistProfile: 'auth-session-oauth-specialist',
        hypothesis: `Static ${lead.kind} exposure at ${lead.at}: ${lead.note} (value withheld). Verify whether this configuration or credential exposes live authenticated surfaces.`,
      }),
    )
  }

  return suspects
}
