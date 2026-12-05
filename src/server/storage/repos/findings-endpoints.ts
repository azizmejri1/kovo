/**
 * Endpoint inventory writes behind `FindingsRepository` (`./findings.ts`): endpoint upserts, coverage
 * updates, exercised-request probes (404s never self-register unrecorded routes), and the exchange
 * evidence summary that backs a coverage status. Facade collaborators arrive via `FindingsFacadeHost`.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, inArray } from 'drizzle-orm'
import type { CodeLocation, EndpointSource } from '../../../domain.ts'
import { normalizeOriginForCoverage } from '../../coverage-category.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { RESOURCE_STATIC_ASSET_RE } from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import type { DbSession, EndpointRow } from '../store-session.ts'
import type { FindingsFacadeHost } from './findings-host.ts'

/** Exchange evidence summary that backs a coverage status (`FindingsRepository.inspectCoverageExchangeEvidence`). */
export type CoverageExchangeEvidence = {
  verifiedExchangeIds: string[]
  inferredRouteFromExchange: string | null
  distinctPersonas: string[]
  distinctExchanges: number
  statuses: number[]
  allDenial403Or404: boolean
}

export function inspectCoverageExchanges(
  db: DbSession['db'],
  runId: string,
  origins: string | readonly string[],
  candidateExchangeIds?: readonly string[],
  assignmentId?: string,
): CoverageExchangeEvidence {
  const targetOrigins = new Set(
    (Array.isArray(origins) ? origins : [origins]).map(normalizeOriginForCoverage),
  )
  const ids = [...new Set((candidateExchangeIds ?? []).map(id => id.trim()).filter(Boolean))]
  if (!ids.length && !assignmentId) {
    return {
      verifiedExchangeIds: [],
      inferredRouteFromExchange: null,
      distinctPersonas: [],
      distinctExchanges: 0,
      statuses: [],
      allDenial403Or404: false,
    }
  }
  const matchedRows = db
    .select({
      id: tables.brokerExchanges.id,
      origin: tables.brokerExchanges.origin,
      method: tables.brokerExchanges.method,
      pathAndQuery: tables.brokerExchanges.pathAndQuery,
      personaHandle: tables.brokerExchanges.personaHandle,
      status: tables.brokerExchanges.status,
    })
    .from(tables.brokerExchanges)
    .where(
      and(
        eq(tables.brokerExchanges.runId, runId),
        ids.length > 0
          ? inArray(tables.brokerExchanges.id, ids)
          : eq(tables.brokerExchanges.assignmentId, assignmentId!),
      ),
    )
    .all()
  const rowById = new Map(matchedRows.map(r => [r.id, r]))
  const orderedRows =
    ids.length > 0
      ? ids.map(id => rowById.get(id)).filter((r): r is NonNullable<typeof r> => Boolean(r))
      : matchedRows
  const verifiedExchangeIds: string[] = []
  const seenIds = new Set<string>()
  const personas = new Set<string>()
  const statuses: number[] = []
  let inferredRouteFromExchange: string | null = null
  for (const row of orderedRows) {
    if (!targetOrigins.has(normalizeOriginForCoverage(row.origin))) continue
    if (seenIds.has(row.id)) continue
    seenIds.add(row.id)
    verifiedExchangeIds.push(row.id)
    personas.add(row.personaHandle?.trim() || 'unauthenticated')
    statuses.push(row.status)
    if (!inferredRouteFromExchange) {
      const pathOnly = row.pathAndQuery.split('?')[0] || '/'
      inferredRouteFromExchange = `${row.method.toUpperCase()} ${pathOnly}`
    }
  }
  return {
    verifiedExchangeIds,
    inferredRouteFromExchange,
    distinctPersonas: [...personas],
    distinctExchanges: verifiedExchangeIds.length,
    statuses,
    allDenial403Or404:
      verifiedExchangeIds.length > 0 && statuses.every(s => s === 403 || s === 404),
  }
}

export type UpsertEndpointInput = {
  runId: string
  scopeRevision?: number
  origin: string
  method: string
  pathTemplate: string
  source: EndpointSource
  framework?: string | null
  authRequirement?: string | null
  ownershipGuard?: string | null
  sinkKinds?: readonly string[]
  testedClasses?: readonly string[]
  coveragePct?: number | null
  riskScore?: number
  codeLocation?: CodeLocation | null
}

export function upsertEndpointWith(
  host: FindingsFacadeHost,
  input: UpsertEndpointInput,
): EndpointRow {
  host.assertTenantRun(input.runId)
  const method = input.method.trim().toUpperCase()
  const pathTemplate = input.pathTemplate.trim()
  const now = Date.now()
  const clampRisk = (v: number) =>
    Number.isFinite(v)
      ? Math.max(0, Math.min(100, Math.round(v)))
      : v === Infinity
        ? 100
        : v === -Infinity
          ? 0
          : 50
  const clampCoverage = (v: number | null | undefined) =>
    typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.min(100, v)) : null

  return host.session.transaction(
    () => {
      const resolvedScopeRev =
        typeof input.scopeRevision === 'number' && Number.isFinite(input.scopeRevision)
          ? Math.max(0, Math.round(input.scopeRevision))
          : (host.session.db
              .select({ scopeRevision: tables.runs.scopeRevision })
              .from(tables.runs)
              .where(eq(tables.runs.id, input.runId))
              .get()?.scopeRevision ?? 1)
      const existing = host.session.db
        .select()
        .from(tables.endpoints)
        .where(
          and(
            eq(tables.endpoints.runId, input.runId),
            eq(tables.endpoints.origin, input.origin),
            eq(tables.endpoints.method, method),
            eq(tables.endpoints.pathTemplate, pathTemplate),
          ),
        )
        .get()
      if (existing) {
        const nextSinks = [...new Set([...existing.sinkKinds, ...(input.sinkKinds ?? [])])]
        const nextTested = [...new Set([...existing.testedClasses, ...(input.testedClasses ?? [])])]
        const nextRisk = clampRisk(
          Math.max(existing.riskScore, input.riskScore ?? existing.riskScore),
        )
        const nextCov =
          input.coveragePct !== undefined ? clampCoverage(input.coveragePct) : existing.coveragePct
        return host.session.db
          .update(tables.endpoints)
          .set({
            scopeRevision: Math.max(existing.scopeRevision, resolvedScopeRev),
            framework: input.framework ?? existing.framework,
            authRequirement: input.authRequirement ?? existing.authRequirement,
            ownershipGuard: input.ownershipGuard ?? existing.ownershipGuard,
            sinkKinds: nextSinks,
            testedClasses: nextTested,
            coveragePct: nextCov,
            riskScore: nextRisk,
            codeLocation: input.codeLocation ?? existing.codeLocation,
            updatedAt: now,
          })
          .where(eq(tables.endpoints.id, existing.id))
          .returning()
          .get()!
      }
      return host.session.db
        .insert(tables.endpoints)
        .values({
          id: randomUUID(),
          runId: input.runId,
          scopeRevision: resolvedScopeRev,
          origin: input.origin,
          method,
          pathTemplate,
          source: input.source,
          framework: input.framework ?? null,
          authRequirement: input.authRequirement ?? null,
          ownershipGuard: input.ownershipGuard ?? null,
          sinkKinds: [...new Set(input.sinkKinds ?? [])],
          testedClasses: [...new Set(input.testedClasses ?? [])],
          coveragePct: clampCoverage(input.coveragePct),
          riskScore: clampRisk(input.riskScore ?? 50),
          codeLocation: input.codeLocation ?? null,
          createdAt: now,
          updatedAt: now,
        })
        .returning()
        .get()
    },
    { behavior: 'immediate' },
  )
}

export function updateEndpointCoverageWith(
  host: FindingsFacadeHost,
  endpointId: string,
  coveragePct: number | null,
  testedClasses?: readonly string[],
): EndpointRow {
  return host.session.transaction(
    () => {
      const existing = host.session.db
        .select()
        .from(tables.endpoints)
        .where(eq(tables.endpoints.id, endpointId))
        .get()
      if (!existing) throw new Error('Endpoint not found.')
      host.session.requireRun(existing.runId)
      const nextCov =
        typeof coveragePct === 'number' && Number.isFinite(coveragePct)
          ? Math.max(0, Math.min(100, coveragePct))
          : coveragePct === null
            ? null
            : existing.coveragePct
      const nextTested = testedClasses
        ? [...new Set([...existing.testedClasses, ...testedClasses])]
        : existing.testedClasses
      return host.session.db
        .update(tables.endpoints)
        .set({
          coveragePct: nextCov,
          testedClasses: nextTested,
          updatedAt: Date.now(),
        })
        .where(eq(tables.endpoints.id, endpointId))
        .returning()
        .get()!
    },
    { behavior: 'immediate' },
  )
}

function isUnrecorded404Probe(
  host: FindingsFacadeHost,
  runId: string,
  origin: string,
  method: string,
  pathAndQuery: string,
  status?: number,
): boolean {
  if (typeof status === 'number') return status === 404
  const tmpl = normalizeEndpointTemplate(pathAndQuery.split('?')[0] || '/', { preserveCase: true })
  const recent = host.recentRouteNon404.get(`${runId}\0${origin.trim()}\0${method}\0${tmpl}`)
  if (recent !== undefined) return !recent
  const rows = host.session.db
    .select({
      status: tables.brokerExchanges.status,
      pathAndQuery: tables.brokerExchanges.pathAndQuery,
    })
    .from(tables.brokerExchanges)
    .where(
      and(
        eq(tables.brokerExchanges.runId, runId),
        eq(tables.brokerExchanges.origin, origin),
        eq(tables.brokerExchanges.method, method),
      ),
    )
    .orderBy(desc(tables.brokerExchanges.createdAt))
    .limit(200)
    .all()
  const matched = rows.filter(
    r =>
      normalizeEndpointTemplate(r.pathAndQuery.split('?')[0] || '/', { preserveCase: true }) ===
      tmpl,
  )
  return matched.length > 0 && matched.every(r => r.status === 404)
}

/** Record one exercised request against its normalized route template and recompute real coverage (404s never self-register unrecorded routes). */
export type NoteEndpointProbeInput = {
  runId: string
  scopeRevision?: number
  origin: string
  method: string
  pathAndQuery: string
  testedClass: string
  source?: EndpointSource
  riskScore?: number
  status?: number
}

export function noteEndpointProbeWith(
  host: FindingsFacadeHost,
  input: NoteEndpointProbeInput,
): EndpointRow | null {
  if (RESOURCE_STATIC_ASSET_RE.test(input.pathAndQuery)) return null
  try {
    host.assertTenantRun(input.runId)
    const method = input.method.trim().toUpperCase()
    const pathTemplate = normalizeEndpointTemplate(input.pathAndQuery.split('?')[0] || '/')
    const existing = host.session.db
      .select({ id: tables.endpoints.id })
      .from(tables.endpoints)
      .where(
        and(
          eq(tables.endpoints.runId, input.runId),
          eq(tables.endpoints.origin, input.origin),
          eq(tables.endpoints.method, method),
          eq(tables.endpoints.pathTemplate, pathTemplate),
        ),
      )
      .get()
    if (
      !existing &&
      isUnrecorded404Probe(
        host,
        input.runId,
        input.origin,
        method,
        input.pathAndQuery,
        input.status,
      )
    )
      return null
    const ep = host.upsertEndpoint({
      runId: input.runId,
      origin: input.origin,
      method,
      pathTemplate,
      source: input.source ?? 'surface_probe',
      ...(typeof input.scopeRevision === 'number' ? { scopeRevision: input.scopeRevision } : {}),
      ...(typeof input.riskScore === 'number' ? { riskScore: input.riskScore } : {}),
    })
    return host.updateEndpointCoverage(
      ep.id,
      Math.min(100, new Set([...ep.testedClasses, input.testedClass]).size * 25),
      [input.testedClass],
    )
  } catch {
    return null
  }
}
