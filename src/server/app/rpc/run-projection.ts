/**
 * Bounded run-detail projection + cursor-paged event history for the run workspace (`runData`,
 * `readRunEventsPage`, `readRunDetailSlice`, `runShellData` in `src/actions.ts`).
 */
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../../discovery/surface/subdomain-discovery.ts'
import { modelReady } from '../../runtime/llm/model-settings.ts'
import * as tables from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'
import { serializeLabTarget } from './lab.ts'
import { computeServerScopeRanking, personaScopeOrigins } from './scope-ranking.ts'
import type { ScopeRankingDeps } from './scope-ranking.ts'

/** True when a `discovery.subdomains_started` event has no subsequent `discovery.subdomains_discovered`. */
export function isSubdomainDiscoveryPendingFromEvents(
  events: readonly { id: number; kind: string }[],
): boolean {
  let lastStartedId = -1
  let lastDiscoveredId = -1
  for (const ev of events) {
    if (ev.kind === 'discovery.subdomains_started' && ev.id > lastStartedId) lastStartedId = ev.id
    if (ev.kind === 'discovery.subdomains_discovered' && ev.id > lastDiscoveredId) lastDiscoveredId = ev.id
  }
  return lastStartedId > lastDiscoveredId
}

/** Default inline projection caps for `runData` so huge runs never blow browser RAM on SSE refresh ticks. */
export const RUN_DETAIL_PROJECTION_CAPS = {
  evidence: 500,
  facts: 500,
  exchanges: 500,
  endpoints: 500,
  messages: 500,
  boardMessages: 500,
  events: 2000,
} as const

export type SerializableJsonValue =
  | string
  | number
  | boolean
  | null
  | SerializableJsonValue[]
  | { [key: string]: SerializableJsonValue }

export interface SerializableRunEvent {
  id: number
  runId: string | null
  kind: string
  message: string
  detail: Record<string, SerializableJsonValue>
  createdAt: number
}

export interface RunProjectionQueryDeps extends ScopeRankingDeps {
  tables: typeof tables
  and: typeof and
  desc: typeof desc
  eq: typeof eq
  inArray: typeof inArray
  lt: typeof lt
  sql: typeof sql
}

/**
 * Build a strictly bounded run-detail projection with exact `totals` and cursor metadata,
 * avoiding full `projectDetail` aggregation and unbounded table dumps on every SSE refresh tick.
 */
export function buildBoundedRunProjection(
  db: Store,
  runId: string,
  deps: RunProjectionQueryDeps,
  options?: { limits?: Partial<Record<keyof typeof RUN_DETAIL_PROJECTION_CAPS, number>> },
) {
  const clampCap = (val: number | undefined, fallback: number) =>
    Math.max(1, Math.min(Math.floor(val ?? fallback), 5000))
  const caps = {
    evidence: clampCap(options?.limits?.evidence, RUN_DETAIL_PROJECTION_CAPS.evidence),
    facts: clampCap(options?.limits?.facts, RUN_DETAIL_PROJECTION_CAPS.facts),
    exchanges: clampCap(options?.limits?.exchanges, RUN_DETAIL_PROJECTION_CAPS.exchanges),
    endpoints: clampCap(options?.limits?.endpoints, RUN_DETAIL_PROJECTION_CAPS.endpoints),
    messages: clampCap(options?.limits?.messages, RUN_DETAIL_PROJECTION_CAPS.messages),
    boardMessages: clampCap(options?.limits?.boardMessages, RUN_DETAIL_PROJECTION_CAPS.boardMessages),
    events: clampCap(options?.limits?.events, RUN_DETAIL_PROJECTION_CAPS.events),
  }

  const detail = db.runDetail(runId, {
    evidence: { limit: caps.evidence },
    facts: { limit: caps.facts },
    exchanges: { limit: caps.exchanges },
    endpoints: { limit: caps.endpoints },
    messages: { limit: caps.messages },
    boardMessages: { limit: caps.boardMessages },
    includeTotals: true,
  })

  const subdomainDiscoveryPending = detail.run.phase === 'review'
    ? isSubdomainDiscoveryPendingFromEvents(
        db.db
          .select({ id: deps.tables.events.id, kind: deps.tables.events.kind })
          .from(deps.tables.events)
          .where(deps.and(
            deps.eq(deps.tables.events.runId, runId),
            deps.inArray(deps.tables.events.kind, ['discovery.subdomains_started', 'discovery.subdomains_discovered']),
          ))
          .orderBy(deps.desc(deps.tables.events.id))
          .limit(4)
          .all(),
      )
    : false

  // Query only project asset flags needed for subdomain inheritance — never aggregate full `projectDetail`.
  const includeSubdomainOrigins = db.db
    .select({
      origin: deps.tables.projectAssets.origin,
      includeSubdomains: deps.tables.projectAssets.includeSubdomains,
      thirdParty: deps.tables.projectAssets.thirdParty,
    })
    .from(deps.tables.projectAssets)
    .where(deps.eq(deps.tables.projectAssets.projectId, detail.run.projectId))
    .all()
    .filter(a => a.includeSubdomains && !a.thirdParty)
    .map(a => a.origin)

  const eventsCountRow = db.db
    .select({ count: deps.sql<number>`count(*)` })
    .from(deps.tables.events)
    .where(deps.eq(deps.tables.events.runId, runId))
    .get()
  const eventsTotal = Number(eventsCountRow?.count ?? 0)

  const totals = {
    evidence: detail.paging?.totals?.evidence ?? detail.evidence.length,
    facts: detail.paging?.totals?.facts ?? detail.facts.length,
    exchanges: detail.paging?.totals?.exchanges ?? detail.exchangesSummary.length,
    endpoints: detail.paging?.totals?.endpoints ?? detail.endpoints.length,
    endpointParams: detail.paging?.totals?.endpointParams ?? detail.endpointParams.length,
    messages: detail.paging?.totals?.messages ?? detail.messages.length,
    boardMessages: detail.paging?.totals?.boardMessages ?? detail.boardMessages.length,
    events: eventsTotal,
  }

  // Bound persona starting hosts are operator-named scope: pre-select them (when first-party).
  const scopePersonaOrigins = personaScopeOrigins(detail.personas, detail.run.approvedPersonaIds)
  const scopeRanking = computeServerScopeRanking(
    detail.run,
    { ...detail.project, personaOrigins: scopePersonaOrigins },
    includeSubdomainOrigins,
    deps,
  )

  return {
    ...detail,
    subdomainDiscoveryPending,
    includeSubdomainOrigins,
    scopePersonaOrigins,
    rankedAssets: scopeRanking.rankedAssets,
    recommendedScopeAssetIds: scopeRanking.recommendedScopeAssetIds,
    highSignalScopeAssetIds: scopeRanking.highSignalScopeAssetIds,
    projection: {
      bounded: true as const,
      caps,
      totals,
      truncated: {
        evidence: totals.evidence > detail.evidence.length,
        facts: totals.facts > detail.facts.length,
        exchanges: totals.exchanges > detail.exchangesSummary.length,
        endpoints: totals.endpoints > detail.endpoints.length,
        messages: totals.messages > detail.messages.length,
        boardMessages: totals.boardMessages > detail.boardMessages.length,
        events: totals.events > caps.events,
      },
      cursors: {
        eventsHead: detail.cursor,
        exchangesOffset: detail.exchangesSummary.length,
        messagesOffset: detail.messages.length,
        factsOffset: detail.facts.length,
        evidenceOffset: detail.evidence.length,
        endpointsOffset: detail.endpoints.length,
        boardMessagesOffset: detail.boardMessages.length,
      },
    },
  }
}

/** Cursor-paginated event history loader (older-than `beforeId`, newer-than `afterId`, or newest page). */
export function queryRunEventsPage(
  db: Store,
  runId: string,
  deps: Pick<RunProjectionQueryDeps, 'tables' | 'and' | 'desc' | 'eq' | 'lt' | 'sql'>,
  options: { beforeId?: number; afterId?: number; limit?: number } = {},
): {
  events: SerializableRunEvent[]
  hasMore: boolean
  oldestId: number | null
  newestId: number | null
  totalCount: number
} {
  db.run(runId)
  const limit = Math.max(1, Math.min(Math.floor(options.limit ?? 200), 1000))
  const totalRow = db.db
    .select({ count: deps.sql<number>`count(*)` })
    .from(deps.tables.events)
    .where(deps.eq(deps.tables.events.runId, runId))
    .get()
  const totalCount = Number(totalRow?.count ?? 0)

  if (options.afterId !== undefined) {
    const rows = db.eventsAfter(runId, options.afterId, limit + 1)
    const hasMore = rows.length > limit
    const events = (hasMore ? rows.slice(0, limit) : rows).map(ev => ({
      id: ev.id,
      runId,
      kind: ev.kind,
      message: ev.message,
      detail: ev.detail as Record<string, SerializableJsonValue>,
      createdAt: ev.createdAt,
    }))
    return {
      events,
      hasMore,
      oldestId: events.length ? events[0]!.id : null,
      newestId: events.length ? events[events.length - 1]!.id : null,
      totalCount,
    }
  }

  const rowsDesc = db.db
    .select()
    .from(deps.tables.events)
    .where(options.beforeId !== undefined
      ? deps.and(deps.eq(deps.tables.events.runId, runId), deps.lt(deps.tables.events.id, options.beforeId))
      : deps.eq(deps.tables.events.runId, runId))
    .orderBy(deps.desc(deps.tables.events.id))
    .limit(limit + 1)
    .all()
  const hasMore = rowsDesc.length > limit
  const pageDesc = hasMore ? rowsDesc.slice(0, limit) : rowsDesc
  const events: SerializableRunEvent[] = pageDesc.reverse().map(ev => ({
    id: ev.id,
    runId: ev.runId,
    kind: ev.kind,
    message: ev.message,
    detail: ev.detail as Record<string, SerializableJsonValue>,
    createdAt: ev.createdAt,
  }))
  return {
    events,
    hasMore,
    oldestId: events.length ? events[0]!.id : null,
    newestId: events.length ? events[events.length - 1]!.id : null,
    totalCount,
  }
}

function runData({ store, execution }: ActionContext, data: { runId: string }) {
  const db = store()
  const projected = buildBoundedRunProjection(db, data.runId, {
    rankScopeAssets,
    autoAdmitAnchorForOrigin,
    matchesAutoAdmitAnchor,
    tables,
    and,
    desc,
    eq,
    inArray,
    lt,
    sql,
  })
  return {
    ...projected,
    labTarget: serializeLabTarget(execution().labRunner.getTarget(data.runId)),
    localLabEnvEnabled: isLocalLabEnvEnabled(),
    hasModel: modelReady(db),
  }
}

function readRunEventsPage(
  { store }: ActionContext,
  data: { runId: string; beforeId?: number; afterId?: number; limit?: number },
) {
  return queryRunEventsPage(
    store(),
    data.runId,
    { tables, and, desc, eq, lt, sql },
    {
      beforeId: data.beforeId,
      afterId: data.afterId,
      limit: data.limit,
    },
  )
}

interface RunDetailSliceInput {
  runId: string
  section: 'exchanges' | 'messages' | 'facts' | 'evidence' | 'endpoints' | 'boardMessages'
  offset: number
  limit: number
}

function readRunDetailSlice({ store }: ActionContext, data: RunDetailSliceInput) {
  const db = store()
  const page = { offset: data.offset, limit: data.limit }
  const detail = db.runDetail(data.runId, {
    includeTotals: true,
    evidence: data.section === 'evidence' ? page : { limit: 1 },
    facts: data.section === 'facts' ? page : { limit: 1 },
    exchanges: data.section === 'exchanges' ? page : { limit: 1 },
    endpoints: data.section === 'endpoints' ? page : { limit: 1 },
    messages: data.section === 'messages' ? page : { limit: 1 },
    boardMessages: data.section === 'boardMessages' ? page : { limit: 1 },
  })
  const totals = detail.paging?.totals
  const items = data.section === 'exchanges'
    ? detail.exchangesSummary
    : data.section === 'messages'
      ? detail.messages
      : data.section === 'facts'
        ? detail.facts
        : data.section === 'evidence'
          ? detail.evidence
          : data.section === 'endpoints'
            ? detail.endpoints
            : detail.boardMessages
  const totalCount = totals ? totals[data.section] : items.length
  const nextOffset = data.offset + items.length
  return {
    section: data.section,
    items,
    totalCount,
    offset: data.offset,
    nextOffset,
    hasMore: nextOffset < totalCount,
  }
}

// Run workspace shell: the run switcher (every run in the workspace, newest first, with
// project names) and true totals for lists the run detail caps (exchanges, events).
function runShellData({ store }: ActionContext, data: { runId: string }) {
  return store().runShellSummary(data.runId)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const runProjectionRpc = Object.freeze({
  runData,
  readRunEventsPage,
  readRunDetailSlice,
  runShellData,
})
