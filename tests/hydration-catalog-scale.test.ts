// Class-level guard (run-scale): pre-swarm hydration + WorldState sizing scale with the discovered surface instead of
// fixed micro-caps. The static-obligation sweep hydrates far more than the old 48-request ceiling over bounded lanes
// (6 local / 2 external) with input-ordered vault commits and a structured truncation event; the wire catalog keeps one
// exemplar per (persona, op) for 500+-op monorepos (0 evictions) up to a 2,048 ceiling; the stored-exchange backfill
// fans out past the store's page clamp; and the swarm exchange index resolves references exactly like a linear scan.
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  resolveStaticObligationFallbackBudget,
  resolveWireCatalogExemplarBudget,
  STATIC_OBLIGATION_FALLBACK_BUDGET,
  STORED_EXCHANGE_BACKFILL_BUDGET,
  WIRE_CATALOG_EXEMPLAR_BUDGET,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { ArmedExchangeIndex } from '../src/server/engine/armed-exchange-index.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { executeInspectExchange } from '../src/server/engine/option7-tool-executors.ts'
import { parseResponseJson, type ArmedExchangeRecord } from '../src/server/engine/option7-tools.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { hydrateWireCatalogFromStoredExchanges } from '../src/server/engine/run-world-state.ts'
import { runStaticObligationSweep } from '../src/server/engine/static-obligation-sweep.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const LOCAL = 'http://127.0.0.1:4791'
const EXTERNAL = 'https://app.example.com'
const PRINCIPALS: GridPrincipal[] = ['org-a', 'org-b'].map(tenantId => ({
  id: `${tenantId}:owner`,
  tenantId,
  role: 'owner',
  privilegeTier: 'high',
  authState: 'active',
  multiTenant: false,
}))

/** Digit-free distinct path segment (digits would template to `:id` and collapse ops). */
const tag = (n: number): string => {
  let s = ''
  let v = n
  do {
    s = String.fromCharCode(97 + (v % 26)) + s
    v = Math.floor(v / 26)
  } while (v > 0)
  return `op${s}`
}

const routes = (origin: string, count: number): GridRoute[] =>
  Array.from({ length: count }, (_, i) => ({
    routeKey: `${origin} GET /api/${tag(i)}`,
    origin,
    method: 'GET',
    pathTemplate: `/api/${tag(i)}`,
    authSchemes: ['cookie'],
    isMutation: false,
    isAuthInfra: false,
    authoritative: true,
  }))

async function sweep(origin: string, routeCount: number) {
  const vault = new CapturedWireVault()
  const sent: string[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  let inFlight = 0
  let maxInFlight = 0
  const res = await runStaticObligationSweep({
    vault,
    principals: PRINCIPALS,
    routes: routes(origin, routeCount),
    allowedOrigins: [origin],
    onEvent: (kind, _message, detail) => events.push({ kind, detail }),
    transport: async req => {
      sent.push(req.pathAndQuery)
      const n = sent.length
      inFlight += 1
      maxInFlight = Math.max(maxInFlight, inFlight)
      // Scrambled completion order: later requests often finish first.
      await new Promise(r => setTimeout(r, (n * 7) % 4))
      inFlight -= 1
      return {
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"items":[]}',
        hostExchangeId: `ex_scale_${n}`,
      }
    },
  })
  return { res, vault, sent, events, maxInFlight }
}

test('fallback budget is workload-scaled: clamp(round(ops * 0.6), 96, 360), 6 lanes local / 2 external', () => {
  const b = STATIC_OBLIGATION_FALLBACK_BUDGET
  assert.equal(
    resolveStaticObligationFallbackBudget({ discoveredOps: 10, anyExternalOrigin: false })
      .maxRequests,
    b.minRequests,
  )
  assert.equal(
    resolveStaticObligationFallbackBudget({ discoveredOps: 400, anyExternalOrigin: false })
      .maxRequests,
    240,
  )
  const big = resolveStaticObligationFallbackBudget({
    discoveredOps: 5000,
    anyExternalOrigin: true,
  })
  assert.deepEqual(
    [big.maxRequests, big.scaled, big.concurrency, big.targetClass],
    [b.maxRequests, 3000, 2, 'external'],
  )
  assert.equal(
    resolveStaticObligationFallbackBudget({ discoveredOps: Number.NaN, anyExternalOrigin: false })
      .concurrency,
    6,
  )
})

test('static-obligation sweep hydrates >48 frames over 6 concurrent lanes, commits in input order, reports truncation', async () => {
  const { res, vault, sent, events, maxInFlight } = await sweep(LOCAL, 200)
  const ceiling = resolveStaticObligationFallbackBudget({
    discoveredOps: 200,
    anyExternalOrigin: false,
  }).maxRequests
  assert.equal(ceiling, 120)
  assert.equal(res.requestsSent, ceiling, 'workload-scaled ceiling, not the old 48')
  assert.equal(res.framesCaptured, ceiling)
  assert.equal(maxInFlight, STATIC_OBLIGATION_FALLBACK_BUDGET.localConcurrency)
  const expected = routes(LOCAL, 200)
    .map(r => r.pathTemplate)
    .sort((a, b) => a.localeCompare(b))
    .slice(0, ceiling)
  assert.deepEqual(sent, expected, 'lanes claim targets in input order')
  const recorded = vault.listTemplates().map(f => f.pathAndQuery)
  assert.deepEqual(
    recorded,
    expected,
    'vault commit order is input order despite scrambled completions',
  )
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, 'autorize.static_sweep.budget_truncated')
  assert.deepEqual(events[0]!.detail, {
    maxRequests: ceiling,
    requestsSent: ceiling,
    unsentTargets: 80,
    discoveredOps: 200,
    scaled: 120,
    concurrency: 6,
    targetClass: 'local',
  })
})

test('static-obligation sweep stays at 2 lanes on external origins and is silent under its ceiling', async () => {
  const { res, events, maxInFlight } = await sweep(EXTERNAL, 30)
  assert.equal(res.requestsSent, 30)
  assert.equal(maxInFlight, STATIC_OBLIGATION_FALLBACK_BUDGET.externalConcurrency)
  assert.deepEqual(events, [])
})

const recordOps = (
  catalog: WireTemplateCatalog,
  ops: number,
  personas: readonly string[],
): void => {
  for (let i = 0; i < ops; i++) {
    for (const personaLabel of personas) {
      catalog.record({
        origin: LOCAL,
        method: 'GET',
        path: `/api/${tag(i)}`,
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{}',
        personaLabel,
      })
    }
  }
}

test('wire catalog keeps every (persona, op) exemplar for a 500-op surface: 0 evictions, no truncation event', () => {
  assert.equal(resolveWireCatalogExemplarBudget(0), WIRE_CATALOG_EXEMPLAR_BUDGET.floor)
  assert.equal(resolveWireCatalogExemplarBudget(500), 1000)
  assert.equal(resolveWireCatalogExemplarBudget(5000), WIRE_CATALOG_EXEMPLAR_BUDGET.hardMax)
  const catalog = new WireTemplateCatalog()
  const truncations: unknown[] = []
  catalog.onTruncated(s => truncations.push(s))
  recordOps(catalog, 500, ['org-a:owner', 'org-b:owner'])
  const stats = catalog.stats()
  assert.deepEqual(stats, {
    size: 1000,
    maxExemplars: 1000,
    observedOps: 500,
    evicted: 0,
    rejected: 0,
  })
  assert.deepEqual(truncations, [])
})

test('wire catalog retains 2,048 exemplars at its hard ceiling and reports the first truncation once', () => {
  const catalog = new WireTemplateCatalog()
  const truncations: Array<{ maxExemplars: number }> = []
  catalog.onTruncated(s => truncations.push(s))
  recordOps(catalog, 1040, ['org-a:owner', 'org-b:owner'])
  const stats = catalog.stats()
  assert.equal(stats.size, WIRE_CATALOG_EXEMPLAR_BUDGET.hardMax)
  assert.equal(stats.maxExemplars, 2048)
  assert.equal(stats.evicted + stats.rejected, 2080 - 2048, 'every dropped exemplar is counted')
  assert.equal(truncations.length, 1)
  assert.equal(truncations[0]!.maxExemplars, 2048)
  const late: unknown[] = []
  catalog.onTruncated(s => late.push(s))
  assert.equal(late.length, 1, 'a subscriber after the first truncation still receives it')
  assert.equal(
    new WireTemplateCatalog({ maxExemplars: 16 }).stats().maxExemplars,
    16,
    'explicit ceiling stays pinned',
  )
})

test('stored-exchange backfill requests the 600-row budget and fans out per origin past the store page clamp', () => {
  const origins = [LOCAL, 'http://127.0.0.1:4792']
  const rows = origins.flatMap((origin, o) =>
    Array.from({ length: 150 }, (_, i) => ({
      id: `row-${o}-${i}`,
      origin,
      method: 'GET',
      pathAndQuery: `/api/${tag(o * 1000 + i)}`,
      personaHandle: 'org-a:owner',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      bodyPreview: '{}',
      createdAt: i * 2 + o,
    })),
  )
  const limits: number[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    searchExchanges: (_run: string, _q: string, opts: { limit?: number; origin?: string } = {}) => {
      limits.push(opts.limit ?? 0)
      const page = Math.min(opts.limit ?? 30, STORED_EXCHANGE_BACKFILL_BUDGET.storePageRows)
      return rows
        .filter(r => !opts.origin || r.origin === opts.origin)
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, page)
    },
    event: (
      _run: string | null,
      kind: string,
      _m: string,
      detail: Record<string, unknown> = {},
    ) => {
      events.push({ kind, detail })
    },
  } as never
  const catalog = new WireTemplateCatalog()
  const recorded = hydrateWireCatalogFromStoredExchanges(catalog, storage, 'r1', origins, [])
  assert.deepEqual(limits, [600, 600, 600], 'run-wide page, then one page per approved origin')
  assert.ok(recorded > STORED_EXCHANGE_BACKFILL_BUDGET.storePageRows, `recorded=${recorded}`)
  assert.equal(recorded, 200)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, 'v9.worldstate.backfill_truncated')
  assert.deepEqual(events[0]!.detail, {
    rows: 200,
    maxRows: 600,
    storePageRows: 100,
    saturatedScopes: 2,
    pagesRead: 3,
  })
})

test('ArmedExchangeIndex resolves references exactly like the first-match linear scan', () => {
  const log: ArmedExchangeRecord[] = []
  const index = new ArmedExchangeIndex()
  for (let seq = 1; seq <= 3000; seq++) {
    const raw = seq % 5 === 0 ? `h${seq % 37}` : seq % 7 === 0 ? `ex_${seq - 3}` : ''
    const exchangeId = raw && !index.has(raw) ? raw : `ex_${seq}`
    const rec: ArmedExchangeRecord = {
      exchangeId,
      ...(raw ? { hostExchangeId: raw } : {}),
      seq,
      origin: LOCAL,
      method: 'GET',
      path: `/p/${seq}`,
      status: 200,
    }
    log.push(rec)
    index.add(rec)
  }
  const refs = [...new Set(log.flatMap(e => [e.exchangeId, e.hostExchangeId ?? 'missing']))]
  for (const ref of [...refs, 'never-recorded']) {
    assert.equal(
      index.get(ref),
      log.find(e => e.exchangeId === ref || e.hostExchangeId === ref),
      ref,
    )
    assert.equal(
      index.has(ref),
      log.some(e => e.exchangeId === ref || e.hostExchangeId === ref),
      ref,
    )
  }
})

test('inspect_exchange resolves exchange references through the session exchange index', () => {
  const index = new ArmedExchangeIndex()
  const rec: ArmedExchangeRecord = {
    ...{ exchangeId: 'ex_5', hostExchangeId: 'hx-5', seq: 5, origin: LOCAL },
    ...{ method: 'GET', path: '/api/docs/d-5', status: 200, personaId: 'org-a:owner' },
  }
  index.add(rec)
  // The append log is deliberately empty: only the O(1) index can resolve the alias to its record.
  const ctx = { exchanges: [], exchangeIndex: index } as unknown as Parameters<
    typeof executeInspectExchange
  >[0]
  const spilledIds: string[] = []
  const spill = (id: string) => {
    spilledIds.push(id)
    return id === 'hx-5'
      ? {
          ...{
            method: 'GET',
            path: '/api/docs/d-5',
            origin: LOCAL,
            status: 200,
            principalId: 'org-a:owner',
          },
          ...{
            responseHeaders: { 'content-type': 'application/json' },
            body: JSON.stringify({ id: 'd-5' }),
          },
        }
      : undefined
  }
  const out = JSON.parse(
    executeInspectExchange(ctx, { exchangeId: 'hx-5' }, parseResponseJson, spill),
  ) as {
    exchangeId?: string
    principalId?: string
  }
  assert.equal(out.exchangeId, 'ex_5')
  assert.equal(out.principalId, 'org-a:owner')
  assert.deepEqual(spilledIds, ['hx-5'])
  const unknown = executeInspectExchange(
    ctx,
    { exchangeId: 'never-recorded' },
    parseResponseJson,
    spill,
  )
  assert.match(unknown, /UNKNOWN_EXCHANGE_ID/)
})
