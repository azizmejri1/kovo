/**
 * Regression suite for `wf-fix-trpc-crossfile-and-race-receipt`:
 *   1. Cross-file modular tRPC router & plain nested sub-router extraction (`static-route-js.ts` + `static-route-matrix.ts`):
 *      - Follows `export const proc = ...procedure...query|mutation(...)` across files, re-exports, shorthand props, and `mergeRouters`.
 *      - Follows inline & exported plain nested object sub-routers (`router({ sub: { op: importedProc } })`, `export const sub = { ... }`).
 *      - Preserves full dot-separated procedure prefixes (`trpc:envelope.delete` -> `/api/trpc/envelope.delete`) with zero unprefixed orphans.
 *      - Anchors `file` and `line` on the actual procedure definition file (not the aggregator router file).
 *   2. Confirmed `race_state` (`economic_conservation`) adjudication attaches a valid `ReplayProofReceiptRow`
 *      (and clean-twin race transcripts stay unconfirmed with no `receiptRow`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { enrichMatrixSweepRoutes } from '../src/server/engine/static-obligation-sweep.ts'
import { buildStaticRouteMatrix } from '../src/server/engine/static-route-matrix.ts'
import { detectWorkspaceApps } from '../src/server/engine/workspace-apps.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { adjudicateTranscript } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'

function withRepo<T>(files: Readonly<Record<string, string>>, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-wf-trpc-race-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const MODULAR_TRPC_REPO: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({ name: 'docu-like', private: true, workspaces: ['packages/*'] }),
  'packages/trpc/package.json': JSON.stringify({
    name: '@docu/trpc',
    dependencies: { '@trpc/server': '11.0.0', '@prisma/client': '5.0.0' },
  }),
  'packages/trpc/server/trpc.ts': [
    "import { initTRPC } from '@trpc/server'",
    'const t = initTRPC.create()',
    'export const router = t.router',
    'export const mergeRouters = t.mergeRouters',
    'export const publicProcedure = t.procedure',
    'export const authenticatedProcedure = t.procedure',
  ].join('\n'),
  'packages/trpc/server/envelope-router/delete-envelope.ts': [
    "import { prisma } from '@prisma/client'",
    "import { authenticatedProcedure } from '../trpc'",
    '',
    '// Line 4 comment',
    'export const deleteEnvelopeRoute = authenticatedProcedure',
    '  .input(String)',
    '  .mutation(async ({ input }) => {',
    '    return prisma.envelope.delete({ where: { id: input } })',
    '  })',
  ].join('\n'),
  'packages/trpc/server/envelope-router/create-item.ts': [
    "import { prisma } from '@prisma/client'",
    "import { authenticatedProcedure } from '../trpc'",
    'export const createEnvelopeItemRoute = authenticatedProcedure',
    '  .mutation(async ({ input }) => {',
    '    return prisma.envelopeItem.create({ data: input })',
    '  })',
  ].join('\n'),
  'packages/trpc/server/envelope-router/get-summary.ts': [
    "import { prisma } from '@prisma/client'",
    "import { authenticatedProcedure } from '../trpc'",
    '',
    'export const getSummaryRoute = authenticatedProcedure',
    '  .query(async ({ input }) => {',
    '    return prisma.envelope.findUnique({ where: { id: input } })',
    '  })',
  ].join('\n'),
  'packages/trpc/server/envelope-router/item-subrouter.ts': [
    "import { createEnvelopeItemRoute } from './create-item'",
    'export const itemSubRouter = {',
    '  create: createEnvelopeItemRoute,',
    '} as const',
  ].join('\n'),
  'packages/trpc/server/envelope-router/router.ts': [
    "import { router } from '../trpc'",
    "import { deleteEnvelopeRoute } from './delete-envelope'",
    "import { getSummaryRoute } from './get-summary'",
    "import { itemSubRouter } from './item-subrouter'",
    'export const envelopeRouter = router({',
    '  delete: deleteEnvelopeRoute,',
    '  item: itemSubRouter,',
    '  meta: {',
    '    summary: getSummaryRoute,',
    '  },',
    '})',
  ].join('\n'),
  'packages/trpc/server/document-router/get-document.ts': [
    "import { authenticatedProcedure } from '../trpc'",
    'export const getDocumentRoute = authenticatedProcedure.query(async ({ input }) => ({ id: input }))',
  ].join('\n'),
  'packages/trpc/server/document-router/index.ts': [
    "export * from './get-document'",
  ].join('\n'),
  'packages/trpc/server/health-router.ts': [
    "import { router, publicProcedure } from './trpc'",
    'export const healthRouter = router({',
    '  health: publicProcedure.query(() => ({ ok: true })),',
    '})',
  ].join('\n'),
  'packages/trpc/server/router.ts': [
    "import { router, mergeRouters } from './trpc'",
    "import { envelopeRouter } from './envelope-router/router'",
    "import { getDocumentRoute as get } from './document-router'",
    "import { healthRouter } from './health-router'",
    'const domainRouter = router({',
    '  envelope: envelopeRouter,',
    '  document: { get },',
    '})',
    'export const appRouter = mergeRouters(domainRouter, healthRouter)',
  ].join('\n'),
}

test('modular multi-file tRPC routers + plain nested sub-routers extract full prefixed paths with exact definition file:line', () => {
  withRepo(MODULAR_TRPC_REPO, root => {
    const det = detectWorkspaceApps(root, 'docu-like')
    const trpcApp = det.apps.find(a => a.relRoot === 'packages/trpc')
    assert.ok(trpcApp, 'packages/trpc app detected')
    const matrix = buildStaticRouteMatrix(trpcApp)
    const byKey = new Map(matrix.routes.map(r => [`${r.method} ${r.path}`, r]))

    // 1. Cross-file imported procedure inside modular sub-router -> full prefix + exact definition file:line
    const del = byKey.get('POST trpc:envelope.delete')
    assert.ok(del, `POST trpc:envelope.delete missing; have ${[...byKey.keys()].join(', ')}`)
    assert.equal(del.file, 'packages/trpc/server/envelope-router/delete-envelope.ts')
    assert.equal(del.line, 5)
    assert.ok(del.guards.some(g => g.name === 'authenticatedProcedure'), 'procedure guard preserved from definition file')
    assert.ok(del.sinks.some(s => s.tag === 'db_query_or_orm'), 'DB sink attributed in definition file')
    assert.ok(del.relatedFiles.includes('packages/trpc/server/router.ts'), 'root aggregator router cited in relatedFiles')
    assert.ok(del.relatedFiles.includes('packages/trpc/server/envelope-router/router.ts'), 'sub-router cited in relatedFiles')

    // 2. Exported plain object sub-router (`export const itemSubRouter = { create: createEnvelopeItemRoute }`)
    const createItem = byKey.get('POST trpc:envelope.item.create')
    assert.ok(createItem, `POST trpc:envelope.item.create missing; have ${[...byKey.keys()].join(', ')}`)
    assert.equal(createItem.file, 'packages/trpc/server/envelope-router/create-item.ts')
    assert.equal(createItem.line, 3)

    // 3. Inline plain nested object inside sub-router (`meta: { summary: getSummaryRoute }`)
    const summary = byKey.get('GET trpc:envelope.meta.summary')
    assert.ok(summary, `GET trpc:envelope.meta.summary missing; have ${[...byKey.keys()].join(', ')}`)
    assert.equal(summary.file, 'packages/trpc/server/envelope-router/get-summary.ts')
    assert.equal(summary.line, 4)

    // 4. Shorthand property + barrel `export *` re-export (`document: { get }`)
    const docGet = byKey.get('GET trpc:document.get')
    assert.ok(docGet, `GET trpc:document.get missing; have ${[...byKey.keys()].join(', ')}`)
    assert.equal(docGet.file, 'packages/trpc/server/document-router/get-document.ts')
    assert.equal(docGet.line, 2)

    // 5. Merged router via `mergeRouters(domainRouter, healthRouter)`
    const health = byKey.get('GET trpc:health')
    assert.ok(health, `GET trpc:health missing; have ${[...byKey.keys()].join(', ')}`)
    assert.equal(health.file, 'packages/trpc/server/health-router.ts')
    assert.equal(health.line, 3)

    // 6. Zero unprefixed orphan routes from mounted sub-routers (prevents 404 seed storms)
    for (const orphan of ['POST trpc:delete', 'POST trpc:create', 'POST trpc:item.create', 'GET trpc:summary', 'GET trpc:meta.summary', 'GET trpc:get']) {
      assert.equal(byKey.has(orphan), false, `mounted sub-router must not emit unprefixed orphan ${orphan}`)
    }

    // 7. Wire-route enrichment produces `/api/trpc/envelope.delete`-style paths with zero orphans
    const enriched = enrichMatrixSweepRoutes({
      primaryOrigin: 'https://app.example.test',
      repoDir: root,
      baseRoutes: [{
        routeKey: 'https://app.example.test GET /api/trpc/health',
        origin: 'https://app.example.test',
        method: 'GET',
        pathTemplate: '/api/trpc/health',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      }],
    })
    const wireKeys = new Set(enriched.map(r => `${r.method} ${r.pathTemplate}`))
    for (const want of [
      'POST /api/trpc/envelope.delete',
      'POST /api/trpc/envelope.item.create',
      'GET /api/trpc/envelope.meta.summary',
      'GET /api/trpc/document.get',
    ]) {
      assert.ok(wireKeys.has(want), `${want} missing from enriched wire routes; have ${[...wireKeys].join(', ')}`)
    }
    assert.equal(wireKeys.has('POST /api/trpc/delete'), false, 'no unprefixed /api/trpc/delete orphan')
  })
})

const SIGNING_KEY = 'wf-race-receipt-test-signing-key-32bytes'
const ORIGIN = 'http://127.0.0.1:4199'

function buildOverRefundFactLog(opts: { vulnerable: boolean }): HostFactLog {
  const factLog = new HostFactLog({ signingKey: SIGNING_KEY })
  factLog.recordExchange({
    seq: 1,
    exchangeId: 'ex_base',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/orders/ord-1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'ord-1', paidAmount: 100, refundedAmount: 0 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'control',
    timestampMs: 1000,
    startedAt: 1000,
  })
  factLog.recordExchange({
    seq: 2,
    exchangeId: 'ex_race_1',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/orders/ord-1/refund',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ amount: 80 }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ ok: true, refundAmount: 80 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'probe',
    raceBatchId: 'race_batch_1',
    timestampMs: 2000,
    startedAt: 2000,
  })
  factLog.recordExchange({
    seq: 3,
    exchangeId: 'ex_race_2',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/orders/ord-1/refund',
    status: opts.vulnerable ? 200 : 409,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ amount: 80 }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(opts.vulnerable ? { ok: true, refundAmount: 80 } : { error: 'already_refunded' }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'probe',
    raceBatchId: 'race_batch_1',
    timestampMs: 2001,
    startedAt: 2001,
  })
  factLog.recordExchange({
    seq: 4,
    exchangeId: 'ex_final',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/orders/ord-1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'ord-1', paidAmount: 100, refundedAmount: opts.vulnerable ? 160 : 80 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'control',
    timestampMs: 3000,
    startedAt: 3000,
  })
  return factLog
}

test('confirmed race_state (economic_conservation) adjudication attaches a valid ReplayProofReceiptRow and clean twin stays unconfirmed', () => {
  const vulnLog = buildOverRefundFactLog({ vulnerable: true })
  const tp = adjudicateTranscript({
    bugClass: 'race_state',
    factLog: vulnLog,
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(tp.confirmed, true, `expected confirmed race_state verdict, got: ${tp.reason}`)
  assert.equal(tp.adjudicatorPath, 'v8_family_kernel')
  assert.equal(tp.oracleId, 'economic_conservation')
  assert.ok(tp.receiptRow, 'confirmed race_state adjudication must attach a non-null receiptRow')
  assert.equal(tp.receiptRow.receipt.vulnClass, 'economic_conservation')
  assert.equal(tp.receiptRow.receipt.target.origin, ORIGIN)
  assert.equal(tp.receiptRow.receipt.target.method, 'POST')
  assert.equal(tp.receiptRow.receipt.target.pathAndQuery, '/api/orders/ord-1/refund')
  assert.deepEqual(tp.receiptRow.receipt.exchangeIds, ['ex_base', 'ex_race_1', 'ex_race_2', 'ex_final'])
  assert.equal(tp.receiptRow.verification.confirmed, true)
  assert.equal(tp.receiptRow.verification.rule, 'economic_conservation')
  assert.equal(tp.receiptRow.verification.reason, tp.reason)

  // Hydrated hostTranscript + exchangeOrigins backfill must also populate receiptRow.receipt.target.origin
  const signed = vulnLog.toHostSignedTranscript()
  const viaSigned = adjudicateTranscript({
    bugClass: 'race_state',
    hostTranscript: signed,
    exchangeOrigins: new Map([['ex_race_2', ORIGIN]]),
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(viaSigned.confirmed, true, `expected confirmed race_state via signed transcript, got: ${viaSigned.reason}`)
  assert.ok(viaSigned.receiptRow, 'confirmed race_state via signed transcript must attach receiptRow')
  assert.equal(viaSigned.receiptRow.receipt.target.origin, ORIGIN)

  // Clean twin (0 FP): conserved refund stays rejected with no receiptRow
  const cleanLog = buildOverRefundFactLog({ vulnerable: false })
  const fp = adjudicateTranscript({
    bugClass: 'race_state',
    factLog: cleanLog,
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(fp.confirmed, false, 'clean twin must not confirm')
  assert.equal(fp.receiptRow, undefined, 'unconfirmed race_state must not attach a receiptRow')
})
