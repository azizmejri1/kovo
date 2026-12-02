import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { saveModelProfile, privateModelProfiles, resolveProfilePoolForRole } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import { createV9TurnDriver, isOneShotPlannerRequest } from '../src/server/v9/live-turn-driver.ts'
import type { InvestigatorAction } from '../src/server/v9/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import {
  planWhiteBoxHypothesesDetailed,
  type WhiteBoxPlanInput,
  type WhiteBoxPlanStats,
} from '../src/server/v9/whitebox-planner.ts'

// Hypotheses-only view over the single planner entry point (the thin wrapper export was retired in WB-4).
const planWhiteBoxHypotheses = async (input: WhiteBoxPlanInput) => [...(await planWhiteBoxHypothesesDetailed(input)).hypotheses]
import { setupApprovedRun } from './v4-tier-helpers.ts'

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

test('1: V9-C1 chunks an ~85KB multi-service repo into <=28KB parallel chunks with cross-service index header and deduplicates/merges up to 10 hypotheses', async () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-85kb-'))
  try {
    const services = ['api', 'idp', 'edge', 'worker'] as const
    const filesPerService = 4
    for (const svc of services) {
      mkdirSync(join(repoDir, 'services', svc), { recursive: true })
      for (let i = 0; i < filesPerService; i += 1) {
        const bodyLines = Array.from({ length: 55 }, (_, ln) =>
          `export const ${svc}_m${i}_line_${ln} = "${svc}_handler_${i}_${'a'.repeat(52)}"`,
        ).join('\n')
        const content = [
          `// service:${svc} module ${i}`,
          `app.post('/v1/${svc}/mod${i}/action', (req, res) => res.json({ ok: true }))`,
          `app.get('/v1/${svc}/mod${i}/:id', (req, res) => res.json({ id: req.params.id }))`,
          bodyLines,
        ].join('\n')
        writeFileSync(join(repoDir, 'services', svc, `module_${i}.ts`), `${content}\n`, 'utf8')
      }
    }

    const origins = ['http://127.0.0.1:49101', 'http://127.0.0.1:49102', 'http://127.0.0.1:49103']
    const seenToolNames: Array<readonly string[]> = []
    const seenPromptLens: number[] = []
    const seenUserPrompts: string[] = []
    let inFlight = 0
    let maxInFlight = 0
    const statsBox: { current: WhiteBoxPlanStats | null } = { current: null }

    const result = await planWhiteBoxHypothesesDetailed({
      repoDir,
      allowedOrigins: origins,
      allowedPersonas: ['anon', 'member_a', 'member_b', 'dual_member', 'revoked_or_demoted'],
      serviceOriginMap: {
        'service:api': [origins[0]!],
        'service:idp': [origins[1]!],
        'service:edge': [origins[2]!],
        'service:worker': [origins[0]!],
      },
      onStats: s => { statsBox.current = s },
      turnDriver: async req => {
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await new Promise(resolve => setTimeout(resolve, 25))
        inFlight -= 1

        seenToolNames.push(req.toolNames)
        const userPrompt = req.messages.find(m => m.role === 'user')?.content ?? ''
        seenUserPrompts.push(userPrompt)
        seenPromptLens.push(userPrompt.length)
        const chunkNum = req.turn
        // Emit 3 unique hypotheses per chunk + 1 shared duplicate across all chunks to test dedup & 10-hypothesis cap.
        const chunkHyps = [
          {
            title: `Shared duplicate cross-service auth bypass`,
            assetKey: 'identity_access',
            priority: 94 + chunkNum,
            routes: ['POST /v1/idp/mod0/action', 'GET /v1/api/mod0/:id'],
            steps: [`1. as member_b call POST ${origins[1]}/v1/idp/mod0/action`, `2. as member_b call GET ${origins[0]}/v1/api/mod0/item_1`],
            invariant: 'privilege_boundary',
            sourceFiles: ['services/idp/module_0.ts:2'],
          },
          {
            title: `Chunk ${chunkNum} multi-hop workflow pivot A`,
            assetKey: 'financial_ledger',
            priority: 95 - chunkNum,
            routes: [`POST /v1/api/mod${chunkNum % 4}/action`, `GET /v1/edge/mod0/:id`],
            steps: [`1. as member_a call POST ${origins[0]}/v1/api/mod${chunkNum % 4}/action`, `2. call GET ${origins[2]}/v1/edge/mod0/x`],
            invariant: 'tenant_isolation',
            sourceFiles: [`services/api/module_${chunkNum % 4}.ts:2`],
          },
          {
            title: `Chunk ${chunkNum} signing boundary pivot B`,
            assetKey: 'secrets_vault',
            priority: 88 - chunkNum,
            routes: [`POST /v1/worker/mod${chunkNum % 4}/action`],
            steps: [`1. as dual_member call POST ${origins[0]}/v1/worker/mod${chunkNum % 4}/action`],
            invariant: 'trust_boundary_forgery',
            sourceFiles: [`services/worker/module_${chunkNum % 4}.ts:2`],
          },
          {
            title: `Chunk ${chunkNum} secondary read check C`,
            assetKey: 'documents_storage',
            priority: 72 - chunkNum,
            routes: [`GET /v1/edge/mod${chunkNum % 4}/:id`],
            steps: [`1. as member_b call GET ${origins[2]}/v1/edge/mod${chunkNum % 4}/doc1`],
            invariant: 'tenant_isolation',
            sourceFiles: [`services/edge/module_${chunkNum % 4}.ts:3`],
          },
        ]
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses: chunkHyps } as unknown as InvestigatorAction]
      },
    })

    assert.equal(result.filesPacked, 16, 'all 16 source files across 4 services must be packed')
    assert.ok(result.sourceChars >= 75_000 && result.sourceChars <= 120_000, `expected ~85KB total sourceChars untruncated, got ${result.sourceChars}`)
    assert.ok(result.chunksTotal >= 3 && result.chunksTotal <= 5, `expected 3..5 chunks for ~85KB repo, got ${result.chunksTotal}`)
    assert.equal(result.chunksSucceeded, result.chunksTotal)
    assert.equal(result.parseFailures, 0)
    assert.equal(result.error, undefined)
    assert.ok(maxInFlight >= 2, `expected parallel chunk execution (maxInFlight >= 2), got ${maxInFlight}`)

    for (const tools of seenToolNames) {
      assert.deepEqual(tools, ['submit_whitebox_hypotheses'], 'every chunk must request structured submit_whitebox_hypotheses tool')
    }
    for (const len of seenPromptLens) {
      assert.ok(len <= 28_000, `every chunk userPrompt must stay <= 28,000 chars, got ${len}`)
    }
    for (const prompt of seenUserPrompts) {
      assert.ok(prompt.includes('## Cross-Service File & Route Index'), 'every chunk must carry the cross-service file/route index header')
      assert.ok(prompt.includes('services/api/module_0.ts') && prompt.includes('services/idp/module_0.ts'), 'index must expose sibling service files to every chunk')
    }
    const coveredFiles = new Set(result.chunkResults.flatMap(c => c.files))
    assert.equal(coveredFiles.size, 16, 'chunks must cover 100% of packed files with zero drops')

    // Deduplication + 10-hypothesis cap
    assert.equal(result.hypotheses.length, 10, `expected merged hypotheses capped at 10, got ${result.hypotheses.length}`)
    const dupCount = result.hypotheses.filter(h => h.summary === 'Shared duplicate cross-service auth bypass').length
    assert.equal(dupCount, 1, 'duplicate hypothesis across chunks must deduplicate cleanly')
    assert.equal(result.hypotheses[0]?.assetKey, 'identity_access')
    assert.equal(result.hypotheses[0]?.category, 'identity_access')
    assert.equal(result.hypotheses[0]?.priority, 94 + result.chunksTotal, 'dedup must retain the highest-priority version')
    assert.ok(statsBox.current !== null && statsBox.current.chunksTotal === result.chunksTotal && statsBox.current.parseFailures === 0)
  } finally {
    rmSync(repoDir, { recursive: true, force: true })
  }
})

test('2: V9-C1 parses structured tool calls, fenced/trailing-comma JSON, recovers truncated JSON arrays/wrappers, and never silently swallows parse/driver failures', async () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-parse-'))
  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(join(repoDir, 'services', 'api', 'orders.ts'), 'app.post("/v1/orders/settle", (req, res) => res.json({ ok: true }))\n', 'utf8')
    const origin = 'http://127.0.0.1:49120'

    // 2a. Markdown fenced JSON with trailing commas
    const fencedWithTrailing = [
      'Here are the verification plans:',
      '```json',
      '[',
      `  {"title":"Trailing comma settlement race","assetKey":"financial_ledger","priority":94,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle",],"invariant":"state_conservation","sourceFiles":["services/api/orders.ts:1"],},`,
      ']',
      '```',
    ].join('\n')
    const resFenced = await planWhiteBoxHypothesesDetailed({
      repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
      turnDriver: async () => [{ tool: 'complete', summary: fencedWithTrailing }],
    })
    assert.equal(resFenced.hypotheses.length, 1)
    assert.equal(resFenced.parseFailures, 0)
    assert.equal(resFenced.error, undefined)
    assert.equal(resFenced.chunkResults[0]?.source, 'json_text')

    // 2b. Truncated JSON array mid-3rd object -> recovers first 2 complete objects cleanly
    const truncatedArray = [
      `[{"title":"Recovered chain 1","assetKey":"financial_ledger","priority":95,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle"],"invariant":"state_conservation","sourceFiles":["services/api/orders.ts:1"]},`,
      `{"title":"Recovered chain 2","assetKey":"secrets_vault","priority":91,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle"],"invariant":"trust_boundary_forgery","sourceFiles":["services/api/orders.ts:1"]},`,
      `{"title":"Truncated chain 3","assetKey":"identity_access","steps":["1. cut off mid-stream`,
    ].join('')
    const resTrunc = await planWhiteBoxHypothesesDetailed({
      repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
      turnDriver: async () => [{ tool: 'complete', summary: truncatedArray }],
    })
    assert.equal(resTrunc.hypotheses.length, 2, 'must recover all complete objects before truncation cutoff')
    assert.equal(resTrunc.chunkResults[0]?.status, 'recovered_truncated')
    assert.equal(resTrunc.chunkResults[0]?.source, 'recovered_truncated_json')
    assert.equal(resTrunc.chunksSucceeded, 1)
    assert.equal(resTrunc.parseFailures, 0)

    // 2c. Truncated wrapper object `{ "hypotheses": [ ...` -> recovers complete item
    const truncatedWrapper = `{"hypotheses":[{"title":"Wrapped recovery 1","assetKey":"documents_storage","priority":93,"routes":["POST /v1/orders/settle"],"steps":["1. call ${origin}/v1/orders/settle"],"invariant":"tenant_isolation","sourceFiles":["services/api/orders.ts:1"]},{"title":"Cut off`
    const resWrap = await planWhiteBoxHypothesesDetailed({
      repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
      turnDriver: async () => [{ tool: 'complete', summary: truncatedWrapper }],
    })
    assert.equal(resWrap.hypotheses.length, 1)
    assert.equal(resWrap.hypotheses[0]?.assetKey, 'documents_storage')
    assert.equal(resWrap.chunkResults[0]?.status, 'recovered_truncated')

    // 2d. Non-JSON garbage -> NEVER silently swallowed (explicit parseFailures=1 + error + chunkResults)
    const reportedBox: { current: WhiteBoxPlanStats | null } = { current: null }
    const badList = await planWhiteBoxHypotheses({
      repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
      onStats: s => { reportedBox.current = s },
      turnDriver: async () => [{ tool: 'complete', summary: 'Sorry, I cannot output JSON right now. Here is plain prose only.' }],
    })
    assert.deepEqual(badList, [])
    const reportedStats = reportedBox.current
    assert.ok(reportedStats !== null, 'onStats must be emitted on parse failure')
    assert.equal(reportedStats.parseFailures, 1, 'parse failure must be explicitly counted, never swallowed')
    assert.equal(reportedStats.chunksSucceeded, 0)
    assert.equal(reportedStats.chunkResults?.[0]?.status, 'parse_error')
    assert.ok(typeof reportedStats.error === 'string' && reportedStats.error.includes('parse_error'), `expected explicit error telemetry, got: ${String(reportedStats.error)}`)

    // 2e. Partial failure across multi-chunk run preserves surviving chunks and reports failed chunks explicitly
    for (let i = 0; i < 4; i += 1) {
      writeFileSync(join(repoDir, 'services', 'api', `big_${i}.ts`), Array.from({ length: 120 }, (_, ln) => `export const big_${i}_${ln} = "${'x'.repeat(60)}"`).join('\n'), 'utf8')
    }
    const partialRes = await planWhiteBoxHypothesesDetailed({
      repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'], maxChunkChars: 12_000,
      turnDriver: async req => {
        if (req.turn === 1) throw new Error('upstream 502 bad gateway')
        if (req.turn === 2) return [{ tool: 'complete', summary: 'non-json failure on chunk 2' }]
        return [{
          tool: 'submit_whitebox_hypotheses',
          hypotheses: [{
            title: `Surviving hypothesis from chunk ${req.turn}`,
            assetKey: 'financial_ledger', priority: 95, routes: ['POST /v1/orders/settle'],
            steps: [`1. as member_a call POST ${origin}/v1/orders/settle`], invariant: 'privilege_boundary',
            sourceFiles: ['services/api/orders.ts:1'],
          }],
        } as unknown as InvestigatorAction]
      },
    })
    assert.ok(partialRes.chunksTotal >= 3, `expected >=3 chunks, got ${partialRes.chunksTotal}`)
    assert.ok(partialRes.hypotheses.length >= 1, 'surviving chunks must still deliver hypotheses when sibling chunks fail')
    assert.equal(partialRes.parseFailures, 1)
    assert.equal(partialRes.chunkResults.find(c => c.chunkIndex === 1)?.status, 'driver_error')
    assert.equal(partialRes.chunkResults.find(c => c.chunkIndex === 2)?.status, 'parse_error')
    assert.ok(typeof partialRes.error === 'string' && partialRes.error.includes('driver_error') && partialRes.error.includes('parse_error'))
  } finally {
    rmSync(repoDir, { recursive: true, force: true })
  }
})

test('3: V9-C1 live-turn-driver registers submit_whitebox_hypotheses tool schema and keeps oneShotPlanner isolation active', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-driver-'))
  const repoDir = join(dataDir, 'repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  let seenTools: Array<{ name?: string }> = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { tools?: Array<{ name?: string }> }
        seenTools = Array.isArray(body.tools) ? body.tools : []
      } catch { seenTools = [] }
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' })
      const ev = (type: string, data: Record<string, unknown>) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
      const argsJson = JSON.stringify({
        hypotheses: [{
          title: 'Structured tool-call planned chain',
          assetKey: 'secrets_vault', priority: 96, routes: ['POST /v1/webhooks/dispatch'],
          steps: ['1. as member_a call POST http://127.0.0.1:49155/v1/webhooks/dispatch'],
          invariant: 'trust_boundary_forgery', sourceFiles: ['services/api/hooks.ts:1'],
        }],
      })
      res.write(ev('response.created', { response: { id: 'resp_c1_tool', status: 'in_progress' } }))
      res.write(ev('response.output_item.added', { output_index: 0, item: { type: 'function_call', id: 'fc_wb', call_id: 'call_wb_1', name: 'submit_whitebox_hypotheses', arguments: argsJson } }))
      res.write(ev('response.output_item.done', { output_index: 0, item: { type: 'function_call', id: 'fc_wb', call_id: 'call_wb_1', name: 'submit_whitebox_hypotheses', arguments: argsJson } }))
      res.write(ev('response.completed', { response: { id: 'resp_c1_tool', status: 'completed', usage: { input_tokens: 80, output_tokens: 60, total_tokens: 140 } } }))
      res.end()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const llmOrigin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const storage = new Store(dataDir)
  try {
    // Verify isOneShotPlannerRequest recognizes submit_whitebox_hypotheses and asset_whitebox_planner
    const wbAsset = { assetId: 'asset_whitebox_planner' } as never
    const normAsset = { assetId: 'asset_financial_ledger' } as never
    assert.equal(isOneShotPlannerRequest({ asset: wbAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
    assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
    assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['http_send', 'complete'] }), false)

    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(join(repoDir, 'services', 'api', 'hooks.ts'), 'app.post("/v1/webhooks/dispatch", handler)\n', 'utf8')
    await saveModelProfile({
      name: 'V9-C1-Tool-Mock', endpoint: `${llmOrigin}/v1`, model: 'kovo-v9-c1-mock', protocol: 'responses',
      key: `sk-v9-c1-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49155'
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [apiOrigin], tier: 3, budgetUsd: 5, budgetRequests: 50 })
    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    const driver = createV9TurnDriver({
      storage, signal: new AbortController().signal, run: storage.run(setup.runId), pool, secrets: [],
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      deadlineMs: Date.now() + 20_000,
      checkRunLimit: () => null, assertRunLimit: () => undefined,
    })

    const res = await planWhiteBoxHypothesesDetailed({
      repoDir, allowedOrigins: [apiOrigin], allowedPersonas: ['member_a'], turnDriver: driver,
    })
    assert.ok(seenTools.some(t => t.name === 'submit_whitebox_hypotheses'), `expected submit_whitebox_hypotheses schema on wire, got: ${JSON.stringify(seenTools)}`)
    assert.equal(res.hypotheses.length, 1)
    assert.equal(res.hypotheses[0]?.assetKey, 'secrets_vault')
    assert.equal(res.chunkResults[0]?.source, 'tool_call')
    assert.equal(res.parseFailures, 0)
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('4: V9-C1 asset-triage honors h.category/assetKey directly, consolidates noisy metadata buckets, distributes unmapped hypotheses by origin/route, and prevents secondary origin starvation', () => {
  const originA = 'http://127.0.0.1:49201'
  const originB = 'http://127.0.0.1:49202'
  const originC = 'http://127.0.0.1:49203'
  const principals: GridPrincipal[] = [
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'member_b', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  ]
  const mkRoute = (origin: string, method: string, pathTemplate: string, authSchemes: string[] = ['bearer']): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes,
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
  })

  // 4a. Honor explicit h.assetKey / h.category & distribute unmapped hypotheses by matching origin (never dump everything onto selected[0])
  const routesForRouting: GridRoute[] = [
    mkRoute(originA, 'POST', '/v1/payouts/create'),
    mkRoute(originA, 'GET', '/v1/secrets/config'),
    mkRoute(originA, 'GET', '/v1/sessions/active'),
    mkRoute(originB, 'POST', '/v1/pipelines/run'),
  ]
  const hypsForRouting: CodeAuditHypothesis[] = [
    {
      id: 'h_assetkey', origin: originA, assetKey: 'secrets_vault', priority: 97,
      summary: 'Explicit assetKey routes to secrets_vault even without matching path stem',
    },
    {
      id: 'h_category', origin: originA, category: 'identity_access', priority: 94,
      summary: 'Explicit category routes to identity_access directly',
    },
    {
      id: 'h_unmapped_origin_b', origin: originB, priority: 90,
      summary: 'Unmapped secondary-origin hypothesis routes to originB asset instead of selected[0]',
    },
  ]
  const routed = triageCrownJewelAssets({ routes: routesForRouting, principals, codeAuditHypotheses: hypsForRouting, maxAssets: 6 })
  const secretsAsset = routed.find(a => a.category === 'secrets_vault')!
  const identityAsset = routed.find(a => a.category === 'identity_access')!
  const computeAsset = routed.find(a => a.category === 'compute_deploy')!
  assert.ok(secretsAsset.codeAuditHypotheses?.some(h => h.id === 'h_assetkey'), 'h.assetKey must map directly to secrets_vault')
  assert.ok(identityAsset.codeAuditHypotheses?.some(h => h.id === 'h_category'), 'h.category must map directly to identity_access')
  assert.ok(computeAsset.codeAuditHypotheses?.some(h => h.id === 'h_unmapped_origin_b'), 'unmapped originB hypothesis must attach to originB asset')
  assert.ok(!routed[0]!.codeAuditHypotheses?.some(h => h.id === 'h_unmapped_origin_b'), 'originB unmapped hypothesis must NOT be dumped onto originA selected[0]')

  // 4b. Consolidate noisy metadata micro-buckets (audit/scopes/keys/rate) into <=1 security_metadata asset & preserve every approved HTTP origin
  const noisyRoutes: GridRoute[] = [
    // Low-signal telemetry & metadata micro-buckets
    mkRoute(originA, 'GET', '/health', []),
    mkRoute(originA, 'GET', '/status', []),
    mkRoute(originA, 'GET', '/metrics', []),
    mkRoute(originA, 'GET', '/ping', []),
    mkRoute(originA, 'GET', '/v1/audit'),
    mkRoute(originA, 'GET', '/v1/audit/events'),
    mkRoute(originA, 'GET', '/v1/scopes', []),
    mkRoute(originA, 'GET', '/v1/keys', []),
    mkRoute(originA, 'GET', '/v1/rate'),
    mkRoute(originA, 'GET', '/v1/rate-limits'),
    // 8 mutating business domains on originA (would otherwise starve originB & originC!)
    mkRoute(originA, 'POST', '/v1/payouts/create'),
    mkRoute(originA, 'POST', '/v1/secrets/rotate'),
    mkRoute(originA, 'POST', '/v1/sessions/revoke'),
    mkRoute(originA, 'POST', '/v1/documents/upload'),
    mkRoute(originA, 'POST', '/v1/pipelines/deploy'),
    mkRoute(originA, 'POST', '/v1/catalog/publish'),
    mkRoute(originA, 'POST', '/v1/shipments/dispatch'),
    mkRoute(originA, 'POST', '/v1/releases/promote'),
    // Secondary origins with lower-scoring read routes that must NOT be starved
    mkRoute(originB, 'GET', '/v1/federation/callbacks'),
    mkRoute(originC, 'GET', '/v1/cdn/rules'),
  ]
  const consolidated = triageCrownJewelAssets({ routes: noisyRoutes, principals, maxAssets: 8 })
  assert.equal(consolidated.length, 8)
  const cats = consolidated.map(a => a.category)
  for (const bannedMicro of ['domain_audit', 'domain_scopes', 'domain_keys', 'domain_rate', 'domain_health', 'domain_status', 'domain_metrics', 'domain_ping']) {
    assert.ok(!cats.includes(bannedMicro), `noisy micro-bucket '${bannedMicro}' must not consume a crown-jewel slot; got ${cats.join(', ')}`)
  }
  assert.ok(cats.filter(c => c === 'security_metadata').length <= 1, 'at most 1 consolidated security_metadata bucket allowed')
  const coveredOrigins = new Set(consolidated.flatMap(a => a.origins))
  assert.ok(coveredOrigins.has(originA), 'originA must be covered')
  assert.ok(coveredOrigins.has(originB), `secondary originB must NEVER be starved in top 8 assets; got cats=${cats.join(', ')}`)
  assert.ok(coveredOrigins.has(originC), `secondary originC must NEVER be starved in top 8 assets; got cats=${cats.join(', ')}`)

  // 4c. Explicit white-box hypothesis targeting /v1/audit exempts that route from security_metadata consolidation
  const withAuditHyp = triageCrownJewelAssets({
    routes: [
      mkRoute(originA, 'GET', '/v1/audit'),
      mkRoute(originA, 'GET', '/v1/scopes', []),
      mkRoute(originA, 'GET', '/v1/keys', []),
      mkRoute(originA, 'POST', '/v1/payouts/create'),
    ],
    principals,
    codeAuditHypotheses: [{
      id: 'h_audit_leak', origin: originA, method: 'GET', pathTemplate: '/v1/audit',
      priority: 96, summary: 'Cross-tenant audit stream omits org filter',
    }],
    maxAssets: 8,
  })
  assert.equal(withAuditHyp[0]?.category, 'domain_audit', 'explicitly hypothesized /v1/audit route must bypass metadata consolidation and rank #1')
  assert.ok(withAuditHyp.some(a => a.category === 'security_metadata'), 'unhypothesized /v1/scopes and /v1/keys still consolidate into 1 security_metadata bucket')
  assert.ok(!withAuditHyp.some(a => a.category === 'domain_scopes' || a.category === 'domain_keys'))
})
