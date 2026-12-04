/**
 * v11 streaming concurrent execution — no waterfall barrier between white-box hunters and live verification.
 *
 * Root causes this locks (first 3-wide KVM OSS run: `http_send=0`, `verify_chain=0`, `durable_transcript_turns=0`,
 * `spend_usd=0` while hunters / the white-box pre-pass consumed the whole run):
 *   1. The Lead Market awaited all 5 multi-lens hunters before draining a single lead. Hunters now stream every accepted
 *      lead into the live market on the turn that produced it; drain workers verify live (`http_send`, kernel verdicts)
 *      while slow hunters keep cooking, and the matrix sweep runs before the hunt starts.
 *   2. A turn whose driver throws (every provider failed / aborted mid-stream) may already be billed as a run turn but left
 *      no durable transcript row, and white-box pre-pass turns ran before the transcript existed. Both now persist rows,
 *      so `turnsUsed > 0 => durableTranscriptTurns > 0` holds even on abort.
 *   3. Zero-rated DeepSeek V4.1 Flash aliases (any provider spelling / case) recorded `$0` spend for billed tokens; USD
 *      accounting now estimates from the published Flash rates (stored profile rates stay untouched).
 *
 * Hermetic: scripted turn drivers, in-memory transports, temp SQLite transcripts. No network, no real LLM.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import { createV9DurableTranscriptWriter, recordPipelineTurns, type Option7TurnRecord } from '../src/server/engine/live-transcript-writer.ts'
import { runMultiLensHunters, type DomainTopologyManifest } from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { isFlashFamilyModel, resolveBillingPricing, resolveProfilePricing } from '../src/server/provider-runtime-policy.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { estimateCostUsd, providerPool, type UsageEvent } from '../src/server/runtime/llm/provider.ts'

const ORIGIN = 'http://127.0.0.1:4731'
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const ROUTES: readonly GridRoute[] = [route('POST', '/api/prefs'), route('PATCH', '/membership')]
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const isHunter = (req: Option7TurnRequest): boolean => req.asset.assetId.startsWith('asset_hunter_')

function countTranscriptEntries(sessionPath: string): { total: number; turnErrors: number } {
  const db = new DatabaseSync(sessionPath, { readOnly: true })
  try {
    const rows = db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>
    return { total: rows.length, turnErrors: rows.filter(r => String(r.record).includes('TURN_FAILED')).length }
  } finally { db.close() }
}

test('1: matrix sweep runs first and live http_send verifies a streamed hunter lead while slow hunters are still cooking (zero starvation)', async () => {
  const events: string[] = []
  let releaseHunters!: () => void, starved = false
  const huntersGate = new Promise<void>(resolve => { releaseHunters = resolve })
  // Deadlock guard: under the old waterfall the hunters would wait on a live probe that can never start.
  const fallback = setTimeout(() => { starved = true; releaseHunters() }, 5_000)
  let hunterTurns = 0, liveProbesWhileHunting = 0, huntersDone = 0
  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    events.push(`transport ${req.method} ${req.path}`)
    if (req.path === '/api/prefs' && hunterTurns > 0 && huntersDone === 0) liveProbesWhileHunting += 1
    const exchangeId = `ex_${events.length}`
    if (req.path.startsWith('/membership')) return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_1', role: 'member' }) }
    return { status: 200, exchangeId, bodyText: '{"ok":true}' }
  }
  try {
    const result = await runOption7V9Engine({
      runId: 'run_v11_streaming_zero_starvation',
      leadMarketEnabled: true,
      matrixSweepEnabled: true,
      worldBuilderEnabled: false,
      routes: ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      maxTurnsPerBranch: 4,
      policyLeads: [{
        id: 'pl_1', language: 'typescript', resource: 'membership', file: 'routes/membership.ts', line: 10,
        enclosingSymbol: 'patchMembership', operationHint: 'PATCH /membership', routeHint: 'PATCH /membership',
        requiredRoles: ['owner'], guardedSiblings: [], confidence: 'high', reason: 'role_defining_mutation',
        rolePremise: { kind: 'whitebox_guard_premise', resource: 'membership', operationHint: 'PATCH /membership', requiredRoles: ['owner'], file: 'routes/membership.ts', line: 10, evidenceSummary: 'role write without owner check' },
      }],
      transport,
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      turnDriver: async req => {
        if (isHunter(req)) {
          hunterTurns += 1
          events.push(`hunter_turn ${req.asset.assetId} ${req.turn}`)
          if (req.asset.assetId === 'asset_hunter_authz_tenancy_sessions' && req.turn === 1) {
            return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/prefs', vulnClass: 'bfla', targetOracle: 'authz', confidence: 0.9, requiredPersonas: ['org_a_member'], handlerFileLine: 'src/prefs.ts:12', summary: 'Preference write skips the owner role check' }] })]
          }
          await huntersGate // slow hunters: still cooking until the live probe has run
          huntersDone += 1
          events.push(`hunter_done ${req.asset.assetId}`)
          return [act({ tool: 'complete', summary: 'lens exhausted' })]
        }
        if (req.asset.assetId.startsWith('asset_lead_') && req.toolNames.includes('http_send') && /api\/prefs/.test(JSON.stringify(req.asset.routes))) {
          if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/prefs', body: '{"theme":"dark"}' })]
          events.push('live_probe_executed')
          releaseHunters()
          return [act({ tool: 'complete', summary: 'probed' })]
        }
        return [act({ tool: 'complete', summary: 'n/a' })]
      },
    })
    assert.equal(starved, false, `live verification must not wait for the hunters (timeline: ${events.join(' | ')})`)
    assert.ok(result.toolCounts.http_send >= 1, 'the streamed hunter lead must be probed live')
    assert.ok(liveProbesWhileHunting >= 1, 'the live probe ran while the hunters were still in flight')
    const probeIdx = events.indexOf('live_probe_executed'), firstDoneIdx = events.findIndex(e => e.startsWith('hunter_done'))
    assert.ok(probeIdx >= 0 && firstDoneIdx > probeIdx, `live probe precedes hunter completion (timeline: ${events.join(' | ')})`)
    assert.ok((result.hunters?.leadsStreamed ?? 0) >= 1, 'hunter leads were admitted while the hunt was running')
    assert.equal(typeof result.hunters?.firstLeadMs, 'number')
    // Matrix sweep at T≈0: it completed (never aborted) and all of its traffic precedes the first hunter turn.
    assert.ok(result.matrixSweep, 'matrix sweep ran')
    assert.equal(result.matrixSweep!.aborted, false)
    assert.ok(result.matrixSweep!.slotsExecuted >= 1, 'matrix slots actually executed')
    const firstHunterIdx = events.findIndex(e => e.startsWith('hunter_turn'))
    const preHuntTransport = events.slice(0, firstHunterIdx).filter(e => e.startsWith('transport')).length
    assert.equal(preHuntTransport >= result.matrixSweep!.slotsExecuted, true, 'matrix slots execute before the hunt starts')
    assert.ok(result.hunters!.summaries.every(s => s.stopReason === 'settled'), JSON.stringify(result.hunters!.summaries))
  } finally { clearTimeout(fallback); releaseHunters() }
})

test('2: an aborted run cancels background hunters cleanly — every billed hunter turn (incl. thrown ones) lands in the durable transcript', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-stream-abort-'))
  try {
    const writer = createV9DurableTranscriptWriter({ directory: dir, sessionId: 'sess_v11_abort' })
    const ac = new AbortController()
    let hunterCalls = 0, turnsAfterAbort = 0
    const records: Option7TurnRecord[] = []
    const result = await runOption7V9Engine({
      runId: 'run_v11_stream_abort',
      leadMarketEnabled: true,
      matrixSweepEnabled: false,
      worldBuilderEnabled: false,
      routes: ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      signal: ac.signal,
      transport: async req => ({ status: 200, exchangeId: `ex_${req.path}`, bodyText: '{}' }),
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      onTurn: rec => { records.push(rec); writer.recordTurn(rec) },
      turnDriver: async req => {
        if (ac.signal.aborted) turnsAfterAbort += 1
        if (!isHunter(req)) return [act({ tool: 'complete', summary: 'n/a' })]
        hunterCalls += 1
        if (req.asset.assetId === 'asset_hunter_sinks_parsers_injection') {
          ac.abort()
          throw new Error('provider stream aborted mid-turn (run aborted)')
        }
        return [act({ tool: 'grep_source', pattern: `p${req.turn}`, path: 'src' })]
      },
    })
    await writer.close()
    assert.ok(hunterCalls >= 1)
    assert.ok(result.turnsExecuted + records.filter(r => r.entries.some(e => e.tool === 'turn_error')).length >= hunterCalls, 'every hunter turn is accounted for')
    assert.equal(turnsAfterAbort, 0, 'no turn starts after the abort: hunters are cancelled at the turn boundary')
    const thrown = records.filter(r => r.entries.some(e => e.tool === 'turn_error'))
    assert.equal(thrown.length, 1, 'the thrown (aborted) hunter turn is recorded, never a silent gap')
    assert.equal(thrown[0]!.entries[0]!.isError, true)
    assert.ok(records.every(r => r.turnsExecuted > 0), 'turn numbers stay positive so the worker turnsUsed > 0')
    const disk = countTranscriptEntries(writer.sessionPath)
    assert.equal(disk.total, records.length, 'every turn record reached the on-disk transcript')
    assert.ok(disk.total >= hunterCalls && disk.turnErrors === 1, JSON.stringify(disk))
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('2b: white-box pre-pass turns (served and thrown) are durable before the engine starts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-prepass-'))
  try {
    const writer = createV9DurableTranscriptWriter({ directory: dir, sessionId: 'sess_v11_prepass' })
    let calls = 0
    const prePass = recordPipelineTurns(async () => {
      calls += 1
      if (calls === 3) throw new Error('all providers failed')
      return calls === 2 ? [] : [act({ tool: 'submit_hypotheses', hypotheses: [{ summary: 'h' }] })]
    }, { handledBy: 'whitebox_prepass', onTurn: rec => writer.recordTurn(rec) })
    const req = (turn: number): Option7TurnRequest => ({ asset: { assetId: 'asset_wb_plan', category: 'wb', title: 'WB', origins: [ORIGIN], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 }, branchId: 'wb_plan', turn, messages: [], toolNames: [] })
    await prePass.driver(req(1))
    await prePass.driver(req(2))
    await assert.rejects(() => prePass.driver(req(3)), /all providers failed/)
    await writer.close()
    assert.equal(prePass.turns(), 3)
    const disk = countTranscriptEntries(writer.sessionPath)
    assert.deepEqual(disk, { total: 3, turnErrors: 1 }, 'served, empty, and thrown pre-pass turns each persist one durable row')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('3: hunters stream leads on the accepting turn and the topology manifest at start (not only at hunter exit)', async () => {
  const streamed: Array<{ id?: string; atTurn: number }> = [], manifests: DomainTopologyManifest[] = []
  let authzTurn = 0
  const res = await runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'],
    onLead: lead => { streamed.push({ ...(lead.id ? { id: lead.id } : {}), atTurn: authzTurn }) },
    onManifest: m => manifests.push(m),
    turnDriver: async req => {
      authzTurn = req.turn
      if (req.turn <= 2) return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: req.turn === 1 ? 'POST /api/prefs' : 'PATCH /membership', vulnClass: 'bfla', targetOracle: 'authz', confidence: 0.9 }] })]
      return [act({ tool: 'complete', summary: 'done' })]
    },
  })
  assert.deepEqual(streamed.map(s => s.atTurn), [1, 2], 'each lead streams on the turn that accepted it')
  assert.equal(res.leads.length, 2)
  assert.equal(manifests[0]!.source, 'deterministic', 'deterministic manifest streams before any model turn')
  assert.equal(manifests.at(-1)!.source, 'deterministic+model', 're-emitted once the authz lens adds model evidence')
  assert.equal(manifests.length, 2)

  // A throwing stream consumer never ends the hunt; the failure is surfaced, the lead is still returned.
  const isolated = await runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'],
    onLead: () => { throw new Error('sink down') },
    turnDriver: async req => (req.turn === 1
      ? [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/prefs', vulnClass: 'bfla', targetOracle: 'authz' }] })]
      : [act({ tool: 'complete', summary: 'done' })]),
  })
  assert.equal(isolated.leads.length, 1)
  assert.equal(isolated.summaries[0]!.stopReason, 'settled')
  assert.equal(isolated.summaries[0]!.streamError, 'sink down')
})

test('4: zero-rated DeepSeek V4.1 Flash aliases (any provider spelling / case) record non-zero USD spend', async () => {
  for (const model of ['DeepSeek-V4.1-Flash-1017', 'deepseek/deepseek-v4.1-flash', 'deepseek-v4.1-flash', 'acme-dsv41flash-1017', DEFAULT_PROVIDER.model]) {
    assert.equal(isFlashFamilyModel(model), true, model)
    const usd = estimateCostUsd({ endpoint: 'https://llm.example.invalid/v1', model, protocol: 'responses', key: 'sk-test-12345678', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }, 1_000_000, 1_000_000)
    assert.equal(usd, DEFAULT_PROVIDER.inputCostPerMtok + DEFAULT_PROVIDER.outputCostPerMtok, model)
    assert.equal(resolveBillingPricing({ model, inputCostPerMtok: 0, outputCostPerMtok: 0 }).source, 'flash_family_zero_rate')
    // Stored / displayed profile pricing is untouched (operator-entered values stay visible as entered).
    assert.equal(resolveProfilePricing({ model, inputCostPerMtok: 0, outputCostPerMtok: 0 }).inputCostPerMtok, 0)
  }
  for (const model of ['deepseek-v4.1-pro', 'deepseek/deepseek-v4.10-flash', 'local-llama-3', 'not-deepseek-v4.1-flashy']) assert.equal(isFlashFamilyModel(model), false, model)
  // Explicit non-zero rates are always honored; a zero-rated non-Flash local model stays free.
  assert.equal(estimateCostUsd({ endpoint: 'https://llm.example.invalid/v1', model: 'DeepSeek-V4.1-Flash-1017', protocol: 'responses', key: 'sk-test-12345678', inputCostPerMtok: 1, cachedInputCostPerMtok: 1, outputCostPerMtok: 2 }, 1_000_000, 1_000_000), 3)
  assert.equal(estimateCostUsd({ endpoint: 'http://127.0.0.1:11434/v1', model: 'local-llama-3', protocol: 'chat-completions', key: 'sk-test-12345678', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }, 1_000_000, 1_000_000), 0)

  // End to end through the provider stream: token usage with a provider-reported `cost: 0` still bills tokens.
  const profile: ResolvedModelProfile = {
    id: 'prof-v11-azure-flash', name: 'Azure Flash Fixture', endpoint: 'http://127.0.0.1:18081/v1', model: 'DeepSeek-V4.1-Flash-1017', protocol: 'responses',
    key: 'fixture-key-123456', enabled: true, priority: 100, contextWindow: 128_000, maxTokens: 4_096, thinkingLevel: 'off', roleAffinity: 'any',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0, healthState: 'closed', cooldownUntil: null, lastError: null,
  }
  const sse = (events: Record<string, unknown>[]): string => events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
  const usages: UsageEvent[] = []
  const { models, model } = providerPool([profile], 'worker-investigation', {
    onUsage: u => usages.push(u), maxTransportRetries: 0,
    fetch: async () => new Response(sse([
      { type: 'response.created', response: { id: 'resp_v11', status: 'in_progress' } },
      { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_v11', role: 'assistant', content: [], status: 'in_progress' } },
      { type: 'response.output_text.delta', output_index: 0, delta: 'done' },
      { type: 'response.completed', response: { id: 'resp_v11', status: 'completed', output: [{ type: 'message', id: 'msg_v11', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'done' }] }], usage: { input_tokens: 10_000, output_tokens: 2_000, cost: 0 } } },
    ]), { status: 200, headers: { 'content-type': 'text/event-stream' } }),
  })
  const stream = models.stream(model, { systemPrompt: 'Spend accounting test.', messages: [{ role: 'user', content: 'Hi.', timestamp: Date.now() }], tools: [] })
  for await (const _ev of stream) { /* drain */ }
  await stream.result()
  assert.equal(usages.length, 1)
  assert.equal(usages[0]!.costSource, 'token_rates', 'a reported $0 beside billed tokens is not authoritative')
  const expected = (10_000 * DEFAULT_PROVIDER.inputCostPerMtok + 2_000 * DEFAULT_PROVIDER.outputCostPerMtok) / 1_000_000
  assert.ok(Math.abs(usages[0]!.costUsd - expected) < 1e-12, `expected ${expected}, got ${usages[0]!.costUsd}`)
})
