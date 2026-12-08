import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { validateExperimentsDir } from '../scripts/check-experiments.ts'
import { main as arenaMain } from '../scripts/arena-race.ts'
import {
  createKovoScanRuntime,
  createOpenRouterLlmPort,
  LlmBudgetExceededError,
  normalizeToolCallArguments,
  RUNTIME_TRUNCATED_HEADER,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type {
  RuntimeLlmPort,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { FactsLeadsBoard } from '../src/server/experiments/lead-coordinator/facts-leads-board.ts'
import { LeadCoordinator } from '../src/server/experiments/lead-coordinator/lead-coordinator.ts'
import '../src/server/experiments/lead-coordinator/index.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const TARGET = 'http://app.test'
const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

type Route = { status: number; body: string; headers?: Record<string, string> }
const json = (v: unknown, headers: Record<string, string> = {}): Route => ({
  status: 200,
  body: JSON.stringify(v),
  headers: { 'content-type': 'application/json', ...headers },
})

/** A tiny app: a JSON route index, a producer list, a consumer detail route, a mixed-auth area, and a cold area. */
const APP: Record<string, Route> = {
  '/': json(
    { routes: ['/uploads/list', '/render/{fileId}', '/admin/panel', '/admin/stats', '/cold/a'] },
    {
      'set-cookie': 'sid=srv-1; Path=/',
      'x-csrf-token': 'csrf-1',
    },
  ),
  '/uploads/list': json([{ fileId: 'f-1', size: 3 }]),
  '/render/f-1': { status: 200, body: '<html><title>render</title></html>' },
  '/admin/panel': { status: 403, body: 'denied' },
  '/admin/stats': json({ total: 3 }),
  '/cold/a': { status: 404, body: 'nope' },
}

function fakeFetch(
  seen: { url: string; method: string; headers: Record<string, string> }[],
): typeof fetch {
  return (async (input: URL | string, init?: RequestInit) => {
    const url = new URL(String(input))
    seen.push({
      url: url.pathname,
      method: String(init?.method),
      headers: { ...(init?.headers as Record<string, string>) },
    })
    const r = APP[url.pathname] ?? { status: 404, body: 'missing' }
    return new Response(r.body, { status: r.status, headers: r.headers ?? {} })
  }) as typeof fetch
}

describe('createKovoScanRuntime drives leadCoordinatorEngine end to end', () => {
  it('resolves through the registry and runs over the live runtime binding (kernel-only verdicts)', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const rt = createKovoScanRuntime({
      target: TARGET,
      runId: 'run-e2e',
      fetchImpl: fakeFetch(seen),
    })
    try {
      const { engine, manifest } = resolveExperimentEngine('lead-coordinator')
      assert.deepEqual([engine.id, engine.experimental], ['lead-coordinator', true])
      assert.equal(manifest.owner, 'coordinator')
      const result = await engine.run(rt, { target: TARGET, budgetUsd: 1 })
      assert.equal(result.engineId, 'lead-coordinator')
      assert.equal(result.target, TARGET)
      assert.ok(result.turnsUsed > 0)
      // producer list, render detail (only reachable through the chain slice), admin stats
      assert.ok(result.distinct2xxOps >= 3, `distinct2xxOps=${result.distinct2xxOps}`)
      assert.ok(
        seen.some(s => s.url === '/render/f-1'),
        'chain slice filled the consumer path from the producer',
      )
      // the real kernel fails closed on chain evidence that does not satisfy the oracle spec — never forged
      assert.equal(result.confirmedCount, 0)
      assert.equal(rt.broker.factLogCount(), seen.length)
      const c = rt.counters()
      assert.ok((c['lead_coordinator.directive.spawn_chain_slice'] ?? 0) >= 1)
      assert.ok(
        (c['lead_coordinator.directive.reprioritize'] ?? 0) >= 1,
        'auth quirk in /admin reprioritized',
      )
      assert.ok((c['lead_coordinator.directive.retire_cold_area'] ?? 0) >= 1, '/cold retired')
      assert.ok((c['kernel.prove_calls'] ?? 0) >= 1)
      assert.equal(c['kernel.confirmed'], undefined)
      // cookie jar carries the server cookie on later requests
      assert.ok(seen.slice(2).every(s => s.headers.cookie === 'sid=srv-1'))
      assert.ok(rt.vault.listTemplates().length > 0)
      await assert.rejects(
        rt.broker.send('anonymous', { method: 'GET', url: 'http://other.test/' }),
        /off-scope/,
      )
    } finally {
      rt.dispose()
    }
    await assert.rejects(rt.broker.send('anonymous', { method: 'GET', url: '/' }), /disposed/)
  })

  it('binds persona headers/cookies/CSRF, browser fallback + injected page, and the repo jail', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-rt-repo-'))
    tmpRoots.push(repoDir)
    writeFileSync(join(repoDir, 'a.ts'), 'l1\nl2\nl3\n')
    const outside = mkdtempSync(join(tmpdir(), 'kovo-rt-outside-'))
    tmpRoots.push(outside)
    writeFileSync(join(outside, 'secret.ts'), 'x\n')
    symlinkSync(join(outside, 'secret.ts'), join(repoDir, 'escape.ts'))
    const page = { goto: async () => ({ status: () => 201 }), title: async () => 'Paged' }
    const rt = createKovoScanRuntime({
      target: TARGET,
      fetchImpl: fakeFetch(seen),
      personas: {
        alice: { headers: { authorization: 'Bearer a' }, cookies: { sid: 's-a' }, tenant: 't1' },
      },
      browserPages: { bob: page },
      repoDir,
      spendMeter: () => 0.25,
    })
    try {
      assert.deepEqual(await rt.browser.navigate('alice', '/render/f-1'), {
        status: 200,
        title: 'render',
      })
      assert.equal(seen[0]!.headers.authorization, 'Bearer a')
      assert.equal(seen[0]!.headers.cookie, 'sid=s-a')
      assert.deepEqual(await rt.browser.navigate('bob', '/'), { status: 201, title: 'Paged' })
      await rt.broker.send('alice', { method: 'GET', url: '/' })
      await rt.broker.send('alice', { method: 'POST', url: '/admin/stats', body: '{}' })
      assert.equal(seen.at(-1)!.headers['x-csrf-token'], 'csrf-1')
      assert.match(seen.at(-1)!.headers.cookie!, /sid=srv-1/)
      assert.equal(await rt.repo!.readSlice('a.ts', 2, 3), 'l2\nl3')
      await assert.rejects(
        rt.repo!.readSlice(`../${basename(outside)}/secret.ts`, 1, 1),
        /outside the jail/,
      )
      await assert.rejects(
        rt.repo!.readSlice('escape.ts', 1, 1),
        /outside the jail/,
        'symlink escape refused',
      )
      await assert.rejects(rt.repo!.readSlice('a.ts', 0, 1), /1-based/)
      assert.equal(rt.telemetry.spendUsd(), 0.25)
      const proof = await rt.kernel.prove({
        oracle: 'cross_surface_pivot',
        hypothesis: 'h',
        evidenceRefs: ['forged-id'],
      })
      assert.deepEqual([proof.confirmed, proof.reasonCode], [false, 'evidence_not_in_fact_log'])
      const unknown = await rt.kernel.prove({
        oracle: 'self_asserted',
        hypothesis: 'h',
        evidenceRefs: [],
      })
      assert.deepEqual([unknown.confirmed, unknown.reasonCode], [false, 'oracle_not_routable'])
    } finally {
      rt.dispose()
    }
    assert.equal(createKovoScanRuntime({ target: TARGET, fetchImpl: fakeFetch([]) }).repo, null)
  })
})

describe('Lead Coordinator steering over the facts/leads board', () => {
  const leadCoordinatorEngine = resolveExperimentEngine('lead-coordinator').engine
  it('spawns a targeted chain slice when investigator A (producer) and B (consumer) share a link key', () => {
    const board = new FactsLeadsBoard()
    const coord = new LeadCoordinator(board, { budgetUsd: 4 })
    board.post({
      kind: 'chained_lead',
      sliceId: 'inv-A',
      area: '/uploads',
      opId: 'GET /uploads/list',
      role: 'produces',
      links: ['fileid'],
      bindings: { fileid: 'f-1' },
    })
    assert.deepEqual(coord.pump(0), [], 'a lone lead is not high-signal: no wake')
    assert.equal(coord.wakes, 0)
    board.post({
      kind: 'chained_lead',
      sliceId: 'inv-B',
      area: '/render',
      opId: 'GET /render/{fileId}',
      role: 'consumes',
      links: ['fileid'],
    })
    assert.deepEqual(coord.pump(0), [
      {
        kind: 'spawn_chain_slice',
        area: '/render',
        producerOp: 'GET /uploads/list',
        consumerOp: 'GET /render/{fileId}',
        via: 'fileid',
      },
    ])
    assert.equal(coord.wakes, 1)
    assert.deepEqual(coord.pump(0), [], 'no new event => no wake, no re-issued directive')
    coord.dispose()
    board.dispose()
  })

  it('confirmed_pattern => variant sweep + reprioritize, cold area retired, running slices keep a stable prefix', () => {
    const board = new FactsLeadsBoard()
    const coord = new LeadCoordinator(board, { budgetUsd: 2 })
    board.post({
      kind: 'global_middleware',
      sliceId: 'bootstrap',
      area: '/',
      note: 'entry_status=302',
    })
    const running = board.digest()
    const frozen = running.text
    board.post({ kind: 'dead_end', sliceId: 'inv-C', area: '/cold' })
    assert.deepEqual(
      coord.pump(0),
      [],
      'dead ends are read on the next wake, they never wake the coordinator',
    )
    board.post({
      kind: 'confirmed_pattern',
      sliceId: 'chain-1',
      area: '/render',
      opId: 'GET /render/{fileId}',
      note: 'cross_surface_pivot',
    })
    assert.deepEqual(coord.pump(0), [
      { kind: 'retire_cold_area', area: '/cold' },
      { kind: 'spawn_variant_sweep', area: '/render', seedOp: 'GET /render/{fileId}' },
      { kind: 'reprioritize', area: '/render' },
    ])
    // KV-cache prefix stability: the running slice's Turn-0 digest is untouched and is a prefix of the new digest
    assert.equal(running.text, frozen)
    const launched = board.digest()
    assert.ok(launched.text.startsWith(`${frozen}\n`))
    assert.deepEqual(
      board.readSince(running.throughSeq).map(e => e.kind),
      ['dead_end', 'confirmed_pattern'],
    )
    // duplicate observations are deduplicated and never re-wake
    board.post({
      kind: 'confirmed_pattern',
      sliceId: 'sweep-2',
      area: '/render',
      opId: 'GET /render/{fileId}',
      note: 'cross_surface_pivot',
    })
    assert.equal(board.headSeq, launched.throughSeq)
    assert.deepEqual(coord.pump(1), [], 'spend checkpoint below budget yields no new directive')
    assert.deepEqual(coord.pump(2), [{ kind: 'stop_early', reason: 'spend_budget_exhausted' }])
    coord.dispose()
    board.dispose()
  })

  it('engine sweeps variants of a kernel-confirmed operation and counts only kernel verdicts', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const live = createKovoScanRuntime({ target: TARGET, fetchImpl: fakeFetch(seen) })
    let proveCalls = 0
    const rt: KovoScanRuntime = {
      ...live,
      kernel: {
        async prove(input) {
          proveCalls += 1
          return {
            confirmed: input.opId === 'GET /render/{fileId}',
            oracle: input.oracle,
            reasonCode: 'stub',
          }
        },
      },
    }
    try {
      const r = await leadCoordinatorEngine.run(rt, { target: TARGET, budgetUsd: 1 })
      assert.equal(r.confirmedCount, 1, 'the same operation is never double-counted by the sweep')
      assert.deepEqual(r.confirmedByOracle, { cross_surface_pivot: 1 })
      assert.ok(proveCalls >= 1)
      assert.ok((live.counters()['lead_coordinator.directive.spawn_variant_sweep'] ?? 0) >= 1)
      const capped = await leadCoordinatorEngine.run(rt, {
        target: TARGET,
        budgetUsd: 1,
        maxTurns: 1,
      })
      assert.equal(capped.turnsUsed, 1)
    } finally {
      live.dispose()
    }
  })
})

describe('quarantine + arena wiring', () => {
  it('validateExperimentsDir passes with lead-coordinator and reports its inventory', () => {
    const srcDir = join(ROOT, 'src/server')
    const r = validateExperimentsDir({
      experimentsDir: join(srcDir, 'experiments'),
      srcDir,
      nowMs: Date.parse('2026-12-08T00:00:00Z'),
    })
    assert.deepEqual(r.errors, [])
    const row = r.inventory.find(i => i.id === 'lead-coordinator')
    assert.ok(row)
    assert.deepEqual([row.status, row.ageDays], ['active', 1])
    assert.ok(row.loc > 0)
    assert.ok(listExperimentEngines().some(e => e.manifest.id === 'lead-coordinator'))
  })

  it('arena-race runs lead-coordinator live through createKovoScanRuntime (no host-binding throw)', async () => {
    const server = createServer((req, res) => {
      const r = APP[new URL(req.url ?? '/', 'http://x').pathname] ?? {
        status: 404,
        body: 'missing',
      }
      res.writeHead(r.status, r.headers ?? {}).end(r.body)
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const { port } = server.address() as AddressInfo
    const outDir = mkdtempSync(join(tmpdir(), 'kovo-arena-live-'))
    tmpRoots.push(outDir)
    try {
      const code = await arenaMain([
        '--engines',
        'lead-coordinator',
        '--apps',
        'app1',
        '--local',
        '--target-urls',
        `app1=http://127.0.0.1:${port}`,
        '--out',
        join(outDir, 'race.json'),
      ])
      assert.equal(code, 0)
      assert.equal(
        await arenaMain(['--engines', 'lead-coordinator', '--apps', 'app1', '--local']),
        2,
      )
    } finally {
      server.close()
    }
  })

  it('arena-race isolates per-target errors and passes --personas-json, --templates-json, and --repo', async () => {
    const seenAuth: string[] = []
    const goodServer = createServer((req, res) => {
      if (req.headers.authorization) seenAuth.push(String(req.headers.authorization))
      const r = APP[new URL(req.url ?? '/', 'http://x').pathname] ?? {
        status: 404,
        body: 'missing',
      }
      res.writeHead(r.status, r.headers ?? {}).end(r.body)
    })
    await new Promise<void>(done => goodServer.listen(0, '127.0.0.1', done))
    const { port: goodPort } = goodServer.address() as AddressInfo

    // Allocate an ephemeral port then close it so the bad target reliably fails connection.
    const deadServer = createServer((_req, res) => res.end('x'))
    await new Promise<void>(done => deadServer.listen(0, '127.0.0.1', done))
    const { port: deadPort } = deadServer.address() as AddressInfo
    await new Promise<void>(done => deadServer.close(() => done()))

    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-iso-'))
    tmpRoots.push(dir)
    const personasPath = join(dir, 'personas.json')
    const templatesPath = join(dir, 'templates.json')
    const outPath = join(dir, 'race.json')
    writeFileSync(
      personasPath,
      JSON.stringify({
        org_a_owner: {
          headers: { authorization: 'Bearer arena-tok-a' },
          tenant: 'org_a',
          role: 'owner',
        },
      }),
    )
    writeFileSync(templatesPath, JSON.stringify([{ method: 'GET', pathTemplate: '/uploads/list' }]))
    try {
      const code = await arenaMain([
        '--engines',
        'lead-coordinator',
        '--apps',
        'bad-app,good-app',
        '--local',
        '--no-llm',
        // The dead target is deliberately first; the First-Contact Liveness preflight would (correctly)
        // gate the whole engine on it. This case exercises per-target error isolation, not the preflight.
        '--skip-smoke',
        '--personas-json',
        personasPath,
        '--templates-json',
        templatesPath,
        '--repo',
        dir,
        '--target-urls',
        `bad-app=http://127.0.0.1:${deadPort},good-app=http://127.0.0.1:${goodPort}`,
        '--out',
        outPath,
      ])
      assert.equal(code, 0)
      const doc = JSON.parse(readFileSync(outPath, 'utf8')) as {
        results: { target: string; distinct2xxOps: number }[]
        errors: { target: string; error: string }[]
      }
      assert.equal(doc.results.length, 2)
      const goodRes = doc.results.find(r => r.target === 'good-app')
      assert.ok(goodRes && goodRes.distinct2xxOps >= 3, 'good-app still completed after bad-app')
      assert.ok(seenAuth.includes('Bearer arena-tok-a'), 'configured persona header forwarded')
    } finally {
      goodServer.close()
    }
  })
})

describe('OpenRouter LLM port defaults, retries, budget, and single-stringified tool_calls', () => {
  it('defaults reasoning.effort=medium, omits max_output_tokens unless overridden, retries 429/503, enforces budgetUsd, and keeps turn 2+ tool_calls single-stringified', async () => {
    const sentPayloads: Record<string, unknown>[] = []
    let attempt = 0
    const mockFetch: typeof fetch = (async (_input, init) => {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
      sentPayloads.push(parsed)
      attempt += 1
      if (attempt === 1) {
        return new Response('rate limited', { status: 429, headers: { 'retry-after': '0' } })
      }
      if (attempt === 2) {
        return new Response('upstream busy', { status: 503 })
      }
      if (attempt === 3) {
        // Return a deliberately double-stringified function_call arguments string to prove normalization.
        return new Response(
          JSON.stringify({
            id: 'resp_1',
            model: 'deepseek/deepseek-v4.1-flash-1017',
            status: 'completed',
            output: [
              {
                type: 'function_call',
                call_id: 'call_1',
                name: 'http_request',
                arguments: JSON.stringify(
                  JSON.stringify({ persona: 'org_a_owner', method: 'GET', url: '/' }),
                ),
              },
            ],
            usage: { input_tokens: 100, output_tokens: 50, cost: 0.004 },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(
        JSON.stringify({
          id: 'resp_2',
          model: 'deepseek/deepseek-v4.1-flash-1017',
          status: 'completed',
          output: [{ type: 'message', content: [{ type: 'output_text', text: 'done' }] }],
          usage: { input_tokens: 120, output_tokens: 40, cost: 0.006 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch

    const retries: number[] = []
    const sleeps: number[] = []
    const port = createOpenRouterLlmPort(
      {
        endpoint: 'https://openrouter.ai/api/v1',
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        apiKey: 'sk-or-test-key-never-logged',
        inputCostPerMtok: 0.3,
        cachedInputCostPerMtok: 0.03,
        outputCostPerMtok: 0.9,
      },
      {
        budgetUsd: 0.01,
        fetchImpl: mockFetch,
        sleepMs: async ms => {
          sleeps.push(ms)
        },
        onRetry: status => retries.push(status),
      },
    )

    // Turn 1: triggers 429 + 503 retries, succeeds on attempt 3
    const r1 = await port.complete({
      messages: [{ role: 'user', content: 'start' }],
      tools: [
        {
          type: 'function',
          function: {
            name: 'http_request',
            description: 'send http',
            parameters: { type: 'object' },
          },
        },
      ],
    })
    assert.deepEqual(retries, [429, 503])
    assert.equal(sleeps.length, 2)
    assert.equal(r1.toolCalls.length, 1)
    assert.equal(
      r1.toolCalls[0]!.function.arguments,
      '{"persona":"org_a_owner","method":"GET","url":"/"}',
      'incoming double-stringified tool args unwrapped to single-stringified JSON',
    )
    assert.deepEqual(sentPayloads[0]!.reasoning, { effort: 'medium' })
    assert.equal(
      'max_output_tokens' in sentPayloads[0]!,
      false,
      'max_output_tokens omitted by default',
    )

    // Turn 2: feed assistant tool_calls + tool output back, explicitly passing reasoningEffort=high & maxOutputTokens
    const r2 = await port.complete({
      messages: [
        { role: 'user', content: 'start' },
        { role: 'assistant', content: null, tool_calls: r1.toolCalls },
        { role: 'tool', tool_call_id: 'call_1', content: '{"status":200}' },
      ],
      reasoningEffort: 'high',
      maxOutputTokens: 16384,
    })
    assert.equal(r2.text, 'done')
    const turn2Payload = sentPayloads[3]!
    assert.deepEqual(turn2Payload.reasoning, { effort: 'high' })
    assert.equal(turn2Payload.max_output_tokens, 16384)
    const turn2Input = turn2Payload.input as { type?: string; arguments?: string }[]
    const fnCallItem = turn2Input.find(i => i.type === 'function_call')
    assert.ok(fnCallItem)
    assert.equal(
      fnCallItem.arguments,
      '{"persona":"org_a_owner","method":"GET","url":"/"}',
      'turn 2+ function_call arguments stay strictly single-stringified',
    )
    assert.equal(typeof JSON.parse(fnCallItem.arguments!), 'object')
    assert.equal(port.calls(), 2)
    assert.ok(Math.abs(port.spendUsd() - 0.01) < 1e-9)

    // Turn 3: budgetUsd (0.01) reached -> fails closed with LlmBudgetExceededError
    await assert.rejects(
      port.complete({ messages: [{ role: 'user', content: 'one more' }] }),
      LlmBudgetExceededError,
    )

    // Chat-completions single-stringification sanity check
    assert.equal(normalizeToolCallArguments(JSON.stringify(JSON.stringify({ x: 1 }))), '{"x":1}')
    assert.equal(normalizeToolCallArguments({ x: 2 }), '{"x":2}')
  })
})

describe('safe HTTP transport: > 2 MiB truncation and same-origin redirects', () => {
  it('truncates > 2 MiB static responses cleanly via real loopback egress instead of crashing', async () => {
    const bigPayload = 'A'.repeat(2_600_000)
    const server = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (path === '/assets/bundle.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' }).end(bigPayload)
        return
      }
      if (path === '/login-redirect') {
        res
          .writeHead(302, {
            location: '/dashboard',
            'set-cookie': 'sid=after-302; Path=/',
          })
          .end()
        return
      }
      if (path === '/dashboard') {
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ ok: true, cookie: req.headers.cookie ?? null }))
        return
      }
      if (path === '/ext-redirect') {
        res.writeHead(302, { location: 'http://other-origin.example/steal' }).end()
        return
      }
      res.writeHead(404).end('not found')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const { port } = server.address() as AddressInfo
    const baseUrl = `http://127.0.0.1:${port}`
    const rt = createKovoScanRuntime({ target: baseUrl })
    try {
      const asset = await rt.broker.send('anonymous', { method: 'GET', url: '/assets/bundle.js' })
      assert.equal(asset.status, 200)
      assert.ok(asset.headers[RUNTIME_TRUNCATED_HEADER])
      assert.ok(Buffer.byteLength(asset.body, 'utf8') <= 2 * 1024 * 1024)
      assert.ok((rt.counters()['broker.response_truncated'] ?? 0) >= 1)

      // Same-origin 302 follows cleanly and carries Set-Cookie onto the target hop
      const dash = await rt.broker.send('anonymous', { method: 'GET', url: '/login-redirect' })
      assert.equal(dash.status, 200)
      const dashJson = JSON.parse(dash.body) as { ok: boolean; cookie: string | null }
      assert.equal(dashJson.ok, true)
      assert.match(dashJson.cookie ?? '', /sid=after-302/)
      assert.ok((rt.counters()['broker.redirects_followed'] ?? 0) >= 1)

      // Cross-origin 302 does not follow and never leaks credentials off-origin
      const ext = await rt.broker.send('anonymous', { method: 'GET', url: '/ext-redirect' })
      assert.equal(ext.status, 302)
      assert.ok((rt.counters()['broker.cross_origin_redirect_stopped'] ?? 0) >= 1)
    } finally {
      rt.dispose()
      server.close()
    }
  })

  it('catches EgressDeniedError(response_too_large) from custom fetchImpl cleanly', async () => {
    const rt = createKovoScanRuntime({
      target: TARGET,
      fetchImpl: (async () => {
        throw new EgressDeniedError('response_too_large', 'body exceeded 2 MiB')
      }) as typeof fetch,
    })
    try {
      const res = await rt.broker.send('anonymous', { method: 'GET', url: '/huge.js' })
      assert.equal(res.status, 200)
      assert.equal(res.headers[RUNTIME_TRUNCATED_HEADER], 'response_too_large')
      assert.equal(rt.counters()['broker.response_truncated'], 1)
    } finally {
      rt.dispose()
    }
  })
})

describe('hermetic multi-tenant loopback: Worker A -> board -> Lead Coordinator -> Worker B -> kernel.prove', () => {
  async function runMultiTenantLoopback(mode: 'vuln' | 'clean') {
    const server = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://x').pathname
      const auth = req.headers.authorization ?? ''
      if (path === '/') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true }))
        return
      }
      if (path === '/api/orgs/org_a/records') {
        if (auth === 'Bearer tok-org-a') {
          res
            .writeHead(200, { 'content-type': 'application/json' })
            .end(JSON.stringify({ items: [{ id: 'rec-42', tenant_id: 'org_a' }] }))
          return
        }
        res
          .writeHead(401, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: 'unauth' }))
        return
      }
      if (path === '/api/orgs/org_a/records/rec-42') {
        const record = {
          id: 'rec-42',
          tenant_id: 'org_a',
          email: 'alice@org-a.example',
          api_key: 'sk_live_orgA_canary_001',
        }
        if (auth === 'Bearer tok-org-a') {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(record))
          return
        }
        if (auth === 'Bearer tok-org-b') {
          if (mode === 'vuln') {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(record))
          } else {
            res
              .writeHead(403, { 'content-type': 'application/json' })
              .end(JSON.stringify({ error: 'forbidden_cross_tenant' }))
          }
          return
        }
        res
          .writeHead(401, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: 'unauth' }))
        return
      }
      res.writeHead(404).end('not found')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const { port } = server.address() as AddressInfo
    const baseUrl = `http://127.0.0.1:${port}`

    const repoDir = mkdtempSync(join(tmpdir(), `kovo-exp5-repo-${mode}-`))
    tmpRoots.push(repoDir)
    mkdirSync(join(repoDir, 'routes'), { recursive: true })
    writeFileSync(
      join(repoDir, 'routes', 'records.ts'),
      [
        "app.get('/api/orgs/org_a/records', listRecords)",
        "app.get('/api/orgs/org_a/records/:id', getRecordWithoutTenantCheck)",
      ].join('\n'),
    )

    let llmCalls = 0
    let spendUsd = 0
    const mockLlm: RuntimeLlmPort = {
      model: 'mock/deepseek-v4.1-flash',
      calls: () => llmCalls,
      spendUsd: () => spendUsd,
      async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
        llmCalls += 1
        spendUsd += 0.002
        const sys = req.messages[0]?.content ?? ''
        const user = req.messages[1]?.content ?? ''
        const toolMsgs = req.messages.filter(m => m.role === 'tool')
        const usage = { inputTokens: 100, cachedInputTokens: 0, outputTokens: 50, costUsd: 0.002 }
        const makeRes = (
          calls: { id: string; name: string; args: Record<string, unknown> }[],
          text = '',
        ): RuntimeLlmResponse => ({
          text,
          toolCalls: calls.map(c => ({
            id: c.id,
            type: 'function',
            function: { name: c.name, arguments: JSON.stringify(c.args) },
          })),
          finishReason: 'stop',
          usage,
          model: 'mock/deepseek-v4.1-flash',
        })

        // Lead Coordinator wakes
        if (sys.includes('Event-Driven Lead Coordinator')) {
          if (user.includes('cross_principal_access') || user.includes('investigation_lead')) {
            return makeRes([
              {
                id: `coord_${llmCalls}`,
                name: 'dispatch_worker_lead',
                args: {
                  area: '/api/orgs/org_a/records',
                  title: 'verify cross-tenant read on rec-42',
                  goal: 'Contrast org_a_owner, org_b_owner, and anonymous on /api/orgs/org_a/records/rec-42 and prove bola via kernel.',
                  target_op: 'GET /api/orgs/org_a/records/:id',
                  oracle_hint: 'bola',
                  personas: ['org_a_owner', 'org_b_owner', 'anonymous'],
                  priority: 'high',
                },
              },
            ])
          }
          return makeRes([], 'no additional steering needed yet')
        }

        // Worker B (dispatched lead_investigation slice)
        if (user.includes('kind=lead_investigation')) {
          if (toolMsgs.length === 0) {
            return makeRes([
              { id: 'b_read', name: 'board_read', args: { since_seq: 0 } },
              {
                id: 'b_a',
                name: 'http_request',
                args: {
                  persona: 'org_a_owner',
                  method: 'GET',
                  url: '/api/orgs/org_a/records/rec-42',
                  op_id: 'GET /api/orgs/org_a/records/:id',
                },
              },
              {
                id: 'b_b',
                name: 'http_request',
                args: {
                  persona: 'org_b_owner',
                  method: 'GET',
                  url: '/api/orgs/org_a/records/rec-42',
                  op_id: 'GET /api/orgs/org_a/records/:id',
                },
              },
              {
                id: 'b_anon',
                name: 'http_request',
                args: {
                  persona: 'anonymous',
                  method: 'GET',
                  url: '/api/orgs/org_a/records/rec-42',
                  op_id: 'GET /api/orgs/org_a/records/:id',
                },
              },
            ])
          }
          if (toolMsgs.length === 4) {
            const ids = toolMsgs
              .slice(1)
              .map(m => (JSON.parse(m.content ?? '{}') as { exchangeId?: string }).exchangeId)
              .filter((x): x is string => typeof x === 'string')
            return makeRes([
              {
                id: 'b_prove',
                name: 'prove_finding',
                args: {
                  oracle: 'bola',
                  hypothesis: 'org_b_owner read org_a record rec-42 across tenant boundary',
                  op_id: 'GET /api/orgs/org_a/records/:id',
                  evidence_refs: ids,
                },
              },
            ])
          }
          return makeRes([
            { id: 'b_done', name: 'finish_slice', args: { summary: 'verified rec-42' } },
          ])
        }

        // Worker A (initial investigate slice)
        if (toolMsgs.length === 0) {
          return makeRes([
            {
              id: 'a_repo',
              name: 'read_repo_slice',
              args: { path: 'routes/records.ts', start_line: 1, end_line: 10 },
            },
            {
              id: 'a_list',
              name: 'http_request',
              args: {
                persona: 'org_a_owner',
                method: 'GET',
                url: '/api/orgs/org_a/records',
                op_id: 'GET /api/orgs/org_a/records',
              },
            },
          ])
        }
        if (toolMsgs.length === 2) {
          return makeRes([
            {
              id: 'a_fact',
              name: 'board_post',
              args: {
                kind: 'cross_principal_access',
                area: '/api/orgs/org_a/records',
                op_id: 'GET /api/orgs/org_a/records/:id',
                persona: 'org_a_owner',
                oracle_hint: 'bola',
                bindings: { id: 'rec-42' },
                note: 'discovered org_a record rec-42 without tenant check in routes/records.ts',
              },
            },
            {
              id: 'a_lead',
              name: 'board_post',
              args: {
                kind: 'investigation_lead',
                area: '/api/orgs/org_a/records',
                op_id: 'GET /api/orgs/org_a/records/:id',
                oracle_hint: 'bola',
                priority: 'high',
                note: 'test org_b_owner access to org_a rec-42',
              },
            },
          ])
        }
        return makeRes([
          { id: 'a_done', name: 'finish_slice', args: { summary: 'posted rec-42 lead' } },
        ])
      },
    }

    const rt = createKovoScanRuntime({
      target: baseUrl,
      repoDir,
      budgetUsd: 2,
      llm: mockLlm,
      personas: {
        org_a_owner: {
          headers: { authorization: 'Bearer tok-org-a' },
          tenant: 'org_a',
          role: 'owner',
        },
        org_b_owner: {
          headers: { authorization: 'Bearer tok-org-b' },
          tenant: 'org_b',
          role: 'owner',
        },
      },
    })
    try {
      const { engine } = resolveExperimentEngine('lead-coordinator')
      const result = await engine.run(rt, { target: baseUrl, budgetUsd: 2 })
      return { result, counters: rt.counters(), personas: rt.personas }
    } finally {
      rt.dispose()
      server.close()
    }
  }

  it('proves cross-tenant BOLA via Worker A -> board -> Lead Coordinator -> Worker B -> kernel.prove and rejects clean twin (0 FP)', async () => {
    const vuln = await runMultiTenantLoopback('vuln')
    assert.deepEqual(
      vuln.personas.map(p => p.id),
      ['org_a_owner', 'org_b_owner', 'anonymous'],
    )
    assert.ok(
      vuln.result.confirmedCount >= 1,
      `expected confirmed >= 1, got ${vuln.result.confirmedCount}`,
    )
    assert.equal(vuln.result.confirmedByOracle.bola, 1)
    assert.ok((vuln.counters['lead_coordinator.leads_posted'] ?? 0) > 0, 'leadsPosted > 0')
    assert.ok((vuln.counters['lead_coordinator.facts_posted'] ?? 0) > 0, 'factsPosted > 0')
    assert.ok((vuln.counters['lead_coordinator.llm_calls'] ?? 0) > 0, 'llmCalls > 0')
    assert.ok((vuln.counters['repo.slices_read'] ?? 0) > 0, 'rt.repo read')
    assert.ok(vuln.result.spendUsd > 0, 'tracked LLM spendUsd > 0')

    const clean = await runMultiTenantLoopback('clean')
    assert.equal(clean.result.confirmedCount, 0, 'clean twin MUST reject with 0 FP')
    assert.equal(clean.counters['kernel.confirmed'], undefined)
    assert.ok((clean.counters['lead_coordinator.llm_calls'] ?? 0) > 0)
  })
})
