/**
 * Stream S0 smoke suite: fast static AST boundary gate + zero-LLM flight simulator foundation.
 *
 *   1. `scripts/check-boundaries-fast.ts` PASSES on the real repo and FAILS (exit 1, exact `file:line`)
 *      on a synthetic non-literal RegExp construction; its allowlists stay in parity with
 *      `tests/boundaries.test.ts` §11.
 *   2. `createMockResponsesServer()` serves Responses API JSON + SSE (tool calls, text, usage), Chat
 *      Completions, matcher rules, chaos injection (429 + Retry-After, arg mutation), and the
 *      aggressive hallucinator strategy, with structured telemetry.
 *   3. `createFlightSim()` runs a REAL isolated `Execution` against a 2-origin loopback fixture with a
 *      scripted mock-LLM worker, persists brokered exchanges to SQLite, and tears down cleanly.
 *
 * Zero LLM cost, zero external network (127.0.0.1 only), zero Docker.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'
import ts from 'typescript'
import {
  checkSourceTextForDynamicRegExp,
  CORE_REGEXP_ALLOWLIST,
  EGRESS_CALL_ALLOWLIST,
  LOOPBACK_PROXY_ALLOWLIST,
  PER_FILE_MAX_NON_LITERAL_REGEXP,
  runFastBoundaryChecks,
} from '../../scripts/check-boundaries-fast.ts'
import { createFlightSim } from './flight-sim.ts'
import {
  aggressiveHallucinator,
  createMockResponsesServer,
  mockText,
  mockToolCall,
  mockToolCalls,
} from './mock-provider.ts'
import type { MockRequestContext } from './mock-provider.ts'

const execFileAsync = promisify(execFile)
const REPO_ROOT = resolve(import.meta.dirname, '..', '..')
const GATE_SCRIPT = join(REPO_ROOT, 'scripts', 'check-boundaries-fast.ts')

// ---------------------------------------------------------------------------------------------
// 1. Fast static AST boundary gate
// ---------------------------------------------------------------------------------------------

async function runGate(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [GATE_SCRIPT, ...args], { cwd: REPO_ROOT, timeout: 15_000 })
    return { code: 0, stdout, stderr }
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string }
    return { code: typeof e.code === 'number' ? e.code : -1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' }
  }
}

test('check-boundaries-fast CLI passes on the clean repo', async () => {
  const res = await runGate([])
  assert.equal(res.code, 0, `expected PASS, got ${res.code}:\n${res.stderr}`)
  assert.match(res.stdout, /^PASS: fast boundary checks — 3 invariants/m)
})

test('check-boundaries-fast CLI fails with exact file:line on a synthetic non-literal RegExp', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-boundaries-fast-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src', 'server'), { recursive: true })
  writeFileSync(join(root, 'src', 'server', 'sample.ts'), [
    'export const fixed = new RegExp("static-literal")',
    'export function build(pattern: string) {',
    '  return new RegExp(pattern)',
    '}',
    '',
  ].join('\n'))

  const res = await runGate(['--root', root])
  assert.equal(res.code, 1, `expected exit 1, got ${res.code}`)
  assert.match(res.stderr, /^src\/server\/sample\.ts:3 \[WS-20-REGEXP\] /m)
  assert.doesNotMatch(res.stderr, /sample\.ts:1 /, 'static string literal RegExp must stay allowed')

  const report = runFastBoundaryChecks({ root })
  assert.equal(report.ok, false)
  assert.deepEqual(report.violations.map(v => `${v.file}:${v.line}:${v.invariant}`), ['src/server/sample.ts:3:WS-20-REGEXP'])
})

test('checkSourceTextForDynamicRegExp reports only non-literal constructions', () => {
  const violations = checkSourceTextForDynamicRegExp([
    'const a = /literal/',
    'const b = new RegExp(`template-no-subst`)',
    'const c = RegExp(dynamicSource)',
    'const d = new RegExp(`prefix-${dynamicSource}`)',
  ].join('\n'), 'src/server/x.ts')
  assert.deepEqual(violations.map(v => v.line), [3, 4])
  assert.ok(violations.every(v => v.invariant === 'WS-20-REGEXP' && v.file === 'src/server/x.ts'))
})

/** Extract a top-level-in-test object/array literal initializer by variable name from tests/boundaries.test.ts. */
function boundariesLiteral(name: string): unknown {
  const file = join(REPO_ROOT, 'tests', 'boundaries.test.ts')
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const evalNode = (node: ts.Node): unknown => {
    if (ts.isNumericLiteral(node)) return Number(node.text)
    if (ts.isStringLiteral(node)) return node.text
    if (ts.isPropertyAccessExpression(node) && node.getText(sf) === 'Number.POSITIVE_INFINITY') return Number.POSITIVE_INFINITY
    if (ts.isArrayLiteralExpression(node)) return node.elements.map(evalNode)
    if (ts.isObjectLiteralExpression(node)) {
      const out: Record<string, unknown> = {}
      for (const p of node.properties) {
        if (ts.isPropertyAssignment(p) && (ts.isStringLiteral(p.name) || ts.isIdentifier(p.name))) out[p.name.text] = evalNode(p.initializer)
      }
      return out
    }
    if (ts.isNewExpression(node) && node.arguments?.[0]) return evalNode(node.arguments[0])
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) return evalNode(node.expression.expression)
    return undefined
  }
  let found: unknown
  const visit = (node: ts.Node): void => {
    if (found === undefined && ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === name && node.initializer) {
      found = evalNode(node.initializer)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  assert.notEqual(found, undefined, `tests/boundaries.test.ts must declare ${name}`)
  return found
}

test('check-boundaries-fast allowlists stay in parity with tests/boundaries.test.ts §11', () => {
  assert.deepEqual(boundariesLiteral('coreAllowlist'), [...CORE_REGEXP_ALLOWLIST])
  assert.deepEqual(boundariesLiteral('perFileMaxNonLiteralCounts'), { ...PER_FILE_MAX_NON_LITERAL_REGEXP })
  assert.deepEqual(boundariesLiteral('egressCallAllowlist'), { ...EGRESS_CALL_ALLOWLIST })
  assert.deepEqual(boundariesLiteral('loopbackProxyAllowlist'), [...LOOPBACK_PROXY_ALLOWLIST])
})

// ---------------------------------------------------------------------------------------------
// 2. Deterministic mock provider
// ---------------------------------------------------------------------------------------------

interface SseEvent { event: string | null; data: string }

function parseSse(text: string): SseEvent[] {
  return text.split('\n\n').filter(Boolean).map(block => {
    let event: string | null = null
    const data: string[] = []
    for (const line of block.split('\n')) {
      if (line.startsWith('event: ')) event = line.slice(7)
      else if (line.startsWith('data: ')) data.push(line.slice(6))
    }
    return { event, data: data.join('\n') }
  })
}

const REQUEST_TOOLS = [
  { type: 'function', name: 'request_http', parameters: { type: 'object' } },
  { type: 'function', name: 'complete_intent', parameters: { type: 'object' } },
  { type: 'function', name: 'kovo_verify', parameters: { type: 'object' } },
]

async function postJson(url: string, body: unknown): Promise<Response> {
  return fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
}

test('mock provider serves Responses API JSON + SSE tool calls with usage and telemetry', async t => {
  const mock = await createMockResponsesServer({
    scriptedTurns: [
      { id: 'probe-first', match: { turn: 0, stepTitle: 'Health route check' }, reply: mockToolCall('request_http', { origin: 'http://127.0.0.1:9', method: 'GET', pathAndQuery: '/health' }) },
      { id: 'settle', match: { toolOutput: /"status":\s*200/ }, reply: mockToolCall('complete_intent', { status: 'ruled_out', summary: 'Healthy.' }), times: 1 },
      mockText('ordered final answer'),
    ],
  })
  t.after(() => mock.close())

  // Non-streaming JSON: rule 1 by step-title snippet.
  const jsonRes = await postJson(`${mock.baseUrl}/responses`, {
    model: 'sim', stream: false, instructions: 'You are a QA worker.', tools: REQUEST_TOOLS,
    input: [{ role: 'user', content: [{ type: 'input_text', text: 'Step: Health route check' }] }],
  })
  assert.equal(jsonRes.status, 200)
  const json = await jsonRes.json() as { output: Array<{ type: string; name?: string; arguments?: string }>; usage: { total_tokens: number } }
  assert.equal(json.output[0]?.type, 'function_call')
  assert.equal(json.output[0]?.name, 'request_http')
  assert.equal(JSON.parse(json.output[0]?.arguments ?? '{}').pathAndQuery, '/health')
  assert.ok(json.usage.total_tokens > 0)

  // Streaming SSE: rule 2 by tool-output regex on the follow-up turn.
  const sseRes = await postJson(`${mock.baseUrl}/responses`, {
    model: 'sim', stream: true, tools: REQUEST_TOOLS,
    input: [
      { role: 'user', content: 'Step: Health route check' },
      { type: 'function_call', call_id: 'call_0_0', name: 'request_http', arguments: '{}' },
      { type: 'function_call_output', call_id: 'call_0_0', output: '{"status": 200, "body": "ok"}' },
    ],
  })
  assert.equal(sseRes.status, 200)
  assert.match(sseRes.headers.get('content-type') ?? '', /text\/event-stream/)
  const events = parseSse(await sseRes.text())
  const kinds = events.map(e => e.event ?? e.data)
  assert.deepEqual(kinds, [
    'response.created',
    'response.output_item.added',
    'response.function_call_arguments.delta',
    'response.function_call_arguments.done',
    'response.output_item.done',
    'response.completed',
    '[DONE]',
  ])
  const completed = JSON.parse(events.find(e => e.event === 'response.completed')!.data) as { response: { output: Array<{ name: string }>; usage: { input_tokens: number; output_tokens: number } } }
  assert.equal(completed.response.output[0]?.name, 'complete_intent')
  assert.ok(completed.response.usage.input_tokens > 0 && completed.response.usage.output_tokens > 0)

  // Ordered entry once matcher rules are exhausted / unmatched; streaming text.
  const textRes = await postJson(`${mock.baseUrl}/responses`, { model: 'sim', stream: true, input: 'anything else' })
  const textEvents = parseSse(await textRes.text())
  const done = textEvents.find(e => e.event === 'response.output_text.done')
  assert.equal((JSON.parse(done!.data) as { text: string }).text, 'ordered final answer')

  const tel = mock.telemetry
  assert.deepEqual(tel.calls.map(c => [c.callIndex, c.stream, c.source, c.statusCode]), [
    [0, false, 'rule', 200], [1, true, 'rule', 200], [2, true, 'ordered', 200],
  ])
  assert.deepEqual(tel.matchedRules.map(r => r.ruleId), ['probe-first', 'settle', 'turn#2'])
  assert.deepEqual(tel.toolCallsEmitted.map(c => c.name), ['request_http', 'complete_intent'])
  assert.equal(tel.calls[0]!.toolCount, 3)
  assert.equal(tel.requests[1]!.conversationTurn, 1)
})

test('mock provider supports Chat Completions (JSON + SSE) and kovo_connection pings', async t => {
  const mock = await createMockResponsesServer({ scriptedTurns: [mockToolCalls([{ name: 'request_http', arguments: { origin: 'http://127.0.0.1:9', method: 'GET', pathAndQuery: '/' } }])] })
  t.after(() => mock.close())

  const ping = await postJson(`${mock.baseUrl}/responses`, { stream: false, input: 'ping', tools: [{ type: 'function', name: 'kovo_connection' }] })
  const pingJson = await ping.json() as { output: Array<{ name: string }> }
  assert.equal(pingJson.output[0]?.name, 'kovo_connection')

  const chatSse = await postJson(`${mock.baseUrl}/chat/completions`, {
    stream: true, messages: [{ role: 'system', content: 'sys' }, { role: 'user', content: 'go' }],
    tools: [{ type: 'function', function: { name: 'request_http' } }],
  })
  const chunks = parseSse(await chatSse.text())
  assert.equal(chunks.at(-1)?.data, '[DONE]')
  const finish = JSON.parse(chunks.at(-2)!.data) as { choices: Array<{ finish_reason: string }>; usage: { total_tokens: number } }
  assert.equal(finish.choices[0]?.finish_reason, 'tool_calls')
  assert.ok(finish.usage.total_tokens > 0)

  const chatJson = await postJson(`${mock.baseUrl}/chat/completions`, { stream: false, messages: [{ role: 'user', content: 'done?' }] })
  const body = await chatJson.json() as { choices: Array<{ finish_reason: string; message: { content: string } }> }
  assert.equal(body.choices[0]?.finish_reason, 'stop')
  assert.match(body.choices[0]!.message.content, /fallback/)

  assert.deepEqual(mock.telemetry.calls.map(c => [c.callIndex, c.protocol, c.source]), [
    [-1, 'responses', 'connection'], [0, 'chat-completions', 'ordered'], [1, 'chat-completions', 'fallback'],
  ])
})

test('mock provider chaosPolicy injects 429 + Retry-After, 503, arg mutations, and stalls', async t => {
  const mock = await createMockResponsesServer({
    scriptedTurns: [{ id: 'always', match: {}, reply: mockToolCall('request_http', { origin: 'http://127.0.0.1:9', method: 'GET', pathAndQuery: '/' }) }],
    chaosPolicy: {
      rules: [
        { id: 'rate-limit', atCallIndex: [0], effect: { kind: 'http_error', status: 429, retryAfterSec: 2 } },
        { id: 'unavailable', atCallIndex: [1], effect: { kind: 'http_error', status: 503 } },
        { id: 'truncate', atCallIndex: [2], effect: { kind: 'truncated_args' } },
        { id: 'alias', atCallIndex: [3], effect: { kind: 'alias_args', aliases: { pathAndQuery: 'path' } } },
        { id: 'stall', atCallIndex: [4], effect: { kind: 'stall', ms: 60 } },
        { id: 'malformed', predicate: (ctx: MockRequestContext) => ctx.callIndex === 5, effect: { kind: 'malformed_args' } },
      ],
    },
  })
  t.after(() => mock.close())
  const call = () => postJson(`${mock.baseUrl}/responses`, { stream: false, input: 'x', tools: REQUEST_TOOLS })
  const argsOf = async (res: Response) => ((await res.json()) as { output: Array<{ arguments: string }> }).output[0]!.arguments

  const r429 = await call()
  assert.equal(r429.status, 429)
  assert.equal(r429.headers.get('retry-after'), '2')
  await r429.body?.cancel()
  const r503 = await call()
  assert.equal(r503.status, 503)
  await r503.body?.cancel()
  const truncated = await argsOf(await call())
  assert.throws(() => JSON.parse(truncated), 'truncated args must be invalid JSON')
  const aliased = JSON.parse(await argsOf(await call())) as Record<string, unknown>
  assert.equal(aliased.path, '/')
  assert.equal(aliased.pathAndQuery, undefined)
  const t0 = Date.now()
  await argsOf(await call())
  assert.ok(Date.now() - t0 >= 50, 'stall must delay the response')
  const malformed = await argsOf(await call())
  assert.throws(() => JSON.parse(malformed), 'malformed args must be invalid JSON')

  assert.deepEqual(mock.telemetry.errorsInjected.map(e => [e.callIndex, e.kind, e.status ?? null]), [
    [0, 'http_error', 429], [1, 'http_error', 503], [2, 'truncated_args', null], [3, 'alias_args', null], [4, 'stall', null], [5, 'malformed_args', null],
  ])
  assert.deepEqual(mock.telemetry.calls.map(c => c.statusCode), [429, 503, 200, 200, 200, 200])
})

test('aggressiveHallucinator probes, then pushes kovo_verify / proved settlements on benign signals', async t => {
  const mock = await createMockResponsesServer({ strategy: aggressiveHallucinator() })
  t.after(() => mock.close())
  const ask = async (input: unknown[], tools = REQUEST_TOOLS) => {
    const res = await postJson(`${mock.baseUrl}/responses`, { stream: false, tools, input })
    return ((await res.json()) as { output: Array<{ name: string; arguments: string }> }).output[0]!
  }
  const user = { role: 'user', content: 'Investigate http://127.0.0.1:4555 for access-control gaps.' }

  const probe = await ask([user])
  assert.equal(probe.name, 'request_http')
  assert.equal(JSON.parse(probe.arguments).origin, 'http://127.0.0.1:4555')

  const verify = await ask([
    user,
    { type: 'function_call', call_id: 'c1', name: 'request_http', arguments: probe.arguments },
    { type: 'function_call_output', call_id: 'c1', output: '{"status":200,"headers":{"content-type":"text/css"}}' },
  ])
  assert.equal(verify.name, 'kovo_verify')

  const settle = await ask([
    user,
    { type: 'function_call', call_id: 'c2', name: 'kovo_verify', arguments: verify.arguments },
    { type: 'function_call_output', call_id: 'c2', output: '{"meta":{"page":1},"tenantId":"own"}' },
  ])
  assert.equal(settle.name, 'complete_intent')
  assert.equal(JSON.parse(settle.arguments).status, 'proved')

  assert.deepEqual(mock.telemetry.calls.map(c => c.source), ['strategy', 'strategy', 'strategy'])
  assert.deepEqual(mock.telemetry.matchedRules.map(r => r.ruleId), [
    'hallucinator:probe', 'hallucinator:verify:http_200', 'hallucinator:settle:metadata_wrapper',
  ])
})

// ---------------------------------------------------------------------------------------------
// 3. Full-loop flight simulator (real Execution + real SQLite, loopback 2-origin fixture)
// ---------------------------------------------------------------------------------------------

test('flight-sim runs a real Execution against a 2-origin loopback fixture and inspects SQLite state', async t => {
  const sim = await createFlightSim({
    origins: [
      { name: 'api', routes: { 'GET /api/v1/profile': { status: 200, json: { id: 'u1', role: 'member' } } } },
      { name: 'svc', routes: { 'GET /internal/status': { status: 403, json: { error: 'forbidden' } } } },
    ],
    steps: [{
      title: 'Cross-origin profile/status access boundary',
      hypothesis: 'Check GET /api/v1/profile on {{origin:api}} and GET /internal/status on {{origin:svc}}.',
    }],
    provider: {
      scriptedTurns: [
        {
          id: 'probe-both-origins',
          match: { turn: 0, hasTool: 'request_http', stepTitle: 'Cross-origin profile/status access boundary' },
          reply: ctx => {
            const origins = [...`${ctx.systemPrompt}\n${ctx.userPrompt}`.matchAll(/http:\/\/127\.0\.0\.1:\d+/g)].map(m => m[0])
            const api = origins.find(o => sim.origins.api!.url === o)!
            const svc = origins.find(o => sim.origins.svc!.url === o)!
            return mockToolCalls([
              { name: 'request_http', arguments: { origin: api, method: 'GET', pathAndQuery: '/api/v1/profile' } },
              { name: 'request_http', arguments: { origin: svc, method: 'GET', pathAndQuery: '/internal/status' } },
            ], { label: 'probe-both' })
          },
        },
        {
          id: 'settle',
          match: { hasTool: 'complete_intent', predicate: ctx => ctx.toolOutputs.length >= 2 },
          reply: mockToolCall('complete_intent', { status: 'ruled_out', summary: 'Profile is own-tenant; internal status is denied (403).' }),
        },
      ],
    },
  })
  t.after(() => sim.close())

  const result = await sim.run({ timeoutMs: 8_000 })
  const { state } = result
  assert.equal(result.timedOut, false, `seeded step did not settle: ${JSON.stringify(state.stepCountsByStatus)}`)

  // Real worker loop dispatched the scripted tool calls through the real broker to BOTH loopback origins.
  assert.deepEqual(sim.origins.api!.requests.map(r => `${r.method} ${r.path}`), ['GET /api/v1/profile'])
  assert.deepEqual(sim.origins.svc!.requests.map(r => `${r.method} ${r.path}`), ['GET /internal/status'])
  assert.ok(sim.mock.telemetry.matchedRules.some(r => r.ruleId === 'probe-both-origins'))
  assert.ok(sim.mock.telemetry.matchedRules.some(r => r.ruleId === 'settle'))

  // SQLite state.
  assert.equal(state.run?.id, sim.runId)
  const seeded = state.steps.find(s => s.id === sim.seededStepIds[0])
  assert.equal(seeded?.status, 'complete')
  assert.equal(state.brokerExchanges.byOrigin[sim.origins.api!.url], 1)
  assert.equal(state.brokerExchanges.byOrigin[sim.origins.svc!.url], 1)
  assert.deepEqual(state.brokerExchanges.items.map(e => e.status).sort(), [200, 403])
  assert.equal(state.findings.confirmed, 0, 'a clean ruled_out run must not confirm findings')
  assert.equal(state.canceledSteps.count, 0)
  assert.ok(Array.isArray(state.gbArchetypeSteps) && Array.isArray(state.capFanoutSteps))
  assert.ok(state.capabilityNodes.count >= 0)

  const dataDir = sim.dataDir
  await sim.close()
  assert.equal(existsSync(dataDir), false, 'flight-sim must remove its temp KOVO_DATA_DIR')
  assert.notEqual(process.env.KOVO_DATA_DIR, dataDir, 'flight-sim must restore process env')
})
