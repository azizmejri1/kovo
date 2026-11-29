/**
 * Wave 2 stream W2-C — runtime/tools tool-surface SPI + runtime/agent session SPI.
 *
 *  1. `ToolDefinition` / `projectToolsForSurface` across `granular`, `consolidated`, `ptc`
 *     (deterministic projection, registry parity, fail-closed drift, selector <-> schema parity).
 *  2. `ToolPack` enablement + the E2-B Docker vs host repo-tool rule on granular and consolidated.
 *  3. `TurnMiddleware` ordering, mutation/short-circuit, error propagation vs isolation, repair/accounting.
 *  4. `AgentSessionEngine` hook registration + drive-loop lifecycle parity.
 *  5. Pure `export *` shim parity for the 8 moved flat modules.
 *  6. Scoped W2-C move-ledger entries (`runtime/tools/**`, `runtime/agent/**` only).
 *
 * Hermetic: no network, Docker, LLM, or harness storage (handlers are stubs and never executed).
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ToolExecutionResult, ToolHookCall, ToolRegistration } from '@earendil-works/pi-durable'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import type { WorkerToolHandlers } from '../src/server/runtime/agent/agent-prompts.ts'
import { buildWorkerTools, detectMalformedToolCallArgs } from '../src/server/runtime/agent/agent-session.ts'
import { AGENT_TOOL_NAMES, PARALLEL_READ_ONLY_TOOLS, SETTLEMENT_ALLOWED_TOOLS } from '../src/server/runtime/tools/agent-tool-registry.ts'
import { buildConsolidatedExploiterToolset, type ExploiterToolsetOptions } from '../src/server/runtime/tools/exploiter-tools.ts'
import { buildPtcExploiterToolset } from '../src/server/runtime/tools/ptc-exploiter.ts'
import { DEFAULT_PTC_ALLOWED_OPS } from '../src/server/runtime/tools/ptc-rpc.ts'
import { KOVO_TOOL_PACKS } from '../src/server/runtime/tools/catalog.ts'
import {
  projectPtcOps,
  projectToolsForSurface,
  ptcOpBindings,
  settlementAllowedToolNames,
  type ToolPack,
  type ToolProjectionContext,
} from '../src/server/runtime/tools/spi.ts'
import {
  composeTurnMiddleware,
  createAgentSessionEngine,
  runAfterToolMiddleware,
  runAfterTurnMiddleware,
  runBeforeToolMiddleware,
  runBeforeTurnMiddleware,
  runOnYieldMiddleware,
  type SessionDriveIO,
  type TurnAssistantMessage,
  type TurnMiddleware,
  type TurnRequestMessages,
} from '../src/server/runtime/agent/spi.ts'
import { createTraceMiddleware, malformedToolArgsMiddleware } from '../src/server/runtime/agent/session-middleware.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const stub = async (): Promise<unknown> => ({ ok: true })
const signal = new AbortController().signal

const GRANULAR_HANDLER_KEYS = [
  'spillOutput', 'read_repo_file', 'search_repo', 'read_evidence_slice', 'request_http', 'request_http_batch',
  'request_http_race', 'inspect_dns', 'inspect_tls', 'browser_visit', 'browser_session', 'crawl_state_graph',
  'derive_evidence', 'analyze_artifact', 'run_sast_scan', 'run_offline_script', 'probe_surface', 'probe_differential',
  'run_safe_templates', 'probe_websocket', 'query_cves', 'load_skill', 'mint_canary', 'check_canary',
  'mint_second_order_canary', 'list_second_order_canaries', 'search_exchanges', 'get_exchange', 'search_facts',
  'read_peer_trace', 'expand_digest', 'query_endpoints', 'query_program_graph', 'query_facts', 'query_findings',
  'dispatch_investigations', 'record_fact', 'record_coverage', 'propose_chain_finding', 'update_proposed_finding',
  'verify_replay_spec', 'kovo_verify', 'board_post', 'board_read', 'suggest_candidate_host', 'complete_intent',
] as const satisfies readonly (keyof WorkerToolHandlers)[]

function granularHandlers(omit: readonly (typeof GRANULAR_HANDLER_KEYS)[number][] = []): WorkerToolHandlers {
  const out: Record<string, unknown> = {}
  for (const key of GRANULAR_HANDLER_KEYS) if (!omit.includes(key)) out[key] = stub
  return out as WorkerToolHandlers
}

function granular(handlers: WorkerToolHandlers, reposDir?: string): ToolRegistration[] {
  return buildWorkerTools(handlers, v => v, signal, 16_384, () => {}, reposDir ? { reposDir } : undefined)
}

function exploiterOpts(handlers: WorkerToolHandlers, hasMountedRepos: boolean, allowWebSearch = false): ExploiterToolsetOptions {
  return {
    handlers, runId: 'run-w2c', assignmentId: 'asg-w2c', publicOrigins: ['https://app.example.invalid'],
    personasPub: [{ handle: 'member_b', role: 'member' }], recordedExchanges: new Map(), hasMountedRepos, allowWebSearch,
    scrub: v => v, rootSignal: signal, inlineLimit: 16_384, onCompleteIntent: () => undefined,
    runKovoVerify: async () => ({ confirmed: false }),
  }
}

function ptcTools(handlers: WorkerToolHandlers, allowWebSearch: boolean): ToolRegistration[] {
  return buildPtcExploiterToolset({
    ...exploiterOpts(handlers, false, allowWebSearch),
    ptcRpc: { resetCallBudget: () => undefined },
    ptcExec: async () => ({ ok: true, result: null, stdout: '', stderr: '', exitCode: 0, durationMs: 1 }),
  })
}

const names = (tools: readonly ToolRegistration[]) => tools.map(t => t.name)
const sandboxDocker = { derive_evidence: stub } as WorkerToolHandlers
const HOST_CTX: ToolProjectionContext = { sandboxRepoExplorer: false, hasMountedRepos: true }

function catalogNames(surface: 'granular' | 'consolidated' | 'ptc'): string[] {
  const out: string[] = []
  for (const pack of KOVO_TOOL_PACKS) {
    for (const def of pack.definitions) {
      if (surface === 'granular') out.push(...(def.granular ?? []).map(g => g.name))
      else if (def[surface]) out.push(def[surface]!.name)
    }
  }
  return out
}

describe('1. ToolDefinition / projectToolsForSurface across granular, consolidated, ptc', () => {
  test('catalog granular projections cover AGENT_TOOL_REGISTRY exactly once each (registry parity)', () => {
    const fromCatalog = catalogNames('granular')
    assert.equal(new Set(fromCatalog).size, fromCatalog.length, 'no granular tool may be defined twice')
    assert.deepEqual([...fromCatalog].sort(), [...AGENT_TOOL_NAMES].sort())
    const ids = KOVO_TOOL_PACKS.flatMap(p => p.definitions.map(d => d.id))
    assert.equal(new Set(ids).size, ids.length, 'definition ids are unique')
  })

  test('granular builder output is projected deterministically with registry executionMode', () => {
    const first = granular(granularHandlers(['derive_evidence']), '/nonexistent-w2c/repos')
    const second = granular(granularHandlers(['derive_evidence']), '/nonexistent-w2c/repos')
    assert.deepEqual(names(first), names(second))
    for (const tool of first) {
      assert.equal(tool.executionMode, PARALLEL_READ_ONLY_TOOLS.has(tool.name) ? 'parallel' : 'sequential', tool.name)
    }
    const reprojected = projectToolsForSurface('granular', first, HOST_CTX)
    assert.deepEqual(names(reprojected), names(first), 'projection is idempotent and order-preserving')
  })

  test('consolidated and ptc builders match catalog names, flags and executionMode', () => {
    const consolidated = buildConsolidatedExploiterToolset(exploiterOpts({ kovo_verify: stub } as WorkerToolHandlers, true, true))
    assert.deepEqual([...names(consolidated)].sort(), [...catalogNames('consolidated')].sort())
    const parallel = KOVO_TOOL_PACKS.flatMap(p => p.definitions).filter(d => d.consolidated?.parallel).map(d => d.consolidated!.name)
    assert.deepEqual([...parallel].sort(), ['analyze', 'query_cves', 'repo', 'search_run', 'web_search'])
    for (const tool of consolidated) assert.equal(tool.executionMode, parallel.includes(tool.name) ? 'parallel' : 'sequential', tool.name)

    assert.deepEqual(names(ptcTools({}, false)), ['execute_code', 'submit_exploit_trace', 'complete_intent'])
    const withWeb = ptcTools({}, true)
    assert.deepEqual(names(withWeb), ['execute_code', 'submit_exploit_trace', 'web_search', 'complete_intent'])
    assert.deepEqual(withWeb.map(t => t.executionMode), ['sequential', 'sequential', 'parallel', 'sequential'])
    assert.deepEqual([...names(withWeb)].sort(), [...catalogNames('ptc')].sort())
  })

  test('consolidated action/op selectors are byte-identical to the built JSON schema enums', () => {
    const consolidated = buildConsolidatedExploiterToolset(exploiterOpts({}, true))
    let checked = 0
    for (const def of KOVO_TOOL_PACKS.flatMap(p => p.definitions)) {
      const selector = def.consolidated?.selector
      if (!selector) continue
      const tool = consolidated.find(t => t.name === def.consolidated!.name)
      assert.ok(tool, `${def.consolidated!.name} must be built`)
      const prop = (tool.parameters as { properties: Record<string, { enum?: unknown[] }> }).properties[selector.field]
      assert.deepEqual(prop?.enum, [...selector.values], `${tool.name}.${selector.field}`)
      checked += 1
    }
    assert.equal(checked, 8)
  })

  test('unknown tool names fail closed and duplicate catalog entries are rejected', () => {
    const rogue = { name: 'rogue_tool', description: 'x', parameters: {}, execute: stub } as unknown as ToolRegistration
    for (const surface of ['granular', 'consolidated', 'ptc'] as const) {
      assert.throws(() => projectToolsForSurface(surface, [rogue], HOST_CTX), /rogue_tool.*no .*ToolDefinition projection/)
    }
    const dupPacks: ToolPack[] = [{
      id: 'proof', description: 'dup', definitions: [
        { id: 'a', summary: 'a', consolidated: { name: 'dup' } },
        { id: 'b', summary: 'b', consolidated: { name: 'dup' } },
      ],
    }]
    assert.throws(() => projectToolsForSurface('consolidated', [], HOST_CTX, dupPacks), /more than once/)
  })

  test('decoupled settlement allowlist and PTC op bindings derive from the catalog (zero drift)', () => {
    assert.deepEqual([...settlementAllowedToolNames(['consolidated', 'ptc'])].sort(), [
      'analyze', 'complete_intent', 'kovo_verify', 'query_cves', 'record_fact', 'repo', 'sandbox_exec', 'search_run', 'submit_exploit_trace',
    ])
    assert.deepEqual([...settlementAllowedToolNames(['granular'])].sort(), [...SETTLEMENT_ALLOWED_TOOLS].sort())
    assert.deepEqual({ ...ptcOpBindings() }, {
      http: 'http', race: 'race', browser: 'browser', probe: 'probe', oob: 'oob', analyze: 'analyze',
      searchRun: 'search_run', recordFact: 'record_fact', queryCves: 'query_cves', repo: 'repo',
    })
    assert.deepEqual([...projectPtcOps(HOST_CTX)].sort(), [...DEFAULT_PTC_ALLOWED_OPS].sort())
    assert.deepEqual([...projectPtcOps({ sandboxRepoExplorer: true, hasMountedRepos: false })].sort(), [...DEFAULT_PTC_ALLOWED_OPS].filter(op => op !== 'repo').sort())
    assert.ok(projectPtcOps({ sandboxRepoExplorer: true, hasMountedRepos: true }).has('repo'), 'kovo.repo stays available inside the PTC sandbox')
  })
})

describe('2. ToolPack enablement + E2-B Docker vs host repo tools', () => {
  test('granular: Docker sandbox omits read_repo_file/search_repo; zero-Docker host fallback keeps them', () => {
    const docker = names(granular({ ...sandboxDocker, read_repo_file: stub, search_repo: stub }, '/nonexistent-w2c/repos'))
    assert.ok(docker.includes('derive_evidence'))
    assert.ok(!docker.includes('read_repo_file') && !docker.includes('search_repo'), docker.join(','))
    const host = names(granular({}, '/nonexistent-w2c/repos'))
    assert.deepEqual(host, ['read_repo_file', 'search_repo'])
  })

  test('consolidated: Docker sandbox omits repo; host fallback needs mounted repos', () => {
    assert.ok(!names(buildConsolidatedExploiterToolset(exploiterOpts(sandboxDocker, true))).includes('repo'))
    assert.ok(names(buildConsolidatedExploiterToolset(exploiterOpts({}, true))).includes('repo'))
    assert.ok(!names(buildConsolidatedExploiterToolset(exploiterOpts({}, false))).includes('repo'))
    assert.ok(names(buildConsolidatedExploiterToolset(exploiterOpts(sandboxDocker, true))).includes('sandbox_exec'))
  })

  test('enabledPacks allowlist and pack-level predicates gate whole packs on every surface', () => {
    const all = granular(granularHandlers(['derive_evidence']), '/nonexistent-w2c/repos')
    const noRepo = projectToolsForSurface('granular', all, { ...HOST_CTX, enabledPacks: ['http-browser', 'run-state', 'skills-board', 'proof', 'ptc'] })
    const repoPack = KOVO_TOOL_PACKS.find(p => p.id === 'repo-sandbox')!
    const repoNames = new Set(repoPack.definitions.flatMap(d => (d.granular ?? []).map(g => g.name as string)))
    assert.ok(names(noRepo).every(n => !repoNames.has(n)))
    assert.equal(noRepo.length, all.filter(t => !repoNames.has(t.name)).length)
    assert.equal(projectPtcOps({ ...HOST_CTX, enabledPacks: ['proof'] }).size, 0)

    const gated: ToolPack[] = [{ id: 'ptc', description: 'gated', enabled: ctx => ctx.hasMountedRepos, definitions: [{ id: 'g', summary: 'g', ptc: { name: 'execute_code' } }] }]
    const tool = ptcTools({}, false).filter(t => t.name === 'execute_code')
    assert.equal(projectToolsForSurface('ptc', tool, HOST_CTX, gated).length, 1)
    assert.equal(projectToolsForSurface('ptc', tool, { ...HOST_CTX, hasMountedRepos: false }, gated).length, 0)
  })
})

const call = (overrides: Partial<ToolHookCall> = {}) => ({ id: 'c1', name: 'request_http', arguments: {}, ...overrides }) as unknown as ToolHookCall
const okResult = (text: string): ToolExecutionResult => ({ output: [{ type: 'text', text }] }) as unknown as ToolExecutionResult
const assistant = (text: string) => ({ role: 'assistant', content: [{ type: 'text', text }] }) as unknown as TurnAssistantMessage

describe('3. TurnMiddleware ordering, mutation, short-circuit and settlement semantics', () => {
  test('compose flattens layers in order, skips falsy layers and rejects duplicate names', () => {
    const a: TurnMiddleware = { name: 'a' }
    const stack = composeTurnMiddleware(a, undefined, false, [{ name: 'b' }], composeTurnMiddleware({ name: 'c' }))
    assert.deepEqual(stack.middleware.map(m => m.name), ['a', 'b', 'c'])
    assert.ok(Object.isFrozen(stack.middleware))
    assert.throws(() => composeTurnMiddleware(a, { name: 'a' }), /Duplicate TurnMiddleware name "a"/)
  })

  test('beforeTurn appends in stack order; an empty stack is a zero-overhead pass-through', () => {
    const base = [{ role: 'user', content: 'go', timestamp: 1 }] as unknown as TurnRequestMessages
    assert.equal(runBeforeTurnMiddleware(composeTurnMiddleware(), base), undefined)
    const seen: number[] = []
    const stack = composeTurnMiddleware(
      { name: 'one', beforeTurn: ctx => { seen.push(ctx.appended.length); ctx.appendUserMessage('first') } },
      { name: 'quiet', beforeTurn: () => undefined },
      { name: 'two', beforeTurn: ctx => { seen.push(ctx.appended.length); ctx.appendUserMessage('second') } },
    )
    const out = runBeforeTurnMiddleware(stack, base)!
    assert.deepEqual(out.map(m => (m as { content: unknown }).content), ['go', 'first', 'second'])
    assert.deepEqual(seen, [0, 1])
    assert.equal(runBeforeTurnMiddleware(composeTurnMiddleware({ name: 'q', beforeTurn: () => undefined }), base), undefined)
  })

  test('beforeTool: the first block short-circuits later middlewares', () => {
    const order: string[] = []
    const stack = composeTurnMiddleware(
      { name: 'observe', beforeTool: () => { order.push('observe'); return undefined } },
      { name: 'guard', beforeTool: ({ call: c }) => { order.push('guard'); return c.name === 'blocked' ? 'nope' : undefined } },
      { name: 'late', beforeTool: () => { order.push('late'); return 'late-block' } },
    )
    assert.equal(runBeforeToolMiddleware(stack, call({ name: 'blocked' })), 'nope')
    assert.deepEqual(order, ['observe', 'guard'])
    assert.equal(runBeforeToolMiddleware(stack, call()), 'late-block')
  })

  test('afterTool: replacements are visible downstream, text cache invalidates, undefined when untouched', () => {
    const texts: string[] = []
    const stack = composeTurnMiddleware(
      { name: 'read-1', afterTool: ctx => { texts.push(ctx.resultText()) } },
      { name: 'repair', afterTool: ctx => { if (ctx.resultText() === 'bad') ctx.replaceResult(okResult('fixed')) } },
      { name: 'read-2', afterTool: ctx => { texts.push(`${ctx.replaced}:${ctx.resultText()}`) } },
    )
    const replaced = runAfterToolMiddleware(stack, call(), okResult('bad'))
    assert.deepEqual(texts, ['bad', 'true:fixed'])
    assert.equal((replaced!.output as Array<{ text: string }>)[0]!.text, 'fixed')
    assert.equal(runAfterToolMiddleware(stack, call(), okResult('good')), undefined)
  })

  test('errors propagate by default (stopping the hook) but observer middlewares are isolated', () => {
    const ran: string[] = []
    const boom = () => { throw new Error('boom') }
    const propagate = composeTurnMiddleware({ name: 'p', afterTurn: boom }, { name: 'after', afterTurn: () => { ran.push('after') } })
    assert.throws(() => runAfterTurnMiddleware(propagate, assistant('x')), /boom/)
    assert.equal(ran.length, 0)
    const isolated = composeTurnMiddleware({ name: 'i', onError: 'isolate', afterTurn: boom, beforeTool: boom }, { name: 'after', afterTurn: () => { ran.push('after') } })
    runAfterTurnMiddleware(isolated, assistant('x'))
    assert.deepEqual(ran, ['after'])
    assert.equal(runBeforeToolMiddleware(isolated, call()), undefined)
  })

  test('onYield: the first continuation wins', () => {
    const stack = composeTurnMiddleware({ name: 'none', onYield: () => undefined }, { name: 'nudge', onYield: () => 'keep going' }, { name: 'never', onYield: () => 'unused' })
    assert.equal(runOnYieldMiddleware(stack, assistant('done')), 'keep going')
    assert.equal(runOnYieldMiddleware(composeTurnMiddleware(), assistant('done')), undefined)
  })

  test('malformed-args middleware blocks and repairs into a malformed_tool_args diagnostic', () => {
    const marker = { __kovoToolArgsParseError: { message: 'Unexpected end of JSON input', truncated: true, rawLength: 900 } }
    assert.ok(detectMalformedToolCallArgs(marker))
    const stack = composeTurnMiddleware(malformedToolArgsMiddleware)
    const block = runBeforeToolMiddleware(stack, call({ name: 'kovo_verify', arguments: marker as never }))
    assert.ok(block?.includes('truncated/malformed JSON (900 chars)'), String(block))
    const repaired = runAfterToolMiddleware(stack, call({ name: 'kovo_verify', arguments: marker as never }), okResult('{}')) as ToolExecutionResult & { diagnostics?: Array<{ code: string }> }
    assert.equal(repaired.isError, true)
    assert.equal(repaired.diagnostics?.[0]?.code, 'malformed_tool_args')
    assert.equal(runAfterToolMiddleware(stack, call(), okResult('{}')), undefined)
  })

  test('trace middleware pair records turns and top-level tool results, and never breaks the run', () => {
    const turns: Array<Record<string, unknown>> = []
    const results: Array<Record<string, unknown>> = []
    let used = 0
    const pair = createTraceMiddleware({
      trace: { recordTurn: (t: Record<string, unknown>) => turns.push(t), recordToolResult: (r: Record<string, unknown>) => results.push(r) } as never,
      runId: 'run', assignmentId: 'asg', specialistProfile: 'worker', turnsUsed: () => used,
      model: 'model-x', thinkingLevel: 'low', maxTokens: 1024, protocol: 'responses',
    })
    const stack = composeTurnMiddleware({ name: 'acct', afterTurn: () => { used += 1 } }, pair.turn, pair.toolResult)
    runBeforeTurnMiddleware(stack, [{ role: 'system', content: 'sys', timestamp: 1 }] as unknown as TurnRequestMessages)
    runAfterTurnMiddleware(stack, assistant('hello'))
    assert.equal(turns.length, 1)
    assert.equal(turns[0]!.turnIdx, 1)
    assert.equal(turns[0]!.outputText, 'hello')
    runBeforeToolMiddleware(stack, call())
    runAfterToolMiddleware(stack, call(), okResult('{"exchangeId":"ex-1"}'))
    runAfterToolMiddleware(stack, call({ id: 'child', parent: 'c1' } as never), okResult('{}'))
    assert.equal(results.length, 1, 'nested calls are not traced')
    assert.deepEqual(results[0]!.exchangeIds, ['ex-1'])
    assert.equal(typeof results[0]!.durationMs, 'number')

    const broken = createTraceMiddleware({
      trace: { recordTurn: () => { throw new Error('disk full') }, recordToolResult: () => { throw new Error('disk full') } } as never,
      runId: 'r', assignmentId: 'a', specialistProfile: 's', turnsUsed: () => 1, model: 'm', thinkingLevel: 'off', maxTokens: 1, protocol: 'responses',
    })
    const safe = composeTurnMiddleware(broken.turn, broken.toolResult)
    runAfterTurnMiddleware(safe, assistant('x'))
    assert.equal(runAfterToolMiddleware(safe, call(), okResult('x')), undefined)
  })
})

describe('4. AgentSessionEngine SPI contract & lifecycle parity', () => {
  type Rec = { id: number; status: string; type?: string; reason?: string }
  function io(records: Rec[], opts: { rotated?: () => boolean; waitRotatesAt?: number } = {}) {
    const drafts: unknown[] = []
    let waits = 0
    const driveIo: SessionDriveIO<Rec, Rec> = {
      requestId: 'req',
      input: { type: 'input', content: 'prompt' },
      submit: async draft => { drafts.push(draft); return records.shift()! },
      wait: async submission => submission,
      waitWithAbort: async pending => (++waits === opts.waitRotatesAt ? { rotated: true } : { rotated: false, value: await pending }),
      isRotated: opts.rotated ?? (() => false),
      throwIfAborted: () => undefined,
    }
    return { driveIo, drafts }
  }

  test('createHooks registers nothing for an empty stack and only the tasks a stack needs', () => {
    const engine = createAgentSessionEngine()
    assert.equal(engine.id, 'pi-durable-harness')
    assert.deepEqual(engine.createHooks(composeTurnMiddleware()), [])
    assert.equal(engine.createHooks(composeTurnMiddleware({ name: 't', beforeTool: () => undefined })).length, 1)
    assert.equal(engine.createHooks(composeTurnMiddleware({ name: 'g', afterTurn: () => undefined }, { name: 't', afterTool: () => undefined })).length, 2)
  })

  test('harness hooks delegate to the middleware runners with pi-durable result shapes', async () => {
    const stack = composeTurnMiddleware({
      name: 'all',
      beforeTurn: ctx => ctx.appendUserMessage('steer'),
      onYield: () => 'continue please',
      beforeTool: ({ call: c }) => (c.name === 'x' ? 'blocked' : undefined),
    })
    const [gen, tool] = createAgentSessionEngine().createHooks(stack) as Array<{ handlers: Record<string, (...a: unknown[]) => unknown> }>
    const req = (await gen!.handlers.beforeRequest!({ messages: [] })) as { messages: Array<{ content: string }> }
    assert.deepEqual(req.messages.map(m => m.content), ['steer'])
    assert.deepEqual(await gen!.handlers.onYield!(assistant('a')), { continue: 'continue please' })
    assert.deepEqual(await tool!.handlers.beforeTool!(call({ name: 'x' })), { block: 'blocked' })
    assert.equal(await tool!.handlers.beforeTool!(call()), undefined)
    assert.equal(await tool!.handlers.afterTool!(call(), okResult('ok')), undefined)
  })

  test('drive resumes interrupted (continue) and aborted (re-input) runs until terminal', async () => {
    const { driveIo, drafts } = io([
      { id: 7, status: 'unanswered', type: 'input', reason: 'interrupted' },
      { id: 8, status: 'unanswered', type: 'input', reason: 'aborted' },
      { id: 9, status: 'done', type: 'input' },
    ])
    const out = await createAgentSessionEngine().drive(driveIo)
    assert.deepEqual(out, { rotated: false, value: { id: 9, status: 'done', type: 'input' } })
    assert.deepEqual(drafts, [
      { type: 'input', content: 'prompt', requestId: 'req' },
      { type: 'continue', requestId: 'req:resume:7' },
      { type: 'input', content: 'prompt', requestId: 'req:resume:8' },
    ])
  })

  test('drive stops on wall-clock rotation (during a wait or between resumes) and keeps turn_limit terminal', async () => {
    const engine = createAgentSessionEngine()
    assert.deepEqual(await engine.drive(io([{ id: 1, status: 'done' }], { waitRotatesAt: 1 }).driveIo), { rotated: true })
    const between = io([{ id: 2, status: 'unanswered', reason: 'interrupted' }], { rotated: () => true })
    assert.deepEqual(await engine.drive(between.driveIo), { rotated: true })
    assert.equal(between.drafts.length, 1)
    const limit = await engine.drive(io([{ id: 3, status: 'unanswered', reason: 'turn_limit' }]).driveIo)
    assert.deepEqual(limit, { rotated: false, value: { id: 3, status: 'unanswered', reason: 'turn_limit' } })
  })
})

const MOVED = [
  ['agent-tool-registry', 'tools'], ['exploiter-tools', 'tools'], ['ptc-exploiter', 'tools'], ['ptc-rpc', 'tools'],
  ['skills', 'tools'], ['agent-session', 'agent'], ['agent-prompts', 'agent'], ['agent-trace', 'agent'],
] as const

describe('5. Shim retirement (W4-D) for the 8 moved flat modules', () => {
  for (const [name, dir] of MOVED) {
    test(`src/server/${name}.ts D3=A shim is retired and the canonical module carries the runtime exports`, async () => {
      assert.equal(existsSync(join(REPO_ROOT, 'src/server', `${name}.ts`)), false, `${name}: flat D3=A shim must be deleted after W4-D`)
      const canonicalText = readFileSync(join(REPO_ROOT, `src/server/runtime/${dir}/${name}.ts`), 'utf8')
      assert.equal(/^export \* from '[^']+'\n?$/.test(canonicalText), false, `${name}: canonical module must be the real module`)
      const canonical = await import(`../src/server/runtime/${dir}/${name}.ts`) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0)
    })
  }
})

describe('6. Scoped W2-C move-ledger entries', () => {
  test('exactly the 8 runtime/tools + runtime/agent W2 moves, all resolvable and shim-expiring at W4-D', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    const mine = ledger.moves.filter(m => m.wave === 'W2' && (m.to.startsWith('src/server/runtime/tools/') || m.to.startsWith('src/server/runtime/agent/')))
    assert.deepEqual(
      mine.map(m => `${m.from}->${m.to}`).sort(),
      MOVED.map(([name, dir]) => `src/server/${name}.ts->src/server/runtime/${dir}/${name}.ts`).sort(),
    )
    for (const m of mine) {
      assert.equal(m.kind, 'move')
      assert.equal(m.shimExpiresWave, 'W4-D')
      assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
    }
  })
})
