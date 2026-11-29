/**
 * Golden characterization: worker ↔ host bridge protocol (`worker/protocol.ts`).
 *
 * Locks in, hermetically (no network / Docker / LLM; the only child processes are local
 * `node worker/bridge.ts` sandboxes over stdin/stdout):
 *  1. Compile-time parity between `worker/protocol.ts`, `worker/analyzers.ts`, the types
 *     re-exported by `worker/bridge.ts`, and the documented wire ↔ host-view relationships.
 *  2. Host Zod schema behavior (`src/server/worker-backend.ts` / `ptc-rpc.ts`) on protocol-typed
 *     payloads: valid payloads accepted (and round-tripped), malformed payloads rejected, and
 *     worker-only / host-injected wire fields stripped by the host view.
 *  3. JSON round-trips of every `SessionMessage` variant.
 *  4. Live NDJSON session + one-shot exchanges with the real worker bridge.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import {
  astVerifyRequestSchema,
  astVerifyResultSchema,
  callGraphRequestSchema,
  callGraphResultSchema,
  callGraphSinkKindSchema,
  offlineScriptRequestSchema,
  offlineScriptResultSchema,
  ptcExecRequestSchema,
  ptcExecResultSchema,
  sastEngineSchema,
  sastFindingSchema,
  sastScanRequestSchema,
  sastScanResultSchema,
  sastSeveritySchema,
  verifyScriptRequestSchema,
  verifyScriptResultSchema,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type * as Analyzers from '../worker/analyzers.ts'
import type * as Bridge from '../worker/bridge.ts'
import type * as P from '../worker/protocol.ts'
import { assertTrue, jsonRoundTrip, type Equal, type MutuallyAssignable, type Parity } from './golden/type-parity.ts'

// ---------------------------------------------------------------------------
// 1. Compile-time parity (fails `tsc --noEmit` on drift; runtime no-ops)
// ---------------------------------------------------------------------------

assertTrue<Equal<P.AnalyzerName, Analyzers.AnalyzerName>>()
assertTrue<Equal<P.CallGraphSinkKind, Analyzers.CallGraphSinkKind>>()
assertTrue<Parity<P.CallGraphNode, Analyzers.CallGraphNodeOut>>()
assertTrue<Parity<P.CallGraphEdge, Analyzers.CallGraphEdgeOut>>()
assertTrue<Parity<P.CallGraphTaintPath, Analyzers.CallGraphTaintPathOut>>()
assertTrue<Parity<Omit<P.CallGraphResult, 'repo' | 'evidencePath' | 'durationMs'>, Analyzers.CallGraphBuildResult>>()

// `worker/bridge.ts` re-exports the protocol types unchanged.
assertTrue<Equal<Bridge.SastEngine, P.SastEngine>>()
assertTrue<Equal<Bridge.SastSeverity, P.SastSeverity>>()
assertTrue<Equal<Bridge.SastFinding, P.SastFinding>>()
assertTrue<Equal<Bridge.SastScanRequest, P.SastScanRequest>>()
assertTrue<Equal<Bridge.SastScanResult, P.SastScanResult>>()
assertTrue<Equal<Bridge.OfflineScriptRequest, P.OfflineScriptRequest>>()
assertTrue<Equal<Bridge.OfflineScriptResult, P.OfflineScriptResult>>()
assertTrue<Equal<Bridge.VerifyScriptRequest, P.VerifyScriptRequest>>()
assertTrue<Equal<Bridge.VerifyScriptResult, P.VerifyScriptResult>>()
assertTrue<Equal<Bridge.PtcExecRequest, P.PtcExecRequest>>()
assertTrue<Equal<Bridge.PtcExecResult, P.PtcExecResult>>()
assertTrue<Equal<Bridge.AstVerifyRequest, P.AstVerifyRequest>>()
assertTrue<Equal<Bridge.AstVerifyResult, P.AstVerifyResult>>()
assertTrue<Equal<Bridge.CallGraphRequest, P.CallGraphRequest>>()
assertTrue<Equal<Bridge.CallGraphResult, P.CallGraphResult>>()

// Documented wire ↔ host-view relationships.
assertTrue<Parity<Omit<P.PtcExecRequest, 'clientCode'>, P.HostPtcExecRequest>>()
assertTrue<Parity<
  Omit<P.VerifyScriptRequest, 'sdkFiles' | 'rpcSocket' | 'rpcTokenFile' | 'rpcContextFile'>,
  Omit<P.HostVerifyScriptRequest, 'title'>
>>()
assertTrue<MutuallyAssignable<P.CallGraphResult, P.HostCallGraphResult> extends true ? false : true>()
assertTrue<P.CallGraphResult extends P.HostCallGraphResult ? true : false>()
assertTrue<P.WorkerJob extends Extract<P.OneShotInput, { files: unknown }> ? true : false>()
assertTrue<Equal<P.SessionOp, 'stage' | 'exec' | 'analyze' | 'sast' | 'script' | 'verify' | 'ptc' | 'ast_verify' | 'call_graph' | 'shutdown'>>()

// ---------------------------------------------------------------------------
// Fixtures (benign synthetic QA values)
// ---------------------------------------------------------------------------

const SAST_FINDING = {
  engine: 'opengrep',
  ruleId: 'kovo.qa.synthetic-rule',
  severity: 'medium',
  file: 'src/app/routes.ts',
  line: 12,
  endLine: 14,
  message: 'Synthetic QA finding.',
  maskedPreview: 'const value = ****',
  cwe: 'CWE-639',
} satisfies P.SastFinding

const SAST_REQUEST = {
  repo: 'acme/web',
  engines: ['opengrep', 'gitleaks'],
  paths: ['src/app'],
  ruleFilter: 'kovo.qa',
  timeoutMs: 30_000,
} satisfies P.SastScanRequest

const SAST_RESULT = {
  repo: 'acme/web',
  enginesRun: ['opengrep'],
  engineStatus: { opengrep: { ok: true, count: 1, durationMs: 40, toolVersion: '1.0.0' } },
  findings: [SAST_FINDING],
  totalFindings: 1,
  truncated: false,
  evidencePath: '/evidence/sast.json',
  durationMs: 41,
} satisfies P.SastScanResult

const TAINT_PATH = {
  entrypointId: 'n1',
  entrypointSymbol: 'GET /api/orders/{id}',
  entrypointFile: 'src/app/orders.ts',
  entrypointLine: 3,
  routeOrAction: '/api/orders/{id}',
  httpMethod: 'GET',
  sinkId: 'n2',
  sinkSymbol: 'db.query',
  sinkFile: 'src/app/orders.ts',
  sinkLine: 9,
  sinkKind: 'db_query',
  callChain: [
    { file: 'src/app/orders.ts', line: 3, symbol: 'handler', role: 'entrypoint' },
    { file: 'src/app/orders.ts', line: 9, symbol: 'db.query', role: 'sink' },
  ],
  dominatingGuards: [],
  partialGuards: [],
  dominatingSanitizers: [],
  isAuthUnguarded: true,
  isInjectionUnsanitized: false,
  missingTenantScope: true,
  isUnguardedPath: true,
  authCheck: 'none',
  ownershipCheck: 'none',
  severity: 'high',
  maskedSnippet: 'db.query(****)',
} satisfies P.CallGraphTaintPath

const CALL_GRAPH_RESULT = {
  repo: 'acme/web',
  filesScanned: 1,
  nodes: [
    { id: 'n1', file: 'src/app/orders.ts', line: 3, symbol: 'handler', kind: 'entrypoint', httpMethod: 'GET', routePath: '/api/orders/{id}', guards: [], sanitizers: [], calls: ['n2'] },
    { id: 'n2', file: 'src/app/orders.ts', line: 9, symbol: 'db.query', kind: 'sink', sinkKind: 'db_query', guards: [], sanitizers: [], calls: [] },
  ],
  edges: [{ fromId: 'n1', toId: 'n2', file: 'src/app/orders.ts', line: 9 }],
  taintPaths: [TAINT_PATH],
  durationMs: 12,
} satisfies P.CallGraphResult

// ---------------------------------------------------------------------------
// 2. Host Zod schema parity
// ---------------------------------------------------------------------------

describe('golden: host Zod enums match protocol unions', () => {
  test('engine / severity / sink-kind option lists', () => {
    assert.deepEqual(sastEngineSchema.options, ['opengrep', 'ast-grep', 'gitleaks', 'trufflehog', 'trivy-fs', 'bandit'])
    assert.deepEqual(sastSeveritySchema.options, ['critical', 'high', 'medium', 'low', 'info'])
    assert.deepEqual(callGraphSinkKindSchema.options, [
      'api_route', 'server_action', 'webhook', 'db_query', 'outbound_fetch', 'redirect', 'postmessage_iframe', 'upload_storage', 'auth_config', 'other',
    ])
  })
})

describe('golden: SAST schemas', () => {
  test('valid protocol payloads parse unchanged', () => {
    assert.deepEqual(sastFindingSchema.parse(SAST_FINDING), SAST_FINDING)
    assert.deepEqual(sastScanRequestSchema.parse(SAST_REQUEST), SAST_REQUEST)
    assert.deepEqual(sastScanResultSchema.parse(SAST_RESULT), SAST_RESULT)
    assert.deepEqual(sastScanRequestSchema.parse({ repo: '.', engines: ['bandit'] }), { repo: '.', engines: ['bandit'] })
  })

  test('malformed scan requests are rejected', () => {
    const rejected = [
      { ...SAST_REQUEST, engines: [] },
      { ...SAST_REQUEST, engines: ['unlisted-engine'] },
      { ...SAST_REQUEST, repo: '../outside' },
      { ...SAST_REQUEST, paths: ['/abs/path'] },
      { ...SAST_REQUEST, paths: ['src/../sibling'] },
      { ...SAST_REQUEST, timeoutMs: 4_999 },
      { ...SAST_REQUEST, timeoutMs: 120_001 },
      { ...SAST_REQUEST, ruleFilter: '' },
    ]
    assert.deepEqual(rejected.map(r => sastScanRequestSchema.safeParse(r).success), rejected.map(() => false))
  })

  test('malformed findings are rejected', () => {
    assert.equal(sastFindingSchema.safeParse({ ...SAST_FINDING, severity: 'urgent' }).success, false)
    assert.equal(sastFindingSchema.safeParse({ ...SAST_FINDING, line: -1 }).success, false)
    assert.equal(sastFindingSchema.safeParse({ ...SAST_FINDING, ruleId: '' }).success, false)
  })
})

describe('golden: script schemas', () => {
  test('offline script request/result round-trip and runtime gate', () => {
    const req = { runtime: 'python', code: 'print(1)', timeoutMs: 1_000 } satisfies P.OfflineScriptRequest
    const res = { runtime: 'node', exitCode: 0, stdout: '1\n', stderr: '', durationMs: 5, timedOut: false } satisfies P.OfflineScriptResult
    assert.deepEqual(offlineScriptRequestSchema.parse(req), req)
    assert.deepEqual(offlineScriptResultSchema.parse(res), res)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, runtime: 'ruby' }).success, false)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, code: '' }).success, false)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, timeoutMs: 60_001 }).success, false)
  })

  test('verify request: host view keeps title; host-injected wire fields are stripped', () => {
    const host = { runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718', title: 'Benign canary verification', timeoutMs: 2_000 } satisfies P.HostVerifyScriptRequest
    assert.deepEqual(verifyScriptRequestSchema.parse(host), host)
    const wire = {
      runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718', timeoutMs: 2_000,
      sdkFiles: [{ name: 'kovo_verify.ts', content: 'export {}' }],
      rpcSocket: '/run/kovo/rpc.sock', rpcTokenFile: '/run/kovo/token', rpcContextFile: '/run/kovo/context.json',
    } satisfies P.VerifyScriptRequest
    assert.deepEqual(Object.keys(verifyScriptRequestSchema.parse(wire)).sort(), ['code', 'nonce', 'runtime', 'timeoutMs'])
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, nonce: 'short' }).success, false)
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, nonce: 'z'.repeat(16) }).success, false)
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, runtime: 'node' }).success, false)
  })

  test('verify result accepts any proof document', () => {
    const res = { runtime: 'ts', exitCode: 0, result: { claims: [{ kind: 'canary_reflected', ok: true }] }, stdout: '', stderr: '', durationMs: 9, timedOut: false } satisfies P.VerifyScriptResult
    assert.deepEqual(verifyScriptResultSchema.parse(res), res)
    assert.equal(verifyScriptResultSchema.safeParse({ ...res, timedOut: undefined }).success, false)
  })

  test('ptc request: clientCode is host-injected and stripped by the host view', () => {
    const wire = { code: 'return 1', clientCode: 'export {}', timeoutMs: 1_000, maxOutputBytes: 1_024 } satisfies P.PtcExecRequest
    const { clientCode: _clientCode, ...host } = wire
    assert.deepEqual(ptcExecRequestSchema.parse(wire), host)
    assert.equal(ptcExecRequestSchema.safeParse({ ...host, maxOutputBytes: 1_023 }).success, false)
    assert.equal(ptcExecRequestSchema.safeParse({ ...host, code: '' }).success, false)
    const res = { ok: true, result: [1, 2], stdout: '', stderr: '', exitCode: 0, durationMs: 3 } satisfies P.PtcExecResult
    assert.deepEqual(ptcExecResultSchema.parse(res), res)
    assert.deepEqual(ptcExecResultSchema.parse({ ...res, ok: false, timedOut: true, error: 'deadline' }), { ...res, ok: false, timedOut: true, error: 'deadline' })
  })
})

describe('golden: AST verify + call-graph schemas', () => {
  const AST_REQUEST = {
    repo: 'acme/web', file: 'src/app/orders.ts', startLine: 3, endLine: 9, engine: 'ast-grep', ruleOrPattern: 'db.query($X)', timeoutMs: 5_000,
  } satisfies P.AstVerifyRequest

  test('AST verify request bounds', () => {
    assert.deepEqual(astVerifyRequestSchema.parse(AST_REQUEST), AST_REQUEST)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, endLine: 2 }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, startLine: 0 }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, engine: 'bandit' }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, timeoutMs: 60_001 }).success, false)
  })

  test('AST verify result round-trip', () => {
    const res = {
      verified: true, engine: 'ast-grep', repo: 'acme/web', file: 'src/app/orders.ts', startLine: 3, endLine: 9,
      matchedLines: [9], codeExcerpt: 'db.query(****)', matchCount: 1, durationMs: 7,
    } satisfies P.AstVerifyResult
    assert.deepEqual(astVerifyResultSchema.parse(res), res)
    assert.equal(astVerifyResultSchema.safeParse({ ...res, matchedLines: [0] }).success, false)
  })

  test('call-graph request bounds', () => {
    const req = {
      repo: 'acme/web', paths: ['src'], maxDepth: 6,
      customGuardPatterns: ['requireTenant'], customSanitizerPatterns: ['toSafeId'],
      customSinkPatterns: [{ pattern: 'ledger.write', sinkKind: 'db_query' }], timeoutMs: 20_000,
    } satisfies P.CallGraphRequest
    assert.deepEqual(callGraphRequestSchema.parse(req), req)
    assert.equal(callGraphRequestSchema.safeParse({ ...req, maxDepth: 1 }).success, false)
    assert.equal(callGraphRequestSchema.safeParse({ ...req, maxDepth: 13 }).success, false)
    assert.equal(callGraphRequestSchema.safeParse({ ...req, customSinkPatterns: [{ pattern: 'x', sinkKind: 'unlisted' }] }).success, false)
  })

  test('call-graph result: host view strips the worker-only taint split flags', () => {
    const parsed = callGraphResultSchema.parse(CALL_GRAPH_RESULT)
    const { isAuthUnguarded: _a, isInjectionUnsanitized: _i, missingTenantScope: _m, ...hostTaintPath } = TAINT_PATH
    const expected: P.HostCallGraphResult = { ...CALL_GRAPH_RESULT, taintPaths: [hostTaintPath] }
    assert.deepEqual(parsed, expected)
    assert.equal(callGraphResultSchema.safeParse({ ...CALL_GRAPH_RESULT, nodes: [{ ...CALL_GRAPH_RESULT.nodes[0], kind: 'unlisted' }] }).success, false)
  })
})

// ---------------------------------------------------------------------------
// 3. Session message variants
// ---------------------------------------------------------------------------

const SESSION_MESSAGES: { [Op in P.SessionOp]: Extract<P.SessionMessage, { op: Op }> } = {
  stage: { id: 'm-stage', op: 'stage', name: 'note.txt', content: 'hello' },
  exec: { id: 'm-exec', op: 'exec', command: 'true', outputs: [], timeoutMs: 1_000 },
  analyze: { id: 'm-analyze', op: 'analyze', tool: 'jwt-inspect', args: {} },
  sast: { id: 'm-sast', op: 'sast', ...SAST_REQUEST },
  script: { id: 'm-script', op: 'script', runtime: 'node', code: 'console.log(1)' },
  verify: { id: 'm-verify', op: 'verify', runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718' },
  ptc: { id: 'm-ptc', op: 'ptc', code: 'return 1', clientCode: 'export {}' },
  ast_verify: { id: 'm-ast', op: 'ast_verify', repo: 'acme/web', file: 'a.ts', startLine: 1, endLine: 1, engine: 'opengrep', ruleOrPattern: 'rule' },
  call_graph: { id: 'm-cg', op: 'call_graph', repo: 'acme/web' },
  shutdown: { id: 'm-shutdown', op: 'shutdown' },
}

describe('golden: session message variants', () => {
  test('every op has exactly one fixture and survives NDJSON serialization', () => {
    assert.deepEqual(Object.keys(SESSION_MESSAGES), ['stage', 'exec', 'analyze', 'sast', 'script', 'verify', 'ptc', 'ast_verify', 'call_graph', 'shutdown'])
    for (const message of Object.values(SESSION_MESSAGES)) {
      const line = JSON.stringify(message)
      assert.equal(line.includes('\n'), false)
      assert.deepEqual(jsonRoundTrip(message), message)
    }
  })

  test('request payloads embedded in session messages satisfy the host schemas', () => {
    const { id: _s, op: _so, ...sast } = SESSION_MESSAGES.sast
    const { id: _a, op: _ao, ...ast } = SESSION_MESSAGES.ast_verify
    const { id: _c, op: _co, ...cg } = SESSION_MESSAGES.call_graph
    assert.equal(sastScanRequestSchema.safeParse(sast).success, true)
    assert.equal(astVerifyRequestSchema.safeParse(ast).success, true)
    assert.equal(callGraphRequestSchema.safeParse(cg).success, true)
  })
})

// ---------------------------------------------------------------------------
// 4. Live bridge exchanges (local sandbox, no network)
// ---------------------------------------------------------------------------

const BRIDGE = join(import.meta.dirname, '..', 'worker', 'bridge.ts')

function runBridge(args: string[], input: string): { status: number | null; stdout: string } {
  const out = spawnSync(process.execPath, [BRIDGE, ...args], { input, encoding: 'utf8', timeout: 20_000 })
  return { status: out.status, stdout: out.stdout }
}

describe('golden: live worker bridge', () => {
  test('session NDJSON exchange: stage, exec, analyze, malformed, unsupported, shutdown', () => {
    const lines = [
      JSON.stringify(SESSION_MESSAGES.stage),
      JSON.stringify({ id: 'e1', op: 'exec', command: 'cat /evidence/note.txt > out.txt; echo done', outputs: ['out.txt', 'missing.txt'] } satisfies P.SessionMessage),
      'not-json',
      JSON.stringify({ id: 'u1', op: 'unsupported_op' }),
      JSON.stringify(SESSION_MESSAGES.analyze),
      JSON.stringify(SESSION_MESSAGES.shutdown),
      JSON.stringify({ id: 'after-shutdown', op: 'shutdown' }),
    ]
    const { status, stdout } = runBridge(['--session'], lines.join('\n') + '\n')
    assert.equal(status, 0)
    const responses = stdout.trim().split('\n').map(line => JSON.parse(line) as P.SessionResponse)
    assert.deepEqual(responses, [
      { id: 'm-stage', ok: true, path: '/evidence/note.txt' },
      { id: 'e1', ok: true, result: { exitCode: 0, stdout: 'done\n', stderr: '', outputs: { 'out.txt': 'hello' }, timedOut: false } },
      { id: 'parse', ok: false, error: 'Invalid NDJSON command.' },
      { id: 'u1', ok: false, error: 'Unsupported worker operation.' },
      { id: 'm-analyze', ok: true, result: { valid: false, error: 'Not a JWT structure.' } },
      { id: 'm-shutdown', ok: true },
    ])
    const execResult = (responses[1] as { result: P.WorkerResult }).result
    assert.deepEqual(Object.keys(execResult).sort(), ['exitCode', 'outputs', 'stderr', 'stdout', 'timedOut'])
  })

  test('one-shot exec job returns a WorkerResult', () => {
    const job = {
      assignmentId: '00000000-0000-4000-8000-000000000001',
      files: [{ name: 'a.txt', content: 'abc' }],
      command: 'cat /evidence/a.txt > r.txt',
      outputs: ['r.txt'],
    } satisfies P.WorkerJob
    const { status, stdout } = runBridge([], JSON.stringify(job satisfies P.OneShotInput))
    assert.equal(status, 0)
    const result = JSON.parse(stdout) as P.WorkerResult
    assert.deepEqual(result, { exitCode: 0, stdout: '', stderr: '', outputs: { 'r.txt': 'abc' }, timedOut: false })
  })
})
