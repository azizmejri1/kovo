/**
 * Stream S0 smoke suite: fast static AST boundary gate + zero-LLM mock-provider foundation.
 *
 *   1. `scripts/check-boundaries-fast.ts` PASSES on the real repo and FAILS (exit 1, exact `file:line`)
 *      on a synthetic non-literal RegExp construction; its allowlists stay in parity with
 *      `tests/boundaries.test.ts` §11.
 *   2. The prompt-aware `createMockResponsesServer()` adapter serves Responses API JSON + SSE through the
 *      Synth-LLM wire serializer (reasoning, tool calls, pings, per-session steps). Wire faults, chaos, and
 *      property coverage live in the Synth-LLM suites (`tests/sim/synth-llm-*.test.ts`).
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
import { createMockResponsesServer } from './mock-provider.ts'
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
// 2. Prompt-aware mock adapter over the Synth-LLM wire serializer
// ---------------------------------------------------------------------------------------------

function sseTypes(text: string): string[] {
  return text.split('\n\n').flatMap(block => block.split('\n').filter(l => l.startsWith('event: ')).map(l => l.slice(7)))
}

test('prompt-aware mock adapter frames JSON + SSE through the Synth-LLM serializer (reasoning, pings, session steps)', async t => {
  const mock = await createMockResponsesServer({
    strategy: (ctx: MockRequestContext) => ctx.systemPrompt.includes('owner')
      ? { kind: 'tool_calls', reasoning: 'baseline first', calls: [{ name: 'http_send', arguments: { path: `/s${ctx.sessionStep}` } }] }
      : undefined,
  })
  t.after(() => mock.close())
  const post = (body: unknown): Promise<Response> =>
    fetch(`${mock.baseUrl}/responses`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  const tools = [{ type: 'function', name: 'http_send', parameters: { type: 'object' } }]
  type Out = { output: Array<Record<string, unknown>> }
  const json = await (await post({ instructions: 'asset owner', input: 'go', tools, prompt_cache_key: 'k1' })).json() as Out
  assert.deepEqual(json.output.map(i => i.type), ['reasoning', 'function_call'])
  assert.equal(JSON.parse(String(json.output[1]!.arguments)).path, '/s0')
  const sse = await (await post({ instructions: 'asset owner', input: 'go', tools, prompt_cache_key: 'k1', stream: true })).text()
  const types = sseTypes(sse)
  assert.equal(types[0], 'response.created')
  assert.ok(types.includes('response.reasoning_summary_text.delta'))
  assert.ok(types.includes('response.function_call_arguments.done'))
  assert.equal(types.at(-1), 'response.completed')
  assert.ok(sse.includes('/s1'), 'session step advances per session key')
  const ping = await (await post({ input: 'ping', tools: [{ type: 'function', name: 'kovo_connection' }] })).json() as Out
  assert.equal(ping.output[0]!.name, 'kovo_connection')
  const fallback = await (await post({ instructions: 'other', input: 'go' })).json() as Out
  assert.equal(fallback.output[0]!.type, 'message')
  assert.deepEqual(mock.telemetry.requests.map(r => r.callIndex), [0, 1, -1, 2])
})
