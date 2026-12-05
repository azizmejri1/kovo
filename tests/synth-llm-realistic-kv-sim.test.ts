/**
 * Synth-LLM realistic-KV wire simulation + arbitrary-caps render-exemption audit ($0 LLM, 127.0.0.1 only).
 *
 *   1. Prefix-block caching: append-only sessions reuse >= 85% of input; a periodically rewritten early item collapses it.
 *   2. Anthropic breakpoint caching: a breakpoint on the stable prefix reads cache; one on an ephemeral trailing item
 *      never does.
 *   3. A simulated 32K context window returns a realistic HTTP 400 overflow the product classifies as `context_overflow`.
 *   4. `check-no-arbitrary-caps.ts --audit-render-exemptions --json` inventories known blind spots while the default
 *      ratchet stays green.
 *   5. `bench-compaction-ab.ts --stage wire` emits one structured scorecard per arm.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { after, before, test } from 'node:test'
import { runWireStage } from '../scripts/bench-compaction-ab.ts'
import { scanRenderBlindSpotsSource } from '../scripts/check-no-arbitrary-caps.ts'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { JsonRecord, SynthKvConfig } from '../scripts/lib/synth-llm/types.ts'

const ack: SynthPolicy = {
  id: 'scripted',
  plan: () => ({ kind: 'text', text: 'ack', label: 'kv:ack' }),
}
const TOOLS = [
  { type: 'function', name: 'read_file', parameters: { type: 'object', properties: {} } },
]
const filler = (seed: number, chars: number): string =>
  Array.from({ length: Math.ceil(chars / 16) }, (_, i) => `r${seed}_${i}_xxxxxxxx`)
    .join(' ')
    .slice(0, chars)

let server: SynthLlmServer
let n = 0
before(async () => {
  server = await createSynthLlmServer()
})
after(async () => {
  await server.close()
})

function session(kv: boolean | SynthKvConfig): { sid: string; url: string } {
  const sid = `kv-${++n}`
  server.registerSession(sid, { policy: ack, seed: sid, realisticKv: kv })
  return { sid, url: `${server.baseUrlFor(sid)}/responses` }
}

async function post(
  url: string,
  input: JsonRecord[],
): Promise<{ status: number; json: JsonRecord }> {
  const body = {
    model: 'kovo-synth',
    instructions: filler(0, 4000),
    tools: TOOLS,
    input,
    stream: false,
  }
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kv-sim' },
    body: JSON.stringify(body),
  })
  return { status: res.status, json: (await res.json()) as JsonRecord }
}

function turnItems(t: number, mutate?: string): JsonRecord[] {
  return [
    { type: 'function_call', call_id: `c${t}`, name: 'read_file', arguments: `{"t":${t}}` },
    { type: 'function_call_output', call_id: `c${t}`, output: mutate ?? filler(t, 3000) },
  ]
}

async function prefixRun(mutateEvery: number | null): Promise<number> {
  const { sid, url } = session(true)
  const history: JsonRecord[] = [{ role: 'user', content: 'audit the authorized target' }]
  for (let t = 0; t < 30; t++) {
    history.push(...turnItems(t))
    if (mutateEvery !== null && t > 0 && t % mutateEvery === 0) {
      history[2] = { type: 'function_call_output', call_id: 'c0', output: filler(1000 + t, 3000) }
    }
    const res = await post(url, history)
    assert.equal(res.status, 200)
  }
  const kv = server.getTelemetry(sid).kv!
  assert.equal(kv.requests, 30)
  return kv.cachedInputTokens / kv.inputTokens
}

test('prefix-block caching: append-only sessions reach >= 0.85 hit rate; rewriting messages[2] collapses it', async () => {
  const appendOnly = await prefixRun(null)
  assert.ok(appendOnly >= 0.85, `append-only hit rate ${appendOnly}`)
  const mutated = await prefixRun(4)
  assert.ok(mutated < appendOnly - 0.15, `mutated hit rate ${mutated} vs ${appendOnly}`)
})

test('prefix-block caching floors reuse to 64-token blocks and reports it as OpenAI cached_tokens', async () => {
  const { url } = session({ mode: 'prefix-block', blockTokens: 64 })
  const history: JsonRecord[] = [{ role: 'user', content: 'go' }, ...turnItems(0)]
  await post(url, history)
  const res = await post(url, [...history, ...turnItems(1)])
  const usage = res.json.usage as JsonRecord
  const cached = Number((usage.input_tokens_details as JsonRecord).cached_tokens)
  assert.ok(cached > 0 && cached % 64 === 0, `cached ${cached}`)
  assert.ok(cached <= Number(usage.input_tokens))
  assert.equal(usage.cache_read_input_tokens, undefined, 'prefix mode keeps the OpenAI wire shape')
})

test('legacy sessions without realisticKv keep the deterministic stub usage', async () => {
  const sid = `kv-${++n}`
  server.registerSession(sid, { policy: ack, seed: sid })
  const res = await post(`${server.baseUrlFor(sid)}/responses`, [{ role: 'user', content: 'go' }])
  const usage = res.json.usage as JsonRecord
  assert.equal(usage.input_tokens, 120)
  assert.deepEqual(usage.input_tokens_details, { cached_tokens: 0 })
  assert.equal(server.getTelemetry(sid).kv, undefined)
})

const EPHEMERAL = { type: 'ephemeral' }

async function breakpointRun(onTrailing: boolean): Promise<{ reads: number[]; writes: number[] }> {
  const { url } = session(true)
  const stable: JsonRecord[] = [
    { role: 'user', content: filler(1, 6000) },
    { role: 'assistant', content: filler(2, 6000) },
  ]
  const reads: number[] = []
  const writes: number[] = []
  for (let t = 0; t < 6; t++) {
    const trailing: JsonRecord = {
      role: 'user',
      content: [{ type: 'input_text', text: `status tick ${t} ${filler(t, 400)}` }],
    }
    const input = onTrailing
      ? [
          ...stable,
          {
            ...trailing,
            content: [{ ...(trailing.content as JsonRecord[])[0], cache_control: EPHEMERAL }],
          },
        ]
      : [stable[0]!, { ...stable[1]!, cache_control: EPHEMERAL }, trailing]
    const res = await post(url, input)
    assert.equal(res.status, 200)
    const usage = res.json.usage as JsonRecord
    reads.push(Number(usage.cache_read_input_tokens))
    writes.push(Number(usage.cache_creation_input_tokens))
  }
  return { reads, writes }
}

test('anthropic breakpoints: stable-prefix breakpoint reads cache, ephemeral trailing breakpoint never does', async () => {
  const before = await breakpointRun(false)
  assert.equal(before.reads[0], 0)
  assert.ok(before.writes[0]! > 0)
  for (const r of before.reads.slice(1)) assert.ok(r > 0, `stable breakpoint reads ${before.reads}`)
  assert.ok(before.writes.slice(1).every(w => w === 0))
  const trailing = await breakpointRun(true)
  assert.ok(
    trailing.reads.every(r => r === 0),
    `trailing breakpoint reads ${trailing.reads}`,
  )
  assert.ok(trailing.writes.every(w => w > 0))
})

test('anthropic breakpoints: more than 4 cache_control blocks is a 400 invalid request', async () => {
  const { url } = session(true)
  const input = Array.from({ length: 5 }, (_, i) => ({
    role: 'user',
    content: `m${i}`,
    cache_control: EPHEMERAL,
  }))
  const res = await post(url, input)
  assert.equal(res.status, 400)
  assert.equal((res.json.error as JsonRecord).type, 'invalid_request_error')
})

test('contextWindowTokens = 32_000 returns HTTP 400 context overflow once exceeded', async () => {
  const { sid, url } = session({ contextWindowTokens: 32_000 })
  const small = await post(url, [{ role: 'user', content: filler(1, 20_000) }])
  assert.equal(small.status, 200)
  const big = await post(url, [{ role: 'user', content: filler(1, 140_000) }])
  assert.equal(big.status, 400)
  const err = big.json.error as JsonRecord
  assert.equal(err.code, 'context_length_exceeded')
  assert.equal(err.type, 'invalid_request_error')
  // The product's provider classifier maps this body to `context_overflow` (maximum context length phrasing).
  assert.match(String(err.message), /maximum context length is 32000 tokens/)
  const t = server.getTelemetry(sid)
  assert.equal(t.kv!.overflowErrors, 1)
  assert.equal(t.faultsByKind['kv:context_overflow'], 1)
})

test('bench-compaction-ab wire stage emits a structured scorecard per arm', async () => {
  const out = await runWireStage({ turns: 30, arms: ['legacy-24t', '32K', '400K'] })
  assert.deepEqual(
    out.arms.map(a => a.arm),
    ['legacy-24t', '32K', '400K'],
  )
  for (const a of out.arms) {
    for (const k of ['cacheHitRate', 'citationRetentionRate', 'crossingRate128k'] as const) {
      assert.ok(a[k] >= 0 && a[k] <= 1, `${a.arm}.${k}=${a[k]}`)
    }
    assert.ok(a.inputTokens > 0 && a.cachedInputTokens <= a.inputTokens && a.estimatedUsd > 0)
  }
  const [, k32, k400] = out.arms
  assert.ok(k32!.folds > k400!.folds, 'smaller window folds more')
})

const capsCheck = (...args: string[]) =>
  spawnSync(process.execPath, ['scripts/check-no-arbitrary-caps.ts', ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })

test('arbitrary-caps render audit inventories blind spots while the default ratchet stays green', () => {
  assert.equal(capsCheck().status, 0)
  const audit = capsCheck('--audit-render-exemptions', '--json')
  assert.equal(audit.status, 0, 'diagnostic mode never fails the default gate')
  const report = JSON.parse(audit.stdout) as {
    ratchetOk: boolean
    hits: Array<{ rule: string; file: string; line: number }>
  }
  assert.equal(report.ratchetOk, true)
  const at = (file: string, rule: string): number[] =>
    report.hits.filter(h => h.file.endsWith(file) && h.rule === rule).map(h => h.line)
  // C22-W1 retired the fixed-window WorkingSetMemo render caps: the ContextCompactor is token-metered.
  assert.deepEqual(
    at('engine/swarm-worker.ts', 'RENDER-NOT-LANE'),
    [],
    'swarm-worker working-set render caps',
  )
  // C21 W1-B retired the literal REPL-pool clamp and the per-section architecture-map micro-caps.
  assert.equal(
    at('engine/live-adapters.ts', 'INLINE-MIN-CLAMP').length,
    0,
    'live-adapters capacity clamp',
  )
  assert.equal(at('engine/app-knowledge-index.ts', 'EVASIVE-CAP-CONST').length, 0)
  assert.equal(
    capsCheck('--strict-render').status,
    1,
    'strict mode fails until C22-W1 cleans the render caps',
  )
})

test('render audit scanner: lane / physical annotations exempt, prefix-evading names and literal clamps hit', () => {
  const src = [
    'const DEFAULT_A = 3 // kovo-cap: render:some-reason',
    'const DEFAULT_B = 3 // kovo-cap: render:lane=prompt.map',
    'const ITEMS_PER_PAGE = 8',
    'const ROWS_MAX = 9 // kovo-cap: physical:rows_guard',
    'const LIST_MAX_ITEMS = 5',
    'const BYTES_PER_ROW_BYTES = 5',
    'const ratio = Math.min(1, x)',
    'const cap = Math.min(4, y)',
    'const laned = Math.min(4, y) // kovo-cap: render:lane=engine.capacity',
  ].join('\n')
  const hits = scanRenderBlindSpotsSource(src, 'engine/x.ts').map(h => `${h.line}:${h.rule}`)
  assert.deepEqual(hits, [
    '1:RENDER-NOT-LANE',
    '3:EVASIVE-CAP-CONST',
    '5:EVASIVE-CAP-CONST',
    '8:INLINE-MIN-CLAMP',
  ])
  assert.deepEqual(
    scanRenderBlindSpotsSource('const cap = Math.min(4, y)', 'orchestration/x.ts'),
    [],
    'inline clamps are scoped to engine/',
  )
})
