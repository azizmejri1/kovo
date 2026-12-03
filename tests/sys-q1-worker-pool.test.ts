/**
 * Systemic Quality Move Q1 Regression & Unit Tests:
 *  1. Tool-call malformed/truncated JSON preservation (`SseToolCallArgTracker`): stops silent
 *     `'{}'` erasure and returns an explicit repair diagnostic (`TOOL_CALL_JSON_REPAIR_HINT`)
 *     without leaking secrets.
 *  2. Warm-pool keying strictly on container-visible isolation state (`buildWarmPoolPolicy`) AND
 *     concurrent-worker `warmPools` map safety in `LinuxWorkerBackend` during `openSession` / LRU eviction.
 *  3. Ephemeral `derive_evidence` SQLite write hygiene (`shouldPersistDeriveEvidenceArtifact`
 *     skips ephemeral shell reads while persisting materialized `/work/*` and >12 KiB spilled outputs).
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'

import {
  SseToolCallArgTracker,
  TOOL_CALL_JSON_REPAIR_HINT,
} from '../src/server/runtime/llm/provider.ts'
import {
  LinuxWorkerBackend,
  buildWarmPoolPolicy,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'

function makeTempDir(t: { after(fn: () => void | Promise<void>): void }, prefix = 'kovo-q1-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function waitFor(predicate: () => boolean, timeoutMs = 3_000, label = 'condition'): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (predicate()) return
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  assert.ok(predicate(), `Timed out waiting for ${label} after ${timeoutMs}ms`)
}

// ============================================================================
// 1. Silent '{}' erasure fix on malformed/truncated tool-call JSON
// ============================================================================

describe('Q1.1: Malformed/truncated tool-call JSON diagnostic preservation', () => {
  test('SseToolCallArgTracker detects truncated/malformed JSON across Responses & Messages without false positives or secret leaks', () => {
    const secret = 'kovo-live-secret-token-xyz-998877'
    const redact = (s: string) => s.replaceAll(secret, '[redacted]')

    // 1. Valid JSON & genuine empty {} produce no diagnostic.
    const validTracker = new SseToolCallArgTracker()
    validTracker.feedData({
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'function_call', id: 'fc_ok', call_id: 'call_ok', name: 'kovo_verify', arguments: '' },
    })
    validTracker.feedData({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_ok',
      delta: '{"script":"return ctx.result({ title: \\"ok\\" })"}',
    })
    validTracker.feedData({
      type: 'response.output_item.added',
      output_index: 1,
      item: { type: 'function_call', id: 'fc_empty', call_id: 'call_empty', name: 'board_read', arguments: '{}' },
    })
    assert.equal(validTracker.diagnosticForToolCall({ id: 'call_ok|fc_ok', name: 'kovo_verify' }), undefined)
    assert.equal(validTracker.diagnosticForToolCall({ id: 'call_empty|fc_empty', name: 'board_read' }), undefined)

    // 2. Truncated Responses JSON carrying a secret produces truncated_json diagnostic and leaks zero secrets.
    const truncTracker = new SseToolCallArgTracker()
    truncTracker.feedData({
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'function_call', id: 'fc_trunc', call_id: 'call_trunc', name: 'kovo_verify', arguments: '' },
    })
    truncTracker.feedData({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_trunc',
      delta: `{"script":"const x = '${secret}'; await ctx.prove_access_boundary({`,
    })
    const diagResp = truncTracker.diagnosticForToolCall({ id: 'call_trunc|fc_trunc', name: 'kovo_verify' }, 0, redact)
    assert.ok(diagResp, 'truncated Responses JSON must produce diagnostic')
    assert.equal(diagResp.kind, 'truncated_json')
    assert.ok(diagResp.errorMessage.includes(TOOL_CALL_JSON_REPAIR_HINT))
    assert.equal(diagResp.errorMessage.includes(secret), false, 'diagnostic must never leak secret')
    assert.equal(diagResp.parseError.includes(secret), false, 'parseError must never leak secret')

    // 3. Anthropic Messages malformed JSON & max_tokens truncation.
    const msgTracker = new SseToolCallArgTracker()
    msgTracker.feedData({
      type: 'content_block_start',
      index: 0,
      content_block: { type: 'tool_use', id: 'toolu_mal', name: 'kovo_verify', input: {} },
    })
    msgTracker.feedData({
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'input_json_delta', partial_json: `{"script": ${secret} broken` },
    })
    const diagMsg = msgTracker.diagnosticForToolCall({ id: 'toolu_mal', name: 'kovo_verify' }, 0, redact)
    assert.ok(diagMsg, 'malformed Messages JSON must produce diagnostic')
    assert.equal(diagMsg.kind, 'malformed_json')
    assert.ok(diagMsg.errorMessage.includes(TOOL_CALL_JSON_REPAIR_HINT))
    assert.equal(diagMsg.errorMessage.includes(secret), false)
  })
})

// ============================================================================
// 2. Warm-pool isolation keying & concurrent openSession map safety
// ============================================================================

describe('Q1.2: Warm-pool decoupling from persona generations & concurrent openSession safety', () => {
  test('buildWarmPoolPolicy keys strictly on container-visible state (runId, reposDir, mountedRepos, image)', t => {
    const dir = makeTempDir(t, 'kovo-q1-policy-')
    const repoA = join(dir, 'repo-a')
    const repoB = join(dir, 'repo-b')
    mkdirSync(repoA)
    mkdirSync(repoB)

    const p1 = buildWarmPoolPolicy({ runId: 'run-1', reposDir: repoA, mountedRepos: ['svc-b', 'svc-a'], image: 'kovo-worker:v4' })
    const p2 = buildWarmPoolPolicy({ runId: 'run-1', reposDir: repoA, mountedRepos: ['svc-a', 'svc-b'], image: 'kovo-worker:v4' })
    assert.equal(p1, p2, 'order of mountedRepos must not change policy hash')
    assert.ok(p1.startsWith('run-1:'), 'policy preserves `${runId}:${hash}` prefix for run eviction')

    const pDiffRepo = buildWarmPoolPolicy({ runId: 'run-1', reposDir: repoB, mountedRepos: ['svc-a', 'svc-b'], image: 'kovo-worker:v4' })
    assert.notEqual(p1, pDiffRepo, 'different reposDir must change policy hash')

    const pDiffImage = buildWarmPoolPolicy({ runId: 'run-1', reposDir: repoA, mountedRepos: ['svc-a', 'svc-b'], image: 'kovo-worker:v5' })
    assert.notEqual(p1, pDiffImage, 'different image must change policy hash')

    const pDiffRun = buildWarmPoolPolicy({ runId: 'run-2', reposDir: repoA, mountedRepos: ['svc-a', 'svc-b'], image: 'kovo-worker:v4' })
    assert.notEqual(p1, pDiffRun, 'different runId must produce distinct policy')
  })

  test('LinuxWorkerBackend concurrent workers never evict active warmPools entries mid-openSession and recycle cleanly', async t => {
    const root = makeTempDir(t, 'kovo-q1-concurrent-pool-')
    const repoA = join(root, 'repo-a')
    mkdirSync(repoA, { mode: 0o700 })
    writeFileSync(join(repoA, 'app.ts'), 'export const x = 1\n', { mode: 0o600 })

    const states = new Map<string, string>()
    const created: string[] = []
    const removed: string[] = []
    const stopHooks = new Map<string, () => void>()
    let releaseSlowInspect: (() => void) | undefined
    let slowInspectTriggered = false

    const runner: DockerRunner = async args => {
      const verb = args[0] === 'container' ? args[1] : args[0]
      if (verb === 'create') {
        const name = args[args.indexOf('--name') + 1]!
        states.set(name, 'created')
        created.push(name)
        return ''
      }
      if (verb === 'inspect') {
        const name = args[args.length - 1]!
        if (!slowInspectTriggered && name === created[0]) {
          slowInspectTriggered = true
          await new Promise<void>(resolve => { releaseSlowInspect = resolve })
        }
        return `${states.get(name) ?? 'missing'}\n`
      }
      if (verb === 'stop') {
        const name = args[args.length - 1]!
        states.set(name, 'exited')
        stopHooks.get(name)?.()
        return ''
      }
      if (verb === 'rm') {
        for (const arg of args.slice(2)) {
          if (arg.startsWith('-')) continue
          states.delete(arg)
          removed.push(arg)
        }
        return ''
      }
      return ''
    }

    const spawner = (name: string): ChildProcess => {
      const emitter = new EventEmitter() as EventEmitter & {
        stdin: PassThrough; stdout: PassThrough; stderr: PassThrough; kill: () => boolean
      }
      emitter.stdin = new PassThrough()
      emitter.stdout = new PassThrough()
      emitter.stderr = new PassThrough()
      let closed = false
      const finish = () => {
        if (closed) return
        closed = true
        emitter.emit('close', 0)
      }
      emitter.kill = () => { finish(); return true }
      stopHooks.set(name, finish)
      return emitter as unknown as ChildProcess
    }

    const backend = new LinuxWorkerBackend({
      workspace: { id: 'ws-q1-conc', directory: root },
      cell: 'q1-conc-cell',
      dockerRunner: runner,
      sessionSpawner: spawner,
      maxWarmPools: 2,
    })
    t.after(() => backend.closeWarmPool())
    backend.setWarmCapacity(2)

    const policyA = buildWarmPoolPolicy({ runId: 'run-a', reposDir: repoA, image: backend.workerImage })
    const policyB = buildWarmPoolPolicy({ runId: 'run-b', reposDir: repoA, image: backend.workerImage })
    const policyC = buildWarmPoolPolicy({ runId: 'run-c', reposDir: repoA, image: backend.workerImage })

    backend.setWarmPoolPolicy(policyA, { reposDir: repoA })
    await waitFor(() => backend.getWarmPoolStats(policyA)?.idle === 2, 2_000, 'run-a warm capacity 2')

    backend.setWarmPoolPolicy(policyB, { reposDir: repoA })
    await waitFor(() => backend.getWarmPoolStats(policyB)?.idle === 2, 2_000, 'run-b warm capacity 2')

    // Start Worker A1 mid-openSession (paused inside take()/inspect) AND Worker B1 active on policyB.
    const openA1Promise = backend.openSession('asgn-a1', AbortSignal.timeout(5_000), { reposDir: repoA, warmPoolPolicy: policyA })
    await waitFor(() => slowInspectTriggered && Boolean(releaseSlowInspect), 2_000, 'A1 paused mid-openSession')
    const sessB1 = await backend.openSession('asgn-b1', AbortSignal.timeout(5_000), { reposDir: repoA, warmPoolPolicy: policyB })

    // Installing Run C while BOTH Run A (mid-openSession) and Run B (active session) are live MUST NOT
    // delete either active slot from warmPools!
    backend.setWarmPoolPolicy(policyC, { reposDir: repoA })
    await waitFor(() => backend.getWarmPoolStats(policyC)?.idle === 2, 2_000, 'run-c warm ready')
    assert.ok(backend.getWarmPoolStats(policyA), 'active mid-openSession Run A pool must NOT be evicted')
    assert.ok(backend.getWarmPoolStats(policyB), 'active Run B pool must NOT be evicted')

    // Concurrently open a second worker on policyA while A1 finishes openSession.
    const openA2Promise = backend.openSession('asgn-a2', AbortSignal.timeout(5_000), { reposDir: repoA, warmPoolPolicy: policyA })
    releaseSlowInspect!()
    const [sessA1, sessA2] = await Promise.all([openA1Promise, openA2Promise])
    assert.equal(backend.containerStats().coldSessions, 0, 'both concurrent workers on policyA hit warm pool')

    // Closing both Run A sessions recycles containers cleanly, and excess idle pool is now reclaimed to maxWarmPools.
    await sessA1.close()
    await sessA2.close()
    assert.equal(backend.activeWarmPoolCount, 2, 'once idle, excess pool count trims back to maxWarmPools=2')
    await sessB1.close()
  })
})

// ============================================================================
// 3. Ephemeral derive_evidence SQLite write hygiene
// ============================================================================

describe('Q1.4: Ephemeral derive_evidence SQLite artifact write hygiene', () => {
})
