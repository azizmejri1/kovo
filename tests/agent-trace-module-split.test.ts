/**
 * agent-trace.ts is a backward-compatible facade over agent-trace-{schema,values,redaction,store,reader}.ts.
 * Locks the public runtime surface, re-export identity, and the end-to-end write → read round trip.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/runtime/agent/agent-trace.ts'
import * as reader from '../src/server/runtime/agent/agent-trace-reader.ts'
import * as redaction from '../src/server/runtime/agent/agent-trace-redaction.ts'
import * as schema from '../src/server/runtime/agent/agent-trace-schema.ts'
import * as values from '../src/server/runtime/agent/agent-trace-values.ts'

test('agent-trace facade keeps the exact public runtime export surface', () => {
  assert.deepEqual(Object.keys(facade).sort(), [
    'SecretRegistry',
    'clearRegisteredSecrets',
    'createAgentTrace',
    'defaultSecretRegistry',
    'lifecycleKinds',
    'maxTraceEventBytes',
    'maxTracePreviewBytes',
    'readBlob',
    'readTrace',
    'redactTraceText',
    'registerSecret',
    'sha256Hex',
    'traceSchemaVersion',
    'truncateUtf8',
  ])
})

test('agent-trace facade re-exports the sub-module bindings by identity', () => {
  assert.equal(facade.SecretRegistry, redaction.SecretRegistry)
  assert.equal(facade.defaultSecretRegistry, redaction.defaultSecretRegistry)
  assert.equal(facade.readTrace, reader.readTrace)
  assert.equal(facade.sha256Hex, values.sha256Hex)
  assert.equal(facade.truncateUtf8, values.truncateUtf8)
  assert.equal(facade.lifecycleKinds, schema.lifecycleKinds)
  assert.equal(facade.traceSchemaVersion, 1)
  assert.equal(facade.maxTracePreviewBytes, 4 * 1024)
  assert.equal(facade.maxTraceEventBytes, 128 * 1024)
})

test('split agent-trace modules round-trip a redacted trace through write, blob, and read', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-agent-trace-split-'))
  try {
    const secrets = new facade.SecretRegistry()
    const placeholder = secrets.register('session', 'victim', 'split-canary-value-123')
    assert.equal(placeholder, '<<SECRET:session:victim>>')
    let clock = 1_000
    const trace = facade.createAgentTrace({
      dir,
      secrets,
      now: () => clock++,
      manifest: {
        gitSha: 'split-sha',
        app: 'demo',
        model: 'm',
        systemPrompt: 'system split-canary-value-123',
      },
    })
    assert.equal(trace.enabled, true)
    trace.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 0,
      deltaMessages: { note: 'split-canary-value-123' },
    })
    trace.recordToolResult({
      assignmentId: 'a',
      turnIdx: 0,
      callId: 'c',
      name: 'tool',
      exchangeIds: ['x1', ''],
    })
    trace.recordPlannerDecision({ roundIdx: 2, inputStateHash: 'h' })
    trace.recordLifecycle('verdict', { ok: true })
    const size = trace.closeTrace()
    assert.equal(size.events, 4)
    assert.equal(size.blobs, 1)

    const read = facade.readTrace(dir)
    assert.deepEqual(read.issues, [])
    assert.deepEqual(
      read.events.map(event => event.type),
      ['turn', 'tool_result', 'planner_decision', 'lifecycle'],
    )
    const turn = read.events[0]
    assert.equal(
      turn?.type === 'turn' && turn.deltaMessages?.inline,
      '{"note":"<<SECRET:session:victim>>"}',
    )
    const toolResult = read.events[1]
    assert.deepEqual(toolResult?.type === 'tool_result' && toolResult.exchangeIds, ['x1'])
    assert.equal(read.manifest?.gitSha, 'split-sha')
    assert.equal(read.manifest?.endedAtMs !== null, true)
    const systemPromptHash = read.manifest?.systemPromptHash ?? ''
    assert.equal(facade.readBlob(dir, systemPromptHash), 'system <<SECRET:session:victim>>')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
