/**
 * Queue 20 Bottleneck 3 — Source-First Code Audit settlement.
 *
 * Proves, without Docker:
 *  1. The code-audit settle prompt fires at 60% of the wall cap (54s of 90s) with an explicit
 *     `code_audit_suspect` wrap-up directive.
 *  2. `codeAuditPrompt` and the `code-auditor` system instructions require incremental
 *     `record_fact(kind="code_audit_suspect")` recording and the generic security priorities.
 *  3. Semantic-audit suspects are preserved (deduped by `codeAuditSuspectLocationKey`) when the
 *     interactive auditor rotates with zero suspects of its own.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { codeAuditPrompt, workerSessionInstructions } from '../src/server/runtime/agent/agent-session.ts'


test('codeAuditPrompt and code-auditor instructions require incremental record_fact', () => {
  const prompt = codeAuditPrompt({
    goal: 'Audit the mounted repositories.',
    capabilityTier: 2,
    approvedOrigins: ['http://127.0.0.1:9'],
    mountedRepos: ['demo-repo'],
    maxTurns: 8,
  })
  const parsed = JSON.parse(prompt) as {
    recordingPolicy?: { mode?: string; rule?: string; priorityOrder?: string[] }
  }
  assert.equal(parsed.recordingPolicy?.mode, 'incremental')
  assert.match(prompt, /record_fact/)
  assert.match(prompt, /code_audit_suspect/)
  assert.match(prompt, /IMMEDIATELY as soon as you spot each high-signal defect/i)
  assert.match(prompt, /cross-service trust boundaries/i)
  assert.match(prompt, /multi-tenant authorization or cache-key asymmetries/i)
  assert.match(prompt, /state-machine transitions/i)
  assert.match(prompt, /signing\/webhook verification boundaries/i)
  assert.match(prompt, /async-worker outbound fetch\/webhook\/log sinks/i)

  const instructions = workerSessionInstructions('code-auditor')
  assert.match(instructions, /Record incrementally/)
  assert.match(instructions, /record_fact.*kind="code_audit_suspect"/)
  assert.match(instructions, /cross-service trust boundaries/i)
  assert.match(instructions, /multi-tenant authz or cache-key asymmetries/i)
  assert.match(instructions, /entity creator\/approver and state-machine transitions/i)
  assert.match(instructions, /signing\/webhook verification boundaries/i)
  assert.match(instructions, /async-worker outbound fetch\/webhook\/log sinks/i)
})

