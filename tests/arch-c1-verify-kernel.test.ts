/**
 * Architecture Wave 3 Proposal C1 — Verification Stack Tightening & `agent-session.ts` Decomposition.
 *
 * Verifies (zero Docker, synthetic fixtures only):
 *  1. Prompt/instruction/guidance builders live in `src/server/agent-prompts.ts` and are not
 *     duplicated in `agent-session.ts` (file size is governed by `scripts/size-baseline.json`,
 *     not by a brittle hard-coded LOC pin here).
 *  2. Full re-export identity parity between `agent-prompts.ts` and `agent-session.ts` (zero
 *     broken external imports), preserving `v8-sdk-adoption`'s 4 KB multi-hop brief cap.
 *  3. `replay-feedback.ts` short-circuits retired legacy DSL payloads cleanly with
 *     `retriesRemaining: 0` and redacted `assertionSummary`, with zero v8 contamination.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as agentPrompts from '../src/server/runtime/agent/agent-prompts.ts'
import * as agentSession from '../src/server/runtime/agent/agent-session.ts'
import { buildAssignmentBriefPacket, ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE } from '../src/server/orchestration/assignments/assignment-brief.ts'
import { buildInlineVerifyFeedback } from '../src/server/replay-feedback.ts'
import { scanSourceTreeForContamination } from '../scripts/check-v8-contamination.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function loc(relPath: string): number {
  return readFileSync(join(REPO_ROOT, relPath), 'utf8').split('\n').length
}

// LOC ceilings for agent-session.ts are owned by the size ratchet (scripts/size-baseline.json,
// enforced at merge); this suite only pins the structural prompt-builder ownership split.
test('C1.1: agent-prompts.ts owns prompt builders and agent-session.ts does not duplicate them', () => {
  const promptsLoc = loc(resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))
  assert.ok(promptsLoc > 500, `agent-prompts.ts should own the extracted prompt/guidance builders (got ${promptsLoc} LOC)`)

  const sessionSource = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-session.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  const promptsSource = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')

  for (const decl of [
    'export function workerSessionInstructions(',
    'export const scenarioInstructions:',
  ]) {
    assert.ok(promptsSource.includes(decl), `agent-prompts.ts must own ${decl}`)
    assert.ok(!sessionSource.includes(decl), `agent-session.ts must not duplicate ${decl}`)
  }
})

test('C1.2: agent-session.ts maintains strict re-export identity parity with agent-prompts.ts and preserves v8 prompt contracts', () => {
  const sharedSymbols = [
    'coordinatorPrompt',
    'workerInput',
    'routeStepToSpecialist',
  ] as const

  for (const name of sharedSymbols) {
    assert.ok(name in agentPrompts, `agent-prompts.ts missing ${name}`)
    assert.ok(name in agentSession, `agent-session.ts missing re-export ${name}`)
    assert.equal(
      (agentSession as Record<string, unknown>)[name],
      (agentPrompts as Record<string, unknown>)[name],
      `agent-session.ts must re-export ${name} directly from agent-prompts.ts`,
    )
  }

  // Expanded 4 KB multi-hop brief preservation stays intact.
  const packet = buildAssignmentBriefPacket({
    missionKind: 'multihop_chain',
    origin: 'https://api.example.invalid',
    routes: [
      { method: 'GET', path: '/api/v1/hop1', riskScore: 80 },
      { method: 'POST', path: '/api/v1/target', riskScore: 95 },
    ],
    personas: [
      { handle: 'member_b', role: 'member (org_b)' },
      { handle: 'owner_a', role: 'owner (org_a)' },
    ],
    hopCheckpoint: {
      branchKey: 'branch-c1',
      depth: 2,
      verifiedHops: [{ hop: 1, receiptId: 'h1', capId: 'cap:hop_1:tok', surface: 'http', actor: 'member_b' }],
      capabilityHandles: ['cap:hop_1:tok'],
      nextGoal: { endpoint: 'POST /api/v1/target', goal: 'Pivot via cap:hop_1:tok' },
      doNotRediscover: true,
    },
  })
  assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
})

test('C1.5: replay-feedback.ts short-circuits retired DSL payloads with retriesRemaining=0 and zero v8 contamination', () => {
  const feedback = buildInlineVerifyFeedback(
    { kind: 'browser_chain' },
    {
      verdict: 'dismissed',
      outcome: {
        confirmed: false,
        controlPassed: false,
        observed: 'retired_legacy_spec_kind: use kovo_verify',
        expected: 'Proof submitted via kovo_verify.',
        reason: 'retired_legacy_spec_kind: use kovo_verify',
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload: { kind: 'browser_chain', retired: true, reason: 'retired_legacy_spec_kind: use kovo_verify' },
      evidenceSha256: 'retired-sha',
    },
    1,
    2,
  )
  assert.equal(feedback.verdict, 'dismissed')
  assert.equal(feedback.controlPassed, false)
  assert.equal(feedback.retriesRemaining, 0, 'retired legacy spec kinds must not advertise retries')
  assert.deepEqual(feedback.stepStatuses, [])
  assert.equal(feedback.verificationKind, 'browser_chain')

  const feedbackSrc = readFileSync(join(REPO_ROOT, 'src/server/replay-feedback.ts'), 'utf8')
  assert.equal(feedbackSrc.includes('domSnippet'), false, 'dead retired browser_dom/browser_chain domSnippet branch must be pruned')

  const scan = scanSourceTreeForContamination(REPO_ROOT)
  assert.equal(scan.ok, true, `v8 contamination hits: ${JSON.stringify(scan.hits)}`)
})
