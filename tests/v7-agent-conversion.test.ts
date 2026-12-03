/**
 * v7 agent-conversion (live subset) — the worker assignment brief preserves the confirmed
 * floor findingId and harvested persona ids for read-only chain primitive handoff.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildAssignmentBrief } from '../src/server/orchestration/assignments/assignment-brief.ts'

test('assignment brief preserves confirmed floor findingId for read-only chain primitive handoff', () => {
  const briefText = buildAssignmentBrief({
    missionKind: 'chain_step_2',
    origin: 'https://app.example',
    routes: [{ method: 'POST', path: '/api/v1/admin/settings', riskScore: 85 }],
    personas: [{ handle: 'persona_a', role: 'owner', harvestedIds: ['ord-101', 'ord-102'] }],
    alreadyConfirmedOnOrigin: [
      { method: 'GET', path: '/api/v1/tokens', cwe: 'CWE-200', findingId: 'finding-floor-1' },
    ],
  })
  const parsed = JSON.parse(briefText) as {
    alreadyConfirmedOnOrigin?: Array<{ findingId?: string; path: string }>
    personas?: Array<{ handle: string; harvestedIds?: string[] }>
  }
  assert.equal(parsed.alreadyConfirmedOnOrigin?.[0]?.findingId, 'finding-floor-1')
  assert.deepEqual(parsed.personas?.[0]?.harvestedIds, ['ord-101', 'ord-102'])
})

