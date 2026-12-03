/**
 * v5.1 agentic-prompts stream (live subset): assignment evidence brief, det_lead derivation,
 * and single-step turn/wall budgets.
 *
 * All fixtures are generic/synthetic: no benchmark/app/route/seed literals.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  buildAssignmentBrief,
  buildAssignmentBriefPacket,
  measureAssignmentBriefBytes,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { detLeadsFromParentFacts } from '../src/server/runtime/agent/agent-session.ts'
import {
  SINGLE_STEP_ASSIGNMENT_MAX_TURNS,
  SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
  resolveAssignmentBudget,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'

const origin = 'https://app.example.invalid'

function parse<T = Record<string, unknown>>(text: string): T {
  return JSON.parse(text) as T
}

// ============================================================================
// 1. Assignment evidence brief
// ============================================================================

test('brief: hard byte cap is respected and the result stays valid JSON', () => {
  const routes = Array.from({ length: 200 }, (_, i) => ({
    method: i % 2 ? 'POST' : 'GET',
    path: `/api/tenant/${i}/resource-with-a-long-name/${'x'.repeat(80)}`,
    params: Array.from({ length: 12 }, (_, p) => `parameter_${p}_with_a_long_name`),
    encoding: 'json',
    csrfRequired: i % 3 === 0,
    riskScore: i % 100,
  }))
  const personas = Array.from({ length: 40 }, (_, i) => ({
    handle: `persona_${i}`,
    role: 'tenant_member',
    harvestedIds: Array.from({ length: 10 }, (_, j) => `resource-${i}-${j}`),
  }))
  const baseline = {
    status: 200,
    topLevelKeys: Array.from({ length: 80 }, (_, i) => `top_level_key_${i}`),
    sampleNumericOrStateFields: Object.fromEntries(
      Array.from({ length: 80 }, (_, i) => [`state_field_${i}`, i % 2 === 0 ? i : 'active']),
    ),
  }
  const packet = buildAssignmentBriefPacket({
    missionKind: 'class_scan',
    origin,
    routes,
    linkedRoutes: routes.slice(0, 40),
    personas,
    baseline,
    alreadyConfirmedOnOrigin: Array.from({ length: 40 }, (_, i) => ({
      method: 'GET', path: `/api/confirmed/${i}`, param: 'id', cwe: 'CWE-639',
    })),
    detLead: { probeClass: 'authz_matrix', signalSummary: 'similar responses; no replayable proof' },
    targetCount: 2,
    turnBudget: 9,
  })

  assert.equal(packet.truncated, true)
  assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES, `bytes=${packet.bytes}`)
  assert.equal(measureAssignmentBriefBytes(packet.text), packet.bytes)
  const parsed = parse<{ mission: string; origin: string; detLead?: { probeClass: string } }>(packet.text)
  assert.equal(parsed.mission, 'class_scan')
  assert.equal(parsed.origin, origin)
  assert.equal(parsed.detLead?.probeClass, 'authz_matrix', 'det_lead must survive reduction')
})

test('brief: highest-signal ordering puts det_lead first and sorts routes by signal', () => {
  const text = buildAssignmentBrief({
    missionKind: 'det_lead_upgrade',
    origin,
    detLead: {
      probeClass: 'sqli_boolean',
      exchangeId: 'exchange-1',
      signalSummary: 'boolean divergence on control vs probe',
      verifyFailureReason: 'status-only claim',
    },
    routes: [
      { method: 'GET', path: '/api/low', params: ['id'], riskScore: 10 },
      { method: 'POST', path: '/api/high', params: ['accountId', 'amount'], riskScore: 90 },
      { method: 'GET', path: '/api/mid', params: ['q'], riskScore: 50 },
    ],
    linkedRoutes: [{ method: 'GET', path: '/api/linked', params: ['id'], riskScore: 5 }],
    personas: [{ handle: 'user_a', harvestedIds: ['res-1', 'res-2'] }, { handle: 'anon' }],
    baseline: { status: 200, topLevelKeys: ['id', 'state'], sampleNumericOrStateFields: { count: 2, state: 'active' } },
    alreadyConfirmedOnOrigin: [{ method: 'GET', path: '/api/already', param: 'id', cwe: 'CWE-639' }],
  })
  const parsed = parse<{
    routes: Array<{ path: string }>
    linkedRoutes: Array<{ path: string }>
    personas: Array<{ handle: string }>
    alreadyConfirmedOnOrigin: Array<{ path: string }>
  }>(text)

  assert.ok(text.indexOf('"detLead"') < text.indexOf('"routes"'), 'det_lead must render before routes')
  assert.ok(text.indexOf('"routes"') < text.indexOf('"linkedRoutes"'), 'primary routes before linked routes')
  assert.deepEqual(parsed.routes.map(r => r.path), ['/api/high', '/api/mid', '/api/low'])
  assert.deepEqual(parsed.linkedRoutes.map(r => r.path), ['/api/linked'])
  // Universal ladder (fix-persona-spine): `anon` is lowest tier (rank 0), strictly below standard `user_a` (rank 1);
  // the old ladder inverted this (user=0, anon=1).
  assert.deepEqual(parsed.personas.map(p => p.handle), ['anon', 'user_a'])
  assert.deepEqual(parsed.alreadyConfirmedOnOrigin.map(r => r.path), ['/api/already'])
})

test('brief: no secrets, tokens, or response bodies are rendered', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart'
  const text = buildAssignmentBrief({
    missionKind: 'workflow_skip',
    origin,
    routes: [{
      method: 'POST',
      path: '/api/checkout?token=super-secret-token#fragment',
      params: ['cartId', 'quantity'],
      encoding: 'json',
      csrfRequired: true,
    }],
    personas: [{
      handle: 'user_a',
      harvestedIds: ['order-123', jwt, 'ghp_abcdefghijklmnopqrstuvwxyz', 'sk_live_abcdefghijklmnop'],
    }],
    baseline: {
      status: 200,
      topLevelKeys: ['cartId', 'token', 'body', 'state'],
      sampleNumericOrStateFields: {
        quantity: 1,
        state: 'active',
        apiToken: 'sk_live_abcdefghijklmnop',
        responseBody: '<html>secret markup</html>',
        authorization: `Bearer ${jwt}`,
      },
    },
    detLead: {
      probeClass: 'business_invariant',
      signalSummary: `control vs probe used Bearer ${jwt} and body: <html>raw</html>`,
      verifyFailureReason: 'token=super-secret-token leaked in status-only claim',
    },
  })

  for (const forbidden of [
    'super-secret-token', 'sk_live_', 'ghp_', 'eyJhbGci', '<html>', 'raw</html>',
    'apiToken', 'responseBody', 'authorization', '?token=', '#fragment',
  ]) {
    assert.ok(!text.includes(forbidden), `brief must not include ${forbidden}: ${text}`)
  }
  const parsed = parse<{
    routes: Array<{ path: string; params?: string[] }>
    personas: Array<{ harvestedIds?: string[] }>
    baseline?: { topLevelKeys?: string[]; sampleNumericOrStateFields?: Record<string, unknown> }
  }>(text)
  assert.equal(parsed.routes[0]?.path, '/api/checkout')
  assert.deepEqual(parsed.routes[0]?.params, ['cartId', 'quantity'])
  assert.deepEqual(parsed.personas[0]?.harvestedIds, ['order-123'])
  assert.deepEqual(parsed.baseline?.topLevelKeys, ['cartId', 'state'])
  assert.deepEqual(parsed.baseline?.sampleNumericOrStateFields, { quantity: 1, state: 'active' })
})

test('brief: a custom cap is honored deterministically', () => {
  const input = {
    missionKind: 'second_order' as const,
    origin,
    routes: Array.from({ length: 30 }, (_, i) => ({
      method: 'GET', path: `/api/route/${i}`, params: ['id'], riskScore: i,
    })),
    personas: [{ handle: 'user_a', harvestedIds: ['a', 'b', 'c'] }],
  }
  const first = buildAssignmentBriefPacket(input, 512)
  const second = buildAssignmentBriefPacket(input, 512)
  assert.equal(first.text, second.text, 'reduction must be deterministic')
  assert.ok(first.bytes <= 512)
  assert.ok(first.truncated)
})

// ============================================================================
// 2. det_lead derivation
// ============================================================================

const detLeadFacts = [
  {
    id: 'fact-low', kind: 'note', origin, summary: 'low signal',
    data: {
      kind: 'det_lead', probeClass: 'xss_context', endpoint: '/api/low', method: 'GET',
      exchangeId: 'ex-low', reason: 'single anomaly', anomalies: [{ type: 'reflection' }],
    },
  },
  {
    id: 'fact-high', kind: 'note', origin, summary: 'high signal',
    data: {
      kind: 'det_lead', probeClass: 'authz_matrix', endpoint: '/api/high', method: 'GET', param: 'id',
      exchangeId: 'ex-high', reason: 'two anomalies plus canary', canaryId: 'canary-1',
      anomalies: [{ type: 'unauthorized_access' }, { type: 'canary_triggered' }],
    },
  },
]

test('det_lead derivation ranks anomaly/canary signal and caps the summary', () => {
  const leads = detLeadsFromParentFacts(detLeadFacts)
  assert.equal(leads.length, 2)
  assert.equal(leads[0]?.probeClass, 'authz_matrix')
  assert.equal(leads[0]?.verifyFailureReason, undefined)

  const many = Array.from({ length: 20 }, (_, i) => ({
    id: `f-${i}`, kind: 'note', origin, summary: 'lead',
    data: {
      kind: 'det_lead', probeClass: 'authz_matrix', endpoint: `/api/${i}`, method: 'GET',
      reason: `lead ${i}`, anomalies: Array.from({ length: i % 4 }, () => ({ type: 'a' })),
    },
  }))
  assert.ok(detLeadsFromParentFacts(many).length <= 10)
})

// ============================================================================
// 3. Turn / wall budgets
// ============================================================================

test('single-step turn and wall budgets are derived from resolveAssignmentBudget', () => {
  const single = resolveAssignmentBudget({ budgetClass: 'single_step' }, { baseMaxTurns: SINGLE_STEP_ASSIGNMENT_MAX_TURNS })
  assert.equal(single.maxTurns, SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
  assert.equal(single.wallClockMs, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS)
})
