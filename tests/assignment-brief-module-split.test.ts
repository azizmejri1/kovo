/**
 * The assignment brief is a facade over cohesive `assignment-brief-*.ts` sub-modules (contract types,
 * text sanitizers, route selection, packet rendering). These tests pin the backward-compatible public
 * surface (same runtime keys, identical bindings) and drive the packet reduction ladder through both
 * the facade and an injected host so the facade-to-packet seam cannot drift.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/orchestration/assignments/assignment-brief.ts'
import * as packet from '../src/server/orchestration/assignments/assignment-brief-packet.ts'
import * as routes from '../src/server/orchestration/assignments/assignment-brief-routes.ts'
import * as sanitize from '../src/server/orchestration/assignments/assignment-brief-sanitize.ts'
import * as types from '../src/server/orchestration/assignments/assignment-brief-types.ts'
import type { AssignmentBriefInput } from '../src/server/orchestration/assignments/assignment-brief.ts'

const ORIGIN = 'https://app.example.invalid'

function input(overrides: Partial<AssignmentBriefInput> = {}): AssignmentBriefInput {
  return {
    missionKind: 'class_scan',
    origin: ORIGIN,
    routes: [
      { method: 'GET', path: '/api/items/{id}', params: ['id'] },
      { method: 'POST', path: '/api/items', params: ['name'] },
    ],
    ...overrides,
  }
}

describe('assignment-brief facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES',
      'ASSIGNMENT_BRIEF_CODE_MAX_BYTES',
      'ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES',
      'ASSIGNMENT_BRIEF_MAX_BYTES',
      'ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE',
      'HOP_CHECKPOINT_SCHEMA_V1',
      'MULTIHOP_ATTACKER_ORIGIN_RULE',
      'MULTIHOP_CONTINUE_CHAIN_RULE',
      'MULTIHOP_MODE_A_TS_RECIPE',
      'MULTIHOP_OPTIONAL_HELPERS_NOTE',
      'RECORD_COVERAGE_BRIEF_GUIDANCE',
      'assertAssignmentBriefSize',
      'buildAssignmentBrief',
      'buildAssignmentBriefPacket',
      'buildMultiHopProofContract',
      'classifyPersonaPrivilege',
      'fitHopCheckpointForBrief',
      'isMultiHopBriefInput',
      'measureAssignmentBriefBytes',
      'redactBriefText',
      'sanitizeCapabilityHandle',
      'selectBriefRoutes',
    ])
  })

  test('re-exported bindings are the sub-module bindings, not copies', () => {
    assert.equal(facade.ASSIGNMENT_BRIEF_MAX_BYTES, types.ASSIGNMENT_BRIEF_MAX_BYTES)
    assert.equal(
      facade.ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
      types.ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
    )
    assert.equal(facade.ASSIGNMENT_BRIEF_CODE_MAX_BYTES, types.ASSIGNMENT_BRIEF_CODE_MAX_BYTES)
    assert.equal(
      facade.ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES,
      types.ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES,
    )
    assert.equal(
      facade.ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES,
      types.ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES,
    )
    assert.equal(facade.HOP_CHECKPOINT_SCHEMA_V1, types.HOP_CHECKPOINT_SCHEMA_V1)
    assert.equal(facade.sanitizeCapabilityHandle, sanitize.sanitizeCapabilityHandle)
    assert.equal(facade.isMultiHopBriefInput, packet.isMultiHopBriefInput)
    assert.equal(facade.measureAssignmentBriefBytes, packet.measureAssignmentBriefBytes)
    assert.equal(facade.assertAssignmentBriefSize, packet.assertAssignmentBriefSize)
  })

  test('budget constants keep their pre-split values', () => {
    assert.equal(types.ASSIGNMENT_BRIEF_MAX_BYTES, 1536)
    assert.equal(types.ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE, 4096)
    assert.equal(types.ASSIGNMENT_BRIEF_CODE_MAX_BYTES, 600)
    assert.equal(types.ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES, 1600)
    assert.equal(types.ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES, 2048)
    assert.equal(types.HOP_CHECKPOINT_SCHEMA_V1, 'v8.hop_checkpoint.v1')
  })
})

describe('assignment-brief packet seam', () => {
  test('facade packet renders valid JSON inside the compact cap', () => {
    const result = facade.buildAssignmentBriefPacket(input())
    const parsed = JSON.parse(result.text) as Record<string, unknown>
    assert.equal(parsed.mission, 'class_scan')
    assert.equal(result.bytes, Buffer.byteLength(result.text, 'utf8'))
    assert.ok(result.bytes <= facade.ASSIGNMENT_BRIEF_MAX_BYTES)
    assert.equal(facade.buildAssignmentBrief(input()), result.text)
  })

  test('the reduction ladder reads working state only through the injected host', () => {
    const calls: string[] = []
    const sentinel = new Error('host-built working state')
    const host: packet.AssignmentBriefPacketHost = {
      buildWorkingState: () => {
        calls.push('buildWorkingState')
        throw sentinel
      },
      fitHopCheckpointForBrief: () => {
        throw new Error('not reached without a hop checkpoint')
      },
      buildMultiHopProofContract: () => {
        throw new Error('not reached before working state')
      },
    }
    assert.throws(
      () => packet.buildAssignmentBriefPacketWith(host, input()),
      err => err === sentinel,
    )
    assert.deepEqual(calls, ['buildWorkingState'])
  })

  test('a tight caller cap still yields a sized minimal packet through the facade', () => {
    const result = facade.buildAssignmentBriefPacket(input(), 128)
    assert.ok(result.bytes <= 128)
    assert.equal(result.truncated, true)
    assert.equal((JSON.parse(result.text) as Record<string, unknown>).mission, 'class_scan')
  })
})

describe('assignment-brief sub-module primitives', () => {
  test('route selection balances origins via the moved selector', () => {
    const picked = facade.selectBriefRoutes(
      [
        { origin: ORIGIN, method: 'GET', pathTemplate: '/api/a', riskScore: 5 },
        { origin: ORIGIN, method: 'GET', pathTemplate: '/api/b', riskScore: 4 },
        {
          origin: 'https://api.example.invalid',
          method: 'POST',
          pathTemplate: '/v1/c',
          riskScore: 1,
        },
      ],
      {
        publicOrigins: [ORIGIN, 'https://api.example.invalid'],
        targetOrigins: [ORIGIN, 'https://api.example.invalid'],
        confirmedPaths: new Set(),
        confirmedOriginPaths: new Set(),
        normalizePath: path => path,
      },
    )
    assert.ok(picked.some(route => route.origin === 'https://api.example.invalid'))
    assert.equal(typeof routes.routeSignal({ method: 'POST', path: '/api/items/{id}' }), 'number')
  })

  test('sanitizers keep opaque capability handles and drop secret-shaped values', () => {
    assert.equal(sanitize.sanitizeCapabilityHandle('cap:hop_1:tok'), 'cap:hop_1:tok')
    assert.equal(sanitize.sanitizeCapabilityHandle('not-a-handle'), '')
    assert.equal(sanitize.cleanHarvestedId('item-42'), 'item-42')
    assert.equal(sanitize.cleanPath('api/items?x=1'), '/api/items')
    assert.equal(sanitize.truncateUtf8Head('héllo', 2), 'h')
    assert.equal(facade.redactBriefText('note cap:hop_1:tok kept'), 'note cap:hop_1:tok kept')
  })
})
