import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { eventsResponse as actionEventsResponse } from '../src/actions/run-events.ts'
import { stripBracketsAndZone as gatewayStrip } from '../src/server/boundary/egress/gateway-address.ts'
import { isLoopbackLiteral as gatewayIsLoopbackLiteral } from '../src/server/boundary/egress/gateway.ts'
import { isLoopbackLiteral, stripBracketsAndZone } from '../src/server/core/ports/floor-and-load.ts'
import { rolePrivilegeRank } from '../src/server/floor-heuristics.ts'
import { classifyTargetClass, isLoopbackOrigin } from '../src/server/target-load-policy.ts'
import { eventsResponse as routeEventsResponse } from '../src/routes/api.runs.$runId.events.ts'

describe('core floor/load primitives stay single-sourced below boundary', () => {
  test('boundary egress re-exports the core loopback and bracket helpers (one definition)', () => {
    assert.equal(gatewayIsLoopbackLiteral, isLoopbackLiteral)
    assert.equal(gatewayStrip, stripBracketsAndZone)
  })

  test('isLoopbackLiteral accepts loopback literals only', () => {
    for (const host of [
      'localhost',
      'LOCALHOST',
      '127.0.0.1',
      '127.8.9.10',
      '::1',
      '[::1]',
      '::ffff:127.0.0.1',
      '[::1%lo0]',
    ]) {
      assert.equal(isLoopbackLiteral(host), true, host)
    }
    for (const host of [
      '',
      '[]',
      '10.0.0.1',
      '169.254.169.254',
      'example.test',
      'localhost.example.test',
      '::2',
    ]) {
      assert.equal(isLoopbackLiteral(host), false, host)
    }
  })

  test('target load policy classifies loopback origins through the core predicate', () => {
    assert.equal(isLoopbackOrigin('http://127.0.0.2:8080'), true)
    assert.equal(isLoopbackOrigin('http://[::1]:3000'), true)
    assert.equal(isLoopbackOrigin('https://example.test'), false)
    assert.equal(isLoopbackOrigin('not a url'), false)
    assert.equal(classifyTargetClass('http://localhost:3000'), 'loopback')
    assert.equal(classifyTargetClass('https://example.test'), 'external')
  })

  test('rolePrivilegeRank ranks known role names and rejects unknown ones', () => {
    assert.equal(rolePrivilegeRank(null), null)
    assert.equal(rolePrivilegeRank('toString'), null)
    assert.equal(rolePrivilegeRank('nonexistent-role'), null)
    const viewer = rolePrivilegeRank('viewer')
    const admin = rolePrivilegeRank('admin')
    assert.ok(viewer !== null && admin !== null && admin > viewer)
  })
})

describe('run events SSE route delegates to the actions layer', () => {
  test('the route binds the actions-layer handler', () => {
    assert.equal(routeEventsResponse, actionEventsResponse)
  })

  test('invalid run ids are rejected before any store access', async () => {
    const response = actionEventsResponse(
      new Request('http://localhost/api/runs/bad%20id/events'),
      'bad id',
    )
    assert.equal(response.status, 400)
    assert.equal(await response.text(), 'Invalid run ID.')
  })
})
