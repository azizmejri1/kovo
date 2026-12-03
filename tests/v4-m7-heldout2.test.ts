/**
 * M7 held-out climb (second stream): route-map discovery and request-path normalization.
 *
 * Covers the generic product additions:
 *  - SPA config/route-map expansion and JS router-table harvesting (endpoints + params)
 *  - case-preserving request path normalization (Next.js server actions)
 *  - nested JSON request-field extraction (dotted parameter names)
 *
 * The procedural spec-synthesis / patch-attribution cases were removed with the frozen
 * harness (`benchmark-specs*` / `benchmark-live`) in Benchmarks v2 Phase 1a.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { normalizeEndpointTemplate } from '../src/server/core/dedup/dedupe.ts'
import { harvestJsRequestParams, harvestJsRouteTable, harvestRouteMapDocument } from '../src/server/discovery/providers/phase0-recon.ts'

describe('M7 held-out2: route-map discovery', () => {
  test('expands path-keyed method tables, operation arrays and route lists', () => {
    const doc = {
      api: {
        '/v1/orders': { get: { parameters: [{ name: 'status', in: 'query' }] }, post: { body: { sku: 'string' } } },
        '/v1/orders/{id}': { get: { parameters: [{ name: 'id', in: 'path' }] } },
      },
      routes: ['/dashboard', '/settings/profile'],
      endpoints: [
        { path: '/v1/reports/{id}/export', method: 'POST', params: ['format'] },
        { route: '/v1/whoami', verb: 'GET' },
      ],
    }
    const entries = harvestRouteMapDocument(doc)
    const keys = entries.map(e => `${e.method} ${e.path}`)
    assert.ok(keys.includes('GET /v1/orders'))
    assert.ok(keys.includes('POST /v1/orders'))
    assert.ok(keys.includes('GET /v1/orders/{id}'))
    assert.ok(keys.includes('GET /dashboard'))
    assert.ok(keys.includes('GET /settings/profile'))
    assert.ok(keys.includes('POST /v1/reports/{id}/export'))
    assert.ok(keys.includes('GET /v1/whoami'))

    const ordersGet = entries.find(e => e.method === 'GET' && e.path === '/v1/orders')
    assert.deepEqual(ordersGet?.params, [{ name: 'status', location: 'query' }])
    const ordersPost = entries.find(e => e.method === 'POST' && e.path === '/v1/orders')
    assert.deepEqual(ordersPost?.params, [{ name: 'sku', location: 'json' }])
    const detail = entries.find(e => e.path === '/v1/orders/{id}')
    assert.deepEqual(detail?.params, [{ name: 'id', location: 'path' }])
  })

  test('ignores non-route JSON and bounds output', () => {
    assert.deepEqual(harvestRouteMapDocument({ keys: [{ kty: 'RSA', kid: 'x' }], issuer: 'https://x' }), [])
    const big = { routes: Array.from({ length: 500 }, (_, i) => `/r/${i}`) }
    assert.ok(harvestRouteMapDocument(big, 50).length <= 50)
  })

  test('harvests client router tables and navigation literals from bundles', () => {
    const js = `
      const routes = {
        '/dashboard': { component: Dashboard },
        "/settings/:id": { component: Settings },
      }
      const next = [{ path: '/reports/:id', component: Report }]
      router.push('/admin/users')
      navigate("/onboarding")
      const notRoute = '/static/logo.svg'
    `
    const paths = harvestJsRouteTable(js)
    for (const p of ['/dashboard', '/settings/:id', '/reports/:id', '/admin/users', '/onboarding']) {
      assert.ok(paths.includes(p), `expected ${p} in ${paths.join(',')}`)
    }
  })

  test('extracts nested dotted JSON body parameters', () => {
    const specs = harvestJsRequestParams(`
      export function track(name) {
        return fetch('/api/analytics/query', { method: 'POST', body: JSON.stringify({ filter: { name }, page: 1 }) })
      }
    `)
    assert.equal(specs.length, 1)
    const names = specs[0].params.map(p => p.name)
    assert.ok(names.includes('filter.name'))
    assert.ok(names.includes('page'))
    assert.ok(!names.includes('name'), 'bare nested leaf should not be probed at top level')
  })

  test('preserves case for request paths but lowercases fingerprints', () => {
    assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan', { preserveCase: true }), '/_actions/updateOrgPlan')
    assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan'), '/_actions/updateorgplan')
  })
})
