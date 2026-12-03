/**
 * v6 Phase 1: structural probe eligibility of the deterministic engine.
 *
 * Pins the Phase-1 contracts from plans/better-architecture.md §3 / §4: probe eligibility is
 * structural (declared type / observed shape / content-type), not benchmark token literals or
 * English route-name gates, and `prod_readonly` never forms mutating hypotheses. (The legacy
 * `--no-llm` floor lane and its Execution-path persistence were retired in Tier-B PR-N3; the Recall
 * v10 matrix sweep is the sole `--no-llm` path.)
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  classifyValueShape,
  enumerateHypotheses,
  floorHypothesesForEnvironment,
  paramNameShape,
  rankEngineParams,
  rankEndpoints,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import type { EngineEndpoint, EngineParam } from '../src/server/discovery/detectors/deterministic-engine.ts'

test('no benchmark token literals or mandatory English route gates remain in the engine', () => {
  const source = readFileSync(new URL('../src/server/discovery/detectors/deterministic-engine.ts', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /rb\[cst?\]_/, 'benchmark token literal must not remain')
  assert.ok(!source.includes('reveal=0'), 'no reveal=0 assumption')
  assert.ok(!source.includes('strongSqlName'), 'no mandatory SQL name gate')
  // The four named gates may only appear as scoring/tie-breakers, never as `&& gate` eligibility.
  assert.doesNotMatch(source, /if\s*\([^\n]*pathHasUrlHint\(bare\)\s*&&/, 'pathHasUrlHint must not gate eligibility')
  assert.doesNotMatch(source, /if\s*\([^\n]*pathHasXmlHint\(bare\)\s*&&/, 'pathHasXmlHint must not gate eligibility')
  // The workflow verb is only an eligibility hint here; observed state evidence raises its rank.
  assert.match(source, /risk: endpointRiskScore\(endpoint\) \+ 8 \+ \(statusLike \? 10 : 0\)/, 'workflow rank is boosted by structural state evidence')
})

test('structural selection finds a URL parameter on a renamed route', () => {
  const origin = 'https://app.example.test'
  const relay: EngineEndpoint = {
    id: 'ep-relay',
    origin,
    method: 'POST',
    pathTemplate: '/v2/relay',
    params: [
      { name: 'target', location: 'json', declaredType: 'string', observedShape: 'url' },
      { name: 'note', location: 'json', declaredType: 'string' },
    ],
    riskScore: 40,
    source: 'openapi',
  }
  const hypotheses = enumerateHypotheses([relay], new Map(), {
    personas: [{ handle: 'owner', roleLabel: 'member', privilege: 'member' }, { handle: 'other', roleLabel: 'member (other)', privilege: 'member' }],
    tier: 2,
  })
  const ssrf = hypotheses.find(h => h.intent === 'ssrf')
  assert.ok(ssrf, 'a URL-shaped declared body field is enough for SSRF eligibility, no route noun needed')
  assert.equal(ssrf!.param?.name, 'target')
  assert.equal(ssrf!.method, 'POST')
})

test('structural selection finds XML (XXE) and textual (SQLi/XSS) params without route nouns', () => {
  const origin = 'https://app.example.test'
  const endpoints: EngineEndpoint[] = [
    {
      id: 'ep-doc', origin, method: 'POST', pathTemplate: '/v2/ingest',
      params: [{ name: 'payload', location: 'json', declaredType: 'string', observedShape: 'xml' }],
      riskScore: 40, source: 'openapi',
    },
    {
      id: 'ep-list', origin, method: 'GET', pathTemplate: '/v2/thing',
      params: [{ name: 'needle', location: 'query', declaredType: 'string' }],
      riskScore: 40, source: 'openapi',
    },
  ]
  const hypotheses = enumerateHypotheses(endpoints, new Map(), {
    personas: [{ handle: 'owner', roleLabel: 'member', privilege: 'member' }, { handle: 'other', roleLabel: 'member (other)', privilege: 'member' }],
    tier: 2,
  })
  assert.ok(hypotheses.some(h => h.intent === 'xxe' && h.endpoint.id === 'ep-doc'), 'XML-shaped value selects XXE')
  assert.ok(hypotheses.some(h => h.intent === 'sqli' && h.endpoint.id === 'ep-list'), 'declared textual query param selects SQLi')
  assert.ok(hypotheses.some(h => h.intent === 'xss' && h.endpoint.id === 'ep-list'), 'declared textual query param selects reflected XSS')
})

test('explicit param ranking recognizes declared type, observed shape and family', () => {
  const params: EngineParam[] = [
    { name: 'cursor', location: 'query', declaredType: 'string' },
    { name: 'avatarUrl', location: 'json', declaredType: 'string', observedShape: 'url' },
    { name: 'accountId', location: 'path', declaredType: 'integer' },
  ]
  const ranked = rankEngineParams(params, { method: 'POST', authRequired: true })
  assert.equal(ranked[0].param.name, 'avatarUrl', 'URL-shaped declared field ranks first')
  assert.ok(ranked.every(item => item.reasons.length > 0))
  assert.equal(classifyValueShape('https://example.test/a'), 'url')
  assert.equal(classifyValueShape('<doc><item/></doc>'), 'xml')
  assert.equal(classifyValueShape('42'), 'number')
  assert.equal(paramNameShape('accountId'), 'id')
  assert.deepEqual(
    rankEndpoints([{ id: 'x', origin: 'o', method: 'GET', pathTemplate: '/health', params: [] }]),
    [],
    'static/baseline routes still sink out of the ranked surface',
  )
})

test('prod_readonly forms no mutating floor hypotheses', () => {
  const origin = 'https://app.example.test'
  const endpoints: EngineEndpoint[] = [
    {
      id: 'ep-write', origin, method: 'POST', pathTemplate: '/v2/relay',
      params: [{ name: 'target', location: 'json', declaredType: 'string', observedShape: 'url' }],
      riskScore: 40, source: 'openapi',
    },
    {
      id: 'ep-read', origin, method: 'GET', pathTemplate: '/v2/things',
      params: [{ name: 'needle', location: 'query', declaredType: 'string' }],
      riskScore: 40, source: 'openapi',
    },
  ]
  const hypotheses = enumerateHypotheses(endpoints, new Map(), {
    personas: [{ handle: 'owner', roleLabel: 'member', privilege: 'member' }, { handle: 'other', roleLabel: 'member (other)', privilege: 'member' }],
    tier: 2,
  })
  assert.ok(hypotheses.some(h => h.intent === 'ssrf'), 'control: mutating hypothesis exists in a lab')
  const readOnly = floorHypothesesForEnvironment(hypotheses, 'prod_readonly')
  assert.ok(readOnly.every(h => h.method === 'GET' && !['ssrf', 'xxe', 'workflow', 'csrf', 'mass_assignment', 'ssti', 'command_injection'].includes(h.intent)))
  assert.ok(readOnly.length > 0, 'read-only checks are still formed')
})
