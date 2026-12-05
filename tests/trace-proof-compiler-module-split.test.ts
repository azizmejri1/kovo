/**
 * The trace-proof compiler facade (`src/server/trace-proof-compiler.ts`) keeps its public API while the
 * implementation lives in `src/server/verify/compiler/trace-proof-compiler-*.ts`. These checks pin the
 * facade surface, the facade -> sub-module host binding, and the operation-identity guard coverage of the
 * moved code.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { scanOperationIdentity } from '../scripts/check-operation-identity.ts'
import * as facade from '../src/server/trace-proof-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import * as constants from '../src/server/verify/compiler/trace-proof-compiler-constants.ts'
import * as host from '../src/server/verify/compiler/trace-proof-compiler-host.ts'
import * as sources from '../src/server/verify/compiler/trace-proof-compiler-sources.ts'

const COMPILER_DIR = join(import.meta.dirname, '..', 'src', 'server', 'verify', 'compiler')
const ORIGIN = 'https://app.example.test'

const crossTenantTrace = (): RecordedRequestExchange[] => [
  {
    exchangeId: 'rec_create',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/projects',
    persona: 'owner_b',
    requestJson: { name: 'roadmap' },
    status: 201,
    responseJson: { id: 'prj_7Kq2Xw9Lm4' },
    timestampMs: 100,
  },
  {
    exchangeId: 'rec_read',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/projects/prj_7Kq2Xw9Lm4',
    persona: 'member_a',
    status: 200,
    responseJson: { id: 'prj_7Kq2Xw9Lm4', name: 'roadmap' },
    timestampMs: 200,
  },
]

describe('trace-proof compiler module split', () => {
  it('facade exposes exactly the pre-split runtime API', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'NON_TERMINAL_ENTITY_STATUSES',
      'TERMINAL_ENTITY_STATUSES',
      'compileTraceToKovoVerifyScript',
      'extractEntityCollectionTargets',
      'findCollectionArrayMatch',
      'hasDuplicateJsonKey',
      'inferEconomicEquationFromJson',
    ])
  })

  it('re-exported symbols are the sub-module definitions, not copies', () => {
    assert.equal(facade.NON_TERMINAL_ENTITY_STATUSES, constants.NON_TERMINAL_ENTITY_STATUSES)
    assert.equal(facade.TERMINAL_ENTITY_STATUSES, constants.TERMINAL_ENTITY_STATUSES)
    assert.equal(facade.hasDuplicateJsonKey, sources.hasDuplicateJsonKey)
    assert.equal(facade.inferEconomicEquationFromJson, sources.inferEconomicEquationFromJson)
  })

  it('loading the facade binds the host, so sub-module forwarders reach the facade predicates', () => {
    const json = {
      data: {
        items: [
          { id: 'inv_91x', status: 'pending' },
          { id: 'inv_92y', status: 'paid' },
        ],
      },
    }
    assert.deepEqual(
      host.findCollectionArrayMatch(json, 'inv_92y'),
      facade.findCollectionArrayMatch(json, 'inv_92y'),
    )
    assert.deepEqual(
      host.extractEntityCollectionTargets('/api/orgs/acme/invoices/inv_92y/approve'),
      facade.extractEntityCollectionTargets('/api/orgs/acme/invoices/inv_92y/approve'),
    )
  })

  it('the host binding is fail-closed against a second, different host', () => {
    const rogue = Object.freeze({ ...host }) as unknown as host.TraceProofCompilerHost
    assert.throws(() => host.bindTraceProofCompilerHost(rogue), /already bound/)
  })

  it('compiles a cross-persona trace end to end through the split modules, deterministically', () => {
    const compile = () =>
      facade.compileTraceToKovoVerifyScript({
        submission: {
          title: 'Project read across tenants',
          vulnClass: 'idor',
          exchangeIds: ['rec_create', 'rec_read'],
          terminalExchangeId: 'rec_read',
          attackerPersona: 'member_a',
        },
        exchanges: crossTenantTrace(),
        allowedPersonas: ['owner_b', 'member_a'],
        runOrigin: ORIGIN,
      })
    const first = compile()
    assert.equal(first.ok, true, first.uncompilableReasons.join('; '))
    assert.ok(first.script && first.script.length > 0)
    assert.ok(
      first.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2 && b.target === 'path'),
    )
    assert.deepEqual(compile(), first)
  })

  it('operation-identity guard finds no hand-built METHOD /path identity in any moved sub-module', () => {
    const files = readdirSync(COMPILER_DIR).filter(
      f => f.startsWith('trace-proof-compiler-') && f.endsWith('.ts'),
    )
    assert.ok(files.length >= 8, `expected the split sub-modules, found ${files.join(', ')}`)
    for (const f of files) {
      const violations = scanOperationIdentity(readFileSync(join(COMPILER_DIR, f), 'utf8'), f)
      assert.deepEqual(violations, [], `${f} keys operation identity on a raw METHOD /path string`)
    }
  })
})
