/**
 * `emit_blueprint` refuses dotted module pseudo-paths (`/pkg.module.func`) with an actionable hint, and the polyglot
 * sink compiler never turns one (a `@mock.patch('pkg.mod.fn')` decorator) into an entrypoint. Real routes, file
 * extensions, wiki REST paths and tRPC procedures stay accepted. Hermetic, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dottedModuleSegment } from '../src/server/discovery/audit/dotted-module-path.ts'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { pseudoModuleEndpointHint } from '../src/server/engine/blueprint-endpoint-guard.ts'

const empty = buildAppKnowledgeIndex({ routes: [] })

describe('emit_blueprint dotted module pseudo-path guard', () => {
  it('rejects a Python helper identifier used as an endpoint with a trace-back hint', () => {
    for (const p of [
      '/data_import.uploader.validate_upload_url',
      '/ml.serializers.validate_upload_url',
    ]) {
      const hint = pseudoModuleEndpointHint(p, empty)
      assert.ok(hint, p)
      assert.match(hint, /not an HTTP route/)
      assert.match(hint, /urls\.py/)
      assert.match(hint, /sinkFile/)
    }
    assert.ok(
      pseudoModuleEndpointHint('/api/com.acme.web.FooResource', empty),
      'Java class identifier',
    )
  })

  it('accepts real routes, file extensions, wiki REST paths and tRPC procedures', () => {
    for (const p of [
      '/api/projects/:pk/import',
      '/api/v1/item.pdf',
      '/static/js/jquery.min.js',
      '/rest/wikis/xwiki/spaces/Main/pages/WebHome',
      '/api/trpc/folder.updateFolder',
      '/api/trpc/org.members.updateRole',
      '/bin/view/Main/WebHome.xml',
      '/download/1.2.3/release',
    ])
      assert.equal(pseudoModuleEndpointHint(p, empty), undefined, p)
  })

  it('accepts a dotted path the host already knows as an endpoint', () => {
    const known = buildAppKnowledgeIndex({
      routes: [
        {
          routeKey: 'GET https://a.test/api/com.acme.export.Csv',
          origin: 'https://a.test',
          method: 'GET',
          pathTemplate: '/api/com.acme.export.Csv',
          authSchemes: [],
          isMutation: false,
          isAuthInfra: false,
          authoritative: true,
        },
      ],
    })
    assert.equal(pseudoModuleEndpointHint('/api/com.acme.export.Csv', known), undefined)
  })

  it('the shared predicate names the offending segment', () => {
    assert.equal(dottedModuleSegment('/x/pkg.mod.fn_name?y=1'), 'pkg.mod.fn_name')
    assert.equal(dottedModuleSegment('/x/a.b'), undefined)
  })
})

describe('sink compiler drops dotted module pseudo-path records', () => {
  it('a mock.patch decorator lexed as a PATCH route yields no entrypoint', () => {
    const rec = {
      method: 'PATCH',
      pathTemplate: '/data_import.uploader.validate_upload_url',
      framework: 'fastapi',
      sourceFile: 'tests/test_uploader.py',
      line: 3,
    } as unknown as RouteGuardIRRecord
    const files = new Map([
      ['tests/test_uploader.py', "import mock\n\n@mock.patch('x')\ndef t():\n  pass\n"],
    ])
    assert.deepEqual(expandPolyglotRecord(rec, files), [])
    const real = { ...rec, pathTemplate: '/api/items' } as RouteGuardIRRecord
    assert.deepEqual(expandPolyglotRecord(real, files), [real])
  })
})
