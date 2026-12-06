/**
 * `emit_blueprint` refuses dotted module pseudo-paths (`/pkg.module.func`) with an actionable hint, and the polyglot
 * sink compiler never turns one (a `@mock.patch('pkg.mod.fn')` decorator) into an entrypoint. Real routes, file
 * extensions, wiki REST paths and tRPC procedures stay accepted. Hermetic, < 1s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { dottedModuleSegment } from '../src/server/discovery/audit/dotted-module-path.ts'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'
import { codeRoutesProviders } from '../src/server/discovery/providers/code-routes.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { DiscoveryEnv, SurfaceDelta } from '../src/server/discovery/spi.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { parseLineSource, type FileParseResult } from '../src/server/engine/auth-xray-parsers.ts'
import { pseudoModuleEndpointHint } from '../src/server/engine/blueprint-endpoint-guard.ts'
import { parsePyFile } from '../src/server/engine/static-route-polyglot.ts'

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

  it('accepts an observed live_route dotted path, never a static route guess', () => {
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

const MOCK_TEST = `from unittest import mock

from data_import.uploader import tasks_from_url


@mock.patch('data_import.uploader.validate_upload_url')
def test_tasks_from_url_validates(validate):
    tasks_from_url([], None, None, 'https://files.example.org/a.json')
    validate.assert_called_once()


@mock.patch.object(tasks_from_url, 'retries', 0)
@mock.patch("data_import.uploader.requests.get")
def test_fetch(get):
    pass
`
const FASTAPI = `from fastapi import APIRouter, Depends

router = APIRouter()


@router.patch('/items/{id}')
def update_item(id: int, user=Depends(current_user)):
    return {}
`

describe('@mock.patch decorators are never HTTP PATCH routes', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const fixture = (): string => {
    const root = mkdtempSync(join(tmpdir(), 'mock-patch-routes-'))
    roots.push(root)
    const files = {
      'tests/test_uploader.py': MOCK_TEST,
      'data_import/checks.py': MOCK_TEST.replace(
        'from unittest import mock',
        'import unittest.mock as mock',
      ),
      'app/items.py': FASTAPI,
    }
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return root
  }
  const dotted = (paths: readonly string[]) =>
    paths.filter(p => dottedModuleSegment(p) !== undefined)

  it('route IR, the code-routes provider and the knowledge index emit 0 pseudo-routes; real PATCH stays', async () => {
    const root = fixture()
    const records = extractRouteGuardIR({ root }).records
    assert.deepEqual(dotted(records.map(r => r.pathTemplate)), [])
    assert.ok(
      records.some(r => r.method === 'PATCH' && r.pathTemplate === '/items/:id'),
      records.map(r => `${r.method} ${r.pathTemplate}`).join(' | '),
    )
    const [provider] = codeRoutesProviders({ root })
    assert.ok(provider)
    const delta = (await provider.discover({ runId: 'mock-patch', origins: ['https://a.test'] }, {
      signal: new AbortController().signal,
    } as DiscoveryEnv)) as SurfaceDelta
    assert.deepEqual(dotted((delta.endpoints ?? []).map(e => e.path)), [])
    // Defense in depth: a dotted record reaching the index (another extractor) never becomes an entry.
    const pseudo = {
      ...records.find(r => r.pathTemplate === '/items/:id')!,
      method: 'PATCH',
      pathTemplate: '/data_import.uploader.validate_upload_url',
    }
    const index = buildAppKnowledgeIndex({ routes: [], staticRoutes: [...records, pseudo] })
    assert.deepEqual(dotted(index.entries.map(e => e.pathTemplate ?? '')), [])
    assert.ok(pseudoModuleEndpointHint('/data_import.uploader.validate_upload_url', index))
  })

  it('a static_route guess never overrides the refusal; an observed live_route does', () => {
    const endpoint = '/data_import.uploader.validate_upload_url'
    const entry = { id: 'x', pathTemplate: endpoint, summary: '' }
    const asKind = (kind: string) =>
      ({ entries: [{ ...entry, kind }] }) as unknown as Parameters<
        typeof pseudoModuleEndpointHint
      >[1]
    assert.ok(pseudoModuleEndpointHint(endpoint, asKind('static_route')))
    assert.equal(pseudoModuleEndpointHint(endpoint, asKind('live_route')), undefined)
  })

  it('AuthXRay line parser: 0 routes for mock.patch, PATCH /items/{id} for a FastAPI router', () => {
    const parse = (content: string) => {
      const res: FileParseResult = {
        file: 'f.py',
        service: 's',
        language: 'python',
        routes: [],
        secretOccurrences: [],
      }
      parseLineSource(res, content)
      return res.routes.map(r => `${r.method} ${r.path}`)
    }
    assert.deepEqual(parse(MOCK_TEST), [])
    const real = parse(FASTAPI)
    assert.equal(real.length, 1, real.join(' | '))
    assert.match(real[0]!, /^PATCH \/items\/(?::id|\{id\})$/)
  })

  it('static route polyglot parser: 0 routes for mock.patch, PATCH /items/:id for a FastAPI router', () => {
    const parse = (text: string) =>
      parsePyFile({ appRel: 'f.py', abs: '/x/f.py', lang: 'py', text }, 'f.py').routes.map(
        r => `${r.method} ${r.path}`,
      )
    assert.deepEqual(parse(MOCK_TEST), [])
    const real = parse(FASTAPI)
    assert.equal(real.length, 1, real.join(' | '))
    assert.match(real[0]!, /^PATCH \/items\/(?::id|\{id\})$/)
  })
})
