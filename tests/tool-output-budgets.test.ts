/**
 * Tool & transcript ingestion ceilings: every agent-facing read tool is cursor-paged and byte-budgeted with structured
 * truncation metadata (never a silent tail drop), the durable transcript keeps 64 KB strings, the wire catalog evicts
 * by richness instead of refusing later routes, and Phase-0 parse ceilings report every trim to the active run.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import '../src/server/discovery/providers/phase0-recon.ts'
import { phase0Host } from '../src/server/discovery/providers/phase0/host.ts'
import type { CodeGraphPort } from '../src/server/discovery/graph/code-graph-port.ts'
import { createCodeGraphToolSession } from '../src/server/engine/code-graph-tool.ts'
import { MAX_TRANSCRIPT_STRING_CHARS } from '../src/server/engine/live-transcript-writer.ts'
import { capRepoBashOutput, formatRepoBashToolResult } from '../src/server/engine/repo-bash.ts'
import {
  executeGrepSource,
  executeReadSource,
  resolveToolResultBytes,
} from '../src/server/engine/source-tools.ts'
import {
  buildRedactedBodySkeleton,
  WireTemplateCatalog,
} from '../src/server/engine/wire-template-catalog.ts'

type Json = Record<string, any>

function withRepo(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tool-budget-'))
  try {
    for (const [rel, body] of Object.entries(files)) writeFileSync(join(dir, rel), body)
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function fakePort(rows: readonly object[]): CodeGraphPort {
  const port = {
    stats: () => ({
      filesIndexed: 1,
      symbolsIndexed: rows.length,
      languages: ['typescript'],
      truncated: false,
    }),
    findDefinitions: (_s: string, o?: { limit?: number }) => rows.slice(0, o?.limit ?? rows.length),
    findCallers: (_s: string, o?: { limit?: number }) => rows.slice(0, o?.limit ?? rows.length),
    resolveRouteHandler: () => rows,
    traceMiddlewareChain: () => rows,
  }
  return port as unknown as CodeGraphPort
}

test('durable transcript keeps 64 KB strings; tool budgets clamp to that physical ceiling', () => {
  assert.equal(MAX_TRANSCRIPT_STRING_CHARS, 64_000)
  assert.equal(resolveToolResultBytes(10_000_000, 1024), MAX_TRANSCRIPT_STRING_CHARS)
  assert.equal(resolveToolResultBytes(undefined, 16 * 1024), 16 * 1024)
  assert.equal(resolveToolResultBytes(Number.NaN, 8 * 1024), 8 * 1024)
  assert.equal(resolveToolResultBytes(3, 8 * 1024), 1024)
})

test('code_graph pages with { offset, nextOffset, total } and reaches every row', () => {
  withRepo({ 'a.ts': 'x' }, dir => {
    const rows = Array.from({ length: 23 }, (_, i) => ({
      callee: 'f',
      caller: 'g',
      language: 'typescript',
      file: `src/f${i}.ts`,
      line: i + 1,
    }))
    const s = createCodeGraphToolSession({ repoRoot: dir, build: () => fakePort(rows) })
    const seen: string[] = []
    let offset: number | null = 0
    let pages = 0
    while (offset !== null) {
      const out = s.query({ action: 'callers', symbol: 'f', maxResults: 10, offset }) as Json
      assert.equal(out.ok, true)
      assert.equal(out.offset, offset)
      assert.ok(out.total >= out.offset + out.results.length)
      for (const r of out.results) seen.push(r.file)
      offset = out.nextOffset
      pages += 1
    }
    assert.equal(pages, 3)
    assert.deepEqual(
      seen,
      rows.map(r => r.file),
    )
    const bad = s.query({ action: 'callers', symbol: 'f', offset: -1 })
    assert.deepEqual([bad.ok, bad.errorCode], [false, 'INVALID_TOOL_ARGS'])
  })
})

test('code_graph byte cap emits truncated/totalBytes/shownBytes and resumes at the first held-back row', () => {
  withRepo({ 'a.ts': 'x' }, dir => {
    const mw = Array.from({ length: 10 }, (_, i) => `${i}-${'m'.repeat(280)}`)
    const rows = Array.from({ length: 12 }, (_, i) => ({
      framework: 'express',
      method: 'GET',
      path: `/r/${i}`,
      handler: 'h',
      file: `src/r${i}.ts`,
      line: i + 1,
      language: 'typescript',
      middleware: mw,
    }))
    const s = createCodeGraphToolSession({
      repoRoot: dir,
      build: () => fakePort(rows),
      toolResultBytes: 8 * 1024,
    })
    const out = s.query({ action: 'route_handler', routeHint: '/r', maxResults: 12 }) as Json
    assert.equal(out.truncated, true)
    assert.ok(out.totalBytes > out.shownBytes, `${out.totalBytes} > ${out.shownBytes}`)
    assert.ok(Buffer.byteLength(JSON.stringify(out)) <= 8 * 1024)
    assert.ok(out.results.length > 0 && out.results.length < 12)
    assert.equal(out.nextOffset, out.results.length)
    const next = s.query({
      action: 'route_handler',
      routeHint: '/r',
      maxResults: 12,
      offset: out.nextOffset,
    }) as Json
    assert.equal(next.results[0].path, `/r/${out.results.length}`)
  })
})

test('grep_source byte-capped pages hold matches back instead of dropping them', () => {
  const body = Array.from(
    { length: 50 },
    (_, i) => `const needle_${i} = '${'v'.repeat(120)}'`,
  ).join('\n')
  withRepo({ 'big.ts': body }, dir => {
    const seen = new Set<string>()
    let cursor: string | null = null
    let sawByteCap = false
    for (let guard = 0; guard < 60; guard += 1) {
      const out = JSON.parse(
        executeGrepSource(
          dir,
          { query: 'needle_', pageSize: 60, ...(cursor ? { cursor } : {}) },
          { toolResultBytes: 2048 },
        ),
      ) as Json
      assert.equal(out.ok, true)
      assert.equal(out.total, 50)
      assert.ok(Buffer.byteLength(JSON.stringify(out)) <= 2048 || out.matchCount === 1)
      if (out.totalBytes !== undefined) {
        sawByteCap = true
        assert.equal(out.truncated, true)
        assert.ok(out.totalBytes > out.shownBytes)
        assert.equal(out.nextOffset, out.offset + out.matchCount)
      }
      for (const m of out.matches as string[]) {
        assert.ok(!seen.has(m), 'pages never overlap')
        seen.add(m)
      }
      cursor = out.nextCursor
      if (!cursor) break
    }
    assert.ok(sawByteCap)
    assert.equal(seen.size, 50, 'every match is reachable through the cursor')
  })
})

test('read_source content window honours toolResultBytes', () => {
  const body = Array.from({ length: 400 }, (_, i) => `line ${i} ${'x'.repeat(60)}`).join('\n')
  withRepo({ 'f.ts': body }, dir => {
    const full = JSON.parse(executeReadSource(dir, { path: 'f.ts' })) as Json
    const small = JSON.parse(
      executeReadSource(dir, { path: 'f.ts' }, { toolResultBytes: 4096 }),
    ) as Json
    assert.equal(full.truncated, false)
    assert.equal(small.truncated, true)
    assert.ok(Buffer.byteLength(JSON.stringify(small)) <= 4096)
    assert.equal(small.nextStartLine, small.endLine + 1)
  })
})

test('repo_bash output cap reports totalBytes/shownBytes at a caller budget', () => {
  const capped = capRepoBashOutput('a'.repeat(5000), 'e'.repeat(100), 2048)
  assert.equal(capped.truncated, true)
  assert.deepEqual([capped.totalBytes, capped.shownBytes], [5100, 2048])
  assert.ok(capped.stdout.endsWith('[output truncated at 2048 bytes]'))
  const out = JSON.parse(
    formatRepoBashToolResult({ ok: true, exitCode: 0, timedOut: false, ...capped }),
  ) as Json
  assert.deepEqual([out.truncated, out.totalBytes, out.shownBytes], [true, 5100, 2048])
  const fits = capRepoBashOutput('ok', '', 2048)
  assert.equal('totalBytes' in fits, false)
})

test('wire catalog evicts by richness/distinctness instead of refusing later routes', () => {
  const origin = 'https://app.example.test'
  const catalog = new WireTemplateCatalog({ maxExemplars: 16 })
  for (let i = 0; i < 16; i += 1) {
    assert.ok(
      catalog.record({
        origin,
        method: 'GET',
        path: '/api/items',
        responseStatus: 200,
        personaLabel: `p${i}`,
      }),
    )
  }
  const fresh = catalog.record({
    origin,
    method: 'POST',
    path: '/api/orders',
    responseStatus: 201,
    requestBody: '{"sku":"a"}',
    requestHeaders: { 'content-type': 'application/json' },
    personaLabel: 'p0',
  })
  assert.ok(fresh, 'a new route displaces a redundant exemplar instead of being dropped')
  assert.equal(catalog.size, 16)
  assert.ok(catalog.list({ method: 'POST' }).length === 1)
  assert.deepEqual([catalog.stats().evicted, catalog.stats().rejected], [1, 0])

  const distinct = new WireTemplateCatalog({ maxExemplars: 16 })
  for (let i = 0; i < 16; i += 1)
    distinct.record({
      origin,
      method: 'GET',
      path: `/api/r${i}`,
      responseStatus: 200,
      personaLabel: 'p0',
    })
  const poorer = distinct.record({
    origin,
    method: 'GET',
    path: '/api/r3',
    responseStatus: 404,
    personaLabel: 'p1',
  })
  assert.equal(poorer, null, 'a less distinct newcomer never displaces a sole route exemplar')
  assert.deepEqual([distinct.stats().evicted, distinct.stats().rejected, distinct.size], [0, 1, 16])
})

test('wire catalog GraphQL query skeleton keeps up to 4,096 chars', () => {
  const query = `query Big { ${'field '.repeat(1000)}}`
  const sk = buildRedactedBodySkeleton(JSON.stringify({ query }), '/graphql', {
    contentType: 'application/json',
  })
  assert.equal(sk?.kind, 'graphql')
  assert.equal(sk?.graphqlQuery?.length, 4_096)
})

test('phase0 parse ceilings report every trim to the active run sink only', async () => {
  const host = phase0Host()
  const xs = Array.from({ length: 100 }, (_, i) => i)
  assert.equal(host.capJsRequestParams(xs).length, 40, 'no sink outside a run: windowed, no throw')
  const notes: Array<[string, number, number]> = []
  const out = host.runWithPhase0TruncationSink(
    (c, cap, n) => {
      notes.push([c, cap, n])
    },
    () => {
      host.capJsRequestParams(xs.slice(0, 10))
      return host.capJsRequestParams(xs)
    },
  )
  assert.deepEqual(out, xs.slice(0, 40))
  assert.deepEqual(notes, [['js_request_params', 40, 100]])

  const a: string[] = [],
    b: string[] = []
  await Promise.all([
    host.runWithPhase0TruncationSink(
      c => {
        a.push(c)
      },
      async () => {
        await Promise.resolve()
        host.capNavQueue(new Array(200).fill('x'))
      },
    ),
    host.runWithPhase0TruncationSink(
      c => {
        b.push(c)
      },
      async () => {
        await Promise.resolve()
        host.capRootHtmlLinks(new Array(200).fill('y'))
      },
    ),
  ])
  assert.deepEqual(
    [a, b],
    [['nav_queue'], ['root_html_links']],
    'concurrent runs never cross-attribute truncations',
  )
})
