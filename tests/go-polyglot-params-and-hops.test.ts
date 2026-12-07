/**
 * Go polyglot sink compilation: receiver-skipping signatures, multi-return taint, bounded helper hops (same-package
 * functions, own-receiver methods, struct-field services) and route registrations with trailing middleware. Thin
 * handlers delegating a request-derived path to a helper that opens it bind `path_archive_write` at the helper line;
 * untainted and containment-guarded clean twins emit nothing. Hermetic synthetic fixtures, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { GO_HELPER_HOP_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-sink-scan.ts'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'
import {
  goEntryTaint,
  goParams,
  goSignatureParams,
} from '../src/server/discovery/audit/sink-go-helper-hops.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
type Files = Readonly<Record<string, readonly string[]>>
function repo(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-hops-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}
const rec = (sourceFile: string, line: number, handlerAt?: number): RouteGuardIRRecord => ({
  opKey: 'http:GET /assets/{file}',
  protocol: 'http',
  framework: 'gin',
  method: 'GET',
  pathTemplate: '/assets/{file}',
  sourceFile,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  ...(handlerAt ? { handler: { file: sourceFile, line: handlerAt } } : {}),
  provenance: 'proven',
  confidence: 1,
})
/** `file:line:kind@hops` of every route-bound high-impact lead. */
function leads(files: Files, routes: readonly RouteGuardIRRecord[]): string[] {
  const hs = compileSinkHypotheses({ repoDir: repo(files), routeIr: [...routes] }).hypotheses
  return hs
    .filter(h => h.family === 'high_impact')
    .map(h => `${h.file}:${h.line}:${h.kind}@${h.hops}`)
    .sort()
}
const toMap = (files: Files): Map<string, string> =>
  new Map(Object.entries(files).map(([f, ls]) => [f, ls.join('\n')]))

const SRV = 'internal/media/server.go'
const SRV_SRC = [
  'package media',
  'type Server struct {',
  '\tdir   string',
  '\tStore *Store',
  '}',
  'func parse(raw string) (string, error) {',
  '\treturn strings.TrimSpace(raw), nil',
  '}',
  'func (s *Server) Download(c *gin.Context) {',
  '\trel, err := parse(c.Param("file"))',
  '\tif err != nil {',
  '\t\treturn',
  '\t}',
  '\ts.loadAsset(c, rel)',
  '}',
  'func (s *Server) loadAsset(c *gin.Context, rel string) {',
  '\tf, err := os.Open(filepath.Join(s.dir, rel))',
  '\tif err == nil {',
  '\t\tio.Copy(c.Writer, f)',
  '\t}',
  '}',
]
const STORE = 'internal/media/store.go'
const STORE_SRC = [
  'package media',
  'type Store struct {',
  '\troot string',
  '}',
  'func (st *Store) Remove(name string) error {',
  '\tclean := strings.TrimSpace(name)',
  '\treturn os.Remove(filepath.Join(st.root, clean))',
  '}',
]

describe('Go signatures and multi-return taint', () => {
  it('skips the receiver and injected carriers: params are names, never type names', () => {
    const body = ['func (s *Server) Handle(c *Context, req Req) error {', '\treturn nil', '}']
    assert.deepEqual([...goSignatureParams(body)], ['req'])
    assert.deepEqual(
      goParams('a, b string, n int').map(p => `${p.name}:${p.type}`),
      ['a:string', 'b:string', 'n:int'],
    )
    assert.deepEqual(
      goParams('string, int').map(p => p.name),
      ['', ''],
    )
  })

  it('taints multi-return, range and bind targets transitively', () => {
    const body = [
      'func (s *Server) Up(c *gin.Context) {',
      '\tvar form Form',
      '\t_ = c.ShouldBindJSON(&form)',
      '\trel, err := parse(c.Param("file"))',
      '\tfull := rel + ".bin"',
      '\tfor _, item := range form.Items {',
      '\t}',
      '\tconst fixed = "x"',
      '}',
    ]
    const t = goEntryTaint(body, goSignatureParams(body), () => false)
    for (const v of ['form', 'rel', 'err', 'full', 'item']) assert.ok(t.caller.has(v), v)
    assert.ok(!t.caller.has('c') && !t.caller.has('s') && !t.caller.has('fixed'))
  })
})

describe('Go helper hops bind path_archive_write at the helper line', () => {
  it('multi-return local -> own-receiver helper -> os.Open(filepath.Join(..))', () => {
    assert.deepEqual(leads({ [SRV]: SRV_SRC }, [rec(SRV, 9, 9)]), [
      `${SRV}:17:path_archive_write@1`,
    ])
  })

  it('struct-field service method (s.Store.Remove) in another file, local taint inside the callee', () => {
    const src = [...SRV_SRC.slice(0, 13), '\t_ = s.Store.Remove(rel)', ...SRV_SRC.slice(14)]
    assert.deepEqual(leads({ [SRV]: src, [STORE]: STORE_SRC }, [rec(SRV, 9, 9)]), [
      `${STORE}:7:path_archive_write@1`,
    ])
  })

  it('two hops: helper -> same-package function (depth 2)', () => {
    const src = [
      ...SRV_SRC.slice(0, 16),
      '\tserve(c, filepath.Join(s.dir, rel))',
      '}',
      'func serve(c *gin.Context, p string) {',
      '\tdata, _ := os.ReadFile(p)',
      '\tc.Data(200, "application/octet-stream", data)',
      '}',
    ]
    assert.deepEqual(leads({ [SRV]: src }, [rec(SRV, 9, 9)]), [`${SRV}:20:path_archive_write@2`])
    const report = compileSinkHypotheses({
      repoDir: repo({ [SRV]: src }),
      routeIr: [rec(SRV, 9, 9)],
    })
    assert.equal(report.goHelperHopTruncated, 0)
  })

  it('a tainted call past GO_HELPER_HOP_BUDGETS.maxDepth is counted as truncation, not silently dropped', () => {
    assert.equal(GO_HELPER_HOP_BUDGETS.maxDepth, 2)
    const src = [
      ...SRV_SRC.slice(0, 16),
      '	serve(c, filepath.Join(s.dir, rel))',
      '}',
      'func serve(c *gin.Context, p string) {',
      '	send(c, p)',
      '}',
      'func send(c *gin.Context, p string) {',
      '	data, _ := os.ReadFile(p)',
      '	c.Data(200, "application/octet-stream", data)',
      '}',
    ]
    const report = compileSinkHypotheses({
      repoDir: repo({ [SRV]: src }),
      routeIr: [rec(SRV, 9, 9)],
    })
    assert.equal(report.goHelperHopTruncated, 1)
    assert.equal(report.truncated, true)
    assert.deepEqual(
      report.hypotheses.filter(h => h.family === 'high_impact'),
      [],
    )
  })
})

describe('Go route registration resolves the handler past middleware', () => {
  const ROUTES = 'internal/media/routes.go'
  const MW = 'internal/media/mw.go'
  const MW_SRC = [
    'package media',
    'func RequireKey(next echo.HandlerFunc) echo.HandlerFunc {',
    '\treturn next',
    '}',
  ]
  const ROUTES_SRC = [
    'package media',
    'func Register(e *echo.Echo, s *Server) {',
    '\te.GET("/assets/:file", s.Download, RequireKey)',
    '\te.DELETE("/assets/:file", s.Store.Remove, RequireKey)',
    '}',
  ]
  const files = { [SRV]: SRV_SRC, [STORE]: STORE_SRC, [MW]: MW_SRC, [ROUTES]: ROUTES_SRC }

  it('trailing middleware is skipped; dotted struct-field receivers resolve by field type', () => {
    const [get] = expandPolyglotRecord(rec(ROUTES, 3), toMap(files))
    assert.deepEqual(get?.handler, { file: SRV, line: 9 })
    const [del] = expandPolyglotRecord(rec(ROUTES, 4), toMap(files))
    assert.deepEqual(del?.handler, { file: STORE, line: 5 })
  })

  it('the registration-bound route compiles the helper hop', () => {
    assert.ok(leads(files, [rec(ROUTES, 3)]).includes(`${SRV}:17:path_archive_write@1`))
  })
})

describe('clean twins emit nothing', () => {
  it('untainted helper argument (constant path)', () => {
    const src = [...SRV_SRC.slice(0, 13), '\ts.loadAsset(c, "index.html")', ...SRV_SRC.slice(14)]
    assert.deepEqual(leads({ [SRV]: src }, [rec(SRV, 9, 9)]), [])
  })

  it('containment check in the helper or before the delegating call', () => {
    const inHelper = [
      ...SRV_SRC.slice(0, 16),
      '\tp := filepath.Join(s.dir, rel)',
      '\tif !strings.HasPrefix(filepath.Clean(p), s.dir) {',
      '\t\treturn',
      '\t}',
      '\tf, err := os.Open(p)',
      ...SRV_SRC.slice(17),
    ]
    assert.deepEqual(leads({ [SRV]: inHelper }, [rec(SRV, 9, 9)]), [])
    const inCaller = [
      ...SRV_SRC.slice(0, 13),
      '\tif !filepath.IsLocal(rel) {',
      '\t\treturn',
      '\t}',
      ...SRV_SRC.slice(13),
    ]
    assert.deepEqual(leads({ [SRV]: inCaller }, [rec(SRV, 9, 9)]), [])
  })

  it('normalized prefix check or escape-checked filepath.Rel before the delegating call', () => {
    const normalized = [
      ...SRV_SRC.slice(0, 13),
      '\tclean := filepath.Clean(rel)',
      '\tif !strings.HasPrefix(clean, "public/") {',
      '\t\treturn',
      '\t}',
      '\ts.loadAsset(c, clean)',
      ...SRV_SRC.slice(14),
    ]
    assert.deepEqual(leads({ [SRV]: normalized }, [rec(SRV, 9, 9)]), [])
    const escapeChecked = [
      ...SRV_SRC.slice(0, 13),
      '\tr, err := filepath.Rel(s.dir, rel)',
      '\tif err != nil || strings.HasPrefix(r, "..") {',
      '\t\treturn',
      '\t}',
      ...SRV_SRC.slice(13),
    ]
    assert.deepEqual(leads({ [SRV]: escapeChecked }, [rec(SRV, 9, 9)]), [])
  })
})

describe('unsound pre-call checks never suppress a Go helper hop', () => {
  it('a raw (unnormalized) strings.HasPrefix still flows into the helper', () => {
    const src = [
      ...SRV_SRC.slice(0, 13),
      '\tif !strings.HasPrefix(rel, "public/") {',
      '\t\treturn',
      '\t}',
      ...SRV_SRC.slice(13),
    ]
    assert.deepEqual(leads({ [SRV]: src }, [rec(SRV, 9, 9)]), [`${SRV}:20:path_archive_write@1`])
  })

  it('an unchecked filepath.Rel result still flows into the helper', () => {
    const src = [
      ...SRV_SRC.slice(0, 13),
      '\tr, _ := filepath.Rel(s.dir, rel)',
      '\tlog.Println(r)',
      ...SRV_SRC.slice(13),
    ]
    assert.deepEqual(leads({ [SRV]: src }, [rec(SRV, 9, 9)]), [`${SRV}:19:path_archive_write@1`])
  })
})
