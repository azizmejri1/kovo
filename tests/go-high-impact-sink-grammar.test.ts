/**
 * Go high-impact sink grammar (defensive white-box QA, `$0` LLM, hermetic, < 5s):
 *   - the shared Go request-reader grammar (Macaron / Gitea `ctx.Params`, Chi `chi.URLParam`, gorilla/mux, Echo) makes
 *     a handler local caller-controlled, so a `filepath.Join` + `os.Open` over it binds `path_archive_write`;
 *   - `filepath.Rel` only computes a relative path: unchecked it never suppresses the sink, while an escape check over
 *     its result (`strings.HasPrefix(rel, "..")` / `filepath.IsLocal(rel)`) before the sink does (clean twins);
 *   - `net/http` request constructors read the URL from its own argument slot (`http.NewRequest` 1,
 *     `http.NewRequestWithContext` 2), and `httputil.NewSingleHostReverseProxy` is an outbound fetcher;
 *   - Go `func` declaration lines never classify as sinks.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { GO_REQUEST_READS } from '../src/server/discovery/audit/sink-go-request-reads.ts'
import { classifySinkLine } from '../src/server/discovery/audit/sink-high-impact-families.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const FILE = 'internal/files/handler.go'
const rec = (line: number): RouteGuardIRRecord => ({
  opKey: 'http:GET /files/{name}',
  protocol: 'http',
  framework: 'gin',
  method: 'GET',
  pathTemplate: '/files/{name}',
  sourceFile: FILE,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  handler: { file: FILE, line },
  provenance: 'proven',
  confidence: 1,
})
/** `line:kind` of every route-bound high-impact lead compiled for one Go handler starting on line 2. */
function leads(src: readonly string[]): string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-sink-'))
  roots.push(root)
  mkdirSync(dirname(join(root, FILE)), { recursive: true })
  writeFileSync(join(root, FILE), `${['package files', ...src].join('\n')}\n`)
  const hs = compileSinkHypotheses({ repoDir: root, routeIr: [rec(2)] }).hypotheses
  return hs
    .filter(h => h.family === 'high_impact' && h.file === FILE)
    .map(h => `${h.line}:${h.kind}`)
}

/** Handler whose caller-controlled path segment is read by `read`, then Rel-computed, joined and opened. */
const pathHandler = (sig: string, read: string, check: readonly string[]): string[] => [
  `func Download(${sig}) {`,
  `\tname := ${read}`,
  '\tp := filepath.Join(root, name)',
  '\trel, err := filepath.Rel(root, p)',
  ...check,
  '\tf, err := os.Open(p)',
  '\tio.Copy(w, f)',
  '}',
]
const READERS = [
  ['ctx *context.Context', 'ctx.Params(":name")'],
  ['w http.ResponseWriter, r *http.Request', 'chi.URLParam(r, "name")'],
  ['w http.ResponseWriter, r *http.Request', 'mux.Vars(r)["name"]'],
  ['c echo.Context', 'c.QueryParam("name")'],
] as const

describe('Go request readers + unchecked filepath.Rel bind path_archive_write', () => {
  it('every reader shape is in the shared grammar', () => {
    for (const [, read] of READERS)
      assert.ok(
        GO_REQUEST_READS.some(re => re.test(read)),
        read,
      )
    assert.ok(!GO_REQUEST_READS.some(re => re.test('rows, err := db.Query(stmt, id)')))
    assert.ok(!GO_REQUEST_READS.some(re => re.test('row := db.QueryRow(stmt, id)')))
  })

  it('an unchecked filepath.Rel never suppresses the later os.Open', () => {
    for (const [sig, read] of READERS)
      assert.deepEqual(leads(pathHandler(sig, read, [])), ['6:path_archive_write'], read)
  })

  it('a filepath.Rel computed but checked only for err still emits', () => {
    const check = ['\tif err != nil {', '\t\treturn', '\t}']
    const [sig, read] = READERS[0]
    assert.deepEqual(leads(pathHandler(sig, read, check)), ['9:path_archive_write'])
  })
})

describe('clean twins: an escape-checked filepath.Rel result guards the joined path', () => {
  const twins = [
    ['\tif err != nil || strings.HasPrefix(rel, "..") {', '\t\treturn', '\t}'],
    ['\tif !filepath.IsLocal(rel) {', '\t\treturn', '\t}'],
    ['\tif strings.Contains(rel, "..") {', '\t\treturn', '\t}'],
  ]
  it('strings.HasPrefix / strings.Contains with ".." and filepath.IsLocal emit nothing', () => {
    for (const [sig, read] of READERS)
      for (const check of twins)
        assert.deepEqual(leads(pathHandler(sig, read, check)), [], check[0])
  })

  it('an escape check after the sink does not suppress it', () => {
    const [sig, read] = READERS[1]
    const src = pathHandler(sig, read, [])
    const late = [
      ...src.slice(0, 5),
      '\tif strings.HasPrefix(rel, "..") {',
      '\t\treturn',
      '\t}',
      ...src.slice(5),
    ]
    assert.deepEqual(leads(late), ['6:path_archive_write'])
  })

  it('a ".." check over an unrelated value does not guard the path', () => {
    const [sig, read] = READERS[0]
    const check = ['\tif strings.HasPrefix(mime, "..") {', '\t\treturn', '\t}']
    assert.deepEqual(leads(pathHandler(sig, read, check)), ['9:path_archive_write'])
  })
})

describe('net/http outbound fetchers read the URL from its argument slot', () => {
  const flow = { caller: new Set(['targetUrl']), pathLocals: new Set<string>() }
  const go = (line: string): string | null => classifySinkLine(line, '.go', flow)

  it('http.NewRequest / NewRequestWithContext / NewSingleHostReverseProxy over a caller URL emit', () => {
    assert.equal(go('\treq, err := http.NewRequest("GET", targetUrl, nil)'), 'outbound_fetch')
    assert.equal(
      go('\treq, err := http.NewRequestWithContext(ctx, "GET", targetUrl, nil)'),
      'outbound_fetch',
    )
    assert.equal(go('\tproxy := httputil.NewSingleHostReverseProxy(target)'), 'outbound_fetch')
  })

  it('constant URLs in the URL slot are clean twins, whatever the other arguments are', () => {
    assert.equal(
      go('\treq, err := http.NewRequestWithContext(ctx, "GET", "https://fixed", nil)'),
      null,
    )
    assert.equal(go('\treq, err := http.NewRequest("POST", "https://fixed/api", body)'), null)
    assert.equal(go('\treq, err := http.NewRequest(method, UPSTREAM_URL, r.Body)'), null)
  })

  it('a route-bound handler fetching a caller URL emits outbound_fetch_url', () => {
    const src = [
      'func Proxy(c echo.Context) error {',
      '\ttargetUrl := c.QueryParam("url")',
      '\treq, err := http.NewRequestWithContext(c.Request().Context(), "GET", targetUrl, nil)',
      '\tresp, err := client.Do(req)',
      '\treturn c.JSON(200, resp.StatusCode)',
      '}',
    ]
    assert.deepEqual(leads(src), ['4:outbound_fetch_url'])
    const fixed = src.map(l => l.replace(', targetUrl, nil', ', "https://fixed", nil'))
    assert.deepEqual(leads(fixed), [])
  })
})

describe('Go func declaration lines are never sinks', () => {
  it('a declaration whose name / parameters look like a sink call is ignored', () => {
    const flow = { caller: new Set(['u']), pathLocals: new Set<string>() }
    assert.equal(
      classifySinkLine('func fetch(u string) (*http.Response, error) {', '.go', flow),
      null,
    )
    assert.equal(classifySinkLine('func (s *Svc) open(u string) error {', '.go', flow), null)
    assert.equal(classifySinkLine('\tresp, err := http.Get(u)', '.go', flow), 'outbound_fetch')
  })
})
