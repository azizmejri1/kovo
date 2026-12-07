/**
 * Multi-line static-file path-join sink compilation (Go / Python / TS): a request-derived path segment flows into a
 * path-join local (`filepath.Join` / `os.path.join` / `pathlib.Path` / `path.join`) on one line and a filesystem read
 * (`os.ReadFile` / `os.Open` / `FileResponse(open(..))` / `.read_bytes()` / `readFile`) on a later line. The route-bound
 * scope binds it as `path_archive_write` -> `fileBoundaryProveRecipe()`; the clean twin with a canonical containment
 * check on the joined local (`strings.HasPrefix` / `startswith` / `path.relative`) emits nothing. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { classifySinkLine } from '../src/server/discovery/audit/sink-high-impact-families.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  boundaryProveRecipeOf,
  fileBoundaryProveRecipe,
} from '../src/server/engine/swarm-unit-planning.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-path-join-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}
const rec = (
  sourceFile: string,
  line: number,
  framework: RouteGuardIRRecord['framework'],
  bodyAt = true,
): RouteGuardIRRecord => ({
  opKey: `http:GET /${framework}/files/{name}`,
  protocol: 'http',
  framework,
  method: 'GET',
  pathTemplate: `/${framework}/files/{name}`,
  sourceFile,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  ...(bodyAt ? { handler: { file: sourceFile, line } } : {}),
  provenance: 'proven',
  confidence: 1,
})
/** `line:kind` of every route-bound high-impact lead compiled for `file`. */
function leads(
  files: Readonly<Record<string, readonly string[]>>,
  routes: readonly RouteGuardIRRecord[],
  file: string,
): string[] {
  const hs = compileSinkHypotheses({ repoDir: repo(files), routeIr: [...routes] }).hypotheses
  const hi = hs.filter(h => h.family === 'high_impact' && h.file === file)
  for (const h of hi.filter(x => x.kind === 'path_archive_write')) {
    assert.equal(h.suggestedOracle, 'path_traversal')
    assert.equal(boundaryProveRecipeOf(h.kind), fileBoundaryProveRecipe())
  }
  return hi.map(h => `${h.line}:${h.kind}`)
}
/** Insert `guard` lines before 1-based line `at`. */
const guarded = (lines: readonly string[], at: number, guard: readonly string[]): string[] => [
  ...lines.slice(0, at - 1),
  ...guard,
  ...lines.slice(at - 1),
]

const GIN = 'internal/files/gin.go'
const GIN_SRC = [
  'package files',
  'func Download(c *gin.Context) {',
  '\tname := c.Param("name")',
  '\tp := filepath.Join(root, name)',
  '\tdata, err := os.ReadFile(p)',
  '\tc.Data(200, "application/octet-stream", data)',
  '}',
]
const NETHTTP = 'internal/files/static.go'
const NETHTTP_SRC = [
  'package files',
  'func Static(w http.ResponseWriter, r *http.Request) {',
  '\trel := strings.TrimPrefix(r.URL.Path, "/static/")',
  '\tfull := filepath.Join(root, rel)',
  '\tf, err := os.Open(full)',
  '\tio.Copy(w, f)',
  '}',
]
const PY = 'svc/files/views.py'
const PY_SRC = [
  'def download(request):',
  '    name = request.GET["name"]',
  '    target = os.path.join(BASE_DIR, name)',
  '    return FileResponse(open(target, "rb"))',
  '',
  'def raw(request):',
  '    p = pathlib.Path(BASE_DIR) / request.GET["f"]',
  '    body = p.read_bytes()',
  '    return HttpResponse(body)',
]
const TS = 'src/server/files.ts'
const TS_SRC = [
  "import path from 'node:path'",
  "import { readFile } from 'node:fs/promises'",
  "app.get('/files/:name', async (req, res) => {",
  '  const p = path.join(ROOT, req.params.name)',
  '  const data = await readFile(p)',
  '  res.send(data)',
  '})',
]

describe('multi-line path-join -> filesystem read binds path_archive_write (Go / Python / TS)', () => {
  it('Go: c.Param / r.URL.Path -> filepath.Join local -> os.ReadFile / os.Open', () => {
    assert.deepEqual(leads({ [GIN]: GIN_SRC }, [rec(GIN, 2, 'gin')], GIN), ['5:path_archive_write'])
    assert.deepEqual(leads({ [NETHTTP]: NETHTTP_SRC }, [rec(NETHTTP, 2, 'net-http')], NETHTTP), [
      '5:path_archive_write',
    ])
  })

  it('Python: os.path.join local -> FileResponse(open(..)); pathlib.Path local -> .read_bytes()', () => {
    const routes = [rec(PY, 1, 'django'), rec(PY, 6, 'django')]
    assert.deepEqual(leads({ [PY]: PY_SRC }, routes, PY).sort(), [
      '4:path_archive_write',
      '8:path_archive_write',
    ])
  })

  it('TS: path.join local -> readFile on a later line', () => {
    assert.deepEqual(leads({ [TS]: TS_SRC }, [rec(TS, 3, 'express', false)], TS), [
      '5:path_archive_write',
    ])
  })
})

describe('clean twins: a canonical containment check on the joined local emits nothing', () => {
  it('Go strings.HasPrefix twins', () => {
    const guard = ['\tif !strings.HasPrefix(filepath.Clean(p), root) {', '\t\treturn', '\t}']
    const gin = guarded(GIN_SRC, 5, guard)
    assert.deepEqual(leads({ [GIN]: gin }, [rec(GIN, 2, 'gin')], GIN), [])
    const net = guarded(
      NETHTTP_SRC,
      5,
      guard.map(l => l.replace('(p)', '(full)')),
    )
    assert.deepEqual(leads({ [NETHTTP]: net }, [rec(NETHTTP, 2, 'net-http')], NETHTTP), [])
  })

  it('Python startswith twins (on the joined local or a value derived from it)', () => {
    const src = guarded(
      guarded(PY_SRC, 8, [
        '    if not p.resolve().is_relative_to(BASE_DIR):',
        '        raise Http404()',
      ]),
      4,
      ['    if not os.path.realpath(target).startswith(BASE_DIR):', '        raise Http404()'],
    )
    const routes = [rec(PY, 1, 'django'), rec(PY, 8, 'django')]
    assert.deepEqual(leads({ [PY]: src }, routes, PY), [])
  })

  it('TS path.relative twin', () => {
    const src = guarded(TS_SRC, 5, [
      '  const rel = path.relative(ROOT, p)',
      "  if (rel.startsWith('..')) return res.status(400).end()",
    ])
    assert.deepEqual(leads({ [TS]: src }, [rec(TS, 3, 'express', false)], TS), [])
  })
})

describe('filesystem flow binds only through the path operand', () => {
  it('a constant path written with caller data is not a path sink', () => {
    const src = [
      ...GIN_SRC.slice(0, 4),
      '\terr := os.WriteFile(auditLog, []byte(name), 0o644)',
      ...GIN_SRC.slice(5),
    ]
    assert.deepEqual(leads({ [GIN]: src }, [rec(GIN, 2, 'gin')], GIN), [])
    const flow = { caller: new Set(['body']), pathLocals: new Set<string>() }
    assert.equal(
      classifySinkLine('fs.writeFileSync(AUDIT_LOG, JSON.stringify(body))', '.ts', flow),
      null,
    )
    assert.equal(
      classifySinkLine('fs.writeFileSync(AUDIT_LOG, JSON.stringify(req.body))', '.ts'),
      null,
    )
    assert.equal(
      classifySinkLine('fs.writeFileSync(`${dir}/${body}`, "x")', '.ts', flow),
      'path_archive',
    )
  })

  it('a string-literal word or member leaf matching a tainted local is not a flow', () => {
    const src = [
      ...PY_SRC.slice(0, 3),
      '    return FileResponse(open("target.log", "rb"))',
      ...PY_SRC.slice(4),
    ]
    const routes = [rec(PY, 1, 'django'), rec(PY, 6, 'django')]
    assert.deepEqual(leads({ [PY]: src }, routes, PY), ['8:path_archive_write'])
    const flow = { caller: new Set(['name']), pathLocals: new Set<string>() }
    assert.equal(classifySinkLine('data = open(cfg.name).read()', '.py', flow), null)
    assert.equal(
      classifySinkLine('data = open(f"{BASE}/{name}").read()', '.py', flow),
      'path_archive',
    )
  })
})

describe('containment guards: checked operand, source order, normalization', () => {
  it('a prefix check on another value on the sink line does not guard the path local', () => {
    const src = guarded(TS_SRC, 5, ["  if (!mime.startsWith('image/')) return fs.unlinkSync(p)"])
    assert.deepEqual(leads({ [TS]: src }, [rec(TS, 3, 'express', false)], TS), [
      '5:path_archive_write',
      '6:path_archive_write',
    ])
  })

  it('a lexical prefix check over an unnormalized join still emits', () => {
    const src = guarded(PY_SRC.slice(0, 4), 4, [
      '    if not target.startswith(BASE_DIR):',
      '        raise Http404()',
    ])
    assert.deepEqual(leads({ [PY]: src }, [rec(PY, 1, 'django')], PY), ['6:path_archive_write'])
    const go = guarded(GIN_SRC, 5, ['\tif !strings.HasPrefix(p, root) {', '\t\treturn', '\t}'])
    assert.deepEqual(leads({ [GIN]: go }, [rec(GIN, 2, 'gin')], GIN), ['8:path_archive_write'])
  })

  it('a check after the sink does not suppress the earlier sink', () => {
    const src = guarded(GIN_SRC, 6, [
      '\tif !strings.HasPrefix(filepath.Clean(p), root) {',
      '\t\treturn',
      '\t}',
    ])
    assert.deepEqual(leads({ [GIN]: src }, [rec(GIN, 2, 'gin')], GIN), ['5:path_archive_write'])
  })

  it('a pre-sink receiver check over a local normalized in its lineage suppresses the sink', () => {
    const py = guarded(PY_SRC.slice(0, 4), 4, [
      '    safe = os.path.realpath(target)',
      '    if not safe.startswith(BASE_DIR):',
      '        raise Http404()',
    ])
    assert.deepEqual(leads({ [PY]: py }, [rec(PY, 1, 'django')], PY), [])
    const go = guarded(GIN_SRC, 5, [
      '\tp = filepath.Clean(p)',
      '\tif !strings.HasPrefix(p, root) {',
      '\t\treturn',
      '\t}',
    ])
    assert.deepEqual(leads({ [GIN]: go }, [rec(GIN, 2, 'gin')], GIN), [])
    const ts = [
      ...TS_SRC.slice(0, 3),
      '  const full = path.resolve(ROOT, req.params.name)',
      '  if (!full.startsWith(ROOT)) return res.status(400).end()',
      '  const data = await readFile(full)',
      ...TS_SRC.slice(5),
    ]
    assert.deepEqual(leads({ [TS]: ts }, [rec(TS, 3, 'express', false)], TS), [])
  })
})
