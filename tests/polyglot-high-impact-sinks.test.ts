/**
 * Unified 6-stack x 5-class high-impact sink grammar (`sink-high-impact-families.ts` + `sink-family-sql-polyglot.ts`):
 * every stack (TS/JS, Python, Go, Ruby, Java, PHP) yields exact `sinkFile` / `sinkLine` sites for dynamic SQL and the five
 * high-impact classes, parameterized / constant twins yield zero, Go / PHP handler bodies bind route-bound
 * `dynamic_sql_query` + `high_impact` hypotheses (no `other`-language early drop), a TS route binds a 1-hop command sink
 * with its CVSS potential tier, and the Code Auditor sink map is a pure projection of the compiler's site pass.
 * Hermetic temp repos, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  compileSinkHypotheses,
  compileSinkSites,
  type CompiledSinkHypothesis,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  classifySinkLine,
  hostGuardIn,
  sinkClassOfKind,
} from '../src/server/discovery/audit/sink-high-impact-families.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  buildCodeAuditorSinkIndex,
  CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS,
  renderCodeAuditorSinkIndex,
} from '../src/server/engine/code-auditor-sinks.ts'
import { resolveCodeAuditorSinkScanBudgets } from '../src/server/run-safety-budgets.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hi-sinks-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const sitesOf = (root: string) =>
  compileSinkSites({
    repoDir: root,
    budgets: resolveCodeAuditorSinkScanBudgets({ env: {} }),
    extraSkipDirs: CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS,
  }).sites
/** `line:class` of every site in `file`. */
const linesIn = (root: string, file: string): string[] =>
  sitesOf(root)
    .filter(s => s.sinkFile === file)
    .map(s => `${s.sinkLine}:${s.sinkClass}`)

const CLASSES = [
  'sql_interpolation',
  'sql_interpolation',
  'template_eval',
  'command_exec',
  'path_archive',
  'outbound_fetch',
  'auth_state',
] as const
/** Seven vulnerable lines per stack (two SQL shapes + the five high-impact classes), in {@link CLASSES} order. */
const VULNERABLE: Readonly<Record<string, readonly string[]>> = {
  'src/server/sinks.ts': [
    'export async function handle(req, res) {',
    '  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE id = ${req.params.id}`)',
    '  await knex.raw(`SELECT * FROM t ORDER BY ${req.query.sort}`)',
    '  const tpl = Handlebars.compile(req.body.template)',
    '  exec(`convert ${req.body.file} out.png`)',
    '  new AdmZip(req.file.path).extractAllTo(dest, true)',
    '  await page.goto(req.body.url)',
    '  req.session.userId = req.body.userId',
    '}',
  ],
  'svc/views.py': [
    'def view(request):',
    "    cursor.execute(f\"SELECT * FROM users WHERE name = '{request.GET['n']}'\")",
    '    stmt = text(f"SELECT * FROM t ORDER BY {request.GET[\'s\']}")',
    '    jinja2.Template(request.form["tpl"]).render()',
    '    subprocess.run(f"ping {request.GET[\'host\']}", shell=True)',
    '    zipfile.ZipFile(upload).extractall(dest)',
    '    requests.get(request.GET["url"], timeout=5)',
    '    session["user_id"] = request.POST["user_id"]',
  ],
  'cmd/api/handlers.go': [
    'package api',
    'func Handle(w http.ResponseWriter, r *http.Request) {',
    '\tdb.Query("SELECT * FROM users WHERE name = \'" + r.URL.Query().Get("n") + "\'")',
    '\tgormDB.Order(fmt.Sprintf("%s desc", r.FormValue("sort"))).Find(&rows)',
    '\tt, _ := template.New("p").Parse(r.FormValue("tpl"))',
    '\tout, _ := exec.Command("sh", "-c", r.FormValue("cmd")).Output()',
    '\ttarget := filepath.Join(dest, f.Name)',
    '\tresp, _ := http.Get(r.URL.Query().Get("url"))',
    '\tsession.Values["uid"] = r.FormValue("uid")',
    '}',
  ],
  'app/controllers/things_controller.rb': [
    'class ThingsController < ApplicationController',
    '  def show',
    '    Thing.where("name = \'#{params[:name]}\'")',
    '    Thing.order(params[:sort])',
    '    ERB.new(params[:tpl]).result(binding)',
    '    Open3.capture2("convert #{params[:file]} out.png")',
    '    zip.each { |e| e.extract(File.join(dest, e.name)) }',
    '    Net::HTTP.get(URI(params[:url]))',
    '    session[:user_id] = params[:user_id]',
    '  end',
    'end',
  ],
  'src/main/java/app/ThingController.java': [
    'public class ThingController {',
    '  public void handle(HttpServletRequest request) throws Exception {',
    '    em.createNativeQuery("SELECT * FROM things WHERE name = \'" + request.getParameter("n") + "\'");',
    '    em.createQuery("SELECT t FROM Thing t ORDER BY " + request.getParameter("sort"));',
    '    Expression e = new SpelExpressionParser().parseExpression(request.getParameter("expr"));',
    '    Runtime.getRuntime().exec("sh -c " + request.getParameter("cmd"));',
    '    File out = new File(dest, entry.getName());',
    '    String body = restTemplate.getForObject(request.getParameter("url"), String.class);',
    '    request.getSession().setAttribute("uid", request.getParameter("uid"));',
    '  }',
    '}',
  ],
  'app/Http/Controllers/ThingController.php': [
    '<?php',
    'class ThingController extends Controller {',
    '    public function show(Request $request) {',
    '        $rows = DB::select("SELECT * FROM things WHERE name = \'" . $request->input(\'n\') . "\'");',
    "        $rows = Thing::orderByRaw($request->input('sort'))->get();",
    "        $tpl = $twig->createTemplate($request->input('tpl'));",
    '        $out = shell_exec("convert " . $request->input(\'file\') . " out.png");',
    '        $zip->extractTo($dest);',
    "        $ch = curl_init($request->input('url'));",
    "        $_SESSION['uid'] = $_POST['uid'];",
    '    }',
    '}',
  ],
}
/** Parameterized / constant / argv-only twins of the same APIs: zero sites. */
const CLEAN: Readonly<Record<string, readonly string[]>> = {
  'src/server/safe.ts': [
    'export async function handle(req, res) {',
    '  await prisma.$queryRaw`SELECT * FROM t WHERE id = ${req.params.id}`',
    "  await knex.raw('SELECT * FROM t WHERE id = ?', [req.params.id])",
    "  const tpl = Handlebars.compile('<p>{{name}}</p>')",
    "  execFile('convert', [input, 'out.png'])",
    "  const data = fs.readFileSync(path.join(__dirname, 'static.json'))",
    "  await fetch('https://api.example.test/health')",
    '  req.session.userId = user.id',
    '}',
  ],
  'svc/safe.py': [
    'def view(request):',
    '    cursor.execute("SELECT * FROM users WHERE name = %s", (request.GET["n"],))',
    '    Model.objects.filter(name=request.GET["n"])',
    '    subprocess.run(["ping", "-c", "1", host])',
    '    tarfile.open(path).extractall(dest, filter="data")',
    '    requests.get("https://api.example.test/status", timeout=5)',
    '    session["user_id"] = user.id',
  ],
  'cmd/api/safe.go': [
    'package api',
    'func Safe(w http.ResponseWriter, r *http.Request) {',
    '\tdb.Query("SELECT * FROM users WHERE name = $1", name)',
    '\tgormDB.Order("created_at desc").Find(&rows)',
    '\tt := template.Must(template.ParseFiles("page.tmpl"))',
    '\tout, _ := exec.Command("git", "status").Output()',
    '\ttarget := filepath.Join(dest, "static.txt")',
    '\tresp, _ := http.Get("https://api.example.test/health")',
    '\tsession.Values["uid"] = user.ID',
    '}',
  ],
  'app/controllers/safe_controller.rb': [
    'class SafeController < ApplicationController',
    '  def show',
    '    Thing.where(name: params[:name])',
    '    Thing.order(created_at: :desc)',
    '    system("ls", dir)',
    '    HTTParty.get("https://api.example.test/health")',
    '    session[:user_id] = user.id',
    '  end',
    'end',
  ],
  'src/main/java/app/SafeController.java': [
    'public class SafeController {',
    '  public void handle(HttpServletRequest request) throws Exception {',
    '    em.createNativeQuery("SELECT * FROM things WHERE name = ?1").setParameter(1, name);',
    '    Expression e = new SpelExpressionParser().parseExpression("\'constant\'");',
    '    new ProcessBuilder("git", "status").start();',
    '    File out = new File(dest, "static.txt");',
    '    String body = restTemplate.getForObject("https://api.example.test/health", String.class);',
    '    session.setAttribute("uid", user.getId());',
    '  }',
    '}',
  ],
  'app/Http/Controllers/SafeController.php': [
    '<?php',
    'class SafeController extends Controller {',
    '    public function show(Request $request) {',
    "        $rows = DB::select('SELECT * FROM things WHERE name = ?', [$request->input('n')]);",
    "        $rows = Thing::orderBy('created_at')->get();",
    "        $out = shell_exec('git status');",
    "        $data = file_get_contents(storage_path('static.json'));",
    "        $res = Http::get('https://api.example.test/health');",
    "        $_SESSION['uid'] = $user->id;",
    '    }',
    '}',
  ],
}
const text = (lines: readonly string[]): string => `${lines.join('\n')}\n`
const all = (src: Readonly<Record<string, readonly string[]>>): Record<string, string> =>
  Object.fromEntries(Object.entries(src).map(([f, l]) => [f, text(l)]))
/** 1-based line of each vulnerable fixture's first sink (one sink line per {@link CLASSES} entry follows). */
const FIRST_SINK_LINE: Readonly<Record<string, number>> = {
  'src/server/sinks.ts': 2,
  'svc/views.py': 2,
  'cmd/api/handlers.go': 3,
  'app/controllers/things_controller.rb': 3,
  'src/main/java/app/ThingController.java': 3,
  'app/Http/Controllers/ThingController.php': 4,
}
const expected = (file: string): string[] =>
  CLASSES.map((c, k) => `${FIRST_SINK_LINE[file]! + k}:${c}`)

describe('high-impact sink grammar: 6 stacks x (SQL + 5 classes)', () => {
  const root = repo({ ...all(VULNERABLE), ...all(CLEAN) })
  for (const file of Object.keys(VULNERABLE)) {
    it(`${file}: exact sinkFile / sinkLine per class`, () => {
      assert.deepEqual(linesIn(root, file), expected(file))
    })
  }
  it('parameterized / constant / argv-only twins yield zero sites in every stack', () => {
    for (const file of Object.keys(CLEAN)) assert.deepEqual(linesIn(root, file), [], file)
  })
})

const rec = (
  sourceFile: string,
  line: number,
  framework: RouteGuardIRRecord['framework'],
  bodyAt: boolean = true,
): RouteGuardIRRecord => ({
  opKey: `http:POST /${framework}/things`,
  protocol: 'http',
  framework,
  method: 'POST',
  pathTemplate: `/${framework}/things`,
  sourceFile,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  ...(bodyAt ? { handler: { file: sourceFile, line } } : {}),
  provenance: 'proven',
  confidence: 1,
})
const at = (hs: readonly CompiledSinkHypothesis[], file: string): string[] =>
  hs
    .filter(
      h =>
        h.file === file &&
        (h.family === 'high_impact' || /^(dynamic_sql|template_exp)/.test(h.kind)),
    )
    .map(h => `${h.line}:${h.kind}`)

describe('route-bound high_impact hypotheses (polyglot bodies + TS reach)', () => {
  it('Go and PHP handler bodies bind dynamic SQL + every high-impact class (no `other` early drop)', () => {
    const files = all(VULNERABLE)
    const go = 'cmd/api/handlers.go'
    const php = 'app/Http/Controllers/ThingController.php'
    const report = compileSinkHypotheses({
      repoDir: repo(files),
      routeIr: [rec(go, 2, 'net-http'), rec(php, 3, 'laravel')],
    })
    assert.deepEqual(at(report.hypotheses, go), [
      '3:dynamic_sql_query',
      '4:dynamic_sql_query',
      '5:template_expression_eval',
      '6:os_command_exec',
      '7:path_archive_write',
      '9:auth_state_transition',
    ])
    // Lines 3-5 / 8 already carry the more specific polyglot families: high-impact never repeats a sink line.
    assert.ok(report.hypotheses.some(h => h.kind === 'outbound_ssrf_sink' && h.line === 8))
    assert.deepEqual(at(report.hypotheses, php), [
      '4:dynamic_sql_query',
      '5:raw_sql_text',
      '6:template_expression_eval',
      '7:os_command_exec',
      '8:path_archive_write',
      '9:outbound_fetch_url',
      '10:auth_state_transition',
    ])
    const tiers = report.hypotheses.filter(h => h.family === 'high_impact')
    assert.ok(
      tiers.every(
        h => h.cvssPotentialTier === (/sql|eval|command/.test(h.kind) ? 'critical' : 'high'),
      ),
    )
    assert.equal(tiers.find(h => h.kind === 'os_command_exec')!.suggestedOracle, 'compute_expr')
  })

  it('a TS route binds a 1-hop child_process sink with the caller value; the argv twin stays clean', () => {
    const files = (sink: string) => ({
      'src/server/app.ts': [
        "import { runConvert } from './convert'",
        "app.post('/convert', async (req, res) => {",
        '  await runConvert(req.body.file)',
        '  res.json({ ok: true })',
        '})',
        '',
      ].join('\n'),
      'src/server/convert.ts': [
        "import { exec, execFile } from 'child_process'",
        'export async function runConvert(file: string) {',
        `  ${sink}`,
        '}',
        '',
      ].join('\n'),
    })
    const route = rec('src/server/app.ts', 2, 'express', false)
    const hit = compileSinkHypotheses({
      repoDir: repo(files('exec(`convert ${file} out.png`)')),
      routeIr: [route],
    }).hypotheses.find(h => h.family === 'high_impact')
    assert.deepEqual(
      hit && [hit.kind, hit.file, hit.line, hit.hops, hit.unboundParams, hit.cvssPotentialTier],
      ['os_command_exec', 'src/server/convert.ts', 3, 1, ['file'], 'critical'],
    )
    const clean = compileSinkHypotheses({
      repoDir: repo(files("execFile('convert', [file, 'out.png'])")),
      routeIr: [route],
    })
    assert.deepEqual(
      clean.hypotheses.filter(h => h.family === 'high_impact'),
      [],
    )
  })
})

describe('Code Auditor sink map = projection of the sink compiler (one authoritative pass)', () => {
  it('buildCodeAuditorSinkIndex sinks equal compileSinkSites, and route-bound leads lead the render', () => {
    const root = repo({ ...all(VULNERABLE), ...all(CLEAN) })
    const index = buildCodeAuditorSinkIndex(root, resolveCodeAuditorSinkScanBudgets({ env: {} }))
    assert.deepEqual(
      index.sinks,
      sitesOf(root).map(s => ({ file: s.sinkFile, line: s.sinkLine, sinkClass: s.sinkClass })),
    )
    assert.equal(index.sinks.length, Object.keys(VULNERABLE).length * CLASSES.length)
    const go = 'cmd/api/handlers.go'
    const bound = compileSinkHypotheses({ repoDir: root, routeIr: [rec(go, 2, 'net-http')] })
    const hi = bound.hypotheses.filter(h => h.family === 'high_impact')
    for (const h of hi)
      assert.ok(
        index.sinks.some(
          s => s.file === h.file && s.line === h.line && s.sinkClass === sinkClassOfKind(h.kind),
        ),
        `${h.kind} ${h.file}:${h.line} is in the auditor map`,
      )
    const auth = hi.find(h => h.kind === 'auth_state_transition')!
    const first = renderCodeAuditorSinkIndex(index, [auth])
      .split('\n')
      .find(l => l.startsWith('- '))
    assert.equal(first, `- ${go}:${auth.line} auth_state`)
  })
})

describe('outbound host-guard + caller-URL evidence is structural API grammar, never identifier vocabulary', () => {
  it('stdlib IP classification / URL filters / parsed-host checks guard; word-named calls alone never do', () => {
    const guards = [
      'if ipaddress.ip_address(socket.gethostbyname(h)).is_private:\n    raise ValueError()',
      'if (net.isIP(host) !== 0) return res.status(400).end()',
      'ip := net.ParseIP(h)\nif ip.IsPrivate() {\n\treturn\n}',
      'raise "x" if IPAddr.new(Resolv.getaddress(h)).private?',
      'if (InetAddress.getByName(h).isSiteLocalAddress()) throw new IllegalArgumentException();',
      'if (!filter_var($u, FILTER_VALIDATE_URL)) { abort(400); }',
      'if (!HOSTS.has(new URL(u).hostname)) return res.status(400).end()',
      'host = urlparse(u).hostname\nif host not in HOSTS:\n    abort(400)',
    ]
    for (const g of guards) assert.equal(hostGuardIn(g), true, g)
    const words = [
      'allowlist(u)',
      'isAllowedHost(u)',
      'validate_url(u)',
      'whitelist = load()',
      'safeUrl(u)',
    ]
    for (const w of words) assert.equal(hostGuardIn(w), false, w)
    // An opaque predicate is a guard only as a deny gate over the exact fetched value.
    assert.equal(hostGuardIn('if not check(u):\n    return None', ['u']), true)
    assert.equal(hostGuardIn('if not check(other):\n    return None', ['u']), false)
    assert.equal(hostGuardIn('check(u)', ['u']), false)
  })

  it('any non-constant URL argument is caller-shaped; constant-origin / env / CONSTANT roots are not', () => {
    for (const [line, ext] of [
      ['  const r = await fetch(x)', '.ts'],
      ['    resp = requests.get(q, timeout=5)', '.py'],
      ['\tresp, err := http.Get(v)', '.go'],
    ] as const)
      assert.equal(classifySinkLine(line, ext), 'outbound_fetch', line)
    for (const [line, ext] of [
      ["  const r = await fetch('https://api.example.com/v1')", '.ts'],
      ['  const r = await fetch(`https://api.example.com/v1/${id}`)', '.ts'],
      ['  const r = await fetch(`${API_BASE}/v1/${id}`)', '.ts'],
      ['  const r = await fetch(process.env.HOOK)', '.ts'],
      ['    resp = requests.get(f"https://api.example.com/{id}")', '.py'],
      ['\tresp, err := http.Get(fmt.Sprintf("https://api.example.com/%s", id))', '.go'],
    ] as const)
      assert.equal(classifySinkLine(line, ext), null, line)
  })
})
