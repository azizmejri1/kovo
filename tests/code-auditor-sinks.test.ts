/**
 * `$0` Code Auditor sink pre-index: dangerous sink call-sites (interpolated SQL, template evaluation, request-derived
 * outbound fetchers) and sibling auth-guard asymmetry are found on temp repos as `file:line class` only (no source
 * text), constant / parameterized twins stay clean, and the production engine appends the rendered map to the
 * auditor's system prefix only on white-box runs. Hermetic (temp repos), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  buildCodeAuditorSinkIndex,
  renderCodeAuditorSinkIndex,
  type CodeAuditorSinkIndex,
} from '../src/server/engine/code-auditor-sinks.ts'
import {
  runOption7V9Engine,
  type Option7EngineDeps,
} from '../src/server/engine/option7-coordinator.ts'
import { SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX } from '../src/server/run-safety-budgets.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'

function withRepo(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sinks-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const sinksIn = (index: CodeAuditorSinkIndex, file: string): string[] =>
  index.sinks.filter(s => s.file === file).map(s => `${s.line}:${s.sinkClass}`)

describe('code auditor sink index: dangerous sink call-sites', () => {
  it('flags interpolated SQL across ORMs and leaves parameterized twins clean', () => {
    withRepo(
      {
        'app/models/report.rb': [
          'class Report',
          '  def self.search(q)',
          '    where("title LIKE \'%#{q}%\'")',
          '  end',
          '  def self.safe(q)',
          '    where("title = ?", q)',
          '  end',
          'end',
        ].join('\n'),
        'src/db.ts': [
          'export async function find(id: string) {',
          '  return prisma.$queryRawUnsafe(sqlText)',
          '}',
          'export async function list(org: string) {',
          '  return db.query(`SELECT * FROM t WHERE org = ${org}`)',
          '}',
          'export async function safe(org: string) {',
          "  return db.query('SELECT * FROM t WHERE org = $1', [org])",
          '}',
        ].join('\n'),
        'svc/repo.py': [
          'def by_name(cur, name):',
          '    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
          'def safe(cur, name):',
          '    cur.execute("SELECT * FROM users WHERE name = %s", (name,))',
        ].join('\n'),
      },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        assert.deepEqual(sinksIn(index, 'app/models/report.rb'), ['3:sql_interpolation'])
        assert.deepEqual(sinksIn(index, 'src/db.ts'), [
          '2:sql_interpolation',
          '5:sql_interpolation',
        ])
        assert.deepEqual(sinksIn(index, 'svc/repo.py'), ['2:sql_interpolation'])
      },
    )
  })

  it('flags template evaluation and request-derived outbound fetchers, not constant URLs or client components', () => {
    withRepo(
      {
        'web/views.py': [
          'from flask import render_template_string, request',
          'import requests',
          'def preview():',
          "    return render_template_string(request.args['tpl'])",
          'def proxy():',
          "    return requests.get(request.args['url']).text",
          'def status():',
          "    return requests.get('https://status.example.test/ok').text",
        ].join('\n'),
        'server/hook.js': [
          'const fn = new Function(body.expr)',
          'await fetch(req.body.callbackUrl)',
          "await fetch('/api/health')",
        ].join('\n'),
        'ui/Widget.tsx': 'export const W = () => { fetch(props.url); return null }\n',
        'svc/Render.java': 'Object out = new GroovyShell().evaluate(script);\n',
      },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        assert.deepEqual(sinksIn(index, 'web/views.py'), ['4:template_eval', '6:outbound_fetch'])
        assert.deepEqual(sinksIn(index, 'server/hook.js'), ['1:template_eval', '2:outbound_fetch'])
        assert.deepEqual(sinksIn(index, 'ui/Widget.tsx'), [])
        assert.deepEqual(sinksIn(index, 'svc/Render.java'), ['1:template_eval'])
      },
    )
  })

  it('ignores commented-out sinks', () => {
    withRepo({ 'src/a.ts': '// return prisma.$queryRawUnsafe(x)\n# eval(x)\n' }, dir => {
      assert.equal(buildCodeAuditorSinkIndex(dir).sinks.length, 0)
    })
  })
})

describe('code auditor sink index: template-language and JVM template-eval sinks', () => {
  it('indexes .vm / .ftl / .xml evaluation directives (comments, static includes and constants stay clean)', () => {
    withRepo(
      {
        'core/src/main/resources/templates/preview.vm': [
          '## #evaluate($request.getParameter("tpl"))',
          '#parse("header.vm")',
          '#set($tpl = $request.getParameter("tpl"))',
          '#evaluate($tpl)',
          '#evaluate("static text")',
          '$velocityTool.evaluate($tpl)',
        ].join('\n'),
        'core/src/main/resources/views/page.ftl': [
          '<#-- ${body?eval} -->',
          '${userInput?eval}',
          '${title?upper_case}',
          '<a href="/x?eval=1">x</a>',
        ].join('\n'),
        'core/src/main/resources/pages/Sheet.xml': [
          '<?xml version="1.0"?>',
          '<content>{{velocity}}',
          '#evaluate($doc.getValue("body"))',
          '{{/velocity}}</content>',
        ].join('\n'),
        'core/pom.xml': '<project><artifactId>core</artifactId></project>\n',
        'core/src/test/resources/templates/fixture.vm': '#evaluate($x)\n',
      },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        const vm = 'core/src/main/resources/templates/preview.vm'
        assert.deepEqual(sinksIn(index, vm), ['4:template_eval', '6:template_eval'])
        assert.deepEqual(sinksIn(index, 'core/src/main/resources/views/page.ftl'), [
          '2:template_eval',
        ])
        assert.deepEqual(sinksIn(index, 'core/src/main/resources/pages/Sheet.xml'), [
          '3:template_eval',
        ])
        assert.deepEqual(sinksIn(index, 'core/pom.xml'), [])
        assert.deepEqual(sinksIn(index, 'core/src/test/resources/templates/fixture.vm'), [])
        assert.ok(
          index.filesScanned >= 3,
          'pom.xml build descriptors are skipped before the budget count',
        )
      },
    )
  })

  it('indexes .java / .groovy engine evaluation call-sites but never import lines or literal expressions', () => {
    withRepo(
      {
        'svc/src/main/java/render/MacroRenderer.java': [
          'import org.apache.velocity.app.VelocityEngine;',
          'import groovy.lang.GroovyShell;',
          'class MacroRenderer {',
          '  void render(String content) {',
          '    velocityManager.getVelocityEngine().evaluate(ctx, writer, "macro", content);',
          '    ScriptEngine e = new ScriptEngineManager().getEngineByName("groovy");',
          '    Object a = parser.parseExpression("constant.value");',
          '    Object b = parser.parseExpression(userExpr);',
          '    JexlExpression j = jexl.createExpression(expr);',
          '  }',
          '}',
        ].join('\n'),
        'svc/scripts/Hook.groovy': ['// Eval.me(code)', 'def out = Eval.me(code)'].join('\n'),
      },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        assert.deepEqual(sinksIn(index, 'svc/src/main/java/render/MacroRenderer.java'), [
          '5:template_eval',
          '6:template_eval',
          '8:template_eval',
          '9:template_eval',
        ])
        assert.deepEqual(sinksIn(index, 'svc/scripts/Hook.groovy'), ['2:template_eval'])
      },
    )
  })
})

describe('verify_finding missing_trace rejection', () => {
  it('a title / oracle-only call gets an actionable nextHint naming exchangeIds, scriptRunId and ctx.prove', async () => {
    for (const args of [
      { title: 'SSTI in preview' },
      { oracle: 'ssti', title: 'SSTI in preview' },
    ]) {
      const out = await executeVerifyFinding(args as never, {} as never)
      assert.equal(out.verified, false)
      if (out.verified) continue
      assert.equal(out.failureCode, 'missing_trace')
      assert.equal(out.rejectedBy, 'verify_finding_args')
      assert.match(out.nextHint ?? '', /exchangeIds: \["<id1>", "<id2>"\]/)
      assert.match(out.nextHint ?? '', /http_send/)
      assert.match(out.nextHint ?? '', /scriptRunId/)
      assert.match(out.nextHint ?? '', /ctx\.prove\./)
    }
  })
})

describe('code auditor sink index: sibling auth-guard asymmetry', () => {
  it('flags an Express router where one sibling omits the guard (public auth handlers excluded)', () => {
    withRepo(
      {
        'src/routes/reports.ts': [
          "router.get('/reports', requireAuth, listReports)",
          "router.get('/reports/:id', requireAuth, getReport)",
          "router.delete('/reports/:id', deleteReport)",
          "router.post('/login', login)",
        ].join('\n'),
        'src/routes/all-guarded.ts': [
          "router.get('/a', requireAuth, a)",
          "router.get('/b', requireAuth, b)",
        ].join('\n'),
      },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        assert.deepEqual(index.guardAsymmetries, [
          {
            file: 'src/routes/reports.ts',
            wrapper: 'requireAuth',
            guardedHandlers: 2,
            unguardedLines: [3],
          },
        ])
      },
    )
  })

  it('flags chained Hono registrations; schema validators are never guards', () => {
    withRepo(
      {
        'src/routes/files.ts': [
          "import { Hono } from 'hono'",
          "export const filesRoute = new Hono().post('/a', authMw, h).post('/b', authMw, h).post('/c', sValidator('form', S), h)",
        ].join('\n'),
        'src/routes/multi.ts': [
          "import { Hono } from 'hono'",
          'export const uploadRoutes = new Hono()',
          "  .post('/a', authMw, zValidator('json', A), h)",
          "  .post('/b', authMw, h)",
          "  .post('/c', zValidator('form', C), h)",
          "uploadRoutes.post('/d', authMw, h)",
        ].join('\n'),
        'src/routes/validators-only.ts': [
          "import { Hono } from 'hono'",
          "export const r = new Hono().post('/a', sValidator('form', S), h).post('/b', sValidator('form', S), h).post('/c', h)",
        ].join('\n'),
        'src/lib/not-routes.ts': [
          "const x = build().get('key')",
          "const y = build().get('other')",
        ].join('\n'),
      },
      dir => {
        const byFile = Object.fromEntries(
          buildCodeAuditorSinkIndex(dir).guardAsymmetries.map(a => [a.file, a]),
        )
        assert.deepEqual(byFile['src/routes/files.ts'], {
          file: 'src/routes/files.ts',
          wrapper: 'authMw',
          guardedHandlers: 2,
          unguardedLines: [2],
        })
        assert.deepEqual(byFile['src/routes/multi.ts'], {
          file: 'src/routes/multi.ts',
          wrapper: 'authMw',
          guardedHandlers: 3,
          unguardedLines: [5],
        })
        assert.deepEqual(Object.keys(byFile).sort(), ['src/routes/files.ts', 'src/routes/multi.ts'])
      },
    )
  })

  it('flags decorator-guarded Flask, Spring and tRPC siblings', () => {
    withRepo(
      {
        'app/admin.py': [
          "@app.route('/admin/users')",
          '@login_required',
          'def users():',
          '    pass',
          '@app.route(',
          "    '/admin/roles', methods=['GET'])",
          '@login_required',
          'def roles():',
          '    pass',
          "@app.route('/admin/export')",
          'def export():',
          '    pass',
        ].join('\n'),
        'src/main/java/AdminController.java': [
          '@RestController',
          'public class AdminController {',
          '  @GetMapping("/a")',
          '  @PreAuthorize("hasRole(\'ADMIN\')")',
          '  public String a() { return "a"; }',
          '  @PostMapping("/b")',
          '  @PreAuthorize("hasRole(\'ADMIN\')")',
          '  public String b() { return "b"; }',
          '  @DeleteMapping("/c")',
          '  public String c() { return "c"; }',
          '}',
        ].join('\n'),
        'src/server/trpc.ts': [
          'export const publicProcedure = t.procedure',
          'export const protectedProcedure = t.procedure.use(enforceSession)',
        ].join('\n'),
        'src/server/router.ts': [
          'export const r = createTRPCRouter({',
          '  list: protectedProcedure.query(() => []),',
          '  update: protectedProcedure.mutation(() => null),',
          '  purge: publicProcedure.mutation(() => null),',
          '})',
        ].join('\n'),
      },
      dir => {
        const byFile = new Map(
          buildCodeAuditorSinkIndex(dir).guardAsymmetries.map(a => [a.file, a]),
        )
        assert.deepEqual(byFile.get('app/admin.py')?.unguardedLines, [10])
        assert.deepEqual(byFile.get('src/main/java/AdminController.java')?.unguardedLines, [9])
        assert.deepEqual(byFile.get('src/server/router.ts')?.unguardedLines, [4])
        assert.equal(byFile.get('app/admin.py')?.wrapper, 'login_required')
        assert.equal(byFile.get('src/main/java/AdminController.java')?.wrapper, 'PreAuthorize')
        assert.equal(byFile.get('src/server/router.ts')?.wrapper, 'protectedProcedure')
        assert.ok(!byFile.has('src/server/trpc.ts'))
      },
    )
  })

  it('is structural: a renamed guard, Nest decorators and FastAPI Depends still surface; uniform files stay clean', () => {
    withRepo(
      {
        'src/routes/items.js': [
          "router.get('/items', zq9, list)",
          "router.put('/items/:id', zq9, async (req, res) => {",
          '  res.json({})',
          '})',
          "router.delete('/items/:id', async (req, res) => res.end())",
        ].join('\n'),
        'src/billing.controller.ts': [
          '@Controller("billing")',
          'export class BillingController {',
          '  @Get("invoices")',
          '  @UseGuards(SeatGate)',
          '  list() { return [] }',
          '  @Post("invoices")',
          '  @UseGuards(SeatGate)',
          '  create() { return {} }',
          '  @Delete("invoices/:id")',
          '  remove() { return {} }',
          '}',
        ].join('\n'),
        'api/notes.py': [
          '@router.get("/notes")',
          'async def list_notes(u = Depends(current_principal)):',
          '    pass',
          '@router.post("/notes")',
          'async def add_note(u = Depends(current_principal)):',
          '    pass',
          '@router.delete("/notes/{nid}")',
          'async def drop_note(nid: int):',
          '    pass',
        ].join('\n'),
        'src/routes/uniform.js': [
          "router.get('/a', a)",
          "router.get('/b', b)",
          "router.get('/c', c)",
        ].join('\n'),
      },
      dir => {
        const byFile = new Map(
          buildCodeAuditorSinkIndex(dir).guardAsymmetries.map(a => [a.file, a]),
        )
        assert.deepEqual(byFile.get('src/routes/items.js'), {
          file: 'src/routes/items.js',
          wrapper: 'zq9',
          guardedHandlers: 2,
          unguardedLines: [5],
        })
        assert.equal(byFile.get('src/billing.controller.ts')?.wrapper, 'UseGuards(SeatGate)')
        assert.deepEqual(byFile.get('src/billing.controller.ts')?.unguardedLines, [9])
        assert.equal(byFile.get('api/notes.py')?.wrapper, 'Depends(current_principal)')
        assert.deepEqual(byFile.get('api/notes.py')?.unguardedLines, [7])
        assert.ok(!byFile.has('src/routes/uniform.js'))
      },
    )
  })
})

describe('code auditor sink index: NestJS guard-list arguments', () => {
  const resolver = (lastGuard: string, classGuard = '') =>
    [
      '@Resolver()',
      ...(classGuard ? [classGuard] : []),
      'export class WidgetResolver {',
      '  @Mutation(() => Widget)',
      '  @UseGuards(SessionGuard, PolicyGuard(Perm.WIDGETS))',
      '  async createWidget() { return {} }',
      '  @Mutation(() => Widget)',
      '  @UseGuards(',
      '    SessionGuard,',
      '    PolicyGuard(Perm.WIDGETS),',
      '  )',
      '  async updateWidget() { return {} }',
      '  @Mutation(() => Widget)',
      `  ${lastGuard}`,
      '  async destroyWidget() { return {} }',
      '}',
    ].join('\n')

  it('reports the per-guard wrapper a sibling lacks (whatever other guard it wears)', () => {
    withRepo(
      {
        'src/a.resolver.ts': resolver('@UseGuards(SessionGuard)'),
        'src/b.resolver.ts': resolver('@UseGuards(SessionGuard, NoPermissionGuard)'),
      },
      dir => {
        const byFile = new Map(
          buildCodeAuditorSinkIndex(dir).guardAsymmetries.map(a => [a.file, a]),
        )
        assert.deepEqual(byFile.get('src/a.resolver.ts'), {
          file: 'src/a.resolver.ts',
          wrapper: 'UseGuards(PolicyGuard)',
          guardedHandlers: 2,
          unguardedLines: [12],
        })
        assert.equal(byFile.get('src/b.resolver.ts')?.wrapper, 'UseGuards(PolicyGuard)')
        assert.deepEqual(byFile.get('src/b.resolver.ts')?.unguardedLines, [12])
      },
    )
  })

  it('records every guard callee verbatim: a sibling wearing a different guard still lacks the shared one', () => {
    withRepo(
      {
        'src/f.resolver.ts': resolver('@UseGuards(WorkspaceGuard)'),
        'src/g.resolver.ts': resolver('@UseGuards(new SessionGuard(), AuditGuard)'),
      },
      dir => {
        const byFile = new Map(
          buildCodeAuditorSinkIndex(dir).guardAsymmetries.map(a => [a.file, a]),
        )
        // f: SessionGuard and PolicyGuard both on 2/3 siblings; the first-counted wrapper wins the tie.
        assert.equal(byFile.get('src/f.resolver.ts')?.wrapper, 'UseGuards(SessionGuard)')
        assert.deepEqual(byFile.get('src/f.resolver.ts')?.unguardedLines, [12])
        // g: `new SessionGuard()` resolves to its constructor callee, so only PolicyGuard is missing.
        assert.equal(byFile.get('src/g.resolver.ts')?.wrapper, 'UseGuards(PolicyGuard)')
        assert.deepEqual(byFile.get('src/g.resolver.ts')?.unguardedLines, [12])
      },
    )
  })

  it('class-level guards apply to every method, including ones with their own guard list', () => {
    withRepo(
      {
        'src/c.resolver.ts': resolver(
          '@UseGuards(SessionGuard, NoPermissionGuard)',
          '@UseGuards(TenantGuard)',
        ),
      },
      dir => {
        const asyms = buildCodeAuditorSinkIndex(dir).guardAsymmetries
        assert.equal(asyms.length, 1)
        assert.equal(asyms[0]?.wrapper, 'UseGuards(PolicyGuard)')
        assert.deepEqual(asyms[0]?.unguardedLines, [13])
      },
    )
  })

  it('clean twin: every sibling wears the policy guard -> zero asymmetries', () => {
    withRepo(
      {
        'src/d.resolver.ts': resolver('@UseGuards(SessionGuard, PolicyGuard(Perm.WIDGETS))'),
        'src/e.resolver.ts': resolver(
          '@UseGuards(SessionGuard, PolicyGuard(Perm.WIDGETS))',
          '@UseGuards(TenantGuard)',
        ),
      },
      dir => assert.deepEqual(buildCodeAuditorSinkIndex(dir).guardAsymmetries, []),
    )
  })
})

describe('code auditor sink index: empty repos and rendering', () => {
  it('returns an empty index and empty render for an empty or missing repo', () => {
    withRepo({}, dir => {
      const index = buildCodeAuditorSinkIndex(dir)
      const { truncation, ...rest } = index
      assert.deepEqual(rest, {
        sinks: [],
        guardAsymmetries: [],
        filesScanned: 0,
        truncated: false,
      })
      assert.deepEqual(
        { reason: truncation?.reason, walk: truncation?.walk, bytesRead: truncation?.bytesRead },
        {
          reason: null,
          walk: null,
          bytesRead: 0,
        },
      )
      assert.equal(renderCodeAuditorSinkIndex(index), '')
    })
    const missing = buildCodeAuditorSinkIndex(join(tmpdir(), 'kovo-sinks-does-not-exist-404'))
    assert.equal(missing.sinks.length, 0)
  })

  it('renders file:line class only (no source text) and bounds each lane with a +more count', () => {
    const lines = Array.from(
      { length: SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX + 5 },
      (_, k) => `const v${k} = eval(input${k})`,
    )
    withRepo(
      { 'src/evil.js': lines.join('\n'), 'src/q.ts': 'db.query(`SELECT 1 WHERE a = ${a}`)\n' },
      dir => {
        const index = buildCodeAuditorSinkIndex(dir)
        const rendered = renderCodeAuditorSinkIndex(index)
        assert.ok(!rendered.includes('eval('), 'no raw source text is copied into the prompt')
        assert.ok(!rendered.includes('SELECT'), 'no raw source text is copied into the prompt')
        // Round-robin keeps the single SQL sink visible beside the noisy template class.
        assert.match(rendered, /src\/q\.ts:1 sql_interpolation/)
        assert.match(rendered, /…\+6 more \(grep_source\)/)
        const sinkLines = rendered.split('\n').filter(l => /^- src\//.test(l))
        assert.equal(sinkLines.length, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX)
      },
    )
  })
})

describe('runOption7V9Engine appends the sink map to the Code Auditor system prefix', () => {
  const A = 'https://a.test'
  const deps = (
    runId: string,
    turnDriver: Option7EngineDeps['turnDriver'],
    repoDir: string,
  ): Option7EngineDeps => ({
    runId,
    hostRolePremises: [],
    routes: [
      {
        routeKey: `GET ${A}/api/reports/:id`,
        origin: A,
        method: 'GET',
        pathTemplate: '/api/reports/:id',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'org-a:owner',
        tenantId: 'org-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
    allowedOrigins: [A],
    assetConcurrency: 1,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
    verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
    turnDriver,
    repoDir,
  })

  it('white-box: only the reasoning-role auditor sees the pre-indexed sink map, and an event is emitted', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-sinks-engine-'))
    try {
      writeFileSync(
        join(repo, 'db.ts'),
        'export const q = (o: string) => db.query(`SELECT * FROM t WHERE o = ${o}`)\n',
      )
      const systems: Record<string, string[]> = { reasoning: [], tactical: [] }
      const events: string[] = []
      const run = runOption7V9Engine({
        ...deps(
          'run_code_auditor_sinks_engine',
          async req => {
            const sys = req.messages.find(m => m.role === 'system')
            systems[req.role === 'reasoning' ? 'reasoning' : 'tactical']!.push(
              String(sys?.content ?? ''),
            )
            return [{ tool: 'complete' }]
          },
          repo,
        ),
        onEvent: kind => void events.push(kind),
      })
      const timeout = new Promise<never>((_, rej) =>
        setTimeout(() => rej(new Error('engine timeout')), 5_000).unref(),
      )
      await Promise.race([run, timeout])
      assert.ok(systems.reasoning!.length >= 1)
      for (const sys of systems.reasoning!)
        assert.match(sys, /Pre-indexed sink map[\s\S]*db\.ts:1 sql_interpolation/)
      for (const sys of systems.tactical!) assert.doesNotMatch(sys, /Pre-indexed sink map/)
      assert.ok(events.includes('swarm.code_auditor.sink_index'))
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })
})
