/**
 * Template sink indexing + live-route binding (defensive white-box QA, `$0` LLM).
 *
 * Multi-file wiki XML + Velocity macro libraries: a sink inside an `output='false'` macro library binds to the entry
 * document that includes the library and invokes the macro chain (reverse include + macro-call graph), carries the
 * `#if ($request.k == 'v')` dispatch guard and the root request parameter as a request-shape hint, and projects onto a
 * Phase-0 live route by structural suffix / sibling prefix (never a hardcoded path). Clean twins (directive-wrapped
 * output, escaping, `wiki='false'` / `{{html}}` / `{{raw}}`, numeric / boolean coercion, servlet side effects, unrelated
 * includers) bind `0`. FreeMarker postfix built-ins, JSP and Groovy evaluators, include budgets, the Code Auditor sink map
 * de-starvation, the Turn-1 sink-hypothesis lane, `@WebServlet` routes and a loopback differential close the loop.
 * Hermetic (temp repos, a 127.0.0.1 loopback server), synthetic generic fixtures only.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
  type CompiledSinkReport,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { compileTemplateSites } from '../src/server/discovery/audit/sink-template-compile.ts'
import { templateSites } from '../src/server/discovery/audit/sink-template-family.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import {
  buildCodeAuditorSinkIndex,
  renderCodeAuditorSinkIndex,
} from '../src/server/engine/code-auditor-sinks.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  runCodeAuditorLoop,
  type CodeAuditorTurnDriver,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import { defaultSwarmContextBudget } from '../src/server/engine/swarm-worker.ts'
import {
  SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX,
  TEMPLATE_SINK_SCAN_BUDGETS,
} from '../src/server/run-safety-budgets.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-template-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const RES = 'pkg-ui/src/main/resources/SpaceA'
const page = (space: string, name: string, content: string, extra = ''): string =>
  `<?xml version="1.1" encoding="UTF-8"?>\n<document>\n<web>${space}</web>\n<name>${name}</name>\n` +
  `<content>${content}</content>\n${extra}</document>\n`

const macros = (
  renderLine: string,
  opts: { readonly wrap?: readonly [string, string] } = {},
): string =>
  page(
    'SpaceA',
    'DocMacros',
    [
      "{{velocity output='false'}}",
      '#macro (readParams)',
      '  #set ($q = "$!request.q")',
      '  #set ($limit = $numbertool.toNumber($request.limit).intValue())',
      '#end',
      '#macro (renderFeed)',
      '  #set ($feed = $svc.newFeed())',
      "  #set ($title = $svc.render('k', [$q]))",
      '  #set ($discard = $feed.setTitle($title))',
      ...(opts.wrap ? [opts.wrap[0]] : []),
      renderLine,
      ...(opts.wrap ? [opts.wrap[1]] : []),
      '#end',
      '#macro (dispatchRequest)',
      '  #readParams()',
      "  #if ($request.fmt == 'feed')",
      '    #renderFeed()',
      '  #end',
      '#end',
      '{{/velocity}}',
    ].join('\n'),
    '<object><code>var x = "$request.q"; render(x)</code></object>\n',
  )
const ENTRY = page(
  'SpaceA',
  'DocEntry',
  '{{include reference="SpaceA.DocMacros" /}}\n\n{{velocity}}\n#dispatchRequest\n{{/velocity}}',
)
const OTHER = page(
  'SpaceA',
  'OtherPage',
  '{{include reference="SpaceA.DocMacros" /}}\n\n{{velocity}}\nHello $xcontext.user\n{{/velocity}}',
)
const HOME = page('SpaceA', 'Home', 'Welcome')
const docRepo = (macroDoc: string): Record<string, string> => ({
  [`${RES}/DocEntry.xml`]: ENTRY,
  [`${RES}/DocMacros.xml`]: macroDoc,
  [`${RES}/OtherPage.xml`]: OTHER,
  [`${RES}/Home.xml`]: HOME,
  'pom.xml': '<project><artifactId>root</artifactId><x>$request.q</x></project>\n',
  'pkg-ui/pom.xml': '<project><artifactId>ui</artifactId></project>\n',
})
const VULN = docRepo(macros('$svc.format($feed)'))
const LIVE = ['/app/get/SpaceA/DocEntry', '/app/view/SpaceA/DocEntry']

const evalsOf = (r: CompiledSinkReport): CompiledSinkHypothesis[] =>
  r.hypotheses.filter(h => h.kind === 'template_expression_eval')
const compileRepo = (files: Readonly<Record<string, string>>, livePaths?: readonly string[]) =>
  compileSinkHypotheses({ repoDir: repo(files), routeIr: [], ...(livePaths ? { livePaths } : {}) })

describe('template sinks: multi-file XML + Velocity macro include binding', () => {
  it('binds the macro-library sink to the invoking entry document with route, guard and parameter', () => {
    const report = compileRepo(VULN, LIVE)
    const hyps = evalsOf(report)
    assert.equal(
      hyps.length,
      1,
      'one wiki-output sink (the <object> code block is not template content)',
    )
    const h = hyps[0]!
    assert.ok(h.entrypointFile.endsWith('SpaceA/DocEntry.xml'))
    assert.ok(h.file.endsWith('SpaceA/DocMacros.xml'))
    assert.equal(h.entrypointKind, 'template')
    assert.equal(h.hops, 1)
    assert.equal(h.operationKey, 'http:GET /app/get/SpaceA/DocEntry')
    assert.deepEqual(h.unboundParams, ['q'])
    assert.equal(h.suggestedOracle, 'compute_expr')
    const hint = h.requestShapeHint ?? ''
    assert.ok(hint.includes('fmt=feed') && hint.includes('q=<expr>'), hint)
    assert.ok(hint.includes('alternate routes: /app/view/SpaceA/DocEntry'), hint)
    assert.ok(h.codeSlice.includes('$svc.format($feed)'), 'code slice comes from the template file')
    assert.equal(report.templateEntrypoints, 1)
    assert.ok(!report.hypotheses.some(x => x.entrypointFile.endsWith('OtherPage.xml')))
  })

  it('projects the route from a live sibling page or a trailing-slash space root (no hardcoded prefix)', () => {
    for (const livePaths of [['/app/view/SpaceA/Home'], ['/app/view/SpaceA/']]) {
      const [h] = evalsOf(compileRepo(VULN, livePaths))
      assert.equal(h?.operationKey, 'http:GET /app/view/SpaceA/DocEntry', livePaths.join())
    }
  })

  it('keeps the offline template:<file> operation key when no live paths are known', () => {
    const [h] = evalsOf(compileRepo(VULN))
    assert.equal(h?.operationKey, `template:${RES}/DocEntry.xml`)
    assert.ok(h?.requestShapeHint?.includes('fmt=feed'))
  })

  it('binds 0 hypotheses on every clean twin', () => {
    const twins: Record<string, string> = {
      directive: macros("#writeRaw($svc.format($feed), 'application/xml')"),
      escapetool: macros('$escapetool.xml($q)'),
      renderingEscape: macros("$services.rendering.escape($svc.format($feed), 'plain/1.0')"),
      html: macros('$svc.format($feed)', { wrap: ['{{html clean="false"}}', '{{/html}}'] }),
      raw: macros('$svc.format($feed)', { wrap: ['{{raw}}', '{{/raw}}'] }),
      numeric: macros('$limit'),
      servlet: macros('$response.sendRedirect($feed)'),
    }
    for (const [name, doc] of Object.entries(twins))
      assert.deepEqual(evalsOf(compileRepo(docRepo(doc), LIVE)), [], name)
    const wikiOff = macros('$svc.format($feed)').replace(
      "output='false'",
      "output='false' wiki='false'",
    )
    assert.deepEqual(evalsOf(compileRepo(docRepo(wikiOff), LIVE)), [], 'wiki=false')
  })

  it('scans single documents: boolean coercion, comments, servlet calls and plain XML stay clean', () => {
    const doc = (body: string): string =>
      page('SpaceB', 'Solo', `{{velocity}}\n${body}\n{{/velocity}}`)
    assert.equal(templateSites('SpaceB/Solo.xml', doc('#set ($t = $request.text)\n$t')).length, 1)
    assert.deepEqual(
      templateSites('SpaceB/Solo.xml', doc(`#set ($flag = "$!request.debug" != '')\n$flag`)),
      [],
    )
    assert.deepEqual(templateSites('SpaceB/Solo.xml', doc('## $request.x\n#* $request.y *#')), [])
    assert.deepEqual(templateSites('SpaceB/Solo.xml', doc('$response.setHeader($request.h)')), [])
    assert.deepEqual(templateSites('pom.xml', '<project>${x} $request.x</project>'), [])
  })
})

describe('template sinks: 1-hop constant include resolution', () => {
  const leaf = (render: string): string =>
    page(
      'SpaceA',
      'Macros',
      [
        "{{velocity output='false'}}",
        '#macro (leaf)',
        '#set ($t = $request.text)',
        render,
        '#end',
        '{{/velocity}}',
      ].join('\n'),
    )
  const target = (topCall: boolean): string =>
    page(
      'SpaceA',
      'Target',
      [
        '{{include reference="SpaceA.Macros" /}}',
        "{{velocity output='false'}}",
        '#macro (dispatch)',
        "#if ($request.media == 'rss')",
        '#leaf()',
        '#end',
        '#end',
        '{{/velocity}}',
        ...(topCall ? ['{{velocity}}', '#dispatch()', '{{/velocity}}'] : []),
      ].join('\n'),
    )
  const entry = [
    '{{include reference="SpaceB.Config" /}}',
    '{{velocity}}',
    '{{include reference="$target" /}}',
    '#dispatch()',
    '{{/velocity}}',
  ].join('\n')
  const files = (
    render: string,
    opts: { readonly topCall?: boolean; readonly constName?: string } = {},
  ): Record<string, string> => ({
    'SpaceA/Entry.xml': page('SpaceA', 'Entry', entry),
    'SpaceB/Config.xml': page(
      'SpaceB',
      'Config',
      `{{velocity output='false'}}\n#set ($${opts.constName ?? 'target'} = 'SpaceA.Target')\n{{/velocity}}`,
    ),
    'SpaceA/Target.xml': target(opts.topCall ?? false),
    'SpaceA/Macros.xml': leaf(render),
  })
  const live = ['/app/view/SpaceA/Entry']

  it('resolves the config-include constant to the target document and binds the crawled entry', () => {
    const hyps = evalsOf(compileRepo(files('$t'), live))
    assert.equal(hyps.length, 1)
    const h = hyps[0]!
    assert.equal(h.entrypointFile, 'SpaceA/Entry.xml')
    assert.equal(h.file, 'SpaceA/Macros.xml')
    assert.equal(h.hops, 2)
    assert.equal(h.operationKey, 'http:GET /app/view/SpaceA/Entry')
    assert.equal(h.routeMatchTier, 3)
    assert.deepEqual(h.unboundParams, ['text'])
    assert.ok(h.requestShapeHint?.includes('media=rss'), h.requestShapeHint ?? '')
  })

  it('a crawled farther caller wins over a nearer uncrawled one', () => {
    const [h] = evalsOf(compileRepo(files('$t', { topCall: true }), live))
    assert.equal(h?.entrypointFile, 'SpaceA/Entry.xml')
    assert.equal(h?.operationKey, 'http:GET /app/view/SpaceA/Entry')
  })

  it('an unresolved variable never invents an edge, and clean twins bind 0', () => {
    const [h] = evalsOf(compileRepo(files('$t', { constName: 'other' }), live))
    assert.notEqual(h?.entrypointFile, 'SpaceA/Entry.xml')
    for (const render of ['$escapetool.xml($t)', '#writeRaw($t)'])
      assert.deepEqual(evalsOf(compileRepo(files(render), live)), [], render)
  })
})

describe('template sinks: FreeMarker, JSP and Groovy evaluators', () => {
  const ftl = (line: string): string =>
    `<#assign x = RequestParameters.x>\n<#assign cls = RequestParameters.c>\n${line}\n`
  it('binds FreeMarker postfix eval / interpret / new built-ins and leaves escapes and comments clean', () => {
    for (const line of ['${x?eval}', '<@x?interpret/>', '${cls?new()}']) {
      const sites = templateSites('views/page.ftl', ftl(line))
      assert.equal(sites.length, 1, line)
      assert.equal(sites[0]!.kind, 'template_expression_eval')
      assert.equal(sites[0]!.line, 3)
    }
    assert.deepEqual(templateSites('views/page.ftl', ftl('${x?html}')), [])
    assert.deepEqual(templateSites('views/page.ftl', ftl('<#-- ${x?eval} -->')), [])
  })

  it('binds a JSP scriptlet evaluator over a request-derived local', () => {
    const jsp =
      '<% String e = request.getParameter("e"); %>\n<% Object v = parser.parseExpression(e); %>\n'
    const [s] = templateSites('web/calc.jsp', jsp)
    assert.equal(s?.line, 2)
    assert.deepEqual(s?.unbound, ['e'])
  })

  it('binds a Groovy macro evaluator and leaves a benign Groovy block clean', () => {
    const groovy = (body: string): string =>
      page('SpaceC', 'Script', `{{groovy}}\n${body}\n{{/groovy}}`)
    const [s] = templateSites('SpaceC/Script.xml', groovy('Eval.me(request.getParameter("e"))'))
    assert.equal(s?.kind, 'template_expression_eval')
    assert.deepEqual(s?.unbound, ['e'])
    const benign = groovy('def id = request.getParameter("id"); println(id)')
    assert.deepEqual(templateSites('SpaceC/Script.xml', benign), [])
  })
})

describe('template sinks: include budgets and truncation telemetry', () => {
  const sinkDoc = (includes: string): string =>
    page(
      'Chain',
      'Sink',
      `${includes}{{velocity output='false'}}\n#macro (leaf)\n$request.v\n#end\n{{/velocity}}`,
    )

  it('a reverse include chain deeper than maxIncludeHops terminates and reports truncation', () => {
    const depth = TEMPLATE_SINK_SCAN_BUDGETS.maxIncludeHops + 2
    const files: Record<string, string> = { 'Chain/Sink.xml': sinkDoc('') }
    for (let i = 0; i < depth; i += 1)
      files[`Chain/D${i}.xml`] = page(
        'Chain',
        `D${i}`,
        `{{include reference="Chain.${i === 0 ? 'Sink' : `D${i - 1}`}" /}}\n`,
      )
    // A cycle on top of the deep chain still terminates.
    files['Chain/D0.xml'] = page(
      'Chain',
      'D0',
      '{{include reference="Chain.Sink" /}}\n{{include reference="Chain.D1" /}}\n',
    )
    const out = compileTemplateSites({ repoDir: repo(files) })
    assert.equal(out.truncated, true)
    assert.equal(out.sites.length, 1)
    assert.ok(compileRepo(files).truncated, 'propagates into CompiledSinkReport.truncated')
  })

  it('an include cycle terminates deterministically and still binds the invoking caller', () => {
    const files = {
      'Chain/Sink.xml': sinkDoc('{{include reference="Chain.D0" /}}\n'),
      'Chain/D0.xml': page(
        'Chain',
        'D0',
        '{{include reference="Chain.Sink" /}}\n{{velocity}}\n#leaf()\n{{/velocity}}',
      ),
    }
    const a = compileTemplateSites({ repoDir: repo(files) })
    const b = compileTemplateSites({ repoDir: repo(files) })
    assert.equal(a.sites.length, 1)
    assert.equal(a.sites[0]!.entrypointFile, 'Chain/D0.xml')
    assert.deepEqual(
      a.sites.map(s => [s.entrypointFile, s.hops]),
      b.sites.map(s => [s.entrypointFile, s.hops]),
    )
  })

  it('more includers than maxIncludeCallersPerTemplate reports truncation', () => {
    const files: Record<string, string> = { 'Chain/Sink.xml': sinkDoc('') }
    for (let i = 0; i <= TEMPLATE_SINK_SCAN_BUDGETS.maxIncludeCallersPerTemplate; i += 1)
      files[`Chain/C${i}.xml`] = page(
        'Chain',
        `C${i}`,
        '{{include reference="Chain.Sink" /}}\n{{velocity}}\n#leaf()\n{{/velocity}}',
      )
    const out = compileTemplateSites({ repoDir: repo(files) })
    assert.equal(out.truncated, true)
    assert.equal(out.sites[0]!.entrypointFile, 'Chain/C0.xml')
  })

  it('admits a same-mount sibling action serving an unindexed page of a known space (structural, clean-twin safe)', () => {
    const files = {
      ...VULN,
      'pkg-ui/src/main/resources/SpaceB/Other.xml': page('SpaceB', 'Other', 'Hi'),
    }
    const livePaths = [
      '/app/view/SpaceA/Home',
      '/app/get/SpaceB/UnindexedWidget',
      '/app/static/SpaceB/app.js',
      '/app/get/Unknown/Page',
      '/foreign/get/SpaceB/UnindexedWidget',
    ]
    const [h] = evalsOf(compileRepo(files, livePaths))
    assert.equal(h?.operationKey, 'http:GET /app/view/SpaceA/DocEntry')
    assert.equal(h?.routeMatchTier, 2)
    const hint = h?.requestShapeHint ?? ''
    assert.ok(hint.includes('alternate routes: /app/get/SpaceA/DocEntry'), hint)
    assert.ok(!hint.includes('/app/static/') && !hint.includes('/foreign/'), hint)
    const twin = evalsOf(compileRepo(files, ['/app/view/SpaceA/Home', '/app/get/Unknown/Page']))[0]
    assert.ok(
      !(twin?.requestShapeHint ?? '').includes('alternate routes'),
      'an unknown space admits no sibling',
    )
  })

  it('an exact hit keeps tier 3 and appends same-mount sibling actions as alternates (clean twin adds none)', () => {
    const files = {
      ...VULN,
      'pkg-ui/src/main/resources/SpaceB/Other.xml': page('SpaceB', 'Other', 'Hi'),
    }
    const livePaths = [
      '/app/view/SpaceA/DocEntry',
      '/app/view/SpaceA/Home',
      '/app/get/SpaceB/UnindexedWidget',
      '/app/static/SpaceB/app.js',
      '/foreign/get/SpaceB/UnindexedWidget',
    ]
    const [h] = evalsOf(compileRepo(files, livePaths))
    assert.equal(h?.operationKey, 'http:GET /app/view/SpaceA/DocEntry')
    assert.equal(h?.routeMatchTier, 3)
    const hint = h?.requestShapeHint ?? ''
    assert.ok(hint.includes('alternate routes: /app/get/SpaceA/DocEntry'), hint)
    assert.ok(!hint.includes('/app/static/') && !hint.includes('/foreign/'), hint)
    const twin = evalsOf(
      compileRepo(files, ['/app/view/SpaceA/DocEntry', '/app/get/Unknown/Page']),
    )[0]
    assert.equal(twin?.routeMatchTier, 3)
    assert.ok(!(twin?.requestShapeHint ?? '').includes('alternate routes'), 'no sibling admitted')
  })

  it('exact hits rank by live prefix support, not lexical order', () => {
    const livePaths = [
      '/app/get/SpaceA/DocEntry',
      '/app/view/SpaceA/DocEntry',
      '/app/view/SpaceA/Home',
      '/app/view/SpaceA/OtherPage',
    ]
    const [h] = evalsOf(compileRepo(VULN, livePaths))
    assert.equal(h?.operationKey, 'http:GET /app/view/SpaceA/DocEntry')
    assert.ok((h?.requestShapeHint ?? '').includes('alternate routes: /app/get/SpaceA/DocEntry'))
  })

  it('ranks alternate sibling actions by live support, not lexical order, under the route budget', () => {
    const files = {
      ...VULN,
      'pkg-ui/src/main/resources/SpaceB/Other.xml': page('SpaceB', 'Other', 'Hi'),
    }
    const max = TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
    const oneOffs = Array.from(
      { length: max },
      (_, i) => `/app/a${String(i).padStart(2, '0')}/SpaceB/Other`,
    )
    const raw = [1, 2, 3, 4].map(i => `/app/raw/SpaceB/Page${i}`)
    const livePaths = ['/app/view/SpaceA/Home', ...oneOffs, ...raw]
    const out = compileTemplateSites({ repoDir: repo(files), livePaths })
    const site = out.sites.find(s => s.kind === 'template_expression_eval')
    assert.equal(site?.operationKey, 'http:GET /app/view/SpaceA/DocEntry')
    assert.ok(
      site?.requestShapeHint?.includes('alternate routes: /app/raw/SpaceA/DocEntry'),
      site?.requestShapeHint ?? '',
    )
    assert.ok(max < oneOffs.length + 2)
    assert.equal(out.bindTruncated, true)
    assert.equal(compileRepo(files, livePaths).templateBindTruncated, true)
  })

  it('keeps a 4th lower-support sibling action under maxLiveRoutesPerTemplate and truncates past cap', () => {
    const files = {
      ...VULN,
      'pkg-ui/src/main/resources/SpaceB/Other.xml': page('SpaceB', 'Other', 'Hi'),
    }
    const max = TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
    assert.equal(max, 8)
    const highSupport = ['act1', 'act2', 'act3'].flatMap(v => [
      `/app/${v}/SpaceB/Other`,
      `/app/${v}/SpaceB/Page1`,
      `/app/${v}/SpaceB/Page2`,
    ])
    const basePaths = ['/app/view/SpaceA/DocEntry', ...highSupport, '/app/get/SpaceB/Other']
    const withinCap = compileTemplateSites({ repoDir: repo(files), livePaths: basePaths })
    const site = withinCap.sites.find(s => s.kind === 'template_expression_eval')
    assert.equal(site?.operationKey, 'http:GET /app/view/SpaceA/DocEntry')
    assert.ok(
      site?.requestShapeHint?.includes('/app/get/SpaceA/DocEntry'),
      site?.requestShapeHint ?? '',
    )
    assert.equal(withinCap.bindTruncated, false)
    assert.equal(withinCap.truncated, false)

    const overflow = Array.from({ length: max - 3 }, (_, i) => `/app/extra${i}/SpaceB/Other`)
    const overCap = compileTemplateSites({
      repoDir: repo(files),
      livePaths: [...basePaths, ...overflow],
    })
    assert.equal(overCap.bindTruncated, true)
    assert.equal(overCap.truncated, true)
  })

  it('more matching live routes than maxLiveRoutesPerTemplate reports truncation', () => {
    const max = TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
    const many = Array.from({ length: max + 1 }, (_, i) => `/app/act${i}/SpaceA/DocEntry`)
    assert.ok(many.length > max)
    const out = compileTemplateSites({ repoDir: repo(VULN), livePaths: many })
    assert.equal(out.truncated, true)
    assert.equal(
      compileRepo(VULN, many).truncated,
      true,
      'propagates into CompiledSinkReport.truncated',
    )
    const atCap = many.slice(0, max)
    assert.equal(compileTemplateSites({ repoDir: repo(VULN), livePaths: atCap }).truncated, false)
  })
})

describe('code auditor sink map: engine type noise and template de-starvation', () => {
  const javaTypes = (i: number): string =>
    [
      `class Holder${i} {`,
      '  private VelocityEngine engine;',
      '  private GroovyClassLoader loader;',
      '  private SpelExpressionParser p;',
      '}',
    ].join('\n')
  const template = page(
    'SpaceA',
    'Feed',
    '{{velocity}}\n#set ($t = $request.text)\n$t\n{{/velocity}}',
  )

  it('bare engine type declarations are never sinks and pom.xml descriptors are skipped', () => {
    const files: Record<string, string> = { 'web-ui/src/main/resources/SpaceA/Feed.xml': template }
    for (let i = 0; i < 30; i += 1) files[`core/src/main/java/a/Holder${i}.java`] = javaTypes(i)
    for (let i = 0; i < 50; i += 1) files[`mod${i}/pom.xml`] = '<project><x>${a}</x></project>\n'
    const index = buildCodeAuditorSinkIndex(repo(files))
    assert.deepEqual(
      index.sinks.filter(s => s.file.endsWith('.java')),
      [],
      'field types are not evaluation calls',
    )
    assert.deepEqual(index.sinks, [
      { file: 'web-ui/src/main/resources/SpaceA/Feed.xml', line: 7, sinkClass: 'template_eval' },
    ])
    assert.equal(index.filesScanned, 31, '30 java + 1 template; no pom.xml')
  })

  it('a template sink renders inside the capped lane even behind 25 real code evaluation sites', () => {
    const files: Record<string, string> = { 'web-ui/src/main/resources/SpaceA/Feed.xml': template }
    for (let i = 0; i < 25; i += 1)
      files[`core/src/main/java/a/Eval${i}.java`] =
        `class Eval${i} {\n  Object r(String x) { return engine.evaluate(x); }\n}\n`
    const index = buildCodeAuditorSinkIndex(repo(files))
    assert.equal(index.sinks.filter(s => s.file.endsWith('.java')).length, 25)
    const lines = renderCodeAuditorSinkIndex(index)
      .split('\n')
      .filter(l => l.startsWith('- '))
    const rendered = lines.slice(0, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX)
    assert.ok(
      rendered.some(l => l.includes('Feed.xml:7 template_eval')),
      rendered.join('\n'),
    )
    assert.ok(rendered[0]!.includes('Feed.xml'), 'template sinks lead their class lane')
  })
})

describe('Code Auditor Turn-1 lane, emit_blueprint and loopback differential', () => {
  const ORIGIN = 'http://127.0.0.1'
  const knowledgeOf = (hyps: readonly CompiledSinkHypothesis[]): AppKnowledgeIndex => {
    const base = buildAppKnowledgeIndex({ routes: [] })
    return { ...base, surface: { ...base.surface, sinkHypotheses: hyps } }
  }
  async function runAuditor(knowledge: AppKnowledgeIndex, turns: CodeAuditorTurnDriver) {
    const blackboard = new SwarmBlackboard()
    const units: string[] = []
    blackboard.onBlueprintUnit(u => units.push(u.module))
    const requests: CodeAuditorTurnRequest[] = []
    const summary = await runCodeAuditorLoop({
      workerId: 'auditor-template',
      driver: async req => {
        requests.push(req)
        return turns(req)
      },
      executeSource: async () => '{"ok":true}',
      host: {
        blackboard,
        knowledge,
        origins: [ORIGIN],
        signal: new AbortController().signal,
        turnBudgetExhausted: () => false,
        isRunStop: () => false,
        onEvent: () => undefined,
      },
      onTurn: () => undefined,
      onDriverOutcome: () => undefined,
      contextBudget: defaultSwarmContextBudget(),
    })
    return { summary, requests, units }
  }

  it('renders route, unbound parameter and request shape on Turn 1 and accepts the ssti blueprint', async () => {
    const [h] = evalsOf(compileRepo(VULN, LIVE))
    assert.ok(h)
    const { summary, requests, units } = await runAuditor(knowledgeOf([h]), async req =>
      req.turn === 1
        ? {
            actions: [
              {
                tool: 'emit_blueprint',
                vulnClass: 'ssti',
                method: 'GET',
                endpoint: '/app/get/SpaceA/DocEntry',
                sinkFile: h.file,
                sinkLine: h.line,
                requestShape: 'query fmt=feed&q=<expr>',
                oracleId: 'ssti',
                proofPath: 'ctx.prove.injection',
              },
            ],
          }
        : { actions: [{ tool: 'complete', reason: 'done' }] },
    )
    const kickoff = requests[0]!.messages.map(m => String(m.content)).join('\n')
    assert.ok(
      kickoff.includes(
        'sink-hypothesis template_expression_eval http:GET /app/get/SpaceA/DocEntry',
      ),
    )
    assert.ok(kickoff.includes('[unbound: q]'))
    assert.ok(/\[request shape: [^\]]*fmt=feed/.test(kickoff))
    assert.equal(summary.blueprintsEmitted, 1)
    assert.equal(units.length, 1)
    assert.ok(units[0]!.startsWith('bp/'))
  })

  it('the bound route + request shape reproduce a differential on the vulnerable twin and 0 on the clean twin', async () => {
    const [h] = evalsOf(compileRepo(VULN, LIVE))
    assert.ok(h)
    const path = h.operationKey.replace(/^http:GET \/app/, '')
    // Synthetic evaluator: `calc(a*b)` is evaluated only by the vulnerable twin when the dispatch guard holds.
    const server: Server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const q = url.searchParams.get('q') ?? ''
      const evaluate = url.pathname.startsWith('/vuln/') && url.searchParams.get('fmt') === 'feed'
      const body = evaluate
        ? q.replace(/calc\((\d+)\*(\d+)\)/g, (_, a, b) => String(Number(a) * Number(b)))
        : q
      res.end(body)
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    try {
      const port = (server.address() as AddressInfo).port
      const guard = /fmt=(\w+)/.exec(h.requestShapeHint ?? '')![1]!
      const param = h.unboundParams[0]!
      const send = async (twin: string, value: string): Promise<string> => {
        const qs = new URLSearchParams({ fmt: guard, [param]: value })
        return (await fetch(`http://127.0.0.1:${port}/${twin}${path}?${qs}`)).text()
      }
      const product = String(1234 * 5678)
      assert.equal(await send('vuln', 'calc(1234*5678)'), product)
      assert.equal(await send('vuln', 'literal-control'), 'literal-control')
      assert.notEqual(await send('clean', 'calc(1234*5678)'), product)
      assert.equal(await send('clean', 'literal-control'), 'literal-control')
    } finally {
      await new Promise<void>(r => server.close(() => r()))
    }
  })
})

describe('route IR: Jakarta @WebServlet extraction', () => {
  it('extracts servlet URL patterns dispatched to doGet / doPost', () => {
    const root = repo({
      'src/main/java/a/FeedServlet.java': [
        'package a;',
        '@WebServlet(name = "feed", urlPatterns = {"/feed", "/feed/rss"})',
        'public class FeedServlet extends HttpServlet {',
        '    @Override',
        '    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {',
        '        resp.getWriter().write("ok");',
        '    }',
        '    protected void doPost(HttpServletRequest req, HttpServletResponse resp) {',
        '    }',
        '    private void helper() {',
        '    }',
        '}',
      ].join('\n'),
    })
    const keys = extractRouteGuardIR({ root })
      .records.map(r => r.opKey)
      .sort()
    for (const k of [
      'http:GET /feed',
      'http:GET /feed/rss',
      'http:POST /feed',
      'http:POST /feed/rss',
    ])
      assert.ok(keys.includes(k), `${k} in ${keys.join(', ')}`)
  })
})
