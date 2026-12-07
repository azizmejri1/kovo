/**
 * Template hypothesis ranking, rank-then-allocate code slices, per-cause truncation telemetry and printed-taint precision
 * (defensive white-box QA, `$0` LLM). Hermetic temp repos, synthetic generic fixtures only.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  allocateCodeSlices,
  hasAlternateRoutesHint,
  renderHypothesisCodeSlice,
  requestShapeHintRank,
  sliceAllocationOrder,
  structuralPriorityTier,
  type SliceCandidate,
} from '../src/server/discovery/audit/sink-hypothesis-slices.ts'
import {
  ALTERNATE_ROUTES_HINT_MARKER,
  compileTemplateSites,
} from '../src/server/discovery/audit/sink-template-compile.ts'
import { templateSites } from '../src/server/discovery/audit/sink-template-family.ts'
import { orderSinkHypothesesByFamilyDiversity } from '../src/server/engine/app-knowledge-index.ts'
import {
  isHypothesisUnitModule,
  planSwarmWorkUnits,
  sinkHypothesisRisk,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  APP_KNOWLEDGE_BRIEFING_MAX_CHARS,
  MAX_SINK_CALL_DEPTH,
  resolveDataAccessObligationScanBudgets,
  TEMPLATE_SINK_SCAN_BUDGETS,
} from '../src/server/run-safety-budgets.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-template-rank-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const page = (space: string, name: string, content: string): string =>
  `<?xml version="1.1" encoding="UTF-8"?>\n<document>\n<web>${space}</web>\n<name>${name}</name>\n` +
  `<content>${content}</content>\n</document>\n`
const velocity = (...lines: string[]): string =>
  ['{{velocity}}', ...lines, '{{/velocity}}'].join('\n')
const sitesOf = (...lines: string[]): number =>
  templateSites('SpaceA/Doc.xml', page('SpaceA', 'Doc', velocity(...lines))).length

describe('printed-taint precision (an untainted receiver lookup is not caller output)', () => {
  it('a bare request read inside an untainted receiver call prints no caller text', () => {
    assert.equal(sitesOf('$obj.lookup($request.k)'), 0)
    assert.equal(sitesOf('Result: $obj.lookup($request.k).name'), 0)
  })
  it('a printed request read binds', () => {
    assert.equal(sitesOf('$!{request.k}'), 1)
  })
  it('a printed tainted local binds', () => {
    assert.equal(sitesOf('#set ($t = $request.k)', '$t'), 1)
  })
  it('a formatter call passing a receiver-mutated local binds', () => {
    const lines = [
      '#set ($feed = $svc.newFeed())',
      '#set ($discard = $feed.setTitle($request.k))',
      '$svc.format($feed)',
    ]
    assert.equal(sitesOf(...lines), 1)
  })
  it('clean twins (directive-wrapped / escaped output) bind 0', () => {
    assert.equal(sitesOf('#set ($t = $request.k)', '#writeRaw($t)'), 0)
    assert.equal(sitesOf('#set ($t = $request.k)', '$escapetool.xml($t)'), 0)
    assert.equal(sitesOf('$escapetool.xml($request.k)'), 0)
  })
})

const cand = (over: Partial<SliceCandidate> & Pick<SliceCandidate, 'id'>): SliceCandidate => ({
  kind: 'unscoped_orm_access',
  file: 'a.ts',
  line: 1,
  operationKey: 'http:POST /a',
  hops: 0,
  unboundParams: ['x'],
  ...over,
})

describe('rank-then-allocate code slices', () => {
  it('route families exhausting the budget never starve a live-bound template hypothesis emitted last', () => {
    const per = 1000
    const routes = Array.from({ length: 100 }, (_, i) =>
      cand({ id: `r${i}`, file: `a/r${String(i).padStart(3, '0')}.ts`, line: i + 1 }),
    )
    const late = cand({
      id: 'tpl-live',
      kind: 'template_expression_eval',
      file: 'z/Doc.xml',
      operationKey: 'http:GET /app/view/SpaceA/Doc',
    })
    const all = [...routes, late]
    const out = allocateCodeSlices(all, () => 'x'.repeat(per), APP_KNOWLEDGE_BRIEFING_MAX_CHARS)
    assert.ok(out.slices.get('tpl-live'), 'the live-bound template hypothesis keeps its slice')
    const fits = Math.floor(APP_KNOWLEDGE_BRIEFING_MAX_CHARS / per)
    assert.ok(fits < all.length, 'fixture exhausts the briefing budget')
    assert.equal(out.slicesDropped, all.length - fits)
    assert.equal(out.slices.size, fits)
  })

  it('live-bound before unrouted, shape hint before none, then unbound count, hops, file:line', () => {
    const order = sliceAllocationOrder([
      cand({ id: 'unrouted', operationKey: 'template:a/Doc.xml', unboundParams: ['a', 'b', 'c'] }),
      cand({ id: 'deep', hops: 2 }),
      cand({ id: 'hinted', requestShapeHint: 'GET query params: k=v' }),
      cand({ id: 'wide', unboundParams: ['a', 'b'] }),
      cand({ id: 'shallow-b', file: 'b.ts' }),
      cand({ id: 'shallow-a' }),
    ])
    assert.deepEqual(
      order.map(c => c.id),
      ['hinted', 'wide', 'shallow-a', 'shallow-b', 'deep', 'unrouted'],
    )
  })

  it('a concrete dispatch guard outranks a free-param hint and fewer hops at equal tier (allocation parity)', () => {
    const tpl = { kind: 'template_expression_eval', routeMatchTier: 2 as const }
    const guarded = cand({
      ...tpl,
      id: 'guarded',
      file: 'z/Entry.xml',
      hops: 1,
      requestShapeHint: 'GET query params: fmt=feed, q=<expr>',
    })
    const free = cand({
      ...tpl,
      id: 'free',
      file: 'a/Free.xml',
      hops: 0,
      requestShapeHint: 'GET query params: action=<expr>',
    })
    assert.equal(requestShapeHintRank(guarded.requestShapeHint), 2)
    assert.equal(requestShapeHintRank(free.requestShapeHint), 1)
    assert.equal(requestShapeHintRank(undefined), 0)
    const out = allocateCodeSlices([free, guarded], () => 'x'.repeat(100), 150)
    assert.deepEqual(
      [...out.slices.keys()],
      ['guarded'],
      'the guarded site wins the tight slice budget',
    )
    assert.equal(out.slicesDropped, 1)
  })

  it('allocates round-robin across kinds and stays deterministic', () => {
    const xs = [
      cand({ id: 'o1', line: 1 }),
      cand({ id: 'o2', line: 2 }),
      cand({ id: 'o3', line: 3 }),
      cand({ id: 't1', kind: 'template_expression_eval', file: 'z.xml', line: 9 }),
    ]
    const ids = sliceAllocationOrder(xs).map(c => c.id)
    assert.deepEqual(ids, ['o1', 't1', 'o2', 'o3'])
    assert.deepEqual(
      sliceAllocationOrder([...xs].reverse()).map(c => c.id),
      ids,
    )
  })
})

describe('live-bound sink hypothesis risk', () => {
  it('a live-bound hypothesis strictly outranks an unrouted template lead at equal unbound and hops', () => {
    const base = { hops: 1, unboundParams: ['q'] }
    const live = sinkHypothesisRisk({ ...base, operationKey: 'http:GET /app/view/SpaceA/Doc' })
    const offline = sinkHypothesisRisk({ ...base, operationKey: 'template:SpaceA/Doc.xml' })
    assert.ok(live > offline)
  })
  it('the live bonus exceeds any hop difference', () => {
    const live = sinkHypothesisRisk({
      hops: MAX_SINK_CALL_DEPTH,
      unboundParams: ['q'],
      operationKey: 'http:GET /a',
    })
    const offline = sinkHypothesisRisk({
      hops: 0,
      unboundParams: ['q'],
      operationKey: 'template:a.vm',
    })
    assert.ok(live > offline)
  })
  it('a concrete dispatch guard outranks an unguarded free-param hint at equal tier and unbound count', () => {
    const op = 'http:GET /a'
    const guarded = sinkHypothesisRisk({
      hops: 1,
      unboundParams: ['q'],
      operationKey: op,
      routeMatchTier: 2,
      requestShapeHint: 'GET query params: fmt=feed, q=<expr>',
    })
    const unguarded = sinkHypothesisRisk({
      hops: 0,
      unboundParams: ['action'],
      operationKey: op,
      routeMatchTier: 2,
      requestShapeHint: 'GET query params: action=<expr>',
    })
    assert.ok(guarded > unguarded)
  })
  it('a crawled-space dispatch guard outranks every unguarded crawled page, never a crawled-space boundary', () => {
    const op = 'http:GET /a'
    const guarded = { hops: MAX_SINK_CALL_DEPTH, unboundParams: ['q'], operationKey: op }
    const wide = { hops: 0, unboundParams: Array.from({ length: 40 }, (_, i) => `p${i}`) }
    const guardedAt = (routeMatchTier: 0 | 1 | 2 | 3) =>
      sinkHypothesisRisk({ ...guarded, routeMatchTier, requestShapeHint: 'GET query params: k=v' })
    const exactUnguarded = sinkHypothesisRisk({ ...wide, operationKey: op, routeMatchTier: 3 })
    const sameUnguarded = sinkHypothesisRisk({ ...wide, operationKey: op, routeMatchTier: 2 })
    assert.ok(guardedAt(2) > exactUnguarded, 'same-space guarded > exact unguarded')
    assert.ok(
      guardedAt(1) < sameUnguarded,
      'a cross-space projection never crosses into crawled space',
    )
    assert.ok(guardedAt(0) < guardedAt(1), 'offline stays last')
  })
})

describe('18-band structuralPriorityTier (single authoritative slice + risk primitive)', () => {
  const op = 'http:GET /a'
  const GUARD = 'GET query params: k=v, q=<expr>'
  const GUARD_ALT = `${GUARD}; alternate routes: /b/SpaceA/Doc`
  const FREE = 'GET query params: q=<expr>'
  const FREE_ALT = `${FREE}; alternate routes: /b/SpaceA/Doc`
  const band = (routeMatchTier: 0 | 1 | 2 | 3, requestShapeHint?: string): number =>
    structuralPriorityTier({
      operationKey: routeMatchTier === 0 ? 'template:a.vm' : op,
      routeMatchTier,
      ...(requestShapeHint ? { requestShapeHint } : {}),
    })

  it('assigns every class its band', () => {
    const table: [0 | 1 | 2 | 3, string | undefined, number][] = [
      [3, GUARD_ALT, 17],
      [3, GUARD, 16],
      [2, GUARD_ALT, 15],
      [2, GUARD, 14],
      [3, FREE_ALT, 13],
      [3, FREE, 12],
      [3, undefined, 11],
      [2, FREE_ALT, 10],
      [2, FREE, 9],
      [2, undefined, 8],
      [1, GUARD_ALT, 7],
      [1, GUARD, 6],
      [1, FREE, 5],
      [1, undefined, 4],
      [0, GUARD_ALT, 3],
      [0, GUARD, 2],
      [0, FREE, 1],
      [0, undefined, 0],
    ]
    for (const [tier, hint, want] of table) assert.equal(band(tier, hint), want, `${tier} ${hint}`)
    assert.ok(hasAlternateRoutesHint(GUARD_ALT) && !hasAlternateRoutesHint(GUARD))
  })

  it('slice allocation and risk agree on the same order (zero drift)', () => {
    const mk = (id: string, routeMatchTier: 0 | 1 | 2 | 3, requestShapeHint?: string) => ({
      id,
      kind: 'template_expression_eval',
      file: `${id}.xml`,
      line: 1,
      operationKey: routeMatchTier === 0 ? `template:${id}.xml` : `http:GET /${id}`,
      hops: 0,
      unboundParams: Array.from({ length: routeMatchTier === 3 ? 40 : 1 }, (_, i) => `p${i}`),
      routeMatchTier,
      ...(requestShapeHint ? { requestShapeHint } : {}),
    })
    const cands: SliceCandidate[] = [
      mk('exactFree', 3, FREE),
      mk('projGuard', 1, GUARD_ALT),
      mk('sameGuard', 2, GUARD),
      mk('sameGuardAlt', 2, GUARD_ALT),
      mk('offline', 0, GUARD_ALT),
      mk('exactNone', 3),
    ]
    const want = ['sameGuardAlt', 'sameGuard', 'exactFree', 'exactNone', 'projGuard', 'offline']
    assert.deepEqual(
      sliceAllocationOrder(cands).map(c => c.id),
      want,
    )
    const risky = [...cands].sort((a, b) => sinkHypothesisRisk(b) - sinkHypothesisRisk(a))
    assert.deepEqual(
      risky.map(c => c.id),
      want,
    )
  })

  it('schedules a same-space dispatch-guarded multi-action unit first among 10 unguarded exact pages', () => {
    const tpl = (
      id: string,
      path: string,
      routeMatchTier: 2 | 3,
      requestShapeHint?: string,
    ): CompiledSinkHypothesis => ({
      id,
      family: 'expression_eval',
      kind: 'template_expression_eval',
      file: `SpaceA/${id}.xml`,
      line: 9,
      entrypointFile: `SpaceA/${id}.xml`,
      entrypointLine: 9,
      entrypointKind: 'template' as const,
      operationKey: `http:GET ${path}`,
      hops: 0,
      unboundParams: Array.from({ length: 6 }, (_, i) => `p${i}`),
      codeSlice: '',
      suggestedOracle: 'compute_expr',
      summary: 'caller-controlled input reaches the evaluator',
      routeMatchTier,
      ...(requestShapeHint ? { requestShapeHint } : {}),
    })
    const pages = Array.from({ length: 10 }, (_, i) =>
      tpl(`Page${i}`, `/app/view/SpaceA/Page${i}`, 3, i % 2 ? FREE : undefined),
    )
    const guarded = tpl('DocEntry', '/app/view/SpaceA/DocEntry', 2, GUARD_ALT)
    const all = [...pages, guarded]
    assert.equal(orderSinkHypothesesByFamilyDiversity(all)[0]!.id, 'DocEntry')
    const units = planSwarmWorkUnits(['http://app.test'], [], [], { hypotheses: all })
    const first = units.find(u => isHypothesisUnitModule(u.module))
    assert.ok(first?.module.toLowerCase().endsWith('/docentry'), first?.module ?? '')
  })
})

describe('header-preserving template code slice', () => {
  const RENDER = { before: 6, lines: 30, lineChars: 200 }
  const doc = (): string => {
    const lines = Array.from({ length: 100 }, (_, i) => `filler ${i + 1}`)
    lines[0] = '<?xml version="1.1" encoding="UTF-8"?>'
    lines[1] = '<document>'
    lines[2] = '<web>SpaceA</web>'
    for (let i = 3; i < 17; i += 1) lines[i] = `<meta${i}>x</meta${i}>`
    lines[17] = '<title>Entry</title>'
    lines[18] = '<hidden>false</hidden>'
    lines[19] = '<dialect>calc-v2</dialect>'
    lines[20] = '<parent>SpaceA.WebHome</parent>'
    lines[21] = '<content>'
    lines[39] = '{{velocity}}'
    lines[84] = 'SINK-LINE $t'
    return lines.join('\n')
  }
  const h = { file: 'SpaceA/DocEntry.xml', line: 85, entrypointFile: 'SpaceA/DocEntry.xml' }

  it('keeps the declared prolog, the enclosing block opener and the sink within 30 lines', () => {
    const out = renderHypothesisCodeSlice(
      { ...h, entrypointKind: 'template' },
      doc(),
      undefined,
      RENDER,
    )
    const lines = out.split('\n')
    assert.ok(lines.length <= RENDER.lines, String(lines.length))
    for (const want of [
      '<dialect>calc-v2</dialect>',
      '<content>',
      '{{velocity}}',
      'SINK-LINE',
      '<web>',
    ])
      assert.ok(out.includes(want), want)
    assert.ok(out.includes('... (line 80)'))
  })

  it('prepends the multi-hop entry prolog and leaves non-template slices byte-identical', () => {
    const entry =
      '<?xml version="1.1"?>\n<document>\n<web>SpaceA</web>\n<dialect>calc-v2</dialect>\n<content>\nbody'
    const multi = renderHypothesisCodeSlice(
      { ...h, file: 'SpaceA/Macros.xml', entrypointKind: 'template' },
      doc(),
      entry,
      RENDER,
    )
    assert.ok(multi.startsWith('// entry header (SpaceA/DocEntry.xml)'), multi.slice(0, 80))
    assert.ok(multi.split('\n').length <= RENDER.lines)
    const plain = renderHypothesisCodeSlice({ ...h, entrypointKind: 'http' }, doc(), entry, RENDER)
    assert.equal(plain, doc().split('\n').slice(79, 109).join('\n'))
  })

  it('header ceilings that drop declared prolog lines fire onHeaderTruncated (never silent)', () => {
    let fired = 0
    const clipped = renderHypothesisCodeSlice(
      { ...h, entrypointKind: 'template' },
      doc(),
      undefined,
      RENDER,
      () => (fired += 1),
    )
    assert.ok(clipped.includes('<dialect>calc-v2</dialect>'))
    assert.equal(
      fired,
      1,
      'a 20-line declared XML prolog exceeds TEMPLATE_SLICE_HEADER_BUDGETS.prolog',
    )
    const short = doc()
      .split('\n')
      .map((l, i) => (i >= 3 && i < 18 ? '' : l))
      .join('\n')
    renderHypothesisCodeSlice({ ...h, entrypointKind: 'template' }, short, undefined, RENDER, () =>
      assert.fail('a prolog within budget is not truncation'),
    )
    const head = Array.from({ length: 6 }, (_, i) => `## header ${i}`)
    const vm = [...head, '', ...Array.from({ length: 40 }, (_, i) => `body ${i}`), '$x'].join('\n')
    const plain = {
      file: 'tpl/a.vm',
      line: 48,
      entrypointFile: 'tpl/a.vm',
      entrypointKind: 'template',
    }
    let plainFired = false
    renderHypothesisCodeSlice(plain, vm, undefined, RENDER, () => (plainFired = true))
    assert.equal(plainFired, true, 'a 6-line leading plain header exceeds plainProlog')
    const brief = ['## one', '## two', '', ...vm.split('\n').slice(7)].join('\n')
    renderHypothesisCodeSlice({ ...plain, line: 44 }, brief, undefined, RENDER, () =>
      assert.fail('a 2-line leading header is not truncation'),
    )
  })

  it('a clipped compiled template header is reported as sliceHeadersTruncated', () => {
    const meta = Array.from({ length: 12 }, (_, i) => `<meta${i}>x</meta${i}>`).join('\n')
    const filler = Array.from({ length: 40 }, (_, i) => `line ${i}`)
    const text =
      `<?xml version="1.1" encoding="UTF-8"?>\n<document>\n<web>SpaceA</web>\n<name>Deep</name>\n${meta}\n` +
      `<content>${velocity(...filler, '#set ($t = $request.text)', '$t')}</content>\n</document>\n`
    const out = compileSinkHypotheses({ repoDir: repo({ 'SpaceA/Deep.xml': text }), routeIr: [] })
    assert.equal(out.hypotheses.length, 1)
    assert.equal(out.sliceHeadersTruncated, 1)
    assert.equal(out.truncated, true, 'header clipping is structured truncation')
  })

  it('a deep compiled template sink carries its prolog in codeSlice', () => {
    const filler = Array.from({ length: 60 }, (_, i) => `line ${i}`)
    const text =
      '<?xml version="1.1" encoding="UTF-8"?>\n<document>\n<web>SpaceA</web>\n<name>Deep</name>\n' +
      '<dialect>calc-v2</dialect>\n<content>' +
      velocity(...filler, '#set ($t = $request.text)', '$t') +
      '</content>\n</document>\n'
    const out = compileSinkHypotheses({ repoDir: repo({ 'SpaceA/Deep.xml': text }), routeIr: [] })
    const slice = out.hypotheses[0]?.codeSlice ?? ''
    assert.ok(
      slice.includes('<dialect>calc-v2</dialect>') && slice.includes('$request.text'),
      slice,
    )
    assert.ok(slice.split('\n').length <= 30)
  })
})

describe('per-cause template truncation telemetry', () => {
  const feed = page('SpaceA', 'Feed', velocity('#set ($t = $request.text)', '$t'))
  const huge = (): string => {
    const max = resolveDataAccessObligationScanBudgets({}).maxFileBytes
    return page('SpaceA', 'Huge', velocity('#set ($t = $request.text)', '$t', 'x'.repeat(max + 1)))
  }

  it('an oversize template is counted (not silently skipped) and routed / unrouted sites are split', () => {
    const files = { 'SpaceA/Feed.xml': feed, 'SpaceA/Huge.xml': huge() }
    const dir = repo(files)
    const tpl = compileTemplateSites({ repoDir: dir })
    assert.equal(tpl.oversizeSkipped, 1)
    assert.equal(tpl.walkTruncated, false)
    assert.equal(tpl.bindTruncated, false)
    assert.equal(tpl.sites.length, 1)

    const offline = compileSinkHypotheses({ repoDir: dir, routeIr: [] })
    assert.equal(offline.walkTruncated, false)
    assert.equal(offline.templateWalkTruncated, false)
    assert.equal(offline.templateBindTruncated, false)
    assert.equal(offline.oversizeSkipped, 1)
    assert.equal(offline.templateSitesRouted, 0)
    assert.equal(offline.templateSitesUnrouted, 1)
    assert.equal(offline.slicesDropped, 0)
    assert.equal(offline.truncated, true, 'an oversize skip is structured truncation')
    assert.ok(offline.hypotheses.every(h => h.codeSlice.length > 0))

    const live = compileSinkHypotheses({
      repoDir: dir,
      routeIr: [],
      livePaths: ['/app/view/SpaceA/Feed'],
    })
    assert.equal(live.templateSitesRouted, 1)
    assert.equal(live.templateSitesUnrouted, 0)
    assert.equal(live.hypotheses[0]!.operationKey, 'http:GET /app/view/SpaceA/Feed')
  })

  it('a clean repo reports no truncation cause', () => {
    const out = compileSinkHypotheses({ repoDir: repo({ 'SpaceA/Feed.xml': feed }), routeIr: [] })
    assert.equal(out.truncated, false)
    assert.equal(out.oversizeSkipped, 0)
    assert.equal(out.sliceHeadersTruncated, 0)
  })

  it('merged alternates across one (operationKey, kind) group past the route budget set bindTruncated', () => {
    const files = { 'x/page.vm': '#evaluate($request.q)\n', 'y/page.vm': '#evaluate($request.q)\n' }
    const max = TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
    const own = (dir: string): string[] =>
      Array.from({ length: max - 1 }, (_, i) => `/p${i}/${dir}/page`)
    const livePaths = ['/a/page.vm', ...own('x'), ...own('y')]
    assert.equal(1 + own('x').length, max, 'each document alone fits the live-route budget')
    const out = compileTemplateSites({ repoDir: repo(files), livePaths })
    const evals = out.sites.filter(s => s.kind === 'template_expression_eval')
    assert.equal(evals.length, 1, 'both documents share one (operationKey, kind) slot')
    assert.equal(evals[0]!.operationKey, 'http:GET /a/page.vm')
    const hint = evals[0]!.requestShapeHint ?? ''
    const alternates = hint.slice(hint.indexOf(ALTERNATE_ROUTES_HINT_MARKER)).split(',').length
    assert.equal(alternates, max - 1, hint)
    assert.equal(out.bindTruncated, true)
    assert.equal(out.truncated, true)
    const report = compileSinkHypotheses({ repoDir: repo(files), routeIr: [], livePaths })
    assert.equal(report.templateBindTruncated, true)
    const fits = compileTemplateSites({
      repoDir: repo({ 'x/page.vm': files['x/page.vm'] }),
      livePaths,
    })
    assert.equal(fits.bindTruncated, false, 'a single document within budget is not truncated')
  })
})

describe('per-(operationKey, kind) template dedup', () => {
  const printed = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(k => `Value: $request.${k}`)
  const text = page('SpaceA', 'Noisy', velocity(...printed))

  it('seven unescaped prints of one document collapse into one site with merged unbound names', () => {
    const perDoc = templateSites('SpaceA/Noisy.xml', text)
    assert.equal(perDoc.length, 7, 'the per-document scan sees 7')
    const dir = repo({ 'SpaceA/Noisy.xml': text })
    const tpl = compileTemplateSites({ repoDir: dir, livePaths: ['/app/view/SpaceA/Noisy'] })
    assert.equal(tpl.sites.length, 1)
    const site = tpl.sites[0]!
    assert.deepEqual([...site.unbound].sort(), ['a', 'b', 'c', 'd', 'e', 'f', 'g'])
    assert.equal(site.line, Math.min(...perDoc.map(s => s.line)))
    assert.ok(site.requestShapeHint?.includes('g=<expr>'), site.requestShapeHint ?? '')
    const report = compileSinkHypotheses({ repoDir: dir, routeIr: [] })
    assert.equal(report.hypotheses.length, 1, 'one hypothesis slot, not seven')
    assert.equal(report.hypotheses[0]!.unboundParams.length, 7)
  })
})

describe('route-match tier ranking (exact > same-space > cross-space projection > unrouted)', () => {
  const printing = (space: string, name: string): string =>
    page(space, name, velocity('#set ($t = $request.text)', '$t'))
  const files = {
    'A0/Early.xml': printing('A0', 'Early'),
    'SpaceA/Doc.xml': printing('SpaceA', 'Doc'),
    'SpaceA/Entry.xml': printing('SpaceA', 'Entry'),
    'SpaceZ/Other.xml': printing('SpaceZ', 'Other'),
    'aa/zz.vm': '#evaluate($request.q)\n',
  }
  const livePaths = ['/app/view/SpaceA/Entry']
  const byFile = (xs: readonly { file: string }[]): string[] => xs.map(x => x.file)

  it('classifies each entry and ranks slices + risk by tier regardless of alphabetical order', () => {
    const dir = repo(files)
    const tpl = compileTemplateSites({ repoDir: dir, livePaths })
    const tiers = Object.fromEntries(
      tpl.sites.map(s => [s.file, [s.routeMatchTier, s.operationKey]]),
    )
    assert.deepEqual(tiers, {
      'A0/Early.xml': [1, 'http:GET /app/view/A0/Early'],
      'SpaceA/Doc.xml': [2, 'http:GET /app/view/SpaceA/Doc'],
      'SpaceA/Entry.xml': [3, 'http:GET /app/view/SpaceA/Entry'],
      'SpaceZ/Other.xml': [1, 'http:GET /app/view/SpaceZ/Other'],
      'aa/zz.vm': [0, 'template:aa/zz.vm'],
    })
    const hyps = compileSinkHypotheses({ repoDir: dir, routeIr: [], livePaths }).hypotheses
    const want = [
      'SpaceA/Entry.xml',
      'SpaceA/Doc.xml',
      'A0/Early.xml',
      'SpaceZ/Other.xml',
      'aa/zz.vm',
    ]
    assert.deepEqual(byFile(sliceAllocationOrder(hyps)), want)
    const risky = [...hyps].sort((a, b) => sinkHypothesisRisk(b) - sinkHypothesisRisk(a))
    assert.deepEqual(byFile(risky).slice(0, 2), want.slice(0, 2))
    assert.equal(byFile(risky).at(-1), 'aa/zz.vm')
  })

  it('tier dominates unbound count, and a request-shape hint dominates the base score', () => {
    const op = 'http:GET /a'
    const wide = { hops: 0, unboundParams: Array.from({ length: 40 }, (_, i) => `p${i}`) }
    const narrow = { hops: MAX_SINK_CALL_DEPTH, unboundParams: ['q'], operationKey: op }
    assert.ok(
      sinkHypothesisRisk({ ...narrow, routeMatchTier: 3 }) >
        sinkHypothesisRisk({ ...wide, operationKey: op, routeMatchTier: 2 }),
    )
    assert.ok(
      sinkHypothesisRisk({ ...narrow, routeMatchTier: 1 }) >
        sinkHypothesisRisk({ ...wide, operationKey: 'template:a.vm' }),
    )
    assert.ok(
      sinkHypothesisRisk({ ...narrow, requestShapeHint: 'GET query params: k=v' }) >
        sinkHypothesisRisk({ ...wide, operationKey: op }),
    )
  })
})
