/**
 * C7 — focused 1-item dossiers, cursor-paged source tools, canary-first browser sinks, and fitness-ordered verify iterators.
 *
 *   1. grep_source / read_source(directory) are cursor-paged: `{ offset?, pageSize? }` -> `{ matches, nextCursor, hasMore,
 *      totalMatches }`; paging reaches EVERY hit (no 25-hit / 120-entry reachability cliff).
 *   2. The in-page DOM sink hook retains canary-bearing traces even after 80 non-canary traces filled the buffer.
 *   3. Victim-seed choreography finds the canary-bearing object past 128 JSON nodes (visited-set BFS) and is no longer cut
 *      at 4 create candidates — the request budget governs; K3 witness candidates are entity-type fitness-ordered.
 *   4. Focused 1-item dossiers render the complete local context (zero truncation), and multi-item system prompts account
 *      for every route / hypothesis (shown + index + omitted-with-cursor) instead of fixed 14 / 8 count cliffs.
 *   5. Branch compaction keeps verdict-cited / anomaly receipts over plain reads and summarizes evicted entries.
 *   6. Asset triage reports omitted assets + carries their hypotheses; world-graph reports totals + omitted counts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import vm from 'node:vm'
import { buildDomSinkHookScript } from '../src/server/boundary/browser/scoped-browser.ts'
import { buildWorldGraphSnapshot, type BuildWorldGraphInput } from '../src/server/discovery/graph/world-graph.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { triageCrownJewelAssetsDetailed, type CodeAuditHypothesis, type CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { compactBranchDeltaMessages } from '../src/server/engine/branch-compaction.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import { renderHunterBriefSection } from '../src/server/engine/multi-lens-hunters.ts'
import type { PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import { renderAssetOwnerSystemPrompt, renderFocusedItemDossier } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { executeGrepSource, executeReadSource } from '../src/server/engine/source-tools.ts'
import type { WireExemplar } from '../src/server/engine/wire-template-catalog.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { entityFitness, entityTokensOfPath, extractBaselineObjectIds, walkJsonBfs } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { choreographMissingControls, selectLiveWitnessCandidates, type ChoreographRequest, type ChoreographResponse } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'https://app.test'

// ---- 1. cursor-paged source tools ------------------------------------------------------------------------------

function makeRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c7-src-'))
  mkdirSync(join(root, 'src', 'routes'), { recursive: true })
  for (let f = 0; f < 6; f += 1) {
    const lines = Array.from({ length: 10 }, (_, i) => `export const handler_${f}_${i} = requireTenantScope('x') // line ${i}`)
    writeFileSync(join(root, 'src', 'routes', `r${f}.ts`), `${lines.join('\n')}\n`)
  }
  mkdirSync(join(root, 'many'), { recursive: true })
  for (let i = 0; i < 150; i += 1) writeFileSync(join(root, 'many', `f${String(i).padStart(3, '0')}.ts`), 'export {}\n')
  return root
}

test('grep_source is cursor-paged: totalMatches counts every hit and paging reaches all of them (no 25-hit cliff)', () => {
  const root = makeRepo()
  try {
    type GrepOut = { ok: boolean; matches: string[]; totalMatches: number; hasMore: boolean; nextCursor: string | null; matchCount: number; truncated: boolean }
    const first = JSON.parse(executeGrepSource(root, { query: 'requireTenantScope' })) as GrepOut
    assert.equal(first.ok, true)
    assert.equal(first.totalMatches, 60)
    assert.equal(first.matches.length, 25, 'default page keeps the context share of one tool result')
    assert.equal(first.hasMore, true)
    assert.equal(first.truncated, true)
    assert.equal(first.nextCursor, 'grep:25')
    const seen = new Set(first.matches)
    let cursor: string | null = first.nextCursor
    let pages = 1
    while (cursor) {
      const page = JSON.parse(executeGrepSource(root, { query: 'requireTenantScope', cursor })) as GrepOut
      for (const m of page.matches) seen.add(m)
      cursor = page.nextCursor
      pages += 1
      if (!cursor) assert.equal(page.hasMore, false)
    }
    assert.equal(pages, 3)
    assert.equal(seen.size, 60, 'every match is reachable exactly once across pages')
    const big = JSON.parse(executeGrepSource(root, { query: 'requireTenantScope', offset: 10, pageSize: 100 })) as GrepOut
    assert.equal(big.matches.length, 50)
    assert.equal(big.hasMore, false)
    assert.equal(big.nextCursor, null)
    const legacy = JSON.parse(executeGrepSource(root, { query: 'requireTenantScope', maxMatches: 5 })) as GrepOut
    assert.equal(legacy.matches.length, 5, 'maxMatches stays a pageSize alias')
    assert.equal(legacy.totalMatches, 60)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('read_source directory listing is cursor-paged with totalEntries (no 120-entry cliff)', () => {
  const root = makeRepo()
  try {
    type DirOut = { ok: boolean; entries: string[]; totalEntries: number; hasMore: boolean; nextCursor: string | null }
    const first = JSON.parse(executeReadSource(root, { path: 'many' })) as DirOut
    assert.equal(first.totalEntries, 150)
    assert.equal(first.entries.length, 120)
    assert.equal(first.hasMore, true)
    const second = JSON.parse(executeReadSource(root, { path: 'many', cursor: first.nextCursor })) as DirOut
    assert.equal(second.entries.length, 30)
    assert.equal(second.hasMore, false)
    assert.equal(new Set([...first.entries, ...second.entries]).size, 150)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---- 2. canary-first DOM sink retention ------------------------------------------------------------------------

test('DOM sink hook keeps a canary-bearing trace even after 80 non-canary traces filled the buffer', () => {
  const canary = 'kovo_dom_canary_7f3a9c'
  const probe = { sinkTraces: [] as Array<{ sink: string; containsCanary: boolean }>, domCanaryTriggered: false }
  const ctx: Record<string, unknown> = {
    __kovoBrowserProbe: probe,
    document: { write() {}, writeln() {} },
    Location: function Location() {},
    Element: class Element { private h = ''; get innerHTML(): string { return this.h } set innerHTML(v: string) { this.h = v } },
  }
  ctx.window = ctx
  vm.createContext(ctx)
  vm.runInContext(buildDomSinkHookScript(canary), ctx)
  vm.runInContext(`const el = new Element(); for (let i = 0; i < 120; i += 1) el.innerHTML = 'noise-' + i; el.innerHTML = '<b>${canary}</b>'; el.innerHTML = 'noise-after'`, ctx)
  assert.equal(probe.sinkTraces.length, 80, 'the physical buffer bound still holds')
  assert.equal(probe.sinkTraces.filter(t => t.containsCanary).length, 1, 'the canary trace evicted the oldest noise trace instead of being dropped')
  assert.equal(probe.domCanaryTriggered, true)
})

// ---- 3. fitness-ordered, budget-governed verify iterators ------------------------------------------------------

const personas = new Map<string, ResolvedPersona>([
  ['org_a_member', { handle: 'org_a_member', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
  ['org_b_owner', { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
])

test('victim-seed choreography: visited-set BFS finds the canary object past 128 nodes, and >4 create candidates run within the request budget', async () => {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex_probe', origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/notes/n_attacker', status: 200, requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ title: 'mine' }), responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: JSON.stringify({ ok: true }),
    actor: 'org_a_member', actorTenant: 'org-a', actorRole: 'member', arm: 'probe',
  })
  const sent: Array<{ persona: string; req: ChoreographRequest }> = []
  let n = 0
  const send = async (persona: string, req: ChoreographRequest): Promise<ChoreographResponse> => {
    sent.push({ persona, req })
    n += 1
    if (req.method === 'POST' && req.path.startsWith('/api/broken/')) return { exchangeId: `ch_${n}`, status: 500, json: { error: 'boom' } }
    if (req.method === 'POST' && req.path === '/api/notes') {
      const title = (JSON.parse(req.body ?? '{}') as { title?: string }).title ?? ''
      // 200 filler objects are enqueued BEFORE the canary-bearing note (BFS position > 128).
      const json = { data: { fillers: Array.from({ length: 200 }, (_, i) => ({ id: `filler_${i}`, tags: { k: i } })), created: { note: { id: 'victim_note_77', title } } } }
      return { exchangeId: `ch_${n}`, status: 201, json }
    }
    if (persona === 'anon') return { exchangeId: `ch_${n}`, status: 401, json: { error: 'unauthenticated' } }
    return { exchangeId: `ch_${n}`, status: 200, json: { id: 'victim_note_77', title: 'x' } }
  }
  const broken = Array.from({ length: 4 }, (_, i) => ({ role: 'victim_setup' as const, origin: ORIGIN, method: 'POST', path: `/api/broken/${i}`, body: '{"title":"{{canary}}"}' }))
  const res = await choreographMissingControls({
    slot: 'victim_seed', oracleId: 'tenancy_canary', factLog: log, personas, terminalExchangeId: 'ex_probe', sendAsPersona: send, victimSeedCandidates: broken,
  })
  assert.equal(sent.filter(s => s.req.path.startsWith('/api/broken/')).length, 4)
  assert.ok(sent.some(s => s.persona === 'org_b_owner' && s.req.method === 'POST' && s.req.path === '/api/notes'), 'the 5th create candidate (REST parent) runs: no slice(0, 4) cliff')
  assert.ok(res.mintedRecords?.some(m => m.purpose === 'victim_seed' && m.ownerPersona === 'org_b_owner'), 'the canary-bearing object was found past 128 BFS nodes')
  assert.ok(sent.some(s => s.persona === 'org_a_member' && s.req.path === '/api/notes/victim_note_77'), 'the probe is retargeted to the seeded victim object')
  assert.ok(res.exchangesSent <= 16, 'the request budget still governs')
})

test('walkJsonBfs visits every node once (cycle-safe) and reports node-budget exhaustion; baseline ids are not cut at 16', () => {
  const cyclic: Record<string, unknown> = { a: { b: {} } }
  ;(cyclic.a as Record<string, unknown>).back = cyclic
  assert.equal(walkJsonBfs(cyclic, () => {}).visited, 3)
  const wide = { rows: Array.from({ length: 300 }, (_, i) => ({ i })) }
  assert.deepEqual(walkJsonBfs(wide, () => {}, { maxNodes: 50 }), { visited: 50, exhausted: true })
  const listing = { items: Array.from({ length: 40 }, (_, i) => ({ id: `obj_${i}_a1b2c3` })) }
  const ids = extractBaselineObjectIds(listing)
  assert.equal(ids.length, 40, 'row 17+ of a listing is a valid baseline anchor too')
  assert.ok(ids.includes('obj_39_a1b2c3'))
})

test('K3 witness candidates are entity-type fitness-ordered over the whole catalog, bounded by request-budget affordance', () => {
  assert.deepEqual([...entityTokensOfPath('/api/v1/trpc/organisation.invoices.list?input=1')].sort(), ['invoice', 'organisation'])
  assert.equal(entityFitness(entityTokensOfPath('/api/invoices/inv_1'), '/api/billing/invoices'), 1)
  const routes = [
    { origin: ORIGIN, method: 'GET', pathTemplate: '/api/admin/stats' },
    { origin: ORIGIN, method: 'GET', pathTemplate: '/api/settings/theme' },
    { origin: ORIGIN, method: 'GET', pathTemplate: '/api/roles' },
    { origin: ORIGIN, method: 'GET', pathTemplate: '/api/team/overview' },
    { origin: ORIGIN, method: 'GET', pathTemplate: '/api/billing/invoices' },
  ]
  const picked = selectLiveWitnessCandidates(routes, ORIGIN, '/api/invoices/inv_1')
  assert.equal(picked[0]!.path, '/api/billing/invoices', 'the entity-matched route leads even though it is last in the catalog')
  assert.equal(picked.length, 3)
  assert.equal(selectLiveWitnessCandidates(routes, ORIGIN, '/api/invoices/inv_1', 10).length, 5, 'a larger budget affords every eligible candidate')
})

// ---- 4. focused dossiers & zero-drop prompt views --------------------------------------------------------------

const principals: GridPrincipal[] = [
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({ routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true })

function ledgerOf(entries: PersonaObjectEntry[]): { size: number; list: () => PersonaObjectEntry[] } {
  return { size: entries.length, list: () => entries }
}

test('renderFocusedItemDossier renders the complete local context with zero truncation', () => {
  const longDetail = `Invoice export handler loads the invoice by id without scoping to the caller tenant; ${'the ownership predicate is missing on this path. '.repeat(12)}END_OF_DETAIL_MARKER`
  const related = Array.from({ length: 10 }, (_, i) => `src/lib/helper_${i}.ts`)
  const hypothesis = {
    id: 'lead_1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/invoices/:id', file: 'src/routes/invoices.ts', line: 42,
    summary: 'Missing tenant scope on invoice read', detail: longDetail, relatedFiles: related, authCheck: 'requireSession', ownershipCheck: 'none',
  } as CodeAuditHypothesis
  const code = Array.from({ length: 180 }, (_, i) => `  line_${i}()`).join('\n') + '\n  HANDLER_TAIL_MARKER()'
  const exemplar: WireExemplar = {
    origin: ORIGIN, method: 'GET', path: '/api/invoices/inv_9', pathTemplate: '/api/invoices/:id', protocolHeaders: { contentType: 'application/json' },
    redactedBodySkeleton: null, responseStatus: 200, extractedEntityIds: [], personaLabel: 'org_b_owner',
  }
  const entries: PersonaObjectEntry[] = [
    ...Array.from({ length: 12 }, (_, i): PersonaObjectEntry => ({ resourceId: `inv_${i}`, entityKind: 'invoices', ownerPersona: 'org_b_owner', tenant: 'org-b', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest' })),
    { resourceId: 'proj_1', entityKind: 'project', ownerPersona: 'org_b_owner', tenant: 'org-b', role: 'owner', fieldName: 'id', mintSource: 'resource_harvest' },
  ]
  const out = renderFocusedItemDossier({
    hypothesis, handlerSlices: [{ file: 'src/routes/invoices.ts', startLine: 30, endLine: 211, reason: 'handler', code }],
    guardDiff: ['sibling GET /api/projects/:id calls requireTenantScope(); this handler does not'], wireExemplars: [exemplar], personaLedger: ledgerOf(entries),
  })
  assert.ok(out.includes('END_OF_DETAIL_MARKER'), 'full detail, not a 320-char slice')
  for (const f of related) assert.ok(out.includes(f), `related file ${f} kept (no 6-file cut)`)
  assert.ok(out.includes('HANDLER_TAIL_MARKER'), 'handler slice untruncated')
  assert.ok(out.includes('requireTenantScope(); this handler does not'), 'guard diff present')
  assert.ok(out.includes('/api/invoices/inv_9'), 'matching wire exemplar present')
  for (let i = 0; i < 12; i += 1) assert.ok(out.includes(`id=inv_${i} (invoices)`), `entity-matched persona id inv_${i} kept (no 8-id cut)`)
  assert.ok(!out.includes('proj_1'), 'non-matching entity ids stay out of the focused dossier')
  assert.ok(!out.includes('omitted'), 'nothing omitted within the single-turn budget')

  const asset: CrownJewelAsset = {
    assetId: 'asset_lead_lead_1', category: 'idor', title: 'Focused lead', origins: [ORIGIN], routes: [route('GET', '/api/invoices/:id')], principals,
    invariants: [], crossServiceSecretFlows: [], codeAuditHypotheses: [hypothesis], asymmetryCount: 0, score: 1,
  }
  const prompt = renderAssetOwnerSystemPrompt({ asset, principals, allowedOrigins: [ORIGIN], hasSourceTools: true, preInlinedCodeSlices: [{ file: 'src/routes/invoices.ts', startLine: 30, endLine: 211, reason: 'handler', code }] })
  assert.ok(prompt.includes('### Focused dossier (1 item, complete context)'), 'a 1-item asset gets the focused dossier as primary context')
  assert.ok(prompt.includes('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)'), 'the hypothesis section heading is kept')
  assert.ok(prompt.includes('END_OF_DETAIL_MARKER') && prompt.includes('HANDLER_TAIL_MARKER'))
  assert.ok(!prompt.includes('## Pre-inlined suspicious handler snippets'), 'the dossier slice is not duplicated')
  assert.ok(prompt.includes('## Operating rules'), 'operating rules survive the larger focused context')
})

test('multi-item system prompt accounts for every route and hypothesis (no 14-route / 8-hypothesis silent drop)', () => {
  const routes = Array.from({ length: 150 }, (_, i) => route('GET', `/api/widgets/w${i}/details`))
  const hyps = Array.from({ length: 60 }, (_, i): CodeAuditHypothesis => ({
    id: `h_${i}`, origin: ORIGIN, method: 'GET', pathTemplate: `/api/widgets/w${i}/details`, file: `src/w${i}.ts`, line: i + 1, summary: `Widget ${i} handler lacks an ownership check`,
    detail: `Widget ${i} handler lacks an ownership check. ${'Detail text. '.repeat(30)}`,
  }))
  const asset: CrownJewelAsset = { assetId: 'asset_widgets', category: 'widgets', title: 'w', origins: [ORIGIN], routes, principals, invariants: [], crossServiceSecretFlows: [], codeAuditHypotheses: hyps, asymmetryCount: 0, score: 1 }
  const prompt = renderAssetOwnerSystemPrompt({ asset, principals, allowedOrigins: [ORIGIN], hasSourceTools: true })
  const hypLines = prompt.split('\n').filter(l => /^- \[H\d+\]/.test(l)).length
  const hypOmission = /shown (\d+) of 60 code-audit hypothesis dossier\(s\); (\d+) omitted .*cursor=hyp:asset_widgets:(\d+)/.exec(prompt)
  if (hypOmission) {
    assert.equal(Number(hypOmission[1]) + Number(hypOmission[2]), 60)
    assert.equal(Number(hypOmission[1]), hypLines, 'shown count matches rendered entries')
  } else assert.equal(hypLines, 60)
  assert.ok(hypLines > 8, `more than the old 8-hypothesis cliff rendered (${hypLines})`)
  const routeOmission = /shown (\d+) of 150 route\(s\); (\d+) omitted .*cursor=routes:asset_widgets:(\d+)/.exec(prompt)
  assert.ok(routeOmission, 'route omission reports total + omitted + cursor')
  assert.equal(Number(routeOmission[1]) + Number(routeOmission[2]), 150)
  assert.ok(prompt.includes('## Operating rules'), 'later sections are never crowded out by an unbounded list')
})

test('hunter brief sections render whole lines and account for the omitted tail with a cursor', () => {
  const items = Array.from({ length: 50 }, (_, i) => `- obligation ${i} ${'x'.repeat(40)}`)
  const out = renderHunterBriefSection('Static data-access obligations:', 'obligations', items, { left: 600 })
  const m = /shown (\d+) of 50 obligations; (\d+) omitted .*cursor=obligations:(\d+)/.exec(out.at(-1)!)
  assert.ok(m)
  assert.equal(Number(m[1]) + Number(m[2]), 50)
  assert.equal(out.length - 2, Number(m[1]), 'every shown item is a whole line')
})

// ---- 5. branch compaction keeps evidence receipts --------------------------------------------------------------

function httpTurn(id: string, method: string, path: string, status: number): ContextMessage[] {
  return [
    { role: 'assistant', name: `c_${id}`, content: JSON.stringify({ tool: 'http_send', arguments: { origin: ORIGIN, method, path, principalId: 'alice' } }) },
    { role: 'tool', name: `c_${id}`, content: JSON.stringify({ status, exchangeId: id }) },
  ]
}

test('branch compaction keeps verdict-cited and anomaly receipts over plain reads and summarizes what it evicts', () => {
  const delta: ContextMessage[] = [
    ...httpTurn('ex_terminal', 'GET', '/api/notes/1', 200),
    ...httpTurn('ex_mutation', 'POST', '/api/notes', 201),
    ...httpTurn('ex_500', 'GET', '/api/report', 500),
    { role: 'assistant', name: 'v1', content: JSON.stringify({ tool: 'verify_chain', arguments: { terminalExchangeId: 'ex_terminal', oracle: 'tenancy_canary' } }) },
    { role: 'tool', name: 'v1', content: JSON.stringify({ confirmed: false, missingFacts: ['owner'] }) },
    ...Array.from({ length: 30 }, (_, i) => httpTurn(`ex_read_${i}`, 'GET', `/api/items/${i}`, 200)).flat(),
  ]
  const out = compactBranchDeltaMessages('br', delta, 2, { windowMessages: 0, maxIndexEntries: 8 })
  const content = out[0]!.content
  const indexLine = content.split('\n').find(l => l.startsWith('Recorded exchange index'))!
  const ids = (JSON.parse(indexLine.slice(indexLine.indexOf('['))) as Array<{ exchangeId: string }>).map(e => e.exchangeId)
  assert.equal(ids.length, 8)
  for (const keep of ['ex_terminal', 'ex_mutation', 'ex_500']) assert.ok(ids.includes(keep), `${keep} survives FIFO pressure`)
  assert.ok(content.includes('Pinned evidence receipts') && content.includes('ex_terminal'))
  const evictedLine = content.split('\n').find(l => l.startsWith('Older exchanges summarized'))!
  const counts = JSON.parse(evictedLine.slice(evictedLine.indexOf('{'))) as Record<string, number>
  assert.equal(Object.values(counts).reduce((a, b) => a + b, 0) + ids.length, 32, 'every folded exchange (33 minus the kept recent turn) is either indexed or counted')
  // Pins and the evicted summary carry across a second compaction.
  const more = Array.from({ length: 20 }, (_, i) => httpTurn(`ex_more_${i}`, 'GET', `/api/more/${i}`, 200)).flat()
  const again = compactBranchDeltaMessages('br', [...out, ...more], 2, { windowMessages: 0, maxIndexEntries: 8 })
  const again0 = again[0]!.content
  const againLine = again0.split('\n').find(l => l.startsWith('Recorded exchange index'))!
  assert.ok(againLine.includes('ex_terminal'), 'a verdict-cited receipt stays pinned across compactions')
  const againEvicted = JSON.parse(again0.split('\n').find(l => l.startsWith('Older exchanges summarized'))!.replace(/^[^{]*/, '')) as Record<string, number>
  assert.ok((againEvicted['GET 200 alice'] ?? 0) > (counts['GET 200 alice'] ?? 0), 'evicted counts accumulate')
})

// ---- 6. triage & world-graph omission reporting ----------------------------------------------------------------

test('asset triage reports omitted assets with a cursor and carries their hypotheses into the selected wave', () => {
  const domains = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet', 'kilo', 'lima']
  const routes = domains.map(d => route('POST', `/api/${d}/items`))
  const hyps = domains.map((d, i): CodeAuditHypothesis => ({ id: `h_${d}`, origin: ORIGIN, method: 'POST', pathTemplate: `/api/${d}/items`, summary: `lead ${i}`, priority: 50 }))
  const res = triageCrownJewelAssetsDetailed({ routes, principals, codeAuditHypotheses: hyps, maxAssets: 4 })
  assert.equal(res.assets.length, 4)
  assert.equal(res.totalAssets, res.assets.length + res.omittedAssets.length)
  assert.ok(res.omittedAssets.length > 0 && res.nextCursor === 4)
  const carriedIds = new Set(res.assets.flatMap(a => a.codeAuditHypotheses ?? []).map(h => h.id))
  for (const h of hyps) assert.ok(carriedIds.has(h.id), `hypothesis ${h.id} is never dropped with an unselected asset`)
})

test('world-graph snapshot reports total code routes and the omitted remainder (no silent 12-route cliff)', () => {
  const input: BuildWorldGraphInput = {
    runId: 'r', endpoints: [], exchanges: [],
    programGraph: { routes: Array.from({ length: 30 }, (_, i) => ({ id: `r${i}`, method: 'get', path: `/api/x/n${String.fromCharCode(97 + (i % 26))}${i >= 26 ? 'q' : ''}`, file: `src/r${i}.ts` })), nodes: [], edges: [] },
  }
  const snap = buildWorldGraphSnapshot(input)
  assert.equal(snap.truncation.totalCodeRoutes, 30)
  assert.equal(snap.codeRoutes.length + snap.truncation.omittedCodeRoutes, 30)
  const small = buildWorldGraphSnapshot({ ...input, programGraph: { ...input.programGraph!, routes: input.programGraph!.routes.slice(0, 5) } })
  assert.equal(small.truncation.totalCodeRoutes, undefined, 'totals appear only when something is omitted')
})
