/**
 * C10-A regressions (strictly synthetic fixtures; zero customer, host, or repo names):
 *   1. Program-graph services left `unmapped` by compose / ingress / port evidence bind through the shared name-token
 *      origin matcher (`<org>-ledger` -> `ledger.<domain>`), and the white-box pipeline gives every hypothesis an explicit
 *      in-scope `origin` (undiscriminated `origins[0]` fallbacks are re-derived; cross-origin LLM hops stay intact).
 *   2. Asset triage carves each high-signal origin (`confirmed_config_match` SCA lead / `high` sibling diff) out of a shared
 *      bucket spanning > 6 origins into its own origin-scoped card, bounded by the asset budget.
 *   3. Phase 0 seeds high-value App Router pages (repo `app/<route>/page.tsx` + root links) before the JS pass so each page's
 *      Server Actions carry their exact `pageRoute` instead of `/`.
 *   4. Control-less `verify_chain` retries are capped per terminal `(origin, method, path)` run-wide, regardless of hop
 *      count or rejection reason; an authenticated terminal persona or a real 401/403 control escapes the cap.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { bindUnmappedServicesByName } from '../src/server/core/url/app-origin-match.ts'
import {
  discoverAppRouterPageSeeds, MAX_NEXT_PAGE_SEEDS_PER_ORIGIN, selectNextPageSeeds,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { extractRepoProgramGraph, runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { isHighSignalHypothesis, MAX_SHARED_BUCKET_ORIGINS } from '../src/server/v9/asset-origin-split.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { runOption7V9Engine } from '../src/server/v9/option7-coordinator.ts'
import {
  ATTACKER_PROVENANCE_CONTROLLESS_HINT, checkControlLessVerifyCap, CONTROLLESS_VERIFY_BUDGET_HINT, controlLessVerifyKey,
  createVerifyDedupLedger, isControlLessDraft, MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES, recordControlLessVerifyRejection,
} from '../src/server/v9/probing-helpers.ts'
import type { GridRoute } from '../src/server/v9/proxy-grid.ts'
import type { AppAuditUnit, CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'
import { bindHypothesisOrigins } from '../src/server/v9/whitebox-pipeline.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

const LEDGER = 'https://ledger.example.test'
const PORTAL = 'https://portal.example.test'
const RELAY = 'https://relay.example.test'

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel)
    mkdirSync(join(full, '..'), { recursive: true })
    writeFileSync(full, content, 'utf8')
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Fix 1: program-graph name-token binding + explicit hypothesis origins
// ---------------------------------------------------------------------------------------------------------------

test('C10-A Fix 1: unmapped services bind by name token to exactly one origin; ties and non-matches stay unmapped', () => {
  const origins = [PORTAL, LEDGER, RELAY]
  const mapped = bindUnmappedServicesByName([
    { service: 'acme-ledger', root: 'org/acme-ledger', confidence: 'unmapped', evidence: ['no host/port/ingress/compose match'] },
    { service: 'acme-portal', root: 'org/acme-portal', origin: PORTAL, confidence: 'exact', evidence: ['host matches alias'] },
    { service: 'acme-scheduler', root: 'org/acme-scheduler', confidence: 'unmapped', evidence: ['no match'] },
  ], origins)
  const ledger = mapped.find(m => m.service === 'acme-ledger')!
  assert.equal(ledger.origin, LEDGER)
  assert.equal(ledger.confidence, 'host')
  assert.ok(ledger.evidence[0]!.startsWith('name-token binding'), ledger.evidence.join(';'))
  assert.equal(mapped.find(m => m.service === 'acme-portal')!.confidence, 'exact', 'strong mappings are never rewritten')
  const scheduler = mapped.find(m => m.service === 'acme-scheduler')!
  assert.equal(scheduler.origin, undefined, 'no discriminating signal -> never misattributed to origins[0]')
  assert.equal(scheduler.confidence, 'unmapped')
  // A single approved origin is left to the existing single-origin fallback.
  assert.deepEqual(bindUnmappedServicesByName([{ service: 'acme-ledger', confidence: 'unmapped', evidence: [] }], [LEDGER]), [{ service: 'acme-ledger', confidence: 'unmapped', evidence: [] }])
})

test('C10-A Fix 1: phase0 program graph binds a stranded API repo route to its name-matched origin', t => {
  const reposDir = makeTempDir(t, 'kovo-c10a-graph-')
  writeTree(reposDir, {
    'org/acme-ledger/package.json': JSON.stringify({ name: 'acme-ledger' }),
    'org/acme-ledger/src/routes.ts': "const app = express()\napp.post('/v1/jobs/fetch-url', fetchHandler)\n",
    'org/acme-portal/package.json': JSON.stringify({ name: 'acme-portal' }),
    'org/acme-portal/src/routes.ts': "const app = express()\napp.get('/dashboard', dash)\n",
    'org/acme-scheduler/package.json': JSON.stringify({ name: 'acme-scheduler' }),
    'org/acme-scheduler/src/routes.ts': "const app = express()\napp.post('/internal/tick', tick)\n",
  })
  const extracted = extractRepoProgramGraph({ reposDir, origins: [PORTAL, LEDGER, RELAY] })
  assert.ok(extracted)
  const fetchRoute = extracted.routes.find(r => r.pathTemplate === '/v1/jobs/fetch-url')
  assert.ok(fetchRoute, 'ledger route extracted')
  assert.equal(fetchRoute.origin, LEDGER, 'ledger repo route bound to ledger origin instead of unmapped')
  assert.equal(fetchRoute.originConfidence, 'host')
  assert.equal(extracted.originMappings.find(m => m.service === 'acme-ledger')?.origin, LEDGER)
  const tick = extracted.routes.find(r => r.pathTemplate === '/internal/tick')
  assert.equal(tick?.origin, undefined, 'no-signal service stays unmapped')
  assert.equal(tick?.originConfidence, 'unmapped')
})

test('C10-A Fix 1: bindHypothesisOrigins re-derives undiscriminated origins[0] fallbacks and fills missing origins', () => {
  const allowed = [PORTAL, LEDGER, RELAY]
  const units: AppAuditUnit[] = [
    { appId: 'acme-ledger', relRoot: 'org/acme-ledger', name: 'acme-ledger', origins: allowed }, // undiscriminated binding
    { appId: 'acme-portal', relRoot: 'org/acme-portal', name: 'acme-portal', origins: [PORTAL] },
    { appId: 'acme-scheduler', relRoot: 'org/acme-scheduler', name: 'acme-scheduler', origins: allowed },
  ]
  const hyps: CodeGuidedHypothesis[] = [
    { id: 'diff', appId: 'acme-ledger', origin: PORTAL, method: 'POST', pathTemplate: '/v1/jobs/fetch-url', file: 'org/acme-ledger/src/tools.ts', summary: 'missing_gateway_vs_siblings', evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings' },
    { id: 'nofield', method: 'GET', pathTemplate: '/v1/models', file: 'org/acme-ledger/src/models.ts', summary: 'llm lead', evidenceSource: 'llm_audit' },
    { id: 'crosshop', appId: 'acme-portal', origin: RELAY, method: 'POST', pathTemplate: '/hooks', summary: 'cross-origin hop', evidenceSource: 'llm_audit' },
    { id: 'named', appId: 'acme-ledger', origin: RELAY, routeOrAction: `POST ${RELAY}/relay`, summary: 'explicit origin', evidenceSource: 'llm_audit' },
    { id: 'nosignal', appId: 'acme-scheduler', method: 'POST', pathTemplate: '/internal/tick', summary: 'scheduler', evidenceSource: 'llm_audit' },
  ]
  const out = new Map(bindHypothesisOrigins(hyps, units, allowed).map(h => [h.id, h]))
  assert.equal(out.get('diff')!.origin, LEDGER, 'sibling_diff fallback origin re-derived by the name-token matcher')
  assert.equal(out.get('nofield')!.origin, LEDGER, 'missing origin resolved through the file -> unit -> name binding')
  assert.equal(out.get('crosshop')!.origin, RELAY, 'cross-origin hop of a discriminated unit is kept')
  assert.equal(out.get('named')!.origin, RELAY, 'origin named by the route token is authoritative')
  assert.equal(out.get('nosignal')!.origin, undefined, 'never guessed when nothing discriminates')
  assert.equal(bindHypothesisOrigins([{ id: 'one', summary: 's', evidenceSource: 'llm_audit' }], [], [LEDGER])[0]!.origin, LEDGER, 'single-origin scope fills')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 2: dedicated origin-scoped cards for high-signal origins
// ---------------------------------------------------------------------------------------------------------------

const sharedOrigins = Array.from({ length: 9 }, (_, i) => `https://svc${i + 1}.example.test`)
const route = (origin: string, method: string, path: string): GridRoute => ({
  routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const identityRoutes = sharedOrigins.flatMap(o => [route(o, 'GET', '/api/users'), route(o, 'POST', '/api/accounts')])
const hotOrigin = sharedOrigins[4]!
const scaLead = (id: string, origin: string, extra: Partial<CodeAuditHypothesis> = {}): CodeAuditHypothesis => ({
  id, origin, method: 'POST', pathTemplate: '/api/users', assetKey: 'identity_access', category: 'identity_access', priority: 94,
  summary: 'confirmed config match', leadSignal: 'confirmed_config_match', ...extra,
})

test('C10-A Fix 2: a high-signal origin in a > 6-origin identity bucket gets its own origin-scoped asset card', () => {
  assert.ok(sharedOrigins.length > MAX_SHARED_BUCKET_ORIGINS)
  const hyps = [
    scaLead('sca1', hotOrigin), scaLead('sca2', hotOrigin, { pathTemplate: '/api/accounts' }),
    { id: 'llm', origin: sharedOrigins[0]!, method: 'GET', pathTemplate: '/api/users', assetKey: 'identity_access', priority: 70, summary: 'plain llm lead' },
  ]
  const assets = triageCrownJewelAssets({ routes: identityRoutes, principals: [], codeAuditHypotheses: hyps })
  const dedicated = assets.find(a => a.origins.length === 1 && a.origins[0] === hotOrigin && a.category.startsWith('identity_access_origin_'))
  assert.ok(dedicated, `dedicated card missing: ${assets.map(a => `${a.assetId}[${a.origins.length}]`).join(', ')}`)
  assert.deepEqual(dedicated.codeAuditHypotheses?.map(h => h.id).sort(), ['sca1', 'sca2'])
  assert.ok(dedicated.routes.every(r => r.origin === hotOrigin) && dedicated.routes.length >= 2)
  assert.ok(dedicated.invariants.some(i => i.kind === 'credential_revocation'), 'parent category semantics (identity invariants) preserved')
  assert.ok(dedicated.title.includes('dedicated'))
  const parent = assets.find(a => a.assetId === 'asset_identity_access')
  assert.ok(parent, 'remaining origins keep the shared bucket')
  assert.ok(!parent.origins.includes(hotOrigin), 'high-signal origin no longer competes inside the shared bucket')
  assert.equal(parent.origins.length, sharedOrigins.length - 1)
  assert.deepEqual(parent.codeAuditHypotheses?.map(h => h.id), ['llm'])
  assert.ok(dedicated.score > parent.score, 'dedicated lead card ranks first for Wave-1 ownership')
})

test('C10-A Fix 2: no split for small buckets, plain LLM leads, or beyond the dedicated budget', () => {
  // C11-A: smaller multi-origin cards may now split (bounded per card); a single-origin card never splits.
  const single = triageCrownJewelAssets({
    routes: [route(sharedOrigins[0]!, 'GET', '/api/users')], principals: [], codeAuditHypotheses: [scaLead('s', sharedOrigins[0]!)],
  })
  assert.ok(!single.some(a => a.category.includes('_origin_')), 'a single-origin card stays one card')
  assert.ok(MAX_SHARED_BUCKET_ORIGINS >= 2)

  const plain = triageCrownJewelAssets({
    routes: identityRoutes, principals: [], codeAuditHypotheses: [{ ...scaLead('p', hotOrigin), leadSignal: undefined }],
  })
  assert.ok(!plain.some(a => a.category.includes('_origin_')), 'unconfirmed leads never earn a dedicated card')
  assert.equal(isHighSignalHypothesis({ id: 'x', summary: 's', leadSignal: 'high_sibling_diff' }), true)
  assert.equal(isHighSignalHypothesis({ id: 'y', summary: 's', priority: 99 }), false)

  const many = sharedOrigins.map((o, i) => scaLead(`h${i}`, o, i % 2 === 0 ? { leadSignal: 'high_sibling_diff', priority: 96 } : {}))
  const capped = triageCrownJewelAssets({ routes: identityRoutes, principals: [], codeAuditHypotheses: many, maxAssets: 4 })
  assert.ok(capped.length <= 4, 'total asset count stays bounded by maxAssets')
  assert.equal(capped.filter(a => a.category.includes('_origin_')).length, 2, 'dedicated cards capped at half the asset budget')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 3: App Router page seeding
// ---------------------------------------------------------------------------------------------------------------

test('C10-A Fix 3: repo App Router page discovery scores action/form pages and skips dynamic/private/parallel routes', t => {
  const repo = makeTempDir(t, 'kovo-c10a-pages-')
  writeTree(repo, {
    'org/shop/next.config.mjs': "export default { basePath: '/store', reactStrictMode: true }\n",
    'org/shop/src/app/page.tsx': 'export default function Home() { return null }\n',
    'org/shop/src/app/checkout/page.tsx': "import { submitOrder } from './actions'\nexport default function P() { return <form action={submitOrder} /> }\n",
    'org/shop/src/app/(marketing)/about/page.tsx': 'export default function About() { return null }\n',
    'org/shop/src/app/orders/[id]/page.tsx': 'export default function Order() { return null }\n',
    'org/shop/src/app/_private/page.tsx': 'export default function Hidden() { return null }\n',
    'org/shop/src/app/@modal/login/page.tsx': 'export default function Slot() { return null }\n',
    'org/shop/node_modules/pkg/app/vendor/page.js': 'module.exports = 1\n',
  })
  const seeds = discoverAppRouterPageSeeds(repo)
  assert.deepEqual(seeds.map(s => s.route).sort(), ['/about', '/checkout'])
  const checkout = seeds.find(s => s.route === '/checkout')!
  assert.equal(checkout.basePath, '/store')
  assert.equal(checkout.appName, 'shop')
  assert.ok(checkout.score > seeds.find(s => s.route === '/about')!.score, 'server-action/form page ranks first')
  assert.deepEqual(discoverAppRouterPageSeeds(undefined), [])
})

test('C10-A Fix 3: page seed selection is Next.js-only, binds apps to origins, keeps basePath, and caps at 12', () => {
  const repoSeeds = [
    { appName: 'acme-portal', route: '/checkout', score: 15 },
    { appName: 'acme-portal', route: '/settings', score: 6 },
    { appName: 'acme-ledger', route: '/playground', score: 9 },
    { appName: 'acme-relay', route: '/status', score: 1 },
  ]
  const nextScripts = ['/_next/static/chunks/webpack-1.js', '/_next/static/chunks/app/page-1.js']
  assert.deepEqual(selectNextPageSeeds({ origin: PORTAL, origins: [PORTAL, LEDGER, RELAY], scripts: ['/static/app.js'], links: ['/checkout'], repoSeeds }), [])
  const portal = selectNextPageSeeds({ origin: PORTAL, origins: [PORTAL, LEDGER, RELAY], scripts: nextScripts, links: ['/referrals', '/logo.png', 'https://other.example.test/x', '/'], repoSeeds })
  assert.deepEqual(portal, ['/checkout', '/settings', '/referrals'], 'portal pages + root links; ledger/relay app pages excluded')
  const based = selectNextPageSeeds({ origin: PORTAL, origins: [PORTAL], scripts: ['/console/_next/static/chunks/main.js'], links: [], repoSeeds: [{ appName: 'acme-portal', route: '/plans', score: 3 }] })
  assert.deepEqual(based, ['/console/plans'], 'live basePath from script URLs is applied to repo routes')
  const lots = Array.from({ length: 30 }, (_, i) => `/page-${i}`)
  assert.equal(selectNextPageSeeds({ origin: PORTAL, origins: [PORTAL], scripts: nextScripts, links: lots }).length, MAX_NEXT_PAGE_SEEDS_PER_ORIGIN)
})

test('C10-A Fix 3: phase0 visits repo App Router pages before the JS pass and records the exact Server Action pageRoute', async t => {
  const ACTION = 'd4'.repeat(21)
  const rootChunk = '/_next/static/chunks/app/page-root1.js'
  const checkoutChunk = '/_next/static/chunks/app/checkout/page-co1.js'
  const html = (script: string) => `<!doctype html><html><head><script src="${script}" async></script></head><body>app</body></html>`
  const fx = await startHttpFixture(t, (req, _body, res) => {
    const url = (req.url ?? '/').split('?')[0]
    if (url === '/') { res.setHeader('Content-Type', 'text/html'); res.end(html(rootChunk)); return }
    if (url === '/checkout') { res.setHeader('Content-Type', 'text/html'); res.end(html(checkoutChunk)); return }
    if (url === rootChunk) { res.setHeader('Content-Type', 'application/javascript'); res.end('self.__next_f=1;'); return }
    if (url === checkoutChunk) {
      res.setHeader('Content-Type', 'application/javascript')
      res.end(`let r=(0,a.createServerReference)("${ACTION}",a.callServer,void 0,a.findSourceMapURL,"submitOrderAction");`)
      return
    }
    res.statusCode = 404; res.setHeader('Content-Type', 'text/plain'); res.end('not found')
  })
  const reposDir = makeTempDir(t, 'kovo-c10a-phase0-')
  writeTree(reposDir, {
    'org/shop/package.json': JSON.stringify({ name: 'shop', dependencies: { next: '15.0.0' } }),
    'org/shop/app/checkout/page.tsx': "'use server'\nexport default function Checkout() { return <form /> }\n",
  })
  const { storage } = makeStore(t, 'kovo-c10a-phase0-db-')
  const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 300 })
  const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
    storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 3, origins: [fx.origin], budgetRequests: 300, reposDir,
    broker: new RequestBroker({ rejectUnauthorized: false }), grant: makeLabGrant(fx.origin, { tier: 3 }), signal: AbortSignal.timeout(30_000),
  }))
  assert.ok(fx.requests.some(r => r.url?.split('?')[0] === '/checkout'), 'repo-seeded page fetched although no link points at it')
  assert.ok(fx.requests.some(r => r.url?.startsWith(checkoutChunk)), 'the page-specific chunk was fetched in the JS pass')
  const action = (result.runtimeServerActions ?? []).find(a => a.actionId === ACTION)
  assert.ok(action, 'page-specific Server Action extracted')
  assert.equal(action.pageRoute, '/checkout')
  assert.equal(action.exportName, 'submitOrderAction')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 4: run-wide control-less verify_chain dedup
// ---------------------------------------------------------------------------------------------------------------

function draftOf(input: { origin: string; path: string; hops: Array<{ personaId?: string; path?: string }>; control?: CompiledReplayDraft['control'] }): CompiledReplayDraft {
  const hops = input.hops.map((h, i) => ({
    hopId: `h${i}`, exchangeId: `ex_${i}`, seq: i, origin: input.origin, method: 'POST', path: h.path ?? input.path, status: 200,
    ...(h.personaId ? { personaId: h.personaId } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [],
  }))
  return {
    hops,
    terminal: { exchangeId: hops[hops.length - 1]!.exchangeId, origin: input.origin, method: 'post', path: input.path, status: 200 },
    control: input.control ?? { source: 'synthesized', request: { origin: input.origin, method: 'POST', path: input.path }, expectedStatus: [401, 403] },
  } as unknown as CompiledReplayDraft
}

test('C10-A Fix 4: control-less key ignores hop count, origin spelling and concrete ids; terminal persona/denied control escape', () => {
  const oneHop = draftOf({ origin: 'https://Files.Example.test:443/', path: '/api/uploads/123', hops: [{}] })
  const fourHop = draftOf({ origin: 'https://files.example.test', path: '/api/uploads/456?x=1', hops: [{ path: '/api/session' }, { personaId: 'user-a', path: '/api/me' }, { path: '/api/sign' }, {}] })
  assert.equal(controlLessVerifyKey(oneHop), controlLessVerifyKey(fourHop))
  assert.equal(controlLessVerifyKey(oneHop), 'https://files.example.test|POST|/api/uploads/:id')
  assert.equal(isControlLessDraft(fourHop), true, 'an authenticated setup hop does not re-arm a control-less terminal')
  assert.equal(isControlLessDraft(draftOf({ origin: LEDGER, path: '/x', hops: [{}, { personaId: 'user-a' }] })), false, 'authenticated terminal persona escapes')
  assert.equal(isControlLessDraft(draftOf({ origin: LEDGER, path: '/x', hops: [{}], control: { source: 'observed', observedStatus: 403, request: { origin: LEDGER, method: 'POST', path: '/x' }, expectedStatus: [403] } })), false)

  const ledger = createVerifyDedupLedger()
  const reasons = ['attacker_provenance: no denied control', 'terminal_impact_unproven: 200 without readback']
  for (const [i, draft] of [oneHop, fourHop].entries()) {
    const cap = checkControlLessVerifyCap(ledger, draft)
    assert.equal(cap.blocked, false)
    if (!cap.blocked) recordControlLessVerifyRejection(ledger, cap.key, cap.controlLess, reasons[i]!)
  }
  const blocked = checkControlLessVerifyCap(ledger, draftOf({ origin: 'https://files.example.test', path: '/api/uploads/789', hops: [{}, {}] }))
  assert.equal(blocked.blocked, true, 'third control-less attempt on the same terminal route is blocked regardless of hop count')
  if (blocked.blocked) {
    assert.equal(blocked.count, MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES)
    assert.equal(blocked.hint, CONTROLLESS_VERIFY_BUDGET_HINT, 'non-provenance last reason gets the generic run-wide budget hint')
  }
  const escaped = checkControlLessVerifyCap(ledger, draftOf({ origin: 'https://files.example.test', path: '/api/uploads/789', hops: [{ personaId: 'user-a' }] }))
  assert.equal(escaped.blocked, false, 'authenticated terminal persona escapes the run-wide cap')
  const first = recordControlLessVerifyRejection(createVerifyDedupLedger(), 'k', true, 'attacker_provenance: x')
  assert.equal(first.hint, ATTACKER_PROVENANCE_CONTROLLESS_HINT)
})

test('C10-A Fix 4: the engine caps control-less verify_chain at 2 per terminal route even when rejection reasons vary', async () => {
  const API = 'https://files.example.test'
  let verifierCalls = 0, turn = 0, exSeq = 0
  const outputs: Array<Record<string, unknown>> = []
  await runOption7V9Engine({
    runId: 'run-c10a-dedup',
    allowedOrigins: [API],
    routes: [route(API, 'POST', '/api/uploads/:id')],
    principals: [{ id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false }],
    transport: async () => { exSeq += 1; return { status: 200, exchangeId: `ex_${exSeq}`, headers: {}, bodyText: '{"ok":true}', durationMs: 2, stateMutated: true } },
    verifier: async () => {
      verifierCalls += 1
      return { verified: false, reason: verifierCalls === 1 ? 'attacker_provenance: control-less 200' : 'terminal_impact_unproven: no readback' }
    },
    turnDriver: async () => {
      turn += 1
      if (turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/api/uploads/1', body: '{}' }]
      if (turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
      if (turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/api/uploads/2', body: '{}' }]
      if (turn >= 4 && turn <= 6) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }]
      return [{ tool: 'complete', summary: 'done' }]
    },
    onTurn: rec => { for (const e of rec.entries) if (e.tool === 'verify_chain') { try { outputs.push(JSON.parse(e.result)) } catch { /* ignore */ } } },
  })
  assert.equal(verifierCalls, MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES, 'verifier is never re-run past the run-wide control-less cap')
  const rejected = outputs.filter(o => o.compiled === true && o.verified === false)
  assert.equal(rejected.length, 4)
  assert.equal(rejected[1]!.nextActionHint, CONTROLLESS_VERIFY_BUDGET_HINT, 'second rejection (cap reached) pivots even without attacker_provenance')
  assert.equal(rejected[2]!.cachedDenial, true)
  assert.equal(rejected[3]!.cachedDenial, true)
})
