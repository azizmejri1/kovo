/**
 * C11-A class-level guards (fast, zero-LLM, hermetic):
 *  1. Wave-2 prioritization: Phase-0 `edge_protected` origins are never split into dedicated cards and predominantly
 *     edge-protected cards are excluded/penalized in Wave-2 ranking; white-box signal density (confirmed SCA,
 *     high sibling-diff, live `Next-Action` routes, Wave-1 401/201 auth-boundary responses) boosts Wave-2 priority;
 *     high-signal origins split out of ANY multi-origin card family under a small per-card cap.
 *  2. Next.js App Router route groups `(group)` and parallel slots `@slot` are stripped from filesystem-derived routes
 *     (basePath preserved; non-App-Router literals untouched).
 *  3. Per-item tolerant salvage of `submit_whitebox_hypotheses` (stringified / wrapped / partially malformed payloads)
 *     keeps every valid hypothesis, counts dropped items, and deterministic leads survive a failed LLM shard.
 *  4. Anon `Authorization` denials carry the exact synthetic sentinel hint; POST + `Next-Action` HTTP 500s never trip
 *     `broker.circuit_open` while 502s and regular 500s still do.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  isNextAppRouterUrlLessSegment, stripNextAppRouterUrlLessPath, stripNextAppRouterUrlLessSegments,
} from '../src/server/core/url/next-app-route.ts'
import { normalizeReconRoute } from '../src/server/discovery/audit/semantic-audit.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import { isServerActionApplicationError, isServerActionPost } from '../src/server/boundary/transport/breaker-status-exemptions.ts'
import { BrokerCircuitOpen, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine, validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import {
  MAX_SPLITS_PER_SMALL_CARD, normalizeEdgeProtectedOrigins, splitHighSignalOrigins,
} from '../src/server/v9/asset-origin-split.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis, type CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { renderPolicyRecovery, SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/v9/broker-policy.ts'
import { v9EdgeProtectedOrigins } from '../src/server/v9/live-seam-helpers.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnDriver } from '../src/server/v9/option7-coordinator.ts'
import { applyBasePath } from '../src/server/v9/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import {
  countNextActionsByOrigin, edgeProtectedShare, rankWave2Candidates, WAVE2_EDGE_PENALTY_FACTOR, type Wave2CandidateInput,
} from '../src/server/v9/wave2-priority.ts'
import { runShardedAppAudit, type AppAuditUnit, type GuardAnomalySummary, type ScaLeadSummary } from '../src/server/v9/whitebox-app-auditor.ts'
import {
  coerceHypothesisList, extractHypothesesFromActions, salvageHypothesisItem, salvageHypothesisItems,
} from '../src/server/v9/whitebox-plan-json.ts'

const EDGE = 'https://preview.example.test'
const LIVE = 'https://api.example.test'
const OTHER = 'https://admin.example.test'
const route = (origin: string, method: string, path: string): GridRoute => ({
  routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const lead = (id: string, origin: string, extra: Partial<CodeAuditHypothesis> = {}): CodeAuditHypothesis => ({
  id, origin, method: 'POST', pathTemplate: '/api/invoices', assetKey: 'financial_ledger', category: 'financial_ledger', priority: 94,
  summary: 'confirmed config match', leadSignal: 'confirmed_config_match', ...extra,
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 1: edge-protected exclusion, multi-family split, Wave-2 white-box boost
// ---------------------------------------------------------------------------------------------------------------

test('C11-A Fix 1a: edge-protected origins normalize canonically and are never split into dedicated cards', () => {
  const edge = normalizeEdgeProtectedOrigins([`${EDGE.toUpperCase()}/some/path`, 'not-a-url', 'ftp://x.example.test', LIVE])
  assert.deepEqual([...edge].sort(), [LIVE, EDGE].sort())

  const routes = [EDGE, LIVE, OTHER].flatMap(o => [route(o, 'POST', '/api/invoices'), route(o, 'GET', '/api/invoices/:id')])
  const hyps = [lead('edge1', EDGE), lead('edge2', EDGE), lead('live1', LIVE)]
  const plain = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: hyps })
  assert.ok(plain.some(a => a.origins.length === 1 && a.origins[0] === EDGE && a.category.includes('_origin_')), 'without Phase-0 metadata the edge origin splits')

  const guarded = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: hyps, edgeProtectedOrigins: [EDGE] })
  assert.ok(!guarded.some(a => a.category.includes('_origin_') && a.origins.includes(EDGE)), 'edge-protected origin never earns a dedicated card')
  const liveCard = guarded.find(a => a.category.includes('_origin_') && a.origins.length === 1 && a.origins[0] === LIVE)
  assert.ok(liveCard, `live high-signal origin still splits: ${guarded.map(a => a.assetId).join(', ')}`)
  assert.deepEqual(liveCard.codeAuditHypotheses?.map(h => h.id), ['live1'])
})

test('C11-A Fix 1b: high-signal origins split out of ANY multi-origin card family under a small per-card cap', () => {
  // A 3-origin financial (non-identity) card: the SCA-confirmed origin is carved out.
  const routesByCategory = new Map<string, GridRoute[]>([['financial_ledger', [LIVE, OTHER, EDGE].map(o => route(o, 'POST', '/api/invoices'))]])
  const hypsByCategory = new Map<string, CodeAuditHypothesis[]>([['financial_ledger', [lead('a', LIVE), lead('h', OTHER, { leadSignal: 'high_sibling_diff' }), lead('plain', EDGE, { leadSignal: undefined })]]])
  const split = splitHighSignalOrigins(routesByCategory, hypsByCategory, 8)
  assert.equal(split.size, 2, 'both high-signal origins split (plain LLM lead does not)')
  assert.deepEqual([...split.values()].map(v => v.parent), ['financial_ledger', 'financial_ledger'])
  assert.deepEqual(routesByCategory.get('financial_ledger')!.map(r => r.origin), [EDGE], 'parent keeps the remaining origin')

  // A 2-origin card with BOTH origins hot: C13-A splits both and drops the emptied parent (no plain origin to protect).
  const two = new Map<string, GridRoute[]>([['documents_storage', [LIVE, OTHER].map(o => route(o, 'POST', '/api/files'))]])
  const twoHyps = new Map<string, CodeAuditHypothesis[]>([['documents_storage', [lead('x', LIVE, { assetKey: 'documents_storage' }), lead('y', OTHER, { assetKey: 'documents_storage' })]]])
  assert.equal(splitHighSignalOrigins(two, twoHyps, 8).size, 2)
  assert.equal(two.has('documents_storage'), false)
  // A 2-origin card with 1 hot + 1 plain origin: splits 1 and keeps the plain origin in the parent.
  const twoMixed = new Map<string, GridRoute[]>([['documents_storage', [LIVE, OTHER].map(o => route(o, 'POST', '/api/files'))]])
  const twoMixedHyps = new Map<string, CodeAuditHypothesis[]>([['documents_storage', [lead('x', LIVE, { assetKey: 'documents_storage' })]]])
  assert.equal(splitHighSignalOrigins(twoMixed, twoMixedHyps, 8).size, 1)
  assert.deepEqual(twoMixed.get('documents_storage')!.map(r => r.origin), [OTHER])

  // A 5-origin card with 5 hot origins: capped at MAX_SPLITS_PER_SMALL_CARD.
  const five = Array.from({ length: 5 }, (_, i) => `https://svc${i}.example.test`)
  const fiveRoutes = new Map<string, GridRoute[]>([['compute_deploy', five.map(o => route(o, 'POST', '/api/jobs'))]])
  const fiveHyps = new Map<string, CodeAuditHypothesis[]>([['compute_deploy', five.map((o, i) => lead(`j${i}`, o, { assetKey: 'compute_deploy' }))]])
  assert.equal(splitHighSignalOrigins(fiveRoutes, fiveHyps, 8).size, MAX_SPLITS_PER_SMALL_CARD)

  // Single-origin cards never split.
  const one = new Map<string, GridRoute[]>([['secrets_vault', [route(LIVE, 'POST', '/api/secrets')]]])
  assert.equal(splitHighSignalOrigins(one, new Map([['secrets_vault', [lead('s', LIVE)]]]), 8).size, 0)
})

const asset = (assetId: string, origins: readonly string[], hyps: readonly CodeAuditHypothesis[] = []): CrownJewelAsset => ({
  assetId, category: assetId.replace(/^asset_/, ''), title: assetId, origins, routes: origins.map(o => route(o, 'POST', '/api/x')),
  principals: [], invariants: [], crossServiceSecretFlows: [], ...(hyps.length > 0 ? { codeAuditHypotheses: hyps } : {}), asymmetryCount: 0, score: 1,
})
const cand = (a: CrownJewelAsset, idx: number, extra: Partial<Wave2CandidateInput> = {}): Wave2CandidateInput => ({
  asset: a, idx, score: 0, wave2Slices: 0, scoreAtLastSlice: 0, touchedOrigins: new Set(), authBoundaryResponses: 0, ...extra,
})

test('C11-A Fix 1a/1c: Wave-2 ranking excludes edge buckets and boosts white-box signal density', () => {
  const edge = normalizeEdgeProtectedOrigins([EDGE])
  const bucket = asset('asset_domain_misc', [EDGE])
  const dedicated = asset('asset_financial_ledger_origin_api', [LIVE], [lead('l1', LIVE), lead('l2', LIVE, { leadSignal: 'high_sibling_diff' })])
  const empty = asset('asset_documents_storage', [OTHER])
  const mixed = asset('asset_identity_access', [EDGE, EDGE, LIVE].map(o => o))
  assert.equal(edgeProtectedShare(bucket, edge), 1)
  assert.ok(Math.abs(edgeProtectedShare(mixed, edge) - 2 / 3) < 1e-9)

  const picks = rankWave2Candidates([
    cand(bucket, 0, { score: 9, touchedOrigins: new Set([EDGE]) }), // noisy Wave-1 signal, but only behind the edge wall
    cand(empty, 1), // nothing at all
    cand(dedicated, 2), // zero dynamic signal, strong deterministic white-box density
    cand(mixed, 3, { score: 8, touchedOrigins: new Set([EDGE, LIVE]) }), // edge-dominated but reached a live origin
  ], { edgeProtected: edge, nextActionsByOrigin: new Map(), maxPicks: 4 })
  assert.deepEqual(picks.map(p => p.asset.assetId), ['asset_financial_ledger_origin_api', 'asset_identity_access'])
  assert.equal(picks[0]!.boost, 0 + 3, 'confirmed SCA (WAVE2_BOOST_WEIGHTS.scaConfirmed = 0) + high sibling diff (3)')
  assert.equal(picks[1]!.priority, 8 * WAVE2_EDGE_PENALTY_FACTOR, 'edge-dominated card that reached a live origin is heavily penalized')

  // Next-Action routes and Wave-1 401/201 auth-boundary responses boost; later rounds need new dynamic signal.
  const nextActions = countNextActionsByOrigin([{ origin: `${OTHER}/` }, { origin: OTHER }, { origin: LIVE }])
  assert.equal(nextActions.get(OTHER), 2)
  const actionCard = asset('asset_documents_storage', [OTHER])
  const authCard = asset('asset_compute_deploy', [LIVE])
  const ranked = rankWave2Candidates([cand(authCard, 0, { authBoundaryResponses: 1 }), cand(actionCard, 1)],
    { edgeProtected: new Set(), nextActionsByOrigin: nextActions, maxPicks: 4 })
  assert.deepEqual(ranked.map(p => [p.asset.assetId, p.boost]), [['asset_documents_storage', 4], ['asset_compute_deploy', 3]])
  assert.equal(rankWave2Candidates([cand(actionCard, 0, { wave2Slices: 1, score: 0 })], { edgeProtected: new Set(), nextActionsByOrigin: nextActions, maxPicks: 4 }).length, 0,
    'a continued card needs NEW dynamic signal for another round (static boost alone never loops)')

  // Live seam: only approved edge_protected quarantine verdicts are forwarded.
  assert.deepEqual(v9EdgeProtectedOrigins([
    { origin: `${EDGE}/`, source: 'phase0_edge_protected', detail: '401 wall', reason: 'edge_protected' },
    { origin: LIVE, source: 'phase0_dead_host', detail: 'timeout', reason: 'unreachable' },
    { origin: 'https://unapproved.example.test', source: 'telemetry_401_wall', detail: '401', reason: 'edge_protected' },
  ], [EDGE, LIVE]), [EDGE])
})

test('C11-A Fix 1: engine Wave 2 skips an edge-protected card and continues the live white-box card', async () => {
  const startedAt = 1_700_000_000_000
  let nowMs = startedAt
  const principals: GridPrincipal[] = [{ id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]
  const continued: string[] = []
  const turnDriver: Option7TurnDriver = async (req): Promise<readonly InvestigatorAction[]> => {
    nowMs += 1_000
    const isContinuation = req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))
    if (isContinuation) { if (req.turn === 1) continued.push(req.asset.assetId); return [{ tool: 'complete', summary: 'slice done' }] }
    const onEdge = req.asset.origins.includes(EDGE)
    if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin: onEdge ? EDGE : LIVE, method: 'POST', path: onEdge ? '/v1/payouts/p1/approve' : '/api/users/u1/role', body: '{}' }]
    return [{ tool: 'complete', summary: 'wave-1 done' }]
  }
  const run = (edgeProtectedOrigins?: readonly string[]) => runOption7V9Engine({
    runId: 'run_c11_wave2', allowedOrigins: [EDGE, LIVE], principals, assetConcurrency: 1, maxTurnsPerBranch: 24,
    routes: [route(EDGE, 'POST', '/v1/payouts/:id/approve'), route(LIVE, 'POST', '/api/users/:id/role')],
    codeAuditHypotheses: [{ id: 'wb1', origin: LIVE, method: 'POST', pathTemplate: '/api/users/:id/role', assetKey: 'identity_access', priority: 90, summary: 'role update guard gap', leadSignal: 'high_sibling_diff' }],
    now: () => nowMs, deadlineMs: startedAt + 30 * 60_000, runStartedAtMs: startedAt,
    transport: async req => ({ status: req.origin === EDGE ? 200 : 401, exchangeId: `x_${req.method}_${req.path}`, bodyText: '{}' }),
    verifier: async () => ({ verified: false, reason: 'no differential' }),
    turnDriver, ...(edgeProtectedOrigins ? { edgeProtectedOrigins } : {}),
  })
  continued.length = 0
  const baseline = await run()
  assert.ok(continued.includes('asset_financial_ledger'), `baseline continues the 2xx-mutation edge card: ${continued.join(', ')} / ${baseline.notes.filter(n => n.startsWith('wave-2')).join(' | ')}`)
  continued.length = 0
  const guarded = await run([EDGE])
  assert.ok(!continued.includes('asset_financial_ledger'), `edge-protected card must not receive Wave-2 turns: ${continued.join(', ')}`)
  assert.ok(continued.includes('asset_identity_access'), `live white-box card gets the Wave-2 slot: ${guarded.notes.filter(n => n.startsWith('wave-2')).join(' | ')}`)
  assert.ok(guarded.notes.some(n => n.startsWith('wave-2 round 1') && n.includes('+wb')), 'wave-2 note records the white-box boost')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 2: Next.js App Router route groups / parallel slots
// ---------------------------------------------------------------------------------------------------------------

test('C11-A Fix 2: App Router route groups and parallel slots are stripped (basePath preserved, other literals untouched)', () => {
  assert.equal(isNextAppRouterUrlLessSegment('(backend)'), true)
  assert.equal(isNextAppRouterUrlLessSegment('@modal'), true)
  assert.equal(isNextAppRouterUrlLessSegment('(.)photo'), false, 'intercepting markers are not pure groups')
  assert.equal(isNextAppRouterUrlLessSegment('[slug]'), false)
  assert.deepEqual(stripNextAppRouterUrlLessSegments(['(auth)', '@modal', 'api', '[...slug]']), ['api', '[...slug]'])
  assert.equal(stripNextAppRouterUrlLessPath('/(marketing)/@slot/api/graphql'), '/api/graphql')
  assert.equal(applyBasePath('/portal', `/${stripNextAppRouterUrlLessPath('(backend)/api/graphql')}`), '/portal/api/graphql')

  const graph = extractProgramGraph({ files: [
    { path: 'apps/portal/src/app/(backend)/api/graphql/route.ts', content: 'export async function POST(req: Request) { return Response.json({}) }\n' },
    { path: 'apps/portal/src/app/(app)/@modal/api/items/[id]/route.ts', content: 'export async function GET(req: Request) { return Response.json({}) }\n' },
    { path: 'apps/portal/src/app/api/docs/[...slug]/route.ts', content: 'export async function GET(req: Request) { return Response.json({}) }\n' },
  ] })
  const paths = graph.routes.map(r => `${r.method} ${r.path}`).sort()
  assert.ok(paths.includes('POST /api/graphql'), paths.join(', '))
  assert.ok(paths.includes('GET /api/items/:id'), paths.join(', '))
  assert.ok(paths.includes('GET /api/docs/:slug'), paths.join(', '))
  assert.ok(!paths.some(p => p.includes('(') || p.includes('@')), paths.join(', '))

  assert.equal(normalizeReconRoute('src/app/(shop)/@cart/checkout/[id]/route.ts'.replace(/\/route\.ts$/, '')), '/checkout/:id')
  assert.equal(normalizeReconRoute('/users/@me'), '/users/@me', 'a non-App-Router literal `@me` segment is a real URL segment')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 3: per-item tolerant salvage of submit_whitebox_hypotheses
// ---------------------------------------------------------------------------------------------------------------

const goodItem = { title: 'Role update skips ownership check', routes: ['POST /api/users/:id/role'], priority: 90, assetKey: 'identity_access' }

test('C11-A Fix 3a: stringified, wrapped, and single-object hypotheses payloads are unwrapped', () => {
  const stringified = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify([goodItem]) } as unknown as InvestigatorAction])
  assert.equal(stringified.source, 'tool_call'); assert.equal(stringified.items.length, 1)
  const doubleEncoded = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify(JSON.stringify({ items: [goodItem, goodItem] })) } as unknown as InvestigatorAction])
  assert.equal(doubleEncoded.items.length, 2)
  const nested = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: { items: [goodItem] } } as unknown as InvestigatorAction])
  assert.equal(nested.source, 'tool_call'); assert.equal(nested.items.length, 1)
  const single = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: goodItem } as unknown as InvestigatorAction])
  assert.equal(single.items.length, 1)
  assert.equal(coerceHypothesisList({ dossiers: { results: [goodItem] } })?.length, 1)
  assert.equal(coerceHypothesisList('not json at all'), null)
  // Truncated text still falls through to the truncation recovery (both complete objects kept).
  const truncated = extractHypothesesFromActions([{ tool: 'submit_whitebox_hypotheses', hypotheses: `[${JSON.stringify(goodItem)},${JSON.stringify(goodItem)},{"title":"cut` } as unknown as InvestigatorAction])
  assert.equal(truncated.source, 'recovered_truncated_json'); assert.equal(truncated.items.length, 2)
})

test('C11-A Fix 3b: each item is normalized independently and malformed items are only counted', () => {
  const fixed = salvageHypothesisItem({
    summary: '  Tenant export lacks scoping  ', routes: 'GET /api/exports/:id', steps: '["control","variant"]', sourceFiles: [{ file: 'src/export.ts', line: 12 }],
    relatedFiles: 7, priority: '85', evidenceSource: 'LLM-Audit', authState: 'Cross Tenant', assetKey: ['bad'],
  })!
  assert.equal(fixed.title, 'Tenant export lacks scoping')
  assert.deepEqual(fixed.routes, ['GET /api/exports/:id'])
  assert.deepEqual(fixed.steps, ['control', 'variant'])
  assert.deepEqual(fixed.sourceFiles, ['src/export.ts:12'])
  assert.equal(fixed.relatedFiles, undefined, 'wrong-typed optional field dropped, not the whole item')
  assert.equal(fixed.priority, 85)
  assert.equal(fixed.evidenceSource, 'llm_audit'); assert.equal(fixed.authState, 'cross_tenant')
  assert.equal(fixed.assetKey, undefined)
  assert.equal(salvageHypothesisItem(JSON.stringify(goodItem))?.title, goodItem.title, 'a JSON-stringified item is parsed')
  const { items, dropped } = salvageHypothesisItems([goodItem, 42, null, { routes: ['GET /x'] }, 'garbage', { name: 'Fallback title' }])
  assert.equal(items.length, 2); assert.equal(dropped, 4)
})

test('C11-A Fix 3b/3c: a partially malformed shard keeps valid items, and deterministic leads survive a failed shard', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c11-salvage-'))
  const put = (rel: string, content: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), content, 'utf8') }
  try {
    for (const id of ['web', 'api']) put(`apps/${id}/src/index.ts`, 'export function handler(req: any) { return req.body }\n')
    const units: AppAuditUnit[] = [{ appId: 'web', relRoot: 'apps/web', name: 'web' }, { appId: 'api', relRoot: 'apps/api', name: 'api' }]
    const guardAnomalies: GuardAnomalySummary[] = [{ appId: 'api', kind: 'missing_gateway_vs_siblings', severity: 'high', method: 'POST', path: '/internal/jobs', file: 'apps/api/src/index.ts', line: 1, missingGuards: ['gatewayGuard'] }]
    const scaLeads: ScaLeadSummary[] = [{ appId: 'api', packageName: 'synthetic-cms', version: '1.0.0', severity: 'high', matchKind: 'confirmed_config_match', file: 'apps/api/src/index.ts', summary: 'Synthetic advisory surface enabled by config' }]
    const turnDriver: Option7TurnDriver = async req => {
      if (req.branchId.includes('_api')) return [{ tool: 'complete', summary: 'prose only, no JSON' }]
      return [{ tool: 'submit_whitebox_hypotheses', hypotheses: JSON.stringify([
        { title: 'Web form action trusts client role', routes: 'POST /api/profile', priority: '88', authState: 'USER' },
        { routes: ['GET /x'] }, 'not-an-object',
        { title: 'Web export missing owner filter', routes: ['GET /api/exports/:id'], sourceFiles: 'apps/web/src/index.ts:1' },
      ]) } as unknown as InvestigatorAction]
    }
    const res = await runShardedAppAudit({ repoDir: root, appUnits: units, guardAnomalies, scaLeads, allowedOrigins: [LIVE], allowedPersonas: ['member_a'], turnDriver, env: {}, maxFollowUpTurns: 0 })
    const web = res.shardResults.find(r => r.appId === 'web')!
    assert.equal(web.status, 'ok'); assert.equal(web.hypothesesCount, 2); assert.equal(web.droppedItems, 2)
    assert.equal(res.droppedItems, 2)
    assert.ok(res.hypotheses.some(h => h.summary.startsWith('Web form action') && h.routeOrAction === 'POST /api/profile' && h.authState === 'user' && h.priority === 88))
    assert.equal(res.shardResults.find(r => r.appId === 'api')!.status, 'parse_error')
    assert.ok(res.hypotheses.some(h => h.appId === 'api' && h.evidenceSource === 'sibling_diff'), 'sibling_diff lead retained despite the failed shard')
    assert.ok(res.hypotheses.some(h => h.appId === 'api' && h.evidenceSource === 'sca_config'), 'sca_config lead retained despite the failed shard')
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 4: actionable sentinel hint + Next-Action 500 circuit exclusion
// ---------------------------------------------------------------------------------------------------------------

test('C11-A Fix 4a: anon Authorization denials name the exact synthetic sentinel; the whitelist is unchanged', () => {
  const sentinel = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
  const anonDenied = validateCallerHeaders({ Authorization: 'Bearer some-real-looking-token-value' }, { allowSyntheticInvalidProbe: true })
  assert.equal(anonDenied.ok, false)
  assert.ok(!anonDenied.ok && anonDenied.reason.includes(`"Authorization: ${sentinel}"`), 'anon denial carries the exact allowed sentinel')
  const personaDenied = validateCallerHeaders({ Authorization: 'Bearer some-real-looking-token-value' }, { allowSyntheticInvalidProbe: false })
  assert.ok(!personaDenied.ok && !personaDenied.reason.includes(SYNTHETIC_INVALID_BEARER_SENTINEL), 'persona arms never get the sentinel hint')
  assert.equal(validateCallerHeaders({ Authorization: sentinel }, { allowSyntheticInvalidProbe: true }).ok, true, 'exact sentinel still admitted on anon')
  assert.equal(validateCallerHeaders({ Authorization: sentinel }, { allowSyntheticInvalidProbe: false }).ok, false, 'sentinel still denied on persona arms')

  const anonHint = renderPolicyRecovery({ reason: 'header_auth_direct', origin: LIVE, principalId: 'anon', header: 'Authorization' }).hint
  assert.match(anonHint, /NEVER pass Authorization\/Proxy-Authorization in headers/)
  assert.ok(anonHint.includes(`"Authorization: ${sentinel}"`))
  assert.ok(!renderPolicyRecovery({ reason: 'header_auth_direct', origin: LIVE, principalId: 'member_a', header: 'Authorization' }).hint.includes(SYNTHETIC_INVALID_BEARER_SENTINEL))

  // Probing guidance stays scoped: only header-presence / missing-gateway auth-guard dossiers name the sentinel (C8 invariant).
  const promptAsset: CrownJewelAsset = { assetId: 'asset_x', category: 'identity_access', title: 't', origins: [LIVE], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 }
  const guardPrompt = renderAssetOwnerSystemPrompt({ asset: promptAsset, principals: [], allowedOrigins: [LIVE], hasSourceTools: true, codeAuditHypotheses: [
    { id: 'h_gw', origin: LIVE, method: 'POST', pathTemplate: '/v1/tools/fetch', summary: 'checks header presence only', evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only', authState: 'anon' },
  ] } as unknown as Parameters<typeof renderAssetOwnerSystemPrompt>[0])
  assert.ok(guardPrompt.includes(`Authorization: ${sentinel}`))
  const ordinaryPrompt = renderAssetOwnerSystemPrompt({ asset: promptAsset, principals: [], allowedOrigins: [LIVE], hasSourceTools: true, codeAuditHypotheses: [
    { id: 'h_ord', origin: LIVE, method: 'GET', pathTemplate: '/v1/reports', summary: 'cross-tenant read', evidenceSource: 'llm_audit', authState: 'user' },
  ] } as unknown as Parameters<typeof renderAssetOwnerSystemPrompt>[0])
  assert.ok(!ordinaryPrompt.includes(SYNTHETIC_INVALID_BEARER_SENTINEL))
})

async function startStatusServer(): Promise<{ origin: string; close: () => Promise<void> }> {
  const server: Server = createServer((req, res) => {
    const status = Number((req.url ?? '').split('/').pop()) || 200
    req.resume(); req.on('end', () => { res.writeHead(status, { 'content-type': 'application/json' }); res.end('{}') })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, close: () => new Promise<void>(resolve => server.close(() => resolve())) }
}

test('C11-A Fix 4b: POST + Next-Action HTTP 500s never trip circuit_open; 502s and regular 500s still do', async t => {
  assert.equal(isServerActionPost('post', { 'next-action': 'a'.repeat(40) }), true)
  assert.equal(isServerActionPost('POST', { 'Next-Action': '  ' }), false)
  assert.equal(isServerActionPost('GET', { 'Next-Action': 'abc' }), false)
  assert.equal(isServerActionApplicationError(500, true), true)
  assert.equal(isServerActionApplicationError(502, true), false)
  assert.equal(isServerActionApplicationError(500, false), false)

  const fixture = await startStatusServer()
  t.after(() => fixture.close())
  const broker = new RequestBroker({ admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }), circuit5xxThreshold: 2, circuitBackoffBaseMs: 250 })
  t.after(() => broker.closeTransport())
  const opened: string[] = []
  const grant: Grant = {
    origin: fixture.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 50, canRead: c => c === fixture.origin,
    isStateChangeApproved: () => true, audit: (outcome: string) => { if (outcome === 'circuit_open') opened.push(outcome) },
  } as Grant
  const signal = AbortSignal.timeout(10_000)
  const actionHeaders = { 'Next-Action': 'a'.repeat(40), 'Content-Type': 'text/plain;charset=UTF-8' }

  for (let i = 0; i < 4; i += 1) {
    const res = await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/page/500', headers: actionHeaders, body: '[]' }, grant, signal)
    assert.equal(res.status, 500)
  }
  assert.equal(opened.length, 0, 'Server Action exceptions never count toward circuit_open')
  assert.equal(broker.isCircuitOpen(fixture.origin), false)

  // Regular 500s (no Next-Action) still open the route breaker.
  await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/plain/500', body: '{}' }, grant, signal)
  await assert.rejects(() => broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/plain/500', body: '{}' }, grant, signal), (err: unknown) => err instanceof BrokerCircuitOpen)
  assert.equal(opened.length, 1)

  // 502s still open the origin breaker even when the request carries Next-Action.
  await broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/gw/502', headers: actionHeaders, body: '[]' }, grant, signal)
  await assert.rejects(() => broker.executeHttp({ origin: fixture.origin, method: 'POST', pathAndQuery: '/gw/502', headers: actionHeaders, body: '[]' }, grant, signal), (err: unknown) => err instanceof BrokerCircuitOpen)
  assert.equal(broker.isCircuitOpen(fixture.origin), true)
})
