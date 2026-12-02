/**
 * CA-W1: multi-repo origin routing, example-env precedence, two-pass bipartite sibling binding, high-signal card split,
 * Wave-2 priority for corroborated / header-presence leads, SCA metadata backfill, and `scaResults` from the WB pipeline.
 *
 * Hermetic: synthetic `<owner>/<repo>` workspaces under a tmp dir, scripted turn drivers, mocked `trivy` runner (argv only).
 * Every host is a reserved `.test` name; no probe strings.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { isHighSignalHypothesis, splitHighSignalOrigins } from '../src/server/v9/asset-origin-split.ts'
import { backfillScaLeadMetadata, correlateRepoOrigins, detectRepoLayout, discriminatingOrigin } from '../src/server/v9/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/v9/option7-coordinator.ts'
import type { GridRoute } from '../src/server/v9/proxy-grid.ts'
import type { TrivyRunner } from '../src/server/v9/sca-lockfile-scanner.ts'
import { rankWave2Candidates, wave2BoostOf, wave2WhiteboxSignal, type Wave2CandidateInput } from '../src/server/v9/wave2-priority.ts'
import {
  discoverAppAuditUnits, promoteDeterministicHypotheses, runShardedAppAudit, type AppAuditUnit, type CodeGuidedHypothesis,
} from '../src/server/v9/whitebox-app-auditor.ts'
import { bindHypothesisOrigins, runWhiteBoxPipeline } from '../src/server/v9/whitebox-pipeline.ts'

const UP_IMAGE = 'https://upload-image.acme.test', UP_LOGS = 'https://upload-logs.acme.test'
const BILLING = 'https://billing.acme.test', MAIL = 'https://mail.acme.test', APP = 'https://app.acme.test'
const ORIGINS = [APP, BILLING, MAIL, UP_IMAGE, UP_LOGS]
const OWNER = 'acme'
const PLANNER_TOOL = 'submit_whitebox_hypotheses'
const SYNTHETIC_ADVISORY = 'GHSA-0000-0000-00ca'

const put = (root: string, rel: string, content: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
const lines = (...xs: string[]): string => `${xs.join('\n')}\n`

/** Express repo with three guarded sibling routes and one route that lost the guard (=> high sibling-guard anomaly). */
function expressRepo(root: string, repo: string, prefix: string): void {
  const base = `${OWNER}/${repo}`
  put(root, `${base}/package.json`, json({ name: repo, private: true, dependencies: { express: '4.21.2' } }))
  put(root, `${base}/src/middleware/requireAuth.ts`, lines(
    `export function requireAuth(req: any, res: any, next: any) { if (!req.user) return res.status(401).end(); next() }`,
  ))
  put(root, `${base}/src/db.ts`, lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
  put(root, `${base}/src/server.ts`, lines(
    `import express from 'express'`,
    `import { requireAuth } from './middleware/requireAuth'`,
    `import { db } from './db'`,
    `const app = express()`,
    `const router = express.Router()`,
    `router.get('/${prefix}/items', requireAuth, async (req: any, res: any) => res.json(await db.item.findMany({ where: { owner: req.user.id } })))`,
    `router.post('/${prefix}/items', requireAuth, async (req: any, res: any) => res.json(await db.item.create({ data: req.body })))`,
    `router.delete('/${prefix}/items/:id', requireAuth, async (req: any, res: any) => res.json(await db.item.delete({ where: { id: req.params.id } })))`,
    `router.get('/${prefix}/items/export', async (_req: any, res: any) => res.json(await db.item.findMany()))`,
    `app.use('/api', router)`,
    `app.listen(3000)`,
  ))
}

/**
 * Five sibling repos: `acme-image-uploader` (strong subdomain binding), `acme-chat-uploader` (shares only the `upload` stem
 * with BOTH upload-* origins), `acme-billing`, `acme-mail`, and `acme-zeta-worker` (no discriminating signal at all).
 * `acme-image-uploader/.env.template` names an UPSTREAM in-scope service URL.
 */
function buildWorkspace(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w1-'))
  expressRepo(root, 'acme-image-uploader', 'images')
  expressRepo(root, 'acme-chat-uploader', 'logs')
  expressRepo(root, 'acme-billing', 'invoices')
  expressRepo(root, 'acme-mail', 'messages')
  expressRepo(root, 'acme-zeta-worker', 'jobs')
  put(root, `${OWNER}/acme-image-uploader/.env.template`, lines('UPSTREAM_APP_URL=https://app.acme.test', 'UPLOAD_PORT=8080'))
  put(root, `${OWNER}/acme-image-uploader/package-lock.json`, json({
    name: 'acme-image-uploader', lockfileVersion: 3,
    packages: { '': { name: 'acme-image-uploader' }, 'node_modules/express': { version: '4.21.2' } },
  }))
  return root
}

const silentPlanner = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
  req.toolNames.includes(PLANNER_TOOL) ? [{ tool: PLANNER_TOOL, hypotheses: [] } as unknown as InvestigatorAction] : [{ tool: 'complete', summary: 'ok' } as InvestigatorAction]

const syntheticTrivy: TrivyRunner = async () => ({
  ok: true,
  stdout: JSON.stringify({
    SchemaVersion: 2,
    Results: [{
      Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm',
      Vulnerabilities: [{ VulnerabilityID: SYNTHETIC_ADVISORY, PkgName: 'express', InstalledVersion: '4.21.2', FixedVersion: '4.21.3', Severity: 'HIGH', Title: 'Synthetic routing advisory' }],
    }],
  }),
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 3: two-pass bipartite repo -> origin binding
// ---------------------------------------------------------------------------------------------------------------

test('CA-W1 two-pass binding: strong sibling locks its origin; the weak-stem sibling binds the remaining unclaimed origin', () => {
  const root = buildWorkspace()
  try {
    const layout = detectRepoLayout(root)
    assert.equal(layout.kind, 'repo_parent')
    const bindings = new Map(correlateRepoOrigins({ rootDir: root, layout, allowedOrigins: ORIGINS }).map(b => [b.repoKey, b] as const))
    const image = bindings.get('acme-image-uploader'), chat = bindings.get('acme-chat-uploader')
    assert.deepEqual(image?.origins, [UP_IMAGE], 'exact `image` token + `upload` stem => strong pass-1 lock')
    assert.ok(image!.score >= 4)
    assert.deepEqual(chat?.origins, [UP_LOGS], 'stem-only sibling binds the unclaimed upload-* origin, never the claimed one')
    assert.equal(chat!.score, 2)
    assert.deepEqual(bindings.get('acme-billing')?.origins, [BILLING])
    assert.deepEqual(bindings.get('acme-mail')?.origins, [MAIL])
    assert.equal(bindings.has('acme-zeta-worker'), false, 'no signal => unbound')
    assert.equal(bindings.get('acme-image-uploader')!.origins.includes(APP), false, 'upstream .env.template URL never wins the binding')
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('CA-W1 two-pass binding: a weak multi-origin tie with nothing claimed stays unbound (no alphabetical pick)', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w1-tie-'))
  try {
    for (const [repo, prefix] of [['acme-chat-uploader', 'logs'], ['acme-billing', 'invoices'], ['acme-mail', 'messages'], ['acme-zeta-worker', 'jobs']] as const) expressRepo(root, repo, prefix)
    const bindings = correlateRepoOrigins({ rootDir: root, layout: detectRepoLayout(root), allowedOrigins: ORIGINS })
    assert.equal(bindings.some(b => b.repoKey === 'acme-chat-uploader'), false, 'upload stem ties across both upload-* origins')
    assert.deepEqual(bindings.find(b => b.repoKey === 'acme-billing')?.origins, [BILLING])
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('CA-W1 two-pass binding: supplied static route paths + one Phase-0 route hit break a weak tie', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w1-routes-'))
  try {
    for (const [repo, prefix] of [['acme-chat-uploader', 'logs'], ['acme-billing', 'invoices'], ['acme-mail', 'messages'], ['acme-zeta-worker', 'jobs']] as const) expressRepo(root, repo, prefix)
    const bindings = correlateRepoOrigins({
      rootDir: root, layout: detectRepoLayout(root), allowedOrigins: ORIGINS,
      repoRoutePaths: new Map([['acme-chat-uploader', ['/api/logs/items']]]),
      liveRoutes: [{ origin: UP_LOGS, pathTemplate: '/api/logs/items' }, { origin: UP_IMAGE, pathTemplate: '/robots.txt' }],
    })
    assert.deepEqual(bindings.find(b => b.repoKey === 'acme-chat-uploader')?.origins, [UP_LOGS])
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 2 + 3 end to end: `.env.template` upstream URL vs repo binding, unbound units never stamped, scaResults returned
// ---------------------------------------------------------------------------------------------------------------

test('CA-W1 pipeline: repo binding beats the .env.template upstream URL, siblings route generically, unbound leads stay unbound, scaResults returned', async () => {
  const root = buildWorkspace()
  try {
    const res = await runWhiteBoxPipeline({
      repoDir: root, allowedOrigins: ORIGINS, allowedPersonas: ['member_a'], turnDriver: silentPlanner, trivyRunner: syntheticTrivy,
    })
    const diffFor = (repo: string) => res.hypotheses.find(h => h.evidenceSource === 'sibling_diff' && (h.appId ?? '').startsWith(repo))
    const image = diffFor('acme-image-uploader'), chat = diffFor('acme-chat-uploader'), zeta = diffFor('acme-zeta-worker')
    assert.ok(image && chat && zeta, `sibling_diff leads: ${res.hypotheses.map(h => `${h.appId}:${h.evidenceSource}`).join(', ')}`)
    assert.equal(image.origin, UP_IMAGE, '.env.template upstream URL never overrides the repo subdomain binding')
    assert.equal(chat.origin, UP_LOGS, 'two-pass bipartite binding routes the stem-only sibling to the unclaimed origin')
    assert.equal(zeta.origin, undefined, 'undiscriminated unit is never stamped with alphabetical origins[0]')
    assert.equal(diffFor('acme-billing')?.origin, BILLING)

    assert.ok(Array.isArray(res.scaResults) && res.scaResults.length >= 1, 'raw SCA correlation results are returned')
    const imageSca = res.scaResults.find(r => r.scan.vulnerabilities.some((v: { readonly packageName: string }) => v.packageName === 'express'))
    assert.ok(imageSca, 'trivy-backed SCA result carries the lockfile advisory for host-side corroboration')
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('CA-W1 discoverAppAuditUnits: repo binding > example-env origin; env origin is only a weak fallback', () => {
  const units: AppAuditUnit[] = [
    { appId: 'acme-image-uploader', relRoot: 'acme/acme-image-uploader', name: 'acme-image-uploader', envOrigins: [APP] },
    { appId: 'acme-zeta-worker', relRoot: 'acme/acme-zeta-worker', name: 'acme-zeta-worker', envOrigins: [MAIL] },
  ]
  const bindings = [{ repoKey: 'acme-image-uploader', relRoot: 'acme/acme-image-uploader', origins: [UP_IMAGE], score: 9, signals: ['subdomain:upload-image'] }]
  const out = new Map(discoverAppAuditUnits({ repoDir: tmpdir(), allowedOrigins: ORIGINS, appUnits: units, bindings }).map(u => [u.appId, u] as const))
  assert.deepEqual(out.get('acme-image-uploader')?.origins, [UP_IMAGE])
  assert.deepEqual(out.get('acme-zeta-worker')?.origins, [MAIL], 'no binding / name match => env-template origin as last explicit hint')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 3: no alphabetical origins[0] stamping (promotion, shard normalization, bindHypothesisOrigins)
// ---------------------------------------------------------------------------------------------------------------

test('CA-W1 discriminatingOrigin + promotion: undiscriminated units never stamp origins[0]', () => {
  assert.equal(discriminatingOrigin(ORIGINS, ORIGINS), undefined)
  assert.equal(discriminatingOrigin([UP_LOGS], ORIGINS), UP_LOGS)
  assert.equal(discriminatingOrigin(undefined, [BILLING]), BILLING)
  const units: AppAuditUnit[] = [
    { appId: 'acme-zeta-worker', relRoot: 'acme/acme-zeta-worker', origins: ORIGINS },
    { appId: 'acme-chat-uploader', relRoot: 'acme/acme-chat-uploader', origins: [UP_LOGS] },
  ]
  const anomaly = (appId: string) => ({ appId, kind: 'missing_auth_vs_siblings', severity: 'high' as const, method: 'GET', path: '/api/x/export', file: `acme/${appId}/src/server.ts`, missingGuards: ['requireAuth'] })
  const promoted = promoteDeterministicHypotheses({ units, guardAnomalies: [anomaly('acme-zeta-worker'), anomaly('acme-chat-uploader')], allowedOrigins: ORIGINS })
  assert.equal(promoted.find(h => h.appId === 'acme-zeta-worker')?.origin, undefined)
  assert.equal(promoted.find(h => h.appId === 'acme-chat-uploader')?.origin, UP_LOGS)
})

test('CA-W1 bindHypothesisOrigins: a positional origins[0] stamp on an undiscriminated unit is dropped, not trusted', () => {
  const units: AppAuditUnit[] = [{ appId: 'acme-zeta-worker', relRoot: 'acme/acme-zeta-worker', name: 'acme-zeta-worker', origins: ORIGINS }]
  const hyps: CodeGuidedHypothesis[] = [
    { id: 'stamped', appId: 'acme-zeta-worker', origin: ORIGINS[0], method: 'GET', pathTemplate: '/api/jobs', summary: 's', evidenceSource: 'llm_audit' },
    { id: 'chosen', appId: 'acme-zeta-worker', origin: MAIL, method: 'GET', pathTemplate: '/api/jobs', summary: 's', evidenceSource: 'llm_audit' },
  ]
  const out = new Map(bindHypothesisOrigins(hyps, units, ORIGINS).map(h => [h.id, h] as const))
  assert.equal(out.get('stamped')!.origin, undefined)
  assert.equal('origin' in out.get('stamped')!, false)
  assert.equal(out.get('chosen')!.origin, MAIL, 'a non-positional in-scope origin is kept')
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 5: SCA metadata in shard prompts + backfill from the unit's SCA leads
// ---------------------------------------------------------------------------------------------------------------

test('CA-W1 SCA backfill: packageName/advisoryId filled from the unit SCA leads only when unambiguous', () => {
  const leads = [
    { packageName: 'express', advisoryId: SYNTHETIC_ADVISORY, file: 'acme/a/package-lock.json' },
    { packageName: 'multer', advisoryId: 'GHSA-0000-0000-00cb', file: 'acme/a/src/upload.ts' },
  ]
  const base = { id: 'h', summary: 'Routing advisory reachable', evidenceSource: 'sca_config' as const }
  const [byText, byFile, ambiguous, llm] = backfillScaLeadMetadata<CodeGuidedHypothesis>([
    { ...base, detail: 'express router config enables the affected path' },
    { ...base, file: 'acme/a/src/upload.ts' },
    { ...base },
    { ...base, evidenceSource: 'llm_audit', summary: 'express' },
  ], leads)
  assert.equal(byText!.packageName, 'express'); assert.equal(byText!.advisoryId, SYNTHETIC_ADVISORY)
  assert.equal(byFile!.packageName, 'multer'); assert.equal(byFile!.advisoryId, 'GHSA-0000-0000-00cb')
  assert.equal(ambiguous!.packageName, undefined, 'two leads, no narrowing signal => nothing guessed')
  assert.equal(llm!.packageName, undefined, 'non-sca_config leads untouched')
  const [solo] = backfillScaLeadMetadata<CodeGuidedHypothesis>([{ ...base }], [leads[0]!])
  assert.equal(solo!.packageName, 'express', 'sole unit lead backfills')
})

test('CA-W1 sharded auditor: prompt asks for packageName/advisoryId and sca_config items are backfilled after parsing', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w1-shard-'))
  try {
    put(root, 'package.json', json({ name: 'svc', dependencies: { express: '4.21.2' } }))
    put(root, 'src/server.ts', lines(`import express from 'express'`, `const app = express()`, `app.get('/api/items', (_q: any, r: any) => r.json([]))`, `app.listen(3000)`))
    const prompts: string[] = []
    const res = await runShardedAppAudit({
      repoDir: root, allowedOrigins: [APP], allowedPersonas: ['member_a'],
      appUnits: [{ appId: 'svc', relRoot: '', name: 'svc', origins: [APP] }],
      scaLeads: [{ appId: 'svc', packageName: 'express', version: '4.21.2', advisoryId: SYNTHETIC_ADVISORY, severity: 'high', matchKind: 'config_heuristic', file: 'package.json', summary: 'Synthetic routing advisory' }],
      turnDriver: async req => {
        prompts.push(req.messages.map(m => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content))).join('\n'))
        return [{ tool: PLANNER_TOOL, hypotheses: [{ title: 'Router advisory reachable', routes: ['GET /api/items'], sourceFiles: ['package.json:1'], evidenceSource: 'sca_config', priority: 90 }] } as unknown as InvestigatorAction]
      },
    })
    assert.ok(prompts.some(p => p.includes('packageName and advisoryId')), 'shard prompt requests exact verify_corroborated args')
    const sca = res.hypotheses.find(h => h.evidenceSource === 'sca_config' && h.summary.includes('Router advisory'))
    assert.ok(sca, res.hypotheses.map(h => h.summary).join(' | '))
    assert.equal(sca.packageName, 'express'); assert.equal(sca.advisoryId, SYNTHETIC_ADVISORY)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---------------------------------------------------------------------------------------------------------------
// Fix 4: high-signal card split + Wave-2 priority for corroborated / header-presence leads on 0-route origins
// ---------------------------------------------------------------------------------------------------------------

const gridRoute = (origin: string, method: string, path: string): GridRoute => ({
  routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const hyp = (id: string, origin: string, extra: Record<string, unknown> = {}): CodeAuditHypothesis => ({
  id, origin, method: 'POST', pathTemplate: '/api/x', assetKey: 'documents_storage', category: 'documents_storage', priority: 80, summary: id, ...extra,
} as CodeAuditHypothesis)

const signedUrl = (origin: string) => hyp('signed', origin, { sinkKind: 'signed_url_upload' })
const xff = (origin: string) => hyp('xff', origin, { sinkKind: 'rate_limit', authCheck: 'limiter keyed on client_ip_forwarded_for' })
const headerOnly = (origin: string) => hyp('hdr', origin, { anomalyKind: 'missing_gateway_vs_siblings', evidenceSource: 'sibling_diff' })
const plain = (origin: string) => hyp('plain', origin)

test('CA-W1 isHighSignalHypothesis: corroborated + header-presence leads are high signal; plain LLM leads are not', () => {
  assert.equal(isHighSignalHypothesis(signedUrl(UP_IMAGE)), true)
  assert.equal(isHighSignalHypothesis(xff(UP_IMAGE)), true)
  assert.equal(isHighSignalHypothesis(headerOnly(UP_IMAGE)), true)
  assert.equal(isHighSignalHypothesis(hyp('ap', UP_IMAGE, { authStrength: 'header_presence_only' })), true)
  assert.equal(isHighSignalHypothesis(plain(UP_IMAGE)), false)
  assert.equal(isHighSignalHypothesis(hyp('llm_sca', UP_IMAGE, { evidenceSource: 'sca_config' })), false, 'unconfirmed LLM SCA guesses do not earn a card')
})

test('CA-W1 split: origins whose Phase-0 saw 0-1 routes still earn dedicated cards for corroborated / header-presence leads', () => {
  const routesByCategory = new Map<string, GridRoute[]>([['documents_storage', [
    gridRoute(APP, 'GET', '/api/files'), gridRoute(APP, 'POST', '/api/files'), gridRoute(APP, 'GET', '/api/files/:id'),
    gridRoute(UP_LOGS, 'GET', '/robots.txt'),
  ]]])
  const hypothesesByCategory = new Map<string, CodeAuditHypothesis[]>([['documents_storage', [signedUrl(UP_IMAGE), headerOnly(UP_LOGS), plain(APP)]]])
  const dedicated = splitHighSignalOrigins(routesByCategory, hypothesesByCategory, 4)
  const byOrigin = new Map([...dedicated].map(([cat, v]) => [v.origin, cat] as const))
  assert.ok(byOrigin.has(UP_IMAGE), 'zero-route origin with a signed-URL lead gets its own card')
  assert.ok(byOrigin.has(UP_LOGS), '404/robots-only origin with a missing-gateway lead gets its own card')
  assert.equal(byOrigin.has(APP), false, 'plain origin keeps category coverage')
  assert.deepEqual(hypothesesByCategory.get(byOrigin.get(UP_IMAGE)!)!.map(h => h.id), ['signed'])
  assert.deepEqual(routesByCategory.get(byOrigin.get(UP_LOGS)!)!.map(r => r.pathTemplate), ['/robots.txt'])
})

const card = (assetId: string, origins: readonly string[], hyps: readonly CodeAuditHypothesis[]): CrownJewelAsset => ({
  assetId, category: assetId, title: assetId, origins, routes: [], principals: [], invariants: [], crossServiceSecretFlows: [],
  codeAuditHypotheses: hyps, asymmetryCount: 0, score: 0,
})
const cand = (asset: CrownJewelAsset, idx: number): Wave2CandidateInput => ({
  asset, idx, score: 0, wave2Slices: 0, scoreAtLastSlice: 0, touchedOrigins: new Set(), authBoundaryResponses: 0,
})

test('CA-W1 Wave-2: corroborated and header-presence cards qualify with zero Wave-1 signal; plain cards do not', () => {
  const opts = { edgeProtected: new Set<string>(), nextActionsByOrigin: new Map<string, number>(), maxPicks: 8 }
  const signed = card('signed', [UP_IMAGE], [signedUrl(UP_IMAGE)]), xffCard = card('xff', [BILLING], [xff(BILLING)])
  const hdr = card('hdr', [UP_LOGS], [headerOnly(UP_LOGS)]), none = card('plain', [APP], [plain(APP)])
  const sig = wave2WhiteboxSignal(signed, opts.nextActionsByOrigin, 0)
  assert.equal(sig.corroboratedLeads, 1)
  assert.ok(wave2BoostOf(sig) >= 3)
  assert.ok(wave2BoostOf(wave2WhiteboxSignal(hdr, opts.nextActionsByOrigin, 0)) >= 3)
  const picks = rankWave2Candidates([cand(none, 0), cand(hdr, 1), cand(signed, 2), cand(xffCard, 3)], opts).map(p => p.asset.assetId)
  assert.deepEqual(new Set(picks), new Set(['signed', 'xff', 'hdr']))
  assert.equal(picks.includes('plain'), false)
  // A `high_sibling_diff` header-presence lead is boosted once (as highSiblingDiff), never double-counted.
  const promoted = card('promoted', [UP_LOGS], [{ ...headerOnly(UP_LOGS), leadSignal: 'high_sibling_diff' }])
  const promotedSig = wave2WhiteboxSignal(promoted, opts.nextActionsByOrigin, 0)
  assert.equal(promotedSig.highSiblingDiff, 1); assert.equal(promotedSig.headerPresenceLeads, 0)
})
