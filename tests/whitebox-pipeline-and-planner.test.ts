/**
 * White-box pipeline, multi-repo layout, and white-box planner contract suite.
 *
 * Consolidates former per-ticket v9 files (multi-repo origin routing + high-signal split, multi-repo planner floor,
 * end-to-end white-box pipeline wiring, white-box planner chunking + turn wiring). Each former file lives in its own
 * `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { isHighSignalHypothesis, splitHighSignalOrigins } from '../src/server/engine/asset-origin-split.ts'
import { triageCrownJewelAssets } from '../src/server/engine/asset-triage.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { newParseResult } from '../src/server/engine/auth-xray-parsers.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import { maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { createV9TurnDriver, isOneShotPlannerRequest } from '../src/server/engine/live-turn-driver.ts'
import {
  backfillScaLeadMetadata,
  correlateRepoOrigins,
  detectRepoLayout,
  discriminatingOrigin,
  interleaveFairShare,
  multiRepoWalkBudget,
  repoForRelPath,
} from '../src/server/engine/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { TrivyRunner } from '../src/server/engine/sca-lockfile-scanner.ts'
import { executeReadSource } from '../src/server/engine/source-tools.ts'
import { rankWave2Candidates, wave2BoostOf, wave2WhiteboxSignal } from '../src/server/engine/wave2-priority.ts'
import type { Wave2CandidateInput } from '../src/server/engine/wave2-priority.ts'
import {
  discoverAppAuditUnits,
  promoteDeterministicHypotheses,
  runShardedAppAudit,
} from '../src/server/engine/whitebox-app-auditor.ts'
import type { AppAuditUnit, CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import {
  bindHypothesisOrigins,
  runWhiteBoxPipeline,
  WB_STATIC_MATRIX_EVENT,
} from '../src/server/engine/whitebox-pipeline.ts'
import type { WhiteBoxStaticMatrixStats } from '../src/server/engine/whitebox-pipeline.ts'
import {
  DEFAULT_WB_PLAN_CONCURRENCY,
  planWhiteBoxHypothesesDetailed,
  resolveWbPlanConcurrency,
} from '../src/server/engine/whitebox-planner.ts'
import type { WhiteBoxPlanInput, WhiteBoxPlanStats } from '../src/server/engine/whitebox-planner.ts'
import { collectJailedSourceFiles } from '../src/server/engine/whitebox-source-walk.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v9-ca-origin-routing-and-split.test.ts.
describe('multi-repo origin routing, sibling binding, and high-signal split', () => {
  /**
   * CA-W1: multi-repo origin routing, example-env precedence, two-pass bipartite sibling binding, high-signal card split,
   * Wave-2 priority for corroborated / header-presence leads, SCA metadata backfill, and `scaResults` from the WB pipeline.
   *
   * Hermetic: synthetic `<owner>/<repo>` workspaces under a tmp dir, scripted turn drivers, mocked `trivy` runner (argv only).
   * Every host is a reserved `.test` name; no probe strings.
   */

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
})

// Consolidated from tests/v9-multirepo-whitebox.test.ts.
describe('multi-repo white-box planner floor', () => {
  const ORG = 'acme-org'
  const REPOS = [
    'aaa-monolith', 'acme-billing', 'acme-image-uploader', 'acme-mail', 'acme-session-debug-v2', 'course-portal', 'example',
    'ledger-core', 'notify-hub', 'partner-api', 'search-svc', 'storage-gw', 'tenant-admin', 'webhooks-relay', 'zz-last-service',
  ] as const
  const ORIGINS = [
    'https://billing.example.test', 'https://upload-image.example.test', 'https://session-dbg-v2.example.test',
    'https://learn.example.test', 'https://mail.example.test', 'https://example.test',
  ]
  const MONOLITH_FILES = 500

  function put(root: string, rel: string, content: string): void {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }

  function routeModule(prefix: string, name: string): string {
    return [
      `import express from 'express'`,
      `import { requireAuth } from '../middleware/auth'`,
      `const router = express.Router()`,
      `router.get('/api/${prefix}/${name}/:id', requireAuth, (req, res) => res.json({ id: req.params.id }))`,
      `router.post('/api/${prefix}/${name}', requireAuth, (req, res) => res.json({ ok: true }))`,
      `router.put('/api/${prefix}/${name}/:id', requireAuth, (req, res) => res.json({ ok: true }))`,
      `export default router`,
      '',
    ].join('\n')
  }

  /** Synthetic 15-repo `<org>/<repo>` workspace; repo #1 alone holds 500 high-signal route files. */
  function buildWorkspace(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-multirepo-'))
    for (const repo of REPOS) {
      const base = `${ORG}/${repo}`
      put(root, `${base}/package.json`, JSON.stringify({ name: repo, private: true }))
      put(root, `${base}/src/middleware/auth.ts`, `export function requireAuth(req: any, res: any, next: any) { if (!req.user) return res.status(401).end(); next() }\n`)
      put(root, `${base}/src/routes/users.ts`, routeModule(repo, 'users'))
      put(root, `${base}/src/routes/${repo}-items.ts`, routeModule(repo, 'items'))
      put(root, `${base}/public/assets/bundle.js`, `export const asset = 1\n`)
    }
    for (let i = 0; i < MONOLITH_FILES; i += 1) {
      const n = String(i).padStart(3, '0')
      put(root, `${ORG}/aaa-monolith/src/api/handlers/h${n}.ts`, routeModule('mono', `h${n}`))
    }
    put(root, `${ORG}/acme-billing/src/routes/invoices.ts`, routeModule('billing', 'invoices'))
    // Repo->origin by explicit config/README hostname reference (no token overlap with `learn`).
    put(root, `${ORG}/course-portal/vercel.json`, JSON.stringify({ alias: ['learn.example.test'] }))
    put(root, `${ORG}/course-portal/README.md`, '# Course portal\n\nDeployed at https://learn.example.test\n')
    // Boundary negative: a look-alike host must never bind `zz-last-service` to `learn.example.test`.
    put(root, `${ORG}/zz-last-service/package.json`, JSON.stringify({ name: 'zz-last-service', homepage: 'https://xlearn.example.test' }))
    return root
  }

  const repoOf = (rel: string): string | undefined => (rel.startsWith(`${ORG}/`) ? rel.split('/')[1] : undefined)

  test('layout: detects <org>/<repo> parent, keeps single repos/monorepos single, disambiguates colliding repo names', () => {
    const root = buildWorkspace()
    const single = mkdtempSync(join(tmpdir(), 'kovo-v9-singlerepo-'))
    const mono = mkdtempSync(join(tmpdir(), 'kovo-v9-mono-'))
    const collide = mkdtempSync(join(tmpdir(), 'kovo-v9-collide-'))
    try {
      const layout = detectRepoLayout(root)
      assert.equal(layout.kind, 'repo_parent')
      assert.equal(layout.repos.length, REPOS.length)
      assert.deepEqual(layout.repos.map(r => r.key), [...REPOS])
      assert.equal(repoForRelPath(layout, `${ORG}/acme-billing/src/routes/invoices.ts`)?.key, 'acme-billing')
      assert.equal(repoForRelPath(layout, `${ORG}/acme-billing-extra/x.ts`), undefined)

      put(single, 'package.json', '{}'); put(single, 'apps/web/package.json', '{}'); put(single, 'apps/api/package.json', '{}')
      assert.equal(detectRepoLayout(single).kind, 'single', 'a root carrying its own repo marker is a single repo')
      put(mono, 'services/api/module_0.ts', 'export const x = 1\n'); put(mono, 'services/idp/module_0.ts', 'export const x = 1\n')
      assert.equal(detectRepoLayout(mono).kind, 'single', 'marker-less service dirs are not repo roots')

      put(collide, 'org-a/shared-name/package.json', '{}'); put(collide, 'org-b/shared-name/package.json', '{}'); put(collide, 'org-b/other/go.mod', 'module x\n')
      assert.deepEqual(detectRepoLayout(collide).repos.map(r => r.key), ['org-a/shared-name', 'other', 'org-b/shared-name'])
    } finally {
      for (const d of [root, single, mono, collide]) rmSync(d, { recursive: true, force: true })
    }
  })

  test('fair-share walk: a 500-file repo #1 cannot starve repo #15 in the white-box walk or the auth X-ray', () => {
    const root = buildWorkspace()
    try {
      const layout = detectRepoLayout(root)
      const budget = multiRepoWalkBudget(layout.repos.length)
      assert.ok(budget.perRepo >= 8 && budget.perRepo * REPOS.length <= budget.total, JSON.stringify(budget))

      const walk = collectJailedSourceFiles(root, null, layout)
      const perRepo = new Map<string, number>()
      for (const f of walk.files) { const r = repoOf(f.relPath); if (r) perRepo.set(r, (perRepo.get(r) ?? 0) + 1) }
      for (const repo of REPOS) assert.ok((perRepo.get(repo) ?? 0) >= 3, `walk starved ${repo}: ${perRepo.get(repo) ?? 0}`)
      assert.ok(perRepo.get('aaa-monolith')! <= budget.perRepo, 'repo #1 must be capped at its fair share')
      assert.equal(walk.truncated, true, 'per-repo cap hit is reported as truncation telemetry')

      const xray = analyzeRepoAuthXRay(root)
      const xrayRepos = new Set(xray.routes.map(r => repoOf(r.file)))
      for (const repo of REPOS) assert.ok(xrayRepos.has(repo), `auth X-ray starved ${repo}`)
      assert.equal(xray.summary.truncated, true)
      assert.ok(xray.summary.filesScanned <= budget.total)
      assert.ok(xray.routes.filter(r => repoOf(r.file) === 'aaa-monolith').length > 0)

      const tight = analyzeRepoAuthXRay(root, { maxFiles: 60 })
      assert.ok(tight.summary.filesScanned <= 60, `explicit maxFiles stays the workspace total: ${tight.summary.filesScanned}`)
      const tightRepos = new Set(tight.routes.map(r => repoOf(r.file)))
      for (const repo of REPOS) assert.ok(tightRepos.has(repo), `explicit maxFiles still fair-shares ${repo}`)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('service keys: per-repo auth X-ray services never collapse into the <org> directory', () => {
    const root = buildWorkspace()
    try {
      const xray = analyzeRepoAuthXRay(root)
      const services = new Set(xray.routes.map(r => r.service))
      assert.ok(![...services].some(s => s === ORG || s.startsWith(`${ORG}/`)), [...services].join(','))
      assert.ok(services.has('acme-billing/users') && services.has('acme-mail/users'), 'identical module stems in sibling repos stay distinct')
      for (const route of xray.routes) {
        const repo = repoOf(route.file)!
        assert.ok(route.service === repo || route.service.startsWith(`${repo}/`), `${route.file} -> ${route.service}`)
      }
      const scope = { relRoot: `${ORG}/acme-billing`, key: 'acme-billing' }
      assert.equal(newParseResult(`${ORG}/acme-billing/src/index.ts`, scope)?.service, 'acme-billing')
      assert.equal(newParseResult(`${ORG}/acme-billing/src/routes/invoices.ts`, scope)?.service, 'acme-billing/invoices')
      assert.equal(newParseResult('services/api/index.ts')?.service, 'api', 'single-repo inference unchanged')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('repo->origin correlation: subdomain token overlap, config/README hostname reference, apex, and look-alike boundary', () => {
    const root = buildWorkspace()
    try {
      const layout = detectRepoLayout(root)
      const bindings = new Map(correlateRepoOrigins({ rootDir: root, layout, allowedOrigins: ORIGINS }).map(b => [b.repoKey, b] as const))
      assert.deepEqual(bindings.get('acme-billing')?.origins, ['https://billing.example.test'])
      assert.deepEqual(bindings.get('acme-mail')?.origins, ['https://mail.example.test'])
      assert.deepEqual(bindings.get('acme-image-uploader')?.origins, ['https://upload-image.example.test'])
      assert.deepEqual(bindings.get('acme-session-debug-v2')?.origins, ['https://session-dbg-v2.example.test'])
      assert.deepEqual(bindings.get('course-portal')?.origins, ['https://learn.example.test'])
      assert.ok(bindings.get('course-portal')!.signals.some(s => s.startsWith('config:')))
      assert.deepEqual(bindings.get('example')?.origins, ['https://example.test'])
      for (const unbound of ['zz-last-service', 'ledger-core', 'aaa-monolith', 'notify-hub']) assert.equal(bindings.has(unbound), false, unbound)

      const withRoutes = correlateRepoOrigins({
        rootDir: root, layout, allowedOrigins: ORIGINS,
        repoRoutePaths: new Map([['ledger-core', ['/api/ledger-core/items/:id', '/api/ledger-core/users']]]),
        liveRoutes: [{ origin: 'https://mail.example.test', pathTemplate: '/api/ledger-core/items/{id}' }, { origin: 'https://mail.example.test', pathTemplate: '/api/ledger-core/users' }],
      })
      assert.deepEqual(withRoutes.find(b => b.repoKey === 'ledger-core')?.origins, ['https://mail.example.test'], 'overlapping live route paths bind a repo')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('fair-share interleave deals every repo positive-signal items before any repo tail', () => {
    const items = [
      ...Array.from({ length: 6 }, (_, i) => ({ g: 'a', s: 50 - i })),
      { g: 'b', s: 5 }, { g: 'b', s: -10 }, { g: 'c', s: 7 },
    ]
    const out = interleaveFairShare(items, x => x.g, x => x.s, new Map([['c', 10]]))
    assert.deepEqual(out.slice(0, 3).map(x => x.g), ['c', 'a', 'b'])
    assert.equal(out[out.length - 1]!.s, -10)
  })

  test('planner: round-robin packs every repo, keys services per repo, and binds wb_plan hypotheses to the repo origin', async () => {
    const root = buildWorkspace()
    try {
      const authXRay = analyzeRepoAuthXRay(root)
      const prompts: string[] = []
      const turnDriver: Option7TurnDriver = async req => {
        const user = req.messages.find(m => m.role === 'user')?.content ?? ''
        prompts.push(typeof user === 'string' ? user : JSON.stringify(user))
        const hypotheses = [
          {
            title: 'Invoice cross-tenant read', priority: 95, invariant: 'tenant_isolation', routes: ['GET /api/billing/invoices/:id'],
            steps: ['1. as member_a read another tenant invoice id'], sourceFiles: [`${ORG}/acme-billing/src/routes/invoices.ts:4`],
          },
          {
            title: 'Course enrollment privilege boundary', priority: 90, invariant: 'privilege_boundary', routes: ['POST /api/course-portal/items'],
            steps: ['1. as member_b create an item reserved for admins'], sourceFiles: [`${ORG}/course-portal/src/routes/course-portal-items.ts:5`],
          },
        ]
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses } as unknown as InvestigatorAction]
      }
      const res = await planWhiteBoxHypothesesDetailed({
        repoDir: root, authXRay, allowedOrigins: ORIGINS, allowedPersonas: ['member_a', 'member_b'], turnDriver, maxParallelChunks: 6,
      })
      assert.equal(res.reposDetected, REPOS.length)
      assert.equal(res.reposPacked, REPOS.length, 'every repo must contribute packed source')
      assert.ok((res.repoOriginBindings ?? 0) >= 6)
      assert.ok(res.chunksTotal <= 10, `service-map header must stay bounded so chunks hold real source (got ${res.chunksTotal} chunks for ${res.filesPacked} files)`)
      const maxPrompt = Math.max(...prompts.map(p => p.length))
      assert.ok(maxPrompt <= 28_000, `prompt ${maxPrompt}`)
      const packedRepos = new Set(res.chunkResults.flatMap(c => c.files).map(repoOf))
      for (const repo of REPOS) assert.ok(packedRepos.has(repo), `packing starved ${repo}`)
      const monolithPacked = res.chunkResults.flatMap(c => c.files).filter(f => repoOf(f) === 'aaa-monolith').length
      assert.ok(monolithPacked < res.filesPacked / 3, `repo #1 must not dominate packing: ${monolithPacked}/${res.filesPacked}`)

      const allPrompts = prompts.join('\n')
      assert.ok(!allPrompts.includes(`service:${ORG}`), 'service keys must never collapse into the <org> directory')
      assert.ok(allPrompts.includes('service:acme-billing') && allPrompts.includes('service:zz-last-service'))
      assert.ok(allPrompts.includes('## Repo-to-Origin Bindings'))
      assert.ok(allPrompts.includes(`${ORG}/course-portal (service:course-portal) -> https://learn.example.test`))

      const billing = res.hypotheses.find(h => h.summary.startsWith('Invoice'))
      assert.equal(billing?.origin, 'https://billing.example.test')
      assert.ok(billing?.detail?.includes(`[repo ${ORG}/acme-billing -> https://billing.example.test]`), String(billing?.detail))
      const course = res.hypotheses.find(h => h.summary.startsWith('Course'))
      assert.equal(course?.origin, 'https://learn.example.test')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  /** Single repo whose 8 padded route modules (distinct dirs) pack into exactly 8 planner chunks. */
  function buildEightChunkRepo(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-wbplan-par-'))
    put(root, 'package.json', JSON.stringify({ name: 'par', private: true }))
    for (let i = 0; i < 8; i += 1) {
      const pad = Array.from({ length: 30 }, (_, n) => `// svc${i} handler note ${n}: tenant-scoped record access is checked by requireAuth`).join('\n')
      put(root, `svc${i}/src/routes/r${i}.ts`, `${routeModule(`svc${i}`, 'records')}${pad}\n`)
    }
    return root
  }

  test('wb_plan: chunk turns run with bounded concurrency, keep chunk-index order, and isolate one failing chunk', async () => {
    assert.equal(DEFAULT_WB_PLAN_CONCURRENCY, 4)
    assert.equal(resolveWbPlanConcurrency(undefined, {}), 4)
    assert.equal(resolveWbPlanConcurrency(undefined, { KOVO_WB_PLAN_CONCURRENCY: '6' }), 6)
    assert.equal(resolveWbPlanConcurrency(undefined, { KOVO_WB_PLAN_CONCURRENCY: '99' }), 8)
    assert.equal(resolveWbPlanConcurrency(undefined, { KOVO_WB_PLAN_CONCURRENCY: '0' }), 1)
    assert.equal(resolveWbPlanConcurrency(undefined, { KOVO_WB_PLAN_CONCURRENCY: 'nope' }), 4)
    assert.equal(resolveWbPlanConcurrency(2, { KOVO_WB_PLAN_CONCURRENCY: '6' }), 2, 'explicit input wins over env')

    const root = buildEightChunkRepo()
    const origin = 'https://app.example.test'
    try {
      const run = async (jitter: (turn: number) => number) => {
        let inFlight = 0, peak = 0
        const turnDriver: Option7TurnDriver = async req => {
          inFlight += 1; peak = Math.max(peak, inFlight)
          try {
            // 60ms per chunk plus jitter so completion order differs from chunk-index order inside each wave.
            await new Promise(r => setTimeout(r, 60 + jitter(req.turn)))
            if (req.turn === 3) throw new Error('chunk 3 upstream 502')
            const hypotheses = [{
              title: `Chunk ${req.turn} tenant record read`, priority: 80, invariant: 'tenant_isolation',
              routes: [`GET /api/svc${req.turn - 1}/records/:id`], steps: [`1. as member_a read member_b record via svc${req.turn - 1}`],
              sourceFiles: [`svc${req.turn - 1}/src/routes/r${req.turn - 1}.ts:4`],
            }]
            return [{ tool: 'submit_whitebox_hypotheses', hypotheses } as unknown as InvestigatorAction]
          } finally { inFlight -= 1 }
        }
        const started = performance.now()
        const res = await planWhiteBoxHypothesesDetailed({
          repoDir: root, authXRay: null, allowedOrigins: [origin], allowedPersonas: ['member_a', 'member_b'], turnDriver, maxChunkChars: 6_000,
        })
        return { res, peak, wallMs: performance.now() - started }
      }
      const a = await run(turn => (8 - turn) * 3)
      assert.equal(a.res.chunksTotal, 8, `fixture must pack into 8 chunks (got ${a.res.chunksTotal})`)
      assert.equal(a.peak, 4, 'default concurrency must keep exactly 4 chunk turns in flight')
      assert.ok(a.wallMs < 250, `8 x 60ms chunks at concurrency 4 must finish < 250ms (serial >= 480ms), got ${Math.round(a.wallMs)}ms`)
      assert.deepEqual(a.res.chunkResults.map(c => c.chunkIndex), [1, 2, 3, 4, 5, 6, 7, 8], 'chunk telemetry stays in chunk-index order')
      assert.deepEqual(a.res.chunkResults.map(c => c.status), ['ok', 'ok', 'driver_error', 'ok', 'ok', 'ok', 'ok', 'ok'])
      assert.equal(a.res.chunksSucceeded, 7, 'one failing chunk never drops its 7 siblings')
      assert.match(a.res.error ?? '', /1\/8 chunk\(s\) failed: chunk 3 \(driver_error: chunk 3 upstream 502\)/)
      assert.equal(a.res.hypotheses.length, 7)

      // Reversed completion order inside each wave must produce byte-identical merged output.
      const b = await run(turn => turn * 3)
      assert.deepEqual(b.res.hypotheses.map(h => h.summary), a.res.hypotheses.map(h => h.summary))
      assert.deepEqual(b.res.chunkResults.map(c => [c.chunkIndex, c.status, c.hypothesesCount]), a.res.chunkResults.map(c => [c.chunkIndex, c.status, c.hypothesesCount]))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('wb_plan: abort skips unstarted chunks as aborted while keeping chunk-index telemetry', async () => {
    const root = buildEightChunkRepo()
    try {
      const ctrl = new AbortController()
      const started: number[] = []
      const turnDriver: Option7TurnDriver = async req => {
        started.push(req.turn)
        await new Promise(r => setTimeout(r, 30))
        ctrl.abort()
        return []
      }
      const res = await planWhiteBoxHypothesesDetailed({
        repoDir: root, authXRay: null, allowedOrigins: ['https://app.example.test'], allowedPersonas: ['member_a'], turnDriver, maxChunkChars: 6_000, signal: ctrl.signal,
      })
      assert.equal(res.chunksTotal, 8)
      assert.equal(started.length, 4, 'only the first wave starts before the abort')
      assert.deepEqual(res.chunkResults.map(c => c.chunkIndex), [1, 2, 3, 4, 5, 6, 7, 8])
      assert.ok(res.chunkResults.every(c => c.status === 'aborted'), JSON.stringify(res.chunkResults.map(c => c.status)))
      assert.equal(res.hypotheses.length, 0)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v9-whitebox-pipeline.test.ts.
describe('white-box pipeline end-to-end wiring', () => {
  /**
   * WB-4: WB-1 (workspace split + static route matrix + sibling-guard diff) -> WB-2 (SCA x config) -> WB-3
   * (sharded per-app auditor) wired end to end through `runWhiteBoxPipeline` and the live v9 cutover hook.
   *
   * Hermetic: synthetic Turborepo fixture, mocked turn driver, mocked `trivy` runner (argv only), stub storage.
   */

  const WEB = 'https://web.example.test', API = 'https://api.example.test'
  const PLANNER_TOOL = 'submit_whitebox_hypotheses'
  const SYNTHETIC_ADVISORY = 'GHSA-0000-0000-0001'
  // WB-1 app ids are `<repoDirName>/<app>`; the fixture repo dir is a random tmp name.
  const API_UNIT = /App Audit Unit: \S+\/api\b/, WEB_UNIT = /App Audit Unit: \S+\/web\b/

  const put = (root: string, rel: string, content: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }
  const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
  const lines = (...xs: string[]): string => `${xs.join('\n')}\n`

  function buildTurborepo(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-wb4-pipeline-'))
    mkdirSync(join(root, '.git'))
    put(root, 'package.json', json({ name: 'platform', private: true, workspaces: ['apps/*'] }))
    put(root, 'turbo.json', json({ pipeline: { build: {} } }))
    put(root, 'package-lock.json', json({
      name: 'platform', lockfileVersion: 3,
      packages: {
        '': { name: 'platform', workspaces: ['apps/*'] },
        'node_modules/payload': { version: '3.0.0' },
        'node_modules/express': { version: '4.21.2' },
        'node_modules/electron': { version: '30.0.0' },
      },
    }))

    // apps/web: Next.js + headless CMS with an auth collection that enables password recovery.
    put(root, 'apps/web/package.json', json({ name: '@platform/web', dependencies: { next: '15.3.0', payload: '3.0.0' } }))
    put(root, 'apps/web/next.config.mjs', `export default { reactStrictMode: true }\n`)
    put(root, 'apps/web/src/collections/Users.ts', lines(
      `export const Users = {`,
      `  slug: 'users',`,
      `  auth: { forgotPassword: { expiration: 3600 } },`,
      `  access: { read: ({ req }: any) => !!req.user },`,
      `  fields: [{ name: 'role', type: 'text' }],`,
      `}`,
    ))
    put(root, 'apps/web/lib/auth.ts', lines(`export async function auth() { return { id: 'u1' } }`))
    put(root, 'apps/web/lib/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
    put(root, 'apps/web/app/actions.ts', lines(
      `'use server'`,
      `import { auth } from '@/lib/auth'`,
      `import { db } from '@/lib/db'`,
      `export async function renameProject(id: string, name: string) { const s = await auth(); if (!s) throw new Error('no'); await db.project.update({ where: { id }, data: { name } }) }`,
      `export async function archiveProject(id: string) { const s = await auth(); if (!s) throw new Error('no'); await db.project.update({ where: { id }, data: { archived: true } }) }`,
      `export async function purgeProject(id: string) { await db.project.delete({ where: { id } }) }`,
    ))

    // apps/api: Express router where one sibling route lost its auth middleware.
    put(root, 'apps/api/package.json', json({ name: '@platform/api', dependencies: { express: '4.21.2' } }))
    put(root, 'apps/api/src/middleware/requireAuth.ts', lines(
      `import jwt from 'jsonwebtoken'`,
      `export function requireAuth(req: any, res: any, next: any) {`,
      `  try { req.user = jwt.verify(String(req.headers.authorization ?? ''), process.env.KEY as string); next() } catch { res.status(401).end() }`,
      `}`,
    ))
    put(root, 'apps/api/src/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
    put(root, 'apps/api/src/server.ts', lines(
      `import express from 'express'`,
      `import { requireAuth } from './middleware/requireAuth'`,
      `import { db } from './db'`,
      `const app = express()`,
      `const router = express.Router()`,
      `router.get('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.findMany({ where: { owner: req.user.id } })))`,
      `router.post('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.create({ data: req.body })))`,
      `router.delete('/invoices/:id', requireAuth, async (req: any, res: any) => res.json(await db.invoice.delete({ where: { id: req.params.id } })))`,
      `router.get('/invoices/export', async (_req: any, res: any) => res.json(await db.invoice.findMany()))`,
      `app.use('/api', router)`,
      `app.listen(3000)`,
    ))

    // apps/desktop-electron: desktop-only shell (never a web-origin shard or SCA target).
    put(root, 'apps/desktop-electron/package.json', json({ name: '@platform/desktop', main: 'main.js', dependencies: { electron: '30.0.0' } }))
    put(root, 'apps/desktop-electron/main.js', lines(`const { app, BrowserWindow } = require('electron')`, `app.whenReady().then(() => new BrowserWindow())`))
    return root
  }

  /** Mocked `trivy fs` JSON (argv-array runner): one synthetic CMS password-recovery advisory on the root lockfile. */
  function recordingTrivy(): { runner: TrivyRunner; calls: string[] } {
    const calls: string[] = []
    const runner: TrivyRunner = async (args, opts) => {
      calls.push(`${opts.cwd}|${args.join(' ')}`)
      return {
        ok: true,
        stdout: JSON.stringify({
          SchemaVersion: 2,
          Results: [{
            Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm',
            Vulnerabilities: [{
              VulnerabilityID: SYNTHETIC_ADVISORY, PkgName: 'payload', InstalledVersion: '3.0.0', FixedVersion: '3.0.1',
              Severity: 'HIGH', Title: 'Synthetic CMS password-recovery advisory', CweIDs: ['CWE-640'],
            }],
          }],
        }),
      }
    }
    return { runner, calls }
  }

  interface DriverLog { plannerBranches: string[]; plannerPrompts: string[]; investigatorSystems: string[] }

  function scriptedDriver(log: DriverLog) {
    return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      const system = req.messages.find(m => m.role === 'system')?.content ?? ''
      const user = req.messages.find(m => m.role === 'user')?.content ?? ''
      if (req.toolNames.includes(PLANNER_TOOL)) {
        log.plannerBranches.push(req.branchId)
        log.plannerPrompts.push(user)
        const isApi = API_UNIT.test(user)
        return [{
          tool: PLANNER_TOOL,
          hypotheses: isApi ? [{
            title: 'Invoice deletion lacks an ownership check', assetKey: 'billing', priority: 80,
            routes: ['DELETE /api/invoices/:id'], steps: ['Compare owner control vs second-tenant variant'],
            invariant: 'tenant_isolation', sourceFiles: ['apps/api/src/server.ts:8'], evidenceSource: 'llm_audit', authState: 'cross_tenant',
            verificationHint: { controlVsVariant: 'owner control vs cross-tenant variant on the same invoice id' },
          }] : [],
        } as unknown as InvestigatorAction]
      }
      log.investigatorSystems.push(system)
      return [{ tool: 'complete', summary: 'brief recorded' } as InvestigatorAction]
    }
  }

  test('WB-4 pipeline: Turborepo split -> static matrix + sibling diff + SCA x config -> sharded audit -> Wave-1 dossiers', async () => {
    const root = buildTurborepo()
    try {
      const trivy = recordingTrivy()
      const log: DriverLog = { plannerBranches: [], plannerPrompts: [], investigatorSystems: [] }
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [WEB, API], allowedPersonas: ['member_a', 'member_b'],
        turnDriver: scriptedDriver(log), trivyRunner: trivy.runner, onMatrixStats: m => { matrix = m },
      })

      // 1. Independent App Units; desktop-only shell classified and kept out of web sweeps.
      assert.ok(matrix)
      assert.equal(matrix.mode, 'sharded_app')
      assert.equal(matrix.appsTotal, 3)
      assert.equal(matrix.webApps, 2)
      assert.equal(matrix.desktopOrCliApps, 1)
      assert.equal(res.planStats.auditMode, 'sharded_app')
      assert.equal(res.planStats.appShardsTotal, 2, 'one shard per web/API app; no desktop shard')
      assert.ok(log.plannerPrompts.every(p => !p.includes('apps/desktop-electron')), 'desktop app never reaches a web-origin shard')

      // 2. WB-1: full-codebase static routes incl. server actions + the Express sibling-guard anomaly.
      assert.ok(matrix.staticRoutes >= 7, `static routes: ${matrix.staticRoutes}`)
      assert.ok(matrix.siblingAnomalies >= 2, `sibling anomalies: ${matrix.siblingAnomalies}`)
      const webPrompt = log.plannerPrompts.find(p => WEB_UNIT.test(p))!
      const apiPrompt = log.plannerPrompts.find(p => API_UNIT.test(p))!
      assert.ok(webPrompt && apiPrompt, 'one shard prompt per web/API app unit')
      assert.ok(webPrompt.includes('action:purgeProject'), 'server action reaches the web shard static context')
      assert.ok(apiPrompt.includes('## Sibling Guard Anomalies'))
      assert.ok(apiPrompt.includes('/api/invoices/export'))

      // 3. WB-2: lockfile x config lead (password recovery enabled by the auth collection), trivy run once per lockfile dir.
      assert.equal(matrix.trivyStatus, 'ok')
      assert.equal(matrix.scaApps, 2, 'web + api scanned; desktop app never SCA-probed')
      assert.equal(trivy.calls.length, 1, 'monorepo root lockfile is scanned once for both apps (memoized trivy)')
      assert.ok(matrix.scaConfirmedLeads >= 1, `confirmed SCA leads: ${matrix.scaConfirmedLeads}`)
      assert.ok(webPrompt.includes('## SCA x Config Correlated Leads') && webPrompt.includes(SYNTHETIC_ADVISORY))

      // 4. Code-guided hypotheses: deterministic sibling-diff + SCA x config + LLM audit.
      const bySource = (s: string) => res.hypotheses.filter(h => h.evidenceSource === s)
      const diff = bySource('sibling_diff').find(h => h.pathTemplate === '/api/invoices/export')
      assert.ok(diff, `sibling_diff dossier for the unguarded export: ${res.hypotheses.map(h => `${h.evidenceSource}:${h.routeOrAction}`).join(', ')}`)
      assert.equal(diff.origin, API)
      assert.match(diff.appId ?? '', /\/api$/, 'WB-1 app id (<repo>/<app>) carried onto the dossier')
      assert.equal(diff.authState, 'anon')
      const action = bySource('sibling_diff').find(h => h.verificationHint?.actionId === 'purgeProject')
      assert.ok(action, 'server-action anomaly carries a Next-Action verification hint')
      assert.deepEqual(action.verificationHint?.requiredHeaders, ['Next-Action'])
      const sca = bySource('sca_config')[0]
      assert.ok(sca, 'confirmed SCA x config lead is deterministically promoted')
      assert.equal(sca.origin, WEB)
      assert.equal(sca.pathTemplate, '/api/users/forgot-password')
      assert.equal(sca.file, 'apps/web/src/collections/Users.ts', 'anchored on the config that enables the surface')
      assert.ok(sca.relatedFiles?.includes('package-lock.json'), 'lockfile pin kept as related evidence')
      assert.ok(bySource('llm_audit').some(h => h.pathTemplate === '/api/invoices/:id'))

      // 5. relatedFiles resolve through the jailed read_source tool.
      for (const h of [diff, sca]) {
        for (const rel of [h.file!, ...(h.relatedFiles ?? [])]) {
          assert.doesNotMatch(executeReadSource(root, { path: rel, maxLines: 3 }), /"ok":\s*false/, `read_source resolves ${rel}`)
        }
      }

      // 6. Wave-1 brief: dossiers land at the top of the matching host worker's white-box brief.
      const asset: CrownJewelAsset = {
        assetId: 'asset_api_billing', category: 'billing', title: 'Invoices', origins: [API],
        routes: [{ routeKey: `${API} GET /api/invoices/export`, origin: API, method: 'GET', pathTemplate: '/api/invoices/export', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
        principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
      }
      const brief = renderAssetOwnerSystemPrompt({ asset, principals: [], allowedOrigins: [API], hasSourceTools: true, codeAuditHypotheses: res.hypotheses })
      assert.ok(brief.includes('source=sibling_diff') && brief.includes('/api/invoices/export'), 'sibling-diff dossier rendered in the Wave-1 brief')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-4 live hook: maybeRunV9Option7Engine runs the pipeline, emits wb_static_matrix (counts only), feeds Wave-1 host briefs', async () => {
    const root = buildTurborepo()
    using _env = withEnv({ KOVO_SCA_TRIVY: '0' })
    try {
      const events: Array<{ kind: string; message: string; detail?: Record<string, unknown> }> = []
      const log: DriverLog = { plannerBranches: [], plannerPrompts: [], investigatorSystems: [] }
      const ok = await maybeRunV9Option7Engine({
        leadMarketEnabled: false,
        storage: {
          event: (_runId, kind, message, detail) => { events.push({ kind, message, ...(detail ? { detail } : {}) }) },
          listEndpoints: () => [],
          run: id => ({ id, approvedPersonaIds: ['member_a'] }),
        },
        v9TurnDriver: scriptedDriver(log),
        v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
        v9Verifier: async () => ({ verified: false, reason: 'not exercised' }),
        v9RepoDir: root,
        allowedOrigins: [WEB, API],
        routes: [
          { routeKey: `${API} GET /api/invoices/export`, origin: API, method: 'GET', pathTemplate: '/api/invoices/export', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
          { routeKey: `${WEB} POST /api/users/forgot-password`, origin: WEB, method: 'POST', pathTemplate: '/api/users/forgot-password', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true },
        ],
        principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
        assetConcurrency: 1,
      }, { id: 'run_wb4' })
      assert.equal(ok, true)

      const ev = events.find(e => e.kind === WB_STATIC_MATRIX_EVENT)
      assert.ok(ev, `expected ${WB_STATIC_MATRIX_EVENT}; got ${events.map(e => e.kind).join(', ')}`)
      const d = ev.detail as unknown as WhiteBoxStaticMatrixStats
      for (const k of ['appsTotal', 'webApps', 'staticRoutes', 'siblingAnomalies', 'scaConfirmedLeads', 'scaPlausibleLeads', 'truncatedApps', 'elapsedMs'] as const) {
        assert.equal(typeof d[k], 'number', `${k} is a count`)
      }
      assert.equal(d.trivyStatus, 'disabled')
      assert.equal(d.appsTotal, 3)
      assert.equal(d.mode, 'sharded_app')
      assert.ok(!JSON.stringify(ev).includes('findMany'), 'telemetry carries no raw source')

      const completed = events.find(e => e.kind === 'v9.option7.completed')
      assert.ok(Number(completed?.detail?.codeAuditHypotheses ?? 0) >= 2, 'pipeline hypotheses reach the engine')
      assert.ok(log.investigatorSystems.some(s => s.includes('source=sibling_diff') && s.includes('/api/invoices/export')),
        'Wave-1 host worker brief carries the sibling-diff dossier')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-4 pipeline: single-app repo keeps the chunked planner request shape and appends deterministic leads', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-wb4-single-'))
    try {
      put(root, 'package.json', json({ name: 'billing-api', dependencies: { express: '4.21.2' } }))
      put(root, 'src/server.ts', lines(
        `import express from 'express'`,
        `import { requireAuth } from './auth'`,
        `import { db } from './db'`,
        `const router = express.Router()`,
        `router.get('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.findMany({ where: { owner: req.user.id } })))`,
        `router.post('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.create({ data: req.body })))`,
        `router.delete('/invoices/:id', requireAuth, async (req: any, res: any) => res.json(await db.invoice.delete({ where: { id: req.params.id } })))`,
        `router.get('/invoices/export', async (_req: any, res: any) => res.json(await db.invoice.findMany()))`,
      ))
      put(root, 'src/auth.ts', `export function requireAuth(req: any, res: any, next: any) { if (!req.headers.authorization) return res.status(401).end(); next() }\n`)
      put(root, 'src/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
      const log: DriverLog = { plannerBranches: [], plannerPrompts: [], investigatorSystems: [] }
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], turnDriver: scriptedDriver(log), trivy: 'off',
        onMatrixStats: m => { matrix = m },
      })
      assert.equal(matrix?.mode, 'chunked')
      assert.deepEqual(log.plannerBranches, ['wb_plan_root'], 'chunked planner: one root chunk turn, unchanged request shape')
      assert.ok(!log.plannerPrompts[0]!.includes('## Sibling Guard Anomalies'), 'no WB static context injected into chunked prompts')
      assert.ok(res.hypotheses.some(h => h.evidenceSource === 'sibling_diff' && h.pathTemplate === '/invoices/export'), 'deterministic lead appended')
      assert.equal(matrix?.deterministicAppended, res.hypotheses.filter(h => h.evidenceSource === 'sibling_diff').length)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-4 SCA: trivy calls are single-flight (no shared DB lock contention) and one app\'s failure is never masked by a sibling ok', async () => {
    const root = buildTurborepo()
    try {
      // apps/api pins its own lockfile, so two lockfile dirs are scanned (root for web, apps/api for api).
      put(root, 'apps/api/package-lock.json', json({
        name: '@platform/api', lockfileVersion: 3,
        packages: { '': { name: '@platform/api' }, 'node_modules/express': { version: '4.21.2' } },
      }))
      const base = recordingTrivy()
      let inFlight = 0, maxInFlight = 0
      const cwds: string[] = []
      const runner: TrivyRunner = async (args, opts) => {
        inFlight += 1; maxInFlight = Math.max(maxInFlight, inFlight); cwds.push(opts.cwd)
        try {
          await new Promise(r => setTimeout(r, 15))
          // Simulated lock / DB failure on the api lockfile dir only (offline AND online attempts).
          if (opts.cwd.endsWith(join('apps', 'api'))) return { ok: false, reason: 'failed', detail: 'cache may be in use by another process' }
          return base.runner(args, opts)
        } finally { inFlight -= 1 }
      }
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const log: DriverLog = { plannerBranches: [], plannerPrompts: [], investigatorSystems: [] }
      await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [WEB, API], allowedPersonas: ['member_a'], env: {},
        turnDriver: scriptedDriver(log), trivyRunner: runner, onMatrixStats: m => { matrix = m },
      })
      assert.ok(matrix)
      assert.equal(maxInFlight, 1, 'trivy invocations never overlap (1-slot mutex)')
      assert.equal(matrix.scaApps, 2)
      assert.equal(matrix.trivyErrors, 1, 'the failed app is counted')
      assert.equal(matrix.trivyStatus, 'error', 'a failed app outranks the sibling app ok in the aggregate')
      assert.deepEqual(matrix.trivyAppStatus, { ok: 1, error: 1 })
      assert.ok((matrix.error ?? '').includes('trivy error'), `degradation surfaced: ${matrix.error}`)
      assert.equal(cwds.filter(c => c.endsWith(join('apps', 'api'))).length, 2, 'offline attempt + one online fallback, no unbounded retries')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v9-whitebox-planner.test.ts.
describe('white-box planner chunking and turn wiring', () => {
  // Hypotheses-only view over the single planner entry point (the thin wrapper export was retired in WB-4).
  const planWhiteBoxHypotheses = async (input: WhiteBoxPlanInput) => [...(await planWhiteBoxHypothesesDetailed(input)).hypotheses]

  test('1: V9-C1 chunks an ~85KB multi-service repo into <=28KB parallel chunks with cross-service index header and deduplicates/merges up to 10 hypotheses', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-85kb-'))
    try {
      const services = ['api', 'idp', 'edge', 'worker'] as const
      const filesPerService = 4
      for (const svc of services) {
        mkdirSync(join(repoDir, 'services', svc), { recursive: true })
        for (let i = 0; i < filesPerService; i += 1) {
          const bodyLines = Array.from({ length: 55 }, (_, ln) =>
            `export const ${svc}_m${i}_line_${ln} = "${svc}_handler_${i}_${'a'.repeat(52)}"`,
          ).join('\n')
          const content = [
            `// service:${svc} module ${i}`,
            `app.post('/v1/${svc}/mod${i}/action', (req, res) => res.json({ ok: true }))`,
            `app.get('/v1/${svc}/mod${i}/:id', (req, res) => res.json({ id: req.params.id }))`,
            bodyLines,
          ].join('\n')
          writeFileSync(join(repoDir, 'services', svc, `module_${i}.ts`), `${content}\n`, 'utf8')
        }
      }

      const origins = ['http://127.0.0.1:49101', 'http://127.0.0.1:49102', 'http://127.0.0.1:49103']
      const seenToolNames: Array<readonly string[]> = []
      const seenPromptLens: number[] = []
      const seenUserPrompts: string[] = []
      let inFlight = 0
      let maxInFlight = 0
      const statsBox: { current: WhiteBoxPlanStats | null } = { current: null }

      const result = await planWhiteBoxHypothesesDetailed({
        repoDir,
        allowedOrigins: origins,
        allowedPersonas: ['anon', 'member_a', 'member_b', 'dual_member', 'revoked_or_demoted'],
        serviceOriginMap: {
          'service:api': [origins[0]!],
          'service:idp': [origins[1]!],
          'service:edge': [origins[2]!],
          'service:worker': [origins[0]!],
        },
        onStats: s => { statsBox.current = s },
        turnDriver: async req => {
          inFlight += 1
          maxInFlight = Math.max(maxInFlight, inFlight)
          await new Promise(resolve => setTimeout(resolve, 25))
          inFlight -= 1

          seenToolNames.push(req.toolNames)
          const userPrompt = req.messages.find(m => m.role === 'user')?.content ?? ''
          seenUserPrompts.push(userPrompt)
          seenPromptLens.push(userPrompt.length)
          const chunkNum = req.turn
          // Emit 3 unique hypotheses per chunk + 1 shared duplicate across all chunks to test dedup & 10-hypothesis cap.
          const chunkHyps = [
            {
              title: `Shared duplicate cross-service auth bypass`,
              assetKey: 'identity_access',
              priority: 94 + chunkNum,
              routes: ['POST /v1/idp/mod0/action', 'GET /v1/api/mod0/:id'],
              steps: [`1. as member_b call POST ${origins[1]}/v1/idp/mod0/action`, `2. as member_b call GET ${origins[0]}/v1/api/mod0/item_1`],
              invariant: 'privilege_boundary',
              sourceFiles: ['services/idp/module_0.ts:2'],
            },
            {
              title: `Chunk ${chunkNum} multi-hop workflow pivot A`,
              assetKey: 'financial_ledger',
              priority: 95 - chunkNum,
              routes: [`POST /v1/api/mod${chunkNum % 4}/action`, `GET /v1/edge/mod0/:id`],
              steps: [`1. as member_a call POST ${origins[0]}/v1/api/mod${chunkNum % 4}/action`, `2. call GET ${origins[2]}/v1/edge/mod0/x`],
              invariant: 'tenant_isolation',
              sourceFiles: [`services/api/module_${chunkNum % 4}.ts:2`],
            },
            {
              title: `Chunk ${chunkNum} signing boundary pivot B`,
              assetKey: 'secrets_vault',
              priority: 88 - chunkNum,
              routes: [`POST /v1/worker/mod${chunkNum % 4}/action`],
              steps: [`1. as dual_member call POST ${origins[0]}/v1/worker/mod${chunkNum % 4}/action`],
              invariant: 'trust_boundary_forgery',
              sourceFiles: [`services/worker/module_${chunkNum % 4}.ts:2`],
            },
            {
              title: `Chunk ${chunkNum} secondary read check C`,
              assetKey: 'documents_storage',
              priority: 72 - chunkNum,
              routes: [`GET /v1/edge/mod${chunkNum % 4}/:id`],
              steps: [`1. as member_b call GET ${origins[2]}/v1/edge/mod${chunkNum % 4}/doc1`],
              invariant: 'tenant_isolation',
              sourceFiles: [`services/edge/module_${chunkNum % 4}.ts:3`],
            },
          ]
          return [{ tool: 'submit_whitebox_hypotheses', hypotheses: chunkHyps } as unknown as InvestigatorAction]
        },
      })

      assert.equal(result.filesPacked, 16, 'all 16 source files across 4 services must be packed')
      assert.ok(result.sourceChars >= 75_000 && result.sourceChars <= 120_000, `expected ~85KB total sourceChars untruncated, got ${result.sourceChars}`)
      assert.ok(result.chunksTotal >= 3 && result.chunksTotal <= 5, `expected 3..5 chunks for ~85KB repo, got ${result.chunksTotal}`)
      assert.equal(result.chunksSucceeded, result.chunksTotal)
      assert.equal(result.parseFailures, 0)
      assert.equal(result.error, undefined)
      assert.ok(maxInFlight >= 2, `expected parallel chunk execution (maxInFlight >= 2), got ${maxInFlight}`)

      for (const tools of seenToolNames) {
        assert.deepEqual(tools, ['submit_whitebox_hypotheses'], 'every chunk must request structured submit_whitebox_hypotheses tool')
      }
      for (const len of seenPromptLens) {
        assert.ok(len <= 28_000, `every chunk userPrompt must stay <= 28,000 chars, got ${len}`)
      }
      for (const prompt of seenUserPrompts) {
        assert.ok(prompt.includes('## Cross-Service File & Route Index'), 'every chunk must carry the cross-service file/route index header')
        assert.ok(prompt.includes('services/api/module_0.ts') && prompt.includes('services/idp/module_0.ts'), 'index must expose sibling service files to every chunk')
      }
      const coveredFiles = new Set(result.chunkResults.flatMap(c => c.files))
      assert.equal(coveredFiles.size, 16, 'chunks must cover 100% of packed files with zero drops')

      // Deduplication + 10-hypothesis cap
      assert.equal(result.hypotheses.length, 10, `expected merged hypotheses capped at 10, got ${result.hypotheses.length}`)
      const dupCount = result.hypotheses.filter(h => h.summary === 'Shared duplicate cross-service auth bypass').length
      assert.equal(dupCount, 1, 'duplicate hypothesis across chunks must deduplicate cleanly')
      assert.equal(result.hypotheses[0]?.assetKey, 'identity_access')
      assert.equal(result.hypotheses[0]?.category, 'identity_access')
      assert.equal(result.hypotheses[0]?.priority, 94 + result.chunksTotal, 'dedup must retain the highest-priority version')
      assert.ok(statsBox.current !== null && statsBox.current.chunksTotal === result.chunksTotal && statsBox.current.parseFailures === 0)
    } finally {
      rmSync(repoDir, { recursive: true, force: true })
    }
  })

  test('2: V9-C1 parses structured tool calls, fenced/trailing-comma JSON, recovers truncated JSON arrays/wrappers, and never silently swallows parse/driver failures', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-parse-'))
    try {
      mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
      writeFileSync(join(repoDir, 'services', 'api', 'orders.ts'), 'app.post("/v1/orders/settle", (req, res) => res.json({ ok: true }))\n', 'utf8')
      const origin = 'http://127.0.0.1:49120'

      // 2a. Markdown fenced JSON with trailing commas
      const fencedWithTrailing = [
        'Here are the verification plans:',
        '```json',
        '[',
        `  {"title":"Trailing comma settlement race","assetKey":"financial_ledger","priority":94,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle",],"invariant":"state_conservation","sourceFiles":["services/api/orders.ts:1"],},`,
        ']',
        '```',
      ].join('\n')
      const resFenced = await planWhiteBoxHypothesesDetailed({
        repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
        turnDriver: async () => [{ tool: 'complete', summary: fencedWithTrailing }],
      })
      assert.equal(resFenced.hypotheses.length, 1)
      assert.equal(resFenced.parseFailures, 0)
      assert.equal(resFenced.error, undefined)
      assert.equal(resFenced.chunkResults[0]?.source, 'json_text')

      // 2b. Truncated JSON array mid-3rd object -> recovers first 2 complete objects cleanly
      const truncatedArray = [
        `[{"title":"Recovered chain 1","assetKey":"financial_ledger","priority":95,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle"],"invariant":"state_conservation","sourceFiles":["services/api/orders.ts:1"]},`,
        `{"title":"Recovered chain 2","assetKey":"secrets_vault","priority":91,"routes":["POST /v1/orders/settle"],"steps":["1. as member_a call POST ${origin}/v1/orders/settle"],"invariant":"trust_boundary_forgery","sourceFiles":["services/api/orders.ts:1"]},`,
        `{"title":"Truncated chain 3","assetKey":"identity_access","steps":["1. cut off mid-stream`,
      ].join('')
      const resTrunc = await planWhiteBoxHypothesesDetailed({
        repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
        turnDriver: async () => [{ tool: 'complete', summary: truncatedArray }],
      })
      assert.equal(resTrunc.hypotheses.length, 2, 'must recover all complete objects before truncation cutoff')
      assert.equal(resTrunc.chunkResults[0]?.status, 'recovered_truncated')
      assert.equal(resTrunc.chunkResults[0]?.source, 'recovered_truncated_json')
      assert.equal(resTrunc.chunksSucceeded, 1)
      assert.equal(resTrunc.parseFailures, 0)

      // 2c. Truncated wrapper object `{ "hypotheses": [ ...` -> recovers complete item
      const truncatedWrapper = `{"hypotheses":[{"title":"Wrapped recovery 1","assetKey":"documents_storage","priority":93,"routes":["POST /v1/orders/settle"],"steps":["1. call ${origin}/v1/orders/settle"],"invariant":"tenant_isolation","sourceFiles":["services/api/orders.ts:1"]},{"title":"Cut off`
      const resWrap = await planWhiteBoxHypothesesDetailed({
        repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
        turnDriver: async () => [{ tool: 'complete', summary: truncatedWrapper }],
      })
      assert.equal(resWrap.hypotheses.length, 1)
      assert.equal(resWrap.hypotheses[0]?.assetKey, 'documents_storage')
      assert.equal(resWrap.chunkResults[0]?.status, 'recovered_truncated')

      // 2d. Non-JSON garbage -> NEVER silently swallowed (explicit parseFailures=1 + error + chunkResults)
      const reportedBox: { current: WhiteBoxPlanStats | null } = { current: null }
      const badList = await planWhiteBoxHypotheses({
        repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'],
        onStats: s => { reportedBox.current = s },
        turnDriver: async () => [{ tool: 'complete', summary: 'Sorry, I cannot output JSON right now. Here is plain prose only.' }],
      })
      assert.deepEqual(badList, [])
      const reportedStats = reportedBox.current
      assert.ok(reportedStats !== null, 'onStats must be emitted on parse failure')
      assert.equal(reportedStats.parseFailures, 1, 'parse failure must be explicitly counted, never swallowed')
      assert.equal(reportedStats.chunksSucceeded, 0)
      assert.equal(reportedStats.chunkResults?.[0]?.status, 'parse_error')
      assert.ok(typeof reportedStats.error === 'string' && reportedStats.error.includes('parse_error'), `expected explicit error telemetry, got: ${String(reportedStats.error)}`)

      // 2e. Partial failure across multi-chunk run preserves surviving chunks and reports failed chunks explicitly
      for (let i = 0; i < 4; i += 1) {
        writeFileSync(join(repoDir, 'services', 'api', `big_${i}.ts`), Array.from({ length: 120 }, (_, ln) => `export const big_${i}_${ln} = "${'x'.repeat(60)}"`).join('\n'), 'utf8')
      }
      const partialRes = await planWhiteBoxHypothesesDetailed({
        repoDir, allowedOrigins: [origin], allowedPersonas: ['member_a'], maxChunkChars: 12_000,
        turnDriver: async req => {
          if (req.turn === 1) throw new Error('upstream 502 bad gateway')
          if (req.turn === 2) return [{ tool: 'complete', summary: 'non-json failure on chunk 2' }]
          return [{
            tool: 'submit_whitebox_hypotheses',
            hypotheses: [{
              title: `Surviving hypothesis from chunk ${req.turn}`,
              assetKey: 'financial_ledger', priority: 95, routes: ['POST /v1/orders/settle'],
              steps: [`1. as member_a call POST ${origin}/v1/orders/settle`], invariant: 'privilege_boundary',
              sourceFiles: ['services/api/orders.ts:1'],
            }],
          } as unknown as InvestigatorAction]
        },
      })
      assert.ok(partialRes.chunksTotal >= 3, `expected >=3 chunks, got ${partialRes.chunksTotal}`)
      assert.ok(partialRes.hypotheses.length >= 1, 'surviving chunks must still deliver hypotheses when sibling chunks fail')
      assert.equal(partialRes.parseFailures, 1)
      assert.equal(partialRes.chunkResults.find(c => c.chunkIndex === 1)?.status, 'driver_error')
      assert.equal(partialRes.chunkResults.find(c => c.chunkIndex === 2)?.status, 'parse_error')
      assert.ok(typeof partialRes.error === 'string' && partialRes.error.includes('driver_error') && partialRes.error.includes('parse_error'))
    } finally {
      rmSync(repoDir, { recursive: true, force: true })
    }
  })

  test('3: V9-C1 live-turn-driver registers submit_whitebox_hypotheses tool schema and keeps oneShotPlanner isolation active', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-c1-driver-'))
    const repoDir = join(dataDir, 'repo')
    const env = withEnv({
      KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1',
      KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
    })
    let seenTools: Array<{ name?: string }> = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c))
      req.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { tools?: Array<{ name?: string }> }
          seenTools = Array.isArray(body.tools) ? body.tools : []
        } catch { seenTools = [] }
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' })
        const ev = (type: string, data: Record<string, unknown>) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
        const argsJson = JSON.stringify({
          hypotheses: [{
            title: 'Structured tool-call planned chain',
            assetKey: 'secrets_vault', priority: 96, routes: ['POST /v1/webhooks/dispatch'],
            steps: ['1. as member_a call POST http://127.0.0.1:49155/v1/webhooks/dispatch'],
            invariant: 'trust_boundary_forgery', sourceFiles: ['services/api/hooks.ts:1'],
          }],
        })
        res.write(ev('response.created', { response: { id: 'resp_c1_tool', status: 'in_progress' } }))
        res.write(ev('response.output_item.added', { output_index: 0, item: { type: 'function_call', id: 'fc_wb', call_id: 'call_wb_1', name: 'submit_whitebox_hypotheses', arguments: argsJson } }))
        res.write(ev('response.output_item.done', { output_index: 0, item: { type: 'function_call', id: 'fc_wb', call_id: 'call_wb_1', name: 'submit_whitebox_hypotheses', arguments: argsJson } }))
        res.write(ev('response.completed', { response: { id: 'resp_c1_tool', status: 'completed', usage: { input_tokens: 80, output_tokens: 60, total_tokens: 140 } } }))
        res.end()
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const llmOrigin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const storage = new Store(dataDir)
    try {
      // Verify isOneShotPlannerRequest recognizes submit_whitebox_hypotheses and asset_whitebox_planner
      const wbAsset = { assetId: 'asset_whitebox_planner' } as never
      const normAsset = { assetId: 'asset_financial_ledger' } as never
      assert.equal(isOneShotPlannerRequest({ asset: wbAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
      assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
      assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['http_send', 'complete'] }), false)

      mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
      writeFileSync(join(repoDir, 'services', 'api', 'hooks.ts'), 'app.post("/v1/webhooks/dispatch", handler)\n', 'utf8')
      await saveModelProfile({
        name: 'V9-C1-Tool-Mock', endpoint: `${llmOrigin}/v1`, model: 'kovo-v9-c1-mock', protocol: 'responses',
        key: `sk-v9-c1-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
        contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
        inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
      }, storage, { skipConnectionCheck: true })

      const apiOrigin = 'http://127.0.0.1:49155'
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [apiOrigin], tier: 3, budgetUsd: 5, budgetRequests: 50 })
      const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
      const driver = createV9TurnDriver({
        storage, signal: new AbortController().signal, run: storage.run(setup.runId), pool, secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        deadlineMs: Date.now() + 20_000,
        checkRunLimit: () => null, assertRunLimit: () => undefined,
      })

      const res = await planWhiteBoxHypothesesDetailed({
        repoDir, allowedOrigins: [apiOrigin], allowedPersonas: ['member_a'], turnDriver: driver,
      })
      assert.ok(seenTools.some(t => t.name === 'submit_whitebox_hypotheses'), `expected submit_whitebox_hypotheses schema on wire, got: ${JSON.stringify(seenTools)}`)
      assert.equal(res.hypotheses.length, 1)
      assert.equal(res.hypotheses[0]?.assetKey, 'secrets_vault')
      assert.equal(res.chunkResults[0]?.source, 'tool_call')
      assert.equal(res.parseFailures, 0)
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
      try { storage.close() } catch { /* ignore */ }
      env[Symbol.dispose]()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('4: V9-C1 asset-triage honors h.category/assetKey directly, consolidates noisy metadata buckets, distributes unmapped hypotheses by origin/route, and prevents secondary origin starvation', () => {
    const originA = 'http://127.0.0.1:49201'
    const originB = 'http://127.0.0.1:49202'
    const originC = 'http://127.0.0.1:49203'
    const principals: GridPrincipal[] = [
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      { id: 'member_b', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ]
    const mkRoute = (origin: string, method: string, pathTemplate: string, authSchemes: string[] = ['bearer']): GridRoute => ({
      routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes,
      isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
    })

    // 4a. Honor explicit h.assetKey / h.category & distribute unmapped hypotheses by matching origin (never dump everything onto selected[0])
    const routesForRouting: GridRoute[] = [
      mkRoute(originA, 'POST', '/v1/payouts/create'),
      mkRoute(originA, 'GET', '/v1/secrets/config'),
      mkRoute(originA, 'GET', '/v1/sessions/active'),
      mkRoute(originB, 'POST', '/v1/pipelines/run'),
    ]
    const hypsForRouting: CodeAuditHypothesis[] = [
      {
        id: 'h_assetkey', origin: originA, assetKey: 'secrets_vault', priority: 97,
        summary: 'Explicit assetKey routes to secrets_vault even without matching path stem',
      },
      {
        id: 'h_category', origin: originA, category: 'identity_access', priority: 94,
        summary: 'Explicit category routes to identity_access directly',
      },
      {
        id: 'h_unmapped_origin_b', origin: originB, priority: 90,
        summary: 'Unmapped secondary-origin hypothesis routes to originB asset instead of selected[0]',
      },
    ]
    const routed = triageCrownJewelAssets({ routes: routesForRouting, principals, codeAuditHypotheses: hypsForRouting, maxAssets: 6 })
    const secretsAsset = routed.find(a => a.category === 'secrets_vault')!
    const identityAsset = routed.find(a => a.category === 'identity_access')!
    const computeAsset = routed.find(a => a.category === 'compute_deploy')!
    assert.ok(secretsAsset.codeAuditHypotheses?.some(h => h.id === 'h_assetkey'), 'h.assetKey must map directly to secrets_vault')
    assert.ok(identityAsset.codeAuditHypotheses?.some(h => h.id === 'h_category'), 'h.category must map directly to identity_access')
    assert.ok(computeAsset.codeAuditHypotheses?.some(h => h.id === 'h_unmapped_origin_b'), 'unmapped originB hypothesis must attach to originB asset')
    assert.ok(!routed[0]!.codeAuditHypotheses?.some(h => h.id === 'h_unmapped_origin_b'), 'originB unmapped hypothesis must NOT be dumped onto originA selected[0]')

    // 4b. Consolidate noisy metadata micro-buckets (audit/scopes/keys/rate) into <=1 security_metadata asset & preserve every approved HTTP origin
    const noisyRoutes: GridRoute[] = [
      // Low-signal telemetry & metadata micro-buckets
      mkRoute(originA, 'GET', '/health', []),
      mkRoute(originA, 'GET', '/status', []),
      mkRoute(originA, 'GET', '/metrics', []),
      mkRoute(originA, 'GET', '/ping', []),
      mkRoute(originA, 'GET', '/v1/audit'),
      mkRoute(originA, 'GET', '/v1/audit/events'),
      mkRoute(originA, 'GET', '/v1/scopes', []),
      mkRoute(originA, 'GET', '/v1/keys', []),
      mkRoute(originA, 'GET', '/v1/rate'),
      mkRoute(originA, 'GET', '/v1/rate-limits'),
      // 8 mutating business domains on originA (would otherwise starve originB & originC!)
      mkRoute(originA, 'POST', '/v1/payouts/create'),
      mkRoute(originA, 'POST', '/v1/secrets/rotate'),
      mkRoute(originA, 'POST', '/v1/sessions/revoke'),
      mkRoute(originA, 'POST', '/v1/documents/upload'),
      mkRoute(originA, 'POST', '/v1/pipelines/deploy'),
      mkRoute(originA, 'POST', '/v1/catalog/publish'),
      mkRoute(originA, 'POST', '/v1/shipments/dispatch'),
      mkRoute(originA, 'POST', '/v1/releases/promote'),
      // Secondary origins with lower-scoring read routes that must NOT be starved
      mkRoute(originB, 'GET', '/v1/federation/callbacks'),
      mkRoute(originC, 'GET', '/v1/cdn/rules'),
    ]
    const consolidated = triageCrownJewelAssets({ routes: noisyRoutes, principals, maxAssets: 8 })
    assert.equal(consolidated.length, 8)
    const cats = consolidated.map(a => a.category)
    for (const bannedMicro of ['domain_audit', 'domain_scopes', 'domain_keys', 'domain_rate', 'domain_health', 'domain_status', 'domain_metrics', 'domain_ping']) {
      assert.ok(!cats.includes(bannedMicro), `noisy micro-bucket '${bannedMicro}' must not consume a crown-jewel slot; got ${cats.join(', ')}`)
    }
    assert.ok(cats.filter(c => c === 'security_metadata').length <= 1, 'at most 1 consolidated security_metadata bucket allowed')
    const coveredOrigins = new Set(consolidated.flatMap(a => a.origins))
    assert.ok(coveredOrigins.has(originA), 'originA must be covered')
    assert.ok(coveredOrigins.has(originB), `secondary originB must NEVER be starved in top 8 assets; got cats=${cats.join(', ')}`)
    assert.ok(coveredOrigins.has(originC), `secondary originC must NEVER be starved in top 8 assets; got cats=${cats.join(', ')}`)

    // 4c. Explicit white-box hypothesis targeting /v1/audit exempts that route from security_metadata consolidation
    const withAuditHyp = triageCrownJewelAssets({
      routes: [
        mkRoute(originA, 'GET', '/v1/audit'),
        mkRoute(originA, 'GET', '/v1/scopes', []),
        mkRoute(originA, 'GET', '/v1/keys', []),
        mkRoute(originA, 'POST', '/v1/payouts/create'),
      ],
      principals,
      codeAuditHypotheses: [{
        id: 'h_audit_leak', origin: originA, method: 'GET', pathTemplate: '/v1/audit',
        priority: 96, summary: 'Cross-tenant audit stream omits org filter',
      }],
      maxAssets: 8,
    })
    assert.equal(withAuditHyp[0]?.category, 'domain_audit', 'explicitly hypothesized /v1/audit route must bypass metadata consolidation and rank #1')
    assert.ok(withAuditHyp.some(a => a.category === 'security_metadata'), 'unhypothesized /v1/scopes and /v1/keys still consolidate into 1 security_metadata bucket')
    assert.ok(!withAuditHyp.some(a => a.category === 'domain_scopes' || a.category === 'domain_keys'))
  })
})
