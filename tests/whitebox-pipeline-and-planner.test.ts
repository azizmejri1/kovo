/**
 * White-box pipeline, multi-repo layout, and white-box planner-isolation contract suite.
 *
 * Consolidates former per-ticket v9 files (multi-repo origin routing + high-signal split, multi-repo layout + fair-share
 * auth X-ray, end-to-end white-box pipeline wiring, one-shot planner isolation + asset triage). Each former file lives in
 * its own `describe` block.
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { isHighSignalHypothesis, splitHighSignalOrigins } from '../src/server/engine/asset-origin-split.ts'
import { triageCrownJewelAssets } from './helpers/triage-wave.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { newParseResult } from '../src/server/engine/auth-xray-parsers.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import { maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { isOneShotPlannerRequest } from '../src/server/engine/live-turn-driver.ts'
import {
  correlateRepoOrigins,
  detectRepoLayout,
  discriminatingOrigin,
  multiRepoWalkBudget,
  repoForRelPath,
} from '../src/server/engine/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { TrivyRunner } from '../src/server/engine/sca-lockfile-scanner.ts'
import { executeReadSource } from '../src/server/engine/source-tools.ts'
import {
  discoverAppAuditUnits,
  promoteDeterministicHypotheses,
} from '../src/server/engine/whitebox-dossiers.ts'
import type { AppAuditUnit, CodeGuidedHypothesis } from '../src/server/engine/whitebox-dossiers.ts'
import {
  bindHypothesisOrigins,
  runWhiteBoxPipeline,
  WB_STATIC_MATRIX_EVENT,
} from '../src/server/engine/whitebox-pipeline.ts'
import type { WhiteBoxStaticMatrixStats } from '../src/server/engine/whitebox-pipeline.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/v9-ca-origin-routing-and-split.test.ts.
describe('multi-repo origin routing, sibling binding, and high-signal split', () => {
  /**
   * CA-W1: multi-repo origin routing, example-env precedence, two-pass bipartite sibling binding, high-signal card split,
   * Wave-2 priority for corroborated / header-presence leads, and `scaResults` / `deferredScaResults` from the WB pipeline.
   *
   * Hermetic: synthetic `<owner>/<repo>` workspaces under a tmp dir, mocked `trivy` runner (argv only).
   * Every host is a reserved `.test` name; no probe strings.
   */

  const UP_IMAGE = 'https://upload-image.acme.test', UP_LOGS = 'https://upload-logs.acme.test'
  const BILLING = 'https://billing.acme.test', MAIL = 'https://mail.acme.test', APP = 'https://app.acme.test'
  const ORIGINS = [APP, BILLING, MAIL, UP_IMAGE, UP_LOGS]
  const OWNER = 'acme'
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
        repoDir: root, allowedOrigins: ORIGINS, allowedPersonas: ['member_a'], trivyRunner: syntheticTrivy,
      })
      const diffFor = (repo: string) => res.hypotheses.find(h => h.evidenceSource === 'sibling_diff' && (h.appId ?? '').startsWith(repo))
      const image = diffFor('acme-image-uploader'), chat = diffFor('acme-chat-uploader'), zeta = diffFor('acme-zeta-worker')
      assert.ok(image && chat && zeta, `sibling_diff leads: ${res.hypotheses.map(h => `${h.appId}:${h.evidenceSource}`).join(', ')}`)
      assert.equal(image.origin, UP_IMAGE, '.env.template upstream URL never overrides the repo subdomain binding')
      assert.equal(chat.origin, UP_LOGS, 'two-pass bipartite binding routes the stem-only sibling to the unclaimed origin')
      assert.equal(zeta.origin, undefined, 'undiscriminated unit is never stamped with alphabetical origins[0]')
      assert.equal(diffFor('acme-billing')?.origin, BILLING)

      assert.ok(Array.isArray(res.scaResults) && res.scaResults.length >= 1, 'raw SCA correlation results are returned')
      const deferred = await res.deferredScaResults
      assert.ok(deferred, 'the Trivy-backed SCA pass resolves later as deferredScaResults')
      const imageSca = deferred.find(r => r.scan.vulnerabilities.some((v: { readonly packageName: string }) => v.packageName === 'express'))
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
})

// Consolidated from tests/v9-multirepo-whitebox.test.ts.
describe('multi-repo layout, fair-share auth X-ray, and repo->origin correlation', () => {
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

  test('fair-share walk: a 500-file repo #1 cannot starve repo #15 in the auth X-ray', () => {
    const root = buildWorkspace()
    try {
      const layout = detectRepoLayout(root)
      const budget = multiRepoWalkBudget(layout.repos.length)
      assert.ok(budget.perRepo >= 8 && budget.perRepo * REPOS.length <= budget.total, JSON.stringify(budget))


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
})

// Consolidated from tests/v9-whitebox-pipeline.test.ts.
describe('white-box pipeline end-to-end wiring', () => {
  /**
   * WB-4: WB-1 (workspace split + static route matrix + sibling-guard diff) -> WB-2 (SCA x config) -> deterministic
   * promotion wired end to end through the $0-LLM `runWhiteBoxPipeline` and the live v9 cutover hook.
   *
   * Hermetic: synthetic Turborepo fixture, mocked investigator turn driver, mocked `trivy` runner (argv only), stub storage.
   */

  const WEB = 'https://web.example.test', API = 'https://api.example.test'
  const SYNTHETIC_ADVISORY = 'GHSA-0000-0000-0001'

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

  interface DriverLog { investigatorSystems: string[] }

  function scriptedDriver(log: DriverLog) {
    return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      log.investigatorSystems.push(req.messages.find(m => m.role === 'system')?.content ?? '')
      return [{ tool: 'complete', summary: 'brief recorded' } as InvestigatorAction]
    }
  }

  test('WB-4 pipeline: Turborepo split -> static matrix + sibling diff + SCA x config -> deterministic Wave-1 dossiers', async () => {
    const root = buildTurborepo()
    try {
      const trivy = recordingTrivy()
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [WEB, API], allowedPersonas: ['member_a', 'member_b'],
        trivyRunner: trivy.runner, onMatrixStats: m => { matrix = m },
      })

      // 1. Independent App Units; desktop-only shell classified and kept out of web sweeps.
      assert.ok(matrix)
      assert.equal(matrix.mode, 'hunters_stream')
      assert.equal(matrix.appsTotal, 3)
      assert.equal(matrix.webApps, 2)
      assert.equal(matrix.desktopOrCliApps, 1)
      assert.equal(res.planStats.auditMode, 'hunters_stream')
      assert.ok(res.hypotheses.every(h => !(h.appId ?? '').endsWith('desktop-electron')), 'desktop app never yields a web-origin dossier')

      // 2. WB-1: full-codebase static routes incl. server actions + the Express sibling-guard anomaly.
      assert.ok(matrix.staticRoutes >= 7, `static routes: ${matrix.staticRoutes}`)
      assert.ok(matrix.siblingAnomalies >= 2, `sibling anomalies: ${matrix.siblingAnomalies}`)

      // 3. WB-2: T=0 SCA is catalog-only (Trivy never blocks the pass); the Trivy-backed lockfile x config lead (password
      //    recovery enabled by the auth collection) resolves later as `deferredScaResults`, trivy run once per lockfile dir.
      assert.equal(matrix.trivyStatus, 'disabled')
      assert.equal(matrix.scaApps, 2, 'web + api scanned; desktop app never SCA-probed')
      const deferred = await res.deferredScaResults
      assert.ok(deferred)
      assert.deepEqual(deferred.map(r => r.appRelPath).sort(), ['apps/api', 'apps/web'], 'desktop app never SCA-probed')
      assert.equal(trivy.calls.length, 1, 'monorepo root lockfile is scanned once for both apps (memoized trivy)')
      const scaLead = deferred.find(r => r.appRelPath === 'apps/web')?.leads.find(l => l.matchStrength === 'confirmed_config_match')
      assert.ok(scaLead, 'confirmed SCA x config lead on the web app')
      assert.equal(scaLead.advisoryId, SYNTHETIC_ADVISORY)
      assert.ok(scaLead.candidateRoutes.some(r => r.path === '/api/users/forgot-password'), JSON.stringify(scaLead.candidateRoutes))
      const anchored = scaLead.configEvidence.some(e => e.file === 'apps/web/src/collections/Users.ts')
      assert.ok(anchored, 'anchored on the config that enables the surface')

      // 4. Code-guided hypotheses: deterministic sibling-diff dossiers.
      const bySource = (s: string) => res.hypotheses.filter(h => h.evidenceSource === s)
      const diff = bySource('sibling_diff').find(h => h.pathTemplate === '/api/invoices/export')
      assert.ok(diff, `sibling_diff dossier for the unguarded export: ${res.hypotheses.map(h => `${h.evidenceSource}:${h.routeOrAction}`).join(', ')}`)
      assert.equal(diff.origin, API)
      assert.match(diff.appId ?? '', /\/api$/, 'WB-1 app id (<repo>/<app>) carried onto the dossier')
      assert.equal(diff.authState, 'anon')
      const action = bySource('sibling_diff').find(h => h.verificationHint?.actionId === 'purgeProject')
      assert.ok(action, 'server-action anomaly carries a Next-Action verification hint')
      assert.deepEqual(action.verificationHint?.requiredHeaders, ['Next-Action'])

      // 5. relatedFiles resolve through the jailed read_source tool.
      for (const h of [diff, action]) {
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
      const log: DriverLog = { investigatorSystems: [] }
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
      assert.equal(d.mode, 'hunters_stream')
      assert.ok(!JSON.stringify(ev).includes('findMany'), 'telemetry carries no raw source')

      const completed = events.find(e => e.kind === 'v9.option7.completed')
      assert.ok(Number(completed?.detail?.codeAuditHypotheses ?? 0) >= 2, 'pipeline hypotheses reach the engine')
      assert.ok(log.investigatorSystems.some(s => s.includes('source=sibling_diff') && s.includes('/api/invoices/export')),
        'Wave-1 host worker brief carries the sibling-diff dossier')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('WB-4 pipeline: single-app repo makes zero LLM calls and keeps deterministic leads', async () => {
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
      let matrix: WhiteBoxStaticMatrixStats | undefined
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], trivy: 'off',
        onMatrixStats: m => { matrix = m },
      })
      assert.equal(matrix?.mode, 'hunters_stream')
      assert.equal(res.planStats.filesPacked, 0, 'no planner source packing')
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
      const res = await runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [WEB, API], allowedPersonas: ['member_a'], env: {},
        trivyRunner: runner, onMatrixStats: m => { matrix = m },
      })
      assert.ok(matrix)
      assert.equal(matrix.scaApps, 2)
      const deferred = await res.deferredScaResults
      assert.ok(deferred)
      assert.equal(maxInFlight, 1, 'trivy invocations never overlap (1-slot mutex)')
      const statusOf = (app: string) => deferred.find(r => r.appRelPath === app)?.scan.trivy.status
      assert.equal(statusOf('apps/api'), 'error', 'the failed app is surfaced per app')
      assert.equal(statusOf('apps/web'), 'ok', 'a sibling ok never masks the failed app')
      assert.equal(cwds.filter(c => c.endsWith(join('apps', 'api'))).length, 2, 'offline attempt + one online fallback, no unbounded retries')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v9-whitebox-planner.test.ts.
describe('white-box one-shot planner isolation and asset triage', () => {
  test('3: V9-C1 live-turn-driver keeps oneShotPlanner isolation active for submit_whitebox_hypotheses', () => {
    const wbAsset = { assetId: 'asset_whitebox_planner' } as never
    const normAsset = { assetId: 'asset_financial_ledger' } as never
    assert.equal(isOneShotPlannerRequest({ asset: wbAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
    assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['submit_whitebox_hypotheses'] }), true)
    assert.equal(isOneShotPlannerRequest({ asset: normAsset, toolNames: ['http_send', 'complete'] }), false)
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
