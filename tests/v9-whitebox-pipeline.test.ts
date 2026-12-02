/**
 * WB-4: WB-1 (workspace split + static route matrix + sibling-guard diff) -> WB-2 (SCA x config) -> WB-3
 * (sharded per-app auditor) wired end to end through `runWhiteBoxPipeline` and the live v9 cutover hook.
 *
 * Hermetic: synthetic Turborepo fixture, mocked turn driver, mocked `trivy` runner (argv only), stub storage.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { maybeRunV9Option7Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/v9/index.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import type { TrivyRunner } from '../src/server/v9/sca-lockfile-scanner.ts'
import { executeReadSource } from '../src/server/v9/source-tools.ts'
import { runWhiteBoxPipeline, WB_STATIC_MATRIX_EVENT, type WhiteBoxStaticMatrixStats } from '../src/server/v9/whitebox-pipeline.ts'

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
  const prevTrivy = process.env.KOVO_SCA_TRIVY
  process.env.KOVO_SCA_TRIVY = '0'
  try {
    const events: Array<{ kind: string; message: string; detail?: Record<string, unknown> }> = []
    const log: DriverLog = { plannerBranches: [], plannerPrompts: [], investigatorSystems: [] }
    const ok = await maybeRunV9Option7Engine({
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
    if (prevTrivy === undefined) delete process.env.KOVO_SCA_TRIVY
    else process.env.KOVO_SCA_TRIVY = prevTrivy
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
