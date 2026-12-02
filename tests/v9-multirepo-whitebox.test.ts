import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { analyzeRepoAuthXRay } from '../src/server/v9/auth-xray.ts'
import { newParseResult } from '../src/server/v9/auth-xray-parsers.ts'
import {
  correlateRepoOrigins, detectRepoLayout, interleaveFairShare, multiRepoWalkBudget, repoForRelPath,
} from '../src/server/v9/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnDriver } from '../src/server/v9/option7-coordinator.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/v9/whitebox-planner.ts'
import { collectJailedSourceFiles } from '../src/server/v9/whitebox-source-walk.ts'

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
