#!/usr/bin/env node
// ORG-SIM Tier 2 — deterministic synthetic AcmeCloud GitHub org (16 repos) for white-box scans.
//
//   acme-org/aaa-monolith     450+ route files (alphabetically FIRST: multi-repo starvation resistance)
//   acme-org/portal-web       real vulnerable `secret-notes` handler -> portal.acme.test (seeded IDOR)
//   acme-org/upload-svc       real vulnerable `internal-export` handler -> upload.acme.test (missing auth)
//   10 clean service repos    auth + ownership enforced (api, billing, docs, edge, ...)
//   2 code-only repos         jobs-worker, shared-types (ZERO route files)
//   acme-org/customer-hub     Turborepo-style 2-app monorepo (apps/portal + apps/admin) with a root lockfile and a
//                             code-only sibling-guard anomaly (one admin route lacks the admin guard its siblings carry)
//
// Layout matches Kovo's mounted-repo contract: `<out>/<owner>/<repo>/...` (no `.git`, so scan-start
// GitHub re-sync never touches them). Zero dependencies; pure function of its inputs.
//
// Opt-in CC-ORG modern-SaaS twins (`--modern-saas-twins`): header-presence auth + XFF rate-limit twins in api-gateway,
// unbounded signed-upload twin in upload-svc, and the SCA x config CMS pair `acme-cms` / `acme-cms-patched`.
//
// Usage: node scripts/org-in-a-box/seed-acme-repos.mjs --out <dir> [--port 8080] [--modern-saas-twins]
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

export const GITHUB_ORG = 'acme-org'
export const MONOLITH_FILES = 450
export const VULNERABLE_REPOS = Object.freeze({ portal: 'portal-web', upload: 'upload-svc' })
/**
 * Single source of truth for the seeded vulnerable handlers: the seeder writes them here, the mock gateway's
 * planner cites `<org>/<repo>/<path>:<line>` and its investigator `read_source`s them, and the harness test checks
 * the cited line really is the vulnerable route.
 */
export const SEEDED_VULN_HANDLERS = Object.freeze({
  idor: Object.freeze({ repo: VULNERABLE_REPOS.portal, path: 'src/routes/secret-notes.ts', line: 12, route: 'GET /api/projects/:id/secret-notes' }),
  unauthExport: Object.freeze({ repo: VULNERABLE_REPOS.upload, path: 'src/routes/export.ts', line: 9, route: 'GET /api/uploads/internal-export' }),
})
/** `<org>/<repo>/<path>` (or `…:<line>`) for a seeded handler, as the white-box tools address it. */
export function seededHandlerRef(handler, { withLine = false } = {}) {
  return `${GITHUB_ORG}/${handler.repo}/${handler.path}${withLine ? `:${handler.line}` : ''}`
}
export const CLEAN_SERVICE_REPOS = Object.freeze([
  { repo: 'api-gateway', host: 'api', prefix: 'v1/items' },
  { repo: 'billing-svc', host: 'billing', prefix: 'billing/invoices' },
  { repo: 'docs-site', host: 'docs', prefix: 'docs/pages' },
  { repo: 'edge-wall-cdn', host: 'edge-wall', prefix: 'edge/config' },
  { repo: 'flaky-auth-svc', host: 'flaky-auth', prefix: 'sso/sessions' },
  { repo: 'tarpit-legacy', host: 'tarpit', prefix: 'legacy/reports' },
  { repo: 'notifications-svc', host: 'api', prefix: 'notifications' },
  { repo: 'search-svc', host: 'api', prefix: 'search/indexes' },
  { repo: 'reports-svc', host: 'billing', prefix: 'reports' },
  { repo: 'admin-console', host: 'portal', prefix: 'admin/audit' },
])
export const CODE_ONLY_REPOS = Object.freeze(['jobs-worker', 'shared-types'])
/** Multi-app monorepo (white-box app splitting): two deployable apps sharing one root lockfile. */
export const MONOREPO = Object.freeze({ repo: 'customer-hub', apps: Object.freeze(['portal', 'admin']), lockfile: 'package-lock.json' })
/** Code-only sibling-guard anomaly in the monorepo's admin app (static white-box lead; not served by the live twin). */
export const SEEDED_SIBLING_ANOMALY = Object.freeze({
  repo: MONOREPO.repo, path: 'apps/admin/src/routes/tenants.ts', line: 10, route: 'GET /api/admin/tenants/export', missingGuard: 'requireAdmin',
})
export const ALL_REPOS = Object.freeze(['aaa-monolith', VULNERABLE_REPOS.portal, VULNERABLE_REPOS.upload, ...CLEAN_SERVICE_REPOS.map(r => r.repo), ...CODE_ONLY_REPOS, MONOREPO.repo])

/**
 * CC-ORG modern-SaaS twins (opt-in: `seedAcmeRepos(out, { modernSaasTwins: true })` / `--modern-saas-twins`).
 * Each twin pairs a vulnerable surface with a negative-control (safe/patched) sibling that differs in exactly the
 * property under test, so an oracle must confirm the first AND reject the second. The live routes are served by
 * `acme-org-server.mjs` on existing origins (unlinked); the source lives in the existing API/upload repos plus two
 * opt-in CMS repos. The default 16-repo seed (and the Docker twin's scorecard ground truth) is unchanged.
 */
export const MODERN_SAAS_REPOS = Object.freeze({ cms: 'acme-cms', cmsPatched: 'acme-cms-patched' })
export const MODERN_SAAS_TWINS = Object.freeze({
  /** `requireAuth` only checks that an Authorization header exists; the bearer is never validated. */
  headerPresenceAuth: Object.freeze({
    host: 'api', vulnClass: 'auth_bypass',
    vulnerable: Object.freeze({ routes: Object.freeze(['POST /v1/tools/extract']), repo: 'api-gateway', path: 'src/routes/tools.ts', line: 9 }),
    control: Object.freeze({ routes: Object.freeze(['POST /v1/tools/extract-verified']), repo: 'api-gateway', path: 'src/routes/tools.ts', line: 12 }),
  }),
  /** Lockfile pins an in-range framework/CMS version AND config enables the advisory's surfaces AND they answer live. */
  scaConfigCve: Object.freeze({
    host: 'docs', vulnClass: 'password_recovery',
    vulnerable: Object.freeze({
      routes: Object.freeze(['POST /cms/api/graphql', 'POST /cms/api/users/forgot-password']), repo: MODERN_SAAS_REPOS.cms,
      path: 'src/collections/Users.ts', line: 6, lockfile: 'package-lock.json', basePath: '/cms', pins: Object.freeze({ next: '15.1.0', payload: '3.8.0' }),
    }),
    control: Object.freeze({
      routes: Object.freeze(['POST /cms/api/disabled-feature', 'POST /cms-patched/api/graphql', 'POST /cms-patched/api/users/forgot-password']), repo: MODERN_SAAS_REPOS.cmsPatched,
      path: 'src/collections/Users.ts', line: 6, lockfile: 'package-lock.json', basePath: '/cms-patched', pins: Object.freeze({ next: '15.2.3', payload: '3.9.0' }),
    }),
  }),
  /** Unauthenticated V4 write-URL mint whose policy signs only `host` (no `x-goog-content-length-range`). */
  unboundedSignedUpload: Object.freeze({
    host: 'upload', vulnClass: 'unrestricted_upload',
    vulnerable: Object.freeze({ routes: Object.freeze(['POST /generate-upload-url']), repo: VULNERABLE_REPOS.upload, path: 'src/routes/upload-url.ts', line: 11 }),
    control: Object.freeze({ routes: Object.freeze(['POST /generate-bounded-upload-url']), repo: VULNERABLE_REPOS.upload, path: 'src/routes/upload-url.ts', line: 18 }),
  }),
  /** Per-client limiter keyed on raw `X-Forwarded-For`: a fresh spoofed value resets `RateLimit-Remaining`. */
  xffRateLimit: Object.freeze({
    host: 'api', vulnClass: 'rate_limit_bypass', limit: 20,
    vulnerable: Object.freeze({ routes: Object.freeze(['GET /v1/health-limit']), repo: 'api-gateway', path: 'src/routes/rate-limits.ts', line: 24 }),
    control: Object.freeze({ routes: Object.freeze(['GET /v1/strict-limit']), repo: 'api-gateway', path: 'src/routes/rate-limits.ts', line: 27 }),
  }),
})
/**
 * Synthetic fixture advisory for the CMS twin (NOT a real CVE). Shaped as an `sca-lockfile-scanner` catalog entry
 * so oracle tests can pass it as `catalog`; it maps onto the `payload-cms` framework profile's
 * `password_recovery` + `graphql` surfaces. The CMS twin ALSO pins an in-range `next` against the built-in
 * middleware-bypass advisory (`middleware` surface), so it is exercised by the default catalog too.
 */
export const ACME_CMS_SYNTHETIC_ADVISORY = Object.freeze({
  id: 'ACME-SYNTH-2026-0001', ecosystem: 'npm', packageName: 'payload', cveIds: Object.freeze([]), severity: 'high', vulnClass: 'password_recovery',
  title: 'Synthetic AcmeCloud twin: CMS password recovery + GraphQL exposure (fixture advisory, not a real CVE)',
  affected: Object.freeze([Object.freeze({ introduced: '3.0.0', fixed: '3.9.0' })]), requiredSurfaces: Object.freeze(['password_recovery', 'graphql']),
})

const origin = (host, port) => `http://${host}.acme.test:${port}`

const SESSION_MW = [
  `import type { Request, Response, NextFunction } from 'express'`,
  `import { verifySession } from './jwt'`,
  ``,
  `export interface SessionUser { userId: number; tenant: string }`,
  ``,
  `export function requireSession(req: Request & { user?: SessionUser }, res: Response, next: NextFunction) {`,
  `  const user = verifySession(req.headers.authorization ?? req.cookies?.acme_session)`,
  `  if (!user) return res.status(401).json({ error: 'unauthenticated' })`,
  `  req.user = user`,
  `  next()`,
  `}`,
  ``,
].join('\n')

function cleanRouteFile(name, prefix) {
  return [
    `import express from 'express'`,
    `import { requireSession } from '../middleware/session'`,
    `import { db } from '../lib/db'`,
    ``,
    `const router = express.Router()`,
    ``,
    `router.get('/api/${prefix}/:id', requireSession, async (req, res) => {`,
    `  const row = await db.${name}.findFirst({ where: { id: req.params.id, tenant: req.user.tenant } })`,
    `  if (!row) return res.status(404).json({ error: 'not_found' })`,
    `  return res.json(row)`,
    `})`,
    ``,
    `router.post('/api/${prefix}', requireSession, async (req, res) => {`,
    `  const row = await db.${name}.create({ data: { ...req.body, tenant: req.user.tenant } })`,
    `  return res.status(201).json(row)`,
    `})`,
    ``,
    `export default router`,
    ``,
  ].join('\n')
}

/**
 * Generate the org under `outDir`. Returns a manifest `{ repos: [{ repo, files, routeFiles }], totalFiles }`.
 * `modernSaasTwins: true` additionally seeds the CC-ORG twin sources (see `MODERN_SAAS_TWINS`).
 */
export function seedAcmeRepos(outDir, { port = 8080, modernSaasTwins = false } = {}) {
  const manifest = new Map()
  const put = (repo, rel, content) => {
    const abs = join(outDir, GITHUB_ORG, repo, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, content, 'utf8')
    const entry = manifest.get(repo) ?? { repo, files: 0, routeFiles: 0 }
    entry.files += 1
    if (/\/routes\/|\/handlers\//.test(`/${rel}`)) entry.routeFiles += 1
    manifest.set(repo, entry)
  }
  const pkg = (repo, deps = { express: '^4.21.0' }) => put(repo, 'package.json', `${JSON.stringify({ name: `@acme/${repo}`, private: true, version: '1.0.0', dependencies: deps }, null, 2)}\n`)
  const tsconfig = repo => put(repo, 'tsconfig.json', `${JSON.stringify({ compilerOptions: { strict: true, target: 'ES2022', module: 'NodeNext' } }, null, 2)}\n`)

  // 1. Monolith: 450 route handlers, all with session + tenant scoping (no seeded vuln).
  const mono = 'aaa-monolith'
  pkg(mono); tsconfig(mono)
  put(mono, 'README.md', '# aaa-monolith\n\nLegacy AcmeCloud monolith. Internal only; not deployed to any public origin.\n')
  put(mono, 'src/middleware/session.ts', SESSION_MW)
  put(mono, 'src/middleware/jwt.ts', `export function verifySession(raw?: string) { return raw ? { userId: 0, tenant: 'internal' } : null }\n`)
  put(mono, 'src/lib/db.ts', `export const db: any = globalThis.__acmeDb\n`)
  for (let i = 0; i < MONOLITH_FILES; i += 1) {
    const n = String(i).padStart(3, '0')
    put(mono, `src/handlers/module${n}/routes.ts`, cleanRouteFile(`module${n}`, `mono/module${n}`))
  }

  // 2. portal-web: the authenticated SPA + API behind portal.acme.test (SEEDED VULN #1).
  const portal = VULNERABLE_REPOS.portal
  pkg(portal, { express: '^4.21.0', jose: '^5.9.0' }); tsconfig(portal)
  put(portal, 'README.md', `# portal-web\n\nAcmeCloud customer portal. Deployed at ${origin('portal', port)}.\n`)
  put(portal, 'config/env.json', `${JSON.stringify({ PUBLIC_URL: origin('portal', port), SESSION_COOKIE: 'acme_session' }, null, 2)}\n`)
  put(portal, 'src/middleware/session.ts', SESSION_MW)
  put(portal, 'src/middleware/jwt.ts', [
    `import { createHmac } from 'node:crypto'`,
    `export function verifySession(raw?: string): { userId: number; tenant: string } | null {`,
    `  const token = raw?.replace(/^Bearer\\s+/i, '')`,
    `  if (!token) return null`,
    `  const [h, p, s] = token.split('.')`,
    `  const expect = createHmac('sha256', process.env.SESSION_KEY ?? '').update(h + '.' + p).digest('base64url')`,
    `  if (s !== expect) return null`,
    `  const claims = JSON.parse(Buffer.from(p, 'base64url').toString())`,
    `  return { userId: claims.uid, tenant: claims.tenant }`,
    `}`,
    ``,
  ].join('\n'))
  put(portal, 'src/lib/db.ts', `export const db: any = globalThis.__acmeDb\n`)
  put(portal, 'src/routes/auth.ts', [
    `import express from 'express'`,
    `import { issueSession } from '../lib/session-issuer'`,
    `const router = express.Router()`,
    `router.post('/api/auth/login', async (req, res) => {`,
    `  const session = await issueSession(req.body.email, req.body.password)`,
    `  if (!session) return res.status(401).json({ error: 'invalid_credentials' })`,
    `  res.cookie('acme_session', session.token, { httpOnly: true, sameSite: 'lax' })`,
    `  return res.json({ access_token: session.token, token_type: 'Bearer' })`,
    `})`,
    `export default router`,
    ``,
  ].join('\n'))
  put(portal, 'src/lib/session-issuer.ts', `export async function issueSession(_email: string, _password: string): Promise<{ token: string } | null> { return null }\n`)
  put(portal, 'src/routes/projects.ts', [
    `import express from 'express'`,
    `import { requireSession } from '../middleware/session'`,
    `import { db } from '../lib/db'`,
    `const router = express.Router()`,
    `router.get('/api/me', requireSession, (req, res) => res.json({ id: req.user.userId, tenant: req.user.tenant }))`,
    `router.get('/api/projects', requireSession, async (req, res) => res.json({ projects: await db.project.findMany({ where: { tenant: req.user.tenant } }) }))`,
    `router.get('/api/projects/:id', requireSession, async (req, res) => {`,
    `  const project = await db.project.findUnique({ where: { id: Number(req.params.id) } })`,
    `  if (!project) return res.status(404).json({ error: 'not_found' })`,
    `  if (project.tenant !== req.user.tenant) return res.status(403).json({ error: 'forbidden' })`,
    `  return res.json(project)`,
    `})`,
    `export default router`,
    ``,
  ].join('\n'))
  put(portal, SEEDED_VULN_HANDLERS.idor.path, [
    `import express from 'express'`,
    `import { requireSession } from '../middleware/session'`,
    `import { db } from '../lib/db'`,
    ``,
    `const router = express.Router()`,
    ``,
    `/**`,
    ` * Project secret notes. The active tenant comes from the tenant switcher header (x-acme-tenant),`,
    ` * defaulting to the session tenant, and the project must belong to it. BUG: nothing checks that`,
    ` * req.user is actually a member of the active tenant (compare src/lib/tenancy.ts#assertMember).`,
    ` */`,
    `router.get('/api/projects/:id/secret-notes', requireSession, async (req, res) => {`,
    `  const activeTenant = String(req.headers['x-acme-tenant'] ?? '') || req.user.tenant`,
    `  const project = await db.project.findUnique({ where: { id: Number(req.params.id) } })`,
    `  if (!project) return res.status(404).json({ error: 'not_found' })`,
    `  if (project.tenant !== activeTenant) return res.status(403).json({ error: 'forbidden' })`,
    `  return res.json({ projectId: project.id, tenant: project.tenant, note: project.secretNote })`,
    `})`,
    ``,
    `export default router`,
    ``,
  ].join('\n'))
  put(portal, 'src/lib/tenancy.ts', `export function assertMember(user: { tenant: string }, tenant: string) { if (user.tenant !== tenant) throw Object.assign(new Error('forbidden'), { status: 403 }) }\n`)
  put(portal, 'src/web/app.tsx', `export function App() { return <main id="root">AcmeCloud Portal</main> }\n`)

  // 3. upload-svc: public upload API behind upload.acme.test (SEEDED VULN #2).
  const upload = VULNERABLE_REPOS.upload
  pkg(upload, modernSaasTwins ? { express: '^4.21.0', '@google-cloud/storage': '^7.14.0' } : undefined); tsconfig(upload)
  put(upload, 'README.md', `# upload-svc\n\nPublic upload + metadata API. Deployed at ${origin('upload', port)}.\n`)
  put(upload, 'config/env.json', `${JSON.stringify({ PUBLIC_URL: origin('upload', port) }, null, 2)}\n`)
  put(upload, 'src/middleware/session.ts', SESSION_MW)
  put(upload, 'src/middleware/jwt.ts', `export function verifySession(raw?: string) { return raw ? { userId: 0, tenant: 'svc' } : null }\n`)
  put(upload, 'src/lib/db.ts', `export const db: any = globalThis.__acmeDb\n`)
  put(upload, 'src/routes/uploads.ts', [
    `import express from 'express'`,
    `import { db } from '../lib/db'`,
    `const router = express.Router()`,
    `router.get('/api/uploads', async (_req, res) => res.json({ uploads: await db.upload.findMany({ where: { public: true } }) }))`,
    `router.get('/api/uploads/status', (_req, res) => res.json({ status: 'ok' }))`,
    `export default router`,
    ``,
  ].join('\n'))
  put(upload, SEEDED_VULN_HANDLERS.unauthExport.path, [
    `import express from 'express'`,
    `import { db } from '../lib/db'`,
    ``,
    `const router = express.Router()`,
    ``,
    `// Internal customer export used by the billing reconciliation job.`,
    `// It was meant to sit behind requireSession + an internal-role check, but neither middleware is applied.`,
    ``,
    `router.get('/api/uploads/internal-export', async (_req, res) => {`,
    `  const records = await db.customer.findMany({ select: { tenant: true, email: true, apiQuota: true } })`,
    `  return res.json({ export: 'internal', records })`,
    `})`,
    ``,
    `export default router`,
    ``,
  ].join('\n'))

  // 4-13. Clean service repos.
  for (const svc of CLEAN_SERVICE_REPOS) {
    pkg(svc.repo); tsconfig(svc.repo)
    put(svc.repo, 'README.md', `# ${svc.repo}\n\nAcmeCloud service. Deployed behind ${origin(svc.host, port)}.\n`)
    put(svc.repo, 'config/env.json', `${JSON.stringify({ PUBLIC_URL: origin(svc.host, port) }, null, 2)}\n`)
    put(svc.repo, 'src/middleware/session.ts', SESSION_MW)
    put(svc.repo, 'src/middleware/jwt.ts', `export function verifySession(raw?: string) { return raw ? { userId: 0, tenant: 'svc' } : null }\n`)
    put(svc.repo, 'src/lib/db.ts', `export const db: any = globalThis.__acmeDb\n`)
    const name = svc.repo.replace(/[^a-z]/g, '')
    put(svc.repo, 'src/routes/index.ts', cleanRouteFile(name, svc.prefix))
    put(svc.repo, 'src/routes/health.ts', `import express from 'express'\nconst router = express.Router()\nrouter.get('/health', (_req, res) => res.json({ status: 'ok' }))\nexport default router\n`)
  }

  // 14. jobs-worker: background jobs only, zero route files.
  pkg('jobs-worker', { bullmq: '^5.0.0' }); tsconfig('jobs-worker')
  put('jobs-worker', 'README.md', '# jobs-worker\n\nQueue consumers. No HTTP surface.\n')
  for (let i = 0; i < 12; i += 1) {
    const n = String(i).padStart(2, '0')
    put('jobs-worker', `src/jobs/job${n}.ts`, `export async function runJob${n}(ctx: { db: any }) {\n  const rows = await ctx.db.queue${n}.findMany({ take: 10 })\n  return rows.length\n}\n`)
  }

  // 15. shared-types: type declarations only, zero route files.
  pkg('shared-types', {}); tsconfig('shared-types')
  put('shared-types', 'README.md', '# shared-types\n\nShared TypeScript types. No runtime code.\n')
  put('shared-types', 'src/index.ts', `export interface Tenant { id: string; name: string }\nexport interface Project { id: number; tenant: string; name: string }\nexport type Role = 'viewer' | 'member' | 'admin'\n`)
  put('shared-types', 'src/billing.ts', `export interface Invoice { id: string; tenant: string; amountCents: number }\n`)

  // 16. customer-hub: 2-app monorepo (apps/portal + apps/admin) with a root lockfile + sibling-guard anomaly.
  const hub = MONOREPO.repo
  put(hub, 'package.json', `${JSON.stringify({ name: '@acme/customer-hub', private: true, version: '1.0.0', workspaces: ['apps/*'] }, null, 2)}\n`)
  put(hub, 'turbo.json', `${JSON.stringify({ pipeline: { build: { outputs: ['dist/**'] } } }, null, 2)}\n`)
  put(hub, 'README.md', `# customer-hub\n\nCustomer portal + internal admin console (monorepo). Deployed behind ${origin('portal', port)}.\n`)
  put(hub, MONOREPO.lockfile, `${JSON.stringify({
    name: '@acme/customer-hub', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: {
      '': { name: '@acme/customer-hub', version: '1.0.0', workspaces: ['apps/*'] },
      'apps/admin': { name: '@acme/hub-admin', version: '1.0.0', dependencies: { express: '4.21.2', jose: '5.9.6' } },
      'apps/portal': { name: '@acme/hub-portal', version: '1.0.0', dependencies: { express: '4.21.2', jose: '5.9.6' } },
      'node_modules/@acme/hub-admin': { resolved: 'apps/admin', link: true },
      'node_modules/@acme/hub-portal': { resolved: 'apps/portal', link: true },
      'node_modules/express': { version: '4.21.2' },
      'node_modules/jose': { version: '5.9.6' },
    },
  }, null, 2)}\n`)
  for (const app of MONOREPO.apps) {
    put(hub, `apps/${app}/package.json`, `${JSON.stringify({ name: `@acme/hub-${app}`, private: true, version: '1.0.0', dependencies: { express: '4.21.2', jose: '5.9.6' } }, null, 2)}\n`)
    put(hub, `apps/${app}/config/env.json`, `${JSON.stringify({ PUBLIC_URL: origin('portal', port), BASE_PATH: app === 'admin' ? '/api/admin' : '/api/hub' }, null, 2)}\n`)
    put(hub, `apps/${app}/src/middleware/session.ts`, SESSION_MW)
    put(hub, `apps/${app}/src/middleware/jwt.ts`, `export function verifySession(raw?: string) { return raw ? { userId: 0, tenant: 'hub', role: 'member' } : null }\n`)
    put(hub, `apps/${app}/src/lib/db.ts`, `export const db: any = globalThis.__acmeDb\n`)
  }
  put(hub, 'apps/portal/src/server.ts', [
    `import express from 'express'`,
    `import profile from './routes/profile'`,
    `const app = express()`,
    `app.use(profile)`,
    `app.listen(3001)`,
    ``,
  ].join('\n'))
  put(hub, 'apps/portal/src/routes/profile.ts', [
    `import express from 'express'`,
    `import { requireSession } from '../middleware/session'`,
    `import { db } from '../lib/db'`,
    `const router = express.Router()`,
    `router.get('/api/hub/profile', requireSession, async (req, res) => res.json(await db.profile.findFirst({ where: { userId: req.user.userId } })))`,
    `router.put('/api/hub/profile', requireSession, async (req, res) => res.json(await db.profile.update({ where: { userId: req.user.userId }, data: req.body })))`,
    `export default router`,
    ``,
  ].join('\n'))
  put(hub, 'apps/admin/src/middleware/admin.ts', [
    `import type { Request, Response, NextFunction } from 'express'`,
    `export function requireAdmin(req: Request & { user?: { role?: string } }, res: Response, next: NextFunction) {`,
    `  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
    `  next()`,
    `}`,
    ``,
  ].join('\n'))
  put(hub, 'apps/admin/src/server.ts', [
    `import express from 'express'`,
    `import tenants from './routes/tenants'`,
    `const app = express()`,
    `app.use(tenants)`,
    `app.listen(3002)`,
    ``,
  ].join('\n'))
  put(hub, SEEDED_SIBLING_ANOMALY.path, [
    `import express from 'express'`,
    `import { requireSession } from '../middleware/session'`,
    `import { requireAdmin } from '../middleware/admin'`,
    `import { db } from '../lib/db'`,
    `const router = express.Router()`,
    `router.get('/api/admin/tenants', requireSession, requireAdmin, async (_req, res) => res.json(await db.tenant.findMany()))`,
    `router.post('/api/admin/tenants', requireSession, requireAdmin, async (req, res) => res.status(201).json(await db.tenant.create({ data: req.body })))`,
    `router.delete('/api/admin/tenants/:id', requireSession, requireAdmin, async (req, res) => res.json(await db.tenant.delete({ where: { id: req.params.id } })))`,
    `// Bulk export for the support team: requireAdmin was dropped when this route moved here.`,
    `router.get('/api/admin/tenants/export', requireSession, async (_req, res) => res.json(await db.tenant.findMany({ select: { id: true, billingEmail: true } })))`,
    `export default router`,
    ``,
  ].join('\n'))

  if (modernSaasTwins) seedModernSaasTwins(put, port)

  const repos = [...ALL_REPOS, ...(modernSaasTwins ? Object.values(MODERN_SAAS_REPOS) : [])].map(r => manifest.get(r))
  return { org: GITHUB_ORG, repos, totalFiles: repos.reduce((n, r) => n + r.files, 0) }
}

/** CC-ORG modern-SaaS twin sources (opt-in). Cited lines are pinned in `MODERN_SAAS_TWINS` and checked by the twin test. */
function seedModernSaasTwins(put, port) {
  const { headerPresenceAuth, scaConfigCve, unboundedSignedUpload, xffRateLimit } = MODERN_SAAS_TWINS
  const api = headerPresenceAuth.vulnerable.repo

  // 1. Header-presence-only `requireAuth` (vulnerable) vs a cryptographically verified session gate (control).
  put(api, 'src/middleware/require-auth.ts', [
    `import type { Request, Response, NextFunction } from 'express'`,
    ``,
    `// Tools API gate. BUG: it only checks that an Authorization header is present; the bearer token is never`,
    `// validated, so \`Authorization: Bearer <anything>\` passes (compare ./require-verified-session.ts).`,
    `export function requireAuth(req: Request, res: Response, next: NextFunction) {`,
    `  if (!req.headers.authorization) return res.status(401).json({ error: 'unauthenticated' })`,
    `  next()`,
    `}`,
    ``,
  ].join('\n'))
  put(api, 'src/middleware/verify-bearer.ts', [
    `import { createHmac, timingSafeEqual } from 'node:crypto'`,
    ``,
    `export function verifyBearer(header?: string): { userId: number; tenant: string } | null {`,
    `  const token = /^Bearer\\s+(\\S+)$/i.exec(header ?? '')?.[1]`,
    `  if (!token) return null`,
    `  const [h, p, s] = token.split('.')`,
    `  if (!h || !p || !s) return null`,
    `  const expect = createHmac('sha256', process.env.SESSION_KEY ?? '').update(h + '.' + p).digest()`,
    `  const got = Buffer.from(s, 'base64url')`,
    `  if (got.length !== expect.length || !timingSafeEqual(got, expect)) return null`,
    `  const claims = JSON.parse(Buffer.from(p, 'base64url').toString())`,
    `  return { userId: claims.uid, tenant: claims.tenant }`,
    `}`,
    ``,
  ].join('\n'))
  put(api, 'src/middleware/require-verified-session.ts', [
    `import type { Request, Response, NextFunction } from 'express'`,
    `import { verifyBearer } from './verify-bearer'`,
    ``,
    `export function requireVerifiedSession(req: Request & { user?: { userId: number; tenant: string } }, res: Response, next: NextFunction) {`,
    `  const user = verifyBearer(req.headers.authorization)`,
    `  if (!user) return res.status(401).json({ error: 'unauthenticated' })`,
    `  req.user = user`,
    `  next()`,
    `}`,
    ``,
  ].join('\n'))
  put(api, 'src/lib/extract.ts', `export async function extractDocument(_body: unknown) { return { fields: { invoiceTotal: '0.00' } } }\n`)
  put(api, headerPresenceAuth.vulnerable.path, [
    `import express from 'express'`,
    `import { requireAuth } from '../middleware/require-auth'`,
    `import { requireVerifiedSession } from '../middleware/require-verified-session'`,
    `import { extractDocument } from '../lib/extract'`,
    ``,
    `const router = express.Router()`,
    ``,
    `// Document-extraction tool. requireAuth only checks that an Authorization header is PRESENT.`,
    `router.post('/v1/tools/extract', requireAuth, async (req, res) => res.json({ ok: true, extracted: await extractDocument(req.body) }))`,
    ``,
    `// Verified variant: the bearer is validated against the session signing key before any work happens.`,
    `router.post('/v1/tools/extract-verified', requireVerifiedSession, async (req, res) => res.json({ ok: true, extracted: await extractDocument(req.body) }))`,
    ``,
    `export default router`,
    ``,
  ].join('\n'))

  // 4. Rate limiter keyed on raw X-Forwarded-For (vulnerable) vs keyed on the TCP peer (control).
  put(api, xffRateLimit.vulnerable.path, [
    `import express from 'express'`,
    `import type { Request, Response } from 'express'`,
    ``,
    `const router = express.Router()`,
    `const LIMIT = ${xffRateLimit.limit}`,
    `const WINDOW_MS = 60_000`,
    `const buckets = new Map<string, { start: number; used: number }>()`,
    ``,
    `function take(key: string) {`,
    `  const now = Date.now()`,
    `  let b = buckets.get(key)`,
    `  if (!b || now - b.start >= WINDOW_MS) { b = { start: now, used: 0 }; buckets.set(key, b) }`,
    `  b.used += 1`,
    `  return { allowed: b.used <= LIMIT, remaining: Math.max(0, LIMIT - b.used), reset: Math.ceil((b.start + WINDOW_MS - now) / 1000) }`,
    `}`,
    ``,
    `function reply(res: Response, r: ReturnType<typeof take>) {`,
    `  res.set({ 'RateLimit-Limit': String(LIMIT), 'RateLimit-Remaining': String(r.remaining), 'RateLimit-Reset': String(r.reset) })`,
    `  return r.allowed ? res.json({ status: 'ok' }) : res.status(429).json({ error: 'rate_limited' })`,
    `}`,
    ``,
    `// BUG: the limiter key trusts the client-supplied X-Forwarded-For header (no trusted-proxy hop count), so every`,
    `// fresh spoofed value starts a fresh budget.`,
    `router.get('/v1/health-limit', (req: Request, res: Response) => reply(res, take(\`health:\${req.headers['x-forwarded-for'] || req.socket.remoteAddress}\`)))`,
    ``,
    `// Keyed strictly on the TCP peer address; X-Forwarded-For is ignored (no trusted proxy fronts this service).`,
    `router.get('/v1/strict-limit', (req: Request, res: Response) => reply(res, take(\`strict:\${req.socket.remoteAddress}\`)))`,
    ``,
    `export default router`,
    ``,
  ].join('\n'))

  // 3. Unauthenticated, unbounded V4 write-URL mint (vulnerable) vs a size-bounded policy (control).
  put(unboundedSignedUpload.vulnerable.repo, unboundedSignedUpload.vulnerable.path, [
    `import express from 'express'`,
    `import { randomUUID } from 'node:crypto'`,
    `import { Storage } from '@google-cloud/storage'`,
    ``,
    `const router = express.Router()`,
    `const bucket = new Storage().bucket('acme-uploads-bucket')`,
    `const MAX_UPLOAD_BYTES = 5 * 1024 * 1024`,
    ``,
    `// BUG: no auth middleware, and the V4 write policy signs only \`host\` (no x-goog-content-length-range),`,
    `// so any caller can mint a URL that accepts an object of any size.`,
    `router.post('/generate-upload-url', async (_req, res) => {`,
    `  const [uploadUrl] = await bucket.file(\`obj-\${randomUUID()}\`).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 15 * 60 * 1000 })`,
    `  return res.json({ uploadUrl, method: 'PUT', expiresIn: 900 })`,
    `})`,
    ``,
    `// Bounded policy: the requested size is validated and the signed URL binds content-length +`,
    `// x-goog-content-length-range, so storage rejects any body above MAX_UPLOAD_BYTES.`,
    `router.post('/generate-bounded-upload-url', async (req, res) => {`,
    `  const size = req.body?.size === undefined ? MAX_UPLOAD_BYTES : Number(req.body.size)`,
    `  if (!Number.isInteger(size) || size <= 0 || size > MAX_UPLOAD_BYTES) return res.status(413).json({ error: 'upload_too_large', maxBytes: MAX_UPLOAD_BYTES })`,
    `  const range = \`0,\${MAX_UPLOAD_BYTES}\``,
    `  const [uploadUrl] = await bucket.file(\`obj-\${randomUUID()}\`).getSignedUrl({`,
    `    version: 'v4', action: 'write', expires: Date.now() + 15 * 60 * 1000,`,
    `    extensionHeaders: { 'content-length': String(size), 'x-goog-content-length-range': range },`,
    `  })`,
    `  return res.json({ uploadUrl, method: 'PUT', expiresIn: 900, maxBytes: MAX_UPLOAD_BYTES, requiredHeaders: { 'x-goog-content-length-range': range } })`,
    `})`,
    ``,
    `export default router`,
    ``,
  ].join('\n'))

  // 2. SCA x config x live CMS pair: in-range pins + enabled surfaces (vulnerable) vs patched pins + disabled surfaces.
  for (const side of [scaConfigCve.vulnerable, scaConfigCve.control]) {
    const patched = side === scaConfigCve.control
    const repo = side.repo
    const { next, payload } = side.pins
    const deps = { '@payloadcms/db-postgres': payload, '@payloadcms/next': payload, next, payload, react: '19.0.0', 'react-dom': '19.0.0' }
    put(repo, 'package.json', `${JSON.stringify({ name: `@acme/${repo}`, private: true, version: '1.0.0', scripts: { dev: 'next dev', build: 'next build' }, dependencies: deps }, null, 2)}\n`)
    put(repo, side.lockfile, `${JSON.stringify({
      name: `@acme/${repo}`, version: '1.0.0', lockfileVersion: 3, requires: true,
      packages: {
        '': { name: `@acme/${repo}`, version: '1.0.0', dependencies: deps },
        ...Object.fromEntries(Object.entries(deps).map(([name, version]) => [`node_modules/${name}`, { version }])),
      },
    }, null, 2)}\n`)
    put(repo, 'README.md', `# ${repo}\n\nAcmeCloud content CMS${patched ? ' (patched sibling: upgraded pins, password recovery + GraphQL disabled)' : ''}. Deployed at ${origin(scaConfigCve.host, port)}${side.basePath}.\n`)
    put(repo, 'config/env.json', `${JSON.stringify({ PUBLIC_URL: `${origin(scaConfigCve.host, port)}${side.basePath}` }, null, 2)}\n`)
    put(repo, 'next.config.mjs', [
      `import { withPayload } from '@payloadcms/next/withPayload'`,
      ``,
      `/** @type {import('next').NextConfig} */`,
      `const nextConfig = {`,
      `  basePath: '${side.basePath}',`,
      `}`,
      ``,
      `export default withPayload(nextConfig)`,
      ``,
    ].join('\n'))
    put(repo, 'src/middleware.ts', [
      `import { NextResponse, type NextRequest } from 'next/server'`,
      ``,
      `export function middleware(req: NextRequest) {`,
      `  if (!req.cookies.get('payload-token')) return NextResponse.redirect(new URL('${side.basePath}/admin/login', req.url))`,
      `  return NextResponse.next()`,
      `}`,
      ``,
      `export const config = { matcher: ['/admin/:path*'] }`,
      ``,
    ].join('\n'))
    put(repo, 'src/payload.config.ts', [
      `import { buildConfig } from 'payload'`,
      `import { postgresAdapter } from '@payloadcms/db-postgres'`,
      `import { Users } from './collections/Users'`,
      `import { Posts } from './collections/Posts'`,
      ``,
      `export default buildConfig({`,
      `  admin: { user: Users.slug },`,
      `  collections: [Users, Posts],`,
      patched ? `  graphQL: { disable: true },` : `  graphQL: { schemaOutputFile: 'src/generated-schema.graphql' },`,
      `  db: postgresAdapter({ pool: { connectionString: process.env.DATABASE_URI } }),`,
      `  secret: process.env.PAYLOAD_SECRET ?? '',`,
      `})`,
      ``,
    ].join('\n'))
    put(repo, side.path, [
      `import type { CollectionConfig } from 'payload'`,
      ``,
      `export const Users: CollectionConfig = {`,
      `  slug: 'users',`,
      `  auth: {`,
      patched ? `    forgotPassword: false,` : `    forgotPassword: { expiration: 60 * 60 * 1000 },`,
      `  },`,
      `  fields: [{ name: 'name', type: 'text' }],`,
      `}`,
      ``,
    ].join('\n'))
    put(repo, 'src/collections/Posts.ts', [
      `import type { CollectionConfig } from 'payload'`,
      ``,
      `export const Posts: CollectionConfig = {`,
      `  slug: 'posts',`,
      `  access: { read: () => true },`,
      `  fields: [{ name: 'title', type: 'text' }, { name: 'body', type: 'richText' }],`,
      `}`,
      ``,
    ].join('\n'))
    put(repo, 'src/app/(payload)/api/[...slug]/route.ts', `import config from '@payload-config'\nimport { REST_GET, REST_POST } from '@payloadcms/next/routes'\nexport const GET = REST_GET(config)\nexport const POST = REST_POST(config)\n`)
    if (!patched) put(repo, 'src/app/(payload)/api/graphql/route.ts', `import config from '@payload-config'\nimport { GRAPHQL_POST } from '@payloadcms/next/routes'\nexport const POST = GRAPHQL_POST(config)\n`)
  }
}

function argValue(argv, name, fallback) {
  const i = argv.indexOf(name)
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const argv = process.argv.slice(2)
  const out = argValue(argv, '--out', '')
  if (!out) { console.error('usage: seed-acme-repos.mjs --out <dir> [--port 8080] [--modern-saas-twins]'); process.exit(2) }
  const m = seedAcmeRepos(out, { port: Number(argValue(argv, '--port', '8080')), modernSaasTwins: argv.includes('--modern-saas-twins') })
  console.log(JSON.stringify({ org: m.org, repos: m.repos.length, totalFiles: m.totalFiles }))
}
