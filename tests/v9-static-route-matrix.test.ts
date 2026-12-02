import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  buildWorkspaceAuditMatrix, correlateRepoOrigins, detectRepoLayout, type SiblingGuardAnomaly, type StaticRouteEntry, type StaticRouteMatrix,
} from '../src/server/v9/multirepo-layout.ts'
import { buildStaticRouteMatrix } from '../src/server/v9/static-route-matrix.ts'
import { diffSiblingGuards } from '../src/server/v9/sibling-guard-diff.ts'
import { detectWorkspaceApps } from '../src/server/v9/workspace-apps.ts'

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
const json = (v: unknown): string => JSON.stringify(v, null, 2)
const lines = (...l: string[]): string => `${l.join('\n')}\n`

/** Generic synthetic pnpm/turbo monorepo: express API, Next.js app, CMS, CF worker, Electron, UI lib, FastAPI, Go. */
function writeMonorepo(root: string): void {
  put(root, 'package.json', json({ name: 'platform', private: true }))
  put(root, 'pnpm-workspace.yaml', lines('packages:', "  - 'apps/*'", "  - 'packages/*'", "  - 'services/*'"))
  put(root, 'turbo.json', json({ pipeline: {} }))
  put(root, 'pnpm-lock.yaml', 'lockfileVersion: 9\n')

  // ---- apps/api (express) ----
  put(root, 'apps/api/package.json', json({ name: '@platform/api', dependencies: { express: '4', 'express-rate-limit': '7', '@mendable/firecrawl-js': '1', stripe: '14', nodemailer: '6', multer: '1', '@google-cloud/storage': '7', jsonwebtoken: '9' } }))
  put(root, 'apps/api/Dockerfile', lines('FROM node:22', 'EXPOSE 8080', 'CMD ["node", "dist/index.js"]'))
  put(root, 'apps/api/.env.example', lines('PUBLIC_API_URL=https://api.example.test', 'API_SECRET_KEY=placeholder-not-a-secret', 'DATABASE_URL=postgres://u:p@db.example.test/app'))
  put(root, 'apps/api/src/index.ts', lines(
    `import express from 'express'`,
    `import { requireAuth } from './middleware/requireAuth'`,
    `import { verifyGatewayToken } from './middleware/gateway'`,
    `import toolsRouter from './routes/tools'`,
    `import billingRouter from './routes/billing'`,
    `import filesRouter from './routes/files'`,
    `import publicRouter from './routes/public'`,
    `const app = express()`,
    `app.set('trust proxy', true)`,
    `app.use(express.json())`,
    `app.get('/health', (req, res) => res.json({ ok: true }))`,
    `app.use('/v1/public', publicRouter)`,
    `app.use('/v1/tools', requireAuth, toolsRouter)`,
    `app.use('/v1/billing', verifyGatewayToken, billingRouter)`,
    `app.use('/v1/files', verifyGatewayToken, filesRouter)`,
    `app.listen(8080)`,
  ))
  put(root, 'apps/api/src/middleware/requireAuth.ts', lines(
    `export function requireAuth(req: any, res: any, next: any) {`,
    `  const userId = req.headers['x-user-id']`,
    `  if (!userId) return res.status(401).json({ error: 'unauthorized' })`,
    `  req.user = { id: userId }`,
    `  next()`,
    `}`,
  ))
  put(root, 'apps/api/src/middleware/gateway.ts', lines(
    `import jwt from 'jsonwebtoken'`,
    `export function verifyGatewayToken(req: any, res: any, next: any) {`,
    `  const token = String(req.headers.authorization ?? '').slice(7)`,
    `  try { req.user = jwt.verify(token, process.env.GATEWAY_PUBLIC_KEY as string); next() } catch { res.status(401).end() }`,
    `}`,
  ))
  put(root, 'apps/api/src/middleware/limits.ts', lines(
    `import rateLimit from 'express-rate-limit'`,
    `export const limiter = rateLimit({ windowMs: 60_000, max: 10 })`,
  ))
  put(root, 'apps/api/src/lib/firecrawl.ts', lines(
    `import FirecrawlApp from '@mendable/firecrawl-js'`,
    `const client = new FirecrawlApp({ apiKey: process.env.FIRECRAWL_KEY })`,
    `export async function scrapePage(url: string) { return client.scrapeUrl(url) }`,
  ))
  put(root, 'apps/api/src/lib/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
  put(root, 'apps/api/src/routes/tools.ts', lines(
    `import { Router } from 'express'`,
    `import { scrapePage } from '../lib/firecrawl'`,
    `const router = Router()`,
    `router.post('/scrape', async (req, res) => { res.json(await scrapePage(req.body.url)) })`,
    `router.post('/crawl', async (req, res) => { res.json(await scrapePage(req.body.url)) })`,
    `export default router`,
  ))
  put(root, 'apps/api/src/routes/billing.ts', lines(
    `import { Router } from 'express'`,
    `import Stripe from 'stripe'`,
    `import { db } from '../lib/db'`,
    `const stripe = new Stripe(process.env.STRIPE_KEY as string)`,
    `const router = Router()`,
    `router.post('/checkout', async (req, res) => { res.json(await stripe.checkout.sessions.create({ mode: 'payment' })) })`,
    `router.get('/invoices', async (req, res) => { res.json(await db.invoice.findMany()) })`,
    `export default router`,
  ))
  put(root, 'apps/api/src/routes/files.ts', lines(
    `import { Router } from 'express'`,
    `import multer from 'multer'`,
    `import { Storage } from '@google-cloud/storage'`,
    `const upload = multer({ dest: '/tmp/uploads' })`,
    `const storage = new Storage()`,
    `const bucket = storage.bucket('uploads')`,
    `const router = Router()`,
    `router.post('/upload', upload.single('file'), async (req: any, res) => { await bucket.upload(req.file.path); res.json({}) })`,
    `router.post('/signed-url', async (req, res) => {`,
    `  const [url] = await bucket.file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60_000 })`,
    `  res.json({ url })`,
    `})`,
    `export default router`,
  ))
  put(root, 'apps/api/src/routes/public.ts', lines(
    `import { Router } from 'express'`,
    `import nodemailer from 'nodemailer'`,
    `import { limiter } from '../middleware/limits'`,
    `const transporter = nodemailer.createTransport({})`,
    `const router = Router()`,
    `router.post('/contact', limiter, async (req, res) => { await transporter.sendMail({ to: 'ops' }); res.json({}) })`,
    `router.post('/newsletter', limiter, async (req, res) => { await transporter.sendMail({ to: 'news' }); res.json({}) })`,
    `router.post('/feedback', async (req, res) => { await transporter.sendMail({ to: 'feedback' }); res.json({}) })`,
    `export default router`,
  ))
  put(root, 'apps/api/src/routes/public.test.ts', `import router from './public'\nrouter.get('/should-not-appear', (q: any, s: any) => s.end())\n`)
  put(root, 'apps/api/skills/deploy/SKILL.md', lines('---', 'name: deploy', 'allowed-tools: Bash, WebFetch', '---', 'Deploys the service.'))

  // ---- apps/web (Next.js App Router) ----
  put(root, 'apps/web/package.json', json({ name: '@platform/web', dependencies: { next: '15', openai: '4', '@clerk/nextjs': '5' } }))
  put(root, 'apps/web/vercel.json', json({ alias: ['app.example.test'] }))
  put(root, 'apps/web/next.config.mjs', `export default { basePath: '/app', reactStrictMode: true }\n`)
  put(root, 'apps/web/middleware.ts', lines(
    `import { clerkMiddleware } from '@clerk/nextjs/server'`,
    `export default clerkMiddleware()`,
    `export const config = { matcher: ['/dashboard/:path*'] }`,
  ))
  put(root, 'apps/web/lib/auth.ts', lines(
    `import { db } from './db'`,
    `export async function auth() { return db.session.findUnique({ where: { id: 'x' } }) }`,
  ))
  put(root, 'apps/web/lib/db.ts', lines(`import { PrismaClient } from '@prisma/client'`, `export const db = new PrismaClient()`))
  put(root, 'apps/web/app/actions.ts', lines(
    `'use server'`,
    `import OpenAI from 'openai'`,
    `import { auth } from '@/lib/auth'`,
    `import { db } from '@/lib/db'`,
    `const openai = new OpenAI()`,
    `export async function updateProfile(name: string) { const s = await auth(); if (!s) throw new Error('no'); await db.user.update({ where: { id: s.id }, data: { name } }) }`,
    `export async function deleteProject(id: string) { const s = await auth(); if (!s) throw new Error('no'); await db.project.delete({ where: { id } }) }`,
    `export async function generateReport(topic: string) { return openai.chat.completions.create({ model: 'm', messages: [{ role: 'user', content: topic }] }) }`,
  ))
  put(root, 'apps/web/app/api/v1/projects/route.ts', lines(
    `import { auth } from '@/lib/auth'`,
    `import { db } from '@/lib/db'`,
    `export async function GET() { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return Response.json(await db.project.findMany()) }`,
    `export async function POST(req: Request) { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return Response.json(await db.project.create({ data: await req.json() })) }`,
  ))
  put(root, 'apps/web/app/(marketing)/api/health/route.ts', `export function GET() { return Response.json({ ok: true }) }\n`)
  put(root, 'apps/web/app/api/webhooks/billing/route.ts', lines(
    `import { db } from '@/lib/db'`,
    `export async function POST(req: Request) { const evt = await req.json(); await db.payment.update({ where: { id: evt.id }, data: { paid: true } }); return Response.json({}) }`,
  ))
  put(root, 'apps/web/app/api/webhooks/repo/route.ts', lines(
    `import crypto from 'node:crypto'`,
    `import { db } from '@/lib/db'`,
    `export async function POST(req: Request) {`,
    `  const body = await req.text()`,
    `  const mac = crypto.createHmac('sha256', process.env.HOOK_SECRET as string).update(body).digest('hex')`,
    `  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(req.headers.get('x-signature') ?? ''))) return new Response(null, { status: 401 })`,
    `  await db.event.create({ data: { body } })`,
    `  return Response.json({})`,
    `}`,
  ))

  // ---- apps/cms (Payload) ----
  put(root, 'apps/cms/package.json', json({ name: '@platform/cms', dependencies: { payload: '3', next: '15' } }))
  put(root, 'apps/cms/src/collections/Users.ts', lines(
    `export const Users = {`,
    `  slug: 'users',`,
    `  auth: { forgotPassword: { expiration: 3600 } },`,
    `  access: { create: () => true, read: ({ req }: any) => !!req.user },`,
    `  fields: [{ name: 'role', type: 'text' }],`,
    `}`,
  ))
  put(root, 'apps/cms/src/collections/Posts.ts', lines(
    `import { isAdmin } from '../access/isAdmin'`,
    `export const Posts = { slug: 'posts', access: { create: isAdmin }, fields: [] }`,
  ))
  put(root, 'apps/cms/src/access/isAdmin.ts', `export const isAdmin = ({ req }: any) => req.user?.role === 'admin'\n`)
  put(root, 'apps/cms/src/migrations/001_prefs.sql', lines('ALTER TABLE users ADD COLUMN prefs jsonb;'))

  // ---- apps/edge-worker (Cloudflare Worker) ----
  put(root, 'apps/edge-worker/package.json', json({ name: '@platform/edge', devDependencies: { wrangler: '3' } }))
  put(root, 'apps/edge-worker/wrangler.toml', lines('name = "edge"', 'main = "src/index.ts"', 'routes = [', '  { pattern = "edge.example.test/*", zone_name = "example.test" }', ']'))
  put(root, 'apps/edge-worker/src/index.ts', `export default { async fetch(req: Request) { return new Response('ok') } }\n`)

  // ---- apps/desktop (Electron) + packages/ui (library) ----
  put(root, 'apps/desktop/package.json', json({ name: '@platform/desktop', dependencies: { electron: '30' } }))
  put(root, 'apps/desktop/main.ts', `export const win = 1\n`)
  put(root, 'packages/ui/package.json', json({ name: '@platform/ui', dependencies: { react: '19', 'react-dom': '19' } }))
  put(root, 'packages/ui/src/button.tsx', `export const Button = () => null\n`)

  // ---- services/py (FastAPI) ----
  put(root, 'services/py/requirements.txt', 'fastapi==0.110\nrequests\n')
  put(root, 'services/py/app/main.py', lines(
    'from fastapi import FastAPI, APIRouter, Depends',
    'import requests',
    'app = FastAPI()',
    'router = APIRouter(prefix="/v1/admin", dependencies=[Depends(require_admin)])',
    '',
    '@router.get("/users")',
    'def list_users(db = Depends(get_db)):',
    '    return db.query(User).all()',
    '',
    '@app.post("/v1/notes")',
    'async def create_note(note: dict, user = Depends(get_current_user)):',
    '    db.execute(insert_note(note))',
    '',
    '@app.post("/v1/fetch")',
    'async def fetch_url(body: dict, user = Depends(get_current_user)):',
    '    return requests.get(body["url"]).text',
    '',
    '@app.post("/v1/export")',
    'async def export_all(body: dict):',
    '    return requests.post(EXPORT_URL, json=body).json()',
    '',
    '@app.get("/health")',
    'def health():',
    '    return {"ok": True}',
  ))

  // ---- services/gosvc (net/http) ----
  put(root, 'services/gosvc/go.mod', 'module example.test/gosvc\n\ngo 1.22\n')
  put(root, 'services/gosvc/main.go', lines(
    'package main',
    '',
    'func main() {',
    '\tmux := http.NewServeMux()',
    '\tmux.HandleFunc("/healthz", health)',
    '\tmux.Handle("/api/orders", authMiddleware(http.HandlerFunc(listOrders)))',
    '\tmux.Handle("/api/refunds", authMiddleware(http.HandlerFunc(createRefund)))',
    '\tmux.HandleFunc("/api/exports", runExport)',
    '}',
    '',
    'func listOrders(w http.ResponseWriter, r *http.Request) {',
    '\trows, _ := db.Query("select id from orders")',
    '\t_ = rows',
    '}',
    '',
    'func createRefund(w http.ResponseWriter, r *http.Request) {',
    '\tdb.Exec("update orders set refunded = true")',
    '}',
    '',
    'func runExport(w http.ResponseWriter, r *http.Request) {',
    '\tout, _ := exec.Command("report-gen", r.URL.Query().Get("name")).Output()',
    '\tw.Write(out)',
    '}',
  ))
}

function withRepo<T>(fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-route-matrix-'))
  try { writeMonorepo(root); return fn(root) } finally { rmSync(root, { recursive: true, force: true }) }
}

const anomaliesOf = (m: StaticRouteMatrix, type: SiblingGuardAnomaly['type']): SiblingGuardAnomaly[] => m.anomalies.filter(a => a.type === type)
const route = (m: StaticRouteMatrix, method: string, path: string): StaticRouteEntry => {
  const r = m.routes.find(x => x.method === method && x.path === path)
  assert.ok(r, `route ${method} ${path} missing; have ${m.routes.map(x => `${x.method} ${x.path}`).join(', ')}`)
  return r
}
const matrixFor = (root: string, appId: string): StaticRouteMatrix => {
  const app = detectWorkspaceApps(root, 'platform').apps.find(a => a.appId === appId)
  assert.ok(app, `app ${appId} missing`)
  return buildStaticRouteMatrix(app)
}

test('workspace splitter: pnpm/turbo monorepo -> independent app units with surface kinds, frameworks and origin hints', () => withRepo(root => {
  const ws = detectWorkspaceApps(root, 'platform')
  assert.equal(ws.isMonorepo, true)
  assert.equal(ws.tool, 'pnpm')
  const byId = new Map(ws.apps.map(a => [a.appId, a]))
  assert.deepEqual([...byId.keys()].sort(), [
    'platform/api', 'platform/cms', 'platform/desktop', 'platform/edge-worker', 'platform/gosvc', 'platform/py', 'platform/ui', 'platform/web',
  ])
  assert.equal(byId.get('platform/api')!.surfaceKind, 'web_api')
  assert.equal(byId.get('platform/web')!.surfaceKind, 'web_fullstack')
  assert.equal(byId.get('platform/cms')!.surfaceKind, 'web_fullstack')
  assert.equal(byId.get('platform/edge-worker')!.surfaceKind, 'worker_service')
  assert.equal(byId.get('platform/desktop')!.surfaceKind, 'desktop_or_cli')
  assert.equal(byId.get('platform/ui')!.surfaceKind, 'library')
  assert.equal(byId.get('platform/py')!.surfaceKind, 'web_api')
  assert.equal(byId.get('platform/gosvc')!.surfaceKind, 'web_api')
  assert.ok(byId.get('platform/api')!.frameworks.includes('express'))
  assert.ok(byId.get('platform/web')!.frameworks.includes('nextjs-app'))
  assert.ok(byId.get('platform/cms')!.frameworks.includes('payload-cms'))
  assert.ok(byId.get('platform/py')!.frameworks.includes('python-fastapi'))
  assert.ok(byId.get('platform/gosvc')!.frameworks.includes('go-net-http'))
  // Web / API / worker units are ordered before desktop / library units.
  const kinds = ws.apps.map(a => a.surfaceKind)
  assert.ok(kinds.indexOf('library') > kinds.lastIndexOf('worker_service'))
  // Origin hints from deploy config; example env secrets / DSNs never surface.
  assert.ok(byId.get('platform/api')!.inferredOrigins.includes('https://api.example.test'))
  assert.ok(byId.get('platform/api')!.inferredOrigins.includes(':8080'))
  assert.ok(!byId.get('platform/api')!.inferredOrigins.some(o => o.includes('placeholder') || o.includes('db.example.test')))
  assert.ok(byId.get('platform/web')!.inferredOrigins.includes('/app'))
  assert.ok(byId.get('platform/web')!.inferredOrigins.includes('app.example.test'))
  assert.ok(byId.get('platform/edge-worker')!.inferredOrigins.includes('edge.example.test'))
  // A plain single-app repo stays one unit keyed by the repo name.
  const single = mkdtempSync(join(tmpdir(), 'kovo-v9-single-'))
  try {
    put(single, 'package.json', json({ name: 'solo', dependencies: { hono: '4' } }))
    put(single, 'src/index.ts', `export default {}\n`)
    const det = detectWorkspaceApps(single, 'solo')
    assert.equal(det.isMonorepo, false)
    assert.deepEqual(det.apps.map(a => [a.appId, a.relRoot, a.surfaceKind]), [['solo', '', 'web_api']])
  } finally { rmSync(single, { recursive: true, force: true }) }
}))

test('workspace splitter: deployable services with no manifest-declared framework are never classified as library', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-svc-kind-'))
  const kindOf = (dir: string): { kind: string; frameworks: readonly string[] } => {
    const app = detectWorkspaceApps(join(root, dir), dir).apps[0]!
    return { kind: app.surfaceKind, frameworks: app.frameworks }
  }
  try {
    // Python API: requirements live in a nested dir the manifest probe never reads; framework import in source.
    put(root, 'pysvc/requirements/base.txt', 'uvicorn==0.30.0\n')
    put(root, 'pysvc/app/main.py', lines('from fastapi import FastAPI', 'app = FastAPI()', '@app.post("/hooks/billing")', 'def hook(): return {}'))
    // Express service with no root package.json (server code only).
    put(root, 'nodesvc/server/index.js', lines("const express = require('express')", 'const app = express()', "app.post('/webhooks/inbound', (req, res) => res.end())", 'app.listen(8080)'))
    // Go net/http server with no go.mod at the unit root.
    put(root, 'gosvc/cmd/api/main.go', lines('package main', 'import "net/http"', 'func main() { http.HandleFunc("/ok", nil); http.ListenAndServe(":8080", nil) }'))
    // Container that exposes a port (HTTP service) vs. one that does not (long-running worker).
    put(root, 'dockerweb/Dockerfile', lines('FROM node:22', 'EXPOSE 3000', 'CMD ["node", "main.js"]'))
    put(root, 'dockerweb/main.js', 'console.log(1)\n')
    put(root, 'dockerjob/Dockerfile', lines('FROM python:3.12', 'CMD ["python", "job.py"]'))
    put(root, 'dockerjob/job.py', 'print(1)\n')
    // A real library stays a library.
    put(root, 'purelib/package.json', json({ name: 'purelib', main: 'index.js' }))
    put(root, 'purelib/src/index.ts', 'export const add = (a: number, b: number) => a + b\n')

    assert.deepEqual(kindOf('pysvc'), { kind: 'web_api', frameworks: ['python-fastapi'] })
    assert.deepEqual(kindOf('nodesvc'), { kind: 'web_api', frameworks: ['express'] })
    assert.deepEqual(kindOf('gosvc'), { kind: 'web_api', frameworks: ['go-net-http'] })
    assert.equal(kindOf('dockerweb').kind, 'web_api')
    assert.equal(kindOf('dockerjob').kind, 'worker_service')
    assert.equal(kindOf('purelib').kind, 'library')
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('express matrix: cross-file mounts, header-only guard, helper-hidden paid API sink, related files', () => withRepo(root => {
  const m = matrixFor(root, 'platform/api')
  const scrape = route(m, 'POST', '/v1/tools/scrape')
  assert.equal(scrape.kind, 'http_route')
  assert.ok(scrape.middlewares.includes('requireAuth'))
  assert.equal(scrape.authStrength, 'header_presence_only')
  assert.equal(scrape.guards.find(g => g.name === 'requireAuth')?.scope, 'mount')
  const sink = scrape.sinks.find(s => s.tag === 'external_fetch_or_paid_api')
  assert.ok(sink, 'paid API sink attributed through the helper import')
  assert.equal(sink.file, 'apps/api/src/lib/firecrawl.ts')
  for (const f of ['apps/api/src/middleware/requireAuth.ts', 'apps/api/src/lib/firecrawl.ts', 'apps/api/src/index.ts']) assert.ok(scrape.relatedFiles.includes(f), f)
  const checkout = route(m, 'POST', '/v1/billing/checkout')
  assert.ok(checkout.sinks.some(s => s.tag === 'stripe_or_billing'))
  assert.equal(checkout.authStrength, 'validated')
  assert.equal(checkout.guards.find(g => g.name === 'verifyGatewayToken')?.role, 'gateway')
  assert.ok(route(m, 'GET', '/v1/billing/invoices').sinks.some(s => s.tag === 'db_query_or_orm' && s.file === 'apps/api/src/routes/billing.ts'))
  assert.ok(route(m, 'POST', '/v1/files/signed-url').sinks.some(s => s.tag === 'signed_url_mint'))
  assert.ok(route(m, 'POST', '/v1/files/upload').sinks.some(s => s.tag === 'file_write'))
  assert.equal(route(m, 'GET', '/health').authStrength, 'none')
  assert.ok(!m.routes.some(r => r.path.includes('should-not-appear')), 'test files are not part of the deployed surface')
  assert.ok(m.routes.some(r => r.kind === 'agent_skill' && r.sinks.some(s => s.tag === 'shell_or_sandbox_exec')))
  assert.ok(m.appSignals.some(s => s.code === 'trust_proxy_all' && s.file === 'apps/api/src/index.ts' && s.line === 9))
  assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter'))
  assert.equal(m.telemetry.truncated, false)
}))

test('sibling-guard diff: gateway hop, rate limit, trust proxy, unbounded uploads; zero noise on public infra', () => withRepo(root => {
  const m = matrixFor(root, 'platform/api')
  const gw = anomaliesOf(m, 'missing_gateway_vs_siblings')
  assert.deepEqual(gw.map(a => a.path).sort(), ['/v1/tools/crawl', '/v1/tools/scrape'])
  assert.ok(gw.every(a => a.suggestedAuthState === 'forged_header_only' && a.severity === 'high'))
  assert.ok(gw[0]!.missingGuards.includes('verifyGatewayToken'))
  assert.ok(gw[0]!.siblingExamples.length > 0 && gw[0]!.siblingExamples.every(e => e.guards.includes('verifyGatewayToken')))
  assert.ok(gw[0]!.relatedFiles.includes('apps/api/src/lib/firecrawl.ts'))
  const rl = anomaliesOf(m, 'missing_rate_limit_vs_siblings')
  assert.deepEqual(rl.map(a => a.path), ['/v1/public/feedback'])
  // The public contact router is intentionally anonymous: never escalated as missing auth vs other routers.
  assert.equal(anomaliesOf(m, 'missing_auth_vs_siblings').length, 0)
  assert.equal(anomaliesOf(m, 'trust_proxy_rate_limit_bypass').length, 1)
  const up = anomaliesOf(m, 'unbounded_upload')
  assert.deepEqual(up.map(a => a.path).sort(), ['/v1/files/signed-url', '/v1/files/upload'])
  assert.ok(!m.anomalies.some(a => a.path === '/health'))
  // Stable ids: a second build yields identical anomalies.
  assert.deepEqual(matrixFor(root, 'platform/api').anomalies.map(a => a.id), m.anomalies.map(a => a.id))
}))

test('next.js matrix: route handlers, server actions, webhooks, middleware matcher scope', () => withRepo(root => {
  const m = matrixFor(root, 'platform/web')
  const actions = m.routes.filter(r => r.kind === 'nextjs_server_action').map(r => r.path).sort()
  assert.deepEqual(actions, ['action:deleteProject', 'action:generateReport', 'action:updateProfile'])
  const gen = route(m, 'POST', 'action:generateReport')
  assert.ok(gen.configSignals.some(s => s.code === 'server_action_missing_auth'))
  assert.ok(gen.sinks.some(s => s.tag === 'external_fetch_or_paid_api'))
  assert.ok(route(m, 'POST', 'action:updateProfile').authCalls.some(a => a.name === 'auth'))
  const projects = route(m, 'GET', '/api/v1/projects')
  assert.equal(projects.kind, 'nextjs_route_handler')
  assert.ok(projects.relatedFiles.includes('apps/web/lib/auth.ts'))
  assert.ok(!projects.middlewares.some(n => n.startsWith('middleware:')), 'matcher /dashboard/* does not cover /api')
  assert.equal(route(m, 'GET', '/api/health').kind, 'nextjs_route_handler')
  assert.equal(route(m, 'POST', '/api/webhooks/billing').kind, 'webhook_handler')
  const missingAuth = anomaliesOf(m, 'missing_auth_vs_siblings')
  assert.deepEqual(missingAuth.map(a => a.path), ['action:generateReport'])
  assert.deepEqual(anomaliesOf(m, 'missing_webhook_signature').map(a => a.path), ['/api/webhooks/billing'])
  assert.ok(route(m, 'POST', '/api/webhooks/repo').configSignals.some(s => s.code === 'webhook_signature_verified'))
  assert.ok(!m.anomalies.some(a => a.path === '/api/health'))
}))

test('cms / python / go / sql matrices', () => withRepo(root => {
  const cms = matrixFor(root, 'platform/cms')
  const users = route(cms, 'CRUD', '/api/users')
  assert.equal(users.kind, 'cms_collection')
  assert.ok(users.configSignals.some(s => s.code === 'cms_forgot_password_enabled'))
  assert.deepEqual(anomaliesOf(cms, 'public_cms_self_registration').map(a => a.path), ['/api/users'])
  assert.ok(!cms.anomalies.some(a => a.path === '/api/posts'))
  assert.ok(cms.appSignals.some(s => s.code === 'sql_jsonb_column' && s.file === 'apps/cms/src/migrations/001_prefs.sql'))

  const py = matrixFor(root, 'platform/py')
  assert.ok(route(py, 'GET', '/v1/admin/users').middlewares.includes('require_admin'))
  assert.ok(route(py, 'POST', '/v1/fetch').authCalls.some(a => a.name === 'get_current_user'))
  assert.deepEqual(anomaliesOf(py, 'missing_auth_vs_siblings').map(a => a.path), ['/v1/export'])

  const go = matrixFor(root, 'platform/gosvc')
  assert.ok(route(go, 'ALL', '/api/orders').middlewares.includes('authMiddleware'))
  assert.ok(route(go, 'ALL', '/api/exports').sinks.some(s => s.tag === 'shell_or_sandbox_exec'))
  assert.deepEqual(anomaliesOf(go, 'missing_auth_vs_siblings').map(a => a.path), ['/api/exports'])
  assert.ok(!go.anomalies.some(a => a.path === '/healthz'))
}))

test('per-app safety ceiling emits structured truncation telemetry instead of silently dropping files', () => withRepo(root => {
  const app = detectWorkspaceApps(root, 'platform').apps.find(a => a.appId === 'platform/api')!
  const m = buildStaticRouteMatrix(app, { maxFiles: 3 })
  assert.equal(m.telemetry.truncated, true)
  assert.equal(m.telemetry.truncatedReason, 'max_files')
  assert.equal(m.telemetry.filesScanned, 3)
  const b = buildStaticRouteMatrix(app, { maxBytes: 200 })
  assert.equal(b.telemetry.truncatedReason, 'max_bytes')
}))

test('workspace audit matrix over a repo_parent org + app-config origin binding + static route fallback', () => {
  const ws = mkdtempSync(join(tmpdir(), 'kovo-v9-org-'))
  try {
    writeMonorepo(join(ws, 'acme-org', 'platform'))
    put(ws, 'acme-org/marketing-site/package.json', json({ name: 'marketing-site', dependencies: { express: '4' } }))
    put(ws, 'acme-org/marketing-site/src/server.ts', `import express from 'express'\nconst app = express()\napp.get('/pricing', (q, s) => s.end())\n`)
    const layout = detectRepoLayout(ws)
    assert.equal(layout.kind, 'repo_parent')
    const audit = buildWorkspaceAuditMatrix(ws, { layout })
    assert.ok(audit.apps.some(a => a.relRoot === 'acme-org/platform/apps/api' && a.repoKey === 'platform'))
    assert.ok(audit.apps.some(a => a.relRoot === 'acme-org/marketing-site' && a.unit.appId === 'marketing-site'))
    assert.ok(audit.routes.some(r => r.file === 'acme-org/platform/apps/api/src/routes/tools.ts' && r.path === '/v1/tools/scrape'))
    assert.ok(audit.anomalies.some(a => a.type === 'missing_gateway_vs_siblings' && a.file.startsWith('acme-org/platform/apps/api/')))
    assert.equal(audit.workspaceTruncated, false)

    const bindings = correlateRepoOrigins({
      rootDir: ws, layout, allowedOrigins: ['https://edge.example.test', 'https://www.example.test'],
    })
    const platform = bindings.find(b => b.repoKey === 'platform')
    assert.ok(platform, 'nested app wrangler.toml binds the monorepo to its worker origin')
    assert.deepEqual(platform.origins, ['https://edge.example.test'])
    assert.ok(platform.signals.some(s => s.startsWith('app-config:apps/edge-worker/')))

    const viaRoutes = correlateRepoOrigins({
      rootDir: ws, layout, allowedOrigins: ['https://svc-a.example.test', 'https://svc-b.example.test'],
      liveRoutes: [
        { origin: 'https://svc-b.example.test', pathTemplate: '/v1/tools/scrape' }, { origin: 'https://svc-b.example.test', pathTemplate: '/v1/billing/checkout' },
        { origin: 'https://svc-a.example.test', pathTemplate: '/pricing' },
      ],
    })
    assert.deepEqual(viaRoutes.find(b => b.repoKey === 'platform')?.origins, ['https://svc-b.example.test'])
  } finally { rmSync(ws, { recursive: true, force: true }) }
})

test('hand-rolled request dispatch (worker fetch / node:http if-chains) -> routes with preamble auth', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-dispatch-'))
  try {
    put(root, 'package.json', json({ name: 'edge-api', devDependencies: { wrangler: '3' } }))
    put(root, 'wrangler.toml', 'name = "edge-api"\n')
    put(root, 'src/index.ts', lines(
      `import { verifySession } from './session'`,
      `export default {`,
      `  async fetch(request: Request, env: any) {`,
      `    const url = new URL(request.url)`,
      `    if (url.pathname === '/health') return new Response('ok')`,
      `    if (url.pathname === '/preview') return fetch(url.searchParams.get('target') ?? '')`,
      `    const user = await verifySession(request)`,
      `    if (!user) return new Response(null, { status: 401 })`,
      `    if (request.method === 'POST' && url.pathname === '/notes') { await env.DB.prepare('insert').run(); return new Response('ok') }`,
      `    if (request.method === 'GET' && url.pathname === '/notes') { return Response.json(await env.DB.prepare('select').all()) }`,
      `    if (url.pathname.startsWith('/files/')) { return Response.json(await env.DB.prepare('select').all()) }`,
      `    return new Response(null, { status: 404 })`,
      `  },`,
      `}`,
    ))
    put(root, 'src/session.ts', `export async function verifySession(req: Request) { return req.headers.get('cookie') }\n`)
    const app = detectWorkspaceApps(root, 'edge-api').apps[0]!
    assert.equal(app.surfaceKind, 'worker_service')
    const m = buildStaticRouteMatrix(app)
    const paths = m.routes.map(r => `${r.method} ${r.path}`).sort()
    assert.deepEqual(paths, ['ALL /files/*', 'ALL /health', 'ALL /preview', 'GET /notes', 'POST /notes'])
    assert.ok(route(m, 'POST', '/notes').authCalls.some(a => a.name === 'verifySession'), 'preamble auth applies to later branches')
    assert.equal(route(m, 'ALL', '/preview').authCalls.length, 0, 'preamble auth never applies to earlier branches')
    assert.ok(route(m, 'POST', '/notes').sinks.some(s => s.tag === 'db_query_or_orm'))
    const missing = anomaliesOf(m, 'missing_auth_vs_siblings')
    assert.deepEqual(missing.map(a => a.path), ['/preview'])
    assert.ok(missing[0]!.siblingExamples.every(e => e.guards.includes('verifySession()')))
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('sibling diff is precise on homogeneous public routers and stable on empty input', () => {
  assert.deepEqual(diffSiblingGuards([]), [])
  const base = {
    appId: 'x', endLine: 1, kind: 'http_route' as const, routerGroup: 'x:routes/public.ts#router', guards: [], authCalls: [], authStrength: 'none' as const,
    configSignals: [], relatedFiles: [], middlewares: [],
  }
  const sink = [{ tag: 'db_query_or_orm' as const, callee: 'db.find', file: 'routes/public.ts', line: 1 }]
  const routes: StaticRouteEntry[] = ['/a', '/b', '/c'].map((p, i) => ({ ...base, file: 'routes/public.ts', line: i + 1, method: 'GET', path: p, sinks: sink }))
  assert.deepEqual(diffSiblingGuards(routes), [])
})
