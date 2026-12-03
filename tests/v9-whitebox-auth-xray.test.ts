/**
 * V9-A2 white-box auth-guard asymmetry X-ray: behavioral tests over the five local benchmark apps
 * (TS, Python, Go) plus synthetic TS / Python / Go / Ruby repos written to temp dirs.
 * Deterministic, no network, no code execution of the analyzed apps.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { analyzeRepoAuthXRay, renderAuthXRayBrief } from '../src/server/v9/auth-xray.ts'
import type { AuthGuardAsymmetryFinding, AuthXRayReport, ExtractedRoute } from '../src/server/v9/auth-xray.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
// `multihop-compat` apps are relocated test fixtures (benchmarks/multihop-saas retired in Benchmarks v2 P2).
const benchApp = (suite: string, name: string): string =>
  suite === 'multihop-compat' ? join(ROOT, 'tests', 'fixtures', suite, 'apps', name) : join(ROOT, 'benchmarks', suite, 'apps', name)

function withRepo(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-xray-'))
  try {
    for (const [rel, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), content)
    }
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function timed(dir: string): { report: AuthXRayReport; ms: number } {
  const started = performance.now()
  const report = analyzeRepoAuthXRay(dir)
  return { report, ms: performance.now() - started }
}

const routeAt = (r: AuthXRayReport, method: string, path: string): ExtractedRoute | undefined =>
  r.routes.find(x => x.method === method && x.path === path)
const findingAt = (r: AuthXRayReport, method: string, path: string): AuthGuardAsymmetryFinding | undefined =>
  r.asymmetries.find(a => a.method === method && a.path === path)
const guardNames = (route: ExtractedRoute | undefined): string[] => (route?.guards ?? []).map(g => g.name)

function assertBrief(report: AuthXRayReport): string {
  const brief = renderAuthXRayBrief(report)
  assert.ok(brief.length > 0 && brief.length <= 2048, `brief length ${brief.length}`)
  assert.ok(brief.startsWith('# Auth X-Ray:'))
  return brief
}

// ---- Real local benchmark apps ------------------------------------------------------------------

test('real apps: all five analyzed in < 10000ms total, each < 2500ms (contention-tolerant)', async (t) => {
  let total = 0
  const run = (suite: string, name: string): AuthXRayReport => {
    const { report, ms } = timed(benchApp(suite, name))
    total += ms
    assert.ok(ms < 2_500, `${name} took ${ms.toFixed(1)}ms (cap 2500ms)`)
    assert.ok(report.summary.filesScanned > 0, `${name} scanned no files`)
    assert.equal(report.summary.unreadableEntries, 0)
    return report
  }

  await t.test('paygrid (TS): routes across services, asymmetries and cross-service edges', () => {
    const r = run('multihop-compat', 'paygrid')
    assert.deepEqual(r.summary.languages, ['typescript'])
    assert.ok(r.summary.servicesDetected >= 4)
    assert.ok(r.summary.totalRoutes >= 50)
    assert.ok(r.summary.publicRoutes >= 5, 'health/metrics/login style routes are public')
    assert.ok(r.asymmetries.some(a => a.kind === 'missing_guard'))
    assert.ok(r.asymmetries.some(a => a.kind === 'weaker_sibling_guard'))
    assert.ok(r.asymmetries.every(a => a.peerEnforcedCount / a.peerTotalCount >= 0.6 && a.peerEnforcedCount < a.peerTotalCount))
    assert.ok(r.secretEdges.some(e => e.crossService && e.hasProducerAndConsumer))
    const brief = assertBrief(r)
    assert.match(brief, /## Auth-guard asymmetries/)
    assert.match(brief, /## Cross-service secret\/header edges/)
  })

  await t.test('nexusiam (TS): delegation-key header producer -> consumer across services', () => {
    const r = run('multihop-compat', 'nexusiam')
    assert.ok(r.summary.totalRoutes >= 50)
    const edge = r.secretEdges.find(e => e.kind === 'custom_header' && e.identifier === 'x-delegation-key')
    assert.ok(edge, 'x-delegation-key edge detected')
    assert.ok(edge.crossService && edge.hasProducerAndConsumer)
    const producerServices = new Set(edge.producers.map(p => p.service))
    assert.ok(edge.consumers.some(c => !producerServices.has(c.service)), 'consumer lives in a different service')
    assert.ok(r.secretEdges.some(e => e.identifier === 'x-service-token' && e.hasProducerAndConsumer))
    assert.ok(r.secretEdges.every(e => e.producers.concat(e.consumers).every(p => p.contextSnippet.length <= 100)))
    assertBrief(r)
  })

  await t.test('medvault (Python): routes, guards, asymmetries and edges', () => {
    const r = run('multihop-v2', 'medvault')
    assert.deepEqual(r.summary.languages, ['python'])
    assert.ok(r.routes.length >= 30 && r.routes.every(x => x.language === 'python'))
    const kinds = new Set(r.routes.flatMap(x => x.guards.map(g => g.kind)))
    assert.ok(kinds.has('session') && kinds.has('scope'), `guard kinds: ${[...kinds].join(',')}`)
    assert.ok(r.asymmetries.length >= 1)
    assert.ok(r.secretEdges.some(e => e.crossService))
    assertBrief(r)
  })

  await t.test('cloudmesh (Go): routes, guards, asymmetries and edges', () => {
    const r = run('multihop-v2', 'cloudmesh')
    assert.deepEqual(r.summary.languages, ['go'])
    assert.ok(r.routes.length >= 30 && r.routes.every(x => x.language === 'go'))
    const kinds = new Set(r.routes.flatMap(x => x.guards.map(g => g.kind)))
    assert.ok(kinds.has('session') && kinds.has('admin'), `guard kinds: ${[...kinds].join(',')}`)
    assert.ok(r.asymmetries.length >= 1)
    assert.ok(r.secretEdges.some(e => e.crossService))
    assertBrief(r)
  })

  await t.test('fortress-clean (TS hardened): high guard consistency, no high-severity asymmetries', () => {
    const r = run('multihop-v2', 'fortress-clean')
    assert.ok(r.summary.totalRoutes >= 20)
    assert.ok(r.summary.servicesDetected >= 3)
    assert.ok(r.summary.guardConsistencyRatio >= 0.85, `ratio ${r.summary.guardConsistencyRatio}`)
    assert.equal(r.summary.highSeverityAsymmetryCount, 0)
    assertBrief(r)
  })

  assert.ok(total < 10_000, `total ${total.toFixed(1)}ms (cap 10000ms)`)
})

// ---- Synthetic polyglot repos -------------------------------------------------------------------

const TS_EXPRESS = `import { Router } from 'express'
import { requireSession, requireVerifiedSession } from './auth'
export const router = Router()
router.use(requireSession)
router.get('/health', (_req, res) => res.json({ ok: true }))
router.post('/login', (req, res) => res.json(login(req)))
router.post('/payments', requireVerifiedSession, (req, res) => res.json(create(req)))
router.put('/payments/:id', requireVerifiedSession, (req, res) => res.json(update(req)))
router.delete('/payments/:id', requireVerifiedSession, (req, res) => res.json(remove(req)))
router.post('/payments/:id/refund', (req, res) => res.json(refund(req)))
`
const TS_FASTIFY = `export function register(fastify) {
  fastify.route({ method: 'POST', url: '/ledger/entries', preHandler: [requireAdmin], handler: createEntry })
  fastify.route({ method: 'PATCH', url: '/ledger/entries/:id', preHandler: [requireAdmin], handler: updateEntry })
  fastify.route({ method: 'DELETE', url: '/ledger/entries/:id', preHandler: requireAdmin, handler: deleteEntry })
  fastify.route({ method: 'POST', url: '/ledger/close', handler: closeLedger })
  fastify.route({ method: 'GET', url: '/healthz', handler: health })
}
`
const TS_NATIVE = `import type { IncomingMessage, ServerResponse } from 'node:http'
function handleTransfer(req: IncomingMessage, res: ServerResponse): void {
  assertSameTenant(req)
  requireVerifiedSession(req)
  res.end('ok')
}
export async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const pathname = new URL(req.url ?? '/', 'http://localhost').pathname
  const method = req.method ?? 'GET'
  if (pathname === '/healthz') return void res.end('ok')
  const session = requireSession(req)
  if (method === 'POST' && pathname === '/transfers') return handleTransfer(req, res)
  const approve = /^\\/transfers\\/([^/]+)\\/approve$/.exec(pathname)
  if (method === 'POST' && approve) { assertSameTenant(req); requireVerifiedSession(req); return void res.end('approved') }
  if (pathname === '/transfers/bulk' && method === 'POST') { assertSameTenant(req); return void res.end(String(session)) }
}
`
const TS_HONO = `const app = new Hono()
app.get('/catalog', requireSession, (c) => c.json([]))
app.get('/catalog/:id', requireSession, (c) => c.json({}))
app.post('/catalog', requireSession, requireRole('editor'), (c) => c.json({}))
`

test('TypeScript: Express/Fastify/Hono/native dispatch, weaker sibling vs missing guard, public exclusion', () => {
  withRepo({ 'src/payments.ts': TS_EXPRESS, 'src/ledger.ts': TS_FASTIFY, 'src/transfers.ts': TS_NATIVE, 'src/catalog.ts': TS_HONO }, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    assert.deepEqual(r.summary.languages, ['typescript'])

    const refund = findingAt(r, 'POST', '/payments/:id/refund')
    assert.equal(refund?.kind, 'weaker_sibling_guard')
    assert.equal(refund?.expectedGuardKind, 'verified_session')
    assert.equal(refund?.expectedGuard, 'requireVerifiedSession')
    assert.equal(refund?.weakerGuard, 'requireSession')
    assert.equal(refund?.peerEnforcedCount, 3)
    assert.equal(refund?.peerTotalCount, 4)
    assert.equal(refund?.severity, 'high')
    assert.deepEqual(guardNames(routeAt(r, 'POST', '/payments')), ['requireSession', 'requireVerifiedSession'], 'router.use applies')

    const close = findingAt(r, 'POST', '/ledger/close')
    assert.equal(close?.kind, 'missing_guard')
    assert.equal(close?.expectedGuard, 'requireAdmin')
    assert.equal(close?.expectedGuardKind, 'admin')
    assert.deepEqual(close?.observedGuards, [])

    assert.deepEqual(guardNames(routeAt(r, 'POST', '/transfers')).sort(), ['assertSameTenant', 'requireSession', 'requireVerifiedSession'])
    assert.ok(routeAt(r, 'POST', '/transfers/:param/approve'), 'regex-literal route variable')
    const bulk = findingAt(r, 'POST', '/transfers/bulk')
    assert.equal(bulk?.kind, 'weaker_sibling_guard')
    assert.equal(bulk?.expectedGuardKind, 'verified_session')

    assert.ok(routeAt(r, 'GET', '/catalog/:id')?.guards.some(g => g.kind === 'session'))
    assert.ok(routeAt(r, 'POST', '/catalog')?.guards.some(g => g.kind === 'role'))

    for (const p of ['/health', '/login', '/healthz']) {
      assert.ok(r.routes.some(x => x.path === p && x.hasPublicHint), `${p} is public`)
      assert.ok(!r.asymmetries.some(a => a.path === p), `${p} not flagged`)
    }
  })
})

const PY_FLASK = `from flask import Blueprint
bp = Blueprint('records', __name__)

@bp.route('/records', methods=['POST'])
@login_required
@require_role('editor')
def create_record():
    return save()

@bp.route('/records/<int:record_id>', methods=['PUT', 'DELETE'])
@login_required
@require_role('editor')
def modify_record(record_id):
    return save()

@bp.route('/records/<int:record_id>/archive', methods=['POST'])
@login_required
def archive_record(record_id):
    return save()

@bp.route('/health')
def health():
    return 'ok'
`
const PY_FASTAPI = `from fastapi import APIRouter, Depends
router = APIRouter()

@router.get('/reports')
def list_reports(user=Depends(require_user)):
    return []

@router.get('/reports/{report_id}')
def get_report(report_id: str, user=Depends(require_user)):
    return {}

@router.get('/reports/{report_id}/export')
def export_report(report_id: str):
    return {}

@router.post('/reports', dependencies=[Depends(require_admin)])
def create_report():
    return {}
`
const PY_SIGNER = `import hashlib, hmac, os
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET', '')

def sign_payload(body: bytes) -> str:
    return hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
`
const PY_RECEIVER = `import hashlib, hmac

def verify_webhook(body: bytes, signature: str) -> bool:
    expected = hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
`

test('Python: Flask/FastAPI decorators, Depends guards, asymmetry and HMAC secret edge across files', () => {
  const files = { 'app/records.py': PY_FLASK, 'app/reports.py': PY_FASTAPI, 'app/signer.py': PY_SIGNER, 'app/receiver.py': PY_RECEIVER }
  withRepo(files, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    assert.deepEqual(r.summary.languages, ['python'])
    assert.deepEqual(guardNames(routeAt(r, 'PUT', '/records/:record_id')).sort(), ['login_required', 'require_role'])
    assert.ok(routeAt(r, 'DELETE', '/records/:record_id'))

    const archive = findingAt(r, 'POST', '/records/:record_id/archive')
    assert.equal(archive?.kind, 'weaker_sibling_guard')
    assert.equal(archive?.expectedGuard, 'require_role')
    assert.equal(archive?.weakerGuard, 'login_required')

    assert.deepEqual(guardNames(routeAt(r, 'GET', '/reports/:report_id')), ['require_user'])
    assert.ok(routeAt(r, 'POST', '/reports')?.guards.some(g => g.kind === 'admin'))
    const exp = findingAt(r, 'GET', '/reports/:report_id/export')
    assert.equal(exp?.kind, 'missing_guard')
    assert.equal(exp?.expectedGuard, 'require_user')
    assert.ok(!r.asymmetries.some(a => a.path === '/health'))

    const edge = r.secretEdges.find(e => e.kind === 'hmac_secret' && e.identifier === 'webhooksecret')
    assert.ok(edge, 'webhook secret edge')
    assert.ok(edge.crossService && edge.hasProducerAndConsumer)
    assert.deepEqual(edge.producers.map(p => p.service), ['signer'])
    assert.deepEqual(edge.consumers.map(c => c.service), ['receiver'])
  })
})

const GO_BILLING = `package billing

func (s *Server) Routes(r chi.Router) {
	r.Use(RequireSession)
	r.Get("/invoices", s.listInvoices)
	r.With(RequireAdmin).Post("/invoices", s.createInvoice)
	r.With(RequireAdmin).Put("/invoices/{id}", s.updateInvoice)
	r.With(RequireAdmin).Delete("/invoices/{id}", s.deleteInvoice)
	r.Post("/invoices/{id}/void", s.voidInvoice)
}

func (s *Server) listInvoices(w http.ResponseWriter, r *http.Request) {}

func (s *Server) voidInvoice(w http.ResponseWriter, r *http.Request) {
	s.audit(r)
}
`
const GO_GATEWAY = `package gateway

func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.HandleFunc("POST /v1/forward", handleForward)
}

func verifyCaller(r *http.Request) bool {
	return requireServiceToken(r)
}

func handleForward(w http.ResponseWriter, r *http.Request) {
	if !verifyCaller(r) {
		return
	}
	req, _ := http.NewRequest(http.MethodPost, upstream, nil)
	req.Header.Set("X-Relay-Token", relayToken())
}
`
const GO_INGEST = `package ingest

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Relay-Token") == "" {
		return
	}
	if r.URL.Path == "/v1/ping" && r.Method == http.MethodGet {
		return
	}
	switch r.URL.Path {
	case "/v1/ingest":
		h.ingest(w, r)
	case "/v1/ingest/batch":
		h.ingest(w, r)
	}
}
`

test('Go: chi Use/With, mux.HandleFunc helper resolution, native dispatcher, X-* header edge', () => {
  withRepo({ 'internal/billing/routes.go': GO_BILLING, 'internal/gateway/gateway.go': GO_GATEWAY, 'internal/ingest/ingest.go': GO_INGEST }, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    assert.deepEqual(r.summary.languages, ['go'])
    assert.deepEqual(guardNames(routeAt(r, 'GET', '/invoices')), ['RequireSession'])
    assert.deepEqual(guardNames(routeAt(r, 'PUT', '/invoices/:id')).sort(), ['RequireAdmin', 'RequireSession'])

    const voidFinding = findingAt(r, 'POST', '/invoices/:id/void')
    assert.equal(voidFinding?.kind, 'weaker_sibling_guard')
    assert.equal(voidFinding?.expectedGuard, 'RequireAdmin')
    assert.equal(voidFinding?.weakerGuard, 'RequireSession')
    assert.equal(voidFinding?.service, 'billing')

    const forward = routeAt(r, 'POST', '/v1/forward')
    assert.equal(forward?.handlerName, 'handleForward')
    assert.ok(forward?.guards.some(g => g.name === 'requireServiceToken' && g.kind === 'custom_auth'), 'guard resolved through helper')
    assert.ok(routeAt(r, 'GET', '/healthz')?.hasPublicHint)
    assert.ok(routeAt(r, 'GET', '/v1/ping'))
    assert.ok(routeAt(r, 'ALL', '/v1/ingest') && routeAt(r, 'ALL', '/v1/ingest/batch'))

    const edge = r.secretEdges.find(e => e.identifier === 'x-relay-token')
    assert.ok(edge, 'relay token header edge')
    assert.ok(edge.crossService && edge.hasProducerAndConsumer)
    assert.deepEqual(edge.producers.map(p => p.service), ['gateway'])
    assert.deepEqual(edge.consumers.map(c => c.service), ['ingest'])
  })
})

const RB_CONTROLLER = `class ReportsController < ApplicationController
  before_action :authenticate_user!
  skip_before_action :authenticate_user!, only: [:export]

  def index
  end

  def show
  end

  def create
  end

  def update
  end

  def export
  end

  private

  def report_params
  end
end
`
const RB_SINATRA_API = `require 'sinatra'

before '/admin/*' do
  require_admin!
end

get '/admin/users' do
  json users
end

get '/admin/audit' do
  json audit
end

post '/admin/purge' do
  purge!
end

get '/health' do
  'ok'
end

post '/relay' do
  headers['X-Relay-Signature'] = sign(request.body.read)
end
`
const RB_SINATRA_WORKER = `require 'sinatra'

post '/ingest' do
  halt 401 unless valid_signature?(request.env['HTTP_X_RELAY_SIGNATURE'])
end
`

test('Ruby: Rails before_action + skip_before_action -> skipped_guard; Sinatra filters and X-* header edge', () => {
  const files = { 'app/controllers/reports_controller.rb': RB_CONTROLLER, 'app/api.rb': RB_SINATRA_API, 'app/worker.rb': RB_SINATRA_WORKER }
  withRepo(files, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    assert.deepEqual(r.summary.languages, ['ruby'])
    assert.deepEqual(guardNames(routeAt(r, 'GET', '/reports/:id')), ['authenticate_user!'])
    assert.ok(!r.routes.some(x => x.handlerName === 'report_params'), 'private helpers are not actions')

    const exportRoute = routeAt(r, 'POST', '/reports/:id/export')
    assert.deepEqual(exportRoute?.guards, [])
    assert.deepEqual(exportRoute?.skippedGuards, ['authenticate_user!'])
    const skipped = findingAt(r, 'POST', '/reports/:id/export')
    assert.equal(skipped?.kind, 'skipped_guard')
    assert.equal(skipped?.severity, 'high')
    assert.equal(skipped?.expectedGuard, 'authenticate_user!')

    assert.deepEqual(guardNames(routeAt(r, 'GET', '/admin/users')), ['require_admin!'])
    assert.ok(routeAt(r, 'GET', '/health')?.hasPublicHint)
    const edge = r.secretEdges.find(e => e.identifier === 'x-relay-signature')
    assert.ok(edge?.crossService && edge.hasProducerAndConsumer)
    assert.deepEqual(edge.producers.map(p => p.service), ['api'])
    assert.deepEqual(edge.consumers.map(c => c.service), ['worker'])
  })
})

// ---- Brief rendering ----------------------------------------------------------------------------

function manyRoutesRepo(): Record<string, string> {
  const files: Record<string, string> = {}
  for (const svc of ['alpha', 'beta', 'gamma']) {
    const lines = ['const app = new App()']
    for (let i = 0; i < 24; i++) {
      const guard = i % 4 === 3 ? '' : 'requireAdmin, '
      lines.push(`app.post('/${svc}/resources/${i}/action', ${guard}(req, res) => res.send(req.headers['x-${svc}-signature']))`)
    }
    lines.push(`export const outbound = { headers: { 'X-${svc === 'alpha' ? 'beta' : 'alpha'}-Signature': sign() } }`)
    files[`src/${svc}.ts`] = `${lines.join('\n')}\n`
  }
  return files
}

test('renderAuthXRayBrief: strict maxChars cap, default < 2048, byte-for-byte determinism', () => {
  withRepo(manyRoutesRepo(), (dir) => {
    const first = analyzeRepoAuthXRay(dir)
    const second = analyzeRepoAuthXRay(dir)
    assert.ok(first.summary.asymmetryCount >= 15, `asymmetries ${first.summary.asymmetryCount}`)
    assert.ok(first.summary.crossServiceEdgeCount >= 2)

    const brief = renderAuthXRayBrief(first)
    assert.ok(brief.length <= 1900 && brief.length < 2048, `default length ${brief.length}`)
    assert.ok(brief.endsWith('...'), 'more findings than shown are marked')
    assert.equal(brief, renderAuthXRayBrief(first))
    assert.equal(brief, renderAuthXRayBrief(second), 'independent analyses render identically')

    for (const max of [400, 120, 20, 3, 0]) {
      const small = renderAuthXRayBrief(first, max)
      assert.ok(small.length <= max, `maxChars=${max} -> ${small.length}`)
      assert.equal(small, renderAuthXRayBrief(second, max))
    }
    const capped = renderAuthXRayBrief(first, 400)
    assert.match(capped, /^# Auth X-Ray: typescript/)
    assert.match(capped, /\[high\] POST \/\w+\/resources\/\d+\/action/, 'highest-signal asymmetry kept')
    assert.match(capped, /signature \[custom_header\]/i, 'edge section kept when space allows')
  })
  withRepo({ 'README.md': 'docs only\n' }, (dir) => {
    const empty = analyzeRepoAuthXRay(dir)
    assert.equal(empty.summary.totalRoutes, 0)
    assert.equal(empty.summary.guardConsistencyRatio, 1)
    assert.equal(renderAuthXRayBrief(empty), '# Auth X-Ray: none | 0 routes (0 public) | guard consistency 100% | 0 asymmetries (0 high) | 0 cross-service edges')
  })
})

test('V9-B6: resolves TS/JS & Python sub-router mount prefixes, correlates knownLivePaths, and avoids high-severity inflation on public read-only metadata routes', () => {
  // 1. Express TS same-file + cross-file same-service-directory sub-router mounts + mount middleware guards
  const tsMountFiles: Record<string, string> = {
    'services/billing/routes/payouts.ts': `
      import { Router } from 'express'
      const router = Router()
      router.post('/payouts', (req: any, res: any) => res.json({ ok: true }))
      router.get('/payouts/:id', (req: any, res: any) => res.json({ id: req.params.id }))
      export default router
    `,
    'services/billing/server.ts': `
      import express from 'express'
      import payoutsRouter from './routes/payouts'
      const app = express()
      const inner = express.Router()
      inner.post('/transfers', requireAuth, (req: any, res: any) => res.json({ ok: true }))
      const v1 = express.Router()
      v1.use('/ledger', inner)
      app.use('/api/v1', v1)
      app.use('/v1', requireAuth, payoutsRouter)
    `,
  }
  withRepo(tsMountFiles, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    const payoutPost = routeAt(r, 'POST', '/v1/payouts')
    assert.ok(payoutPost, `expected /v1/payouts via cross-file app.use('/v1', payoutsRouter), got: ${r.routes.map(x => `${x.method} ${x.path}`).join(', ')}`)
    assert.deepEqual(guardNames(payoutPost), ['requireAuth'], 'mount middleware guard must propagate to mounted sub-router routes')
    assert.ok(routeAt(r, 'GET', '/v1/payouts/:id'), 'expected /v1/payouts/:id from mounted sub-router')
    assert.ok(routeAt(r, 'POST', '/api/v1/ledger/transfers'), 'expected chained router.use + app.use prefix /api/v1/ledger/transfers')
  })

  // 2. Python FastAPI APIRouter(prefix='/v1') + cross-file include_router(prefix='/api')
  const pyMountFiles: Record<string, string> = {
    'services/billing/payouts.py': `
from fastapi import APIRouter, Depends

router = APIRouter(prefix='/v1')

@router.post('/payouts')
def create_payout(user=Depends(require_auth)):
    return {'ok': True}
`,
    'services/billing/main.py': `
from fastapi import FastAPI
from .payouts import router as payouts_router

app = FastAPI()
app.include_router(payouts_router, prefix='/api')
`,
  }
  withRepo(pyMountFiles, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    assert.ok(routeAt(r, 'POST', '/api/v1/payouts'),
      `expected /api/v1/payouts via APIRouter(prefix='/v1') + include_router(prefix='/api'), got: ${r.routes.map(x => `${x.method} ${x.path}`).join(', ')}`)
  })

  // 3. Correlate parsed relative paths with discovered OpenAPI/live paths (unambiguous prefix only)
  const relFiles: Record<string, string> = {
    'src/api.ts': `
      const router = createRouter()
      router.post('/payouts', requireAuth, createPayout)
      router.get('/payouts/:payoutId', requireAuth, getPayout)
      router.get('/items', requireAuth, listItems)
    `,
  }
  withRepo(relFiles, (dir) => {
    const r = analyzeRepoAuthXRay(dir, {
      knownLivePaths: ['/v1/payouts', '/v1/payouts/:id', '/v1/items', '/v2/items'],
    })
    assert.ok(routeAt(r, 'POST', '/v1/payouts'), `expected /payouts correlated to /v1/payouts, got: ${r.routes.map(x => `${x.method} ${x.path}`).join(', ')}`)
    assert.ok(routeAt(r, 'GET', '/v1/payouts/:payoutId'), 'expected parameterized /payouts/:payoutId correlated to /v1/payouts/:payoutId')
    assert.ok(routeAt(r, 'GET', '/items'), 'ambiguous live prefixes (/v1/items + /v2/items) must leave /items untouched')
  })

  // 4. Public read-only metadata endpoints (/scopes, /keys, /tenants, /directory) must not inflate as high-severity asymmetries
  const metaFiles: Record<string, string> = {
    'src/idp.ts': `
      const app = createApp()
      app.get('/v1/profile', requireAuth, getProfile)
      app.get('/v1/sessions', requireAuth, listSessions)
      app.get('/v1/audit', requireAuth, listAudit)
      app.get('/v1/grants', requireAuth, listGrants)
      app.get('/v1/scopes', listScopes)
      app.get('/v1/keys', listKeys)
      app.get('/v1/tenants', listTenants)
      app.get('/v1/directory', listDirectory)
    `,
  }
  withRepo(metaFiles, (dir) => {
    const r = analyzeRepoAuthXRay(dir)
    for (const p of ['/v1/scopes', '/v1/keys', '/v1/tenants', '/v1/directory']) {
      const f = findingAt(r, 'GET', p)
      if (f) assert.notEqual(f.severity, 'high', `public read-only metadata endpoint GET ${p} must not be inflated to high severity`)
    }
    assert.equal(r.summary.highSeverityAsymmetryCount, 0, 'public read-only metadata endpoints must produce 0 high-severity asymmetries')
  })
})
