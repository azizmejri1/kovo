// @isolated: timing-sensitive white-box X-ray plus repo_bash worker fixtures (~5s combined)
/**
 * White-box auth X-ray, repo-origin mapping, and repo_bash suite.
 *
 * Consolidates former per-ticket v9/fix files (auth-guard asymmetry X-ray, repo to origin affinity, wave-1
 * noise fixes, program-graph triage/dedup, sandboxed repo_bash). Each former file lives in its own `describe`
 * block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { bindUnmappedServicesByName } from '../src/server/core/url/app-origin-match.ts'
import {
  discoverAppRouterPageSeeds,
  MAX_NEXT_PAGE_SEEDS_PER_ORIGIN,
  selectNextPageSeeds,
} from '../src/server/discovery/nextjs-server-actions.ts'
import {
  extractRepoProgramGraph,
  extractStaticFrameworkRoutes,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { Execution } from '../src/server/execution.ts'
import type { InvariantHypothesis, SynthesizeInvariantsResult } from '../src/server/invariant-synthesizer.ts'
import {
  applyCrownJewelStepBudget,
  detectQuarantinedOrigins,
  dispatchFrontierWave,
  enforcePerOriginFairness,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { DispatchLaneStep } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { resolveRepoOriginAffinity } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerBackend, WorkerResult, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { isHighSignalHypothesis, MAX_SHARED_BUCKET_ORIGINS } from '../src/server/v9/asset-origin-split.ts'
import { triageCrownJewelAssets } from '../src/server/v9/asset-triage.ts'
import type { CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief } from '../src/server/v9/auth-xray.ts'
import type { AuthGuardAsymmetryFinding, AuthXRayReport, ExtractedRoute } from '../src/server/v9/auth-xray.ts'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { maybeRunV9Option7Engine, runOption7V9Engine } from '../src/server/v9/index.ts'
import type { V9Option7ExecutionSeam } from '../src/server/v9/index.ts'
import type { Option7TurnRecord } from '../src/server/v9/live-transcript-writer.ts'
import { OPTION7_PI_TOOLS } from '../src/server/v9/live-turn-driver.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from '../src/server/v9/option7-coordinator.ts'
import {
  ATTACKER_PROVENANCE_CONTROLLESS_HINT,
  checkControlLessVerifyCap,
  CONTROLLESS_VERIFY_BUDGET_HINT,
  controlLessVerifyKey,
  createVerifyDedupLedger,
  isControlLessDraft,
  MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES,
  recordControlLessVerifyRejection,
} from '../src/server/v9/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import {
  buildV9LiveRepoBashAndBrowserSeam,
  capRepoBashOutput,
  clampRepoBashTimeoutMs,
  createWorkerRepoBashHandle,
  formatRepoBashToolResult,
  isRepoBashSupportedBackend,
  REPO_BASH_MAX_OUTPUT_BYTES,
  REPO_BASH_TRUNCATION_MARKER,
  resolveRepoBashCwd,
  shellSingleQuote,
} from '../src/server/v9/repo-bash.ts'
import type { RepoBashExecutor, RepoBashRequest, RepoBashResult } from '../src/server/v9/repo-bash.ts'
import { MAX_SOURCE_CALLS_PER_ASSET } from '../src/server/v9/source-call-budgets.ts'
import type { AppAuditUnit, CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'
import { bindHypothesisOrigins, runWhiteBoxPipeline } from '../src/server/v9/whitebox-pipeline.ts'
import { PLANNER_TOOL_NAME } from '../src/server/v9/whitebox-plan-json.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

// Consolidated from tests/v9-whitebox-auth-xray.test.ts.
describe('white-box auth-guard asymmetry X-ray', () => {
  /**
   * V9-A2 white-box auth-guard asymmetry X-ray: behavioral tests over the five local benchmark apps
   * (TS, Python, Go) plus synthetic TS / Python / Go / Ruby repos written to temp dirs.
   * Deterministic, no network, no code execution of the analyzed apps.
   */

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
})

// Consolidated from tests/fix-repo-origin-map.test.ts.
describe('repo to origin affinity and host quarantine', () => {
  /**
   * P1 #4a Regression Tests:
   * 1. Deterministic Repo→Origin affinity resolution (`resolveRepoOriginAffinity`) across multi-repo
   *    + multi-origin topologies, eliminating `approvedList[0]` fallback distortion.
   * 2. Single-origin runs still bind mounted repo routes/hypotheses cleanly to the sole approved origin.
   * 3. Uniform edge-protected (401-wall) and dead/unreachable (525 / `skippedDeadHosts`) host quarantine:
   *    records a single structured coverage gap (`edge_protected` / `unreachable`) and excludes quarantined
   *    hosts from Wave-1 investigation steps unless an authenticated persona is configured.
   * 4. Per-origin soft fairness / concentration guard (`<= 50%` share when sibling live origins have work).
   */

  function stubBackend(): WorkerBackend {
    return {
      name: 'stub-repo-origin-map',
      async run() {
        return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} }
      },
    } as unknown as WorkerBackend
  }

  function makeBroker(): RequestBroker {
    return new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
    })
  }

  function getPlanner(execution: Execution): ExecReconPlanner {
    return (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
  }

  function makeHyp(overrides: Partial<InvariantHypothesis> & { id: string }): InvariantHypothesis {
    return {
      kind: 'policy_asymmetry',
      capabilityKind: 'policy_asymmetry',
      promotionStatus: 'capability_only',
      mode: 'white-box',
      entity: 'item',
      surface: 'http',
      severity: 'high',
      score: 0.88,
      summary: `Authz guard asymmetry on ${overrides.targetRoute ?? '/api/items'}`,
      preconditions: ['two tenants'],
      verificationHint: 'Compare control vs variant access',
      evidence: [],
      ...overrides,
    }
  }

  describe('P1 #4a: Deterministic Repo→Origin Affinity (no approvedList[0] fallback)', () => {
    test('multi-repo + multi-origin affinity binds dmail, llm-engine, chat-uploader, image-uploader and marks unmapped repos unmapped', () => {
      const approvedOrigins = [
        'https://academy.example',
        'https://billing.example',
        'https://dmail.example',
        'https://docs.example',
        'https://engine.example',
        'https://upload-image.example',
        'https://upload-logs.example',
      ]

      const mappings = resolveRepoOriginAffinity({
        approvedOrigins,
        repos: [
          'dmail',
          'llm-engine',
          'image-uploader',
          'chat-uploader',
          'mystery-cron',
        ],
      })

      const byRepo = new Map(mappings.map(m => [m.repo, m]))
      assert.equal(byRepo.get('dmail')?.origin, 'https://dmail.example')
      assert.equal(byRepo.get('llm-engine')?.origin, 'https://engine.example')
      assert.equal(byRepo.get('image-uploader')?.origin, 'https://upload-image.example')
      assert.equal(byRepo.get('chat-uploader')?.origin, 'https://upload-logs.example')

      const mystery = byRepo.get('mystery-cron')
      assert.ok(mystery, 'mystery-cron mapping record must exist')
      assert.equal(mystery.confidence, 'unmapped', 'unmatched repo on multi-origin run must be marked unmapped')
      assert.equal(mystery.origin, undefined, 'unmatched repo must NEVER fall back to approvedOrigins[0] (academy.example)')
    })

    test('brand-prefixed dyad-* repos resolve deterministically to *.dyad.sh origins without dumping onto academy.dyad.sh', () => {
      const approvedOrigins = [
        'https://academy.dyad.sh',
        'https://billingz.dyad.sh',
        'https://dmail.dyad.sh',
        'https://engine.dyad.sh',
        'https://eve.dyad.sh',
        'https://upload-image.dyad.sh',
        'https://upload-logs.dyad.sh',
      ]

      const mappings = resolveRepoOriginAffinity({
        approvedOrigins,
        repos: [
          '/repos/dmail',
          '/repos/dyad-eve-bot',
          '/repos/dyad-billingz',
          '/repos/dyad-chat-uploader',
          '/repos/dyad-llm-engine',
          '/repos/dyad-image-uploader',
          '/repos/internal-unknown-helper',
        ],
      })

      const byRepo = new Map(mappings.map(m => [m.repo, m]))
      assert.equal(byRepo.get('/repos/dmail')?.origin, 'https://dmail.dyad.sh')
      assert.equal(byRepo.get('/repos/dyad-eve-bot')?.origin, 'https://eve.dyad.sh')
      assert.equal(byRepo.get('/repos/dyad-billingz')?.origin, 'https://billingz.dyad.sh')
      assert.equal(byRepo.get('/repos/dyad-llm-engine')?.origin, 'https://engine.dyad.sh')
      assert.equal(byRepo.get('/repos/dyad-image-uploader')?.origin, 'https://upload-image.dyad.sh')
      assert.equal(byRepo.get('/repos/dyad-chat-uploader')?.origin, 'https://upload-logs.dyad.sh')
      assert.equal(byRepo.get('/repos/internal-unknown-helper')?.confidence, 'unmapped')
      assert.equal(byRepo.get('/repos/internal-unknown-helper')?.origin, undefined)
    })

    test('live-route overlap and package.json homepage/config hints bind opaque repo slugs deterministically', () => {
      const approvedOrigins = [
        'https://academy.example',
        'https://portal.example',
        'https://upload-logs.example',
      ]

      const mappings = resolveRepoOriginAffinity({
        approvedOrigins,
        repos: [
          {
            repo: 'opaque-svc-a',
            declaredRoutes: ['/api/v2/chat-transcripts/:id', '/api/v2/log-bundles'],
          },
          {
            repo: 'opaque-svc-b',
            homepage: 'https://portal.example/dashboard',
          },
          {
            repo: 'opaque-unmapped',
            declaredRoutes: ['/api/nonexistent/only-404'],
          },
        ],
        liveEndpoints: [
          { origin: 'https://upload-logs.example', pathTemplate: '/api/v2/chat-transcripts/99', status: 200 },
          { origin: 'https://upload-logs.example', pathTemplate: '/api/v2/log-bundles', status: 403 },
          // 404 responses and static-only repo_ast rows must NOT count as live-route evidence
          { origin: 'https://academy.example', pathTemplate: '/api/nonexistent/only-404', status: 404 },
          { origin: 'https://academy.example', pathTemplate: '/api/nonexistent/only-404', source: 'repo_ast' },
        ],
      })

      const byRepo = new Map(mappings.map(m => [m.repo, m]))
      assert.equal(byRepo.get('opaque-svc-a')?.origin, 'https://upload-logs.example')
      assert.equal(byRepo.get('opaque-svc-a')?.confidence, 'live_route')
      assert.equal(byRepo.get('opaque-svc-b')?.origin, 'https://portal.example')
      assert.equal(byRepo.get('opaque-svc-b')?.confidence, 'config')
      assert.equal(byRepo.get('opaque-unmapped')?.confidence, 'unmapped')
      assert.equal(byRepo.get('opaque-unmapped')?.origin, undefined)
    })

    test('single-origin run binds mounted repo routes cleanly to the sole approved origin', async (t) => {
      const mappings = resolveRepoOriginAffinity({
        approvedOrigins: ['https://solo.example'],
        repos: ['opaque-monorepo-service'],
      })
      assert.equal(mappings.length, 1)
      assert.equal(mappings[0]!.origin, 'https://solo.example')
      assert.equal(mappings[0]!.confidence, 'single_origin')

      const { storage } = makeStore(t, 'kovo-single-origin-')
      const { runId } = await setupApprovedRun(storage, { seeds: ['https://solo.example'], tier: 2 })
      const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
      t.after(() => exec.stop())
      const planner = getPlanner(exec)

      const synthesis: SynthesizeInvariantsResult = {
        mode: 'white-box',
        hypotheses: [
          makeHyp({
            id: 'hyp_solo_1',
            entity: 'invoice',
            targetRoute: 'GET /api/invoices/:id',
            location: { file: 'opaque-monorepo-service/routes/invoices.ts', line: 12 },
          }),
        ],
        capabilitySeeds: [],
      }
      const createdIds = planner.promoteInvariantHypothesesToWave1ChainSteps(storage.run(runId), synthesis, {
        mountedRepos: ['opaque-monorepo-service'],
      })
      assert.equal(createdIds.length, 1, 'single-origin run must bind mounted repo hypothesis to the sole origin')
      const steps = storage.listChainSteps(runId, storage.run(runId).goalRevision)
      assert.deepEqual(steps[0]!.sourceOrigins, ['https://solo.example'])
    })

    test('ExecReconPlanner.promoteInvariantHypothesesToWave1ChainSteps maps multi-repo hypotheses and skips unmapped instead of dumping onto approvedList[0]', async (t) => {
      const origins = [
        'https://academy.example',
        'https://dmail.example',
        'https://engine.example',
        'https://upload-image.example',
        'https://upload-logs.example',
      ]
      const { storage } = makeStore(t, 'kovo-multi-origin-wave1-')
      const { runId } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
      const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
      t.after(() => exec.stop())
      const planner = getPlanner(exec)

      const synthesis: SynthesizeInvariantsResult = {
        mode: 'white-box',
        hypotheses: [
          makeHyp({
            id: 'hyp_dmail',
            entity: 'message',
            targetRoute: 'GET /api/messages/:id',
            location: { file: 'dmail/src/routes/messages.ts', line: 22 },
          }),
          makeHyp({
            id: 'hyp_engine',
            entity: 'completion',
            targetRoute: 'POST /v1/completions',
            location: { file: 'llm-engine/src/server.ts', line: 45 },
          }),
          makeHyp({
            id: 'hyp_chat_upload',
            entity: 'transcript',
            targetRoute: 'POST /api/chat/upload',
            location: { file: 'chat-uploader/src/upload.ts', line: 18 },
          }),
          makeHyp({
            id: 'hyp_unmapped_1',
            entity: 'cronjob',
            targetRoute: 'POST /internal/cron/sync',
            location: { file: 'mystery-worker/src/sync.ts', line: 10 },
          }),
          makeHyp({
            id: 'hyp_unmapped_2',
            kind: 'trust_boundary_mismatch',
            entity: 'boundary',
            summary: 'Internal queue worker forwards untrusted metadata',
            location: { file: 'mystery-worker/src/worker.ts', line: 33 },
          }),
        ],
        capabilitySeeds: [],
      }

      const createdIds = planner.promoteInvariantHypothesesToWave1ChainSteps(storage.run(runId), synthesis, {
        mountedRepos: ['dmail', 'llm-engine', 'image-uploader', 'chat-uploader', 'mystery-worker'],
        maxSteps: 10,
      })

      const steps = storage.listChainSteps(runId, storage.run(runId).goalRevision)
      assert.equal(createdIds.length, 3, 'only the 3 deterministically mapped repos should create Wave-1 steps')
      const originByEntity = new Map(steps.map(s => [s.title.includes('message') ? 'message' : s.title.includes('completion') ? 'completion' : 'transcript', s.sourceOrigins]))
      assert.deepEqual(originByEntity.get('message'), ['https://dmail.example'])
      assert.deepEqual(originByEntity.get('completion'), ['https://engine.example'])
      assert.deepEqual(originByEntity.get('transcript'), ['https://upload-logs.example'])
      assert.equal(
        steps.filter(s => s.sourceOrigins.includes('https://academy.example')).length,
        0,
        'approvedList[0] (academy.example) must receive ZERO misattributed steps from unmapped repos',
      )
      const events = storage.eventsAfter(runId, 0, 50)
      const skippedEvent = events.find(e => e.kind === 'invariants.unmapped_origin_skipped')
      assert.ok(skippedEvent, 'must emit invariants.unmapped_origin_skipped telemetry event')
      assert.equal((skippedEvent.detail as { unmappedCount?: number }).unmappedCount, 2)
    })
  })

  describe('P1 #4a: Edge-Protected & Dead Host Quarantine', () => {
    test('detectQuarantinedOrigins quarantines Phase-0 edgeProtectedOrigins, skippedDeadHosts, uniform 401-walls, and 525-only hosts when 0 personas exist', () => {
      const approved = [
        'https://live-app.example',
        'https://edge-wall.example',
        'https://dead-525.example',
        'https://telemetry-401.example',
        'https://telemetry-525.example',
      ]

      const resNoPersonas = detectQuarantinedOrigins({
        approvedOrigins: approved,
        edgeProtectedOrigins: [{ origin: 'https://edge-wall.example', reason: 'Cloudflare Access 401 wall', status: 401, requestsUsed: 3 }],
        skippedDeadHosts: [{ origin: 'https://dead-525.example', reason: '525 SSL handshake failed', requestsUsed: 2 }],
        observedExchanges: [
          { origin: 'https://live-app.example', status: 200, pathAndQuery: '/' },
          { origin: 'https://live-app.example', status: 401, pathAndQuery: '/api/admin' },
          { origin: 'https://telemetry-401.example', status: 401, pathAndQuery: '/' },
          { origin: 'https://telemetry-401.example', status: 401, pathAndQuery: '/api/health' },
          { origin: 'https://telemetry-401.example', status: 401, pathAndQuery: '/api/status' },
          { origin: 'https://telemetry-525.example', status: 525, pathAndQuery: '/' },
          { origin: 'https://telemetry-525.example', status: 525, pathAndQuery: '/health' },
          { origin: 'https://telemetry-525.example', status: 525, pathAndQuery: '/api' },
        ],
        personas: [],
      })

      assert.deepEqual(resNoPersonas.activeOrigins, ['https://live-app.example'])
      assert.equal(resNoPersonas.quarantined.get('https://edge-wall.example')?.reason, 'edge_protected')
      assert.equal(resNoPersonas.quarantined.get('https://dead-525.example')?.reason, 'unreachable')
      assert.equal(resNoPersonas.quarantined.get('https://telemetry-401.example')?.reason, 'edge_protected')
      assert.equal(resNoPersonas.quarantined.get('https://telemetry-525.example')?.reason, 'unreachable')

      // Supplying an authenticated persona for edge-wall.example releases ONLY that edge-protected host;
      // dead-525.example stays unreachable.
      const resWithPersona = detectQuarantinedOrigins({
        approvedOrigins: approved,
        edgeProtectedOrigins: ['https://edge-wall.example'],
        skippedDeadHosts: [{ origin: 'https://dead-525.example', reason: '525 SSL handshake failed', requestsUsed: 2 }],
        personas: [{ handle: 'alice', originAllowlist: ['https://edge-wall.example'] }],
      })
      assert.ok(resWithPersona.activeOrigins.includes('https://edge-wall.example'), 'authenticated persona unlocks edge_protected origin')
      assert.ok(!resWithPersona.activeOrigins.includes('https://dead-525.example'), 'dead 525 host stays quarantined even with personas')
    })

    test('ExecReconPlanner records a single structured coverage gap per quarantined host and blocks Wave-1 steps on quarantined origins', async (t) => {
      const liveA = 'https://app-live.example'
      const liveB = 'https://api-live.example'
      const edgeWall = 'https://gated-edge.example'
      const deadHost = 'https://broken-525.example'

      const { storage } = makeStore(t, 'kovo-quarantine-gaps-')
      const { runId } = await setupApprovedRun(storage, { seeds: [edgeWall, deadHost, liveA, liveB], tier: 2 })
      const exec = new Execution(storage, { broker: makeBroker(), backend: stubBackend(), deterministicSweep: false })
      t.after(() => exec.stop())
      const planner = getPlanner(exec)
      const run = storage.run(runId)

      // Quarantine edgeWall and deadHost (call twice to prove single idempotent coverage gap per host).
      planner.refreshQuarantinedOriginsFromPhase0(run, {
        edgeProtectedOrigins: [{ origin: edgeWall, reason: 'uniform 401 Access wall', status: 401, requestsUsed: 4 }],
        skippedDeadHosts: [{ origin: deadHost, reason: 'HTTP 525 SSL handshake failed', requestsUsed: 2 }],
      })
      planner.refreshQuarantinedOriginsFromPhase0(run, {
        edgeProtectedOrigins: [{ origin: edgeWall, reason: 'uniform 401 Access wall', status: 401, requestsUsed: 4 }],
        skippedDeadHosts: [{ origin: deadHost, reason: 'HTTP 525 SSL handshake failed', requestsUsed: 2 }],
      })

      const coverage = storage.listCoverageEntries(runId, run.goalRevision)
      assert.equal(coverage.length, 2, 'must record exactly 1 structured coverage gap per quarantined host')
      const edgeGap = coverage.find(c => c.origin === edgeWall)
      const deadGap = coverage.find(c => c.origin === deadHost)
      assert.equal(edgeGap?.proofGapReason, 'edge_protected')
      assert.equal(edgeGap?.status, 'needs_follow_up')
      assert.equal(deadGap?.proofGapReason, 'unreachable')
      assert.equal(deadGap?.status, 'needs_follow_up')

      // Wave-1 invariant promotion must skip quarantined hosts and emit only live-origin steps.
      const synthesis: SynthesizeInvariantsResult = {
        mode: 'white-box',
        hypotheses: [
          makeHyp({ id: 'hyp_edge', serviceOrigin: edgeWall, entity: 'edge_admin', targetRoute: 'GET /admin' }),
          makeHyp({ id: 'hyp_dead', serviceOrigin: deadHost, entity: 'dead_sync', targetRoute: 'POST /sync' }),
          makeHyp({ id: 'hyp_live_a', serviceOrigin: liveA, entity: 'order', targetRoute: 'GET /api/orders/:id' }),
        ],
        capabilitySeeds: [],
      }
      const wave1Ids = planner.promoteInvariantHypothesesToWave1ChainSteps(storage.run(runId), synthesis)
      assert.equal(wave1Ids.length, 1, 'only live reachable origin should receive a Wave-1 step')
      const wave1Steps = storage.listChainSteps(runId, run.goalRevision)
      assert.deepEqual(wave1Steps[0]!.sourceOrigins, [liveA])

      const allSteps = storage.listChainSteps(runId, run.goalRevision)
      for (const step of allSteps) {
        assert.ok(!step.sourceOrigins.includes(edgeWall), 'quarantined edge_protected host must never receive investigation steps')
        assert.ok(!step.sourceOrigins.includes(deadHost), 'quarantined unreachable host must never receive investigation steps')
      }

      // FrontierDispatcher wired to ExecReconPlanner also excludes quarantined steps at dispatch time.
      const readySteps: DispatchLaneStep[] = [
        { id: 's-edge', seq: 1, priority: 99, title: 'Edge step', sourceOrigins: [edgeWall] },
        { id: 's-dead', seq: 2, priority: 98, title: 'Dead step', sourceOrigins: [deadHost] },
        { id: 's-live-a', seq: 3, priority: 80, title: 'Live A step', sourceOrigins: [liveA] },
        { id: 's-live-b', seq: 4, priority: 79, title: 'Live B step', sourceOrigins: [liveB] },
      ]
      const plan = planner.frontierDispatcherFor(runId).dispatch(readySteps, 4)
      assert.deepEqual(plan.ordered.map(s => s.id), ['s-live-a', 's-live-b'])
    })
  })

  describe('P1 #4a: Per-Origin Soft Fairness / Concentration Guard (<= 50%)', () => {
    test('applyCrownJewelStepBudget prevents origin[0] from monopolizing >50% of queued steps across live sibling origins', () => {
      const origin0 = 'https://api-alpha.example'
      const origin1 = 'https://api-beta.example'
      const origin2 = 'https://api-gamma.example'

      const candidates = [
        // 8 higher-priority steps all on origin[0]
        ...Array.from({ length: 8 }, (_, i) => ({
          title: `Alpha route ${i + 1}`,
          priority: 95 - i,
          origins: [origin0],
        })),
        // 4 slightly lower-priority steps on sibling live origins
        ...Array.from({ length: 4 }, (_, i) => ({
          title: `Beta route ${i + 1}`,
          priority: 82 - i,
          origins: [origin1],
        })),
        ...Array.from({ length: 4 }, (_, i) => ({
          title: `Gamma route ${i + 1}`,
          priority: 80 - i,
          origins: [origin2],
        })),
      ]

      const hostTiers = {
        [origin0]: 'crown_jewel' as const,
        [origin1]: 'crown_jewel' as const,
        [origin2]: 'standard' as const,
      }

      const selected = applyCrownJewelStepBudget(candidates, hostTiers, [], 8)
      assert.equal(selected.length, 8)
      const count0 = selected.filter(s => s.origins[0] === origin0).length
      const countSiblings = selected.filter(s => s.origins[0] !== origin0).length
      assert.ok(count0 <= 4, `origin[0] must not exceed 50% (4/8), got ${count0}/8`)
      assert.ok(countSiblings >= 4, `sibling live origins must receive >= 50% (4/8), got ${countSiblings}/8`)
    })

    test('dispatchFrontierWave enforces <=50% per-origin fairness with soft backfill', () => {
      const origin0 = 'https://app0.example'
      const origin1 = 'https://app1.example'

      const dispatchSteps: DispatchLaneStep[] = [
        ...Array.from({ length: 6 }, (_, i) => ({
          id: `a-${i + 1}`,
          seq: i + 1,
          priority: 95 - i,
          title: `Route check A-${i + 1}`,
          sourceOrigins: [origin0],
          lane: 'route' as const,
        })),
        ...Array.from({ length: 4 }, (_, i) => ({
          id: `b-${i + 1}`,
          seq: 10 + i,
          priority: 85 - i,
          title: `Route check B-${i + 1}`,
          sourceOrigins: [origin1],
          lane: 'route' as const,
        })),
      ]
      const wave = dispatchFrontierWave(dispatchSteps, 6)
      assert.equal(wave.ordered.length, 6)
      const waveCount0 = wave.ordered.filter(s => s.sourceOrigins?.[0] === origin0).length
      assert.ok(waveCount0 <= 3, `origin[0] must not exceed 50% of dispatched wave (3/6), got ${waveCount0}/6`)

      // Soft backfill: when sibling origin has only 1 item and limit is 6, remaining slots backfill instead of idling.
      const softItems = [
        { id: 'x1', origin: origin0 },
        { id: 'x2', origin: origin0 },
        { id: 'x3', origin: origin0 },
        { id: 'x4', origin: origin0 },
        { id: 'x5', origin: origin0 },
        { id: 'y1', origin: origin1 },
      ]
      const backfilled = enforcePerOriginFairness(softItems, {
        limit: 6,
        originOf: item => item.origin,
      })
      assert.equal(backfilled.length, 6, 'soft backfill must fill unused slots when sibling origins are exhausted')
      assert.ok(backfilled.some(item => item.id === 'y1'), 'sibling item must still be selected before backfill')
    })
  })
})

// Consolidated from tests/fix-wave1-noise.test.ts.
describe('wave-1 noise: server action hints, code slices, edge walls', () => {
  /**
   * Regression suite for P0 #3b, P1 #4b, and P1 #5a:
   * - P0 #3b: Stop minting fake `POST /_actions/<fn>` routes for Next.js `"use server"` functions; record metadata hints instead
   * - P1 #4b: Multi-repo mounted workspaces attach real bounded `phase0.code_slices` (`code_slices_attached > 0`)
   * - P1 #5a: Phase-0 uniform edge-protection wall fingerprinting (Vercel Deployment Protection 401, Cloudflare Access 302/403)
   *           fast-fails edge-walled hosts, records `edgeProtectedOrigins`, and emits `phase0.edge_protected` without hurting siblings
   */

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

  function makeMultiOriginGrant(origins: readonly string[], tier: 0 | 1 | 2 = 2): Grant {
    const allowed = new Set(origins.map(o => new URL(o).origin))
    return {
      runId: 'test-wave1-noise',
      scopeRevision: 1,
      tier,
      allowLocalLab: true,
      canRead(origin: string) {
        try { return allowed.has(new URL(origin).origin) } catch { return false }
      },
      canWrite(origin: string) {
        try { return allowed.has(new URL(origin).origin) } catch { return false }
      },
      canUseAuth() { return true },
      audit() { /* noop */ },
    } as unknown as Grant
  }

  function makeExchange(
    req: BrokerHttpRequest,
    status: number,
    mediaType: string,
    body: string,
    seq: number,
    extra?: {
      respHeaders?: Record<string, string>
      finalOrigin?: string
      finalPathAndQuery?: string
      redirectOrigins?: string[]
      redirectPaths?: string[]
    },
  ): BrokerExchangeResult {
    return {
      id: `ex-${seq}`,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      status,
      mediaType,
      respHeaders: { 'content-type': mediaType, ...(extra?.respHeaders ?? {}) },
      reqHeaders: req.headers ?? {},
      body,
      bodyPreview: body.slice(0, 512),
      bodySha256: '0'.repeat(64),
      truncated: false,
      elapsedMs: 1,
      redirectPaths: extra?.redirectPaths ?? [],
      redirectOrigins: extra?.redirectOrigins ?? [req.origin],
      finalOrigin: extra?.finalOrigin ?? req.origin,
      finalPathAndQuery: extra?.finalPathAndQuery ?? req.pathAndQuery,
      personaHandle: req.persona ?? null,
      createdAt: Date.now(),
    } as unknown as BrokerExchangeResult
  }

  describe('P0 #3b: Stop emitting fake POST /_actions/<fn> endpoints for Next.js "use server"', () => {
    test('"use server" functions record serverActions metadata without minting synthetic /_actions/* routes', async t => {
      const reposDir = makeTempDir(t, 'kovo-wave1-actions-')
      writeTree(reposDir, {
        'acme/web/src/app/settings/actions.ts': [
          '"use server"',
          'export async function redeemReferralAwardAction(code: string) {',
          '  return db.query("UPDATE referrals SET redeemed = true WHERE code = $1", [code])',
          '}',
          'export async function updateWorkspaceName(name: string) {',
          '  return { name }',
          '}',
        ].join('\n'),
        'acme/web/src/app/settings/page.tsx': [
          'import { redeemReferralAwardAction } from "./actions"',
          'export default function SettingsPage() {',
          '  return redeemReferralAwardAction',
          '}',
        ].join('\n'),
        'acme/web/src/app/api/orders/[id]/route.ts': [
          'export async function GET(req: Request) {',
          '  return Response.json({ ok: true })',
          '}',
        ].join('\n'),
      })

      const extracted = extractStaticFrameworkRoutes(reposDir)
      assert.ok(extracted.frameworks.includes('nextjs'))
      assert.equal(
        extracted.routes.some(r => r.pathTemplate.startsWith('/_actions/')),
        false,
        'Must NOT emit synthetic /_actions/<fn> routes',
      )
      assert.ok(extracted.routes.some(r => r.pathTemplate === '/api/orders/:id' && r.method === 'GET'))
      assert.equal(extracted.serverActions.length, 2)
      const redeemHint = extracted.serverActions.find(a => a.actionName === 'redeemReferralAwardAction')
      assert.ok(redeemHint, 'Expected metadata hint for redeemReferralAwardAction')
      assert.equal(redeemHint.headerHint, 'Next-Action')
      assert.equal(redeemHint.pageRoute, '/settings')
      assert.ok(redeemHint.sinkKinds.includes('server_action'))

      // End-to-end Tier-0 Phase-0 recon must NOT persist /_actions/* into SQLite endpoints
      const { storage } = makeStore(t, 'kovo-wave1-actions-db-')
      const origin = 'https://web.acme.test'
      const setup = await setupApprovedRun(storage, { seeds: [origin], tier: 0 })
      const res = await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 0,
        origins: [origin],
        reposDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant(origin, { tier: 0 }),
        signal: AbortSignal.timeout(15_000),
      })

      const storedEndpoints = storage.listEndpoints(setup.runId, { limit: 200 })
      assert.equal(
        storedEndpoints.some(ep => ep.pathTemplate.startsWith('/_actions/')),
        false,
        'Phase-0 recon must NOT persist synthetic /_actions/* endpoints into store',
      )
      assert.ok(storedEndpoints.some(ep => ep.pathTemplate === '/api/orders/:id'))
      assert.equal(res.repoStaticExtraction?.serverActions?.length, 2)
    })
  })

  describe('P1 #4b: Multi-repo mounted workspaces attach real phase0.code_slices', () => {
    test('multi-repo mounted workspace with Next.js + Express services attaches bounded code slices (> 0)', async t => {
      const reposDir = makeTempDir(t, 'kovo-wave1-multirepo-')
      writeTree(reposDir, {
        'acme/uploader-svc/package.json': JSON.stringify({ name: 'uploader-svc' }),
        'acme/uploader-svc/index.js': [
          'const express = require("express")',
          'const app = express()',
          'app.post("/generate-upload-url", async (req, res) => {',
          '  const signed = await fetch("https://storage.example.test/" + req.body.extension)',
          '  res.json({ url: signed.url })',
          '})',
        ].join('\n'),
        'acme/engine-svc/package.json': JSON.stringify({ name: 'engine-svc' }),
        'acme/engine-svc/src/routes.ts': [
          'import express from "express"',
          'const app = express()',
          'app.post("/v1/tools/web-crawl", async (req, res) => {',
          '  const out = await fetch(req.body.url)',
          '  res.json({ ok: Boolean(out) })',
          '})',
        ].join('\n'),
        'acme/portal-app/package.json': JSON.stringify({ name: 'portal-app' }),
        'acme/portal-app/src/app/api/admin/usage/route.ts': [
          'export async function GET(req: Request) {',
          '  const rows = await db.query("SELECT * FROM usage")',
          '  return Response.json({ rows })',
          '}',
        ].join('\n'),
        'acme/billing-svc/package.json': JSON.stringify({ name: 'billing-svc' }),
        'acme/billing-svc/src/server.ts': [
          'import express from "express"',
          'const app = express()',
          'app.get("/api/invoices", async (req, res) => {',
          '  res.json({ invoices: [] })',
          '})',
        ].join('\n'),
      })

      const origins = ['https://portal.acme.test', 'https://engine.acme.test', 'https://upload.acme.test']
      const { storage } = makeStore(t, 'kovo-wave1-multirepo-db-')
      const setup = await setupApprovedRun(storage, { seeds: origins, tier: 0 })
      const res = await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 0,
        origins,
        reposDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeMultiOriginGrant(origins, 0),
        signal: AbortSignal.timeout(20_000),
      })

      assert.ok(res.codeSlices, 'Expected codeSlices summary')
      assert.equal(res.codeSlices.codeSlice, 'attached', `Expected codeSlice=attached, got ${JSON.stringify(res.codeSlices)}`)
      assert.ok(res.codeSlices.attached > 0, `Expected code_slices_attached > 0, got ${res.codeSlices.attached}`)
      assert.ok(res.codeSlices.routes > 0, `Expected code_slices_routes > 0, got ${res.codeSlices.routes}`)
      assert.ok(res.codeSlices.avgBytes > 0 && res.codeSlices.avgBytes <= 600, `Expected bounded avgBytes, got ${res.codeSlices.avgBytes}`)

      const attachedHypotheses = (res.codeToRuntimeHypotheses ?? []).filter(h => Boolean(h.codeSlice))
      assert.equal(attachedHypotheses.length, res.codeSlices.attached)
      for (const h of attachedHypotheses) {
        assert.ok(Buffer.byteLength(JSON.stringify(h.codeSlice), 'utf8') <= 600)
      }

      const sliceEvents = storage.eventsAfter(setup.runId, 0, 5000).filter(e => e.kind === 'phase0.code_slices')
      assert.equal(sliceEvents.length, 1)
      const detail = sliceEvents[0]!.detail as Record<string, unknown>
      assert.equal(detail.codeSlice, 'attached')
      assert.ok(Number(detail.code_slices_attached) > 0)
    })

    test('multi-repo workspace without /admin or intra-file sink rules STILL attaches real code slices to mounted routes', async t => {
      const reposDir = makeTempDir(t, 'kovo-wave1-multirepo-fallback-')
      writeTree(reposDir, {
        'org/svc-alpha/index.ts': [
          'import express from "express"',
          'const app = express()',
          'app.post("/generate-upload-url", (req, res) => { res.json({ ok: true }) })',
        ].join('\n'),
        'org/svc-beta/index.ts': [
          'import express from "express"',
          'const app = express()',
          'app.get("/v1/models", (req, res) => { res.json({ models: [] }) })',
        ].join('\n'),
      })

      const origins = ['https://alpha.org.test', 'https://beta.org.test']
      const { storage } = makeStore(t, 'kovo-wave1-multirepo-fb-db-')
      const setup = await setupApprovedRun(storage, { seeds: origins, tier: 0 })
      const res = await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 0,
        origins,
        reposDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeMultiOriginGrant(origins, 0),
        signal: AbortSignal.timeout(20_000),
      })

      assert.equal(res.codeSlices?.codeSlice, 'attached')
      assert.ok((res.codeSlices?.attached ?? 0) >= 2, `Expected >= 2 slices across both repos, got ${res.codeSlices?.attached}`)
    })
  })

  describe('P1 #5a: Phase-0 uniform edge-protection wall fingerprinting', () => {
    test('uniform Vercel 401 wall & CF Access wall fast-fail and emit phase0.edge_protected while healthy sibling maps normally', async t => {
      const vercelOrigin = 'https://walled-vercel.edge.test'
      const cfOrigin = 'https://walled-cf.edge.test'
      const healthyOrigin = 'https://healthy-api.edge.test'
      const partialAuthOrigin = 'https://partial-auth.edge.test'
      const origins = [vercelOrigin, cfOrigin, healthyOrigin, partialAuthOrigin]

      let seq = 0
      const reqCountByOrigin = new Map<string, number>()
      const broker = {
        async executeHttp(req: BrokerHttpRequest) {
          seq += 1
          reqCountByOrigin.set(req.origin, (reqCountByOrigin.get(req.origin) ?? 0) + 1)
          if (req.origin === vercelOrigin) {
            return makeExchange(
              req,
              401,
              'text/html',
              '<html><head><title>Login – Vercel</title></head><body>Vercel Deployment Protection: Authentication Required</body></html>',
              seq,
              {
                respHeaders: {
                  'x-vercel-id': 'iad1::987654321',
                  'set-cookie': '_vercel_sso_nonce=nonce123; HttpOnly; Secure',
                },
              },
            )
          }
          if (req.origin === cfOrigin) {
            return makeExchange(
              req,
              302,
              'text/html',
              '',
              seq,
              {
                respHeaders: {
                  location: 'https://corp.cloudflareaccess.com/cdn-cgi/access/login/walled-cf.edge.test',
                  'cf-ray': '123456-LAX',
                },
              },
            )
          }
          if (req.origin === partialAuthOrigin) {
            // Root returns 401 with x-vercel-id, but unknown calibration paths return 404 -> NOT an edge wall!
            if (req.pathAndQuery === '/') {
              return makeExchange(req, 401, 'text/html', '<html><body>Unauthorized</body></html>', seq, {
                respHeaders: { 'x-vercel-id': 'iad1::app-route' },
              })
            }
            if (req.pathAndQuery === '/robots.txt') {
              return makeExchange(req, 200, 'text/plain', 'User-agent: *\nAllow: /api/status\n', seq)
            }
            return makeExchange(req, 404, 'application/json', '{"error":"not found"}', seq, {
              respHeaders: { 'x-vercel-id': 'iad1::app-route' },
            })
          }
          // Healthy sibling origin
          if (req.pathAndQuery === '/') {
            return makeExchange(req, 200, 'text/html', '<html><body><a href="/api/items">Items</a></body></html>', seq)
          }
          if (req.pathAndQuery === '/api/items') {
            return makeExchange(req, 200, 'application/json', JSON.stringify({ items: [{ id: 'itm_1' }] }), seq)
          }
          return makeExchange(req, 404, 'text/plain', 'Not Found', seq)
        },
      } as unknown as RequestBroker

      const { storage } = makeStore(t, 'kovo-wave1-edge-db-')
      const setup = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
      const res = await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 2,
        origins,
        perOriginCap: 25,
        broker,
        grant: makeMultiOriginGrant(origins, 2),
        signal: AbortSignal.timeout(15_000),
      })

      // Both uniform edge-walled origins fast-failed at <= 4 requests
      assert.ok((reqCountByOrigin.get(vercelOrigin) ?? 99) <= 4, `Vercel walled host should fast-fail (got ${reqCountByOrigin.get(vercelOrigin)} reqs)`)
      assert.ok((reqCountByOrigin.get(cfOrigin) ?? 99) <= 4, `CF Access walled host should fast-fail (got ${reqCountByOrigin.get(cfOrigin)} reqs)`)

      // Recorded cleanly in result.edgeProtectedOrigins
      const edgeList = res.edgeProtectedOrigins ?? []
      assert.equal(edgeList.length, 2, `Expected 2 edgeProtectedOrigins, got ${JSON.stringify(edgeList)}`)
      const vercelRec = edgeList.find(e => e.origin === vercelOrigin)
      const cfRec = edgeList.find(e => e.origin === cfOrigin)
      assert.ok(vercelRec)
      assert.equal(vercelRec.vendor, 'vercel_deployment_protection')
      assert.equal(vercelRec.status, 401)
      assert.ok(vercelRec.probesObserved >= 3)
      assert.ok(cfRec)
      assert.equal(cfRec.vendor, 'cloudflare_access')
      assert.equal(cfRec.status, 302)

      // Partial auth origin (401 on /, 404 on unknown paths) MUST NOT be flagged as edge-protected
      assert.equal(edgeList.some(e => e.origin === partialAuthOrigin), false, 'Partial auth host must NOT be quarantined as uniform edge wall')

      // Structured phase0.edge_protected events emitted for both walled hosts
      const edgeEvents = storage.eventsAfter(setup.runId, 0, 5000).filter(e => e.kind === 'phase0.edge_protected')
      assert.equal(edgeEvents.length, 2)
      assert.ok(edgeEvents.some(e => (e.detail as Record<string, unknown>).origin === vercelOrigin))
      assert.ok(edgeEvents.some(e => (e.detail as Record<string, unknown>).origin === cfOrigin))

      // Healthy sibling mapped normally
      const healthyEndpoints = storage.listEndpoints(setup.runId, { origin: healthyOrigin, limit: 100 })
      assert.ok(healthyEndpoints.some(ep => ep.pathTemplate === '/api/items'), 'Healthy sibling origin must map /api/items normally')
    })
  })
})

// Consolidated from tests/v9-c10-triage-and-dedup.test.ts.
describe('program-graph origin binding, asset triage, and dedup', () => {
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
      leadMarketEnabled: false, // pins the classic investigator flow this scripted turn driver drives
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
})

// Consolidated from tests/v9-repo-bash.test.ts.
describe('sandboxed repo_bash over the read-only repos mount', () => {
  /**
   * Stream 15 — sandboxed `repo_bash` over the read-only `/repos` worker mount.
   *
   *  1. One lazily opened worker session is shared by every call (concurrent first calls coalesce), recovers after a
   *     mid-command session failure, and `close()` is idempotent and tears down a session that finishes opening late.
   *  2. `cwd` must stay a relative path inside /repos (absolute, traversal, NUL, backslash, and overlong input are
   *     rejected before any container starts); valid paths are POSIX single-quoted.
   *  3. Timeouts clamp to [1s, 30s] and combined output caps at 16 KiB.
   *  4. Only `LinuxWorkerBackend` gets the tool; `local-jq` / fake backends do not, and unwired runs never list it.
   *  5. The sharded white-box auditor runs `repo_bash` follow-ups with paired tool-call / tool-result history.
   *  6. The Option 7 investigator runs `repo_bash`, counts it, and charges the per-asset source budget.
   *  7. `maybeRunV9Option7Engine` forwards `repoBash` and ALWAYS awaits `closeRepoBash()`, even when the run throws.
   *
   * Hermetic: fake worker sessions + scripted turn drivers; zero Docker, zero network, zero LLM.
   */

  interface ExecCall { readonly command: string; readonly timeoutMs: number | undefined }

  /** Fake worker backend: counts opens, records exec calls, optionally delays opens or fails one exec. */
  function makeFakeBackend(opts: { openDelayMs?: number; failExecOnce?: boolean; stdout?: (command: string) => string } = {}) {
    const state = { opens: 0, closes: 0, execs: [] as ExecCall[], openOptions: [] as unknown[], failNext: opts.failExecOnce === true }
    const backend = {
      run: async () => { throw new Error('not used') },
      verifyStaticAst: async () => { throw new Error('not used') },
      openSession: async (assignmentId: string, _signal: AbortSignal, options?: unknown): Promise<WorkerSession> => {
        assert.equal(assignmentId, 'v9-repo-bash')
        state.opens += 1
        state.openOptions.push(options)
        if (opts.openDelayMs) await new Promise(resolve => setTimeout(resolve, opts.openDelayMs))
        let sessionClosed = false
        return {
          exec: async (command: string, _outputs: string[], _sig: AbortSignal, timeoutMs?: number): Promise<WorkerResult> => {
            if (sessionClosed) throw new Error('Worker session is closed.')
            state.execs.push({ command, timeoutMs })
            if (state.failNext) { state.failNext = false; sessionClosed = true; throw new Error('Worker session exited unexpectedly.') }
            return { exitCode: 0, stdout: opts.stdout ? opts.stdout(command) : 'ok\n', stderr: '', outputs: {} }
          },
          close: async () => { if (!sessionClosed) { sessionClosed = true; state.closes += 1 } },
        } as unknown as WorkerSession
      },
    } as unknown as WorkerBackend
    return { backend, state }
  }

  function put(root: string, rel: string, body: string): void {
    const abs = join(root, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, body, 'utf8')
  }

  test('1: lazy single-session reuse, concurrent open coalescing, crash recovery, and idempotent close', async () => {
    const { backend, state } = makeFakeBackend({ openDelayMs: 20, failExecOnce: false })
    const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/fake-repos', runId: 'run_rb_1' })
    assert.equal(state.opens, 0, 'building the handle starts no container')
    const results = await Promise.all([1, 2, 3, 4, 5].map(i => handle.exec({ command: `echo ${i}` })))
    assert.ok(results.every(r => r.ok && r.exitCode === 0))
    assert.equal(state.opens, 1, 'parallel first calls coalesce onto ONE openSession')
    assert.deepEqual(state.openOptions[0], { reposDir: '/tmp/fake-repos', runId: 'run_rb_1' })
    await handle.exec({ command: 'echo again' })
    assert.equal(state.opens, 1, 'later calls reuse the warm session')
    await handle.close()
    await handle.close()
    assert.equal(state.closes, 1, 'close is idempotent and closes the session exactly once')
    const afterClose = await handle.exec({ command: 'echo late' })
    assert.equal(afterClose.ok, false)
    assert.equal(afterClose.error, 'repo_bash_closed')
    assert.equal(state.opens, 1, 'a closed handle never reopens a container')

    // Mid-command session failure: the dead session is dropped and the next call reopens a fresh one.
    const crashy = makeFakeBackend({ failExecOnce: true })
    const errors: string[] = []
    const h2 = createWorkerRepoBashHandle({ backend: crashy.backend, reposDir: '/tmp/r', runId: 'run_rb_1b', onError: m => errors.push(m) })
    const failed = await h2.exec({ command: 'rg foo' })
    assert.equal(failed.ok, false)
    assert.match(failed.error ?? '', /^session_error: Worker session exited unexpectedly/)
    assert.equal(errors.length, 1, 'session failures reach the diagnostic sink')
    const recovered = await h2.exec({ command: 'rg foo' })
    assert.equal(recovered.ok, true)
    assert.equal(crashy.state.opens, 2, 'recovery reopens exactly one new session')
    await h2.close()

    // close() racing an in-flight open: the late session is torn down, never leaked.
    const slow = makeFakeBackend({ openDelayMs: 30 })
    const h3 = createWorkerRepoBashHandle({ backend: slow.backend, reposDir: '/tmp/r', runId: 'run_rb_1c' })
    const pending = h3.exec({ command: 'ls' })
    await new Promise(resolve => setTimeout(resolve, 5))
    await h3.close()
    const raced = await pending
    assert.equal(raced.ok, false)
    assert.equal(raced.error, 'repo_bash_closed')
    assert.equal(slow.state.opens, 1)
    assert.equal(slow.state.closes, 1, 'session that finished opening after close() is closed')
    assert.equal(slow.state.execs.length, 0)
  })

  test('2: cwd must be relative inside /repos; valid paths are POSIX single-quoted; commands are validated', async () => {
    for (const bad of ['/etc', '../x', 'a/../../b', 'a/..', 'a\\b', 'a\0b', 'x'.repeat(257)]) {
      assert.equal(resolveRepoBashCwd(bad), null, `cwd ${JSON.stringify(bad.slice(0, 20))} must be rejected`)
    }
    assert.equal(resolveRepoBashCwd(undefined), '/repos')
    assert.equal(resolveRepoBashCwd(''), '/repos')
    assert.equal(resolveRepoBashCwd('./packages//api/'), '/repos/packages/api')
    assert.equal(shellSingleQuote("it's"), `'it'\\''s'`)

    const { backend, state } = makeFakeBackend()
    const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_rb_2', defaultCwd: 'apps/web' })
    const rejected = await handle.exec({ command: 'ls', cwd: '../../etc' })
    assert.deepEqual(rejected, { ok: false, exitCode: 2, stdout: '', stderr: '', truncated: false, timedOut: false, error: 'invalid_cwd: must be a relative path inside /repos' })
    assert.equal((await handle.exec({ command: 'ls', cwd: '/repos' })).error, 'invalid_cwd: must be a relative path inside /repos')
    assert.equal((await handle.exec({ command: '   ' })).error, 'invalid_command')
    assert.equal((await handle.exec({ command: 'x'.repeat(8_001) })).error, 'invalid_command')
    assert.equal(state.opens, 0, 'invalid requests never start a container')

    await handle.exec({ command: 'rg -n UseGuards | head -5' })
    await handle.exec({ command: 'ls', cwd: "pkg/it's here" })
    assert.equal(state.execs[0]!.command, `cd '/repos/apps/web' && {\nrg -n UseGuards | head -5\n}`, 'default cwd is applied and quoted')
    assert.equal(state.execs[1]!.command, `cd '/repos/pkg/it'\\''s here' && {\nls\n}`, 'single quotes in cwd are escaped')
    await handle.close()
  })

  test('3: timeouts clamp to [1s, 30s] and combined output caps at 16 KiB', async () => {
    assert.equal(clampRepoBashTimeoutMs(undefined), 15_000)
    assert.equal(clampRepoBashTimeoutMs(Number.NaN), 15_000)
    assert.equal(clampRepoBashTimeoutMs(5), 1_000)
    assert.equal(clampRepoBashTimeoutMs(10 * 60_000), 30_000)
    assert.equal(clampRepoBashTimeoutMs(7_500.9), 7_500)

    const big = 'a'.repeat(REPO_BASH_MAX_OUTPUT_BYTES + 500)
    const { backend, state } = makeFakeBackend({ stdout: () => big })
    const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_rb_3' })
    const res = await handle.exec({ command: 'cat big', timeoutMs: 999_999 })
    assert.equal(state.execs[0]!.timeoutMs, 30_000, 'session.exec receives the clamped timeout')
    await handle.exec({ command: 'true', timeoutMs: 1 })
    assert.equal(state.execs[1]!.timeoutMs, 1_000)
    assert.equal(res.truncated, true)
    assert.ok(res.stdout.endsWith(REPO_BASH_TRUNCATION_MARKER))
    assert.equal(Buffer.byteLength(res.stdout) - Buffer.byteLength(REPO_BASH_TRUNCATION_MARKER), REPO_BASH_MAX_OUTPUT_BYTES)
    await handle.close()

    const mixed = capRepoBashOutput('o'.repeat(10_000), 'e'.repeat(10_000))
    assert.equal(mixed.truncated, true)
    assert.equal(mixed.stdout.length, 10_000, 'stdout is kept first')
    assert.equal(Buffer.byteLength(mixed.stderr) - Buffer.byteLength(REPO_BASH_TRUNCATION_MARKER), REPO_BASH_MAX_OUTPUT_BYTES - 10_000)
    const multibyte = capRepoBashOutput('é'.repeat(REPO_BASH_MAX_OUTPUT_BYTES), '')
    assert.ok(!multibyte.stdout.includes('�'), 'a cut multi-byte character is dropped, not mangled')
    assert.deepEqual(capRepoBashOutput('small', 'err'), { stdout: 'small', stderr: 'err', truncated: false })

    const formatted = JSON.parse(formatRepoBashToolResult({ ok: false, exitCode: 124, stdout: '', stderr: 'deadline', truncated: false, timedOut: true, error: 'timed_out after 1000ms' })) as Record<string, unknown>
    assert.deepEqual(formatted, { tool: 'repo_bash', ok: false, exit_code: 124, timed_out: true, truncated: false, error: 'timed_out after 1000ms', stdout: '', stderr: 'deadline' })
  })

  test('4: only LinuxWorkerBackend supports repo_bash; the live seam omits it otherwise; browser discovery is default-ON with explicit opt-out', () => {
    const linux = Object.create(LinuxWorkerBackend.prototype) as WorkerBackend
    assert.equal(isRepoBashSupportedBackend(linux), true)
    assert.equal(isRepoBashSupportedBackend(new LocalJqBackend()), false, 'local-jq is replay-only')
    assert.equal(isRepoBashSupportedBackend(makeFakeBackend().backend), false, 'duck-typed fakes are not real sandboxes')
    assert.equal(isRepoBashSupportedBackend(undefined), false)

    const base = { repoDir: '/tmp/repo', runId: 'run_rb_4', allowedOrigins: ['https://app.example.test', 'not a url'], env: {} }
    const jq = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: new LocalJqBackend() })
    assert.equal(jq.repoBash, undefined)
    assert.equal(jq.closeRepoBash, undefined)
    assert.deepEqual(jq.browser, { allowedOrigins: ['https://app.example.test'], entryUrls: ['https://app.example.test/'] }, 'browser discovery is ON by default')
    for (const optOut of ['0', 'false', 'off']) {
      assert.equal(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, env: { KOVO_V9_BROWSER_DISCOVERY: optOut } }).browser, undefined, `env opt-out ${optOut}`)
    }
    assert.equal(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: linux, repoDir: null }).repoBash, undefined, 'black-box runs get no repo_bash')
    const wired = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: linux })
    assert.equal(typeof wired.repoBash, 'function')
    assert.equal(typeof wired.closeRepoBash, 'function')

    const optIn = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, browserDiscovery: true })
    assert.deepEqual(optIn.browser, { allowedOrigins: ['https://app.example.test'], entryUrls: ['https://app.example.test/'] })
    assert.ok(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, env: { KOVO_V9_BROWSER_DISCOVERY: '1' } }).browser)
    assert.equal(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, browserDiscovery: false, env: { KOVO_V9_BROWSER_DISCOVERY: '1' } }).browser, undefined, 'explicit host opt-out wins')

    const schema = OPTION7_PI_TOOLS.find(t => t.name === 'repo_bash')
    assert.ok(schema, 'repo_bash must be registered in OPTION7_PI_TOOLS or models.stream silently drops it')
    assert.match(schema.description, /read-only/)
    assert.match(schema.description, /No network/)
  })

  /** npm-workspaces monorepo with one NestJS/GraphQL server package (0 static REST routes => sharded multi-turn audit). */
  function buildMonorepo(): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-'))
    put(root, 'package.json', JSON.stringify({ name: 'acme', private: true, workspaces: ['packages/*'] }))
    put(root, 'packages/acme-server/package.json', JSON.stringify({ name: 'acme-server', dependencies: { '@nestjs/core': '10.3.0', '@nestjs/graphql': '12.0.0', graphql: '16.8.1' } }))
    put(root, 'packages/acme-server/src/main.ts', `import { NestFactory } from '@nestjs/core'\nexport async function bootstrap() { const app = await NestFactory.create({}); await app.listen(3000) }\n`)
    put(root, 'packages/acme-server/src/workspace/workspace.resolver.ts', [
      `export class WorkspaceResolver {`,
      `  // @UseGuards(WorkspaceAuthGuard)`,
      `  async workspaceMembers(workspaceId: string) { return { workspaceId } }`,
      `  async exportWorkspace(workspaceId: string) { return { workspaceId } }`,
      `}`,
    ].join('\n'))
    put(root, 'packages/acme-ui/package.json', JSON.stringify({ name: 'acme-ui', dependencies: { react: '18.2.0' } }))
    put(root, 'packages/acme-ui/src/Button.tsx', `export const Button = () => null\n`)
    return root
  }

  const API = 'https://api.example.test'
  const resolverHypothesis = {
    tool: PLANNER_TOOL_NAME,
    hypotheses: [{
      title: 'exportWorkspace resolver lacks the workspace guard applied to workspaceMembers',
      assetKey: 'tenant_isolation', priority: 90, routes: ['POST /graphql'], invariant: 'tenant_isolation',
      steps: ['1. Control: workspaceMembers for another workspace (expect denial)', '2. Variant: exportWorkspace with the same principal'],
      sourceFiles: ['src/workspace/workspace.resolver.ts:4'], evidenceSource: 'llm_audit', authState: 'user',
    }],
  } as unknown as InvestigatorAction

  test('5: the sharded white-box auditor runs repo_bash follow-ups with paired history and grounded hypotheses', async () => {
    const root = buildMonorepo()
    try {
      const bashCalls: RepoBashRequest[] = []
      const repoBash: RepoBashExecutor = async req => {
        bashCalls.push(req)
        return { ok: true, exitCode: 0, stdout: 'src/workspace/workspace.resolver.ts:2:  // @UseGuards(WorkspaceAuthGuard)\n', stderr: '', truncated: false, timedOut: false }
      }
      const requests: Option7TurnRequest[] = []
      const turnDriver: Option7TurnDriver = async req => {
        requests.push(req)
        if (requests.length === 1) {
          return [
            { tool: 'repo_bash', command: 'rg -n "UseGuards|@Resolver" src', callId: 'call_b1' },
            { tool: 'repo_bash', command: 'find . -name "*.guard.ts"', cwd: 'packages', callId: 'call_b2' },
          ] as unknown as InvestigatorAction[]
        }
        return [resolverHypothesis]
      }
      const res = await runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], turnDriver, repoBash, trivy: 'off', env: {} })
      const audits = requests.filter(r => r.branchId.startsWith('wb_audit_'))
      assert.ok(audits.length >= 2, 'the shard took a repo_bash follow-up turn')
      assert.ok(audits[0]!.toolNames.includes('repo_bash'), `turn 1 must expose repo_bash: ${audits[0]!.toolNames.join(',')}`)
      assert.ok(audits[0]!.messages[0]!.content.includes('"repo_bash"'), 'system prompt documents repo_bash')
      assert.deepEqual(bashCalls, [
        { command: 'rg -n "UseGuards|@Resolver" src', cwd: 'packages/acme-server' },
        { command: 'find . -name "*.guard.ts"', cwd: 'packages' },
      ], 'omitted cwd defaults to the app unit root; explicit cwd is kept')
      const followUp = audits[1]!.messages
      const toolResults = followUp.filter(m => m.role === 'tool')
      assert.equal(toolResults.length, 2)
      for (const t of toolResults) {
        assert.ok(followUp.some(m => m.role === 'assistant' && m.name === t.name && m.content.includes('"repo_bash"')), `tool result ${t.name} is paired with its repo_bash call`)
        assert.equal((JSON.parse(t.content) as { exit_code: number }).exit_code, 0)
      }
      assert.ok(toolResults[0]!.content.includes('WorkspaceAuthGuard'))
      assert.equal(res.planStats.shardResults?.[0]?.followUpRepoBash, 2)
      assert.ok(res.hypotheses.some(h => h.file === 'packages/acme-server/src/workspace/workspace.resolver.ts'), 'hypothesis cites the workspace-relative resolver file')

      // Unwired: the same shard never lists repo_bash and ignores stray repo_bash calls.
      const unwired: Option7TurnRequest[] = []
      await runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], trivy: 'off', env: {},
        turnDriver: async req => { unwired.push(req); return [resolverHypothesis] } })
      assert.ok(unwired.length > 0 && unwired.every(r => !r.toolNames.includes('repo_bash')), 'repo_bash is omitted from toolNames when unavailable')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  const ORIGIN = 'http://127.0.0.1:42091'
  const principals: GridPrincipal[] = [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  ]
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} POST /payouts/:id/approve`, origin: ORIGIN, method: 'POST', pathTemplate: '/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]

  test('6: the Option 7 investigator runs repo_bash, counts it, and charges the per-asset source budget', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-o7-'))
    try {
      writeFileSync(join(root, 'server.ts'), 'export const header = "x-sig"\n', 'utf8')
      const executed: RepoBashRequest[] = []
      const repoBash: RepoBashExecutor = async req => { executed.push(req); return { ok: true, exitCode: 0, stdout: 'server.ts:1:x-sig\n', stderr: '', truncated: false, timedOut: false } satisfies RepoBashResult }
      const overBudget = MAX_SOURCE_CALLS_PER_ASSET + 2
      const records: Option7TurnRecord[] = []
      const seenToolNames: string[][] = []
      const result = await runOption7V9Engine({
        runId: 'run_v9_repo_bash', routes, principals, repoDir: root, repoBash, leadMarketEnabled: false,
        transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
        verifier: async () => ({ verified: false, reason: 'clean control' }),
        onTurn: record => { records.push(record) },
        turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
          seenToolNames.push([...req.toolNames])
          if (req.turn === 1) return Array.from({ length: overBudget }, (_, i) => ({ tool: 'repo_bash', command: `rg -n x-sig . | head -${i + 1}` }) as InvestigatorAction)
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
      assert.ok(seenToolNames[0]!.includes('repo_bash'), 'white-box investigators see repo_bash when wired')
      assert.equal(result.toolCounts.repo_bash % overBudget, 0, 'every repo_bash call is counted')
      assert.ok(result.toolCounts.repo_bash >= overBudget)
      const first = records.find(r => r.entries.some(e => e.tool === 'repo_bash'))!
      const results = first.entries.filter(e => e.tool === 'repo_bash').map(e => JSON.parse(e.result) as Record<string, unknown>)
      assert.equal(results.filter(r => r.exit_code === 0).length, MAX_SOURCE_CALLS_PER_ASSET, 'calls within the source budget run in the sandbox')
      assert.equal(results.filter(r => r.errorCode === 'SOURCE_READ_BUDGET_REACHED').length, 2, 'calls beyond the per-asset source budget are refused')
      assert.equal(executed.length, MAX_SOURCE_CALLS_PER_ASSET * (result.toolCounts.repo_bash / overBudget), 'the executor never runs past the budget')

      const plain: string[][] = []
      await runOption7V9Engine({
        runId: 'run_v9_repo_bash_off', routes, principals, repoDir: root, leadMarketEnabled: false,
        transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
        verifier: async () => ({ verified: false, reason: 'clean control' }),
        turnDriver: async req => { plain.push([...req.toolNames]); return [{ tool: 'complete', summary: 'done' }] },
      })
      assert.ok(plain.length > 0 && plain.every(names => !names.includes('repo_bash') && names.includes('read_source')), 'repo_bash is omitted without an executor')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  function makeSeamStorage(events: Array<{ kind: string }>, opts: { failListEndpoints?: boolean } = {}): V9Option7ExecutionSeam['storage'] {
    return {
      event: (_runId, kind) => { events.push({ kind }) },
      listEndpoints: () => { if (opts.failListEndpoints) throw new Error('endpoint inventory unavailable'); return [] },
      run: id => ({ id, approvedPersonaIds: [] }),
    }
  }

  test('7: maybeRunV9Option7Engine forwards repoBash and ALWAYS awaits closeRepoBash, even when the run throws', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-seam-'))
    try {
      writeFileSync(join(root, 'server.ts'), 'export const ok = 1\n', 'utf8')
      const order: string[] = []
      const events: Array<{ kind: string }> = []
      const repoBash: RepoBashExecutor = async req => { order.push(`exec:${req.command}`); return { ok: true, exitCode: 0, stdout: '', stderr: '', truncated: false, timedOut: false } }
      const seam: V9Option7ExecutionSeam = {
        storage: makeSeamStorage(events), routes, principals, v9RepoDir: root, codeAuditHypotheses: [], runtimeServerActions: [],
        v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
        v9Verifier: async () => ({ verified: false, reason: 'clean control' }),
        v9TurnDriver: async req => (req.turn === 1 ? [{ tool: 'repo_bash', command: 'ls' } as InvestigatorAction] : [{ tool: 'complete', summary: 'done' }]),
        repoBash,
        closeRepoBash: async () => { order.push('close') },
        onComplete: () => { order.push('complete') },
      }
      assert.equal(await maybeRunV9Option7Engine(seam, { id: 'run_seam_ok' }), true)
      assert.ok(order.includes('exec:ls'), 'the seam forwards repoBash to the Option 7 investigators')
      assert.equal(order.filter(o => o === 'close').length, 1)
      assert.ok(order.indexOf('close') < order.indexOf('complete'), 'the worker session is released before the run is finalized')

      const closes: string[] = []
      const failing: V9Option7ExecutionSeam = {
        storage: makeSeamStorage(events, { failListEndpoints: true }), principals, v9RepoDir: root,
        v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
        v9Verifier: async () => ({ verified: false, reason: 'clean control' }),
        v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
        repoBash,
        closeRepoBash: async () => { closes.push('close'); throw new Error('docker rm failed') },
      }
      assert.equal(await maybeRunV9Option7Engine(failing, { id: 'run_seam_throw' }), false, 'the engine failure is reported, not thrown')
      assert.deepEqual(closes, ['close'], 'closeRepoBash runs even when the run body throws')
      assert.ok(events.some(e => e.kind === 'v9.option7.failed'))
      assert.ok(events.some(e => e.kind === 'v9.repo_bash.error'), 'a failed close becomes one run event instead of an unhandled rejection')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
