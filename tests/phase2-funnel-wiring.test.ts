/**
 * Phase 2 funnel wiring guards (from the Phase 1 KVM forensics on large monorepos):
 *   - the data-access obligation walk defaults to 20k files (4k truncated `twenty` before its server packages);
 *   - the per-asset total source-call ceiling stays small enough that one unmapped asset cannot starve Wave 2;
 *   - `data_access_obligation` dossiers arrive pre-bound to a known static route when the matrix already maps the
 *     obligation's handler (no source-call chase to map ORM symbols to entrypoints).
 * The KVM dogfood harness checks (flag allowlist, enum-only verify reject tallies) live with that harness in the
 * external benchmark repo.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS, resolveDataAccessObligationScanBudgets,
} from '../src/server/run-safety-budgets.ts'
import {
  consumeSourceCallSlot, createSourceCallBudgetState, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT, recordSourceBudgetWireProgress,
} from '../src/server/engine/source-call-budgets.ts'
import { bindObligationToStaticRoute } from '../src/server/engine/obligation-route-binding.ts'
import {
  promoteDeterministicHypotheses, type AppAuditUnit, type ObligationLeadSummary, type StaticRouteSummary,
} from '../src/server/engine/whitebox-app-auditor.ts'

const ORIGIN = 'http://app.local.test:3000'

// ---- 1. obligation scan budget -------------------------------------------------------------------------------

test('data-access obligation walk defaults to 20k files with headroom above the default and scaled byte ceiling', () => {
  assert.equal(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, 20_000)
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles > DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, 'env override can still raise maxFiles')
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes >= 64 * 1024 * 1024, 'byte ceiling scales with the file ceiling')
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes <= DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxTotalBytes)

  const defaults = resolveDataAccessObligationScanBudgets({ env: {} })
  assert.equal(defaults.maxFiles, 20_000)
  assert.equal(defaults.maxTotalBytes, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '30000' } }).maxFiles, 30_000)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '9999999' } }).maxFiles, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '500' } }).maxFiles, 500)
  assert.equal(resolveDataAccessObligationScanBudgets({ overrides: { maxFiles: 120 }, env: { KOVO_DAO_MAX_FILES: '30000' } }).maxFiles, 120, 'explicit beats env')
})

// ---- 2. per-asset source-call ceiling ------------------------------------------------------------------------

test('v11: no per-asset total source-call ceiling — only identical zero-progress repeats stop a source loop', () => {
  const state = createSourceCallBudgetState()
  let allowed = 0
  for (let i = 0; i < 100; i += 1) if (consumeSourceCallSlot(state, 'read_source', `read_source|path=f${i}.ts`).allowed) allowed += 1
  assert.equal(allowed, 100, 'the retired 24-call total ceiling no longer gags distinct source reads')
  let identical = 0
  for (let i = 0; i < 10; i += 1) if (consumeSourceCallSlot(state, 'read_source', 'read_source|path=same.ts').allowed) identical += 1
  assert.equal(identical, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT, 'identical repeats are refused once the stall limit is reached')
  recordSourceBudgetWireProgress(state)
  assert.equal(consumeSourceCallSlot(state, 'read_source', 'read_source|path=same.ts').allowed, true)
})

// ---- 3. obligation -> static route pre-binding ---------------------------------------------------------------

const UNIT: AppAuditUnit = { appId: 'packages/api-server', relRoot: 'packages/api-server', origins: [ORIGIN] }
const obligation = (over: Partial<ObligationLeadSummary> = {}): ObligationLeadSummary => ({
  id: 'dao_1', appId: 'packages/api-server', kind: 'unscoped_entity_lookup', language: 'ts', model: 'Invoice',
  file: 'packages/api-server/src/invoices/invoices.controller.ts', line: 42, enclosingSymbol: 'getInvoice',
  missingPredicates: ['workspaceId'], secondaryFkFields: [], severity: 'high', summary: 'findUnique on Invoice without workspace scope', ...over,
})
const route = (over: Partial<StaticRouteSummary>): StaticRouteSummary => ({
  appId: 'packages/api-server', method: 'GET', path: '/api/invoices/:id', file: 'packages/api-server/src/invoices/invoices.controller.ts', line: 38, ...over,
})

test('promoteDeterministicHypotheses pre-binds the nearest same-file route onto an obligation', () => {
  const routes = [
    route({ method: 'GET', path: '/api/invoices', line: 20 }),
    route({ method: 'GET', path: '/api/invoices/:id', line: 38 }),
    route({ method: 'DELETE', path: '/api/invoices/:id', line: 60 }),
  ]
  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [obligation()], staticRoutes: routes, allowedOrigins: [ORIGIN] })
  assert.ok(h)
  assert.equal(h.evidenceSource, 'data_access_obligation')
  assert.equal(h.method, 'GET')
  assert.equal(h.pathTemplate, '/api/invoices/:id')
  assert.equal(h.routeOrAction, 'GET /api/invoices/:id')
  assert.equal(h.origin, ORIGIN)
  assert.ok(h.verificationHint?.controlVsVariant?.includes('pre-bound from the static route matrix (same_file)'))
  assert.ok(!h.verificationHint?.controlVsVariant?.includes('to its live entrypoint'), 'bound dossiers do not ask the model to map the entrypoint')
  assert.ok(h.detail?.includes('route=GET /api/invoices/:id'))
})

test('handler-symbol match through resolved handler files beats a same-file positional guess and prefers write methods for write obligations', () => {
  const serviceFile = 'packages/api-server/src/invoices/invoices.service.ts'
  const o = obligation({ file: serviceFile, line: 90, enclosingSymbol: 'InvoicesService.updateInvoice', kind: 'unverified_secondary_fk_binding', secondaryFkFields: ['customerId'] })
  const routes = [
    route({ method: 'GET', path: '/api/invoices/:id', handler: 'getInvoice', relatedFiles: [serviceFile] }),
    route({ method: 'PATCH', path: '/api/invoices/:id', handler: 'updateInvoice', line: 50, relatedFiles: [serviceFile] }),
    route({ method: 'GET', path: '/api/health', file: serviceFile, line: 10 }),
  ]
  const b = bindObligationToStaticRoute(o, routes)
  assert.equal(b?.kind, 'handler_symbol')
  assert.equal(b?.route.method, 'PATCH')
  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [o], staticRoutes: routes, allowedOrigins: [ORIGIN] })
  assert.equal(h?.routeOrAction, 'PATCH /api/invoices/:id')
  assert.ok(h?.relatedFiles?.includes('packages/api-server/src/invoices/invoices.controller.ts'), 'the route file rides along as a related file')
})

test('logical ops (GraphQL / tRPC) bind routeOrAction only; Server Actions bind page path + action id', () => {
  const resolver = 'packages/api-server/src/workspace/workspace.resolver.ts'
  const gql = promoteDeterministicHypotheses({
    units: [UNIT], allowedOrigins: [ORIGIN],
    obligations: [obligation({ file: resolver, line: 30, enclosingSymbol: 'deleteWorkspaceMember' })],
    staticRoutes: [route({ method: 'POST', path: 'graphql:Mutation.deleteWorkspaceMember', file: resolver, line: 12, framework: 'graphql' })],
  })[0]
  assert.equal(gql?.routeOrAction, 'POST graphql:Mutation.deleteWorkspaceMember')
  assert.equal(gql?.pathTemplate, undefined, 'a logical op never invents an HTTP path')

  const actionFile = 'packages/api-server/src/app/teams/actions.ts'
  const sa = promoteDeterministicHypotheses({
    units: [UNIT], allowedOrigins: [ORIGIN],
    obligations: [obligation({ file: actionFile, line: 8, enclosingSymbol: 'removeTeamMember', kind: 'unverified_secondary_fk_binding' })],
    staticRoutes: [route({ method: 'POST', path: 'action:removeTeamMember', file: actionFile, line: 5, isServerAction: true, actionId: 'abc123def', pagePath: '/teams/:teamId/settings' })],
  })[0]
  assert.equal(sa?.method, 'POST')
  assert.equal(sa?.pathTemplate, '/teams/:teamId/settings')
  assert.equal(sa?.verificationHint?.actionId, 'abc123def')
})

test('unmatched or ambiguous obligations stay unbound (no invented routes, no cross-app binding)', () => {
  const o = obligation({ file: 'packages/api-server/src/billing/ledger.ts', line: 12, enclosingSymbol: 'update' })
  // Same-named handlers in two other files: an ambiguous cross-file symbol match is refused.
  const ambiguous = [
    route({ method: 'PATCH', path: '/api/a/:id', handler: 'update', file: 'packages/api-server/src/a.controller.ts' }),
    route({ method: 'PATCH', path: '/api/b/:id', handler: 'update', file: 'packages/api-server/src/b.controller.ts' }),
  ]
  assert.equal(bindObligationToStaticRoute(o, ambiguous), undefined)
  // A unique cross-file symbol match binds.
  assert.equal(bindObligationToStaticRoute(o, ambiguous.slice(0, 1))?.kind, 'symbol_in_app')
  // A route from another app never binds, even on an exact file + symbol match.
  const foreign = [route({ appId: 'packages/other-app', file: o.file, handler: 'update', line: 1 })]
  assert.equal(bindObligationToStaticRoute(o, foreign), undefined)
  // Module-level obligation in a multi-route file without line info: no positional guess.
  const noLines = [route({ file: o.file, line: undefined, path: '/x' }), route({ file: o.file, line: undefined, path: '/y' })]
  assert.equal(bindObligationToStaticRoute({ ...o, enclosingSymbol: '(module)' }, noLines), undefined)

  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [o], staticRoutes: ambiguous, allowedOrigins: [ORIGIN] })
  assert.equal(h?.routeOrAction, undefined)
  assert.equal(h?.method, undefined)
  assert.ok(h?.verificationHint?.controlVsVariant?.includes('to its live entrypoint'), 'unbound dossiers keep the mapping instruction')
})
