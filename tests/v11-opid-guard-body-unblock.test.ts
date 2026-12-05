/**
 * Council 5 Phase 1 (Moves 2, 3a, 5a): white-box discovery amputations that starved a NestJS/GraphQL monorepo run.
 *
 *  1. Operation identity: distinct `#gql:` operations survive the investigator route directory, the hunter brief, and asset
 *     triage as distinct entries (never N identical `POST /graphql` lines / one MISC bucket).
 *  2. Phase 0 `det_lead` slices are ingested as starting hypotheses (host-trusted only).
 *  3. `grep_source` reaches backend packages even when 1,000+ frontend files sort alphabetically earlier.
 *  4. Body-inspected guards: a vacuous `canActivate() { return true }` on an `*AdminGuard` is not a restriction; dead
 *     `if (false)` denies and checks after an unconditional `return` are not enforcement.
 *  5. the retired dual `prove_boundary` macro stays gone (prove_hypothesis is the one boundary path); choreography failures never refute a lead.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { canonicalOperationTemplate, operationNameStems } from '../src/server/core/url/operation-suffix.ts'
import { classifyGuardBody, collectVacuousGuardNames, maskDeadCode, type GuardVerdictIndex } from '../src/server/discovery/audit/guard-body-liveness.ts'
import { hasPostFetchTenantCheck } from '../src/server/discovery/audit/data-access-obligations.ts'
import { nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { deriveCodeToRuntimeHypotheses, type ProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import { triageCrownJewelAssets } from './helpers/triage-wave.ts'
import { loadCodeAuditHypothesesFromStorage, type V9Option7StorageSeam } from '../src/server/engine/index.ts'
import { LeadMarket, MAX_INCONCLUSIVE_LEAD_ATTEMPTS, renderOriginRouteDirectory } from '../src/server/engine/lead-market.ts'
import { buildHunterAsset, HUNTER_LIVE_TOOL_NAMES, offeredHunterLiveTools, renderHunterRouteLines } from '../src/server/engine/multi-lens-hunters.ts'
import { VERDICT_TOOLS } from '../src/server/engine/option7-coordinator.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { executeGrepSource } from '../src/server/engine/source-tools.ts'
import { isChoreographyFailure } from '../src/server/engine/specialist-auditors.ts'

const ORIGIN = 'https://app.example.test'
const DOMAINS = ['Billing', 'Workspace', 'Member', 'Invoice', 'Webhook', 'ApiKey', 'Role', 'Team', 'Project', 'Document']
const gqlRoute = (i: number): GridRoute => {
  const field = `update${DOMAINS[i % DOMAINS.length]}Item${String.fromCharCode(65 + Math.floor(i / DOMAINS.length))}`
  const pathTemplate = `/graphql#gql:mutation:${field}`
  return { routeKey: `${ORIGIN} POST ${pathTemplate}`, origin: ORIGIN, method: 'POST', pathTemplate, authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }
}
const restRoute = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const GQL_ROUTES = Array.from({ length: 50 }, (_, i) => gqlRoute(i))
const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 't1', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'bob', tenantId: 't2', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
]

test('canonical operation key keeps #gql: / #trpc: / #next-action: identity and yields semantic stems', () => {
  assert.equal(canonicalOperationTemplate('/graphql/#gql:mutation:updateMember'), '/graphql#gql:mutation:updateMember')
  assert.equal(canonicalOperationTemplate('/api/trpc#trpc:team.removeMember'), '/api/trpc#trpc:team.removeMember')
  assert.equal(canonicalOperationTemplate('/users/123'), '/users/:id')
  assert.deepEqual(operationNameStems('/graphql#gql:mutation:updateWorkspaceMember'), ['update', 'workspace', 'member'])
  assert.deepEqual(operationNameStems('/settings#next-action:4f2a9c0d1e7b'), [])
})

test('50 distinct #gql:mutation ops survive the investigator route directory as 50 distinct entries', () => {
  const liveRoutes = [...GQL_ROUTES, ...GQL_ROUTES.slice(0, 5), restRoute('GET', '/api/health'), restRoute('POST', '/api/login')]
  const asset = buildHunterAsset('dir', 'Directory', { allowedOrigins: [ORIGIN], routes: [], principals: PRINCIPALS })
  const text = renderOriginRouteDirectory({ asset, allowedOrigins: [ORIGIN], liveRoutes, authXRay: null, serviceOriginMap: {} })
  const opLines = text.split('\n').filter(l => l.startsWith('- POST /graphql#gql:mutation:'))
  assert.equal(opLines.length, 50, text)
  assert.equal(new Set(opLines).size, 50)
  assert.equal(text.split('\n').filter(l => l === '- POST /graphql [live,mutation]').length, 0, 'never a bare collapsed /graphql line')
  assert.ok(text.includes('- POST /api/login'), 'plain REST routes keep their own budget next to the operations')
  assert.ok(!/do NOT guess unlisted/i.test(text), 'the unlisted-route ban is gone')
})

test('route directory counts what it cannot list and tells the model unlisted operations are fair game', () => {
  const many = Array.from({ length: 140 }, (_, i) => gqlRoute(i))
  const asset = buildHunterAsset('dir2', 'Directory', { allowedOrigins: [ORIGIN], routes: [], principals: PRINCIPALS })
  const text = renderOriginRouteDirectory({ asset, allowedOrigins: [ORIGIN], liveRoutes: many, authXRay: null, serviceOriginMap: {} })
  const opLines = text.split('\n').filter(l => l.startsWith('- POST /graphql#gql:'))
  assert.equal(opLines.length, 96)
  assert.match(text, /\+44 more known route\(s\)\/operation\(s\) not listed/)
})

test('hunter brief renders 50 distinct canonical operation lines (deduped, no identical POST /graphql lines)', () => {
  const routes = [...GQL_ROUTES, ...GQL_ROUTES, { ...restRoute('POST', '/api/projects'), file: 'src/projects.controller.ts', line: 42 }]
  const out = renderHunterRouteLines(routes)
  const opLines = out.lines.filter(l => l.startsWith('- POST /graphql#gql:mutation:'))
  assert.equal(opLines.length, 50)
  assert.equal(new Set(opLines).size, 50)
  assert.equal(out.distinct, 51)
  assert.ok(out.lines.includes(`- POST /api/projects (${ORIGIN}) [mutation] @ src/projects.controller.ts:42`))
})

test('asset triage keys multiplexed operations by canonical operation key and semantic domain, not one MISC bucket', () => {
  const assets = triageCrownJewelAssets({ routes: GQL_ROUTES, authXRay: null, principals: PRINCIPALS, maxAssets: 50 })
  const opKeys = new Set(assets.flatMap(a => a.routes.map(r => r.pathTemplate)).filter(p => p.includes('#gql:')))
  assert.equal(opKeys.size, 50, 'every operation keeps its own route key')
  assert.ok(new Set(assets.map(a => a.category)).size >= 3, `operations must spread across semantic domains, got ${assets.map(a => a.category).join(',')}`)
})

test('loadCodeAuditHypothesesFromStorage ingests host-trusted Phase 0 det_lead slices (and never worker-forged ones)', () => {
  type Fact = NonNullable<ReturnType<NonNullable<V9Option7StorageSeam['listFacts']>>>[number]
  const facts: Fact[] = [
    { id: 'f_det', kind: 'note', origin: ORIGIN, summary: 'Program-graph admin_route_missing_admin_guard (high, 82%): POST /admin/users',
      data: { kind: 'det_lead', source: 'program_graph', producer: 'host_planner', method: 'POST', endpoint: '/admin/users', file: 'src/admin.ts', line: 12, severity: 'high', reason: 'no admin guard' } },
    { id: 'f_forged', kind: 'note', origin: ORIGIN, summary: 'forged', data: { kind: 'det_lead', source: 'program_graph', producer: 'worker', method: 'GET', endpoint: '/x' } },
    { id: 'f_suspect', kind: 'code_audit_suspect', origin: ORIGIN, summary: 'suspect', data: { method: 'GET', pathTemplate: '/api/a' } },
  ]
  const storage = {
    event: () => undefined, listEndpoints: () => [], run: (id: string) => ({ id, approvedPersonaIds: [] }),
    listFacts: (_runId: string, filter?: { kind?: string }) => facts.filter(f => !filter?.kind || f.kind === filter.kind),
  } satisfies V9Option7StorageSeam
  const hyps = loadCodeAuditHypothesesFromStorage(storage, 'run_1')
  const det = hyps.find(h => h.id === 'f_det')
  assert.ok(det, 'det_lead fact must seed a starting hypothesis')
  assert.equal(det.pathTemplate, '/admin/users')
  assert.equal(det.method, 'POST')
  assert.equal(det.file, 'src/admin.ts')
  assert.equal(det.priority, 90)
  assert.ok(hyps.some(h => h.id === 'f_suspect'))
  assert.ok(!hyps.some(h => h.id === 'f_forged'), 'worker-produced det_lead is never a host control signal')
})

test('grep_source finds backend matches when 1,000+ frontend files sort alphabetically earlier', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-grep-monorepo-'))
  try {
    const front = join(root, 'packages', 'aaa-front'), server = join(root, 'packages', 'zzz-server')
    mkdirSync(join(front, 'src', 'components'), { recursive: true })
    mkdirSync(join(server, 'src', 'services'), { recursive: true })
    writeFileSync(join(front, 'package.json'), '{"name":"front"}')
    writeFileSync(join(server, 'package.json'), '{"name":"server"}')
    for (let i = 0; i < 1200; i += 1) writeFileSync(join(front, 'src', 'components', `c${String(i).padStart(4, '0')}.tsx`), `export const C${i} = () => null\n`)
    writeFileSync(join(server, 'src', 'services', 'ledger.ts'), 'export function settleLedgerEntry(id: string) {\n  return id\n}\n')
    const out = JSON.parse(executeGrepSource(root, { query: 'settleLedgerEntry' })) as { ok: boolean; matches: string[] }
    assert.equal(out.ok, true)
    assert.deepEqual(out.matches, ['packages/zzz-server/src/services/ledger.ts:1: export function settleLedgerEntry(id: string) {'])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('vacuous canActivate on an *AdminGuard is not a restriction (body-inspected, never name-trusted)', () => {
  const vacuousSrc = 'export class WorkspaceAdminGuard implements CanActivate {\n  canActivate(context: ExecutionContext): boolean {\n    const request = context.switchToHttp().getRequest()\n    return true\n  }\n}\n'
  const realSrc = 'export class OwnerGuard implements CanActivate {\n  canActivate(context: ExecutionContext): boolean {\n    const request = context.switchToHttp().getRequest()\n    if (request.user?.role !== \'owner\') throw new ForbiddenException()\n    return true\n  }\n}\n'
  const vacuous = collectVacuousGuardNames([{ content: vacuousSrc }, { content: realSrc }])
  assert.deepEqual([...vacuous], ['WorkspaceAdminGuard'])
  assert.equal(nestGuardShape('WorkspaceAdminGuard').restricts, true, 'name-only shape (no body available) is unchanged')
  assert.equal(nestGuardShape('WorkspaceAdminGuard', vacuous).restricts, false)
  assert.equal(nestGuardShape('OwnerGuard', vacuous).restricts, true)
  for (const body of ['return true', 'if (true) return true\n    if (!req.user.isAdmin) throw new ForbiddenException()', 'return true && this.enabled']) {
    assert.equal(classifyGuardBody(body).verdict, 'vacuous', body)
  }
  for (const body of ['return true && user.isAdmin', 'return super.canActivate(ctx)', 'if (!req.user) throw new UnauthorizedException()\n return true']) {
    assert.notEqual(classifyGuardBody(body).verdict, 'vacuous', body)
  }
})

test('Program Graph never certifies an admin route as guarded by a vacuous AdminGuard', () => {
  const graph: ProgramGraph = {
    filesScanned: 1, frameworks: ['nestjs'], nodes: [], edges: [], globalMiddleware: [], warnings: [],
    routes: [{ id: 'r1', framework: 'nestjs', method: 'POST', path: '/admin/users', file: 'src/admin.controller.ts', line: 10, handler: 'AdminController.create',
      input: { params: [], query: [], body: [], headers: [] }, middleware: ['UseGuards(AdminGuard)'], guards: ['UseGuards(AdminGuard)'], mountedFrom: [], extraction: 'ast' }],
  } as unknown as ProgramGraph
  const kinds = (vacuousGuards?: GuardVerdictIndex) => deriveCodeToRuntimeHypotheses(graph, vacuousGuards ? { vacuousGuards } : {}).map(h => h.kind)
  assert.ok(kinds().includes('admin_route_missing_admin_guard'), 'C6-P1: an unresolved guard name never suppresses the lead')
  const proven = Object.assign(new Set<string>(), { verdicts: new Map([['AdminGuard', { verdict: 'proven_enforced' as const, admin: true, tenant: false }]]) })
  assert.ok(!kinds(proven).includes('admin_route_missing_admin_guard'), 'control: a proven admin guard body suppresses the lead')
  assert.ok(kinds(new Set(['AdminGuard'])).includes('admin_route_missing_admin_guard'))
})

const CONTROLLER = (removeBody: string): string => `import { Body, Controller, Delete, Param, Post, UseGuards, ForbiddenException } from '@nestjs/common'
import { WorkspaceAdminGuard } from './workspace-admin.guard'
@Controller('workspace')
export class WorkspaceController {
  @Post('members/:id/role')
  @UseGuards(WorkspaceAdminGuard)
  async updateMemberRole(@Param('id') id: string, @Body() body: { role: string }) {
    return this.members.update(id, { role: body.role })
  }

  @Post('billing/plan')
  @Roles('admin')
  async updatePlan(@Body() body: unknown) {
    return this.billing.updatePlan(body)
  }

  @Post('settings/sso')
  @Roles('admin')
  async updateSso(@Body() body: unknown) {
    return this.settings.updateSso(body)
  }

  @Post('settings/domain')
  @Roles('admin')
  async updateDomain(@Body() body: unknown) {
    return this.settings.updateDomain(body)
  }

  @Delete('members/:id')
  async removeMember(@Param('id') id: string) {
${removeBody}
    return this.members.remove(id)
  }
}
`
const GUARD = (check: string): string => `@Injectable()
export class WorkspaceAdminGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest()
${check}
    return true
  }
}
`
function policyLeads(guardCheck: string, removeBody: string): string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-liveness-'))
  try {
    mkdirSync(join(root, 'src', 'workspace'), { recursive: true })
    writeFileSync(join(root, 'package.json'), '{"name":"x"}')
    writeFileSync(join(root, 'src', 'workspace', 'workspace-admin.guard.ts'), GUARD(guardCheck))
    writeFileSync(join(root, 'src', 'workspace', 'workspace.controller.ts'), CONTROLLER(removeBody))
    return extractPolicyModel({ repoRoot: root }).missingGuardLeads.map(l => l.enclosingSymbol).sort()
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const REAL_CHECK = "    if (request.user?.role !== 'admin') throw new ForbiddenException()"
const LIVE_DENY = '    if (!this.isAdmin()) {\n      throw new ForbiddenException()\n    }'

test('policy extractor: clean twin (real guard body, live deny) yields no missing-guard lead', () => {
  assert.deepEqual(policyLeads(REAL_CHECK, LIVE_DENY), [])
})

test('policy extractor: a vacuous *AdminGuard body leaves its handler unguarded', () => {
  assert.deepEqual(policyLeads('', LIVE_DENY), ['updateMemberRole'])
})

test('policy extractor: a dead if (false) deny and a deny after an early return are not enforcement', () => {
  assert.deepEqual(policyLeads(REAL_CHECK, '    if (false) {\n      throw new ForbiddenException()\n    }'), ['removeMember'])
  assert.deepEqual(policyLeads(REAL_CHECK, '    return this.members.remove(id)\n    if (!this.isAdmin()) throw new ForbiddenException()'), ['removeMember'])
})

test('post-fetch tenant checks inside dead branches or after an unconditional return do not satisfy the obligation', () => {
  const live = ['async function getDoc(id, user) {', '  const doc = await db.doc.findUnique({ where: { id } })', '  if (doc.tenantId !== user.tenantId) throw new Error()', '  return doc', '}']
  const dead = ['async function getDoc(id, user) {', '  const doc = await db.doc.findUnique({ where: { id } })', '  if (false) {', '    if (doc.tenantId !== user.tenantId) throw new Error()', '  }', '  return doc', '}']
  const afterReturn = ['async function getDoc(id, user) {', '  const doc = await db.doc.findUnique({ where: { id } })', '  return doc', '  if (doc.tenantId !== user.tenantId) throw new Error()', '}']
  assert.equal(hasPostFetchTenantCheck(live, 1, 2), true)
  assert.equal(hasPostFetchTenantCheck(dead, 1, 2), false)
  assert.equal(hasPostFetchTenantCheck(afterReturn, 1, 2), false)
})

test('maskDeadCode is line-preserving and leaves guarded exits (unbraced if / case / postfix unless) live', () => {
  const src = 'if (x)\n  return 1\ncheck()\nswitch (a) {\n case 1:\n  return 1\n case 2:\n  check()\n}\nreturn y unless admin?\ncheck()'
  assert.equal(maskDeadCode(src), src)
  const masked = maskDeadCode('const a = 1\n// if (!user.isAdmin) throw new ForbiddenException()\nreturn a\nverify(a)\n}')
  assert.equal(masked.split('\n').length, 5)
  assert.ok(!masked.includes('ForbiddenException') && !masked.includes('verify'))
})

test('retired dual prove_boundary macro is never declared, offered, or counted as a verdict tool', () => {
  assert.ok(!HUNTER_LIVE_TOOL_NAMES.includes('prove_boundary'))
  assert.ok(!VERDICT_TOOLS.has('prove_boundary'))
  assert.ok(!OPTION7_PI_TOOLS.some(t => t.name === 'prove_boundary'))
  assert.ok(!offeredHunterLiveTools(['http_send', 'verify_chain'], { proveHypothesis: true }).includes('prove_boundary'))
  assert.ok(offeredHunterLiveTools(['http_send', 'verify_chain'], { proveHypothesis: true }).includes('prove_hypothesis'), 'prove_hypothesis is the one boundary path')
})

test('choreography / setup failures leave a lead inconclusive (bounded re-queue), never refuted', () => {
  const trace = (status: number) => ({ exchangeId: `x${status}`, method: 'POST', origin: ORIGIN, path: '/graphql', status })
  assert.equal(isChoreographyFailure({ kernelRejectReasons: ['victim_mint_unbound'], failedTrace: [trace(200)] }), true)
  assert.equal(isChoreographyFailure({ kernelRejectReasons: ['missing_role_restriction_premise', 'PRINCIPAL_SCOPE_DENIED'], failedTrace: [] }), true)
  assert.equal(isChoreographyFailure({ kernelRejectReasons: ['transcript_adjudication_rejected'], failedTrace: [trace(403)] }), false, 'a live 403 is a real denial')
  assert.equal(isChoreographyFailure({ kernelRejectReasons: ['control_parity: variant matched clean control'], failedTrace: [trace(200)] }), false)
  assert.equal(isChoreographyFailure({ kernelRejectReasons: [], failedTrace: [trace(200)] }), false)

  const market = new LeadMarket()
  const { lead } = market.enqueue({ operationKey: 'POST /graphql#gql:mutation:updateMember', origin: ORIGIN, method: 'POST', pathTemplate: '/graphql#gql:mutation:updateMember',
    vulnClass: 'privilege_escalation', targetOracle: 'authz', requiredPersonas: ['alice', 'bob'], evidenceStrength: 0.8 })
  assert.ok(lead)
  for (let attempt = 1; attempt <= MAX_INCONCLUSIVE_LEAD_ATTEMPTS; attempt += 1) {
    assert.equal(market.popNext()?.id, lead.id)
    market.recordInconclusive(lead.id)
  }
  assert.equal(market.getLead(lead.id)?.status, 'escalated_resolved')
  assert.equal(market.snapshot().totalRefuted, 0)
  assert.equal(market.popNext(), null, 'bounded: no infinite re-queue')
})
