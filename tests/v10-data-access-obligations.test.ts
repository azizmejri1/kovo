/**
 * v10-P1 polyglot Data-Access Obligation Graph + repo-root monorepo closure (defensive QA, hermetic fixtures only).
 * Covers: TS/Prisma unscoped entity lookup, secondary-FK binding, permissive-schema mass assignment; Django / Pydantic;
 * Rails `find` + `permit!`; GORM `First`; the ORM query-scoping sibling diff; repo-root follow-up jail (closure package
 * readable, outside-repo / secret / out-of-closure sibling denied); the validator vocabulary no longer treating PK
 * fetchers as validation; tRPC / GraphQL-resolver logical operations; workspace closure detection; obligation-scaled caps.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { collectDataAccessObligations, type DataAccessObligation, type OrmObligationAdapter } from '../src/server/discovery/audit/data-access-obligations.ts'
import { goGormAdapter, javaJpaAdapter, POLYGLOT_ORM_ADAPTERS, rubyActiveRecordAdapter } from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { resolveObligationScaledHypothesisCap, resolveRepoBashPoolSize } from '../src/server/run-safety-budgets.ts'
import { repoBashReadOnlyViolation, REPO_BASH_READONLY_COMMANDS } from '../src/server/engine/repo-bash.ts'
import { diffOrmQueryScoping, type OrmAccessSite } from '../src/server/engine/sibling-guard-diff.ts'
import { buildStaticRouteMatrix } from '../src/server/engine/static-route-matrix.ts'
import { isValidatorCall } from '../src/server/engine/static-route-vocab.ts'
import { buildFollowUpRule, fulfillFollowUps, mustTraceBeforeFinalize } from '../src/server/engine/whitebox-auditor-followups.ts'
import { deduplicateAndSelectDossiers } from '../src/server/engine/whitebox-hypothesis-selection.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { detectWorkspaceApps, workspaceDependencyClosure } from '../src/server/engine/workspace-apps.ts'

const ALL_ADAPTERS: readonly OrmObligationAdapter[] = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]

function withRepo<T>(files: Readonly<Record<string, string>>, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v10-dao-'))
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text) }
    return fn(root)
  } finally { rmSync(root, { recursive: true, force: true }) }
}

const find = (obs: readonly DataAccessObligation[], kind: DataAccessObligation['kind'], symbol: string): DataAccessObligation | undefined =>
  obs.find(o => o.kind === kind && o.enclosingSymbol === symbol)
const describeAll = (obs: readonly DataAccessObligation[]): string => obs.map(o => `${o.kind}:${o.model}@${o.enclosingSymbol}`).join(', ')

// ---- fixtures (benign ORM code; no probe strings) --------------------------------------------------------------

const PRISMA_SCHEMA = [
  'model Environment {', '  id        String @id', '  projectId String', '}',
  'model Survey {', '  id            String @id', '  name          String', '  environmentId String',
  '  environment   Environment @relation(fields: [environmentId], references: [id])', '  segmentId     String?', '}',
  'model Segment {', '  id            String @id', '  environmentId String', '}',
].join('\n')

const PRISMA_SURVEY_SERVICE = [
  "import { z } from 'zod'",
  "import { prisma } from '@acme/db'",
  'const ZSurveyUpdate = z.looseObject({ name: z.string() })',
  'export async function getSurvey(surveyId: string) {',
  '  return prisma.survey.findUnique({ where: { id: surveyId } })',
  '}',
  'export async function getScopedSurvey(surveyId: string, environmentId: string) {',
  '  return prisma.survey.findFirst({ where: { id: surveyId, environmentId } })',
  '}',
  'export async function listSurveys(environmentId: string) {',
  '  return prisma.survey.findMany({ where: { environmentId } })',
  '}',
  'export async function countSurveys(environmentId: string) {',
  "  return prisma.survey.count({ where: { environmentId, name: 'x' } })",
  '}',
  'export async function renameSurvey(surveyId: string, raw: unknown) {',
  '  const input = ZSurveyUpdate.parse(raw)',
  '  return prisma.survey.update({ where: { id: surveyId }, data: input })',
  '}',
  'export async function createSurvey(input: { environmentId: string; segmentId: string; name: string }) {',
  '  return prisma.survey.create({ data: { name: input.name, environment: { connect: { id: input.environmentId } }, segmentId: input.segmentId } })',
  '}',
].join('\n')

const TS_MONOREPO: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({ name: 'acme', private: true, workspaces: ['apps/*', 'packages/*'] }),
  'apps/web/package.json': JSON.stringify({ name: '@acme/web', dependencies: { next: '15.0.0', '@acme/trpc': 'workspace:*' } }),
  'apps/web/app/api/health/route.ts': 'export async function GET() { return Response.json({ ok: true }) }\n',
  'apps/admin/package.json': JSON.stringify({ name: '@acme/admin', dependencies: { express: '4.0.0' } }),
  'apps/admin/src/server.ts': "import express from 'express'\nconst app = express()\napp.get('/admin/ping', (_req, res) => res.json({}))\napp.listen(3001)\n",
  'packages/trpc/package.json': JSON.stringify({ name: '@acme/trpc', dependencies: { '@trpc/server': '11.0.0', '@acme/db': 'workspace:*' } }),
  'packages/trpc/src/survey.ts': PRISMA_SURVEY_SERVICE,
  'packages/trpc/src/router.ts': [
    "import { initTRPC } from '@trpc/server'",
    'const t = initTRPC.create()',
    'const publicProcedure = t.procedure',
    'const protectedProcedure = t.procedure',
    'export const appRouter = t.router({',
    '  health: publicProcedure.query(() => ({ ok: true })),',
    '  survey: t.router({',
    '    byId: protectedProcedure.input(String).query(({ input }) => input),',
    '    rename: protectedProcedure.mutation(({ input }) => input),',
    '  }),',
    '})',
  ].join('\n'),
  'packages/db/package.json': JSON.stringify({ name: '@acme/db', dependencies: { '@prisma/client': '5.0.0' } }),
  'packages/db/prisma/schema.prisma': PRISMA_SCHEMA,
  'packages/ui/package.json': JSON.stringify({ name: '@acme/ui', dependencies: { react: '19.0.0' } }),
  'packages/ui/src/button.ts': 'export const Button = (label: string) => label\n',
}

// ---- TS / Prisma ----------------------------------------------------------------------------------------------

test('TS/Prisma: unscoped findUnique, secondary-FK connect binding, and loose-schema mass assignment become obligations', () => {
  withRepo(TS_MONOREPO, root => {
    const report = collectDataAccessObligations(root, { adapters: [tsPrismaTypeormAdapter], scopingDiff: diffOrmQueryScoping, env: {} })
    const obs = report.obligations
    assert.deepEqual(report.adapterErrors, [])
    const unscoped = find(obs, 'unscoped_entity_lookup', 'getSurvey')
    assert.ok(unscoped, `findUnique by id without tenant predicate must be an obligation; have ${describeAll(obs)}`)
    assert.equal(unscoped.language, 'typescript')
    assert.equal(unscoped.file, 'packages/trpc/src/survey.ts')
    assert.ok(unscoped.missingPredicates.includes('environmentId'), 'missing predicate names the tenant field')
    assert.ok(unscoped.siblingEvidence && unscoped.siblingEvidence.withScope >= 2, 'scoped sibling queries corroborate the gap')
    assert.equal(find(obs, 'unscoped_entity_lookup', 'getScopedSurvey'), undefined, 'tenant-scoped findFirst is satisfied')
    const fk = find(obs, 'unverified_secondary_fk_binding', 'createSurvey')
    assert.ok(fk, `environment connect from caller input must be a secondary-FK obligation; have ${describeAll(obs)}`)
    assert.ok(fk.secondaryFkFields.some(f => f.toLowerCase().startsWith('environment')))
    const mass = find(obs, 'permissive_schema_mass_assignment', 'renameSurvey')
    assert.ok(mass, `z.looseObject output written into prisma.survey.update must be a mass-assignment obligation; have ${describeAll(obs)}`)
    assert.equal(mass.model.toLowerCase(), 'survey')
    for (const o of obs) assert.match(o.id, /^dao_[0-9a-f]+$/)
    assert.ok(report.routerMarkers.some(m => m.kind === 'trpc'), 'tRPC router marker detected')
  })
})

// ---- Python ---------------------------------------------------------------------------------------------------

test('Python: Django objects.get(pk=...) without tenant filter and Pydantic extra="allow" are obligations', () => {
  withRepo({
    'app/models.py': [
      'from django.db import models', '',
      'class Organization(models.Model):', '    name = models.CharField(max_length=100)', '',
      'class Survey(models.Model):', '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
      '    environment_id = models.IntegerField()', '    title = models.CharField(max_length=100)',
    ].join('\n'),
    'app/views.py': [
      'from .models import Survey', 'from pydantic import BaseModel, ConfigDict', '',
      'class SurveyPatch(BaseModel):', '    model_config = ConfigDict(extra="allow")', '    title: str', '',
      'def get_survey(request, pk):', '    survey = Survey.objects.get(pk=pk)', '    return survey', '',
      'def get_scoped(request, pk):', '    return Survey.objects.filter(organization=request.user.organization).get(pk=pk)', '',
      'def list_surveys(request):', '    return Survey.objects.filter(organization=request.user.organization)', '',
      'def patch_survey(request, pk, payload: SurveyPatch):', '    Survey.objects.filter(pk=pk).update(**payload.dict())',
    ].join('\n'),
  }, root => {
    const obs = collectDataAccessObligations(root, { adapters: [pythonDjangoSqlaAdapter], env: {} }).obligations
    const unscoped = find(obs, 'unscoped_entity_lookup', 'get_survey')
    assert.ok(unscoped, `Survey.objects.get(pk=...) must be an obligation; have ${describeAll(obs)}`)
    assert.equal(unscoped.language, 'python')
    assert.equal(find(obs, 'unscoped_entity_lookup', 'get_scoped'), undefined, 'organization-filtered chain is satisfied')
    assert.ok(obs.some(o => o.kind === 'permissive_schema_mass_assignment' && o.enclosingSymbol === 'patch_survey'),
      `extra="allow" payload spread into update must be a mass-assignment obligation; have ${describeAll(obs)}`)
  })
})

// ---- Ruby / Go / Java -----------------------------------------------------------------------------------------

test('Ruby: Model.find without tenant scope and permit! are obligations; association-scoped find is satisfied', () => {
  withRepo({
    'db/schema.rb': 'ActiveRecord::Schema.define(version: 2024) do\n  create_table "projects", force: :cascade do |t|\n    t.string "name"\n    t.references "organization"\n  end\nend\n',
    'app/controllers/projects_controller.rb': [
      'class ProjectsController < ApplicationController',
      '  def show', '    @project = Project.find(params[:id])', '  end', '',
      '  def scoped', '    @project = current_user.organization.projects.find(params[:id])', '  end', '',
      '  private', '', '  def project_params', '    params.require(:project).permit!', '  end', 'end',
    ].join('\n'),
  }, root => {
    const obs = collectDataAccessObligations(root, { adapters: [rubyActiveRecordAdapter], env: {} }).obligations
    assert.ok(find(obs, 'unscoped_entity_lookup', 'show'), `Project.find must be an obligation; have ${describeAll(obs)}`)
    assert.equal(find(obs, 'unscoped_entity_lookup', 'scoped'), undefined)
    const permit = obs.find(o => o.kind === 'permissive_schema_mass_assignment')
    assert.ok(permit, 'permit! must be a mass-assignment obligation')
    assert.equal(permit.severityHint, 'high')
    assert.equal(permit.language, 'ruby')
  })
})

test('Go: GORM db.First(&x, id) on a tenant-owned struct is an obligation; bind-then-Save is mass assignment', () => {
  withRepo({
    'go.mod': 'module example.com/billing\n\ngo 1.22\n',
    'handlers/invoice.go': [
      'package handlers', '', 'type Invoice struct {', '\tID     uint', '\tTeamID uint', '\tAmount int', '}', '',
      'func GetInvoice(c *gin.Context) {', '\tvar invoice Invoice', '\tdb.First(&invoice, c.Param("id"))', '\tc.JSON(200, invoice)', '}', '',
      'func UpdateInvoice(c *gin.Context) {', '\tvar invoice Invoice', '\tc.ShouldBindJSON(&invoice)', '\tdb.Save(&invoice)', '}',
    ].join('\n'),
  }, root => {
    const obs = collectDataAccessObligations(root, { adapters: [goGormAdapter], env: {} }).obligations
    const first = find(obs, 'unscoped_entity_lookup', 'GetInvoice')
    assert.ok(first, `db.First(&invoice, id) must be an obligation; have ${describeAll(obs)}`)
    assert.equal(first.language, 'go')
    assert.ok(first.missingPredicates.length > 0)
    assert.ok(find(obs, 'permissive_schema_mass_assignment', 'UpdateInvoice'), 'bound request body saved whole is mass assignment')
  })
})

test('Java: JPA findById on a tenant entity is an obligation', () => {
  withRepo({
    'src/main/java/acme/Doc.java': 'package acme;\n@Entity\npublic class Doc {\n  @Id Long id;\n  @JoinColumn(name = "tenant_id") Long tenantId;\n  String title;\n}\n',
    'src/main/java/acme/DocRepository.java': 'package acme;\npublic interface DocRepository extends JpaRepository<Doc, Long> {}\n',
    'src/main/java/acme/DocController.java': [
      'package acme;', '@RestController', 'public class DocController {', '  private final DocRepository docRepository;',
      '  @GetMapping("/docs/{id}")', '  public Doc show(@PathVariable Long id) {', '    return docRepository.findById(id).orElseThrow();', '  }', '}',
    ].join('\n'),
  }, root => {
    const obs = collectDataAccessObligations(root, { adapters: [javaJpaAdapter], env: {} }).obligations
    assert.ok(obs.some(o => o.kind === 'unscoped_entity_lookup' && o.language === 'java'), `findById must be an obligation; have ${describeAll(obs)}`)
  })
})

test('obligation collection is bounded, deterministic, and surfaces adapter faults instead of swallowing them', () => {
  withRepo(TS_MONOREPO, root => {
    const broken: OrmObligationAdapter = {
      id: 'broken', language: 'typescript',
      inferSchemaTenantKeys: () => { throw new Error('schema fault') },
      collectObligations: () => { throw new Error('collect fault') },
    }
    const a = collectDataAccessObligations(root, { adapters: [...ALL_ADAPTERS, broken], scopingDiff: diffOrmQueryScoping, env: {} })
    const b = collectDataAccessObligations(root, { adapters: [...ALL_ADAPTERS, broken], scopingDiff: diffOrmQueryScoping, env: {} })
    assert.deepEqual(a.obligations.map(o => o.id), b.obligations.map(o => o.id))
    assert.equal(a.adapterErrors.length, 2)
    assert.ok(a.adapterErrors.every(e => e.startsWith('broken.')))
    const capped = collectDataAccessObligations(root, { adapters: ALL_ADAPTERS, env: { KOVO_DAO_MAX_OBLIGATIONS: '1' } })
    assert.equal(capped.obligations.length, 1)
    assert.ok(capped.obligationsDropped > 0, 'cap truncation is reported')
  })
})

// ---- sibling query-scoping diff -------------------------------------------------------------------------------

test('ORM query-scoping sibling diff flags the one unscoped access among tenant-scoped siblings', () => {
  const site = (line: number, enclosingSymbol: string, tenantPredicates: string[]): OrmAccessSite =>
    ({ model: 'Survey', file: 'src/survey.ts', line, enclosingSymbol, op: 'read', language: 'ts', tenantPredicates })
  const anomalies = diffOrmQueryScoping([
    site(10, 'getSurvey', []), site(20, 'listSurveys', ['environmentId']), site(30, 'countSurveys', ['environmentId']),
    site(40, 'scopedSurvey', ['environmentId', 'projectId']),
  ])
  assert.equal(anomalies.length, 1)
  const [a] = anomalies
  assert.equal(a!.type, 'unscoped_query_vs_siblings')
  assert.equal(a!.enclosingSymbol, 'getSurvey')
  assert.equal(a!.missingPredicates[0], 'environmentId')
  assert.deepEqual(a!.cohort, { withScope: 3, total: 3 }, 'cohort counts the sibling sites')
  // Unscoped majority (or too few siblings) is not an anomaly: no evidence that scoping is the house convention.
  assert.deepEqual(diffOrmQueryScoping([site(1, 'a', []), site(2, 'b', []), site(3, 'c', ['environmentId'])]), [])
  assert.deepEqual(diffOrmQueryScoping([site(1, 'a', []), site(2, 'b', ['environmentId'])]), [])
})

// ---- validator vocabulary -------------------------------------------------------------------------------------

test('PK fetchers (findUnique / findFirst / findOne / findById / findByPk) no longer count as validation', () => {
  for (const op of ['findUnique', 'findFirst', 'findOne', 'findById', 'findByPk']) {
    assert.equal(isValidatorCall(['prisma', 'survey', op], '@prisma/client'), false, `${op} on a business model is not a validator`)
  }
  // A lookup against a credential store (session / API key) still proves the caller's credential.
  assert.equal(isValidatorCall(['prisma', 'session', 'findUnique'], '@prisma/client'), true)
  assert.equal(isValidatorCall(['db', 'apiKey', 'findFirst'], undefined), true)
})

// ---- repo-root jail -------------------------------------------------------------------------------------------

test('repo-root jail: closure package reads via ../packages/* succeed; outside-repo, secret, and out-of-closure reads stay denied', () => {
  withRepo({ ...TS_MONOREPO, '.env': 'PLACEHOLDER=1\n', 'packages/trpc/.env.local': 'PLACEHOLDER=1\n' }, root => {
    const appAbs = join(root, 'apps/web')
    const res = fulfillFollowUps(appAbs, 'apps/web', {
      reads: [
        { path: '../packages/trpc/src/survey.ts' }, { path: 'packages/trpc/src/router.ts' }, { path: '../../../etc/hostname' },
        { path: '../.env' }, { path: '../packages/trpc/.env.local' }, { path: '../apps/admin/src/server.ts' },
      ],
      greps: [{ query: 'findUnique', pathPrefix: '../packages/trpc' }, { query: 'listen', pathPrefix: '../admin' }],
    }, 't1', { closureRoots: ['packages/trpc', 'packages/db'] })
    const ok = new Set(res.filesRead)
    assert.ok(ok.has('packages/trpc/src/survey.ts'), `closure read must succeed; read ${[...ok].join(', ')} denied ${res.deniedPaths.join(', ')}`)
    assert.ok(ok.has('packages/trpc/src/router.ts'))
    for (const denied of ['../../../etc/hostname', '../.env', '../packages/trpc/.env.local', '../apps/admin/src/server.ts']) {
      assert.ok(res.deniedPaths.includes(denied), `${denied} must be denied; denied=${res.deniedPaths.join(', ')}`)
    }
    assert.ok(res.deniedPaths.includes('../admin'), 'grep into a sibling app outside the closure is denied')
    const text = res.messages.map(m => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content))).join('\n')
    assert.ok(text.includes('prisma.survey.findUnique'), 'closure grep returns workspace-relative matches')
    assert.ok(!text.includes('PLACEHOLDER'), 'secret file content never leaks')
    assert.ok(!text.includes('app.listen'), 'out-of-closure sibling content never leaks')
    const abs = fulfillFollowUps(appAbs, 'apps/web', { reads: [{ path: '/etc/hostname' }], greps: [] }, 't2')
    assert.deepEqual(abs.deniedPaths, ['/etc/hostname'], 'absolute paths stay denied')
  })
})

test('follow-up rule keeps the auditor tracing past turn 1 while obligations or unmapped routers remain', () => {
  assert.equal(mustTraceBeforeFinalize(2, { obligations: 3, unmappedRouters: [] }), true)
  assert.equal(mustTraceBeforeFinalize(2, { obligations: 0, unmappedRouters: ['trpc'] }), true)
  assert.equal(mustTraceBeforeFinalize(2, { obligations: 0, unmappedRouters: [] }), false)
  assert.equal(mustTraceBeforeFinalize(0, { obligations: 3, unmappedRouters: [] }), false, 'no follow-up budget -> never block finalization')
  assert.match(buildFollowUpRule(2, { obligations: 3, unmappedRouters: [] }), /Do NOT finalize on turn 1/)
})

// ---- workspace closure + logical operations -------------------------------------------------------------------

test('workspace closure: consumers resolve internal packages; security-bearing packages are never inert libraries', () => {
  withRepo(TS_MONOREPO, root => {
    const det = detectWorkspaceApps(root, 'acme')
    const byRel = new Map(det.apps.map(a => [a.relRoot, a] as const))
    const web = byRel.get('apps/web')!, trpc = byRel.get('packages/trpc')!, db = byRel.get('packages/db')!, ui = byRel.get('packages/ui')!
    assert.deepEqual(web.workspaceDeps, [trpc.appId])
    assert.deepEqual(workspaceDependencyClosure(det.apps, web), [db.appId, trpc.appId].sort())
    assert.ok(trpc.surfaceKind !== 'library' || trpc.securitySymbols?.includes('trpc'), 'tRPC package is auditable (served surface or trpc symbols)')
    assert.ok(db.securitySymbols?.includes('orm_repository'), 'ORM package carries orm_repository symbols')
    assert.equal(ui.securitySymbols, undefined, 'pure UI package stays an inert library')
  })
})

test('static route matrix emits tRPC procedures and NestJS GraphQL resolver operations as logical operations', () => {
  withRepo({
    ...TS_MONOREPO,
    'apps/api/package.json': JSON.stringify({ name: '@acme/api', dependencies: { '@nestjs/core': '10.0.0', '@nestjs/graphql': '12.0.0' } }),
    'apps/api/src/survey.resolver.ts': [
      "import { Resolver, Query, Mutation, Args } from '@nestjs/graphql'",
      "import { UseGuards } from '@nestjs/common'",
      '@Resolver()',
      'export class SurveyResolver {',
      '  @Query(() => String)',
      "  survey(@Args('id') id: string) { return id }",
      "  @Mutation(() => String, { name: 'renameSurvey' })",
      '  @UseGuards(GqlAuthGuard)',
      "  rename(@Args('id') id: string) { return id }",
      '}',
    ].join('\n'),
  }, root => {
    const det = detectWorkspaceApps(root, 'acme')
    const trpc = buildStaticRouteMatrix(det.apps.find(a => a.relRoot === 'packages/trpc')!)
    const paths = trpc.routes.map(r => `${r.method} ${r.path}`)
    for (const want of ['GET trpc:health', 'GET trpc:survey.byId', 'POST trpc:survey.rename']) assert.ok(paths.includes(want), `${want} missing; have ${paths.join(', ')}`)
    assert.ok(!paths.includes('GET trpc:byId'), 'nested router procedures are emitted once with their dotted prefix')
    const api = buildStaticRouteMatrix(det.apps.find(a => a.relRoot === 'apps/api')!)
    const gql = api.routes.filter(r => r.kind === 'graphql_endpoint').map(r => r.path).sort()
    assert.deepEqual(gql, ['graphql:Mutation.renameSurvey', 'graphql:Query.survey'])
    const guarded = api.routes.find(r => r.path === 'graphql:Mutation.renameSurvey')!
    assert.ok(guarded.guards.some(g => g.name.includes('GqlAuthGuard')))
  })
})

// ---- budgets, selection, repo_bash ----------------------------------------------------------------------------

test('hypothesis cap scales with obligations up to the OOM ceiling and stays put without obligations', () => {
  assert.deepEqual(resolveObligationScaledHypothesisCap({ baseCap: 30, obligationCount: 0, env: {} }).cap, 30)
  const scaled = resolveObligationScaledHypothesisCap({ baseCap: 30, obligationCount: 40, env: {} })
  assert.equal(scaled.cap, 70)
  assert.equal(scaled.source, 'obligation_scaled')
  const huge = resolveObligationScaledHypothesisCap({ baseCap: 30, obligationCount: 5_000, env: { KOVO_WB_MAX_OBLIGATION_HYPOTHESES: '10000' } })
  assert.ok(huge.cap <= 150, 'hard OOM ceiling bounds the env override')
  assert.equal(huge.truncated, true)
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 30, obligationCount: 40, explicit: 12, env: {} }).cap, 30, 'explicit caps are never widened')
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 30, obligationCount: 40, budgetUsd: 1, env: {} }).cap, 70, 'v11: no USD bound — the run budget governs spend at runtime, not lead pre-truncation')
})

test('selection: obligation dossiers rank first and sca_config demotes below llm_audit when obligations exist', () => {
  const h = (id: string, evidenceSource: CodeGuidedHypothesis['evidenceSource'], priority: number): CodeGuidedHypothesis =>
    ({ id, summary: `lead ${id}`, appId: 'acme/web', evidenceSource, priority, routeOrAction: `GET /r/${id}`, sourceFiles: [`src/${id}.ts`] } as unknown as CodeGuidedHypothesis)
  // The first `deterministicCount` entries are host-derived (sca_config + obligation); the rest are LLM audit leads.
  const pool = [h('sca', 'sca_config', 99), h('dao', 'data_access_obligation', 94), h('llm1', 'llm_audit', 70), h('llm2', 'llm_audit', 60)]
  const picked = deduplicateAndSelectDossiers(pool, 3, false, 2).hypotheses.map(x => x.summary.replace('lead ', ''))
  assert.equal(picked[0], 'dao')
  assert.ok(picked.indexOf('sca') === -1 || picked.indexOf('sca') > picked.indexOf('llm1'), `sca_config must not outrank llm_audit: ${picked.join(',')}`)
})

test('repo_bash: ast-grep / sg are allowlisted read-only; rewrite / interactive flags are refused; pool is bounded', () => {
  assert.ok(REPO_BASH_READONLY_COMMANDS.includes('ast-grep'))
  assert.ok(REPO_BASH_READONLY_COMMANDS.includes('sg'))
  assert.equal(repoBashReadOnlyViolation("ast-grep run --pattern 'findUnique($A)' --lang ts packages"), undefined)
  assert.equal(repoBashReadOnlyViolation("rg -i sg packages | head -5"), undefined, 'sg as an rg argument is not a command')
  for (const cmd of ["sg run -p 'a' -r 'b' src", "ast-grep scan --update-all", "rg x src | sg -i", "ls; ast-grep run -p 'x' --rewrite 'y'"]) {
    assert.match(repoBashReadOnlyViolation(cmd) ?? '', /^readonly_violation:/, cmd.split(' ')[0])
  }
  assert.equal(resolveRepoBashPoolSize({ env: {} }), 4)
  assert.equal(resolveRepoBashPoolSize({ env: { KOVO_REPO_BASH_POOL_SIZE: '64' } }), 8)
})
