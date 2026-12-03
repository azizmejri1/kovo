/**
 * Finding-Ledger repository fixtures (file maps materialized into fresh temp dirs per scenario run).
 *
 * Kept as in-memory maps (not committed source trees) so fixture `.ts` / `.py` / `.rb` files are never picked up by
 * `tsc`, linters, or the unwired-export scan. Every pair is a vulnerable twin and a clean (patched) twin that differ
 * only in the planted defect. Benign ORM / config code only — no probe strings.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

export type FileMap = Readonly<Record<string, string>>

/** Materialize `files` under `<tmp>/repo` (plus optional siblings of `repo/` under `<tmp>`), run `fn`, always clean up. */
export async function withTempRepo<T>(files: FileMap, fn: (repoRoot: string, scratchRoot: string) => Promise<T> | T, outside: FileMap = {}): Promise<T> {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-ledger-'))
  const repoRoot = join(scratch, 'repo')
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(repoRoot, rel)), { recursive: true }); writeFileSync(join(repoRoot, rel), text) }
    for (const [rel, text] of Object.entries(outside)) { mkdirSync(dirname(join(scratch, rel)), { recursive: true }); writeFileSync(join(scratch, rel), text) }
    return await fn(repoRoot, scratch)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

const pkg = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
const lines = (...l: string[]): string => `${l.join('\n')}\n`

// ---- 2. monorepo `../packages/*` closure ----------------------------------------------------------------------

export const MONOREPO: FileMap = {
  'package.json': pkg({ name: 'acme', private: true, workspaces: ['apps/*', 'packages/*'] }),
  'apps/web/package.json': pkg({ name: '@acme/web', dependencies: { next: '15.0.0', '@acme/trpc': 'workspace:*' } }),
  'apps/web/src/server.ts': lines("import { appRouter } from '../../../packages/trpc/src/root'", 'export const handler = appRouter'),
  'apps/admin/package.json': pkg({ name: '@acme/admin', dependencies: { express: '4.0.0' } }),
  'apps/admin/src/admin.ts': lines("import express from 'express'", 'export const admin = express()'),
  'packages/trpc/package.json': pkg({ name: '@acme/trpc', dependencies: { '@trpc/server': '11.0.0' } }),
  'packages/trpc/src/root.ts': lines("import { initTRPC } from '@trpc/server'", 'const t = initTRPC.create()', 'export const appRouter = t.router({})'),
  '.env': lines('LEDGER_PLACEHOLDER=not-a-real-value'),
}
/** File placed beside (outside) the materialized repo root: must never be readable through the jail. */
export const MONOREPO_OUTSIDE: FileMap = { 'outside-ledger-note.txt': lines('outside the repository root') }

// ---- 3. ORM data-access obligations (TS / Python / Ruby) ------------------------------------------------------

const PRISMA_SCHEMA = lines(
  'model Environment {', '  id        String @id', '  projectId String', '}',
  'model Survey {', '  id            String @id', '  name          String', '  environmentId String',
  '  environment   Environment @relation(fields: [environmentId], references: [id])', '}',
)

export const ORM_TS_VULNERABLE: FileMap = {
  'package.json': pkg({ name: 'surveys', dependencies: { '@prisma/client': '5.0.0', zod: '4.0.0' } }),
  'prisma/schema.prisma': PRISMA_SCHEMA,
  'src/survey.ts': lines(
    "import { z } from 'zod'",
    "import { prisma } from './db'",
    'const ZSurveyUpdate = z.looseObject({ name: z.string() })',
    'export async function getSurvey(surveyId: string) {',
    '  return prisma.survey.findUnique({ where: { id: surveyId } })',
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
    'export async function createSurvey(input: { environmentId: string; name: string }) {',
    '  return prisma.survey.create({ data: { name: input.name, environment: { connect: { id: input.environmentId } } } })',
    '}',
  ),
}

export const ORM_TS_CLEAN: FileMap = {
  'package.json': ORM_TS_VULNERABLE['package.json']!,
  'prisma/schema.prisma': PRISMA_SCHEMA,
  'src/survey.ts': lines(
    "import { z } from 'zod'",
    "import { prisma } from './db'",
    'const ZSurveyUpdate = z.strictObject({ name: z.string() })',
    'export async function getSurvey(surveyId: string, environmentId: string) {',
    '  return prisma.survey.findFirst({ where: { id: surveyId, environmentId } })',
    '}',
    'export async function listSurveys(environmentId: string) {',
    '  return prisma.survey.findMany({ where: { environmentId } })',
    '}',
    'export async function countSurveys(environmentId: string) {',
    "  return prisma.survey.count({ where: { environmentId, name: 'x' } })",
    '}',
    'export async function renameSurvey(surveyId: string, environmentId: string, raw: unknown) {',
    '  const input = ZSurveyUpdate.parse(raw)',
    '  return prisma.survey.updateMany({ where: { id: surveyId, environmentId }, data: { name: input.name } })',
    '}',
    'export async function createSurvey(session: { environmentId: string }, name: string) {',
    '  return prisma.survey.create({ data: { name, environment: { connect: { id: session.environmentId } } } })',
    '}',
  ),
}

const DJANGO_MODELS = lines(
  'from django.db import models', '',
  'class Organization(models.Model):', '    name = models.CharField(max_length=100)', '',
  'class Survey(models.Model):', '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
  '    title = models.CharField(max_length=100)',
)

export const ORM_PY_VULNERABLE: FileMap = {
  'app/models.py': DJANGO_MODELS,
  'app/views.py': lines(
    'from .models import Survey', '',
    'def get_survey(request, pk):', '    survey = Survey.objects.get(pk=pk)', '    return survey', '',
    'def list_surveys(request):', '    return Survey.objects.filter(organization=request.user.organization)',
  ),
}

export const ORM_PY_CLEAN: FileMap = {
  'app/models.py': DJANGO_MODELS,
  'app/views.py': lines(
    'from .models import Survey', '',
    'def get_survey(request, pk):', '    return Survey.objects.filter(organization=request.user.organization).get(pk=pk)', '',
    'def list_surveys(request):', '    return Survey.objects.filter(organization=request.user.organization)',
  ),
}

const RAILS_SCHEMA = 'ActiveRecord::Schema.define(version: 2024) do\n  create_table "projects", force: :cascade do |t|\n    t.string "name"\n    t.references "organization"\n  end\nend\n'

export const ORM_RB_VULNERABLE: FileMap = {
  'db/schema.rb': RAILS_SCHEMA,
  'app/controllers/projects_controller.rb': lines(
    'class ProjectsController < ApplicationController', '  def show', '    @project = Project.find(params[:id])', '  end', 'end',
  ),
}

export const ORM_RB_CLEAN: FileMap = {
  'db/schema.rb': RAILS_SCHEMA,
  'app/controllers/projects_controller.rb': lines(
    'class ProjectsController < ApplicationController', '  def show', '    @project = current_user.organization.projects.find(params[:id])', '  end', 'end',
  ),
}

// ---- 4. SCA subpath reachability (`hono/css` unused vs used) ---------------------------------------------------

export const SCA_SUBPATH_ADVISORY_ID = 'LEDGER-TEST-HONO-CSS'
export const SCA_SUBPATH_CVE = 'CVE-2099-0001'

/** Synthetic advisory naming a vulnerable subpath (test-only id; never a real advisory). */
export const SCA_SUBPATH_CATALOG = [{
  id: SCA_SUBPATH_ADVISORY_ID, ecosystem: 'npm', packageName: 'hono', cveIds: [SCA_SUBPATH_CVE], severity: 'high', vulnClass: 'xss',
  title: 'Synthetic style-helper injection in hono/css (ledger fixture)', affected: [{ fixed: '4.6.5' }], requiredSurfaces: ['redirect'],
}] as const

const HONO_BASE: FileMap = {
  '.git/HEAD': 'ref: refs/heads/main\n',
  'package.json': pkg({ name: 'svc', dependencies: { hono: '4.6.0' } }),
  'package-lock.json': pkg({ lockfileVersion: 3, packages: { '': { dependencies: { hono: '4.6.0' } }, 'node_modules/hono': { version: '4.6.0' } } }),
  'src/index.ts': lines("import { Hono } from 'hono'", 'const app = new Hono()', "app.get('/api/auth/session', c => c.redirect('/login'))", 'export default app'),
  // Non-production imports of the vulnerable subpath never count as reachability.
  'tests/theme.test.ts': lines("import { css } from 'hono/css'", 'export const t = css``'),
  'src/theme.stories.tsx': lines("import { css } from 'hono/css'"),
}

/** The vulnerable subpath is pinned but never imported by production source. */
export const SCA_UNUSED_SUBPATH: FileMap = HONO_BASE
/** Production source imports the vulnerable subpath. */
export const SCA_USED_SUBPATH: FileMap = {
  ...HONO_BASE,
  'src/theme.ts': lines("import { css } from 'hono/css'", 'export const card = css`padding: 4px;`'),
}
