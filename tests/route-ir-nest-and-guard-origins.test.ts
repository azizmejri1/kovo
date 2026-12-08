/**
 * Route-IR NestJS resolver detection by root-operation method decorators (composed class decorators, no literal
 * `@Resolver`) and import-graph `guardOrigins` on every record family (NestJS, Next.js App Router, tRPC; HTTP
 * mounts untouched), feeding Code Auditor Tier-A trust missions.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult } from '../src/server/discovery/route-ir/index.ts'
import { planCodeAuditorMissions } from '../src/server/engine/code-auditor-missions.ts'

const run = (files: Record<string, string>): RouteIRResult =>
  extractRouteGuardIR({ files: new Map(Object.entries(files)) })
const find = (res: RouteIRResult, opKey: string): RouteGuardIRRecord => {
  const hit = res.records.find(r => r.opKey === opKey)
  assert.ok(hit, `missing ${opKey}; have: ${res.records.map(r => r.opKey).join(', ')}`)
  return hit
}
const origins = (r: RouteGuardIRRecord) =>
  (r.guardOrigins ?? []).map(o => `${o.label}@${o.file}:${o.line}`)

describe('NestJS resolver classes behind composed decorators', () => {
  const files = {
    'src/engine/decorators/metadata-resolver.decorator.ts': [
      "import { applyDecorators } from '@nestjs/common'",
      "import { Resolver } from '@nestjs/graphql'",
      'export const MetadataResolver = () => applyDecorators(Resolver())',
    ].join('\n'),
    'src/engine/guards/workspace-auth.guard.ts': [
      '',
      'export class WorkspaceAuthGuard {',
      '  canActivate() { return true }',
      '}',
    ].join('\n'),
    'src/engine/guards/admin-panel.guard.ts':
      'export class AdminPanelGuard {\n  canActivate() { return true }\n}',
    'src/engine/guards/index.ts': "export * from './admin-panel.guard'",
    'src/engine/metadata/field.resolver.ts': [
      "import { UseGuards } from '@nestjs/common'",
      "import { Args, Mutation, Query } from '@nestjs/graphql'",
      "import { AuthGuard } from '@nestjs/passport'",
      "import { MetadataResolver } from '../decorators/metadata-resolver.decorator'",
      "import { WorkspaceAuthGuard } from '../guards/workspace-auth.guard'",
      "import { AdminPanelGuard } from '../guards'",
      '@MetadataResolver()',
      '@UseGuards(WorkspaceAuthGuard)',
      'export class FieldMetadataResolver {',
      "  @UseGuards(AdminPanelGuard, AuthGuard('jwt'))",
      '  @Mutation(() => Boolean)',
      "  deleteOneField(@Args('id') id: string) { return true }",
      "  @Query(() => [String], { name: 'fields' })",
      '  list() { return [] }',
      '}',
    ].join('\n'),
    'src/engine/plain.service.ts':
      'export class PlainService {\n  @Cached()\n  load() { return 1 }\n}',
  }

  test('@Mutation / @Query methods make a resolver class; guards resolve to their declaring files', () => {
    const res = run(files)
    const del = find(res, 'graphql:MUTATION #gql:deleteOneField')
    assert.equal(del.framework, 'nestjs')
    assert.deepEqual(del.guardChain, ['WorkspaceAuthGuard', 'AdminPanelGuard', "AuthGuard('jwt')"])
    assert.deepEqual(origins(del), [
      'WorkspaceAuthGuard@src/engine/guards/workspace-auth.guard.ts:2',
      'AdminPanelGuard@src/engine/guards/admin-panel.guard.ts:1',
      // Package guard: no in-repo declaration -> the label's use site.
      `AuthGuard('jwt')@src/engine/metadata/field.resolver.ts:${del.line}`,
    ])
    assert.deepEqual(find(res, 'graphql:QUERY #gql:fields').guardChain, ['WorkspaceAuthGuard'])
    const plain = res.records.some(r => r.sourceFile === 'src/engine/plain.service.ts')
    assert.ok(!plain, 'undecorated service class is not a resolver')
  })

  test('guardOrigins light up Code Auditor Tier-A trust missions', () => {
    const plan = planCodeAuditorMissions(
      { entries: [] },
      { routeIr: run(files).records, sinkHypotheses: [] },
    )
    assert.ok(plan.byTier.A >= 1)
    const trustFiles = plan.missions
      .filter(m => m.tier === 'A')
      .flatMap(m => m.targets.map(t => t.file))
    assert.ok(trustFiles.includes('src/engine/guards/workspace-auth.guard.ts'))
    assert.ok(trustFiles.includes('src/engine/guards/admin-panel.guard.ts'))
  })
})

describe('Next.js App Router + tRPC', () => {
  const files = {
    'src/lib/auth.ts':
      'export function withAuth(h: unknown) { return h }\nexport const authActionClient = {}',
    'app/api/projects/route.ts': [
      "import { withAuth } from '../../../src/lib/auth'",
      "export const POST = withAuth(async (req: Request) => new Response('ok'))",
    ].join('\n'),
    'src/server/trpc.ts': [
      "import { initTRPC } from '@trpc/server'",
      'const t = initTRPC.create()',
      'export const router = t.router',
      'export const isAuthed = t.middleware(({ next }) => next())',
      'export const protectedProcedure = t.procedure.use(isAuthed)',
    ].join('\n'),
    'src/server/routers/project.ts': [
      "import { z } from 'zod'",
      "import { protectedProcedure, router } from '../trpc'",
      'export const appRouter = router({',
      '  remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(({ input }) => input.id),',
      '})',
    ].join('\n'),
  }

  test('App Router wrapper guards and tRPC procedure chains carry guardOrigins', () => {
    const res = run(files)
    const post = find(res, 'http:POST /api/projects')
    assert.deepEqual(origins(post), ['withAuth@src/lib/auth.ts:1'])
    const remove = find(res, 'trpc:MUTATION #trpc:remove')
    assert.equal(remove.guardOrigins?.length, remove.guardChain.length)
    assert.equal(remove.guardOrigins?.[0]?.file, 'src/server/trpc.ts')
    const plan = planCodeAuditorMissions(
      { entries: [] },
      { routeIr: res.records, sinkHypotheses: [] },
    )
    assert.ok(plan.byTier.A >= 1)
  })

  test('records that already carry origins (HTTP mount chains) are untouched; unguarded records stay bare', () => {
    const res = run({
      'server.ts': [
        "import express from 'express'",
        "import { requireUser } from './mw'",
        'const app = express()',
        'app.use(requireUser)',
        "app.get('/me', (req, res) => res.json({}))",
      ].join('\n'),
      'mw.ts':
        'export function requireUser(req: unknown, res: unknown, next: () => void) { next() }',
      'app/health/route.ts': "export async function GET() { return new Response('ok') }",
    })
    assert.deepEqual(origins(find(res, 'http:GET /me')), ['requireUser@server.ts:4'])
    assert.equal(find(res, 'http:GET /health').guardOrigins, undefined)
  })
})
