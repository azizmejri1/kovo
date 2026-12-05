/**
 * Large TS / NestJS monorepo static surface: the deployed server package is indexed first and cleanly (frontend,
 * story, e2e, locale and fixture noise never burns the file budget), and a GraphQL `@Resolver` delegating through an
 * injected service to an unscoped TypeORM repository lookup compiles a sink hypothesis while its tenant-scoped
 * sibling stays clean.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  buildRepoSourceIndex,
  collectDataAccessObligations,
  isRowIdentifierKey,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { walkRelRoots } from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-monorepo-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const SERVER = 'packages/app-server'

const RESOLVER = `import { Args, Mutation, Query, Resolver } from '@nestjs/graphql'
import { ViewService } from './view.service'
@Resolver()
export class ViewResolver {
  constructor(private readonly viewService: ViewService) {}
  @Query(() => Object)
  async findView(@Args('universalIdentifier') universalIdentifier: string) {
    return this.viewService.findByUniversalIdentifier(universalIdentifier)
  }
  @Mutation(() => Object)
  async deleteView(@Args('id') id: string, @AuthWorkspace() workspace: { id: string }) {
    return this.viewService.deleteInWorkspace(id, workspace.id)
  }
}
`
const SERVICE = (findWhere: string): string => `import { InjectRepository } from '@nestjs/typeorm'
import { Repository } from 'typeorm'
import { ViewEntity } from './view.entity'
export class ViewService {
  constructor(@InjectRepository(ViewEntity) private readonly viewRepository: Repository<ViewEntity>) {}
  async findByUniversalIdentifier(universalIdentifier: string, workspaceId?: string) {
    return this.viewRepository.findOne({ where: ${findWhere} })
  }
  async deleteInWorkspace(id: string, workspaceId: string) {
    return this.viewRepository.delete({ id, workspaceId })
  }
}
`
const ENTITY = `import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm'
@Entity({ name: 'view' })
export class ViewEntity {
  @PrimaryGeneratedColumn('uuid') id!: string
  @Column() universalIdentifier!: string
  @Column() workspaceId!: string
}
`

/** A monorepo whose quarantined frontend + noise dirs sort before (and vastly outnumber) the deployed server. */
function monorepo(findWhere: string): Record<string, string> {
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'mono', private: true, workspaces: ['packages/*'] }),
    [`${SERVER}/package.json`]: JSON.stringify({ name: 'app-server' }),
    [`${SERVER}/src/view/view.resolver.ts`]: RESOLVER,
    [`${SERVER}/src/view/view.service.ts`]: SERVICE(findWhere),
    [`${SERVER}/src/view/view.entity.ts`]: ENTITY,
    [`${SERVER}/src/view/view.resolver.spec.ts`]: 'export const spec = 1\n',
    [`${SERVER}/src/i18n/locales/generated/fr-FR.ts`]: 'export const messages = {}\n',
    [`${SERVER}/src/view/__fixtures__/view.fixture.ts`]: 'export const fixture = {}\n',
    'packages/app-front/package.json': JSON.stringify({ name: 'app-front' }),
    'packages/app-ui/package.json': JSON.stringify({ name: 'app-ui' }),
  }
  for (let i = 0; i < 40; i += 1) {
    files[`packages/app-front/src/modules/m${i}/Widget${i}.tsx`] =
      `export const W${i} = () => null\n`
    files[`packages/app-front/src/modules/m${i}/Widget${i}.stories.ts`] = 'export default {}\n'
    files[`packages/app-ui/src/display/Icon${i}.tsx`] = `export const I${i} = () => null\n`
  }
  files['packages/app-front/cypress/e2e/view.cy.ts'] = 'export const e2e = 1\n'
  return files
}
const UNSCOPED = '{ universalIdentifier }'
const SCOPED = '{ universalIdentifier, workspaceId }'

describe('monorepo static surface indexes the deployed server package first', () => {
  it('a scoped walk under a tight file budget reaches every deployed server source file', () => {
    const root = repo(monorepo(UNSCOPED))
    const budgets = { ...resolveDataAccessObligationScanBudgets({}), maxFiles: 5 }
    const walked = walkRelRoots(
      { repoDir: root, allowedRelRoots: [SERVER] },
      budgets,
      buildRepoSourceIndex,
    )
    assert.deepEqual(walked.files.map(f => f.rel).sort(), [
      `${SERVER}/src/view/view.entity.ts`,
      `${SERVER}/src/view/view.resolver.ts`,
      `${SERVER}/src/view/view.service.ts`,
    ])
    assert.equal(walked.truncated, false)
  })

  it('the whole-repo walk skips story, e2e, spec, locale and fixture noise', () => {
    const root = repo(monorepo(UNSCOPED))
    const index = buildRepoSourceIndex(root, resolveDataAccessObligationScanBudgets({}))
    const rels = index.files.map(f => f.rel)
    assert.ok(rels.includes(`${SERVER}/src/view/view.service.ts`))
    const noise = rels.filter(
      r =>
        r.includes('.stories.') ||
        r.includes('.cy.') ||
        r.includes('.spec.') ||
        r.includes('/locales/') ||
        r.includes('/__fixtures__/') ||
        r.includes('/cypress/'),
    )
    assert.deepEqual(noise, [])
    // 3 server + 40 front widgets + 40 ui icons: every story / e2e / locale / fixture file was dropped.
    assert.equal(index.files.length, 83)
  })

  it('obligation collection over a prebuilt scoped index never scans quarantined packages', () => {
    const root = repo(monorepo(UNSCOPED))
    const budgets = resolveDataAccessObligationScanBudgets({})
    const index = walkRelRoots(
      { repoDir: root, allowedRelRoots: [SERVER] },
      budgets,
      buildRepoSourceIndex,
    )
    const report = collectDataAccessObligations(root, { adapters: [], budgets, index })
    assert.equal(report.filesScanned, 3)
  })
})

describe('NestJS resolver -> injected service -> TypeORM repository sink', () => {
  const compile = (findWhere: string) => {
    const root = repo(monorepo(findWhere))
    const ir = extractRouteGuardIR({ root, allowedRelRoots: [SERVER] })
    return compileSinkHypotheses({ repoDir: root, routeIr: ir.records, allowedRelRoots: [SERVER] })
  }

  it('an unscoped lookup by a caller-supplied identifier column compiles a 1-hop hypothesis', () => {
    const report = compile(UNSCOPED)
    assert.equal(report.entrypoints, 2)
    assert.equal(report.unresolvedEntrypoints, 0)
    assert.equal(report.hypotheses.length, 1)
    const [h] = report.hypotheses
    assert.equal(h!.kind, 'unscoped_orm_access')
    assert.equal(h!.entrypointKind, 'graphql')
    assert.equal(h!.hops, 1)
    assert.equal(h!.file, `${SERVER}/src/view/view.service.ts`)
    assert.deepEqual(h!.unboundParams, ['universalIdentifier'])
  })

  it('the tenant-scoped twin (where carries workspaceId) yields zero hypotheses', () => {
    const report = compile(SCOPED)
    assert.equal(report.entrypoints, 2)
    assert.deepEqual(report.hypotheses, [])
  })

  it('row-identifier keys follow the trailing name token, not an app-noun table', () => {
    for (const k of [
      'id',
      'uuid',
      'slug',
      'universalIdentifier',
      'public_uuid',
      'pageSlug',
      'teamId',
    ])
      assert.equal(isRowIdentifierKey(k), true, k)
    for (const k of ['name', 'title', 'identifierType', 'status', 'email'])
      assert.equal(isRowIdentifierKey(k), false, k)
  })
})
