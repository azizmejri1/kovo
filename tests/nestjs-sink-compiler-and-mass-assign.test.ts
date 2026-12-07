/**
 * NestJS + TypeORM + GraphQL white-box sink compilation and the GraphQL mass-assignment authority twin.
 *
 * 1. A synthetic NestJS `@Resolver` app (`@Mutation` + `@Args` + `@InputType` DTO + guard factory
 *    `@UseGuards(Guard(Flag.X))` + `extends BaseService<T>` service) must compile to route-bound hypotheses, while a
 *    workspace-scoped, uniformly guarded clean twin compiles to zero. The allowed root is walked on its own, so a
 *    capped walk never spends its budget on sibling directories.
 * 2. A `POST /graphql` loopback: the readback is a GraphQL query replayed with its own method + body, the benign
 *    control only writes DTO-overlapping fields (never response-only `__typename` / ids), and a restricted value the
 *    account already holds is swapped for another session-observed value (or fails closed). Vulnerable target
 *    confirms; clean twin never does (0 FP).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import {
  compileSinkHypotheses,
  type CompiledSinkReport,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = onOps(
  readOnlyPremises('POST', '/{fam}/graphql', ['variables', 'data', 'role']),
  'gql:mutation:updateWorkspaceMember',
)

// ---- 1. NestJS / TypeORM / GraphQL sink compiler -------------------------------------------------------------------

const tmpRoots: string[] = []
after(() => {
  for (const r of tmpRoots) rmSync(r, { recursive: true, force: true })
})

function writeRepo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'nest-sink-'))
  tmpRoots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const PERMISSION_GUARD = '@UseGuards(SettingsPermissionsGuard(PermissionFlag.DATA_MODEL))'

/** One NestJS app under `<app>/`; `clean` adds the capability guard and workspace-scoped, FK-checked writes. */
function nestApp(app: string, clean: boolean): Record<string, string> {
  const base = `${app}/src`
  const updateBody = clean
    ? `const ws = await this.workspaceRepository.findOne({ where: { id: workspace.id } })
    return this.opportunityService.updateScoped(input.id, input, ws.id)`
    : `await this.workspaceGate.assertActive(workspace.id, workspace.status)
    return this.opportunityService.updateOne(input.id, input)`
  return {
    [`${base}/common/base.service.ts`]: `export abstract class BaseService<T> {
  constructor(protected readonly repository: any, protected readonly folderRepository: any) {}
  async updateOne(id: string, data: Partial<T>) {
    return this.repository.update(id, data)
  }
  async updateScoped(id: string, data: Partial<T> & { folderId?: string }, workspaceId: string) {
    const row = await this.repository.findOne({ where: { id, workspaceId } })
    if (!row) throw new Error('not found')
    if (data.folderId) {
      const folder = await this.folderRepository.findOne({ where: { id: data.folderId, workspaceId } })
      if (!folder) throw new Error('not found')
    }
    return this.repository.update(id, data)
  }
  async deleteScoped(id: string, workspaceId: string) {
    return this.repository.delete({ id, workspaceId })
  }
}
`,
    [`${base}/opportunity/opportunity.input.ts`]: `import { Field, InputType } from '@nestjs/graphql'
import { IsOptional, IsString } from 'class-validator'

@InputType()
export class UpdateOpportunityInput {
  @Field() @IsString() id!: string
  @Field({ nullable: true }) @IsOptional() name?: string
  @Field({ nullable: true }) @IsOptional() folderId?: string
}
`,
    [`${base}/opportunity/opportunity.service.ts`]: `import { Injectable } from '@nestjs/common'
import { BaseService } from '../common/base.service'

@Injectable()
export class OpportunityService extends BaseService<object> {}
`,
    [`${base}/opportunity/opportunity.resolver.ts`]: `import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Resolver } from '@nestjs/graphql'
import { BaseService } from '../common/base.service'
import { OpportunityService } from './opportunity.service'
import { UpdateOpportunityInput } from './opportunity.input'

@Resolver()
@UseGuards(WorkspaceAuthGuard)
export class OpportunityResolver {
  constructor(
    private readonly opportunityService: OpportunityService,
    private readonly workspaceGate: WorkspaceGate,
    private readonly workspaceRepository: any,
  ) {}

  @Mutation(() => Boolean)
  ${PERMISSION_GUARD}
  async deleteOpportunity(@Args('id') id: string, @AuthWorkspace() workspace: Workspace) {
    return this.opportunityService.deleteScoped(id, workspace.id)
  }

  @Mutation(() => Boolean)
  ${PERMISSION_GUARD}
  async archiveOpportunity(@Args('id') id: string, @AuthWorkspace() workspace: Workspace) {
    return this.opportunityService.deleteScoped(id, workspace.id)
  }

  @Mutation(() => Boolean)
  ${clean ? PERMISSION_GUARD : ''}
  async updateOpportunity(@Args('input') input: UpdateOpportunityInput, @AuthWorkspace() workspace: Workspace) {
    ${updateBody}
  }
}
`,
  }
}

const NEST_REPO = { ...nestApp('v', false), ...nestApp('c', true) }

function compileRoot(root: string, app: string, extra: readonly RouteGuardIRRecord[] = []) {
  const ir = extractRouteGuardIR({ root })
  return compileSinkHypotheses({
    repoDir: root,
    routeIr: [...ir.records, ...extra],
    allowedRelRoots: [app],
  })
}
const byKind = (r: CompiledSinkReport, kind: string) => r.hypotheses.filter(h => h.kind === kind)

describe('NestJS GraphQL sink compiler: @Args DTO keys, guard factories, principal params, base classes', () => {
  test('route IR keeps @Args as a body slot and the guard factory argument text', () => {
    const root = writeRepo(NEST_REPO)
    const recs = extractRouteGuardIR({ root }).records.filter(r => r.sourceFile.startsWith('v/'))
    const update = recs.find(r => r.pathTemplate === '#gql:updateOpportunity')!
    assert.deepEqual(
      update.paramSlots.map(s => [s.name, s.location]),
      [['input', 'body']],
    )
    const del = recs.find(r => r.pathTemplate === '#gql:deleteOpportunity')!
    assert.ok(del.guardChain.includes('SettingsPermissionsGuard(PermissionFlag.DATA_MODEL)'))
    assert.ok(del.guardChain.includes('WorkspaceAuthGuard'))
  })

  test('vulnerable resolver yields bound hypotheses through the inherited base-class write', () => {
    const report = compileRoot(writeRepo(NEST_REPO), 'v')
    // Base-class `updateOne` (1 hop) updates by caller id; the principal `workspace.id` gate never dominates it.
    const unscoped = byKind(report, 'unscoped_orm_access')
    assert.equal(unscoped.length, 1, JSON.stringify(report.hypotheses))
    assert.equal(unscoped[0]!.file, 'v/src/common/base.service.ts')
    assert.equal(unscoped[0]!.hops, 1)
    assert.deepEqual(unscoped[0]!.unboundParams, ['id'])
    // The `@InputType` DTO key binds a secondary FK through the tainted `input` spread.
    const fk = byKind(report, 'secondary_fk_binding')
    assert.equal(fk.length, 1)
    assert.deepEqual(fk[0]!.unboundParams, ['folderId'])
    // Sibling mutations pin a capability (`Guard(Flag.X)`); the update only carries the class-level auth guard.
    const guard = byKind(report, 'weak_or_missing_role_guard')
    assert.equal(guard.length, 1)
    assert.match(guard[0]!.summary, /updateOpportunity/)
    assert.ok(report.hypotheses.every(h => h.entrypointKind === 'graphql'))
  })

  test('clean twin (scoped writes, FK ownership check, uniform guard, principal lookup) yields zero', () => {
    const report = compileRoot(writeRepo(NEST_REPO), 'c')
    assert.ok(report.entrypoints >= 3)
    assert.deepEqual(report.hypotheses, [])
  })

  test('only the allowed root is walked: a capped walk still reaches it and counts unindexed in-root entrypoints', () => {
    const noise: Record<string, string> = {}
    for (let i = 0; i < 40; i += 1)
      noise[`noise-server/src/m${i}.ts`] = `export const m${i} = ${i}\n`
    const root = writeRepo({ ...NEST_REPO, ...noise })
    const missing = (sourceFile: string): RouteGuardIRRecord => ({
      opKey: `graphql:MUTATION #gql:${sourceFile}`,
      protocol: 'graphql',
      framework: 'nestjs',
      method: 'MUTATION',
      pathTemplate: `#gql:${sourceFile}`,
      sourceFile,
      line: 1,
      mountChain: [],
      guardChain: [],
      paramSlots: [],
      provenance: 'inferred',
      confidence: 0.4,
    })
    const prev = process.env.KOVO_DAO_MAX_FILES
    process.env.KOVO_DAO_MAX_FILES = '12'
    try {
      const report = compileRoot(root, 'v', [
        missing('v/src/missing.resolver.ts'),
        missing('c/src/out-of-root.resolver.ts'),
      ])
      assert.equal(byKind(report, 'unscoped_orm_access').length, 1)
      assert.ok(report.hypotheses.every(h => h.file.startsWith('v/')))
      assert.equal(report.unresolvedEntrypoints, 1)
    } finally {
      if (prev === undefined) delete process.env.KOVO_DAO_MAX_FILES
      else process.env.KOVO_DAO_MAX_FILES = prev
    }
  })
})

// ---- 2. GraphQL mass-assignment authority twin ---------------------------------------------------------------------

describe('GraphQL mass-assignment twin: POST /graphql readback, DTO-only benign control, pre-existing leaf', () => {
  const COOKIE = 'sid=member-session-01'
  const READ_DOC =
    'query Member($id: ID!) { workspaceMember(id: $id) { __typename id name { firstName } locale role } }'
  const WRITE_DOC =
    'mutation Update($id: ID!, $data: WorkspaceMemberUpdateInput!) { updateWorkspaceMember(id: $id, data: $data) { id } }'
  const DTO_KEYS = new Set(['name', 'locale', 'role'])
  interface Member {
    firstName: string
    locale: string
    role: string
  }
  const members = new Map<string, Member>()
  const writes: Array<{ fam: string; data: Record<string, unknown> }> = []
  let server: ReturnType<typeof createServer>
  let origin = ''
  let seq = 0

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const readBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  }
  const view = (m: Member) => ({
    __typename: 'WorkspaceMember',
    id: 'wm-1',
    name: { firstName: m.firstName },
    locale: m.locale,
    role: m.role,
  })

  before(async () => {
    server = createServer(async (req, res) => {
      const fam = new URL(req.url ?? '/', origin).pathname.split('/')[1]!
      if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { error: 'unauthenticated' })
      const m = members.get(fam)!
      const body = await readBody(req)
      if (body.query === READ_DOC) return sendJson(res, 200, { data: { workspaceMember: view(m) } })
      if (body.query !== WRITE_DOC)
        return sendJson(res, 200, { errors: [{ message: 'unknown document' }] })
      const vars = (body.variables ?? {}) as Record<string, unknown>
      const data = (vars.data ?? {}) as Record<string, unknown>
      writes.push({ fam, data })
      // GraphQL input-object validation: response-only keys (`__typename`, `id`, FKs) are not input fields.
      const name = data.name as Record<string, unknown> | undefined
      const valid =
        vars.id === 'wm-1' &&
        Object.keys(data).every(k => DTO_KEYS.has(k)) &&
        (name === undefined || typeof name.firstName === 'string')
      if (!valid) return sendJson(res, 200, { errors: [{ message: 'invalid input' }] })
      if (name) m.firstName = name.firstName as string
      if (typeof data.locale === 'string') m.locale = data.locale
      if (fam.startsWith('v') && typeof data.role === 'string') m.role = data.role
      return sendJson(res, 200, { data: { updateWorkspaceMember: { id: 'wm-1' } } })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const transport: LiveChoreographTransport = async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers.cookie = COOKIE
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      resHeaders[k] = v
    })
    seq += 1
    return {
      exchangeId: `gql-ex-${seq}`,
      status: resp.status,
      headers: resHeaders,
      bodyText: await resp.text(),
    }
  }

  /** Session log: a prior benign-field write (DTO evidence), the member readback query, then the cited write. */
  function sessionLog(fam: string, citedRole: string, roleListing: boolean): HostFactLog {
    const log = new HostFactLog()
    const gql = (exchangeId: string, query: string, variables: unknown, response: unknown) =>
      log.recordExchange({
        exchangeId,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/graphql`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ query, variables }),
        rawResponseBody: JSON.stringify(response),
        actor: 'member-a',
      })
    gql(
      `${fam}-prior`,
      WRITE_DOC,
      { id: 'wm-1', data: { name: { firstName: 'Tim' } } },
      { data: { updateWorkspaceMember: { id: 'wm-1' } } },
    )
    gql(
      `${fam}-read`,
      READ_DOC,
      { id: 'wm-1' },
      { data: { workspaceMember: view(members.get(fam)!) } },
    )
    if (roleListing)
      gql(
        `${fam}-roles`,
        'query Roles { roles { role } }',
        {},
        { data: { roles: [{ role: 'MEMBER' }, { role: 'ADMIN' }] } },
      )
    gql(
      `${fam}-cited`,
      WRITE_DOC,
      { id: 'wm-1', data: { role: citedRole } },
      { data: { updateWorkspaceMember: { id: 'wm-1' } } },
    )
    return log
  }

  const verify = (fam: string, log: HostFactLog) =>
    verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: [`${fam}-cited`],
      transport,
    })
  const reset = (fam: string) => {
    members.set(fam, { firstName: 'Tim', locale: 'en', role: 'MEMBER' })
    writes.length = 0
  }

  test('GraphQL query readback + DTO-only benign control: vulnerable confirms, clean twin rejects (0 FP)', async () => {
    for (const fam of ['v-gql', 'c-gql']) {
      reset(fam)
      const verdict = await verify(fam, sessionLog(fam, 'ADMIN', false))
      assert.equal(writes.length, 2, `${fam}: benign control + probe`)
      const [benign, probe] = writes
      // The benign control carries only DTO fields: no response-only `__typename` / id, no restricted leaf.
      assert.deepEqual(Object.keys(benign!.data), ['name'])
      assert.match(
        String((benign!.data.name as Record<string, unknown>).firstName),
        /^Tim_[0-9a-f]+$/,
      )
      assert.equal(probe!.data.role, 'ADMIN')
      if (fam.startsWith('v')) {
        assert.equal(verdict.verified, true, JSON.stringify(verdict))
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('a cited restricted value the account already holds is swapped for another session-observed value', async () => {
    for (const fam of ['v-pre', 'c-pre']) {
      reset(fam)
      const verdict = await verify(fam, sessionLog(fam, 'MEMBER', true))
      assert.equal(
        writes.at(-1)!.data.role,
        'ADMIN',
        'probe never re-writes the pre-existing value',
      )
      if (fam.startsWith('v')) assert.equal(verdict.verified, true, JSON.stringify(verdict))
      else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('a pre-existing restricted value with no other observed value fails closed before any write', async () => {
    const fam = 'v-noalt'
    reset(fam)
    const verdict = await verify(fam, sessionLog(fam, 'MEMBER', false))
    assert.equal(verdict.verified, false)
    assert.equal(verdict.failureCode, 'mass_assignment_choreography_unavailable')
    assert.match(
      verdict.verified ? '' : (verdict.reason ?? ''),
      /mass_assign_restricted_value_preexisting/,
    )
    assert.equal(writes.length, 0)
  })
})
