/**
 * Conversion seams for secondary-FK witness routing, monorepo sink entry indexing and split-file tRPC role premises
 * (control vs. variant, every clean twin rejects at 0 FP):
 *   1. a `tenancy_canary`-requested secondary-FK create plans `secondary_fk_write`, settles via `tenancy_secondary_fk`,
 *      and binds a VICTIM readback pair when the attacker's own re-read never shows the created child row;
 *   2. route-IR entry files in a nested monorepo package (mixed `./` / absolute path forms) resolve even when the
 *      bounded repo walk exhausts its file budget on sibling packages first;
 *   3. split-file tRPC router keys (`updateMember: updateTeamMemberRoute`) bind policy premises and sibling
 *      attestation to the exact `POST /api/trpc/<router>.<key>` operation key.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { attestSiblingRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, string>> = { 'tok-a-1111': 'org-a', 'tok-b-2222': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}

function tempRepo(t: test.TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-secfk-mono-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function replyJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

type Twin = 'vuln' | 'enforced'
interface Hook {
  id: string
  name: string
  environmentId: string
  tenantId: string
}

/**
 * Environment-scoped webhooks: a webhook belongs to its environment's tenant, so a foreign-FK create lands in the
 * VICTIM tenant (the attacker's own `GET /api/webhooks` never lists it); the victim's environment listing embeds it.
 */
async function startWebhookApp(t: test.TestContext, twin: Twin): Promise<string> {
  const envs = [
    { id: 'env_a_1001', tenantId: 'org-a', name: 'Production' },
    { id: 'env_a_1002', tenantId: 'org-a', name: 'Staging' },
    { id: 'env_b_2001', tenantId: 'org-b', name: 'Sandbox' },
  ]
  const hooks: Hook[] = []
  let seq = 4100
  const server = createServer((req, res) => {
    void (async () => {
      const raw = await readBody(req)
      const tok = String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
      const tenant = TOKENS[tok]
      const route = (req.url ?? '/').split('?')[0]!.replace(/^\/+/, '')
      if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
      if (route === 'api/environments' && req.method === 'GET') {
        const own = envs.filter(e => e.tenantId === tenant)
        return replyJson(
          res,
          200,
          own.map(e => ({
            ...e,
            webhooks: hooks
              .filter(h => h.environmentId === e.id)
              .map(h => ({ id: h.id, name: h.name })),
          })),
        )
      }
      if (route === 'api/webhooks' && req.method === 'POST') {
        const body = JSON.parse(raw) as Record<string, unknown>
        const env = envs.find(e => e.id === String(body.environmentId ?? ''))
        if (!env) return replyJson(res, 404, { error: 'environment_not_found' })
        if (twin === 'enforced' && env.tenantId !== tenant)
          return replyJson(res, 403, { error: 'forbidden' })
        const hook = {
          id: `wh_${(seq += 7)}`,
          name: String(body.name ?? ''),
          environmentId: env.id,
          tenantId: env.tenantId,
        }
        hooks.push(hook)
        return replyJson(res, 201, hook)
      }
      if (route === 'api/webhooks' && req.method === 'GET')
        return replyJson(
          res,
          200,
          hooks.filter(h => h.tenantId === tenant),
        )
      return replyJson(res, 404, { error: 'no_route' })
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

async function recordStep(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  step: { origin: string; persona: string; method: string; path: string; body?: string },
): Promise<string> {
  const headers: Record<string, string> =
    step.body !== undefined ? { 'content-type': 'application/json' } : {}
  const res = await transport({
    origin: step.origin,
    method: step.method,
    path: step.path,
    headers,
    ...(step.body !== undefined ? { body: step.body } : {}),
    principalId: step.persona,
  })
  const exchangeId = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId,
    origin: step.origin,
    method: step.method,
    pathAndQuery: step.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: step.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: step.persona,
  })
  return exchangeId
}

test('tenancy_canary on a secondary-FK create settles via tenancy_secondary_fk with a victim readback pair (clean twin rejects)', async t => {
  for (const twin of ['vuln', 'enforced'] as const) {
    const origin = await startWebhookApp(t, twin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = makePersonas(origin)
    const step = (persona: string, method: string, path: string, body?: unknown) =>
      recordStep(log, transport, {
        origin,
        persona,
        method,
        path,
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      })
    const vEnv = await step('org_a_owner', 'GET', '/api/environments')
    const create = await step('org_b_owner', 'POST', '/api/webhooks', {
      name: 'Deploy notifications',
      environmentId: 'env_a_1001',
    })
    const list = await step('org_b_owner', 'GET', '/api/webhooks')
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vEnv, create, list],
      terminalExchangeId: create,
      oracle: 'tenancy_canary',
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    const counters: string[] = []
    const persisted: string[] = []
    const verdict = settleKernelVerdict({
      replay,
      personas,
      oracle: 'tenancy_canary',
      emit: e => {
        if (e.type === 'swarm.verify_finding.telemetry_counter') counters.push(e.oracleId)
      },
      sink: {
        confirm: (o: { artifact: { title: string } }) => {
          persisted.push(o.artifact.title)
          return { findingId: 'f_1', created: true }
        },
        adoptPersisted: () => undefined,
        confirmedPersisted: 0,
      } as unknown as FindingSink,
    })
    assert.ok(
      counters.every(o => o === 'tenancy_secondary_fk'),
      counters.join(','),
    )
    if (twin === 'vuln') {
      assert.equal(verdict.verified, true, JSON.stringify(verdict))
      assert.equal(persisted.length, 1)
    } else {
      assert.equal(verdict.verified, false)
      // The denied probe is reported as such, not masked as a missing readback pair.
      assert.equal(!verdict.verified && verdict.failureCode, 'probe_not_ok_or_empty_data')
      assert.equal(persisted.length, 0)
    }
  }
})

const NEST_CONTROLLER = `import { Controller, Delete, Param } from '@nestjs/common'
import { WidgetService } from './widget.service'
@Controller('widgets')
export class WidgetController {
  constructor(private readonly widgetService: WidgetService) {}
  @Delete(':id')
  remove(@Param('id') id: string) { return this.widgetService.remove(id) }
}
`
const NEST_SERVICE = `export class WidgetService {
  constructor(private readonly globalOrmManager: any) {}
  async remove(id: string) {
    const repo = await this.globalOrmManager.getRepository('widget')
    return repo.findOneBy({ id })
  }
}
`

test('monorepo sink index: nested-package route-IR entries with mixed path forms resolve past a walk budget', t => {
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'mono', private: true, workspaces: ['packages/*'] }),
    'packages/app-front/package.json': JSON.stringify({ name: 'front' }),
    'packages/app-server/package.json': JSON.stringify({ name: 'server' }),
    'packages/app-server/src/modules/widget/widget.controller.ts': NEST_CONTROLLER,
    'packages/app-server/src/modules/widget/widget.service.ts': NEST_SERVICE,
  }
  for (let i = 0; i < 12; i += 1)
    files[`packages/app-front/src/view-${i}.ts`] = `export const v${i} = ${i}\n`
  const root = tempRepo(t, files)
  const ctl = 'packages/app-server/src/modules/widget/widget.controller.ts'
  const rec = (sourceFile: string, line: number): RouteGuardIRRecord => ({
    opKey: 'http:DELETE /widgets/:id',
    protocol: 'http',
    framework: 'nestjs',
    method: 'DELETE',
    pathTemplate: '/widgets/:id',
    sourceFile,
    line,
    mountChain: [],
    guardChain: [],
    paramSlots: [{ name: 'id', location: 'path' }],
    provenance: 'proven',
    confidence: 1,
  })
  const prev = process.env.KOVO_DAO_MAX_FILES
  process.env.KOVO_DAO_MAX_FILES = '4'
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_DAO_MAX_FILES
    else process.env.KOVO_DAO_MAX_FILES = prev
  })
  for (const sourceFile of [`./${ctl}`, join(root, ctl), ctl]) {
    const report = compileSinkHypotheses({ repoDir: root, routeIr: [rec(sourceFile, 6)] })
    assert.equal(report.unresolvedEntrypoints, 0, sourceFile)
    assert.equal(report.entrypoints, 1, sourceFile)
    const hit = report.hypotheses.find(h => h.kind === 'unscoped_orm_access')
    assert.ok(hit, `${sourceFile}: ${JSON.stringify(report.byKind)}`)
    assert.equal(hit.entrypointFile, ctl)
  }
  // Out-of-root entries stay skipped (never anchored past the allowed roots).
  const scoped = compileSinkHypotheses({
    repoDir: root,
    allowedRelRoots: ['packages/app-front'],
    routeIr: [rec(ctl, 6)],
  })
  assert.equal(scoped.entrypoints, 0)
  assert.equal(scoped.unresolvedEntrypoints, 0)
})

function trpcRepo(t: test.TestContext, updateBase: string): string {
  const proc = (name: string, base: string, body: string): string =>
    [
      `import { ${base} } from '../trpc'`,
      `export const ${name} = ${base}.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
      `  ${body}`,
      '})',
    ].join('\n')
  return tempRepo(t, {
    'packages/trpc/server/trpc.ts': [
      'export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)',
      'export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {',
      "  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })",
      '  return next()',
      '})',
    ].join('\n'),
    'packages/trpc/server/router.ts': [
      "import { teamRouter } from './team-router/router'",
      'export const appRouter = router({ team: teamRouter })',
    ].join('\n'),
    'packages/trpc/server/team-router/router.ts': [
      "import { deleteTeamRoute } from './delete-team'",
      "import { updateTeamMemberRoute } from './update-team-member'",
      'export const teamRouter = router({',
      '  updateMember: updateTeamMemberRoute,',
      '  delete: deleteTeamRoute,',
      '})',
    ].join('\n'),
    'packages/trpc/server/team-router/delete-team.ts': proc(
      'deleteTeamRoute',
      'adminProcedure',
      'return ctx.db.team.delete({ where: { id: input.id } })',
    ),
    'packages/trpc/server/team-router/update-team-member.ts': proc(
      'updateTeamMemberRoute',
      updateBase,
      "return ctx.db.member.update({ where: { id: input.id }, data: { role: 'ADMIN' } })",
    ),
  })
}

test('split-file tRPC router keys bind sibling role premises to POST /api/trpc/<router>.<key> (clean twin attests nothing)', t => {
  const vuln = trpcRepo(t, 'protectedProcedure')
  const hints = extractPolicyModel({ repoRoot: vuln }).missingGuardLeads.map(l => l.routeHint)
  assert.ok(hints.includes('POST /api/trpc/team.updateMember'), JSON.stringify(hints))
  for (const handlerRef of [
    'POST /api/trpc/team.updateMember',
    'GET /api/trpc/team.updateMember',
    '/api/trpc/team.updateMember',
  ]) {
    const res = attestSiblingRolePremise(vuln, handlerRef, 'POST /api/trpc/team.delete')
    assert.ok(res.attested && res.kernelBindable, `${handlerRef}: ${JSON.stringify(res)}`)
    assert.equal(res.premise.operationKey, 'POST /api/trpc/team.updateMember')
    assert.equal(res.requiredRole, 'admin')
  }
  // The file-export name is not the served procedure key.
  assert.deepEqual(
    attestSiblingRolePremise(
      vuln,
      'POST /api/trpc/team.updateTeamMember',
      'POST /api/trpc/team.delete',
    ),
    { attested: false, reason: 'handler_not_found' },
  )

  const clean = trpcRepo(t, 'adminProcedure')
  const model = extractPolicyModel({ repoRoot: clean })
  assert.equal(model.missingGuardLeads.length, 0)
  assert.ok(
    model.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /api/trpc/team.updateMember',
    ),
    JSON.stringify(model.rolePremises),
  )
  const twin = attestSiblingRolePremise(
    clean,
    'POST /api/trpc/team.updateMember',
    'POST /api/trpc/team.delete',
  )
  assert.equal(twin.attested, false, JSON.stringify(twin))
})
