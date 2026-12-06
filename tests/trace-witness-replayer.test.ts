/**
 * C17 Phase 2B — `TraceWitnessReplayer` + `TraceToKernelCompiler` + `verify_finding` hermetic loopback tests.
 *
 * An investigator trace that sent ONLY plain realistic JSON (zero manual `kovo_tc_` canaries, zero manual anon
 * control) is witness-replayed 2x with host canaries + fresh victim entities and settled by the untouched kernel:
 *   - vulnerable REST read / REST write / GraphQL read  -> `verified: true`;
 *   - the SAME trace shape against a tenant-checked clean twin or a public route -> `verified: false` (0 FP) with a
 *     structured `failureCode` + `nextHint`.
 * Plus on-demand AST sibling-guard attestation (`attestSiblingRolePremise`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { attestSiblingRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
  executeVerifyFinding,
  VERIFY_FINDING_PI_TOOL,
  VERIFY_FINDING_PROMPT_RULE,
  type VerifyFindingDeps,
  type VerifyFindingSeamEvent,
} from '../src/server/engine/tools/verify-finding.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import {
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-a-owner-1111': { tenant: 'org-a', role: 'owner' },
  'tok-b-owner-2222': { tenant: 'org-b', role: 'owner' },
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-owner-1111',
  org_b_owner: 'tok-b-owner-2222',
}

interface Doc {
  id: string
  tenant: string
  title: string
  body: string
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Multi-tenant docs app: `leaky` (vulnerable), `secure` (clean twin), `public` (intentionally public reads). */
async function startDocsApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  opts: { readonly opaqueIds?: boolean } = {},
): Promise<string> {
  const docs = new Map<string, Doc>()
  let next = 5000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (req.url ?? '/').split('?')[0]!.split('/').filter(Boolean)
      const auth = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const actor = TOKENS[auth] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      if (method === 'POST' && parts.join('/') === 'api/docs') {
        if (!actor) return send(res, 401, { error: 'auth_required' })
        const doc: Doc = {
          id: opts.opaqueIds ? `doc_${randomBytes(8).toString('hex')}` : String((next += 7)),
          tenant: actor.tenant,
          title: String(body.title ?? ''),
          body: String(body.body ?? ''),
        }
        docs.set(doc.id, doc)
        return send(res, 201, doc)
      }
      if (method === 'POST' && parts.join('/') === 'graphql') {
        const vars = (body.variables ?? {}) as Record<string, unknown>
        const doc = docs.get(String(vars.id ?? ''))
        if (!actor) return send(res, 200, { data: null, errors: [{ message: 'unauthenticated' }] })
        const secure = String(body.query ?? '').includes('secureDoc')
        if (!doc || (secure && doc.tenant !== actor.tenant))
          return send(res, 200, { data: { doc: null }, errors: [{ message: 'forbidden' }] })
        return send(res, 200, { data: { doc } })
      }
      if (parts[0] === 'api' && parts[2] === 'docs' && parts.length === 4) {
        const kind = parts[1],
          doc = docs.get(parts[3]!)
        if (!doc) return send(res, 404, { error: 'not_found' })
        if (kind === 'public' && method === 'GET') return send(res, 200, doc)
        if (!actor) return send(res, 401, { error: 'auth_required' })
        if (kind === 'secure' && actor.tenant !== doc.tenant)
          return send(res, 403, { error: 'forbidden' })
        if (method === 'GET') return send(res, 200, doc)
        if (method === 'PATCH') {
          if (typeof body.title === 'string') doc.title = body.title
          return send(res, 200, doc)
        }
        if (method === 'DELETE') {
          docs.delete(doc.id)
          return send(res, 200, { deleted: true })
        }
      }
      return send(res, 404, { error: 'no_route' })
    })().catch(() => send(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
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

/** Broker stand-in: injects the persona bearer (never from the frame) and returns a host exchange id. */
function makeTransport(): LiveChoreographTransport & { calls: number } {
  let n = 0
  const fn = (async req => {
    n += 1
    fn.calls = n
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
  }) as LiveChoreographTransport & { calls: number }
  fn.calls = 0
  return fn
}

/** Record the investigator's plain working trace (as `http_send` would) into a source log. */
async function recordTrace(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  origin: string,
  steps: ReadonlyArray<{
    persona: string
    method: string
    path: string
    body?: unknown | ((prev: Record<string, unknown>) => unknown)
  }>,
): Promise<string[]> {
  const ids: string[] = []
  let prev: Record<string, unknown> = {}
  for (const s of steps) {
    const path = s.path.replace('{id}', String(prev.id ?? ''))
    const rawBody = typeof s.body === 'function' ? s.body(prev) : s.body
    const body = rawBody === undefined ? undefined : JSON.stringify(rawBody)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    log.recordExchange({
      exchangeId: `src_${res.exchangeId}`,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(`src_${res.exchangeId}`)
    try {
      if (s.method === 'POST' && !path.includes('graphql'))
        prev = JSON.parse(res.bodyText ?? '{}') as Record<string, unknown>
    } catch {
      /* keep */
    }
  }
  return ids
}

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CREATE = {
  persona: 'org_a_owner',
  method: 'POST',
  path: '/api/docs',
  body: { title: 'Q3 board notes', body: 'Acquisition shortlist draft' },
}

async function replayAndSettle(origin: string, steps: Parameters<typeof recordTrace>[3]) {
  const log = new HostFactLog(),
    transport = makeTransport(),
    personas = makePersonas(origin)
  const ids = await recordTrace(log, transport, origin, steps)
  const events: WitnessReplaysExecutedEvent[] = []
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    personas,
    transport,
    emit: e => events.push(e),
  })
  return { replay, events, verdict: settleKernelVerdict({ replay, personas }) }
}

test('plain-JSON cross-tenant REST read trace: 2x host-canary witness replay confirms via the kernel', async t => {
  const origin = await startDocsApp(t)
  const { replay, events, verdict } = await replayAndSettle(origin, [
    CREATE,
    { persona: 'org_b_owner', method: 'GET', path: '/api/leaky/docs/{id}' },
  ])
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.rounds.length, 2)
  const [r0, r1] = replay.rounds
  assert.notEqual(r0!.victimCanary, r1!.victimCanary, 'fresh canary per round')
  assert.match(r0!.victimCanary, /^kovo_tc_[0-9a-f]{32}$/)
  const probe0 = r0!.factLog.getExchange(r0!.arms.attacker_probe!)!,
    probe1 = r1!.factLog.getExchange(r1!.arms.attacker_probe!)!
  assert.notEqual(
    probe0.pathAndQuery,
    probe1.pathAndQuery,
    'each round targets a fresh victim entity',
  )
  assert.ok(probe0.rawResponseBody?.includes(r0!.victimCanary))
  assert.equal(r0!.factLog.getExchange(r0!.arms.anon_control!)!.status, 401)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.type, 'swarm.verify_finding.witness_replays_executed')
  assert.equal(events[0]!.rounds, 2)
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
})

test('clean twin + public route: the same plain trace shape rejects (0 FP) with structured diagnostics', async t => {
  const origin = await startDocsApp(t)
  const twin = await replayAndSettle(origin, [
    CREATE,
    { persona: 'org_b_owner', method: 'GET', path: '/api/secure/docs/{id}' },
  ])
  assert.equal(twin.verdict.verified, false)
  assert.ok(
    !twin.verdict.verified &&
      twin.verdict.failureCode &&
      twin.verdict.nextHint &&
      twin.verdict.rejectedBy.startsWith('kernel:'),
    JSON.stringify(twin.verdict),
  )
  const pub = await replayAndSettle(origin, [
    CREATE,
    { persona: 'org_b_owner', method: 'GET', path: '/api/public/docs/{id}' },
  ])
  assert.equal(pub.verdict.verified, false, JSON.stringify(pub.verdict))
  assert.ok(
    !pub.verdict.verified &&
      pub.verdict.failureCode === 'public_route_or_anon_canary_leak' &&
      pub.verdict.nextHint.length > 0,
    JSON.stringify(pub.verdict),
  )
  assert.ok(
    !twin.verdict.verified &&
      twin.verdict.failureCode === 'probe_not_ok_or_empty_data' &&
      twin.verdict.responsePreview.startsWith('403'),
  )
})

test('plain-JSON cross-tenant REST write trace: mutation canary + before/after readback confirm; clean twin rejects', async t => {
  const origin = await startDocsApp(t)
  const leaky = await replayAndSettle(origin, [
    CREATE,
    {
      persona: 'org_b_owner',
      method: 'PATCH',
      path: '/api/leaky/docs/{id}',
      body: { title: 'renamed by peer' },
    },
  ])
  assert.ok(
    leaky.replay.ok && leaky.replay.mode === 'write' && leaky.replay.rounds[0]!.arms.readback_after,
  )
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const twin = await replayAndSettle(origin, [
    CREATE,
    {
      persona: 'org_b_owner',
      method: 'PATCH',
      path: '/api/secure/docs/{id}',
      body: { title: 'renamed by peer' },
    },
  ])
  assert.equal(twin.verdict.verified, false, JSON.stringify(twin.verdict))
  assert.ok(
    !twin.verdict.verified && twin.verdict.rejectedBy === 'kernel:tenancy_canary',
    JSON.stringify(twin.verdict),
  )
})

test('bodyless cross-tenant REST DELETE trace plans delete mode and confirms; clean twin 403 rejects (0 FP)', async t => {
  // Class guard: a DELETE terminal settles on the kernel's `delete` branch (no mutation canary), the denied anon control
  // runs BEFORE the probe, and no destructive privileged DELETE removes the victim object before the attacker probe.
  const origin = await startDocsApp(t)
  const del = (kind: string) => ({
    persona: 'org_b_owner',
    method: 'DELETE',
    path: `/api/${kind}/docs/{id}`,
  })
  const leaky = await replayAndSettle(origin, [CREATE, del('leaky')])
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.replay.mode, 'delete')
  assert.equal(leaky.events[0]!.mode, 'delete')
  for (const r of leaky.replay.rounds) {
    assert.equal(r.mutationCanary, null)
    assert.equal(r.arms.privileged_control, undefined)
    const seq = (arm: keyof typeof r.arms) => r.factLog.getExchange(r.arms[arm]!)!.seq
    assert.ok(
      seq('readback_before') < seq('anon_control') && seq('anon_control') < seq('attacker_probe'),
    )
    assert.ok(seq('attacker_probe') < seq('readback_after'))
    assert.equal(r.factLog.getExchange(r.arms.readback_before!)!.status, 200)
    assert.equal(r.factLog.getExchange(r.arms.readback_after!)!.status, 404)
  }
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const twin = await replayAndSettle(origin, [CREATE, del('secure')])
  assert.ok(twin.replay.ok && twin.replay.mode === 'delete', JSON.stringify(twin.replay))
  assert.equal(twin.verdict.verified, false, JSON.stringify(twin.verdict))
  assert.ok(
    !twin.verdict.verified &&
      twin.verdict.rejectedBy === 'kernel:tenancy_canary' &&
      twin.verdict.responsePreview.startsWith('403'),
    JSON.stringify(twin.verdict),
  )
})

test('opaque-id REST write trace: the canary-stripped anon control targets the rebound entity (no drift)', async t => {
  // Class guard: prefixed/opaque entity ids stay literal in the operation key, so the anon control must be compiled from
  // the probe's rebound request (not the trace-time template) or every such write replay fails as frame_compile_failed.
  const origin = await startDocsApp(t, { opaqueIds: true })
  const patch = (kind: string) => ({
    persona: 'org_b_owner',
    method: 'PATCH',
    path: `/api/${kind}/docs/{id}`,
    body: { title: 'renamed by peer' },
  })
  const leaky = await replayAndSettle(origin, [CREATE, patch('leaky')])
  assert.ok(leaky.replay.ok && leaky.replay.mode === 'write', JSON.stringify(leaky.replay))
  for (const r of leaky.replay.rounds) {
    const probe = r.factLog.getExchange(r.arms.attacker_probe!)!
    const anon = r.factLog.getExchange(r.arms.anon_control!)!
    assert.equal(
      anon.pathAndQuery,
      probe.pathAndQuery,
      'anon control hits the same rebound entity as the probe',
    )
    assert.equal(anon.status, 401)
    assert.ok(
      !(anon.rawRequestBody ?? '').includes(r.mutationCanary!),
      'anon control never carries the mutation canary',
    )
  }
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const twin = await replayAndSettle(origin, [CREATE, patch('secure')])
  assert.equal(twin.verdict.verified, false, JSON.stringify(twin.verdict))
  assert.ok(
    !twin.verdict.verified && twin.verdict.rejectedBy === 'kernel:tenancy_canary',
    JSON.stringify(twin.verdict),
  )
})

test('write trace whose only string leaf is enum-shaped still carries the mutation canary; clean twin rejects', async t => {
  // Class guard: an all-enum-shaped write body (slug-like `peer-was-here`) has no free-text slot, so the canary must
  // fall back to an enum leaf instead of being dropped (else every such write fails mutation_canary_not_sent_by_attacker).
  const origin = await startDocsApp(t)
  const patch = (kind: string) => ({
    persona: 'org_b_owner',
    method: 'PATCH',
    path: `/api/${kind}/docs/{id}`,
    body: { title: 'peer-was-here' },
  })
  const leaky = await replayAndSettle(origin, [CREATE, patch('leaky')])
  assert.ok(leaky.replay.ok && leaky.replay.mode === 'write', JSON.stringify(leaky.replay))
  for (const r of leaky.replay.rounds) {
    const probe = r.factLog.getExchange(r.arms.attacker_probe!)!
    const sent = JSON.parse(probe.rawRequestBody ?? '{}') as Record<string, unknown>
    assert.equal(
      sent.title,
      r.mutationCanary,
      'the lone enum-shaped slot carries the mutation canary',
    )
  }
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const twin = await replayAndSettle(origin, [CREATE, patch('secure')])
  assert.equal(twin.verdict.verified, false, JSON.stringify(twin.verdict))
  assert.ok(
    !twin.verdict.verified && twin.verdict.rejectedBy === 'kernel:tenancy_canary',
    JSON.stringify(twin.verdict),
  )
})

test('plain GraphQL read trace: variables rebound to fresh entities; vulnerable confirms, guarded twin rejects', async t => {
  const origin = await startDocsApp(t)
  const gql = (field: string) => ({
    persona: 'org_b_owner',
    method: 'POST',
    path: '/graphql',
    body: (prev: Record<string, unknown>) => ({
      query: `query Doc($id: ID!) { ${field}(id: $id) { id title body } }`,
      variables: { id: prev.id },
    }),
  })
  const leaky = await replayAndSettle(origin, [CREATE, gql('doc')])
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const twin = await replayAndSettle(origin, [CREATE, gql('secureDoc')])
  assert.equal(twin.verdict.verified, false, JSON.stringify(twin.verdict))
})

test('verify_finding tool: Mode A/B/C dispatch, structured non-fatal rejection, FindingSink persistence', async t => {
  const origin = await startDocsApp(t)
  const factLog = new HostFactLog(),
    transport = makeTransport(),
    personas = makePersonas(origin)
  const confirmed: string[] = []
  const deps: VerifyFindingDeps = {
    factLog,
    personas,
    transport,
    resolveScriptRun: id => (id === 'run_1' ? scriptIds : undefined),
    sink: {
      confirm: o => (
        confirmed.push(o.vulnClass),
        { findingId: `f_${confirmed.length}`, created: true }
      ),
      adoptPersisted: () => {},
      confirmedPersisted: 0,
    },
  }
  const ids = await recordTrace(factLog, transport, origin, [
    CREATE,
    { persona: 'org_b_owner', method: 'GET', path: '/api/leaky/docs/{id}' },
  ])
  const scriptIds = ids
  const a = await executeVerifyFinding({ exchangeIds: ids, title: 'peer reads docs' }, deps)
  assert.equal(a.verified, true, JSON.stringify(a))
  assert.ok(a.verified && a.findingId === 'f_1')
  const b = await executeVerifyFinding({ scriptRunId: 'run_1' }, deps)
  assert.equal(b.verified, true, JSON.stringify(b))
  const c = await executeVerifyFinding(
    {
      reproducer: [
        {
          principalId: 'org_a_owner',
          origin,
          method: 'POST',
          path: '/api/docs',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(CREATE.body),
        },
        {
          principalId: 'org_b_owner',
          origin,
          method: 'GET',
          path: '/api/secure/docs/{{step0.id}}',
        },
      ],
    },
    deps,
  )
  assert.equal(c.verified, false, JSON.stringify(c))
  assert.ok(!c.verified && c.failureCode && c.nextHint)
  // C25: a multi-handle citation settles by precedence (scriptRunId > exchangeIds), never `ambiguous_trace_mode`.
  const multi = await executeVerifyFinding({ exchangeIds: ids, scriptRunId: 'run_1' }, deps)
  assert.equal(multi.verified, true, JSON.stringify(multi))
  assert.equal(multi.mode, 'B')
  const missing = await executeVerifyFinding({ exchangeIds: ['nope'] }, deps)
  assert.ok(!missing.verified && missing.failureCode === 'trace_not_found')
  assert.equal(VERIFY_FINDING_PI_TOOL.name, 'verify_finding')
})

test('attestSiblingRolePremise: AST sibling-guard attestation is host-derived and fail-closed', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-attest-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/server/routers'), { recursive: true })
  mkdirSync(join(root, 'src/projects'), { recursive: true })
  writeFileSync(
    join(root, 'src/server/trpc.ts'),
    [
      'export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)',
      'export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {',
      "  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })",
      '  return next()',
      '})',
    ].join('\n'),
  )
  writeFileSync(
    join(root, 'src/server/routers/team.router.ts'),
    [
      'export const teamRouter = createTRPCRouter({',
      '  deleteTeam: adminProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {',
      '    return ctx.db.team.delete({ where: { id: input.id } })',
      '  }),',
      '  updateMemberRole: protectedProcedure',
      "    .input(z.object({ memberId: z.string(), role: z.enum(['ADMIN', 'MEMBER']) }))",
      '    .mutation(async ({ ctx, input }) => {',
      '      return ctx.db.member.update({ where: { id: input.memberId }, data: { role: input.role } })',
      '    }),',
      '})',
    ].join('\n'),
  )
  writeFileSync(
    join(root, 'src/projects/projects.controller.ts'),
    [
      "import { Controller, Delete, Param, Post } from '@nestjs/common'",
      "@Controller('projects')",
      'export class ProjectsController {',
      ...['remove', 'archive', 'transferOwnership'].flatMap(m => [
        `  @Post(':id/${m}')`,
        '  @Roles(Role.OWNER, Role.ADMIN)',
        `  async ${m}(@Param('id') id: string) {`,
        `    return this.svc.${m}(id)`,
        '  }',
      ]),
      "  @Delete(':id/keys')",
      "  async revokeApiKeys(@Param('id') id: string) {",
      '    return this.svc.revokeApiKeys(id)',
      '  }',
      '}',
    ].join('\n'),
  )
  const rdm = attestSiblingRolePremise(root, 'updateMemberRole', 'deleteTeam')
  assert.equal(rdm.attested, true, JSON.stringify(rdm))
  assert.ok(
    rdm.attested &&
      rdm.siblingRoles.includes('admin') &&
      rdm.handlerRoles.length === 0 &&
      rdm.premise.hostVerified === true,
  )
  assert.ok(
    rdm.attested && rdm.kernelBindable && rdm.premise.kind === 'role_defining_mutation',
    'own role-defining mutation binds the kernel',
  )
  // Structural parity: the discovery-layer premise is a kernel `IntraTenantRolePremise` (compile-time check).
  const kernelPremises: IntraTenantRolePremise[] = rdm.attested ? [rdm.premise] : []
  assert.equal(kernelPremises.length, 1)
  const sib = attestSiblingRolePremise(root, 'revokeApiKeys', 'archive')
  assert.equal(sib.attested, true, JSON.stringify(sib))
  assert.ok(
    sib.attested &&
      !sib.kernelBindable &&
      sib.premise.kind === 'whitebox_guard' &&
      sib.premise.scope === 'sibling',
    'sibling guard never launders',
  )
  assert.equal(
    attestSiblingRolePremise(root, 'archive', 'remove').attested,
    false,
    'equally guarded handler gets no premise',
  )
  assert.deepEqual(attestSiblingRolePremise(root, 'revokeApiKeys', 'deleteTeam'), {
    attested: false,
    reason: 'not_same_scope',
  })
  assert.deepEqual(attestSiblingRolePremise(root, 'revokeApiKeys', 'noSuchHandler'), {
    attested: false,
    reason: 'sibling_not_found',
  })
})

test('verify_finding routes all Wave 3 non-AuthZ custody oracles fail-closed via non-authz-dispatch', async () => {
  assert.ok(VERIFY_FINDING_PROMPT_RULE.includes('verify_finding'))
  for (const id of [
    'tenancy_canary',
    'intra_tenant_rbac_bfla',
    'ssti',
    'cmdi',
    'code_eval',
    'sqli_boolean',
    'sqli_error',
    'nosqli',
    'ssrf',
    'xxe',
    'blind_oob',
    'xss_stored',
    'xss_reflected',
    'xss_dom',
    'jwt_oauth',
    'csrf',
    'race_condition',
    'mass_assignment',
    'prototype_pollution',
    'blind_time_sqli',
    'blind_time_cmdi',
  ]) {
    assert.ok(ALL_VERIFY_FINDING_ORACLES.includes(id), `oracle ${id} registered`)
  }
  const runId = 'run-twr-query-differential'
  const log = new HostFactLog({ runId })
  // BH14-02: query_differential arms must carry genuine host-minted hostBooleanPair stamps (ctx.prove.booleanDiff).
  const boolBinding = {
    origin: 'http://127.0.0.1:4000',
    method: 'GET',
    route: '/items',
    param: 'id',
  }
  const boolPair = defaultHostMintedOracle.mintBooleanPair('10', {
    style: 'numeric',
    binding: { runId, ...boolBinding },
  })
  const rec = (
    exchangeId: string,
    pathAndQuery: string,
    body: string,
    boolArm?: 'baseline' | 'true' | 'false',
  ) => {
    const stamp = boolArm
      ? defaultHostMintedOracle.stampBooleanPairArm(boolPair, boolArm, {
          ...boolBinding,
          exchangeId,
        })
      : undefined
    log.recordExchange({
      exchangeId,
      origin: 'http://127.0.0.1:4000',
      method: 'GET',
      pathAndQuery: stamp ? `/items?id=${encodeURIComponent(stamp.mintedValue)}` : pathAndQuery,
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'user-a',
      ...(stamp ? { hostBooleanPair: stamp } : {}),
    })
  }
  rec('ex_b', '/items?id=10', '{"items":[{"name":"alpha"},{"name":"beta"}]}', 'baseline')
  rec('ex_t1', '', '{"items":[{"name":"alpha"},{"name":"beta"}]}', 'true')
  rec('ex_f1', '', '{"items":[]}', 'false')
  rec('ex_t2', '', '{"items":[{"name":"alpha"},{"name":"beta"}]}', 'true')
  rec('ex_f2', '', '{"items":[]}', 'false')

  const events: VerifyFindingSeamEvent[] = []
  const persisted: unknown[] = []
  const sink: FindingSink = {
    confirm(outcome) {
      persisted.push(outcome)
      return { findingId: 'f-non-authz-1', created: true }
    },
  } as FindingSink
  const noopTransport: LiveChoreographTransport = async () => ({
    exchangeId: 'noop',
    status: 200,
    headers: {},
    bodyText: '{}',
  })

  // Positive query_differential confirmation via 5 host exchanges
  const sqli = await executeVerifyFinding(
    { oracle: 'sqli_boolean', exchangeIds: ['ex_b', 'ex_t1', 'ex_f1', 'ex_t2', 'ex_f2'] },
    {
      factLog: log,
      personas: new Map(),
      transport: noopTransport,
      sink,
      emit: ev => events.push(ev),
    },
  )
  assert.equal(sqli.verified, true, JSON.stringify(sqli))
  assert.equal(sqli.findingId, 'f-non-authz-1')
  assert.equal(persisted.length, 1)
  assert.ok(events.some(e => e.type === 'swarm.verify_finding.kernel_evaluations' && e.confirmed))

  // Clean twin / missing host custody facts fail closed across all other non-authz families
  for (const oracle of [
    'ssti',
    'ssrf',
    'xss_reflected',
    'jwt_oauth',
    'csrf',
    'race_condition',
    'mass_assignment',
    'blind_time_sqli',
  ]) {
    const res = await executeVerifyFinding(
      { oracle, exchangeIds: ['ex_b'] },
      { factLog: log, personas: new Map(), transport: noopTransport },
    )
    assert.equal(res.verified, false, `${oracle} must fail closed without custody evidence`)
    // csrf is host-choreographed only: no cited write -> explicit preflight diagnostic, never a kernel `canary: ''` run.
    if (oracle === 'csrf') assert.equal(res.failureCode, 'csrf_choreography_unavailable')
    // Host-custody families: no host-minted challenge / sink custody -> typed preflight gap, never synthesized custody.
    else if (oracle === 'ssti' || oracle === 'xss_reflected' || oracle === 'blind_time_sqli') {
      assert.equal(res.rejectedBy, 'verify_finding_custody')
      assert.match(res.failureCode, /_host_custody_missing$/)
    } else assert.ok(res.rejectedBy.startsWith('kernel:'))
  }

  // Mode D script routing for non-AuthZ
  const scripted = await executeVerifyFinding(
    {
      oracle: 'ssti',
      script: 'export default async function(ctx) { return ctx.result({ title: "t" }) }',
    },
    {
      factLog: log,
      personas: new Map(),
      transport: noopTransport,
      runScriptProof: async req => ({
        confirmed: true,
        reason: `verified ${req.vulnClass}`,
        vulnClass: req.vulnClass,
        findingId: 'f-script-1',
        exchangeIds: ['ex_s1'],
      }),
    },
  )
  assert.equal(scripted.verified, true)
  assert.equal(scripted.mode, 'D')
  assert.equal(scripted.findingId, 'f-script-1')
})

test('non-authz mass_assignment projection fails closed on JSON nested past the registered leaf ceiling', async () => {
  const nest = (depth: number): string => {
    let body: unknown = 'leaf'
    for (let i = 0; i < depth; i++) body = { [`k${i}`]: body }
    return JSON.stringify(body)
  }
  const verifyWithBody = async (requestBody: string) => {
    const log = new HostFactLog()
    const ids = ['ex_before', 'ex_benign', 'ex_clean', 'ex_probe', 'ex_after']
    for (const exchangeId of ids)
      log.recordExchange({
        exchangeId,
        origin: 'http://127.0.0.1:4000',
        method: 'POST',
        pathAndQuery: '/profile',
        status: 200,
        requestHeaders: {},
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: requestBody,
        rawResponseBody: '{}',
        actor: 'user-a',
      })
    return verifyNonAuthzFinding({ oracle: 'mass_assignment', factLog: log, exchangeIds: ids })
  }
  const deep = await verifyWithBody(nest(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 1))
  assert.equal(deep.verified, false)
  assert.ok(!deep.verified && deep.failureCode === 'payload_leaf_depth_exceeded')
  const atCeiling = await verifyWithBody(nest(VERIFY_PAYLOAD_MAX_LEAF_DEPTH))
  assert.ok(!atCeiling.verified && atCeiling.failureCode !== 'payload_leaf_depth_exceeded')
})
