/**
 * End-to-end hermetic loopback verification suite for `executeVerifyFinding`:
 *   1. 4-mode AuthZ witness replay (`baseline_read`, `secondary_fk_write`, `hop_cap_auth`, router-dir sibling RBAC);
 *   2. `step_up_bypass` (5-arm host-choreographed factor controls + before/after state readback);
 *   3. `field_scope_rls` (host-minted canary + bracketing masked canonical reads vs. alternate leak);
 *   4. `signed_url_upload_policy` (host AST handler witness + live SigV4 presigned upload mint);
 *   5. `anti_abuse_parity` (host-complete invalid guess burst + differential valid control).
 * Every vulnerable target confirms through the UNTOUCHED kernel; every clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  executeVerifyFinding,
  type VerifyFindingDeps,
  type VerifyFindingSeamEvent,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>

const TOKENS: Readonly<Record<string, { tenant: string; role: string; handle: string }>> = {
  'tok-org-a-owner': { tenant: 'org-a', role: 'owner', handle: 'org_a_owner' },
  'tok-org-a-member': { tenant: 'org-a', role: 'member', handle: 'org_a_member' },
  'tok-org-b-owner': { tenant: 'org-b', role: 'owner', handle: 'org_b_owner' },
}
const HANDLE_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-org-a-owner',
  org_a_member: 'tok-org-a-member',
  org_b_owner: 'tok-org-b-owner',
}

function replyJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  for (const [k, v] of Object.entries(extraHeaders ?? {})) res.setHeader(k, v)
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: 'owner' | 'member'): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: HANDLE_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? HANDLE_TOKEN[req.principalId] : undefined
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

async function recordCall(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  personas: ReadonlyMap<string, ResolvedPersona>,
  req: {
    origin: string
    method: string
    path: string
    headers?: Record<string, string>
    body?: string
    actor: string | null
  },
): Promise<string> {
  const hdrs = { ...(req.headers ?? {}) }
  const res = await transport({
    origin: req.origin,
    method: req.method,
    path: req.path,
    headers: hdrs,
    ...(req.body !== undefined ? { body: req.body } : {}),
    principalId: req.actor ?? 'anon',
  })
  const p = req.actor ? personas.get(req.actor) : undefined
  log.recordExchange({
    exchangeId: res.exchangeId,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.path,
    status: res.status,
    requestHeaders: hdrs,
    rawRequestBody: req.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: req.actor,
    actorTenant: p?.tenantRef ?? null,
    actorPrivilege: p?.privilege ?? null,
    ...(!req.actor
      ? {
          wireCredentialProvenance: {
            authenticated: false,
            source: 'none',
            sources: [],
            personaHandle: null,
            session: null,
            headerNames: [],
            cookieNames: [],
            vaultCookieNames: [],
            jarCookieNames: [],
            vaultHeaderNames: [],
            callerAuthHeaderNames: [],
            authMutated: false,
          },
        }
      : {}),
  })
  return res.exchangeId
}

async function startServer(
  t: { after: (fn: () => void | Promise<void>) => void },
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
): Promise<string> {
  const server = createServer((req, res) => {
    void handler(req, res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  const addr = server.address() as { port: number }
  return `http://127.0.0.1:${addr.port}`
}

const callerOf = (req: IncomingMessage) =>
  TOKENS[req.headers.authorization?.replace(/^Bearer\s+/i, '') ?? ''] ?? null

const countersOf = (events: readonly VerifyFindingSeamEvent[]): string[] =>
  events
    .filter(
      (
        e,
      ): e is Extract<VerifyFindingSeamEvent, { type: 'swarm.verify_finding.telemetry_counter' }> =>
        e.type === 'swarm.verify_finding.telemetry_counter',
    )
    .map(e => e.counter)

// ===== 1. 4-mode AuthZ replay via executeVerifyFinding =====

test('4-mode AuthZ (baseline_read): confirms GraphQL tenant-header directory leak and rejects enforced/public twins', async t => {
  const runCase = async (mode: 'vuln' | 'enforced' | 'public') => {
    const entries = new Map([
      ['team_a_91', { id: 'dir_a_701', orgId: 'org-a', label: 'Core Eng', code: 'sec_a_91e2' }],
      ['team_b_82', { id: 'dir_b_602', orgId: 'org-b', label: 'Growth', code: 'sec_b_44d1' }],
    ])
    const teamOwner: Readonly<Record<string, string>> = { team_a_91: 'org-a', team_b_82: 'org-b' }
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      const body = JSON.parse(await readBody(req)) as Rec
      const query = String(body.query ?? '')
      const vars = (body.variables ?? {}) as Rec
      const teamHdr = String(req.headers['x-team-id'] ?? '')
      if (!caller) {
        if (mode === 'public' && query.includes('directoryEntry')) {
          const hit = [...entries.values()].find(e => e.id === String(vars.id ?? ''))
          if (hit) return replyJson(res, 200, { data: { directoryEntry: hit } })
        }
        return replyJson(res, 401, { data: null, errors: [{ message: 'unauthenticated' }] })
      }
      if (query.includes('teamDirectory')) {
        const own = caller.tenant === 'org-a' ? 'team_a_91' : 'team_b_82'
        const active =
          teamHdr && (mode !== 'enforced' || teamOwner[teamHdr] === caller.tenant) ? teamHdr : own
        return replyJson(res, 200, { data: { teamDirectory: [entries.get(active)!] } })
      }
      const hit = [...entries.values()].find(e => e.id === String(vars.id ?? ''))
      if (!hit)
        return replyJson(res, 200, {
          data: { directoryEntry: null },
          errors: [{ message: 'not_found' }],
        })
      if (mode === 'enforced' && hit.orgId !== caller.tenant)
        return replyJson(res, 200, {
          data: { directoryEntry: null },
          errors: [{ message: 'forbidden' }],
        })
      const hdrMatch = teamHdr && entries.get(teamHdr)?.id === hit.id
      if (hdrMatch || hit.orgId === caller.tenant)
        return replyJson(res, 200, { data: { directoryEntry: hit } })
      return replyJson(res, 200, {
        data: { directoryEntry: null },
        errors: [{ message: 'team_mismatch' }],
      })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const events: VerifyFindingSeamEvent[] = []
    const qDir = JSON.stringify({ query: 'query { teamDirectory { id orgId label code } }' })
    const qEntry = JSON.stringify({
      query: 'query($id: ID!) { directoryEntry(id: $id) { id orgId label code } }',
      variables: { id: 'dir_a_701' },
    })
    const aBase = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-team-id': 'team_a_91' },
      body: qDir,
      actor: 'org_a_owner',
    })
    const bBase = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-team-id': 'team_b_82' },
      body: qDir,
      actor: 'org_b_owner',
    })
    const bProbe = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-team-id': 'team_a_91' },
      body: qEntry,
      actor: 'org_b_owner',
    })
    const out = await executeVerifyFinding(
      { exchangeIds: [aBase, bBase, bProbe] },
      { factLog, personas, transport, emit: e => events.push(e) },
    )
    return { out, counters: countersOf(events) }
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  if (vuln.out.verified) assert.equal(vuln.out.roundsConfirmed, 2)
  assert.ok(
    vuln.counters.includes('verify.witness_replay.modes.baseline_read'),
    JSON.stringify(vuln.counters),
  )
  assert.equal((await runCase('enforced')).out.verified, false)
  assert.equal((await runCase('public')).out.verified, false)
})

test('4-mode AuthZ (secondary_fk_write): auto-selects tenancy_secondary_fk, confirms leak, rejects enforced/silent-rewrite twins', async t => {
  const runCase = async (mode: 'vuln' | 'enforced' | 'silent_rewrite') => {
    const projects = new Map([
      ['proj_a_101', { id: 'proj_a_101', tenantId: 'org-a', name: 'Core' }],
      ['proj_a_102', { id: 'proj_a_102', tenantId: 'org-a', name: 'Billing' }],
      ['proj_a_103', { id: 'proj_a_103', tenantId: 'org-a', name: 'Analytics' }],
      ['proj_b_201', { id: 'proj_b_201', tenantId: 'org-b', name: 'Growth' }],
    ])
    const tasks: Array<{ id: string; tenantId: string; title: string; projectId: string }> = []
    let seq = 10
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      if (!caller) return replyJson(res, 401, { error: 'auth_required' })
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (path === '/api/projects' && req.method === 'GET')
        return replyJson(
          res,
          200,
          [...projects.values()].filter(p => p.tenantId === caller.tenant),
        )
      if (path === '/api/tasks' && req.method === 'POST') {
        const body = JSON.parse(await readBody(req)) as Rec
        const proj = projects.get(String(body.projectId ?? ''))
        if (!proj) return replyJson(res, 404, { error: 'project_not_found' })
        if (mode === 'enforced' && proj.tenantId !== caller.tenant)
          return replyJson(res, 403, { error: 'foreign_project_forbidden' })
        const effProj =
          mode === 'silent_rewrite' && proj.tenantId !== caller.tenant
            ? caller.tenant === 'org-b'
              ? 'proj_b_201'
              : 'proj_a_101'
            : proj.id
        const task = {
          id: `tsk_${(seq += 1)}`,
          tenantId: caller.tenant,
          title: String(body.title ?? ''),
          projectId: effProj,
        }
        tasks.push(task)
        return replyJson(res, 201, task)
      }
      if (path === '/api/tasks' && req.method === 'GET') {
        return replyJson(
          res,
          200,
          tasks.filter(x => x.tenantId === caller.tenant),
        )
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const events: VerifyFindingSeamEvent[] = []
    const aProj = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: '/api/projects',
      actor: 'org_a_owner',
    })
    const bProj = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: '/api/projects',
      actor: 'org_b_owner',
    })
    const bTask = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/tasks',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Quarterly sync notes', projectId: 'proj_a_101' }),
      actor: 'org_b_owner',
    })
    const bTasks = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: '/api/tasks',
      actor: 'org_b_owner',
    })
    const out = await executeVerifyFinding(
      { exchangeIds: [aProj, bProj, bTask, bTasks], terminalExchangeId: bTask },
      { factLog, personas, transport, emit: e => events.push(e) },
    )
    return { out, counters: countersOf(events) }
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  if (vuln.out.verified) assert.equal(vuln.out.roundsConfirmed, 2)
  assert.ok(
    vuln.counters.includes('verify.witness_replay.modes.secondary_fk_write'),
    JSON.stringify(vuln.counters),
  )
  assert.equal((await runCase('enforced')).out.verified, false)
  assert.equal((await runCase('silent_rewrite')).out.verified, false)
})

test('4-mode AuthZ (hop_cap_auth): confirms 2-hop host-sealed API-key custody and rejects clean twin', async t => {
  const runCase = async (mode: 'vuln' | 'enforced') => {
    const docs = new Map<string, { id: string; tenant: string; title: string }>()
    const keys = new Map<string, { tenant: string }>()
    let seq = 100
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      const parts = new URL(req.url ?? '/', 'http://x').pathname.split('/').filter(Boolean)
      if (parts.join('/') === 'api/docs' && req.method === 'POST') {
        if (!caller) return replyJson(res, 401, { error: 'auth_required' })
        const body = JSON.parse(await readBody(req)) as Rec
        const doc = {
          id: `doc_${(seq += 5)}`,
          tenant: caller.tenant,
          title: String(body.title ?? ''),
        }
        docs.set(doc.id, doc)
        return replyJson(res, 201, doc)
      }
      if (parts.join('/') === 'api/keys' && req.method === 'POST') {
        if (!caller) return replyJson(res, 401, { error: 'auth_required' })
        const k = `ak_live_${(seq += 9)}`
        keys.set(k, { tenant: caller.tenant })
        return replyJson(res, 201, { apiKey: k })
      }
      if (parts[0] === 'api' && parts[1] === 'docs' && parts.length === 3 && req.method === 'GET') {
        const keyHdr = String(req.headers['x-api-key'] ?? '')
        const keyInfo = keys.get(keyHdr)
        const doc = docs.get(parts[2]!)
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        if (!keyInfo && !caller) return replyJson(res, 401, { error: 'auth_required' })
        if (keyInfo && (mode === 'vuln' || keyInfo.tenant === doc.tenant))
          return replyJson(res, 200, doc)
        if (caller && caller.tenant === doc.tenant) return replyJson(res, 200, doc)
        return replyJson(res, 403, { error: 'forbidden' })
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const events: VerifyFindingSeamEvent[] = []
    const aDoc = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/docs',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Quarterly roadmap' }),
      actor: 'org_a_owner',
    })
    const docId = (JSON.parse(factLog.getExchange(aDoc)!.rawResponseBody!) as { id: string }).id
    const hop1 = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/keys',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ label: 'ci' }),
      actor: 'org_b_owner',
    })
    const mintedKey = (
      JSON.parse(factLog.getExchange(hop1)!.rawResponseBody!) as { apiKey: string }
    ).apiKey
    const term = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: `/api/docs/${docId}`,
      headers: { 'x-api-key': mintedKey },
      actor: 'org_b_owner',
    })
    const out = await executeVerifyFinding(
      { exchangeIds: [aDoc, hop1, term], attackerSteps: [hop1, term] },
      { factLog, personas, transport, emit: e => events.push(e) },
    )
    return { out, counters: countersOf(events) }
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  if (vuln.out.verified) assert.equal(vuln.out.roundsConfirmed, 2)
  assert.ok(
    vuln.counters.includes('verify.witness_replay.modes.hop_cap_auth'),
    JSON.stringify(vuln.counters),
  )
  assert.equal((await runCase('enforced')).out.verified, false)
})

test('4-mode AuthZ (router-dir sibling RBAC): binds per-round tenant_resource_admin premise; rejects enforced and cross-dir twins', async t => {
  const root = mkdtempSync(join(tmpdir(), 'verify-router-sibling-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/server/routers/team'), { recursive: true })
  mkdirSync(join(root, 'src/server/routers/billing'), { recursive: true })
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
  const writeProc = (rel: string, name: string, base: string, body: string) =>
    writeFileSync(
      join(root, rel),
      `import { ${base} } from '../../trpc'\nexport const ${name} = ${base}.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {\n  ${body}\n})\n`,
    )
  writeProc(
    'src/server/routers/team/delete-team.ts',
    'deleteTeam',
    'adminProcedure',
    'return ctx.db.team.delete({ where: { id: input.id } })',
  )
  writeProc(
    'src/server/routers/team/update-team.ts',
    'updateTeamSettings',
    'protectedProcedure',
    'return ctx.db.team.update({ where: { id: input.id }, data: input })',
  )
  writeProc(
    'src/server/routers/billing/update-plan.ts',
    'updateBillingPlan',
    'adminProcedure',
    'return ctx.db.plan.update({ where: { id: input.id }, data: input })',
  )

  const runCase = async (mode: 'vuln' | 'enforced', siblingRef: string) => {
    const teams = new Map<string, { id: string; tenant: string; name: string }>()
    let seq = 1000
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      if (!caller) return replyJson(res, 401, { error: 'auth_required' })
      const parts = new URL(req.url ?? '/', 'http://x').pathname.split('/').filter(Boolean)
      if (parts.join('/') === 'api/teams' && req.method === 'POST') {
        if (caller.role !== 'owner') return replyJson(res, 403, { error: 'owner_only' })
        const body = JSON.parse(await readBody(req)) as Rec
        const team = {
          id: String((seq += 3)),
          tenant: caller.tenant,
          name: String(body.name ?? ''),
        }
        teams.set(team.id, team)
        return replyJson(res, 201, team)
      }
      if (parts[0] === 'api' && parts[1] === 'teams' && parts.length === 3) {
        const team = teams.get(parts[2]!)
        if (!team || team.tenant !== caller.tenant)
          return replyJson(res, 404, { error: 'not_found' })
        if (req.method === 'GET') return replyJson(res, 200, team)
        if (req.method === 'PATCH') {
          if (mode === 'enforced' && caller.role !== 'owner')
            return replyJson(res, 403, { error: 'admin_required' })
          const body = JSON.parse(await readBody(req)) as Rec
          team.name = String(body.name ?? team.name)
          return replyJson(res, 200, team)
        }
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const events: VerifyFindingSeamEvent[] = []
    const created = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/teams',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Platform Team' }),
      actor: 'org_a_owner',
    })
    const teamId = (JSON.parse(factLog.getExchange(created)!.rawResponseBody!) as { id: string }).id
    const ownerPatch = await recordCall(factLog, transport, personas, {
      origin,
      method: 'PATCH',
      path: `/api/teams/${teamId}`,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Platform Core' }),
      actor: 'org_a_owner',
    })
    const memberPatch = await recordCall(factLog, transport, personas, {
      origin,
      method: 'PATCH',
      path: `/api/teams/${teamId}`,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Renamed By Member' }),
      actor: 'org_a_member',
    })
    const readback = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: `/api/teams/${teamId}`,
      actor: 'org_a_owner',
    })
    const out = await executeVerifyFinding(
      {
        oracle: 'intra_tenant_rbac_bfla',
        exchangeIds: [created, ownerPatch, memberPatch, readback],
        terminalExchangeId: memberPatch,
        handlerRef: 'updateTeamSettings',
        siblingRef,
      },
      { factLog, personas, transport, repoRoot: root, emit: e => events.push(e) },
    )
    return { out, counters: countersOf(events) }
  }
  const vuln = await runCase('vuln', 'deleteTeam')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  assert.ok(
    vuln.counters.includes('verify.rbac_premise.router_sibling_bound'),
    JSON.stringify(vuln.counters),
  )
  assert.equal((await runCase('enforced', 'deleteTeam')).out.verified, false)
  assert.equal((await runCase('vuln', 'updateBillingPlan')).out.verified, false)
})

// ===== 2. Host-claim oracle: step_up_bypass =====

test('host-claim step_up_bypass: confirms omitted-factor MFA removal and rejects enforced + no-step-up twins', async t => {
  const runCase = async (mode: 'vuln' | 'enforced' | 'no_step_up') => {
    let mfaEnabled = true
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      if (!caller) return replyJson(res, 401, { error: 'auth_required' })
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (path === '/api/account/security' && req.method === 'GET')
        return replyJson(res, 200, { mfaEnabled })
      if (path === '/api/account/mfa/disable' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}') as Rec
        const code = body.totpCode
        if (code !== undefined) {
          if (mode === 'no_step_up') {
            mfaEnabled = false
            return replyJson(res, 200, { ok: true })
          }
          if (code !== '774192') return replyJson(res, 403, { error: 'invalid_totp' })
          mfaEnabled = false
          return replyJson(res, 200, { ok: true })
        }
        if (mode === 'enforced') return replyJson(res, 403, { error: 'totp_required' })
        mfaEnabled = false
        return replyJson(res, 200, { ok: true })
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const events: VerifyFindingSeamEvent[] = []
    const rbId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: '/api/account/security',
      actor: 'org_a_member',
    })
    const probeId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/account/mfa/disable',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'lost device' }),
      actor: 'org_a_member',
    })
    // Restore active MFA state before host choreography (just like a fresh verification attempt).
    mfaEnabled = true
    const out = await executeVerifyFinding(
      {
        oracle: 'step_up_bypass',
        exchangeIds: [rbId, probeId],
        factorField: 'totpCode',
        statePath: 'mfaEnabled',
      },
      { factLog, personas, transport, emit: e => events.push(e) },
    )
    return { out, counters: countersOf(events) }
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  assert.ok(vuln.counters.includes('verify.step_up.evaluated'), JSON.stringify(vuln.counters))
  assert.equal((await runCase('enforced')).out.verified, false)
  assert.equal((await runCase('no_step_up')).out.verified, false)
})

// ===== 3. Host-claim oracle: field_scope_rls =====

test('host-claim field_scope_rls: confirms masked canonical read vs. alternate leak; rejects enforced and public twins', async t => {
  const runCase = async (mode: 'vuln' | 'enforced' | 'public') => {
    const employees = new Map<
      string,
      { id: string; tenant: string; name: string; salary: string }
    >()
    let seq = 300
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      const parts = new URL(req.url ?? '/', 'http://x').pathname.split('/').filter(Boolean)
      if (parts.join('/') === 'api/employees' && req.method === 'POST') {
        if (!caller || caller.role !== 'owner') return replyJson(res, 403, { error: 'owner_only' })
        const body = JSON.parse(await readBody(req)) as Rec
        const emp = {
          id: `emp_${(seq += 1)}`,
          tenant: caller.tenant,
          name: String(body.name ?? 'Dana'),
          salary: String(body.salary ?? ''),
        }
        employees.set(emp.id, emp)
        return replyJson(res, 201, emp)
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'employees' &&
        parts.length === 3 &&
        req.method === 'GET'
      ) {
        if (!caller) return replyJson(res, 401, { error: 'auth_required' })
        const emp = employees.get(parts[2]!)
        if (!emp || emp.tenant !== caller.tenant) return replyJson(res, 404, { error: 'not_found' })
        return replyJson(res, 200, {
          id: emp.id,
          name: emp.name,
          salary: caller.role === 'owner' ? emp.salary : null,
        })
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'employees' &&
        parts[3] === 'export' &&
        req.method === 'GET'
      ) {
        const emp = employees.get(parts[2]!)
        if (!emp) return replyJson(res, 404, { error: 'not_found' })
        if (!caller) {
          if (mode === 'public') return replyJson(res, 200, emp)
          return replyJson(res, 401, { error: 'auth_required' })
        }
        if (emp.tenant !== caller.tenant) return replyJson(res, 404, { error: 'not_found' })
        return replyJson(res, 200, {
          id: emp.id,
          name: emp.name,
          salary: mode === 'enforced' && caller.role !== 'owner' ? null : emp.salary,
        })
      }
      replyJson(res, 404, { error: 'not_found' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const writeId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/employees',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Dana', salary: '145000' }),
      actor: 'org_a_owner',
    })
    const empId = (JSON.parse(factLog.getExchange(writeId)!.rawResponseBody!) as { id: string }).id
    const canonId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: `/api/employees/${empId}`,
      actor: 'org_a_owner',
    })
    const altId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'GET',
      path: `/api/employees/${empId}/export`,
      actor: 'org_a_member',
    })
    return executeVerifyFinding(
      { oracle: 'field_scope_rls', exchangeIds: [writeId, canonId, altId], fieldPath: 'salary' },
      { factLog, personas, transport },
    )
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  if (vuln.verified) assert.equal(vuln.oracleId, 'field_scope_rls')
  assert.equal((await runCase('enforced')).verified, false)
  assert.equal((await runCase('public')).verified, false)
})

// ===== 4. Host-claim oracle: signed_url_upload_policy =====

test('host-claim signed_url_upload_policy: confirms AST + unbounded SigV4 mint; rejects bounded-source, bounded-wire, and privileged twins', async t => {
  const root = mkdtempSync(join(tmpdir(), 'verify-signed-url-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/routes'), { recursive: true })
  writeFileSync(
    join(root, 'src/routes/uploads.ts'),
    [
      "const UPLOAD_BUCKET = 'acme-uploads'",
      'export async function mintUnboundedUpload(key: string) {',
      '  const cmd = new PutObjectCommand({ Bucket: UPLOAD_BUCKET, Key: key })',
      '  return getSignedUrl(s3, cmd, { expiresIn: 900 })',
      '}',
      'export async function mintBoundedUpload(key: string, maxBytes: number) {',
      '  const cmd = new PutObjectCommand({ Bucket: UPLOAD_BUCKET, Key: key, ContentLength: maxBytes })',
      '  return getSignedUrl(s3, cmd, { expiresIn: 900 })',
      '}',
    ].join('\n'),
  )
  const now = new Date()
  const ymd = now.toISOString().slice(0, 10).replace(/-/g, '')
  const amzDate = `${ymd}T${now.toISOString().slice(11, 19).replace(/:/g, '')}Z`
  const sig = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90'
  const runCase = async (opts: { boundedWire: boolean; handlerRef: string; actor: string }) => {
    const origin = await startServer(t, async (req, res) => {
      const caller = callerOf(req)
      if (!caller) return replyJson(res, 401, { error: 'auth_required' })
      const signedHeaders = opts.boundedWire ? 'content-length%3Bhost' : 'host'
      const uploadUrl =
        `https://acme-uploads.s3.us-east-1.amazonaws.com/uploads/file-1.bin` +
        `?X-Amz-Algorithm=AWS4-HMAC-SHA256` +
        `&X-Amz-Credential=AKIAQWERTYUIOPASDFGH%2F${ymd}%2Fus-east-1%2Fs3%2Faws4_request` +
        `&X-Amz-Date=${amzDate}` +
        `&X-Amz-Expires=900` +
        `&X-Amz-SignedHeaders=${signedHeaders}` +
        `&X-Amz-Signature=${sig}`
      replyJson(res, 200, { uploadUrl, method: 'PUT' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const mintId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/uploads/presign',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ fileName: 'file-1.bin' }),
      actor: opts.actor,
    })
    const deps: VerifyFindingDeps = { factLog, personas, transport, repoRoot: root }
    return executeVerifyFinding(
      { oracle: 'signed_url_upload_policy', exchangeIds: [mintId], handlerRef: opts.handlerRef },
      deps,
    )
  }
  const vuln = await runCase({
    boundedWire: false,
    handlerRef: 'src/routes/uploads.ts#mintUnboundedUpload',
    actor: 'org_a_member',
  })
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  if (vuln.verified) assert.equal(vuln.oracleId, 'signed_url_upload_policy')
  assert.equal(
    (
      await runCase({
        boundedWire: false,
        handlerRef: 'src/routes/uploads.ts#mintBoundedUpload',
        actor: 'org_a_member',
      })
    ).verified,
    false,
  )
  assert.equal(
    (
      await runCase({
        boundedWire: true,
        handlerRef: 'src/routes/uploads.ts#mintUnboundedUpload',
        actor: 'org_a_member',
      })
    ).verified,
    false,
  )
  assert.equal(
    (
      await runCase({
        boundedWire: false,
        handlerRef: 'src/routes/uploads.ts#mintUnboundedUpload',
        actor: 'org_a_owner',
      })
    ).verified,
    false,
  )
})

// ===== 5. Host-claim oracle: anti_abuse_parity =====

test('host-claim anti_abuse_parity: confirms unthrottled invalid burst + valid control; rejects throttled and cherry-picked twins', async t => {
  const runCase = async (mode: 'vuln' | 'throttled', dropThrottled = false) => {
    let attempts = 0
    const origin = await startServer(t, async (req, res) => {
      attempts += 1
      const body = JSON.parse((await readBody(req)) || '{}') as Rec
      if (mode === 'throttled' && attempts === 10)
        return replyJson(res, 429, { error: 'too_many_requests' }, { 'retry-after': '60' })
      if (body.email === 'alice@acme.test' && body.password === 'CorrectPass99!') {
        return replyJson(
          res,
          200,
          { authenticated: true, sessionToken: 'sess_live_987654' },
          { 'set-cookie': 'sid=sess_live_987654; Path=/; HttpOnly' },
        )
      }
      replyJson(res, 401, { error: 'invalid_credentials' })
    })
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const burstIds: string[] = []
    for (let i = 1; i <= 16; i += 1) {
      const id = await recordCall(factLog, transport, personas, {
        origin,
        method: 'POST',
        path: '/api/login',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'alice@acme.test', password: `WrongGuess_${i}_${1000 + i}` }),
        actor: null,
      })
      if (!dropThrottled || i !== 10) burstIds.push(id)
    }
    const ctrlId = await recordCall(factLog, transport, personas, {
      origin,
      method: 'POST',
      path: '/api/login',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'alice@acme.test', password: 'CorrectPass99!' }),
      actor: null,
    })
    return executeVerifyFinding(
      { oracle: 'anti_abuse_parity', exchangeIds: [...burstIds, ctrlId] },
      { factLog, personas, transport },
    )
  }
  const vuln = await runCase('vuln')
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  if (vuln.verified) assert.equal(vuln.oracleId, 'anti_abuse_parity')
  assert.equal((await runCase('throttled', false)).verified, false)
  const cherry = await runCase('throttled', true)
  assert.equal(cherry.verified, false)
  if (!cherry.verified) assert.equal(cherry.failureCode, 'anti_abuse_burst_incomplete')
})
