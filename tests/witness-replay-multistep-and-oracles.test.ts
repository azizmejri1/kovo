/**
 * Witness replay multi-step chains + full kernel oracle dispatch through `verify_finding` (hermetic loopback).
 *
 * Every vulnerable trace confirms through the UNTOUCHED confirmation kernel and the SAME trace shape against an
 * enforced clean twin rejects (0 FP):
 *   - 2-step delegated capability chain (`attackerSteps` + auto / declared `seals` -> `cap:hop_<k>` facts);
 *   - cross-path mutation + victim readback on a different path template (enum slot kept, free-text slot patched);
 *   - `allowHeaderNames` forwards an attested tenant-context header as a rebindable slot;
 *   - competing fresh setup slots fail `entity_slot_ambiguous` unless `entitySlot` pins one;
 *   - protocol-state `jwt_oauth` / `mass_assignment` arms reach `evaluateJwtOauthBypass` /
 *     `evaluateAuthorityTwinMassAssign`; `flow_canary`, `tenancy_secondary_fk`, `identity_binding` dispatch.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
  executeVerifyFinding,
  VERIFY_FINDING_PI_TOOL,
  type VerifyFindingArgs,
  type VerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  MAX_ATTACKER_HOPS,
  MAX_TRACE_EXCHANGES,
  replayTraceWithHostCanaries,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { jsonLeaves, MAX_JSON_LEAVES } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { buildMinimalTenancyReplaySpec } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, string>> = { 'tok-a-1111': 'org-a', 'tok-b-2222': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}
const STATUSES: ReadonlySet<string> = new Set(['active', 'archived'])

type Rec = Record<string, unknown>
interface Doc {
  id: string
  tenant: string
  title: string
  body: string
  status: string
  teamId?: string
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Unverified compact-token claims (the vulnerable twin trusts them without a signature check). */
function unverifiedSubject(bearer: string): string | null {
  const parts = bearer.split('.')
  if (parts.length !== 3) return null
  try {
    const claims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as Rec
    return typeof claims.sub === 'string' ? claims.sub : null
  } catch {
    return null
  }
}

/** Multi-tenant workspace app; `enforce` = the clean twin (tenant / membership / field allowlist checks). */
async function startApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  const docs = new Map<string, Doc>()
  const teams = new Map<string, { id: string; tenant: string; name: string }>()
  const tickets = new Map<string, string>()
  const profiles = new Map<string, Rec>()
  let nextDoc = 5000,
    nextTeam = 3000,
    nextTicket = 0,
    folderSeq = 1001,
    folderDocSeq = 1000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://x')
      const parts = url.pathname.split('/').filter(Boolean)
      const route = parts.join('/')
      const bearer = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const tenant = TOKENS[bearer] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      const owns = (d: { tenant: string }) => !enforce || d.tenant === tenant
      if (route === 'api/account' && method === 'GET') {
        const sub = tenant ? `user@${tenant}` : enforce ? null : unverifiedSubject(bearer)
        if (!sub) return reply(res, 401, { error: 'invalid_credential' })
        return reply(res, 200, { account: { sub, plan: 'team', seats: 5 } })
      }
      if (!tenant) return reply(res, 401, { error: 'auth_required' })
      if (route === 'api/profile') {
        const p = profiles.get(tenant) ?? { displayName: 'Owner', role: 'member' }
        profiles.set(tenant, p)
        if (method === 'PATCH') {
          if (typeof body.displayName === 'string') p.displayName = body.displayName
          if (!enforce && typeof body.role === 'string') p.role = body.role
        }
        return reply(res, 200, { ...p })
      }
      if (route === 'api/docs' && method === 'POST') {
        const doc: Doc = {
          id: String((nextDoc += 7)),
          tenant,
          title: String(body.title ?? ''),
          body: String(body.body ?? ''),
          status: 'active',
        }
        docs.set(doc.id, doc)
        return reply(res, 201, doc)
      }
      if (route === 'api/docs/get' && method === 'GET') {
        const doc = docs.get(url.searchParams.get('id') ?? '')
        if (!doc) return reply(res, 404, { error: 'not_found' })
        return owns(doc) ? reply(res, 200, doc) : reply(res, 403, { error: 'forbidden' })
      }
      if (route === 'api/docs/update' && method === 'POST') {
        const doc = docs.get(String(body.id ?? ''))
        if (!doc) return reply(res, 404, { error: 'not_found' })
        if (!owns(doc)) return reply(res, 403, { error: 'forbidden' })
        if (!STATUSES.has(String(body.status))) return reply(res, 400, { error: 'invalid_status' })
        doc.title = String(body.title ?? doc.title)
        doc.status = String(body.status)
        return reply(res, 200, doc)
      }
      // Delegated capability: an export ticket issued for a doc, redeemed by any signed-in caller.
      if (
        parts[0] === 'api' &&
        parts[1] === 'docs' &&
        parts[3] === 'export-ticket' &&
        method === 'GET'
      ) {
        const doc = docs.get(parts[2]!)
        if (!doc) return reply(res, 404, { error: 'not_found' })
        if (!owns(doc)) return reply(res, 403, { error: 'forbidden' })
        const ticket = `xt_${(nextTicket += 1)}_${Math.random().toString(36).slice(2, 12)}`
        tickets.set(ticket, doc.id)
        return reply(res, 201, { ticket, docId: doc.id })
      }
      if (parts[0] === 'api' && parts[1] === 'exports' && parts.length === 3 && method === 'GET') {
        const doc = docs.get(tickets.get(parts[2]!) ?? '')
        return doc ? reply(res, 200, doc) : reply(res, 404, { error: 'not_found' })
      }
      if (route === 'api/teams' && method === 'POST') {
        const team = { id: String((nextTeam += 11)), tenant, name: String(body.name ?? '') }
        teams.set(team.id, team)
        return reply(res, 201, team)
      }
      if (route === 'api/team-docs') {
        const team = teams.get(String(req.headers['x-team-id'] ?? ''))
        if (!team) return reply(res, 404, { error: 'team_not_found' })
        if (!owns(team)) return reply(res, 403, { error: 'not_a_member' })
        if (method === 'POST') {
          const doc: Doc = {
            id: String((nextDoc += 7)),
            tenant: team.tenant,
            teamId: team.id,
            title: String(body.title ?? ''),
            body: String(body.body ?? ''),
            status: 'active',
          }
          docs.set(doc.id, doc)
          return reply(res, 201, doc)
        }
        return reply(res, 405, { error: 'method_not_allowed' })
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'team-docs' &&
        parts.length === 3 &&
        method === 'GET'
      ) {
        const team = teams.get(String(req.headers['x-team-id'] ?? ''))
        const doc = docs.get(parts[2]!)
        if (!team || !doc || doc.teamId !== team.id) return reply(res, 404, { error: 'not_found' })
        return owns(team) ? reply(res, 200, doc) : reply(res, 403, { error: 'not_a_member' })
      }
      // Independent per-table sequences: a folder id and a doc id can collide in one recording.
      if (route === 'api/folders' && method === 'POST') {
        const folderId = String((folderSeq += 1))
        teams.set(`f${folderId}`, { id: folderId, tenant, name: String(body.name ?? '') })
        return reply(res, 201, { folderId, name: body.name })
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'folders' &&
        parts[3] === 'docs' &&
        method === 'POST'
      ) {
        const docId = String((folderDocSeq += 2))
        const doc: Doc = {
          id: docId,
          tenant,
          title: String(body.title ?? ''),
          body: '',
          status: 'active',
        }
        docs.set(`fd${docId}`, doc)
        return reply(res, 201, { id: docId, folderId: parts[2], title: doc.title })
      }
      if (parts[0] === 'api' && parts[1] === 'folder-docs' && parts.length === 3) {
        const doc = docs.get(`fd${parts[2]}`)
        if (!doc) return reply(res, 404, { error: 'not_found' })
        return owns(doc) ? reply(res, 200, doc) : reply(res, 403, { error: 'forbidden' })
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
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

/** Broker stand-in: injects the persona bearer; `retarget` replays the recorded frames against another twin. */
function makeTransport(retarget?: string): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${retarget ?? req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${retarget ? 'twin_' : ''}${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Step {
  readonly persona: string | null
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: (prev: readonly Rec[]) => unknown
  readonly headers?: (prev: readonly Rec[]) => Record<string, string>
}

/** Record the investigator's plain working trace (as `http_send` would) into the session fact log. */
async function recordTrace(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
): Promise<string[]> {
  const transport = makeTransport()
  const ids: string[] = [],
    prev: Rec[] = []
  for (const s of steps) {
    const path = s.path(prev)
    const raw = s.body?.(prev)
    const body = raw === undefined ? undefined : JSON.stringify(raw)
    const headers: Record<string, string> = {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(s.headers?.(prev) ?? {}),
    }
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona ?? 'anon',
    })
    const id = `src_${ids.length}_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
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
    ids.push(id)
    try {
      prev.push(JSON.parse(res.bodyText ?? '{}') as Rec)
    } catch {
      prev.push({})
    }
  }
  return ids
}

/** Recording sink: every confirm the verify path persists (witness kernel or non-authz custody). */
function recordingSink(into: ConfirmedOutcome[]): FindingSink {
  return {
    confirm: outcome => {
      into.push(outcome)
      return { findingId: `f_${into.length}`, created: true }
    },
    adoptPersisted: () => {},
    get confirmedPersisted() {
      return into.length
    },
  }
}

/** The kernel oracle id a persisted confirm was recorded under (witness payload `oracleId` / custody `oracle`). */
function persistedOracleIds(outcomes: readonly ConfirmedOutcome[]): string[] {
  return outcomes.map(o => {
    const payload = o.artifact.payload as Rec
    return String(payload.oracleId ?? payload.oracle)
  })
}

function depsFor(
  origin: string,
  log: HostFactLog,
  retarget?: string,
  persisted?: ConfirmedOutcome[],
): VerifyFindingDeps {
  return {
    factLog: log,
    personas: makePersonas(origin),
    transport: makeTransport(retarget),
    // R3-05: host-verified readOnly premise on the restricted profile field (mass_assignment premise gate).
    restrictedFieldPremises: readOnlyPremises('PATCH', '/api/profile', ['role']),
    ...(persisted ? { sink: recordingSink(persisted) } : {}),
  }
}

async function verifyOn(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  args: (ids: readonly string[]) => Omit<VerifyFindingArgs, 'exchangeIds'> & {
    exchangeIds?: string[]
  },
  /** Collects the confirms persisted by the vulnerable (first) run only. */
  persisted?: ConfirmedOutcome[],
) {
  const leakyOrigin = await startApp(t, false)
  const twinOrigin = await startApp(t, true)
  const out = []
  for (const [origin, retarget] of [
    [leakyOrigin, undefined],
    [twinOrigin, undefined],
    [leakyOrigin, twinOrigin],
  ] as const) {
    const log = new HostFactLog()
    const ids = await recordTrace(log, origin, steps)
    const a = args(ids)
    out.push(
      await executeVerifyFinding(
        { exchangeIds: [...ids], ...a } as VerifyFindingArgs,
        depsFor(origin, log, retarget, out.length === 0 ? persisted : undefined),
      ),
    )
  }
  // [vulnerable, clean twin recorded, vulnerable recording replayed against the clean twin]
  return out as [(typeof out)[0], (typeof out)[0], (typeof out)[0]]
}

const CREATE: Step = {
  persona: 'org_a_owner',
  method: 'POST',
  path: () => '/api/docs',
  body: () => ({ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }),
}

test('2-step delegated capability chain: hop re-issues a sealed capability; clean twin rejects (0 FP)', async t => {
  const steps: Step[] = [
    CREATE,
    {
      persona: 'org_b_owner',
      method: 'GET',
      path: p => `/api/docs/${String(p[0]!.id)}/export-ticket`,
    },
    { persona: 'org_b_owner', method: 'GET', path: p => `/api/exports/${String(p[1]!.ticket)}` },
  ]
  const [leaky, twin, crossTwin] = await verifyOn(t, steps, ids => ({
    attackerSteps: [ids[1]!, ids[2]!],
  }))
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.equal(crossTwin.verified, false, JSON.stringify(crossTwin))
  assert.ok(
    !crossTwin.verified && crossTwin.failureCode === 'capability_unbound',
    JSON.stringify(crossTwin),
  )
  // Declared seal: the hop's `$.token` is sealed per round and bound into the terminal as a consumed capability.
  const origin = await startApp(t, false)
  const log = new HostFactLog()
  const ids = await recordTrace(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    attackerSteps: [ids[1]!, ids[2]!],
    seals: [{ exchangeId: ids[1]!, jsonPath: '$.ticket' }],
    personas: makePersonas(origin),
    transport: makeTransport(),
  })
  assert.ok(replay.ok, JSON.stringify(replay))
  const [r0, r1] = replay.rounds
  assert.deepEqual(r0!.capabilities, ['cap:hop_1:/ticket'])
  const hop0 = r0!.factLog.getExchange(r0!.hops[0]!)!
  const probe0 = r0!.factLog.getExchange(r0!.arms.attacker_probe!)!
  const probe1 = r1!.factLog.getExchange(r1!.arms.attacker_probe!)!
  assert.deepEqual(hop0.emittedCapabilities, ['cap:hop_1:/ticket'])
  assert.deepEqual(probe0.consumedCapabilities, ['cap:hop_1:/ticket'])
  assert.notEqual(probe0.pathAndQuery, probe1.pathAndQuery, 'fresh capability per round')
  assert.ok(probe0.rawResponseBody?.includes(r0!.victimCanary))
})

test('cross-path mutation + victim readback on another template: enum slot kept, clean twin rejects', async t => {
  const steps: Step[] = [
    CREATE,
    { persona: 'org_a_owner', method: 'GET', path: p => `/api/docs/get?id=${String(p[0]!.id)}` },
    {
      persona: 'org_b_owner',
      method: 'POST',
      path: () => '/api/docs/update',
      body: p => ({ id: p[0]!.id, title: 'Renamed by peer', status: 'active' }),
    },
  ]
  const [leaky, twin, crossTwin] = await verifyOn(t, steps, () => ({}))
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.equal(crossTwin.verified, false, JSON.stringify(crossTwin))
  const origin = await startApp(t, false)
  const log = new HostFactLog()
  const ids = await recordTrace(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    personas: makePersonas(origin),
    transport: makeTransport(),
  })
  assert.ok(replay.ok && replay.mode === 'write', JSON.stringify(replay))
  const r0 = replay.rounds[0]!
  const probe = JSON.parse(r0.factLog.getExchange(r0.arms.attacker_probe!)!.rawRequestBody!) as Rec
  assert.equal(probe.status, 'active', 'enum-shaped slot keeps its recorded value')
  assert.equal(probe.title, r0.mutationCanary, 'the free-text slot carries the mutation canary')
  const after = r0.factLog.getExchange(r0.arms.readback_after!)!
  assert.match(
    after.pathAndQuery,
    /^\/api\/docs\/get\?id=/,
    'readback stays on its own path template',
  )
})

test('allowHeaderNames forwards the attested tenant-context header as a rebindable slot', async t => {
  const team = (p: readonly Rec[]) => ({ 'x-team-id': String(p[0]!.id) })
  const steps: Step[] = [
    {
      persona: 'org_a_owner',
      method: 'POST',
      path: () => '/api/teams',
      body: () => ({ name: 'Finance planning team' }),
    },
    {
      persona: 'org_a_owner',
      method: 'POST',
      path: () => '/api/team-docs',
      headers: team,
      body: () => ({ title: 'Budget review', body: 'Headcount plan for next year' }),
    },
    {
      persona: 'org_b_owner',
      method: 'GET',
      path: p => `/api/team-docs/${String(p[1]!.id)}`,
      headers: team,
    },
  ]
  const [leaky, twin, crossTwin] = await verifyOn(t, steps, () => ({
    allowHeaderNames: ['X-Team-Id'],
  }))
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.equal(crossTwin.verified, false, JSON.stringify(crossTwin))
  const origin = await startApp(t, false)
  const log = new HostFactLog()
  const ids = await recordTrace(log, origin, steps)
  const recorded = log.getExchange(ids[2]!)!.requestHeaders['x-team-id']
  const headerOf = async (allowHeaderNames?: string[]) => {
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: ids,
      personas: makePersonas(origin),
      transport: makeTransport(),
      rounds: 1,
      ...(allowHeaderNames ? { allowHeaderNames } : {}),
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    const r = replay.rounds[0]!
    const freshTeam = JSON.parse(r.factLog.orderedExchanges()[0]!.rawResponseBody!).id
    return {
      probe: r.factLog.getExchange(r.arms.attacker_probe!)!.requestHeaders['x-team-id'],
      freshTeam,
    }
  }
  const forwarded = await headerOf(['x-team-id'])
  assert.equal(forwarded.probe, forwarded.freshTeam, 'probe targets the fresh victim team')
  assert.equal((await headerOf()).probe, recorded, 'without attestation the header stays verbatim')
  assert.equal(
    (await headerOf(['authorization'])).probe,
    recorded,
    'credential headers never attest',
  )
})

test('competing fresh setup slots fail entity_slot_ambiguous unless entitySlot pins the victim entity', async t => {
  const origin = await startApp(t, false)
  const log = new HostFactLog()
  const ids = await recordTrace(log, origin, [
    {
      persona: 'org_a_owner',
      method: 'POST',
      path: () => '/api/folders',
      body: () => ({ name: 'Board' }),
    },
    {
      persona: 'org_a_owner',
      method: 'POST',
      path: p => `/api/folders/${String(p[0]!.folderId)}/docs`,
      body: () => ({ title: 'Merger memo draft' }),
    },
    { persona: 'org_b_owner', method: 'GET', path: p => `/api/folder-docs/${String(p[1]!.id)}` },
  ])
  const recorded = log.orderedExchanges()
  assert.equal(
    JSON.parse(recorded[0]!.rawResponseBody!).folderId,
    JSON.parse(recorded[1]!.rawResponseBody!).id,
    'fixture: the recording collides two per-table ids',
  )
  const base = { sourceLog: log, exchangeIds: ids, personas: makePersonas(origin) }
  const ambiguous = await replayTraceWithHostCanaries({ ...base, transport: makeTransport() })
  assert.ok(
    !ambiguous.ok && ambiguous.failureCode === 'entity_slot_ambiguous',
    JSON.stringify(ambiguous),
  )
  assert.ok(
    !ambiguous.ok && ambiguous.detail.includes('/folderId') && ambiguous.detail.includes('/id'),
    JSON.stringify(ambiguous),
  )
  const verdict = await executeVerifyFinding(
    { exchangeIds: ids, entitySlot: '$.id' },
    depsFor(origin, log),
  )
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
  const unpinned = await executeVerifyFinding({ exchangeIds: ids }, depsFor(origin, log))
  assert.ok(
    !unpinned.verified && unpinned.failureCode === 'entity_slot_ambiguous' && unpinned.nextHint,
  )
})

function compactToken(claims: Rec): string {
  const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg(claims)}.${Buffer.from('unsigned').toString('base64url')}`
}

test('jwt_oauth dispatches to evaluateJwtOauthBypass end-to-end; clean twin rejects (0 FP)', async t => {
  const steps: Step[] = [
    { persona: 'org_a_owner', method: 'GET', path: () => '/api/account' },
    {
      persona: null,
      method: 'GET',
      path: () => '/api/account',
      headers: () => ({ authorization: 'Bearer expired-session-0000' }),
    },
    {
      persona: null,
      method: 'GET',
      path: () => '/api/account',
      headers: () => ({ authorization: `Bearer ${compactToken({ sub: 'user@org-a' })}` }),
    },
  ]
  const persisted: ConfirmedOutcome[] = []
  const [leaky, twin] = await verifyOn(t, steps, () => ({ oracle: 'jwt_oauth' }), persisted)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.ok(leaky.verified && leaky.oracleId === 'jwt_oauth_bypass')
  assert.deepEqual(persistedOracleIds(persisted), ['jwt_oauth_bypass'])
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(!twin.verified && twin.rejectedBy === 'kernel:jwt_oauth_bypass', JSON.stringify(twin))
})

test('mass_assignment dispatches to evaluateAuthorityTwinMassAssign end-to-end; clean twin rejects (0 FP)', async t => {
  const read: Step = { persona: 'org_a_owner', method: 'GET', path: () => '/api/profile' }
  const patch = (body: Rec): Step => ({
    persona: 'org_a_owner',
    method: 'PATCH',
    path: () => '/api/profile',
    body: () => body,
  })
  const steps = [read, patch({ displayName: 'Dana Reyes' }), read, patch({ role: 'admin' }), read]
  const persisted: ConfirmedOutcome[] = []
  const [leaky, twin] = await verifyOn(t, steps, () => ({ oracle: 'mass_assignment' }), persisted)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.ok(leaky.verified && leaky.oracleId === 'authority_twin_mass_assign')
  assert.deepEqual(persistedOracleIds(persisted), ['authority_twin_mass_assign'])
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(
    !twin.verified && twin.failureCode.endsWith('restricted_not_persisted'),
    JSON.stringify(twin),
  )
})

test('flow_canary, tenancy_secondary_fk and identity_binding dispatch through the witness kernel path', async t => {
  for (const id of ['tenancy_secondary_fk', 'flow_canary', 'identity_binding'])
    assert.ok(
      ALL_VERIFY_FINDING_ORACLES.includes(id) && VERIFY_FINDING_PI_TOOL.description.includes(id),
    )
  const read: Step = {
    persona: 'org_b_owner',
    method: 'GET',
    path: p => `/api/docs/get?id=${String(p[0]!.id)}`,
  }
  const persisted: ConfirmedOutcome[] = []
  const [leaky, twin] = await verifyOn(
    t,
    [CREATE, read],
    () => ({ oracle: 'flow_canary' }),
    persisted,
  )
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.ok(leaky.verified && leaky.oracleId === 'flow_canary')
  // The witness-kernel persist path records the ACTUAL oracle on the artifact AND the replay spec (never tenancy_canary).
  assert.deepEqual(persistedOracleIds(persisted), ['flow_canary'])
  const spec = persisted[0]!.replaySpec
  assert.ok(spec && typeof spec !== 'function' && spec.kind === 'http_chain')
  assert.match(spec.severityRationale, /oracle flow_canary:/)
  assert.doesNotMatch(
    `${spec.title} ${spec.severityRationale} ${spec.recheckInstructions}`,
    /tenancy_canary/,
  )
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(!twin.verified && twin.rejectedBy === 'kernel:flow_canary', JSON.stringify(twin))
  const update: Step = {
    persona: 'org_b_owner',
    method: 'POST',
    path: () => '/api/docs/update',
    body: p => ({ id: p[0]!.id, title: 'Renamed by peer', status: 'active' }),
  }
  const [, fkTwin] = await verifyOn(t, [CREATE, update], () => ({ oracle: 'tenancy_secondary_fk' }))
  assert.equal(fkTwin.verified, false, JSON.stringify(fkTwin))
  assert.ok(
    !fkTwin.verified && fkTwin.rejectedBy === 'kernel:tenancy_canary',
    JSON.stringify(fkTwin),
  )
  const bind: Step = {
    persona: 'org_b_owner',
    method: 'GET',
    path: p => `/api/docs/${String(p[0]!.id)}/export-ticket`,
  }
  const self: Step = {
    persona: 'org_b_owner',
    method: 'GET',
    path: p => `/api/exports/${String(p[1]!.ticket)}`,
  }
  const [, idTwin] = await verifyOn(t, [CREATE, bind, self], ids => ({
    oracle: 'identity_binding',
    attackerSteps: [ids[1]!, ids[2]!],
  }))
  assert.equal(idTwin.verified, false, JSON.stringify(idTwin))
})

test('persisted witness replay specs record the exact confirming oracle id (no tenancy_canary relabel)', () => {
  const oracles = [
    'tenancy_canary',
    'intra_tenant_rbac_bfla',
    'tenancy_secondary_fk',
    'flow_canary',
    'identity_binding',
    'authority_twin_mass_assign',
    'jwt_oauth_bypass',
    'field_scope_rls',
  ]
  const cwes = new Map<string, string>()
  for (const oracle of oracles) {
    const spec = buildMinimalTenancyReplaySpec({
      origin: 'http://127.0.0.1:4000',
      method: 'GET',
      pathAndQuery: '/api/docs/1',
      persona: 'org_b_owner',
      oracle,
      reason: 'host kernel confirmed',
    })
    assert.match(spec.severityRationale, new RegExp(`oracle ${oracle}:`))
    assert.match(spec.recheckInstructions, new RegExp(`differential ${oracle} verification`))
    assert.match(spec.steps[1]!.description, new RegExp(`Authenticated ${oracle} probe`))
    if (oracle !== 'tenancy_canary')
      assert.doesNotMatch(
        `${spec.severityRationale} ${spec.recheckInstructions} ${spec.steps[1]!.description}`,
        /tenancy_canary/,
        oracle,
      )
    cwes.set(oracle, spec.cwe)
  }
  assert.equal(cwes.get('tenancy_canary'), 'CWE-639')
  assert.equal(cwes.get('intra_tenant_rbac_bfla'), 'CWE-862')
  assert.equal(cwes.get('authority_twin_mass_assign'), 'CWE-915')
  assert.equal(cwes.get('jwt_oauth_bypass'), 'CWE-287')
})

test('over-cap attackerSteps / cited exchanges fail explicitly instead of silently truncating the chain', async () => {
  const transport = makeTransport()
  const hops = Array.from({ length: MAX_ATTACKER_HOPS + 1 }, (_, i) => `ex-hop-${i}`)
  const tooManyHops = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: ['ex-setup'],
    attackerSteps: hops,
    personas: new Map(),
    transport,
  })
  assert.ok(
    !tooManyHops.ok && tooManyHops.failureCode === 'attacker_steps_limit_exceeded',
    JSON.stringify(tooManyHops),
  )
  const cited = Array.from({ length: MAX_TRACE_EXCHANGES + 1 }, (_, i) => `ex-${i}`)
  const tooManyExchanges = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: cited,
    attackerSteps: hops.slice(0, MAX_ATTACKER_HOPS),
    personas: new Map(),
    transport,
  })
  assert.ok(
    !tooManyExchanges.ok && tooManyExchanges.failureCode === 'trace_exchange_limit_exceeded',
    JSON.stringify(tooManyExchanges),
  )
  // Duplicated ids are de-duplicated before the cap: exactly MAX_TRACE_EXCHANGES unique ids is not over-cap.
  const atCap = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: [...cited.slice(0, MAX_TRACE_EXCHANGES), cited[0]!],
    personas: new Map(),
    transport,
  })
  assert.ok(!atCap.ok && atCap.failureCode === 'trace_not_found', JSON.stringify(atCap))
})

test('JSON leaf walk reports truncation; an over-ceiling recorded setup fails closed (never drops ids silently)', async () => {
  const items = (n: number): string =>
    JSON.stringify({ items: Array.from({ length: n }, (_, i) => ({ id: `doc_${i}` })) })
  const atCap = jsonLeaves(items(MAX_JSON_LEAVES))
  assert.equal(atCap.truncated, false)
  assert.equal(atCap.leaves.get(`/items/${MAX_JSON_LEAVES - 1}/id`), `doc_${MAX_JSON_LEAVES - 1}`)
  const over = jsonLeaves(items(MAX_JSON_LEAVES + 1))
  assert.equal(over.truncated, true)
  assert.equal(over.leaves.size, MAX_JSON_LEAVES)
  let deep: unknown = { id: 'deep' }
  for (let i = 0; i < VERIFY_PAYLOAD_MAX_LEAF_DEPTH; i++) deep = { n: deep }
  assert.equal(jsonLeaves(JSON.stringify(deep)).truncated, true)
  assert.equal(jsonLeaves(JSON.stringify({ a: {}, b: [] })).truncated, false)

  const origin = 'http://127.0.0.1:1'
  const log = new HostFactLog()
  const record = (id: string, actor: string, method: string, path: string, res: string): void => {
    log.recordExchange({
      exchangeId: id,
      origin,
      method,
      pathAndQuery: path,
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: method === 'GET' ? null : JSON.stringify({ title: 'Q3 board notes' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: res,
      actor,
    })
  }
  record('ex-setup', 'org_a_owner', 'POST', '/api/docs', items(MAX_JSON_LEAVES + 1))
  record('ex-probe', 'org_b_owner', 'GET', `/api/docs/doc_${MAX_JSON_LEAVES}`, '{"id":"x"}')
  const res = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ['ex-setup', 'ex-probe'],
    personas: makePersonas(origin),
    transport: makeTransport(),
  })
  assert.ok(!res.ok && res.failureCode === 'response_leaf_limit_exceeded', JSON.stringify(res))
})

// ---------------------------------------------------------------------------------------------------------------
// Live Core-3 / Grafana reject classes: setup-free RBAC create, victim-setup back-resolution, GraphQL nested-variable
// seeding + cross-query readback, and never-empty `reason` + `nextHint` on every witness rejection.
// ---------------------------------------------------------------------------------------------------------------

const WS_TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-wa-admin': { tenant: 'org-a', role: 'admin' },
  'tok-wa-member': { tenant: 'org-a', role: 'member' },
  'tok-wb-owner': { tenant: 'org-b', role: 'owner' },
}
const WS_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-wa-admin',
  org_a_member: 'tok-wa-member',
  org_b_owner: 'tok-wb-owner',
}

/** Workspace app: admin-only webhook creation, tenant notes, GraphQL `/metadata` views. `enforce` = clean twin. */
async function startWorkspaceApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  const hooks: Array<{ id: string; tenant: string; url: string; description: string }> = []
  const notes = new Map<string, { id: string; tenant: string; title: string; text: string }>()
  const views = new Map<string, { id: string; tenant: string; name: string; kind: string }>()
  let seq = 7000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const actor = WS_TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (!actor) return reply(res, 401, { error: 'auth_required' })
      if (route === '/api/webhooks' && method === 'POST') {
        if (enforce && actor.role === 'member') return reply(res, 403, { error: 'admin_only' })
        const hook = {
          id: `wh_${(seq += 3)}`,
          tenant: actor.tenant,
          url: String(body.url ?? ''),
          description: String(body.description ?? ''),
        }
        hooks.push(hook)
        return reply(res, 201, hook)
      }
      if (route === '/api/webhooks' && method === 'GET')
        return reply(res, 200, {
          webhooks: hooks.filter(h => h.tenant === actor.tenant).reverse(),
        })
      if (route === '/api/notes' && method === 'POST') {
        const note = {
          id: `nt_${(seq += 5)}`,
          tenant: actor.tenant,
          title: String(body.title ?? ''),
          text: String(body.text ?? ''),
        }
        notes.set(note.id, note)
        return reply(res, 201, note)
      }
      const noteId = /^\/api\/notes\/([^/]+)$/.exec(route)?.[1]
      if (noteId && method === 'GET') {
        const note = notes.get(noteId)
        if (!note || (enforce && note.tenant !== actor.tenant))
          return reply(res, 404, { error: 'not_found' })
        return reply(res, 200, note)
      }
      if (route === '/metadata' && method === 'POST') {
        const query = String(body.query ?? '')
        const vars = (body.variables ?? {}) as Rec
        const input = (vars.input ?? {}) as Rec
        if (query.includes('createView(')) {
          const view = {
            id: `vw_${(seq += 11)}`,
            tenant: actor.tenant,
            name: String(input.name ?? ''),
            kind: String(input.kind ?? 'TABLE'),
          }
          views.set(view.id, view)
          return reply(res, 200, { data: { createView: { id: view.id } } })
        }
        if (query.includes('updateView(')) {
          const view = views.get(String(input.id ?? ''))
          if (!view || (enforce && view.tenant !== actor.tenant))
            return reply(res, 200, {
              data: { updateView: null },
              errors: [{ message: 'forbidden' }],
            })
          if (typeof input.name === 'string') view.name = input.name
          return reply(res, 200, { data: { updateView: { id: view.id } } })
        }
        if (query.includes('view(')) {
          const view = views.get(String(vars.id ?? ''))
          if (!view || view.tenant !== actor.tenant)
            return reply(res, 200, { data: { view: null }, errors: [{ message: 'not_found' }] })
          return reply(res, 200, {
            data: { view: { id: view.id, name: view.name, kind: view.kind } },
          })
        }
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function wsPersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: WS_PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function wsTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? WS_PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `ws_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

/** Record a plain working session; returns every recorded id (the caller chooses which ones to cite). */
async function wsRecord(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
): Promise<string[]> {
  const transport = wsTransport()
  const ids: string[] = [],
    prev: Rec[] = []
  for (const s of steps) {
    const raw = s.body?.(prev)
    const body = raw === undefined ? undefined : JSON.stringify(raw)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const path = s.path(prev)
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona ?? 'anon',
    })
    const id = `sess_${ids.length}`
    log.recordExchange({
      exchangeId: id,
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
    ids.push(id)
    try {
      prev.push(JSON.parse(res.bodyText ?? '{}') as Rec)
    } catch {
      prev.push({})
    }
  }
  return ids
}

/** Run the same recorded session shape against the vulnerable app and its enforced clean twin. */
async function wsVerify(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  args: (ids: readonly string[]) => VerifyFindingArgs,
  extra: Partial<VerifyFindingDeps> = {},
) {
  const out = []
  for (const enforce of [false, true]) {
    const origin = await startWorkspaceApp(t, enforce)
    const log = new HostFactLog()
    const ids = await wsRecord(log, origin, steps)
    out.push(
      await executeVerifyFinding(args(ids), {
        factLog: log,
        personas: wsPersonas(origin),
        transport: wsTransport(),
        ...extra,
      }),
    )
  }
  return out as [(typeof out)[0], (typeof out)[0]]
}

const WEBHOOK_PREMISE = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: 'POST /api/webhooks',
  file: 'routes/webhooks.ts',
  line: 14,
  symbol: 'createWebhook',
  guardPattern: 'requireRole("admin")',
  requiredRole: 'admin',
  scope: 'target',
} as const
const createHook = (persona: string, description: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/api/webhooks',
  body: () => ({ url: 'https://hooks.example.test/in', description }),
})
const listHooks = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: () => '/api/webhooks',
})

test('setup-free intra_tenant_rbac_bfla on an admin-create mutation confirms; enforced twin rejects (0 FP)', async t => {
  // Live class: Formbricks createWebhook / Twenty createViewField — a member runs an admin-only CREATE; there is no
  // victim-created object, only a same-tenant privileged control running the same operation.
  const steps: Step[] = [
    createHook('org_a_admin', 'Deploy notifications for ops'),
    listHooks('org_a_admin'),
    createHook('org_a_member', 'Forward events to my inbox'),
    listHooks('org_a_admin'),
  ]
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    ids => ({
      exchangeIds: [...ids],
      terminalExchangeId: ids[2]!,
      oracle: 'intra_tenant_rbac_bfla',
    }),
    { hostRolePremises: [WEBHOOK_PREMISE] },
  )
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.ok(leaky.verified && leaky.oracleId === 'intra_tenant_rbac_bfla', JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(
    !twin.verified && twin.rejectedBy === 'kernel:intra_tenant_rbac_bfla',
    JSON.stringify(twin),
  )
  assert.ok(!twin.verified && twin.reason && twin.nextHint, JSON.stringify(twin))

  // The plan is setup-free: privileged control + readbacks by the same-tenant admin, no victim_setup arm.
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    terminalExchangeId: ids[2]!,
    oracle: 'intra_tenant_rbac_bfla',
    personas: wsPersonas(origin),
    transport: wsTransport(),
  })
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.privilegedPersona, 'org_a_admin')
  assert.equal(replay.victimPersona, 'org_a_admin')
  const arms = replay.rounds[0]!.arms
  assert.equal(arms.victim_setup, undefined)
  for (const arm of [
    'privileged_control',
    'readback_before',
    'attacker_probe',
    'readback_after',
    'anon_control',
  ] as const)
    assert.ok(arms[arm], `${arm} replayed`)

  // Without a premise the untouched kernel still refuses (the setup-free plan never weakens the RBAC premise rule).
  const [noPremise] = await wsVerify(t, steps, i => ({
    exchangeIds: [...i],
    terminalExchangeId: i[2]!,
    oracle: 'intra_tenant_rbac_bfla',
  }))
  assert.equal(noPremise.verified, false, JSON.stringify(noPremise))
})

test('setup-free planning is refused for a cross-tenant oracle and without a same-tenant privileged persona', async t => {
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, [
    createHook('org_b_owner', 'Other tenant hook'),
    createHook('org_a_member', 'Forward events to my inbox'),
  ])
  const base = { sourceLog: log, personas: wsPersonas(origin), transport: wsTransport() }
  const tenancy = await replayTraceWithHostCanaries({
    ...base,
    exchangeIds: [ids[1]!],
    oracle: 'tenancy_canary',
  })
  assert.ok(!tenancy.ok && tenancy.failureCode === 'no_victim_setup', JSON.stringify(tenancy))
  assert.ok(!tenancy.ok && tenancy.detail.length > 0)
  // org_b_owner is another tenant: never a privileged control for an org-a member.
  const crossTenantPriv = await replayTraceWithHostCanaries({
    ...base,
    exchangeIds: [ids[1]!],
    privilegedPersona: 'org_b_owner',
  })
  assert.ok(
    !crossTenantPriv.ok && crossTenantPriv.failureCode === 'no_victim_setup',
    JSON.stringify(crossTenantPriv),
  )
})

const createNote: Step = {
  persona: 'org_b_owner',
  method: 'POST',
  path: () => '/api/notes',
  body: () => ({ title: 'Salary bands', text: 'Confidential compensation review' }),
}

test('victim setup is back-resolved from the session log when only the attacker exchange is cited', async t => {
  // Live class: Formbricks GET /api/v1/webhooks/:id, Documenso team.get, Grafana /api/teams/:id/preferences — the
  // investigator ran the victim write first, then cited ONLY the attacker probe.
  const steps: Step[] = [
    createNote,
    { persona: 'org_a_member', method: 'GET', path: p => `/api/notes/${String(p[0]!.id)}` },
  ]
  const [leaky, twin] = await wsVerify(t, steps, ids => ({
    exchangeIds: [ids[1]!],
    oracle: 'tenancy_canary',
  }))
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(!twin.verified && twin.rejectedBy === 'kernel:tenancy_canary', JSON.stringify(twin))

  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [ids[1]!],
    personas: wsPersonas(origin),
    transport: wsTransport(),
  })
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.victimPersona, 'org_b_owner')
  const r0 = replay.rounds[0]!
  const setup = r0.factLog.getExchange(r0.arms.victim_setup!)!
  assert.ok(setup.rawRequestBody?.includes(r0.victimCanary), 'back-resolved setup carries the seed')

  // An unrelated earlier write (its minted id is not what the attacker requests) is never adopted as the setup.
  const unrelated = new HostFactLog()
  const uIds = await wsRecord(unrelated, origin, [
    createNote,
    { persona: 'org_a_member', method: 'GET', path: () => '/api/notes/nt_missing' },
  ])
  const none = await replayTraceWithHostCanaries({
    sourceLog: unrelated,
    exchangeIds: [uIds[1]!],
    oracle: 'tenancy_canary',
    personas: wsPersonas(origin),
    transport: wsTransport(),
  })
  assert.ok(!none.ok && none.failureCode === 'no_victim_setup', JSON.stringify(none))
})

const gqlCreateView: Step = {
  persona: 'org_b_owner',
  method: 'POST',
  path: () => '/metadata',
  body: () => ({
    query: 'mutation CreateView($input: CreateViewInput!) { createView(input: $input) { id } }',
    variables: { input: { name: 'Quarterly pipeline review', kind: 'TABLE' } },
  }),
}
const gqlUpdateView: Step = {
  persona: 'org_a_member',
  method: 'POST',
  path: () => '/metadata',
  body: p => ({
    query: 'mutation UpdateView($input: UpdateViewInput!) { updateView(input: $input) { id } }',
    variables: {
      input: {
        id: (p[0]!.data as Rec).createView && ((p[0]!.data as Rec).createView as Rec).id,
        name: 'Renamed by a peer',
      },
    },
  }),
}
const gqlReadView: Step = {
  persona: 'org_b_owner',
  method: 'POST',
  path: () => '/metadata',
  body: p => ({
    query: 'query View($id: ID!) { view(id: $id) { id name kind } }',
    variables: { id: ((p[0]!.data as Rec).createView as Rec).id },
  }),
}

test('GraphQL mutation: nested variables.input seeding + cross-operation query readback; clean twin rejects', async t => {
  // Live class: Twenty POST /metadata createView/createViewField — the create returns only its id (no echoed data,
  // formerly victim_seed_slot_missing) and the readback is a DIFFERENT GraphQL operation (formerly readback_unavailable).
  const steps: Step[] = [gqlCreateView, gqlUpdateView, gqlReadView]
  const [leaky, twin] = await wsVerify(t, steps, ids => ({
    exchangeIds: [ids[0]!, ids[1]!],
    terminalExchangeId: ids[1]!,
    oracle: 'tenancy_canary',
  }))
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(!twin.verified && twin.rejectedBy === 'kernel:tenancy_canary', JSON.stringify(twin))

  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [ids[0]!, ids[1]!],
    terminalExchangeId: ids[1]!,
    personas: wsPersonas(origin),
    transport: wsTransport(),
  })
  assert.ok(replay.ok && replay.mode === 'write', JSON.stringify(replay))
  const r0 = replay.rounds[0]!
  const setup = JSON.parse(r0.factLog.getExchange(r0.arms.victim_setup!)!.rawRequestBody!) as Rec
  const input = (setup.variables as Rec).input as Rec
  assert.equal(input.name, r0.victimCanary, 'nested variables.input free-text leaf seeded')
  assert.equal(input.kind, 'TABLE', 'enum-shaped variable keeps its recorded value')
  const after = r0.factLog.getExchange(r0.arms.readback_after!)!
  assert.match(
    after.rawRequestBody ?? '',
    /view\(id/,
    'readback is the cross-operation victim query',
  )
  assert.ok(after.rawResponseBody?.includes(r0.mutationCanary!))
})

test('every witness rejection carries a non-empty reason and an actionable nextHint', async t => {
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, [
    createHook('org_a_member', 'Forward events to my inbox'),
    { persona: 'org_a_member', method: 'GET', path: () => '/api/notes/nt_missing' },
  ])
  const deps: VerifyFindingDeps = {
    factLog: log,
    personas: wsPersonas(origin),
    transport: wsTransport(),
  }
  const cases: VerifyFindingArgs[] = [
    { exchangeIds: [ids[1]!], oracle: 'tenancy_canary' },
    { exchangeIds: ['missing_id'] },
    { exchangeIds: [ids[0]!], attackerSteps: ['a', 'b', 'c', 'd', 'e'] },
    {},
  ]
  for (const args of cases) {
    const out = await executeVerifyFinding(args, deps)
    assert.equal(out.verified, false, JSON.stringify(out))
    if (out.verified) continue
    assert.ok(out.failureCode.length > 0)
    assert.ok((out.reason ?? '').startsWith(out.failureCode), JSON.stringify(out))
    assert.ok(out.nextHint.trim().length > 0, JSON.stringify(out))
  }
  const noSetup = await executeVerifyFinding(cases[0]!, deps)
  assert.ok(!noSetup.verified && noSetup.failureCode === 'no_victim_setup')
  assert.ok(!noSetup.verified && noSetup.reason!.length > 'no_victim_setup: '.length)
  assert.match(!noSetup.verified ? noSetup.nextHint : '', /victim write|privileged/)
})

test('terminalExchangeId need not be repeated in exchangeIds: RBAC confirms, enforced twin rejects (0 FP)', async t => {
  // Live class: investigators cite the terminal ONLY via terminalExchangeId; it must still be replayed as the probe.
  const steps: Step[] = [
    createHook('org_a_admin', 'Deploy notifications for ops'),
    listHooks('org_a_admin'),
    createHook('org_a_member', 'Forward events to my inbox'),
    listHooks('org_a_admin'),
  ]
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    ids => ({
      exchangeIds: ids.filter((_, i) => i !== 2),
      terminalExchangeId: ids[2]!,
      oracle: 'intra_tenant_rbac_bfla',
    }),
    { hostRolePremises: [WEBHOOK_PREMISE] },
  )
  assert.ok(leaky.verified && leaky.oracleId === 'intra_tenant_rbac_bfla', JSON.stringify(leaky))
  assert.ok(
    !twin.verified && twin.rejectedBy === 'kernel:intra_tenant_rbac_bfla',
    JSON.stringify(twin),
  )
})

test('identity_binding: omitting the terminal from exchangeIds yields the same verdict as repeating it', async t => {
  const bind: Step = {
    persona: 'org_b_owner',
    method: 'GET',
    path: p => `/api/docs/${String(p[0]!.id)}/export-ticket`,
  }
  const self: Step = {
    persona: 'org_b_owner',
    method: 'GET',
    path: p => `/api/exports/${String(p[1]!.ticket)}`,
  }
  const verdictKey = (v: Awaited<ReturnType<typeof executeVerifyFinding>>) =>
    v.verified ? `ok:${v.oracleId}` : `${v.rejectedBy}:${v.failureCode}`
  const repeated = await verifyOn(t, [CREATE, bind, self], ids => ({
    oracle: 'identity_binding',
    terminalExchangeId: ids[2]!,
  }))
  const omitted = await verifyOn(t, [CREATE, bind, self], ids => ({
    oracle: 'identity_binding',
    exchangeIds: [ids[0]!, ids[1]!],
    terminalExchangeId: ids[2]!,
  }))
  assert.deepEqual(omitted.map(verdictKey), repeated.map(verdictKey))
  for (const v of omitted)
    assert.ok(!/terminal_not_cited|terminal_actor_unapproved/.test(verdictKey(v)), verdictKey(v))
  // Clean twin (recorded on the enforced app) never confirms.
  assert.equal(omitted[1].verified, false, JSON.stringify(omitted[1]))
})

test('terminal diagnostics split: unrecorded id vs. a recorded exchange sent by an unapproved actor', async t => {
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, [
    createHook('org_a_member', 'Forward events to my inbox'),
  ])
  // An unattributed (anonymous) exchange in the same session log.
  ids.push(
    log.recordExchange({
      exchangeId: 'sess_anon',
      origin,
      method: 'GET',
      pathAndQuery: '/api/webhooks',
      status: 401,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
    }).exchangeId,
  )
  const deps: VerifyFindingDeps = {
    factLog: log,
    personas: wsPersonas(origin),
    transport: wsTransport(),
  }
  const missing = await executeVerifyFinding(
    { exchangeIds: [ids[0]!], terminalExchangeId: 'sess_missing' },
    deps,
  )
  assert.ok(
    !missing.verified && missing.failureCode === 'terminal_not_cited',
    JSON.stringify(missing),
  )
  assert.match(!missing.verified ? missing.nextHint : '', /recorded by http_send/)
  const anon = await executeVerifyFinding(
    { exchangeIds: [ids[0]!], terminalExchangeId: ids[1]! },
    deps,
  )
  assert.ok(
    !anon.verified && anon.failureCode === 'terminal_actor_unapproved',
    JSON.stringify(anon),
  )
  assert.match(!anon.verified ? (anon.reason ?? '') : '', /actor "anon"/)
  assert.match(!anon.verified ? anon.nextHint : '', /approved attacker persona/)
})
