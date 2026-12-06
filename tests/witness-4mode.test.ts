/**
 * C21-W0e 4-mode `TraceWitnessPlan` + `TraceWitnessReplayer` hermetic loopback tests:
 *   1. Next-Flight (`text/x-component`) Server Action setup -> probe ID rebinding + API/Flight readback;
 *   2. Mode 2 `victim_baseline_read` (pre-existing GraphQL directory via auto-rebound `x-team-id`);
 *   3. Mode 3 5-arm `secondary_fk_write` (`tenancy_secondary_fk` foreign FK attach + own-FK control);
 *   4. Mode 4 2-hop same-round host-sealed `cap:hop_k:<path>` API-key custody + static-cred rejection.
 * Every vulnerable case confirms through the UNTOUCHED kernel across 2 rounds; every clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { extractFlightAwareJsonLeaves } from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, string>> = { 'tok-a-1111': 'org-a', 'tok-b-2222': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}
type Rec = Record<string, unknown>
type TwinMode = 'vuln' | 'enforced' | 'shared' | 'public' | 'silent_rewrite' | 'prepend'

function replyJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function replyFlight(res: ServerResponse, status: number, data: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'text/x-component')
  res.end(`0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`)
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

function makeTransport(
  onWire?: (req: { method: string; path: string; headers: Record<string, string> }) => void,
): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    onWire?.({ method: req.method, path: req.path, headers })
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

async function start4ModeApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: TwinMode,
): Promise<string> {
  const docs = new Map<string, { id: string; tenant: string; title: string; body: string }>()
  const apiKeys = new Map<string, { tenant: string }>()
  const projects = new Map([
    ['proj_a_1001', { id: 'proj_a_1001', tenantId: 'org-a', name: 'Platform Core' }],
    ['proj_a_1002', { id: 'proj_a_1002', tenantId: 'org-a', name: 'Billing Engine' }],
    ['proj_a_1003', { id: 'proj_a_1003', tenantId: 'org-a', name: 'Analytics Hub' }],
    ['proj_b_2001', { id: 'proj_b_2001', tenantId: 'org-b', name: 'Growth Ops' }],
  ])
  const tasks: Array<{ id: string; tenantId: string; title: string; projectId: string }> = []
  const dirEntries = new Map([
    [
      'team_a_9911',
      { id: 'dir_a_7741', orgId: 'org-a', name: 'Core Eng', internalCode: 'code_a_8f4e2c91' },
    ],
    [
      'team_b_8822',
      { id: 'dir_b_6632', orgId: 'org-b', name: 'Growth Ops', internalCode: 'code_b_3d1a9e74' },
    ],
  ])
  // `prepend`: every org-a directory read after the first lists a newly created entry FIRST (`[A]` -> `[N, A]`).
  const prepended: Array<{ id: string; orgId: string; name: string; internalCode: string }> = []
  let teamADirReads = 0
  const teamOwner: Readonly<Record<string, string>> = {
    team_a_9911: 'org-a',
    team_b_8822: 'org-b',
  }
  let seq = 5000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://x')
      const parts = url.pathname.split('/').filter(Boolean)
      const route = parts.join('/')
      const bearer = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const tenant = TOKENS[bearer] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const action = String(req.headers['next-action'] ?? '')
      const owns = (owner: string) => mode !== 'enforced' || owner === tenant

      // 1) Next-Flight Server Action endpoints (`POST /docs` + `GET /api/docs/:id`)
      if (route === 'docs' && method === 'POST' && action === 'act_create_doc_1001') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const arr = JSON.parse(raw) as Rec[]
        const input = arr[0] ?? {}
        const doc = {
          id: `doc_fl_${(seq += 7)}`,
          tenant,
          title: String(input.title ?? ''),
          body: String(input.body ?? ''),
        }
        docs.set(doc.id, doc)
        return replyFlight(res, 200, doc)
      }
      if (route === 'docs' && method === 'POST' && action === 'act_update_doc_1002') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const arr = JSON.parse(raw) as Rec[]
        const input = arr[0] ?? {}
        const doc = docs.get(String(input.id ?? ''))
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        if (!owns(doc.tenant)) return replyJson(res, 403, { error: 'forbidden' })
        doc.title = String(input.title ?? doc.title)
        return replyFlight(res, 200, doc)
      }
      if (parts[0] === 'api' && parts[1] === 'docs' && parts.length === 2 && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const body = JSON.parse(raw) as Rec
        const doc = {
          id: `doc_${(seq += 7)}`,
          tenant,
          title: String(body.title ?? ''),
          body: String(body.body ?? ''),
        }
        docs.set(doc.id, doc)
        return replyJson(res, 201, doc)
      }
      if (parts[0] === 'api' && parts[1] === 'docs' && parts.length === 3 && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const doc = docs.get(parts[2]!)
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        return owns(doc.tenant)
          ? replyJson(res, 200, doc)
          : replyJson(res, 403, { error: 'forbidden' })
      }

      // 2) Mode 2: GraphQL pre-existing team directory with `x-team-id` tenant-header swap
      if (route === 'graphql' && method === 'POST') {
        const body = JSON.parse(raw) as Rec
        const query = String(body.query ?? '')
        const vars = (body.variables ?? {}) as Rec
        const teamHdr = String(req.headers['x-team-id'] ?? '')
        if (!tenant) {
          if (mode === 'public' && query.includes('directoryEntry')) {
            const hit = [...dirEntries.values()].find(e => e.id === String(vars.id ?? ''))
            if (hit) return replyJson(res, 200, { data: { directoryEntry: hit } })
          }
          return replyJson(res, 401, { data: null, errors: [{ message: 'unauthenticated' }] })
        }
        if (query.includes('teamDirectory')) {
          const ownTeam = tenant === 'org-a' ? 'team_a_9911' : 'team_b_8822'
          const activeTeam =
            teamHdr && (mode !== 'enforced' || teamOwner[teamHdr] === tenant) ? teamHdr : ownTeam
          const mine = dirEntries.get(activeTeam)
          if (mode === 'prepend' && activeTeam === 'team_a_9911' && (teamADirReads += 1) > 1) {
            const hex = randomBytes(4).toString('hex')
            prepended.unshift({
              id: `dir_a_${(seq += 11)}`,
              orgId: 'org-a',
              name: 'New Hire Team',
              internalCode: `code_a_${hex}`,
            })
          }
          const head = activeTeam === 'team_a_9911' ? prepended : []
          const list = mode === 'shared' ? [...dirEntries.values()] : mine ? [...head, mine] : []
          return replyJson(res, 200, { data: { teamDirectory: list } })
        }
        if (query.includes('directoryEntry')) {
          const entry = [...dirEntries.values(), ...prepended].find(
            e => e.id === String(vars.id ?? ''),
          )
          if (!entry)
            return replyJson(res, 200, {
              data: { directoryEntry: null },
              errors: [{ message: 'not_found' }],
            })
          const hdrOk = teamHdr && dirEntries.get(teamHdr)?.id === entry.id
          if (mode === 'enforced' && entry.orgId !== tenant) {
            return replyJson(res, 200, {
              data: { directoryEntry: null },
              errors: [{ message: 'forbidden' }],
            })
          }
          if (hdrOk || entry.orgId === tenant) {
            return replyJson(res, 200, { data: { directoryEntry: entry } })
          }
          return replyJson(res, 200, {
            data: { directoryEntry: null },
            errors: [{ message: 'team_mismatch' }],
          })
        }
      }

      // 3) Mode 3: 5-arm `tenancy_secondary_fk` (`GET /api/projects`, `POST /api/tasks`, `GET /api/tasks`)
      if (route === 'api/projects' && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        return replyJson(
          res,
          200,
          [...projects.values()].filter(p => p.tenantId === tenant),
        )
      }
      if (route === 'api/tasks' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const body = JSON.parse(raw) as Rec
        const proj = projects.get(String(body.projectId ?? ''))
        if (!proj) return replyJson(res, 404, { error: 'project_not_found' })
        if (mode === 'enforced' && proj.tenantId !== tenant) {
          return replyJson(res, 403, { error: 'foreign_project_forbidden' })
        }
        const effectiveProjectId =
          mode === 'silent_rewrite' && proj.tenantId !== tenant
            ? tenant === 'org-b'
              ? 'proj_b_2001'
              : 'proj_a_1001'
            : proj.id
        const task = {
          id: `tsk_${(seq += 3)}`,
          tenantId: tenant,
          title: String(body.title ?? ''),
          projectId: effectiveProjectId,
        }
        tasks.push(task)
        return replyJson(res, 201, task)
      }
      if (route === 'api/tasks' && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        return replyJson(
          res,
          200,
          tasks.filter(tk => tk.tenantId === tenant),
        )
      }

      // 4) Mode 4: 2-hop minted API key (`POST /api/api-keys` -> `GET /api/key-docs/:id` with `x-api-key`)
      if (route === 'api/api-keys' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const apiKey = `ak_live_${randomBytes(10).toString('hex')}`
        apiKeys.set(apiKey, { tenant })
        return replyJson(res, 201, { apiKey, tenant })
      }
      if (parts[0] === 'api' && parts[1] === 'key-docs' && parts.length === 3 && method === 'GET') {
        const keyHdr = String(req.headers['x-api-key'] ?? '')
        const grant = apiKeys.get(keyHdr)
        if (!grant) return replyJson(res, 401, { error: 'invalid_api_key' })
        const doc = docs.get(parts[2]!)
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        if (mode === 'enforced' && grant.tenant !== doc.tenant)
          return replyJson(res, 403, { error: 'forbidden' })
        return replyJson(res, 200, doc)
      }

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
  step: {
    origin: string
    persona: string | null
    method: string
    path: string
    headers?: Record<string, string>
    body?: string
  },
): Promise<{
  exchangeId: string
  status: number
  bodyText: string
  headers: Record<string, string>
}> {
  const headers = { ...(step.headers ?? {}) }
  const res = await transport({
    origin: step.origin,
    method: step.method,
    path: step.path,
    headers,
    ...(step.body !== undefined ? { body: step.body } : {}),
    principalId: step.persona ?? 'anon',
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
  return {
    exchangeId,
    status: res.status,
    bodyText: res.bodyText ?? '',
    headers: res.headers ?? {},
  }
}

test('extractFlightAwareJsonLeaves decodes text/x-component RSC streams and fails closed on error frames', () => {
  const flight = '0:{"a":"$@1","f":"","b":"dev"}\n1:{"id":"doc_fl_99","nested":{"owner":"org-a"}}\n'
  const walk = extractFlightAwareJsonLeaves(flight, { 'content-type': 'text/x-component' })
  assert.equal(walk.truncated, false)
  assert.equal(walk.leaves.get('/id'), 'doc_fl_99')
  assert.equal(walk.leaves.get('/nested/owner'), 'org-a')
  const errFlight = '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n'
  assert.equal(
    extractFlightAwareJsonLeaves(errFlight, { 'content-type': 'text/x-component' }).leaves.size,
    0,
  )
})

test('Mode 1 (Flight): Next-Flight Server Action setup -> probe ID rebinding + API readback; clean twin rejects (0 FP)', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const origin = await start4ModeApp(t, mode)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = makePersonas(origin)
    const created = await recordStep(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/docs',
      headers: {
        'content-type': 'text/plain;charset=UTF-8',
        'next-action': 'act_create_doc_1001',
        accept: 'text/x-component',
      },
      body: JSON.stringify([{ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }]),
    })
    const docId = extractFlightAwareJsonLeaves(created.bodyText, created.headers).leaves.get('/id')!
    assert.match(docId, /^doc_fl_\d+$/)
    const probe = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/docs/${docId}`,
    })
    // Cite ONLY the probe so backResolveSetup must also learn the Flight-minted ID from sourceLog!
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [probe.exchangeId],
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.rounds.length, 2)
    const p0 = replay.rounds[0]!.factLog.getExchange(replay.rounds[0]!.arms.attacker_probe!)!
    const p1 = replay.rounds[1]!.factLog.getExchange(replay.rounds[1]!.arms.attacker_probe!)!
    assert.notEqual(
      p0.pathAndQuery,
      p1.pathAndQuery,
      'rebinds fresh Flight-minted IDs across rounds',
    )
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, mode === 'vuln', JSON.stringify(verdict))

    // Also verify Next-Action write with same-origin `/api/docs/:id` readback (`sameFamilyRead`)
    const rb = await recordStep(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: `/api/docs/${docId}`,
    })
    const mut = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/docs',
      headers: {
        'content-type': 'text/plain;charset=UTF-8',
        'next-action': 'act_update_doc_1002',
        accept: 'text/x-component',
      },
      body: JSON.stringify([{ id: docId, title: 'Mutated board title' }]),
    })
    const writeReplay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [created.exchangeId, mut.exchangeId],
      personas,
      transport,
    })
    assert.ok(writeReplay.ok && rb.status === 200, JSON.stringify(writeReplay))
    const writeVerdict = settleKernelVerdict({ replay: writeReplay, personas })
    assert.equal(writeVerdict.verified, mode === 'vuln', JSON.stringify(writeVerdict))
  }
})

test('Mode 2 (victim_baseline_read): pre-existing GraphQL directory + auto x-team-id rebind; shared/public/enforced reject (0 FP)', async t => {
  const dirQuery = JSON.stringify({
    query: 'query { teamDirectory { id name orgId internalCode } }',
  })
  const entryQuery = (id: string) =>
    JSON.stringify({
      query: 'query($id: ID!) { directoryEntry(id: $id) { id name orgId internalCode } }',
      variables: { id },
    })
  const personaLedger = {
    listTenantHeaders: () => [
      { headerName: 'x-team-id', value: 'team_a_9911', tenant: 'org-a' },
      { headerName: 'x-team-id', value: 'team_b_8822', tenant: 'org-b' },
    ],
  }
  for (const mode of ['vuln', 'shared', 'public', 'enforced'] as const) {
    const origin = await start4ModeApp(t, mode)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = makePersonas(origin)
    const vBase = await recordStep(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-team-id': 'team_a_9911' },
      body: dirQuery,
    })
    const probe = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-team-id': 'team_a_9911' },
      body: entryQuery('dir_a_7741'),
    })
    const events: WitnessReplaysExecutedEvent[] = []
    // Note: NO manual `allowHeaderNames` passed — auto-rebound from `personaLedger`!
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vBase.exchangeId, probe.exchangeId],
      personas,
      personaLedger,
      transport,
      emit: e => events.push(e),
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'baseline_read')
    assert.equal(events[0]?.witnessMode, 'baseline_read')
    assert.equal(replay.rounds.length, 2)
    const r0 = replay.rounds[0]!
    assert.ok(
      r0.arms.victim_baseline_read &&
        r0.arms.attacker_baseline_read &&
        r0.arms.attacker_probe &&
        r0.arms.anon_control,
    )
    const attBaseEx = r0.factLog.getExchange(r0.arms.attacker_baseline_read)!
    assert.equal(
      attBaseEx.requestHeaders['x-team-id'],
      'team_b_8822',
      'attacker baseline swaps to own tenant header',
    )
    const probeEx = r0.factLog.getExchange(r0.arms.attacker_probe)!
    assert.equal(
      probeEx.requestHeaders['x-team-id'],
      'team_a_9911',
      'attacker probe keeps foreign tenant header',
    )
    assert.ok(
      r0.mintLedger.some(m => m.purpose === 'victim_baseline_id' && m.canary === 'dir_a_7741'),
    )
    assert.ok(!r0.mintLedger.some(m => m.purpose === 'victim_seed'))
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, mode === 'vuln', `${mode}: ${JSON.stringify(verdict)}`)
    if (mode === 'shared')
      assert.ok(
        !verdict.verified && verdict.failureCode === 'baseline_object_in_attacker_collection',
      )
    if (mode === 'public')
      assert.ok(!verdict.verified && verdict.failureCode === 'public_route_or_anon_canary_leak')
  }
})

test('Mode 2 baseline id stays pinned when a fresh victim listing prepends a new entry ([A] -> [N, A])', async t => {
  // Class guard: positional `learnIds` maps A -> N when a new row is listed first; the baseline id A is still present,
  // so the probe must keep targeting A (the kernel's victim canary), never the stale positional rebinding N.
  const origin = await start4ModeApp(t, 'prepend')
  const transport = makeTransport()
  const log = new HostFactLog()
  const personas = makePersonas(origin)
  const hdrs = (team: string) => ({ 'content-type': 'application/json', 'x-team-id': team })
  const vBase = await recordStep(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: '/graphql',
    headers: hdrs('team_a_9911'),
    body: JSON.stringify({ query: 'query { teamDirectory { id name orgId internalCode } }' }),
  })
  const probe = await recordStep(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'POST',
    path: '/graphql',
    headers: hdrs('team_a_9911'),
    body: JSON.stringify({
      query: 'query($id: ID!) { directoryEntry(id: $id) { id name orgId internalCode } }',
      variables: { id: 'dir_a_7741' },
    }),
  })
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [vBase.exchangeId, probe.exchangeId],
    personas,
    personaLedger: {
      listTenantHeaders: () => [
        { headerName: 'x-team-id', value: 'team_a_9911', tenant: 'org-a' },
        { headerName: 'x-team-id', value: 'team_b_8822', tenant: 'org-b' },
      ],
    },
    transport,
  })
  assert.ok(replay.ok && replay.witnessMode === 'baseline_read', JSON.stringify(replay))
  for (const r of replay.rounds) {
    const vList = r.factLog.getExchange(r.arms.victim_baseline_read!)!.rawResponseBody ?? ''
    assert.ok(vList.indexOf('dir_a_7741') > vList.indexOf('"dir_a_'), 'fresh listing prepends N')
    assert.equal(r.victimCanary, 'dir_a_7741')
    const probeBody = r.factLog.getExchange(r.arms.attacker_probe!)!.rawRequestBody ?? ''
    assert.ok(probeBody.includes('"dir_a_7741"'), `probe retargeted: ${probeBody}`)
  }
  const verdict = settleKernelVerdict({ replay, personas })
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
})

test('Mode 3 (secondary_fk_write): 5-arm foreign FK attach confirms; enforced + silent-rewrite twins reject (0 FP)', async t => {
  for (const mode of ['vuln', 'enforced', 'silent_rewrite'] as const) {
    const origin = await start4ModeApp(t, mode)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = makePersonas(origin)
    const vProj = await recordStep(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/projects',
    })
    const createTask = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/api/tasks',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Quarterly sync notes', projectId: 'proj_a_1001' }),
    })
    const listTasks = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: '/api/tasks',
    })
    const events: WitnessReplaysExecutedEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vProj.exchangeId, createTask.exchangeId, listTasks.exchangeId],
      terminalExchangeId: createTask.exchangeId,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
      emit: e => events.push(e),
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    assert.equal(events[0]?.witnessMode, 'secondary_fk_write')
    assert.equal(replay.rounds.length, 2)
    const r0 = replay.rounds[0]!
    assert.ok(
      r0.arms.victim_baseline_read &&
        r0.arms.attacker_baseline_read &&
        r0.arms.attacker_own_fk_control,
    )
    assert.ok(
      r0.arms.readback_before &&
        r0.arms.attacker_probe &&
        r0.arms.readback_after &&
        r0.arms.anon_control,
    )
    const ownCtrl = r0.factLog.getExchange(r0.arms.attacker_own_fk_control)!
    assert.equal(ownCtrl.status, 201, 'own-FK positive control succeeds on all twins')
    assert.ok(
      !ownCtrl.rawRequestBody?.includes(r0.mutationCanary!),
      'own-FK control never carries mutationCanary',
    )
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    assert.equal(verdict.verified, mode === 'vuln', `${mode}: ${JSON.stringify(verdict)}`)
    if (mode === 'silent_rewrite') {
      const probeFact = r0.factLog.getExchange(r0.arms.attacker_probe!)!
      assert.equal(probeFact.status, 201, 'silent-rewrite twin accepts the write with HTTP 201')
      assert.equal(verdict.verified, false)
      assert.equal(verdict.rejectedBy, 'kernel:tenancy_canary')
    }
  }
})

test('Mode 4 (hop_cap_auth): 2-hop cap:hop_k API-key custody confirms and rejects clean twin + static/unminted credentials', async t => {
  // 1) Vulnerable vs Enforced clean twin
  for (const mode of ['vuln', 'enforced'] as const) {
    const origin = await start4ModeApp(t, mode)
    const seenKeys: string[] = []
    const transport = makeTransport(req => {
      if (req.path.startsWith('/api/key-docs/') && req.headers['x-api-key']) {
        seenKeys.push(req.headers['x-api-key'])
      }
    })
    const log = new HostFactLog()
    const personas = makePersonas(origin)
    const created = await recordStep(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/api/docs',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }),
    })
    const docId = String((JSON.parse(created.bodyText) as Rec).id)
    const mintHop = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/api/api-keys',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ label: 'export-worker-key' }),
    })
    const mintedKey = String((JSON.parse(mintHop.bodyText) as Rec).apiKey ?? 'ak_denied_000000')
    const probe = await recordStep(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/key-docs/${docId}`,
      headers: { 'x-api-key': mintedKey },
    })
    seenKeys.length = 0
    const events: WitnessReplaysExecutedEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [created.exchangeId, mintHop.exchangeId, probe.exchangeId],
      attackerSteps: [mintHop.exchangeId, probe.exchangeId],
      personas,
      transport,
      emit: e => events.push(e),
    })
    if (mode === 'enforced') {
      const verdict = settleKernelVerdict({ replay, personas })
      assert.equal(verdict.verified, false, JSON.stringify(verdict))
      continue
    }
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'hop_cap_auth')
    assert.equal(events[0]?.witnessMode, 'hop_cap_auth')
    assert.equal(replay.rounds.length, 2)
    assert.equal(seenKeys.length, 2, 'each round injects its own freshly minted wire API key')
    assert.notEqual(seenKeys[0], seenKeys[1], 'distinct minted API keys across rounds')
    assert.notEqual(seenKeys[0], mintedKey, 'never reuses recorded static key on replay')
    const r0 = replay.rounds[0]!
    const hop0 = r0.factLog.getExchange(r0.hops[0]!)!
    const probe0 = r0.factLog.getExchange(r0.arms.attacker_probe!)!
    assert.ok(hop0.emittedCapabilities?.includes('cap:hop_1:/apiKey'))
    assert.ok(probe0.consumedCapabilities?.includes('cap:hop_1:/apiKey'))
    assert.equal(
      probe0.requestHeaders['x-api-key'],
      'cap:hop_1:/apiKey',
      'raw secret never logged into HostFactLog',
    )
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, true, JSON.stringify(verdict))
  }

  // 2) Fail-closed rejection of static/unminted credential injection (no minting hop)
  const origin = await start4ModeApp(t, 'vuln')
  const transport = makeTransport()
  const log = new HostFactLog()
  const personas = makePersonas(origin)
  const created = await recordStep(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/docs',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }),
  })
  const docId = String((JSON.parse(created.bodyText) as Rec).id)
  const staticProbe = await recordStep(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/key-docs/${docId}`,
    headers: { 'x-api-key': 'ak_static_injected_999999' },
  })
  const rejected = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [created.exchangeId, staticProbe.exchangeId],
    personas,
    transport,
  })
  assert.ok(!rejected.ok && rejected.failureCode === 'capability_unbound', JSON.stringify(rejected))
})
