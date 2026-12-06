/**
 * `field_scope_rls` over a multiplexed GraphQL wire (Twenty-shaped `createPerson` / `person` / `people`): the host
 * re-mints the field canary into the privileged create mutation, then brackets the lower-privilege alternate read
 * (`people`) with masked canonical reads (`person`). Vulnerable twin: `people` leaks the masked field -> confirmed
 * `field_scope_rls`. Clean twin: both reads mask it -> `witness_no_canary` (`0` FP). Hermetic loopback, control vs.
 * variant; the untouched kernel decides.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Twin = 'vuln' | 'clean'
const TOKENS: Readonly<Record<string, { tenant: string; role: 'owner' | 'member' }>> = {
  'tok-fsr-a-owner-1111': { tenant: 'ws-a', role: 'owner' },
  'tok-fsr-a-member-2222': { tenant: 'ws-a', role: 'member' },
}
const HANDLE_TOKEN: Readonly<Record<string, string>> = {
  ws_a_owner: 'tok-fsr-a-owner-1111',
  ws_a_member: 'tok-fsr-a-member-2222',
}
const JSON_CT = { 'content-type': 'application/json' }
const CREATE =
  'mutation CreatePerson($data: PersonCreateInput!) { createPerson(data: $data) { id jobTitle } }'
const PERSON =
  'query Person($id: UUID!) { person(filter: { id: { eq: $id } }) { id name jobTitle } }'
const PEOPLE =
  'query People($id: UUID!) { people(filter: { id: { eq: $id } }) { edges { node { id name jobTitle } } } }'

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

/** One `/graphql` endpoint; `jobTitle` is owner-only (`canReadFieldValue: false` for members) on `person`, and on `people` too in the clean twin. */
async function startTwenty(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: Twin,
): Promise<string> {
  const people = new Map<string, { id: string; tenant: string; name: string; jobTitle: string }>()
  let seq = 0
  const server = createServer((req, res) => {
    void (async () => {
      const caller = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/i, '') ?? ''] ?? null
      if (req.method !== 'POST' || req.url !== '/graphql')
        return reply(res, 404, { error: 'not_found' })
      if (!caller) return reply(res, 401, { errors: [{ message: 'Unauthenticated' }] })
      const { query, variables } = JSON.parse(await readBody(req)) as {
        query: string
        variables: Rec
      }
      const view = (p: { id: string; name: string; jobTitle: string }, masked: boolean) => ({
        id: p.id,
        name: p.name,
        jobTitle: masked ? null : p.jobTitle,
      })
      if (query.includes('createPerson(')) {
        if (caller.role !== 'owner') return reply(res, 200, { errors: [{ message: 'FORBIDDEN' }] })
        const data = (variables.data ?? {}) as Rec
        const p = {
          id: `0000000${(seq += 1)}-1111-4222-8333-444455556666`,
          tenant: caller.tenant,
          name: String(data.name ?? 'Dana'),
          jobTitle: String(data.jobTitle ?? ''),
        }
        people.set(p.id, p)
        return reply(res, 200, { data: { createPerson: { id: p.id, jobTitle: p.jobTitle } } })
      }
      const p = people.get(String(variables.id ?? ''))
      const found = p && p.tenant === caller.tenant ? p : undefined
      const member = caller.role !== 'owner'
      if (query.includes('person('))
        return reply(res, 200, { data: { person: found ? view(found, member) : null } })
      if (query.includes('people(')) {
        const edges = found ? [{ node: view(found, member && twin === 'clean') }] : []
        return reply(res, 200, { data: { people: { edges } } })
      }
      reply(res, 200, { errors: [{ message: 'unknown operation' }] })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function personas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: 'owner' | 'member'): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (ws-a ${privilege})`,
      tenantRef: 'ws-a',
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: HANDLE_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['ws_a_owner', mk('ws_a_owner', 'owner')],
    ['ws_a_member', mk('ws_a_member', 'member')],
  ])
}

function transport(): LiveChoreographTransport {
  let n = 0
  return async req => {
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
      exchangeId: `hx_fsr_${(n += 1)}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

async function runTwin(t: { after: (fn: () => void | Promise<void>) => void }, twin: Twin) {
  const origin = await startTwenty(t, twin)
  const ps = personas(origin)
  const send = transport()
  const factLog = new HostFactLog()
  const record = async (actor: string, query: string, variables: Rec): Promise<string> => {
    const body = JSON.stringify({ query, variables })
    const res = await send({
      origin,
      method: 'POST',
      path: '/graphql',
      headers: { ...JSON_CT },
      body,
      principalId: actor,
    })
    const p = ps.get(actor)!
    factLog.recordExchange({
      exchangeId: res.exchangeId,
      origin,
      method: 'POST',
      pathAndQuery: '/graphql',
      status: res.status,
      requestHeaders: { ...JSON_CT },
      rawRequestBody: body,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor,
      actorTenant: p.tenantRef,
      actorPrivilege: p.privilege,
    })
    return res.exchangeId
  }
  const write = await record('ws_a_owner', CREATE, {
    data: { name: 'Dana', jobTitle: 'Staff Engineer' },
  })
  const created = (
    JSON.parse(factLog.getExchange(write)!.rawResponseBody!) as {
      data: { createPerson: { id: string } }
    }
  ).data.createPerson.id
  const canon = await record('ws_a_owner', PERSON, { id: created })
  const alt = await record('ws_a_member', PEOPLE, { id: created })
  return executeVerifyFinding(
    { oracle: 'field_scope_rls', exchangeIds: [write, canon, alt], fieldPath: 'jobTitle' },
    { factLog, personas: ps, transport: send },
  )
}

test('GraphQL field_scope_rls: `people` leaking the member-masked field confirms on the vulnerable twin', async t => {
  const vuln = await runTwin(t, 'vuln')
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  if (vuln.verified) assert.equal(vuln.oracleId, 'field_scope_rls')
})

test('GraphQL field_scope_rls: both reads masked on the clean twin -> witness_no_canary (0 FP)', async t => {
  const clean = await runTwin(t, 'clean')
  assert.equal(clean.verified, false)
  if (!clean.verified) assert.equal(clean.failureCode, 'witness_no_canary', JSON.stringify(clean))
})
