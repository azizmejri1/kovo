/**
 * POST-transported GraphQL reads are never the mutating arm (benign canary verification, vuln + clean twins):
 *   - `[POST query, POST mutation, POST readback query]`: mass-assignment choreography binds the mutation (never the
 *     trailing POST readback query) and the untouched kernel confirms the vulnerable twin / rejects the clean twin.
 *   - Explicit control-vs-variant diff on a multiplexed `POST /graphql` route compares only same-operation writes,
 *     inside the input scope (`variables.u`), never envelope leaves (`query`, `operationName`) or a POST query.
 *   - CSRF and prototype-pollution choreographies also select the mutation over a trailing POST query.
 */
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  choreographCsrf,
  choreographMassAssignment,
  choreographPrototypePollution,
} from '../src/server/verify/compiler/non-authz-protocol-choreo.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const COOKIE = 'sid=member-session-01'
const READ_DOC = 'query Me { me { id jobTitle userEmail } }'
const WRITE_DOC = 'mutation UpdateMe($u: UserInput!) { updateMe(u: $u) { id } }'
const ATTACKER_EMAIL = 'b@example.invalid'

interface Profile {
  jobTitle: string
  userEmail: string
}
const profiles = new Map<string, Profile>()
const writes: Array<{ fam: string; u: Record<string, unknown> }> = []
let server: ReturnType<typeof createServer>
let origin = ''
let seq = 0

const sendJson = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
}
const me = (p: Profile) => ({
  data: { me: { id: 'u-1', jobTitle: p.jobTitle, userEmail: p.userEmail } },
})
const vulnerable = (fam: string) => fam.startsWith('v')

before(async () => {
  server = createServer(async (req, res) => {
    const [, fam] = new URL(req.url ?? '/', origin).pathname.split('/')
    if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { error: 'unauthenticated' })
    const p = profiles.get(fam!)!
    const body = await readBody(req)
    if (body.query === READ_DOC) return sendJson(res, 200, me(p))
    if (body.query !== WRITE_DOC)
      return sendJson(res, 200, { errors: [{ message: 'unknown document' }] })
    const u = ((body.variables ?? {}) as Record<string, unknown>).u as Record<string, unknown>
    writes.push({ fam: fam!, u })
    if (typeof u.jobTitle === 'string') p.jobTitle = u.jobTitle
    // Clean twin: allowlist silently drops the restricted field (2xx, only `jobTitle` persisted).
    if (vulnerable(fam!) && typeof u.userEmail === 'string') p.userEmail = u.userEmail
    return sendJson(res, 200, { data: { updateMe: { id: 'u-1' } } })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const sent: Array<{ method: string; body: string | undefined }> = []
const transport: LiveChoreographTransport = async req => {
  sent.push({ method: req.method, body: req.body })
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
    exchangeId: `ex-${seq}`,
    status: resp.status,
    headers: resHeaders,
    bodyText: await resp.text(),
  }
}

const readBodyOf = (variables: Record<string, unknown> = {}) => ({
  query: READ_DOC,
  operationName: 'Me',
  variables,
})
const writeBodyOf = (u: Record<string, unknown>) => ({
  query: WRITE_DOC,
  operationName: 'UpdateMe',
  variables: { u },
})

// R3-05: host-verified readOnly premise on the restricted input field (DTO-relative under variables).
const PREMISES = onOps(
  readOnlyPremises('POST', '/{fam}/graphql', ['variables', 'u', 'userEmail']),
  'gql:mutation:updateMe',
)

function record(
  log: HostFactLog,
  fam: string,
  id: string,
  req: unknown,
  res: unknown,
  sameSite?: 'None',
) {
  log.recordExchange({
    ...(sameSite ? { sameSite } : {}),
    exchangeId: `${fam}-${id}`,
    origin,
    method: 'POST',
    pathAndQuery: `/${fam}/graphql`,
    status: 200,
    requestHeaders: { 'content-type': 'application/json', cookie: COOKIE },
    responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(req),
    rawResponseBody: JSON.stringify(res),
    actor: 'member-a',
  })
}

const UPDATED = { data: { updateMe: { id: 'u-1' } } }
/** Session: POST query, prior benign 2xx mutation, cited mutation (+ restricted field), POST readback query. */
function sessionLog(fam: string): HostFactLog {
  const log = new HostFactLog()
  const p = profiles.get(fam)!
  record(log, fam, 'read', readBodyOf(), me(p))
  record(log, fam, 'prior', writeBodyOf({ jobTitle: 'Engineer' }), UPDATED)
  record(
    log,
    fam,
    'mutation',
    writeBodyOf({ jobTitle: 'Engineer', userEmail: ATTACKER_EMAIL }),
    UPDATED,
  )
  record(log, fam, 'readback', readBodyOf(), me(p))
  return log
}
const cited = (log: HostFactLog, fam: string, ids: readonly string[]) =>
  log.orderedExchanges(ids.map(id => `${fam}-${id}`))
const reset = (fam: string) => {
  profiles.set(fam, { jobTitle: 'Engineer', userEmail: 'member-a@example.invalid' })
  writes.length = 0
  sent.length = 0
}
const isWriteDoc = (body: string | null | undefined) => (body ?? '').includes('mutation UpdateMe')

describe('POST-transported GraphQL reads never become the mutating arm', () => {
  test('vulnerable twin: mutation picked over the trailing POST readback query, kernel confirms', async () => {
    const fam = 'v-gql'
    reset(fam)
    const log = sessionLog(fam)
    const choreo = await choreographMassAssignment(
      cited(log, fam, ['read', 'mutation', 'readback']),
      log,
      transport,
      [],
      { premises: PREMISES },
    )
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    if (!choreo.ok) return
    assert.equal(
      isWriteDoc(choreo.target?.rawRequestBody),
      true,
      'finding binds to the mutating arm',
    )
    assert.equal(choreo.facts.length, 5)
    assert.deepEqual(
      choreo.facts.map(f => isWriteDoc(f.rawRequestBody)),
      [false, true, false, true, false],
      'before / control / clean / variant / after arms',
    )
    reset(fam)
    const verdict = await verifyNonAuthzFinding({
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: ['read', 'mutation', 'readback'].map(id => `${fam}-${id}`),
      transport,
      restrictedFieldPremises: PREMISES,
    })
    assert.equal(verdict.verified, true, JSON.stringify(verdict))
    assert.equal(verdict.verified && verdict.oracleId, 'authority_twin_mass_assign')
  })

  test('clean twin: choreography still builds (no choreography_unavailable) and the kernel rejects (0 FP)', async () => {
    const fam = 'c-gql'
    reset(fam)
    const log = sessionLog(fam)
    const choreo = await choreographMassAssignment(
      cited(log, fam, ['read', 'mutation', 'readback']),
      log,
      transport,
      [],
      { premises: PREMISES },
    )
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    reset(fam)
    const verdict = await verifyNonAuthzFinding({
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: ['read', 'mutation', 'readback'].map(id => `${fam}-${id}`),
      transport,
      restrictedFieldPremises: PREMISES,
    })
    assert.equal(verdict.verified, false)
    assert.notEqual(
      verdict.verified || verdict.failureCode,
      'mass_assignment_choreography_unavailable',
    )
    assert.equal(
      verdict.verified || verdict.failureCode,
      'authority_twin_mass_assign_restricted_not_persisted',
    )
    assert.equal(profiles.get(fam)!.userEmail, 'member-a@example.invalid')
  })

  test('scoped explicit diff: only same-operation writes, only input-scope leaves (restricted = variables.u.userEmail)', async () => {
    const fam = 'v-diff'
    reset(fam)
    const log = new HostFactLog()
    const p = profiles.get(fam)!
    record(log, fam, 'prior', writeBodyOf({ jobTitle: 'a' }), UPDATED)
    record(log, fam, 'unrelated-query', readBodyOf({ filter: 'x' }), me(p))
    record(log, fam, 'mutation', writeBodyOf({ jobTitle: 'a', userEmail: ATTACKER_EMAIL }), UPDATED)
    record(log, fam, 'readback', readBodyOf(), me(p))
    const choreo = await choreographMassAssignment(
      cited(log, fam, ['mutation', 'readback']),
      log,
      transport,
      [],
      { premises: PREMISES },
    )
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    assert.equal(writes.length, 2, 'control + variant writes')
    const [control, variant] = writes
    // The control strips exactly the diffed restricted leaf and keeps the ordinary writable field.
    assert.deepEqual(Object.keys(control!.u), ['jobTitle'])
    assert.equal(variant!.u.userEmail, ATTACKER_EMAIL)
  })

  test('CSRF + prototype pollution select the mutation, never a trailing POST query', async () => {
    const fam = 'v-xo'
    reset(fam)
    const log = new HostFactLog()
    const p = profiles.get(fam)!
    record(log, fam, 'mutation', writeBodyOf({ jobTitle: 'Engineer of record' }), UPDATED, 'None')
    record(log, fam, 'query', readBodyOf({ note: 'Engineer of record' }), me(p), 'None')
    const csrf = await choreographCsrf(cited(log, fam, ['mutation', 'query']), log, transport)
    assert.equal(csrf.ok, true, JSON.stringify(csrf))
    if (csrf.ok) {
      assert.equal(isWriteDoc(csrf.target?.rawRequestBody), true, 'CSRF probe arm is the mutation')
      // The canary lands inside the input DTO, never in the GraphQL document.
      const probeBody = JSON.parse(csrf.target!.rawRequestBody!) as {
        variables: { u: { jobTitle: string } }
      }
      assert.match(probeBody.variables.u.jobTitle, /^kovo_csrf_[0-9a-f]{20}$/)
    }

    reset(fam)
    const ppLog = new HostFactLog()
    const ppWrite = JSON.parse('{"jobTitle":"Engineer","__proto__":{"isAdmin":true}}') as Record<
      string,
      unknown
    >
    const ppQuery = JSON.parse('{"__proto__":{"isAdmin":true}}') as Record<string, unknown>
    record(ppLog, fam, 'mutation', writeBodyOf(ppWrite), UPDATED)
    record(ppLog, fam, 'query', readBodyOf(ppQuery), me(p))
    const pp = await choreographPrototypePollution(
      cited(ppLog, fam, ['mutation', 'query']),
      ppLog,
      transport,
    )
    assert.equal(pp.ok, true, JSON.stringify(pp))
    if (pp.ok)
      assert.equal(isWriteDoc(pp.target?.rawRequestBody), true, 'PP variant arm is the mutation')
  })
})
