/**
 * `verify_finding` rejection settlement (`verify-reject-leads.ts`): witness-replay preflight gaps stay `glue` (never poison
 * the review-lead escrow nor launder coverage to `no_issue_found`); non-AuthZ rejections keep the requested class family.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { settleVerifyFindingRejection } from '../src/server/engine/verify-reject-leads.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { createReviewLeadEscrow } from '../src/server/verify/leads/lead-escrow.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = [
  ...readOnlyPremises('PATCH', '/{fam}/users/me', ['role']),
  ...readOnlyPremises('PATCH', '/{fam}/wusers/me', ['role']),
  ...readOnlyPremises('POST', '/{fam}/signup', ['isAdmin']),
  ...onOps(
    readOnlyPremises('POST', '/{fam}/gql', ['variables', 'data', 'role']),
    'gql:mutation:ok',
  ),
]

test('verify_finding settlement: witness-replay preflight never poisons the escrow; non-AuthZ keeps its class family', () => {
  const ORIGIN = 'http://127.0.0.1:4499'
  const recorded = [
    {
      exchangeId: 'ex-w',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orgs/42/keys',
      status: 200,
    },
    {
      exchangeId: 'ex-m',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/signup',
      status: 201,
    },
  ] as never[]
  const escrowEvents: Array<{ type: string }> = []
  const escrow = createReviewLeadEscrow({ onEvent: e => void escrowEvents.push(e) })
  const tap = createLeadRejectionTap({
    escrow,
    runId: 'run-settle',
    recordedExchanges: () => recorded,
  })
  const cells: Array<Record<string, unknown>> = []
  const coverage = { report: (c: Record<string, unknown>) => void cells.push(c) }

  // (1) `no_victim_setup` is a host preflight gap, not a kernel refutation: glue class, needs_follow_up, no poison.
  const preflight = settleVerifyFindingRejection(
    coverage as never,
    tap,
    {},
    { verified: false, mode: 'A', failureCode: 'no_victim_setup', rejectedBy: 'witness_replay' },
    ['ex-w'],
    recorded,
  )
  assert.deepEqual(preflight, {
    family: 'verify_finding',
    oracleId: 'verify_finding',
    reason: 'preflight_no_victim_setup',
    rejectClass: 'glue',
    failedStage: 'no_victim_setup',
    operationKey: 'POST /api/orgs/:id/keys',
  })
  assert.equal(cells[0]!.status, 'needs_follow_up')
  assert.equal(cells[0]!.category, 'broken-access-control')
  assert.equal(cells[0]!.proofGapReason, 'glue:preflight_no_victim_setup')
  assert.equal(escrowEvents.filter(e => e.type === 'v9.lead.refuted').length, 0)

  // (2) Non-AuthZ: the family / coverage cell is the requested class; the kernel sub-oracle rides as oracleId.
  const mass = settleVerifyFindingRejection(
    coverage as never,
    tap,
    { oracle: 'mass_assignment' },
    {
      verified: false,
      mode: 'A',
      failureCode: 'benign_not_distinct',
      rejectedBy: 'kernel:authority_twin_mass_assign',
    },
    ['ex-m'],
    recorded,
  )
  assert.equal(mass?.family, 'mass_assignment')
  assert.equal(mass?.oracleId, 'authority_twin_mass_assign')
  assert.equal(mass?.reason, 'benign_not_distinct')
  assert.equal(mass?.operationKey, 'POST /api/signup')
  assert.equal(cells[1]!.category, 'mass_assignment')

  // (3) Arg-shape / confirmed / Mode D: nothing settles, nothing to report.
  for (const out of [
    { verified: false, mode: 'A', failureCode: 'missing_trace', rejectedBy: 'verify_finding_args' },
    { verified: true, mode: 'A' },
    { verified: false, mode: 'D', failureCode: 'x', rejectedBy: 'kernel:script' },
  ])
    assert.equal(
      settleVerifyFindingRejection(coverage as never, tap, {}, out, ['ex-w'], recorded),
      null,
    )
  assert.equal(cells.length, 2)
})

describe('non-authz host differential choreography: mass_assignment & csrf loopback twins', () => {
  const VALID_COOKIE = 'sid=victim-session-01'
  const VALID_CSRF = 'csrf-secret-token-77'
  // Host-recorded session cookie a cross-site page's browser still attaches (csrf requires SameSite=None).
  const SAMESITE_NONE_SESSION = { 'set-cookie': `${VALID_COOKIE}; Path=/; SameSite=None; Secure` }
  let server: ReturnType<typeof createServer>
  let origin = ''
  let seqCounter = 0

  interface AccountState {
    name: string
    role: string
    bio: string
  }
  interface SignupRecord {
    email: string
    name: string
    isAdmin: boolean
  }

  const accounts = new Map<string, AccountState>()
  const wrapped = new Map<string, { role: string; name: string }>()
  const signupsByFam = new Map<string, Map<string, SignupRecord>>()
  const observedSignupEmails: string[] = []
  const observedProfileBios: string[] = []
  const observedProbeContentTypes: string[] = []
  const boards = new Map<string, { title: string; polluted: Record<string, unknown> }>()
  const GQL_DOC =
    'mutation UpdateMember($id: ID!, $expectedVersion: Int!, $data: MemberInput!) { ok }'
  const observedGqlWrites: Record<string, unknown>[] = []

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }

  const readJsonBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  }

  const makeTransport = (): LiveChoreographTransport => async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers.cookie = VALID_COOKIE
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const bodyText = await resp.text()
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      resHeaders[k] = v
    })
    seqCounter += 1
    return {
      exchangeId: `choreo-ex-${seqCounter}`,
      status: resp.status,
      headers: resHeaders,
      bodyText,
    }
  }

  before(async () => {
    server = createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', origin)
      const [, fam, route] = url.pathname.split('/')
      const authed = req.headers.cookie === VALID_COOKIE
      if (route === 'users') {
        const sub = url.pathname.split('/')[3]
        if (sub === 'me') {
          if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
          const acct = accounts.get(fam!) ?? { name: 'Victim', role: 'user', bio: 'initial' }
          accounts.set(fam!, acct)
          if (req.method === 'GET') return sendJson(res, 200, { ...acct })
          if (req.method === 'PATCH') {
            const body = await readJsonBody(req)
            if (typeof body.name === 'string') acct.name = body.name
            if (fam === 'v' && typeof body.role === 'string') acct.role = body.role
            return sendJson(res, 200, { ...acct })
          }
        }
        if (req.method === 'GET') {
          const store = signupsByFam.get(fam!) ?? new Map<string, SignupRecord>()
          const email = url.searchParams.get('email')
          const rec = email ? store.get(email) : [...store.values()].at(-1)
          return sendJson(
            res,
            200,
            rec ?? { email: 'seed@example.com', name: 'Seed', isAdmin: false },
          )
        }
      }
      if (route === 'wusers') {
        // Envelope-wrapped profile: the restricted field is listed first in the readback (re-rooted under `data`).
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const acct = wrapped.get(fam!) ?? { role: 'user', name: 'Victim' }
        wrapped.set(fam!, acct)
        const view = () => (fam!.endsWith('-bare') ? { role: acct.role } : { ...acct })
        if (req.method === 'GET') return sendJson(res, 200, { data: view() })
        const body = await readJsonBody(req)
        const inner = (body.data ?? {}) as Record<string, unknown>
        const pick = (k: string) => (typeof body[k] === 'string' ? body[k] : inner[k]) as unknown
        if (typeof pick('name') === 'string') acct.name = pick('name') as string
        if (fam!.startsWith('v') && typeof pick('role') === 'string')
          acct.role = pick('role') as string
        return sendJson(res, 200, { data: view() })
      }
      if (route === 'signup' && req.method === 'POST') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const body = await readJsonBody(req)
        const email = String(body.email ?? '')
        const store = signupsByFam.get(fam!) ?? new Map<string, SignupRecord>()
        signupsByFam.set(fam!, store)
        if (!email || store.has(email)) return sendJson(res, 409, { error: 'duplicate_email' })
        observedSignupEmails.push(email)
        const rec: SignupRecord = {
          email,
          name: String(body.name ?? 'User'),
          isAdmin: fam === 'v' ? Boolean(body.isAdmin) : false,
        }
        store.set(email, rec)
        return sendJson(res, 201, rec)
      }
      if (route === 'fprofile') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const acct = accounts.get(fam!) ?? { name: 'Victim', role: 'user', bio: 'initial' }
        accounts.set(fam!, acct)
        if (req.method === 'GET') return sendJson(res, 200, { ...acct })
        if (fam === 'c-origin' && req.headers.origin !== origin)
          return sendJson(res, 403, { error: 'origin_mismatch' })
        const chunks: Buffer[] = []
        for await (const c of req) chunks.push(c as Buffer)
        const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'))
        const bio = form.get('bio')
        if (bio !== null) {
          observedProfileBios.push(bio)
          acct.bio = bio
        }
        return sendJson(res, 200, { ...acct })
      }
      if (route === 'board') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const board = boards.get(fam!) ?? { title: 'Roadmap', polluted: {} }
        boards.set(fam!, board)
        if (req.method === 'POST') {
          const body = await readJsonBody(req)
          if (typeof body.title === 'string') board.title = body.title
          // Vulnerable family: a naive deep merge lets `__proto__` keys surface on every later read.
          const proto = Object.prototype.hasOwnProperty.call(body, '__proto__')
            ? (Object.getOwnPropertyDescriptor(body, '__proto__')!.value as Record<string, unknown>)
            : null
          if (fam === 'v' && proto && typeof proto === 'object')
            Object.assign(board.polluted, proto)
        }
        return sendJson(res, 200, { ...board.polluted, title: board.title })
      }
      if (route === 'jprofile' && req.method === 'OPTIONS') {
        // Preflight is uncredentialed: only the permissive family reflects credentialed JSON CORS.
        const reqOrigin = req.headers.origin ?? ''
        if (fam === 'v-cors' && reqOrigin) {
          res.writeHead(204, {
            'access-control-allow-origin': reqOrigin,
            'access-control-allow-credentials': 'true',
            'access-control-allow-methods': 'POST, PATCH',
            'access-control-allow-headers': 'content-type',
          })
        } else res.writeHead(204, { 'access-control-allow-methods': 'POST' })
        return res.end()
      }
      if (route === 'qprofile' || route === 'nprofile' || route === 'jprofile') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const acct = accounts.get(fam!) ?? { name: 'Victim', role: 'user', bio: 'initial' }
        accounts.set(fam!, acct)
        if (req.method === 'GET') return sendJson(res, 200, { ...acct })
        const ctype = String(req.headers['content-type'] ?? '')
        if (req.headers.origin !== origin) observedProbeContentTypes.push(ctype)
        if (route === 'jprofile' && !ctype.startsWith('application/json'))
          return sendJson(res, 415, { error: 'unsupported_media_type' })
        const body = await readJsonBody(req)
        if (fam === 'c-qtoken' && url.searchParams.get('_csrf') !== VALID_CSRF)
          return sendJson(res, 403, { error: 'csrf_token_invalid' })
        const meta = body.meta as Record<string, unknown> | undefined
        if (fam === 'c-ntoken' && meta?.csrf_token !== VALID_CSRF)
          return sendJson(res, 403, { error: 'csrf_token_invalid' })
        if (typeof body.bio === 'string') {
          observedProfileBios.push(body.bio)
          acct.bio = body.bio
        }
        return sendJson(res, 200, { ...acct })
      }
      if (route === 'profile') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const acct = accounts.get(fam!) ?? { name: 'Victim', role: 'user', bio: 'initial' }
        accounts.set(fam!, acct)
        if (req.method === 'GET') return sendJson(res, 200, { ...acct })
        if (req.method === 'POST') {
          if (fam === 'c-origin' && req.headers.origin !== origin) {
            return sendJson(res, 403, { error: 'origin_mismatch' })
          }
          if (fam === 'c-token' && req.headers['x-csrf-token'] !== VALID_CSRF) {
            return sendJson(res, 403, { error: 'csrf_token_invalid' })
          }
          if (fam === 'c-xrw' && req.headers['x-requested-with'] !== 'XMLHttpRequest') {
            return sendJson(res, 403, { error: 'custom_header_required' })
          }
          const body = await readJsonBody(req)
          if (typeof body.bio === 'string') {
            observedProfileBios.push(body.bio)
            acct.bio = body.bio
          }
          return sendJson(res, 200, { ...acct })
        }
      }
      if (route === 'gql') {
        if (!authed) return sendJson(res, 401, { error: 'unauthenticated' })
        const acct = accounts.get(fam!) ?? { name: 'Victim', role: 'user', bio: 'initial' }
        accounts.set(fam!, acct)
        if (req.method === 'GET') return sendJson(res, 200, { data: { me: { ...acct } } })
        const body = await readJsonBody(req)
        observedGqlWrites.push(body)
        const vars = body.variables as Record<string, unknown> | undefined
        const data = vars?.data as Record<string, unknown> | undefined
        // GraphQL validation: document, non-input variables, and the input object must all stay well-formed.
        const valid =
          body.query === GQL_DOC &&
          vars?.id === 'mem-1' &&
          typeof vars.expectedVersion === 'number' &&
          typeof data?.name === 'string' &&
          (fam !== 'gql-strict' || typeof data.role === 'string')
        if (!valid) return sendJson(res, 200, { errors: [{ message: 'validation failed' }] })
        acct.name = data!.name as string
        if (fam === 'v' && typeof data!.role === 'string') acct.role = data!.role
        return sendJson(res, 200, { data: { updateMember: { ...acct } } })
      }
      sendJson(res, 404, { error: 'not_found' })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  test('mass_assignment: 1 cited variant exchange synthesizes control twin — confirms on vuln, rejects on clean twin', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-ma-single-${fam}`,
        origin,
        method: 'PATCH',
        pathAndQuery: `/${fam}/users/me`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ name: 'Mallory B', role: 'admin' }),
        rawResponseBody: JSON.stringify({
          name: 'Mallory B',
          role: fam === 'v' ? 'admin' : 'user',
        }),
        actor: 'user-a',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: log,
        exchangeIds: [`ex-ma-single-${fam}`],
        transport,
      })
      if (fam === 'v') {
        assert.equal(verdict.verified, true)
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
        assert.equal(verdict.exchangeIds.length, 5)
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('mass_assignment: 2 identical signup exchanges rotate unique email to avoid 409 — confirms on vuln, 0 FP on clean twin', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c'] as const) {
      observedSignupEmails.length = 0
      const seedStore = new Map<string, SignupRecord>([
        ['alice@example.com', { email: 'alice@example.com', name: 'Alice', isAdmin: false }],
      ])
      signupsByFam.set(fam, seedStore)
      const log = new HostFactLog()
      const payload = JSON.stringify({
        email: 'alice@example.com',
        name: 'Alice',
        isAdmin: true,
      })
      log.recordExchange({
        exchangeId: `ex-signup-1-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/signup`,
        status: 201,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: payload,
        rawResponseBody: JSON.stringify({
          email: 'alice@example.com',
          name: 'Alice',
          isAdmin: fam === 'v',
        }),
        actor: 'user-a',
      })
      log.recordExchange({
        exchangeId: `ex-signup-2-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/signup`,
        status: 201,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: payload,
        rawResponseBody: JSON.stringify({
          email: 'alice@example.com',
          name: 'Alice',
          isAdmin: fam === 'v',
        }),
        actor: 'user-a',
      })
      log.recordExchange({
        exchangeId: `ex-signup-rb-${fam}`,
        origin,
        method: 'GET',
        pathAndQuery: `/${fam}/users?email=alice@example.com`,
        status: 200,
        requestHeaders: { cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: null,
        rawResponseBody: JSON.stringify({
          email: 'alice@example.com',
          name: 'Alice',
          isAdmin: fam === 'v',
        }),
        actor: 'user-a',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: log,
        exchangeIds: [`ex-signup-1-${fam}`, `ex-signup-2-${fam}`, `ex-signup-rb-${fam}`],
        transport,
      })
      assert.equal(observedSignupEmails.length, 2)
      assert.notEqual(observedSignupEmails[0], observedSignupEmails[1])
      assert.ok(observedSignupEmails.every(e => /^alice\+kovo_[0-9a-f]+@example\.com$/.test(e)))
      if (fam === 'v') {
        assert.equal(verdict.verified, true)
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('mass_assignment: single-field restricted variant synthesizes benign control from beforeReadback', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-ma-onefield-${fam}`,
        origin,
        method: 'PATCH',
        pathAndQuery: `/${fam}/users/me`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ role: 'admin' }),
        rawResponseBody: JSON.stringify({ name: 'Victim', role: fam === 'v' ? 'admin' : 'user' }),
        actor: 'user-a',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: log,
        exchangeIds: [`ex-ma-onefield-${fam}`],
        transport,
      })
      if (fam === 'v') {
        assert.equal(verdict.verified, true)
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  const rejectWhy = (v: Awaited<ReturnType<typeof verifyNonAuthzFinding>>): string =>
    v.verified ? '' : `${v.failureCode} ${v.reason ?? ''}`
  const runWrapped = async (fam: string, body: Record<string, unknown>) => {
    wrapped.delete(fam)
    const log = new HostFactLog()
    log.recordExchange({
      exchangeId: `ex-ma-wrap-${fam}`,
      origin,
      method: 'PATCH',
      pathAndQuery: `/${fam}/wusers/me`,
      status: 200,
      requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(body),
      rawResponseBody: JSON.stringify({ data: { role: 'user', name: 'Victim' } }),
      actor: 'user-a',
    })
    return verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: [`ex-ma-wrap-${fam}`],
      transport: makeTransport(),
    })
  }

  test('mass_assignment: benign twin never reuses the restricted field re-rooted in the readback envelope (benign_not_distinct class) — TP confirms, 0 FP', async () => {
    const vuln = await runWrapped('v-wrap', { role: 'admin' })
    assert.equal(vuln.verified, true, rejectWhy(vuln))
    assert.equal(vuln.oracleId, 'authority_twin_mass_assign')
    const clean = await runWrapped('c-wrap', { role: 'admin' })
    assert.equal(clean.verified, false)
    assert.equal(clean.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
  })

  test('mass_assignment: restricted value equal to another field value gets a strictly distinct benign value — TP confirms, 0 FP', async () => {
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-ma-dupval-${fam}`,
        origin,
        method: 'PATCH',
        pathAndQuery: `/${fam}/users/me`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ name: 'admin', role: 'admin' }),
        rawResponseBody: JSON.stringify({ name: 'admin', role: fam === 'v' ? 'admin' : 'user' }),
        actor: 'user-a',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: log,
        exchangeIds: [`ex-ma-dupval-${fam}`],
        transport: makeTransport(),
      })
      if (fam === 'v') assert.equal(verdict.verified, true, rejectWhy(verdict))
      else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('mass_assignment: no disjoint writable benign field fails closed with mass_assign_missing_benign_field before any write', async () => {
    for (const fam of ['v-bare', 'c-bare']) {
      const verdict = await runWrapped(fam, { role: 'admin' })
      assert.equal(verdict.verified, false)
      assert.equal(verdict.failureCode, 'mass_assignment_choreography_unavailable')
      assert.match(verdict.reason ?? '', /mass_assign_missing_benign_field/)
      assert.equal(wrapped.get(fam)?.role, 'user', 'preflight must not send the restricted write')
    }
  })

  const writePrincipals =
    (inner: LiveChoreographTransport, seen: string[]): LiveChoreographTransport =>
    async req => {
      if (req.method !== 'GET') seen.push(req.principalId ?? 'anon')
      return inner(req)
    }

  test('mass_assignment: anon + authenticated cited writes re-issue both twins under the authenticated writer — TP confirms, 0 FP', async () => {
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      const seen: string[] = []
      const log = new HostFactLog()
      const write = (id: string, actor: string | null) =>
        log.recordExchange({
          exchangeId: id,
          origin,
          method: 'PATCH',
          pathAndQuery: `/${fam}/users/me`,
          status: actor ? 200 : 401,
          requestHeaders: { 'content-type': 'application/json' },
          responseHeaders: { 'content-type': 'application/json' },
          rawRequestBody: JSON.stringify({ name: 'Mallory B', role: 'admin' }),
          rawResponseBody: JSON.stringify(actor ? { name: 'Mallory B' } : { error: 'x' }),
          actor,
        })
      // Script-run shape: the authenticated member write, then the anonymous write last.
      write(`ex-ma-member-${fam}`, 'org_a_member')
      write(`ex-ma-anon-${fam}`, null)
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: log,
        exchangeIds: [`ex-ma-member-${fam}`, `ex-ma-anon-${fam}`],
        transport: writePrincipals(makeTransport(), seen),
      })
      assert.deepEqual(seen, ['org_a_member', 'org_a_member'])
      if (fam === 'v') assert.equal(verdict.verified, true, JSON.stringify(verdict))
      else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('mass_assignment: anon-only cited write uses a low-priv writer persona, else fails closed with a structured preflight', async () => {
    const anonOnly = (fam: string) => {
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-ma-anononly-${fam}`,
        origin,
        method: 'PATCH',
        pathAndQuery: `/${fam}/users/me`,
        status: 401,
        requestHeaders: { 'content-type': 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ name: 'Mallory B', role: 'admin' }),
        rawResponseBody: JSON.stringify({ error: 'unauthenticated' }),
        actor: null,
      })
      return log
    }
    const writerPersonas = [{ id: 'org_a_member', originAllowlist: [origin] }]
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      const seen: string[] = []
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: anonOnly(fam),
        exchangeIds: [`ex-ma-anononly-${fam}`],
        transport: writePrincipals(makeTransport(), seen),
        writerPersonas,
      })
      assert.deepEqual(seen, ['org_a_member', 'org_a_member'])
      if (fam === 'v') assert.equal(verdict.verified, true, JSON.stringify(verdict))
      else
        assert.ok(
          !verdict.verified &&
            verdict.failureCode === 'authority_twin_mass_assign_restricted_not_persisted',
        )
    }
    const seen: string[] = []
    const none = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: anonOnly('v'),
      exchangeIds: ['ex-ma-anononly-v'],
      transport: writePrincipals(makeTransport(), seen),
      writerPersonas: [{ id: 'org_a_member', originAllowlist: ['https://other.example.invalid'] }],
    })
    assert.equal(none.verified, false)
    assert.equal(none.failureCode, 'mass_assignment_choreography_unavailable')
    assert.ok(!none.verified && /mass_assign_requires_authenticated_actor/.test(none.reason ?? ''))
    assert.ok(!none.verified && none.nextHint.length > 0)
    assert.equal(seen.length, 0)
  })

  test('mass_assignment: GraphQL benign twin strips only the input-object field, keeping document and variables valid', async () => {
    const gqlLog = (fam: string) => {
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-gql-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/gql`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({
          query: GQL_DOC,
          variables: {
            id: 'mem-1',
            expectedVersion: 3,
            data: { name: 'Mallory B', role: 'ADMIN' },
          },
        }),
        rawResponseBody: JSON.stringify({ data: { updateMember: { name: 'Mallory B' } } }),
        actor: 'org_a_member',
      })
      return log
    }
    for (const fam of ['v', 'c'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      observedGqlWrites.length = 0
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'mass_assignment',
        factLog: gqlLog(fam),
        exchangeIds: [`ex-gql-${fam}`],
        transport: makeTransport(),
      })
      assert.equal(observedGqlWrites.length, 2)
      const [benign, probe] = observedGqlWrites as Array<{
        query: string
        variables: { id: string; expectedVersion: number; data: Record<string, unknown> }
      }>
      assert.equal(benign!.query, GQL_DOC)
      assert.equal(benign!.variables.id, 'mem-1')
      assert.equal(benign!.variables.expectedVersion, 3)
      assert.equal(typeof benign!.variables.data.name, 'string')
      assert.equal(benign!.variables.data.role, undefined)
      assert.equal(probe!.query, GQL_DOC)
      assert.equal(probe!.variables.data.role, 'ADMIN')
      // The benign control is now accepted; the twin never confirms on the clean target (0 FP).
      assert.ok(
        verdict.verified ||
          verdict.failureCode !== 'authority_twin_mass_assign_benign_control_failed',
      )
      if (fam === 'c') assert.equal(verdict.verified, false)
    }
    accounts.set('gql-strict', { name: 'Victim', role: 'user', bio: 'initial' })
    const strict = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: gqlLog('gql-strict'),
      exchangeIds: ['ex-gql-gql-strict'],
      transport: makeTransport(),
    })
    assert.equal(strict.verified, false)
    assert.equal(strict.failureCode, 'mass_assignment_choreography_unavailable')
    assert.ok(!strict.verified && /GraphQL errors/.test(strict.reason ?? ''))
  })

  test('csrf: injects host-minted high-entropy token into low-entropy leaf — confirms on vuln, 0 FP on Origin/token/bearer twins', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c-origin', 'c-token'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      observedProfileBios.length = 0
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-csrf-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/profile`,
        status: 200,
        requestHeaders: {
          'content-type': 'application/json',
          cookie: VALID_COOKIE,
          ...(fam === 'c-token' ? { 'x-csrf-token': VALID_CSRF } : {}),
        },
        responseHeaders: { 'content-type': 'application/json', ...SAMESITE_NONE_SESSION },
        rawRequestBody: JSON.stringify({ bio: 'hi' }),
        rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
        actor: 'victim',
        ambientAuth: 'cookie',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'csrf',
        factLog: log,
        exchangeIds: [`ex-csrf-${fam}`],
        transport,
      })
      if (fam === 'v') {
        assert.equal(verdict.verified, true)
        assert.equal(verdict.oracleId, 'csrf_bypass')
        assert.ok(
          observedProfileBios.some(b => /^kovo_csrf_[0-9a-f]{16,}$/.test(b)),
          `expected host-minted kovo_csrf_<16+hex> token in ${JSON.stringify(observedProfileBios)}`,
        )
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'csrf_bypass_probe_rejected')
      }
    }

    // Header/bearer-authenticated route must fail closed (credential_not_ambient) even on /v/profile.
    accounts.set('v', { name: 'Victim', role: 'user', bio: 'initial' })
    const bearerLog = new HostFactLog()
    bearerLog.recordExchange({
      exchangeId: 'ex-csrf-bearer',
      origin,
      method: 'POST',
      pathAndQuery: '/v/profile',
      status: 200,
      requestHeaders: {
        'content-type': 'application/json',
        authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig',
      },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ bio: 'hi' }),
      rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
      actor: 'victim',
      ambientAuth: 'bearer',
    })
    const bearerVerdict = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'csrf',
      factLog: bearerLog,
      exchangeIds: ['ex-csrf-bearer'],
      transport,
    })
    assert.equal(bearerVerdict.verified, false)
    assert.equal(bearerVerdict.failureCode, 'csrf_bypass_credential_not_ambient')
  })

  test('choreography fails closed before network I/O when JSON nests past VERIFY_PAYLOAD_MAX_LEAF_DEPTH', async () => {
    let sent = 0
    const spyTransport: LiveChoreographTransport = async () => {
      sent += 1
      throw new Error('should_not_send')
    }
    let body: unknown = 'leaf'
    for (let i = 0; i <= VERIFY_PAYLOAD_MAX_LEAF_DEPTH; i++) body = { [`k${i}`]: body }
    const log = new HostFactLog()
    log.recordExchange({
      exchangeId: 'ex-deep',
      origin,
      method: 'POST',
      pathAndQuery: '/v/profile',
      status: 200,
      requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(body),
      rawResponseBody: '{}',
      actor: 'victim',
      ambientAuth: 'cookie',
    })
    const ma = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: ['ex-deep'],
      transport: spyTransport,
    })
    assert.equal(ma.verified, false)
    assert.equal(ma.failureCode, 'payload_leaf_depth_exceeded')
    const csrf = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'csrf',
      factLog: log,
      exchangeIds: ['ex-deep'],
      transport: spyTransport,
    })
    assert.equal(csrf.verified, false)
    assert.equal(csrf.failureCode, 'payload_leaf_depth_exceeded')
    assert.equal(sent, 0)
  })

  test('executeVerifyFinding forwards deps.transport to mass_assignment and csrf choreographies', async () => {
    const transport = makeTransport()
    accounts.set('v', { name: 'Victim', role: 'user', bio: 'initial' })
    const log = new HostFactLog()
    log.recordExchange({
      exchangeId: 'ex-vf-ma',
      origin,
      method: 'PATCH',
      pathAndQuery: '/v/users/me',
      status: 200,
      requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ name: 'Mallory C', role: 'admin' }),
      rawResponseBody: JSON.stringify({ name: 'Mallory C', role: 'admin' }),
      actor: 'user-a',
    })
    log.recordExchange({
      exchangeId: 'ex-vf-csrf',
      origin,
      method: 'POST',
      pathAndQuery: '/v/profile',
      status: 200,
      requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
      responseHeaders: { 'content-type': 'application/json', ...SAMESITE_NONE_SESSION },
      rawRequestBody: JSON.stringify({ bio: 'ok' }),
      rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'ok' }),
      actor: 'victim',
      ambientAuth: 'cookie',
    })
    const maRes = await executeVerifyFinding(
      { oracle: 'mass_assignment', exchangeIds: ['ex-vf-ma'] },
      { factLog: log, personas: new Map(), transport, restrictedFieldPremises: MA_PREMISES },
    )
    assert.equal(maRes.verified, true)
    assert.equal(maRes.oracleId, 'authority_twin_mass_assign')
    const csrfRes = await executeVerifyFinding(
      { oracle: 'csrf', exchangeIds: ['ex-vf-csrf'] },
      { factLog: log, personas: new Map(), transport },
    )
    assert.equal(csrfRes.verified, true)
    assert.equal(csrfRes.oracleId, 'csrf_bypass')
  })

  test('csrf: form-encoded write gets a host-minted canary — confirms on vuln, 0 FP on Origin twin', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c-origin'] as const) {
      accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
      observedProfileBios.length = 0
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-fcsrf-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/fprofile`,
        status: 200,
        requestHeaders: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: VALID_COOKIE,
        },
        responseHeaders: { 'content-type': 'application/json', ...SAMESITE_NONE_SESSION },
        rawRequestBody: 'bio=hi',
        rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
        actor: 'victim',
        ambientAuth: 'cookie',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'csrf',
        factLog: log,
        exchangeIds: [`ex-fcsrf-${fam}`],
        transport,
      })
      if (fam === 'v') {
        assert.ok(verdict.verified && verdict.oracleId === 'csrf_bypass', JSON.stringify(verdict))
        assert.ok(observedProfileBios.some(b => /^kovo_csrf_[0-9a-f]{20}$/.test(b)))
      } else {
        assert.ok(
          !verdict.verified && verdict.failureCode === 'csrf_bypass_probe_rejected',
          JSON.stringify(verdict),
        )
      }
    }
  })

  const csrfVerdict = async (
    fam: string,
    route: string,
    opts: {
      readonly query?: string
      readonly body: Record<string, unknown>
      readonly headers?: Record<string, string>
    },
  ) => {
    accounts.set(fam, { name: 'Victim', role: 'user', bio: 'initial' })
    observedProfileBios.length = 0
    observedProbeContentTypes.length = 0
    const log = new HostFactLog()
    log.recordExchange({
      exchangeId: `ex-bh3-${fam}-${route}`,
      origin,
      method: 'POST',
      pathAndQuery: `/${fam}/${route}${opts.query ?? ''}`,
      status: 200,
      requestHeaders: {
        'content-type': 'application/json',
        cookie: VALID_COOKIE,
        ...opts.headers,
      },
      responseHeaders: { 'content-type': 'application/json', ...SAMESITE_NONE_SESSION },
      rawRequestBody: JSON.stringify(opts.body),
      rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
      actor: 'victim',
      ambientAuth: 'cookie',
    })
    return verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'csrf',
      factLog: log,
      exchangeIds: [`ex-bh3-${fam}-${route}`],
      transport: makeTransport(),
    })
  }

  test('csrf: query-string and nested-body anti-forgery tokens are stripped from the probe — protected twins reject (0 FP)', async () => {
    const q = await csrfVerdict('c-qtoken', 'qprofile', {
      query: `?_csrf=${VALID_CSRF}&view=full`,
      body: { bio: 'hi' },
    })
    assert.ok(!q.verified && q.failureCode === 'csrf_bypass_probe_rejected', JSON.stringify(q))
    const n = await csrfVerdict('c-ntoken', 'nprofile', {
      body: { meta: { csrf_token: VALID_CSRF }, bio: 'hi' },
    })
    assert.ok(!n.verified && n.failureCode === 'csrf_bypass_probe_rejected', JSON.stringify(n))
    // Same routes without enforcement: the token-carrying citation still confirms (stripping is not over-eager).
    const vq = await csrfVerdict('v', 'qprofile', {
      query: `?_csrf=${VALID_CSRF}`,
      body: { meta: { csrf_token: VALID_CSRF }, bio: 'hi' },
    })
    assert.ok(vq.verified && vq.oracleId === 'csrf_bypass', JSON.stringify(vq))
  })

  test('csrf: custom non-safelisted headers are never forwarded on the cross-origin probe (0 FP)', async () => {
    const v = await csrfVerdict('c-xrw', 'profile', {
      body: { bio: 'hi' },
      headers: { 'x-requested-with': 'XMLHttpRequest', 'x-custom-token': 'abc' },
    })
    assert.ok(!v.verified && v.failureCode === 'csrf_bypass_probe_rejected', JSON.stringify(v))
  })

  test('csrf: JSON-only cookie app denying credentialed CORS preflight fails closed; permissive CORS confirms', async () => {
    const denied = await csrfVerdict('c-json', 'jprofile', { body: { bio: 'hi' } })
    assert.ok(!denied.verified, JSON.stringify(denied))
    if (!denied.verified) {
      assert.equal(denied.failureCode, 'csrf_choreography_unavailable')
      assert.match(denied.reason ?? '', /csrf_preflight_protected/)
    }
    assert.ok(!observedProbeContentTypes.some(ct => ct.startsWith('application/json')))

    const permissive = await csrfVerdict('v-cors', 'jprofile', { body: { bio: 'hi' } })
    assert.ok(
      permissive.verified && permissive.oracleId === 'csrf_bypass',
      JSON.stringify(permissive),
    )
    assert.ok(observedProbeContentTypes.includes('application/json'))
  })

  test('csrf: vulnerable cookie app accepting text/plain JSON confirms via a preflight-free probe (TP)', async () => {
    const v = await csrfVerdict('v', 'nprofile', { body: { bio: 'hi' } })
    assert.ok(v.verified && v.oracleId === 'csrf_bypass', JSON.stringify(v))
    assert.deepEqual(observedProbeContentTypes, ['text/plain'])
  })

  test('csrf: unbuildable choreography fails closed with csrf_choreography_unavailable (never canary:"")', async () => {
    let sent = 0
    const base = makeTransport()
    const spy: LiveChoreographTransport = async req => {
      sent += 1
      return base(req)
    }
    const log = new HostFactLog()
    const rec = (exchangeId: string, method: string, body: string | null) =>
      log.recordExchange({
        exchangeId,
        origin,
        method,
        pathAndQuery: '/v/profile',
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json', ...SAMESITE_NONE_SESSION },
        rawRequestBody: body,
        rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
        actor: 'victim',
        ambientAuth: 'cookie',
      })
    rec('ex-get-only', 'GET', null)
    rec('ex-numeric', 'POST', JSON.stringify({ count: 3 }))
    const cases = [
      { ids: ['ex-get-only'], transport: spy, reason: /no cited state-changing exchange/ },
      { ids: ['ex-numeric'], transport: spy, reason: /no free-text string field/ },
      { ids: ['ex-numeric'], transport: undefined, reason: /no live transport/ },
    ]
    for (const c of cases) {
      const v = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'csrf',
        factLog: log,
        exchangeIds: c.ids,
        ...(c.transport ? { transport: c.transport } : {}),
      })
      assert.ok(!v.verified, JSON.stringify(v))
      if (v.verified) continue
      assert.equal(v.failureCode, 'csrf_choreography_unavailable')
      assert.equal(v.rejectedBy, 'witness_replay')
      assert.match(v.reason ?? '', c.reason)
      assert.ok(v.nextHint.trim().length > 0 && !/weak_canary/.test(v.failureCode))
    }
    // The GET-only citation never touched the network; the numeric write stopped before the cross-origin probe.
    assert.ok(sent <= 3, `sent ${sent}`)
  })

  test('prototype_pollution: host canary under __proto__ confirms on vuln, clean twin rejects (0 FP)', async () => {
    const transport = makeTransport()
    for (const fam of ['v', 'c'] as const) {
      boards.delete(fam)
      const log = new HostFactLog()
      log.recordExchange({
        exchangeId: `ex-pp-${fam}`,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/board`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: '{"title":"Roadmap","__proto__":{"isAdmin":"yes"}}',
        rawResponseBody: JSON.stringify({ title: 'Roadmap' }),
        actor: 'victim',
      })
      const verdict = await verifyNonAuthzFinding({
        restrictedFieldPremises: MA_PREMISES,
        oracle: 'prototype_pollution',
        factLog: log,
        exchangeIds: [`ex-pp-${fam}`],
        transport,
      })
      if (fam === 'v') {
        assert.ok(
          verdict.verified && verdict.oracleId === 'authority_twin_mass_assign',
          JSON.stringify(verdict),
        )
        assert.match(String(boards.get('v')!.polluted.isAdmin), /^kovo_pp_[0-9a-f]{20}$/)
      } else {
        assert.ok(
          !verdict.verified &&
            verdict.failureCode === 'authority_twin_mass_assign_restricted_not_persisted',
          JSON.stringify(verdict),
        )
      }
    }
    // Host-side prototype stays untouched by the own-property JSON-path edits.
    assert.equal(({} as Record<string, unknown>).isAdmin, undefined)
    const noProto = new HostFactLog()
    noProto.recordExchange({
      exchangeId: 'ex-pp-none',
      origin,
      method: 'POST',
      pathAndQuery: '/v/board',
      status: 200,
      requestHeaders: { 'content-type': 'application/json', cookie: VALID_COOKIE },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ title: 'Roadmap' }),
      rawResponseBody: JSON.stringify({ title: 'Roadmap' }),
      actor: 'victim',
    })
    const none = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'prototype_pollution',
      factLog: noProto,
      exchangeIds: ['ex-pp-none'],
      transport,
    })
    assert.ok(
      !none.verified && none.failureCode === 'prototype_pollution_choreography_unavailable',
      JSON.stringify(none),
    )
  })
})
