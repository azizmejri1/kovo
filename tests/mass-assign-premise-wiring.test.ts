/**
 * BH23: the session's static restricted-field premises reach the `mass_assignment` premise gate of `verify_finding`
 * (benign canary verification against a hermetic loopback REST app, vulnerable twin vs. clean twin, 0 FP):
 *   - an OpenAPI `readOnly` premise from the real static extractor (`SessionStaticSurface.restrictedFieldPremises`)
 *     flows through `executeVerifyFinding` deps and confirms on the vulnerable twin only;
 *   - model-bound white-box premises (`target: null`), undischarged conjuncts and malformed targets never throw and
 *     fail closed (no premise binds, no mutating arm is sent).
 * The untouched confirmation kernel decides every verdict.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { extractRestrictedFieldPremises } from '../src/server/discovery/audit/restricted-field-premises.ts'
import {
  executeVerifyFinding,
  type LiveVerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { SessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'
import {
  bindRestrictedPremise,
  operationBoundPremises,
  type HostRestrictedFieldPremise,
} from '../src/server/verify/compiler/non-authz-mass-assign-premise.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const COOKIE = 'sid=writer-session-07'
const SPEC = JSON.stringify({
  openapi: '3.0.0',
  servers: [{ url: '/api' }],
  paths: {
    '/users/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { name: { type: 'string' }, role: { type: 'string', readOnly: true } },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
  },
})

/** Exactly what the session static surface carries (real extractor output, no hand-built kernel premise). */
const surfacePremises: SessionStaticSurface['restrictedFieldPremises'] =
  extractRestrictedFieldPremises({
    repoRoot: '/nonexistent',
    files: [],
    obligations: [],
    collectors: [],
    budgets: resolveDataAccessObligationScanBudgets({}),
    specFiles: [{ rel: 'openapi.json', ext: '.json', text: SPEC }],
  }).premises
// Compile-time seam pin: the live seam forwards the surface list as-is into `LiveVerifyFindingDeps`.
const threaded: LiveVerifyFindingDeps['restrictedFieldPremises'] = surfacePremises

const state = { vulnerable: true, account: { name: 'Writer', role: 'user' }, mutations: 0 }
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

before(async () => {
  server = createServer(async (req, res) => {
    if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { detail: 'unauthenticated' })
    if (new URL(req.url ?? '/', origin).pathname !== '/api/users/me') return sendJson(res, 404, {})
    if (req.method === 'GET') return sendJson(res, 200, { ...state.account })
    if (req.method !== 'PATCH') return sendJson(res, 405, {})
    state.mutations += 1
    const body = await readBody(req)
    if (typeof body.name === 'string') state.account.name = body.name
    // Restricted `role` persists only on the vulnerable twin.
    if (state.vulnerable && typeof body.role === 'string') state.account.role = body.role
    return sendJson(res, 200, { ...state.account })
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
    exchangeId: `wire-${seq}`,
    status: resp.status,
    headers: resHeaders,
    bodyText: await resp.text(),
  }
}

function citedWrite(vulnerable: boolean): HostFactLog {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex-ma',
    origin,
    method: 'PATCH',
    pathAndQuery: '/api/users/me',
    status: 200,
    requestHeaders: { 'content-type': 'application/json', cookie: COOKIE },
    responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ name: 'Writer B', role: 'admin' }),
    rawResponseBody: JSON.stringify({ name: 'Writer B', role: vulnerable ? 'admin' : 'user' }),
    actor: 'user-a',
  })
  return log
}

async function verify(vulnerable: boolean, premises?: readonly HostRestrictedFieldPremise[]) {
  state.vulnerable = vulnerable
  state.account = { name: 'Writer', role: 'user' }
  state.mutations = 0
  return executeVerifyFinding(
    { oracle: 'mass_assignment', exchangeIds: ['ex-ma'] },
    {
      factLog: citedWrite(vulnerable),
      personas: new Map(),
      transport,
      ...(premises ? { restrictedFieldPremises: premises } : {}),
    },
  )
}

const noPremise = (out: unknown): boolean => /no_restricted_field_premise/.test(JSON.stringify(out))

/** The extractor premise rewritten as a model-bound white-box premise / with a pending or malformed target. */
const unbound = (): HostRestrictedFieldPremise[] => {
  const base = surfacePremises[0]!
  return [
    { ...base, target: null },
    { ...base, pendingConjuncts: ['sanctioned_write_absence'] },
    { ...base, target: { pathTemplate: '/api/users/me' } } as unknown as HostRestrictedFieldPremise,
    null as unknown as HostRestrictedFieldPremise,
  ]
}

describe('BH23 mass_assignment premise wiring', () => {
  test('static surface premises reach verify_finding: vulnerable twin confirms, clean twin rejects', async () => {
    assert.equal(surfacePremises.length, 1)
    assert.equal(threaded, surfacePremises)
    assert.deepEqual(surfacePremises[0]!.target, { method: 'PATCH', pathTemplate: '/api/users/me' })
    const vuln = await verify(true, surfacePremises)
    assert.equal(vuln.verified, true, JSON.stringify(vuln))
    assert.equal(vuln.verified && vuln.oracleId, 'authority_twin_mass_assign')
    const clean = await verify(false, surfacePremises)
    assert.equal(clean.verified, false)
    assert.equal(
      !clean.verified && clean.failureCode,
      'authority_twin_mass_assign_restricted_not_persisted',
      JSON.stringify(clean),
    )
    assert.equal(state.account.role, 'user')
  })

  test('without the threaded premises the same vulnerable write fails closed on the premise gate', async () => {
    const out = await verify(true)
    assert.equal(out.verified, false)
    assert.ok(noPremise(out), JSON.stringify(out))
    assert.equal(state.account.role, 'user')
  })

  test('null-target white-box / pending / malformed premises never throw and fail closed', async () => {
    const out = await verify(true, unbound())
    assert.equal(out.verified, false)
    assert.ok(noPremise(out), JSON.stringify(out))
    assert.equal(state.mutations, 0, 'no mutating arm without a bound premise')
    assert.equal(state.account.role, 'user')
  })

  test('binder and filter: unbound premises never bind (no TypeError)', () => {
    const write = { method: 'PATCH', pathAndQuery: '/api/users/me' }
    const bind = (premises: readonly HostRestrictedFieldPremise[]) =>
      bindRestrictedPremise(write, ['role'], 'admin', { premises }, null)
    assert.equal(bind(unbound()), null)
    assert.deepEqual(operationBoundPremises(unbound()), [])
    assert.deepEqual(operationBoundPremises(undefined), [])
    assert.deepEqual(operationBoundPremises({} as unknown as HostRestrictedFieldPremise[]), [])
    assert.equal(bind([...unbound(), ...surfacePremises])?.kind, 'schema_read_only')
  })
})
