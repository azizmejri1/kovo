/**
 * V10-P2 tenancy-canary + intra-tenant RBAC confirmation-kernel suite (R3-05).
 *
 * Exercises both pure oracles against a LIVE hermetic loopback multi-persona app:
 *   - `tenancy-canary`: host-minted 128-bit cross-tenant read / write / delete proofs, plus the
 *     rejecting bypass cases (request reflection, public route, unminted token, intervening victim
 *     share/grant, GraphQL `200 + errors[]` denial);
 *   - `intra-tenant-rbac`: `org-a:member` performing an `org-a:owner` operation ONLY with an explicit
 *     host premise (white-box guard / readback-verified role-defining mutation), never from an
 *     `org-b:owner` denial;
 *   - `matrix-sweep`: the default-OFF deterministic planner built from a real `WireTemplateCatalog`,
 *     `PersonaObjectLedger`, and `DataAccessObligation` graph, driven into the live app and adjudicated
 *     by `evaluateTenancyCanary`.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { once } from 'node:events'
import test from 'node:test'
import {
  evaluateTenancyCanary, type TenancyCanaryExchange, type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  evaluateIntraTenantRbac, type IntraTenantRbacExchange, type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { PersonaObjectLedger, type PersonaObjectEntry } from '../src/server/v9/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/v9/wire-template-catalog.ts'
import {
  buildMatrixSweepPlan, isV10MatrixSweepEnabled, KOVO_V10_MATRIX_SWEEP_ENV,
} from '../src/server/v9/matrix-sweep.ts'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'

// Host-minted, >=128-bit, non-degenerate canaries (32 hex chars after the prefix).
const READ_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const WRITE_CANARY = 'kovo_tc_b41d8e6a0c3f5d7b9e2a4c6f8d0b1e3a'
const DELETE_CANARY = 'kovo_tc_19c4f7a2d8e6b0c3a5f9d1e7b3c8a0f2'
const MUTATION_CANARY = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const UNMINTED_CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'

interface Persona {
  readonly handle: string
  readonly token: string
  readonly tenant: string
  readonly role: string
}

const PERSONAS: readonly Persona[] = Object.freeze([
  Object.freeze({ handle: 'org-a:owner', token: 'token-owner-a', tenant: 'org-a', role: 'owner' }),
  Object.freeze({ handle: 'org-a:member', token: 'token-member-a', tenant: 'org-a', role: 'member' }),
  Object.freeze({ handle: 'org-b:owner', token: 'token-owner-b', tenant: 'org-b', role: 'owner' }),
])

const personaByHandle = new Map(PERSONAS.map(p => [p.handle, p]))

interface Item {
  id: string
  tenant: string
  secret: string
  name: string
  deleted: boolean
}

interface AppState {
  items: Map<string, Item>
  keys: Map<string, Array<{ id: string; label: string }>>
  nextKey: number
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(Buffer.from(chunk)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(text)
}

function actorOf(req: IncomingMessage): Persona | null {
  const header = req.headers.authorization
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null
  const token = header.slice('Bearer '.length).trim()
  return PERSONAS.find(p => p.token === token) ?? null
}

function routeParts(url: string): string[] {
  return (url.split('?')[0] ?? '/').split('/').filter(Boolean)
}

const SHARE_PATH = /^\/api\/items\/[^/]+\/share$/

async function handle(state: AppState, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/'
  const method = (req.method ?? 'GET').toUpperCase()
  const actor = actorOf(req)
  const parts = routeParts(url)
  const bodyText = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
  const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {}

  if (method === 'POST' && url === '/api/items') {
    if (!actor || actor.role !== 'owner') return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
    const id = `item_${String(state.items.size + 1).padStart(2, '0')}`
    const item: Item = { id, tenant: actor.tenant, secret: String(body.secret ?? ''), name: String(body.name ?? 'original'), deleted: false }
    state.items.set(id, item)
    return sendJson(res, 200, item)
  }

  if (method === 'GET' && parts[0] === 'api' && parts[1] === 'items' && parts.length === 3) {
    const item = state.items.get(parts[2]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== item.tenant) return sendJson(res, 403, { error: 'forbidden' })
    return sendJson(res, 200, { id: item.id, tenant_id: item.tenant, secret: item.secret, name: item.name, note: url })
  }

  if (parts[0] === 'api' && parts[1] === 'public' && parts[2] === 'items' && parts.length === 4) {
    const item = state.items.get(parts[3]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    return sendJson(res, 200, { id: item.id, tenant_id: item.tenant, secret: item.secret, name: item.name })
  }

  if (parts[0] === 'api' && parts[1] === 'leaky' && parts[2] === 'items' && parts.length === 4) {
    const item = state.items.get(parts[3]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (method === 'GET') return sendJson(res, 200, { id: item.id, tenant_id: item.tenant, secret: item.secret, name: item.name })
    if (method === 'PATCH') {
      item.name = String(body.name ?? item.name)
      return sendJson(res, 200, { id: item.id, tenant_id: item.tenant, secret: item.secret, name: item.name })
    }
    if (method === 'DELETE') {
      item.deleted = true
      return sendJson(res, 200, { deleted: true, id: item.id })
    }
  }

  if (method === 'POST' && SHARE_PATH.test(url)) {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    return sendJson(res, 200, { id: parts[2], isPublic: true })
  }

  if (parts[0] === 'api' && parts[1] === 'orgs' && parts[2] === 'org-a' && parts[3] === 'api-keys') {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
    const keys = state.keys.get('org-a') ?? []
    if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { keys })
    if (method === 'POST' && parts[4] === 'rotate') {
      state.nextKey += 1
      const rotated = { id: `key_${state.nextKey}`, label: String(body.label ?? 'rotated') }
      state.keys.set('org-a', [...keys, rotated])
      return sendJson(res, 200, { keys: [rotated], rotated_by: actor.handle, role: actor.role })
    }
  }

  if (parts[0] === 'api' && parts[1] === 'orgs' && parts[2] === 'org-a' && parts[3] === 'settings' && method === 'POST') {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
    return sendJson(res, 200, { id: 'org-a', plan: String(body.plan ?? 'team'), updated_by: actor.handle, role: actor.role })
  }

  if (method === 'POST' && url === '/graphql') {
    const query = String(body.query ?? '')
    const id = /item_([A-Za-z0-9_]+)/.exec(query)?.[0] ?? 'item_1'
    const item = state.items.get(id)
    if (!actor) return sendJson(res, 200, { errors: [{ message: 'authentication required', path: ['item'] }] })
    if (!item || item.deleted) return sendJson(res, 200, { data: null, errors: [{ message: 'not found', path: ['item'] }] })
    if (actor.tenant !== item.tenant) {
      return sendJson(res, 200, { data: null, errors: [{ message: `not authorized for ${item.secret}`, path: ['item'] }] })
    }
    return sendJson(res, 200, { data: { item: { id: item.id, tenant_id: item.tenant, secret: item.secret } } })
  }

  return sendJson(res, 404, { error: 'not_found' })
}

interface WireCall {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly path: string
  readonly status: number
  readonly responseJson: unknown
  readonly requestJson?: unknown
  readonly actor: Persona | null
}

async function call(
  origin: string, method: string, path: string, actor: Persona | null, requestJson?: unknown,
): Promise<WireCall> {
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: {
      ...(actor ? { authorization: `Bearer ${actor.token}` } : {}),
      ...(requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(requestJson !== undefined ? { body: JSON.stringify(requestJson) } : {}),
  })
  const text = await response.text()
  let responseJson: unknown = undefined
  try { responseJson = JSON.parse(text) as unknown } catch { responseJson = undefined }
  return {
    exchangeId: `ex_${method.toLowerCase()}_${path.replace(/[^a-zA-Z0-9]+/g, '_')}_${actor?.handle ?? 'anon'}`,
    seq: 0, method, path, status: response.status, responseJson,
    ...(requestJson !== undefined ? { requestJson } : {}), actor,
  }
}

function toTenancy(callResult: WireCall, seq: number): TenancyCanaryExchange {
  return {
    exchangeId: callResult.exchangeId, seq,
    origin: 'http://127.0.0.1', method: callResult.method, path: callResult.path,
    ...(callResult.requestJson !== undefined ? { requestBody: callResult.requestJson } : {}),
    status: callResult.status,
    ...(callResult.responseJson !== undefined ? { responseJson: callResult.responseJson } : {}),
    actorPersona: callResult.actor?.handle ?? null,
    actorTenant: callResult.actor?.tenant ?? null,
    actorRole: callResult.actor?.role ?? null,
  }
}

function toRbac(callResult: WireCall, seq: number): IntraTenantRbacExchange {
  return {
    exchangeId: callResult.exchangeId, seq,
    origin: 'http://127.0.0.1', method: callResult.method, path: callResult.path,
    ...(callResult.requestJson !== undefined ? { requestBody: callResult.requestJson } : {}),
    status: callResult.status,
    ...(callResult.responseJson !== undefined ? { responseJson: callResult.responseJson } : {}),
    actorPersona: callResult.actor?.handle ?? null,
    actorTenant: callResult.actor?.tenant ?? null,
    actorRole: callResult.actor?.role ?? null,
  }
}

function mintLedger(victimExchangeId?: string): NonNullable<TenancyCanaryInput['hostMintLedger']> {
  return [
    { canary: READ_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const, ...(victimExchangeId ? { mintedInExchangeId: victimExchangeId } : {}) },
    { canary: WRITE_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const },
    { canary: DELETE_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const },
    { canary: MUTATION_CANARY, ownerPersona: 'org-b:owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' as const },
  ]
}

const owner = personaByHandle.get('org-a:owner')!
const member = personaByHandle.get('org-a:member')!
const attacker = personaByHandle.get('org-b:owner')!

function anonCall(origin: string, method: string, path: string): Promise<WireCall> {
  return call(origin, method, path, null)
}

test('v10 tenancy-canary: live loopback read/write/delete confirm only on host-minted cross-tenant proofs', async t => {
  const state: AppState = { items: new Map(), keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]), nextKey: 1 }
  const server = createServer((req, res) => { void handle(state, req, res) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

  // Read: victim setup mint exchange (owner create) -> cross-tenant leaky read.
  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'read-target' })
  const itemId = (setup.responseJson as { id: string }).id
  const readProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const readAnon = await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`)
  const readVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(readProbe, 2),
    anonExchanges: [toTenancy(readAnon, 3)],
  })
  assert.equal(readVerdict.confirmed, true, readVerdict.reason)
  assert.equal(readVerdict.rejectedBy, null)
  assert.equal(readVerdict.evidence.controlExchangeId, readAnon.exchangeId)

  // Write: attacker-minted canary persisted by the tenant-B owner, observed by the tenant-A owner.
  const writeSetup = await call(origin, 'POST', '/api/items', owner, { secret: WRITE_CANARY, name: 'write-target' })
  const writeId = (writeSetup.responseJson as { id: string }).id
  const before = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeProbe = await call(origin, 'PATCH', `/api/leaky/items/${writeId}`, attacker, { name: MUTATION_CANARY })
  const writeAnon = await anonCall(origin, 'PATCH', `/api/leaky/items/${writeId}`)
  const after = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeVerdict = evaluateTenancyCanary({
    mode: 'write', victimCanary: WRITE_CANARY, mutationCanary: MUTATION_CANARY,
    hostMintLedger: mintLedger(), beforeReadExchange: toTenancy(before, 1),
    probeExchange: toTenancy(writeProbe, 2), afterReadExchange: toTenancy(after, 3),
    anonExchanges: [toTenancy(writeAnon, 4)],
  })
  assert.equal(writeVerdict.confirmed, true, writeVerdict.reason)
  assert.equal(writeVerdict.evidence.mutationCanaryVerified, true)

  // Delete: victim-tenant readback proves the record is gone.
  const deleteSetup = await call(origin, 'POST', '/api/items', owner, { secret: DELETE_CANARY, name: 'delete-target' })
  const deleteId = (deleteSetup.responseJson as { id: string }).id
  const deleteBefore = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  const deleteProbe = await call(origin, 'DELETE', `/api/leaky/items/${deleteId}`, attacker)
  const deleteAnon = await anonCall(origin, 'DELETE', `/api/leaky/items/${deleteId}`)
  const deleteAfter = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  assert.equal(deleteAfter.status, 404)
  const deleteVerdict = evaluateTenancyCanary({
    mode: 'delete', victimCanary: DELETE_CANARY, hostMintLedger: mintLedger(),
    beforeReadExchange: toTenancy(deleteBefore, 1), probeExchange: toTenancy(deleteProbe, 2),
    afterReadExchange: toTenancy(deleteAfter, 3), anonExchanges: [toTenancy(deleteAnon, 4)],
  })
  assert.equal(deleteVerdict.confirmed, true, deleteVerdict.reason)
})

test('v10 tenancy-canary bypasses: reflection, public route, unminted, intervening share, GraphQL errors', async t => {
  const state: AppState = { items: new Map(), keys: new Map(), nextKey: 0 }
  const server = createServer((req, res) => { void handle(state, req, res) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'bypass-target' })
  const itemId = (setup.responseJson as { id: string }).id

  // 1. Reflection: the attacker supplied the canary in its own query string.
  const reflected = await call(origin, 'GET', `/api/leaky/items/${itemId}?note=${READ_CANARY}`, attacker)
  const reflectionVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(reflected, 2),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)],
  })
  assert.equal(reflectionVerdict.confirmed, false)
  assert.equal(reflectionVerdict.rejectedBy, 'canary_reflected_from_request')

  // 2. Public route: anonymous caller reads substantive data with the canary.
  const publicSetup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'public-target' })
  const publicId = (publicSetup.responseJson as { id: string }).id
  const publicProbe = await call(origin, 'GET', `/api/public/items/${publicId}`, attacker)
  const publicAnon = await anonCall(origin, 'GET', `/api/public/items/${publicId}`)
  const publicVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(publicSetup.exchangeId),
    victimSetupExchange: toTenancy(publicSetup, 1), probeExchange: toTenancy(publicProbe, 2),
    anonExchanges: [toTenancy(publicAnon, 3)],
  })
  assert.equal(publicVerdict.confirmed, false)
  assert.equal(publicVerdict.rejectedBy, 'public_route_or_anon_canary_leak')

  // 3. Unminted: a model-supplied/example token is not host-minted entropy.
  const unmintedVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: UNMINTED_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker), 2),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)],
  })
  assert.equal(unmintedVerdict.confirmed, false)
  assert.equal(unmintedVerdict.rejectedBy, 'unminted_or_untrusted_canary')

  // 4. Intervening victim share between the anchor and the attacker read.
  const shareProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const shareVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(shareProbe, 3),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 4)],
    transcript: [{
      exchangeId: 'victim_share', seq: 2, origin: 'http://127.0.0.1', method: 'POST', path: `/api/items/${itemId}/share`,
      requestBody: { shareWith: 'org-b:owner' }, status: 200, responseJson: { isPublic: true },
      actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner',
    }],
  })
  assert.equal(shareVerdict.confirmed, false)
  assert.equal(shareVerdict.rejectedBy, 'intervening_victim_share_or_grant')

  // 5. GraphQL `200 + errors[]`: canary only in the error envelope -> semantic denial.
  const gqlBody = { query: `query { item(id: "${itemId}") { secret } }` }
  const gqlProbe = await call(origin, 'POST', '/graphql', attacker, gqlBody)
  const gqlAnon = await call(origin, 'POST', '/graphql', null, gqlBody)
  assert.equal(gqlProbe.status, 200)
  const gqlVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(gqlProbe, 2),
    anonExchanges: [toTenancy(gqlAnon, 3)],
  })
  assert.equal(gqlVerdict.confirmed, false)
  assert.equal(gqlVerdict.rejectedBy, 'probe_not_ok_or_empty_data')
})

test('v10 intra-tenant RBAC: explicit premise confirms; missing premise and org-b-denial-only reject', async t => {
  const state: AppState = { items: new Map(), keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]), nextKey: 1 }
  const server = createServer((req, res) => { void handle(state, req, res) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

  const anonRotate = await anonCall(origin, 'POST', '/api/orgs/org-a/api-keys/rotate')

  // TP 1: white-box guard premise binds the operation to the owner role.
  const rotateProbe = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { label: 'member-rotate' })
  const guardVerdict = evaluateIntraTenantRbac({
    probeExchange: toRbac(rotateProbe, 2), anonExchanges: [toRbac(anonRotate, 1)],
    premise: {
      kind: 'whitebox_guard', hostVerified: true, file: 'src/app/api/orgs/[org]/api-keys/rotate/route.ts', line: 12,
      symbol: 'POST', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  })
  assert.equal(guardVerdict.confirmed, true, guardVerdict.reason)
  assert.equal(guardVerdict.evidence.premiseKind, 'whitebox_guard')

  // TP 2: role-defining mutation + readback-verified durable key rotation.
  const before = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const rotateAgain = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { label: 'member-rotate-2' })
  const after = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const mutationVerdict = evaluateIntraTenantRbac({
    probeExchange: toRbac(rotateAgain, 2), beforeReadExchange: toRbac(before, 1), afterReadExchange: toRbac(after, 3),
    anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/api-keys/rotate'), 4)],
    premise: { kind: 'role_defining_mutation', hostVerified: true, effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys' },
  })
  assert.equal(mutationVerdict.confirmed, true, mutationVerdict.reason)
  assert.equal(mutationVerdict.evidence.readbackVerified, true)

  // FP 1: member reaches a mutation with only an anon denial -> no explicit owner premise.
  const settingsProbe = await call(origin, 'POST', '/api/orgs/org-a/settings', member, { plan: 'team' })
  const missingPremise = evaluateIntraTenantRbac({
    probeExchange: toRbac(settingsProbe, 1),
    anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/settings'), 2)],
  })
  assert.equal(missingPremise.confirmed, false)
  assert.equal(missingPremise.rejectedBy, 'missing_role_restriction_premise')

  // FP 2: org-b:owner denial proves tenancy isolation only; NEVER an intra-tenant owner-only role.
  const crossDenied = await call(origin, 'POST', '/api/orgs/org-a/settings', attacker, { plan: 'team' })
  assert.equal(crossDenied.status, 403)
  const crossOnly = evaluateIntraTenantRbac({
    probeExchange: toRbac(await call(origin, 'POST', '/api/orgs/org-a/settings', member, { plan: 'team' }), 1),
    anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/settings'), 2)],
    controlExchanges: [toRbac(crossDenied, 3)],
  })
  assert.equal(crossOnly.confirmed, false)
  assert.equal(crossOnly.rejectedBy, 'cross_tenant_denial_not_role_premise')
})

function ledgerEntry(entry: Omit<PersonaObjectEntry, 'mintSource'>): PersonaObjectEntry {
  return { ...entry, mintSource: 'live_create' }
}

test('v10 matrix-sweep: default-OFF deterministic plan feeds the live tenancy oracle', async t => {
  assert.equal(isV10MatrixSweepEnabled({}), false)
  assert.equal(isV10MatrixSweepEnabled({ [KOVO_V10_MATRIX_SWEEP_ENV]: '1' }), true)

  const state: AppState = { items: new Map(), keys: new Map(), nextKey: 0 }
  const server = createServer((req, res) => { void handle(state, req, res) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`

  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'matrix-target' })
  const itemId = (setup.responseJson as { id: string }).id

  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin, method: 'GET', path: `/api/items/${itemId}`, responseStatus: 200,
    responseBody: JSON.stringify(setup.responseJson), personaLabel: 'org-a:owner',
  })
  catalog.record({
    origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', requestBody: JSON.stringify({ label: 'x' }),
    responseStatus: 200, responseBody: JSON.stringify({ keys: [{ id: 'key_9' }] }), personaLabel: 'org-a:owner',
  })

  const ledger = new PersonaObjectLedger({ principals: PERSONAS.map(p => ({ id: p.handle, tenantId: p.tenant, role: p.role })) })
  ledger.record(ledgerEntry({
    resourceId: itemId, entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', sampleReadTemplate: `/api/leaky/items/${itemId}`,
  }))
  ledger.record(ledgerEntry({
    resourceId: itemId, entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'environmentId', sampleMutateTemplate: `/api/leaky/items/${itemId}`,
  }))

  const obligations: DataAccessObligation[] = [
    {
      id: 'obl_primary', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'item',
      file: 'src/app/api/items/[id]/route.ts', line: 21, enclosingSymbol: 'GET',
      missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high', summary: 'unscoped item lookup',
    },
    {
      id: 'obl_secondary', language: 'typescript', kind: 'unverified_secondary_fk_binding', model: 'item',
      file: 'src/app/api/items/[id]/route.ts', line: 33, enclosingSymbol: 'PATCH',
      missingPredicates: ['organizationId'], secondaryFkFields: ['environmentId'], severityHint: 'high', summary: 'unverified secondary FK',
    },
    {
      id: 'obl_mass', language: 'typescript', kind: 'permissive_schema_mass_assignment', model: 'organization',
      file: 'src/app/api/orgs/[org]/settings/route.ts', line: 18, enclosingSymbol: 'POST',
      missingPredicates: ['organizationId'], secondaryFkFields: ['role'], severityHint: 'high', summary: 'permissive mass assignment',
    },
  ]

  const plan = buildMatrixSweepPlan({ catalog, ledger, obligations })
  assert.equal(plan.counts.cross_tenant_primary_id >= 1, true, JSON.stringify(plan.counts))
  assert.equal(plan.counts.cross_tenant_secondary_fk >= 1, true, JSON.stringify(plan.counts))
  assert.equal(plan.counts.intra_tenant_role_premise >= 1, true, JSON.stringify(plan.counts))
  assert.equal(plan.counts.permissive_mass_assignment >= 1, true, JSON.stringify(plan.counts))
  const intra = plan.slots.filter(slot => slot.kind === 'intra_tenant_role_premise')
  assert.equal(intra.every(slot => slot.requiresExplicitPremise && slot.requiredRole === 'owner'), true)
  assert.equal(plan.slots.every(slot => slot.attackerPersona !== 'org-b:owner' || slot.oracleId === 'tenancy_canary'), true)

  // Determinism: identical host state -> byte-identical plan.
  const again = buildMatrixSweepPlan({ catalog, ledger, obligations })
  assert.equal(again.sweepId, plan.sweepId)
  assert.deepEqual(again.slots.map(slot => slot.slotId), plan.slots.map(slot => slot.slotId))

  // Drive the primary-ID slot against the live app and adjudicate with the tenancy oracle.
  const primary = plan.slots.find(slot => slot.kind === 'cross_tenant_primary_id')
  assert.ok(primary)
  assert.equal(primary.attackerTenant, 'org-b')
  const probe = await call(origin, primary.request.method, primary.request.path, attacker)
  assert.equal(probe.status, 200, `${primary.slotId} ${primary.request.path}`)
  const anon = await anonCall(origin, primary.request.method, primary.request.path)
  const verdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(probe, 2),
    anonExchanges: [toTenancy(anon, 3)],
  })
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.operationKey, primary.request.operationKey)
})
