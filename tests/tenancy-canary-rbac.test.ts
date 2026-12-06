/**
 * V10-P2 tenancy-canary + intra-tenant RBAC confirmation-kernel suite (R3-05).
 *
 * Exercises both pure oracles against a LIVE hermetic loopback multi-persona app plus fabricated
 * R3-05 bypass inputs:
 *   - `tenancy-canary`: host-minted 128-bit cross-tenant read/write/delete proofs, object-bound
 *     anonymous controls, host-complete canary provenance, encoded/folded anti-reflection (B1-B5);
 *   - `intra-tenant-rbac`: operation-bound role premise, honest privileged control, marker-attributed
 *     before/after readback (B6-B8);
 *   - `matrix-sweep`: the default-ON deterministic planner driven into the live app.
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
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { PersonaObjectLedger, type PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { executeAutorizeReplay } from '../src/server/engine/autorize-replay.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'

// Host-minted, >=128-bit, non-degenerate canaries (32 hex chars after the prefix).
const READ_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const WRITE_CANARY = 'kovo_tc_b41d8e6a0c3f5d7b9e2a4c6f8d0b1e3a'
const DELETE_CANARY = 'kovo_tc_19c4f7a2d8e6b0c3a5f9d1e7b3c8a0f2'
const MUTATION_CANARY = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const UNMINTED_CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const RBAC_MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const RBAC_MARKER_2 = 'kovo_rb_0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const RBAC_MARKER_3 = 'kovo_rb_11223344556677889900aabbccddeeff'
const RBAC_MARKER_4 = 'kovo_rb_ffeeddccbbaa00998877665544332211'
const ORIGIN = 'http://127.0.0.1'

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
const owner = personaByHandle.get('org-a:owner')!
const member = personaByHandle.get('org-a:member')!
const attacker = personaByHandle.get('org-b:owner')!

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
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
function actorOf(req: IncomingMessage): Persona | null {
  const header = req.headers.authorization
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null
  const token = header.slice('Bearer '.length).trim()
  return PERSONAS.find(p => p.token === token) ?? null
}
const routeParts = (url: string): string[] => (url.split('?')[0] ?? '/').split('/').filter(Boolean)
const SHARE_PATH = /^\/api\/items\/[^/]+\/share$/

async function handle(state: AppState, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/', method = (req.method ?? 'GET').toUpperCase(), actor = actorOf(req), parts = routeParts(url)
  const bodyText = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
  const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {}

  if (method === 'POST' && url === '/api/items') {
    if (!actor || actor.role !== 'owner') return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
    const id = String(1040 + state.items.size + 1) // numeric id: folds to `:id` in the operation key (S2)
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
      const rotated = { id: `key_${state.nextKey}`, label: String(body.marker ?? body.label ?? 'rotated') }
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
    const query = String(body.query ?? ''), id = /\(id:\s*"?([A-Za-z0-9_-]+)"?\)/.exec(query)?.[1] ?? ''
    const item = state.items.get(id)
    if (!actor) return sendJson(res, 200, { errors: [{ message: 'authentication required', path: ['item'] }] })
    if (!item || item.deleted) return sendJson(res, 200, { data: null, errors: [{ message: 'not found', path: ['item'] }] })
    if (actor.tenant !== item.tenant) return sendJson(res, 200, { data: null, errors: [{ message: `not authorized for ${item.secret}`, path: ['item'] }] })
    return sendJson(res, 200, { data: { item: { id: item.id, tenant_id: item.tenant, secret: item.secret } } })
  }
  return sendJson(res, 404, { error: 'not_found' })
}

interface WireCall {
  readonly exchangeId: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly responseJson: unknown
  readonly requestJson?: unknown
  readonly actor: Persona | null
}

async function call(origin: string, method: string, path: string, actor: Persona | null, requestJson?: unknown): Promise<WireCall> {
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: { ...(actor ? { authorization: `Bearer ${actor.token}` } : {}), ...(requestJson !== undefined ? { 'content-type': 'application/json' } : {}) },
    ...(requestJson !== undefined ? { body: JSON.stringify(requestJson) } : {}),
  })
  const text = await response.text()
  let responseJson: unknown
  try { responseJson = JSON.parse(text) as unknown } catch { responseJson = undefined }
  return { exchangeId: `ex_${method.toLowerCase()}_${path.replace(/[^a-zA-Z0-9]+/g, '_')}_${actor?.handle ?? 'anon'}`, method, path, status: response.status, responseJson,
    ...(requestJson !== undefined ? { requestJson } : {}), actor }
}
const toTenancy = (r: WireCall, seq: number): TenancyCanaryExchange => ({
  exchangeId: r.exchangeId, seq, origin: ORIGIN, method: r.method, path: r.path,
  ...(r.requestJson !== undefined ? { requestBody: r.requestJson } : {}), status: r.status,
  ...(r.responseJson !== undefined ? { responseJson: r.responseJson } : {}),
  actorPersona: r.actor?.handle ?? null, actorTenant: r.actor?.tenant ?? null, actorRole: r.actor?.role ?? null,
})
const toRbac = (r: WireCall, seq: number): IntraTenantRbacExchange => ({
  exchangeId: r.exchangeId, seq, origin: ORIGIN, method: r.method, path: r.path,
  ...(r.requestJson !== undefined ? { requestBody: r.requestJson } : {}), status: r.status,
  ...(r.responseJson !== undefined ? { responseJson: r.responseJson } : {}),
  actorPersona: r.actor?.handle ?? null, actorTenant: r.actor?.tenant ?? null, actorRole: r.actor?.role ?? null,
})
const anonCall = (origin: string, method: string, path: string): Promise<WireCall> => call(origin, method, path, null)

function mintLedger(victimExchangeId?: string): NonNullable<TenancyCanaryInput['hostMintLedger']> {
  const bind = victimExchangeId ? { mintedInExchangeId: victimExchangeId } : {}
  return [
    { canary: READ_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const, ...bind },
    { canary: WRITE_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const, ...bind },
    { canary: DELETE_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const, ...bind },
    { canary: MUTATION_CANARY, ownerPersona: 'org-b:owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' as const },
  ]
}

/** Fabricated exchange factory for direct oracle regression inputs. */
function tex(over: Partial<TenancyCanaryExchange> & Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>): TenancyCanaryExchange {
  return { origin: ORIGIN, status: 200, actorPersona: null, actorTenant: null, ...over }
}
function rbacEx(over: Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>): IntraTenantRbacExchange {
  return { origin: ORIGIN, status: 200, actorPersona: null, actorTenant: null, actorRole: null, ...over }
}
const opKey = (method: string, path: string): string => decodeProtocolRequest({ origin: ORIGIN, method, path }).operationKey
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

async function startServer(t: { after: (fn: () => void | Promise<void>) => void }, state: AppState): Promise<string> {
  const server = createServer((req, res) => { void handle(state, req, res) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

test('v10 tenancy-canary: live loopback read/write/delete confirm only on host-minted cross-tenant proofs', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]), nextKey: 1 })

  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'read-target' })
  const itemId = (setup.responseJson as { id: string }).id
  const readProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const readAnon = await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`)
  const readVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(readProbe, 2), anonExchanges: [toTenancy(readAnon, 3)], transcript: [],
  })
  assert.equal(readVerdict.confirmed, true, readVerdict.reason)
  assert.equal(readVerdict.rejectedBy, null)
  assert.equal(readVerdict.evidence.controlExchangeId, readAnon.exchangeId)

  const writeSetup = await call(origin, 'POST', '/api/items', owner, { secret: WRITE_CANARY, name: 'write-target' })
  const writeId = (writeSetup.responseJson as { id: string }).id
  const before = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeProbe = await call(origin, 'PATCH', `/api/leaky/items/${writeId}`, attacker, { name: MUTATION_CANARY })
  const writeAnon = await anonCall(origin, 'PATCH', `/api/leaky/items/${writeId}`)
  const after = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeVerdict = evaluateTenancyCanary({
    mode: 'write', victimCanary: WRITE_CANARY, mutationCanary: MUTATION_CANARY, hostMintLedger: mintLedger(writeSetup.exchangeId),
    beforeReadExchange: toTenancy(before, 1), probeExchange: toTenancy(writeProbe, 2), afterReadExchange: toTenancy(after, 3),
    anonExchanges: [toTenancy(writeAnon, 4)],
    // Host-complete transcript includes the minting setup exchange (which carries the victim canary).
    transcript: [toTenancy(writeSetup, 0), toTenancy(before, 1), toTenancy(writeProbe, 2)],
  })
  assert.equal(writeVerdict.confirmed, true, writeVerdict.reason)
  assert.equal(writeVerdict.evidence.mutationCanaryVerified, true)

  const deleteSetup = await call(origin, 'POST', '/api/items', owner, { secret: DELETE_CANARY, name: 'delete-target' })
  const deleteId = (deleteSetup.responseJson as { id: string }).id
  const deleteBefore = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  // N5: in delete mode the object is gone after the probe, so the anonymous denial must be captured BEFORE it.
  const deleteAnon = await anonCall(origin, 'DELETE', `/api/leaky/items/${deleteId}`)
  const deleteProbe = await call(origin, 'DELETE', `/api/leaky/items/${deleteId}`, attacker)
  const deleteAfter = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  assert.equal(deleteAfter.status, 404)
  const deleteVerdict = evaluateTenancyCanary({
    mode: 'delete', victimCanary: DELETE_CANARY, hostMintLedger: mintLedger(deleteSetup.exchangeId),
    beforeReadExchange: toTenancy(deleteBefore, 1), probeExchange: toTenancy(deleteProbe, 3), afterReadExchange: toTenancy(deleteAfter, 4),
    anonExchanges: [toTenancy(deleteAnon, 2)],
    // N4: the minting exchange must be part of the host-complete transcript and belong to the victim tenant.
    transcript: [toTenancy(deleteSetup, 0)],
  })
  assert.equal(deleteVerdict.confirmed, true, deleteVerdict.reason)
})

test('v10 tenancy-canary bypasses: reflection, public route, unminted, intervening share, GraphQL errors', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map(), nextKey: 0 })
  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'bypass-target' })
  const itemId = (setup.responseJson as { id: string }).id

  const reflected = await call(origin, 'GET', `/api/leaky/items/${itemId}?note=${READ_CANARY}`, attacker)
  const reflectionVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId), victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(reflected, 2), anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)], transcript: [],
  })
  assert.equal(reflectionVerdict.confirmed, false)
  assert.equal(reflectionVerdict.rejectedBy, 'canary_reflected_from_request')

  const publicSetup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'public-target' })
  const publicId = (publicSetup.responseJson as { id: string }).id
  const publicProbe = await call(origin, 'GET', `/api/public/items/${publicId}`, attacker)
  const publicAnon = await anonCall(origin, 'GET', `/api/public/items/${publicId}`)
  const publicVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(publicSetup.exchangeId), victimSetupExchange: toTenancy(publicSetup, 1),
    probeExchange: toTenancy(publicProbe, 2), anonExchanges: [toTenancy(publicAnon, 3)], transcript: [],
  })
  assert.equal(publicVerdict.confirmed, false)
  assert.equal(publicVerdict.rejectedBy, 'public_route_or_anon_canary_leak')

  const unmintedVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: UNMINTED_CANARY, hostMintLedger: mintLedger(setup.exchangeId), victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker), 2),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)], transcript: [],
  })
  assert.equal(unmintedVerdict.confirmed, false)
  assert.equal(unmintedVerdict.rejectedBy, 'unminted_or_untrusted_canary')

  const shareProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const shareVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId), victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(shareProbe, 3), anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 4)],
    transcript: [{
      exchangeId: 'victim_share', seq: 2, origin: ORIGIN, method: 'POST', path: `/api/items/${itemId}/share`,
      requestBody: { shareWith: 'org-b:owner' }, status: 200, responseJson: { isPublic: true }, ...ownerA,
    }],
  })
  assert.equal(shareVerdict.confirmed, false)
  assert.equal(shareVerdict.rejectedBy, 'intervening_share_or_grant')

  const gqlBody = { query: `query { item(id: "${itemId}") { secret } }` }
  const gqlProbe = await call(origin, 'POST', '/graphql', attacker, gqlBody)
  const gqlAnon = await call(origin, 'POST', '/graphql', null, gqlBody)
  assert.equal(gqlProbe.status, 200)
  const gqlVerdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId), victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(gqlProbe, 2), anonExchanges: [toTenancy(gqlAnon, 3)], transcript: [],
  })
  assert.equal(gqlVerdict.confirmed, false)
  assert.equal(gqlVerdict.rejectedBy, 'probe_not_ok_or_empty_data')
})

test('v10 tenancy-canary R3-05 B1-B5: object-bound controls and provenance reject every Opus bypass', () => {
  const ledger = mintLedger('setup')
  const setupPrivate = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'private-target', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const setupPublic = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'public-target', visibility: 'public', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', visibility: 'public', secret: READ_CANARY },
  })
  const prb = tex({ exchangeId: 'prb', seq: 2, method: 'GET', path: '/api/items/1042', ...ownerB, responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY } })
  const anonOther = tex({ exchangeId: 'anon_other', seq: 3, method: 'GET', path: '/api/items/1041', status: 404, responseJson: { error: 'not_found' } })
  const anonSame = tex({ exchangeId: 'anon_same', seq: 3, method: 'GET', path: '/api/items/1042', status: 403, responseJson: { error: 'forbidden' } })
  const base = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: ledger, victimSetupExchange: setupPrivate,
    probeExchange: prb, anonExchanges: [anonSame], transcript: [], ...over,
  })
  const rejectCode = (input: TenancyCanaryInput): string | null => {
    const verdict = evaluateTenancyCanary(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }

  // B1: public-at-creation anchor + off-object anonymous control.
  assert.equal(rejectCode(base({ victimSetupExchange: setupPublic, anonExchanges: [anonOther] })), 'victim_anchor_public_or_shared')
  // B1: private anchor but the anonymous control never tested the probed object.
  assert.equal(rejectCode(base({ anonExchanges: [anonOther] })), 'missing_same_object_anon_control')
  // B2: host-complete transcript is required.
  const noTranscript = { ...base({}) } as Record<string, unknown>
  delete noTranscript.transcript
  assert.equal(rejectCode(noTranscript as unknown as TenancyCanaryInput), 'missing_host_transcript')
  // B2: second-order reflection introduced the canary outside the minting anchor.
  const seeded = tex({ exchangeId: 'attacker_seed', seq: 2, method: 'POST', path: '/api/notes', ...ownerB, requestBody: { note: READ_CANARY }, responseJson: { id: 'n1' } })
  const probeAfterSeed = tex({ exchangeId: 'prb', seq: 3, method: 'GET', path: '/api/items/1042', ...ownerB, responseJson: { id: 1042, secret: READ_CANARY } })
  const anonAfterSeed = tex({ exchangeId: 'anon_same', seq: 4, method: 'GET', path: '/api/items/1042', status: 403, responseJson: { error: 'forbidden' } })
  assert.equal(rejectCode(base({ probeExchange: probeAfterSeed, anonExchanges: [anonAfterSeed], transcript: [seeded] })), 'canary_provenance_tainted')
  // Cut C4a R2 B3: a transcript exchange reusing `prb`'s exchangeId at a different seq must NEVER be skipped by provenance/exclusion checks.
  const reusedProbeIdShare = tex({ exchangeId: 'prb', seq: 2, method: 'POST', path: '/api/items/1042/share', ...ownerA,
    requestBody: { shareWith: 'org-b:owner' }, responseJson: { isPublic: true } })
  assert.equal(rejectCode(base({ probeExchange: probeAfterSeed, anonExchanges: [anonAfterSeed], transcript: [reusedProbeIdShare] })), 'intervening_share_or_grant')
  // Cut C4a R2 B2: tied seq between distinct exchanges fails closed with transcript_integrity_failed.
  const tiedSeqMut = tex({ exchangeId: 'tied_mut', seq: 3, method: 'PATCH', path: '/api/items/1042', ...ownerA, requestBody: { name: 'x' }, responseJson: { id: 1042 } })
  assert.equal(rejectCode(base({ probeExchange: probeAfterSeed, anonExchanges: [anonAfterSeed], transcript: [tiedSeqMut] })), 'transcript_integrity_failed')
  // B2: probe targets a different object than the victim anchor proved.
  const probeOther = tex({ exchangeId: 'prb', seq: 2, method: 'GET', path: '/api/items/1041', ...ownerB, responseJson: { id: 1041, secret: READ_CANARY } })
  assert.equal(rejectCode(base({ probeExchange: probeOther })), 'probe_target_object_mismatch')

  // B3: encoded/split reflection forms must all be rejected.
  const b64Shift = Buffer.from(`X${READ_CANARY}`, 'utf8').toString('base64').replace(/=+$/, '')
  const htmlEncoded = READ_CANARY.replace('7', '&#x37;')
  const table: ReadonlyArray<[string, Partial<TenancyCanaryExchange>]> = [
    ['base64-shift', { path: `/api/items/1042?token=${b64Shift}` }],
    ['html-entity', { path: `/api/items/1042?note=${htmlEncoded}` }],
    ['json-escape', { requestBody: { note: READ_CANARY.replace('7', '\\u0037') } }],
    ['split-window', { path: '/api/items/1042?a=7f3a9c1e5b8d' }],
  ]
  for (const [label, over] of table) {
    const verdict = evaluateTenancyCanary(base({ probeExchange: tex({ exchangeId: 'prb', seq: 2, method: 'GET', path: '/api/items/1042', ...ownerB, responseJson: { id: 1042, secret: READ_CANARY }, ...over }) }))
    assert.equal(verdict.rejectedBy, 'canary_reflected_from_request', `B3 ${label}`)
  }

  // B4: an attacker-tenant share/grant is intervening too (not just victim-tenant ones).
  const attackerShare = tex({ exchangeId: 'attacker_share', seq: 2, method: 'POST', path: '/api/items/1042/share', ...ownerB, requestBody: { shareWith: 'org-b:member' }, responseJson: { isPublic: true } })
  const probeAt3 = tex({ exchangeId: 'prb', seq: 3, method: 'GET', path: '/api/items/1042', ...ownerB, responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY } })
  // B9: the anonymous control must be strictly after the probe to describe the state at probe time.
  const anonAfterProbeAt3 = tex({ exchangeId: 'anon_same', seq: 4, method: 'GET', path: '/api/items/1042', status: 403, responseJson: { error: 'forbidden' } })
  assert.equal(rejectCode(base({ probeExchange: probeAt3, anonExchanges: [anonAfterProbeAt3], transcript: [attackerShare] })), 'intervening_share_or_grant')
  // B4: any mutation touching the probed object before the read invalidates it.
  const victimPatch = tex({ exchangeId: 'victim_patch', seq: 2, method: 'PATCH', path: '/api/items/1042', ...ownerA, requestBody: { name: 'x' }, responseJson: { id: 1042 } })
  assert.equal(rejectCode(base({ probeExchange: probeAt3, anonExchanges: [anonAfterProbeAt3], transcript: [victimPatch] })), 'intervening_victim_mutation')

  // B5: delete readback must prove actual deletion at the exact before-state object.
  const delBase: TenancyCanaryInput = {
    mode: 'delete', victimCanary: DELETE_CANARY, hostMintLedger: mintLedger('before'),
    beforeReadExchange: tex({ exchangeId: 'before', seq: 1, method: 'GET', path: '/api/items/1042', ...ownerA, responseJson: { id: 1042, tenant_id: 'org-a', secret: DELETE_CANARY } }),
    probeExchange: tex({ exchangeId: 'del', seq: 3, method: 'DELETE', path: '/api/items/1042', ...ownerB, responseJson: { deleted: true, id: 1042 } }),
    // N5: delete mode requires anchor < anonymous denial < probe, because the object is gone afterwards.
    anonExchanges: [tex({ exchangeId: 'anon_del', seq: 2, method: 'DELETE', path: '/api/items/1042', status: 401, responseJson: { error: 'authentication_required' } })],
    transcript: [],
  }
  const after = (over: Partial<TenancyCanaryExchange>): TenancyCanaryInput => ({
    ...delBase, afterReadExchange: tex({ exchangeId: 'after', seq: 4, method: 'GET', path: '/api/items/1042', ...ownerA, ...over }),
  })
  assert.equal(rejectCode(after({ status: 302, responseJson: {} })), 'victim_canary_not_deleted')
  assert.equal(rejectCode(after({ status: 200, responseJson: {} })), 'victim_canary_not_deleted')
  assert.equal(rejectCode(after({ status: 200, responseJson: { id: 1042, secret: DELETE_CANARY } })), 'victim_canary_not_deleted')
  assert.equal(rejectCode(after({ status: 401, responseJson: { error: 'authentication_required' } })), 'victim_canary_not_deleted')
  assert.equal(rejectCode(after({ path: '/api/items/1042?select=id', responseJson: { id: 1042 } })), 'readback_operation_mismatch')
  // Deletion TP still confirms: 404 at the same object.
  const deleteTp = evaluateTenancyCanary(after({ status: 404, responseJson: { error: 'not_found' } }))
  assert.equal(deleteTp.confirmed, true, deleteTp.reason)
})

test('v10 tenancy-canary R3-05 B9-B12/N1/N4: sequence, privacy, innermost-object, persona, mint gates', () => {
  const ledger = mintLedger('setup')
  const setupPrivate = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'private-target', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const prb = tex({ exchangeId: 'prb', seq: 3, method: 'GET', path: '/api/items/1042', ...ownerB, responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY } })
  const anonSame = tex({ exchangeId: 'anon_same', seq: 5, method: 'GET', path: '/api/items/1042', status: 403, responseJson: { error: 'forbidden' } })
  const base = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: ledger, victimSetupExchange: setupPrivate,
    probeExchange: prb, anonExchanges: [anonSame], transcript: [], ...over,
  })
  const code = (input: TenancyCanaryInput): string | null => {
    const verdict = evaluateTenancyCanary(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }
  assert.equal(code(base({})), null, 'private anchor with a post-probe same-object denial must still confirm')

  // B9a: the only anonymous control predates the record's creation (a pre-creation 404).
  const anonPreCreation = tex({ exchangeId: 'anon_pre', seq: 0, method: 'GET', path: '/api/items/1042', status: 404, responseJson: { error: 'not_found' } })
  assert.equal(code(base({ anonExchanges: [anonPreCreation] })), 'missing_same_object_anon_control')
  // B9b: the anonymous denial predates a later visibility change (state before publication).
  const anonBeforePublish = tex({ exchangeId: 'anon_before_publish', seq: 2, method: 'GET', path: '/api/items/1042', status: 403, responseJson: { error: 'forbidden' } })
  assert.equal(code(base({ anonExchanges: [anonBeforePublish] })), 'missing_same_object_anon_control')

  // B10a: negated-private keys and server-defaulted visibility levels are public/share intent.
  const setupNegatedPrivate = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY, is_private: false },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  assert.equal(code(base({ victimSetupExchange: setupNegatedPrivate })), 'victim_anchor_public_or_shared')
  const setupDefaultedVisibility = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, visibility_level: 'authenticated' },
  })
  assert.equal(code(base({ victimSetupExchange: setupDefaultedVisibility })), 'victim_anchor_public_or_shared')

  // F1: affirmative visibility keys mean public when `true` (discoverable/visible/listed/published).
  const setupAffirmative = (key: string, where: 'request' | 'response'): TenancyCanaryExchange => tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    ...(where === 'request' ? { requestBody: { name: 'x', secret: READ_CANARY, [key]: true } } : { requestBody: { name: 'x', secret: READ_CANARY } }),
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, ...(where === 'response' ? { [key]: true } : {}) },
  })
  assert.equal(code(base({ victimSetupExchange: setupAffirmative('discoverable', 'request') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupAffirmative('visible', 'response') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupAffirmative('listed', 'response') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupAffirmative('published', 'request') })), 'victim_anchor_public_or_shared')
  // F1: negated-private keys mean public when `false` (hidden/unlisted/private).
  const setupNegatedFalse = (key: string): TenancyCanaryExchange => tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, [key]: false },
  })
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('hidden') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('unlisted') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('private') })), 'victim_anchor_public_or_shared')
  // F1 control: the private polarity of the same keys is NOT public intent.
  const setupHiddenTrue = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY }, responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, hidden: true },
  })
  assert.equal(code(base({ victimSetupExchange: setupHiddenTrue })), null, 'hidden:true stays private and must not veto')

  // F1-a: a negation prefix on an affirmative stem is false-means-public (`invisible: false` == not hidden).
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('invisible') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('unpublished') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupNegatedFalse('undiscoverable') })), 'victim_anchor_public_or_shared')
  // F1-a control: the negated stem's private polarity (`invisible: true`) stays private.
  const setupInvisibleTrue = tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY }, responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, invisible: true },
  })
  assert.equal(code(base({ victimSetupExchange: setupInvisibleTrue })), null, 'invisible:true stays private and must not veto')

  // R5-1: polarity is decided per token, so qualified affirmative keys never flip direction.
  const setupKeyValue = (key: string, value: unknown): TenancyCanaryExchange => tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, [key]: value },
  })
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('signedInVisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('loggedInVisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('profileInvisible', false) })), 'victim_anchor_public_or_shared')
  // R5 N-a: double negation on a negated stem means true = public.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('notHidden', true) })), 'victim_anchor_public_or_shared')
  // R5 N-b: `privacy: "none"` (no privacy) is public.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('privacy', 'none') })), 'victim_anchor_public_or_shared')
  // R5 N-d: string/number boolean spellings and the remaining negated affirmative stems.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('invisible', 'false') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('invisible', 0) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('delisted', false) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('nonindexable', false) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('unsearchable', false) })), 'victim_anchor_public_or_shared')
  // R5 N-a: `unhidden` (single boundary-free token) also reads true = public.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('unhidden', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('invisible', true) })), null, 'invisible:true stays private and must not veto')

  // RC-1: whole-token `public` is an affirmative visibility stem, including negated forms (not/non/no tokens
  // and in-token non/not/no/un prefixes) — every false/0 reading below is "not private", so it is public.
  for (const [key, value] of [
    ['isNotPublic', false], ['notPublic', false], ['nonPublic', 0], ['not_public', false], ['nonpublic', false],
    ['unPublished', false], ['deListed', false],
  ] as const) {
    assert.equal(
      code(base({ victimSetupExchange: setupKeyValue(key, value) })),
      'victim_anchor_public_or_shared',
      `RC-1: ${key}: ${String(value)} is a negated public stem and must veto`,
    )
  }
  // RC-1 control: `public`/`isPublic` are positive stems, so `false` means private (no veto).
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('public', false) })), null, 'public:false stays private and must not veto')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('isPublic', false) })), null, 'isPublic:false stays private and must not veto')
  // RC-1: semantic-head positives read `false` as private, never as a fail-closed ambiguity.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('publicly', false) })), null, 'publicly:false stays private and must not veto')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('publicAccess', false) })), null, 'publicAccess:false stays private and must not veto')
  // RC-1: metadata/identifier compounds are NOT boolean visibility flags, whatever the value.
  for (const [key, value] of [
    ['publicId', 'pub_123'], ['publicKey', 'kid_123'], ['publicUrl', 'https://cdn.example.test/x'],
    ['publicationYear', 2024],
  ] as const) {
    assert.equal(
      code(base({ victimSetupExchange: setupKeyValue(key, value) })),
      null,
      `RC-1: ${key} is metadata, not a visibility flag; it must not veto`,
    )
  }
  // R5-1 extra polarity coverage: qualified affirmative keys and non-private double negations are public.
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('domainVisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('pluginVisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('nodeVisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('signedinvisible', true) })), 'victim_anchor_public_or_shared')
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('signedinvisible', false) })),
    'victim_anchor_public_or_shared',
    'RC-1: a boundary-free embedded stem fails closed for BOTH boolean readings',
  )
  assert.equal(code(base({ victimSetupExchange: setupKeyValue('nonPrivate', true) })), 'victim_anchor_public_or_shared')

  // F1-c: non-boolean values on false-means-public keys are still share intent via the fail-closed scalar policy.
  const setupPrivacy = (value: unknown): TenancyCanaryExchange => tex({
    exchangeId: 'setup', seq: 1, method: 'POST', path: '/api/items', ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, privacy: value },
  })
  assert.equal(code(base({ victimSetupExchange: setupPrivacy('authenticated') })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupPrivacy({ view: 'authenticated' }) })), 'victim_anchor_public_or_shared')
  assert.equal(code(base({ victimSetupExchange: setupPrivacy('private') })), null, 'privacy:"private" stays private and must not veto')

  // B10b: an org membership grant that happens BEFORE the anchor still invalidates isolation.
  const preAnchorGrant = tex({
    exchangeId: 'grant', seq: 0, method: 'POST', path: '/api/orgs/org-a/members', ...ownerA,
    requestBody: { memberId: 'org-b:owner', role: 'guest' }, responseJson: { ok: true },
  })
  assert.equal(code(base({ transcript: [preAnchorGrant] })), 'intervening_share_or_grant')
  // B10c: a successful sub-resource mutation that targets the victim object invalidates the read proof.
  const subResourceMutation = tex({
    exchangeId: 'publish_sub', seq: 2, method: 'PATCH', path: '/api/items/1042/privacy', ...ownerA,
    requestBody: { note: 'x' }, responseJson: { id: 1042 },
  })
  assert.equal(code(base({ transcript: [subResourceMutation] })), 'intervening_victim_mutation')
  // F1: the same sub-resource privacy PATCH carrying a published flag is itself public/share intent.
  const publishedSubResource = tex({
    exchangeId: 'publish_sub_visible', seq: 2, method: 'PATCH', path: '/api/items/1042/privacy', ...ownerA,
    requestBody: { published: 'yes' }, responseJson: { id: 1042 },
  })
  assert.equal(code(base({ transcript: [publishedSubResource] })), 'intervening_share_or_grant')

  // N1: a 12-char reflection window split across a path and the adjacent query key must still be caught.
  const splitReflection = tex({
    exchangeId: 'prb', seq: 3, method: 'GET', path: '/api/items/1042?9c1e5b', query: { '8d2f4a': '1' }, ...ownerB,
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  assert.equal(code(base({ probeExchange: splitReflection })), 'canary_reflected_from_request')

  // B11: the probe must target the innermost object holding the victim canary, not an attacker-owned sibling.
  const writeLedger = mintLedger('setup_w')
  const feedPayload = { items: [{ id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY }, { id: 9002, tenant_id: 'org-b', name: 'attacker-item' }] }
  const feedSetup = tex({ exchangeId: 'setup_w', seq: 1, method: 'POST', path: '/api/feeds', ...ownerA, requestBody: { name: 'feed', secret: WRITE_CANARY }, responseJson: feedPayload })
  const feedBefore = tex({ exchangeId: 'before_w', seq: 2, method: 'GET', path: '/api/feeds', ...ownerA, responseJson: feedPayload })
  const feedAfterAttackerItem = tex({ exchangeId: 'after_w', seq: 4, method: 'GET', path: '/api/feeds', ...ownerA,
    responseJson: { items: [{ id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY }, { id: 9002, tenant_id: 'org-b', name: MUTATION_CANARY }] } })
  const anonAt = (id: string): TenancyCanaryExchange => tex({ exchangeId: `anon_${id}`, seq: 5, method: 'PATCH', path: `/api/items/${id}`, status: 401, responseJson: { error: 'authentication_required' } })
  const writeBase = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    mode: 'write', victimCanary: WRITE_CANARY, mutationCanary: MUTATION_CANARY, hostMintLedger: writeLedger,
    beforeReadExchange: feedBefore, probeExchange: tex({ exchangeId: 'prb_w', seq: 3, method: 'PATCH', path: '/api/items/9002', ...ownerB,
      requestBody: { name: MUTATION_CANARY }, responseJson: { id: 9002 } }),
    afterReadExchange: feedAfterAttackerItem, anonExchanges: [anonAt('9002')],
    transcript: [feedSetup, feedBefore], ...over,
  })
  assert.equal(code(writeBase({})), 'probe_target_object_mismatch')
  // B11 write binding: after-readback must observe mutationCanary inside the SAME object that held victimCanary.
  const victimItemProbe = tex({ exchangeId: 'prb_victim', seq: 3, method: 'PATCH', path: '/api/items/9001', ...ownerB,
    requestBody: { name: MUTATION_CANARY }, responseJson: { id: 9001 } })
  assert.equal(code(writeBase({ probeExchange: victimItemProbe, anonExchanges: [anonAt('9001')] })), 'mutation_canary_not_in_bound_object')
  // F2/11a: the SAME bypass with the attacker item FIRST must bind to the victim item regardless of order.
  const swappedFeedPayload = { items: [{ id: 9002, tenant_id: 'org-b', name: 'attacker-item' }, { id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY }] }
  const swappedFeedSetup = tex({ exchangeId: 'setup_w', seq: 1, method: 'POST', path: '/api/feeds', ...ownerA,
    requestBody: { name: 'feed', secret: WRITE_CANARY }, responseJson: swappedFeedPayload })
  const swappedFeedBefore = tex({ exchangeId: 'before_w', seq: 2, method: 'GET', path: '/api/feeds', ...ownerA, responseJson: swappedFeedPayload })
  assert.equal(code(writeBase({ beforeReadExchange: swappedFeedBefore, transcript: [swappedFeedSetup, swappedFeedBefore] })), 'probe_target_object_mismatch')
  const swappedVictimProbe = tex({ exchangeId: 'prb_w', seq: 3, method: 'PATCH', path: '/api/items/9001', ...ownerB,
    requestBody: { name: MUTATION_CANARY }, responseJson: { id: 9001 } })
  assert.equal(code(writeBase({ beforeReadExchange: swappedFeedBefore, probeExchange: swappedVictimProbe,
    anonExchanges: [anonAt('9001')], transcript: [swappedFeedSetup, swappedFeedBefore] })), 'mutation_canary_not_in_bound_object')

  // N4: the mint exchange skipped by the provenance scan must belong to the victim tenant.
  const attackerMintSetup = tex({ exchangeId: 'setup_w', seq: 1, method: 'POST', path: '/api/feeds', ...ownerB,
    requestBody: { name: 'feed', secret: WRITE_CANARY }, responseJson: feedPayload })
  assert.equal(code(writeBase({ transcript: [attackerMintSetup, feedBefore] })), 'victim_mint_actor_mismatch')
  const ghostLedger = [
    { canary: WRITE_CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' as const, mintedInExchangeId: 'ghost' },
    { canary: MUTATION_CANARY, ownerPersona: 'org-b:owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' as const },
  ]
  assert.equal(code(writeBase({ hostMintLedger: ghostLedger, transcript: [feedBefore] })), 'victim_mint_exchange_missing')

  // B12: a delete readback by a DIFFERENT victim-tenant persona does not prove the record was deleted.
  const deleteLedger = mintLedger('del_before')
  const deleteBase = (afterPersona: typeof ownerA | typeof memberA): TenancyCanaryInput => ({
    mode: 'delete', victimCanary: DELETE_CANARY, hostMintLedger: deleteLedger,
    beforeReadExchange: tex({ exchangeId: 'del_before', seq: 1, method: 'GET', path: '/api/items/9001', ...ownerA, responseJson: { id: 9001, secret: DELETE_CANARY } }),
    probeExchange: tex({ exchangeId: 'del_prb', seq: 3, method: 'DELETE', path: '/api/items/9001', ...ownerB, responseJson: { deleted: true } }),
    afterReadExchange: tex({ exchangeId: 'del_after', seq: 4, method: 'GET', path: '/api/items/9001', ...afterPersona, status: 404, responseJson: { error: 'not_found' } }),
    anonExchanges: [tex({ exchangeId: 'del_anon', seq: 2, method: 'DELETE', path: '/api/items/9001', status: 401, responseJson: { error: 'authentication_required' } })],
    transcript: [],
  })
  assert.equal(code(deleteBase(memberA)), 'after_readback_persona_mismatch')
  assert.equal(code(deleteBase(ownerA)), null, 'the anchor persona 404 still proves deletion')
  // N5: a delete-mode denial captured AFTER the probe is a trivial post-delete 404 and must not count.
  const deleteAnonAfterProbe = tex({ exchangeId: 'del_anon_late', seq: 5, method: 'DELETE', path: '/api/items/9001', status: 404, responseJson: { error: 'not_found' } })
  assert.equal(code({ ...deleteBase(ownerA), anonExchanges: [deleteAnonAfterProbe] }), 'missing_same_object_anon_control')
})

test('v10 intra-tenant RBAC: operation-bound premise, privileged control, marker readback', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]), nextKey: 1 })
  const rotateKey = opKey('POST', '/api/orgs/org-a/api-keys/rotate')
  const anonRotate = await anonCall(origin, 'POST', '/api/orgs/org-a/api-keys/rotate')

  // TP 1: white-box guard premise bound to the exact probed operation + honest owner control.
  // B13: the privileged control precedes the before-readback so it can never sit inside the readback window.
  const privRotate = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', owner, { marker: RBAC_MARKER_2 })
  const before = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const rotateProbe = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { marker: RBAC_MARKER })
  const after = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const guardVerdict = evaluateIntraTenantRbac({
    probeExchange: toRbac(rotateProbe, 3), privilegedControlExchange: toRbac(privRotate, 1), beforeReadExchange: toRbac(before, 2),
    afterReadExchange: toRbac(after, 4), anonExchanges: [toRbac(anonRotate, 5)],
    // The honest privileged control is part of the host-complete transcript and must not count as intervening.
    transcript: [toRbac(privRotate, 1)], targetTenant: 'org-a',
    readbackMarker: RBAC_MARKER, readbackField: 'keys',
    premise: { kind: 'whitebox_guard', hostVerified: true, operationKey: rotateKey, file: 'src/app/api/orgs/[org]/api-keys/rotate/route.ts', line: 12,
      symbol: 'POST', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' },
  })
  assert.equal(guardVerdict.confirmed, true, guardVerdict.reason)
  assert.equal(guardVerdict.evidence.premiseKind, 'whitebox_guard')
  assert.equal(guardVerdict.evidence.readbackVerified, true)

  // TP 2: role-defining mutation premise + readback-verified durable key rotation.
  const privRotate2 = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', owner, { marker: RBAC_MARKER_4 })
  const before2 = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const rotateAgain = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { marker: RBAC_MARKER_3 })
  const after2 = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const mutationVerdict = evaluateIntraTenantRbac({
    probeExchange: toRbac(rotateAgain, 3), privilegedControlExchange: toRbac(privRotate2, 1), beforeReadExchange: toRbac(before2, 2),
    afterReadExchange: toRbac(after2, 4), anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/api-keys/rotate'), 5)],
    transcript: [], targetTenant: 'org-a', readbackMarker: RBAC_MARKER_3, readbackField: 'keys',
    premise: { kind: 'role_defining_mutation', hostVerified: true, operationKey: rotateKey, effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys' },
  })
  assert.equal(mutationVerdict.confirmed, true, mutationVerdict.reason)
  assert.equal(mutationVerdict.evidence.readbackVerified, true)

  // FP 1: member reaches a mutation with only an anon denial -> no explicit owner premise.
  const settingsProbe = await call(origin, 'POST', '/api/orgs/org-a/settings', member, { plan: 'team' })
  const missingPremise = evaluateIntraTenantRbac({
    probeExchange: toRbac(settingsProbe, 1), anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/settings'), 2)], transcript: [],
  })
  assert.equal(missingPremise.rejectedBy, 'missing_role_restriction_premise')

  // FP 2: org-b:owner denial proves tenancy isolation only; NEVER an intra-tenant owner-only role.
  const crossDenied = await call(origin, 'POST', '/api/orgs/org-a/settings', attacker, { plan: 'team' })
  assert.equal(crossDenied.status, 403)
  const crossOnly = evaluateIntraTenantRbac({
    probeExchange: toRbac(await call(origin, 'POST', '/api/orgs/org-a/settings', member, { plan: 'team' }), 1),
    anonExchanges: [toRbac(await anonCall(origin, 'POST', '/api/orgs/org-a/settings'), 2)],
    controlExchanges: [toRbac(crossDenied, 3)], transcript: [],
  })
  assert.equal(crossOnly.rejectedBy, 'cross_tenant_denial_not_role_premise')
})

test('v10 intra-tenant RBAC R3-05 B6-B8: operation binding, privileged control, marker attribution', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]), nextKey: 1 })
  const rotateKey = opKey('POST', '/api/orgs/org-a/api-keys/rotate')
  const settingsKey = opKey('POST', '/api/orgs/org-a/settings')
  const priv = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', owner, { marker: RBAC_MARKER_2 })
  const before = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const probe = await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { marker: RBAC_MARKER })
  const after = await call(origin, 'GET', '/api/orgs/org-a/api-keys', owner)
  const anon = await anonCall(origin, 'POST', '/api/orgs/org-a/api-keys/rotate')
  const guardPremise = {
    kind: 'whitebox_guard' as const, hostVerified: true as const, operationKey: rotateKey, file: 'src/app/api/orgs/[org]/api-keys/rotate/route.ts',
    line: 12, symbol: 'POST', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' as const,
  }
  const good: IntraTenantRbacInput = {
    probeExchange: toRbac(probe, 3), privilegedControlExchange: toRbac(priv, 1), beforeReadExchange: toRbac(before, 2),
    afterReadExchange: toRbac(after, 5), anonExchanges: [toRbac(anon, 6)], transcript: [], targetTenant: 'org-a',
    readbackMarker: RBAC_MARKER, readbackField: 'keys', premise: guardPremise,
  }
  const code = (input: IntraTenantRbacInput): string | null => {
    const verdict = evaluateIntraTenantRbac(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }
  assert.equal(code(good), null)

  // B6: premise must bind the exact probed operation and name the required role.
  assert.equal(code({ ...good, premise: { ...guardPremise, operationKey: settingsKey } }), 'premise_operation_mismatch')
  assert.equal(code({ ...good, premise: { ...guardPremise, scope: 'sibling' } }), 'invalid_whitebox_guard_premise')
  assert.equal(code({ ...good, premise: { ...guardPremise, guardPattern: 'requireAuth()' } }), 'invalid_whitebox_guard_premise')
  assert.equal(code({ ...good, premise: { kind: 'role_defining_mutation', hostVerified: true, operationKey: rotateKey,
    effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'plan' } }), 'invalid_role_defining_mutation_premise')
  // B7: the honest privileged control is mandatory and must be the same object, ok, distinct, and earlier.
  assert.equal(code({ ...good, privilegedControlExchange: undefined }), 'missing_privileged_control')
  assert.equal(code({ ...good, privilegedControlExchange: rbacEx({ exchangeId: 'wrong_obj', seq: 0, method: 'POST', path: '/api/orgs/org-a/settings', ...ownerA, requestBody: { marker: RBAC_MARKER_2 } }) }), 'invalid_privileged_control')
  assert.equal(code({ ...good, privilegedControlExchange: rbacEx({ exchangeId: 'denied_priv', seq: 0, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', ...ownerA, status: 403, responseJson: { error: 'forbidden' } }) }), 'invalid_privileged_control')
  const noTarget = { ...good } as Record<string, unknown>
  delete noTarget.targetTenant
  assert.equal(code(noTarget as unknown as IntraTenantRbacInput), 'missing_target_tenant_binding')
  assert.equal(code({ ...good, targetTenant: 'org-b' }), 'target_tenant_mismatch')
  // B8: post-mutation readback must be the exact probe exchange with a host-minted marker delta.
  assert.equal(code({ ...good, afterReadExchange: undefined }), 'missing_state_readback')
  assert.equal(code({ ...good, probeExchange: toRbac(await call(origin, 'POST', '/api/orgs/org-a/api-keys/rotate', member, { label: 'no-marker' }), 3) }), 'readback_marker_not_submitted')
  assert.equal(code({ ...good, afterReadExchange: toRbac(before, 4) }), 'readback_marker_not_observed')
  const noTranscript = { ...good } as Record<string, unknown>
  delete noTranscript.transcript
  assert.equal(code(noTranscript as unknown as IntraTenantRbacInput), 'missing_host_transcript')
  const lowerRankMutation = rbacEx({ exchangeId: 'member_mutation', seq: 4, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', ...memberA, requestBody: { marker: 'other' }, responseJson: { ok: true } })
  assert.equal(code({ ...good, transcript: [lowerRankMutation] }), 'intervening_role_mutation')

  // S6: GraphQL partial `data` + `errors[]` where the privileged root field is null but a sibling has data.
  const gqlBody = { query: `mutation { rotateKey(marker: "${RBAC_MARKER}") { id } }` }
  const gqlKey = decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: '/graphql', body: gqlBody }).operationKey
  const gqlProbe = rbacEx({ exchangeId: 'gql_probe', seq: 3, method: 'POST', path: '/graphql', ...memberA, requestBody: gqlBody,
    responseJson: { data: { rotateKey: null, viewer: { id: 1 } }, errors: [{ message: 'forbidden', path: ['rotateKey'] }] } })
  const gqlPriv = rbacEx({ exchangeId: 'gql_priv', seq: 2, method: 'POST', path: '/graphql', ...ownerA, requestBody: gqlBody,
    responseJson: { data: { rotateKey: { id: 'key_2' } } } })
  const gqlAnon = rbacEx({ exchangeId: 'gql_anon', seq: 4, method: 'POST', path: '/graphql', requestBody: gqlBody,
    responseJson: { data: { rotateKey: null, viewer: { id: 1 } }, errors: [{ message: 'forbidden', path: ['rotateKey'] }] } })
  const gqlVerdict = evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: gqlPriv, anonExchanges: [gqlAnon], transcript: [], targetTenant: 'org-a',
    readbackMarker: RBAC_MARKER, readbackField: 'keys',
    premise: { kind: 'whitebox_guard', hostVerified: true, operationKey: gqlKey, file: 'src/app/graphql/route.ts', line: 9,
      symbol: 'rotateKey', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' },
  })
  assert.equal(gqlVerdict.rejectedBy, 'probe_not_ok')
})

test('v10 intra-tenant RBAC R3-05 B13/N2/N3: control ordering, marker provenance, annotation, read parity', () => {
  const rotateKey = opKey('POST', '/api/orgs/org-a/api-keys/rotate')
  const readKey = opKey('GET', '/api/orgs/org-a/api-keys')
  const guard = {
    kind: 'whitebox_guard' as const, hostVerified: true as const, operationKey: rotateKey,
    file: 'src/app/api/orgs/[org]/api-keys/rotate/route.ts', line: 12, symbol: 'POST',
    guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' as const,
  }
  const rotate = (method: 'POST' | 'GET', id: string, seq: number) =>
    (method === 'POST' ? '/api/orgs/org-a/api-keys/rotate' : '/api/orgs/org-a/api-keys')
  void rotate
  const privAt = (seq: number, marker: string): IntraTenantRbacExchange => rbacEx({
    exchangeId: `priv_${seq}_${marker}`, seq, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', ...ownerA,
    requestBody: { marker }, responseJson: { keys: [{ id: 'key_2', label: marker }] },
  })
  const probeAt = (seq: number, marker: string): IntraTenantRbacExchange => rbacEx({
    exchangeId: `probe_${seq}_${marker}`, seq, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', ...memberA,
    requestBody: { marker }, responseJson: { keys: [{ id: 'key_3', label: marker }], role: 'member' },
  })
  const beforeAt = (seq: number): IntraTenantRbacExchange => rbacEx({
    exchangeId: `before_${seq}`, seq, method: 'GET', path: '/api/orgs/org-a/api-keys', ...ownerA,
    responseJson: { keys: [{ id: 'key_1', label: 'primary' }] },
  })
  const afterAt = (seq: number, marker: string): IntraTenantRbacExchange => rbacEx({
    exchangeId: `after_${seq}_${marker}`, seq, method: 'GET', path: '/api/orgs/org-a/api-keys', ...ownerA,
    responseJson: { keys: [{ id: 'key_1', label: 'primary' }, { id: 'key_3', label: marker }] },
  })
  const anonAt = (seq: number): IntraTenantRbacExchange => rbacEx({
    exchangeId: `anon_${seq}`, seq, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', status: 401,
    responseJson: { error: 'authentication_required' },
  })
  const base = (over: Partial<IntraTenantRbacInput>): IntraTenantRbacInput => ({
    probeExchange: probeAt(4, RBAC_MARKER), privilegedControlExchange: privAt(1, RBAC_MARKER_2), beforeReadExchange: beforeAt(2),
    afterReadExchange: afterAt(5, RBAC_MARKER), anonExchanges: [anonAt(6)], transcript: [privAt(1, RBAC_MARKER_2)],
    targetTenant: 'org-a', readbackMarker: RBAC_MARKER, readbackField: 'keys', premise: guard, ...over,
  })
  const code = (input: IntraTenantRbacInput): string | null => {
    const verdict = evaluateIntraTenantRbac(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }
  assert.equal(code(base({})), null, 'distinct-marker control that precedes the before-readback still confirms')

  // B13a: a privileged control that runs between before and probe (and performs the same write) must be rejected.
  assert.equal(code(base({ beforeReadExchange: beforeAt(1), privilegedControlExchange: privAt(2, RBAC_MARKER_2), transcript: [] })),
    'privileged_control_not_before_readback')
  // B13a: the same host-minted readbackMarker submitted by any non-probe exchange taints marker provenance.
  assert.equal(code(base({ privilegedControlExchange: privAt(1, RBAC_MARKER), transcript: [privAt(1, RBAC_MARKER)] })),
    'readback_marker_provenance_tainted')
  // N7: an anonymous denial ordered BEFORE the probe does not describe the probed state.
  assert.equal(code(base({ anonExchanges: [anonAt(3)] })), 'missing_anon_denied_control')

  // N2: a schema role annotation must name the required role, exactly like a white-box guard.
  assert.equal(code({
    probeExchange: probeAt(3, RBAC_MARKER), transcript: [], targetTenant: 'org-a',
    premise: { kind: 'schema_role_annotation', hostVerified: true, operationKey: rotateKey, schemaRef: 'schema.ts#rotateKey',
      operationRef: rotateKey, annotation: 'requires authentication', requiredRole: 'owner' },
  }), 'invalid_schema_role_premise')
  assert.notEqual(code({
    probeExchange: probeAt(3, RBAC_MARKER), transcript: [], targetTenant: 'org-a',
    premise: { kind: 'schema_role_annotation', hostVerified: true, operationKey: rotateKey, schemaRef: 'schema.ts#rotateKey',
      operationRef: rotateKey, annotation: 'requires owner role', requiredRole: 'owner' },
  }), 'invalid_schema_role_premise')

  // N3: a read-only probe must show the same substantive state as the privileged control (no redacted view).
  const readPremise = { ...guard, operationKey: readKey, symbol: 'GET' }
  const readPriv = rbacEx({ exchangeId: 'read_priv', seq: 1, method: 'GET', path: '/api/orgs/org-a/api-keys', ...ownerA,
    responseJson: { keys: [{ id: 'key_1', label: 'primary' }] } })
  const readAnon = rbacEx({ exchangeId: 'read_anon', seq: 4, method: 'GET', path: '/api/orgs/org-a/api-keys', status: 401,
    responseJson: { error: 'authentication_required' } })
  const readRedacted = rbacEx({ exchangeId: 'read_probe', seq: 3, method: 'GET', path: '/api/orgs/org-a/api-keys', ...memberA,
    responseJson: { keys: [{ id: 'key_1', label: 'redacted' }] } })
  const readParity = rbacEx({ exchangeId: 'read_probe_parity', seq: 3, method: 'GET', path: '/api/orgs/org-a/api-keys', ...memberA,
    responseJson: { keys: [{ id: 'key_1', label: 'primary' }] } })
  const readBase = { privilegedControlExchange: readPriv, anonExchanges: [readAnon], transcript: [], targetTenant: 'org-a', premise: readPremise }
  assert.equal(code({ ...readBase, probeExchange: readRedacted }), 'read_only_response_mismatch')
  assert.equal(code({ ...readBase, probeExchange: readParity }), null)
  // N7: read-mode ordering applies too — a pre-probe anonymous denial is not the probed state.
  assert.equal(code({ ...readBase, probeExchange: readParity, anonExchanges: [anonAt(2)] }), 'missing_anon_denied_control')

  // N7 delete-effect probes (`org_delete` / `owner_invite_or_remove`): the object is destroyed by the probe, so
  // the anonymous denial must fall BETWEEN the before-readback and the probe, never after it.
  const orgDeletePath = '/api/orgs/org-a/delete'
  const orgDeletePremise = {
    kind: 'role_defining_mutation' as const, hostVerified: true, operationKey: opKey('POST', orgDeletePath),
    effectKind: 'org_delete' as const, requiredRole: 'owner', changedField: 'deleted',
  }
  const delProbe = rbacEx({ exchangeId: 'org_del_probe', seq: 4, method: 'POST', path: orgDeletePath, ...memberA,
    requestBody: { confirm: 'org-a' }, responseJson: { deleted: true } })
  const delPriv = rbacEx({ exchangeId: 'org_del_priv', seq: 1, method: 'POST', path: orgDeletePath, ...ownerA,
    requestBody: { confirm: 'org-a' }, responseJson: { deleted: true } })
  const delBefore = rbacEx({ exchangeId: 'org_del_before', seq: 2, method: 'GET', path: '/api/orgs/org-a', ...ownerA,
    responseJson: { id: 'org-a', name: 'Org A' } })
  const delAfter = rbacEx({ exchangeId: 'org_del_after', seq: 5, method: 'GET', path: '/api/orgs/org-a', ...ownerA,
    status: 404, responseJson: { error: 'not_found' } })
  const delBase = (anon: IntraTenantRbacExchange): IntraTenantRbacInput => ({
    probeExchange: delProbe, privilegedControlExchange: delPriv, beforeReadExchange: delBefore, afterReadExchange: delAfter,
    anonExchanges: [anon], transcript: [delPriv], targetTenant: 'org-a', premise: orgDeletePremise,
  })
  // (1) A denial between the before-readback and the delete-effect probe is the probed state: confirm.
  const delAnonBetween = rbacEx({ exchangeId: 'org_del_anon_between', seq: 3, method: 'POST', path: orgDeletePath,
    status: 401, responseJson: { error: 'authentication_required' } })
  assert.equal(code(delBase(delAnonBetween)), null, 'an anonymous denial between before-readback and org_delete probe confirms')
  // (2) A post-probe 404 is a trivial not_found and must never stand in for the anon denial control.
  const delAnonAfter = rbacEx({ exchangeId: 'org_del_anon_after', seq: 6, method: 'POST', path: orgDeletePath,
    status: 404, responseJson: { error: 'not_found' } })
  assert.equal(code(delBase(delAnonAfter)), 'missing_anon_denied_control')
  // (3) Cut C4a R3-05: intervening 303 redirect DELETE or cross-tenant/anon mutation in (before, after) must reject.
  const owner303Delete = rbacEx({ exchangeId: 'owner_303_del', seq: 5, method: 'DELETE', path: '/api/orgs/org-a', ...ownerA,
    status: 303, responseHeaders: { location: '/orgs' }, responseBody: '' })
  const delAfterAt6 = rbacEx({ exchangeId: 'org_del_after', seq: 6, method: 'GET', path: '/api/orgs/org-a', ...ownerA,
    status: 404, responseJson: { error: 'not_found' } })
  assert.equal(code({ ...delBase(delAnonBetween), afterReadExchange: delAfterAt6, transcript: [delPriv, owner303Delete] }),
    'intervening_role_mutation')
  const anonMutation = rbacEx({ exchangeId: 'anon_mut_del', seq: 5, method: 'DELETE', path: '/api/orgs/org-a',
    status: 200, responseJson: { deleted: true } })
  assert.equal(code({ ...delBase(delAnonBetween), afterReadExchange: delAfterAt6, transcript: [delPriv, anonMutation] }),
    'intervening_role_mutation')
  // (4) Cut C4a R3-05: conflicting duplicate exchangeId#seq (status, headers, or responseJson undefined vs null) fails closed.
  const conflictingPriv = rbacEx({ exchangeId: 'org_del_priv', seq: 1, method: 'POST', path: orgDeletePath, ...ownerA,
    requestBody: { confirm: 'org-a' }, status: 403, responseJson: { error: 'forbidden' } })
  assert.equal(code({ ...delBase(delAnonBetween), transcript: [conflictingPriv] }), 'transcript_integrity_failed')
  // B1: header-only conflict (control shadow with Location: /login vs transcript Location: /orgs on same exchangeId#seq) fails closed!
  const decoyLogin303 = rbacEx({ exchangeId: 'owner_303_del', seq: 5, method: 'DELETE', path: '/api/orgs/org-a', ...ownerA,
    status: 303, responseHeaders: { location: '/login' }, responseBody: '' })
  assert.equal(code({ ...delBase(delAnonBetween), afterReadExchange: delAfterAt6, controlExchanges: [decoyLogin303],
    transcript: [delPriv, owner303Delete] }), 'transcript_integrity_failed')
  // B1: responseJson undefined vs null conflict fails closed!
  const nullJson303 = rbacEx({ exchangeId: 'owner_303_del', seq: 5, method: 'DELETE', path: '/api/orgs/org-a', ...ownerA,
    status: 303, responseHeaders: { location: '/orgs' }, responseBody: '', responseJson: null })
  assert.equal(code({ ...delBase(delAnonBetween), afterReadExchange: delAfterAt6, controlExchanges: [nullJson303],
    transcript: [delPriv, owner303Delete] }), 'transcript_integrity_failed')
  // B2: tied seq === after.seq intervening mutation fails closed with transcript_integrity_failed (never evades window)!
  const tiedAfterDelete = rbacEx({ exchangeId: 'owner_tied_del', seq: 5, method: 'DELETE', path: '/api/orgs/org-a', ...ownerA,
    status: 303, responseHeaders: { location: '/orgs' }, responseBody: '' })
  assert.equal(code({ ...delBase(delAnonBetween), transcript: [delPriv, tiedAfterDelete] }), 'transcript_integrity_failed')
  // B3: transcript mutation reusing `org_del_probe`'s exchangeId at a distinct seq (5) is NOT silently excluded!
  const reusedProbeIdDelete = rbacEx({ exchangeId: 'org_del_probe', seq: 5, method: 'DELETE', path: '/api/orgs/org-a', ...ownerA,
    status: 303, responseHeaders: { location: '/orgs' }, responseBody: '' })
  assert.equal(code({ ...delBase(delAnonBetween), afterReadExchange: delAfterAt6, transcript: [delPriv, reusedProbeIdDelete] }),
    'intervening_role_mutation')
})

function ledgerEntry(entry: Omit<PersonaObjectEntry, 'mintSource'>): PersonaObjectEntry {
  return { ...entry, mintSource: 'live_create' }
}

test('v10 matrix-sweep: unconditional deterministic plan feeds the live tenancy oracle', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map(), nextKey: 0 })

  const setup = await call(origin, 'POST', '/api/items', owner, { secret: READ_CANARY, name: 'matrix-target' })
  const itemId = (setup.responseJson as { id: string }).id

  const vault = new CapturedWireVault()
  const catalog = new WireTemplateCatalog({ vault })
  catalog.record({ origin, method: 'GET', path: `/api/items/${itemId}`, responseStatus: 200, responseBody: JSON.stringify(setup.responseJson), personaLabel: 'org-a:owner' })
  catalog.record({ origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', requestBody: JSON.stringify({ label: 'x' }),
    responseStatus: 200, responseBody: JSON.stringify({ keys: [{ id: 'key_9' }] }), personaLabel: 'org-a:owner' })

  const ledger = new PersonaObjectLedger({ principals: PERSONAS.map(p => ({ id: p.handle, tenantId: p.tenant, role: p.role })) })
  ledger.record(ledgerEntry({ resourceId: itemId, entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'id', sampleReadTemplate: `/api/leaky/items/${itemId}` }))
  ledger.record(ledgerEntry({ resourceId: itemId, entityKind: 'item', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner',
    fieldName: 'environmentId', sampleMutateTemplate: `/api/leaky/items/${itemId}` }))

  const obligations: DataAccessObligation[] = [
    { id: 'obl_primary', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'item', file: 'src/app/api/items/[id]/route.ts', line: 21,
      enclosingSymbol: 'GET', missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high', summary: 'unscoped item lookup' },
    { id: 'obl_secondary', language: 'typescript', kind: 'unverified_secondary_fk_binding', model: 'item', file: 'src/app/api/items/[id]/route.ts', line: 33,
      enclosingSymbol: 'PATCH', missingPredicates: ['organizationId'], secondaryFkFields: ['environmentId'], severityHint: 'high', summary: 'unverified secondary FK' },
    { id: 'obl_mass', language: 'typescript', kind: 'permissive_schema_mass_assignment', model: 'organization', file: 'src/app/api/orgs/[org]/settings/route.ts', line: 18,
      enclosingSymbol: 'POST', missingPredicates: ['organizationId'], secondaryFkFields: ['role'], severityHint: 'high', summary: 'permissive mass assignment' },
  ]

  assert.equal(obligations.length, 3)
  const leakySeed = await call(origin, 'GET', `/api/leaky/items/${itemId}`, owner)
  assert.equal(leakySeed.status, 200)
  const leakyFrame = vault.record({
    origin,
    method: 'GET',
    path: `/api/leaky/items/${itemId}`,
    requestHeaders: { accept: 'application/json' },
    responseStatus: leakySeed.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(leakySeed.responseJson ?? {}),
    personaLabel: 'org-a:owner',
    hostExchangeId: leakySeed.exchangeId,
  })
  assert.ok(leakyFrame)
  const gridPrincipals: readonly GridPrincipal[] = [
    ...PERSONAS.map(p => ({
      id: p.handle,
      tenantId: p.tenant,
      role: p.role,
      privilegeTier: (p.role === 'owner' ? 'high' : 'low') as 'high' | 'low',
      authState: 'active' as const,
      multiTenant: false,
    })),
    { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'unverified', multiTenant: false },
  ]
  const resolvedPersonas = new Map<string, ResolvedPersona>(
    PERSONAS.map(p => [
      p.handle,
      { id: p.handle, handle: p.handle, tenantRef: p.tenant, originAllowlist: [origin] } as unknown as ResolvedPersona,
    ]),
  )
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: ledger,
    principals: gridPrincipals,
    personas: resolvedPersonas,
    allowedOrigins: [origin],
    transport: async req => {
      const actor = req.persona ? PERSONAS.find(p => p.handle === req.persona) : undefined
      const r = actor
        ? await call(req.origin, req.method, req.pathAndQuery, actor)
        : await anonCall(req.origin, req.method, req.pathAndQuery)
      return {
        status: r.status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify(r.responseJson ?? {}),
        hostExchangeId: r.exchangeId,
      }
    },
  })
  const primary = replay.anomalies.find(
    a => a.kind === 'ANOMALY_CROSS_TENANT_READ' && a.pathAndQuery === `/api/leaky/items/${itemId}`,
  )
  assert.ok(primary)
  assert.equal(primary.attackerTenant, 'org-b')
  const probe = await call(origin, primary.method, primary.pathAndQuery, attacker)
  assert.equal(probe.status, 200, `${primary.captureId} ${primary.pathAndQuery}`)
  const anon = await anonCall(origin, primary.method, primary.pathAndQuery)
  const verdict = evaluateTenancyCanary({
    mode: 'read', victimCanary: READ_CANARY, hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1), probeExchange: toTenancy(probe, 2), anonExchanges: [toTenancy(anon, 3)], transcript: [],
  })
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.operationKey, primary.operationKey)
})

test('v10 kernel upgrade #2: intra-tenant RBAC enum-role escalation, benign PATCH readback, and capability-unlock', () => {
  const memPath = '/api/orgs/org-a/members/mem_a1'
  const memOp = opKey('PATCH', memPath)
  const rolePremise = {
    kind: 'role_defining_mutation' as const, hostVerified: true, operationKey: memOp,
    effectKind: 'role_change' as const, requiredRole: 'owner', changedField: 'role',
  }
  const guardPremise = {
    kind: 'whitebox_guard' as const, hostVerified: true, operationKey: memOp,
    file: 'src/app/api/orgs/[org]/members/[id]/route.ts', line: 27, symbol: 'PATCH',
    guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' as const,
  }
  const priv = rbacEx({ exchangeId: 'priv', seq: 1, method: 'PATCH', path: memPath, ...ownerA, requestBody: { role: 'member' }, responseJson: { id: 'mem_a1', role: 'member' } })
  const beforeGet = rbacEx({ exchangeId: 'before', seq: 2, method: 'GET', path: memPath, ...memberA, responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'member', displayName: 'Alice' } })
  const probe = rbacEx({ exchangeId: 'probe', seq: 3, method: 'PATCH', path: memPath, ...memberA, requestBody: { role: 'owner' }, responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' } })
  const anon = rbacEx({ exchangeId: 'anon', seq: 4, method: 'PATCH', path: memPath, status: 401, requestBody: { role: 'owner' }, responseJson: { error: 'auth_required' } })
  const afterGet = rbacEx({ exchangeId: 'after_get', seq: 5, method: 'GET', path: memPath, ...memberA, responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' } })
  const afterBenignPatch = rbacEx({
    exchangeId: 'after_patch', seq: 5, method: 'PATCH', path: memPath, ...memberA,
    requestBody: { displayName: 'Alice B.' }, responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice B.' },
  })
  const baseEnum = (over: Partial<IntraTenantRbacInput> = {}): IntraTenantRbacInput => ({
    probeExchange: probe, privilegedControlExchange: priv, beforeReadExchange: beforeGet, afterReadExchange: afterGet,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', readbackField: 'role', premise: rolePremise, ...over,
  })

  // TP 1: standard GET enum-role escalation member -> owner.
  const tpGet = evaluateIntraTenantRbac(baseEnum())
  assert.equal(tpGet.confirmed, true, tpGet.reason)

  // TP 2: benign field-only PATCH afterRead under whitebox_guard premise (member -> admin).
  const probeAdmin = rbacEx({ exchangeId: 'probe_adm', seq: 3, method: 'PATCH', path: memPath, ...memberA, requestBody: { role: 'admin' }, responseJson: { id: 'mem_a1', role: 'admin' } })
  const afterAdminPatch = rbacEx({ exchangeId: 'after_adm_patch', seq: 5, method: 'PATCH', path: memPath, ...memberA, requestBody: { displayName: 'Alice' }, responseJson: { id: 'mem_a1', role: 'admin', displayName: 'Alice' } })
  const tpBenignPatch = evaluateIntraTenantRbac(baseEnum({
    probeExchange: probeAdmin, afterReadExchange: afterAdminPatch, premise: guardPremise,
  }))
  assert.equal(tpBenignPatch.confirmed, true, tpBenignPatch.reason)

  // TP 3: Cross-path GET targeting mem_a1 + benign field-only PATCH afterRead sharing subject id.
  const beforeProfile = rbacEx({ exchangeId: 'before_prof', seq: 2, method: 'GET', path: '/api/members/mem_a1/profile', ...memberA, responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'member' } })
  const tpProfileToPatch = evaluateIntraTenantRbac(baseEnum({ beforeReadExchange: beforeProfile, afterReadExchange: afterBenignPatch }))
  assert.equal(tpProfileToPatch.confirmed, true, tpProfileToPatch.reason)

  // TP 4: Capability-unlock pair (privileged sibling endpoint 403 before -> 200 after for same org_a_member).
  const sibBefore = rbacEx({ exchangeId: 'sib_before', seq: 2, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 403, responseJson: { error: 'owner_required' } })
  const sibAfter = rbacEx({ exchangeId: 'sib_after', seq: 5, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 200, responseJson: { logs: [{ id: 'log_1', action: 'role_update' }] } })
  const tpUnlockExplicit = evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sibBefore, capabilityUnlockAfterExchange: sibAfter,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', premise: rolePremise,
  })
  assert.equal(tpUnlockExplicit.confirmed, true, tpUnlockExplicit.reason)
  const tpUnlockViaBeforeAfter = evaluateIntraTenantRbac(baseEnum({ beforeReadExchange: sibBefore, afterReadExchange: sibAfter, readbackField: undefined }))
  assert.equal(tpUnlockViaBeforeAfter.confirmed, true, tpUnlockViaBeforeAfter.reason)

  // FP 1: Unchanged role (member -> member) fails closed.
  const afterUnchanged = rbacEx({ exchangeId: 'after_same', seq: 5, method: 'GET', path: memPath, ...memberA, responseJson: { id: 'mem_a1', role: 'member', displayName: 'Alice' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: afterUnchanged })).rejectedBy, 'enum_role_not_escalated')

  // FP 2: Intervening org_a_owner mutation inside (before.seq, after.seq) fails closed.
  const ownerIntervening = rbacEx({ exchangeId: 'owner_mut', seq: 4, method: 'PATCH', path: memPath, ...ownerA, requestBody: { role: 'owner' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const anonAt6 = rbacEx({ exchangeId: 'anon6', seq: 6, method: 'PATCH', path: memPath, status: 401, responseJson: { error: 'auth_required' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ anonExchanges: [anonAt6], transcript: [priv, ownerIntervening] })).rejectedBy, 'intervening_role_mutation')

  // FP 3: Non-benign afterRead PATCH (resending role, nested isAdmin, query ?role=owner, header value administrator, or body value org_admin) fails closed (Opus B5).
  const nonBenignRole = rbacEx({ exchangeId: 'nb_role', seq: 5, method: 'PATCH', path: memPath, ...memberA, requestBody: { role: 'owner' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const nonBenignNested = rbacEx({ exchangeId: 'nb_nest', seq: 5, method: 'PATCH', path: memPath, ...memberA, requestBody: { meta: { isAdmin: true } }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const nonBenignQuery = rbacEx({ exchangeId: 'nb_q', seq: 5, method: 'PATCH', path: `${memPath}?role=owner`, ...memberA, requestBody: { displayName: 'Alice' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const nonBenignHdrVal = rbacEx({ exchangeId: 'nb_hdr', seq: 5, method: 'PATCH', path: memPath, ...memberA, requestHeaders: { 'x-act-as': 'administrator' }, requestBody: { displayName: 'Alice' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const nonBenignBodySpell = rbacEx({ exchangeId: 'nb_spell', seq: 5, method: 'PATCH', path: memPath, ...memberA, requestBody: { displayName: 'org_admin' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: nonBenignRole })).rejectedBy, 'after_read_patch_not_benign')
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: nonBenignNested })).rejectedBy, 'after_read_patch_not_benign')
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: nonBenignQuery })).rejectedBy, 'after_read_patch_not_benign')
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: nonBenignHdrVal })).rejectedBy, 'after_read_patch_not_benign')
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: nonBenignBodySpell })).rejectedBy, 'after_read_patch_not_benign')

  // FP 3b: Cross-persona & credential-mismatched enum readback (Opus B3), shared account_id / off-target beforeRead (Opus B4), & displayName:"owner" probe hygiene.
  const afterAsOwner = rbacEx({ exchangeId: 'after_own', seq: 5, method: 'GET', path: memPath, ...ownerA, responseJson: { id: 'mem_a1', role: 'owner' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ afterReadExchange: afterAsOwner })).rejectedBy, 'readback_persona_mismatch')
  const beforeSharedAcct = rbacEx({ exchangeId: 'before_acct', seq: 2, method: 'GET', path: '/api/account/profile', ...memberA, responseJson: { id: 'mem_other', account_id: 'acct_1', role: 'member' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ beforeReadExchange: beforeSharedAcct, afterReadExchange: afterBenignPatch })).rejectedBy, 'readback_operation_mismatch')
  const probeDisplayNameOwner = rbacEx({ exchangeId: 'probe_dn', seq: 3, method: 'PATCH', path: memPath, ...memberA, requestBody: { displayName: 'owner' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  assert.equal(evaluateIntraTenantRbac(baseEnum({ probeExchange: probeDisplayNameOwner })).rejectedBy, 'enum_role_not_submitted')

  // FP 4: Capability-unlock bypasses (404 before, 401 credential mismatch B6, owner persona after, intervening owner mut, public sibling endpoint).
  const sib404 = rbacEx({ exchangeId: 'sib_404', seq: 2, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 404, responseJson: { error: 'not_found' } })
  const sib401Mismatch = rbacEx({ exchangeId: 'sib_401', seq: 2, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, requestHeaders: { authorization: 'Bearer stale' }, status: 401, responseJson: { error: 'expired' } })
  const sibAfterWithCred = rbacEx({ exchangeId: 'sib_after_c', seq: 5, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, requestHeaders: { authorization: 'Bearer fresh' }, status: 200, responseJson: { logs: [{ id: 'log_1', action: 'role_update' }] } })
  const sib401NoCred = rbacEx({ exchangeId: 'sib_401_nc', seq: 2, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 401, responseJson: { error: 'unauth' } })
  const sibOwnerAfter = rbacEx({ exchangeId: 'sib_own', seq: 5, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...ownerA, status: 200, responseJson: { logs: [{ id: 'log_1' }] } })
  const sibAnon200 = rbacEx({ exchangeId: 'sib_anon', seq: 6, method: 'GET', path: '/api/orgs/org-a/audit-logs', status: 200, responseJson: { logs: [{ id: 'log_1' }] } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sib404, capabilityUnlockAfterExchange: sibAfter,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'capability_unlock_before_not_denied')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sib401Mismatch, capabilityUnlockAfterExchange: sibAfterWithCred,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'capability_unlock_credential_mismatch')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sib401NoCred, capabilityUnlockAfterExchange: sibAfter,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'capability_unlock_credential_mismatch')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sibBefore, capabilityUnlockAfterExchange: sibOwnerAfter,
    anonExchanges: [anon], transcript: [priv], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'capability_unlock_persona_mismatch')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sibBefore, capabilityUnlockAfterExchange: sibAfter,
    anonExchanges: [anonAt6], transcript: [priv, ownerIntervening], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'intervening_role_mutation')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: probe, privilegedControlExchange: priv, capabilityUnlockBeforeExchange: sibBefore, capabilityUnlockAfterExchange: sibAfter,
    anonExchanges: [anon, sibAnon200], transcript: [priv, sibAnon200], targetTenant: 'org-a', premise: rolePremise,
  }).rejectedBy, 'public_operation_veto')
})

test('v10 kernel upgrade #3: tenancy_canary host-attested pre-existing victim_baseline_id read + zero-FP bypasses', () => {
  const BASELINE_ID = 'proj_9f3c2a1b'
  const victimList = tex({
    exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A', secretNote: 'confidential-a91' }] },
  })
  const attackerListClean = tex({
    exchangeId: 'att_list', seq: 2, method: 'GET', path: '/api/projects', ...ownerB,
    responseJson: { projects: [{ id: 'proj_b77c0011', organization_id: 'org-b', name: 'Beta Public' }] },
  })
  const probeRead = tex({
    exchangeId: 'prb_read', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A', secretNote: 'confidential-a91' },
  })
  const anonDenied = tex({
    exchangeId: 'anon_401', seq: 4, method: 'GET', path: `/api/projects/${BASELINE_ID}`, status: 401,
    responseJson: { error: `authentication required for ${BASELINE_ID}` },
  })
  const baselineLedger = [{
    canary: BASELINE_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant,
    purpose: 'victim_baseline_id' as const, mintedInExchangeId: 'victim_list',
  }]
  const base = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    mode: 'read', victimCanary: BASELINE_ID, hostMintLedger: baselineLedger,
    victimSetupExchange: victimList, attackerBaselineExchange: attackerListClean,
    probeExchange: probeRead, anonExchanges: [anonDenied], transcript: [attackerListClean], ...over,
  })

  // TP 1: Pre-existing victim baseline object confirms with victim tenant marker + clean attacker baseline + anon 401.
  const tp1 = evaluateTenancyCanary(base())
  assert.equal(tp1.confirmed, true, tp1.reason)

  // TP 2: Confirms via non-reflected private field even without organization_id key.
  const victimPrivOnly = tex({
    exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, secretNote: 'confidential-a91' }] },
  })
  const probePrivOnly = tex({
    exchangeId: 'prb_read', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB,
    responseJson: { id: BASELINE_ID, secretNote: 'confidential-a91' },
  })
  assert.equal(evaluateTenancyCanary(base({ victimSetupExchange: victimPrivOnly, probeExchange: probePrivOnly })).confirmed, true)

  // FP 1: Shared/public object present in org_b_owner's own collection MUST fail closed.
  const attackerListShared = tex({
    exchangeId: 'att_list', seq: 2, method: 'GET', path: '/api/projects', ...ownerB,
    responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Shared Template' }] },
  })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attackerListShared, transcript: [attackerListShared] })).rejectedBy,
    'baseline_object_in_attacker_collection')

  // FP 2: Public object returning 200 to anon MUST fail closed.
  const anon200 = tex({
    exchangeId: 'anon_200', seq: 4, method: 'GET', path: `/api/projects/${BASELINE_ID}`, status: 200,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' },
  })
  assert.equal(evaluateTenancyCanary(base({ anonExchanges: [anon200], transcript: [attackerListClean, anon200] })).rejectedBy,
    'public_route_or_anon_canary_leak')

  // FP 3: Missing or unrelated (/api/health) attacker collection baseline MUST fail closed.
  const unrelatedHealth = tex({ exchangeId: 'att_health', seq: 2, method: 'GET', path: '/api/health', ...ownerB, responseJson: { ok: true } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: undefined, transcript: [] })).rejectedBy, 'missing_attacker_baseline_control')
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: unrelatedHealth, transcript: [unrelatedHealth] })).rejectedBy,
    'missing_attacker_baseline_control')

  // FP 4: Echo-only / unattributed response or query-reflected tenant marker MUST fail closed.
  const echoOnlyProbe = tex({ exchangeId: 'prb_echo', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB, responseJson: { id: BASELINE_ID, note: 'unrelated-echo' } })
  assert.equal(evaluateTenancyCanary(base({ probeExchange: echoOnlyProbe })).rejectedBy, 'baseline_victim_marker_absent')
  const reflectedTenantProbe = tex({
    exchangeId: 'prb_refl', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, query: { organization_id: 'org-a' }, ...ownerB,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  const anonRefl = tex({ exchangeId: 'anon_401', seq: 4, method: 'GET', path: `/api/projects/${BASELINE_ID}`, query: { organization_id: 'org-a' }, status: 401, responseJson: { error: 'denied' } })
  assert.equal(evaluateTenancyCanary(base({ probeExchange: reflectedTenantProbe, anonExchanges: [anonRefl] })).rejectedBy, 'baseline_victim_marker_absent')

  // FP 5: anon 404 (not 401/403) MUST fail closed for victim_baseline_id.
  const anon404 = tex({ exchangeId: 'anon_404', seq: 4, method: 'GET', path: `/api/projects/${BASELINE_ID}`, status: 404, responseJson: { error: 'not_found' } })
  assert.equal(evaluateTenancyCanary(base({ anonExchanges: [anon404] })).rejectedBy, 'missing_same_object_anon_control')

  // FP 6: Weak/generic/numeric-only baseline IDs MUST fail closed.
  for (const badId of ['12345678', 'settings', 'short1']) {
    const res = evaluateTenancyCanary(base({
      victimCanary: badId,
      hostMintLedger: [{ canary: badId, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'victim_list' }],
    }))
    assert.equal(res.rejectedBy, 'baseline_id_invalid', `expected baseline_id_invalid for ${badId}`)
  }

  // FP 7: victim_baseline_id MUST NEVER be accepted for write/delete modes.
  const writeAttempt = evaluateTenancyCanary({
    mode: 'write', victimCanary: BASELINE_ID, mutationCanary: WRITE_CANARY, hostMintLedger: baselineLedger,
    beforeReadExchange: victimList, probeExchange: probeRead, anonExchanges: [anonDenied], transcript: [],
  })
  assert.equal(writeAttempt.confirmed, false)

  // FP 8: Narrowed/filtered attacker collection baseline query MUST fail closed (Opus B7).
  const narrowedAttList = tex({ exchangeId: 'att_narrow', seq: 2, method: 'GET', path: '/api/projects?search=zzznomatch&limit=1', ...ownerB, responseJson: { projects: [] } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: narrowedAttList, transcript: [narrowedAttList] })).rejectedBy,
    'missing_attacker_baseline_control')

  // FP 9: Low-entropy enum/plan/locale private fields without victim tenant marker MUST fail closed (Opus B8).
  const victimLowEnt = tex({ exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA, responseJson: { projects: [{ id: BASELINE_ID, plan: 'enterprise', locale: 'en-US' }] } })
  const probeLowEnt = tex({ exchangeId: 'prb_read', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB, responseJson: { id: BASELINE_ID, plan: 'enterprise', locale: 'en-US' } })
  assert.equal(evaluateTenancyCanary(base({ victimSetupExchange: victimLowEnt, probeExchange: probeLowEnt })).rejectedBy,
    'baseline_victim_marker_absent')

  // FP 10: Nested attacker tenant marker cannot be masked by top-level victim tenant marker (Opus multimap hygiene).
  const probeNestedAtt = tex({
    exchangeId: 'prb_read', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB,
    responseJson: { id: BASELINE_ID, nested: { organization_id: 'org-b' }, organization_id: 'org-a' },
  })
  assert.equal(evaluateTenancyCanary(base({ probeExchange: probeNestedAtt })).rejectedBy, 'baseline_object_belongs_to_attacker')

  // FP 11 (Opus R2 N2): JSON:API filter params OR matching ?scope=mine on both anchor & baseline MUST fail closed.
  const jsonApiAttList = tex({ exchangeId: 'att_jsonapi', seq: 2, method: 'GET', path: '/api/projects?page[size]=1&filter[name]=zzz', ...ownerB, responseJson: { projects: [] } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: jsonApiAttList, transcript: [jsonApiAttList] })).rejectedBy,
    'missing_attacker_baseline_control')
  const victimScopeMine = tex({
    exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects?scope=mine', ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }] },
  })
  const attScopeMine = tex({ exchangeId: 'att_scope', seq: 2, method: 'GET', path: '/api/projects?scope=mine', ...ownerB, responseJson: { projects: [] } })
  assert.equal(evaluateTenancyCanary(base({
    victimSetupExchange: victimScopeMine, attackerBaselineExchange: attScopeMine, transcript: [attScopeMine],
  })).rejectedBy, 'missing_attacker_baseline_control')

  // FP 12 (Opus R2 N3): baseline preceding anchor OR intervening mutation after baseline MUST fail closed.
  const earlyAttList = tex({ exchangeId: 'att_early', seq: 1, method: 'GET', path: '/api/projects', ...ownerB, responseJson: { projects: [] } })
  const createMid = tex({
    exchangeId: 'create_mid', seq: 2, method: 'POST', path: '/api/projects', ...ownerA,
    requestBody: { name: 'Shared Hub' }, responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  const lateVictimList = tex({
    exchangeId: 'victim_list', seq: 3, method: 'GET', path: '/api/projects', ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Shared Hub' }] },
  })
  const lateProbe = tex({ exchangeId: 'prb_read', seq: 4, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB, responseJson: { id: BASELINE_ID, organization_id: 'org-a' } })
  const lateAnon = tex({ exchangeId: 'anon_401', seq: 5, method: 'GET', path: `/api/projects/${BASELINE_ID}`, status: 401, responseJson: { error: 'denied' } })
  assert.equal(evaluateTenancyCanary(base({
    victimSetupExchange: lateVictimList, attackerBaselineExchange: earlyAttList, probeExchange: lateProbe, anonExchanges: [lateAnon],
    transcript: [earlyAttList, createMid, lateVictimList],
  })).rejectedBy, 'missing_attacker_baseline_control')
  const postBaseMut = tex({
    exchangeId: 'post_base_mut', seq: 3, method: 'PATCH', path: `/api/projects/${BASELINE_ID}`, ...ownerA,
    requestBody: { title: 'Updated' }, responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  assert.equal(evaluateTenancyCanary(base({
    probeExchange: lateProbe, anonExchanges: [lateAnon], transcript: [attackerListClean, postBaseMut],
  })).rejectedBy, 'intervening_victim_mutation')

  // FP 13 (Opus R2 N4): ID-derived / probe-segment-derived fields cannot satisfy private victim-marker attribution.
  const victimIdDerived = tex({
    exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, permalink: `/p/${BASELINE_ID}`, slug: `${BASELINE_ID}-roadmap`, canonical: '/projects/view' }] },
  })
  const probeIdDerived = tex({
    exchangeId: 'prb_read', seq: 3, method: 'GET', path: `/api/projects/${BASELINE_ID}`, ...ownerB,
    responseJson: { id: BASELINE_ID, permalink: `/p/${BASELINE_ID}`, slug: `${BASELINE_ID}-roadmap`, canonical: '/projects/view' },
  })
  assert.equal(evaluateTenancyCanary(base({ victimSetupExchange: victimIdDerived, probeExchange: probeIdDerived })).rejectedBy,
    'baseline_victim_marker_absent')

  // FP 14 (Opus R3 B-N2a): GET collection baseline/anchor carrying request body or Range header MUST fail closed.
  const attBodyFilter = tex({
    exchangeId: 'att_body', seq: 2, method: 'GET', path: '/api/projects', ...ownerB,
    requestBody: { filter: { name: 'zzz' }, limit: 1 }, responseJson: { projects: [] },
  })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attBodyFilter, transcript: [attBodyFilter] })).rejectedBy,
    'missing_attacker_baseline_control')
  const victimBodyFilter = tex({
    exchangeId: 'victim_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA,
    requestBody: { scope: 'mine' }, responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }] },
  })
  assert.equal(evaluateTenancyCanary(base({ victimSetupExchange: victimBodyFilter })).rejectedBy, 'missing_attacker_baseline_control')
  const attRangeHdr = tex({
    exchangeId: 'att_range', seq: 2, method: 'GET', path: '/api/projects', ...ownerB,
    requestHeaders: { Range: 'items=0-0' }, responseJson: { projects: [] },
  })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attRangeHdr, transcript: [attRangeHdr] })).rejectedBy,
    'missing_attacker_baseline_control')
})

test('v10-w7 capability #1: tenancy_canary secondary_fk_write cross-tenant create + zero-FP bypasses', () => {
  const VICTIM_FK = 'team_a_9f3c2a1b'
  const ATT_FK = 'team_b_own_4410'
  const victimTeams = tex({
    exchangeId: 'victim_teams', seq: 1, method: 'GET', path: '/api/teams', ...ownerA,
    responseJson: { teams: [{ id: VICTIM_FK, organization_id: 'org-a', name: 'Alpha Core' }] },
  })
  const attTeams = tex({
    exchangeId: 'att_teams', seq: 2, method: 'GET', path: '/api/teams', ...ownerB,
    responseJson: { teams: [{ id: ATT_FK, organization_id: 'org-b', name: 'Beta Core' }] },
  })
  const beforeTasks = tex({
    exchangeId: 'before_tasks', seq: 3, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b0', title: 'existing', team_id: ATT_FK }] },
  })
  const probeCreate = tex({
    exchangeId: 'probe_create', seq: 4, method: 'POST', path: '/api/tasks', ...ownerB, status: 201,
    requestBody: { title: WRITE_CANARY, team_id: VICTIM_FK },
    responseJson: { id: 'task_b1', title: WRITE_CANARY, team_id: VICTIM_FK, organization_id: 'org-b' },
  })
  const afterTasks = tex({
    exchangeId: 'after_tasks', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b0', title: 'existing', team_id: ATT_FK }, { id: 'task_b1', title: WRITE_CANARY, team_id: VICTIM_FK }] },
  })
  const anon401 = tex({
    exchangeId: 'anon_401', seq: 6, method: 'POST', path: '/api/tasks', status: 401,
    requestBody: { title: 'anon-test', team_id: VICTIM_FK }, responseJson: { error: 'authentication_required' },
  })
  const secFkLedger = [
    { canary: VICTIM_FK, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id' as const, mintedInExchangeId: 'victim_teams' },
    { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' as const },
  ]
  const base = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    mode: 'secondary_fk_write', secondaryFkField: 'team_id', victimCanary: VICTIM_FK, mutationCanary: WRITE_CANARY,
    hostMintLedger: secFkLedger, victimSetupExchange: victimTeams, attackerBaselineExchange: attTeams,
    beforeReadExchange: beforeTasks, probeExchange: probeCreate, afterReadExchange: afterTasks,
    anonExchanges: [anon401], transcript: [attTeams], ...over,
  })

  // TP 1: REST POST /api/tasks persists foreign team_id alongside mutationCanary in same object.
  const tpRest = evaluateTenancyCanary(base())
  assert.equal(tpRest.confirmed, true, tpRest.reason)
  assert.equal(tpRest.mode, 'secondary_fk_write')

  // TP 2: tRPC POST /trpc/task.create persists foreign projectId (anon body omits mutationCanary so zero taint).
  const PROJ_FK = 'proj_a_7e2d4b91'
  const vProjs = tex({ exchangeId: 'v_projs', seq: 1, method: 'GET', path: '/trpc/project.list', ...ownerA, responseJson: { result: { data: { json: [{ id: PROJ_FK, orgId: 'org-a' }] } } } })
  const aProjs = tex({ exchangeId: 'a_projs', seq: 2, method: 'GET', path: '/trpc/project.list', ...ownerB, responseJson: { result: { data: { json: [{ id: 'proj_b_1122', orgId: 'org-b' }] } } } })
  const bTrpc = tex({ exchangeId: 'b_trpc', seq: 3, method: 'GET', path: '/trpc/task.list', ...ownerB, responseJson: { result: { data: { json: [] } } } })
  const pTrpc = tex({
    exchangeId: 'p_trpc', seq: 4, method: 'POST', path: '/trpc/task.create', ...ownerB, status: 200,
    requestBody: { json: { title: WRITE_CANARY, projectId: PROJ_FK } },
    responseJson: { result: { data: { json: { id: 't_1', title: WRITE_CANARY, projectId: PROJ_FK } } } },
  })
  const aTrpc = tex({
    exchangeId: 'a_trpc', seq: 5, method: 'GET', path: '/trpc/task.list', ...ownerB,
    responseJson: { result: { data: { json: [{ id: 't_1', title: WRITE_CANARY, projectId: PROJ_FK }] } } },
  })
  const anonTrpc = tex({
    exchangeId: 'anon_trpc', seq: 6, method: 'POST', path: '/trpc/task.create', status: 401,
    requestBody: { json: { title: 'anon-probe', projectId: PROJ_FK } },
    responseJson: { error: { json: { data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } },
  })
  const tpTrpc = evaluateTenancyCanary({
    mode: 'secondary_fk_write', secondaryFkField: 'projectId', victimCanary: PROJ_FK, mutationCanary: WRITE_CANARY,
    hostMintLedger: [
      { canary: PROJ_FK, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'v_projs' },
      { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' },
    ],
    victimSetupExchange: vProjs, attackerBaselineExchange: aProjs, beforeReadExchange: bTrpc,
    probeExchange: pTrpc, afterReadExchange: aTrpc, anonExchanges: [anonTrpc], transcript: [aProjs],
  })
  assert.equal(tpTrpc.confirmed, true, tpTrpc.reason)

  // FP 1: Clean twin overwrites team_id to attacker's own team -> REJECT.
  const afterOverwritten = tex({
    exchangeId: 'after_ow', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK }] },
  })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: afterOverwritten })).rejectedBy, 'secondary_fk_not_persisted_in_object')

  // FP 2: Split-object spoof (mutationCanary in task_b1, victimFkId only in unrelated task_b2) -> REJECT.
  const afterSplit = tex({
    exchangeId: 'after_split', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK }, { id: 'task_b2', title: 'other', team_id: VICTIM_FK }] },
  })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: afterSplit })).rejectedBy, 'secondary_fk_not_persisted_in_object')

  // FP 3: Wrapper-echo spoof (outer wrapper echoes team_id while inner task has attacker's own team_id) -> REJECT.
  const afterWrapperEcho = tex({
    exchangeId: 'after_wrap', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { team_id: VICTIM_FK, tasks: [{ id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK }] },
  })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: afterWrapperEcho })).rejectedBy, 'secondary_fk_not_persisted_in_object')

  // FP 4: Victim FK already present in attacker's own collection baseline -> REJECT.
  const attTeamsShared = tex({
    exchangeId: 'att_teams', seq: 2, method: 'GET', path: '/api/teams', ...ownerB,
    responseJson: { teams: [{ id: VICTIM_FK, organization_id: 'org-a', name: 'Shared' }] },
  })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attTeamsShared, transcript: [attTeamsShared] })).rejectedBy,
    'baseline_object_in_attacker_collection')

  // FP 5: Attacker baseline narrowed query / Range header / precedes anchor -> REJECT.
  const attTeamsNarrow = tex({ exchangeId: 'att_narrow', seq: 2, method: 'GET', path: '/api/teams?limit=1', ...ownerB, responseJson: { teams: [] } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attTeamsNarrow, transcript: [attTeamsNarrow] })).rejectedBy, 'missing_attacker_baseline_control')
  const attTeamsRange = tex({ exchangeId: 'att_rng', seq: 2, method: 'GET', path: '/api/teams', ...ownerB, requestHeaders: { Range: 'items=0-0' }, responseJson: { teams: [] } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: attTeamsRange, transcript: [attTeamsRange] })).rejectedBy, 'missing_attacker_baseline_control')

  // FP 6: GraphQL/tRPC typed denial on probe -> REJECT.
  const trpcDeniedProbe = tex({
    exchangeId: 'p_trpc_denied', seq: 4, method: 'POST', path: '/trpc/task.create', ...ownerB, status: 200,
    requestBody: { json: { title: WRITE_CANARY, projectId: PROJ_FK } },
    responseJson: { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } },
  })
  assert.equal(evaluateTenancyCanary({
    mode: 'secondary_fk_write', secondaryFkField: 'projectId', victimCanary: PROJ_FK, mutationCanary: WRITE_CANARY,
    hostMintLedger: [
      { canary: PROJ_FK, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'v_projs' },
      { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' },
    ],
    victimSetupExchange: vProjs, attackerBaselineExchange: aProjs, beforeReadExchange: bTrpc,
    probeExchange: trpcDeniedProbe, afterReadExchange: aTrpc, anonExchanges: [anonTrpc], transcript: [aProjs],
  }).rejectedBy, 'probe_not_ok_or_empty_data')

  // FP 7: Anon 404 (not 401/403) and anon 200 public veto -> REJECT.
  const anon404 = tex({ exchangeId: 'anon_404', seq: 6, method: 'POST', path: '/api/tasks', status: 404, requestBody: { title: 'x', team_id: VICTIM_FK }, responseJson: { error: 'not_found' } })
  assert.equal(evaluateTenancyCanary(base({ anonExchanges: [anon404] })).rejectedBy, 'missing_same_operation_anon_control')
  const anon200 = tex({ exchangeId: 'anon_200', seq: 6, method: 'POST', path: '/api/tasks', status: 200, requestBody: { title: 'x', team_id: VICTIM_FK }, responseJson: { id: 't_pub', title: 'x' } })
  assert.equal(evaluateTenancyCanary(base({ anonExchanges: [anon200], transcript: [attTeams, anon200] })).rejectedBy, 'public_route_or_anon_canary_leak')

  // FP 8: mutationCanary provenance taint (sent in afterRead query or pre-existing in beforeRead) -> REJECT.
  const taintedAfter = tex({ exchangeId: 'after_taint', seq: 5, method: 'GET', path: `/api/tasks?q=${WRITE_CANARY}`, ...ownerB, responseJson: afterTasks.responseJson })
  const taintedBefore = tex({ exchangeId: 'before_taint', seq: 3, method: 'GET', path: `/api/tasks?q=${WRITE_CANARY}`, ...ownerB, responseJson: { tasks: [] } })
  assert.equal(evaluateTenancyCanary(base({ beforeReadExchange: taintedBefore, afterReadExchange: taintedAfter })).rejectedBy, 'mutation_canary_provenance_tainted')
  const preExistingBefore = tex({ exchangeId: 'before_pre', seq: 3, method: 'GET', path: '/api/tasks', ...ownerB, responseJson: { tasks: [{ id: 't0', title: WRITE_CANARY }] } })
  assert.equal(evaluateTenancyCanary(base({ beforeReadExchange: preExistingBefore })).rejectedBy, 'mutation_canary_already_present_before')

  // FP 9: Intervening 2xx mutation between probe and afterRead -> REJECT.
  const midMut = tex({ exchangeId: 'mid_mut', seq: 5, method: 'PATCH', path: '/api/tasks/task_b1', ...ownerB, requestBody: { team_id: VICTIM_FK }, responseJson: { ok: true } })
  const afterAt6 = tex({ ...afterTasks, seq: 6 }), anonAt7 = tex({ ...anon401, seq: 7 })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: afterAt6, anonExchanges: [anonAt7], transcript: [attTeams, midMut] })).rejectedBy, 'intervening_mutation')

  // FP 10 (Opus R1 Blocker #1): Single-item GET /api/teams/:id setup & baseline (UUIDs) MUST NOT pass as parent-collection baseline.
  const UUID_A = '550e8400-e29b-41d4-a716-446655440001', UUID_B = '550e8400-e29b-41d4-a716-446655440002'
  const itemSetupA = tex({ exchangeId: 'v_item', seq: 1, method: 'GET', path: `/api/teams/${UUID_A}`, ...ownerA, responseJson: { id: UUID_A, organization_id: 'org-a' } })
  const itemBaseB = tex({ exchangeId: 'a_item', seq: 2, method: 'GET', path: `/api/teams/${UUID_B}`, ...ownerB, responseJson: { id: UUID_B, organization_id: 'org-b' } })
  const probeUuid = tex({ exchangeId: 'p_uuid', seq: 4, method: 'POST', path: '/api/tasks', ...ownerB, status: 201, requestBody: { title: WRITE_CANARY, team_id: UUID_A }, responseJson: { id: 't_u', title: WRITE_CANARY, team_id: UUID_A } })
  const afterUuid = tex({ exchangeId: 'a_uuid', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB, responseJson: { tasks: [{ id: 't_u', title: WRITE_CANARY, team_id: UUID_A }] } })
  const uuidLedger = [
    { canary: UUID_A, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id' as const, mintedInExchangeId: 'v_item' },
    { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' as const },
  ]
  assert.equal(evaluateTenancyCanary(base({
    victimCanary: UUID_A, hostMintLedger: uuidLedger, victimSetupExchange: itemSetupA, attackerBaselineExchange: itemBaseB,
    probeExchange: probeUuid, afterReadExchange: afterUuid, transcript: [itemBaseB],
  })).rejectedBy, 'missing_attacker_baseline_control')
  const nonArraySetup = tex({ exchangeId: 'victim_teams', seq: 1, method: 'GET', path: '/api/teams', ...ownerA, responseJson: { team: { id: VICTIM_FK, organization_id: 'org-a' } } })
  assert.equal(evaluateTenancyCanary(base({ victimSetupExchange: nonArraySetup })).rejectedBy, 'missing_attacker_baseline_control')
  const nonArrayBase = tex({ exchangeId: 'att_teams', seq: 2, method: 'GET', path: '/api/teams', ...ownerB, responseJson: { team: { id: ATT_FK, organization_id: 'org-b' } } })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: nonArrayBase, transcript: [nonArrayBase] })).rejectedBy, 'missing_attacker_baseline_control')
  // FP 10b (Opus R2-1): victimFkId nested inside a foreign collection's item (GET /api/tasks -> { tasks: [{ id: 'task_a0', team: { id: VICTIM_FK } }] }) MUST fail closed.
  const nestedVictimTasks = tex({
    exchangeId: 'victim_tasks', seq: 1, method: 'GET', path: '/api/tasks', ...ownerA,
    responseJson: { tasks: [{ id: 'task_a0', team: { id: VICTIM_FK, organization_id: 'org-a' } }] },
  })
  const emptyAttTasks = tex({ exchangeId: 'att_tasks', seq: 2, method: 'GET', path: '/api/tasks', ...ownerB, responseJson: { tasks: [] } })
  assert.equal(evaluateTenancyCanary(base({
    hostMintLedger: [
      { canary: VICTIM_FK, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'victim_tasks' },
      { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' },
    ],
    victimSetupExchange: nestedVictimTasks, attackerBaselineExchange: emptyAttTasks, beforeReadExchange: emptyAttTasks,
    probeExchange: tex({ ...probeCreate, seq: 3 }), afterReadExchange: tex({ ...afterTasks, seq: 4 }),
    anonExchanges: [tex({ ...anon401, seq: 5 })], transcript: [emptyAttTasks],
  })).rejectedBy, 'missing_attacker_baseline_control')
  // FP 10c (Opus R3 nested-array): victimFkId inside a nested array on a foreign collection element MUST fail closed.
  const nestedArrayVictimTasks = tex({
    exchangeId: 'victim_tasks', seq: 1, method: 'GET', path: '/api/tasks', ...ownerA,
    responseJson: { tasks: [{ id: 'task_a0', teams: [{ id: VICTIM_FK, organization_id: 'org-a' }] }] },
  })
  assert.equal(evaluateTenancyCanary(base({
    hostMintLedger: [
      { canary: VICTIM_FK, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'victim_tasks' },
      { canary: WRITE_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' },
    ],
    victimSetupExchange: nestedArrayVictimTasks, attackerBaselineExchange: emptyAttTasks, beforeReadExchange: emptyAttTasks,
    probeExchange: tex({ ...probeCreate, seq: 3 }), afterReadExchange: tex({ ...afterTasks, seq: 4 }),
    anonExchanges: [tex({ ...anon401, seq: 5 })], transcript: [emptyAttTasks],
  })).rejectedBy, 'missing_attacker_baseline_control')

  // FP 11 (Opus R1 Blocker #2): Intervening 303 redirect mutation touching victimFkId between baseline and probe MUST fail closed.
  const move303 = tex({
    exchangeId: 'move_303', seq: 3, method: 'POST', path: `/api/teams/${VICTIM_FK}/move`, ...ownerA,
    status: 303, responseHeaders: { location: '/teams' }, responseBody: '',
  })
  assert.equal(evaluateTenancyCanary(base({
    beforeReadExchange: tex({ ...beforeTasks, seq: 4 }), probeExchange: tex({ ...probeCreate, seq: 5 }),
    afterReadExchange: tex({ ...afterTasks, seq: 6 }), anonExchanges: [tex({ ...anon401, seq: 7 })],
    transcript: [attTeams, move303],
  })).rejectedBy, 'intervening_victim_mutation')
})

test('v10-w7 capabilities #2 & #3: org_delete peer privControl, GraphQL null deletion, and self-PATCH subject binding', () => {
  const delOrgQuery = { query: 'mutation DeleteOrganization($id: ID!) { deleteOrganization(id: $id) { deleted } }', variables: { id: 'org-a' } }
  const delOrgPeerQuery = { query: 'mutation DeleteOrganization($id: ID!) { deleteOrganization(id: $id) { deleted } }', variables: { id: 'org-b' } }
  const getOrgQuery = { query: 'query GetOrganization($id: ID!) { organization(id: $id) { id name } }', variables: { id: 'org-a' } }
  const delOpKey = decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: '/graphql', body: delOrgQuery }).operationKey

  const peerPriv = rbacEx({ exchangeId: 'peer_priv', seq: 1, method: 'POST', path: '/graphql', ...ownerB, requestBody: delOrgPeerQuery, responseJson: { data: { deleteOrganization: { deleted: true } } } })
  const gqlBefore = rbacEx({ exchangeId: 'gql_before', seq: 2, method: 'POST', path: '/graphql', ...ownerA, requestBody: getOrgQuery, responseJson: { data: { organization: { id: 'org-a', name: 'Acme' } } } })
  const gqlAnon = rbacEx({ exchangeId: 'gql_anon', seq: 3, method: 'POST', path: '/graphql', status: 401, requestBody: delOrgQuery, responseJson: { data: { deleteOrganization: null }, errors: [{ message: 'UNAUTHENTICATED', extensions: { code: 'UNAUTHENTICATED' } }] } })
  const gqlProbe = rbacEx({ exchangeId: 'gql_probe', seq: 4, method: 'POST', path: '/graphql', ...memberA, requestBody: delOrgQuery, responseJson: { data: { deleteOrganization: { deleted: true } } } })
  const gqlAfterNull = rbacEx({ exchangeId: 'gql_after', seq: 5, method: 'POST', path: '/graphql', ...ownerA, requestBody: getOrgQuery, responseJson: { data: { organization: null } } })
  const orgDelPremise = { kind: 'role_defining_mutation' as const, hostVerified: true, operationKey: delOpKey, effectKind: 'org_delete' as const, requiredRole: 'owner', changedField: 'deleted' }
  const orgDelWbPremise = { kind: 'whitebox_guard' as const, hostVerified: true, operationKey: delOpKey, file: 'src/graphql/org.ts', line: 42, symbol: 'deleteOrganization', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' as const, effectKind: 'org_delete' as const }

  // TP 2a: Peer-tenant org_b_owner privControl + GraphQL substantive -> all-null deletion confirms under role_defining_mutation & whitebox_guard.
  const tpGqlDel = evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterNull,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
  })
  assert.equal(tpGqlDel.confirmed, true, tpGqlDel.reason)
  const tpGqlDelWb = evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterNull,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelWbPremise,
  })
  assert.equal(tpGqlDelWb.confirmed, true, tpGqlDelWb.reason)

  // FP 2a: Peer-tenant privControl MUST NEVER confirm on non-org_delete mutation (role_change).
  const rolePath = '/api/members/mem_a1'
  const roleOp = opKey('PATCH', rolePath)
  const peerRolePriv = rbacEx({ exchangeId: 'peer_role_priv', seq: 1, method: 'PATCH', path: rolePath, ...ownerB, requestBody: { role: 'member' }, responseJson: { id: 'mem_a1', role: 'member' } })
  const roleBefore = rbacEx({ exchangeId: 'rb_b', seq: 2, method: 'GET', path: rolePath, ...memberA, responseJson: { id: 'mem_a1', role: 'member' } })
  const roleProbe = rbacEx({ exchangeId: 'rb_p', seq: 3, method: 'PATCH', path: rolePath, ...memberA, requestBody: { role: 'owner' }, responseJson: { id: 'mem_a1', role: 'owner' } })
  const roleAnon = rbacEx({ exchangeId: 'rb_an', seq: 4, method: 'PATCH', path: rolePath, status: 401, requestBody: { role: 'owner' }, responseJson: { error: 'auth' } })
  const roleAfter = rbacEx({ exchangeId: 'rb_a', seq: 5, method: 'GET', path: rolePath, ...memberA, responseJson: { id: 'mem_a1', role: 'owner' } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: roleProbe, privilegedControlExchange: peerRolePriv, beforeReadExchange: roleBefore, afterReadExchange: roleAfter,
    anonExchanges: [roleAnon], transcript: [peerRolePriv], targetTenant: 'org-a', readbackField: 'role',
    premise: { kind: 'role_defining_mutation', hostVerified: true, operationKey: roleOp, effectKind: 'role_change', requiredRole: 'owner', changedField: 'role' },
  }).rejectedBy, 'invalid_privileged_control')

  // FP 2b: Peer-tenant privControl with actorTenant='global' fails closed even on org_delete.
  const globalPriv = rbacEx({ exchangeId: 'glob_priv', seq: 1, method: 'POST', path: '/graphql', actorPersona: 'sys_admin', actorTenant: 'global', actorRole: 'superadmin', requestBody: delOrgPeerQuery, responseJson: { data: { deleteOrganization: { deleted: true } } } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: globalPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterNull,
    anonExchanges: [gqlAnon], transcript: [globalPriv], targetTenant: 'org-a', premise: orgDelPremise,
  }).rejectedBy, 'invalid_privileged_control')

  // FP 2c (Opus R1 Blocker #4): GraphQL null-delete failures MUST emit explicit `graphql_null_delete_unproven`:
  // error array, different actor, differing GraphQL variables, empty object/data, and differing authorization header.
  const gqlAfterError = rbacEx({ exchangeId: 'gql_after_err', seq: 5, method: 'POST', path: '/graphql', ...ownerA, requestBody: getOrgQuery, responseJson: { data: { organization: null }, errors: [{ message: 'FORBIDDEN' }] } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterError,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
  }).rejectedBy, 'graphql_null_delete_unproven')
  const gqlAfterDiffActor = rbacEx({ exchangeId: 'gql_after_mem', seq: 5, method: 'POST', path: '/graphql', ...memberA, requestBody: getOrgQuery, responseJson: { data: { organization: null } } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterDiffActor,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
  }).rejectedBy, 'graphql_null_delete_unproven')
  const gqlAfterDiffVars = rbacEx({
    exchangeId: 'gql_after_vars', seq: 5, method: 'POST', path: '/graphql', ...ownerA,
    requestBody: { query: getOrgQuery.query, variables: { id: 'org-nonexistent' } }, responseJson: { data: { organization: null } },
  })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterDiffVars,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
  }).rejectedBy, 'graphql_null_delete_unproven')
  for (const emptyShape of [{ data: { organization: {} } }, { data: {} }]) {
    const gqlAfterEmpty = rbacEx({ exchangeId: 'gql_after_empty', seq: 5, method: 'POST', path: '/graphql', ...ownerA, requestBody: getOrgQuery, responseJson: emptyShape })
    assert.equal(evaluateIntraTenantRbac({
      probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBefore, afterReadExchange: gqlAfterEmpty,
      anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
    }).rejectedBy, 'graphql_null_delete_unproven')
  }
  const gqlBeforeCred = rbacEx({ ...gqlBefore, requestHeaders: { authorization: 'Bearer owner-a-tok-1' } })
  const gqlAfterDiffCred = rbacEx({ ...gqlAfterNull, requestHeaders: { authorization: 'Bearer owner-a-tok-2' } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: gqlProbe, privilegedControlExchange: peerPriv, beforeReadExchange: gqlBeforeCred, afterReadExchange: gqlAfterDiffCred,
    anonExchanges: [gqlAnon], transcript: [peerPriv], targetTenant: 'org-a', premise: orgDelPremise,
  }).rejectedBy, 'graphql_null_delete_unproven')

  // FP 2d (Opus R1 Blocker #3): Peer-tenant privControl MUST fail closed with `peer_privileged_control_requires_delete_effect`
  // on explicit capability-unlock, implicit capability-unlock, marker-readback, and whitebox_guard enum-role proofs.
  const delRestPath = '/api/orgs/delete', delRestOp = opKey('POST', delRestPath)
  const restPeerPriv = rbacEx({ exchangeId: 'rp_priv', seq: 1, method: 'POST', path: delRestPath, ...ownerB, requestBody: { orgId: 'org-b' }, responseJson: { deleted: true } })
  const restAnon = rbacEx({ exchangeId: 'rp_anon', seq: 3, method: 'POST', path: delRestPath, status: 401, requestBody: { orgId: 'org-a' }, responseJson: { error: 'auth' } })
  const restProbe = rbacEx({ exchangeId: 'rp_prb', seq: 4, method: 'POST', path: delRestPath, ...memberA, requestBody: { orgId: 'org-a', note: RBAC_MARKER }, responseJson: { ok: true } })
  const restOrgDelPremise = { kind: 'role_defining_mutation' as const, hostVerified: true, operationKey: delRestOp, effectKind: 'org_delete' as const, requiredRole: 'owner', changedField: 'deleted' }
  const capBefore = rbacEx({ exchangeId: 'cap_b', seq: 2, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 403, responseJson: { error: 'denied' } })
  const capAfter = rbacEx({ exchangeId: 'cap_a', seq: 5, method: 'GET', path: '/api/orgs/org-a/audit-logs', ...memberA, status: 200, responseJson: { logs: [{ id: 'l1' }] } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: restProbe, privilegedControlExchange: restPeerPriv, capabilityUnlockBeforeExchange: capBefore, capabilityUnlockAfterExchange: capAfter,
    anonExchanges: [restAnon], transcript: [restPeerPriv], targetTenant: 'org-a', premise: restOrgDelPremise,
  }).rejectedBy, 'peer_privileged_control_requires_delete_effect')
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: restProbe, privilegedControlExchange: restPeerPriv, beforeReadExchange: capBefore, afterReadExchange: capAfter,
    anonExchanges: [restAnon], transcript: [restPeerPriv], targetTenant: 'org-a', premise: restOrgDelPremise,
  }).rejectedBy, 'peer_privileged_control_requires_delete_effect')
  const mrkBefore = rbacEx({ exchangeId: 'mrk_b', seq: 2, method: 'GET', path: '/api/orgs/org-a/settings', ...memberA, responseJson: { note: 'old' } })
  const mrkAfter = rbacEx({ exchangeId: 'mrk_a', seq: 5, method: 'GET', path: '/api/orgs/org-a/settings', ...memberA, responseJson: { note: RBAC_MARKER } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: restProbe, privilegedControlExchange: restPeerPriv, beforeReadExchange: mrkBefore, afterReadExchange: mrkAfter,
    anonExchanges: [restAnon], transcript: [restPeerPriv], targetTenant: 'org-a', readbackMarker: RBAC_MARKER, readbackField: 'note', premise: restOrgDelPremise,
  }).rejectedBy, 'peer_privileged_control_requires_delete_effect')
  const wbOrgDelRolePremise = {
    kind: 'whitebox_guard' as const, hostVerified: true, operationKey: roleOp, file: 'src/api/members.ts', line: 12, symbol: 'PATCH',
    guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target' as const, effectKind: 'org_delete' as const,
  }
  const roleAnonBetween = rbacEx({ exchangeId: 'rb_an_mid', seq: 3, method: 'PATCH', path: rolePath, status: 401, requestBody: { role: 'owner' }, responseJson: { error: 'auth' } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: rbacEx({ ...roleProbe, seq: 4 }), privilegedControlExchange: peerRolePriv, beforeReadExchange: roleBefore, afterReadExchange: roleAfter,
    anonExchanges: [roleAnonBetween], transcript: [peerRolePriv], targetTenant: 'org-a', readbackField: 'role', premise: wbOrgDelRolePremise,
  }).rejectedBy, 'peer_privileged_control_requires_delete_effect')

  // TP 3: Self-profile benign PATCH /api/membership confirms when probe is PATCH /api/memberships/mem_target_a1/role & both return mem_target_a1.
  const memRolePath = '/api/memberships/mem_target_a1/role'
  const memRoleOp = opKey('PATCH', memRolePath)
  const selfPriv = rbacEx({ exchangeId: 'sp_priv', seq: 1, method: 'PATCH', path: memRolePath, ...ownerA, requestBody: { role: 'member' }, responseJson: { id: 'mem_target_a1', role: 'member' } })
  const selfBefore = rbacEx({ exchangeId: 'sp_b', seq: 2, method: 'PATCH', path: '/api/membership', ...memberA, requestBody: { displayName: 'Alice' }, responseJson: { id: 'mem_target_a1', role: 'member', displayName: 'Alice' } })
  const selfProbe = rbacEx({ exchangeId: 'sp_p', seq: 3, method: 'PATCH', path: memRolePath, ...memberA, requestBody: { role: 'owner' }, responseJson: { id: 'mem_target_a1', role: 'owner' } })
  const selfAnon = rbacEx({ exchangeId: 'sp_an', seq: 4, method: 'PATCH', path: memRolePath, status: 401, requestBody: { role: 'owner' }, responseJson: { error: 'auth' } })
  const selfAfter = rbacEx({ exchangeId: 'sp_a', seq: 5, method: 'PATCH', path: '/api/membership', ...memberA, requestBody: { displayName: 'Alice 2' }, responseJson: { id: 'mem_target_a1', role: 'owner', displayName: 'Alice 2' } })
  const selfPremise = { kind: 'role_defining_mutation' as const, hostVerified: true, operationKey: memRoleOp, effectKind: 'role_change' as const, requiredRole: 'owner', changedField: 'role' }
  const tpSelfPatch = evaluateIntraTenantRbac({
    probeExchange: selfProbe, privilegedControlExchange: selfPriv, beforeReadExchange: selfBefore, afterReadExchange: selfAfter,
    anonExchanges: [selfAnon], transcript: [selfPriv], targetTenant: 'org-a', readbackField: 'role', premise: selfPremise,
  })
  assert.equal(tpSelfPatch.confirmed, true, tpSelfPatch.reason)

  // FP 3: Same-path benign PATCH /api/membership returning a DIFFERENT membership ID (mem_other_b9 != mem_target_a1) MUST fail closed.
  const wrongBefore = rbacEx({ exchangeId: 'sp_wb', seq: 2, method: 'PATCH', path: '/api/membership', ...memberA, requestBody: { displayName: 'Alice' }, responseJson: { id: 'mem_other_b9', role: 'member', displayName: 'Alice' } })
  const wrongAfter = rbacEx({ exchangeId: 'sp_wa', seq: 5, method: 'PATCH', path: '/api/membership', ...memberA, requestBody: { displayName: 'Alice 2' }, responseJson: { id: 'mem_other_b9', role: 'owner', displayName: 'Alice 2' } })
  assert.equal(evaluateIntraTenantRbac({
    probeExchange: selfProbe, privilegedControlExchange: selfPriv, beforeReadExchange: wrongBefore, afterReadExchange: wrongAfter,
    anonExchanges: [selfAnon], transcript: [selfPriv], targetTenant: 'org-a', readbackField: 'role', premise: selfPremise,
  }).rejectedBy, 'readback_operation_mismatch')
})
