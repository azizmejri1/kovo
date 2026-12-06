/**
 * Shared premise-stripped intra-tenant RBAC review-lead fixture: one member-role API-key rotation the kernel rejects
 * ONLY for the missing role-restriction premise, plus the recorded exchanges (incl. a lower-role denial witness) the
 * pure lead admission needs to admit exactly one `premise_gap` lead. Used by the escrow fast guards and the durable
 * `verification_leads` settlement test.
 */
import assert from 'node:assert/strict'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type { RecordedRequestExchange } from '../../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { captureIntraTenantRbacSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export const ORIGIN = 'http://127.0.0.1:4410'
export const ROTATE = '/api/orgs/org-a/api-keys/rotate'
export const LIST = '/api/orgs/org-a/api-keys'
export const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
export const PERSONAS = new Map([
  ['owner_a', { tenantRef: 'tenant-a', privilege: 'owner' }],
  ['member_a', { tenantRef: 'tenant-a', privilege: 'member' }],
  ['viewer_a', { tenantRef: 'tenant-a', privilege: 'viewer' }],
])
export const PREMISE = {
  kind: 'role_defining_mutation',
  hostVerified: true,
  operationKey: 'POST /api/orgs/{id}/api-keys/rotate',
  requiredRole: 'owner',
  effectKind: 'api_key_rotation',
  changedField: 'keys',
} as const

export function kx(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body?: unknown,
): IntraTenantRbacExchange {
  const role = persona ? (PERSONAS.get(persona)?.privilege ?? null) : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    query: {},
    status,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: role,
    requestHeaders: persona ? { 'x-persona': persona } : {},
    ...(body !== undefined ? { responseBody: JSON.stringify(body), responseJson: body } : {}),
  }
}

/** The premise-stripped attempt: the kernel rejects ONLY for the missing role premise. */
export function strippedSnapshotRow() {
  const probe = { ...kx('prb', 3, 'POST', ROTATE, 'member_a', 200), requestBody: { label: MARKER } }
  const priv = kx('owner_rotate', 1, 'POST', ROTATE, 'owner_a', 200)
  const before = kx('before', 2, 'GET', LIST, 'owner_a', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const denied = kx('denied', 4, 'POST', ROTATE, null, 401)
  const after = kx('after', 5, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k2', label: MARKER }] })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: null,
    privilegedControlExchange: priv,
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [priv, before, denied, after],
  }
  const verdict = evaluateIntraTenantRbac(input)
  assert.equal(verdict.confirmed, false)
  const snap = captureIntraTenantRbacSnapshot(input, verdict, {
    personas: [...PERSONAS].map(([handle, p]) => ({
      handle,
      tenantRef: p.tenantRef,
      role: p.privilege,
    })),
  })
  return {
    attemptIndex: 0,
    outcome: 'rejected',
    snapshotJson: JSON.stringify(snap),
    reasonCode: verdict.rejectedBy,
  }
}

export const rx = (
  id: string,
  method: string,
  path: string,
  persona: string | undefined,
  status: number,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  ...(persona ? { persona } : {}),
  status,
  timestampMs: 0,
})
export const RECORDED = [
  rx('owner_rotate', 'POST', ROTATE, 'owner_a', 200),
  rx('before', 'GET', LIST, 'owner_a', 200),
  rx('prb', 'POST', ROTATE, 'member_a', 200),
  rx('denied', 'POST', ROTATE, undefined, 401),
  rx('viewer_denied', 'POST', ROTATE, 'viewer_a', 403),
  rx('after', 'GET', LIST, 'owner_a', 200),
]
