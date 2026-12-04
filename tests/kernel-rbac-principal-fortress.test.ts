/**
 * @kernel C10 RBAC fortress: `intra_tenant_rbac_bfla` principal-disjointness, fail-closed principal roles, and
 * capability-bound sibling unlocks. Pins every `tests/parity/corpus/c10-*-rbac-*.json` case against the real oracle
 * (exact `rejectedBy`), then locks the guard edges that the corpus cannot express (masked live headers, shared
 * non-credential cookies, fingerprint-vs-header precedence, allowed unlock effects).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const MARK = 'kovo_rb_c10f0e1d2c3b4a59687766554433221100'

interface Persona { handle: string; role: string | null; tenant: string; headerName: string; headerValue: string }
interface CorpusExchange {
  id: string; arm: string; method: string; pathAndQuery: string; persona: string | null; status: number
  body?: string; requestJson?: unknown; responseHeaders?: Record<string, string>; requestHeaders?: Record<string, string>
}
interface CorpusCase { id: string; side: 'tp' | 'fp'; expected: { confirmed: boolean }; personas: Persona[]; exchanges: CorpusExchange[] }

const ROTATION_PREMISE: IntraTenantRolePremise = {
  kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/org-a/api-keys/rotate',
  effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
}
const ROLE_PREMISE: IntraTenantRolePremise = {
  kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
  effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
}
const SETTINGS_GUARD: IntraTenantRolePremise = {
  kind: 'whitebox_guard', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/settings',
  file: 'src/app/api/orgs/[org]/settings/route.ts', line: 14, symbol: 'PATCH',
  guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
}

interface Wiring {
  premise: IntraTenantRolePremise; priv: string; before: string; after: string; marker?: boolean
  fingerprints?: Readonly<Record<string, string>>; rejectedBy: string | null
}
const DISJOINT_FP = { owner_a: 'fp:owner-a', member_a: 'fp:member-a' }
const rotation = (rejectedBy: string | null, fingerprints: Readonly<Record<string, string>> = DISJOINT_FP): Wiring =>
  ({ premise: ROTATION_PREMISE, priv: 'owner_rotate', before: 'before', after: 'after', marker: true, fingerprints, rejectedBy })
const WIRING: Readonly<Record<string, Wiring>> = {
  'c10-tp-rbac-distinct-principal-key-rotation': rotation(null),
  'c10-tp-rbac-role-change-capability-unlock': { premise: ROLE_PREMISE, priv: 'owner_ctrl', before: 'sib_before', after: 'sib_after', rejectedBy: null },
  'c10-fp-rbac-same-principal-credential': rotation('same_principal_credential_fingerprint', {}),
  'c10-fp-rbac-fingerprint-alias': rotation('same_principal_credential_fingerprint', { owner_a: 'fp:shared', member_a: 'fp:shared' }),
  'c10-fp-rbac-review-bypass': rotation('same_principal_credential_fingerprint'),
  'c10-fp-rbac-missing-principal-role': rotation('missing_principal_role'),
  'c10-fp-rbac-placeholder-probe-role': rotation('invalid_actor_attribution'),
  'c10-fp-rbac-unauthenticated-endpoint': rotation('public_operation_veto'),
  'c10-fp-rbac-unrelated-route-unlock': {
    premise: SETTINGS_GUARD, priv: 'owner_ctrl', before: 'sib_before', after: 'sib_after', rejectedBy: 'capability_unlock_effect_unbound',
  },
}

const loadCase = (id: string): CorpusCase => JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

function toExchanges(c: CorpusCase, fingerprints: Readonly<Record<string, string>> = {}): IntraTenantRbacExchange[] {
  return c.exchanges.map((ex, idx) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    let json: unknown
    try { json = ex.body ? JSON.parse(ex.body) : undefined } catch { json = undefined }
    const fp = p ? fingerprints[p.handle] : undefined
    return {
      exchangeId: ex.id, seq: idx + 1, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status, ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
      ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}), ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
      ...(fp ? { credentialFingerprint: fp } : {}),
    }
  })
}

function inputFor(id: string, mutate?: (ex: IntraTenantRbacExchange) => IntraTenantRbacExchange, over: Partial<IntraTenantRbacInput> = {}): IntraTenantRbacInput {
  const w = WIRING[id]!
  const exchanges = toExchanges(loadCase(id), w.fingerprints).map(ex => (mutate ? mutate(ex) : ex))
  const by = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = by.get('prb')!
  return {
    probeExchange: probe, premise: w.premise, targetTenant: 'tenant-a', privilegedControlExchange: by.get(w.priv)!,
    beforeReadExchange: by.get(w.before)!, afterReadExchange: by.get(w.after)!, anonExchanges: [by.get('anon')!],
    transcript: exchanges.filter(ex => ex !== probe), ...(w.marker ? { readbackMarker: MARK, readbackField: 'label' } : {}), ...over,
  }
}

test('C10 corpus: every c10 RBAC parity case is wired here and pins its exact kernel verdict', () => {
  const ids = readdirSync(CORPUS_DIR).filter(f => /^c10-(?:tp|fp)-rbac-.*\.json$/.test(f)).map(f => f.replace(/\.json$/, '')).sort()
  assert.deepEqual(ids, Object.keys(WIRING).sort(), 'c10 RBAC corpus and pin wiring drifted')
  assert.ok(ids.filter(id => id.startsWith('c10-fp-')).length >= 4 && ids.filter(id => id.startsWith('c10-tp-')).length >= 2)
  for (const id of ids) {
    const c = loadCase(id), w = WIRING[id]!
    const v = evaluateIntraTenantRbac(inputFor(id))
    assert.equal(v.confirmed, c.expected.confirmed, `${id}: ${v.rejectedBy ?? 'confirmed'} (${v.reason})`)
    assert.equal(c.side === 'tp', c.expected.confirmed, `${id}: side/expected mismatch`)
    assert.equal(v.rejectedBy, w.rejectedBy, `${id}: rejectedBy drift (${v.reason})`)
  }
})

test('C10 principal disjointness: masked live headers never collapse principals; fingerprints win when present', () => {
  const TP = 'c10-tp-rbac-distinct-principal-key-rotation'
  const masked = (ex: IntraTenantRbacExchange) => (ex.actorPersona ? { ...ex, requestHeaders: { authorization: 'Bearer [redacted]' } } : ex)
  const live = evaluateIntraTenantRbac(inputFor(TP, masked))
  assert.equal(live.confirmed, true, `broker-redacted identical headers must not read as one principal: ${live.reason}`)
  const stars = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona ? { ...ex, requestHeaders: { authorization: 'Bearer ***' } } : ex)))
  assert.equal(stars.confirmed, true, stars.reason)

  // Header-auth personas that share a non-credential cookie stay distinct (credential header projection differs).
  const apiKey = (ex: IntraTenantRbacExchange) => (ex.actorPersona
    ? { ...ex, requestHeaders: { cookie: 'locale=en', 'x-api-key': `key-${ex.actorPersona}` } }
    : ex)
  const shared = evaluateIntraTenantRbac(inputFor(TP, apiKey))
  assert.equal(shared.confirmed, true, shared.reason)

  // Equal fingerprints reject even when raw header strings differ (normalized broker principal).
  const fpAlias = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona ? { ...ex, credentialFingerprint: 'SHA256:AbC' } : ex)))
  assert.equal(fpAlias.rejectedBy, 'same_principal_credential_fingerprint')
  // Distinct fingerprints never excuse an identical unmasked credential header map.
  const sameTok = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona ? { ...ex, requestHeaders: { authorization: 'Bearer one-session' } } : ex)))
  assert.equal(sameTok.rejectedBy, 'same_principal_credential_fingerprint')
  // A fingerprint on only one side is not evidence of aliasing.
  const oneSided = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona === 'owner_a' ? { ...ex, credentialFingerprint: 'fp:x' } : ex)))
  assert.equal(oneSided.confirmed, true, oneSided.reason)
})

test('C10 principal roles: missing/placeholder roles fail closed and are never defaulted to owner', () => {
  const TP = 'c10-tp-rbac-distinct-principal-key-rotation'
  for (const role of [null, '', '  ', 'unknown', 'None', 'null', 'undefined']) {
    const priv = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona === 'owner_a' ? { ...ex, actorRole: role } : ex)))
    assert.equal(priv.rejectedBy, 'missing_principal_role', `privileged control role ${JSON.stringify(role)}`)
    const probe = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.actorPersona === 'member_a' ? { ...ex, actorRole: role } : ex)))
    assert.equal(probe.rejectedBy, 'invalid_actor_attribution', `probe role ${JSON.stringify(role)}`)
  }
  // An anonymous privileged control keeps its pre-existing rejection (role check runs after anon/tenant checks).
  const anonPriv = evaluateIntraTenantRbac(inputFor(TP, ex => (ex.exchangeId === 'owner_rotate' ? { ...ex, actorPersona: null } : ex)))
  assert.equal(anonPriv.rejectedBy, 'invalid_privileged_control')
})

test('C10 sibling unlock: a 403 -> 2xx on another route needs a declared capability-changing premise effect', () => {
  const FP = 'c10-fp-rbac-unrelated-route-unlock'
  const withEffect = (effectKind?: 'role_change' | 'billing_change' | 'sso_config_change' | 'api_key_rotation') =>
    evaluateIntraTenantRbac(inputFor(FP, undefined, { premise: { ...SETTINGS_GUARD, ...(effectKind ? { effectKind } : {}) } as IntraTenantRolePremise }))
  assert.equal(withEffect().rejectedBy, 'capability_unlock_effect_unbound')
  assert.equal(withEffect('sso_config_change').rejectedBy, 'capability_unlock_effect_unbound')
  assert.equal(withEffect('api_key_rotation').rejectedBy, 'capability_unlock_effect_unbound')
  for (const eff of ['role_change', 'billing_change'] as const) {
    const v = withEffect(eff)
    assert.equal(v.confirmed, true, `${eff}: ${v.reason}`)
  }
  // Explicit unlock pair takes the same gate.
  const explicit = inputFor(FP)
  const v = evaluateIntraTenantRbac({
    ...explicit, beforeReadExchange: undefined, afterReadExchange: undefined,
    capabilityUnlockBeforeExchange: explicit.beforeReadExchange!, capabilityUnlockAfterExchange: explicit.afterReadExchange!,
  })
  assert.equal(v.rejectedBy, 'capability_unlock_effect_unbound')
})

test('C10 review: non-credential header noise and cookie order never split one principal; distinct credentials still confirm', () => {
  const TP = 'c10-tp-rbac-distinct-principal-key-rotation'
  const hdrs = (owner: Record<string, string>, member: Record<string, string>) => (ex: IntraTenantRbacExchange) =>
    (ex.actorPersona === 'owner_a' ? { ...ex, requestHeaders: owner } : ex.actorPersona === 'member_a' ? { ...ex, requestHeaders: member } : ex)
  const alias: ReadonlyArray<[Record<string, string>, Record<string, string>]> = [
    [{ authorization: 'Bearer one' }, { authorization: 'Bearer one', accept: 'application/json', 'x-request-id': 'r-2' }],
    [{ authorization: 'Bearer one', 'user-agent': 'a' }, { authorization: ' Bearer one ', 'user-agent': 'b', traceparent: 't' }],
    [{ cookie: 'sid=s1; theme=dark' }, { cookie: 'theme=dark;sid=s1', 'x-kovo-probe': '1' }],
    [{ 'x-api-key': 'k1', origin: 'http://a' }, { 'x-api-key': 'k1', referer: 'http://b' }],
  ]
  for (const [o, m] of alias) {
    const v = evaluateIntraTenantRbac(inputFor(TP, hdrs(o, m)))
    assert.equal(v.rejectedBy, 'same_principal_credential_fingerprint', `${JSON.stringify(o)} vs ${JSON.stringify(m)}: ${v.reason}`)
  }
  const distinct: ReadonlyArray<[Record<string, string>, Record<string, string>]> = [
    [{ authorization: 'Basic stage', cookie: 'sid=owner' }, { authorization: 'Basic stage', cookie: 'sid=member' }],
    [{ cookie: 'locale=en; sid=owner' }, { cookie: 'locale=en; sid=member' }],
    [{ authorization: 'Bearer owner', accept: '*/*' }, { authorization: 'Bearer member', accept: '*/*' }],
    [{ cookie: 'sid=[redacted:h1]' }, { cookie: 'sid=[redacted:h1]' }],
  ]
  for (const [o, m] of distinct) {
    const v = evaluateIntraTenantRbac(inputFor(TP, hdrs(o, m)))
    assert.equal(v.confirmed, true, `${JSON.stringify(o)} vs ${JSON.stringify(m)}: ${v.reason}`)
  }
})
