/**
 * Stream 2A (idor-2persona-compiler) — hermetic, non-kernel compiler/adapter guards for 2-persona victim-setup IDOR:
 *   1. (Audit #8 D1) an owner persona's 2xx create preceding a different attacker persona's terminal read compiles with
 *      the owner hop as `role: "setup"` + `as: <owner>` and the attacker as the terminal `role: "probe"` actor, bound to
 *      the owner hop's fresh id; denied controls (anon or attacker) are preserved.
 *   2. Elevated / multi-tenant owners are never tagged `ownerSetup`.
 *   3. (Audit #8 D2) `vulnClassForInvariant` routes 2-persona ordinary-member drafts to an object-level authorization class.
 *   4. (Audit #8 D8) a create's unique email leaf gets a fresh nonce even when an earlier response echoed that email.
 *   5. (Audit #8 D12) persona origin-scope stripping is reported, and an ownerSetup exchange is never replayed anonymously.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { SecurityInvariant } from '../src/server/v9/asset-triage.ts'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { isOwnerSetupHop, ownerSetupExchangeIds } from '../src/server/v9/causal-autocompiler-emit.ts'
import { vulnClassForInvariant } from '../src/server/v9/live-adapters.ts'
import { scopeV9TraceInputs, V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST, V9_PERSONA_STRIPPED_ORIGIN_SCOPE } from '../src/server/v9/verify-persona-scope.ts'

const ORIGIN = 'https://app.example.test'
const ex = (e: Partial<RecordedRequestExchange> & Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status' | 'timestampMs'>): RecordedRequestExchange => ({ origin: ORIGIN, ...e })
const lineOf = (script: string, needle: string): string => script.split('\n').find(l => l.includes(needle)) ?? ''

function ownerTrace(controlPersona?: string, controlStatus = 401, owner = 'user-a'): RecordedRequestExchange[] {
  return [
    ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: owner, requestJson: { title: 'quarterly notes' }, responseJson: { id: 'doc_42', title: 'quarterly notes' }, timestampMs: 1 }),
    ex({ exchangeId: 'e_ctrl', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: controlStatus, ...(controlPersona ? { persona: controlPersona } : {}), responseJson: { error: 'denied' }, timestampMs: 2 }),
    ex({ exchangeId: 'e_read', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: 200, persona: 'user-b', responseJson: { id: 'doc_42', title: 'quarterly notes' }, timestampMs: 3 }),
  ]
}

describe('Audit #8 D1: owner-setup hop compiles as role setup with the OWNER persona', () => {
  for (const [label, ctrlPersona, ctrlStatus] of [['anon 401', undefined, 401], ['user-b 403', 'user-b', 403], ['user-b 404', 'user-b', 404]] as const) {
    test(`user-a create -> user-b read with ${label} control`, () => {
      const res = compileTraceToKovoVerifyScript({
        submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read', controlExchangeId: 'e_ctrl', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
        exchanges: ownerTrace(ctrlPersona, ctrlStatus), allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
      })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      const script = res.script!
      const step1 = lineOf(script, 'const step_1 = await ch.step('), step2 = lineOf(script, 'const step_2 = await ch.step(')
      assert.match(step1, /as: "user-a"/, 'owner hop keeps its owner persona')
      assert.doesNotMatch(step1, /as: "user-b"/)
      assert.match(step1, /role: "setup"/)
      assert.match(step2, /as: "user-b"/)
      assert.match(step2, /role: "probe"/)
      assert.doesNotMatch(step2, /\/api\/docs\/doc_42/, 'terminal path is bound to the owner hop fresh id, not the literal')
      assert.ok(res.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2), 'value binding step_1 -> step_2')
      assert.equal(res.controlSynthesized, false, 'observed denied control is preserved')
      const ctrl = lineOf(script, 'const ctrl =')
      if (ctrlPersona) assert.match(ctrl, /ch\.control\(.*as: "user-b"/)
      else {
        assert.match(ctrl, /ctx\.http_send\(.*arm: "control"/, 'anon denied control stays anonymous')
        assert.doesNotMatch(ctrl, /as: "/)
      }
      assert.ok(res.warnings.some(w => w.includes('Owner-setup hop') && w.includes('"user-a"')))
    })
  }

  test('auto-detects a cross-actor create-shaped prereq without an explicit tag', () => {
    const res = compileTraceToKovoVerifyScript({
      submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read' },
      exchanges: ownerTrace(), allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
    })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    assert.match(lineOf(res.script!, 'const step_1 = await ch.step('), /as: "user-a".*role: "setup"/)
    assert.match(lineOf(res.script!, 'const step_2 = await ch.step('), /as: "user-b"/, 'attacker inferred as the terminal actor, not the owner')
  })

  test('elevated and multi-tenant owners are never emitted as ownerSetup', () => {
    for (const owner of ['admin', 'user-a__tenant2']) {
      const res = compileTraceToKovoVerifyScript({
        submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
        exchanges: ownerTrace(undefined, 401, owner), allowedPersonas: [owner, 'user-b'], runOrigin: ORIGIN,
      })
      assert.ok(!res.script || !/role: "setup"/.test(lineOf(res.script, 'const step_1 = await ch.step(')), owner)
      assert.ok(res.warnings.some(w => w.includes('ownerSetup tag on exchange "e_create" ignored')), owner)
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: owner }, 'user-b'), false, owner)
    }
    assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'admin'), false, 'elevated terminal actor')
    assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'user-b'), true)
    assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'user-a'), false, 'same actor')
    assert.equal(isOwnerSetupHop({ method: 'GET', status: 200, personaId: 'user-a' }, 'user-b'), false, 'read-only')
    assert.equal(isOwnerSetupHop({ method: 'POST', status: 403, personaId: 'user-a' }, 'user-b'), false, 'non-2xx')
  })
})

function draftOf(hops: Array<{ exchangeId: string; method: string; status: number; personaId?: string }>): CompiledReplayDraft {
  return {
    causalEdges: [], terminal: { impactTier: 'read_disclosure' },
    hops: hops.map((h, i) => ({ hopId: `hop_${i + 1}`, seq: i + 1, origin: ORIGIN, path: '/api/docs', consumedCapabilities: [], mintedCapabilities: [], derivations: [], ...h })),
  } as unknown as CompiledReplayDraft
}
const inv = (kind: SecurityInvariant['kind']): SecurityInvariant => ({ id: 'i1', kind, targetRouteKeys: [], requiredEvidence: [], priority: 1 })

describe('Audit #8 D2: vulnClassForInvariant routes 2-persona ordinary-member IDOR drafts', () => {
  const twoPersona = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'user-a' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
  test('owner-setup draft without multi-tenant actor -> bola', () => {
    assert.deepEqual(ownerSetupExchangeIds(twoPersona.hops), ['h1'])
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false), 'bola')
    assert.equal(vulnClassForInvariant(inv('privilege_boundary'), twoPersona, false), 'bola')
  })
  test('differing tenantRefs -> cross_tenant_data_access', () => {
    const meta = [{ handle: 'user-a', tenantRef: 'tenant-1' }, { handle: 'user-b', tenantRef: 'tenant-2' }]
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false, meta), 'cross_tenant_data_access')
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false, [{ handle: 'user-a', tenantRef: 'tenant-1' }, { handle: 'user-b', tenantRef: 'tenant-1' }]), 'bola')
  })
  test('elevated owner, same actor, and unrelated invariants keep their prior routing', () => {
    const adminOwner = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'admin' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), adminOwner, false), 'broken_access_control')
    const sameActor = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'user-b' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), sameActor, false), 'broken_access_control')
    assert.equal(vulnClassForInvariant(inv('credential_revocation'), twoPersona, false), 'temporal_revocation')
    assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, true), 'cross_tenant_data_access')
  })
})

describe('Audit #8 D8: create-shaped unique leaf binds fresh before value lookup', () => {
  test('email echoed by an earlier response still gets a fresh nonce on the create', () => {
    const exchanges = [
      ex({ exchangeId: 'e_list', method: 'GET', pathAndQuery: '/api/invites', status: 200, persona: 'user-a', responseJson: { items: [{ email: 'qa-member@example.test', teamId: 'team_5521' }] }, timestampMs: 1 }),
      ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/members', status: 201, persona: 'user-a', requestJson: { email: 'qa-member@example.test', teamId: 'team_5521' }, responseJson: { id: 'mem_7781' }, timestampMs: 2 }),
    ]
    const res = compileTraceToKovoVerifyScript({ submission: { title: 'member create', vulnClass: 'broken_access_control', exchangeIds: ['e_list', 'e_create'], terminalExchangeId: 'e_create' }, exchanges, allowedPersonas: ['user-a'], runOrigin: ORIGIN })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    const create = res.script!.split('\n').filter(l => l.includes('await ch.step(')).at(-1)!
    assert.match(create, /hopId: "step_2"/, 'listing stays linked (teamId flows from it), so the echoed email was a lookup candidate')
    assert.ok(res.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2 && b.target === 'body:teamId'), 'non-unique id still binds to the listing')
    assert.match(create, /email: uniq_1\b/, 'create body email bound to the fresh per-attempt variable')
    assert.ok(!res.inferredBindings.some(b => b.target === 'body:email'), 'no value binding back to the echoed listing value')
    assert.match(res.script!, /const uniq_1 = "qa-member" \+ _kovoUniq \+ "@example\.test"/)
  })
})

describe('Audit #8 D12: persona origin-scope stripping is never silent', () => {
  const HUB = 'https://hub.example.test'
  const draft = { hops: [], terminal: { origin: ORIGIN } } as unknown as CompiledReplayDraft
  const scopes = new Map<string, readonly string[] | undefined>([['user-a', [ORIGIN]], ['user-b', undefined]])
  const exchanges = [
    ex({ exchangeId: 'e_hub', origin: HUB, method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: 'user-a', timestampMs: 1 }),
    ex({ exchangeId: 'e_read', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: 200, persona: 'user-b', timestampMs: 2 }),
  ]
  test('stripped persona emits a structured warning', () => {
    const r = scopeV9TraceInputs({ draft, matched: { exchangeIds: ['e_hub', 'e_read'] }, compileExchanges: exchanges, allowedPersonas: ['user-a', 'user-b'], scopes })
    assert.ok(!('reason' in r))
    if ('reason' in r) return
    assert.equal(r.compileExchanges.find(e => e.exchangeId === 'e_hub')?.persona, undefined)
    assert.ok(r.warnings.some(w => w.startsWith(V9_PERSONA_STRIPPED_ORIGIN_SCOPE) && w.includes('"e_hub"') && w.includes(HUB)))
  })
  test('an ownerSetup exchange outside its persona allowlist fails fast', () => {
    const r = scopeV9TraceInputs({ draft, matched: { exchangeIds: ['e_hub', 'e_read'] }, compileExchanges: exchanges, allowedPersonas: ['user-a', 'user-b'], scopes, ownerSetupExchangeIds: ['e_hub'] })
    assert.ok('reason' in r)
    if ('reason' in r) assert.ok(r.reason.startsWith(V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST) && r.reason.includes('ownerSetup'))
  })
})
