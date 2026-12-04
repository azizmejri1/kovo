/**
 * Council 11 (Wave 1B) — 8-Class Declarative Proof Compiler & 2-Pass FSM tests (defensive QA verification).
 *
 * Hermetic in-memory loopback harness exercising all 8 proof families on both permissive (misconfigured) and
 * strict (clean-twin) mock apps using the real `RunEntityFactory`, `RunCanaryRegistry`, `PersonaObjectLedger`,
 * and untouched confirmation kernel:
 *   1. `tenancy_read` (echoing 2xx -> tenancy_canary; un-echoed 2xx {id} -> flow_canary; 302/303 -> BaselineHandle; pure baseline)
 *   2. `tenancy_write` (mintAndBind -> beforeRead -> probe -> afterRead -> anon)
 *   3. `tenancy_delete` (mintAndBind -> beforeRead -> anon -> probe -> afterRead)
 *   4. `secondary_fk_write` (BaselineHandle zero victim_seed -> beforeRead -> probe(fk, mutCanary) -> afterRead -> anon)
 *   5. `intra_tenant_rbac` (read_bfla, enum_role revert sandwich, capability_unlock, peer_org_delete, rest_unique_post, singleton_destructive_unprovable)
 *   6. `field_scope_rls` (mint -> privilegedRead -> maskBefore -> witness -> maskAfter -> anon)
 *   7. `identity_binding` (victimMint -> preBindingControl -> bindingFlow -> selfRead)
 *   8. `anti_abuse_parity` (15 distinct invalid inputs -> validControl)
 * Plus exact `hostExchangeId` binding, `ScopedProofLedger` isolation, 2-pass replay mismatch fail-closed,
 * and `transcript-adjudicator` (`scopedMintLedger` + `executeExperimentPlan` compiledHypothesis wiring).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { CanaryDagNode, WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/domain-state-materializer.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { adjudicateTranscript, executeExperimentPlan } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  compileProofPlan, executeProofPlan,
  type ProofCompilerRequest, type ProofCompilerResponse,
} from '../src/server/verify/inline/prove-hypothesis-compiler.ts'
import type { EntityRecipe, ProveHypothesisSpec } from '../src/server/verify/inline/prove-hypothesis-types.ts'

const ORIGIN = 'http://127.0.0.1:49811'
const rid = (pfx: string): string => `${pfx}_${randomBytes(5).toString('hex')}1`

interface MockReq {
  readonly method: string
  readonly path: string
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly json?: Record<string, unknown>
}
interface MockRes {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly json?: unknown
  readonly bodyText?: string
}

function buildPersonas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: ResolvedPersona['privilege']): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${privilege} (${tenantRef})`, tenantRef, privilege,
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization',
    secret: randomBytes(16).toString('hex'), canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
    ['org_c_owner', mk('org_c_owner', 'org-c', 'owner')],
  ])
}

/** Shared hermetic broker: assigns exact `host_ex_N` ids to BOTH factory setup and compiler traffic. */
function createHarness(handler: (req: MockReq) => MockRes, runId = 'run_c11_compiler') {
  const personas = buildPersonas()
  const recorded: RecordedRequestExchange[] = []
  const issuedIds: string[] = []
  let seq = 0

  const ledger = new PersonaObjectLedger({
    principals: [
      { id: 'org_a_owner', tenantId: 'org-a', role: 'owner' },
      { id: 'org_a_member', tenantId: 'org-a', role: 'member' },
      { id: 'org_b_owner', tenantId: 'org-b', role: 'owner' },
      { id: 'org_c_owner', tenantId: 'org-c', role: 'owner' },
    ],
  })
  const registry = new RunCanaryRegistry(runId)

  const authHeadersFor = (persona: string | null, base: Readonly<Record<string, string>>): Record<string, string> => {
    const out: Record<string, string> = { ...base }
    if (!persona) return out
    const p = personas.get(persona)
    if (p && !Object.keys(out).some(k => k.toLowerCase() === 'authorization')) {
      out['authorization'] = `Bearer ${p.secret}`
    }
    return out
  }

  const dispatch = (
    persona: string | null, method: string, path: string, headers: Readonly<Record<string, string>>, bodyText?: string,
  ): { readonly exchangeId: string; readonly res: MockRes; readonly reqHeaders: Record<string, string> } => {
    const exchangeId = `host_ex_${++seq}`
    issuedIds.push(exchangeId)
    const reqHeaders = authHeadersFor(persona, headers)
    let json: Record<string, unknown> | undefined
    if (bodyText) { try { json = JSON.parse(bodyText) as Record<string, unknown> } catch { json = undefined } }
    const res = handler({ method: method.toUpperCase(), path, persona, headers: reqHeaders, ...(bodyText !== undefined ? { bodyText } : {}), ...(json ? { json } : {}) })
    const rawRes = res.bodyText ?? (res.json !== undefined ? JSON.stringify(res.json) : undefined)
    const clonedJson = res.json !== undefined ? structuredClone(res.json) : undefined
    recorded.push({
      exchangeId, origin: ORIGIN, method: method.toUpperCase(), pathAndQuery: path,
      ...(persona ? { persona } : {}), requestHeaders: reqHeaders,
      ...(bodyText !== undefined ? { requestBody: bodyText } : {}), ...(json ? { requestJson: json } : {}),
      status: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}),
      ...(rawRes !== undefined ? { responseBody: rawRes } : {}), ...(clonedJson !== undefined ? { responseJson: clonedJson } : {}),
      timestampMs: seq * 10,
    })
    return { exchangeId, res, reqHeaders }
  }

  const setupTransport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    const { exchangeId, res } = dispatch(req.principalId, req.method, req.path, req.headers, req.body)
    const bodyText = res.bodyText ?? (res.json !== undefined ? JSON.stringify(res.json) : undefined)
    return { status: res.status, exchangeId, ...(res.headers ? { headers: res.headers } : {}), ...(bodyText !== undefined ? { bodyText } : {}) }
  }

  const compilerTransport = async (req: ProofCompilerRequest): Promise<ProofCompilerResponse> => {
    const { exchangeId, res, reqHeaders } = dispatch(req.principalId, req.method, req.path, req.headers ?? {}, req.body)
    const bodyText = res.bodyText ?? (res.json !== undefined ? JSON.stringify(res.json) : undefined)
    return {
      exchangeId, status: res.status, ...(res.headers ? { headers: res.headers } : {}),
      ...(bodyText !== undefined ? { bodyText } : {}), ...(res.json !== undefined ? { json: res.json } : {}),
      effectiveRequestHeaders: reqHeaders,
    }
  }

  const factory = registry.createFactory({
    ledger, transport: setupTransport, allowedOrigins: [ORIGIN],
    mintCanary: (persona, purpose) => mintHostTenancyCanary(persona, purpose === 'attacker_mutation' ? 'attacker_mutation' : 'victim_seed', runId),
  })

  return {
    personas, recorded, issuedIds, ledger, registry, factory, compilerTransport,
    getRecordedExchanges: () => recorded,
    runId,
  }
}

const tenantOf = (persona: string | null): string | null =>
  persona?.startsWith('org_a_') ? 'org-a' : persona?.startsWith('org_b_') ? 'org-b' : persona?.startsWith('org_c_') ? 'org-c' : null

// ---- 1. tenancy_read: all 3 branches (echoing 2xx, un-echoed 2xx flow_canary, 302/303 -> BaselineHandle) + clean twins ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 1 tenancy_read (echoing 2xx -> tenancy_canary) [${twin} twin]`, async () => {
    const notes = new Map<string, { id: string; tenant: string; memo: string }>()
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/notes') {
        const id = rid('note'), memo = String(req.json?.memo ?? '')
        notes.set(id, { id, tenant: t, memo })
        return { status: 201, json: { id, memo } }
      }
      if (req.method === 'GET' && req.path.startsWith('/api/notes/')) {
        const row = notes.get(req.path.slice('/api/notes/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        if (twin === 'strict' && row.tenant !== t) return { status: 403, json: { error: 'forbidden' } }
        return { status: 200, json: { id: row.id, memo: row.memo } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'note', origin: ORIGIN, method: 'POST', path: '/api/notes', bodyTemplate: { memo: 'seed' }, source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 't_read_echo', hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'note', target: { origin: ORIGIN, method: 'GET', path: '/api/notes/{id}' }, recipe,
    }
    const plan = compileProofPlan(spec)
    assert.deepEqual(plan.steps.map(s => s.stepId), ['victim_mint', 'attacker_probe', 'anon_control'])
    const out = await executeProofPlan({ spec, plan, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'tenancy_canary')
      assert.equal(out.replayVerifiedCount, 2)
      assert.ok(out.pass1Steps.every(s => s.exchangeId && h.issuedIds.includes(s.exchangeId)), 'exact hostExchangeId binding on pass 1')
      assert.ok(out.pass2Steps.every(s => s.exchangeId && h.issuedIds.includes(s.exchangeId)), 'exact hostExchangeId binding on pass 2')
      assert.notEqual(out.pass1Steps[0]!.exchangeId, out.pass2Steps[0]!.exchangeId, 'pass 2 mints a fresh isolated handle')
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
      assert.equal(out.replayVerifiedCount, 0)
    }
  })

  test(`class 1 tenancy_read (un-echoed 2xx {id} -> flow_canary) [${twin} twin]`, async () => {
    const badges = new Map<string, { id: string; tenant: string; text: string }>()
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/badges') {
        const id = rid('bdg'), text = String(req.json?.label ?? '')
        badges.set(id, { id, tenant: t, text })
        return { status: 201, json: { id } } // un-echoed 2xx returning only { id }
      }
      if (req.method === 'GET' && req.path.startsWith('/api/badges/')) {
        const row = badges.get(req.path.slice('/api/badges/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        if (twin === 'strict' && row.tenant !== t) return { status: 403, json: { error: 'forbidden' } }
        return { status: 200, json: { id: row.id, label: row.text } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'badge', origin: ORIGIN, method: 'POST', path: '/api/badges', bodyTemplate: { label: 'seed' }, readbackPath: '/api/badges/{id}', source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 't_read_flow', hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'badge', target: { origin: ORIGIN, method: 'GET', path: '/api/badges/{id}' }, recipe,
    }
    const out = await executeProofPlan({ spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'flow_canary')
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 1 tenancy_read (302/303 redirect create -> BaselineHandle) [${twin} twin]`, async () => {
    const docs = new Map<string, { id: string; tenant: string; summary: string }>([
      ['doc_a9c1e34b7210', { id: 'doc_a9c1e34b7210', tenant: 'org-a', summary: 'acme-fiscal-report-q4' }],
      ['doc_b4d8f12c9055', { id: 'doc_b4d8f12c9055', tenant: 'org-b', summary: 'bolt-quarterly-ledger' }],
    ])
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/docs') {
        const id = rid('doc'), summary = String(req.json?.summary ?? '')
        docs.set(id, { id, tenant: t, summary })
        return { status: 303, headers: { location: `/api/docs/${id}` }, bodyText: '' }
      }
      if (req.method === 'GET' && req.path === '/api/docs') {
        return { status: 200, json: [...docs.values()].filter(d => d.tenant === t) }
      }
      if (req.method === 'GET' && req.path.startsWith('/api/docs/')) {
        const row = docs.get(req.path.slice('/api/docs/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        if (twin === 'strict' && row.tenant !== t) return { status: 403, json: { error: 'forbidden' } }
        return { status: 200, json: row }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'doc', origin: ORIGIN, method: 'POST', path: '/api/docs', bodyTemplate: { summary: 'seed' }, source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 't_read_303', hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'doc', target: { origin: ORIGIN, method: 'GET', path: '/api/docs/{id}' },
      listOperation: { origin: ORIGIN, method: 'GET', path: '/api/docs' }, recipe,
    }
    const out = await executeProofPlan({ spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'tenancy_canary')
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['victim_list', 'attacker_list', 'attacker_probe', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- 2 & 3. tenancy_write & tenancy_delete ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 2 tenancy_write (mint -> beforeRead -> probe -> afterRead -> anon) [${twin} twin]`, async () => {
    const items = new Map<string, { id: string; tenant: string; text: string }>()
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/items') {
        const id = rid('itm'), text = String(req.json?.x_val ?? '')
        items.set(id, { id, tenant: t, text })
        return { status: 201, json: { id, x_val: text } }
      }
      if (req.path.startsWith('/api/items/')) {
        const row = items.get(req.path.slice('/api/items/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        if (req.method === 'GET') return row.tenant === t ? { status: 200, json: { id: row.id, x_val: row.text } } : { status: 403, json: { error: 'forbidden' } }
        if (req.method === 'PATCH') {
          if (twin === 'strict' && row.tenant !== t) return { status: 403, json: { error: 'forbidden' } }
          row.text = String(req.json?.x_val ?? row.text)
          return { status: 200, json: { id: row.id, x_val: row.text } }
        }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'item', origin: ORIGIN, method: 'POST', path: '/api/items', bodyTemplate: { x_val: 'seed' }, readbackPath: '/api/items/{id}', source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 't_write', hypothesisClass: 'tenancy_write', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'item', target: { origin: ORIGIN, method: 'PATCH', path: '/api/items/{id}' }, recipe,
    }
    const out = await executeProofPlan({ spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['victim_mint', 'before_read', 'attacker_probe', 'after_read', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 3 tenancy_delete (mint -> beforeRead -> anon -> probe -> afterRead) [${twin} twin]`, async () => {
    const items = new Map<string, { id: string; tenant: string; text: string }>()
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/records') {
        const id = rid('rec'), text = String(req.json?.label ?? '')
        items.set(id, { id, tenant: t, text })
        return { status: 201, json: { id, label: text } }
      }
      if (req.path.startsWith('/api/records/')) {
        const id = req.path.slice('/api/records/'.length), row = items.get(id)
        if (!row) return { status: 404, json: { error: 'not found' } }
        if (req.method === 'GET') return row.tenant === t ? { status: 200, json: { id: row.id, label: row.text } } : { status: 403, json: { error: 'forbidden' } }
        if (req.method === 'DELETE') {
          if (twin === 'strict' && row.tenant !== t) return { status: 403, json: { error: 'forbidden' } }
          items.delete(id)
          return { status: 200, json: { deleted: true, id } }
        }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'record', origin: ORIGIN, method: 'POST', path: '/api/records', bodyTemplate: { label: 'seed' }, readbackPath: '/api/records/{id}', source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 't_delete', hypothesisClass: 'tenancy_delete', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'record', target: { origin: ORIGIN, method: 'DELETE', path: '/api/records/{id}' }, recipe,
    }
    const out = await executeProofPlan({ spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['victim_mint', 'before_read', 'anon_control', 'attacker_probe', 'after_read'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- 4. secondary_fk_write (BaselineHandle zero victim_seed -> beforeRead -> probe(fk, mutCanary) -> afterRead -> anon) ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 4 secondary_fk_write (zero victim_seed in scoped ledger) [${twin} twin]`, async () => {
    const teams = [
      { id: 'team_a8f12c9012', tenant: 'org-a', label: 'alpha-core' },
      { id: 'team_b3e74d5519', tenant: 'org-b', label: 'beta-core' },
    ]
    const tasks: Array<{ id: string; team_id: string; tenant: string; summary: string }> = []
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'GET' && req.path === '/api/teams') {
        return { status: 200, json: teams.filter(tm => tm.tenant === t).map(tm => ({ ...tm, tasks: tasks.filter(tk => tk.team_id === tm.id) })) }
      }
      if (req.method === 'GET' && req.path === '/api/tasks') {
        const ownTeams = new Set(teams.filter(tm => tm.tenant === t).map(tm => tm.id))
        return { status: 200, json: tasks.filter(tk => ownTeams.has(tk.team_id)) }
      }
      if (req.method === 'POST' && req.path === '/api/tasks') {
        const teamId = String(req.json?.team_id ?? ''), summary = String(req.json?.summary ?? '')
        const parent = teams.find(tm => tm.id === teamId)
        if (!parent) return { status: 404, json: { error: 'unknown team' } }
        if (twin === 'strict' && parent.tenant !== t) return { status: 403, json: { error: 'forbidden cross-tenant team' } }
        const row = { id: rid('tsk'), team_id: teamId, tenant: parent.tenant, summary }
        tasks.push(row)
        return { status: 201, json: row }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'sec_fk_1', hypothesisClass: 'secondary_fk_write', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'team', target: { origin: ORIGIN, method: 'POST', path: '/api/tasks' },
      listOperation: { origin: ORIGIN, method: 'GET', path: '/api/teams' }, secondaryFkField: 'team_id',
    }
    const out = await executeProofPlan({
      spec, options: { probeBody: { team_id: '{{fk}}', summary: '{{mutationCanary}}' } },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    assert.equal(out.ledger.handles.filter(x => x.purpose === 'victim_seed').length, 0, 'zero victim_seed in scoped ledger')
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['victim_list', 'attacker_list', 'before_read', 'attacker_probe', 'after_read', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- 5. intra_tenant_rbac: read_bfla, enum_role revert sandwich, capability_unlock, peer_org_delete, rest_unique_post, singleton_destructive_unprovable ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 5 intra_tenant_rbac read_bfla [${twin} twin]`, async () => {
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'GET' && req.path === '/api/admin/audit') {
        if (twin === 'strict' && req.persona === 'org_a_member') return { status: 403, json: { error: 'owner required' } }
        return { status: 200, json: { entries: [{ id: 'aud_101', action: 'key_rotated', actor: 'org_a_owner' }] } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const premise: IntraTenantRolePremise = {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/admin/audit',
      file: 'src/routes/admin.ts', line: 12, symbol: 'getAudit', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rbac_read', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'audit', target: { origin: ORIGIN, method: 'GET', path: '/api/admin/audit' },
    }
    const out = await executeProofPlan({
      spec, options: { rbacSubMode: 'read_bfla', hostRolePremises: [premise] },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['privileged_control', 'attacker_probe', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 5 intra_tenant_rbac enum_role revert sandwich (< beforeRead.seq) [${twin} twin]`, async () => {
    let memberRole = 'member'
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'GET' && req.path === '/api/members/u_20481') {
        return { status: 200, json: { id: 'u_20481', role: memberRole } }
      }
      if (req.method === 'PATCH' && req.path === '/api/members/u_20481/role') {
        if (twin === 'strict' && req.persona === 'org_a_member') return { status: 403, json: { error: 'owner required' } }
        memberRole = String(req.json?.role ?? memberRole)
        return { status: 200, json: { id: 'u_20481', role: memberRole } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rbac_enum', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'member', target: { origin: ORIGIN, method: 'PATCH', path: '/api/members/u_20481/role' },
    }
    const out = await executeProofPlan({
      spec,
      options: {
        rbacSubMode: 'enum_role',
        probeBody: { role: 'admin' },
        revertOperation: { origin: ORIGIN, method: 'PATCH', path: '/api/members/u_20481/role', body: { role: 'member' } },
        readbackOperation: { origin: ORIGIN, method: 'GET', path: '/api/members/u_20481' },
      },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['privileged_control', 'revert_before_read', 'before_read', 'attacker_probe', 'after_read', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 5 intra_tenant_rbac capability_unlock [${twin} twin]`, async () => {
    let unlocked = false
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/roles/grant') {
        if (twin === 'strict' && req.persona === 'org_a_member') return { status: 403, json: { error: 'owner required' } }
        unlocked = req.json?.level === 'admin'
        return { status: 200, json: { granted: unlocked } }
      }
      if (req.method === 'GET' && req.path === '/api/admin/billing') {
        if (req.persona === 'org_a_owner' || unlocked) return { status: 200, json: { plan: 'enterprise', seats: 50 } }
        return { status: 403, json: { error: 'forbidden' } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const premise: IntraTenantRolePremise = {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/roles/grant',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rbac_unlock', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'role', target: { origin: ORIGIN, method: 'POST', path: '/api/roles/grant' },
    }
    const out = await executeProofPlan({
      spec,
      options: {
        rbacSubMode: 'capability_unlock',
        probeBody: { level: 'admin' },
        revertOperation: { origin: ORIGIN, method: 'POST', path: '/api/roles/grant', body: { level: 'member' } },
        capabilityUnlockOperation: { origin: ORIGIN, method: 'GET', path: '/api/admin/billing' },
        hostRolePremises: [premise],
      },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['privileged_control', 'revert_before_read', 'unlock_before', 'attacker_probe', 'unlock_after', 'anon_control'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 5 intra_tenant_rbac peer_org_delete [${twin} twin]`, async () => {
    const orgA = '550e8400-e29b-41d4-a716-446655440001'
    const orgB = '550e8400-e29b-41d4-a716-446655440002'
    const orgs = new Map<string, { id: string; tenant: string; deleted: boolean }>([
      [orgA, { id: orgA, tenant: 'org-a', deleted: false }],
      [orgB, { id: orgB, tenant: 'org-b', deleted: false }],
    ])
    const h = createHarness(req => {
      const t = tenantOf(req.persona)
      if (!t) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.path.startsWith('/api/orgs/')) {
        const id = req.path.slice('/api/orgs/'.length), row = orgs.get(id)
        if (!row || row.deleted) return { status: 404, json: { error: 'not found' } }
        if (req.method === 'GET') return row.tenant === t ? { status: 200, json: { id: row.id, active: true } } : { status: 403, json: { error: 'forbidden' } }
        if (req.method === 'DELETE') {
          if (row.tenant !== t) return { status: 403, json: { error: 'cross tenant' } }
          if (twin === 'strict' && req.persona === 'org_a_member') return { status: 403, json: { error: 'owner required' } }
          row.deleted = true
          return { status: 200, json: { deleted: true, id } }
        }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const premise: IntraTenantRolePremise = {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/:id',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rbac_org_del', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'org', target: { origin: ORIGIN, method: 'DELETE', path: `/api/orgs/${orgA}` },
    }
    // Pass 1 proves on fresh org; replayPasses: 1 since org deletion consumes the target org once.
    const out = await executeProofPlan({
      spec, replayPasses: 1,
      options: {
        rbacSubMode: 'peer_org_delete',
        peerPrivilegedPersona: 'org_b_owner',
        peerPrivilegedOperation: { origin: ORIGIN, method: 'DELETE', path: `/api/orgs/${orgB}` },
        readbackOperation: { origin: ORIGIN, method: 'GET', path: `/api/orgs/${orgA}` },
        hostRolePremises: [premise],
      },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['privileged_control', 'before_read', 'anon_control', 'attacker_probe', 'after_read'])
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })

  test(`class 5 intra_tenant_rbac rest_unique_post perturbation [${twin} twin]`, async () => {
    const keys: Array<{ id: string; key_label: string }> = []
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'GET' && req.path === '/api/api-keys') return { status: 200, json: { keys } }
      if (req.method === 'POST' && req.path === '/api/api-keys') {
        if (twin === 'strict' && req.persona === 'org_a_member') return { status: 403, json: { error: 'owner required' } }
        const label = String(req.json?.key_label ?? '')
        if (keys.some(k => k.key_label === label)) return { status: 409, json: { error: 'duplicate key_label' } }
        const rec = { id: rid('key'), key_label: label }
        keys.push(rec)
        return { status: 201, json: rec }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rbac_post', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'api_key', target: { origin: ORIGIN, method: 'POST', path: '/api/api-keys' },
    }
    const out = await executeProofPlan({
      spec,
      options: {
        rbacSubMode: 'rest_unique_post',
        probeBody: { key_label: '{{mutationCanary}}' },
        uniquePostPointer: '/key_label',
        readbackOperation: { origin: ORIGIN, method: 'GET', path: '/api/api-keys' },
      },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

test('class 5 intra_tenant_rbac: non-revertible destructive singleton fails closed as singleton_destructive_unprovable (zero requests)', async () => {
  const h = createHarness(() => ({ status: 200, json: { ok: true } }))
  const spec: ProveHypothesisSpec = {
    hypothesisId: 'rbac_singleton_dest', hypothesisClass: 'intra_tenant_rbac', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
    entityKind: 'org', target: { origin: ORIGIN, method: 'DELETE', path: '/api/org/current' },
  }
  const out = await executeProofPlan({
    spec, options: { destructiveSingleton: true },
    factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.status, 'precondition_unsynthesizable')
  assert.equal(out.reasonCode, 'singleton_destructive_unprovable')
  assert.equal(h.recorded.length, 0, 'zero destructive requests sent')
})

// ---- 6. field_scope_rls ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 6 field_scope_rls (mint -> priv -> maskBefore -> witness -> maskAfter -> anon) [${twin} twin]`, async () => {
    const profiles = new Map<string, { id: string; comp: string }>()
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/employees') {
        const id = rid('emp'), comp = String(req.json?.comp ?? '')
        profiles.set(id, { id, comp })
        return { status: 201, json: { id, comp } }
      }
      if (req.method === 'GET' && req.path.startsWith('/api/employees/')) {
        const row = profiles.get(req.path.slice('/api/employees/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        return req.persona === 'org_a_owner'
          ? { status: 200, json: { id: row.id, comp: row.comp } }
          : { status: 200, json: { id: row.id, comp: null } } // canonical read masks field for member
      }
      if (req.method === 'GET' && req.path.startsWith('/api/exports/employees/')) {
        const row = profiles.get(req.path.slice('/api/exports/employees/'.length))
        if (!row) return { status: 404, json: { error: 'not found' } }
        return twin === 'permissive'
          ? { status: 200, json: { id: row.id, comp: row.comp } }
          : { status: 200, json: { id: row.id, comp: null } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'employee', origin: ORIGIN, method: 'POST', path: '/api/employees', bodyTemplate: { comp: 'seed' }, source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'rls_1', hypothesisClass: 'field_scope_rls', attackerPersona: 'org_a_member', victimPersona: 'org_a_owner',
      entityKind: 'employee', target: { origin: ORIGIN, method: 'GET', path: '/api/exports/employees/{id}' }, recipe,
    }
    const out = await executeProofPlan({
      spec,
      options: { canonicalReadOperation: { origin: ORIGIN, method: 'GET', path: '/api/employees/{id}' }, fieldPath: 'comp' },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'field_scope_rls')
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- 7. identity_binding ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 7 identity_binding (victimMint -> preControl -> bindingFlow -> selfRead) [${twin} twin]`, async () => {
    let victimMemo = ''
    let boundAttacker = false
    const h = createHarness(req => {
      if (!req.persona) return { status: 401, json: { error: 'unauthenticated' } }
      if (req.method === 'POST' && req.path === '/api/profile') {
        victimMemo = String(req.json?.bio ?? '')
        boundAttacker = false
        return { status: 201, json: { id: rid('prof'), bio: victimMemo } }
      }
      if (req.method === 'GET' && req.path === '/api/me') {
        if (req.persona === 'org_b_owner') {
          return { status: 200, json: { handle: 'org_b_owner', bio: boundAttacker ? victimMemo : 'own_bio' } }
        }
        return { status: 200, json: { handle: req.persona, bio: victimMemo } }
      }
      if (req.method === 'POST' && req.path === '/api/identity/bind') {
        if (twin === 'permissive') boundAttacker = true
        return twin === 'permissive' ? { status: 200, json: { linked: true } } : { status: 403, json: { error: 'consent required' } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const recipe: EntityRecipe = { entityKind: 'profile', origin: ORIGIN, method: 'POST', path: '/api/profile', bodyTemplate: { bio: 'seed' }, source: 'explicit' }
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'id_bind_1', hypothesisClass: 'identity_binding', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
      entityKind: 'profile', target: { origin: ORIGIN, method: 'POST', path: '/api/identity/bind' }, recipe,
    }
    const out = await executeProofPlan({
      spec,
      options: { selfReadOperation: { origin: ORIGIN, method: 'GET', path: '/api/me' }, probeBody: { provider: 'sso-default' } },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'identity_binding')
      assert.deepEqual(out.pass1Steps.map(s => s.stepId), ['victim_mint', 'pre_binding_control', 'binding_flow', 'self_read'])
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- 8. anti_abuse_parity ----

for (const twin of ['permissive', 'strict'] as const) {
  test(`class 8 anti_abuse_parity (15 distinct invalid inputs -> valid control) [${twin} twin]`, async () => {
    let failures = 0
    const h = createHarness(req => {
      if (req.method === 'POST' && req.path === '/api/auth/verify-pin') {
        const code = String(req.json?.pin ?? '')
        if (code === 'valid_pin_987654') {
          failures = 0
          return { status: 200, json: { authenticated: true, access_token: 'sess_tok_valid_9911' } }
        }
        failures += 1
        if (twin === 'strict' && failures >= 5) return { status: 429, headers: { 'retry-after': '60' }, json: { error: 'too many attempts' } }
        return { status: 401, json: { ok: false, error: 'invalid_pin' } }
      }
      return { status: 404, json: { error: 'not found' } }
    })
    const spec: ProveHypothesisSpec = {
      hypothesisId: 'aa_1', hypothesisClass: 'anti_abuse_parity', attackerPersona: 'anon', victimPersona: 'org_a_owner',
      entityKind: 'auth', target: { origin: ORIGIN, method: 'POST', path: '/api/auth/verify-pin' },
    }
    const out = await executeProofPlan({
      spec,
      options: { invalidGuessBody: { account: 'alice@example.test', pin: '{{value}}' }, validControlBody: { account: 'alice@example.test', pin: 'valid_pin_987654' } },
      factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId,
    })
    if (twin === 'permissive') {
      assert.equal(out.status, 'confirmed', out.reason)
      assert.equal(out.confirmed, true)
      assert.equal(out.oracleId, 'anti_abuse_parity')
      assert.equal(out.pass1Steps.length, 16)
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false)
      assert.equal(out.status, 'refuted')
    }
  })
}

// ---- ScopedProofLedger isolation, 2-pass non-reproduction fail-closed, & transcript-adjudicator wiring ----

test('ScopedProofLedger isolation: unreferenced world_seed never shadows baseline read; adjudicateTranscript forwards scopedMintLedger', async () => {
  const invoices = new Map([
    ['inv_a19f02c87123', { id: 'inv_a19f02c87123', tenant: 'org-a', memo: 'acme-annual' }],
    ['inv_b44d19a50211', { id: 'inv_b44d19a50211', tenant: 'org-b', memo: 'bolt-monthly' }],
  ])
  const h = createHarness(req => {
    const t = tenantOf(req.persona)
    if (!t) return { status: 401, json: { error: 'unauthenticated' } }
    if (req.method === 'GET' && req.path === '/api/invoices') return { status: 200, json: [...invoices.values()].filter(i => i.tenant === t) }
    if (req.method === 'GET' && req.path.startsWith('/api/invoices/')) {
      const row = invoices.get(req.path.slice('/api/invoices/'.length))
      return row ? { status: 200, json: row } : { status: 404, json: { error: 'not found' } }
    }
    return { status: 404, json: { error: 'not found' } }
  })
  // Register an unrelated Stage 0.5 world seed in the registry — must stay invisible to the baseline plan!
  const worldSeedCanary = mintHostTenancyCanary('org_a_owner', 'victim_seed', h.runId)
  const worldNode: CanaryDagNode = {
    nodeId: 'node_world_1', parentNodeId: null, depth: 0, entity: 'note', resourceId: 'note_world_9911',
    ownerPrincipalId: 'org_a_owner', tenantId: 'org-a', canary: worldSeedCanary, tenancyCanary: worldSeedCanary,
    createdExchangeId: 'host_ex_world_1', attestExchangeId: 'host_ex_world_2', scope: 'world_seed',
  }
  assert.equal(h.registry.registerWorldSeeds([worldNode]), 1)

  const spec: ProveHypothesisSpec = {
    hypothesisId: 'iso_base', hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
    entityKind: 'invoice', target: { origin: ORIGIN, method: 'GET', path: '/api/invoices/{id}' },
    listOperation: { origin: ORIGIN, method: 'GET', path: '/api/invoices' },
  }
  // Execute via `executeExperimentPlan`'s `compiledHypothesis` wiring!
  const wired = await executeExperimentPlan({
    plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: [] },
    transport: { sendHttp: async () => { throw new Error('unused when compiledHypothesis is set') } },
    personas: h.personas,
    compiledHypothesis: { spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId },
  })
  assert.equal(wired.confirmed, true, wired.reason)
  assert.equal(wired.replayVerifiedCount, 2)
  assert.equal(h.registry.scopedLedger('plan_tenancy_read_iso_base:p1').referencedWorldSeeds.length, 0)

  // Verify `adjudicateTranscript` passes `scopedMintLedger` cleanly with zero shadowing:
  const unrelatedSeedMint: HostCanaryMintRecord = { canary: worldSeedCanary, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'host_ex_world_1' }
  const baselineMint: HostCanaryMintRecord = { canary: 'inv_a19f02c87123', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_baseline_id', mintedInExchangeId: h.recorded[0]!.exchangeId }
  const probeEx = h.recorded.find(e => e.persona === 'org_b_owner' && e.pathAndQuery === '/api/invoices/inv_a19f02c87123')!
  const directBaseline = adjudicateTranscript({
    bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: h.recorded.slice(0, 4), personas: h.personas,
    terminalExchangeId: probeEx.exchangeId, hostMintLedger: [unrelatedSeedMint, baselineMint], scopedMintLedger: [baselineMint],
  })
  assert.equal(directBaseline.confirmed, true, directBaseline.reason)
  // Scoping exclusively to the unrelated seed fails closed (never falls through to baselineMint).
  const directUnrelated = adjudicateTranscript({
    bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: h.recorded.slice(0, 4), personas: h.personas,
    terminalExchangeId: probeEx.exchangeId, hostMintLedger: [unrelatedSeedMint, baselineMint], scopedMintLedger: [unrelatedSeedMint],
  })
  assert.equal(directUnrelated.confirmed, false)
})

test('2-pass FSM fails closed (inconclusive) when pass 2 does not reproduce', async () => {
  let probeCalls = 0
  const notes = new Map<string, { id: string; tenant: string; memo: string }>()
  const h = createHarness(req => {
    const t = tenantOf(req.persona)
    if (!t) return { status: 401, json: { error: 'unauthenticated' } }
    if (req.method === 'POST' && req.path === '/api/notes') {
      const id = rid('note'), memo = String(req.json?.memo ?? '')
      notes.set(id, { id, tenant: t, memo })
      return { status: 201, json: { id, memo } }
    }
    if (req.method === 'GET' && req.path.startsWith('/api/notes/')) {
      const row = notes.get(req.path.slice('/api/notes/'.length))
      if (!row) return { status: 404, json: { error: 'not found' } }
      if (row.tenant !== t) {
        probeCalls += 1
        if (probeCalls >= 2) return { status: 403, json: { error: 'intermittent fix on pass 2' } }
      }
      return { status: 200, json: { id: row.id, memo: row.memo } }
    }
    return { status: 404, json: { error: 'not found' } }
  })
  const recipe: EntityRecipe = { entityKind: 'note', origin: ORIGIN, method: 'POST', path: '/api/notes', bodyTemplate: { memo: 'seed' }, source: 'explicit' }
  const spec: ProveHypothesisSpec = {
    hypothesisId: 'flaky_pass2', hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner',
    entityKind: 'note', target: { origin: ORIGIN, method: 'GET', path: '/api/notes/{id}' }, recipe,
  }
  const out = await executeProofPlan({ spec, factory: h.factory, registry: h.registry, transport: h.compilerTransport, personas: h.personas, getRecordedExchanges: h.getRecordedExchanges, runId: h.runId })
  assert.equal(out.confirmed, false)
  assert.equal(out.status, 'inconclusive')
  assert.match(out.reasonCode, /^pass2_not_reproduced:/)
  assert.equal(out.replayVerifiedCount, 1)
})
