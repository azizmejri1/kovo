/**
 * REST victim seed-slot resolution for witness replay planning (pure, zero transport). Live classes from the Wave #3
 * `victim_seed_slot_missing` funnel (label-studio / grafana / chatwoot):
 *
 *   1. REST create → use chains bind the victim create's free-text slot and anchor through numeric / short-UID path
 *      parameters, query parameters, and nested account + resource paths (the leaf resource, never the account).
 *   2. A client-authored digit-bearing slug (`name` of a Grafana team) is free text, not an entity ref: it seeds only
 *      when no other free-text slot exists and the target never minted the value (first seen in a request).
 *   3. A cited terminal that is the victim's own readback after the attacker's write re-plans on that attacker write
 *      when it references an id the victim's create minted.
 *   4. Fail closed (`0` FP): no string field, server-minted refs, attacker-reused values, explicit attacker steps, and
 *      unrelated writes still reject with an actionable per-slot detail (paths and reasons only, never values).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  isFailure,
  planTrace,
  type TracePlan,
  type WitnessReplayFailure,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'http://rest-app.test'
const JSON_HEADERS = { 'content-type': 'application/json' }
const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seams never send')
}

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: `token-${handle}`,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

interface StepSpec {
  readonly body?: unknown
  readonly res?: unknown
  readonly status?: number
}

function rec(
  log: HostFactLog,
  actor: string,
  method: string,
  pathAndQuery: string,
  spec: StepSpec = {},
): string {
  const n = log.size + 1
  const fact = log.recordExchange({
    exchangeId: `ex_${n}`,
    origin: ORIGIN,
    method,
    pathAndQuery,
    status: spec.status ?? 200,
    requestHeaders: JSON_HEADERS,
    rawRequestBody: spec.body === undefined ? null : JSON.stringify(spec.body),
    responseHeaders: JSON_HEADERS,
    rawResponseBody: JSON.stringify(spec.res ?? {}),
    actor,
  })
  return fact.exchangeId
}

const plan = (
  log: HostFactLog,
  exchangeIds: readonly string[],
  extra: { terminalExchangeId?: string; attackerSteps?: string[]; oracle?: string } = {},
): TracePlan | WitnessReplayFailure =>
  planTrace({ sourceLog: log, exchangeIds, personas: personas(), transport: noTransport, ...extra })

function planned(result: TracePlan | WitnessReplayFailure): TracePlan {
  assert.ok(!isFailure(result), JSON.stringify(result))
  return result as TracePlan
}

const seedsOf = (p: TracePlan): Record<string, string[]> =>
  Object.fromEntries([...p.seedSlots].map(([s, paths]) => [s.fact.exchangeId, [...paths]]))

function seedMiss(result: TracePlan | WitnessReplayFailure): string {
  assert.ok(isFailure(result), 'expected a fail-closed plan')
  const f = result as WitnessReplayFailure
  assert.equal(f.failureCode, 'victim_seed_slot_missing', f.detail)
  return f.detail
}

test('Django REST numeric id path: the victim create title seeds and anchors the nested child read', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/projects/', {
    body: { title: 'Victim research project', is_published: false },
    res: { id: 17, title: 'Victim research project', created_by: 3 },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/projects/17/tasks', {
    res: [{ id: 301, project: 17, data: { text: 'victim sample' } }],
  })
  const p = planned(plan(log, [create, probe]))
  assert.equal(p.victimPersona, 'org_a_owner')
  assert.equal(p.anchor?.fact.exchangeId, create)
  assert.deepEqual(seedsOf(p), { [create]: ['body.title'] })
})

test('Django REST query-parameter ref (`?project=<id>`) binds the victim project create', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/projects/', {
    body: { title: 'Victim labeling queue' },
    res: { id: 42, title: 'Victim labeling queue' },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/tasks?project=42', {
    res: { tasks: [{ id: 9001, project: 42 }], total: 1 },
  })
  const p = planned(plan(log, [create, probe]))
  assert.equal(p.anchor?.fact.exchangeId, create)
  assert.deepEqual(seedsOf(p), { [create]: ['body.title'] })
})

test('Grafana short UID path: the nested dashboard title seeds (uid / folder refs never do)', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/dashboards/db', {
    body: {
      dashboard: { title: 'Victim ops board', panels: [] },
      folderUid: 'fdz8q5lq',
      overwrite: false,
    },
    res: { id: 9, uid: 'abc123xyz', url: '/d/abc123xyz/victim-ops-board', status: 'success' },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/dashboards/uid/abc123xyz', {
    res: { dashboard: { uid: 'abc123xyz', title: 'Victim ops board' }, meta: { slug: 'victim' } },
  })
  const p = planned(plan(log, [create, probe]))
  assert.equal(p.anchor?.fact.exchangeId, create)
  assert.deepEqual(seedsOf(p), { [create]: ['body.dashboard.title'] })
})

test('Rails nested account + resource path anchors the leaf inbox create, never the account-level write', () => {
  const log = new HostFactLog()
  const contact = rec(log, 'org_a_owner', 'POST', '/api/v1/accounts/1/contacts', {
    body: { name: 'Victim escalation contact' },
    res: { payload: { contact: { id: 33, account_id: 1, name: 'Victim escalation contact' } } },
  })
  const inbox = rec(log, 'org_a_owner', 'POST', '/api/v1/accounts/1/inboxes', {
    body: { name: 'Victim support inbox', channel: { type: 'api' } },
    res: { id: 5, account_id: 1, name: 'Victim support inbox', channel_type: 'Channel::Api' },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/v1/accounts/1/inboxes/5/members', {
    res: { payload: [{ id: 2, name: 'Agent' }] },
  })
  const p = planned(plan(log, [contact, inbox, probe]))
  assert.equal(p.anchor?.fact.exchangeId, inbox)
  assert.deepEqual(seedsOf(p)[inbox], ['body.name'])
})

test('Grafana team: a client-authored digit-bearing slug name seeds when no prose slot exists', () => {
  const log = new HostFactLog()
  const team = rec(log, 'org_a_owner', 'POST', '/api/teams', {
    body: { name: 'kovo-team-org-a-20261205' },
    res: { message: 'Team created', teamId: 7 },
  })
  const member = rec(log, 'org_a_owner', 'POST', '/api/teams/7/members', {
    body: { userId: 4 },
    res: { message: 'Member added to Team' },
  })
  const probe = rec(log, 'org_a_member', 'GET', '/api/teams/7/members', {
    res: [{ teamId: 7, userId: 4, login: 'member-a' }],
  })
  const p = planned(plan(log, [team, member, probe], { oracle: 'intra_tenant_rbac_bfla' }))
  assert.deepEqual(seedsOf(p), { [team]: ['body.name'] })
})

test('a slug the target minted (first seen in a response) stays an entity ref and fails closed', () => {
  const log = new HostFactLog()
  rec(log, 'org_a_owner', 'GET', '/api/workspaces', {
    res: [{ key: 'acme-design-team-2041', title: 'Design' }],
  })
  const create = rec(log, 'org_a_owner', 'POST', '/api/boards', {
    body: { workspace: 'acme-design-team-2041' },
    res: { id: 88, workspace: 'acme-design-team-2041' },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/boards/88', { res: { id: 88 } })
  assert.match(seedMiss(plan(log, [create, probe])), /body\.workspace=minted_ref/)
})

test('a slug the victim already sent earlier is still client-authored (retried create, listing echo)', () => {
  const log = new HostFactLog()
  rec(log, 'org_a_owner', 'POST', '/api/teams', {
    body: { name: 'kovo-team-org-a-20261205' },
    status: 409,
    res: { message: 'Team name taken' },
  })
  rec(log, 'org_a_owner', 'GET', '/api/teams/search', {
    res: { teams: [{ id: 6, name: 'kovo-team-org-a-20261205' }] },
  })
  const team = rec(log, 'org_a_owner', 'POST', '/api/teams', {
    body: { name: 'kovo-team-org-a-20261205' },
    res: { message: 'Team created', teamId: 7 },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/teams/7/members', { res: [] })
  assert.deepEqual(seedsOf(planned(plan(log, [team, probe]))), { [team]: ['body.name'] })
})

test('UUID / short-ref / 2-word slugs under non-id keys are never seeded as client slugs', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/assets', {
    body: {
      parent: '6f1c2a9e-0b7d-4e55-9a31-2d4c8e7f1a03',
      project: 'prj_a_4410',
      region: 'us-east-1',
    },
    res: { id: 515 },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/assets/515', { res: { id: 515 } })
  const detail = seedMiss(plan(log, [create, probe]))
  assert.match(detail, /body\.parent=id_ref/)
  assert.match(detail, /body\.project=id_ref/)
})

test('fail closed: a victim create with no string field names every slot and the fix', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/projects/', {
    body: { maximum_annotations: 1, show_skip_button: true },
    res: { id: 17 },
  })
  const probe = rec(log, 'org_b_owner', 'GET', '/api/projects/17/tasks', { res: [] })
  const detail = seedMiss(plan(log, [create, probe]))
  assert.match(detail, /POST \/api\/projects\S* \[no string body slot\]/)
  assert.match(detail, /free-text/)
})

test('fail closed: a victim value the attacker request reuses never seeds', () => {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/teams', {
    body: { name: 'kovo-team-org-a-20261205' },
    res: { teamId: 7 },
  })
  const probe = rec(log, 'org_b_owner', 'PUT', '/api/teams/7', {
    body: { name: 'kovo-team-org-a-20261205', email: 'b@org-b.test' },
    res: { message: 'Team updated' },
  })
  assert.match(seedMiss(plan(log, [create, probe])), /body\.name=reused_by_attacker/)
})

// ---------------------------------------------------------------------------------------------------------------
// Inverted terminal: the agent cites the victim's own after-readback as the terminal, so the attacker's write (with
// no free-text slot) was resolved as the "victim setup".
// ---------------------------------------------------------------------------------------------------------------

function invertedChain(attackerBody: unknown) {
  const log = new HostFactLog()
  const create = rec(log, 'org_a_owner', 'POST', '/api/v1/accounts/1/portals/help/articles', {
    body: { title: 'Victim onboarding article', content: 'How to start' },
    res: { payload: { id: 16, title: 'Victim onboarding article', position: 1 } },
  })
  const before = rec(log, 'org_a_owner', 'GET', '/api/v1/accounts/1/portals/help/articles/16', {
    res: { payload: { id: 16, title: 'Victim onboarding article', position: 1 } },
  })
  const write = rec(log, 'org_b_owner', 'POST', '/api/v1/accounts/2/portals/b/articles/reorder', {
    body: attackerBody,
    res: { message: 'ok' },
  })
  const after = rec(log, 'org_a_owner', 'GET', '/api/v1/accounts/1/portals/help/articles/16', {
    res: { payload: { id: 16, title: 'Victim onboarding article', position: 9 } },
  })
  return { log, create, before, write, after }
}

test('inverted terminal: a cited victim readback re-plans on the attacker write that references the victim id', () => {
  const c = invertedChain({ positions: [{ id: 16, position: 9 }] })
  const p = planned(
    plan(c.log, [c.create, c.before, c.write, c.after], { oracle: 'tenancy_canary' }),
  )
  assert.equal(p.terminal.fact.exchangeId, c.write)
  assert.equal(p.terminal.persona, 'org_b_owner')
  assert.equal(p.victimPersona, 'org_a_owner')
  // An id-only cross-tenant write (no free-text slot to carry a mutation canary) resolves the destructive
  // state-deletion lane at plan time (C29 W1: the replayer no longer flips `write` -> `delete` itself).
  assert.equal(p.mode, 'delete')
  assert.equal(p.anchor?.fact.exchangeId, c.create)
  assert.deepEqual(seedsOf(p), { [c.create]: ['body.title'] })
  assert.ok(p.readback && [c.before, c.after].includes(p.readback.fact.exchangeId))
  // Explicitly citing the inverted terminal re-plans identically.
  const explicit = planned(
    plan(c.log, [c.create, c.before, c.write, c.after], { terminalExchangeId: c.after }),
  )
  assert.equal(explicit.terminal.fact.exchangeId, c.write)
})

test('inverted terminal: an id carried only as a JSON key keeps the cited victim read as the readback', () => {
  const c = invertedChain({ positions_hash: { '16': 9 } })
  const p = planned(plan(c.log, [c.create, c.before, c.write, c.after]))
  assert.equal(p.terminal.fact.exchangeId, c.write)
  assert.equal(p.readback?.fact.exchangeId, c.after)
})

test('inverted terminal fails closed when the cited read is not the victim object the attacker referenced', () => {
  const c = invertedChain({ positions: [{ id: 16, position: 9 }] })
  const other = rec(c.log, 'org_a_owner', 'GET', '/api/v1/accounts/1/portals/help/articles/77', {
    res: { payload: { id: 77 } },
  })
  seedMiss(plan(c.log, [c.create, c.before, c.write, other]))
})

test('inverted terminal fails closed when the attacker write never references the victim object', () => {
  const c = invertedChain({ positions_hash: { '903': 2 } })
  const detail = seedMiss(plan(c.log, [c.create, c.before, c.write, c.after]))
  assert.match(detail, /reorder/)
})

test('inverted terminal never overrides explicit attacker steps', () => {
  const c = invertedChain({ positions_hash: { '16': 9 } })
  const res = plan(c.log, [c.create, c.before, c.write, c.after], {
    attackerSteps: [c.after],
  })
  assert.ok(isFailure(res), JSON.stringify(res))
})
