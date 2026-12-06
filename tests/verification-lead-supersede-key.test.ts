/**
 * BH16-04 lead operation identity guards (< 1s, $0, no network): the rejection tap (save), the leads repository
 * supersede (cross-session, minted finding keys), and the run session's in-session confirmed-operation suppression
 * all agree on ONE canonical key — `{param}` / `:param` template segments fold to `:id`, and a multiplexed protocol
 * opId (`#gql:…`) stays part of the identity so one confirmed GraphQL operation never supersedes another.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  canonicalizeLeadOperationKey,
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import {
  createRunSessionLeadEscrow,
  observeLeadConfirmed,
  settleRunSessionLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'
import type {
  StoredVerificationLead,
  VerificationLeadInput,
} from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'
import {
  ORIGIN,
  PERSONAS,
  PREMISE,
  RECORDED,
  ROTATE,
  strippedSnapshotRow,
} from './helpers/review-lead-premise-fixture.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const CREATE = 'gql:mutation:createWidget'
const DELETE = 'gql:mutation:deleteUser'

async function storeHarness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-supersede-key-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })
  const origin = 'http://127.0.0.1:9'
  const lead = (method: string, path: string, opId?: string) => {
    const operationKey = canonicalLeadOperationKey(method, path, opId)
    return storage.upsertVerificationLead({
      runId: run.id,
      origin,
      method,
      pathTemplate: path,
      operationKey,
      vulnClass: 'bola',
      oracle: 'tenancy_canary',
      rejectCode: 'missing_victim_canary',
      exchangeIds: [`ex_${operationKey}`],
    })
  }
  const state = (id: string) =>
    storage.listVerificationLeadsForRun(run.id, { includeSuperseded: true }).find(l => l.id === id)
      ?.supersededByFindingId ?? null
  return { storage, run, origin, lead, state }
}

test('canonical lead key: template params fold to :id and the protocol opId stays in the identity', () => {
  assert.equal(canonicalLeadOperationKey('get', '/orgs/{orgId}/members'), 'GET /orgs/:id/members')
  assert.equal(
    canonicalLeadOperationKey('GET', '/orgs/:orgId/members?x=1'),
    'GET /orgs/:id/members',
  )
  assert.equal(canonicalLeadOperationKey('POST', '/graphql', CREATE), `POST /graphql#${CREATE}`)
  assert.equal(canonicalLeadOperationKey('POST', `/graphql#${CREATE}`), `POST /graphql#${CREATE}`)
  // REST opIds never suffix a REST key.
  assert.equal(canonicalLeadOperationKey('GET', '/users/12', 'getUser'), 'GET /users/:id')
  assert.equal(canonicalizeLeadOperationKey('GET /orgs/{orgId}/members'), 'GET /orgs/:id/members')
  assert.ok(!leadOperationKeyCovers(`POST /graphql#${CREATE}`, `POST /graphql#${DELETE}`))
  assert.ok(!leadOperationKeyCovers(`POST /graphql#${CREATE}`, 'POST /graphql'))
  assert.ok(
    leadOperationKeyCovers(`POST /t/:id/graphql#${CREATE}`, `POST /t/acme/graphql#${CREATE}`),
  )
})

test('cross-session supersede: a minted `{orgId}` finding key supersedes the `:id` lead the tap saved', async t => {
  const { storage, run, origin, lead, state } = await storeHarness(t)
  const saved = lead('GET', '/orgs/org-1/members/{memberId}')
  const other = lead('GET', '/orgs/{orgId}/billing')
  assert.equal(saved.operationKey, 'GET /orgs/org-1/members/:id')
  const findingKey = mintOperationKey({ method: 'GET', endpoint: '/orgs/org-1/members/{memberId}' })
  assert.equal(findingKey, 'GET /orgs/org-1/members/{memberId}')
  assert.equal(storage.supersedeVerificationLeadByOperation(run.id, origin, findingKey, 'f_1'), 1)
  assert.equal(state(saved.id), 'f_1')
  assert.equal(state(other.id), null)

  const templ = lead('GET', '/orgs/:id/members')
  const n = storage.supersedeVerificationLeadByOperation(
    run.id,
    origin,
    'GET /orgs/{orgId}/members',
    'f_2',
  )
  assert.ok(n >= 1)
  assert.equal(state(templ.id), 'f_2')
})

test('multiplexed GraphQL isolation: confirming #createWidget supersedes ONLY that operation in SQLite', async t => {
  const { storage, run, origin, lead, state } = await storeHarness(t)
  const create = lead('POST', '/graphql', CREATE)
  const del = lead('POST', '/graphql', DELETE)
  const bare = lead('POST', '/graphql')
  const findingKey = mintOperationKey({ method: 'POST', endpoint: '/graphql', opId: CREATE })
  assert.equal(storage.supersedeVerificationLeadByOperation(run.id, origin, findingKey, 'f_c'), 1)
  assert.equal(state(create.id), 'f_c')
  assert.equal(state(del.id), null)
  assert.equal(state(bare.id), null, 'an opId-less lead on the transport is never superseded')
  // A plain REST key still supersedes its own (suffix-free) row.
  const rest = lead('DELETE', '/users/{id}')
  assert.equal(
    storage.supersedeVerificationLeadByOperation(run.id, origin, 'DELETE /users/:id', 'f_r'),
    1,
  )
  assert.equal(state(rest.id), 'f_r')
})

function fakeLeadStorage() {
  const rows: VerificationLeadInput[] = []
  return {
    rows,
    upsertVerificationLead(input: VerificationLeadInput) {
      rows.push(input)
      return input as unknown as StoredVerificationLead
    },
    event() {},
  }
}

function sessionWithOpLead(opId: string) {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow,
    runId: 'run-1',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
  }).observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    opId,
    exchangeIds: ['prb', 'denied'],
  })
  return { graph, escrow }
}

test('in-session: the tap keeps the opId in the saved key and #A never suppresses #B', () => {
  const kept = sessionWithOpLead(CREATE)
  observeLeadConfirmed(kept.escrow, kept.graph.trace, ORIGIN, 'POST', ROTATE, DELETE)
  observeLeadConfirmed(kept.escrow, kept.graph.trace, ORIGIN, 'POST', ROTATE)
  const res = settleRunSessionLeads(kept.graph as never, { id: 'run-1' }, kept.escrow)
  assert.equal(res.persisted, 1, 'a different / missing opId does not suppress the lead')
  assert.equal(kept.graph.storage.rows[0]!.operationKey, `POST ${ROTATE}#${CREATE}`)

  const same = sessionWithOpLead(CREATE)
  observeLeadConfirmed(same.escrow, same.graph.trace, ORIGIN, 'POST', ROTATE, CREATE)
  const res2 = settleRunSessionLeads(same.graph as never, { id: 'run-1' }, same.escrow)
  assert.equal(res2.persisted, 0)
  assert.equal(res2.suppressedByConfirmed + (res2.evaluated - res2.admitted), 1)
})
