/**
 * C31-W1: verify-layer operation identity + host canary mint custody.
 *
 *   - the rejection tap keeps the multiplexed protocol opId of static policy hints and host role premises (no
 *     `#`-truncation), so a guard / role effect on one GraphQL mutation never attaches to a sibling mutation;
 *   - the role-premise projection mints premise keys through the ONE canonical `mintOperationKey` primitive;
 *   - `mintHostTenancyCanary` refuses a blank owner (fail closed, no unsealed fallback) and every verify-layer
 *     `kovo_tc_` mint routes through the host mint helper.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import {
  mintHostTenancyCanary,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { mintTenancyCanaryIntoLedger } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { canonicalizePremiseOpKey } from '../src/server/verify/inline/role-premise-projection.ts'
import type { LeadCandidate } from '../src/server/verify/leads/lead-admission.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'

const ORIGIN = 'http://app.local'
const OP_A = 'gql:mutation:rotateKeys'
const OP_B = 'gql:mutation:renameWidget'

function gqlTap() {
  const seen: LeadCandidate[] = []
  const recorded: RecordedRequestExchange[] = [
    {
      exchangeId: 'prb',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      persona: 'member',
      status: 403,
      timestampMs: 1,
    },
  ]
  const tap = createLeadRejectionTap({
    escrow: { observeRejection: (c: LeadCandidate) => void seen.push(c) },
    runId: 'run-opkey',
    recordedExchanges: () => recorded,
    policyLeads: [{ operationHint: `POST /graphql#${OP_A}`, requiredRoles: ['admin'] }],
    hostRolePremises: [
      {
        kind: 'role_defining_mutation',
        hostVerified: true,
        operationKey: canonicalizePremiseOpKey(`POST /graphql#${OP_A}`),
        requiredRole: 'admin',
        effectKind: 'api_key_rotation',
        changedField: 'keys',
      },
    ],
  })
  const observe = (opId: string): LeadCandidate => {
    tap.observe({
      family: 'privilege_escalation',
      oracle: 'intra_tenant_rbac_bfla',
      reasonCode: 'missing_role_restriction_premise',
      probeExchangeId: 'prb',
      opId,
    })
    return seen.at(-1)!
  }
  return { observe, seen }
}

test('rejection tap: distinct GraphQL mutations keep distinct identities and never share a static guard', () => {
  const { observe, seen } = gqlTap()
  const a = observe(OP_A)
  const b = observe(OP_B)
  assert.equal(seen.length, 2)
  assert.equal(a.operationKey, `POST /graphql#${OP_A}`)
  assert.equal(b.operationKey, `POST /graphql#${OP_B}`)
  assert.deepEqual(
    (a.staticGuards ?? []).map(g => g.operationKey),
    [`POST /graphql#${OP_A}`],
    'the #gql: hint binds its own mutation',
  )
  assert.deepEqual(
    b.staticGuards ?? [],
    [],
    'a sibling mutation on the same transport never inherits the hint',
  )
  assert.deepEqual(a.hostEffect, { effectKind: 'api_key_rotation', changedField: 'keys' })
  assert.equal(
    b.hostEffect,
    undefined,
    'a role-defining premise on #A never attributes an effect to #B',
  )
})

test('role-premise projection: premise keys are minted by the canonical operation-key primitive', () => {
  assert.equal(canonicalizePremiseOpKey(`post /graphql#${OP_A}`), `POST /graphql#${OP_A}`)
  assert.equal(
    canonicalizePremiseOpKey(`POST /graphql#${OP_A}`),
    mintOperationKey({ method: 'POST', endpoint: '/graphql', opId: OP_A }),
  )
  assert.equal(
    canonicalizePremiseOpKey('PATCH /orgs/{orgId}/members/:mid'),
    'PATCH /orgs/:id/members/:id',
  )
  assert.equal(
    canonicalizePremiseOpKey('POST /settings#next-action:abc123'),
    'POST /settings#next-action:abc123',
  )
  assert.equal(
    canonicalizePremiseOpKey('POST /metadata#removeWorkspaceMember'),
    'POST /metadata#removeWorkspaceMember',
    'a bare white-box #opName stays distinct (never widens to the whole mount)',
  )
  assert.notEqual(
    canonicalizePremiseOpKey('POST /metadata#removeWorkspaceMember'),
    canonicalizePremiseOpKey('POST /metadata#createOneField'),
  )
  assert.equal(
    canonicalizePremiseOpKey('POST /socket.io#ns:/admin|event:kick'),
    mintOperationKey({ method: 'POST', endpoint: '/socket.io', opId: 'ns:/admin|event:kick' }),
  )
})

const ownerExchange = (canary: string, persona: string, tenant: string) => ({
  exchangeId: `ex-${persona}`,
  seq: 1,
  method: 'POST',
  status: 201,
  pathAndQuery: '/api/docs',
  requestBody: { title: canary },
  actorPersona: persona,
  actorTenant: tenant,
})

test('mintHostTenancyCanary: blank / whitespace owners fail closed (no unsealed fallback)', () => {
  for (const blank of ['', '   ', '\t\n']) {
    const owner: string = blank
    assert.throws(() => mintHostTenancyCanary(owner), TypeError)
    assert.throws(() => mintHostTenancyCanary(owner, 'attacker_mutation', 'run-1'), TypeError)
  }
})

test('mintHostTenancyCanary: a valid owner yields a sealed host canary only its owner can bind', () => {
  const canary = mintHostTenancyCanary('org_a_owner', 'victim_seed')
  assert.match(canary, /^kovo_tc_[0-9a-f]{32}$/)
  assert.notEqual(canary, mintHostTenancyCanary('org_a_owner', 'victim_seed'))
  const foreign: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(foreign, ownerExchange(canary, 'org_b_owner', 'org-b'))
  assert.deepEqual(foreign, [], 'a foreign principal carrying the token never binds it')
  const own: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(own, ownerExchange(canary, 'org_a_owner', 'org-a'))
  assert.equal(own.length, 1)
  assert.equal(own[0]!.ownerPersona, 'org_a_owner')
  assert.equal(own[0]!.purpose, 'victim_seed')
  assert.equal(own[0]!.mintedInExchangeId, 'ex-org_a_owner')
})

test('mint_tenancy_canary ledger mints: resolved owners are host-sealed; ownerless records stay ledger-custodied', () => {
  const persona = {
    id: 'org_a_owner',
    handle: 'org_a_owner',
    roleLabel: 'owner',
    tenantRef: 'org-a',
    privilege: 'owner',
    authKind: 'bearer',
    canaryMarkers: [],
  }
  const personas = new Map([['org_a_owner', persona as unknown as ResolvedPersona]])
  const ledger: HostCanaryMintRecord[] = []
  const owned = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', principalId: 'org_a_owner' },
    personas,
    ledger,
  )!.token
  const ownerless = mintTenancyCanaryIntoLedger(
    { purpose: 'attacker_mutation' },
    personas,
    ledger,
  )!.token
  for (const t of [owned, ownerless]) assert.match(t, /^kovo_tc_[0-9a-f]{32}$/)
  assert.deepEqual(
    ledger.map(m => [m.ownerPersona, m.ownerTenant, m.purpose]),
    [
      ['org_a_owner', 'org-a', 'victim_seed'],
      ['', '', 'attacker_mutation'],
    ],
  )
  // The owned token carries a host seal: it binds for its owner even on a ledger that never recorded it.
  const fresh: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(fresh, ownerExchange(owned, 'org_a_owner', 'org-a'))
  assert.equal(fresh[0]?.ownerPersona, 'org_a_owner')
  // The ownerless token has no persona seal: absent its ledger record nothing binds.
  const none: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(none, ownerExchange(ownerless, 'org_a_owner', 'org-a'))
  assert.deepEqual(none, [])
})

test('verify layer: every kovo_tc_ canary is minted by the host mint helper (no inline unsealed mints)', () => {
  const root = join(import.meta.dirname, '..', 'src', 'server', 'verify')
  const MINT_HELPER = join('inline', 'live-tenancy-baseline-helpers.ts')
  const offenders: string[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory()) walk(p)
      else if (
        p.endsWith('.ts') &&
        !p.endsWith(MINT_HELPER) &&
        /`kovo_tc_\$\{/.test(readFileSync(p, 'utf8'))
      )
        offenders.push(p)
    }
  }
  walk(root)
  assert.deepEqual(offenders, [])
})

test('check-brand-casts passes', () => {
  const r = spawnSync(process.execPath, ['scripts/check-brand-casts.ts'], {
    cwd: join(import.meta.dirname, '..'),
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stdout.slice(-400) + r.stderr.slice(-400))
})
