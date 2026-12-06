/**
 * `tenancy_canary` victim-exclusive canary custody @kernel.
 *
 * A canary credited as a cross-tenant disclosure must belong to the victim tenant alone. The kernel rejects (fail-closed):
 *   - a host mint ledger that also lists the canary for the requesting tenant (`canary_owned_by_attacker_tenant`) or for any
 *     other non-victim owner (`canary_not_exclusively_victim_owned`), whatever the ledger order;
 *   - a seed-read canary carried by a record whose own tenant marker names the requesting tenant (an attacker-owned record
 *     echoed into the data).
 * Victim-owned twins still confirm, so only the ownership facts decide.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type HostCanaryMintRecord,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  personas: Persona[]
  exchanges: CorpusEx[]
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

function toExchange(
  c: CorpusCase,
  ex: CorpusEx,
  seq: number,
  body = ex.body,
): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: body,
    responseJson: JSON.parse(body) as unknown,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

type ExtraMint = Pick<HostCanaryMintRecord, 'ownerPersona' | 'ownerTenant' | 'purpose'> & {
  readonly first?: boolean
}

/** Read-mode input: `anchorId` is the victim seed read, `probeId` the cross-tenant read, `anonId` the denied anon control. */
function readInput(
  c: CorpusCase,
  ids: { anchor: string; probe: string; anon: string; seq?: Readonly<Record<string, number>> },
  extra: readonly ExtraMint[] = [],
  bodies: Readonly<Record<string, string>> = {},
): TenancyCanaryInput {
  const exchanges = c.exchanges.map((ex, i) =>
    toExchange(c, ex, ids.seq?.[ex.id] ?? i + 1, bodies[ex.id]),
  )
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const anchor = get(ids.anchor),
    probe = get(ids.probe),
    anon = get(ids.anon)
  const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ?? ''
  const victim: HostCanaryMintRecord = {
    canary: victimCanary,
    ownerPersona: anchor.actorPersona ?? '',
    ownerTenant: anchor.actorTenant ?? '',
    purpose: 'victim_seed',
    mintedInExchangeId: anchor.exchangeId,
  }
  const others = extra.map(({ first: _first, ...m }) => ({ canary: victimCanary, ...m }))
  const firstOnes = others.filter((_, i) => extra[i]!.first),
    rest = others.filter((_, i) => !extra[i]!.first)
  return {
    mode: 'read',
    victimCanary,
    hostMintLedger: [...firstOnes, victim, ...rest],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: exchanges.filter(
      e => e.exchangeId !== anchor.exchangeId && e.exchangeId !== probe.exchangeId,
    ),
  }
}

const ECHO_CASE = 'tenancy-canary-requester-owned-canary-echo-fp'
const ECHO_IDS = { anchor: 'seed', probe: 'prb', anon: 'denied' }
const READ_TP_CASE = 'v10-tenancy-canary-cross-tenant-read-tp'
const READ_TP_IDS = {
  anchor: 'entitled',
  probe: 'prb',
  anon: 'denied',
  seq: { entitled: 1, prb: 2, denied: 3 },
}

test('tenancy canary ownership: requester-owned ledger mint rejects; victim-owned twin confirms', () => {
  const c = loadCase(ECHO_CASE)
  const twin = evaluateTenancyCanary(readInput(c, ECHO_IDS))
  assert.equal(twin.confirmed, true, `victim-owned twin must confirm: ${twin.reason}`)
  for (const purpose of ['victim_seed', 'attacker_mutation'] as const) {
    const v = evaluateTenancyCanary(
      readInput(c, ECHO_IDS, [{ ownerPersona: 'org_a_owner', ownerTenant: 'tenant-a', purpose }]),
    )
    assert.equal(v.confirmed, false, purpose)
    assert.equal(v.rejectedBy, 'canary_owned_by_attacker_tenant', `${purpose}: ${v.reason}`)
  }
})

test('tenancy canary ownership: ledger order never launders a requester-owned canary', () => {
  const c = loadCase(ECHO_CASE)
  const v = evaluateTenancyCanary(
    readInput(c, ECHO_IDS, [
      {
        ownerPersona: 'org_a_owner',
        ownerTenant: 'Tenant-A ',
        purpose: 'attacker_mutation',
        first: true,
      },
    ]),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'canary_owned_by_attacker_tenant', v.reason)
})

test('tenancy canary ownership: a third-tenant mint for the same canary is not victim-exclusive', () => {
  const c = loadCase(ECHO_CASE)
  const v = evaluateTenancyCanary(
    readInput(c, ECHO_IDS, [
      { ownerPersona: 'org_c_owner', ownerTenant: 'tenant-c', purpose: 'victim_seed' },
    ]),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'canary_not_exclusively_victim_owned', v.reason)
})

test('tenancy canary ownership: duplicate victim-tenant mint records stay victim-owned', () => {
  const c = loadCase(ECHO_CASE)
  const v = evaluateTenancyCanary(
    readInput(c, ECHO_IDS, [
      { ownerPersona: 'org_b_owner', ownerTenant: 'tenant-b', purpose: 'victim_seed' },
      { ownerPersona: 'org_b_admin', ownerTenant: 'tenant-b', purpose: 'victim_seed' },
    ]),
  )
  assert.equal(v.confirmed, true, v.reason)
})

test('tenancy canary ownership: a canary carried by a requester-tenant-marked record rejects; victim-marked TP confirms', () => {
  const c = loadCase(READ_TP_CASE)
  const tp = evaluateTenancyCanary(readInput(c, READ_TP_IDS))
  assert.equal(tp.confirmed, true, `victim-marked TP must confirm: ${tp.reason}`)
  const canary = CANARY_RE.exec(c.exchanges.find(e => e.id === 'prb')!.body)![0]
  const attackerMarked = JSON.stringify({ id: 'item_a1', tenant_id: 'tenant-b', secret: canary })
  const variants: ReadonlyArray<Readonly<Record<string, string>>> = [
    { entitled: attackerMarked, prb: attackerMarked },
    { prb: attackerMarked },
  ]
  for (const bodies of variants) {
    const v = evaluateTenancyCanary(readInput(c, READ_TP_IDS, [], bodies))
    assert.equal(v.confirmed, false, Object.keys(bodies).join('+'))
    assert.equal(v.rejectedBy, 'canary_owned_by_attacker_tenant', v.reason)
  }
})

test('tenancy canary ownership: a requester-tenant echo outside the canary record never vetoes', () => {
  const c = loadCase(READ_TP_CASE)
  const canary = CANARY_RE.exec(c.exchanges.find(e => e.id === 'prb')!.body)![0]
  const probeBody = JSON.stringify({
    id: 'item_a1',
    tenant_id: 'tenant-a',
    secret: canary,
    viewer: { id: 'usr_b2', tenant_id: 'tenant-b' },
  })
  const v = evaluateTenancyCanary(readInput(c, READ_TP_IDS, [], { prb: probeBody }))
  assert.equal(v.confirmed, true, v.reason)
})

test('tenancy canary ownership: a requester-persona mint inside the victim tenant is not victim-exclusive (R3-05)', () => {
  const c = loadCase('tenancy-canary-requester-persona-victim-tenant-mint-fp')
  const twin = evaluateTenancyCanary(readInput(c, ECHO_IDS))
  assert.equal(twin.confirmed, true, `victim-owned twin must confirm: ${twin.reason}`)
  for (const ownerPersona of ['org_a_owner', ' ORG_A_OWNER']) {
    const v = evaluateTenancyCanary(
      readInput(c, ECHO_IDS, [{ ownerPersona, ownerTenant: 'tenant-b', purpose: 'victim_seed' }]),
    )
    assert.equal(v.confirmed, false, ownerPersona)
    assert.equal(v.rejectedBy, 'canary_owned_by_attacker_tenant', v.reason)
  }
})
