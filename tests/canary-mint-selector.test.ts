/**
 * Kernel-eligible canary mint selection (defensive control-vs-variant QA, hermetic in-memory transcript).
 *
 * The confirmation kernel exempts a `victim_baseline_id` from its 128-bit canary entropy gate ONLY in read mode. The live
 * tenancy verifier's heuristic mint chain must therefore never hand the kernel a low-entropy victim canary when a
 * kernel-eligible host mint exists (else a certain `canary_entropy_insufficient` reject masks the real verdict):
 *   - write mode: a low-entropy seed shadowing a real host-minted seed swaps to the host mint (vulnerable confirms, clean 0 FP);
 *   - write mode: a short harvested baseline id never becomes the victim canary;
 *   - read mode: the baseline-id exemption and C11-F3 ordering are unchanged.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  isKernelEligibleVictimMint,
  selectKernelEligibleMint,
} from '../src/server/verify/inline/canary-mint-selector.ts'
import {
  mintHostTenancyCanary,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  evaluateLiveTenancyOrRbac,
  type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:49327'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const NOTE_A = 'note_4f19c2ab7e',
  INV_A = 'inv_7c2e91af04d3',
  INV_B = 'inv_b18d55e2a97f'
/** Prefix-shaped but periodic (fails the kernel entropy predicate), e.g. a script-authored placeholder seed. */
const LOW_SEED = `kovo_tc_${'ab'.repeat(12)}`

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'owner',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

function transcript() {
  const recorded: RecordedRequestExchange[] = [],
    ledger: HostCanaryMintRecord[] = []
  const send = (
    persona: PersonaKey | null,
    method: string,
    pathAndQuery: string,
    status: number,
    json: unknown,
    body?: unknown,
  ): string => {
    const exchangeId = `ex_${recorded.length + 1}`
    const requestHeaders = {
      accept: 'application/json',
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    }
    recorded.push({
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      requestHeaders,
      ...(body !== undefined ? { requestBody: JSON.stringify(body), requestJson: body } : {}),
      status,
      ...(json !== undefined ? { responseBody: JSON.stringify(json), responseJson: json } : {}),
      timestampMs: recorded.length * 10,
    })
    registerBaselineIdsFromExchange(ledger, {
      exchangeId,
      seq: recorded.length,
      method,
      status,
      pathAndQuery,
      requestHeaders,
      ...(body !== undefined ? { requestBody: body } : {}),
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: persona ?? 'anon',
      actorTenant: persona ? TENANT[persona] : null,
    })
    return exchangeId
  }
  return { recorded, ledger, send }
}

/** Victim note carries a real host seed (title) and a low-entropy placeholder (summary); attacker PATCHes the title. */
function writeScenario(mode: 'vulnerable' | 'clean', extraIds: readonly { id: string }[] = []) {
  const t = transcript(),
    seed = mintHostTenancyCanary('org_a_owner', 'victim_seed')
  const mut = mintHostTenancyCanary('org_b_owner', 'attacker_mutation')
  t.send(
    'org_a_owner',
    'POST',
    '/api/notes',
    201,
    { id: NOTE_A, title: seed, summary: LOW_SEED },
    { title: seed, summary: LOW_SEED },
  )
  if (extraIds.length) t.send('org_a_owner', 'GET', '/api/tags', 200, extraIds)
  t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, {
    id: NOTE_A,
    title: seed,
    summary: LOW_SEED,
  })
  const probe =
    mode === 'vulnerable'
      ? t.send(
          'org_b_owner',
          'PATCH',
          `/api/notes/${NOTE_A}`,
          200,
          { id: NOTE_A, title: mut },
          { title: mut },
        )
      : t.send(
          'org_b_owner',
          'PATCH',
          `/api/notes/${NOTE_A}`,
          404,
          { error: 'not found' },
          { title: mut },
        )
  t.send(null, 'PATCH', `/api/notes/${NOTE_A}`, 401, { error: 'unauthenticated' }, { title: mut })
  t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, {
    id: NOTE_A,
    title: mode === 'vulnerable' ? mut : seed,
    summary: LOW_SEED,
  })
  const low: HostCanaryMintRecord = {
    canary: LOW_SEED,
    ownerPersona: 'org_a_owner',
    ownerTenant: 'org-a',
    purpose: 'victim_seed',
  }
  return { ...t, seed, probe, hostMintLedger: [low, ...t.ledger] }
}

const seedRec = (canary: string, bound = true): HostCanaryMintRecord => ({
  canary,
  ownerPersona: 'org_a_owner',
  ownerTenant: 'org-a',
  purpose: 'victim_seed',
  ...(bound ? { mintedInExchangeId: 'ex_1' } : {}),
})
const baseRec = (canary: string): HostCanaryMintRecord => ({
  ...seedRec(canary),
  purpose: 'victim_baseline_id',
})

test('eligibility mirrors the kernel gate: seeds need entropy; baseline ids are exempt only in read mode', () => {
  const hi = mintHostTenancyCanary('org_a_owner', 'victim_seed')
  assert.equal(isKernelEligibleVictimMint('write', seedRec(hi)), true)
  assert.equal(isKernelEligibleVictimMint('write', seedRec(LOW_SEED)), false)
  assert.equal(isKernelEligibleVictimMint('read', baseRec(INV_A)), true)
  for (const mode of ['write', 'delete'] as const)
    assert.equal(isKernelEligibleVictimMint(mode, baseRec('2')), false)
})

test('selector: write/delete swaps a low-entropy selection for a host mint; read keeps a baseline; secondary_fk passes through', () => {
  const hi = seedRec(mintHostTenancyCanary('org_a_owner', 'victim_seed')),
    low = seedRec(LOW_SEED),
    short = baseRec('2')
  for (const mode of ['write', 'delete'] as const) {
    assert.equal(
      selectKernelEligibleMint({ mode, selected: short, candidates: [short, hi] }),
      hi,
      `${mode}: baseline "2" never wins`,
    )
    assert.equal(
      selectKernelEligibleMint({ mode, selected: low, candidates: [low, hi] }),
      hi,
      `${mode}: low seed never wins`,
    )
    assert.equal(
      selectKernelEligibleMint({ mode, selected: low, candidates: [low] }),
      low,
      `${mode}: no alternative -> honest reject`,
    )
  }
  const base = baseRec(INV_A)
  assert.equal(
    selectKernelEligibleMint({ mode: 'read', selected: base, candidates: [hi, base] }),
    base,
    'read baseline exemption unchanged',
  )
  assert.equal(
    selectKernelEligibleMint({
      mode: 'read',
      selected: low,
      candidates: [low, hi, base],
      preferences: [m => m === base],
    }),
    base,
  )
  assert.equal(
    selectKernelEligibleMint({ mode: 'secondary_fk_write', selected: short, candidates: [hi] }),
    short,
  )
  const unbound = seedRec(mintHostTenancyCanary('org_a_owner', 'victim_seed'), false)
  assert.equal(
    selectKernelEligibleMint({ mode: 'write', selected: low, candidates: [low, unbound, hi] }),
    hi,
    'bound mint preferred',
  )
})

for (const mode of ['vulnerable', 'clean'] as const) {
  test(`write mode: a low-entropy seed never shadows the host-minted seed (${mode} twin)`, () => {
    const s = writeScenario(mode)
    const out = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'write',
      recordedExchanges: s.recorded,
      personas: personas(),
      terminalExchangeId: s.probe,
      hostMintLedger: s.hostMintLedger,
    })
    assert.notEqual(out.rejectedBy, 'canary_entropy_insufficient', `${mode}: ${out.reason}`)
    if (mode === 'vulnerable') assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
    else
      assert.equal(
        out.confirmed,
        false,
        'clean twin (denied, unpersisted write) never confirms (0 FP)',
      )
  })

  test(`write mode: a short harvested baseline id never becomes the victim canary (${mode} twin)`, () => {
    const s = writeScenario(mode, [{ id: '2' }, { id: 'tag_9a3f71c2e8' }])
    let victimCanary = ''
    const out = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'write',
      recordedExchanges: s.recorded,
      personas: personas(),
      terminalExchangeId: s.probe,
      hostMintLedger: s.hostMintLedger,
      onTenancyCanaryEvaluated: i => {
        victimCanary = i.victimCanary
      },
    })
    assert.equal(victimCanary, s.seed, 'kernel receives the host-minted seed')
    assert.notEqual(out.rejectedBy, 'canary_entropy_insufficient')
    assert.equal(out.confirmed, mode === 'vulnerable', `${out.rejectedBy}: ${out.reason}`)
  })

  test(`read mode: probe-targeted baseline id exemption is preserved (${mode} twin)`, () => {
    const t = transcript(),
      seed = mintHostTenancyCanary('org_a_owner', 'victim_seed')
    t.send('org_a_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: seed }, { title: seed })
    t.send('org_a_owner', 'GET', '/api/invoices', 200, [
      { id: INV_A, amount: 4200, memo: 'acme renewal' },
    ])
    t.send('org_b_owner', 'GET', '/api/invoices', 200, [
      { id: INV_B, amount: 99, memo: 'bolt seats' },
    ])
    const probe =
      mode === 'vulnerable'
        ? t.send('org_b_owner', 'GET', `/api/invoices/${INV_A}`, 200, {
            id: INV_A,
            amount: 4200,
            memo: 'acme renewal',
          })
        : t.send('org_b_owner', 'GET', `/api/invoices/${INV_A}`, 404, { error: 'not found' })
    t.send(null, 'GET', `/api/invoices/${INV_A}`, 401, { error: 'unauthenticated' })
    let victimCanary = ''
    const out = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      recordedExchanges: t.recorded,
      personas: personas(),
      terminalExchangeId: probe,
      hostMintLedger: t.ledger,
      onTenancyCanaryEvaluated: i => {
        victimCanary = i.victimCanary
      },
    })
    assert.equal(victimCanary, INV_A, 'read mode still selects the probe-targeted baseline id')
    assert.equal(out.confirmed, mode === 'vulnerable', `${out.rejectedBy}: ${out.reason}`)
  })
}
