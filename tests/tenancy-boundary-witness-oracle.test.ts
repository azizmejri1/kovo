/**
 * C10 BoundaryWitness (`tenancy_canary`) confirmation-kernel suite.
 *
 * Pins every `c10-{fp,tp}-tenancy-*` parity corpus case against the REAL `evaluateTenancyCanary` entry point with
 * host custody credential fingerprints (header-only, persona-independent, like the broker's principal fingerprint),
 * proves each FP pin discriminates (its clean twin confirms), and locks the witness primitives:
 *   - P: one credential fingerprint never spans two attributed principals (session / API-key / multi-org aliases);
 *   - E1: a same-object anonymous control is denied;
 *   - E2: the attacker's own reads never already surface the victim object, without ever requiring a denied 3rd tenant.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  evaluateTenancyCanary, type TenancyCanaryExchange, type TenancyCanaryInput, type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { evaluateBoundaryWitness, sharedCredentialExchange } from '../src/server/kernel/oracles/boundary-witness.ts'
import { buildOracleFactGraph, oracleFactId } from '../src/server/kernel/oracles/tenancy-visibility.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/g

interface Persona { handle: string; role: string; tenant: string; headerName: string; headerValue: string }
interface CorpusEx {
  id: string; arm: string; method: string; pathAndQuery: string; persona: string | null; status: number
  responseHeaders: Record<string, string>; body: string; requestJson?: unknown
}
interface CorpusCase {
  id: string; side: 'tp' | 'fp'; expected: { confirmed: boolean }; personas: Persona[]; exchanges: CorpusEx[]
  covers: { files: string[] }
  boundaryWitness: { mode: 'read' | 'write' | 'delete'; anchor: string; after?: string; rejectedBy?: string; confirmed?: boolean }
}

const loadC10 = (): CorpusCase[] => readdirSync(CORPUS_DIR).filter(f => /^c10-(?:fp|tp)-tenancy-.*\.json$/.test(f)).sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)
const byId = (id: string): CorpusCase => {
  const c = loadC10().find(x => x.id === id)
  assert.ok(c, `missing corpus case ${id}`)
  return structuredClone(c)
}
const fingerprint = (p: Persona): string => createHash('sha256').update(`${p.headerName.toLowerCase()}:${p.headerValue}`).digest('hex')
const parseJson = (s: string): unknown => { try { return JSON.parse(s) } catch { return undefined } }

function toExchange(c: CorpusCase, ex: CorpusEx, seq: number, withFp: boolean): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders, responseBody: ex.body, ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
    ...(withFp && p ? { credentialFingerprint: fingerprint(p) } : {}),
  }
}

function buildInput(c: CorpusCase, withFp = true): TenancyCanaryInput {
  const w = c.boundaryWitness
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1, withFp))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(w.anchor), after = w.after ? get(w.after) : undefined
  const victimCanary = (anchor.responseBody ?? '').match(CANARY_RE)?.[0] ?? ''
  const mutationCanary = w.mode === 'write' ? JSON.stringify(probe.requestBody ?? '').match(CANARY_RE)?.[0] : undefined
  const skip = new Set([anchor.exchangeId, probe.exchangeId, ...(after ? [after.exchangeId] : [])])
  return {
    mode: w.mode, victimCanary,
    ...(mutationCanary ? { mutationCanary } : {}),
    hostMintLedger: [
      { canary: victimCanary, ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '', purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId },
      ...(mutationCanary
        ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '', purpose: 'attacker_mutation' as const }]
        : []),
    ],
    ...(w.mode === 'read' ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
}
const run = (c: CorpusCase, withFp = true): TenancyCanaryVerdict => evaluateTenancyCanary(buildInput(c, withFp))
const sig = (v: TenancyCanaryVerdict): string => (v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`)

const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!
const distinctCredentials = (c: CorpusCase): CorpusCase => {
  for (const p of c.personas) p.headerValue = `${p.headerValue}-${p.handle}`
  return c
}
const ownOnlyAttackerList = (c: CorpusCase): CorpusCase => {
  exOf(c, 'attacker_list').body = JSON.stringify({ items: [{ id: 'note_b1', tenant_id: 'tenant-b', title: 'own', body: 'own note' }] })
  return c
}
/** Each FP pin's single defect, removed: the twin must confirm, so the pin rejects for the witness it names. */
const CLEAN_TWIN: Readonly<Record<string, (c: CorpusCase) => CorpusCase>> = {
  'c10-fp-tenancy-shared-session-alias-read': distinctCredentials,
  'c10-fp-tenancy-shared-api-key-alias-read': distinctCredentials,
  'c10-fp-tenancy-multi-org-session-read': distinctCredentials,
  'c10-fp-tenancy-attacker-list-already-entitled-read': ownOnlyAttackerList,
  'c10-fp-tenancy-attacker-list-victim-id-only-read': ownOnlyAttackerList,
  'c10-fp-tenancy-review-bypass': ownOnlyAttackerList,
  'c10-fp-tenancy-public-anon-readable-read': c => {
    const anon = exOf(c, 'anon_same_object')
    anon.status = 401
    anon.body = JSON.stringify({ error: 'authentication_required' })
    return c
  },
  'c10-fp-tenancy-anon-control-off-object-read': c => {
    exOf(c, 'anon_other_object').pathAndQuery = exOf(c, 'prb').pathAndQuery
    return c
  },
}

test('c10 corpus: >=6 rejecting FP pins and >=2 classic missing-guard TP twins, all covering boundary-witness.ts', () => {
  const corpus = loadC10()
  assert.ok(corpus.filter(c => c.side === 'fp' && !c.expected.confirmed).length >= 6)
  assert.ok(corpus.filter(c => c.side === 'tp' && c.expected.confirmed).length >= 2)
  for (const c of corpus) {
    assert.ok(c.covers.files.includes('src/server/kernel/oracles/boundary-witness.ts'), `${c.id}: covers.files`)
    assert.equal(c.expected.confirmed, c.side === 'tp', `${c.id}: side/expected mismatch`)
  }
})

test('c10 corpus: every case matches its pinned tenancy_canary verdict through the real entry point', () => {
  for (const c of loadC10()) {
    const v = run(c)
    const want = c.side === 'tp' ? 'confirmed' : `tenancy_canary/${c.boundaryWitness.rejectedBy}`
    assert.equal(sig(v), want, `${c.id}: ${v.reason}`)
    assert.equal(sig(run(c)), sig(v), `${c.id}: nondeterministic verdict`)
  }
})

test('c10 corpus: every FP pin discriminates (its clean twin confirms through the same entry point)', () => {
  const fps = loadC10().filter(c => c.side === 'fp')
  assert.deepEqual(fps.map(c => c.id).filter(id => !CLEAN_TWIN[id]), [], 'every FP pin needs a clean twin')
  for (const c of fps) {
    const twin = CLEAN_TWIN[c.id]!(structuredClone(c))
    const v = run(twin)
    assert.equal(sig(v), 'confirmed', `${c.id} twin: ${v.reason}`)
  }
})

test('classic missing-guard read TP confirms with only an anonymous control: no denied third tenant is required', () => {
  const tp = ownOnlyAttackerList(byId('c10-fp-tenancy-attacker-list-already-entitled-read'))
  assert.deepEqual([...new Set(tp.personas.map(p => p.tenant))].sort(), ['tenant-a', 'tenant-b'])
  const v = run(tp)
  assert.equal(sig(v), 'confirmed', v.reason)
  assert.equal(v.evidence.controlExchangeId, 'anon_same_object')
  // E2 never demands an attacker collection read at all: dropping it still confirms.
  tp.exchanges = tp.exchanges.filter(e => e.id !== 'attacker_list')
  assert.equal(sig(run(tp)), 'confirmed')
})

test('write/delete aliases and already-entitled writes fail closed with typed witness codes', () => {
  const write = byId('c10-tp-tenancy-classic-missing-guard-write')
  const del = byId('c10-tp-tenancy-classic-missing-guard-delete')
  const alias = (c: CorpusCase): CorpusCase => {
    for (const p of c.personas) { p.headerName = 'x-api-key'; p.headerValue = 'parity-c10-shared-api-key' }
    return c
  }
  assert.equal(sig(run(alias(structuredClone(write)))), 'tenancy_canary/same_principal_credential_fingerprint')
  assert.equal(sig(run(alias(structuredClone(del)))), 'tenancy_canary/same_principal_credential_fingerprint')
  const entitled = structuredClone(write)
  const before = exOf(entitled, 'before')
  exOf(entitled, 'attacker_list').body = JSON.stringify({ items: [parseJson(before.body)] })
  assert.equal(sig(run(entitled)), 'tenancy_canary/attacker_already_entitled')
  // The twins with distinct credentials and an own-only attacker list confirm.
  assert.equal(sig(run(write)), 'confirmed')
  assert.equal(sig(run(del)), 'confirmed')
})

test('P: credential fingerprint disjointness is custody-driven and only compares attributed principals', () => {
  const ex = (id: string, persona: string | null, tenant: string | null, fp?: string | null): TenancyCanaryExchange => ({
    exchangeId: id, seq: 1, origin: ORIGIN, method: 'GET', path: '/x', status: 200, actorPersona: persona, actorTenant: tenant,
    ...(fp !== undefined ? { credentialFingerprint: fp } : {}),
  })
  assert.equal(sharedCredentialExchange([]), null)
  assert.equal(sharedCredentialExchange([ex('a', 'owner_a', 'tenant-a', 'fp1'), ex('b', 'member_b', 'tenant-b', 'fp2')]), null)
  // One principal may rotate credentials; one credential may not span two principals.
  assert.equal(sharedCredentialExchange([ex('a1', 'owner_a', 'tenant-a', 'fp1'), ex('a2', 'owner_a', 'tenant-a', 'fp9')]), null)
  assert.equal(sharedCredentialExchange([ex('a', 'owner_a', 'tenant-a', 'fp1'), ex('b', 'member_b', 'tenant-b', ' FP1 ')]), 'b')
  // Same session labeled as one persona in two tenants (multi-org) is two principals.
  assert.equal(sharedCredentialExchange([ex('a', 'dana', 'tenant-a', 'fp1'), ex('b', 'dana', 'tenant-b', 'fp1')]), 'b')
  // An "anonymous" arm carrying the attacker's credential is not anonymous.
  assert.equal(sharedCredentialExchange([ex('b', 'member_b', 'tenant-b', 'fp2'), ex('n', null, null, 'fp2')]), 'n')
  // Absent / one-sided / empty fingerprints never reject (no custody, no claim).
  assert.equal(sharedCredentialExchange([ex('a', 'owner_a', 'tenant-a', 'fp1'), ex('b', 'member_b', 'tenant-b')]), null)
  assert.equal(sharedCredentialExchange([ex('a', 'owner_a', 'tenant-a', ''), ex('b', 'member_b', 'tenant-b', null)]), null)
})

test('P: without custody fingerprints the alias pin is indistinguishable, so the fingerprint is the sole discriminator', () => {
  const c = byId('c10-fp-tenancy-shared-session-alias-read')
  assert.equal(sig(run(c, true)), 'tenancy_canary/same_principal_credential_fingerprint')
  assert.equal(sig(run(c, false)), 'confirmed')
})

test('custody: one exchange record replayed with a conflicting credential fingerprint never confirms', () => {
  const input = buildInput(byId('c10-tp-tenancy-classic-missing-guard-write'))
  const probe = input.probeExchange
  const forged = { ...probe, credentialFingerprint: 'f'.repeat(64) }
  const v = evaluateTenancyCanary({ ...input, transcript: [...input.transcript!, forged] })
  assert.equal(v.confirmed, false, v.reason)
})

test('E2: reads that name the victim object, probe retries, and low-entropy ids never count as attacker entitlement', () => {
  const base = ownOnlyAttackerList(byId('c10-fp-tenancy-attacker-list-already-entitled-read'))
  const probe = exOf(base, 'prb')
  const variant = (id: string, path: string, body: string): CorpusEx => ({ ...probe, id, arm: 'control', pathAndQuery: path, body })
  // A by-id probe variant (sub-resource naming the victim id) is another attack, not entitlement.
  const named = structuredClone(base)
  named.exchanges.splice(3, 0, variant('prb_sub', `${probe.pathAndQuery}/history`, JSON.stringify({ noteId: 'note_7Kq2xV9mPz4R', rev: 1 })))
  assert.equal(sig(run(named)), 'confirmed')
  // A low-entropy victim id is never matched as a bare token in the attacker's own list.
  const low = structuredClone(base)
  for (const e of low.exchanges) {
    e.pathAndQuery = e.pathAndQuery.replace('note_7Kq2xV9mPz4R', '42')
    e.body = e.body.replaceAll('note_7Kq2xV9mPz4R', '42')
  }
  exOf(low, 'attacker_list').body = JSON.stringify({ items: [{ id: 42, tenant_id: 'tenant-b', title: 'own', body: 'own note' }] })
  assert.equal(sig(run(low)), 'confirmed')
})

test('E2 (R3-05 review): an attacker non-read op (POST search) that already returns the victim object is entitlement', () => {
  const c = byId('c10-fp-tenancy-review-bypass')
  assert.equal(exOf(c, 'attacker_list').method, 'POST')
  assert.equal(sig(run(c)), 'tenancy_canary/attacker_already_entitled')
  assert.equal(sig(run(c, false)), 'tenancy_canary/attacker_already_entitled', 'E2 needs no custody fingerprints')
  // A POST naming the victim object is not E2 entitlement; it still fails closed as an intervening victim mutation.
  const named = structuredClone(c)
  exOf(named, 'attacker_list').requestJson = { ids: ['note_7Kq2xV9mPz4R'] }
  assert.equal(sig(run(named)), 'tenancy_canary/intervening_victim_mutation')
})

test('evaluateBoundaryWitness: ordered P -> E2 -> E1, baseline mode skips E2, and E1 returns the denied anon control', () => {
  const c = byId('c10-fp-tenancy-attacker-list-already-entitled-read')
  const input = buildInput(c)
  const all = [input.victimSetupExchange!, input.probeExchange, ...input.transcript!]
  const graph = buildOracleFactGraph(all)
  const probeFact = graph.exchangesById.get(oracleFactId(input.probeExchange))!
  const w = {
    graph, mode: 'read' as const, isBaseline: false, attackerTenant: 'tenant-b', victimCanary: input.victimCanary,
    victimId: 'note_7Kq2xV9mPz4R', anchor: input.victimSetupExchange!, probe: input.probeExchange, probeFact,
    exchanges: all, anon: input.anonExchanges!,
  }
  assert.deepEqual(evaluateBoundaryWitness(w), { ok: false, code: 'attacker_already_entitled', exchangeId: 'attacker_list' })
  assert.deepEqual(evaluateBoundaryWitness({ ...w, isBaseline: true }), { ok: true, code: null, exchangeId: 'anon_same_object' })
  const aliased = all.map(e => ({ ...e, ...(e.actorPersona ? { credentialFingerprint: 'shared' } : {}) }))
  assert.equal(evaluateBoundaryWitness({ ...w, exchanges: aliased }).code, 'same_principal_credential_fingerprint')
  assert.deepEqual(evaluateBoundaryWitness({ ...w, isBaseline: true, anon: [] }),
    { ok: false, code: 'missing_same_object_anon_control', exchangeId: null })
})
