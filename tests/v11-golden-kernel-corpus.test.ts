/**
 * Recall v11 Move 0 — `$0`-LLM golden-transcript kernel corpus.
 *
 * Locks the 50-entry stage-bitmask ledger (`tests/parity/golden-oss-transcripts/stage-bitmask-ledger.json`) and
 * replays every synthetic host-recorded transcript fixture (`fixtures/*.json`) through the real synchronous
 * confirmation kernel (`createKernel()` facade):
 *   - every clean-twin `"side": "fp"` fixture must reject (hard 0-FP gate);
 *   - every TP must match its `expectedCurrentConfirm` — a future-unlock TP that starts confirming fails here on
 *     purpose so the Move that unlocked it promotes the fixture and its ledger entry to `existing` in the same change.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  FAMILY_SPECS, FIXTURES_DIR, LEDGER_PATH, LEDGER_SIZE, expectedKernelTransport, findNonGenericWords, loadFixtures, loadLedger,
  replayFixture, summarizeLedger, validateFixtures, validateLedger, type GoldenVerdict, type LedgerFamily,
} from '../scripts/lib/golden-kernel-corpus.ts'

const ledger = loadLedger()
const fixtures = loadFixtures()
const tps = fixtures.filter(f => f.side === 'tp')
const fps = fixtures.filter(f => f.side === 'fp')
const familyOf = (archetype: string): LedgerFamily | undefined => ledger.entries.find(e => e.id === archetype)?.family

test('stage-bitmask ledger: 50 archetypes with the exact empirical family distribution', () => {
  assert.deepEqual(validateLedger(ledger), [])
  assert.equal(ledger.entries.length, LEDGER_SIZE)
  const counts = Object.fromEntries(Object.keys(FAMILY_SPECS).map(f => [f, ledger.entries.filter(e => e.family === f).length]))
  assert.deepEqual(counts, {
    phase1_baseline: 22, nested_connect: 4, weak_permission_bfla: 4, graphql_field_rls: 4,
    owner_demotion: 1, step_up_2fa: 2, dual_principal: 10, anti_abuse: 3,
  })
  assert.equal(ledger.entries.filter(e => e.family === 'nested_connect' && e.severity === 'critical').length, 2)
  // Every phase-1 transport is represented.
  const p1Transports = new Set(ledger.entries.filter(e => e.family === 'phase1_baseline').map(e => e.transport))
  assert.deepEqual([...p1Transports].sort(), ['graphql', 'next-action', 'redirect', 'rest', 'trpc'])
})

test('ledger validator fails closed on distribution and stage-bitmask drift', () => {
  const dropOne = { ...ledger, entries: ledger.entries.slice(1) }
  assert.ok(validateLedger(dropOne).some(e => e.includes('expected 50')))
  const [first, ...rest] = ledger.entries
  const s4OnExisting = { ...ledger, entries: [{ ...first!, requiredPrimitive: 'existing' as const, blockingStages: ['S2_3', 'S4'] as const }, ...rest] }
  assert.ok(validateLedger(s4OnExisting).some(e => e.includes('S4 must block')))
  const wrongPhase = { ...ledger, entries: [{ ...first!, targetPhase: 3 as const }, ...rest] }
  assert.ok(validateLedger(wrongPhase).some(e => e.includes('targetPhase')))
})

test('golden fixtures: >= 16 archetypes, paired clean twins, ledger cross-references', () => {
  assert.deepEqual(validateFixtures(fixtures, ledger), [])
  assert.ok(tps.length >= 16, `expected >= 16 TP archetype fixtures, got ${tps.length}`)
  assert.equal(fps.length, tps.length, 'every TP fixture has exactly one clean-twin fp fixture')
  for (const tp of tps) assert.equal(fps.filter(fp => fp.twinOf === tp.id).length, 1, `${tp.id}: exactly one clean twin`)
  const transports = new Set(tps.map(f => f.transport))
  for (const t of ['rest', 'graphql', 'trpc', 'next-action'] as const) assert.ok(transports.has(t), `missing ${t} TP fixture`)
  const families = new Set(tps.map(f => familyOf(f.archetype)))
  for (const fam of ['nested_connect', 'weak_permission_bfla', 'graphql_field_rls', 'owner_demotion', 'step_up_2fa', 'dual_principal'] as const) {
    assert.ok(families.has(fam), `missing ${fam} TP fixture`)
  }
  assert.equal(ledger.entries.filter(e => e.hasFixture).length, tps.length)
})

test('golden corpus is secret-free and carries zero target-app identifiers (generic vocabulary lint)', () => {
  const files = [LEDGER_PATH, ...readdirSync(FIXTURES_DIR).filter(f => f.endsWith('.json')).map(f => join(FIXTURES_DIR, f))]
  for (const file of files) {
    const doc = JSON.parse(readFileSync(file, 'utf8')) as unknown
    assert.deepEqual(findNonGenericWords(doc), [], `${file}: non-generic words`)
  }
  // The lint is an allowlist: any unlisted proper name is refused without having to be written down.
  assert.deepEqual(findNonGenericWords({ origin: 'http://zyxquorp.example', persona: 'Plumbrix' }), ['example', 'plumbrix', 'zyxquorp'])
  const SECRET_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization'])
  for (const f of fixtures) {
    for (const x of f.exchanges) {
      for (const h of Object.keys({ ...x.requestHeaders, ...x.responseHeaders })) assert.ok(!SECRET_HEADERS.has(h.toLowerCase()), `${f.id}/${x.id}: ${h}`)
    }
    assert.equal(new URL(f.origin).hostname, '127.0.0.1', `${f.id}: loopback-only synthetic origin`)
  }
})

test('kernel replay at $0 LLM: 0 FP on every clean twin, TPs match expectedCurrentConfirm, < 2s', () => {
  const kernel = createKernel()
  const started = performance.now()
  const verdicts = new Map<string, GoldenVerdict>(fixtures.map(f => [f.id, replayFixture(f, kernel)]))
  const elapsedMs = performance.now() - started
  assert.ok(elapsedMs < 2000, `replay took ${elapsedMs.toFixed(0)}ms`)

  const falsePositives = fps.filter(f => verdicts.get(f.id)!.confirmed)
  assert.deepEqual(falsePositives.map(f => f.id), [], 'HARD FAIL: the kernel confirmed a clean-twin fp fixture')
  for (const f of fps) assert.ok(verdicts.get(f.id)!.rejectedBy, `${f.id}: rejection must carry a rejectedBy code`)

  for (const f of tps) {
    const v = verdicts.get(f.id)!
    if (v.confirmed && !f.expectedCurrentConfirm) {
      assert.fail(`${f.id} now CONFIRMS: promote it (expectedCurrentConfirm=true, ledger requiredPrimitive=existing, drop S4)`)
    }
    assert.equal(v.confirmed, f.expectedCurrentConfirm, `${f.id}: kernel ${v.confirmed ? 'confirmed' : `rejected (${v.rejectedBy})`}`)
  }
  for (const f of fixtures) {
    const v = verdicts.get(f.id)!
    assert.equal(v.graphIntegrityOk, true, `${f.id}: EvidenceFactGraph integrity`)
    assert.equal(v.probeTransport, expectedKernelTransport(f.transport), `${f.id}: probe decodes as ${v.probeTransport}`)
  }
})

test('ledger status: kernel-ready vs phase ceilings and realized kernel confirmations', () => {
  const kernel = createKernel()
  const status = summarizeLedger(ledger, fixtures, fixtures.map(f => replayFixture(f, kernel)))
  assert.deepEqual(status.ceilings, { kernelReady: 17, phase1: 22, phase2: 37, phase3: 50 })
  assert.equal(status.fpConfirmed, 0)
  assert.deepEqual(status.drift, [])
  assert.equal(status.tpRealized, tps.filter(f => f.expectedCurrentConfirm).length)
  assert.equal(status.rows.reduce((n, r) => n + r.entries, 0), LEDGER_SIZE)
})
