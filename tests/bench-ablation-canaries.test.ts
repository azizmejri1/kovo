/**
 * Benchmarks v2 Gate G2: seeded ablation canaries (`scripts/lib/ablation-canaries.ts`).
 *
 * Hermetic: loopback edgekit twin plus static extractors over the mechanism kit. $0 LLM, well under 5s.
 *   - all six knockouts are killed: the baseline detects every targeted manifest case and the ablated arm detects none;
 *   - negative control: the baseline stays at 0 detections on every clean twin;
 *   - the result holds across dev seeds (fixture ids / tokens / action ids differ per seed);
 *   - fail-closed: a canary whose targeted case vanished from the manifest reports an error and is never killed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { loadManifest } from '../benchmarks/mechanism-kit/harness.ts'
import { ABLATION_CANARY_IDS, runAblationCanarySuite, type AblationSuiteResult } from '../scripts/lib/ablation-canaries.ts'

const manifest = loadManifest()
let devSeedRun: Promise<AblationSuiteResult> | undefined
const firstDevSeed = (): Promise<AblationSuiteResult> => (devSeedRun ??= runAblationCanarySuite({ manifest }))

const scoreRows = (r: AblationSuiteResult) => r.canaries.map(c => [c.id, c.baselineScore, c.ablatedScore, c.cleanTwinScore, c.killed, c.error ?? null])

test('exactly the six G2 knockouts, each bound to existing manifest cases', async () => {
  assert.deepEqual([...ABLATION_CANARY_IDS], [
    'drop_org_a_member', 'disable_graphql_errors_codec', 'disable_origin_csrf_binding',
    'disable_secondary_fk_mutation', 'disable_mass_assignment_check', 'force_ts_only_extractor',
  ])
  const r = await firstDevSeed()
  const known = new Set(manifest.cases.map(c => c.id))
  for (const c of r.canaries) {
    assert.ok(c.cases.length > 0 && c.cases.every(id => known.has(id)), `${c.id}: targets known cases`)
    assert.ok(c.primitives.length > 0, `${c.id}: names its production primitives`)
  }
  const polyglot = r.canaries.find(c => c.id === 'force_ts_only_extractor')!
  const nonTs = manifest.cases.filter(c => manifest.apps.find(a => a.id === c.app)?.language !== 'typescript')
  assert.deepEqual([...polyglot.cases].sort(), nonTs.map(c => c.id).sort(), 'polyglot canary covers every non-TS case')
})

test('all 6/6 knockouts are killed: baseline detects every targeted case, ablated detects none', async () => {
  const r = await firstDevSeed()
  assert.equal(r.seed, manifest.splits.dev.seeds[0])
  assert.deepEqual(r.canaries.map(c => c.error ?? null), r.canaries.map(() => null), JSON.stringify(scoreRows(r)))
  for (const c of r.canaries) {
    assert.equal(c.baselineScore, c.cases.length, `${c.id}: baseline recall`)
    assert.equal(c.ablatedScore, 0, `${c.id}: knockout drops detection`)
    assert.equal(c.delta, c.cases.length)
    assert.ok(c.baselineDetected && !c.ablatedDetected && c.killed, c.id)
  }
  assert.equal(r.canaries.find(c => c.id === 'force_ts_only_extractor')!.baselineScore, 8, 'nonTsRecall 8/8 -> 0 under the TS-only knockout')
  const { total, killedCount, survivors, passTier1, passTier2 } = r.summary
  assert.deepEqual({ total, killedCount, survivors, passTier1, passTier2 }, { total: 6, killedCount: 6, survivors: [], passTier1: true, passTier2: true })
  assert.ok(r.summary.elapsedMs < 5_000, `suite took ${r.summary.elapsedMs}ms`)
})

test('negative control: clean twins stay at 0 false positives under the baseline', async () => {
  const r = await firstDevSeed()
  assert.deepEqual(r.canaries.filter(c => c.cleanTwinScore !== 0).map(c => c.id), [])
  assert.equal(r.summary.cleanTwinFalsePositives, 0)
})

test('seed-independent: every other dev seed also kills 6/6 with 0 clean-twin FPs', async () => {
  for (const seed of manifest.splits.dev.seeds.slice(1)) {
    const r = await runAblationCanarySuite({ manifest, seed })
    assert.equal(r.seed, seed)
    assert.equal(r.summary.killedCount, 6, `seed ${seed}: ${JSON.stringify(scoreRows(r))}`)
    assert.equal(r.summary.cleanTwinFalsePositives, 0, `seed ${seed}`)
  }
})

test('fail-closed: a canary whose targeted case is missing errors out and is never counted as killed', async () => {
  const pruned = { ...manifest, cases: manifest.cases.filter(c => c.id !== 'edgekit.graphql_node_bola') }
  const r = await runAblationCanarySuite({ manifest: pruned })
  const gql = r.canaries.find(c => c.id === 'disable_graphql_errors_codec')!
  assert.equal(gql.killed, false)
  assert.ok(gql.error?.includes('edgekit.graphql_node_bola'), String(gql.error))
  assert.deepEqual(r.summary.survivors, ['disable_graphql_errors_codec'])
  assert.equal(r.summary.killedCount, 5)
  assert.equal(r.summary.passTier1, true)
  assert.equal(r.summary.passTier2, false)
})
