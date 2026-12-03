/**
 * T2 signal ledger guards (Test-Suite v2 Move 4):
 *   1. the Bug Museum canary (`scripts/check-test-signal.ts`) catches 100% of its injected faults across >= 6 museum
 *      exhibits spanning all five escaped v9 bug classes, never mutates the working tree, and fails closed on stale
 *      anchors (`not_applied`) and inert mutations (`escaped`) so the kill rate can never be vacuous;
 *   2. `scripts/check-unwired.ts` active-engine reachability flags a synthetic active-zone module that is only imported
 *      by a legacy module, a test, a script, or nothing — while product-reachable (static + dynamic import) modules and
 *      type-only modules pass — and honors its shrink-only baseline.
 * Hermetic: temp repos + loopback-only child processes; $0 LLM.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { BUG_MUSEUM_FAULTS, classifyFaultRun, runTestSignalCanary, type BugMuseumFault } from '../scripts/check-test-signal.ts'
import {
  ACTIVE_ENGINE_UNREACHABLE_BASELINE, ACTIVE_ENGINE_ZONES, LEGACY_ENGINE_MODULES, runUnwiredCheck, type UnwiredBaseline,
} from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { LEDGER_ROWS } from './scenarios/ledger.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ESCAPED_V9_CLASSES = [
  'graphql-200-errors-typed-denial', 'monorepo-packages-traversal-false-reject', 'orm-unguarded-pk-lookup',
  'sca-unused-subpath-false-confirmed', 'multiplexed-nk-isolation',
] as const

const sha = (rel: string): string => createHash('sha256').update(readFileSync(join(REPO_ROOT, rel))).digest('hex')

// ---- 1. Bug Museum canary -------------------------------------------------------------------------------------

test('bug museum: >= 6 exhibits covering all five escaped classes; every exhibit names real ledger rows', () => {
  assert.ok(BUG_MUSEUM_FAULTS.length >= 6, `need >= 6 exhibits, have ${BUG_MUSEUM_FAULTS.length}`)
  assert.equal(new Set(BUG_MUSEUM_FAULTS.map(f => f.id)).size, BUG_MUSEUM_FAULTS.length, 'duplicate exhibit id')
  const classes = new Set(BUG_MUSEUM_FAULTS.map(f => f.bugClass))
  for (const c of ESCAPED_V9_CLASSES) assert.ok(classes.has(c), `no museum exhibit for escaped class ${c}`)
  const rowIds = new Set(LEDGER_ROWS.map(r => r.id))
  for (const f of BUG_MUSEUM_FAULTS) {
    assert.ok(f.file.startsWith('src/server/'), `${f.id}: exhibits target engine source, got ${f.file}`)
    assert.ok(f.expectedRows.length > 0 && f.expectedRows.every(r => rowIds.has(r)), `${f.id}: unknown expected ledger row`)
    assert.notEqual(f.find, f.replace)
  }
})

test('bug museum: 100% kill rate, tree untouched, stale anchors and inert mutations fail closed', async () => {
  const stale: BugMuseumFault = {
    id: 'synthetic-stale-anchor', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
    find: 'this anchor does not exist in the module', replace: 'x', expectedRows: ['graphql-idor-vulnerable'],
  }
  const inert: BugMuseumFault = {
    id: 'synthetic-inert-comment', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
    find: 'Pure, synchronous, zero I/O, zero external dependencies', replace: 'Pure, synchronous, zero I/O, zero external deps (inert)',
    expectedRows: ['graphql-idor-vulnerable', 'graphql-idor-clean'],
  }
  const targets = [...new Set(BUG_MUSEUM_FAULTS.map(f => f.file))]
  const before = new Map(targets.map(f => [f, sha(f)] as const))

  const summary = await runTestSignalCanary({ faults: [...BUG_MUSEUM_FAULTS, stale, inert] })

  for (const f of targets) assert.equal(sha(f), before.get(f), `${f} was mutated on disk; faults must stay in memory`)
  assert.equal(summary.baseline.ok, true, `un-faulted ledger baseline must be green: ${summary.baseline.failedRows.join(', ')}`)
  const museum = summary.faults.filter(f => BUG_MUSEUM_FAULTS.some(m => m.id === f.id))
  const escapedOrBroken = museum.filter(f => f.verdict !== 'caught').map(f => `${f.id}=${f.verdict}${f.error ? `(${f.error})` : ''}`)
  assert.deepEqual(escapedOrBroken, [], 'every museum exhibit must be caught by one of its expected ledger rows')
  assert.equal(museum.length, BUG_MUSEUM_FAULTS.length)
  assert.equal(summary.faults.find(f => f.id === stale.id)?.verdict, 'not_applied', 'a missing anchor is never counted as caught')
  assert.equal(summary.faults.find(f => f.id === stale.id)?.anchorMatches, 0)
  assert.equal(summary.faults.find(f => f.id === inert.id)?.verdict, 'escaped', 'a behavior-preserving mutation must surface as an escape')
  assert.equal(summary.ok, false, 'any non-caught exhibit fails the canary')
  assert.equal(summary.caught, BUG_MUSEUM_FAULTS.length)
  assert.equal(summary.killRate, `${BUG_MUSEUM_FAULTS.length}/${BUG_MUSEUM_FAULTS.length + 2}`)
})

test('bug museum: classification only credits failures in the exhibit\'s expected rows', () => {
  const fault = BUG_MUSEUM_FAULTS[0]!
  const run = (applied: boolean, failed: string[]) => ({
    ok: failed.length === 0, elapsedMs: 1, fixtureErrors: {},
    fault: { id: fault.id, applied, anchorMatches: applied ? 1 : 0, loaded: true },
    rows: LEDGER_ROWS.map(r => ({ id: r.id, ok: !failed.includes(r.id), missing: [], unexpected: [] })),
  })
  assert.equal(classifyFaultRun(fault, run(true, [fault.expectedRows[0]!])).verdict, 'caught')
  assert.equal(classifyFaultRun(fault, run(true, ['sca-unused-subpath'])).verdict, 'escaped', 'an unrelated row failing is not a catch')
  assert.equal(classifyFaultRun(fault, run(true, [])).verdict, 'escaped')
  assert.equal(classifyFaultRun(fault, run(false, [fault.expectedRows[0]!])).verdict, 'not_applied')
})

// ---- 2. check-unwired active-engine reachability --------------------------------------------------------------

const EMPTY_BASELINE: UnwiredBaseline = { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [] }

function withSyntheticRepo(fn: (root: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'kovo-t2-unwired-'))
  const put = (rel: string, text: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text) }
  try {
    put('src/server.ts', "import { Execution } from './server/execution.ts'\nexport const server = new Execution()\n")
    put('src/actions.ts', "export async function lazyAction() { const m = await import('./server/protocol/lazy-codec.ts'); return m.lazyCodec() }\n")
    put('src/server/execution.ts', [
      "import { liveHelper } from './v9/live-helper.ts'",
      "import { runRecon } from './discovery/providers/phase0-recon.ts'",
      'export class Execution { run() { return [liveHelper(), runRecon()] } }',
    ].join('\n'))
    put('src/server/discovery/providers/phase0-recon.ts', "import { legacyOnly } from '../../v9/legacy-only.ts'\nexport function runRecon() { return legacyOnly() }\n")
    put('src/server/v9/live-helper.ts', 'export function liveHelper() { return 1 }\n')
    put('src/server/v9/legacy-only.ts', 'export function legacyOnly() { return 2 }\n')
    put('src/server/v9/test-only.ts', 'export function testOnly() { return 3 }\n')
    put('src/server/discovery/audit/bench-only.ts', 'export function benchOnly() { return 4 }\n')
    put('src/server/v9/orphan.ts', 'export function orphan() { return 5 }\n')
    put('src/server/v9/shapes.ts', 'export interface Shape { readonly id: string }\n')
    put('src/server/protocol/lazy-codec.ts', 'export function lazyCodec() { return 6 }\n')
    put('tests/test-only.test.ts', "import { testOnly } from '../src/server/v9/test-only.ts'\ntestOnly()\n")
    put('scripts/bench.ts', "import { benchOnly } from '../src/server/discovery/audit/bench-only.ts'\nbenchOnly()\n")
    fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('check-unwired: active-engine module reached only via legacy / tests / scripts / nothing is flagged', () => {
  withSyntheticRepo(root => {
    const res = runUnwiredCheck({ rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false, activeEngineBaseline: [] })
    const ae = res.activeEngine
    const byFile = new Map(ae.unreachable.map(u => [u.file, u] as const))
    assert.equal(byFile.get('src/server/v9/legacy-only.ts')?.reason, 'legacy_only', 'imported only by phase0-recon: legacy transit confers no reachability')
    assert.deepEqual(byFile.get('src/server/v9/legacy-only.ts')?.importers, ['src/server/discovery/providers/phase0-recon.ts'])
    assert.equal(byFile.get('src/server/v9/test-only.ts')?.reason, 'test_only')
    assert.equal(byFile.get('src/server/discovery/audit/bench-only.ts')?.reason, 'scripts_only', 'benchmark scripts never make a module live')
    assert.equal(byFile.get('src/server/v9/orphan.ts')?.reason, 'orphan')
    for (const live of ['src/server/execution.ts', 'src/server/v9/live-helper.ts', 'src/server/protocol/lazy-codec.ts']) {
      assert.equal(byFile.has(live), false, `${live} is product-reachable (static or dynamic import) and must pass`)
    }
    assert.equal(byFile.has('src/server/v9/shapes.ts'), false, 'type-only modules are not wiring candidates')
    assert.deepEqual(ae.newUnreachable.map(u => u.file).sort(), [...byFile.keys()].sort(), 'empty baseline: every unreachable module is new')
    assert.equal(ae.unreachable.length, 4)
    assert.equal(res.ok, false, 'new unreachable active-engine modules fail the check')
  })
})

test('check-unwired: active-engine baseline ratchet absorbs known modules and reports stale entries', () => {
  withSyntheticRepo(root => {
    const known = ['src/server/discovery/audit/bench-only.ts', 'src/server/v9/legacy-only.ts', 'src/server/v9/orphan.ts', 'src/server/v9/test-only.ts']
    const res = runUnwiredCheck({
      rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false,
      activeEngineBaseline: [...known, 'src/server/v9/live-helper.ts'],
    })
    assert.deepEqual(res.activeEngine.newUnreachable, [])
    assert.deepEqual(res.activeEngine.staleBaseline, ['src/server/v9/live-helper.ts'], 'a baselined module that is now wired is a prune NOTE')
  })
})

test('check-unwired: active-engine constants are coherent (baseline entries live inside active zones; legacy outside)', () => {
  const inZone = (f: string): boolean => ACTIVE_ENGINE_ZONES.some(z => (z.endsWith('/') ? f.startsWith(z) : f === z))
  for (const b of ACTIVE_ENGINE_UNREACHABLE_BASELINE) assert.ok(inZone(b), `${b}: baseline entry outside active zones`)
  assert.equal(new Set(ACTIVE_ENGINE_UNREACHABLE_BASELINE).size, ACTIVE_ENGINE_UNREACHABLE_BASELINE.length)
  for (const l of LEGACY_ENGINE_MODULES) assert.equal(inZone(l), false, `${l}: a legacy module cannot also be an active zone`)
})
