/**
 * Stage 0.5 World Builder hard wall-clock cap — fast (<5s), zero external network, scripted drivers.
 *
 * Live evidence (3-app warm farm): `world_builder` ran 403-505s of a 10-minute scan on 20 Flash seeder turns, leaving
 * matrix sweep / hunters with ~10s. These guards prove the class fix:
 *   1. the cap is resolved centrally (`resolveWorldBuilderWallClockCap`, run-safety-budgets) from the unspent run window;
 *   2. a stalled seeder driver (ignoring OR honoring its abort signal) is cut off at cap + small grace with
 *      `stopReason: 'wall_clock_cap'`, and the in-flight turn request's signal is aborted (live driver cancels the call);
 *   3. a hung Rail 1 setup send is cut off the same way (Rail 2 never starts);
 *   4. a lone per-turn timeout is an empty turn, not a stage stop; a run abort still reports `aborted`;
 *   5. the coordinator scales the cap from `deadlineMs` and reports it in the `world_builder` event.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { materializeDomainState, type WorldSetupTransport } from '../src/server/engine/domain-state-materializer.ts'
import { FLASH_WORLD_SEEDER_MAX_TURNS, runFlashWorldSeeder } from '../src/server/engine/flash-world-seeder.ts'
import type { DomainTopologyManifest } from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  resolveWorldBuilderWallClockCap, WORLD_BUILDER_WALL_CLOCK_DEFAULTS, WORLD_BUILDER_WALL_CLOCK_STOP_REASON,
} from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://app.wbcap.test'
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'bob', tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const MANIFEST: DomainTopologyManifest = { roles: ['member'], authFactors: [], entities: [{ name: 'notes' }], derivedCredentialEndpoints: [], source: 'deterministic' }
const okTransport: WorldSetupTransport = async () => ({ status: 404, exchangeId: `ex_${Math.random().toString(36).slice(2)}`, bodyText: '{}' })
const never = <T>(): Promise<T> => new Promise<T>(() => undefined)
const CAP_MS = 300
/** Cap + sandbox grace + scheduling slack: the stage must never hold the scan longer than this. */
const BOUND_MS = CAP_MS + WORLD_BUILDER_WALL_CLOCK_DEFAULTS.graceMs + 700

test('resolver: cap = min(45s, max(10s, 12% of the unspent run)), 15s per-turn ceiling, 6 seeder turns', () => {
  assert.deepEqual(resolveWorldBuilderWallClockCap({ remainingRunMs: 600_000 }), { capMs: 45_000, seederTurnTimeoutMs: 15_000, seederMaxTurns: 6, graceMs: 2_000, source: 'remaining_run' })
  assert.equal(resolveWorldBuilderWallClockCap({ remainingRunMs: 200_000 }).capMs, 24_000)
  assert.equal(resolveWorldBuilderWallClockCap({ remainingRunMs: 30_000 }).capMs, 10_000)
  assert.equal(resolveWorldBuilderWallClockCap({ remainingRunMs: -5 }).capMs, 10_000, 'an overrun window still gets the floor, never a negative cap')
  assert.deepEqual([resolveWorldBuilderWallClockCap().capMs, resolveWorldBuilderWallClockCap().source], [45_000, 'default'])
  assert.equal(resolveWorldBuilderWallClockCap({ remainingRunMs: Number.NaN }).source, 'default')
  const explicit = resolveWorldBuilderWallClockCap({ remainingRunMs: 600_000, explicitCapMs: 250 })
  assert.deepEqual([explicit.capMs, explicit.seederTurnTimeoutMs, explicit.source], [250, 250, 'explicit'], 'per-turn ceiling never exceeds the stage cap')
  assert.equal(resolveWorldBuilderWallClockCap({ explicitCapMs: 10 * 60_000 }).capMs, 120_000, 'explicit overrides are hard-clamped')
  assert.equal(FLASH_WORLD_SEEDER_MAX_TURNS, WORLD_BUILDER_WALL_CLOCK_DEFAULTS.seederMaxTurns, 'seeder turn ceiling comes from run-safety-budgets')
})

for (const variant of ['ignores_signal', 'honors_signal'] as const) {
  test(`stalled Flash seeder driver (${variant}) is cut off at the cap with stopReason wall_clock_cap`, async () => {
    const seen: Option7TurnRequest[] = []
    const startedAt = Date.now()
    const world = await materializeDomainState({
      manifest: MANIFEST, routes: [], principals: PRINCIPALS, allowedOrigins: [ORIGIN], transport: okTransport, wallClockCapMs: CAP_MS,
      flashSeeder: {
        env: {},
        turnDriver: req => {
          seen.push(req)
          if (variant === 'ignores_signal') return never()
          return new Promise(resolve => req.signal!.addEventListener('abort', () => resolve([]), { once: true }))
        },
      },
    })
    const elapsed = Date.now() - startedAt
    assert.ok(elapsed < BOUND_MS, `stage returned in ${elapsed}ms (cap ${CAP_MS}ms)`)
    assert.equal(world.stopReason, WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
    assert.equal(world.flashSeeder?.stopReason, WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
    assert.equal(world.wallClock?.capMs, CAP_MS); assert.equal(world.wallClock?.source, 'explicit')
    assert.ok(seen.length >= 1 && seen.every(r => r.signal instanceof AbortSignal), 'every seeder turn request carries the stage-scoped signal')
    assert.ok(seen.at(-1)!.signal!.aborted, 'the in-flight turn is aborted so the live driver cancels its provider call')
    assert.ok(world.diagnostics.some(d => d.reasonCode === 'run_stopped' && d.precondition === 'flash_world_seeder'), 'typed stop diagnostic')
  })
}

test('hung Rail 1 setup send is cut off at the cap; Rail 2 never starts', async () => {
  let driverCalls = 0, sends = 0
  const startedAt = Date.now()
  const world = await materializeDomainState({
    manifest: MANIFEST, routes: [route('GET', '/api/me'), route('POST', '/api/notes')], principals: PRINCIPALS, allowedOrigins: [ORIGIN], wallClockCapMs: CAP_MS,
    transport: () => { sends += 1; return never() },
    flashSeeder: { env: {}, turnDriver: async () => { driverCalls += 1; return [] } },
  })
  const elapsed = Date.now() - startedAt
  assert.ok(elapsed < BOUND_MS, `stage returned in ${elapsed}ms (cap ${CAP_MS}ms)`)
  assert.equal(sends, 1, 'the hung send is abandoned, not retried')
  assert.equal(world.stopReason, WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
  assert.equal(world.flashSeeder, undefined); assert.equal(driverCalls, 0)
})

test('a lone per-turn timeout is an empty turn (session continues); a run abort still reports aborted', async () => {
  const seen: number[] = []
  const res = await runFlashWorldSeeder({
    transport: okTransport, principals: PRINCIPALS, allowedOrigins: [ORIGIN], env: {}, turnTimeoutMs: 50,
    turnDriver: async req => {
      seen.push(req.turn)
      return req.turn === 1 ? never() : [act({ tool: 'complete', callId: 'done', summary: '{"tenants":[],"objects":[],"credentials":[]}' })]
    },
  })
  assert.deepEqual(seen, [1, 2]); assert.equal(res.turnTimeouts, 1); assert.equal(res.stopReason, null)

  const run = new AbortController(), cap = new AbortController()
  setTimeout(() => run.abort(), 40).unref()
  const aborted = await runFlashWorldSeeder({
    transport: okTransport, principals: PRINCIPALS, allowedOrigins: [ORIGIN], env: {}, signal: run.signal, capSignal: cap.signal, turnDriver: () => never(),
  })
  assert.equal(aborted.stopReason, 'aborted', 'a run abort is never misreported as the stage cap')
})

test('coordinator scales the Stage 0.5 cap from the unspent run window and reports it in the world_builder event', async () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-wb-cap-'))
  writeFileSync(join(repoDir, 'app.ts'), 'export const notes = []\n')
  try {
    for (const [remainingMs, wantCap] of [[1_000_000, 45_000], [50_000, 10_000]] as const) {
      const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
      await runOption7V9Engine({
        runId: `run_wb_cap_${remainingMs}`, leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: true, repoDir,
        routes: [route('GET', '/api/me'), route('POST', '/api/notes')], principals: PRINCIPALS, principalScopePolicy: ['alice', 'bob'], allowedOrigins: [ORIGIN],
        maxTurnsPerBranch: 1, maxAssets: 1, deadlineMs: Date.now() + remainingMs, runStartedAtMs: Date.now(),
        transport: async () => ({ status: 404, exchangeId: `ex_${Math.random().toString(36).slice(2)}`, bodyText: '{}' }),
        verifier: async () => ({ verified: false, reason: 'not reproduced' }),
        turnDriver: async () => [act({ tool: 'complete', summary: '{"tenants":[],"objects":[],"credentials":[]}' })],
        onEvent: (kind, _message, detail) => events.push({ kind, detail }),
      })
      const ev = events.find(e => e.kind === 'world_builder')
      assert.ok(ev, 'world_builder event emitted')
      assert.equal(ev.detail.wallClockCapMs, wantCap)
      assert.equal(typeof ev.detail.elapsedMs, 'number')
    }
  } finally { rmSync(repoDir, { recursive: true, force: true }) }
})
