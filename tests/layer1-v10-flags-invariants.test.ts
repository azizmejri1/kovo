/**
 * Layer 1 invariants for the (now default-ON, certified) v10 flip flags (`KOVO_V10_LEAD_MARKET`, `KOVO_V9_BROWSER_DISCOVERY`,
 * `KOVO_V10_MATRIX_SWEEP`). Each case guards a failure class caught by `scripts/verify-flip-gates.sh` dogfood runs:
 *
 *   1. Lead-market drain with NO host `shouldStop` hook must still execute leads (an optional-hook `undefined !== null`
 *      check used to stop every drain worker before its first lead -> 0 turns, 0 durable transcript records).
 *   2. `turnsUsed > 0 => durableTranscriptTurns > 0` under `KOVO_V10_LEAD_MARKET=1` (child run of the durable-transcript suite).
 *   3. Browser discovery shares the run's per-origin `HostTimeoutBreaker`: navigations are bounded by the per-request
 *      hang budget (not a fixed 15s), timeouts count toward quarantine, and quarantined origins are never dialed.
 *   4. Live seam: origins already quarantined before v9 (Phase-0 timeout-proven dead hosts) get no browser entry URL.
 *   5. Layer 2 org-sim compose forwards all three flags into the `kovo` container.
 *   6. Hostile multi-origin black-box E2E under `KOVO_V10_LEAD_MARKET=1 KOVO_V9_BROWSER_DISCOVERY=1` stays under the
 *      6s v9 tarpit cap (child run; needs real Chromium + `npm run build`, so it skips with a reason in the backend gate).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createBreakerBrowserOriginGuard } from '../src/server/engine/browser-proxy-bridge.ts'
import { HostQuarantinedError, HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildV9LiveRepoBashAndBrowserSeam } from '../src/server/engine/repo-bash.ts'
import { executeLeadMarketSweep } from '../src/server/engine/specialist-auditors.ts'

const ROOT = join(import.meta.dirname, '..')
const APP = 'http://127.0.0.1:41001'
const TARPIT = 'http://127.0.0.1:41002'
const API = 'http://127.0.0.1:41003'

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'bob', tenantId: 't2', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
]

const timeoutError = (): Error => Object.assign(new Error('page.goto: Timeout 1000ms exceeded.'), { name: 'TimeoutError' })

test('lead-market drain executes leads when the host supplies no shouldStop hook', async () => {
  const executed: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: [route(APP, 'GET', '/api/orders/:id'), route(APP, 'GET', '/api/invoices/:id')], principals: PRINCIPALS, allowedOrigins: [APP],
    runFocusedAsset: async asset => { executed.push(asset.assetId); return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [] } },
  })
  assert.ok(executed.length >= 1, `absent shouldStop must mean "keep going", got ${executed.length} executed lead(s)`)
  assert.equal(sweep.assets.length, executed.length)
})

test('lead-market drain honors a host stop reason and records it', async () => {
  const executed: string[] = [], notes: string[] = []
  await executeLeadMarketSweep({
    routes: [route(APP, 'GET', '/api/orders/:id')], principals: PRINCIPALS, allowedOrigins: [APP],
    shouldStop: () => 'timed_out', onNote: n => notes.push(n),
    runFocusedAsset: async asset => { executed.push(asset.assetId); return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [] } },
  })
  assert.equal(executed.length, 0)
  assert.ok(notes.some(n => n.includes('lead-market stopped: timed_out')), `stop reason must be surfaced, got ${JSON.stringify(notes)}`)
})

test('durable transcript round-trip passes under KOVO_V10_LEAD_MARKET=1', { timeout: 120_000 }, () => {
  const res = spawnSync(process.execPath, ['--test', 'tests/v9-durable-transcript.test.ts'], {
    cwd: ROOT, encoding: 'utf8', timeout: 110_000, env: { ...process.env, KOVO_V10_LEAD_MARKET: '1', NODE_TEST_CONTEXT: undefined },
  })
  const failing = (res.stdout ?? '').split('\n').filter(l => l.startsWith('not ok') || l.includes('✖')).slice(0, 5).join(' | ')
  assert.equal(res.status, 0, `v9-durable-transcript must pass with the lead market on (${failing || res.error?.message || 'no TAP failure line'})`)
})

test('browser origin guard: hang budget = per-request timeout, timeouts quarantine, quarantined origins never dialed', async () => {
  const breaker = new HostTimeoutBreaker({ requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 2 }, {})
  const emitted: Array<Record<string, string | number>> = []
  const guard = createBreakerBrowserOriginGuard(breaker, { aborted: () => false, emitQuarantined: (_msg, detail) => { emitted.push(detail) } })
  assert.equal(guard.navigationTimeoutMs, 1_000, 'browser navigations must use the run hang budget, not a fixed 15s')

  let dials = 0
  const hang = async (): Promise<never> => { dials += 1; throw timeoutError() }
  for (let i = 0; i < 2; i += 1) await assert.rejects(guard.navigate(`${TARPIT}/`, hang), (err: Error) => err.name === 'TimeoutError')
  assert.equal(dials, 2)
  assert.equal(guard.isQuarantined(TARPIT), true, 'two consecutive navigation timeouts quarantine the origin')
  assert.equal(emitted.length, 1, 'exactly one host.quarantined emission per trip')
  assert.equal(emitted[0]!.origin, TARPIT)

  await assert.rejects(guard.navigate(`${TARPIT}/feed`, hang), (err: unknown) => err instanceof HostQuarantinedError)
  assert.equal(dials, 2, 'a quarantined origin is never dialed again')

  // A healthy origin is untouched; its successful navigation is proof of life.
  assert.equal(await guard.navigate(`${APP}/`, async () => 'ok'), 'ok')
  assert.equal(guard.isQuarantined(APP), false)
  // The HTTP transport sees the browser-proven quarantine (single shared breaker).
  assert.equal(breaker.check(TARPIT).quarantined, true)
})

test('live seam: origins quarantined before v9 get no browser entry URL but stay in the scope allowlist', () => {
  const breaker = new HostTimeoutBreaker({ requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 2 }, {})
  for (let i = 0; i < 2; i += 1) breaker.recordTimeout(TARPIT, 'inherited from phase0_dead_host: timeout')
  const hooks = { aborted: () => false, emitQuarantined: () => undefined }
  const seam = buildV9LiveRepoBashAndBrowserSeam({
    repoDir: null, runId: 'run_layer1_flags_seam', browserDiscovery: true, allowedOrigins: [APP, TARPIT, API], hostBreaker: { breaker, hooks },
  })
  assert.ok(seam.browser, 'browser discovery launch is built when enabled')
  assert.deepEqual(seam.browser.entryUrls, [`${APP}/`, `${API}/`])
  assert.deepEqual([...seam.browser.allowedOrigins], [APP, TARPIT, API])

  const allDead = new HostTimeoutBreaker({ requestTimeoutMs: 1_000, maxConsecutiveTimeouts: 1 }, {})
  allDead.recordTimeout(TARPIT)
  const none = buildV9LiveRepoBashAndBrowserSeam({ repoDir: null, runId: 'run_layer1_flags_dead', browserDiscovery: true, allowedOrigins: [TARPIT], hostBreaker: { breaker: allDead, hooks } })
  assert.equal(none.browser, undefined, 'no browser launch when every approved origin is quarantined')

  const off = buildV9LiveRepoBashAndBrowserSeam({ repoDir: null, runId: 'run_layer1_flags_off', browserDiscovery: false, allowedOrigins: [APP], hostBreaker: { breaker, hooks } })
  assert.equal(off.browser, undefined, 'explicit host opt-out disables browser discovery')
})

test('Layer 2 org-sim compose forwards the v10 flip-candidate flags into the kovo container', () => {
  const yml = readFileSync(join(ROOT, 'scripts/org-in-a-box/compose.org-in-a-box.yml'), 'utf8')
  const kovoStart = yml.indexOf('\n  kovo:\n')
  assert.ok(kovoStart >= 0, 'compose defines the kovo service')
  const nextService = yml.slice(kovoStart + 1).search(/\n {2}[a-z][\w-]*:\n/)
  const kovoBlock = nextService >= 0 ? yml.slice(kovoStart, kovoStart + 1 + nextService) : yml.slice(kovoStart)
  for (const flag of ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V9_BROWSER_DISCOVERY']) {
    assert.ok(kovoBlock.includes(`      ${flag}: \${${flag}:-}\n`), `kovo service environment must forward ${flag} from the host (default empty = ON; 0 opts out)`)
  }
})

function realChromiumUnavailableReason(): string | null {
  const browsersPath = process.env.PLAYWRIGHT_BROWSERS_PATH ?? ''
  if (browsersPath.startsWith('/nonexistent')) return 'backend gate hides Chromium; run via scripts/verify-flip-gates.sh or the UI tier'
  if (!existsSync(join(ROOT, 'build/server/server.js'))) return 'needs `npm run build` (UI leg serves build/server/server.js)'
  return null
}

const e2eSkip = realChromiumUnavailableReason()
test('hostile multi-origin black-box E2E stays under the tarpit cap with lead market + browser discovery on', { timeout: 240_000, ...(e2eSkip ? { skip: e2eSkip } : {}) }, () => {
  const res = spawnSync(process.execPath, ['--test', 'tests/ui/e2e-v9-realistic-blackbox.test.ts'], {
    cwd: ROOT, encoding: 'utf8', timeout: 230_000,
    env: { ...process.env, KOVO_V10_LEAD_MARKET: '1', KOVO_V9_BROWSER_DISCOVERY: '1', NODE_TEST_CONTEXT: undefined },
  })
  const out = res.stdout ?? ''
  const timing = out.split('\n').find(l => l.includes('timing: phase0=')) ?? ''
  const failing = out.split('\n').filter(l => l.includes('AssertionError') || l.startsWith('not ok')).slice(0, 3).join(' | ')
  assert.equal(res.status, 0, `Layer 1 black-box E2E must pass with both flags on (${timing.trim()} ${failing || res.error?.message || ''})`)
  assert.ok(!out.includes('UI leg skipped'), 'the UI durable-transcript leg must actually run (real Chromium)')
})
